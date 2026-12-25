// Copyright 2026 The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Layer 1 columnar Apache Arrow decoder producing OpenTelemetry Arrow Protocol metric batches.
//!
//! [`ArrowDecoder`] ingests entries from Layer 0 parsers one by one into reusable columnar buffers
//! and arena-backed string interners without per-sample heap allocations, locks, or shared
//! thread-synchronized state. Callers can materialize a full scrape with [`ArrowDecoder::decode`]
//! or pull bounded chunks with [`ArrowDecoder::decode_stream`] so single-threaded `!Send` scrape
//! loops keep scratch memory bounded and stay within OTAP's `u16` per-batch metric ID limit.

mod columns;
mod family;
mod intern;
mod limits;
mod native;
mod options;
mod proto;
mod records;
mod schema;
mod staleness;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_limits;
#[cfg(test)]
mod tests_om2;
#[cfg(all(test, feature = "dto"))]
mod tests_proto;
#[cfg(test)]
mod tests_samples;

use std::future::Future;
use std::iter::FusedIterator;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::format::{Format, FormatType, is_open_metrics_20_version};
use crate::parse::{
    Entry, LabelSpan, METRIC_NAME_LABEL, MetricType, OmScratch, OpenMetrics2Parser,
    OpenMetrics2ParserState, OpenMetricsParser, OpenMetricsParserState, ParseError, Parser,
    PromParser, PromParserState, normalize_float_label, parse_go_float, unescape_bytes_into,
};
use crate::parse::{ProtobufParser, ProtobufParserState};

use self::columns::{
    AttrEncoding, ExpHistogramDpTable, HistogramDpTable, MetricTable, NumberDpTable,
    ScratchBuffers, SummaryDpTable, f64_to_u64_count, ms_to_ns, parse_hex_array,
};
use self::family::{CurrentFamily, FamilyAssembly, SeriesRole};
use self::intern::StringInterner;
use self::limits::Text;
pub use self::limits::{LabelLimitError, LabelLimits};
use self::native::{NativeView, invalid_histogram, push_exponential};
pub use self::options::{
    CounterSuffixPolicy, DECODE_BUDGET_DURATION_CHECK_INTERVAL, DEFAULT_DECODE_BUDGET_MAX_BYTES,
    DEFAULT_DECODE_BUDGET_MAX_DURATION, DEFAULT_DECODE_BUDGET_MAX_ENTRIES,
    DEFAULT_MAX_DATA_POINTS_PER_BATCH, DecodeBudget, DecodeError, DecodeOptions, UnitSuffixPolicy,
    UntypedPolicy,
};
pub use self::records::{MetricPayloadType, OtapMetricRecords};
pub use self::schema::PROMETHEUS_TYPE_METADATA_KEY;
pub use self::staleness::{
    DATA_POINT_FLAG_NO_RECORDED_VALUE, STALE_NAN, STALE_NAN_BITS, StalenessTracker, is_stale_nan,
};
use self::staleness::{DpKind, StaleDrainStep};

/// Maximum distinct `UnivariateMetrics` rows representable in a single OTAP batch (`u16` IDs).
const MAX_METRICS_PER_BATCH: usize = (u16::MAX as usize) + 1;

/// Process-wide counter assigning each decoder scrape a unique ID so a [`DecodeCursor`] from one
/// [`ArrowDecoder`] cannot pass the active-scrape check on another [`ArrowDecoder`].
static NEXT_SCRAPE_ID: AtomicU64 = AtomicU64::new(1);

#[inline]
fn next_scrape_id() -> u64 {
    NEXT_SCRAPE_ID.fetch_add(1, Ordering::Relaxed)
}

type SpanAndTraceId = (Option<[u8; 8]>, Option<[u8; 16]>);

/// Where the text loop writes an exemplar.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ExemplarRows {
    Number,
    ExpHistogram,
    /// Staged on a classic histogram group until its family is flushed.
    Staged,
}

/// Outcome of a single bounded decode step in [`DecodeStream::step`] or
/// [`ArrowDecoder::step_decode`].
#[derive(Clone, Debug, PartialEq)]
// Keep `OtapMetricRecords` unboxed on the stack just like `Option<Result<OtapMetricRecords, _>>`
// in `DecodeStream::next` so finalizing a batch does not add an extra heap allocation.
#[allow(clippy::large_enum_variant)]
pub enum DecodeStep {
    /// The [`DecodeBudget`] was reached at an `Entry` boundary before a batch boundary or
    /// end-of-input; yield to the runtime and call `step` again.
    Pending,
    /// A [`OtapMetricRecords`] batch was finalized. Call `step` again until [`DecodeStep::Done`]
    /// is returned.
    Batch(OtapMetricRecords),
    /// End of input was reached with no remaining data points.
    Done,
}

// `ProtobufParserState` owns the decoded `MetricFamily` and histogram scratch. Boxing it would
// allocate on every decode step, so the enum stays unboxed.
#[allow(clippy::large_enum_variant)]
enum ActiveParserState {
    Prom(PromParserState),
    OpenMetrics(OpenMetricsParserState),
    OpenMetrics2(OpenMetrics2ParserState),
    Protobuf(ProtobufParserState),
    Invalid,
}

impl ActiveParserState {
    #[inline]
    fn into_parser(self, input: &[u8]) -> ActiveParser<'_> {
        match self {
            Self::Prom(state) => ActiveParser::Prom(PromParser::from_state(input, state)),
            Self::OpenMetrics(state) => {
                ActiveParser::OpenMetrics(OpenMetricsParser::from_state(input, state))
            }
            Self::OpenMetrics2(state) => {
                ActiveParser::OpenMetrics2(OpenMetrics2Parser::from_state(input, state))
            }
            Self::Protobuf(state) => {
                ActiveParser::Protobuf(ProtobufParser::from_state(input, state))
            }
            Self::Invalid => ActiveParser::Invalid,
        }
    }

    fn take_scratch_into(&mut self, decoder: &mut ArrowDecoder) {
        match std::mem::replace(self, Self::Invalid) {
            Self::Prom(mut state) => {
                let scratch = state.take_scratch();
                if scratch.capacity() > decoder.prom_spans.capacity() {
                    decoder.prom_spans = scratch;
                }
            }
            Self::OpenMetrics(mut state) => {
                let scratch = state.take_scratch();
                if scratch.retained_memory_bytes() > decoder.om_scratch.retained_memory_bytes() {
                    decoder.om_scratch = scratch;
                }
            }
            Self::OpenMetrics2(state) => decoder.keep_om2_state(state),
            Self::Protobuf(state) => decoder.proto.keep_state(state),
            Self::Invalid => {}
        }
    }
}

/// Lifetime-free incremental decode cursor for driving [`ArrowDecoder::step_decode`] across
/// async suspension points without borrowing the input slice.
///
/// Created by [`ArrowDecoder::start_decode`] (single-batch mode) or
/// [`ArrowDecoder::start_decode_stream`] (chunked streaming mode). Because `DecodeCursor` stores
/// only byte-offset spans and parser state rather than references into the scrape payload, an
/// owned task or `otel-arrow` `PdataDecodeJob` struct can hold an owned buffer (`Bytes`,
/// `Vec<u8>`, or `Rc<[u8]>`), an [`ArrowDecoder`], and a `DecodeCursor` side by side under
/// `#![forbid(unsafe_code)]`.
pub struct DecodeCursor {
    parser_state: ActiveParserState,
    opts: DecodeOptions,
    default_ts_ns: Option<i64>,
    max_data_points: usize,
    scrape_id: u64,
    input_len: Option<usize>,
    pos: usize,
    chunked: bool,
    pending_series: bool,
    tracker_started: bool,
    done: bool,
    samples_scraped: u64,
}

impl std::fmt::Debug for DecodeCursor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecodeCursor")
            .field("opts", &self.opts)
            .field("pos", &self.pos)
            .field("chunked", &self.chunked)
            .field("pending_series", &self.pending_series)
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl DecodeCursor {
    /// Returns the current byte offset of the parser cursor in `input` (`0..=input.len()`).
    #[must_use]
    pub const fn pos(&self) -> usize {
        self.pos
    }

    /// Returns `true` once the cursor has reached end-of-input or encountered an error.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        self.done
    }

    /// Returns the number of samples decoded so far, counted like Go's scrape loop counts
    /// `scrape_samples_scraped`: one per series and native histogram, and `_count`, `_sum` and
    /// one per quantile or bucket for a summary or classic histogram, even though each of
    /// those becomes one OTAP data point.
    ///
    /// The count matches Go with native histogram scraping and start timestamp ingestion on, so
    /// OpenMetrics `_created` lines are not samples. A failed decode keeps the samples counted
    /// before the error. A protobuf summary or classic histogram, or an OpenMetrics 2.0 composite
    /// value, that fails after it was parsed, for example on a duplicate label, counts in full,
    /// where Go stops at its first rejected series.
    #[must_use]
    pub const fn samples_scraped(&self) -> u64 {
        self.samples_scraped
    }
}

// See `ActiveParserState` for why the protobuf parser is not boxed.
#[allow(clippy::large_enum_variant)]
enum ActiveParser<'input> {
    Prom(PromParser<'input>),
    OpenMetrics(OpenMetricsParser<'input>),
    OpenMetrics2(OpenMetrics2Parser<'input>),
    /// Driven by `ArrowDecoder::ingest_proto_entries`, never by the text accessors below.
    Protobuf(ProtobufParser<'input>),
    Invalid,
}

impl<'input> ActiveParser<'input> {
    #[inline]
    fn is_openmetrics(&self) -> bool {
        matches!(self, Self::OpenMetrics(_) | Self::OpenMetrics2(_))
    }

    #[inline]
    fn is_openmetrics2(&self) -> bool {
        matches!(self, Self::OpenMetrics2(_))
    }

    /// Returns whether the current series is the first flat series of an OpenMetrics 2.0
    /// classic composite value, which is ingested whole, and skips the others.
    #[inline]
    fn begin_composite(&mut self) -> bool {
        match self {
            Self::OpenMetrics2(p) if p.raw_composite().is_some() => {
                p.skip_composite();
                true
            }
            _ => false,
        }
    }

    #[inline]
    fn composite_samples(&self) -> u64 {
        match self {
            Self::OpenMetrics2(p) => p.composite_len() as u64,
            _ => 0,
        }
    }

    #[inline]
    fn pos(&self) -> usize {
        match self {
            Self::Prom(p) => p.pos(),
            Self::OpenMetrics(p) => p.pos(),
            Self::OpenMetrics2(p) => p.pos(),
            Self::Protobuf(p) => p.pos(),
            Self::Invalid => 0,
        }
    }

    #[inline]
    fn into_state(self) -> ActiveParserState {
        match self {
            Self::Prom(p) => ActiveParserState::Prom(p.into_state()),
            Self::OpenMetrics(p) => ActiveParserState::OpenMetrics(p.into_state()),
            Self::OpenMetrics2(p) => ActiveParserState::OpenMetrics2(p.into_state()),
            Self::Protobuf(p) => ActiveParserState::Protobuf(p.into_state()),
            Self::Invalid => ActiveParserState::Invalid,
        }
    }

    #[inline]
    fn next_entry(&mut self) -> Result<Option<Entry>, ParseError> {
        match self {
            Self::Prom(p) => p.next_entry(),
            Self::OpenMetrics(p) => p.next_entry(),
            Self::OpenMetrics2(p) => p.next_entry(),
            _ => Ok(None),
        }
    }

    #[inline]
    fn name_offset(&self) -> usize {
        match self {
            Self::Prom(p) => p.name_offset(),
            Self::OpenMetrics(p) => p.name_offset(),
            Self::OpenMetrics2(p) => p.name_offset(),
            _ => 0,
        }
    }

    /// Returns the byte offset of the current metadata entry's text, for OpenMetrics units.
    fn text_offset(&self) -> usize {
        match self {
            Self::OpenMetrics(p) => p.text_offset(),
            Self::OpenMetrics2(p) => p.text_offset(),
            _ => 0,
        }
    }

    #[inline]
    fn raw_help(&self) -> (&'input [u8], &'input [u8]) {
        match self {
            Self::Prom(p) => p.raw_help(),
            Self::OpenMetrics(p) => p.raw_help(),
            Self::OpenMetrics2(p) => p.raw_help(),
            _ => (b"", b""),
        }
    }

    #[inline]
    fn metric_type(&self) -> (&[u8], MetricType) {
        match self {
            Self::Prom(p) => p.metric_type(),
            Self::OpenMetrics(p) => p.metric_type(),
            Self::OpenMetrics2(p) => p.metric_type(),
            _ => (b"", MetricType::Unknown),
        }
    }

    #[inline]
    fn unit(&self) -> (&[u8], &[u8]) {
        match self {
            Self::Prom(p) => p.unit(),
            Self::OpenMetrics(p) => p.unit(),
            Self::OpenMetrics2(p) => p.unit(),
            _ => (b"", b""),
        }
    }

    #[inline]
    fn raw_series_parts(&self) -> (&'input [u8], &[LabelSpan], &'input [u8], Option<i64>, f64) {
        match self {
            Self::Prom(p) => p.raw_series_parts(),
            Self::OpenMetrics(p) => p.raw_series_parts(),
            Self::OpenMetrics2(p) => p.raw_series_parts(),
            _ => (b"", &[], b"", None, 0.0),
        }
    }

    /// Returns exemplar `index` of the current series. OpenMetrics 1.0 has at most one.
    #[inline]
    fn raw_exemplar_parts(&self, index: usize) -> Option<(f64, Option<i64>, &[LabelSpan])> {
        match self {
            Self::OpenMetrics(p) => p.raw_exemplar_parts().filter(|_| index == 0),
            Self::OpenMetrics2(p) => p
                .raw_exemplar_parts(index)
                .map(|(value, ts_ms, labels)| (value, Some(ts_ms), labels)),
            _ => None,
        }
    }

    #[inline]
    fn start_timestamp(&mut self) -> Option<i64> {
        match self {
            Self::OpenMetrics(p) => p.start_timestamp(),
            // Go reads `st@0` as unset, like a zero protobuf start timestamp.
            Self::OpenMetrics2(p) => p.start_timestamp().filter(|&ms| ms != 0),
            _ => None,
        }
    }

    fn take_scratch_into(&mut self, decoder: &mut ArrowDecoder) {
        match self {
            Self::Prom(p) => {
                let scratch = p.take_scratch();
                if scratch.capacity() > decoder.prom_spans.capacity() {
                    decoder.prom_spans = scratch;
                }
            }
            Self::OpenMetrics(p) => {
                let scratch = p.take_scratch();
                if scratch.retained_memory_bytes() > decoder.om_scratch.retained_memory_bytes() {
                    decoder.om_scratch = scratch;
                }
            }
            Self::OpenMetrics2(p) => {
                let parser = std::mem::replace(p, OpenMetrics2Parser::new(b""));
                decoder.keep_om2_state(parser.into_state());
            }
            Self::Protobuf(p) => {
                let parser = std::mem::replace(p, ProtobufParser::new(b""));
                decoder.proto.keep_state(parser.into_state());
            }
            Self::Invalid => {}
        }
    }
}

/// Stateful, lock-free decoder translating Prometheus and OpenMetrics exposition payloads into OTAP
/// Arrow metric [`arrow_array::RecordBatch`]es.
///
/// Reusing a single `ArrowDecoder` across scrapes preserves internal parser scratch spans, label
/// string interners, and column staging buffers so steady-state scrapes allocate only the output
/// Arrow `Buffer`s returned inside [`OtapMetricRecords`].
pub struct ArrowDecoder {
    scrape_id: u64,
    prom_spans: Vec<LabelSpan>,
    om_scratch: OmScratch,
    om2_state: OpenMetrics2ParserState,
    proto: proto::ProtoScratch,
    unescape_buf: Vec<u8>,
    series_name_buf: Vec<u8>,
    current_family: CurrentFamily,
    assembly: FamilyAssembly,

    metrics: MetricTable,
    key_interner: StringInterner,
    val_interner: StringInterner,
    num_dp: NumberDpTable,
    sum_dp: SummaryDpTable,
    hist_dp: HistogramDpTable,
    exp_hist_dp: ExpHistogramDpTable,
    temp_attrs: Vec<(u32, u32)>,
    scratch: ScratchBuffers,
    samples_scraped: u64,
}

impl Default for ArrowDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for ArrowDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArrowDecoder")
            .field("retained_memory_bytes", &self.retained_memory_bytes())
            .finish_non_exhaustive()
    }
}

impl ArrowDecoder {
    /// Creates a new [`ArrowDecoder`] with default initial buffer capacities.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity(64, 256, 512)
    }

    /// Creates a new [`ArrowDecoder`] pre-sized for `metrics` families, `data_points` series, and
    /// `attrs` label pairs.
    #[must_use]
    pub fn with_capacity(metrics: usize, data_points: usize, attrs: usize) -> Self {
        Self {
            scrape_id: 0,
            prom_spans: Vec::with_capacity(16),
            om_scratch: OmScratch::default(),
            om2_state: OpenMetrics2ParserState::default(),
            proto: proto::ProtoScratch::default(),
            unescape_buf: Vec::new(),
            series_name_buf: Vec::with_capacity(64),
            current_family: CurrentFamily::with_capacity(64, 128),
            assembly: FamilyAssembly::default(),

            metrics: MetricTable::with_capacity(metrics),
            key_interner: StringInterner::with_capacity(64, 1024),
            val_interner: StringInterner::with_capacity(256, 4096),
            num_dp: NumberDpTable::with_capacity(data_points, attrs),
            sum_dp: SummaryDpTable::default(),
            hist_dp: HistogramDpTable::default(),
            exp_hist_dp: ExpHistogramDpTable::default(),
            temp_attrs: Vec::new(),
            scratch: ScratchBuffers::with_capacity(metrics, data_points, attrs),
            samples_scraped: 0,
        }
    }

    /// Returns the total heap buffer capacity in bytes currently retained by this decoder's
    /// reusable scratch structures.
    #[must_use]
    pub fn retained_memory_bytes(&self) -> usize {
        self.prom_spans.capacity() * size_of::<LabelSpan>()
            + self.om_scratch.retained_memory_bytes()
            + self.om2_state.retained_memory_bytes()
            + self.unescape_buf.capacity()
            + self.series_name_buf.capacity()
            + self.current_family.retained_memory_bytes()
            + self.assembly.retained_memory_bytes()
            + self.metrics.retained_memory_bytes()
            + self.key_interner.retained_memory_bytes()
            + self.val_interner.retained_memory_bytes()
            + self.num_dp.retained_memory_bytes()
            + self.sum_dp.retained_memory_bytes()
            + self.hist_dp.retained_memory_bytes()
            + self.exp_hist_dp.retained_memory_bytes()
            + self.temp_attrs.capacity() * size_of::<(u32, u32)>()
            + self.scratch.retained_memory_bytes()
            + self.proto_retained_memory_bytes()
    }

    /// Keeps the state of a finished or abandoned OpenMetrics 2.0 parser if it holds more than
    /// the state already kept.
    fn keep_om2_state(&mut self, state: OpenMetrics2ParserState) {
        if state.retained_memory_bytes() > self.om2_state.retained_memory_bytes() {
            self.om2_state = state;
        }
    }

    fn proto_retained_memory_bytes(&self) -> usize {
        self.proto.retained_memory_bytes()
    }

    /// Decodes a single exposition scrape buffer of `format` into OTAP metric
    /// [`arrow_array::RecordBatch`]es.
    ///
    /// # Contiguous families and batching
    ///
    /// Input parsing streams `Entry` items one by one from `PromParser`, `OpenMetricsParser`,
    /// `OpenMetrics2Parser`, or `ProtobufParser` for [`Format::PROTO_DELIM`], directly into
    /// reusable columnar staging vectors and label string interners without materializing
    /// intermediate per-sample structs or per-string allocations.
    /// Metric families are decoded as contiguous runs, with `# HELP`, `# TYPE`, and `# UNIT`
    /// lines appearing before that family's samples. Non-contiguous repetitions of an earlier
    /// metric name are not reassembled or rejected; each run starts with fresh `untyped` metadata
    /// unless preceded by its own metadata lines.
    ///
    /// Each protobuf `MetricFamily` message becomes its own family. Native histograms follow
    /// the OpenTelemetry Prometheus compatibility spec: exponential schemas become
    /// `ExpHistogramDataPoints`, and custom-bucket histograms, which classic protobuf histograms
    /// are converted to like in Go, become explicit-bucket `HistogramDataPoints`. A family that
    /// mixes both gets one metric row of each type. Float histograms are dropped. A
    /// native histogram that Go's `Validate` would reject fails the scrape with
    /// [`DecodeError::InvalidHistogram`]. OpenMetrics 2.0 native histograms map the same way,
    /// but its parser runs `Validate`, so an invalid one fails with [`DecodeError::InvalidValue`].
    ///
    /// Single-batch `decode` returns [`DecodeError::CapacityOverflow`] if a scrape contains more
    /// than 65,536 distinct metric families (OTAP's `u16` `UnivariateMetrics.id` limit). Use
    /// [`ArrowDecoder::decode_stream`] for unbounded or chunked scrapes.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if `format` is unsupported, the exposition payload fails syntax or
    /// UTF-8 validation, duplicate or late metadata lines are encountered within a contiguous
    /// family, duplicate label names appear on a sample, or an OTAP table exceeds its integer ID
    /// width.
    pub fn decode(
        &mut self,
        input: &[u8],
        format: &Format,
        opts: &DecodeOptions,
    ) -> Result<OtapMetricRecords, DecodeError> {
        self.reset_scrape();
        let (mut parser, default_ts_ns) = self.init_scrape_parser(input, format, opts)?;

        let mut pending_series = false;
        let mut done = false;
        let mut tracker = None;
        let res = self.ingest::<false, false, false>(
            &mut parser,
            opts,
            default_ts_ns,
            0,
            None,
            &mut pending_series,
            &mut done,
            &mut tracker,
        );
        parser.take_scratch_into(self);
        match res? {
            DecodeStep::Batch(records) => Ok(records),
            DecodeStep::Done => Ok(OtapMetricRecords::default()),
            DecodeStep::Pending => {
                unreachable!("unbudgeted decode never returns DecodeStep::Pending")
            }
        }
    }

    /// Cooperatively decodes a single exposition scrape buffer of `format` into OTAP metric
    /// [`arrow_array::RecordBatch`]es, yielding via `yield_to_runtime` whenever `budget` is
    /// exhausted at an `Entry` boundary.
    ///
    /// When the entire scrape fits within the first `budget` step, this method completes on the
    /// first poll without invoking `yield_to_runtime`. Because single-batch mode materializes all
    /// Arrow `RecordBatch`es for the scrape in the final step once end-of-input is reached, use
    /// [`ArrowDecoder::decode_stream`] with [`DecodeStream::next_cooperative`] or
    /// [`ArrowDecoder::start_decode_stream`] on large scrapes to bound per-batch finalization by
    /// [`DecodeOptions::max_data_points_per_batch`].
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] under the same conditions as [`ArrowDecoder::decode`].
    pub async fn decode_cooperative<Y: Future<Output = ()>>(
        &mut self,
        input: &[u8],
        format: &Format,
        opts: &DecodeOptions,
        budget: DecodeBudget,
        mut yield_to_runtime: impl FnMut() -> Y,
    ) -> Result<OtapMetricRecords, DecodeError> {
        struct CursorDropGuard<'dec> {
            decoder: &'dec mut ArrowDecoder,
            cursor: DecodeCursor,
        }
        impl Drop for CursorDropGuard<'_> {
            fn drop(&mut self) {
                self.decoder.finish_decode(&mut self.cursor);
            }
        }

        let cursor = self.start_decode(format, opts)?;
        let mut guard = CursorDropGuard {
            decoder: self,
            cursor,
        };
        loop {
            match guard
                .decoder
                .step_decode(&mut guard.cursor, input, budget)?
            {
                DecodeStep::Pending => yield_to_runtime().await,
                DecodeStep::Batch(records) => return Ok(records),
                DecodeStep::Done => return Ok(OtapMetricRecords::default()),
            }
        }
    }

    /// Initializes a lifetime-free [`DecodeCursor`] for single-batch cooperative decoding with
    /// [`ArrowDecoder::step_decode`].
    ///
    /// Single-batch mode stages the entire scrape and materializes all Arrow `RecordBatch`es in
    /// the final step when end-of-input is reached. For large scrapes, prefer
    /// [`ArrowDecoder::start_decode_stream`] so batch finalization stays bounded by
    /// [`DecodeOptions::max_data_points_per_batch`].
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if `format` is unsupported or `opts.timestamp_ms` overflows `i64`
    /// nanoseconds.
    pub fn start_decode(
        &mut self,
        format: &Format,
        opts: &DecodeOptions,
    ) -> Result<DecodeCursor, DecodeError> {
        self.init_cursor(format, opts, false)
    }

    /// Initializes a lifetime-free [`DecodeCursor`] for chunked streaming cooperative decoding
    /// with [`ArrowDecoder::step_decode`], bounded by [`DecodeOptions::max_data_points_per_batch`]
    /// and OTAP's 65,536-metric per-batch `u16` ID limit.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if `format` is unsupported or `opts.timestamp_ms` overflows `i64`
    /// nanoseconds.
    pub fn start_decode_stream(
        &mut self,
        format: &Format,
        opts: &DecodeOptions,
    ) -> Result<DecodeCursor, DecodeError> {
        self.init_cursor(format, opts, true)
    }

    /// Advances `cursor` over `input` by at most `budget` entries, bytes, or duration, pausing at
    /// `Entry` boundaries.
    ///
    /// Callers must pass the exact same `input` byte slice (both contents and length) to every
    /// `step_decode` call for a given `cursor`, because the cursor and staged parser state store
    /// byte offsets into `input`.
    ///
    /// Internal parser scratch buffers are automatically returned to `self` once `cursor` reaches
    /// end-of-input or encounters an error. If `cursor` is abandoned early before completion,
    /// call [`ArrowDecoder::finish_decode`] to reclaim its parser scratch buffers.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if the exposition payload fails validation or an OTAP table exceeds
    /// its integer ID width.
    pub fn step_decode(
        &mut self,
        cursor: &mut DecodeCursor,
        input: &[u8],
        budget: DecodeBudget,
    ) -> Result<DecodeStep, DecodeError> {
        let mut tracker = None;
        self.step_cursor::<true, false>(cursor, input, Some(budget), &mut tracker)
    }

    /// Advances `cursor` over `input` by at most `budget` entries, bytes, or duration while
    /// tracking active series in `tracker` and draining disappeared stale series cooperatively at
    /// end-of-input.
    ///
    /// If `cursor` is abandoned early before completion, call
    /// [`ArrowDecoder::finish_decode_with_staleness`] to roll back uncommitted `tracker` state and
    /// reclaim internal parser scratch buffers.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] under the same conditions as [`ArrowDecoder::step_decode`].
    pub fn step_decode_with_staleness(
        &mut self,
        cursor: &mut DecodeCursor,
        input: &[u8],
        budget: DecodeBudget,
        tracker: &mut StalenessTracker,
    ) -> Result<DecodeStep, DecodeError> {
        let mut tracker_opt = Some(tracker);
        self.step_cursor::<true, true>(cursor, input, Some(budget), &mut tracker_opt)
    }

    fn step_cursor<const BUDGETED: bool, const TRACKED: bool>(
        &mut self,
        cursor: &mut DecodeCursor,
        input: &[u8],
        budget: Option<DecodeBudget>,
        tracker: &mut Option<&mut StalenessTracker>,
    ) -> Result<DecodeStep, DecodeError> {
        if cursor.done {
            return Ok(DecodeStep::Done);
        }
        if cursor.scrape_id != self.scrape_id {
            if TRACKED
                && cursor.tracker_started
                && let Some(tr) = tracker.as_deref_mut()
                && tr.active_scrape_id() == cursor.scrape_id
            {
                tr.abort_scrape();
            }
            cursor.done = true;
            cursor.parser_state.take_scratch_into(self);
            return Err(DecodeError::InvalidCursor(
                "cursor does not belong to current decoder scrape",
            ));
        }
        if cursor.input_len.is_some() {
            if TRACKED != cursor.tracker_started {
                if let Some(tr) = tracker.as_deref_mut()
                    && tr.active_scrape_id() == cursor.scrape_id
                {
                    tr.abort_scrape();
                }
                self.finish_decode(cursor);
                return Err(DecodeError::InvalidCursor(
                    "cannot mix tracked and untracked decode steps on the same cursor",
                ));
            }
            if TRACKED
                && let Some(tr) = tracker.as_deref_mut()
                && tr.active_scrape_id() != cursor.scrape_id
            {
                self.finish_decode(cursor);
                return Err(DecodeError::InvalidCursor(
                    "staleness tracker does not match active cursor scrape",
                ));
            }
        } else if TRACKED && let Some(tr) = tracker.as_deref_mut() {
            tr.begin_scrape(cursor.scrape_id);
            cursor.tracker_started = true;
        }
        let expected_len = *cursor.input_len.get_or_insert(input.len());
        if input.len() != expected_len {
            if TRACKED
                && cursor.tracker_started
                && let Some(tr) = tracker.as_deref_mut()
                && tr.active_scrape_id() == cursor.scrape_id
            {
                tr.abort_scrape();
            }
            self.finish_decode(cursor);
            return Err(DecodeError::InvalidCursor(
                "scrape input buffer length changed across decode steps",
            ));
        }
        let state = std::mem::replace(&mut cursor.parser_state, ActiveParserState::Invalid);
        let mut parser = state.into_parser(input);
        let res = if cursor.chunked {
            self.ingest::<true, BUDGETED, TRACKED>(
                &mut parser,
                &cursor.opts,
                cursor.default_ts_ns,
                cursor.max_data_points,
                budget,
                &mut cursor.pending_series,
                &mut cursor.done,
                tracker,
            )
        } else {
            self.ingest::<false, BUDGETED, TRACKED>(
                &mut parser,
                &cursor.opts,
                cursor.default_ts_ns,
                0,
                budget,
                &mut cursor.pending_series,
                &mut cursor.done,
                tracker,
            )
        };
        cursor.pos = parser.pos();
        cursor.samples_scraped = self.samples_scraped;
        match res {
            Ok(step) => {
                if cursor.done {
                    parser.take_scratch_into(self);
                } else {
                    cursor.parser_state = parser.into_state();
                }
                Ok(step)
            }
            Err(err) => {
                cursor.done = true;
                if TRACKED && let Some(tr) = tracker.as_deref_mut() {
                    tr.abort_scrape();
                }
                parser.take_scratch_into(self);
                self.reset_scrape();
                Err(err)
            }
        }
    }

    /// Ends an active [`DecodeCursor`] and reclaims its internal parser scratch buffers into
    /// `self`.
    pub fn finish_decode(&mut self, cursor: &mut DecodeCursor) {
        cursor.parser_state.take_scratch_into(self);
        if !cursor.done {
            cursor.done = true;
            if cursor.scrape_id == self.scrape_id {
                self.reset_scrape();
            }
        }
    }

    /// Ends an active [`DecodeCursor`] driven with [`ArrowDecoder::step_decode_with_staleness`],
    /// rolling back uncommitted state in `tracker` and reclaiming parser scratch buffers into
    /// `self`.
    pub fn finish_decode_with_staleness(
        &mut self,
        cursor: &mut DecodeCursor,
        tracker: &mut StalenessTracker,
    ) {
        if !cursor.done && cursor.tracker_started && tracker.active_scrape_id() == cursor.scrape_id
        {
            tracker.abort_scrape();
        }
        self.finish_decode(cursor);
    }

    /// Decodes a single exposition scrape buffer of `format` into OTAP metric
    /// [`arrow_array::RecordBatch`]es while tracking active series in `tracker` and emitting stale
    /// data points (`flags = DATA_POINT_FLAG_NO_RECORDED_VALUE` with omitted values) for any
    /// series that was active in the previous scrape of this target and disappeared from `input`.
    ///
    /// Series present in `input` whose sample value already carries [`STALE_NAN`] are emitted with
    /// `flags = DATA_POINT_FLAG_NO_RECORDED_VALUE` (and omitted values) and removed from
    /// `tracker`'s active set. If decoding fails with [`DecodeError`], `tracker` rolls back to the
    /// active series set from the previous successful scrape.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] under the same conditions as [`ArrowDecoder::decode`].
    pub fn decode_with_staleness(
        &mut self,
        input: &[u8],
        format: &Format,
        opts: &DecodeOptions,
        tracker: &mut StalenessTracker,
    ) -> Result<OtapMetricRecords, DecodeError> {
        self.reset_scrape();
        tracker.begin_scrape(self.scrape_id);
        let (mut parser, default_ts_ns) = match self.init_scrape_parser(input, format, opts) {
            Ok(v) => v,
            Err(err) => {
                tracker.abort_scrape();
                return Err(err);
            }
        };

        let mut pending_series = false;
        let mut done = false;
        let mut tracker_opt = Some(tracker);
        let res = self.ingest::<false, false, true>(
            &mut parser,
            opts,
            default_ts_ns,
            0,
            None,
            &mut pending_series,
            &mut done,
            &mut tracker_opt,
        );
        parser.take_scratch_into(self);
        match res {
            Ok(DecodeStep::Batch(records)) => Ok(records),
            Ok(DecodeStep::Done) => Ok(OtapMetricRecords::default()),
            Ok(DecodeStep::Pending) => {
                unreachable!("unbudgeted decode never returns DecodeStep::Pending")
            }
            Err(err) => {
                if let Some(tr) = tracker_opt {
                    tr.abort_scrape();
                }
                self.reset_scrape();
                Err(err)
            }
        }
    }

    /// Streams `input` as a sequence of non-empty [`OtapMetricRecords`] chunks bounded by
    /// [`DecodeOptions::max_data_points_per_batch`] and OTAP's 65,536-metric per-batch `u16` ID
    /// limit.
    ///
    /// Empty or metadata-only scrapes yield zero items. When a contiguous metric family spans a
    /// chunk boundary, [`ArrowDecoder`] retains its `# HELP`, `# TYPE`, and `# UNIT` metadata
    /// across the flush and re-emits the family row in the next chunk only if further samples
    /// follow. Dropping [`DecodeStream`] early returns the internal parser scratch buffer to
    /// `self`.
    pub fn decode_stream<'dec, 'input>(
        &'dec mut self,
        input: &'input [u8],
        format: &Format,
        opts: &DecodeOptions,
    ) -> DecodeStream<'dec, 'input> {
        self.decode_stream_inner(input, format, opts, None)
    }

    /// Streams `input` as a sequence of non-empty [`OtapMetricRecords`] chunks bounded by
    /// [`DecodeOptions::max_data_points_per_batch`] while tracking active series in `tracker` and
    /// emitting stale data points (`flags = DATA_POINT_FLAG_NO_RECORDED_VALUE` with omitted
    /// values) at end-of-scrape for any series that disappeared since the previous scrape.
    ///
    /// If a stream chunk returns [`DecodeError`] or [`DecodeStream`] is dropped before reaching
    /// end-of-input, `tracker` rolls back to the committed active series set from the previous
    /// successful scrape.
    pub fn decode_stream_with_staleness<'dec, 'input>(
        &'dec mut self,
        input: &'input [u8],
        format: &Format,
        opts: &DecodeOptions,
        tracker: &'dec mut StalenessTracker,
    ) -> DecodeStream<'dec, 'input> {
        self.decode_stream_inner(input, format, opts, Some(tracker))
    }

    /// Emits stale data points (`flags = DATA_POINT_FLAG_NO_RECORDED_VALUE` with omitted values)
    /// at `opts.timestamp_ms` for every currently active series in `tracker` and clears the active
    /// set.
    ///
    /// Call this when an entire target scrape fails (for example, on an HTTP or connection error)
    /// or when a scrape target is decommissioned so downstream consumers mark all previously
    /// active series for that target stale without re-emitting them on subsequent scrapes.
    ///
    /// Single-batch `flush_target_stale` ignores [`DecodeOptions::max_data_points_per_batch`] and
    /// returns [`DecodeError::CapacityOverflow`] if `tracker` has more than 65,536 active metric
    /// families (OTAP's `u16` `UnivariateMetrics.id` limit). Use
    /// [`ArrowDecoder::flush_target_stale_stream`] for chunked, >65,536-family, or cooperative
    /// target flushes.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if `opts.timestamp_ms` overflows `i64` nanoseconds or an OTAP table
    /// exceeds its integer ID width.
    pub fn flush_target_stale(
        &mut self,
        tracker: &mut StalenessTracker,
        opts: &DecodeOptions,
    ) -> Result<OtapMetricRecords, DecodeError> {
        self.reset_scrape();
        // Roll back any dangling uncommitted scrape before the empty check so staged `seen` flags,
        // `active_scrape_id`, and uncommitted arena entries do not survive an early return.
        tracker.abort_scrape();
        if tracker.is_empty() {
            return Ok(OtapMetricRecords::default());
        }
        let default_ts_ns = match opts.timestamp_ms {
            Some(ms) => Some(ms_to_ns(ms)?),
            None => None,
        };
        tracker.begin_scrape(self.scrape_id);
        let res = tracker.finish_scrape_step(
            &mut self.metrics,
            &mut self.num_dp,
            &mut self.sum_dp,
            &mut self.hist_dp,
            &mut self.exp_hist_dp,
            &mut self.key_interner,
            &mut self.val_interner,
            opts,
            default_ts_ns,
            None,
            MAX_METRICS_PER_BATCH,
            None,
        );
        if let Err(err) = res {
            tracker.abort_scrape();
            self.reset_scrape();
            return Err(err);
        }
        let batches = match self.finish_batches(default_ts_ns.is_some()) {
            Ok(b) => b,
            Err(err) => {
                tracker.abort_scrape();
                self.reset_scrape();
                return Err(err);
            }
        };
        tracker.commit_scrape();
        Ok(batches)
    }

    /// Streams stale data points (`flags = DATA_POINT_FLAG_NO_RECORDED_VALUE` with omitted values)
    /// at `opts.timestamp_ms` for every currently active series in `tracker` in chunks bounded by
    /// [`DecodeOptions::max_data_points_per_batch`] and OTAP's 65,536-metric per-batch `u16` ID
    /// limit, clearing the active set once all chunks complete.
    ///
    /// Use this instead of [`ArrowDecoder::flush_target_stale`] when a target may have more than
    /// 65,536 active metric families, when callers bound per-batch data points, or when flushing
    /// cooperatively via [`DecodeStream::step`] / [`DecodeStream::next_cooperative`].
    ///
    /// If a chunk returns [`DecodeError`] or the returned [`DecodeStream`] is dropped before
    /// completion, `tracker` rolls back to the committed active series set.
    pub fn flush_target_stale_stream<'dec>(
        &'dec mut self,
        tracker: &'dec mut StalenessTracker,
        opts: &DecodeOptions,
    ) -> DecodeStream<'dec, 'static> {
        self.decode_stream_inner(b"", &Format::TEXT, opts, Some(tracker))
    }

    fn decode_stream_inner<'dec, 'input>(
        &'dec mut self,
        input: &'input [u8],
        format: &Format,
        opts: &DecodeOptions,
        mut tracker: Option<&'dec mut StalenessTracker>,
    ) -> DecodeStream<'dec, 'input> {
        match self.start_decode_stream(format, opts) {
            Ok(mut cursor) => {
                if let Some(tr) = tracker.as_deref_mut() {
                    tr.begin_scrape(cursor.scrape_id);
                    cursor.tracker_started = true;
                }
                cursor.input_len = Some(input.len());
                DecodeStream {
                    decoder: self,
                    input,
                    cursor,
                    tracker,
                    init_err: None,
                }
            }
            Err(err) => {
                if let Some(tr) = tracker.as_deref_mut() {
                    tr.abort_scrape();
                }
                let max_data_points = opts
                    .max_data_points_per_batch
                    .clamp(1, (u32::MAX as usize).saturating_add(1));
                let scrape_id = self.scrape_id;
                DecodeStream {
                    decoder: self,
                    input,
                    cursor: DecodeCursor {
                        parser_state: ActiveParserState::Invalid,
                        opts: *opts,
                        default_ts_ns: None,
                        max_data_points,
                        scrape_id,
                        input_len: Some(input.len()),
                        pos: 0,
                        chunked: true,
                        pending_series: false,
                        tracker_started: false,
                        done: false,
                        samples_scraped: 0,
                    },
                    tracker,
                    init_err: Some(err),
                }
            }
        }
    }

    fn init_cursor(
        &mut self,
        format: &Format,
        opts: &DecodeOptions,
        chunked: bool,
    ) -> Result<DecodeCursor, DecodeError> {
        self.reset_scrape();
        let max_data_points = if chunked {
            opts.max_data_points_per_batch
                .clamp(1, (u32::MAX as usize).saturating_add(1))
        } else {
            0
        };
        let (parser, default_ts_ns) = self.init_scrape_parser(b"", format, opts)?;
        Ok(DecodeCursor {
            parser_state: parser.into_state(),
            opts: *opts,
            default_ts_ns,
            max_data_points,
            scrape_id: self.scrape_id,
            input_len: None,
            pos: 0,
            chunked,
            pending_series: false,
            tracker_started: false,
            done: false,
            samples_scraped: 0,
        })
    }

    fn init_scrape_parser<'input>(
        &mut self,
        input: &'input [u8],
        format: &Format,
        opts: &DecodeOptions,
    ) -> Result<(ActiveParser<'input>, Option<i64>), DecodeError> {
        let default_ts_ns = match opts.timestamp_ms {
            Some(ms) => Some(ms_to_ns(ms)?),
            None => None,
        };
        let parser = match format.format_type() {
            FormatType::TextPlain => {
                let spans = std::mem::take(&mut self.prom_spans);
                ActiveParser::Prom(PromParser::with_scratch(input, spans))
            }
            // `Format::is_open_metrics_2_0` would parse the media type a second time.
            FormatType::OpenMetrics if is_open_metrics_20_version(format.version()) => {
                let mut state = std::mem::take(&mut self.om2_state);
                state.reset();
                ActiveParser::OpenMetrics2(OpenMetrics2Parser::from_state(input, state))
            }
            FormatType::OpenMetrics => {
                let scratch = std::mem::take(&mut self.om_scratch);
                ActiveParser::OpenMetrics(OpenMetricsParser::with_scratch(input, scratch))
            }
            FormatType::ProtoDelim => {
                let mut state = std::mem::take(&mut self.proto.state);
                state.reset(true);
                ActiveParser::Protobuf(ProtobufParser::from_state(input, state))
            }
            _ => {
                // TODO(bwplotka): Dispatch ProtoText and ProtoCompact.
                return Err(DecodeError::UnsupportedFormat(format.as_str().to_owned()));
            }
        };
        Ok((parser, default_ts_ns))
    }

    fn reset_scrape(&mut self) {
        self.scrape_id = next_scrape_id();
        self.samples_scraped = 0;
        self.current_family.clear();
        self.assembly.clear();
        self.reset_batch();
    }

    fn reset_batch(&mut self) {
        self.current_family.batch_id = None;
        self.current_family.exp_batch_id = None;
        self.metrics.clear();
        self.key_interner.clear();
        self.val_interner.clear();
        self.num_dp.clear();
        self.sum_dp.clear();
        self.hist_dp.clear();
        self.exp_hist_dp.clear();
    }

    #[inline]
    fn reset_batch_for_mode<const TRACKED: bool>(
        &mut self,
        tracker: &mut Option<&mut StalenessTracker>,
    ) {
        self.reset_batch();
        if TRACKED && let Some(tr) = tracker.as_deref_mut() {
            tr.reset_batch_ids();
        }
    }

    #[inline]
    fn total_data_points(&self) -> usize {
        self.num_dp.base.len()
            + self.sum_dp.base.len()
            + self.hist_dp.base.len()
            + self.exp_hist_dp.base.len()
    }

    #[inline]
    fn batch_data_points(&self) -> usize {
        self.total_data_points() + self.assembly.groups.len()
    }

    /// Ends the input of the text or protobuf entry loop: drains the series that disappeared
    /// from `tracker` as stale points, bounded by `step_budget`
    /// (`(remaining_entries, started, max_duration)`) and, when chunked, by `max_data_points`,
    /// then returns the last batch and commits the scrape.
    #[allow(clippy::too_many_arguments)]
    fn finish_input<const CHUNKED: bool, const TRACKED: bool>(
        &mut self,
        tracker: &mut Option<&mut StalenessTracker>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
        max_data_points: usize,
        step_budget: Option<(usize, Instant, Duration)>,
        done: &mut bool,
    ) -> Result<DecodeStep, DecodeError> {
        let drain_step = if TRACKED && let Some(tr) = tracker.as_deref_mut() {
            tr.finish_scrape_step(
                &mut self.metrics,
                &mut self.num_dp,
                &mut self.sum_dp,
                &mut self.hist_dp,
                &mut self.exp_hist_dp,
                &mut self.key_interner,
                &mut self.val_interner,
                opts,
                default_ts_ns,
                CHUNKED.then_some(max_data_points),
                MAX_METRICS_PER_BATCH,
                step_budget,
            )?
        } else {
            StaleDrainStep::Complete
        };
        if TRACKED && drain_step == StaleDrainStep::YieldPending {
            return Ok(DecodeStep::Pending);
        }
        let has_more_stale = TRACKED && drain_step == StaleDrainStep::ChunkFull;
        if self.metrics.is_empty() {
            *done = true;
            if TRACKED && let Some(tr) = tracker.as_deref_mut() {
                tr.commit_scrape();
            }
            return Ok(DecodeStep::Done);
        }
        let batch = self.finish_batches(default_ts_ns.is_some())?;
        if !has_more_stale {
            *done = true;
            if TRACKED && let Some(tr) = tracker.as_deref_mut() {
                tr.commit_scrape();
            }
        }
        if CHUNKED {
            self.reset_batch_for_mode::<TRACKED>(tracker);
        }
        Ok(DecodeStep::Batch(batch))
    }

    #[inline]
    fn flush_pending_family<const TRACKED: bool>(
        &mut self,
        tracker: &mut Option<&mut StalenessTracker>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
    ) -> Result<(), DecodeError> {
        let tr = if TRACKED {
            tracker.as_deref_mut()
        } else {
            None
        };
        self.assembly.flush(
            &mut self.current_family,
            &mut self.metrics,
            &mut self.sum_dp,
            &mut self.hist_dp,
            &self.key_interner,
            &self.val_interner,
            tr,
            opts,
            default_ts_ns,
        )
    }

    /// Starts a new family unless `raw_name` names the current one. Unless `raw_only` is set, a
    /// name that unescapes to the current family's name stays in it too. OpenMetrics 2.0 sets
    /// it, because Go's parser resets the family on any other raw name.
    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn transition_family_for_metadata<const TRACKED: bool>(
        &mut self,
        raw_name: &[u8],
        name_offset: usize,
        raw_only: bool,
        tracker: &mut Option<&mut StalenessTracker>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
    ) -> Result<(), DecodeError> {
        if self.current_family.active && self.current_family.raw_name.as_slice() == raw_name {
            return Ok(());
        }
        if !raw_name.is_ascii() && std::str::from_utf8(raw_name).is_err() {
            return Err(DecodeError::InvalidUtf8 {
                offset: name_offset,
            });
        }
        let unescaped = unescape_bytes_into(raw_name, true, &mut self.unescape_buf);
        if !raw_only
            && self.current_family.active
            && self.current_family.unescaped_name.as_slice() == unescaped
        {
            self.current_family.raw_name.clear();
            self.current_family.raw_name.extend_from_slice(raw_name);
            return Ok(());
        }

        self.series_name_buf.clear();
        self.series_name_buf.extend_from_slice(unescaped);
        self.flush_pending_family::<TRACKED>(tracker, opts, default_ts_ns)?;
        self.current_family
            .start_new(raw_name, &self.series_name_buf);
        Ok(())
    }

    /// Moves to the family of an OpenMetrics 2.0 `# HELP` or `# UNIT` line without text. Go's
    /// parser resets the family on every metadata line, so the decoder must not keep samples of
    /// another name in the current family. The line sets no help or unit.
    #[cold]
    fn enter_family_without_text<const TRACKED: bool>(
        &mut self,
        raw_name: &[u8],
        name_offset: usize,
        tracker: &mut Option<&mut StalenessTracker>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
    ) -> Result<(), DecodeError> {
        self.transition_family_for_metadata::<TRACKED>(
            raw_name,
            name_offset,
            true,
            tracker,
            opts,
            default_ts_ns,
        )
    }

    /// Runs the entry loop of the active parser: protobuf has its own loop, so the text loop
    /// below stays specialized for byte spans into the input.
    #[allow(clippy::too_many_arguments)]
    #[inline]
    fn ingest<const CHUNKED: bool, const BUDGETED: bool, const TRACKED: bool>(
        &mut self,
        parser: &mut ActiveParser<'_>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
        max_data_points: usize,
        budget: Option<DecodeBudget>,
        pending_series: &mut bool,
        done: &mut bool,
        tracker: &mut Option<&mut StalenessTracker>,
    ) -> Result<DecodeStep, DecodeError> {
        if let ActiveParser::Protobuf(parser) = parser {
            return self.ingest_proto_entries::<CHUNKED, BUDGETED, TRACKED>(
                parser,
                opts,
                default_ts_ns,
                max_data_points,
                budget,
                pending_series,
                done,
                tracker,
            );
        }
        self.ingest_entries::<CHUNKED, BUDGETED, TRACKED>(
            parser,
            opts,
            default_ts_ns,
            max_data_points,
            budget,
            pending_series,
            done,
            tracker,
        )
    }

    // Monomorphizing on `CHUNKED`, `BUDGETED`, and `TRACKED` shares one entry dispatch loop across
    // synchronous single-batch `decode`, streaming `decode_stream`, cooperative decoding, and
    // their `_with_staleness` counterparts while compiling out unused checks and register state on
    // each path.
    #[allow(clippy::too_many_arguments)]
    fn ingest_entries<const CHUNKED: bool, const BUDGETED: bool, const TRACKED: bool>(
        &mut self,
        parser: &mut ActiveParser<'_>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
        max_data_points: usize,
        budget: Option<DecodeBudget>,
        pending_series: &mut bool,
        done: &mut bool,
        tracker: &mut Option<&mut StalenessTracker>,
    ) -> Result<DecodeStep, DecodeError> {
        let start_pos = if BUDGETED { parser.pos() } else { 0 };
        let max_entries = if let Some(b) = budget.filter(|_| BUDGETED) {
            b.max_entries.max(1)
        } else {
            usize::MAX
        };
        let max_bytes = if let Some(b) = budget.filter(|_| BUDGETED) {
            b.max_bytes.max(1)
        } else {
            usize::MAX
        };
        let started = if BUDGETED { Some(Instant::now()) } else { None };
        let mut entries = 0usize;

        loop {
            let replayed = CHUNKED && *pending_series;
            let entry = if replayed {
                *pending_series = false;
                Entry::Series
            } else {
                match parser.next_entry().map_err(DecodeError::from_parse)? {
                    Some(entry) => entry,
                    None => {
                        self.flush_pending_family::<TRACKED>(tracker, opts, default_ts_ns)?;
                        let step_budget = budget.filter(|_| BUDGETED).and_then(|b| {
                            started
                                .map(|st| (max_entries.saturating_sub(entries), st, b.max_duration))
                        });
                        return self.finish_input::<CHUNKED, TRACKED>(
                            tracker,
                            opts,
                            default_ts_ns,
                            max_data_points,
                            step_budget,
                            done,
                        );
                    }
                }
            };

            match entry {
                Entry::Comment => {}
                Entry::Histogram => {
                    self.samples_scraped += 1;
                    if opts.label_limits.is_enabled() {
                        self.check_series_label_limits(parser, opts)?;
                    }
                    if let Some(batch) = self.ingest_native_histogram::<CHUNKED, TRACKED>(
                        parser,
                        tracker,
                        opts,
                        default_ts_ns,
                        max_data_points,
                    )? {
                        return Ok(DecodeStep::Batch(batch));
                    }
                }
                Entry::Help => {
                    self.ingest_help_entry::<TRACKED>(parser, tracker, opts, default_ts_ns)?
                }
                Entry::Type => {
                    self.ingest_type_entry::<TRACKED>(parser, tracker, opts, default_ts_ns)?
                }
                Entry::Unit => {
                    self.ingest_unit_entry::<TRACKED>(parser, tracker, opts, default_ts_ns)?
                }
                Entry::Series if parser.begin_composite() => {
                    self.samples_scraped += parser.composite_samples();
                    if opts.label_limits.is_enabled() {
                        self.check_composite_label_limits(parser, opts)?;
                    }
                    if let Some(batch) = self.ingest_composite::<CHUNKED, TRACKED>(
                        parser,
                        tracker,
                        opts,
                        default_ts_ns,
                        max_data_points,
                    )? {
                        return Ok(DecodeStep::Batch(batch));
                    }
                }
                Entry::Series => {
                    if !replayed {
                        self.samples_scraped += 1;
                        if opts.label_limits.is_enabled() {
                            self.check_series_label_limits(parser, opts)?;
                        }
                    }
                    let (raw_name, name_offset) = {
                        let (rn, _, _, _, _) = parser.raw_series_parts();
                        (rn, parser.name_offset())
                    };
                    if !raw_name.is_ascii() && std::str::from_utf8(raw_name).is_err() {
                        return Err(DecodeError::InvalidUtf8 {
                            offset: name_offset,
                        });
                    }
                    let role = if self.current_family.active
                        && self.current_family.raw_name.as_slice() == raw_name
                        && !matches!(
                            self.current_family.metric_type,
                            MetricType::Histogram | MetricType::GaugeHistogram
                        ) {
                        if self.current_family.metric_type == MetricType::Summary {
                            SeriesRole::SummaryQuantile
                        } else {
                            SeriesRole::Scalar
                        }
                    } else {
                        let unescaped = unescape_bytes_into(raw_name, true, &mut self.unescape_buf);
                        // OpenMetrics 2.0 has no `_total`, `_bucket`, `_sum`, `_count`, or
                        // `_info` series of a family: like Go's `resetOnFamilyChange`, another
                        // raw name is another family.
                        let role = if parser.is_openmetrics2() {
                            None
                        } else {
                            self.current_family.classify_series(unescaped)
                        };
                        if let Some(r) = role {
                            r
                        } else {
                            self.series_name_buf.clear();
                            self.series_name_buf.extend_from_slice(unescaped);
                            self.flush_pending_family::<TRACKED>(tracker, opts, default_ts_ns)?;
                            if CHUNKED && self.total_data_points() >= max_data_points {
                                self.current_family
                                    .start_new(raw_name, &self.series_name_buf);
                                *pending_series = true;
                                let batch = self.finish_batches(default_ts_ns.is_some())?;
                                self.reset_batch_for_mode::<TRACKED>(tracker);
                                return Ok(DecodeStep::Batch(batch));
                            }
                            self.current_family
                                .start_new(raw_name, &self.series_name_buf);
                            SeriesRole::Scalar
                        }
                    };

                    if CHUNKED {
                        let split_assembled = !self.assembly.is_empty()
                            && self.batch_data_points() >= max_data_points
                            && !self.series_matches_staged_group(parser, role);
                        let split_scalar = self.assembly.is_empty()
                            && (self.total_data_points() >= max_data_points
                                || (self.current_family.batch_id.is_none()
                                    && self.metrics.len() >= MAX_METRICS_PER_BATCH));
                        if split_assembled || split_scalar {
                            if split_assembled {
                                self.flush_pending_family::<TRACKED>(tracker, opts, default_ts_ns)?;
                            }
                            *pending_series = true;
                            let batch = self.finish_batches(default_ts_ns.is_some())?;
                            self.reset_batch_for_mode::<TRACKED>(tracker);
                            return Ok(DecodeStep::Batch(batch));
                        }
                    }

                    self.ingest_series_entry::<TRACKED>(
                        parser,
                        role,
                        tracker,
                        opts,
                        default_ts_ns,
                    )?;

                    if CHUNKED
                        && self.assembly.is_empty()
                        && self.total_data_points() >= max_data_points
                    {
                        let batch = self.finish_batches(default_ts_ns.is_some())?;
                        self.reset_batch_for_mode::<TRACKED>(tracker);
                        return Ok(DecodeStep::Batch(batch));
                    }
                }
            }

            if let Some(budget) = budget.filter(|_| BUDGETED) {
                entries += 1;
                let bytes_consumed = parser.pos().saturating_sub(start_pos);
                let duration_exceeded = (budget.max_duration.is_zero()
                    || entries.is_multiple_of(DECODE_BUDGET_DURATION_CHECK_INTERVAL))
                    && started.is_some_and(|t| t.elapsed() >= budget.max_duration);
                if entries >= max_entries || bytes_consumed >= max_bytes || duration_exceeded {
                    return Ok(DecodeStep::Pending);
                }
            }
        }
    }

    #[inline]
    fn ingest_help_entry<const TRACKED: bool>(
        &mut self,
        parser: &ActiveParser<'_>,
        tracker: &mut Option<&mut StalenessTracker>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
    ) -> Result<(), DecodeError> {
        let (raw_name, raw_help) = parser.raw_help();
        let name_offset = parser.name_offset();
        // Match `prometheus/common/expfmt/text_parse.go`: a bare `# HELP name` line without
        // docstring text is a no-op and does not count as setting HELP or transitioning families.
        if raw_help.is_empty() {
            if parser.is_openmetrics2() {
                return self.enter_family_without_text::<TRACKED>(
                    raw_name,
                    name_offset,
                    tracker,
                    opts,
                    default_ts_ns,
                );
            }
            if !raw_name.is_ascii() && std::str::from_utf8(raw_name).is_err() {
                return Err(DecodeError::InvalidUtf8 {
                    offset: name_offset,
                });
            }
            return Ok(());
        }
        self.transition_family_for_metadata::<TRACKED>(
            raw_name,
            name_offset,
            parser.is_openmetrics2(),
            tracker,
            opts,
            default_ts_ns,
        )?;
        if self.current_family.has_help
            || self.current_family.has_samples
            || !self.assembly.is_empty()
        {
            return Err(DecodeError::DuplicateOrLateHelp {
                metric: self.current_family.name_string(),
            });
        }
        let unescaped =
            unescape_bytes_into(raw_help, parser.is_openmetrics(), &mut self.unescape_buf);
        self.current_family.help.clear();
        self.current_family.help.extend_from_slice(unescaped);
        self.current_family.has_help = true;
        Ok(())
    }

    #[inline]
    fn ingest_type_entry<const TRACKED: bool>(
        &mut self,
        parser: &ActiveParser<'_>,
        tracker: &mut Option<&mut StalenessTracker>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
    ) -> Result<(), DecodeError> {
        let (raw_name, metric_type) = parser.metric_type();
        let name_offset = parser.name_offset();
        self.transition_family_for_metadata::<TRACKED>(
            raw_name,
            name_offset,
            parser.is_openmetrics2(),
            tracker,
            opts,
            default_ts_ns,
        )?;
        if self.current_family.has_type
            || self.current_family.has_samples
            || !self.assembly.is_empty()
        {
            return Err(DecodeError::DuplicateOrLateType {
                metric: self.current_family.name_string(),
            });
        }
        self.current_family.metric_type = metric_type;
        self.current_family.has_type = true;
        Ok(())
    }

    #[inline]
    fn ingest_unit_entry<const TRACKED: bool>(
        &mut self,
        parser: &ActiveParser<'_>,
        tracker: &mut Option<&mut StalenessTracker>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
    ) -> Result<(), DecodeError> {
        let (raw_name, raw_unit) = parser.unit();
        let name_offset = parser.name_offset();
        if raw_unit.is_empty() {
            if parser.is_openmetrics2() {
                return self.enter_family_without_text::<TRACKED>(
                    raw_name,
                    name_offset,
                    tracker,
                    opts,
                    default_ts_ns,
                );
            }
            return Ok(());
        }
        // OpenMetrics 2.0 does not require the unit to be a suffix of the name, so nothing else
        // checks that it is UTF-8.
        if !raw_unit.is_ascii() && std::str::from_utf8(raw_unit).is_err() {
            return Err(DecodeError::InvalidUtf8 {
                offset: parser.text_offset(),
            });
        }
        self.transition_family_for_metadata::<TRACKED>(
            raw_name,
            name_offset,
            parser.is_openmetrics2(),
            tracker,
            opts,
            default_ts_ns,
        )?;
        if self.current_family.has_unit
            || self.current_family.has_samples
            || !self.assembly.is_empty()
        {
            return Err(DecodeError::DuplicateOrLateUnit {
                metric: self.current_family.name_string(),
            });
        }
        let unescaped = unescape_bytes_into(raw_unit, true, &mut self.unescape_buf);
        self.current_family.unit.clear();
        self.current_family.unit.extend_from_slice(unescaped);
        self.current_family.has_unit = true;
        Ok(())
    }

    /// Checks the labels of the current text series against [`DecodeOptions::label_limits`].
    ///
    /// Like the parsers' `labels`, it measures `le` on a histogram and `quantile` on a summary
    /// after Go's `normalizeFloatsInLabelValues`, so `le="1"` counts as `1.0`.
    fn check_series_label_limits(
        &mut self,
        parser: &ActiveParser<'_>,
        opts: &DecodeOptions,
    ) -> Result<(), DecodeError> {
        let (raw_name, label_spans, full_input, _, _) = parser.raw_series_parts();
        let metric_type = parser.metric_type().1;
        let float_label = match metric_type {
            MetricType::Histogram => Some(crate::parse::BUCKET_LABEL),
            MetricType::Summary => Some(crate::parse::QUANTILE_LABEL),
            _ => None,
        };
        // An escaped label name is never `le` or `quantile`, and a value with an escape is not
        // a float, so the raw bytes are enough to find and normalize the value. A value with an
        // escape stays escaped so it is measured unescaped.
        let normalized = float_label.and_then(|label| {
            let index = label_spans
                .iter()
                .position(|span| &full_input[span.name_start..span.name_end] == label.as_bytes())?;
            let span = &label_spans[index];
            let raw = std::str::from_utf8(&full_input[span.val_start..span.val_end])
                .ok()
                .filter(|raw| !raw.contains('\\'))?;
            Some((
                index,
                normalize_float_label(metric_type, label, std::borrow::Cow::Borrowed(raw)),
            ))
        });
        let labels = label_spans.iter().enumerate().map(|(index, span)| {
            let value = match &normalized {
                Some((normalized_index, value)) if *normalized_index == index => {
                    Text::plain(value.as_bytes())
                }
                _ => Text::escaped(&full_input[span.val_start..span.val_end]),
            };
            (
                Text::escaped(&full_input[span.name_start..span.name_end]),
                value,
            )
        });
        opts.label_limits.check(
            Text::escaped(raw_name),
            labels,
            None,
            &mut self.unescape_buf,
        )?;
        Ok(())
    }

    /// Checks each flat series Go explodes the current composite value into, in Go's order,
    /// against [`DecodeOptions::label_limits`].
    fn check_composite_label_limits(
        &mut self,
        parser: &ActiveParser<'_>,
        opts: &DecodeOptions,
    ) -> Result<(), DecodeError> {
        let ActiveParser::OpenMetrics2(om2) = parser else {
            unreachable!("only OpenMetrics 2.0 lines have composite values")
        };
        let labels = om2
            .composite_line_labels()
            .map(|(name, value)| (Text::plain(name.as_bytes()), Text::plain(value.as_bytes())));
        let limits = &opts.label_limits;
        let scan = limits.scan(labels.clone(), &mut self.unescape_buf);
        for (name, injected) in om2.composite_series() {
            limits.check_scanned(
                Text::plain(name.as_bytes()),
                labels.clone(),
                scan,
                injected,
                &mut self.unescape_buf,
            )?;
        }
        Ok(())
    }

    #[inline]
    fn ingest_series_entry<const TRACKED: bool>(
        &mut self,
        parser: &mut ActiveParser<'_>,
        role: SeriesRole,
        tracker: &mut Option<&mut StalenessTracker>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
    ) -> Result<(), DecodeError> {
        match role {
            SeriesRole::Scalar => {
                self.append_scalar_series::<TRACKED>(parser, tracker, opts, default_ts_ns)
            }
            SeriesRole::HistogramBucket
            | SeriesRole::HistogramSum
            | SeriesRole::HistogramCount
            | SeriesRole::SummaryQuantile
            | SeriesRole::SummarySum
            | SeriesRole::SummaryCount => self.append_assembled_series(parser, role, default_ts_ns),
        }
    }

    #[inline]
    fn append_scalar_series<const TRACKED: bool>(
        &mut self,
        parser: &mut ActiveParser<'_>,
        tracker: &mut Option<&mut StalenessTracker>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
    ) -> Result<(), DecodeError> {
        let start_ts_ms = if self.current_family.metric_type == MetricType::Counter {
            parser.start_timestamp()
        } else {
            None
        };
        let (_, label_spans, full_input, sample_ts_ms, value) = parser.raw_series_parts();

        // Always validate series labels first so duplicate/reserved labels are caught even when a
        // translation policy drops the metric family.
        let is_dropped = self.current_family.metric_type == MetricType::Unknown
            && opts.untyped_policy == UntypedPolicy::Drop;
        if is_dropped {
            self.check_uninterned_labels(label_spans, full_input, true)?;
            self.current_family.has_samples = true;
            return Ok(());
        }

        let dp_index = self.num_dp.base.len();
        let dp_id = u32::try_from(dp_index).map_err(|_| DecodeError::CapacityOverflow {
            table: "NumberDataPoints",
            count: dp_index + 1,
        })?;

        self.extract_series_labels_into_temp(label_spans, full_input, None)?;
        self.num_dp.attrs.extend_for_parent(dp_id, &self.temp_attrs);

        let is_stale = is_stale_nan(value);
        let mut exemplar = 0;
        while !is_stale
            && let Some((ex_val, ex_ts_ms, ex_spans)) = parser.raw_exemplar_parts(exemplar)
        {
            self.append_exemplar(
                ExemplarRows::Number,
                dp_id,
                ex_val,
                ex_ts_ms,
                ex_spans,
                full_input,
                default_ts_ns,
            )?;
            exemplar += 1;
        }

        let parent_id = self
            .current_family
            .emit_into_batch(&mut self.metrics, opts)?;
        let start_ts_ns = start_ts_ms.and_then(|ms| ms.checked_mul(1_000_000));
        let resolved_ts_ns = match sample_ts_ms {
            Some(ms) => Some(ms_to_ns(ms)?),
            None => default_ts_ns,
        };
        if !is_stale {
            self.num_dp
                .base
                .push(parent_id, start_ts_ns, resolved_ts_ns);
            self.num_dp.values.push_value(value);
        } else {
            self.num_dp.base.push_with_flags(
                parent_id,
                start_ts_ns,
                resolved_ts_ns,
                DATA_POINT_FLAG_NO_RECORDED_VALUE,
            );
            self.num_dp.values.push_null(dp_index);
        }

        if TRACKED && let Some(tr) = tracker.as_deref_mut() {
            if sample_ts_ms.is_none() || opts.track_timestamps_staleness {
                tr.record_series(
                    &mut self.current_family,
                    DpKind::Number,
                    &self.temp_attrs,
                    &self.key_interner,
                    &self.val_interner,
                    is_stale,
                )?;
            } else {
                tr.sync_existing_family(&mut self.current_family)?;
            }
        }
        Ok(())
    }

    fn append_assembled_series(
        &mut self,
        parser: &mut ActiveParser<'_>,
        role: SeriesRole,
        default_ts_ns: Option<i64>,
    ) -> Result<(), DecodeError> {
        let special_label = match role {
            SeriesRole::HistogramBucket => Some(b"le" as &[u8]),
            SeriesRole::SummaryQuantile => Some(b"quantile" as &[u8]),
            _ => None,
        };
        let (sample_ts_ms, value, special_bound) = {
            let (_, label_spans, full_input, sample_ts_ms, value) = parser.raw_series_parts();
            let bound =
                self.extract_series_labels_into_temp(label_spans, full_input, special_label)?;
            (sample_ts_ms, value, bound)
        };

        let group_idx = self.assembly.find_or_create_group(&self.temp_attrs);
        let sample_ts_ns = match sample_ts_ms {
            Some(ms) => Some(ms_to_ns(ms)?),
            None => None,
        };
        let om_start_ts_ns = if !self.assembly.groups[group_idx].start_ts_checked {
            self.assembly.groups[group_idx].start_ts_checked = true;
            if parser.is_openmetrics() {
                parser
                    .start_timestamp()
                    .and_then(|ms| ms.checked_mul(1_000_000))
            } else {
                None
            }
        } else {
            None
        };

        let group = &mut self.assembly.groups[group_idx];
        if group.ts_ns.is_none() && sample_ts_ns.is_some() {
            group.ts_ns = sample_ts_ns;
        }
        if group.start_ts_ns.is_none() && om_start_ts_ns.is_some() {
            group.start_ts_ns = om_start_ts_ns;
        }
        if is_stale_nan(value) {
            group.is_stale = true;
        }

        match role {
            SeriesRole::HistogramBucket | SeriesRole::SummaryQuantile => {
                if let Some(bound) = special_bound
                    && (bound.is_finite()
                        || (role == SeriesRole::HistogramBucket && bound == f64::INFINITY))
                {
                    self.assembly.push_point(group_idx, bound, value);
                }
            }
            SeriesRole::HistogramSum | SeriesRole::SummarySum => {
                group.sum = Some(value);
            }
            SeriesRole::HistogramCount | SeriesRole::SummaryCount => {
                group.count = Some(f64_to_u64_count(value));
            }
            SeriesRole::Scalar => {}
        }

        if !self.assembly.groups[group_idx].is_stale
            && matches!(
                self.current_family.metric_type,
                MetricType::Histogram | MetricType::GaugeHistogram
            )
            && let Some((ex_val, ex_ts_ms, ex_spans)) = parser.raw_exemplar_parts(0)
        {
            let full_input = parser.raw_series_parts().2;
            self.stage_pending_histogram_exemplar(
                group_idx,
                ex_val,
                ex_ts_ms,
                ex_spans,
                full_input,
                default_ts_ns,
            )?;
        }

        Ok(())
    }

    /// Ingests the classic histogram or summary value of an OpenMetrics 2.0 line as one data-point
    /// group. Go explodes the value into `_count`, `_sum`, and `_bucket` or quantile series,
    /// which `append_assembled_series` would group back into the same point, so this reads the
    /// labels of the line once instead of once per series.
    ///
    /// When the line does not fit the batch, the batch is finished first and returned after the
    /// line is staged into the next one, so the parser never has to replay the line.
    ///
    /// Kept out of line so it does not change how the text loop is inlined for other formats.
    #[inline(never)]
    fn ingest_composite<const CHUNKED: bool, const TRACKED: bool>(
        &mut self,
        parser: &mut ActiveParser<'_>,
        tracker: &mut Option<&mut StalenessTracker>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
        max_data_points: usize,
    ) -> Result<Option<OtapMetricRecords>, DecodeError> {
        let split = CHUNKED
            && if self.assembly.is_empty() {
                self.total_data_points() >= max_data_points
                    || (self.current_family.batch_id.is_none()
                        && self.metrics.len() >= MAX_METRICS_PER_BATCH)
            } else {
                self.batch_data_points() >= max_data_points
                    && !self.series_matches_staged_group(parser, SeriesRole::HistogramCount)
            };
        let start_ts_ns = parser
            .start_timestamp()
            .and_then(|ms| ms.checked_mul(1_000_000));
        let ActiveParser::OpenMetrics2(om2) = parser else {
            unreachable!("only OpenMetrics 2.0 lines have composite values")
        };
        let (_, label_spans, full_input, sample_ts_ms, _) = om2.raw_series_parts();
        let Some((count, sum, bounds)) = om2.raw_composite() else {
            unreachable!("begin_composite checked the composite value")
        };
        let histogram = matches!(
            self.current_family.metric_type,
            MetricType::Histogram | MetricType::GaugeHistogram
        );
        // Like the flat series Go explodes the value into, which carry the line's labels and
        // their own bound label.
        let bound_label: &[u8] = if histogram { b"le" } else { b"quantile" };
        if bounds.len() > 0 {
            for span in label_spans {
                let raw_name = &full_input[span.name_start..span.name_end];
                if unescape_bytes_into(raw_name, true, &mut self.unescape_buf) == bound_label {
                    return Err(DecodeError::DuplicateLabel {
                        metric: self.current_family.name_string(),
                        label: String::from_utf8_lossy(bound_label).into_owned(),
                    });
                }
            }
        }
        let sample_ts_ns = match sample_ts_ms {
            Some(ms) => Some(ms_to_ns(ms)?),
            None => None,
        };

        let batch = if split {
            self.flush_pending_family::<TRACKED>(tracker, opts, default_ts_ns)?;
            let batch = self.finish_batches(default_ts_ns.is_some())?;
            self.reset_batch_for_mode::<TRACKED>(tracker);
            Some(batch)
        } else {
            None
        };
        self.extract_series_labels_into_temp(label_spans, full_input, None)?;

        // The parser stores Go's normal NaN bits, so a composite value is never a stale marker.
        let group_idx = self.assembly.find_or_create_group(&self.temp_attrs);
        let group = &mut self.assembly.groups[group_idx];
        group.ts_ns = group.ts_ns.or(sample_ts_ns);
        group.start_ts_ns = group.start_ts_ns.or(start_ts_ns);
        group.count = Some(f64_to_u64_count(count));
        group.sum = Some(sum);
        for (bound, value) in bounds {
            if let Some(bound) = parse_go_float(bound)
                && (bound.is_finite() || (histogram && bound == f64::INFINITY))
            {
                self.assembly.push_point(group_idx, bound, value);
            }
        }

        let mut exemplar = 0;
        while histogram && let Some((ex_val, ex_ts_ms, ex_spans)) = om2.raw_exemplar_parts(exemplar)
        {
            self.stage_pending_histogram_exemplar(
                group_idx,
                ex_val,
                Some(ex_ts_ms),
                ex_spans,
                full_input,
                default_ts_ns,
            )?;
            exemplar += 1;
        }
        Ok(batch)
    }

    /// Appends an OpenMetrics 2.0 native histogram like the protobuf loop does: an integer
    /// histogram becomes an exponential point, and a float histogram is dropped. The parser
    /// accepts only exponential schemas, runs Go's `Validate`, and stores Go's normal NaN bits,
    /// so the histogram is never NHCB, invalid, or a stale marker.
    ///
    /// Like a composite value, a point that does not fit is staged into the next batch after
    /// the current one is finished, and the function is kept out of line.
    #[inline(never)]
    fn ingest_native_histogram<const CHUNKED: bool, const TRACKED: bool>(
        &mut self,
        parser: &mut ActiveParser<'_>,
        tracker: &mut Option<&mut StalenessTracker>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
        max_data_points: usize,
    ) -> Result<Option<OtapMetricRecords>, DecodeError> {
        let start_ts_ns = parser
            .start_timestamp()
            .and_then(|ms| ms.checked_mul(1_000_000));
        let ActiveParser::OpenMetrics2(om2) = parser else {
            unreachable!("only OpenMetrics 2.0 lines have native histogram values")
        };
        let (_, label_spans, full_input, sample_ts_ms, _) = om2.raw_series_parts();
        let view = NativeView::new(om2.histogram().2)
            .map_err(|reason| invalid_histogram(&self.current_family, reason))?;
        if view.is_float {
            // Labels are still checked, like for points of dropped untyped families.
            self.check_uninterned_labels(label_spans, full_input, true)?;
            self.current_family.has_samples = true;
            return Ok(None);
        }

        // A classic point staged in the same family also writes its row when the family is
        // flushed, so both rows must fit the batch. Classic rows are written only by that flush,
        // so a staged point always means one more row.
        let new_rows = usize::from(self.current_family.exp_batch_id.is_none())
            + usize::from(!self.assembly.is_empty());
        let split = CHUNKED
            && (self.batch_data_points() >= max_data_points
                || self.metrics.len() + new_rows > MAX_METRICS_PER_BATCH);
        let batch = if split {
            self.flush_pending_family::<TRACKED>(tracker, opts, default_ts_ns)?;
            let batch = self.finish_batches(default_ts_ns.is_some())?;
            self.reset_batch_for_mode::<TRACKED>(tracker);
            Some(batch)
        } else {
            None
        };

        let dp_index = self.exp_hist_dp.base.len();
        let dp_id = u32::try_from(dp_index).map_err(|_| DecodeError::CapacityOverflow {
            table: "ExpHistogramDataPoints",
            count: dp_index + 1,
        })?;
        self.extract_series_labels_into_temp(label_spans, full_input, None)?;
        push_exponential(&mut self.exp_hist_dp, &view, &self.current_family)?;
        let parent_id = self
            .current_family
            .emit_exp_histogram_into_batch(&mut self.metrics, opts)?;
        let ts_ns = match sample_ts_ms {
            Some(ms) => Some(ms_to_ns(ms)?),
            None => default_ts_ns,
        };
        self.exp_hist_dp
            .attrs
            .extend_for_parent(dp_id, &self.temp_attrs);
        self.exp_hist_dp.base.push(parent_id, start_ts_ns, ts_ns);
        let mut exemplar = 0;
        while let Some((ex_val, ex_ts_ms, ex_spans)) = om2.raw_exemplar_parts(exemplar) {
            self.append_exemplar(
                ExemplarRows::ExpHistogram,
                dp_id,
                ex_val,
                Some(ex_ts_ms),
                ex_spans,
                full_input,
                default_ts_ns,
            )?;
            exemplar += 1;
        }

        if TRACKED && let Some(tr) = tracker.as_deref_mut() {
            if sample_ts_ms.is_none() || opts.track_timestamps_staleness {
                tr.record_series(
                    &mut self.current_family,
                    DpKind::ExpHistogram,
                    &self.temp_attrs,
                    &self.key_interner,
                    &self.val_interner,
                    false,
                )?;
            } else {
                tr.sync_existing_family(&mut self.current_family)?;
            }
        }
        Ok(batch)
    }

    /// Checks whether the current assembled series line belongs to a data-point group already
    /// staged in `self.assembly` without interning new keys or values into the active batch.
    fn series_matches_staged_group(&mut self, parser: &ActiveParser<'_>, role: SeriesRole) -> bool {
        let special_label = match role {
            SeriesRole::HistogramBucket => Some(b"le" as &[u8]),
            SeriesRole::SummaryQuantile => Some(b"quantile" as &[u8]),
            _ => None,
        };
        let (_, label_spans, full_input, _, _) = parser.raw_series_parts();
        self.temp_attrs.clear();

        let mut prev_key_id: Option<u32> = None;
        let mut sorted_by_key_id = true;

        for span in label_spans {
            let raw_key = &full_input[span.name_start..span.name_end];
            let raw_val = &full_input[span.val_start..span.val_end];

            if let Some(target_key) = special_label {
                let key = unescape_bytes_into(raw_key, true, &mut self.unescape_buf);
                if key == target_key {
                    continue;
                }
            }
            if raw_val.is_empty() {
                continue;
            }

            let key_bytes = unescape_bytes_into(raw_key, true, &mut self.unescape_buf);
            let Some(key_id) = self.key_interner.lookup(key_bytes) else {
                return false;
            };
            let val_bytes = unescape_bytes_into(raw_val, true, &mut self.unescape_buf);
            let Some(val_id) = self.val_interner.lookup(val_bytes) else {
                return false;
            };

            if let Some(prev) = prev_key_id
                && key_id <= prev
            {
                sorted_by_key_id = false;
            }
            prev_key_id = Some(key_id);
            self.temp_attrs.push((key_id, val_id));
        }

        if !sorted_by_key_id {
            self.temp_attrs.sort_unstable_by_key(|&(k, _)| k);
        }
        self.assembly.contains_group(&self.temp_attrs)
    }

    #[inline]
    fn extract_series_labels_into_temp(
        &mut self,
        label_spans: &[LabelSpan],
        full_input: &[u8],
        special_label: Option<&[u8]>,
    ) -> Result<Option<f64>, DecodeError> {
        self.temp_attrs.clear();
        if label_spans.is_empty() {
            return Ok(None);
        }

        let mut prev_key_id: Option<u32> = None;
        let mut sorted_by_key_id = true;
        let mut seen_special = false;
        let mut special_val: Option<f64> = None;
        let mut has_empty_value = false;

        for span in label_spans {
            let raw_key = &full_input[span.name_start..span.name_end];
            let raw_val = &full_input[span.val_start..span.val_end];

            if let Some(target_key) = special_label {
                let key = unescape_bytes_into(raw_key, true, &mut self.unescape_buf);
                if key == target_key {
                    if seen_special {
                        return Err(DecodeError::DuplicateLabel {
                            metric: self.current_family.name_string(),
                            label: String::from_utf8_lossy(target_key).into_owned(),
                        });
                    }
                    seen_special = true;
                    if !raw_val.is_empty() {
                        let val = unescape_bytes_into(raw_val, true, &mut self.unescape_buf);
                        special_val = std::str::from_utf8(val).ok().and_then(parse_go_float);
                    }
                    continue;
                }
            }

            // Prometheus treats `label=""` as an absent label (`labels.Builder` deletes empty
            // values). Its name is checked after the loop, so unused keys and `""` never enter
            // the OTAP attribute dictionaries.
            if raw_val.is_empty() {
                has_empty_value = true;
                continue;
            }

            let (key_id, val_id) = self.intern_attr_pair(
                raw_key,
                raw_val,
                true,
                &mut prev_key_id,
                &mut sorted_by_key_id,
                "DpAttrs.key",
                "DpAttrs.str",
            )?;
            self.temp_attrs.push((key_id, val_id));
        }

        if !sorted_by_key_id {
            Self::sort_and_check_duplicates(
                &mut self.temp_attrs,
                &self.key_interner,
                &self.current_family,
            )?;
        }
        if has_empty_value {
            self.check_uninterned_labels(label_spans, full_input, true)?;
        }

        Ok(special_val)
    }

    /// Appends an exemplar of data point `dp_id` to the number or exponential histogram rows.
    #[allow(clippy::too_many_arguments)]
    fn append_exemplar(
        &mut self,
        rows: ExemplarRows,
        dp_id: u32,
        ex_val: f64,
        ex_ts_ms: Option<i64>,
        ex_spans: &[LabelSpan],
        full_input: &[u8],
        default_ts_ns: Option<i64>,
    ) -> Result<(), DecodeError> {
        let ex_id = match rows {
            ExemplarRows::Number => self.num_dp.exemplars.next_id("NumberDpExemplars")?,
            ExemplarRows::ExpHistogram => self
                .exp_hist_dp
                .exemplars
                .next_id("ExpHistogramDpExemplars")?,
            ExemplarRows::Staged => unreachable!("stage_pending_histogram_exemplar stages them"),
        };
        let ts_ns = match ex_ts_ms {
            Some(ms) => ms_to_ns(ms)?,
            None => default_ts_ns.unwrap_or(0),
        };
        let (span_id, trace_id) =
            self.extract_exemplar_labels(ex_id, ex_spans, full_input, rows)?;
        let exemplars = match rows {
            ExemplarRows::Number => &mut self.num_dp.exemplars,
            ExemplarRows::ExpHistogram => &mut self.exp_hist_dp.exemplars,
            ExemplarRows::Staged => unreachable!("stage_pending_histogram_exemplar stages them"),
        };
        exemplars.push_row(dp_id, ts_ns, ex_val, span_id, trace_id);
        Ok(())
    }

    fn stage_pending_histogram_exemplar(
        &mut self,
        group_idx: usize,
        ex_val: f64,
        ex_ts_ms: Option<i64>,
        ex_spans: &[LabelSpan],
        full_input: &[u8],
        default_ts_ns: Option<i64>,
    ) -> Result<(), DecodeError> {
        let ts_ns = match ex_ts_ms {
            Some(ms) => ms_to_ns(ms)?,
            None => default_ts_ns.unwrap_or(0),
        };
        let attr_start = self.assembly.exemplar_attrs.len() as u32;
        let ids = self.extract_exemplar_labels(0, ex_spans, full_input, ExemplarRows::Staged)?;
        let attr_len = (self.assembly.exemplar_attrs.len() as u32) - attr_start;
        self.assembly
            .push_exemplar(group_idx, ts_ns, ex_val, ids, attr_start, attr_len);
        Ok(())
    }

    fn extract_exemplar_labels(
        &mut self,
        ex_id: u32,
        ex_spans: &[LabelSpan],
        full_input: &[u8],
        rows: ExemplarRows,
    ) -> Result<SpanAndTraceId, DecodeError> {
        let mut span_id: Option<[u8; 8]> = None;
        let mut trace_id: Option<[u8; 16]> = None;
        let mut seen_span_id = false;
        let mut seen_trace_id = false;

        let attr_start = match rows {
            ExemplarRows::Number => self.num_dp.exemplars.attrs.len(),
            ExemplarRows::ExpHistogram => self.exp_hist_dp.exemplars.attrs.len(),
            ExemplarRows::Staged => self.assembly.exemplar_attrs.len(),
        };
        let mut prev_key_id: Option<u32> = None;
        let mut sorted_by_key_id = true;
        let mut has_empty_value = false;

        for span in ex_spans {
            let raw_key = &full_input[span.name_start..span.name_end];
            let raw_val = &full_input[span.val_start..span.val_end];

            if raw_val.is_empty() {
                has_empty_value = true;
                continue;
            }

            let key = unescape_bytes_into(raw_key, true, &mut self.unescape_buf);
            if key == b"span_id" {
                if seen_span_id {
                    return Err(DecodeError::DuplicateLabel {
                        metric: self.current_family.name_string(),
                        label: "span_id".to_owned(),
                    });
                }
                seen_span_id = true;
                let val = unescape_bytes_into(raw_val, true, &mut self.unescape_buf);
                if let Some(parsed) = parse_hex_array::<8>(val) {
                    span_id = Some(parsed);
                    continue;
                }
            } else if key == b"trace_id" {
                if seen_trace_id {
                    return Err(DecodeError::DuplicateLabel {
                        metric: self.current_family.name_string(),
                        label: "trace_id".to_owned(),
                    });
                }
                seen_trace_id = true;
                let val = unescape_bytes_into(raw_val, true, &mut self.unescape_buf);
                if let Some(parsed) = parse_hex_array::<16>(val) {
                    trace_id = Some(parsed);
                    continue;
                }
            }

            let (key_id, val_id) = self.intern_attr_pair(
                raw_key,
                raw_val,
                false,
                &mut prev_key_id,
                &mut sorted_by_key_id,
                "ExemplarAttrs.key",
                "ExemplarAttrs.str",
            )?;

            match rows {
                ExemplarRows::Number => self.num_dp.exemplars.attrs.push(ex_id, key_id, val_id),
                ExemplarRows::ExpHistogram => {
                    self.exp_hist_dp.exemplars.attrs.push(ex_id, key_id, val_id);
                }
                ExemplarRows::Staged => self.assembly.exemplar_attrs.push((key_id, val_id)),
            }
        }

        if !sorted_by_key_id {
            let slice = match rows {
                ExemplarRows::Number => &mut self.num_dp.exemplars.attrs.pairs[attr_start..],
                ExemplarRows::ExpHistogram => {
                    &mut self.exp_hist_dp.exemplars.attrs.pairs[attr_start..]
                }
                ExemplarRows::Staged => &mut self.assembly.exemplar_attrs[attr_start..],
            };
            Self::sort_and_check_duplicates(slice, &self.key_interner, &self.current_family)?;
        }
        if has_empty_value {
            self.check_uninterned_labels(ex_spans, full_input, false)?;
        }

        Ok((span_id, trace_id))
    }

    #[inline]
    #[allow(clippy::too_many_arguments)]
    fn intern_attr_pair(
        &mut self,
        raw_key: &[u8],
        raw_val: &[u8],
        reject_metric_name: bool,
        prev_key_id: &mut Option<u32>,
        sorted_by_key_id: &mut bool,
        key_table: &'static str,
        val_table: &'static str,
    ) -> Result<(u32, u32), DecodeError> {
        let key = unescape_bytes_into(raw_key, true, &mut self.unescape_buf);
        let key_id = Self::intern_key(
            &mut self.key_interner,
            &self.current_family,
            key,
            reject_metric_name,
            prev_key_id,
            sorted_by_key_id,
            key_table,
        )?;
        let val = unescape_bytes_into(raw_val, true, &mut self.unescape_buf);
        let val_id = Self::intern_val(&mut self.val_interner, val, val_table)?;
        Ok((key_id, val_id))
    }

    /// Interns an unescaped label name, rejects `__name__` when `reject_metric_name` is set,
    /// and tracks whether the names arrive sorted by key ID, with adjacent duplicates rejected.
    #[inline]
    fn intern_key(
        key_interner: &mut StringInterner,
        current_family: &CurrentFamily,
        key: &[u8],
        reject_metric_name: bool,
        prev_key_id: &mut Option<u32>,
        sorted_by_key_id: &mut bool,
        key_table: &'static str,
    ) -> Result<u32, DecodeError> {
        if reject_metric_name && key == METRIC_NAME_LABEL.as_bytes() {
            return Err(DecodeError::DuplicateLabel {
                metric: current_family.name_string(),
                label: METRIC_NAME_LABEL.to_owned(),
            });
        }
        let key_id = key_interner
            .intern(key)
            .ok_or_else(|| DecodeError::CapacityOverflow {
                table: key_table,
                count: key_interner.len(),
            })?;

        if let Some(prev) = *prev_key_id
            && key_id <= prev
        {
            if key_id == prev {
                return Err(DecodeError::DuplicateLabel {
                    metric: current_family.name_string(),
                    label: key_interner.get(key_id).to_owned(),
                });
            }
            *sorted_by_key_id = false;
        }
        *prev_key_id = Some(key_id);
        Ok(key_id)
    }

    #[inline]
    fn intern_val(
        val_interner: &mut StringInterner,
        val: &[u8],
        val_table: &'static str,
    ) -> Result<u32, DecodeError> {
        val_interner
            .intern(val)
            .ok_or_else(|| DecodeError::CapacityOverflow {
                table: val_table,
                count: val_interner.len(),
            })
    }

    #[cold]
    fn sort_and_check_duplicates(
        slice: &mut [(u32, u32)],
        key_interner: &StringInterner,
        current_family: &CurrentFamily,
    ) -> Result<(), DecodeError> {
        slice.sort_unstable_by_key(|&(k, _)| k);
        for window in slice.windows(2) {
            if window[0].0 == window[1].0 {
                return Err(DecodeError::DuplicateLabel {
                    metric: current_family.name_string(),
                    label: key_interner.get(window[0].0).to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Checks the names of labels that are not interned. A label fails if another label has the
    /// same name, or if it is `__name__` and `reject_metric_name` is set. The names are unescaped
    /// into scratch and sorted, so a long label list takes O(L log L), not O(L^2).
    #[cold]
    fn check_uninterned_labels(
        &mut self,
        label_spans: &[LabelSpan],
        full_input: &[u8],
        reject_metric_name: bool,
    ) -> Result<(), DecodeError> {
        let names = &mut self.scratch.bytes;
        let order = &mut self.scratch.label_names;
        names.clear();
        order.clear();
        for span in label_spans {
            let raw_key = &full_input[span.name_start..span.name_end];
            let start = names.len();
            names.extend_from_slice(unescape_bytes_into(raw_key, true, &mut self.unescape_buf));
            order.push((start, names.len()));
        }
        order.sort_unstable_by(|a, b| names[a.0..a.1].cmp(&names[b.0..b.1]));
        let mut previous = None;
        for &(start, end) in order.iter() {
            let name = &names[start..end];
            if (reject_metric_name && name == METRIC_NAME_LABEL.as_bytes())
                || previous == Some(name)
            {
                return Err(DecodeError::DuplicateLabel {
                    metric: self.current_family.name_string(),
                    label: String::from_utf8_lossy(name).into_owned(),
                });
            }
            previous = Some(name);
        }
        Ok(())
    }

    fn finish_batches(&mut self, has_default_ts: bool) -> Result<OtapMetricRecords, DecodeError> {
        if self.metrics.is_empty() {
            return Ok(OtapMetricRecords::default());
        }

        let univariate_metrics = Some(self.metrics.build_univariate_metrics(&mut self.scratch)?);
        let number_data_points = self.num_dp.build_batch(has_default_ts, &mut self.scratch)?;
        let summary_data_points = self.sum_dp.build_batch(has_default_ts, &mut self.scratch)?;
        let histogram_data_points = self
            .hist_dp
            .build_batch(has_default_ts, &mut self.scratch)?;
        let exp_histogram_data_points = self
            .exp_hist_dp
            .build_batch(has_default_ts, &mut self.scratch)?;

        let any_dp_attrs = !self.num_dp.attrs.is_empty()
            || !self.sum_dp.attrs.is_empty()
            || !self.hist_dp.attrs.is_empty()
            || !self.exp_hist_dp.attrs.is_empty()
            || !self.num_dp.exemplars.attrs.is_empty()
            || !self.hist_dp.exemplars.attrs.is_empty()
            || !self.exp_hist_dp.exemplars.attrs.is_empty();

        let enc = AttrEncoding::new(&self.key_interner, &self.val_interner, any_dp_attrs);
        let number_dp_attrs = self.num_dp.attrs.build_batch(&enc, &mut self.scratch)?;
        let summary_dp_attrs = self.sum_dp.attrs.build_batch(&enc, &mut self.scratch)?;
        let histogram_dp_attrs = self.hist_dp.attrs.build_batch(&enc, &mut self.scratch)?;
        let exp_histogram_dp_attrs = self
            .exp_hist_dp
            .attrs
            .build_batch(&enc, &mut self.scratch)?;

        let number_dp_exemplars = self.num_dp.exemplars.build_batch(&mut self.scratch)?;
        let histogram_dp_exemplars = self.hist_dp.exemplars.build_batch(&mut self.scratch)?;
        let exp_histogram_dp_exemplars =
            self.exp_hist_dp.exemplars.build_batch(&mut self.scratch)?;

        let number_dp_exemplar_attrs = self
            .num_dp
            .exemplars
            .attrs
            .build_batch(&enc, &mut self.scratch)?;
        let histogram_dp_exemplar_attrs = self
            .hist_dp
            .exemplars
            .attrs
            .build_batch(&enc, &mut self.scratch)?;
        let exp_histogram_dp_exemplar_attrs = self
            .exp_hist_dp
            .exemplars
            .attrs
            .build_batch(&enc, &mut self.scratch)?;

        let metric_attrs = Some(self.metrics.build_metric_attrs(&mut self.scratch)?);

        Ok(OtapMetricRecords {
            univariate_metrics,
            metric_attrs,
            number_data_points,
            summary_data_points,
            histogram_data_points,
            exp_histogram_data_points,
            number_dp_attrs,
            summary_dp_attrs,
            histogram_dp_attrs,
            exp_histogram_dp_attrs,
            number_dp_exemplars,
            histogram_dp_exemplars,
            exp_histogram_dp_exemplars,
            number_dp_exemplar_attrs,
            histogram_dp_exemplar_attrs,
            exp_histogram_dp_exemplar_attrs,
        })
    }
}

/// Lending-style streaming iterator yielding bounded, non-empty [`OtapMetricRecords`] chunks from
/// a single exposition scrape.
///
/// Created by [`ArrowDecoder::decode_stream`]. Each `next()` call advances the underlying parser
/// until [`DecodeOptions::max_data_points_per_batch`], OTAP's 65,536-metric `u16` batch limit, or
/// end-of-input is reached, then finalizes a batch and clears per-batch staging buffers so peak
/// decoder scratch memory stays proportional to one chunk.
#[must_use = "iterators are lazy and do nothing unless consumed"]
pub struct DecodeStream<'dec, 'input> {
    decoder: &'dec mut ArrowDecoder,
    input: &'input [u8],
    cursor: DecodeCursor,
    tracker: Option<&'dec mut StalenessTracker>,
    init_err: Option<DecodeError>,
}

impl std::fmt::Debug for DecodeStream<'_, '_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecodeStream")
            .field("opts", &self.cursor.opts)
            .field("pos", &self.pos())
            .field("pending_series", &self.cursor.pending_series)
            .field("done", &self.cursor.done)
            .finish_non_exhaustive()
    }
}

impl DecodeStream<'_, '_> {
    /// Returns the current byte offset of the parser cursor in `input` (`0..=input.len()`).
    #[must_use]
    pub const fn pos(&self) -> usize {
        self.cursor.pos()
    }

    /// Advances parsing and metric family assembly until a chunk is ready
    /// ([`DecodeStep::Batch`]), end-of-input is reached ([`DecodeStep::Done`]), or `budget` is
    /// exhausted at an `Entry` boundary ([`DecodeStep::Pending`]).
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if `format` is unsupported, the exposition payload fails syntax or
    /// UTF-8 validation, duplicate or late metadata lines are encountered within a contiguous
    /// family, duplicate label names appear on a sample, or an OTAP table exceeds its integer ID
    /// width.
    pub fn step(&mut self, budget: DecodeBudget) -> Result<DecodeStep, DecodeError> {
        if self.cursor.done {
            return Ok(DecodeStep::Done);
        }
        if let Some(err) = self.init_err.take() {
            self.cursor.done = true;
            if let Some(tr) = self.tracker.as_deref_mut() {
                tr.abort_scrape();
            }
            return Err(err);
        }
        if self.tracker.is_some() {
            let mut tracker = self.tracker.as_deref_mut();
            self.decoder.step_cursor::<true, true>(
                &mut self.cursor,
                self.input,
                Some(budget),
                &mut tracker,
            )
        } else {
            let mut tracker = None;
            self.decoder.step_cursor::<true, false>(
                &mut self.cursor,
                self.input,
                Some(budget),
                &mut tracker,
            )
        }
    }

    /// Cooperatively pulls the next non-empty [`OtapMetricRecords`] chunk from the stream,
    /// awaiting `yield_to_runtime()` each time `budget` is exhausted at an `Entry` boundary.
    pub async fn next_cooperative<Y: Future<Output = ()>>(
        &mut self,
        budget: DecodeBudget,
        mut yield_to_runtime: impl FnMut() -> Y,
    ) -> Option<Result<OtapMetricRecords, DecodeError>> {
        loop {
            match self.step(budget) {
                Ok(DecodeStep::Pending) => yield_to_runtime().await,
                Ok(DecodeStep::Batch(batch)) => return Some(Ok(batch)),
                Ok(DecodeStep::Done) => return None,
                Err(err) => return Some(Err(err)),
            }
        }
    }
}

impl Iterator for DecodeStream<'_, '_> {
    type Item = Result<OtapMetricRecords, DecodeError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.cursor.done {
            return None;
        }
        if let Some(err) = self.init_err.take() {
            self.cursor.done = true;
            if let Some(tr) = self.tracker.as_deref_mut() {
                tr.abort_scrape();
            }
            return Some(Err(err));
        }
        let step_res = if self.tracker.is_some() {
            let mut tracker = self.tracker.as_deref_mut();
            self.decoder.step_cursor::<false, true>(
                &mut self.cursor,
                self.input,
                None,
                &mut tracker,
            )
        } else {
            let mut tracker = None;
            self.decoder.step_cursor::<false, false>(
                &mut self.cursor,
                self.input,
                None,
                &mut tracker,
            )
        };
        match step_res {
            Ok(DecodeStep::Batch(batch)) => Some(Ok(batch)),
            Ok(DecodeStep::Done) => None,
            Ok(DecodeStep::Pending) => {
                unreachable!("unbudgeted stream never returns DecodeStep::Pending")
            }
            Err(err) => Some(Err(err)),
        }
    }
}

impl FusedIterator for DecodeStream<'_, '_> {}

impl Drop for DecodeStream<'_, '_> {
    fn drop(&mut self) {
        if let Some(tr) = self.tracker.as_deref_mut() {
            tr.abort_scrape();
        }
        self.decoder.finish_decode(&mut self.cursor);
    }
}
