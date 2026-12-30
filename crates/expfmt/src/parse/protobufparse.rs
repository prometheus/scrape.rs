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

//! Delimited protobuf parser, a port of
//! [`protobufparse.go`](https://github.com/prometheus/prometheus/blob/v0.315.1/model/textparse/protobufparse.go).

use std::borrow::Cow;

use super::float::{FloatBuf, format_openmetrics_float};
use super::protowire as pb;
use super::{
    ByteSpan, CounterResetHint, Entry, Histogram, HistogramRef, LabelsBuffer, METRIC_NAME_LABEL,
    MetricType, ParseError, Parser, QUANTILE_LABEL, Span,
};

/// Go's `histogram.CustomBucketsSchema`.
const CUSTOM_BUCKETS_SCHEMA: i32 = -53;

/// Go's `binary.MaxVarintLen32`, the longest length prefix Go accepts.
const MAX_VARINT_LEN_32: usize = 5;

/// Parser for varint length-delimited `MetricFamily` messages (`FmtProtoDelim`).
///
/// Mirrors Go's `textparse.NewProtobufParser` with NHCB conversion on and type and unit labels
/// turned off. Histograms are only returned as native histograms: a histogram metric without
/// native buckets is converted to a native histogram with custom buckets (NHCB, schema -53),
/// and classic buckets are never returned as series.
///
/// Like Go's `MetricStreamingDecoder`, it decodes one metric at a time, and label names and
/// values borrow from the input.
pub struct ProtobufParser<'a> {
    input: &'a [u8],
    /// Offset of the next length prefix in `input`.
    pos: usize,
    family: pb::MetricFamily,
    /// `family.name`, borrowed from `input`.
    family_name: &'a str,
    /// `family.r#type`, set once the family is checked.
    kind: pb::MetricType,
    /// The current metric, decoded by `next_metric`.
    metric: pb::Metric<'a>,
    /// Index into `family.metrics` of the metric after the current one.
    next_metric_index: usize,
    /// `None` is Go's `EntryInvalid`: the next call decodes the next metric family.
    state: Option<Entry>,
    /// Go's `fieldPos`: -2 is `_count`, -1 is `_sum`, otherwise the quantile index, or the
    /// bucket index while reading native histogram exemplars from buckets.
    field_pos: isize,
    fields_done: bool,
    exemplar_pos: usize,
    exemplar_returned: bool,
    /// Metric name plus the `_count` or `_sum` suffix of the current summary series.
    series_name: String,
    /// The `quantile` label of the current summary series.
    magic_label: Option<(&'static str, FloatBuf)>,
    entry_bytes: Vec<u8>,
    /// Indexes into `label_at`, sorted by label name.
    label_order: Vec<usize>,
    int_histogram: Histogram<u64, i64>,
    float_histogram: Histogram<f64, f64>,
    is_float_histogram: bool,
    /// `(upper_bound, cumulative_count)` of the classic buckets during NHCB conversion.
    nhcb_buckets: Vec<(f64, f64)>,
    /// Skips the series name, sorting labels, and building `entry_bytes` for each series, for
    /// callers that only read the decoded protobuf through the `pub(crate)` accessors. Such
    /// callers read a whole summary from its first series, so the `_sum` and quantile series
    /// are skipped too. An empty `MetricFamily` returns `Entry::Comment`, so such callers can
    /// count it.
    skip_entry_bytes: bool,
}

/// Lifetime-free state of a [`ProtobufParser`], so a decode cursor can keep it across calls
/// without borrowing the input.
///
/// It keeps the family as offsets and drops the decoded metric, which
/// [`ProtobufParser::from_state`] decodes again, and the capacity of the parser's buffers,
/// which a new parser reuses.
pub(crate) struct ProtobufParserState {
    pos: usize,
    family: pb::MetricFamily,
    kind: pb::MetricType,
    /// Empty, kept for its capacity.
    metric: pb::Metric<'static>,
    next_metric_index: usize,
    state: Option<Entry>,
    field_pos: isize,
    fields_done: bool,
    exemplar_pos: usize,
    exemplar_returned: bool,
    series_name: String,
    magic_label: Option<(&'static str, FloatBuf)>,
    entry_bytes: Vec<u8>,
    label_order: Vec<usize>,
    int_histogram: Histogram<u64, i64>,
    float_histogram: Histogram<f64, f64>,
    is_float_histogram: bool,
    nhcb_buckets: Vec<(f64, f64)>,
    skip_entry_bytes: bool,
}

impl Default for ProtobufParserState {
    fn default() -> Self {
        ProtobufParser::new(b"").into_state()
    }
}

impl ProtobufParserState {
    /// Resets the parser to the start of a new input and keeps the scratch capacity.
    pub(crate) fn reset(&mut self, skip_entry_bytes: bool) {
        self.pos = 0;
        self.family.clear();
        self.kind = pb::MetricType::default();
        self.next_metric_index = 0;
        self.state = None;
        self.field_pos = -2;
        self.fields_done = false;
        self.exemplar_pos = 0;
        self.exemplar_returned = false;
        self.series_name.clear();
        self.magic_label = None;
        self.entry_bytes.clear();
        self.label_order.clear();
        self.is_float_histogram = false;
        self.nhcb_buckets.clear();
        self.skip_entry_bytes = skip_entry_bytes;
    }

    /// Heap capacity of the scratch buffers.
    pub(crate) fn retained_memory_bytes(&self) -> usize {
        fn histogram_bytes<C, B>(h: &Histogram<C, B>) -> usize {
            (h.positive_spans.capacity() + h.negative_spans.capacity()) * size_of::<Span>()
                + (h.positive_buckets.capacity() + h.negative_buckets.capacity()) * size_of::<B>()
                + h.custom_values.capacity() * size_of::<f64>()
        }
        self.family.metrics.capacity() * size_of::<ByteSpan>()
            + self.metric.retained_memory_bytes()
            + self.series_name.capacity()
            + self.entry_bytes.capacity()
            + self.label_order.capacity() * size_of::<usize>()
            + histogram_bytes(&self.int_histogram)
            + histogram_bytes(&self.float_histogram)
            + self.nhcb_buckets.capacity() * size_of::<(f64, f64)>()
    }
}

impl<'a> ProtobufParser<'a> {
    /// Creates a parser over `input`.
    pub fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            pos: 0,
            family: pb::MetricFamily::default(),
            family_name: "",
            kind: pb::MetricType::default(),
            metric: pb::Metric::default(),
            next_metric_index: 0,
            state: None,
            field_pos: -2,
            fields_done: false,
            exemplar_pos: 0,
            exemplar_returned: false,
            series_name: String::new(),
            magic_label: None,
            entry_bytes: Vec::new(),
            label_order: Vec::new(),
            int_histogram: Histogram::default(),
            float_histogram: Histogram::default(),
            is_float_histogram: false,
            nhcb_buckets: Vec::new(),
            skip_entry_bytes: false,
        }
    }

    /// Resumes a parser over `input` from `state`. `input` must be the input of the parser
    /// that returned `state`.
    pub(crate) fn from_state(input: &'a [u8], state: ProtobufParserState) -> Self {
        let mut parser = Self {
            input,
            pos: state.pos,
            family: state.family,
            family_name: "",
            kind: state.kind,
            metric: state.metric.recycle(),
            next_metric_index: state.next_metric_index,
            state: state.state,
            field_pos: state.field_pos,
            fields_done: state.fields_done,
            exemplar_pos: state.exemplar_pos,
            exemplar_returned: state.exemplar_returned,
            series_name: state.series_name,
            magic_label: state.magic_label,
            entry_bytes: state.entry_bytes,
            label_order: state.label_order,
            int_histogram: state.int_histogram,
            float_histogram: state.float_histogram,
            is_float_histogram: state.is_float_histogram,
            nhcb_buckets: state.nhcb_buckets,
            skip_entry_bytes: state.skip_entry_bytes,
        };
        if parser.state.is_some() {
            parser.decode_current();
        }
        parser
    }

    /// Returns the lifetime-free state, see [`ProtobufParser::from_state`].
    pub(crate) fn into_state(self) -> ProtobufParserState {
        ProtobufParserState {
            pos: self.pos,
            family: self.family,
            kind: self.kind,
            metric: self.metric.recycle(),
            next_metric_index: self.next_metric_index,
            state: self.state,
            field_pos: self.field_pos,
            fields_done: self.fields_done,
            exemplar_pos: self.exemplar_pos,
            exemplar_returned: self.exemplar_returned,
            series_name: self.series_name,
            magic_label: self.magic_label,
            entry_bytes: self.entry_bytes,
            label_order: self.label_order,
            int_histogram: self.int_histogram,
            float_histogram: self.float_histogram,
            is_float_histogram: self.is_float_histogram,
            nhcb_buckets: self.nhcb_buckets,
            skip_entry_bytes: self.skip_entry_bytes,
        }
    }

    /// Decodes the current metric again after `from_state`, which keeps only the offsets of
    /// the family. It decoded before from the same input, except a metric that failed, which
    /// is left as it was after the error.
    fn decode_current(&mut self) {
        self.family_name = self.input_str(self.family.name);
        let current = self.next_metric_index.checked_sub(1);
        if let Some(&message) = current.and_then(|index| self.family.metrics.get(index)) {
            let _ = self.metric.decode(&self.input[message]);
        }
    }

    /// `input[range]`, which `pb::MetricFamily::decode` checked is UTF-8.
    fn input_str(&self, span: ByteSpan) -> &'a str {
        std::str::from_utf8(&self.input[span]).unwrap_or_default()
    }

    /// The name of the current family.
    pub(crate) fn family_name(&self) -> &'a str {
        self.family_name
    }

    /// The metric of the current series or histogram entry.
    pub(crate) fn current_metric(&self) -> &pb::Metric<'a> {
        &self.metric
    }

    /// The entry the last `next_entry` call returned.
    pub(crate) fn current_entry(&self) -> Option<Entry> {
        self.state
    }

    /// The number of samples Go's scrape loop counts in `scrape_samples_scraped` for the
    /// current metric, with native histogram scraping on, which the decoder always does, and
    /// classic histograms neither kept next to native ones nor converted to NHCB, the scrape
    /// config defaults.
    ///
    /// The decoder reads a summary or histogram as one entry, while Go's parser returns
    /// `_count`, `_sum` and one series per quantile or bucket, up to and including the first
    /// `+Inf` bucket, or a synthetic `+Inf` bucket when there is none. A native histogram is
    /// one sample.
    pub(crate) fn go_sample_count(&self) -> u64 {
        let metric = &self.metric;
        let fields = match self.kind() {
            pb::MetricType::Summary => metric.summary.quantile.len(),
            pb::MetricType::Histogram | pb::MetricType::GaugeHistogram
                if !is_native_histogram(&metric.histogram) =>
            {
                let buckets = &metric.histogram.bucket;
                buckets
                    .iter()
                    .position(|bucket| bucket.upper_bound == f64::INFINITY)
                    .map_or(buckets.len() + 1, |inf| inf + 1)
            }
            _ => return 1,
        };
        2 + fields as u64
    }

    /// Calls `f` with the name suffix and the `le` or `quantile` label of each series Go's
    /// parser returns for the current metric, in Go's order ([`getMagicName`] and
    /// [`getMagicLabel`]). These are the series [`Self::go_sample_count`] counts.
    ///
    /// [`getMagicName`]: https://github.com/prometheus/prometheus/blob/v0.315.1/model/textparse/protobufparse.go#L675-L690
    /// [`getMagicLabel`]: https://github.com/prometheus/prometheus/blob/v0.315.1/model/textparse/protobufparse.go#L694-L720
    #[cfg(feature = "arrow")]
    pub(crate) fn try_for_each_go_series<E>(
        &self,
        mut f: impl FnMut(&'static str, Option<(&'static str, &str)>) -> Result<(), E>,
    ) -> Result<(), E> {
        let metric = &self.metric;
        let (bound_label, suffix) = match self.kind() {
            pb::MetricType::Summary => ("quantile", ""),
            pb::MetricType::Histogram | pb::MetricType::GaugeHistogram
                if !is_native_histogram(&metric.histogram) =>
            {
                ("le", "_bucket")
            }
            _ => return f("", None),
        };
        f("_count", None)?;
        f("_sum", None)?;
        let mut bound = |value: f64| {
            let mut formatted = FloatBuf::default();
            // A FloatBuf fits every f64.
            let _ = format_openmetrics_float(value, &mut formatted);
            f(suffix, Some((bound_label, formatted.as_str())))
        };
        if bound_label == "quantile" {
            return metric
                .summary
                .quantile
                .iter()
                .try_for_each(|quantile| bound(quantile.quantile));
        }
        for bucket in &metric.histogram.bucket {
            bound(bucket.upper_bound)?;
            if bucket.upper_bound == f64::INFINITY {
                return Ok(());
            }
        }
        // Go adds a `+Inf` bucket when there is none.
        bound(f64::INFINITY)
    }

    /// The next exemplar of the current histogram and its labels, without copying them. Same
    /// exemplars as [`Parser::exemplar`].
    pub(crate) fn next_histogram_exemplar(
        &mut self,
    ) -> Option<(pb::Exemplar, &[(&'a str, &'a str)])> {
        if self.state != Some(Entry::Histogram) {
            return None;
        }
        let exemplar = self.histogram_exemplar()?;
        Some((exemplar, exemplar.labels(&self.metric.exemplar_labels)))
    }

    /// Go's `NextMetricFamily`: decodes the family fields and finds its metrics, which
    /// `next_metric` decodes one at a time.
    fn next_metric_family(&mut self) -> Result<bool, ParseError> {
        if self.pos == self.input.len() {
            return Ok(false);
        }
        let (message, len) = self.family_message(self.pos)?;
        self.pos += len;
        self.family.decode(self.input, message)?;
        self.family_name = self.input_str(self.family.name);
        self.next_metric_index = 0;
        Ok(true)
    }

    /// Offsets of the `MetricFamily` message whose length prefix starts at `pos`, and its
    /// length with the prefix.
    fn family_message(&self, pos: usize) -> Result<(ByteSpan, usize), ParseError> {
        let input = self.input;
        let rest = &input[pos..];
        let (varint_len, length) = pb::length_prefix(rest)?;
        if varint_len > MAX_VARINT_LEN_32 {
            return Err(ParseError::InvalidProtobuf("invalid varint".to_owned()));
        }
        let message = usize::try_from(length)
            .ok()
            .and_then(|length| rest.get(varint_len..)?.get(..length))
            .ok_or_else(|| {
                ParseError::InvalidProtobuf(format!(
                    "insufficient length of buffer, expected at least {} bytes, got {} bytes",
                    length.saturating_add(varint_len as u64),
                    rest.len()
                ))
            })?;
        let start = pos + varint_len;
        Ok((
            ByteSpan::new(start, start + message.len()),
            varint_len + message.len(),
        ))
    }

    /// Go's `NextMetric`: decodes the next metric of the family, so a malformed metric only
    /// fails when the parser reaches it. The index moves past the metric before decoding, so
    /// a caller that calls `next_entry` again after an error continues with the next metric.
    fn next_metric(&mut self) -> Result<bool, ParseError> {
        let Some(&message) = self.family.metrics.get(self.next_metric_index) else {
            return Ok(false);
        };
        self.next_metric_index += 1;
        self.metric.decode(&self.input[message])?;
        Ok(true)
    }

    fn kind(&self) -> pb::MetricType {
        self.kind
    }

    fn is_histogram_kind(&self) -> bool {
        matches!(
            self.kind(),
            pb::MetricType::Histogram | pb::MetricType::GaugeHistogram
        )
    }

    fn timestamp(&self) -> Option<i64> {
        // Go treats 0 as unset, because gogo-protobuf has no optional fields.
        Some(self.metric.timestamp_ms).filter(|&millis| millis != 0)
    }

    /// Go's `getMagicName`.
    fn series_suffix(&self) -> &'static str {
        if self.kind() != pb::MetricType::Summary {
            return "";
        }
        match self.field_pos {
            -2 => "_count",
            -1 => "_sum",
            _ => "",
        }
    }

    /// Go's `getMagicLabel`, which also sets `fields_done`.
    fn update_magic_label(&mut self) {
        self.magic_label = self.magic_label_value().map(|(name, value)| {
            let mut formatted = FloatBuf::default();
            // A FloatBuf fits every f64.
            let _ = format_openmetrics_float(value, &mut formatted);
            (name, formatted)
        });
    }

    fn magic_label_value(&mut self) -> Option<(&'static str, f64)> {
        if self.kind() != pb::MetricType::Summary || self.field_pos < 0 {
            return None;
        }
        let pos = self.field_pos as usize;
        let quantiles = &self.metric.summary.quantile;
        let (len, quantile) = (quantiles.len(), quantiles.get(pos).map(|q| q.quantile));
        self.fields_done = quantile.is_none() || pos == len - 1;
        quantile.map(|quantile| (QUANTILE_LABEL, quantile))
    }

    /// Go's `onSeriesOrHistogramUpdate`, plus the parts of Go's `Series` and `Histogram` that
    /// change parser state, so the accessors can take `&self`.
    fn update_series(&mut self) -> Result<(), ParseError> {
        if self.metric.label.iter().any(|(name, _)| name.is_empty()) {
            return Err(ParseError::InvalidProtobuf(
                "invalid label name: empty".to_owned(),
            ));
        }
        if !self.skip_entry_bytes {
            let suffix = self.series_suffix();
            // Only summary `_count` and `_sum` read it, `label_at` borrows the family name
            // otherwise.
            if !suffix.is_empty() {
                self.series_name.clear();
                self.series_name.push_str(self.family_name);
                self.series_name.push_str(suffix);
            }
            if self.kind() == pb::MetricType::Summary
                && self.field_pos == -1
                && self.metric.summary.quantile.is_empty()
            {
                self.fields_done = true;
            }
            self.update_magic_label();
            self.update_entry_bytes();
        }

        if self.is_histogram_kind() {
            self.load_histogram()?;
        }
        Ok(())
    }

    /// Sorts the labels of the current series and builds `entry_bytes` from them.
    fn update_entry_bytes(&mut self) {
        let mut entry_bytes = std::mem::take(&mut self.entry_bytes);
        entry_bytes.clear();
        let mut order = std::mem::take(&mut self.label_order);
        order.clear();
        order.extend(0..self.label_count());
        order.sort_by(|&left, &right| self.label_at(left).0.cmp(self.label_at(right).0));
        for (name, value) in order.iter().map(|&index| self.label_at(index)) {
            let value = value.into_str();
            if name == METRIC_NAME_LABEL {
                entry_bytes.extend_from_slice(value.as_bytes());
                continue;
            }
            entry_bytes.push(0xff);
            entry_bytes.extend_from_slice(name.as_bytes());
            entry_bytes.push(0xff);
            entry_bytes.extend_from_slice(value.as_bytes());
        }
        self.entry_bytes = entry_bytes;
        self.label_order = order;
    }

    /// Labels of the current sample, borrowing the input and parser scratch.
    pub(crate) fn sample_labels(&self) -> impl Iterator<Item = (&str, &str)> {
        self.label_order.iter().map(|&index| {
            let (name, value) = self.label_at(index);
            (name, value.into_str())
        })
    }

    fn label_count(&self) -> usize {
        1 + self.metric.label.len() + usize::from(self.magic_label.is_some())
    }

    /// Label `index` of the current series in Go's insertion order: the metric name, the
    /// protobuf labels, then the `quantile` label.
    fn label_at(&self, index: usize) -> (&'a str, LabelValue<'_, 'a>) {
        let labels = &self.metric.label;
        match index {
            0 if self.series_suffix().is_empty() => {
                (METRIC_NAME_LABEL, LabelValue::Input(self.family_name))
            }
            0 => (METRIC_NAME_LABEL, LabelValue::Parser(&self.series_name)),
            index if index <= labels.len() => {
                let (name, value) = labels[index - 1];
                (name, LabelValue::Input(value))
            }
            _ => self
                .magic_label
                .as_ref()
                .map_or(("", LabelValue::Input("")), |(name, value)| {
                    (*name, LabelValue::Parser(value.as_str()))
                }),
        }
    }

    /// Go's `Histogram`, or Go's `convertToNHCB` for a histogram without native buckets, run
    /// when the parser reaches a histogram.
    fn load_histogram(&mut self) -> Result<(), ParseError> {
        let counter_reset_hint = if self.kind() == pb::MetricType::GaugeHistogram {
            CounterResetHint::Gauge
        } else {
            CounterResetHint::Unknown
        };
        let source = &self.metric.histogram;
        if !is_native_histogram(source) {
            self.is_float_histogram = convert_to_nhcb(
                source,
                &mut self.nhcb_buckets,
                &mut self.int_histogram,
                &mut self.float_histogram,
                counter_reset_hint,
            )?;
            return Ok(());
        }
        let name = self.family_name;
        self.is_float_histogram = source.sample_count_float > 0.0 || source.zero_count_float > 0.0;
        if self.is_float_histogram {
            let target = &mut self.float_histogram;
            target.count = source.sample_count_float;
            target.zero_count = source.zero_count_float;
            fill_histogram(
                target,
                name,
                source,
                &source.positive_count,
                &source.negative_count,
                counter_reset_hint,
            )?;
        } else {
            let target = &mut self.int_histogram;
            target.count = source.sample_count;
            target.zero_count = source.zero_count;
            fill_histogram(
                target,
                name,
                source,
                &source.positive_delta,
                &source.negative_delta,
                counter_reset_hint,
            )?;
        }
        Ok(())
    }

    fn start_family(&mut self) -> Result<bool, ParseError> {
        self.exemplar_pos = 0;
        self.field_pos = -2;
        self.fields_done = false;
        let family_offset = self.pos;
        if !self.next_metric_family()? {
            return Ok(false);
        }
        // Like Go, the first metric is decoded before the family is checked.
        if !self.next_metric()? {
            // Go skips empty metric families.
            return Ok(true);
        }
        if self.family_name.is_empty() {
            return Err(ParseError::InvalidMetricName {
                offset: family_offset,
            });
        }
        let Some(kind) = pb::MetricType::from_wire(self.family.r#type) else {
            return Err(ParseError::InvalidMetricType(
                self.family.r#type.to_string(),
            ));
        };
        self.kind = kind;
        self.entry_bytes.clear();
        self.entry_bytes
            .extend_from_slice(self.family_name.as_bytes());
        self.state = Some(Entry::Help);
        Ok(true)
    }
}

impl<'a> Parser<'a> for ProtobufParser<'a> {
    fn pos(&self) -> usize {
        self.pos
    }

    /// Go's `Next`, with its recursive calls turned into loop iterations.
    fn next_entry(&mut self) -> Result<Option<Entry>, ParseError> {
        self.exemplar_returned = false;
        loop {
            match self.state {
                None => {
                    if !self.start_family()? {
                        return Ok(None);
                    }
                    if self.state.is_none() {
                        // Go skips empty metric families. The Arrow decoder gets a comment for
                        // each instead, so its decode budget counts them.
                        if self.skip_entry_bytes {
                            return Ok(Some(Entry::Comment));
                        }
                        continue;
                    }
                }
                Some(Entry::Help) => {
                    self.state = Some(if self.input[self.family.unit].is_empty() {
                        Entry::Type
                    } else {
                        Entry::Unit
                    });
                }
                Some(Entry::Unit) => self.state = Some(Entry::Type),
                Some(Entry::Type) => {
                    // `start_family` decoded the first metric. With `fields_done` set until
                    // `update_series` succeeds, a call after its error reads the next metric.
                    self.state = Some(if self.is_histogram_kind() {
                        Entry::Histogram
                    } else {
                        Entry::Series
                    });
                    self.fields_done = true;
                    self.update_series()?;
                    self.fields_done = false;
                }
                Some(Entry::Series) => {
                    let is_summary = self.kind() == pb::MetricType::Summary;
                    // With `skip_entry_bytes`, a summary is read from its first series.
                    if is_summary && !self.fields_done && !self.skip_entry_bytes {
                        self.field_pos += 1;
                        self.update_series()?;
                        return Ok(self.state);
                    }
                    if !self.next_metric()? {
                        self.state = None;
                        continue;
                    }
                    // Reset once the next metric decodes, and `fields_done` once it is valid, so
                    // a call after an error moves on instead of returning more of a bad summary.
                    if is_summary {
                        self.field_pos = -2;
                        self.exemplar_pos = 0;
                    }
                    self.update_series()?;
                    self.fields_done = false;
                }
                Some(Entry::Histogram) => {
                    // Go keeps both positions here and loses the next histogram's exemplars.
                    self.field_pos = -2;
                    self.exemplar_pos = 0;
                    if !self.next_metric()? {
                        self.state = None;
                        continue;
                    }
                    self.update_series()?;
                }
                Some(Entry::Comment) => unreachable!("the protobuf parser never sets Comment"),
            }
            return Ok(self.state);
        }
    }

    fn help(&self) -> (&[u8], Cow<'_, [u8]>) {
        (
            &self.entry_bytes,
            Cow::Borrowed(&self.input[self.family.help]),
        )
    }

    fn metric_type(&self) -> (&[u8], MetricType) {
        let metric_type = match self.kind() {
            pb::MetricType::Counter => MetricType::Counter,
            pb::MetricType::Gauge => MetricType::Gauge,
            pb::MetricType::Histogram => MetricType::Histogram,
            pb::MetricType::GaugeHistogram => MetricType::GaugeHistogram,
            pb::MetricType::Summary => MetricType::Summary,
            pb::MetricType::Untyped => MetricType::Unknown,
        };
        (&self.entry_bytes, metric_type)
    }

    fn unit(&self) -> (&[u8], &[u8]) {
        (&self.entry_bytes, &self.input[self.family.unit])
    }

    fn comment(&self) -> &'a [u8] {
        b""
    }

    fn series(&self) -> (&[u8], Option<i64>, f64) {
        let metric = &self.metric;
        let value = match self.kind() {
            pb::MetricType::Counter => metric.counter.value,
            pb::MetricType::Gauge => metric.gauge,
            pb::MetricType::Untyped => metric.untyped,
            pb::MetricType::Summary => {
                let summary = &metric.summary;
                match self.field_pos {
                    -2 => summary.sample_count as f64,
                    -1 => summary.sample_sum,
                    pos => summary
                        .quantile
                        .get(pos as usize)
                        .map_or(0.0, |quantile| quantile.value),
                }
            }
            // Histograms are only returned as `Entry::Histogram`.
            pb::MetricType::Histogram | pb::MetricType::GaugeHistogram => 0.0,
        };
        (&self.entry_bytes, self.timestamp(), value)
    }

    fn histogram(&self) -> (&[u8], Option<i64>, HistogramRef<'_>) {
        let histogram = if self.is_float_histogram {
            HistogramRef::Float(&self.float_histogram)
        } else {
            HistogramRef::Int(&self.int_histogram)
        };
        (&self.entry_bytes, self.timestamp(), histogram)
    }

    /// Borrows every label from the input, except the metric name of a summary `_count` or
    /// `_sum` series and the `quantile` label, which are not in the input.
    fn labels(&self, buf: &mut LabelsBuffer<'a>) {
        buf.clear();
        for &index in &self.label_order {
            let (name, value) = self.label_at(index);
            buf.push(Cow::Borrowed(name), value.into_cow());
        }
    }

    /// Go's `Exemplar`. A native histogram returns its exemplars with timestamps one per call,
    /// from the `exemplars` field or else from the classic buckets.
    fn exemplar(&mut self, buf: &mut LabelsBuffer<'a>) -> Option<(f64, Option<i64>)> {
        buf.clear();
        if self.exemplar_returned && self.state == Some(Entry::Series) {
            return None;
        }
        let (exemplar, labels) = match self.kind() {
            pb::MetricType::Counter => (
                self.metric.counter.exemplar?,
                &self.metric.counter_exemplar_labels,
            ),
            pb::MetricType::Histogram | pb::MetricType::GaugeHistogram => {
                (self.histogram_exemplar()?, &self.metric.exemplar_labels)
            }
            _ => return None,
        };
        let value = exemplar.value;
        let timestamp = exemplar.timestamp.map(pb::Timestamp::millis);
        for &(name, value) in exemplar.labels(labels) {
            buf.push(Cow::Borrowed(name), Cow::Borrowed(value));
        }
        buf.sort();
        self.exemplar_returned = true;
        Some((value, timestamp))
    }

    fn start_timestamp(&mut self) -> Option<i64> {
        self.start_timestamp_proto().map(pb::Timestamp::millis)
    }
}

impl ProtobufParser<'_> {
    /// The start timestamp of the current counter, summary or histogram as sent.
    pub(crate) fn start_timestamp_proto(&self) -> Option<pb::Timestamp> {
        let metric = &self.metric;
        match self.kind() {
            pb::MetricType::Counter => metric.counter.start_timestamp,
            pb::MetricType::Summary => metric.summary.start_timestamp,
            pb::MetricType::Histogram | pb::MetricType::GaugeHistogram => {
                metric.histogram.start_timestamp
            }
            _ => None,
        }
    }

    /// The native histogram branch of Go's `Exemplar`, which advances `exemplar_pos` or
    /// `field_pos`.
    fn histogram_exemplar(&mut self) -> Option<pb::Exemplar> {
        let histogram = &self.metric.histogram;
        if !histogram.exemplars.is_empty() {
            // Native histograms drop exemplars without a timestamp.
            while let Some(&exemplar) = histogram.exemplars.get(self.exemplar_pos) {
                self.exemplar_pos += 1;
                if exemplar.timestamp.is_some() {
                    return Some(exemplar);
                }
            }
            return None;
        }
        self.field_pos = self.field_pos.max(0);
        let mut found = None;
        while let Some(bucket) = histogram.bucket.get(self.field_pos as usize) {
            found = bucket.exemplar;
            self.field_pos += 1;
            if found.is_some_and(|exemplar| exemplar.timestamp.is_some()) {
                break;
            }
        }
        found.filter(|exemplar| exemplar.timestamp.is_some())
    }
}

/// Value of a series label: a slice of the input, or a string the parser built, which
/// [`Parser::labels`] has to copy because `LabelsBuffer<'a>` outlives the parser state.
#[derive(Clone, Copy)]
enum LabelValue<'p, 'a> {
    /// Borrowed from the input for `'a`.
    Input(&'a str),
    /// The `_count` or `_sum` metric name or the formatted `quantile` value.
    Parser(&'p str),
}

impl<'p, 'a: 'p> LabelValue<'p, 'a> {
    fn into_str(self) -> &'p str {
        match self {
            Self::Input(value) => value,
            Self::Parser(value) => value,
        }
    }
}

impl<'a> LabelValue<'_, 'a> {
    fn into_cow(self) -> Cow<'a, str> {
        match self {
            Self::Input(value) => Cow::Borrowed(value),
            Self::Parser(value) => Cow::Owned(value.to_owned()),
        }
    }
}

/// Go's `isNativeHistogram`.
fn is_native_histogram(histogram: &pb::Histogram) -> bool {
    !histogram.positive_span.is_empty()
        || !histogram.negative_span.is_empty()
        || histogram.zero_threshold > 0.0
        || histogram.zero_count > 0
}

/// [`pb::Timestamp::millis`] without the wrap-around of Go's `UnixMilli`: `None` if the
/// timestamp does not fit in an `i64` of milliseconds.
pub(crate) fn checked_timestamp_millis(timestamp: pb::Timestamp) -> Option<i64> {
    timestamp
        .seconds
        .checked_mul(1000)?
        .checked_add(i64::from(timestamp.nanos / 1_000_000))
}

/// Go's `checkProtoSpanBucketConsistency`, which keeps malformed spans out of compaction.
fn check_span_buckets(
    name: &str,
    side: &str,
    spans: &[Span],
    buckets: usize,
) -> Result<(), ParseError> {
    let total: u64 = spans.iter().map(|span| u64::from(span.length)).sum();
    if total != buckets as u64 {
        return Err(ParseError::InvalidProtobuf(format!(
            "histogram {name:?}: {side} side: spans require {total} buckets, have {buckets}"
        )));
    }
    Ok(())
}

/// Checks the spans, copies the fields, then compacts like Go's `Compact(0)`.
fn fill_histogram<C, B: Bucket>(
    target: &mut Histogram<C, B>,
    name: &str,
    source: &pb::Histogram,
    positive_buckets: &[B],
    negative_buckets: &[B],
    counter_reset_hint: CounterResetHint,
) -> Result<(), ParseError> {
    check_span_buckets(
        name,
        "positive",
        &source.positive_span,
        positive_buckets.len(),
    )?;
    check_span_buckets(
        name,
        "negative",
        &source.negative_span,
        negative_buckets.len(),
    )?;
    positive_buckets.clone_into(&mut target.positive_buckets);
    negative_buckets.clone_into(&mut target.negative_buckets);
    target.custom_values.clear();
    target.counter_reset_hint = counter_reset_hint;
    target.schema = source.schema;
    target.zero_threshold = source.zero_threshold;
    target.sum = source.sample_sum;
    source.positive_span.clone_into(&mut target.positive_spans);
    source.negative_span.clone_into(&mut target.negative_spans);
    compact_buckets(&mut target.positive_buckets, &mut target.positive_spans, 0);
    compact_buckets(&mut target.negative_buckets, &mut target.negative_spans, 0);
    Ok(())
}

/// Go's `convertToNHCB` with `convertnhcb.TempHistogram`: turns the classic buckets into one
/// native histogram with custom buckets. Returns `true` for a float histogram.
fn convert_to_nhcb(
    source: &pb::Histogram,
    buckets: &mut Vec<(f64, f64)>,
    int_target: &mut Histogram<u64, i64>,
    float_target: &mut Histogram<f64, f64>,
    counter_reset_hint: CounterResetHint,
) -> Result<bool, ParseError> {
    let count = float_or_int(source.sample_count_float, source.sample_count);
    collect_nhcb_buckets(source, count, buckets)?;
    let cumulative_counts = buckets
        .iter()
        .map(|&(_, cumulative_count)| cumulative_count);
    if is_integer_histogram(count, buckets) {
        let deltas = differences(differences(cumulative_counts.map(|value| value as i64)));
        fill_nhcb(
            int_target,
            count as u64,
            source.sample_sum,
            buckets,
            deltas,
            counter_reset_hint,
            2,
        );
        return Ok(false);
    }
    let bucket_counts = differences(cumulative_counts);
    fill_nhcb(
        float_target,
        count,
        source.sample_sum,
        buckets,
        bucket_counts,
        counter_reset_hint,
        0,
    );
    Ok(true)
}

/// Go reads the float field of a count unless it is 0.
fn float_or_int(float: f64, int: u64) -> f64 {
    Some(float)
        .filter(|&float| float != 0.0)
        .unwrap_or(int as f64)
}

/// Fills `buckets` with the sorted `(upper_bound, cumulative_count)` pairs of `source`, ending
/// with a `+Inf` bucket, and checks them like Go's `TempHistogram`.
fn collect_nhcb_buckets(
    source: &pb::Histogram,
    count: f64,
    buckets: &mut Vec<(f64, f64)>,
) -> Result<(), ParseError> {
    ensure(count >= 0.0 || count.is_nan(), || {
        format!("count must be non-negative: count={count}")
    })?;
    buckets.clear();
    for bucket in &source.bucket {
        let cumulative_count = float_or_int(bucket.cumulative_count_float, bucket.cumulative_count);
        insert_nhcb_bucket(buckets, bucket.upper_bound, cumulative_count)?;
    }
    let has_infinity_bucket = buckets
        .last()
        .is_some_and(|&(upper_bound, _)| upper_bound == f64::INFINITY);
    if !has_infinity_bucket {
        buckets.push((f64::INFINITY, count));
    }
    let last_count = buckets[buckets.len() - 1].1;
    ensure(count == last_count, || {
        format!("count mismatch: count={count} != le=+Inf count={last_count}")
    })
}

/// Go's `TempHistogram.Convert` returns an integer histogram when every count is a whole number.
fn is_integer_histogram(count: f64, buckets: &[(f64, f64)]) -> bool {
    // Go's int64 conversion does not saturate on amd64, so 2^63 and above are not integers.
    let is_integer = |value: f64| value < i64::MAX as f64 && value == (value.round() as i64) as f64;
    count == (count.round() as u64) as f64
        && buckets
            .iter()
            .all(|&(_, cumulative_count)| is_integer(cumulative_count))
}

/// Each value minus the value before it, starting from zero.
fn differences<B: Bucket>(values: impl Iterator<Item = B>) -> impl Iterator<Item = B> {
    values.scan(B::ZERO, |previous, value| {
        let difference = value.sub(*previous);
        *previous = value;
        Some(difference)
    })
}

/// Fills `target` with an NHCB over `buckets`, then compacts it like Go's `Compact`.
fn fill_nhcb<C: Default, B: Bucket>(
    target: &mut Histogram<C, B>,
    count: C,
    sum: f64,
    buckets: &[(f64, f64)],
    bucket_counts: impl Iterator<Item = B>,
    counter_reset_hint: CounterResetHint,
    max_empty_buckets: usize,
) {
    target.counter_reset_hint = counter_reset_hint;
    target.schema = CUSTOM_BUCKETS_SCHEMA;
    target.zero_threshold = 0.0;
    target.zero_count = C::default();
    target.count = count;
    target.sum = sum;
    target.positive_spans.clear();
    target.positive_spans.push(Span {
        offset: 0,
        length: buckets.len() as u32,
    });
    target.positive_buckets.clear();
    target.positive_buckets.extend(bucket_counts);
    target.negative_spans.clear();
    target.negative_buckets.clear();
    // The last bucket is always +Inf, which Go does not store.
    target.custom_values.clear();
    target.custom_values.extend(
        buckets[..buckets.len() - 1]
            .iter()
            .map(|&(upper_bound, _)| upper_bound),
    );
    compact_buckets(
        &mut target.positive_buckets,
        &mut target.positive_spans,
        max_empty_buckets,
    );
}

/// Go's `TempHistogram.SetBucketCount`: keeps `buckets` sorted by upper bound and cumulative,
/// and ignores a repeated upper bound.
fn insert_nhcb_bucket(
    buckets: &mut Vec<(f64, f64)>,
    upper_bound: f64,
    cumulative_count: f64,
) -> Result<(), ParseError> {
    ensure(!upper_bound.is_nan(), || {
        "bucket boundary must not be NaN".to_owned()
    })?;
    ensure(cumulative_count >= 0.0 || cumulative_count.is_nan(), || {
        format!("bucket count must be non-negative: le={upper_bound}, count={cumulative_count}")
    })?;
    // Go's happy case: buckets usually arrive sorted, so append without a search.
    if buckets
        .last()
        .is_none_or(|&(bound, previous)| bound < upper_bound && previous <= cumulative_count)
    {
        buckets.push((upper_bound, cumulative_count));
        return Ok(());
    }
    let index = buckets.partition_point(|&(bound, _)| bound < upper_bound);
    let repeated = buckets
        .get(index)
        .is_some_and(|&(bound, _)| bound == upper_bound);
    if repeated {
        return Ok(());
    }
    check_cumulative(buckets, index, cumulative_count)?;
    buckets.insert(index, (upper_bound, cumulative_count));
    Ok(())
}

/// Checks that a bucket inserted at `index` keeps the counts cumulative.
fn check_cumulative(
    buckets: &[(f64, f64)],
    index: usize,
    cumulative_count: f64,
) -> Result<(), ParseError> {
    let previous = index
        .checked_sub(1)
        .map_or(f64::NEG_INFINITY, |previous| buckets[previous].1);
    let next = buckets.get(index).map_or(f64::INFINITY, |&(_, next)| next);
    ensure(
        !(cumulative_count < previous || cumulative_count > next),
        || {
            format!(
                "count is not cumulative: {cumulative_count} is not between {previous} and {next}"
            )
        },
    )
}

fn ensure(condition: bool, message: impl FnOnce() -> String) -> Result<(), ParseError> {
    condition
        .then_some(())
        .ok_or_else(|| ParseError::InvalidProtobuf(message()))
}

/// Bucket count of a native histogram: delta-encoded `i64` or absolute `f64`.
trait Bucket: Copy + PartialEq {
    const ZERO: Self;
    const DELTA: bool;
    fn add(self, other: Self) -> Self;
    fn neg(self) -> Self;
    /// Plain subtraction: `add(other.neg())` flips the sign bit of a NaN `other`, Go's `-` does not.
    fn sub(self, other: Self) -> Self;
}

impl Bucket for i64 {
    const ZERO: Self = 0;
    const DELTA: bool = true;
    fn add(self, other: Self) -> Self {
        self.wrapping_add(other)
    }
    fn neg(self) -> Self {
        self.wrapping_neg()
    }
    fn sub(self, other: Self) -> Self {
        self.wrapping_sub(other)
    }
}

impl Bucket for f64 {
    const ZERO: Self = 0.0;
    const DELTA: bool = false;
    fn add(self, other: Self) -> Self {
        self + other
    }
    fn neg(self) -> Self {
        -self
    }
    fn sub(self, other: Self) -> Self {
        self - other
    }
}

/// Go's `compactBuckets`: removes empty buckets, except runs of at most `max_empty_buckets`
/// inside a span, and merges spans. The caller has checked that the spans cover exactly
/// `buckets.len()` buckets.
///
/// Go's last step, which merges spans less than `max_empty_buckets` apart, is left out: it
/// only runs for NHCB, which starts with one span and only splits it at longer gaps.
fn compact_buckets<B: Bucket>(
    buckets: &mut Vec<B>,
    spans: &mut Vec<Span>,
    max_empty_buckets: usize,
) {
    debug_assert!(max_empty_buckets == 0 || spans.len() <= 1);
    let absolute = |current: B, bucket: B| {
        if B::DELTA {
            current.add(bucket)
        } else {
            bucket
        }
    };
    let mut current = B::ZERO;
    let has_empty_bucket = buckets.iter().any(|&bucket| {
        current = absolute(current, bucket);
        current == B::ZERO
    });
    // The first span's offset is a start index, not a gap, so it never needs compaction.
    if !has_empty_bucket
        && spans.first().is_none_or(|span| span.length != 0)
        && spans
            .iter()
            .skip(1)
            .all(|span| i64::from(span.offset) > max_empty_buckets as i64 && span.length != 0)
    {
        return;
    }

    if spans.len() > 1 {
        let mut kept = 0;
        for index in 1..spans.len() {
            let span = spans[index];
            if span.offset == 0 {
                spans[kept].length = spans[kept].length.wrapping_add(span.length);
                continue;
            }
            kept += 1;
            spans[kept] = span;
        }
        spans.truncate(kept + 1);
    }

    let mut kept = 0;
    for index in 0..spans.len() {
        let span = spans[index];
        if span.length == 0 {
            if let Some(next) = spans.get_mut(index + 1) {
                next.offset = next.offset.wrapping_add(span.offset);
            }
            continue;
        }
        spans[kept] = span;
        kept += 1;
    }
    spans.truncate(kept);
    if spans.is_empty() {
        buckets.clear();
        return;
    }

    let (mut bucket_index, mut span_index, mut pos_in_span) = (0, 0, 0u32);
    current = B::ZERO;
    while bucket_index < buckets.len() && span_index < spans.len() {
        current = absolute(current, buckets[bucket_index]);
        let empty = empty_buckets_here(
            buckets,
            spans[span_index].length,
            bucket_index,
            pos_in_span,
            current,
        );
        if empty == 0 {
            bucket_index += 1;
            pos_in_span += 1;
            if pos_in_span >= spans[span_index].length {
                pos_in_span = 0;
                span_index += 1;
            }
            continue;
        }
        if pos_in_span > 0
            && empty < (spans[span_index].length - pos_in_span) as usize
            && empty <= max_empty_buckets
        {
            bucket_index += empty;
            pos_in_span += empty as u32;
            continue;
        }
        if B::DELTA && bucket_index + empty < buckets.len() {
            current = buckets[bucket_index].neg();
            buckets[bucket_index + empty] =
                buckets[bucket_index + empty].add(buckets[bucket_index]);
        }
        buckets.drain(bucket_index..bucket_index + empty);
        let empty_u32 = empty as u32;
        if pos_in_span == 0 {
            if empty_u32 == spans[span_index].length {
                let offset = spans.remove(span_index).offset;
                if let Some(next) = spans.get_mut(span_index) {
                    next.offset = next
                        .offset
                        .wrapping_add(offset)
                        .wrapping_add(empty_u32 as i32);
                }
                continue;
            }
            spans[span_index].length -= empty_u32;
            spans[span_index].offset = spans[span_index].offset.wrapping_add(empty_u32 as i32);
            continue;
        }
        let split = Span {
            offset: empty_u32 as i32,
            length: spans[span_index].length - pos_in_span - empty_u32,
        };
        spans[span_index].length = pos_in_span;
        span_index += 1;
        pos_in_span = 0;
        if split.length == 0 {
            if let Some(next) = spans.get_mut(span_index) {
                next.offset = next.offset.wrapping_add(empty_u32 as i32);
            }
            continue;
        }
        spans.insert(span_index, split);
    }
}

/// Go's `emptyBucketsHere`: the number of empty buckets from `bucket_index` within the span.
fn empty_buckets_here<B: Bucket>(
    buckets: &[B],
    span_length: u32,
    bucket_index: usize,
    pos_in_span: u32,
    current: B,
) -> usize {
    let mut count = 0;
    let mut value = current;
    while (count as u32) + pos_in_span < span_length && value == B::ZERO {
        count += 1;
        match buckets.get(bucket_index + count) {
            Some(&bucket) => value = bucket,
            None => break,
        }
    }
    count
}

#[cfg(all(test, feature = "dto"))]
mod tests {
    use prost::Message;

    use super::*;
    use crate::dto;

    fn delimited(families: &[dto::MetricFamily]) -> Vec<u8> {
        let mut out = Vec::new();
        for family in families {
            family.encode_length_delimited(&mut out).unwrap();
        }
        out
    }

    fn parse_all(input: &[u8]) -> Result<(), ParseError> {
        let mut parser = ProtobufParser::new(input);
        while parser.next_entry()?.is_some() {
            if parser.state == Some(Entry::Histogram) {
                parser.histogram();
            }
        }
        Ok(())
    }

    fn histogram_family(name: &str, positive_delta: Vec<i64>) -> dto::MetricFamily {
        dto::MetricFamily {
            name: name.to_owned(),
            r#type: dto::MetricType::Histogram as i32,
            metric: vec![dto::Metric {
                histogram: Some(dto::Histogram {
                    positive_span: vec![dto::BucketSpan {
                        offset: 0,
                        length: 2,
                    }],
                    positive_delta,
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[test]
    fn rejects_malformed_input_without_panicking() {
        let valid = delimited(&[histogram_family("h", vec![1, 0])]);
        assert!(parse_all(&valid).is_ok());
        assert!(matches!(
            parse_all(&valid[..valid.len() - 1]),
            Err(ParseError::InvalidProtobuf(_))
        ));

        // Go skips the span check when a native histogram follows another one. Without it,
        // compaction here would index out of bounds.
        let second_bad = histogram_family("h", vec![1]);
        let mut family = histogram_family("h", vec![1, 0]);
        family.metric.extend(second_bad.metric);
        assert!(matches!(
            parse_all(&delimited(&[family])),
            Err(ParseError::InvalidProtobuf(message)) if message.starts_with("histogram \"h\": ")
        ));

        assert!(matches!(
            parse_all(&delimited(&[histogram_family("", vec![1, 0])])),
            Err(ParseError::InvalidMetricName { .. })
        ));

        for r#type in [6, -1] {
            let mut family = histogram_family("h", vec![1, 0]);
            family.r#type = r#type;
            assert!(matches!(
                parse_all(&delimited(&[family])),
                Err(ParseError::InvalidMetricType(value)) if value == r#type.to_string()
            ));
        }
    }

    fn first_histogram(input: &[u8]) -> Histogram<u64, i64> {
        let mut parser = ProtobufParser::new(input);
        while let Some(entry) = parser.next_entry().unwrap() {
            if let (Entry::Histogram, (_, _, HistogramRef::Int(histogram))) =
                (entry, parser.histogram())
            {
                return histogram.clone();
            }
        }
        panic!("no native histogram");
    }

    fn assert_compacts(
        spans: &[(i32, u32)],
        deltas: &[i64],
        want_spans: &[(i32, u32)],
        want_buckets: &[i64],
    ) {
        let to_spans = |spans: &[(i32, u32)]| -> Vec<Span> {
            spans
                .iter()
                .map(|&(offset, length)| Span { offset, length })
                .collect()
        };
        let mut family = histogram_family("h", deltas.to_vec());
        family.metric[0].histogram.as_mut().unwrap().positive_span = spans
            .iter()
            .map(|&(offset, length)| dto::BucketSpan { offset, length })
            .collect();
        let histogram = first_histogram(&delimited(&[family]));
        assert_eq!(histogram.positive_spans, to_spans(want_spans));
        assert_eq!(histogram.positive_buckets, want_buckets);
    }

    #[test]
    fn compacts_empty_buckets_like_go() {
        // Expected values come from Go's NewProtobufParser at v0.315.1 on the same input.
        assert_compacts(
            &[(0, 2), (0, 2)],
            &[1, -1, 2, -2],
            &[(0, 1), (1, 1)],
            &[1, 1],
        );
        assert_compacts(
            &[(0, 2), (2, 2)],
            &[1, -1, 0, 2],
            &[(0, 1), (4, 1)],
            &[1, 1],
        );
        assert_compacts(&[(0, 1), (0, 1)], &[1, 0], &[(0, 2)], &[1, 0]);
    }

    #[test]
    fn returns_exemplars_of_each_native_histogram() {
        let exemplar = |id: &str| dto::Exemplar {
            label: vec![dto::LabelPair {
                name: "id".to_owned(),
                value: id.to_owned(),
            }],
            timestamp: Some(prost_types::Timestamp::default()),
            ..Default::default()
        };
        let mut family = histogram_family("h", vec![1, 0]);
        family.metric.push(family.metric[0].clone());
        for (metric, id) in family.metric.iter_mut().zip(["e1", "e2"]) {
            metric.histogram.as_mut().unwrap().exemplars = vec![exemplar(id)];
        }
        let input = delimited(&[family]);
        let mut parser = ProtobufParser::new(&input);
        let mut labels = LabelsBuffer::default();
        let mut ids = Vec::new();
        while let Some(entry) = parser.next_entry().unwrap() {
            if entry == Entry::Histogram {
                while parser.exemplar(&mut labels).is_some() {
                    ids.push(labels.iter().next().unwrap().1.to_owned());
                }
            }
        }
        assert_eq!(ids, ["e1", "e2"]);
    }
    #[test]
    fn converts_count_of_two_to_the_63_to_float_nhcb() {
        // Go's int64(2^63) on amd64 is not 2^63, so Go returns a FloatHistogram.
        let count = 1u64 << 63;
        let source = pb::Histogram {
            sample_count: count,
            bucket: vec![pb::Bucket {
                cumulative_count: count,
                upper_bound: 1.0,
                ..Default::default()
            }],
            ..Default::default()
        };
        let mut float_target = Histogram::default();
        let is_float = convert_to_nhcb(
            &source,
            &mut Vec::new(),
            &mut Histogram::default(),
            &mut float_target,
            CounterResetHint::Unknown,
        )
        .unwrap();
        assert!(is_float);
        assert_eq!(float_target.count, count as f64);
        assert_eq!(float_target.positive_buckets, [count as f64]);
    }

    fn label(name: &str, value: &str) -> dto::LabelPair {
        dto::LabelPair {
            name: name.to_owned(),
            value: value.to_owned(),
        }
    }

    #[test]
    fn borrows_labels_from_the_input() {
        let family = dto::MetricFamily {
            name: "s".to_owned(),
            r#type: dto::MetricType::Summary as i32,
            metric: vec![dto::Metric {
                label: vec![label("b", "2"), label("a", "1")],
                summary: Some(dto::Summary {
                    quantile: vec![dto::Quantile {
                        quantile: 0.5,
                        value: 1.0,
                    }],
                    ..Default::default()
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let input = delimited(&[family]);
        let mut parser = ProtobufParser::new(&input);
        let mut buf = LabelsBuffer::new();
        let mut series = Vec::new();
        while let Some(entry) = parser.next_entry().unwrap() {
            if entry != Entry::Series {
                continue;
            }
            parser.labels(&mut buf);
            let owned: Vec<&str> = buf
                .as_slice()
                .iter()
                .flat_map(|(name, value)| [name, value])
                .filter(|label| matches!(label, Cow::Owned(_)))
                .map(|label| label.as_ref())
                .collect();
            series.push((
                buf.get(METRIC_NAME_LABEL).unwrap().to_owned(),
                owned.join(","),
            ));
        }
        // Only the summary series names with a suffix and the quantile value are not in the
        // input.
        assert_eq!(
            series,
            [
                ("s_count".to_owned(), "s_count".to_owned()),
                ("s_sum".to_owned(), "s_sum".to_owned()),
                ("s".to_owned(), "0.5".to_owned()),
            ]
        );
    }

    #[test]
    fn returns_metrics_before_a_malformed_one() {
        let gauge = |value| dto::Metric {
            gauge: Some(dto::Gauge { value }),
            ..Default::default()
        };
        let family = dto::MetricFamily {
            name: "g".to_owned(),
            r#type: dto::MetricType::Gauge as i32,
            metric: vec![gauge(1.0)],
            ..Default::default()
        };
        let mut message = family.encode_to_vec();
        // A second metric whose label name is not UTF-8, then a valid third one.
        let mut bad_label = Vec::new();
        prost::encoding::bytes::encode(1, &vec![0xff], &mut bad_label);
        let mut bad_metric = Vec::new();
        prost::encoding::bytes::encode(1, &bad_label, &mut bad_metric);
        prost::encoding::bytes::encode(4, &bad_metric, &mut message);
        prost::encoding::bytes::encode(4, &gauge(2.0).encode_to_vec(), &mut message);
        let mut input = Vec::new();
        prost::encoding::encode_varint(message.len() as u64, &mut input);
        input.extend(message);

        // Like Go's MetricStreamingDecoder, the first metric is returned before the error.
        let mut parser = ProtobufParser::new(&input);
        assert_eq!(parser.next_entry().unwrap(), Some(Entry::Help));
        assert_eq!(parser.next_entry().unwrap(), Some(Entry::Type));
        assert_eq!(parser.next_entry().unwrap(), Some(Entry::Series));
        assert_eq!(parser.series().2, 1.0);
        assert!(matches!(
            parser.next_entry(),
            Err(ParseError::InvalidProtobuf(_))
        ));
        // A caller that keeps going after the error gets the next metric, not the same error.
        assert_eq!(parser.next_entry().unwrap(), Some(Entry::Series));
        assert_eq!(parser.series().2, 2.0);
        assert_eq!(parser.next_entry().unwrap(), None);
    }

    #[test]
    fn malformed_first_metric_fails_before_help() {
        // Like Go, the first metric is decoded before `Entry::Help`.
        let mut message = dto::MetricFamily {
            name: "g".to_owned(),
            r#type: dto::MetricType::Gauge as i32,
            ..Default::default()
        }
        .encode_to_vec();
        // A metric with a truncated `timestamp_ms` varint.
        prost::encoding::bytes::encode(4, &vec![0x30, 0x80], &mut message);
        let mut input = Vec::new();
        prost::encoding::encode_varint(message.len() as u64, &mut input);
        input.extend(message);
        input.extend(delimited(&[dto::MetricFamily {
            name: "h".to_owned(),
            r#type: dto::MetricType::Gauge as i32,
            metric: vec![dto::Metric::default()],
            ..Default::default()
        }]));

        let mut parser = ProtobufParser::new(&input);
        assert!(matches!(
            parser.next_entry(),
            Err(ParseError::InvalidProtobuf(_))
        ));
        // The next call moves on to the next family, like Go's next `NextMetricFamily`.
        assert_eq!(parser.next_entry().unwrap(), Some(Entry::Help));
        assert_eq!(parser.help().0, b"h");
    }

    #[test]
    fn summary_moves_past_malformed_metrics() {
        let summary = |count: u64, label: Vec<dto::LabelPair>| dto::Metric {
            label,
            summary: Some(dto::Summary {
                sample_count: count,
                sample_sum: 10.0 * count as f64,
                quantile: vec![dto::Quantile {
                    quantile: 0.5,
                    value: 100.0 * count as f64,
                }],
                start_timestamp: None,
            }),
            ..Default::default()
        };
        let empty_label_name = vec![dto::LabelPair {
            name: String::new(),
            value: "v".to_owned(),
        }];
        let family = dto::MetricFamily {
            name: "s".to_owned(),
            r#type: dto::MetricType::Summary as i32,
            metric: vec![
                summary(9, empty_label_name.clone()),
                summary(1, Vec::new()),
                summary(9, empty_label_name),
            ],
            ..Default::default()
        };
        let mut message = family.encode_to_vec();
        // A metric with a truncated `timestamp_ms` varint, then a valid one.
        prost::encoding::bytes::encode(4, &vec![0x30, 0x80], &mut message);
        prost::encoding::bytes::encode(4, &summary(2, Vec::new()).encode_to_vec(), &mut message);
        let mut input = Vec::new();
        prost::encoding::encode_varint(message.len() as u64, &mut input);
        input.extend(message);

        let mut parser = ProtobufParser::new(&input);
        assert_eq!(parser.next_entry().unwrap(), Some(Entry::Help));
        assert_eq!(parser.next_entry().unwrap(), Some(Entry::Type));
        // `None` is an error. Each error skips the bad metric instead of failing again or
        // returning more series of it.
        let mut got = Vec::new();
        for _ in 0..20 {
            match parser.next_entry() {
                Ok(Some(_)) => got.push(Some(parser.series().2)),
                Ok(None) => break,
                Err(_) => got.push(None),
            }
        }
        assert_eq!(
            got,
            [
                None,
                Some(1.0),
                Some(10.0),
                Some(100.0),
                None,
                None,
                Some(2.0),
                Some(20.0),
                Some(200.0),
            ]
        );
    }

    /// Everything the parser returns for `input`. With `resume`, the parser is rebuilt from its
    /// state before and after reading each entry and between exemplars.
    fn read_all<'a>(input: &'a [u8], resume: bool) -> Vec<String> {
        let roundtrip = |parser: ProtobufParser<'a>| {
            if resume {
                ProtobufParser::from_state(input, parser.into_state())
            } else {
                parser
            }
        };
        let mut parser = ProtobufParser::new(input);
        let (mut labels, mut exemplar) = (LabelsBuffer::new(), LabelsBuffer::new());
        let mut got = Vec::new();
        while let Some(entry) = parser.next_entry().unwrap() {
            parser = roundtrip(parser);
            let value = match entry {
                Entry::Help => format!("{:?}", parser.help()),
                Entry::Type => format!("{:?}", parser.metric_type()),
                Entry::Unit => format!("{:?}", parser.unit()),
                Entry::Comment => format!("{:?}", parser.comment()),
                Entry::Series => format!("{:?}", parser.series()),
                Entry::Histogram => format!("{:?}", parser.histogram()),
            };
            got.push(format!("{entry:?} {value}"));
            if !matches!(entry, Entry::Series | Entry::Histogram) {
                continue;
            }
            // Only series and histograms have labels, a start timestamp and exemplars.
            parser.labels(&mut labels);
            got.push(format!("{labels:?} {:?}", parser.start_timestamp()));
            while let Some(value) = parser.exemplar(&mut exemplar) {
                got.push(format!("exemplar {value:?} {exemplar:?}"));
                parser = roundtrip(parser);
            }
            parser = roundtrip(parser);
        }
        got
    }

    #[test]
    fn resumes_from_its_state() {
        let testdata = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
        let mut exemplars = 0;
        for path in ["textparse/TestProtobufParse.pb", "expfmt/protobuf"] {
            let input = std::fs::read(testdata.join(path)).unwrap();
            let want = read_all(&input, false);
            exemplars += want
                .iter()
                .filter(|line| line.starts_with("exemplar"))
                .count();
            assert_eq!(read_all(&input, true), want, "{path}");
        }
        assert!(exemplars > 0);
    }
}
