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

//! Zero-copy decoder for the `io.prometheus.client` messages, the Rust counterpart of Go's
//! [`MetricStreamingDecoder`](https://github.com/prometheus/prometheus/blob/v0.315.1/prompb/io/prometheus/client/decoder.go).
//!
//! [`MetricFamily::decode`] reads the family fields and records where each metric is, and
//! [`Metric::decode`] decodes one metric when the parser reaches it. Strings are UTF-8 checked
//! slices of the input, and every repeated field goes into a buffer that is cleared, not
//! freed, so a parser that reuses one [`Metric`] does not allocate per metric once the
//! buffers have grown.
//!
//! Decoding follows prost and Go's gogo-protobuf: known fields with the wrong wire type are
//! errors, unknown fields are skipped, a repeated scalar field may be packed or not, and a
//! message field that occurs more than once is merged.

use super::{ByteSpan, ParseError, Span};

type Result<T> = std::result::Result<T, ParseError>;

/// prost's recursion limit, which bounds nested groups in skipped fields.
const RECURSION_LIMIT: u32 = 100;

fn invalid(message: impl Into<String>) -> ParseError {
    ParseError::InvalidProtobuf(message.into())
}

/// Decodes the varint length prefix at the start of `buf`. Returns the prefix length in
/// bytes and the decoded length.
pub(crate) fn length_prefix(buf: &[u8]) -> Result<(usize, u64)> {
    let mut reader = Reader { buf };
    let length = reader.varint()?;
    Ok((buf.len() - reader.buf.len(), length))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WireType {
    Varint,
    Fixed64,
    Len,
    StartGroup,
    EndGroup,
    Fixed32,
}

/// Cursor over the fields of one encoded message.
struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }

    /// Returns the next field number and wire type, or `None` at the end of the message.
    fn field(&mut self) -> Result<Option<(u32, WireType)>> {
        if self.buf.is_empty() {
            return Ok(None);
        }
        let key = self.varint()?;
        let key = u32::try_from(key).map_err(|_| invalid(format!("invalid key value: {key}")))?;
        let wire_type = match key & 7 {
            0 => WireType::Varint,
            1 => WireType::Fixed64,
            2 => WireType::Len,
            3 => WireType::StartGroup,
            4 => WireType::EndGroup,
            5 => WireType::Fixed32,
            other => return Err(invalid(format!("invalid wire type value: {other}"))),
        };
        let field = key >> 3;
        if field == 0 {
            return Err(invalid("invalid tag value: 0"));
        }
        Ok(Some((field, wire_type)))
    }

    fn varint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        for (index, &byte) in self.buf.iter().take(10).enumerate() {
            // The tenth byte holds the last bit of a u64.
            if index == 9 && byte > 1 {
                break;
            }
            value |= u64::from(byte & 0x7f) << (7 * index);
            if byte < 0x80 {
                self.buf = &self.buf[index + 1..];
                return Ok(value);
            }
        }
        Err(invalid("invalid varint"))
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        if length > self.buf.len() {
            return Err(invalid("buffer underflow"));
        }
        let (head, tail) = self.buf.split_at(length);
        self.buf = tail;
        Ok(head)
    }

    fn fixed64(&mut self) -> Result<f64> {
        let bytes = self.take(8)?;
        Ok(f64::from_le_bytes(bytes.try_into().expect("took 8 bytes")))
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let length = self.varint()?;
        let length = usize::try_from(length).map_err(|_| invalid("buffer underflow"))?;
        self.take(length)
    }

    fn skip(&mut self, field: u32, wire_type: WireType, depth: u32) -> Result<()> {
        match wire_type {
            WireType::Varint => {
                self.varint()?;
            }
            WireType::Fixed64 => {
                self.take(8)?;
            }
            WireType::Fixed32 => {
                self.take(4)?;
            }
            WireType::Len => {
                self.bytes()?;
            }
            WireType::StartGroup => {
                if depth >= RECURSION_LIMIT {
                    return Err(invalid("recursion limit reached"));
                }
                loop {
                    match self.field()? {
                        None => return Err(invalid("unexpected end of group")),
                        Some((end, WireType::EndGroup)) if end == field => return Ok(()),
                        Some((_, WireType::EndGroup)) => {
                            return Err(invalid("unexpected end group tag"));
                        }
                        Some((inner, wire_type)) => self.skip(inner, wire_type, depth + 1)?,
                    }
                }
            }
            WireType::EndGroup => return Err(invalid("unexpected end group tag")),
        }
        Ok(())
    }

    fn skip_field(&mut self, field: u32, wire_type: WireType) -> Result<()> {
        self.skip(field, wire_type, 0)
    }

    fn check(wire_type: WireType, expected: WireType) -> Result<()> {
        if wire_type == expected {
            return Ok(());
        }
        Err(invalid(format!(
            "invalid wire type: {wire_type:?} (expected {expected:?})"
        )))
    }

    fn read_varint(&mut self, wire_type: WireType) -> Result<u64> {
        Self::check(wire_type, WireType::Varint)?;
        self.varint()
    }

    fn read_double(&mut self, wire_type: WireType) -> Result<f64> {
        Self::check(wire_type, WireType::Fixed64)?;
        self.fixed64()
    }

    fn read_message(&mut self, wire_type: WireType) -> Result<&'a [u8]> {
        Self::check(wire_type, WireType::Len)?;
        self.bytes()
    }

    fn read_str(&mut self, wire_type: WireType) -> Result<&'a str> {
        let bytes = self.read_message(wire_type)?;
        std::str::from_utf8(bytes)
            .map_err(|_| invalid("invalid string value: data is not UTF-8 encoded"))
    }

    // Integer conversions truncate like prost and Go's generated code.
    fn read_i64(&mut self, wire_type: WireType) -> Result<i64> {
        Ok(self.read_varint(wire_type)? as i64)
    }

    fn read_i32(&mut self, wire_type: WireType) -> Result<i32> {
        Ok(self.read_varint(wire_type)? as i32)
    }

    fn read_u32(&mut self, wire_type: WireType) -> Result<u32> {
        Ok(self.read_varint(wire_type)? as u32)
    }

    fn read_sint32(&mut self, wire_type: WireType) -> Result<i32> {
        let value = self.read_varint(wire_type)? as u32;
        Ok((value >> 1) as i32 ^ -((value & 1) as i32))
    }

    /// Appends a packed or unpacked `repeated sint64` field to `out`.
    fn read_sint64s(&mut self, wire_type: WireType, out: &mut Vec<i64>) -> Result<()> {
        let zigzag = |value: u64| (value >> 1) as i64 ^ -((value & 1) as i64);
        if wire_type == WireType::Len {
            let mut packed = Reader::new(self.bytes()?);
            while !packed.buf.is_empty() {
                out.push(zigzag(packed.varint()?));
            }
            return Ok(());
        }
        out.push(zigzag(self.read_varint(wire_type)?));
        Ok(())
    }

    /// Appends a packed or unpacked `repeated double` field to `out`.
    fn read_doubles(&mut self, wire_type: WireType, out: &mut Vec<f64>) -> Result<()> {
        if wire_type == WireType::Len {
            let mut packed = Reader::new(self.bytes()?);
            while !packed.buf.is_empty() {
                out.push(packed.fixed64()?);
            }
            return Ok(());
        }
        out.push(self.read_double(wire_type)?);
        Ok(())
    }
}

/// Empties `buffer` and returns its allocation for borrows of another input. `collect` reuses
/// the allocation of a `vec::IntoIter` when the element layout does not change.
fn recycle<T, U>(mut buffer: Vec<T>) -> Vec<U> {
    buffer.clear();
    buffer.into_iter().map(|_| unreachable!()).collect()
}

/// `io.prometheus.client.MetricType`, by its wire value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(i32)]
pub(crate) enum MetricType {
    #[default]
    Counter = 0,
    Gauge = 1,
    Summary = 2,
    Untyped = 3,
    Histogram = 4,
    GaugeHistogram = 5,
}

impl MetricType {
    pub(crate) fn from_wire(value: i32) -> Option<Self> {
        Some(match value {
            0 => Self::Counter,
            1 => Self::Gauge,
            2 => Self::Summary,
            3 => Self::Untyped,
            4 => Self::Histogram,
            5 => Self::GaugeHistogram,
            _ => return None,
        })
    }
}

/// `MetricFamily` without its metrics, which stay encoded until [`Metric::decode`]. Like Go's
/// `MetricStreamingDecoder`, it holds offsets into the input instead of borrows, so the parser
/// state keeps it between inputs.
#[derive(Debug, Default)]
pub(crate) struct MetricFamily {
    /// UTF-8, checked by `decode`, like `help` and `unit`.
    pub(crate) name: ByteSpan,
    pub(crate) help: ByteSpan,
    pub(crate) r#type: i32,
    pub(crate) unit: ByteSpan,
    /// Encoded `Metric` messages, in input order.
    pub(crate) metrics: Vec<ByteSpan>,
}

impl MetricFamily {
    /// Replaces `self` with the family encoded in `input[message]`.
    pub(crate) fn decode(&mut self, input: &[u8], message: ByteSpan) -> Result<()> {
        self.clear();
        let mut reader = Reader::new(&input[message]);
        // Offsets in `input` of the `len` bytes the reader just read.
        let span = |reader: &Reader<'_>, len: usize| {
            let end = message.end - reader.buf.len();
            ByteSpan::new(end - len, end)
        };
        while let Some((field, wire_type)) = reader.field()? {
            let string = match field {
                1 => &mut self.name,
                2 => &mut self.help,
                5 => &mut self.unit,
                3 => {
                    self.r#type = reader.read_i32(wire_type)?;
                    continue;
                }
                4 => {
                    let len = reader.read_message(wire_type)?.len();
                    self.metrics.push(span(&reader, len));
                    continue;
                }
                _ => {
                    reader.skip_field(field, wire_type)?;
                    continue;
                }
            };
            let len = reader.read_str(wire_type)?.len();
            *string = span(&reader, len);
        }
        Ok(())
    }

    pub(crate) fn clear(&mut self) {
        self.name = ByteSpan::default();
        self.help = ByteSpan::default();
        self.r#type = 0;
        self.unit = ByteSpan::default();
        self.metrics.clear();
    }
}

/// `google.protobuf.Timestamp`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Timestamp {
    pub(crate) seconds: i64,
    pub(crate) nanos: i32,
}

impl Timestamp {
    /// Same as Go: seconds and nanoseconds to ms, without validation.
    pub(crate) fn millis(self) -> i64 {
        self.seconds
            .wrapping_mul(1000)
            .wrapping_add(i64::from(self.nanos / 1_000_000))
    }

    fn merge(slot: &mut Option<Self>, buf: &[u8]) -> Result<()> {
        let timestamp = slot.get_or_insert_with(Self::default);
        let mut reader = Reader::new(buf);
        while let Some((field, wire_type)) = reader.field()? {
            match field {
                1 => timestamp.seconds = reader.read_i64(wire_type)?,
                2 => timestamp.nanos = reader.read_i32(wire_type)?,
                _ => reader.skip_field(field, wire_type)?,
            }
        }
        Ok(())
    }
}

/// `Exemplar`, with its labels in `labels_start..labels_end` of the label buffer it was merged
/// into: `Metric::counter_exemplar_labels` for the counter exemplar, `Metric::exemplar_labels`
/// for histogram exemplars.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Exemplar {
    pub(crate) labels_start: usize,
    pub(crate) labels_end: usize,
    pub(crate) value: f64,
    pub(crate) timestamp: Option<Timestamp>,
}

impl Exemplar {
    /// Labels of `self` in `buffer`, the buffer it was merged into.
    pub(crate) fn labels<'s, 'a>(
        &self,
        buffer: &'s [(&'a str, &'a str)],
    ) -> &'s [(&'a str, &'a str)] {
        &buffer[self.labels_start..self.labels_end]
    }

    /// Merges the exemplar in `buf` into `slot`, appending its labels to `labels`. The labels
    /// of one exemplar must stay at the end of `labels`, so no other exemplar may append to
    /// `labels` while `slot` can still be merged again.
    fn merge<'a>(
        slot: &mut Option<Self>,
        labels: &mut Vec<(&'a str, &'a str)>,
        buf: &'a [u8],
    ) -> Result<()> {
        let exemplar = slot.get_or_insert_with(|| Self {
            labels_start: labels.len(),
            labels_end: labels.len(),
            ..Self::default()
        });
        debug_assert_eq!(exemplar.labels_end, labels.len());
        let mut reader = Reader::new(buf);
        while let Some((field, wire_type)) = reader.field()? {
            match field {
                1 => {
                    labels.push(label_pair(reader.read_message(wire_type)?)?);
                    exemplar.labels_end = labels.len();
                }
                2 => exemplar.value = reader.read_double(wire_type)?,
                3 => Timestamp::merge(&mut exemplar.timestamp, reader.read_message(wire_type)?)?,
                _ => reader.skip_field(field, wire_type)?,
            }
        }
        Ok(())
    }
}

fn label_pair(buf: &[u8]) -> Result<(&str, &str)> {
    let (mut name, mut value) = ("", "");
    let mut reader = Reader::new(buf);
    while let Some((field, wire_type)) = reader.field()? {
        match field {
            1 => name = reader.read_str(wire_type)?,
            2 => value = reader.read_str(wire_type)?,
            _ => reader.skip_field(field, wire_type)?,
        }
    }
    Ok((name, value))
}

/// Reads the single `double value = 1` field of `Gauge` and `Untyped` into `value`.
fn merge_value(value: &mut f64, buf: &[u8]) -> Result<()> {
    let mut reader = Reader::new(buf);
    while let Some((field, wire_type)) = reader.field()? {
        match field {
            1 => *value = reader.read_double(wire_type)?,
            _ => reader.skip_field(field, wire_type)?,
        }
    }
    Ok(())
}

/// `Counter`.
#[derive(Debug, Default)]
pub(crate) struct Counter {
    pub(crate) value: f64,
    pub(crate) exemplar: Option<Exemplar>,
    pub(crate) start_timestamp: Option<Timestamp>,
}

/// `Quantile`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Quantile {
    pub(crate) quantile: f64,
    pub(crate) value: f64,
}

/// `Summary`.
#[derive(Debug, Default)]
pub(crate) struct Summary {
    pub(crate) sample_count: u64,
    pub(crate) sample_sum: f64,
    pub(crate) quantile: Vec<Quantile>,
    pub(crate) start_timestamp: Option<Timestamp>,
}

impl Summary {
    fn merge(&mut self, buf: &[u8]) -> Result<()> {
        let mut reader = Reader::new(buf);
        while let Some((field, wire_type)) = reader.field()? {
            match field {
                1 => self.sample_count = reader.read_varint(wire_type)?,
                2 => self.sample_sum = reader.read_double(wire_type)?,
                3 => {
                    let mut quantile = Quantile::default();
                    let mut inner = Reader::new(reader.read_message(wire_type)?);
                    while let Some((field, wire_type)) = inner.field()? {
                        match field {
                            1 => quantile.quantile = inner.read_double(wire_type)?,
                            2 => quantile.value = inner.read_double(wire_type)?,
                            _ => inner.skip_field(field, wire_type)?,
                        }
                    }
                    self.quantile.push(quantile);
                }
                4 => Timestamp::merge(&mut self.start_timestamp, reader.read_message(wire_type)?)?,
                _ => reader.skip_field(field, wire_type)?,
            }
        }
        Ok(())
    }
}

/// `Bucket` of a classic histogram.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct Bucket {
    pub(crate) cumulative_count: u64,
    pub(crate) cumulative_count_float: f64,
    pub(crate) upper_bound: f64,
    pub(crate) exemplar: Option<Exemplar>,
}

/// `Histogram`.
#[derive(Debug, Default)]
pub(crate) struct Histogram {
    pub(crate) sample_count: u64,
    pub(crate) sample_count_float: f64,
    pub(crate) sample_sum: f64,
    pub(crate) bucket: Vec<Bucket>,
    pub(crate) start_timestamp: Option<Timestamp>,
    pub(crate) schema: i32,
    pub(crate) zero_threshold: f64,
    pub(crate) zero_count: u64,
    pub(crate) zero_count_float: f64,
    pub(crate) negative_span: Vec<Span>,
    pub(crate) negative_delta: Vec<i64>,
    pub(crate) negative_count: Vec<f64>,
    pub(crate) positive_span: Vec<Span>,
    pub(crate) positive_delta: Vec<i64>,
    pub(crate) positive_count: Vec<f64>,
    pub(crate) exemplars: Vec<Exemplar>,
}

impl Histogram {
    fn clear(&mut self) {
        let Self {
            sample_count,
            sample_count_float,
            sample_sum,
            bucket,
            start_timestamp,
            schema,
            zero_threshold,
            zero_count,
            zero_count_float,
            negative_span,
            negative_delta,
            negative_count,
            positive_span,
            positive_delta,
            positive_count,
            exemplars,
        } = self;
        *sample_count = 0;
        *sample_count_float = 0.0;
        *sample_sum = 0.0;
        bucket.clear();
        *start_timestamp = None;
        *schema = 0;
        *zero_threshold = 0.0;
        *zero_count = 0;
        *zero_count_float = 0.0;
        negative_span.clear();
        negative_delta.clear();
        negative_count.clear();
        positive_span.clear();
        positive_delta.clear();
        positive_count.clear();
        exemplars.clear();
    }

    fn merge<'a>(&mut self, labels: &mut Vec<(&'a str, &'a str)>, buf: &'a [u8]) -> Result<()> {
        let mut reader = Reader::new(buf);
        while let Some((field, wire_type)) = reader.field()? {
            match field {
                1 => self.sample_count = reader.read_varint(wire_type)?,
                2 => self.sample_sum = reader.read_double(wire_type)?,
                3 => {
                    let bucket = Self::bucket(labels, reader.read_message(wire_type)?)?;
                    self.bucket.push(bucket);
                }
                4 => self.sample_count_float = reader.read_double(wire_type)?,
                5 => self.schema = reader.read_sint32(wire_type)?,
                6 => self.zero_threshold = reader.read_double(wire_type)?,
                7 => self.zero_count = reader.read_varint(wire_type)?,
                8 => self.zero_count_float = reader.read_double(wire_type)?,
                9 => self
                    .negative_span
                    .push(span(reader.read_message(wire_type)?)?),
                10 => reader.read_sint64s(wire_type, &mut self.negative_delta)?,
                11 => reader.read_doubles(wire_type, &mut self.negative_count)?,
                12 => self
                    .positive_span
                    .push(span(reader.read_message(wire_type)?)?),
                13 => reader.read_sint64s(wire_type, &mut self.positive_delta)?,
                14 => reader.read_doubles(wire_type, &mut self.positive_count)?,
                15 => Timestamp::merge(&mut self.start_timestamp, reader.read_message(wire_type)?)?,
                16 => {
                    let mut exemplar = None;
                    Exemplar::merge(&mut exemplar, labels, reader.read_message(wire_type)?)?;
                    self.exemplars.extend(exemplar);
                }
                _ => reader.skip_field(field, wire_type)?,
            }
        }
        Ok(())
    }

    fn bucket<'a>(labels: &mut Vec<(&'a str, &'a str)>, buf: &'a [u8]) -> Result<Bucket> {
        let mut bucket = Bucket::default();
        let mut reader = Reader::new(buf);
        while let Some((field, wire_type)) = reader.field()? {
            match field {
                1 => bucket.cumulative_count = reader.read_varint(wire_type)?,
                2 => bucket.upper_bound = reader.read_double(wire_type)?,
                3 => Exemplar::merge(
                    &mut bucket.exemplar,
                    labels,
                    reader.read_message(wire_type)?,
                )?,
                4 => bucket.cumulative_count_float = reader.read_double(wire_type)?,
                _ => reader.skip_field(field, wire_type)?,
            }
        }
        Ok(bucket)
    }
}

fn span(buf: &[u8]) -> Result<Span> {
    let mut span = Span::default();
    let mut reader = Reader::new(buf);
    while let Some((field, wire_type)) = reader.field()? {
        match field {
            1 => span.offset = reader.read_sint32(wire_type)?,
            2 => span.length = reader.read_u32(wire_type)?,
            _ => reader.skip_field(field, wire_type)?,
        }
    }
    Ok(span)
}

/// `Metric`. An absent `gauge`, `counter`, `summary`, `untyped` or `histogram` field decodes
/// to its default value, which the parser reads the same way as Go reads a nil message.
#[derive(Debug, Default)]
pub(crate) struct Metric<'a> {
    pub(crate) label: Vec<(&'a str, &'a str)>,
    pub(crate) gauge: f64,
    pub(crate) counter: Counter,
    pub(crate) summary: Summary,
    pub(crate) untyped: f64,
    pub(crate) histogram: Histogram,
    pub(crate) timestamp_ms: i64,
    /// Labels of the counter exemplar. A repeated `counter` field merges into the same
    /// exemplar, so it gets its own buffer to keep its labels contiguous without copying.
    pub(crate) counter_exemplar_labels: Vec<(&'a str, &'a str)>,
    /// Labels of the histogram exemplars, indexed by [`Exemplar`].
    pub(crate) exemplar_labels: Vec<(&'a str, &'a str)>,
}

impl<'a> Metric<'a> {
    /// Empties `self` and keeps the capacity of its buffers for another input.
    pub(crate) fn recycle<'b>(mut self) -> Metric<'b> {
        self.clear();
        Metric {
            label: recycle(self.label),
            gauge: self.gauge,
            counter: self.counter,
            summary: self.summary,
            untyped: self.untyped,
            histogram: self.histogram,
            timestamp_ms: self.timestamp_ms,
            counter_exemplar_labels: recycle(self.counter_exemplar_labels),
            exemplar_labels: recycle(self.exemplar_labels),
        }
    }

    /// Heap capacity of the buffers of `self`.
    pub(crate) fn retained_memory_bytes(&self) -> usize {
        let histogram = &self.histogram;
        (self.label.capacity()
            + self.counter_exemplar_labels.capacity()
            + self.exemplar_labels.capacity())
            * size_of::<(&str, &str)>()
            + self.summary.quantile.capacity() * size_of::<Quantile>()
            + histogram.bucket.capacity() * size_of::<Bucket>()
            + (histogram.negative_span.capacity() + histogram.positive_span.capacity())
                * size_of::<Span>()
            + (histogram.negative_delta.capacity() + histogram.positive_delta.capacity())
                * size_of::<i64>()
            + (histogram.negative_count.capacity() + histogram.positive_count.capacity())
                * size_of::<f64>()
            + histogram.exemplars.capacity() * size_of::<Exemplar>()
    }

    /// Replaces `self` with the metric encoded in `buf`, keeping buffer capacity.
    pub(crate) fn decode(&mut self, buf: &'a [u8]) -> Result<()> {
        self.clear();
        let mut reader = Reader::new(buf);
        while let Some((field, wire_type)) = reader.field()? {
            match field {
                1 => self
                    .label
                    .push(label_pair(reader.read_message(wire_type)?)?),
                2 => merge_value(&mut self.gauge, reader.read_message(wire_type)?)?,
                3 => self.merge_counter(reader.read_message(wire_type)?)?,
                4 => self.summary.merge(reader.read_message(wire_type)?)?,
                5 => merge_value(&mut self.untyped, reader.read_message(wire_type)?)?,
                6 => self.timestamp_ms = reader.read_i64(wire_type)?,
                7 => self
                    .histogram
                    .merge(&mut self.exemplar_labels, reader.read_message(wire_type)?)?,
                _ => reader.skip_field(field, wire_type)?,
            }
        }
        Ok(())
    }

    fn clear(&mut self) {
        self.label.clear();
        self.gauge = 0.0;
        self.counter = Counter::default();
        self.summary.sample_count = 0;
        self.summary.sample_sum = 0.0;
        self.summary.quantile.clear();
        self.summary.start_timestamp = None;
        self.untyped = 0.0;
        self.histogram.clear();
        self.timestamp_ms = 0;
        self.counter_exemplar_labels.clear();
        self.exemplar_labels.clear();
    }

    fn merge_counter(&mut self, buf: &'a [u8]) -> Result<()> {
        let counter = &mut self.counter;
        let mut reader = Reader::new(buf);
        while let Some((field, wire_type)) = reader.field()? {
            match field {
                1 => counter.value = reader.read_double(wire_type)?,
                2 => Exemplar::merge(
                    &mut counter.exemplar,
                    &mut self.counter_exemplar_labels,
                    reader.read_message(wire_type)?,
                )?,
                3 => Timestamp::merge(
                    &mut counter.start_timestamp,
                    reader.read_message(wire_type)?,
                )?,
                _ => reader.skip_field(field, wire_type)?,
            }
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "dto"))]
mod tests {
    use prost::Message;

    use super::*;
    use crate::dto;

    fn exemplar(id: &str, value: f64) -> dto::Exemplar {
        dto::Exemplar {
            label: vec![dto::LabelPair {
                name: "id".to_owned(),
                value: id.to_owned(),
            }],
            value,
            timestamp: Some(prost_types::Timestamp {
                seconds: 1,
                nanos: 2_000_000,
            }),
        }
    }

    fn assert_exemplar(
        buffer: &[(&str, &str)],
        got: Option<&Exemplar>,
        want: Option<&dto::Exemplar>,
    ) {
        let (Some(got), Some(want)) = (got, want) else {
            assert_eq!(got.is_some(), want.is_some());
            return;
        };
        let labels: Vec<_> = want
            .label
            .iter()
            .map(|label| (label.name.as_str(), label.value.as_str()))
            .collect();
        assert_eq!(got.labels(buffer), labels);
        assert_eq!(got.value.to_bits(), want.value.to_bits());
        assert_eq!(got.timestamp, timestamp(want.timestamp.as_ref()));
    }

    fn timestamp(want: Option<&prost_types::Timestamp>) -> Option<Timestamp> {
        want.map(|want| Timestamp {
            seconds: want.seconds,
            nanos: want.nanos,
        })
    }

    fn prost_timestamp(seconds: i64, nanos: i32) -> Option<prost_types::Timestamp> {
        Some(prost_types::Timestamp { seconds, nanos })
    }

    /// Checks every field `decode` returns against the prost-decoded `want`.
    fn assert_matches_prost(metric: &Metric<'_>, want: &dto::Metric) {
        let labels: Vec<_> = want
            .label
            .iter()
            .map(|label| (label.name.as_str(), label.value.as_str()))
            .collect();
        assert_eq!(metric.label, labels);
        assert_eq!(metric.timestamp_ms, want.timestamp_ms);
        assert_eq!(metric.gauge, want.gauge.as_ref().map_or(0.0, |g| g.value));
        assert_eq!(
            metric.untyped,
            want.untyped.as_ref().map_or(0.0, |u| u.value)
        );
        let counter = want.counter.clone().unwrap_or_default();
        assert_eq!(metric.counter.value, counter.value);
        assert_exemplar(
            &metric.counter_exemplar_labels,
            metric.counter.exemplar.as_ref(),
            counter.exemplar.as_ref(),
        );
        assert_eq!(
            metric.counter.start_timestamp,
            timestamp(counter.start_timestamp.as_ref())
        );
        let summary = want.summary.clone().unwrap_or_default();
        assert_eq!(metric.summary.sample_count, summary.sample_count);
        assert_eq!(metric.summary.sample_sum, summary.sample_sum);
        assert_eq!(
            metric.summary.start_timestamp,
            timestamp(summary.start_timestamp.as_ref())
        );
        let quantiles: Vec<_> = summary
            .quantile
            .iter()
            .map(|q| Quantile {
                quantile: q.quantile,
                value: q.value,
            })
            .collect();
        assert_eq!(metric.summary.quantile, quantiles);
        let histogram = want.histogram.clone().unwrap_or_default();
        let got = &metric.histogram;
        assert_eq!(got.sample_count, histogram.sample_count);
        assert_eq!(got.sample_count_float, histogram.sample_count_float);
        assert_eq!(got.sample_sum, histogram.sample_sum);
        assert_eq!(
            got.start_timestamp,
            timestamp(histogram.start_timestamp.as_ref())
        );
        assert_eq!(got.schema, histogram.schema);
        assert_eq!(got.zero_threshold, histogram.zero_threshold);
        assert_eq!(got.zero_count, histogram.zero_count);
        assert_eq!(got.zero_count_float, histogram.zero_count_float);
        assert_eq!(got.positive_delta, histogram.positive_delta);
        assert_eq!(got.negative_delta, histogram.negative_delta);
        assert_eq!(got.positive_count, histogram.positive_count);
        assert_eq!(got.negative_count, histogram.negative_count);
        let spans = |spans: &[dto::BucketSpan]| -> Vec<Span> {
            spans
                .iter()
                .map(|s| Span {
                    offset: s.offset,
                    length: s.length,
                })
                .collect()
        };
        assert_eq!(got.positive_span, spans(&histogram.positive_span));
        assert_eq!(got.negative_span, spans(&histogram.negative_span));
        assert_eq!(got.bucket.len(), histogram.bucket.len());
        for (got_bucket, want_bucket) in got.bucket.iter().zip(&histogram.bucket) {
            assert_eq!(got_bucket.upper_bound, want_bucket.upper_bound);
            assert_eq!(got_bucket.cumulative_count, want_bucket.cumulative_count);
            assert_eq!(
                got_bucket.cumulative_count_float,
                want_bucket.cumulative_count_float
            );
            assert_exemplar(
                &metric.exemplar_labels,
                got_bucket.exemplar.as_ref(),
                want_bucket.exemplar.as_ref(),
            );
        }
        assert_eq!(got.exemplars.len(), histogram.exemplars.len());
        for (got_exemplar, want_exemplar) in got.exemplars.iter().zip(&histogram.exemplars) {
            assert_exemplar(
                &metric.exemplar_labels,
                Some(got_exemplar),
                Some(want_exemplar),
            );
        }
    }

    fn sample_metric() -> dto::Metric {
        dto::Metric {
            label: vec![
                dto::LabelPair {
                    name: "b".to_owned(),
                    value: "2".to_owned(),
                },
                dto::LabelPair {
                    name: "a".to_owned(),
                    value: "ü".to_owned(),
                },
            ],
            gauge: Some(dto::Gauge { value: 2.5 }),
            counter: Some(dto::Counter {
                value: 3.5,
                exemplar: Some(exemplar("c", 1.0)),
                start_timestamp: prost_timestamp(3, 4),
            }),
            summary: Some(dto::Summary {
                sample_count: 4,
                sample_sum: 1.5,
                quantile: vec![dto::Quantile {
                    quantile: 0.5,
                    value: 7.0,
                }],
                start_timestamp: prost_timestamp(5, 6),
            }),
            untyped: Some(dto::Untyped { value: 6.5 }),
            histogram: Some(dto::Histogram {
                sample_count: 9,
                sample_count_float: 9.5,
                sample_sum: 4.5,
                bucket: vec![dto::Bucket {
                    cumulative_count: 3,
                    cumulative_count_float: 3.5,
                    upper_bound: 0.25,
                    exemplar: Some(exemplar("b", 0.1)),
                }],
                start_timestamp: prost_timestamp(7, 8),
                schema: -3,
                zero_threshold: 0.125,
                zero_count: 1,
                zero_count_float: 1.5,
                negative_span: vec![dto::BucketSpan {
                    offset: 1,
                    length: 2,
                }],
                negative_delta: vec![2, -1],
                negative_count: vec![1.0, 2.5],
                positive_span: vec![dto::BucketSpan {
                    offset: -2,
                    length: 2,
                }],
                positive_delta: vec![-1, 4],
                positive_count: vec![0.5, 4.0],
                exemplars: vec![exemplar("h1", 2.0), exemplar("h2", 3.0)],
            }),
            timestamp_ms: -7,
        }
    }

    #[test]
    fn decodes_metric_like_prost() {
        let want = sample_metric();
        let encoded = want.encode_to_vec();
        let mut metric = Metric::default();
        metric.decode(&encoded).unwrap();
        assert_matches_prost(&metric, &want);

        // A reused metric must not keep anything from the previous one.
        let empty = dto::Metric::default().encode_to_vec();
        metric.decode(&empty).unwrap();
        assert_matches_prost(&metric, &dto::Metric::default());
        assert!(metric.counter_exemplar_labels.is_empty());
        assert!(metric.exemplar_labels.is_empty());
    }

    #[test]
    fn merges_repeated_message_fields_like_prost() {
        // Concatenated encodings of the same message merge: scalars are replaced, repeated
        // fields appended, and message fields merged recursively.
        // `second` sets fields `first` leaves unset, or empty messages, so a merge that resets
        // a field fails. Timestamps merge `seconds` from `first` and `nanos` from `second`.
        let mut first = sample_metric();
        first.counter.as_mut().unwrap().start_timestamp = prost_timestamp(3, 0);
        first.summary.as_mut().unwrap().sample_sum = 0.0;
        first.histogram.as_mut().unwrap().zero_threshold = 0.0;
        let second = dto::Metric {
            label: first.label[..1].to_vec(),
            gauge: Some(dto::Gauge::default()),
            counter: Some(dto::Counter {
                value: 8.0,
                exemplar: Some(exemplar("d", 5.0)),
                start_timestamp: prost_timestamp(0, 4),
            }),
            summary: Some(dto::Summary {
                sample_sum: 2.5,
                ..Default::default()
            }),
            untyped: Some(dto::Untyped::default()),
            histogram: Some(dto::Histogram {
                zero_threshold: 0.5,
                positive_delta: vec![1],
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut encoded = first.encode_to_vec();
        encoded.extend(second.encode_to_vec());

        let want = dto::Metric::decode(encoded.as_slice()).unwrap();
        assert_eq!(
            want.counter.as_ref().unwrap().start_timestamp,
            prost_timestamp(3, 4)
        );
        assert_eq!(
            want.counter
                .as_ref()
                .unwrap()
                .exemplar
                .as_ref()
                .unwrap()
                .label
                .len(),
            2
        );
        let mut metric = Metric::default();
        metric.decode(&encoded).unwrap();
        assert_matches_prost(&metric, &want);
    }

    #[test]
    fn reads_unpacked_repeated_fields_and_skips_unknown_fields() {
        let mut encoded = Vec::new();
        // Histogram (field 7) with unpacked positive_delta (13) and positive_count (14).
        let mut histogram = Vec::new();
        prost::encoding::sint64::encode(13, &-2, &mut histogram);
        prost::encoding::sint64::encode(13, &3, &mut histogram);
        prost::encoding::double::encode(14, &1.5, &mut histogram);
        // Unknown fields of every wire type, including a nested group.
        prost::encoding::uint64::encode(99, &1, &mut histogram);
        prost::encoding::fixed32::encode(98, &1, &mut histogram);
        prost::encoding::double::encode(97, &1.0, &mut histogram);
        prost::encoding::string::encode(96, &"x".to_owned(), &mut histogram);
        histogram.extend([0xab, 0x06, 0xb3, 0x06, 0x08, 0x01, 0xb4, 0x06, 0xac, 0x06]);
        prost::encoding::bytes::encode(7, &histogram, &mut encoded);

        let want = dto::Metric::decode(encoded.as_slice()).unwrap();
        let mut metric = Metric::default();
        metric.decode(&encoded).unwrap();
        assert_eq!(metric.histogram.positive_delta, [-2, 3]);
        assert_matches_prost(&metric, &want);
    }

    #[test]
    fn alternating_counter_and_histogram_exemplars_grow_linearly() {
        // Each round merges one more label into the counter exemplar and adds one bucket
        // exemplar label. A shared label buffer copied the counter labels on every round.
        let counter = dto::Metric {
            counter: Some(dto::Counter {
                exemplar: Some(exemplar("c", 1.0)),
                ..Default::default()
            }),
            ..Default::default()
        }
        .encode_to_vec();
        let histogram = dto::Metric {
            histogram: Some(dto::Histogram {
                bucket: vec![dto::Bucket {
                    exemplar: Some(exemplar("b", 1.0)),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        }
        .encode_to_vec();
        let rounds = 10_000;
        let mut encoded = Vec::new();
        for _ in 0..rounds {
            encoded.extend(&counter);
            encoded.extend(&histogram);
        }

        let mut metric = Metric::default();
        metric.decode(&encoded).unwrap();
        assert_eq!(metric.counter_exemplar_labels.len(), rounds);
        assert_eq!(metric.exemplar_labels.len(), rounds);
        let counter_exemplar = metric.counter.exemplar.unwrap();
        assert_eq!(
            counter_exemplar
                .labels(&metric.counter_exemplar_labels)
                .len(),
            rounds
        );
        assert_eq!(metric.histogram.bucket.len(), rounds);
    }

    #[test]
    fn rejects_what_prost_rejects() {
        let mut bad_utf8 = Vec::new();
        prost::encoding::bytes::encode(1, &vec![0xff], &mut bad_utf8);
        let mut label = Vec::new();
        prost::encoding::bytes::encode(1, &bad_utf8, &mut label);
        let mut key_too_large = Vec::new();
        prost::encoding::encode_varint((1 << 32) | 8, &mut key_too_large);
        key_too_large.push(0x01);

        let cases: [&[u8]; 14] = [
            // Truncated varint.
            &[0x30, 0x80],
            // 10th varint byte above 1, then an 11-byte varint.
            &[
                0x30, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02,
            ],
            &[
                0x30, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
            ],
            // Key above `u32::MAX`.
            &key_too_large,
            // Unterminated group 99, and group 99 closed by end group 100.
            &[0x9b, 0x06],
            &[0x9b, 0x06, 0xa4, 0x06],
            // Histogram with a truncated packed `positive_count` double.
            &[0x3a, 0x05, 0x72, 0x03, 0x00, 0x00, 0x00],
            // Histogram with a truncated packed `positive_delta` sint64.
            &[0x3a, 0x03, 0x6a, 0x01, 0x80],
            // Field number 0.
            &[0x00, 0x01],
            // Wire type 7.
            &[0x0f],
            // Length past the end.
            &[0x0a, 0x05, 0x00],
            // `timestamp_ms` with the fixed64 wire type.
            &[0x31, 0, 0, 0, 0, 0, 0, 0, 0],
            // Unmatched end group.
            &[0x0c],
            &label,
        ];
        for case in cases {
            assert!(
                dto::Metric::decode(case).is_err(),
                "prost accepts {case:x?}"
            );
            assert!(
                matches!(
                    Metric::default().decode(case),
                    Err(ParseError::InvalidProtobuf(_))
                ),
                "accepted {case:x?}"
            );
        }
    }

    #[test]
    fn limits_group_nesting_like_prost() {
        let nested_groups = |depth: usize| {
            let mut encoded = [0x9b, 0x06].repeat(depth);
            encoded.extend([0x9c, 0x06].repeat(depth));
            encoded
        };
        let limit = RECURSION_LIMIT as usize;
        let deepest = nested_groups(limit);
        assert!(dto::Metric::decode(deepest.as_slice()).is_ok());
        Metric::default().decode(&deepest).unwrap();
        let too_deep = nested_groups(limit + 1);
        assert!(dto::Metric::decode(too_deep.as_slice()).is_err());
        assert!(matches!(
            Metric::default().decode(&too_deep),
            Err(ParseError::InvalidProtobuf(_))
        ));
    }

    #[test]
    fn decodes_family_without_metrics() {
        let family = dto::MetricFamily {
            name: "m".to_owned(),
            help: "h".to_owned(),
            r#type: dto::MetricType::Gauge as i32,
            unit: "seconds".to_owned(),
            metric: vec![sample_metric(), dto::Metric::default()],
        };
        // Offsets are into the whole input, not the message.
        let input = [b"xyz".as_slice(), &family.encode_to_vec()].concat();
        let input = input.as_slice();
        let mut decoded = MetricFamily::default();
        decoded
            .decode(input, ByteSpan::new(3, input.len()))
            .unwrap();
        assert_eq!(
            (
                &input[decoded.name],
                &input[decoded.help],
                decoded.r#type,
                &input[decoded.unit]
            ),
            (b"m".as_slice(), b"h".as_slice(), 1, b"seconds".as_slice())
        );
        assert_eq!(decoded.metrics.len(), 2);
        assert_eq!(&input[decoded.metrics[0]], sample_metric().encode_to_vec());
        assert!(input[decoded.metrics[1]].is_empty());
        decoded.decode(input, ByteSpan::default()).unwrap();
        let empty = ByteSpan::default();
        assert_eq!(
            (decoded.name, decoded.help, decoded.r#type, decoded.unit),
            (empty, empty, 0, empty)
        );
        assert!(decoded.metrics.is_empty());
    }

    #[test]
    fn recycle_keeps_capacity() {
        let encoded = sample_metric().encode_to_vec();
        let mut metric = Metric::default();
        metric.decode(&encoded).unwrap();
        assert!(!metric.exemplar_labels.is_empty());
        let retained = metric.retained_memory_bytes();
        let recycled: Metric<'static> = metric.recycle();
        assert!(retained > 0);
        assert_matches_prost(&recycled, &dto::Metric::default());
        assert!(recycled.counter_exemplar_labels.is_empty());
        assert!(recycled.exemplar_labels.is_empty());
        assert_eq!(recycled.retained_memory_bytes(), retained);
    }
}
