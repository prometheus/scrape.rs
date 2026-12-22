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

//! Port of Go's [`NHCBParser`](https://github.com/prometheus/prometheus/blob/v0.315.1/model/textparse/nhcbparse.go)
//! and the text half of [`convertnhcb`](https://github.com/prometheus/prometheus/blob/v0.315.1/util/convertnhcb/convertnhcb.go).

use std::borrow::Cow;
use std::mem;

use super::protobufparse::{fill_converted_nhcb, insert_nhcb_bucket};
use super::{
    BUCKET_LABEL, CounterResetHint, Entry, Histogram, HistogramRef, LabelsBuffer,
    METRIC_NAME_LABEL, MetricType, ParseError, Parser, parse_go_float,
};

type Label<'a> = (Cow<'a, str>, Cow<'a, str>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Start,
    Collecting,
    Emitting,
    /// An exponential histogram with the same labels came first, so its classic series are
    /// not converted.
    Inhibiting,
}

/// Wraps a text [`Parser`] and returns the classic `_bucket`, `_sum`, and `_count` series of
/// each histogram as one native histogram with custom buckets (NHCB), like Go's `NHCBParser` in
/// Prometheus's scrape loop. Series Go does not convert are returned as they are, and a
/// histogram Go rejects, for example with buckets that are not cumulative, is dropped.
pub struct NhcbParser<'a, P> {
    parser: P,
    state: State,
    /// Entry of `parser`, `None` at the end of the input, held back while the NHCB it completed
    /// is returned.
    entry: Option<Entry>,
    /// Timestamp of the last series or histogram of `parser`, which Go also returns for an NHCB.
    timestamp: Option<i64>,
    type_name: Vec<u8>,
    metric_type: MetricType,
    /// Labels of the current series of `parser`, read only in `histogram` families.
    labels: LabelsBuffer<'a>,
    exemplar_labels: LabelsBuffer<'a>,
    /// Name and labels, without `__name__` and `le`, of the last histogram, to tell whether a
    /// series belongs to it.
    last_name: Cow<'a, str>,
    last_labels: Vec<Label<'a>>,
    temp_histogram: TempHistogram,
    collecting: Collected<'a>,
    emitting: Collected<'a>,
    int_histogram: Histogram<u64, i64>,
    float_histogram: Histogram<f64, f64>,
    is_float_histogram: bool,
}

/// What an NHCB returns besides its value.
#[derive(Default)]
struct Collected<'a> {
    labels: Vec<Label<'a>>,
    series: Vec<u8>,
    start_timestamp: Option<i64>,
    /// Value, timestamp, and end of the labels in `exemplar_labels` of each exemplar.
    exemplars: Vec<(f64, Option<i64>, usize)>,
    exemplar_labels: Vec<Label<'a>>,
    next_exemplar: usize,
}

impl Collected<'_> {
    fn clear_exemplars(&mut self) {
        self.exemplars.clear();
        self.exemplar_labels.clear();
        self.next_exemplar = 0;
    }
}

impl<'a, P: Parser<'a>> NhcbParser<'a, P> {
    /// Wraps `parser`.
    pub fn new(parser: P) -> Self {
        Self {
            parser,
            state: State::Start,
            entry: None,
            timestamp: None,
            type_name: Vec::new(),
            metric_type: MetricType::Unknown,
            labels: LabelsBuffer::new(),
            exemplar_labels: LabelsBuffer::new(),
            last_name: Cow::Borrowed(""),
            last_labels: Vec::new(),
            temp_histogram: TempHistogram::default(),
            collecting: Collected::default(),
            emitting: Collected::default(),
            int_histogram: Histogram::default(),
            float_histogram: Histogram::default(),
            is_float_histogram: false,
        }
    }

    /// Go's `differentMetric`: whether the current series does not belong to the last histogram.
    fn different_metric(&self) -> bool {
        if self.metric_type != MetricType::Histogram {
            return true;
        }
        let (_, name) = histogram_base_name(self.labels.get(METRIC_NAME_LABEL).unwrap_or(""));
        name != self.last_name
            || !self
                .labels
                .iter()
                .filter(|&(name, _)| name != METRIC_NAME_LABEL && name != BUCKET_LABEL)
                .eq(self
                    .last_labels
                    .iter()
                    .map(|(name, value)| (name.as_ref(), value.as_ref())))
    }

    fn store_exponential_labels(&mut self) {
        self.last_name = self.metric_name(None);
        self.last_labels.clear();
        self.last_labels.extend(
            self.labels
                .as_slice()
                .iter()
                .filter(|(name, _)| name != METRIC_NAME_LABEL)
                .cloned(),
        );
    }

    /// The `__name__` label of the current series, cut to `len` bytes.
    fn metric_name(&self, len: Option<usize>) -> Cow<'a, str> {
        let name = self
            .labels
            .as_slice()
            .iter()
            .find(|(name, _)| name == METRIC_NAME_LABEL)
            .map_or(&Cow::Borrowed(""), |(_, value)| value);
        let len = len.unwrap_or(name.len());
        match name {
            Cow::Borrowed(name) => Cow::Borrowed(&name[..len]),
            Cow::Owned(name) => Cow::Owned(name[..len].to_owned()),
        }
    }

    /// Go's `handleClassicHistogramSeries`: collects the current series into the histogram and
    /// returns `true` if it is a classic histogram series.
    fn handle_classic_series(&mut self) -> bool {
        if self.metric_type != MetricType::Histogram {
            return false;
        }
        let (suffix, name) = histogram_base_name(self.labels.get(METRIC_NAME_LABEL).unwrap_or(""));
        if name.as_bytes() != self.type_name {
            return false;
        }
        let name_len = name.len();
        let value = self.parser.series().2;
        match suffix {
            Suffix::Bucket => {
                let Some(bound) = self
                    .labels
                    .get(BUCKET_LABEL)
                    .and_then(parse_go_float)
                    .filter(|bound| !bound.is_nan())
                else {
                    return false;
                };
                self.collect(name_len);
                self.temp_histogram.set_bucket_count(bound, value);
            }
            Suffix::Count => {
                self.collect(name_len);
                self.temp_histogram.set_count(value);
            }
            Suffix::Sum => {
                self.collect(name_len);
                self.temp_histogram.sum = value;
            }
            Suffix::None => return false,
        }
        true
    }

    /// Go's `processClassicHistogramSeries` without the update of the histogram.
    fn collect(&mut self, name_len: usize) {
        if self.state != State::Collecting {
            let name = self.metric_name(Some(name_len));
            self.last_labels.clear();
            self.collecting.labels.clear();
            for (label, value) in self.labels.as_slice() {
                if label == METRIC_NAME_LABEL {
                    self.collecting.labels.push((label.clone(), name.clone()));
                } else if label != BUCKET_LABEL {
                    self.last_labels.push((label.clone(), value.clone()));
                    self.collecting.labels.push((label.clone(), value.clone()));
                }
            }
            self.last_name = name;
            self.collecting.start_timestamp = self.parser.start_timestamp();
            self.state = State::Collecting;
        }
        while let Some((value, timestamp)) = self.parser.exemplar(&mut self.exemplar_labels) {
            let labels = &mut self.collecting.exemplar_labels;
            labels.extend_from_slice(self.exemplar_labels.as_slice());
            self.collecting
                .exemplars
                .push((value, timestamp, labels.len()));
        }
    }

    /// Go's `processNHCB`: converts the collected histogram and returns `true` if it is ready to
    /// be returned.
    fn process_nhcb(&mut self) -> bool {
        if self.state != State::Collecting {
            return false;
        }
        let converted = self
            .temp_histogram
            .convert(&mut self.int_histogram, &mut self.float_histogram);
        if let Some(is_float_histogram) = converted {
            self.is_float_histogram = is_float_histogram;
            mem::swap(&mut self.collecting, &mut self.emitting);
            write_series(&mut self.emitting.series, &self.emitting.labels);
            self.state = State::Emitting;
        } else {
            self.state = State::Start;
        }
        self.temp_histogram.reset();
        self.collecting.clear_exemplars();
        self.collecting.start_timestamp = None;
        converted.is_some()
    }
}

impl<'a, P: Parser<'a>> Parser<'a> for NhcbParser<'a, P> {
    fn next_entry(&mut self) -> Result<Option<Entry>, ParseError> {
        loop {
            if self.state == State::Emitting {
                self.state = State::Start;
                self.emitting.clear_exemplars();
                if self.entry == Some(Entry::Series) && self.handle_classic_series() {
                    continue;
                }
                return Ok(self.entry);
            }
            self.entry = self.parser.next_entry()?;
            let Some(entry) = self.entry else {
                return Ok(self.process_nhcb().then_some(Entry::Histogram));
            };
            match entry {
                Entry::Series => {
                    self.timestamp = self.parser.series().1;
                    if self.metric_type == MetricType::Histogram {
                        self.parser.labels(&mut self.labels);
                    }
                    let is_nhcb = match self.state {
                        State::Collecting => {
                            if self.different_metric() && self.process_nhcb() {
                                return Ok(Some(Entry::Histogram));
                            }
                            self.handle_classic_series()
                        }
                        State::Inhibiting => {
                            self.different_metric() && {
                                self.state = State::Start;
                                self.handle_classic_series()
                            }
                        }
                        State::Start | State::Emitting => self.handle_classic_series(),
                    };
                    if is_nhcb {
                        continue;
                    }
                    return Ok(Some(entry));
                }
                Entry::Histogram => {
                    self.state = State::Inhibiting;
                    self.timestamp = self.parser.histogram().1;
                    self.parser.labels(&mut self.labels);
                    self.store_exponential_labels();
                }
                Entry::Type => {
                    let (name, metric_type) = self.parser.metric_type();
                    self.type_name.clear();
                    self.type_name.extend_from_slice(name);
                    self.metric_type = metric_type;
                }
                _ => {}
            }
            if self.process_nhcb() {
                return Ok(Some(Entry::Histogram));
            }
            return Ok(Some(entry));
        }
    }

    fn pos(&self) -> usize {
        self.parser.pos()
    }

    fn help(&self) -> (&[u8], Cow<'_, [u8]>) {
        self.parser.help()
    }

    fn metric_type(&self) -> (&[u8], MetricType) {
        self.parser.metric_type()
    }

    fn comment(&self) -> &'a [u8] {
        self.parser.comment()
    }

    fn unit(&self) -> (&[u8], &[u8]) {
        self.parser.unit()
    }

    fn series(&self) -> (&[u8], Option<i64>, f64) {
        self.parser.series()
    }

    fn histogram(&self) -> (&[u8], Option<i64>, HistogramRef<'_>) {
        if self.state != State::Emitting {
            return self.parser.histogram();
        }
        let histogram = if self.is_float_histogram {
            HistogramRef::Float(&self.float_histogram)
        } else {
            HistogramRef::Int(&self.int_histogram)
        };
        (&self.emitting.series, self.timestamp, histogram)
    }

    fn labels(&self, buf: &mut LabelsBuffer<'a>) {
        if self.state != State::Emitting {
            return self.parser.labels(buf);
        }
        buf.clear();
        for (name, value) in &self.emitting.labels {
            buf.push(name.clone(), value.clone());
        }
    }

    fn exemplar(&mut self, buf: &mut LabelsBuffer<'a>) -> Option<(f64, Option<i64>)> {
        if self.state != State::Emitting {
            return self.parser.exemplar(buf);
        }
        buf.clear();
        let emitting = &mut self.emitting;
        let &(value, timestamp, end) = emitting.exemplars.get(emitting.next_exemplar)?;
        let start = emitting
            .next_exemplar
            .checked_sub(1)
            .map_or(0, |previous| emitting.exemplars[previous].2);
        for (name, label_value) in &emitting.exemplar_labels[start..end] {
            buf.push(name.clone(), label_value.clone());
        }
        emitting.next_exemplar += 1;
        Some((value, timestamp))
    }

    fn start_timestamp(&mut self) -> Option<i64> {
        match self.state {
            State::Start | State::Inhibiting => {
                matches!(self.entry, Some(Entry::Series | Entry::Histogram))
                    .then(|| self.parser.start_timestamp())
                    .flatten()
            }
            State::Collecting => self.collecting.start_timestamp,
            State::Emitting => self.emitting.start_timestamp,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Suffix {
    None,
    Bucket,
    Sum,
    Count,
}

/// Go's `convertnhcb.GetHistogramMetricBaseName`.
fn histogram_base_name(name: &str) -> (Suffix, &str) {
    [
        ("_bucket", Suffix::Bucket),
        ("_sum", Suffix::Sum),
        ("_count", Suffix::Count),
    ]
    .into_iter()
    .find_map(|(suffix, kind)| Some((kind, name.strip_suffix(suffix)?)))
    .unwrap_or((Suffix::None, name))
}

/// Go's `convertnhcb.TempHistogram`. A rejected histogram has no error text, because Go's
/// `NHCBParser` drops it without returning one.
#[derive(Debug, Default)]
struct TempHistogram {
    /// `(upper_bound, cumulative_count)`, sorted by upper bound.
    buckets: Vec<(f64, f64)>,
    count: Option<f64>,
    sum: f64,
    rejected: bool,
}

impl TempHistogram {
    fn reset(&mut self) {
        self.buckets.clear();
        self.count = None;
        self.sum = 0.0;
        self.rejected = false;
    }

    fn set_bucket_count(&mut self, upper_bound: f64, cumulative_count: f64) {
        self.rejected = self.rejected
            || insert_nhcb_bucket(&mut self.buckets, upper_bound, cumulative_count).is_err();
    }

    fn set_count(&mut self, count: f64) {
        if self.rejected {
            return;
        }
        if count < 0.0 {
            self.rejected = true;
            return;
        }
        self.count = Some(count);
    }

    /// Go's `Convert`: fills `int_target`, or `float_target` when a count is not a whole number.
    /// Returns `Some(true)` for a float histogram, and `None` if the histogram is rejected.
    fn convert(
        &mut self,
        int_target: &mut Histogram<u64, i64>,
        float_target: &mut Histogram<f64, f64>,
    ) -> Option<bool> {
        if self.rejected {
            return None;
        }
        let last = self.buckets.last().copied();
        // Without a `_count` series, the count is the highest bucket's count.
        let count = self
            .count
            .or(last.map(|(_, cumulative_count)| cumulative_count))
            .unwrap_or(0.0);
        if last.is_none_or(|(upper_bound, _)| upper_bound != f64::INFINITY) {
            self.buckets.push((f64::INFINITY, count));
        }
        let last_count = self.buckets[self.buckets.len() - 1].1;
        // NaN counts never match, like in Go.
        (count == last_count).then(|| {
            fill_converted_nhcb(
                count,
                self.sum,
                &self.buckets,
                int_target,
                float_target,
                CounterResetHint::Unknown,
            )
        })
    }
}

/// Writes Go's series string of an NHCB: the metric name, followed by the other labels in the
/// format of Go's `Labels.StringNoSpace` when there are any.
fn write_series(out: &mut Vec<u8>, labels: &[Label<'_>]) {
    out.clear();
    let mut others = labels
        .iter()
        .filter(|(name, _)| name != METRIC_NAME_LABEL)
        .peekable();
    if let Some((_, name)) = labels.iter().find(|(name, _)| name == METRIC_NAME_LABEL) {
        out.extend_from_slice(name.as_bytes());
    }
    if others.peek().is_none() {
        return;
    }
    out.push(b'{');
    for (index, (name, value)) in others.enumerate() {
        if index > 0 {
            out.push(b',');
        }
        if is_legacy_label_name(name) {
            out.extend_from_slice(name.as_bytes());
        } else {
            go_quote(out, name);
        }
        out.push(b'=');
        go_quote(out, value);
    }
    out.push(b'}');
}

/// Go's `model.LegacyValidation.IsValidLabelName`.
fn is_legacy_label_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Go's `strconv.Quote`. Go escapes the characters `unicode.IsPrint` rejects, and Rust has no
/// such table, so a non-ASCII character is escaped when it is a control or white space
/// character, which are all below U+10000. Other non-printable characters, such as format
/// characters, stay as they are.
fn go_quote(out: &mut Vec<u8>, text: &str) {
    out.push(b'"');
    for character in text.chars() {
        match character {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\x07' => out.extend_from_slice(b"\\a"),
            '\x08' => out.extend_from_slice(b"\\b"),
            '\x0c' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\x0b' => out.extend_from_slice(b"\\v"),
            ' '..='~' => out.push(character as u8),
            '\0'..='\x7f' => {
                out.extend_from_slice(format!("\\x{:02x}", character as u32).as_bytes())
            }
            _ if character.is_control() || character.is_whitespace() => {
                out.extend_from_slice(format!("\\u{:04x}", character as u32).as_bytes());
            }
            _ => {
                let mut utf8 = [0; 4];
                out.extend_from_slice(character.encode_utf8(&mut utf8).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::OpenMetricsParser;

    #[test]
    fn returns_only_the_exemplars_of_each_nhcb() {
        let input = b"# TYPE a histogram\na_bucket{le=\"+Inf\"} 1 # {id=\"a\"} 1\n\
            # TYPE b histogram\nb_bucket{le=\"+Inf\"} 1 # {id=\"b\"} 2\n\
            # TYPE c histogram\nc_bucket{le=\"+Inf\"} 1 # {id=\"c\"} 3\n# EOF\n";
        let mut parser = NhcbParser::new(OpenMetricsParser::new(input));
        let mut labels = LabelsBuffer::new();
        let mut exemplars = Vec::new();
        while let Some(entry) = parser.next_entry().unwrap() {
            parser.labels(&mut labels);
            // The exemplars of the first histograms are left unread.
            if entry == Entry::Histogram && labels.get(METRIC_NAME_LABEL) == Some("c") {
                while let Some((value, _)) = parser.exemplar(&mut labels) {
                    exemplars.push((value, labels.get("id").map(str::to_owned)));
                }
            }
        }
        assert_eq!(exemplars, [(3.0, Some("c".to_owned()))]);
        assert_eq!(parser.pos(), input.len());
    }
}
