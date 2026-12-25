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

//! OpenMetrics 2.0 text format parser, a port of
//! [`openmetrics2parse.go`](https://github.com/prometheus/prometheus/blob/v0.315.1/model/textparse/openmetrics2parse.go)
//! with default `ParserOptions`.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::HashSet;
use std::ops::Range;

use super::float::{FloatBuf, common_openmetrics_float, format_openmetrics_float, parse_go_float};
use super::omlex::{Lexer, LexerState, Token};
use super::omparse::{
    label_value_span, metadata_text, normalize_float_label, normalize_nan, parse_metric_type,
    parse_sample_value, timestamp_ms, unescape, unescape_label, unexpected, utf8_span,
};
use super::{
    BUCKET_LABEL, ByteSpan, CounterResetHint, Entry, Histogram, HistogramRef, LabelSpan,
    LabelsBuffer, METRIC_NAME_LABEL, MetricType, ParseError, Parser, QUANTILE_LABEL, Span,
};

/// Go's `model.SeparatorByte`, which joins the labels of an exploded composite series.
const SEPARATOR: u8 = 0xff;

type Label<'a> = (Cow<'a, str>, Cow<'a, str>);

struct Exemplar {
    value: f64,
    timestamp: i64,
    labels: Range<usize>,
}

/// The exemplars of the current line.
#[derive(Default)]
struct Exemplars {
    entries: Vec<Exemplar>,
    labels: Vec<LabelSpan>,
    /// Like Go, exemplars are handed out one per call across the series of a composite value.
    next: usize,
}

impl Exemplars {
    fn clear(&mut self) {
        self.entries.clear();
        self.labels.clear();
        self.next = 0;
    }
}

/// Label text of an exploded series, from the input or from [`Pending::text`].
#[derive(Clone)]
enum PendingText<'a> {
    Input(&'a str),
    Arena(Range<usize>),
}

impl<'a> PendingText<'a> {
    fn resolve<'s>(&'s self, arena: &'s str) -> &'s str {
        match self {
            Self::Input(text) => text,
            Self::Arena(range) => &arena[range.clone()],
        }
    }

    /// [`LabelsBuffer`] borrows only from the input, so arena text is copied.
    fn to_cow(&self, arena: &str) -> Cow<'a, str> {
        match self {
            Self::Input(text) => Cow::Borrowed(text),
            Self::Arena(range) => Cow::Owned(arena[range.clone()].to_owned()),
        }
    }
}

/// One flat series of a classic histogram or summary composite value.
struct PendingSeries<'a> {
    name: PendingText<'a>,
    injected: Option<(&'static str, PendingText<'a>)>,
    value: f64,
}

/// The flat series of the current classic composite line, Go's `pending`.
#[derive(Default)]
struct Pending<'a> {
    entries: Vec<PendingSeries<'a>>,
    /// Number of entries returned so far; the current one is `returned - 1`.
    returned: usize,
    /// The unescaped labels of the line other than the metric name, sorted by name.
    line_labels: Vec<Label<'a>>,
    /// Series names and formatted bounds, which are not in the input.
    text: String,
    /// Series bytes of the current entry only. Go builds them for every entry up front, which
    /// lets one line with many labels and buckets use memory of labels times buckets.
    series_bytes: Vec<u8>,
}

impl<'a> Pending<'a> {
    fn clear(&mut self) {
        self.entries.clear();
        self.returned = 0;
        self.line_labels.clear();
        self.text.clear();
        self.series_bytes.clear();
    }

    /// Clears the queue and keeps its buffers, which no longer borrow the input.
    fn into_static(mut self) -> Pending<'static> {
        self.text.clear();
        self.series_bytes.clear();
        Pending {
            entries: recycle(self.entries),
            returned: 0,
            line_labels: recycle(self.line_labels),
            text: self.text,
            series_bytes: self.series_bytes,
        }
    }

    fn retained_memory_bytes(&self) -> usize {
        self.entries.capacity() * size_of::<PendingSeries<'_>>()
            + self.line_labels.capacity() * size_of::<Label<'_>>()
            + self.text.capacity()
            + self.series_bytes.capacity()
    }

    /// Moves to the next entry and builds its series bytes with Go's `appendSeriesBytes` identity.
    fn advance(&mut self) -> bool {
        let Some(entry) = self.entries.get(self.returned) else {
            return false;
        };
        self.returned += 1;
        self.series_bytes.clear();
        let text = &self.text;
        let out = &mut self.series_bytes;
        merge_labels(
            self.line_labels
                .iter()
                .map(|(label, value)| (label.as_ref(), value.as_ref())),
            special_labels(&entry.name, &entry.injected, |text_value| {
                text_value.resolve(text)
            })
            .map(|(label, value)| -> (&str, &str) { (label, value) }),
            |label, value| append_series_label(out, label, value),
        );
        true
    }

    fn current(&self) -> Option<&PendingSeries<'a>> {
        self.returned
            .checked_sub(1)
            .and_then(|index| self.entries.get(index))
    }

    fn set_line_labels(&mut self, input: &'a [u8], labels: &[LabelSpan]) {
        self.line_labels.extend(labels.iter().map(|span| {
            (
                unescape_label(span.name(input)),
                unescape_label(span.value(input)),
            )
        }));
        self.line_labels.sort_by(|left, right| left.0.cmp(&right.0));
    }

    /// Queues one series per `bound:value` item of `list`. Returns whether a bound is `+Inf`.
    fn push_bounds(
        &mut self,
        family: &PendingText<'a>,
        field: &BoundsField,
        list: Option<&'a str>,
    ) -> Result<bool, String> {
        let mut previous = f64::NEG_INFINITY;
        let mut has_infinity = false;
        let name = self.series_name(family, field.suffix);
        for part in list_items(required(list, field.key)?)? {
            let cut = if field.cut_at_last_colon {
                part.rsplit_once(':')
            } else {
                part.split_once(':')
            };
            let (bound, value) =
                cut.ok_or_else(|| format!("{} missing ':': {part:?}", field.key))?;
            let value = go_float(value.trim())?;
            let bound =
                sorted_float_label(bound.trim(), &mut previous, field.plural, &mut self.text)?;
            has_infinity |= bound.resolve(&self.text) == "+Inf";
            self.push(name.clone(), Some((field.label, bound)), value);
        }
        Ok(has_infinity)
    }

    /// Keeps the unescaped family name, borrowed from the input when it has no escapes.
    fn family(&mut self, family: Cow<'a, str>) -> PendingText<'a> {
        match family {
            Cow::Borrowed(family) => PendingText::Input(family),
            Cow::Owned(family) => {
                let start = self.text.len();
                self.text.push_str(&family);
                PendingText::Arena(start..self.text.len())
            }
        }
    }

    /// Returns `family` + `suffix`, without a copy when `suffix` is empty.
    fn series_name(&mut self, family: &PendingText<'a>, suffix: &str) -> PendingText<'a> {
        if suffix.is_empty() {
            return family.clone();
        }
        let start = self.text.len();
        match family {
            PendingText::Input(family) => self.text.push_str(family),
            PendingText::Arena(range) => self.text.extend_from_within(range.clone()),
        }
        self.text.push_str(suffix);
        PendingText::Arena(start..self.text.len())
    }

    fn push(
        &mut self,
        name: PendingText<'a>,
        injected: Option<(&'static str, PendingText<'a>)>,
        value: f64,
    ) {
        self.entries.push(PendingSeries {
            name,
            injected,
            value,
        });
    }

    fn write_labels(&self, entry: &PendingSeries<'a>, buf: &mut LabelsBuffer<'a>) {
        merge_labels(
            self.line_labels
                .iter()
                .map(|(label, value)| (label.clone(), value.clone())),
            special_labels(&entry.name, &entry.injected, |text_value| {
                text_value.to_cow(&self.text)
            })
            .map(|(label, value)| (Cow::Borrowed(label), value)),
            |label, value| buf.push(label, value),
        );
    }
}

/// `__name__` and the injected bound of an exploded series, in that order.
fn special_labels<'p, 'a, V>(
    name: &'p PendingText<'a>,
    injected: &'p Option<(&'static str, PendingText<'a>)>,
    mut value: impl FnMut(&'p PendingText<'a>) -> V,
) -> impl Iterator<Item = (&'static str, V)> {
    let name = (METRIC_NAME_LABEL, value(name));
    let injected = injected
        .as_ref()
        .map(|(label, text_value)| (*label, value(text_value)));
    std::iter::once(name).chain(injected)
}

/// Merges the sorted line labels with `special`, which is sorted too, so the labels come out
/// in Go's order without a sort per series.
fn merge_labels<N: AsRef<str>, V>(
    line: impl IntoIterator<Item = (N, V)>,
    special: impl IntoIterator<Item = (N, V)>,
    mut emit: impl FnMut(N, V),
) {
    let mut special = special.into_iter().peekable();
    for (label, value) in line {
        while let Some((special_label, special_value)) = special.next_if(|(special_label, _)| {
            // On a name tie, Go puts `__name__` before the line label and the injected
            // bound after it.
            match special_label.as_ref().cmp(label.as_ref()) {
                Ordering::Less => true,
                Ordering::Equal => special_label.as_ref() == METRIC_NAME_LABEL,
                Ordering::Greater => false,
            }
        }) {
            emit(special_label, special_value);
        }
        emit(label, value);
    }
    for (special_label, special_value) in special {
        emit(special_label, special_value);
    }
}

/// The `quantile` or `bucket` list of a classic composite value.
struct BoundsField {
    key: &'static str,
    label: &'static str,
    suffix: &'static str,
    plural: &'static str,
    /// Go cuts buckets at the last ':' and quantiles at the first.
    cut_at_last_colon: bool,
}

const QUANTILES: BoundsField = BoundsField {
    key: "quantile",
    label: QUANTILE_LABEL,
    suffix: "",
    plural: "quantiles",
    cut_at_last_colon: false,
};

const BUCKETS: BoundsField = BoundsField {
    key: "bucket",
    label: BUCKET_LABEL,
    suffix: "_bucket",
    plural: "classic histogram buckets",
    cut_at_last_colon: true,
};

/// Zero-copy parser for the OpenMetrics 2.0 text exposition format. Like Go, it returns native
/// histograms as [`Entry::Histogram`] and explodes classic histogram and summary composite
/// values into `_count`, `_sum`, and `_bucket` or `quantile` [`Entry::Series`] entries.
pub struct OpenMetrics2Parser<'a> {
    lexer: Lexer<'a>,
    done: bool,
    line_start: usize,
    series: ByteSpan,
    text: ByteSpan,
    name: Option<ByteSpan>,
    /// The last metric name seen, Go's `curFamilyName`. A new name resets the type.
    family: Option<ByteSpan>,
    metric_type: MetricType,
    value: f64,
    timestamp: Option<i64>,
    start_timestamp: Option<i64>,
    labels: Vec<LabelSpan>,
    exemplars: Exemplars,
    float_histogram_kind: bool,
    int_histogram: Histogram<u64, i64>,
    float_histogram: Histogram<f64, f64>,
    pending: Pending<'a>,
}

/// Lifetime-free state of [`OpenMetrics2Parser`], so the Arrow decoder can keep it between
/// decode steps and reuse its buffers across scrapes.
#[derive(Default)]
pub(crate) struct OpenMetrics2ParserState {
    /// `None` at the start of the input.
    lexer: Option<LexerState>,
    done: bool,
    line_start: usize,
    series: ByteSpan,
    text: ByteSpan,
    name: Option<ByteSpan>,
    family: Option<ByteSpan>,
    metric_type: MetricType,
    value: f64,
    timestamp: Option<i64>,
    start_timestamp: Option<i64>,
    labels: Vec<LabelSpan>,
    exemplars: Exemplars,
    float_histogram_kind: bool,
    int_histogram: Histogram<u64, i64>,
    float_histogram: Histogram<f64, f64>,
    pending: Pending<'static>,
}

impl OpenMetrics2ParserState {
    /// Moves back to the start of the input and keeps the buffers.
    pub(crate) fn reset(&mut self) {
        // `next_entry` clears the line buffers.
        *self = Self {
            labels: std::mem::take(&mut self.labels),
            exemplars: std::mem::take(&mut self.exemplars),
            int_histogram: std::mem::take(&mut self.int_histogram),
            float_histogram: std::mem::take(&mut self.float_histogram),
            pending: std::mem::take(&mut self.pending),
            ..Self::default()
        };
    }

    pub(crate) fn retained_memory_bytes(&self) -> usize {
        fn histogram<C, B>(histogram: &Histogram<C, B>) -> usize {
            (histogram.positive_spans.capacity() + histogram.negative_spans.capacity())
                * size_of::<Span>()
                + (histogram.positive_buckets.capacity() + histogram.negative_buckets.capacity())
                    * size_of::<B>()
                + histogram.custom_values.capacity() * size_of::<f64>()
        }
        (self.labels.capacity() + self.exemplars.labels.capacity()) * size_of::<LabelSpan>()
            + self.exemplars.entries.capacity() * size_of::<Exemplar>()
            + histogram(&self.int_histogram)
            + histogram(&self.float_histogram)
            + self.pending.retained_memory_bytes()
    }
}

impl<'a> OpenMetrics2Parser<'a> {
    /// Creates a parser over `input`.
    pub fn new(input: &'a [u8]) -> Self {
        Self::from_state(input, OpenMetrics2ParserState::default())
    }

    /// Continues parsing `input` from `state`.
    pub(crate) fn from_state(input: &'a [u8], state: OpenMetrics2ParserState) -> Self {
        Self {
            lexer: match state.lexer {
                Some(lexer) => Lexer::from_state(input, lexer),
                None => Lexer::new_openmetrics2(input),
            },
            done: state.done,
            line_start: state.line_start,
            series: state.series,
            text: state.text,
            name: state.name,
            family: state.family,
            metric_type: state.metric_type,
            value: state.value,
            timestamp: state.timestamp,
            start_timestamp: state.start_timestamp,
            labels: state.labels,
            exemplars: state.exemplars,
            float_histogram_kind: state.float_histogram_kind,
            int_histogram: state.int_histogram,
            float_histogram: state.float_histogram,
            pending: state.pending,
        }
    }

    /// Detaches the parser from the input. The flat series of a classic composite value are
    /// not kept, so the caller must have read them, see [`Self::skip_composite`].
    pub(crate) fn into_state(self) -> OpenMetrics2ParserState {
        debug_assert_eq!(self.pending.returned, self.pending.entries.len());
        OpenMetrics2ParserState {
            lexer: Some(self.lexer.into_state()),
            done: self.done,
            line_start: self.line_start,
            series: self.series,
            text: self.text,
            name: self.name,
            family: self.family,
            metric_type: self.metric_type,
            value: self.value,
            timestamp: self.timestamp,
            start_timestamp: self.start_timestamp,
            labels: self.labels,
            exemplars: self.exemplars,
            float_histogram_kind: self.float_histogram_kind,
            int_histogram: self.int_histogram,
            float_histogram: self.float_histogram,
            pending: self.pending.into_static(),
        }
    }

    /// Returns the byte offset of the current entry's metric name in the input.
    pub(crate) fn name_offset(&self) -> usize {
        self.name.map_or(0, |span| span.start)
    }

    /// Returns the metric name and the escaped help text of the current [`Entry::Help`].
    pub(crate) fn raw_help(&self) -> (&'a [u8], &'a [u8]) {
        (self.metric_name(), self.bytes(self.text))
    }

    /// Returns the byte offset of the current metadata entry's text in the input.
    pub(crate) fn text_offset(&self) -> usize {
        self.text.start
    }

    /// Returns the escaped metric name and label spans of the current line, the input they
    /// index, the timestamp in ms, and the value, which a classic composite value does not set.
    pub(crate) fn raw_series_parts(&self) -> (&'a [u8], &[LabelSpan], &'a [u8], Option<i64>, f64) {
        (
            self.metric_name(),
            &self.labels,
            self.lexer.input,
            self.timestamp,
            self.value,
        )
    }

    /// Returns the value, timestamp in ms, and escaped label spans of exemplar `index` of the
    /// current line.
    pub(crate) fn raw_exemplar_parts(&self, index: usize) -> Option<(f64, i64, &[LabelSpan])> {
        let exemplar = self.exemplars.entries.get(index)?;
        let labels = &self.exemplars.labels[exemplar.labels.clone()];
        Some((exemplar.value, exemplar.timestamp, labels))
    }

    /// Returns the count, the sum, and the `(bound, value)` items of the classic histogram or
    /// summary value of the current line, or `None` for other lines. The bounds are the `le` or
    /// `quantile` label values of the flat series.
    pub(crate) fn raw_composite(
        &self,
    ) -> Option<(f64, f64, impl ExactSizeIterator<Item = (&str, f64)> + '_)> {
        let [count, sum, bounds @ ..] = self.pending.entries.as_slice() else {
            return None;
        };
        let text = self.pending.text.as_str();
        let bounds = bounds.iter().map(move |series| {
            let bound = series
                .injected
                .as_ref()
                .map(|(_, bound)| bound.resolve(text));
            (bound.unwrap_or_default(), series.value)
        });
        Some((count.value, sum.value, bounds))
    }

    pub(crate) fn composite_len(&self) -> usize {
        self.pending.entries.len()
    }

    /// The unescaped labels of the current composite line other than the metric name, which
    /// every one of its flat series carries.
    #[cfg(feature = "arrow")]
    pub(crate) fn composite_line_labels(&self) -> impl Iterator<Item = (&str, &str)> + Clone {
        self.pending
            .line_labels
            .iter()
            .map(|(label, value)| (label.as_ref(), value.as_ref()))
    }

    /// The name and the `le` or `quantile` label of each flat series of the current composite
    /// line, in Go's order.
    #[cfg(feature = "arrow")]
    pub(crate) fn composite_series(&self) -> impl Iterator<Item = (&str, Option<(&str, &str)>)> {
        let text = self.pending.text.as_str();
        self.pending.entries.iter().map(move |series| {
            let injected = series
                .injected
                .as_ref()
                .map(|(label, value)| (*label, value.resolve(text)));
            (series.name.resolve(text), injected)
        })
    }

    /// Skips the remaining flat series of a classic composite value, which
    /// [`Self::raw_composite`] still returns until the next entry.
    pub(crate) fn skip_composite(&mut self) {
        self.pending.returned = self.pending.entries.len();
    }

    fn unexpected(&self, expected: &'static str) -> ParseError {
        unexpected(&self.lexer, expected)
    }

    fn invalid_value(message: impl Into<String>) -> ParseError {
        ParseError::InvalidValue(message.into())
    }

    fn utf8_span(&self, start: usize, end: usize) -> Result<ByteSpan, ParseError> {
        utf8_span(&self.lexer, start, end)
    }

    fn bytes(&self, span: ByteSpan) -> &'a [u8] {
        &self.lexer.input[span]
    }

    fn metric_name(&self) -> &'a [u8] {
        self.name.map_or(b"", |span| self.bytes(span))
    }

    /// Go's `resetOnFamilyChange`.
    fn enter_family(&mut self, name: ByteSpan) {
        if self.family.map(|family| self.bytes(family)) != Some(self.bytes(name)) {
            self.metric_type = MetricType::Unknown;
        }
        self.family = Some(name);
    }

    fn parse_metadata(&mut self, kind: Token) -> Result<Entry, ParseError> {
        if self.lexer.lex() != Token::MName {
            return Err(self.unexpected("expected metric name"));
        }
        let (mut start, mut end) = (self.lexer.token_start, self.lexer.pos);
        if self.lexer.input[start] == b'"' && self.lexer.input[end - 1] == b'"' {
            start += 1;
            end -= 1;
        }
        if start == end {
            return Err(ParseError::InvalidMetricName {
                offset: self.line_start,
            });
        }
        let name = self.utf8_span(start, end)?;
        self.name = Some(name);
        self.enter_family(name);
        if self.lexer.lex() != Token::Text {
            return Err(self.unexpected("expected text"));
        }
        self.text = metadata_text(&self.lexer);
        let raw_text = self.bytes(self.text);
        match kind {
            Token::Type => {
                self.metric_type = parse_metric_type(raw_text)?;
                Ok(Entry::Type)
            }
            Token::Help => {
                if std::str::from_utf8(raw_text).is_err() {
                    return Err(ParseError::InvalidUtf8 {
                        offset: self.lexer.token_start,
                    });
                }
                Ok(Entry::Help)
            }
            // OpenMetrics 2.0 only recommends that the unit is a suffix of the name.
            _ => Ok(Entry::Unit),
        }
    }

    fn parse_series(&mut self, first: Token) -> Result<Entry, ParseError> {
        let mut token = first;
        if first == Token::MName {
            let name = ByteSpan::new(self.line_start, self.lexer.pos);
            self.name = Some(name);
            self.enter_family(name);
            self.series = name;
            token = self.lexer.lex();
        }
        if token == Token::BraceOpen {
            self.parse_label_values(false)?;
            self.series = ByteSpan::new(self.line_start, self.lexer.pos);
            if first == Token::BraceOpen
                && let Some(name) = self.name
            {
                self.enter_family(name);
            }
            token = self.lexer.lex();
        }
        self.parse_series_end_of_line(token)
    }

    /// Parses labels up to and including `}`, into the exemplar labels when `exemplar` is set.
    fn parse_label_values(&mut self, exemplar: bool) -> Result<(), ParseError> {
        let mut token = self.lexer.lex();
        let mut first = true;
        loop {
            let (start, end) = match token {
                Token::BraceClose => return Ok(()),
                Token::LName => (self.lexer.token_start, self.lexer.pos),
                Token::QString => (self.lexer.token_start + 1, self.lexer.pos - 1),
                _ => return Err(self.unexpected("expected label name")),
            };
            let quoted = token == Token::QString;
            let is_first = std::mem::take(&mut first);
            let name = self.utf8_span(start, end)?;
            token = self.lexer.lex();
            if quoted && matches!(token, Token::Comma | Token::BraceClose) {
                if exemplar {
                    return Err(self.unexpected("expected label name"));
                }
                if !is_first || self.name.is_some() || start == end {
                    return Err(ParseError::InvalidMetricName {
                        offset: self.line_start,
                    });
                }
                self.name = Some(name);
                if token == Token::BraceClose {
                    return Ok(());
                }
                token = self.lexer.lex();
                continue;
            }
            if token != Token::Equal {
                return Err(self.unexpected("expected equal"));
            }
            if self.lexer.lex() != Token::LValue {
                return Err(self.unexpected("expected label value"));
            }
            let span = label_value_span(&self.lexer, start, end)?;
            if exemplar {
                self.exemplars.labels.push(span);
            } else {
                self.labels.push(span);
            }
            token = self.lexer.lex();
            match token {
                Token::Comma => token = self.lexer.lex(),
                Token::BraceClose => {}
                _ => return Err(self.unexpected("expected comma or brace close")),
            }
        }
    }

    fn parse_series_end_of_line(&mut self, token: Token) -> Result<Entry, ParseError> {
        if self.name.is_none() {
            return Err(ParseError::InvalidMetricName {
                offset: self.line_start,
            });
        }
        if token != Token::Value {
            return Err(self.unexpected("expected value after metric"));
        }
        let raw_span = ByteSpan::new(self.lexer.token_start + 1, self.lexer.pos);
        let raw = self.bytes(raw_span);
        if raw.first() == Some(&b'{') {
            self.parse_after_value()?;
            let raw = std::str::from_utf8(raw).map_err(|_| ParseError::InvalidUtf8 {
                offset: raw_span.start,
            })?;
            return self
                .parse_composite_value(raw)
                .inspect_err(|_| self.pending.clear())
                .map_err(Self::invalid_value);
        }
        if matches!(
            self.metric_type,
            MetricType::Histogram | MetricType::GaugeHistogram | MetricType::Summary
        ) {
            return Err(Self::invalid_value(format!(
                "composite value required for metric type {:?}",
                self.metric_type.as_str()
            )));
        }
        let value = parse_sample_value(raw)
            .ok_or_else(|| Self::invalid_value(String::from_utf8_lossy(raw)))?;
        if value.is_nan() && self.metric_type == MetricType::Counter {
            return Err(Self::invalid_value("counter sample value must not be NaN"));
        }
        self.value = normalize_nan(value);
        if self.metric_type == MetricType::Stateset {
            if self.value != 0.0 && self.value != 1.0 {
                return Err(Self::invalid_value("stateset sample value must be 0 or 1"));
            }
            if !self.has_family_name_label() {
                return Err(Self::invalid_value(
                    "stateset sample must have a label matching the metric family name",
                ));
            }
        }
        self.parse_after_value()?;
        Ok(Entry::Series)
    }

    fn has_family_name_label(&self) -> bool {
        let family = self.family.map_or(&b""[..], |family| self.bytes(family));
        self.labels
            .iter()
            .any(|span| &self.lexer.input[span.name_start..span.name_end] == family)
    }

    /// Parses `[timestamp] [st@start] *exemplar` up to and including the linebreak.
    fn parse_after_value(&mut self) -> Result<(), ParseError> {
        loop {
            match self.lexer.lex() {
                Token::Eof => return Err(ParseError::MissingEof),
                Token::Linebreak => return Ok(()),
                Token::Timestamp => {
                    if self.timestamp.is_some() {
                        return Err(self.unexpected("duplicate timestamp"));
                    }
                    if self.start_timestamp.is_some() {
                        return Err(self.unexpected("timestamp must precede start timestamp"));
                    }
                    self.timestamp = Some(self.timestamp_value(1)?);
                }
                Token::StartTimestamp => {
                    if self.start_timestamp.is_some() {
                        return Err(self.unexpected("duplicate start timestamp"));
                    }
                    self.start_timestamp = Some(self.timestamp_value(4)?);
                }
                Token::Comment => return self.parse_exemplars(),
                _ => return Err(self.unexpected("expected timestamp or exemplar")),
            }
        }
    }

    /// Parses exemplars after ` # {` up to and including the linebreak. Each needs a timestamp.
    fn parse_exemplars(&mut self) -> Result<(), ParseError> {
        loop {
            let labels_start = self.exemplars.labels.len();
            self.parse_label_values(true)?;
            if self.lexer.lex() != Token::Value {
                return Err(self.unexpected("expected exemplar value"));
            }
            let raw = &self.lexer.token()[1..];
            let value = parse_sample_value(raw)
                .ok_or_else(|| Self::invalid_value(String::from_utf8_lossy(raw)))?;
            match self.lexer.lex() {
                Token::Eof => return Err(ParseError::MissingEof),
                Token::Timestamp => {}
                _ => return Err(self.unexpected("expected exemplar timestamp")),
            }
            self.exemplars.entries.push(Exemplar {
                value: normalize_nan(value),
                timestamp: self.timestamp_value(1)?,
                labels: labels_start..self.exemplars.labels.len(),
            });
            match self.lexer.lex() {
                Token::Eof => return Err(ParseError::MissingEof),
                Token::Linebreak => return Ok(()),
                Token::Comment => {}
                _ => return Err(self.unexpected("expected end of line or next exemplar")),
            }
        }
    }

    /// Parses float seconds after the first `skip` bytes of the current token into milliseconds.
    fn timestamp_value(&self, skip: usize) -> Result<i64, ParseError> {
        timestamp_ms(&self.lexer.token()[skip..])
    }

    fn parse_composite_value(&mut self, raw: &'a str) -> Result<Entry, String> {
        let summary = match self.metric_type {
            MetricType::Histogram | MetricType::GaugeHistogram => false,
            MetricType::Summary => true,
            other => {
                return Err(format!(
                    "composite value not supported for metric type {:?}",
                    other.as_str()
                ));
            }
        };
        let fields = CompositeFields::parse(raw, summary)?;
        let gauge = self.metric_type == MetricType::GaugeHistogram;
        if fields.schema.is_some() {
            self.parse_native_histogram(&fields, gauge)?;
            return Ok(Entry::Histogram);
        }
        self.pending.set_line_labels(self.lexer.input, &self.labels);
        let family = self.pending.family(unescape_label(
            std::str::from_utf8(self.metric_name()).unwrap_or_default(),
        ));
        for (key, suffix, field) in fields.count_and_sum(gauge) {
            let value = required_float(field, key)?;
            let name = self.pending.series_name(&family, suffix);
            self.pending.push(name, None, value);
        }
        if summary {
            self.pending
                .push_bounds(&family, &QUANTILES, fields.quantile)?;
        } else if !self.pending.push_bounds(&family, &BUCKETS, fields.bucket)? {
            return Err("classic histogram buckets must include a +Inf threshold".to_owned());
        }
        self.pending.advance();
        Ok(Entry::Series)
    }

    /// Go's `buildNativeHistogram`, including `Validate`.
    fn parse_native_histogram(
        &mut self,
        fields: &CompositeFields<'_>,
        gauge: bool,
    ) -> Result<(), String> {
        let schema: i64 = go_int(fields.schema.unwrap_or_default())?;
        if !(-4..=8).contains(&schema) {
            return Err(format!("schema must be between -4 and 8, got {schema}"));
        }
        let [(count_key, _, count), (sum_key, _, sum)] = fields.count_and_sum(gauge);
        let count = required_float(count, count_key)?;
        let sum = required_float(sum, sum_key)?;
        let zero_threshold = required_float(fields.zero_threshold, "zero_threshold")?;
        if !zero_threshold.is_finite() || zero_threshold < 0.0 {
            return Err(format!(
                "zero_threshold must be a non-negative, finite number, got {zero_threshold}"
            ));
        }
        let zero_count = required_float(fields.zero_count, "zero_count")?;
        // Like Go, any non-integer count or a bucket with a decimal point or exponent makes it
        // a float histogram.
        let has_float =
            |buckets: Option<&str>| buckets.unwrap_or_default().contains(['.', 'e', 'E']);
        self.float_histogram_kind = count != count.trunc()
            || zero_count != zero_count.trunc()
            || has_float(fields.positive_buckets)
            || has_float(fields.negative_buckets);
        let header = NativeHeader {
            counter_reset_hint: if gauge {
                CounterResetHint::Gauge
            } else {
                CounterResetHint::Unknown
            },
            schema: schema as i32,
            zero_threshold,
            sum,
        };
        if self.float_histogram_kind {
            let histogram = &mut self.float_histogram;
            fill_histogram(histogram, fields, &header, go_float)?;
            histogram.zero_count = zero_count;
            histogram.count = count;
            return check_float_counts(histogram);
        }
        let histogram = &mut self.int_histogram;
        fill_histogram(histogram, fields, &header, go_int)?;
        // NOTE: Rust saturates out-of-range casts, Go's uint64() is platform-specific there.
        histogram.zero_count = zero_count as u64;
        histogram.count = count as u64;
        check_int_counts(histogram)?;
        absolute_to_deltas(&mut histogram.positive_buckets);
        absolute_to_deltas(&mut histogram.negative_buckets);
        Ok(())
    }
}

impl<'a> Parser<'a> for OpenMetrics2Parser<'a> {
    fn next_entry(&mut self) -> Result<Option<Entry>, ParseError> {
        if self.done {
            return Ok(None);
        }
        if self.pending.advance() {
            return Ok(Some(Entry::Series));
        }
        self.pending.clear();
        self.exemplars.clear();
        self.line_start = self.lexer.pos;
        self.name = None;
        self.labels.clear();
        self.timestamp = None;
        self.start_timestamp = None;
        let entry = match self.lexer.lex() {
            Token::EofWord => {
                if self.lexer.lex() != Token::Eof {
                    return Err(ParseError::DataAfterEof {
                        offset: self.lexer.token_start,
                    });
                }
                self.done = true;
                return Ok(None);
            }
            Token::Eof => return Err(ParseError::MissingEof),
            kind @ (Token::Help | Token::Type | Token::Unit) => self.parse_metadata(kind)?,
            first @ (Token::BraceOpen | Token::MName) => self.parse_series(first)?,
            _ => return Err(self.unexpected("expected a valid start token")),
        };
        Ok(Some(entry))
    }

    fn pos(&self) -> usize {
        self.lexer.pos.min(self.lexer.input.len())
    }

    fn help(&self) -> (&'a [u8], Cow<'a, [u8]>) {
        (self.metric_name(), unescape(self.bytes(self.text)))
    }

    fn metric_type(&self) -> (&'a [u8], MetricType) {
        (self.metric_name(), self.metric_type)
    }

    fn unit(&self) -> (&'a [u8], &'a [u8]) {
        (self.metric_name(), self.bytes(self.text))
    }

    fn comment(&self) -> &'a [u8] {
        self.bytes(self.text)
    }

    fn series(&self) -> (&[u8], Option<i64>, f64) {
        match self.pending.current() {
            Some(entry) => (&self.pending.series_bytes, self.timestamp, entry.value),
            None => (self.bytes(self.series), self.timestamp, self.value),
        }
    }

    fn histogram(&self) -> (&[u8], Option<i64>, HistogramRef<'_>) {
        let histogram = if self.float_histogram_kind {
            HistogramRef::Float(&self.float_histogram)
        } else {
            HistogramRef::Int(&self.int_histogram)
        };
        (self.bytes(self.series), self.timestamp, histogram)
    }

    fn labels(&self, buf: &mut LabelsBuffer<'a>) {
        buf.clear();
        if let Some(entry) = self.pending.current() {
            self.pending.write_labels(entry, buf);
            return;
        }
        let name = std::str::from_utf8(self.metric_name()).unwrap_or_default();
        buf.push(Cow::Borrowed(METRIC_NAME_LABEL), unescape_label(name));
        let input = self.lexer.input;
        for span in &self.labels {
            let name = unescape_label(span.name(input));
            let value =
                normalize_float_label(self.metric_type, &name, unescape_label(span.value(input)));
            buf.push(name, value);
        }
        buf.sort();
    }

    fn exemplar(&mut self, buf: &mut LabelsBuffer<'a>) -> Option<(f64, Option<i64>)> {
        buf.clear();
        let exemplar = self.exemplars.entries.get(self.exemplars.next)?;
        self.exemplars.next += 1;
        let input = self.lexer.input;
        // Go keeps exemplar label names escaped and unescapes only the values.
        for span in &self.exemplars.labels[exemplar.labels.clone()] {
            buf.push(
                Cow::Borrowed(span.name(input)),
                unescape_label(span.value(input)),
            );
        }
        buf.sort();
        Some((exemplar.value, Some(exemplar.timestamp)))
    }

    /// Returns the inline `st@` start timestamp of the current sample.
    fn start_timestamp(&mut self) -> Option<i64> {
        self.start_timestamp
    }
}

/// The fields of a composite value, Go's `kvMap` restricted to the known field names.
#[derive(Default)]
struct CompositeFields<'v> {
    count: Option<&'v str>,
    sum: Option<&'v str>,
    gcount: Option<&'v str>,
    gsum: Option<&'v str>,
    bucket: Option<&'v str>,
    quantile: Option<&'v str>,
    schema: Option<&'v str>,
    zero_threshold: Option<&'v str>,
    zero_count: Option<&'v str>,
    positive_spans: Option<&'v str>,
    positive_buckets: Option<&'v str>,
    negative_spans: Option<&'v str>,
    negative_buckets: Option<&'v str>,
}

impl<'v> CompositeFields<'v> {
    fn parse(raw: &'v str, summary: bool) -> Result<Self, String> {
        let inner = raw
            .strip_prefix('{')
            .and_then(|inner| inner.strip_suffix('}'))
            .ok_or_else(|| format!("composite value must be wrapped in {{}}: {raw:?}"))?;
        let mut fields = Self::default();
        // Go reports an unknown field only after `kvMap` has checked every part for a
        // missing ':' and for duplicates, so keep unknown keys until the loop ends. This
        // allocates only for input that is rejected.
        let mut unknown: HashSet<&str> = HashSet::new();
        let mut first_unknown = None;
        for part in split_top_level(inner) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (key, value) = part
                .split_once(':')
                .ok_or_else(|| format!("invalid composite field (missing ':'): {part:?}"))?;
            let key = key.trim();
            let slot = match (key, summary) {
                ("count", _) => &mut fields.count,
                ("sum", _) => &mut fields.sum,
                ("quantile", true) => &mut fields.quantile,
                ("gcount", false) => &mut fields.gcount,
                ("gsum", false) => &mut fields.gsum,
                ("bucket", false) => &mut fields.bucket,
                ("schema", false) => &mut fields.schema,
                ("zero_threshold", false) => &mut fields.zero_threshold,
                ("zero_count", false) => &mut fields.zero_count,
                ("positive_spans", false) => &mut fields.positive_spans,
                ("positive_buckets", false) => &mut fields.positive_buckets,
                ("negative_spans", false) => &mut fields.negative_spans,
                ("negative_buckets", false) => &mut fields.negative_buckets,
                _ if !unknown.insert(key) => {
                    return Err(format!("duplicate composite field {key:?}"));
                }
                _ => {
                    first_unknown.get_or_insert(key);
                    continue;
                }
            };
            if slot.replace(value.trim()).is_some() {
                return Err(format!("duplicate composite field {key:?}"));
            }
        }
        if let Some(key) = first_unknown {
            return Err(format!("unknown composite field {key:?}"));
        }
        Ok(fields)
    }

    /// The count and sum as `(key, series suffix, value)`. Gauge histograms use `gcount` and
    /// `gsum`, like Go.
    fn count_and_sum(&self, gauge: bool) -> [(&'static str, &'static str, Option<&'v str>); 2] {
        if gauge {
            [
                ("gcount", "_gcount", self.gcount),
                ("gsum", "_gsum", self.gsum),
            ]
        } else {
            [("count", "_count", self.count), ("sum", "_sum", self.sum)]
        }
    }
}

/// The scalar fields that int and float native histograms share.
struct NativeHeader {
    counter_reset_hint: CounterResetHint,
    schema: i32,
    zero_threshold: f64,
    sum: f64,
}

/// Fills the parts of a native histogram that do not depend on its count type, and checks
/// the spans against the buckets.
fn fill_histogram<C, B>(
    histogram: &mut Histogram<C, B>,
    fields: &CompositeFields<'_>,
    header: &NativeHeader,
    parse_bucket: impl Fn(&str) -> Result<B, String>,
) -> Result<(), String> {
    histogram.counter_reset_hint = header.counter_reset_hint;
    histogram.schema = header.schema;
    histogram.zero_threshold = header.zero_threshold;
    histogram.sum = header.sum;
    parse_spans(
        fields.positive_spans.unwrap_or_default(),
        &mut histogram.positive_spans,
    )?;
    parse_spans(
        fields.negative_spans.unwrap_or_default(),
        &mut histogram.negative_spans,
    )?;
    parse_buckets(
        fields.positive_buckets.unwrap_or_default(),
        &mut histogram.positive_buckets,
        &parse_bucket,
    )?;
    parse_buckets(
        fields.negative_buckets.unwrap_or_default(),
        &mut histogram.negative_buckets,
        &parse_bucket,
    )?;
    check_spans(&histogram.positive_spans, histogram.positive_buckets.len())?;
    check_spans(&histogram.negative_spans, histogram.negative_buckets.len())
}

/// Go's `FloatHistogram.Validate` count checks.
fn check_float_counts(histogram: &Histogram<f64, f64>) -> Result<(), String> {
    let negative_bucket = histogram
        .negative_buckets
        .iter()
        .chain(&histogram.positive_buckets)
        .any(|&bucket| bucket < 0.0);
    if negative_bucket || histogram.zero_count < 0.0 || histogram.count < 0.0 {
        return Err("histogram has a negative observation count".to_owned());
    }
    Ok(())
}

/// Go's `Histogram.Validate` count checks, on absolute bucket counts.
fn check_int_counts(histogram: &Histogram<u64, i64>) -> Result<(), String> {
    let mut observations = histogram.zero_count;
    for &bucket in histogram
        .negative_buckets
        .iter()
        .chain(&histogram.positive_buckets)
    {
        if bucket < 0 {
            return Err(format!("bucket has observation count of {bucket}"));
        }
        observations = observations.wrapping_add(bucket as u64);
    }
    let count_too_small = if histogram.sum.is_nan() {
        observations > histogram.count
    } else {
        observations != histogram.count
    };
    if count_too_small {
        return Err(format!(
            "{observations} observations found in buckets, but the Count field is {}",
            histogram.count
        ));
    }
    Ok(())
}

/// Go's `splitCompositeFields`: splits at commas outside `[]` and `()`.
fn split_top_level(text: &str) -> impl Iterator<Item = &str> {
    let mut depth = 0i32;
    text.split(move |character| {
        match character {
            '[' | '(' => depth += 1,
            ']' | ')' => depth -= 1,
            _ => {}
        }
        character == ',' && depth == 0
    })
}

fn required<'v>(field: Option<&'v str>, key: &str) -> Result<&'v str, String> {
    field.ok_or_else(|| format!("missing required field: {key}"))
}

fn required_float(field: Option<&str>, key: &str) -> Result<f64, String> {
    go_float(required(field, key)?)
}

/// Go's `strconv.ParseFloat`, with Go's NaN bit pattern.
// NOTE: Go also accepts hex floats here, like `0x1p3`; we reject them.
fn go_float(text: &str) -> Result<f64, String> {
    parse_go_float(text)
        .map(normalize_nan)
        .ok_or_else(|| format!("invalid float {text:?}"))
}

/// Go's base 10 `strconv.ParseInt`.
fn go_int<T: std::str::FromStr>(text: &str) -> Result<T, String> {
    text.parse()
        .map_err(|_| format!("invalid integer {text:?}"))
}

/// Returns the trimmed items of `[a,b,...]`, or none for an empty string or list.
fn list_items(text: &str) -> Result<impl Iterator<Item = &str>, String> {
    let text = text.trim();
    let inner = match text {
        "" | "[]" => "",
        _ => text
            .strip_prefix('[')
            .and_then(|inner| inner.strip_suffix(']'))
            .ok_or_else(|| format!("list must be wrapped in []: {text:?}"))?,
    };
    Ok(inner
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty()))
}

fn parse_spans(text: &str, spans: &mut Vec<Span>) -> Result<(), String> {
    spans.clear();
    for part in list_items(text)? {
        let (offset, length) = part
            .split_once(':')
            .ok_or_else(|| format!("span missing ':': {part:?}"))?;
        let length = length.trim();
        // Go's `ParseUint` rejects a sign, Rust's accepts `+`.
        if length.starts_with('+') {
            return Err(format!("invalid span length {length:?}"));
        }
        spans.push(Span {
            offset: go_int(offset.trim())?,
            length: go_int(length)?,
        });
    }
    Ok(())
}

fn parse_buckets<B>(
    text: &str,
    buckets: &mut Vec<B>,
    parse: impl Fn(&str) -> Result<B, String>,
) -> Result<(), String> {
    buckets.clear();
    for part in list_items(text)? {
        buckets.push(parse(part)?);
    }
    Ok(())
}

/// Go's `checkHistogramSpans`.
fn check_spans(spans: &[Span], buckets: usize) -> Result<(), String> {
    if spans.iter().skip(1).any(|span| span.offset < 0) {
        return Err("span has a negative offset".to_owned());
    }
    let needed: u64 = spans.iter().map(|span| u64::from(span.length)).sum();
    if needed != buckets as u64 {
        return Err(format!(
            "spans need {needed} buckets, have {buckets} buckets"
        ));
    }
    Ok(())
}

/// Empties `items` and keeps the allocation for an item type of the same layout. `collect`
/// reuses the buffer of a `vec::IntoIter` in place.
fn recycle<T, U>(mut items: Vec<T>) -> Vec<U> {
    items.clear();
    items.into_iter().map(|_| unreachable!()).collect()
}

fn absolute_to_deltas(buckets: &mut [i64]) {
    for index in (1..buckets.len()).rev() {
        buckets[index] = buckets[index].wrapping_sub(buckets[index - 1]);
    }
}

/// Go's `appendSeriesBytes` for one label.
fn append_series_label(out: &mut Vec<u8>, label: &str, value: &str) {
    if label != METRIC_NAME_LABEL {
        out.push(SEPARATOR);
        out.extend_from_slice(label.as_bytes());
        out.push(SEPARATOR);
    }
    out.extend_from_slice(value.as_bytes());
}

/// Formats a parsable `le` or `quantile` value like Go's `FormatOpenMetricsFloat`, after
/// checking it is greater than `previous`. Other values are kept as they are.
fn sorted_float_label<'v>(
    text: &'v str,
    previous: &mut f64,
    what: &str,
    arena: &mut String,
) -> Result<PendingText<'v>, String> {
    let Some(value) = parse_go_float(text) else {
        return Ok(PendingText::Input(text));
    };
    if value <= *previous {
        return Err(format!(
            "{what} must be sorted in increasing order: {text:?}"
        ));
    }
    *previous = value;
    if let Some(common) = common_openmetrics_float(value) {
        return Ok(PendingText::Input(common));
    }
    let mut formatted = FloatBuf::default();
    format_openmetrics_float(value, &mut formatted).map_err(|error| error.to_string())?;
    if formatted.as_str() == text {
        return Ok(PendingText::Input(text));
    }
    let start = arena.len();
    arena.push_str(formatted.as_str());
    Ok(PendingText::Arena(start..arena.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn span_length_rejects_sign_like_go() {
        let mut spans = Vec::new();
        assert!(parse_spans("[0:+1]", &mut spans).is_err());
        assert_eq!(parse_spans("[+0:1]", &mut spans), Ok(()));
        assert_eq!(
            spans,
            [Span {
                offset: 0,
                length: 1
            }]
        );
    }

    #[test]
    fn returns_each_exemplar_once() {
        let input = b"a_total 1 # {id=\"x\"} 2 3 # {id=\"y\"} 4 5\n# EOF\n";
        let mut parser = OpenMetrics2Parser::new(input);
        let mut buf = LabelsBuffer::new();
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
        assert_eq!(parser.exemplar(&mut buf), Some((2.0, Some(3000))));
        assert_eq!(buf.get("id"), Some("x"));
        assert_eq!(parser.exemplar(&mut buf), Some((4.0, Some(5000))));
        assert_eq!(buf.get("id"), Some("y"));
        assert_eq!(parser.exemplar(&mut buf), None);
    }

    // Go's TestOpenMetrics2ParseExemplarExceedsOM1Limit, which the Go harness can't extract.
    #[test]
    fn accepts_exemplar_over_the_openmetrics1_limit() {
        let long_value = "x".repeat(200);
        let input = format!(
            "# TYPE foo_total counter\nfoo_total 1.0 # {{data=\"{long_value}\"}} 1.0 1234567.0\n# EOF\n"
        );
        let mut parser = OpenMetrics2Parser::new(input.as_bytes());
        let mut buf = LabelsBuffer::new();
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)));
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
        assert_eq!(parser.exemplar(&mut buf), Some((1.0, Some(1234567000))));
        assert_eq!(buf.get("data"), Some(long_value.as_str()));
        assert_eq!(parser.next_entry(), Ok(None));
    }

    // Go's TestOpenMetrics2ParseEOFHandling, which the Go harness can't extract.
    #[test]
    fn eof_only_input_has_no_entries() {
        let mut parser = OpenMetrics2Parser::new(b"# EOF\n");
        assert_eq!(parser.next_entry(), Ok(None));
        assert_eq!(parser.next_entry(), Ok(None));
    }

    #[test]
    fn composite_field_errors_follow_go_order() {
        let reason = |raw| CompositeFields::parse(raw, false).err().unwrap();
        assert!(reason("{bad:1,count}").starts_with("invalid composite field (missing ':')"));
        assert!(reason("{bad:1,bad:2}").starts_with("duplicate composite field \"bad\""));
        assert!(reason("{bad:1,count:1}").starts_with("unknown composite field \"bad\""));
    }

    #[test]
    fn sorted_float_label_borrows_canonical_bounds() {
        let mut previous = f64::NEG_INFINITY;
        let mut arena = String::new();
        assert!(matches!(
            sorted_float_label("0.005", &mut previous, "buckets", &mut arena),
            Ok(PendingText::Input("0.005"))
        ));
        let formatted = sorted_float_label("5", &mut previous, "buckets", &mut arena).unwrap();
        assert!(matches!(formatted, PendingText::Arena(_)));
        assert_eq!(formatted.resolve(&arena), "5.0");
    }

    #[test]
    fn new_metric_name_resets_the_type() {
        for input in [
            &b"# TYPE h histogram\nbare 1\n# EOF\n"[..],
            b"# TYPE h histogram\n{\"c.d\"} 1\n# EOF\n",
        ] {
            let mut parser = OpenMetrics2Parser::new(input);
            assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)));
            assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
            assert_eq!(parser.metric_type().1, MetricType::Unknown);
        }
    }

    #[test]
    fn injected_bound_follows_a_line_label_of_the_same_name() {
        let input = b"# TYPE h histogram\nh{le=\"0.5\"} {count:1,sum:1,bucket:[+Inf:1]}\n# EOF\n";
        let mut parser = OpenMetrics2Parser::new(input);
        let mut labels = LabelsBuffer::new();
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)));
        for _ in 0..3 {
            assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
        }
        assert_eq!(parser.series().0, b"h_bucket\xffle\xff0.5\xffle\xff+Inf");
        parser.labels(&mut labels);
        let values: Vec<&str> = labels.iter().map(|(_, value)| value).collect();
        assert_eq!(values, ["h_bucket", "0.5", "+Inf"]);
    }

    #[test]
    fn summary_quantile_labels_borrow_the_input() {
        let input =
            b"# TYPE s summary\ns{a=\"x\",z=\"y\"} {count:1,sum:1,quantile:[0.5:1]}\n# EOF\n";
        let mut parser = OpenMetrics2Parser::new(input);
        let mut labels = LabelsBuffer::new();
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)));
        for _ in 0..3 {
            assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
        }
        parser.labels(&mut labels);
        let pairs: Vec<(&str, &str)> = labels.iter().collect();
        assert_eq!(
            pairs,
            [
                ("__name__", "s"),
                ("a", "x"),
                ("quantile", "0.5"),
                ("z", "y")
            ]
        );
        assert!(
            labels.as_slice().iter().all(|(label, value)| matches!(
                (label, value),
                (Cow::Borrowed(_), Cow::Borrowed(_))
            ))
        );
    }

    #[test]
    fn escaped_family_names_keep_their_suffix() {
        let input = br#"# TYPE "h\"x" histogram
{"h\"x","l\"m"="n\\o\"p"} {count:1,sum:2,bucket:[+Inf:1]}
# EOF
"#;
        let mut parser = OpenMetrics2Parser::new(input);
        let mut labels = LabelsBuffer::new();
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)));
        let mut names = Vec::new();
        for _ in 0..3 {
            assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
            parser.labels(&mut labels);
            names.push(labels.get("__name__").map(str::to_owned));
        }
        assert_eq!(
            names,
            [
                Some("h\"x_count".to_owned()),
                Some("h\"x_sum".to_owned()),
                Some("h\"x_bucket".to_owned())
            ]
        );
        assert_eq!(labels.get("l\"m"), Some("n\\o\"p"));
        assert_eq!(
            parser.series().0,
            b"h\"x_bucket\xffl\"m\xffn\\o\"p\xffle\xff+Inf"
        );
    }

    #[test]
    fn composite_fields_follow_the_metric_type() {
        let unknown = |key: &str| {
            Err(ParseError::InvalidValue(format!(
                "unknown composite field {key:?}"
            )))
        };
        for (input, expected) in [
            (
                "# TYPE s summary\ns {count:1,sum:1,schema:0}\n# EOF\n",
                unknown("schema"),
            ),
            (
                "# TYPE s summary\ns {count:1,sum:1,bucket:[+Inf:1]}\n# EOF\n",
                unknown("bucket"),
            ),
            (
                "# TYPE h histogram\nh {count:1,sum:1,quantile:[0.5:1]}\n# EOF\n",
                unknown("quantile"),
            ),
        ] {
            let mut parser = OpenMetrics2Parser::new(input.as_bytes());
            assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)), "{input}");
            assert_eq!(parser.next_entry(), expected, "{input}");
        }
    }

    #[test]
    fn rejects_misplaced_quoted_names() {
        let label_name_expected = Err(ParseError::UnexpectedToken {
            expected: "expected label name",
            offset: 10,
        });
        let invalid_name = Err(ParseError::InvalidMetricName { offset: 0 });
        for (input, expected) in [
            ("a 1 # {\"x\"} 1 2\n# EOF\n", label_name_expected),
            ("foo{\"bar\"} 1\n# EOF\n", invalid_name.clone()),
            ("{a=\"b\"} 1\n# EOF\n", invalid_name),
        ] {
            let mut parser = OpenMetrics2Parser::new(input.as_bytes());
            assert_eq!(parser.next_entry(), expected, "{input}");
        }
    }

    #[test]
    fn consecutive_native_histograms_keep_no_state() {
        let input = b"# TYPE h histogram\n\
            h{a=\"b\"} {count:3,sum:1,schema:0,zero_threshold:0,zero_count:0,positive_spans:[0:1],positive_buckets:[1],negative_spans:[0:1],negative_buckets:[2]} 5 st@4 # {x=\"y\"} 1 6\n\
            h{a=\"c\"} {count:1,sum:1,schema:0,zero_threshold:0,zero_count:0,positive_spans:[0:1],positive_buckets:[1]}\n\
            # EOF\n";
        let mut parser = OpenMetrics2Parser::new(input);
        let mut labels = LabelsBuffer::new();
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)));

        assert_eq!(parser.next_entry(), Ok(Some(Entry::Histogram)));
        let (_, timestamp, histogram) = parser.histogram();
        assert_eq!(timestamp, Some(5000));
        let HistogramRef::Int(histogram) = histogram else {
            panic!("expected an integer histogram")
        };
        assert_eq!(histogram.negative_buckets, [2]);
        assert_eq!(parser.start_timestamp(), Some(4000));
        parser.labels(&mut labels);
        assert_eq!(labels.get("a"), Some("b"));
        assert_eq!(parser.exemplar(&mut labels), Some((1.0, Some(6000))));
        assert_eq!(labels.get("x"), Some("y"));

        assert_eq!(parser.next_entry(), Ok(Some(Entry::Histogram)));
        let (_, timestamp, histogram) = parser.histogram();
        assert_eq!(timestamp, None);
        let HistogramRef::Int(histogram) = histogram else {
            panic!("expected an integer histogram")
        };
        assert!(histogram.negative_spans.is_empty());
        assert!(histogram.negative_buckets.is_empty());
        assert_eq!(parser.start_timestamp(), None);
        parser.labels(&mut labels);
        assert_eq!(labels.get("a"), Some("c"));
        assert_eq!(parser.exemplar(&mut labels), None);
    }

    #[test]
    fn truncated_line_misses_eof() {
        for input in ["a 1", "a 1 # {id=\"x\"} 2", "a 1 # {id=\"x\"} 2 3"] {
            let mut parser = OpenMetrics2Parser::new(input.as_bytes());
            assert_eq!(parser.next_entry(), Err(ParseError::MissingEof), "{input}");
        }
    }

    // Expected values come from Go's OpenMetrics2Parser v0.315.1 on the same input.
    #[test]
    fn nan_values_use_go_bits() {
        let input = b"# TYPE g gauge\ng NaN # {} NaN 1\nu NaN\n\
            # TYPE s summary\ns {count:NaN,sum:NaN,quantile:[0.5:NaN]}\n# EOF\n";
        let mut parser = OpenMetrics2Parser::new(input);
        let mut labels = LabelsBuffer::new();
        let go_nan = 0x7ff8_0000_0000_0001;
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)));
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
        assert_eq!(parser.series().2.to_bits(), go_nan);
        let (exemplar_value, _) = parser.exemplar(&mut labels).unwrap();
        assert_eq!(exemplar_value.to_bits(), go_nan);
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
        assert_eq!(parser.series().2.to_bits(), go_nan);
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)));
        for _ in 0..3 {
            assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
            assert_eq!(parser.series().2.to_bits(), go_nan);
        }
    }

    // Expected values come from Go's OpenMetrics2Parser v0.315.1 on the same input.
    #[test]
    fn unescapes_like_go() {
        let input = br#"# HELP "a\"b" x \" y \\ z \n w
{"a\"b","q\"r"="s\\t\nu\"v"} 1 # {"e\"x"="f\\g\nh"} 2 3
# EOF
"#;
        let mut parser = OpenMetrics2Parser::new(input);
        let mut labels = LabelsBuffer::new();
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Help)));
        assert_eq!(parser.help().1.as_ref(), b"x \" y \\ z \n w");
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
        parser.labels(&mut labels);
        assert_eq!(labels.get("__name__"), Some("a\"b"));
        assert_eq!(labels.get("q\"r"), Some("s\\t\nu\"v"));
        assert_eq!(parser.exemplar(&mut labels), Some((2.0, Some(3000))));
        // Go keeps exemplar label names escaped.
        assert_eq!(labels.get("e\\\"x"), Some("f\\g\nh"));
    }

    #[test]
    fn rejected_composite_line_leaves_no_pending_series() {
        let input = b"# TYPE h histogram\nh {count:1,sum:1,bucket:[1:1]}\nb 2\n# EOF\n";
        let mut parser = OpenMetrics2Parser::new(input);
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)));
        assert!(parser.next_entry().is_err());
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
        assert_eq!(parser.series().0, b"b");
        assert_eq!(parser.series().2, 2.0);
    }

    #[test]
    fn composite_keeps_only_the_current_series_bytes() {
        let input =
            b"# TYPE h histogram\nh{a=\"x\"} {count:2,sum:1,bucket:[1:1,2:2,+Inf:2]}\n# EOF\n";
        let mut parser = OpenMetrics2Parser::new(input);
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)));
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
        assert_eq!(parser.series().0, b"h_count\xffa\xffx");
        assert_eq!(parser.pending.series_bytes.len(), parser.series().0.len());
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
        assert_eq!(parser.series().0, b"h_bucket\xffa\xffx\xffle\xff1.0");
        assert_eq!(parser.pending.series_bytes.len(), parser.series().0.len());
    }

    /// Parses one native histogram with `fields` after the shared required fields.
    fn native_histogram(fields: &str) -> Result<Option<Entry>, ParseError> {
        let input =
            format!("# TYPE h histogram\nh {{schema:0,zero_threshold:0,{fields}}}\n# EOF\n");
        let mut parser = OpenMetrics2Parser::new(input.as_bytes());
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)));
        parser.next_entry()
    }

    #[test]
    fn native_histogram_validation_errors() {
        let invalid = |message: &str| Err(ParseError::InvalidValue(message.to_owned()));
        let negative = "histogram has a negative observation count";
        let cases = [
            (
                "zero_count:0,count:1.5,sum:1,positive_spans:[0:1],positive_buckets:[-1.5]",
                invalid(negative),
            ),
            ("zero_count:0,count:-1.5,sum:1", invalid(negative)),
            (
                "zero_count:0,count:1,sum:1,positive_spans:[0:2],positive_buckets:[2,-1]",
                invalid("bucket has observation count of -1"),
            ),
            (
                "zero_count:0,count:2,sum:1,positive_spans:[0:1],positive_buckets:[1]",
                invalid("1 observations found in buckets, but the Count field is 2"),
            ),
            (
                "zero_count:0,count:0,sum:NaN,positive_spans:[0:1],positive_buckets:[1]",
                invalid("1 observations found in buckets, but the Count field is 0"),
            ),
            (
                "zero_count:0,count:2,sum:NaN,positive_spans:[0:1],positive_buckets:[1]",
                Ok(Some(Entry::Histogram)),
            ),
            (
                "zero_count:0,count:2,sum:1,positive_spans:[-2:1,1:1],positive_buckets:[1,1]",
                Ok(Some(Entry::Histogram)),
            ),
            (
                "zero_count:0,count:2,sum:1,positive_spans:[0:1,-1:1],positive_buckets:[1,1]",
                invalid("span has a negative offset"),
            ),
            (
                "zero_count:0,count:1,sum:1,positive_spans:[0:2],positive_buckets:[1]",
                invalid("spans need 2 buckets, have 1 buckets"),
            ),
            (
                "zero_count:0,count:1.5,sum:1,negative_spans:[0:1],negative_buckets:[-1.5]",
                invalid(negative),
            ),
            ("zero_count:-1.5,count:1.5,sum:1", invalid(negative)),
            (
                "zero_count:0,count:2,sum:1,negative_spans:[0:1,-1:1],negative_buckets:[1,1]",
                invalid("span has a negative offset"),
            ),
            (
                "zero_count:0,count:1,sum:1,negative_spans:[0:2],negative_buckets:[1]",
                invalid("spans need 2 buckets, have 1 buckets"),
            ),
        ];
        for (fields, expected) in cases {
            assert_eq!(native_histogram(fields), expected, "{fields}");
        }
    }

    #[test]
    fn state_keeps_the_buffers() {
        let input = b"# TYPE h histogram\n\
            h{a=\"b\"} {count:1,sum:1,bucket:[+Inf:1]} # {x=\"y\"} 1 2\n\
            h{a=\"c\"} {count:2.5,sum:1,schema:0,zero_threshold:0,zero_count:0.5,positive_spans:[0:1],positive_buckets:[2.0]}\n\
            h{a=\"d\"} {count:1,sum:1,schema:0,zero_threshold:0,zero_count:0,positive_spans:[0:1],positive_buckets:[1]}\n\
            # EOF\n";
        let pending_capacities = |pending: &Pending<'_>| {
            [
                pending.entries.capacity(),
                pending.line_labels.capacity(),
                pending.text.capacity(),
                pending.series_bytes.capacity(),
            ]
        };
        let mut parser = OpenMetrics2Parser::new(input);
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)));
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Series)));
        parser.skip_composite();
        let pending = pending_capacities(&parser.pending);
        assert!(pending.iter().all(|&capacity| capacity > 0), "{pending:?}");
        let state = parser.into_state();
        assert_eq!(pending_capacities(&state.pending), pending);

        let mut parser = OpenMetrics2Parser::from_state(input, state);
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Histogram)));
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Histogram)));
        assert_eq!(parser.next_entry(), Ok(None));
        let mut state = parser.into_state();
        for capacity in [
            state.labels.capacity(),
            state.exemplars.entries.capacity(),
            state.int_histogram.positive_buckets.capacity(),
            state.float_histogram.positive_buckets.capacity(),
        ] {
            assert!(capacity > 0);
        }
        let retained = state.retained_memory_bytes();
        state.reset();
        assert_eq!(state.retained_memory_bytes(), retained);
        let mut parser = OpenMetrics2Parser::from_state(input, state);
        assert_eq!(parser.next_entry(), Ok(Some(Entry::Type)));
    }

    #[test]
    fn splits_composite_fields_outside_brackets() {
        let parts: Vec<&str> = split_top_level("a:[1,2],b:(3,4),c:5").collect();
        assert_eq!(parts, ["a:[1,2]", "b:(3,4)", "c:5"]);
    }
}
