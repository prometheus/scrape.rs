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

//! Prometheus `label_limit`, `label_name_length_limit` and `label_value_length_limit`, ported
//! from [`verifyLabelLimits`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L615-L646).

use std::fmt;
use std::num::NonZeroUsize;

use crate::parse::{FloatBuf, normalize_float_value, unescape_bytes_into};

/// Per-series label limits, Prometheus `label_limit`, `label_name_length_limit` and
/// `label_value_length_limit`. `None` disables a limit, like `0` in the Prometheus config.
///
/// A series fails when it has more labels than `label_limit`, counting `__name__`, or when a
/// label name or value is longer in bytes than its length limit. The labels are the ones Go's
/// parser returns for the series: `__name__` is the series name (such as `foo_bucket`), classic
/// histogram and summary series carry their `le` or `quantile` label, a text `le` on a histogram
/// or `quantile` on a summary is normalized like Go's, so `le="1"` counts as `1.0`, and labels
/// with empty values are left out, as Prometheus drops them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LabelLimits {
    /// Maximum number of labels per series, `__name__` included.
    pub label_limit: Option<NonZeroUsize>,
    /// Maximum length in bytes of a label name.
    pub label_name_length_limit: Option<NonZeroUsize>,
    /// Maximum length in bytes of a label value.
    pub label_value_length_limit: Option<NonZeroUsize>,
}

impl LabelLimits {
    /// Creates [`LabelLimits`] with every limit disabled.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            label_limit: None,
            label_name_length_limit: None,
            label_value_length_limit: None,
        }
    }

    /// Sets [`LabelLimits::label_limit`].
    #[must_use]
    pub const fn with_label_limit(mut self, limit: Option<NonZeroUsize>) -> Self {
        self.label_limit = limit;
        self
    }

    /// Sets [`LabelLimits::label_name_length_limit`].
    #[must_use]
    pub const fn with_label_name_length_limit(mut self, limit: Option<NonZeroUsize>) -> Self {
        self.label_name_length_limit = limit;
        self
    }

    /// Sets [`LabelLimits::label_value_length_limit`].
    #[must_use]
    pub const fn with_label_value_length_limit(mut self, limit: Option<NonZeroUsize>) -> Self {
        self.label_value_length_limit = limit;
        self
    }

    #[inline]
    pub(crate) const fn is_enabled(&self) -> bool {
        self.label_limit.is_some()
            || self.label_name_length_limit.is_some()
            || self.label_value_length_limit.is_some()
    }

    /// Checks one series named `metric` with `labels`, which must not hold `__name__`, and the
    /// `le` or `quantile` label `injected` of a flat series that Go explodes from a composite.
    ///
    /// The labels are read once unsorted, and only text longer than a limit is unescaped, so a
    /// series within the limits costs one pass. A series over a limit is checked again in Go's
    /// sorted label order to report the same violation as Go.
    pub(crate) fn check<'l, I>(
        &self,
        metric: Text<'_>,
        labels: I,
        injected: Option<(&str, &str)>,
        scratch: &mut Vec<u8>,
    ) -> Result<(), LabelLimitError>
    where
        I: Iterator<Item = (Text<'l>, Text<'l>)> + Clone,
    {
        let scan = self.scan(labels.clone(), scratch);
        self.check_scanned(metric, labels, scan, injected, scratch)
    }

    /// Reads `labels` once, so that the flat series of one composite line, which all carry
    /// the line's labels, are checked in O(labels + series).
    pub(crate) fn scan<'l>(
        &self,
        labels: impl Iterator<Item = (Text<'l>, Text<'l>)>,
        scratch: &mut Vec<u8>,
    ) -> LabelScan {
        let (name_limit, value_limit) = self.length_limits();
        let mut scan = LabelScan {
            count: 0,
            exceeded: false,
        };
        for (name, value) in labels {
            if value.is_empty() {
                continue;
            }
            scan.count += 1;
            scan.exceeded |=
                name.exceeds(name_limit, scratch) || value.exceeds(value_limit, scratch);
        }
        scan
    }

    /// [`Self::check`] with the result of [`Self::scan`] for `labels`.
    pub(crate) fn check_scanned<'l>(
        &self,
        metric: Text<'_>,
        labels: impl Iterator<Item = (Text<'l>, Text<'l>)>,
        scan: LabelScan,
        injected: Option<(&str, &str)>,
        scratch: &mut Vec<u8>,
    ) -> Result<(), LabelLimitError> {
        // Go drops an empty bound, such as the one of `quantile:[:1.0]`, with the other empty
        // labels before it checks the limits.
        let injected = injected.filter(|(_, value)| !value.is_empty());
        let (name_limit, value_limit) = self.length_limits();
        let count = 1 + scan.count + usize::from(injected.is_some());
        let mut exceeded = scan.exceeded
            || METRIC_NAME.len() > name_limit
            || metric.exceeds(value_limit, scratch)
            || self.label_limit.is_some_and(|limit| count > limit.get());
        if let Some((name, value)) = injected {
            exceeded |= name.len() > name_limit || value.len() > value_limit;
        }
        if exceeded {
            return Err(self.first_violation(metric, labels, count, injected, scratch));
        }
        Ok(())
    }

    const fn length_limits(&self) -> (usize, usize) {
        let name = match self.label_name_length_limit {
            Some(limit) => limit.get(),
            None => usize::MAX,
        };
        let value = match self.label_value_length_limit {
            Some(limit) => limit.get(),
            None => usize::MAX,
        };
        (name, value)
    }

    /// Go's `verifyLabelLimits` over the sorted label set: the label count first, then the name
    /// and the value of each label in order. `count` is the number of labels, `__name__`
    /// included, so a series over `label_limit` fails without copying its labels.
    #[cold]
    fn first_violation<'l>(
        &self,
        metric: Text<'_>,
        labels: impl Iterator<Item = (Text<'l>, Text<'l>)>,
        count: usize,
        injected: Option<(&str, &str)>,
        scratch: &mut Vec<u8>,
    ) -> LabelLimitError {
        let metric = metric.to_string(scratch);
        if let Some(limit) = self.label_limit
            && count > limit.get()
        {
            return LabelLimitError::LabelLimit {
                metric,
                labels: count,
                limit: limit.get(),
            };
        }
        let mut lset = vec![(METRIC_NAME.to_owned(), metric.clone())];
        lset.extend(
            labels
                .filter(|(_, value)| !value.is_empty())
                .map(|(name, value)| (name.to_string(scratch), value.to_string(scratch))),
        );
        if let Some((name, value)) = injected {
            lset.push((name.to_owned(), value.to_owned()));
        }
        // Like Go's sort by name, which keeps labels with the same name in input order.
        lset.sort_by(|a, b| a.0.cmp(&b.0));
        for (label, value) in lset {
            if let Some(limit) = self.label_name_length_limit
                && label.len() > limit.get()
            {
                return LabelLimitError::LabelNameLengthLimit {
                    metric,
                    length: label.len(),
                    label,
                    limit: limit.get(),
                };
            }
            if let Some(limit) = self.label_value_length_limit
                && value.len() > limit.get()
            {
                return LabelLimitError::LabelValueLengthLimit {
                    metric,
                    label,
                    length: value.len(),
                    value,
                    limit: limit.get(),
                };
            }
        }
        unreachable!("the first pass found a label over a limit")
    }
}

const METRIC_NAME: &str = "__name__";

/// The non-empty label count of a label list, and whether one of its names or values is longer
/// than a limit.
#[derive(Clone, Copy)]
pub(crate) struct LabelScan {
    count: usize,
    exceeded: bool,
}

/// A label name or value as the parser returns it: unescaped, still escaped in the input, or
/// the raw value of an `le` or `quantile` label that Go normalizes.
#[derive(Clone, Copy)]
pub(crate) struct Text<'a> {
    raw: &'a [u8],
    kind: TextKind,
}

#[derive(Clone, Copy)]
enum TextKind {
    Plain,
    Escaped,
    FloatLabel,
}

impl<'a> Text<'a> {
    pub(crate) const fn plain(raw: &'a [u8]) -> Self {
        Self {
            raw,
            kind: TextKind::Plain,
        }
    }

    pub(crate) const fn escaped(raw: &'a [u8]) -> Self {
        Self {
            raw,
            kind: TextKind::Escaped,
        }
    }

    /// The value of an `le` label on a histogram or a `quantile` label on a summary, without
    /// escapes. It is measured in Go's `normalizeFloatsInLabelValues` form, formatted on the
    /// stack only when it is measured.
    pub(crate) const fn float_label(raw: &'a [u8]) -> Self {
        Self {
            raw,
            kind: TextKind::FloatLabel,
        }
    }

    /// Unescaping only shortens text, and it never empties it. An empty value is not a float,
    /// so it is not normalized either.
    const fn is_empty(self) -> bool {
        self.raw.is_empty()
    }

    /// Whether the text, unescaped or normalized, is longer than `limit`. Unescaping only
    /// shortens text, so only text whose raw form is longer than `limit` is unescaped.
    fn exceeds(self, limit: usize, scratch: &mut Vec<u8>) -> bool {
        match self.kind {
            TextKind::Plain => self.raw.len() > limit,
            TextKind::Escaped => {
                self.raw.len() > limit && unescape_bytes_into(self.raw, true, scratch).len() > limit
            }
            TextKind::FloatLabel => {
                let mut normalized = FloatBuf::default();
                Self::normalized(self.raw, &mut normalized).len() > limit
            }
        }
    }

    fn to_string(self, scratch: &mut Vec<u8>) -> String {
        let mut normalized = FloatBuf::default();
        let bytes = match self.kind {
            TextKind::Plain => self.raw,
            TextKind::Escaped => unescape_bytes_into(self.raw, true, scratch),
            TextKind::FloatLabel => Self::normalized(self.raw, &mut normalized),
        };
        String::from_utf8_lossy(bytes).into_owned()
    }

    /// `raw` in Go's `normalizeFloatsInLabelValues` form, or `raw` when it is not a float.
    fn normalized<'b>(raw: &'b [u8], buf: &'b mut FloatBuf) -> &'b [u8] {
        match std::str::from_utf8(raw) {
            Ok(value) if normalize_float_value(value, buf) => buf.as_str().as_bytes(),
            _ => raw,
        }
    }
}

/// A series that exceeds one of its [`LabelLimits`].
///
/// The messages are Go's, except that a value is quoted with Rust's `{:?}` instead of Go's
/// `%q`, which escapes some characters differently.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum LabelLimitError {
    /// The series has more labels than [`LabelLimits::label_limit`].
    #[error(
        "label_limit exceeded (metric: {}, number of labels: {labels}, limit: {limit})",
        GoPrefix(metric)
    )]
    LabelLimit {
        /// Name of the series.
        metric: String,
        /// Number of labels of the series, `__name__` included.
        labels: usize,
        /// Configured limit.
        limit: usize,
    },
    /// A label name is longer than [`LabelLimits::label_name_length_limit`].
    #[error(
        "label_name_length_limit exceeded (metric: {}, label name: {}, length: {length}, limit: {limit})",
        GoPrefix(metric),
        GoPrefix(label)
    )]
    LabelNameLengthLimit {
        /// Name of the series.
        metric: String,
        /// The label name that is too long.
        label: String,
        /// Length of the label name in bytes.
        length: usize,
        /// Configured limit.
        limit: usize,
    },
    /// A label value is longer than [`LabelLimits::label_value_length_limit`].
    #[error(
        "label_value_length_limit exceeded (metric: {}, label name: {}, value: {:?}, length: {length}, limit: {limit})",
        GoPrefix(metric),
        GoPrefix(label),
        GoPrefix(value).as_str()
    )]
    LabelValueLengthLimit {
        /// Name of the series.
        metric: String,
        /// Name of the label whose value is too long.
        label: String,
        /// The label value that is too long.
        value: String,
        /// Length of the label value in bytes.
        length: usize,
        /// Configured limit.
        limit: usize,
    },
}

/// The first 50 characters of a string, like Go's `%.50s`.
struct GoPrefix<'a>(&'a str);

impl<'a> GoPrefix<'a> {
    const RUNES: usize = 50;

    fn as_str(&self) -> &'a str {
        self.0
            .char_indices()
            .nth(Self::RUNES)
            .map_or(self.0, |(end, _)| &self.0[..end])
    }
}

impl fmt::Display for GoPrefix<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}
