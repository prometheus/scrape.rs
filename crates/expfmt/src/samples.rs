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

//! Borrowed, sample-by-sample access to buffered scrapes, without Arrow.
//!
//! ```
//! use prometheus_expfmt::{format::Format, samples::{Samples, SampleValue}};
//!
//! let mut samples = Samples::new(b"up{job=\"example\"} 1\n", &Format::TEXT)?;
//! let sample = samples.next_sample()?.unwrap();
//! assert_eq!(sample.value, SampleValue::Scalar(1.0));
//! assert!(sample.labels().eq([("__name__", "up"), ("job", "example")]));
//! # Ok::<(), prometheus_expfmt::samples::DecodeError>(())
//! ```

use std::borrow::Cow;
use std::fmt;
use std::iter::FusedIterator;

use crate::format::{
    Format, FormatType, OPEN_METRICS_VERSION_0_0_1, OPEN_METRICS_VERSION_1_0_0,
    OPEN_METRICS_VERSION_2_0_0, OPEN_METRICS_VERSION_2_0_0_RC,
};
#[cfg(feature = "dto")]
use crate::parse::ProtobufParser;
pub use crate::parse::{CounterResetHint, Histogram, HistogramRef, Span};
use crate::parse::{
    Entry, LabelsBuffer, OpenMetrics2Parser, OpenMetricsParser, ParseError, Parser, PromParser,
};

/// An error constructing a cursor or decoding a scrape.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// The format is unsupported, or requires the disabled `dto` feature.
    #[error("unsupported sample format: {0}")]
    UnsupportedFormat(String),
    /// Malformed exposition data. The cursor returns this error only once.
    #[error("{0}")]
    InvalidData(String),
}

/// A cursor over a complete scrape body, not an I/O stream.
///
/// Supports Prometheus text 0.0.4 and 1.0.0, OpenMetrics 0.0.1, 1.0.0 and
/// 2.0.0 (including 2.0.0-rc), and, with `dto`, delimited protobuf.
/// Use [`crate::format::resolve_scrape_format`] to resolve HTTP content types first.
/// Names are decoded as on the wire, including UTF-8 quoted names; negotiated
/// name escaping is not reversed, matching Go's `textparse` and `ArrowDecoder`.
///
/// Samples follow raw `textparse` semantics rather than scrape-level validation:
/// duplicate label names and empty label values are preserved (with unspecified
/// tie order among duplicate text labels), and protobuf native histograms do not
/// run full `Histogram.Validate` beyond wire and NHCB consistency checks.
///
/// Metadata and exemplars are skipped, and start timestamps are not exposed.
/// Typed OpenMetrics 1.0 `_created` lines are skipped by the underlying parser.
/// Classic text histogram buckets remain scalars; classic protobuf histograms
/// become native histograms with custom buckets, as in `protobuf::ProtobufSamples`.
///
/// Consume or copy each sample before advancing. Text labels borrow the input
/// where possible; the label vector is reused, while escaping, numeric
/// normalization, and OpenMetrics 2.0 exploded composite names may allocate
/// strings. Protobuf labels and native histograms (OpenMetrics 2.0 and protobuf)
/// borrow parser scratch.
pub struct Samples<'input> {
    inner: Inner<'input>,
    finished: bool,
}

impl fmt::Debug for Samples<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Samples")
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

enum Inner<'input> {
    Text {
        parser: TextParser<'input>,
        labels: LabelsBuffer<'input>,
    },
    #[cfg(feature = "dto")]
    Protobuf(Box<ProtobufParser<'input>>),
}

enum TextParser<'input> {
    Prom(PromParser<'input>),
    OpenMetrics(Box<OpenMetricsParser<'input>>),
    OpenMetrics2(Box<OpenMetrics2Parser<'input>>),
}

impl<'input> TextParser<'input> {
    fn next_entry(&mut self) -> Result<Option<Entry>, ParseError> {
        match self {
            Self::Prom(parser) => parser.next_entry(),
            Self::OpenMetrics(parser) => parser.next_entry(),
            Self::OpenMetrics2(parser) => parser.next_entry(),
        }
    }

    fn series(&self) -> (&[u8], Option<i64>, f64) {
        match self {
            Self::Prom(parser) => parser.series(),
            Self::OpenMetrics(parser) => parser.series(),
            Self::OpenMetrics2(parser) => parser.series(),
        }
    }

    fn histogram(&self) -> (&[u8], Option<i64>, HistogramRef<'_>) {
        match self {
            Self::Prom(parser) => parser.histogram(),
            Self::OpenMetrics(parser) => parser.histogram(),
            Self::OpenMetrics2(parser) => parser.histogram(),
        }
    }

    fn labels(&self, buf: &mut LabelsBuffer<'input>) {
        match self {
            Self::Prom(parser) => parser.labels(buf),
            Self::OpenMetrics(parser) => parser.labels(buf),
            Self::OpenMetrics2(parser) => parser.labels(buf),
        }
    }
}

impl<'input> Samples<'input> {
    /// Selects a parser for `format` without decoding any samples.
    /// Unsupported formats fail here; malformed data fails on advancement.
    pub fn new(input: &'input [u8], format: &Format) -> Result<Self, DecodeError> {
        let parser = match format.format_type() {
            FormatType::TextPlain => TextParser::Prom(PromParser::new(input)),
            FormatType::OpenMetrics => {
                let version = format
                    .parsed_version()
                    .map_err(|_| DecodeError::UnsupportedFormat(format.as_str().to_owned()))?;
                match version.as_deref() {
                    Some(OPEN_METRICS_VERSION_2_0_0 | OPEN_METRICS_VERSION_2_0_0_RC) => {
                        TextParser::OpenMetrics2(Box::new(OpenMetrics2Parser::new(input)))
                    }
                    None | Some(OPEN_METRICS_VERSION_0_0_1 | OPEN_METRICS_VERSION_1_0_0) => {
                        TextParser::OpenMetrics(Box::new(OpenMetricsParser::new(input)))
                    }
                    Some(_) => {
                        return Err(DecodeError::UnsupportedFormat(format.as_str().to_owned()));
                    }
                }
            }
            #[cfg(feature = "dto")]
            FormatType::ProtoDelim => {
                return Ok(Self {
                    inner: Inner::Protobuf(Box::new(ProtobufParser::new(input))),
                    finished: false,
                });
            }
            _ => return Err(DecodeError::UnsupportedFormat(format.as_str().to_owned())),
        };
        Ok(Self {
            inner: Inner::Text {
                parser,
                labels: LabelsBuffer::new(),
            },
            finished: false,
        })
    }

    /// Advances to a scalar or native histogram sample.
    ///
    /// Returns the first decode error once, then `Ok(None)` forever. EOF also
    /// returns `Ok(None)` forever; the cursor never attempts to resynchronize.
    pub fn next_sample(&mut self) -> Result<Option<Sample<'_>>, DecodeError> {
        if self.finished {
            return Ok(None);
        }
        match &mut self.inner {
            #[cfg(feature = "dto")]
            Inner::Protobuf(parser) => loop {
                let entry = match parser.next_entry() {
                    Ok(Some(entry)) => entry,
                    Ok(None) => {
                        self.finished = true;
                        return Ok(None);
                    }
                    Err(err) => {
                        self.finished = true;
                        return Err(DecodeError::InvalidData(err.to_string()));
                    }
                };
                let (timestamp_ms, value) = match entry {
                    Entry::Series => {
                        let (_, timestamp, value) = parser.series();
                        (timestamp, SampleValue::Scalar(value))
                    }
                    Entry::Histogram => {
                        let (_, timestamp, value) = parser.histogram();
                        (timestamp, SampleValue::Histogram(value))
                    }
                    _ => continue,
                };
                return Ok(Some(Sample {
                    timestamp_ms,
                    value,
                    labels: SampleLabels::Protobuf(parser),
                }));
            },
            Inner::Text { parser, labels } => loop {
                let entry = match parser.next_entry() {
                    Ok(Some(entry)) => entry,
                    Ok(None) => {
                        self.finished = true;
                        return Ok(None);
                    }
                    Err(err) => {
                        self.finished = true;
                        return Err(DecodeError::InvalidData(err.to_string()));
                    }
                };
                let (timestamp_ms, value) = match entry {
                    Entry::Series => {
                        let (_, timestamp, value) = parser.series();
                        (timestamp, SampleValue::Scalar(value))
                    }
                    Entry::Histogram => {
                        let (_, timestamp, value) = parser.histogram();
                        (timestamp, SampleValue::Histogram(value))
                    }
                    _ => continue,
                };
                parser.labels(labels);
                return Ok(Some(Sample {
                    timestamp_ms,
                    value,
                    labels: SampleLabels::Text(labels),
                }));
            },
        }
    }
}

/// The current sample, borrowing input or scratch until the next advancement.
pub struct Sample<'sample> {
    /// Timestamp in milliseconds, or `None` when absent (also when zero in protobuf).
    pub timestamp_ms: Option<i64>,
    /// Scalar or native histogram value.
    pub value: SampleValue<'sample>,
    labels: SampleLabels<'sample>,
}

impl fmt::Debug for Sample<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct DebugLabels<'a, 'sample>(&'a Sample<'sample>);

        impl fmt::Debug for DebugLabels<'_, '_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_list().entries(self.0.labels()).finish()
            }
        }

        f.debug_struct("Sample")
            .field("timestamp_ms", &self.timestamp_ms)
            .field("value", &self.value)
            .field("labels", &DebugLabels(self))
            .finish()
    }
}

enum SampleLabels<'sample> {
    Text(&'sample LabelsBuffer<'sample>),
    #[cfg(feature = "dto")]
    Protobuf(&'sample ProtobufParser<'sample>),
}

struct LabelsIter<'sample> {
    inner: LabelsIterInner<'sample>,
}

enum LabelsIterInner<'sample> {
    Text(std::slice::Iter<'sample, (Cow<'sample, str>, Cow<'sample, str>)>),
    #[cfg(feature = "dto")]
    Protobuf {
        parser: &'sample ProtobufParser<'sample>,
        order: std::slice::Iter<'sample, usize>,
    },
}

impl<'sample> Iterator for LabelsIter<'sample> {
    type Item = (&'sample str, &'sample str);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.inner {
            LabelsIterInner::Text(iter) => iter
                .next()
                .map(|(name, value)| (name.as_ref(), value.as_ref())),
            #[cfg(feature = "dto")]
            LabelsIterInner::Protobuf { parser, order } => {
                order.next().map(|&index| parser.sample_label_at(index))
            }
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.inner {
            LabelsIterInner::Text(iter) => iter.size_hint(),
            #[cfg(feature = "dto")]
            LabelsIterInner::Protobuf { order, .. } => order.size_hint(),
        }
    }
}

impl ExactSizeIterator for LabelsIter<'_> {
    fn len(&self) -> usize {
        match &self.inner {
            LabelsIterInner::Text(iter) => iter.len(),
            #[cfg(feature = "dto")]
            LabelsIterInner::Protobuf { order, .. } => order.len(),
        }
    }
}

impl FusedIterator for LabelsIter<'_> {}

impl Sample<'_> {
    /// Returns unescaped labels in name order, including `__name__`.
    /// Duplicate label names and empty label values are preserved as decoded.
    /// No strings are copied by this iterator.
    pub fn labels(&self) -> impl ExactSizeIterator<Item = (&str, &str)> + FusedIterator {
        let inner = match &self.labels {
            SampleLabels::Text(labels) => LabelsIterInner::Text(labels.as_slice().iter()),
            #[cfg(feature = "dto")]
            SampleLabels::Protobuf(parser) => LabelsIterInner::Protobuf {
                parser,
                order: parser.sample_label_order().iter(),
            },
        };
        LabelsIter { inner }
    }
}

/// A sample value, keeping integer and float native histograms distinct.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum SampleValue<'sample> {
    /// Ordinary scalar sample.
    Scalar(f64),
    /// Native histogram. Integer buckets are deltas; float buckets are absolute counts.
    Histogram(HistogramRef<'sample>),
}
