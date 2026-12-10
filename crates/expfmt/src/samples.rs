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

use crate::format::{Format, FormatType};
pub use crate::parse::{CounterResetHint, Histogram, HistogramRef, Span};
use crate::parse::{
    Entry, LabelsBuffer, OpenMetrics2Parser, OpenMetricsParser, Parser, PromParser,
};

/// An error constructing a cursor or decoding a scrape.
#[derive(Debug, thiserror::Error)]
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
/// Metadata and exemplars are skipped, and start timestamps are not exposed.
/// Typed OpenMetrics 1.0 `_created` lines are skipped by the underlying parser.
/// Classic text histogram buckets remain scalars; classic protobuf histograms
/// become native histograms with custom buckets, as in `protobuf::ProtobufSamples`.
///
/// Consume or copy each sample before advancing. Text labels borrow the input
/// where possible; the label vector is reused, but escaping and normalization
/// may allocate strings. Protobuf labels and histograms borrow parser scratch.
pub struct Samples<'input> {
    inner: Inner<'input>,
    finished: bool,
}

enum Inner<'input> {
    Text {
        parser: Box<dyn Parser<'input> + Send + Sync + 'input>,
        labels: LabelsBuffer<'input>,
    },
    #[cfg(feature = "dto")]
    Protobuf(Box<crate::protobuf::ProtobufSamples<'input>>),
}

impl<'input> Samples<'input> {
    /// Selects a parser for `format` without decoding any samples.
    /// Unsupported formats fail here; malformed data fails on advancement.
    pub fn new(input: &'input [u8], format: &Format) -> Result<Self, DecodeError> {
        let parser: Box<dyn Parser<'input> + Send + Sync + 'input> = match format.format_type() {
            FormatType::TextPlain => Box::new(PromParser::new(input)),
            FormatType::OpenMetrics => match format.version() {
                "2.0.0" | "2.0.0-rc" => Box::new(OpenMetrics2Parser::new(input)),
                "" | "0.0.1" | "1.0.0" => Box::new(OpenMetricsParser::new(input)),
                _ => return Err(DecodeError::UnsupportedFormat(format.as_str().to_owned())),
            },
            #[cfg(feature = "dto")]
            FormatType::ProtoDelim => {
                return Ok(Self {
                    inner: Inner::Protobuf(Box::new(crate::protobuf::ProtobufSamples::new(input))),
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
            Inner::Protobuf(parser) => match parser.next_sample() {
                Ok(Some(sample)) => Ok(Some(Sample {
                    timestamp_ms: sample.timestamp_ms,
                    value: sample.value,
                    labels: SampleLabels::Protobuf(sample),
                })),
                Ok(None) => {
                    self.finished = true;
                    Ok(None)
                }
                Err(err) => {
                    self.finished = true;
                    Err(DecodeError::InvalidData(err.to_string()))
                }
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

enum SampleLabels<'sample> {
    Text(&'sample LabelsBuffer<'sample>),
    #[cfg(feature = "dto")]
    Protobuf(crate::protobuf::Sample<'sample>),
}

impl Sample<'_> {
    /// Returns unescaped labels in name order, including `__name__`.
    /// No strings are copied by this iterator.
    pub fn labels(&self) -> impl Iterator<Item = (&str, &str)> {
        let text = match &self.labels {
            SampleLabels::Text(labels) => Some(*labels),
            #[cfg(feature = "dto")]
            _ => None,
        };
        let labels = text.into_iter().flat_map(|labels| labels.iter());
        #[cfg(feature = "dto")]
        {
            let protobuf = match &self.labels {
                SampleLabels::Protobuf(sample) => Some(sample),
                _ => None,
            };
            labels.chain(protobuf.into_iter().flat_map(|sample| sample.labels()))
        }
        #[cfg(not(feature = "dto"))]
        labels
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
