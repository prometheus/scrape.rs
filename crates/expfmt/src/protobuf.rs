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

//! Sample-by-sample access to varint length-delimited Prometheus `MetricFamily` messages.
//! It needs no optional feature, neither `dto` nor `arrow`. Sample values and histogram views
//! are in [`crate::samples`].

use std::fmt;
use std::iter::FusedIterator;

use crate::parse::{Entry, Parser, ProtobufParser};
use crate::samples::{HistogramRef, SampleValue};

/// An error decoding a delimited protobuf scrape.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeError {
    /// Malformed protobuf or an inconsistent histogram.
    #[error("{0}")]
    InvalidData(String),
    /// A sample repeats a label name.
    #[error("duplicate label name {label:?} in metric {metric:?}")]
    DuplicateLabel {
        /// Metric family name.
        metric: String,
        /// Repeated label name.
        label: String,
    },
}

/// A cursor over samples in a buffered protobuf scrape.
///
/// The input is the complete scrape body, not an I/O stream. The decoder loads one
/// metric at a time and reuses scratch across samples. Labels borrow the wire bytes
/// and that scratch, and histograms borrow the scratch. Consume them before advancing,
/// or copy any data you need to retain.
///
/// This cursor skips family metadata and does not expose exemplars or start
/// timestamps. As in the underlying parser, classic histograms are returned as
/// native histograms with custom buckets (`schema == -53`).
///
/// # Validation boundary
///
/// - Duplicate label names on a sample, including a wire `__name__` or a wire
///   `quantile` colliding with a summary quantile, are rejected with
///   [`DecodeError::DuplicateLabel`].
/// - Empty label values are preserved as decoded; callers targeting Prometheus
///   Remote Write should filter out empty label values.
/// - Native histograms are checked for wire framing, span-to-bucket length parity,
///   and classic-to-NHCB conversion consistency, matching Go's
///   `textparse.NewProtobufParser`. Full `Histogram.Validate` /
///   `FloatHistogram.Validate` checks (schema range, non-negative counts/buckets,
///   count-vs-bucket parity, and custom bounds ordering) are not performed during
///   decoding.
pub struct ProtobufSamples<'input> {
    parser: ProtobufParser<'input>,
    done: bool,
}

impl fmt::Debug for ProtobufSamples<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtobufSamples")
            .field("done", &self.done)
            .finish_non_exhaustive()
    }
}

impl<'input> ProtobufSamples<'input> {
    /// Creates a cursor over a varint length-delimited `MetricFamily` scrape body.
    #[must_use]
    pub fn new(input: &'input [u8]) -> Self {
        Self {
            parser: ProtobufParser::new(input),
            done: false,
        }
    }

    /// Advances to the next sample. Returns `Ok(None)` at EOF or after an error.
    ///
    /// A decode error is returned once. The cursor is fused on both EOF and errors
    /// and does not attempt to resynchronize.
    pub fn next_sample(&mut self) -> Result<Option<Sample<'_>>, DecodeError> {
        if self.done {
            return Ok(None);
        }
        while let Some(entry) = self.parser.next_entry().map_err(|err| {
            self.done = true;
            DecodeError::InvalidData(err.to_string())
        })? {
            let (timestamp_ms, value) = match entry {
                Entry::Series => {
                    let (_, timestamp, value) = self.parser.series();
                    (timestamp, SampleValue::Scalar(value))
                }
                Entry::Histogram => {
                    let (_, timestamp, histogram) = self.parser.histogram();
                    (
                        timestamp,
                        SampleValue::Histogram(HistogramRef::from_parse(histogram)),
                    )
                }
                _ => continue,
            };
            if let Some((metric, label)) = self.parser.duplicate_label() {
                self.done = true;
                return Err(DecodeError::DuplicateLabel {
                    metric: metric.to_owned(),
                    label: label.to_owned(),
                });
            }
            return Ok(Some(Sample {
                timestamp_ms,
                value,
                parser: &self.parser,
            }));
        }
        self.done = true;
        Ok(None)
    }
}

/// The current sample. Its borrowed data must be consumed or copied before advancing.
#[derive(Clone, Copy)]
pub struct Sample<'sample> {
    /// Timestamp in milliseconds, or `None` if absent or zero. The caller supplies a fallback.
    pub timestamp_ms: Option<i64>,
    /// Scalar or native histogram sample value.
    pub value: SampleValue<'sample>,
    parser: &'sample ProtobufParser<'sample>,
}

impl fmt::Debug for Sample<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct DebugLabels<'sample>(&'sample ProtobufParser<'sample>);

        impl fmt::Debug for DebugLabels<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_list().entries(self.0.sample_labels()).finish()
            }
        }

        f.debug_struct("Sample")
            .field("timestamp_ms", &self.timestamp_ms)
            .field("value", &self.value)
            .field("labels", &DebugLabels(self.parser))
            .finish()
    }
}

impl<'sample> Sample<'sample> {
    /// Returns labels in UTF-8 byte order by name, including `__name__`, without copying strings.
    ///
    /// Note that uppercase ASCII names (`'A'..='Z'`) sort before `"__name__"` (`'_'` is `0x5f`),
    /// so callers looking up the metric name should match `"__name__"` rather than assuming it
    /// is the first element. Empty label values are preserved as decoded.
    pub fn labels(
        &self,
    ) -> impl ExactSizeIterator<Item = (&'sample str, &'sample str)> + FusedIterator + use<'sample>
    {
        let parser = self.parser;
        parser.sample_labels()
    }
}
