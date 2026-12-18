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
//! Enable this module with `features = ["dto"]`; Arrow is not required.

pub use crate::parse::{CounterResetHint, Histogram, HistogramRef, Span};
use crate::parse::{Entry, ParseError, Parser, ProtobufParser};

/// An error decoding a delimited protobuf scrape.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct DecodeError(ParseError);

/// A cursor over samples in a buffered protobuf scrape.
///
/// The input is the complete scrape body, not an I/O stream. The decoder loads one
/// metric at a time and reuses scratch across samples. Labels borrow the wire bytes
/// and that scratch, and histograms borrow the scratch. Consume them before advancing,
/// or copy any data you need to retain.
///
/// This cursor skips family metadata and does not expose exemplars or start
/// timestamps. As in the underlying parser, classic histograms are returned as
/// native histograms with custom buckets.
pub struct ProtobufSamples<'input> {
    parser: ProtobufParser<'input>,
    failed: bool,
}

impl<'input> ProtobufSamples<'input> {
    /// Creates a cursor over a varint length-delimited `MetricFamily` scrape body.
    pub fn new(input: &'input [u8]) -> Self {
        Self {
            parser: ProtobufParser::new(input),
            failed: false,
        }
    }

    /// Advances to the next sample. Returns `Ok(None)` at EOF or after an error.
    ///
    /// A decode error is returned once. The cursor does not attempt to resynchronize.
    pub fn next_sample(&mut self) -> Result<Option<Sample<'_>>, DecodeError> {
        if self.failed {
            return Ok(None);
        }
        while let Some(entry) = self.parser.next_entry().map_err(|err| {
            self.failed = true;
            DecodeError(err)
        })? {
            let (timestamp_ms, value) = match entry {
                Entry::Series => {
                    let (_, timestamp, value) = self.parser.series();
                    (timestamp, SampleValue::Scalar(value))
                }
                Entry::Histogram => {
                    let (_, timestamp, histogram) = self.parser.histogram();
                    (timestamp, SampleValue::Histogram(histogram))
                }
                _ => continue,
            };
            return Ok(Some(Sample {
                timestamp_ms,
                value,
                parser: &self.parser,
            }));
        }
        Ok(None)
    }
}

/// The current sample. Its borrowed data must be consumed or copied before advancing.
pub struct Sample<'sample> {
    /// Timestamp in milliseconds, or `None` if absent or zero. The caller supplies a fallback.
    pub timestamp_ms: Option<i64>,
    /// Scalar or native histogram sample value.
    pub value: SampleValue<'sample>,
    parser: &'sample ProtobufParser<'sample>,
}

impl Sample<'_> {
    /// Returns labels in name order, including `__name__`, without copying strings.
    pub fn labels(&self) -> impl Iterator<Item = (&str, &str)> {
        self.parser.sample_labels()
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
