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

//! Format-agnostic borrowed sample values and native histogram views.
//!
//! These types need no optional feature and are shared by the sample cursors, such as
//! [`crate::protobuf::ProtobufSamples`].

use std::fmt;

use crate::parse;
pub use crate::parse::{CounterResetHint, Span};

/// Borrowed view of a native histogram. Use it as [`IntHistogram`] or [`FloatHistogram`].
///
/// Views borrow parser scratch storage; consume or copy any slices before advancing the cursor.
#[derive(Clone, Copy, PartialEq)]
pub struct HistogramView<'h, C, B> {
    inner: &'h parse::Histogram<C, B>,
}

/// Integer-count native histogram with delta-encoded buckets, Go's `*histogram.Histogram`.
pub type IntHistogram<'h> = HistogramView<'h, u64, i64>;

/// Float-count native histogram with absolute buckets, Go's `*histogram.FloatHistogram`.
pub type FloatHistogram<'h> = HistogramView<'h, f64, f64>;

impl<'h, C: Copy, B> HistogramView<'h, C, B> {
    pub(crate) fn new(inner: &'h parse::Histogram<C, B>) -> Self {
        Self { inner }
    }

    /// Counter reset hint for this histogram.
    #[must_use]
    pub fn counter_reset_hint(&self) -> CounterResetHint {
        self.inner.counter_reset_hint
    }

    /// Resolution of the exponential buckets, or `-53` for custom buckets (NHCB), where spans
    /// index the bounds in [`Self::custom_values`]. See [`Self::is_custom_buckets`].
    #[must_use]
    pub fn schema(&self) -> i32 {
        self.inner.schema
    }

    /// Returns `true` when this histogram uses custom buckets (NHCB).
    #[must_use]
    pub fn is_custom_buckets(&self) -> bool {
        self.inner.schema == parse::CUSTOM_BUCKETS_SCHEMA
    }

    /// Width of the zero bucket.
    #[must_use]
    pub fn zero_threshold(&self) -> f64 {
        self.inner.zero_threshold
    }

    /// Observations in the zero bucket.
    #[must_use]
    pub fn zero_count(&self) -> C {
        self.inner.zero_count
    }

    /// Total number of observations.
    #[must_use]
    pub fn count(&self) -> C {
        self.inner.count
    }

    /// Sum of observations.
    #[must_use]
    pub fn sum(&self) -> f64 {
        self.inner.sum
    }

    /// Spans of the positive buckets.
    #[must_use]
    pub fn positive_spans(&self) -> &'h [Span] {
        &self.inner.positive_spans
    }

    /// Spans of the negative buckets.
    #[must_use]
    pub fn negative_spans(&self) -> &'h [Span] {
        &self.inner.negative_spans
    }

    /// Upper bounds of the custom buckets, without `+Inf`. Empty for exponential buckets.
    #[must_use]
    pub fn custom_values(&self) -> &'h [f64] {
        &self.inner.custom_values
    }
}

impl<'h> IntHistogram<'h> {
    /// Positive bucket counts, each a delta to the previous bucket.
    #[must_use]
    pub fn positive_deltas(&self) -> &'h [i64] {
        &self.inner.positive_buckets
    }

    /// Negative bucket counts, each a delta to the previous bucket.
    #[must_use]
    pub fn negative_deltas(&self) -> &'h [i64] {
        &self.inner.negative_buckets
    }
}

impl<'h> FloatHistogram<'h> {
    /// Absolute positive bucket counts.
    #[must_use]
    pub fn positive_counts(&self) -> &'h [f64] {
        &self.inner.positive_buckets
    }

    /// Absolute negative bucket counts.
    #[must_use]
    pub fn negative_counts(&self) -> &'h [f64] {
        &self.inner.negative_buckets
    }
}

impl<C: fmt::Debug, B: fmt::Debug> fmt::Debug for HistogramView<'_, C, B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.fmt(f)
    }
}

/// Borrowed native histogram value.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub enum HistogramRef<'h> {
    /// Integer counts with delta-encoded buckets, Go's `*histogram.Histogram`.
    Int(IntHistogram<'h>),
    /// Float counts with absolute buckets, Go's `*histogram.FloatHistogram`.
    Float(FloatHistogram<'h>),
}

impl<'h> HistogramRef<'h> {
    pub(crate) fn from_parse(histogram: parse::HistogramRef<'h>) -> Self {
        match histogram {
            parse::HistogramRef::Int(inner) => Self::Int(IntHistogram::new(inner)),
            parse::HistogramRef::Float(inner) => Self::Float(FloatHistogram::new(inner)),
        }
    }
}

/// A sample value, keeping integer and float native histograms distinct.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub enum SampleValue<'sample> {
    /// Ordinary scalar sample.
    Scalar(f64),
    /// Native histogram. Integer buckets are deltas; float buckets are absolute counts.
    Histogram(HistogramRef<'sample>),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn views_read_every_field_and_slices_outlive_the_view() {
        let raw = parse::Histogram::<f64, f64> {
            counter_reset_hint: CounterResetHint::Gauge,
            schema: parse::CUSTOM_BUCKETS_SCHEMA,
            zero_threshold: 0.001,
            zero_count: 1.5,
            count: 5.5,
            sum: 9.25,
            positive_spans: vec![Span {
                offset: 2,
                length: 2,
            }],
            positive_buckets: vec![1.0, 2.5],
            negative_spans: vec![Span {
                offset: 1,
                length: 1,
            }],
            negative_buckets: vec![0.5],
            custom_values: vec![0.5, 1.5],
        };
        let view = FloatHistogram::new(&raw);
        assert_eq!(view.counter_reset_hint(), CounterResetHint::Gauge);
        assert_eq!(view.schema(), -53);
        assert!(view.is_custom_buckets());
        assert_eq!(view.zero_threshold(), 0.001);
        assert_eq!(view.zero_count(), 1.5);
        assert_eq!(view.count(), 5.5);
        assert_eq!(view.sum(), 9.25);
        assert_eq!(view.positive_spans(), raw.positive_spans);
        assert_eq!(view.negative_spans(), raw.negative_spans);
        // The slices borrow the histogram, not the temporary view.
        let (positive, negative, custom) = {
            let temporary = FloatHistogram::new(&raw);
            (
                temporary.positive_counts(),
                temporary.negative_counts(),
                temporary.custom_values(),
            )
        };
        assert_eq!(positive, [1.0, 2.5]);
        assert_eq!(negative, [0.5]);
        assert_eq!(custom, [0.5, 1.5]);
        assert_eq!(format!("{view:?}"), format!("{raw:?}"));
    }
}
