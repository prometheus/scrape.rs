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

//! Format-agnostic borrowed sample value and native histogram view types.
//!
//! These types do not depend on `arrow` or `dto` and are shared across sample
//! cursors (such as `protobuf::ProtobufSamples`).

use std::fmt;

use crate::parse;
pub use crate::parse::{CUSTOM_BUCKETS_SCHEMA, CounterResetHint, Span};

/// Borrowed view of an integer-count native histogram, Go's `*histogram.Histogram`.
///
/// Positive and negative bucket slices hold delta-encoded counts. Views borrow
/// parser scratch storage; consume or copy any slices before advancing the cursor.
#[derive(Clone, Copy, PartialEq)]
pub struct IntHistogram<'h> {
    inner: &'h parse::Histogram<u64, i64>,
}

impl<'h> IntHistogram<'h> {
    #[cfg(any(feature = "dto", test))]
    pub(crate) fn new(inner: &'h parse::Histogram<u64, i64>) -> Self {
        Self { inner }
    }

    /// Counter reset hint for this histogram.
    #[must_use]
    pub fn counter_reset_hint(&self) -> CounterResetHint {
        self.inner.counter_reset_hint
    }

    /// Resolution of the exponential buckets, or [`CUSTOM_BUCKETS_SCHEMA`] (`-53`) for
    /// custom buckets (NHCB), where spans index the bounds in [`Self::custom_values`].
    #[must_use]
    pub fn schema(&self) -> i32 {
        self.inner.schema
    }

    /// Returns `true` when this histogram uses custom buckets (NHCB, `schema == -53`).
    #[must_use]
    pub fn is_custom_buckets(&self) -> bool {
        self.inner.schema == CUSTOM_BUCKETS_SCHEMA
    }

    /// Width of the zero bucket.
    #[must_use]
    pub fn zero_threshold(&self) -> f64 {
        self.inner.zero_threshold
    }

    /// Observations in the zero bucket.
    #[must_use]
    pub fn zero_count(&self) -> u64 {
        self.inner.zero_count
    }

    /// Total number of observations.
    #[must_use]
    pub fn count(&self) -> u64 {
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

    /// Delta-encoded positive bucket counts.
    #[must_use]
    pub fn positive_deltas(&self) -> &'h [i64] {
        &self.inner.positive_buckets
    }

    /// Spans of the negative buckets.
    #[must_use]
    pub fn negative_spans(&self) -> &'h [Span] {
        &self.inner.negative_spans
    }

    /// Delta-encoded negative bucket counts.
    #[must_use]
    pub fn negative_deltas(&self) -> &'h [i64] {
        &self.inner.negative_buckets
    }

    /// Upper bounds of the custom buckets, without `+Inf`, when [`Self::is_custom_buckets`] is `true`.
    #[must_use]
    pub fn custom_values(&self) -> &'h [f64] {
        &self.inner.custom_values
    }
}

impl fmt::Debug for IntHistogram<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntHistogram")
            .field("counter_reset_hint", &self.counter_reset_hint())
            .field("schema", &self.schema())
            .field("zero_threshold", &self.zero_threshold())
            .field("zero_count", &self.zero_count())
            .field("count", &self.count())
            .field("sum", &self.sum())
            .field("positive_spans", &self.positive_spans())
            .field("positive_deltas", &self.positive_deltas())
            .field("negative_spans", &self.negative_spans())
            .field("negative_deltas", &self.negative_deltas())
            .field("custom_values", &self.custom_values())
            .finish()
    }
}

/// Borrowed view of a float-count native histogram, Go's `*histogram.FloatHistogram`.
///
/// Positive and negative bucket slices hold absolute counts. Views borrow
/// parser scratch storage; consume or copy any slices before advancing the cursor.
#[derive(Clone, Copy, PartialEq)]
pub struct FloatHistogram<'h> {
    inner: &'h parse::Histogram<f64, f64>,
}

impl<'h> FloatHistogram<'h> {
    #[cfg(any(feature = "dto", test))]
    pub(crate) fn new(inner: &'h parse::Histogram<f64, f64>) -> Self {
        Self { inner }
    }

    /// Counter reset hint for this histogram.
    #[must_use]
    pub fn counter_reset_hint(&self) -> CounterResetHint {
        self.inner.counter_reset_hint
    }

    /// Resolution of the exponential buckets, or [`CUSTOM_BUCKETS_SCHEMA`] (`-53`) for
    /// custom buckets (NHCB), where spans index the bounds in [`Self::custom_values`].
    #[must_use]
    pub fn schema(&self) -> i32 {
        self.inner.schema
    }

    /// Returns `true` when this histogram uses custom buckets (NHCB, `schema == -53`).
    #[must_use]
    pub fn is_custom_buckets(&self) -> bool {
        self.inner.schema == CUSTOM_BUCKETS_SCHEMA
    }

    /// Width of the zero bucket.
    #[must_use]
    pub fn zero_threshold(&self) -> f64 {
        self.inner.zero_threshold
    }

    /// Observations in the zero bucket.
    #[must_use]
    pub fn zero_count(&self) -> f64 {
        self.inner.zero_count
    }

    /// Total number of observations.
    #[must_use]
    pub fn count(&self) -> f64 {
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

    /// Absolute positive bucket counts.
    #[must_use]
    pub fn positive_counts(&self) -> &'h [f64] {
        &self.inner.positive_buckets
    }

    /// Spans of the negative buckets.
    #[must_use]
    pub fn negative_spans(&self) -> &'h [Span] {
        &self.inner.negative_spans
    }

    /// Absolute negative bucket counts.
    #[must_use]
    pub fn negative_counts(&self) -> &'h [f64] {
        &self.inner.negative_buckets
    }

    /// Upper bounds of the custom buckets, without `+Inf`, when [`Self::is_custom_buckets`] is `true`.
    #[must_use]
    pub fn custom_values(&self) -> &'h [f64] {
        &self.inner.custom_values
    }
}

impl fmt::Debug for FloatHistogram<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FloatHistogram")
            .field("counter_reset_hint", &self.counter_reset_hint())
            .field("schema", &self.schema())
            .field("zero_threshold", &self.zero_threshold())
            .field("zero_count", &self.zero_count())
            .field("count", &self.count())
            .field("sum", &self.sum())
            .field("positive_spans", &self.positive_spans())
            .field("positive_counts", &self.positive_counts())
            .field("negative_spans", &self.negative_spans())
            .field("negative_counts", &self.negative_counts())
            .field("custom_values", &self.custom_values())
            .finish()
    }
}

/// Borrowed native histogram value.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum HistogramRef<'h> {
    /// Integer counts with delta-encoded buckets, Go's `*histogram.Histogram`.
    Int(IntHistogram<'h>),
    /// Float counts with absolute buckets, Go's `*histogram.FloatHistogram`.
    Float(FloatHistogram<'h>),
}

impl<'h> HistogramRef<'h> {
    #[cfg(feature = "dto")]
    pub(crate) fn from_parse(histogram: parse::HistogramRef<'h>) -> Self {
        match histogram {
            parse::HistogramRef::Int(inner) => Self::Int(IntHistogram::new(inner)),
            parse::HistogramRef::Float(inner) => Self::Float(FloatHistogram::new(inner)),
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn int_histogram_view_exposes_all_fields_and_slice_lifetimes() {
        let raw = parse::Histogram::<u64, i64> {
            counter_reset_hint: CounterResetHint::Gauge,
            schema: CUSTOM_BUCKETS_SCHEMA,
            zero_threshold: 0.0,
            zero_count: 0,
            count: 7,
            sum: 12.5,
            positive_spans: vec![Span {
                offset: 0,
                length: 2,
            }],
            positive_buckets: vec![3, 1],
            negative_spans: vec![Span {
                offset: -1,
                length: 1,
            }],
            negative_buckets: vec![2],
            custom_values: vec![0.5, 1.5],
        };

        let view = IntHistogram::new(&raw);
        let copied = view;
        assert_eq!(view, copied);
        assert_eq!(view.counter_reset_hint(), CounterResetHint::Gauge);
        assert_eq!(view.schema(), CUSTOM_BUCKETS_SCHEMA);
        assert!(view.is_custom_buckets());
        assert_eq!(view.zero_threshold(), 0.0);
        assert_eq!(view.zero_count(), 0);
        assert_eq!(view.count(), 7);
        assert_eq!(view.sum(), 12.5);

        // Slice lifetimes are tied to `'h`, not to a temporary `IntHistogram` value.
        let (pos_spans, pos_deltas, neg_spans, neg_deltas, custom) = {
            let temporary = view;
            (
                temporary.positive_spans(),
                temporary.positive_deltas(),
                temporary.negative_spans(),
                temporary.negative_deltas(),
                temporary.custom_values(),
            )
        };
        assert_eq!(
            pos_spans,
            [Span {
                offset: 0,
                length: 2
            }]
        );
        assert_eq!(pos_deltas, [3, 1]);
        assert_eq!(
            neg_spans,
            [Span {
                offset: -1,
                length: 1
            }]
        );
        assert_eq!(neg_deltas, [2]);
        assert_eq!(custom, [0.5, 1.5]);

        let debug = format!("{view:?}");
        assert!(debug.contains("IntHistogram"));
        assert!(debug.contains("positive_deltas"));
        assert!(debug.contains("negative_deltas"));
    }

    #[test]
    fn float_histogram_view_exposes_all_fields_and_slice_lifetimes() {
        let raw = parse::Histogram::<f64, f64> {
            counter_reset_hint: CounterResetHint::Unknown,
            schema: 3,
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
            custom_values: vec![],
        };

        let view = FloatHistogram::new(&raw);
        let value = SampleValue::Histogram(HistogramRef::Float(view));
        assert_eq!(value, SampleValue::Histogram(HistogramRef::Float(view)));
        assert_eq!(view.counter_reset_hint(), CounterResetHint::Unknown);
        assert_eq!(view.schema(), 3);
        assert!(!view.is_custom_buckets());
        assert_eq!(view.zero_threshold(), 0.001);
        assert_eq!(view.zero_count(), 1.5);
        assert_eq!(view.count(), 5.5);
        assert_eq!(view.sum(), 9.25);

        let (pos_spans, pos_counts, neg_spans, neg_counts, custom) = {
            let temporary = view;
            (
                temporary.positive_spans(),
                temporary.positive_counts(),
                temporary.negative_spans(),
                temporary.negative_counts(),
                temporary.custom_values(),
            )
        };
        assert_eq!(
            pos_spans,
            [Span {
                offset: 2,
                length: 2
            }]
        );
        assert_eq!(pos_counts, [1.0, 2.5]);
        assert_eq!(
            neg_spans,
            [Span {
                offset: 1,
                length: 1
            }]
        );
        assert_eq!(neg_counts, [0.5]);
        assert!(custom.is_empty());

        let debug = format!("{view:?}");
        assert!(debug.contains("FloatHistogram"));
        assert!(debug.contains("positive_counts"));
        assert!(debug.contains("negative_counts"));
    }
}
