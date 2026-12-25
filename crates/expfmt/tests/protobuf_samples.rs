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

//! Exercise the protobuf sample API and format-neutral sample types from outside the crate.

#![cfg(feature = "dto")]

use prometheus_expfmt::dto;
use prometheus_expfmt::protobuf::{DecodeError, ProtobufSamples, Sample};
use prometheus_expfmt::samples::{CounterResetHint, HistogramRef, SampleValue, Span};
use prost::Message;

const BODY: &[u8] = include_bytes!("../../../testdata/textparse/TestProtobufParse.pb");
const COUNT_MISMATCH: &[u8] = include_bytes!("../../../testdata/nhcb/count_mismatch.pb");

fn delimited(families: &[dto::MetricFamily]) -> Vec<u8> {
    let mut out = Vec::new();
    for family in families {
        family.encode_length_delimited(&mut out).unwrap();
    }
    out
}

fn metric_name<'a>(sample: Sample<'a>) -> &'a str {
    sample
        .labels()
        .find(|(k, _)| *k == "__name__")
        .expect("every sample has __name__")
        .1
}

fn collect_labels<'a>(sample: Sample<'a>) -> Vec<(&'a str, &'a str)> {
    sample.labels().collect()
}

#[test]
fn reads_all_samples_from_the_go_reference_scrape() {
    let mut reader = ProtobufSamples::new(BODY);
    let mut total = 0usize;
    let mut int_exponential = 0usize;
    let mut int_nhcb = 0usize;
    let mut float_histograms = 0usize;
    struct SummarySample {
        labels: Vec<(String, String)>,
        value: f64,
    }

    let mut rpc_summary_samples: Vec<SummarySample> = Vec::new();
    let mut without_quantiles_names: Vec<String> = Vec::new();
    let mut created_timestamp_names: Vec<String> = Vec::new();
    let mut family_foo_values: Vec<String> = Vec::new();
    let mut saw_untyped_with_timestamp = false;
    let mut saw_empty_histogram = false;
    let mut saw_zero_threshold_zero = false;
    let mut saw_build_info = false;
    let mut saw_memstats = false;

    while let Some(sample) = reader.next_sample().unwrap() {
        total += 1;
        // Exercise `Copy` on `Sample` and explicit `"__name__"` lookup.
        let copy = sample;
        let name = metric_name(copy);

        // `ExactSizeIterator` reports the exact label count before iteration.
        let labels_iter = sample.labels();
        let expected_len = labels_iter.len();
        let labels: Vec<(&str, &str)> = labels_iter.collect();
        assert_eq!(labels.len(), expected_len);

        match name {
            "go_build_info" => {
                assert_eq!(sample.value, SampleValue::Scalar(1.0));
                assert_eq!(sample.timestamp_ms, None);
                assert_eq!(
                    labels,
                    [
                        ("__name__", "go_build_info"),
                        ("checksum", ""),
                        ("path", "github.com/prometheus/client_golang"),
                        ("version", "(devel)"),
                    ]
                );
                saw_build_info = true;
            }
            "go_memstats_alloc_bytes_total" => {
                assert_eq!(
                    sample.value,
                    SampleValue::Scalar(f64::from_bits(0x4137993000000000))
                );
                assert_eq!(sample.timestamp_ms, None);
                assert_eq!(labels, [("__name__", "go_memstats_alloc_bytes_total")]);
                saw_memstats = true;
            }
            "something_untyped" => {
                assert_eq!(sample.value, SampleValue::Scalar(42.0));
                assert_eq!(sample.timestamp_ms, Some(1234567));
                assert_eq!(labels, [("__name__", "something_untyped")]);
                saw_untyped_with_timestamp = true;
            }
            "test_histogram"
            | "test_gauge_histogram"
            | "test_histogram_with_native_histogram_exemplars"
            | "test_histogram_with_native_histogram_exemplars2" => {
                let SampleValue::Histogram(HistogramRef::Int(h)) = sample.value else {
                    panic!("{name} must be an integer native histogram");
                };
                let expected_hint = if name == "test_gauge_histogram" {
                    CounterResetHint::Gauge
                } else {
                    CounterResetHint::Unknown
                };
                assert_eq!(sample.timestamp_ms, Some(1234568));
                assert_eq!(h.counter_reset_hint(), expected_hint);
                assert_eq!(h.schema(), 3);
                assert!(!h.is_custom_buckets());
                assert_eq!(h.count(), 175);
                assert_eq!(h.zero_count(), 2);
                assert_eq!(h.zero_threshold().to_bits(), 0x37f0000000000000);
                assert_eq!(h.sum().to_bits(), 0x3f4b22279eab7b5d);
                assert_eq!(
                    h.positive_spans(),
                    [
                        Span {
                            offset: -161,
                            length: 1,
                        },
                        Span {
                            offset: 8,
                            length: 3,
                        },
                    ]
                );
                assert_eq!(h.positive_deltas(), [1, 2, -1, -1]);
                assert_eq!(
                    h.negative_spans(),
                    [
                        Span {
                            offset: -162,
                            length: 1,
                        },
                        Span {
                            offset: 23,
                            length: 4,
                        },
                    ]
                );
                assert_eq!(h.negative_deltas(), [1, 3, -2, -1, 1]);
                assert!(h.custom_values().is_empty());
                int_exponential += 1;
            }
            "test_float_histogram" | "test_gauge_float_histogram" => {
                let SampleValue::Histogram(HistogramRef::Float(h)) = sample.value else {
                    panic!("{name} must be a float native histogram");
                };
                let expected_hint = if name == "test_gauge_float_histogram" {
                    CounterResetHint::Gauge
                } else {
                    CounterResetHint::Unknown
                };
                assert_eq!(sample.timestamp_ms, Some(1234568));
                assert_eq!(h.counter_reset_hint(), expected_hint);
                assert_eq!(h.schema(), 3);
                assert!(!h.is_custom_buckets());
                assert_eq!(h.count(), 175.0);
                assert_eq!(h.zero_count(), 2.0);
                assert_eq!(h.zero_threshold().to_bits(), 0x37f0000000000000);
                assert_eq!(h.sum().to_bits(), 0x3f4b22279eab7b5d);
                assert_eq!(h.positive_counts(), [1.0, 2.0, -1.0, -1.0]);
                assert_eq!(h.negative_counts(), [1.0, 3.0, -2.0, -1.0, 1.0]);
                assert!(h.custom_values().is_empty());
                float_histograms += 1;
            }
            "test_histogram2" => {
                let SampleValue::Histogram(HistogramRef::Int(h)) = sample.value else {
                    panic!("{name} must be an integer NHCB histogram");
                };
                assert_eq!(sample.timestamp_ms, None);
                assert_eq!(h.schema(), -53);
                assert!(h.is_custom_buckets());
                assert_eq!(h.count(), 175);
                assert_eq!(
                    h.positive_spans(),
                    [Span {
                        offset: 0,
                        length: 4,
                    }]
                );
                assert_eq!(h.positive_deltas(), [2, 0, 10, 147]);
                assert_eq!(
                    h.custom_values()
                        .iter()
                        .map(|v| v.to_bits())
                        .collect::<Vec<_>>(),
                    [0xbf3f75104d551d69, 0xbf38e757928e0c9e, 0x3ff0000000000000]
                );
                int_nhcb += 1;
            }
            "test_histogram3" => {
                let SampleValue::Histogram(HistogramRef::Int(h)) = sample.value else {
                    panic!("{name} must be an integer NHCB histogram");
                };
                assert_eq!(sample.timestamp_ms, None);
                assert_eq!(h.schema(), -53);
                assert!(h.is_custom_buckets());
                assert_eq!(h.count(), 6);
                assert_eq!(h.sum(), 50.0);
                assert_eq!(
                    h.positive_spans(),
                    [Span {
                        offset: 0,
                        length: 3,
                    }]
                );
                assert_eq!(h.positive_deltas(), [2, 0, 0]);
                assert_eq!(h.custom_values(), [-20.0, 20.0, 30.0]);
                int_nhcb += 1;
            }
            "test_histogram_family" => {
                let SampleValue::Histogram(HistogramRef::Int(h)) = sample.value else {
                    panic!("{name} must be an integer native histogram");
                };
                assert_eq!(h.schema(), 3);
                let foo = labels
                    .iter()
                    .find(|(k, _)| *k == "foo")
                    .expect("test_histogram_family carries foo label")
                    .1;
                family_foo_values.push(foo.to_owned());
            }
            "test_float_histogram_with_zerothreshold_zero" => {
                let SampleValue::Histogram(HistogramRef::Float(h)) = sample.value else {
                    panic!("{name} must be a float native histogram");
                };
                assert_eq!(h.zero_threshold(), 0.0);
                assert_eq!(h.zero_count(), 0.0);
                assert_eq!(h.count(), 5.0);
                assert_eq!(h.positive_counts(), [2.0, 3.0]);
                saw_zero_threshold_zero = true;
            }
            "rpc_durations_seconds_count"
            | "rpc_durations_seconds_sum"
            | "rpc_durations_seconds" => {
                let SampleValue::Scalar(value) = sample.value else {
                    panic!("summary series must be scalar");
                };
                assert_eq!(sample.timestamp_ms, None);
                rpc_summary_samples.push(SummarySample {
                    labels: labels
                        .iter()
                        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                        .collect(),
                    value,
                });
            }
            "without_quantiles_count" | "without_quantiles_sum" => {
                assert!(matches!(sample.value, SampleValue::Scalar(_)));
                without_quantiles_names.push(name.to_owned());
            }
            "empty_histogram" => {
                let SampleValue::Histogram(HistogramRef::Int(h)) = sample.value else {
                    panic!("empty_histogram must be an integer histogram");
                };
                assert_eq!(h.schema(), 0);
                assert_eq!(h.count(), 0);
                assert!(h.positive_spans().is_empty());
                assert!(h.positive_deltas().is_empty());
                saw_empty_histogram = true;
            }
            "test_counter_with_createdtimestamp"
            | "test_summary_with_createdtimestamp_count"
            | "test_summary_with_createdtimestamp_sum"
            | "test_histogram_with_createdtimestamp"
            | "test_gaugehistogram_with_createdtimestamp" => {
                created_timestamp_names.push(name.to_owned());
            }
            other => panic!("unexpected metric in TestProtobufParse.pb: {other}"),
        }
    }

    assert_eq!(total, 27);
    assert!(saw_build_info);
    assert!(saw_memstats);
    assert!(saw_untyped_with_timestamp);
    assert!(saw_empty_histogram);
    assert!(saw_zero_threshold_zero);
    assert_eq!(int_exponential, 4);
    assert_eq!(int_nhcb, 2);
    assert_eq!(float_histograms, 2);
    assert_eq!(family_foo_values, ["bar", "baz"]);
    assert_eq!(
        without_quantiles_names,
        ["without_quantiles_count", "without_quantiles_sum"]
    );
    assert_eq!(
        created_timestamp_names,
        [
            "test_counter_with_createdtimestamp",
            "test_summary_with_createdtimestamp_count",
            "test_summary_with_createdtimestamp_sum",
            "test_histogram_with_createdtimestamp",
            "test_gaugehistogram_with_createdtimestamp",
        ]
    );
    assert_eq!(rpc_summary_samples.len(), 5);
    assert_eq!(
        rpc_summary_samples[0].labels,
        [
            (
                "__name__".to_owned(),
                "rpc_durations_seconds_count".to_owned()
            ),
            ("service".to_owned(), "exponential".to_owned()),
        ]
    );
    assert_eq!(rpc_summary_samples[0].value, 262.0);
    assert_eq!(
        rpc_summary_samples[1].labels,
        [
            (
                "__name__".to_owned(),
                "rpc_durations_seconds_sum".to_owned()
            ),
            ("service".to_owned(), "exponential".to_owned()),
        ]
    );
    let quantiles: Vec<&str> = rpc_summary_samples[2..]
        .iter()
        .map(|sample| {
            sample
                .labels
                .iter()
                .find(|(k, _)| k == "quantile")
                .expect("summary quantile sample has quantile label")
                .1
                .as_str()
        })
        .collect();
    assert_eq!(quantiles, ["0.5", "0.9", "0.99"]);

    // Repeated calls after EOF remain fused.
    assert!(reader.next_sample().unwrap().is_none());
    assert!(reader.next_sample().unwrap().is_none());
}

#[test]
fn empty_input_returns_none_repeatedly() {
    let mut reader = ProtobufSamples::new(b"");
    assert!(reader.next_sample().unwrap().is_none());
    assert!(reader.next_sample().unwrap().is_none());
}

#[test]
fn labels_borrow_sample_lifetime_and_uppercase_sorts_before_name() {
    let body = delimited(&[dto::MetricFamily {
        name: "http_requests_total".to_owned(),
        r#type: dto::MetricType::Counter as i32,
        metric: vec![dto::Metric {
            label: vec![
                dto::LabelPair {
                    name: "zone".to_owned(),
                    value: "a".to_owned(),
                },
                dto::LabelPair {
                    name: "Env".to_owned(),
                    value: "prod".to_owned(),
                },
            ],
            counter: Some(dto::Counter {
                value: 3.0,
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    }]);

    // Chaining `.labels().collect()` directly off a temporary `Sample` compiles because
    // `labels()` captures `'sample`, not `&self`.
    let mut reader = ProtobufSamples::new(&body);
    let chained: Vec<(&str, &str)> = reader.next_sample().unwrap().unwrap().labels().collect();
    assert_eq!(
        chained,
        [
            ("Env", "prod"),
            ("__name__", "http_requests_total"),
            ("zone", "a"),
        ]
    );

    // Passing `Sample<'a>` by value to a helper returning `&'a str` slices also compiles.
    let mut reader = ProtobufSamples::new(&body);
    let sample = reader.next_sample().unwrap().unwrap();
    let by_value = collect_labels(sample);
    assert_eq!(by_value, chained);
    assert_eq!(metric_name(sample), "http_requests_total");
}

#[test]
fn debug_and_error_traits_work() {
    let mut reader = ProtobufSamples::new(BODY);
    assert!(format!("{reader:?}").contains("ProtobufSamples"));

    let sample = reader.next_sample().unwrap().unwrap();
    let sample_debug = format!("{sample:?}");
    assert!(sample_debug.contains("Sample"));
    assert!(sample_debug.contains("go_build_info"));

    let error = ProtobufSamples::new(b"\x80").next_sample().unwrap_err();
    assert!(matches!(error, DecodeError::InvalidData(_)), "{error}");
}

#[test]
fn invalid_length_prefix_is_reported_once() {
    let mut reader = ProtobufSamples::new(b"\x80");
    assert!(reader.next_sample().is_err());
    assert!(reader.next_sample().unwrap().is_none());
    assert!(reader.next_sample().unwrap().is_none());
}

#[test]
fn truncated_payload_is_reported_once() {
    let mut reader = ProtobufSamples::new(&BODY[..BODY.len() - 1]);
    let mut err = None;
    while let Some(res) = reader.next_sample().transpose() {
        if let Err(e) = res {
            err = Some(e);
            break;
        }
    }
    assert!(err.is_some(), "truncated payload must fail");
    assert!(reader.next_sample().unwrap().is_none());
    assert!(reader.next_sample().unwrap().is_none());
}

#[test]
fn semantic_nhcb_count_mismatch_is_reported_once() {
    let mut reader = ProtobufSamples::new(COUNT_MISMATCH);
    assert!(reader.next_sample().is_err());
    assert!(reader.next_sample().unwrap().is_none());
    assert!(reader.next_sample().unwrap().is_none());
}

#[test]
fn malformed_family_stops_before_the_next_valid_family() {
    // A complete frame containing an invalid protobuf tag, followed by valid families.
    // The decoder can consume the bad frame, so stopping is not a side effect of EOF.
    let body = [&[0x01, 0x00], BODY].concat();
    let mut reader = ProtobufSamples::new(&body);
    assert!(reader.next_sample().is_err());
    assert!(reader.next_sample().unwrap().is_none());
}

#[test]
fn summary_with_empty_label_name_stops_instead_of_looping() {
    let body = delimited(&[dto::MetricFamily {
        name: "bad_summary".to_owned(),
        r#type: dto::MetricType::Summary as i32,
        metric: vec![dto::Metric {
            label: vec![dto::LabelPair {
                name: String::new(),
                value: "v".to_owned(),
            }],
            summary: Some(dto::Summary {
                sample_count: 1,
                sample_sum: 2.0,
                quantile: vec![dto::Quantile {
                    quantile: 0.5,
                    value: 1.0,
                }],
                ..Default::default()
            }),
            ..Default::default()
        }],
        ..Default::default()
    }]);

    let mut reader = ProtobufSamples::new(&body);
    assert!(reader.next_sample().is_err());
    assert!(reader.next_sample().unwrap().is_none());
    assert!(reader.next_sample().unwrap().is_none());
}

fn labels(pairs: &[(&str, &str)]) -> Vec<dto::LabelPair> {
    pairs
        .iter()
        .map(|&(name, value)| dto::LabelPair {
            name: name.to_owned(),
            value: value.to_owned(),
        })
        .collect()
}

fn family(name: &str, kind: dto::MetricType, metric: dto::Metric) -> dto::MetricFamily {
    dto::MetricFamily {
        name: name.to_owned(),
        r#type: kind as i32,
        metric: vec![metric],
        ..Default::default()
    }
}

fn gauge(name: &str, pairs: &[(&str, &str)]) -> dto::MetricFamily {
    family(
        name,
        dto::MetricType::Gauge,
        dto::Metric {
            label: labels(pairs),
            gauge: Some(dto::Gauge { value: 1.0 }),
            ..Default::default()
        },
    )
}

/// The next sample must repeat `label`, and the cursor must not reach the family after it.
fn assert_duplicate(reader: &mut ProtobufSamples<'_>, metric: &str, label: &str) {
    match reader.next_sample().unwrap_err() {
        DecodeError::DuplicateLabel {
            metric: got_metric,
            label: got_label,
        } => assert_eq!((got_metric.as_str(), got_label.as_str()), (metric, label)),
        error => panic!("unexpected error: {error}"),
    }
    assert!(reader.next_sample().unwrap().is_none());
}

#[test]
fn duplicate_labels_are_rejected_and_fuse_cursor() {
    // `zone` sits between the two `env` labels, so finding them needs the sorted order.
    let split = [("env", "a"), ("zone", "z"), ("env", "b")];
    let histogram = family(
        "h",
        dto::MetricType::Histogram,
        dto::Metric {
            label: labels(&split),
            histogram: Some(dto::Histogram {
                sample_count: 1,
                sample_sum: 1.0,
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    for (bad, metric, label) in [
        (gauge("m", &split), "m", "env"),
        (gauge("m", &[("__name__", "other")]), "m", "__name__"),
        (histogram, "h", "env"),
    ] {
        let body = delimited(&[bad, gauge("after_bad", &[])]);
        assert_duplicate(&mut ProtobufSamples::new(&body), metric, label);
    }
}

#[test]
fn wire_quantile_collides_only_with_summary_quantiles() {
    let summary = family(
        "s",
        dto::MetricType::Summary,
        dto::Metric {
            label: labels(&[("quantile", "0.5")]),
            summary: Some(dto::Summary {
                sample_count: 1,
                sample_sum: 2.0,
                quantile: vec![dto::Quantile {
                    quantile: 0.9,
                    value: 1.5,
                }],
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    let body = delimited(&[summary, gauge("after_bad", &[])]);
    let mut reader = ProtobufSamples::new(&body);
    // `_count` and `_sum` do not inject `quantile`.
    for name in ["s_count", "s_sum"] {
        assert_eq!(metric_name(reader.next_sample().unwrap().unwrap()), name);
    }
    assert_duplicate(&mut reader, "s", "quantile");
}

#[test]
fn classic_float_histogram_becomes_a_float_nhcb() {
    let bucket = |upper_bound, count| dto::Bucket {
        upper_bound,
        cumulative_count_float: count,
        ..Default::default()
    };
    let body = delimited(&[family(
        "h",
        dto::MetricType::Histogram,
        dto::Metric {
            histogram: Some(dto::Histogram {
                sample_count_float: 3.5,
                sample_sum: 4.0,
                bucket: vec![bucket(1.0, 1.5), bucket(f64::INFINITY, 3.5)],
                ..Default::default()
            }),
            ..Default::default()
        },
    )]);
    let mut reader = ProtobufSamples::new(&body);
    let sample = reader.next_sample().unwrap().unwrap();
    let SampleValue::Histogram(HistogramRef::Float(h)) = sample.value else {
        panic!("expected a float histogram, got {:?}", sample.value);
    };
    assert!(h.is_custom_buckets());
    assert_eq!(h.count(), 3.5);
    assert_eq!(h.custom_values(), [1.0]);
    assert_eq!(h.positive_counts(), [1.5, 2.0]);
}
