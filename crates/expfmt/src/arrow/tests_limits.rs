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

//! Tests for [`LabelLimits`].

use std::num::NonZeroUsize;
use std::time::{Duration, Instant};

use super::*;

fn limits(count: usize, name: usize, value: usize) -> LabelLimits {
    LabelLimits::new()
        .with_label_limit(NonZeroUsize::new(count))
        .with_label_name_length_limit(NonZeroUsize::new(name))
        .with_label_value_length_limit(NonZeroUsize::new(value))
}

/// Decodes `input` and returns the label limit error, if any. Any other error fails the test.
fn limit_error(input: &str, format: &Format, opts: DecodeOptions) -> Option<String> {
    match ArrowDecoder::new().decode(input.as_bytes(), format, &opts) {
        Ok(_) => None,
        Err(DecodeError::LabelLimit(err)) => Some(err.to_string()),
        Err(err) => panic!("unexpected error for {input:?}: {err}"),
    }
}

fn text(input: &str, limits: LabelLimits) -> Option<String> {
    limit_error(
        input,
        &Format::TEXT,
        DecodeOptions::new().with_label_limits(limits),
    )
}

fn om2(input: &str, limits: LabelLimits) -> Option<String> {
    limit_error(
        input,
        &Format::OPEN_METRICS_2_0_0,
        DecodeOptions::new().with_label_limits(limits),
    )
}

// Port of `testScrapeLoopLabelLimit` at
// https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape_test.go#L6136-L6226,
// without the cases with discovery labels, which the decoder does not see.
#[test]
fn label_limits_match_go_scrape_loop_label_limit() {
    for (title, input, limits, expect_err) in [
        (
            "Valid number of labels",
            r#"metric{l1="1", l2="2"} 0"#,
            limits(5, 0, 0),
            false,
        ),
        (
            "Too many labels",
            r#"metric{l1="1", l2="2", l3="3", l4="4", l5="5", l6="6"} 0"#,
            limits(5, 0, 0),
            true,
        ),
        (
            "Valid labels name length",
            r#"metric{l1="1", l2="2"} 0"#,
            limits(0, 10, 0),
            false,
        ),
        (
            "Label name too long",
            r#"metric{label_name_too_long="0"} 0"#,
            limits(0, 10, 0),
            true,
        ),
        (
            "Valid labels value length",
            r#"metric{l1="1", l2="2"} 0"#,
            limits(0, 0, 10),
            false,
        ),
        (
            "Label value too long",
            r#"metric{l1="label_value_too_long"} 0"#,
            limits(0, 0, 10),
            true,
        ),
    ] {
        let input = format!("{input}\n");
        assert_eq!(text(&input, limits).is_some(), expect_err, "{title}");
    }
}

#[test]
fn label_limits_report_the_first_violation_in_go_order() {
    let cases = [
        // `__name__` counts, empty values do not.
        (r#"metric{b="1",a="2"} 0"#, limits(3, 0, 0), None),
        (
            r#"metric{b="1",a="2"} 0"#,
            limits(2, 0, 0),
            Some("label_limit exceeded (metric: metric, number of labels: 3, limit: 2)"),
        ),
        (r#"metric{a="",b="1"} 0"#, limits(2, 0, 0), None),
        // The count comes before the lengths.
        (
            r#"metric{abcdefghij="1"} 0"#,
            limits(1, 3, 3),
            Some("label_limit exceeded (metric: metric, number of labels: 2, limit: 1)"),
        ),
        // `__name__` sorts first and is 8 bytes long.
        (
            r#"metric{abcdefghij="1"} 0"#,
            limits(0, 7, 0),
            Some(
                "label_name_length_limit exceeded (metric: metric, label name: __name__, length: 8, limit: 7)",
            ),
        ),
        (r#"metric{abcdefgh="1"} 0"#, limits(0, 8, 0), None),
        // Labels are checked in sorted order, each name before its value.
        (
            r#"m{z="long_value",a="long_value"} 0"#,
            limits(0, 0, 5),
            Some(
                "label_value_length_limit exceeded (metric: m, label name: a, value: \"long_value\", length: 10, limit: 5)",
            ),
        ),
        (
            r#"m{zzzzzzzzz="1",a="long_value"} 0"#,
            limits(0, 8, 5),
            Some(
                "label_value_length_limit exceeded (metric: m, label name: a, value: \"long_value\", length: 10, limit: 5)",
            ),
        ),
        // A label's name is checked before its value.
        (
            r#"m{aaaaaaaaa="long_value"} 0"#,
            limits(0, 8, 5),
            Some(
                "label_name_length_limit exceeded (metric: m, label name: aaaaaaaaa, length: 9, limit: 8)",
            ),
        ),
        // Labels with the same name keep their input order, as Go sorts by name only.
        (
            r#"m{a="zzzzzzzzz",a="123456789"} 0"#,
            limits(0, 0, 8),
            Some(
                "label_value_length_limit exceeded (metric: m, label name: a, value: \"zzzzzzzzz\", length: 9, limit: 8)",
            ),
        ),
        // A count at the limit is within it, so a length is reported.
        (
            r#"m{a="long_value"} 0"#,
            limits(2, 0, 5),
            Some(
                "label_value_length_limit exceeded (metric: m, label name: a, value: \"long_value\", length: 10, limit: 5)",
            ),
        ),
        // The series name is the value of `__name__`.
        (
            "long_metric 1",
            limits(0, 0, 5),
            Some(
                "label_value_length_limit exceeded (metric: long_metric, label name: __name__, value: \"long_metric\", length: 11, limit: 5)",
            ),
        ),
        // Lengths are of the unescaped text, in bytes.
        (r#"m{a="\n\n"} 0"#, limits(0, 0, 2), None),
        (
            r#"m{a="\n\n"} 0"#,
            limits(0, 0, 1),
            Some(
                "label_value_length_limit exceeded (metric: m, label name: a, value: \"\\n\\n\", length: 2, limit: 1)",
            ),
        ),
        (r#"m{a="日本語"} 0"#, limits(0, 0, 9), None),
        (
            r#"m{a="日本語"} 0"#,
            limits(0, 0, 8),
            Some(
                "label_value_length_limit exceeded (metric: m, label name: a, value: \"日本語\", length: 9, limit: 8)",
            ),
        ),
        (r#"{"m.ü"} 0"#, limits(0, 0, 4), None),
        (
            r#"{"m.ü", "ü.名"="x"} 0"#,
            limits(0, 4, 0),
            Some(
                "label_name_length_limit exceeded (metric: m.ü, label name: __name__, length: 8, limit: 4)",
            ),
        ),
        (r#"{"m.ü", "ü.名"="x"} 0"#, limits(0, 8, 0), None),
        // Quoted metric and label names are measured unescaped too.
        (r#"{"a\n\n"} 0"#, limits(0, 0, 3), None),
        (
            r#"{"a\n\n"} 0"#,
            limits(0, 0, 2),
            Some(
                "label_value_length_limit exceeded (metric: a\n\n, label name: __name__, value: \"a\\n\\n\", length: 3, limit: 2)",
            ),
        ),
        (r#"{"m", "aaaaaaaa\n"="x"} 0"#, limits(0, 9, 0), None),
        (
            r#"{"m", "aaaaaaaa\n"="x"} 0"#,
            limits(0, 8, 0),
            Some(
                "label_name_length_limit exceeded (metric: m, label name: aaaaaaaa\n, length: 9, limit: 8)",
            ),
        ),
        // A classic histogram bucket carries `le`.
        (
            "# TYPE h histogram\nh_bucket{le=\"+Inf\"} 1\nh_sum 1\nh_count 1",
            limits(1, 0, 0),
            Some("label_limit exceeded (metric: h_bucket, number of labels: 2, limit: 1)"),
        ),
        (
            "# TYPE h histogram\nh_bucket{le=\"+Inf\"} 1\nh_sum 1\nh_count 1",
            limits(2, 0, 0),
            None,
        ),
    ];
    for (input, limits, want) in cases {
        let got = text(&format!("{input}\n"), limits);
        assert_eq!(got.as_deref(), want, "{input:?} {limits:?}");
    }
}

#[test]
fn label_limit_errors_truncate_like_go() {
    let name = "a".repeat(60);
    let got = text(&format!("{name}{{l=\"1\"}} 0\n"), limits(1, 0, 0)).unwrap();
    assert_eq!(
        got,
        format!(
            "label_limit exceeded (metric: {}, number of labels: 2, limit: 1)",
            "a".repeat(50)
        )
    );

    // Go's `%.50s` counts characters, not bytes.
    let value = "é".repeat(60);
    let label = "ł".repeat(60);
    let got = text(
        &format!("m{{\"{label}\"=\"{value}\"}} 0\n"),
        limits(0, 0, 100),
    )
    .unwrap();
    assert_eq!(
        got,
        format!(
            "label_value_length_limit exceeded (metric: m, label name: {}, value: \"{}\", length: 120, limit: 100)",
            "ł".repeat(50),
            "é".repeat(50)
        )
    );
}

#[test]
fn label_limits_check_series_that_translation_drops() {
    let opts = DecodeOptions::new()
        .with_untyped_policy(UntypedPolicy::Drop)
        .with_label_limits(limits(1, 0, 0));
    assert_eq!(
        limit_error("m{a=\"1\"} 1\n", &Format::TEXT, opts).as_deref(),
        Some("label_limit exceeded (metric: m, number of labels: 2, limit: 1)")
    );
}

// Go checks the label set after `normalizeFloatsInLabelValues`, which rewrites `le` on a
// histogram and `quantile` on a summary:
// https://github.com/prometheus/prometheus/blob/v0.315.1/model/textparse/promparse.go#L265
#[test]
fn label_limits_measure_normalized_le_and_quantile_values() {
    // In OpenMetrics 2.0 a `_bucket` line starts its own family, so neither Go nor the parser
    // normalizes it, and composite values inject normalized `le` and `quantile` labels.
    for format in [&Format::TEXT, &Format::OPEN_METRICS_1_0_0] {
        let eof = if format == &Format::TEXT {
            ""
        } else {
            "# EOF\n"
        };
        let decode = |input: &str| {
            limit_error(
                &format!("{input}{eof}"),
                format,
                DecodeOptions::new().with_label_limits(limits(0, 0, 8)),
            )
        };
        // `1.000000000` is 11 bytes and becomes `1.0`.
        let histogram = "# TYPE h histogram\nh_bucket{le=\"1.000000000\"} 1\nh_bucket{le=\"+Inf\"} 1\nh_count 1\n";
        assert_eq!(decode(histogram), None, "{format:?}");
        let summary = "# TYPE s summary\ns{quantile=\"0.5000000000\"} 1\ns_count 1\n";
        assert_eq!(decode(summary), None, "{format:?}");
        // `1.2345670` is 9 bytes and becomes `1.234567`, which is at the limit.
        let at_limit = "# TYPE h histogram\nh_bucket{le=\"1.2345670\"} 1\nh_bucket{le=\"+Inf\"} 1\nh_count 1\n";
        assert_eq!(decode(at_limit), None, "{format:?}");
        // `12345678` is 8 bytes and becomes `1.2345678e+07`, which Go reports.
        let longer =
            "# TYPE h histogram\nh_bucket{le=\"12345678\"} 1\nh_bucket{le=\"+Inf\"} 1\nh_count 1\n";
        assert_eq!(
            decode(longer).as_deref(),
            Some(
                "label_value_length_limit exceeded (metric: h_bucket, label name: le, value: \"1.2345678e+07\", length: 13, limit: 8)"
            ),
            "{format:?}"
        );
        // Go normalizes every `le` label, so a repeated one is within the limit too. The
        // duplicate label fails the series afterwards.
        let repeated = "# TYPE h histogram\nh_bucket{le=\"1\",le=\"1.000000000\"} 1\nh_bucket{le=\"+Inf\"} 1\nh_count 1\n";
        let result = ArrowDecoder::new().decode(
            format!("{repeated}{eof}").as_bytes(),
            format,
            &DecodeOptions::new().with_label_limits(limits(0, 0, 8)),
        );
        assert!(
            matches!(result, Err(DecodeError::DuplicateLabel { .. })),
            "{format:?} {result:?}"
        );
        // Only the `le` value is normalized.
        let sibling = "# TYPE h histogram\nh_bucket{a=\"123456789\",le=\"1\"} 1\nh_bucket{a=\"1\",le=\"+Inf\"} 1\nh_count 1\n";
        assert_eq!(
            decode(sibling).as_deref(),
            Some(
                "label_value_length_limit exceeded (metric: h_bucket, label name: a, value: \"123456789\", length: 9, limit: 8)"
            ),
            "{format:?}"
        );
        // Other families keep the raw value.
        let gauge = "# TYPE g gauge\ng{le=\"1.000000000\"} 1\n";
        assert!(decode(gauge).is_some(), "{format:?}");
    }
}

// A value with an escape is measured unescaped, even on `le`.
#[test]
fn label_limits_unescape_a_float_label_value_that_is_not_a_float() {
    let opts = DecodeOptions::new().with_label_limits(limits(0, 0, 8));
    // `a\\bcdefg` is 9 bytes raw and 8 unescaped.
    let input = "# TYPE h histogram\nh_bucket{le=\"a\\\\bcdefg\"} 1\n";
    if let Err(DecodeError::LabelLimit(err)) =
        ArrowDecoder::new().decode(input.as_bytes(), &Format::TEXT, &opts)
    {
        panic!("unexpected label limit error: {err}");
    }
}

#[test]
fn label_limits_are_off_by_default() {
    let mut input = String::from("m{");
    for i in 0..100 {
        input.push_str(&format!("l{i}=\"{}\",", "v".repeat(1000)));
    }
    input.push_str("} 1\n");
    assert_eq!(text(&input, LabelLimits::new()), None);
}

#[test]
fn label_limits_check_each_flat_series_of_an_openmetrics_2_composite() {
    let hist =
        "# TYPE req histogram\nreq{a=\"x\"} {count:3,sum:6.0,bucket:[0.1:1,1.0:2,+Inf:3]}\n# EOF\n";
    // `_count` and `_sum` have 2 labels, each `_bucket` series has 3.
    assert_eq!(om2(hist, limits(3, 0, 0)), None);
    assert_eq!(
        om2(hist, limits(2, 0, 0)).as_deref(),
        Some("label_limit exceeded (metric: req_bucket, number of labels: 3, limit: 2)")
    );
    // `req_count` is 9 bytes long and comes first.
    assert_eq!(
        om2(hist, limits(0, 0, 8)).as_deref(),
        Some(
            "label_value_length_limit exceeded (metric: req_count, label name: __name__, value: \"req_count\", length: 9, limit: 8)"
        )
    );
    // A summary quantile series is named after the family.
    let summary = "# TYPE s summary\ns {count:100,sum:30000.0,quantile:[0.123456789:200.0,0.5:100.0]}\n# EOF\n";
    assert_eq!(
        om2(summary, limits(1, 0, 0)).as_deref(),
        Some("label_limit exceeded (metric: s, number of labels: 2, limit: 1)")
    );
    assert_eq!(
        om2(summary, limits(0, 0, 10)).as_deref(),
        Some(
            "label_value_length_limit exceeded (metric: s, label name: quantile, value: \"0.123456789\", length: 11, limit: 10)"
        )
    );
    assert_eq!(om2(summary, limits(2, 8, 11)), None);
    // Go drops an empty bound with the other empty labels, so the quantile series has only
    // `__name__`.
    let empty_bound = "# TYPE s summary\ns {count:1,sum:1,quantile:[:1.0]}\n# EOF\n";
    assert_eq!(om2(empty_bound, limits(1, 0, 0)), None);
}

#[test]
fn label_limits_check_openmetrics_2_native_histograms() {
    let native = "# TYPE h histogram\nh{a=\"1\",b=\"2\"} {count:6,sum:12.1,schema:0,zero_threshold:0.001,zero_count:2,positive_spans:[0:3],positive_buckets:[1,2,1],negative_spans:[],negative_buckets:[]}\n# EOF\n";
    assert_eq!(om2(native, limits(3, 0, 0)), None);
    assert_eq!(
        om2(native, limits(2, 0, 0)).as_deref(),
        Some("label_limit exceeded (metric: h, number of labels: 3, limit: 2)")
    );
}

#[test]
fn label_limits_stop_a_stream() {
    let mut input = String::from("# TYPE g gauge\n");
    for i in 0..10 {
        input.push_str(&format!("g{{i=\"{i}\"}} {i}\n"));
    }
    input.push_str("g{i=\"10\",extra=\"x\"} 10\n");
    let opts = DecodeOptions::new()
        .with_max_data_points_per_batch(1)
        .with_label_limits(limits(2, 0, 0));
    let mut dec = ArrowDecoder::new();
    let mut batches = 0;
    let err = dec
        .decode_stream(input.as_bytes(), &Format::TEXT, &opts)
        .find_map(|batch| match batch {
            Ok(_) => {
                batches += 1;
                None
            }
            Err(err) => Some(err),
        })
        .expect("label limit error");
    assert!(
        matches!(
            err,
            DecodeError::LabelLimit(LabelLimitError::LabelLimit {
                labels: 3,
                limit: 2,
                ..
            })
        ),
        "{err}"
    );
    assert!(batches >= 9, "{batches} batches before the error");
}

/// Streams `input` one entry per step and returns the decode result, the `samples_scraped`
/// count, and whether a series was replayed after a chunk split.
fn stream_samples(
    input: &[u8],
    format: &Format,
    opts: &DecodeOptions,
) -> (Result<(), DecodeError>, u64, bool) {
    let mut dec = ArrowDecoder::new();
    let mut cursor = dec.start_decode_stream(format, opts).unwrap();
    let budget = DecodeBudget::default().with_max_entries(1);
    let mut replayed = false;
    loop {
        let step = dec.step_decode(&mut cursor, input, budget);
        replayed |= cursor.pending_series;
        match step {
            Ok(DecodeStep::Done) => return (Ok(()), cursor.samples_scraped(), replayed),
            Ok(DecodeStep::Pending | DecodeStep::Batch(_)) => {}
            Err(err) => return (Err(err), cursor.samples_scraped(), replayed),
        }
    }
}

// A series that starts a new chunk is read again in the next step. It is checked and counted
// once.
#[test]
fn label_limits_check_a_replayed_text_series_once() {
    // The gauge after the assembled histogram flushes it and is replayed.
    let input = "# TYPE h histogram\nh_bucket{le=\"1\"} 1\nh_bucket{le=\"+Inf\"} 1\nh_sum 1\nh_count 1\n\
        # TYPE g gauge\ng{a=\"1\"} 1\n";
    let opts = DecodeOptions::new()
        .with_max_data_points_per_batch(1)
        .with_label_limits(limits(3, 0, 0));
    let (result, samples, replayed) = stream_samples(input.as_bytes(), &Format::TEXT, &opts);
    assert!(result.is_ok(), "{result:?}");
    assert!(replayed);
    assert_eq!(samples, 5);
    // The replayed gauge still fails on its first read.
    let opts = opts.with_label_limits(limits(2, 0, 0));
    let input = "# TYPE h histogram\nh_bucket{le=\"1\"} 1\nh_bucket{le=\"+Inf\"} 1\nh_sum 1\nh_count 1\n\
        # TYPE g gauge\ng{a=\"1\",b=\"2\"} 1\n";
    let (result, samples, replayed) = stream_samples(input.as_bytes(), &Format::TEXT, &opts);
    assert!(
        matches!(
            result,
            Err(DecodeError::LabelLimit(LabelLimitError::LabelLimit {
                labels: 3,
                limit: 2,
                ..
            }))
        ),
        "{result:?}"
    );
    // It fails before the chunk split, so it is never replayed.
    assert!(!replayed);
    assert_eq!(samples, 5);
}

/// One composite line with many labels and many buckets is checked in O(labels + buckets).
#[test]
fn label_limits_on_a_wide_composite_stay_linear() {
    const N: usize = 40_000;
    let mut input = String::from("# TYPE h histogram\nh{");
    for i in 0..N {
        input.push_str(&format!("l{i}=\"v\","));
    }
    input.push_str("} {count:1,sum:1.0,bucket:[");
    for i in 0..N {
        input.push_str(&format!("{i}:0,"));
    }
    input.push_str("+Inf:1]}\n# EOF\n");
    let started = Instant::now();
    assert_eq!(om2(&input, limits(N + 2, 16, 16)), None);
    assert!(
        started.elapsed() < Duration::from_secs(20),
        "took {:?}",
        started.elapsed()
    );
}

#[cfg(feature = "dto")]
mod protobuf {
    use prost::Message;

    use super::*;
    use crate::dto;

    fn decode(
        metric_type: dto::MetricType,
        metric: dto::Metric,
        limits: LabelLimits,
    ) -> Option<String> {
        let family = dto::MetricFamily {
            name: "h".to_owned(),
            help: String::new(),
            r#type: metric_type as i32,
            metric: vec![metric],
            unit: String::new(),
        };
        let mut input = Vec::new();
        family.encode_length_delimited(&mut input).unwrap();
        let opts = DecodeOptions::new().with_label_limits(limits);
        match ArrowDecoder::new().decode(&input, &Format::PROTO_DELIM, &opts) {
            Ok(_) => None,
            Err(DecodeError::LabelLimit(err)) => Some(err.to_string()),
            Err(err) => panic!("unexpected error: {err}"),
        }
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

    fn summary(quantiles: &[f64]) -> dto::Metric {
        dto::Metric {
            label: labels(&[("a", "1"), ("empty", "")]),
            summary: Some(dto::Summary {
                sample_count: 3,
                sample_sum: 1.0,
                quantile: quantiles
                    .iter()
                    .map(|&quantile| dto::Quantile {
                        quantile,
                        value: 1.0,
                    })
                    .collect(),
                start_timestamp: None,
            }),
            ..dto::Metric::default()
        }
    }

    fn classic(bounds: &[f64]) -> dto::Metric {
        dto::Metric {
            label: labels(&[("a", "1")]),
            histogram: Some(dto::Histogram {
                sample_count: 1,
                sample_sum: 1.0,
                bucket: bounds
                    .iter()
                    .map(|&upper_bound| dto::Bucket {
                        upper_bound,
                        cumulative_count: 1,
                        ..dto::Bucket::default()
                    })
                    .collect(),
                ..dto::Histogram::default()
            }),
            ..dto::Metric::default()
        }
    }

    #[test]
    fn label_limits_check_each_series_go_returns_for_a_summary() {
        let metric = || summary(&[0.5, 0.123456789]);
        // `h_count` and `h_sum` have 2 labels, a quantile series 3. `empty` is dropped.
        assert_eq!(
            decode(dto::MetricType::Summary, metric(), limits(3, 0, 0)),
            None
        );
        assert_eq!(
            decode(dto::MetricType::Summary, metric(), limits(2, 0, 0)).as_deref(),
            Some("label_limit exceeded (metric: h, number of labels: 3, limit: 2)")
        );
        assert_eq!(
            decode(dto::MetricType::Summary, metric(), limits(0, 0, 10)).as_deref(),
            Some(
                "label_value_length_limit exceeded (metric: h, label name: quantile, value: \"0.123456789\", length: 11, limit: 10)"
            )
        );
        // Without quantiles Go returns only `h_count` and `h_sum`, and `h_count` comes first.
        assert_eq!(
            decode(dto::MetricType::Summary, summary(&[]), limits(0, 0, 6)).as_deref(),
            Some(
                "label_value_length_limit exceeded (metric: h_count, label name: __name__, value: \"h_count\", length: 7, limit: 6)"
            )
        );
        assert_eq!(
            decode(dto::MetricType::Summary, summary(&[]), limits(2, 0, 7)),
            None
        );
        // Go formats the quantile with `FormatOpenMetricsFloat`, so 1.5e-07 is 7 bytes long.
        assert_eq!(
            decode(
                dto::MetricType::Summary,
                summary(&[1.5e-07]),
                limits(0, 0, 7)
            ),
            None
        );
    }

    #[test]
    fn label_limits_check_each_series_go_returns_for_a_classic_histogram() {
        assert_eq!(
            decode(dto::MetricType::Histogram, classic(&[1.0]), limits(2, 0, 0)).as_deref(),
            Some("label_limit exceeded (metric: h_bucket, number of labels: 3, limit: 2)")
        );
        // Go stops at the first `+Inf` bucket, or adds one: `le="+Inf"` is 4 bytes long.
        assert_eq!(
            decode(
                dto::MetricType::Histogram,
                classic(&[1.5e-07]),
                limits(0, 0, 8)
            ),
            None
        );
        assert_eq!(
            decode(
                dto::MetricType::Histogram,
                classic(&[1.5e-07, f64::INFINITY]),
                limits(0, 0, 8)
            ),
            None
        );
        // A bucket after `+Inf` is not a series in Go.
        assert_eq!(
            decode(
                dto::MetricType::Histogram,
                classic(&[1.0, f64::INFINITY, 123.456789]),
                limits(0, 0, 8)
            ),
            None
        );
        // A classic gauge histogram has the same series.
        assert_eq!(
            decode(
                dto::MetricType::GaugeHistogram,
                classic(&[1.0]),
                limits(2, 0, 0)
            )
            .as_deref(),
            Some("label_limit exceeded (metric: h_bucket, number of labels: 3, limit: 2)")
        );
        // Every bucket up to `+Inf` is checked.
        assert_eq!(
            decode(
                dto::MetricType::Histogram,
                classic(&[1.0, 123.456789]),
                limits(0, 0, 8)
            )
            .as_deref(),
            Some(
                "label_value_length_limit exceeded (metric: h_bucket, label name: le, value: \"123.456789\", length: 10, limit: 8)"
            )
        );
        // Without buckets, Go still returns the `+Inf` bucket series.
        assert_eq!(
            decode(dto::MetricType::Histogram, classic(&[]), limits(2, 0, 0)).as_deref(),
            Some("label_limit exceeded (metric: h_bucket, number of labels: 3, limit: 2)")
        );
        assert_eq!(
            decode(dto::MetricType::Histogram, classic(&[]), limits(3, 0, 0)),
            None
        );
    }

    #[test]
    fn label_limits_check_a_protobuf_native_histogram_as_one_series() {
        let native = dto::Metric {
            label: labels(&[("a", "1")]),
            histogram: Some(dto::Histogram {
                sample_count: 1,
                sample_sum: 1.0,
                schema: 0,
                zero_threshold: 0.001,
                positive_span: vec![dto::BucketSpan {
                    offset: 0,
                    length: 1,
                }],
                positive_delta: vec![1],
                ..dto::Histogram::default()
            }),
            ..dto::Metric::default()
        };
        // `h{a="1"}` has 2 labels, and no `_count`, `_sum` or `_bucket` series.
        assert_eq!(
            decode(dto::MetricType::Histogram, native.clone(), limits(2, 0, 1)),
            None
        );
        assert_eq!(
            decode(dto::MetricType::Histogram, native, limits(1, 0, 0)).as_deref(),
            Some("label_limit exceeded (metric: h, number of labels: 2, limit: 1)")
        );
    }

    // A metric that starts a new chunk is read again in the next step. It is checked and
    // counted once.
    #[test]
    fn label_limits_check_a_replayed_protobuf_series_once() {
        let families = MAX_METRICS_PER_BATCH + 1;
        let mut input = Vec::new();
        for i in 0..families {
            dto::MetricFamily {
                name: format!("m{i}"),
                help: String::new(),
                r#type: dto::MetricType::Gauge as i32,
                metric: vec![dto::Metric {
                    gauge: Some(dto::Gauge { value: 1.0 }),
                    ..dto::Metric::default()
                }],
                unit: String::new(),
            }
            .encode_length_delimited(&mut input)
            .unwrap();
        }
        // The chunk splits at `MAX_METRICS_PER_BATCH` metrics, not at a data point count.
        let opts = DecodeOptions::new()
            .with_max_data_points_per_batch(usize::MAX)
            .with_label_limits(limits(1, 0, 0));
        let (result, samples, replayed) = stream_samples(&input, &Format::PROTO_DELIM, &opts);
        assert!(result.is_ok(), "{result:?}");
        assert!(replayed);
        assert_eq!(samples, families as u64);
    }

    #[test]
    fn label_limits_check_protobuf_scalars() {
        let gauge = dto::Metric {
            label: labels(&[("a", "1"), ("b", "2")]),
            gauge: Some(dto::Gauge { value: 1.0 }),
            ..dto::Metric::default()
        };
        assert_eq!(
            decode(dto::MetricType::Gauge, gauge.clone(), limits(3, 0, 0)),
            None
        );
        assert_eq!(
            decode(dto::MetricType::Gauge, gauge, limits(2, 0, 0)).as_deref(),
            Some("label_limit exceeded (metric: h, number of labels: 3, limit: 2)")
        );
    }
}
