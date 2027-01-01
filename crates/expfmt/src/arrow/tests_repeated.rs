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

//! Repeated series against the samples Go's scrape loop and TSDB keep, from
//! `testdata/repeated_expected.txt` (see `tests/go-harness/repeated_expected.go`).

use std::collections::HashMap;
use std::path::Path;

use arrow_array::cast::AsArray;
use arrow_array::types::{
    Float64Type, TimestampNanosecondType, UInt16Type, UInt32Type, UInt64Type,
};
use arrow_array::{Array, RecordBatch};

use super::schema::{OTAP_METRIC_TYPE_HISTOGRAM, OTAP_METRIC_TYPE_SUMMARY};
use super::tests_om2::{decode_steps, decode_steps_of, f64s, strings, timestamps, u64s};
use super::*;

/// Scrape time the decoder stamps on samples without a timestamp. The harness writes those
/// samples as `default`.
const DEFAULT_TIMESTAMP_MS: i64 = 1_800_000_000_000;

/// Cases where the decoder differs from Go on purpose, with the exact samples that differ.
const ON_PURPOSE: &[Difference] = &[
    // An OTAP histogram point always has a `+Inf` bucket, also when Go only keeps another one.
    Difference {
        case: "om1_histogram_ts_then_new_part",
        only_go: &[],
        only_decoder: &[r#"h_bucket{le="+Inf"} default 10"#],
    },
    // Go's TSDB rejects the older point as out of order. The decoder keeps it and lets storage
    // decide.
    Difference {
        case: "om2_histogram_older_ts",
        only_go: &[],
        only_decoder: &[
            r#"h_bucket{le="+Inf"} 1700000000000 3"#,
            r#"h_bucket{le="1.0"} 1700000000000 3"#,
            "h_count 1700000000000 3",
            "h_sum 1700000000000 3",
        ],
    },
    // Go tells series without a timestamp apart by their bytes, so `h{a="1",c=""}` does not repeat
    // `h{a="1"}`. The decoder compares the final labels.
    Difference {
        case: "om2_histogram_ts_then_no_ts",
        only_go: &[
            r#"h_bucket{a="1",le="+Inf"} default 4"#,
            r#"h_bucket{a="1",le="1.0"} default 2"#,
            r#"h_count{a="1"} default 5"#,
            r#"h_sum{a="1"} default 6"#,
        ],
        only_decoder: &[],
    },
    // Go also sees a different label order as another series there.
    Difference {
        case: "prom_reordered_labels_ts_then_no_ts",
        only_go: &[r#"a{x="1",y="2"} default 2"#],
        only_decoder: &[],
    },
    // The older 0.5 quantile is a new point, so the newer one after it is too. The count must
    // still be there.
    Difference {
        case: "prom_summary_older_ts",
        only_go: &[],
        only_decoder: &[
            r#"s{quantile="0.5"} 1700000000000 3"#,
            r#"s{quantile="0.5"} 1700000001000 4"#,
        ],
    },
    // Go deduplicates each flat series, so it adds the new bound of the repeat to the first
    // line's buckets. The decoder keeps the first line as it is.
    Difference {
        case: "om2_histogram_new_bound",
        only_go: &[r#"h_bucket{le="2.0"} 1700000000000 2"#],
        only_decoder: &[],
    },
];

/// Repeats that are kept because the batch with the first point was full and already sent when
/// they arrived, as `(case, max_data_points, samples)`. This pins that known gap.
const KEPT_AFTER_FULL_BATCH: &[(&str, usize, &[&str])] = &[
    // The lines of the two points take turns, so each point is sent in parts. A part without a
    // `+Inf` bucket or a count gets one from its other buckets.
    (
        "om1_histogram_interleaved_ts",
        1,
        &[
            r#"h_bucket{le="+Inf"} 1700000000000 1"#,
            r#"h_bucket{le="+Inf"} 1700000001000 2"#,
            "h_count 1700000000000 3",
            "h_count 1700000001000 4",
        ],
    ),
    (
        "om1_histogram_ts_then_new_part",
        1,
        &["h_count default 10", "h_sum default 20"],
    ),
    ("om1_histogram_two_ts_then_no_ts", 1, &["h_sum default 20"]),
    (
        "om2_histogram_no_ts",
        1,
        &[
            r#"h_bucket{a="1",le="+Inf"} default 4"#,
            r#"h_bucket{a="1",le="1.0"} default 2"#,
            r#"h_count{a="1"} default 5"#,
            r#"h_sum{a="1"} default 6"#,
        ],
    ),
    ("prom_counter_no_ts", 1, &[r#"c_total{a="1"} default 7"#]),
    ("prom_counter_no_ts", 2, &[r#"c_total{a="1"} default 7"#]),
    (
        "prom_gauge_timestamps",
        1,
        &["g 1700000000000 2", "g default 4"],
    ),
    ("prom_gauge_timestamps", 2, &["g default 4"]),
    ("prom_quoted_name", 1, &[r#"c{a="1"} default 2"#]),
    ("prom_reordered_labels", 1, &[r#"a{x="1",y="2"} default 2"#]),
    (
        "prom_reordered_labels_ts_then_no_ts",
        1,
        &[r#"a{x="1",y="2"} default 2"#],
    ),
    (
        "prom_split_family",
        1,
        &[r#"requests_total{code="200"} default 7"#],
    ),
    (
        "prom_split_family",
        2,
        &[r#"requests_total{code="200"} default 7"#],
    ),
    (
        "prom_split_histogram",
        1,
        &[
            r#"h_bucket{le="+Inf"} default 4"#,
            r#"h_bucket{le="1.0"} default 2"#,
            "h_count default 4",
            "h_sum default 6",
        ],
    ),
    (
        "prom_split_histogram",
        2,
        &[
            r#"h_bucket{le="+Inf"} default 4"#,
            r#"h_bucket{le="1.0"} default 2"#,
            "h_count default 4",
            "h_sum default 6",
        ],
    ),
    (
        "prom_split_summary",
        1,
        &[
            "s_count default 5",
            "s_sum default 6",
            r#"s{quantile="0.5"} default 3"#,
        ],
    ),
    (
        "prom_split_summary",
        2,
        &[
            "s_count default 5",
            "s_sum default 6",
            r#"s{quantile="0.5"} default 3"#,
        ],
    ),
];

struct Difference {
    case: &'static str,
    only_go: &'static [&'static str],
    only_decoder: &'static [&'static str],
}

impl Difference {
    /// Turns the samples Go keeps into the samples the decoder returns.
    fn apply(&self, samples: &mut Vec<String>) {
        for line in self.only_go {
            let i = samples.iter().position(|s| s == line);
            samples.remove(i.unwrap_or_else(|| panic!("{}: Go has no {line}", self.case)));
        }
        samples.extend(self.only_decoder.iter().map(|&line| line.to_owned()));
        samples.sort();
    }
}

fn format_for(name: &str) -> Format {
    if name.starts_with("om2_") {
        Format::OPEN_METRICS_2_0_0
    } else if name.starts_with("om1_") {
        Format::OPEN_METRICS_1_0_0
    } else if name.starts_with("prom_") {
        Format::TEXT
    } else {
        panic!("{name}: unknown format prefix")
    }
}

/// Reads the name and content of each `=== <name>` section of a file in the repository.
fn read_sections(path: &str) -> Vec<(String, String)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(path);
    let mut sections: Vec<(String, String)> = Vec::new();
    for line in std::fs::read_to_string(path).unwrap().split_inclusive('\n') {
        if let Some(name) = line.strip_prefix("=== ") {
            sections.push((name.trim_end().to_owned(), String::new()));
        } else {
            sections.last_mut().unwrap().1.push_str(line);
        }
    }
    sections
}

/// Formats a float like Go's `strconv.FormatFloat(v, 'g', -1, 64)` for the values in the
/// fixtures.
fn go_value(v: f64) -> String {
    if v.is_finite() && v.fract() == 0.0 && v.abs() < 1e21 {
        format!("{}", v as i64)
    } else {
        format!("{v}")
    }
}

/// Formats an `le` or `quantile` bound like the Go parsers normalize it (`1.0`, `0.5`, `+Inf`).
fn go_bound(v: f64) -> String {
    if v == f64::INFINITY {
        "+Inf".to_owned()
    } else if v.fract() == 0.0 {
        format!("{v:.1}")
    } else {
        format!("{v}")
    }
}

fn go_line(
    name: &str,
    labels: &[(String, String)],
    extra: Option<(&str, String)>,
    ts_ns: i64,
    value: f64,
) -> String {
    let mut labels = labels.to_vec();
    if let Some((key, value)) = extra {
        labels.push((key.to_owned(), value));
    }
    labels.sort();
    let mut out = name.to_owned();
    for (i, (key, value)) in labels.iter().enumerate() {
        out.push(if i == 0 { '{' } else { ',' });
        out.push_str(&format!("{key}={value:?}"));
    }
    if !labels.is_empty() {
        out.push('}');
    }
    let ts_ms = ts_ns / 1_000_000;
    if ts_ms == DEFAULT_TIMESTAMP_MS {
        out.push_str(" default ");
    } else {
        out.push_str(&format!(" {ts_ms} "));
    }
    out.push_str(&go_value(value));
    out
}

fn ids(batch: &RecordBatch) -> Vec<u32> {
    match batch.column_by_name("id") {
        Some(id) => id.as_primitive::<UInt32Type>().values().to_vec(),
        None => (0..batch.num_rows() as u32).collect(),
    }
}

fn dp_labels(attrs: Option<&RecordBatch>) -> HashMap<u32, Vec<(String, String)>> {
    let mut out: HashMap<u32, Vec<(String, String)>> = HashMap::new();
    let Some(attrs) = attrs else {
        return out;
    };
    let parents = attrs.column_by_name("parent_id").unwrap();
    let parents = parents.as_primitive::<UInt32Type>();
    for ((parent, key), value) in parents
        .values()
        .iter()
        .zip(strings(attrs, "key"))
        .zip(strings(attrs, "str"))
    {
        out.entry(*parent).or_default().push((key, value));
    }
    out
}

/// Ids of the gauge histogram metrics, whose OTAP metric type is the same as a histogram's.
fn gauge_histogram_ids(records: &OtapMetricRecords) -> Vec<u16> {
    let attrs = records.get(MetricPayloadType::MetricAttrs).unwrap();
    let parents = attrs.column_by_name("parent_id").unwrap();
    parents
        .as_primitive::<UInt16Type>()
        .values()
        .iter()
        .zip(strings(attrs, "str"))
        .filter(|(_, value)| value == "gaugehistogram")
        .map(|(&parent, _)| parent)
        .collect()
}

/// Renders decoded records the way the Go harness prints the samples a TSDB holds: classic
/// histograms and summaries are exploded into their `_bucket`, `_count`, `_sum` and quantile
/// series, and each sample is one `name{labels} timestamp value` line.
fn go_samples(records: &OtapMetricRecords) -> Vec<String> {
    let metrics = records.get(MetricPayloadType::UnivariateMetrics).unwrap();
    let metric_ids: Vec<u16> = match metrics.column_by_name("id") {
        Some(id) => id.as_primitive::<UInt16Type>().values().to_vec(),
        None => (0..metrics.num_rows() as u16).collect(),
    };
    let names = strings(metrics, "name");
    let types = metrics.column_by_name("metric_type").unwrap();
    let types = types.as_primitive::<arrow_array::types::UInt8Type>();
    let gauge_histograms = gauge_histogram_ids(records);
    // The metric's name and type, and the prefix of its `_count` and `_sum` suffixes.
    let metric = |parent: u16| {
        let row = metric_ids.iter().position(|id| *id == parent).unwrap();
        let g = if gauge_histograms.contains(&parent) {
            "g"
        } else {
            ""
        };
        (names[row].clone(), types.value(row), g)
    };

    let mut lines = Vec::new();
    let tables = [
        (records.number_data_points(), records.number_dp_attrs()),
        (
            records.histogram_data_points(),
            records.histogram_dp_attrs(),
        ),
        (records.summary_data_points(), records.summary_dp_attrs()),
    ];
    for (points, attrs) in tables {
        let Some(points) = points else { continue };
        let labels = dp_labels(attrs);
        let parents = points.column_by_name("parent_id").unwrap();
        let parents = parents.as_primitive::<UInt16Type>();
        let times = points.column_by_name("time_unix_nano").unwrap();
        let times = times.as_primitive::<TimestampNanosecondType>();
        for (row, id) in ids(points).into_iter().enumerate() {
            let (name, metric_type, g) = metric(parents.value(row));
            let labels = labels.get(&id).cloned().unwrap_or_default();
            let ts = times.value(row);
            match metric_type {
                OTAP_METRIC_TYPE_HISTOGRAM => {
                    let counts = points
                        .column_by_name("bucket_counts")
                        .unwrap()
                        .as_list::<i32>();
                    let counts = counts.value(row);
                    let counts = counts.as_primitive::<UInt64Type>();
                    let bounds = points
                        .column_by_name("explicit_bounds")
                        .unwrap()
                        .as_list::<i32>();
                    let bounds = bounds.value(row);
                    let bounds = bounds.as_primitive::<Float64Type>();
                    let mut cumulative = 0;
                    for (i, count) in counts.values().iter().enumerate() {
                        cumulative += count;
                        let bound = if i < bounds.len() {
                            bounds.value(i)
                        } else {
                            f64::INFINITY
                        };
                        lines.push(go_line(
                            &format!("{name}_bucket"),
                            &labels,
                            Some(("le", go_bound(bound))),
                            ts,
                            cumulative as f64,
                        ));
                    }
                    let counts = points.column_by_name("count").unwrap();
                    let counts = counts.as_primitive::<UInt64Type>();
                    let sums = points.column_by_name("sum").unwrap();
                    let sums = sums.as_primitive::<Float64Type>();
                    if counts.is_valid(row) {
                        let count = counts.value(row) as f64;
                        let name = format!("{name}_{g}count");
                        lines.push(go_line(&name, &labels, None, ts, count));
                    }
                    if sums.is_valid(row) {
                        let sum = sums.value(row);
                        lines.push(go_line(&format!("{name}_{g}sum"), &labels, None, ts, sum));
                    }
                }
                OTAP_METRIC_TYPE_SUMMARY => {
                    let quantiles = points.column_by_name("quantile").unwrap().as_list::<i32>();
                    let quantiles = quantiles.value(row);
                    let quantiles = quantiles.as_struct();
                    let qs = quantiles
                        .column_by_name("quantile")
                        .unwrap()
                        .as_primitive::<Float64Type>();
                    let vs = quantiles
                        .column_by_name("value")
                        .unwrap()
                        .as_primitive::<Float64Type>();
                    for i in 0..quantiles.len() {
                        lines.push(go_line(
                            &name,
                            &labels,
                            Some(("quantile", go_bound(qs.value(i)))),
                            ts,
                            vs.value(i),
                        ));
                    }
                    let counts = points.column_by_name("count").unwrap();
                    let counts = counts.as_primitive::<UInt64Type>();
                    let sums = points.column_by_name("sum").unwrap();
                    let sums = sums.as_primitive::<Float64Type>();
                    if counts.is_valid(row) {
                        let count = counts.value(row) as f64;
                        let name = format!("{name}_count");
                        lines.push(go_line(&name, &labels, None, ts, count));
                    }
                    if sums.is_valid(row) {
                        let sum = sums.value(row);
                        lines.push(go_line(&format!("{name}_sum"), &labels, None, ts, sum));
                    }
                }
                _ => {
                    let values = points.column_by_name("double_value").unwrap();
                    let value = values.as_primitive::<Float64Type>().value(row);
                    lines.push(go_line(&name, &labels, None, ts, value));
                }
            }
        }
    }
    lines.sort();
    lines
}

#[test]
fn repeated_series_keep_what_go_keeps() {
    let opts = DecodeOptions::default().with_timestamp_ms(DEFAULT_TIMESTAMP_MS);
    let inputs = read_sections("tests/go-harness/testdata/repeated.txt");
    let expected = read_sections("testdata/repeated_expected.txt");
    let names = |sections: &[(String, String)]| -> Vec<_> {
        sections.iter().map(|(name, _)| name.clone()).collect()
    };
    assert_eq!(names(&inputs), names(&expected));
    assert!(inputs.len() >= 30, "{inputs:?}");
    for ((name, input), (_, expected)) in inputs.iter().zip(&expected) {
        let input = input.as_bytes();
        let mut expected: Vec<_> = expected.lines().map(str::to_owned).collect();
        let records = ArrowDecoder::new()
            .decode(input, &format_for(name), &opts)
            .unwrap();
        let got = go_samples(&records);
        if let Some(difference) = ON_PURPOSE.iter().find(|d| d.case == name) {
            difference.apply(&mut expected);
        }
        assert_eq!(got, expected, "{name}");

        // A repeat must be dropped even when the batch is full, and a new point may start the
        // next batch. Pausing after every line changes nothing.
        for max_data_points in [1, 2, usize::MAX] {
            let mut expected = expected.clone();
            for (case, max, kept) in KEPT_AFTER_FULL_BATCH {
                if case == name && *max == max_data_points {
                    expected.extend(kept.iter().map(|&line| line.to_owned()));
                    expected.sort();
                }
            }
            let opts = opts.with_max_data_points_per_batch(max_data_points);
            let mut dec = ArrowDecoder::new();
            let chunks: Vec<_> = dec
                .decode_stream(input, &format_for(name), &opts)
                .collect::<Result<_, _>>()
                .unwrap();
            let stepped = decode_steps_of(&mut dec, input, &format_for(name), &opts, None);
            assert_eq!(stepped, chunks, "{name} max_data_points={max_data_points}");
            for chunk in &chunks {
                assert!(
                    (1..=max_data_points).contains(&chunk.num_data_points()),
                    "{name} max_data_points={max_data_points}"
                );
            }
            let mut streamed: Vec<_> = chunks.iter().flat_map(go_samples).collect();
            streamed.sort();
            assert_eq!(
                streamed, expected,
                "{name} max_data_points={max_data_points}"
            );
        }
    }
}

#[test]
fn line_without_timestamp_is_at_the_default_timestamp() {
    // The Go fixtures cannot cover this, because Go's default timestamp is the scrape time.
    let input = b"# TYPE h histogram\n\
        h {count:3,sum:2,bucket:[+Inf:3]}\n\
        h {count:5,sum:6,bucket:[+Inf:5]} 1800000000\n\
        # EOF\n";
    let opts = DecodeOptions::default();
    let counts =
        |records: &OtapMetricRecords| u64s(records.histogram_data_points().unwrap(), "count");
    for (opts, expected) in [
        (opts.with_timestamp_ms(DEFAULT_TIMESTAMP_MS), &[3][..]),
        (opts.with_timestamp_ms(DEFAULT_TIMESTAMP_MS + 1), &[3, 5]),
        (opts, &[3, 5]),
    ] {
        let records = ArrowDecoder::new()
            .decode(input, &Format::OPEN_METRICS_2_0_0, &opts)
            .unwrap();
        assert_eq!(counts(&records), expected, "{opts:?}");

        let streamed: Vec<_> = ArrowDecoder::new()
            .decode_stream(
                input,
                &Format::OPEN_METRICS_2_0_0,
                &opts.with_max_data_points_per_batch(1),
            )
            .map(|chunk| counts(&chunk.unwrap()))
            .collect();
        let expected: Vec<_> = expected.iter().map(|&count| vec![count]).collect();
        assert_eq!(streamed, expected, "{opts:?}");
    }
}

#[test]
fn repeat_changes_nothing_and_new_timestamp_keeps_its_own_data() {
    let input = "# TYPE h histogram\n\
        h{a=\"1\",b=\"2\"} {count:3,sum:2,bucket:[+Inf:3]} 1700000000 st@1600000000 # {} 0.5 1700000000\n\
        h{b=\"2\",c=\"\",a=\"1\"} {count:5,sum:6,bucket:[+Inf:5]} 1700000000 st@1500000000 # {} 0.6 1700000000\n\
        h{b=\"2\",a=\"1\"} {count:7,sum:8,bucket:[+Inf:7]} 1700000001 st@1650000000 # {} 0.7 1700000001\n\
        # EOF\n";
    // The labels, count, start time, and exemplar values of each point.
    let points = |records: &OtapMetricRecords| -> Vec<_> {
        let points = records.histogram_data_points().unwrap();
        let mut labels = dp_labels(records.histogram_dp_attrs());
        let exemplars = records.histogram_dp_exemplars().unwrap();
        let parents = exemplars.column_by_name("parent_id").unwrap();
        let parents = parents.as_primitive::<UInt32Type>().values();
        let values = f64s(exemplars, "double_value");
        ids(points)
            .into_iter()
            .zip(u64s(points, "count"))
            .zip(timestamps(points, "start_time_unix_nano"))
            .map(|((id, count), start)| {
                let exemplars = parents.iter().zip(&values);
                let exemplars = exemplars.filter(|(parent, _)| **parent == id);
                let exemplars = exemplars.map(|(_, value)| *value).collect();
                let mut labels = labels.remove(&id).unwrap_or_default();
                labels.sort();
                (labels, count, start, exemplars)
            })
            .collect()
    };
    let labels = [("a", "1"), ("b", "2")].map(|(k, v)| (k.to_owned(), v.to_owned()));
    let first = (
        labels.to_vec(),
        3,
        Some(1_600_000_000_000_000_000),
        vec![0.5],
    );
    let second = (
        labels.to_vec(),
        7,
        Some(1_650_000_000_000_000_000),
        vec![0.7],
    );

    let opts = DecodeOptions::default()
        .with_timestamp_ms(DEFAULT_TIMESTAMP_MS)
        .with_track_timestamps_staleness(true);
    let mut dec = ArrowDecoder::new();
    let records = dec
        .decode(input.as_bytes(), &Format::OPEN_METRICS_2_0_0, &opts)
        .unwrap();
    assert_eq!(points(&records), [first.clone(), second.clone()]);

    for (max_data_points, expected) in [
        (1, vec![vec![first.clone()], vec![second.clone()]]),
        (2, vec![vec![first, second]]),
    ] {
        let opts = opts.with_max_data_points_per_batch(max_data_points);
        let chunks = decode_steps(&mut dec, input, &opts, None);
        assert_eq!(chunks.iter().map(points).collect::<Vec<_>>(), expected);

        let mut tracker = StalenessTracker::new();
        let chunks = decode_steps(&mut dec, input, &opts, Some(&mut tracker));
        assert_eq!(chunks.iter().map(points).collect::<Vec<_>>(), expected);
        assert_eq!(tracker.active_series_len(), 1);

        let stale = decode_steps(&mut dec, "# EOF\n", &opts, Some(&mut tracker));
        let stale: Vec<_> = stale.iter().map(|c| c.num_data_points()).collect();
        assert_eq!(stale, [1]);
        assert!(tracker.is_empty());
    }
}

#[test]
fn labeled_summary_keeps_its_labels_at_each_timestamp() {
    // `s{a="0"}` comes first, so the attributes the two points of `s{a="1"}` share are not the
    // first ones staged.
    let input = b"# TYPE s summary\n\
        s{a=\"0\",b=\"2\"} {count:1,sum:1,quantile:[0.5:1]} 1700000000\n\
        s{a=\"1\",b=\"2\"} {count:3,sum:2,quantile:[0.5:2]} 1700000000\n\
        s{b=\"2\",c=\"\",a=\"1\"} {count:5,sum:6,quantile:[0.5:3]} 1700000000\n\
        s{b=\"2\",a=\"1\"} {count:7,sum:8,quantile:[0.5:4]} 1700000001\n\
        # EOF\n";
    let expected = [
        r#"s_count{a="0",b="2"} 1700000000000 1"#,
        r#"s_count{a="1",b="2"} 1700000000000 3"#,
        r#"s_count{a="1",b="2"} 1700000001000 7"#,
        r#"s_sum{a="0",b="2"} 1700000000000 1"#,
        r#"s_sum{a="1",b="2"} 1700000000000 2"#,
        r#"s_sum{a="1",b="2"} 1700000001000 8"#,
        r#"s{a="0",b="2",quantile="0.5"} 1700000000000 1"#,
        r#"s{a="1",b="2",quantile="0.5"} 1700000000000 2"#,
        r#"s{a="1",b="2",quantile="0.5"} 1700000001000 4"#,
    ];
    for (max_data_points, points_per_chunk) in
        [(1, &[1, 1, 1][..]), (2, &[2, 1]), (usize::MAX, &[3])]
    {
        let opts = DecodeOptions::default().with_max_data_points_per_batch(max_data_points);
        let chunks: Vec<_> = ArrowDecoder::new()
            .decode_stream(input, &Format::OPEN_METRICS_2_0_0, &opts)
            .collect::<Result<_, _>>()
            .unwrap();
        let points: Vec<_> = chunks.iter().map(|c| c.num_data_points()).collect();
        assert_eq!(points, points_per_chunk);
        let mut samples: Vec<_> = chunks.iter().flat_map(go_samples).collect();
        samples.sort();
        assert_eq!(samples, expected, "max_data_points={max_data_points}");
    }
}

#[test]
fn series_goes_stale_when_a_kept_line_has_no_timestamp() {
    for (metric_type, line) in [
        ("histogram", "h {count:3,sum:2,bucket:[+Inf:3]}"),
        ("histogram", NATIVE_LINE),
        ("gauge", "h 1"),
    ] {
        for (first, second, tracked) in [
            (" 1700000000", "", 0),
            (" 1700000000", " 1700000001", 0),
            ("", " 1700000000", 1),
        ] {
            let input = format!("# TYPE h {metric_type}\n{line}{first}\n{line}{second}\n# EOF\n");
            let opts = DecodeOptions::default().with_timestamp_ms(DEFAULT_TIMESTAMP_MS);
            let mut tracker = StalenessTracker::new();
            decode_steps(&mut ArrowDecoder::new(), &input, &opts, Some(&mut tracker));
            assert_eq!(tracker.active_series_len(), tracked, "{input}");
        }
    }
}

const NATIVE_LINE: &str = "h {count:1,sum:1,schema:0,zero_threshold:0,zero_count:1}";

fn decode_text(input: &str) -> OtapMetricRecords {
    ArrowDecoder::new()
        .decode(input.as_bytes(), &Format::TEXT, &DecodeOptions::default())
        .unwrap()
}

fn metric_names(records: &OtapMetricRecords) -> Vec<String> {
    strings(records.univariate_metrics().unwrap(), "name")
}

#[test]
fn repeated_scalar_adds_no_labels_and_no_exemplar() {
    let input = b"# TYPE c counter\n\
        c_total{a=\"1\"} 1 1700000000 # {x=\"1\"} 0.5 1700000000\n\
        c_total{a=\"1\"} 2 1700000000 # {x=\"2\"} 0.6 1700000000\n\
        c_total{a=\"1\"} 3 1700000001 # {x=\"3\"} 0.7 1700000001\n\
        # EOF\n";
    let mut dec = ArrowDecoder::new();
    // The second scrape checks that a new batch forgets the series of the last one.
    for _ in 0..2 {
        let records = dec
            .decode(
                input,
                &Format::OPEN_METRICS_1_0_0,
                &DecodeOptions::default(),
            )
            .unwrap();
        let points = records.number_data_points().unwrap();
        assert_eq!(f64s(points, "double_value"), [1.0, 3.0]);
        assert_eq!(records.number_dp_attrs().unwrap().num_rows(), 2);
        let exemplars = records.number_dp_exemplars().unwrap();
        assert_eq!(f64s(exemplars, "double_value"), [0.5, 0.7]);
    }
}

#[test]
fn series_of_one_family_are_told_apart_by_their_names() {
    let input = "# TYPE c counter\nc_total 1\nc 2\nc_total 3\nc 4\n";
    let records = decode_text(input);
    let points = records.number_data_points().unwrap();
    assert_eq!(f64s(points, "double_value"), [1.0, 2.0]);
}

#[test]
fn native_histogram_repeats_are_dropped() {
    let native = |count: u32, ts: &str| {
        format!("h {{count:{count},sum:1,schema:0,zero_threshold:0,zero_count:{count}}}{ts}\n")
    };
    let classic = "h {count:9,sum:1,bucket:[+Inf:9]} 1700000000\n";
    let input = format!(
        "# TYPE h histogram\n{}{}{classic}{}{}# EOF\n",
        native(1, " 1700000000"),
        native(2, " 1700000000"),
        native(3, " 1700000001"),
        native(4, ""),
    );
    let records = ArrowDecoder::new()
        .decode(
            input.as_bytes(),
            &Format::OPEN_METRICS_2_0_0,
            &DecodeOptions::default(),
        )
        .unwrap();
    let points = records.exp_histogram_data_points().unwrap();
    assert_eq!(u64s(points, "count"), [1, 3]);
    // Go stores a classic and a native histogram as different series.
    let points = records.histogram_data_points().unwrap();
    assert_eq!(u64s(points, "count"), [9]);
}

#[test]
fn returning_family_writes_a_metric_row_only_for_new_points() {
    let gauge = "# TYPE g gauge\ng 1\n";
    let histogram = "# TYPE h histogram\nh_bucket{le=\"+Inf\"} 1\nh_count 1\nh_sum 1\n";
    let input = format!("{gauge}{histogram}{gauge}{histogram}");
    assert_eq!(metric_names(&decode_text(&input)), ["g", "h"]);

    let input = format!("{input}# TYPE g gauge\ng{{a=\"1\"}} 1\n");
    let records = decode_text(&input);
    assert_eq!(metric_names(&records), ["g", "h", "g"]);
    assert_eq!(records.num_data_points(), 3);
}

#[test]
fn returning_classic_histogram_is_dropped_as_a_whole() {
    // Go keeps the `h_sum` of the second block, as it compares flat series. The decoder already
    // wrote the point of the first block, so it cannot add a part to it.
    let input = "# TYPE h histogram\nh_bucket{le=\"+Inf\"} 1\nh_count 1\n\
        # TYPE g gauge\ng 1\n\
        # TYPE h histogram\nh_sum 5\n";
    let records = decode_text(input);
    let points = records.histogram_data_points().unwrap();
    assert_eq!(points.num_rows(), 1);
    assert!(points.column_by_name("sum").unwrap().is_null(0));

    // Without a new `# TYPE` line these are untyped series, which no histogram point repeats.
    let input = "# TYPE h histogram\nh_sum 1\n# TYPE g gauge\ng 1\nh_sum 5\nh_sum 6\n";
    let records = decode_text(input);
    assert_eq!(records.histogram_data_points().unwrap().num_rows(), 1);
    let points = records.number_data_points().unwrap();
    assert_eq!(f64s(points, "double_value"), [1.0, 5.0]);
}

#[test]
fn classic_points_of_a_returning_family_are_compared_with_the_first_block() {
    let block = "# TYPE h histogram\nh_bucket{le=\"+Inf\"} 2 2\nh_sum 3\n";
    let counts = |input: &str| {
        let records = decode_text(input);
        let points = records.histogram_data_points().unwrap();
        (
            u64s(points, "count"),
            timestamps(points, "time_unix_nano").len(),
        )
    };
    // The sum has no timestamp, so it is a point of its own.
    assert_eq!(counts(block).1, 2);
    // The batch already has the series, so the sum repeats it. The other point is new.
    let first = "# TYPE h histogram\nh_count 1 1\n# TYPE g gauge\ng 1\n";
    assert_eq!(counts(&format!("{first}{block}")), (vec![1, 2], 2));
}

#[test]
fn classic_lines_are_deduplicated_like_separate_series() {
    let parts = [
        "s{quantile=\"0.5\"}",
        "s{quantile=\"0.1\"}",
        "s_sum",
        "s_count",
    ];
    let times = [None, Some(1000), Some(2000), Some(DEFAULT_TIMESTAMP_MS)];
    let opts = DecodeOptions::default().with_timestamp_ms(DEFAULT_TIMESTAMP_MS);
    let mut dec = ArrowDecoder::new();
    // A fixed generator, so a failure is reproducible.
    let mut state = 1_u64;
    let mut pick = |values: usize| {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (state >> 33) as usize % values
    };
    for _ in 0..20_000 {
        let mut input = "# TYPE s summary\n".to_owned();
        let mut latest = [None; 4];
        let mut expected = Vec::new();
        for value in 1..=8 {
            let (part, time) = (pick(4), times[pick(4)]);
            input += &format!("{} {value}", parts[part]);
            if let Some(ms) = time {
                input += &format!(" {ms}");
            }
            input += "\n";
            let ms = time.unwrap_or(DEFAULT_TIMESTAMP_MS);
            if latest[part].is_none_or(|latest| time.is_some() && latest != ms) {
                latest[part] = Some(ms);
                let (name, labels) = parts[part].split_once('{').unwrap_or((parts[part], ""));
                let quantile = labels.split('"').nth(1);
                let quantile = quantile.map(|q| ("quantile", q.to_owned()));
                expected.push(go_line(name, &[], quantile, ms * 1_000_000, value as f64));
            }
        }
        expected.sort();
        let records = dec.decode(input.as_bytes(), &Format::TEXT, &opts).unwrap();
        assert_eq!(go_samples(&records), expected, "{input}");
    }
}

#[test]
fn repeats_of_a_returning_family_do_not_fill_the_chunk() {
    let text = "# TYPE h histogram\n\
        h_bucket{a=\"1\",le=\"+Inf\"} 1\nh_count{a=\"1\"} 1\n\
        h_bucket{a=\"2\",le=\"+Inf\"} 1\nh_count{a=\"2\"} 1\n";
    let composite = "# TYPE h histogram\n\
        h{a=\"1\"} {count:1,sum:1,bucket:[+Inf:1]}\n\
        h{a=\"2\"} {count:1,sum:1,bucket:[+Inf:1]}\n";
    let gauge = "# TYPE g gauge\ng 1\n";
    let new_series = [
        "h_count{a=\"3\"} 1\n",
        "h{a=\"3\"} {count:1,sum:1,bucket:[+Inf:1]}\n",
    ];
    for (format, block, new_series) in [
        (Format::OPEN_METRICS_1_0_0, text, new_series[0]),
        (Format::OPEN_METRICS_2_0_0, composite, new_series[1]),
    ] {
        // The chunk holds `h{a="1"}`, `h{a="2"}` and `g`, and has room for `h{a="3"}`. The
        // repeats after it must not start another chunk, as the chunk stays open for them.
        let repeats = block.split_once('\n').unwrap().1;
        let input = format!("{block}{gauge}{block}{new_series}{repeats}# EOF\n");
        let opts = DecodeOptions::default().with_max_data_points_per_batch(4);
        let chunks: Vec<_> = ArrowDecoder::new()
            .decode_stream(input.as_bytes(), &format, &opts)
            .map(|chunk| chunk.unwrap().num_data_points())
            .collect();
        assert_eq!(chunks, [4], "{input}");
    }
}

#[test]
fn many_timestamps_that_take_turns_are_linear() {
    // A walk over the points of the series per line would take a billion steps here.
    let timestamps = 40_000;
    let mut input = "# TYPE h histogram\n".to_owned();
    for part in [
        "h_bucket{le=\"1\"}",
        "h_bucket{le=\"+Inf\"}",
        "h_count",
        "h_sum",
    ] {
        for ts in 1..=timestamps {
            input += &format!("{part} 1 {ts}\n");
        }
    }
    for i in 2..timestamps {
        input += &format!("h_count 2\nh_bucket{{le=\"{i}\"}} 1\n");
    }
    let records = decode_text(&input);
    let points = records.histogram_data_points().unwrap();
    assert_eq!(points.num_rows(), timestamps + 1);
    // `h_count 2` repeats the counts before it, so the point without a timestamp has none.
    let counts = u64s(points, "count");
    assert_eq!(counts.iter().sum::<u64>(), timestamps as u64);
}

#[test]
fn point_without_any_timestamp_is_not_at_the_epoch() {
    // The first series gives the batch a timestamp column, where a missing value is stored as 0.
    let records = decode_text("x 1 5\ng 2\ng 3 0\ng 4 0\n");
    let points = records.number_data_points().unwrap();
    assert_eq!(f64s(points, "double_value"), [1.0, 2.0, 3.0]);
}

#[test]
fn metadata_after_a_dropped_repeat_is_late() {
    for series in ["# TYPE x gauge\nx 1\n", "# TYPE x histogram\nx_sum 1\n"] {
        let input = format!("{series}# TYPE y gauge\ny 1\n{series}# HELP x Late.\n");
        let err = ArrowDecoder::new()
            .decode(input.as_bytes(), &Format::TEXT, &DecodeOptions::default())
            .unwrap_err();
        assert!(
            matches!(&err, DecodeError::DuplicateOrLateHelp { metric } if metric == "x"),
            "{input}: {err:?}"
        );
    }

    let native = format!("# TYPE h histogram\n{NATIVE_LINE}\n");
    let input = format!("{native}# TYPE y gauge\ny 1\n{native}# HELP h Late.\n# EOF\n");
    let err = ArrowDecoder::new()
        .decode(
            input.as_bytes(),
            &Format::OPEN_METRICS_2_0_0,
            &DecodeOptions::default(),
        )
        .unwrap_err();
    assert!(
        matches!(&err, DecodeError::DuplicateOrLateHelp { metric } if metric == "h"),
        "{err:?}"
    );
}

#[test]
fn each_timestamp_of_a_classic_histogram_has_the_start_time() {
    let input = b"# TYPE h histogram\n\
        h_bucket{le=\"+Inf\"} 1 1700000000\n\
        h_count 1 1700000000\n\
        h_bucket{le=\"+Inf\"} 2 1700000001 # {} 0.5 1700000001\n\
        h_count 2 1700000001\n\
        h_bucket{le=\"+Inf\"} 3 1700000001 # {} 0.6 1700000001\n\
        h_created 1600000000\n\
        # EOF\n";
    let records = ArrowDecoder::new()
        .decode(
            input,
            &Format::OPEN_METRICS_1_0_0,
            &DecodeOptions::default(),
        )
        .unwrap();
    let points = records.histogram_data_points().unwrap();
    assert_eq!(u64s(points, "count"), [1, 2]);
    assert_eq!(
        timestamps(points, "start_time_unix_nano"),
        [Some(1_600_000_000_000_000_000); 2]
    );
    let exemplars = records.histogram_dp_exemplars().unwrap();
    assert_eq!(f64s(exemplars, "double_value"), [0.5]);
}

#[test]
fn many_bounds_in_descending_order_are_deduplicated() {
    // A list walk per bound would take a billion steps here.
    let bounds = 40_000;
    let mut input = "# TYPE s summary\n".to_owned();
    for value in 1..=2 {
        for i in (0..bounds).rev() {
            for series in ["a", "b"] {
                let quantile = f64::from(i) / f64::from(bounds);
                input += &format!("s{{x=\"{series}\",quantile=\"{quantile}\"}} {value}\n");
            }
        }
    }
    let mut dec = ArrowDecoder::new();
    let records = dec
        .decode(input.as_bytes(), &Format::TEXT, &DecodeOptions::default())
        .unwrap();
    let points = records.summary_data_points().unwrap();
    let quantiles = points.column_by_name("quantile").unwrap().as_list::<i32>();
    assert_eq!(quantiles.len(), 2);
    for row in 0..2 {
        let quantiles = quantiles.value(row);
        let values = quantiles.as_struct().column_by_name("value").unwrap();
        let values = values.as_primitive::<Float64Type>();
        assert_eq!(values.len(), bounds as usize);
        assert!(values.values().iter().all(|&value| value == 1.0));
    }
}

#[test]
fn many_returning_families_are_deduplicated() {
    let rounds = 20_000;
    let mut input = String::new();
    for value in 1..=2 {
        for i in 0..rounds {
            input += &format!("a{{i=\"{i}\"}} {value}\nb{{i=\"{i}\"}} {value}\n");
        }
    }
    let records = decode_text(&input);
    let values = f64s(records.number_data_points().unwrap(), "double_value");
    assert_eq!(values.len(), 2 * rounds);
    assert!(values.iter().all(|&value| value == 1.0));
}

#[test]
fn repeated_scrapes_keep_the_same_memory() {
    let mut input = String::new();
    for i in 0..1000 {
        input += &format!("a{{i=\"{}\"}} 1\n", i % 600);
    }
    // Bounds out of order use the index of bounds.
    input += "# TYPE s summary\n";
    for i in (0..1000).rev() {
        input += &format!("s{{quantile=\"{}\"}} 1\n", f64::from(i) / 1000.0);
    }
    let mut dec = ArrowDecoder::new();
    let mut decode = || {
        let records = dec
            .decode(input.as_bytes(), &Format::TEXT, &DecodeOptions::default())
            .unwrap();
        assert_eq!(records.num_data_points(), 601);
        dec.retained_memory_bytes()
    };
    let first = decode();
    for _ in 0..5 {
        assert_eq!(decode(), first);
    }

    // The names and the index of the series are part of that memory.
    let names = dec.series_names.retained_memory_bytes();
    dec.series_names = StringInterner::new();
    let empty_names = dec.series_names.retained_memory_bytes();
    assert!(names > empty_names);
    assert_eq!(dec.retained_memory_bytes(), first - names + empty_names);
    dec.num_dp.base = columns::DpBaseCols::default();
    assert!(dec.retained_memory_bytes() < first - names - 600 * 12);
}
