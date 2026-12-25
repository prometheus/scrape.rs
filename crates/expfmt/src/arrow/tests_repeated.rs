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
//! `testdata/repeated` (see `tests/go-harness/repeated_expected.go`).

use std::collections::HashMap;
use std::path::Path;

use arrow_array::cast::AsArray;
use arrow_array::types::{
    Float64Type, TimestampNanosecondType, UInt16Type, UInt32Type, UInt64Type,
};
use arrow_array::{Array, RecordBatch};

use super::schema::{OTAP_METRIC_TYPE_HISTOGRAM, OTAP_METRIC_TYPE_SUMMARY};
use super::tests_om2::{decode_steps, f64s, strings, timestamps, u64s};
use super::*;

/// Scrape time the decoder stamps on samples without a timestamp. The harness writes those
/// samples as `default`.
const DEFAULT_TIMESTAMP_MS: i64 = 1_800_000_000_000;

/// Cases where the decoder differs from Go for now, with the exact samples that differ. Each later
/// fix removes its case.
const KNOWN_DIFFERENCES: &[Difference] = &[
    // TODO(#94): OpenMetrics 1.0 classic histograms merge repeated points.
    Difference {
        case: "om1_histogram_new_ts.om.txt",
        only_go: &[
            r#"h_bucket{le="+Inf"} 1700000000000 3"#,
            "h_count 1700000000000 3",
            "h_sum 1700000000000 2",
            r#"h_bucket{le="+Inf"} 1700000001000 4"#,
            r#"h_bucket{le="1.0"} 1700000001000 2"#,
            "h_count 1700000001000 4",
            "h_sum 1700000001000 6",
        ],
        only_decoder: &[
            r#"h_bucket{le="+Inf"} 1700000000000 4"#,
            r#"h_bucket{le="1.0"} 1700000000000 2"#,
            "h_count 1700000000000 4",
            "h_sum 1700000000000 6",
        ],
    },
    Difference {
        case: "om1_histogram_same_ts.om.txt",
        only_go: &[
            r#"h_bucket{le="+Inf"} 1700000000000 3"#,
            "h_count 1700000000000 3",
            "h_sum 1700000000000 2",
        ],
        only_decoder: &[
            r#"h_bucket{le="+Inf"} 1700000000000 4"#,
            r#"h_bucket{le="1.0"} 1700000000000 2"#,
            "h_count 1700000000000 4",
            "h_sum 1700000000000 6",
        ],
    },
    // TODO(#94): repeated scalar samples are all kept.
    Difference {
        case: "prom_counter_no_ts.prom.txt",
        only_go: &[],
        only_decoder: &[r#"c_total{a="1"} default 7"#],
    },
    Difference {
        case: "prom_reordered_labels.prom.txt",
        only_go: &[],
        only_decoder: &[r#"a{x="1",y="2"} default 2"#],
    },
    // TODO(#94): repeats across split families are kept.
    Difference {
        case: "prom_split_family.prom.txt",
        only_go: &[],
        only_decoder: &[r#"requests_total{code="200"} default 7"#],
    },
];

/// Cases where the decoder differs from Go on purpose, with the exact samples that differ.
const ON_PURPOSE: &[Difference] = &[
    // Go's TSDB rejects the older point as out of order. The decoder keeps it and lets storage
    // decide.
    Difference {
        case: "om2_histogram_older_ts.om2.txt",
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
        case: "om2_histogram_ts_then_no_ts.om2.txt",
        only_go: &[
            r#"h_bucket{a="1",le="+Inf"} default 4"#,
            r#"h_bucket{a="1",le="1.0"} default 2"#,
            r#"h_count{a="1"} default 5"#,
            r#"h_sum{a="1"} default 6"#,
        ],
        only_decoder: &[],
    },
    // Go deduplicates each flat series, so it adds the new bound of the repeat to the first
    // line's buckets. The decoder keeps the first line as it is.
    Difference {
        case: "om2_histogram_new_bound.om2.txt",
        only_go: &[r#"h_bucket{le="2.0"} 1700000000000 2"#],
        only_decoder: &[],
    },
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
    if name.ends_with(".om2.txt") {
        Format::OPEN_METRICS_2_0_0
    } else if name.ends_with(".om.txt") {
        Format::OPEN_METRICS_1_0_0
    } else if name.ends_with(".prom.txt") {
        Format::TEXT
    } else {
        panic!("{name}: unknown input suffix")
    }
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
                    let count = points
                        .column_by_name("count")
                        .unwrap()
                        .as_primitive::<UInt64Type>()
                        .value(row);
                    let sum = points
                        .column_by_name("sum")
                        .unwrap()
                        .as_primitive::<Float64Type>()
                        .value(row);
                    lines.push(go_line(
                        &format!("{name}_{g}count"),
                        &labels,
                        None,
                        ts,
                        count as f64,
                    ));
                    lines.push(go_line(&format!("{name}_{g}sum"), &labels, None, ts, sum));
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
                    let count = points
                        .column_by_name("count")
                        .unwrap()
                        .as_primitive::<UInt64Type>()
                        .value(row);
                    let sum = points
                        .column_by_name("sum")
                        .unwrap()
                        .as_primitive::<Float64Type>()
                        .value(row);
                    lines.push(go_line(
                        &format!("{name}_count"),
                        &labels,
                        None,
                        ts,
                        count as f64,
                    ));
                    lines.push(go_line(&format!("{name}_sum"), &labels, None, ts, sum));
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
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/repeated");
    let opts = DecodeOptions::default().with_timestamp_ms(DEFAULT_TIMESTAMP_MS);
    let mut inputs: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| !name.ends_with(".expected"))
        .collect();
    inputs.sort();
    assert!(inputs.len() >= 13, "{inputs:?}");
    for name in inputs {
        let input = std::fs::read(dir.join(&name)).unwrap();
        let expected = std::fs::read_to_string(dir.join(format!("{name}.expected"))).unwrap();
        let mut expected: Vec<_> = expected.lines().map(str::to_owned).collect();
        let records = ArrowDecoder::new()
            .decode(&input, &format_for(&name), &opts)
            .unwrap();
        let got = go_samples(&records);
        let mut differences = KNOWN_DIFFERENCES.iter().chain(ON_PURPOSE);
        if let Some(difference) = differences.find(|d| d.case == name) {
            difference.apply(&mut expected);
        }
        assert_eq!(got, expected, "{name}");

        // A repeat must be dropped even when the batch is full, and a new point may start the
        // next batch.
        for max_data_points in [1, 2] {
            let mut expected = expected.clone();
            if name == "om2_histogram_no_ts.om2.txt" && max_data_points == 1 {
                // NOTE: `h{a="2"}` fills the one-point batch, so the batch holding the first
                // `h{a="1"}` is sent before its repeat arrives, and the repeat is kept. This pins
                // that known gap.
                expected.extend(
                    [
                        r#"h_bucket{a="1",le="+Inf"} default 4"#,
                        r#"h_bucket{a="1",le="1.0"} default 2"#,
                        r#"h_count{a="1"} default 5"#,
                        r#"h_sum{a="1"} default 6"#,
                    ]
                    .map(str::to_owned),
                );
                expected.sort();
            }
            let opts = opts.with_max_data_points_per_batch(max_data_points);
            let mut streamed: Vec<_> = ArrowDecoder::new()
                .decode_stream(&input, &format_for(&name), &opts)
                .flat_map(|chunk| {
                    let chunk = chunk.unwrap();
                    assert!(
                        (1..=max_data_points).contains(&chunk.num_data_points()),
                        "{name} max_data_points={max_data_points}"
                    );
                    go_samples(&chunk)
                })
                .collect();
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
    let line = "h {count:3,sum:2,bucket:[+Inf:3]}";
    for (first, second, tracked) in [
        (" 1700000000", "", 0),
        (" 1700000000", " 1700000001", 0),
        ("", " 1700000000", 1),
    ] {
        let input = format!("# TYPE h histogram\n{line}{first}\n{line}{second}\n# EOF\n");
        for max_data_points in [1, usize::MAX] {
            let opts = DecodeOptions::default()
                .with_timestamp_ms(DEFAULT_TIMESTAMP_MS)
                .with_max_data_points_per_batch(max_data_points);
            let mut tracker = StalenessTracker::new();
            decode_steps(&mut ArrowDecoder::new(), &input, &opts, Some(&mut tracker));
            assert_eq!(tracker.active_series_len(), tracked, "{input}{opts:?}");
        }
    }
}
