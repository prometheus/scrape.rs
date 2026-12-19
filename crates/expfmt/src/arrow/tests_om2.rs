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

//! Decoding OpenMetrics 2.0 text with [`ArrowDecoder`].

use arrow_array::cast::AsArray;
use arrow_array::types::{Float64Type, TimestampNanosecondType, UInt16Type};
use arrow_array::{Array, RecordBatch};

use super::*;

/// Every metric type, with classic composite values, `st@` start timestamps, and exemplars.
/// `rpc_seconds{method="put"}` and `queue` repeat, and merge into one point each, like in
/// OpenMetrics 1.0 input.
const OPENMETRICS_2: &str = r#"# HELP requests_total Requests.
# TYPE requests_total counter
requests_total{code="200",path="/a"} 5 1700000000 st@1600000000.5 # {trace_id="0102030405060708090a0b0c0d0e0f10",span_id="0102030405060708"} 1 1700000000.25
requests_total{code="500",path="/a"} 1 1700000000
# TYPE temperature_celsius gauge
# UNIT temperature_celsius celsius
temperature_celsius{room="a\"b"} 21.5
# HELP latency Latency of \"a\" \\ b.
# TYPE latency summary
latency{job="a"} {count:10,sum:4.5,quantile:[0.5:1,0.9:2,+Inf:3]} 1700000000 st@1600000000 # {a="1",a="2"} 1 1700000000
latency{job="b"} {count:0,sum:0,quantile:[]}
# TYPE rpc_seconds histogram
rpc_seconds{method="get"} {count:4,sum:9,bucket:[0.1:1,0.5:1,1:3,+Inf:4]} 1700000000 st@1600000000 # {span_id="0102030405060708"} 0.3 1700000000.5 # {z="1",method="x"} 0.4 1700000000.6
rpc_seconds{method="put"} {count:0,sum:0,bucket:[+Inf:0]} st@1600000002
rpc_seconds{method="put"} {count:1,sum:1,bucket:[+Inf:1]}
# TYPE queue gaugehistogram
queue {gcount:3,gsum:2,bucket:[1:1,+Inf:3]} 1700000000
queue {gcount:5,gsum:6,bucket:[2:2,+Inf:4]} 1700000001
# TYPE build_info info
build_info{version="1.0"} 1
# TYPE feature stateset
feature{feature="a"} 1
feature{feature="b"} 0
# TYPE mystery unknown
mystery 7
# EOF
"#;

/// [`OPENMETRICS_2`] in OpenMetrics 1.0: the counter family drops its `_total` suffix, the
/// composite values are exploded into flat series, and the start timestamps are in `_created`
/// series.
const OPENMETRICS_1: &str = r#"# HELP requests Requests.
# TYPE requests counter
requests_total{code="200",path="/a"} 5 1700000000 # {trace_id="0102030405060708090a0b0c0d0e0f10",span_id="0102030405060708"} 1 1700000000.25
requests_created{code="200",path="/a"} 1600000000.5
requests_total{code="500",path="/a"} 1 1700000000
# TYPE temperature_celsius gauge
# UNIT temperature_celsius celsius
temperature_celsius{room="a\"b"} 21.5
# HELP latency Latency of \"a\" \\ b.
# TYPE latency summary
latency_count{job="a"} 10 1700000000
latency_sum{job="a"} 4.5 1700000000
latency{job="a",quantile="0.5"} 1 1700000000
latency{job="a",quantile="0.9"} 2 1700000000
latency{job="a",quantile="+Inf"} 3 1700000000
latency_created{job="a"} 1600000000
latency_count{job="b"} 0
latency_sum{job="b"} 0
# TYPE rpc_seconds histogram
rpc_seconds_count{method="get"} 4 1700000000
rpc_seconds_sum{method="get"} 9 1700000000
rpc_seconds_bucket{method="get",le="0.1"} 1 1700000000 # {span_id="0102030405060708"} 0.3 1700000000.5
rpc_seconds_bucket{method="get",le="0.5"} 1 1700000000 # {z="1",method="x"} 0.4 1700000000.6
rpc_seconds_bucket{method="get",le="1"} 3 1700000000
rpc_seconds_bucket{method="get",le="+Inf"} 4 1700000000
rpc_seconds_created{method="get"} 1600000000
rpc_seconds_count{method="put"} 0
rpc_seconds_sum{method="put"} 0
rpc_seconds_bucket{method="put",le="+Inf"} 0
rpc_seconds_created{method="put"} 1600000002
rpc_seconds_count{method="put"} 1
rpc_seconds_sum{method="put"} 1
rpc_seconds_bucket{method="put",le="+Inf"} 1
# TYPE queue gaugehistogram
queue_gcount 3 1700000000
queue_gsum 2 1700000000
queue_bucket{le="1"} 1 1700000000
queue_bucket{le="+Inf"} 3 1700000000
queue_gcount 5 1700000001
queue_gsum 6 1700000001
queue_bucket{le="2"} 2 1700000001
queue_bucket{le="+Inf"} 4 1700000001
# TYPE build_info info
build_info{version="1.0"} 1
# TYPE feature stateset
feature{feature="a"} 1
feature{feature="b"} 0
# TYPE mystery unknown
mystery 7
# EOF
"#;

fn decode(input: &str, opts: &DecodeOptions) -> Result<OtapMetricRecords, DecodeError> {
    ArrowDecoder::new().decode(input.as_bytes(), &Format::OPEN_METRICS_2_0_0, opts)
}

fn decode_om1(input: &str, opts: &DecodeOptions) -> OtapMetricRecords {
    ArrowDecoder::new()
        .decode(input.as_bytes(), &Format::OPEN_METRICS_1_0_0, opts)
        .unwrap()
}

/// Decodes `input` with a budget of one entry per step, so the parser state goes through the
/// cursor after every entry.
fn decode_steps(
    dec: &mut ArrowDecoder,
    input: &str,
    opts: &DecodeOptions,
    mut tracker: Option<&mut StalenessTracker>,
) -> Vec<OtapMetricRecords> {
    let budget = DecodeBudget::default().with_max_entries(1);
    let mut cursor = dec
        .start_decode_stream(&Format::OPEN_METRICS_2_0_0, opts)
        .unwrap();
    let mut chunks = Vec::new();
    loop {
        let input = input.as_bytes();
        let step = match tracker.as_deref_mut() {
            Some(tracker) => dec.step_decode_with_staleness(&mut cursor, input, budget, tracker),
            None => dec.step_decode(&mut cursor, input, budget),
        };
        match step.unwrap() {
            DecodeStep::Pending => {}
            DecodeStep::Batch(chunk) => chunks.push(chunk),
            DecodeStep::Done => {
                assert_eq!(cursor.pos(), input.len());
                return chunks;
            }
        }
    }
}

/// Drops a few series, which go stale in the next scrape.
fn without_some_series(input: &str) -> String {
    let dropped = ["code=\"500\"", "job=\"b\"", "method=\"get\""];
    input
        .lines()
        .filter(|line| !dropped.iter().any(|series| line.contains(series)))
        .map(|line| format!("{line}\n"))
        .collect()
}

fn f64s(batch: &RecordBatch, column: &str) -> Vec<f64> {
    let array = batch.column_by_name(column).unwrap();
    array.as_primitive::<Float64Type>().values().to_vec()
}

fn timestamps(batch: &RecordBatch, column: &str) -> Vec<Option<i64>> {
    let array = batch.column_by_name(column).unwrap();
    let array = array.as_primitive::<TimestampNanosecondType>();
    (0..array.len())
        .map(|i| array.is_valid(i).then(|| array.value(i)))
        .collect()
}

#[test]
fn decodes_like_exploded_openmetrics_1() {
    for policy in [CounterSuffixPolicy::Keep, CounterSuffixPolicy::Strip] {
        let opts = DecodeOptions::default().with_counter_suffix_policy(policy);
        let om2 = decode(OPENMETRICS_2, &opts).unwrap();
        let om1 = decode_om1(OPENMETRICS_1, &opts);
        for (payload_type, batch) in om1.iter() {
            assert_eq!(
                Some(batch),
                om2.get(payload_type),
                "{payload_type:?} differs with {policy:?}"
            );
        }
        assert_eq!(om2, om1);
        assert_eq!(om2.num_data_points(), 12);
        assert_eq!(om2.histogram_dp_exemplars().unwrap().num_rows(), 2);
    }
}

#[test]
fn goes_stale_like_exploded_openmetrics_1() {
    let scrapes = [
        (OPENMETRICS_1.to_owned(), OPENMETRICS_2.to_owned()),
        (
            without_some_series(OPENMETRICS_1),
            without_some_series(OPENMETRICS_2),
        ),
    ];
    // `latency{job="b"}` always goes stale. The two dropped series with their own timestamps
    // go stale only when they are tracked.
    for (track, stale) in [(false, 1), (true, 3)] {
        for max_data_points in [1, 2, 3, usize::MAX] {
            let opts = DecodeOptions::default()
                .with_timestamp_ms(1_700_000_015_000)
                .with_track_timestamps_staleness(track)
                .with_max_data_points_per_batch(max_data_points);
            let case = format!("track={track} max_data_points={max_data_points}");
            let mut dec = ArrowDecoder::new();
            let mut trackers = [(); 3].map(|()| StalenessTracker::new());
            let [om1_tracker, om2_tracker, stepped_tracker] = &mut trackers;
            let mut points = 0;
            for (om1, om2) in &scrapes {
                let om1: Vec<_> = dec
                    .decode_stream_with_staleness(
                        om1.as_bytes(),
                        &Format::OPEN_METRICS_1_0_0,
                        &opts,
                        om1_tracker,
                    )
                    .collect::<Result<_, _>>()
                    .unwrap();
                let streamed: Vec<_> = dec
                    .decode_stream_with_staleness(
                        om2.as_bytes(),
                        &Format::OPEN_METRICS_2_0_0,
                        &opts,
                        om2_tracker,
                    )
                    .collect::<Result<_, _>>()
                    .unwrap();
                assert_eq!(streamed, om1, "{case}");
                let stepped = decode_steps(&mut dec, om2, &opts, Some(stepped_tracker));
                assert_eq!(stepped, om1, "{case}");
                points = om1.iter().map(OtapMetricRecords::num_data_points).sum();
            }
            assert_eq!(points, 12 - 3 + stale, "{case}");
        }
    }
}

#[test]
fn chunks_and_steps_like_exploded_openmetrics_1() {
    for max_data_points in [1, 2, 3] {
        let opts = DecodeOptions::default().with_max_data_points_per_batch(max_data_points);
        let mut dec = ArrowDecoder::new();
        let om1: Vec<_> = dec
            .decode_stream(OPENMETRICS_1.as_bytes(), &Format::OPEN_METRICS_1_0_0, &opts)
            .collect::<Result<_, _>>()
            .unwrap();
        let om2: Vec<_> = dec
            .decode_stream(OPENMETRICS_2.as_bytes(), &Format::OPEN_METRICS_2_0_0, &opts)
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(om2, om1, "max_data_points={max_data_points}");
        assert_eq!(
            decode_steps(&mut dec, OPENMETRICS_2, &opts, None),
            om1,
            "max_data_points={max_data_points}"
        );
    }
}

#[test]
fn number_points_keep_every_exemplar() {
    let input = "# TYPE a_total counter\n\
        a_total 1 # {id=\"x\"} 2 3 # {id=\"y\"} 4 5.5\n\
        a_total{b=\"c\"} 6 # {id=\"z\"} 7 8\n\
        # TYPE g gauge\n\
        g 1 # {id=\"v\"} 9 10 # {id=\"w\"} 11 12\n\
        # EOF\n";
    let records = decode(input, &DecodeOptions::default()).unwrap();
    let exemplars = records.number_dp_exemplars().unwrap();
    assert_eq!(f64s(exemplars, "double_value"), [2.0, 4.0, 7.0, 9.0, 11.0]);
    assert_eq!(
        timestamps(exemplars, "time_unix_nano"),
        [
            Some(3_000_000_000),
            Some(5_500_000_000),
            Some(8_000_000_000),
            Some(10_000_000_000),
            Some(12_000_000_000),
        ]
    );
    let parent_ids = exemplars.column_by_name("parent_id").unwrap();
    assert_eq!(
        parent_ids
            .as_primitive::<arrow_array::types::UInt32Type>()
            .values()
            .to_vec(),
        [0, 0, 1, 2, 2]
    );
    let attrs = records.number_dp_exemplar_attrs().unwrap();
    assert_eq!(attrs.num_rows(), 5);
}

#[test]
fn scalar_start_timestamps_are_read_for_counters_only() {
    let input = "# TYPE a_total counter\n\
        a_total{i=\"0\"} 1 st@0\n\
        a_total{i=\"1\"} 1 st@2.5\n\
        a_total{i=\"2\"} 1\n\
        # TYPE g gauge\n\
        g 1 st@3\n\
        # EOF\n";
    let records = decode(input, &DecodeOptions::default()).unwrap();
    let points = records.number_data_points().unwrap();
    // Go reads `st@0` as unset.
    assert_eq!(
        timestamps(points, "start_time_unix_nano"),
        [None, Some(2_500_000_000), None, None]
    );
    let parents = points.column_by_name("parent_id").unwrap();
    assert_eq!(
        parents.as_primitive::<UInt16Type>().values().to_vec(),
        [0, 0, 0, 1]
    );
}

#[test]
fn bound_label_on_a_composite_line_is_a_duplicate() {
    let opts = DecodeOptions::default();
    for (input, expected) in [
        (
            "# TYPE h histogram\nh{le=\"1\"} {count:1,sum:1,bucket:[+Inf:1]}\n# EOF\n",
            r#"duplicate or reserved label "le" on metric "h""#,
        ),
        (
            "# TYPE s summary\ns{quantile=\"\"} {count:1,sum:1,quantile:[0.5:1]}\n# EOF\n",
            r#"duplicate or reserved label "quantile" on metric "s""#,
        ),
    ] {
        assert_eq!(
            decode(input, &opts).unwrap_err().to_string(),
            expected,
            "{input}"
        );
    }

    // Without quantiles no flat series gets a second `quantile` label, like in Go.
    let input = "# TYPE s summary\ns{quantile=\"x\"} {count:1,sum:2,quantile:[]}\n# EOF\n";
    let records = decode(input, &opts).unwrap();
    let points = records.summary_data_points().unwrap();
    assert_eq!(f64s(points, "sum"), [2.0]);
    assert_eq!(records.summary_dp_attrs().unwrap().num_rows(), 1);
}

#[test]
fn another_name_starts_another_family() {
    // Go's TestOpenMetrics2ParseFamilyResetOnSuffixedMetric: OpenMetrics 2.0 drops the suffix
    // grouping of OpenMetrics 1.0, so the typed families below get no samples.
    let opts = DecodeOptions::default();
    for series in [
        "foo_total 1",
        "foo_created 1",
        "h_bucket{le=\"+Inf\"} 1",
        "s_count 1",
        "i_info 1",
    ] {
        let typed = format!(
            "# TYPE foo counter\n# TYPE h histogram\n# TYPE s summary\n# TYPE i info\n{series}\n# EOF\n"
        );
        let records = decode(&typed, &opts).unwrap();
        assert_eq!(
            records,
            decode(&format!("{series}\n# EOF\n"), &opts).unwrap(),
            "{series}"
        );
        assert_eq!(records.num_data_points(), 1, "{series}");
    }
}

#[test]
fn chunks_past_the_u16_metric_limit() {
    let mut input = String::new();
    for family in 0..=MAX_METRICS_PER_BATCH {
        input.push_str(&format!(
            "# TYPE h{family} histogram\nh{family} {{count:1,sum:1,bucket:[+Inf:1]}}\n"
        ));
    }
    input.push_str("# EOF\n");
    // Only the metric limit splits.
    let opts = DecodeOptions::default().with_max_data_points_per_batch(usize::MAX);
    let metrics: Vec<_> = ArrowDecoder::new()
        .decode_stream(input.as_bytes(), &Format::OPEN_METRICS_2_0_0, &opts)
        .map(|chunk| chunk.unwrap().num_metrics())
        .collect();
    assert_eq!(metrics, [MAX_METRICS_PER_BATCH, 1]);
}

#[test]
fn parser_state_is_reused_across_scrapes() {
    let mut dec = ArrowDecoder::new();
    let opts = DecodeOptions::default();
    let first = dec
        .decode(OPENMETRICS_2.as_bytes(), &Format::OPEN_METRICS_2_0_0, &opts)
        .unwrap();
    let retained = dec.retained_memory_bytes();
    assert!(dec.om2_state.retained_memory_bytes() > 0);
    for _ in 0..3 {
        let again = dec
            .decode(OPENMETRICS_2.as_bytes(), &Format::OPEN_METRICS_2_0_0, &opts)
            .unwrap();
        assert_eq!(again, first);
        assert_eq!(dec.retained_memory_bytes(), retained);
    }
    // A stepped scrape hands the state through the cursor and back.
    decode_steps(&mut dec, OPENMETRICS_2, &opts, None);
    assert_eq!(dec.retained_memory_bytes(), retained);
    // The decoder counts the state it keeps.
    let state = std::mem::take(&mut dec.om2_state);
    assert_eq!(
        dec.retained_memory_bytes(),
        retained - state.retained_memory_bytes()
    );

    // The state of a cursor started before a larger scrape is smaller, so the decoder keeps the
    // larger one when the cursor ends.
    let mut dec = ArrowDecoder::new();
    let mut stale_cursor = dec
        .start_decode(&Format::OPEN_METRICS_2_0_0, &opts)
        .unwrap();
    dec.decode(OPENMETRICS_2.as_bytes(), &Format::OPEN_METRICS_2_0_0, &opts)
        .unwrap();
    let kept = dec.om2_state.retained_memory_bytes();
    dec.finish_decode(&mut stale_cursor);
    assert_eq!(dec.om2_state.retained_memory_bytes(), kept);
}

#[test]
fn float_histograms_are_dropped_after_their_labels_are_checked() {
    let float = |labels: &str| {
        format!(
            "# TYPE f histogram\n\
             f{{{labels}}} {{count:2.5,sum:1,schema:0,zero_threshold:0,zero_count:0.5,\
             positive_spans:[0:1],positive_buckets:[2.0]}}\n"
        )
    };
    let opts = DecodeOptions::default();
    let records = decode(&format!("{}# EOF\n", float("a=\"1\"")), &opts).unwrap();
    assert!(records.is_empty());
    for (input, expected) in [
        (
            format!("{}# EOF\n", float("a=\"1\",a=\"2\"")),
            r#"duplicate or reserved label "a" on metric "f""#,
        ),
        // A dropped point still counts as a sample of its family.
        (
            format!("{}# HELP f Late.\n# EOF\n", float("a=\"1\"")),
            r#"second HELP line for metric name "f", or HELP reported after samples"#,
        ),
    ] {
        assert_eq!(
            decode(&input, &opts).unwrap_err().to_string(),
            expected,
            "{input}"
        );
    }
}

#[test]
fn mixed_family_lists_the_exponential_row_first() {
    let input = "# TYPE h histogram\n\
        h{a=\"1\"} {count:1,sum:1,bucket:[+Inf:1]}\n\
        h{a=\"2\"} {count:1,sum:1,schema:0,zero_threshold:0,zero_count:1}\n\
        # EOF\n";
    let records = decode(input, &DecodeOptions::default()).unwrap();
    let metrics = records.univariate_metrics().unwrap();
    let types = metrics.column_by_name("metric_type").unwrap();
    assert_eq!(
        types
            .as_primitive::<arrow_array::types::UInt8Type>()
            .values()
            .to_vec(),
        [4, 3]
    );
    assert_eq!(records.histogram_data_points().unwrap().num_rows(), 1);
    assert_eq!(records.exp_histogram_data_points().unwrap().num_rows(), 1);

    // The staged classic point counts against the chunk size.
    let opts = DecodeOptions::default().with_max_data_points_per_batch(1);
    let chunks: Vec<_> = ArrowDecoder::new()
        .decode_stream(input.as_bytes(), &Format::OPEN_METRICS_2_0_0, &opts)
        .map(|chunk| chunk.unwrap().num_data_points())
        .collect();
    assert_eq!(chunks, [1, 1]);
}

#[test]
fn native_point_after_a_classic_one_counts_both_rows() {
    // One gauge row and two rows per family put the classic row of the last family at index
    // 65,535 and its exponential row past the `u16` limit.
    let mut input = String::from("g 1\n");
    for family in 0..MAX_METRICS_PER_BATCH / 2 {
        input.push_str(&format!(
            "# TYPE h{family} histogram\n\
             h{family}{{a=\"1\"}} {{count:1,sum:1,bucket:[+Inf:1]}}\n\
             h{family}{{a=\"2\"}} {{count:1,sum:1,schema:0,zero_threshold:0,zero_count:1}}\n"
        ));
    }
    input.push_str("# EOF\n");
    let opts = DecodeOptions::default().with_max_data_points_per_batch(usize::MAX);
    let chunks: Vec<_> = ArrowDecoder::new()
        .decode_stream(input.as_bytes(), &Format::OPEN_METRICS_2_0_0, &opts)
        .map(|chunk| {
            let chunk = chunk.unwrap();
            (chunk.num_metrics(), chunk.num_data_points())
        })
        .collect();
    assert_eq!(
        chunks,
        [(MAX_METRICS_PER_BATCH, MAX_METRICS_PER_BATCH), (1, 1)]
    );
}

#[test]
fn native_split_flushes_tracked_classic_points() {
    let classic = |a: u8| format!("h{{a=\"{a}\"}} {{count:1,sum:1,bucket:[+Inf:1]}}\n");
    let native = "h{a=\"2\"} {count:1,sum:1,schema:0,zero_threshold:0,zero_count:1}\n";
    let scrape = |first: &str| {
        format!(
            "# TYPE h histogram\n{first}{}{}{native}# EOF\n",
            classic(3),
            classic(4)
        )
    };
    // The native line starts a new chunk after the classic points of `a="3"` and `a="4"`.
    let opts = DecodeOptions::default().with_max_data_points_per_batch(2);
    let mut dec = ArrowDecoder::new();
    let mut tracker = StalenessTracker::new();
    let mut chunks = Vec::new();
    for input in [scrape(&classic(1)), scrape("")] {
        chunks = dec
            .decode_stream_with_staleness(
                input.as_bytes(),
                &Format::OPEN_METRICS_2_0_0,
                &opts,
                &mut tracker,
            )
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    }
    // Only `a="1"` goes stale, on the classic row of the last chunk.
    let last = chunks.last().unwrap();
    let points = last.histogram_data_points().unwrap();
    assert_eq!(points.num_rows(), 1);
    let flags = points.column_by_name("flags").unwrap();
    assert_eq!(
        flags
            .as_primitive::<arrow_array::types::UInt32Type>()
            .value(0),
        DATA_POINT_FLAG_NO_RECORDED_VALUE
    );
    let parent = points.column_by_name("parent_id").unwrap();
    let parent = parent.as_primitive::<UInt16Type>().value(0);
    let types = last.univariate_metrics().unwrap();
    let types = types.column_by_name("metric_type").unwrap();
    assert_eq!(
        types
            .as_primitive::<arrow_array::types::UInt8Type>()
            .value(usize::from(parent)),
        3
    );
}
