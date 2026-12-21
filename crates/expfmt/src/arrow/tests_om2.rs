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
use arrow_array::types::{
    Float64Type, Int32Type, TimestampNanosecondType, UInt16Type, UInt32Type, UInt64Type,
};
use arrow_array::{Array, RecordBatch, StringArray};

use super::*;

/// Every metric type, with classic composite values, `st@` start timestamps, and exemplars.
/// `rpc_seconds{method="put"}` and `queue` repeat, and merge into one point each, like in
/// OpenMetrics 1.0 input. `rpc_seconds{method="odd"}` has a `NaN` and an unparsable bound, which
/// are skipped like in OpenMetrics 1.0.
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
rpc_seconds{method="odd"} {count:2,sum:1,bucket:[NaN:0,bad:0,1:1,+Inf:2]}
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
rpc_seconds_count{method="odd"} 2
rpc_seconds_sum{method="odd"} 1
rpc_seconds_bucket{method="odd",le="NaN"} 0
rpc_seconds_bucket{method="odd",le="bad"} 0
rpc_seconds_bucket{method="odd",le="1"} 1
rpc_seconds_bucket{method="odd",le="+Inf"} 2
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

fn decode_stream(input: &str, opts: &DecodeOptions) -> Vec<Result<OtapMetricRecords, DecodeError>> {
    ArrowDecoder::new()
        .decode_stream(input.as_bytes(), &Format::OPEN_METRICS_2_0_0, opts)
        .collect()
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
    // The payload has composite values and `st@`, which only the OpenMetrics 2.0 parser reads.
    for (policy, format) in [
        (CounterSuffixPolicy::Keep, Format::OPEN_METRICS_2_0_0),
        (CounterSuffixPolicy::Strip, Format::OPEN_METRICS_2_0_0_RC),
    ] {
        let opts = DecodeOptions::default().with_counter_suffix_policy(policy);
        let om2 = ArrowDecoder::new()
            .decode(OPENMETRICS_2.as_bytes(), &format, &opts)
            .unwrap();
        let om1 = decode_om1(OPENMETRICS_1, &opts);
        for (payload_type, batch) in om1.iter() {
            assert_eq!(
                Some(batch),
                om2.get(payload_type),
                "{payload_type:?} differs with {policy:?}"
            );
        }
        assert_eq!(om2, om1);
        assert_eq!(om2.num_data_points(), 13);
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
            assert_eq!(points, 13 - 3 + stale, "{case}");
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

    // A repeat of that line is the same group, so it does not start a new chunk.
    let input = "# TYPE s summary\n\
        s{quantile=\"x\"} {count:1,sum:2,quantile:[]}\n\
        s{quantile=\"x\"} {count:3,sum:4,quantile:[]}\n\
        # EOF\n";
    let chunks: Vec<_> = decode_stream(input, &opts.with_max_data_points_per_batch(1))
        .into_iter()
        .map(|chunk| chunk.unwrap().num_data_points())
        .collect();
    assert_eq!(chunks, [1]);
}

#[test]
fn composite_timestamps_out_of_range() {
    let opts = DecodeOptions::default();
    // `st@0` is unset, like in Go, and so is a start timestamp past the `i64` nanosecond range,
    // like an out-of-range `_created`.
    let input = "# TYPE h histogram\n\
        h{a=\"0\"} {count:1,sum:1,bucket:[+Inf:1]} st@0\n\
        h{a=\"1\"} {count:1,sum:1,bucket:[+Inf:1]} st@9300000000\n\
        h{a=\"2\"} {count:1,sum:1,bucket:[+Inf:1]} st@2.5\n\
        # EOF\n";
    let records = decode(input, &opts).unwrap();
    assert_eq!(
        timestamps(
            records.histogram_data_points().unwrap(),
            "start_time_unix_nano"
        ),
        [None, None, Some(2_500_000_000)]
    );
    for (line, expected) in [
        (
            "h {count:1,sum:1,bucket:[+Inf:1]} 9300000000",
            "timestamp 9300000000000 ms overflows i64 nanoseconds",
        ),
        (
            "h {count:1,sum:1,bucket:[+Inf:1]} st@1 st@2",
            "duplicate start timestamp at byte 57",
        ),
    ] {
        let input = format!("# TYPE h histogram\n{line}\n# EOF\n");
        assert_eq!(decode(&input, &opts).unwrap_err().to_string(), expected);
    }
}

#[test]
fn invalid_composite_starting_a_chunk_fails_without_it() {
    // As SPEC says, the finished chunk is not returned. OpenMetrics 1.0 returns it first.
    let input = "# TYPE h histogram\n\
        h{a=\"1\"} {count:1,sum:1,bucket:[+Inf:1]}\n\
        h{b=\"1\",b=\"2\"} {count:1,sum:1,bucket:[+Inf:1]}\n\
        # EOF\n";
    let results = decode_stream(
        input,
        &DecodeOptions::default().with_max_data_points_per_batch(1),
    );
    let errors: Vec<_> = results
        .iter()
        .map(|result| result.as_ref().map(|_| ()).map_err(ToString::to_string))
        .collect();
    assert_eq!(
        errors,
        [Err(
            r#"duplicate or reserved label "b" on metric "h""#.to_owned()
        )]
    );
}

#[test]
fn replayed_series_keeps_its_timestamps_and_exemplars() {
    // The counter does not fit the chunk after the histogram, so the next step replays it from
    // the parser state.
    let input = "# TYPE h histogram\n\
        h {count:1,sum:1,bucket:[+Inf:1]}\n\
        # TYPE c_total counter\n\
        c_total 1 1700000000 st@1600000000 # {a=\"1\"} 2 1700000000.5 # {a=\"2\"} 3 1700000000.75\n\
        # EOF\n";
    let opts = DecodeOptions::default().with_max_data_points_per_batch(1);
    let chunks = decode_steps(&mut ArrowDecoder::new(), input, &opts, None);
    assert_eq!(chunks.len(), 2);
    let points = chunks[1].number_data_points().unwrap();
    assert_eq!(
        timestamps(points, "start_time_unix_nano"),
        [Some(1_600_000_000_000_000_000)]
    );
    assert_eq!(
        timestamps(points, "time_unix_nano"),
        [Some(1_700_000_000_000_000_000)]
    );
    let exemplars = chunks[1].number_dp_exemplars().unwrap();
    assert_eq!(f64s(exemplars, "double_value"), [2.0, 3.0]);
}

#[test]
fn another_name_starts_another_family() {
    // Go's TestOpenMetrics2ParseFamilyResetOnSuffixedMetric: OpenMetrics 2.0 drops the suffix
    // grouping of OpenMetrics 1.0, so each typed family below gets no samples.
    let opts = DecodeOptions::default();
    for (typed, series) in [
        ("# TYPE foo counter", "foo_total 1"),
        ("# TYPE foo counter", "foo_created 1"),
        ("# TYPE h histogram", "h_bucket{le=\"+Inf\"} 1"),
        ("# TYPE s summary", "s_count 1"),
        ("# TYPE i info", "i_info 1"),
        ("# TYPE g gaugehistogram", "g_gcount 1"),
        // Go's parser also moves to the family of a metadata line without text, and compares
        // raw names, so the series is untyped and keeps its value.
        ("# TYPE h histogram\n# HELP x ", "h 1"),
        ("# TYPE s summary\n# HELP x ", "s 1"),
        ("# TYPE c counter\n# HELP x ", "c 1"),
        ("# TYPE s summary\n# UNIT x ", "s 1"),
        ("# TYPE c counter\n# UNIT x ", "c 1"),
        // `"a\\b"` and `"a\b"` unescape to the same name.
        ("# TYPE \"a\\\\b\" histogram", "{\"a\\b\"} 1"),
    ] {
        let records = decode(&format!("{typed}\n{series}\n# EOF\n"), &opts).unwrap();
        assert_eq!(
            records,
            decode(&format!("{series}\n# EOF\n"), &opts).unwrap(),
            "{typed}"
        );
        assert_eq!(records.num_data_points(), 1, "{typed}");
    }
    // A metadata line with another raw name moves on too, so the help belongs to an untyped
    // family, not to the counter.
    let input = "# TYPE \"a\\\\b\" counter\n# HELP \"a\\b\" x\n{\"a\\b\"} 1\n# EOF\n";
    let untyped = "# HELP \"a\\b\" x\n{\"a\\b\"} 1\n# EOF\n";
    assert_eq!(
        decode(input, &opts).unwrap(),
        decode(untyped, &opts).unwrap()
    );
}

#[test]
fn unit_must_be_utf8() {
    // OpenMetrics 2.0 does not require the unit to be a suffix of the name.
    let err = ArrowDecoder::new()
        .decode(
            b"# UNIT a \xff\na 1\n# EOF\n",
            &Format::OPEN_METRICS_2_0_0,
            &DecodeOptions::default(),
        )
        .unwrap_err();
    assert_eq!(err.to_string(), "invalid UTF-8 at byte 9");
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

    // A live cursor holds the state, and ending a stepped cursor hands its state back.
    let mut dec = ArrowDecoder::new();
    dec.decode(OPENMETRICS_2.as_bytes(), &Format::OPEN_METRICS_2_0_0, &opts)
        .unwrap();
    let mut cursor = dec
        .start_decode_stream(&Format::OPEN_METRICS_2_0_0, &opts)
        .unwrap();
    assert_eq!(dec.om2_state.retained_memory_bytes(), 0);
    let budget = DecodeBudget::default().with_max_entries(1);
    for _ in 0..8 {
        let step = dec
            .step_decode(&mut cursor, OPENMETRICS_2.as_bytes(), budget)
            .unwrap();
        assert_eq!(step, DecodeStep::Pending);
    }
    dec.finish_decode(&mut cursor);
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
        (
            format!("{}# EOF\n", float("__name__=\"x\"")),
            r#"duplicate or reserved label "__name__" on metric "f""#,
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

fn u64s(batch: &RecordBatch, column: &str) -> Vec<u64> {
    let array = batch.column_by_name(column).unwrap();
    array.as_primitive::<UInt64Type>().values().to_vec()
}

/// Values of a plain or dictionary-encoded string column.
pub(super) fn strings(batch: &RecordBatch, column: &str) -> Vec<String> {
    let array = batch.column_by_name(column).unwrap();
    if let Some(array) = array.as_any().downcast_ref::<StringArray>() {
        return (0..array.len())
            .map(|i| array.value(i).to_owned())
            .collect();
    }
    let dictionary = array.as_any_dictionary();
    let values = dictionary
        .values()
        .as_any()
        .downcast_ref::<StringArray>()
        .unwrap();
    dictionary
        .normalized_keys()
        .into_iter()
        .map(|key| values.value(key).to_owned())
        .collect()
}

/// The offsets and dense bucket counts of the `positive` or `negative` side of each point.
fn exp_side(batch: &RecordBatch, side: &str) -> (Vec<i32>, Vec<Vec<u64>>) {
    let side = batch.column_by_name(side).unwrap().as_struct();
    let offsets = side.column_by_name("offset").unwrap();
    let counts = side
        .column_by_name("bucket_counts")
        .unwrap()
        .as_list::<i32>();
    let counts = (0..counts.len())
        .map(|i| {
            let row = counts.value(i);
            row.as_primitive::<UInt64Type>().values().to_vec()
        })
        .collect();
    (
        offsets.as_primitive::<Int32Type>().values().to_vec(),
        counts,
    )
}

#[test]
fn native_histograms_become_exponential_points() {
    let input = "# TYPE h histogram\n\
        h{a=\"1\"} {count:11,sum:12.5,schema:3,zero_threshold:1e-128,zero_count:1,\
        negative_spans:[0:1],negative_buckets:[4],positive_spans:[-1:2,2:1],positive_buckets:[2,3,1]} \
        1700000000 st@1600000000 # {trace_id=\"0102030405060708090a0b0c0d0e0f10\",user=\"y\"} 0.3 1700000000.001\n\
        h{a=\"2\"} {count:1,sum:2.5,schema:0,zero_threshold:1e-128,zero_count:1}\n\
        # EOF\n";
    let opts = DecodeOptions::default().with_track_timestamps_staleness(true);
    let mut dec = ArrowDecoder::new();
    let mut tracker = StalenessTracker::new();
    let records = dec
        .decode_with_staleness(
            input.as_bytes(),
            &Format::OPEN_METRICS_2_0_0,
            &opts,
            &mut tracker,
        )
        .unwrap();
    let points = records.exp_histogram_data_points().unwrap();
    assert_eq!(u64s(points, "count"), [11, 1]);
    assert_eq!(f64s(points, "sum"), [12.5, 2.5]);
    assert_eq!(u64s(points, "zero_count"), [1, 1]);
    let scale = points.column_by_name("scale").unwrap();
    assert_eq!(scale.as_primitive::<Int32Type>().values(), &[3, 0]);
    assert_eq!(
        timestamps(points, "start_time_unix_nano"),
        [Some(1_600_000_000_000_000_000), None]
    );
    assert_eq!(
        timestamps(points, "time_unix_nano"),
        [Some(1_700_000_000_000_000_000), None]
    );
    // Prometheus bucket index i is OTel index i - 1.
    assert_eq!(
        exp_side(points, "positive"),
        (vec![-2, 0], vec![vec![2, 3, 0, 0, 1], vec![]])
    );
    assert_eq!(
        exp_side(points, "negative"),
        (vec![-1, 0], vec![vec![4], vec![]])
    );
    let exemplars = records.exp_histogram_dp_exemplars().unwrap();
    assert_eq!(f64s(exemplars, "double_value"), [0.3]);
    assert_eq!(
        timestamps(exemplars, "time_unix_nano"),
        [Some(1_700_000_000_001_000_000)]
    );
    let trace_id = exemplars.column_by_name("trace_id").unwrap();
    assert_eq!(
        trace_id.as_fixed_size_binary().value(0),
        (1..=16).collect::<Vec<u8>>()
    );
    assert_eq!(
        records
            .exp_histogram_dp_exemplar_attrs()
            .unwrap()
            .num_rows(),
        1
    );
    assert_eq!(records.exp_histogram_dp_attrs().unwrap().num_rows(), 2);

    // Both series disappear, so both get a stale exponential point with no values.
    let stale = dec
        .decode_with_staleness(b"# EOF\n", &Format::OPEN_METRICS_2_0_0, &opts, &mut tracker)
        .unwrap();
    let points = stale.exp_histogram_data_points().unwrap();
    let flags = points.column_by_name("flags").unwrap();
    assert_eq!(
        flags.as_primitive::<UInt32Type>().values(),
        &[DATA_POINT_FLAG_NO_RECORDED_VALUE; 2]
    );
    assert_eq!(u64s(points, "count"), [0, 0]);
    assert_eq!(points.column_by_name("sum").unwrap().null_count(), 2);
}

#[test]
fn native_timestamps_out_of_range() {
    let native = "{count:1,sum:1,schema:0,zero_threshold:0,zero_count:1}";
    let opts = DecodeOptions::default();
    // `st@0` is unset, like in Go, and so is a start timestamp past the `i64` nanosecond range.
    let input = format!(
        "# TYPE h histogram\nh{{a=\"0\"}} {native} st@0\nh{{a=\"1\"}} {native} st@9300000000\n# EOF\n"
    );
    let records = decode(&input, &opts).unwrap();
    let points = records.exp_histogram_data_points().unwrap();
    assert_eq!(points.num_rows(), 2);
    // No point has a start time, so the column is left out.
    assert!(points.column_by_name("start_time_unix_nano").is_none());
    for line in [
        format!("h {native} 9300000000"),
        format!("h {native} # {{a=\"1\"}} 1 9300000000"),
    ] {
        let input = format!("# TYPE h histogram\n{line}\n# EOF\n");
        assert_eq!(
            decode(&input, &opts).unwrap_err().to_string(),
            "timestamp 9300000000000 ms overflows i64 nanoseconds",
            "{line}"
        );
    }

    // As SPEC says, an invalid point that starts a new chunk fails without the finished one.
    let input = format!(
        "# TYPE h histogram\nh{{a=\"1\"}} {native}\nh{{b=\"1\",b=\"2\"}} {native}\n# EOF\n"
    );
    let errors: Vec<_> = decode_stream(&input, &opts.with_max_data_points_per_batch(1))
        .iter()
        .map(|result| result.as_ref().map(|_| ()).map_err(ToString::to_string))
        .collect();
    assert_eq!(
        errors,
        [Err(
            r#"duplicate or reserved label "b" on metric "h""#.to_owned()
        )]
    );
}

#[test]
fn native_family_fills_the_u16_metric_limit() {
    // 65,535 one-point families, then a family with two native points takes the last row, and
    // the next family starts a new chunk.
    let native = "{count:1,sum:1,schema:0,zero_threshold:0,zero_count:1}";
    let mut input = String::new();
    for family in 0..MAX_METRICS_PER_BATCH {
        input.push_str(&format!("# TYPE h{family} histogram\nh{family} {native}\n"));
    }
    let last = MAX_METRICS_PER_BATCH - 1;
    input.push_str(&format!("h{last}{{a=\"2\"}} {native}\n"));
    input.push_str(&format!("# TYPE next histogram\nnext {native}\n# EOF\n"));
    let opts = DecodeOptions::default().with_max_data_points_per_batch(usize::MAX);
    let chunks: Vec<_> = decode_stream(&input, &opts)
        .into_iter()
        .map(|chunk| {
            let chunk = chunk.unwrap();
            (chunk.num_metrics(), chunk.num_data_points())
        })
        .collect();
    assert_eq!(
        chunks,
        [(MAX_METRICS_PER_BATCH, MAX_METRICS_PER_BATCH + 1), (1, 1)]
    );
}

#[test]
fn exemplar_labels_are_sorted_and_checked_for_duplicates() {
    let native = "{count:1,sum:1,schema:0,zero_threshold:0,zero_count:1}";
    // `a` is interned before `z`, so the first exemplar's labels come out of key order and get
    // sorted. Its `span_id` goes to the span ID column.
    let input = format!(
        "# TYPE h histogram\nh{{a=\"1\"}} {native} \
        # {{z=\"1\",span_id=\"0102030405060708\",a=\"x\"}} 1 1 # {{b=\"y\"}} 2 2\n# EOF\n"
    );
    let records = decode(&input, &DecodeOptions::default()).unwrap();
    let exemplars = records.exp_histogram_dp_exemplars().unwrap();
    let span_id = exemplars.column_by_name("span_id").unwrap();
    assert_eq!(
        span_id.as_fixed_size_binary().value(0),
        (1..=8).collect::<Vec<u8>>()
    );
    let attrs = records.exp_histogram_dp_exemplar_attrs().unwrap();
    let parents = attrs.column_by_name("parent_id").unwrap();
    assert_eq!(parents.as_primitive::<UInt32Type>().values(), &[0, 0, 1]);
    assert_eq!(strings(attrs, "key"), ["a", "z", "b"]);
    assert_eq!(strings(attrs, "str"), ["x", "1", "y"]);

    // Only the sort finds a duplicate label that isn't next to its first use.
    let input =
        format!("# TYPE h histogram\nh {native} # {{a=\"1\",z=\"2\",a=\"3\"}} 1 1\n# EOF\n");
    assert_eq!(
        decode(&input, &DecodeOptions::default())
            .unwrap_err()
            .to_string(),
        r#"duplicate or reserved label "a" on metric "h""#
    );
}

#[test]
fn stale_point_goes_on_the_row_of_a_timed_native_point() {
    // Without `track_timestamps_staleness`, a native point with a timestamp isn't tracked, but its
    // family row still takes the stale point of a series that disappeared from the family.
    let native = "{count:1,sum:1,schema:0,zero_threshold:0,zero_count:1}";
    let opts = DecodeOptions::default().with_track_timestamps_staleness(false);
    let mut dec = ArrowDecoder::new();
    let mut tracker = StalenessTracker::new();
    for (input, flags) in [
        (
            format!(
                "# TYPE h histogram\nh{{a=\"untimed\"}} {native}\nh{{a=\"timed\"}} {native} 1700000000\n# EOF\n"
            ),
            None,
        ),
        (
            format!("# TYPE h histogram\nh{{a=\"timed\"}} {native} 1700000001\n# EOF\n"),
            Some(vec![0, DATA_POINT_FLAG_NO_RECORDED_VALUE]),
        ),
    ] {
        let records = dec
            .decode_with_staleness(
                input.as_bytes(),
                &Format::OPEN_METRICS_2_0_0,
                &opts,
                &mut tracker,
            )
            .unwrap();
        assert_eq!(records.num_metrics(), 1, "{input}");
        let points = records.exp_histogram_data_points().unwrap();
        let column = points.column_by_name("flags");
        assert_eq!(
            column.map(|flags| flags.as_primitive::<UInt32Type>().values().to_vec()),
            flags
        );
        let parents = points.column_by_name("parent_id").unwrap();
        assert_eq!(parents.as_primitive::<UInt16Type>().values(), &[0, 0]);
    }
}
