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

//! [`DecodeCursor::samples_scraped`] against the samples Go's scrape loop counts for the same
//! input.

use std::path::Path;

#[cfg(feature = "dto")]
use super::tests_proto::{
    classic_histogram, encode, family, gauge, histogram_metric, labels, native, span,
};
use super::*;
#[cfg(feature = "dto")]
use crate::dto;

fn decode_count(input: &[u8], format: &Format, max_data_points: usize) -> (u64, bool) {
    let opts = DecodeOptions::new()
        .with_timestamp_ms(1)
        .with_max_data_points_per_batch(max_data_points);
    let mut dec = ArrowDecoder::new();
    let mut cursor = dec.start_decode_stream(format, &opts).unwrap();
    let budget = DecodeBudget::default().with_max_entries(1);
    loop {
        match dec.step_decode(&mut cursor, input, budget) {
            Ok(DecodeStep::Done) => return (cursor.samples_scraped(), false),
            Ok(DecodeStep::Pending | DecodeStep::Batch(_)) => {}
            Err(_) => return (cursor.samples_scraped(), true),
        }
    }
}

#[test]
fn samples_scraped_matches_go_on_real_payloads() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    for (path, format) in [
        ("expfmt/text", Format::TEXT),
        ("expfmt/protobuf", Format::PROTO_DELIM),
    ] {
        let input = std::fs::read(testdata.join(path)).unwrap();
        // Go's scrape loop counts 248 samples in both.
        let got = decode_count(&input, &format, usize::MAX);
        assert_eq!(got, (248, false), "{path}");
    }
}

#[test]
fn samples_scraped_counts_go_fields() {
    let cases: [(&str, Format, u64); 5] = [
        ("a 1\nb 2\n", Format::TEXT, 2),
        (
            "# TYPE h histogram\nh_bucket{le=\"1\"} 1\nh_bucket{le=\"+Inf\"} 2\nh_sum 3\nh_count 2\n",
            Format::TEXT,
            4,
        ),
        // `_created` is a start timestamp, not a sample.
        (
            "# TYPE c counter\nc_total 1\nc_created 1000\n# EOF\n",
            Format::OPEN_METRICS_1_0_0,
            1,
        ),
        (
            "# TYPE h histogram\nh {count:2,sum:3,bucket:[1:1,+Inf:2]}\n# EOF\n",
            Format::OPEN_METRICS_2_0_0,
            4,
        ),
        // A native histogram is one sample, even with classic buckets next to it.
        (
            "# TYPE h histogram\n\
             h{a=\"1\"} {count:3,sum:6,schema:0,zero_threshold:0.001,zero_count:0,\
             positive_spans:[0:2],positive_buckets:[1,2],bucket:[1:2,+Inf:3]}\n\
             h{a=\"2\"} {count:2,sum:3,bucket:[1:1,+Inf:2]}\n\
             h{a=\"3\"} {count:3,sum:6,schema:0,zero_threshold:0.001,zero_count:0,\
             positive_spans:[0:2],positive_buckets:[1,2]}\n\
             x 1\n# EOF\n",
            Format::OPEN_METRICS_2_0_0,
            7,
        ),
    ];
    for (input, format, want) in cases {
        for max_data_points in [usize::MAX, 1] {
            let got = decode_count(input.as_bytes(), &format, max_data_points);
            assert_eq!(got, (want, false), "{max_data_points}, {input:?}");
        }
    }
}

#[test]
fn samples_scraped_resets_per_scrape_and_keeps_partial_count_on_error() {
    let mut dec = ArrowDecoder::new();
    let opts = DecodeOptions::new().with_timestamp_ms(1);
    let budget = DecodeBudget::default();

    let mut cursor = dec.start_decode_stream(&Format::TEXT, &opts).unwrap();
    while !matches!(
        dec.step_decode(&mut cursor, b"a 1\nb 2\n", budget).unwrap(),
        DecodeStep::Done
    ) {}
    assert_eq!(cursor.samples_scraped(), 2);

    let input = b"a 1\nb{ 2\n";
    let mut cursor = dec.start_decode_stream(&Format::TEXT, &opts).unwrap();
    loop {
        match dec.step_decode(&mut cursor, input, budget) {
            Ok(DecodeStep::Done) => panic!("decoding malformed input succeeded"),
            Ok(_) => {}
            Err(_) => break,
        }
    }
    assert_eq!(cursor.samples_scraped(), 1);
}

#[test]
fn samples_scraped_counts_a_rejected_composite_in_full() {
    // Go fails on the duplicate label at the first series of `h` and reports 2.
    let input =
        b"a 1\n# TYPE h histogram\nh{x=\"5\",x=\"6\"} {count:2,sum:3,bucket:[1:1,+Inf:2]}\n# EOF\n";
    let (got, failed) = decode_count(input, &Format::OPEN_METRICS_2_0_0, usize::MAX);
    assert!(failed);
    assert_eq!(got, 5);
}

#[cfg(feature = "dto")]
fn summary(pairs: &[(&str, &str)], quantiles: usize) -> dto::Metric {
    dto::Metric {
        label: labels(pairs),
        summary: Some(dto::Summary {
            quantile: vec![dto::Quantile::default(); quantiles],
            ..dto::Summary::default()
        }),
        ..dto::Metric::default()
    }
}

#[cfg(feature = "dto")]
#[test]
fn samples_scraped_counts_go_fields_of_protobuf_metrics() {
    use dto::MetricType::{GaugeHistogram, Histogram, Summary};

    const INF: f64 = f64::INFINITY;
    let classic = |buckets: &[(f64, u64)]| classic_histogram(&[], buckets, 2, 3.0);
    let native_with_classic_buckets = histogram_metric(
        &[],
        dto::Histogram {
            bucket: classic(&[(1.0, 1), (INF, 2)]).histogram.unwrap().bucket,
            ..native(0, vec![span(0, 1)], vec![1])
        },
    );
    for (case, metric_type, metric, want) in [
        ("no quantiles", Summary, summary(&[], 0), 2),
        ("two quantiles", Summary, summary(&[], 2), 4),
        ("no buckets", Histogram, classic(&[]), 3),
        ("no +Inf bucket", Histogram, classic(&[(1.0, 1)]), 4),
        ("+Inf bucket", Histogram, classic(&[(1.0, 1), (INF, 2)]), 4),
        // Go stops reading buckets at the first `+Inf`.
        (
            "bucket after +Inf",
            Histogram,
            classic(&[(1.0, 1), (INF, 2), (2.0, 2)]),
            4,
        ),
        ("gauge", GaugeHistogram, classic(&[(1.0, 1)]), 4),
        ("native", Histogram, native_with_classic_buckets, 1),
    ] {
        let input = encode(&[family("m", "", metric_type, vec![metric])]);
        let got = decode_count(&input, &Format::PROTO_DELIM, usize::MAX);
        assert_eq!(got, (want, false), "{metric_type:?}, {case}");
    }
}

#[cfg(feature = "dto")]
#[test]
fn samples_scraped_counts_a_rejected_protobuf_metric_in_full() {
    // Go fails on the duplicate label at the first series of the metric and reports 2.
    let duplicate = [("x", "5"), ("x", "6")];
    let histogram = classic_histogram(&duplicate, &[(1.0, 1), (f64::INFINITY, 2)], 2, 3.0);
    for (metric_type, metric, want) in [
        (dto::MetricType::Summary, summary(&duplicate, 3), 1 + 5),
        (dto::MetricType::Histogram, histogram, 1 + 4),
    ] {
        let input = encode(&[
            family("a", "", dto::MetricType::Gauge, vec![gauge(&[], 1.0)]),
            family("m", "", metric_type, vec![metric]),
        ]);
        let got = decode_count(&input, &Format::PROTO_DELIM, usize::MAX);
        assert_eq!(got, (want, true), "{metric_type:?}");
    }
}

/// The count when the first batch is returned.
fn count_at_first_batch(input: &[u8], format: &Format, max_data_points: usize) -> u64 {
    let opts = DecodeOptions::new().with_max_data_points_per_batch(max_data_points);
    let mut dec = ArrowDecoder::new();
    let mut cursor = dec.start_decode_stream(format, &opts).unwrap();
    loop {
        match dec.step_decode(&mut cursor, input, DecodeBudget::default()) {
            Ok(DecodeStep::Pending) => {}
            Ok(DecodeStep::Batch(_)) => return cursor.samples_scraped(),
            res => panic!("no batch: {res:?}"),
        }
    }
}

#[test]
fn samples_scraped_leaves_out_a_series_parked_for_the_next_batch() {
    let input = b"# TYPE h histogram\nh_bucket{le=\"+Inf\"} 2\nh_sum 3\nh_count 2\na 1\n";
    assert_eq!(count_at_first_batch(input, &Format::TEXT, 1), 3);
    assert_eq!(decode_count(input, &Format::TEXT, 1), (4, false));
}

#[cfg(feature = "dto")]
#[test]
fn samples_scraped_leaves_out_a_protobuf_metric_parked_for_the_next_batch() {
    let families: Vec<_> = (0..=MAX_METRICS_PER_BATCH)
        .map(|i| {
            let name = format!("m{i}");
            family(&name, "", dto::MetricType::Gauge, vec![gauge(&[], 1.0)])
        })
        .collect();
    let input = encode(&families);
    let total = families.len() as u64;
    let format = Format::PROTO_DELIM;
    assert_eq!(count_at_first_batch(&input, &format, usize::MAX), total - 1);
    assert_eq!(decode_count(&input, &format, usize::MAX), (total, false));
}

#[test]
fn samples_scraped_leaves_out_drained_stale_points() {
    let mut dec = ArrowDecoder::new();
    let mut tracker = StalenessTracker::new();
    for (input, want_samples, want_points) in [("a 1\nb 2\n", 2, 2), ("a 1\n", 1, 2)] {
        let opts = DecodeOptions::new().with_timestamp_ms(1);
        let mut cursor = dec.start_decode_stream(&Format::TEXT, &opts).unwrap();
        let mut points = 0;
        loop {
            let budget = DecodeBudget::default();
            match dec
                .step_decode_with_staleness(&mut cursor, input.as_bytes(), budget, &mut tracker)
                .unwrap()
            {
                DecodeStep::Done => break,
                DecodeStep::Pending => {}
                DecodeStep::Batch(batch) => points += batch.num_data_points(),
            }
        }
        assert_eq!(
            (cursor.samples_scraped(), points),
            (want_samples, want_points),
            "{input:?}"
        );
    }
}

#[test]
fn samples_scraped_counts_dropped_untyped_series() {
    let opts = DecodeOptions::new().with_untyped_policy(UntypedPolicy::Drop);
    let mut dec = ArrowDecoder::new();
    let cases = [
        (Format::TEXT, b"a 1\n".to_vec()),
        #[cfg(feature = "dto")]
        (
            Format::PROTO_DELIM,
            encode(&[family(
                "a",
                "",
                dto::MetricType::Untyped,
                vec![dto::Metric {
                    untyped: Some(dto::Untyped { value: 1.0 }),
                    ..dto::Metric::default()
                }],
            )]),
        ),
    ];
    for (format, input) in cases {
        assert_eq!(
            dec.decode(&input, &format, &opts)
                .unwrap()
                .num_data_points(),
            0
        );
        let mut cursor = dec.start_decode(&format, &opts).unwrap();
        while !cursor.is_done() {
            dec.step_decode(&mut cursor, &input, DecodeBudget::default())
                .unwrap();
        }
        assert_eq!(cursor.samples_scraped(), 1, "{format:?}");
    }
}

#[test]
fn samples_scraped_follows_a_single_batch_decode_until_it_is_abandoned() {
    let mut dec = ArrowDecoder::new();
    let mut cursor = dec
        .start_decode(&Format::TEXT, &DecodeOptions::new())
        .unwrap();
    assert_eq!(cursor.samples_scraped(), 0);
    for want in 1..=2 {
        let budget = DecodeBudget::default().with_max_entries(1);
        let step = dec.step_decode(&mut cursor, b"a 1\nb 2\nc 3\n", budget);
        assert!(matches!(step, Ok(DecodeStep::Pending)));
        assert_eq!(cursor.samples_scraped(), want);
    }
    dec.finish_decode(&mut cursor);
    assert!(cursor.is_done());
    assert_eq!(cursor.samples_scraped(), 2);
}
