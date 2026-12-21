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

//! Integration tests decoding Go's OpenMetrics 2.0 parser fixtures with
//! `prometheus_expfmt::arrow::ArrowDecoder` and checking the output against `otel-arrow-dfe-pdata`
//! schema checks and OTLP semantic equivalence.

use std::fs;
use std::path::{Path, PathBuf};

use otel_arrow_dfe_pdata::otap::{Metrics, OtapArrowRecords, OtapBatchStore};
use otel_arrow_dfe_pdata::proto::OtlpProtoMessage;
use otel_arrow_dfe_pdata::proto::opentelemetry::arrow::v1::ArrowPayloadType;
use otel_arrow_dfe_pdata::proto::opentelemetry::metrics::v1::metric;
use otel_arrow_dfe_pdata::schema::payloads;
use otel_arrow_dfe_pdata::testing::equiv::assert_equivalent;
use otel_arrow_dfe_pdata::testing::round_trip::otap_to_otlp;
use prometheus_expfmt::arrow::{
    ArrowDecoder, DATA_POINT_FLAG_NO_RECORDED_VALUE, DecodeError, DecodeOptions, OtapMetricRecords,
    StalenessTracker,
};
use prometheus_expfmt::format::Format;

fn to_otap_arrow_records(records: &OtapMetricRecords) -> OtapArrowRecords {
    let mut store = Metrics::new();
    for (payload_type, batch) in records.iter() {
        let wire_type = ArrowPayloadType::try_from(payload_type.as_i32())
            .expect("MetricPayloadType matches ArrowPayloadType wire discriminant");
        payloads::get(wire_type)
            .check_match(batch)
            .unwrap_or_else(|err| panic!("upstream OTAP schema rejected {payload_type:?}: {err}"));
        store
            .set(wire_type, batch.clone())
            .unwrap_or_else(|err| panic!("OTAP batch store rejected {payload_type:?}: {err}"));
    }
    OtapArrowRecords::Metrics(store)
}

/// OTLP after a transport-optimized ID encoding round trip.
fn to_otlp(records: &OtapMetricRecords) -> OtlpProtoMessage {
    let mut otap = to_otap_arrow_records(records);
    otap.encode_transport_optimized()
        .expect("transport optimize succeeds");
    otap.decode_transport_optimized_ids()
        .expect("transport decode IDs succeeds");
    otap_to_otlp(&otap)
}

/// Counts the stale points in `message`, checking that every point is stale and that stale
/// exponential points carry no values.
fn stale_points(message: OtlpProtoMessage) -> usize {
    let OtlpProtoMessage::Metrics(data) = message else {
        panic!("expected OTLP MetricsData");
    };
    let mut points = 0;
    for resource in &data.resource_metrics {
        for m in resource
            .scope_metrics
            .iter()
            .flat_map(|scope| &scope.metrics)
        {
            let flags: Vec<u32> = match &m.data {
                Some(metric::Data::Gauge(g)) => g.data_points.iter().map(|p| p.flags).collect(),
                Some(metric::Data::Sum(s)) => s.data_points.iter().map(|p| p.flags).collect(),
                Some(metric::Data::Summary(s)) => s.data_points.iter().map(|p| p.flags).collect(),
                Some(metric::Data::Histogram(h)) => h.data_points.iter().map(|p| p.flags).collect(),
                Some(metric::Data::ExponentialHistogram(h)) => {
                    for p in &h.data_points {
                        assert_eq!(
                            (p.count, p.zero_count, p.scale, p.zero_threshold, p.sum),
                            (0, 0, 0, 0.0, None),
                            "{}",
                            m.name
                        );
                    }
                    h.data_points.iter().map(|p| p.flags).collect()
                }
                other => panic!("unexpected metric data: {other:?}"),
            };
            assert!(
                flags
                    .iter()
                    .all(|&flag| flag == DATA_POINT_FLAG_NO_RECORDED_VALUE),
                "{}",
                m.name
            );
            points += flags.len();
        }
    }
    points
}

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

/// The `*.om2.txt` inputs of Go's OpenMetrics 2.0 parser tests in `testdata/<dir>`, sorted.
fn fixtures(dir: &str) -> Vec<PathBuf> {
    let mut paths: Vec<_> = fs::read_dir(testdata().join(dir))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.to_string_lossy().ends_with(".om2.txt"))
        .collect();
    paths.sort();
    paths
}

#[test]
fn decodes_go_openmetrics2_fixtures_into_valid_otap() {
    let opts = DecodeOptions::new().with_timestamp_ms(1_700_000_000_000);
    let stream_opts = opts.with_max_data_points_per_batch(3);
    let track_opts = opts.with_track_timestamps_staleness(true);
    let mut decoder = ArrowDecoder::new();
    let mut tracker = StalenessTracker::new();
    let mut decoded = 0;
    let mut empty = Vec::new();
    let mut rejected = Vec::new();
    let mut stale_total = 0;
    for path in fixtures("textparse") {
        let input = fs::read(&path).unwrap();
        let name = path.file_name().unwrap().to_string_lossy();
        // Go's parser output for the input ends with `error` when Go rejects it.
        let go_output = fs::read(testdata().join("om2parse/textparse").join(&*name)).unwrap();
        if go_output
            .split(|&byte| byte == b'\n')
            .any(|line| line == b"error")
        {
            let result = decoder.decode(&input, &Format::OPEN_METRICS_2_0_0, &opts);
            assert!(result.is_err(), "{name}");
            rejected.push(name.to_string());
            continue;
        }
        let records = decoder
            .decode(&input, &Format::OPEN_METRICS_2_0_0, &opts)
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        let streamed: Vec<_> = decoder
            .decode_stream(&input, &Format::OPEN_METRICS_2_0_0, &stream_opts)
            .map(|chunk| to_otlp(&chunk.unwrap()))
            .collect();
        if records.is_empty() {
            // Only float histograms, which are dropped.
            assert!(streamed.is_empty(), "{name}");
            empty.push(name.to_string());
        } else {
            let single = otap_to_otlp(&to_otap_arrow_records(&records));
            assert_equivalent(&[single], &streamed);
        }

        // An empty next scrape of the same target marks every point stale, as all are tracked.
        let tracked = decoder
            .decode_with_staleness(
                &input,
                &Format::OPEN_METRICS_2_0_0,
                &track_opts,
                &mut tracker,
            )
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        let stale = decoder
            .decode_with_staleness(
                b"# EOF\n",
                &Format::OPEN_METRICS_2_0_0,
                &track_opts,
                &mut tracker,
            )
            .unwrap();
        let stale = if stale.is_empty() {
            0
        } else {
            stale_points(to_otlp(&stale))
        };
        assert_eq!(stale, tracked.num_data_points(), "{name}");
        stale_total += stale;
        decoded += 1;
    }
    assert_eq!(decoded, 49);
    assert!(stale_total > 0);
    assert_eq!(
        empty,
        [
            "TestOpenMetrics2ParseFloatHistogram.om2.txt",
            "TestOpenMetrics2ParseNativeHistogramIntVsFloatDiscriminator_01.om2.txt",
            "TestOpenMetrics2ParseNativeHistogramIntVsFloatDiscriminator_02.om2.txt",
            "TestOpenMetrics2ParseNativeHistogramIntVsFloatDiscriminator_03.om2.txt",
            "TestOpenMetrics2ParseNativeHistogramIntVsFloatDiscriminator_04.om2.txt",
            "TestOpenMetrics2ParseNativeHistogramIntVsFloatDiscriminator_05.om2.txt",
        ]
    );
    assert_eq!(
        rejected,
        ["TestOpenMetrics2ParseUnsortedClassicBucketsRejected.om2.txt"]
    );
}

#[test]
fn rejects_go_openmetrics2_error_fixtures_for_the_same_reason() {
    let mut decoder = ArrowDecoder::new();
    let mut rejected = 0;
    for path in fixtures("om2errors") {
        let input = fs::read(&path).unwrap();
        let want = fs::read_to_string(path.with_extension("").with_extension("err")).unwrap();
        let err = decoder
            .decode(&input, &Format::OPEN_METRICS_2_0_0, &DecodeOptions::new())
            .unwrap_err();
        // These errors are shared by every parser and do not carry Go's wording.
        let same_reason = match want.as_str() {
            "invalid UTF-8 metric name" | "invalid UTF-8 label name" => {
                matches!(err, DecodeError::InvalidUtf8 { .. })
            }
            "metric name must not be empty"
            | "metric name must be the first item in the label set" => {
                matches!(err, DecodeError::InvalidMetricName { .. })
            }
            _ => err.to_string().contains(&want),
        };
        assert!(
            same_reason,
            "{}: got {err}, Go fails with {want:?}",
            path.display()
        );
        rejected += 1;
    }
    assert_eq!(rejected, 41);
}
