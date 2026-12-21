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

//! Exercise the protobuf sample API from outside the crate.

use prometheus_expfmt::protobuf::{CounterResetHint, HistogramRef, ProtobufSamples, SampleValue};

const BODY: &[u8] = include_bytes!("../../../testdata/textparse/TestProtobufParse.pb");

#[test]
fn reads_samples_from_the_go_reference_scrape() {
    let mut reader = ProtobufSamples::new(BODY);

    let sample = reader.next_sample().unwrap().unwrap();
    assert_eq!(sample.value, SampleValue::Scalar(1.0));
    assert_eq!(sample.timestamp_ms, None);
    assert!(sample.labels().eq([
        ("__name__", "go_build_info"),
        ("checksum", ""),
        ("path", "github.com/prometheus/client_golang"),
        ("version", "(devel)"),
    ]));

    let mut float_histograms = 0;
    while let Some(sample) = reader.next_sample().unwrap() {
        let (_, name) = sample.labels().next().unwrap();
        let hint = match name {
            "test_float_histogram" => CounterResetHint::Unknown,
            "test_gauge_float_histogram" => CounterResetHint::Gauge,
            _ => continue,
        };
        let SampleValue::Histogram(HistogramRef::Float(histogram)) = sample.value else {
            panic!("{name} must be a float native histogram");
        };
        assert_eq!(sample.timestamp_ms, Some(1234568));
        assert_eq!(histogram.counter_reset_hint, hint);
        assert_eq!(histogram.count, 175.0);
        assert_eq!(histogram.positive_buckets, [1.0, 2.0, -1.0, -1.0]);
        float_histograms += 1;
    }
    assert_eq!(float_histograms, 2);
}

#[test]
fn invalid_length_prefix_is_reported_once() {
    let mut reader = ProtobufSamples::new(b"\x80");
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
