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

//! Exercise the public sample cursor against the pinned Go differential fixtures.
//! Only metadata, exemplars, start timestamps, and raw series identifiers are
//! removed from the reference output: every exposed sample field is compared.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use prometheus_expfmt::format::{EscapingScheme, Format};
use prometheus_expfmt::samples::{DecodeError, HistogramRef, SampleValue, Samples, Span};

fn quote(out: &mut Vec<u8>, bytes: &[u8]) {
    out.push(b'"');
    for &byte in bytes {
        match byte {
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'"' => out.extend_from_slice(b"\\\""),
            0..0x20 | 0x7f => write!(out, "\\x{byte:02x}").unwrap(),
            _ => out.push(byte),
        }
    }
    out.push(b'"');
}

fn spans_text(spans: &[Span]) -> String {
    let spans: Vec<_> = spans
        .iter()
        .map(|span| format!("{}:{}", span.offset, span.length))
        .collect();
    format!("[{}]", spans.join(","))
}

fn ints_text(values: &[i64]) -> String {
    let values: Vec<_> = values.iter().map(i64::to_string).collect();
    format!("[{}]", values.join(","))
}

fn floats_text(values: &[f64]) -> String {
    let values: Vec<_> = values
        .iter()
        .map(|value| format!("{:016x}", value.to_bits()))
        .collect();
    format!("[{}]", values.join(","))
}

fn timestamp_text(timestamp: Option<i64>) -> String {
    timestamp.map_or_else(|| "-".to_owned(), |value| value.to_string())
}

fn assert_fused(samples: &mut Samples<'_>) {
    for _ in 0..3 {
        assert!(samples.next_sample().unwrap().is_none());
    }
}

/// Uses only the public cursor; retaining no borrowed sample across advancement.
fn render(input: &[u8], format: &Format) -> Vec<u8> {
    let mut samples = Samples::new(input, format).unwrap();
    let mut out = Vec::new();
    loop {
        let sample = match samples.next_sample() {
            Ok(Some(sample)) => sample,
            Ok(None) => {
                assert_fused(&mut samples);
                return out;
            }
            Err(error) => {
                assert!(matches!(error, DecodeError::InvalidData(_)), "{error}");
                out.extend_from_slice(b"error\n");
                assert_fused(&mut samples);
                return out;
            }
        };
        let timestamp = timestamp_text(sample.timestamp_ms);
        match sample.value {
            SampleValue::Scalar(value) => {
                write!(out, "series {:016x} {timestamp}", value.to_bits()).unwrap();
            }
            SampleValue::Histogram(histogram) => {
                write!(out, "histogram {timestamp}").unwrap();
                match histogram {
                    HistogramRef::Int(histogram) => write!(
                        out,
                        " int schema={} count={} sum={:016x} zero_threshold={:016x} zero_count={} hint={} pos_spans={} pos={} neg_spans={} neg={} custom={}",
                        histogram.schema,
                        histogram.count,
                        histogram.sum.to_bits(),
                        histogram.zero_threshold.to_bits(),
                        histogram.zero_count,
                        histogram.counter_reset_hint as u8,
                        spans_text(&histogram.positive_spans),
                        ints_text(&histogram.positive_buckets),
                        spans_text(&histogram.negative_spans),
                        ints_text(&histogram.negative_buckets),
                        floats_text(&histogram.custom_values),
                    ),
                    HistogramRef::Float(histogram) => write!(
                        out,
                        " float schema={} count={:016x} sum={:016x} zero_threshold={:016x} zero_count={:016x} hint={} pos_spans={} pos={} neg_spans={} neg={} custom={}",
                        histogram.schema,
                        histogram.count.to_bits(),
                        histogram.sum.to_bits(),
                        histogram.zero_threshold.to_bits(),
                        histogram.zero_count.to_bits(),
                        histogram.counter_reset_hint as u8,
                        spans_text(&histogram.positive_spans),
                        floats_text(&histogram.positive_buckets),
                        spans_text(&histogram.negative_spans),
                        floats_text(&histogram.negative_buckets),
                        floats_text(&histogram.custom_values),
                    ),
                }
                .unwrap();
            }
        }
        for (name, value) in sample.labels() {
            out.push(b' ');
            quote(&mut out, name.as_bytes());
            out.push(b'=');
            quote(&mut out, value.as_bytes());
        }
        out.push(b'\n');
    }
}

/// Removes one quoted raw identifier, without decoding or rewriting its suffix.
/// Reference identifiers can contain spaces, escaped quotes, or non-UTF-8 bytes.
fn without_raw_identifier(line: &[u8], prefix: &[u8]) -> Vec<u8> {
    assert!(line.starts_with(prefix));
    assert_eq!(line.get(prefix.len()), Some(&b'"'));
    let mut cursor = prefix.len() + 1;
    loop {
        match line.get(cursor).expect("unterminated reference identifier") {
            b'\\' => cursor += 2,
            b'"' => break,
            _ => cursor += 1,
        }
    }
    assert_eq!(line.get(cursor + 1), Some(&b' '));
    let mut projected = prefix.to_vec();
    projected.extend_from_slice(&line[cursor + 2..]);
    projected
}

fn project_reference(reference: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if reference.is_empty() {
        return out;
    }
    for line in reference
        .strip_suffix(b"\n")
        .unwrap_or(reference)
        .split(|&byte| byte == b'\n')
    {
        if line.starts_with(b"series ") {
            out.extend_from_slice(&without_raw_identifier(line, b"series "));
        } else if line.starts_with(b"histogram ") {
            out.extend_from_slice(&without_raw_identifier(line, b"histogram "));
        } else if line == b"error" {
            out.extend_from_slice(line);
        } else {
            assert!(
                [
                    &b"help "[..],
                    &b"type "[..],
                    &b"unit "[..],
                    &b"comment "[..],
                    &b"exemplar "[..],
                    &b"st "[..],
                ]
                .iter()
                .any(|prefix| line.starts_with(prefix)),
                "unexpected reference entry: {:?}",
                String::from_utf8_lossy(line),
            );
            continue;
        }
        out.push(b'\n');
    }
    out
}

fn expected_files(dir: &Path, files: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            expected_files(&path, files);
        } else {
            files.push(path);
        }
    }
}

fn assert_matches_go(dir: &str, formats: &[Format]) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let expected_root = root.join(dir);
    let mut files = Vec::new();
    expected_files(&expected_root, &mut files);
    files.sort();
    assert!(!files.is_empty(), "no reference fixtures in {dir}");
    for path in files {
        let relative = path.strip_prefix(&expected_root).unwrap();
        let reference = fs::read(&path).unwrap();
        let expected = project_reference(&reference);
        let input = fs::read(root.join(relative)).unwrap();
        for format in formats {
            let actual = render(&input, format);
            // Exact bytes compare scalar bits, every histogram field, timestamps,
            // decoded labels (including order), and the terminal error if present.
            assert_eq!(
                actual,
                expected,
                "{dir}/{} ({format})\nactual:\n{}\nexpected:\n{}",
                relative.display(),
                String::from_utf8_lossy(&actual),
                String::from_utf8_lossy(&expected),
            );
        }
    }
}

#[test]
fn accepts_resolved_scrape_formats() {
    use prometheus_expfmt::format::resolve_scrape_format;

    for header in [
        "text/plain",
        "text/plain; version=0.0.4",
        "text/plain; version=1.0.0; escaping=allow-utf-8",
        "application/openmetrics-text; version=0.0.1",
        "application/openmetrics-text; version=1.0.0",
        "application/openmetrics-text; version=2.0.0-rc",
        "application/openmetrics-text; version=2.0.0",
    ] {
        let resolved = resolve_scrape_format(Some(header), None, true).unwrap();
        assert!(resolved.warning.is_none());
        let mut samples = Samples::new(b"up 1\n# EOF\n", &resolved.format).unwrap();
        assert_eq!(
            samples.next_sample().unwrap().unwrap().value,
            SampleValue::Scalar(1.0)
        );
        assert_fused(&mut samples);
    }

    #[cfg(feature = "dto")]
    {
        use prometheus_expfmt::dto;
        use prost::Message;

        let resolved = resolve_scrape_format(
            Some("application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited"),
            None,
            true,
        )
        .unwrap();
        assert!(resolved.warning.is_none());
        let payload = dto::MetricFamily {
            name: "up".to_owned(),
            r#type: dto::MetricType::Gauge as i32,
            metric: vec![dto::Metric {
                gauge: Some(dto::Gauge { value: 1.0 }),
                ..Default::default()
            }],
            ..Default::default()
        }
        .encode_length_delimited_to_vec();
        let mut samples = Samples::new(&payload, &resolved.format).unwrap();
        assert_eq!(
            samples.next_sample().unwrap().unwrap().value,
            SampleValue::Scalar(1.0)
        );
        assert_fused(&mut samples);
    }
}

#[test]
fn every_prometheus_text_fixture_matches_go() {
    assert_matches_go(
        "promparse",
        &[Format::TEXT, Format::TEXT_1_0_0, Format::new("text/plain")],
    );
}

#[test]
fn every_openmetrics_fixture_matches_go() {
    assert_matches_go(
        "omparse",
        &[
            Format::OPEN_METRICS_0_0_1,
            Format::OPEN_METRICS_1_0_0,
            Format::new("application/openmetrics-text; charset=utf-8"),
        ],
    );
}

#[test]
fn every_openmetrics2_fixture_matches_go() {
    assert_matches_go(
        "om2parse",
        &[Format::OPEN_METRICS_2_0_0, Format::OPEN_METRICS_2_0_0_RC],
    );
}

#[cfg(feature = "dto")]
#[test]
fn every_protobuf_fixture_matches_go() {
    assert_matches_go("protobufparse", &[Format::PROTO_DELIM]);
}

#[test]
fn reference_projection_preserves_every_exposed_field() {
    let reference = b"help \"metric\" \"help\"\nseries \"raw \\";
    let mut reference = reference.to_vec();
    reference.extend_from_slice(b"\"quote\\\"\\\\\xff\" 8000000000000000 -9223372036854775808 \"__name__\"=\"metric\" \"z\"=\"\\x00\"\nexemplar 3ff0000000000000 - \"id\"=\"a\"\nst 123\nhistogram \"raw\" 0 int schema=-53 count=18446744073709551615 sum=7ff8000000000000 zero_threshold=0000000000000000 zero_count=0 hint=3 pos_spans=[-1:1] pos=[-2] neg_spans=[] neg=[] custom=[8000000000000000] \"__name__\"=\"h\"\nerror\n");
    assert_eq!(
        project_reference(&reference),
        b"series 8000000000000000 -9223372036854775808 \"__name__\"=\"metric\" \"z\"=\"\\x00\"\nhistogram 0 int schema=-53 count=18446744073709551615 sum=7ff8000000000000 zero_threshold=0000000000000000 zero_count=0 hint=3 pos_spans=[-1:1] pos=[-2] neg_spans=[] neg=[] custom=[8000000000000000] \"__name__\"=\"h\"\nerror\n",
    );
}

fn text_formats() -> [Format; 6] {
    [
        Format::TEXT,
        Format::TEXT_1_0_0,
        Format::OPEN_METRICS_0_0_1,
        Format::OPEN_METRICS_1_0_0,
        Format::OPEN_METRICS_2_0_0,
        Format::OPEN_METRICS_2_0_0_RC,
    ]
}

#[test]
fn utf8_names_escaped_values_empty_labels_and_sorted_labels() {
    let input =
        "{\"温度.°C\",z=\"quote\\\"slash\\\\line\\n\",\"地域\"=\"東京\",empty=\"\"} 1\n# EOF\n";
    for format in text_formats() {
        let mut samples = Samples::new(input.as_bytes(), &format).unwrap();
        let sample = samples.next_sample().unwrap().unwrap();
        assert_eq!(sample.value, SampleValue::Scalar(1.0), "{format}");
        assert_eq!(sample.timestamp_ms, None);
        assert_eq!(
            sample.labels().collect::<Vec<_>>(),
            [
                ("__name__", "温度.°C"),
                ("empty", ""),
                ("z", "quote\"slash\\line\n"),
                ("地域", "東京"),
            ],
            "{format}",
        );
        assert_fused(&mut samples);
    }
}

#[test]
fn quoted_names_are_unescaped_too() {
    let input = br#"{"metric\"name","label\\name"="value\n"} 1
# EOF
"#;
    for format in text_formats() {
        let mut samples = Samples::new(input, &format).unwrap();
        let sample = samples.next_sample().unwrap().unwrap();
        assert!(
            sample
                .labels()
                .eq([("__name__", "metric\"name"), ("label\\name", "value\n")])
        );
        assert_fused(&mut samples);
    }
}

#[test]
fn invalid_utf8_errors_once() {
    for format in text_formats() {
        for input in [
            &b"{\"metric\xff\"} 1\n# EOF\n"[..],
            &b"metric{\"label\xff\"=\"value\"} 1\n# EOF\n"[..],
            &b"metric{label=\"value\xff\"} 1\n# EOF\n"[..],
        ] {
            let mut samples = Samples::new(input, &format).unwrap();
            assert!(
                matches!(samples.next_sample(), Err(DecodeError::InvalidData(_))),
                "{format}"
            );
            assert_fused(&mut samples);
        }
    }
}

#[cfg(feature = "dto")]
#[test]
fn protobuf_preserves_stale_nan_bits_and_shared_value_type() {
    use prometheus_expfmt::{dto, protobuf};
    use prost::Message;

    // Prometheus value.StaleNaN is distinct from its canonical ordinary NaN.
    let stale_bits = 0x7ff0_0000_0000_0002;
    let family = dto::MetricFamily {
        name: "stale".to_owned(),
        r#type: dto::MetricType::Gauge as i32,
        metric: vec![dto::Metric {
            gauge: Some(dto::Gauge {
                value: f64::from_bits(stale_bits),
            }),
            ..Default::default()
        }],
        ..Default::default()
    };
    let input = family.encode_length_delimited_to_vec();
    let mut samples = Samples::new(&input, &Format::PROTO_DELIM).unwrap();
    let sample = samples.next_sample().unwrap().unwrap();
    // This assignment also checks compatibility of the two public type paths.
    let value: protobuf::SampleValue<'_> = sample.value;
    let SampleValue::Scalar(value) = value else {
        panic!("expected a scalar")
    };
    assert_eq!(value.to_bits(), stale_bits);
    assert!(sample.labels().eq([("__name__", "stale")]));
    assert_fused(&mut samples);
}

#[test]
fn negotiated_escaping_does_not_reverse_wire_names() {
    for scheme in [
        EscapingScheme::AllowUtf8,
        EscapingScheme::EscapeUnderscores,
        EscapingScheme::EscapeDots,
        EscapingScheme::EscapeValues,
    ] {
        for format in text_formats() {
            let format = format.with_escaping_scheme(scheme);
            let mut samples = Samples::new(
                b"U__metric_2e_name{label_dot_name=\"value\"} 1\n# EOF\n",
                &format,
            )
            .unwrap();
            let sample = samples.next_sample().unwrap().unwrap();
            assert!(sample.labels().eq([
                ("__name__", "U__metric_2e_name"),
                ("label_dot_name", "value"),
            ]));
            assert_fused(&mut samples);
        }
    }
}

#[test]
fn special_float_values_preserve_bits() {
    let input =
        b"nan NaN\npositive +Inf\nnegative -Inf\nnegative_zero -0.0\nsubnormal 5e-324\n# EOF\n";
    for format in text_formats() {
        let mut samples = Samples::new(input, &format).unwrap();
        for (name, bits) in [
            // Go's value.NormalNaN, not Rust's default NaN payload.
            ("nan", 0x7ff8_0000_0000_0001),
            ("positive", f64::INFINITY.to_bits()),
            ("negative", f64::NEG_INFINITY.to_bits()),
            ("negative_zero", (-0.0_f64).to_bits()),
            ("subnormal", 1),
        ] {
            let sample = samples.next_sample().unwrap().unwrap();
            let SampleValue::Scalar(value) = sample.value else {
                panic!("expected scalar {name} in {format}");
            };
            assert_eq!(value.to_bits(), bits, "{name} in {format}");
            assert!(sample.labels().eq([("__name__", name)]));
            assert_eq!(sample.timestamp_ms, None);
        }
        assert_fused(&mut samples);
    }
}

#[test]
fn timestamp_units_zero_and_absence_are_distinct() {
    for format in text_formats() {
        let input = if format == Format::TEXT || format == Format::TEXT_1_0_0 {
            &b"absent 1\nzero 2 0\npositive 4 1234\n"[..]
        } else {
            &b"absent 1\nzero 2 0\npositive 4 1.234\n# EOF\n"[..]
        };
        let mut samples = Samples::new(input, &format).unwrap();
        for (name, timestamp) in [
            ("absent", None),
            ("zero", Some(0)),
            ("positive", Some(1234)),
        ] {
            let sample = samples.next_sample().unwrap().unwrap();
            assert_eq!(sample.timestamp_ms, timestamp, "{name} in {format}");
            assert!(sample.labels().eq([("__name__", name)]));
        }
        assert_fused(&mut samples);
    }
}

#[test]
fn prometheus_timestamp_preserves_i64_max() {
    for format in [Format::TEXT, Format::TEXT_1_0_0] {
        let mut samples = Samples::new(b"metric 1 9223372036854775807\n", &format).unwrap();
        assert_eq!(
            samples.next_sample().unwrap().unwrap().timestamp_ms,
            Some(i64::MAX)
        );
        assert_fused(&mut samples);
    }
}

#[test]
fn openmetrics_negative_timestamps_are_milliseconds() {
    for format in [
        Format::OPEN_METRICS_0_0_1,
        Format::OPEN_METRICS_1_0_0,
        Format::OPEN_METRICS_2_0_0,
        Format::OPEN_METRICS_2_0_0_RC,
    ] {
        let mut samples = Samples::new(b"metric 1 -1.234\n# EOF\n", &format).unwrap();
        assert_eq!(
            samples.next_sample().unwrap().unwrap().timestamp_ms,
            Some(-1234)
        );
        assert_fused(&mut samples);
    }
}

#[test]
fn metadata_only_scrapes_have_no_samples() {
    let input = b"# HELP temperature_celsius Current temperature.\n# TYPE temperature_celsius gauge\n# UNIT temperature_celsius celsius\n# EOF\n";
    for format in text_formats() {
        let mut samples = Samples::new(input, &format).unwrap();
        assert_fused(&mut samples);
    }
}

#[test]
fn metadata_and_exemplars_do_not_replace_the_sample_labels() {
    let input = b"# HELP requests Total requests.\n# TYPE requests counter\nrequests_total{job=\"example\"} 3 1.25 # {trace_id=\"abc\"} 2 1.0\n# EOF\n";
    for format in [Format::OPEN_METRICS_0_0_1, Format::OPEN_METRICS_1_0_0] {
        let mut samples = Samples::new(input, &format).unwrap();
        let sample = samples.next_sample().unwrap().unwrap();
        assert_eq!(sample.value, SampleValue::Scalar(3.0));
        assert_eq!(sample.timestamp_ms, Some(1250));
        assert!(
            sample
                .labels()
                .eq([("__name__", "requests_total"), ("job", "example")])
        );
        assert_fused(&mut samples);
    }
}

#[test]
fn openmetrics2_start_timestamps_and_exemplars_are_not_samples() {
    let input = b"# TYPE requests_total counter\nrequests_total{job=\"example\"} 42 1.25 st@0.5 # {trace_id=\"abc\"} 2 1.0\n# EOF\n";
    for format in [Format::OPEN_METRICS_2_0_0, Format::OPEN_METRICS_2_0_0_RC] {
        let mut samples = Samples::new(input, &format).unwrap();
        let sample = samples.next_sample().unwrap().unwrap();
        assert_eq!(sample.value, SampleValue::Scalar(42.0));
        assert_eq!(sample.timestamp_ms, Some(1250));
        assert!(
            sample
                .labels()
                .eq([("__name__", "requests_total"), ("job", "example")])
        );
        assert_fused(&mut samples);
    }
}

#[test]
fn classic_text_histograms_remain_scalar_samples() {
    let input = b"# TYPE duration_seconds histogram\nduration_seconds_bucket{le=\"1\"} 2\nduration_seconds_bucket{le=\"+Inf\"} 3\nduration_seconds_sum 4\nduration_seconds_count 3\n# EOF\n";
    for format in text_formats() {
        let mut samples = Samples::new(input, &format).unwrap();
        for (name, bound, value) in [
            ("duration_seconds_bucket", Some("1.0"), 2.0),
            ("duration_seconds_bucket", Some("+Inf"), 3.0),
            ("duration_seconds_sum", None, 4.0),
            ("duration_seconds_count", None, 3.0),
        ] {
            let sample = samples.next_sample().unwrap().unwrap();
            assert_eq!(sample.value, SampleValue::Scalar(value), "{format}");
            assert_eq!(sample.timestamp_ms, None);
            let mut labels = vec![("__name__", name)];
            if let Some(bound) = bound {
                // In OM2, `duration_seconds_bucket` does not match `# TYPE duration_seconds`,
                // so the parser resets the family type to unknown and skips `le` float normalization.
                let bound = if bound == "1.0" && format.is_open_metrics_2_0() {
                    "1"
                } else {
                    bound
                };
                labels.push(("le", bound));
            }
            assert_eq!(sample.labels().collect::<Vec<_>>(), labels, "{format}");
        }
        assert_fused(&mut samples);
    }
}

#[test]
fn copied_labels_survive_scratch_reuse_and_shorter_label_sets() {
    let input = b"first{a=\"escaped\\nvalue\",z=\"last\"} 1\nsecond 2\nthird{b=\"new\"} 3\n# EOF\n";
    for format in text_formats() {
        let mut samples = Samples::new(input, &format).unwrap();
        let copied: Vec<_> = samples
            .next_sample()
            .unwrap()
            .unwrap()
            .labels()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        assert!(
            samples
                .next_sample()
                .unwrap()
                .unwrap()
                .labels()
                .eq([("__name__", "second")])
        );
        assert!(
            samples
                .next_sample()
                .unwrap()
                .unwrap()
                .labels()
                .eq([("__name__", "third"), ("b", "new")])
        );
        assert_fused(&mut samples);
        assert_eq!(
            copied,
            vec![
                ("__name__".to_owned(), "first".to_owned()),
                ("a".to_owned(), "escaped\nvalue".to_owned()),
                ("z".to_owned(), "last".to_owned()),
            ]
        );
    }
}

#[test]
fn malformed_text_errors_once_and_does_not_resume() {
    for format in text_formats() {
        let mut samples = Samples::new(
            b"first 1\nbroken{label=\"unterminated\nlast 2\n# EOF\n",
            &format,
        )
        .unwrap();
        assert_eq!(
            samples.next_sample().unwrap().unwrap().value,
            SampleValue::Scalar(1.0)
        );
        assert!(
            matches!(samples.next_sample(), Err(DecodeError::InvalidData(_))),
            "{format}"
        );
        assert_fused(&mut samples);
    }
}

#[test]
fn unsupported_formats_fail_at_construction() {
    for format in [
        Format::UNKNOWN,
        Format::PROTO_TEXT,
        Format::PROTO_COMPACT,
        Format::new("application/json"),
        Format::new("text/plain; version=9.9.9"),
        Format::new("text/plain; VERSION=9.9.9"),
        Format::new("text/plain; version=0.0.4; bad"),
        Format::new("application/openmetrics-text; version=1.0.0"),
        Format::new("application/openmetrics-text; version=1.0.0; foo=\"; charset=utf-8;\""),
        Format::new("application/openmetrics-text; version=9.9.9; charset=utf-8"),
        Format::new("application/openmetrics-text; version=\"\"; charset=utf-8"),
        Format::new("application/openmetrics-text; version=2.0.0; charset=utf-8; ;"),
        Format::new("application/openmetrics-text; version=9.9.9; charset=utf-8; bad"),
        Format::new("application/openmetrics-text; version=\"2.0.0\\;bad\"; charset=utf-8"),
        Format::new("application/vnd.google.protobuf; proto=other.Message; encoding=delimited"),
        Format::new(
            "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited; bad",
        ),
    ] {
        // Invalid input must not turn a format error into a decode error.
        let err = Samples::new(b"invalid", &format).unwrap_err();
        assert_eq!(
            err,
            DecodeError::UnsupportedFormat(format.as_str().to_owned()),
            "{format}"
        );
    }
}

#[test]
fn quoted_format_parameters_dispatch_uniformly() {
    let text_format = Format::new("text/plain; version=\"1.0.0\"");
    let mut text = Samples::new(b"{\"utf8.metric\"} 1\n", &text_format).unwrap();
    assert_eq!(
        text.next_sample().unwrap().unwrap().value,
        SampleValue::Scalar(1.0)
    );
    assert_fused(&mut text);

    let om1_format =
        Format::new("application/openmetrics-text; version=\"1.0.0\"; charset=\"utf-8\"");
    let mut om1 = Samples::new(b"up 1\n# EOF\n", &om1_format).unwrap();
    assert_eq!(
        om1.next_sample().unwrap().unwrap().value,
        SampleValue::Scalar(1.0)
    );
    assert_fused(&mut om1);

    let om2_format =
        Format::new("application/openmetrics-text; version=\"2.0.0\"; charset=\"utf-8\"");
    let input = b"# TYPE requests_total counter\nrequests_total 42 1.25 st@0.5\n# EOF\n";
    let mut om2 = Samples::new(input, &om2_format).unwrap();
    let sample = om2.next_sample().unwrap().unwrap();
    assert_eq!(sample.value, SampleValue::Scalar(42.0));
    assert_eq!(sample.timestamp_ms, Some(1250));
    assert_fused(&mut om2);

    #[cfg(feature = "dto")]
    {
        use prometheus_expfmt::dto;
        use prost::Message;

        let proto_format = Format::new(
            "application/vnd.google.protobuf; proto=\"io.prometheus.client.MetricFamily\"; encoding=\"delimited\"",
        );
        let payload = dto::MetricFamily {
            name: "up".to_owned(),
            r#type: dto::MetricType::Gauge as i32,
            metric: vec![dto::Metric {
                gauge: Some(dto::Gauge { value: 1.0 }),
                ..Default::default()
            }],
            ..Default::default()
        }
        .encode_length_delimited_to_vec();
        let mut proto = Samples::new(&payload, &proto_format).unwrap();
        assert_eq!(
            proto.next_sample().unwrap().unwrap().value,
            SampleValue::Scalar(1.0)
        );
        assert_fused(&mut proto);
    }
}

#[test]
fn chained_labels_borrow_cursor_lifetime() {
    for format in text_formats() {
        let mut samples = Samples::new(b"metric{a=\"1\",b=\"2\"} 7\n# EOF\n", &format).unwrap();
        let labels: Vec<(&str, &str)> = samples.next_sample().unwrap().unwrap().labels().collect();
        assert_eq!(labels, vec![("__name__", "metric"), ("a", "1"), ("b", "2")]);
        assert_fused(&mut samples);
    }

    #[cfg(feature = "dto")]
    {
        use prometheus_expfmt::dto;
        use prost::Message;

        let payload = dto::MetricFamily {
            name: "metric".to_owned(),
            r#type: dto::MetricType::Gauge as i32,
            metric: vec![dto::Metric {
                label: vec![
                    dto::LabelPair {
                        name: "a".to_owned(),
                        value: "1".to_owned(),
                    },
                    dto::LabelPair {
                        name: "b".to_owned(),
                        value: "2".to_owned(),
                    },
                ],
                gauge: Some(dto::Gauge { value: 7.0 }),
                ..Default::default()
            }],
            ..Default::default()
        }
        .encode_length_delimited_to_vec();
        let mut samples = Samples::new(&payload, &Format::PROTO_DELIM).unwrap();
        let labels: Vec<(&str, &str)> = samples.next_sample().unwrap().unwrap().labels().collect();
        assert_eq!(labels, vec![("__name__", "metric"), ("a", "1"), ("b", "2")]);
        assert_fused(&mut samples);
    }
}

#[test]
fn cursor_types_are_send_sync_and_debug() {
    fn assert_send_sync<T: Send + Sync>() {}

    assert_send_sync::<Samples<'_>>();
    assert_send_sync::<prometheus_expfmt::samples::Sample<'_>>();
    assert_send_sync::<SampleValue<'_>>();
    assert_send_sync::<DecodeError>();

    let mut samples = Samples::new(b"up{job=\"api\"} 1 42\n", &Format::TEXT).unwrap();
    assert!(format!("{samples:?}").contains("Samples"));
    let sample = samples.next_sample().unwrap().unwrap();
    let debug = format!("{sample:?}");
    assert!(debug.contains("Sample"));
    assert!(debug.contains("__name__"));
    assert!(debug.contains("api"));
    assert_fused(&mut samples);
    assert!(format!("{samples:?}").contains("finished: true"));

    let mut bad = Samples::new(b"broken{a=\"unterminated\n", &Format::TEXT).unwrap();
    let err = bad.next_sample().unwrap_err();
    assert_eq!(err.clone(), err);
    assert!(matches!(err, DecodeError::InvalidData(_)));
}

#[test]
fn labels_iterator_is_exact_size_fused_and_repeatable() {
    for format in text_formats() {
        let mut samples = Samples::new(b"metric{b=\"2\",a=\"1\"} 7\n# EOF\n", &format).unwrap();
        {
            let sample = samples.next_sample().unwrap().unwrap();
            let mut iter = sample.labels();
            assert_eq!(iter.len(), 3);
            assert_eq!(iter.size_hint(), (3, Some(3)));
            assert_eq!(iter.next(), Some(("__name__", "metric")));
            assert_eq!(iter.len(), 2);
            assert_eq!(iter.next(), Some(("a", "1")));
            assert_eq!(iter.next(), Some(("b", "2")));
            assert_eq!(iter.len(), 0);
            assert_eq!(iter.next(), None);
            assert_eq!(iter.next(), None);
            assert!(
                sample
                    .labels()
                    .eq([("__name__", "metric"), ("a", "1"), ("b", "2")])
            );
        }
        assert_fused(&mut samples);
    }

    #[cfg(feature = "dto")]
    {
        use prometheus_expfmt::dto;
        use prost::Message;

        let payload = dto::MetricFamily {
            name: "metric".to_owned(),
            r#type: dto::MetricType::Gauge as i32,
            metric: vec![dto::Metric {
                label: vec![
                    dto::LabelPair {
                        name: "b".to_owned(),
                        value: "2".to_owned(),
                    },
                    dto::LabelPair {
                        name: "a".to_owned(),
                        value: "1".to_owned(),
                    },
                ],
                gauge: Some(dto::Gauge { value: 7.0 }),
                ..Default::default()
            }],
            ..Default::default()
        }
        .encode_length_delimited_to_vec();
        let mut samples = Samples::new(&payload, &Format::PROTO_DELIM).unwrap();
        {
            let sample = samples.next_sample().unwrap().unwrap();
            let mut iter = sample.labels();
            assert_eq!(iter.len(), 3);
            assert_eq!(iter.size_hint(), (3, Some(3)));
            assert_eq!(iter.next(), Some(("__name__", "metric")));
            assert_eq!(iter.len(), 2);
            assert_eq!(iter.next(), Some(("a", "1")));
            assert_eq!(iter.next(), Some(("b", "2")));
            assert_eq!(iter.len(), 0);
            assert_eq!(iter.next(), None);
            assert_eq!(iter.next(), None);
            assert!(
                sample
                    .labels()
                    .eq([("__name__", "metric"), ("a", "1"), ("b", "2")])
            );
        }
        assert_fused(&mut samples);
    }
}

#[cfg(feature = "dto")]
#[test]
fn protobuf_timestamps_treat_zero_as_absent_and_preserve_extremes() {
    use prometheus_expfmt::dto;
    use prost::Message;

    let payload = dto::MetricFamily {
        name: "ts".to_owned(),
        r#type: dto::MetricType::Gauge as i32,
        metric: vec![
            dto::Metric {
                timestamp_ms: 0,
                gauge: Some(dto::Gauge { value: 1.0 }),
                ..Default::default()
            },
            dto::Metric {
                timestamp_ms: -1234,
                gauge: Some(dto::Gauge { value: 2.0 }),
                ..Default::default()
            },
            dto::Metric {
                timestamp_ms: i64::MAX,
                gauge: Some(dto::Gauge { value: 3.0 }),
                ..Default::default()
            },
        ],
        ..Default::default()
    }
    .encode_length_delimited_to_vec();

    let mut samples = Samples::new(&payload, &Format::PROTO_DELIM).unwrap();
    for (expected_ts, expected_val) in [(None, 1.0), (Some(-1234), 2.0), (Some(i64::MAX), 3.0)] {
        let sample = samples.next_sample().unwrap().unwrap();
        assert_eq!(sample.timestamp_ms, expected_ts);
        assert_eq!(sample.value, SampleValue::Scalar(expected_val));
    }
    assert_fused(&mut samples);
}

#[test]
fn openmetrics2_composite_classic_and_native_histograms() {
    let classic = b"# TYPE duration_seconds histogram\nduration_seconds {count:3,sum:4,bucket:[1:2,+Inf:3]}\n# EOF\n";
    let mut samples = Samples::new(classic, &Format::OPEN_METRICS_2_0_0).unwrap();
    let mut seen = Vec::new();
    while let Some(sample) = samples.next_sample().unwrap() {
        let SampleValue::Scalar(value) = sample.value else {
            panic!("expected scalar sample from composite classic histogram");
        };
        let labels: Vec<_> = sample
            .labels()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        seen.push((labels, value));
    }
    assert_eq!(
        seen,
        vec![
            (
                vec![("__name__".to_owned(), "duration_seconds_count".to_owned())],
                3.0,
            ),
            (
                vec![("__name__".to_owned(), "duration_seconds_sum".to_owned())],
                4.0,
            ),
            (
                vec![
                    ("__name__".to_owned(), "duration_seconds_bucket".to_owned()),
                    ("le".to_owned(), "1.0".to_owned()),
                ],
                2.0,
            ),
            (
                vec![
                    ("__name__".to_owned(), "duration_seconds_bucket".to_owned()),
                    ("le".to_owned(), "+Inf".to_owned()),
                ],
                3.0,
            ),
        ]
    );
    assert_fused(&mut samples);

    let native = concat!(
        "# TYPE int_hist histogram\n",
        "int_hist {schema:1,count:5,sum:2.5,zero_count:1,zero_threshold:0.001,positive_spans:[0:1],positive_buckets:[4]}\n",
        "# TYPE float_hist histogram\n",
        "float_hist {schema:1,count:5.5,sum:2.5,zero_count:1.5,zero_threshold:0.001,positive_spans:[0:1],positive_buckets:[4.0]}\n",
        "# EOF\n",
    );
    let mut samples = Samples::new(native.as_bytes(), &Format::OPEN_METRICS_2_0_0).unwrap();
    let first = samples.next_sample().unwrap().unwrap();
    assert!(matches!(
        first.value,
        SampleValue::Histogram(HistogramRef::Int(h)) if h.count == 5 && h.schema == 1
    ));
    assert!(first.labels().eq([("__name__", "int_hist")]));
    let second = samples.next_sample().unwrap().unwrap();
    assert!(matches!(
        second.value,
        SampleValue::Histogram(HistogramRef::Float(h)) if h.count == 5.5 && h.schema == 1
    ));
    assert!(second.labels().eq([("__name__", "float_hist")]));
    assert_fused(&mut samples);
}

#[test]
fn openmetrics1_skips_typed_created_and_keeps_gauge_created() {
    let input = concat!(
        "# TYPE req counter\n",
        "req_total 5\n",
        "req_created 1700000000\n",
        "# TYPE custom_created gauge\n",
        "custom_created 9\n",
        "# EOF\n",
    );
    for format in [Format::OPEN_METRICS_0_0_1, Format::OPEN_METRICS_1_0_0] {
        let mut samples = Samples::new(input.as_bytes(), &format).unwrap();
        let first = samples.next_sample().unwrap().unwrap();
        assert!(first.labels().eq([("__name__", "req_total")]));
        assert_eq!(first.value, SampleValue::Scalar(5.0));
        let second = samples.next_sample().unwrap().unwrap();
        assert!(second.labels().eq([("__name__", "custom_created")]));
        assert_eq!(second.value, SampleValue::Scalar(9.0));
        assert_fused(&mut samples);
    }
}

#[test]
fn raw_textparse_preserves_duplicate_labels_and_empty_values() {
    let input = b"metric{empty=\"\",dup=\"1\",dup=\"2\"} 3\n# EOF\n";
    for format in text_formats() {
        let mut samples = Samples::new(input, &format).unwrap();
        let sample = samples.next_sample().unwrap().unwrap();
        let labels: Vec<_> = sample.labels().collect();
        assert_eq!(labels.len(), 4, "{format}");
        assert_eq!(labels[0], ("__name__", "metric"));
        let mut dup_values: Vec<_> = labels
            .iter()
            .filter(|(k, _)| *k == "dup")
            .map(|(_, v)| *v)
            .collect();
        dup_values.sort_unstable();
        assert_eq!(dup_values, vec!["1", "2"], "{format}");
        assert!(labels.contains(&("empty", "")), "{format}");
        assert_fused(&mut samples);
    }
}

#[test]
fn invalid_utf8_in_skipped_metadata_or_exemplars_still_errors_once() {
    for format in text_formats() {
        let mut samples =
            Samples::new(b"# HELP metric bad\xffhelp\nmetric 1\n# EOF\n", &format).unwrap();
        assert!(
            matches!(samples.next_sample(), Err(DecodeError::InvalidData(_))),
            "{format}"
        );
        assert_fused(&mut samples);
    }
    for format in [
        Format::OPEN_METRICS_0_0_1,
        Format::OPEN_METRICS_1_0_0,
        Format::OPEN_METRICS_2_0_0,
    ] {
        let input = b"# TYPE req counter\nreq_total 1 # {trace_id=\"bad\xff\"} 1\n# EOF\n";
        let mut samples = Samples::new(input, &format).unwrap();
        assert!(
            matches!(samples.next_sample(), Err(DecodeError::InvalidData(_))),
            "{format}"
        );
        assert_fused(&mut samples);
    }
}

#[cfg(not(feature = "dto"))]
#[test]
fn protobuf_requires_dto_at_construction() {
    for input in [&b""[..], &b"\x80"[..]] {
        assert!(matches!(
            Samples::new(input, &Format::PROTO_DELIM),
            Err(DecodeError::UnsupportedFormat(_))
        ));
    }
}

#[test]
fn empty_text_and_openmetrics_eof_are_fused() {
    for format in [Format::TEXT, Format::TEXT_1_0_0] {
        let mut samples = Samples::new(b"", &format).unwrap();
        assert_fused(&mut samples);
    }
    for format in [
        Format::OPEN_METRICS_0_0_1,
        Format::OPEN_METRICS_1_0_0,
        Format::OPEN_METRICS_2_0_0,
        Format::OPEN_METRICS_2_0_0_RC,
    ] {
        for input in [&b"# EOF"[..], &b"# EOF\n"[..]] {
            let mut samples = Samples::new(input, &format).unwrap();
            assert_fused(&mut samples);
        }
        let mut samples = Samples::new(b"", &format).unwrap();
        assert!(matches!(
            samples.next_sample(),
            Err(DecodeError::InvalidData(_))
        ));
        assert_fused(&mut samples);
    }
}

#[cfg(feature = "dto")]
#[test]
fn empty_protobuf_is_fused() {
    let mut samples = Samples::new(b"", &Format::PROTO_DELIM).unwrap();
    assert_fused(&mut samples);
}

#[cfg(feature = "dto")]
#[test]
fn malformed_protobuf_errors_once_and_does_not_resume() {
    let valid = include_bytes!("../../../testdata/textparse/TestProtobufParse.pb");
    for prefix in [&b"\x80"[..], &b"\x01\x00"[..], &b"\x02\x08"[..]] {
        let input = [prefix, valid].concat();
        let mut samples = Samples::new(&input, &Format::PROTO_DELIM).unwrap();
        assert!(matches!(
            samples.next_sample(),
            Err(DecodeError::InvalidData(_))
        ));
        assert_fused(&mut samples);
    }
}
