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

//! [`DecodeCursor::samples_scraped`] against the counts Go's scrape loop reports, from
//! `testdata/samplecount/`.

use std::path::{Path, PathBuf};

use super::*;

/// Inputs Go's parser accepts and the decoder rejects, and whether the protobuf parser alone
/// still reads them to the end.
///
/// The parser rejects six `nhcb/` classic histograms that are not valid NHCBs, because it reads
/// every classic histogram as buckets of one point. With NHCB conversion off, Go returns them as
/// plain series and never validates them. The decoder rejects the native histograms in
/// `nhcb/count_below_last_bucket.pb` and `textparse/TestProtobufParse.pb` when it validates
/// them, where Go only does that when appending.
const DECODER_REJECTS: [(&str, bool); 8] = [
    ("nhcb/count_below_last_bucket.pb", true),
    ("nhcb/count_mismatch.pb", false),
    ("nhcb/nan_bound.pb", false),
    ("nhcb/negative_bucket_count.pb", false),
    ("nhcb/negative_count.pb", false),
    ("nhcb/not_cumulative.pb", false),
    ("nhcb/not_cumulative_insert.pb", false),
    ("textparse/TestProtobufParse.pb", true),
];

/// Checks [`ProtobufParser::go_sample_count`] on [`DECODER_REJECTS`] inputs, which the decoder
/// does not read to the end.
fn protobuf_parser_count(input: &[u8]) -> Result<u64, ParseError> {
    let mut state = ProtobufParserState::default();
    state.reset(true);
    let mut parser = ProtobufParser::from_state(input, state);
    let mut total = 0;
    while let Some(entry) = parser.next_entry()? {
        if matches!(entry, Entry::Series | Entry::Histogram) {
            total += parser.go_sample_count();
        }
    }
    Ok(total)
}

fn fixture_format(rel: &str) -> Format {
    if rel.ends_with(".om2.txt") {
        Format::OPEN_METRICS_2_0_0
    } else if rel.ends_with(".om.txt") {
        Format::OPEN_METRICS_1_0_0
    } else if rel.ends_with(".prom.txt") || rel == "expfmt/text" {
        Format::TEXT
    } else if rel.ends_with(".pb") || rel.starts_with("expfmt/protobuf") {
        Format::PROTO_DELIM
    } else {
        panic!("no format for testdata/samplecount/{rel}")
    }
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn parse_expected(text: &str) -> (u64, bool) {
    let mut lines = text.lines();
    let count = lines
        .next()
        .and_then(|line| line.strip_prefix("samples "))
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("bad samplecount file: {text:?}"));
    (count, lines.next() == Some("error"))
}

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
fn samples_scraped_matches_go() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let mut files = Vec::new();
    collect_files(&root.join("samplecount"), &mut files);
    files.sort();
    assert!(!files.is_empty(), "testdata/samplecount is empty");

    let mut mismatches = Vec::new();
    for path in &files {
        let rel = path
            .strip_prefix(root.join("samplecount"))
            .unwrap()
            .to_str()
            .unwrap()
            .replace('\\', "/");
        let (want, want_err) = parse_expected(&std::fs::read_to_string(path).unwrap());
        let input = std::fs::read(root.join(&rel)).unwrap();
        let format = fixture_format(&rel);
        if let Some(&(_, parser_reads)) = DECODER_REJECTS.iter().find(|(r, _)| *r == rel) {
            let (_, got_err) = decode_count(&input, &format, usize::MAX);
            assert!(
                got_err && !want_err,
                "{rel} is no longer rejected only here"
            );
            match protobuf_parser_count(&input) {
                Ok(got) if parser_reads => {
                    if got != want {
                        mismatches.push(format!("{rel} (parser only): got {got}, Go {want}"));
                    }
                }
                res => assert!(
                    res.is_err() && !parser_reads,
                    "{rel}: the parser alone now returns {res:?}"
                ),
            }
            continue;
        }
        // A batch of one point makes every text series past the first replay after a split.
        for max_data_points in [usize::MAX, 1] {
            let (got, got_err) = decode_count(&input, &format, max_data_points);
            if got_err != want_err || got != want {
                mismatches.push(format!(
                    "{rel} (max_data_points={max_data_points}): got {got} (error: {got_err}), \
                     Go {want} (error: {want_err})"
                ));
            }
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn samples_scraped_counts_go_fields() {
    let cases: [(&str, Format, u64); 4] = [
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
    ];
    for (input, format, want) in cases {
        let (got, failed) = decode_count(input.as_bytes(), &format, usize::MAX);
        assert!(!failed, "{input:?}");
        assert_eq!(got, want, "{input:?}");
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

fn gauge_families(count: usize) -> Vec<u8> {
    fn varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push((v as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
    let mut out = Vec::new();
    for i in 0..count {
        let name = format!("m{i}");
        let mut family = Vec::new();
        family.push(0x0a); // name
        varint(&mut family, name.len() as u64);
        family.extend_from_slice(name.as_bytes());
        family.extend_from_slice(&[0x18, 0x01]); // type: GAUGE
        // metric { gauge { value: 1.0 } }
        let gauge = [[0x09].as_slice(), &1.0_f64.to_le_bytes()].concat();
        let metric = [[0x12, gauge.len() as u8].as_slice(), &gauge].concat();
        family.push(0x22);
        varint(&mut family, metric.len() as u64);
        family.extend_from_slice(&metric);
        varint(&mut out, family.len() as u64);
        out.extend_from_slice(&family);
    }
    out
}

#[test]
fn samples_scraped_counts_a_replayed_protobuf_series_once() {
    let families = MAX_METRICS_PER_BATCH + 1;
    let (got, failed) = decode_count(&gauge_families(families), &Format::PROTO_DELIM, usize::MAX);
    assert!(!failed);
    assert_eq!(got, families as u64);
}
