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

//! Layer 0 parser benchmarks.
//! - `Parse`: Prometheus text 0.0.4 and OpenMetrics 1.0/2.0, each op reads every sample like
//!   Go's scrape loop.
//! - `ParseNHCB`: the same read through `NhcbParser`, which returns classic histograms as NHCB.
//! - `ParsePromProto`: the protobuf parser, mirroring Go's `BenchmarkParsePromProto` in
//!   `model/textparse/benchmark_test.go`: every entry is read with its accessor, then labels,
//!   start timestamp, and all exemplars.
//!
//! Recommended CLI invocation:
//! ```sh
//! cargo bench -p prometheus-expfmt --features __bench --bench parse -- -bench '^BenchmarkParse' -benchtime 1s -count 6 -cpu 2 -benchmem | tee ${bench}.txt
//! ```

use std::fmt::Write as _;
use std::fs;
use std::hint::black_box;
use std::path::Path;

use benchfmt::{CountingAlloc, Suite};
use prometheus_expfmt::__bench::{
    Entry, LabelsBuffer, NhcbParser, OpenMetrics2Parser, OpenMetricsParser, Parser, PromParser,
    ProtobufParser,
};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc::new();

fn read_all<'a>(mut parser: impl Parser<'a>, labels: &mut LabelsBuffer<'a>) {
    while let Some(entry) = parser.next_entry().unwrap() {
        match entry {
            Entry::Series => {
                black_box(parser.series());
            }
            Entry::Histogram => {
                black_box(parser.histogram());
            }
            _ => continue,
        }
        parser.labels(labels);
        black_box(&*labels);
        while let Some(exemplar) = parser.exemplar(labels) {
            black_box((exemplar, &*labels));
        }
        black_box(parser.start_timestamp());
    }
}

/// Generates a single OpenMetrics counter family with `series` series and no `_created` lines.
fn openmetrics_counter_family(series: usize) -> Vec<u8> {
    let mut out = String::with_capacity(series * 72 + 64);
    out.push_str("# HELP c x\n# TYPE c counter\n");
    for i in 0..series {
        let _ = writeln!(
            out,
            "c_total{{namespace=\"ns{}\",pod=\"pod-{i}\",container=\"app\"}} {i}",
            i % 300
        );
    }
    out.push_str("# EOF\n");
    out.into_bytes()
}

fn read_all_protobuf<'a>(
    input: &'a [u8],
    labels: &mut LabelsBuffer<'a>,
    exemplar: &mut LabelsBuffer<'a>,
) {
    let mut parser = ProtobufParser::new(input);
    while let Some(entry) = parser.next_entry().unwrap() {
        match entry {
            Entry::Help => {
                black_box(parser.help());
                continue;
            }
            Entry::Type => {
                black_box(parser.metric_type());
                continue;
            }
            Entry::Unit => {
                black_box(parser.unit());
                continue;
            }
            Entry::Series => {
                black_box(parser.series());
            }
            Entry::Histogram => {
                black_box(parser.histogram());
            }
            _ => continue,
        }
        parser.labels(labels);
        black_box(&*labels);
        black_box(parser.start_timestamp());
        while let Some(value) = parser.exemplar(exemplar) {
            black_box((value, &*exemplar));
        }
    }
}

fn main() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let root = testdata.join("textparse");
    let mut suite = Suite::from_env("prometheus-expfmt").with_alloc(&ALLOC);

    for case in ["alltypes", "ct", "histograms"] {
        for format in ["om", "om2"] {
            let input: &'static [u8] = fs::read(root.join(format!("{case}.bench.{format}.txt")))
                .unwrap()
                .leak();
            let parse: fn(&'static [u8], &mut LabelsBuffer<'static>) = if format == "om2" {
                |input, labels| read_all(OpenMetrics2Parser::new(input), labels)
            } else {
                |input, labels| read_all(OpenMetricsParser::new(input), labels)
            };
            suite = suite.bench(format!("Parse/case={case}/format={format}"), move |b| {
                let mut labels = LabelsBuffer::new();
                b.set_bytes(input.len() as u64);
                b.report_allocs();
                while b.keep_running() {
                    parse(black_box(input), &mut labels);
                }
            });
        }
    }

    for case in ["alltypes.237mfs", "alltypes.237mfs.nometa"] {
        let input: &'static [u8] = fs::read(root.join(format!("{case}.prom.txt")))
            .unwrap()
            .leak();
        suite = suite.bench(format!("Parse/case={case}/format=prom"), move |b| {
            let mut labels = LabelsBuffer::new();
            b.set_bytes(input.len() as u64);
            b.report_allocs();
            while b.keep_running() {
                read_all(PromParser::new(black_box(input)), &mut labels);
            }
        });
    }

    for (case, format) in [
        ("alltypes", "om"),
        ("alltypes", "om2"),
        ("histograms", "om"),
        ("histograms", "om2"),
        ("alltypes.237mfs", "prom"),
    ] {
        let file = if format == "prom" {
            format!("{case}.prom.txt")
        } else {
            format!("{case}.bench.{format}.txt")
        };
        let input: &'static [u8] = fs::read(root.join(file)).unwrap().leak();
        let parse: fn(&'static [u8], &mut LabelsBuffer<'static>) = match format {
            "om" => {
                |input, labels| read_all(NhcbParser::new(OpenMetricsParser::new(input)), labels)
            }
            "om2" => {
                |input, labels| read_all(NhcbParser::new(OpenMetrics2Parser::new(input)), labels)
            }
            _ => |input, labels| read_all(NhcbParser::new(PromParser::new(input)), labels),
        };
        suite = suite.bench(format!("ParseNHCB/case={case}/format={format}"), move |b| {
            let mut labels = LabelsBuffer::new();
            b.set_bytes(input.len() as u64);
            b.report_allocs();
            while b.keep_running() {
                parse(black_box(input), &mut labels);
            }
        });
    }

    for series in [1_000usize, 10_000] {
        let input: &'static [u8] = openmetrics_counter_family(series).leak();
        suite = suite.bench(
            format!("Parse/case=counter.{series}s/format=om"),
            move |b| {
                let mut labels = LabelsBuffer::new();
                b.set_bytes(input.len() as u64);
                b.report_allocs();
                while b.keep_running() {
                    read_all(OpenMetricsParser::new(black_box(input)), &mut labels);
                }
            },
        );
    }

    // `textparse/TestProtobufParse.pb` is the payload of Go's `createTestProtoBuf`, which
    // `BenchmarkParsePromProto` parses.
    for (case, path) in [
        (
            "textparse.TestProtobufParse",
            "textparse/TestProtobufParse.pb",
        ),
        ("expfmt.protobuf", "expfmt/protobuf"),
    ] {
        let payload: &'static [u8] = fs::read(testdata.join(path)).unwrap().leak();
        suite = suite.bench(format!("ParsePromProto/case={case}"), move |b| {
            // Like Go's reused `labels.Labels` and `exemplar.Exemplar`, the label buffers keep
            // their capacity across iterations.
            let mut labels = LabelsBuffer::new();
            let mut exemplar = LabelsBuffer::new();
            read_all_protobuf(payload, &mut labels, &mut exemplar);

            b.set_bytes(payload.len() as u64);
            b.report_allocs();
            while b.keep_running() {
                read_all_protobuf(black_box(payload), &mut labels, &mut exemplar);
            }
        });
    }

    suite.run();
}
