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

//! Tests of `Accept` and `Content-Type` negotiation through `ReqwestFetcher`.

mod common;

use prometheus_expfmt::format::{EscapingScheme, Format, ScrapeFormatWarning, ScrapeProtocol};
use prometheus_scrape_manager::config::load;
use prometheus_scrape_manager::scrape::{
    FetchedScrape, ScrapeConfig, ScrapeError, ScrapeManager, ScrapeTarget,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const BLANK_MESSAGE: &str = "non-compliant scrape target sending blank Content-Type and no \
     fallback_scrape_protocol specified for target";

/// Answers one request with `headers`, which end in CRLF, and `body`. The returned task resolves
/// to the request head.
async fn serve_once(
    headers: &'static [u8],
    body: &[u8],
) -> (ScrapeTarget, tokio::task::JoinHandle<String>) {
    let body = body.to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.expect("accept");
        let mut head = Vec::new();
        let mut chunk = [0u8; 512];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = sock.read(&mut chunk).await.expect("read");
            assert_ne!(n, 0, "connection closed before the request head ended");
            head.extend_from_slice(&chunk[..n]);
        }
        let mut resp = b"HTTP/1.1 200 OK\r\nConnection: close\r\n".to_vec();
        resp.extend_from_slice(headers);
        resp.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
        resp.extend_from_slice(&body);
        sock.write_all(&resp).await.expect("write");
        String::from_utf8(head).expect("request head is UTF-8")
    });
    let target = ScrapeTarget::parse(&format!("http://{addr}/metrics")).expect("target");
    (target, server)
}

fn manager(config: ScrapeConfig) -> ScrapeManager {
    common::install_crypto_provider();
    ScrapeManager::with_reqwest(config).expect("manager")
}

async fn fetch(
    config: ScrapeConfig,
    headers: &'static [u8],
    body: &[u8],
) -> Result<FetchedScrape, ScrapeError> {
    let (target, server) = serve_once(headers, body).await;
    let result = manager(config).scrape_once_raw(&target).await;
    server.await.expect("server");
    result
}

#[tokio::test]
async fn accept_header_follows_the_scrape_protocols_of_the_job() {
    // Expected headers come from running Go's `acceptHeader` with the same lists:
    // https://github.com/prometheus/prometheus/blob/af9983c9b63dba93ac6ae78f1bc2b806bce8aec5/scrape/scrape.go#L824-L840
    let cases = [
        (
            "scrape_protocols: [PrometheusProto, OpenMetricsText1.0.0, OpenMetricsText0.0.1, PrometheusText1.0.0, PrometheusText0.0.4]",
            "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited;q=0.8,\
             application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.7,\
             application/openmetrics-text;version=0.0.1;q=0.6,\
             text/plain;version=1.0.0;escaping=allow-utf-8;q=0.5,\
             text/plain;version=0.0.4;q=0.4,*/*;q=0.3",
        ),
        (
            "scrape_native_histograms: true",
            "application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited;q=0.8,\
             application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.7,\
             application/openmetrics-text;version=0.0.1;q=0.6,\
             text/plain;version=1.0.0;escaping=allow-utf-8;q=0.5,\
             text/plain;version=0.0.4;q=0.4,*/*;q=0.3",
        ),
        (
            "scrape_protocols: [PrometheusText0.0.4, PrometheusText1.0.0, PrometheusProto]\n  metric_name_escaping_scheme: underscores",
            "text/plain;version=0.0.4;q=0.8,\
             text/plain;version=1.0.0;escaping=underscores;q=0.7,\
             application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited;q=0.6,\
             */*;q=0.5",
        ),
        (
            "scrape_protocols: [OpenMetricsText2.0.0, OpenMetricsText1.0.0]",
            "application/openmetrics-text;version=2.0.0;escaping=allow-utf-8;q=0.8,\
             application/openmetrics-text;version=1.0.0;escaping=allow-utf-8;q=0.7,*/*;q=0.6",
        ),
        (
            "scrape_protocols: [PrometheusText0.0.4]",
            "text/plain;version=0.0.4;q=0.8,*/*;q=0.7",
        ),
    ];

    for (settings, expected) in cases {
        let config = load(
            &format!("scrape_configs:\n- job_name: a\n  {settings}\n"),
            false,
        )
        .expect("valid config");
        let (target, server) = serve_once(b"Content-Type: text/plain\r\n", b"a 1\n").await;
        manager(config.scrape_configs[0].to_runtime_scrape_config())
            .scrape_once_raw(&target)
            .await
            .expect("scrape succeeds");
        let head = server.await.expect("server");
        let accept: Vec<_> = head
            .lines()
            .filter_map(|line| line.strip_prefix("accept: "))
            .collect();
        assert_eq!(accept, [expected], "settings={settings}");
    }
}

#[tokio::test]
async fn unusable_content_type_without_fallback_fails_with_the_go_message() {
    let cases: [(&[u8], &str); 5] = [
        (b"", BLANK_MESSAGE),
        (b"Content-Type:\r\n", BLANK_MESSAGE),
        (
            b"Content-Type: text/html; charset=utf-8\r\n",
            "received unsupported Content-Type \"text/html; charset=utf-8\" and no \
             fallback_scrape_protocol specified for target",
        ),
        (
            b"Content-Type: text/pl\xe4in\r\n",
            "cannot parse Content-Type \"text/pl\u{fffd}in\" (invalid media type token) and no \
             fallback_scrape_protocol for target",
        ),
        (
            b"Content-Type: application/openmetrics-text; version=2.0.0\r\n",
            "received OpenMetrics 2.0 Content-Type \"application/openmetrics-text; version=2.0.0\", \
             but the openmetrics2 feature flag is not enabled and no fallback_scrape_protocol \
             specified for target",
        ),
    ];
    for (headers, expected) in cases {
        let err = fetch(ScrapeConfig::new("a"), headers, b"a 1\n")
            .await
            .expect_err("scrape fails");
        assert!(matches!(err, ScrapeError::ContentType { .. }), "{err:?}");
        assert_eq!(err.to_string(), expected);
    }
}

#[tokio::test]
async fn fallback_scrape_protocol_resolves_an_unusable_content_type() {
    let fallback = ScrapeProtocol::OpenMetricsText1_0_0;
    let cases: [(&[u8], ScrapeFormatWarning); 2] = [
        (b"", ScrapeFormatWarning::BlankContentType { fallback }),
        (
            b"Content-Type: text/html\r\n",
            ScrapeFormatWarning::UnsupportedContentType {
                content_type: "text/html".to_owned(),
                fallback,
            },
        ),
    ];
    for (headers, warning) in cases {
        let config = ScrapeConfig::new("a").with_fallback_scrape_protocol(fallback);
        let fetched = fetch(config, headers, b"a 1\n# EOF\n")
            .await
            .expect("scrape succeeds");
        assert_eq!(fetched.format, Format::OPEN_METRICS_1_0_0);
        assert_eq!(fetched.format_warning, Some(warning));
        assert_eq!(fetched.body.as_slice(), b"a 1\n# EOF\n");
    }
}

#[tokio::test]
async fn usable_content_type_wins_over_the_fallback() {
    let config =
        ScrapeConfig::new("a").with_fallback_scrape_protocol(ScrapeProtocol::PrometheusProto);
    let fetched = fetch(
        config,
        b"Content-Type: text/plain; version=1.0.0; escaping=allow-utf-8\r\n",
        b"a 1\n",
    )
    .await
    .expect("scrape succeeds");
    assert_eq!(
        fetched.format,
        Format::TEXT_1_0_0.with_escaping_scheme(EscapingScheme::AllowUtf8)
    );
    assert_eq!(fetched.format_warning, None);
}

#[tokio::test]
async fn empty_body_succeeds_with_any_content_type() {
    for headers in [
        &b""[..],
        b"Content-Type: text/html\r\n",
        b"Content-Type: application/openmetrics-text; version=1.0.0\r\n",
    ] {
        let fetched = fetch(ScrapeConfig::new("a"), headers, b"")
            .await
            .expect("scrape succeeds");
        assert!(fetched.body.is_empty());
        assert_eq!(fetched.format, Format::TEXT);
        assert_eq!(fetched.format_warning, None);
    }
}

#[cfg(feature = "arrow")]
mod arrow {
    use std::io::Write;
    use std::ops::ControlFlow;
    use std::sync::Mutex;
    use std::time::Duration;

    use flate2::Compression;
    use flate2::write::GzEncoder;
    use prometheus_expfmt::arrow::OtapMetricRecords;
    use prometheus_expfmt::dto;
    use prometheus_expfmt::format::DEFAULT_PROTO_FIRST_SCRAPE_PROTOCOLS;
    use prometheus_scrape_manager::scrape::{
        ArrowScrapeSink, BodyBufferPool, ManagerStats, ScrapeReport, TargetFetcher,
    };
    use prost::Message;

    use super::*;

    /// Encodes `histogram` as the only metric of a delimited `MetricFamily` named `h`.
    fn encode(histogram: dto::Histogram) -> Vec<u8> {
        dto::MetricFamily {
            name: "h".to_owned(),
            r#type: dto::MetricType::Histogram as i32,
            metric: vec![dto::Metric {
                histogram: Some(histogram),
                ..Default::default()
            }],
            ..Default::default()
        }
        .encode_length_delimited_to_vec()
    }

    /// Schema 0 with one observation in the positive bucket at offset 0.
    fn native_histogram() -> dto::Histogram {
        dto::Histogram {
            sample_count: 1,
            sample_sum: 1.0,
            schema: 0,
            positive_span: vec![dto::BucketSpan {
                offset: 0,
                length: 1,
            }],
            positive_delta: vec![1],
            ..Default::default()
        }
    }

    /// [`native_histogram`] with a classic `le="1"` bucket for the same observation.
    fn classic_and_native_histogram() -> dto::Histogram {
        dto::Histogram {
            bucket: vec![dto::Bucket {
                upper_bound: 1.0,
                cumulative_count: 1,
                ..Default::default()
            }],
            ..native_histogram()
        }
    }

    /// Only a classic `le="1"` bucket, with a fractional count.
    fn float_classic_histogram() -> dto::Histogram {
        dto::Histogram {
            sample_count_float: 1.5,
            sample_sum: 1.0,
            bucket: vec![dto::Bucket {
                upper_bound: 1.0,
                cumulative_count_float: 1.5,
                ..Default::default()
            }],
            ..Default::default()
        }
    }

    #[derive(Default)]
    struct Batches(Mutex<Vec<OtapMetricRecords>>);

    impl ArrowScrapeSink for Batches {
        async fn on_batch(
            &self,
            _target: &ScrapeTarget,
            _scrape_timestamp_ms: i64,
            records: OtapMetricRecords,
        ) -> ControlFlow<()> {
            self.0.lock().expect("lock").push(records);
            ControlFlow::Continue(())
        }
    }

    async fn scrape(
        config: ScrapeConfig,
        headers: &'static [u8],
        body: &[u8],
    ) -> (ScrapeReport, Vec<OtapMetricRecords>, ManagerStats) {
        let (target, server) = serve_once(headers, body).await;
        let manager = manager(config);
        let sink = Batches::default();
        let ControlFlow::Continue(report) = manager.scrape_once_arrow(&target, &sink).await else {
            panic!("the sink never breaks");
        };
        server.await.expect("server");
        let batches = sink.0.into_inner().expect("lock");
        (report, batches, manager.stats())
    }

    #[tokio::test]
    async fn protobuf_response_delivers_native_histograms() {
        let config =
            ScrapeConfig::new("a").with_scrape_protocols(DEFAULT_PROTO_FIRST_SCRAPE_PROTOCOLS);
        assert_eq!(
            config.scrape_protocols,
            DEFAULT_PROTO_FIRST_SCRAPE_PROTOCOLS
        );
        let (report, batches, _) = scrape(
            config,
            b"Content-Type: application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited\r\n",
            &encode(native_histogram()),
        )
        .await;
        assert!(report.up, "{report:?}");
        assert_eq!(report.format_warning, None);
        assert_eq!(report.data_points_decoded, 1);
        let [batch] = batches.as_slice() else {
            panic!("expected one batch, got {}", batches.len());
        };
        let histograms = batch.exp_histogram_data_points().expect("native histogram");
        assert_eq!(histograms.num_rows(), 1);
    }

    /// Pins a known difference from Go, see "Bounded scrape scheduling and memory pools" in
    /// `specs/SPEC.md`: Go keeps only the classic buckets in the first job, and both kinds in the
    /// second.
    #[tokio::test]
    async fn protobuf_histogram_with_both_kinds_of_buckets_drops_the_classic_ones() {
        for settings in [
            "scrape_protocols: [PrometheusProto, PrometheusText0.0.4]",
            "scrape_native_histograms: true\n  always_scrape_classic_histograms: true",
        ] {
            let config = load(
                &format!("scrape_configs:\n- job_name: a\n  {settings}\n"),
                false,
            )
            .expect("valid config");
            let (report, batches, _) = scrape(
                config.scrape_configs[0].to_runtime_scrape_config(),
                b"Content-Type: application/vnd.google.protobuf\r\n",
                &encode(classic_and_native_histogram()),
            )
            .await;
            assert!(report.up, "{report:?}");
            assert_eq!(report.format_warning, None);
            let [batch] = batches.as_slice() else {
                panic!("expected one batch, got {}", batches.len());
            };
            assert!(batch.histogram_data_points().is_none(), "{settings}");
            let native = batch.exp_histogram_data_points().expect("native histogram");
            assert_eq!(native.num_rows(), 1, "{settings}");
        }
    }

    /// Pins another difference from the same table in `specs/SPEC.md`: Go keeps this histogram.
    #[tokio::test]
    async fn protobuf_classic_histogram_with_fractional_counts_is_dropped() {
        let config =
            ScrapeConfig::new("a").with_scrape_protocols(DEFAULT_PROTO_FIRST_SCRAPE_PROTOCOLS);
        let (report, batches, _) = scrape(
            config,
            b"Content-Type: application/vnd.google.protobuf\r\n",
            &encode(float_classic_histogram()),
        )
        .await;
        assert!(report.up, "{report:?}");
        assert_eq!(report.format_warning, None);
        assert_eq!(report.data_points_decoded, 0);
        assert!(batches.is_empty());
    }

    #[tokio::test]
    async fn missing_content_type_without_fallback_reports_the_target_down() {
        let body = b"a 1\n";
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(body).expect("compress");
        let gzip_body = gz.finish().expect("compress");
        let (report, batches, stats) = scrape(
            ScrapeConfig::new("a"),
            b"Content-Encoding: gzip\r\n",
            &gzip_body,
        )
        .await;
        assert!(!report.up);
        assert_eq!(report.error.as_deref(), Some(BLANK_MESSAGE));
        assert_eq!(report.wire_bytes, gzip_body.len());
        assert_eq!(report.uncompressed_bytes, body.len());
        assert_eq!(report.format_warning, None);
        assert!(batches.is_empty());
        assert_eq!((stats.scrapes_failed, stats.scrapes_succeeded), (1, 0));
    }

    #[tokio::test]
    async fn fallback_warning_is_reported_on_success_and_on_decode_failure() {
        let fallback = ScrapeProtocol::OpenMetricsText1_0_0;
        // OpenMetrics requires `# EOF`, which the text format does not, so the second case also
        // shows that the fallback picked the parser.
        for (body, up) in [(&b"a 1\n# EOF\n"[..], true), (b"a 1\n", false)] {
            let config = ScrapeConfig::new("a").with_fallback_scrape_protocol(fallback);
            let (report, _, _) = scrape(config, b"", body).await;
            assert_eq!(report.up, up, "{report:?}");
            assert_eq!(
                report.format_warning,
                Some(ScrapeFormatWarning::BlankContentType { fallback })
            );
        }
    }

    #[tokio::test]
    async fn empty_body_reports_the_target_up() {
        let config = ScrapeConfig::new("a");
        let fallback = ScrapeProtocol::OpenMetricsText1_0_0;
        let with_fallback = config.clone().with_fallback_scrape_protocol(fallback);
        for config in [config, with_fallback] {
            let (report, batches, _) = scrape(config, b"", b"").await;
            assert!(report.up, "{report:?}");
            assert_eq!(report.format_warning, None);
            assert!(batches.is_empty());
        }
    }

    /// Returns an empty body in the format the target declared, unlike `ReqwestFetcher`.
    struct EmptyFetcher(Format);

    impl TargetFetcher for EmptyFetcher {
        async fn fetch(
            &self,
            _target: &ScrapeTarget,
            pool: &BodyBufferPool,
        ) -> Result<FetchedScrape, ScrapeError> {
            Ok(FetchedScrape {
                body: pool.acquire(0).await,
                format: self.0.clone(),
                format_warning: None,
                scrape_timestamp_ms: 1_700_000_000_000,
                fetch_duration: Duration::ZERO,
                wire_bytes: 0,
            })
        }
    }

    #[tokio::test]
    async fn empty_body_from_a_custom_fetcher_reports_the_target_up() {
        let target = ScrapeTarget::parse("http://127.0.0.1:1/metrics").expect("target");
        for format in [
            Format::TEXT,
            Format::OPEN_METRICS_0_0_1,
            Format::OPEN_METRICS_1_0_0,
            Format::PROTO_DELIM,
        ] {
            let manager = ScrapeManager::new(ScrapeConfig::new("a"), EmptyFetcher(format.clone()))
                .expect("manager");
            let sink = Batches::default();
            let ControlFlow::Continue(report) = manager.scrape_once_arrow(&target, &sink).await
            else {
                panic!("the sink never breaks");
            };
            assert!(report.up, "{format:?}: {report:?}");
            assert_eq!(report.data_points_decoded, 0);
            assert!(sink.0.lock().unwrap().is_empty());
            assert_eq!(manager.stats().total_decoders_created, 0);
        }
    }
}
