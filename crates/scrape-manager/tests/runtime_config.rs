//! Conversion of parsed `scrape_configs` jobs into runtime [`ScrapeConfig`]s.

use std::num::NonZeroUsize;
use std::path::Path;

use prometheus_scrape_manager::config::{
    DEFAULT_SCRAPE_PROTOCOLS, ScrapeConfig as ParsedScrapeConfig, ScrapeProtocol, load, load_file,
};
use prometheus_scrape_manager::scrape::{
    BodyBufferPool, ReqwestFetcher, ScrapeError, ScrapeTarget, TargetFetcher,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn load_job(yaml: &str, job: &str) -> ParsedScrapeConfig {
    let cfg = load(yaml, false).expect("load config");
    cfg.scrape_configs
        .into_iter()
        .find(|sc| sc.job_name == job)
        .unwrap_or_else(|| panic!("job {job} not found"))
}

const ALL_FIELDS_YAML: &str = r#"
global:
  scrape_interval: 1m
scrape_configs:
  - job_name: all-fields
    scrape_interval: 30s
    scrape_timeout: 20s
    enable_compression: false
    body_size_limit: 5MB
    sample_limit: 500
    label_limit: 20
    label_name_length_limit: 50
    label_value_length_limit: 100
    honor_labels: true
    honor_timestamps: false
    track_timestamps_staleness: true
    scrape_native_histograms: true
    always_scrape_classic_histograms: true
    convert_classic_histograms_to_nhcb: false
    scrape_protocols: [PrometheusProto, OpenMetricsText1.0.0, PrometheusText0.0.4]
    fallback_scrape_protocol: PrometheusText1.0.0
    metric_name_escaping_scheme: underscores
    basic_auth:
      username: admin
      password: secret
    follow_redirects: false
    enable_http2: false
    tls_config:
      insecure_skip_verify: true
    static_configs:
      - targets: ["localhost:9090"]
    relabel_configs:
      - source_labels: [__address__]
        regex: "localhost:(.*)"
        target_label: port
        replacement: "$1"
      - action: labeldrop
        regex: __meta_.*
    metric_relabel_configs:
      - source_labels: [__name__]
        regex: expensive_.*
        action: drop
"#;

#[tokio::test]
async fn converts_every_field_of_a_job() {
    let parsed = load_job(ALL_FIELDS_YAML, "all-fields");
    let cfg = parsed.to_runtime_scrape_config();

    assert_eq!(cfg.job_name, "all-fields");
    assert_eq!(cfg.scrape_interval, std::time::Duration::from_secs(30));
    assert_eq!(cfg.scrape_timeout, std::time::Duration::from_secs(20));
    assert!(!cfg.enable_compression);
    assert_eq!(cfg.max_body_bytes, 5 * 1024 * 1024);
    assert_eq!(cfg.sample_limit, 500);
    assert_eq!(cfg.label_limit, 20);
    assert_eq!(cfg.label_name_length_limit, 50);
    assert_eq!(cfg.label_value_length_limit, 100);
    assert!(cfg.honor_labels);
    assert!(!cfg.honor_timestamps);
    assert!(cfg.track_timestamps_staleness);
    assert!(cfg.scrape_native_histograms);
    assert!(!cfg.always_scrape_classic_histograms);
    assert!(cfg.convert_classic_histograms_to_nhcb);
    assert_eq!(
        cfg.scrape_protocols,
        [
            ScrapeProtocol::PrometheusProto,
            ScrapeProtocol::OpenMetricsText1_0_0,
            ScrapeProtocol::PrometheusText0_0_4,
        ]
    );
    assert_eq!(
        cfg.fallback_scrape_protocol,
        Some(ScrapeProtocol::PrometheusText1_0_0)
    );
    assert!(cfg.enable_open_metrics);
    assert_eq!(cfg.relabel_configs.len(), 2);
    assert_eq!(cfg.relabel_configs, parsed.relabel_configs);
    assert_eq!(cfg.metric_relabel_configs.len(), 1);
    assert_eq!(cfg.metric_relabel_configs, parsed.metric_relabel_configs);

    assert_eq!(cfg.http_client_config, parsed.http_client_config);
    assert!(!cfg.http_client_config.follow_redirects);
    assert!(!cfg.http_client_config.enable_http2);
    assert!(cfg.http_client_config.tls_config.insecure_skip_verify);
    let client = cfg.http_client_config.build_client().expect("build client");
    let req = cfg
        .http_client_config
        .apply_to_request(client.get("http://localhost:9090/metrics"))
        .expect("apply auth")
        .build()
        .expect("build request");
    assert_eq!(
        req.headers().get("authorization").unwrap(),
        "Basic YWRtaW46c2VjcmV0"
    );

    cfg.validate().expect("runtime config is valid");

    let warnings = parsed.runtime_config_warnings();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("always_scrape_classic_histograms"))
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("convert_classic_histograms_to_nhcb"))
    );
}

#[test]
fn defaults_apply_and_do_not_warn() {
    let yaml = "scrape_configs:\n  - job_name: defaults\n";
    let parsed = load_job(yaml, "defaults");
    let cfg = parsed.to_runtime_scrape_config();

    assert_eq!(cfg.job_name, "defaults");
    assert_eq!(cfg.scrape_interval, std::time::Duration::from_secs(60));
    assert_eq!(cfg.scrape_timeout, std::time::Duration::from_secs(10));
    assert!(cfg.enable_compression);
    assert_eq!(cfg.max_body_bytes, 0);
    assert_eq!(cfg.effective_max_body_bytes(), usize::MAX);
    assert_eq!(cfg.sample_limit, 0);
    assert_eq!(cfg.label_limit, 0);
    assert_eq!(cfg.label_name_length_limit, 0);
    assert_eq!(cfg.label_value_length_limit, 0);
    assert!(!cfg.honor_labels);
    assert!(cfg.honor_timestamps);
    assert!(!cfg.track_timestamps_staleness);
    assert!(!cfg.scrape_native_histograms);
    assert!(!cfg.always_scrape_classic_histograms);
    assert!(cfg.convert_classic_histograms_to_nhcb);
    assert_eq!(cfg.scrape_protocols, DEFAULT_SCRAPE_PROTOCOLS);
    assert_eq!(cfg.fallback_scrape_protocol, None);
    assert!(cfg.relabel_configs.is_empty());
    assert!(cfg.metric_relabel_configs.is_empty());
    assert!(cfg.http_client_config.is_default());
    assert!(parsed.runtime_config_warnings().is_empty());
}

#[test]
fn converts_jobs_from_conf_good() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/config/conf.good.yml");
    let loaded = load_file(&path, false, false).expect("load conf.good.yml");
    let job = |name: &str| {
        loaded
            .scrape_configs
            .iter()
            .find(|sc| sc.job_name == name)
            .unwrap_or_else(|| panic!("job {name} not found"))
    };

    let sx_parsed = job("service-x");
    let sx = sx_parsed.to_runtime_scrape_config();
    assert_eq!(sx.job_name, "service-x");
    assert_eq!(sx.scrape_interval, std::time::Duration::from_secs(50));
    assert_eq!(sx.scrape_timeout, std::time::Duration::from_secs(5));
    assert!(sx.enable_compression);
    assert_eq!(sx.max_body_bytes, 10 * 1024 * 1024);
    assert_eq!(sx.sample_limit, 1000);
    assert_eq!(sx.label_limit, 35);
    assert_eq!(sx.label_name_length_limit, 210);
    assert_eq!(sx.label_value_length_limit, 210);
    assert!(!sx.honor_labels);
    assert!(sx.honor_timestamps);
    assert!(!sx.track_timestamps_staleness);
    assert!(!sx.scrape_native_histograms);
    assert!(!sx.always_scrape_classic_histograms);
    assert!(sx.convert_classic_histograms_to_nhcb);
    assert_eq!(sx.scrape_protocols, [ScrapeProtocol::PrometheusText0_0_4]);
    assert!(!sx.enable_open_metrics);
    assert_eq!(sx.fallback_scrape_protocol, None);
    assert_eq!(sx.relabel_configs.len(), 6);
    assert_eq!(sx.relabel_configs, sx_parsed.relabel_configs);
    assert_eq!(sx.metric_relabel_configs.len(), 1);
    assert_eq!(sx.metric_relabel_configs, sx_parsed.metric_relabel_configs);
    assert_eq!(sx.http_client_config, sx_parsed.http_client_config);
    assert!(sx.http_client_config.basic_auth.is_some());

    let prom_parsed = job("prometheus");
    let prom = prom_parsed.to_runtime_scrape_config();
    assert_eq!(prom.scrape_interval, std::time::Duration::from_secs(15));
    assert_eq!(prom.scrape_timeout, std::time::Duration::from_secs(10));
    assert_eq!(prom.max_body_bytes, 15 * 1024 * 1024);
    assert_eq!(prom.sample_limit, 1500);
    assert_eq!(prom.label_limit, 30);
    assert_eq!(prom.label_name_length_limit, 200);
    assert_eq!(prom.label_value_length_limit, 200);
    assert!(prom.honor_labels);
    assert_eq!(prom.scrape_protocols, DEFAULT_SCRAPE_PROTOCOLS);
    assert_eq!(
        prom.fallback_scrape_protocol,
        Some(ScrapeProtocol::PrometheusText0_0_4)
    );
    assert_eq!(prom.relabel_configs.len(), 6);
    assert!(prom.metric_relabel_configs.is_empty());
    assert!(prom.http_client_config.authorization.is_some());

    let federation = job("badfederation").to_runtime_scrape_config();
    assert!(!federation.honor_timestamps);

    let hetzner = job("hetzner").to_runtime_scrape_config();
    assert!(hetzner.scrape_native_histograms);
}

const LARGE_BODY_BYTES: usize = 17 * 1024 * 1024;
const _: () = assert!(LARGE_BODY_BYTES > prometheus_scrape_manager::scrape::DEFAULT_MAX_BODY_BYTES);

#[tokio::test]
async fn body_size_limit_zero_accepts_large_body() {
    let unlimited = load_job(
        "scrape_configs:\n  - job_name: unlimited\n    body_size_limit: 0\n    enable_compression: false\n",
        "unlimited",
    )
    .to_runtime_scrape_config();
    let limited = load_job(
        "scrape_configs:\n  - job_name: limited\n    body_size_limit: 1MB\n    enable_compression: false\n",
        "limited",
    )
    .to_runtime_scrape_config();
    assert_eq!(unlimited.max_body_bytes, 0);

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut req = [0u8; 2048];
            let _ = sock.read(&mut req).await.expect("read request");
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {LARGE_BODY_BYTES}\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(header.as_bytes())
                .await
                .expect("write header");
            // The limited scraper aborts after the headers, so ignore broken pipes.
            let _ = sock.write_all(&vec![b'a'; LARGE_BODY_BYTES]).await;
        }
    });

    let target = ScrapeTarget::parse(&format!("http://{addr}/metrics")).expect("target");
    let pool = BodyBufferPool::new(NonZeroUsize::MIN, 4 * 1024 * 1024);

    let fetched = ReqwestFetcher::new(&unlimited)
        .expect("fetcher")
        .fetch(&target, &pool)
        .await
        .expect("body_size_limit 0 accepts a large body");
    assert_eq!(fetched.uncompressed_bytes(), LARGE_BODY_BYTES);
    drop(fetched);

    let err = ReqwestFetcher::new(&limited)
        .expect("fetcher")
        .fetch(&target, &pool)
        .await
        .expect_err("1MB limit rejects the same body");
    assert!(matches!(
        err,
        ScrapeError::BodyTooLarge {
            limit_bytes: 1_048_576
        }
    ));

    server.await.expect("server join");
}
