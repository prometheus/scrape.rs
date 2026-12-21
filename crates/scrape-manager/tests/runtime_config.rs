//! Conversion of parsed `scrape_configs` jobs into runtime [`ScrapeConfig`]s, and the effect of
//! the converted HTTP client config on real requests.

use std::io::Write;
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use prometheus_expfmt::format::EscapingScheme;
use prometheus_scrape_manager::config::{
    RuntimeConfigWarning, ScrapeConfig as ParsedScrapeConfig, load, load_file,
};
use prometheus_scrape_manager::http_config::HttpClientConfig;
use prometheus_scrape_manager::scrape::{
    BodyBufferPool, FetchedScrape, RawScrapeSink, ReqwestFetcher, SchedulingMode, ScrapeConfig,
    ScrapeError, ScrapeManager, ScrapeTarget, TargetFetcher,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

fn load_job(yaml: &str, job: &str) -> ParsedScrapeConfig {
    let cfg = load(yaml, false).expect("load config");
    cfg.scrape_configs
        .into_iter()
        .find(|sc| sc.job_name == job)
        .unwrap_or_else(|| panic!("job {job} not found"))
}

fn runtime_job(yaml: &str, job: &str) -> ScrapeConfig {
    load_job(yaml, job).to_runtime_scrape_config()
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

#[test]
fn converts_the_applied_fields_of_a_job() {
    let parsed = load_job(ALL_FIELDS_YAML, "all-fields");
    let cfg = parsed.to_runtime_scrape_config();

    assert_eq!(cfg.job_name, "all-fields");
    assert_eq!(cfg.scrape_interval, Duration::from_secs(30));
    assert_eq!(cfg.scrape_timeout, Duration::from_secs(20));
    assert!(!cfg.enable_compression);
    assert_eq!(cfg.max_body_bytes, 5 * 1024 * 1024);
    assert!(cfg.track_timestamps_staleness);
    assert!(cfg.enable_open_metrics);
    assert_eq!(cfg.escaping_scheme, EscapingScheme::EscapeUnderscores);

    assert_eq!(cfg.http_client_config, parsed.http_client_config);
    assert!(!cfg.http_client_config.follow_redirects);
    assert!(!cfg.http_client_config.enable_http2);
    assert!(cfg.http_client_config.tls_config.insecure_skip_verify);
    assert!(cfg.http_client_config.basic_auth.is_some());

    cfg.validate().expect("runtime config is valid");

    assert_eq!(
        parsed.runtime_config_warnings(),
        [
            RuntimeConfigWarning::AlwaysScrapeClassicHistograms {
                job_name: "all-fields".to_owned()
            },
            RuntimeConfigWarning::ConvertClassicHistogramsToNhcbDisabled {
                job_name: "all-fields".to_owned()
            },
        ]
    );
}

#[test]
fn defaults_apply_and_do_not_warn() {
    let parsed = load_job("scrape_configs:\n  - job_name: defaults\n", "defaults");
    let cfg = parsed.to_runtime_scrape_config();

    assert_eq!(cfg.job_name, "defaults");
    assert_eq!(cfg.scrape_interval, Duration::from_secs(60));
    assert_eq!(cfg.scrape_timeout, Duration::from_secs(10));
    assert!(cfg.enable_compression);
    assert_eq!(cfg.max_body_bytes, 0);
    assert_eq!(cfg.effective_max_body_bytes(), usize::MAX);
    assert!(!cfg.track_timestamps_staleness);
    assert_eq!(cfg.escaping_scheme, EscapingScheme::AllowUtf8);
    assert!(cfg.http_client_config.is_default());
    assert!(parsed.runtime_config_warnings().is_empty());
}

#[test]
fn converts_every_escaping_scheme() {
    for (yaml_value, expected) in [
        ("allow-utf-8", EscapingScheme::AllowUtf8),
        ("underscores", EscapingScheme::EscapeUnderscores),
        ("dots", EscapingScheme::EscapeDots),
        ("values", EscapingScheme::EscapeValues),
    ] {
        let yaml = format!(
            "scrape_configs:\n  - job_name: escaping\n    metric_name_escaping_scheme: {yaml_value}\n"
        );
        assert_eq!(
            runtime_job(&yaml, "escaping").escaping_scheme,
            expected,
            "{yaml_value}"
        );
    }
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
    assert_eq!(sx.scrape_interval, Duration::from_secs(50));
    assert_eq!(sx.scrape_timeout, Duration::from_secs(5));
    assert!(sx.enable_compression);
    assert_eq!(sx.max_body_bytes, 10 * 1024 * 1024);
    assert!(!sx.track_timestamps_staleness);
    assert!(!sx.enable_open_metrics);
    assert_eq!(sx.http_client_config, sx_parsed.http_client_config);
    assert!(sx.http_client_config.basic_auth.is_some());

    let prom_parsed = job("prometheus");
    let prom = prom_parsed.to_runtime_scrape_config();
    assert_eq!(prom.scrape_interval, Duration::from_secs(15));
    assert_eq!(prom.scrape_timeout, Duration::from_secs(10));
    assert_eq!(prom.max_body_bytes, 15 * 1024 * 1024);
    assert_eq!(prom.http_client_config, prom_parsed.http_client_config);
    assert!(prom.http_client_config.authorization.is_some());
}

fn warnings_of(job_yaml: &str) -> Vec<RuntimeConfigWarning> {
    let yaml = format!("scrape_configs:\n  - job_name: w\n{job_yaml}");
    load_job(&yaml, "w").runtime_config_warnings()
}

fn ignored(option: &'static str) -> RuntimeConfigWarning {
    RuntimeConfigWarning::IgnoredOption {
        job_name: "w".to_owned(),
        option,
    }
}

#[test]
fn runtime_config_warnings_report_only_unsupported_values() {
    assert!(
        warnings_of(
            "    always_scrape_classic_histograms: false\n    convert_classic_histograms_to_nhcb: true\n"
        )
        .is_empty()
    );
    assert_eq!(
        warnings_of("    always_scrape_classic_histograms: true\n"),
        [RuntimeConfigWarning::AlwaysScrapeClassicHistograms {
            job_name: "w".to_owned()
        }]
    );
    assert_eq!(
        warnings_of("    convert_classic_histograms_to_nhcb: false\n"),
        [
            RuntimeConfigWarning::ConvertClassicHistogramsToNhcbDisabled {
                job_name: "w".to_owned()
            }
        ]
    );

    let cases = [
        (
            "    native_histogram_bucket_limit: 100\n",
            "native_histogram_bucket_limit",
        ),
        (
            "    native_histogram_min_bucket_factor: 1.1\n",
            "native_histogram_min_bucket_factor",
        ),
        (
            "    metric_name_validation_scheme: legacy\n",
            "metric_name_validation_scheme",
        ),
        ("    target_limit: 10\n", "target_limit"),
        ("    extra_scrape_metrics: true\n", "extra_scrape_metrics"),
        (
            "    scrape_failure_log_file: /tmp/failures.log\n",
            "scrape_failure_log_file",
        ),
    ];
    for (yaml, option) in cases {
        assert_eq!(warnings_of(yaml), [ignored(option)], "{option}");
    }
    assert!(
        warnings_of("    extra_scrape_metrics: false\n    metric_name_validation_scheme: utf8\n")
            .is_empty()
    );
}

#[test]
fn runtime_config_warnings_follow_global_defaults() {
    let yaml = "global:\n  always_scrape_classic_histograms: true\n  convert_classic_histograms_to_nhcb: false\n  extra_scrape_metrics: true\nscrape_configs:\n  - job_name: inherits\n  - job_name: overrides\n    always_scrape_classic_histograms: false\n    convert_classic_histograms_to_nhcb: true\n    extra_scrape_metrics: false\n";
    assert_eq!(
        load_job(yaml, "inherits").runtime_config_warnings(),
        [
            RuntimeConfigWarning::AlwaysScrapeClassicHistograms {
                job_name: "inherits".to_owned()
            },
            RuntimeConfigWarning::ConvertClassicHistogramsToNhcbDisabled {
                job_name: "inherits".to_owned()
            },
            RuntimeConfigWarning::IgnoredOption {
                job_name: "inherits".to_owned(),
                option: "extra_scrape_metrics"
            },
        ]
    );
    assert!(
        load_job(yaml, "overrides")
            .runtime_config_warnings()
            .is_empty()
    );
}

#[test]
fn runtime_config_warnings_display_names_the_job_and_option() {
    let messages: Vec<String> = [
        RuntimeConfigWarning::AlwaysScrapeClassicHistograms {
            job_name: "j".to_owned(),
        },
        RuntimeConfigWarning::ConvertClassicHistogramsToNhcbDisabled {
            job_name: "j".to_owned(),
        },
        ignored("target_limit"),
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    assert_eq!(
        messages,
        [
            "scrape config \"j\": always_scrape_classic_histograms is not supported, ignoring",
            "scrape config \"j\": convert_classic_histograms_to_nhcb cannot be disabled, ignoring",
            "scrape config \"w\": target_limit is not supported, ignoring",
        ]
    );
}

// --- HTTP fixtures -------------------------------------------------------------------------

async fn read_request_bytes(sock: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = sock.read(&mut chunk).await.expect("read request");
        assert!(
            n > 0,
            "client closed the connection before sending a request"
        );
        buf.extend_from_slice(&chunk[..n]);
    }
    buf
}

/// Answers one connection per entry in `responses` and returns the raw requests it read.
async fn serve_raw(responses: Vec<Vec<u8>>) -> (String, JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let url = format!("http://{}/metrics", listener.local_addr().expect("addr"));
    let handle = tokio::spawn(async move {
        let mut requests = Vec::new();
        for response in responses {
            let (mut sock, _) = listener.accept().await.expect("accept");
            requests.push(read_request_bytes(&mut sock).await);
            // Clients that reject a response abort the transfer, so write errors are expected.
            let _ = sock.write_all(&response).await;
            let _ = sock.shutdown().await;
        }
        requests
    });
    (url, handle)
}

/// Like [`serve_raw`], with every request decoded as UTF-8.
async fn serve(responses: Vec<Vec<u8>>) -> (String, JoinHandle<Vec<String>>) {
    let (url, raw) = serve_raw(responses).await;
    let handle = tokio::spawn(async move {
        raw.await
            .expect("server")
            .into_iter()
            .map(|r| String::from_utf8(r).expect("request is utf-8"))
            .collect()
    });
    (url, handle)
}

fn http_response(status: &str, headers: &[&str], body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {status}\r\nConnection: close\r\n").into_bytes();
    for header in headers {
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

fn ok_response(body: &[u8]) -> Vec<u8> {
    http_response(
        "200 OK",
        &[
            "Content-Type: text/plain; version=0.0.4",
            &format!("Content-Length: {}", body.len()),
        ],
        body,
    )
}

/// The raw value of header `name` in a raw request, without surrounding spaces.
fn raw_header_value(request: &[u8], name: &str) -> Option<Vec<u8>> {
    request.split(|b| *b == b'\n').skip(1).find_map(|line| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let colon = line.iter().position(|b| *b == b':')?;
        let (key, value) = (&line[..colon], &line[colon + 1..]);
        key.eq_ignore_ascii_case(name.as_bytes())
            .then(|| value.trim_ascii().to_vec())
    })
}

fn header_value(request: &str, name: &str) -> Option<String> {
    request.split("\r\n").skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

fn pool() -> BodyBufferPool {
    BodyBufferPool::new(NonZeroUsize::MIN, 4 * 1024 * 1024)
}

fn target(url: &str) -> ScrapeTarget {
    ScrapeTarget::parse(url).expect("target")
}

const AUTH_YAML: &str = r#"
scrape_configs:
  - job_name: auth
    enable_compression: false
    basic_auth:
      username: admin
      password: secret
    http_headers:
      X-Custom:
        values: [custom-value]
"#;

fn assert_auth_request(request: &str) {
    assert_eq!(
        header_value(request, "authorization").as_deref(),
        Some("Basic YWRtaW46c2VjcmV0"),
        "{request}"
    );
    assert_eq!(
        header_value(request, "x-custom").as_deref(),
        Some("custom-value"),
        "{request}"
    );
}

struct OutcomeSink(Mutex<Vec<Result<usize, String>>>);

impl RawScrapeSink for OutcomeSink {
    async fn on_raw_scrape(
        &self,
        _target: &ScrapeTarget,
        result: Result<FetchedScrape, ScrapeError>,
    ) -> ControlFlow<()> {
        self.0.lock().expect("lock").push(
            result
                .map(|f| f.uncompressed_bytes())
                .map_err(|e| e.to_string()),
        );
        ControlFlow::Continue(())
    }
}

// --- Authentication and custom headers reach the wire -----------------------------------

#[tokio::test]
async fn reqwest_fetcher_new_sends_auth_and_custom_headers() {
    let cfg = runtime_job(AUTH_YAML, "auth");
    let (url, server) = serve(vec![ok_response(b"up 1\n")]).await;

    let fetched = ReqwestFetcher::new(&cfg)
        .expect("fetcher")
        .fetch(&target(&url), &pool())
        .await
        .expect("fetch");
    assert_eq!(fetched.uncompressed_bytes(), 5);

    assert_auth_request(&server.await.expect("server")[0]);
}

#[tokio::test]
async fn reqwest_fetcher_with_client_sends_auth_and_custom_headers() {
    let cfg = runtime_job(AUTH_YAML, "auth");
    let (url, server) = serve(vec![ok_response(b"up 1\n")]).await;

    ReqwestFetcher::with_client(reqwest::Client::new(), &cfg)
        .expect("fetcher")
        .fetch(&target(&url), &pool())
        .await
        .expect("fetch");

    assert_auth_request(&server.await.expect("server")[0]);
}

#[tokio::test]
async fn scrape_manager_with_reqwest_sends_auth_and_custom_headers() {
    let cfg = runtime_job(AUTH_YAML, "auth");
    let (url, server) = serve(vec![ok_response(b"up 1\n")]).await;

    let manager = ScrapeManager::with_reqwest(cfg).expect("manager");
    let sink = OutcomeSink(Mutex::new(Vec::new()));
    let _ = tokio::time::timeout(
        Duration::from_secs(10),
        manager.run_once_raw(&[target(&url)], &sink),
    )
    .await
    .expect("scrape finishes");

    assert_eq!(*sink.0.lock().expect("lock"), [Ok(5)]);
    assert_auth_request(&server.await.expect("server")[0]);
}

#[tokio::test]
async fn default_http_client_config_adds_no_authorization() {
    let cfg = runtime_job("scrape_configs:\n  - job_name: plain\n", "plain");
    let (url, server) = serve(vec![ok_response(b"up 1\n")]).await;

    ReqwestFetcher::new(&cfg)
        .expect("fetcher")
        .fetch(&target(&url), &pool())
        .await
        .expect("fetch");

    let requests = server.await.expect("server");
    assert_eq!(header_value(&requests[0], "authorization"), None);
}

fn temp_file(name: &str, contents: impl AsRef<[u8]>) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("scrape-rs-{}-{name}", std::process::id()));
    std::fs::write(&path, contents).expect("write temp file");
    path
}

#[tokio::test]
async fn credential_files_are_read_on_every_fetch() {
    let token = temp_file("bearer-token", "token-1\n");
    let header = temp_file("header-value", "header-1\n");
    let yaml = format!(
        "scrape_configs:\n  - job_name: files\n    enable_compression: false\n    bearer_token_file: {}\n    http_headers:\n      X-File:\n        files: [{}]\n",
        token.display(),
        header.display()
    );
    let cfg = runtime_job(&yaml, "files");
    let (url, server) = serve(vec![ok_response(b"up 1\n"), ok_response(b"up 1\n")]).await;
    let fetcher = ReqwestFetcher::new(&cfg).expect("fetcher");
    let target = target(&url);

    fetcher.fetch(&target, &pool()).await.expect("first fetch");
    std::fs::write(&token, "token-2").expect("rotate token");
    std::fs::write(&header, "header-2").expect("rotate header");
    fetcher.fetch(&target, &pool()).await.expect("second fetch");

    let requests = server.await.expect("server");
    let seen: Vec<_> = requests
        .iter()
        .map(|r| (header_value(r, "authorization"), header_value(r, "x-file")))
        .collect();
    let _ = std::fs::remove_file(token);
    let _ = std::fs::remove_file(header);
    assert_eq!(
        seen,
        [
            (
                Some("Bearer token-1".to_owned()),
                Some("header-1".to_owned())
            ),
            (
                Some("Bearer token-2".to_owned()),
                Some("header-2".to_owned())
            ),
        ]
    );
}

#[tokio::test]
async fn missing_credentials_file_is_an_io_error_at_fetch_time() {
    let cfg = runtime_job(
        "scrape_configs:\n  - job_name: missing\n    authorization:\n      credentials_file: /nonexistent/scrape-rs-credentials\n",
        "missing",
    );
    // Construction does not read files, so a rotated or not yet created file is not a config error.
    let fetcher = ReqwestFetcher::new(&cfg).expect("fetcher");

    let err = fetcher
        .fetch(&target("http://127.0.0.1:9/metrics"), &pool())
        .await
        .expect_err("credentials file does not exist");
    assert!(
        matches!(&err, ScrapeError::Io(e) if e.kind() == std::io::ErrorKind::NotFound),
        "{err:?}"
    );
}

// --- Non-ASCII credentials and header values ------------------------------------------------

/// Go accepts bytes of `0x80` and above in header values and reads credential files as raw
/// bytes, so none of these configs may fail here.
#[tokio::test]
async fn non_ascii_credentials_and_header_values_reach_the_wire_unchanged() {
    use base64::Engine as _;

    // A byte that is not valid UTF-8, with the white space that `TrimSpace` removes around it.
    let token_file = temp_file("non-ascii-token", b"  tok\xffen \n");
    let header_file = temp_file("non-ascii-header", b"\n h\xe9ader \t\n");
    let user_file = temp_file("non-ascii-user", b"us\xe9r\n");

    let token_job = format!(
        "scrape_configs:\n  - job_name: non-ascii\n    enable_compression: false\n    bearer_token_file: {}\n    http_headers:\n      X-Inline:\n        values: [\"caf\u{e9}\"]\n      X-Secret:\n        secrets: [\"s\u{e9}cret\"]\n      X-File:\n        files: [{}]\n",
        token_file.display(),
        header_file.display()
    );
    let creds_job = "scrape_configs:\n  - job_name: non-ascii\n    enable_compression: false\n    authorization:\n      credentials: \"t\u{f6}k\u{e9}n\"\n";
    let basic_job = format!(
        "scrape_configs:\n  - job_name: non-ascii\n    enable_compression: false\n    basic_auth:\n      username_file: {}\n      password: \"p\u{e4}ssword\"\n",
        user_file.display()
    );

    let (url, server) = serve_raw(vec![
        ok_response(b"up 1\n"),
        ok_response(b"up 1\n"),
        ok_response(b"up 1\n"),
    ])
    .await;
    for yaml in [token_job.as_str(), creds_job, basic_job.as_str()] {
        let cfg = runtime_job(yaml, "non-ascii");
        ReqwestFetcher::new(&cfg)
            .expect("non-ASCII settings construct")
            .fetch(&target(&url), &pool())
            .await
            .expect("fetch with non-ASCII settings");
    }
    let requests = server.await.expect("server");
    for file in [&token_file, &header_file, &user_file] {
        let _ = std::fs::remove_file(file);
    }

    let get = |i: usize, name: &str| raw_header_value(&requests[i], name);
    assert_eq!(get(0, "authorization"), Some(b"Bearer tok\xffen".to_vec()));
    assert_eq!(get(0, "x-inline"), Some("caf\u{e9}".as_bytes().to_vec()));
    assert_eq!(get(0, "x-secret"), Some("s\u{e9}cret".as_bytes().to_vec()));
    assert_eq!(get(0, "x-file"), Some(b"h\xe9ader".to_vec()));
    assert_eq!(
        get(1, "authorization"),
        Some("Bearer t\u{f6}k\u{e9}n".as_bytes().to_vec())
    );
    let userpass = [b"us\xe9r:".as_slice(), "p\u{e4}ssword".as_bytes()].concat();
    let expected = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(userpass)
    );
    assert_eq!(get(2, "authorization"), Some(expected.into_bytes()));
}

// --- Redirects and client construction --------------------------------------------------------

#[tokio::test]
async fn follow_redirects_setting_reaches_the_client() {
    let redirect = || http_response("302 Found", &["Location: /final", "Content-Length: 0"], b"");
    let job = |follow: bool| {
        runtime_job(
            &format!(
                "scrape_configs:\n  - job_name: redirects\n    enable_compression: false\n    follow_redirects: {follow}\n"
            ),
            "redirects",
        )
    };

    let (url, server) = serve(vec![redirect()]).await;
    let err = ReqwestFetcher::new(&job(false))
        .expect("fetcher")
        .fetch(&target(&url), &pool())
        .await
        .expect_err("redirect is not followed");
    assert!(
        matches!(err, ScrapeError::UnexpectedStatus { status: 302 }),
        "{err:?}"
    );
    assert_eq!(server.await.expect("server").len(), 1);

    let (url, server) = serve(vec![redirect(), ok_response(b"up 1\n")]).await;
    ReqwestFetcher::new(&job(true))
        .expect("fetcher")
        .fetch(&target(&url), &pool())
        .await
        .expect("redirect is followed");
    let requests = server.await.expect("server");
    assert_eq!(requests.len(), 2);
    assert!(requests[1].starts_with("GET /final "), "{}", requests[1]);
}

#[test]
fn unsupported_http_client_config_fails_at_construction() {
    let oauth2 = runtime_job(
        "scrape_configs:\n  - job_name: oauth\n    oauth2:\n      client_id: id\n      client_secret: secret\n      token_url: http://localhost/token\n",
        "oauth",
    );
    assert!(matches!(
        ReqwestFetcher::new(&oauth2),
        Err(ScrapeError::InvalidConfig(_))
    ));
    assert!(matches!(
        ReqwestFetcher::with_client(reqwest::Client::new(), &oauth2),
        Err(ScrapeError::InvalidConfig(_))
    ));
    assert!(matches!(
        ScrapeManager::with_reqwest(oauth2.clone()),
        Err(ScrapeError::InvalidConfig(_))
    ));
    assert!(matches!(
        ScrapeManager::new(oauth2, ()),
        Err(ScrapeError::InvalidConfig(_))
    ));
}

#[test]
fn invalid_inline_header_bytes_fail_at_construction() {
    let with_http = |yaml: &str| {
        let http: HttpClientConfig = serde_yaml::from_str(yaml).expect("parse http config");
        ScrapeConfig::new("headers").with_http_client_config(http)
    };

    for valid in [
        "http_headers: {X-A: {values: [a]}}\n",
        "authorization: {credentials: token}\n",
    ] {
        let cfg = with_http(valid);
        assert!(ReqwestFetcher::new(&cfg).is_ok(), "{valid}");
        assert!(
            ReqwestFetcher::with_client(reqwest::Client::new(), &cfg).is_ok(),
            "{valid}"
        );
    }
    for invalid in [
        "http_headers: {X-A: {values: [\"a\\n\"]}}\n",
        "authorization: {credentials: \"token\\n\"}\n",
        "authorization: {type: \"Bad\\nType\", credentials_file: /tmp/token}\n",
    ] {
        let cfg = with_http(invalid);
        assert!(
            matches!(
                ReqwestFetcher::new(&cfg),
                Err(ScrapeError::InvalidConfig(_))
            ),
            "{invalid}"
        );
        assert!(
            matches!(
                ReqwestFetcher::with_client(reqwest::Client::new(), &cfg),
                Err(ScrapeError::InvalidConfig(_))
            ),
            "{invalid}"
        );
        assert!(
            matches!(
                ScrapeManager::new(cfg, ()),
                Err(ScrapeError::InvalidConfig(_))
            ),
            "{invalid}"
        );
    }
}

// --- body_size_limit ---------------------------------------------------------------------------

const LARGE_BODY_BYTES: usize = 17 * 1024 * 1024;
const _: () = assert!(LARGE_BODY_BYTES > prometheus_scrape_manager::scrape::DEFAULT_MAX_BODY_BYTES);

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(data).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

#[derive(Clone, Copy, Debug)]
enum Wire {
    /// `Content-Length` header, so an oversized body is rejected before any byte is read.
    IdentityWithLength,
    /// No `Content-Length`, so the body is counted while it streams.
    IdentityStreamed,
    /// `Content-Encoding: gzip`, so the limit applies to the inflated bytes.
    Gzip,
}

fn large_body_response(wire: Wire) -> Vec<u8> {
    let body = vec![b'a'; LARGE_BODY_BYTES];
    let content_type = "Content-Type: text/plain; version=0.0.4";
    match wire {
        Wire::IdentityWithLength => http_response(
            "200 OK",
            &[content_type, &format!("Content-Length: {LARGE_BODY_BYTES}")],
            &body,
        ),
        Wire::IdentityStreamed => http_response("200 OK", &[content_type], &body),
        Wire::Gzip => {
            let compressed = gzip(&body);
            http_response(
                "200 OK",
                &[
                    content_type,
                    "Content-Encoding: gzip",
                    &format!("Content-Length: {}", compressed.len()),
                ],
                &compressed,
            )
        }
    }
}

#[tokio::test]
async fn body_size_limit_bounds_every_response_encoding() {
    let job = |limit: &str| {
        runtime_job(
            &format!("scrape_configs:\n  - job_name: sized\n    body_size_limit: {limit}\n"),
            "sized",
        )
    };
    let unlimited = job("0");
    let limited = job("1MB");
    let unset = runtime_job("scrape_configs:\n  - job_name: sized\n", "sized");
    assert_eq!(unlimited.max_body_bytes, 0);
    assert_eq!(unset.max_body_bytes, 0);
    assert!(unlimited.enable_compression);

    for wire in [Wire::IdentityWithLength, Wire::IdentityStreamed, Wire::Gzip] {
        for (name, cfg) in [("0", &unlimited), ("unset", &unset)] {
            let (url, server) = serve(vec![large_body_response(wire)]).await;
            let fetched = ReqwestFetcher::new(cfg)
                .expect("fetcher")
                .fetch(&target(&url), &pool())
                .await
                .unwrap_or_else(|e| panic!("{wire:?} with body_size_limit {name}: {e}"));
            assert_eq!(fetched.uncompressed_bytes(), LARGE_BODY_BYTES, "{wire:?}");
            drop(fetched);
            server.await.expect("server");
        }

        let (url, server) = serve(vec![large_body_response(wire)]).await;
        let err = ReqwestFetcher::new(&limited)
            .expect("fetcher")
            .fetch(&target(&url), &pool())
            .await
            .expect_err("1MB limit rejects the body");
        assert!(
            matches!(
                err,
                ScrapeError::BodyTooLarge {
                    limit_bytes: 1_048_576
                }
            ),
            "{wire:?}: {err:?}"
        );
        server.await.expect("server");
    }
}

// --- Credential file reads run off the executor, inside scrape_timeout, and stay bounded -------

/// A named pipe that a reader can open without waiting, but whose reads block until
/// [`SlowFile::release_after`] writes to it, like a stalled filesystem would.
///
/// The pipe is opened for reading and writing up front, so opening it never blocks. This keeps
/// the helper from hanging when the code under test fails before it opens the file, and every
/// wait in it is bounded.
#[cfg(unix)]
struct SlowFile {
    path: std::path::PathBuf,
    writer: std::fs::File,
}

#[cfg(unix)]
impl SlowFile {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("scrape-rs-{}-{name}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo failed");
        let writer = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .expect("open fifo");
        Self { path, writer }
    }

    /// Writes a token after `delay`, which unblocks every reader, and returns the value of
    /// `observed` just before it did.
    fn release_after(
        self,
        delay: Duration,
        observed: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) -> std::thread::JoinHandle<usize> {
        std::thread::spawn(move || {
            std::thread::sleep(delay);
            let seen = observed.load(std::sync::atomic::Ordering::SeqCst);
            let Self { path, mut writer } = self;
            writer.write_all(b"token").expect("write token");
            // Unlink while the descriptor is still open, so a reader that arrives late fails with
            // `NotFound` instead of blocking on a pipe that no writer can reach any more. Closing
            // the last writer afterwards ends the readers that wait for end of file.
            let _ = std::fs::remove_file(&path);
            drop(writer);
            seen
        })
    }

    fn config(&self, scheduling: SchedulingMode, scrape_timeout: Duration) -> ScrapeConfig {
        let http: HttpClientConfig =
            serde_yaml::from_str(&format!("bearer_token_file: {}\n", self.path.display()))
                .expect("parse http config");
        ScrapeConfig::new("slow")
            .with_scrape_interval(Duration::from_secs(30))
            .with_scrape_timeout(scrape_timeout)
            .with_scheduling(scheduling)
            .with_http_client_config(http)
    }
}

#[cfg(unix)]
#[test]
fn released_slow_file_cannot_block_a_late_reader() {
    let file = SlowFile::new("late-reader");
    let path = file.path.clone();
    file.release_after(
        Duration::ZERO,
        std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
    )
    .join()
    .expect("writer thread");

    let err = std::fs::File::open(&path).expect_err("the path is gone, so opening cannot block");
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
}

#[cfg(unix)]
#[tokio::test]
async fn slow_credential_file_read_does_not_block_other_tasks() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let file = SlowFile::new("slow-read");
    let cfg = file.config(SchedulingMode::default(), Duration::from_secs(10));
    let (url, server) = serve(vec![ok_response(b"up 1\n")]).await;
    let fetcher = ReqwestFetcher::new(&cfg).expect("fetcher");

    // The runtime has a single thread, so a read on the executor would freeze this ticker.
    let ticks = Arc::new(AtomicUsize::new(0));
    let ticker = {
        let ticks = Arc::clone(&ticks);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                ticks.fetch_add(1, Ordering::SeqCst);
            }
        })
    };
    let writer = file.release_after(Duration::from_millis(300), Arc::clone(&ticks));

    let result = fetcher.fetch(&target(&url), &pool()).await;
    ticker.abort();
    let ticks_while_blocked = writer.join().expect("writer thread");

    let fetched = result.expect("fetch succeeds once the file is readable");
    assert_eq!(fetched.uncompressed_bytes(), 5);
    assert!(
        ticks_while_blocked >= 5,
        "other tasks made only {ticks_while_blocked} ticks while the file read was blocked"
    );
    let requests = server.await.expect("server");
    assert_eq!(
        header_value(&requests[0], "authorization").as_deref(),
        Some("Bearer token")
    );
}

#[cfg(unix)]
#[tokio::test]
async fn slow_credential_file_read_counts_against_scrape_timeout() {
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;

    let file = SlowFile::new("timeout-read");
    let scrape_timeout = Duration::from_millis(200);
    let cfg = file.config(SchedulingMode::default(), scrape_timeout);
    let fetcher = ReqwestFetcher::new(&cfg).expect("fetcher");
    let writer = file.release_after(Duration::from_millis(1500), Arc::new(AtomicUsize::new(0)));

    let started = Instant::now();
    let result = fetcher
        .fetch(&target("http://127.0.0.1:9/metrics"), &pool())
        .await;
    let elapsed = started.elapsed();
    writer.join().expect("writer thread");

    let err = result.expect_err("the file read outlasts the scrape timeout");
    assert!(
        matches!(err, ScrapeError::TimedOut { timeout } if timeout == scrape_timeout),
        "{err:?}"
    );
    assert!(
        elapsed < Duration::from_millis(1000),
        "timed out after {elapsed:?}, which is not bounded by scrape_timeout"
    );
}
