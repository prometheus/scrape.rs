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

//! Integration tests for HTTP service discovery (`http_sd_configs`), ported from Prometheus
//! [`discovery/http/http_test.go`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/http/http_test.go).

mod common;

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use prometheus_scrape_manager::discovery::{
    ADDRESS_LABEL, DiscoveryError, DiscoveryManager, DiscoverySink, HttpDiscovery, HttpSdConfig,
    TargetGroup,
};
use prometheus_scrape_manager::http_config::{BasicAuth, Duration as PromDuration, Secret};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// One canned HTTP response.
#[derive(Clone)]
struct Reply {
    status: &'static str,
    content_type: Option<&'static str>,
    body: String,
}

impl Reply {
    fn json(body: &str) -> Self {
        Self {
            status: "200 OK",
            content_type: Some("application/json"),
            body: body.to_owned(),
        }
    }
}

/// A local HTTP SD endpoint. Replies are served in order, and the last one repeats.
struct SdServer {
    addr: SocketAddr,
    replies: Arc<Mutex<VecDeque<Reply>>>,
    requests: Arc<Mutex<Vec<String>>>,
    served: Arc<AtomicUsize>,
}

impl SdServer {
    async fn start(replies: Vec<Reply>) -> Self {
        Self::start_with_delay(replies, Duration::ZERO).await
    }

    async fn start_with_delay(replies: Vec<Reply>, delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let replies = Arc::new(Mutex::new(VecDeque::from(replies)));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let served = Arc::new(AtomicUsize::new(0));
        let (q, r, s) = (replies.clone(), requests.clone(), served.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let (q, r, s) = (q.clone(), r.clone(), s.clone());
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    let mut chunk = [0u8; 512];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => head.extend_from_slice(&chunk[..n]),
                        }
                    }
                    r.lock()
                        .expect("lock")
                        .push(String::from_utf8_lossy(&head).into_owned());
                    tokio::time::sleep(delay).await;
                    let reply = {
                        let mut q = q.lock().expect("lock");
                        if q.len() > 1 {
                            q.pop_front().expect("non-empty")
                        } else {
                            q.front().cloned().expect("at least one reply")
                        }
                    };
                    let content_type = reply
                        .content_type
                        .map(|ct| format!("Content-Type: {ct}\r\n"))
                        .unwrap_or_default();
                    let resp = format!(
                        "HTTP/1.1 {}\r\n{content_type}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                        reply.status,
                        reply.body.len(),
                        reply.body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    s.fetch_add(1, Ordering::SeqCst);
                });
            }
        });
        Self {
            addr,
            replies,
            requests,
            served,
        }
    }

    fn url(&self) -> String {
        format!("http://{}/sd?job=node", self.addr)
    }

    fn set(&self, replies: Vec<Reply>) {
        *self.replies.lock().expect("lock") = VecDeque::from(replies);
    }

    fn last_request(&self) -> String {
        self.requests
            .lock()
            .expect("lock")
            .last()
            .cloned()
            .expect("a request")
    }
}

fn config(url: &str, refresh_interval: Duration) -> HttpSdConfig {
    HttpSdConfig {
        url: url.to_owned(),
        refresh_interval: PromDuration(refresh_interval),
        ..HttpSdConfig::default()
    }
}

fn discovery(url: &str) -> HttpDiscovery {
    common::install_crypto_provider();
    HttpDiscovery::new(config(url, Duration::from_secs(30))).expect("valid config")
}

fn group(url: &str, index: usize, addresses: &[&str], labels: &[(&str, &str)]) -> TargetGroup {
    let mut group_labels: BTreeMap<String, String> = labels
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    group_labels.insert("__meta_url".to_owned(), url.to_owned());
    TargetGroup {
        targets: addresses
            .iter()
            .map(|a| BTreeMap::from([(ADDRESS_LABEL.to_owned(), (*a).to_owned())]))
            .collect(),
        labels: group_labels,
        source: format!("{url}:{index}"),
    }
}

fn removed(url: &str, index: usize) -> TargetGroup {
    TargetGroup {
        source: format!("{url}:{index}"),
        ..TargetGroup::default()
    }
}

/// Finds a header by case-insensitive name in a raw request head.
fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|line| {
        let (k, v) = line.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// Port of Go `TestHTTPValidRefresh`, which serves `fixtures/http_sd.good.json`.
#[tokio::test]
async fn valid_refresh() {
    let server = SdServer::start(vec![Reply::json(
        r#"[{"labels": {"__meta_datacenter": "bru1"}, "targets": ["127.0.0.1:9090"]}]"#,
    )])
    .await;
    let url = server.url();
    let mut d = discovery(&url);
    let groups = d.refresh().await.expect("refresh");
    assert_eq!(
        groups,
        [group(
            &url,
            0,
            &["127.0.0.1:9090"],
            &[("__meta_datacenter", "bru1")]
        )]
    );

    let head = server.last_request();
    assert!(head.starts_with("GET /sd?job=node HTTP/1.1\r\n"), "{head}");
    assert_eq!(header(&head, "accept"), Some("application/json"));
    assert_eq!(
        header(&head, "x-prometheus-refresh-interval-seconds"),
        Some("30")
    );
    assert!(
        header(&head, "user-agent").is_some_and(|ua| ua.starts_with("prometheus-scrape-manager/")),
        "{head}"
    );
    assert_eq!(header(&head, "authorization"), None);
}

#[tokio::test]
async fn sends_fractional_refresh_interval_and_basic_auth() {
    common::install_crypto_provider();
    let server = SdServer::start(vec![Reply::json("[]")]).await;
    let mut cfg = config(&server.url(), Duration::from_millis(1500));
    cfg.http_client_config.basic_auth = Some(BasicAuth {
        username: "user".to_owned(),
        password: Secret::new("pässword"),
        ..BasicAuth::default()
    });
    let mut d = HttpDiscovery::new(cfg).expect("valid config");
    assert_eq!(d.refresh().await.expect("refresh"), []);

    let head = server.last_request();
    assert_eq!(
        header(&head, "x-prometheus-refresh-interval-seconds"),
        Some("1.5")
    );
    // base64("user:pässword") with the password in UTF-8.
    assert_eq!(
        header(&head, "authorization"),
        Some("Basic dXNlcjpww6Rzc3dvcmQ=")
    );
}

/// Port of Go `TestHTTPInvalidCode`.
#[tokio::test]
async fn invalid_status_code() {
    let server = SdServer::start(vec![Reply {
        status: "400 Bad Request",
        content_type: Some("application/json"),
        body: "[]".to_owned(),
    }])
    .await;
    let err = discovery(&server.url())
        .refresh()
        .await
        .expect_err("400 fails");
    assert!(matches!(err, DiscoveryError::HttpStatus(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        "server returned HTTP status 400 Bad Request"
    );
}

/// Port of Go `TestHTTPInvalidFormat`, plus a response without `Content-Type`.
#[tokio::test]
async fn invalid_content_type() {
    let server = SdServer::start(vec![Reply {
        status: "200 OK",
        content_type: Some("text/plain; charset=utf-8"),
        body: "{}\n".to_owned(),
    }])
    .await;
    let mut d = discovery(&server.url());
    let err = d.refresh().await.expect_err("text/plain fails");
    assert!(
        matches!(err, DiscoveryError::UnsupportedContentType(_)),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        r#"unsupported content type "text/plain; charset=utf-8""#
    );

    server.set(vec![Reply {
        status: "200 OK",
        content_type: None,
        body: "[]".to_owned(),
    }]);
    let err = d.refresh().await.expect_err("missing Content-Type fails");
    assert_eq!(err.to_string(), r#"unsupported content type """#);
}

#[tokio::test]
async fn accepts_content_type_with_charset_and_surrounding_spaces() {
    let server = SdServer::start(vec![Reply {
        status: "200 OK",
        content_type: Some("Application/JSON; charset=\"UTF-8\"  "),
        body: r#"[{"targets": ["a:1"]}]"#.to_owned(),
    }])
    .await;
    let url = server.url();
    let groups = discovery(&url).refresh().await.expect("refresh");
    assert_eq!(groups, [group(&url, 0, &["a:1"], &[])]);
}

#[tokio::test]
async fn rejects_bodies_go_rejects_and_accepts_top_level_null() {
    let server = SdServer::start(vec![Reply::json("[]")]).await;
    let mut d = discovery(&server.url());

    server.set(vec![Reply::json(r#"[{"targets": ["a:1"]}, null]"#)]);
    let err = d.refresh().await.expect_err("null group fails");
    assert!(matches!(err, DiscoveryError::NilTargetGroup), "{err:?}");
    assert_eq!(err.to_string(), "nil target group item found");

    for body in [
        "{}",
        r#"[{"targets": ["a:1"], "extra": 1}]"#,
        r#"[{"targets": ["a:1"]}"#,
    ] {
        server.set(vec![Reply::json(body)]);
        let err = d.refresh().await.expect_err(body);
        assert!(matches!(err, DiscoveryError::Json(_)), "{body}: {err:?}");
    }

    // Go's `json.Unmarshal` turns a top-level `null` into an empty slice.
    server.set(vec![Reply::json("null")]);
    assert_eq!(d.refresh().await.expect("null is no groups"), []);
}

#[tokio::test]
async fn keeps_non_ascii_labels_and_overrides_meta_url() {
    let server = SdServer::start(vec![Reply::json(
        r#"[{"labels": {"env": "prød", "__meta_url": "spoofed"}, "targets": ["[::1]:9100"]}]"#,
    )])
    .await;
    let url = server.url();
    let groups = discovery(&url).refresh().await.expect("refresh");
    assert_eq!(
        groups,
        [group(&url, 0, &["[::1]:9100"], &[("env", "prød")])]
    );
}

/// Port of Go `TestSourceDisappeared`.
#[tokio::test]
async fn source_disappeared() {
    let one = r#"{"labels": {"k": "1"}, "targets": ["127.0.0.1"]}"#;
    let two = r#"{"labels": {"k": "2"}, "targets": ["127.0.0.1"]}"#;
    let three = r#"{"labels": {"k": "3"}, "targets": ["127.0.0.1"]}"#;
    let v = r#"{"labels": {"k": "v"}, "targets": ["127.0.0.2"]}"#;
    let vv = r#"{"labels": {"k": "vv"}, "targets": ["127.0.0.3"]}"#;
    let server = SdServer::start(vec![Reply::json("[]")]).await;
    let url = server.url();
    let g = |i, k, addr| group(&url, i, &[addr], &[("k", k)]);

    let cases: Vec<(Vec<String>, Vec<Vec<TargetGroup>>)> = vec![
        (vec!["[]".into(), "[]".into()], vec![vec![], vec![]]),
        (
            vec![format!("[{one}]"), format!("[{one},{two}]")],
            vec![
                vec![g(0, "1", "127.0.0.1")],
                vec![g(0, "1", "127.0.0.1"), g(1, "2", "127.0.0.1")],
            ],
        ),
        (
            vec![format!("[{one},{two}]"), format!("[{one}]")],
            vec![
                vec![g(0, "1", "127.0.0.1"), g(1, "2", "127.0.0.1")],
                vec![g(0, "1", "127.0.0.1"), removed(&url, 1)],
            ],
        ),
        (
            vec![
                format!("[{one},{two},{three}]"),
                format!("[{one}]"),
                format!("[{v},{vv}]"),
            ],
            vec![
                vec![
                    g(0, "1", "127.0.0.1"),
                    g(1, "2", "127.0.0.1"),
                    g(2, "3", "127.0.0.1"),
                ],
                vec![g(0, "1", "127.0.0.1"), removed(&url, 1), removed(&url, 2)],
                vec![g(0, "v", "127.0.0.2"), g(1, "vv", "127.0.0.3")],
            ],
        ),
    ];
    for (responses, expected) in cases {
        let mut d = discovery(&url);
        for (body, want) in responses.iter().zip(expected) {
            server.set(vec![Reply::json(body)]);
            assert_eq!(d.refresh().await.expect("refresh"), want, "{body}");
        }
    }
}

#[tokio::test]
async fn failed_pass_does_not_forget_the_last_good_length() {
    let server = SdServer::start(vec![Reply::json("[]")]).await;
    let url = server.url();
    let mut d = discovery(&url);
    server.set(vec![Reply::json(
        r#"[{"targets": ["a:1"]}, {"targets": ["b:1"]}]"#,
    )]);
    assert_eq!(d.refresh().await.expect("refresh").len(), 2);

    server.set(vec![Reply {
        status: "503 Service Unavailable",
        content_type: None,
        body: String::new(),
    }]);
    d.refresh().await.expect_err("503 fails");

    server.set(vec![Reply::json(r#"[{"targets": ["a:1"]}]"#)]);
    assert_eq!(
        d.refresh().await.expect("refresh"),
        [group(&url, 0, &["a:1"], &[]), removed(&url, 1)]
    );
}

#[tokio::test]
async fn request_times_out_after_refresh_interval() {
    common::install_crypto_provider();
    let server = SdServer::start_with_delay(vec![Reply::json("[]")], Duration::from_secs(30)).await;
    let mut d =
        HttpDiscovery::new(config(&server.url(), Duration::from_millis(200))).expect("valid");
    let err = tokio::time::timeout(Duration::from_secs(5), d.refresh())
        .await
        .expect("the request has its own timeout")
        .expect_err("times out");
    assert!(
        matches!(&err, DiscoveryError::Http(e) if e.is_timeout()),
        "{err:?}"
    );
}

#[test]
fn new_rejects_configs_go_rejects() {
    common::install_crypto_provider();
    for (url, msg) in [
        ("", "URL is missing"),
        ("ftp://127.0.0.1/sd", "URL scheme must be 'http' or 'https'"),
        ("http:///sd", "host is missing in URL"),
    ] {
        let err = HttpDiscovery::new(config(url, Duration::from_secs(60))).expect_err(url);
        assert!(
            matches!(&err, DiscoveryError::InvalidConfig(m) if m == msg),
            "{url}: {err:?}"
        );
    }
}

/// Records every merged target set and every failed pass.
#[derive(Default)]
struct Collector {
    updates: RefCell<Vec<Vec<TargetGroup>>>,
    errors: RefCell<Vec<String>>,
}

impl DiscoverySink for Collector {
    async fn on_targets(&self, targets: &BTreeMap<String, Vec<&TargetGroup>>) -> ControlFlow<()> {
        let mut groups: Vec<TargetGroup> = targets["node"].iter().map(|g| (*g).clone()).collect();
        groups.sort_by(|a, b| a.source.cmp(&b.source));
        let done = groups.len() == 1 && !self.errors.borrow().is_empty();
        self.updates.borrow_mut().push(groups);
        if done {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }

    fn on_refresh_error(&self, provider: &str, err: &DiscoveryError) {
        self.errors.borrow_mut().push(format!("{provider}: {err}"));
    }
}

#[tokio::test]
async fn manager_keeps_targets_across_failed_passes() {
    common::install_crypto_provider();
    let server = SdServer::start(vec![
        Reply::json(r#"[{"targets": ["a:1"]}, {"targets": ["b:1"]}]"#),
        Reply {
            status: "500 Internal Server Error",
            content_type: None,
            body: String::new(),
        },
        Reply {
            status: "500 Internal Server Error",
            content_type: None,
            body: String::new(),
        },
        Reply::json(r#"[{"targets": ["c:1"]}]"#),
    ])
    .await;
    let url = server.url();
    let interval = Duration::from_millis(100);
    let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(10));
    manager.add_provider(
        "http/0",
        ["node"],
        interval,
        // NOTE: the config's `refresh_interval` is also the request timeout, so it is longer than
        // the polling interval to keep a slow CI machine from turning a pass into a timeout.
        Box::new(HttpDiscovery::new(config(&url, Duration::from_secs(5))).expect("valid")),
    );
    let sink = Collector::default();
    tokio::time::timeout(Duration::from_secs(10), manager.run(&sink))
        .await
        .expect("converges");

    let updates = sink.updates.into_inner();
    assert_eq!(
        updates.first().map(Vec::len),
        Some(2),
        "first update has both groups: {updates:?}"
    );
    // A failed pass sends nothing, so every update keeps targets until the third reply.
    assert!(updates.iter().all(|u| !u.is_empty()), "{updates:?}");
    assert_eq!(
        updates.last().expect("an update"),
        &[group(&url, 0, &["c:1"], &[])]
    );
    let errors = sink.errors.into_inner();
    assert_eq!(
        errors.first().map(String::as_str),
        Some("http/0: server returned HTTP status 500 Internal Server Error")
    );
    assert!(server.served.load(Ordering::SeqCst) >= 4);
}
