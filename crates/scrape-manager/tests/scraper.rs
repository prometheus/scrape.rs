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

//! End-to-end tests for `prometheus_scrape_manager::Scraper`.

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::sync::Mutex;
use std::time::Duration;

use prometheus_scrape_manager::config::load;
use prometheus_scrape_manager::scrape::{
    FetchedScrape, RawScrapeSink, ScrapeError, ScrapeTarget, TargetBuildError, TargetObserver,
};
use prometheus_scrape_manager::{Scraper, ShutdownHandle};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Serves a fixed text exposition on every connection and records the request paths.
async fn serve() -> (SocketAddr, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 512];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head);
                if let Some(path) = head.split_whitespace().nth(1) {
                    let _ = tx.send(path.to_owned());
                }
                let body = "# TYPE up_test gauge\nup_test 1\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, rx)
}

/// Records every successful scrape and shuts the scraper down once `want` distinct targets have
/// been scraped.
struct Recorder {
    want: usize,
    shutdown: Mutex<Option<ShutdownHandle>>,
    seen: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
}

impl RawScrapeSink for Recorder {
    async fn on_raw_scrape(
        &self,
        target: &ScrapeTarget,
        result: Result<FetchedScrape, ScrapeError>,
    ) -> ControlFlow<()> {
        let fetched = result.expect("scrape succeeds");
        assert!(!fetched.body.is_empty());
        let mut seen = self.seen.lock().expect("lock");
        seen.insert(target.url().to_string(), target.labels().clone());
        if seen.len() >= self.want
            && let Some(handle) = self.shutdown.lock().expect("lock").as_ref()
        {
            handle.shutdown();
        }
        ControlFlow::Continue(())
    }
}

#[tokio::test]
async fn scrapes_every_job_from_a_config_and_shuts_down() {
    common::install_crypto_provider();
    let (a, mut a_paths) = serve().await;
    let (b, mut b_paths) = serve().await;
    let config = load(
        &format!(
            r"
global: {{scrape_interval: 1s, scrape_timeout: 1s}}
scrape_configs:
- job_name: node
  static_configs:
  - targets: ['{a}']
    labels: {{env: prød}}
  relabel_configs:
  - target_label: team
    replacement: infra
- job_name: api
  metrics_path: /api/metrics
  params: {{format: [text]}}
  static_configs:
  - targets: ['{b}', '{b}']
- job_name: empty
"
        ),
        false,
    )
    .expect("valid config");

    let scraper = Scraper::from_config(&config).expect("builds");
    let sink = Recorder {
        want: 2,
        shutdown: Mutex::new(Some(scraper.shutdown_handle())),
        seen: Mutex::new(BTreeMap::new()),
    };
    tokio::time::timeout(Duration::from_secs(10), scraper.run_raw(&sink))
        .await
        .expect("run returns after shutdown");

    let seen = sink.seen.into_inner().expect("lock");
    let node_url = format!("http://{a}/metrics");
    let api_url = format!("http://{b}/api/metrics?format=text");
    assert_eq!(seen.keys().cloned().collect::<Vec<_>>(), {
        let mut urls = vec![node_url.clone(), api_url.clone()];
        urls.sort();
        urls
    });
    let label_pairs = |url: &str| -> Vec<(String, String)> {
        seen[url]
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    };
    assert_eq!(
        label_pairs(&node_url),
        [
            ("env".to_owned(), "prød".to_owned()),
            ("instance".to_owned(), a.to_string()),
            ("job".to_owned(), "node".to_owned()),
            ("team".to_owned(), "infra".to_owned()),
        ]
    );
    assert_eq!(
        label_pairs(&api_url),
        [
            ("instance".to_owned(), b.to_string()),
            ("job".to_owned(), "api".to_owned()),
        ]
    );
    // NOTE: `serve` records a path before it responds, so every scrape the sink saw has one.
    assert_eq!(a_paths.try_recv().as_deref(), Ok("/metrics"));
    assert_eq!(
        b_paths.try_recv().as_deref(),
        Ok("/api/metrics?format=text")
    );
}

/// Serves `first` as HTTP SD target groups until `switch` is set, and `rest` after that.
async fn serve_http_sd(
    first: String,
    rest: String,
    switch: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let body = if switch.load(std::sync::atomic::Ordering::SeqCst) {
                rest.clone()
            } else {
                first.clone()
            };
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 512];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

#[tokio::test]
async fn scrapes_targets_from_http_sd_as_they_change() {
    common::install_crypto_provider();
    let (a, mut a_paths) = serve().await;
    let (b, _b_paths) = serve().await;
    // NOTE: the endpoint replaces `a` with `b` only once `a` has been scraped, so the test does
    // not depend on where in its interval the first scrape of `a` lands.
    let switch = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sd = serve_http_sd(
        format!(r#"[{{"targets": ["{a}"], "labels": {{"rack": "r1"}}}}]"#),
        format!(r#"[{{"targets": ["{b}"], "labels": {{"rack": "r2"}}}}]"#),
        switch.clone(),
    )
    .await;
    tokio::spawn(async move {
        if a_paths.recv().await.is_some() {
            switch.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    });
    let sd_url = format!("http://{sd}/targets?job=node");
    let config = load(
        &format!(
            r"
global: {{scrape_interval: 1s, scrape_timeout: 1s}}
scrape_configs:
- job_name: node
  http_sd_configs:
  - url: '{sd_url}'
    refresh_interval: 200ms
  relabel_configs:
  - source_labels: [__meta_url]
    target_label: sd_url
"
        ),
        false,
    )
    .expect("valid config");

    let scraper = Scraper::from_config(&config).expect("builds");
    let sink = Recorder {
        want: 2,
        shutdown: Mutex::new(Some(scraper.shutdown_handle())),
        seen: Mutex::new(BTreeMap::new()),
    };
    tokio::time::timeout(Duration::from_secs(10), scraper.run_raw(&sink))
        .await
        .expect("run returns after shutdown");

    let seen = sink.seen.into_inner().expect("lock");
    let labels = |addr: SocketAddr, rack: &str| {
        BTreeMap::from([
            ("instance".to_owned(), addr.to_string()),
            ("job".to_owned(), "node".to_owned()),
            ("rack".to_owned(), rack.to_owned()),
            ("sd_url".to_owned(), sd_url.clone()),
        ])
    };
    assert_eq!(
        seen,
        BTreeMap::from([
            (format!("http://{a}/metrics"), labels(a, "r1")),
            (format!("http://{b}/metrics"), labels(b, "r2")),
        ])
    );
}

#[tokio::test]
async fn returns_at_once_without_scrape_jobs() {
    let config = load("", false).expect("valid config");
    let scraper = Scraper::from_config(&config).expect("builds");
    let sink = Recorder {
        want: usize::MAX,
        shutdown: Mutex::new(None),
        seen: Mutex::new(BTreeMap::new()),
    };
    tokio::time::timeout(Duration::from_secs(1), scraper.run_raw(&sink))
        .await
        .expect("nothing to run");
}

#[tokio::test]
async fn returns_when_the_sink_stops_every_job() {
    /// Stops `one` on its first scrape and `two` on its second, counting scrapes per job.
    #[derive(Default)]
    struct StopAll(Mutex<BTreeMap<String, usize>>);
    impl RawScrapeSink for StopAll {
        async fn on_raw_scrape(
            &self,
            target: &ScrapeTarget,
            _result: Result<FetchedScrape, ScrapeError>,
        ) -> ControlFlow<()> {
            let job = target.labels()["job"].clone();
            let mut calls = self.0.lock().expect("lock");
            let n = calls.entry(job.clone()).or_default();
            *n += 1;
            if job == "one" || *n == 2 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        }
    }

    common::install_crypto_provider();
    let (a, _paths) = serve().await;
    let config = load(
        &format!(
            r"
global: {{scrape_interval: 1s, scrape_timeout: 1s}}
scrape_configs:
- job_name: one
  static_configs: [{{targets: ['{a}']}}]
- job_name: two
  static_configs: [{{targets: ['{a}']}}]
"
        ),
        false,
    )
    .expect("valid config");
    let scraper = Scraper::from_config(&config).expect("builds");
    let sink = StopAll::default();
    tokio::time::timeout(Duration::from_secs(10), scraper.run_raw(&sink))
        .await
        .expect("both jobs stop");
    assert_eq!(
        sink.0.into_inner().expect("lock"),
        BTreeMap::from([("one".to_owned(), 1), ("two".to_owned(), 2)])
    );
}

#[tokio::test]
async fn reports_targets_that_cannot_be_built() {
    #[derive(Default)]
    struct Errors(Mutex<Vec<(String, String)>>);
    impl TargetObserver for &Errors {
        fn on_target_error(&self, job: &str, err: &TargetBuildError) {
            self.0
                .lock()
                .expect("lock")
                .push((job.to_owned(), err.to_string()));
        }
    }

    common::install_crypto_provider();
    let (a, _paths) = serve().await;
    // A relabeled `__address__` that is not a valid host fails `targets_from_group`.
    let config = load(
        &format!(
            r"
global: {{scrape_interval: 1s, scrape_timeout: 1s}}
scrape_configs:
- job_name: node
  static_configs: [{{targets: ['{a}', 'bad:1']}}]
  relabel_configs:
  - source_labels: [__address__]
    regex: 'bad:1'
    target_label: __address__
    replacement: 'user@bad:1'
"
        ),
        false,
    )
    .expect("valid config");

    let errors = Errors::default();
    let scraper = Scraper::from_config(&config)
        .expect("builds")
        .with_observer(&errors);
    let sink = Recorder {
        want: 1,
        shutdown: Mutex::new(Some(scraper.shutdown_handle())),
        seen: Mutex::new(BTreeMap::new()),
    };
    tokio::time::timeout(Duration::from_secs(10), scraper.run_raw(&sink))
        .await
        .expect("run returns after shutdown");

    assert_eq!(
        sink.seen
            .into_inner()
            .expect("lock")
            .into_keys()
            .collect::<Vec<_>>(),
        [format!("http://{a}/metrics")]
    );
    let errors = errors.0.into_inner().expect("lock");
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].0, "node");
    assert!(
        errors[0].1.starts_with("instance 1 in group 0: "),
        "{}",
        errors[0].1
    );
}

#[cfg(feature = "arrow")]
#[tokio::test]
async fn run_arrow_decodes_every_job() {
    use prometheus_expfmt::arrow::OtapMetricRecords;
    use prometheus_scrape_manager::scrape::{ArrowScrapeSink, ScrapeReport};

    struct Decoded {
        shutdown: ShutdownHandle,
        jobs: Mutex<BTreeMap<String, u64>>,
    }
    impl ArrowScrapeSink for Decoded {
        async fn on_batch(
            &self,
            _target: &ScrapeTarget,
            _scrape_timestamp_ms: i64,
            _records: OtapMetricRecords,
        ) -> ControlFlow<()> {
            ControlFlow::Continue(())
        }

        async fn on_scrape_complete(
            &self,
            target: &ScrapeTarget,
            report: ScrapeReport,
        ) -> ControlFlow<()> {
            assert!(report.up, "{report:?}");
            let mut jobs = self.jobs.lock().expect("lock");
            jobs.insert(target.labels()["job"].clone(), report.data_points_decoded);
            if jobs.len() == 2 {
                self.shutdown.shutdown();
            }
            ControlFlow::Continue(())
        }
    }

    common::install_crypto_provider();
    let (a, _paths) = serve().await;
    let config = load(
        &format!(
            r"
global: {{scrape_interval: 1s, scrape_timeout: 1s}}
scrape_configs:
- job_name: one
  static_configs: [{{targets: ['{a}']}}]
- job_name: two
  static_configs: [{{targets: ['{a}']}}]
"
        ),
        false,
    )
    .expect("valid config");
    let scraper = Scraper::from_config(&config).expect("builds");
    let sink = Decoded {
        shutdown: scraper.shutdown_handle(),
        jobs: Mutex::new(BTreeMap::new()),
    };
    tokio::time::timeout(Duration::from_secs(10), scraper.run_arrow(&sink))
        .await
        .expect("run returns after shutdown");
    assert_eq!(
        sink.jobs.into_inner().expect("lock"),
        BTreeMap::from([("one".to_owned(), 1), ("two".to_owned(), 1)])
    );
}
