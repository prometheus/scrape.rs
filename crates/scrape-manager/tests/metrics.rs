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

//! Integration tests for the `metrics` feature: `ScrapeMetrics` and `DiscoveryMetrics`
//! registered on a `prometheus-client` registry.

#![cfg(feature = "metrics")]

mod common;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use prometheus_client::encoding::{prometheus_protobuf, prometheus_text, text};
use prometheus_client::registry::Registry;
use prometheus_expfmt::format::{FMT_TEXT, Format};
use prometheus_scrape_manager::discovery::{
    ADDRESS_LABEL, Discoverer, DiscoveryError, DiscoveryManager, DiscoveryMetrics, DiscoverySink,
    RefreshFuture, TargetGroup,
};
use prometheus_scrape_manager::relabel::TargetPopulateConfig;
use prometheus_scrape_manager::scrape::{
    BodyBufferPool, FetchedScrape, RawScrapeSink, SchedulingMode, ScrapeConfig, ScrapeControl,
    ScrapeError, ScrapeManager, ScrapeMetrics, ScrapeTarget, SequentialSchedule, TargetFetcher,
    TargetRouter,
};

/// Answers every target immediately. Host `big` fails with [`ScrapeError::BodyTooLarge`], host
/// `down` with [`ScrapeError::UnexpectedStatus`], and host `garbled` answers a body no parser
/// accepts.
struct InstantFetcher;

impl TargetFetcher for InstantFetcher {
    async fn fetch(
        &self,
        target: &ScrapeTarget,
        pool: &BodyBufferPool,
    ) -> Result<FetchedScrape, ScrapeError> {
        let payload: &[u8] = match target.url().host_str() {
            Some("big") => return Err(ScrapeError::BodyTooLarge { limit_bytes: 1 }),
            Some("down") => return Err(ScrapeError::UnexpectedStatus { status: 503 }),
            Some("garbled") => b"up_metric{{{ 1\n",
            _ => b"up_metric 1\n",
        };
        let mut body = pool.acquire(payload.len()).await;
        body.extend_from_slice(payload);
        Ok(FetchedScrape {
            body,
            format: Format::from(FMT_TEXT),
            scrape_timestamp_ms: 1_700_000_000_000,
            fetch_duration: Duration::ZERO,
            wire_bytes: payload.len(),
        })
    }
}

/// Answers like [`InstantFetcher`] after sleeping for the given duration.
struct SlowFetcher(Duration);

impl TargetFetcher for SlowFetcher {
    async fn fetch(
        &self,
        target: &ScrapeTarget,
        pool: &BodyBufferPool,
    ) -> Result<FetchedScrape, ScrapeError> {
        tokio::time::sleep(self.0).await;
        InstantFetcher.fetch(target, pool).await
    }
}

struct CountingSink {
    scrapes: Cell<u64>,
    body_too_large: Cell<u64>,
}

impl CountingSink {
    const fn new() -> Self {
        Self {
            scrapes: Cell::new(0),
            body_too_large: Cell::new(0),
        }
    }
}

impl RawScrapeSink for CountingSink {
    async fn on_raw_scrape(
        &self,
        _target: &ScrapeTarget,
        result: Result<FetchedScrape, ScrapeError>,
    ) -> ControlFlow<()> {
        self.scrapes.set(self.scrapes.get() + 1);
        if matches!(result, Err(ScrapeError::BodyTooLarge { .. })) {
            self.body_too_large.set(self.body_too_large.get() + 1);
        }
        ControlFlow::Continue(())
    }
}

fn target(host: &str) -> ScrapeTarget {
    ScrapeTarget::parse(&format!("http://{host}:9100/metrics")).expect("url")
}

fn exposition(registry: &Registry) -> String {
    let mut out = String::new();
    prometheus_text::encode(&mut out, registry).expect("encode Prometheus text");
    out
}

/// Whether any sample line of `exposition` contains `needle`.
fn has_sample(exposition: &str, needle: &str) -> bool {
    exposition
        .lines()
        .any(|line| !line.starts_with('#') && line.contains(needle))
}

/// Returns the value of the one sample whose line starts with `series`, followed by a space.
fn sample(exposition: &str, series: &str) -> f64 {
    let mut values = exposition.lines().filter_map(|line| {
        line.strip_prefix(series)
            .and_then(|rest| rest.strip_prefix(' '))
    });
    let value = values
        .next()
        .unwrap_or_else(|| panic!("no sample {series} in\n{exposition}"));
    assert!(values.next().is_none(), "duplicate sample {series}");
    value.parse().expect("sample value")
}

/// Runs the scrape manager in `scheduling` over `initial` targets, applying each update at its
/// offset from the start and stopping at `stop_at`, and returns the registry and sink.
async fn run_scrapes(
    scheduling: SchedulingMode,
    initial: Vec<ScrapeTarget>,
    updates: Vec<(Duration, Vec<ScrapeTarget>)>,
    stop_at: Duration,
) -> (Registry, CountingSink) {
    run_scrapes_with(InstantFetcher, scheduling, initial, updates, stop_at).await
}

/// Like [`run_scrapes`], fetching with `fetcher`.
async fn run_scrapes_with<F: TargetFetcher>(
    fetcher: F,
    scheduling: SchedulingMode,
    initial: Vec<ScrapeTarget>,
    updates: Vec<(Duration, Vec<ScrapeTarget>)>,
    stop_at: Duration,
) -> (Registry, CountingSink) {
    let mut registry = Registry::default();
    let metrics = ScrapeMetrics::register(&mut registry);
    let config = ScrapeConfig::new("node")
        .with_scrape_interval(Duration::from_secs(10))
        .with_scrape_timeout(Duration::from_secs(5))
        .with_scheduling(scheduling);
    let manager = ScrapeManager::new(config, fetcher)
        .expect("manager")
        .with_metrics(&metrics);
    let (ctrl, ctrl_rx) = ScrapeManager::control_channel();
    let sink = CountingSink::new();
    let driver = async move {
        let start = tokio::time::Instant::now();
        for (at, targets) in updates {
            tokio::time::sleep_until(start + at).await;
            assert!(ctrl.update_targets(targets));
        }
        tokio::time::sleep_until(start + stop_at).await;
        assert!(ctrl.shutdown());
    };
    tokio::join!(manager.run_raw(initial, ctrl_rx, &sink), driver);
    assert_eq!(manager.stats().scrapes_started, sink.scrapes.get());
    (registry, sink)
}

#[tokio::test(start_paused = true)]
async fn concurrent_scrapes_record_prometheus_scrape_metrics() {
    let initial = vec![target("a"), target("big")];
    let updated = vec![target("a"), target("big"), target("c")];
    let (registry, sink) = run_scrapes(
        SchedulingMode::concurrent(NonZeroUsize::new(4).unwrap()),
        initial,
        vec![(Duration::from_secs(35), updated)],
        Duration::from_secs(55),
    )
    .await;
    let out = exposition(&registry);

    let job = r#"{scrape_job="node"}"#;
    assert_eq!(
        sample(
            &out,
            &format!("prometheus_target_scrape_pool_sync_total{job}")
        ),
        2.0
    );
    assert_eq!(
        sample(&out, &format!("prometheus_target_scrape_pool_targets{job}")),
        3.0
    );
    assert_eq!(
        sample(
            &out,
            &format!("prometheus_target_sync_length_histogram_seconds_count{job}")
        ),
        2.0
    );
    assert_eq!(
        sample(
            &out,
            &format!("prometheus_target_scrape_pool_missed_ticks_total{job}")
        ),
        0.0
    );
    assert!(sink.body_too_large.get() > 0);
    assert_eq!(
        sample(
            &out,
            "prometheus_target_scrapes_exceeded_body_size_limit_total"
        ),
        sink.body_too_large.get() as f64
    );
    assert_eq!(
        sample(&out, "prometheus_target_scrape_duration_seconds_count"),
        sink.scrapes.get() as f64
    );
    // Every scrape but the first of each of the three targets follows one exactly 10s after the
    // previous one under paused time.
    let interval = r#"{interval="10s"}"#;
    let intervals = sink.scrapes.get() - 3;
    assert_eq!(
        sample(
            &out,
            &format!("prometheus_target_interval_length_histogram_seconds_count{interval}")
        ),
        intervals as f64
    );
    assert_eq!(
        sample(
            &out,
            &format!("prometheus_target_interval_length_histogram_seconds_sum{interval}")
        ),
        10.0 * intervals as f64
    );
    assert_eq!(
        sample(
            &out,
            r#"prometheus_target_interval_length_histogram_seconds_bucket{interval="10s",le="10"}"#
        ),
        intervals as f64
    );

    // The OpenMetrics text encoder rejects native-only histograms, so every histogram keeps a
    // classic representation.
    let mut openmetrics = String::new();
    text::encode(&mut openmetrics, &registry).expect("encode OpenMetrics text");

    let families = prometheus_protobuf::encode(&registry).expect("encode protobuf");
    let histogram = |name: &str| {
        families
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("no family {name}"))
            .metric[0]
            .histogram
            .clone()
            .expect("histogram")
    };
    // Bucket factor 1.1 picks schema 3, as in `client_golang`.
    let duration = histogram("prometheus_target_scrape_duration_seconds");
    assert_eq!(duration.schema, 3);
    assert_eq!(duration.sample_count, sink.scrapes.get());
    let interval = histogram("prometheus_target_interval_length_histogram_seconds");
    assert_eq!(interval.schema, 3);
    assert_eq!(interval.sample_count, intervals);
    assert_eq!(interval.positive_span.len(), 1, "one native bucket at 10s");
    assert_eq!(
        histogram("prometheus_target_sync_length_histogram_seconds").schema,
        3
    );
}

#[tokio::test(start_paused = true)]
async fn cycle_tick_keeps_interval_history_of_targets_that_stay() {
    // Ticks at 0s, 10s, 20s, and 30s. `b` is swapped for `c` at 15s and back at 25s, so `a` has
    // three intervals, `b` one before it was removed, and `c` and the re-added `b` none.
    let (registry, sink) = run_scrapes(
        SchedulingMode::Sequential {
            schedule: SequentialSchedule::CycleTick,
        },
        vec![target("a"), target("b")],
        vec![
            (Duration::from_secs(15), vec![target("a"), target("c")]),
            (Duration::from_secs(25), vec![target("a"), target("b")]),
        ],
        Duration::from_secs(35),
    )
    .await;
    let out = exposition(&registry);
    assert_eq!(sink.scrapes.get(), 8);
    let series = r#"prometheus_target_interval_length_histogram_seconds_count{interval="10s"}"#;
    assert_eq!(sample(&out, series), 4.0);
    let series = r#"prometheus_target_interval_length_histogram_seconds_sum{interval="10s"}"#;
    assert_eq!(sample(&out, series), 40.0);
    let job = r#"{scrape_job="node"}"#;
    assert_eq!(
        sample(
            &out,
            &format!("prometheus_target_scrape_pool_sync_total{job}")
        ),
        3.0
    );
    assert_eq!(
        sample(&out, &format!("prometheus_target_scrape_pool_targets{job}")),
        2.0
    );
}

#[tokio::test(start_paused = true)]
async fn cycle_tick_counts_a_duplicated_target_once() {
    // Ticks at 0s, 10s, and 20s scrape `a` twice each, but only the first scrape of a cycle
    // starts a new interval.
    let (registry, sink) = run_scrapes(
        SchedulingMode::Sequential {
            schedule: SequentialSchedule::CycleTick,
        },
        vec![target("a"), target("a")],
        Vec::new(),
        Duration::from_secs(25),
    )
    .await;
    let out = exposition(&registry);
    assert_eq!(sink.scrapes.get(), 6);
    let series = r#"prometheus_target_interval_length_histogram_seconds_count{interval="10s"}"#;
    assert_eq!(sample(&out, series), 2.0);
    let series = r#"prometheus_target_interval_length_histogram_seconds_sum{interval="10s"}"#;
    assert_eq!(sample(&out, series), 20.0);
    assert_eq!(
        sample(
            &out,
            r#"prometheus_target_scrape_pool_targets{scrape_job="node"}"#
        ),
        1.0
    );
}

fn cycle_tick() -> SchedulingMode {
    SchedulingMode::Sequential {
        schedule: SequentialSchedule::CycleTick,
    }
}

const INTERVAL_COUNT: &str =
    r#"prometheus_target_interval_length_histogram_seconds_count{interval="10s"}"#;
const INTERVAL_SUM: &str =
    r#"prometheus_target_interval_length_histogram_seconds_sum{interval="10s"}"#;

#[tokio::test(start_paused = true)]
async fn cycle_tick_forgets_a_target_removed_mid_pass_once_the_pass_ends() {
    // Scrapes take 1s. `b` is removed at 0.5s, while the first pass scrapes `a`, but that pass
    // still scrapes `b` at 1s. `b` is added back at 25s, so its scrape at 31s is a first scrape
    // rather than the end of a 30s interval: only `a` has intervals, at 10s, 20s, and 30s.
    let (registry, sink) = run_scrapes_with(
        SlowFetcher(Duration::from_secs(1)),
        cycle_tick(),
        vec![target("a"), target("b")],
        vec![
            (Duration::from_millis(500), vec![target("a")]),
            (Duration::from_secs(25), vec![target("a"), target("b")]),
        ],
        Duration::from_secs(35),
    )
    .await;
    let out = exposition(&registry);
    assert_eq!(sink.scrapes.get(), 6);
    assert_eq!(sample(&out, INTERVAL_COUNT), 3.0);
    assert_eq!(sample(&out, INTERVAL_SUM), 30.0);
}

#[tokio::test(start_paused = true)]
async fn cycle_tick_records_the_interval_of_a_target_removed_mid_pass() {
    // Scrapes take 1s. `b` is removed at 10.5s, while the second pass scrapes `a`, and that pass
    // still scrapes `b` at 11s, 10s after its first scrape.
    let (registry, sink) = run_scrapes_with(
        SlowFetcher(Duration::from_secs(1)),
        cycle_tick(),
        vec![target("a"), target("b")],
        vec![(Duration::from_millis(10_500), vec![target("a")])],
        Duration::from_secs(15),
    )
    .await;
    let out = exposition(&registry);
    assert_eq!(sink.scrapes.get(), 4);
    assert_eq!(sample(&out, INTERVAL_COUNT), 2.0);
    assert_eq!(sample(&out, INTERVAL_SUM), 20.0);
}

#[tokio::test(start_paused = true)]
async fn remove_job_deletes_only_that_jobs_series() {
    let mut registry = Registry::default();
    let metrics = ScrapeMetrics::register(&mut registry);
    let (control, _rx) = ScrapeControl::channel();
    let mut router = TargetRouter::new().with_metrics(&metrics);
    for job in ["kept", "removed"] {
        let manager = ScrapeManager::new(ScrapeConfig::new(job), InstantFetcher)
            .expect("manager")
            .with_metrics(&metrics);
        let (ctrl, ctrl_rx) = ScrapeManager::control_channel();
        assert!(ctrl.shutdown());
        manager
            .run_raw(vec![target("a")], ctrl_rx, &CountingSink::new())
            .await;
        router.add_job(
            TargetPopulateConfig {
                job_name: job.to_owned(),
                ..TargetPopulateConfig::default()
            },
            Vec::new(),
            control.clone(),
        );
    }
    let before = exposition(&registry);
    for family in [
        "prometheus_target_scrape_pool_sync_total",
        "prometheus_target_scrape_pool_targets",
        "prometheus_target_sync_length_histogram_seconds_count",
        "prometheus_target_scrape_pool_missed_ticks_total",
        "prometheus_target_sync_failed_total",
    ] {
        for job in ["kept", "removed"] {
            assert!(
                has_sample(&before, &format!(r#"{family}{{scrape_job="{job}"}}"#)),
                "{family} {job} in\n{before}"
            );
        }
    }

    metrics.remove_job("removed");
    let out = exposition(&registry);
    assert!(!has_sample(&out, r#"scrape_job="removed""#), "{out}");
    assert_eq!(
        sample(
            &out,
            r#"prometheus_target_scrape_pool_targets{scrape_job="kept"}"#
        ),
        1.0
    );
    assert!(has_sample(
        &out,
        r#"prometheus_target_sync_failed_total{scrape_job="kept"}"#
    ));
}

/// A target without `__address__` fails to build. The router counts it for its job whether its
/// metrics were attached before or after the job was added.
#[tokio::test]
async fn target_router_counts_targets_it_cannot_build() {
    let mut registry = Registry::default();
    let metrics = ScrapeMetrics::register(&mut registry);
    let populate = |job: &str| TargetPopulateConfig {
        job_name: job.to_owned(),
        ..TargetPopulateConfig::default()
    };
    let (control, _rx) = ScrapeControl::channel();
    let mut router = TargetRouter::new();
    router.add_job(populate("before"), Vec::new(), control.clone());
    let mut router = router.with_metrics(&metrics);
    router.add_job(populate("after"), Vec::new(), control.clone());
    router.add_job(populate("absent"), Vec::new(), control);

    let mut bad = group("static/0", &["a:9100"]);
    bad.targets.push(BTreeMap::new());
    bad.targets.push(BTreeMap::new());
    let good = group("static/1", &["b:9100"]);
    let sets = BTreeMap::from([
        ("before".to_owned(), vec![&bad, &good]),
        ("after".to_owned(), vec![&good, &bad]),
    ]);
    assert!(router.on_targets(&sets).await.is_continue());
    assert!(router.on_targets(&sets).await.is_continue());

    let out = exposition(&registry);
    let failed = |job: &str| {
        sample(
            &out,
            &format!(r#"prometheus_target_sync_failed_total{{scrape_job="{job}"}}"#),
        )
    };
    assert_eq!(failed("before"), 4.0);
    assert_eq!(failed("after"), 4.0);
    // Like Go, a job that never syncs keeps its series at zero.
    assert_eq!(failed("absent"), 0.0);
}

/// Serves a fixed text exposition on every loopback connection.
async fn serve() -> std::net::SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 512];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                let body = "up_test 1\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

/// Shuts the scraper down after its first successful scrape.
struct StopAfterFirstScrape(std::sync::Mutex<Option<prometheus_scrape_manager::ShutdownHandle>>);

impl RawScrapeSink for StopAfterFirstScrape {
    async fn on_raw_scrape(
        &self,
        _target: &ScrapeTarget,
        result: Result<FetchedScrape, ScrapeError>,
    ) -> ControlFlow<()> {
        result.expect("scrape succeeds");
        if let Some(handle) = self.0.lock().expect("lock").take() {
            handle.shutdown();
        }
        ControlFlow::Continue(())
    }
}

/// `Scraper::with_metrics` attaches the scrape metrics to every job and to its router, and the
/// discovery metrics to its discovery manager.
#[tokio::test]
async fn scraper_with_metrics_records_every_job() {
    common::install_crypto_provider();
    let addr = serve().await;
    // A relabeled `__address__` that is not a valid host fails to build.
    let config = prometheus_scrape_manager::config::load(
        &format!(
            r"
global: {{scrape_interval: 1s, scrape_timeout: 1s}}
scrape_configs:
- job_name: a
  static_configs: [{{targets: ['{addr}', 'bad:1']}}]
  relabel_configs:
  - source_labels: [__address__]
    regex: 'bad:1'
    target_label: __address__
    replacement: 'user@bad:1'
- job_name: b
  scrape_interval: 15s
"
        ),
        false,
    )
    .expect("config");
    let mut registry = Registry::default();
    let scrape_metrics = ScrapeMetrics::register(&mut registry);
    let discovery_metrics = DiscoveryMetrics::register(&mut registry);
    let scraper = prometheus_scrape_manager::Scraper::from_config(&config)
        .expect("scraper")
        .with_metrics(&scrape_metrics, &discovery_metrics);
    let sink = StopAfterFirstScrape(std::sync::Mutex::new(Some(scraper.shutdown_handle())));
    tokio::time::timeout(Duration::from_secs(10), scraper.run_raw(&sink))
        .await
        .expect("run returns after shutdown");

    let out = exposition(&registry);
    // Router: one target of `a` fails to build.
    assert_eq!(
        sample(
            &out,
            r#"prometheus_target_sync_failed_total{scrape_job="a"}"#
        ),
        1.0
    );
    assert_eq!(
        sample(
            &out,
            r#"prometheus_target_sync_failed_total{scrape_job="b"}"#
        ),
        0.0
    );
    // Scrape managers: `a` synced its one valid target and scraped it.
    assert_eq!(
        sample(
            &out,
            r#"prometheus_target_scrape_pool_targets{scrape_job="a"}"#
        ),
        1.0
    );
    assert!(sample(&out, "prometheus_target_scrape_duration_seconds_count") >= 1.0);
    for interval in ["1s", "15s"] {
        assert!(
            has_sample(&out, &format!(r#"interval="{interval}""#)),
            "{interval} in\n{out}"
        );
    }
    // Discovery manager, under the name `scrape`.
    assert_eq!(
        sample(
            &out,
            r#"prometheus_sd_discovered_targets{config="a",name="scrape"}"#
        ),
        2.0
    );
    assert!(sample(&out, r#"prometheus_sd_updates_total{name="scrape"}"#) >= 1.0);
    assert_eq!(
        sample(
            &out,
            r#"prometheus_sd_refresh_failures_total{config="a",mechanism="static"}"#
        ),
        0.0
    );
    // Every family, with the name, type, and help of Prometheus. Each `register` call adds its
    // package in name order, as `client_golang` sorts families, so the scrape families come first.
    let want = [
        (
            "prometheus_target_interval_length_histogram_seconds",
            "histogram",
            "Actual intervals between scrapes.",
        ),
        (
            "prometheus_target_scrape_duration_seconds",
            "histogram",
            "Total duration of the scrape from start to commit completion in seconds.",
        ),
        (
            "prometheus_target_scrape_pool_missed_ticks_total",
            "counter",
            "Total number of scrape interval ticks skipped because a scrape cycle or the previous scrape of the same target was still running. Specific to scrape.rs.",
        ),
        (
            "prometheus_target_scrape_pool_sync_total",
            "counter",
            "Total number of syncs that were executed on a scrape pool.",
        ),
        (
            "prometheus_target_scrape_pool_targets",
            "gauge",
            "Current number of targets in this scrape pool.",
        ),
        (
            "prometheus_target_scrapes_exceeded_body_size_limit_total",
            "counter",
            "Total number of scrapes that hit the body size limit.",
        ),
        (
            "prometheus_target_sync_failed_total",
            "counter",
            "Total number of target sync failures.",
        ),
        (
            "prometheus_target_sync_length_histogram_seconds",
            "histogram",
            "Actual interval to sync the scrape pool.",
        ),
        (
            "prometheus_sd_discovered_targets",
            "gauge",
            "Current number of discovered targets.",
        ),
        (
            "prometheus_sd_last_update_timestamp_seconds",
            "gauge",
            "Timestamp of the last update sent to the SD consumers.",
        ),
        (
            "prometheus_sd_received_updates_total",
            "counter",
            "Total number of update events received from the SD providers.",
        ),
        (
            "prometheus_sd_refresh_duration_histogram_seconds",
            "histogram",
            "The duration of a refresh for the given SD mechanism.",
        ),
        (
            "prometheus_sd_refresh_failures_total",
            "counter",
            "Number of refresh failures for the given SD mechanism.",
        ),
        (
            "prometheus_sd_updates_delayed_total",
            "counter",
            "Total number of update events that couldn't be sent immediately.",
        ),
        (
            "prometheus_sd_updates_total",
            "counter",
            "Total number of update events sent to the SD consumers.",
        ),
    ];
    let want: Vec<String> = want
        .iter()
        .flat_map(|(name, kind, help)| {
            [
                format!("# HELP {name} {help}"),
                format!("# TYPE {name} {kind}"),
            ]
        })
        .collect();
    let have: Vec<&str> = out.lines().filter(|l| l.starts_with("# ")).collect();
    assert_eq!(have, want);
    // A native-only histogram keeps only the `+Inf` classic bucket, and a mixed one the classic
    // buckets of Prometheus.
    let bounds = |series: &str| -> Vec<&str> {
        out.lines()
            .filter(|l| l.starts_with(series))
            .filter_map(|l| l.split(r#"le=""#).nth(1)?.split('"').next())
            .collect()
    };
    assert_eq!(
        bounds("prometheus_target_scrape_duration_seconds_bucket{"),
        ["+Inf"]
    );
    assert_eq!(
        bounds(r#"prometheus_target_sync_length_histogram_seconds_bucket{scrape_job="a","#),
        ["0.01", "0.1", "1", "10", "+Inf"]
    );
}

/// Only [`ScrapeError::BodyTooLarge`] counts as exceeding the body size limit on the raw path.
#[tokio::test]
async fn raw_scrape_errors_are_observed() {
    let mut registry = Registry::default();
    let metrics = ScrapeMetrics::register(&mut registry);
    let manager = ScrapeManager::new(ScrapeConfig::new("node"), InstantFetcher)
        .expect("manager")
        .with_metrics(&metrics);
    for host in ["a", "down", "big"] {
        let _ = manager.scrape_once_raw(&target(host)).await;
    }
    let out = exposition(&registry);
    assert_eq!(
        sample(&out, "prometheus_target_scrape_duration_seconds_count"),
        3.0
    );
    assert_eq!(
        sample(
            &out,
            "prometheus_target_scrapes_exceeded_body_size_limit_total"
        ),
        1.0
    );
}

/// Every outcome of `scrape_once_arrow` is observed, and only [`ScrapeError::BodyTooLarge`]
/// counts as exceeding the body size limit.
#[cfg(feature = "arrow")]
#[tokio::test]
async fn arrow_scrape_outcomes_are_observed() {
    use prometheus_expfmt::arrow::OtapMetricRecords;
    use prometheus_scrape_manager::scrape::ArrowScrapeSink;

    struct Continue;
    impl ArrowScrapeSink for Continue {
        async fn on_batch(
            &self,
            _target: &ScrapeTarget,
            _scrape_timestamp_ms: i64,
            _records: OtapMetricRecords,
        ) -> ControlFlow<()> {
            ControlFlow::Continue(())
        }
    }

    let mut registry = Registry::default();
    let metrics = ScrapeMetrics::register(&mut registry);
    let manager = ScrapeManager::new(ScrapeConfig::new("node"), InstantFetcher)
        .expect("manager")
        .with_metrics(&metrics);
    let mut up = Vec::new();
    for host in ["a", "garbled", "big", "down"] {
        let ControlFlow::Continue(report) =
            manager.scrape_once_arrow(&target(host), &Continue).await
        else {
            panic!("{host} stopped the manager");
        };
        up.push((host, report.up, report.wire_bytes > 0));
    }
    // `garbled` fails while decoding, `big` and `down` while fetching.
    assert_eq!(
        up,
        [
            ("a", true, true),
            ("garbled", false, true),
            ("big", false, false),
            ("down", false, false),
        ]
    );
    let out = exposition(&registry);
    assert_eq!(
        sample(&out, "prometheus_target_scrape_duration_seconds_count"),
        4.0
    );
    assert_eq!(
        sample(
            &out,
            "prometheus_target_scrapes_exceeded_body_size_limit_total"
        ),
        1.0
    );
}

/// A sink that stops the manager from `on_batch` still gets its scrape observed.
#[cfg(feature = "arrow")]
#[tokio::test]
async fn arrow_scrape_stopped_by_the_sink_is_observed() {
    use prometheus_expfmt::arrow::OtapMetricRecords;
    use prometheus_scrape_manager::scrape::ArrowScrapeSink;

    struct StopOnBatch;
    impl ArrowScrapeSink for StopOnBatch {
        async fn on_batch(
            &self,
            _target: &ScrapeTarget,
            _scrape_timestamp_ms: i64,
            _records: OtapMetricRecords,
        ) -> ControlFlow<()> {
            ControlFlow::Break(())
        }
    }

    let mut registry = Registry::default();
    let metrics = ScrapeMetrics::register(&mut registry);
    let manager = ScrapeManager::new(ScrapeConfig::new("node"), InstantFetcher)
        .expect("manager")
        .with_metrics(&metrics);
    let flow = manager.scrape_once_arrow(&target("a"), &StopOnBatch).await;
    assert!(flow.is_break());
    assert_eq!(
        sample(
            &exposition(&registry),
            "prometheus_target_scrape_duration_seconds_count"
        ),
        1.0
    );
}

/// A single target whose scrapes take 25s on a 10s interval, stopped at 40s, misses the two
/// ticks its first scrape runs through in every scheduling mode.
#[tokio::test(start_paused = true)]
async fn overrunning_scrapes_count_missed_ticks() {
    for scheduling in [
        SchedulingMode::sequential(),
        SchedulingMode::sequential_jittered(),
        SchedulingMode::concurrent(NonZeroUsize::new(4).unwrap()),
    ] {
        let mut registry = Registry::default();
        let metrics = ScrapeMetrics::register(&mut registry);
        let config = ScrapeConfig::new("slow")
            .with_scrape_interval(Duration::from_secs(10))
            .with_scrape_timeout(Duration::from_secs(5))
            .with_scheduling(scheduling);
        let manager = ScrapeManager::new(config, SlowFetcher(Duration::from_secs(25)))
            .expect("manager")
            .with_metrics(&metrics);
        let (ctrl, ctrl_rx) = ScrapeManager::control_channel();
        let sink = CountingSink::new();
        let driver = async move {
            tokio::time::sleep(Duration::from_secs(40)).await;
            assert!(ctrl.shutdown());
        };
        tokio::join!(manager.run_raw(vec![target("a")], ctrl_rx, &sink), driver);
        assert_eq!(manager.stats().scrapes_overrun, 2, "{scheduling:?}");
        assert_eq!(
            sample(
                &exposition(&registry),
                r#"prometheus_target_scrape_pool_missed_ticks_total{scrape_job="slow"}"#
            ),
            2.0,
            "{scheduling:?}"
        );
    }
}

fn group(source: &str, addresses: &[&str]) -> TargetGroup {
    TargetGroup {
        targets: addresses
            .iter()
            .map(|a| BTreeMap::from([(ADDRESS_LABEL.to_owned(), (*a).to_owned())]))
            .collect(),
        labels: BTreeMap::new(),
        source: source.to_owned(),
    }
}

/// Reports `passes` in order, one per refresh, then stays quiet.
struct Scripted {
    mechanism: &'static str,
    passes: Vec<Result<Vec<TargetGroup>, String>>,
    next: usize,
}

impl Scripted {
    fn new(mechanism: &'static str, passes: Vec<Result<Vec<TargetGroup>, String>>) -> Box<Self> {
        Box::new(Self {
            mechanism,
            passes,
            next: 0,
        })
    }
}

impl Discoverer for Scripted {
    fn refresh(&mut self) -> RefreshFuture<'_> {
        let Some(pass) = self.passes.get(self.next).cloned() else {
            return Box::pin(std::future::pending());
        };
        self.next += 1;
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            pass.map_err(DiscoveryError::Dns)
        })
    }

    fn mechanism(&self) -> &str {
        self.mechanism
    }
}

/// Stops after `stop_after` target sets, sleeping `delay` in each call.
struct StopAfter {
    calls: Cell<usize>,
    stop_after: usize,
    delay: Duration,
}

impl DiscoverySink for StopAfter {
    async fn on_targets(&self, _targets: &BTreeMap<String, Vec<&TargetGroup>>) -> ControlFlow<()> {
        tokio::time::sleep(self.delay).await;
        self.calls.set(self.calls.get() + 1);
        if self.calls.get() >= self.stop_after {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }
}

#[tokio::test(start_paused = true)]
async fn discovery_records_prometheus_sd_metrics() {
    let mut registry = Registry::default();
    let metrics = DiscoveryMetrics::register(&mut registry);
    let mut manager = DiscoveryManager::new().with_metrics(&metrics, "scrape");
    manager.add_provider(
        "static/0",
        ["b-job", "a-job"],
        Duration::from_secs(1),
        Scripted::new("static", vec![Ok(vec![group("g", &["1", "2"])])]),
    );
    manager.add_provider(
        "failing/0",
        ["d-job", "c-job"],
        Duration::from_secs(1),
        Scripted::new("failing", vec![Err("boom".to_owned())]),
    );
    let sink = StopAfter {
        calls: Cell::new(0),
        stop_after: 1,
        delay: Duration::ZERO,
    };
    manager.run(&sink).await;
    let out = exposition(&registry);

    let refresh_failures = |mechanism: &str, config: &str| {
        sample(
            &out,
            &format!(
                r#"prometheus_sd_refresh_failures_total{{config="{config}",mechanism="{mechanism}"}}"#
            ),
        )
    };
    // The first job in sort order labels a provider feeding several jobs.
    assert_eq!(refresh_failures("failing", "c-job"), 1.0);
    assert_eq!(refresh_failures("static", "a-job"), 0.0);
    for job in ["b-job", "d-job"] {
        assert!(
            !has_sample(
                &out,
                &format!(
                    r#"prometheus_sd_refresh_failures_total{{config="{job}",mechanism="static"}}"#
                )
            ) && !has_sample(
                &out,
                &format!(
                    r#"prometheus_sd_refresh_failures_total{{config="{job}",mechanism="failing"}}"#
                )
            ),
            "{job} in\n{out}"
        );
    }
    for mechanism in ["static", "failing"] {
        let series = |suffix: &str, extra: &str| {
            sample(
                &out,
                &format!(
                    r#"prometheus_sd_refresh_duration_histogram_seconds_{suffix}{{mechanism="{mechanism}"{extra}}}"#
                ),
            )
        };
        assert_eq!(series("sum", ""), 0.25);
        assert_eq!(series("count", ""), 1.0);
        assert_eq!(series("bucket", r#",le="0.1""#), 0.0);
        assert_eq!(series("bucket", r#",le="1""#), 1.0);
        assert_eq!(series("bucket", r#",le="+Inf""#), 1.0);
    }

    assert_eq!(
        sample(
            &out,
            r#"prometheus_sd_received_updates_total{name="scrape"}"#
        ),
        1.0
    );
    assert_eq!(
        sample(&out, r#"prometheus_sd_updates_total{name="scrape"}"#),
        1.0
    );
    assert_eq!(
        sample(
            &out,
            r#"prometheus_sd_updates_delayed_total{name="scrape"}"#
        ),
        0.0
    );
    let discovered = |job: &str| {
        sample(
            &out,
            &format!(r#"prometheus_sd_discovered_targets{{config="{job}",name="scrape"}}"#),
        )
    };
    assert_eq!(discovered("a-job"), 2.0);
    assert_eq!(discovered("b-job"), 2.0);
    assert_eq!(discovered("c-job"), 0.0);
    assert_eq!(discovered("d-job"), 0.0);
    let last_update =
        r#"prometheus_sd_last_update_timestamp_seconds{config="a-job",name="scrape"}"#;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("after epoch")
        .as_secs_f64();
    let last_update = sample(&out, last_update);
    assert!(last_update > 1.7e9 && last_update <= now, "{last_update}");

    // The OpenMetrics text encoder accepts every discovery family.
    let mut openmetrics = String::new();
    text::encode(&mut openmetrics, &registry).expect("encode OpenMetrics text");
    let families = prometheus_protobuf::encode(&registry).expect("encode protobuf");
    let refresh = families
        .iter()
        .find(|f| f.name == "prometheus_sd_refresh_duration_histogram_seconds")
        .expect("refresh duration family");
    assert_eq!(refresh.metric.len(), 2);
    for metric in &refresh.metric {
        let histogram = metric.histogram.as_ref().expect("histogram");
        assert_eq!(histogram.schema, 3);
        assert_eq!(histogram.sample_count, 1);
    }
}

/// Snapshots `prometheus_sd_discovered_targets{config="job",name="scrape"}` on every call and
/// stops after `stop_after` calls.
struct Snapshots<'a> {
    registry: &'a Registry,
    seen: std::cell::RefCell<Vec<f64>>,
    stop_after: usize,
}

impl DiscoverySink for Snapshots<'_> {
    async fn on_targets(&self, _targets: &BTreeMap<String, Vec<&TargetGroup>>) -> ControlFlow<()> {
        let out = exposition(self.registry);
        let mut seen = self.seen.borrow_mut();
        seen.push(sample(
            &out,
            r#"prometheus_sd_discovered_targets{config="job",name="scrape"}"#,
        ));
        if seen.len() >= self.stop_after {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }
}

#[tokio::test(start_paused = true)]
async fn discovered_targets_sum_groups_and_drop_to_zero() {
    let mut registry = Registry::default();
    let metrics = DiscoveryMetrics::register(&mut registry);
    let mut manager = DiscoveryManager::new().with_metrics(&metrics, "scrape");
    manager.add_provider(
        "dns/0",
        ["job"],
        Duration::from_secs(10),
        Scripted::new(
            "dns",
            vec![
                Ok(vec![group("g1", &["1", "2"]), group("g2", &["3"])]),
                Ok(vec![group("g1", &[]), group("g2", &[])]),
            ],
        ),
    );
    manager.add_provider(
        "static/0",
        ["job"],
        Duration::from_secs(10),
        Scripted::new("static", vec![Ok(vec![group("g", &["4"])])]),
    );
    // Both providers' first passes land together; the second dns pass empties its groups.
    let sink = Snapshots {
        registry: &registry,
        seen: std::cell::RefCell::new(Vec::new()),
        stop_after: 2,
    };
    manager.run(&sink).await;
    assert_eq!(*sink.seen.borrow(), [4.0, 1.0]);

    let mut manager = DiscoveryManager::new().with_metrics(&metrics, "scrape");
    manager.add_provider(
        "dns/0",
        ["job"],
        Duration::from_secs(10),
        Scripted::new(
            "dns",
            vec![
                Ok(vec![group("g1", &["1", "2"]), group("g2", &["3"])]),
                Ok(vec![group("g1", &[]), group("g2", &[])]),
            ],
        ),
    );
    let sink = Snapshots {
        registry: &registry,
        seen: std::cell::RefCell::new(Vec::new()),
        stop_after: 2,
    };
    manager.run(&sink).await;
    assert_eq!(*sink.seen.borrow(), [3.0, 0.0]);
}

/// Never sends: every pass fails.
struct NeverSent;

impl DiscoverySink for NeverSent {
    async fn on_targets(&self, _targets: &BTreeMap<String, Vec<&TargetGroup>>) -> ControlFlow<()> {
        panic!("no pass succeeded");
    }
}

/// A job is exposed at zero from the start of a run, like Go `ApplyConfig` does for a new job,
/// and a rebuilt manager keeps the count an earlier one reported until it sends its own.
/// `remove_config` deletes a dropped job's series.
#[tokio::test(start_paused = true)]
async fn discovery_series_start_at_zero_and_are_removed_on_request() {
    let mut registry = Registry::default();
    let metrics = DiscoveryMetrics::register(&mut registry);
    let mut manager = DiscoveryManager::new().with_metrics(&metrics, "scrape");
    for (provider, job) in [("dns/0", "kept"), ("dns/1", "removed")] {
        manager.add_provider(
            provider,
            [job],
            Duration::from_secs(1),
            Scripted::new("dns", vec![Err("boom".to_owned())]),
        );
    }
    let run = tokio::time::timeout(Duration::from_secs(5), manager.run(&NeverSent));
    assert!(run.await.is_err(), "run returned without a send");
    let out = exposition(&registry);
    for job in ["kept", "removed"] {
        assert_eq!(
            sample(
                &out,
                &format!(r#"prometheus_sd_discovered_targets{{config="{job}",name="scrape"}}"#)
            ),
            0.0
        );
    }
    assert!(
        !has_sample(&out, "prometheus_sd_last_update_timestamp_seconds"),
        "{out}"
    );

    assert!(has_sample(
        &out,
        r#"prometheus_sd_refresh_failures_total{config="removed",mechanism="dns"}"#
    ));

    let mut manager = DiscoveryManager::new().with_metrics(&metrics, "scrape");
    for (provider, job) in [("dns/0", "kept"), ("dns/1", "removed")] {
        manager.add_provider(
            provider,
            [job],
            Duration::from_secs(1),
            Scripted::new("dns", vec![Ok(vec![group("g", &["1", "2"])])]),
        );
    }
    let sink = StopAfter {
        calls: Cell::new(0),
        stop_after: 1,
        delay: Duration::ZERO,
    };
    manager.run(&sink).await;

    // A reload drops `removed`. The rebuilt manager has not sent yet, so `kept` still shows the
    // last count.
    metrics.remove_config("scrape", "removed");
    let mut manager = DiscoveryManager::new().with_metrics(&metrics, "scrape");
    manager.add_provider(
        "dns/0",
        ["kept"],
        Duration::from_secs(1),
        Scripted::new("dns", vec![Err("boom".to_owned())]),
    );
    let run = tokio::time::timeout(Duration::from_secs(5), manager.run(&NeverSent));
    assert!(run.await.is_err(), "run returned without a send");
    let out = exposition(&registry);
    assert!(!has_sample(&out, r#"config="removed""#), "{out}");
    assert_eq!(
        sample(
            &out,
            r#"prometheus_sd_discovered_targets{config="kept",name="scrape"}"#
        ),
        2.0
    );
    assert!(has_sample(
        &out,
        r#"prometheus_sd_last_update_timestamp_seconds{config="kept",name="scrape"}"#
    ));
    assert_eq!(
        sample(
            &out,
            r#"prometheus_sd_refresh_failures_total{config="kept",mechanism="dns"}"#
        ),
        2.0
    );
}

#[tokio::test(start_paused = true)]
async fn discovery_counts_updates_that_landed_while_the_sink_was_busy() {
    let mut registry = Registry::default();
    let metrics = DiscoveryMetrics::register(&mut registry);
    let mut manager = DiscoveryManager::new().with_metrics(&metrics, "notify");
    manager.add_provider(
        "static/0",
        ["job"],
        Duration::from_secs(1),
        Scripted::new(
            "static",
            vec![
                Ok(vec![group("g", &["1"])]),
                Ok(vec![group("g", &["1", "2"])]),
            ],
        ),
    );
    // The second pass lands at 1.25s, while the first send sleeps until 2.35s.
    let sink = StopAfter {
        calls: Cell::new(0),
        stop_after: 2,
        delay: Duration::from_secs(2),
    };
    manager.run(&sink).await;
    let out = exposition(&registry);
    assert_eq!(
        sample(
            &out,
            r#"prometheus_sd_updates_delayed_total{name="notify"}"#
        ),
        1.0
    );
    assert_eq!(
        sample(&out, r#"prometheus_sd_updates_total{name="notify"}"#),
        2.0
    );
    assert_eq!(
        sample(
            &out,
            r#"prometheus_sd_received_updates_total{name="notify"}"#
        ),
        2.0
    );
    assert_eq!(
        sample(
            &out,
            r#"prometheus_sd_discovered_targets{config="job",name="notify"}"#
        ),
        2.0
    );
}

/// Two managers sharing one registry, like Prometheus's `scrape` and `notify` managers, write
/// each family once with one series per manager.
#[tokio::test(start_paused = true)]
async fn discovery_managers_share_one_set_of_families() {
    let mut registry = Registry::default();
    let metrics = DiscoveryMetrics::register(&mut registry);
    for name in ["scrape", "notify"] {
        let mut manager = DiscoveryManager::new().with_metrics(&metrics, name);
        manager.add_provider(
            "static/0",
            ["job"],
            Duration::from_secs(1),
            Scripted::new("static", vec![Ok(vec![group("g", &[name])])]),
        );
        let sink = StopAfter {
            calls: Cell::new(0),
            stop_after: 1,
            delay: Duration::ZERO,
        };
        manager.run(&sink).await;
    }
    let out = exposition(&registry);
    let mut types: Vec<&str> = out.lines().filter(|l| l.starts_with("# TYPE ")).collect();
    let all = types.len();
    types.sort_unstable();
    types.dedup();
    assert_eq!(types.len(), all, "duplicate families in\n{out}");
    for name in ["scrape", "notify"] {
        assert_eq!(
            sample(
                &out,
                &format!(r#"prometheus_sd_updates_total{{name="{name}"}}"#)
            ),
            1.0
        );
        assert_eq!(
            sample(
                &out,
                &format!(r#"prometheus_sd_discovered_targets{{config="job",name="{name}"}}"#)
            ),
            1.0
        );
    }
    // Refresh metrics carry no manager name, so both managers count into one series.
    assert_eq!(
        sample(
            &out,
            r#"prometheus_sd_refresh_duration_histogram_seconds_count{mechanism="static"}"#
        ),
        2.0
    );
}

/// The refresh failure series carries no manager name. Removing a job from one manager keeps
/// the series another manager with the same job still writes.
#[tokio::test(start_paused = true)]
async fn remove_config_keeps_refresh_failures_another_manager_shares() {
    let mut registry = Registry::default();
    let metrics = DiscoveryMetrics::register(&mut registry);
    for name in ["scrape", "notify"] {
        let mut manager = DiscoveryManager::new().with_metrics(&metrics, name);
        manager.add_provider(
            "dns/0",
            ["job"],
            Duration::from_secs(1),
            Scripted::new("dns", vec![Err("boom".to_owned())]),
        );
        let run = tokio::time::timeout(Duration::from_secs(5), manager.run(&NeverSent));
        assert!(run.await.is_err(), "run returned without a send");
    }
    let failures = r#"prometheus_sd_refresh_failures_total{config="job",mechanism="dns"}"#;
    let before = sample(&exposition(&registry), failures);
    assert!(before > 0.0, "{before}");

    metrics.remove_config("notify", "job");
    let out = exposition(&registry);
    assert_eq!(sample(&out, failures), before);
    assert!(!has_sample(&out, r#"config="job",name="notify""#), "{out}");
    assert!(has_sample(
        &out,
        r#"prometheus_sd_discovered_targets{config="job",name="scrape"}"#
    ));
    // Removing an unknown manager name changes nothing.
    metrics.remove_config("other", "job");
    assert_eq!(sample(&exposition(&registry), failures), before);

    metrics.remove_config("scrape", "job");
    let out = exposition(&registry);
    assert!(!has_sample(&out, r#"config="job""#), "{out}");
}
