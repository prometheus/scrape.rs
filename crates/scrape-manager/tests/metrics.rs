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

//! Integration tests for the `metrics` feature: `ScrapeMetrics`, `DiscoveryMetrics`, and
//! `RefreshMetrics` registered on a `prometheus-client` registry.

#![cfg(feature = "metrics")]

use std::cell::Cell;
use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::ops::ControlFlow;
use std::time::Duration;

use prometheus_client::encoding::{prometheus_protobuf, prometheus_text, text};
use prometheus_client::registry::Registry;
use prometheus_expfmt::format::{FMT_TEXT, Format};
use prometheus_scrape_manager::discovery::{
    ADDRESS_LABEL, Discoverer, DiscoveryError, DiscoveryManager, DiscoveryMetrics, DiscoverySink,
    RefreshFuture, RefreshMetrics, TargetGroup,
};
use prometheus_scrape_manager::scrape::{
    BodyBufferPool, FetchedScrape, RawScrapeSink, SchedulingMode, ScrapeConfig, ScrapeError,
    ScrapeManager, ScrapeMetrics, ScrapeTarget, SequentialSchedule, TargetFetcher,
};

/// Answers every target immediately, failing those whose host is `big` with
/// [`ScrapeError::BodyTooLarge`].
struct InstantFetcher;

impl TargetFetcher for InstantFetcher {
    async fn fetch(
        &self,
        target: &ScrapeTarget,
        pool: &BodyBufferPool,
    ) -> Result<FetchedScrape, ScrapeError> {
        if target.url().host_str() == Some("big") {
            return Err(ScrapeError::BodyTooLarge { limit_bytes: 1 });
        }
        let payload = b"up_metric 1\n";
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
    let mut registry = Registry::default();
    let metrics = ScrapeMetrics::register(&mut registry);
    let config = ScrapeConfig::new("node")
        .with_scrape_interval(Duration::from_secs(10))
        .with_scrape_timeout(Duration::from_secs(5))
        .with_scheduling(scheduling);
    let manager = ScrapeManager::new(config, InstantFetcher)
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

/// A single target whose scrapes take 25s on a 10s interval, stopped at 40s, misses the two
/// ticks its first scrape runs through in every scheduling mode.
#[tokio::test(start_paused = true)]
async fn overrunning_scrapes_count_missed_ticks() {
    struct SlowFetcher;
    impl TargetFetcher for SlowFetcher {
        async fn fetch(
            &self,
            target: &ScrapeTarget,
            pool: &BodyBufferPool,
        ) -> Result<FetchedScrape, ScrapeError> {
            tokio::time::sleep(Duration::from_secs(25)).await;
            InstantFetcher.fetch(target, pool).await
        }
    }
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
        let manager = ScrapeManager::new(config, SlowFetcher)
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

    fn mechanism(&self) -> &'static str {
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
    let refresh = RefreshMetrics::register(&mut registry);
    let metrics = DiscoveryMetrics::register(&mut registry, "scrape", refresh);
    let mut manager = DiscoveryManager::new().with_metrics(metrics);
    manager.add_provider(
        "static/0",
        ["b-job", "a-job"],
        Duration::from_secs(1),
        Scripted::new("static", vec![Ok(vec![group("g", &["1", "2"])])]),
    );
    manager.add_provider(
        "failing/0",
        ["c-job"],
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
                r#"prometheus_sd_refresh_failures_total{{mechanism="{mechanism}",config="{config}"}}"#
            ),
        )
    };
    assert_eq!(refresh_failures("failing", "c-job"), 1.0);
    // The first job in sort order labels a provider feeding several jobs.
    assert_eq!(refresh_failures("static", "a-job"), 0.0);
    for mechanism in ["static", "failing"] {
        let series = format!(
            r#"prometheus_sd_refresh_duration_histogram_seconds_sum{{mechanism="{mechanism}"}}"#
        );
        assert_eq!(sample(&out, &series), 0.25);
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
            &format!(r#"prometheus_sd_discovered_targets{{name="scrape",config="{job}"}}"#),
        )
    };
    assert_eq!(discovered("a-job"), 2.0);
    assert_eq!(discovered("b-job"), 2.0);
    assert_eq!(discovered("c-job"), 0.0);
    let last_update =
        r#"prometheus_sd_last_update_timestamp_seconds{name="scrape",config="a-job"}"#;
    assert!(sample(&out, last_update) > 1.7e9);
}

#[tokio::test(start_paused = true)]
async fn discovery_counts_updates_that_landed_while_the_sink_was_busy() {
    let mut registry = Registry::default();
    let refresh = RefreshMetrics::register(&mut registry);
    let metrics = DiscoveryMetrics::register(&mut registry, "notify", refresh);
    let mut manager = DiscoveryManager::new().with_metrics(metrics);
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
            r#"prometheus_sd_discovered_targets{name="notify",config="job"}"#
        ),
        2.0
    );
}
