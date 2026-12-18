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

//! Scheduler benchmarks for `prometheus_scrape_manager::scrape::ScrapeManager::run_raw` that
//! measure registering `N` targets (either as `initial_targets` or through
//! `ScrapeControl::update_targets`) and driving each of them through its first scrape.
//!
//! The fetcher fails immediately and Tokio time is paused, so the measured cost is dominated by
//! target registration (offset hashing and first-due computation), heap operations, and
//! `pop_due`/`complete` bookkeeping rather than I/O or decoding. Only public API is used, so the
//! same file runs against any revision of the scheduler.
//!
//! `run_raw` takes ownership of the targets, so each iteration clones the `Vec<ScrapeTarget>`
//! inside the measured loop. That clone dominates `allocs/op` (several allocations per target) and
//! is not scheduler cost. It is identical across revisions, so before/after comparisons stay
//! valid, but do not read the absolute `allocs/op` and `B/op` as scheduler allocations.
//!
//! Recommended CLI invocation:
//! ```sh
//! cargo bench -p prometheus-scrape-manager --bench schedule -- -bench '^BenchmarkSchedule' -benchtime 500ms -count 6 -cpu 2 -benchmem | tee ${bench}.txt
//! ```

use std::hint::black_box;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicUsize, Ordering};

use benchfmt::{CountingAlloc, Suite};
use prometheus_scrape_manager::scrape::{
    BodyBufferPool, FetchedScrape, RawScrapeSink, ScrapeConfig, ScrapeControl, ScrapeError,
    ScrapeManager, ScrapeTarget, TargetFetcher,
};

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc::new();

struct FailFetcher;

impl TargetFetcher for FailFetcher {
    async fn fetch(
        &self,
        _target: &ScrapeTarget,
        _pool: &BodyBufferPool,
    ) -> Result<FetchedScrape, ScrapeError> {
        Err(ScrapeError::InvalidConfig(String::new()))
    }
}

struct CountingSink {
    seen: AtomicUsize,
    stop_after: usize,
}

impl RawScrapeSink for CountingSink {
    async fn on_raw_scrape(
        &self,
        target: &ScrapeTarget,
        result: Result<FetchedScrape, ScrapeError>,
    ) -> ControlFlow<()> {
        black_box((target, &result));
        if self.seen.fetch_add(1, Ordering::Relaxed) + 1 >= self.stop_after {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }
}

fn build_targets(count: usize) -> Vec<ScrapeTarget> {
    (0..count)
        .map(|i| {
            ScrapeTarget::parse(&format!("http://10.0.{}.{}:9100/metrics", i / 256, i % 256))
                .expect("valid target url")
                .with_label("job", "node")
                .with_label("instance", format!("node-{i}"))
        })
        .collect()
}

fn main() {
    let mut suite = Suite::from_env("prometheus-scrape-manager").with_alloc(&ALLOC);

    for count in [1_000_usize, 10_000] {
        for register in ["initial", "update"] {
            let targets = build_targets(count);

            suite = suite.bench(
                format!("Schedule/targets={count}/register={register}"),
                move |b| {
                    let rt = tokio::runtime::Builder::new_current_thread()
                        .enable_time()
                        .start_paused(true)
                        .build()
                        .expect("current_thread runtime");
                    let manager = ScrapeManager::new(ScrapeConfig::new("bench"), FailFetcher)
                        .expect("manager");

                    b.report_allocs();
                    while b.keep_running() {
                        let (ctrl, rx) = ScrapeControl::channel();
                        let sink = CountingSink {
                            seen: AtomicUsize::new(0),
                            stop_after: count,
                        };
                        let initial = if register == "initial" {
                            targets.clone()
                        } else {
                            // Start empty so targets register via the queued `UpdateTargets` command.
                            assert!(ctrl.update_targets(targets.clone()));
                            Vec::new()
                        };
                        rt.block_on(manager.run_raw(initial, rx, &sink));
                        assert_eq!(sink.seen.load(Ordering::Relaxed), count);
                    }
                },
            );
        }
    }

    suite.run();
}
