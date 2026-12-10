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

//! Integration tests for [`DiscoveryManager`], driving discoverers defined outside the crate.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::time::Duration;

use prometheus_scrape_manager::discovery::{
    ADDRESS_LABEL, Discoverer, DiscoveryManager, DiscoverySink, RefreshFuture, TargetGroup,
};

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

fn sources(merged: &BTreeMap<String, Vec<TargetGroup>>, job: &str) -> Vec<String> {
    let mut out: Vec<String> = merged[job].iter().map(|g| g.source.clone()).collect();
    out.sort();
    out
}

/// Clones the borrowed target sets handed to [`DiscoverySink::on_targets`], the way a sink that
/// keeps them past the call has to.
fn owned(targets: &BTreeMap<String, Vec<&TargetGroup>>) -> BTreeMap<String, Vec<TargetGroup>> {
    targets
        .iter()
        .map(|(job, groups)| {
            (
                job.clone(),
                groups.iter().map(|g| (*g).clone()).collect::<Vec<_>>(),
            )
        })
        .collect()
}

/// A discovery mechanism defined outside the crate, proving [`Discoverer`] is implementable and
/// dyn-compatible from downstream code.
struct StaticDiscoverer {
    passes: Vec<Vec<TargetGroup>>,
    next: usize,
}

impl StaticDiscoverer {
    fn new(passes: Vec<Vec<TargetGroup>>) -> Box<Self> {
        Box::new(Self { passes, next: 0 })
    }
}

impl Discoverer for StaticDiscoverer {
    fn refresh(&mut self) -> RefreshFuture<'_> {
        if self.next >= self.passes.len() {
            // Nothing left to report, so stay quiet instead of repeating the last pass.
            return Box::pin(std::future::pending());
        }
        let groups = self.passes[self.next].clone();
        self.next += 1;
        Box::pin(std::future::ready(Ok(groups)))
    }
}

struct Collector {
    stop_after: usize,
    updates: RefCell<Vec<BTreeMap<String, Vec<TargetGroup>>>>,
}

impl Collector {
    fn new(stop_after: usize) -> Self {
        Self {
            stop_after,
            updates: RefCell::new(Vec::new()),
        }
    }
}

impl DiscoverySink for Collector {
    async fn on_targets(&self, targets: &BTreeMap<String, Vec<&TargetGroup>>) -> ControlFlow<()> {
        self.updates.borrow_mut().push(owned(targets));
        if self.updates.borrow().len() >= self.stop_after {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }
}

#[tokio::test(start_paused = true)]
async fn providers_are_merged_per_scrape_job() {
    let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
    // `shared` feeds both jobs, `only_a` feeds one, and `job_b` therefore sees only `shared`.
    manager.add_provider(
        "shared",
        ["job_a", "job_b"],
        Duration::from_secs(60),
        StaticDiscoverer::new(vec![vec![group("shared_g", &["10.0.0.1:9100"])]]),
    );
    manager.add_provider(
        "only_a",
        ["job_a"],
        Duration::from_secs(60),
        StaticDiscoverer::new(vec![vec![group("a_g", &["10.0.0.2:9100"])]]),
    );

    let sink = Collector::new(1);
    manager.run(&sink).await;

    let updates = sink.updates.borrow();
    assert_eq!(updates.len(), 1);
    assert_eq!(sources(&updates[0], "job_a"), ["a_g", "shared_g"]);
    assert_eq!(sources(&updates[0], "job_b"), ["shared_g"]);
}

#[tokio::test(start_paused = true)]
async fn a_job_whose_providers_report_nothing_still_gets_an_entry() {
    let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
    manager.add_provider(
        "empty",
        ["quiet_job"],
        Duration::from_secs(60),
        StaticDiscoverer::new(vec![vec![]]),
    );
    manager.add_provider(
        "busy",
        ["busy_job"],
        Duration::from_secs(60),
        StaticDiscoverer::new(vec![vec![group("g", &["10.0.0.1:9100"])]]),
    );

    let sink = Collector::new(1);
    manager.run(&sink).await;

    let updates = sink.updates.borrow();
    let merged = &updates[0];
    assert!(
        merged.contains_key("quiet_job"),
        "a job with no targets must still be reported so consumers drop stale targets"
    );
    assert!(merged["quiet_job"].is_empty());
    assert_eq!(sources(merged, "busy_job"), ["g"]);
}

#[tokio::test(start_paused = true)]
async fn providers_refresh_on_their_own_intervals() {
    let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
    manager.add_provider(
        "fast",
        ["job"],
        Duration::from_millis(200),
        StaticDiscoverer::new(vec![
            vec![group("fast_g", &["10.0.0.1:9100"])],
            vec![group("fast_g", &["10.0.0.9:9100"])],
        ]),
    );
    manager.add_provider(
        "slow",
        ["job"],
        Duration::from_secs(30),
        StaticDiscoverer::new(vec![vec![group("slow_g", &["10.0.0.2:9100"])]]),
    );

    let sink = Collector::new(2);
    manager.run(&sink).await;

    let updates = sink.updates.borrow();
    assert_eq!(updates.len(), 2);
    // The slow provider's single pass survives the fast provider's second update.
    assert_eq!(sources(&updates[1], "job"), ["fast_g", "slow_g"]);
    let fast = updates[1]
        .get("job")
        .unwrap()
        .iter()
        .find(|g| g.source == "fast_g")
        .unwrap();
    assert_eq!(fast.targets[0][ADDRESS_LABEL], "10.0.0.9:9100");
}
