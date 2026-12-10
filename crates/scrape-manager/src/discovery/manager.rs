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

//! Target set coordination across discovery mechanisms (`discovery.Manager`).

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::ops::ControlFlow;
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use tokio::sync::mpsc;
use tokio::time::Instant;

use super::{Discoverer, DiscoveryError, TargetGroup};

/// Default delay between target set updates handed to a [`DiscoverySink`], matching the
/// `updatert` field of Prometheus `discovery.Manager`.
pub const DEFAULT_UPDATE_INTERVAL: Duration = Duration::from_secs(5);

/// Shortest delay between target set updates, matching `InitialInterval` of the backoff in
/// Prometheus `discovery.Manager.sender`.
const MIN_UPDATE_INTERVAL: Duration = Duration::from_millis(100);

/// Shortest interval a provider is polled at, see [`DiscoveryManager::add_provider`].
///
/// A zero interval would let a discoverer whose pass completes without yielding spin inside a
/// single poll of [`DiscoveryManager::run`], starving every other provider and the sink. Go hits
/// the same wall and refuses outright: `refresh.Discovery.Run` builds a `time.NewTicker(d.interval)`,
/// which panics on a non-positive duration.
const MIN_REFRESH_INTERVAL: Duration = Duration::from_millis(100);

/// Identifies one provider's contribution to one scrape job, matching Prometheus `poolKey`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PoolKey {
    set_name: String,
    provider: String,
}

/// A registered discovery mechanism and the scrape jobs it feeds, matching Prometheus `Provider`.
struct Provider {
    name: String,
    refresh_interval: Duration,
    subs: BTreeSet<String>,
    discoverer: Box<dyn Discoverer>,
}

/// Consumer receiving merged target sets from a running [`DiscoveryManager`].
///
/// Intentionally omits `Send` bounds so single-threaded `!Send` runtimes (such as Tokio
/// `LocalSet` workers) can pass local channels or `Rc`/`RefCell` state directly.
pub trait DiscoverySink {
    /// Receives the full target set of every scrape job, keyed by job name.
    ///
    /// The map always contains an entry for every scrape job that has a registered provider, even
    /// when that job currently has no targets, so consumers drop stale targets rather than
    /// keeping them forever. This mirrors the empty-slice handling in Prometheus
    /// `Manager.allGroups` ([prometheus/prometheus#12858](https://github.com/prometheus/prometheus/issues/12858)).
    ///
    /// Updates are throttled, so a burst of provider refreshes collapses into one call. Awaiting
    /// here applies backpressure: providers keep refreshing, but their results accumulate into
    /// the next call instead of queueing up as separate ones.
    ///
    /// Groups are borrowed from the manager's own state for the duration of the call, the way
    /// Prometheus `Manager.allGroups` hands out `*targetgroup.Group` pointers: a target set of any
    /// size costs no copying per update. Clone the groups a consumer needs to keep past the call.
    ///
    /// Returning [`ControlFlow::Break`] stops [`DiscoveryManager::run`].
    fn on_targets(
        &self,
        targets: &BTreeMap<String, Vec<&TargetGroup>>,
    ) -> impl Future<Output = ControlFlow<()>>;

    /// Receives a failed discovery pass, named by the provider that produced it.
    ///
    /// A failed pass keeps every target the provider reported previously, so this is reporting
    /// only. It replaces the `Unable to refresh target groups` log line and the `Failures`
    /// counter of Prometheus `refresh.Discovery`, which this crate cannot emit because it takes
    /// no logging or metrics dependency.
    fn on_refresh_error(&self, provider: &str, err: &DiscoveryError) {
        let _ = (provider, err);
    }
}

/// Drives a set of [`Discoverer`]s and merges their updates into per-scrape-job target sets.
///
/// Mirrors Prometheus [`discovery.Manager`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager.go#L170-L205)
/// with two deliberate differences, both following from this crate taking no logging, metrics, or
/// task-spawning dependency:
///
/// - Providers are registered up front with [`DiscoveryManager::add_provider`] instead of being
///   reconciled from a config map by `ApplyConfig`. Reloading means building a new manager.
/// - [`DiscoveryManager::run`] drives every provider on one task through [`FuturesUnordered`]
///   rather than a goroutine per provider, so it works on `!Send` runtimes.
///
/// # Threading
///
/// Neither [`Discoverer`] nor [`DiscoverySink`] carries a `Send` bound, so a `DiscoveryManager`
/// and the future returned by [`run`](Self::run) are always `!Send`, even when every registered
/// discoverer and the sink happen to be `Send`. That is deliberate (it is what lets a discoverer
/// hold `Rc`/`RefCell` state), but it means the manager cannot be handed to `tokio::spawn`. Drive
/// it from the task that owns it, or from a `tokio::task::LocalSet` on a multi-threaded runtime.
/// Unlike [`ScrapeManager`](crate::scrape::ScrapeManager), which is generic over its fetcher and
/// sink and stays `Send` when they are, this restriction is unconditional.
///
/// # Example
///
/// ```no_run
/// # use std::collections::BTreeMap;
/// # use std::ops::ControlFlow;
/// # use std::time::Duration;
/// # use prometheus_scrape_manager::discovery::{
/// #     DiscoveryManager, DiscoverySink, DnsDiscovery, DnsSdConfig, TargetGroup,
/// # };
/// struct Printer;
///
/// impl DiscoverySink for Printer {
///     async fn on_targets(&self, targets: &BTreeMap<String, Vec<&TargetGroup>>) -> ControlFlow<()> {
///         for (job, groups) in targets {
///             println!("{job}: {} group(s)", groups.len());
///         }
///         ControlFlow::Continue(())
///     }
/// }
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let config = DnsSdConfig {
///     names: vec!["_prometheus._tcp.example.com".to_owned()],
///     ..DnsSdConfig::default()
/// };
/// let interval = config.refresh_interval;
/// let mut manager = DiscoveryManager::new();
/// manager.add_provider("dns", ["node"], interval, Box::new(DnsDiscovery::new(config)?));
/// manager.run(&Printer).await;
/// # Ok(())
/// # }
/// ```
pub struct DiscoveryManager {
    providers: Vec<Provider>,
    /// Discoverers send only the sources they know about, so targets are keyed by source to know
    /// which group an update replaces.
    targets: BTreeMap<PoolKey, BTreeMap<String, TargetGroup>>,
    update_interval: Duration,
}

impl Default for DiscoveryManager {
    fn default() -> Self {
        Self::new()
    }
}

impl DiscoveryManager {
    /// Creates an empty manager that throttles updates to [`DEFAULT_UPDATE_INTERVAL`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            providers: Vec::new(),
            targets: BTreeMap::new(),
            update_interval: DEFAULT_UPDATE_INTERVAL,
        }
    }

    /// Sets the longest delay between [`DiscoverySink::on_targets`] calls.
    ///
    /// Matches the `Updatert` option of Prometheus `discovery.Manager`. Values below 100ms are
    /// raised to 100ms, the shortest delay the Prometheus backoff can produce.
    #[must_use]
    pub fn with_update_interval(mut self, interval: Duration) -> Self {
        self.update_interval = interval.max(MIN_UPDATE_INTERVAL);
        self
    }

    /// Registers `discoverer` under `name`, feeding every scrape job in `scrape_jobs`.
    ///
    /// `name` identifies the provider within a job's target set: two providers feeding the same
    /// job must have different names, or they overwrite each other's sources. `refresh_interval`
    /// is how often the discoverer is polled, matching the `Interval` that Prometheus passes to
    /// `refresh.NewDiscovery`. Mechanisms whose configuration carries one (such as
    /// [`DnsSdConfig::refresh_interval`](super::DnsSdConfig::refresh_interval)) should pass that
    /// value; Kubernetes has none in Prometheus because it watches instead of polling, so the
    /// caller chooses. Values below 100ms, including zero, are raised to 100ms: a zero interval
    /// would busy-loop, and Go rejects it too because `time.NewTicker(0)` panics.
    pub fn add_provider(
        &mut self,
        name: impl Into<String>,
        scrape_jobs: impl IntoIterator<Item = impl Into<String>>,
        refresh_interval: Duration,
        discoverer: Box<dyn Discoverer>,
    ) {
        self.providers.push(Provider {
            name: name.into(),
            refresh_interval: refresh_interval.max(MIN_REFRESH_INTERVAL),
            subs: scrape_jobs.into_iter().map(Into::into).collect(),
            discoverer,
        });
    }

    /// Polls every registered provider on its own interval and hands merged target sets to `sink`.
    ///
    /// Each provider refreshes immediately, then on a fixed `refresh_interval` schedule, matching
    /// the `time.Ticker` in Prometheus `refresh.Discovery.Run`: the next pass is due one interval
    /// after the previous one *started*, so a slow pass does not push the following ones back.
    /// Ticks missed by a pass that overran its interval are skipped rather than fired back to
    /// back, matching a Go ticker's one-slot channel. A failed pass goes to
    /// [`DiscoverySink::on_refresh_error`] and keeps that provider's previous targets.
    ///
    /// Returns when `sink` returns [`ControlFlow::Break`], or immediately if no providers are
    /// registered.
    pub async fn run<S: DiscoverySink>(&mut self, sink: &S) {
        let Self {
            providers,
            targets,
            update_interval,
        } = self;
        let update_interval = *update_interval;

        if providers.is_empty() {
            return;
        }

        // Cloned up front so the merge below can read them while the driver futures hold a
        // mutable borrow of each provider's discoverer for the whole run.
        let names: Vec<String> = providers.iter().map(|p| p.name.clone()).collect();
        let subs: Vec<BTreeSet<String>> = providers.iter().map(|p| p.subs.clone()).collect();

        let (tx, mut rx) = mpsc::unbounded_channel::<(usize, Vec<TargetGroup>)>();
        let mut drivers: FuturesUnordered<_> = providers
            .iter_mut()
            .enumerate()
            .map(|(idx, provider)| {
                let tx = tx.clone();
                let name = provider.name.clone();
                let interval = provider.refresh_interval;
                let discoverer = &mut provider.discoverer;
                async move {
                    // Ticks on a fixed schedule like the `time.Ticker` of
                    // `refresh.Discovery.Run`, rather than sleeping after each pass, so the
                    // duration of a pass does not stretch the interval. The first tick is
                    // immediate. `Skip` drops ticks a long pass ran through, the way a Go
                    // ticker's one-slot channel does, instead of firing them back to back.
                    let mut ticker = tokio::time::interval(interval);
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    loop {
                        ticker.tick().await;
                        match discoverer.refresh().await {
                            Ok(groups) => {
                                if tx.send((idx, groups)).is_err() {
                                    return;
                                }
                            }
                            Err(err) => sink.on_refresh_error(&name, &err),
                        }
                    }
                }
            })
            .collect();
        drop(tx);

        let mut backoff = Backoff::new(update_interval);
        let mut pending = false;
        let mut last_sent: Option<Instant> = None;
        let mut next_send = Instant::now() + backoff.next_delay();

        loop {
            tokio::select! {
                // Drives the provider refresh loops; they only finish if this loop has returned.
                _ = drivers.next(), if !drivers.is_empty() => {}
                Some((idx, groups)) = rx.recv() => {
                    for sub in &subs[idx] {
                        update_group(
                            targets,
                            PoolKey { set_name: sub.clone(), provider: names[idx].clone() },
                            &groups,
                        );
                    }
                    pending = true;
                }
                () = tokio::time::sleep_until(next_send) => {
                    if pending {
                        pending = false;
                        if sink.on_targets(&all_groups(&names, &subs, targets)).await.is_break() {
                            return;
                        }
                        last_sent = Some(Instant::now());
                    }
                    // Nothing happened for a while, so start again from the short delay to keep
                    // the next update prompt.
                    if last_sent.is_none_or(|at| at.elapsed() > update_interval) {
                        backoff.reset();
                    }
                    next_send = Instant::now() + backoff.next_delay();
                }
            }
        }
    }
}

/// Applies one provider's delta to a scrape job's targets, matching Prometheus
/// `Manager.updateGroup`.
fn update_group(
    targets: &mut BTreeMap<PoolKey, BTreeMap<String, TargetGroup>>,
    key: PoolKey,
    groups: &[TargetGroup],
) {
    let sources = targets.entry(key).or_default();
    for group in groups {
        if group.targets.is_empty() {
            // The group is empty, so drop the entry to avoid leaks. If it yielded targets before,
            // `all_groups` takes care of making consumers drop them.
            sources.remove(&group.source);
        } else {
            sources.insert(group.source.clone(), group.clone());
        }
    }
}

/// Merges every provider's targets into one set per scrape job, matching Prometheus
/// `Manager.allGroups`.
///
/// Borrows the groups instead of cloning them, the way `allGroups` appends
/// `*targetgroup.Group` pointers: the sender can fire ten times a second during churn, and a
/// large job holds tens of thousands of label maps.
fn all_groups<'a>(
    names: &[String],
    subs: &[BTreeSet<String>],
    targets: &'a BTreeMap<PoolKey, BTreeMap<String, TargetGroup>>,
) -> BTreeMap<String, Vec<&'a TargetGroup>> {
    let mut merged: BTreeMap<String, Vec<&'a TargetGroup>> = BTreeMap::new();
    for (idx, name) in names.iter().enumerate() {
        for sub in &subs[idx] {
            // Send empty lists for jobs without any targets to make sure consumers drop stale
            // targets. See https://github.com/prometheus/prometheus/issues/12858.
            let job = merged.entry(sub.clone()).or_default();
            let key = PoolKey {
                set_name: sub.clone(),
                provider: name.clone(),
            };
            if let Some(sources) = targets.get(&key) {
                job.extend(sources.values());
            }
        }
    }
    merged
}

/// Exponential delay between target set updates, matching the backoff in Prometheus
/// `discovery.Manager.sender`.
///
/// Prometheus multiplies each delay by a random factor in `[0.5, 1.5)`. That jitter spreads load
/// across independently started Prometheus servers; a single in-process manager handing updates
/// to a local sink has nothing to spread, so this is deterministic and takes no RNG dependency.
struct Backoff {
    current: Duration,
    max: Duration,
}

impl Backoff {
    fn new(max: Duration) -> Self {
        Self {
            current: MIN_UPDATE_INTERVAL.min(max),
            max,
        }
    }

    fn reset(&mut self) {
        self.current = MIN_UPDATE_INTERVAL.min(self.max);
    }

    /// Returns the current delay, then grows it by 1.5x up to the maximum.
    fn next_delay(&mut self) -> Duration {
        let delay = self.current;
        self.current = (self.current * 3 / 2).min(self.max);
        delay
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;
    use crate::discovery::{ADDRESS_LABEL, RefreshFuture};

    /// Cases ported from Prometheus `TestTargetUpdatesOrder`
    /// (<https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager_test.go#L52>).
    ///
    /// The upstream table's `expectedTargets` is never compared: its runner registers no
    /// providers, so `allGroups()` returns an empty map and the `for _, got := range ...` body
    /// never runs. The expectations below therefore follow `updateGroup`, which drops a source
    /// whose group has no targets, rather than the upstream table, which keeps it.
    fn group(source: &str, instances: &[&str]) -> TargetGroup {
        TargetGroup {
            targets: instances
                .iter()
                .map(|i| BTreeMap::from([(ADDRESS_LABEL.to_owned(), (*i).to_owned())]))
                .collect(),
            labels: BTreeMap::new(),
            source: source.to_owned(),
        }
    }

    fn key(set_name: &str, provider: &str) -> PoolKey {
        PoolKey {
            set_name: set_name.to_owned(),
            provider: provider.to_owned(),
        }
    }

    /// Generic over the group type so it reads both the borrowed groups [`all_groups`] returns
    /// and the owned copies [`Recorder`] keeps.
    fn sources<G: std::borrow::Borrow<TargetGroup>>(
        merged: &BTreeMap<String, Vec<G>>,
        job: &str,
    ) -> Vec<String> {
        let mut out: Vec<String> = merged[job]
            .iter()
            .map(|g| g.borrow().source.clone())
            .collect();
        out.sort();
        out
    }

    /// Clones the borrowed target sets handed to [`DiscoverySink::on_targets`], for sinks that
    /// keep them past the call.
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

    #[test]
    fn single_provider_no_updates_still_reports_the_job() {
        let names = vec!["tp1".to_owned()];
        let subs = vec![BTreeSet::from(["job".to_owned()])];
        let targets = BTreeMap::new();

        let merged = all_groups(&names, &subs, &targets);

        assert_eq!(merged.len(), 1, "job must be present even with no targets");
        assert!(merged["job"].is_empty());
    }

    #[test]
    fn single_provider_empty_initials_reports_an_empty_job() {
        let mut targets = BTreeMap::new();
        update_group(&mut targets, key("job", "tp1"), &[]);

        let merged = all_groups(
            &["tp1".to_owned()],
            &[BTreeSet::from(["job".to_owned()])],
            &targets,
        );

        assert!(merged["job"].is_empty());
    }

    #[test]
    fn multiple_providers_initials_merge_into_one_job() {
        let mut targets = BTreeMap::new();
        update_group(&mut targets, key("job", "tp1"), &[group("tp1_g1", &["1"])]);
        update_group(&mut targets, key("job", "tp2"), &[group("tp2_g1", &["2"])]);

        let merged = all_groups(
            &["tp1".to_owned(), "tp2".to_owned()],
            &[
                BTreeSet::from(["job".to_owned()]),
                BTreeSet::from(["job".to_owned()]),
            ],
            &targets,
        );

        assert_eq!(sources(&merged, "job"), ["tp1_g1", "tp2_g1"]);
    }

    #[test]
    fn a_source_absent_from_an_update_keeps_its_targets() {
        let mut targets = BTreeMap::new();
        update_group(
            &mut targets,
            key("job", "tp1"),
            &[group("g1", &["1"]), group("g2", &["2"])],
        );
        // Only g1 is refreshed; g2 is not mentioned.
        update_group(&mut targets, key("job", "tp1"), &[group("g1", &["9"])]);

        let merged = all_groups(
            &["tp1".to_owned()],
            &[BTreeSet::from(["job".to_owned()])],
            &targets,
        );

        assert_eq!(sources(&merged, "job"), ["g1", "g2"]);
        let g1 = merged["job"].iter().find(|g| g.source == "g1").unwrap();
        assert_eq!(g1.targets[0][ADDRESS_LABEL], "9");
    }

    #[test]
    fn initials_followed_by_empty_updates_remove_the_sources() {
        let mut targets = BTreeMap::new();
        update_group(
            &mut targets,
            key("job", "tp1"),
            &[group("g1", &["1"]), group("g2", &["2"])],
        );
        update_group(
            &mut targets,
            key("job", "tp1"),
            &[group("g1", &[]), group("g2", &[])],
        );

        let merged = all_groups(
            &["tp1".to_owned()],
            &[BTreeSet::from(["job".to_owned()])],
            &targets,
        );

        assert!(
            merged["job"].is_empty(),
            "groups with no targets must drop their source, got {:?}",
            merged["job"]
        );
    }

    #[test]
    fn empty_update_in_between_removes_then_readds() {
        let mut targets = BTreeMap::new();
        update_group(&mut targets, key("job", "tp1"), &[group("g1", &["1"])]);
        update_group(&mut targets, key("job", "tp1"), &[group("g1", &[])]);
        update_group(&mut targets, key("job", "tp1"), &[group("g1", &["3"])]);

        let merged = all_groups(
            &["tp1".to_owned()],
            &[BTreeSet::from(["job".to_owned()])],
            &targets,
        );

        assert_eq!(sources(&merged, "job"), ["g1"]);
        assert_eq!(merged["job"][0].targets[0][ADDRESS_LABEL], "3");
    }

    #[test]
    fn one_provider_feeding_two_jobs_reports_both() {
        let mut targets = BTreeMap::new();
        let subs = BTreeSet::from(["job_a".to_owned(), "job_b".to_owned()]);
        for sub in &subs {
            update_group(&mut targets, key(sub, "tp1"), &[group("g1", &["1"])]);
        }

        let merged = all_groups(&["tp1".to_owned()], &[subs], &targets);

        assert_eq!(sources(&merged, "job_a"), ["g1"]);
        assert_eq!(sources(&merged, "job_b"), ["g1"]);
    }

    /// Adversarial input: one job holding 40k targets, merged on every send.
    #[test]
    fn merging_a_large_target_set_visits_each_group_once() {
        const SOURCES: usize = 400;
        const TARGETS_PER_SOURCE: usize = 100;

        let big: Vec<TargetGroup> = (0..SOURCES)
            .map(|s| {
                let instances: Vec<String> = (0..TARGETS_PER_SOURCE)
                    .map(|t| format!("10.0.{s}.{t}:9100"))
                    .collect();
                let refs: Vec<&str> = instances.iter().map(String::as_str).collect();
                group(&format!("src{s}"), &refs)
            })
            .collect();

        let mut targets = BTreeMap::new();
        update_group(&mut targets, key("job_a", "big"), &big);
        update_group(&mut targets, key("job_b", "big"), &big);
        update_group(
            &mut targets,
            key("job_a", "small"),
            &[group("small_g", &["1"])],
        );

        let merged = all_groups(
            &["big".to_owned(), "small".to_owned()],
            &[
                BTreeSet::from(["job_a".to_owned(), "job_b".to_owned()]),
                BTreeSet::from(["job_a".to_owned()]),
            ],
            &targets,
        );

        assert_eq!(merged["job_a"].len(), SOURCES + 1);
        assert_eq!(merged["job_b"].len(), SOURCES);
        let total: usize = merged["job_a"].iter().map(|g| g.targets.len()).sum();
        assert_eq!(total, SOURCES * TARGETS_PER_SOURCE + 1);
    }

    #[test]
    fn a_zero_refresh_interval_is_raised_to_the_minimum() {
        let mut manager = DiscoveryManager::new();
        // A zero interval would let a discoverer backed by a ready future loop forever inside a
        // single poll of `run`: nothing in the provider's loop yields, so no other provider ever
        // refreshes and no update is ever sent.
        manager.add_provider("zero", ["job"], Duration::ZERO, Scripted::new(vec![]));
        manager.add_provider(
            "slow",
            ["job"],
            Duration::from_secs(30),
            Scripted::new(vec![]),
        );

        assert_eq!(manager.providers[0].refresh_interval, MIN_REFRESH_INTERVAL);
        assert_eq!(
            manager.providers[1].refresh_interval,
            Duration::from_secs(30),
            "an interval above the minimum must be left alone"
        );
    }

    #[test]
    fn backoff_grows_to_the_update_interval_and_resets() {
        let mut backoff = Backoff::new(Duration::from_secs(5));

        assert_eq!(backoff.next_delay(), Duration::from_millis(100));
        assert_eq!(backoff.next_delay(), Duration::from_millis(150));
        assert_eq!(backoff.next_delay(), Duration::from_millis(225));

        for _ in 0..20 {
            backoff.next_delay();
        }
        assert_eq!(backoff.next_delay(), Duration::from_secs(5));

        backoff.reset();
        assert_eq!(backoff.next_delay(), Duration::from_millis(100));
    }

    #[test]
    fn backoff_never_exceeds_a_short_update_interval() {
        let mut backoff = Backoff::new(Duration::from_millis(100));
        for _ in 0..5 {
            assert_eq!(backoff.next_delay(), Duration::from_millis(100));
        }
    }

    /// A sink that records updates, used by the `run` tests below.
    struct Recorder {
        stop_after: usize,
        updates: RefCell<Vec<BTreeMap<String, Vec<TargetGroup>>>>,
        errors: RefCell<Vec<String>>,
    }

    impl Recorder {
        fn new(stop_after: usize) -> Self {
            Self {
                stop_after,
                updates: RefCell::new(Vec::new()),
                errors: RefCell::new(Vec::new()),
            }
        }
    }

    impl DiscoverySink for Recorder {
        async fn on_targets(
            &self,
            targets: &BTreeMap<String, Vec<&TargetGroup>>,
        ) -> ControlFlow<()> {
            self.updates.borrow_mut().push(owned(targets));
            if self.updates.borrow().len() >= self.stop_after {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        }

        fn on_refresh_error(&self, provider: &str, err: &DiscoveryError) {
            self.errors.borrow_mut().push(format!("{provider}: {err}"));
        }
    }

    /// Replays a fixed script of passes, then stops producing so the manager goes quiet.
    struct Scripted {
        passes: Vec<Result<Vec<TargetGroup>, DiscoveryError>>,
        next: usize,
    }

    impl Scripted {
        fn new(passes: Vec<Result<Vec<TargetGroup>, DiscoveryError>>) -> Box<Self> {
            Box::new(Self { passes, next: 0 })
        }
    }

    impl Discoverer for Scripted {
        fn refresh(&mut self) -> RefreshFuture<'_> {
            if self.next >= self.passes.len() {
                return Box::pin(std::future::pending());
            }
            let pass = match &self.passes[self.next] {
                Ok(groups) => Ok(groups.clone()),
                Err(err) => Err(DiscoveryError::Dns(err.to_string())),
            };
            self.next += 1;
            Box::pin(std::future::ready(pass))
        }
    }

    #[tokio::test(start_paused = true)]
    async fn run_merges_providers_and_reports_the_first_update_promptly() {
        let mut manager = DiscoveryManager::new();
        manager.add_provider(
            "tp1",
            ["job"],
            Duration::from_secs(60),
            Scripted::new(vec![Ok(vec![group("tp1_g1", &["1"])])]),
        );
        manager.add_provider(
            "tp2",
            ["job"],
            Duration::from_secs(60),
            Scripted::new(vec![Ok(vec![group("tp2_g1", &["2"])])]),
        );

        let sink = Recorder::new(1);
        let started = Instant::now();
        manager.run(&sink).await;

        let updates = sink.updates.borrow();
        assert_eq!(updates.len(), 1);
        assert_eq!(sources(&updates[0], "job"), ["tp1_g1", "tp2_g1"]);
        assert!(
            started.elapsed() < DEFAULT_UPDATE_INTERVAL,
            "first update must not wait a full update interval, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_applies_removals_and_keeps_targets_across_a_failed_pass() {
        let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
        manager.add_provider(
            "tp1",
            ["job"],
            Duration::from_millis(500),
            Scripted::new(vec![
                Ok(vec![group("g1", &["1"]), group("g2", &["2"])]),
                Err(DiscoveryError::Dns("lookup failed".to_owned())),
                Ok(vec![group("g2", &[])]),
            ]),
        );

        // The failed pass produces no update of its own, so only the two `Ok` passes are sent.
        let sink = Recorder::new(2);
        manager.run(&sink).await;

        let updates = sink.updates.borrow();
        assert_eq!(updates.len(), 2);
        assert_eq!(sources(&updates[0], "job"), ["g1", "g2"]);
        assert_eq!(
            sources(&updates[1], "job"),
            ["g1"],
            "an empty group must remove only its own source"
        );
        assert_eq!(sink.errors.borrow().len(), 1);
        assert!(sink.errors.borrow()[0].starts_with("tp1: "));
    }

    /// Negative control for the backoff reset in [`DiscoveryManager::run`]: without it, the
    /// second update waits out the maximum delay the first burst grew the backoff to.
    ///
    /// The provider reports at t=0 and again at t=10s, with the default 5s update interval. The
    /// send wakeups after the first update fall at 0.25s, 0.475s, 0.81s, 1.32s, 2.08s, 3.22s,
    /// 4.93s and 7.49s. The wakeup at 7.49s is the first one more than an interval after the
    /// last send, so it resets the backoff and the manager then polls every 100ms, catching the
    /// second update at ~10.1s. Without the reset the following wakeup is at 11.33s.
    #[tokio::test(start_paused = true)]
    async fn run_resets_the_backoff_after_an_idle_period() {
        let mut manager = DiscoveryManager::new();
        manager.add_provider(
            "tp1",
            ["job"],
            Duration::from_secs(10),
            Scripted::new(vec![
                Ok(vec![group("g1", &["1"])]),
                Ok(vec![group("g2", &["2"])]),
            ]),
        );

        let sink = Recorder::new(2);
        let started = Instant::now();
        manager.run(&sink).await;

        let updates = sink.updates.borrow();
        assert_eq!(updates.len(), 2);
        assert_eq!(sources(&updates[1], "job"), ["g1", "g2"]);
        assert!(
            started.elapsed() < Duration::from_millis(10_500),
            "an update after an idle period must not wait out the grown backoff, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_returns_immediately_without_providers() {
        let mut manager = DiscoveryManager::new();
        let sink = Recorder::new(1);

        manager.run(&sink).await;

        assert!(sink.updates.borrow().is_empty());
    }
}
