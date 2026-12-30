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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::ops::ControlFlow;
use std::pin::Pin;
use std::time::Duration;

use futures_util::stream::{self, SelectAll};
use futures_util::{Stream, StreamExt};
use tokio::time::Instant;

use super::provider::{PlannedProvider, ProviderConfig, plan_providers};
use super::{ApplyConfigError, Discoverer, DiscoveryConfigs, DiscoveryError, TargetGroup};

/// Default delay between target set updates handed to a [`DiscoverySink`], matching the
/// `updatert` field of Prometheus `discovery.Manager`.
pub const DEFAULT_UPDATE_INTERVAL: Duration = Duration::from_secs(5);

/// Shortest delay between target set updates, matching `InitialInterval` of the backoff in
/// Prometheus `discovery.Manager.sender`.
const MIN_UPDATE_INTERVAL: Duration = Duration::from_millis(100);

/// Shortest interval a provider is polled at, see [`DiscoveryManager::add_provider`].
///
/// [`DiscoveryManager::run`] drives each provider with a `tokio::time::interval`, which panics on
/// a zero period, exactly like the `time.NewTicker(d.interval)` of `refresh.Discovery.Run` in Go.
/// Clamping here turns that panic into the shortest schedule the manager supports; a sub-100ms
/// poll of an API server or a resolver is pointless anyway, and a zero one would also let a
/// discoverer whose pass completes without yielding spin inside a single poll of `run`, starving
/// every other provider and the sink.
const MIN_REFRESH_INTERVAL: Duration = Duration::from_millis(100);

/// Longest interval the manager accepts, for both polling a provider and sending updates.
///
/// Tokio's timer tops out around 2.2 years, and adding a duration near [`Duration::MAX`] to an
/// `Instant` panics outright, so a `Duration::MAX` interval reaching `tokio::time::interval` or
/// `sleep_until` would take the process down. Nothing is polled once a year, so clamping is
/// indistinguishable from honoring such a value, and Go has no equivalent limit only because its
/// timers are plain `int64` nanoseconds.
const MAX_INTERVAL: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// The results of one provider's passes, never ending.
type Passes = Pin<Box<dyn Stream<Item = Result<Vec<TargetGroup>, DiscoveryError>> + Send>>;

/// A registered discovery mechanism and the scrape jobs it feeds, matching Prometheus `Provider`.
struct Provider {
    name: String,
    /// The config [`DiscoveryManager::apply_config`] built this provider from, or `None` for one
    /// registered with [`DiscoveryManager::add_provider`].
    config: Option<ProviderConfig>,
    subs: BTreeSet<String>,
    /// Owns the discoverer, its ticker, and the pass in flight. Kept here rather than in `run`, so
    /// that a `run` cancelled for a reload neither drops that pass nor restarts the schedule.
    passes: Passes,
}

/// Polls `discoverer` every `refresh_interval`, starting with an immediate pass.
fn passes(refresh_interval: Duration, discoverer: Box<dyn Discoverer + Send>) -> Passes {
    let period = clamp_refresh_interval(refresh_interval);
    Box::pin(stream::unfold(
        (None, discoverer),
        move |(ticker, mut discoverer)| async move {
            // Created on the first poll because Tokio's timer needs a running runtime.
            //
            // Ticks on a fixed schedule like the `time.Ticker` of `refresh.Discovery.Run`, rather
            // than sleeping after each pass, so the duration of a pass does not stretch the
            // interval. The first tick is immediate. `Skip` drops ticks a long pass ran through,
            // the way a Go ticker's one-slot channel does, instead of firing them back to back.
            let mut ticker = ticker.unwrap_or_else(|| {
                let mut ticker = tokio::time::interval(period);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                ticker
            });
            ticker.tick().await;
            let pass = discoverer.refresh().await;
            Some((pass, (Some(ticker), discoverer)))
        },
    ))
}

fn clamp_refresh_interval(interval: Duration) -> Duration {
    interval.clamp(MIN_REFRESH_INTERVAL, MAX_INTERVAL)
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
    /// here applies backpressure: providers keep refreshing while this future is pending, but their
    /// results accumulate into the next call instead of queueing up as separate ones. The target
    /// set passed in is therefore the one taken when the call started; updates that land while it
    /// runs are applied once it returns. Go gets the same effect without waiting: `Manager.sender`
    /// tries a non-blocking send on `syncCh` and, if the receiver is busy, retries with a fresh
    /// target set on its next backoff cycle.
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
/// except that [`run`](Self::run) drives every provider on one task through [`SelectAll`] rather
/// than a goroutine per provider, so it works on `!Send` runtimes and this crate spawns no tasks.
///
/// Providers come from service discovery configs through [`apply_config`](Self::apply_config), or
/// from any [`Discoverer`] through [`add_provider`](Self::add_provider).
///
/// # Threading
///
/// A registered [`Discoverer`] is `Send`, so a `DiscoveryManager` is `Send` too. The future
/// returned by [`run`](Self::run) borrows the sink and awaits
/// [`on_targets`](DiscoverySink::on_targets), so it is `Send` only when the sink is `Sync` and
/// `on_targets` returns a `Send` future. [`DiscoverySink`] deliberately requires neither, so a
/// sink holding `Rc`/`RefCell` state keeps that future `!Send`, and it must be driven by the task
/// that owns it or by a `tokio::task::LocalSet`. The `run_*` futures of
/// [`ScrapeManager`](crate::scrape::ScrapeManager) follow the same rule for their sinks.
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
    /// One entry per registered provider, in `providers` order. Prometheus keys the same state by
    /// `poolKey{setName, provider}`, but a provider reports the same groups to every scrape job it
    /// feeds, so one entry per provider stores each group once no matter how many jobs read it.
    /// Indexing by position also keeps two providers that share a name apart.
    ///
    /// Discoverers send only the sources they know about, so each entry is keyed by source to
    /// know which group an update replaces.
    targets: Vec<BTreeMap<String, TargetGroup>>,
    /// Deltas taken off each provider while [`DiscoverySink::on_targets`] borrows `targets`, in
    /// `providers` order and keyed by source like `targets`. An empty group is kept here as a
    /// removal tombstone until it is applied, but only for a source `targets` holds.
    ///
    /// Keyed by source rather than queued, so a stalled sink holds at most one group per source
    /// however many passes land meanwhile: a later group for a source replaces an earlier one,
    /// which is what applying both in order to `targets` would leave behind anyway. Sources that
    /// come and go during one call leave nothing behind, so this stays bounded by the live sources
    /// plus those in `targets`. Kept on the
    /// manager rather than in `run`, so a `run` cancelled mid-send loses no delta a discoverer
    /// has already accounted for; the next `run` applies them before anything else.
    staged: Vec<BTreeMap<String, TargetGroup>>,
    /// Whether `targets` holds changes the sink has not been handed yet. Kept on the manager and
    /// cleared only once [`DiscoverySink::on_targets`] returns, so a `run` that returns on
    /// [`ControlFlow::Break`] or is cancelled before a send completes sends them on the next
    /// `run`.
    pending: bool,
    /// Whether [`DiscoveryManager::apply_config`] asked for the full target set to be sent. Kept
    /// apart from `pending`, because a send that carries no new pass must not delay the next one.
    /// Cleared like `pending`.
    resend: bool,
    /// Counts the providers [`DiscoveryManager::apply_config`] has built, to number their names
    /// like `lastProvider` in Go.
    built_providers: usize,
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
            targets: Vec::new(),
            staged: Vec::new(),
            pending: false,
            resend: false,
            built_providers: 0,
            update_interval: DEFAULT_UPDATE_INTERVAL,
        }
    }

    /// Sets the longest delay between [`DiscoverySink::on_targets`] calls.
    ///
    /// Matches the `Updatert` option of Prometheus `discovery.Manager`. Values below 100ms are
    /// raised to 100ms, the shortest delay the Prometheus backoff can produce, and values above
    /// a year are lowered to a year, past which Tokio's timer cannot represent the deadline.
    #[must_use]
    pub fn with_update_interval(mut self, interval: Duration) -> Self {
        self.update_interval = interval.clamp(MIN_UPDATE_INTERVAL, MAX_INTERVAL);
        self
    }

    /// Registers `discoverer` under `name`, feeding every scrape job in `scrape_jobs`.
    ///
    /// `name` labels the provider in [`DiscoverySink::on_refresh_error`]; two providers feeding
    /// the same job may share it, and their sources stay separate. `refresh_interval` is how
    /// often the discoverer is polled, matching the `Interval` that Prometheus passes to
    /// `refresh.NewDiscovery`. Mechanisms whose configuration carries one (such as
    /// [`DnsSdConfig::refresh_interval`](super::DnsSdConfig::refresh_interval)) should pass that
    /// value; Kubernetes has none in Prometheus because it watches instead of polling, so the
    /// caller chooses. Values below 100ms, including zero, are raised to 100ms, and values above
    /// a year are lowered to a year: `tokio::time::interval` panics on a zero period, exactly as
    /// `time.NewTicker(0)` does in Go, and on a period no `Instant` can be advanced by.
    ///
    /// An empty `scrape_jobs` registers nothing: nothing would read what the discoverer reports,
    /// so polling it would only burn requests. Prometheus skips the same case with the
    /// `len(prov.newSubs) == 0` check in
    /// [`Manager.ApplyConfig`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager.go#L248-L276),
    /// which cancels a provider no scrape job subscribes to.
    pub fn add_provider(
        &mut self,
        name: impl Into<String>,
        scrape_jobs: impl IntoIterator<Item = impl Into<String>>,
        refresh_interval: Duration,
        discoverer: Box<dyn Discoverer + Send>,
    ) {
        let subs: BTreeSet<String> = scrape_jobs.into_iter().map(Into::into).collect();
        if subs.is_empty() {
            return;
        }
        self.push_provider(Provider {
            name: name.into(),
            config: None,
            subs,
            passes: passes(refresh_interval, discoverer),
        });
    }

    fn push_provider(&mut self, provider: Provider) {
        self.providers.push(provider);
        self.targets.push(BTreeMap::new());
        self.staged.push(BTreeMap::new());
    }

    /// Reconciles the providers with the service discovery configs of `jobs`, given as pairs of
    /// a unique job name and its configs.
    ///
    /// Mirrors Prometheus [`Manager.ApplyConfig`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager.go#L234-L335):
    ///
    /// - Equal configs share one provider, within `jobs` and with the providers already running.
    ///   A provider whose config is still in use keeps its discoverer, targets, and refresh
    ///   schedule, even if the jobs it feeds change, so it sends no extra request.
    /// - A provider whose config is gone is dropped along with its targets.
    /// - A new config gets a new provider named `<mechanism>/<n>`, which refreshes as soon as
    ///   [`run`](Self::run) is called. Until its first pass succeeds, its jobs have none of its
    ///   targets, also when it replaces a provider that did.
    /// - A job without any discovery config is reported with no targets.
    /// - The next `run` sends the full target set even if nothing changed. Jobs that are gone are
    ///   left out of it.
    ///
    /// `static_configs` are reported once, `dns_sd_configs` are polled at their
    /// `refresh_interval`, and `kubernetes_sd_configs` with `role: pod` every 30s. Providers
    /// registered with [`add_provider`](Self::add_provider) have no config to compare, so they are
    /// left as they are.
    ///
    /// To reload a running manager, drop the future of `run`, apply the config, and call `run`
    /// again, as below. `run` keeps all of its state on the manager, so discovery loses nothing.
    /// Each `run` waits 100ms before its first update, so reloads closer together than that send
    /// nothing until they stop.
    ///
    /// # Scrape jobs
    ///
    /// This reconciles discovery only. With a [`TargetRouter`](crate::scrape::TargetRouter), a job
    /// that is gone keeps scraping its last targets, because the router does not touch a job left
    /// out of an update. Until the scrape side has a reload too
    /// ([#121](https://github.com/prometheus/scrape.rs/issues/121)), do both of these before
    /// calling `run` again, treating a renamed job as one removed and one added:
    ///
    /// - Stop each removed job with [`ScrapeControl::shutdown`](crate::scrape::ScrapeControl::shutdown).
    /// - Register each added job with [`TargetRouter::add_job`](crate::scrape::TargetRouter::add_job)
    ///   and run its [`ScrapeManager`](crate::scrape::ScrapeManager).
    ///
    /// # TLS files
    ///
    /// [`KubernetesPodDiscovery`](super::KubernetesPodDiscovery) reads `ca_file`, `cert_file`,
    /// `key_file`, and the in-cluster CA once, when it builds its HTTP client. A provider that is
    /// kept keeps that client, so a reload does not pick up new contents of these files unless
    /// the discovery config changes too.
    ///
    /// # Errors
    ///
    /// Returns [`ApplyConfigError`] if a job uses a mechanism this crate cannot run yet, or a new
    /// provider cannot be built. The manager is then unchanged and can keep running on its
    /// previous config.
    ///
    /// The settings of an in-cluster Kubernetes provider are not checked here. If they are missing
    /// or invalid when it starts, this returns `Ok`, and each pass reports the error to
    /// [`DiscoverySink::on_refresh_error`] until they are fixed.
    ///
    /// # Panics
    ///
    /// Panics if a new provider needs an HTTP client, the `rustls-aws-lc-rs` feature is disabled
    /// (and nothing else enables `reqwest/rustls`), and no process-wide
    /// `rustls::crypto::CryptoProvider` has been installed. An in-cluster Kubernetes provider
    /// builds its client during a pass, so there [`run`](Self::run) panics instead.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # use prometheus_scrape_manager::config::ScrapeConfig;
    /// # use prometheus_scrape_manager::discovery::{DiscoveryManager, DiscoverySink};
    /// # async fn run(
    /// #     mut reloads: tokio::sync::mpsc::Receiver<Vec<ScrapeConfig>>,
    /// #     sink: impl DiscoverySink,
    /// # ) {
    /// let mut manager = DiscoveryManager::new();
    /// loop {
    ///     tokio::select! {
    ///         // `run` returns while the config has no jobs, or when the sink returns `Break`.
    ///         // This waits for the next reload in both cases.
    ///         () = async {
    ///             manager.run(&sink).await;
    ///             std::future::pending::<()>().await;
    ///         } => {}
    ///         reload = reloads.recv() => {
    ///             let Some(scrape_configs) = reload else { return };
    ///             let jobs = scrape_configs
    ///                 .iter()
    ///                 .map(|c| (c.job_name.as_str(), &c.service_discovery_configs));
    ///             if let Err(err) = manager.apply_config(jobs) {
    ///                 eprintln!("keeping the previous config: {err}");
    ///             }
    ///         }
    ///     }
    /// }
    /// # }
    /// ```
    pub fn apply_config<'a>(
        &mut self,
        jobs: impl IntoIterator<Item = (&'a str, &'a DiscoveryConfigs)>,
    ) -> Result<(), ApplyConfigError> {
        let planned = plan_providers(jobs)?;

        let running: HashMap<&ProviderConfig, usize> = self
            .providers
            .iter()
            .enumerate()
            .filter_map(|(idx, provider)| Some((provider.config.as_ref()?, idx)))
            .collect();
        let mut new_subs = vec![BTreeSet::new(); self.providers.len()];
        let mut new_providers = Vec::new();
        for PlannedProvider { config, jobs } in planned {
            if let Some(&idx) = running.get(&config) {
                new_subs[idx] = jobs.into_iter().collect();
                continue;
            }
            let (refresh_interval, discoverer) =
                config
                    .build()
                    .map_err(|source| ApplyConfigError::Provider {
                        job: jobs[0].clone(),
                        source,
                    })?;
            let number = self.built_providers + new_providers.len();
            new_providers.push(Provider {
                name: format!("{}/{number}", config.mechanism()),
                config: Some(config),
                subs: jobs.into_iter().collect(),
                passes: passes(refresh_interval, discoverer),
            });
        }

        // Nothing below fails, so an error above leaves the manager as it was.
        for (provider, subs) in self.providers.iter_mut().zip(new_subs) {
            if provider.config.is_some() {
                provider.subs = subs;
            }
        }
        self.built_providers += new_providers.len();
        for provider in new_providers {
            self.push_provider(provider);
        }
        // Checked before dropping unused providers, so removing the last job is sent too. Go does
        // the same with its `len(m.providers) > 0` check.
        self.resend |= !self.providers.is_empty();

        let used: Vec<bool> = self.providers.iter().map(|p| !p.subs.is_empty()).collect();
        retain_used(&mut self.providers, &used);
        retain_used(&mut self.targets, &used);
        retain_used(&mut self.staged, &used);
        Ok(())
    }

    /// Polls every registered provider on its own interval and hands merged target sets to `sink`.
    ///
    /// A new provider refreshes immediately, then on a fixed `refresh_interval` schedule, matching
    /// the `time.Ticker` in Prometheus `refresh.Discovery.Run`: the next pass is due one interval
    /// after the previous one *started*, so a slow pass does not push the following ones back.
    /// Ticks missed by a pass that overran its interval are skipped rather than fired back to
    /// back, matching a Go ticker's one-slot channel. A failed pass goes to
    /// [`DiscoverySink::on_refresh_error`] and keeps that provider's previous targets. Providers
    /// keep being polled while [`DiscoverySink::on_targets`] is pending; what they report in the
    /// meantime is merged as soon as the call returns and goes out with the next one.
    ///
    /// Returns when `sink` returns [`ControlFlow::Break`], or once no providers are registered and
    /// the sink has been handed the removal of the last ones.
    ///
    /// Every pass taken off a provider is kept in the manager's state, so returning or cancelling
    /// mid-run drops no delta a discoverer has already accounted for. Calling `run` again resumes
    /// from the target sets built so far, and sends any change the sink has not been handed yet as
    /// soon as a fresh one would. It also resumes each provider's schedule and a pass that was in
    /// flight, rather than refreshing again.
    ///
    /// # Runtime
    ///
    /// Every `run` must use the same Tokio runtime, because providers keep their timers and any
    /// refresh in progress between calls. If the earlier runtime was shut down, Tokio panics; if it
    /// is no longer being driven, providers stop refreshing.
    ///
    /// # Panics
    ///
    /// Panics if an earlier `run` used a runtime that has since been shut down, or if an in-cluster
    /// Kubernetes provider builds its HTTP client without a crypto provider, as described in
    /// [`apply_config`](Self::apply_config).
    pub async fn run<S: DiscoverySink>(&mut self, sink: &S) {
        let Self {
            providers,
            targets,
            staged,
            pending,
            resend,
            built_providers: _,
            update_interval,
        } = self;
        let update_interval = *update_interval;

        if providers.is_empty() && !*resend {
            return;
        }

        // A previous `run` cancelled while the sink was working left these behind.
        *pending |= apply_staged(targets, staged);

        // Cloned up front so the merge below can read them while the driver streams hold a
        // mutable borrow of each provider for the whole run.
        let names: Vec<String> = providers.iter().map(|p| p.name.clone()).collect();
        let subs: Vec<BTreeSet<String>> = providers.iter().map(|p| p.subs.clone()).collect();

        // One never-ending stream per provider, each yielding the result of one pass. A stream
        // rather than a channel so a pass that has completed is merged into `targets`, or into
        // `staged` while the sink holds `targets`, the moment the loop below takes it out:
        // nothing sits in a local queue that returning or cancelling `run` would discard, even
        // though the discoverer has already advanced its own state
        // (`KubernetesPodDiscovery::last_sources`) to match.
        let mut drivers: SelectAll<_> = providers
            .iter_mut()
            .enumerate()
            .map(|(idx, provider)| (&mut provider.passes).map(move |pass| (idx, pass)))
            .collect();

        let mut backoff = Backoff::new(update_interval);
        let mut last_sent: Option<Instant> = None;
        let mut next_send = Instant::now() + backoff.next_delay();

        loop {
            let send_due = tokio::select! {
                // Biased with the timer first so busy providers cannot starve the send. Draining
                // `drivers` can use up Tokio's cooperative budget, which makes the timer report
                // `Pending` too even when it is overdue. Polled first, the timer gets a fresh
                // budget every time the task is polled. Passes are still merged as they finish
                // until the send is due; one that finishes later goes out with the next send.
                biased;
                () = tokio::time::sleep_until(next_send) => true,
                Some((idx, pass)) = drivers.next() => {
                    if let Some(groups) = take_groups(&names, sink, idx, pass) {
                        update_group(&mut targets[idx], groups);
                        *pending = true;
                    }
                    false
                }
            };
            if !send_due {
                continue;
            }

            if *pending || *resend {
                // Whether a pass landed while the sink worked. Local because the next `run` sets
                // `pending` from the groups staged by a `run` cancelled mid-send.
                let mut restaged = false;
                let flow = {
                    let merged = all_groups(&subs, targets);
                    let send = sink.on_targets(&merged);
                    tokio::pin!(send);
                    loop {
                        tokio::select! {
                            biased;
                            flow = &mut send => break flow,
                            // Keeps provider tickers running and in-flight API server or resolver
                            // requests being polled for as long as the sink takes, the way Go's
                            // provider goroutines keep running while the receiver is busy and
                            // `Manager.sender` retries its non-blocking send each cycle.
                            // Staged rather than merged: `targets` stays borrowed until the call
                            // returns.
                            Some((idx, pass)) = drivers.next() => {
                                if let Some(groups) = take_groups(&names, sink, idx, pass) {
                                    stage_groups(&mut staged[idx], &targets[idx], groups);
                                    restaged = true;
                                }
                            }
                        }
                    }
                };
                // A send made for a reload counts towards the throttle only if a pass was unsent
                // too. The providers it started have often not reported yet, and growing the
                // backoff here would hold their first targets back.
                if *pending {
                    last_sent = Some(Instant::now());
                }
                // Cleared only now that the sink has the target set, so a `run` cancelled
                // during the call above sends it again on the next `run`.
                *pending = restaged;
                *resend = false;
                apply_staged(targets, staged);
                if flow.is_break() || subs.is_empty() {
                    return;
                }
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

/// Keeps the items of `items`, one per provider, whose provider is still `used`.
fn retain_used<T>(items: &mut Vec<T>, used: &[bool]) {
    let mut used = used.iter();
    items.retain(|_| used.next() == Some(&true));
}

/// Returns the groups of one finished pass, reporting a failure to `sink` instead.
///
/// A failed pass yields nothing to merge: it keeps every target that provider reported before,
/// matching `refresh.Discovery.Run`, which logs and sends nothing. A successful pass counts as a
/// change even when it carries no groups, the way any update on a provider's channel sets
/// `triggerSend` in Prometheus `Manager.updater`.
fn take_groups<S: DiscoverySink>(
    names: &[String],
    sink: &S,
    idx: usize,
    pass: Result<Vec<TargetGroup>, DiscoveryError>,
) -> Option<Vec<TargetGroup>> {
    match pass {
        Ok(groups) => Some(groups),
        Err(err) => {
            sink.on_refresh_error(&names[idx], &err);
            None
        }
    }
}

/// Records one provider's delta for [`apply_staged`]. A later group for a source replaces an
/// earlier one, which leaves the same result as applying both in order with [`update_group`].
///
/// An empty group is kept as a removal tombstone only when `current`, the provider's entry in
/// `targets`, holds its source. Otherwise there is nothing to remove later, so the source is
/// dropped from `staged`: keeping it would grow `staged` by one tombstone for every short-lived
/// source, such as a Kubernetes Job pod, that came and went while the sink was stalled.
fn stage_groups(
    staged: &mut BTreeMap<String, TargetGroup>,
    current: &BTreeMap<String, TargetGroup>,
    groups: Vec<TargetGroup>,
) {
    for group in groups {
        if group.targets.is_empty() && !current.contains_key(&group.source) {
            staged.remove(&group.source);
        } else {
            staged.insert(group.source.clone(), group);
        }
    }
}

/// Applies and clears every provider's staged delta, returning whether there was any.
fn apply_staged(
    targets: &mut [BTreeMap<String, TargetGroup>],
    staged: &mut [BTreeMap<String, TargetGroup>],
) -> bool {
    let mut any = false;
    for (sources, delta) in targets.iter_mut().zip(staged.iter_mut()) {
        if delta.is_empty() {
            continue;
        }
        any = true;
        update_group(sources, std::mem::take(delta).into_values());
    }
    any
}

/// Applies one provider's delta to the sources it reported, matching Prometheus
/// `Manager.updateGroup`.
///
/// Takes the groups by value: a provider's state is stored once and read by every job it feeds,
/// so a group is moved in rather than cloned per job on every pass.
fn update_group(
    sources: &mut BTreeMap<String, TargetGroup>,
    groups: impl IntoIterator<Item = TargetGroup>,
) {
    for group in groups {
        if group.targets.is_empty() {
            // The group is empty, so drop the entry to avoid leaks. If it yielded targets before,
            // `all_groups` takes care of making consumers drop them.
            sources.remove(&group.source);
        } else {
            sources.insert(group.source.clone(), group);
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
    subs: &[BTreeSet<String>],
    targets: &'a [BTreeMap<String, TargetGroup>],
) -> BTreeMap<String, Vec<&'a TargetGroup>> {
    let mut merged: BTreeMap<String, Vec<&'a TargetGroup>> = BTreeMap::new();
    for (idx, provider_subs) in subs.iter().enumerate() {
        for sub in provider_subs {
            // Send empty lists for jobs without any targets to make sure consumers drop stale
            // targets. See https://github.com/prometheus/prometheus/issues/12858.
            let job = merged.entry(sub.clone()).or_default();
            job.extend(targets[idx].values());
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
    ///
    /// Saturating because `current * 3` overflows on a maximum near [`Duration::MAX`], and a
    /// delay that is about to be clamped to `max` anyway must not panic on the way there.
    fn next_delay(&mut self) -> Duration {
        let delay = self.current;
        self.current = self.current.saturating_add(self.current / 2).min(self.max);
        delay
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Borrow;
    use std::cell::RefCell;
    use std::sync::{Arc, Mutex};

    use futures_util::FutureExt;

    use super::*;
    use crate::discovery::{ADDRESS_LABEL, DnsSdConfig, RefreshFuture, StaticConfig};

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

    /// The per-provider source maps [`DiscoveryManager::add_provider`] pushes, one per provider.
    fn provider_state(providers: usize) -> Vec<BTreeMap<String, TargetGroup>> {
        vec![BTreeMap::new(); providers]
    }

    /// Every provider feeding the single scrape job `"job"`, as upstream `TestTargetUpdatesOrder`
    /// does.
    fn one_job(providers: usize) -> Vec<BTreeSet<String>> {
        vec![BTreeSet::from(["job".to_owned()]); providers]
    }

    /// Generic over the group type so it reads both the borrowed groups [`all_groups`] returns
    /// and the owned copies [`Recorder`] keeps.
    fn sources<G: Borrow<TargetGroup>>(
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

    /// The single address a job's `source` currently resolves to.
    fn address<G: Borrow<TargetGroup>>(
        merged: &BTreeMap<String, Vec<G>>,
        job: &str,
        source: &str,
    ) -> String {
        let group = merged[job]
            .iter()
            .map(Borrow::borrow)
            .find(|g| g.source == source)
            .unwrap_or_else(|| panic!("job {job} has no source {source}"));
        assert_eq!(group.targets.len(), 1, "expected one target in {source}");
        group.targets[0][ADDRESS_LABEL].clone()
    }

    /// Every address a job currently resolves to, sorted, for jobs where sources repeat.
    fn addresses(merged: &BTreeMap<String, Vec<TargetGroup>>, job: &str) -> Vec<String> {
        let mut out: Vec<String> = merged[job]
            .iter()
            .flat_map(|g| g.targets.iter().map(|t| t[ADDRESS_LABEL].clone()))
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
        let targets = provider_state(1);
        let merged = all_groups(&one_job(1), &targets);

        assert_eq!(merged.len(), 1, "job must be present even with no targets");
        assert!(merged["job"].is_empty());
    }

    /// Upstream `"Multiple TPs no updates"`.
    #[test]
    fn multiple_providers_no_updates_still_report_the_job() {
        let targets = provider_state(3);
        let merged = all_groups(&one_job(3), &targets);

        assert_eq!(merged.len(), 1);
        assert!(merged["job"].is_empty());
    }

    #[test]
    fn single_provider_empty_initials_reports_an_empty_job() {
        let mut targets = provider_state(1);
        update_group(&mut targets[0], vec![]);

        let merged = all_groups(&one_job(1), &targets);

        assert!(merged["job"].is_empty());
    }

    /// Upstream `"Multiple TPs empty initials"`.
    #[test]
    fn multiple_providers_empty_initials_report_an_empty_job() {
        let mut targets = provider_state(3);
        for provider in &mut targets {
            update_group(provider, vec![]);
        }

        let merged = all_groups(&one_job(3), &targets);

        assert_eq!(merged.len(), 1);
        assert!(merged["job"].is_empty());
    }

    #[test]
    fn multiple_providers_initials_merge_into_one_job() {
        let mut targets = provider_state(2);
        update_group(&mut targets[0], vec![group("tp1_g1", &["1"])]);
        update_group(&mut targets[1], vec![group("tp2_g1", &["2"])]);

        let merged = all_groups(&one_job(2), &targets);

        assert_eq!(sources(&merged, "job"), ["tp1_g1", "tp2_g1"]);
    }

    #[test]
    fn a_source_absent_from_an_update_keeps_its_targets() {
        let mut targets = provider_state(1);
        update_group(
            &mut targets[0],
            vec![group("g1", &["1"]), group("g2", &["2"])],
        );
        // Only g1 is refreshed; g2 is not mentioned.
        update_group(&mut targets[0], vec![group("g1", &["9"])]);

        let merged = all_groups(&one_job(1), &targets);

        assert_eq!(sources(&merged, "job"), ["g1", "g2"]);
        assert_eq!(address(&merged, "job", "g1"), "9");
    }

    #[test]
    fn initials_followed_by_empty_updates_remove_the_sources() {
        let mut targets = provider_state(1);
        update_group(
            &mut targets[0],
            vec![group("g1", &["1"]), group("g2", &["2"])],
        );
        update_group(&mut targets[0], vec![group("g1", &[]), group("g2", &[])]);

        let merged = all_groups(&one_job(1), &targets);

        assert!(
            merged["job"].is_empty(),
            "groups with no targets must drop their source, got {:?}",
            merged["job"]
        );
    }

    /// Upstream `"Single TP initials and new groups"`: one batch both replaces the targets of
    /// the sources it already reported and adds a new one.
    #[test]
    fn a_single_batch_updates_existing_sources_and_adds_new_ones() {
        let mut targets = provider_state(1);
        update_group(
            &mut targets[0],
            vec![group("tp1_g1", &["1"]), group("tp1_g2", &["2"])],
        );
        update_group(
            &mut targets[0],
            vec![
                group("tp1_g1", &["3"]),
                group("tp1_g2", &["4"]),
                group("tp1_g3", &["1"]),
            ],
        );

        let merged = all_groups(&one_job(1), &targets);

        assert_eq!(sources(&merged, "job"), ["tp1_g1", "tp1_g2", "tp1_g3"]);
        assert_eq!(address(&merged, "job", "tp1_g1"), "3");
        assert_eq!(address(&merged, "job", "tp1_g2"), "4");
        assert_eq!(address(&merged, "job", "tp1_g3"), "1");
    }

    /// Upstream `"Multiple TPs initials and new groups"`: each provider's later batch adds
    /// sources without disturbing the other provider's, and the merge is cumulative.
    #[test]
    fn batches_from_two_providers_accumulate_independently() {
        let mut targets = provider_state(2);
        let subs = one_job(2);

        update_group(
            &mut targets[0],
            vec![group("tp1_g1", &["1"]), group("tp1_g2", &["2"])],
        );
        assert_eq!(
            sources(&all_groups(&subs, &targets), "job"),
            ["tp1_g1", "tp1_g2"]
        );

        update_group(
            &mut targets[1],
            vec![group("tp2_g1", &["5"]), group("tp2_g2", &["6"])],
        );
        assert_eq!(
            sources(&all_groups(&subs, &targets), "job"),
            ["tp1_g1", "tp1_g2", "tp2_g1", "tp2_g2"]
        );

        update_group(
            &mut targets[1],
            vec![group("tp2_g3", &["7"]), group("tp2_g4", &["8"])],
        );
        update_group(
            &mut targets[0],
            vec![group("tp1_g3", &["3"]), group("tp1_g4", &["4"])],
        );

        let merged = all_groups(&subs, &targets);
        assert_eq!(
            sources(&merged, "job"),
            [
                "tp1_g1", "tp1_g2", "tp1_g3", "tp1_g4", "tp2_g1", "tp2_g2", "tp2_g3", "tp2_g4"
            ]
        );
    }

    /// Upstream `"One TP initials arrive after other TP updates."`: a provider whose first batch
    /// lands after another provider has already updated twice contributes its sources without
    /// resetting the other's.
    #[test]
    fn a_late_providers_initials_do_not_disturb_an_updated_provider() {
        let mut targets = provider_state(2);
        let subs = one_job(2);

        update_group(
            &mut targets[0],
            vec![group("tp1_g1", &["1"]), group("tp1_g2", &["2"])],
        );
        update_group(
            &mut targets[0],
            vec![group("tp1_g1", &["3"]), group("tp1_g2", &["4"])],
        );
        let merged = all_groups(&subs, &targets);
        assert_eq!(sources(&merged, "job"), ["tp1_g1", "tp1_g2"]);
        assert_eq!(address(&merged, "job", "tp1_g1"), "3");

        // tp2's initials arrive only now.
        update_group(
            &mut targets[1],
            vec![group("tp2_g1", &["5"]), group("tp2_g2", &["6"])],
        );
        let merged = all_groups(&subs, &targets);
        assert_eq!(
            sources(&merged, "job"),
            ["tp1_g1", "tp1_g2", "tp2_g1", "tp2_g2"]
        );
        assert_eq!(address(&merged, "job", "tp1_g1"), "3");
        assert_eq!(address(&merged, "job", "tp2_g1"), "5");

        update_group(
            &mut targets[1],
            vec![group("tp2_g1", &["7"]), group("tp2_g2", &["8"])],
        );
        let merged = all_groups(&subs, &targets);
        assert_eq!(address(&merged, "job", "tp1_g1"), "3");
        assert_eq!(address(&merged, "job", "tp2_g1"), "7");
    }

    /// Upstream `"Single TP empty update in between"`.
    #[test]
    fn empty_update_in_between_removes_then_readds() {
        let mut targets = provider_state(1);
        let subs = one_job(1);

        update_group(&mut targets[0], vec![group("g1", &["1"])]);
        update_group(&mut targets[0], vec![group("g1", &[])]);
        assert!(
            all_groups(&subs, &targets)["job"].is_empty(),
            "the empty update in between must drop the source while it lasts"
        );

        update_group(&mut targets[0], vec![group("g1", &["3"])]);

        let merged = all_groups(&subs, &targets);
        assert_eq!(sources(&merged, "job"), ["g1"]);
        assert_eq!(address(&merged, "job", "g1"), "3");
    }

    #[test]
    fn one_provider_feeding_two_jobs_reports_both() {
        let mut targets = provider_state(1);
        let subs = vec![BTreeSet::from(["job_a".to_owned(), "job_b".to_owned()])];
        update_group(&mut targets[0], vec![group("g1", &["1"])]);

        let merged = all_groups(&subs, &targets);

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

        let mut targets = provider_state(2);
        update_group(&mut targets[0], big);
        update_group(&mut targets[1], vec![group("small_g", &["1"])]);

        let merged = all_groups(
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
    fn intervals_are_clamped_into_the_range_the_timer_supports() {
        let mut manager = DiscoveryManager::new()
            .with_update_interval(Duration::ZERO)
            .with_update_interval(Duration::MAX);
        assert_eq!(
            manager.update_interval, MAX_INTERVAL,
            "an update interval past the timer's range must be clamped, not passed through"
        );
        manager = manager.with_update_interval(Duration::ZERO);
        assert_eq!(manager.update_interval, MIN_UPDATE_INTERVAL);

        assert_eq!(clamp_refresh_interval(Duration::ZERO), MIN_REFRESH_INTERVAL);
        assert_eq!(clamp_refresh_interval(Duration::MAX), MAX_INTERVAL);
        assert_eq!(
            clamp_refresh_interval(Duration::from_secs(30)),
            Duration::from_secs(30),
            "an interval inside the range must be left alone"
        );
    }

    /// `tokio::time::interval` panics on a zero period, so `run` must never see one. Driving the
    /// loop, rather than only reading the clamped field, is what covers that.
    #[tokio::test(start_paused = true)]
    async fn run_drives_a_sub_minimum_refresh_interval_without_panicking() {
        let mut manager = DiscoveryManager::new().with_update_interval(Duration::ZERO);
        manager.add_provider(
            "zero",
            ["job"],
            Duration::ZERO,
            Scripted::new(vec![Ok(vec![group("g1", &["1"])])]),
        );
        manager.add_provider(
            "sub_minimum",
            ["job"],
            Duration::from_millis(1),
            Scripted::new(vec![Ok(vec![group("g2", &["2"])])]),
        );

        let sink = Recorder::new(1);
        manager.run(&sink).await;

        assert_eq!(sources(&sink.updates.borrow()[0], "job"), ["g1", "g2"]);
    }

    #[test]
    fn a_provider_without_scrape_jobs_is_not_registered() {
        let mut manager = DiscoveryManager::new();
        manager.add_provider(
            "orphan",
            Vec::<String>::new(),
            Duration::from_secs(30),
            Scripted::new(vec![Ok(vec![group("g1", &["1"])])]),
        );

        assert!(
            manager.providers.is_empty(),
            "a provider no scrape job subscribes to must not be polled"
        );
        assert!(manager.targets.is_empty());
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

    /// Growing the delay must saturate rather than overflow on a maximum no caller can reach
    /// through [`DiscoveryManager::with_update_interval`] but that `Backoff` still accepts.
    #[test]
    fn backoff_saturates_instead_of_overflowing() {
        let mut backoff = Backoff::new(Duration::MAX);
        for _ in 0..200 {
            backoff.next_delay();
        }
        assert_eq!(backoff.next_delay(), Duration::MAX);
    }

    /// A sink that records updates, used by the `run` tests below.
    struct Recorder {
        stop_after: usize,
        /// How long each `on_targets` call takes, simulating a consumer that is slow to apply.
        delay: Duration,
        updates: RefCell<Vec<BTreeMap<String, Vec<TargetGroup>>>>,
        /// When each `on_targets` call started.
        times: RefCell<Vec<Instant>>,
        errors: RefCell<Vec<String>>,
    }

    impl Recorder {
        fn new(stop_after: usize) -> Self {
            Self::slow(stop_after, Duration::ZERO)
        }

        fn slow(stop_after: usize, delay: Duration) -> Self {
            Self {
                stop_after,
                delay,
                updates: RefCell::new(Vec::new()),
                times: RefCell::new(Vec::new()),
                errors: RefCell::new(Vec::new()),
            }
        }

        /// Delay between consecutive `on_targets` calls.
        fn gaps(&self) -> Vec<Duration> {
            self.times
                .borrow()
                .windows(2)
                .map(|w| w[1] - w[0])
                .collect()
        }
    }

    impl DiscoverySink for Recorder {
        async fn on_targets(
            &self,
            targets: &BTreeMap<String, Vec<&TargetGroup>>,
        ) -> ControlFlow<()> {
            self.updates.borrow_mut().push(owned(targets));
            self.times.borrow_mut().push(Instant::now());
            if !self.delay.is_zero() {
                tokio::time::sleep(self.delay).await;
            }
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
        /// How long each pass takes to resolve, standing in for API server latency.
        pass_durations: Vec<Duration>,
        /// When each pass started, for asserting the polling schedule.
        starts: Arc<Mutex<Vec<Instant>>>,
    }

    impl Scripted {
        fn new(passes: Vec<Result<Vec<TargetGroup>, DiscoveryError>>) -> Box<Self> {
            Box::new(Self {
                passes,
                next: 0,
                pass_durations: Vec::new(),
                starts: Arc::new(Mutex::new(Vec::new())),
            })
        }

        /// A discoverer whose every pass takes `pass_duration`, with the log of pass start times
        /// it appends to.
        fn slow(
            passes: Vec<Result<Vec<TargetGroup>, DiscoveryError>>,
            pass_duration: Duration,
        ) -> (Box<Self>, Arc<Mutex<Vec<Instant>>>) {
            let durations = vec![pass_duration; passes.len()];
            Self::with_durations(passes, durations)
        }

        /// A discoverer whose passes take a different time each, for overrun schedules.
        fn with_durations(
            passes: Vec<Result<Vec<TargetGroup>, DiscoveryError>>,
            pass_durations: Vec<Duration>,
        ) -> (Box<Self>, Arc<Mutex<Vec<Instant>>>) {
            let mut scripted = Self::new(passes);
            scripted.pass_durations = pass_durations;
            let starts = Arc::clone(&scripted.starts);
            (scripted, starts)
        }

        /// `count` passes, each reporting one group whose address counts up, for driving a burst
        /// of updates.
        fn counting(count: usize) -> Box<Self> {
            Self::new(
                (0..count)
                    .map(|i| Ok(vec![group("g1", &[&i.to_string()])]))
                    .collect(),
            )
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
            let pass_duration = self
                .pass_durations
                .get(self.next)
                .copied()
                .unwrap_or_default();
            self.next += 1;
            self.starts.lock().unwrap().push(Instant::now());
            Box::pin(async move {
                if !pass_duration.is_zero() {
                    tokio::time::sleep(pass_duration).await;
                }
                pass
            })
        }
    }

    /// Elapsed time of each entry in a [`Scripted::slow`] log, relative to `started`.
    fn offsets(starts: &Arc<Mutex<Vec<Instant>>>, started: Instant) -> Vec<Duration> {
        starts
            .lock()
            .unwrap()
            .iter()
            .map(|t| *t - started)
            .collect()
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

    /// Negative control for the `last_sent.is_none()` half of the reset condition: until the
    /// first update is sent, every wakeup must restart the backoff, or a provider whose first
    /// pass takes longer than the update interval hands its targets to a sink that has already
    /// backed off to the 5s maximum.
    #[tokio::test(start_paused = true)]
    async fn run_reports_a_slow_first_pass_as_soon_as_it_lands() {
        let mut manager = DiscoveryManager::new();
        let (slow, starts) =
            Scripted::slow(vec![Ok(vec![group("g1", &["1"])])], Duration::from_secs(6));
        manager.add_provider("tp1", ["job"], Duration::from_secs(60), slow);

        let sink = Recorder::new(1);
        let started = Instant::now();
        manager.run(&sink).await;

        assert_eq!(offsets(&starts, started), [Duration::ZERO]);
        assert_eq!(sources(&sink.updates.borrow()[0], "job"), ["g1"]);
        assert!(
            started.elapsed() < Duration::from_millis(6_200),
            "the first update must follow the pass that produced it, took {:?}",
            started.elapsed()
        );
    }

    /// Negative control for the backoff growth: a provider updating every 100ms must make the
    /// sink's calls spread out, instead of one call per update forever.
    #[tokio::test(start_paused = true)]
    async fn run_backs_off_under_a_burst_of_updates() {
        let mut manager = DiscoveryManager::new();
        manager.add_provider(
            "tp1",
            ["job"],
            Duration::from_millis(100),
            Scripted::counting(100),
        );

        let sink = Recorder::new(6);
        manager.run(&sink).await;

        let gaps = sink.gaps();
        assert_eq!(gaps.len(), 5);
        assert!(
            gaps.windows(2).all(|w| w[1] > w[0]),
            "every send under a continuous burst must wait longer than the last, got {gaps:?}"
        );
        assert!(
            *gaps.last().unwrap() >= Duration::from_millis(500),
            "the backoff must have grown well past its 100ms start, got {gaps:?}"
        );
    }

    /// Negative control for ticking on a fixed schedule: sleeping for the interval *after* each
    /// pass instead would push every start back by the duration of the pass before it.
    #[tokio::test(start_paused = true)]
    async fn passes_start_on_a_fixed_schedule_regardless_of_their_duration() {
        let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
        let (slow, starts) = Scripted::slow(
            vec![
                Ok(vec![group("g1", &["1"])]),
                Ok(vec![group("g1", &["2"])]),
                Ok(vec![group("g1", &["3"])]),
            ],
            Duration::from_millis(300),
        );
        manager.add_provider("tp1", ["job"], Duration::from_millis(500), slow);

        let sink = Recorder::new(3);
        let started = Instant::now();
        manager.run(&sink).await;

        assert_eq!(
            offsets(&starts, started),
            [
                Duration::ZERO,
                Duration::from_millis(500),
                Duration::from_millis(1000)
            ],
            "a 300ms pass on a 500ms interval must not shift the following passes"
        );
        assert_eq!(address(&sink.updates.borrow()[2], "job", "g1"), "3");
    }

    /// Negative control for `MissedTickBehavior::Skip`: a 1200ms first pass runs through the
    /// ticks at 500ms and 1000ms. Both behaviors release one tick as soon as the pass ends, at
    /// 1.2s, but `Skip` then realigns to the 500ms grid and holds the pass after it until 1.5s,
    /// while the default `Burst` still owes a tick and fires it the instant the 1.2s pass
    /// returns, starting two passes at 1.2s back to back.
    #[tokio::test(start_paused = true)]
    async fn ticks_a_long_pass_ran_through_are_skipped_not_fired_back_to_back() {
        let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
        let (slow, starts) = Scripted::with_durations(
            vec![
                Ok(vec![group("g1", &["1"])]),
                Ok(vec![group("g1", &["2"])]),
                Ok(vec![group("g1", &["3"])]),
                Ok(vec![group("g1", &["4"])]),
            ],
            vec![
                Duration::from_millis(1200),
                Duration::ZERO,
                Duration::ZERO,
                Duration::ZERO,
            ],
        );
        manager.add_provider("tp1", ["job"], Duration::from_millis(500), slow);

        // The schedule, not the number of updates, is what this asserts, so the run is stopped
        // by the clock rather than by the sink.
        let sink = Recorder::new(usize::MAX);
        let started = Instant::now();
        let _ = tokio::time::timeout(Duration::from_secs(3), manager.run(&sink)).await;

        assert_eq!(
            offsets(&starts, started),
            [
                Duration::ZERO,
                Duration::from_millis(1200),
                Duration::from_millis(1500),
                Duration::from_millis(2000)
            ],
            "the tick a long pass ran through must be dropped, not queued behind it"
        );
    }

    /// Ported from Prometheus `TestCoordinationWithReceiver`, case `"Receiver should get all
    /// updates even when the channel is blocked"`
    /// (<https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager_test.go#L1385>).
    ///
    /// Negative control for polling the providers while the sink runs: awaiting `on_targets`
    /// inside the main `select!` arm instead would freeze the provider's ticker, so its second
    /// pass would start when the sink returned at 600ms rather than on its own 400ms tick.
    #[tokio::test(start_paused = true)]
    async fn a_slow_sink_gets_every_update_without_stalling_the_providers() {
        let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
        let (provider, starts) = Scripted::slow(
            vec![
                Ok(vec![group("tg1", &["1"])]),
                Ok(vec![group("tg2", &["2"])]),
            ],
            Duration::ZERO,
        );
        manager.add_provider("mock1", ["job"], Duration::from_millis(400), provider);

        let sink = Recorder::slow(2, Duration::from_millis(500));
        let started = Instant::now();
        manager.run(&sink).await;

        assert_eq!(
            offsets(&starts, started),
            [Duration::ZERO, Duration::from_millis(400)],
            "a pass must start on its own tick even while the sink is still working"
        );
        let updates = sink.updates.borrow();
        assert_eq!(sources(&updates[0], "job"), ["tg1"]);
        assert_eq!(
            sources(&updates[1], "job"),
            ["tg1", "tg2"],
            "an update that landed while the sink was blocked must reach the next call"
        );
    }

    /// Ported from Prometheus `TestCoordinationWithReceiver`, case `"Receiver should get all
    /// updates even when one provider closes its channel"`: a provider that reports once and
    /// then falls silent keeps its targets, and a provider that has not reported yet still
    /// appears with an empty target set.
    #[tokio::test(start_paused = true)]
    async fn a_provider_that_falls_silent_keeps_its_targets() {
        let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
        manager.add_provider(
            "once1",
            ["once1"],
            Duration::from_secs(60),
            Scripted::new(vec![Ok(vec![group("tg1", &["1"])])]),
        );
        let (late, _) = Scripted::slow(
            vec![Ok(vec![group("tg2", &["2"])])],
            Duration::from_millis(200),
        );
        manager.add_provider("mock1", ["mock1"], Duration::from_secs(60), late);

        let sink = Recorder::new(2);
        manager.run(&sink).await;

        let updates = sink.updates.borrow();
        assert_eq!(sources(&updates[0], "once1"), ["tg1"]);
        assert!(
            updates[0]["mock1"].is_empty(),
            "a provider that has not reported yet must still appear, with no targets"
        );
        assert_eq!(sources(&updates[1], "once1"), ["tg1"]);
        assert_eq!(sources(&updates[1], "mock1"), ["tg2"]);
    }

    /// Two providers registered under the same name feed one job without their groups being
    /// merged, duplicated, or overwritten, and a removal one of them reports leaves the other's
    /// group for the same source alone: state is keyed by position, not by name.
    #[tokio::test(start_paused = true)]
    async fn two_providers_sharing_a_name_keep_their_sources_apart() {
        let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
        manager.add_provider(
            "shared",
            ["job"],
            Duration::from_millis(500),
            Scripted::new(vec![
                Ok(vec![group("a", &["1"])]),
                Ok(vec![group("a", &[])]),
            ]),
        );
        manager.add_provider(
            "shared",
            ["job"],
            Duration::from_secs(60),
            Scripted::new(vec![Ok(vec![group("b", &["2"]), group("a", &["3"])])]),
        );

        let sink = Recorder::new(2);
        manager.run(&sink).await;

        let updates = sink.updates.borrow();
        assert_eq!(
            sources(&updates[0], "job"),
            ["a", "a", "b"],
            "a shared name must not make one provider's sources shadow or duplicate the other's"
        );
        assert_eq!(addresses(&updates[0], "job"), ["1", "2", "3"]);
        assert_eq!(sources(&updates[1], "job"), ["a", "b"]);
        assert_eq!(
            addresses(&updates[1], "job"),
            ["2", "3"],
            "removing source a from one provider must keep the other provider's source a"
        );
    }

    /// Negative control for keeping `pending` on the manager: a pass that lands while the sink
    /// works on the update it then answers with `Break` must reach the sink on the next `run`,
    /// even though the provider never reports again. With a `pending` local to `run`, the second
    /// `run` would wait forever.
    #[tokio::test(start_paused = true)]
    async fn run_resumed_after_break_sends_changes_that_landed_during_the_last_call() {
        let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
        manager.add_provider(
            "tp1",
            ["job"],
            Duration::from_millis(200),
            Scripted::new(vec![
                Ok(vec![group("g1", &["1"])]),
                Ok(vec![group("g2", &["2"])]),
            ]),
        );

        // Sends g1 at 100ms and breaks at 600ms; g2 lands at 200ms, during the call.
        let first = Recorder::slow(1, Duration::from_millis(500));
        manager.run(&first).await;
        assert_eq!(sources(&first.updates.borrow()[0], "job"), ["g1"]);

        let second = Recorder::new(1);
        let resumed = Instant::now();
        tokio::time::timeout(Duration::from_secs(10), manager.run(&second))
            .await
            .expect("a change that landed during the call that broke must be sent on resume");
        assert_eq!(sources(&second.updates.borrow()[0], "job"), ["g1", "g2"]);
        assert!(
            resumed.elapsed() < DEFAULT_UPDATE_INTERVAL,
            "the resumed update must go out promptly, took {:?}",
            resumed.elapsed()
        );
    }

    /// Negative control for staging deltas on the manager: cancelling `run` while the sink is
    /// still working must keep a pass that landed during the call, because the discoverer has
    /// already accounted for it, and must still treat the interrupted target set as unsent.
    #[tokio::test(start_paused = true)]
    async fn run_cancelled_mid_send_keeps_passes_that_landed_during_the_call() {
        let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
        manager.add_provider(
            "tp1",
            ["job"],
            Duration::from_millis(200),
            Scripted::new(vec![
                Ok(vec![group("g1", &["1"]), group("g2", &["2"])]),
                Ok(vec![group("g1", &[]), group("g3", &["3"])]),
            ]),
        );

        // Sends at 100ms and stays inside the call until 10.1s; the second pass lands at 200ms
        // and `run` is cancelled at 300ms.
        let stalled = Recorder::slow(2, Duration::from_secs(10));
        let cancelled =
            tokio::time::timeout(Duration::from_millis(300), manager.run(&stalled)).await;
        assert!(cancelled.is_err(), "run must still be inside the sink call");
        assert_eq!(stalled.updates.borrow().len(), 1);

        let sink = Recorder::new(1);
        tokio::time::timeout(Duration::from_secs(10), manager.run(&sink))
            .await
            .expect("the interrupted target set must be sent on resume");
        assert_eq!(
            sources(&sink.updates.borrow()[0], "job"),
            ["g2", "g3"],
            "both the removal and the addition staged during the cancelled call must apply"
        );
    }

    /// Negative control for clearing `pending` only after `on_targets` returns. Nothing lands
    /// during the cancelled call, so no staged group can set `pending` again on resume; clearing
    /// it before the call would leave the second `run` waiting forever.
    #[tokio::test(start_paused = true)]
    async fn run_cancelled_mid_send_without_a_new_pass_resends_the_target_set() {
        let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
        manager.add_provider(
            "tp1",
            ["job"],
            Duration::from_millis(200),
            Scripted::new(vec![Ok(vec![group("g1", &["1"])])]),
        );

        // Sends at 100ms and is cancelled at 300ms, still inside the call.
        let stalled = Recorder::slow(2, Duration::from_secs(10));
        let cancelled =
            tokio::time::timeout(Duration::from_millis(300), manager.run(&stalled)).await;
        assert!(cancelled.is_err(), "run must still be inside the sink call");
        assert_eq!(stalled.updates.borrow().len(), 1);
        assert!(
            manager.staged[0].is_empty(),
            "no pass may land during the call"
        );

        let sink = Recorder::new(1);
        tokio::time::timeout(Duration::from_secs(10), manager.run(&sink))
            .await
            .expect("the interrupted target set must be sent on resume");
        assert_eq!(sources(&sink.updates.borrow()[0], "job"), ["g1"]);
    }

    /// Sources that appear and disappear while the sink is stalled must not leave a tombstone
    /// each, while the removal of a source the sink was already handed must be kept.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_sink_stages_no_tombstones_for_short_lived_sources() {
        const JOBS: usize = 50;

        let mut passes = vec![Ok(vec![group("old", &["1"])]), Ok(vec![group("old", &[])])];
        for i in 0..JOBS {
            passes.push(Ok(vec![group(&format!("job{i}"), &["2"])]));
            passes.push(Ok(vec![group(&format!("job{i}"), &[])]));
        }
        passes.push(Ok(vec![group("live", &["3"])]));
        let count = passes.len();

        let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
        // The first pass is sent at 100ms; every later one lands during the stalled call.
        manager.add_provider(
            "tp1",
            ["job"],
            Duration::from_millis(200),
            Scripted::new(passes),
        );

        let stalled = Recorder::slow(1, Duration::from_secs(3600));
        let cancelled = tokio::time::timeout(
            Duration::from_millis(200 * count as u64),
            manager.run(&stalled),
        )
        .await;
        assert!(cancelled.is_err(), "run must still be inside the sink call");

        let staged: Vec<&str> = manager.staged[0].keys().map(String::as_str).collect();
        assert_eq!(staged, ["live", "old"]);

        let sink = Recorder::new(1);
        manager.run(&sink).await;
        assert_eq!(sources(&sink.updates.borrow()[0], "job"), ["live"]);
    }

    /// A sink that never returns must not make the manager queue every pass a provider reports
    /// meanwhile: staging keeps one group per source.
    #[tokio::test(start_paused = true)]
    async fn a_stalled_sink_stages_one_group_per_source() {
        const PASSES: usize = 50;

        let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
        manager.add_provider(
            "tp1",
            ["job"],
            Duration::from_millis(100),
            Scripted::counting(PASSES),
        );

        // The first pass is sent at 100ms; every later one lands during the stalled call.
        let stalled = Recorder::slow(1, Duration::from_secs(3600));
        let cancelled = tokio::time::timeout(
            Duration::from_millis(100 * PASSES as u64 + 50),
            manager.run(&stalled),
        )
        .await;
        assert!(cancelled.is_err(), "run must still be inside the sink call");

        assert_eq!(manager.staged[0].len(), 1);
        assert_eq!(
            manager.staged[0]["g1"].targets[0][ADDRESS_LABEL],
            (PASSES - 1).to_string(),
            "the latest pass must win"
        );
    }

    /// A provider whose passes block the thread for `work` instead of awaiting, then stop after
    /// `left` passes.
    struct Blocking {
        work: Duration,
        left: usize,
    }

    impl Discoverer for Blocking {
        fn refresh(&mut self) -> RefreshFuture<'_> {
            if self.left == 0 {
                return Box::pin(std::future::pending());
            }
            self.left -= 1;
            // The first poll of `advance` moves the paused clock before it yields, so polling it
            // once passes time without giving control back to the runtime.
            let _ = tokio::time::advance(self.work).now_or_never();
            Box::pin(std::future::ready(Ok(vec![group("g", &["1"])])))
        }
    }

    /// Providers that always have a pass ready must not hold back a send that is due.
    ///
    /// One round of passes takes 400ms of blocking work against a 100ms refresh interval, so some
    /// provider is always due. There are more providers than the 128 operations Tokio lets a task
    /// do per poll, so draining them never leaves budget to poll the send timer after them.
    #[tokio::test(start_paused = true)]
    async fn busy_providers_do_not_starve_a_due_send() {
        const PROVIDERS: usize = 400;
        const ROUNDS: usize = 20;
        const WORK: Duration = Duration::from_millis(1);

        let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
        for i in 0..PROVIDERS {
            manager.add_provider(
                format!("p{i}"),
                ["job"],
                Duration::from_millis(100),
                Box::new(Blocking {
                    work: WORK,
                    left: ROUNDS,
                }),
            );
        }

        let sink = Recorder::new(1);
        let started = Instant::now();
        manager.run(&sink).await;

        // Due at 100ms. The slack covers the passes one poll can run before the timer is polled
        // again, far below the 8s all the scripted passes take.
        let sent_after = sink.times.borrow()[0] - started;
        assert!(
            sent_after < Duration::from_millis(500),
            "the send due at 100ms went out after {sent_after:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn run_returns_immediately_without_providers() {
        let mut manager = DiscoveryManager::new();
        let sink = Recorder::new(1);

        manager.run(&sink).await;

        assert!(sink.updates.borrow().is_empty());
    }

    /// Service discovery configs per job, in the shape [`DiscoveryManager::apply_config`] takes.
    fn apply(
        manager: &mut DiscoveryManager,
        jobs: &[(&str, &DiscoveryConfigs)],
    ) -> Result<(), ApplyConfigError> {
        manager.apply_config(jobs.iter().copied())
    }

    /// `static_configs` with one group per address, like `staticConfig` in the upstream tests.
    fn static_sd(addresses: &[&str]) -> DiscoveryConfigs {
        DiscoveryConfigs {
            static_configs: addresses
                .iter()
                .map(|a| StaticConfig {
                    targets: vec![(*a).to_owned()],
                    ..StaticConfig::default()
                })
                .collect(),
            ..DiscoveryConfigs::default()
        }
    }

    fn dns_config(name: &str) -> DnsSdConfig {
        DnsSdConfig {
            names: vec![name.to_owned()],
            record_type: "A".to_owned(),
            port: 9100,
            ..DnsSdConfig::default()
        }
    }

    fn dns_sd(name: &str) -> DiscoveryConfigs {
        DiscoveryConfigs {
            dns_sd_configs: vec![dns_config(name)],
            ..DiscoveryConfigs::default()
        }
    }

    /// Registers `discoverer` as the running provider of `dns_sd(name)`, so the tests below can
    /// script what it reports.
    fn add_dns_provider(
        manager: &mut DiscoveryManager,
        name: &str,
        jobs: &[&str],
        refresh_interval: Duration,
        discoverer: Box<dyn Discoverer + Send>,
    ) {
        manager.add_provider(name, jobs.iter().copied(), refresh_interval, discoverer);
        let provider = manager.providers.last_mut().expect("registered");
        provider.config = Some(ProviderConfig::Dns(dns_config(name)));
    }

    fn fast_manager() -> DiscoveryManager {
        DiscoveryManager::new().with_update_interval(Duration::from_millis(100))
    }

    fn provider_names(manager: &DiscoveryManager) -> Vec<&str> {
        manager.providers.iter().map(|p| p.name.as_str()).collect()
    }

    /// Runs `manager` until its next update and returns the addresses of each job in it.
    async fn next_update(manager: &mut DiscoveryManager) -> BTreeMap<String, Vec<String>> {
        let sink = Recorder::new(1);
        tokio::time::timeout(Duration::from_secs(1), manager.run(&sink))
            .await
            .expect("an update within a second");
        let updates = sink.updates.borrow();
        updates[0]
            .keys()
            .map(|job| (job.clone(), addresses(&updates[0], job)))
            .collect()
    }

    /// Runs `manager` until `sink` stops it, failing instead of hanging if it never does.
    async fn run_to_break(manager: &mut DiscoveryManager, sink: &Recorder) {
        tokio::time::timeout(Duration::from_secs(60), manager.run(sink))
            .await
            .expect("the sink must get all of its updates");
    }

    fn expected(jobs: &[(&str, &[&str])]) -> BTreeMap<String, Vec<String>> {
        jobs.iter()
            .map(|(job, addresses)| {
                (
                    (*job).to_owned(),
                    addresses.iter().map(|a| (*a).to_owned()).collect(),
                )
            })
            .collect()
    }

    /// Ported from Prometheus `TestTargetSetTargetGroupsPresentOnStartup`
    /// (<https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager_test.go#L791>).
    #[tokio::test(start_paused = true)]
    async fn apply_config_reports_static_targets_on_startup() {
        for update_interval in [Duration::from_millis(10), Duration::from_secs(100 * 3600)] {
            let mut manager = DiscoveryManager::new().with_update_interval(update_interval);
            apply(&mut manager, &[("prometheus", &static_sd(&["foo:9090"]))]).unwrap();

            let sink = Recorder::new(1);
            let early = tokio::time::timeout(Duration::from_millis(10), manager.run(&sink)).await;
            assert!(early.is_err(), "nothing is sent within 10ms");

            let started = Instant::now();
            assert_eq!(
                next_update(&mut manager).await,
                expected(&[("prometheus", &["foo:9090"])])
            );
            assert!(started.elapsed() <= Duration::from_millis(300));
        }
    }

    /// Ported from Prometheus `TestTargetSetTargetGroupsPresentOnConfigReload`
    /// (<https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager_test.go#L871>):
    /// reloading an unchanged config sends the full state again.
    #[tokio::test(start_paused = true)]
    async fn an_unchanged_config_keeps_its_provider_and_sends_the_full_state() {
        let mut manager = fast_manager();
        let config = static_sd(&["foo:9090"]);
        let want = expected(&[("prometheus", &["foo:9090"])]);
        for _ in 0..2 {
            apply(&mut manager, &[("prometheus", &config)]).unwrap();
            assert_eq!(next_update(&mut manager).await, want);
            assert_eq!(provider_names(&manager), ["static/0"]);
        }
    }

    /// Ported from Prometheus `TestTargetSetTargetGroupsPresentOnConfigRename`
    /// (<https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager_test.go#L908>).
    #[tokio::test(start_paused = true)]
    async fn a_renamed_job_keeps_its_provider_and_targets() {
        let mut manager = fast_manager();
        let config = static_sd(&["foo:9090"]);
        apply(&mut manager, &[("prometheus", &config)]).unwrap();
        next_update(&mut manager).await;

        apply(&mut manager, &[("prometheus2", &config)]).unwrap();
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[("prometheus2", &["foo:9090"])])
        );
        assert_eq!(provider_names(&manager), ["static/0"]);
    }

    /// Ported from Prometheus `TestTargetSetTargetGroupsPresentOnConfigDuplicateAndDeleteOriginal`
    /// (<https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager_test.go#L948>).
    #[tokio::test(start_paused = true)]
    async fn a_duplicated_job_keeps_the_targets_after_the_original_is_deleted() {
        let mut manager = fast_manager();
        let config = static_sd(&["foo:9090"]);
        apply(&mut manager, &[("prometheus", &config)]).unwrap();
        next_update(&mut manager).await;

        apply(
            &mut manager,
            &[("prometheus", &config), ("prometheus2", &config)],
        )
        .unwrap();
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[
                ("prometheus", &["foo:9090"]),
                ("prometheus2", &["foo:9090"])
            ])
        );

        apply(&mut manager, &[("prometheus2", &config)]).unwrap();
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[("prometheus2", &["foo:9090"])])
        );
        assert_eq!(provider_names(&manager), ["static/0"]);
    }

    /// Ported from Prometheus `TestTargetSetTargetGroupsPresentOnConfigChange`
    /// (<https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager_test.go#L991>).
    /// A discoverer that takes 200ms to report stands in for `lockStaticConfig`.
    #[tokio::test(start_paused = true)]
    async fn an_added_job_is_empty_until_its_provider_reports_and_leaves_when_removed() {
        let mut manager = fast_manager();
        let config = static_sd(&["foo:9090"]);
        apply(&mut manager, &[("prometheus", &config)]).unwrap();
        next_update(&mut manager).await;

        let (slow, _) = Scripted::slow(
            vec![Ok(vec![group("g", &["bar:9090"])])],
            Duration::from_millis(200),
        );
        add_dns_provider(
            &mut manager,
            "bar",
            &["prometheus2"],
            Duration::from_secs(60),
            slow,
        );
        let bar = dns_sd("bar");
        apply(
            &mut manager,
            &[("prometheus", &config), ("prometheus2", &bar)],
        )
        .unwrap();
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[("prometheus", &["foo:9090"]), ("prometheus2", &[])])
        );
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[
                ("prometheus", &["foo:9090"]),
                ("prometheus2", &["bar:9090"])
            ])
        );

        apply(&mut manager, &[("prometheus", &config)]).unwrap();
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[("prometheus", &["foo:9090"])])
        );
        assert_eq!(provider_names(&manager), ["static/0"]);
        assert_eq!(manager.targets.len(), 1);
        assert_eq!(manager.staged.len(), 1);
    }

    /// Ported from Prometheus `TestTargetSetRecreatesTargetGroupsOnConfigChange`
    /// (<https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager_test.go#L1059>).
    #[tokio::test(start_paused = true)]
    async fn a_changed_config_replaces_its_provider_and_targets() {
        let mut manager = fast_manager();
        let both = static_sd(&["foo:9090", "bar:9090"]);
        apply(&mut manager, &[("prometheus", &both)]).unwrap();
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[("prometheus", &["bar:9090", "foo:9090"])])
        );

        apply(&mut manager, &[("prometheus", &static_sd(&["foo:9090"]))]).unwrap();
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[("prometheus", &["foo:9090"])])
        );
        assert_eq!(provider_names(&manager), ["static/1"]);
    }

    /// Ported from Prometheus `TestTargetSetRecreatesEmptyStaticConfigs`
    /// (<https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager_test.go#L1140>).
    /// A job left without any discovery config is sent with no targets too.
    #[tokio::test(start_paused = true)]
    async fn a_job_that_loses_its_targets_or_its_discovery_is_sent_empty() {
        let no_targets = DiscoveryConfigs {
            static_configs: vec![StaticConfig::default()],
            ..DiscoveryConfigs::default()
        };
        for config in [no_targets, DiscoveryConfigs::default()] {
            let mut manager = fast_manager();
            apply(&mut manager, &[("prometheus", &static_sd(&["foo:9090"]))]).unwrap();
            next_update(&mut manager).await;

            apply(&mut manager, &[("prometheus", &config)]).unwrap();
            assert_eq!(
                next_update(&mut manager).await,
                expected(&[("prometheus", &[])])
            );
            assert_eq!(provider_names(&manager), ["static/1"]);
            assert!(manager.targets[0].is_empty());
        }
    }

    /// Ported from Prometheus `TestIdenticalConfigurationsAreCoalesced`
    /// (<https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager_test.go#L1182>).
    ///
    /// NOTE: `TestDiscovererConfigs` (#L1103) is skipped. It gives one job two `StaticConfig`s and
    /// expects two providers, but the `static_configs` of a job are always one provider here, as
    /// they are in Go for a config loaded from YAML.
    #[tokio::test(start_paused = true)]
    async fn jobs_with_equal_configs_share_one_provider() {
        let mut manager = fast_manager();
        let config = static_sd(&["foo:9090", "bar:9090", "baz:9090"]);
        apply(
            &mut manager,
            &[("prometheus", &config), ("prometheus2", &config)],
        )
        .unwrap();
        let all: &[&str] = &["bar:9090", "baz:9090", "foo:9090"];
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[("prometheus", all), ("prometheus2", all)])
        );
        assert_eq!(provider_names(&manager), ["static/0"]);
    }

    /// Negative control for keeping `Provider::passes` on the manager: with a ticker local to
    /// `run`, every reload would refresh the unchanged provider again.
    #[tokio::test(start_paused = true)]
    async fn reloads_do_not_disturb_the_schedule_of_an_unchanged_provider() {
        let mut manager = fast_manager();
        let (provider, starts) = Scripted::slow(
            (0..3)
                .map(|i| Ok(vec![group("g", &[&i.to_string()])]))
                .collect(),
            Duration::ZERO,
        );
        let started = Instant::now();
        add_dns_provider(
            &mut manager,
            "kept",
            &["job"],
            Duration::from_secs(10),
            provider,
        );

        let kept = dns_sd("kept");
        for i in 0..6 {
            // Renames the job and adds another one every time.
            let job = format!("job-{i}");
            let other = static_sd(&[&format!("{i}:1")]);
            apply(&mut manager, &[(&job, &kept), ("other", &other)]).unwrap();
            let sink = Recorder::new(usize::MAX);
            let _ = tokio::time::timeout(Duration::from_secs(4), manager.run(&sink)).await;
            assert!(!addresses(&sink.updates.borrow()[0], &job).is_empty());
        }
        assert_eq!(
            offsets(&starts, started),
            [0, 10, 20].map(Duration::from_secs)
        );
    }

    /// A reload while a pass is in flight must neither restart that pass nor lose its result.
    #[tokio::test(start_paused = true)]
    async fn a_reload_keeps_the_pass_in_flight() {
        let mut manager = fast_manager();
        let (provider, starts) = Scripted::slow(
            vec![Ok(vec![group("g", &["1"])])],
            Duration::from_millis(500),
        );
        let started = Instant::now();
        add_dns_provider(
            &mut manager,
            "slow",
            &["job"],
            Duration::from_secs(60),
            provider,
        );

        let sink = Recorder::new(usize::MAX);
        let _ = tokio::time::timeout(Duration::from_millis(300), manager.run(&sink)).await;
        assert!(sink.updates.borrow().is_empty());

        apply(&mut manager, &[("job", &dns_sd("slow"))]).unwrap();
        assert_eq!(next_update(&mut manager).await, expected(&[("job", &[])]));
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[("job", &["1"])])
        );
        assert_eq!(offsets(&starts, started), [Duration::ZERO]);
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    /// A discoverer reports only what changed since its last pass, so a reload must keep the
    /// deltas already taken from the providers that stay, and only those.
    #[tokio::test(start_paused = true)]
    async fn a_reload_during_a_send_keeps_the_staged_passes_of_the_providers_that_stay() {
        let mut manager = fast_manager();
        for name in ["gone", "kept"] {
            add_dns_provider(
                &mut manager,
                name,
                &[name],
                Duration::from_millis(200),
                Scripted::new(vec![
                    Ok(vec![
                        group("a", &[&format!("{name}-a")]),
                        group("b", &[&format!("{name}-b")]),
                    ]),
                    Ok(vec![group("a", &[]), group("c", &[&format!("{name}-c")])]),
                ]),
            );
        }
        // Sends at 100ms; the second passes land at 200ms, during that call.
        let stalled = Recorder::slow(1, Duration::from_secs(3600));
        let _ = tokio::time::timeout(Duration::from_millis(300), manager.run(&stalled)).await;
        assert!(manager.staged.iter().all(|s| s.len() == 2));

        apply(&mut manager, &[("kept", &dns_sd("kept"))]).unwrap();
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[("kept", &["kept-b", "kept-c"])])
        );
    }

    /// The first real targets must not wait longer because `apply_config` already sent the job
    /// empty: that send must not grow the backoff. Covers the first config and a reload that adds
    /// a slow provider.
    #[tokio::test(start_paused = true)]
    async fn a_slow_first_pass_after_apply_config_is_sent_as_soon_as_it_lands() {
        for pass_ms in [500, 1_000, 3_300, 4_950, 7_500] {
            let pass_duration = Duration::from_millis(pass_ms);
            let mut manager = DiscoveryManager::new();
            let kept = static_sd(&["foo:9090"]);
            for jobs in [&["slow-0"][..], &["kept", "slow-1"]] {
                if jobs.contains(&"kept") {
                    apply(&mut manager, &[("kept", &kept)]).unwrap();
                    next_update(&mut manager).await;
                }
                let slow_job = *jobs.last().unwrap();
                let (slow, _) =
                    Scripted::slow(vec![Ok(vec![group("g", &["bar:9090"])])], pass_duration);
                add_dns_provider(
                    &mut manager,
                    slow_job,
                    &[slow_job],
                    Duration::from_secs(60),
                    slow,
                );
                let slow_sd = dns_sd(slow_job);
                let config: Vec<_> = jobs
                    .iter()
                    .map(|job| (*job, if *job == "kept" { &kept } else { &slow_sd }))
                    .collect();
                apply(&mut manager, &config).unwrap();

                let sink = Recorder::new(2);
                let started = Instant::now();
                run_to_break(&mut manager, &sink).await;
                let updates = sink.updates.borrow();
                assert!(updates[0][slow_job].is_empty());
                assert_eq!(addresses(&updates[1], slow_job), ["bar:9090"]);
                let late = started.elapsed() - pass_duration;
                assert!(
                    late <= Duration::from_millis(200),
                    "{jobs:?}: a pass of {pass_duration:?} was sent {late:?} after it landed"
                );
            }
        }
    }

    /// Only the send that carries nothing but a reload is left out of the throttle: every later
    /// one counts, also when a provider updates all the time.
    #[tokio::test(start_paused = true)]
    async fn a_busy_provider_is_throttled_after_apply_config() {
        let mut manager = DiscoveryManager::new();
        let passes = (0..100)
            .map(|i| Ok(vec![group("g", &[&i.to_string()])]))
            .collect();
        let mut durations = vec![Duration::ZERO; 100];
        durations[0] = Duration::from_millis(150);
        let (busy, _) = Scripted::with_durations(passes, durations);
        add_dns_provider(
            &mut manager,
            "busy",
            &["job"],
            Duration::from_millis(100),
            busy,
        );
        apply(&mut manager, &[("job", &dns_sd("busy"))]).unwrap();

        let sink = Recorder::new(6);
        run_to_break(&mut manager, &sink).await;
        assert!(sink.updates.borrow()[0]["job"].is_empty());
        let gaps = sink.gaps();
        assert_eq!(gaps[0], Duration::from_millis(100));
        assert!(gaps.windows(2).all(|w| w[1] > w[0]), "{gaps:?}");
    }

    /// A pass merged by a `run` that was cancelled before sending it counts towards the throttle
    /// of the next `run`, even if a reload happens in between.
    #[tokio::test(start_paused = true)]
    async fn an_unsent_pass_from_a_cancelled_run_counts_towards_the_throttle() {
        let mut manager = DiscoveryManager::new();
        add_dns_provider(
            &mut manager,
            "busy",
            &["job"],
            Duration::from_millis(200),
            Scripted::counting(100),
        );
        let sink = Recorder::new(usize::MAX);
        let _ = tokio::time::timeout(Duration::from_millis(50), manager.run(&sink)).await;
        assert!(sink.updates.borrow().is_empty());

        apply(&mut manager, &[("job", &dns_sd("busy"))]).unwrap();
        assert!(manager.pending);
        // Sends at 100ms, before the next pass at 150ms.
        let sink = Recorder::new(3);
        run_to_break(&mut manager, &sink).await;
        assert_eq!(sink.gaps(), [150, 225].map(Duration::from_millis));
    }

    /// A pass staged during the send of a reload is unsent if `run` is cancelled there, so the send
    /// that carries it counts towards the throttle.
    #[tokio::test(start_paused = true)]
    async fn a_pass_staged_during_a_cancelled_reload_send_counts_towards_the_throttle() {
        let mut manager = DiscoveryManager::new();
        add_dns_provider(
            &mut manager,
            "busy",
            &["job"],
            Duration::from_millis(250),
            Scripted::counting(100),
        );
        next_update(&mut manager).await;

        // Sends the reload at 200ms; the next pass lands at 250ms, during that call.
        apply(&mut manager, &[("job", &dns_sd("busy"))]).unwrap();
        let stalled = Recorder::slow(1, Duration::from_secs(3600));
        let _ = tokio::time::timeout(Duration::from_millis(200), manager.run(&stalled)).await;
        assert_eq!(stalled.updates.borrow().len(), 1);
        assert!(!manager.pending);
        assert!(!manager.staged[0].is_empty());

        let sink = Recorder::new(3);
        run_to_break(&mut manager, &sink).await;
        assert_eq!(sink.gaps(), [150, 225].map(Duration::from_millis));
    }

    /// The full state a reload asks for must go out again if `run` is cancelled while the sink
    /// works on it, although no pass is unsent.
    #[tokio::test(start_paused = true)]
    async fn a_reload_send_cancelled_mid_call_is_sent_again() {
        let mut manager = fast_manager();
        let config = static_sd(&["foo:9090"]);
        apply(&mut manager, &[("prometheus", &config)]).unwrap();
        next_update(&mut manager).await;

        apply(&mut manager, &[("renamed", &config)]).unwrap();
        let stalled = Recorder::slow(1, Duration::from_secs(3600));
        let _ = tokio::time::timeout(Duration::from_millis(300), manager.run(&stalled)).await;
        assert_eq!(stalled.updates.borrow().len(), 1);
        assert!(!manager.pending);
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[("renamed", &["foo:9090"])])
        );
    }

    /// A first pass that lands while the sink works on the send of a reload goes out right after
    /// that call.
    #[tokio::test(start_paused = true)]
    async fn a_pass_that_lands_during_a_reload_send_goes_out_right_after() {
        let mut manager = DiscoveryManager::new();
        let (slow, _) = Scripted::slow(
            vec![Ok(vec![group("g", &["bar:9090"])])],
            Duration::from_secs(1),
        );
        add_dns_provider(
            &mut manager,
            "slow",
            &["job"],
            Duration::from_secs(60),
            slow,
        );
        apply(&mut manager, &[("job", &dns_sd("slow"))]).unwrap();

        // Called at 100ms and busy until 3.1s; the pass lands at 1s.
        let sink = Recorder::slow(2, Duration::from_secs(3));
        run_to_break(&mut manager, &sink).await;
        assert_eq!(addresses(&sink.updates.borrow()[1], "job"), ["bar:9090"]);
        assert_eq!(sink.gaps(), [Duration::from_millis(3_100)]);
    }

    /// Removing the last job must reach the sink, and `run` must return afterwards.
    #[tokio::test(start_paused = true)]
    async fn removing_every_job_sends_one_empty_update() {
        let mut manager = fast_manager();
        apply(&mut manager, &[("job", &static_sd(&["foo:9090"]))]).unwrap();
        next_update(&mut manager).await;

        // Applied twice, because a second reload before the next `run` must not forget the removal.
        apply(&mut manager, &[]).unwrap();
        apply(&mut manager, &[]).unwrap();
        for want in [1, 0] {
            let sink = Recorder::new(usize::MAX);
            tokio::time::timeout(Duration::from_secs(1), manager.run(&sink))
                .await
                .expect("run returns without providers");
            assert_eq!(*sink.updates.borrow(), vec![BTreeMap::new(); want]);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_empty_first_config_sends_nothing() {
        let mut manager = fast_manager();
        apply(&mut manager, &[]).unwrap();
        let sink = Recorder::new(1);
        manager.run(&sink).await;
        assert!(sink.updates.borrow().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_reload_leaves_the_manager_as_it_was() {
        let mut manager = fast_manager();
        let config = static_sd(&["foo:9090"]);
        apply(&mut manager, &[("prometheus", &config)]).unwrap();
        let want = expected(&[("prometheus", &["foo:9090"])]);
        assert_eq!(next_update(&mut manager).await, want);

        // An A lookup needs a port, which is checked when the provider is built.
        let mut invalid = dns_sd("bad");
        invalid.dns_sd_configs[0].port = 0;
        let err = apply(
            &mut manager,
            &[("new", &static_sd(&["bar:9090"])), ("bad", &invalid)],
        )
        .expect_err("invalid DNS config");
        assert!(
            matches!(&err, ApplyConfigError::Provider { job, .. } if job == "bad"),
            "{err:?}"
        );
        assert!(!manager.resend, "nothing changed, so nothing to send");
        assert_eq!(provider_names(&manager), ["static/0"]);

        // The failed reload used up no provider number either.
        let other = static_sd(&["bar:9090"]);
        apply(&mut manager, &[("prometheus", &config), ("other", &other)]).unwrap();
        assert_eq!(provider_names(&manager), ["static/0", "static/1"]);
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[("other", &["bar:9090"]), ("prometheus", &["foo:9090"])])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_reload_leaves_hand_registered_providers_alone() {
        let mut manager = fast_manager();
        manager.add_provider(
            "custom",
            ["prometheus", "custom_job"],
            Duration::from_secs(60),
            Scripted::new(vec![Ok(vec![group("g", &["1"])])]),
        );
        apply(&mut manager, &[("prometheus", &static_sd(&["2"]))]).unwrap();
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[("custom_job", &["1"]), ("prometheus", &["1", "2"])])
        );
        apply(&mut manager, &[]).unwrap();
        assert_eq!(
            next_update(&mut manager).await,
            expected(&[("custom_job", &["1"]), ("prometheus", &["1"])])
        );
    }

    /// 40k jobs with a config each, of which a reload changes one.
    #[test]
    fn reloads_many_jobs_and_replaces_only_the_changed_one() {
        const JOBS: usize = 40_000;
        let mut configs: Vec<(String, DiscoveryConfigs)> = (0..JOBS)
            .map(|i| (format!("job-{i}"), dns_sd(&format!("n{i}.example.com"))))
            .collect();
        let mut manager = fast_manager();
        manager
            .apply_config(configs.iter().map(|(job, sd)| (job.as_str(), sd)))
            .unwrap();
        configs[7].1 = dns_sd("changed.example.com");
        manager
            .apply_config(configs.iter().map(|(job, sd)| (job.as_str(), sd)))
            .unwrap();

        assert_eq!(manager.providers.len(), JOBS);
        assert_eq!(manager.providers[7].name, "dns/8");
        assert_eq!(manager.providers[JOBS - 1].name, format!("dns/{JOBS}"));
        assert_eq!(
            manager.providers[JOBS - 1].subs,
            ["job-7".to_owned()].into()
        );
    }
}
