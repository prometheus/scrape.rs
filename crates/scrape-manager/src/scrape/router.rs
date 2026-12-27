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

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::Arc;

#[cfg(feature = "metrics")]
use prometheus_client::metrics::counter::Counter;
use prometheus_relabel::{Config as RelabelConfig, TargetPopulateConfig};

use crate::discovery::{DiscoveryError, DiscoverySink, TargetGroup};
#[cfg(feature = "metrics")]
use crate::scrape::ScrapeMetrics;
use crate::scrape::{ScrapeControl, TargetBuildError, targets_from_group};

/// Receives the errors a [`TargetRouter`] meets while turning discovered groups into targets.
///
/// This crate takes no logging dependency, so errors that Prometheus logs are handed here
/// instead. Both methods default to doing nothing, and `()` implements the trait that way.
pub trait TargetObserver {
    /// Receives a target of `job` that [`targets_from_group`] could not turn into a
    /// [`ScrapeTarget`](crate::scrape::ScrapeTarget). The target is left out; the rest of its group is still scraped.
    ///
    /// Replaces the `Creating target failed` log line of Prometheus `scrapePool.Sync`. With the
    /// `metrics` feature, [`TargetRouter::with_metrics`] also counts the failure in
    /// `prometheus_target_sync_failed_total`.
    fn on_target_error(&self, job: &str, err: &TargetBuildError) {
        let _ = (job, err);
    }

    /// Receives a failed discovery pass, forwarded from [`DiscoverySink::on_refresh_error`].
    fn on_refresh_error(&self, provider: &str, err: &DiscoveryError) {
        let _ = (provider, err);
    }
}

impl TargetObserver for () {}

/// Lets a caller keep the observer and hand the router a borrow of it.
impl<O: TargetObserver + ?Sized> TargetObserver for &O {
    fn on_target_error(&self, job: &str, err: &TargetBuildError) {
        (**self).on_target_error(job, err);
    }

    fn on_refresh_error(&self, provider: &str, err: &DiscoveryError) {
        (**self).on_refresh_error(provider, err);
    }
}

impl<O: TargetObserver + ?Sized> TargetObserver for Box<O> {
    fn on_target_error(&self, job: &str, err: &TargetBuildError) {
        (**self).on_target_error(job, err);
    }

    fn on_refresh_error(&self, provider: &str, err: &DiscoveryError) {
        (**self).on_refresh_error(provider, err);
    }
}

impl<O: TargetObserver + ?Sized> TargetObserver for Arc<O> {
    fn on_target_error(&self, job: &str, err: &TargetBuildError) {
        (**self).on_target_error(job, err);
    }

    fn on_refresh_error(&self, provider: &str, err: &DiscoveryError) {
        (**self).on_refresh_error(provider, err);
    }
}

struct RoutedJob {
    populate: TargetPopulateConfig,
    relabel_configs: Vec<RelabelConfig>,
    control: ScrapeControl,
    /// `prometheus_target_sync_failed_total` of this job, when metrics are attached.
    #[cfg(feature = "metrics")]
    sync_failed: Option<Counter>,
}

/// [`DiscoverySink`] that turns each scrape job's discovered groups into [`ScrapeTarget`](crate::scrape::ScrapeTarget)s and
/// hands them to that job's [`ScrapeManager`](crate::scrape::ScrapeManager).
///
/// Mirrors what Prometheus [`scrape.Manager.reload`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/manager.go#L283-L317)
/// and [`scrapePool.Sync`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L436-L478)
/// do with the target sets from `discovery.Manager`: on every update, each registered job
/// present in the update runs [`targets_from_group`] over all of its groups with its own
/// [`TargetPopulateConfig`] and `relabel_configs`, drops duplicate targets, and replaces the
/// job's target set through [`ScrapeControl::update_targets`]. A job present with no groups
/// receives an empty set, so its stale targets stop being scraped. [`DiscoveryManager`] lists
/// every job that has a provider in every update, even with no groups; a registered job left out
/// of an update is not touched.
///
/// Jobs in the update that were never registered with [`add_job`](Self::add_job) are ignored,
/// like the `invalid config id` case in Go. Errors go to the [`TargetObserver`].
///
/// [`DiscoveryManager::run`] returns once every registered job's
/// [`ScrapeManager`](crate::scrape::ScrapeManager) loop has exited. That is checked only when
/// an update arrives, and [`DiscoveryManager`] sends one only after a successful refresh. If
/// discovery stops refreshing or keeps failing, `run` does not return after the scrape loops
/// exit, so do not wait for both to finish. The example below runs them under `tokio::select!`.
///
/// # Backpressure
///
/// [`ScrapeControl::update_targets`] queues on an unbounded channel and does not wait for the
/// [`ScrapeManager`](crate::scrape::ScrapeManager) to read it. A manager that lags, or has not
/// started reading yet, therefore builds up one full target set per update, and this router
/// never holds back [`DiscoveryManager`] the way an awaiting sink would. The manager applies
/// every queued set in turn, though only the last one matters.
///
/// [`DiscoveryManager`]: crate::discovery::DiscoveryManager
/// [`DiscoveryManager::run`]: crate::discovery::DiscoveryManager::run
///
/// # Threading
///
/// `TargetRouter` is `Send` and `Sync` when its observer is, and [`ScrapeControl`] can be sent to
/// another thread. A coordinator task can therefore run discovery and this router while each
/// [`ScrapeManager`](crate::scrape::ScrapeManager) runs on its own `!Send` `LocalSet` worker.
///
/// # Differences from Go
///
/// - Duplicates are detected on the scrape URL and public labels, the parts of a
///   [`ScrapeTarget`](crate::scrape::ScrapeTarget), while Go [`Target.hash`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/target.go#L159-L166)
///   also hashes `__`-prefixed labels. Two targets that differ only there are scraped
///   identically here, because [`ScrapeTarget`](crate::scrape::ScrapeTarget) carries no per-target overrides yet.
/// - The targets passed to [`ScrapeControl::update_targets`] are sorted by URL, then labels.
///   Go keeps them in a map, which has no order.
///
/// # Example
///
/// ```no_run
/// # use prometheus_scrape_manager::discovery::DiscoveryManager;
/// # use prometheus_scrape_manager::relabel::TargetPopulateConfig;
/// # use prometheus_scrape_manager::scrape::{
/// #     RawScrapeSink, ScrapeConfig, ScrapeControl, ScrapeManager, TargetRouter,
/// # };
/// # async fn run(mut discovery: DiscoveryManager, sink: impl RawScrapeSink) {
/// let manager = ScrapeManager::with_reqwest(ScrapeConfig::new("node")).unwrap();
/// let (control, ctrl_rx) = ScrapeControl::channel();
///
/// let mut router = TargetRouter::new();
/// let populate = TargetPopulateConfig {
///     job_name: "node".to_owned(),
///     ..TargetPopulateConfig::default()
/// };
/// // Keep a clone to call `control.shutdown()` later.
/// router.add_job(populate, Vec::new(), control.clone());
///
/// // `discovery` has providers registered for the `node` job.
/// tokio::select! {
///     // `run` returns at once with no providers, and may stop sending updates. Waiting after it
///     // returns keeps scraping going until the manager exits.
///     () = async {
///         discovery.run(&router).await;
///         std::future::pending::<()>().await;
///     } => {}
///     () = manager.run_raw(Vec::new(), ctrl_rx, &sink) => {}
/// }
/// # }
/// ```
pub struct TargetRouter<O = ()> {
    jobs: BTreeMap<String, RoutedJob>,
    observer: O,
    #[cfg(feature = "metrics")]
    metrics: Option<ScrapeMetrics>,
}

impl Default for TargetRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl TargetRouter {
    /// Creates a router with no jobs whose errors are discarded.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            jobs: BTreeMap::new(),
            observer: (),
            #[cfg(feature = "metrics")]
            metrics: None,
        }
    }
}

impl<O> TargetRouter<O> {
    /// Sends errors to `observer` instead of discarding them.
    #[must_use]
    pub fn with_observer<P: TargetObserver>(self, observer: P) -> TargetRouter<P> {
        TargetRouter {
            jobs: self.jobs,
            observer,
            #[cfg(feature = "metrics")]
            metrics: self.metrics,
        }
    }

    /// Counts the targets of each job that [`targets_from_group`] could not build in
    /// `prometheus_target_sync_failed_total`, like the end of Go `scrapePool.Sync`, for the jobs
    /// added before and after this call.
    #[cfg(feature = "metrics")]
    #[must_use]
    pub fn with_metrics(mut self, metrics: &ScrapeMetrics) -> Self {
        for (job_name, job) in &mut self.jobs {
            job.sync_failed = Some(metrics.sync_failed(job_name));
        }
        self.metrics = Some(metrics.clone());
        self
    }

    /// Routes the groups discovered for the scrape job `populate.job_name` to `control`.
    ///
    /// `populate` and `relabel_configs` are passed to [`targets_from_group`] for every group.
    /// This does not validate `relabel_configs`: call [`RelabelConfig::validate`] on each rule
    /// first, as Prometheus does when it loads the config. An unvalidated rule misbehaves instead
    /// of failing, for example a `hashmod` with modulus 0 does nothing.
    /// Registering a job name again replaces the earlier registration.
    pub fn add_job(
        &mut self,
        populate: TargetPopulateConfig,
        relabel_configs: Vec<RelabelConfig>,
        control: ScrapeControl,
    ) {
        #[cfg(feature = "metrics")]
        let sync_failed = self
            .metrics
            .as_ref()
            .map(|metrics| metrics.sync_failed(&populate.job_name));
        self.jobs.insert(
            populate.job_name.clone(),
            RoutedJob {
                populate,
                relabel_configs,
                control,
                #[cfg(feature = "metrics")]
                sync_failed,
            },
        );
    }
}

impl<O: TargetObserver> DiscoverySink for TargetRouter<O> {
    async fn on_targets(&self, targets: &BTreeMap<String, Vec<&TargetGroup>>) -> ControlFlow<()> {
        for (job_name, groups) in targets {
            let Some(job) = self.jobs.get(job_name) else {
                continue;
            };
            if job.control.is_closed() {
                continue;
            }
            let mut job_targets = Vec::new();
            for group in groups {
                let (built, failures) =
                    targets_from_group(group, &job.populate, &job.relabel_configs);
                job_targets.extend(built);
                for err in &failures {
                    self.observer.on_target_error(job_name, err);
                }
                #[cfg(feature = "metrics")]
                if let Some(sync_failed) = &job.sync_failed {
                    sync_failed.inc_by(u64::try_from(failures.len()).unwrap_or(u64::MAX));
                }
            }
            job_targets.sort_unstable();
            job_targets.dedup();
            // NOTE: `false` means the job's loop has exited; it is skipped from now on through
            // `is_closed` above.
            let _ = job.control.update_targets(job_targets);
        }

        if self.jobs.values().all(|job| job.control.is_closed()) {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }

    fn on_refresh_error(&self, provider: &str, err: &DiscoveryError) {
        self.observer.on_refresh_error(provider, err);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use prometheus_relabel::{ADDRESS_LABEL, Action, LabelSet, Regexp, ValidationScheme};
    use tokio::sync::mpsc;

    use super::*;
    use crate::scrape::ScrapeCommand;

    fn populate(job: &str) -> TargetPopulateConfig {
        TargetPopulateConfig {
            job_name: job.to_owned(),
            ..TargetPopulateConfig::default()
        }
    }

    fn group(source: &str, addrs: &[&str]) -> TargetGroup {
        TargetGroup {
            targets: addrs
                .iter()
                .map(|a| LabelSet::from([(ADDRESS_LABEL.to_owned(), (*a).to_owned())]))
                .collect(),
            labels: LabelSet::new(),
            source: source.to_owned(),
        }
    }

    fn update(rx: &mut mpsc::UnboundedReceiver<ScrapeCommand>) -> Vec<String> {
        match rx.try_recv().expect("an update") {
            ScrapeCommand::UpdateTargets(targets) => {
                targets.iter().map(|t| t.url().to_string()).collect()
            }
            ScrapeCommand::Shutdown => panic!("unexpected shutdown"),
        }
    }

    /// Returns each target of the next update as its URL and labels, in order.
    fn update_with_labels(
        rx: &mut mpsc::UnboundedReceiver<ScrapeCommand>,
    ) -> Vec<(String, Vec<(String, String)>)> {
        match rx.try_recv().expect("an update") {
            ScrapeCommand::UpdateTargets(targets) => targets
                .iter()
                .map(|t| {
                    let labels = t
                        .labels()
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    (t.url().to_string(), labels)
                })
                .collect(),
            ScrapeCommand::Shutdown => panic!("unexpected shutdown"),
        }
    }

    fn labels(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[derive(Default)]
    struct Recorder {
        target_errors: RefCell<Vec<(String, String)>>,
        refresh_errors: RefCell<Vec<String>>,
    }

    impl TargetObserver for Recorder {
        fn on_target_error(&self, job: &str, err: &TargetBuildError) {
            self.target_errors
                .borrow_mut()
                .push((job.to_owned(), err.to_string()));
        }

        fn on_refresh_error(&self, provider: &str, _err: &DiscoveryError) {
            self.refresh_errors.borrow_mut().push(provider.to_owned());
        }
    }

    #[tokio::test]
    async fn routes_each_job_its_own_groups_with_its_own_config() {
        let (node_ctl, mut node_rx) = ScrapeControl::channel();
        let (api_ctl, mut api_rx) = ScrapeControl::channel();
        let mut router = TargetRouter::new();
        router.add_job(populate("node"), Vec::new(), node_ctl);
        let api = TargetPopulateConfig {
            metrics_path: "/api/metrics".to_owned(),
            scheme: "https".to_owned(),
            ..populate("api")
        };
        router.add_job(api, Vec::new(), api_ctl);

        let g1 = group("static/0", &["a:9100", "b:9100"]);
        let g2 = group("dns/0", &["[::ffff:10.0.0.1]:9100"]);
        let g3 = group("static/1", &["api:443"]);
        let sets = BTreeMap::from([
            ("node".to_owned(), vec![&g1, &g2]),
            ("api".to_owned(), vec![&g3]),
        ]);
        assert_eq!(router.on_targets(&sets).await, ControlFlow::Continue(()));

        assert_eq!(
            update(&mut node_rx),
            [
                "http://[::ffff:a00:1]:9100/metrics",
                "http://a:9100/metrics",
                "http://b:9100/metrics",
            ]
        );
        assert_eq!(update(&mut api_rx), ["https://api/api/metrics"]);
    }

    #[tokio::test]
    async fn targets_carry_job_and_instance_labels() {
        let (ctl, mut rx) = ScrapeControl::channel();
        let mut router = TargetRouter::new();
        router.add_job(populate("nödé"), Vec::new(), ctl);
        let mut g = group("static/0", &["a:9100"]);
        g.labels.insert("env".to_owned(), "prød".to_owned());
        let sets = BTreeMap::from([("nödé".to_owned(), vec![&g])]);
        let _ = router.on_targets(&sets).await;

        let ScrapeCommand::UpdateTargets(targets) = rx.try_recv().expect("an update") else {
            panic!("expected an update");
        };
        assert_eq!(targets.len(), 1);
        let labels: Vec<(&str, &str)> = targets[0]
            .labels()
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            labels,
            [("env", "prød"), ("instance", "a:9100"), ("job", "nödé")]
        );
    }

    #[tokio::test]
    async fn applies_relabel_configs_per_job() {
        let mut drop_b = RelabelConfig {
            action: Action::Drop,
            regex: Regexp::new("b:.*").expect("valid regex"),
            source_labels: vec![ADDRESS_LABEL.to_owned()],
            ..RelabelConfig::default()
        };
        drop_b
            .validate(ValidationScheme::Utf8)
            .expect("valid relabel rule");

        let (ctl, mut rx) = ScrapeControl::channel();
        let (other_ctl, mut other_rx) = ScrapeControl::channel();
        let mut router = TargetRouter::new();
        router.add_job(populate("node"), vec![drop_b], ctl);
        router.add_job(populate("other"), Vec::new(), other_ctl);

        let g = group("static/0", &["a:9100", "b:9100"]);
        let sets = BTreeMap::from([
            ("node".to_owned(), vec![&g]),
            ("other".to_owned(), vec![&g]),
        ]);
        let _ = router.on_targets(&sets).await;
        assert_eq!(update(&mut rx), ["http://a:9100/metrics"]);
        assert_eq!(
            update(&mut other_rx),
            ["http://a:9100/metrics", "http://b:9100/metrics"]
        );
    }

    #[tokio::test]
    async fn drops_duplicate_targets_across_groups() {
        let (ctl, mut rx) = ScrapeControl::channel();
        let mut router = TargetRouter::new();
        router.add_job(populate("node"), Vec::new(), ctl);

        // `g1` and `g2` differ only in a `__`-prefixed label, which is stripped, so they are one
        // target here. Go would keep both.
        let mut g1 = group("static/0", &["a:9100", "a:9100"]);
        g1.labels.insert("__tmp_id".to_owned(), "1".to_owned());
        let mut g2 = group("dns/0", &["a:9100"]);
        g2.labels.insert("__tmp_id".to_owned(), "2".to_owned());
        // Same URL but different public labels: a separate target, as in Go. Listed between the
        // duplicates so that dropping them needs the sort.
        let mut g3 = group("dns/1", &["a:9100"]);
        g3.labels.insert("zone".to_owned(), "eu".to_owned());
        // Labels that sort before every other target's, on a URL that sorts after: targets are
        // ordered by URL first.
        let mut g4 = group("dns/2", &["b:9100"]);
        g4.labels.insert("aaa".to_owned(), "x".to_owned());
        let sets = BTreeMap::from([("node".to_owned(), vec![&g4, &g1, &g3, &g2])]);
        let _ = router.on_targets(&sets).await;

        assert_eq!(
            update_with_labels(&mut rx),
            [
                (
                    "http://a:9100/metrics".to_owned(),
                    labels(&[("instance", "a:9100"), ("job", "node")]),
                ),
                (
                    "http://a:9100/metrics".to_owned(),
                    labels(&[("instance", "a:9100"), ("job", "node"), ("zone", "eu")]),
                ),
                (
                    "http://b:9100/metrics".to_owned(),
                    labels(&[("aaa", "x"), ("instance", "b:9100"), ("job", "node")]),
                ),
            ]
        );
    }

    #[tokio::test]
    async fn job_without_groups_receives_an_empty_set() {
        let (ctl, mut rx) = ScrapeControl::channel();
        let mut router = TargetRouter::new();
        router.add_job(populate("node"), Vec::new(), ctl);

        let sets = BTreeMap::from([("node".to_owned(), Vec::new())]);
        let _ = router.on_targets(&sets).await;
        assert!(update(&mut rx).is_empty());
    }

    #[tokio::test]
    async fn ignores_unregistered_jobs_and_leaves_unlisted_jobs_alone() {
        let (ctl, mut rx) = ScrapeControl::channel();
        let mut router = TargetRouter::new();
        router.add_job(populate("node"), Vec::new(), ctl);

        let g = group("static/0", &["a:9100"]);
        let sets = BTreeMap::from([("unknown".to_owned(), vec![&g])]);
        assert_eq!(router.on_targets(&sets).await, ControlFlow::Continue(()));
        assert!(rx.try_recv().is_err(), "node is not in this update");
    }

    #[tokio::test]
    async fn reports_bad_targets_and_keeps_the_rest_of_the_group() {
        let (ctl, mut rx) = ScrapeControl::channel();
        let recorder = Recorder::default();
        let mut router = TargetRouter::new().with_observer(recorder);
        router.add_job(populate("node"), Vec::new(), ctl);

        let mut g = group("static/0", &["a:9100", "[fe80::1%eth0]:9100"]);
        g.targets.push(LabelSet::new());
        let sets = BTreeMap::from([("node".to_owned(), vec![&g])]);
        let _ = router.on_targets(&sets).await;

        assert_eq!(update(&mut rx), ["http://a:9100/metrics"]);
        let errors = router.observer.target_errors.borrow();
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors.iter().all(|(job, _)| job == "node"));
        assert!(errors[0].1.starts_with("instance 1 in group static/0: "));
        assert!(errors[1].1.starts_with("instance 2 in group static/0: "));
    }

    #[test]
    fn forwards_refresh_errors_to_the_observer() {
        let router = TargetRouter::new().with_observer(Recorder::default());
        let err = DiscoveryError::InvalidConfig("boom".to_owned());
        DiscoverySink::on_refresh_error(&router, "dns/0", &err);
        assert_eq!(*router.observer.refresh_errors.borrow(), ["dns/0"]);
    }

    #[tokio::test]
    async fn registering_a_job_again_replaces_it() {
        let (old_ctl, mut old_rx) = ScrapeControl::channel();
        let (new_ctl, mut new_rx) = ScrapeControl::channel();
        let mut router = TargetRouter::new();
        router.add_job(populate("node"), Vec::new(), old_ctl);
        router.add_job(populate("node"), Vec::new(), new_ctl);

        let g = group("static/0", &["a:9100"]);
        let sets = BTreeMap::from([("node".to_owned(), vec![&g])]);
        let _ = router.on_targets(&sets).await;
        assert!(old_rx.try_recv().is_err());
        assert_eq!(update(&mut new_rx), ["http://a:9100/metrics"]);
    }

    #[tokio::test]
    async fn stops_once_every_job_has_exited() {
        let (node_ctl, mut node_rx) = ScrapeControl::channel();
        let (api_ctl, api_rx) = ScrapeControl::channel();
        let mut router = TargetRouter::new().with_observer(Recorder::default());
        router.add_job(populate("node"), Vec::new(), node_ctl);
        router.add_job(populate("api"), Vec::new(), api_ctl);

        // `api` sorts before `node`, so a router that stopped at the first exited job would
        // never reach `node`.
        let mut bad = group("static/0", &["a:9100"]);
        bad.targets.push(LabelSet::new());
        let good = group("static/1", &["b:9100"]);
        let sets = BTreeMap::from([
            ("api".to_owned(), vec![&bad]),
            ("node".to_owned(), vec![&good]),
        ]);

        drop(api_rx);
        assert_eq!(router.on_targets(&sets).await, ControlFlow::Continue(()));
        assert_eq!(update(&mut node_rx), ["http://b:9100/metrics"]);
        assert!(
            router.observer.target_errors.borrow().is_empty(),
            "an exited job is not converted, so its bad target is not reported"
        );

        drop(node_rx);
        assert_eq!(router.on_targets(&sets).await, ControlFlow::Break(()));
    }

    #[tokio::test]
    async fn reports_the_bad_target_of_a_running_job() {
        // Control for `stops_once_every_job_has_exited`: the same group reports an error while
        // the job runs.
        let (ctl, _rx) = ScrapeControl::channel();
        let mut router = TargetRouter::new().with_observer(Recorder::default());
        router.add_job(populate("api"), Vec::new(), ctl);
        let mut bad = group("static/0", &["a:9100"]);
        bad.targets.push(LabelSet::new());
        let sets = BTreeMap::from([("api".to_owned(), vec![&bad])]);
        let _ = router.on_targets(&sets).await;
        assert_eq!(router.observer.target_errors.borrow().len(), 1);
    }

    #[tokio::test]
    async fn empty_router_stops_discovery() {
        let router = TargetRouter::new();
        let sets = BTreeMap::new();
        assert_eq!(router.on_targets(&sets).await, ControlFlow::Break(()));
    }

    #[tokio::test]
    async fn handles_a_large_group_with_duplicates() {
        const N: usize = 40_000;
        let (ctl, mut rx) = ScrapeControl::channel();
        let mut router = TargetRouter::new();
        router.add_job(populate("node"), Vec::new(), ctl);

        let addrs: Vec<String> = (0..N).map(|i| format!("h{}:9100", i % (N / 2))).collect();
        let addr_refs: Vec<&str> = addrs.iter().map(String::as_str).collect();
        let g = group("static/0", &addr_refs);
        let sets = BTreeMap::from([("node".to_owned(), vec![&g])]);
        let _ = router.on_targets(&sets).await;
        assert_eq!(update(&mut rx).len(), N / 2);
    }

    #[tokio::test]
    async fn forwards_through_references_boxes_and_arcs() {
        async fn route<O: TargetObserver>(observer: O) {
            let (ctl, _rx) = ScrapeControl::channel();
            let mut router = TargetRouter::new().with_observer(observer);
            router.add_job(populate("node"), Vec::new(), ctl);
            let mut g = group("static/0", &[]);
            g.targets.push(LabelSet::new());
            let sets = BTreeMap::from([("node".to_owned(), vec![&g])]);
            let _ = router.on_targets(&sets).await;
            let err = DiscoveryError::InvalidConfig("boom".to_owned());
            DiscoverySink::on_refresh_error(&router, "dns/0", &err);
        }

        /// `Sync`, unlike `Recorder`, so it can sit in an `Arc`.
        #[derive(Default)]
        struct Counter {
            target_errors: AtomicUsize,
            refresh_errors: AtomicUsize,
        }
        impl TargetObserver for Counter {
            fn on_target_error(&self, _job: &str, _err: &TargetBuildError) {
                self.target_errors.fetch_add(1, Ordering::Relaxed);
            }
            fn on_refresh_error(&self, _provider: &str, _err: &DiscoveryError) {
                self.refresh_errors.fetch_add(1, Ordering::Relaxed);
            }
        }

        // Each wrapper forwards to the same counter; the `dyn` ones cover `?Sized`.
        let counter = Arc::new(Counter::default());
        route(&*counter).await;
        route(Box::new(&*counter) as Box<dyn TargetObserver + '_>).await;
        route(Arc::clone(&counter) as Arc<dyn TargetObserver>).await;
        assert_eq!(counter.target_errors.load(Ordering::Relaxed), 3);
        assert_eq!(counter.refresh_errors.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn router_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<TargetRouter>();
    }

    /// Fails to compile if routing discovery through a `TargetRouter` stops being `Send`, which
    /// would keep a coordinator task from running it on a multi-threaded runtime.
    #[allow(dead_code)]
    fn discovery_run_is_send<'a, O: TargetObserver + Sync>(
        discovery: &'a mut crate::discovery::DiscoveryManager,
        router: &'a TargetRouter<O>,
    ) -> impl Future<Output = ()> + Send + 'a {
        discovery.run(router)
    }
}
