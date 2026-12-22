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

//! Discovery manager self-monitoring metrics, mirroring Prometheus
//! [`discovery/metrics.go`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/metrics.go)
//! and [`discovery/metrics_refresh.go`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/metrics_refresh.go).

use std::collections::BTreeMap;
use std::time::Duration;

#[cfg(feature = "metrics")]
use std::borrow::Cow;
#[cfg(feature = "metrics")]
use std::sync::atomic::AtomicU64;

#[cfg(feature = "metrics")]
use prometheus_client::encoding::EncodeLabelSet;
#[cfg(feature = "metrics")]
use prometheus_client::metrics::counter::Counter;
#[cfg(feature = "metrics")]
use prometheus_client::metrics::family::Family;
#[cfg(feature = "metrics")]
use prometheus_client::metrics::gauge::Gauge;
#[cfg(feature = "metrics")]
use prometheus_client::metrics::histogram::Histogram;
#[cfg(feature = "metrics")]
use prometheus_client::registry::Registry;

use super::TargetGroup;
#[cfg(feature = "metrics")]
use crate::scrape::metrics::classic_and_native_histogram;

#[cfg(feature = "metrics")]
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ConfigLabels {
    config: String,
}

#[cfg(feature = "metrics")]
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct MechanismConfigLabels {
    mechanism: String,
    config: String,
}

#[cfg(feature = "metrics")]
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct MechanismLabels {
    mechanism: String,
}

/// Per-mechanism refresh metrics, shared by every [`DiscoveryManager`](super::DiscoveryManager)
/// of one process like the `RefreshManager` metrics Prometheus creates once in
/// `discovery.CreateAndRegisterSDMetrics`.
///
/// Register it once per registry and pass a clone to each [`DiscoveryMetrics::register`].
#[cfg(feature = "metrics")]
#[derive(Clone, Debug)]
pub struct RefreshMetrics {
    failures: Family<MechanismConfigLabels, Counter>,
    duration: Family<MechanismLabels, Histogram>,
}

#[cfg(feature = "metrics")]
impl RefreshMetrics {
    /// Registers the refresh metrics on `registry` and returns handles to them.
    #[must_use]
    pub fn register(registry: &mut Registry) -> Self {
        let failures = Family::default();
        registry.register(
            "prometheus_sd_refresh_failures",
            "Number of refresh failures for the given SD mechanism",
            failures.clone(),
        );
        let duration =
            Family::new_with_constructor(classic_and_native_histogram as fn() -> Histogram);
        registry.register(
            "prometheus_sd_refresh_duration_histogram_seconds",
            "The duration of a refresh for the given SD mechanism",
            duration.clone(),
        );
        Self { failures, duration }
    }
}

/// Metrics of one [`DiscoveryManager`](super::DiscoveryManager), registered under a `name`
/// label like Prometheus `discovery.NewManagerMetrics`.
///
/// Prometheus names its managers `scrape` and `notify`. Pass the result to
/// [`DiscoveryManager::with_metrics`](super::DiscoveryManager::with_metrics).
#[cfg(feature = "metrics")]
#[derive(Clone, Debug)]
pub struct DiscoveryMetrics {
    discovered_targets: Family<ConfigLabels, Gauge>,
    received_updates: Counter,
    delayed_updates: Counter,
    sent_updates: Counter,
    last_update: Family<ConfigLabels, Gauge<f64, AtomicU64>>,
    refresh: RefreshMetrics,
}

#[cfg(feature = "metrics")]
impl DiscoveryMetrics {
    /// Registers the metrics of a discovery manager called `name` on `registry`, recording
    /// provider refreshes in `refresh`.
    ///
    /// Register each `name` once per registry.
    #[must_use]
    pub fn register(
        registry: &mut Registry,
        name: impl Into<Cow<'static, str>>,
        refresh: RefreshMetrics,
    ) -> Self {
        let registry = registry.sub_registry_with_label((Cow::Borrowed("name"), name.into()));
        let discovered_targets = Family::default();
        registry.register(
            "prometheus_sd_discovered_targets",
            "Current number of discovered targets",
            discovered_targets.clone(),
        );
        let received_updates = Counter::default();
        registry.register(
            "prometheus_sd_received_updates",
            "Total number of update events received from the SD providers",
            received_updates.clone(),
        );
        let delayed_updates = Counter::default();
        registry.register(
            "prometheus_sd_updates_delayed",
            "Total number of update events that couldn't be sent immediately",
            delayed_updates.clone(),
        );
        let sent_updates = Counter::default();
        registry.register(
            "prometheus_sd_updates",
            "Total number of update events sent to the SD consumers",
            sent_updates.clone(),
        );
        let last_update = Family::default();
        registry.register(
            "prometheus_sd_last_update_timestamp_seconds",
            "Timestamp of the last update sent to the SD consumers",
            last_update.clone(),
        );
        Self {
            discovered_targets,
            received_updates,
            delayed_updates,
            sent_updates,
            last_update,
            refresh,
        }
    }
}

#[cfg(feature = "metrics")]
#[derive(Debug)]
struct ProviderMetrics {
    failures: Counter,
    duration: Histogram,
}

/// Records discovery metrics for one [`DiscoveryManager::run`](super::DiscoveryManager::run).
///
/// Every method is a no-op when no [`DiscoveryMetrics`] is attached or the `metrics` feature is
/// off, so call sites need no `cfg`.
#[derive(Debug, Default)]
pub(crate) struct DiscoveryRecorder {
    #[cfg(feature = "metrics")]
    inner: Option<(DiscoveryMetrics, Vec<ProviderMetrics>)>,
}

impl DiscoveryRecorder {
    /// Resolves one set of refresh handles per provider, in `providers` order, from each
    /// provider's mechanism and the first scrape job it feeds.
    ///
    /// Prometheus labels refresh failures with the `SetName` of the one scrape job a deduplicated
    /// provider was created for; a provider here feeds a set of jobs, so the first job name in
    /// sort order stands in for it.
    #[cfg(feature = "metrics")]
    pub(crate) fn new<'a>(
        metrics: Option<&DiscoveryMetrics>,
        providers: impl Iterator<Item = (&'static str, &'a str)>,
    ) -> Self {
        let Some(metrics) = metrics else {
            return Self::default();
        };
        let per_provider = providers
            .map(|(mechanism, config)| ProviderMetrics {
                failures: metrics
                    .refresh
                    .failures
                    .get_or_create_owned(&MechanismConfigLabels {
                        mechanism: mechanism.to_owned(),
                        config: config.to_owned(),
                    }),
                duration: metrics
                    .refresh
                    .duration
                    .get_or_create_owned(&MechanismLabels {
                        mechanism: mechanism.to_owned(),
                    }),
            })
            .collect();
        Self {
            inner: Some((metrics.clone(), per_provider)),
        }
    }

    /// Records one finished pass of provider `idx`, matching Go `refresh.Discovery.refresh` and
    /// the `ReceivedUpdates` count of `Manager.updater`, which only sees successful passes.
    pub(crate) fn pass(&self, idx: usize, took: Duration, ok: bool) {
        #[cfg(feature = "metrics")]
        if let Some((metrics, providers)) = &self.inner {
            let provider = &providers[idx];
            provider.duration.observe(took.as_secs_f64());
            if ok {
                metrics.received_updates.inc();
            } else {
                provider.failures.inc();
            }
        }
        #[cfg(not(feature = "metrics"))]
        let _ = (idx, took, ok);
    }

    /// Records a target set handed to the sink, matching `Manager.sender` and the per-job target
    /// counts `Manager.allGroups` sets.
    pub(crate) fn sent(&self, merged: &BTreeMap<String, Vec<&TargetGroup>>) {
        #[cfg(feature = "metrics")]
        if let Some((metrics, _)) = &self.inner {
            metrics.sent_updates.inc();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64());
            for (job, groups) in merged {
                let labels = ConfigLabels {
                    config: job.clone(),
                };
                let targets: usize = groups.iter().map(|g| g.targets.len()).sum();
                metrics
                    .discovered_targets
                    .get_or_create(&labels)
                    .set(i64::try_from(targets).unwrap_or(i64::MAX));
                metrics.last_update.get_or_create(&labels).set(now);
            }
        }
        #[cfg(not(feature = "metrics"))]
        let _ = merged;
    }

    /// Records a send whose target set was out of date by the time the sink returned, because
    /// providers reported new passes while it was busy. Go counts the same situation when its
    /// non-blocking send on `syncCh` finds the receiver busy.
    pub(crate) fn delayed(&self) {
        #[cfg(feature = "metrics")]
        if let Some((metrics, _)) = &self.inner {
            metrics.delayed_updates.inc();
        }
    }
}
