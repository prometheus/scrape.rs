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
use std::collections::BTreeSet;
#[cfg(feature = "metrics")]
use std::sync::atomic::AtomicU64;
#[cfg(feature = "metrics")]
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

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
struct NameLabels {
    name: String,
}

/// Field order is the sorted label order `client_golang` writes.
#[cfg(feature = "metrics")]
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ConfigNameLabels {
    config: String,
    name: String,
}

/// Field order is the sorted label order `client_golang` writes.
#[cfg(feature = "metrics")]
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct ConfigMechanismLabels {
    config: String,
    mechanism: String,
}

#[cfg(feature = "metrics")]
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct MechanismLabels {
    mechanism: String,
}

/// Service discovery metrics registered on a [`prometheus_client`] [`Registry`], shared by every
/// [`DiscoveryManager`](super::DiscoveryManager) of one process.
///
/// Covers both the manager metrics of Prometheus `discovery.NewManagerMetrics` and the refresh
/// metrics of `discovery.CreateAndRegisterSDMetrics`. Each family is registered once, and
/// [`DiscoveryManager::with_metrics`](super::DiscoveryManager::with_metrics) gives each manager
/// its own `name` label value, `scrape` or `notify` in Prometheus.
///
/// Register it once per registry: registering twice exposes every family twice.
///
/// Series stay registered after the manager that wrote them is dropped. When a config reload
/// drops a scrape job, call [`DiscoveryMetrics::remove_config`] for it.
#[cfg(feature = "metrics")]
#[derive(Clone, Debug)]
pub struct DiscoveryMetrics {
    discovered_targets: Family<ConfigNameLabels, Gauge>,
    received_updates: Family<NameLabels, Counter>,
    delayed_updates: Family<NameLabels, Counter>,
    sent_updates: Family<NameLabels, Counter>,
    last_update: Family<ConfigNameLabels, Gauge<f64, AtomicU64>>,
    refresh_failures: Family<ConfigMechanismLabels, Counter>,
    refresh_duration: Family<MechanismLabels, Histogram>,
    /// The manager names that resolved each refresh failure series, by `config` and then
    /// `mechanism`. The series carries no `name` label, so managers that share a config share
    /// it, and [`DiscoveryMetrics::remove_config`] deletes it only once no manager is left.
    refresh_owners: Arc<Mutex<RefreshOwners>>,
}

#[cfg(feature = "metrics")]
type RefreshOwners = BTreeMap<String, BTreeMap<String, BTreeSet<String>>>;

#[cfg(feature = "metrics")]
impl DiscoveryMetrics {
    /// Registers the discovery metrics on `registry` and returns handles to them.
    #[must_use]
    pub fn register(registry: &mut Registry) -> Self {
        let discovered_targets = Family::default();
        registry.register(
            "prometheus_sd_discovered_targets",
            "Current number of discovered targets",
            discovered_targets.clone(),
        );
        let received_updates = Family::default();
        registry.register(
            "prometheus_sd_received_updates",
            "Total number of update events received from the SD providers",
            received_updates.clone(),
        );
        let delayed_updates = Family::default();
        registry.register(
            "prometheus_sd_updates_delayed",
            "Total number of update events that couldn't be sent immediately",
            delayed_updates.clone(),
        );
        let sent_updates = Family::default();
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
        let refresh_failures = Family::default();
        registry.register(
            "prometheus_sd_refresh_failures",
            "Number of refresh failures for the given SD mechanism",
            refresh_failures.clone(),
        );
        let refresh_duration =
            Family::new_with_constructor(classic_and_native_histogram as fn() -> Histogram);
        registry.register(
            "prometheus_sd_refresh_duration_histogram_seconds",
            "The duration of a refresh for the given SD mechanism",
            refresh_duration.clone(),
        );
        Self {
            discovered_targets,
            received_updates,
            delayed_updates,
            sent_updates,
            last_update,
            refresh_failures,
            refresh_duration,
            refresh_owners: Arc::default(),
        }
    }

    /// Deletes the series of scrape job `config` in the manager called `name`, and its refresh
    /// failure series for every mechanism once no other manager name recorded them, like the
    /// `DeleteLabelValues` calls of Prometheus
    /// [`Manager.ApplyConfig`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager.go#L262-L298)
    /// for a job a reload dropped.
    ///
    /// Call it only for a job that no running [`DiscoveryManager`](super::DiscoveryManager)
    /// feeds: a manager resolves its series when its run starts, so it would keep writing to
    /// series that are no longer exposed. The refresh duration histogram is labeled by mechanism
    /// only, as in Prometheus, and stays.
    pub fn remove_config(&self, name: &str, config: &str) {
        let labels = ConfigNameLabels {
            config: config.to_owned(),
            name: name.to_owned(),
        };
        self.discovered_targets.remove(&labels);
        self.last_update.remove(&labels);
        let mut owners = self
            .refresh_owners
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(mechanisms) = owners.get_mut(config) else {
            return;
        };
        mechanisms.retain(|mechanism, names| {
            names.remove(name);
            if !names.is_empty() {
                return true;
            }
            self.refresh_failures.remove(&ConfigMechanismLabels {
                config: config.to_owned(),
                mechanism: mechanism.clone(),
            });
            false
        });
        if mechanisms.is_empty() {
            owners.remove(config);
        }
    }
}

#[cfg(feature = "metrics")]
#[derive(Debug)]
struct ProviderMetrics {
    failures: Counter,
    duration: Histogram,
}

/// Handles of one scrape job, in the order `all_groups` lists the jobs.
#[cfg(feature = "metrics")]
#[derive(Debug)]
struct JobMetrics {
    discovered_targets: Gauge,
    /// Created on the first send, so a job is not exposed with a zero timestamp before it, as in
    /// Prometheus.
    last_update: OnceLock<Gauge<f64, AtomicU64>>,
    labels: ConfigNameLabels,
}

/// Handles resolved for one [`DiscoveryManager::run`](super::DiscoveryManager::run).
#[cfg(feature = "metrics")]
#[derive(Debug)]
struct RunMetrics {
    last_update: Family<ConfigNameLabels, Gauge<f64, AtomicU64>>,
    received_updates: Counter,
    delayed_updates: Counter,
    sent_updates: Counter,
    providers: Vec<ProviderMetrics>,
    jobs: Vec<JobMetrics>,
}

/// Records discovery metrics for one [`DiscoveryManager::run`](super::DiscoveryManager::run).
///
/// Every method is a no-op when no [`DiscoveryMetrics`] is attached or the `metrics` feature is
/// off, so call sites need no `cfg`.
#[derive(Debug, Default)]
pub(crate) struct DiscoveryRecorder {
    #[cfg(feature = "metrics")]
    inner: Option<RunMetrics>,
}

impl DiscoveryRecorder {
    /// Resolves the handles of the manager called `name`, one set of refresh handles per
    /// provider, in `providers` order, from each provider's mechanism and the first scrape job it
    /// feeds, and one set per scrape job in `jobs`.
    ///
    /// Resolving a job's `prometheus_sd_discovered_targets` series exposes a new job at `0` before
    /// its first send, like Go `ApplyConfig` does for a new job, and keeps the value of a job an
    /// earlier manager already reported.
    ///
    /// Prometheus labels refresh failures with the `SetName` of the one scrape job a deduplicated
    /// provider was created for; a provider here feeds a set of jobs, so the first job name in
    /// sort order stands in for it.
    #[cfg(feature = "metrics")]
    pub(crate) fn new<'a>(
        metrics: Option<&(DiscoveryMetrics, String)>,
        providers: impl Iterator<Item = (&'a str, &'a str)>,
        jobs: impl Iterator<Item = &'a str>,
    ) -> Self {
        let Some((metrics, name)) = metrics else {
            return Self::default();
        };
        let mut owners = metrics
            .refresh_owners
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let providers = providers
            .map(|(mechanism, config)| {
                owners
                    .entry(config.to_owned())
                    .or_default()
                    .entry(mechanism.to_owned())
                    .or_default()
                    .insert(name.clone());
                ProviderMetrics {
                    failures: metrics.refresh_failures.get_or_create_owned(
                        &ConfigMechanismLabels {
                            config: config.to_owned(),
                            mechanism: mechanism.to_owned(),
                        },
                    ),
                    duration: metrics
                        .refresh_duration
                        .get_or_create_owned(&MechanismLabels {
                            mechanism: mechanism.to_owned(),
                        }),
                }
            })
            .collect();
        drop(owners);
        let jobs = jobs
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|job| {
                let labels = ConfigNameLabels {
                    config: job.to_owned(),
                    name: name.clone(),
                };
                JobMetrics {
                    discovered_targets: metrics.discovered_targets.get_or_create_owned(&labels),
                    last_update: OnceLock::new(),
                    labels,
                }
            })
            .collect();
        let labels = NameLabels { name: name.clone() };
        Self {
            inner: Some(RunMetrics {
                last_update: metrics.last_update.clone(),
                received_updates: metrics.received_updates.get_or_create_owned(&labels),
                delayed_updates: metrics.delayed_updates.get_or_create_owned(&labels),
                sent_updates: metrics.sent_updates.get_or_create_owned(&labels),
                providers,
                jobs,
            }),
        }
    }

    /// Whether metrics are recorded, so the caller reads the clock for refresh durations only
    /// then.
    pub(crate) const fn enabled(&self) -> bool {
        #[cfg(feature = "metrics")]
        {
            self.inner.is_some()
        }
        #[cfg(not(feature = "metrics"))]
        {
            false
        }
    }

    /// Records one finished pass of provider `idx`, matching Go `refresh.Discovery.refresh` and
    /// the `ReceivedUpdates` count of `Manager.updater`, which only sees successful passes.
    pub(crate) fn pass(&self, idx: usize, took: Duration, ok: bool) {
        #[cfg(feature = "metrics")]
        if let Some(m) = &self.inner {
            let provider = &m.providers[idx];
            provider.duration.observe(took.as_secs_f64());
            if ok {
                m.received_updates.inc();
            } else {
                provider.failures.inc();
            }
        }
        #[cfg(not(feature = "metrics"))]
        let _ = (idx, took, ok);
    }

    /// Records a target set handed to the sink, matching `Manager.sender` and the per-job target
    /// counts `Manager.allGroups` sets.
    ///
    /// `merged` lists exactly the jobs passed to [`DiscoveryRecorder::new`], in sorted order, as
    /// `all_groups` builds it.
    pub(crate) fn sent(&self, merged: &BTreeMap<String, Vec<&TargetGroup>>) {
        #[cfg(feature = "metrics")]
        if let Some(m) = &self.inner {
            m.sent_updates.inc();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0.0, |d| d.as_secs_f64());
            debug_assert_eq!(merged.len(), m.jobs.len());
            for ((job, groups), handles) in merged.iter().zip(&m.jobs) {
                debug_assert_eq!(*job, handles.labels.config);
                let targets: usize = groups.iter().map(|g| g.targets.len()).sum();
                handles
                    .discovered_targets
                    .set(i64::try_from(targets).unwrap_or(i64::MAX));
                handles
                    .last_update
                    .get_or_init(|| m.last_update.get_or_create_owned(&handles.labels))
                    .set(now);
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
        if let Some(m) = &self.inner {
            m.delayed_updates.inc();
        }
    }
}
