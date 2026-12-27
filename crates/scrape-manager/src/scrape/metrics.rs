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

//! Scrape manager self-monitoring metrics, mirroring Prometheus
//! [`scrape/metrics.go`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/metrics.go).

use std::time::Duration;

#[cfg(feature = "metrics")]
use prometheus_client::encoding::EncodeLabelSet;
#[cfg(feature = "metrics")]
use prometheus_client::metrics::counter::Counter;
#[cfg(feature = "metrics")]
use prometheus_client::metrics::family::Family;
#[cfg(feature = "metrics")]
use prometheus_client::metrics::gauge::Gauge;
#[cfg(feature = "metrics")]
use prometheus_client::metrics::histogram::{Histogram, NativeHistogramConfig};
#[cfg(feature = "metrics")]
use prometheus_client::registry::Registry;

/// Classic buckets Prometheus gives its `*_histogram_seconds` sync and interval histograms.
#[cfg(feature = "metrics")]
const SYNC_AND_INTERVAL_BUCKETS: [f64; 4] = [0.01, 0.1, 1.0, 10.0];

/// Native histogram settings Prometheus uses for every scrape and discovery histogram:
/// `NativeHistogramBucketFactor: 1.1`, `NativeHistogramMaxBucketNumber: 100`, and
/// `NativeHistogramMinResetDuration: 1h`.
#[cfg(feature = "metrics")]
pub(crate) fn native_histogram_config() -> NativeHistogramConfig {
    NativeHistogramConfig::new(1.1)
        .max_buckets(100)
        .min_reset_duration(Duration::from_secs(3600))
}

/// A histogram with Prometheus's classic sync and interval buckets plus native buckets.
#[cfg(feature = "metrics")]
pub(crate) fn classic_and_native_histogram() -> Histogram {
    Histogram::new_classic_and_native(SYNC_AND_INTERVAL_BUCKETS, native_histogram_config())
}

#[cfg(feature = "metrics")]
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct JobLabels {
    scrape_job: String,
}

#[cfg(feature = "metrics")]
#[derive(Clone, Debug, Hash, PartialEq, Eq, EncodeLabelSet)]
struct IntervalLabels {
    interval: String,
}

/// Scrape metrics registered on a [`prometheus_client`] [`Registry`], shared by every
/// [`ScrapeManager`](crate::scrape::ScrapeManager) of one process.
///
/// Mirrors the Prometheus `scrapeMetrics` collectors that this crate has a source for. Pass a
/// reference to [`ScrapeManager::with_metrics`](crate::scrape::ScrapeManager::with_metrics) for each
/// scrape job; the job name and scrape interval of its [`ScrapeConfig`](crate::scrape::ScrapeConfig)
/// become the `scrape_job` and `interval` labels.
///
/// Pass it to [`TargetRouter::with_metrics`](crate::scrape::TargetRouter::with_metrics) too to
/// count target build failures in `prometheus_target_sync_failed_total`.
///
/// Register it once per registry: registering twice exposes every family twice.
///
/// Series stay registered after the manager that wrote them is dropped. When a config reload
/// drops a scrape job, call [`ScrapeMetrics::remove_job`] for it.
#[cfg(feature = "metrics")]
#[derive(Clone, Debug)]
pub struct ScrapeMetrics {
    pool_sync: Family<JobLabels, Counter>,
    pool_targets: Family<JobLabels, Gauge>,
    sync_length: Family<JobLabels, Histogram>,
    exceeded_body_size_limit: Counter,
    interval_length: Family<IntervalLabels, Histogram>,
    scrape_duration: Histogram,
    missed_ticks: Family<JobLabels, Counter>,
    sync_failed: Family<JobLabels, Counter>,
}

#[cfg(feature = "metrics")]
impl ScrapeMetrics {
    /// Registers the scrape metrics on `registry` and returns handles to them.
    ///
    /// Families carry no prefix, so register on a registry without one to keep the Prometheus
    /// metric names.
    #[must_use]
    pub fn register(registry: &mut Registry) -> Self {
        let pool_sync = Family::default();
        registry.register(
            "prometheus_target_scrape_pool_sync",
            "Total number of syncs that were executed on a scrape pool",
            pool_sync.clone(),
        );
        let pool_targets = Family::default();
        registry.register(
            "prometheus_target_scrape_pool_targets",
            "Current number of targets in this scrape pool",
            pool_targets.clone(),
        );
        let sync_length =
            Family::new_with_constructor(classic_and_native_histogram as fn() -> Histogram);
        registry.register(
            "prometheus_target_sync_length_histogram_seconds",
            "Actual interval to sync the scrape pool",
            sync_length.clone(),
        );
        let exceeded_body_size_limit = Counter::default();
        registry.register(
            "prometheus_target_scrapes_exceeded_body_size_limit",
            "Total number of scrapes that hit the body size limit",
            exceeded_body_size_limit.clone(),
        );
        let interval_length =
            Family::new_with_constructor(classic_and_native_histogram as fn() -> Histogram);
        registry.register(
            "prometheus_target_interval_length_histogram_seconds",
            "Actual intervals between scrapes",
            interval_length.clone(),
        );
        // NOTE: Prometheus registers this histogram with native buckets only. `client_golang`
        // still writes the `+Inf` bucket of a native-only histogram in the text formats, while
        // the OpenMetrics text encoder of `prometheus-client` fails on one. An empty classic
        // bucket list produces the same `+Inf`-only classic series and keeps every encoder
        // working.
        let scrape_duration = Histogram::new_classic_and_native([], native_histogram_config());
        registry.register(
            "prometheus_target_scrape_duration_seconds",
            "Total duration of the scrape from start to commit completion in seconds",
            scrape_duration.clone(),
        );
        let missed_ticks = Family::default();
        registry.register(
            "prometheus_target_scrape_pool_missed_ticks",
            "Total number of scrape interval ticks skipped because a scrape cycle or the previous scrape of the same target was still running. Specific to scrape.rs",
            missed_ticks.clone(),
        );
        let sync_failed = Family::default();
        registry.register(
            "prometheus_target_sync_failed",
            "Total number of target sync failures",
            sync_failed.clone(),
        );
        Self {
            pool_sync,
            pool_targets,
            sync_length,
            exceeded_body_size_limit,
            interval_length,
            scrape_duration,
            missed_ticks,
            sync_failed,
        }
    }

    /// Deletes the series labeled with scrape job `job_name`, like Prometheus
    /// [`scrapePool.stop`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L302-L310)
    /// does for a job a reload dropped.
    ///
    /// Call it only for a job that no running [`ScrapeManager`](crate::scrape::ScrapeManager)
    /// or [`TargetRouter`](crate::scrape::TargetRouter) records: they resolve their series when
    /// the metrics are attached, so they would keep writing to series that are no longer
    /// exposed. The `interval` labeled histogram and the unlabeled metrics are shared by every
    /// job and stay, as in Prometheus.
    pub fn remove_job(&self, job_name: &str) {
        let job = JobLabels {
            scrape_job: job_name.to_owned(),
        };
        self.pool_sync.remove(&job);
        self.pool_targets.remove(&job);
        self.sync_length.remove(&job);
        self.missed_ticks.remove(&job);
        self.sync_failed.remove(&job);
    }

    /// Resolves the `prometheus_target_sync_failed_total` series of `job_name`.
    pub(crate) fn sync_failed(&self, job_name: &str) -> Counter {
        self.sync_failed.get_or_create_owned(&JobLabels {
            scrape_job: job_name.to_owned(),
        })
    }
}

/// Metric handles resolved for one scrape job, so the scrape path never hashes a label set.
#[cfg(feature = "metrics")]
#[derive(Debug)]
struct JobMetrics {
    pool_sync: Counter,
    pool_targets: Gauge,
    sync_length: Histogram,
    exceeded_body_size_limit: Counter,
    interval_length: Histogram,
    scrape_duration: Histogram,
    missed_ticks: Counter,
}

/// Records scrape metrics for one [`ScrapeManager`](crate::scrape::ScrapeManager).
///
/// Every method is a no-op when no [`ScrapeMetrics`] is attached or the `metrics` feature is off,
/// so call sites need no `cfg`.
#[derive(Debug, Default)]
pub(crate) struct ScrapeRecorder {
    #[cfg(feature = "metrics")]
    inner: Option<JobMetrics>,
}

impl ScrapeRecorder {
    #[cfg(feature = "metrics")]
    pub(crate) fn new(metrics: &ScrapeMetrics, job_name: &str, scrape_interval: Duration) -> Self {
        let job = JobLabels {
            scrape_job: job_name.to_owned(),
        };
        let interval = IntervalLabels {
            interval: go_duration_string(scrape_interval),
        };
        Self {
            inner: Some(JobMetrics {
                pool_sync: metrics.pool_sync.get_or_create_owned(&job),
                pool_targets: metrics.pool_targets.get_or_create_owned(&job),
                sync_length: metrics.sync_length.get_or_create_owned(&job),
                exceeded_body_size_limit: metrics.exceeded_body_size_limit.clone(),
                interval_length: metrics.interval_length.get_or_create_owned(&interval),
                scrape_duration: metrics.scrape_duration.clone(),
                missed_ticks: metrics.missed_ticks.get_or_create_owned(&job),
            }),
        }
    }

    /// Whether metrics are recorded, so callers skip bookkeeping only metrics read.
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

    /// Reads the clock when metrics are recorded, so the uninstrumented path reads none.
    pub(crate) fn start_timer(&self) -> Option<std::time::Instant> {
        self.enabled().then(std::time::Instant::now)
    }

    /// Records one target set sync, matching the end of Go `scrapePool.Sync`.
    pub(crate) fn sync(&self, targets: usize, took: Duration) {
        #[cfg(feature = "metrics")]
        if let Some(m) = &self.inner {
            m.pool_sync.inc();
            m.pool_targets
                .set(i64::try_from(targets).unwrap_or(i64::MAX));
            m.sync_length.observe(took.as_secs_f64());
        }
        #[cfg(not(feature = "metrics"))]
        let _ = (targets, took);
    }

    /// Records the time since the previous scrape of the same target started.
    pub(crate) fn interval(&self, since_last_start: Duration) {
        #[cfg(feature = "metrics")]
        if let Some(m) = &self.inner {
            m.interval_length.observe(since_last_start.as_secs_f64());
        }
        #[cfg(not(feature = "metrics"))]
        let _ = since_last_start;
    }

    /// Records a finished scrape attempt, whether or not it succeeded.
    pub(crate) fn scrape(&self, duration: Duration, body_too_large: bool) {
        #[cfg(feature = "metrics")]
        if let Some(m) = &self.inner {
            m.scrape_duration.observe(duration.as_secs_f64());
            if body_too_large {
                m.exceeded_body_size_limit.inc();
            }
        }
        #[cfg(not(feature = "metrics"))]
        let _ = (duration, body_too_large);
    }

    pub(crate) fn missed_ticks(&self, ticks: u64) {
        #[cfg(feature = "metrics")]
        if let Some(m) = &self.inner {
            m.missed_ticks.inc_by(ticks);
        }
        #[cfg(not(feature = "metrics"))]
        let _ = ticks;
    }
}

/// Formats `d` like Go `time.Duration.String`, which Prometheus uses for the `interval` label.
///
/// Ports [`Duration.String`](https://github.com/golang/go/blob/go1.25.0/src/time/time.go#L651-L715).
#[cfg_attr(not(feature = "metrics"), allow(dead_code))]
pub(crate) fn go_duration_string(d: Duration) -> String {
    let nanos = d.as_nanos();
    if nanos == 0 {
        return "0s".to_owned();
    }
    if nanos < 1_000_000_000 {
        let (prec, unit) = match nanos {
            n if n < 1_000 => (0, "ns"),
            n if n < 1_000_000 => (3, "µs"),
            _ => (6, "ms"),
        };
        return format!("{}{}", with_fraction(nanos, prec), unit);
    }
    let secs = nanos / 1_000_000_000;
    let frac = with_fraction(nanos % 1_000_000_000 + (secs % 60) * 1_000_000_000, 9);
    let (hours, minutes) = (secs / 3600, secs / 60 % 60);
    if hours > 0 {
        format!("{hours}h{minutes}m{frac}s")
    } else if minutes > 0 {
        format!("{minutes}m{frac}s")
    } else {
        format!("{frac}s")
    }
}

/// Prints `v / 10^prec` with trailing fractional zeros dropped, like Go `fmtFrac` + `fmtInt`.
#[cfg_attr(not(feature = "metrics"), allow(dead_code))]
fn with_fraction(v: u128, prec: u32) -> String {
    let scale = 10_u128.pow(prec);
    let (int, frac) = (v / scale, v % scale);
    if frac == 0 {
        return int.to_string();
    }
    let digits = format!("{frac:0width$}", width = prec as usize);
    format!("{int}.{}", digits.trim_end_matches('0'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recorder_without_metrics_is_disabled() {
        assert!(!ScrapeRecorder::default().enabled());
    }

    /// Spreads observations over far more than 100 schema 3 buckets, so the histogram has to
    /// lower its resolution to stay within Prometheus's `NativeHistogramMaxBucketNumber`.
    #[cfg(feature = "metrics")]
    #[test]
    fn native_histograms_cap_buckets_like_prometheus() {
        use prometheus_client::encoding::prometheus_protobuf;

        let mut registry = Registry::default();
        let histogram = classic_and_native_histogram();
        registry.register("h", "h", histogram.clone());
        for i in 0..400 {
            histogram.observe(1.1_f64.powi(i - 200));
        }
        let families = prometheus_protobuf::encode(&registry).unwrap();
        let encoded = families[0].metric[0].histogram.clone().unwrap();
        let buckets: u32 = encoded.positive_span.iter().map(|s| s.length).sum();
        assert!(encoded.schema < 3, "schema {}", encoded.schema);
        assert!(buckets <= 100, "{buckets} buckets");
        assert_eq!(encoded.sample_count, 400);
    }

    /// Cases from Go [`durationTests`](https://github.com/golang/go/blob/go1.25.0/src/time/time_test.go#L1013-L1034),
    /// limited to the non-negative durations a `std::time::Duration` can hold, plus the default
    /// scrape intervals.
    #[test]
    fn go_duration_string_matches_go() {
        let cases: &[(u128, &str)] = &[
            (0, "0s"),
            (1, "1ns"),
            (1_100, "1.1µs"),
            (2_200_000, "2.2ms"),
            (3_300_000_000, "3.3s"),
            (4 * 60_000_000_000 + 5_000_000_000, "4m5s"),
            (4 * 60_000_000_000 + 5_001_000_000, "4m5.001s"),
            (
                5 * 3_600_000_000_000 + 6 * 60_000_000_000 + 7_001_000_000,
                "5h6m7.001s",
            ),
            (8 * 60_000_000_000 + 1, "8m0.000000001s"),
            (
                u128::from(i64::MAX.cast_unsigned()),
                "2562047h47m16.854775807s",
            ),
            (15_000_000_000, "15s"),
            (60_000_000_000, "1m0s"),
            (3_600_000_000_000, "1h0m0s"),
            (999, "999ns"),
            (1_000, "1µs"),
            (1_000_000, "1ms"),
            (1_000_000_000, "1s"),
        ];
        for &(nanos, want) in cases {
            let d = Duration::from_nanos(u64::try_from(nanos).expect("fits u64"));
            assert_eq!(go_duration_string(d), want, "{nanos}ns");
        }
    }
}
