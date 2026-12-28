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

//! Config-driven default that runs discovery and every scrape job from one future.

use std::future::pending;
use std::pin::pin;

use futures_util::future::{join_all, select};
use tokio::sync::mpsc;

use crate::config::{Config, ScrapeConfig as YamlScrapeConfig};
use crate::discovery::{ApplyConfigError, DiscoveryError, DiscoveryManager};
use crate::http_config::{HttpClientConfig, HttpConfigError};
#[cfg(feature = "arrow")]
use crate::scrape::ArrowScrapeSink;
use crate::scrape::{
    RawScrapeSink, ReqwestFetcher, ScrapeCommand, ScrapeControl, ScrapeError, ScrapeManager,
    TargetObserver, TargetRouter,
};

/// Error returned by [`Scraper::from_config`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ScraperBuildError {
    /// Loading the scrape configs, including `scrape_config_files`, failed.
    #[error("{0}")]
    Config(String),
    /// The job uses a service discovery mechanism this crate does not implement yet.
    #[error("scrape job {job:?}: {mechanism} is not supported yet")]
    UnsupportedDiscovery {
        /// Name of the scrape job.
        job: String,
        /// The YAML key of the mechanism, such as `file_sd_configs`, with the Kubernetes role
        /// when the role is the unsupported part.
        mechanism: String,
    },
    /// The job sets HTTP client settings (authentication, TLS, proxy, headers, redirects, or
    /// HTTP/2) that scrapes do not apply yet.
    #[error(
        "scrape job {job:?}: HTTP client settings such as authentication and TLS are not applied to scrapes yet"
    )]
    UnsupportedHttpClientConfig {
        /// Name of the scrape job.
        job: String,
    },
    /// A service discovery mechanism could not be built.
    #[error("scrape job {job:?}: {source}")]
    Discovery {
        /// Name of the first scrape job that uses the mechanism.
        job: String,
        /// The underlying error.
        #[source]
        source: DiscoveryError,
    },
    /// The HTTP client shared by every scrape job could not be built.
    #[error("building the scrape HTTP client: {0}")]
    HttpClient(#[source] HttpConfigError),
    /// The job's [`ScrapeManager`] could not be built.
    #[error("scrape job {job:?}: {source}")]
    Scrape {
        /// Name of the scrape job.
        job: String,
        /// The underlying error.
        #[source]
        source: ScrapeError,
    },
}

/// Runs service discovery and every scrape job of a Prometheus configuration as one future.
///
/// This is the default for callers who start from a Prometheus YAML configuration and want
/// scraped data, mirroring what Prometheus wires together from `discovery.Manager` and
/// `scrape.Manager`. [`from_config`](Self::from_config) builds a [`DiscoveryManager`] with one
/// provider per service discovery config, one [`ScrapeManager`] per scrape job, and a
/// [`TargetRouter`] between them; [`run_raw`](Self::run_raw), or `run_arrow` with the `arrow`
/// feature, drives all of them on the calling task until [`ShutdownHandle::shutdown`] or until
/// every job has stopped after its sink returned
/// [`ControlFlow::Break`](std::ops::ControlFlow::Break).
///
/// Callers that need a different layout, such as discovery on a coordinator thread and scrape
/// managers on per-core workers, build those pieces themselves and connect them with
/// [`TargetRouter`].
///
/// # Service discovery
///
/// - `static_configs` of a job form one provider, like Go's `StaticConfig`, whose groups have
///   sources `"0"`, `"1"`, and so on.
/// - `dns_sd_configs` use [`DnsDiscovery`](crate::discovery::DnsDiscovery), polled at each
///   config's `refresh_interval`.
/// - `kubernetes_sd_configs` with `role: pod` use
///   [`KubernetesPodDiscovery`](crate::discovery::KubernetesPodDiscovery), polled every 30s.
/// - Equal configs in several jobs share one provider, so they are polled once, like Go's
///   `registerProviders`.
/// - Providers are named `<mechanism>/<n>` like in Go, numbered in creation order across jobs in
///   the order of [`Config::get_scrape_configs`]. Go walks the jobs in map order, so its numbers
///   can differ between runs. The name reaches [`TargetObserver::on_refresh_error`].
/// - A job with no discovery config gets an empty static provider, so it has no targets.
///
/// Any other mechanism, or another Kubernetes role, fails with
/// [`ScraperBuildError::UnsupportedDiscovery`] rather than leaving the job with no targets.
///
/// # Scrape settings
///
/// Each job's [`ScrapeManager`] uses
/// [`to_runtime_scrape_config`](YamlScrapeConfig::to_runtime_scrape_config), so the settings it
/// does not carry, such as limits, `honor_labels`, and `metric_relabel_configs`, are not applied.
/// A job that sets HTTP client settings fails with
/// [`ScraperBuildError::UnsupportedHttpClientConfig`] instead of scraping without them.
///
/// Every target's labels include `job`, so one sink can tell jobs apart.
///
/// All jobs share one HTTP client built from [`HttpClientConfig::default`], which uses `rustls`
/// and ignores proxy environment variables, like Go with `proxy_from_environment: false`.
///
/// # Threading
///
/// No task is spawned. `Scraper<O>` is `Send` when `O` is. The `run_*` futures are `Send` when
/// `O` is `Send + Sync`, the sink is `Sync`, and the sink's futures are `Send`. Otherwise they run
/// on a `tokio::task::LocalSet` or the task that owns them, like [`ScrapeManager`]'s own `run_*`
/// futures.
///
/// # Example
///
/// ```no_run
/// # use prometheus_scrape_manager::Scraper;
/// # use prometheus_scrape_manager::scrape::RawScrapeSink;
/// # async fn run(sink: impl RawScrapeSink) -> Result<(), Box<dyn std::error::Error>> {
/// let config = prometheus_scrape_manager::config::load_file("prometheus.yml", false, false)?;
/// let scraper = Scraper::from_config(&config)?;
/// let shutdown = scraper.shutdown_handle();
/// tokio::spawn(async move {
///     tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
///     shutdown.shutdown();
/// });
/// scraper.run_raw(&sink).await;
/// # Ok(())
/// # }
/// ```
pub struct Scraper<O = ()> {
    discovery: DiscoveryManager,
    router: TargetRouter<O>,
    managers: Vec<ScrapeManager>,
    receivers: Vec<mpsc::UnboundedReceiver<ScrapeCommand>>,
    shutdown: ShutdownHandle,
}

/// Stops a running [`Scraper`]. Cheap to clone and `Send`.
#[derive(Clone, Debug)]
pub struct ShutdownHandle {
    controls: Vec<ScrapeControl>,
}

impl ShutdownHandle {
    /// Asks every scrape job to stop. The `run_*` future of the [`Scraper`] returns once all of
    /// them have.
    pub fn shutdown(&self) {
        for control in &self.controls {
            // NOTE: `false` means that job has already stopped.
            let _ = control.shutdown();
        }
    }
}

impl Scraper {
    /// Builds discovery and one [`ScrapeManager`] per scrape job of `config`, including the jobs
    /// in `scrape_config_files`.
    ///
    /// `config` must come from [`config::load`](crate::config::load) or
    /// [`config::load_file`](crate::config::load_file), which validate the scrape configs and
    /// fill unset values from `global`.
    ///
    /// # Errors
    ///
    /// Returns [`ScraperBuildError`] if `scrape_config_files` cannot be loaded, a job uses a
    /// setting this crate cannot run yet, or a discoverer, the HTTP client, or a scrape job cannot
    /// be built.
    ///
    /// # Panics
    ///
    /// Panics if the `rustls-aws-lc-rs` feature is disabled (and nothing else enables
    /// `reqwest/rustls`) and no process-wide `rustls::crypto::CryptoProvider` has been installed.
    pub fn from_config(config: &Config) -> Result<Self, ScraperBuildError> {
        let scrape_configs = config
            .get_scrape_configs()
            .map_err(ScraperBuildError::Config)?;
        Self::from_scrape_configs(&scrape_configs)
    }

    fn from_scrape_configs(scrape_configs: &[YamlScrapeConfig]) -> Result<Self, ScraperBuildError> {
        for scfg in scrape_configs {
            if !scfg.http_client_config.is_default() {
                // TODO(#75): drop once `ReqwestFetcher` applies `http_client_config`.
                return Err(ScraperBuildError::UnsupportedHttpClientConfig {
                    job: scfg.job_name.clone(),
                });
            }
        }

        let mut discovery = DiscoveryManager::new();
        discovery
            .apply_config(
                scrape_configs
                    .iter()
                    .map(|scfg| (scfg.job_name.as_str(), &scfg.service_discovery_configs)),
            )
            .map_err(|err| match err {
                ApplyConfigError::Unsupported { job, mechanism } => {
                    ScraperBuildError::UnsupportedDiscovery { job, mechanism }
                }
                ApplyConfigError::Provider { job, source } => {
                    ScraperBuildError::Discovery { job, source }
                }
            })?;

        let mut router = TargetRouter::new();
        let mut managers = Vec::with_capacity(scrape_configs.len());
        let mut receivers = Vec::with_capacity(scrape_configs.len());
        let mut controls = Vec::with_capacity(scrape_configs.len());
        // NOTE: built on the first job, so a config without jobs needs no crypto provider.
        let mut client: Option<reqwest::Client> = None;
        for scfg in scrape_configs {
            let client = if let Some(client) = &client {
                client.clone()
            } else {
                // TODO(#75): build each job's client from its `http_client_config`.
                let built = HttpClientConfig::default()
                    .build_client()
                    .map_err(ScraperBuildError::HttpClient)?;
                client.insert(built).clone()
            };
            let config = scfg.to_runtime_scrape_config();
            let manager = ReqwestFetcher::with_client(client, &config)
                .and_then(|fetcher| ScrapeManager::new(config, fetcher))
                .map_err(|source| ScraperBuildError::Scrape {
                    job: scfg.job_name.clone(),
                    source,
                })?;
            let (control, rx) = ScrapeControl::channel();
            router.add_job(
                scfg.to_target_populate_config(),
                scfg.relabel_configs.clone(),
                control.clone(),
            );
            managers.push(manager);
            receivers.push(rx);
            controls.push(control);
        }

        Ok(Self {
            discovery,
            router,
            managers,
            receivers,
            shutdown: ShutdownHandle { controls },
        })
    }
}

impl<O> Scraper<O> {
    /// Sends target and discovery errors to `observer` instead of discarding them.
    #[must_use]
    pub fn with_observer<P: TargetObserver>(self, observer: P) -> Scraper<P> {
        Scraper {
            discovery: self.discovery,
            router: self.router.with_observer(observer),
            managers: self.managers,
            receivers: self.receivers,
            shutdown: self.shutdown,
        }
    }

    /// Returns a handle that stops the running [`Scraper`].
    #[must_use]
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.shutdown.clone()
    }
}

impl<O: TargetObserver> Scraper<O> {
    /// Runs discovery and every scrape job, handing raw payloads to `sink`.
    ///
    /// Returns once every job has stopped, through [`ShutdownHandle::shutdown`] or a
    /// [`ControlFlow::Break`](std::ops::ControlFlow::Break) from `sink` in each job, and
    /// immediately when the configuration has no scrape jobs.
    ///
    /// A job with no targets, for example because relabeling dropped them all, never calls
    /// `sink`, so it never stops on a `Break`. To stop the whole scraper from `sink`, call
    /// [`ShutdownHandle::shutdown`] there.
    pub async fn run_raw<S: RawScrapeSink>(self, sink: &S) {
        let Self {
            mut discovery,
            router,
            managers,
            receivers,
            shutdown: _,
        } = self;
        let scrapes = join_all(
            managers
                .iter()
                .zip(receivers)
                .map(|(manager, rx)| manager.run_raw(Vec::new(), rx, sink)),
        );
        run_until_scrapes_end(&mut discovery, &router, scrapes).await;
    }

    /// Runs discovery and every scrape job, decoding payloads to Arrow for `sink`.
    ///
    /// Returns under the same conditions as [`run_raw`](Self::run_raw).
    #[cfg(feature = "arrow")]
    pub async fn run_arrow<S: ArrowScrapeSink>(self, sink: &S) {
        let Self {
            mut discovery,
            router,
            managers,
            receivers,
            shutdown: _,
        } = self;
        let scrapes = join_all(
            managers
                .iter()
                .zip(receivers)
                .map(|(manager, rx)| manager.run_arrow(Vec::new(), rx, sink)),
        );
        run_until_scrapes_end(&mut discovery, &router, scrapes).await;
    }
}

/// Drives discovery alongside `scrapes` and returns when `scrapes` does.
///
/// Dropping the discovery future once the scrape loops have exited is safe:
/// [`DiscoveryManager::run`] keeps every delta it has taken across cancellation.
async fn run_until_scrapes_end<O: TargetObserver>(
    discovery: &mut DiscoveryManager,
    router: &TargetRouter<O>,
    scrapes: impl Future<Output = Vec<()>>,
) {
    let discover = async {
        discovery.run(router).await;
        // NOTE: discovery stops once every job has exited; the scrape side decides when to return.
        pending::<()>().await;
    };
    let _ = select(pin!(scrapes), pin!(discover)).await;
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::config::load;

    fn scrape_configs(yaml: &str) -> Vec<YamlScrapeConfig> {
        load(yaml, false)
            .expect("valid config")
            .get_scrape_configs()
            .expect("scrape configs")
    }

    #[test]
    fn rejects_http_client_settings_scrapes_would_ignore() {
        crate::install_test_crypto_provider();
        for setting in [
            "basic_auth: {username: u, password: p}",
            "tls_config: {insecure_skip_verify: true}",
            "follow_redirects: false",
        ] {
            let configs = scrape_configs(&format!(
                "scrape_configs:\n- job_name: j\n  {setting}\n  static_configs: [{{targets: ['h:1']}}]\n"
            ));
            let err = Scraper::from_scrape_configs(&configs)
                .err()
                .expect("rejected");
            assert!(
                matches!(&err, ScraperBuildError::UnsupportedHttpClientConfig { job } if job == "j"),
                "{setting}: {err:?}"
            );
        }
    }

    #[test]
    fn builds_one_manager_per_job() {
        crate::install_test_crypto_provider();
        let configs = scrape_configs(
            r"
global: {scrape_interval: 30s}
scrape_configs:
- job_name: a
  static_configs: [{targets: ['h:9100']}]
- job_name: b
  scrape_interval: 5s
",
        );
        let scraper = Scraper::from_scrape_configs(&configs).expect("builds");
        let jobs: Vec<(&str, Duration)> = scraper
            .managers
            .iter()
            .map(|m| (m.config().job_name.as_str(), m.config().scrape_interval))
            .collect();
        assert_eq!(
            jobs,
            [
                ("a", Duration::from_secs(30)),
                ("b", Duration::from_secs(5))
            ]
        );
        assert_eq!(scraper.receivers.len(), 2);
        assert_eq!(scraper.shutdown.controls.len(), 2);
    }

    #[test]
    fn builds_dns_and_kubernetes_providers() {
        crate::install_test_crypto_provider();
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: dns
  dns_sd_configs: [{names: [nodes.example.com], type: A, port: 9100}]
- job_name: pods
  kubernetes_sd_configs: [{role: pod, api_server: 'https://k8s.example:6443'}]
",
        );
        let scraper = Scraper::from_scrape_configs(&configs).expect("builds");
        assert_eq!(scraper.managers.len(), 2);
    }

    #[test]
    fn reports_discovery_errors_against_the_first_job() {
        crate::install_test_crypto_provider();
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: a
  kubernetes_sd_configs: [{role: pod, kubeconfig_file: /etc/kubeconfig}]
- job_name: b
  kubernetes_sd_configs: [{role: pod, kubeconfig_file: /etc/kubeconfig}]
",
        );
        let err = Scraper::from_scrape_configs(&configs)
            .err()
            .expect("kubeconfig_file is rejected");
        assert!(
            matches!(
                &err,
                ScraperBuildError::Discovery { job, source }
                    if job == "a" && source.to_string().contains("kubeconfig_file")
            ),
            "{err:?}"
        );
    }

    #[test]
    fn reports_scrape_errors_against_their_job() {
        crate::install_test_crypto_provider();
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: ok
- job_name: yearly
  scrape_interval: 2y
",
        );
        let err = Scraper::from_scrape_configs(&configs)
            .err()
            .expect("interval too long");
        assert!(
            matches!(
                &err,
                ScraperBuildError::Scrape { job, source: ScrapeError::InvalidConfig(msg) }
                    if job == "yearly" && msg.contains("scrape_interval")
            ),
            "{err:?}"
        );
    }

    #[test]
    fn scraper_and_run_futures_are_send() {
        struct SyncSink;
        impl RawScrapeSink for SyncSink {
            async fn on_raw_scrape(
                &self,
                _target: &crate::scrape::ScrapeTarget,
                _result: Result<crate::scrape::FetchedScrape, ScrapeError>,
            ) -> std::ops::ControlFlow<()> {
                std::ops::ControlFlow::Continue(())
            }
        }
        #[cfg(feature = "arrow")]
        impl ArrowScrapeSink for SyncSink {
            async fn on_batch(
                &self,
                _target: &crate::scrape::ScrapeTarget,
                _scrape_timestamp_ms: i64,
                _records: prometheus_expfmt::arrow::OtapMetricRecords,
            ) -> std::ops::ControlFlow<()> {
                std::ops::ControlFlow::Continue(())
            }
        }
        fn assert_send<T: Send>(_: &T) {}
        /// `Scraper<O>` is `Send` for any `O: Send`.
        fn assert_scraper_send<O: Send>(scraper: &Scraper<O>) {
            assert_send(scraper);
        }
        /// The `run_*` futures are `Send` for any `O: TargetObserver + Send + Sync`.
        fn assert_runs_send<O: TargetObserver + Send + Sync>(build: impl Fn() -> Scraper<O>) {
            let sink = SyncSink;
            assert_send(&build().run_raw(&sink));
            #[cfg(feature = "arrow")]
            assert_send(&build().run_arrow(&sink));
        }

        let scraper = Scraper::from_scrape_configs(&[]).expect("builds");
        assert_scraper_send(&scraper);
        assert_send(&scraper.shutdown_handle());
        assert_runs_send(|| Scraper::from_scrape_configs(&[]).expect("builds"));
    }

    /// A temporary directory that is removed on drop, even when an assertion fails.
    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("scrape-rs-scraper-{}-{id}", std::process::id()));
            // NOTE: a reused PID can leave a stale directory behind, so start from an empty one.
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn from_config_loads_and_reports_scrape_config_files() {
        crate::install_test_crypto_provider();
        let dir = TempDir::new();
        let file = dir.0.join("jobs.yml");
        std::fs::write(&file, "scrape_configs:\n- job_name: from-file\n").expect("write");
        let pattern = dir.0.join("*.yml").to_string_lossy().into_owned();

        let mut config = load("scrape_configs: [{job_name: main}]\n", false).expect("valid");
        config.scrape_config_files = vec![pattern.clone()];
        let scraper = Scraper::from_config(&config).expect("builds");
        let jobs: Vec<&str> = scraper
            .managers
            .iter()
            .map(|m| m.config().job_name.as_str())
            .collect();
        assert_eq!(jobs, ["main", "from-file"]);

        let mut config = load("scrape_configs: [{job_name: from-file}]\n", false).expect("valid");
        config.scrape_config_files = vec![pattern];
        let err = Scraper::from_config(&config).err().expect("duplicate job");
        assert!(
            matches!(&err, ScraperBuildError::Config(msg) if msg.contains("multiple scrape configs")),
            "{err:?}"
        );
    }
}
