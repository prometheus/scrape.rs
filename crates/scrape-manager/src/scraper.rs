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
use std::time::Duration;

use futures_util::future::{join_all, select};
use tokio::sync::mpsc;

use crate::config::{Config, ScrapeConfig as YamlScrapeConfig};
use crate::discovery::{Discoverer, resolve_static_configs};
use crate::discovery::{
    DiscoveryConfigs, DiscoveryError, DiscoveryManager, DnsDiscovery, DnsSdConfig,
    KubernetesPodDiscovery, KubernetesRole, KubernetesSdConfig, RefreshFuture, TargetGroup,
};
#[cfg(feature = "arrow")]
use crate::scrape::ArrowScrapeSink;
use crate::scrape::{
    RawScrapeSink, ScrapeCommand, ScrapeControl, ScrapeError, ScrapeManager, TargetObserver,
    TargetRouter,
};

/// How often [`Scraper`] polls a `kubernetes_sd_configs` provider.
///
/// Prometheus watches the API server and has no such interval; [`KubernetesPodDiscovery`] polls,
/// and 30s is the default proposed in
/// [#78](https://github.com/prometheus/scrape.rs/issues/78).
const KUBERNETES_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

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
/// feature, drives all of them on the calling task until
/// [`ShutdownHandle::shutdown`] or until the sink returns
/// [`ControlFlow::Break`](std::ops::ControlFlow::Break) from every job.
///
/// Callers that need a different layout, such as discovery on a coordinator thread and scrape
/// managers on per-core workers, build those pieces themselves and connect them with
/// [`TargetRouter`].
///
/// # Service discovery
///
/// - `static_configs` of a job form one provider, like Go's `StaticConfig`, whose groups have
///   sources `"0"`, `"1"`, and so on.
/// - `dns_sd_configs` use [`DnsDiscovery`], polled at each config's `refresh_interval`.
/// - `kubernetes_sd_configs` with `role: pod` use [`KubernetesPodDiscovery`], polled every 30s.
/// - Equal `dns_sd_configs` or `kubernetes_sd_configs` in several jobs share one provider, so
///   they are polled once, like Go's `registerProviders`.
/// - Providers are named `<mechanism>/<n>`, numbered in creation order across jobs, as in Go.
///   The name reaches [`TargetObserver::on_refresh_error`].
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
/// # Threading
///
/// No task is spawned. The `run_*` futures are `Send` when the sink is `Sync` and its futures
/// are `Send`, and otherwise run on a `tokio::task::LocalSet` or the task that owns them, like
/// [`ScrapeManager`]'s own `run_*` futures.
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
    /// setting this crate cannot run yet, or a discoverer or HTTP client cannot be built.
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
        for planned in plan_providers(scrape_configs)? {
            let first_job = planned.jobs[0].clone();
            let discovery_err = |source| ScraperBuildError::Discovery {
                job: first_job.clone(),
                source,
            };
            let (interval, discoverer): (Duration, Box<dyn Discoverer + Send>) =
                match planned.config {
                    ProviderConfig::Static(groups) => {
                        (Duration::MAX, Box::new(StaticDiscovery(Some(groups))))
                    }
                    ProviderConfig::Dns(cfg) => (
                        cfg.refresh_interval,
                        Box::new(DnsDiscovery::new(cfg).map_err(discovery_err)?),
                    ),
                    ProviderConfig::Kubernetes(cfg) => (
                        KUBERNETES_REFRESH_INTERVAL,
                        Box::new(KubernetesPodDiscovery::new(*cfg).map_err(discovery_err)?),
                    ),
                };
            discovery.add_provider(planned.name, planned.jobs, interval, discoverer);
        }

        let mut router = TargetRouter::new();
        let mut managers = Vec::with_capacity(scrape_configs.len());
        let mut receivers = Vec::with_capacity(scrape_configs.len());
        let mut controls = Vec::with_capacity(scrape_configs.len());
        for scfg in scrape_configs {
            let manager =
                ScrapeManager::with_reqwest(scfg.to_runtime_scrape_config()).map_err(|source| {
                    ScraperBuildError::Scrape {
                        job: scfg.job_name.clone(),
                        source,
                    }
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

/// Reports a job's `static_configs` once, like Go's `staticDiscoverer`.
struct StaticDiscovery(Option<Vec<TargetGroup>>);

impl Discoverer for StaticDiscovery {
    fn refresh(&mut self) -> RefreshFuture<'_> {
        let groups = self.0.take().unwrap_or_default();
        Box::pin(async move { Ok(groups) })
    }
}

#[derive(Debug, PartialEq)]
enum ProviderConfig {
    Static(Vec<TargetGroup>),
    Dns(DnsSdConfig),
    Kubernetes(Box<KubernetesSdConfig>),
}

#[derive(Debug, PartialEq)]
struct PlannedProvider {
    name: String,
    jobs: Vec<String>,
    config: ProviderConfig,
}

/// Plans one provider per service discovery config, mirroring Prometheus
/// [`Manager.registerProviders`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager.go#L526-L574).
fn plan_providers(
    scrape_configs: &[YamlScrapeConfig],
) -> Result<Vec<PlannedProvider>, ScraperBuildError> {
    let mut planned: Vec<PlannedProvider> = Vec::new();
    for scfg in scrape_configs {
        let job = &scfg.job_name;
        let sd = &scfg.service_discovery_configs;
        check_supported(job, sd)?;

        let mut added = false;
        let mut add = |planned: &mut Vec<PlannedProvider>, mechanism: &str, config| {
            added = true;
            // NOTE: only DNS and Kubernetes configs are shared, and a configuration has few of
            // them, so a linear scan stays cheap. Static configs are per job.
            if !matches!(config, ProviderConfig::Static(_))
                && let Some(existing) = planned.iter_mut().find(|p| p.config == config)
            {
                if !existing.jobs.contains(job) {
                    existing.jobs.push(job.clone());
                }
                return;
            }
            let name = format!("{mechanism}/{}", planned.len());
            planned.push(PlannedProvider {
                name,
                jobs: vec![job.clone()],
                config,
            });
        };

        for cfg in &sd.dns_sd_configs {
            add(&mut planned, "dns", ProviderConfig::Dns(cfg.clone()));
        }
        for cfg in &sd.kubernetes_sd_configs {
            add(
                &mut planned,
                "kubernetes",
                ProviderConfig::Kubernetes(Box::new(cfg.clone())),
            );
        }
        // Go appends the coalesced static configs after every other mechanism of the job.
        if !sd.static_configs.is_empty() {
            let groups = resolve_static_configs(&sd.static_configs);
            add(&mut planned, "static", ProviderConfig::Static(groups));
        }
        if !added {
            planned.push(PlannedProvider {
                name: format!("static/{}", planned.len()),
                jobs: vec![job.clone()],
                config: ProviderConfig::Static(Vec::new()),
            });
        }
    }
    Ok(planned)
}

/// Fails on the first mechanism of `job` that [`Scraper`] cannot run.
fn check_supported(job: &str, sd: &DiscoveryConfigs) -> Result<(), ScraperBuildError> {
    // Destructured without `..` so that a new mechanism must be classified here.
    let DiscoveryConfigs {
        static_configs: _,
        dns_sd_configs: _,
        kubernetes_sd_configs,
        aws_sd_configs,
        azure_sd_configs,
        consul_sd_configs,
        digitalocean_sd_configs,
        docker_sd_configs,
        dockerswarm_sd_configs,
        ec2_sd_configs,
        ecs_sd_configs,
        elasticache_sd_configs,
        eureka_sd_configs,
        file_sd_configs,
        gce_sd_configs,
        hetzner_sd_configs,
        http_sd_configs,
        ionos_sd_configs,
        kuma_sd_configs,
        lightsail_sd_configs,
        linode_sd_configs,
        marathon_sd_configs,
        msk_sd_configs,
        nerve_sd_configs,
        nomad_sd_configs,
        oci_sd_configs,
        openstack_sd_configs,
        outscale_sd_configs,
        ovhcloud_sd_configs,
        puppetdb_sd_configs,
        rds_sd_configs,
        scaleway_sd_configs,
        serverset_sd_configs,
        stackit_sd_configs,
        triton_sd_configs,
        uyuni_sd_configs,
        vultr_sd_configs,
    } = sd;

    let unsupported = [
        ("aws_sd_configs", aws_sd_configs.is_empty()),
        ("azure_sd_configs", azure_sd_configs.is_empty()),
        ("consul_sd_configs", consul_sd_configs.is_empty()),
        (
            "digitalocean_sd_configs",
            digitalocean_sd_configs.is_empty(),
        ),
        ("docker_sd_configs", docker_sd_configs.is_empty()),
        ("dockerswarm_sd_configs", dockerswarm_sd_configs.is_empty()),
        ("ec2_sd_configs", ec2_sd_configs.is_empty()),
        ("ecs_sd_configs", ecs_sd_configs.is_empty()),
        ("elasticache_sd_configs", elasticache_sd_configs.is_empty()),
        ("eureka_sd_configs", eureka_sd_configs.is_empty()),
        ("file_sd_configs", file_sd_configs.is_empty()),
        ("gce_sd_configs", gce_sd_configs.is_empty()),
        ("hetzner_sd_configs", hetzner_sd_configs.is_empty()),
        ("http_sd_configs", http_sd_configs.is_empty()),
        ("ionos_sd_configs", ionos_sd_configs.is_empty()),
        ("kuma_sd_configs", kuma_sd_configs.is_empty()),
        ("lightsail_sd_configs", lightsail_sd_configs.is_empty()),
        ("linode_sd_configs", linode_sd_configs.is_empty()),
        ("marathon_sd_configs", marathon_sd_configs.is_empty()),
        ("msk_sd_configs", msk_sd_configs.is_empty()),
        ("nerve_sd_configs", nerve_sd_configs.is_empty()),
        ("nomad_sd_configs", nomad_sd_configs.is_empty()),
        ("oci_sd_configs", oci_sd_configs.is_empty()),
        ("openstack_sd_configs", openstack_sd_configs.is_empty()),
        ("outscale_sd_configs", outscale_sd_configs.is_empty()),
        ("ovhcloud_sd_configs", ovhcloud_sd_configs.is_empty()),
        ("puppetdb_sd_configs", puppetdb_sd_configs.is_empty()),
        ("rds_sd_configs", rds_sd_configs.is_empty()),
        ("scaleway_sd_configs", scaleway_sd_configs.is_empty()),
        ("serverset_sd_configs", serverset_sd_configs.is_empty()),
        ("stackit_sd_configs", stackit_sd_configs.is_empty()),
        ("triton_sd_configs", triton_sd_configs.is_empty()),
        ("uyuni_sd_configs", uyuni_sd_configs.is_empty()),
        ("vultr_sd_configs", vultr_sd_configs.is_empty()),
    ];
    if let Some((mechanism, _)) = unsupported.iter().find(|(_, empty)| !empty) {
        return Err(ScraperBuildError::UnsupportedDiscovery {
            job: job.to_owned(),
            mechanism: (*mechanism).to_owned(),
        });
    }

    if let Some(cfg) = kubernetes_sd_configs
        .iter()
        .find(|cfg| cfg.role != Some(KubernetesRole::Pod))
    {
        let role = cfg.role.map_or("", KubernetesRole::as_str);
        return Err(ScraperBuildError::UnsupportedDiscovery {
            job: job.to_owned(),
            mechanism: format!("kubernetes_sd_configs with role {role:?}"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::load;

    fn scrape_configs(yaml: &str) -> Vec<YamlScrapeConfig> {
        load(yaml, false)
            .expect("valid config")
            .get_scrape_configs()
            .expect("scrape configs")
    }

    fn summary(planned: &[PlannedProvider]) -> Vec<(&str, Vec<&str>)> {
        planned
            .iter()
            .map(|p| (p.name.as_str(), p.jobs.iter().map(String::as_str).collect()))
            .collect()
    }

    #[test]
    fn plans_providers_like_register_providers() {
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: a
  static_configs:
  - targets: ['h1:9100']
  - targets: ['h2:9100']
    labels: {env: prød}
  dns_sd_configs:
  - names: [nodes.example.com]
    type: A
    port: 9100
- job_name: b
  dns_sd_configs:
  - names: [nodes.example.com]
    type: A
    port: 9100
  - names: [nodes.example.com]
    type: A
    port: 9100
  - names: [other.example.com]
    type: A
    port: 9100
- job_name: c
",
        );
        let planned = plan_providers(&configs).expect("supported");
        assert_eq!(
            summary(&planned),
            [
                ("dns/0", vec!["a", "b"]),
                ("static/1", vec!["a"]),
                ("dns/2", vec!["b"]),
                ("static/3", vec!["c"]),
            ]
        );

        let ProviderConfig::Static(groups) = &planned[1].config else {
            panic!("expected static groups");
        };
        let sources: Vec<&str> = groups.iter().map(|g| g.source.as_str()).collect();
        assert_eq!(sources, ["0", "1"]);
        assert_eq!(
            groups[1].labels.get("env").map(String::as_str),
            Some("prød")
        );
        assert_eq!(planned[3].config, ProviderConfig::Static(Vec::new()));
    }

    #[test]
    fn equal_static_configs_stay_per_job() {
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: a
  static_configs: [{targets: ['h:9100']}]
- job_name: b
  static_configs: [{targets: ['h:9100']}]
",
        );
        let planned = plan_providers(&configs).expect("supported");
        assert_eq!(
            summary(&planned),
            [("static/0", vec!["a"]), ("static/1", vec!["b"])]
        );
    }

    #[test]
    fn shares_equal_kubernetes_pod_configs() {
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: a
  kubernetes_sd_configs: [{role: pod, api_server: 'https://k8s.example:6443'}]
- job_name: b
  kubernetes_sd_configs:
  - {role: pod, api_server: 'https://k8s.example:6443'}
  - {role: pod, api_server: 'https://k8s.example:6443', namespaces: {names: [prod]}}
",
        );
        let planned = plan_providers(&configs).expect("supported");
        assert_eq!(
            summary(&planned),
            [
                ("kubernetes/0", vec!["a", "b"]),
                ("kubernetes/1", vec!["b"])
            ]
        );
    }

    #[test]
    fn rejects_unsupported_kubernetes_roles() {
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: nodes
  kubernetes_sd_configs: [{role: node, api_server: 'https://k8s.example:6443'}]
",
        );
        let err = plan_providers(&configs).expect_err("node role");
        assert!(
            matches!(
                &err,
                ScraperBuildError::UnsupportedDiscovery { job, mechanism }
                    if job == "nodes" && mechanism == "kubernetes_sd_configs with role \"node\""
            ),
            "{err:?}"
        );
    }

    #[test]
    fn rejects_unsupported_mechanisms() {
        for (yaml, mechanism) in [
            (
                "file_sd_configs: [{files: ['targets.json']}]",
                "file_sd_configs",
            ),
            (
                "consul_sd_configs: [{server: 'localhost:8500'}]",
                "consul_sd_configs",
            ),
            (
                "http_sd_configs: [{url: 'http://sd.example/targets'}]",
                "http_sd_configs",
            ),
        ] {
            let configs = scrape_configs(&format!(
                "scrape_configs:\n- job_name: j\n  static_configs: [{{targets: ['h:1']}}]\n  {yaml}\n"
            ));
            let err = plan_providers(&configs).expect_err(mechanism);
            assert!(
                matches!(
                    &err,
                    ScraperBuildError::UnsupportedDiscovery { job, mechanism: m }
                        if job == "j" && m == mechanism
                ),
                "{err:?}"
            );
        }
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
    fn from_config_loads_and_reports_scrape_config_files() {
        crate::install_test_crypto_provider();
        let dir = std::env::temp_dir().join(format!("scraper-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let file = dir.join("jobs.yml");
        std::fs::write(&file, "scrape_configs:\n- job_name: from-file\n").expect("write");
        let pattern = dir.join("*.yml").to_string_lossy().into_owned();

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
        std::fs::remove_dir_all(&dir).expect("cleanup");
        assert!(
            matches!(&err, ScraperBuildError::Config(msg) if msg.contains("multiple scrape configs")),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn static_discovery_reports_its_groups_once() {
        let group = TargetGroup {
            source: "0".to_owned(),
            ..TargetGroup::default()
        };
        let mut discovery = StaticDiscovery(Some(vec![group.clone()]));
        assert_eq!(discovery.refresh().await.expect("ok"), [group]);
        assert!(discovery.refresh().await.expect("ok").is_empty());
    }
}
