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

use std::collections::HashMap;
use std::future::pending;
use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::pin::pin;
use std::time::Duration;

use futures_util::future::{join_all, select};
use tokio::sync::mpsc;

use crate::config::{Config, ScrapeConfig as YamlScrapeConfig};
use crate::discovery::{Discoverer, resolve_static_configs};
use crate::discovery::{
    DiscoveryConfigs, DiscoveryError, DiscoveryManager, DnsDiscovery, DnsSdConfig, HttpDiscovery,
    HttpSdConfig, KubernetesAttachMetadataConfig, KubernetesNamespaceDiscovery,
    KubernetesPodDiscovery, KubernetesRole, KubernetesSdConfig, KubernetesSelectorConfig,
    RefreshFuture, TargetGroup,
};
use crate::http_config::{HttpClientConfig, HttpConfigError};
#[cfg(feature = "arrow")]
use crate::scrape::ArrowScrapeSink;
use crate::scrape::{
    RawScrapeSink, ReqwestFetcher, ScrapeCommand, ScrapeControl, ScrapeError, ScrapeManager,
    TargetObserver, TargetRouter,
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
/// - `dns_sd_configs` use [`DnsDiscovery`], polled at each config's `refresh_interval`.
/// - `http_sd_configs` use [`HttpDiscovery`], polled at each config's `refresh_interval`.
/// - `kubernetes_sd_configs` with `role: pod` use [`KubernetesPodDiscovery`], polled every 30s.
/// - Equal `dns_sd_configs`, `http_sd_configs`, or `kubernetes_sd_configs` in several jobs share
///   one provider, so
///   they are polled once, like Go's `registerProviders`.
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
                    ProviderConfig::Http(cfg) => (
                        cfg.refresh_interval.0,
                        Box::new(HttpDiscovery::new(*cfg).map_err(discovery_err)?),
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
    Http(Box<HttpSdConfig>),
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
    let mut planner = Planner::default();
    for scfg in scrape_configs {
        let job = &scfg.job_name;
        let sd = &scfg.service_discovery_configs;
        check_supported(job, sd)?;

        for cfg in &sd.dns_sd_configs {
            planner.add_dns(job, cfg);
        }
        // NOTE: Go orders a job's mechanisms by YAML key, so `http` sits between `dns` and
        // `kubernetes`.
        for cfg in &sd.http_sd_configs {
            planner.add_http(job, cfg);
        }
        for cfg in &sd.kubernetes_sd_configs {
            planner.add_kubernetes(job, cfg);
        }
        // Go appends the coalesced static configs after every other mechanism of the job.
        if !sd.static_configs.is_empty() {
            let groups = resolve_static_configs(&sd.static_configs);
            planner.push(job, "static", ProviderConfig::Static(groups));
        }
        // NOTE: `check_supported` rejects every other mechanism, so these are all a job can have.
        if sd.dns_sd_configs.is_empty()
            && sd.http_sd_configs.is_empty()
            && sd.kubernetes_sd_configs.is_empty()
            && sd.static_configs.is_empty()
        {
            planner.push(job, "static", ProviderConfig::Static(Vec::new()));
        }
    }
    Ok(planner.planned)
}

/// Builds the providers for [`plan_providers`].
#[derive(Default)]
struct Planner {
    planned: Vec<PlannedProvider>,
    /// Indexes into `planned` of the DNS and Kubernetes providers, keyed by a hash of their config,
    /// so finding an equal config does not scan every provider.
    shared: HashMap<u64, Vec<usize>>,
    hasher: RandomState,
}

impl Planner {
    fn add_dns(&mut self, job: &str, cfg: &DnsSdConfig) {
        // Destructured without `..` so that the key covers every field `==` compares.
        let DnsSdConfig {
            names,
            refresh_interval,
            record_type,
            port,
        } = cfg;
        let key = self
            .hasher
            .hash_one(("dns", names, refresh_interval, record_type, port));
        self.share(job, "dns", key, ProviderConfig::Dns(cfg.clone()));
    }

    fn add_http(&mut self, job: &str, cfg: &HttpSdConfig) {
        // Destructured without `..` so that a new field must be hashed or explicitly left out.
        let HttpSdConfig {
            url,
            refresh_interval,
            // NOTE: left out of the key for the same reason as in `add_kubernetes`.
            http_client_config: _,
        } = cfg;
        let key = self.hasher.hash_one(("http", url, refresh_interval.0));
        self.share(
            job,
            "http",
            key,
            ProviderConfig::Http(Box::new(cfg.clone())),
        );
    }

    fn add_kubernetes(&mut self, job: &str, cfg: &KubernetesSdConfig) {
        // Destructured without `..` so that a new field must be hashed or explicitly left out.
        let KubernetesSdConfig {
            api_server,
            role,
            kubeconfig_file,
            // NOTE: left out of the key, which is enough because equal configs still get equal
            // keys; `share` compares it with `==`. Its serialized form redacts secrets, so it
            // cannot stand in for the value.
            http_client_config: _,
            namespaces:
                KubernetesNamespaceDiscovery {
                    own_namespace,
                    names,
                },
            selectors,
            attach_metadata:
                KubernetesAttachMetadataConfig {
                    node,
                    namespace,
                    deployment,
                    job: attach_job,
                    cronjob,
                },
        } = cfg;
        let mut hasher = self.hasher.build_hasher();
        (
            "kubernetes",
            api_server,
            role,
            kubeconfig_file,
            own_namespace,
            names,
            (node, namespace, deployment, attach_job, cronjob),
        )
            .hash(&mut hasher);
        hasher.write_usize(selectors.len());
        for KubernetesSelectorConfig { role, label, field } in selectors {
            (role, label, field).hash(&mut hasher);
        }
        let key = hasher.finish();
        self.share(
            job,
            "kubernetes",
            key,
            ProviderConfig::Kubernetes(Box::new(cfg.clone())),
        );
    }

    /// Subscribes `job` to the provider with an equal `config`, or adds a new provider.
    fn share(&mut self, job: &str, mechanism: &str, key: u64, config: ProviderConfig) {
        let bucket = self.shared.entry(key).or_default();
        if let Some(&i) = bucket.iter().find(|&&i| self.planned[i].config == config) {
            let jobs = &mut self.planned[i].jobs;
            // NOTE: job names are unique and jobs are planned in order, so a job that already
            // subscribed is the last subscriber.
            if jobs.last().map(String::as_str) != Some(job) {
                jobs.push(job.to_owned());
            }
            return;
        }
        bucket.push(self.planned.len());
        self.push(job, mechanism, config);
    }

    fn push(&mut self, job: &str, mechanism: &str, config: ProviderConfig) {
        let name = format!("{mechanism}/{}", self.planned.len());
        self.planned.push(PlannedProvider {
            name,
            jobs: vec![job.to_owned()],
            config,
        });
    }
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
        http_sd_configs: _,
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
- job_name: d
  dns_sd_configs:
  - names: [nodes.example.com]
    type: A
    port: 9100
",
        );
        let planned = plan_providers(&configs).expect("supported");
        assert_eq!(
            summary(&planned),
            [
                ("dns/0", vec!["a", "b", "d"]),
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
- job_name: c
  kubernetes_sd_configs: [{role: pod, api_server: 'https://k8s.example:6443'}]
",
        );
        let planned = plan_providers(&configs).expect("supported");
        assert_eq!(
            summary(&planned),
            [
                ("kubernetes/0", vec!["a", "b", "c"]),
                ("kubernetes/1", vec!["b"])
            ]
        );
    }

    #[test]
    fn shares_equal_http_configs_and_orders_them_between_dns_and_kubernetes() {
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: a
  static_configs: [{targets: ['h:9100']}]
  kubernetes_sd_configs: [{role: pod, api_server: 'https://k8s.example:6443'}]
  http_sd_configs: [{url: 'http://127.0.0.1:8080/sd?job=a'}]
  dns_sd_configs: [{names: [nodes.example.com], type: A, port: 9100}]
- job_name: b
  http_sd_configs:
  - {url: 'http://127.0.0.1:8080/sd?job=a'}
  - {url: 'http://127.0.0.1:8080/sd?job=a', refresh_interval: 15s}
  - {url: 'http://127.0.0.1:8080/sd?job=b'}
  - {url: 'http://127.0.0.1:8080/sd?job=a', basic_auth: {username: u, password: p}}
",
        );
        let planned = plan_providers(&configs).expect("supported");
        assert_eq!(
            summary(&planned),
            [
                ("dns/0", vec!["a"]),
                ("http/1", vec!["a", "b"]),
                ("kubernetes/2", vec!["a"]),
                ("static/3", vec!["a"]),
                ("http/4", vec!["b"]),
                ("http/5", vec!["b"]),
                ("http/6", vec!["b"]),
            ]
        );
        let ProviderConfig::Http(cfg) = &planned[4].config else {
            panic!("expected an HTTP provider");
        };
        assert_eq!(cfg.refresh_interval.0, Duration::from_secs(15));
    }

    /// Plans only the `kubernetes_sd_configs` of `configs`, keeping the [`Planner`]'s buckets.
    fn plan_kubernetes(configs: &[YamlScrapeConfig]) -> Planner {
        let mut planner = Planner::default();
        for scfg in configs {
            for cfg in &scfg.service_discovery_configs.kubernetes_sd_configs {
                planner.add_kubernetes(&scfg.job_name, cfg);
            }
        }
        planner
    }

    #[test]
    fn keeps_kubernetes_configs_with_distinct_secrets_apart() {
        // NOTE: `http_client_config` is not hashed, so all three land in one bucket and only `==`
        // tells `a` from `b`. `==` must compare the unredacted passwords.
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: a
  kubernetes_sd_configs:
  - {role: pod, api_server: 'https://k8s.example:6443', basic_auth: {username: u, password: one}}
- job_name: b
  kubernetes_sd_configs:
  - {role: pod, api_server: 'https://k8s.example:6443', basic_auth: {username: u, password: twö}}
- job_name: c
  kubernetes_sd_configs:
  - {role: pod, api_server: 'https://k8s.example:6443', basic_auth: {username: u, password: twö}}
",
        );
        let planner = plan_kubernetes(&configs);
        assert_eq!(
            summary(&planner.planned),
            [
                ("kubernetes/0", vec!["a"]),
                ("kubernetes/1", vec!["b", "c"])
            ]
        );
        assert_eq!(planner.shared.len(), 1, "one bucket: {:?}", planner.shared);
    }

    #[test]
    fn hashes_kubernetes_selectors_and_attach_metadata() {
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: plain
  kubernetes_sd_configs: [{role: pod}]
- job_name: label
  kubernetes_sd_configs: [{role: pod, selectors: [{role: pod, label: app=svc}]}]
- job_name: label-ü
  kubernetes_sd_configs: [{role: pod, selectors: [{role: pod, label: app=svc-2}]}]
- job_name: field
  kubernetes_sd_configs: [{role: pod, selectors: [{role: pod, field: app=svc}]}]
- job_name: field-ü
  kubernetes_sd_configs: [{role: pod, selectors: [{role: pod, field: app=svc-ü}]}]
- job_name: selector-role
  kubernetes_sd_configs: [{role: pod, selectors: [{role: node, label: app=svc}]}]
- job_name: node
  kubernetes_sd_configs: [{role: pod, attach_metadata: {node: true}}]
- job_name: namespace
  kubernetes_sd_configs: [{role: pod, attach_metadata: {namespace: true}}]
- job_name: deployment
  kubernetes_sd_configs: [{role: pod, attach_metadata: {deployment: true}}]
- job_name: job
  kubernetes_sd_configs: [{role: pod, attach_metadata: {job: true}}]
- job_name: cronjob
  kubernetes_sd_configs: [{role: pod, attach_metadata: {cronjob: true}}]
",
        );
        let planner = plan_kubernetes(&configs);
        assert_eq!(planner.planned.len(), configs.len());
        assert_eq!(
            planner.shared.len(),
            configs.len(),
            "each config gets its own bucket: {:?}",
            planner.shared
        );
    }

    #[test]
    fn plans_many_jobs_sharing_one_provider() {
        const JOBS: usize = 40_000;
        let base = scrape_configs(
            r"
scrape_configs:
- job_name: base
  kubernetes_sd_configs: [{role: pod, api_server: 'https://k8s.example:6443'}]
  dns_sd_configs: [{names: [base.example.com], type: A, port: 9100}]
",
        )
        .remove(0);
        let configs: Vec<YamlScrapeConfig> = (0..JOBS)
            .map(|i| {
                let mut scfg = base.clone();
                scfg.job_name = format!("job-{i}");
                scfg.service_discovery_configs.dns_sd_configs[0].names =
                    vec![format!("n{i}.example.com")];
                scfg
            })
            .collect();
        let planned = plan_providers(&configs).expect("supported");
        assert_eq!(planned.len(), JOBS + 1);
        assert_eq!(planned[0].name, "dns/0");
        assert_eq!(planned[1].name, "kubernetes/1");
        assert_eq!(planned[1].jobs.len(), JOBS);
        assert_eq!(planned[JOBS].name, format!("dns/{JOBS}"));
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
                "eureka_sd_configs: [{server: 'http://eureka.example:8761/eureka'}]",
                "eureka_sd_configs",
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
    fn builds_dns_http_and_kubernetes_providers() {
        crate::install_test_crypto_provider();
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: dns
  dns_sd_configs: [{names: [nodes.example.com], type: A, port: 9100}]
- job_name: http
  http_sd_configs: [{url: 'http://127.0.0.1:8080/sd', basic_auth: {username: u, password: p}}]
- job_name: pods
  kubernetes_sd_configs: [{role: pod, api_server: 'https://k8s.example:6443'}]
",
        );
        let scraper = Scraper::from_scrape_configs(&configs).expect("builds");
        assert_eq!(scraper.managers.len(), 3);
    }

    #[test]
    fn reports_http_sd_client_errors_against_the_job() {
        crate::install_test_crypto_provider();
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: a
  http_sd_configs:
  - url: 'http://127.0.0.1:8080/sd'
    oauth2: {client_id: id, client_secret: s, token_url: 'http://127.0.0.1:8081/token'}
",
        );
        let err = Scraper::from_scrape_configs(&configs)
            .err()
            .expect("oauth2 is rejected");
        assert!(
            matches!(&err, ScraperBuildError::Discovery { job, .. } if job == "a"),
            "{err:?}"
        );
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
