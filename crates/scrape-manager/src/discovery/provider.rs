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

//! Providers planned from service discovery configs (`Manager.registerProviders`).

use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::time::Duration;

use super::{
    Discoverer, DiscoveryConfigs, DiscoveryError, DnsDiscovery, DnsSdConfig,
    KubernetesAttachMetadataConfig, KubernetesNamespaceDiscovery, KubernetesPodDiscovery,
    KubernetesRole, KubernetesSdConfig, KubernetesSelectorConfig, RefreshFuture, TargetGroup,
    resolve_static_configs,
};

/// How often a `kubernetes_sd_configs` provider is polled.
///
/// Prometheus watches the API server and has no such interval; [`KubernetesPodDiscovery`] polls,
/// and 30s is the default proposed in
/// [#78](https://github.com/prometheus/scrape.rs/issues/78).
const KUBERNETES_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

/// Error returned by [`DiscoveryManager::apply_config`](super::DiscoveryManager::apply_config).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApplyConfigError {
    /// The job uses a service discovery mechanism this crate does not implement yet.
    #[error("scrape job {job:?}: {mechanism} is not supported yet")]
    Unsupported {
        /// Name of the scrape job.
        job: String,
        /// The YAML key of the mechanism, such as `file_sd_configs`, with the Kubernetes role
        /// when the role is the unsupported part.
        mechanism: String,
    },
    /// A service discovery mechanism could not be built.
    #[error("scrape job {job:?}: {source}")]
    Provider {
        /// Name of the first scrape job that uses the mechanism.
        job: String,
        /// The underlying error.
        #[source]
        source: DiscoveryError,
    },
}

/// Reports a job's `static_configs` once, like Go's `staticDiscoverer`.
struct StaticDiscovery(Option<Vec<TargetGroup>>);

impl Discoverer for StaticDiscovery {
    fn refresh(&mut self) -> RefreshFuture<'_> {
        let groups = self.0.take().unwrap_or_default();
        Box::pin(async move { Ok(groups) })
    }
}

/// The config a provider is built from. Equal configs share one provider.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ProviderConfig {
    Static(Vec<TargetGroup>),
    Dns(DnsSdConfig),
    Kubernetes(Box<KubernetesSdConfig>),
}

impl ProviderConfig {
    /// The mechanism part of the provider's name, matching `Config.Name` in Go.
    pub(super) const fn mechanism(&self) -> &'static str {
        match self {
            Self::Static(_) => "static",
            Self::Dns(_) => "dns",
            Self::Kubernetes(_) => "kubernetes",
        }
    }

    /// Builds the discoverer and returns it with the interval to poll it at.
    pub(super) fn build(&self) -> Result<(Duration, Box<dyn Discoverer + Send>), DiscoveryError> {
        Ok(match self {
            Self::Static(groups) => (
                Duration::MAX,
                Box::new(StaticDiscovery(Some(groups.clone()))),
            ),
            Self::Dns(cfg) => (
                cfg.refresh_interval,
                Box::new(DnsDiscovery::new(cfg.clone())?),
            ),
            Self::Kubernetes(cfg) => (
                KUBERNETES_REFRESH_INTERVAL,
                Box::new(KubernetesPodDiscovery::new((**cfg).clone())?),
            ),
        })
    }
}

/// Written by hand because the config types do not implement [`Hash`].
impl Hash for ProviderConfig {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.mechanism().hash(state);
        // Destructured without `..` so that a new field must be hashed or explicitly left out.
        match self {
            Self::Static(groups) => {
                state.write_usize(groups.len());
                for TargetGroup {
                    targets,
                    labels,
                    source,
                } in groups
                {
                    (targets, labels, source).hash(state);
                }
            }
            Self::Dns(DnsSdConfig {
                names,
                refresh_interval,
                record_type,
                port,
            }) => (names, refresh_interval, record_type, port).hash(state),
            Self::Kubernetes(cfg) => {
                let KubernetesSdConfig {
                    api_server,
                    role,
                    kubeconfig_file,
                    // NOTE: left out of the hash, which is enough because equal configs still get
                    // equal hashes and `==` compares it. Its serialized form redacts secrets, so
                    // it cannot stand in for the value. Configs that differ only here are compared
                    // pairwise, which is slow only for thousands of them.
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
                            job,
                            cronjob,
                        },
                } = &**cfg;
                (
                    api_server,
                    role,
                    kubeconfig_file,
                    own_namespace,
                    names,
                    (node, namespace, deployment, job, cronjob),
                )
                    .hash(state);
                state.write_usize(selectors.len());
                for KubernetesSelectorConfig { role, label, field } in selectors {
                    (role, label, field).hash(state);
                }
            }
        }
    }
}

/// A provider a config asks for and the scrape jobs it feeds, in config order.
#[derive(Debug)]
pub(super) struct PlannedProvider {
    pub(super) config: ProviderConfig,
    pub(super) jobs: Vec<String>,
}

/// Plans one provider per distinct service discovery config, in the order the configs first
/// appear, mirroring Prometheus
/// [`Manager.registerProviders`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager.go#L526-L574).
pub(super) fn plan_providers<'a>(
    jobs: impl IntoIterator<Item = (&'a str, &'a DiscoveryConfigs)>,
) -> Result<Vec<PlannedProvider>, ApplyConfigError> {
    // Each config maps to its position in the plan and its jobs.
    let mut planned: HashMap<ProviderConfig, (usize, Vec<String>)> = HashMap::new();
    let mut subscribe = |job: &str, config: ProviderConfig| {
        let position = planned.len();
        let (_, jobs) = planned
            .entry(config)
            .or_insert_with(|| (position, Vec::new()));
        // A job can list the same config twice.
        if jobs.last().map(String::as_str) != Some(job) {
            jobs.push(job.to_owned());
        }
    };
    for (job, sd) in jobs {
        check_supported(job, sd)?;

        for cfg in &sd.dns_sd_configs {
            subscribe(job, ProviderConfig::Dns(cfg.clone()));
        }
        for cfg in &sd.kubernetes_sd_configs {
            subscribe(job, ProviderConfig::Kubernetes(Box::new(cfg.clone())));
        }
        // Go appends the coalesced static configs after every other mechanism of the job.
        //
        // NOTE: `check_supported` rejects every other mechanism, so a job with none of these has
        // no discovery at all. Like Go, it gets an empty static provider, which reports the job
        // with no targets.
        if !sd.static_configs.is_empty()
            || (sd.dns_sd_configs.is_empty() && sd.kubernetes_sd_configs.is_empty())
        {
            let groups = resolve_static_configs(&sd.static_configs);
            subscribe(job, ProviderConfig::Static(groups));
        }
    }

    let mut planned: Vec<_> = planned.into_iter().collect();
    planned.sort_unstable_by_key(|(_, (position, _))| *position);
    Ok(planned
        .into_iter()
        .map(|(config, (_, jobs))| PlannedProvider { config, jobs })
        .collect())
}

/// Fails on the first mechanism of `job` that this crate cannot run.
fn check_supported(job: &str, sd: &DiscoveryConfigs) -> Result<(), ApplyConfigError> {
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
        return Err(ApplyConfigError::Unsupported {
            job: job.to_owned(),
            mechanism: (*mechanism).to_owned(),
        });
    }

    if let Some(cfg) = kubernetes_sd_configs
        .iter()
        .find(|cfg| cfg.role != Some(KubernetesRole::Pod))
    {
        let role = cfg.role.map_or("", KubernetesRole::as_str);
        return Err(ApplyConfigError::Unsupported {
            job: job.to_owned(),
            mechanism: format!("kubernetes_sd_configs with role {role:?}"),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::hash::{BuildHasher, RandomState};

    use super::*;
    use crate::config::{ScrapeConfig as YamlScrapeConfig, load};

    fn scrape_configs(yaml: &str) -> Vec<YamlScrapeConfig> {
        load(yaml, false)
            .expect("valid config")
            .get_scrape_configs()
            .expect("scrape configs")
    }

    fn plan(configs: &[YamlScrapeConfig]) -> Result<Vec<PlannedProvider>, ApplyConfigError> {
        plan_providers(
            configs
                .iter()
                .map(|scfg| (scfg.job_name.as_str(), &scfg.service_discovery_configs)),
        )
    }

    fn summary(planned: &[PlannedProvider]) -> Vec<(&str, Vec<&str>)> {
        planned
            .iter()
            .map(|p| {
                (
                    p.config.mechanism(),
                    p.jobs.iter().map(String::as_str).collect(),
                )
            })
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
        let planned = plan(&configs).expect("supported");
        assert_eq!(
            summary(&planned),
            [
                ("dns", vec!["a", "b", "d"]),
                ("static", vec!["a"]),
                ("dns", vec!["b"]),
                ("static", vec!["c"]),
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

    /// Ported from the grouping half of Prometheus `TestIdenticalConfigurationsAreCoalesced`.
    /// Jobs without discovery share the empty static config the same way.
    #[test]
    fn shares_equal_static_configs() {
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: a
  static_configs: [{targets: ['h:9100']}]
- job_name: b
  static_configs: [{targets: ['h:9100']}]
- job_name: other-label
  static_configs: [{targets: ['h:9100'], labels: {env: prød}}]
- job_name: none
- job_name: also-none
",
        );
        let planned = plan(&configs).expect("supported");
        assert_eq!(
            summary(&planned),
            [
                ("static", vec!["a", "b"]),
                ("static", vec!["other-label"]),
                ("static", vec!["none", "also-none"]),
            ]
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
        let planned = plan(&configs).expect("supported");
        assert_eq!(
            summary(&planned),
            [
                ("kubernetes", vec!["a", "b", "c"]),
                ("kubernetes", vec!["b"])
            ]
        );
    }

    /// Number of distinct hashes among the planned configs.
    fn distinct_hashes(planned: &[PlannedProvider]) -> usize {
        let hasher = RandomState::new();
        planned
            .iter()
            .map(|p| hasher.hash_one(&p.config))
            .collect::<HashSet<u64>>()
            .len()
    }

    #[test]
    fn keeps_kubernetes_configs_with_distinct_secrets_apart() {
        // NOTE: `http_client_config` is not hashed, so all three hash alike and only `==` tells
        // `a` from `b`. `==` must compare the unredacted passwords.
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
        let planned = plan(&configs).expect("supported");
        assert_eq!(
            summary(&planned),
            [("kubernetes", vec!["a"]), ("kubernetes", vec!["b", "c"])]
        );
        assert_eq!(distinct_hashes(&planned), 1);
    }

    #[test]
    fn hashes_every_field_that_tells_configs_apart() {
        let configs = scrape_configs(
            r"
scrape_configs:
- job_name: static
  static_configs: [{targets: ['h:1']}]
- job_name: static-target
  static_configs: [{targets: ['h:2']}]
- job_name: static-label
  static_configs: [{targets: ['h:1'], labels: {env: prød}}]
- job_name: dns
  dns_sd_configs: [{names: [n], type: A, port: 1}]
- job_name: dns-name
  dns_sd_configs: [{names: [m], type: A, port: 1}]
- job_name: dns-type
  dns_sd_configs: [{names: [n], type: AAAA, port: 1}]
- job_name: dns-port
  dns_sd_configs: [{names: [n], type: A, port: 2}]
- job_name: dns-interval
  dns_sd_configs: [{names: [n], type: A, port: 1, refresh_interval: 5s}]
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
        let planned = plan(&configs).expect("supported");
        assert_eq!(planned.len(), configs.len());
        assert_eq!(distinct_hashes(&planned), configs.len());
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
        let planned = plan(&configs).expect("supported");
        assert_eq!(planned.len(), JOBS + 1);
        assert_eq!(planned[0].jobs, ["job-0"]);
        assert_eq!(planned[1].config.mechanism(), "kubernetes");
        assert_eq!(planned[1].jobs.len(), JOBS);
        assert_eq!(planned[JOBS].jobs, [format!("job-{}", JOBS - 1)]);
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
        let err = plan(&configs).expect_err("node role");
        assert!(
            matches!(
                &err,
                ApplyConfigError::Unsupported { job, mechanism }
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
            let err = plan(&configs).expect_err(mechanism);
            assert!(
                matches!(
                    &err,
                    ApplyConfigError::Unsupported { job, mechanism: m }
                        if job == "j" && m == mechanism
                ),
                "{err:?}"
            );
        }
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
