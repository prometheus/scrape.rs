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

//! Integration tests for Kubernetes pod service discovery (`kubernetes_sd_configs` for `role: pod`).

mod common;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use prometheus_scrape_manager::config::load as load_prometheus_config;
use prometheus_scrape_manager::discovery::kubernetes::{
    Job, KubernetesAttachMetadataConfig, KubernetesMetadataContext, KubernetesNamespaceDiscovery,
    KubernetesPodDiscovery, KubernetesRole, KubernetesSdConfig, KubernetesSelectorConfig,
    Namespace, Node, OwnerReference, Pod, ReplicaSet, build_pod_target_group,
    build_pod_target_groups,
};
use prometheus_scrape_manager::discovery::{ADDRESS_LABEL, DiscoveryConfigs, LabelSet};
use prometheus_scrape_manager::http_config::{
    Authorization, BasicAuth, Header, Headers, HttpClientConfig, OAuth2, Secret, TlsConfig,
    TlsVersion,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("scrape-rs-k8s-{label}-{}-{id}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn read_http_head<S: AsyncReadExt + Unpin>(stream: &mut S) -> Option<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    loop {
        let n = stream.read(&mut chunk).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    if buf.is_empty() {
        None
    } else {
        Some(String::from_utf8_lossy(&buf).into_owned())
    }
}

fn label_set(pairs: &[(&str, &str)]) -> LabelSet {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[test]
fn kubernetes_sd_config_validation_matches_prometheus() {
    // Unknown fields on kubernetes_sd_configs (via YAML config loader) and DiscoveryConfigs are rejected.
    assert!(
        load_prometheus_config(
            "scrape_configs:\n  - job_name: k8s\n    kubernetes_sd_configs:\n      - role: pod\n        api_server: https://127.0.0.1:6443\n        bearer_tokens: abc\n",
            false
        )
        .is_err()
    );
    assert!(serde_json::from_str::<DiscoveryConfigs>(r#"{"kubernetes_sd_config": []}"#).is_err());
    let mut top_cfg: DiscoveryConfigs = serde_json::from_str(
        r#"{"kubernetes_sd_configs": [{"role": "pod", "api_server": "https://127.0.0.1:6443", "bearer_token": "abc"}]}"#,
    )
    .unwrap();
    top_cfg.validate().unwrap();

    // Missing role.
    let mut cfg = KubernetesSdConfig::default();
    assert_eq!(
        cfg.validate().unwrap_err().to_string(),
        "role missing (one of: pod, service, endpoints, endpointslice, node, ingress)"
    );

    // Both api_server and kubeconfig_file.
    let mut cfg: KubernetesSdConfig = serde_json::from_str(
        r#"{
            "role": "pod",
            "api_server": "https://127.0.0.1:6443",
            "kubeconfig_file": "/etc/kubeconfig"
        }"#,
    )
    .unwrap();
    assert_eq!(
        cfg.validate().unwrap_err().to_string(),
        "cannot use 'kubeconfig_file' and 'api_server' simultaneously"
    );

    // Custom HTTP client config without api_server.
    let mut cfg: KubernetesSdConfig = serde_json::from_str(
        r#"{
            "role": "pod",
            "bearer_token": "secret-token"
        }"#,
    )
    .unwrap();
    assert_eq!(
        cfg.validate().unwrap_err().to_string(),
        "to use custom HTTP client configuration please provide the 'api_server' URL explicitly"
    );

    // api_server with namespaces.own_namespace.
    let mut cfg: KubernetesSdConfig = serde_json::from_str(
        r#"{
            "role": "pod",
            "api_server": "https://127.0.0.1:6443",
            "namespaces": { "own_namespace": true }
        }"#,
    )
    .unwrap();
    assert_eq!(
        cfg.validate().unwrap_err().to_string(),
        "cannot use 'api_server' and 'namespaces.own_namespace' simultaneously"
    );

    // Duplicated selector role.
    let mut cfg: KubernetesSdConfig = serde_json::from_str(
        r#"{
            "role": "pod",
            "selectors": [
                { "role": "pod", "label": "app=web" },
                { "role": "pod", "field": "status.phase=Running" }
            ]
        }"#,
    )
    .unwrap();
    assert_eq!(
        cfg.validate().unwrap_err().to_string(),
        "duplicated selector role: pod"
    );

    // Disallowed selector role for pod (including omitted selector role, matching Go).
    let mut cfg: KubernetesSdConfig = serde_json::from_str(
        r#"{
            "role": "pod",
            "selectors": [
                { "role": "service", "label": "app=web" }
            ]
        }"#,
    )
    .unwrap();
    assert_eq!(
        cfg.validate().unwrap_err().to_string(),
        "pod role supports only pod, node selectors"
    );

    let mut cfg: KubernetesSdConfig = serde_json::from_str(
        r#"{
            "role": "pod",
            "selectors": [
                { "label": "app=web" }
            ]
        }"#,
    )
    .unwrap();
    assert_eq!(
        cfg.validate().unwrap_err().to_string(),
        "pod role supports only pod, node selectors"
    );

    // HTTPClientConfig validation: bearer_token + bearer_token_file.
    let mut cfg: KubernetesSdConfig = serde_json::from_str(
        r#"{
            "role": "pod",
            "api_server": "https://127.0.0.1:6443",
            "bearer_token": "tok",
            "bearer_token_file": "/path/to/tok"
        }"#,
    )
    .unwrap();
    assert_eq!(
        cfg.validate().unwrap_err().to_string(),
        "at most one of bearer_token & bearer_token_file must be configured"
    );

    // Reserved HTTP header.
    let mut cfg: KubernetesSdConfig = serde_json::from_str(
        r#"{
            "role": "pod",
            "api_server": "https://127.0.0.1:6443",
            "http_headers": {
                "Authorization": { "values": ["Bearer foo"] }
            }
        }"#,
    )
    .unwrap();
    assert_eq!(
        cfg.validate().unwrap_err().to_string(),
        "setting header \"Authorization\" is not allowed"
    );

    // Label selector validation matches `k8s.io/apimachinery/pkg/labels.Parse`.
    for valid_label in [
        "app=web",
        "app==web,env!=dev",
        "app.kubernetes.io/name in (prom,alertmanager)",
        "tier notin (frontend,,backend)",
        "env in ()",
        "in in (in,notin)",
        "key=,!absent,present",
        "priority>10,weight<100",
    ] {
        let mut cfg: KubernetesSdConfig = serde_json::from_value(serde_json::json!({
            "role": "pod",
            "selectors": [{ "role": "pod", "label": valid_label }]
        }))
        .unwrap();
        cfg.validate()
            .unwrap_or_else(|e| panic!("expected valid label selector {valid_label:?}, got {e}"));
    }

    for invalid_label in [
        "=val",
        "app in (a,b",
        "app in a",
        "app=web,",
        ",app=web",
        "!app=web",
        "app===web",
        "bad/prefix/name=val",
        "UPPER.DOMAIN/name=val",
        "-badkey=val",
        "app=-badval",
        "priority>",
        "priority>abc",
        "priority>-1",
        "app foo",
        "!",
    ] {
        let mut cfg: KubernetesSdConfig = serde_json::from_value(serde_json::json!({
            "role": "pod",
            "selectors": [{ "role": "pod", "label": invalid_label }]
        }))
        .unwrap();
        assert!(
            cfg.validate().is_err(),
            "expected invalid label selector {invalid_label:?} to fail validation"
        );
    }

    // Field selector validation matches `k8s.io/apimachinery/pkg/fields.ParseSelector`.
    for valid_field in [
        "status.phase=Running",
        "x=a,y=b,z=c",
        "x!=a,y==b",
        r"x=a||y\=b",
        r"x=a\=\=b",
        r"metadata.name=foo\,bar",
        r"k=\,,k2=\\v",
        ",status.phase=Running,",
    ] {
        let mut cfg: KubernetesSdConfig = serde_json::from_value(serde_json::json!({
            "role": "pod",
            "selectors": [{ "role": "pod", "field": valid_field }]
        }))
        .unwrap();
        cfg.validate()
            .unwrap_or_else(|e| panic!("expected valid field selector {valid_field:?}, got {e}"));
    }

    for invalid_field in [
        "x=a||y=b",
        "x==a==b",
        "x=a,b",
        "x in (a)",
        "x",
        r"status.phase=Running\x",
        r"status.phase=Running\",
        r"status.phase=Running\\\",
        " ",
        "status.phase=Running, ",
    ] {
        let mut cfg: KubernetesSdConfig = serde_json::from_value(serde_json::json!({
            "role": "pod",
            "selectors": [{ "role": "pod", "field": invalid_field }]
        }))
        .unwrap();
        assert!(
            cfg.validate().is_err(),
            "expected invalid field selector {invalid_field:?} to fail validation"
        );
    }

    // Valid pod config with pod + node selectors, TLS, and custom header.
    let mut cfg = KubernetesSdConfig {
        api_server: Some("https://127.0.0.1:6443".to_owned()),
        role: Some(KubernetesRole::Pod),
        kubeconfig_file: String::new(),
        http_client_config: HttpClientConfig {
            basic_auth: Some(BasicAuth {
                username: "prom".to_owned(),
                password: Secret::new("secret"),
                ..BasicAuth::default()
            }),
            tls_config: TlsConfig {
                min_version: Some(TlsVersion::TLS12),
                max_version: Some(TlsVersion::TLS13),
                ..TlsConfig::default()
            },
            http_headers: Some(Headers {
                headers: BTreeMap::from([(
                    "X-Custom-Scope".to_owned(),
                    Header {
                        values: vec!["otap".to_owned()],
                        ..Header::default()
                    },
                )]),
            }),
            ..HttpClientConfig::default()
        },
        namespaces: KubernetesNamespaceDiscovery {
            own_namespace: false,
            names: vec!["default".to_owned(), "monitoring".to_owned()],
        },
        selectors: vec![
            KubernetesSelectorConfig {
                role: Some(KubernetesRole::Pod),
                label: "app=prometheus".to_owned(),
                field: "status.phase=Running".to_owned(),
            },
            KubernetesSelectorConfig {
                role: Some(KubernetesRole::Node),
                label: "region=eu-west-1".to_owned(),
                field: String::new(),
            },
        ],
        attach_metadata: KubernetesAttachMetadataConfig {
            node: true,
            namespace: true,
            deployment: true,
            job: true,
            cronjob: true,
        },
    };
    cfg.validate().expect("valid KubernetesSdConfig");

    // set_directory resolves relative paths across kubeconfig_file and http_client_config.
    let mut dir_cfg = KubernetesSdConfig {
        kubeconfig_file: "certs/kubeconfig".to_owned(),
        http_client_config: HttpClientConfig {
            bearer_token_file: "secrets/token".to_owned(),
            authorization: Some(Authorization {
                credentials_file: "secrets/creds".to_owned(),
                ..Authorization::default()
            }),
            oauth2: Some(OAuth2 {
                client_secret_file: "oauth/secret".to_owned(),
                ..OAuth2::default()
            }),
            ..HttpClientConfig::default()
        },
        ..KubernetesSdConfig::default()
    };
    dir_cfg.set_directory("/etc/prometheus");
    assert_eq!(
        Path::new(&dir_cfg.kubeconfig_file),
        Path::new("/etc/prometheus/certs/kubeconfig")
    );
    assert_eq!(
        Path::new(&dir_cfg.http_client_config.bearer_token_file),
        Path::new("/etc/prometheus/secrets/token")
    );
}

#[test]
fn kubernetes_pod_target_groups_match_prometheus_pod_test() {
    // Ported from TestPodDiscoveryAdd in discovery/kubernetes/pod_test.go.
    let empty_meta = KubernetesMetadataContext::default();
    let no_attach = KubernetesAttachMetadataConfig::default();

    // 1. Single container + multiple ports + portless container + initContainer.
    let pod: Pod = serde_json::from_value(serde_json::json!({
        "metadata": {
            "name": "testpod",
            "namespace": "default",
            "uid": "deadbeef",
            "labels": { "test/label": "value1" },
            "annotations": { "test/annotation": "value2" },
            "ownerReferences": [{
                "kind": "ReplicaSet",
                "name": "testdeployment-4228282135",
                "controller": true
            }]
        },
        "spec": {
            "nodeName": "testnode",
            "containers": [
                {
                    "name": "c1",
                    "image": "c1:latest",
                    "ports": [
                        { "name": "mainport", "containerPort": 9000, "protocol": "TCP" },
                        { "name": "mgmtport", "containerPort": 9001, "protocol": "UDP" }
                    ]
                },
                {
                    "name": "c2_portless",
                    "image": "c2:latest",
                    "ports": []
                }
            ],
            "initContainers": [{
                "name": "init_c",
                "image": "busybox:latest",
                "ports": [{ "name": "initport", "containerPort": 9100, "protocol": "TCP" }]
            }]
        },
        "status": {
            "phase": "Running",
            "podIP": "10.0.0.1",
            "hostIP": "192.168.1.10",
            "conditions": [{ "type": "Ready", "status": "True" }],
            "containerStatuses": [
                { "name": "c1", "containerID": "docker://c1-id" },
                { "name": "c2_portless", "containerID": "docker://c2-id" }
            ],
            "initContainerStatuses": [
                { "name": "init_c", "containerID": "docker://init-id" }
            ]
        }
    }))
    .unwrap();

    let node: Node = serde_json::from_value(serde_json::json!({
        "metadata": {
            "name": "testnode",
            "labels": { "node.k8s.io/zone": "us-east1-b" },
            "annotations": { "node.k8s.io/ann": "nval" }
        }
    }))
    .unwrap();
    let ns: Namespace = serde_json::from_value(serde_json::json!({
        "metadata": {
            "name": "default",
            "labels": { "ns-label": "nsval" },
            "annotations": { "ns-ann": "nsannval" }
        }
    }))
    .unwrap();
    let rs: ReplicaSet = serde_json::from_value(serde_json::json!({
        "metadata": {
            "name": "testdeployment-4228282135",
            "namespace": "default",
            "ownerReferences": [{
                "kind": "Deployment",
                "name": "testdeployment",
                "controller": true
            }]
        }
    }))
    .unwrap();
    let meta = KubernetesMetadataContext::from_items(vec![node], vec![ns], vec![rs], vec![]);
    let attach_all = KubernetesAttachMetadataConfig {
        node: true,
        namespace: true,
        deployment: true,
        job: true,
        cronjob: true,
    };

    let tg = build_pod_target_group(&pod, &meta, &attach_all);
    assert_eq!(tg.source, "pod/default/testpod");
    assert_eq!(
        tg.labels,
        label_set(&[
            ("__meta_kubernetes_namespace", "default"),
            ("__meta_kubernetes_namespace_annotation_ns_ann", "nsannval"),
            (
                "__meta_kubernetes_namespace_annotationpresent_ns_ann",
                "true"
            ),
            ("__meta_kubernetes_namespace_label_ns_label", "nsval"),
            ("__meta_kubernetes_namespace_labelpresent_ns_label", "true"),
            ("__meta_kubernetes_node_annotation_node_k8s_io_ann", "nval"),
            (
                "__meta_kubernetes_node_annotationpresent_node_k8s_io_ann",
                "true"
            ),
            (
                "__meta_kubernetes_node_label_node_k8s_io_zone",
                "us-east1-b"
            ),
            (
                "__meta_kubernetes_node_labelpresent_node_k8s_io_zone",
                "true"
            ),
            ("__meta_kubernetes_node_name", "testnode"),
            ("__meta_kubernetes_pod_annotation_test_annotation", "value2"),
            (
                "__meta_kubernetes_pod_annotationpresent_test_annotation",
                "true"
            ),
            ("__meta_kubernetes_pod_controller_kind", "ReplicaSet"),
            (
                "__meta_kubernetes_pod_controller_name",
                "testdeployment-4228282135"
            ),
            ("__meta_kubernetes_pod_deployment_name", "testdeployment"),
            ("__meta_kubernetes_pod_host_ip", "192.168.1.10"),
            ("__meta_kubernetes_pod_ip", "10.0.0.1"),
            ("__meta_kubernetes_pod_label_test_label", "value1"),
            ("__meta_kubernetes_pod_labelpresent_test_label", "true"),
            ("__meta_kubernetes_pod_name", "testpod"),
            ("__meta_kubernetes_pod_node_name", "testnode"),
            ("__meta_kubernetes_pod_phase", "Running"),
            ("__meta_kubernetes_pod_ready", "true"),
            ("__meta_kubernetes_pod_uid", "deadbeef"),
        ])
    );
    assert_eq!(
        tg.targets,
        vec![
            label_set(&[
                ("__address__", "10.0.0.1:9000"),
                ("__meta_kubernetes_pod_container_id", "docker://c1-id"),
                ("__meta_kubernetes_pod_container_image", "c1:latest"),
                ("__meta_kubernetes_pod_container_init", "false"),
                ("__meta_kubernetes_pod_container_name", "c1"),
                ("__meta_kubernetes_pod_container_port_name", "mainport"),
                ("__meta_kubernetes_pod_container_port_number", "9000"),
                ("__meta_kubernetes_pod_container_port_protocol", "TCP"),
            ]),
            label_set(&[
                ("__address__", "10.0.0.1:9001"),
                ("__meta_kubernetes_pod_container_id", "docker://c1-id"),
                ("__meta_kubernetes_pod_container_image", "c1:latest"),
                ("__meta_kubernetes_pod_container_init", "false"),
                ("__meta_kubernetes_pod_container_name", "c1"),
                ("__meta_kubernetes_pod_container_port_name", "mgmtport"),
                ("__meta_kubernetes_pod_container_port_number", "9001"),
                ("__meta_kubernetes_pod_container_port_protocol", "UDP"),
            ]),
            label_set(&[
                ("__address__", "10.0.0.1"),
                ("__meta_kubernetes_pod_container_id", "docker://c2-id"),
                ("__meta_kubernetes_pod_container_image", "c2:latest"),
                ("__meta_kubernetes_pod_container_init", "false"),
                ("__meta_kubernetes_pod_container_name", "c2_portless"),
            ]),
            label_set(&[
                ("__address__", "10.0.0.1:9100"),
                ("__meta_kubernetes_pod_container_id", "docker://init-id"),
                ("__meta_kubernetes_pod_container_image", "busybox:latest"),
                ("__meta_kubernetes_pod_container_init", "true"),
                ("__meta_kubernetes_pod_container_name", "init_c"),
                ("__meta_kubernetes_pod_container_port_name", "initport"),
                ("__meta_kubernetes_pod_container_port_number", "9100"),
                ("__meta_kubernetes_pod_container_port_protocol", "TCP"),
            ]),
        ]
    );

    // 2. Pending / Evicted pod without PodIP returns empty TargetGroup.
    let mut pending_pod = pod.clone();
    pending_pod.status.pod_ip.clear();
    let pending_tg = build_pod_target_group(&pending_pod, &empty_meta, &no_attach);
    assert_eq!(pending_tg.source, "pod/default/testpod");
    assert!(pending_tg.targets.is_empty());
    assert!(pending_tg.labels.is_empty());

    // 3. Node filtering when attach_metadata.node = true and pod's node is absent from store.
    let filtered_tg = build_pod_target_group(&pod, &empty_meta, &attach_all);
    assert_eq!(filtered_tg.source, "pod/default/testpod");
    assert!(filtered_tg.targets.is_empty());
    assert!(filtered_tg.labels.is_empty());

    // 4. Job -> CronJob resolution when attach_metadata.job and attach_metadata.cronjob are true.
    let mut job_owner = OwnerReference::default();
    job_owner.kind = "Job".to_owned();
    job_owner.name = "nightly-job-123".to_owned();
    job_owner.controller = Some(true);
    let mut job_pod = pod;
    job_pod.metadata.owner_references = vec![job_owner];
    let job: Job = serde_json::from_value(serde_json::json!({
        "metadata": {
            "name": "nightly-job-123",
            "namespace": "default",
            "ownerReferences": [{
                "kind": "CronJob",
                "name": "nightly-job",
                "controller": true
            }]
        }
    }))
    .unwrap();
    let job_meta = KubernetesMetadataContext::from_items(vec![], vec![], vec![], vec![job]);
    let job_attach = KubernetesAttachMetadataConfig {
        job: true,
        cronjob: true,
        ..KubernetesAttachMetadataConfig::default()
    };
    let job_tg = build_pod_target_group(&job_pod, &job_meta, &job_attach);
    assert_eq!(
        job_tg.labels.get("__meta_kubernetes_pod_controller_kind"),
        Some(&"Job".to_owned())
    );
    assert_eq!(
        job_tg.labels.get("__meta_kubernetes_pod_job_name"),
        Some(&"nightly-job-123".to_owned())
    );
    assert_eq!(
        job_tg.labels.get("__meta_kubernetes_pod_cronjob_name"),
        Some(&"nightly-job".to_owned())
    );

    // 5. Batch builder with cached node/namespace labels matches per-pod builder across shared nodes/namespaces.
    let mut pod_b = job_pod.clone();
    pod_b.metadata.name = "testpod-b".to_owned();
    pod_b.status.pod_ip = "10.0.0.2".to_owned();
    let batch_pods = vec![job_pod, pod_b];
    let batch_groups = build_pod_target_groups(&batch_pods, &meta, &attach_all);
    let single_groups: Vec<_> = batch_pods
        .iter()
        .map(|p| build_pod_target_group(p, &meta, &attach_all))
        .collect();
    assert_eq!(batch_groups, single_groups);
}

#[test]
fn kubernetes_model_and_validation_edge_cases() {
    common::install_crypto_provider();
    assert!(serde_json::from_str::<KubernetesSdConfig>(r#"{"role": "POD"}"#).is_err());
    // Go `config.URL` calls `url.Parse` without checking scheme; runner creation enforces http(s).
    let mut non_http_scheme: KubernetesSdConfig =
        serde_json::from_str(r#"{"role": "pod", "api_server": "ftp://k8s.local"}"#).unwrap();
    non_http_scheme.validate().unwrap();
    assert!(KubernetesPodDiscovery::new(non_http_scheme).is_err());
    let mut host_port_api: KubernetesSdConfig =
        serde_json::from_str(r#"{"role": "pod", "api_server": "kubernetes:443"}"#).unwrap();
    host_port_api.validate().unwrap();
    assert!(KubernetesPodDiscovery::new(host_port_api).is_err());
    // api_server credentials are redacted in Debug, Serialize, and runner URL errors.
    let secret_cfg: KubernetesSdConfig = serde_json::from_str(
        r#"{"role": "pod", "api_server": "https://prom:k8s-secret@k8s.local:6443"}"#,
    )
    .unwrap();
    let cfg_debug = format!("{secret_cfg:?}");
    let cfg_json = serde_json::to_string(&secret_cfg).unwrap();
    assert!(
        !cfg_debug.contains("k8s-secret"),
        "leaked in Debug: {cfg_debug}"
    );
    assert!(cfg_debug.contains("https://prom:xxxxx@k8s.local:6443"));
    assert!(
        !cfg_json.contains("k8s-secret"),
        "leaked in JSON: {cfg_json}"
    );
    assert!(cfg_json.contains("https://prom:xxxxx@k8s.local:6443"));
    let secret_disc = KubernetesPodDiscovery::new(secret_cfg).unwrap();
    let disc_debug = format!("{secret_disc:?}");
    assert!(
        !disc_debug.contains("k8s-secret"),
        "leaked in discovery Debug: {disc_debug}"
    );
    let bad_cred_cfg: KubernetesSdConfig = serde_json::from_str(
        r#"{"role": "pod", "api_server": "user_1:k8s-secret@k8s.local:6443"}"#,
    )
    .unwrap();
    let bad_cred_err = KubernetesPodDiscovery::new(bad_cred_cfg)
        .unwrap_err()
        .to_string();
    assert!(
        !bad_cred_err.contains("k8s-secret"),
        "leaked password in runner URL error: {bad_cred_err}"
    );
    assert!(
        bad_cred_err.contains("xxxxx"),
        "expected redacted URL in error: {bad_cred_err}"
    );

    let mut api_with_query: KubernetesSdConfig = serde_json::from_str(
        r#"{"role": "pod", "api_server": "https://k8s.local?watch=true#frag"}"#,
    )
    .unwrap();
    api_with_query.validate().unwrap();
    KubernetesPodDiscovery::new(api_with_query).unwrap();
    // Prometheus does not validate `namespaces.names` at config load time.
    let mut arbitrary_ns: KubernetesSdConfig = serde_json::from_str(
        r#"{"role": "pod", "namespaces": {"names": ["UPPERCASE", "default?watch=true"]}}"#,
    )
    .unwrap();
    arbitrary_ns.validate().unwrap();

    // Empty YAML mappings and explicit JSON nulls for namespaces/selectors/attach_metadata default cleanly.
    let mut null_json: KubernetesSdConfig = serde_json::from_str(
        r#"{"role": "pod", "namespaces": null, "selectors": null, "attach_metadata": null}"#,
    )
    .unwrap();
    null_json.validate().unwrap();
    assert!(null_json.namespaces.is_empty());
    assert!(null_json.selectors.is_empty());
    assert!(null_json.attach_metadata.is_empty());
    let null_yaml_cfg = load_prometheus_config(
        "scrape_configs:\n  - job_name: k8s\n    kubernetes_sd_configs:\n      - role: pod\n        namespaces:\n        selectors:\n        attach_metadata:\n",
        false,
    )
    .unwrap();
    assert_eq!(null_yaml_cfg.scrape_configs.len(), 1);

    let ipv6_null_pod: Pod = serde_json::from_str(
        r#"{
            "metadata": {
                "name": "v6pod",
                "namespace": "prod",
                "labels": null,
                "annotations": null,
                "ownerReferences": [
                    {"kind": "Job", "name": "non-controller", "controller": false},
                    {"kind": "Job", "name": "cron-child-1", "controller": true}
                ]
            },
            "spec": {
                "nodeName": "n1",
                "containers": [
                    {"name": "app", "image": "app:v1", "ports": [{"name": "http", "containerPort": 8080, "protocol": "TCP"}]},
                    {"name": "sidecar", "image": "sc:v1", "ports": null}
                ],
                "initContainers": null
            },
            "status": {
                "phase": "Running",
                "podIP": "2001:db8::9",
                "conditions": [{"type": "Ready", "status": "False"}],
                "containerStatuses": null,
                "initContainerStatuses": null
            }
        }"#,
    )
    .unwrap();

    // Nameless Namespace entry in KubernetesMetadataContext must NOT clobber __meta_kubernetes_namespace.
    let ns_without_name: Namespace =
        serde_json::from_str(r#"{"metadata": {"labels": {"team": "obs"}}}"#).unwrap();
    let job_item: Job = serde_json::from_str(
        r#"{"metadata": {"name": "cron-child-1", "namespace": "prod", "ownerReferences": [{"kind": "CronJob", "name": "hourly", "controller": true}]}}"#,
    )
    .unwrap();
    let mut ctx = KubernetesMetadataContext::from_items(vec![], vec![], vec![], vec![job_item]);
    ctx.namespaces.insert("prod".to_owned(), ns_without_name);

    let tg_cron_only = build_pod_target_group(
        &ipv6_null_pod,
        &ctx,
        &KubernetesAttachMetadataConfig {
            namespace: true,
            job: false,
            cronjob: true,
            ..KubernetesAttachMetadataConfig::default()
        },
    );
    assert_eq!(
        tg_cron_only.labels.get("__meta_kubernetes_namespace"),
        Some(&"prod".to_owned())
    );
    assert_eq!(
        tg_cron_only
            .labels
            .get("__meta_kubernetes_namespace_label_team"),
        Some(&"obs".to_owned())
    );
    assert_eq!(
        tg_cron_only.labels.get("__meta_kubernetes_pod_ready"),
        Some(&"false".to_owned())
    );
    assert!(
        !tg_cron_only
            .labels
            .contains_key("__meta_kubernetes_pod_job_name")
    );
    assert_eq!(
        tg_cron_only
            .labels
            .get("__meta_kubernetes_pod_cronjob_name"),
        Some(&"hourly".to_owned())
    );
    assert_eq!(
        tg_cron_only.targets[0].get(ADDRESS_LABEL),
        Some(&"[2001:db8::9]:8080".to_owned())
    );
    assert_eq!(
        tg_cron_only.targets[1].get(ADDRESS_LABEL),
        Some(&"2001:db8::9".to_owned())
    );
}

const TEST_CA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBSzCB8qADAgECAgEBMAoGCCqGSM49BAMCMBwxGjAYBgNVBAMMEVRlc3QgRGlz\n\
Y292ZXJ5IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAwMTAxMDAwMDAwWjAcMRow\n\
GAYDVQQDDBFUZXN0IERpc2NvdmVyeSBDQTBZMBMGByqGSM49AgEGCCqGSM49AwEH\n\
A0IABIh8inO1e0XFBqDBtcxv3BmM0MHgV2PZeF+BswiHPsQ63K6Xt/xGZS9ziRh8\n\
bErqSNtv7W9shFuHxVmIuf+ROo+jIzAhMA8GA1UdEwEB/wQFMAMBAf8wDgYDVR0P\n\
AQH/BAQDAgGGMAoGCCqGSM49BAMCA0gAMEUCIQCXh/u32CC/j81T+3oEJnRR0P8A\n\
ZCXcq24++2iU8RQHuAIgTvD813EN4j4Wd++SFXpG+evSLLk+fyJse98OIktvI/E=\n\
-----END CERTIFICATE-----\n";

const TEST_SERVER_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBVzCB/aADAgECAgECMAoGCCqGSM49BAMCMBwxGjAYBgNVBAMMEVRlc3QgRGlz\n\
Y292ZXJ5IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAwMTAxMDAwMDAwWjAUMRIw\n\
EAYDVQQDDAkxMjcuMC4wLjEwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAASgpvT7\n\
pxvHJ9b0hfVl1OSzVw4wXXNbMgOcQuzTJyWIdPLOgN4uV3uYNUCGBoOmzZiSHQNV\n\
kxosSi48IIZKN66CozYwNDAMBgNVHRMBAf8EAjAAMA8GA1UdEQQIMAaHBH8AAAEw\n\
EwYDVR0lBAwwCgYIKwYBBQUHAwEwCgYIKoZIzj0EAwIDSQAwRgIhAL8MTVC7DzUW\n\
S6c9vBHZmQpTHRttDCHL5pJuJjYfD6UIAiEA4Svgdadp5oYsNbiccD3xiOxd2f0C\n\
gcCEe0UeZFy+qgs=\n\
-----END CERTIFICATE-----\n";

const TEST_SERVER_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQglO/xnuT6hNqAa1Au\n\
8mCUOEYEuik/fdi8Fp1fJTvPI/mhRANCAASgpvT7pxvHJ9b0hfVl1OSzVw4wXXNb\n\
MgOcQuzTJyWIdPLOgN4uV3uYNUCGBoOmzZiSHQNVkxosSi48IIZKN66C\n\
-----END PRIVATE KEY-----\n";

const TEST_CLIENT_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBRzCB7qADAgECAgEDMAoGCCqGSM49BAMCMBwxGjAYBgNVBAMMEVRlc3QgRGlz\n\
Y292ZXJ5IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMjAwMTAxMDAwMDAwWjAWMRQw\n\
EgYDVQQDDAtwcm9tLWNsaWVudDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABPaV\n\
o6u67B6wO8kr/rbYTvsvDXIxURJaLinfvVeqsPW3SDYaUTM9f8tSa7xbvmBwLbmr\n\
y1s7cN7v0Pfo5lYFU5CjJTAjMAwGA1UdEwEB/wQCMAAwEwYDVR0lBAwwCgYIKwYB\n\
BQUHAwIwCgYIKoZIzj0EAwIDSAAwRQIgNdIcz83GyYDyCadBNBtP+jxPeCBBpQY4\n\
c/Mzu1lyEr8CIQDZMeAQYUPozmcVavNzujS3wddD9dNSIpZBGsOd9p4Kdg==\n\
-----END CERTIFICATE-----\n";

const TEST_CLIENT_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgOcr6T6T9duo1QH4u\n\
nR6BDYL+R0s2UDkIdWN9ry1Z60ihRANCAAT2laOruuwesDvJK/622E77Lw1yMVES\n\
Wi4p371XqrD1t0g2GlEzPX/LUmu8W75gcC25q8tbO3De79D36OZWBVOQ\n\
-----END PRIVATE KEY-----\n";

#[tokio::test]
async fn kubernetes_pod_discovery_reqwest_end_to_end() {
    common::install_crypto_provider();
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let Some(req_str) = read_http_head(&mut stream).await else {
                    return;
                };
                let first_line = req_str.lines().next().unwrap_or("");
                assert!(
                    req_str
                        .lines()
                        .any(|l| l.eq_ignore_ascii_case("authorization: Bearer test-k8s-token")),
                    "missing bearer token header in:\n{req_str}"
                );

                let body = if first_line.starts_with(
                    "GET /api/v1/namespaces/monitoring/pods?labelSelector=app%3Dmetrics&fieldSelector=status.phase%3DRunning&resourceVersion=0 ",
                ) {
                    r#"{
                        "items": [{
                            "metadata": {
                                "name": "metrics-pod-0",
                                "namespace": "monitoring",
                                "uid": "uid-123",
                                "labels": {"app": "metrics"},
                                "ownerReferences": [{
                                    "kind": "ReplicaSet",
                                    "name": "metrics-rs",
                                    "controller": true
                                }]
                            },
                            "spec": {
                                "nodeName": "node-1",
                                "containers": [{
                                    "name": "exporter",
                                    "image": "prom/exporter:v1",
                                    "ports": [{
                                        "name": "http-metrics",
                                        "containerPort": 9100,
                                        "protocol": "TCP"
                                    }]
                                }]
                            },
                            "status": {
                                "phase": "Running",
                                "podIP": "10.244.0.9",
                                "hostIP": "192.168.10.5",
                                "conditions": [{"type": "Ready", "status": "True"}],
                                "containerStatuses": [{
                                    "name": "exporter",
                                    "containerID": "containerd://abc123"
                                }]
                            }
                        }]
                    }"#
                } else if first_line.starts_with(
                    "GET /api/v1/nodes?labelSelector=role%3Dworker&resourceVersion=0 ",
                ) {
                    r#"{
                        "items": [{
                            "metadata": {
                                "name": "node-1",
                                "labels": {"role": "worker"}
                            }
                        }]
                    }"#
                } else if first_line.starts_with(
                    "GET /apis/apps/v1/namespaces/monitoring/replicasets?resourceVersion=0 ",
                ) {
                    r#"{
                        "items": [{
                            "metadata": {
                                "name": "metrics-rs",
                                "namespace": "monitoring",
                                "ownerReferences": [{
                                    "kind": "Deployment",
                                    "name": "metrics-deploy",
                                    "controller": true
                                }]
                            }
                        }]
                    }"#
                } else {
                    panic!("unexpected request line: {first_line}");
                };

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let cfg: KubernetesSdConfig = serde_json::from_str(&format!(
        r#"{{
            "api_server": "http://{addr}",
            "role": "pod",
            "bearer_token": "test-k8s-token",
            "namespaces": {{
                "names": ["monitoring"]
            }},
            "selectors": [
                {{
                    "role": "pod",
                    "label": "app=metrics",
                    "field": "status.phase=Running"
                }},
                {{
                    "role": "node",
                    "label": "role=worker"
                }}
            ],
            "attach_metadata": {{
                "node": true,
                "deployment": true
            }}
        }}"#
    ))
    .unwrap();

    let mut discovery = KubernetesPodDiscovery::new(cfg).unwrap();
    let groups = discovery.refresh().await.unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0].source, "pod/monitoring/metrics-pod-0");
    assert_eq!(
        groups[0]
            .labels
            .get("__meta_kubernetes_pod_deployment_name"),
        Some(&"metrics-deploy".to_owned())
    );
    assert_eq!(
        groups[0].labels.get("__meta_kubernetes_node_label_role"),
        Some(&"worker".to_owned())
    );
    assert_eq!(
        groups[0].targets,
        vec![label_set(&[
            ("__address__", "10.244.0.9:9100"),
            ("__meta_kubernetes_pod_container_id", "containerd://abc123"),
            ("__meta_kubernetes_pod_container_image", "prom/exporter:v1"),
            ("__meta_kubernetes_pod_container_init", "false"),
            ("__meta_kubernetes_pod_container_name", "exporter"),
            ("__meta_kubernetes_pod_container_port_name", "http-metrics"),
            ("__meta_kubernetes_pod_container_port_number", "9100"),
            ("__meta_kubernetes_pod_container_port_protocol", "TCP"),
        ])]
    );
}

#[test]
fn https_mtls_all_namespaces_404_tolerance_and_localset_execution() {
    common::install_crypto_provider();
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();

    local.block_on(&rt, async {
        use std::cell::RefCell;
        use std::rc::Rc;

        let dir = TempDir::new("https");
        let user_file = dir.path().join("user.txt");
        let pass_file = dir.path().join("pass.txt");
        let hdr_file = dir.path().join("hdr.txt");
        std::fs::write(&user_file, "prom-user\n").unwrap();
        std::fs::write(&pass_file, "prom-pass\n").unwrap();
        std::fs::write(&hdr_file, "from-file\n").unwrap();

        let mut client_roots = rustls::RootCertStore::empty();
        client_roots
            .add(CertificateDer::from_pem_slice(TEST_CA_CERT_PEM.as_bytes()).unwrap())
            .unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder(std::sync::Arc::new(
            client_roots,
        ))
        .build()
        .unwrap();
        let server_cert = CertificateDer::from_pem_slice(TEST_SERVER_CERT_PEM.as_bytes()).unwrap();
        let server_key = PrivateKeyDer::from_pem_slice(TEST_SERVER_KEY_PEM.as_bytes()).unwrap();
        let tls_cfg = rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![server_cert], server_key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls_cfg));

        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_paths = Rc::new(RefCell::new(Vec::<String>::new()));
        let seen_srv = Rc::clone(&seen_paths);

        tokio::task::spawn_local(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let seen_srv = Rc::clone(&seen_srv);
                tokio::task::spawn_local(async move {
                    let Ok(mut tls_stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let Some(req_str) = read_http_head(&mut tls_stream).await else {
                        return;
                    };
                    let first_line = req_str.lines().next().unwrap_or("");
                    if let Some(path) = first_line.split_whitespace().nth(1) {
                        seen_srv.borrow_mut().push(path.to_owned());
                    }
                    assert!(
                        req_str.lines().any(|l| l.eq_ignore_ascii_case(
                            "authorization: Basic cHJvbS11c2VyOnByb20tcGFzcw=="
                        )),
                        "missing basic auth in:\n{req_str}"
                    );
                    assert!(
                        req_str
                            .lines()
                            .any(|l| l.eq_ignore_ascii_case("x-trace-file: from-file")),
                        "missing file header in:\n{req_str}"
                    );

                    let (status, body) = if first_line
                        .starts_with("GET /api/v1/pods?resourceVersion=0 ")
                    {
                        (
                            "200 OK",
                            r#"{"items":[{"metadata":{"name":"job-pod","namespace":"batch-ns","ownerReferences":[{"kind":"Job","name":"job-1","controller":true}]},"spec":{"containers":[{"name":"worker","image":"worker:1","ports":[{"containerPort":9091,"protocol":"TCP"}]}]},"status":{"phase":"Running","podIP":"10.9.0.2"}}]}"#,
                        )
                    } else if first_line.starts_with("GET /api/v1/namespaces?resourceVersion=0 ") {
                        (
                            "200 OK",
                            r#"{"items":[{"metadata":{"name":"batch-ns","labels":{"tier":"batch"}}}]}"#,
                        )
                    } else if first_line.starts_with("GET /apis/batch/v1/jobs?resourceVersion=0 ") {
                        (
                            "200 OK",
                            r#"{"items":[{"metadata":{"name":"job-1","namespace":"batch-ns","ownerReferences":[{"kind":"CronJob","name":"nightly","controller":true}]}}]}"#,
                        )
                    } else if first_line.starts_with("GET /api/v1/namespaces/missing-ns ") {
                        ("404 Not Found", r#"{"status":"Failure","code":404}"#)
                    } else if first_line
                        .starts_with("GET /api/v1/namespaces/missing-ns/pods?resourceVersion=0 ")
                    {
                        ("200 OK", r#"{"items":null}"#)
                    } else if first_line.starts_with("GET /api/v1/namespaces/batch-ns ") {
                        (
                            "200 OK",
                            r#"{"metadata":{"name":"batch-ns","labels":{"tier":"batch"}}}"#,
                        )
                    } else if first_line
                        .starts_with("GET /api/v1/namespaces/batch-ns/pods?resourceVersion=0 ")
                    {
                        (
                            "200 OK",
                            r#"{"items":[{"metadata":{"name":"job-pod","namespace":"batch-ns"},"spec":{"containers":[{"name":"worker","image":"worker:1","ports":null}]},"status":{"phase":"Running","podIP":"10.9.0.2"}}]}"#,
                        )
                    } else {
                        panic!("unexpected HTTPS request: {first_line}");
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = tls_stream.write_all(resp.as_bytes()).await;
                    let _ = tls_stream.shutdown().await;
                });
            }
        });

        let base_http = HttpClientConfig {
            basic_auth: Some(BasicAuth {
                username_file: user_file.to_string_lossy().into_owned(),
                password_file: pass_file.to_string_lossy().into_owned(),
                ..BasicAuth::default()
            }),
            enable_http2: false,
            follow_redirects: false,
            tls_config: TlsConfig {
                ca: TEST_CA_CERT_PEM.to_owned(),
                cert: TEST_CLIENT_CERT_PEM.to_owned(),
                key: Secret::new(TEST_CLIENT_KEY_PEM),
                min_version: Some(TlsVersion::TLS12),
                max_version: Some(TlsVersion::TLS13),
                ..TlsConfig::default()
            },
            http_headers: Some(Headers {
                headers: BTreeMap::from([(
                    "X-Trace-File".to_owned(),
                    Header {
                        files: vec![hdr_file.to_string_lossy().into_owned()],
                        ..Header::default()
                    },
                )]),
            }),
            ..HttpClientConfig::default()
        };

        // 1. All-namespaces HTTPS mTLS discovery with attach_metadata.{namespace, job, cronjob}.
        let mut all_ns_disc = KubernetesPodDiscovery::new(KubernetesSdConfig {
            api_server: Some(format!("https://{addr}")),
            role: Some(KubernetesRole::Pod),
            http_client_config: base_http.clone(),
            attach_metadata: KubernetesAttachMetadataConfig {
                namespace: true,
                job: true,
                cronjob: true,
                ..KubernetesAttachMetadataConfig::default()
            },
            ..KubernetesSdConfig::default()
        })
        .unwrap();

        let groups = tokio::task::spawn_local(async move { all_ns_disc.refresh().await })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(
            groups[0]
                .labels
                .get("__meta_kubernetes_namespace_label_tier"),
            Some(&"batch".to_owned())
        );
        assert_eq!(
            groups[0].labels.get("__meta_kubernetes_pod_cronjob_name"),
            Some(&"nightly".to_owned())
        );

        // 2. Multi-namespace HTTPS mTLS discovery where `missing-ns` returns `items: null` for pods
        // and `404 Not Found` for `GET /api/v1/namespaces/missing-ns` without aborting `batch-ns`.
        let mut multi_ns_disc = KubernetesPodDiscovery::new(KubernetesSdConfig {
            api_server: Some(format!("https://{addr}")),
            role: Some(KubernetesRole::Pod),
            http_client_config: base_http,
            namespaces: KubernetesNamespaceDiscovery {
                own_namespace: false,
                names: vec!["missing-ns".to_owned(), "batch-ns".to_owned()],
            },
            attach_metadata: KubernetesAttachMetadataConfig {
                namespace: true,
                ..KubernetesAttachMetadataConfig::default()
            },
            ..KubernetesSdConfig::default()
        })
        .unwrap();

        let multi_groups = tokio::task::spawn_local(async move { multi_ns_disc.refresh().await })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(multi_groups.len(), 1);
        assert_eq!(multi_groups[0].source, "pod/batch-ns/job-pod");
        assert_eq!(
            multi_groups[0]
                .labels
                .get("__meta_kubernetes_namespace_label_tier"),
            Some(&"batch".to_owned())
        );
        assert!(
            seen_paths
                .borrow()
                .iter()
                .any(|p| p == "/api/v1/namespaces/missing-ns"),
            "expected 404 namespace metadata route to be requested, saw: {:?}",
            seen_paths.borrow()
        );
    });
}

#[tokio::test]
async fn kubernetes_pod_discovery_enforces_per_request_timeout() {
    common::install_crypto_provider();
    use prometheus_scrape_manager::discovery::DiscoveryError;
    use std::time::Duration;

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Some(req_str) = read_http_head(&mut stream).await else {
                    return;
                };
                let first_line = req_str.lines().next().unwrap_or("");
                if first_line.starts_with("GET /api/v1/namespaces/slow-ns/pods?resourceVersion=0 ")
                {
                    let body = r#"{"items":[]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                // Hold the socket open without responding so both `get_json` and
                // `get_optional_json` hit the configured per-request timeout.
                tokio::time::sleep(Duration::from_secs(10)).await;
            });
        }
    });

    // 1. Timeout on `get_json` (`/api/v1/pods`).
    let mut stall_pods = KubernetesPodDiscovery::new(KubernetesSdConfig {
        api_server: Some(format!("http://{addr}")),
        role: Some(KubernetesRole::Pod),
        ..KubernetesSdConfig::default()
    })
    .unwrap()
    .with_request_timeout(Duration::from_millis(200));

    let err = stall_pods.refresh().await.unwrap_err();
    assert!(
        matches!(&err, DiscoveryError::Http(e) if e.is_timeout() && e.url().map(|u| u.path()) == Some("/api/v1/pods")),
        "expected timeout error on /api/v1/pods, got: {err:?}"
    );

    // 2. Timeout on `get_optional_json` (`/api/v1/namespaces/slow-ns`).
    let mut stall_ns = KubernetesPodDiscovery::new(KubernetesSdConfig {
        api_server: Some(format!("http://{addr}")),
        role: Some(KubernetesRole::Pod),
        namespaces: KubernetesNamespaceDiscovery {
            own_namespace: false,
            names: vec!["slow-ns".to_owned()],
        },
        attach_metadata: KubernetesAttachMetadataConfig {
            namespace: true,
            ..KubernetesAttachMetadataConfig::default()
        },
        ..KubernetesSdConfig::default()
    })
    .unwrap()
    .with_request_timeout(Duration::from_millis(200));

    let err = stall_ns.refresh().await.unwrap_err();
    assert!(
        matches!(&err, DiscoveryError::Http(e) if e.is_timeout() && e.url().map(|u| u.path()) == Some("/api/v1/namespaces/slow-ns")),
        "expected timeout error on /api/v1/namespaces/slow-ns, got: {err:?}"
    );
}

#[tokio::test]
async fn kubernetes_pod_discovery_follows_list_pagination_and_rejects_cycles() {
    common::install_crypto_provider();
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Some(req_str) = read_http_head(&mut stream).await else {
                    return;
                };
                let first_line = req_str.lines().next().unwrap_or("");
                let body = if first_line
                    .starts_with("GET /api/v1/pods?labelSelector=app%3Dweb&resourceVersion=0 ")
                {
                    r#"{"metadata":{"continue":"page-2"},"items":[{"metadata":{"name":"pod-1","namespace":"default"},"spec":{"nodeName":"node-1","containers":[{"name":"app","image":"app:1","ports":[{"containerPort":8080,"protocol":"TCP"}]}]},"status":{"phase":"Running","podIP":"10.0.0.1"}}]}"#
                } else if first_line
                    .starts_with("GET /api/v1/pods?labelSelector=app%3Dweb&continue=page-2 ")
                {
                    r#"{"metadata":{"continue":""},"items":[{"metadata":{"name":"pod-2","namespace":"default"},"spec":{"nodeName":"node-2","containers":[{"name":"app","image":"app:1","ports":[{"containerPort":8080,"protocol":"TCP"}]}]},"status":{"phase":"Running","podIP":"10.0.0.2"}}]}"#
                } else if first_line.starts_with("GET /api/v1/nodes?resourceVersion=0 ") {
                    r#"{"metadata":{"continue":"nodes-2"},"items":[{"metadata":{"name":"node-1","labels":{"zone":"a"}}}]}"#
                } else if first_line.starts_with("GET /api/v1/nodes?continue=nodes-2 ") {
                    r#"{"metadata":{"continue":null},"items":[{"metadata":{"name":"node-2","labels":{"zone":"b"}}}]}"#
                } else if first_line
                    .starts_with("GET /api/v1/namespaces/loop/pods?resourceVersion=0 ")
                    || first_line.starts_with("GET /api/v1/namespaces/loop/pods?continue=stuck ")
                {
                    r#"{"metadata":{"continue":"stuck"},"items":[]}"#
                } else {
                    panic!("unexpected request line: {first_line}");
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let mut paginated = KubernetesPodDiscovery::new(KubernetesSdConfig {
        api_server: Some(format!("http://{addr}")),
        role: Some(KubernetesRole::Pod),
        selectors: vec![KubernetesSelectorConfig {
            role: Some(KubernetesRole::Pod),
            label: "app=web".to_owned(),
            field: String::new(),
        }],
        attach_metadata: KubernetesAttachMetadataConfig {
            node: true,
            ..KubernetesAttachMetadataConfig::default()
        },
        ..KubernetesSdConfig::default()
    })
    .unwrap();
    let groups = paginated.refresh().await.unwrap();
    assert_eq!(groups.len(), 2);
    assert_eq!(groups[0].source, "pod/default/pod-1");
    assert_eq!(
        groups[0].labels.get("__meta_kubernetes_node_label_zone"),
        Some(&"a".to_owned())
    );
    assert_eq!(groups[1].source, "pod/default/pod-2");
    assert_eq!(
        groups[1].labels.get("__meta_kubernetes_node_label_zone"),
        Some(&"b".to_owned())
    );

    let mut cyclic = KubernetesPodDiscovery::new(KubernetesSdConfig {
        api_server: Some(format!("http://{addr}")),
        role: Some(KubernetesRole::Pod),
        namespaces: KubernetesNamespaceDiscovery {
            own_namespace: false,
            names: vec!["loop".to_owned()],
        },
        ..KubernetesSdConfig::default()
    })
    .unwrap();
    let err = cyclic.refresh().await.unwrap_err().to_string();
    assert!(
        err.contains("repeated continue token"),
        "expected cycle error, got: {err}"
    );
}

#[tokio::test]
async fn discovery_error_redacts_url_password_and_converts_http_config_errors() {
    common::install_crypto_provider();
    use prometheus_scrape_manager::discovery::DiscoveryError;
    use prometheus_scrape_manager::http_config::HttpConfigError;

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let _ = read_http_head(&mut stream).await;
            let resp =
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    let mut disc = KubernetesPodDiscovery::new(KubernetesSdConfig {
        api_server: Some(format!("http://prom:top-secret-pw@{addr}")),
        role: Some(KubernetesRole::Pod),
        ..KubernetesSdConfig::default()
    })
    .unwrap();
    let err = disc.refresh().await.unwrap_err();
    let display = err.to_string();
    let debug = format!("{err:?}");
    assert!(
        matches!(&err, DiscoveryError::Http(e) if e.status() == Some(reqwest::StatusCode::UNAUTHORIZED)),
        "expected 401 HTTP error, got: {debug}"
    );
    assert!(
        !display.contains("top-secret-pw"),
        "password leaked in Display: {display}"
    );
    assert!(
        !debug.contains("top-secret-pw"),
        "password leaked in Debug: {debug}"
    );

    let io_err = DiscoveryError::from(HttpConfigError::Io(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "missing cred file",
    )));
    assert!(matches!(io_err, DiscoveryError::Io(_)));
    let cfg_err = DiscoveryError::from(HttpConfigError::InvalidConfig("bad http cfg".to_owned()));
    assert!(matches!(cfg_err, DiscoveryError::InvalidConfig(m) if m == "bad http cfg"));
}

#[tokio::test]
async fn kubernetes_pod_discovery_http_json_errors_remaining_endpoints_and_with_client() {
    common::install_crypto_provider();
    use prometheus_scrape_manager::discovery::DiscoveryError;
    use std::sync::{Arc, Mutex};

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_srv = Arc::clone(&seen_paths);

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen_srv = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                let Some(req_str) = read_http_head(&mut stream).await else {
                    return;
                };
                let first_line = req_str.lines().next().unwrap_or("");
                let path = first_line
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_owned();
                seen_srv.lock().unwrap().push(path.clone());

                let (status, body) = match path.as_str() {
                    "/api/v1/namespaces/err-403/pods?resourceVersion=0" => {
                        ("403 Forbidden", r#"{"status":"Failure","code":403}"#)
                    }
                    "/api/v1/namespaces/err-500/pods?resourceVersion=0" => (
                        "500 Internal Server Error",
                        r#"{"status":"Failure","code":500}"#,
                    ),
                    "/api/v1/namespaces/bad-json/pods?resourceVersion=0" => {
                        ("200 OK", "not valid json")
                    }
                    "/api/v1/namespaces/ns-403/pods?resourceVersion=0" => {
                        ("200 OK", r#"{"items":[]}"#)
                    }
                    "/api/v1/namespaces/ns-403" => {
                        ("403 Forbidden", r#"{"status":"Failure","code":403}"#)
                    }
                    "/api/v1/namespaces/ns-bad-json/pods?resourceVersion=0" => {
                        ("200 OK", r#"{"items":[]}"#)
                    }
                    "/api/v1/namespaces/ns-bad-json" => ("200 OK", "{broken"),
                    "/api/v1/pods?resourceVersion=0" => (
                        "200 OK",
                        r#"{"items":[{"metadata":{"name":"all-ns-pod","namespace":"ns-a","ownerReferences":[{"kind":"ReplicaSet","name":"shared-rs","controller":true}]},"spec":{"containers":[{"name":"app","image":"app:1","ports":[{"containerPort":8080,"protocol":"TCP"}]}]},"status":{"phase":"Running","podIP":"10.1.0.1"}}]}"#,
                    ),
                    "/apis/apps/v1/replicasets?resourceVersion=0" => (
                        "200 OK",
                        r#"{"items":[{"metadata":{"name":"shared-rs","namespace":"ns-a","ownerReferences":[{"kind":"Deployment","name":"all-ns-deploy","controller":true}]}}]}"#,
                    ),
                    "/api/v1/namespaces/ns-a/pods?resourceVersion=0" => (
                        "200 OK",
                        r#"{"items":[{"metadata":{"name":"pod-rs-a","namespace":"ns-a","ownerReferences":[{"kind":"ReplicaSet","name":"shared-rs","controller":true}]},"spec":{"containers":[{"name":"app","image":"app:1","ports":[{"containerPort":8080,"protocol":"TCP"}]}]},"status":{"phase":"Running","podIP":"10.2.0.1"}},{"metadata":{"name":"pod-job-a","namespace":"ns-a","ownerReferences":[{"kind":"Job","name":"shared-job","controller":true}]},"spec":{"containers":[{"name":"worker","image":"w:1","ports":[]}]},"status":{"phase":"Running","podIP":"10.2.0.2"}}]}"#,
                    ),
                    "/api/v1/namespaces/ns-b/pods?resourceVersion=0" => (
                        "200 OK",
                        r#"{"items":[{"metadata":{"name":"pod-rs-b","namespace":"ns-b","ownerReferences":[{"kind":"ReplicaSet","name":"shared-rs","controller":true}]},"spec":{"containers":[{"name":"app","image":"app:1","ports":[{"containerPort":8080,"protocol":"TCP"}]}]},"status":{"phase":"Running","podIP":"10.2.0.3"}},{"metadata":{"name":"pod-job-b","namespace":"ns-b","ownerReferences":[{"kind":"Job","name":"shared-job","controller":true}]},"spec":{"containers":[{"name":"worker","image":"w:1","ports":[]}]},"status":{"phase":"Running","podIP":"10.2.0.4"}}]}"#,
                    ),
                    "/apis/apps/v1/namespaces/ns-a/replicasets?resourceVersion=0" => (
                        "200 OK",
                        r#"{"items":[{"metadata":{"name":"shared-rs","namespace":"ns-a","ownerReferences":[{"kind":"Deployment","name":"deploy-a","controller":true}]}}]}"#,
                    ),
                    "/apis/apps/v1/namespaces/ns-b/replicasets?resourceVersion=0" => (
                        "200 OK",
                        r#"{"items":[{"metadata":{"name":"shared-rs","namespace":"ns-b","ownerReferences":[{"kind":"Deployment","name":"deploy-b","controller":true}]}}]}"#,
                    ),
                    "/apis/batch/v1/namespaces/ns-a/jobs?resourceVersion=0" => (
                        "200 OK",
                        r#"{"items":[{"metadata":{"name":"shared-job","namespace":"ns-a","ownerReferences":[{"kind":"CronJob","name":"cron-a","controller":true}]}}]}"#,
                    ),
                    "/apis/batch/v1/namespaces/ns-b/jobs?resourceVersion=0" => (
                        "200 OK",
                        r#"{"items":[{"metadata":{"name":"shared-job","namespace":"ns-b","ownerReferences":[{"kind":"CronJob","name":"cron-b","controller":true}]}}]}"#,
                    ),
                    "/api/v1/namespaces/job-only/pods?resourceVersion=0" => (
                        "200 OK",
                        r#"{"items":[{"metadata":{"name":"job-pod","namespace":"job-only","ownerReferences":[{"kind":"Job","name":"adhoc-job","controller":true}]},"spec":{"containers":[{"name":"worker","image":"w:1","ports":[]}]},"status":{"phase":"Running","podIP":"10.3.0.1"}}]}"#,
                    ),
                    other => panic!("unexpected path: {other}"),
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    // 1. Non-2xx HTTP errors on `get_json` and `get_optional_json`, plus `DiscoveryError::Json`.
    let make_ns_disc = |ns: &str, attach_ns: bool| {
        KubernetesPodDiscovery::new(KubernetesSdConfig {
            api_server: Some(format!("http://{addr}")),
            role: Some(KubernetesRole::Pod),
            namespaces: KubernetesNamespaceDiscovery {
                own_namespace: false,
                names: vec![ns.to_owned()],
            },
            attach_metadata: KubernetesAttachMetadataConfig {
                namespace: attach_ns,
                ..KubernetesAttachMetadataConfig::default()
            },
            ..KubernetesSdConfig::default()
        })
        .unwrap()
    };

    let err_403 = make_ns_disc("err-403", false).refresh().await.unwrap_err();
    assert!(
        matches!(&err_403, DiscoveryError::Http(e) if e.status() == Some(reqwest::StatusCode::FORBIDDEN))
    );
    let err_500 = make_ns_disc("err-500", false).refresh().await.unwrap_err();
    assert!(
        matches!(&err_500, DiscoveryError::Http(e) if e.status() == Some(reqwest::StatusCode::INTERNAL_SERVER_ERROR))
    );
    let err_json = make_ns_disc("bad-json", false).refresh().await.unwrap_err();
    assert!(matches!(err_json, DiscoveryError::Json(_)));

    let err_ns_403 = make_ns_disc("ns-403", true).refresh().await.unwrap_err();
    assert!(
        matches!(&err_ns_403, DiscoveryError::Http(e) if e.status() == Some(reqwest::StatusCode::FORBIDDEN))
    );
    let err_ns_json = make_ns_disc("ns-bad-json", true)
        .refresh()
        .await
        .unwrap_err();
    assert!(matches!(err_ns_json, DiscoveryError::Json(_)));

    // 2. All-namespaces `attach_metadata.deployment` using `with_client` and `config()`.
    let custom_client = reqwest::Client::new();
    assert!(
        KubernetesPodDiscovery::with_client(
            KubernetesSdConfig {
                role: Some(KubernetesRole::Node),
                ..KubernetesSdConfig::default()
            },
            custom_client.clone(),
        )
        .is_err()
    );
    assert!(
        KubernetesPodDiscovery::with_client(
            KubernetesSdConfig {
                role: Some(KubernetesRole::Pod),
                kubeconfig_file: "/etc/kubeconfig".to_owned(),
                ..KubernetesSdConfig::default()
            },
            custom_client.clone(),
        )
        .is_err()
    );
    let mut all_ns_deploy = KubernetesPodDiscovery::with_client(
        KubernetesSdConfig {
            api_server: Some(format!("http://{addr}")),
            role: Some(KubernetesRole::Pod),
            attach_metadata: KubernetesAttachMetadataConfig {
                deployment: true,
                ..KubernetesAttachMetadataConfig::default()
            },
            ..KubernetesSdConfig::default()
        },
        custom_client,
    )
    .unwrap();
    assert_eq!(all_ns_deploy.config().role, Some(KubernetesRole::Pod));
    assert_eq!(
        all_ns_deploy.config().api_server.as_deref(),
        Some(format!("http://{addr}").as_str())
    );
    let all_groups = all_ns_deploy.refresh().await.unwrap();
    assert_eq!(all_groups.len(), 1);
    assert_eq!(
        all_groups[0]
            .labels
            .get("__meta_kubernetes_pod_deployment_name"),
        Some(&"all-ns-deploy".to_owned())
    );

    // 3. Multi-namespace deployment + cronjob isolation for identically named ReplicaSets/Jobs.
    let mut multi_disc = KubernetesPodDiscovery::new(KubernetesSdConfig {
        api_server: Some(format!("http://{addr}")),
        role: Some(KubernetesRole::Pod),
        namespaces: KubernetesNamespaceDiscovery {
            own_namespace: false,
            names: vec!["ns-a".to_owned(), "ns-b".to_owned()],
        },
        attach_metadata: KubernetesAttachMetadataConfig {
            deployment: true,
            job: true,
            cronjob: true,
            ..KubernetesAttachMetadataConfig::default()
        },
        ..KubernetesSdConfig::default()
    })
    .unwrap();
    let multi_groups = multi_disc.refresh().await.unwrap();
    assert_eq!(multi_groups.len(), 4);
    assert_eq!(
        multi_groups[0]
            .labels
            .get("__meta_kubernetes_pod_deployment_name"),
        Some(&"deploy-a".to_owned())
    );
    assert_eq!(
        multi_groups[1]
            .labels
            .get("__meta_kubernetes_pod_cronjob_name"),
        Some(&"cron-a".to_owned())
    );
    assert_eq!(
        multi_groups[2]
            .labels
            .get("__meta_kubernetes_pod_deployment_name"),
        Some(&"deploy-b".to_owned())
    );
    assert_eq!(
        multi_groups[3]
            .labels
            .get("__meta_kubernetes_pod_cronjob_name"),
        Some(&"cron-b".to_owned())
    );

    // 4. `attach_metadata.job: true, cronjob: false` attaches job name without querying `/jobs`.
    seen_paths.lock().unwrap().clear();
    let mut job_only_disc = KubernetesPodDiscovery::new(KubernetesSdConfig {
        api_server: Some(format!("http://{addr}")),
        role: Some(KubernetesRole::Pod),
        namespaces: KubernetesNamespaceDiscovery {
            own_namespace: false,
            names: vec!["job-only".to_owned()],
        },
        attach_metadata: KubernetesAttachMetadataConfig {
            job: true,
            cronjob: false,
            ..KubernetesAttachMetadataConfig::default()
        },
        ..KubernetesSdConfig::default()
    })
    .unwrap();
    let job_only_groups = job_only_disc.refresh().await.unwrap();
    assert_eq!(job_only_groups.len(), 1);
    assert_eq!(
        job_only_groups[0]
            .labels
            .get("__meta_kubernetes_pod_job_name"),
        Some(&"adhoc-job".to_owned())
    );
    assert_eq!(
        *seen_paths.lock().unwrap(),
        vec!["/api/v1/namespaces/job-only/pods?resourceVersion=0".to_owned()]
    );
}

/// A pod that disappears between passes must be reported as a group with no targets, so the
/// consumer drops it. Prometheus sends the same empty group from its informer in
/// `discovery/kubernetes/pod.go` when a pod leaves the store.
#[tokio::test]
async fn pod_removed_between_refreshes_is_reported_as_an_empty_group() {
    common::install_crypto_provider();
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let pass = std::sync::Arc::new(AtomicU64::new(0));
    let server_pass = std::sync::Arc::clone(&pass);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let server_pass = std::sync::Arc::clone(&server_pass);
            tokio::spawn(async move {
                if read_http_head(&mut stream).await.is_none() {
                    return;
                }
                // The first pass sees both pods, every later pass only `keeper`.
                let body = if server_pass.fetch_add(1, Ordering::SeqCst) == 0 {
                    r#"{"items": [
                        {"metadata": {"name": "keeper", "namespace": "ns"},
                         "spec": {"containers": [{"name": "c", "image": "i", "ports": [{"name": "m", "containerPort": 9100, "protocol": "TCP"}]}]},
                         "status": {"phase": "Running", "podIP": "10.0.0.1"}},
                        {"metadata": {"name": "goner", "namespace": "ns"},
                         "spec": {"containers": [{"name": "c", "image": "i", "ports": [{"name": "m", "containerPort": 9100, "protocol": "TCP"}]}]},
                         "status": {"phase": "Running", "podIP": "10.0.0.2"}}
                    ]}"#
                } else {
                    r#"{"items": [
                        {"metadata": {"name": "keeper", "namespace": "ns"},
                         "spec": {"containers": [{"name": "c", "image": "i", "ports": [{"name": "m", "containerPort": 9100, "protocol": "TCP"}]}]},
                         "status": {"phase": "Running", "podIP": "10.0.0.1"}}
                    ]}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let cfg: KubernetesSdConfig = serde_json::from_str(&format!(
        r#"{{"api_server": "http://{addr}", "role": "pod",
             "namespaces": {{"names": ["ns"]}}}}"#
    ))
    .unwrap();
    let mut discovery = KubernetesPodDiscovery::new(cfg).unwrap();

    let first = discovery.refresh().await.unwrap();
    let mut first_sources: Vec<&str> = first.iter().map(|g| g.source.as_str()).collect();
    first_sources.sort_unstable();
    assert_eq!(first_sources, vec!["pod/ns/goner", "pod/ns/keeper"]);
    assert!(first.iter().all(|g| !g.targets.is_empty()));

    let second = discovery.refresh().await.unwrap();
    let mut second_sources: Vec<&str> = second.iter().map(|g| g.source.as_str()).collect();
    second_sources.sort_unstable();
    assert_eq!(second_sources, vec!["pod/ns/goner", "pod/ns/keeper"]);
    let goner = second
        .iter()
        .find(|g| g.source == "pod/ns/goner")
        .expect("removed pod must still be reported");
    assert!(
        goner.targets.is_empty(),
        "removed pod must be reported with no targets, got {:?}",
        goner.targets
    );
    assert!(
        !second
            .iter()
            .find(|g| g.source == "pod/ns/keeper")
            .unwrap()
            .targets
            .is_empty()
    );

    // The removal is reported once: a source already dropped is not re-emitted.
    let third = discovery.refresh().await.unwrap();
    let third_sources: Vec<&str> = third.iter().map(|g| g.source.as_str()).collect();
    assert_eq!(third_sources, vec!["pod/ns/keeper"]);
}

/// Serves one scripted response per request, repeating the last one once the script runs out.
async fn spawn_scripted_api(responses: Vec<(&'static str, &'static str)>) -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let pass = std::sync::Arc::new(AtomicU64::new(0));

    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let pass = std::sync::Arc::clone(&pass);
            let responses = responses.clone();
            tokio::spawn(async move {
                if read_http_head(&mut stream).await.is_none() {
                    return;
                }
                let idx = pass.fetch_add(1, Ordering::SeqCst) as usize;
                let (status, body) = responses[idx.min(responses.len() - 1)];
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len(),
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

const TWO_PODS: &str = r#"{"items": [
    {"metadata": {"name": "keeper", "namespace": "ns"},
     "spec": {"containers": [{"name": "c", "image": "i", "ports": [{"name": "m", "containerPort": 9100, "protocol": "TCP"}]}]},
     "status": {"phase": "Running", "podIP": "10.0.0.1"}},
    {"metadata": {"name": "goner", "namespace": "ns"},
     "spec": {"containers": [{"name": "c", "image": "i", "ports": [{"name": "m", "containerPort": 9100, "protocol": "TCP"}]}]},
     "status": {"phase": "Running", "podIP": "10.0.0.2"}}
]}"#;

fn pod_sd_config(addr: SocketAddr) -> KubernetesSdConfig {
    serde_json::from_str(&format!(
        r#"{{"api_server": "http://{addr}", "role": "pod",
             "namespaces": {{"names": ["ns"]}}}}"#
    ))
    .unwrap()
}

fn sorted_sources(groups: &[prometheus_scrape_manager::discovery::TargetGroup]) -> Vec<&str> {
    let mut out: Vec<&str> = groups.iter().map(|g| g.source.as_str()).collect();
    out.sort_unstable();
    out
}

/// A failed pass must not disturb the removal bookkeeping: it reports nothing, so the sources
/// the last successful pass saw are still the ones a later pass compares against. Every pod
/// disappearing at once is the extreme case of that comparison.
#[tokio::test]
async fn pod_removals_survive_a_failed_refresh_and_an_empty_pod_list() {
    common::install_crypto_provider();
    let addr = spawn_scripted_api(vec![
        ("200 OK", TWO_PODS),
        (
            "500 Internal Server Error",
            r#"{"status":"Failure","code":500}"#,
        ),
        ("200 OK", r#"{"items": []}"#),
    ])
    .await;
    let mut discovery = KubernetesPodDiscovery::new(pod_sd_config(addr)).unwrap();

    let first = discovery.refresh().await.unwrap();
    assert_eq!(sorted_sources(&first), ["pod/ns/goner", "pod/ns/keeper"]);
    assert!(first.iter().all(|g| !g.targets.is_empty()));

    let failed = discovery.refresh().await;
    assert!(
        failed.is_err(),
        "a 500 from the API server must fail the pass"
    );

    // Every pod is gone now, and both were still reported by the last successful pass.
    let third = discovery.refresh().await.unwrap();
    assert_eq!(
        sorted_sources(&third),
        ["pod/ns/goner", "pod/ns/keeper"],
        "the failed pass must not have cleared the sources to compare against"
    );
    assert!(
        third.iter().all(|g| g.targets.is_empty()),
        "every pod disappearing must report every source empty, got {third:?}"
    );

    let fourth = discovery.refresh().await.unwrap();
    assert!(
        fourth.is_empty(),
        "removals are reported once, got {fourth:?}"
    );
}

/// Cloning a discovery that has already polled must not carry its reported-source history into
/// the clone: the clone's consumer never saw those pods, so an empty group for them would drop
/// targets that this clone never reported.
#[tokio::test]
async fn a_clone_does_not_inherit_the_originals_reported_sources() {
    common::install_crypto_provider();
    use std::time::Duration;

    let addr = spawn_scripted_api(vec![("200 OK", TWO_PODS), ("200 OK", r#"{"items": []}"#)]).await;
    let mut original = KubernetesPodDiscovery::new(pod_sd_config(addr)).unwrap();

    assert_eq!(
        sorted_sources(&original.refresh().await.unwrap()),
        ["pod/ns/goner", "pod/ns/keeper"]
    );

    let mut clone = original
        .clone()
        .with_request_timeout(Duration::from_secs(5));
    let first_pass_of_clone = clone.refresh().await.unwrap();
    assert!(
        first_pass_of_clone.is_empty(),
        "a clone's first pass must report only what it found, got {first_pass_of_clone:?}"
    );

    // The original still owes its own consumer the two removals.
    let after = original.refresh().await.unwrap();
    assert_eq!(sorted_sources(&after), ["pod/ns/goner", "pod/ns/keeper"]);
    assert!(after.iter().all(|g| g.targets.is_empty()));
}
