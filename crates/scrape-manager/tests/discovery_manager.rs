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

//! Integration tests for [`DiscoveryManager`], driving discoverers defined outside the crate.

mod common;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use prometheus_scrape_manager::discovery::kubernetes::{
    KubernetesPodDiscovery, KubernetesSdConfig,
};
use prometheus_scrape_manager::discovery::{
    ADDRESS_LABEL, Discoverer, DiscoveryConfigs, DiscoveryManager, DiscoverySink, DnsDiscovery,
    DnsSdConfig, RefreshFuture, ResolvConf, TargetGroup,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::time::Instant;

fn group(source: &str, addresses: &[&str]) -> TargetGroup {
    TargetGroup {
        targets: addresses
            .iter()
            .map(|a| BTreeMap::from([(ADDRESS_LABEL.to_owned(), (*a).to_owned())]))
            .collect(),
        labels: BTreeMap::new(),
        source: source.to_owned(),
    }
}

fn sources(merged: &BTreeMap<String, Vec<TargetGroup>>, job: &str) -> Vec<String> {
    let mut out: Vec<String> = merged[job].iter().map(|g| g.source.clone()).collect();
    out.sort();
    out
}

/// Clones the borrowed target sets handed to [`DiscoverySink::on_targets`], the way a sink that
/// keeps them past the call has to.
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

/// A discovery mechanism defined outside the crate, proving [`Discoverer`] is implementable and
/// dyn-compatible from downstream code.
struct StaticDiscoverer {
    passes: Vec<Vec<TargetGroup>>,
    next: usize,
}

impl StaticDiscoverer {
    fn new(passes: Vec<Vec<TargetGroup>>) -> Box<Self> {
        Box::new(Self { passes, next: 0 })
    }
}

impl Discoverer for StaticDiscoverer {
    fn refresh(&mut self) -> RefreshFuture<'_> {
        if self.next >= self.passes.len() {
            // Nothing left to report, so stay quiet instead of repeating the last pass.
            return Box::pin(std::future::pending());
        }
        let groups = self.passes[self.next].clone();
        self.next += 1;
        Box::pin(std::future::ready(Ok(groups)))
    }
}

struct Collector {
    stop_after: usize,
    updates: RefCell<Vec<BTreeMap<String, Vec<TargetGroup>>>>,
}

impl Collector {
    fn new(stop_after: usize) -> Self {
        Self {
            stop_after,
            updates: RefCell::new(Vec::new()),
        }
    }
}

impl DiscoverySink for Collector {
    async fn on_targets(&self, targets: &BTreeMap<String, Vec<&TargetGroup>>) -> ControlFlow<()> {
        self.updates.borrow_mut().push(owned(targets));
        if self.updates.borrow().len() >= self.stop_after {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }
}

#[tokio::test(start_paused = true)]
async fn providers_are_merged_per_scrape_job() {
    let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
    // `shared` feeds both jobs, `only_a` feeds one, and `job_b` therefore sees only `shared`.
    manager.add_provider(
        "shared",
        ["job_a", "job_b"],
        Duration::from_secs(60),
        StaticDiscoverer::new(vec![vec![group("shared_g", &["10.0.0.1:9100"])]]),
    );
    manager.add_provider(
        "only_a",
        ["job_a"],
        Duration::from_secs(60),
        StaticDiscoverer::new(vec![vec![group("a_g", &["10.0.0.2:9100"])]]),
    );

    let sink = Collector::new(1);
    manager.run(&sink).await;

    let updates = sink.updates.borrow();
    assert_eq!(updates.len(), 1);
    assert_eq!(sources(&updates[0], "job_a"), ["a_g", "shared_g"]);
    assert_eq!(sources(&updates[0], "job_b"), ["shared_g"]);
}

#[tokio::test(start_paused = true)]
async fn a_job_whose_providers_report_nothing_still_gets_an_entry() {
    let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
    manager.add_provider(
        "empty",
        ["quiet_job"],
        Duration::from_secs(60),
        StaticDiscoverer::new(vec![vec![]]),
    );
    manager.add_provider(
        "busy",
        ["busy_job"],
        Duration::from_secs(60),
        StaticDiscoverer::new(vec![vec![group("g", &["10.0.0.1:9100"])]]),
    );

    let sink = Collector::new(1);
    manager.run(&sink).await;

    let updates = sink.updates.borrow();
    let merged = &updates[0];
    assert!(
        merged.contains_key("quiet_job"),
        "a job with no targets must still be reported so consumers drop stale targets"
    );
    assert!(merged["quiet_job"].is_empty());
    assert_eq!(sources(merged, "busy_job"), ["g"]);
}

/// A successful pass counts as a change even when it carries no groups, so a job whose only
/// provider finds nothing still gets its empty entry.
#[tokio::test(start_paused = true)]
async fn a_pass_without_groups_alone_triggers_an_update() {
    let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
    manager.add_provider(
        "empty",
        ["quiet_job"],
        Duration::from_secs(60),
        StaticDiscoverer::new(vec![vec![]]),
    );

    let sink = Collector::new(1);
    // `run` never returns if the pass is ignored, so bound it to fail instead of hanging.
    tokio::time::timeout(Duration::from_secs(10), manager.run(&sink))
        .await
        .expect("an empty pass must reach the sink");

    let updates = sink.updates.borrow();
    assert_eq!(
        updates[0],
        BTreeMap::from([("quiet_job".to_owned(), vec![])])
    );
}

/// The single address a job's `source` currently resolves to.
fn address(merged: &BTreeMap<String, Vec<TargetGroup>>, job: &str, source: &str) -> String {
    let group = merged[job]
        .iter()
        .find(|g| g.source == source)
        .unwrap_or_else(|| panic!("job {job} has no source {source}"));
    assert_eq!(group.targets.len(), 1, "expected one target in {source}");
    group.targets[0][ADDRESS_LABEL].clone()
}

/// Each provider is polled on the interval it was registered with, not on one shared schedule.
///
/// `fast` reports at 0ms and 200ms while `slow`, whose second pass is 30s away, reports only at
/// 0ms. Both updates must therefore carry `slow`'s first pass, the run must end on `fast`'s
/// second update rather than waiting for `slow`, and `slow` must never reach its second pass.
#[tokio::test(start_paused = true)]
async fn providers_refresh_on_their_own_intervals() {
    let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
    manager.add_provider(
        "fast",
        ["job"],
        Duration::from_millis(200),
        StaticDiscoverer::new(vec![
            vec![group("fast_g", &["10.0.0.1:9100"])],
            vec![group("fast_g", &["10.0.0.9:9100"])],
        ]),
    );
    manager.add_provider(
        "slow",
        ["job"],
        Duration::from_secs(30),
        StaticDiscoverer::new(vec![
            vec![group("slow_g", &["10.0.0.2:9100"])],
            vec![group("slow_g", &["10.0.0.99:9100"])],
        ]),
    );

    let sink = Collector::new(2);
    let started = Instant::now();
    manager.run(&sink).await;

    let updates = sink.updates.borrow();
    assert_eq!(updates.len(), 2);
    assert_eq!(sources(&updates[0], "job"), ["fast_g", "slow_g"]);
    assert_eq!(address(&updates[0], "job", "fast_g"), "10.0.0.1:9100");
    assert_eq!(address(&updates[0], "job", "slow_g"), "10.0.0.2:9100");
    // The slow provider's single pass survives the fast provider's second update.
    assert_eq!(sources(&updates[1], "job"), ["fast_g", "slow_g"]);
    assert_eq!(address(&updates[1], "job", "fast_g"), "10.0.0.9:9100");
    assert_eq!(
        address(&updates[1], "job", "slow_g"),
        "10.0.0.2:9100",
        "the 30s provider must not have been polled a second time"
    );
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(200) && elapsed < Duration::from_secs(1),
        "the second update must follow the fast provider's second pass, took {elapsed:?}"
    );
}

/// Minimal Kubernetes API server returning a pod list, dropping `goner` once `removed` is set,
/// so the manager sees a pod disappear between two polls. Counts the requests in `lists`.
async fn spawn_pod_api(removed: Arc<AtomicBool>, lists: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let removed = Arc::clone(&removed);
            let lists = Arc::clone(&lists);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 512];
                while let Ok(n) = stream.read(&mut chunk).await {
                    if n == 0 {
                        return;
                    }
                    head.extend_from_slice(&chunk[..n]);
                    if head.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                lists.fetch_add(1, Ordering::SeqCst);
                let keeper = r#"{"metadata": {"name": "keeper", "namespace": "ns"},
                     "spec": {"containers": [{"name": "c", "image": "i", "ports": [{"name": "m", "containerPort": 9100, "protocol": "TCP"}]}]},
                     "status": {"phase": "Running", "podIP": "10.0.0.1"}}"#;
                let goner = r#"{"metadata": {"name": "goner", "namespace": "ns"},
                     "spec": {"containers": [{"name": "c", "image": "i", "ports": [{"name": "m", "containerPort": 9100, "protocol": "TCP"}]}]},
                     "status": {"phase": "Running", "podIP": "10.0.0.2"}}"#;
                let body = if !removed.load(Ordering::SeqCst) {
                    format!(r#"{{"items": [{keeper}, {goner}]}}"#)
                } else {
                    format!(r#"{{"items": [{keeper}]}}"#)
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
    addr
}

fn decode_qname(query: &[u8]) -> (String, usize) {
    let mut offset = 12;
    let mut labels = Vec::new();
    while query[offset] != 0 {
        let len = query[offset] as usize;
        labels.push(String::from_utf8_lossy(&query[offset + 1..offset + 1 + len]).into_owned());
        offset += 1 + len;
    }
    (format!("{}.", labels.join(".")), offset + 1 + 4)
}

/// Minimal DNS server answering every name with one A record until `removed` is set. After it,
/// `app.local` gets `NXDOMAIN` and `broken.local` gets `SERVFAIL`, counted in `servfails`.
async fn spawn_dns(removed: Arc<AtomicBool>, servfails: Arc<AtomicUsize>) -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((len, peer)) = socket.recv_from(&mut buf).await {
            let query = &buf[..len];
            let (qname, qend) = decode_qname(query);
            // 2 = SERVFAIL, 3 = NXDOMAIN, 0 = NOERROR with one answer.
            let rcode: u16 = match qname.as_str() {
                "broken.local." if removed.load(Ordering::SeqCst) => {
                    servfails.fetch_add(1, Ordering::SeqCst);
                    2
                }
                "app.local." if removed.load(Ordering::SeqCst) => 3,
                _ => 0,
            };
            let mut resp = Vec::with_capacity(64);
            resp.extend_from_slice(&query[0..2]);
            resp.extend_from_slice(&(0x8180u16 | rcode).to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&u16::from(rcode == 0).to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&query[12..qend]);
            if rcode == 0 {
                resp.push(0);
                resp.extend_from_slice(&1u16.to_be_bytes()); // A
                resp.extend_from_slice(&1u16.to_be_bytes()); // IN
                resp.extend_from_slice(&60u32.to_be_bytes());
                resp.extend_from_slice(&4u16.to_be_bytes());
                resp.extend_from_slice(&[10, 0, 0, 5]);
            }
            let _ = socket.send_to(&resp, peer).await;
        }
    });
    addr
}

/// Triggers the removals once the target sets reach the state both mechanisms report before
/// them, then stops the manager once they reach the state both converge on after them, keeping
/// every update seen on the way.
///
/// Flipping `removed` from the sink, rather than at a fixed time, keeps the test independent of
/// how long the two mechanisms take to report on a loaded runner.
struct UntilConverged {
    removed: Arc<AtomicBool>,
    servfails: Arc<AtomicUsize>,
    updates: RefCell<Vec<BTreeMap<String, Vec<TargetGroup>>>>,
}

impl UntilConverged {
    fn initial(merged: &BTreeMap<String, Vec<TargetGroup>>) -> bool {
        sources(merged, "k8s") == ["pod/ns/goner", "pod/ns/keeper"]
            && sources(merged, "dns") == ["app.local", "broken.local"]
    }
}

impl DiscoverySink for UntilConverged {
    async fn on_targets(&self, targets: &BTreeMap<String, Vec<&TargetGroup>>) -> ControlFlow<()> {
        let merged = owned(targets);
        if Self::initial(&merged) {
            self.removed.store(true, Ordering::SeqCst);
        }
        // `broken.local` is queried once per pass and passes do not overlap, so a second
        // `SERVFAIL` means the pass that got the first one is already part of `merged`.
        let converged = self.servfails.load(Ordering::SeqCst) >= 2
            && sources(&merged, "k8s") == ["pod/ns/keeper"]
            && merged["dns"].iter().all(|g| g.source != "app.local");
        self.updates.borrow_mut().push(merged);
        if converged {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }
}

/// Drives the two mechanisms this crate ships through [`DiscoveryManager`], which is the only
/// way their [`Discoverer`] impls run: the per-mechanism tests call the inherent `refresh`.
///
/// Both report a removal in the way the update contract prescribes, and the manager must apply
/// both: Kubernetes synthesizes an empty group for the pod that left the API server, DNS emits
/// an empty group for the name that started returning `NXDOMAIN`. The name that starts failing
/// with `SERVFAIL` is left out of the batch instead, so it keeps the target it resolved to before.
#[tokio::test]
async fn kubernetes_and_dns_discoverers_report_targets_and_removals_through_the_manager() {
    common::install_crypto_provider();
    let removed = Arc::new(AtomicBool::new(false));
    let api_addr = spawn_pod_api(Arc::clone(&removed), Arc::default()).await;
    let servfails = Arc::new(AtomicUsize::new(0));
    let dns_addr = spawn_dns(Arc::clone(&removed), Arc::clone(&servfails)).await;

    let pods = KubernetesPodDiscovery::new(
        serde_json::from_str::<KubernetesSdConfig>(&format!(
            r#"{{"api_server": "http://{api_addr}", "role": "pod",
                 "namespaces": {{"names": ["ns"]}}}}"#
        ))
        .unwrap(),
    )
    .unwrap();
    let dns = DnsDiscovery::with_resolv_conf(
        DnsSdConfig {
            names: vec!["app.local".to_owned(), "broken.local".to_owned()],
            refresh_interval: Duration::from_millis(100),
            record_type: "A".to_owned(),
            port: 9100,
        },
        ResolvConf {
            servers: vec![dns_addr],
            search: Vec::new(),
            ndots: 1,
            timeout: Duration::from_secs(2),
        },
    )
    .unwrap();

    let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
    manager.add_provider("pods", ["k8s"], Duration::from_millis(100), Box::new(pods));
    manager.add_provider("dns", ["dns"], Duration::from_millis(100), Box::new(dns));

    let sink = UntilConverged {
        removed,
        servfails,
        updates: RefCell::new(Vec::new()),
    };
    tokio::time::timeout(Duration::from_secs(10), manager.run(&sink))
        .await
        .expect("the manager must converge on the post-removal target sets");

    let updates = sink.updates.borrow();
    let first = updates
        .iter()
        .find(|u| UntilConverged::initial(u))
        .expect("both pods and both A records must be discovered before the removals");
    assert_eq!(address(first, "k8s", "pod/ns/keeper"), "10.0.0.1:9100");
    assert_eq!(address(first, "k8s", "pod/ns/goner"), "10.0.0.2:9100");
    assert_eq!(address(first, "dns", "app.local"), "10.0.0.5:9100");
    assert_eq!(address(first, "dns", "broken.local"), "10.0.0.5:9100");

    let last = updates.last().unwrap();
    assert_eq!(sources(last, "k8s"), ["pod/ns/keeper"]);
    assert_eq!(
        sources(last, "dns"),
        ["broken.local"],
        "NXDOMAIN must clear its source, and SERVFAIL must keep the previous targets"
    );
    assert_eq!(address(last, "dns", "broken.local"), "10.0.0.5:9100");
}

/// Reloading a config whose Kubernetes discovery did not change must not LIST again, whether the
/// config is identical, its job was renamed, or another job shares it.
#[tokio::test]
async fn reloads_with_an_unchanged_kubernetes_config_send_no_new_list() {
    common::install_crypto_provider();
    let lists = Arc::new(AtomicUsize::new(0));
    let api_addr = spawn_pod_api(Arc::default(), Arc::clone(&lists)).await;
    let discovery = DiscoveryConfigs {
        kubernetes_sd_configs: vec![
            serde_json::from_str(&format!(
                r#"{{"api_server": "http://{api_addr}", "role": "pod"}}"#
            ))
            .unwrap(),
        ],
        ..DiscoveryConfigs::default()
    };
    let pods = ["pod/ns/goner", "pod/ns/keeper"];

    let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
    for jobs in [
        &["pods"][..],
        &["pods"],
        &["renamed"],
        &["renamed", "shared"],
    ] {
        manager
            .apply_config(jobs.iter().map(|job| (*job, &discovery)))
            .unwrap();
        // The update sent before the first LIST finishes may still be empty.
        let last = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let sink = Collector::new(1);
                manager.run(&sink).await;
                let update = sink.updates.borrow_mut().remove(0);
                if !update[jobs[0]].is_empty() {
                    break update;
                }
            }
        })
        .await
        .expect("the pods must be discovered");
        assert_eq!(last.keys().collect::<Vec<_>>(), jobs);
        for job in jobs {
            assert_eq!(sources(&last, job), pods);
        }
        // Gives a provider that was wrongly started again time to send its LIST.
        let idle = Collector::new(usize::MAX);
        let _ = tokio::time::timeout(Duration::from_millis(200), manager.run(&idle)).await;
        assert_eq!(lists.load(Ordering::SeqCst), 1, "after applying {jobs:?}");
    }
}

/// A sink that can cross threads, unlike the `RefCell` collectors above.
struct ChannelSink(tokio::sync::mpsc::UnboundedSender<BTreeMap<String, Vec<TargetGroup>>>);

impl DiscoverySink for ChannelSink {
    async fn on_targets(&self, targets: &BTreeMap<String, Vec<&TargetGroup>>) -> ControlFlow<()> {
        let _ = self.0.send(owned(targets));
        ControlFlow::Break(())
    }
}

/// A manager over `Send` discoverers with a `Send + Sync` sink whose `on_targets` future is `Send`
/// must be spawnable on a multi-threaded runtime: that is what the `Send` bound on `RefreshFuture` buys, and dropping it makes this
/// fail to compile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_manager_with_a_send_sink_can_be_spawned() {
    let mut manager = DiscoveryManager::new().with_update_interval(Duration::from_millis(100));
    manager.add_provider(
        "static",
        ["job"],
        Duration::from_millis(100),
        StaticDiscoverer::new(vec![vec![group("g", &["10.0.0.1:9100"])]]),
    );

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        let sink = ChannelSink(tx);
        manager.run(&sink).await;
    })
    .await
    .unwrap();

    let update = rx.recv().await.unwrap();
    assert_eq!(sources(&update, "job"), ["g"]);
}
