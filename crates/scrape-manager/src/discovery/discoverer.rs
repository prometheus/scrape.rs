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

//! Pull-based target discovery, mirroring Prometheus `discovery/refresh`.

use std::future::Future;
use std::pin::Pin;

use super::{DiscoveryError, TargetGroup};

/// Future returned by [`Discoverer::refresh`].
///
/// Boxed rather than returned as `impl Future` so that [`Discoverer`] stays dyn-compatible and
/// [`DiscoveryManager`](super::DiscoveryManager) can hold providers of different mechanisms in one
/// collection. One allocation per pass is amortized over the network or filesystem I/O a pass
/// performs, unlike the per-scrape [`TargetFetcher`](crate::scrape::TargetFetcher).
///
/// Carries a `Send` bound so a [`DiscoveryManager`](super::DiscoveryManager) can be moved to
/// another thread and driven by `tokio::spawn`, the way
/// [`ScrapeManager`](crate::scrape::ScrapeManager) can with a `Send` fetcher. A pass performs I/O
/// against an API server or a resolver and holds no thread-local state, so the bound costs
/// nothing in practice. [`DiscoverySink`](super::DiscoverySink), which does hold caller state,
/// stays unbounded, so a manager driving `Send` discoverers from a `LocalSet` can still feed an
/// `Rc`/`RefCell` sink.
pub type RefreshFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<TargetGroup>, DiscoveryError>> + Send + 'a>>;

/// A service discovery mechanism that is polled for target groups.
///
/// Mirrors the `RefreshF` callback of Prometheus
/// [`refresh.Options`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/refresh/refresh.go#L28-L35)
/// rather than the push-based [`discovery.Discoverer`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/discovery.go#L34-L39)
/// interface: Go's `Discoverer` owns its own goroutine and ticker, whereas every discoverer in
/// this crate is driven by its caller.
///
/// # Update contract
///
/// A pass returns a *delta*, not a snapshot, matching Prometheus
/// [`Manager.updateGroup`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager.go#L468-L488):
///
/// - A group with targets replaces all previous targets for its [`TargetGroup::source`].
/// - A group with no targets removes its source.
/// - A source absent from the returned batch keeps its previous targets.
///
/// A discoverer whose set of sources can shrink must therefore track the sources it reported last
/// and emit an empty group for each one that disappeared, the way Prometheus
/// [`discovery/kubernetes`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/kubernetes/pod.go#L239)
/// does when a pod leaves the informer store.
///
/// # Errors
///
/// `Err` means the pass produced no usable state and the caller must keep *all* previously
/// reported targets, matching Prometheus
/// [`refresh.Discovery.Run`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/refresh/refresh.go#L67-L105),
/// which logs the failure and sends nothing. Report a partial failure by omitting only the
/// affected sources from an `Ok` batch instead, the way Prometheus `dns.Discovery.refresh` skips a
/// name whose lookup failed.
pub trait Discoverer {
    /// Performs one discovery pass.
    ///
    /// Takes `&mut self` so implementations can track the sources they reported last and
    /// synthesize removals, as described in the trait's update contract.
    fn refresh(&mut self) -> RefreshFuture<'_>;

    /// Names the discovery mechanism, such as `dns` or `kubernetes`, matching the `Mech` that
    /// Prometheus passes to `refresh.NewDiscovery`. It labels the refresh metrics of the provider
    /// and is read only with the `metrics` feature.
    ///
    /// Defaults to `unknown`, so implementations that do not record metrics need not name one.
    fn mechanism(&self) -> &'static str {
        "unknown"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Unnamed;

    impl Discoverer for Unnamed {
        fn refresh(&mut self) -> RefreshFuture<'_> {
            Box::pin(std::future::ready(Ok(Vec::new())))
        }
    }

    #[test]
    fn mechanism_defaults_to_unknown() {
        assert_eq!(Unnamed.mechanism(), "unknown");
    }
}
