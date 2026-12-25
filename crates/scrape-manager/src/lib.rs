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

//! Prometheus service discovery, HTTP scrape client configuration, and target scrape management.
//!
//! Re-exports [`prometheus_expfmt`] and [`prometheus_relabel`] and hosts the async runtime I/O
//! layers for [`prometheus/scrape.rs`](https://github.com/prometheus/scrape.rs).
//!
//! Start with [`Scraper`], which builds discovery and one scrape manager per job from a
//! Prometheus configuration and runs them as one future. [`scrape::TargetRouter`] connects the
//! same pieces for callers who arrange them differently.
//!
//! # Features
//!
//! - `arrow` (enabled by default): enables streaming Arrow/OTAP decoding via
//!   `prometheus-expfmt/arrow` (`ArrowScrapeSink`, `DecoderPool`, `ScrapeManager::run_arrow`, and
//!   `Scraper::run_arrow`).
//! - `rustls-aws-lc-rs` (enabled by default): enables `reqwest`'s `aws-lc-rs` crypto provider for
//!   `rustls`. Disable default features to stay crypto-provider neutral; TLS remains enabled via
//!   `reqwest/rustls-no-provider`, so callers must install a process-wide
//!   `rustls::crypto::CryptoProvider` before any `reqwest::Client` is built (including
//!   [`http_config::HttpClientConfig::build_client`],
//!   [`http_config::HttpClientConfig::client_builder`] followed by `.build()`,
//!   [`scrape::ReqwestFetcher::new`], [`scrape::ScrapeManager::with_reqwest`],
//!   [`Scraper::from_config`] for a config with at least one scrape job, and
//!   [`discovery::KubernetesPodDiscovery`], which builds its in-cluster client on the first
//!   [`refresh`](discovery::KubernetesPodDiscovery::refresh)).

pub use prometheus_expfmt as expfmt;
pub use prometheus_relabel as relabel;

pub mod config;
pub mod discovery;
pub mod http_config;
pub mod scrape;
mod scraper;

pub use scraper::{Scraper, ScraperBuildError, ShutdownHandle};

#[cfg(test)]
pub(crate) fn install_test_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}
