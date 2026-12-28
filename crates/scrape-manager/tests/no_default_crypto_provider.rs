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

//! Verifies that disabling `rustls-aws-lc-rs` leaves `reqwest` without an implicit default crypto
//! provider until the caller installs one.

#![cfg(not(feature = "rustls-aws-lc-rs"))]

use std::panic::{self, AssertUnwindSafe};

use prometheus_scrape_manager::Scraper;
use prometheus_scrape_manager::config::load;
use prometheus_scrape_manager::http_config::HttpClientConfig;
use prometheus_scrape_manager::scrape::{ReqwestFetcher, ScrapeConfig};

#[test]
fn requires_installed_crypto_provider_without_default_feature() {
    // Runs alone in its own integration-test binary so no sibling test can install a global
    // `rustls::crypto::CryptoProvider` before the negative assertion.
    let before_install = panic::catch_unwind(|| HttpClientConfig::default().build_client());
    assert!(
        before_install.is_err(),
        "expected build_client() to panic when rustls-aws-lc-rs is disabled and no provider is installed"
    );

    // `Scraper` builds its HTTP client only for the first job, so a config without jobs needs no
    // provider.
    let no_jobs = load("", false).expect("valid config");
    assert!(Scraper::from_config(&no_jobs).is_ok());
    let one_job = load("scrape_configs: [{job_name: j}]\n", false).expect("valid config");
    let before_install = panic::catch_unwind(AssertUnwindSafe(|| {
        let _ = Scraper::from_config(&one_job);
    }));
    assert!(
        before_install.is_err(),
        "expected Scraper::from_config to panic on a job when no provider is installed"
    );

    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("install aws-lc-rs provider");

    assert!(HttpClientConfig::default().build_client().is_ok());
    assert!(ReqwestFetcher::new(&ScrapeConfig::default()).is_ok());
    assert!(Scraper::from_config(&one_job).is_ok());
}
