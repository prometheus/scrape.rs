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

//! Per-request cost of `HttpClientConfig::apply_to_request` (authentication and custom headers)
//! on a `reqwest::RequestBuilder`, without any network I/O.
//!
//! `op=build` builds the request without applying the config, so `op=apply` minus `op=build` is
//! the cost the config adds to every scrape request. Only credentials and header values that are
//! written inline are measured: file-backed ones add a file read per request.
//! `ReqwestFetcher` does not call `apply_to_request` at all for `auth=none`, and for the other
//! cases it skips the validation that `apply_to_request` repeats, because
//! `ScrapeConfig::validate` already ran it.
//!
//! `MB/s` is derived from the request URL length, so it is a nominal rate for comparing runs and
//! not network throughput.
//!
//! Recommended CLI invocation:
//! ```sh
//! cargo bench -p prometheus-scrape-manager --bench http_config -- -bench '^BenchmarkApplyToRequest' -benchtime 500ms -count 6 -cpu 2 -benchmem | tee ${bench}.txt
//! ```

use std::hint::black_box;

use benchfmt::{CountingAlloc, Suite};
use prometheus_scrape_manager::http_config::HttpClientConfig;

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc::new();

const URL: &str = "http://127.0.0.1:9100/metrics";

fn main() {
    let cases = [
        ("none", ""),
        ("basic", "basic_auth: {username: admin, password: secret}\n"),
        ("bearer", "authorization: {credentials: token}\n"),
        (
            "headers",
            "http_headers: {X-A: {values: [a]}, X-B: {values: [b]}, X-C: {secrets: [c]}}\n",
        ),
    ];

    let mut suite = Suite::from_env("prometheus-scrape-manager").with_alloc(&ALLOC);
    for (auth, yaml) in cases {
        let config: HttpClientConfig = serde_yaml::from_str(yaml).expect("http client config");
        config.validate_runtime().expect("runtime config");
        let client = reqwest::Client::new();

        for op in ["build", "apply"] {
            let config = config.clone();
            let client = client.clone();
            suite = suite.bench(format!("ApplyToRequest/auth={auth}/op={op}"), move |b| {
                b.set_bytes(URL.len() as u64);
                b.report_allocs();
                while b.keep_running() {
                    let req = client.get(black_box(URL));
                    let req = if op == "apply" {
                        config.apply_to_request(req).expect("apply")
                    } else {
                        req
                    };
                    black_box(req.build().expect("build"));
                }
            });
        }
    }
    suite.run();
}
