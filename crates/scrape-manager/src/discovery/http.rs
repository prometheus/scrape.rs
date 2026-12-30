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

//! Prometheus-compatible HTTP service discovery (`http_sd_configs`).
//!
//! Ports [`discovery/http`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/http/http.go):
//! each pass sends `GET <url>`, expects a `200` with a JSON `Content-Type`, and decodes the body
//! as an array of target groups.

use std::sync::LazyLock;
use std::time::Duration;

use regex::Regex;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderValue, USER_AGENT};

use super::{Discoverer, DiscoveryError, HttpSdConfig, RefreshFuture, TargetGroup};
use crate::scrape::DEFAULT_USER_AGENT;

/// Group label holding the URL a target group came from.
const URL_LABEL: &str = "__meta_url";

/// Header that tells the endpoint how often it is polled.
const REFRESH_INTERVAL_HEADER: &str = "X-Prometheus-Refresh-Interval-Seconds";

/// Request timeout used when `refresh_interval` is zero.
///
/// Go sets `http.Client.Timeout` to the refresh interval, and a zero timeout there means no
/// timeout. Every network call in this crate has a timeout, so a zero interval falls back to the
/// `60s` default of `refresh_interval` instead.
const ZERO_INTERVAL_TIMEOUT: Duration = Duration::from_secs(60);

/// Content types the endpoint may answer with, matching Go's `matchContentType`
/// ([`http.go#L47`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/http/http.go#L47)).
///
/// NOTE: `[\t\n\f\r ]` spells out RE2's ASCII-only `\s`; Rust's `\s` also matches Unicode spaces.
static CONTENT_TYPE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(?i:application/json(;[\t\n\f\r ]*charset=("utf-8"|utf-8))?)$"#)
        .expect("valid content type regex")
});

/// HTTP service discovery matching Prometheus `discovery/http.Discovery`.
///
/// The HTTP client is built once, in [`HttpDiscovery::new`], from the config's
/// `http_client_config`. Authentication and custom headers are applied to every request with
/// [`HttpClientConfig::apply_to_request`](crate::http_config::HttpClientConfig::apply_to_request),
/// so they share its limits, such as rejecting `oauth2`.
#[derive(Debug)]
pub struct HttpDiscovery {
    config: HttpSdConfig,
    client: reqwest::Client,
    timeout: Duration,
    refresh_interval_header: HeaderValue,
    /// Number of groups in the last successful pass, like Go's `tgLastLength`.
    last_len: usize,
}

impl HttpDiscovery {
    /// Validates `config` and builds the HTTP client for it.
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryError`] if `config` is invalid or its `http_client_config` cannot be
    /// turned into a client.
    ///
    /// # Panics
    ///
    /// Panics if the `rustls-aws-lc-rs` feature is disabled (and nothing else enables
    /// `reqwest/rustls`) and no process-wide `rustls::crypto::CryptoProvider` has been installed.
    pub fn new(mut config: HttpSdConfig) -> Result<Self, DiscoveryError> {
        config.validate().map_err(DiscoveryError::InvalidConfig)?;
        let client = config.http_client_config.build_client()?;
        let interval = config.refresh_interval.0;
        let timeout = if interval.is_zero() {
            ZERO_INTERVAL_TIMEOUT
        } else {
            interval
        };
        // NOTE: Go formats the interval with `strconv.FormatFloat(s, 'f', -1, 64)`, the shortest
        // decimal without an exponent, which is also what `f64`'s `Display` prints.
        let refresh_interval_header = HeaderValue::from_str(&interval.as_secs_f64().to_string())
            .expect("a decimal number is a valid header value");
        Ok(Self {
            config,
            client,
            timeout,
            refresh_interval_header,
            last_len: 0,
        })
    }

    /// Returns the validated [`HttpSdConfig`].
    pub fn config(&self) -> &HttpSdConfig {
        &self.config
    }

    /// Performs one discovery pass.
    ///
    /// Each group gets source `<url>:<index>` and the group label `__meta_url=<url>`. When the
    /// endpoint returns fewer groups than in the last successful pass, an empty group is added
    /// for each index that disappeared, so its targets are removed.
    ///
    /// # Errors
    ///
    /// Returns [`DiscoveryError`] if the request fails, the status is not `200`, the
    /// `Content-Type` is not JSON, or the body is not an array of target groups. A failed pass
    /// leaves the state for the next pass unchanged.
    pub async fn refresh(&mut self) -> Result<Vec<TargetGroup>, DiscoveryError> {
        let url = &self.config.url;
        let req = self
            .client
            .get(url.as_str())
            .header(USER_AGENT, DEFAULT_USER_AGENT)
            .header(ACCEPT, "application/json")
            .header(
                REFRESH_INTERVAL_HEADER,
                self.refresh_interval_header.clone(),
            )
            .timeout(self.timeout);
        let resp = self
            .config
            .http_client_config
            .apply_to_request(req)?
            .send()
            .await?;

        let status = resp.status();
        if status != reqwest::StatusCode::OK {
            return Err(DiscoveryError::HttpStatus(status));
        }
        // NOTE: Go reads the first `Content-Type` value; a missing header is the empty string.
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
            .unwrap_or_default();
        if !CONTENT_TYPE_RE.is_match(content_type.trim()) {
            return Err(DiscoveryError::UnsupportedContentType(content_type));
        }

        let body = resp.bytes().await?;
        // NOTE: `Option` on the outside because Go's `json.Unmarshal` turns a top-level `null`
        // into an empty slice, and on the inside so a `null` element gets Go's error instead of
        // a decode error.
        let decoded: Option<Vec<Option<TargetGroup>>> = serde_json::from_slice(&body)?;
        let mut groups = Vec::with_capacity(decoded.as_ref().map_or(0, Vec::len));
        for (i, group) in decoded.into_iter().flatten().enumerate() {
            let mut group = group.ok_or(DiscoveryError::NilTargetGroup)?;
            group.source = url_source(url, i);
            group.labels.insert(URL_LABEL.to_owned(), url.clone());
            groups.push(group);
        }

        let len = groups.len();
        for i in len..self.last_len {
            groups.push(TargetGroup {
                source: url_source(url, i),
                ..TargetGroup::default()
            });
        }
        self.last_len = len;
        Ok(groups)
    }
}

impl Discoverer for HttpDiscovery {
    fn refresh(&mut self) -> RefreshFuture<'_> {
        Box::pin(Self::refresh(self))
    }
}

/// Source of the `i`-th group from `url`, like Go's `urlSource`.
fn url_source(url: &str, i: usize) -> String {
    format!("{url}:{i}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Port of Go `TestContentTypeRegex`.
    #[test]
    fn content_type_regex_matches_go() {
        let cases = [
            ("application/json;charset=utf-8", true),
            ("application/json;charset=UTF-8", true),
            ("Application/JSON;Charset=\"utf-8\"", true),
            ("application/json; charset=\"utf-8\"", true),
            ("application/json", true),
            ("application/jsonl; charset=\"utf-8\"", false),
            ("application/json;charset=UTF-9", false),
            ("application /json;charset=UTF-8", false),
            ("application/ json;charset=UTF-8", false),
            ("application/json;", false),
            ("charset=UTF-8", false),
            // RE2's `\s` is ASCII-only, so a no-break space does not separate the parameter.
            ("application/json;\u{a0}charset=utf-8", false),
            ("application/json;\t\n\x0c\r charset=utf-8", true),
            ("", false),
        ];
        for (header, want) in cases {
            assert_eq!(CONTENT_TYPE_RE.is_match(header), want, "{header:?}");
        }
    }

    #[test]
    fn request_timeout_is_the_refresh_interval_unless_zero() {
        crate::install_test_crypto_provider();
        let build = |interval| {
            HttpDiscovery::new(HttpSdConfig {
                url: "http://127.0.0.1:8080/sd".to_owned(),
                refresh_interval: crate::http_config::Duration(interval),
                ..HttpSdConfig::default()
            })
            .expect("valid config")
        };
        let d = build(Duration::from_millis(1500));
        assert_eq!(d.timeout, Duration::from_millis(1500));
        assert_eq!(d.refresh_interval_header, "1.5");
        let d = build(Duration::ZERO);
        assert_eq!(d.timeout, ZERO_INTERVAL_TIMEOUT);
        assert_eq!(d.refresh_interval_header, "0");
    }

    #[test]
    fn url_source_matches_go() {
        assert_eq!(url_source("http://a/b?c=d", 3), "http://a/b?c=d:3");
    }
}
