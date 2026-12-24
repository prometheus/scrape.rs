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

use std::collections::BTreeMap;

use prometheus_relabel::{
    ADDRESS_LABEL, Config as RelabelConfig, LabelSet, METRICS_PATH_LABEL, PARAM_LABEL_PREFIX,
    RelabelError, SCHEME_LABEL, TargetPopulateConfig, populate_labels,
};
use reqwest::Url;

use crate::discovery::TargetGroup;
use crate::scrape::ScrapeTarget;

/// Error returned when a target in a [`TargetGroup`] cannot be populated or turned into a
/// [`ScrapeTarget`].
///
/// Formats as `"instance <index> in group <group>: <reason>"` to match Prometheus
/// `scrape.TargetsFromGroup`.
#[derive(Debug, thiserror::Error)]
#[error("instance {index} in group {group}: {reason}")]
pub struct TargetBuildError {
    /// Zero-based index of the failing target in [`TargetGroup::targets`].
    pub index: usize,
    /// [`TargetGroup::source`] identifying the discovery group.
    pub group: String,
    /// Underlying label population or URL validation failure.
    #[source]
    pub reason: TargetBuildErrorKind,
}

/// Reason why building a [`ScrapeTarget`] from a discovered target failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TargetBuildErrorKind {
    /// [`populate_labels`] rejected the target (for example, missing `__address__` or invalid
    /// scrape interval or timeout).
    #[error("{0}")]
    Relabel(#[from] RelabelError),
    /// Resolved URL labels (`__scheme__`, `__address__`, or `__metrics_path__`) could not form a
    /// valid HTTP or HTTPS scrape URL.
    #[error("{0}")]
    InvalidUrl(String),
}

/// Populates, relabels, and builds [`ScrapeTarget`]s from a discovered [`TargetGroup`], mirroring
/// Prometheus `scrape.TargetsFromGroup`.
///
/// For each entry in `group.targets`, this calls [`populate_labels`] with `group.labels`, `cfg`,
/// and `relabel_configs`. Targets dropped by `relabel_configs` are skipped without producing an
/// error. Kept targets are converted into a [`ScrapeTarget`] whose URL combines `__scheme__`,
/// `__address__`, `__metrics_path__`, `cfg.params`, and `__param_*` (overriding the first value of
/// any matching key in `cfg.params`), and whose label set contains only public (non-`__`) labels.
/// Invalid targets are collected in the returned error list rather than aborting the rest of the
/// group.
///
/// `relabel_configs` are applied as given and not validated here. Call
/// [`RelabelConfig::validate`] on each rule first, as Prometheus does when it loads the config:
/// an unvalidated rule misbehaves instead of failing, for example a `hashmod` with modulus 0
/// does nothing.
///
/// # Differences from Go
///
/// - `reqwest::Url` (`url::Url`) rejects IPv6 zone identifiers (for example `[fe80::1%eth0]:9100`),
///   returning [`TargetBuildErrorKind::InvalidUrl`] instead of keeping the zone in `URL.Host`.
/// - [`populate_labels`] validates per-target `__scrape_interval__`, `__scrape_timeout__`, and
///   histogram override labels, but [`ScrapeTarget`] currently carries only the URL and public
///   labels, so those per-target overrides do not take effect yet and targets scrape at the pool's
///   [`ScrapeConfig`](crate::scrape::ScrapeConfig) defaults.
/// - Query parameters are encoded via `url::Url::query_pairs_mut` (`form_urlencoded`), which
///   escapes `~` as `%7E` and leaves `*` unescaped, whereas Go `url.Values.Encode` leaves `~`
///   unescaped and escapes `*` as `%2A` (both decode identically on HTTP servers).
/// - `url::Url::set_path` normalizes dot segments in `__metrics_path__` (for example `/x/../y`
///   becomes `/y`), whereas Go leaves them uncollapsed.
#[must_use]
pub fn targets_from_group(
    group: &TargetGroup,
    cfg: &TargetPopulateConfig,
    relabel_configs: &[RelabelConfig],
) -> (Vec<ScrapeTarget>, Vec<TargetBuildError>) {
    let mut targets = Vec::with_capacity(group.targets.len());
    let mut failures = Vec::new();

    for (index, target_labels) in group.targets.iter().enumerate() {
        let populated = match populate_labels(target_labels, &group.labels, cfg, relabel_configs) {
            Ok(Some(populated)) => populated,
            Ok(None) => continue,
            Err(err) => {
                failures.push(TargetBuildError {
                    index,
                    group: group.source.clone(),
                    reason: TargetBuildErrorKind::Relabel(err),
                });
                continue;
            }
        };

        match build_target_url(&populated.labels, &cfg.params) {
            Ok(url) => {
                // NOTE: `populate_labels` validates per-target `__scrape_interval__`,
                // `__scrape_timeout__`, and histogram override labels, but `ScrapeTarget` carries
                // only the URL and public labels today, so targets still use the pool's
                // `ScrapeConfig` defaults.
                targets.push(ScrapeTarget::new(url).with_labels(populated.public_labels()));
            }
            Err(msg) => {
                failures.push(TargetBuildError {
                    index,
                    group: group.source.clone(),
                    reason: TargetBuildErrorKind::InvalidUrl(msg),
                });
            }
        }
    }

    (targets, failures)
}

fn build_target_url(
    labels: &LabelSet,
    config_params: &BTreeMap<String, Vec<String>>,
) -> Result<Url, String> {
    let scheme = labels.get(SCHEME_LABEL).map_or("", String::as_str);
    if !matches!(scheme, "http" | "https") {
        return Err(format!("unsupported scrape target URL scheme {scheme:?}"));
    }

    let address = labels.get(ADDRESS_LABEL).map_or("", String::as_str);
    let raw_base = format!("{scheme}://{address}");
    let mut url = Url::parse(&raw_base)
        .map_err(|err| format!("invalid scrape target URL {raw_base:?}: {err}"))?;
    // `populate_labels` rejects `/`, but `@` would parse as URL userinfo (sending Basic auth and
    // redirecting the host), backslashes normalize to `/` in HTTP(S) URLs, and `?` or `#` would
    // smuggle query/fragment components through `__address__`.
    if address.contains('@')
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(format!("invalid scrape target address {address:?}"));
    }

    if let Some(metrics_path) = labels.get(METRICS_PATH_LABEL) {
        // Go puts `__metrics_path__` into `url.URL.Path` (not `RawPath`), so `EscapedPath`
        // escapes literal `%` as `%25`; `url::Url::set_path` leaves `%` sequences untouched.
        url.set_path(&metrics_path.replace('%', "%25"));
    }

    let mut params: BTreeMap<&str, Vec<&str>> = config_params
        .iter()
        .map(|(k, vals)| (k.as_str(), vals.iter().map(String::as_str).collect()))
        .collect();
    for (k, v) in labels {
        if let Some(param_name) = k.strip_prefix(PARAM_LABEL_PREFIX) {
            let entry = params.entry(param_name).or_default();
            if let Some(first) = entry.first_mut() {
                *first = v.as_str();
            } else {
                entry.push(v.as_str());
            }
        }
    }
    // Guard against calling `query_pairs_mut()` with zero pairs, because `url::Url` retains a
    // trailing `?` when the serializer finishes empty. `form_urlencoded` encodes `~` as `%7E` and
    // leaves `*` literal, whereas Go `url.Values.Encode` does the reverse (equivalent on decode).
    if params.values().any(|vals| !vals.is_empty()) {
        let mut pairs = url.query_pairs_mut();
        for (k, vals) in params {
            for v in vals {
                pairs.append_pair(k, v);
            }
        }
    }

    Ok(url)
}

#[cfg(test)]
mod tests {
    use prometheus_relabel::{Action, Config as RelabelConfig, Regexp, ValidationScheme};

    use super::*;

    fn label_set(pairs: &[(&str, &str)]) -> LabelSet {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn validated_relabel(action: Action, regex: &str, source_labels: &[&str]) -> RelabelConfig {
        let mut rc = RelabelConfig {
            action,
            regex: Regexp::new(regex).expect("valid regex"),
            source_labels: source_labels.iter().map(|s| (*s).to_owned()).collect(),
            ..RelabelConfig::default()
        };
        rc.validate(ValidationScheme::Legacy)
            .expect("valid relabel rule");
        rc
    }

    // Mirrors Go `TestTargetURL` (`scrape/target_test.go`).
    #[test]
    fn target_url_combines_labels_and_overrides_first_param_value() {
        let config_params = BTreeMap::from([
            (
                "abc".to_owned(),
                vec!["foo".to_owned(), "bar".to_owned(), "baz".to_owned()],
            ),
            ("empty".to_owned(), Vec::new()),
            ("xyz".to_owned(), vec!["hoo".to_owned()]),
        ]);
        let labels = label_set(&[
            (ADDRESS_LABEL, "example.com:1234"),
            (SCHEME_LABEL, "https"),
            (METRICS_PATH_LABEL, "/metricz"),
            ("__param_abc", "overwrite"),
            ("__param_cde", "huu"),
            ("__param_empty", "filled"),
            ("__param_uni", "café + 1"),
        ]);

        let url = build_target_url(&labels, &config_params).expect("valid url");
        assert_eq!(
            url.as_str(),
            "https://example.com:1234/metricz?abc=overwrite&abc=bar&abc=baz&cde=huu&empty=filled&uni=caf%C3%A9+%2B+1&xyz=hoo"
        );
    }

    #[test]
    fn target_url_escapes_percent_in_metrics_path() {
        for (path, expected) in [
            ("/a%2Fb", "http://example.com:1234/a%252Fb"),
            ("/100%done", "http://example.com:1234/100%25done"),
        ] {
            let labels = label_set(&[
                (ADDRESS_LABEL, "example.com:1234"),
                (SCHEME_LABEL, "http"),
                (METRICS_PATH_LABEL, path),
            ]);
            let url = build_target_url(&labels, &BTreeMap::new()).expect("valid url");
            assert_eq!(url.as_str(), expected, "path {path:?}");
        }
    }

    #[test]
    fn target_url_collapses_path_dot_segments() {
        let labels = label_set(&[
            (ADDRESS_LABEL, "example.com:1234"),
            (SCHEME_LABEL, "http"),
            (METRICS_PATH_LABEL, "/x/../y"),
        ]);
        let url = build_target_url(&labels, &BTreeMap::new()).expect("valid url");
        assert_eq!(url.as_str(), "http://example.com:1234/y");
    }

    // Mirrors Go `TestTargetsFromGroup` (`scrape/target_test.go`).
    #[test]
    fn targets_from_group_reports_missing_address_and_keeps_valid_targets() {
        let cfg = TargetPopulateConfig {
            scrape_timeout: "10s".to_owned(),
            scrape_interval: "1m".to_owned(),
            ..TargetPopulateConfig::default()
        };
        let group = TargetGroup {
            targets: vec![
                label_set(&[]),
                label_set(&[(ADDRESS_LABEL, "localhost:9090")]),
            ],
            labels: label_set(&[]),
            source: String::new(),
        };

        let (targets, failures) = targets_from_group(&group, &cfg, &[]);
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].url().as_str(), "http://localhost:9090/metrics");
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].index, 0);
        assert_eq!(failures[0].group, "");
        assert_eq!(failures[0].to_string(), "instance 0 in group : no address");
        assert!(matches!(
            failures[0].reason,
            TargetBuildErrorKind::Relabel(_)
        ));
    }

    // Mirrors Go `TestTargetsFromGroupWithLabelKeepDrop` (`scrape/target_test.go`).
    #[test]
    fn targets_from_group_handles_labelkeep_and_labeldrop() {
        let cfg = TargetPopulateConfig {
            job_name: "job1".to_owned(),
            ..TargetPopulateConfig::default()
        };
        let group = TargetGroup {
            targets: vec![label_set(&[(ADDRESS_LABEL, "localhost:9090")])],
            labels: label_set(&[]),
            source: String::new(),
        };

        let (targets, failures) = targets_from_group(&group, &cfg, &[]);
        assert!(failures.is_empty());
        assert_eq!(targets.len(), 1);

        let keep_foo = vec![validated_relabel(Action::LabelKeep, "foo", &[])];
        let (targets, failures) = targets_from_group(&group, &cfg, &keep_foo);
        assert!(targets.is_empty());
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].to_string(), "instance 0 in group : no address");

        let drop_addr = vec![validated_relabel(Action::LabelDrop, ADDRESS_LABEL, &[])];
        let (targets, failures) = targets_from_group(&group, &cfg, &drop_addr);
        assert!(targets.is_empty());
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].to_string(), "instance 0 in group : no address");
    }

    #[test]
    fn targets_from_group_merges_public_labels_skips_dropped_and_handles_ipv6() {
        let cfg = TargetPopulateConfig {
            job_name: "api".to_owned(),
            metrics_path: "/custom".to_owned(),
            scheme: "https".to_owned(),
            params: BTreeMap::from([
                (
                    "module".to_owned(),
                    vec!["http_2xx".to_owned(), "extra".to_owned()],
                ),
                ("unused".to_owned(), Vec::new()),
            ]),
            ..TargetPopulateConfig::default()
        };
        let group = TargetGroup {
            targets: vec![
                label_set(&[
                    (ADDRESS_LABEL, "[::1]:9090"),
                    ("env", "target-override"),
                    ("__meta_pod", "pod-a"),
                ]),
                label_set(&[
                    (ADDRESS_LABEL, "[::ffff:127.0.0.1]:9090"),
                    ("__meta_pod", "drop-me"),
                ]),
            ],
            labels: label_set(&[("env", "group-default"), ("team", "obs")]),
            source: "dns/0".to_owned(),
        };
        let relabel = vec![validated_relabel(Action::Drop, "drop-me", &["__meta_pod"])];

        let (targets, failures) = targets_from_group(&group, &cfg, &relabel);
        assert!(failures.is_empty());
        assert_eq!(targets.len(), 1);
        assert_eq!(
            targets[0].url().as_str(),
            "https://[::1]:9090/custom?module=http_2xx&module=extra"
        );
        assert_eq!(
            targets[0].labels(),
            &label_set(&[
                ("env", "target-override"),
                ("instance", "[::1]:9090"),
                ("job", "api"),
                ("team", "obs"),
            ])
        );

        // Omitting `__metrics_path__` keeps the root path and no trailing `?` when all param lists
        // are empty.
        let minimal_cfg = TargetPopulateConfig {
            metrics_path: String::new(),
            params: BTreeMap::from([("unused".to_owned(), Vec::new())]),
            ..TargetPopulateConfig::default()
        };
        let minimal_group = TargetGroup {
            targets: vec![label_set(&[(ADDRESS_LABEL, "[::ffff:127.0.0.1]:9090")])],
            labels: label_set(&[]),
            source: "static/0".to_owned(),
        };
        let (targets, failures) = targets_from_group(&minimal_group, &minimal_cfg, &[]);
        assert!(failures.is_empty());
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].url().as_str(), "http://[::ffff:7f00:1]:9090/");
        assert_eq!(targets[0].url().query(), None);
    }

    #[test]
    fn targets_from_group_rejects_invalid_scheme_and_address_components() {
        let cfg = TargetPopulateConfig {
            job_name: "bad".to_owned(),
            ..TargetPopulateConfig::default()
        };
        let cases = [
            label_set(&[(ADDRESS_LABEL, "localhost:9090"), (SCHEME_LABEL, "ftp")]),
            label_set(&[(ADDRESS_LABEL, "localhost:9090@evil.example:80")]),
            label_set(&[(ADDRESS_LABEL, ":pw@evil.example:80")]),
            label_set(&[(ADDRESS_LABEL, "@evil.example:80")]),
            label_set(&[(ADDRESS_LABEL, "localhost:9090\\extra")]),
            label_set(&[(ADDRESS_LABEL, "localhost:9090?injected=1")]),
            label_set(&[(ADDRESS_LABEL, "localhost:9090#frag")]),
            label_set(&[(ADDRESS_LABEL, "not a host:9090")]),
            label_set(&[(ADDRESS_LABEL, "[fe80::1%eth0]:9100")]),
            label_set(&[(ADDRESS_LABEL, "[fe80::1%25eth0]:9100")]),
        ];
        let group = TargetGroup {
            targets: cases.to_vec(),
            labels: label_set(&[]),
            source: "grp".to_owned(),
        };

        let (targets, failures) = targets_from_group(&group, &cfg, &[]);
        assert!(targets.is_empty());
        assert_eq!(failures.len(), cases.len());
        for (idx, err) in failures.iter().enumerate() {
            assert_eq!(err.index, idx);
            assert_eq!(err.group, "grp");
            assert!(
                matches!(err.reason, TargetBuildErrorKind::InvalidUrl(_)),
                "case {idx}: {err}"
            );
            assert!(
                err.to_string()
                    .starts_with(&format!("instance {idx} in group grp: "))
            );
        }

        // Dropping `__scheme__` also yields an invalid URL error instead of silently defaulting.
        let drop_scheme = vec![validated_relabel(Action::LabelDrop, SCHEME_LABEL, &[])];
        let single = TargetGroup {
            targets: vec![label_set(&[(ADDRESS_LABEL, "localhost:9090")])],
            labels: label_set(&[]),
            source: "grp".to_owned(),
        };
        let (targets, failures) = targets_from_group(&single, &cfg, &drop_scheme);
        assert!(targets.is_empty());
        assert_eq!(failures.len(), 1);
        assert!(matches!(
            failures[0].reason,
            TargetBuildErrorKind::InvalidUrl(_)
        ));
    }
}
