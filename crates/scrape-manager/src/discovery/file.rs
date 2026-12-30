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

//! Prometheus-compatible file service discovery (`file_sd_configs`).

use std::collections::BTreeMap;
use std::fmt;
use std::fs;

use regex::Regex;
use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};
use serde_yaml::Value;

use super::{Discoverer, DiscoveryError, RefreshFuture, TargetGroup, default_refresh_5m};
use crate::config::expand_single_dir_glob;
use crate::http_config::{Duration, join_dir};

/// Group label containing the matched inventory path, even if the inventory supplied that label.
pub const FILEPATH_LABEL: &str = "__meta_filepath";

/// File-based service discovery configuration (`discovery/file.SDConfig`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct FileSdConfig {
    /// List of file path globs ending in `.json`, `.yml`, or `.yaml`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// Refresh interval (defaults to `5m`).
    #[serde(default = "default_refresh_5m")]
    pub refresh_interval: Duration,
}

impl Default for FileSdConfig {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            refresh_interval: default_refresh_5m(),
        }
    }
}

impl FileSdConfig {
    /// Validates the file SD configuration (`file.SDConfig.UnmarshalYAML`).
    pub fn validate(&self) -> Result<(), DiscoveryError> {
        if self.files.is_empty() {
            return Err(DiscoveryError::InvalidConfig(
                "file service discovery config must contain at least one path name".to_owned(),
            ));
        }
        let pat = Regex::new(r"^[^*]*(\*[^/]*)?\.(json|yml|yaml|JSON|YML|YAML)$").unwrap();
        for name in &self.files {
            if !pat.is_match(name) {
                return Err(DiscoveryError::InvalidConfig(format!(
                    "path name {name:?} is not valid for file discovery"
                )));
            }
        }
        Ok(())
    }

    /// Joins relative file paths with `dir`.
    pub fn set_directory(&mut self, dir: &str) {
        for f in &mut self.files {
            *f = join_dir(dir, f);
        }
    }
}

/// Updates and per-path failures from a single [`FileDiscovery::refresh_sync`].
///
/// Apply the group updates even when some paths report errors. A read or decode error
/// for one file is not an instruction to remove its targets.
#[must_use = "apply these source updates before refreshing again"]
#[derive(Debug, Default)]
pub struct FileRefresh {
    /// Apply each group by source. Omitted sources keep their previous targets.
    pub groups: Vec<TargetGroup>,
    /// Patterns that could not be expanded or matched files that could not be read or decoded.
    pub errors: Vec<(String, DiscoveryError)>,
}

/// Caller-driven file discovery for one configuration entry.
/// Keep the same instance across refreshes so it can identify sources that disappeared.
#[derive(Debug)]
pub struct FileDiscovery {
    config: FileSdConfig,
    // A file with n groups has source indices 0..n, so tracking removals needs no target cache.
    last_refresh: BTreeMap<String, usize>,
}

impl FileDiscovery {
    /// Creates a discoverer after validating the configuration.
    pub fn new(config: FileSdConfig) -> Result<Self, DiscoveryError> {
        config.validate()?;
        Ok(Self {
            config,
            last_refresh: BTreeMap::new(),
        })
    }

    /// Returns the validated configuration (including the caller's refresh interval).
    pub fn config(&self) -> &FileSdConfig {
        &self.config
    }

    /// Performs one blocking filesystem scan.
    ///
    /// Each matched path is read once, even if several patterns match it.
    /// Each successfully decoded file emits all its groups, including unchanged ones.
    /// If a file has fewer groups or no longer matches, a source-only group clears each
    /// removed index. If a matched file fails to read or decode, its sources remain
    /// unchanged and the error is returned alongside updates from other files.
    pub fn refresh_sync(&mut self) -> FileRefresh {
        let mut result = FileRefresh::default();
        let mut current = BTreeMap::new();
        for pattern in &self.config.files {
            let paths = match expand_single_dir_glob(pattern) {
                Ok(paths) => paths,
                Err(err) => {
                    result
                        .errors
                        .push((pattern.clone(), DiscoveryError::InvalidConfig(err)));
                    continue;
                }
            };
            for path in paths {
                if current.contains_key(&path) {
                    continue;
                }
                let count = match read_file(&path) {
                    Ok(groups) => {
                        let count = groups.len();
                        result.groups.extend(groups);
                        count
                    }
                    Err(err) => {
                        result.errors.push((path.clone(), err));
                        self.last_refresh.get(&path).copied().unwrap_or(0)
                    }
                };
                current.insert(path, count);
            }
        }
        for (path, &old_count) in &self.last_refresh {
            let count = current.get(path).copied().unwrap_or(0);
            for i in count..old_count {
                result.groups.push(TargetGroup {
                    source: file_source(path, i),
                    ..TargetGroup::default()
                });
            }
        }
        self.last_refresh = current;
        result
    }
}

impl Discoverer for FileDiscovery {
    fn refresh(&mut self) -> RefreshFuture<'_> {
        Box::pin(async move {
            // The worker may finish after cancellation; only advance the live state
            // when returning the updates it produced.
            let mut snapshot = Self {
                config: self.config.clone(),
                last_refresh: self.last_refresh.clone(),
            };
            let (result, last_refresh) = tokio::task::spawn_blocking(move || {
                let result = snapshot.refresh_sync();
                (result, snapshot.last_refresh)
            })
            .await
            .map_err(std::io::Error::other)?;
            if result.groups.is_empty()
                && let Some((_, err)) = result.errors.into_iter().next()
            {
                return Err(err);
            }
            self.last_refresh = last_refresh;
            Ok(result.groups)
        })
    }
}

fn read_file(path: &str) -> Result<Vec<TargetGroup>, DiscoveryError> {
    let content = fs::read(path)?;
    // FileSdConfig::validate ensures that a non-JSON match has a YAML suffix.
    let mut groups = if path.ends_with(".json") || path.ends_with(".JSON") {
        serde_json::from_slice::<Option<Vec<JsonGroup>>>(&content)?
            .unwrap_or_default()
            .into_iter()
            .map(|group| group.0)
            .collect()
    } else {
        decode_yaml(&content).map_err(|e| DiscoveryError::Yaml(e.to_string()))?
    };
    for (i, group) in groups.iter_mut().enumerate() {
        group.source = file_source(path, i);
        group
            .labels
            .insert(FILEPATH_LABEL.to_owned(), path.to_owned());
    }
    Ok(groups)
}

// Serde also accepts positional arrays for structs. Require an object here so
// `[[]]` cannot turn a malformed inventory into a target removal.
struct JsonGroup(TargetGroup);

impl<'de> Deserialize<'de> for JsonGroup {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct GroupVisitor;

        impl<'de> Visitor<'de> for GroupVisitor {
            type Value = JsonGroup;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a target group object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<JsonGroup, M::Error> {
                TargetGroup::deserialize(MapAccessDeserializer::new(map)).map(JsonGroup)
            }
        }

        deserializer.deserialize_map(GroupVisitor)
    }
}

fn decode_yaml(content: &[u8]) -> Result<Vec<TargetGroup>, serde_yaml::Error> {
    let Some(first) = serde_yaml::Deserializer::from_slice(content).next() else {
        return Ok(Vec::new());
    };
    let groups = Option::<Vec<Value>>::deserialize(first)?.unwrap_or_default();
    groups.into_iter().map(decode_yaml_group).collect()
}

fn decode_yaml_group(mut group: Value) -> Result<TargetGroup, serde_yaml::Error> {
    if group.is_null() {
        return Err(serde::de::Error::custom("nil target group item found"));
    }
    apply_yaml_merges(&mut group, 0)?;

    if let Some(targets) = group.get_mut("targets").and_then(Value::as_sequence_mut) {
        targets.iter_mut().for_each(stringify_scalar);
    }
    if let Some(labels) = group.get_mut("labels").and_then(Value::as_mapping_mut) {
        for (mut name, mut value) in std::mem::take(labels) {
            stringify_scalar(&mut name);
            stringify_scalar(&mut value);
            if labels.insert(name, value).is_some() {
                return Err(serde::de::Error::custom("duplicate label name"));
            }
        }
    }
    serde_yaml::from_value(group)
}

fn apply_yaml_merges(value: &mut Value, depth: usize) -> Result<(), serde_yaml::Error> {
    // Use the same nesting limit as the YAML deserializer.
    const MAX_DEPTH: usize = 128;
    if depth >= MAX_DEPTH {
        return Err(serde::de::Error::custom(
            "YAML merge nesting limit exceeded",
        ));
    }

    match value {
        Value::Mapping(mapping) => {
            // Expand merge sources before apply_merge copies their entries into this map.
            for child in mapping.values_mut() {
                apply_yaml_merges(child, depth + 1)?;
            }
            if mapping.contains_key("<<") {
                value.apply_merge()?;
            }
        }
        Value::Sequence(sequence) => {
            for child in sequence {
                apply_yaml_merges(child, depth + 1)?;
            }
        }
        Value::Tagged(tagged) => apply_yaml_merges(&mut tagged.value, depth + 1)?,
        _ => {}
    }
    Ok(())
}

// Unlike Go, Value retains the parsed number or boolean, not its spelling
// (e.g. 0x10 becomes "16"). Quoted strings keep their spelling.
fn stringify_scalar(value: &mut Value) {
    *value = Value::String(match value {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        _ => return,
    });
}

fn file_source(path: &str, index: usize) -> String {
    format!("{path}:{index}")
}
