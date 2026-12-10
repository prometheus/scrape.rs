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
use std::fs;

use serde::Deserialize;

use super::{DiscoveryError, FileSdConfig, TargetGroup};
use crate::config::expand_single_dir_glob;

/// Group label containing the matched inventory path, even if the inventory supplied that label.
pub const FILEPATH_LABEL: &str = "__meta_filepath";

/// Updates and per-path failures from a single [`FileDiscovery::refresh`].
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
        config.validate().map_err(DiscoveryError::InvalidConfig)?;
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
    /// Each successfully decoded file emits all its groups, including unchanged ones.
    /// If a file has fewer groups or no longer matches, a source-only group clears each
    /// removed index. If a matched file fails to read or decode, its sources remain
    /// unchanged and the error is returned alongside updates from other files.
    pub fn refresh(&mut self) -> FileRefresh {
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

fn read_file(path: &str) -> Result<Vec<TargetGroup>, DiscoveryError> {
    let content = fs::read(path)?;
    // FileSdConfig::validate ensures that a non-JSON match has a YAML suffix.
    let groups: Option<Vec<TargetGroup>> = if path.ends_with(".json") || path.ends_with(".JSON") {
        serde_json::from_slice(&content)?
    } else {
        match serde_yaml::Deserializer::from_slice(&content).next() {
            Some(doc) => Option::<Vec<TargetGroup>>::deserialize(doc)?,
            None => None,
        }
    };
    let mut groups = groups.unwrap_or_default();
    for (i, group) in groups.iter_mut().enumerate() {
        group.source = file_source(path, i);
        group
            .labels
            .insert(FILEPATH_LABEL.to_owned(), path.to_owned());
    }
    Ok(groups)
}

fn file_source(path: &str, index: usize) -> String {
    format!("{path}:{index}")
}
