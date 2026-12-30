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

//! Integration tests for Prometheus file service discovery (`file_sd_configs`).

use std::fs;
use std::path::Path;

use prometheus_scrape_manager::discovery::{
    ADDRESS_LABEL, DiscoveryError, FileDiscovery, FileSdConfig, LabelSet, TargetGroup,
};
use tempfile::tempdir;

fn discovery(dir: &Path, patterns: &[&str]) -> FileDiscovery {
    let mut config = FileSdConfig {
        files: patterns.iter().map(|s| (*s).to_owned()).collect(),
        ..FileSdConfig::default()
    };
    config.set_directory(dir.to_str().unwrap());
    FileDiscovery::new(config).unwrap()
}

fn refresh_ok(sd: &mut FileDiscovery) -> Vec<TargetGroup> {
    let result = sd.refresh_sync();
    assert!(result.errors.is_empty(), "{:?}", result.errors);
    result.groups
}

fn removed(path: &Path, index: usize) -> TargetGroup {
    TargetGroup {
        source: format!("{}:{index}", path.display()),
        ..TargetGroup::default()
    }
}

fn group(path: &Path, index: usize, addresses: &[&str]) -> TargetGroup {
    TargetGroup {
        targets: addresses
            .iter()
            .map(|s| LabelSet::from([(ADDRESS_LABEL.to_owned(), (*s).to_owned())]))
            .collect(),
        labels: LabelSet::from([(
            "__meta_filepath".to_owned(),
            path.to_str().unwrap().to_owned(),
        )]),
        ..removed(path, index)
    }
}

#[test]
fn literal_and_glob_emit_the_same_native_path() {
    let dir = tempdir().unwrap();
    let subdir = dir.path().join("sd");
    fs::create_dir(&subdir).unwrap();
    let path = subdir.join("targets.yml");
    fs::write(&path, "- targets: [live]").unwrap();

    let expected = [group(&path, 0, &["live"])];
    for pattern in ["sd/targets.yml", "sd/*.yml"] {
        let mut sd = discovery(dir.path(), &[pattern]);
        assert_eq!(refresh_ok(&mut sd), expected, "{pattern}");
    }
}

#[test]
fn initial_and_unchanged_updates_match_prometheus() {
    // Based on TestInitialUpdate and TestNoopFileUpdate in discovery/file/file_test.go.
    let json = r#"[{"targets":["localhost:9090","example.org:443"],"labels":{"foo":"bar","__meta_filepath":"ignored"}},{"targets":["my.domain"]}]"#;
    let yaml = "- targets: ['localhost:9090', 'example.org:443']\n  labels: {foo: bar, __meta_filepath: ignored}\n- targets: [my.domain]\n";
    for (ext, content) in [
        ("JSON", json),
        ("yml", yaml),
        ("yaml", yaml),
        ("YAML", yaml),
    ] {
        let dir = tempdir().unwrap();
        let path = dir.path().join(format!("targets.{ext}"));
        fs::write(&path, content).unwrap();
        let mut sd = discovery(dir.path(), &[&format!("*.{ext}")]);
        let mut first = group(&path, 0, &["localhost:9090", "example.org:443"]);
        first.labels.insert("foo".to_owned(), "bar".to_owned());
        let expected = [first, group(&path, 1, &["my.domain"])];
        assert_eq!(refresh_ok(&mut sd), expected);
        assert_eq!(refresh_ok(&mut sd), expected);
    }
}

#[test]
fn file_discovery_validates_file_patterns() {
    let cases: &[&[&str]] = &[&[], &["targets.txt"], &["*/targets.json"]];
    for &files in cases {
        let config = FileSdConfig {
            files: files.iter().map(|path| (*path).to_owned()).collect(),
            ..FileSdConfig::default()
        };
        assert!(
            matches!(
                FileDiscovery::new(config),
                Err(DiscoveryError::InvalidConfig(_))
            ),
            "{files:?}"
        );
    }

    // Go's patFileSDName allows more than one '*' in the final path component.
    FileDiscovery::new(FileSdConfig {
        files: vec!["a*b*.json".to_owned()],
        ..FileSdConfig::default()
    })
    .expect("multiple stars in the final path component are valid");
}

#[test]
fn yaml_refresh_parses_only_the_first_document() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("targets.yml");
    let mut sd = discovery(dir.path(), &["targets.yml"]);

    fs::write(&path, "- targets: [first]\n---\n- targets: [second]\n").unwrap();
    assert_eq!(refresh_ok(&mut sd), [group(&path, 0, &["first"])]);

    // A bad first document is still an error; don't fall through to the second one.
    fs::write(&path, "- target: [typo]\n---\n- targets: [second]\n").unwrap();
    let result = sd.refresh_sync();
    assert!(result.groups.is_empty());
    assert!(matches!(
        result.errors.as_slice(),
        [(_, DiscoveryError::Yaml(_))]
    ));

    // An empty first list clears the previous group, even if the next document is malformed.
    fs::write(&path, "[]\n---\n[\n").unwrap();
    assert_eq!(refresh_ok(&mut sd), [removed(&path, 0)]);
}

#[test]
fn yaml_expands_chained_merges_and_stringifies_scalars() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("targets.yml");
    fs::write(
        &path,
        "\
- &base
  targets: [null, ~, 'null', '~', 0x10, '0x10']
  labels: &labels {job: a, empty: ~, 42: true}
- &service
  <<: [*base]
  labels: {<<: *labels, job: b}
- <<: *service
",
    )
    .unwrap();

    let mut first = group(&path, 0, &["", "", "null", "~", "16", "0x10"]);
    for (name, value) in [("job", "a"), ("empty", ""), ("42", "true")] {
        first.labels.insert(name.into(), value.into());
    }
    let mut second = first.clone();
    second.source = format!("{}:1", path.display());
    second.labels.insert("job".into(), "b".into());
    let mut third = second.clone();
    third.source = format!("{}:2", path.display());
    assert_eq!(
        refresh_ok(&mut discovery(dir.path(), &["*.yml"])),
        [first, second, third]
    );
}

#[test]
fn yaml_rejects_nil_groups_and_duplicate_labels_atomically() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("targets.yml");
    let mut sd = discovery(dir.path(), &["*.yml"]);
    for input in [
        "- {}\n-\n",
        "- {}\n- ~",
        "- {}\n- labels: {job: a, job: b}",
        "- {}\n- targets: [a]\n  targets: [b]",
        "- {}\n- <<: [not-a-map]",
        "- {}\n- labels: {42: a, '42': b}",
        "- {}\n- targets: [{not: a_scalar}]",
    ] {
        fs::write(&path, input).unwrap();
        let result = sd.refresh_sync();
        assert!(result.groups.is_empty(), "{input}");
        assert!(
            matches!(result.errors.as_slice(), [(_, DiscoveryError::Yaml(_))]),
            "{input}"
        );
    }
}

#[test]
fn overlapping_patterns_process_each_path_once_per_refresh() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("targets.json");
    let mut sd = discovery(dir.path(), &["targets.json", "*.json"]);

    fs::write(&path, r#"[{"targets":["live"]}]"#).unwrap();
    assert_eq!(refresh_ok(&mut sd), [group(&path, 0, &["live"])]);

    fs::write(&path, "[").unwrap();
    let failed = sd.refresh_sync();
    assert!(failed.groups.is_empty());
    assert!(matches!(failed.errors.as_slice(),
        [(name, DiscoveryError::Json(_))] if Path::new(name) == path
    ));

    fs::remove_file(&path).unwrap();
    assert_eq!(refresh_ok(&mut sd), [removed(&path, 0)]);
    assert!(refresh_ok(&mut sd).is_empty());
}

#[test]
fn refresh_replaces_sources_and_clears_only_disappeared_indices() {
    let dir = tempdir().unwrap();
    let a = dir.path().join("sd-a.json");
    let b = dir.path().join("sd-b.json");
    fs::write(dir.path().join("ignore.json"), "invalid").unwrap();
    let mut sd = discovery(dir.path(), &["sd-*.json"]);
    assert!(refresh_ok(&mut sd).is_empty());

    fs::write(&a, r#"[{"targets":["a","b"]}]"#).unwrap();
    assert_eq!(refresh_ok(&mut sd), [group(&a, 0, &["a", "b"])]);

    fs::write(&a, r#"[{"targets":["b","c"]},{"targets":["a"]}]"#).unwrap();
    fs::write(&b, r#"[{"targets":["d"]},{"targets":["e"]}]"#).unwrap();
    assert_eq!(
        refresh_ok(&mut sd),
        [
            group(&a, 0, &["b", "c"]),
            group(&a, 1, &["a"]),
            group(&b, 0, &["d"]),
            group(&b, 1, &["e"])
        ]
    );

    // An empty group still has a source and group labels; a removed group has only a source.
    fs::write(&a, r#"[{"targets":[]}]"#).unwrap();
    fs::remove_file(&b).unwrap();
    // Go iterates a map of previous files: compare removals by source, not arrival order.
    let mut updates = refresh_ok(&mut sd);
    updates.sort_unstable_by(|left, right| left.source.cmp(&right.source));
    assert_eq!(
        updates,
        [
            group(&a, 0, &[]),
            removed(&a, 1),
            removed(&b, 0),
            removed(&b, 1)
        ]
    );
    fs::write(&a, "[]").unwrap();
    assert_eq!(refresh_ok(&mut sd), [removed(&a, 0)]);
    assert!(refresh_ok(&mut sd).is_empty());
}

#[test]
fn json_null_target_and_label_values_become_empty_strings() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("targets.json");
    fs::write(
        &path,
        r#"[{"targets":[null,"live","null"],"labels":{"empty":null,"literal":"null"}}]"#,
    )
    .unwrap();

    let mut expected = group(&path, 0, &["", "live", "null"]);
    expected.labels.insert("empty".into(), String::new());
    expected.labels.insert("literal".into(), "null".into());
    assert_eq!(
        refresh_ok(&mut discovery(dir.path(), &["*.json"])),
        [expected]
    );
}

#[test]
fn bad_inventories_are_atomic_and_do_not_block_other_files() {
    // TestInvalidFile and TestUpdateFileWithPartialWrites, driven by explicit scans, not sleeps.
    let cases: &[(&str, &[&str])] = &[
        (
            "targets.json",
            &[
                "",
                "[",
                "{}",
                "[[]]",
                r#"[[["new"]]]"#,
                r#"[{"targets":["partial"]},[]]"#,
                r#"[{"targets":["partial"]},null]"#,
                r#"[{"targets":["partial"]},{"targets":[1]}]"#,
                r#"[{"targets":["partial"]},{"labels":{"job":false}}]"#,
                r#"[{"targets":["partial"]},{"labels":{"":null}}]"#,
                r#"[{"targets":["partial"]},{"target":[null]}]"#,
                "- targets: [yaml-only]",
            ],
        ),
        (
            "targets.yml",
            &[
                "- targets",
                "- targets: [partial]\n- null",
                "- targets: [partial]\n- targets: [",
                "- target: [typo]",
            ],
        ),
    ];
    for &(name, invalid) in cases {
        let is_json = name.ends_with(".json");
        let dir = tempdir().unwrap();
        let healthy = dir.path().join("healthy.yaml");
        let path = dir.path().join(name);
        fs::write(&path, r#"[{"targets":["a"]},{"targets":["b"]}]"#).unwrap();
        let mut sd = discovery(dir.path(), &[name, "healthy.yaml"]);
        assert_eq!(
            refresh_ok(&mut sd),
            [group(&path, 0, &["a"]), group(&path, 1, &["b"])]
        );
        fs::write(&healthy, "- targets: [live]").unwrap();
        for input in invalid {
            fs::write(&path, input).unwrap();
            let result = sd.refresh_sync();
            assert_eq!(
                result.groups,
                [group(&healthy, 0, &["live"])],
                "{name}: {input}"
            );
            assert_eq!(result.errors.len(), 1, "{name}: {input}");
            let (failed_path, error) = &result.errors[0];
            assert_eq!(Path::new(failed_path), path);
            assert!(
                matches!(
                    (is_json, error),
                    (true, DiscoveryError::Json(_)) | (false, DiscoveryError::Yaml(_))
                ),
                "{name}: {input}: unexpected error {error:?}"
            );
            if *input == "[[]]" {
                assert!(
                    error.to_string().contains("a target group object"),
                    "{error}"
                );
            }
        }
        // Repair with one group: index 1 was remembered throughout all the failed reads.
        fs::write(&path, r#"[{"targets":["fixed"]}]"#).unwrap();
        assert_eq!(
            refresh_ok(&mut sd),
            [
                group(&path, 0, &["fixed"]),
                group(&healthy, 0, &["live"]),
                removed(&path, 1)
            ]
        );
        // A top-level null (and an empty YAML document) decodes as a nil list in Go.
        fs::write(&path, if is_json { "null" } else { "" }).unwrap();
        assert_eq!(
            refresh_ok(&mut sd),
            [group(&healthy, 0, &["live"]), removed(&path, 0)]
        );
    }
}

#[test]
fn deleting_a_never_valid_file_emits_no_removals() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("bad.json");
    fs::write(&path, "[").unwrap();

    let mut sd = discovery(dir.path(), &["*.json"]);
    let first = sd.refresh_sync();
    assert!(first.groups.is_empty());
    assert!(matches!(first.errors.as_slice(),
        [(name, DiscoveryError::Json(_))] if Path::new(name) == path));

    fs::remove_file(&path).unwrap();
    assert!(refresh_ok(&mut sd).is_empty());
}

#[test]
fn invalid_glob_does_not_block_a_healthy_pattern() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("healthy.yml");
    fs::write(&path, "- targets: [live]").unwrap();

    let mut sd = discovery(dir.path(), &["[bad.json", "healthy*.yml"]);
    let result = sd.refresh_sync();
    assert_eq!(result.groups, [group(&path, 0, &["live"])]);
    assert!(matches!(result.errors.as_slice(),
        [(pattern, DiscoveryError::InvalidConfig(_))] if pattern == &sd.config().files[0]));
}

/// The glob pattern matching in `file_sd_configs` is intended to be compatible with Go's `filepath.Glob`
/// used by Go Prometheus. The Rust implementation must match the behavior of Go's globbing.
#[test]
fn file_patterns_match_go_filepath_glob() {
    let dir = tempdir().unwrap();
    let rack = dir.path().join("rack1");
    fs::create_dir(&rack).unwrap();
    for name in ["node-1.json", "node-10.json", "node-2.json"] {
        fs::write(rack.join(name), "[{}]").unwrap();
    }

    let cases: &[(&str, &[&str])] = &[
        ("rack?/node-?.json", &["node-1.json", "node-2.json"]),
        ("rack1/node-[1-2].json", &["node-1.json", "node-2.json"]),
        ("rack1/node-*[^2].json", &["node-1.json", "node-10.json"]),
    ];
    for &(pattern, names) in cases {
        let expected: Vec<_> = names.iter().map(|n| group(&rack.join(n), 0, &[])).collect();
        assert_eq!(
            refresh_ok(&mut discovery(dir.path(), &[pattern])),
            expected,
            "{pattern}"
        );
    }

    let result = discovery(dir.path(), &["rack1/node-[.json"]).refresh_sync();
    assert!(matches!(
        result.errors.as_slice(),
        [(_, DiscoveryError::InvalidConfig(_))]
    ));
}

#[cfg(unix)]
#[test]
fn backslash_quotes_glob_metacharacters() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("node-[?]*.json");
    fs::write(&path, "[{}]").unwrap();
    let mut sd = discovery(dir.path(), &[r"node-\[\?\]\*.json"]);
    assert_eq!(refresh_ok(&mut sd), [group(&path, 0, &[])]);
}

#[test]
fn a_matched_path_with_a_read_error_is_not_a_deleted_file() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("targets.json");
    let mut sd = discovery(dir.path(), &["*.json"]);
    fs::write(&path, r#"[{"targets":["a"]}]"#).unwrap();
    assert_eq!(refresh_ok(&mut sd), [group(&path, 0, &["a"])]);
    // Deterministic even as root, unlike chmod 000: the name still matches but read fails.
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    let result = sd.refresh_sync();
    assert!(result.groups.is_empty());
    assert!(matches!(
        result.errors.as_slice(),
        [(_, DiscoveryError::Io(_))]
    ));
    fs::remove_dir(&path).unwrap();
    assert_eq!(refresh_ok(&mut sd), [removed(&path, 0)]);
    assert!(refresh_ok(&mut sd).is_empty());
}

#[cfg(unix)]
#[test]
fn dangling_literal_symlink_still_matches() {
    let dir = tempdir().unwrap();
    let data = dir.path().join("inventory");
    let link = dir.path().join("targets.json");
    fs::write(&data, r#"[{"targets":["a"]}]"#).unwrap();
    std::os::unix::fs::symlink(&data, &link).unwrap();
    let mut sd = discovery(dir.path(), &["targets.json"]);
    assert_eq!(refresh_ok(&mut sd), [group(&link, 0, &["a"])]);
    fs::remove_file(&data).unwrap();
    let result = sd.refresh_sync();
    assert!(result.groups.is_empty());
    assert!(matches!(
        result.errors.as_slice(),
        [(_, DiscoveryError::Io(_))]
    ));
    fs::remove_file(&link).unwrap();
    assert_eq!(refresh_ok(&mut sd), [removed(&link, 0)]);
}

#[tokio::test]
async fn discoverer_returns_removals_during_partial_failure() {
    use prometheus_scrape_manager::discovery::Discoverer;

    let dir = tempdir().unwrap();
    let broken = dir.path().join("broken.json");
    let healthy = dir.path().join("healthy.json");
    fs::write(&broken, r#"[{"targets":["a"]}]"#).unwrap();
    fs::write(&healthy, r#"[{"targets":["b"]}]"#).unwrap();
    let mut sd = discovery(dir.path(), &["*.json"]);
    assert_eq!(
        sd.refresh().await.unwrap(),
        [group(&broken, 0, &["a"]), group(&healthy, 0, &["b"])]
    );

    fs::write(&broken, "[").unwrap();
    fs::remove_file(&healthy).unwrap();
    assert_eq!(sd.refresh().await.unwrap(), [removed(&healthy, 0)]);
    assert!(matches!(sd.refresh().await, Err(DiscoveryError::Json(_))));

    fs::remove_file(&broken).unwrap();
    assert_eq!(sd.refresh().await.unwrap(), [removed(&broken, 0)]);
}
