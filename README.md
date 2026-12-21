# scrape.rs

> **Status: Experimental (Work in Progress)**

Official Rust libraries for Prometheus and OpenMetrics metric collection pipelines: wire exposition format decoding (`prometheus-expfmt`), target and metric relabeling (`prometheus-relabel`), and service discovery and scrape management (`prometheus-scrape-manager`).

## Overview

`scrape.rs` provides the building blocks required to discover targets, relabel labels, scrape HTTP endpoints, and decode Prometheus and OpenMetrics payloads in Rust:

```text
Service discoveries
  -> Target relabeling
  -> Scrape manager / HTTP fetch
  -> Streaming expfmt parser
  -> Stage 1: family `__name__` filter pushdown
  -> Metric family assembly & string interning
  -> Stage 2: dictionary-vectorized relabeling & `honor_labels`
  -> Columnar Apache Arrow (OTAP) batches or Protobuf DTOs
```

The project serves two main use cases:

1. Columnar scraping for OpenTelemetry Arrow. [`open-telemetry/otel-arrow#3277`](https://github.com/open-telemetry/otel-arrow/issues/3277) defines an OTAP-native `prometheus_scrape` receiver in Rust. `scrape.rs` streams scrape bytes through early `__name__` family filtering, metric family assembly, and dictionary-vectorized relabeling directly into Apache Arrow (`OtapArrowRecords`) tables on thread-per-core `!Send` runtimes with bounded memory.
2. Standalone Rust Prometheus tooling. Validation harnesses such as OpenTelemetry Weaver live-checking `/metrics` endpoints against semantic conventions, CLIs, and custom collectors can depend on individual pure-CPU crates (`prometheus-expfmt` or `prometheus-relabel`) without pulling in async HTTP or service discovery dependencies.

## Workspace crates

| Crate | Path | Status | Specification | Scope |
| :--- | :--- | :--- | :--- | :--- |
| `prometheus-expfmt` | [`crates/expfmt`](./crates/expfmt) | In progress | [specs/SPEC.md](./specs/SPEC.md) | `Content-Type` and `Accept` negotiation for exporters and for scrapers (`ScrapeProtocol`, `accept_header`, `resolve_scrape_format`), zero-copy streaming parsers for Prometheus Text 0.0.4, Prometheus Text 1.0.0, OpenMetrics 1.0, OpenMetrics 2.0, and Prometheus Protobuf, primary Apache Arrow / OTAP decoder (`ArrowDecoder`), and [`MetricFamily`](https://github.com/prometheus/prometheus/blob/main/prompb/io/prometheus/client/metrics.proto) protobuf DTO decoder. |
| `prometheus-relabel` | [`crates/relabel`](./crates/relabel) | In progress | [specs/SPEC.md](./specs/SPEC.md#target-and-metric-relabeling-architecture) | Prometheus-compatible target and metric relabeling (`replace`, `keep`, `drop`, `hashmod`, `labelmap`, `labeldrop`, `labelkeep`, `lowercase`, `uppercase`, `keepequal`, `dropequal`), Stage 1 `__name__` filter pushdown, and Stage 2 dictionary-vectorized relabeling and `honor_labels` resolution. |
| `prometheus-scrape-manager` | [`crates/scrape-manager`](./crates/scrape-manager) | In progress | [specs/SPEC.md](./specs/SPEC.md#bounded-scrape-scheduling-and-memory-pools) | Bounded concurrent and sequential target scrape scheduling (`scrape`), Prometheus HTTP/TLS client configuration (`http_config`), and service discovery mechanisms (`discovery`: static, file, HTTP, DNS, Kubernetes). |

## Development and testing

Install [mise](https://mise.jdx.dev/) 2026.11.14 or newer, the version CI pins and [`mise.toml`](mise.toml) requires, then run from the repository root:

```sh
mise trust
mise install
mise run build
mise run test
```

[`rust-toolchain.toml`](rust-toolchain.toml) pins the compiler and components for both rustup and mise; [`Cargo.toml`](Cargo.toml) records the minimum supported Rust version, which CI checks separately. [`mise.lock`](mise.lock) locks tool downloads. After changing a tool version, run `mise lock` explicitly and commit the updated lockfile.

The tasks in [`mise.toml`](mise.toml) compile through [mbx](https://mr-boxington.jdx.dev/), which caches compiler outputs across checkouts. Plain Cargo remains supported, but does not use mbx's shared cache.

Use `mise tasks` to list tasks. `mise run lint`, `mise run lint-no-default`, `mise run test-no-default`, and `mise run fmt-check` run the corresponding CI checks, and `mise run ci` runs all of them in CI order; `mise run fmt` formats in place. Extra arguments are forwarded to Cargo, and mise consumes the first `--`, so test-binary flags need two separators:

```sh
mise run test -p prometheus-expfmt
mise run test -p prometheus-expfmt -- -- --nocapture
```

Run the workspace unit and fixture test suite:

```sh
mise run test
```

The crates accept Arrow 59 and 60 (`>=59, <61`). Cargo prefers the newest match on a fresh resolve or `cargo update`, so a dependent project that uses Arrow 59 elsewhere ends up with both versions in its lockfile unless it pins its Arrow crates to `59.x`. To pin them:

1. Move `arrow-array` down. Name the 60.x version you want to replace, because the lockfile holds both 59 and 60 and an unqualified `-p` is ambiguous:

   ```sh
   cargo update -p arrow-array@60.2.0 --precise 59.3.2
   ```

2. Run `cargo tree` and look for `arrow-buffer`, `arrow-data`, or `arrow-schema` still on 60.x. The first update often moves them too.
3. For each one that remains, repeat the command with its crate name and the version `cargo tree` shows.

`Cargo.lock` here stays on Arrow 59. To test against Arrow 60 the way CI does, rewrite the lockfile, run the checks, and then restore it with `git checkout Cargo.lock`:

```sh
mise run arrow-pin 60.2.0
mise run arrow-check 60.2.0
mise run lint
mise run test
```

Run the [`otel-arrow-dfe-pdata`](https://github.com/open-telemetry/otel-arrow/tree/main/rust/otap-dataflow/crates/pdata) compatibility test suite, a separate workspace with its own manifest:

```sh
mise run otap-test
```

The suite's `Cargo.lock` is gitignored, so a fresh resolve picks Arrow 60 for `prometheus-expfmt` while `otel-arrow-dfe-pdata` uses Arrow 59. `otap-lint` and `otap-test` run `mise run otap-pin-arrow` first to align them. If you run plain Cargo in `tests/otap-compat` instead, run that task once before building.

Run the Go differential fixture extractor and tests (requires Go):

```sh
cd tests/go-harness && go test ./...
```

Run the decoding, relabeling, and scrape scheduling benchmarks in Go `benchfmt` format for [`benchstat`](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat):

```sh
mise run bench -p prometheus-expfmt --bench decode -- -- -bench '^BenchmarkDecode' -benchtime 1s -count 6 -cpu 2 -benchmem | tee decode.txt
mise run bench -p prometheus-relabel --bench relabel -- -- -bench '^BenchmarkRelabel' -benchtime 1s -count 6 -cpu 2 -benchmem | tee relabel.txt
mise run bench -p prometheus-scrape-manager --bench scrape -- -- -bench '^BenchmarkScrape' -benchtime 500ms -count 6 -cpu 2 -benchmem | tee scrape.txt
```
