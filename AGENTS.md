# AGENTS.md

Rust libraries for Prometheus and OpenMetrics scrape pipelines. See [README.md](README.md) for scope and layout.

## Build tools

Builds and checks run through the root [`mise.toml`](mise.toml) tasks, which compile with
[mbx](https://mr-boxington.jdx.dev/)'s shared compiler cache. `rust-toolchain.toml` owns the
compiler pin for rustup, mise, and CI; `Cargo.toml` records the MSRV. Set up a checkout with:

```sh
mise trust
mise install
```

Use `mise tasks` to list tasks. Plain Cargo still works, it just misses mbx's cache. After
changing a tool version, run `mise lock` and commit the updated `mise.lock`.

## Verify your change

Run these before you push. CI runs the same tasks, see [.github/workflows/ci.yml](.github/workflows/ci.yml).

```sh
mise run fmt-check
mise run semconv-check
mise run lint
mise run lint-no-default
mise run lint-arrow-no-dto
mise run build
mise run doc
mise run doc-no-default
mise run test
mise run test-no-default
```

`mise run ci` runs all of them in CI order, plus the OTAP compatibility suite below.

If you touch `crates/expfmt/src/arrow`, also run the OTAP compatibility suite. It is a separate
workspace with its own manifest:

```sh
mise run otap-lint
mise run otap-test
```

The workspace pins Arrow to a single major version (`59`, matching `otel-arrow-dfe-pdata`), and
`mise run arrow-check 59` enforces that `Cargo.lock` resolves only Arrow 59. Do not widen Arrow
to a multi-major range (`>=59, <61`); Cargo resolves the newest major on fresh lockfiles and
`cargo publish`, breaking `RecordBatch` type identity for Arrow 59 consumers.

Do not use Rust language or std features newer than `rust-version` in `Cargo.toml`. The pinned
toolchain is far newer than the MSRV, so a feature that compiles locally can still break the
`msrv` CI job.

## Spec

[specs/SPEC.md](specs/SPEC.md) is the specification contract for `scrape.rs` (`prometheus-expfmt`, `prometheus-relabel`, and `prometheus-scrape-manager`). If you change behavior the spec describes, update the spec in the same PR.

Read the spec sections your change touches before you write code. Describe behavior that does not exist yet in the future tense and link its issue.

## Test data

Do not edit files under `testdata/` by hand. They are generated from the Go modules pinned in `tests/go-harness/go.mod`. To regenerate them (requires Go):

```sh
cd tests/go-harness && go generate ./... && go test ./...
```

CI regenerates them and fails if `git diff --exit-code testdata` shows a change.

Add new `tests/go-harness` generators and generated `testdata/` suites only when a change needs full-corpus parity against Go, such as a new parser or an upstream `Test*` suite. For small features built on top of already-verified parsers, write targeted unit tests instead and reuse a few existing fixtures from `testdata/` when real payloads help. When a full-corpus generated suite is genuinely warranted and each expectation is only a line or two, write all entries into a single file like `testdata/config_expected/expectations.json` instead of adding one tiny file per input.

## Go is the reference

The Go code in `prometheus/prometheus` and `prometheus/common`, at the versions pinned in `tests/go-harness/go.mod`, is the reference for Prometheus protocol and config semantics: parsing, relabeling, discovery, HTTP config, and scrape config. Go is not the reference for Arrow/OTAP decoding in `crates/expfmt/src/arrow`, which follows [`open-telemetry/otel-arrow`](https://github.com/open-telemetry/otel-arrow), or for the bounded scrape scheduling and memory pools in [specs/SPEC.md](specs/SPEC.md#bounded-scrape-scheduling-and-memory-pools).

Expected outputs in `testdata/` come from the Go code. Most come from running it, and `testdata/config_expected` is extracted from the Go test source. If Rust and Go disagree, fix the Rust code, not the fixture.

If Rust must differ from Go on purpose, explain each difference in the PR body with a permalink to the Go code.

When you port Go code:

- Link the Go source at the pinned tag (for example `prometheus/prometheus/blob/v0.315.1/...`), never `main`.
- Port or extract every `Test*` in the matching upstream `_test.go`. List the ones you skip, and why, in the PR body.
- Do not add validation that Go does not do. A config Prometheus accepts must not fail here.
- Use typed `thiserror` errors for public APIs. Match Go error text only where compliance tests assert the message, such as config validation and `testdata/om2errors`.
- In Rust APIs and parsed events, translate Go sentinels (`0`, `""`, `nil`) to `Option`. YAML config structs may keep Go zero defaults where omitted and zero mean the same thing.
- Test the inputs where past ports differed from Go: non-ASCII and Unicode text, NaN and ±Inf, `i64`/`u64` bounds, empty and missing collections, empty label names and values, and IPv6 zones and IPv4-mapped addresses.
- Make Go harness extractors fail on any error or unexpected input, and never skip a case silently. Do not copy the silent helpers in `tests/go-harness/config_expected.go`: it skips unexpected AST nodes, and `evalStringLiteral` returns `""` on errors.

## Self-monitoring metrics

The `metrics` feature's families are generated from the Weaver registry in `semconv/registry`
(see [specs/SPEC.md](specs/SPEC.md#self-monitoring-metrics)). Do not edit `generated.rs` files by
hand. To add or change a metric, edit the registry and run:

```sh
mise run semconv-generate
mise run semconv-check
```

Keep the exact Prometheus name in `name`, with the `_total` of a counter, and give every
attribute an `annotations.prometheus.label_name`. A new `annotations.prometheus.package` needs an
entry in the `targets` of `semconv-generate` in `mise.toml`. Each metric becomes a type with
`NAME` and `HELP` constants. Resolve series with `get_or_create(&Labels { .. })` once and keep the
handle, and mark a family `deletable: true` only if Prometheus deletes its series.

## Tests

- Every new branch needs a test that fails when you remove the branch. Before you open a PR that changes code under `crates/*/src`, run [`cargo-mutants`](https://mutants.rs/in-diff.html) on your diff. `mise install` installs it. Fix each surviving mutant, or say in the PR body why it is equivalent. If you cannot run it, say so under `Commands I ran`.

  ```sh
  diff="$(mktemp)" &&
    git diff --merge-base origin/main > "$diff" &&
    mise exec -- cargo mutants --in-diff "$diff" -o "$(mktemp -d)"
  ```

  In a fork, replace `origin/main` with `upstream/main`. Run `git add -N <file>` first so new files show up in the diff.
- Prove each fix with a negative control: the test fails without the change and passes with it.

## API and dependencies

- New items are private or `pub(crate)` by default. Make an item `pub` only when a caller outside the crate needs it now.
- Public enums that may grow get `#[non_exhaustive]`.
- Do not add types, variants, or options nobody uses yet. Delete what nothing builds or reads.
- Offer one way to read each public value, not both public fields and getters.
- Bench-only exports go in a `#[cfg(feature = "__bench")] #[doc(hidden)] pub mod __bench` behind an opt-in `__bench` feature and `required-features`, not an unconditional public module.
- Search `crates/*` for an existing helper before you write a new one.
- Do not add dependencies for trivial glue code. Prefer small audited crates over hand-rolled crypto, hashing, or encoding. Justify any new dependency in the PR body.
- Network calls always have a timeout. Pool and backpressure waits stay outside `scrape_timeout`.
- Use `NOTE:` or `TODO(#<issue>)` in comments. Do not leave tool or agent markers.

## Performance and benchmarks

- Write all benchmarks with [`benchfmt.rs`](https://github.com/bwplotka/benchfmt.rs) using `benchfmt::Suite` and `benchfmt::CountingAlloc` in `harness = false` `[[bench]]` targets so every benchmark emits Go [Benchmark Data Format](https://go.googlesource.com/proposal/+/master/design/14313-benchmark-format.md) lines with `ns/op`, `MB/s`, `B/op`, and `allocs/op` for [`benchstat`](https://pkg.go.dev/golang.org/x/perf/cmd/benchstat). Do not use Criterion or custom benchmark output formats.
- Name benchmarks with `/key=value` sub-benchmark dimensions such as `Decode/case=alltypes.237mfs/mode=decode`, call `b.report_allocs()` and `while b.keep_running()`, and include a `Recommended CLI invocation:` doc comment at the top of each benchmark file.
- Performance improvements and hot-path changes require running benchmarks before and after the change, for example `mise run bench -p prometheus-expfmt --bench decode -- -- -bench '^BenchmarkDecode' -benchtime 1s -count 6 -cpu 2 -benchmem | tee ${bench}.txt` (mise eats the first `--`, so benchmark flags need two), and comparing with `benchstat before.txt after.txt`.
- Always output benchmark results in raw `benchstat` format in the PR body and review comments, and always include links to the exact `before` and `after` commits that the benchmark refers to. Rerun benchmarks and update the commit links whenever addressing review comments that touch benchmarked code or benchmarks.
- If a subset of benchmark results shows a regression, address it or explain in the PR body why that case is not important.
- Reuse allocations in hot paths where possible, such as `Vec::clear`, scratch buffers, and interner arenas. When reusing buffers exposed through APIs or traits, document lifetime and copy requirements on the trait or type definition.
- Objects that are expensive to build, such as HTTP clients, TLS configs, decoders, and compiled regexes, live as long as their owner. Do not rebuild them per scrape or per request.
- Do not scan input-sized collections linearly inside a loop over the same input. Add a test with a large adversarial input, for example 40k labels.
- A benchmark measures what its name says. A `mode=` or `op=` named after an API calls it directly, modes you compare do the same output work, and every result goes through `std::hint::black_box`. Benchmarks for sink-based async APIs include a sink that awaits.

## Commits and PRs

- Sign off every commit with `git commit -s` (DCO).
- PR titles use `<area>: <summary>`, for example `parse: add OpenMetrics 1.0 parser`.
- Link the GitHub issue the PR closes.
- Use [.github/pull_request_template.md](.github/pull_request_template.md) and fill in every applicable section.
- Keep the PR to one scope. Open follow-ups as separate PRs.
- Every claim in the PR body must match the diff.
