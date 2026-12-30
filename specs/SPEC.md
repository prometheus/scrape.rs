# `scrape.rs` specification and implementation plan

`scrape.rs` provides official Rust decoders for Prometheus and OpenMetrics wire exposition formats (`prometheus-expfmt`), Prometheus target and metric relabeling (`prometheus-relabel`), and service discovery and scrape management (`prometheus-scrape-manager`).

## Background and goals

Rust metric pipelines and tools currently lack an official, spec-compliant parser for the full set of Prometheus and OpenMetrics wire formats. Existing community crates cover only basic Prometheus 0.0.4 text and allocate on the heap for every sample.

This repository targets two use cases:

1. High-throughput columnar ingestion for OpenTelemetry Arrow. [`open-telemetry/otel-arrow#3277`](https://github.com/open-telemetry/otel-arrow/issues/3277) defines an OTAP-native `prometheus_scrape` receiver in Rust. Its steady-state path streams scrape bytes through early `__name__` series filtering, metric family assembly, and dictionary-vectorized relabeling directly into Apache Arrow metric records. That avoids intermediate Go-style `pmetric` or SDK `metricdata` object graphs and fits thread-per-core `!Send` runtimes with bounded memory.
2. Programmatic inspection and ecosystem tooling. Validation tools like OpenTelemetry Weaver live-checking `/metrics` endpoints against semantic conventions, test harnesses, and Rust CLIs need an ergonomic API that decodes any Prometheus or OpenMetrics payload into standard [`io.prometheus.client.MetricFamily`](https://github.com/prometheus/prometheus/blob/main/prompb/io/prometheus/client/metrics.proto) protobuf structs, matching Go's [`prometheus/common/expfmt`](https://github.com/prometheus/common/tree/main/expfmt).

## Supported formats and content negotiation

The `format` module mirrors [`prometheus/common/expfmt/expfmt.go`](https://github.com/prometheus/common/blob/main/expfmt/expfmt.go), parsing `Content-Type` and `Accept` headers into format descriptors and UTF-8 escaping schemes: `allow-utf-8`, `underscores`, `dots`, and `values`.

| Format | Baseline `Content-Type` | Scope |
| :--- | :--- | :--- |
| Prometheus Text 0.0.4 | `text/plain; version=0.0.4; charset=utf-8` | Classic text exposition, `# HELP` and `# TYPE`, classic histograms and summaries, optional timestamps, UTF-8 quoted metric and label names. |
| Prometheus Text 1.0.0 | `text/plain; version=1.0.0; charset=utf-8` | The UTF-8 text format promoted by `scrape_protocols` (`PrometheusText1.0.0`) and `escaping=allow-utf-8`. Decoded by the same layer as 0.0.4; the version only signals that names are UTF-8. |
| OpenMetrics 1.0 | `application/openmetrics-text; version=1.0.0; charset=utf-8` and `0.0.1` | Strict grammar per the [OpenMetrics 1.0 ABNF specification](https://github.com/prometheus/OpenMetrics/blob/main/specification/OpenMetrics.md#abnf) in RFC 5234, `# UNIT`, `_created` lines, exemplars, `info`, `stateset`, `gaugehistogram`, and mandatory `# EOF`. |
| OpenMetrics 2.0 | `application/openmetrics-text; version=2.0.0; charset=utf-8` and `2.0.0-rc` | Native histograms in text format, inline start timestamps `st@...`, UTF-8 names, and composite values matching [`model/textparse/openmetrics2parse.go`](https://github.com/prometheus/prometheus/blob/main/model/textparse/openmetrics2parse.go). |
| Prometheus Protobuf | `application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited` plus `text` and `compact-text` | Varint length-delimited `MetricFamily` messages from [`prompb/io/prometheus/client/metrics.proto`](https://github.com/prometheus/prometheus/blob/main/prompb/io/prometheus/client/metrics.proto), native sparse exponential histograms, and custom-bucket native histograms. |

### ABNF-driven OpenMetrics parsing

OpenMetrics 1.0 defines a normative [ABNF grammar](https://github.com/prometheus/OpenMetrics/blob/main/specification/OpenMetrics.md#abnf) that takes precedence over the prose specification.
- We will store machine-readable ABNF grammar files in the repository under `specs/expfmt/openmetrics_1_0.abnf` and `specs/expfmt/openmetrics_2_0.abnf`.
- We will either generate the OpenMetrics parser state tables directly from the ABNF or validate a hand-written zero-copy lexer against an ABNF reference parser in tests and fuzzers.

### Scraper-side negotiation

`negotiate` / `negotiate_accept` cover the exporter side (`prometheus/common/expfmt/encode.go`). Scrapers need the mirror-image request and response handling, which Prometheus keeps in `config` and `scrape` instead of `prometheus/common/expfmt`, so `format` exposes it as well:

- `ScrapeProtocol` mirrors `config.ScrapeProtocol` plus `config.ScrapeProtocolsHeaders` and `HeaderMediaType`: `PrometheusProto`, `PrometheusText0.0.4`, `PrometheusText1.0.0`, `OpenMetricsText0.0.1`, `OpenMetricsText1.0.0`, `OpenMetricsText2.0.0-rc`, and `OpenMetricsText2.0.0`, with `DEFAULT_SCRAPE_PROTOCOLS` and `DEFAULT_PROTO_FIRST_SCRAPE_PROTOCOLS` matching the Go defaults.
- `accept_header(&[ScrapeProtocol], EscapingScheme)` mirrors [`acceptHeader`](https://github.com/prometheus/prometheus/blob/af9983c9b63dba93ac6ae78f1bc2b806bce8aec5/scrape/scrape.go#L824-L840): protocols in caller order with descending `q` weights starting at `q=0.8`, `*/*` last, and `;escaping=<scheme>` only on text `1.0.0` and OpenMetrics `1.0.0`+ media types.
- `resolve_scrape_format(content_type, fallback_protocol, enable_open_metrics_2)` mirrors the `fallback_scrape_protocol` handling of [`extractMediaType`](https://github.com/prometheus/prometheus/blob/main/model/textparse/interface.go): it resolves the media type and `version` parameter, plus a declared `escaping` scheme on formats that negotiate one, so `text/plain; version=1.0.0` becomes `Format::TEXT_1_0_0`, OpenMetrics without `charset=utf-8` still decodes as OpenMetrics, and `proto` / `encoding` parameters on `application/vnd.google.protobuf` are ignored because Prometheus feeds every protobuf media type to its delimited parser. Blank, unparsable, unsupported, and OpenMetrics 2.0-without-flag content types resolve through the fallback protocol and return a `ScrapeFormatWarning` whose `Display` matches the Prometheus log line; without a fallback they are a `ScrapeFormatError` with the Prometheus error text.

`response_format` starts from the exporter-side `ResponseFormat` semantics of `prometheus/common` v0.72.1 (the version pinned by `tests/go-harness`), adds the OpenMetrics `0.0.1`/`1.0.0` recognition introduced in `v0.73.0`, and adds two scraper-driven extensions relative to `v0.72.1`: it recognizes `text/plain; version=1.0.0` and carries a declared `escaping` scheme over just like `resolve_scrape_format` does. `prometheus/common` `v0.74.0` and `main` recognize both text `1.0.0` and OpenMetrics `2.0.0`/`2.0.0-rc` in `ResponseFormat`; the OpenMetrics 2.0 formats remain the scraper-side resolution's responsibility here.

These helpers are validated against the pinned `prometheus/common` v0.72.1 and `prometheus` v0.315.1. Scraper-side negotiation deliberately follows `prometheus` `main` for `OpenMetricsText2.0.0-rc`, the `q=0.8` weight base, and OpenMetrics 2.0 `escaping=`, while the default accepted-format lists follow `prometheus/common` v0.74.0. For comparison, [`acceptHeader` in v0.315.1](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L794-L810) starts at `q=0.7`, because it knows six protocols instead of seven, and sends no `escaping=` for OpenMetrics 2.0. The order of preference is the same. Where behavior deliberately follows a newer revision, this section says so.

`DEFAULT_ACCEPTED_FORMATS` and `DEFAULT_OPEN_METRICS_ACCEPTED_FORMATS` append `Format::TEXT_1_0_0` after `Format::TEXT`, so an `Accept` header produced by `accept_header(DEFAULT_SCRAPE_PROTOCOLS, scheme)` is not downgraded to `0.0.4`. Version `0.0.4` still wins for unversioned `text/plain` and remains the fallback when nothing matches. Consequently, `negotiate` resolves a `text/plain; version=1.0.0` clause to `Format::TEXT_1_0_0`, while unversioned `text/plain`, wildcard clauses, and the no-match fallback still resolve to `0.0.4`.

`Content-Type` parsing follows Go's `mime.ParseMediaType` for `type/subtype` headers, RFC 2045 parameter tokens, and quoted strings: a backslash escapes only a tspecial, raw CR/LF are rejected, quoted values may contain `;`, `;;` and a missing `;` between parameters are rejected, and one trailing `;` is allowed. Known scope differences are that duplicate parameter names are last-wins (Go rejects them), only ASCII space/tab are treated as OWS (Go trims Unicode whitespace), `type/subtype` is required (Go accepts a bare token), RFC 2231 extended and continuation parameters are not decoded, and the error text differs. `Format::format_type`, `Format::with_escaping_scheme`, and `Format::to_escaping_scheme` still tokenise format strings with a simple `;` split; resolvers return canonical constants selected from raw wire headers, so scrape negotiation is unaffected, and unifying those methods on the media-type parser is a follow-up.

`ReqwestFetcher` in `crates/scrape-manager` uses `accept_header` to build the request's `Accept` header and `resolve_scrape_format` to pick the format of the response, see [Bounded scrape scheduling and memory pools](#bounded-scrape-scheduling-and-memory-pools). `crates/scrape-manager` still keeps its own `config::ScrapeProtocol` for YAML parsing, which `to_runtime_scrape_config` converts. Keeping `ScrapeProtocol` in `expfmt` avoids making `otel-arrow` depend on the scrape manager's HTTP and YAML stack; unifying with `scrape-manager::config` needs an optional `serde` feature here (orphan rule) and alignment with the `v0.315.1` config testdata (`OpenMetricsText2.0.0-rc`).

Intentional differences from Go, each covered by a test:

- `fallback_scrape_protocol` keeps its configured version instead of being truncated to a bare media type by `HeaderMediaType`, so `OpenMetricsText2.0.0` selects the OpenMetrics 2.0 parser. A 2.x fallback with OpenMetrics 2.0 disabled degrades to `Format::OPEN_METRICS_1_0_0`, which is the parser Prometheus ends up using for that configuration.
- `accept_header` clamps `q` weights at `q=0.1`. Go derives the weights from the same fixed base, so an over-long list would advertise `q=0.0` (not acceptable) past seven protocols and eventually the malformed `q=0.-1`; validated `scrape_protocols` rejects duplicates, so reachable lists stay below that.
- Unknown `version` parameters on known media types resolve to the baseline format of the parser Prometheus would use (`0.0.4` for `text/plain`, `1.0.0` for `application/openmetrics-text`) instead of failing.
- Duplicate media type parameters are accepted last-wins after syntax validation, where Go's `mime.ParseMediaType` rejects them as a duplicate parameter.
- `Format::version` returns `""` for a quoted `version` value that needed backslash unescaping, because the unescaped value cannot be borrowed from the `Format` string; resolver outputs use canonical constants, so scrape negotiation never observes this.
- A valid `escaping=<scheme>` response parameter is carried over to the resolved `Format` by both `response_format` and `resolve_scrape_format`, but only for formats that negotiate one (text `1.0.0`, OpenMetrics `1.0.0`+), matching `ScrapeProtocol::supports_escaping`. Prometheus never reads escaping from responses, but `Format` is this crate's carrier for the escaping scheme, so dropping a declared scheme would make `Format::to_escaping_scheme` report the `underscores` default for an `allow-utf-8` or `dots` target; carrying it over for legacy `0.0.1`/`0.0.4` responses, which never advertise `escaping=`, would let a stray parameter change how callers interpret those names.
- Rejected `Content-Type` values report the parse reason (for example `expected a type/subtype media type`, `invalid media type token`, `invalid media parameter`, or `unterminated quoted media parameter value`) in parentheses, since our RFC 1521 parser cannot reuse Go's `mime` error text.

## Decoding architecture and APIs

Decoding is split into three chained layers so streaming callers pay zero per-sample heap allocations while test and CLI callers still get a simple struct API derived from the primary Arrow output:

```text
                       Scrape payload (&[u8] / Bytes)
                                     │
                                     ▼
        ┌─────────────────────────────────────────────────────────┐
        │  Layer 0: Streaming event parser (text / proto)         │
        │  - Zero-copy borrowed slices (&[u8] / &str)             │
        │  - Yields Entry::{Help, Type, Unit, Series, Histogram}  │
        └────────────────────────────┬────────────────────────────┘
                                     │
                                     ▼  Primary API
        ┌─────────────────────────────────────────────────────────┐
        │  Layer 1: Arrow / OTAP decoder                          │
        │  - Stage 1 pushdown: series `__name__` keep/drop filter │
        │  - Metric family assembly & arena string interners      │
        │  - Stage 2: dictionary-vectorized relabeling &          │
        │    `honor_labels` key resolution                        │
        │  - Direct Arrow RecordBatches (fits otel-arrow#3277     │
        │    and DataFusion SIMD execution)                       │
        └────────────────────────────┬────────────────────────────┘
                                     │
                                     ▼  Ergonomic API
        ┌─────────────────────────────────────────────────────────┐
        │  Layer 2: Proto DTO decoder                             │
        │  - Converts Arrow / OTAP records into MetricFamily      │
        │    structs from metrics.proto                           │
        │  - Built for tests, Weaver, and CLI inspection          │
        └─────────────────────────────────────────────────────────┘
```

### Layer 0: Zero-copy streaming parser

Modeled on Prometheus's [`model/textparse.Parser`](https://github.com/prometheus/prometheus/blob/main/model/textparse/interface.go), the low-level parser advances entry-by-entry over a byte slice. The parser trait and its implementations are internal to the crate. The public `protobuf::ProtobufSamples` adapter borrows one scalar or native histogram sample at a time, including float histograms, without Arrow. The cursor returns the first decode error once, then ends. The protobuf parser decodes one metric at a time, like Go's `MetricStreamingDecoder`, and borrows label names and values from the input:

```rust
pub enum Entry {
    Type,
    Help,
    Unit,
    Comment,
    Series,
    Histogram,
}

pub trait Parser<'a> {
    /// Advances to the next entry in the exposition stream, returning `Ok(None)` at EOF.
    fn next_entry(&mut self) -> Result<Option<Entry>, ParseError>;

    // These slices borrow from the parser, because the protobuf parser builds them.
    fn help(&self) -> (&[u8], Cow<'_, [u8]>);
    fn metric_type(&self) -> (&[u8], MetricType);
    fn unit(&self) -> (&[u8], &[u8]);
    fn comment(&self) -> &'a [u8];

    /// Returns the raw series bytes, optional sample timestamp in ms, and float64 value.
    fn series(&self) -> (&[u8], Option<i64>, f64);

    /// Returns the raw series bytes, optional timestamp in ms, and parsed native histogram.
    fn histogram(&self) -> (&[u8], Option<i64>, HistogramRef<'_>);

    /// Returns the start timestamp in ms if present via `st@...`, `_created`, or the protobuf
    /// `start_timestamp` field.
    fn start_timestamp(&mut self) -> Option<i64>;

    /// Returns the current byte offset of the parser cursor in `input` (`0..=input.len()`).
    fn pos(&self) -> usize;

    /// Populates the caller's reusable label buffer for the current sample.
    fn labels(&self, buf: &mut LabelsBuffer<'a>);

    /// Fills `buf` with the labels of the next exemplar of the current sample and returns its
    /// value and optional timestamp in ms. A native histogram can have several exemplars, so
    /// call it until it returns `None`.
    fn exemplar(&mut self, buf: &mut LabelsBuffer<'a>) -> Option<(f64, Option<i64>)>;
}
```

### Layer 1: Columnar Apache Arrow decoder

This is the primary API, designed for the [`open-telemetry/otel-arrow#3277`](https://github.com/open-telemetry/otel-arrow/issues/3277) scrape pipeline:

```text
scrape bytes
  -> streaming parser
  -> Stage 1: series `__name__` keep/drop filter pushdown
  -> metric family assembler & arena string interners (`key_interner`, `val_interner`)
  -> Stage 2: dictionary-vectorized relabeling & `honor_labels`
  -> direct OTAP metric records (ready for DataFusion / Arrow SIMD execution)
```

- `ArrowDecoder` appends parsed metrics, attributes, number data points, summary data points, classic and exponential histogram data points, and exemplars directly into Arrow array builders (`arrow-array` and `arrow-schema`), matching the relational `id` and `parent_id` tables in [`rust/otap-dataflow/crates/pdata`](https://github.com/open-telemetry/otel-arrow/tree/main/rust/otap-dataflow/crates/pdata). Callers can materialize one batch set per scrape with `ArrowDecoder::decode`, pull bounded chunks on demand with `ArrowDecoder::decode_stream` to cap scratch memory and stay within OTAP's `u16` per-batch metric ID limit, or yield cooperatively between bounded steps with `DecodeBudget`, `DecodeStep`, `DecodeStream::step`, `DecodeCursor` (`ArrowDecoder::start_decode` / `start_decode_stream` / `step_decode`), `ArrowDecoder::decode_cooperative`, and `DecodeStream::next_cooperative` so multi-megabyte scrapes do not starve timers or peer tasks on single-threaded `!Send` `LocalSet` runtimes.
- Metric families in text exposition are decoded as contiguous runs, with `# HELP`, `# TYPE`, and `# UNIT` metadata lines preceding that family's samples. Like OpenMetrics 1.0/2.0 and Prometheus's scrape loop, `ArrowDecoder` tracks only the active family cursor instead of maintaining a whole-scrape hash table to reassemble or reject previously seen names, so a non-contiguous repetition of an earlier metric name starts a fresh untyped run unless preceded by its own metadata.
- Rather than materializing a per-sample `BTreeMap` or running regular expressions on every scraped text line, `metric_relabel_configs` and `honor_labels` will wire into `ArrowDecoder` (Phase 4, `#35`) as a two-stage pipeline (see [Target and metric relabeling architecture](#target-and-metric-relabeling-architecture)):
  1. **Stage 1 (`__name__` series filter pushdown)**: Leading `keep`, `drop`, `keepequal`, and `dropequal` rules that inspect only `__name__` will run once per contiguous wire series-name transition (e.g. `foo_bucket`, `foo_sum`, `foo_count`, matching Prometheus `scrape/scrape.go`) so dropped series runs skip float parsing, label unescaping, string interning, and family assembly.
  2. **Stage 2 (dictionary-vectorized relabeling and `honor_labels`)**: Once kept series have been assembled into metric families (collapsing classic histogram `_bucket`, `_sum`, and `_count` lines into a single `HistogramDataPoints` row) and their label keys and values have been deduplicated in `key_interner` and `val_interner`, attribute-level `honor_labels` collision resolution, `labeldrop` / `labelkeep`, and single-label `keep` / `drop` / value transformations (`replace`, `lowercase`, `uppercase`, `hashmod`) will execute across unique dictionary entries (memoized per `source_labels[0]` value ID) instead of $O(N_{\text{samples}})$.
- The metric family assembler groups classic histogram `_bucket`, `_sum`, and `_count` lines and summary `quantile`, `_sum`, and `_count` lines (plus OpenMetrics `_created` start timestamps) into complete metric families.
- Configurable translation policies control counter `_total` and unit suffix handling, untyped series handling, and explicit-timestamp staleness tracking (`track_timestamps_staleness`, `false` by default to match Prometheus `scrape/scrape.go`).
- Optional per-target series staleness tracking via `StalenessTracker` (`ArrowDecoder::decode_with_staleness`, `decode_stream_with_staleness`, `step_decode_with_staleness`, `finish_decode_with_staleness`, `flush_target_stale`, and `flush_target_stale_stream`) detects disappeared time series across scrapes as well as incoming `STALE_NAN_BITS` (`0x7ff0_0000_0000_0002`) markers. Stale points set `DATA_POINT_FLAG_NO_RECORDED_VALUE` (`1`) in a lazily materialized `flags` (`UInt32`) column and omit `double_value` and `histogram_sum` (`NULL` in Arrow, `0.0` for `summary_sum`), leaving non-stale batch schemas unchanged. `StalenessTracker` interns active series labels in contiguous arenas with zero steady-state heap allocations, rolls back uncommitted changes on parse errors or dropped streams, and compacts deactivated series under label churn so per-target live heap stays proportional to active series. Callers that do not pass a `StalenessTracker` (`decode`, `decode_stream`, `step_decode`) pay zero cross-scrape memory overhead.
- `ArrowDecoder` owns its scratch buffers and Arrow builders without internal locks or global state, so a per-core `!Send` receiver can reuse allocations across scrapes with bounded memory.

#### Protobuf input and native histograms

`ArrowDecoder` decodes delimited protobuf (`FormatType::ProtoDelim`) with the `arrow` feature alone, without the `dto` feature or `prost`. It produces the same OTAP tables as text input and supports the same `decode`, `decode_stream`, `DecodeBudget`, `DecodeCursor`, and `StalenessTracker` APIs.

- The protobuf parser decodes one `Metric` message at a time, so the protobuf entry loop reads the decoded metric instead of byte spans. It shares the interners, batching, `max_data_points_per_batch`, and budget rules with the text loop. Its parser state, including histogram scratch and the capacity of the decode buffers, is reused across scrapes. Between budget yields and stream chunks, the state keeps the current `MetricFamily` as byte offsets into the input, so a resume decodes only the current metric. The decoder keeps the larger of the old and the finished parser state, like the text loop's scratch.
- The parser returns one series entry per summary, so a summary counts as one entry against `DecodeBudget::max_entries`. An empty message, which Go skips, also counts as one entry.
- Every message starts a new metric row, even when it repeats the name of the message before it. Go accepts split families, so the protobuf loop never returns the text loop's duplicate or late metadata errors.
- Counters, gauges, and untyped metrics map like text. A counter exemplar goes to `NumberDpExemplars`.
- Labels are checked like text, also for points that are dropped. Exemplar labels may be named `__name__`.
- A start timestamp that does not fit in `i64` nanoseconds is unset, like an out-of-range `_created` value. An exemplar timestamp that does not fit returns `DecodeError::TimestampOverflow`, like a sample timestamp. Go's `UnixMilli` wraps instead.
- A summary becomes one `SummaryDataPoints` row from its `Summary` message. Only finite quantiles are kept, sorted by quantile.
- Staleness works like text input:
  - A stale NaN value, summary sum or quantile, or histogram sum sets `FLAG_NO_RECORDED_VALUE` and clears the values: a null `double_value`, zero summary count and sum with no quantiles, and zero histogram count with a null sum and no buckets for NHCB.
  - With a `StalenessTracker`, every point is recorded by its OTAP table. Exponential points use their own `DpKind`, so an NHCB point and an exponential point with the same labels are two series.
  - A disappeared series gets a stale point in its own table. A stale exponential point has zero counts, scale, and zero threshold, a null `sum`, and empty bucket lists. Its metric row is the family's `metric_type = 4` row in the current batch, also when the family is split across messages.
  - A point with its own timestamp is tracked only with `track_timestamps_staleness`, and a dropped point (an untyped series with `UntypedPolicy::Drop`, or a float histogram) is not tracked.
- Histograms follow the [OpenTelemetry Prometheus compatibility spec](https://github.com/open-telemetry/opentelemetry-specification/blob/main/specification/compatibility/prometheus_and_openmetrics.md). Classic protobuf histograms are converted to NHCB (#37) by the Layer 0 parser. The Layer 1 decoder then maps each native histogram by schema:
  - **Integer custom buckets (schema `-53`, NHCB)** become `HistogramDataPoints` rows. `explicit_bounds` are the custom values, and `bucket_counts` has one dense count per bucket, including `+Inf`, with `0` for buckets the spans skip.
  - **Exponential integer histograms (schema `-4` to `8`)** become `ExpHistogramDataPoints` rows (`metric_type = 4`, cumulative `aggregation_temporality`):
    - `scale` is the schema. `zero_count`, `zero_threshold`, `sum`, and the start time are copied.
    - The sparse spans of each side become one dense `positive` or `negative` list. Its `offset` is the first bucket index minus one.
    - `min` and `max` are never set.
    - Buckets whose bounds fall outside the float64 range are dropped and not counted. These are the `±Inf` overflow bucket above index `1024 << schema` and the buckets below the smallest subnormal. `count` is `zero_count` plus the kept buckets.
    - If a side's dense list would be wider than 160 buckets (the OpenTelemetry SDK's default `MaxSize`) and wider than 8 times its sparse bucket count, `scale` is lowered and adjacent buckets are merged until both sides fit, like Prometheus's `native_histogram_bucket_limit`. This keeps a few sparse buckets far apart from allocating a list of up to about 2^19 buckets.
    - A stale NaN sum sets `flags` to `FLAG_NO_RECORDED_VALUE`, with the same values as a disappeared series: zero counts, scale, and zero threshold, a null `sum` (`sum` is nullable only in batches with such a point), and empty bucket lists.
  - **Float histograms**, exponential or NHCB, are dropped, as the spec requires for the float flavor. A classic histogram with fractional counts converts to a float NHCB, so it is dropped too. They and their labels are still validated first, so an invalid one fails the scrape like in Go.
  - **Any other schema** fails the scrape with `DecodeError::InvalidHistogram`, like Go's `Validate` with the default scrape config. The OpenTelemetry spec drops such histograms instead. Go lowers schemas `9` to `52` only when `native_histogram_min_bucket_factor` asks for a schema below `8`, and the decoder has no such option.
- Every native histogram is checked like Go's [`Histogram.Validate`](https://github.com/prometheus/prometheus/blob/v0.315.1/model/histogram/histogram.go#L426) and `FloatHistogram.Validate`. Prometheus runs `Validate` when it appends a scraped histogram, and an invalid histogram fails the scrape. A failed check returns `DecodeError::InvalidHistogram`. The checks cover:
  - Span offsets and lengths.
  - Negative bucket counts.
  - The total count, which must equal `zero_count` plus the bucket counts, or be at least that sum when `sum` is NaN. Float histograms skip this check, like in Go.
  - For custom buckets: the bounds, the zero bucket, and the bucket count. Like Go's `checkHistogramCustomBounds`, the first bound may be `-Inf`, which classic buckets with `le="-Inf"` convert to. The zero count is checked as sent, so a fractional or NaN float zero count is rejected.
- A bucket list that outgrows the OTAP `i32` list offsets returns `DecodeError::CapacityOverflow`, not `InvalidHistogram`.
- A family whose messages mix NHCB and exponential points gets two metric rows with the same name and metadata, one `metric_type = 3` and one `metric_type = 4`.
- `gaugehistogram` families are kept, like in text input, though the OpenTelemetry spec drops classic and native gauge histograms. They keep the Prometheus type in metric metadata, and exponential gauge histograms use cumulative temporality.
- Histogram exemplars go to `HistogramDpExemplars` or `ExpHistogramDpExemplars`. Exemplars without timestamps are skipped for every protobuf histogram: Go's `ProtobufParser` skips them for native histograms, and classic histograms are converted to NHCB. `span_id` and `trace_id` exemplar labels move into their OTAP columns.

Known gaps:
- Layer 0 always prefers native buckets when a histogram has both native and classic buckets. Go's `IgnoreNativeHistograms` scrape option is left out on purpose ([#93](https://github.com/prometheus/scrape.rs/issues/93)). See [Bounded scrape scheduling and memory pools](#bounded-scrape-scheduling-and-memory-pools) for what this means for scrape jobs.
- `ProtoText` and `ProtoCompact` return `DecodeError::UnsupportedFormat` (see Phase 3).

#### OpenMetrics 2.0 input

`ArrowDecoder` decodes OpenMetrics 2.0 text (`Format::OPEN_METRICS_2_0_0` and `Format::OPEN_METRICS_2_0_0_RC`, the versions `Format::is_open_metrics_2_0` accepts) with the text loop, so the options, batching, budget, cursor, and staleness rules of OpenMetrics 1.0 apply. The parser state, including its label, exemplar, and histogram buffers, is reused across scrapes like the other parsers' scratch.

- Metadata and scalar series map like OpenMetrics 1.0, but families follow Go's [`resetOnFamilyChange`](https://github.com/prometheus/prometheus/blob/v0.315.1/model/textparse/openmetrics2parse.go#L171-L177):
  - A line stays in the current family only when its raw name matches byte for byte, so two names that unescape the same are two families. OpenMetrics 2.0 has no `_total`, `_bucket`, `_sum`, `_count`, or `_info` series of a family, so `foo_total` after `# TYPE foo counter` starts an untyped family.
  - A `# HELP` or `# UNIT` line without text moves to its family too, without setting help or unit.
  - A counter family is named with its `_total` suffix, which maps to the same metric as the OpenMetrics 1.0 family without it.
- A unit does not have to be a suffix of the name, so a unit that is not valid UTF-8 fails with `DecodeError::InvalidUtf8`.
- A classic histogram, gauge histogram, or summary composite value becomes the data point that the text loop assembles from the `_count`, `_sum`, and `_bucket` or quantile series Go's parser explodes it into. The decoder reads the line's labels once instead of once per flat series, and the value counts as one entry against `DecodeBudget::max_entries`.
  - Go adds `le` or `quantile` to each flat series, so a histogram line with its own `le` label, or a summary line with its own `quantile` label and at least one quantile, has that label twice and fails the scrape with `DecodeError::DuplicateLabel`.
  - A chunk boundary never falls inside a composite value. When a composite value or a native histogram does not fit the current chunk, the decoder finishes the chunk and stages the value into the next one. If that value is invalid, the scrape fails without returning the finished chunk, where OpenMetrics 1.0 input returns the chunk and fails on the next step.
  - A repeated series of a family merges into one data point, like in OpenMetrics 1.0 input. Go keeps the first sample of a repeated series with the same timestamp ([scrape.go#L1933-L1934](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L1933-L1934)), and both samples when the timestamps differ. A classic histogram merged this way can have bounds that are not strictly increasing, which OTLP does not allow. Following Go here is tracked in [#94](https://github.com/prometheus/scrape.rs/issues/94).
- `st@` sets the start time of counters, histograms, and summaries, like `_created` in OpenMetrics 1.0. Go reads `st@0` as unset. Go's scrape loop also appends a start timestamp for gauge, unknown, info, and stateset series ([scrape.go#L1936-L1953](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L1936-L1953)), but OTLP gauges have no start time, so the decoder ignores it there.
- Go's scrape loop appends every exemplar of a line, so all of them are kept: those of a number point go to `NumberDpExemplars`, those of a classic histogram to `HistogramDpExemplars`, and those of a native histogram to `ExpHistogramDpExemplars`. Summary exemplars are dropped, like in OpenMetrics 1.0.
- Native histograms map like protobuf ones, see [Protobuf input and native histograms](#protobuf-input-and-native-histograms): an integer histogram becomes an `ExpHistogramDataPoints` row, and a float histogram is dropped after its labels are checked. OpenMetrics 2.0 has no custom buckets.
  - The parser accepts only schemas `-4` to `8` and runs Go's `Validate`, so an invalid native histogram fails the scrape as a parse error, `DecodeError::InvalidValue` with Go's reason, not `DecodeError::InvalidHistogram`.
  - A family's exponential row is written with its first native histogram, and its classic row when the family ends or a native histogram starts a new chunk, so a family that mixes both lists the exponential row first.
- Text values carry Go's normal NaN bits, so OpenMetrics 2.0 input has no stale markers. With a `StalenessTracker`, a disappeared series gets a stale point in its own table, and native points use the exponential `DpKind`, like protobuf input.

Known gaps:
- A composite value with both native fields and `bucket` keeps only the native histogram, like Go with the default scrape config. Go's `always_scrape_classic_histograms` option, which also keeps the classic series ([openmetrics2parse.go#L862](https://github.com/prometheus/prometheus/blob/v0.315.1/model/textparse/openmetrics2parse.go#L862)), is not wired in yet.

### Target and metric relabeling architecture

The `relabel` module implements Prometheus `relabel_configs`, `metric_relabel_configs`, and `honor_labels` across three execution tiers matched to data cardinality:

1. **Pre-scrape target discovery relabeling (`relabel_configs`)**:
   - Runs once per discovered target endpoint (cold path) over `relabel::LabelSet` (`BTreeMap<String, String>`) via `populate_discovered_labels` and `populate_labels`.
   - Populates reserved discovery labels (`__address__`, `__scheme__`, `__metrics_path__`, `__scrape_interval__`, `__scrape_timeout__`, `__param_*`, `job`), executes all 11 Prometheus relabel actions, strips `__meta_*` labels, and defaults `instance` to `__address__`.
   - Non-reserved target labels (`PopulatedTarget::public_labels()`) attach once per scrape to the batch's `ResourceAttrs` (`job` -> `service.name`, `instance` -> `service.instance.id`) rather than duplicating unchanged target labels onto every data-point attribute row. When a `metric_relabel_configs` rule reads or mutates a public target label key (such as `source_labels: ["job"]`, `target_label: "job"`, `labeldrop`, `labelkeep`, or `labelmap`), Stage 2 resolves that key against the post-`honor_labels` target label value (using the target label when `honor_labels = false` or when the series omits that key under `honor_labels = true`) and materializes per-point attribute overrides only if a rule mutates or drops the target label.
2. **Stage 1 pre-staging `__name__` filter pushdown (Layer 1 ingestion, wired in Phase 4 / `#35`)**:
   - `relabel::split_metric_name_pushdown` extracts the leading prefix of `metric_relabel_configs` rules (`keep`, `drop`, `keepequal`, `dropequal`) that depend exclusively on `__name__`.
   - `ArrowDecoder` will evaluate `relabel::keep_metric_name` against the wire series `__name__` (such as `foo_bucket` or `foo_count`, not the stripped family base name `foo`) once when transitioning to a new contiguous series-name run, discarding dropped series runs before parsing sample floats, unescaping labels, interning strings, or staging histogram buckets.
3. **Stage 2 dictionary-vectorized relabeling and Layer 3 DataFusion SIMD execution (`ArrowDecoder` wiring in Phase 4 / `#35`)**:
   - After `ArrowDecoder` interns label keys into `key_interner` ($U_{\text{keys}}$ unique keys, typically ~32) and label values into `val_interner` ($U_{\text{vals}}$ unique values across all keys), dictionary-level primitives in `relabel` avoid per-sample regex and string allocations:
     - **`honor_labels = false` (`relabel::resolve_conflicting_exposed_keys`)**: Checks `key_interner` against public target labels in $O(U_{\text{keys}})$. When no sample label key collides with a target label key (the common case), `honor_labels` is a zero-copy no-op. When a collision occurs, only the colliding dictionary entries are renamed to `exported_<name>` in ascending key-length order. Note that whereas Go [`resolveConflictingExposedLabels`](https://github.com/prometheus/prometheus/blob/236a2b1fe8e0471586ff29cb8fd8929372643650/scrape/scrape.go#L682-L697) checks `exported_<name>` occupancy per series (like scalar `merge_target_and_metric_labels`), `resolve_conflicting_exposed_keys` intentionally resolves collisions once across the batch-wide `key_interner` dictionary so key indices do not have to be rewritten per series; if another series in the same batch already exposes `exported_<name>`, `<name>` is renamed to `exported_exported_<name>` across the batch dictionary.
     - **`labeldrop` / `labelkeep` (`relabel::eval_key_keep_mask`)**: Evaluates the key regex once per unique entry in `key_interner` ($O(U_{\text{keys}})$) to build a boolean key-ID mask used to filter `(key_id, val_id)` attribute rows.
     - **Single-label `keep` / `drop` (`relabel::SingleLabelKeepCache`, `relabel::eval_single_label_keep_mask`) and value transformations (`relabel::SingleLabelTransformCache`, `relabel::eval_single_label_value_transform`)**: Memoizes single-source-label predicates and transformations (`replace`, `lowercase`, `uppercase`, `hashmod`) lazily across only the `val_id`s seen under `source_labels[0]` on surviving series ($\le \min(U_{\text{source\_key}}, N_{\text{kept\_series}})$), avoiding touching unrelated high-cardinality values in `val_interner`.
     - **Layer 3 DataFusion / Arrow compute in `otel-arrow`**: Downstream cross-series aggregations, SQL projections, and vectorized SIMD filtering execute directly on the dictionary-encoded `OtapArrowRecords` (`RecordBatch`es) inside `open-telemetry/otel-arrow`'s DataFusion engine without pulling `datafusion` into `expfmt`.

### Layer 2: Proto DTO decoder

For tests, CLIs, and validation tools such as OpenTelemetry Weaver live-check, the `dto` module is chained on top of Layer 1 (`ArrowDecoder`). It decodes any supported wire format via `ArrowDecoder` and converts the resulting Arrow / OTAP metric records into [`io.prometheus.client.MetricFamily`](https://github.com/prometheus/prometheus/blob/main/prompb/io/prometheus/client/metrics.proto) structs generated with `prost`. Keeping metric family assembly in Layer 1 avoids duplicating histogram and summary reconstruction logic and means every `dto` caller exercises the primary Arrow pipeline. The API matches [`expfmt.NewDecoder`](https://github.com/prometheus/common/blob/main/expfmt/decode.go) and [`expfmt.TextParser`](https://github.com/prometheus/common/blob/main/expfmt/text_parse.go) in Go:

```rust
/// Decodes an exposition payload of the given `Format` into a list of `MetricFamily` DTOs.
pub fn decode_to_metric_families(
    input: &[u8],
    format: Format,
    opts: &DecodeOptions,
) -> Result<Vec<dto::MetricFamily>, DecodeError>;

/// Converts Arrow / OTAP metric records decoded by `ArrowDecoder` into `MetricFamily` DTOs.
pub fn arrow_to_metric_families(
    records: &OtapMetricRecords,
) -> Result<Vec<dto::MetricFamily>, DecodeError>;
```

### TLS and crypto-provider neutrality

`prometheus-scrape-manager` enables `reqwest` with `default-features = false` and `features = ["http2", "rustls-no-provider"]`, keeping `rustls` as the TLS backend without forcing a specific cryptographic provider on downstream consumers. The default `rustls-aws-lc-rs` feature forwards `reqwest/rustls` so standalone callers work out of the box. Consumers that supply their own provider (such as `ring`, `openssl`, or `symcrypt` in `open-telemetry/otel-arrow`) depend on `prometheus-scrape-manager` with `default-features = false, features = ["arrow"]` and install a process-wide `rustls::crypto::CryptoProvider` before any `reqwest::Client` is built, including `HttpClientConfig::build_client`, `HttpClientConfig::client_builder().build()`, `ReqwestFetcher::new`, `ScrapeManager::with_reqwest`, `Scraper::from_config` (for a config with at least one scrape job), and `KubernetesPodDiscovery` (whose in-cluster client is built on the first `refresh()`).

### Bounded scrape scheduling and memory pools

`prometheus-scrape-manager` (`crates/scrape-manager`) schedules periodic HTTP scrapes and feeds wire payloads into `ArrowDecoder` with bounded scratch memory. Go Prometheus spawns one goroutine, `scrapeCache`, and `gzip.Reader` per target in [`scrape/scrape.go`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L510-L584) and pulls from an unbounded `sync.Pool` buffer allocator in [`scrapeAndReport`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L1568-L1575), so working-set memory grows when many targets return responses at the same time. `ScrapeManager` decouples schedule concurrency from buffer and decoder residency:

- `TargetSchedule` stores all active targets in a single `BinaryHeap` rather than one task per target. Each target receives a deterministic phase offset `fnv1a_64(jitter_seed, url, sorted_labels) % scrape_interval`, measured from wall-clock multiples of `scrape_interval` like [`Target.offset`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/target.go#L170-L184): a new target is first due at the next wall-clock time whose position within the interval equals its offset, so its phase stays the same across restarts. Popping a due target advances its next grid tick, `due + k * scrape_interval`, right away so scrape latency does not shift future intervals. If a previous scrape of the same target is still in flight when its next tick arrives, the scheduler skips that tick and increments `scrapes_overrun`. Updating targets preserves existing phase offsets for unchanged targets.
- `SchedulingMode::Concurrent` separates three limits: `max_in_flight` bounds simultaneous HTTP requests waiting on TCP connect and response headers, `max_buffered_bodies` bounds reusable `Vec<u8>` response buffers in `BodyBufferPool`, and `max_decoders` bounds reusable `ArrowDecoder` instances in `DecoderPool`. A slow target waiting on server-side `/metrics` generation holds zero payload buffers and zero decoders until HTTP `200 OK` headers pass `Content-Length <= max_body_bytes`. Any buffer that grows past `max_retained_body_bytes` on an outlier target shrinks back to `max_retained_body_bytes` when returned to `BodyBufferPool`, and any `ArrowDecoder` whose scratch capacity exceeds `max_retained_decoder_bytes` resets on return to `DecoderPool`.
- `SchedulingMode::Sequential` remains available as a first-class option for callers that want strict one-at-a-time scraping with `1` body buffer and `1` decoder, using either a job-wide cycle tick via `SequentialSchedule::CycleTick` or the same wall-clock-anchored per-target FNV-1a offsets via `SequentialSchedule::Jittered`.
- `ReqwestFetcher` sends `Accept`, `Accept-Encoding: gzip`, `User-Agent`, and `X-Prometheus-Scrape-Timeout-Seconds` headers matching [`targetScraper.scrape`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L824-L836), and streams compressed or plain chunks with a hard `max_body_bytes` cap on uncompressed output so oversized responses abort mid-stream.
- `ReqwestFetcher` negotiates the format with the [scraper-side helpers](#scraper-side-negotiation). It builds `Accept` once at construction from `ScrapeConfig::scrape_protocols`, in order, and picks the format of each response with `resolve_scrape_format` from its `Content-Type` and `ScrapeConfig::fallback_scrape_protocol`. A missing, invalid, or unsupported `Content-Type` without a fallback fails the scrape with `ScrapeError::ContentType`, which carries the byte counts of the body and the message of Go's [`extractMediaType`](https://github.com/prometheus/prometheus/blob/v0.315.1/model/textparse/interface.go#L100-L140). With a fallback the scrape continues, and the problem is reported in `FetchedScrape::format_warning` and `ScrapeReport::format_warning`, where Go writes a debug log line. As in Go's [`append`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L1782-L1787), an empty body succeeds whatever its `Content-Type` is, and `FetchedScrape::format` is then `Format::TEXT`. `run_arrow` and the other Arrow methods never decode an empty body, so this also holds for a custom `TargetFetcher` that returns another format. `ArrowDecoder` decodes every format that the fetcher accepts. A `RawScrapeSink` gets the format in `FetchedScrape::format` and decodes the payload itself, so without the `arrow` feature a job must only list protocols that its sink can decode.
  - Differences from Go in negotiation, besides those of the helpers:
    - OpenMetrics 2.0 responses are always treated as unsupported, like in Go without the [`openmetrics2` feature flag](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/manager.go#L146-L148), because the runtime `ScrapeConfig` has no counterpart of the flag yet.
    - **Jobs that decode protobuf with `ArrowDecoder` can lose histogram series that Go keeps.** The scrape succeeds without a warning. In this table, "classic" means the `_bucket`, `_sum` and `_count` series:

      | Histogram in the response | `ArrowDecoder` | Go, `scrape_native_histograms: false` (default) | Go, `scrape_native_histograms: true` |
      |---|---|---|---|
      | Native buckets, integer counts | native | classic | native |
      | Native buckets, float counts | nothing | classic | native |
      | Only classic buckets, whole counts | classic | classic | classic |
      | Only classic buckets, fractional counts | nothing | classic | classic |

      The first two rows are the same with or without classic buckets next to the native ones. Three things cause the differences:
      - `scrape_native_histograms` only picks the default protocol list. Go also sets [`IgnoreNativeHistograms`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L1791) from it, which is left out on purpose ([#93](https://github.com/prometheus/scrape.rs/issues/93)).
      - Float histograms are dropped, see [Protobuf input and native histograms](#protobuf-input-and-native-histograms).
      - `always_scrape_classic_histograms` is not wired in yet. With both options on, Go [also keeps the classic series](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L1793) of histograms that have classic and native buckets.
- A job without `scrape_protocols` uses the `global` list if there is one, then `DEFAULT_PROTO_FIRST_SCRAPE_PROTOCOLS` if its `scrape_native_histograms`, its own or the inherited one, is `true`, and otherwise `DEFAULT_SCRAPE_PROTOCOLS`, like Go's [`ScrapeConfig.Validate`](https://github.com/prometheus/prometheus/blob/v0.315.1/config/config.go#L966-L979).
- `ScrapeManager` drives concurrent scrapes via `FuturesUnordered` without `tokio::spawn`, keeping `ArrowScrapeSink` and `RawScrapeSink` free of `Send` bounds for thread-per-core `LocalSet` receivers in `open-telemetry/otel-arrow`. Chunks delivered to `ArrowScrapeSink::on_batch` are tentative until `ArrowScrapeSink::on_scrape_complete` observes `report.up == true`; if decoding fails mid-stream, `ScrapeReport` records `up == false` alongside the partial `batches_emitted` count so transactional sinks can discard staged chunks like Go `app.Rollback()`.

### Service discovery and target set coordination

Go Prometheus defines discovery mechanisms as [`discovery.Discoverer`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/discovery.go#L34-L39), where each mechanism owns a goroutine and pushes updates into a channel. Mechanisms that poll rather than watch are wrapped by [`refresh.Discovery`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/refresh/refresh.go#L67-L105), which supplies the ticker and calls a `RefreshF func(ctx) ([]*targetgroup.Group, error)`. `prometheus-scrape-manager` ports `RefreshF` rather than `Discoverer`, as the `Discoverer` trait, because this crate spawns no tasks and every mechanism it implements polls:

- `Discoverer::refresh` returns a *delta*, matching [`Manager.updateGroup`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager.go#L468-L488): a group with targets replaces all targets for its source, a group with no targets removes its source, and a source absent from a batch keeps its previous targets. A mechanism whose source set can shrink tracks the sources it last reported and emits an empty group for each one that disappeared, as `KubernetesPodDiscovery` does for pods that have left the API server between polls and Go's informer does in [`pod.go`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/kubernetes/pod.go#L239).
- `Err` from a pass means the pass produced no usable state, so the caller keeps every target that mechanism reported before, matching `refresh.Discovery.Run`, which logs the failure and sends nothing. Partial failures are reported by omitting only the affected sources from an `Ok` batch, as `DnsDiscovery` does for a name whose lookup failed.
- `Discoverer::refresh` returns a boxed `RefreshFuture` rather than `impl Future` so `DiscoveryManager` can hold mechanisms of different types in one collection. The allocation is amortized over the network I/O a pass performs, unlike the per-scrape `TargetFetcher`, which stays unboxed. The future is `Send`, because a pass performs I/O against an API server or a resolver and holds no thread-local state, so a `DiscoveryManager` can be moved to another thread the way a `ScrapeManager` with a `Send` fetcher can.
- `DiscoveryManager` ports [`discovery.Manager`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager.go#L170-L205): it polls each provider on its own `refresh_interval`, merges deltas into per-scrape-job target sets keyed by `(provider, source)` and read by every job that provider feeds, and hands the merged sets to a `DiscoverySink`. Go keys the same state by `poolKey{setName, provider}` and copies a provider's groups into each new sub in `ApplyConfig`; keying by the provider alone stores each group once however many jobs read it, and keeps two providers registered under the same name apart. Every job with a registered provider appears in the map even when it has no targets, so consumers drop stale targets ([prometheus/prometheus#12858](https://github.com/prometheus/prometheus/issues/12858)). Like `ScrapeManager`, it drives all providers from one task via `futures_util` stream combinators without `tokio::spawn`, and `DiscoverySink` carries no `Send` bounds, so the `run` future is `Send` only when the sink is `Sync` and `on_targets` returns a `Send` future; a sink holding `Rc`/`RefCell` state keeps it `!Send` and pins it to a `LocalSet` or to the task that owns it.
- A provider ticks on a fixed schedule like the `time.Ticker` of `refresh.Discovery.Run`, so the duration of a pass does not stretch the interval, and ticks a long pass ran through are skipped rather than fired back to back. `add_provider` clamps a `refresh_interval` into `[100ms, 365d]`, and `with_update_interval` clamps an update interval into `[100ms, 365d]`: `tokio::time::interval` panics on a zero period exactly as `time.NewTicker(0)` does in Go, a zero interval would also spin inside one poll of `run` for a discoverer whose pass completes without yielding, and a duration near `Duration::MAX` panics when it is added to an `Instant`. `add_provider` registers nothing when its scrape job list is empty, matching the `len(prov.newSubs) == 0` check that cancels such a provider in Go's `ApplyConfig`.
- `DiscoverySink::on_targets` borrows the merged groups (`&BTreeMap<String, Vec<&TargetGroup>>`) for the duration of the call, matching the `*targetgroup.Group` pointers `Manager.allGroups` appends, so a send costs no copying regardless of target set size. A sink that keeps groups past the call clones them. Providers keep being polled while that call is pending. Go's [`Manager.sender`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager.go#L413-L454) never waits for its receiver: it tries a non-blocking send on `syncCh` and, if the receiver is busy, counts a delayed update and retries with a fresh target set on the next backoff cycle, while provider goroutines keep running. Here, passes that land during the call are staged on the manager, one group per `(provider, source)`. An empty group is kept as a removal tombstone only for a source already in the merged state, so a stalled sink holds memory bounded by the live sources plus those merged before the call, not by the number of passes or of short-lived sources. Staged groups are merged once the call returns and reach the next one. The manager clears its unsent-changes flag only once `on_targets` returns, and both staged groups and that flag outlive `run`, so a `run` that returns on `ControlFlow::Break` or is cancelled mid-send loses no delta a discoverer has already accounted for, and the next `run` sends it promptly.
- Updates are throttled by the same backoff as Go `Manager.sender`: 100ms after an idle period, growing 1.5x per wake up to `DEFAULT_UPDATE_INTERVAL` (5s), and reset once nothing has been sent for a full interval. Go multiplies each delay by a random factor in `[0.5, 1.5)` to spread load across independently started servers; a single in-process manager feeding a local sink has nothing to spread, so this port is deterministic and takes no RNG dependency.
- Providers are registered up front with `DiscoveryManager::add_provider` instead of being reconciled from a config map by `ApplyConfig`, and failures are reported through `DiscoverySink::on_refresh_error` instead of the logger and `Failures` counter Go uses, because this crate takes no logging or metrics dependency. Config reloads will rebuild the manager until an `ApplyConfig` equivalent lands.
- Per-target label population ships in `prometheus-relabel` as `populate_discovered_labels` and `populate_labels`, covering Go [`scrape.PopulateDiscoveredLabels`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/target.go#L598) and [`PopulateLabels`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/target.go#L639): `__address__`, `__scheme__`, `__metrics_path__`, `__param_*`, `relabel_configs`, and the default `instance` label. `scrape::targets_from_group` supplies the per-group conversion helper, mirroring Go [`scrape.TargetsFromGroup`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/target.go#L719) and [`Target.URL`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/target.go#L225): it populates and relabels every target in a `TargetGroup`, encodes `cfg.params` with `__param_*` overriding only the first value of each key, escapes literal `%` in `__metrics_path__` as `%25`, strips `__`-prefixed labels via `PopulatedTarget::public_labels`, and reports per-target errors as `instance <index> in group <source>: <reason>` without aborting the group. `targets_from_group` converts one group at a time.
  - Deliberate differences from Go in `targets_from_group`: it validates `http`/`https` `reqwest::Url` eagerly (rejecting missing or non-HTTP(S) schemes, IPv6 zone identifiers such as `[fe80::1%eth0]:9100`, and `@`, `?`, `#`, or `\` inside `__address__`), does not support `__unix_socket__` yet, and omits targets dropped by `relabel_configs` instead of returning empty-label entries. Although `populate_labels` validates per-target `__scrape_interval__`, `__scrape_timeout__`, and histogram override labels, `ScrapeTarget` currently carries only the URL and public labels, so those per-target overrides do not take effect yet and targets scrape at the pool's `ScrapeConfig` defaults. Query parameters use `url::Url`'s `form_urlencoded` encoder (`~` as `%7E`, `*` unescaped) rather than Go `url.Values.Encode` (`~` unescaped, `*` as `%2A`), which servers decode identically. `url::Url::set_path` also normalizes dot segments in `__metrics_path__` (for example `/x/../y` becomes `/y`), whereas Go preserves them.
- `scrape::TargetRouter` is the `DiscoverySink` that connects `DiscoveryManager` to one `ScrapeManager` per job, mirroring Go [`scrape.Manager.reload`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/manager.go#L283-L317) and [`scrapePool.Sync`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L436-L478). Each job is registered with `add_job(TargetPopulateConfig, relabel_configs, ScrapeControl)`, keyed by `TargetPopulateConfig::job_name`. On every update, each registered job present in the update runs `targets_from_group` over all of its groups, drops duplicate targets, and replaces its target set with `ScrapeControl::update_targets`, so a job present with no groups receives an empty set. `DiscoveryManager` lists every job that has a provider in every update, even with no groups; a registered job left out of an update is not touched. Jobs that were never registered are ignored, like Go's `invalid config id` case. `add_job` does not validate `relabel_configs`; callers run `RelabelConfig::validate` first, as Prometheus does at config load. Per-target failures go to `TargetObserver::on_target_error` and refresh failures to `TargetObserver::on_refresh_error`, replacing Go's `Creating target failed` log line and `target_sync_failed_total` counter; the default observer `()` discards both, and `&O`, `Box<O>`, and `Arc<O>` forward to `O`, so a caller can keep its observer and hand the router a borrow or a shared handle. `on_targets` returns `ControlFlow::Break` once every registered job's `ScrapeManager` loop has exited, so `DiscoveryManager::run` returns after the scrape side has shut down. That is checked only when an update arrives, and `DiscoveryManager` sends one only after a successful refresh, so when discovery stops refreshing or keeps failing `run` does not return after the scrape loops exit. Callers therefore run discovery and the scrape managers under `tokio::select!` rather than waiting for both. `ScrapeControl::update_targets` queues on an unbounded channel without waiting for the `ScrapeManager` to read it, so `TargetRouter` does not pass `DiscoveryManager`'s backpressure on: a manager that lags, or has not started reading yet, queues one full target set per update and applies each in turn. The router is `Send` and `Sync` when its observer is, and `ScrapeControl` is `Send`, so a coordinator task can run discovery for `ScrapeManager`s on per-core `!Send` `LocalSet` workers. Callers that need different routing, such as sharding one job's targets across workers, implement `DiscoverySink` themselves on top of `targets_from_group`.
  - Deliberate differences from Go in `TargetRouter`: duplicates are detected on the `ScrapeTarget`'s URL and public labels, while Go [`Target.hash`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/target.go#L159-L166) also hashes `__`-prefixed labels; targets that differ only there scrape identically here, because `ScrapeTarget` carries no per-target overrides yet. Targets reach `update_targets` sorted by URL, then labels, where Go keeps them in an unordered map.
- `Scraper` (crate root) is the config-driven default. `Scraper::from_config(&config::Config)` takes a config from `config::load` or `config::load_file`, reads every job including `scrape_config_files` through `Config::get_scrape_configs`, and builds one `ScrapeManager` per job from `to_runtime_scrape_config`, all sharing one `reqwest::Client` from `HttpClientConfig::default().build_client()`, a `TargetRouter` fed with each job's `to_target_populate_config` and `relabel_configs`, and a `DiscoveryManager` whose providers follow Go [`Manager.registerProviders`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager.go#L526-L574): equal `dns_sd_configs` or `kubernetes_sd_configs` across jobs share one provider, providers are named `<mechanism>/<n>` in creation order across jobs, a job's `static_configs` form one provider after its other mechanisms with group sources `"0"`, `"1"`, and so on ([`readConfigs`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/registry.go#L162-L197)), and a job without discovery gets an empty static provider. `static_configs` are reported once, `dns_sd_configs` are polled at their `refresh_interval`, and `kubernetes_sd_configs` with `role: pod` are polled every 30s. `run_raw` and `run_arrow` drive discovery and every scrape loop on the calling task without `tokio::spawn`, return once every job has stopped through `ShutdownHandle::shutdown` or `ControlFlow::Break` from the sink, and then drop the discovery future, which `DiscoveryManager::run` allows. A job with no targets never calls the sink, so stopping the whole scraper from a sink takes `ShutdownHandle::shutdown`. `with_observer` passes a `TargetObserver` to the router.
  - Deliberate differences from Go in `Scraper`: `from_config` fails with `ScraperBuildError::UnsupportedDiscovery` for any other mechanism or Kubernetes role, and with `ScraperBuildError::UnsupportedHttpClientConfig` for a job whose `http_client_config` is not the default, because `ReqwestFetcher` does not apply it yet ([#75](https://github.com/prometheus/scrape.rs/pull/75)); Prometheus accepts both, but running such a job without its targets or credentials would fail silently. A provider that cannot be built, such as a `kubernetes_sd_configs` entry with `role: pod` and `kubeconfig_file`, which `KubernetesPodDiscovery` rejects, fails `from_config` with `ScraperBuildError::Discovery` naming the first job that uses it, where Go logs the error and continues without that provider ([`registerProviders`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager.go#L546-L550)). Likewise, a job whose `ScrapeManager` cannot be built fails `from_config` with `ScraperBuildError::Scrape`, for example a `scrape_interval` over 365 days or a `job_name` that is only whitespace, which `ScrapeManager::new` rejects, and a shared HTTP client that cannot be built fails it with `ScraperBuildError::HttpClient`. Go accepts those configs and logs the error and skips the job's scrape pool ([`Manager.reload`](https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/manager.go#L294-L299)). Provider numbers across jobs follow `get_scrape_configs` order, where Go walks the jobs in map order ([`ApplyConfig`](https://github.com/prometheus/prometheus/blob/v0.315.1/discovery/manager.go#L239-L241)), so Go's numbers can change between runs. Equal `static_configs` are not shared across jobs, which only changes provider numbering. Kubernetes discovery polls instead of watching ([#78](https://github.com/prometheus/scrape.rs/issues/78)). Settings `to_runtime_scrape_config` does not carry, such as limits, `honor_labels`, and `metric_relabel_configs`, are not applied. Reloading means building a new `Scraper`.

## Testing and verification

### Test corpus from `prometheus/prometheus` and `prometheus/common`

We will test against fixtures from the upstream Go implementations:
- [`prometheus/prometheus/model/textparse`](https://github.com/prometheus/prometheus/tree/main/model/textparse) test cases covering Prometheus text, OpenMetrics 1.0, OpenMetrics 2.0, protobuf, custom-bucket native histograms, UTF-8 names, exemplars, start timestamps, and malformed input errors.
- [`prometheus/common/expfmt`](https://github.com/prometheus/common/tree/main/expfmt) testdata files and parser edge cases from `text_parse_test.go`, `decode_test.go`, and `encode_test.go`.
- To keep fixtures in sync with upstream without requiring a Go toolchain for normal `cargo test` runs, `tests/go-harness/go.mod` pins `github.com/prometheus/prometheus` and `github.com/prometheus/common` (updated via Renovate/Dependabot). A `go generate` sync tool in `tests/go-harness` resolves the module directories from the Go module cache (`go list -m -f '{{.Dir}}'`), copies `expfmt/testdata/*`, and extracts table-driven test cases from `model/textparse/*_test.go` and `expfmt/*_test.go` into checked-in `testdata/` fixtures. CI runs `go generate` and verifies `git diff --exit-code` so dependency bumps keep checked-in fixtures up to date.

### Differential testing with Go `prometheus/common/expfmt` encoders

A Go test harness under `tests/go-harness/` will verify wire compatibility against the reference Go implementation:
- The harness calls Go's [`prometheus/common/expfmt`](https://github.com/prometheus/common/tree/main/expfmt) encoders in [`text_create.go`](https://github.com/prometheus/common/blob/main/expfmt/text_create.go), [`openmetrics_create.go`](https://github.com/prometheus/common/blob/main/expfmt/openmetrics_create.go), [`openmetrics_2_0_create.go`](https://github.com/prometheus/common/blob/main/expfmt/openmetrics_2_0_create.go), and [`encode.go`](https://github.com/prometheus/common/blob/main/expfmt/encode.go) to serialize canonical `MetricFamily` inputs across all `Format` and `EscapingScheme` combinations (`AllowUTF8`, `EscapeUnderscores`, `EscapeDots`, `EscapeValues`).
- Rust tests decode the Go-generated bytes through both `dto::decode_to_metric_families` and `arrow::ArrowDecoder` and assert semantic equivalence with the input `MetricFamily` messages.
- Differential tests also run Go's `model/textparse` parsers (`NewPromParser`, `NewOpenMetricsParser`, `NewOpenMetrics2Parser`, `NewProtobufParser`) and Rust's Layer 0 `Parser` side by side on identical inputs.

### OTAP compatibility verification against `open-telemetry/otel-arrow#3277`

To verify that `ArrowDecoder` meets the [`open-telemetry/otel-arrow#3277`](https://github.com/open-telemetry/otel-arrow/issues/3277) data model and runtime constraints before the receiver itself lands, integration tests pull [`otel-arrow-dfe-pdata`](https://github.com/open-telemetry/otel-arrow/blob/main/rust/otap-dataflow/crates/pdata/Cargo.toml) with `features = ["testing"]` as a `dev-dependency`:
- Inserting every `RecordBatch` produced by `ArrowDecoder` into [`OtapArrowRecords::Metrics`](https://github.com/open-telemetry/otel-arrow/blob/main/rust/otap-dataflow/crates/pdata/src/otap.rs#L40-L55) via `set(payload_type, batch)` validates column names, data types, dictionary encodings, and nullability rules against the OTAP schema specification.
- The same checks cover protobuf input, including the `ExpHistogramDataPoints` (14), `ExpHistogramDpAttrs` (18), `ExpHistogramDpExemplars` (21), and `ExpHistogramDpExemplarAttrs` (24) tables that native histograms fill, and Go's protobuf fixtures from `model/textparse` and `expfmt`.
- Every input of Go's OpenMetrics 2.0 parser tests decodes, streams, and goes stale into valid OTAP, except the one Go rejects, and every input of its error tests fails the scrape for Go's reason. An OpenMetrics 2.0 payload with every metric type, native histograms with labels, exemplars, and `st@`, and a family mixing classic and native histograms translates to the same OTLP as the same data in protobuf.
- Running [`encode_transport_optimized()`](https://github.com/open-telemetry/otel-arrow/blob/main/rust/otap-dataflow/crates/pdata/src/otap.rs#L112-L146) followed by `decode_transport_optimized_ids()` verifies relational `id` and `parent_id` invariants across metrics, attributes, data points, and exemplars.
- Calling [`otap_to_otlp`](https://github.com/open-telemetry/otel-arrow/blob/main/rust/otap-dataflow/crates/pdata/src/testing/round_trip.rs#L65-L83) and [`assert_equivalent`](https://github.com/open-telemetry/otel-arrow/tree/main/rust/otap-dataflow/crates/pdata/src/testing/equiv) transcodes the decoded `OtapArrowRecords` into OTLP `MetricsData` and checks Prometheus-to-OTLP translation semantics.
- Driving `ArrowDecoder` inside a single-threaded `tokio::task::LocalSet` across repeated scrapes asserts `!Send` compatibility and verifies via [`retained_memory_bytes()`](https://github.com/open-telemetry/otel-arrow/blob/main/rust/otap-dataflow/crates/pdata/src/otap.rs#L92-L100) and `dhat` that memory stays bounded after warmup.

## Implementation plan

### Phase 1: Workspace layout, format negotiation, proto DTOs, and test fixtures
- Set up the Cargo workspace with `arrow` and optional `dto` feature flags, plus `tests/go-harness`.
- Implement `Format`, `FormatType`, `EscapingScheme`, and `Content-Type` / `Accept` header parsing matching [`prometheus/common/expfmt/expfmt.go`](https://github.com/prometheus/common/blob/main/expfmt/expfmt.go).
- Implement scraper-side negotiation: `ScrapeProtocol`, `accept_header`, and `resolve_scrape_format` with `fallback_scrape_protocol` resolution, OpenMetrics 2.0 gating, and Prometheus-compatible warnings.
- Compile the proto3 [`prompb/io/prometheus/client/metrics.proto`](https://github.com/prometheus/prometheus/blob/main/prompb/io/prometheus/client/metrics.proto) schema ([`buf.build/prometheus/prometheus`](https://buf.build/prometheus/prometheus/docs/main%3Aio.prometheus.client)) with `prost-build` for the `dto` module.
- Add the `go generate` fixture sync tool in `tests/go-harness` and generate initial `testdata/` fixtures from [`prometheus/prometheus/model/textparse`](https://github.com/prometheus/prometheus/tree/main/model/textparse) and [`prometheus/common/expfmt`](https://github.com/prometheus/common/tree/main/expfmt), verified in CI with `git diff --exit-code`.

### Phase 2: Prometheus Text 0.0.4 and OpenMetrics 1.0 across Layer 0, Layer 1, and Layer 2
- Add `specs/expfmt/openmetrics_1_0.abnf` from the [OpenMetrics 1.0 specification](https://github.com/prometheus/OpenMetrics/blob/main/specification/OpenMetrics.md#abnf).
- Implement Layer 0 `Parser` for Prometheus Text 0.0.4 and OpenMetrics 1.0, including UTF-8 quoting and unescaping, exemplars, `_created` timestamps, `# UNIT`, and `# EOF` validation.
- Implement Layer 1 `arrow::ArrowDecoder` targeting [`open-telemetry/otel-arrow#3277`](https://github.com/open-telemetry/otel-arrow/issues/3277), assembling classic histograms, summaries, counters, gauges, untyped, info, and stateset metrics into OTAP Arrow `RecordBatch` tables.
- Implement Layer 2 `dto::decode_to_metric_families` and `dto::arrow_to_metric_families` on top of `ArrowDecoder`.
- Wire up the Go `prometheus/common/expfmt` encoder harness and [`otel-arrow-dfe-pdata`](https://github.com/open-telemetry/otel-arrow/blob/main/rust/otap-dataflow/crates/pdata/Cargo.toml) validation in CI for round-trip differential and OTAP schema testing across Prometheus Text and OpenMetrics 1.0.

### Phase 3: OpenMetrics 2.0 and Prometheus protobuf decoding
- Implement Layer 0, Layer 1, and Layer 2 support for OpenMetrics 2.0 matching [`openmetrics2parse.go`](https://github.com/prometheus/prometheus/blob/main/model/textparse/openmetrics2parse.go) (native histograms in text format, `st@` start timestamps, composite values) and add `specs/expfmt/openmetrics_2_0.abnf`.
  - Status: Layer 0 and Layer 1 decode OpenMetrics 2.0, including native histograms, as described in [OpenMetrics 2.0 input](#openmetrics-20-input). Layer 2 is still to do.
- Implement delimited protobuf decoding (`FmtProtoDelim`), including native sparse histograms, start timestamps, and exemplars, matching [`protobufparse.go`](https://github.com/prometheus/prometheus/blob/main/model/textparse/protobufparse.go).
  - Status: Layer 0 and Layer 1 decode delimited protobuf, including native histograms as described in [Protobuf input and native histograms](#protobuf-input-and-native-histograms). Layer 2 and the Go encoder harness are still to do.
- Histograms are only returned as native histograms, converting explicit-bucket histograms to NHCB (#37). Classic `_bucket`, `_sum`, and `_count` histogram series are left out on purpose; we can add classic support later if users need it ([discussion](https://github.com/prometheus/scrape.rs/pull/25#discussion_r4476081239)).
- Out of scope: `FmtProtoText` and `FmtProtoCompact`, because Prometheus only scrapes `encoding=delimited` ([config.go#L584](https://github.com/prometheus/prometheus/blob/v0.315.1/config/config.go#L584)).
- Extend the Go `expfmt` encoder harness to cover `FmtOpenMetrics_2_0_0` and `FmtProtoDelim`.

### Phase 4: Relabeling hooks, pooling, benchmarks, fuzzing, and initial release
- Add Stage 1 family `__name__` filter pushdown and Stage 2 dictionary-vectorized `honor_labels` and attribute relabeling on `ArrowDecoder` interners, plus dictionary/buffer reuse across scrapes.
- Add `cargo-fuzz` targets comparing Rust decoding against Go `expfmt` and `textparse`.
- Add `criterion` benchmarks measuring throughput in MB/s and allocations per sample across Layer 0 `Parser`, Layer 1 `ArrowDecoder`, and Layer 2 `dto`.
- Publish the `0.1.0` crate release and integrate with `open-telemetry/otel-arrow`.
