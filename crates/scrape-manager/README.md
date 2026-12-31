# prometheus-scrape-manager

Prometheus target scrape pool management (`scrape`), HTTP/TLS client configuration (`http_config`), and service discovery (`discovery`) in Rust, built on [`prometheus-expfmt`](../expfmt) and [`prometheus-relabel`](../relabel).

## Quick start

`Scraper` runs service discovery and every scrape job of a Prometheus configuration as one future, without spawning tasks:

```rust
use prometheus_scrape_manager::{Scraper, config};

let config = config::load_file("prometheus.yml", false, false)?;
let scraper = Scraper::from_config(&config)?;
let shutdown = scraper.shutdown_handle(); // call shutdown.shutdown() to stop
scraper.run_arrow(&sink).await;           // or run_raw
```

It supports `static_configs`, `dns_sd_configs`, and `kubernetes_sd_configs` with `role: pod`, and fails to build on any other mechanism. Each job scrapes with its own HTTP client settings (authentication, TLS, proxy), and settings that are not supported yet, such as `oauth2`, fail to build. To lay the pieces out yourself, for example discovery on a coordinator thread and scrape managers on per-core workers, connect `discovery::DiscoveryManager` to one `scrape::ScrapeManager` per job with `scrape::TargetRouter`.

## Scrape scheduling modes

`scrape::ScrapeManager` supports two scheduling strategies configured via `SchedulingMode`:

- `SchedulingMode::Concurrent` schedules every target on its own deterministic 64-bit FNV-1a phase offset modulo `scrape_interval`, anchored to wall-clock multiples of `scrape_interval`, inside a single min-heap. Up to `max_in_flight` HTTP requests wait for response headers in parallel while holding zero payload memory. Only after an HTTP `200 OK` header arrives does the fetcher lease one of `max_buffered_bodies` reusable `Vec<u8>` buffers from `BodyBufferPool`, and decoding leases one of `max_decoders` reusable `ArrowDecoder` instances from `DecoderPool`.
- `SchedulingMode::Sequential` scrapes one target at a time using a single reusable body buffer and a single decoder, either on a job-wide tick via `SequentialSchedule::CycleTick` or across the same wall-clock-anchored per-target FNV-1a phase offsets via `SequentialSchedule::Jittered`.

The scrape loop drives concurrent futures with `FuturesUnordered` rather than `tokio::spawn`, so thread-per-core `!Send` `LocalSet` runtimes can pass non-`Send` sinks directly.

## TLS and crypto providers

`prometheus-scrape-manager` enables `reqwest`'s `rustls-no-provider` feature unconditionally and gates `reqwest`'s default `aws-lc-rs` provider behind the `rustls-aws-lc-rs` feature (enabled by default alongside `arrow`). Consumers that select their own `rustls` crypto provider (such as `ring`, `openssl`, or `symcrypt`) can disable default features:

```toml
prometheus-scrape-manager = { git = "https://github.com/prometheus/scrape.rs", default-features = false, features = ["arrow"] }
```

When `rustls-aws-lc-rs` is disabled, install a process-wide `rustls::crypto::CryptoProvider` before any `reqwest::Client` is built. That includes `HttpClientConfig::build_client`, `HttpClientConfig::client_builder().build()`, `ReqwestFetcher::new`, `ScrapeManager::with_reqwest`, `Scraper::from_config` (for a config with at least one scrape job), and `KubernetesPodDiscovery` (for in-cluster discovery, the client is built on the first `refresh()`).

Part of the [`prometheus/scrape.rs`](https://github.com/prometheus/scrape.rs) workspace.

## Self-monitoring metrics

The optional `metrics` feature registers Prometheus's own scrape and service discovery metrics, such as `prometheus_target_interval_length_histogram_seconds` and `prometheus_sd_discovered_targets`, on a [`prometheus-client`](https://github.com/prometheus/client_rust) registry. Histograms carry native buckets, which the registry exposes through `prometheus-client`'s `prometheus_protobuf` encoder. See [Self-monitoring metrics](../../specs/SPEC.md#self-monitoring-metrics) for the full list and how it differs from Prometheus.

```rust,ignore
let mut registry = prometheus_client::registry::Registry::default();
let scrape_metrics = ScrapeMetrics::register(&mut registry);
let sd_metrics = DiscoveryMetrics::register(&mut registry);

let scraper = Scraper::from_config(&config)?.with_metrics(&scrape_metrics, &sd_metrics);
// Or attach them piece by piece:
let scrape = ScrapeManager::with_reqwest(scrape_config)?.with_metrics(&scrape_metrics);
let router = TargetRouter::new().with_metrics(&scrape_metrics);
let discovery = DiscoveryManager::new().with_metrics(&sd_metrics, "scrape");
```

Series stay registered after their manager is dropped. When a config reload drops a job, call `ScrapeMetrics::remove_job` and `DiscoveryMetrics::remove_config` for it.
