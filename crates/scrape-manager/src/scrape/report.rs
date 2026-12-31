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

//! `up` and the other `scrape_*` series Prometheus writes after every scrape.

use prometheus_expfmt::arrow::{
    ArrowDecoder, DecodeError, DecodeOptions, GaugePoint, OtapMetricRecords,
};

use crate::scrape::ScrapeReport;

/// Builds the series Go's [`scrapeLoop.report`] writes after every scrape, also after a failed
/// one: `up`, `scrape_duration_seconds`, `scrape_samples_scraped` and
/// `scrape_samples_post_metric_relabeling`.
///
/// Call it from [`ArrowScrapeSink::on_scrape_complete`], after the chunks of a failed scrape are
/// rolled back, so `up == 0` is kept. Like the chunks of
/// [`ArrowScrapeSink::on_batch`], the points do not carry the target's labels, and
/// `metric_relabel_configs` do not apply to them.
///
/// Keep one builder per sink. It reuses its buffers and holds nothing per target.
///
/// [`scrapeLoop.report`]: https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape.go#L2297
/// [`ArrowScrapeSink::on_scrape_complete`]: crate::scrape::ArrowScrapeSink::on_scrape_complete
/// [`ArrowScrapeSink::on_batch`]: crate::scrape::ArrowScrapeSink::on_batch
#[derive(Debug)]
pub struct ReportSeriesBuilder {
    encoder: ArrowDecoder,
    options: DecodeOptions,
}

impl ReportSeriesBuilder {
    /// Creates a builder that names metrics by the policies in `options`, usually
    /// [`ScrapeConfig::decode_options`](crate::scrape::ScrapeConfig::decode_options).
    #[must_use]
    pub fn new(options: DecodeOptions) -> Self {
        Self {
            encoder: ArrowDecoder::with_capacity(SERIES_COUNT, SERIES_COUNT, 0),
            options,
        }
    }

    /// Returns the series for `report` as one batch, at the time the scrape started.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if the scrape timestamp overflows `i64` nanoseconds.
    pub fn build(&mut self, report: &ScrapeReport) -> Result<OtapMetricRecords, DecodeError> {
        let options = self.options.with_timestamp_ms(report.scrape_timestamp_ms);
        self.encoder
            .build_gauges(&report_gauges(report_values(report)), &options)
    }
}

const SERIES_COUNT: usize = 4;

/// The series of Go's `report` with `values`, in the order Go appends them.
fn report_gauges(values: [f64; SERIES_COUNT]) -> [GaugePoint<'static>; SERIES_COUNT] {
    let [up, duration, samples, post_relabeling] = values;
    let gauge = |name, help, unit, value| GaugePoint {
        name,
        help,
        unit,
        value,
    };
    [
        gauge(
            "up",
            "Health of the scrape target. 1 means the target is healthy, 0 if the scrape failed.",
            "targets",
            up,
        ),
        gauge(
            "scrape_duration_seconds",
            "Duration of the last scrape in seconds.",
            "seconds",
            duration,
        ),
        gauge(
            "scrape_samples_scraped",
            "Number of samples last scraped.",
            "samples",
            samples,
        ),
        gauge(
            "scrape_samples_post_metric_relabeling",
            "Number of samples remaining after metric relabeling was applied.",
            "samples",
            post_relabeling,
        ),
    ]
}

fn report_values(report: &ScrapeReport) -> [f64; SERIES_COUNT] {
    [
        f64::from(u8::from(report.up)),
        report.duration.as_secs_f64(),
        report.samples_scraped as f64,
        report.samples_post_metric_relabeling as f64,
    ]
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn report() -> ScrapeReport {
        ScrapeReport {
            up: true,
            scrape_timestamp_ms: 1_700_000_000_000,
            duration: Duration::from_millis(250),
            wire_bytes: 10,
            uncompressed_bytes: 20,
            data_points_decoded: 3,
            samples_scraped: 7,
            samples_post_metric_relabeling: 5,
            batches_emitted: 1,
            error: None,
        }
    }

    fn values(report: &ScrapeReport) -> Vec<(&'static str, f64)> {
        report_gauges(report_values(report))
            .iter()
            .map(|gauge| (gauge.name, gauge.value))
            .collect()
    }

    #[test]
    fn report_series_follow_go_for_succeeded_and_failed_scrapes() {
        assert_eq!(
            values(&report()),
            [
                ("up", 1.0),
                ("scrape_duration_seconds", 0.25),
                ("scrape_samples_scraped", 7.0),
                ("scrape_samples_post_metric_relabeling", 5.0),
            ]
        );
        let failed = ScrapeReport {
            up: false,
            samples_scraped: 2,
            samples_post_metric_relabeling: 2,
            error: Some("parse error".to_owned()),
            ..report()
        };
        assert_eq!(
            values(&failed),
            [
                ("up", 0.0),
                ("scrape_duration_seconds", 0.25),
                ("scrape_samples_scraped", 2.0),
                ("scrape_samples_post_metric_relabeling", 2.0),
            ]
        );
    }

    #[test]
    fn build_uses_the_scrape_start_and_no_state_of_the_last_report() {
        let mut builder = ReportSeriesBuilder::new(DecodeOptions::new());
        let first = builder.build(&report()).unwrap();
        assert_eq!((first.num_metrics(), first.num_data_points()), (4, 4));

        let later = ScrapeReport {
            scrape_timestamp_ms: 1_700_000_015_000,
            ..report()
        };
        assert_ne!(builder.build(&later).unwrap(), first);
        assert_eq!(builder.build(&report()).unwrap(), first);
    }
}
