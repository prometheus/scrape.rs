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

//! OTAP gauge points that do not come from an exposition, such as `up`.

use super::*;

/// One gauge without labels for [`ArrowDecoder::build_gauges`].
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GaugePoint<'a> {
    /// Metric name.
    pub name: &'a str,
    /// Help text.
    pub help: &'a str,
    /// Unit.
    pub unit: &'a str,
    /// Value, or [`STALE_NAN`] for a stale marker.
    pub value: f64,
}

impl ArrowDecoder {
    /// Builds the OTAP batch that [`ArrowDecoder::decode`] returns for an exposition with one
    /// family per item of `gauges`, at `opts.timestamp_ms`. Reuses the decoder's scratch buffers.
    ///
    /// # Errors
    ///
    /// Returns [`DecodeError`] if `opts.timestamp_ms` overflows `i64` nanoseconds or there are more
    /// than 65,536 gauges (OTAP's `u16` `UnivariateMetrics.id` limit).
    pub fn build_gauges(
        &mut self,
        gauges: &[GaugePoint<'_>],
        opts: &DecodeOptions,
    ) -> Result<OtapMetricRecords, DecodeError> {
        self.reset_scrape();
        let ts_ns = opts.timestamp_ms.map(ms_to_ns).transpose()?;
        for (dp_index, gauge) in gauges.iter().enumerate() {
            let family = &mut self.current_family;
            family.start_new(gauge.name.as_bytes(), gauge.name.as_bytes());
            family.metric_type = MetricType::Gauge;
            family.help.extend_from_slice(gauge.help.as_bytes());
            family.has_help = true;
            family.unit.extend_from_slice(gauge.unit.as_bytes());
            family.has_unit = true;
            let parent_id = family.emit_into_batch(&mut self.metrics, opts)?;
            if is_stale_nan(gauge.value) {
                self.num_dp.base.push_with_flags(
                    parent_id,
                    None,
                    ts_ns,
                    DATA_POINT_FLAG_NO_RECORDED_VALUE,
                );
                self.num_dp.values.push_null(dp_index);
            } else {
                self.num_dp.base.push(parent_id, None, ts_ns);
                self.num_dp.values.push_value(gauge.value);
            }
        }
        self.finish_batches(ts_ns.is_some())
    }
}

#[cfg(all(test, feature = "dto"))]
mod tests {
    use super::super::tests_proto::{encode, family, gauge};
    use super::*;
    use crate::dto;

    const GAUGES: [GaugePoint<'static>; 3] = [
        GaugePoint {
            name: "up",
            help: "Health.",
            unit: "targets",
            value: 1.0,
        },
        GaugePoint {
            name: "gone",
            help: "Stale.",
            unit: "series",
            value: STALE_NAN,
        },
        GaugePoint {
            name: "scrape_duration_seconds",
            help: "Duration.",
            unit: "seconds",
            value: 0.25,
        },
    ];

    #[test]
    fn build_gauges_matches_decoding_the_same_families() {
        let input = encode(&GAUGES.map(|g| dto::MetricFamily {
            unit: g.unit.to_owned(),
            ..family(
                g.name,
                g.help,
                dto::MetricType::Gauge,
                vec![gauge(&[], g.value)],
            )
        }));
        let mut decoder = ArrowDecoder::new();
        let base = DecodeOptions::new();
        for opts in [
            base,
            base.with_timestamp_ms(1_000),
            base.with_timestamp_ms(1_000)
                .with_unit_suffix_policy(UnitSuffixPolicy::Strip),
        ] {
            let want = decoder.decode(&input, &Format::PROTO_DELIM, &opts).unwrap();
            assert_eq!(want.num_data_points(), 3);
            assert_eq!(decoder.build_gauges(&GAUGES, &opts).unwrap(), want);
        }
    }

    #[test]
    fn build_gauges_rejects_a_timestamp_that_overflows_nanoseconds() {
        let opts = DecodeOptions::new().with_timestamp_ms(i64::MAX);
        assert!(matches!(
            ArrowDecoder::new().build_gauges(&GAUGES, &opts),
            Err(DecodeError::TimestampOverflow { .. })
        ));
    }
}
