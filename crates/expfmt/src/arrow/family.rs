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

//! Contiguous metric-family state machine and multi-line histogram/summary assembly buffers.

use std::hash::{BuildHasher, Hasher};

use ahash::RandomState;

use crate::parse::MetricType;

use super::columns::{HistogramDpTable, MetricTable, SummaryDpTable, f64_to_u64_count};
use super::intern::{StringInterner, is_placeholder_hasher};
use super::options::{
    CounterSuffixPolicy, DecodeError, DecodeOptions, UnitSuffixPolicy, UntypedPolicy,
};
use super::schema::{
    OTAP_METRIC_TYPE_EXP_HISTOGRAM, OTAP_METRIC_TYPE_GAUGE, OTAP_METRIC_TYPE_HISTOGRAM,
    OTAP_METRIC_TYPE_SUM, OTAP_METRIC_TYPE_SUMMARY, has_aggregation_temporality,
};
use super::staleness::{DATA_POINT_FLAG_NO_RECORDED_VALUE, DpKind, StalenessTracker};

/// Role of a series line within the active [`CurrentFamily`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SeriesRole {
    Scalar,
    HistogramBucket,
    HistogramSum,
    HistogramCount,
    SummaryQuantile,
    SummarySum,
    SummaryCount,
}

/// Active contiguous metric-family cursor.
///
/// Tracking only the current contiguous family avoids maintaining a whole-scrape metric-name hash
/// table, lets `UnivariateMetrics` names, descriptions, and units append straight into Arrow
/// `(offsets, values)` buffers on first sample emission, and preserves active family metadata
/// across chunk flushes.
#[derive(Default)]
pub(super) struct CurrentFamily {
    pub(super) active: bool,
    pub(super) raw_name: Vec<u8>,
    pub(super) unescaped_name: Vec<u8>,
    pub(super) metric_type: MetricType,
    pub(super) has_type: bool,
    pub(super) has_help: bool,
    pub(super) has_unit: bool,
    pub(super) has_samples: bool,
    pub(super) saw_total_suffix: bool,
    pub(super) help: Vec<u8>,
    pub(super) unit: Vec<u8>,
    pub(super) batch_id: Option<u16>,
    /// Row of the family's exponential histogram points in the current batch. A histogram
    /// family can mix exponential histograms with custom-bucket (protobuf) or classic
    /// (OpenMetrics 2.0) ones, which OTAP stores as two metric rows with the same name and
    /// metadata.
    pub(super) exp_batch_id: Option<u16>,
    pub(super) tracker_family_idx: Option<u32>,
}

impl CurrentFamily {
    pub(super) fn with_capacity(name_cap: usize, help_cap: usize) -> Self {
        Self {
            raw_name: Vec::with_capacity(name_cap),
            unescaped_name: Vec::with_capacity(name_cap),
            help: Vec::with_capacity(help_cap),
            unit: Vec::with_capacity(16),
            ..Self::default()
        }
    }

    pub(super) fn clear(&mut self) {
        self.active = false;
        self.raw_name.clear();
        self.unescaped_name.clear();
        self.metric_type = MetricType::Unknown;
        self.has_type = false;
        self.has_help = false;
        self.has_unit = false;
        self.has_samples = false;
        self.saw_total_suffix = false;
        self.help.clear();
        self.unit.clear();
        self.batch_id = None;
        self.exp_batch_id = None;
        self.tracker_family_idx = None;
    }

    pub(super) fn retained_memory_bytes(&self) -> usize {
        self.raw_name.capacity()
            + self.unescaped_name.capacity()
            + self.help.capacity()
            + self.unit.capacity()
    }

    #[cold]
    pub(super) fn name_string(&self) -> String {
        String::from_utf8_lossy(&self.unescaped_name).into_owned()
    }

    pub(super) fn start_new(&mut self, raw_name: &[u8], unescaped: &[u8]) {
        self.active = true;
        self.raw_name.clear();
        self.raw_name.extend_from_slice(raw_name);
        self.unescaped_name.clear();
        self.unescaped_name.extend_from_slice(unescaped);
        self.metric_type = MetricType::Unknown;
        self.has_type = false;
        self.has_help = false;
        self.has_unit = false;
        self.has_samples = false;
        self.saw_total_suffix = unescaped.len() > 6 && unescaped.ends_with(b"_total");
        self.help.clear();
        self.unit.clear();
        self.batch_id = None;
        self.exp_batch_id = None;
        self.tracker_family_idx = None;
    }

    #[inline]
    pub(super) fn classify_series(&mut self, series_name: &[u8]) -> Option<SeriesRole> {
        if !self.active {
            return None;
        }
        let fam = self.unescaped_name.as_slice();
        match self.metric_type {
            MetricType::Histogram => {
                series_name
                    .strip_prefix(fam)
                    .and_then(|suffix| match suffix {
                        b"_bucket" => Some(SeriesRole::HistogramBucket),
                        b"_sum" => Some(SeriesRole::HistogramSum),
                        b"_count" => Some(SeriesRole::HistogramCount),
                        _ => None,
                    })
            }
            MetricType::GaugeHistogram => {
                series_name
                    .strip_prefix(fam)
                    .and_then(|suffix| match suffix {
                        b"_bucket" => Some(SeriesRole::HistogramBucket),
                        b"_gsum" | b"_sum" => Some(SeriesRole::HistogramSum),
                        b"_gcount" | b"_count" => Some(SeriesRole::HistogramCount),
                        _ => None,
                    })
            }
            MetricType::Summary => {
                if series_name == fam {
                    return Some(SeriesRole::SummaryQuantile);
                }
                series_name
                    .strip_prefix(fam)
                    .and_then(|suffix| match suffix {
                        b"_sum" => Some(SeriesRole::SummarySum),
                        b"_count" => Some(SeriesRole::SummaryCount),
                        _ => None,
                    })
            }
            MetricType::Counter => {
                if series_name == fam {
                    if !self.has_samples
                        && series_name.len() > 6
                        && series_name.ends_with(b"_total")
                    {
                        self.saw_total_suffix = true;
                    }
                    return Some(SeriesRole::Scalar);
                }
                if series_name.strip_prefix(fam) == Some(b"_total") {
                    if !self.has_samples {
                        self.saw_total_suffix = true;
                    }
                    return Some(SeriesRole::Scalar);
                }
                None
            }
            MetricType::Info => (series_name == fam
                || series_name.strip_prefix(fam) == Some(b"_info"))
            .then_some(SeriesRole::Scalar),
            MetricType::Gauge | MetricType::Stateset | MetricType::Unknown => {
                (series_name == fam).then_some(SeriesRole::Scalar)
            }
        }
    }

    /// Returns the canonical family key `(name, metric_type, saw_total_suffix)` where an explicit
    /// `MetricType::Counter` family whose header name ends with `_total` has that single trailing
    /// `_total` stripped into `saw_total_suffix = true`.
    #[inline]
    pub(super) fn canonical_key(&self) -> (&[u8], MetricType, bool) {
        let raw = self.unescaped_name.as_slice();
        if self.metric_type == MetricType::Counter && raw.len() > 6 && raw.ends_with(b"_total") {
            (&raw[..raw.len() - 6], MetricType::Counter, true)
        } else {
            (raw, self.metric_type, self.saw_total_suffix)
        }
    }

    #[inline]
    pub(super) fn emit_into_batch(
        &mut self,
        metrics: &mut MetricTable,
        opts: &DecodeOptions,
    ) -> Result<u16, DecodeError> {
        if let Some(id) = self.batch_id {
            return Ok(id);
        }
        let id = self.emit_row(metrics, opts, false)?;
        self.batch_id = Some(id);
        Ok(id)
    }

    /// Same as [`CurrentFamily::emit_into_batch`] for the row of exponential histogram points.
    #[inline]
    pub(super) fn emit_exp_histogram_into_batch(
        &mut self,
        metrics: &mut MetricTable,
        opts: &DecodeOptions,
    ) -> Result<u16, DecodeError> {
        if let Some(id) = self.exp_batch_id {
            return Ok(id);
        }
        let id = self.emit_row(metrics, opts, true)?;
        self.exp_batch_id = Some(id);
        Ok(id)
    }

    fn emit_row(
        &mut self,
        metrics: &mut MetricTable,
        opts: &DecodeOptions,
        exp_histogram: bool,
    ) -> Result<u16, DecodeError> {
        let (fam_name, metric_type, saw_total_suffix) = self.canonical_key();
        let id = emit_family_row(
            fam_name,
            metric_type,
            saw_total_suffix,
            self.has_help,
            &self.help,
            self.has_unit,
            &self.unit,
            exp_histogram,
            metrics,
            opts,
        )?;
        self.has_samples = true;
        Ok(id)
    }
}

/// Appends a `UnivariateMetrics` row and its `MetricAttrs` (`prometheus.type`) entry to `metrics`
/// for the given family metadata and translation options, returning its `u16` metric ID.
///
/// `exp_histogram` sets the OTAP type to `ExpHistogram`, for the exponential native histograms
/// of a histogram family.
#[inline]
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_family_row(
    fam_name: &[u8],
    metric_type: MetricType,
    saw_total_suffix: bool,
    has_help: bool,
    help: &[u8],
    has_unit: bool,
    unit: &[u8],
    exp_histogram: bool,
    metrics: &mut MetricTable,
    opts: &DecodeOptions,
) -> Result<u16, DecodeError> {
    let m_idx = metrics.len();
    let id = u16::try_from(m_idx).map_err(|_| DecodeError::CapacityOverflow {
        table: "UnivariateMetrics",
        count: m_idx + 1,
    })?;

    let inferred_counter = metric_type == MetricType::Unknown
        && opts.untyped_policy == UntypedPolicy::InferFromSuffix
        && fam_name.len() > 6
        && fam_name.ends_with(b"_total");
    let is_counter = metric_type == MetricType::Counter || inferred_counter;

    let mut base_name = if inferred_counter {
        &fam_name[..fam_name.len() - 6]
    } else {
        fam_name
    };

    if opts.unit_suffix_policy == UnitSuffixPolicy::Strip
        && has_unit
        && !unit.is_empty()
        && base_name.len() > unit.len() + 1
        && base_name.ends_with(unit)
        && base_name[base_name.len() - unit.len() - 1] == b'_'
    {
        base_name = &base_name[..base_name.len() - unit.len() - 1];
    }

    let append_total = is_counter
        && opts.counter_suffix_policy == CounterSuffixPolicy::Keep
        && (saw_total_suffix || inferred_counter);
    let emitted_name_len = base_name.len() + if append_total { 6 } else { 0 };

    let next_name_len = metrics.name_bytes.len().saturating_add(emitted_name_len);
    let name_end_off = i32::try_from(next_name_len).map_err(|_| DecodeError::CapacityOverflow {
        table: "UnivariateMetrics.name",
        count: next_name_len,
    })?;

    let next_desc_len =
        metrics
            .desc
            .check_next_offset(has_help, help, "UnivariateMetrics.description")?;
    let next_unit_len = metrics
        .unit
        .check_next_offset(has_unit, unit, "UnivariateMetrics.unit")?;

    metrics.name_bytes.extend_from_slice(base_name);
    if append_total {
        metrics.name_bytes.extend_from_slice(b"_total");
    }
    metrics.name_offsets.push(name_end_off);

    let (otap_type, attr_type_key, is_monotonic) = match metric_type {
        MetricType::Counter => (OTAP_METRIC_TYPE_SUM, 1u16, true),
        MetricType::Gauge => (OTAP_METRIC_TYPE_GAUGE, 2u16, false),
        MetricType::Histogram => (OTAP_METRIC_TYPE_HISTOGRAM, 3u16, false),
        MetricType::GaugeHistogram => (OTAP_METRIC_TYPE_HISTOGRAM, 4u16, false),
        MetricType::Summary => (OTAP_METRIC_TYPE_SUMMARY, 5u16, false),
        MetricType::Info => (OTAP_METRIC_TYPE_GAUGE, 6u16, false),
        MetricType::Stateset => (OTAP_METRIC_TYPE_GAUGE, 7u16, false),
        MetricType::Unknown => {
            if inferred_counter {
                (OTAP_METRIC_TYPE_SUM, 0u16, true)
            } else {
                (OTAP_METRIC_TYPE_GAUGE, 0u16, false)
            }
        }
    };

    let otap_type = if exp_histogram {
        OTAP_METRIC_TYPE_EXP_HISTOGRAM
    } else {
        otap_type
    };
    let has_temporality = has_aggregation_temporality(otap_type);
    let has_sum = otap_type == OTAP_METRIC_TYPE_SUM;

    metrics.metric_types.push(otap_type);
    metrics.is_monotonic.push(is_monotonic);
    metrics.attr_type_keys.push(attr_type_key);
    metrics.any_temporality |= has_temporality;
    metrics.all_temporality &= has_temporality;
    metrics.any_sum |= has_sum;
    metrics.all_sum &= has_sum;

    metrics.desc.append_checked(m_idx, next_desc_len, help);
    metrics.unit.append_checked(m_idx, next_unit_len, unit);

    Ok(id)
}

/// Sentinel index (`u32::MAX`) marking an empty linked-list pointer or hash-table slot in
/// [`FamilyAssembly`].
const NONE_IDX: u32 = u32::MAX;

#[inline]
pub(super) fn hash_attrs(hasher: &RandomState, attrs: &[(u32, u32)]) -> u64 {
    debug_assert!(
        !is_placeholder_hasher(hasher),
        "hash_attrs called with unseeded placeholder hasher"
    );
    let mut h = hasher.build_hasher();
    for &(k, v) in attrs {
        let word = (u64::from(k) << 32) | u64::from(v);
        h.write_u64(word);
    }
    h.finish()
}

#[derive(Clone, Copy)]
pub(super) struct GroupBucket {
    hash: u64,
    group_idx: u32,
}

impl GroupBucket {
    const EMPTY: Self = Self {
        hash: 0,
        group_idx: NONE_IDX,
    };
}

/// Assembled data-point group within the active `Histogram`, `GaugeHistogram`, or `Summary` family.
#[derive(Clone, Copy)]
pub(super) struct PendingDpGroup {
    pub(super) attr_start: u32,
    pub(super) attr_len: u32,
    pub(super) start_ts_ns: Option<i64>,
    pub(super) start_ts_checked: bool,
    pub(super) ts_ns: Option<i64>,
    pub(super) count: Option<u64>,
    pub(super) sum: Option<f64>,
    pub(super) is_stale: bool,
    pub(super) point_head: u32,
    pub(super) point_tail: u32,
    pub(super) exemplar_head: u32,
    pub(super) exemplar_tail: u32,
}

impl PendingDpGroup {
    fn new(attr_start: u32, attr_len: u32) -> Self {
        Self {
            attr_start,
            attr_len,
            start_ts_ns: None,
            start_ts_checked: false,
            ts_ns: None,
            count: None,
            sum: None,
            is_stale: false,
            point_head: NONE_IDX,
            point_tail: NONE_IDX,
            exemplar_head: NONE_IDX,
            exemplar_tail: NONE_IDX,
        }
    }
}

/// Staged bucket or quantile sample linked to a [`PendingDpGroup`].
#[derive(Clone, Copy)]
pub(super) struct PendingPoint {
    pub(super) bound: f64,
    pub(super) value: f64,
    pub(super) next: u32,
}

/// Staged exemplar linked to a [`PendingDpGroup`] within an active `Histogram` or
/// `GaugeHistogram` family.
#[derive(Clone, Copy)]
pub(super) struct PendingExemplar {
    pub(super) ts_ns: i64,
    pub(super) value: f64,
    pub(super) span_id: Option<[u8; 8]>,
    pub(super) trace_id: Option<[u8; 16]>,
    pub(super) attr_start: u32,
    pub(super) attr_len: u32,
    pub(super) next: u32,
}

/// Flat per-family staging buffers used to assemble multi-line `Histogram`, `GaugeHistogram`, and
/// `Summary` families before emitting them into columnar tables.
#[derive(Default)]
pub(super) struct FamilyAssembly {
    pub(super) groups: Vec<PendingDpGroup>,
    pub(super) group_buckets: Vec<GroupBucket>,
    pub(super) group_attrs: Vec<(u32, u32)>,
    pub(super) points: Vec<PendingPoint>,
    pub(super) exemplars: Vec<PendingExemplar>,
    pub(super) exemplar_attrs: Vec<(u32, u32)>,
    pub(super) group_points: Vec<(f64, f64)>,
    pub(super) last_group_idx: Option<usize>,
    hasher: RandomState,
}

impl FamilyAssembly {
    pub(super) fn clear(&mut self) {
        if !self.groups.is_empty() {
            self.group_buckets.fill(GroupBucket::EMPTY);
            self.hasher = RandomState::new();
        }
        self.groups.clear();
        self.group_attrs.clear();
        self.points.clear();
        self.exemplars.clear();
        self.exemplar_attrs.clear();
        self.group_points.clear();
        self.last_group_idx = None;
    }

    pub(super) fn retained_memory_bytes(&self) -> usize {
        self.groups.capacity() * size_of::<PendingDpGroup>()
            + self.group_buckets.capacity() * size_of::<GroupBucket>()
            + self.group_attrs.capacity() * size_of::<(u32, u32)>()
            + self.points.capacity() * size_of::<PendingPoint>()
            + self.exemplars.capacity() * size_of::<PendingExemplar>()
            + self.exemplar_attrs.capacity() * size_of::<(u32, u32)>()
            + self.group_points.capacity() * size_of::<(f64, f64)>()
    }

    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    #[inline]
    pub(super) fn contains_group(&mut self, attrs: &[(u32, u32)]) -> bool {
        if let Some(last_idx) = self.last_group_idx
            && last_idx < self.groups.len()
        {
            let g = self.groups[last_idx];
            let start = g.attr_start as usize;
            let end = start + g.attr_len as usize;
            if self.group_attrs[start..end] == attrs[..] {
                return true;
            }
        }
        if self.groups.is_empty() || self.group_buckets.is_empty() {
            return false;
        }

        let hash = hash_attrs(&self.hasher, attrs);
        let mask = self.group_buckets.len() - 1;
        let mut slot = (hash as usize) & mask;
        loop {
            let bucket = self.group_buckets[slot];
            if bucket.group_idx == NONE_IDX {
                return false;
            }
            if bucket.hash == hash {
                let idx = bucket.group_idx as usize;
                let g = self.groups[idx];
                let start = g.attr_start as usize;
                let end = start + g.attr_len as usize;
                if self.group_attrs[start..end] == attrs[..] {
                    self.last_group_idx = Some(idx);
                    return true;
                }
            }
            slot = (slot + 1) & mask;
        }
    }

    #[inline]
    pub(super) fn find_or_create_group(&mut self, attrs: &[(u32, u32)]) -> usize {
        if let Some(last_idx) = self.last_group_idx
            && last_idx < self.groups.len()
        {
            let g = self.groups[last_idx];
            let start = g.attr_start as usize;
            let end = start + g.attr_len as usize;
            if self.group_attrs[start..end] == attrs[..] {
                return last_idx;
            }
        }

        if self.group_buckets.is_empty() {
            self.group_buckets.resize(16, GroupBucket::EMPTY);
        }

        let hash = hash_attrs(&self.hasher, attrs);
        let mask = self.group_buckets.len() - 1;
        let mut slot = (hash as usize) & mask;
        loop {
            let bucket = self.group_buckets[slot];
            if bucket.group_idx == NONE_IDX {
                break;
            }
            if bucket.hash == hash {
                let idx = bucket.group_idx as usize;
                let g = self.groups[idx];
                let start = g.attr_start as usize;
                let end = start + g.attr_len as usize;
                if self.group_attrs[start..end] == attrs[..] {
                    self.last_group_idx = Some(idx);
                    return idx;
                }
            }
            slot = (slot + 1) & mask;
        }

        let attr_start = self.group_attrs.len() as u32;
        let attr_len = attrs.len() as u32;
        self.group_attrs.extend_from_slice(attrs);
        let idx = self.groups.len();
        self.groups.push(PendingDpGroup::new(attr_start, attr_len));
        self.group_buckets[slot] = GroupBucket {
            hash,
            group_idx: idx as u32,
        };
        if self.groups.len() * 10 >= self.group_buckets.len() * 7 {
            self.rehash_groups();
        }
        self.last_group_idx = Some(idx);
        idx
    }

    #[cold]
    fn rehash_groups(&mut self) {
        let new_cap = (self.group_buckets.len() * 2).max(16);
        let mask = new_cap - 1;
        let mut next_buckets = vec![GroupBucket::EMPTY; new_cap];
        for &bucket in &self.group_buckets {
            if bucket.group_idx == NONE_IDX {
                continue;
            }
            let mut slot = (bucket.hash as usize) & mask;
            while next_buckets[slot].group_idx != NONE_IDX {
                slot = (slot + 1) & mask;
            }
            next_buckets[slot] = bucket;
        }
        self.group_buckets = next_buckets;
    }

    #[inline]
    pub(super) fn push_point(&mut self, group_idx: usize, bound: f64, value: f64) {
        let pt_idx = self.points.len() as u32;
        self.points.push(PendingPoint {
            bound,
            value,
            next: NONE_IDX,
        });
        let group = &mut self.groups[group_idx];
        if group.point_tail == NONE_IDX {
            group.point_head = pt_idx;
        } else {
            self.points[group.point_tail as usize].next = pt_idx;
        }
        group.point_tail = pt_idx;
    }

    #[inline]
    pub(super) fn push_exemplar(
        &mut self,
        group_idx: usize,
        ts_ns: i64,
        value: f64,
        (span_id, trace_id): super::SpanAndTraceId,
        attr_start: u32,
        attr_len: u32,
    ) {
        let ex_idx = self.exemplars.len() as u32;
        self.exemplars.push(PendingExemplar {
            ts_ns,
            value,
            span_id,
            trace_id,
            attr_start,
            attr_len,
            next: NONE_IDX,
        });
        let group = &mut self.groups[group_idx];
        if group.exemplar_tail == NONE_IDX {
            group.exemplar_head = ex_idx;
        } else {
            self.exemplars[group.exemplar_tail as usize].next = ex_idx;
        }
        group.exemplar_tail = ex_idx;
    }

    #[inline]
    fn collect_sorted_group_points(&mut self, point_head: u32) {
        self.group_points.clear();
        let mut sorted = true;
        let mut prev_bound = f64::NEG_INFINITY;
        let mut cur = point_head;
        while cur != NONE_IDX {
            let pt = self.points[cur as usize];
            if pt.bound < prev_bound {
                sorted = false;
            }
            prev_bound = pt.bound;
            self.group_points.push((pt.bound, pt.value));
            cur = pt.next;
        }
        if !sorted {
            self.group_points
                .sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn flush(
        &mut self,
        current_family: &mut CurrentFamily,
        metrics: &mut MetricTable,
        sum_dp: &mut SummaryDpTable,
        hist_dp: &mut HistogramDpTable,
        key_interner: &StringInterner,
        val_interner: &StringInterner,
        mut tracker: Option<&mut StalenessTracker>,
        opts: &DecodeOptions,
        default_ts_ns: Option<i64>,
    ) -> Result<(), DecodeError> {
        if self.groups.is_empty() {
            return Ok(());
        }

        let parent_id = current_family.emit_into_batch(metrics, opts)?;
        let num_groups = self.groups.len();

        match current_family.metric_type {
            MetricType::Summary => {
                if sum_dp.quantile_offsets.is_empty() {
                    sum_dp.quantile_offsets.push(0);
                }
                for group_idx in 0..num_groups {
                    let group = self.groups[group_idx];
                    let dp_index = sum_dp.base.len();
                    let dp_id =
                        u32::try_from(dp_index).map_err(|_| DecodeError::CapacityOverflow {
                            table: "SummaryDataPoints",
                            count: dp_index + 1,
                        })?;

                    let attr_start = group.attr_start as usize;
                    let attr_end = attr_start + group.attr_len as usize;
                    sum_dp
                        .attrs
                        .extend_for_parent(dp_id, &self.group_attrs[attr_start..attr_end]);

                    let flags = if group.is_stale {
                        DATA_POINT_FLAG_NO_RECORDED_VALUE
                    } else {
                        0
                    };
                    sum_dp.base.push_with_flags(
                        parent_id,
                        group.start_ts_ns,
                        group.ts_ns.or(default_ts_ns),
                        flags,
                    );
                    if group.is_stale {
                        sum_dp.counts.push(dp_index, Some(0));
                        sum_dp.sums.push(dp_index, Some(0.0));
                    } else {
                        sum_dp.counts.push(dp_index, group.count);
                        sum_dp.sums.push(dp_index, group.sum);

                        self.collect_sorted_group_points(group.point_head);
                        for &(q, val) in &self.group_points {
                            sum_dp.quantile_bounds.push(q);
                            sum_dp.quantile_vals.push(val);
                        }
                    }
                    let q_off = i32::try_from(sum_dp.quantile_bounds.len()).map_err(|_| {
                        DecodeError::CapacityOverflow {
                            table: "SummaryDataPoints.quantile",
                            count: sum_dp.quantile_bounds.len(),
                        }
                    })?;
                    sum_dp.quantile_offsets.push(q_off);

                    if let Some(tr) = tracker.as_deref_mut() {
                        if group.ts_ns.is_none() || opts.track_timestamps_staleness {
                            tr.record_series(
                                current_family,
                                DpKind::Summary,
                                &self.group_attrs[attr_start..attr_end],
                                key_interner,
                                val_interner,
                                group.is_stale,
                            )?;
                        } else {
                            tr.sync_existing_family(current_family)?;
                        }
                    }
                }
            }
            MetricType::Histogram | MetricType::GaugeHistogram => {
                if hist_dp.bucket_offsets.is_empty() {
                    hist_dp.bucket_offsets.push(0);
                    hist_dp.bounds_offsets.push(0);
                }
                for group_idx in 0..num_groups {
                    let group = self.groups[group_idx];
                    let dp_index = hist_dp.base.len();
                    let dp_id =
                        u32::try_from(dp_index).map_err(|_| DecodeError::CapacityOverflow {
                            table: "HistogramDataPoints",
                            count: dp_index + 1,
                        })?;

                    let attr_start = group.attr_start as usize;
                    let attr_end = attr_start + group.attr_len as usize;
                    hist_dp
                        .attrs
                        .extend_for_parent(dp_id, &self.group_attrs[attr_start..attr_end]);

                    let flags = if group.is_stale {
                        DATA_POINT_FLAG_NO_RECORDED_VALUE
                    } else {
                        0
                    };
                    hist_dp.base.push_with_flags(
                        parent_id,
                        group.start_ts_ns,
                        group.ts_ns.or(default_ts_ns),
                        flags,
                    );

                    if group.is_stale {
                        hist_dp.counts.push(dp_index, Some(0));
                        hist_dp.sums.push(dp_index, None);
                    } else {
                        self.collect_sorted_group_points(group.point_head);

                        let mut prev_cum = 0u64;
                        let mut inf_cum: Option<u64> = None;
                        for &(bound, cum_f64) in &self.group_points {
                            let cum = f64_to_u64_count(cum_f64);
                            if bound == f64::INFINITY {
                                inf_cum = Some(cum);
                            } else if bound.is_finite() {
                                hist_dp.bounds_vals.push(bound);
                                hist_dp.bucket_counts.push(cum.saturating_sub(prev_cum));
                                prev_cum = cum;
                            }
                        }
                        let final_count = group.count.or(inf_cum);
                        if !self.group_points.is_empty() {
                            let total_for_inf = inf_cum.or(group.count).unwrap_or(prev_cum);
                            hist_dp
                                .bucket_counts
                                .push(total_for_inf.saturating_sub(prev_cum));
                        }
                        hist_dp.counts.push(dp_index, final_count);
                        hist_dp.sums.push(dp_index, group.sum);

                        let mut ex_cur = group.exemplar_head;
                        while ex_cur != NONE_IDX {
                            let ex = self.exemplars[ex_cur as usize];
                            ex_cur = ex.next;
                            let hist_ex_id = hist_dp.exemplars.next_id("HistogramDpExemplars")?;
                            hist_dp.exemplars.push_row(
                                dp_id,
                                ex.ts_ns,
                                ex.value,
                                ex.span_id,
                                ex.trace_id,
                            );
                            let ex_attr_start = ex.attr_start as usize;
                            let ex_attr_end = ex_attr_start + ex.attr_len as usize;
                            hist_dp.exemplars.attrs.extend_for_parent(
                                hist_ex_id,
                                &self.exemplar_attrs[ex_attr_start..ex_attr_end],
                            );
                        }
                    }

                    let bucket_off = i32::try_from(hist_dp.bucket_counts.len()).map_err(|_| {
                        DecodeError::CapacityOverflow {
                            table: "HistogramDataPoints.histogram_bucket_counts",
                            count: hist_dp.bucket_counts.len(),
                        }
                    })?;
                    let bounds_off = i32::try_from(hist_dp.bounds_vals.len()).map_err(|_| {
                        DecodeError::CapacityOverflow {
                            table: "HistogramDataPoints.histogram_explicit_bounds",
                            count: hist_dp.bounds_vals.len(),
                        }
                    })?;
                    hist_dp.bucket_offsets.push(bucket_off);
                    hist_dp.bounds_offsets.push(bounds_off);

                    if let Some(tr) = tracker.as_deref_mut() {
                        if group.ts_ns.is_none() || opts.track_timestamps_staleness {
                            tr.record_series(
                                current_family,
                                DpKind::Histogram,
                                &self.group_attrs[attr_start..attr_end],
                                key_interner,
                                val_interner,
                                group.is_stale,
                            )?;
                        } else {
                            tr.sync_existing_family(current_family)?;
                        }
                    }
                }
            }
            _ => {}
        }

        self.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn legacy_fx_hash_attrs(attrs: &[(u32, u32)]) -> u64 {
        const FX_SEED: u64 = 0x517c_c1b7_2722_0a95;
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        for &(k, v) in attrs {
            let word = (u64::from(k) << 32) | u64::from(v);
            hash = (hash.rotate_left(5) ^ word).wrapping_mul(FX_SEED);
        }
        hash ^= hash >> 32;
        hash = hash.wrapping_mul(FX_SEED);
        hash ^ (hash >> 32)
    }

    #[test]
    fn hash_attrs_is_seeded_per_assembly_and_resists_fx_collisions() {
        const FX_SEED: u64 = 0x517c_c1b7_2722_0a95;
        let h0 = 0xcbf2_9ce4_8422_2325_u64;

        let a1 = FamilyAssembly::default();
        let a2 = FamilyAssembly::default();
        let probes: [&[(u32, u32)]; 2] = [&[(1, 2), (3, 4)], &[(5, 6)]];
        assert_ne!(
            probes.map(|p| hash_attrs(&a1.hasher, p)),
            probes.map(|p| hash_attrs(&a2.hasher, p))
        );
        assert_ne!(
            hash_attrs(&a1.hasher, &[(1, 7)]),
            hash_attrs(&a1.hasher, &[(2, 7)])
        );
        assert_ne!(
            hash_attrs(&a1.hasher, &[(1, 7)]),
            hash_attrs(&a1.hasher, &[(1, 8)])
        );

        let mut assembly = FamilyAssembly::default();
        assert!(!assembly.contains_group(&[(u32::MAX, u32::MAX)]));
        let mut initial_slots = HashSet::with_capacity(4096);
        let mut expected_fx = None;
        for i in 0..4096_u32 {
            let w0 = u64::from(i);
            let h1 = (h0.rotate_left(5) ^ w0).wrapping_mul(FX_SEED);
            let w1 = h1.rotate_left(5);
            let attrs = [
                ((w0 >> 32) as u32, w0 as u32),
                ((w1 >> 32) as u32, w1 as u32),
            ];

            let fx = legacy_fx_hash_attrs(&attrs);
            assert_eq!(*expected_fx.get_or_insert(fx), fx);

            let h = hash_attrs(&assembly.hasher, &attrs);
            initial_slots.insert((h as usize) & 8191);
            assert_eq!(assembly.find_or_create_group(&attrs), i as usize);
            assert!(assembly.contains_group(&attrs));
        }
        assert!(!assembly.contains_group(&[(u32::MAX, u32::MAX)]));
        assert!(
            initial_slots.len() > 3000,
            "expected crafted FxHash attr collisions to spread across >3000 slots, got {}",
            initial_slots.len()
        );

        let before_clear = probes.map(|p| hash_attrs(&assembly.hasher, p));
        assembly.clear();
        assert_ne!(
            before_clear,
            probes.map(|p| hash_attrs(&assembly.hasher, p))
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "unseeded placeholder")]
    fn hash_attrs_debug_asserts_against_placeholder_seed() {
        let _ = hash_attrs(&super::super::intern::PLACEHOLDER_HASHER, &[(1, 2)]);
    }
}
