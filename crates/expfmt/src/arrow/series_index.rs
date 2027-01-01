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

//! Index of the series in a data point table of the current batch, used to drop repeated points.

use std::hash::{BuildHasher, Hasher};

use ahash::RandomState;
use hashbrown::HashTable;
use hashbrown::hash_table::Entry;

/// Whether a line at `ts_ns` belongs to a point its series already has at `point_ts_ns`.
///
/// Go's scrape loop drops a line without a timestamp when it already saw the series in this
/// scrape, at any timestamp ([scrape_append_v2.go#L250-L251]), and its TSDB keeps the first
/// sample at a timestamp.
///
/// [scrape_append_v2.go#L250-L251]: https://github.com/prometheus/prometheus/blob/v0.315.1/scrape/scrape_append_v2.go#L250-L251
#[inline]
pub(super) fn is_same_point(
    ts_ns: Option<i64>,
    point_ts_ns: Option<i64>,
    default_ts_ns: Option<i64>,
) -> bool {
    ts_ns.is_none() || point_ts_ns.or(default_ts_ns) == ts_ns
}

/// The latest row of a series. The labels are not copied, they are read from the row.
#[derive(Clone, Copy)]
struct LatestRow {
    hash: u32,
    name_id: u32,
    row: u32,
}

impl LatestRow {
    #[inline]
    fn is_of_series<'a>(
        &self,
        hash: u32,
        name_id: u32,
        labels: &[(u32, u32)],
        labels_of: impl Fn(u32) -> &'a [(u32, u32)],
    ) -> bool {
        self.hash == hash && self.name_id == name_id && labels_of(self.row) == labels
    }
}

const _: () = assert!(size_of::<LatestRow>() == 12);

/// Finds the latest row of a series by its name and labels. It lives as long as the rows and the
/// interned IDs it refers to, so it is cleared with every batch.
#[derive(Default)]
pub(super) struct SeriesIndex {
    rows: HashTable<LatestRow>,
    hasher: RandomState,
}

impl SeriesIndex {
    pub(super) fn clear(&mut self) {
        if !self.rows.is_empty() {
            self.rows.clear();
            self.hasher = RandomState::new();
        }
    }

    pub(super) fn retained_memory_bytes(&self) -> usize {
        self.rows.allocation_size()
    }

    pub(super) fn latest_row<'a>(
        &self,
        name_id: u32,
        labels: &[(u32, u32)],
        labels_of: impl Fn(u32) -> &'a [(u32, u32)],
    ) -> Option<u32> {
        let hash = self.hash_series(name_id, labels);
        let latest = self.rows.find(table_hash(hash), |r| {
            r.is_of_series(hash, name_id, labels, &labels_of)
        });
        latest.map(|r| r.row)
    }

    /// Makes `row` the latest row of the series, unless `is_repeat` says that the new point
    /// repeats the row the series already has. Returns whether `row` is taken.
    #[inline]
    pub(super) fn claim<'a>(
        &mut self,
        name_id: u32,
        labels: &[(u32, u32)],
        row: u32,
        labels_of: impl Fn(u32) -> &'a [(u32, u32)],
        is_repeat: impl FnOnce(u32) -> bool,
    ) -> bool {
        let hash = self.hash_series(name_id, labels);
        let entry = self.rows.entry(
            table_hash(hash),
            |r| r.is_of_series(hash, name_id, labels, &labels_of),
            |r| table_hash(r.hash),
        );
        match entry {
            Entry::Vacant(vacant) => {
                vacant.insert(LatestRow { hash, name_id, row });
                true
            }
            Entry::Occupied(latest) if is_repeat(latest.get().row) => false,
            Entry::Occupied(mut latest) => {
                latest.get_mut().row = row;
                true
            }
        }
    }

    #[inline]
    fn hash_series(&self, name_id: u32, labels: &[(u32, u32)]) -> u32 {
        let mut hasher = self.hasher.build_hasher();
        hasher.write_u32(name_id);
        for &(key, val) in labels {
            hasher.write_u64((u64::from(key) << 32) | u64::from(val));
        }
        hasher.finish() as u32
    }
}

/// `hashbrown` takes the slot from the low bits and the tag from the top bits, so both need the
/// stored 32 bits.
#[inline]
fn table_hash(hash: u32) -> u64 {
    (u64::from(hash) << 32) | u64::from(hash)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn series_with_the_same_hash_are_told_apart() {
        let (first, second) = ([(0, 1)], [(0, 2)]);
        let mut index = SeriesIndex::default();
        assert!(index.claim(0, &first, 0, |_| unreachable!(), |_| unreachable!()));
        assert!(!index.claim(0, &first, 1, |_| &first, |_| true));
        // The row has other labels than the new series, so the hashes collide.
        assert_eq!(index.latest_row(0, &first, |_| &second), None);
        assert!(index.claim(0, &first, 1, |_| &second, |_| true));
    }

    #[test]
    fn hash_is_seeded_per_index_and_batch() {
        let hashes = |index: &SeriesIndex| [0, 1, 2].map(|id| index.hash_series(id, &[(1, 7)]));
        let mut index = SeriesIndex::default();
        assert_ne!(hashes(&index), hashes(&SeriesIndex::default()));
        assert!(index.claim(0, &[], 0, |_| &[], |_| true));
        let before_clear = hashes(&index);
        index.clear();
        assert_ne!(hashes(&index), before_clear);
    }

    #[test]
    fn retained_memory_counts_every_series() {
        let mut index = SeriesIndex::default();
        assert_eq!(index.retained_memory_bytes(), 0);
        for row in 0..1000 {
            assert!(index.claim(row, &[], row, |_| &[], |_| true));
        }
        let retained = index.retained_memory_bytes();
        assert!(retained >= 1000 * size_of::<LatestRow>());
        index.clear();
        assert_eq!(index.retained_memory_bytes(), retained);
    }
}
