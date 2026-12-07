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

//! Contiguous arena-backed string interner whose internal layout matches Arrow's `StringArray`.

use arrow_array::StringArray;
use arrow_buffer::{Buffer, OffsetBuffer, ScalarBuffer};

use super::index::{EMPTY_ID, IndexTable, Probe, hash_bytes};

/// Reusable open-addressed string interner backed by a single `Vec<u8>` buffer and `Vec<i32>`
/// offset table.
///
/// Storing unique strings directly in Arrow's `(offsets, values)` layout avoids per-string `String`
/// heap allocations during scraping and materializes dictionary value arrays in two contiguous
/// buffer copies at the end of a scrape.
pub(super) struct StringInterner {
    bytes: Vec<u8>,
    offsets: Vec<i32>,
    buckets: IndexTable,
}

impl StringInterner {
    pub(super) const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            offsets: Vec::new(),
            buckets: IndexTable::new(),
        }
    }

    pub(super) fn with_capacity(strings: usize, byte_cap: usize) -> Self {
        if strings == 0 && byte_cap == 0 {
            return Self::new();
        }
        let mut offsets = Vec::with_capacity(strings + 1);
        offsets.push(0);
        Self {
            bytes: Vec::with_capacity(byte_cap),
            offsets,
            buckets: IndexTable::with_capacity_for(strings),
        }
    }

    /// Shrinks excess capacity in the backing `bytes` and `offsets` buffers to match their current
    /// lengths.
    pub(super) fn shrink_to_fit(&mut self) {
        self.bytes.shrink_to_fit();
        self.offsets.shrink_to_fit();
    }

    /// Resets the interner for the next scrape while preserving backing capacities.
    pub(super) fn clear(&mut self) {
        self.bytes.clear();
        if !self.offsets.is_empty() {
            self.offsets.clear();
            self.offsets.push(0);
        }
        self.buckets.clear();
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    pub(super) fn retained_memory_bytes(&self) -> usize {
        self.bytes.capacity()
            + self.offsets.capacity() * size_of::<i32>()
            + self.buckets.retained_memory_bytes()
    }

    #[inline]
    pub(super) fn get(&self, id: u32) -> &str {
        let idx = id as usize;
        let start = self.offsets[idx] as usize;
        let end = self.offsets[idx + 1] as usize;
        // Every inserted slice is already validated `&str` UTF-8.
        std::str::from_utf8(&self.bytes[start..end]).unwrap_or_default()
    }

    #[inline]
    pub(super) fn get_bytes(&self, id: u32) -> &[u8] {
        bytes_at(&self.bytes, &self.offsets, id)
    }

    /// Looks up a previously interned byte slice without inserting it.
    #[inline]
    pub(super) fn lookup(&self, raw: &[u8]) -> Option<u32> {
        let hash = hash_bytes(raw);
        let bytes = &self.bytes;
        let offsets = &self.offsets;
        self.buckets
            .find(hash, |id| bytes_at(bytes, offsets, id) == raw)
    }

    /// Interns UTF-8 validated `raw` bytes, returning `Some(id)` or `None` if the cumulative byte
    /// arena exceeds `i32::MAX`.
    #[inline]
    pub(super) fn intern(&mut self, raw: &[u8]) -> Option<u32> {
        if self.buckets.is_empty() {
            self.offsets.push(0);
            self.buckets.ensure_allocated();
        }
        let hash = hash_bytes(raw);
        let probed = {
            let bytes = &self.bytes;
            let offsets = &self.offsets;
            self.buckets
                .probe(hash, |id| bytes_at(bytes, offsets, id) == raw)
        };
        match probed {
            Probe::Hit(id) => Some(id),
            Probe::Vacant(slot) => {
                let next_len = self.bytes.len().checked_add(raw.len())?;
                let next_offset = i32::try_from(next_len).ok()?;
                let id = u32::try_from(self.len()).ok()?;
                if id == EMPTY_ID {
                    return None;
                }

                self.bytes.extend_from_slice(raw);
                self.offsets.push(next_offset);
                self.buckets.insert_at(slot, hash, id);
                Some(id)
            }
        }
    }

    /// Materializes all interned strings in insertion order (`0..len()`) as an Arrow `StringArray`.
    pub(super) fn to_string_array(&self) -> StringArray {
        let offsets_slice = if self.offsets.is_empty() {
            &[0i32][..]
        } else {
            &self.offsets[..]
        };
        let offsets_buf = Buffer::from_slice_ref(offsets_slice);
        let offsets = OffsetBuffer::new(ScalarBuffer::<i32>::new(
            offsets_buf,
            0,
            offsets_slice.len(),
        ));
        let values = Buffer::from_slice_ref(&self.bytes);
        // SAFETY-FREE invariant: every interned entry came from a valid `&str`, and `self.offsets`
        // is monotonically non-decreasing starting at `0` and ending at `self.bytes.len()`.
        StringArray::new(offsets, values, None)
    }
}

#[inline]
fn bytes_at<'a>(bytes: &'a [u8], offsets: &[i32], id: u32) -> &'a [u8] {
    let idx = id as usize;
    let start = offsets[idx] as usize;
    let end = offsets[idx + 1] as usize;
    &bytes[start..end]
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::super::index::hash_bytes;
    use super::*;

    #[test]
    fn hash_bytes_spreads_8_byte_ids_differing_only_in_trailing_bytes() {
        let mut interner = StringInterner::with_capacity(4096, 4096 * 8);
        let mask = interner.buckets.slot_count() - 1;
        let mut initial_slots = HashSet::with_capacity(4096);

        for i in 0..4096_u32 {
            let s = format!("h{i:07}");
            assert_eq!(s.len(), 8);
            initial_slots.insert((hash_bytes(s.as_bytes()) as usize) & mask);
            assert_eq!(interner.intern(s.as_bytes()), Some(i));
            assert_eq!(interner.intern(s.as_bytes()), Some(i));
        }
        assert!(
            initial_slots.len() > 3000,
            "expected >3000 distinct initial slots across 8192 buckets, got {}",
            initial_slots.len()
        );

        // Byte 7 (bits 56..63) must also mix down into small 16-slot masks.
        let byte7_slots: HashSet<usize> = (b'a'..=b'z')
            .map(|ch| {
                let s = [b'h', b'o', b's', b't', b'0', b'0', b'0', ch];
                (hash_bytes(&s) as usize) & 15
            })
            .collect();
        assert!(
            byte7_slots.len() >= 10,
            "expected byte-7 differences to spread across 16-slot mask, got {}",
            byte7_slots.len()
        );
    }
}
