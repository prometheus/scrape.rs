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

use std::hash::{BuildHasher, Hasher};

use ahash::RandomState;
use arrow_array::StringArray;
use arrow_buffer::{Buffer, OffsetBuffer, ScalarBuffer};

/// Sentinel `Bucket::id` marking an unoccupied open-addressed hash table slot.
const EMPTY_SLOT: u32 = u32::MAX;

/// Placeholder seed used by `const fn new()` constructors until first bucket allocation replaces
/// it with `RandomState::new()`.
pub(super) const PLACEHOLDER_HASHER: RandomState = RandomState::with_seeds(0, 0, 0, 0);

/// Returns `true` when `hasher` still holds [`PLACEHOLDER_HASHER`]'s fixed seeds.
#[inline]
pub(super) fn is_placeholder_hasher(hasher: &RandomState) -> bool {
    hasher.hash_one(0_u64) == PLACEHOLDER_HASHER.hash_one(0_u64)
}

/// Open-addressed hash table slot mapping a string's 32-bit hash to its interned `u32` ID.
///
/// Storing the 32-bit hash inline beside `id` packs each slot into 8 bytes (8 slots per 64-byte
/// cache line) so linear probing skips non-matching slots without touching `offsets` or `bytes`
/// until a hash match occurs.
#[derive(Clone, Copy)]
struct Bucket {
    /// Cached 32-bit per-interner hash of the interned byte slice, or `0` when `id == EMPTY_SLOT`.
    hash: u32,
    /// Index into `StringInterner::offsets` (`0..len()`), or `EMPTY_SLOT` when vacant.
    id: u32,
}

const _: () = assert!(size_of::<Bucket>() == 8);

impl Bucket {
    const EMPTY: Self = Self {
        hash: 0,
        id: EMPTY_SLOT,
    };
}

/// Returns the smallest power-of-two bucket table capacity (`>= 16`, or `0` when `len == 0`) that
/// keeps the load factor strictly below 70% (`len * 10 < cap * 7`).
#[inline]
pub(super) const fn bucket_capacity_for_len(len: usize) -> usize {
    if len == 0 {
        0
    } else {
        let min_cap = (len.saturating_mul(10) / 7).saturating_add(1);
        let cap = min_cap.next_power_of_two();
        if cap < 16 { 16 } else { cap }
    }
}

/// Reusable open-addressed string interner backed by a single `Vec<u8>` buffer and `Vec<i32>`
/// offset table.
///
/// Storing unique strings directly in Arrow's `(offsets, values)` layout avoids per-string `String`
/// heap allocations during scraping and materializes dictionary value arrays in two contiguous
/// buffer copies at the end of a scrape.
pub(super) struct StringInterner {
    bytes: Vec<u8>,
    offsets: Vec<i32>,
    buckets: Vec<Bucket>,
    // NOTE: Initialized with a placeholder in `const fn new()` and replaced by `RandomState::new()`
    // before `buckets` becomes non-empty, so `hash_bytes` never hashes with fixed seeds while
    // keeping `new()` const and avoiding an `Option` branch on the hot path.
    hasher: RandomState,
}

impl StringInterner {
    pub(super) const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            offsets: Vec::new(),
            buckets: Vec::new(),
            hasher: PLACEHOLDER_HASHER,
        }
    }

    pub(super) fn with_capacity(strings: usize, byte_cap: usize) -> Self {
        if strings == 0 && byte_cap == 0 {
            return Self::new();
        }
        let bucket_cap = bucket_capacity_for_len(strings).max(16);
        let mut offsets = Vec::with_capacity(strings + 1);
        offsets.push(0);
        Self {
            bytes: Vec::with_capacity(byte_cap),
            offsets,
            buckets: vec![Bucket::EMPTY; bucket_cap],
            hasher: RandomState::new(),
        }
    }

    #[inline]
    fn hash_bytes(&self, bytes: &[u8]) -> u32 {
        debug_assert!(
            !is_placeholder_hasher(&self.hasher),
            "StringInterner::hash_bytes called with unseeded placeholder hasher"
        );
        let mut h = self.hasher.build_hasher();
        h.write(bytes);
        h.finish() as u32
    }

    /// Shrinks excess capacity in the backing `bytes` and `offsets` buffers to match their current
    /// lengths.
    pub(super) fn shrink_to_fit(&mut self) {
        self.bytes.shrink_to_fit();
        self.offsets.shrink_to_fit();
    }

    /// Resets the interner for the next scrape while preserving backing capacities and rotating
    /// the hash seed.
    pub(super) fn clear(&mut self) {
        self.bytes.clear();
        if !self.offsets.is_empty() {
            self.offsets.clear();
            self.offsets.push(0);
        }
        self.buckets.fill(Bucket::EMPTY);
        self.hasher = RandomState::new();
    }

    #[inline]
    pub(super) fn len(&self) -> usize {
        self.offsets.len().saturating_sub(1)
    }

    pub(super) fn retained_memory_bytes(&self) -> usize {
        self.bytes.capacity()
            + self.offsets.capacity() * size_of::<i32>()
            + self.buckets.capacity() * size_of::<Bucket>()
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
        let idx = id as usize;
        let start = self.offsets[idx] as usize;
        let end = self.offsets[idx + 1] as usize;
        &self.bytes[start..end]
    }

    /// Looks up a previously interned byte slice without inserting it.
    #[inline]
    pub(super) fn lookup(&self, raw: &[u8]) -> Option<u32> {
        if self.buckets.is_empty() {
            return None;
        }
        let hash = self.hash_bytes(raw);
        let mask = self.buckets.len() - 1;
        let mut slot = (hash as usize) & mask;

        loop {
            let bucket = self.buckets[slot];
            if bucket.id == EMPTY_SLOT {
                return None;
            }
            if bucket.hash == hash && self.get_bytes(bucket.id) == raw {
                return Some(bucket.id);
            }
            slot = (slot + 1) & mask;
        }
    }

    /// Interns UTF-8 validated `raw` bytes, returning `Some(id)` or `None` if the cumulative byte
    /// arena exceeds `i32::MAX`.
    #[inline]
    pub(super) fn intern(&mut self, raw: &[u8]) -> Option<u32> {
        if self.buckets.is_empty() {
            self.offsets.push(0);
            self.buckets.resize(16, Bucket::EMPTY);
            self.hasher = RandomState::new();
        }
        let hash = self.hash_bytes(raw);
        let mask = self.buckets.len() - 1;
        let mut slot = (hash as usize) & mask;

        loop {
            let bucket = self.buckets[slot];
            if bucket.id == EMPTY_SLOT {
                break;
            }
            if bucket.hash == hash && self.get_bytes(bucket.id) == raw {
                return Some(bucket.id);
            }
            slot = (slot + 1) & mask;
        }

        let next_len = self.bytes.len().checked_add(raw.len())?;
        let next_offset = i32::try_from(next_len).ok()?;
        let id = u32::try_from(self.len()).ok()?;
        if id == EMPTY_SLOT {
            return None;
        }

        self.bytes.extend_from_slice(raw);
        self.offsets.push(next_offset);
        self.buckets[slot] = Bucket { hash, id };

        // Grow at ~70% load factor (`10 * len >= 7 * cap`) to keep linear probing chains short.
        if self.len() * 10 >= self.buckets.len() * 7 {
            self.rehash();
        }
        Some(id)
    }

    #[cold]
    fn rehash(&mut self) {
        let new_cap = (self.buckets.len() * 2).max(16);
        let mask = new_cap - 1;
        let mut next_buckets = vec![Bucket::EMPTY; new_cap];
        for &bucket in &self.buckets {
            if bucket.id == EMPTY_SLOT {
                continue;
            }
            let mut slot = (bucket.hash as usize) & mask;
            while next_buckets[slot].id != EMPTY_SLOT {
                slot = (slot + 1) & mask;
            }
            next_buckets[slot] = bucket;
        }
        self.buckets = next_buckets;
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

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// Previous unseeded FxHash used by `StringInterner`, kept here to craft colliding inputs for
    /// regression tests.
    fn legacy_fx_hash(bytes: &[u8]) -> u32 {
        const FX_SEED: u64 = 0x517c_c1b7_2722_0a95;
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        let (chunks, remainder) = bytes.as_chunks::<8>();
        for chunk in chunks {
            let word = u64::from_le_bytes(*chunk);
            hash = (hash.rotate_left(5) ^ word).wrapping_mul(FX_SEED);
        }
        for &b in remainder {
            hash = (hash.rotate_left(5) ^ u64::from(b)).wrapping_mul(FX_SEED);
        }
        hash ^= hash >> 32;
        hash = hash.wrapping_mul(FX_SEED);
        (hash ^ (hash >> 32)) as u32
    }

    #[test]
    fn hash_bytes_spreads_8_byte_ids_differing_only_in_trailing_bytes() {
        let mut interner = StringInterner::with_capacity(4096, 4096 * 8);
        let mask = interner.buckets.len() - 1;
        let mut initial_slots = HashSet::with_capacity(4096);

        for i in 0..4096_u32 {
            let s = format!("h{i:07}");
            assert_eq!(s.len(), 8);
            initial_slots.insert((interner.hash_bytes(s.as_bytes()) as usize) & mask);
            assert_eq!(interner.intern(s.as_bytes()), Some(i));
            assert_eq!(interner.intern(s.as_bytes()), Some(i));
        }
        assert!(
            initial_slots.len() > 3000,
            "expected >3000 distinct initial slots across 8192 buckets, got {}",
            initial_slots.len()
        );

        // Byte 7 (bits 56..63) must also mix down into small 16-slot masks.
        let byte7_slots: HashSet<usize> = (0_u8..=255)
            .map(|ch| {
                let s = [b'h', b'o', b's', b't', b'0', b'0', b'0', ch];
                (interner.hash_bytes(&s) as usize) & 15
            })
            .collect();
        assert!(
            byte7_slots.len() >= 14,
            "expected byte-7 differences to spread across 16-slot mask, got {}",
            byte7_slots.len()
        );
    }

    #[test]
    fn hash_bytes_is_seeded_per_interner() {
        let probes: [&[u8]; 4] = [b"instance", b"job", b"pod", b"namespace"];
        let hashes = |interner: &StringInterner| probes.map(|p| interner.hash_bytes(p));
        let placeholder_hashes = probes.map(|p| {
            let mut h = PLACEHOLDER_HASHER.build_hasher();
            h.write(p);
            h.finish() as u32
        });

        let mut cap1 = StringInterner::with_capacity(16, 64);
        let cap2 = StringInterner::with_capacity(16, 64);
        assert_ne!(hashes(&cap1), hashes(&cap2));
        assert_ne!(hashes(&cap1), placeholder_hashes);
        let before_clear = hashes(&cap1);
        cap1.clear();
        assert_ne!(before_clear, hashes(&cap1));

        let mut lazy1 = StringInterner::new();
        let mut lazy2 = StringInterner::new();
        assert_eq!(lazy1.intern(b"instance"), Some(0));
        assert_eq!(lazy2.intern(b"instance"), Some(0));
        assert_eq!(lazy1.lookup(b"instance"), Some(0));
        assert_ne!(hashes(&lazy1), hashes(&lazy2));
        assert_ne!(hashes(&lazy1), placeholder_hashes);
        let lazy_before_clear = hashes(&lazy1);
        lazy1.clear();
        assert_ne!(lazy_before_clear, hashes(&lazy1));
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "unseeded placeholder")]
    fn hash_bytes_debug_asserts_against_placeholder_seed() {
        let unseeded = StringInterner::new();
        assert!(is_placeholder_hasher(&unseeded.hasher));
        let _ = unseeded.hash_bytes(b"instance");
    }

    #[test]
    fn fx_hash_adversarial_collisions_spread_across_buckets() {
        const FX_SEED: u64 = 0x517c_c1b7_2722_0a95;
        let h0 = 0xcbf2_9ce4_8422_2325_u64;

        let mut interner = StringInterner::with_capacity(4096, 4096 * 16);
        let mask = interner.buckets.len() - 1;
        let mut initial_slots = HashSet::with_capacity(4096);
        let mut expected_fx = None;

        for i in 0..4096_u32 {
            // Pick w1 to cancel w0 after the first unseeded FxHash round so every crafted key
            // collides to the exact same legacy FxHash.
            let w0 = u64::from(i);
            let h1 = (h0.rotate_left(5) ^ w0).wrapping_mul(FX_SEED);
            let w1 = h1.rotate_left(5);
            let mut key = [0_u8; 16];
            key[..8].copy_from_slice(&w0.to_le_bytes());
            key[8..].copy_from_slice(&w1.to_le_bytes());

            let fx = legacy_fx_hash(&key);
            assert_eq!(*expected_fx.get_or_insert(fx), fx);

            initial_slots.insert((interner.hash_bytes(&key) as usize) & mask);
            assert_eq!(interner.intern(&key), Some(i));
            assert_eq!(interner.lookup(&key), Some(i));
        }

        assert!(
            initial_slots.len() > 3000,
            "expected crafted FxHash collisions to spread across >3000 slots, got {}",
            initial_slots.len()
        );
    }
}
