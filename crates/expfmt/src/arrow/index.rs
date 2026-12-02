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

//! Shared FxHash mix and open-addressed `u32` index used by the string interner, histogram
//! assembly groups, and the staleness tracker.

/// Sentinel stored in [`Slot::id`] when the slot is vacant.
///
/// A real payload index must never be this value: the probe treats it as empty.
pub(super) const EMPTY_ID: u32 = u32::MAX;

/// Minimum allocated table length. Also the first grown length when the table was empty.
const MIN_SLOTS: usize = 16;

/// FNV-1a offset basis. Initial state for [`hash_bytes_state`] and [`hash_attrs`].
const HASH_INIT: u64 = 0xcbf2_9ce4_8422_2325;

/// Multiplicative constant from `rustc-hash` (`FxHasher`), derived from the golden ratio over
/// 64 bits.
const FX_SEED: u64 = 0x517c_c1b7_2722_0a95;

/// One open-addressed slot: a 32-bit fingerprint beside the payload index.
///
/// Eight bytes puts eight slots on a 64-byte cache line, so linear probing skips non-matching
/// slots without touching the caller's arena until a fingerprint matches.
#[derive(Clone, Copy)]
struct Slot {
    hash: u32,
    id: u32,
}

const _: () = assert!(size_of::<Slot>() == 8);

impl Slot {
    const EMPTY: Self = Self {
        hash: 0,
        id: EMPTY_ID,
    };
}

#[inline]
const fn mix(state: u64, word: u64) -> u64 {
    (state.rotate_left(5) ^ word).wrapping_mul(FX_SEED)
}

/// Folds the high half down and mixes again, so a change in any input bit can reach the low bits
/// used as a bucket index.
#[inline]
const fn finish(state: u64) -> u64 {
    let state = state ^ (state >> 32);
    let state = state.wrapping_mul(FX_SEED);
    state ^ (state >> 32)
}

/// Low 32 bits of [`finish`]. This is the fingerprint stored in an [`IndexTable`] slot.
#[inline]
const fn fingerprint(state: u64) -> u32 {
    finish(state) as u32
}

/// Mixes one extra word into `state` and returns the 32-bit fingerprint.
#[inline]
pub(super) const fn fingerprint_word(state: u64, word: u64) -> u32 {
    fingerprint(mix(state, word))
}

/// Extra xor-fold of a hash [`hash_attrs`] has already finished.
///
/// Attribute-set slots store this value. It is a second fold, not the low 32 bits of `hash_attrs`.
#[inline]
pub(super) const fn fold_u64(hash: u64) -> u32 {
    (hash ^ (hash >> 32)) as u32
}

/// FxHash state after mixing `bytes`, before [`fingerprint`].
#[inline]
pub(super) fn hash_bytes_state(bytes: &[u8]) -> u64 {
    let mut state = HASH_INIT;
    let (chunks, remainder) = bytes.as_chunks::<8>();
    for chunk in chunks {
        state = mix(state, u64::from_le_bytes(*chunk));
    }
    for &b in remainder {
        state = mix(state, u64::from(b));
    }
    state
}

/// 32-bit FxHash of `bytes`.
#[inline]
pub(super) fn hash_bytes(bytes: &[u8]) -> u32 {
    fingerprint(hash_bytes_state(bytes))
}

/// 64-bit FxHash of interned `(key_id, val_id)` pairs.
///
/// Series identity mixes this full width. [`IndexTable`] slots that key the same slice store
/// either [`fold_u64`] of it or its low 32 bits, and still compare the slice on a fingerprint hit.
#[inline]
pub(super) fn hash_attrs(attrs: &[(u32, u32)]) -> u64 {
    let mut state = HASH_INIT;
    for &(key, value) in attrs {
        state = mix(state, (u64::from(key) << 32) | u64::from(value));
    }
    finish(state)
}

/// Returns the smallest power-of-two slot count (`>= 16`, or `0` when `len == 0`) that keeps the
/// load factor strictly below 70% (`len * 10 < cap * 7`).
#[inline]
const fn bucket_capacity_for_len(len: usize) -> usize {
    if len == 0 {
        0
    } else {
        let min_cap = (len.saturating_mul(10) / 7).saturating_add(1);
        let cap = min_cap.next_power_of_two();
        if cap < MIN_SLOTS { MIN_SLOTS } else { cap }
    }
}

/// Result of probing an [`IndexTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Probe {
    /// Occupied slot whose fingerprint matched and whose payload passed the caller's equality test.
    Hit(u32),
    /// First vacant slot for this fingerprint, to be passed to [`IndexTable::insert_at`].
    ///
    /// The index belongs to the one table it was probed from and survives only until that table
    /// is next mutated. [`IndexTable::insert_at`] (which may grow), [`IndexTable::insert_new`],
    /// [`IndexTable::clear`], and [`IndexTable::ensure_allocated`] when it allocates all
    /// invalidate it; probe again afterwards. Nothing in the type ties a slot to its table, so
    /// passing one to a different `IndexTable` is a bug the compiler cannot catch: it can
    /// overwrite a live entry, which [`IndexTable::insert_at`] only catches under
    /// `debug_assertions`.
    Vacant(usize),
}

/// Power-of-two open-addressed map from a 32-bit fingerprint to a `u32` payload index.
///
/// Capacity is `0` or at least [`MIN_SLOTS`] and always a power of two. Vacant slots use
/// [`EMPTY_ID`]. Linear probing. Grows at a 70% load factor.
///
/// The table counts its own occupied slots and grows itself on insert, so the load factor
/// holds without callers tracking it. That keeps the linear probe in [`Self::probe`]
/// terminating: a vacant slot always exists, so the scan cannot wrap forever.
#[derive(Default)]
pub(super) struct IndexTable {
    slots: Vec<Slot>,
    /// Slots holding a payload. Always strictly below `slots.len()` once allocated.
    occupied: usize,
}

impl IndexTable {
    pub(super) const fn new() -> Self {
        Self {
            slots: Vec::new(),
            occupied: 0,
        }
    }

    /// Allocates a table sized for `entries` payloads at under 70% load, and at least 16 slots.
    ///
    /// Under-sizing is not fatal: [`Self::insert_new`] grows when it runs out of room.
    pub(super) fn with_capacity_for(entries: usize) -> Self {
        let cap = bucket_capacity_for_len(entries).max(MIN_SLOTS);
        Self {
            slots: vec![Slot::EMPTY; cap],
            occupied: 0,
        }
    }

    /// Marks every slot vacant without releasing the slot buffer.
    pub(super) fn clear(&mut self) {
        self.slots.fill(Slot::EMPTY);
        self.occupied = 0;
    }

    /// Returns `true` when no slot buffer has been allocated.
    ///
    /// A cleared table that still holds capacity returns `false`.
    #[inline]
    pub(super) fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn slot_count(&self) -> usize {
        self.slots.len()
    }

    pub(super) fn retained_memory_bytes(&self) -> usize {
        self.slots.capacity() * size_of::<Slot>()
    }

    /// Allocates the 16-slot table when this index has never been used.
    #[inline]
    pub(super) fn ensure_allocated(&mut self) {
        if self.slots.is_empty() {
            self.slots.resize(MIN_SLOTS, Slot::EMPTY);
        }
    }

    /// Probes for `hash`, returning the payload id when `eq` accepts it.
    ///
    /// An unallocated table returns `None` without calling `eq`.
    #[inline]
    pub(super) fn find(&self, hash: u32, eq: impl FnMut(u32) -> bool) -> Option<u32> {
        if self.slots.is_empty() {
            return None;
        }
        match self.probe(hash, eq) {
            Probe::Hit(id) => Some(id),
            Probe::Vacant(_) => None,
        }
    }

    /// Probes for `hash`. `eq` is consulted only after the stored fingerprint matches.
    ///
    /// The table must already be allocated ([`Self::ensure_allocated`] or [`Self::with_capacity_for`]).
    ///
    /// The scan terminates because the table keeps at least one slot vacant; see
    /// [`IndexTable`].
    #[inline]
    pub(super) fn probe(&self, hash: u32, mut eq: impl FnMut(u32) -> bool) -> Probe {
        debug_assert!(!self.slots.is_empty());
        debug_assert!(self.occupied < self.slots.len());
        let mask = self.slots.len() - 1;
        let mut slot = (hash as usize) & mask;
        loop {
            let entry = self.slots[slot];
            if entry.id == EMPTY_ID {
                return Probe::Vacant(slot);
            }
            if entry.hash == hash && eq(entry.id) {
                return Probe::Hit(entry.id);
            }
            slot = (slot + 1) & mask;
        }
    }

    /// Writes `id` into a [`Probe::Vacant`] slot, growing afterwards if that crossed the load
    /// factor. `id` must not be [`EMPTY_ID`].
    ///
    /// `slot` must come from this same table's most recent [`Self::probe`], with no intervening
    /// mutation of this table. See [`Probe::Vacant`].
    #[inline]
    pub(super) fn insert_at(&mut self, slot: usize, hash: u32, id: u32) {
        debug_assert_ne!(id, EMPTY_ID);
        debug_assert_eq!(self.slots[slot].id, EMPTY_ID);
        self.slots[slot] = Slot { hash, id };
        self.occupied += 1;
        self.grow_if_needed();
    }

    /// Inserts a payload known to be absent, growing when the table has no room.
    ///
    /// For bulk rebuilds, where the caller has already proved every key is distinct and sized
    /// the table with [`Self::with_capacity_for`]. An under-sized table costs a rehash here
    /// rather than failing.
    #[inline]
    pub(super) fn insert_new(&mut self, hash: u32, id: u32) {
        debug_assert_ne!(id, EMPTY_ID);
        // Grow first so the scan below always finds a vacancy. One doubling is always enough:
        // it takes the post-insert load to at most 35%.
        if (self.occupied + 1) * 10 >= self.slots.len() * 7 {
            self.grow();
        }
        let mask = self.slots.len() - 1;
        let mut slot = (hash as usize) & mask;
        while self.slots[slot].id != EMPTY_ID {
            slot = (slot + 1) & mask;
        }
        self.slots[slot] = Slot { hash, id };
        self.occupied += 1;
    }

    /// Doubles the table when occupancy reached 70% of the slots.
    #[inline]
    fn grow_if_needed(&mut self) {
        if self.occupied * 10 >= self.slots.len() * 7 {
            self.grow();
        }
    }

    #[cold]
    fn grow(&mut self) {
        let new_cap = (self.slots.len() * 2).max(MIN_SLOTS);
        let mask = new_cap - 1;
        let mut next = vec![Slot::EMPTY; new_cap];
        for slot in &self.slots {
            if slot.id == EMPTY_ID {
                continue;
            }
            let mut idx = (slot.hash as usize) & mask;
            while next[idx].id != EMPTY_ID {
                idx = (idx + 1) & mask;
            }
            next[idx] = *slot;
        }
        self.slots = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(i: u32) -> u32 {
        hash_bytes(&i.to_le_bytes())
    }

    #[test]
    fn probe_roundtrips_across_growth_and_rebuild() {
        let mut table = IndexTable::new();
        assert!(table.find(key(0), |_| true).is_none());
        table.ensure_allocated();

        for i in 0..100u32 {
            let hash = key(i);
            match table.probe(hash, |id| id == i) {
                Probe::Hit(id) => panic!("unexpected hit {id} while inserting {i}"),
                Probe::Vacant(slot) => table.insert_at(slot, hash, i),
            }
        }
        assert!(table.slot_count() > MIN_SLOTS);
        for i in 0..100u32 {
            assert_eq!(table.find(key(i), |id| id == i), Some(i));
        }

        let mut rebuilt = IndexTable::with_capacity_for(100);
        for i in 0..100u32 {
            rebuilt.insert_new(key(i), i);
        }
        for i in 0..100u32 {
            assert_eq!(rebuilt.find(key(i), |id| id == i), Some(i));
        }

        rebuilt.clear();
        assert!(!rebuilt.is_empty());
        assert_eq!(rebuilt.find(key(0), |_| true), None);
    }

    /// An under-sized `with_capacity_for` must not wedge `insert_new`'s linear scan. This is
    /// the `compact()` shape: the table is sized from a count that undershoots the inserts.
    #[test]
    fn insert_new_grows_when_capacity_undershoots_the_inserts() {
        let mut table = IndexTable::with_capacity_for(1);
        let n = table.slot_count() as u32 * 4;
        for i in 0..n {
            table.insert_new(key(i), i);
        }
        for i in 0..n {
            assert_eq!(table.find(key(i), |id| id == i), Some(i));
        }
    }

    /// Both insert paths must leave a vacant slot, or `probe` would scan forever.
    #[test]
    fn inserts_keep_the_table_below_full() {
        for bulk in [false, true] {
            let mut table = IndexTable::with_capacity_for(1);
            for i in 0..500u32 {
                if bulk {
                    table.insert_new(key(i), i);
                } else {
                    let hash = key(i);
                    match table.probe(hash, |id| id == i) {
                        Probe::Hit(id) => panic!("unexpected hit {id}"),
                        Probe::Vacant(slot) => table.insert_at(slot, hash, i),
                    }
                }
                assert!(
                    table.occupied < table.slot_count(),
                    "table full at {i} (bulk={bulk}): probe would not terminate"
                );
            }
            // A miss on a well-populated table must still return, not spin.
            assert_eq!(table.find(key(u32::MAX), |_| false), None);
        }
    }
}
