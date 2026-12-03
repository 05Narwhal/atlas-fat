// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! A folder held in memory for the writer: its bytes, where they lie on the
//! volume, and an index of its names and 8.3 aliases.

use std::collections::{HashMap, HashSet};

use crate::dir::{ENTRY_LEN, Lfn, Slot, classify};

/// Most entries a folder may hold (the FAT specification's 65 536: 2 MiB).
pub const MAX_ENTRIES: usize = 65_536;

/// One live name in a folder.
#[derive(Debug, Clone, Copy)]
pub struct Item {
    /// The first slot of its entries (the long-name entries, or the 8.3 one).
    pub first: usize,
    /// The slot of its 8.3 entry.
    pub short: usize,
}

/// A folder: `bytes` is the whole of it, `runs` says where on the volume.
pub struct Dir {
    /// The folder's first cluster; 0 for the root.
    pub key: u32,
    /// The clusters of its chain, in order (empty for a fixed FAT12/16 root).
    pub clusters: Vec<u32>,
    /// Its bytes.
    pub bytes: Vec<u8>,
    /// `(volume offset, length)` pieces of the bytes, in order, merged where
    /// they touch.
    pub runs: Vec<(u64, u64)>,
    /// Names, lower-cased, to their entries.
    pub items: HashMap<String, Item>,
    /// The 8.3 names in use, as stored.
    pub aliases: HashSet<[u8; 11]>,
    /// The first slot of the unused tail (a zero first byte).
    pub end: usize,
    /// No hole (a slot starting with 0xE5) lies below this slot.
    pub hint: usize,
}

/// The key a name has in [`Dir::items`].
pub fn fold(name: &str) -> String {
    name.chars().flat_map(char::to_lowercase).collect()
}

impl Dir {
    /// A folder from its bytes and layout, indexed.
    pub fn new(
        key: u32,
        clusters: Vec<u32>,
        bytes: Vec<u8>,
        runs: Vec<(u64, u64)>,
        fat32: bool,
    ) -> Self {
        let mut dir = Self {
            key,
            clusters,
            bytes,
            runs,
            items: HashMap::new(),
            aliases: HashSet::new(),
            end: 0,
            hint: 0,
        };
        dir.scan(fat32);
        dir
    }

    /// Slots in the folder's bytes.
    pub fn capacity(&self) -> usize {
        self.bytes.len() / ENTRY_LEN
    }

    /// The 32 bytes of `slot`.
    pub fn slot(&self, slot: usize) -> Option<&[u8]> {
        let at = slot.checked_mul(ENTRY_LEN)?;
        self.bytes.get(at..at.checked_add(ENTRY_LEN)?)
    }

    /// Reads the names and aliases from the bytes.
    pub fn scan(&mut self, _fat32: bool) {
        self.items.clear();
        self.aliases.clear();
        self.end = self.capacity();
        self.hint = 0;
        let mut lfn = Lfn::new();
        let mut run: Option<usize> = None;
        let mut name = String::new();
        let mut first_hole: Option<usize> = None;
        for i in 0..self.capacity() {
            let Some(slot) = self.slot(i) else { break };
            if slot.first() == Some(&0xE5) && first_hole.is_none() {
                first_hole = Some(i);
            }
            match classify(&mut lfn, slot) {
                Slot::End => {
                    self.end = i;
                    break;
                }
                Slot::Skip | Slot::Label(_) => run = None,
                Slot::Long => {
                    run.get_or_insert(i);
                }
                Slot::Entry => {
                    let raw =
                        <[u8; 11]>::try_from(slot.get(..11).unwrap_or(&[0; 11])).unwrap_or([0; 11]);
                    name.clear();
                    let long = lfn.name_into(&raw, &mut name);
                    if !long {
                        if let Some(entry) =
                            crate::dir::ShortEntry::parse(slot, crate::boot::FatKind::Fat16)
                        {
                            entry.short_name_into(&mut name);
                        }
                    }
                    let first = if long { run.unwrap_or(i) } else { i };
                    if !name.is_empty() {
                        self.items.insert(fold(&name), Item { first, short: i });
                    }
                    self.aliases.insert(raw);
                    lfn.reset();
                    run = None;
                }
            }
        }
        self.hint = first_hole.unwrap_or(self.end);
    }

    /// The first slot of a run of `n` free slots, in the folder as it is, or
    /// `None` when it has to grow.
    pub fn find_free(&self, n: usize) -> Option<usize> {
        let mut run = 0usize;
        let mut i = self.hint.min(self.end);
        // Step back over holes just below the hint so a run can start there.
        while i > 0 && self.slot(i - 1).is_some_and(|s| s.first() == Some(&0xE5)) {
            i -= 1;
        }
        while i < self.end {
            if self.slot(i).is_some_and(|s| s.first() == Some(&0xE5)) {
                run += 1;
                if run == n {
                    return Some(i + 1 - n);
                }
            } else {
                run = 0;
            }
            i += 1;
        }
        let start = self.end - run;
        (start + n <= self.capacity()).then_some(start)
    }

    /// Puts `entries` into the slots from `start` (in memory only).
    pub fn put(&mut self, start: usize, entries: &[[u8; ENTRY_LEN]]) {
        for (k, e) in entries.iter().enumerate() {
            let at = (start + k) * ENTRY_LEN;
            if let Some(dst) = self.bytes.get_mut(at..at + ENTRY_LEN) {
                dst.copy_from_slice(e);
            }
        }
        self.end = self.end.max(start + entries.len());
    }

    /// The pieces of the volume that hold the bytes `at..at + len`, as
    /// `(volume offset, range in the folder's bytes)`, in order.
    pub fn pieces(&self, at: usize, len: usize) -> Vec<(u64, std::ops::Range<usize>)> {
        let mut out = Vec::new();
        let mut base = 0u64;
        let (want_lo, want_hi) = (at as u64, (at + len) as u64);
        for &(disk, run_len) in &self.runs {
            let (lo, hi) = (base.max(want_lo), (base + run_len).min(want_hi));
            if lo < hi {
                out.push((disk + (lo - base), (lo as usize)..(hi as usize)));
            }
            base += run_len;
        }
        out
    }

    /// The slot that lies at volume offset `off`.
    pub fn slot_at(&self, off: u64) -> Option<usize> {
        let mut base = 0u64;
        for &(disk, run_len) in &self.runs {
            if off >= disk && off < disk + run_len {
                let within = base + (off - disk);
                return usize::try_from(within / ENTRY_LEN as u64).ok();
            }
            base += run_len;
        }
        None
    }

    /// The volume offset of `slot`.
    pub fn slot_offset(&self, slot: usize) -> Option<u64> {
        let at = (slot as u64) * ENTRY_LEN as u64;
        self.pieces(usize::try_from(at).ok()?, ENTRY_LEN)
            .first()
            .map(|p| p.0)
    }

    /// Adds `clusters`, each `size` bytes of zeros at the volume offset
    /// `disk_of(cluster)`, to the end of the folder (in memory only).
    pub fn extend(&mut self, added: &[(u32, u64)], size: u64) {
        for &(cluster, disk) in added {
            self.clusters.push(cluster);
            match self.runs.last_mut() {
                Some((d, l)) if *d + *l == disk => *l += size,
                _ => self.runs.push((disk, size)),
            }
            self.bytes.resize(self.bytes.len() + size as usize, 0);
        }
    }
}
