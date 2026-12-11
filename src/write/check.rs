// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The consistency check: the FAT's copies and marks, every folder from the
//! root, every chain, and the clusters nothing uses.
//!
//! A [`ProblemKind::Leftover`] is what a write that was cut off may leave and
//! `fsck.fat -a` puts right without losing a file's contents: lost clusters,
//! a FAT copy out of step, orphan long-name entries, the "not cleanly
//! unmounted" marks, a stale FSInfo count, and the one item listed under two
//! names that a cut-off rename leaves (the repair keeps the contents under
//! the first). Everything else is [`ProblemKind::Damage`].

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use atlas_fs_core::error::Result;
use atlas_fs_core::fs::{CheckReport, ProblemKind};
use atlas_fs_core::io::block::BlockSource;

use super::dirs::{MAX_ENTRIES, fold};
use super::{fs_info_offset, state_byte_offset};
use crate::boot::{self, FatKind, Geometry};
use crate::dir::{ENTRY_LEN, Lfn, ShortEntry, Slot, classify};
use crate::table::{FatTable, Next};

use ProblemKind::{Damage, Leftover};

/// Bytes of a FAT copy compared at once.
const PIECE: u64 = 64 * 1024;
/// FAT entries read at once.
const ENTRIES: u32 = 65_536;

/// Checks the FAT volume in `source`. Never writes. Fails only when the
/// volume cannot be read at all (its boot sector, its first FAT, a device
/// error).
pub fn check(source: Arc<dyn BlockSource>) -> Result<CheckReport> {
    run(source, false, &[])
}

/// As [`check`]. `mounted` says the volume is mounted writable by the caller:
/// its dirty marks are expected then.
pub(super) fn run(
    source: Arc<dyn BlockSource>,
    mounted: bool,
    reserved: &[Range<u64>],
) -> Result<CheckReport> {
    let mut sector = [0u8; boot::BOOT_LEN];
    let have = usize::try_from(source.len()).map_or(sector.len(), |l| l.min(sector.len()));
    if let Some(dst) = sector.get_mut(..have) {
        source.read_at(0, dst)?;
    }
    let geo = boot::parse(sector.get(..have).unwrap_or(&[]))?;
    let table = FatTable::load(Arc::clone(&source), &geo)?;
    let words = usize::try_from(geo.last_cluster() / 64)
        .unwrap_or(0)
        .saturating_add(1);
    let mut walk = Walk {
        source: &*source,
        geo: &geo,
        table: &table,
        used: vec![0u64; words],
        heads: HashMap::new(),
        folders: Vec::new(),
        report: CheckReport::default(),
    };
    walk.copies()?;
    walk.reserve(reserved);
    if !mounted {
        walk.marks(&sector)?;
    }
    walk.tree()?;
    walk.dot_dots();
    let free = walk.lost()?;
    walk.fs_info(free)?;
    Ok(walk.report)
}

/// The first entry that was found to name a chain.
struct Head {
    /// The entry's bytes apart from the name and its case bits.
    sig: [u8; 20],
    /// The folders (by first cluster, 0 for the root) that list it.
    parents: Vec<u32>,
}

/// A folder to read.
struct Folder {
    /// Its first cluster; 0 for the root.
    key: u32,
    clusters: Vec<u32>,
    /// What its `..` entry names.
    dot_dot: Option<u32>,
}

struct Walk<'a> {
    source: &'a dyn BlockSource,
    geo: &'a Geometry,
    table: &'a FatTable,
    /// One bit per cluster that a chain reached.
    used: Vec<u64>,
    heads: HashMap<u32, Head>,
    folders: Vec<Folder>,
    report: CheckReport,
}

/// The bytes of an entry that a rename keeps: all but the name and byte 12.
fn signature(slot: &[u8]) -> [u8; 20] {
    let mut sig = [0u8; 20];
    if let (Some(first), Some(attr)) = (sig.first_mut(), slot.get(11)) {
        *first = *attr;
    }
    if let (Some(dst), Some(src)) = (sig.get_mut(1..), slot.get(13..ENTRY_LEN)) {
        dst.copy_from_slice(src);
    }
    sig
}

impl Walk<'_> {
    fn add(&mut self, kind: ProblemKind, message: String) {
        self.report.add(kind, message);
    }

    /// Marks the clusters of `reserved` (BitLocker's, byte ranges of the volume) as reached, so that
    /// they are not lost; a file that claims one is then "in two chains".
    fn reserve(&mut self, reserved: &[Range<u64>]) {
        let size = u64::from(self.geo.cluster_size).max(1);
        for range in reserved {
            if range.is_empty() || range.start < self.geo.data_offset {
                continue;
            }
            let first = range
                .start
                .saturating_sub(self.geo.data_offset)
                .checked_div(size)
                .unwrap_or(0);
            let last = range
                .end
                .saturating_sub(1)
                .saturating_sub(self.geo.data_offset)
                .checked_div(size)
                .unwrap_or(0);
            for n in first..=last.min(u64::from(self.geo.cluster_count).saturating_sub(1)) {
                if let Some(c) = u32::try_from(n).ok().and_then(|n| n.checked_add(2)) {
                    self.take(c);
                }
            }
        }
    }

    /// Every FAT copy that is kept up to date equals the first.
    fn copies(&mut self) -> Result<()> {
        if self.geo.kind == FatKind::Fat32 && self.geo.ext_flags & 0x80 != 0 {
            return Ok(());
        }
        let mut first = vec![0u8; usize::try_from(PIECE).unwrap_or(0)];
        let mut other = first.clone();
        for copy in 1..u64::from(self.geo.fats) {
            let base = copy
                .checked_mul(self.geo.fat_len)
                .and_then(|o| o.checked_add(self.geo.fat_offset));
            let Some(base) = base.filter(|b| {
                b.checked_add(self.geo.fat_bytes)
                    .is_some_and(|end| end <= self.source.len())
            }) else {
                self.add(Damage, format!("FAT copy {copy} lies past the end"));
                continue;
            };
            let mut at = 0u64;
            while at < self.geo.fat_bytes {
                let take = self.geo.fat_bytes.saturating_sub(at).min(PIECE);
                let n = usize::try_from(take).unwrap_or(0);
                let (Some(a), Some(b)) = (first.get_mut(..n), other.get_mut(..n)) else {
                    break;
                };
                self.source
                    .read_at(self.geo.fat_offset.saturating_add(at), a)?;
                self.source.read_at(base.saturating_add(at), b)?;
                if a != b {
                    self.add(Leftover, format!("FAT copy {copy} differs from the first"));
                    break;
                }
                at = at.saturating_add(take);
            }
        }
        Ok(())
    }

    /// The "not cleanly unmounted" marks.
    fn marks(&mut self, sector: &[u8]) -> Result<()> {
        if state_byte_offset(self.geo, sector)
            .is_some_and(|at| sector.get(at).is_some_and(|b| b & 1 != 0))
        {
            self.add(Leftover, "the boot sector's dirty bit is set".into());
        }
        let clean = match self.geo.kind {
            FatKind::Fat12 => return Ok(()),
            FatKind::Fat16 => 0x8000,
            FatKind::Fat32 => 0x0800_0000,
        };
        if self.table.entry(1)? & clean == 0 {
            self.add(Leftover, "the FAT says not cleanly unmounted".into());
        }
        Ok(())
    }

    /// Marks `cluster` used; false when a chain had it already.
    fn take(&mut self, cluster: u32) -> bool {
        let bit = 1u64 << (cluster % 64);
        let word = usize::try_from(cluster / 64)
            .ok()
            .and_then(|i| self.used.get_mut(i));
        match word {
            Some(w) if *w & bit == 0 => {
                *w |= bit;
                true
            }
            _ => false,
        }
    }

    fn is_used(&self, cluster: u32) -> bool {
        usize::try_from(cluster / 64)
            .ok()
            .and_then(|i| self.used.get(i))
            .is_some_and(|w| w & (1u64 << (cluster % 64)) != 0)
    }

    /// Follows the chain from `first`, marking it. Returns its length and,
    /// when `keep` is set, its clusters (at most `keep` of them).
    fn chain(&mut self, first: u32, name: &str, keep: usize) -> Result<(u64, Vec<u32>)> {
        let mut count = 0u64;
        let mut kept = Vec::new();
        let mut cur = first;
        loop {
            if self.geo.cluster_offset(cur).is_none() {
                self.add(
                    Damage,
                    format!("{name}: cluster {cur} is outside the volume"),
                );
                break;
            }
            // Marked clusters are never walked again: loops end here.
            if !self.take(cur) {
                self.add(Damage, format!("{name}: cluster {cur} is in two chains"));
                break;
            }
            let next = self.table.next(cur)?;
            if matches!(next, Next::Free | Next::Bad | Next::Invalid(_)) {
                self.add(
                    Damage,
                    format!("{name}: the chain runs into {next:?} at cluster {cur}"),
                );
                break;
            }
            count = count.saturating_add(1);
            if kept.len() < keep {
                kept.push(cur);
            }
            match next {
                Next::Data(n) => cur = n,
                _ => break,
            }
        }
        Ok((count, kept))
    }

    fn cluster_size(&self) -> u64 {
        u64::from(self.geo.cluster_size)
    }

    /// The most clusters a folder may have.
    fn folder_clusters(&self) -> usize {
        let bytes = (MAX_ENTRIES as u64).saturating_mul(ENTRY_LEN as u64);
        usize::try_from(bytes.checked_div(self.cluster_size()).unwrap_or(0))
            .unwrap_or(0)
            .max(1)
    }

    fn tree(&mut self) -> Result<()> {
        let mut root = Vec::new();
        if self.geo.kind == FatKind::Fat32 {
            let first = self.geo.root_cluster;
            let (count, clusters) = self.chain(first, "the root folder", self.folder_clusters())?;
            if count > clusters.len() as u64 {
                self.add(Damage, "the root folder is over 65 536 entries".into());
            }
            root = clusters;
        }
        self.folders.push(Folder {
            key: 0,
            clusters: root,
            dot_dot: None,
        });
        // `folders` grows while it is read: each folder is added once, when
        // its chain is walked for the first time.
        let mut index = 0usize;
        while let Some(folder) = self.folders.get(index) {
            let (key, clusters) = (folder.key, folder.clusters.clone());
            let bytes = self.folder_bytes(key, &clusters)?;
            self.folder(index, key, &bytes)?;
            index = index.saturating_add(1);
        }
        Ok(())
    }

    fn folder_bytes(&mut self, key: u32, clusters: &[u32]) -> Result<Vec<u8>> {
        if key == 0 && self.geo.kind != FatKind::Fat32 {
            let mut bytes = vec![0u8; usize::try_from(self.geo.root_bytes).unwrap_or(0)];
            self.source.read_at(self.geo.root_offset, &mut bytes)?;
            return Ok(bytes);
        }
        let mut bytes = Vec::new();
        for &c in clusters {
            let Some(at) = self.geo.cluster_offset(c) else {
                break;
            };
            let old = bytes.len();
            bytes.resize(
                old.saturating_add(usize::try_from(self.geo.cluster_size).unwrap_or(0)),
                0,
            );
            if let Some(dst) = bytes.get_mut(old..) {
                self.source.read_at(at, dst)?;
            }
        }
        Ok(bytes)
    }

    /// The entries of the folder at `index`.
    fn folder(&mut self, index: usize, key: u32, bytes: &[u8]) -> Result<()> {
        let slots = bytes.as_chunks::<ENTRY_LEN>().0;
        if key != 0 {
            let dot = |i: usize, name: &[u8; 11]| {
                slots
                    .get(i)
                    .filter(|s| s.starts_with(name))
                    .and_then(|s| ShortEntry::parse(s, self.geo.kind))
                    .filter(ShortEntry::is_dir)
                    .map(|e| e.first_cluster)
            };
            let own = dot(0, b".          ");
            let up = dot(1, b"..         ");
            if own != Some(key) {
                self.add(Damage, format!("folder {key}: its `.` entry is wrong"));
            }
            if up.is_none() {
                self.add(Damage, format!("folder {key}: it has no `..` entry"));
            }
            if let Some(f) = self.folders.get_mut(index) {
                f.dot_dot = up;
            }
        }
        let mut lfn = Lfn::new();
        // Long-name entries since the last other slot.
        let mut run = 0usize;
        let mut orphans = 0usize;
        let mut shorts: HashMap<[u8; 11], ([u8; 20], u32)> = HashMap::new();
        let mut longs: HashSet<String> = HashSet::new();
        let mut name = String::new();
        for slot in slots {
            match classify(&mut lfn, slot) {
                Slot::End => break,
                Slot::Long => {
                    run = run.saturating_add(1);
                    continue;
                }
                Slot::Skip | Slot::Label(_) => {
                    orphans = orphans.saturating_add(run);
                }
                Slot::Entry => {
                    let Some(entry) = ShortEntry::parse(slot, self.geo.kind) else {
                        break;
                    };
                    name.clear();
                    let long = lfn.name_into(&entry.raw_name, &mut name);
                    if !long {
                        entry.short_name_into(&mut name);
                        if run > 0 {
                            // A whole long name for another 8.3 name is
                            // something no cut leaves; a partial run is.
                            if lfn.is_complete() {
                                self.add(
                                    Damage,
                                    format!("{name}: the long name's checksum is wrong"),
                                );
                            } else {
                                orphans = orphans.saturating_add(run);
                            }
                        }
                    }
                    let sig = signature(slot);
                    let first = entry.first_cluster;
                    // Two entries of one folder with one name.
                    let twin = shorts.insert(entry.raw_name, (sig, first));
                    let long_twice = !longs.insert(fold(&name));
                    match twin {
                        Some(t) if t == (sig, first) => {
                            self.add(Leftover, format!("{name}: listed twice"));
                            lfn.reset();
                            run = 0;
                            continue;
                        }
                        Some(_) => self.add(Damage, format!("{name}: two items have this name")),
                        None if long_twice && !self.is_twin(first, &sig) => {
                            self.add(Damage, format!("{name}: two items have this name"));
                        }
                        None => {}
                    }
                    self.entry(key, &entry, sig, &name)?;
                    lfn.reset();
                }
            }
            run = 0;
        }
        orphans = orphans.saturating_add(run);
        if orphans > 0 {
            self.add(
                Leftover,
                format!("folder {key}: {orphans} long-name entries belong to nothing"),
            );
        }
        Ok(())
    }

    /// True when an earlier entry with the same bytes names `first`.
    fn is_twin(&self, first: u32, sig: &[u8; 20]) -> bool {
        first >= 2 && self.heads.get(&first).is_some_and(|h| h.sig == *sig)
    }

    fn entry(&mut self, parent: u32, e: &ShortEntry, sig: [u8; 20], name: &str) -> Result<()> {
        self.report.checked = self.report.checked.saturating_add(1);
        let first = e.first_cluster;
        if first == 0 {
            if e.is_dir() {
                self.add(Damage, format!("{name}: a folder with no cluster"));
            } else if e.size != 0 {
                self.add(Damage, format!("{name}: {} bytes and no cluster", e.size));
            }
            return Ok(());
        }
        if let Some(head) = self.heads.get_mut(&first)
            && head.sig == sig
        {
            head.parents.push(parent);
            self.add(
                Leftover,
                format!("{name}: the same item is listed under two names"),
            );
            return Ok(());
        }
        let keep = if e.is_dir() {
            self.folder_clusters()
        } else {
            0
        };
        let (count, clusters) = self.chain(first, name, keep)?;
        self.heads.insert(
            first,
            Head {
                sig,
                parents: vec![parent],
            },
        );
        if e.is_dir() {
            if count > clusters.len() as u64 {
                self.add(Damage, format!("{name}: a folder over 65 536 entries"));
            }
            if !clusters.is_empty() {
                self.folders.push(Folder {
                    key: first,
                    clusters,
                    dot_dot: None,
                });
            }
            return Ok(());
        }
        let need = u64::from(e.size).div_ceil(self.cluster_size().max(1));
        if count < need {
            self.add(
                Damage,
                format!("{name}: {} bytes in a chain of {count} clusters", e.size),
            );
        } else if count > need {
            self.add(
                Leftover,
                format!("{name}: its chain is longer than its size"),
            );
        }
        Ok(())
    }

    /// Each folder's `..` names a folder that lists it. (A folder listed twice
    /// by a cut-off move may name either.)
    fn dot_dots(&mut self) {
        let root = self.geo.root_cluster;
        let fat32 = self.geo.kind == FatKind::Fat32;
        let wrong: Vec<u32> = self
            .folders
            .iter()
            .filter(|f| f.key != 0)
            .filter(|f| {
                let Some(up) = f.dot_dot else {
                    return false;
                };
                let up = if fat32 && up == root { 0 } else { up };
                !self
                    .heads
                    .get(&f.key)
                    .is_some_and(|h| h.parents.contains(&up))
            })
            .map(|f| f.key)
            .collect();
        for key in wrong {
            self.add(
                Damage,
                format!("folder {key}: its `..` names another folder"),
            );
        }
    }

    /// Reports the clusters in use that no chain reached, and returns the
    /// free ones.
    fn lost(&mut self) -> Result<u64> {
        let bad = match self.geo.kind {
            FatKind::Fat12 => 0x0FF7,
            FatKind::Fat16 => 0xFFF7,
            FatKind::Fat32 => 0x0FFF_FFF7,
        };
        let end = self.geo.last_cluster().saturating_add(1);
        let (mut at, mut free, mut lost) = (2u32, 0u64, 0u64);
        let mut values = Vec::new();
        while at < end {
            let take = end.saturating_sub(at).min(ENTRIES);
            values.clear();
            self.table.values(at, take, &mut values)?;
            for (i, &v) in values.iter().enumerate() {
                let cluster = at.saturating_add(u32::try_from(i).unwrap_or(0));
                if v == 0 {
                    free = free.saturating_add(1);
                } else if v != bad && !self.is_used(cluster) {
                    lost = lost.saturating_add(1);
                }
            }
            at = at.saturating_add(take);
        }
        if lost > 0 {
            self.add(
                Leftover,
                format!("{lost} clusters in use belong to nothing"),
            );
        }
        Ok(free)
    }

    /// FAT32's FSInfo free count is right, or says it is unknown.
    fn fs_info(&mut self, free: u64) -> Result<()> {
        let Some(at) = fs_info_offset(self.source, self.geo)? else {
            return Ok(());
        };
        let mut word = [0u8; 4];
        self.source.read_at(at.saturating_add(488), &mut word)?;
        let said = u32::from_le_bytes(word);
        if said != u32::MAX && u64::from(said) != free {
            self.add(
                Leftover,
                format!("FSInfo says {said} clusters are free; {free} are"),
            );
        }
        Ok(())
    }
}
