// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Writing FAT12, FAT16 and FAT32 volumes.
//!
//! [`mount_writable`] gives a [`FatWrite`]: the volume as a [`FileSystem`]
//! (the reader of this crate, sharing the writer's table) and as a
//! [`FileSystemWrite`].
//!
//! **Crash order.** FAT has no journal, so every operation orders its writes
//! so that a cut leaves only what a checker repairs without losing a file:
//! clusters are marked in the FAT before data is written, data before the
//! folder entry, and the entry set is written last (its 8.3 entry is its
//! last 32 bytes; a set inside one sector is one write). A remove marks the
//! 8.3 entry deleted first and frees the chain after. A rename writes the new
//! entries before it deletes the old ones, so a cut shows the file twice at
//! worst. The volume is marked not cleanly unmounted (FAT[1] and the boot
//! sector's state byte) while it is mounted writable, and
//! [`FileSystemWrite::close`] clears the marks.
//!
//! **Node ids.** A node id is the volume offset of the file's 8.3 entry, as
//! in the reader. A rename or move that has to put the entries somewhere else
//! gives the file a new id; the id of a renamed file is looked up again by
//! name.

mod check;
mod dirs;
pub mod names;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::ops::{ControlFlow, Range};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

pub use check::check;

use atlas_fs_core::error::{CorruptKind, Corruption, Error, IoContext, Location, Result};
use atlas_fs_core::fs::{
    AllocationMap, Allowed, CheckReport, DirStream, Extent, FileAttributes, FileSystem,
    FileSystemWrite, Metadata, NewTimes, NodeId, SetTimes, Stream, Timestamp, VolumeInfo,
    WriteSupport,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};

use crate::Fat;
use crate::boot::{self, FatKind, Geometry};
use crate::dir::{ATTR_DIRECTORY, ATTR_HIDDEN, ATTR_READ_ONLY, ATTR_SYSTEM, ENTRY_LEN, ShortEntry};
use crate::table::{FatTable, Next};
use dirs::{Dir, MAX_ENTRIES, fold};
use names::{Planned, lfn_entries, plan, slots_for};

const ATTR_ARCHIVE: u8 = 0x20;
/// Bytes of file data written at once.
const CHUNK: usize = 1 << 20;
/// Folders kept in memory besides the root.
const KEEP_DIRS: usize = 8;

/// How the volume is mounted for writing.
#[derive(Debug, Clone, Default)]
pub struct WriteOptions {
    /// Seconds to add to UTC for the local time FAT stores.
    pub utc_offset_secs: i32,
    /// Byte ranges of the volume that something else keeps: BitLocker To Go's three metadata
    /// blocks and the stored copy of its first sectors, when the volume is the one inside
    /// BitLocker. Windows keeps each as a file under `System Volume Information` (`FVE2.{...}`,
    /// measured, Windows 11), so the allocator never hands them out; mounting refuses a volume
    /// where one is free in the FAT, which would let a write overwrite BitLocker's data.
    pub reserved: Vec<Range<u64>>,
}

impl WriteOptions {
    /// Options for a volume in the time zone `utc_offset_secs` east of UTC.
    pub fn new(utc_offset_secs: i32) -> Self {
        Self {
            utc_offset_secs,
            reserved: Vec::new(),
        }
    }

    /// The same options for a volume inside BitLocker, whose `reserved` ranges (of the decrypted
    /// volume) must be in use in the file system.
    #[must_use]
    pub fn under_bitlocker(mut self, reserved: Vec<Range<u64>>) -> Self {
        self.reserved = reserved;
        self
    }
}

/// The clusters of the data area that the byte `range` touches. A range in the reserved sectors or
/// the FAT or past the data area is refused: the writer cannot keep a write out of it.
fn reserved_clusters(geo: &Geometry, range: &Range<u64>) -> Result<Vec<u32>> {
    if range.is_empty() {
        return Ok(Vec::new());
    }
    let size = u64::from(geo.cluster_size).max(1);
    let end = u64::from(geo.cluster_count)
        .checked_mul(size)
        .and_then(|n| n.checked_add(geo.data_offset))
        .ok_or_else(|| refuse("the volume's data area does not fit"))?;
    if range.start < geo.data_offset || range.end > end {
        return Err(refuse(
            "BitLocker's reserved space is outside the file system's data area",
        ));
    }
    let first = range
        .start
        .saturating_sub(geo.data_offset)
        .checked_div(size)
        .unwrap_or(0);
    let last = range
        .end
        .saturating_sub(1)
        .saturating_sub(geo.data_offset)
        .checked_div(size)
        .unwrap_or(0);
    (first..=last)
        .map(|n| {
            u32::try_from(n)
                .ok()
                .and_then(|n| n.checked_add(2))
                .ok_or_else(|| refuse("BitLocker's reserved space is outside the data area"))
        })
        .collect()
}

fn refuse(reason: &'static str) -> Error {
    Error::ReadOnly {
        reason: reason.into(),
    }
}

fn corrupt(what: &'static str, kind: CorruptKind) -> Error {
    Corruption::new(what, Location::Unspecified, kind).into()
}

/// A date as FAT stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stamp {
    date: u16,
    time: u16,
    /// Tenths of... hundredths of a second, 0..=199, on top of `time`.
    centi: u8,
}

// Days since 1970-01-01 to a civil date (Howard Hinnant's civil_from_days).
#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

#[allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss
)]
fn stamp_of(ts: Timestamp, offset: i32) -> Stamp {
    let local = ts.unix_seconds().saturating_add(i64::from(offset));
    let (days, secs) = (local.div_euclid(86_400), local.rem_euclid(86_400));
    let (y, m, d) = civil_from_days(days);
    if y < 1980 {
        return Stamp {
            date: (1 << 5) | 1,
            time: 0,
            centi: 0,
        };
    }
    if y > 2107 {
        return Stamp {
            date: (127 << 9) | (12 << 5) | 31,
            time: (23 << 11) | (59 << 5) | 29,
            centi: 0,
        };
    }
    let (h, mi, s) = (
        (secs / 3600) as u16,
        ((secs / 60) % 60) as u16,
        (secs % 60) as u16,
    );
    Stamp {
        date: (((y - 1980) as u16) << 9) | ((m as u16) << 5) | d as u16,
        time: (h << 11) | (mi << 5) | (s / 2),
        centi: ((s % 2) * 100 + (ts.subsec_nanos() / 10_000_000) as u16) as u8,
    }
}

struct State {
    dirs: HashMap<u32, Dir>,
    /// Folder cluster to the key of the folder that owns it.
    owners: HashMap<u32, u32>,
    /// Where to look for free clusters first.
    hint: u32,
    /// Free clusters, kept as operations change them.
    free: u64,
    closed: bool,
}

/// A FAT volume mounted for writing.
pub struct FatWrite {
    reader: Fat,
    target: Arc<dyn BlockTarget>,
    geo: Geometry,
    table: Arc<FatTable>,
    opts: WriteOptions,
    /// FAT32: the FSInfo sector's volume offset, when its signatures hold.
    fs_info: Option<u64>,
    state: Mutex<State>,
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<FatWrite>();
};

/// Mounts the FAT volume in `target` for writing. Nothing is written to a
/// volume that is refused; a volume that is mounted gets the "not cleanly
/// unmounted" marks (and an unknown free count in its FSInfo) until
/// [`FileSystemWrite::close`].
///
/// Refused, with a reason: a volume not cleanly unmounted (a checker has to
/// run first), a FAT32 of a later version than 0, one whose FATs are not
/// mirrored and whose active FAT is not the first, and a medium shorter than
/// the volume.
pub fn mount_writable(target: Arc<dyn BlockTarget>, opts: WriteOptions) -> Result<FatWrite> {
    let writer = open_checked(target, opts)?;
    writer.set_dirty(true)?;
    Ok(writer)
}

/// A view of a source that refuses every write, so that [`write_check`] cannot write.
struct ReadOnlyView(Arc<dyn BlockSource>);

impl BlockSource for ReadOnlyView {
    fn len(&self) -> u64 {
        self.0.len()
    }
    fn sector_size(&self) -> u32 {
        self.0.sector_size()
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.0.read_at(offset, buf)
    }
}

impl BlockTarget for ReadOnlyView {
    fn write_at(&self, _: u64, _: &[u8]) -> Result<()> {
        Err(refuse("this view only reads"))
    }
    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

/// Why the FAT volume in `source` cannot be written, by reading only: the refusals of
/// [`mount_writable`] (not removed cleanly, an unknown FAT32 version, a second FAT kept as the
/// active one, a medium shorter than the volume), without the "not cleanly unmounted" marks it
/// then writes. `Ok` when writing can be turned on.
///
/// # Errors
///
/// The reason the volume is refused, as [`mount_writable`] gives it.
pub fn write_check(source: Arc<dyn BlockSource>) -> Result<()> {
    open_checked(Arc::new(ReadOnlyView(source)), WriteOptions::default()).map(|_| ())
}

/// Everything [`mount_writable`] does before it marks the volume dirty.
fn open_checked(target: Arc<dyn BlockTarget>, opts: WriteOptions) -> Result<FatWrite> {
    let source: Arc<dyn BlockSource> = target.clone();
    let mut sector = [0u8; boot::BOOT_LEN];
    let have = usize::try_from(source.len()).map_or(sector.len(), |l| l.min(sector.len()));
    if let Some(dst) = sector.get_mut(..have) {
        source.read_at(0, dst)?;
    }
    let geo = boot::parse(sector.get(..have).unwrap_or(&[]))?;
    let volume_bytes = geo
        .total_sectors
        .checked_mul(u64::from(geo.bytes_per_sector))
        .ok_or_else(|| {
            corrupt(
                "FAT boot sector",
                CorruptKind::Overflow {
                    field: "total sectors",
                },
            )
        })?;
    if volume_bytes > source.len() {
        return Err(refuse(
            "the device or image is shorter than the volume says",
        ));
    }
    if geo.kind == FatKind::Fat32 {
        if geo.fs_version != 0 {
            return Err(refuse(
                "this FAT32 volume has a version Disk Atlas does not know",
            ));
        }
        if geo.ext_flags & 0x80 != 0 && geo.ext_flags & 0x0F != 0 {
            return Err(refuse("the volume keeps its second FAT as the active one"));
        }
    }
    let table = Arc::new(FatTable::load(Arc::clone(&source), &geo)?);
    let root = if geo.kind == FatKind::Fat32 {
        geo.cluster_offset(geo.root_cluster)
            .map_or(0, |at| at.saturating_add(1))
    } else {
        0
    };
    let reader = Fat::from_parts(Arc::clone(&source), geo.clone(), Arc::clone(&table), root);
    let state_at = state_byte_offset(&geo, &sector);
    let bpb_dirty = state_at.is_some_and(|at| sector.get(at).is_some_and(|b| b & 1 != 0));
    let fat_dirty = match geo.kind {
        FatKind::Fat12 => false,
        FatKind::Fat16 => table.entry(1)? & 0x8000 == 0,
        FatKind::Fat32 => table.entry(1)? & 0x0800_0000 == 0,
    };
    if bpb_dirty || fat_dirty {
        return Err(refuse(
            "the volume was not removed cleanly: run Windows' disk check on it first",
        ));
    }
    for range in &opts.reserved {
        for cluster in reserved_clusters(&geo, range)? {
            if table.entry(cluster)? == 0 {
                return Err(refuse(
                    "BitLocker's reserved space is free in the file system, so writing could overwrite it",
                ));
            }
        }
    }
    let fs_info = fs_info_offset(&*source, &geo)?;
    let free = table.count_free_scan()?;
    let writer = FatWrite {
        reader,
        target,
        geo,
        table,
        opts,
        fs_info,
        state: Mutex::new(State {
            dirs: HashMap::new(),
            owners: HashMap::new(),
            hint: 2,
            free,
            closed: false,
        }),
    };
    Ok(writer)
}

/// The boot sector offset of the state byte, when its extended boot
/// signature is there.
fn state_byte_offset(geo: &Geometry, sector: &[u8]) -> Option<usize> {
    let (state, sig) = if geo.kind == FatKind::Fat32 {
        (0x41, 0x42)
    } else {
        (0x25, 0x26)
    };
    matches!(sector.get(sig), Some(0x28 | 0x29)).then_some(state)
}

/// The volume offset of the FSInfo sector of a FAT32 volume whose three
/// signatures hold.
fn fs_info_offset(source: &dyn BlockSource, geo: &Geometry) -> Result<Option<u64>> {
    if geo.kind != FatKind::Fat32 || geo.fs_info_sector == 0 || geo.fs_info_sector >= 32 {
        return Ok(None);
    }
    let at = u64::from(geo.fs_info_sector).saturating_mul(u64::from(geo.bytes_per_sector));
    if at.saturating_add(512) > source.len() {
        return Ok(None);
    }
    let mut s = [0u8; 512];
    source.read_at(at, &mut s)?;
    let word = |o: usize| {
        s.get(o..o.saturating_add(4))
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map_or(0, u32::from_le_bytes)
    };
    let ok = word(0) == 0x4161_5252 && word(484) == 0x6141_7272 && word(508) == 0xAA55_0000;
    Ok(ok.then_some(at))
}

impl FatWrite {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cluster_size(&self) -> u64 {
        u64::from(self.geo.cluster_size)
    }

    fn cluster_bytes(&self) -> usize {
        usize::try_from(self.geo.cluster_size).unwrap_or(0)
    }

    fn fat32(&self) -> bool {
        self.geo.kind == FatKind::Fat32
    }

    fn eoc(&self) -> u32 {
        match self.geo.kind {
            FatKind::Fat12 => 0x0FFF,
            FatKind::Fat16 => 0xFFFF,
            FatKind::Fat32 => 0x0FFF_FFFF,
        }
    }

    fn write(&self, at: u64, bytes: &[u8]) -> Result<()> {
        self.target.write_at(at, bytes)
    }

    /// Writes FAT spans to every copy that is kept up to date.
    fn persist(&self, spans: &[(u64, Vec<u8>)]) -> Result<()> {
        let copies = if self.fat32() && self.geo.ext_flags & 0x80 != 0 {
            1
        } else {
            self.geo.fats
        };
        for copy in 0..copies {
            let base = u64::from(copy)
                .saturating_mul(self.geo.fat_len)
                .saturating_add(self.geo.fat_offset);
            for (pos, bytes) in spans {
                self.write(base.saturating_add(*pos), bytes)?;
            }
        }
        Ok(())
    }

    fn edit_fat(&self, edits: &[(u32, u32)]) -> Result<()> {
        let spans = self.table.apply(edits)?;
        self.persist(&spans)
    }

    /// Sets or clears the "not cleanly unmounted" marks.
    fn set_dirty(&self, dirty: bool) -> Result<()> {
        if self.geo.kind != FatKind::Fat12 {
            let clean = if self.fat32() { 0x0800_0000 } else { 0x8000 };
            let v = self.table.entry(1)?;
            self.edit_fat(&[(1, if dirty { v & !clean } else { v | clean })])?;
        }
        let mut sector = [0u8; boot::BOOT_LEN];
        self.target.read_at(0, &mut sector)?;
        if let Some(at) = state_byte_offset(&self.geo, &sector)
            && let Some(&b) = sector.get(at)
        {
            let new = if dirty { b | 1 } else { b & !1 };
            if new != b {
                self.write(at as u64, &[new])?;
            }
        }
        if let Some(info) = self.fs_info
            && dirty
        {
            self.write(info.saturating_add(488), &0xFFFF_FFFFu32.to_le_bytes())?;
        }
        Ok(())
    }

    /// A write after [`FileSystemWrite::close`] (the app closes a volume that has been quiet for
    /// a while and keeps writing on): the volume is marked not cleanly unmounted again before
    /// anything is written, as at the mount.
    fn reopen(&self, st: &mut State) -> Result<()> {
        if st.closed {
            self.set_dirty(true)?;
            st.closed = false;
        }
        Ok(())
    }

    // ---- folders ----

    fn first_cluster_of(&self, key: u32) -> u32 {
        if key == 0 { self.geo.root_cluster } else { key }
    }

    /// The clusters of the chain from `first`, up to the most a folder holds.
    fn walk_chain(&self, first: u32) -> Result<Vec<u32>> {
        let most = (2u64 << 20)
            .checked_div(self.cluster_size())
            .unwrap_or(0)
            .saturating_add(1);
        let mut out = Vec::new();
        let mut cur = first;
        loop {
            out.push(cur);
            if out.len() as u64 > most {
                return Err(Error::unsupported("a folder over 65 536 entries"));
            }
            match self.table.next(cur)? {
                Next::End => return Ok(out),
                Next::Data(n) => cur = n,
                _ => {
                    return Err(corrupt(
                        "cluster chain",
                        CorruptKind::Other(
                            "a folder's chain runs into a free, bad or invalid cluster",
                        ),
                    ));
                }
            }
        }
    }

    fn load_dir(&self, st: &mut State, key: u32) -> Result<()> {
        if st.dirs.contains_key(&key) {
            return Ok(());
        }
        let dir = if key == 0 && !self.fat32() {
            let mut bytes = vec![0u8; usize::try_from(self.geo.root_bytes).unwrap_or(0)];
            self.target.read_at(self.geo.root_offset, &mut bytes)?;
            Dir::new(
                Vec::new(),
                bytes,
                vec![(self.geo.root_offset, self.geo.root_bytes)],
                false,
            )
        } else {
            let clusters = self.walk_chain(self.first_cluster_of(key))?;
            let mut runs: Vec<(u64, u64)> = Vec::new();
            for &c in &clusters {
                let disk = self.geo.cluster_offset(c).ok_or_else(|| {
                    corrupt(
                        "cluster chain",
                        CorruptKind::Other("a cluster outside the volume"),
                    )
                })?;
                match runs.last_mut() {
                    Some((d, l)) if d.checked_add(*l) == Some(disk) => {
                        *l = l.saturating_add(self.cluster_size());
                    }
                    _ => runs.push((disk, self.cluster_size())),
                }
            }
            let total = runs.iter().fold(0u64, |sum, r| sum.saturating_add(r.1));
            let mut bytes = vec![0u8; usize::try_from(total).unwrap_or(0)];
            let mut at = 0usize;
            for &(disk, len) in &runs {
                let len = usize::try_from(len).unwrap_or(0);
                if let Some(dst) = bytes.get_mut(at..at.saturating_add(len)) {
                    self.target.read_at(disk, dst)?;
                }
                at = at.saturating_add(len);
            }
            for &c in &clusters {
                st.owners.insert(c, key);
            }
            Dir::new(clusters, bytes, runs, true)
        };
        st.dirs.insert(key, dir);
        Ok(())
    }

    /// Drops folders from memory beyond [`KEEP_DIRS`].
    fn trim(&self, st: &mut State) {
        if st.dirs.len() > KEEP_DIRS + 1 {
            st.dirs.retain(|&k, _| k == 0);
        }
    }

    /// The folder (its key) whose bytes hold the volume offset `off`.
    fn owner_of(&self, st: &mut State, off: u64) -> Result<u32> {
        if !self.fat32()
            && off
                .checked_sub(self.geo.root_offset)
                .is_some_and(|within| within < self.geo.root_bytes)
        {
            return Ok(0);
        }
        let cluster_at = |off: u64| -> Option<u32> {
            let rel = off.checked_sub(self.geo.data_offset)?;
            u32::try_from(rel.checked_div(self.cluster_size())?)
                .ok()?
                .checked_add(2)
        };
        let want = cluster_at(off).ok_or(Error::NotFound { node: off })?;
        if let Some(&k) = st.owners.get(&want) {
            return Ok(k);
        }
        // Not known yet: walk the folders from the root, remembering whose
        // clusters are whose, until the cluster turns up.
        let mut queue = vec![0u32];
        let mut seen = 0usize;
        while let Some(key) = queue.pop() {
            seen = seen.saturating_add(1);
            if seen > 1 << 20 {
                break;
            }
            let was_loaded = st.dirs.contains_key(&key);
            self.load_dir(st, key)?;
            if let Some(dir) = st.dirs.get(&key) {
                for item in dir.items.values() {
                    let Some(slot) = dir.slot(item.short) else {
                        continue;
                    };
                    if let Some(e) = ShortEntry::parse(slot, self.geo.kind)
                        && e.is_dir()
                        && e.first_cluster >= 2
                        && !st.owners.contains_key(&e.first_cluster)
                    {
                        queue.push(e.first_cluster);
                    }
                }
            }
            if key != 0 && !was_loaded {
                st.dirs.remove(&key);
            }
            if let Some(&k) = st.owners.get(&want) {
                return Ok(k);
            }
        }
        Err(Error::NotFound { node: off })
    }

    fn dir_key(&self, node: NodeId) -> Result<u32> {
        if node.0 == self.reader.root().0 {
            return Ok(0);
        }
        let e = self.reader.short_entry(node)?;
        if !e.is_dir() {
            return Err(Error::NotADirectory { node: node.0 });
        }
        if e.first_cluster < 2 {
            return Err(corrupt(
                "directory entry",
                CorruptKind::Other("a folder with no cluster"),
            ));
        }
        Ok(e.first_cluster)
    }

    /// Where `node` lives: its folder's key, its slot, and its entry.
    fn locate(&self, st: &mut State, node: NodeId) -> Result<(u32, usize, ShortEntry)> {
        let entry = self.reader.short_entry(node)?;
        let key = self.owner_of(st, node.0)?;
        self.load_dir(st, key)?;
        let dir = st.dirs.get(&key).ok_or(Error::NotFound { node: node.0 })?;
        let slot = dir
            .slot_at(node.0)
            .ok_or(Error::NotFound { node: node.0 })?;
        Ok((key, slot, entry))
    }

    // ---- space ----

    /// Takes `n` free clusters, links them into a chain ending in the
    /// end-of-chain mark, and writes the FAT.
    fn alloc(&self, st: &mut State, n: u64) -> Result<Vec<u32>> {
        if n == 0 {
            return Ok(Vec::new());
        }
        if n > st.free {
            return Err(Error::NoSpace {
                needed: n.saturating_mul(self.cluster_size()),
                free: st.free.saturating_mul(self.cluster_size()),
                what: "volume full",
            });
        }
        let last = self.geo.last_cluster().saturating_add(1);
        let mut runs = self.table.free_runs(st.hint, last, n)?;
        let got: u64 = runs.iter().map(|r| u64::from(r.1)).sum();
        if got < n {
            let more = self.table.free_runs(2, st.hint, n.saturating_sub(got))?;
            runs.extend(more);
        }
        let mut clusters: Vec<u32> = Vec::new();
        for (first, len) in runs {
            for c in first..first.saturating_add(len) {
                if (clusters.len() as u64) < n {
                    clusters.push(c);
                }
            }
        }
        if (clusters.len() as u64) < n {
            return Err(Error::NoSpace {
                needed: n,
                free: clusters.len() as u64,
                what: "volume full",
            });
        }
        let Some(&end) = clusters.last() else {
            return Ok(clusters);
        };
        let mut edits: Vec<(u32, u32)> = clusters
            .iter()
            .zip(clusters.iter().skip(1))
            .map(|(&a, &b)| (a, b))
            .collect();
        edits.push((end, self.eoc()));
        self.edit_fat(&edits)?;
        st.free = st.free.saturating_sub(n);
        st.hint = end.saturating_add(1);
        if st.hint > self.geo.last_cluster() {
            st.hint = 2;
        }
        Ok(clusters)
    }

    /// One free cluster, marked as the end of its own chain.
    fn alloc_one(&self, st: &mut State) -> Result<u32> {
        self.alloc(st, 1)?.first().copied().ok_or(Error::NoSpace {
            needed: self.cluster_size(),
            free: 0,
            what: "volume full",
        })
    }

    /// Frees the chain from `first` (the whole of it, or what of it is sound).
    fn free_chain(&self, st: &mut State, first: u32) -> Result<()> {
        let mut edits: Vec<(u32, u32)> = Vec::new();
        let mut cur = first;
        while self.geo.cluster_offset(cur).is_some()
            && (edits.len() as u64) <= u64::from(self.geo.cluster_count)
        {
            edits.push((cur, 0));
            match self.table.next(cur)? {
                Next::Data(n) => cur = n,
                _ => break,
            }
        }
        if edits.is_empty() {
            return Ok(());
        }
        self.edit_fat(&edits)?;
        st.free = st.free.saturating_add(edits.len() as u64);
        st.hint = st.hint.min(first).max(2);
        Ok(())
    }

    fn offset_of(&self, cluster: u32) -> Result<u64> {
        self.geo.cluster_offset(cluster).ok_or_else(|| {
            corrupt(
                "cluster chain",
                CorruptKind::Other("a cluster outside the volume"),
            )
        })
    }

    /// Streams `len` bytes from `data` into `clusters` (zero-padded to the
    /// end of the last one).
    fn write_data(
        &self,
        clusters: &[u32],
        data: &mut dyn std::io::Read,
        len: u64,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let cs = self.cluster_bytes().max(1);
        // Clusters written in one go.
        let most = CHUNK.checked_div(cs).unwrap_or(1).max(1);
        let mut buf = vec![0u8; most.saturating_mul(cs)];
        let mut done = 0u64;
        let mut rest = clusters;
        while let Some(&head) = rest.first() {
            // A run of clusters that follow each other on the volume.
            let run = rest
                .iter()
                .zip(rest.iter().skip(1))
                .take(most.saturating_sub(1))
                .take_while(|&(&a, &b)| a.checked_add(1) == Some(b))
                .count()
                .saturating_add(1);
            let span = run.saturating_mul(cs);
            let want = (span as u64).min(len.saturating_sub(done));
            let piece = buf.get_mut(..span).unwrap_or(&mut []);
            let take = usize::try_from(want).unwrap_or(0).min(piece.len());
            let (filled, zero) = piece.split_at_mut(take);
            data.read_exact(filled).map_err(|e| {
                Error::io(
                    IoContext::Read {
                        offset: done,
                        len: want,
                    },
                    e,
                )
            })?;
            zero.fill(0);
            self.write(self.offset_of(head)?, piece)?;
            done = done.saturating_add(want);
            if progress(done).is_break() {
                return Err(Error::Cancelled);
            }
            rest = rest.get(run..).unwrap_or(&[]);
        }
        Ok(())
    }

    // ---- entries ----

    fn now(&self) -> Timestamp {
        Timestamp::from_system_time(std::time::SystemTime::now())
    }

    fn stamp(&self, t: Option<Timestamp>) -> Stamp {
        stamp_of(t.unwrap_or_else(|| self.now()), self.opts.utc_offset_secs)
    }

    #[allow(clippy::too_many_arguments)]
    fn entry_bytes(
        &self,
        p: &Planned,
        attr: u8,
        first: u32,
        size: u32,
        created: Stamp,
        modified: Stamp,
    ) -> [u8; ENTRY_LEN] {
        let mut e = [0u8; ENTRY_LEN];
        e[..11].copy_from_slice(&p.short);
        e[11] = attr;
        e[12] = p.nt_case;
        e[13] = created.centi;
        e[14..16].copy_from_slice(&created.time.to_le_bytes());
        e[16..18].copy_from_slice(&created.date.to_le_bytes());
        e[18..20].copy_from_slice(&created.date.to_le_bytes());
        if self.fat32() {
            e[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
        }
        e[22..24].copy_from_slice(&modified.time.to_le_bytes());
        e[24..26].copy_from_slice(&modified.date.to_le_bytes());
        e[26..28].copy_from_slice(&((first & 0xFFFF) as u16).to_le_bytes());
        e[28..32].copy_from_slice(&size.to_le_bytes());
        e
    }

    /// Writes slots `start..start + count` of a folder to the volume; the
    /// last slot (the 8.3 entry) goes in the last write.
    fn write_slots(&self, dir: &Dir, start: usize, count: usize) -> Result<()> {
        let pieces = dir.pieces(
            start.saturating_mul(ENTRY_LEN),
            count.saturating_mul(ENTRY_LEN),
        );
        let sector = u64::from(self.geo.bytes_per_sector);
        let last = pieces.len().checked_sub(1);
        for (k, (disk, range)) in pieces.into_iter().enumerate() {
            let bytes = dir.bytes.get(range).unwrap_or(&[]);
            if Some(k) == last && bytes.len() > ENTRY_LEN {
                // The sector that holds the 8.3 entry goes last.
                let lead = bytes.len().saturating_sub(ENTRY_LEN) as u64;
                let boundary = disk
                    .saturating_add(lead)
                    .checked_div(sector)
                    .unwrap_or(0)
                    .saturating_mul(sector);
                let cut = usize::try_from(boundary.saturating_sub(disk)).unwrap_or(0);
                if cut > 0 {
                    self.write(disk, bytes.get(..cut).unwrap_or(&[]))?;
                    self.write(boundary, bytes.get(cut..).unwrap_or(&[]))?;
                    continue;
                }
            }
            self.write(disk, bytes)?;
        }
        Ok(())
    }

    /// True when the slots `first..=last` lie side by side in one sector, so
    /// that one write changes them all or none.
    fn in_one_sector(&self, dir: &Dir, first: usize, last: usize) -> bool {
        let sector = u64::from(self.geo.bytes_per_sector);
        let span = last.saturating_sub(first).saturating_mul(ENTRY_LEN) as u64;
        matches!((dir.slot_offset(first), dir.slot_offset(last)),
            (Some(a), Some(b)) if a.checked_div(sector) == b.checked_div(sector)
                && b.checked_sub(a) == Some(span))
    }

    /// Adds a cluster to a folder: the cluster is marked and zeroed before the
    /// chain points at it.
    fn grow_dir(&self, st: &mut State, key: u32) -> Result<()> {
        if key == 0 && !self.fat32() {
            return Err(Error::NoSpace {
                needed: 1,
                free: 0,
                what: "root folder full",
            });
        }
        let cap = st.dirs.get(&key).map_or(0, Dir::capacity);
        if cap.saturating_add(self.cluster_bytes() / ENTRY_LEN) > MAX_ENTRIES {
            return Err(Error::NoSpace {
                needed: 1,
                free: 0,
                what: "folder full",
            });
        }
        let new = self.alloc_one(st)?;
        let disk = self.offset_of(new)?;
        self.write(disk, &vec![0u8; self.cluster_bytes()])?;
        let last = st
            .dirs
            .get(&key)
            .and_then(|d| d.clusters.last().copied())
            .ok_or_else(|| corrupt("folder", CorruptKind::Other("a folder with no clusters")))?;
        self.edit_fat(&[(last, new)])?;
        st.owners.insert(new, key);
        if let Some(dir) = st.dirs.get_mut(&key) {
            dir.extend(&[(new, disk)], self.cluster_size());
        }
        Ok(())
    }

    /// Puts the entries of a name into a folder and returns the slot of the
    /// 8.3 entry.
    fn add_entry(
        &self,
        st: &mut State,
        key: u32,
        p: &Planned,
        short: [u8; ENTRY_LEN],
    ) -> Result<usize> {
        let n = slots_for(p);
        let mut set: Vec<[u8; ENTRY_LEN]> = p
            .long
            .as_ref()
            .map(|u| lfn_entries(u, &p.short))
            .unwrap_or_default();
        set.push(short);
        let start = loop {
            let dir = st.dirs.get(&key).ok_or(Error::NotFound {
                node: u64::from(key),
            })?;
            if let Some(s) = dir.find_free(n) {
                if s.saturating_add(n) > MAX_ENTRIES {
                    return Err(Error::NoSpace {
                        needed: 1,
                        free: 0,
                        what: "folder full",
                    });
                }
                break s;
            }
            self.grow_dir(st, key)?;
        };
        let dir = st.dirs.get_mut(&key).ok_or(Error::NotFound {
            node: u64::from(key),
        })?;
        dir.put(start, &set);
        self.write_slots(dir, start, n)?;
        let name = long_or_short(p);
        let past = start.saturating_add(n);
        let short_slot = past.saturating_sub(1);
        dir.items.insert(
            fold(&name),
            dirs::Item {
                first: start,
                short: short_slot,
            },
        );
        dir.aliases.insert(p.short);
        if dir.hint >= start && dir.hint < past {
            dir.hint = past;
        }
        Ok(short_slot)
    }

    /// Checks a new name against a folder and plans its entries.
    fn plan_in(&self, dir: &Dir, name: &str, ignore: Option<[u8; 11]>) -> Result<Planned> {
        if dir.items.contains_key(&fold(name)) && ignore.is_none() {
            return Err(Error::AlreadyExists {
                name: name.to_owned(),
            });
        }
        plan(name, &mut |s| dir.aliases.contains(s) && Some(*s) != ignore)
    }

    fn node_of(&self, dir: &Dir, slot: usize) -> Result<NodeId> {
        dir.slot_offset(slot)
            .map(NodeId)
            .ok_or_else(|| corrupt("folder", CorruptKind::Other("a slot outside the folder")))
    }

    /// Marks the entries of the item at `short_slot` deleted: the 8.3 entry
    /// first, then the long-name entries.
    fn delete_set(&self, st: &mut State, key: u32, first: usize, short_slot: usize) -> Result<()> {
        let dir = st.dirs.get_mut(&key).ok_or(Error::NotFound {
            node: u64::from(key),
        })?;
        let raw = dir
            .slot(short_slot)
            .and_then(|s| <[u8; 11]>::try_from(s.get(..11)?).ok());
        let one_sector = self.in_one_sector(dir, first, short_slot);
        for s in first..=short_slot {
            if let Some(b) = dir.bytes.get_mut(s.saturating_mul(ENTRY_LEN)) {
                *b = 0xE5;
            }
        }
        let long = short_slot.saturating_sub(first);
        if one_sector {
            self.write_slots(dir, first, long.saturating_add(1))?;
        } else {
            let at = dir
                .slot_offset(short_slot)
                .ok_or(Error::NotFound { node: 0 })?;
            self.write(at, &[0xE5])?;
            if long > 0 {
                self.write_slots(dir, first, long)?;
            }
        }
        dir.items.retain(|_, it| it.short != short_slot);
        if let Some(raw) = raw {
            dir.aliases.remove(&raw);
        }
        dir.hint = dir.hint.min(first);
        Ok(())
    }

    /// Rewrites the 32 bytes of the entry at `slot` in one write.
    fn write_entry(
        &self,
        st: &mut State,
        key: u32,
        slot: usize,
        bytes: [u8; ENTRY_LEN],
    ) -> Result<()> {
        let dir = st.dirs.get_mut(&key).ok_or(Error::NotFound {
            node: u64::from(key),
        })?;
        dir.put(slot, &[bytes]);
        self.write_slots(dir, slot, 1)
    }

    fn entry_in(&self, st: &State, key: u32, slot: usize) -> Result<[u8; ENTRY_LEN]> {
        st.dirs
            .get(&key)
            .and_then(|d| d.slot(slot))
            .and_then(|s| <[u8; ENTRY_LEN]>::try_from(s).ok())
            .ok_or(Error::NotFound { node: 0 })
    }

    fn patch_times(
        &self,
        e: &mut [u8; ENTRY_LEN],
        created: Option<Stamp>,
        modified: Option<Stamp>,
        accessed: Option<Stamp>,
    ) {
        if let Some(c) = created {
            e[13] = c.centi;
            e[14..16].copy_from_slice(&c.time.to_le_bytes());
            e[16..18].copy_from_slice(&c.date.to_le_bytes());
        }
        if let Some(a) = accessed {
            e[18..20].copy_from_slice(&a.date.to_le_bytes());
        }
        if let Some(m) = modified {
            e[22..24].copy_from_slice(&m.time.to_le_bytes());
            e[24..26].copy_from_slice(&m.date.to_le_bytes());
        }
    }

    /// The first cluster the entry bytes name.
    fn first_of(&self, e: &[u8; ENTRY_LEN]) -> u32 {
        let lo = u32::from(u16::from_le_bytes([e[26], e[27]]));
        let hi = if self.fat32() {
            u32::from(u16::from_le_bytes([e[20], e[21]]))
        } else {
            0
        };
        (hi << 16) | lo
    }

    fn set_first(&self, e: &mut [u8; ENTRY_LEN], first: u32) {
        e[26..28].copy_from_slice(&((first & 0xFFFF) as u16).to_le_bytes());
        if self.fat32() {
            e[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
        }
    }
}

/// The name a plan was made for, for the folder's index.
fn long_or_short(p: &Planned) -> String {
    match &p.long {
        Some(u) => String::from_utf16_lossy(u),
        None => {
            let mut e = [0u8; ENTRY_LEN];
            e[..11].copy_from_slice(&p.short);
            e[12] = p.nt_case;
            let mut s = String::new();
            if let Some(entry) = ShortEntry::parse(&e, FatKind::Fat16) {
                entry.short_name_into(&mut s);
            }
            s
        }
    }
}

impl FileSystem for FatWrite {
    fn info(&self) -> VolumeInfo {
        let mut info = self.reader.info();
        info.free_bytes = Some(self.lock().free.saturating_mul(self.cluster_size()));
        info
    }
    fn root(&self) -> NodeId {
        self.reader.root()
    }
    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        self.reader.metadata(node)
    }
    fn lookup(&self, dir: NodeId, name: &str) -> Result<Option<NodeId>> {
        self.reader.lookup(dir, name)
    }
    fn read_dir(&self, dir: NodeId) -> Result<Box<dyn DirStream>> {
        self.reader.read_dir(dir)
    }
    fn extents(&self, node: NodeId, stream: Stream) -> Result<Vec<Extent>> {
        self.reader.extents(node, stream)
    }
    fn allocation_map(&self, buckets: usize) -> Result<AllocationMap> {
        self.reader.allocation_map(buckets)
    }
    fn open(&self, node: NodeId, stream: Stream) -> Result<Arc<dyn BlockSource>> {
        self.reader.open(node, stream)
    }
    fn writer(&self) -> Option<&dyn FileSystemWrite> {
        Some(self)
    }
}

fn no(reason: &'static str) -> Allowed {
    Allowed::No(reason.into())
}

impl FileSystemWrite for FatWrite {
    fn write_support(&self, node: NodeId) -> WriteSupport {
        let mut s = WriteSupport::all();
        if node.0 == self.reader.root().0 {
            s.rename = no("the root folder cannot be renamed");
            s.remove = no("the root folder cannot be removed");
            s.overwrite = no("a folder has no data to replace");
            return s;
        }
        match self.reader.short_entry(node) {
            Ok(e) if e.is_dir() => s.overwrite = no("a folder has no data to replace"),
            Ok(_) => s.create = no("a file cannot hold files"),
            Err(_) => return WriteSupport::none("not an item of this volume"),
        }
        s
    }

    fn create_dir(&self, parent: NodeId, name: &str, times: &NewTimes) -> Result<NodeId> {
        let mut st = self.lock();
        self.reopen(&mut st)?;
        let st = &mut *st;
        let pkey = self.dir_key(parent)?;
        self.load_dir(st, pkey)?;
        let planned = {
            let dir = st
                .dirs
                .get(&pkey)
                .ok_or(Error::NotFound { node: parent.0 })?;
            self.plan_in(dir, name, None)?
        };
        let (created, modified) = (
            self.stamp(times.created),
            self.stamp(times.modified.or(times.created)),
        );
        let cluster = self.alloc_one(st)?;
        let dot = |name: &[u8; 11], first: u32| {
            let p = Planned {
                long: None,
                short: *name,
                nt_case: 0,
            };
            self.entry_bytes(&p, ATTR_DIRECTORY, first, 0, created, modified)
        };
        let mut block = vec![0u8; self.cluster_bytes()];
        let dots = [dot(b".          ", cluster), dot(b"..         ", pkey)];
        for (to, from) in block.as_chunks_mut::<ENTRY_LEN>().0.iter_mut().zip(dots) {
            *to = from;
        }
        let result = (|| {
            self.write(self.offset_of(cluster)?, &block)?;
            let entry = self.entry_bytes(&planned, ATTR_DIRECTORY, cluster, 0, created, modified);
            self.add_entry(st, pkey, &planned, entry)
        })();
        let slot = match result {
            Ok(s) => s,
            Err(e) => {
                let _ = self.free_chain(st, cluster);
                return Err(e);
            }
        };
        let node = self.node_of(st.dirs.get(&pkey).ok_or(Error::NotFound { node: 0 })?, slot)?;
        st.owners.insert(cluster, cluster);
        self.trim(st);
        Ok(node)
    }

    fn create_file(
        &self,
        parent: NodeId,
        name: &str,
        data: &mut dyn std::io::Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        let size = u32::try_from(len).map_err(|_| Error::NoSpace {
            needed: len,
            free: u64::from(u32::MAX),
            what: "file over 4 GiB",
        })?;
        let mut st = self.lock();
        self.reopen(&mut st)?;
        let st = &mut *st;
        let pkey = self.dir_key(parent)?;
        self.load_dir(st, pkey)?;
        let planned = {
            let dir = st
                .dirs
                .get(&pkey)
                .ok_or(Error::NotFound { node: parent.0 })?;
            self.plan_in(dir, name, None)?
        };
        let (created, modified) = (
            self.stamp(times.created),
            self.stamp(times.modified.or(times.created)),
        );
        let clusters = self.alloc(st, len.div_ceil(self.cluster_size()))?;
        let first = clusters.first().copied().unwrap_or(0);
        let result = (|| {
            self.write_data(&clusters, data, len, progress)?;
            let entry = self.entry_bytes(&planned, ATTR_ARCHIVE, first, size, created, modified);
            self.add_entry(st, pkey, &planned, entry)
        })();
        let slot = match result {
            Ok(s) => s,
            Err(e) => {
                if first != 0 {
                    let _ = self.free_chain(st, first);
                }
                return Err(e);
            }
        };
        let node = self.node_of(st.dirs.get(&pkey).ok_or(Error::NotFound { node: 0 })?, slot)?;
        self.trim(st);
        Ok(node)
    }

    fn overwrite(
        &self,
        node: NodeId,
        data: &mut dyn std::io::Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let size = u32::try_from(len).map_err(|_| Error::NoSpace {
            needed: len,
            free: u64::from(u32::MAX),
            what: "file over 4 GiB",
        })?;
        let mut st = self.lock();
        self.reopen(&mut st)?;
        let st = &mut *st;
        let (key, slot, entry) = self.locate(st, node)?;
        if entry.is_dir() {
            return Err(Error::IsADirectory { node: node.0 });
        }
        let old = entry.first_cluster;
        let clusters = self.alloc(st, len.div_ceil(self.cluster_size()))?;
        let first = clusters.first().copied().unwrap_or(0);
        let result = (|| {
            self.write_data(&clusters, data, len, progress)?;
            let mut e = self.entry_in(st, key, slot)?;
            self.set_first(&mut e, first);
            e[28..32].copy_from_slice(&size.to_le_bytes());
            e[11] |= ATTR_ARCHIVE;
            let m = self.stamp(times.modified);
            self.patch_times(&mut e, None, Some(m), Some(m));
            self.write_entry(st, key, slot, e)
        })();
        if let Err(e) = result {
            if first != 0 {
                let _ = self.free_chain(st, first);
            }
            return Err(e);
        }
        if old >= 2 {
            self.free_chain(st, old)?;
        }
        Ok(())
    }

    fn rename(&self, node: NodeId, new_parent: NodeId, new_name: &str) -> Result<()> {
        let mut st = self.lock();
        self.reopen(&mut st)?;
        let st = &mut *st;
        let (key, slot, entry) = self.locate(st, node)?;
        let nkey = self.dir_key(new_parent)?;
        self.load_dir(st, nkey)?;
        let item = {
            let dir = st.dirs.get(&key).ok_or(Error::NotFound { node: node.0 })?;
            *dir.items
                .values()
                .find(|i| i.short == slot)
                .ok_or(Error::NotFound { node: node.0 })?
        };
        if entry.is_dir() {
            // Not into itself or below.
            let mut cur = nkey;
            for _ in 0..4096 {
                if cur == entry.first_cluster {
                    return Err(Error::InvalidName {
                        reason: "a folder cannot move into itself".into(),
                    });
                }
                if cur == 0 {
                    break;
                }
                self.load_dir(st, cur)?;
                let up = st.dirs.get(&cur).and_then(|d| d.slot(1)).map_or(0, |s| {
                    self.first_of(&<[u8; ENTRY_LEN]>::try_from(s).unwrap_or([0; ENTRY_LEN]))
                });
                cur = if up == self.geo.root_cluster && self.fat32() {
                    0
                } else {
                    up
                };
            }
        }
        let same_dir = key == nkey;
        let old_short = entry.raw_name;
        let (planned, clash) = {
            let dir = st
                .dirs
                .get(&nkey)
                .ok_or(Error::NotFound { node: new_parent.0 })?;
            let hit = dir.items.get(&fold(new_name)).copied();
            let clash = hit.is_some_and(|h| !(same_dir && h.short == slot));
            if clash {
                return Err(Error::AlreadyExists {
                    name: new_name.to_owned(),
                });
            }
            (
                plan(new_name, &mut |s| {
                    dir.aliases.contains(s) && !(same_dir && *s == old_short)
                })?,
                clash,
            )
        };
        let _ = clash;
        let mut bytes = self.entry_in(st, key, slot)?;
        bytes[..11].copy_from_slice(&planned.short);
        bytes[12] = planned.nt_case;
        let n = slots_for(&planned);
        let old_n = slot.saturating_sub(item.first).saturating_add(1);
        let in_place = same_dir
            && n == old_n
            && st
                .dirs
                .get(&key)
                .is_some_and(|dir| self.in_one_sector(dir, item.first, slot));
        if in_place {
            let mut set: Vec<[u8; ENTRY_LEN]> = planned
                .long
                .as_ref()
                .map(|u| lfn_entries(u, &planned.short))
                .unwrap_or_default();
            set.push(bytes);
            let dir = st.dirs.get_mut(&key).ok_or(Error::NotFound { node: 0 })?;
            dir.put(item.first, &set);
            self.write_slots(dir, item.first, n)?;
            dir.items.retain(|_, it| it.short != slot);
            dir.aliases.remove(&old_short);
            dir.aliases.insert(planned.short);
            dir.items.insert(
                fold(new_name),
                dirs::Item {
                    first: item.first,
                    short: slot,
                },
            );
            return Ok(());
        }
        // New entries first, the folder's `..` next, the old entries last.
        self.add_entry(st, nkey, &planned, bytes)?;
        if entry.is_dir() && !same_dir {
            let second = self
                .offset_of(entry.first_cluster)?
                .saturating_add(ENTRY_LEN as u64);
            let mut dd = [0u8; ENTRY_LEN];
            self.target.read_at(second, &mut dd)?;
            self.set_first(&mut dd, nkey);
            self.write(second, &dd)?;
            st.dirs.remove(&entry.first_cluster);
        }
        self.delete_set(st, key, item.first, slot)?;
        self.trim(st);
        Ok(())
    }

    fn remove(&self, node: NodeId) -> Result<()> {
        let mut st = self.lock();
        self.reopen(&mut st)?;
        let st = &mut *st;
        if node.0 == self.reader.root().0 {
            return Err(Error::InvalidName {
                reason: "the root folder cannot be removed".into(),
            });
        }
        let (key, slot, entry) = self.locate(st, node)?;
        if entry.is_dir() {
            let own = entry.first_cluster;
            self.load_dir(st, own)?;
            let empty = st.dirs.get(&own).is_some_and(|d| d.items.is_empty());
            if !empty {
                return Err(Error::NotEmpty);
            }
            st.dirs.remove(&own);
        }
        let first = {
            let dir = st.dirs.get(&key).ok_or(Error::NotFound { node: node.0 })?;
            dir.items
                .values()
                .find(|i| i.short == slot)
                .map(|i| i.first)
                .ok_or(Error::NotFound { node: node.0 })?
        };
        self.delete_set(st, key, first, slot)?;
        if entry.first_cluster >= 2 {
            self.free_chain(st, entry.first_cluster)?;
            st.owners.remove(&entry.first_cluster);
        }
        self.trim(st);
        Ok(())
    }

    fn check_name(&self, parent: NodeId, name: &str) -> Result<()> {
        let mut st = self.lock();
        let st = &mut *st;
        let key = self.dir_key(parent)?;
        self.load_dir(st, key)?;
        let dir = st
            .dirs
            .get(&key)
            .ok_or(Error::NotFound { node: parent.0 })?;
        self.plan_in(dir, name, None).map(|_| ())
    }

    fn set_times(&self, node: NodeId, times: &SetTimes) -> Result<()> {
        let mut st = self.lock();
        self.reopen(&mut st)?;
        let st = &mut *st;
        let (key, slot, _) = self.locate(st, node)?;
        let mut e = self.entry_in(st, key, slot)?;
        let off = self.opts.utc_offset_secs;
        self.patch_times(
            &mut e,
            times.created.map(|t| stamp_of(t, off)),
            times.modified.map(|t| stamp_of(t, off)),
            times.accessed.map(|t| stamp_of(t, off)),
        );
        self.write_entry(st, key, slot, e)
    }

    fn set_attributes(&self, node: NodeId, attributes: FileAttributes) -> Result<()> {
        let mut st = self.lock();
        self.reopen(&mut st)?;
        let st = &mut *st;
        let (key, slot, entry) = self.locate(st, node)?;
        let mut e = self.entry_in(st, key, slot)?;
        let mut attr = e[11] & ATTR_DIRECTORY;
        for (flag, bit) in [
            (FileAttributes::READ_ONLY, ATTR_READ_ONLY),
            (FileAttributes::HIDDEN, ATTR_HIDDEN),
            (FileAttributes::SYSTEM, ATTR_SYSTEM),
            (FileAttributes::ARCHIVE, ATTR_ARCHIVE),
        ] {
            if attributes.has(flag) && !(entry.is_dir() && bit == ATTR_ARCHIVE) {
                attr |= bit;
            }
        }
        e[11] = attr;
        self.write_entry(st, key, slot, e)
    }

    fn check(&self) -> Result<CheckReport> {
        // Held so that no write moves the volume under the check.
        let st = self.lock();
        let source: Arc<dyn BlockSource> = self.target.clone();
        check::run(source, !st.closed)
    }

    fn close(&self) -> Result<()> {
        let mut st = self.lock();
        if st.closed {
            return Ok(());
        }
        if let Some(info) = self.fs_info {
            let free = self.table.count_free_scan()?;
            let mut next = self
                .table
                .find_free(st.hint.max(2), self.geo.last_cluster().saturating_add(1))?;
            if next.is_none() {
                next = self
                    .table
                    .find_free(2, self.geo.last_cluster().saturating_add(1))?;
            }
            let mut v = [0u8; 8];
            v[..4].copy_from_slice(&u32::try_from(free).unwrap_or(u32::MAX).to_le_bytes());
            v[4..].copy_from_slice(&next.unwrap_or(0xFFFF_FFFF).to_le_bytes());
            self.write(info.saturating_add(488), &v)?;
        }
        self.target.flush()?;
        self.set_dirty(false)?;
        self.target.flush()?;
        st.closed = true;
        Ok(())
    }
}
