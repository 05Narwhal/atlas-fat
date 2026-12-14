// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 Julian A. Loy.
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fuzzes writing to a FAT volume that may be damaged.
//!
//! The input is the start of the volume; what the boot sector declares past
//! the end of the input reads as zeros (up to [`MAX_VOLUME`]). The volume is
//! checked, mounted writable, written to in every way, checked again and
//! closed. Errors are fine; a panic or a write that never ends is the bug.

#![no_main]

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::{Arc, Mutex};

use atlas_fs_core::error::{Error, Result};
use atlas_fs_core::fs::{
    DirBatch, DirProgress, FileAttributes, FileSystem, FileSystemWrite, NewTimes, NodeId, SetTimes,
    Timestamp,
};
use atlas_fs_core::io::block::{BlockSource, BlockTarget};
use libfuzzer_sys::fuzz_target;

const MAX_VOLUME: u64 = 64 << 20;
const SECTOR: u64 = 512;
const MAX_ENTRIES: usize = 400;

/// The input, as long as the volume says it is; writes are kept by sector.
struct Sparse {
    data: Vec<u8>,
    len: u64,
    written: Mutex<BTreeMap<u64, [u8; SECTOR as usize]>>,
}

impl Sparse {
    fn sector(&self, index: u64, written: &BTreeMap<u64, [u8; 512]>) -> [u8; 512] {
        if let Some(s) = written.get(&index) {
            return *s;
        }
        let mut s = [0u8; 512];
        let at = usize::try_from(index * SECTOR).unwrap_or(usize::MAX);
        if let Some(rest) = self.data.get(at..) {
            let n = rest.len().min(s.len());
            s[..n].copy_from_slice(&rest[..n]);
        }
        s
    }

    fn range(&self, offset: u64, len: usize) -> Result<()> {
        match offset.checked_add(len as u64) {
            Some(end) if end <= self.len => Ok(()),
            _ => Err(Error::OutOfBounds {
                offset,
                len: len as u64,
                size: self.len,
            }),
        }
    }
}

impl BlockSource for Sparse {
    fn len(&self) -> u64 {
        self.len
    }
    fn sector_size(&self) -> u32 {
        512
    }
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.range(offset, buf.len())?;
        let written = self.written.lock().unwrap();
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let within = (at % SECTOR) as usize;
            let n = (512 - within).min(buf.len() - done);
            buf[done..done + n]
                .copy_from_slice(&self.sector(at / SECTOR, &written)[within..within + n]);
            done += n;
        }
        Ok(())
    }
}

impl BlockTarget for Sparse {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<()> {
        self.range(offset, buf.len())?;
        let mut written = self.written.lock().unwrap();
        let mut done = 0;
        while done < buf.len() {
            let at = offset + done as u64;
            let within = (at % SECTOR) as usize;
            let n = (512 - within).min(buf.len() - done);
            let mut s = self.sector(at / SECTOR, &written);
            s[within..within + n].copy_from_slice(&buf[done..done + n]);
            written.insert(at / SECTOR, s);
            done += n;
        }
        Ok(())
    }
    fn flush(&self) -> Result<()> {
        Ok(())
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(geo) = atlas_fat::boot::parse(data) else {
        return;
    };
    let declared = geo
        .total_sectors
        .saturating_mul(u64::from(geo.bytes_per_sector));
    let target = Arc::new(Sparse {
        len: declared.min(MAX_VOLUME).max(data.len() as u64),
        data: data.to_vec(),
        written: Mutex::new(BTreeMap::new()),
    });
    let _ = atlas_fat::write::check(target.clone());
    let Ok(fs) = atlas_fat::write::mount_writable(target.clone(), Default::default()) else {
        return;
    };
    // The last bytes of the input steer the choices.
    let steer = |i: usize| {
        data.len()
            .checked_sub(i + 1)
            .and_then(|at| data.get(at))
            .copied()
            .unwrap_or(0)
    };
    let root = fs.root();
    let items = collect(&fs, root);
    let pick = |i: usize| {
        items
            .get(usize::from(steer(i)) % items.len().max(1))
            .copied()
    };
    let times = NewTimes::default();
    let go = &mut |_| ControlFlow::Continue(());
    let content = vec![0xA5u8; usize::from(steer(0)) * 97];
    let len = content.len() as u64;
    let made = fs.create_dir(root, "fuzz folder with a long name", &times);
    let parent = made.as_ref().copied().unwrap_or(root);
    for name in ["a.txt", "A long name \u{e9}.bin", "x"] {
        let _ = fs.create_file(parent, name, &mut content.as_slice(), len, &times, go);
        let _ = fs.create_file(root, name, &mut content.as_slice(), len, &times, go);
    }
    if let Some(node) = pick(1) {
        let _ = fs.overwrite(node, &mut content.as_slice(), len, &times, go);
        let _ = fs.set_attributes(node, FileAttributes(FileAttributes::HIDDEN));
        let set = SetTimes {
            modified: Some(Timestamp::from_unix(i64::from(steer(2)) << 24, 0)),
            ..SetTimes::default()
        };
        let _ = fs.set_times(node, &set);
    }
    if let Some(node) = pick(3) {
        let into = pick(4).unwrap_or(parent);
        let _ = fs.rename(node, into, "renamed to something much longer.dat");
    }
    if let Some(node) = pick(5) {
        let _ = fs.rename(node, parent, "r");
    }
    for i in 6..12 {
        if let Some(node) = pick(i) {
            let _ = fs.remove(node);
        }
    }
    let _ = fs.check_name(root, "another name");
    // Enough names to grow a folder.
    for i in 0..usize::from(steer(12) % 40) {
        let _ = fs.create_file(parent, &format!("grow {i:04}"), &mut content.as_slice(), len, &times, go);
    }
    let _ = collect(&fs, root);
    let _ = fs.check();
    let _ = fs.close();
    let _ = atlas_fat::write::check(target);
});

/// Some nodes of the volume, a few folders deep.
fn collect(fs: &dyn FileSystem, root: NodeId) -> Vec<NodeId> {
    let mut out = Vec::new();
    let mut queue = vec![(root, 0usize)];
    while let Some((dir, depth)) = queue.pop() {
        let Ok(mut stream) = fs.read_dir(dir) else {
            continue;
        };
        let mut batch = DirBatch::new();
        loop {
            batch.clear();
            let progress = stream.next_batch(&mut batch, 64);
            for entry in batch.iter() {
                if out.len() >= MAX_ENTRIES {
                    return out;
                }
                out.push(entry.node);
                if entry.is_browsable() && depth < 4 {
                    queue.push((entry.node, depth + 1));
                }
            }
            if !matches!(progress, Ok(DirProgress::More)) {
                break;
            }
        }
    }
    out
}
