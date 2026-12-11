// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The writer against the reader and the release bar's test kit.

use std::io::Write as _;
use std::sync::Arc;

use atlas_fs_core::fs::{
    DirBatch, DirProgress, FileAttributes, FileSystem, NewTimes, NodeKind, SetTimes, Stream,
    Timestamp,
};
use atlas_fs_core::io::block::{BlockTarget, MemSource, MemTarget, WritableSlice};
use atlas_fs_core::io::file::FileTarget;
use atlas_fs_core::testkit::ops::{self, Data, Op, Step};
use atlas_fs_core::testkit::{CrashCuts, CutMode, run_crash_cuts};

use super::{WriteOptions, mount_writable};
use crate::boot::FatKind;
use crate::test_volume::{VolumeBuilder, standard};

const KINDS: [FatKind; 3] = [FatKind::Fat12, FatKind::Fat16, FatKind::Fat32];

fn open(image: Vec<u8>) -> (Arc<MemTarget>, super::FatWrite) {
    let target = Arc::new(MemTarget::new(image));
    let fs = mount_writable(target.clone(), WriteOptions::new(3600)).expect("mount writable");
    (target, fs)
}

fn names(fs: &dyn FileSystem, dir: atlas_fs_core::fs::NodeId) -> Vec<String> {
    let mut stream = fs.read_dir(dir).unwrap();
    let mut batch = DirBatch::default();
    let mut out = Vec::new();
    loop {
        batch.clear();
        let p = stream.next_batch(&mut batch, 64).unwrap();
        out.extend(batch.iter().map(|e| e.name.to_owned()));
        if p == DirProgress::Done {
            out.sort();
            return out;
        }
    }
}

fn read(fs: &dyn FileSystem, node: atlas_fs_core::fs::NodeId) -> Vec<u8> {
    let s = fs.open(node, Stream::Data).unwrap();
    let mut b = vec![0u8; usize::try_from(s.len()).unwrap()];
    s.read_at(0, &mut b).unwrap();
    b
}

#[test]
fn every_operation_reads_back_and_survives_a_remount() {
    for kind in KINDS {
        let (target, fs) = open(standard(kind).image);
        let w = fs.writer().unwrap();
        let root = fs.root();
        let go = &mut |_| std::ops::ControlFlow::Continue(());
        let folder = w
            .create_dir(root, "New Folder", &NewTimes::default())
            .unwrap();
        let data = Data { len: 5000, seed: 9 };
        let f = w
            .create_file(
                folder,
                "a long file name.txt",
                &mut data.reader(),
                data.len,
                &NewTimes::default(),
                go,
            )
            .unwrap();
        assert_eq!(read(&fs, f), data.bytes(), "{kind:?}");
        let small = Data { len: 3, seed: 1 };
        w.create_file(
            root,
            "tiny.bin",
            &mut small.reader(),
            3,
            &NewTimes::default(),
            go,
        )
        .unwrap();
        assert!(matches!(
            w.create_file(
                root,
                "TINY.BIN",
                &mut small.reader(),
                3,
                &NewTimes::default(),
                go
            ),
            Err(atlas_fs_core::error::Error::AlreadyExists { .. })
        ));
        let bigger = Data { len: 9000, seed: 2 };
        let t = fs.lookup(root, "tiny.bin").unwrap().unwrap();
        w.overwrite(t, &mut bigger.reader(), 9000, &NewTimes::default(), go)
            .unwrap();
        assert_eq!(read(&fs, t), bigger.bytes());
        w.rename(t, folder, "moved.bin").unwrap();
        let moved = fs.lookup(folder, "moved.bin").unwrap().unwrap();
        assert_eq!(read(&fs, moved), bigger.bytes());
        assert!(fs.lookup(root, "tiny.bin").unwrap().is_none());
        assert!(matches!(
            w.remove(folder),
            Err(atlas_fs_core::error::Error::NotEmpty)
        ));
        w.remove(moved).unwrap();
        w.remove(f).unwrap();
        w.remove(folder).unwrap();
        assert!(fs.lookup(root, "New Folder").unwrap().is_none());
        w.close().unwrap();
        // A fresh reader sees the same, and the volume is clean again.
        let again = crate::mount(Arc::new(MemSource::new(target.snapshot()))).unwrap();
        assert_eq!(
            names(&again, again.root()),
            names(&fs, fs.root()),
            "{kind:?}"
        );
        assert!(
            mount_writable(
                Arc::new(MemTarget::new(target.snapshot())),
                WriteOptions::default()
            )
            .is_ok()
        );
        let _ = NodeKind::File;
    }
}

#[test]
fn the_write_check_passes_a_clean_volume_writes_nothing_and_refuses_a_dirty_one() {
    use atlas_fs_core::io::block::BlockSource;
    for kind in KINDS {
        let clean = standard(kind).image;
        let source: Arc<dyn BlockSource> = Arc::new(MemSource::new(clean.clone()));
        super::write_check(source).expect("a clean volume can be written");
    }
    let clean = standard(FatKind::Fat16).image;
    // The check marked nothing: a mount of the same bytes is still the first to do it.
    let (target, _fs) = open(clean);
    let source: Arc<dyn BlockSource> = Arc::new(MemSource::new(target.snapshot()));
    let error = super::write_check(source).expect_err("a volume left dirty is refused");
    assert!(error.to_string().contains("not removed cleanly"), "{error}");
}

#[test]
fn a_volume_left_dirty_is_refused() {
    let (target, _fs) = open(standard(FatKind::Fat16).image);
    let r = mount_writable(
        Arc::new(MemTarget::new(target.snapshot())),
        WriteOptions::default(),
    );
    assert!(matches!(
        r,
        Err(atlas_fs_core::error::Error::ReadOnly { .. })
    ));
}

#[test]
fn many_names_in_one_folder_grow_it_and_stay_unique() {
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        let (_t, fs) = open(standard(kind).image);
        let w = fs.writer().unwrap();
        let dir = w
            .create_dir(fs.root(), "many", &NewTimes::default())
            .unwrap();
        let go = &mut |_| std::ops::ControlFlow::Continue(());
        for i in 0..300 {
            let d = Data { len: 16, seed: i };
            w.create_file(
                dir,
                &format!("file {i:05}"),
                &mut d.reader(),
                16,
                &NewTimes::default(),
                go,
            )
            .unwrap();
        }
        let listed = names(&fs, dir);
        assert_eq!(listed.len(), 300, "{kind:?}");
        let n = fs.lookup(dir, "FILE 00123").unwrap().unwrap();
        assert_eq!(read(&fs, n), Data { len: 16, seed: 123 }.bytes());
    }
}

fn blank(kind: FatKind, clusters: u32) -> Vec<u8> {
    let mut b = VolumeBuilder::new(kind);
    b.clusters(clusters);
    b.build().image
}

const MODES: [CutMode; 3] = [CutMode::Fail, CutMode::DropSilently, CutMode::TearSector];

fn cluster_size(image: &[u8]) -> u64 {
    u64::from(crate::boot::parse(&image[..512]).unwrap().cluster_size)
}

fn report_of(image: &[u8]) -> atlas_fs_core::fs::CheckReport {
    super::check(Arc::new(MemSource::new(image.to_vec()))).expect("check")
}

/// A volume as BitLocker To Go leaves one inside (measured, Windows 11): a chain in the FAT that no
/// directory entry owns. Made here by writing a file and marking only its entry deleted. Returns the image
/// and the byte range of the file's clusters.
fn volume_with_a_reserved_chain(kind: FatKind) -> (Vec<u8>, std::ops::Range<u64>) {
    // An empty volume, so that the file's clusters are one run, as BitLocker's are.
    let (target, fs) = open(VolumeBuilder::new(kind).build().image);
    let w = fs.writer().unwrap();
    let data = Data {
        len: 20_000,
        seed: 2,
    };
    w.create_file(
        fs.root(),
        "RSVD.BIN",
        &mut data.reader(),
        data.len,
        &NewTimes::default(),
        &mut |_| std::ops::ControlFlow::Continue(()),
    )
    .unwrap();
    w.close().unwrap();
    let mut image = target.snapshot();
    let geo = crate::boot::parse(&image[..512]).unwrap();
    let (root, len) = if kind == FatKind::Fat32 {
        (
            geo.cluster_offset(geo.root_cluster).unwrap(),
            u64::from(geo.cluster_size),
        )
    } else {
        (geo.root_offset, geo.root_bytes)
    };
    let root = usize::try_from(root).unwrap();
    let at = (0..usize::try_from(len).unwrap())
        .step_by(32)
        .map(|i| root + i)
        .find(|&i| &image[i..i + 11] == b"RSVD    BIN")
        .expect("its entry");
    let first = u32::from(u16::from_le_bytes([image[at + 26], image[at + 27]]))
        | u32::from(u16::from_le_bytes([image[at + 20], image[at + 21]])) << 16;
    let size = u64::from(u32::from_le_bytes(
        image[at + 28..at + 32].try_into().unwrap(),
    ));
    image[at] = 0xE5;
    let start = geo.cluster_offset(first).unwrap();
    let end = start + size.next_multiple_of(u64::from(geo.cluster_size));
    (image, start..end)
}

#[test]
fn clusters_that_bitlocker_keeps_are_not_lost_not_handed_out_and_a_free_run_is_refused() {
    for kind in KINDS {
        let (image, range) = volume_with_a_reserved_chain(kind);
        let at = |r: &std::ops::Range<u64>| {
            usize::try_from(r.start).unwrap()..usize::try_from(r.end).unwrap()
        };
        assert!(!report_of(&image).is_clean(), "{kind:?}: lost clusters");
        let with = super::check::run(
            Arc::new(MemSource::new(image.clone())),
            false,
            std::slice::from_ref(&range),
        )
        .unwrap();
        assert!(with.is_clean(), "{kind:?}: {with:?}");
        // Mounted with them, a lot of writes never land in the range.
        let target = Arc::new(MemTarget::new(image.clone()));
        let opts = WriteOptions::new(0).under_bitlocker(vec![range.clone()]);
        let fs = mount_writable(target.clone(), opts).unwrap();
        let w = fs.writer().unwrap();
        for i in 0..30u64 {
            let data = Data {
                len: 9_000,
                seed: i,
            };
            w.create_file(
                fs.root(),
                &format!("new{i}.bin"),
                &mut data.reader(),
                data.len,
                &NewTimes::default(),
                &mut |_| std::ops::ControlFlow::Continue(()),
            )
            .unwrap();
        }
        assert!(w.check().unwrap().is_clean(), "{kind:?}");
        w.close().unwrap();
        assert!(
            target.snapshot()[at(&range)] == image[at(&range)],
            "{kind:?}: a write reached BitLocker's clusters"
        );
        // A range of free clusters is refused, and so is one in the reserved sectors or past the data.
        let free = range.end + 16_384..range.end + 20_480;
        for bad in [free, 0..4096, (1 << 40)..(1 << 40) + 4096] {
            let error = mount_writable(
                Arc::new(MemTarget::new(image.clone())),
                WriteOptions::new(0).under_bitlocker(vec![bad]),
            )
            .err()
            .expect("refused");
            assert!(error.to_string().contains("BitLocker"), "{kind:?}: {error}");
        }
    }
}

#[test]
fn a_write_after_a_close_marks_the_volume_dirty_again() {
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        let (target, fs) = open(standard(kind).image);
        let w = fs.writer().unwrap();
        w.create_dir(fs.root(), "first", &NewTimes::default())
            .unwrap();
        w.close().unwrap();
        assert!(report_of(&target.snapshot()).is_clean(), "{kind:?} closed");
        // The app closes a volume that has been quiet and goes on writing when asked.
        w.create_dir(fs.root(), "second", &NewTimes::default())
            .unwrap();
        let open_again = report_of(&target.snapshot());
        assert!(!open_again.is_clean(), "{kind:?}: dirty marks are back");
        assert!(open_again.is_crash_safe(), "{kind:?}: {open_again:?}");
        w.close().unwrap();
        assert!(
            report_of(&target.snapshot()).is_clean(),
            "{kind:?} closed again"
        );
        let again = mount_writable(
            Arc::new(MemTarget::new(target.snapshot())),
            WriteOptions::default(),
        )
        .expect("a volume closed twice mounts");
        let listed = names(&again, again.root());
        assert!(listed.contains(&"first".to_owned()), "{kind:?}: {listed:?}");
        assert!(
            listed.contains(&"second".to_owned()),
            "{kind:?}: {listed:?}"
        );
    }
}

/// A volume holding what `op` sets up, closed.
fn prepared(blank: Vec<u8>, op: &Op) -> Vec<u8> {
    let (t, fs) = open(blank);
    op.prepare(&fs).unwrap();
    fs.writer().unwrap().close().unwrap();
    let image = t.snapshot();
    let report = report_of(&image);
    assert!(report.is_clean(), "{} setup: {report:?}", op.name);
    image
}

/// What a cut-off `op` may leave: no damage, and the files as they were
/// before it or are after it (a rename may show both names; a run of
/// creations stops anywhere).
fn judge(op: &Op, image: &[u8]) -> Result<(), String> {
    let report = report_of(image);
    if !report.is_crash_safe() {
        return Err(format!("damage: {:?}", report.problems));
    }
    let fs = crate::mount(Arc::new(MemSource::new(image.to_vec())))
        .map_err(|e| format!("mount: {e}"))?;
    let (before, after) = (op.before(), op.after());
    let mut wanted = vec![before.clone(), after.clone()];
    if op.steps.iter().any(|s| matches!(s, Step::Rename(..))) {
        let mut both = before.clone();
        both.0.extend(after.0.clone());
        wanted.push(both);
    }
    if op.name == "many-files"
        && let Ok(many) = ops::find(&fs, "many")
    {
        let n = names(&fs, many).len();
        let mut part = op.clone();
        part.steps.truncate(n + 1);
        wanted.push(part.after());
    }
    let mut found = Vec::new();
    for tree in &wanted {
        let wrong = ops::verify(&fs, tree, true, &[]);
        if wrong.is_empty() {
            return Ok(());
        }
        found.push(wrong.into_iter().take(4).collect::<Vec<_>>());
    }
    Err(format!("neither before nor after: {found:?}"))
}

fn cuts(blank: &[u8], op: &Op, mode: CutMode) -> CrashCuts {
    let image = prepared(blank.to_vec(), op);
    run_crash_cuts(
        mode,
        &mut || image.clone(),
        &mut |device: Arc<dyn BlockTarget>| {
            let fs = mount_writable(device, WriteOptions::default())?;
            let r = op.run(&fs);
            let _ = fs.writer().unwrap().close();
            r
        },
        &mut |_, image| judge(op, image),
    )
    .unwrap()
}

#[test]
fn the_standard_operations_survive_a_cut_anywhere() {
    for (kind, clusters) in [
        (FatKind::Fat12, 2000u32),
        (FatKind::Fat16, 6000),
        (FatKind::Fat32, 70_000),
    ] {
        let blank = blank(kind, clusters);
        for op in ops::standard(cluster_size(&blank))
            .into_iter()
            .filter(|o| !o.heavy)
        {
            for mode in MODES {
                let report = cuts(&blank, &op, mode);
                assert!(report.is_clean(), "{kind:?} {} {mode:?}: {report}", op.name);
            }
        }
    }
}

/// Renames that put the entries somewhere else.
fn moving_renames() -> Vec<Op> {
    let d = |len, seed| Data { len, seed };
    let p = String::from;
    let longer = "a much longer name that needs more entries.txt";
    let op = |name, setup, steps| Op {
        name,
        setup,
        steps,
        heavy: false,
    };
    vec![
        op(
            "rename-longer",
            vec![Step::Create(p("short.txt"), d(3000, 1))],
            vec![Step::Rename(p("short.txt"), p(longer))],
        ),
        op(
            "move-folder",
            vec![
                Step::Folder(p("a")),
                Step::Folder(p("b")),
                Step::Folder(p("a/moves")),
                Step::Create(p("a/moves/inside"), d(100, 2)),
            ],
            vec![Step::Rename(p("a/moves"), p("b/moves"))],
        ),
    ]
}

/// A rename that cannot be rewritten in place, a case-only one and a folder
/// move: the cuts the standard set does not reach.
#[test]
fn renames_that_move_entries_survive_a_cut_anywhere() {
    let list = moving_renames();
    for kind in [FatKind::Fat16, FatKind::Fat32] {
        let blank = blank(kind, if kind == FatKind::Fat16 { 6000 } else { 70_000 });
        for op in &list {
            for mode in MODES {
                let report = cuts(&blank, op, mode);
                assert!(report.is_clean(), "{kind:?} {} {mode:?}: {report}", op.name);
            }
        }
    }
}

/// `create-large` and `many-files` on FAT16 and FAT32 (FAT12 cannot hold
/// them). Run: `cargo test --release --lib heavy_ -- --ignored`.
#[test]
#[ignore = "minutes of work: run in release"]
fn heavy_operations_survive_a_cut_anywhere() {
    for (kind, spc, clusters) in [
        (FatKind::Fat16, 8u32, 20_000u32),
        (FatKind::Fat32, 1, 150_000),
    ] {
        let mut b = VolumeBuilder::new(kind);
        b.sectors_per_cluster(spc).clusters(clusters);
        let blank = b.build().image;
        for op in ops::standard(cluster_size(&blank))
            .into_iter()
            .filter(|o| o.heavy)
        {
            for mode in MODES {
                let at = std::time::Instant::now();
                let report = cuts(&blank, &op, mode);
                let took = at.elapsed();
                writeln!(
                    std::io::stdout(),
                    "{kind:?} {} {mode:?}: {report} in {took:?}",
                    op.name
                )
                .unwrap();
                assert!(report.is_clean(), "{kind:?} {} {mode:?}: {report}", op.name);
            }
        }
    }
}

/// FAT12 cannot hold the standard large folder; a smaller one of its own.
#[test]
fn a_fat12_folder_of_many_files_survives_cuts() {
    let blank = blank(FatKind::Fat12, 2000);
    let op = ops::many_files(300);
    for mode in MODES {
        let report = cuts(&blank, &op, mode);
        assert!(report.is_clean(), "{mode:?}: {report}");
    }
}

#[test]
fn the_check_names_damage_and_leftovers() {
    for kind in KINDS {
        let (t, fs) = open(standard(kind).image);
        let w = fs.writer().unwrap();
        let go = &mut |_| std::ops::ControlFlow::Continue(());
        let data = Data { len: 9000, seed: 4 };
        w.create_file(
            fs.root(),
            "checked file.bin",
            &mut data.reader(),
            data.len,
            &NewTimes::default(),
            go,
        )
        .unwrap();
        // Mounted: the dirty marks are the writer's own.
        let report = w.check().unwrap();
        assert!(report.is_clean(), "{kind:?}: {report:?}");
        assert!(report.checked > 1);
        let dirty = report_of(&t.snapshot());
        assert!(!dirty.is_clean() || kind == FatKind::Fat12, "{kind:?}");
        assert!(dirty.is_crash_safe(), "{kind:?}: {dirty:?}");
        w.close().unwrap();
        let clean = t.snapshot();
        assert!(report_of(&clean).is_clean(), "{kind:?}");

        let geo = crate::boot::parse(&clean[..512]).unwrap();
        let reader = crate::mount(Arc::new(MemSource::new(clean.clone()))).unwrap();
        let node = reader
            .lookup(reader.root(), "checked file.bin")
            .unwrap()
            .unwrap();
        let entry = usize::try_from(node.0).unwrap();
        // A size past the chain.
        let mut bad = clean.clone();
        bad[entry + 28..entry + 32].copy_from_slice(&1_000_000u32.to_le_bytes());
        assert!(!report_of(&bad).is_crash_safe(), "{kind:?} size");
        // A first cluster outside the volume, and one in another's chain.
        let mut bad = clean.clone();
        bad[entry + 26..entry + 28].copy_from_slice(&1u16.to_le_bytes());
        assert!(!report_of(&bad).is_crash_safe(), "{kind:?} cluster 1");
        // Hostile: every FAT byte set, so every chain runs wild.
        let mut bad = clean.clone();
        let at = usize::try_from(geo.fat_offset).unwrap();
        let len = usize::try_from(geo.fat_bytes).unwrap();
        bad[at + 6..at + len].fill(0x02);
        assert!(!report_of(&bad).is_crash_safe(), "{kind:?} fat");
        // A wrong copy alone is a leftover.
        let mut bad = clean.clone();
        bad[usize::try_from(geo.fat_offset + geo.fat_len).unwrap() + 20] ^= 0xFF;
        let report = report_of(&bad);
        assert!(
            !report.is_clean() && report.is_crash_safe(),
            "{kind:?} copy"
        );
    }
}

/// A volume file for the outside checkers: a bare image, or a disk image
/// (a fixed VHD, or a raw disk whose name says `4kn`) with an MBR whose first
/// partition is the volume.
fn volume_of(path: &std::path::Path) -> Arc<dyn BlockTarget> {
    let file: Arc<dyn BlockTarget> = Arc::new(FileTarget::open(path).unwrap());
    let name = path.file_name().unwrap().to_string_lossy().into_owned();
    let sector: u64 = if name.contains("4kn") { 4096 } else { 512 };
    let mut mbr = [0u8; 512];
    file.read_at(0, &mut mbr).unwrap();
    if name.ends_with(".img") && sector == 512 {
        return file;
    }
    let le = |at: usize| u64::from(u32::from_le_bytes(mbr[at..at + 4].try_into().unwrap()));
    let (start, count) = (le(446 + 8) * sector, le(446 + 12) * sector);
    Arc::new(WritableSlice::new(file, start, count).unwrap())
}

/// Writes a tree of every kind of name and operation onto the volumes in
/// `ATLAS_FAT_OUTSIDE_DIR` (blank images from `tools/y4/f2-make.sh`, or
/// copies of Windows' reference disks), closes them, and leaves
/// `<name>.expect.json` beside each for `tools/y4/check-linux.sh fat
/// --expect`. On a disk image the tree goes under `atlas`, beside what is
/// there. Run: `cargo test --lib outside_images -- --ignored`.
#[test]
#[ignore = "writes images for the outside checkers"]
fn outside_images() {
    let dir = std::env::var("ATLAS_FAT_OUTSIDE_DIR").expect("ATLAS_FAT_OUTSIDE_DIR");
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "img" && e != "vhd") {
            continue;
        }
        let name = path.file_stem().unwrap().to_string_lossy().into_owned();
        let target = volume_of(&path);
        let small = target.len() < 8 << 20;
        let disk = path.extension().is_some_and(|e| e == "vhd") || name.contains("4kn");
        let fs = mount_writable(target, WriteOptions::new(3600)).unwrap();
        let format = fs.info().format.expect("a format").to_lowercase();
        // A FAT32 volume's FSInfo has to be found, or its stale count stays.
        assert_eq!(fs.fs_info.is_some(), format == "fat32", "{name}");
        let under = if disk { "atlas/" } else { "" };
        let op = outside_op(under, if small { 600_000 } else { 3 << 20 });
        let absent: Vec<String> = ["Hello World.txt", "UPPER.TXT", ".hidden", "docs"]
            .iter()
            .map(|n| format!("{under}{n}"))
            .collect();
        op.run(&fs).unwrap();
        mark(&fs, &format!("{under}lower.txt"));
        let report = fs.writer().unwrap().check().unwrap();
        assert!(report.is_clean(), "{name}: {report:?}");
        fs.writer().unwrap().close().unwrap();
        std::fs::write(
            path.with_extension("expect.json"),
            op.after().expect_json(&name, &format, &absent),
        )
        .unwrap();
    }
}

/// The time [`mark`] sets: 2023-11-14 22:13:20 UTC.
const MARK_TIME: i64 = 1_700_000_000;

/// The writer's extras on the file at `path`: read-only, hidden and a time.
fn mark(fs: &dyn FileSystem, path: &str) {
    try_mark(fs, path).unwrap();
}

fn try_mark(fs: &dyn FileSystem, path: &str) -> atlas_fs_core::error::Result<()> {
    let node = ops::find(fs, path)?;
    let writer = fs.writer().unwrap();
    writer.set_attributes(
        node,
        FileAttributes(
            FileAttributes::READ_ONLY | FileAttributes::HIDDEN | FileAttributes::ARCHIVE,
        ),
    )?;
    writer.set_times(
        node,
        &SetTimes {
            modified: Some(Timestamp::from_unix(MARK_TIME, 0)),
            ..SetTimes::default()
        },
    )
}

#[test]
fn attributes_and_times_survive_cuts_and_read_back() {
    for kind in KINDS {
        let op = Op {
            name: "marks",
            setup: vec![Step::Create(
                "marked.txt".into(),
                Data { len: 700, seed: 3 },
            )],
            steps: vec![],
            heavy: false,
        };
        let image = prepared(standard(kind).image, &op);
        for mode in MODES {
            let report = run_crash_cuts(
                mode,
                &mut || image.clone(),
                &mut |device: Arc<dyn BlockTarget>| {
                    let fs = mount_writable(device, WriteOptions::new(3600))?;
                    try_mark(&fs, "marked.txt")?;
                    fs.writer().unwrap().close()
                },
                &mut |_, image| {
                    let report = report_of(image);
                    if !report.is_crash_safe() {
                        return Err(format!("damage: {:?}", report.problems));
                    }
                    let fs = crate::mount(Arc::new(MemSource::new(image.to_vec())))
                        .map_err(|e| e.to_string())?;
                    let node = ops::find(&fs, "marked.txt").map_err(|e| e.to_string())?;
                    if read(&fs, node) != (Data { len: 700, seed: 3 }).bytes() {
                        return Err("the contents changed".into());
                    }
                    Ok(())
                },
            )
            .unwrap();
            assert!(report.is_clean(), "{kind:?} {mode:?}: {report}");
        }
        let (target, fs) = open(image.clone());
        mark(&fs, "marked.txt");
        fs.writer().unwrap().close().unwrap();
        let again = crate::mount(Arc::new(MemSource::new(target.snapshot()))).unwrap();
        let md = again
            .metadata(ops::find(&again, "marked.txt").unwrap())
            .unwrap();
        // The reader gives FAT's local time as it is stored.
        assert_eq!(
            md.modified.map(|t| t.unix_seconds()),
            Some(MARK_TIME + 3600),
            "{kind:?}"
        );
    }
}

/// The operations of [`outside_images`], with every path under `under`.
fn outside_op(under: &str, big: u64) -> Op {
    let d = |len: u64, seed: u64| Data { len, seed };
    let p = |s: &str| format!("{under}{s}");
    let mut steps = Vec::new();
    if let Some(folder) = under.strip_suffix('/') {
        steps.push(Step::Folder(folder.to_owned()));
    }
    steps.extend([
        Step::Folder(p("docs")),
        Step::Folder(p("docs/deep")),
        Step::Create(p("Hello World.txt"), d(100, 1)),
        Step::Create(p("UPPER.TXT"), d(0, 2)),
        Step::Create(p("lower.txt"), d(1, 3)),
        Step::Create(p("MiXed.Txt"), d(4097, 4)),
        Step::Create(p("\u{dc}n\u{ef}code name \u{2713}.txt"), d(70_000, 5)),
        Step::Create(p("a b.txt"), d(513, 6)),
        Step::Create(p(".hidden"), d(12, 7)),
        Step::Create(p("two.dots.txt"), d(3, 8)),
        Step::Create(p("docs/deep/big.bin"), d(big, 9)),
        Step::Folder(p("many")),
    ]);
    for i in 0..6 {
        steps.push(Step::Create(
            p(&format!("long file name {i}.txt")),
            d(10 + i, 20 + i),
        ));
    }
    for i in 0..200 {
        steps.push(Step::Create(
            p(&format!("many/file {i:05}")),
            d(16, 100 + i),
        ));
    }
    steps.extend([
        Step::Rename(
            p("Hello World.txt"),
            p("docs/hello renamed with a very long name for more entries.txt"),
        ),
        Step::Rename(p("docs"), p("documents")),
        Step::Overwrite(p("lower.txt"), d(200_000, 30)),
        Step::Overwrite(p("documents/deep/big.bin"), d(5, 31)),
        Step::Remove(p("UPPER.TXT")),
        Step::Remove(p(".hidden")),
    ]);
    Op {
        name: "outside",
        setup: vec![],
        steps,
        heavy: false,
    }
}

/// For each blank image `cut-*.img` in `ATLAS_FAT_OUTSIDE_DIR`, cuts every
/// standard operation in every mode and writes one image for each different
/// kind of leftover found, with the files no cut may touch in its
/// `expect.json`: for `tools/y4/check-linux.sh fat --replay --expect`.
#[test]
#[ignore = "writes images for the outside checkers"]
fn outside_cuts() {
    let dir = std::env::var("ATLAS_FAT_OUTSIDE_DIR").expect("ATLAS_FAT_OUTSIDE_DIR");
    let dir = std::path::PathBuf::from(dir);
    let blanks: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let n = p.file_name().unwrap().to_string_lossy().into_owned();
            n.starts_with("cut-") && n.ends_with(".img")
        })
        .collect();
    for path in blanks {
        let blank = std::fs::read(&path).unwrap();
        let kind = path.file_stem().unwrap().to_string_lossy().into_owned();
        let format = kind.trim_start_matches("cut-").to_owned();
        let mut seen = std::collections::BTreeSet::new();
        let mut list = ops::standard(cluster_size(&blank));
        list.retain(|o| !o.heavy);
        list.extend(moving_renames());
        for op in &list {
            let image = prepared(blank.clone(), op);
            let kept = op.before().unchanged(&op.after());
            for mode in MODES {
                let report = run_crash_cuts(
                    mode,
                    &mut || image.clone(),
                    &mut |device: Arc<dyn BlockTarget>| {
                        let fs = mount_writable(device, WriteOptions::default())?;
                        let r = op.run(&fs);
                        let _ = fs.writer().unwrap().close();
                        r
                    },
                    &mut |cut, image| {
                        judge(op, image)?;
                        // What is wrong, without the numbers: one image each.
                        let mut shape: Vec<String> = report_of(image)
                            .problems
                            .iter()
                            .map(|p| p.message.replace(|c: char| c.is_ascii_digit(), ""))
                            .collect();
                        shape.sort();
                        let what = shape.join(";");
                        let leftovers: Vec<&str> = what
                            .split(';')
                            .filter(|s| !s.contains("dirty") && !s.contains("cleanly"))
                            .collect();
                        if seen.insert(leftovers.join(";")) {
                            let name = format!("{kind}-{}-{mode:?}-{cut}", op.name);
                            ops::dump(&dir, &name, &format, image, &kept, &[])
                                .map_err(|e| e.to_string())?;
                        }
                        Ok(())
                    },
                )
                .unwrap();
                assert!(report.is_clean(), "{kind} {} {mode:?}: {report}", op.name);
            }
        }
    }
}

/// Times a 64 MiB file and 10 000 small files on the image named by
/// `ATLAS_FAT_TIME_IMAGE` (a blank FAT32 or FAT16 of 128 MiB or more).
#[test]
#[ignore = "a measurement: run in release"]
fn time_the_heavy_writes() {
    let path = std::env::var("ATLAS_FAT_TIME_IMAGE").expect("ATLAS_FAT_TIME_IMAGE");
    for op in ops::standard(4096).into_iter().filter(|o| o.heavy) {
        let blank = std::fs::read(&path).unwrap();
        let work = format!("{path}.work");
        std::fs::write(&work, &blank).unwrap();
        let fs = mount_writable(
            Arc::new(FileTarget::open(std::path::Path::new(&work)).unwrap()),
            WriteOptions::default(),
        )
        .unwrap();
        let at = std::time::Instant::now();
        op.run(&fs).unwrap();
        fs.writer().unwrap().close().unwrap();
        let took = at.elapsed();
        writeln!(std::io::stdout(), "{}: {took:?}", op.name).unwrap();
        drop(fs);
        std::fs::remove_file(&work).unwrap();
    }
}
