// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The writer through `FileSystemWrite`: the standard operations, power cuts in each, and what it
//! refuses.

use std::sync::Arc;

use atlas_fs_core::error::Error;
use atlas_fs_core::fs::{FileSystem, FileSystemWrite, NewTimes};
use atlas_fs_core::io::block::{BlockTarget, MemTarget};
use atlas_fs_core::testkit::{CutMode, ops, run_crash_cuts};

use crate::testkit::blank;
use crate::{Affs, mount, mount_writable};

const BS: u64 = 512;
/// 8000 blocks: the root is block 4000 and the first bitmap page ends at block 4065, so a file
/// allocated after the root crosses into the second page.
const BLOCKS: u32 = 8000;

fn data(len: u64, seed: u64) -> ops::Data {
    ops::Data { len, seed }
}

fn extra_ops() -> Vec<ops::Op> {
    use ops::Step::{Create, Folder, Overwrite, Remove, Rename};
    let s = String::from;
    let op = |name, setup: Vec<ops::Step>, steps: Vec<ops::Step>| ops::Op {
        name,
        setup,
        steps,
        heavy: false,
    };
    let mut many = ops::many_files(120);
    many.name = "many-files-small";
    many.heavy = false;
    // 130 blocks of data: an extension block, and the allocation crosses a bitmap page.
    let big = 130 * BS - 7;
    vec![
        many,
        op(
            "create-across-a-bitmap-page-with-an-extension",
            vec![],
            vec![Create(s("big"), data(big, 31))],
        ),
        op(
            "remove-across-a-bitmap-page",
            vec![Create(s("big"), data(big, 32))],
            vec![Remove(s("big"))],
        ),
        op(
            "overwrite-across-a-bitmap-page",
            vec![
                Create(s("big"), data(big, 33)),
                Create(s("pad"), data(BS, 1)),
            ],
            vec![Overwrite(s("big"), data(big + 3000, 34))],
        ),
        op(
            "nested",
            vec![Folder(s("p"))],
            vec![
                Folder(s("p/q")),
                Create(s("p/q/f"), data(1500, 3)),
                Create(s("p/g"), data(40, 4)),
            ],
        ),
        op(
            "move-a-folder",
            vec![
                Folder(s("from")),
                Folder(s("to")),
                Folder(s("from/sub")),
                Create(s("from/sub/f"), data(700, 5)),
            ],
            vec![Rename(s("from/sub"), s("to/sub"))],
        ),
        op(
            "rename-a-folder-to-another-chain",
            vec![Folder(s("d")), Create(s("d/f"), data(9, 1))],
            vec![Rename(s("d"), s("another name"))],
        ),
        op(
            "rename-in-the-same-chain",
            vec![Create(s("File"), data(9, 1))],
            vec![Rename(s("File"), s("fILE"))],
        ),
        // Names that hash into one chain: the chain grows and loses a middle entry.
        op(
            "chain-of-names",
            (0..60)
                .map(|i| Create(format!("c{i:02}"), data(i, i)))
                .collect(),
            vec![
                Remove(s("c07")),
                Rename(s("c20"), s("renamed twenty")),
                Create(s("c99"), data(5, 5)),
            ],
        ),
    ]
}

fn image(dos: u8) -> Vec<u8> {
    blank(dos, BLOCKS)
}

fn open(image: &[u8]) -> (Arc<MemTarget>, Affs) {
    let target = Arc::new(MemTarget::new(image.to_vec()));
    let volume = mount_writable(target.clone()).unwrap();
    (target, volume)
}

fn writer(volume: &Affs) -> &dyn FileSystemWrite {
    volume.writer().unwrap()
}

fn clean(volume: &Affs) -> Result<(), String> {
    let report = writer(volume).check().map_err(|e| e.to_string())?;
    if report.is_clean() {
        Ok(())
    } else {
        Err(format!("check: {:?}", report.problems))
    }
}

fn prepared(op: &ops::Op, dos: u8) -> Vec<u8> {
    let (target, volume) = open(&image(dos));
    op.prepare(&volume).unwrap();
    writer(&volume).close().unwrap();
    target.snapshot()
}

fn all_ops() -> Vec<ops::Op> {
    let mut list: Vec<ops::Op> = ops::standard(BS).into_iter().filter(|o| !o.heavy).collect();
    list.extend(extra_ops());
    list
}

/// With `DISK_ATLAS_AFFS_CUTS=<folder>`, the image and what it must hold are left there for
/// `tools/y4/check-linux.sh affs` (`xdftool` and `fstool` read it).
fn dump(name: &str, op: &ops::Op, image: &[u8], dos: u8) {
    let Some(folder) = std::env::var_os("DISK_ATLAS_AFFS_CUTS") else {
        return;
    };
    // What a cut left that the writer's mount finishes goes to the outside checkers finished.
    let target = Arc::new(MemTarget::new(image.to_vec()));
    let repaired = mount_writable(target.clone()).unwrap();
    writer(&repaired).close().unwrap();
    let snapshot = target.snapshot();
    let name = if snapshot == image {
        name.to_owned()
    } else {
        std::fs::write(
            std::path::Path::new(&folder).join(format!("rawstate-{name}-dos{dos}.bin")),
            image,
        )
        .unwrap();
        format!("fixed-{name}")
    };
    let volume = mount(Arc::new(MemTarget::new(snapshot.clone()))).unwrap();
    let all = if op.heavy {
        vec![op.before(), op.after()]
    } else {
        states(op)
    };
    let tree = all
        .iter()
        .find(|t| ops::verify(&volume, t, true, &[]).is_empty())
        .cloned()
        .unwrap_or_else(|| op.before());
    let gone: Vec<String> = all
        .iter()
        .flat_map(|t| t.0.keys().cloned())
        .filter(|p| !tree.0.keys().any(|k| k.eq_ignore_ascii_case(p)))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    ops::dump(
        std::path::Path::new(&folder),
        &format!("{name}-dos{dos}"),
        "affs",
        &snapshot,
        &tree,
        &gone,
    )
    .unwrap();
}

/// Every state a cut may leave: the volume after the first `k` steps, for each `k`.
fn states(op: &ops::Op) -> Vec<ops::Tree> {
    (0..=op.steps.len())
        .map(|k| {
            let mut part = op.clone();
            part.steps.truncate(k);
            part.after()
        })
        .collect()
}

fn matches_a_state(volume: &Affs, op: &ops::Op) -> Result<(), String> {
    let mut last = Vec::new();
    for tree in states(op) {
        let seen = ops::verify(volume, &tree, true, &[]);
        if seen.is_empty() {
            return Ok(());
        }
        last = seen;
    }
    Err(format!(
        "none of the {} states fits, last: {:?}",
        op.steps.len() + 1,
        &last[..last.len().min(4)]
    ))
}

/// A cut leaves the volume readable (a reader may see an item missing between an unlink and a
/// link); the writer's mount finishes it, and then it is one of the steps' states and checks clean.
fn judge(op: &ops::Op, image: &[u8]) -> Result<(), String> {
    let target = Arc::new(MemTarget::new(image.to_vec()));
    mount(target.clone()).map_err(|e| e.to_string())?;
    let volume = mount_writable(target).map_err(|e| e.to_string())?;
    clean(&volume)?;
    matches_a_state(&volume, op).map_err(|e| format!("after repair: {e}"))
}

#[test]
fn an_empty_volume_checks_clean_and_reads() {
    for dos in 0..=7u8 {
        if dos == 4 || dos == 5 {
            continue;
        }
        let (_, volume) = open(&image(dos));
        clean(&volume).unwrap();
        assert!(ops::top_names(&volume).unwrap().is_empty());
    }
}

#[test]
fn the_standard_operations_read_back_and_check_clean() {
    for dos in [0u8, 1, 3, 7] {
        for op in all_ops() {
            let (target, volume) = open(&prepared(&op, dos));
            op.run(&volume)
                .unwrap_or_else(|e| panic!("{} (dos {dos}): {e}", op.name));
            let seen = ops::verify(&volume, &op.after(), true, &[]);
            assert!(seen.is_empty(), "{} (dos {dos}): {seen:?}", op.name);
            clean(&volume).unwrap_or_else(|e| panic!("{} (dos {dos}): {e}", op.name));
            writer(&volume).close().unwrap();
            dump(&format!("done-{}", op.name), &op, &target.snapshot(), dos);
            let again = mount(target.clone()).unwrap();
            let seen = ops::verify(&again, &op.after(), true, &[]);
            assert!(
                seen.is_empty(),
                "{} reopened (dos {dos}): {seen:?}",
                op.name
            );
        }
    }
}

fn cuts(mode: CutMode, label: &str, dos: u8) {
    for op in all_ops() {
        let start = prepared(&op, dos);
        let found = run_crash_cuts(
            mode,
            &mut || start.clone(),
            &mut |device: Arc<dyn BlockTarget>| {
                let volume = mount_writable(device)?;
                op.run(&volume)?;
                writer(&volume).close()
            },
            &mut |after, image| {
                // The images are 4 MB each: the outside checkers get the FFS cuts of every operation
                // and the others' cuts of the operations that move names.
                let names = ["name", "move", "rename", "nested"];
                if label == "fail" && (dos <= 1 || names.iter().any(|n| op.name.contains(n))) {
                    dump(&format!("cut-{label}-{}-{after}", op.name), &op, image, dos);
                }
                judge(&op, image)
            },
        )
        .unwrap_or_else(|e| panic!("{}: {e}", op.name));
        assert!(
            found.is_clean(),
            "{} ({label}, dos {dos}): {found}",
            op.name
        );
    }
}

#[test]
fn a_cut_in_any_operation_leaves_the_old_volume_or_the_new_one() {
    for dos in [0u8, 1, 7] {
        cuts(CutMode::Fail, "fail", dos);
    }
}

#[test]
fn a_torn_write_leaves_the_old_volume_or_the_new_one() {
    for dos in [0u8, 1] {
        cuts(CutMode::TearSector, "torn", dos);
    }
}

#[test]
fn names_are_refused_when_they_cannot_be_stored() {
    let (_, volume) = open(&image(1));
    let w = writer(&volume);
    let root = volume.root();
    for bad in ["", ".", "..", "a/b", "a:b", "a\0b", "\u{20ac}"] {
        assert!(matches!(
            w.create_dir(root, bad, &NewTimes::default()),
            Err(Error::InvalidName { .. })
        ));
    }
    assert!(w.check_name(root, &"x".repeat(31)).is_err());
    w.create_dir(root, "d", &NewTimes::default()).unwrap();
    // The names are not case-sensitive.
    assert!(matches!(
        w.create_dir(root, "D", &NewTimes::default()),
        Err(Error::AlreadyExists { .. })
    ));
}

#[test]
fn volumes_the_writer_refuses() {
    // Blocks of more than 512 bytes and directory caches stay readable and are not written.
    let dircache = blank(4, BLOCKS);
    assert!(mount(Arc::new(MemTarget::new(dircache.clone()))).is_ok());
    assert!(mount_writable(Arc::new(MemTarget::new(dircache))).is_err());
    let sample = Arc::new(MemTarget::new(crate::testkit::SAMPLE.to_vec()));
    assert!(mount_writable(sample).is_ok());
    // The read-only preflight says the same without writing.
    let source = |b: Vec<u8>| Arc::new(atlas_fs_core::io::block::MemSource::new(b));
    assert!(crate::write_check(source(blank(4, BLOCKS))).is_err());
    assert!(crate::write_check(source(blank(1, BLOCKS))).is_ok());
    // A hard link: a header whose secondary type says so.
    let (target, volume) = open(&image(1));
    let f = writer(&volume)
        .create_file(
            volume.root(),
            "f",
            &mut &b"x"[..],
            1,
            &NewTimes::default(),
            &mut |_| std::ops::ControlFlow::Continue(()),
        )
        .unwrap();
    let mut linked = target.snapshot();
    let at = f.0 as usize * 512;
    linked[at + 508..at + 512].copy_from_slice(&(-4i32).to_be_bytes());
    let sum = linked[at..at + 512]
        .chunks(4)
        .map(|w| u32::from_be_bytes(w.try_into().unwrap()))
        .fold(0u32, u32::wrapping_add);
    let old = u32::from_be_bytes(linked[at + 20..at + 24].try_into().unwrap());
    linked[at + 20..at + 24].copy_from_slice(&old.wrapping_sub(sum).to_be_bytes());
    assert!(mount(Arc::new(MemTarget::new(linked.clone()))).is_ok());
    let refused = mount_writable(Arc::new(MemTarget::new(linked)))
        .err()
        .unwrap();
    assert!(refused.to_string().contains("hard links"), "{refused}");
}

#[test]
fn a_comment_and_the_read_only_flag_are_written() {
    use atlas_fs_core::fs::FileAttributes;
    let (_, volume) = open(&image(1));
    let w = writer(&volume);
    let root = volume.root();
    let f = w
        .create_file(
            root,
            "f",
            &mut &b"hi"[..],
            2,
            &NewTimes::default(),
            &mut |_| std::ops::ControlFlow::Continue(()),
        )
        .unwrap();
    w.write_xattr(f, crate::COMMENT_ATTR, &mut &b"a note"[..], 6, &mut |_| {
        std::ops::ControlFlow::Continue(())
    })
    .unwrap();
    w.set_attributes(f, FileAttributes(FileAttributes::READ_ONLY))
        .unwrap();
    assert_eq!(
        volume.read_xattr(f, crate::COMMENT_ATTR, 100).unwrap(),
        Some(b"a note".to_vec())
    );
    assert_eq!(volume.metadata(f).unwrap().owner.unwrap().mode & 0o200, 0);
    w.remove_xattr(f, crate::COMMENT_ATTR).unwrap();
    assert!(volume.xattrs(f).unwrap().is_empty());
    clean(&volume).unwrap();
}

/// The 64 MiB file and the 10 000-file folder.
#[test]
#[ignore = "large: seconds to minutes"]
fn the_heavy_operations() {
    for op in ops::standard(BS) {
        if !op.heavy {
            continue;
        }
        let started = std::time::Instant::now();
        let (target, volume) = open(&blank(1, 200_000));
        op.prepare(&volume).unwrap();
        op.run(&volume)
            .unwrap_or_else(|e| panic!("{}: {e}", op.name));
        let ran = started.elapsed();
        let seen = ops::verify(&volume, &op.after(), true, &[]);
        assert!(
            seen.is_empty(),
            "{}: {:?}",
            op.name,
            &seen[..seen.len().min(5)]
        );
        clean(&volume).unwrap_or_else(|e| panic!("{}: {e}", op.name));
        writer(&volume).close().unwrap();
        #[allow(clippy::print_stderr)]
        {
            eprintln!("{}: run {ran:?}, all {:?}", op.name, started.elapsed());
        }
        dump(&format!("done-{}", op.name), &op, &target.snapshot(), 1);
    }
}

#[test]
fn the_write_fuzz_entry_runs_on_its_seeds() {
    for (n, seed) in crate::testkit::write_seeds().into_iter().enumerate() {
        if let Some(folder) = std::env::var_os("DISK_ATLAS_AFFS_SEEDS") {
            std::fs::write(
                std::path::Path::new(&folder).join(format!("write-seed-{n}")),
                &seed,
            )
            .unwrap();
        }
        crate::testkit::fuzz_write(&seed);
        // And on one-byte damage across the first blocks of the volume.
        let mut damaged = seed.clone();
        for at in (8..seed.len().min(8 + 4096)).step_by(5) {
            damaged[at] ^= 0xff;
            crate::testkit::fuzz_write(&damaged);
            damaged[at] ^= 0xff;
        }
    }
}

/// A cut in the 64 MiB file and in the 10 000-file folder (at most 64 cut points each, on a
/// 100 MiB volume whose 50 bitmap pages need the bitmap extension blocks): every cut mounts,
/// repairs, checks clean and holds a prefix of the steps.
#[test]
#[ignore = "large: minutes"]
fn a_cut_in_the_heavy_operations_leaves_a_prefix() {
    for op in ops::standard(BS) {
        if !op.heavy {
            continue;
        }
        let start = {
            let (target, volume) = open(&blank(1, 200_000));
            op.prepare(&volume).unwrap();
            writer(&volume).close().unwrap();
            target.snapshot()
        };
        let found = run_crash_cuts(
            CutMode::Fail,
            &mut || start.clone(),
            &mut |device: Arc<dyn BlockTarget>| {
                let volume = mount_writable(device)?;
                op.run(&volume)?;
                writer(&volume).close()
            },
            &mut |_, image| {
                let target = Arc::new(MemTarget::new(image.to_vec()));
                let volume = mount_writable(target).map_err(|e| e.to_string())?;
                clean(&volume)?;
                // The folder of many files holds the first k files; anything else is all or nothing.
                let k = match volume
                    .lookup(volume.root(), "many")
                    .map_err(|e| e.to_string())?
                {
                    Some(dir) if op.name == "many-files" => {
                        let mut stream = volume.read_dir(dir).map_err(|e| e.to_string())?;
                        let mut batch = atlas_fs_core::fs::DirBatch::default();
                        let mut n = 1usize;
                        loop {
                            batch.clear();
                            let p = stream
                                .next_batch(&mut batch, 4096)
                                .map_err(|e| e.to_string())?;
                            n += batch.iter().count();
                            if p == atlas_fs_core::fs::DirProgress::Done {
                                break n;
                            }
                        }
                    }
                    _ => usize::from(op.name != "many-files") * op.steps.len(),
                };
                let mut part = op.clone();
                part.steps.truncate(k);
                let seen = ops::verify(&volume, &part.after(), true, &[]);
                if seen.is_empty() {
                    return Ok(());
                }
                // The large file may also be absent (the cut before the link).
                let mut none = op.clone();
                none.steps.clear();
                let seen = ops::verify(&volume, &none.after(), true, &[]);
                if seen.is_empty() {
                    Ok(())
                } else {
                    Err(format!("k = {k}: {:?}", &seen[..seen.len().min(3)]))
                }
            },
        )
        .unwrap_or_else(|e| panic!("{}: {e}", op.name));
        assert!(found.is_clean(), "{}: {found}", op.name);
    }
}

#[test]
fn the_volume_clock_is_the_hosts_local_time() {
    let stamp = |offset: i32| {
        let target = Arc::new(MemTarget::new(image(1)));
        let options = crate::MountOptions {
            utc_offset_secs: offset,
            ..Default::default()
        };
        let volume = crate::mount_writable_with(target as Arc<dyn BlockTarget>, options).unwrap();
        let d = writer(&volume)
            .create_dir(volume.root(), "d", &NewTimes::default())
            .unwrap();
        volume.metadata(d).unwrap().modified.unwrap().unix_seconds()
    };
    let (utc, east) = (stamp(0), stamp(3600));
    assert!((east - utc - 3600).abs() <= 2, "{utc} {east}");
}
