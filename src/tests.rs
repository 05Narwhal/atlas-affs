// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Julian A. Loy.

use std::sync::Arc;

use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeId, NodeKind, Stream};
use atlas_fs_core::io::block::MemSource;

use crate::testkit::{SAMPLE, fuzz_open};
use crate::{Affs, mount};

fn open(data: &[u8]) -> Affs {
    mount(Arc::new(MemSource::new(data.to_vec()))).unwrap()
}

fn list(fs: &Affs, dir: NodeId) -> Vec<(String, NodeId, NodeKind)> {
    let mut s = fs.read_dir(dir).unwrap();
    let mut b = DirBatch::default();
    let mut out = Vec::new();
    loop {
        b.clear();
        let p = s.next_batch(&mut b, 64).unwrap();
        for e in b.iter() {
            out.push((e.name.to_string(), e.node, e.kind));
        }
        if matches!(p, DirProgress::Done) {
            break;
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn read_all(fs: &Affs, node: NodeId) -> Vec<u8> {
    let src = fs.open(node, Stream::Data).unwrap();
    let mut buf = vec![0u8; src.len() as usize];
    src.read_at(0, &mut buf).unwrap();
    buf
}

fn path(fs: &Affs, p: &str) -> NodeId {
    let mut n = fs.root();
    for part in p.split('/') {
        n = fs.lookup(n, part).unwrap().unwrap();
    }
    n
}

#[test]
fn sample_lists_and_reads_every_file() {
    let fs = open(SAMPLE);
    let info = fs.info();
    assert_eq!(info.name, "Sample");
    assert_eq!(info.format, Some("AFFS"));
    assert_eq!(fs.dos_type().0, 3);
    let names: Vec<String> = list(&fs, fs.root()).into_iter().map(|e| e.0).collect();
    assert_eq!(names, ["big.bin", "empty.bin", "small.txt", "sub"]);
    assert_eq!(read_all(&fs, path(&fs, "small.txt")), b"hello amiga\n");
    assert_eq!(read_all(&fs, path(&fs, "empty.bin")), b"");
    let big: Vec<u8> = (0..80000usize)
        .map(|i| ((i * 31 + i / 512) % 256) as u8)
        .collect();
    assert_eq!(read_all(&fs, path(&fs, "big.bin")), big);
    let e488: Vec<u8> = (0..488usize).map(|i| ((i * 7) % 251) as u8).collect();
    assert_eq!(read_all(&fs, path(&fs, "sub/exact488.bin")), e488);
    let e512: Vec<u8> = (0..512usize).map(|i| ((i * 13) % 241) as u8).collect();
    assert_eq!(read_all(&fs, path(&fs, "sub/exact512.bin")), e512);
    assert_eq!(read_all(&fs, path(&fs, "sub/deep/Long.txt")), b"deep\n");
    // Names fold case.
    assert!(fs.lookup(fs.root(), "SMALL.TXT").unwrap().is_some());
    assert!(fs.lookup(fs.root(), "nope").unwrap().is_none());
}

#[test]
fn sample_comment_protection_and_dates() {
    let fs = open(SAMPLE);
    let n = path(&fs, "small.txt");
    let m = fs.metadata(n).unwrap();
    assert_eq!(m.size, Some(12));
    assert!(m.modified.is_some());
    // 0x05: delete and write denied, read and execute allowed.
    assert_eq!(m.owner.unwrap().mode, 0o555);
    assert_eq!(
        fs.read_xattr(n, crate::COMMENT_ATTR, 100).unwrap().unwrap(),
        b"a comment"
    );
    assert_eq!(fs.metadata(fs.root()).unwrap().kind, NodeKind::Directory);
    assert_eq!(fs.info().free_bytes, Some(57856));
}

#[test]
fn soft_link_target() {
    let fs = open(include_bytes!("../tests/data/link.hdf"));
    let n = path(&fs, "sl.lnk");
    let m = fs.metadata(n).unwrap();
    assert_eq!(m.kind, NodeKind::Symlink);
    assert_eq!(m.link_target.as_deref(), Some("small.txt"));
}

#[test]
fn hostile_images_do_not_panic() {
    // A flipped byte in every block of the sample, a stride of 7 within each block.
    for blk in 0..SAMPLE.len() / 512 {
        for off in [0usize, 5, 24, 100, 311, 440, 500, 508, 511] {
            let mut img = SAMPLE.to_vec();
            img[blk * 512 + off] ^= 0xff;
            fuzz_open(&img);
        }
    }
    for len in [0usize, 1, 511, 1024, 4096, 70000] {
        fuzz_open(&SAMPLE[..len.min(SAMPLE.len())]);
    }
    fuzz_open(&vec![0u8; 200_000]);
    fuzz_open(&vec![0xffu8; 200_000]);
    let mut dos = vec![0u8; 200_000];
    dos[..4].copy_from_slice(b"DOS\x03");
    fuzz_open(&dos);
}

#[test]
fn a_hash_chain_that_loops_is_an_error() {
    let fs = open(SAMPLE);
    // Point a header's next_hash at itself and the listing must stop.
    let root = fs.root().0 as usize;
    let mut img = SAMPLE.to_vec();
    let slot = (6..78).find(|i| {
        u32::from_be_bytes(
            img[root * 512 + i * 4..root * 512 + i * 4 + 4]
                .try_into()
                .unwrap(),
        ) != 0
    });
    let i = slot.unwrap();
    let head = u32::from_be_bytes(
        img[root * 512 + i * 4..root * 512 + i * 4 + 4]
            .try_into()
            .unwrap(),
    ) as usize;
    img[head * 512 + 496..head * 512 + 500].copy_from_slice(&(head as u32).to_be_bytes());
    // Fix the header's checksum so the loop, not the checksum, is what the reader meets.
    let blk = &mut img[head * 512..(head + 1) * 512];
    blk[20..24].fill(0);
    let sum = crate::format::sum_words(blk);
    blk[20..24].copy_from_slice(&0u32.wrapping_sub(sum).to_be_bytes());
    let fs = open(&img);
    assert!(fs.read_dir(fs.root()).is_err());
}

/// Walks `fs` and compares every file with the same path under `exp`; returns the file count.
fn compare_tree(fs: &Affs, dir: NodeId, exp: &std::path::Path) -> usize {
    let mut files = 0;
    for (name, node, kind) in list(fs, dir) {
        let path = exp.join(&name);
        match kind {
            NodeKind::Directory => {
                assert!(
                    path.is_dir(),
                    "{} is not a folder in the reference",
                    path.display()
                );
                files += compare_tree(fs, node, &path);
            }
            NodeKind::File => {
                let want =
                    std::fs::read(&path).unwrap_or_else(|_| panic!("{} missing", path.display()));
                assert_eq!(read_all(fs, node), want, "{}", path.display());
                files += 1;
            }
            _ => {}
        }
    }
    files
}

/// Images made by `xdftool` (`<name>.adf` or `.hdf` with the files `xdftool unpack` took out in
/// `<name>.exp`), in the folder `AFFS_REF_DIR`.
#[test]
#[ignore = "needs the reference images"]
fn reference_images_read_equal() {
    let dir = std::path::PathBuf::from(std::env::var("AFFS_REF_DIR").expect("AFFS_REF_DIR"));
    let mut seen = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext != "adf" && ext != "hdf" {
            continue;
        }
        let exp = p.with_extension("exp");
        if !exp.is_dir() {
            continue;
        }
        let fs = open(&std::fs::read(&p).unwrap());
        let n = compare_tree(&fs, fs.root(), &exp);
        eprintln!(
            "{}: {} files equal ({})",
            p.display(),
            n,
            fs.dos_type().name()
        );
        assert!(n > 0);
        if p.file_name().is_some_and(|n| n == "big.hdf") {
            // 214 816 blocks: 53 bitmap blocks, so the bitmap extension chain is read; xdftool info says 109 872 128 free.
            assert_eq!(fs.info().free_bytes, Some(109_872_128));
        }
        seen += 1;
    }
    assert!(seen > 0);
}
