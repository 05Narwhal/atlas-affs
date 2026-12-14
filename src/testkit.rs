// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! The fuzz entry point and the sample image.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::unwrap_used
)]

use std::sync::Arc;

use atlas_fs_core::fs::{DirBatch, DirProgress, FileSystem, NodeId, NodeKind, Stream};
use atlas_fs_core::io::block::MemSource;

use crate::mount;

/// A 144 KiB `DOS\3` hard disk image made by `xdftool`: folders, a file of 80 000 bytes (with
/// extension blocks), files of 0, 12, 488 and 512 bytes, a comment and protection bits.
pub const SAMPLE: &[u8] = include_bytes!("../tests/data/sample.hdf");

/// Mounts `data` and reads everything reachable, bounded. Never panics.
pub fn fuzz_open(data: &[u8]) {
    let Ok(fs) = mount(Arc::new(MemSource::new(data.to_vec()))) else {
        return;
    };
    let _ = fs.info();
    let mut stack = vec![(fs.root(), 0usize)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        visited += 1;
        if visited > 2000 || depth > 16 {
            continue;
        }
        let Ok(mut stream) = fs.read_dir(dir) else {
            continue;
        };
        let mut batch = DirBatch::default();
        let mut rows = Vec::new();
        for _ in 0..64 {
            batch.clear();
            let Ok(progress) = stream.next_batch(&mut batch, 256) else {
                break;
            };
            for e in batch.iter() {
                rows.push((e.node, e.kind, e.name.to_string()));
            }
            if matches!(progress, DirProgress::Done) {
                break;
            }
        }
        for (node, kind, name) in rows.into_iter().take(512) {
            let _ = fs.metadata(node);
            let _ = fs.xattrs(node);
            let _ = fs.lookup(dir, &name);
            match kind {
                NodeKind::Directory => stack.push((node, depth + 1)),
                _ => {
                    if let Ok(src) = fs.open(node, Stream::Data) {
                        let len = src.len().min(1 << 16);
                        let mut buf = vec![0u8; len as usize];
                        let _ = src.read_at(0, &mut buf);
                    }
                }
            }
        }
    }
    let _ = fs.lookup(NodeId(0), "x");
}

/// A blank volume of `total` blocks of 512 bytes: `dos` is the boot block's type byte (0 to 7), the
/// root is in the middle, the bitmap blocks follow it (with extension blocks past 25).
pub fn blank(dos: u8, total: u32) -> Vec<u8> {
    use crate::format::{ST_ROOT, T_HEADER, boot_checksum, seal, set_word, to_amiga};
    use atlas_fs_core::fs::Timestamp;
    const BS: usize = 512;
    let e = |back: usize| BS / 4 - back;
    let root = total / 2;
    let per = (BS as u32 / 4 - 1) * 32;
    let pages = (total - 2).div_ceil(per);
    let exts = pages.saturating_sub(25).div_ceil(BS as u32 / 4 - 1);
    let mut image = vec![0u8; total as usize * BS];
    image[..4].copy_from_slice(&[b'D', b'O', b'S', dos]);
    set_word(&mut image[..1024], 2, root);
    let sum = boot_checksum(&image[..1024]);
    set_word(&mut image[..1024], 1, sum);
    let page_block = |i: u32| root + 1 + i;
    let ext_block = |i: u32| root + 1 + pages + i;
    for i in 0..pages {
        let mut page = vec![0u8; BS];
        for rel in 0..per {
            let b = 2 + u64::from(i) * u64::from(per) + u64::from(rel);
            let used = b >= u64::from(total)
                || b == u64::from(root)
                || (b > u64::from(root) && b <= u64::from(root + pages + exts));
            if !used {
                let w = 1 + rel as usize / 32;
                let at = w * 4;
                let old = u32::from_be_bytes(page[at..at + 4].try_into().unwrap());
                page[at..at + 4].copy_from_slice(&(old | 1 << (rel % 32)).to_be_bytes());
            }
        }
        seal(&mut page, 0);
        let at = page_block(i) as usize * BS;
        image[at..at + BS].copy_from_slice(&page);
    }
    for x in 0..exts {
        let mut b = vec![0u8; BS];
        for k in 0..(BS / 4 - 1) as u32 {
            let page = 25 + x * (BS as u32 / 4 - 1) + k;
            if page < pages {
                set_word(&mut b, k as usize, page_block(page));
            }
        }
        if x + 1 < exts {
            set_word(&mut b, BS / 4 - 1, ext_block(x + 1));
        }
        let at = ext_block(x) as usize * BS;
        image[at..at + BS].copy_from_slice(&b);
    }
    let mut r = vec![0u8; BS];
    set_word(&mut r, 0, T_HEADER);
    set_word(&mut r, 3, (BS / 4 - 56) as u32);
    set_word(&mut r, e(50), u32::MAX);
    for i in 0..pages.min(25) {
        set_word(&mut r, e(49) + i as usize, page_block(i));
    }
    if exts > 0 {
        set_word(&mut r, e(24), ext_block(0));
    }
    let date = to_amiga(Timestamp::from_unix(1_800_000_000, 0));
    for at in [e(23), e(10), e(7)] {
        set_word(&mut r, at, date.0);
        set_word(&mut r, at + 1, date.1);
        set_word(&mut r, at + 2, date.2);
    }
    r[e(20) * 4] = 6;
    r[e(20) * 4 + 1..e(20) * 4 + 7].copy_from_slice(b"Volume");
    set_word(&mut r, e(1), u32::from_be_bytes(ST_ROOT.to_be_bytes()));
    seal(&mut r, 5);
    let at = root as usize * BS;
    image[at..at + BS].copy_from_slice(&r);
    image
}

/// Mounts `data[8..]` writable (a hostile image) and does the few operations `data[..8]` pick:
/// create, make a folder, move, remove, overwrite, set a comment. Never panics; the check runs
/// after, and a volume the writer left must not make it fail.
pub fn fuzz_write(data: &[u8]) {
    use atlas_fs_core::fs::NewTimes;
    use atlas_fs_core::io::block::{BlockTarget, MemTarget};
    let (Some(script), Some(image)) = (data.get(..8), data.get(8..)) else {
        return;
    };
    let target = Arc::new(MemTarget::new(image.to_vec()));
    let Ok(fs) = crate::mount_writable(target.clone() as Arc<dyn BlockTarget>) else {
        return;
    };
    let Some(w) = fs.writer() else {
        return;
    };
    let times = NewTimes::default();
    let mut go = |_: u64| std::ops::ControlFlow::Continue(());
    let root = fs.root();
    let mut folder = root;
    for (i, op) in script.iter().enumerate() {
        let name = format!("n{}", op % 7);
        let len = u64::from(*op) * 37 % 4000;
        let bytes = vec![*op; len as usize];
        match op % 6 {
            0 => {
                let _ = w.create_file(folder, &name, &mut &bytes[..], len, &times, &mut go);
            }
            1 => {
                if let Ok(node) = w.create_dir(folder, &name, &times) {
                    folder = node;
                }
            }
            2 => {
                if let Ok(Some(node)) = fs.lookup(folder, &name) {
                    let _ = w.rename(node, root, &format!("m{i}"));
                }
            }
            3 => {
                if let Ok(Some(node)) = fs.lookup(folder, &name) {
                    let _ = w.remove(node);
                }
            }
            4 => {
                if let Ok(Some(node)) = fs.lookup(folder, &name) {
                    let _ = w.overwrite(node, &mut &bytes[..], len, &times, &mut go);
                }
            }
            _ => {
                if let Ok(Some(node)) = fs.lookup(folder, &name) {
                    let _ = w.write_xattr(
                        node,
                        crate::COMMENT_ATTR,
                        &mut &bytes[..len.min(30) as usize],
                        len.min(30),
                        &mut go,
                    );
                }
            }
        }
    }
    let _ = w.check();
    let _ = w.close();
}

/// Seed inputs for [`fuzz_write`]: a script, then a volume.
pub fn write_seeds() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (script, image) in [
        ([0u8, 1, 0, 2, 3, 4, 5, 0], blank(1, 96)),
        ([1, 1, 0, 0, 1, 2, 0, 3], blank(0, 64)),
        ([0, 0, 0, 0, 0, 0, 0, 0], SAMPLE.to_vec()),
        ([1, 0, 2, 0, 3, 4, 5, 1], blank(7, 128)),
    ] {
        let mut v = script.to_vec();
        v.extend_from_slice(&image);
        out.push(v);
    }
    out
}
