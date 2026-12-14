// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Writing an Amiga OFS or FFS volume.
//!
//! Every step is one 512-byte block, so a cut leaves a block whole or not written. The order of the
//! steps is what keeps a volume consistent (measured with `xdftool fsck`, see Disk Atlas's
//! `y4-writers.md`): the bitmap bits of new blocks are set first (a cut leaves a leak, which is
//! harmless), then data blocks, extension blocks and the header are written, and the header is
//! linked into its folder's hash chain last. A removal unlinks first, then frees the header's bit,
//! then the rest. A move or a rename that changes the hash slot unlinks, rewrites the header, links:
//! a cut in between leaves a valid header nothing reaches, which the next writable mount links back
//! (to the old place or the new one). Overwriting writes the new blocks first and switches the
//! header in one write; nothing is edited in place.
//!
//! The writer refuses volumes with hard links, directory caches (`DOS\4`, `DOS\5`) and blocks of
//! more than 512 bytes (Julian, 2026-12-13).

// The writer's own arithmetic is on block numbers and counts below the volume's size, on a block
// of 512 bytes it owns; what comes from the disk is validated by the reader's parsers first.
#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing
)]

use std::ops::ControlFlow;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use atlas_fs_core::error::{Error, IoContext, Result};
use atlas_fs_core::fs::{
    Allowed, CheckReport, FileAttributes, FileSystemWrite, NewTimes, NodeId, ProblemKind,
    Timestamp, WriteSupport,
};
use atlas_fs_core::io::block::BlockTarget;

use crate::format::{
    MAX_COMMENT_LEN, MAX_LONG_NAME_LEN, MAX_NAME_LEN, ST_FILE, ST_LINKDIR, ST_LINKFILE, ST_ROOT,
    ST_SOFTLINK, ST_USERDIR, T_DATA, T_HEADER, T_LIST, hash_name, invalid, seal, set_word,
    sum_words, to_amiga, to_latin1, upper, word,
};
use crate::read::{COMMENT_ATTR, FIRST_BLOCK, Hdr, Inner, Layout, MountOptions, lock};

/// The only block size the writer works on: a torn write of a larger block would break the
/// one-block steps the order of writes relies on.
const WRITE_BLOCK: usize = 512;
/// The blocks one batch of file data is written in (bytes).
const BATCH: usize = 64 * 1024;

/// The write side of a mounted volume.
pub(crate) struct Writer {
    target: Arc<dyn BlockTarget>,
    utc_offset: i32,
    state: Mutex<WState>,
}

struct WState {
    bm: Bitmap,
    cursor: u32,
}

/// The allocation bitmap as it is on disk: a bit set means the block is free.
struct Bitmap {
    pages: Vec<Page>,
    /// The bitmap extension blocks (they hold page numbers only).
    ext: Vec<u32>,
    total: u32,
    free: u64,
}

struct Page {
    block: u32,
    data: Vec<u8>,
    dirty: bool,
}

const PER_PAGE: u64 = (WRITE_BLOCK as u64 / 4 - 1) * 32;

impl Bitmap {
    /// The page, the byte offset of the word and the bit of `b`.
    fn locate(&self, b: u32) -> Option<(usize, usize, u32)> {
        let rel = u64::from(b).checked_sub(u64::from(FIRST_BLOCK))?;
        let page = usize::try_from(rel / PER_PAGE).ok()?;
        let r = rel % PER_PAGE;
        Some((page, 4 * (1 + (r / 32) as usize), (r % 32) as u32))
    }

    fn is_free(&self, b: u32) -> bool {
        let Some((p, w, bit)) = self.locate(b) else {
            return false;
        };
        b < self.total
            && self
                .pages
                .get(p)
                .is_some_and(|pg| word(&pg.data, w / 4) >> bit & 1 == 1)
    }

    fn set(&mut self, b: u32, free: bool) {
        let Some((p, w, bit)) = self.locate(b) else {
            return;
        };
        if b >= self.total {
            return;
        }
        let Some(pg) = self.pages.get_mut(p) else {
            return;
        };
        let old = word(&pg.data, w / 4);
        let new = if free {
            old | (1 << bit)
        } else {
            old & !(1 << bit)
        };
        if new != old {
            set_word(&mut pg.data, w / 4, new);
            pg.dirty = true;
            if free {
                self.free += 1;
            } else {
                self.free = self.free.saturating_sub(1);
            }
        }
    }
}

/// What a walk of the volume found.
struct Scan {
    seen: Vec<u64>,
    problems: Vec<(ProblemKind, String)>,
    checked: u64,
    links: bool,
}

impl Scan {
    fn new(total: u32) -> Self {
        Self {
            seen: vec![0; (total as usize).div_ceil(64)],
            problems: Vec::new(),
            checked: 0,
            links: false,
        }
    }

    fn is_seen(&self, b: u32) -> bool {
        self.seen
            .get(b as usize / 64)
            .is_some_and(|w| w >> (b % 64) & 1 == 1)
    }

    fn problem(&mut self, kind: ProblemKind, message: String) {
        if self.problems.len() < CheckReport::MAX_PROBLEMS {
            self.problems.push((kind, message));
        }
    }

    /// Marks a block as reached; false (and a problem) when something reached it before.
    fn mark(&mut self, b: u32, what: &str) -> bool {
        if self.is_seen(b) {
            self.problem(
                ProblemKind::Damage,
                format!("block {b} is used twice ({what})"),
            );
            return false;
        }
        if let Some(w) = self.seen.get_mut(b as usize / 64) {
            *w |= 1 << (b % 64);
        }
        true
    }

    fn damaged(&self) -> bool {
        self.problems.iter().any(|(k, _)| *k == ProblemKind::Damage)
    }
}

fn e(back: usize) -> usize {
    Layout::from_end(WRITE_BLOCK, back)
}

/// A UTC time as the volume's local clock reads: days, minutes and ticks.
fn local(t: Timestamp, utc_offset: i32) -> (u32, u32, u32) {
    to_amiga(Timestamp::from_unix(
        t.unix_seconds().saturating_add(i64::from(utc_offset)),
        t.subsec_nanos(),
    ))
}

fn io_read(err: std::io::Error) -> Error {
    Error::io(
        IoContext::Path {
            op: "reading",
            path: std::path::PathBuf::from("the data to write"),
        },
        err,
    )
}

impl Inner {
    fn utc_offset(&self) -> i32 {
        self.write.as_ref().map_or(0, |w| w.utc_offset)
    }

    fn now(&self) -> (u32, u32, u32) {
        local(
            Timestamp::from_system_time(SystemTime::now()),
            self.utc_offset(),
        )
    }

    fn writer(&self) -> Result<&Writer> {
        self.write
            .as_ref()
            .ok_or_else(|| Error::unsupported("this volume is mounted read-only"))
    }

    /// Bytes of file data a data block carries.
    fn dpb(&self) -> usize {
        if self.dos.ffs() {
            self.bs
        } else {
            self.bs - 24
        }
    }

    fn long_layout(&self, sec: i32) -> bool {
        self.dos.longname() && sec != ST_ROOT
    }

    /// Index of the first of the three date words of a header.
    fn date_at(&self, sec: i32) -> usize {
        if self.long_layout(sec) { e(15) } else { e(23) }
    }

    fn put(&self, n: u32, buf: &mut [u8], sum_at: usize) -> Result<()> {
        seal(buf, sum_at);
        self.writer()?
            .target
            .write_at(u64::from(n) * self.bs as u64, buf)
    }

    // ---------------------------------------------------------------- the bitmap

    fn load_bitmap(&self) -> Result<(Bitmap, bool)> {
        let root = self.block(self.root)?;
        let flag = word(&root, e(50)) == u32::MAX;
        let covered = u64::from(self.total.saturating_sub(FIRST_BLOCK));
        let needed = usize::try_from(covered.div_ceil(PER_PAGE)).unwrap_or(0);
        let mut numbers: Vec<u32> = (0..25).map(|i| word(&root, e(49) + i)).collect();
        let mut ext = Vec::new();
        let mut next = word(&root, e(24));
        while numbers.len() < needed && next != 0 {
            if ext.len() as u64 > u64::from(self.total) {
                return Err(invalid(next, "bitmap extension chain", 0));
            }
            let b = self.block(next)?;
            ext.push(next);
            numbers.extend((0..self.bs / 4 - 1).map(|i| word(&b, i)));
            next = word(&b, self.bs / 4 - 1);
        }
        if numbers.len() < needed || numbers.iter().take(needed).any(|n| *n == 0) {
            return Err(Error::unsupported(
                "a bitmap that does not cover the volume",
            ));
        }
        let mut pages = Vec::with_capacity(needed);
        for &n in numbers.iter().take(needed) {
            let data = self.block(n)?;
            if flag && sum_words(&data) != 0 {
                return Err(invalid(n, "bitmap checksum", u64::from(word(&data, 0))));
            }
            pages.push(Page {
                block: n,
                data,
                dirty: false,
            });
        }
        let mut bm = Bitmap {
            pages,
            ext,
            total: self.total,
            free: 0,
        };
        bm.free = (FIRST_BLOCK..self.total).filter(|b| bm.is_free(*b)).count() as u64;
        Ok((bm, flag))
    }

    fn flush_bitmap(&self, bm: &mut Bitmap) -> Result<()> {
        let target = &self.writer()?.target;
        for pg in bm.pages.iter_mut().filter(|p| p.dirty) {
            seal(&mut pg.data, 0);
            target.write_at(u64::from(pg.block) * self.bs as u64, &pg.data)?;
            pg.dirty = false;
        }
        Ok(())
    }

    /// `n` free blocks from the cursor on, marked used on disk before they are returned.
    fn alloc(&self, st: &mut WState, n: usize) -> Result<Vec<u32>> {
        if n as u64 > st.bm.free {
            return Err(Error::NoSpace {
                needed: n as u64,
                free: st.bm.free,
                what: "volume full",
            });
        }
        let mut out = Vec::with_capacity(n);
        let mut b = st.cursor.max(FIRST_BLOCK);
        if b >= self.total {
            b = FIRST_BLOCK;
        }
        for _ in FIRST_BLOCK..self.total {
            if out.len() == n {
                break;
            }
            if st.bm.is_free(b) {
                out.push(b);
            }
            b += 1;
            if b >= self.total {
                b = FIRST_BLOCK;
            }
        }
        if out.len() < n {
            return Err(Error::NoSpace {
                needed: n as u64,
                free: out.len() as u64,
                what: "volume full",
            });
        }
        for &x in &out {
            st.bm.set(x, false);
        }
        self.flush_bitmap(&mut st.bm)?;
        st.cursor = b;
        Ok(out)
    }

    fn release(&self, st: &mut WState, blocks: &[u32]) -> Result<()> {
        for &b in blocks {
            st.bm.set(b, true);
        }
        self.flush_bitmap(&mut st.bm)
    }

    // ---------------------------------------------------------------- walking the volume

    /// The data blocks and the extension blocks of a file.
    fn file_blocks(&self, h: &Hdr) -> Result<(Vec<u32>, Vec<u32>)> {
        let mut data = self.pointers_of(&h.block, h.high_seq)?;
        let mut ext = Vec::new();
        let mut next = h.extension;
        while next != 0 {
            if ext.len() as u64 > u64::from(self.total) {
                return Err(invalid(h.block, "extension chain", 0));
            }
            let buf = self.block(next)?;
            if word(&buf, 0) != T_LIST
                || sum_words(&buf) != 0
                || word(&buf, e(3)) != h.block
                || word(&buf, 1) != next
            {
                return Err(invalid(next, "extension block", u64::from(word(&buf, 0))));
            }
            data.extend(self.pointer_list(&buf, word(&buf, 2), next)?);
            ext.push(next);
            next = word(&buf, e(2));
            if data.len() as u64 > u64::from(self.total) {
                return Err(invalid(h.block, "data pointers", data.len() as u64));
            }
        }
        if let Some(bad) = data.iter().find(|p| **p < FIRST_BLOCK || **p >= self.total) {
            return Err(invalid(h.block, "data block pointer", u64::from(*bad)));
        }
        Ok((data, ext))
    }

    /// Walks every folder from the root. With `verify`, file sizes and OFS data blocks are
    /// checked too (reads every data block of an OFS volume).
    fn scan(&self, bm: &Bitmap, verify: bool) -> Result<Scan> {
        let mut sc = Scan::new(self.total);
        for b in [0, 1, self.root] {
            sc.mark(b, "the volume's own");
        }
        for b in bm
            .pages
            .iter()
            .map(|p| p.block)
            .chain(bm.ext.iter().copied())
        {
            sc.mark(b, "the bitmap");
        }
        let intl = self.dos.intl();
        let ht = self.ht_size();
        let mut stack = vec![self.root];
        while let Some(d) = stack.pop() {
            let dir = match self.header(d) {
                Ok(h) => h,
                Err(err) => {
                    sc.problem(ProblemKind::Damage, format!("folder {d}: {err}"));
                    continue;
                }
            };
            sc.checked += 1;
            let mut names: Vec<Vec<u8>> = Vec::new();
            for (slot, &head) in dir.table.iter().enumerate() {
                let mut n = head;
                let mut steps = 0u64;
                while n != 0 {
                    steps += 1;
                    if steps > u64::from(self.total) {
                        sc.problem(
                            ProblemKind::Damage,
                            format!("folder {d}: the hash chain {slot} loops"),
                        );
                        break;
                    }
                    let h = match self.header(n) {
                        Ok(h) => h,
                        Err(err) => {
                            sc.problem(
                                ProblemKind::Damage,
                                format!("folder {d}: entry {n} of chain {slot}: {err}"),
                            );
                            break;
                        }
                    };
                    if !sc.mark(n, "a header") {
                        break;
                    }
                    sc.checked += 1;
                    if h.parent != d {
                        sc.problem(
                            ProblemKind::Damage,
                            format!("entry {n} lists parent {} but is in folder {d}", h.parent),
                        );
                    }
                    if hash_name(&h.name, intl, ht) != slot {
                        sc.problem(
                            ProblemKind::Damage,
                            format!("entry {n} is in the wrong hash chain of folder {d}"),
                        );
                    }
                    names.push(h.name.iter().map(|c| upper(*c, intl)).collect());
                    match h.sec {
                        ST_USERDIR => stack.push(n),
                        ST_FILE => self.scan_file(&h, &mut sc, verify),
                        ST_SOFTLINK => {}
                        ST_LINKDIR | ST_LINKFILE => sc.links = true,
                        _ => {}
                    }
                    n = h.next_hash;
                }
            }
            names.sort();
            if names.windows(2).any(|w| w[0] == w[1]) {
                sc.problem(
                    ProblemKind::Damage,
                    format!("folder {d} has two entries of one name"),
                );
            }
        }
        Ok(sc)
    }

    fn scan_file(&self, h: &Hdr, sc: &mut Scan, verify: bool) {
        match self.file_blocks(h) {
            Ok((data, ext)) => {
                for b in ext {
                    sc.mark(b, "an extension block");
                }
                for &b in &data {
                    sc.mark(b, "file data");
                }
                if verify {
                    let want = u64::from(h.size).div_ceil(self.dpb() as u64);
                    if want != data.len() as u64 {
                        sc.problem(
                            ProblemKind::Damage,
                            format!(
                                "file {} is {} bytes but has {} data blocks",
                                h.block,
                                h.size,
                                data.len()
                            ),
                        );
                    }
                    if !self.dos.ffs() {
                        self.verify_ofs(h, &data, sc);
                    }
                }
            }
            Err(err) => sc.problem(ProblemKind::Damage, format!("file {}: {err}", h.block)),
        }
    }

    fn verify_ofs(&self, h: &Hdr, data: &[u32], sc: &mut Scan) {
        let dpb = self.dpb() as u64;
        for (k, &b) in data.iter().enumerate() {
            let Ok(buf) = self.block(b) else {
                continue;
            };
            let left = u64::from(h.size).saturating_sub(k as u64 * dpb).min(dpb);
            let next = data.get(k + 1).copied().unwrap_or(0);
            if word(&buf, 0) != T_DATA
                || word(&buf, 1) != h.block
                || word(&buf, 2) as usize != k + 1
                || u64::from(word(&buf, 3)) != left
                || word(&buf, 4) != next
                || sum_words(&buf) != 0
            {
                sc.problem(
                    ProblemKind::Damage,
                    format!("data block {b} of file {} is wrong", h.block),
                );
            }
        }
    }

    // ---------------------------------------------------------------- headers

    /// Puts the name and the comment into a header's block for this volume's layout.
    fn put_names(&self, buf: &mut [u8], sec: i32, name: &[u8], comment: &[u8]) -> Result<()> {
        let bs = self.bs;
        if self.long_layout(sec) {
            // The name and then the comment share the bytes from the classic comment's place.
            if name.len() > MAX_LONG_NAME_LEN || 2 + name.len() + comment.len() > 124 {
                return Err(Error::InvalidName {
                    reason: "the name and comment do not fit together".into(),
                });
            }
            buf[bs - 184..bs - 60].fill(0);
            let mut at = bs - 184;
            buf[at] = name.len() as u8;
            buf[at + 1..at + 1 + name.len()].copy_from_slice(name);
            at += 1 + name.len();
            buf[at] = comment.len() as u8;
            buf[at + 1..at + 1 + comment.len()].copy_from_slice(comment);
        } else {
            if name.len() > MAX_NAME_LEN || comment.len() > MAX_COMMENT_LEN {
                return Err(Error::InvalidName {
                    reason: "the name or comment is too long".into(),
                });
            }
            buf[bs - 184..bs - 104].fill(0);
            buf[bs - 80..bs - 48].fill(0);
            buf[bs - 184] = comment.len() as u8;
            buf[bs - 183..bs - 183 + comment.len()].copy_from_slice(comment);
            buf[bs - 80] = name.len() as u8;
            buf[bs - 79..bs - 79 + name.len()].copy_from_slice(name);
        }
        Ok(())
    }

    fn set_date(&self, buf: &mut [u8], sec: i32, d: (u32, u32, u32)) {
        let at = self.date_at(sec);
        set_word(buf, at, d.0);
        set_word(buf, at + 1, d.1);
        set_word(buf, at + 2, d.2);
    }

    fn new_header(
        &self,
        block: u32,
        sec: i32,
        name: &[u8],
        parent: u32,
        date: (u32, u32, u32),
    ) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; self.bs];
        set_word(&mut buf, 0, T_HEADER);
        set_word(&mut buf, 1, block);
        set_word(&mut buf, e(1), u32::from_be_bytes(sec.to_be_bytes()));
        set_word(&mut buf, e(3), parent);
        self.put_names(&mut buf, sec, name, &[])?;
        self.set_date(&mut buf, sec, date);
        Ok(buf)
    }

    /// Links a header (its block already formed, `next_hash` not yet set) at the head of its
    /// folder's chain: the header first, the folder last.
    fn link(&self, parent: u32, child: u32, cbuf: &mut [u8], name: &[u8]) -> Result<()> {
        let mut pbuf = self.block(parent)?;
        let slot = hash_name(name, self.dos.intl(), self.ht_size());
        set_word(cbuf, e(4), word(&pbuf, 6 + slot));
        self.put(child, cbuf, 5)?;
        set_word(&mut pbuf, 6 + slot, child);
        let sec = i32::from_be_bytes(word(&pbuf, e(1)).to_be_bytes());
        self.set_date(&mut pbuf, sec, self.now());
        self.put(parent, &mut pbuf, 5)
    }

    /// Takes a header out of its folder's chain.
    fn unlink(&self, h: &Hdr) -> Result<()> {
        let mut pbuf = self.block(h.parent)?;
        let slot = hash_name(&h.name, self.dos.intl(), self.ht_size());
        let head = word(&pbuf, 6 + slot);
        if head == h.block {
            set_word(&mut pbuf, 6 + slot, h.next_hash);
            let sec = i32::from_be_bytes(word(&pbuf, e(1)).to_be_bytes());
            self.set_date(&mut pbuf, sec, self.now());
            return self.put(h.parent, &mut pbuf, 5);
        }
        let mut n = head;
        for _ in 0..self.total {
            if n == 0 {
                break;
            }
            let mut buf = self.block(n)?;
            let next = word(&buf, e(4));
            if next == h.block {
                set_word(&mut buf, e(4), h.next_hash);
                return self.put(n, &mut buf, 5);
            }
            n = next;
        }
        Err(invalid(h.block, "hash chain", u64::from(h.parent)))
    }

    fn valid_name(&self, name: &str) -> Result<Vec<u8>> {
        let bytes = to_latin1(name).ok_or_else(|| Error::InvalidName {
            reason: "a character outside Latin-1".into(),
        })?;
        let max = if self.dos.longname() {
            MAX_LONG_NAME_LEN
        } else {
            MAX_NAME_LEN
        };
        let bad = bytes.is_empty()
            || bytes.len() > max
            || bytes.iter().any(|b| matches!(b, 0 | b'/' | b':'))
            || name == "."
            || name == "..";
        if bad {
            return Err(Error::InvalidName {
                reason: if bytes.len() > max {
                    "the name is too long".into()
                } else {
                    "an empty name, \".\", \"..\", or a name with \"/\", \":\" or a null".into()
                },
            });
        }
        Ok(bytes)
    }

    fn dir_hdr(&self, node: NodeId) -> Result<Hdr> {
        let h = self.node(node)?;
        if matches!(h.sec, ST_ROOT | ST_USERDIR) {
            Ok(h)
        } else {
            Err(Error::NotADirectory { node: node.0 })
        }
    }

    // ---------------------------------------------------------------- file data

    /// Data and extension block counts for a file of `len` bytes.
    fn counts(&self, len: u64) -> (usize, usize) {
        let nb = usize::try_from(len.div_ceil(self.dpb() as u64)).unwrap_or(usize::MAX);
        let ht = self.ht_size();
        (nb, nb.div_ceil(ht).saturating_sub(1))
    }

    /// Writes the data blocks (and nothing else) of a file of `len` bytes.
    fn stream_data(
        &self,
        blocks: &[u32],
        header: u32,
        data: &mut dyn std::io::Read,
        len: u64,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let target = &self.writer()?.target;
        let (dpb, bs, ffs) = (self.dpb(), self.bs, self.dos.ffs());
        let mut chunk = vec![0u8; dpb];
        let mut buf: Vec<u8> = Vec::with_capacity(BATCH);
        let mut start = 0u32;
        let mut done = 0u64;
        let flush = |buf: &mut Vec<u8>, start: u32| -> Result<()> {
            if !buf.is_empty() {
                target.write_at(u64::from(start) * bs as u64, buf)?;
                buf.clear();
            }
            Ok(())
        };
        for (k, &b) in blocks.iter().enumerate() {
            let take = (len - done).min(dpb as u64) as usize;
            chunk[..take].fill(0);
            data.read_exact(&mut chunk[..take]).map_err(io_read)?;
            let contiguous =
                !buf.is_empty() && u64::from(b) == u64::from(start) + (buf.len() / bs) as u64;
            if !buf.is_empty() && (!contiguous || buf.len() + bs > BATCH) {
                flush(&mut buf, start)?;
                done_report(progress, done)?;
            }
            if buf.is_empty() {
                start = b;
            }
            let mut blk = vec![0u8; bs];
            if ffs {
                blk[..take].copy_from_slice(&chunk[..take]);
                buf.extend_from_slice(&blk);
            } else {
                set_word(&mut blk, 0, T_DATA);
                set_word(&mut blk, 1, header);
                set_word(&mut blk, 2, (k + 1) as u32);
                set_word(&mut blk, 3, take as u32);
                set_word(&mut blk, 4, blocks.get(k + 1).copied().unwrap_or(0));
                blk[24..24 + take].copy_from_slice(&chunk[..take]);
                seal(&mut blk, 5);
                buf.extend_from_slice(&blk);
            }
            done += take as u64;
        }
        flush(&mut buf, start)?;
        done_report(progress, done)
    }

    /// Writes the extension blocks for `data` pointers past the header's first list.
    fn write_ext(&self, header: u32, data: &[u32], ext: &[u32]) -> Result<()> {
        let ht = self.ht_size();
        for (i, &x) in ext.iter().enumerate() {
            let list = data.chunks(ht).nth(i + 1).unwrap_or(&[]);
            let mut buf = vec![0u8; self.bs];
            set_word(&mut buf, 0, T_LIST);
            set_word(&mut buf, 1, x);
            set_word(&mut buf, 2, list.len() as u32);
            self.fill_pointers(&mut buf, list);
            set_word(&mut buf, e(3), header);
            set_word(&mut buf, e(2), ext.get(i + 1).copied().unwrap_or(0));
            set_word(&mut buf, e(1), u32::from_be_bytes(ST_FILE.to_be_bytes()));
            self.put(x, &mut buf, 5)?;
        }
        Ok(())
    }

    /// Stores data block pointers backwards from the last word of the table.
    fn fill_pointers(&self, buf: &mut [u8], list: &[u32]) {
        let last = e(51);
        for i in 0..self.ht_size() {
            set_word(buf, last - i, list.get(i).copied().unwrap_or(0));
        }
    }

    /// Sets the file fields of a header: pointers, counts and size.
    fn fill_file(&self, buf: &mut [u8], data: &[u32], ext: &[u32], len: u64) {
        let ht = self.ht_size();
        let first = &data[..data.len().min(ht)];
        set_word(buf, 2, first.len() as u32);
        set_word(buf, 4, data.first().copied().unwrap_or(0));
        self.fill_pointers(buf, first);
        set_word(buf, e(2), ext.first().copied().unwrap_or(0));
        set_word(buf, e(47), len as u32);
    }

    // ---------------------------------------------------------------- operations

    fn do_create_dir(&self, st: &mut WState, parent: NodeId, name: &str) -> Result<NodeId> {
        let bytes = self.valid_name(name)?;
        let pd = self.dir_hdr(parent)?;
        if self.find(&pd, &bytes)?.is_some() {
            return Err(Error::AlreadyExists { name: name.into() });
        }
        let b = self.alloc(st, 1)?[0];
        let result = (|| {
            let mut buf = self.new_header(b, ST_USERDIR, &bytes, pd.block, self.now())?;
            self.link(pd.block, b, &mut buf, &bytes)
        })();
        match result {
            Ok(()) => Ok(NodeId(u64::from(b))),
            Err(err) => {
                let _ = self.release(st, &[b]);
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn do_create_file(
        &self,
        st: &mut WState,
        parent: NodeId,
        name: &str,
        data: &mut dyn std::io::Read,
        len: u64,
        times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<NodeId> {
        let bytes = self.valid_name(name)?;
        let pd = self.dir_hdr(parent)?;
        if self.find(&pd, &bytes)?.is_some() {
            return Err(Error::AlreadyExists { name: name.into() });
        }
        if len > u64::from(u32::MAX) {
            return Err(Error::unsupported("a file of 4 GiB or more"));
        }
        let (nb, ne) = self.counts(len);
        let blocks = self.alloc(st, 1 + nb + ne)?;
        let header = blocks[0];
        let (dblocks, eblocks) = (&blocks[1..=nb], &blocks[nb + 1..]);
        let result = (|| {
            self.stream_data(dblocks, header, data, len, progress)?;
            self.write_ext(header, dblocks, eblocks)?;
            let date = times
                .modified
                .map_or_else(|| self.now(), |t| local(t, self.utc_offset()));
            let mut buf = self.new_header(header, ST_FILE, &bytes, pd.block, date)?;
            self.fill_file(&mut buf, dblocks, eblocks, len);
            self.link(pd.block, header, &mut buf, &bytes)
        })();
        match result {
            Ok(()) => Ok(NodeId(u64::from(header))),
            Err(err) => {
                let _ = self.release(st, &blocks);
                Err(err)
            }
        }
    }

    fn do_overwrite(
        &self,
        st: &mut WState,
        node: NodeId,
        data: &mut dyn std::io::Read,
        len: u64,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        let h = self.node(node)?;
        match h.sec {
            ST_FILE => {}
            ST_ROOT | ST_USERDIR => return Err(Error::IsADirectory { node: node.0 }),
            _ => return Err(Error::unsupported("the data of this kind of entry")),
        }
        if len > u64::from(u32::MAX) {
            return Err(Error::unsupported("a file of 4 GiB or more"));
        }
        let (old_data, old_ext) = self.file_blocks(&h)?;
        let (nb, ne) = self.counts(len);
        let blocks = self.alloc(st, nb + ne)?;
        let (dblocks, eblocks) = (&blocks[..nb], &blocks[nb..]);
        let result = (|| {
            self.stream_data(dblocks, h.block, data, len, progress)?;
            self.write_ext(h.block, dblocks, eblocks)?;
            let mut buf = self.block(h.block)?;
            self.fill_file(&mut buf, dblocks, eblocks, len);
            self.set_date(&mut buf, ST_FILE, self.now());
            self.put(h.block, &mut buf, 5)
        })();
        if let Err(err) = result {
            let _ = self.release(st, &blocks);
            return Err(err);
        }
        let mut old = old_data;
        old.extend(old_ext);
        self.release(st, &old)
    }

    fn do_remove(&self, st: &mut WState, node: NodeId) -> Result<()> {
        let h = self.node(node)?;
        if h.sec == ST_ROOT {
            return Err(Error::unsupported("removing the volume's root"));
        }
        if !matches!(h.sec, ST_FILE | ST_USERDIR | ST_SOFTLINK) {
            return Err(Error::unsupported("removing this kind of entry"));
        }
        if h.sec == ST_USERDIR && h.table.iter().any(|t| *t != 0) {
            return Err(Error::NotEmpty);
        }
        let rest = if h.sec == ST_FILE {
            let (mut d, x) = self.file_blocks(&h)?;
            d.extend(x);
            d
        } else {
            Vec::new()
        };
        self.unlink(&h)?;
        // The old header is wiped before its bit is freed: a freed block that still held a valid
        // header could be taken for an orphan after a cut, once the block is allocated again.
        self.writer()?
            .target
            .write_at(u64::from(h.block) * self.bs as u64, &vec![0u8; self.bs])?;
        // The header's bit first: a header that is still marked used must never have free blocks.
        self.release(st, &[h.block])?;
        self.release(st, &rest)
    }

    fn do_rename(&self, node: NodeId, new_parent: NodeId, new_name: &str) -> Result<()> {
        let h = self.node(node)?;
        if h.sec == ST_ROOT {
            return Err(Error::unsupported("renaming the volume's root"));
        }
        let bytes = self.valid_name(new_name)?;
        let np = self.dir_hdr(new_parent)?;
        if let Some(x) = self.find(&np, &bytes)?
            && x.block != h.block
        {
            return Err(Error::AlreadyExists {
                name: new_name.into(),
            });
        }
        if h.sec == ST_USERDIR {
            // Not into itself or below itself.
            let mut at = np.block;
            for _ in 0..self.total {
                if at == h.block {
                    return Err(Error::unsupported("moving a folder into itself"));
                }
                if at == self.root {
                    break;
                }
                at = self.header(at)?.parent;
            }
        }
        let intl = self.dos.intl();
        let ht = self.ht_size();
        let mut buf = self.block(h.block)?;
        if h.parent == np.block && hash_name(&h.name, intl, ht) == hash_name(&bytes, intl, ht) {
            // The same chain: the name changes in the header, one write.
            self.put_names(&mut buf, h.sec, &bytes, &h.comment)?;
            return self.put(h.block, &mut buf, 5);
        }
        // Check that the names fit before anything is unlinked.
        self.put_names(&mut buf, h.sec, &bytes, &h.comment)?;
        self.unlink(&h)?;
        set_word(&mut buf, e(3), np.block);
        self.link(np.block, h.block, &mut buf, &bytes)
    }

    fn set_comment(&self, node: NodeId, comment: &[u8]) -> Result<()> {
        let h = self.node(node)?;
        if h.sec == ST_ROOT || !matches!(h.sec, ST_FILE | ST_USERDIR | ST_SOFTLINK) {
            return Err(Error::unsupported("a comment on this entry"));
        }
        let mut buf = self.block(h.block)?;
        self.put_names(&mut buf, h.sec, &h.name, comment)?;
        self.put(h.block, &mut buf, 5)
    }

    // ---------------------------------------------------------------- repair

    /// Finishes what a cut left: links valid headers nothing reaches back where they belong, frees
    /// blocks nothing reaches, marks reached blocks used, and rebuilds the bitmap when its flag
    /// says it is not valid.
    fn repair(&self, st: &mut WState, flag_valid: bool) -> Result<()> {
        let mut sc = self.scan(&st.bm, false)?;
        refuse(&sc)?;
        let all = FIRST_BLOCK..self.total;
        if !flag_valid {
            for b in all.clone() {
                st.bm.set(b, !sc.is_seen(b));
            }
            self.flush_bitmap(&mut st.bm)?;
            let mut root = self.block(self.root)?;
            set_word(&mut root, e(50), u32::MAX);
            return self.put(self.root, &mut root, 5);
        }
        for b in all.clone() {
            if sc.is_seen(b) && st.bm.is_free(b) {
                st.bm.set(b, false);
            }
        }
        self.flush_bitmap(&mut st.bm)?;
        let leaked: Vec<u32> = all
            .clone()
            .filter(|b| !st.bm.is_free(*b) && !sc.is_seen(*b))
            .collect();
        if leaked.is_empty() {
            return Ok(());
        }
        let mut relinked = false;
        for &b in &leaked {
            if self.relink_orphan(b, &st.bm, &sc)? {
                relinked = true;
            }
        }
        if relinked {
            sc = self.scan(&st.bm, false)?;
            refuse(&sc)?;
        }
        for b in all {
            if !st.bm.is_free(b) && !sc.is_seen(b) {
                st.bm.set(b, true);
            }
        }
        self.flush_bitmap(&mut st.bm)
    }

    /// Links `b` back into its folder when it is a complete header nothing reaches.
    fn relink_orphan(&self, b: u32, bm: &Bitmap, sc: &Scan) -> Result<bool> {
        let Ok(h) = self.header(b) else {
            return Ok(false);
        };
        if !matches!(h.sec, ST_FILE | ST_USERDIR | ST_SOFTLINK) || !sc.is_seen(h.parent) {
            return Ok(false);
        }
        let Ok(parent) = self.header(h.parent) else {
            return Ok(false);
        };
        if !matches!(parent.sec, ST_ROOT | ST_USERDIR) || self.find(&parent, &h.name)?.is_some() {
            return Ok(false);
        }
        if h.sec == ST_FILE {
            // Every block of the file must still be marked used, or it is a half-removed file.
            let Ok((data, ext)) = self.file_blocks(&h) else {
                return Ok(false);
            };
            if data
                .iter()
                .chain(&ext)
                .any(|x| bm.is_free(*x) || sc.is_seen(*x))
            {
                return Ok(false);
            }
            // The size and (OFS) the data blocks must agree with the header.
            let mut tmp = Scan::new(self.total);
            if u64::from(h.size).div_ceil(self.dpb() as u64) != data.len() as u64 {
                return Ok(false);
            }
            if !self.dos.ffs() {
                self.verify_ofs(&h, &data, &mut tmp);
                if tmp.damaged() {
                    return Ok(false);
                }
            }
        }
        let mut buf = self.block(b)?;
        self.link(parent.block, b, &mut buf, &h.name)?;
        Ok(true)
    }
}

/// The volumes the writer refuses after a walk: hard links, and damage.
fn refuse(sc: &Scan) -> Result<()> {
    if sc.links {
        return Err(Error::unsupported("writing a volume with hard links"));
    }
    if sc.damaged() {
        return Err(Error::unsupported(
            "writing a volume that has errors (check and repair it first)",
        ));
    }
    Ok(())
}

fn done_report(progress: &mut dyn FnMut(u64) -> ControlFlow<()>, done: u64) -> Result<()> {
    if progress(done).is_break() {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}

/// Why the volume in `source` cannot be written (a directory cache, blocks of more than 512 bytes,
/// hard links, a bitmap that is not there, damage), by reading only. `Ok` when writing can be
/// turned on.
pub fn write_check(source: Arc<dyn atlas_fs_core::io::block::BlockSource>) -> Result<()> {
    let inner = Inner::open(source, MountOptions::default())?;
    let (bm, _) = inner.writable_parts()?;
    refuse(&inner.scan(&bm, false)?)
}

impl Inner {
    /// The refusals that need no walk, and the bitmap with whether its flag says it is valid.
    fn writable_parts(&self) -> Result<(Bitmap, bool)> {
        if self.dos.dircache() {
            return Err(Error::unsupported(
                "writing a directory-cache volume (DOS\\4, DOS\\5): the cache blocks would go stale",
            ));
        }
        if self.bs != WRITE_BLOCK {
            return Err(Error::unsupported(
                "writing a volume of blocks larger than 512 bytes",
            ));
        }
        self.load_bitmap()
    }
}

/// Mounts an Amiga volume for writing. A cut-off write is repaired first: headers nothing reaches
/// are linked back, blocks nothing reaches are freed.
pub fn mount_writable(target: Arc<dyn BlockTarget>) -> Result<crate::Affs> {
    mount_writable_with(target, MountOptions::default())
}

/// [`mount_writable`] with `options`.
pub fn mount_writable_with(
    target: Arc<dyn BlockTarget>,
    options: MountOptions,
) -> Result<crate::Affs> {
    let mut inner = Inner::open(Arc::clone(&target) as _, options)?;
    let (bm, flag) = inner.writable_parts()?;
    let mut state = WState {
        bm,
        cursor: inner.root,
    };
    inner.write = Some(Writer {
        target,
        utc_offset: options.utc_offset_secs,
        state: Mutex::new(WState {
            bm: Bitmap {
                pages: Vec::new(),
                ext: Vec::new(),
                total: 0,
                free: 0,
            },
            cursor: 0,
        }),
    });
    inner.repair(&mut state, flag)?;
    inner.free_blocks = Some(state.bm.free);
    *lock(&inner.writer()?.state) = state;
    Ok(crate::Affs {
        inner: Arc::new(inner),
    })
}

impl crate::Affs {
    fn with_writer<T>(&self, f: impl FnOnce(&Inner, &mut WState) -> Result<T>) -> Result<T> {
        let inner = &*self.inner;
        let writer = inner.writer()?;
        let mut guard = lock(&writer.state);
        let result = f(inner, &mut guard);
        if result.is_err() {
            // What was freed or taken in memory but not written is dropped: read the bitmap again.
            if let Ok((bm, _)) = inner.load_bitmap() {
                guard.bm = bm;
            }
        }
        result
    }
}

impl FileSystemWrite for crate::Affs {
    fn write_support(&self, _node: NodeId) -> WriteSupport {
        let mut s = WriteSupport::all();
        s.streams = Allowed::Yes;
        s
    }

    fn create_dir(&self, parent: NodeId, name: &str, _times: &NewTimes) -> Result<NodeId> {
        self.with_writer(|i, st| i.do_create_dir(st, parent, name))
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
        self.with_writer(|i, st| i.do_create_file(st, parent, name, data, len, times, progress))
    }

    fn overwrite(
        &self,
        node: NodeId,
        data: &mut dyn std::io::Read,
        len: u64,
        _times: &NewTimes,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        self.with_writer(|i, st| i.do_overwrite(st, node, data, len, progress))
    }

    fn rename(&self, node: NodeId, new_parent: NodeId, new_name: &str) -> Result<()> {
        self.with_writer(|i, _| i.do_rename(node, new_parent, new_name))
    }

    fn remove(&self, node: NodeId) -> Result<()> {
        self.with_writer(|i, st| i.do_remove(st, node))
    }

    fn check_name(&self, parent: NodeId, name: &str) -> Result<()> {
        let i = &*self.inner;
        let bytes = i.valid_name(name)?;
        let pd = i.dir_hdr(parent)?;
        if i.find(&pd, &bytes)?.is_some() {
            return Err(Error::AlreadyExists { name: name.into() });
        }
        Ok(())
    }

    fn write_xattr(
        &self,
        node: NodeId,
        name: &str,
        data: &mut dyn std::io::Read,
        len: u64,
        progress: &mut dyn FnMut(u64) -> ControlFlow<()>,
    ) -> Result<()> {
        if name != COMMENT_ATTR {
            return Err(Error::unsupported("an attribute other than the comment"));
        }
        if len > MAX_COMMENT_LEN as u64 {
            return Err(Error::unsupported("a comment of more than 79 bytes"));
        }
        let mut comment = vec![0u8; len as usize];
        data.read_exact(&mut comment).map_err(io_read)?;
        done_report(progress, len)?;
        self.with_writer(|i, _| i.set_comment(node, &comment))
    }

    fn remove_xattr(&self, node: NodeId, name: &str) -> Result<()> {
        if name != COMMENT_ATTR {
            return Ok(());
        }
        self.with_writer(|i, _| i.set_comment(node, &[]))
    }

    fn set_attributes(&self, node: NodeId, attributes: FileAttributes) -> Result<()> {
        // Read-only denies writing and deleting (bits 2 and 0 of the protection word).
        self.with_writer(|i, _| {
            let h = i.node(node)?;
            if h.sec == ST_ROOT {
                return Err(Error::unsupported("attributes of the volume's root"));
            }
            let mut buf = i.block(h.block)?;
            let p = word(&buf, e(48));
            let p = if attributes.0 & FileAttributes::READ_ONLY != 0 {
                p | 0b0101
            } else {
                p & !0b0101
            };
            set_word(&mut buf, e(48), p);
            i.put(h.block, &mut buf, 5)
        })
    }

    fn check(&self) -> Result<CheckReport> {
        let i = &*self.inner;
        let guard = lock(&i.writer()?.state);
        let mut sc = i.scan(&guard.bm, true)?;
        let flag = word(&i.block(i.root)?, e(50)) == u32::MAX;
        let mut leaks = Vec::new();
        for b in FIRST_BLOCK..i.total {
            let free = guard.bm.is_free(b);
            if sc.is_seen(b) && free {
                sc.problem(
                    ProblemKind::Damage,
                    format!("block {b} is in use but marked free in the bitmap"),
                );
            } else if !sc.is_seen(b) && !free {
                leaks.push(b);
            }
        }
        let mut report = CheckReport {
            problems: Vec::new(),
            checked: sc.checked,
        };
        for (kind, message) in std::mem::take(&mut sc.problems) {
            report.add(kind, message);
        }
        if !leaks.is_empty() {
            report.add(
                ProblemKind::Leftover,
                format!(
                    "{} blocks are marked used and nothing reaches them (first: {})",
                    leaks.len(),
                    leaks[0]
                ),
            );
        }
        if !flag {
            report.add(
                ProblemKind::Leftover,
                "the root says the bitmap is not valid".to_string(),
            );
        }
        Ok(report)
    }

    fn close(&self) -> Result<()> {
        self.inner.writer()?.target.flush()
    }
}
