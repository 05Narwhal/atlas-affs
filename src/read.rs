// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Mounting an Amiga OFS or FFS volume and reading it through [`FileSystem`].

use std::sync::{Arc, Mutex, MutexGuard};

use atlas_fs_core::error::{CorruptKind, Error, Location, Result};
use atlas_fs_core::fs::{
    DirBatch, DirEntry, DirProgress, DirStream, EntryFlags, FileSystem, Metadata, NodeId, NodeKind,
    Owner, Stream, Timestamp, VolumeInfo, XattrInfo,
};
use atlas_fs_core::io::block::{BlockSource, check_range};

use crate::format::{
    BLOCK_SIZES, DosType, ST_FILE, ST_LINKDIR, ST_LINKFILE, ST_ROOT, ST_SOFTLINK, ST_USERDIR,
    T_DATA, T_HEADER, T_LIST, amiga_time, boot_checksum, corrupt, hash_name, invalid, latin1,
    names_equal, sum_words, to_latin1, word,
};

/// The comment is shown as this extended attribute.
pub const COMMENT_ATTR: &str = "affs.comment";
/// Blocks `0` and `1` hold the boot code; the bitmap covers the blocks from here on.
pub(crate) const FIRST_BLOCK: u32 = 2;

/// Options for [`mount_with`].
#[derive(Debug, Clone, Copy, Default)]
pub struct MountOptions {
    /// The block size, for a volume that is not 512 bytes a block. Tried from 512 up when `None`.
    pub block_size: Option<u32>,
    /// Seconds east of UTC: the clock of the volume is local time, and a writer stamps the local
    /// time of its host (`mount_writable_with` only).
    pub utc_offset_secs: i32,
}

/// A mounted Amiga volume (read side).
#[derive(Clone)]
pub struct Affs {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
    pub(crate) source: Arc<dyn BlockSource>,
    pub(crate) bs: usize,
    pub(crate) dos: DosType,
    pub(crate) total: u32,
    pub(crate) root: u32,
    pub(crate) free_blocks: Option<u64>,
    /// The write side, when mounted for writing.
    pub(crate) write: Option<crate::write::Writer>,
}

/// A parsed header block (a file, a folder, the root, a link).
#[derive(Debug, Clone)]
pub(crate) struct Hdr {
    pub block: u32,
    pub sec: i32,
    pub name: Vec<u8>,
    pub comment: Vec<u8>,
    pub protect: u32,
    pub uid_gid: u32,
    pub size: u32,
    /// Data block pointers kept in this header.
    pub high_seq: u32,
    pub next_hash: u32,
    pub parent: u32,
    pub extension: u32,
    pub days: u32,
    pub mins: u32,
    pub ticks: u32,
    /// The folder's hash table (folders and the root).
    pub table: Vec<u32>,
    /// A soft link's target text.
    pub link: Vec<u8>,
    /// The root's creation date.
    pub created: (u32, u32, u32),
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Mounts the volume, finding the block size.
pub fn mount(source: Arc<dyn BlockSource>) -> Result<Affs> {
    mount_with(source, MountOptions::default())
}

/// Mounts the volume with `options`.
pub fn mount_with(source: Arc<dyn BlockSource>, options: MountOptions) -> Result<Affs> {
    Ok(Affs {
        inner: Arc::new(Inner::open(source, options)?),
    })
}

/// Words of a block of `bs` bytes counted from the end: the offsets every header shares.
pub(crate) struct Layout;

impl Layout {
    pub(crate) fn ht_size(bs: usize) -> usize {
        (bs / 4).saturating_sub(56)
    }
    /// Index of the word `back` words before the end.
    pub(crate) fn from_end(bs: usize, back: usize) -> usize {
        (bs / 4).saturating_sub(back)
    }
}

impl Inner {
    pub(crate) fn open(source: Arc<dyn BlockSource>, options: MountOptions) -> Result<Self> {
        let len = source.len();
        if len < 4096 {
            return Err(corrupt(
                Location::Byte(0),
                CorruptKind::Truncated {
                    needed: 4096,
                    available: len,
                },
            ));
        }
        let mut boot = [0u8; 1024];
        source.read_at(0, &mut boot)?;
        if boot.get(..3) != Some(b"DOS") {
            return Err(corrupt(
                Location::Byte(0),
                CorruptKind::BadSignature {
                    expected: 0x444f_5300,
                    found: u64::from(word(&boot, 0)),
                },
            ));
        }
        let dos = DosType(boot.get(3).copied().unwrap_or(0));
        if dos.0 > 7 {
            return Err(Error::unsupported("an Amiga volume type above DOS\\7"));
        }
        let sizes: Vec<usize> = match options.block_size {
            Some(b) => vec![b as usize],
            None => BLOCK_SIZES.to_vec(),
        };
        let mut last = Error::unsupported("no root block found");
        for bs in sizes {
            if !(512..=65536).contains(&bs) || !bs.is_power_of_two() {
                return Err(Error::unsupported("an Amiga block size"));
            }
            match Self::try_size(&source, bs, dos, word(&boot, 2)) {
                Ok(inner) => return Ok(inner),
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    // Operands are bounded: a block is at most 64 KiB, lengths are bytes, counts are of blocks.
    #[allow(clippy::arithmetic_side_effects)]
    fn try_size(source: &Arc<dyn BlockSource>, bs: usize, dos: DosType, hint: u32) -> Result<Self> {
        let total = u32::try_from(source.len() / bs as u64).unwrap_or(u32::MAX);
        let mut inner = Inner {
            source: Arc::clone(source),
            bs,
            dos,
            total,
            root: 0,
            free_blocks: None,
            write: None,
        };
        // Where the root block is: the middle of the volume, or what the boot block says.
        let mut candidates = vec![total / 2, total.saturating_add(1) / 2];
        if hint >= FIRST_BLOCK {
            candidates.push(hint);
        }
        let mut err = Error::unsupported("no root block found");
        for c in candidates {
            if c < FIRST_BLOCK || c >= total {
                continue;
            }
            inner.root = c;
            match inner.header(c) {
                Ok(h) if h.sec == ST_ROOT => {
                    inner.free_blocks = inner.count_free(c).ok();
                    return Ok(inner);
                }
                Ok(_) => err = invalid(c, "root block type", 0),
                Err(e) => err = e,
            }
        }
        Err(err)
    }

    pub(crate) fn block(&self, n: u32) -> Result<Vec<u8>> {
        if n >= self.total {
            return Err(invalid(n, "block pointer", u64::from(n)));
        }
        let mut buf = vec![0u8; self.bs];
        self.source
            .read_at(u64::from(n).saturating_mul(self.bs as u64), &mut buf)?;
        Ok(buf)
    }

    pub(crate) fn ht_size(&self) -> usize {
        Layout::ht_size(self.bs)
    }

    /// Reads and parses a header block.
    pub(crate) fn header(&self, n: u32) -> Result<Hdr> {
        let buf = self.block(n)?;
        self.parse_header(n, &buf)
    }

    // Operands are bounded: a block is at most 64 KiB, lengths are bytes, counts are of blocks.
    #[allow(clippy::arithmetic_side_effects)]
    pub(crate) fn parse_header(&self, n: u32, buf: &[u8]) -> Result<Hdr> {
        let bs = self.bs;
        if word(buf, 0) != T_HEADER {
            return Err(invalid(n, "block type", u64::from(word(buf, 0))));
        }
        if sum_words(buf) != 0 {
            return Err(invalid(n, "checksum", u64::from(word(buf, 5))));
        }
        let e = |back| Layout::from_end(bs, back);
        let raw_sec = word(buf, e(1));
        let sec = i32::from_be_bytes(raw_sec.to_be_bytes());
        if sec == ST_ROOT && n != self.root {
            return Err(invalid(n, "secondary type", u64::from(raw_sec)));
        }
        if !matches!(
            sec,
            ST_ROOT | ST_USERDIR | ST_SOFTLINK | ST_LINKDIR | ST_FILE | ST_LINKFILE
        ) {
            return Err(invalid(n, "secondary type", u64::from(raw_sec)));
        }
        if sec != ST_ROOT && word(buf, 1) != n {
            return Err(invalid(n, "header key", u64::from(word(buf, 1))));
        }
        let is_dir = matches!(sec, ST_ROOT | ST_USERDIR);
        let long = self.dos.longname() && sec != ST_ROOT;
        // The name and comment: classic fields, or packed from the comment's place.
        let (name, comment, date_back) = if long {
            let off = bs.saturating_sub(184);
            let nlen = usize::from(buf.get(off).copied().unwrap_or(0));
            let name = buf
                .get(off + 1..off + 1 + nlen)
                .ok_or_else(|| invalid(n, "name length", nlen as u64))?;
            let clen_at = off + 1 + nlen;
            let clen = usize::from(buf.get(clen_at).copied().unwrap_or(0));
            let limit = bs.saturating_sub(60);
            let comment = buf
                .get(clen_at + 1..clen_at + 1 + clen)
                .filter(|_| clen_at + 1 + clen <= limit)
                .ok_or_else(|| invalid(n, "comment length", clen as u64))?;
            if nlen == 0 || nlen > crate::format::MAX_LONG_NAME_LEN {
                return Err(invalid(n, "name length", nlen as u64));
            }
            (name.to_vec(), comment.to_vec(), 15)
        } else {
            let at = bs.saturating_sub(80);
            let nlen = usize::from(buf.get(at).copied().unwrap_or(0));
            if nlen == 0 || nlen > crate::format::MAX_NAME_LEN {
                return Err(invalid(n, "name length", nlen as u64));
            }
            let name = buf
                .get(at + 1..at + 1 + nlen)
                .ok_or_else(|| invalid(n, "name length", nlen as u64))?;
            let cat = bs.saturating_sub(184);
            let clen = usize::from(buf.get(cat).copied().unwrap_or(0));
            let comment = if clen > crate::format::MAX_COMMENT_LEN {
                return Err(invalid(n, "comment length", clen as u64));
            } else {
                buf.get(cat + 1..cat + 1 + clen).unwrap_or(&[])
            };
            (name.to_vec(), comment.to_vec(), 23)
        };
        let (days, mins, ticks) = (
            word(buf, e(date_back)),
            word(buf, e(date_back - 1)),
            word(buf, e(date_back - 2)),
        );
        let ht = self.ht_size();
        let table = if is_dir {
            (0..ht).map(|i| word(buf, 6 + i)).collect()
        } else {
            Vec::new()
        };
        let link = if sec == ST_SOFTLINK {
            let text = buf.get(24..bs.saturating_sub(200)).unwrap_or(&[]);
            let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
            text.get(..end).unwrap_or(&[]).to_vec()
        } else {
            Vec::new()
        };
        let created = if sec == ST_ROOT {
            (word(buf, e(7)), word(buf, e(6)), word(buf, e(5)))
        } else {
            (0, 0, 0)
        };
        Ok(Hdr {
            block: n,
            sec,
            name,
            comment,
            protect: word(buf, e(48)),
            uid_gid: word(buf, e(49)),
            size: word(buf, e(47)),
            high_seq: word(buf, 2),
            next_hash: word(buf, e(4)),
            parent: word(buf, e(3)),
            extension: word(buf, e(2)),
            days,
            mins,
            ticks,
            table,
            link,
            created,
        })
    }

    /// The entries of a folder, in table order.
    pub(crate) fn entries(&self, dir: &Hdr) -> Result<Vec<Hdr>> {
        let mut out = Vec::new();
        let mut seen = 0u64;
        for &head in &dir.table {
            let mut n = head;
            while n != 0 {
                seen = seen.saturating_add(1);
                if seen > u64::from(self.total) {
                    return Err(corrupt(
                        Location::Block(u64::from(dir.block)),
                        CorruptKind::Loop { what: "hash chain" },
                    ));
                }
                let h = self.header(n)?;
                if h.parent != dir.block {
                    return Err(invalid(n, "parent", u64::from(h.parent)));
                }
                n = h.next_hash;
                out.push(h);
            }
        }
        Ok(out)
    }

    pub(crate) fn find(&self, dir: &Hdr, name: &[u8]) -> Result<Option<Hdr>> {
        let intl = self.dos.intl();
        let slot = hash_name(name, intl, self.ht_size());
        let mut n = dir.table.get(slot).copied().unwrap_or(0);
        let mut steps = 0u64;
        while n != 0 {
            steps = steps.saturating_add(1);
            if steps > u64::from(self.total) {
                return Err(corrupt(
                    Location::Block(u64::from(dir.block)),
                    CorruptKind::Loop { what: "hash chain" },
                ));
            }
            let h = self.header(n)?;
            if names_equal(&h.name, name, intl) {
                return Ok(Some(h));
            }
            n = h.next_hash;
        }
        Ok(None)
    }

    /// Free blocks, from the bitmap blocks the root lists.
    // Operands are bounded: a block is at most 64 KiB, lengths are bytes, counts are of blocks.
    #[allow(clippy::arithmetic_side_effects)]
    fn count_free(&self, root: u32) -> Result<u64> {
        let buf = self.block(root)?;
        let e = |back| Layout::from_end(self.bs, back);
        if word(&buf, e(50)) != u32::MAX {
            return Err(invalid(root, "bitmap flag", u64::from(word(&buf, e(50)))));
        }
        let per_block = (self.bs / 4 - 1) as u64 * 32;
        let covered = u64::from(self.total.saturating_sub(FIRST_BLOCK));
        let needed = covered.div_ceil(per_block);
        let mut pages: Vec<u32> = (0..25).map(|i| word(&buf, e(49) + i)).collect();
        let mut ext = word(&buf, e(24));
        let mut hops = 0u64;
        while (pages.len() as u64) < needed && ext != 0 {
            hops += 1;
            if hops > needed {
                break;
            }
            let b = self.block(ext)?;
            let n = self.bs / 4 - 1;
            pages.extend((0..n).map(|i| word(&b, i)));
            ext = word(&b, n);
        }
        let mut free = 0u64;
        for (i, page) in pages
            .iter()
            .take(usize::try_from(needed).unwrap_or(0))
            .enumerate()
        {
            let b = self.block(*page)?;
            if sum_words(&b) != 0 {
                return Err(invalid(*page, "checksum", u64::from(word(&b, 0))));
            }
            let first = FIRST_BLOCK as u64 + i as u64 * per_block;
            for w in 1..self.bs / 4 {
                let bits = word(&b, w);
                for bit in 0..32u64 {
                    let blk = first + (w as u64 - 1) * 32 + bit;
                    if blk >= u64::from(self.total) {
                        break;
                    }
                    if bits >> bit & 1 == 1 {
                        free += 1;
                    }
                }
            }
        }
        Ok(free)
    }

    pub(crate) fn node(&self, node: NodeId) -> Result<Hdr> {
        let n = u32::try_from(node.0).map_err(|_| Error::NotFound { node: node.0 })?;
        self.header(n)
    }
}

pub(crate) fn kind_of(sec: i32) -> NodeKind {
    match sec {
        ST_ROOT | ST_USERDIR => NodeKind::Directory,
        ST_FILE => NodeKind::File,
        ST_SOFTLINK => NodeKind::Symlink,
        _ => NodeKind::Other,
    }
}

fn size_of(h: &Hdr) -> Option<u64> {
    (h.sec == ST_FILE).then_some(u64::from(h.size))
}

fn modified_of(h: &Hdr) -> Option<Timestamp> {
    amiga_time(h.days, h.mins, h.ticks)
}

/// A file's data: the data block pointers, found lazily through the extension blocks.
struct AffsFile {
    inner: Arc<Inner>,
    header: Hdr,
    /// The pointer lists of the header and of each extension block read so far.
    lists: Mutex<Vec<Vec<u32>>>,
    /// The next extension block still to read (0 at the end).
    next_ext: Mutex<u32>,
}

impl AffsFile {
    fn new(inner: Arc<Inner>, header: Hdr) -> Result<Self> {
        let first = inner.pointers_of(&header.block, header.high_seq)?;
        let next = header.extension;
        Ok(Self {
            inner,
            header,
            lists: Mutex::new(vec![first]),
            next_ext: Mutex::new(next),
        })
    }

    fn data_per_block(&self) -> u64 {
        if self.inner.dos.ffs() {
            self.inner.bs as u64
        } else {
            (self.inner.bs as u64).saturating_sub(24)
        }
    }

    /// The block holding data block number `k` (0-based).
    // Operands are bounded: a block is at most 64 KiB, lengths are bytes, counts are of blocks.
    #[allow(clippy::arithmetic_side_effects)]
    fn data_block(&self, k: u64) -> Result<u32> {
        let ht = self.inner.ht_size() as u64;
        let list =
            usize::try_from(k / ht).map_err(|_| invalid(self.header.block, "file size", k))?;
        let slot = usize::try_from(k % ht).unwrap_or(0);
        let mut lists = lock(&self.lists);
        while lists.len() <= list {
            let mut next = lock(&self.next_ext);
            if *next == 0 {
                return Err(invalid(self.header.block, "extension chain", k));
            }
            let at = *next;
            let buf = self.inner.block(at)?;
            if word(&buf, 0) != T_LIST
                || sum_words(&buf) != 0
                || word(&buf, Layout::from_end(self.inner.bs, 3)) != self.header.block
            {
                return Err(invalid(at, "extension block", u64::from(word(&buf, 0))));
            }
            let count = word(&buf, 2);
            lists.push(self.inner.pointer_list(&buf, count, at)?);
            *next = word(&buf, Layout::from_end(self.inner.bs, 2));
        }
        let p = lists
            .get(list)
            .and_then(|l| l.get(slot))
            .copied()
            .ok_or_else(|| invalid(self.header.block, "data pointers", k))?;
        if p < FIRST_BLOCK || p >= self.inner.total {
            return Err(invalid(
                self.header.block,
                "data block pointer",
                u64::from(p),
            ));
        }
        Ok(p)
    }
}

impl Inner {
    /// The pointers of a header block: data block 1 is the last of the table.
    pub(crate) fn pointers_of(&self, block: &u32, count: u32) -> Result<Vec<u32>> {
        let buf = self.block(*block)?;
        self.pointer_list(&buf, count, *block)
    }

    pub(crate) fn pointer_list(&self, buf: &[u8], count: u32, at: u32) -> Result<Vec<u32>> {
        let ht = self.ht_size();
        let count = count as usize;
        if count > ht {
            return Err(invalid(at, "data pointer count", count as u64));
        }
        // Stored backwards: the first data block is the last word of the table.
        let last = Layout::from_end(self.bs, 51);
        Ok((0..count)
            .map(|i| word(buf, last.saturating_sub(i)))
            .collect())
    }
}

impl BlockSource for AffsFile {
    fn len(&self) -> u64 {
        u64::from(self.header.size)
    }

    fn sector_size(&self) -> u32 {
        512
    }

    // Operands are bounded: a block is at most 64 KiB, offsets are checked against the size.
    #[allow(clippy::arithmetic_side_effects)]
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        check_range(offset, buf.len(), self.len())?;
        let dpb = self.data_per_block();
        let ffs = self.inner.dos.ffs();
        let bs = self.inner.bs;
        let mut done = 0usize;
        let mut pos = offset;
        while done < buf.len() {
            let k = pos / dpb;
            let skip = usize::try_from(pos % dpb).unwrap_or(0);
            let want = buf.len() - done;
            let first = self.data_block(k)?;
            if ffs {
                // Whole runs of consecutive blocks in one read.
                let wanted_blocks = (skip + want).div_ceil(bs) as u64;
                let mut run = 1u64;
                while run < wanted_blocks.min(1024) {
                    match self.data_block(k + run) {
                        Ok(p) if u64::from(p) == u64::from(first) + run => run += 1,
                        _ => break,
                    }
                }
                let span = usize::try_from(run).unwrap_or(1) * bs - skip;
                let n = span.min(want);
                let at = u64::from(first) * bs as u64 + skip as u64;
                let dst = buf.get_mut(done..done + n).ok_or(Error::OutOfBounds {
                    offset,
                    len: want as u64,
                    size: self.len(),
                })?;
                self.inner.source.read_at(at, dst)?;
                done += n;
                pos += n as u64;
            } else {
                let blk = self.inner.block(first)?;
                if word(&blk, 0) != T_DATA
                    || word(&blk, 1) != self.header.block
                    || u64::from(word(&blk, 2)) != k + 1
                    || sum_words(&blk) != 0
                {
                    return Err(invalid(first, "data block", u64::from(word(&blk, 0))));
                }
                let have = word(&blk, 3) as usize;
                let n = (have.saturating_sub(skip)).min(want);
                if n == 0 || have > bs - 24 {
                    return Err(invalid(first, "data size", have as u64));
                }
                let src = blk
                    .get(24 + skip..24 + skip + n)
                    .ok_or_else(|| invalid(first, "data size", have as u64))?;
                buf.get_mut(done..done + n)
                    .ok_or(Error::OutOfBounds {
                        offset,
                        len: want as u64,
                        size: self.len(),
                    })?
                    .copy_from_slice(src);
                done += n;
                pos += n as u64;
            }
        }
        Ok(())
    }
}

type DirRow = (String, NodeId, NodeKind, Option<u64>, Option<Timestamp>);

struct AffsDir {
    items: std::vec::IntoIter<DirRow>,
}

impl DirStream for AffsDir {
    // Operands are bounded: a block is at most 64 KiB, lengths are bytes, counts are of blocks.
    #[allow(clippy::arithmetic_side_effects)]
    fn next_batch(&mut self, out: &mut DirBatch, max: usize) -> Result<DirProgress> {
        let mut added = 0usize;
        while added < max {
            let Some((name, node, kind, size, modified)) = self.items.next() else {
                return Ok(DirProgress::Done);
            };
            out.push(DirEntry {
                node,
                name: &name,
                kind,
                size,
                resource_size: None,
                modified,
                flags: EntryFlags::EMPTY,
            });
            added += 1;
        }
        Ok(DirProgress::More)
    }
}

impl Affs {
    /// The boot block's type: `DOS\0` to `DOS\7`.
    pub fn dos_type(&self) -> DosType {
        self.inner.dos
    }

    /// Bytes per block.
    pub fn block_size(&self) -> usize {
        self.inner.bs
    }

    /// Checks the boot block's checksum (many images carry none).
    pub fn boot_checksum_ok(&self) -> bool {
        let mut boot = vec![0u8; 1024];
        self.inner.source.read_at(0, &mut boot).is_ok() && boot_checksum(&boot) == word(&boot, 1)
    }
}

impl FileSystem for Affs {
    fn writer(&self) -> Option<&dyn atlas_fs_core::fs::FileSystemWrite> {
        self.inner
            .write
            .as_ref()
            .map(|_| self as &dyn atlas_fs_core::fs::FileSystemWrite)
    }

    // Operands are bounded: a block is at most 64 KiB, lengths are bytes, counts are of blocks.
    #[allow(clippy::arithmetic_side_effects)]
    fn info(&self) -> VolumeInfo {
        let name = self
            .inner
            .header(self.inner.root)
            .map(|h| latin1(&h.name))
            .unwrap_or_default();
        let mut info = VolumeInfo::new(name);
        info.format = Some(if self.inner.dos.ffs() { "AFFS" } else { "OFS" });
        info.total_bytes = Some(u64::from(self.inner.total) * self.inner.bs as u64);
        info.free_bytes = self.inner.free_blocks.map(|b| b * self.inner.bs as u64);
        info.local_times = true;
        info
    }

    fn root(&self) -> NodeId {
        NodeId(u64::from(self.inner.root))
    }

    // Operands are bounded: a block is at most 64 KiB, lengths are bytes, counts are of blocks.
    #[allow(clippy::arithmetic_side_effects)]
    fn metadata(&self, node: NodeId) -> Result<Metadata> {
        let h = self.inner.node(node)?;
        let mut attrs = 0u32;
        if !h.comment.is_empty() {
            attrs += 1;
        }
        let kind = kind_of(h.sec);
        let (created, modified) = if h.sec == ST_ROOT {
            (
                amiga_time(h.created.0, h.created.1, h.created.2),
                modified_of(&h),
            )
        } else {
            (None, modified_of(&h))
        };
        let owner = (h.sec != ST_ROOT).then(|| {
            // The low four bits are "denied": delete, execute, write, read.
            let allowed = |bit: u32| u16::from(h.protect >> bit & 1 == 0);
            let rwx = allowed(3) << 2 | allowed(2) << 1 | allowed(1);
            Owner {
                user: h.uid_gid >> 16,
                group: h.uid_gid & 0xffff,
                mode: rwx << 6 | rwx << 3 | rwx,
            }
        });
        Ok(Metadata {
            node,
            kind,
            size: size_of(&h),
            resource_size: None,
            created,
            modified,
            accessed: None,
            flags: EntryFlags::EMPTY,
            link_target: (h.sec == ST_SOFTLINK).then(|| latin1(&h.link)),
            finder_codes: None,
            owner,
            attributes: Some(attrs),
            finder_info: None,
        })
    }

    fn lookup(&self, dir: NodeId, name: &str) -> Result<Option<NodeId>> {
        let d = self.inner.node(dir)?;
        if !matches!(d.sec, ST_ROOT | ST_USERDIR) {
            return Err(Error::NotADirectory { node: dir.0 });
        }
        let Some(bytes) = to_latin1(name) else {
            return Ok(None);
        };
        Ok(self
            .inner
            .find(&d, &bytes)?
            .map(|h| NodeId(u64::from(h.block))))
    }

    fn read_dir(&self, dir: NodeId) -> Result<Box<dyn DirStream>> {
        let d = self.inner.node(dir)?;
        if !matches!(d.sec, ST_ROOT | ST_USERDIR) {
            return Err(Error::NotADirectory { node: dir.0 });
        }
        let rows: Vec<_> = self
            .inner
            .entries(&d)?
            .into_iter()
            .map(|h| {
                (
                    latin1(&h.name),
                    NodeId(u64::from(h.block)),
                    kind_of(h.sec),
                    size_of(&h),
                    modified_of(&h),
                )
            })
            .collect();
        Ok(Box::new(AffsDir {
            items: rows.into_iter(),
        }))
    }

    fn open(&self, node: NodeId, stream: Stream) -> Result<Arc<dyn BlockSource>> {
        if stream == Stream::Resource {
            return Err(Error::NoSuchStream { node: node.0 });
        }
        let h = self.inner.node(node)?;
        match h.sec {
            ST_ROOT | ST_USERDIR => Err(Error::IsADirectory { node: node.0 }),
            ST_FILE => Ok(Arc::new(AffsFile::new(Arc::clone(&self.inner), h)?)),
            ST_SOFTLINK => Err(Error::unsupported("the data of a soft link")),
            _ => Err(Error::unsupported("the data of a hard link")),
        }
    }

    fn xattrs(&self, node: NodeId) -> Result<Vec<XattrInfo>> {
        let h = self.inner.node(node)?;
        Ok(if h.comment.is_empty() {
            Vec::new()
        } else {
            vec![XattrInfo {
                name: COMMENT_ATTR.into(),
                size: h.comment.len() as u64,
            }]
        })
    }

    fn read_xattr(&self, node: NodeId, name: &str, max: usize) -> Result<Option<Vec<u8>>> {
        if name != COMMENT_ATTR {
            return Ok(None);
        }
        let h = self.inner.node(node)?;
        if h.comment.is_empty() {
            return Ok(None);
        }
        if h.comment.len() > max {
            return Err(Error::unsupported("an attribute longer than the limit"));
        }
        Ok(Some(h.comment))
    }
}
