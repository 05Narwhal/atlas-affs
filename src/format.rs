// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Constants, block checksums, name hashing and dates of the Amiga file systems (OFS, FFS and
//! their international, directory-cache and long-name variants).
//!
//! Source: the published ADF format notes and the images `xdftool` makes (measured, see Disk
//! Atlas's `y4-writers.md` "Changes during build"). Every number on a disk is big-endian.

use atlas_fs_core::error::{CorruptKind, Corruption, Error, Location};
use atlas_fs_core::fs::Timestamp;

pub(crate) const STRUCTURE: &str = "affs";

/// Block types (word 0).
pub(crate) const T_HEADER: u32 = 2;
pub(crate) const T_DATA: u32 = 8;
pub(crate) const T_LIST: u32 = 16;
/// Secondary types (the last word), as the signed 32-bit values they are.
pub(crate) const ST_ROOT: i32 = 1;
pub(crate) const ST_USERDIR: i32 = 2;
pub(crate) const ST_SOFTLINK: i32 = 3;
pub(crate) const ST_LINKDIR: i32 = 4;
pub(crate) const ST_FILE: i32 = -3;
pub(crate) const ST_LINKFILE: i32 = -4;

/// The block sizes tried when none is given.
pub(crate) const BLOCK_SIZES: [usize; 4] = [512, 1024, 2048, 4096];
/// The longest name a classic volume stores.
pub const MAX_NAME_LEN: usize = 30;
/// The longest name a long-name volume stores.
pub const MAX_LONG_NAME_LEN: usize = 107;
/// The longest comment of a classic volume.
pub const MAX_COMMENT_LEN: usize = 79;
/// The days between the Unix epoch and 1978-01-01, where the Amiga clock starts.
const DAYS_1970_TO_1978: i64 = 2922;

/// The kind of volume a boot block names (`DOS` and a byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DosType(pub u8);

impl DosType {
    /// A fast file system volume: data blocks are plain data.
    pub const fn ffs(self) -> bool {
        self.0 & 1 != 0
    }

    /// International mode: names fold the Latin-1 letters too.
    pub const fn intl(self) -> bool {
        self.0 >= 2
    }

    /// A directory-cache volume (`DOS\4`, `DOS\5`).
    pub const fn dircache(self) -> bool {
        self.0 == 4 || self.0 == 5
    }

    /// A long-name volume (`DOS\6`, `DOS\7`): names up to 107 bytes, packed with the comment.
    pub const fn longname(self) -> bool {
        self.0 == 6 || self.0 == 7
    }

    /// The variant's name.
    pub const fn name(self) -> &'static str {
        match self.0 {
            0 => "OFS",
            1 => "FFS",
            2 => "OFS intl",
            3 => "FFS intl",
            4 => "OFS dircache",
            5 => "FFS dircache",
            6 => "OFS long names",
            _ => "FFS long names",
        }
    }
}

pub(crate) fn corrupt(location: Location, kind: CorruptKind) -> Error {
    Corruption::new(STRUCTURE, location, kind).into()
}

pub(crate) fn invalid(block: u32, field: &'static str, value: u64) -> Error {
    corrupt(
        Location::Block(u64::from(block)),
        CorruptKind::InvalidValue { field, value },
    )
}

/// Word `index` of `block` (0 past the end: callers have checked the block size).
pub(crate) fn word(block: &[u8], index: usize) -> u32 {
    index
        .checked_mul(4)
        .and_then(|at| block.get(at..at.checked_add(4)?))
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map_or(0, u32::from_be_bytes)
}

/// The sum of every word of a block, wrapping. A valid header, extension, data (OFS) or bitmap
/// block sums to 0.
pub(crate) fn sum_words(block: &[u8]) -> u32 {
    (0..block.len() / 4).fold(0u32, |acc, i| acc.wrapping_add(word(block, i)))
}

/// The boot block's checksum (over the first 1024 bytes, word 1 left out): a sum with the carry
/// added back, then inverted.
pub(crate) fn boot_checksum(boot: &[u8]) -> u32 {
    let mut sum: u64 = 0;
    for i in (0..boot.len() / 4).filter(|i| *i != 1) {
        sum = sum.saturating_add(u64::from(word(boot, i)));
        if sum > u64::from(u32::MAX) {
            sum = (sum & 0xffff_ffff).saturating_add(1);
        }
    }
    !(u32::try_from(sum & 0xffff_ffff).unwrap_or(0))
}

/// A letter's upper case: ASCII, and in international mode the Latin-1 letters.
pub(crate) const fn upper(c: u8, intl: bool) -> u8 {
    if c.is_ascii_lowercase() || (intl && c >= 0xe0 && c <= 0xfe && c != 0xf7) {
        c.wrapping_sub(32)
    } else {
        c
    }
}

/// The hash-table slot of `name`.
pub(crate) fn hash_name(name: &[u8], intl: bool, ht_size: usize) -> usize {
    let mut h = u32::try_from(name.len()).unwrap_or(0);
    for &c in name {
        h = h.wrapping_mul(13).wrapping_add(u32::from(upper(c, intl))) & 0x7ff;
    }
    (h as usize).checked_rem(ht_size).unwrap_or(0)
}

/// True when two names are the same name for the volume (case is not distinguished).
pub(crate) fn names_equal(a: &[u8], b: &[u8], intl: bool) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b)
            .all(|(x, y)| upper(*x, intl) == upper(*y, intl))
}

/// A name as text: the bytes are Latin-1.
pub(crate) fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

/// A name as stored bytes; `None` when a character is outside Latin-1.
pub(crate) fn to_latin1(text: &str) -> Option<Vec<u8>> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).ok())
        .collect()
}

/// The clock of a header as a timestamp (local time, read as if it were UTC).
pub(crate) fn amiga_time(days: u32, mins: u32, ticks: u32) -> Option<Timestamp> {
    if days == 0 && mins == 0 && ticks == 0 {
        return None;
    }
    // Hostile values (minutes past a day, ticks past a minute) only carry over.
    let secs = (i64::from(days).saturating_add(DAYS_1970_TO_1978))
        .saturating_mul(86_400)
        .saturating_add(i64::from(mins).saturating_mul(60))
        .saturating_add(i64::from(ticks / 50));
    Some(Timestamp::from_unix(
        secs,
        (ticks % 50).saturating_mul(20_000_000),
    ))
}

/// Sets word `index` of `block` (nothing past the end: callers have checked the block size).
pub(crate) fn set_word(block: &mut [u8], index: usize, value: u32) {
    if let Some(at) = index.checked_mul(4)
        && let Some(dst) = block.get_mut(at..at.saturating_add(4))
    {
        dst.copy_from_slice(&value.to_be_bytes());
    }
}

/// Makes the block sum to 0 by setting the checksum word at `index` (5 for headers, extension
/// and OFS data blocks, 0 for bitmap blocks).
pub(crate) fn seal(block: &mut [u8], index: usize) {
    set_word(block, index, 0);
    let sum = sum_words(block);
    set_word(block, index, 0u32.wrapping_sub(sum));
}

/// A timestamp as the days, minutes and ticks of a header (the clock starts 1978-01-01).
pub(crate) fn to_amiga(t: Timestamp) -> (u32, u32, u32) {
    let s = t.unix_seconds();
    let days = s
        .div_euclid(86_400)
        .saturating_sub(DAYS_1970_TO_1978)
        .max(0);
    let rem = s.rem_euclid(86_400);
    let ticks = (rem % 60)
        .saturating_mul(50)
        .saturating_add(i64::from(t.subsec_nanos() / 20_000_000));
    (
        u32::try_from(days).unwrap_or(u32::MAX),
        u32::try_from(rem / 60).unwrap_or(0),
        u32::try_from(ticks).unwrap_or(0),
    )
}
