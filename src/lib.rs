// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (C) 2026 Julian A. Loy.

//! Read Amiga OFS and FFS volumes: ADF floppy images and HDF hard disk images.
//!
//! A volume is a boot block, a root block in the middle of the disk, hash-table folders, file
//! headers with data block pointers (and extension blocks past 72 of them), and a bitmap of free
//! blocks. OFS data blocks carry a 24-byte header; FFS data blocks are plain data. The variants
//! `DOS\0` to `DOS\7` add international name folding, directory caches and long names. This
//! crate reads a volume through `atlas-fs-core`'s `FileSystem`.
//!
//! Every length, pointer and count read from the image is validated before use; the readers
//! return errors and never panic.

#![forbid(unsafe_code)]
#![warn(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unimplemented,
    clippy::unreachable,
    clippy::unwrap_used
)]
#![cfg_attr(
    test,
    allow(
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        clippy::cast_sign_loss,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]

mod format;
mod read;
#[cfg(any(test, feature = "test-util"))]
pub mod testkit;
#[cfg(test)]
mod tests;
mod write;

pub use format::{DosType, MAX_COMMENT_LEN, MAX_LONG_NAME_LEN, MAX_NAME_LEN};
pub use read::{Affs, COMMENT_ATTR, MountOptions, mount, mount_with};
pub use write::{mount_writable, mount_writable_with, write_check};
#[cfg(test)]
mod write_tests;
