# atlas-affs

Read Amiga OFS and FFS volumes in pure Rust: ADF floppy images and HDF hard disk images, with no driver, no mounting and no `unsafe`. Part of the [Disk Atlas](https://disk-atlas.julianloy.com/docs) family: the image opens as an `atlas-fs-core` `FileSystem`, so a file explorer can list and read it like any other volume.

## Quick start

```rust,no_run
use std::sync::Arc;
use atlas_fs_core::fs::{FileSystem, Stream};
use atlas_fs_core::io::file::FileSource;

let source = Arc::new(FileSource::open("workbench.adf".as_ref())?);
let volume = atlas_affs::mount(source)?;
let node = volume.lookup(volume.root(), "S")?.expect("a folder");
# Ok::<(), atlas_fs_core::error::Error>(())
```

## What it reads

- `DOS\0` to `DOS\7`: OFS and FFS, international name folding, directory-cache volumes (the cache is ignored; the hash tables are authoritative) and the long-name variants (names up to 107 bytes, packed with the comment).
- Block sizes 512 to 64 KiB (found by trying the root block), any size of image from a floppy to a large HDF, bitmap extension blocks, file extension blocks, soft links.
- Dates (local time as the volume stores it), protection bits as an owner/mode, user and group, and the file comment as the extended attribute `affs.comment`.

Hard links are listed as other entries and cannot be opened (their layout is not measured yet). Every number read from the image is validated before use; a damaged volume returns errors and never panics.

## Install

```toml
[dependencies]
atlas-affs = "26.1.1-a"
```

Versions follow `26.MAJOR.MINOR-STAGE`: the year, the major and minor version, and a stage letter (`a` alpha, `b` beta, `s` stable). Cargo treats a stage suffix as a pre-release, so name the version exactly as above.

## Licence

Licensed under either of Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or MIT license ([LICENSE-MIT](LICENSE-MIT)) at your option.
