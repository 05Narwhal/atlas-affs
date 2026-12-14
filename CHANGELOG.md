# Changelog

## 26.1.1-a

- Licence: MIT OR Apache-2.0 (26.1.0-a was published under GPL-3.0-or-later and stays under it, and is yanked). The version moves to 26.1.1-a so the new licence is on crates.io.

## 26.1.0-a

First release: the Amiga file systems of Disk Atlas as their own crate.

- Reads OFS and FFS volumes (`DOS\0` to `DOS\7`): hash-table folders, extension blocks, bitmaps, international mode, long names, soft links, comments, protection bits and dates; an `open` fuzz target.
