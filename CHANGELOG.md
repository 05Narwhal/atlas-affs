# Changelog

## 26.1.0-a

First release: the Amiga file systems of Disk Atlas as their own crate.

- Reads OFS and FFS volumes (`DOS\0` to `DOS\7`): hash-table folders, extension blocks, bitmaps, international mode, long names, soft links, comments, protection bits and dates; an `open` fuzz target.
