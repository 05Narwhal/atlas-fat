# Changelog

## 26.1.1-a

- Licence: MPL-2.0 (26.1.0-a was published under GPL-3.0-or-later and stays under it, and is yanked). The version moves to 26.1.1-a so the new licence is on crates.io.
Writing: `write::mount_writable` (`FileSystemWrite`: create, overwrite, rename, move, remove, attributes, times, check) and `write::check`.

## 26.0.2-a

Crate metadata: the documentation link now points to https://disk-atlas.julianloy.com/docs and the homepage field is removed. No code changes.

## 26.0.1-a

New version scheme (26.MAJOR.MINOR-a|b|s: year, major, minor, alpha, beta or stable). No code changes. Replaces 0.1.0, which is yanked.

## 0.1.0

- Initial release, extracted from Disk Atlas: FAT12, FAT16 and FAT32 volumes, short and long names, cluster
  chains and the allocation map.
