# E2762 — QEMU test SD cards: a folder held at most 1,022 files; the generator now chains directory clusters

Date: 2026-11-30. Offline only: host Python, `mtools` and `fsck.fat` on generated images. No camera,
no firmware file, no emulator run is needed to reproduce it.

## Short answer

- [C] `tools.research.qemu_media.create_sdhc_fat32_image` gave every directory exactly one
  cluster. With the default 32 KiB cluster a subdirectory holds 1,024 entries: `.`, `..` and
  1,022 files. The root holds the volume label and 1,023 entries.
- [C] Entries past the first cluster were not readable. The generator kept writing them past the
  end of the directory's cluster buffer; on disk they landed in the next clusters, which belong to
  file data and were written afterwards. The directory's FAT chain stayed one cluster long, so a
  FAT reader sees the first 1,022 files and nothing else. No error was raised.
- [C] A card with 1,100 files in `DCIM/100MSDCF` lists 1,022 files with `mdir`, and
  `fsck.fat -n` reports `Reclaimed 78 unused clusters`: the data of the 78 missing files is
  allocated in the FAT but reachable from no directory entry.
- [C] After this change a full directory cluster is linked to a new cluster in the FAT. The same
  card lists 1,100 files, `DSC01023.JPG` to `DSC01100.JPG` read back with their contents, and
  `fsck.fat -n` exits 0.
- [C] A directory that fits in one cluster is laid out exactly as before: four cards (one file;
  two folders with 39 and 8 files and a cfg; exactly 1,022 files) are byte-identical between the
  old and new generator.
- [C] A directory that would need more than 65,536 entries, the FAT32 limit, is now refused with
  `ValueError` before anything is written.

Cards made before this change with more than 1,022 files in one folder (or 1,023 in the root,
510 and 511 with 16 KiB clusters, 2,046 and 2,047 with 64 KiB clusters) are missing files and must
be rebuilt.

## How it was found

A contributor's WiFiSync emulator test used a card with 3,000 files in `DCIM/100MSDCF`. The mod
queued 1,022 of them. The cause was the card, not the mod: the card only had 1,022 readable
entries in that folder.

## Method

1. Build four cards with the generator of `upstream/main` (`75bd1751`; unchanged on `0ab5914d`) and of this change, same
   inputs, and compare SHA-256 of the whole 4 GiB images.
2. List `DCIM/100MSDCF` of the 1,100-file card with `mdir` (mtools 4.x) at the partition offset.
3. Copy the partition (LBA 8192 onwards) to a sparse file and run `fsck.fat -n` (dosfstools 4.2).
4. Read files `DSC00001`, `DSC01022`, `DSC01023` and `DSC01100` with `mcopy`; each file holds its
   own index as a 32-bit little-endian word.

## Results

| Card | Old generator | New generator |
| --- | --- | --- |
| 1 file | | image byte-identical to the old one |
| 2 folders (39 + 8 files) and `MODS/WIFISYNC.CFG` | | image byte-identical to the old one |
| 1,022 files in one folder (one full cluster) | | image byte-identical to the old one |
| 1,100 files in one folder | `mdir` lists 1,022; `fsck.fat -n` exits 1: `Reclaimed 78 unused clusters`, `1025 files` | `mdir` lists 1,100; `fsck.fat -n` exits 0, `1103 files` |
| `DSC01023.JPG`, `DSC01100.JPG` of that card | not reachable | read back as 1023 and 1100 |

"Byte-identical" compares the SHA-256 of the whole 4 GiB image file built from the same inputs.

## Change

- `tools/research/qemu_media.py`: each directory is a cluster chain. When a directory's last
  cluster is full, the next free cluster is allocated, linked from the previous one in the FAT and
  marked end of chain. `..` still points at the parent's first cluster. Files keep their
  contiguous chains. A pre-pass refuses a directory over 65,536 entries.
- `tests/test_qemu_media.py`: `test_sdhc_fat32_directories_chain_past_one_cluster` builds a card
  with 16 KiB clusters, 1,200 files in `DCIM/100MSDCF` and 600 files in the root, reads it back
  with a FAT32 reader written in the test (MBR, boot sector, FAT chains, 8.3 entries), and checks
  that every path and every byte comes back and that the root, `DCIM` and `100MSDCF` chains are 2,
  1 and 3 clusters long. It also checks that 65,535 files in one folder are refused and that no
  image file is created. The test fails on the old generator: the reader finds 510 files in
  `100MSDCF` and 511 entries in the root.

## Reproduce

```sh
python -m unittest tests.test_qemu_media.MediaInputTests.test_sdhc_fat32_directories_chain_past_one_cluster -v

python - <<'PY'
from pathlib import Path
from tools.research.qemu_media import create_sdhc_fat32_image
create_sdhc_fat32_image(Path('over-1100.img'), size_gib=4,
    files={f'DCIM/100MSDCF/DSC{i:05d}.JPG': i.to_bytes(4, 'little') for i in range(1, 1101)})
PY
mdir -i over-1100.img@@4194304 -b ::/DCIM/100MSDCF | grep -c .      # 1022 before, 1100 after
```

## Not established

- The camera's own behaviour with more than 1,022 files in a folder was not part of this work;
  this record is about the test card only.
- Long file names (VFAT LFN entries) are still not generated: names are 8.3, upper case, and two
  paths that shorten to the same 8.3 name would still collide. Unchanged by this record.
- The `MLV2.TAR` card reader (`tools/native_camera/mlv2/card_read.c`) has its own limits (E0681,
  mods map C10); it was not reviewed here.
