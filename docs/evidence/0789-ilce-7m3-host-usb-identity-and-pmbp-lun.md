# E0789 — ILCE-7M3 4.04: macOS package qualification, host USB identity and the 2 MiB PMBP LUN

Date: 2026-11-28. Two halves:

- **Offline:** the macOS 4.04 updater, unpacked as data only (never executed).
- **Physical, host-side read-only:** the owner's own a7 III on firmware 4.04, connected in
  Setup → USB Connection → Mass Storage to a macOS host.

The physical half was limited to the host's own device registry plus reads from the camera's
Mass Storage LUN 2, which the camera marks read-only. No Sony vendor command was sent (no
`GetModelInfo`, no Senser, no service mode), the host issued no mode switch, no driver was
changed, and nothing was written to the camera, its SD cards or its internal storage. No
debugger was installed and no `/proc`, `/dev/mem` or partition read inside the camera took place.

## 0. What changes, in one paragraph

The `ilce_7m3` profile gains its first body-observed facts. In Mass Storage on 4.04 the a7 III
enumerates as **`054C:0C02`, `bcdDevice 0x0100`**, USB 3.1 SuperSpeed, SCSI `Sony` / `DSC` / `1.00`,
and exposes **three LUNs**: two SD slots and a **2 MiB, read-only FAT12 LUN 2** labelled `PMHOME`.
A raw read of that LUN shows that its files are byte-identical (38/38 SHA-256) to
`0650_prfile/PMBP/` in the 4.04 updater, and that its unused clusters are all `0xFF`. The geometry
matches the a6400A's 2 MiB LUN 1 in [E0674](0674-a6400a-readonly-msc-lun-capture-and-flash-boundary.md).
The macOS package yields a `vmlinux.bin` identical to the one [E0482](0482-three-stubs-gain-sourced-values.md)
decoded, which corrects E0482's recorded build date: the banner reads **2026-02-09**, not 2026-05-02.

## 1. Host and tool identities

| item | value |
| --- | --- |
| host | macOS 27.2.1 (arm64), Python 3.15.2, `venv/` from `requirements.txt` |
| repository base | `main` `b2de5a8a` |
| unpacker | `fwtool.py` (ma1co) checked out at `fwtool.py/`, run in a separate tools environment (`requirements-tools.txt`) |
| offline suite at base | `python -m unittest discover -s tests -q`: 2,943 tests, 374 skipped, 1 error. The error was `test_camera_gui_window` failing to import `tkinter` from Homebrew Python 3.15; after `brew install python-tk@3.15` that test passes. The error came from the host, not from repository code. |

## 2. Offline: the macOS 4.04 package

### 2.1 Inputs

| file | bytes | SHA-256 |
| --- | --- | --- |
| `Update_ILCE7M3V404.dmg` (Sony macOS updater) | 336,144,990 | `7a45ce2ae08fb6b0d900541029e138651cbe13b1c2a9c27c802d2aa4310f43cd` |
| `FirmwareData_ILCE7M3V404.dat` | 335,395,240 | `7f5c9597ee8ceb5a80255976a6e8cd8035639b4362dd7bd328ca2f6401846bda` |

The `.dmg` passes `hdiutil verify` (CRC32). It was attached read-only and only
`SystemSoftwareUpdater.app/Contents/Resources/FirmwareData_ILCE7M3V404.dat` was copied out. The
application was never opened or run. Unlike the Windows `.exe`, the macOS package needs no PackMan or
CAB step, because the `.dat` sits directly in the bundle. The Windows `.exe` SHA-256 recorded in
[E0477](0477-bionz-x-platform-map-13-updaters.md) (`8c356688…`) was **not** compared, because the
`.exe` was not used. Package identity is instead established downstream, at the kernel image (2.2).

```bash
python fwtool.py/fwtool.py unpack -f FirmwareData_ILCE7M3V404.dat -o <new-output>
python -m tools.research.decode_kernel_kallsyms --input <out>/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/vmlinux.bin \
    --sha256 175df4fc47ddf51c1677cb71066e76552c62cfbe0df1ea5fe752589098a06f4d --output <receipt>/kallsyms.json
python -m tools.research.cross_model_report <root-with-ILCE-7M3> --reference ILCE-7M3 --json <receipt>.json
```

### 2.2 Results against `ilce_7m3.py` and E0482

| item | observed | profile / E0482 |
| --- | --- | --- |
| `vmlinux.bin` (nflasha3), 4,117,760 B | `175df4fc47ddf51c1677cb71066e76552c62cfbe0df1ea5fe752589098a06f4d` | identical to `cross_model/platform.tsv` row `ilce_7m3` |
| `devno.ko` (nflasha3 initrd and nflasha7), 3,988 B | `65933cda6844661d230cb4fd5b60f95f7e521d10a3fb16837cd5fd54ea33feef` | identical to E0482 |
| `devno.ko` (updater initrd, nflasha1), 4,304 B | `73027266e6a282e66e548f74f327eba5dab5df21b7629dd7707c3ee14327fde1` | not recorded before |
| `config.yaml` | `crypterName: CXD90045`, model `0x71030014`, 10 `normalUsbDescriptors`, updater `0x54C:0x3E2` | identical |
| vermagic | `3.0.27_nl-rt106+ SMP preempt mod_unload ARMv7` | identical |
| kallsyms | 24,514 symbols decoded; all 7 profile addresses equal | identical |
| `cross_model_report` | 24,351 kernel symbols, 322 commands, no UVC module | identical to `platform.tsv` |

### 2.3 Correction to E0482: build date

The banner inside this `vmlinux.bin` reads:

```text
Linux version 3.0.27_nl-rt106+ (jp10239@dic-build-scm-u20-009) (gcc version 4.5.1 (20220614 (Sony CE Linux 8.2.7.6)) ) #1 SMP PREEMPT RT Mon Feb 9 15:18:43 JST 2026
```

E0482 table "Build identity" records the ILCE-7M3 build date as `2026-05-02`, and the
`kernel_version` source note in `ilce_7m3.py` repeats it. The image is byte-identical to the one
E0482 decoded, so the recorded date is a transcription error for this body. The correct date is
**2026-02-09** (JST). No address, hash or table depends on it. E0482 records the same `2026-05-02`
for the ILCE-6100A. That value was **not** re-checked here, because no ILCE-6100A package was read.

### 2.4 Native-debugger driver pair (offline comparison only)

`src/a6400/targets/usb_debugger_compat.py` qualifies bodies by `libusbcmd.so` and by the
metadata-normalized `usb_extcmd.ko` (`tools/research/elf_metadata_identity.normalize_elf_metadata`).

| file (nflasha15) | bytes | a7 III 4.04 | verified bodies |
| --- | --- | --- | --- |
| `lib/libusbcmd.so` | 15,996 | `23b94deb094d31f160cfe1d46330f2425e94d4801dfccb66720c4cf4b81cfb7e` | **identical** to the ZV-E10 and ILCE-6400A value |
| `kmod/usb_extcmd.ko` | 14,796 | exact `e9ab051a9214879f6450f87775497564e73ab43c73090cc6003cd27e59191829`, normalized `591d4eff7363b8002e30d6e41a47069983312c09c98dde2d83a12b33c64e026b` | **differs** from ZV-E10 normalized `1083cadd…`, a6400 `9d7c97bd…`, and a6400A exact `d47d05ec…` |

This is a measurement, not a qualification. With this pair, the existing installer must not treat
the ILCE-7M3 as compatible. What differs inside `usb_extcmd.ko` was not analysed.

## 3. Physical: host-observed USB identity

Every command below was shown to the owner and approved individually before it ran.

### 3.1 Device descriptor

```bash
ioreg -p IOUSB -l -w0 | grep -E '"(USB Product Name|USB Vendor Name|idVendor|idProduct|bcdDevice)"'
ioreg -r -n ILCE-7M3 -l -w0 | grep -viE "serial|uuid"
```

The first command returned no output twice, with the camera not enumerated on the host. After the
owner reconnected the camera, it returned one device. The serial number and UUIDs were filtered out
and are not recorded.

| field | value |
| --- | --- |
| product / vendor string | `ILCE-7M3` / `Sony` |
| VID:PID | **`054C:0C02`** |
| `bcdDevice` | `0x0100` |
| `bcdUSB` | `0x0310`, link 5 Gb/s |
| configuration | 1 configuration, 1 interface, class `08/06/50` (MSC, SCSI transparent, bulk-only), 2 endpoints |
| SCSI INQUIRY (per LUN) | `Sony` / `DSC` / `1.00` |

`0x0C02` is one of the ten stock pairs in this body's `config.yaml` (E0482 section 4). This
observation is the first that ties one of them to a mode: **Mass Storage on 4.04 is `0x0C02`**. It
also confirms on the body that the a7 III does not use the a6400's Mass Storage id `0x0CA8`. The
SCSI revision `1.00` is not a firmware version (E0509, E0646). The 4.04 firmware is owner-reported
from the camera menu, not confirmed on the wire.

### 3.2 Logical units

```bash
diskutil list external physical
```

| LUN | medium bytes | partition bytes | type | host-writable |
| --- | --- | --- | --- | --- |
| 0 | 127,865,454,592 | 127,848,677,376 | MBR type `0x07` (SD card, slot 1) | yes |
| 1 | 127,865,454,592 | 127,848,677,376 | MBR type `0x07` (SD card, slot 2) | yes |
| 2 | **2,097,152** | 2,096,640 | **FAT12, volume `PMHOME`** | **no** (`Writable = No`, `Media Read-Only: Yes`) |

The SD LUNs were not mounted for reading, and no file on them was listed or opened.

## 4. Physical: LUN 2 contents

### 4.1 File listing and per-file hashes

```bash
ls -laR /Volumes/PMHOME
```

LUN 2 holds `INFO/` (empty) and `LICENSE/` with 38 files (1,008,024 bytes): open-source licence
texts and `EULA.PDF`. All 38 match `firmware.tar_unpacked/0650_prfile/PMBP/` in the 4.04 package
by name (case-insensitive), by size and, after a second approved read of the file contents, by
**SHA-256 (38/38)**.

### 4.2 Raw image

```bash
diskutil info disk7 | grep -E "Device Node|Device / Media Name|Protocol|Disk Size|Media Read-Only|Removable Media|Device Location"
sudo dd if=/dev/rdisk7 bs=32768 count=64 | cat > <receipt>/msc-lun2.bin
```

The first command re-associated the BSD node with the camera before the read. It showed
`/dev/disk7`, media name `DSC`, USB, 2,097,152 bytes (exactly 4,096 × 512), read-only, external,
removable. It was the only 2 MiB disk present. The owner ran the second command in their own
terminal and typed the password: `64+0 records in`, `64+0 records out`, 2,097,152 bytes in
0.086597 s.

| field | value |
| --- | --- |
| bytes | 2,097,152 |
| SHA-256 | `4dc5e7ace627d1b641444bfe65147ce51e98c19a16b1ad3bfd81754a37f1e53e` |
| byte classes | `0x00` 24,341; `0xFF` 1,066,524; other 1,006,287 |
| MBR | signature `55AA`; partition 0 type `0x01`, start sector 1, 4,095 sectors; partitions 1–3 empty |
| BPB | FAT12, 512 B/sector, 4 sectors/cluster, 1 reserved, 2 FATs × 3 sectors, 512 root entries, media `0xF8` |
| FAT copies | identical |
| files | 38; SHA-256 38/38 equal to `0650_prfile/PMBP/` |
| clusters | 512 of 1,014 used; all 502 unused clusters (1,028,096 B) are `0xFF` |

The image was parsed with a stand-alone FAT12 reader. `hdiutil` does not attach a raw `.bin`, and
the image was not mounted. The image and its volume identifier stay private under `artifacts/`,
as in E0674. Only the hashes and the structure above are published.

### 4.3 Relation to E0674 and `nflasha23`

The geometry is the same as the a6400A's LUN 1 (E0674): 2 MiB, MBR `55AA`, type 1 partition
starting at sector 1 with 4,095 sectors, 512-byte sectors. The contents differ, as expected for
another body and firmware. Here the LUN is number **2**, because the body has two SD slots.

The 4.04 updater names this content `PMBP`, and that is the name E0674 gives to the 2 MiB
`nflasha23` partition. `libsencore.so` in the updater initrd carries `MPR_CMD_PMBP_WRITE_DATA`,
`MPR_CMD_PMBP_CHECK_DATA` and `MPR_CMD_PMBP_GET_STATUS`, and `libInfraFsys.so` names
`/dev/nflasha23`. The code path that maps `PMBP` to `/dev/nflasha23` was **not** traced.

## 5. Observation, inference and limits

- **Observed (physical):**
  - `054C:0C02` / `bcdDevice 0x0100` in Mass Storage on owner-reported 4.04;
  - three LUNs;
  - a read-only 2 MiB FAT12 LUN 2 whose file content equals the package's `PMBP` and whose free
    space is erased (`0xFF`).
- **Observed (offline):** the macOS package carries the same kernel, `devno.ko`, `config.yaml` and
  kallsyms as E0482; the build date is 2026-02-09; `libusbcmd.so` equals the ZV-E10's and
  `usb_extcmd.ko` does not.
- **Inference, not attested:** that LUN 2 is backed by `/dev/nflasha23`. This is the same boundary
  as E0674. No in-camera read can attest it today.
- **Not done:**
  - no live kernel, module, `/proc` or partition read inside the camera;
  - no Sony vendor command;
  - the 6100A build date in E0482 was not re-checked;
  - the full 2 MiB image was not rebuilt from the package to compare non-file sectors (boot
    sector, FAT, root directory).
- **Repeatability:** one read of LUN 2 in one session. The two failed `ioreg` attempts are preserved
  in the receipts.

## 6. Dependent implementation

- `src/a6400/targets/bodies/ilce_7m3.py`:
  - adds `mass_storage: UsbPid(0x0C02, PID_TIER_OBSERVED)` and `bcd_device=0x0100`, sourced to
    this record;
  - corrects the build date in the `kernel_version` source note;
  - adds boundaries for the host-only scope and for the `usb_extcmd.ko` mismatch.
- E0482 gains a correction note pointing here. Its other measurements are unchanged.

## 7. Next boundary

- A section-level diff of `usb_extcmd.ko` (a7 III 4.04 against ZV-E10), to tell a
  relocation/metadata-only difference from a code difference. This needs the ZV-E10 package and is
  offline.
- A read-only `GetModelInfo` on this body, as E0646 did on the ILCE-7RM4A. The existing probe is
  Windows USBSTOR only.
- The single `/proc/kallsyms` capture E0482 section 8 proposes still needs a qualified in-camera
  read path, and none exists for the ILCE-7M3.
