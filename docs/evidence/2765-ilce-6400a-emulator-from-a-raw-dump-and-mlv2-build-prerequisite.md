# E2765 — ILCE-6400A 1.01 in QEMU from a raw partition dump, and the toolchain package Mod Loader v2 needs

Date: 2026-11-30. Offline: QEMU on a macOS host, an Ubuntu 24.04 build container, an owner's
ILCE-6400A 1.01 dump (17 raw `nflasha*` partition files plus `nflashaB0`/`nflashaB1`, no manifest).
No camera. Nothing from the dump is committed. Builds on
[E0678](0678-qemu-ilce-6400a-captured-firmware-boot.md) (QEMU boot of captured 1.01 firmware) and
[E0679](0679-ilce-6400a-mod-loader-v2-and-mods-port.md) (Mod Loader v2 port to the body).

Labels: [C] confirmed by a command or run log, [I] inference.

## Short answer

- [C] `tools/research/qemu_boot_inputs_17part.py` turns such a dump into QEMU inputs, given the SDM
  partition table as a file (`--sdm-header`). The table can be built from the public ILCE-6400 2.00
  updater: its `0300_partconf/partinf.conf` is the file E0674 lists for the 1.01 package (same
  SHA-256 `fc23dc2e…`; E0507: all 30 rows equal). `encode_sdm_header(parse_partinf(…))` from
  `tools/research/qemu_packaged_inputs.py`, zero-padded, gives the header used here.
- [C] With those inputs, `rear_panel.py --camera-model ilce_6400a`, the dump's own `idt_cam.bin`
  and the powered sub-micro frames of E0678, three runs reached `SetContentTarget`, installed
  Mod Loader v2 (`guard install: MLV2_RESULT=0 changed=1`) and logged no `Oops` and no
  `vector exception`. In the first run Menu Touch Full was switched ON, OFF and ON again from the
  Mods tab.
- [C] Building Mod Loader v2 needs `libc6-dev-armel-cross` besides `gcc-arm-linux-gnueabi` and
  `binutils-arm-linux-gnueabi`: `mlv2_guard_arm` is linked `-static` against glibc. In an Ubuntu
  24.04 image with only the first two, `build_wsl.sh` stops at
  `tools/native_camera/mlv2/mlv2_guard.c:26:10: fatal error: dirent.h: No such file or directory`
  for `--target ilce_6400a` and for the default target. With the package added, the same build
  exits 0. The CI already installs it (`.github/workflows/ci.yml`); a WiFiSync build image does
  not need it (WiFiSync is built freestanding), which is how the gap was met.
- This record changes documentation only: how to prepare the inputs
  (`emulators/qemu-a6400/README.md`) and the toolchain line (`mods/ilce_6400a/README.md`).

## Inputs

| Input | Bytes | SHA-256 | Source |
| --- | ---: | --- | --- |
| `partinf.conf` | 4,017 | `fc23dc2edb8e378e7985fb5da4d09a0e4c5f2445d679a730fd1d544dde831f78` | public `Update_ILCE6400V200.exe` (E0665) |
| SDM header (`82461.00`, 30 rows, 512-byte table zero-padded) | 1,048,576 | built, local | from the line above |
| Dump: `nflasha1.bin`..`nflasha18.bin` (16 files), `nflashaB0.bin`, `nflashaB1.bin` | | not published | an owner's ILCE-6400A 1.01 |
| `sabin/idt_cam.bin` from the dump's `nflasha3` | 176,528 | `d21e2c0b6b87f49f70ccf451781093037db8093b5a378587ec0029a16dcaef92` | the same bytes as the ILCE-6400 2.00 packaged file (qemu-a6400 map) |
| Powered sub-micro frames | 384 | `5effe8d44b670f71fd7b537e44276718b57f072e48a10be45e621cb73c207695` | E0678 |
| `av-cam.bin` extracted by the tool | 16,822,380 | `3029a174b393fee9b2624d27737c20bc60e71cbbb33736b2a9363b57184ee03d` | as E0678 |

## Method

1. `parse_partinf` on the updater's `partinf.conf` (30 rows; `nflasha1` starts at `0x10000`),
   `encode_sdm_header`, zero-padded to 1 MiB (the tool needs at least the first partition offset,
   `0x10000`). `parse_sdm_partitions` reads the result back as the same 30 rows.
2. `python -m tools.research.qemu_boot_inputs_17part --dump DUMP --sdm-header sdm-header.bin
   --report-dir INPUTS`: `emmc.img` (2 GiB), the kernel, initrd, `av-cam.bin`, `Backup.bin`,
   `setting.tar` and `boot-manifest.json` with the input hashes.
3. Mod Loader v2: `CI_SKIP_SYSROOT=1 bash tools/native_camera/mlv2/build_wsl.sh OUT --target ilce_6400a`
   in two `--network none` containers built on Ubuntu 24.04 (`arm-linux-gnueabi-gcc` 13.3.0): one
   with `gcc-arm-linux-gnueabi` and `binutils-arm-linux-gnueabi`, one with `libc6-dev-armel-cross`
   added. The default target was built the same way in the first container.
4. `rear_panel.py --camera-model ilce_6400a --inputs INPUTS --loader OUT --mod MenuTouchFull.mod`
   with `SUBMICRO_FRAMES`/`SUBMICRO_FRAMES_SHA`, `IDT_CAM`, `EVSEL_LATE_US=500` and
   `-icount shift=0,sleep=on`, QEMU 11.1.3 built with this repository's overlay.

## Results

| Check | Result |
| --- | --- |
| Header from the 2.00 `partinf.conf` | equal, byte for byte, to the header the runs used |
| `mlv2` build, image without `libc6-dev-armel-cross` | exit 1 at `mlv2_guard.c:26` (`dirent.h`), `ilce_6400a` and default target; `core.bin` and `shim.bin` were already written |
| `mlv2` build, image with it | exit 0; `core.bin`, `shim.bin`, `mlv2.req`, `mlv2_guard_arm` and the test mods written |
| Run 1 (16:26) | `SetContentTarget`; `MLV2_RESULT=0 changed=1`; Menu Touch Full ON, OFF, ON (LCD screenshots); 0 Oops, 0 vector exceptions, one boot |
| Runs 2 and 3 (16:54, 17:20) | `SetContentTarget`; `MLV2_RESULT=0 changed=1`; 0 Oops, 0 vector exceptions, one boot each |

The run logs and screenshots stay local: they show the dump's firmware.

## Reproduce

The header (no dump needed):

```sh
python - <<'PY'
from pathlib import Path
from tools.research.qemu_packaged_inputs import encode_sdm_header, parse_partinf
rows = parse_partinf(Path('firmware.tar_unpacked/0300_partconf/partinf.conf').read_text(encoding='latin-1'))
Path('sdm-header.bin').write_bytes(encode_sdm_header(rows).ljust(0x10000, b'\0'))
PY
```

The toolchain check (no firmware needed): in a clean Ubuntu 24.04 container with only
`gcc-arm-linux-gnueabi` and `binutils-arm-linux-gnueabi`,
`bash tools/native_camera/mlv2/build_wsl.sh /tmp/out --target ilce_6400a` fails on `dirent.h`;
after `apt-get install libc6-dev-armel-cross` it succeeds.

## Not established

- The emulated BCM4339 (`--bcm4339`) on this body: not enabled in these runs.
- Mod Loader v2 or any mod on a physical ILCE-6400A: not part of this record.
- Whether every ILCE-6400A dump uses this partition table; one dump was used.
