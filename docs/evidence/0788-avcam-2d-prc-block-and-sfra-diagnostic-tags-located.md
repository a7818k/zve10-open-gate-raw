# E0788 - `av-cam.bin` shard 2D: PRC register block, `CODEC_DIAG`, `SFR_ERR_NOTREADY` and `SFRa` located; two scanner false-positive pages recorded

- **Date:** 2026-11-28
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the public
  Sony ILCE-6400 2.00 updater, using the E0759 SQLite index and Capstone 5.0.7 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** 4 of the `UNMAPPED` shard-2D items promoted to `LOCATED` (MMIO page
  `0xf3040000`; tags `CODEC_DIAG`, `SFR_ERR_NOTREADY`, `SFRa`). Two further shard-2D MMIO
  pages (`0xf303a000`, `0xf303f000`) are shown to be scanner false positives and stay
  `UNMAPPED` with that finding in their `notes`. Nothing was decompiled; no item is
  promoted beyond `LOCATED`.
- **Deliverables:** item `state`/`notes` for six items in
  [S2D_codecs_raw_aif.json](../avcam-map/shards/S2D_codecs_raw_aif.json). The shard
  `status` and `docs/avcam-map/denominators.json` are unchanged.

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/downloads/Update_ILCE6400V200.exe` (Sony download 00016147, WinZip self-extractor) | 309,402,832 | `e890924556a64e5d4d064ee0245445a9ed94baa4ef0f10ba379fd078e6a55792` |
| `FirmwareData_ILCE6400V200.dat` (zip member of the installer) | 304,833,928 | `78a6881eddd16609758951c80d533ac82042858eac919bd94453941ba6b766f2` |
| `firmware/extracted_FirmwareData_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

The `.dat` is byte-identical to the earlier `firmware/extracted_a6400/firmware.dat`, and
`av-cam.bin` is byte-identical to the capture indexed in
[E0759](0759-avcam-phase0-index-shards-and-research-map.md). ORIL base `0x635c6000`;
every address below is a virtual address in that mapping. Note the installer differs
from the 314,230,712-byte download recorded in
[E0787](0787-avcam-2d-ratecontrol-rc-rch-rcv-located.md); the extracted image is the same.

## 2. Exact commands and observed output

`tools.research.unpack_firmware` fails on this installer. The container is a WinZip
self-extractor (PE section `_winzip_`, 45 `PK\x03\x04` records, zip central directory
readable by `zipfile`), so the DAT is deflate-compressed and the byte search for the
`UFU` magic finds nothing:

```text
$ python -m tools.research.unpack_firmware firmware/downloads/Update_ILCE6400V200.exe
[*] Searching for Sony UFU header in: Update_ILCE6400V200.exe...
ValueError: Sony UFU signature (\x89UFU\r\n\x1a\n) not found in executable.
```

Workaround, no tool changed: extract the one zip member with Python `zipfile`, then give
the `.dat` to the unmodified unpacker (it accepts non-`.exe` input directly):

```text
$ python -c "import zipfile; zipfile.ZipFile('firmware/downloads/Update_ILCE6400V200.exe').extract('Update_ILCE6400V200/FirmwareData_ILCE6400V200.dat', 'firmware/sfx_Update_ILCE6400V200')"
$ python -m tools.research.unpack_firmware firmware/sfx_Update_ILCE6400V200/Update_ILCE6400V200/FirmwareData_ILCE6400V200.dat
[+] Firmware unpacked and decrypted successfully!
$ python -m tools.research.avcam_indexer build <av-cam.bin> --out artifacts/analysis/avcam-map
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages in 51.8 s
overall maturity 0.00 % -> artifacts/analysis/avcam-map/avcam_progress.md
```

All outputs are under the git-ignored `firmware/` and `artifacts/`. Method (uncommitted
scratch helpers, described so they can be repeated):

1. `mmio_ref`, `string_tag`, `string_ref`, `call_edge` and `function` queries on the
   SQLite map for the three pages and four single-string tags of shard 2D.
2. Capstone Thumb disassembly with `ldr rX, [pc, #imm]` literals resolved inline.
3. For strings with no `string_ref` row: every `add rD, pc` (`hw & 0xff78 == 0x4478`)
   is paired with every pool word `w` where `w + site + 4 == string`, within +-4 KiB;
   a hit counts only when an `ldr rD, [pc, #imm]` of the same register loads that pool
   word before the `add`.
4. For the `0xf3040000` page: a scan of every aligned word of the image for values in
   `0xf3040000..0xf3040fff`, and a search for `movt rX, #0xf304`.

## 3. Findings

### 3.1 MMIO page `0xf3040000` (the PRC block of the QEMU model)

The index records one literal load (`0x6377964c`, address `0xf3040100`) because it
attributes a whole run of tiny functions to one candidate. The image holds **20**
pool words in the page, all in one accessor cluster: 16x `0xf3040100`
(`0x63779688..0x63779758`) and 4x `0xf3040000` (`0x637797c4..0x637797f4`). There is no
`movt #0xf304` anywhere in the image. Six accessors interleaved in the same cluster use
`0xf3041200`/`0xf3041280` (a different page, not part of this item). The 20 accessors,
each `ldr r3, [pc]; ... bx lr`:

| Accessor | Access | Wrapper(s) |
| --- | --- | --- |
| `0x63779680` | write `r0` to `+0x100` | `0x63cd5f02` (r0=1), `0x63cd5f08` (r0=0) |
| `0x6377968c` | `+0x108` bit 16 = `r0 & 1` | `0x63cd5f28` (r0=0, then writes `r1` to `+0x11c`) |
| `0x6377969c` | `+0x108` bit 0 = `r0 & 1` | `0x63cd5f42` |
| `0x637796ac` | `+0x110` bit 0 = `r0 & 1` | `0x63cd5f0e` (r0=1) |
| `0x637796bc` | read `+0x110` (whole word) | `0x63cd5f14` (returns `!= 0`) |
| `0x637796c8` | write `r0` to `+0x11c` | `0x63cd5f28` tail |
| `0x637796d4` | `+0x120` bits 23:16 = `r0 & 0xff` | `0x637798ac` (`r0 = 0xa0`) |
| `0x637796e8` | `+0x120` bits 9:0 = `r0` (10 bits) | `0x637798ac` (`r0 = [r5+4]`) |
| `0x637796f8` | read `+0x120` bits 9:0 | `0x63cd5fbc` |
| `0x63779708`, `0x63779714`, `0x63779720`, `0x6377972c`, `0x63779738`, `0x63779744`, `0x63779750` | write `r0` to `+0x124`, `+0x128`, `+0x12c`, `+0x130`, `+0x134`, `+0x138`, `+0x13c` | `0x63cd5f3c` (`+0x124`), `0x63cd5fbc` (`+0x128..+0x13c`) |
| `0x637797b8` | write `r0 & 0xf` to `+0x000` | `0x63cd60a8` (r0=4) |
| `0x637797c8` | write `r0 & 0xf` to `+0x004` | `0x63cd60a2` |
| `0x637797d8` | read `+0x004 & 0xf` | `0x63cd609e` |
| `0x637797e8` | write `r0 & 0xf` to `+0x008` | `0x63cd60ae`, `0x63cd60b4` (r0=0) |

The stop sequence the QEMU model already assumes is present in this image:
`0x637794a0` calls wrapper `0x63cd5f08` (writes 0 to `+0x100`), then loops
`bl 0x63cd5f14` (reads `+0x110`) at `0x637794ba..0x637794c6` while the result is
non-zero, then calls `0x63cd6086` (accessors of the `0xf3041xxx` page), `0x63cd60a8`
(`+0x000 = 4`), loops on `0x63cd609e` (reads `+0x004 & 0xf`) until it returns 0, and calls
`0x63cd60b4` (`+0x008 = 0`).
The only `+0x110` writer found sets bit 0 to 1 (`0x637796ac`, via `0x63cd5f0e`), which
matches the assumption recorded in [E0761](0761-qemu-f304-cpu2-wait-clear.md).

Discrepancy to flag, not resolved here: E0761 cites the PCs `0x637881D2-0x637881DE` and
`0x63788398` for the poll and the zero store. In this image `0x637881d0` is the entry of
an unrelated function (`push {r3, r4, r5, lr}; add.w r5, r0, #0x198 ...`, no PRC literal)
and `0x63788398` falls inside the `bl #0x63cd641a` at `0x63788396`. The stop sequence above is the only
`0xf3040000` code in this image, so those PCs come from a different build or capture.

### 3.2 `CODEC_DIAG` (1 string)

`[CODEC_DIAG]: %s` at `0x63e9ed15`. Two PIC sites resolve to it, each paired with an
`ldr r5, [pc]` of the same register: `0x6362f6b8` (pool `0x6362f6f8` = `0x86f659`) and
`0x6362f718` (pool `0x6362f758` = `0x86f5f9`). They sit in two printf-style wrappers
whose real entries are `0x6362f6a0` and `0x6362f700` (`push {r3}; push {r4, r5, lr}`;
the index lists them 2 bytes later). Both: call `0x63c144fa` (returns 0 for `r2 == 0`
or `r2 == 3`), format the fourth-argument format string into a 256-byte stack buffer
with `0x63abea24`, call `0x63d5acec("[CODEC_DIAG]: %s", buf)` (formats again and
forwards to `0x639d3af8` with module id `0x57`) and `0x63d5ad58` (arguments `r1 = 0x57`,
`r2 = 2`, `r3 = 6`, file `CodecDiagLog.cpp` at `0x63e9ed26`, line `0x3c` in
`0x6362f6a0` and `0x2a` in `0x6362f700`, the format and the buffer). The call-edge
table has 187 sites from 78 callers for `0x6362f6a0` and 57 sites from 40 callers for
`0x6362f700`, in `0x6362bcb4..0x636327ee`.

### 3.3 `SFR_ERR_NOTREADY` (1 string)

`[SFRA][SFR_ERR_NOTREADY] updateSaResult: context.saInfo.handle == 0x%04x` at
`0x63f6152a`. Two valid ldr/add pairs: `0x63a84b74/0x63a84b76` in `0x63a84b68` and
`0x63a88776/0x63a88778` in `0x63a88758`. Both compare a halfword handle against
`0xffff`; on a match they pass the string to `0x63c154f4` and return 8. Otherwise they
release the previous record when its handle (`+0x4` of a `0x4c`-byte record at
`this+0x248`, or `ctx+0x7b8`) is not `0xffff` (call `0x63a7d8b4`, arguments
`-1, -1`), copy `0x4c` bytes with `0x63ab8098` from the pending record (`this+0x1fc`, or
`ctx + idx*0x4c + 0x558`), store `0xffff` into the source handle (`+0x200`, or
`ctx + idx*0x4c + 0x55c`), call `0x63a8470c` / `0x63a8865c` with the byte at
`this+0x3a2` / `ctx+0x85a` and return 0. `0x63a88758` has one direct caller,
`0x63a887d2` (site `0x63a8894a`); `0x63a84b68` has no direct caller and no Thumb
pointer word in the image.

`0x63c154f4` is `push {r0-r3}; movs r0, #0; add sp, #0x10; bx lr`: it discards its
arguments and returns 0 (7018 indexed call edges from 2846 callers). The two log lines
above are therefore not emitted by this image.

### 3.4 `SFRa` (1 string)

`[SFRa] ERROR!! (err=0x%08x, file=%s, line=%d)` at `0x63f616dd`, one valid ldr/add pair
(`0x63a85492/0x63a85496`) in `0x63a85488`: arguments `(err, file, line)`; returns when
`err == 0`, otherwise tail-calls `0x63c154f4` with that string. 40 call edges from 15
callers, `0x63a81cb4` (the `[SFRA][CMD]` dispatcher of E0787) through `0x63a862ec`.

### 3.5 Not promoted: `RC_Acquire` and the two false-positive pages

`RC_Acquire` (`0x63ee51f2`): the brute-force pass finds two coincidental pool words
(`0x6373bbf4`, `0x63741628`), but the loading `ldr` uses a different register and lies
after the `add` in both cases, so neither is a reference. It stays `UNMAPPED`, as in
E0787.

`0xf303a000` and `0xf303f000` come from the literal scanner reading data and
instruction bytes as pool words:

- `0xf303a902`: the index "load" is at `0x63a7f168`, which is the pool word `0x4e7c`
  decoded as `ldr r6, [pc, #0x1f0]`. The value `0xf303a902` is the halfword pair
  `add r1, sp, #8` (`0x63a7f35c`) plus the first half of `bl #0x63d82372`
  (`0x63a7f35e`) inside `0x63a7f308`.
- `0xf303fa0c`: the index "load" is at `0x6393bd28`, which is the PIC offset
  `0x00af49ac` in the literal pool of `0x6393b408` decoded as `ldr r1, [pc, #0x2b0]`.
  The value is the instruction `lsl.w r3, ip, r3` at `0x6393bfdc`; the same bytes occur
  at `0x6393d4a4` and `0x63acc3e8` in other functions.

Neither value is loaded by real code, so neither page has an observed access. Their
state stays `UNMAPPED`; whether the 1,220-page denominator should drop false positives
is a reviewed change, not made here.

## 4. Verification

```powershell
python -m tools.research.avcam_dashboard --check --out docs/avcam-map
python -m tools.research.render_avcam_status --write
python -m unittest tests.test_avcam_status_svg -q
python -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 5. Inference and limits

- Observed: every address, offset, constant, bit-field and string above, from
  straight-line disassembly and index queries. The accessor table is complete for the 20
  pool words found; the page could still be reached by address arithmetic other than a
  literal pool word or `movt #0xf304`, which this record does not exclude.
- Inferred: that the `0xf3040000` block is the "PRC" block named in the QEMU model and
  E0761 (the name is not in the image); that `+0x110` bit 0 is a busy flag (the stop
  loop treats a non-zero read as busy; the register is not decoded); that the
  `SFR_ERR_NOTREADY` handle is a status-array handle; that `0x63a7d8b4` releases a
  record (only its arguments and the `+0x4` handle test are read).
- `LOCATED` means the strings and registers are found and attributed. No function is
  claimed as decompiled. No trace confirms any of this dynamically.

## 6. Next boundary

Decompile `0x637798ac` (the only user of `+0x120` writers) and `0x63a7d8b4`; find which
caller reaches `0x63a84b68`; trace a still capture in QEMU to see whether the PRC
accessors run in the 2.00 image and compare with the E0761 PCs; and decide a policy for
the false-positive MMIO pages.
