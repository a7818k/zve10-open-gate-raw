# Study: a WiFiSync that finds its own addresses on each body

Status: proposal, for discussion. Nothing here is implemented. It follows the camera-profiles plan
of #979 ([wifisync-multi-body-profiles.md](wifisync-multi-body-profiles.md)) and asks how far those
per-body profiles can shrink. Stages 0 and 1 of the plan below (host-side only) are being built;
every step on a camera needs a supervised session with the camera's owner.

Plans are not evidence. Everything below was read offline in firmware files: no statement here is
a measurement on a camera or in an emulator.

Question: can WiFiSync become one source that adapts itself to the body it runs on, with no
per-body profile prepared in advance, and that degrades cleanly where a function is missing?

## In short

- For the mod itself: yes on paper for the six 32-bit bodies read here, with one proof still
  missing on the ILCE-7C and ZV-E10 (their card functions were reorganised). No for the ILCE-6700
  today (64-bit, no capture function of the same kind, no Mod Loader v2).
- A mod also needs Mod Loader v2 on that body. It is missing on the ILCE-7RM3A, ZV-E10 and
  ILCE-6700; that is other contributors' work.
- The seven functions WiFiSync calls or hooks are exported by name on every 32-bit body read here,
  and their code is the same everywhere but for addresses (one exception: the card functions of
  the ILCE-7C and ZV-E10). The mod can look them up by name at ON, in the libraries already mapped
  in `im.elf`'s process, then check each one against a byte signature that holds for all bodies.
- The suspend writer can be found the same way: `/sys/power/state` appears once, in one function
  of `im.elf`, on all eight sets.
- Library fingerprints do not identify a body (an ILCE-6100 and an ILCE-6400 8.2.6.0 have the same
  files). `/version.txt` does, on all eight sets.
- The Wi-Fi power pin need not be a constant: Sony reads it from two Backup IDs on every set, and
  the mod can do the same.
- Without the capture hook, the mod can watch the card, which it already scans once a second.
  Bound: 15 % of one of four cores, about 2 s of latency instead of 1. Never measured on a camera.
- Proposed design: every address is resolved at ON from the running camera; what stays written in
  advance is keyed by code family, not by body; trust stays separate (a body never tested starts
  as a dry run). The host-side tool `tools/fw_profiles` (proposed separately) becomes the oracle
  the in-camera resolver must agree with.

## 1. Scope and method

- Read-only, offline study. No camera, no emulator.
- Sources read: WiFiSync's camera-profiles code (proposed in a separate PR), the host-side profile
  tool `tools/fw_profiles` and its coverage report (also proposed separately), the measurements of
  the [camera-profiles plan](wifisync-multi-body-profiles.md), `tools/native_camera/mlv2/`, and the
  notes on four more bodies that come with the camera-profiles follow-up PR.
- Firmware: eight sets of files. They were parsed only, inside `docker run --rm --network none`,
  mounted read-only, with pyelftools and capstone. Nothing was executed.
- Only the `/usr` and root (`/`) partitions were read: the libraries and `im.elf`, and from the same
  two partitions `/bin/busybox`, `libbackup.so`, `libul_GpioCtrl.so`, Sony's twelve `wifi-scripts`,
  six radio settings files and directory listings.
- No settings, backup, network or log partition was opened. No Backup value was read by this study.
- "Read" below means read in the files. The raw tables, disassembly listings and scripts behind the
  numbers are not in the repository: they quote firmware code. Section 8 says how to re-check the
  main facts on your own files.

The eight sets:

| Set | Body | Build | `/version.txt` | Platform |
| --- | --- | --- | --- | --- |
| `ilce6400-fw200-8257` | ILCE-6400 2.00 | 8.2.5.7 | `38111_03.2019052701` | ARM 32-bit |
| `ilce6400-fw200-8260` | ILCE-6400 2.00 | 8.2.6.0 | `38111_06.2021081003` | ARM 32-bit |
| `ilce6100-fwunknown-8260` | ILCE-6100 | 8.2.6.0 | `38115_03.2021040601` | ARM 32-bit |
| `ilce6400a-fw101-8276` | ILCE-6400A 1.01 | 8.2.7.6 | `38117_03.2026041003` | ARM 32-bit |
| `ilce7rm3a-fwunknown-8260` | ILCE-7RM3A | 8.2.6.0 | `37161_01.2021032401` | ARM 32-bit |
| `ilce7c-fw200-8260` | ILCE-7C 2.00 | 8.2.6.0 | `39119_05.2021111501` | ARM 32-bit |
| `zve10-fw202-8276` | ZV-E10 2.02 | 8.2.7.6 | `30110_05.2025031501` | ARM 32-bit |
| `ilce6700-fw200-14010` | ILCE-6700 2.00 | 14.0.1.0 | `32001_06.2025052401` | AArch64 |

Seven bodies, eight sets: the ILCE-6400 has two builds. The menu version of the ILCE-6100 and
ILCE-7RM3A sets is not in the files read.

## 2. Runtime self-resolution

### 2.1 The capture function, by name, on every set

`MprMonCtrl::ConPutWriteStill`, exported by `libmpr.so` as
`_ZNK10MprMonCtrl16ConPutWriteStillEPN5MprIf13Cb_WriteStillE`.

| Set | Exported by name | Offset | Size | First 12 bytes = the hook's | Instruction at +0x0C | Word at +0x10C | Same code as 8.2.5.7 | Direct callers |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ILCE-6400 8.2.5.7 | yes | `+0x8791A4` | 304 | yes | `mov r8, r5` | `R_ARM_RELATIVE`, "CbWriteStill ... errCd : " | reference | 1 |
| ILCE-6400 8.2.6.0 | yes | `+0x869D24` | 304 | yes | `mov r8, r5` | same | yes | 1 |
| ILCE-6100 8.2.6.0 | yes | `+0x869D24` | 304 | yes | `mov r8, r5` | same | yes | 1 |
| ILCE-6400A 8.2.7.6 | yes | `+0x869F18` | 304 | yes | `mov r8, r5` | same | yes | 1 |
| ILCE-7RM3A 8.2.6.0 | yes | `+0x84AA04` | 304 | yes | `mov r8, r5` | same | yes | 1 |
| ILCE-7C 8.2.6.0 | yes | `+0x89D4B4` | 304 | yes | `mov r8, r5` | same | yes | 1 |
| ZV-E10 8.2.7.6 | yes | `+0x89D740` | 304 | yes | `mov r8, r5` | same | yes | 1 |
| ILCE-6700 14.0.1.0 | **no** | | | | | | | |

- "Same code" means the same listing (107 lines: instructions and literal slots) once branch
  targets leaving the function and literal values are masked.
- Every offset is 4-aligned, which the 12-byte jump needs.
- The function is a global `STT_FUNC` symbol with the Thumb bit, exactly once in `.dynsym`.
- The 12 hooked bytes occur exactly once in the executable part of each `libmpr.so`.
- On every set the function reads the same eight strings, and the same nine words of it (`+0x10C`
  to `+0x12C`) carry `R_ARM_RELATIVE`: `libmpr.so` has `DT_TEXTREL`, so the dynamic linker rewrites
  those words at load.
- On every set exactly one `bl` in `libmpr.so` reaches the function; no PLT entry and no data word
  names it. The wiring is the same.
- Only the ILCE-6400A site crosses a 32-byte cache line (at `+8`), one reason the camera-profiles PR
  writes the hook in three word steps.
- The ILCE-6700 `libmpr.so` (3.2 MB, 3,538 names) has no `MprMonCtrl` class, no `ConPut*` name and
  no "CbWriteStill" string. It exports `MprIf::WriteStill`, `FlushWriteStill`, `PauseWriteStill`,
  `RestartWriteStill` and `MakeWriteStillImage`: the request side, not the "written" callback.

### 2.2 The six Fsys functions, by name, on every set

`Fsys_Open`, `Fsys_Read`, `Fsys_Close`, `Fsys_Stat`, `Fsys_FindFirst`, `Fsys_FindNext`: plain C
names, global `STT_FUNC`, each exactly once, in `libInfraFsys.so` of **all eight** sets.

| Set | Sizes (Open, Read, Close, Stat, FindFirst, FindNext) | Same code as 8.2.5.7 | Start bytes the mod checks today | Family |
| --- | --- | --- | --- | --- |
| ILCE-6400 8.2.5.7 | 2192, 552, 512, 448, 444, 356 | reference | match | A |
| ILCE-6400 8.2.6.0 | same | six of six | match | A |
| ILCE-6100 8.2.6.0 | same | six of six | match | A |
| ILCE-6400A 8.2.7.6 | same | six of six | match | A |
| ILCE-7RM3A 8.2.6.0 | same | six of six | match | A |
| ILCE-7C 8.2.6.0 | 256, 540, 200, 480, 492, 360 | none of six | differ at Open, Close, FindNext | B |
| ZV-E10 8.2.7.6 | same as the 7C | none of six | differ at Open, Close, FindNext | B |
| ILCE-6700 14.0.1.0 | 468, 820, 420, 384, 404, 400 (AArch64) | other platform | not applicable | C |

- The ILCE-6400 8.2.6.0, the ILCE-6100 and the ILCE-7RM3A have the **same file** (SHA-256
  `0cc7cd1f...`).
- Family B (ILCE-7C and ZV-E10, the same code as each other) is a newer generation of the library:
  73 `Fsys_*` names instead of 72, with new `Fsys_WriteFile`, `Fsys_FTruncate` and
  `Fsys_SuspendAsyncRequests`.

What changed in family B, read in the listings:

- `Fsys_Read`, `Fsys_Stat`, `Fsys_FindFirst`, `Fsys_FindNext`: the same calls in the same order, by
  name, and the same constants as family A. The differences are offsets inside Sony's own per-drive
  structure and, in `Fsys_Stat` and `Fsys_FindFirst`, a larger working area on the stack (0x420
  bytes instead of 0x58).
- `Fsys_Open` and `Fsys_Close` are thin wrappers now; the body moved to a local function.
  `Fsys_Open` still takes `(path, &handle, flags)` in `r0`, `r1`, `r2`, clears `*handle`, and turns
  flags without an access bit into read access.
- `Fsys_Stat` clears the caller's result on 32 bytes in both families, and `PrFILE_fstat`, which
  fills it, differs only in offsets of Sony's own structure. The mod's 32-byte buffer and its two
  fields (size at 0, time at 0x18) fit both.
- `Fsys_FindFirst` clears the caller's find buffer on 0x828 bytes in both families. The mod's buffer
  is 2,112 bytes: it fits both.
- The function that fills the entry the caller reads has 76 instructions in both families and
  differs in two. The first word of the find buffer, which is all the mod reads of it, is a pointer
  to one of two name fields of that buffer in both families: a 13-byte field at `+0x4A2` (the size of
  an 8.3 name) and a longer one at `+0x4AF`.
- Family A points to the 13-byte field when it is not empty, else to the long one. Family B does the
  reverse: the long one when it is not empty, else the 13-byte one.
- So the caller-side contract looks unchanged, with one open point: **how family B spells a DCF
  name in its long field**. If it is the same twelve characters, nothing changes. If it were another
  encoding, the mod would find no photo (it parses the name as text): a failure to list, not a
  crash.
- This is static evidence. The four-bodies notes stop on the same functions for the same reason;
  this reading narrows the doubt to that one point but does not replace a read-only listing on a
  real ILCE-7C or ZV-E10.

ILCE-6700 (family C): the same six names with the same trace codes and error values, but another
contract in sizes: `Fsys_Stat` still clears 32 bytes, `Fsys_FindFirst` clears 0xC28 bytes (3,112,
more than the mod's buffer), and pointers are 8 bytes.

### 2.3 Can the mod find them itself at ON

Yes, from what is already mapped in `im.elf`'s process, with reads only.

- All eight `libmpr.so` and `libInfraFsys.so` have `DT_GNU_HASH` and no `DT_HASH`.
- `.dynsym`, `.dynstr` and `.gnu.hash` sit in the first `PT_LOAD` (read and execute) of every
  library: they are in memory at the library's base, which the mod already finds in
  `/proc/self/maps` (`find_lib_base()`).
- A host-side re-implementation of the GNU hash lookup, with the steps a mod would run (program
  headers, `PT_DYNAMIC`, bloom word, bucket, chain), was run on the eight sets: the seven names are
  found in 1 to 3 chain steps and give the same value and size as pyelftools. On the ILCE-6700
  `ConPutWriteStill` is rejected at the bloom filter.
- Cost at ON: seven lookups and a few hashes over 300 to 2,200 bytes. Negligible beside the two
  4 KiB file reads the mod does today.
- No file read is needed. Reading the `.so` files instead is possible but slower, and it adds
  nothing the mapped image does not have.
- One point to settle before any camera: the dynamic linker may rewrite the `d_ptr` values of
  `.dynamic` to absolute addresses in memory. The resolver must accept both forms (inside the
  mapping as it is, or after adding the base). An emulator run shows which one Sony's loader leaves.
- The seven 32-bit sets carry the same C library and dynamic linker version (`libc-2.11.2.so`,
  `ld-2.11.2.so`); the ILCE-6700 has 2.25. What is settled for one 32-bit set on this point holds
  for the seven.

### 2.4 Is one generic trampoline safe

Yes for the seven 32-bit sets, as far as the files show.

- The 12 replaced bytes are identical: `push.w {r4-r8, lr}; mov r5, r1; add r7, sp, #0;
  mov r4, r0; ldr r1, [pc, #0x100]`.
- The one position-dependent instruction, `ldr r1, [pc, #0x100]`, reads the word at `+0x10C` on
  every set, and that word is relocated on every set. A trampoline that loads **through the
  address** `site + 0x10C` at call time reads what the original reads (the camera-profiles PR's
  trampolines already do this).
- The resume point is `site + 0x0C` (`mov r8, r5`) on every set.
- So the per-profile trampolines and their `RLC1` words can become one trampoline with two words
  the mod computes at ON (`site + 0x10C` and `site + 0x0C | 1`), kept in its own state.
- With no library address left in the package, the `.mod` needs no relocation table and no
  reference layout: as far as the package format goes, the same file loads under any Mod Loader v2
  build.
- The camera-profiles PR's caveat on pressing ON or OFF while a still is being written is
  independent of this and stays.

### 2.5 What makes a wrong match impossible in practice

For the capture hook, all of these, in this order, each one refusing the hook without writing:

1. The library is the mapping named exactly `/usr/lib/libmpr.so` at file offset 0, with an ARM
   `ET_DYN` header.
2. The symbol is found by its exact mangled name, is a defined global `STT_FUNC`, has size 304, the
   Thumb bit, and a 4-aligned address inside a readable and executable mapping of that file.
3. A body-independent **masked signature** of the whole function matches: 185 of its 304 bytes are
   equal on all seven sets and not relocated (bytes 0 to 13 among them, so the 12 hooked bytes and
   `mov r8, r5`). That signature matches exactly one place in each of the seven libraries, in the
   files and in the image as the dynamic linker would leave it.
4. The relocated word at `+0x10C` points inside `libmpr.so` at a string that starts with
   `CbWriteStill`.
5. As today: the 12 bytes are the original ones or the mod's own jump; the write is read back.

- A wrong address would have to be another function exported under the same name, of the same
  size, with the same 185 bytes and the same log string.
- A firmware where Sony changed the function fails step 2 or 3: no hook, card watcher instead
  (section 4.1). The resolver can decline; it cannot invent an address.

For Fsys: exact name, defined global `STT_FUNC`, then the six functions must all match the masked
signatures of **one** known family.

| Function | Family A: bytes fixed on its five sets | Family B: bytes fixed on its two sets |
| --- | --- | --- |
| `Fsys_Open` | 2,099 of 2,192 | 234 of 256 |
| `Fsys_Read` | 525 of 552 | 507 of 540 |
| `Fsys_Close` | 485 of 512 | 176 of 200 |
| `Fsys_Stat` | 425 of 448 | 456 of 480 |
| `Fsys_FindFirst` | 418 of 444 | 463 of 492 |
| `Fsys_FindNext` | 332 of 356 | 329 of 360 |

- Each signature matches exactly one place in its own libraries and none in the other family's.
- `libInfraFsys.so` has no `DT_TEXTREL`: its code in memory is the file's.
- An unknown family refuses ON: without the card nothing works, and calling six functions of
  unknown contract is the one thing never to do.
- These signatures are keyed by **code family**, not by body. Today one signature covers the
  capture function on seven sets, and two families cover Fsys on seven sets.
- Family B's signatures can be written today; they must stay disabled until one real ILCE-7C or
  ZV-E10 has listed and read a card.
- Like the identity checks the mod has today, the signatures would be stored as masks and hashes,
  not as firmware bytes, and regenerated by a tool in the repository.

### 2.6 In the camera or on the host: both weighed

The portability study behind the [camera-profiles plan](wifisync-multi-body-profiles.md) recommended
a host-side tool rather than code that searches in the camera. Its reasons, and what this study adds:

| | Resolver in the mod, at ON | Host-side tool, values shipped in the package (camera profiles) |
| --- | --- | --- |
| Needs the firmware files of a body in advance | no | yes (a dump or an updater, then a rebuild and a release) |
| A new build of a known code family | works unchanged | refused until a profile is added |
| Where an address comes from | the running library's own symbol table | a table row chosen by a fingerprint |
| Mistaking one body for another | not possible for addresses (nothing is keyed by body) | happened on paper: an ILCE-6100 taken for an ILCE-6400, fixed by the body identity check |
| Bytes checked before use | whole function, masked (185 to 2,099 bytes) | 12 bytes at the hook, 6 or 8 at each Fsys entry |
| Code that runs in `im.elf` on the menu thread | more: an ELF reader of about 200 to 300 lines | less: a table lookup |
| A bug in that code | a fault in `im.elf`: camera restart, RAM only | same class, smaller surface |
| Hook points without a name | cannot be done this way | handled: patterns, a person decides the doubtful ones |
| Human in the loop | only to validate a body | for every body and build |
| Tooling to maintain | resolver and its tests | generator, JSON profiles, header, packer checks |

- The earlier recommendation was right for the 39 hook points taken together: 8 of them (21 %) need
  a human choice, and the menu mods hook unnamed code.
- WiFiSync's own points are the easy subset. The `tools/fw_profiles` coverage report finds its seven
  sites automatically on the five family-A sets. Nothing in WiFiSync needs a pattern search or a
  choice.
- The real cost of the in-camera resolver is the reader itself: every pointer it follows must first
  be checked against the mapping bounds from `/proc/self/maps`, so that no malformed table can make
  it read outside mapped memory. That is testable to exhaustion on the host: the eight file sets,
  random corruptions, Unicorn at several bases.
- The proposal is a hybrid: **the mod resolves, the host tool is the oracle.** In the test suite the
  resolver, compiled for the host, must return on every available set exactly the addresses
  `tools/fw_profiles` finds. Two independent methods, one result, before any camera.
- Then a shadow period on a real camera (stage 3 of section 6.2): the resolver runs and logs, the
  profile still decides, and a disagreement refuses ON.
- For the menu mods (Menu Touch, the loader's own hooks, the tab icon) nothing changes: host-side
  tool.

## 3. Body identity

### 3.1 Library fingerprints are not a body identity

Size and SHA-256 prefix of the files the mod depends on:

| File | 6400 8.2.5.7 | 6400 8.2.6.0 | 6100 8.2.6.0 | 6400A | 7RM3A | 7C | ZV-E10 | 6700 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `im.elf` | `866729eb` | `ab7eed01` | `ab7eed01` | `de26c4b2` | `ab7eed01` | `fca372d4` | `3fd399b6` | `5171f576` |
| `libInfraFsys.so` | `75f24fd0` | `0cc7cd1f` | `0cc7cd1f` | `31cedd4f` | `0cc7cd1f` | `cd5da9bd` | `90c6a1bf` | `f17a8eb0` |
| `libmpr.so` (SHA-256) | `40a86215` | `bb31351c` | `2a6ed00d` | `dfca4696` | `4a291b85` | `b4c0f0e8` | `68f426bf` | `95756ae2` |
| `libmpr.so` size and FNV-1a of the first 4 KiB (what the mod looks at) | 12740352, `7a4ed0d1` | 12665872, `409f7b77` | 12665872, `409f7b77` | 12666664, `b8343b5e` | 12454172, `241aa4c5` | 13019972, `d5149785` | 13021036, `9469908d` | 3180832, `1ae2a8d0` |
| `libWlanResource.so` | `1892e768` | `8f7e4051` | `8f7e4051` | `e3915d60` | `8f7e4051` | `5b380cfa` | `41629f47` | `3c4341aa` |
| `libbackup.so` | `ab3ad7b4` | `42729ac1` | `42729ac1` | `b6420f8f` | `42729ac1` | `42729ac1` | `b6420f8f` | `6a3c5f60` |
| `/bin/busybox` | `c8aff800` | `e68d416a` | `e68d416a` | `a10bf06b` | `e68d416a` | `193c63fe` | `a10bf06b` | `c3297a70` |
| `bcmdhd.ko` | `6ba8c852` | `67222591` | `67222591` | `0b1fbe10` | `8b8728ef` | `1f753f06` | `bb3522ab` | `b5b455ed` |
| `/version.txt` | `38111_03...` | `38111_06...` | `38115_03...` | `38117_03...` | `37161_01...` | `39119_05...` | `30110_05...` | `32001_06...` |

- The ILCE-6100 8.2.6.0 has the same `im.elf`, `libInfraFsys.so`, `libWlanResource.so`,
  `libbackup.so`, BusyBox and `bcmdhd.ko` as the ILCE-6400 8.2.6.0, and a `libmpr.so` of the same
  size with the same first 4 KiB. Its `libmpr.so` does differ as a whole file. This is the case the
  camera-profiles PR closes with its body identity check.
- The ILCE-7RM3A shares `im.elf`, `libInfraFsys.so`, `libWlanResource.so`, `libbackup.so` and
  BusyBox with those two; its `libmpr.so` differs in size, so a fingerprint pick does not confuse it.
- None of the files read names the body: a search for `ILCE-`, `ZV-E` and `DSC-` names finds only
  an unrelated `DSC-HX30V`.

### 3.2 Read-only runtime signals

| Signal | What it gives | Distinct on the eight sets | How it was checked |
| --- | --- | --- | --- |
| `/version.txt` (root file system, 19 bytes, mode 0644) | `<body code>_<revision>.<build date and number>` | yes, all eight | read in the eight root partitions |
| First field of it | `38111` on both ILCE-6400 builds, `38115`, `38117`, `37161`, `39119`, `30110`, `32001` | one code per body | same |
| `/proc/version` | kernel banner: CE Linux build and build date | ILCE-6100 and ILCE-6400 8.2.6.0 differ, per [E0707](../evidence/0707-firmware-dump-sets-a6100-a6400.md) | not here: the kernel partition is outside what this study reads |
| `Sony CE Linux x.y.z.w` | the build | not a body identity (three bodies on 8.2.6.0) | `.comment` of the libraries |
| Library size and 4 KiB hash | a build fingerprint | no (section 3.1) | read |
| Whole-file SHA-256 of `libmpr.so` | distinct on all eight | yes, but a 12.7 MB read at ON | read |
| A model name through Sony's Backup library | the name the camera shows | not looked at: no Backup value was read | |

- Recommended identity: the whole 19 bytes of `/version.txt`, plus the full first line of
  `/proc/version` (the mod keeps only its first 23 characters today, which stops before anything
  distinctive).
- Both are plain reads, with the raw system calls the mod already uses.
- To confirm on a camera, once, by a harmless read: that the running system shows the root
  partition's `version.txt` at `/version.txt`. [E0707](../evidence/0707-firmware-dump-sets-a6100-a6400.md)
  records it as `nflasha7:/version.txt`; it has not been read on a running body yet.
- Caveat on names: only `38111` is tied to a model by a Sony updater (FDAT model `0x81030011`). The
  other codes are tied to a body by how each set was labelled, not by anything in its files (for
  `38115`, E0707 relies on [E9101](../evidence/9101-a6100-picture-profile-gate.md) the same way). A
  display table of names is harmless data; no address and no pin may depend on it.

### 3.3 Where identity still matters in a self-resolving mod

- **Not for addresses.** They come from the running process.
- **Not for the Wi-Fi power pin**, if it is read as Sony reads it (section 4.3). Today the pin is the
  constant (9, 18) for whatever body matches a profile: that is where an ILCE-6100 taken for an
  ILCE-6400 would matter. The four-bodies notes record (9, 18) for the ILCE-6100 and ILCE-7RM3A, so
  the constant happens to be right for four bodies; nothing says so for the ILCE-7C, the ZV-E10 or
  the ILCE-6700.
- **For trust.** Universal code does not make a body validated. The mod should know which
  `(body code, build)` pairs have been through a supervised session, report the others as untested,
  and start on them only with the owner's explicit setting (section 6.1).
- **For the phone.** `/status` must carry the real identity. The camera-profiles PR now mixes the
  body code into `camera_id` on bodies other than the ILCE-6400, because the ILCE-6400 8.2.6.0, the
  ILCE-6100 and the ILCE-7RM3A would otherwise report the same number.

## 4. Fallbacks

### 4.1 Without the capture hook: a card watcher

What the core does, hook or not, in the WiFiSync series still under review (`wifisync_core.c`,
`wifisync_mod.c` at the top of that series; the constants below are not on this branch yet):

- The worker runs its card scan once a second. One scan works 150 ms at most (`WS_SCAN_SLICE_MS`).
- At every scan it looks up the first stem after the last known photo, as `.ARW` then `.JPG`.
- It looks up the whole window (8 stems) after a capture the hook reported, **or every 5 s as a
  net** (`WS_WINDOW_NET_MS`). The net was written for a missed capture: it is already half of a
  watcher.
- Steady state with nothing new: about 4 lookups a second (that series' README).

What the hook adds, and so what a mode without it loses unless replaced:

| The hook gives | Without it today | Replacement in a watcher mode |
| --- | --- | --- |
| A 300 ms quiet window after each shot, so a file being written is not probed | none: a file is queued `ready` at first sight if it is big enough and opens | queue a file only when its size is the same at two scans |
| An immediate whole-window pass | the 5 s net | keep 5 s, or 2 s at twice the lookups |
| The look behind the mark for 10 s (numbering reset, card put back) | never runs | run it every 30 s |
| Rediscovery of the DCF folder | never runs: a new folder is not followed | list `A:/DCIM/*` (a few names) every 30 s; list the folder only when a new name appears |
| AP kept active 5 s after a shot | the queue keeps it active once the file is queued | nothing to add |
| The phone's long poll wakes at the shot | it wakes when the file is queued | nothing to add |

Cost, from the code's constants and that series' host-shim figures. None of it is measured on a
camera.

- CPU: bounded at 150 ms a second, 15 % of one of four cores, whatever a lookup costs. With the
  shim's 2, 10 and 30 ms per missing-name lookup and a 3,000-photo folder, the worker was busy 1 %,
  5 % and 14 % of the time. Steady state at 4 to 5 lookups a second is 1 % to 15 % of one core over
  that range. The two periodic checks add one short listing every 30 s.
- Latency: the next shot is found at the next scan in both modes, so within about 1 s. The size rule
  adds one scan: about 2 s without the hook, about 1 s to 1.3 s with it. A shot whose number jumps
  ahead by 2 to 8 waits for the net: up to 5 s.
- Battery: unknown. The access point radio is on in both modes and is the main consumer; the watcher
  adds the CPU above. It has to be measured: percent per hour, hook and watcher, same card, same
  phone.
- What a lookup costs on the camera is the missing number. The first camera run of a watcher mode
  gives it.

Risk specific to the watcher: probing and reading the card while the camera writes a burst, with no
quiet window. The scan's bound and its pauses every 50 ms stay; the size rule keeps half-written
files out. Whether Sony's Fsys lets a file be opened for reading while it is being written is not
known.

### 4.2 Without the suspend hook

- The mode without the hook exists (WiFiSync's suspend-protection PR): a sleep is detected at wake
  (clocks, kernel log), the chip is treated as dead, the daemons are killed by pid file, no command
  touches the chip, and Wi-Fi stays off until the camera restarts. A test build without probe or
  hook came through real sleeps on one ILCE-6400 8.2.5.7; no build of this mode has run on a camera.
- It is safe and it is poor: one sleep ends the session.

Can the writer be found generically? Yes, on all eight sets:

| Set | `im.elf` | Copies of `/sys/power/state` | String at | Literal words naming it | Function | Its calls, in order | Callers | GOT word of `open` | GOT word of `close` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ILCE-6400 8.2.5.7 | `866729eb` | 1 | `0xBF5E` | 1 (`0x9428`) | `0x93D8` | `open`, logging, `write`, `close` | 1 (`0x9C60`) | `0x14C20` | `0x14CAC` |
| ILCE-6400 8.2.6.0 | `ab7eed01` | 1 | `0xBF5E` | 1 (`0x9428`) | `0x93D8` | same | 1 (`0x9C60`) | `0x14C20` | `0x14CAC` |
| ILCE-6100 8.2.6.0 | `ab7eed01` | 1 | `0xBF5E` | 1 (`0x9428`) | `0x93D8` | same | 1 (`0x9C60`) | `0x14C20` | `0x14CAC` |
| ILCE-6400A | `de26c4b2` | 1 | `0xC22E` | 1 (`0x9598`) | `0x9548` | same | 1 (`0x9E94`) | `0x151E8` | `0x151D0` |
| ILCE-7RM3A | `ab7eed01` | 1 | `0xBF5E` | 1 (`0x9428`) | `0x93D8` | same | 1 (`0x9C60`) | `0x14C20` | `0x14CAC` |
| ILCE-7C | `fca372d4` | 1 | `0xC116` | 1 (`0x951C`) | `0x94CC` | same | 1 (`0x9E18`) | `0x15160` | `0x151EC` |
| ZV-E10 | `3fd399b6` | 1 | `0xC246` | 1 (`0x9598`) | `0x9548` | same | 1 (`0x9E82`) | `0x151E8` | `0x151D0` |
| ILCE-6700 | `5171f576` | 1 | `0x407624` | (built by `adrp` and `add`, 1 place) | inside a larger function at `0x40481C` | `open`, `write`, `close` among others | | `0x419070` | `0x4191F0` |

- On the seven 32-bit sets the function does the same thing in the same shape: it loads the
  string's address into `r0`, calls `open@plt` with flags `0x1001`, writes 3 or 4 bytes, and calls
  `close@plt`.
- The values the hook-profile tool gives for the three existing profiles are found again here by an
  independent method.
- Three bodies share one `im.elf` (ILCE-6400 8.2.6.0, ILCE-6100, ILCE-7RM3A): one validation covers
  the three for this hook.

A generic way that needs no profile and no pattern:

1. `im.elf` is not relocated (`ET_EXEC`). Its `.rel.plt`, `.dynsym` and `.dynstr` are in memory. The
   GOT words of `open` and `close` are the `R_ARM_JUMP_SLOT` entries whose symbol is named `open`
   and `close`.
2. The string is found by scanning `im.elf`'s read-only image (a few tens of KB) for the 17 bytes:
   exactly one copy is required.
3. Exactly one aligned word of the image may hold that address (one user).
4. `write` must be imported too, and each of the two GOT words must hold either the lazy-binding
   stub or an address inside libc's mapping.
5. The hook itself stays as it is: it acts only when `open` is called with **that pointer**.

- Any check failing means the existing mode without the hook, with a log line that says why.
- No 32-bit `im.elf` has `PT_GNU_RELRO`, and binding is lazy: the GOT words are writable, as the mod
  already assumes. On the ILCE-6700 a RELRO segment exists but the word of `open` is outside it.
- This is simpler than the capture hook: no code is patched and no signature is needed, because the
  hook's trigger is a pointer comparison.

### 4.3 Wi-Fi: is the same `ap.sh` workable everywhere

Commands:

| | 6400 8.2.5.7 | 6400 8.2.6.0, 6100, 7RM3A | 7C | 6400A, ZV-E10 | 6700 |
| --- | --- | --- | --- | --- | --- |
| BusyBox | 1.13.4, 90 applets | 1.29.3, 192 applets, one same binary | 1.29.3, 192, rebuilt | 1.34.1, 200, one same binary | 1.34.1, 122, AArch64 |
| `grep`, `cat`, `sleep`, `usleep`, `rm`, `mv`, `chmod` in `/bin` | yes | yes | yes | yes | yes |
| `insmod`, `rmmod`, `ifconfig` in `/sbin` | yes | yes | yes | yes | yes |
| ash built-ins `echo`, `read`, `kill`, `type`, `test`, `[` and arithmetic | yes | yes | yes | yes | yes |
| `tee`, `printf` applet | no | no | no | no | no |
| `wl`, `wpa_supplicant` in `/usr/bin` | yes | yes | yes | yes | yes |
| `wpa_cli` | yes | yes | **no** | **no** | yes |
| ISC `dhcpd` in `/usr/sbin`, with `-cf`, `-lf`, `-pf` | yes | yes | yes | yes | yes |

- Every external command and every built-in the script uses exists on all eight sets, except
  `wpa_cli` on the ILCE-6400A, the ILCE-7C and the ZV-E10 (for the ILCE-6400 and ILCE-6400A, see
  also [E2763](../evidence/2763-busybox-shell-and-wifi-tools-per-body-and-wl-reg-on.md)). The
  script already has a path without it; that path has not run on hardware.
- Earlier versions of the script ran only on one ILCE-6400 8.2.5.7 (BusyBox 1.13.4). On the other
  sets this is presence, not behaviour.

Modules, firmware, radio files:

| | Seven 32-bit sets | ILCE-6700 |
| --- | --- | --- |
| `wlanIrq.ko`, `mmc_core.ko`, `mmcioWrapper.ko`, `bcmdhd.ko` in `/usr/kmod` | yes | yes |
| `compat.ko`, `cfg80211.ko` | yes | **no file** (kernel 4.9: built in, presumably) |
| Kernel the modules are built for | `3.0.27_nl-rt106+`, ARMv7, all seven | `4.9.337-scel+`, aarch64 |
| `bcmdhd` | 1.141.67 (r489825), all seven | 1.141.67.31 (r729636) |
| `bcmdhd` parameters `firmware_path`, `nvram_path`, `op_mode` | yes | yes |
| `/usr/wlan/bcm/bcm4339.bin` | yes: 6.37.39.81 on 8.2.5.7, 6.37.39.113 on the six others | yes: 6.37.39.137 |
| Sony's twelve `wifi-scripts` | identical on all seven | identical |

- On the ILCE-6700 the script would stop at `ins_if compat ... || return 1`: a module whose file does
  not exist must be skipped, not required.

The radio settings file:

- The script's default, `high/bcm4339_H_14.txt`, exists on five sets: both ILCE-6400 builds, the
  ILCE-6100, the ILCE-6400A and the ILCE-7RM3A.
- The ILCE-7C, the ZV-E10 and the ILCE-6700 have another layout: three folders
  `2_4GHz_{high,low}_5GHz_{high,low}` with 27 or 30 files.
- On those three, `2_4GHz_high_5GHz_high/bcm4339_H_H_14.txt` has the same 91 settings as the
  ILCE-6400's `high/bcm4339_H_14.txt` (country `XR`, revision 88, same board) plus one more key,
  `ed_thresh5g`.
- So the script can try the two names in turn. No per-body value is needed for the default.
- The file Sony itself would load depends on unit settings (Backup `0xA50006` and others,
  [E0407](../evidence/0407-bcm4339-insmod-args-and-zve10-diff.md)). The mod's default is a design
  choice (high power, index 14), not the unit's own. Whether to follow the unit instead is a decision
  for the maintainers, not a porting question.
- The `nvram=`, `country=` and `allow_2g=` keys of the card's `wifisync.cfg` did not reach the script;
  the camera-profiles PR passes them on, which the override above relies on.

The power pin (WL_REG_ON):

- Sony's `initializePort_bcm4339`, `setPortToStartWlan_bcm4339` and `setPortToStopWlan_bcm4339` exist
  by name in `libWlanResource.so` of all eight sets. On all eight they call
  `Backup_read_4Byte(0x00F905ED)` and `Backup_read_4Byte(0x00F905EE)`, then
  `ioctl(fd, 0xC0104702, ...)` on `/dev/gpio`. On the ILCE-6700 the same two IDs and the same ioctl
  number are built in AArch64 code.
- `Backup_read_4Byte` is exported by `libbackup.so` on all eight, and `libbackup.so` and
  `libWlanResource.so` are mapped in `im.elf`'s process (reference layout of the ILCE-6400).
- So the generic source of the pin is the one Sony uses: resolve `Backup_read_4Byte` by name, read
  the two IDs of **this camera**, and refuse if either is `0xFF`, as Sony does. The mod's ioctl
  stays the tested one; only its two numbers stop being constants.
- This reads two hardware-description values. It reads nothing personal.
- Not known: whether calling `Backup_read_4Byte` from the menu thread can block (the library talks to
  a service by messages). A camera test, first in shadow against the known (9, 18).
- Fallback if it cannot be called: a `wl_reg_on=` line in `wifisync.cfg`, set once by the owner. That
  is per unit, not per body.

## 5. ILCE-6700

AArch64, Sony CE Linux 14.0.1.0, kernel 4.9.337, chip CXD90057 by the file names in its set.

| Dependency | In its files | What a port needs |
| --- | --- | --- |
| 1. Capture signal | **absent**: no `MprMonCtrl`, no `ConPutWriteStill`, no "CbWriteStill" string | a new hook point would be new research on a body nobody here has; the card watcher avoids it |
| 2. Six Fsys functions | **present by name**, 94 `Fsys_*` names; another contract: find buffer 0xC28 bytes, 8-byte pointers | the buffer layouts read again, then a third family signature |
| 3. Suspend writer | **present** in `im.elf`: one string, `open`, `write`, `close` through the PLT, GOT words by name, writable | the same generic method, with `R_AARCH64_JUMP_SLOT` |
| 4. Wi-Fi stack | **present**: BCM4339 again (`bcm4339.bin`, `bcmdhd.ko`), `wl`, `wpa_supplicant`, `wpa_cli`, `dhcpd`, the same pin IDs and ioctl, the same twelve Sony scripts | script: skip the two absent modules, the other radio file name |
| 5. Mod Loader v2 | **none**. `viewUnified2.so`, the library the loader's menu hooks live in, is not in its `/usr/lib` | a loader for another UI stack and another processor: other contributors' work |

What a 64-bit build of the mod would require:

- An AArch64 toolchain target and a second package format or flag in the loader.
- Other system call numbers and conventions: the mod calls ARM EABI numbers directly (`open` 5,
  `mmap2` 192, `clone` 120); AArch64 has `openat`, `mmap` and `clone` with other numbers and no
  `open`.
- The pointer-sized parts of the mod's state and of the Fsys buffers.
- No Thumb trampoline at all if the watcher is used.
- The cache-flush and code-write path only if a hook is added later.

- With the card watcher, the mod-side list for the ILCE-6700 shrinks to Fsys (by name), the suspend
  GOT hook (by name), the pin (by name) and the script: every item has a name.
- It still cannot run: there is nothing to load it, and nobody in this project has an ILCE-6700 on
  the bench.
- Verdict: not covered. Worth designing the universal mod so that nothing in it assumes 32 bits
  where it does not have to; not worth building a 64-bit package before a loader exists.

## 6. Recommendation

### 6.1 The design

**Resolved at ON, from the running camera (no per-body data):**

| What | How | If it fails |
| --- | --- | --- |
| Library bases | `/proc/self/maps`, as today | ON refused |
| Six Fsys entries | GNU hash lookup by name in the mapped `libInfraFsys.so`, then one family's six masked signatures | ON refused, names and sizes logged |
| `ConPutWriteStill` | lookup by name in the mapped `libmpr.so`, the five checks of section 2.5, one generic trampoline | no hook: watcher mode, ON goes on |
| Suspend writer | GOT words of `open` and `close` by name in `im.elf`, the unique string, the checks of section 4.2 | the existing mode without the hook |
| Wi-Fi power pin | `Backup_read_4Byte` by name, the two IDs Sony reads | `wl_reg_on=` from the card's config, else ON refused |
| Radio settings file | first existing of the two known names, or `nvram=` | ON refused with a clear line |
| Optional modules | load a module only if its file exists | |
| Identity | `/version.txt`, `/proc/version` | reported as unknown; never used for an address |

**Stays written in advance, but keyed by code family, never by body:**

- The masked signatures: one for `ConPutWriteStill`, one set of six per Fsys family (A today, B once
  proven).
- The contract of each Fsys family (buffer sizes, field offsets): one today.
- The list of validated `(body code, build)` pairs, and a display table of names.

**Degrades, each with its own log line and `/status` field:**

- No capture hook: card watcher.
- No suspend writer: a sleep ends the Wi-Fi session until restart.
- No `wpa_cli`: the access point is confirmed from the log and the interface state.
- Unknown Fsys family, no pin, no radio file: ON refused, nothing written.

**Trust is separate from code.** For a `(body code, build)` not in the validated list:

- Default: a dry run. Resolve, verify, log everything, write nothing, refuse ON. The log is what the
  owner sends back.
- With `allow_untested=1` in the card's config: watcher mode only, no code patch, no GOT write; the
  pin and the access point still act.
- Hooks only after a supervised session has added the pair to the list.
- This replaces "no profile, ON refused": the mod can say what it found on a body nobody prepared,
  and the first step on a new body costs nothing.

What this would remove: `camera_profiles/*.json`, the header generator, the per-profile trampolines,
the relocation table of the package, the reference layout, the fingerprint pick and its confusion.
What it would add: an ELF reader in the mod, a watcher mode in the core, a config key, tests.

### 6.2 Staged plan

Estimates are rough, for host-side work by one person. Each camera step needs its own supervised
session: an explanation of what is written and where, how to go back, and the owner's go.

| Stage | What | Camera | Estimate |
| --- | --- | --- | --- |
| 0 | The resolver as a small C unit with a bounds-checked reader, built for the host. Tests: the available firmware sets, equality with `tools/fw_profiles` on every set, corrupted inputs, Unicorn with the real libraries at several bases. The in-memory `.dynamic` form settled in an emulator. | none | 3 to 4 days |
| 1 | Watcher mode in the core: size rule, periodic folder check, periodic look-behind, a `capture_hook=off` switch. Host matrix. | none | 2 to 3 days |
| 2 | The watcher on an ILCE-6400 8.2.5.7 with the switch: first real figures for lookup cost, CPU, latency, battery, bursts. Same package, hook on and off. | one supervised session | |
| 3 | Shadow mode: the resolver runs at ON and logs; the profile still decides; any difference refuses ON. | same or next session | 1 day |
| 4 | The resolver decides for Fsys and the capture hook; one generic trampoline; a package without relocation table. Emulators first. | ILCE-6400 8.2.5.7 | 2 days |
| 5 | Generic suspend hook (GOT by name), in shadow, then in use. | ILCE-6400 8.2.5.7, with a real sleep | 1 to 2 days |
| 6 | Pin from the camera, in shadow against (9, 18), then in use. Script: two radio file names, optional modules. | ILCE-6400 8.2.5.7 | 1 to 2 days |
| 7 | Identity, validated list, dry run, `allow_untested`. | none, then ILCE-6400 8.2.5.7 | 1 to 2 days |
| 8 | Other owners, one body at a time: dry-run log first, then a supervised session. Order: ILCE-6400 8.2.6.0 or ILCE-6100 (they share `im.elf` and Fsys), ILCE-6400A, then family B. | theirs | per body |
| 9 | Others' work: loaders for the ILCE-7RM3A and the ZV-E10, the ILCE-7C target fixed, an ILCE-6700 loader. | | not this plan |

- Stages 0 and 1 are being built first: they need no camera, and each is useful alone. Stage 1 is
  also the safest way to try any new body.
- Two to three weeks of host-side work to stage 7 (11 to 16 days by the table), and three or four
  supervised camera sessions.
- Stages 1, 4, 5, 6 and 7 would each be one PR, each with its own Reproduce section.

### 6.3 What needs a real camera

1. Which form the dynamic linker leaves in the in-memory `.dynamic` (emulator first).
2. What an Fsys lookup costs, and the watcher's CPU, latency and battery.
3. Probing and reading the card during a burst with no quiet window; whether a file being written
   can be opened.
4. `Backup_read_4Byte` called from the menu thread.
5. That `/version.txt` is readable at that path on a running body.
6. The first call through the trampoline on each new body. The capture hook of the single-build
   package has run on one ILCE-6400 8.2.5.7 only.
7. The suspend hook on each new `im.elf`: four files beyond 8.2.5.7 (`ab7eed01` for three bodies,
   `de26c4b2`, `fca372d4`, `3fd399b6`).
8. Fsys family B on a real ILCE-7C or ZV-E10: a listing and one read, nothing written.
9. The pin's two values on the ILCE-7C and the ZV-E10, "mode 9 = output high" on each body, the
   access point with the other radio file name, the path without `wpa_cli`.
10. Mod Loader v2 itself on a real ILCE-6400A and ILCE-7C. Its SD start on a physical ILCE-6100 is
    recorded in [E9104](../evidence/9104-a6100-photonbin-6mp-port.md).
11. Pressing ON or OFF while a still is being written, whatever the design.

### 6.4 Coverage estimate, seven bodies

"Fully" means: the universal mod would have its five dependencies on that body with no per-body
preparation, by the evidence of the files. It does not mean tested.

| Body | Capture signal | Fsys | Suspend | Wi-Fi | Loader (others' work) | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| ILCE-6400 (8.2.5.7, 8.2.6.0) | by name, same code | family A | generic | default file, `wpa_cli` | target exists | **fully**; 8.2.5.7 is the one run on hardware, with today's values |
| ILCE-6100 | by name, same code | family A, same file as 6400 8.2.6.0 | generic, same `im.elf` | as the 6400 | target exists; SD start seen on a physical one (E9104) | **fully**, on paper |
| ILCE-6400A | by name, same code | family A | generic | no `wpa_cli` | target exists; not run on a physical one | **fully**, on paper |
| ILCE-7RM3A | by name, same code | family A, same file | generic, same `im.elf` | as the 6400 | **no target** (5 points not found) | **partly**: mod ready, nothing to load it |
| ILCE-7C | by name, same code | family B, to prove | generic | other radio file name, no `wpa_cli`, pin unknown | target exists; two of its values were corrected in [E2766](../evidence/2766-mlv2-a7c-settextdirect-and-setmode-plt-offsets.md); never run on a real one | **partly**: watcher or hook both wait for family B |
| ZV-E10 | by name, same code | family B, to prove | generic | as the 7C | **no target** (2 points) | **partly** |
| ILCE-6700 | absent | by name, family C to write | generic in principle | present, script changes | **none**, other UI stack | **not at all** today |

- Fully: 3 of 7 on paper, 1 of 7 on hardware.
- Partly: 3 of 7. One proof (family B on one camera) moves the ILCE-7C to "fully on paper"; the two
  others wait for a loader.
- Not at all: 1 of 7.
- Compared with the camera-profiles PRs: they cover the ILCE-6400 (two builds) and the ILCE-6400A,
  propose profiles for the ILCE-6100 and the ILCE-7RM3A, and refuse ON on the ILCE-7C and the ZV-E10.
- What the universal design changes is not the count this week. It changes what the next body
  costs: a dry-run log and a supervised session, instead of a dump, a profile, a rebuild and a
  release.

## 7. Limits

- Everything was read offline. No statement here is a measurement on a camera or in an emulator.
- "Same code" is equality of instructions with addresses masked, plus the byte signatures. It is
  strong evidence of the same behaviour, not a proof of it.
- Family B was read at the level of the six entries, three helpers and the entry-fill function. The
  moved bodies of `Fsys_Open` and `Fsys_Close` were not compared instruction by instruction.
- The ILCE-6700 was read for presence and shape only.
- That `ConPutWriteStill` is called at each still on bodies other than the ILCE-6400 is inferred
  from identical code and identical wiring (one caller), not observed.
- `wpa_supplicant`, `wl` and the modules were checked for presence, parameters and version strings,
  not for behaviour.
- Each set was read once; no second copy of the same body and build was compared. The body names of
  four sets are not in their files (section 3.2).
- Mod Loader v2 was read for what a mod package depends on, not audited.
- The masked signatures here were computed outside the repository. Before use they must be
  regenerated by a tool in the repository and reviewed like any other identity check.

## 8. How to re-check the main facts on your own files

With an extracted `/usr` and root partition (or an unpacked updater) of a body:

- `readelf -W --dyn-syms usr/lib/libmpr.so | grep ConPutWriteStill`: one `FUNC GLOBAL` line, size
  304; the value has the Thumb bit set (the offsets above have it cleared).
- `readelf -W --dyn-syms usr/lib/libInfraFsys.so | grep -E ' Fsys_(Open|Read|Close|Stat|FindFirst|FindNext)$'`:
  six lines, with the sizes of section 2.2.
- `readelf -W -d usr/lib/libmpr.so`: `GNU_HASH` and `TEXTREL` present, no `HASH`.
- `strings -t x usr/bin/im.elf | grep /sys/power/state`: one copy (`strings` prints a file offset;
  section 4.2 gives addresses).
- `sha256sum` and `head -c 19` on `version.txt` of the root partition, and `sha256sum` of the files
  of section 3.1.
- `ls usr/share/network/nvram` (or the radio folder of the set) for the radio file names.
