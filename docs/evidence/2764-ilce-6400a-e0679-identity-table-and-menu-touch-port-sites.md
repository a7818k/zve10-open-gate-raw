# E2764 — ILCE-6400A 1.01: E0679's library identity table does not match the firmware, and two Menu Touch port sites differ from the ILCE-6400 ports

Date: 2026-11-30. Offline static analysis. No camera, no emulator. ILCE-6400A 1.01 files come from an
owner's dump (build 8.2.7.6), ILCE-6400 2.00 files from the public updater (8.2.5.7) and from an owner's
8.2.6.0 dump. No firmware bytes are published.
Corrects [E0679](0679-ilce-6400a-mod-loader-v2-and-mods-port.md) (`0679-ilce-6400a-mod-loader-v2-and-mods-port.md`),
which is not rewritten.

Labels: [C] confirmed from the files or the repository, [I] inference, [Q] open question.

## Short answer

- [C] E0679's identity table gives sizes, SHA-256 values or reference bases for five ILCE-6400A
  1.01 files that match neither the other records of this repository about the same firmware
  (E0675, E0678, E0680, E0740, E0741, `docs/evidence/mods/2026-11-19-firmware-qualification.md`),
  nor the committed `tools/native_camera/mlv2/reference_layout_ilce6400a.txt` that the code is built
  against, nor an owner's 1.01 dump. The other records, the layout file and the dump agree.
- [C] Nothing in the repository depends on E0679's values: a `git grep` for each of its five
  SHA-256 values and for each of its seven differing addresses (`0x111E2000`, `0x0FA90000`,
  `0x05D75000`, `0x05DF0000`, `0x04A3F000`, `0x04DC8000`, `0x137C3000`) finds only E0679 itself,
  and `mlv2.h` uses the layout's `libtestcmd.so` base.
- [Q] At one site, `mods/menu_touch_full/menu_touch_full.c` calls a different function for
  `TARGET_ILCE6400A` than for both ILCE-6400 targets: `CmnViewSettingNode::getSubItemByIndex`
  instead of `getSubItemBySRNum`. They reach different virtual methods (`getIdByIndex` and
  `getIdBySRNum`). Which one the mod needs is not decided here.
- [C] At a second site the ports name different functions (`Widget::calcFinalMode` on the
  ILCE-6400A, an unnamed function on the ILCE-6400), but on all three builds `calcFinalMode` is a
  wrapper that tail-branches to that same unnamed function. The two calls run the same code.

## 1. E0679's identity table [C]

| File | E0679 | Other records and the committed layout | Owner's 1.01 dump |
| --- | --- | --- | --- |
| `libmpr.so` | 11,363,404 B, `0195ef63…`, r-xp base `0x111E2000` | 12,666,664 B, `dfca4696…` (E0680, E0741); base `0x075CE000` (layout) | 12,666,664 B, `dfca4696…` |
| `libObj.so` | 13,701,604 B, `26d9514f…`, base `0x0FA90000` | `bf8dd162…` (E0675, qualification record); base `0x05FC2000` (layout) | 20,732,776 B, `bf8dd162…` |
| `viewUnified2.so` | 9,087,228 B, `9d61ce61…`, `0x12F46000..0x137C3000` | 11,534,720 B, `a51e120f…` (E0680, E0740, qualification record); r-xp `0x12F46000..0x137F3000` (layout) | 11,534,720 B, `a51e120f…` |
| `libtestcmd.so` | 6,936 B, `98bb1d78…`, base `0x05D75000`, cave `+0x1800` | `f88cb9f3…` (qualification record); base `0x05D74000` (layout, and `MLV2_REF_TESTCMD_BASE` in `mlv2.h`) | 10,128 B, `f88cb9f3…` |
| `av-cam.bin` | 15,497,728 B, `ab627564…` | `3029a174…` (E0678, E0680, E0741) | `3029a174…` |
| `libbackup.so` | base `0x05DF0000` | base `0x0405B000` (layout) | not checked |
| `libsyscommon.so`, `libevsel.so` | bases `0x04A3F000`, `0x04DC8000` | not in the layout | not checked |

- The layout file has 71 `r-xp` mappings, not the 72 E0679 states.
- E0679's shim cave address `0x05D76800` is the one the code uses; with the layout's base it is
  `libtestcmd.so + 0x2800`, inside the zero tail of the last executable page (the file's executable
  `PT_LOAD` ends at `0x203C`).
- Rows E0679 gives for `libUsbControl.so`, `libMWF.so` and `libc-2.11.2.so` agree with the layout's
  bases; their sizes and hashes were not checked here.

Method: sizes and SHA-256 of the dump's files after a read-only `debugfs` extraction; bases from the
`r-xp` lines of the layout file; `git grep` of each value over the repository at `75bd1751`, repeated at `0ab5914d` with the same result.

## 2. Menu Touch Full: the two sites where the ports differ

`mods/menu_touch_full/menu_touch_full.c` holds absolute reference-layout addresses per target. The
library bases below are those of the same files' other constants (for example `MT_WGT_LOOKUP` and
`MT_NODE_SEL_INDEX`), so each address converts to a file offset.

### 2a. Child lookup: `getSubItemByIndex` vs `getSubItemBySRNum` [C] + [Q]

| Target | `MT_NODE_IDX_CHILD` | `CautionConfig.so` offset | Symbol at that offset |
| --- | --- | --- | --- |
| `TARGET_ILCE6400A` | `0x14286BA7` | `+0x7C6BA7` (base `0x13AC0000`) | `_ZN18CmnViewSettingNode17getSubItemByIndexEiPPS_` |
| `TARGET_ILCE6400_8257` | `0x16925BC7` | `+0x7C6BC7` (base `0x1615F000`) | `_ZN18CmnViewSettingNode17getSubItemBySRNumEiPPS_` |
| default ILCE-6400 target | `0x16925BC7` | `+0x7C6BC7` | same as 8257 |

- Both symbols exist in both files, 12 bytes apart (ILCE-6400: `getSubItemByIndex` at
  `+0x7C6BBB`; ILCE-6400A: `getSubItemBySRNum` at `+0x7C6BB3`).
- Each is a 12-byte wrapper: load the object's vtable, call the slot at `+0x34`
  (`getSubItemByIndex`) or `+0x38` (`getSubItemBySRNum`).
- In `_ZTV18CmnViewSettingNode` (the vtable `MT_VT_SETTING_NODE` checks, `+8` into the symbol),
  those slots carry `R_ARM_ABS32` relocations to `_ZN18CmnViewSettingNode12getIdByIndexEiPPS_`
  (`+0x34`) and `_ZN18CmnViewSettingNode12getIdBySRNumEiPPS_` (`+0x38`), on both bodies.
- The mod passes the selected tab and page indexes that `getIndexSelectedItem` returned, and
  `r + 1` for row `r` (`menu_touch_full.c`, calls of `indexed_child`). E0099 records that
  `getSelectedItem` treats such a selection value as a one-based array position.
- E0099 records that `getIdByIndex` "searches child+0x20 for the requested index. It does not
  simply index the array".
- The ILCE-6400 build ran live on an ILCE-6400 (menu-touch-ui map C08, E0519/E0520). The ILCE-6400A
  build ran in Unicorn and QEMU (E0679).

[Q] Which call is right for each body, or whether both return the same child for every menu node
the mod walks (they would when a node's SR number equals its position), is not established.
A reviewer who knows why the 6400A port chose `getSubItemByIndex` can settle it.

### 2b. Mode lookup: `Widget::calcFinalMode` vs an unnamed function [C]

| Target | `MT_WGT_INH_MODE` | `libObj.so` offset | What is there |
| --- | --- | --- | --- |
| `TARGET_ILCE6400A` | `0x06596A69` | `+0x5D4A69` (base `0x05FC2000`) | `_ZNK2ux6wgtsys6Widget13calcFinalModeEv` (12 bytes) |
| `TARGET_ILCE6400_8257` | `0x0631E88D` | `+0x60688D` (base `0x05D18000`) | no symbol (just after `WidgetBase::getID`) |
| default ILCE-6400 target (8.2.6.0) | `0x0631E815` | `+0x606815` | no symbol |

`calcFinalMode` is `push {r7, lr}; add r7, sp, #0; pop.w {r7, lr}; b.w <target>` on all three
builds, with target `+0x60688C` (8.2.5.7, symbol at `+0x5ED995`), `+0x606814` (8.2.6.0, symbol at
`+0x5ED91D`) and `+0x5ED964` (ILCE-6400A 1.01). The ILCE-6400 ports call that target directly,
the ILCE-6400A port calls the wrapper: the same code runs. No change is needed here.

Method: `.dynsym` and `.symtab` lookups and Thumb disassembly (capstone) of the 8.2.5.7, 8.2.6.0 and
ILCE-6400A 1.01 `CautionConfig.so` and `libObj.so`; vtable slots resolved through `.rel.dyn`.

## Reproduce

For 2a and 2b, with the three `libObj.so` / `CautionConfig.so` files:

```sh
python -m tools.research.bl_disasm dis 0x7c6bba 0x18 --file CautionConfig.so --base 0   # 8.2.5.7: ByIndex, then BySRNum
python -m tools.research.bl_disasm dis 0x5ed994 0x0c --file libObj.so --base 0          # 8.2.5.7: calcFinalMode
```

(`--base 0` works because the first `PT_LOAD` of these libraries maps file offset 0 at VA 0.)

## Not established

- Which child lookup Menu Touch should use on each body (2a).
- Sizes and hashes of the E0679 rows not listed in section 1.
- Whether E0679's other statements (addresses inside the mods) have the same problem; only the
  identity table was compared.
