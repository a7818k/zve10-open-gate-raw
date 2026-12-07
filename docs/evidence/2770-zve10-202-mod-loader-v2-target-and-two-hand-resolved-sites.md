# E2770 — ZV-E10 2.02 Mod Loader v2 target `zv_e10`: the two sites the profile tool left to a person, resolved offline

Date: 2026-12-01. Offline only: static analysis of the 2.02 files, builds in an Ubuntu 24.04 container
(`arm-linux-gnueabi-gcc` 13.3, no network) and Unicorn. No camera, no USB device, no emulator boot of
this body. Firmware files were parsed, disassembled and emulated only; they are not in the repository.

Labels: [C] confirmed in the 2.02 binaries or by a Unicorn receipt, [I] inference.

## Short answer

- [C] **New target `zv_e10`** (`build_wsl.sh --target zv_e10`, `-DMLV2_TARGET_ZVE10`) for the ZV-E10
  2.02, Sony CE Linux build 8.2.7.6, system version `30110_05.2025031501`. Reference bases are the
  ILCE-6400 ones, as for the `a7c` and `ilce_7m3` targets; the guard and the core relocate from
  `/proc/<pid>/maps`. Layout and checks: `tools/native_camera/mlv2/zve10_layout.py`.
- [C] **`tools.fw_profiles` (merged in #1020/#1021) resolves 11 of the loader's 13 sites by itself and
  flags two.** Re-run for this record: `MLV2.HOOK_REFRESH` and `MLV2.RECT_TBL2_SLOT6`, both "not found
  by any method". The port uses the tool's value for the 11 others (now checked by a `repo_targets`
  entry) and resolves the two by hand:
  - `HOOK_REFRESH` = `viewUnified2.so + 0x862320`, the `PAS_MenuListTab` row draw. It is the ILCE-7C
    `0x7fa718` and ILCE-6400A `0x5afcd0` function: on all four bodies checked the menu refresh is its
    only direct caller, at the same place (8th call, `+0x44`, second argument forwarded; on 2.02 and the
    7C nothing else refers to it), and the 2.02, 7C and 6400A menu refresh functions are
    instruction-identical apart from call targets. The 2.02 build of the row draw
    has a larger frame (`0x74/0x18`, ILCE-7C `0x6c/0x18`) and keeps the menu in `r5`, so its first 14
    bytes differ and the tool's 16-byte signature, learned from the ILCE-6400 and 6400A, found nothing.
    The guard now expects the 2.02 bytes and the trampoline replays them.
  - `RECT_TBL2_SLOT6` = `viewUnified2.so + 0xa8b2f8`, slot 6 of the second tab-rectangle table. The
    48-byte prefix occurs exactly twice, as on every other body; slot 6 is 8 zero bytes; the tab layout
    loop reads both tables at `table + tab * 8`. On the ILCE-6400, 6400A and 7C a separate 4-byte
    constant follows slot 6 of this table; on 2.02 the linker put it elsewhere (`0xa8af48`), and the
    tool's signature spanned those 4 bytes.
- [C] **Menu members are the ILCE-6400 ones.** 102 of the 105 instructions of the ILCE-6400 8.2.6.0
  `PAS_MenuListTab` code that carry a member offset (`0x186ac`, `0x1f0..0x1f8`, `0x5400 + 0x70`,
  `0x9200 + 0x150`, `0x1118`) have an equal aligned instruction on 2.02; the 3 others are in the row
  draw, same offsets with `r5` for `r4`. The `PAS_BtnPopup` labels `+0x7c8`/`+0xb60` and the GEN_Icon at
  `+0x644 + 0x338` (`0x97c`) align the same way. The `CmnViewSettingNode` vtable of `CautionConfig.so`
  has the same 65 methods in the same slots as on the ILCE-6400.
- [C] **Unicorn**: the gcc-built guard passes 26/26 checks against a model `im.elf` with the 2.02
  libraries at moved bases, and the guards of the six other targets (`ilce_7rm3a` included) refuse
  those libraries with nothing written. The shim and core pass 51/51 checks executing the real 2.02 hook sites, including
  the Mods rows, a submenu opened through the real native menu refresh, and the universal WiFiSync
  package (`291add7a…`): parsed, relocated against `libmpr.so`, its `on()`/`off()` entries reached.
- [C] **Nothing else changed**: `shim.bin`, `core.bin`, `mlv2.req`, `mlv2_guard_arm` and `TestMod.mod`
  of the `ilce_6400`, `ilce_6400a`, `a6100`, `a7c` and `ilce_7m3` targets are byte-identical before and
  after this change, and so are those of `ilce_7rm3a` (the ILCE-7RM3A change this one is stacked on).
- [I] **Not run on a ZV-E10.** No emulator in the repository boots the stock 2.02 firmware (section 7).

## 1. Inputs

| Input | Size | SHA-256 | Where it comes from |
| --- | ---: | --- | --- |
| ZV-E10 2.02 `viewUnified2.so` | 14,284,732 | `bdf0690fbeef898bba1114c5804e88fdb437b5e31598eac32df05925504f6e1a` | an owner's read-only dump, through the `tools.fw_profiles` cache (`zve10-fw202-8276`) |
| ZV-E10 2.02 `libObj.so` | 21,305,456 | `bc0deb2f0e94218752e42ce6f5a3576d7456971eb63fbde705ffbd9b3a7fdeea` | same |
| ZV-E10 2.02 `libtestcmd.so` | 10,128 | `50279d6d80d4744ca241b6184e7e2bbadd41f662214afc32c6e8dd3fa68301a1` | same |
| ZV-E10 2.02 `CautionConfig.so` | 17,694,160 | `5ad8746a229da259fe00b297e8f897d682f7ae9a13393025b3d1c95a808e68d7` | same |
| ZV-E10 2.02 `im.elf` | 23,240 | `3fd399b62b468c0302b370362378a3719df6b7d68ff9f6e1c09312a84beeabbf` | same |
| Controls: `viewUnified2.so` of ILCE-7C 2.00 (`1e524d4e…`), ILCE-6400A 1.01 (`a51e120f…`), ILCE-6400 2.00 8.2.6.0 (`fa534aa2…`) | | | the files of the existing `a7c`, `ilce_6400a` and `ilce_6400` targets |
| WiFiSync universal package | 109,648 | `291add7a8f28c2c19dbe19eeeaad0b2b9c215d2c587d1d7e58d4adc29699315f` | built from branch `feat/wifisync-universal` (its README states this hash); 7 camera profiles including `zve10-fw202-8276` |

## 2. Sites

| Site | 2.02 | ILCE-7C 2.00 | ILCE-6400A 1.01 | How | |
| --- | --- | --- | --- | --- | --- |
| `set_root` (after `push {r3,r4,r7,lr}` at `0x861ee6`) | `0x861ee8`, 16 B | `0x7fa2e0` | `0x5af8a4` | tool (signature); bytes equal to the 7C; 20-byte signal unique; resumes `+0x10`, `cbz` path `+0x1c` | [C] |
| `refresh` (row draw) | `0x862320`, 16 B (14 replayed) | `0x7fa718` | `0x5afcd0` | **by hand**, section 3.1 | [C] |
| `open_item` = `PAS_MenuListTab::openLevel2Popup(CmnViewSettingNode*)` | `0x86292c`, 12 B (8 replayed) | `0x7facdc` | `0x5b0294` | tool (signature); exported symbol at `0x86292d`; bytes equal to the 7C | [C] |
| `GEN_Label::setTextDirect` PLT | `0x1871d0` | `0x181c84` | `0x14f8dc` | tool (name); `.rel.plt` entry checked by symbol | [C] |
| `Widget::setMode` PLT | `0x18e248` | `0x188b7c` | `0x155c9c` | same | [C] |
| Menu refresh (`MLV2_MENU_REFRESH_OFF`) | `0x8629f8` | `0x7fada8` (not used by `a7c`) | `0x5b0360` | tool (signature); slot 108 of the `PAS_MenuListTab` vtable (RTTI `15PAS_MenuListTab`, address point `0xc09e28`, word at `0xc09fd8`); slot 107 on the ILCE-6400 and 6400A | [C] |
| Tab rectangle slot 6, table 1 | `0xa8b278` | `0x9ff308` | `0x80340c` | tool (signature); prefix at `0xa8b248` | [C] |
| Tab rectangle slot 6, table 2 | `0xa8b2f8` | `0x9ff388` | `0x80348c` | **by hand**, section 3.2 | [C] |
| v1 anchor | `0xe4fb10` (end of `.bss`, `0xda7230 + 0xa88e0`) | `0xd9e550` | | `.bss` section; 8 bytes fit before the page end `0xe50000` | [C] |
| Shim cave | `libtestcmd.so + 0x2800`, 2,048 B | same | same | RX `PT_LOAD` filesz `0x203c` from offset 0; file ends at `0x2790`, so `0x2800..0x3000` reads as zero in the last RX page | [C] |
| `g_pEvtMgr` (`.bss`, direct) | libObj `0x1492098` | `0x1488ea0` | | `.dynsym` | [C] |
| `operator new` (`_Znwj`), ARM half of the PLT entry | libObj `0x108e0c` (entry `0x108e08`) | `0x1084d4` (entry `0x1084d0`) | | `.rel.plt` | [C] |
| `Event::Event(ulong, uchar, uchar)` | libObj `0x8a01e9` (Thumb) | `0x898b11` | | `.dynsym` | [C] |
| `EventManager::push(Event*, bool)` | libObj `0x8a1795` (Thumb) | `0x89a0bd` | | `.dynsym` | [C] |

Menu members (`mlv2.h` default block, unchanged): tab `0x1f0`, page `0x1f4`, row `0x1f8`, title label
`0x5470`, six rows at `0x9350` with stride `0x1118`, row name label `+0x7c8`, row value label `+0xb60`,
tab-bar icon `0x97c`.

## 3. The two sites the tool left to a person

<details>
<summary>3.1 <code>HOOK_REFRESH</code> = <code>0x862320</code></summary>

References, by an exhaustive scan of each file: direct `bl`/`blx` in `.text`, every aligned 32-bit word
of the file, relocation targets, and addresses built by `ldr rX, [pc, #i]` or `ldr.w rX, [pc, #i]`
followed within 64 bytes by `add rX, pc` (ZV-E10 and 7C; direct calls only for the 6400A and 6400):

| Body | Row draw | Its callers | Menu refresh | Call site | Data words pointing at the row draw |
| --- | --- | --- | --- | --- | --- |
| ZV-E10 2.02 | `0x862320` | 1 | `0x8629f8` | `0x862a3c` (`+0x44`) | none (the menu refresh itself: one, its vtable word) |
| ILCE-7C 2.00 | `0x7fa718` | 1 | `0x7fada8` | `0x7fadec` (`+0x44`) | none |
| ILCE-6400A 1.01 | `0x5afcd0` | 1 | `0x5b0360` | `0x5b03a4` (`+0x44`) | |
| ILCE-6400 8.2.6.0 | `0x5aba80` | 1 | `0x5ac110` | `0x5ac154` (`+0x44`) | |

The 2.02 menu refresh compared with the 6400A and 7C ones, instruction by instruction: equal except the
targets of its nine calls. It calls, in order, binding `0x861bbc` (only when the byte at
`menu + 0x186a8` is set), `0x861c34`, `0x860e70`, `0x861218`, `0x861084`, `0x861668`, `0x8625c0`, the row
draw with `r1` = its own second argument, then tail-calls `0x862868`. `set_root` has three callers
(`0x2f605e`, `0x2f60fe`, `0x303f58`), as on the 7C (`0x2cc12e`, `0x2cc1ce`, `0x2d9a90`).

The row draw starts `0x43a` after the `set_root` function on both 2.02 and the 7C. Its helpers are at the
same distances: the getters `0x860c34` (`+0x1ec`), `0x860c3e` (`+0x1f0`), `0x860c48` (`+0x1f4`),
`0x860c52` (`+0x1f8`) are `0x7f902c..0x7f904a` on the 7C, byte for byte. Its per-row call `0x862130`
equals the 7C's `0x7fa528` and has the same five stack arguments.

First 16 bytes:

| Body | Bytes | Instructions |
| --- | --- | --- |
| ILCE-6400, 6400A, 7C | `2de9f04f 9bb0 06af 0446 07f12000 4ff0` | `push.w {r4-fp,lr}; sub sp,#0x6c; add r7,sp,#0x18; mov r4,r0; add.w r0,r7,#0x20; mov.w r3,#-1` |
| ZV-E10 2.02 | `2de9f04f 9db0 06af 0546 07f12400 4ff0` | `push.w {r4-fp,lr}; sub sp,#0x74; add r7,sp,#0x18; mov r5,r0; add.w r0,r7,#0x24; mov.w r3,#-1` |

The first 14 bytes are 5 whole instructions on both, so the hook layout is unchanged: `ldr.w pc` and
its literal over the first 8 bytes, 3 `nop`, the first half of `mov.w r3, #-1` kept, resume at `+0x0e`.
At the resume point `r2` is dead (the next call is `VariantInfoArray::VariantInfoArray()`, one
argument) and `r1` is stored at `[r7]`; the trampoline keeps `r1` and clobbers only `r2`, as on the other
targets. The epilogue at `0x86258e` (`add.w r7, r7, #0x5c; mov sp, r7; pop.w {r4-fp, pc}`) matches the
replayed frame (`0x18 + 0x5c = 0x74`).

What the rebuild changed (instruction diff against the 7C, 0x22c vs 0x274 bytes): the frame, register
allocation, and one branch: for a row whose state (int property 11) is 2, 2.02 also reads the selected
child's state and, when it is 5, its sub-item's resource id. The Mods rows never take it: the core
answers property 11 with 0. Both versions call `isItemGrayout` (vtable `+0xa0`, slot 40) on every row;
the core overrides that slot. The 16-byte prologue pattern also occurs at `0x86e210` (another class's
row draw, also present on the other bodies); the guard checks the bytes at the site, and
`zve10_layout.py` uses a 26-byte signal that is unique.

</details>

<details>
<summary>3.2 <code>RECT_TBL2_SLOT6</code> = <code>0xa8b2f8</code></summary>

The 48-byte prefix (`(0x11,0,0x5b,0x42)`, `(0x67,…)`, … six rectangles) occurs exactly twice in each
file, in `.rodata`:

| Body | Table 1 | Table 2 | Slot 6 (both) | 4 bytes after slot 6 of table 2 |
| --- | --- | --- | --- | --- |
| ZV-E10 2.02 | `0xa8b248` | `0xa8b2c8` | 8 zero bytes | `00 60 07 02` (next table) |
| ILCE-7C 2.00 | `0x9ff2d8` | `0x9ff358` | 8 zero bytes | `00 00 01 00` |
| ILCE-6400A 1.01 | `0x8033dc` | `0x80345c` | 8 zero bytes | `00 01 00 00` |
| ILCE-6400 8.2.6.0 | `0x8029d4` | `0x802a54` | 8 zero bytes | `00 01 00 00` |

References (`ldr rX, [pc, #i]` … `add rX, pc` pairs in `.text` that form an address in
`0xa8b240..0xa8b340`): `0x861322` → table 1, `0x86133c` → table 2, both in the tab layout loop
`0x861314..0x86134e` of the tab bar draw `0x861218` (the menu refresh's third call). It reads
`table + (tab << 3)` for each tab index below the count at `menu + 0x1e4` (getter `0x860c20`) and is
aligned instruction for instruction with the 7C and 6400 loops. The other references are to `+0x38`, `+0x48`,
`+0x6c` of table 1 and to `0xa8b300`/`0xa8b324`. The exhaustive scan of section 3.1 (calls, every word
of the file, relocations, 16- and 32-bit `ldr` + `add pc`) finds no reference into either slot 6 on
2.02 or on the 7C. With a seventh tab
the loop reads slot 6, which is why the guard writes `(0x215, 0, 0x5b, 0x42)` there.

The 4-byte constant after table 2 on the older builds is read by the per-row draw (7C `0x7fa550` →
`0x9ff390`, 6400 `0x5ab8be` → `0x802a8c`). The same instruction on 2.02 (`0x862158`) reads it at
`0xa8af48`: the linker placed the constant elsewhere. The tool's learned signature for this site starts
at slot 6 and includes those 4 bytes, so it had no hit on 2.02.

</details>

## 4. Why the members are the ILCE-6400 ones

`PAS_MenuListTab` code from `cast()` (`0x86006c`) to the end of the menu refresh, compared with the 7C
(`0x7f8430`) with literal pools skipped and branch targets normalised: 3,740 items equal (3,877 on the
7C, 3,886 on 2.02). The differences are the row draw (section 3.1), one 21-instruction helper that the 7C
keeps here and 2.02 elsewhere (where the 7C's `openLevel2Popup` calls `0x7f85f0`, the 2.02 one calls
`0x857cd2`), two literal-pool detections, and code after the menu refresh. Compared with the ILCE-6400 8.2.6.0 (`0x5a98a4`) the member-offset instructions align as
stated in the short answer; the other differences against the 6400 are widget vtable slots one or two
words higher (`ux::wgtsys::Widget` grew) and `bl`/`blx` changes.

`CautionConfig.so` `_ZTV18CmnViewSettingNode` (2.02 at `0xfab960`, 6400 at `0xab93e0`): the same 65
method names in slots 0..64 (slot 23 `getIntProperty`, 32 `getResidProperty`, 35 `isItemSelectable`,
40 `isItemGrayout(bool*)`), which are the slots the core copies or overrides.

## 5. Change

- `mlv2.h`: `MLV2_TARGET_ZVE10` block (PLT offsets, menu refresh, v1 anchor; members from the default block).
- `mlv2_guard.c`: hook and rectangle addresses; `orig_refresh` is the 2.02 prologue under `MLV2_TARGET_ZVE10`.
- `mlv2_trampoline.S`: hook offsets; refresh replay `sub sp,#116; add r7,sp,#24; mov r5,r0; add.w r0,r7,#36`.
- `core.c`: libObj event entries; the ZV-E10 shares the direct-`g_pEvtMgr` path (now selected by
  `#ifdef REF_EVMGR_DIRECT`), has no ModsTabLook and no CTX version 2 migration.
- `package.py`, `build_wsl.sh`: target `zv_e10` (aliases `zve10`, `zv-e10`), no v1 builds, no SD companion.
- `zve10_layout.py`, `tests/test_mlv2_zve10_layout.py`, two Unicorn harnesses, a `repo_targets` entry in
  `tools/fw_profiles/catalog.json`.

Build (`build_wsl.sh --target zv_e10`, `CI_SKIP_SYSROOT=1`):

| File | Size | SHA-256 |
| --- | ---: | --- |
| `shim.bin` | 1,028 | `bd28227fcb0b8529004636eece259c3aa5dd0ca397eac84f5e97c6c93e756ac2` |
| `core.bin` | 10,692 | `dea5ab4eef0c5de8cdc60cc32142c1feda403062db18c6a79458e4a5531faf34` |
| `mlv2.req` (ML2Q v2, 16 shim relocations) | 1,144 | `23da4c025c070b169369fa52af7b48c91031950f3daf212c5750d54ed3f7ce3b` |
| `mlv2_guard_arm` | 620,616 | `82a729b6c6ca6946c73cbde3a23e305c860511bbbead3f994175d5bcca0b20c3` |

## 6. Unicorn

- `test_mlv2_zve10_guard_unicorn.py BUILD LIB [OTHER_BUILD…]` (20 checks, plus one per other build: 26
  with the six others): the real static guard against
  a model `im.elf` (viewUnified2.so at `0x15f00000`, libtestcmd.so at `0x05800000`): `check` reports
  `stock`/`zero` and the biases; `install` writes exactly the three branches, both slot-6 rectangles and
  the relocated shim, and nothing else in `viewUnified2.so`; a second install is a no-op; a changed byte
  at any of the three sites, the ILCE-7C refresh prologue at `0x862320`, a non-zero slot 6 (`-14`) and a
  corrupted request are refused with nothing written; the guards of `a7c`, `ilce_6400`, `ilce_6400a`,
  `a6100`, `ilce_7m3` and `ilce_7rm3a` refuse the 2.02 libraries (`-13`).
- `test_mlv2_zve10_unicorn.py BUILD LIB [WIFISYNC_MOD]` (39 checks, 51 with the WiFiSync package): the
  shim and core with the 2.02 RX image patched as the guard does. Each replay is checked at its resume
  point (registers and stack) and each function leaves through its own epilogue; the Mods tab is
  built; title and rows land on `menu + 0x5470` and `0x9350 + 0x7c8/0xb60`; OK on a hooked mod applies
  and removes its hook and runs `on()`/`off()`; a native leaf reaches the original `openLevel2Popup`; an
  action item posts the MENU key through the 2.02 libObj entries; entering a submenu runs the real menu
  refresh `0x8629f8`, which calls the patched row draw itself; SD disable, a bad core and a bad mod.
- WiFiSync (`291add7a…`, SMOD v2 + RLC1 + SMNU, no hook record): listed with its submenu (`Standby
  Mode`, `AP Width`, `AP Channel`); a changed option reaches its bss before `on()`; ON passes the code
  hash, moves all 14 RLC1 words by the live `libmpr.so` base, including the ZV-E10 pair
  (`libmpr + 0x89d84c`, `libmpr + 0x89d74d`), and reaches `on(1)` (not run); OFF reaches `off(0)`. The
  loader writes nothing in `libmpr.so`: the capture hook at `ConPutWriteStill` (`0x89d740`, 12 bytes)
  is written by the mod itself at ON, in a library the loader never patches (its writes are the three
  view hooks, two rectangle slots, the `libtestcmd.so` cave and the anchor). Without `libmpr.so` in the
  maps the package is listed `ERR` (`reloc_nolib`) and `on()` is never reached.

## 7. Emulator

None boots the stock 2.02 firmware. `emulators/qemu-a6400` has a `sony-zve10` machine type
([E0700](0700-qemu-touchscreen-peripherals-and-multimodel.md)) that changes peripherals around the
ILCE-6400 firmware, and the [adapted ZV-E10 menu](../ZVE10_ADAPTED_MENU.md) runs a rebuilt UI kernel and
a private AP-only menu image, not the 2.02 `im.elf`/`viewUnified2.so`. Not run, and none was built here.

## 8. Side findings (not changed here)

- [C] The MENU key event id `0x15010102` is not a literal in the 2.02 `libObj.so` (nor in the ILCE-6400
  8.2.6.0 one); it is in the key tables of `viewUnified2.so`, which `zve10_layout.verify()` checks.

## 9. Reproduce

```sh
# LIB = a directory with the 2.02 viewUnified2.so, libObj.so, libtestcmd.so (never commit them)
CI_SKIP_SYSROOT=1 bash tools/native_camera/mlv2/build_wsl.sh OUT --target zv_e10
ZVE10_LIB_DIR=LIB python -m unittest tests.test_mlv2_zve10_layout -v
python tools/native_camera/mlv2/test_mlv2_zve10_guard_unicorn.py OUT LIB [OTHER_BUILD...]
python tools/native_camera/mlv2/test_mlv2_zve10_unicorn.py OUT LIB [WiFiSync.mod]
python -m tools.fw_profiles resolve zve10-fw202-8276 --no-publish   # the two flagged sites
```

## 10. Not established

- Any run on a ZV-E10: install, the Mods tab, the MENU key, WiFiSync. A read-only first step settles the
  live side: `mlv2_guard check` (guard and request copied into the RAM folder `/tmp_bt`) only reads
  `im.elf` through `/proc/<pid>/mem`, attaches to no thread, and prints `TARGET … view_bias testcmd_bias`
  and `STATE hooks=stock v1_build=-1 shim=zero` only if the 2.02 bytes are at all three sites and the
  cave is empty (`install` also requires both rectangle slots to be zero); one `/proc/<im.elf>/maps`
  capture gives the bases.
- Other firmware: ZV-E10 2.03 splits the view code over `viewUnified2/3/4.so`
  ([E0812](0812-zve10-plugin-cxd90045-cross-body-contract-verification.md)). No other ZV-E10 firmware
  was checked. On a build whose bytes at the three hook sites differ from the 2.02 ones the guard
  writes nothing (one changed byte at each site is refused in Unicorn, section 6).
- An install route for this body (SD boot companion, debugger session) is not qualified here.
