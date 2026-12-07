# E9319 - viewUnified2.so V2A panel-aspect: pattern singleton, display-pattern selector, 16:9 flag, shooting-info factory, both V2A imports and the two tag strings

Date: 2026-12-02. Offline static analysis of the packaged ILCE-6400 2.00 updater. No
camera, USB or network access; no firmware code was executed. This record raises, in
shard V2A (`docs/viewunified2-map/shards/V2A_panel_aspect_disp.json`) only, from
`UNMAPPED`:

- 4 exports `-> DECOMPILED` (full bodies read): `_ZN21CmnPanelCommonPattern11getInstanceEv`,
  `_ZN21CmnPanelCommonPattern22getPanelDisplayPatternEv`,
  `_ZN21CmnViewFeatureManager17isPanelAspect16_9Ev`,
  `ViewShootingInfoDispToInstance`;
- 2 imports `-> LOCATED`: `DefRootView::ActionEventMapBase::DispatchEvent`,
  `View::GetEventDispatchMode`;
- 2 tags `-> LOCATED`: `ACT_HISTRO`, `ViewShootingInfoDisp`;
- 1 ABI contract `-> LOCATED`: `panel-aspect-tables-abi`.

Nothing is raised above `DECOMPILED`: no function was replayed, so no `SPEC_READY` is
claimed.

## Inputs and tools

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/viewUnified2.so` (updater 2.00, `0700_part_image`) | 11,530,552 | `1e2867b6bff2d4fd4d3b93bacf8c7da0b9a86f266b4ba1763230e33badb6e7f2` |

The hash is the map's `image_sha256`. Addresses are ELF virtual addresses at
load base 0. For file-backed bytes in the writable load segment, subtract
`0x8000` from the virtual address. Addresses in the executable load segment
equal their file offsets.

The analysis used Capstone 5.0.7 through `tools.research.bl_disasm --file` for
Thumb-2 bodies, plus `struct` reads of the symbol and relocation tables and
the GOT. The import review checked relocations with `readelf -Wr` and decoded
direct branches to both the ARM stub and the Thumb veneer. Ghidra was not available; every statement below is from the
instruction stream, not decompiled C. Two read-only research subagents produced the
aspect-table and tag-consumer legs; the export bodies, import bindings and the PLT
decoder were re-derived and byte-verified by the lead.

## PLT/GOT decoder (used throughout)

`.plt` starts with a 20-byte resolver at `0x14E46C` and holds 2,433 twelve-byte ARM
stubs (`add ip,pc,#hi / add ip,ip,#lo / ldr pc,[ip,#off]!`), 958 of them preceded by a
4-byte Thumb veneer (file bytes `78 47 C0 46`). Decoding every stub with ARM immediate rotation
(data-processing `ror` for the two `add`s, plain 12-bit imm for the `ldr`) yields
2,433/2,433 slots matching `.rel.plt` `r_offset`s. Cross-checked against the
byte-verified stubs `0x14FD24`→`testmode_debugPrint`, `0x1549B4`→
`_ZN12CmnViewFocus13getOutputTypeEPi`, `0x1527EC`→`isPanelAspect16_9`,
`0x150C48`→`WidgetBase::removeTimer`, `0x14F2B8`→`ux::core::ID::operator==`.

## Export bodies (each read in full)

### `_ZN21CmnPanelCommonPattern11getInstanceEv` (0x002BF758, 112 B)

The guard at `0xB1BF38` protects the singleton word at `0xB1BF34`. The
initialization path calls `__cxa_guard_acquire` (PLT `0x1508E8`), then the
constructor at `0x2BF74E`, which stores `0xFF` in the singleton word. It calls
`__cxa_guard_release` (PLT `0x156344`) and registers the cleanup callback with
`__aeabi_atexit` (PLT `0x1563BC`). GOT slot `0x947FAC` has the
`R_ARM_RELATIVE` addend `0x2BF749`, a Thumb pointer to the callback at
`0x2BF748`. The callback returns without touching the object. GOT slot
`0x94A6B8` supplies the DSO handle. The normal paths return `0xB1BF34`.
The exception path calls `__cxa_guard_abort` and `__cxa_end_cleanup`.

### `_ZN21CmnPanelCommonPattern22getPanelDisplayPatternEv` (0x002BF8EC, 384 B)

Queries `BackupManager::Bkup_Read` (PLT 0x150784, param `0x01070172`@pool 0x002BFA50)
then fetches **six** feature parameters through the local helper 0x002BF860 — param
ids `0x15070080` (→r8), `0x150700A0` (→r4), `0x15070340` (→sl), `0x15070350` (→sb),
`0x15070090` (→r5), `0x15010370` (→r6). The helper builds a `ParamList`, adds the id
(`ParamList::add`), queries `InputService::getInputEventStatus` (PLT 0x150B74) with
the reply list `0x17005003`, decodes via 0x158214/0x15820C, and falls back to `1` on
any null. A mode value is then fetched by 0x19E1A4 (thunk → 0x168430, param
`0x01070172`); `> 8` returns 0. Otherwise a `tbb [pc, r0]` at 0x002BF94C dispatches on
the mode: table bytes at 0x002BF950 = `6C 74 74 2D 74 05 51 74 58`, targets
PC+2×byte — case 0→0x2BFA28 (returns 1), cases 1/2/4/7→0x2BFA38 (return 0),
case 3→0x2BF9AA, case 5→0x2BF95A, case 6→0x2BF9F2, case 8→0x2BFA00. The case
3/5/6/8 blocks are selector ladders over the fetched parameters (r8/r5/r4 in cases
3/5; r4 in case 6; sl/sb/r6 in case 8) returning the pattern code: constant codes
0..8 (`0x2BFA28`→1, `0x2BFA34`→3, `0x2BFA3C`→4, `0x2BFA40`→7, `0x2BFA44`→8,
`0x2BFA30`→r4, `0x2BFA2C`→r5, else 0), plus the `{1,2}→code` `rsbs/adc` idioms at
0x002BF9B4..BE and the `ite`-encoded 2/5/6/8 selectors. **This function does not read
the `.rodata` aspect tables directly** — it computes a selector from settings.

### `_ZN21CmnViewFeatureManager17isPanelAspect16_9Ev` (0x002FB768, 30 B)

Helper `0x19D9E0` loads `FeatureManager::TARGET_SETS_val` through GOT slot
`0x94CA74` and returns its byte at `+0x86`. The function returns 1 for byte
value 2 via the explicit comparison. For other values, `rsbs` sets carry
exactly when `byte - 4` is zero. The following `adc` adds that carry to
the sum of `byte - 4` and its negation, so it returns 1 for byte value 4
and 0 for every other value on this path.

### `ViewShootingInfoDispToInstance` (0x00163310, 36 B)

The factory calls `operator new(0x1AC)` (PLT `0x14F254`), forwards the saved
`r1` to the constructor at `0x163154`, and returns the object pointer. If
the constructor throws, the cleanup path calls `_ZdlPv` (PLT `0x150794`)
and `__cxa_end_cleanup`. The constructor runs
`ViewBaseProduct::ViewBaseProduct(ViewManager*)` (PLT 0x156298, r1 forwarded) and
`WrapperSettingUtil::WrapperSettingUtil()` (PLT 0x153A34) on `this+0x140`, then
installs three vtable pointers from GOT slot `0x949AEC` (`R_ARM_RELATIVE` raw
`0x8DD128`, the `20ViewShootingInfoDisp` RTTI block at 0x8DD2BC/0x667365): `[this] =
vt+8`, `[this+0x28] = vt+0x170`, `[this+0x140] = vt+0x180`, and finally
`View::setModelRequest(false)` (PLT 0x152C64).

## Aspect-table and tag legs (subagent reports, spot-verified)

- `0x77D090..0x77D74F` (.rodata): 54 rows × 4 f64 {x,y,w,h}, indexed
  `table + 0x120*group + (row<<5)`. The `CmnViewAfDraw` AF-drag boundary
  checker at `0x2C1804` reads this table. The checker is called from
  `setCoordinatesOnVdfForDrag`/`setDragBeganInfotoVDF`/`setDataforFlexNCenter`.
- E0754's converter-table attribution is superseded. The converter at `0x2CC9B0` uses `0x785158`.
  `CmnViewFocus::doConvertCoordOsdtoYuv` reads the table through the
  `.bss` pointer `0xB2B530` and GOT slot `0x94D814`. The constructor path
  `0x2CC6D8` → `0x2CC5E4` sets the pointer in each
  `WrapperSettingUtil::getSetType` branch. Seven converters in the
  `0x2CC9B0..0x2D1747` family read it. The forward conversion uses
  `newX = (x-row.x)*640.0/row.w*10+0.5` and
  `newY = (y-row.y)*480.0/row.h*10+0.5`. The inverse is
  `doConvertCoordYuvToOsd` at `0x2CCD20`.
- `0x7C35B4` (.rodata): u32 {x,y,w,h} rect blocks read by the widget-geometry family
  0x4F5A0C/0x4F593C/0x4F5ECC (+callers 0x4FA364/0x4FD784); the 31-row knob table at
  0x7C398C feeds the same family; no reader touches `0x77D090`, `0xB2B530` or any
  `.uxc` resource name (`image_*` strings do not exist in this image).
- `ACT_HISTRO` (single occurrence, format string at 0x7D1ACC): debug prefix of the
  ACT_Histogram-family widget cluster 0x518704..0x518A5A (`userWidgetUpdate`,
  `startTimer`, `stopTimer`, `onTimer`, `setForceDispState`) — ParamList +
  `InputService::getInputEventStatus` query path, `ux::core::ID` timer
  acquire/remove, `LayoutableWidgetBase::setDispState`.
- `ViewShootingInfoDisp` (string 0x667325, `toggleTbl is NULL` diagnostic): sole
  consumer 0x163DA0, the ActionCloseView toggle-table walker (dispatches through the
  `.bss` toggleTbl at 0xB2F88C via 0x2F1A88→0x40192C).

## Import bindings

- `_ZN11DefRootView18ActionEventMapBase13DispatchEventEm` (dynsym 606, `UND`)
  has one `R_ARM_JUMP_SLOT` at GOT address `0x9452EC` (`.rel.plt` entry 784).
  The ARM stub starts at `0x150DEC`. The Thumb veneer starts at `0x150DE8`
  and enters the ARM stub with `bx pc`. In `.text`, `BLX` instructions at
  `0x2A93FA`, `0x2A9494`, and `0x2A992C` call the ARM stub. The `B.W`
  at `0x2A942C` tail-branches to the Thumb veneer.
- `_ZN4View20GetEventDispatchModeEv` (dynsym 54, `UND`) has 26
  `R_ARM_ABS32` relocations and zero `R_ARM_JUMP_SLOT` relocations.
  All 26 targets are vtable slots in `.data.rel.ro`, with addresses from
  `0x8DC374` through `0x94447C`.

## Confirmed / not claimed

Confirmed by reading: the four export bodies above (register flow, PLT targets, pool
constants, singleton storage and init value, TBB table and targets), the PLT
decoder's 2,433/2,433 slot agreement, both import bindings, the table layouts and
their reader sets, and the two tag-consumer clusters.

Not claimed: runtime behaviour (which mode value arrives at the TBB at runtime, which
`getOutputType` return maps to which table group), the exact ACT_Histogram subclass
owning the 0x5187xx cluster (no RTTI reloc links it), the link between the
`ViewShootingInfoDispToInstance` export and fn 0x163DA0 (name-based only), any
`.uxc` resource binding for the tables, and any state above `DECOMPILED`. No
original bytes were executed in this slice.

## Ledger

9 rows promoted in `docs/viewunified2-map/shards/V2A_panel_aspect_disp.json` with
this record's E-id (4 exports + 2 imports + 2 tags + the `panel-aspect-tables-abi` contract); the V2A `functions` block moves
`unmapped 181 -> 177, decompiled 0 -> 4` (total 181 unchanged).
