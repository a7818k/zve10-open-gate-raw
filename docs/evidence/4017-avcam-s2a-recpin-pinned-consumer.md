# E4017 - S2A `RECPin` pinned consumer, true function and bounded replay

- **Date:** 2026-11-30
- **Status:** `verified` (static re-derivation plus a bounded Unicorn replay inside the image; no camera, no runtime)
- **Slot:** Shard `2A` (`docs/avcam-map/shards/S2A_mode_sequencer.json`), item `RECPin`
- **Predecessor:** E4013 pinned the `RECPin` string site on `dd8f8d0c` and left the true
  entry, the function extent, the geometry source and the sink open. This record closes
  those four and replays the function.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| ORIL base | `0x635c6000`, file 16,803,048 bytes (`0x635c6000..0x645cc4e8`) |
| Index | `loop/scratch/avcam-map/avcam_map.sqlite` |
| Disassembler / emulator | capstone 5.0.7 (Thumb), Unicorn 2.1.4 |
| REA evidence | `ev_64655e21bc325dd226338df56ce0e8d3c03ce568dc82d062e0058cb314aec441` (`rea xrefs 0x63939b24`) |
| REA evidence | `ev_40949a3143af260ad2bd39a117ee42470db93fcfcfd9aab612350e8f3991904f` (`rea xrefs 0x6393a7ac`) |

The `90d515cf...` notes in the shard describe another image and are not used here.

## 2. The index row `0x6393a7ac` is not a function

`0x6393a7ac` is **word 74 of the 92-word first literal pool**
(`0x6393a688..0x6393a7f8`) of the function that starts at `0x63939b24`:

- bytes at `0x6393a7ac` are `d4 b5 a3 00`, i.e. the literal `0x00a3b5d4`, which decodes
  as `push {r2,r4,r6,r7,lr}` — the halfword that seeded the false entry;
- that literal is loaded by `ldr r1,[pc,#0x340]` at `0x6393a468` and resolved by
  `add r1,pc` at `0x6393a46c` to `0x64375a44`, a data object;
- `rea xrefs 0x6393a7ac` returns exactly one reference, `0x6393a468` (a literal load),
  and no code pointer, table row or branch target (`ev_40949a31...`);
- the pool words are literals of `0x63939b24` (119 of the 122 are resolved by `ldr [pc]`
  + `add pc` pairs, 3 are loaded as raw constants), and execution crosses the pool by
  branch: `beq.w 0x6393a7f8` at `0x6393a62e`, `b 0x6393a814` at `0x6393a656`,
  `0x6393a66e`, `0x6393a686`;
- the index itself shows the split: function `0x63939b24` is listed with size 3208
  (`0x63939b24 + 0xc88 = 0x6393a7ac`), and the remaining pool words
  `0x6393ac74` / `0x6393ac78` became the 4-byte and 28-byte "functions".

**True function:** entry `0x63939b24` (`push.w {r4-r11,lr}; sub.w sp,sp,#0x6f0;
sub sp,#4`), body code `0x63939b24..0x6393a688` and `0x6393a7f8..0x6393ac00`,
literal pools `0x6393a688..0x6393a7f8` (92 words) and `0x6393ac04..0x6393ac7c`
(30 words), `pop.w {r4-r11,pc}` at `0x6393ac00`. Span `0x63939b24..0x6393ac7c` =
**4440 bytes (`0x1158`)**, 1419 instructions. A literal ledger of the two code ranges
finds **125 `ldr [pc]` sites over the 122 pool words**: 119 words are resolved by
`ldr [pc]` + `add pc` pairs and 3 are read as raw constants (`0x6393a77c` = `0x4a38`,
`0x6393a790` = `0x747c`, `0x6393ac04` = `0x008f013a`, six load sites between them).
24 of the pairs resolve to a string, **22 distinct strings**. Two FATAL messages
(four pairs) name the source file: `FW: FATAL! %s:%d` (`0x63f10d56`) and
`SyncYCOut.cpp` (`0x63f2fd42`), so the body is the YC-out / PIN sync routine.

## 3. The `RECPin` consumer

1. **Slot loop selects `r5`.** `movs r5,#0` at `0x6393a2ce`, `r8 = 0x643761b0`
   (`add r8,pc` at `0x6393a2d6`), loop head `0x6393a2d8`, `r5 += 1` at `0x6393aa96`,
   `r6 += 0x1c` at `0x6393aa98`, `r8 += 0x3c` at `0x6393aa9c`, `cmp r5,#4` /
   `bne.w 0x6393a2d8` at `0x6393aa9a`/`0x6393aaa0`. The same slot index picks the
   text: `0x6393a308` `EE  PIN_OUT_STATE`, `0x6393a312` `REC PIN_OUT_STATE`,
   `0x6393a31a` `PROXY PIN_OUT_STATE`, `0x6393a322` `4K EE PIN_OUT_STATE`.
   **Slot 0 = EE, 1 = REC, 2 = PROXY, 3 = 4K EE.**
2. **Geometry source.** `0x643761b0` is a 4 x `0x3c` record array in `.bss` (all zero in
   the image file), indexed by slot: slot 1 record = `0x643761ec`, slot 2 = `0x64376228`.
   The REC block hard-codes the slot-1 field offsets, the PROXY block slot 2:
   `+0x5c/+0x5e/+0x50/+0x52` = slot 1 `+0x20/+0x22/+0x14/+0x16`,
   `+0x98/+0x9a/+0x8c/+0x8e` = slot 2 `+0x20/+0x22/+0x14/+0x16` — the same four
   fields the generic `[EE(%d) Pin]` line prints for the current slot.
3. **Guards (all three must hold).**
   - `bl 0x63d4f3ba` at `0x6393a8d6`; that 12-byte leaf is
     `subs r0,#1; cmp r0,#1; ite hi; movhi r0,#0; movls r0,#1` — **1 iff the index is
     1 or 2**; `beq 0x6393a952` at `0x6393a8dc` skips the block otherwise.
   - `ldrsb.w r3,[sb,#3]; cmp r3,#0; bge 0x6393a952` (`0x6393a8de..0x6393a8e4`):
     the **sign bit (bit 7)** of byte `+3` of the object `sb` must be set. `sb` is
     loaded at `0x6393a60c` as `*(0x645c1798 + 0x4a38) = *(0x645c61d0)`, the same
     global context pointer the rest of the loop reads.
   - `cmp r5,#1; bne 0x6393a906` (`0x6393a8e6`/`0x6393a8e8`) selects `RECPin`; the
     `cmp r5,#2` pair at `0x6393a906`/`0x6393a908` selects `PROXYPin`.
4. **Report.** `ldr 0x6393a900` (pool `0x6393ac28` = `0x005f56ee`) + `add r0,pc`
   `0x6393a902` → `0x63f2fff4` `FW: [RECPin] vx[%d] vy[%d] rx[%d] ry[%d]`
   (the only `string_tag` row for the tag; the census finds exactly this one site).
   Operands are the four halfwords above, with `B 0x6393a924` → `bl 0x6394ec5c`.
   PROXY prints `0x63f3001d` `FW: [PROXYPin] ...` through the same `bl`.
5. **Sibling formats in the same body (24 string-load pairs, 22 distinct).** `EE  PIN send err_code`
   `0x63f2fe5d` (`0x6393a646`), `REC PIN send err_code` `0x63f2fea5` (`0x6393a658`),
   `PROXY PIN send err_code` `0x63f2fedf` (`0x6393a670`), `4K EE PIN send err_code`
   `0x63f2ff1b` (`0x6393a7f8..0x6393a80a`), `[EE(%d) Pin]` `0x63f2ff57` (`0x6393a83e`),
   `CRT:...-TRS:...-DLY:...RecSts:...` `0x63f2ff84` (`0x6393a850`) and `0x63f30048`
   (`0x6393a92e`), `send%d CRT:0x..` `0x63f2ffc2` (`0x6393a8ba`), `SendYCPin[%d] is
   error %x!` `0x63f30091` (`0x6393aa64`), `EV SYNC_EE_PIN_START` `0x63f3007c`
   (`0x6393aa0e`), `Can't get sds mem %d` `0x63f2fe44` (`0x6393a34a`), `PIN_OUT_STATE
   is not READY` family `0x63f2fda8/fdce/fdf4/fe1c`, plus `PIN_YC_FACE` and FATAL text.
6. **Where the text goes.** `0x6394ec5c` is a **separate entry 0x20 bytes after
   `0x6394ec3c`**: `0x6394ec3c` is its own 0x1c-byte function (`0x6394ec3c..0x6394ec58`)
   followed by its 4-byte literal `0x00a29dc2` at `0x6394ec58`, and the index row for
   the second entry is 4 bytes late (`0x6394ec60`, while the body starts `0x6394ec5c`).
   `0x6394ec5c` saves `r0-r3`, `memset`s a 0x81-byte stack buffer (`0x63ac8054`),
   formats with `0x63ace2fc` (vsnprintf), then posts the same buffer twice through
   `0x6394e4e4` with level **1** (`0x6394ec90`) and level **3** (`0x6394ecaa`).
   `0x6394e4e4` allocates a `len+0x20` record from pool id `0x008f013a` with
   `0x635dd534`, fills `{u16 2, u16 3, level@+4, len@+8, text@+0x18}` (copy
   `0x63ac7970`), and posts it with `0x635dd470`. So the line is **queued**, twice per
   occurrence, and **the local chain does not print it**: both `0x635dd534` and
   `0x635dd470` dispatch indirectly through `obj = *(0x645c1798 + 0x6964)`
   (`obj+0x14` vtable, slots `+0x1f0` and `+0x1d4`), so the sink is chosen at run time
   and is not established here ("OS object" is a label for that pointer, not proven).
7. **Callers.** `bl 0x63939b24` at `0x63907f7a` in `0x63907d00` (1768 B; the call is
   guarded by `bl 0x63d4f420` at `0x63907f72` + `cbnz r0` at `0x63907f76` (no `cbz`), with
   `mov r0,r4` at `0x63907f78`), and a **tail call** `b.w 0x63939b24` at `0x63930a5a`
   whose index row `0x63930a3a` (50 bytes) starts **6 bytes late**: the body begins at
   `0x63930a34` with the `r3`/`r2` setup that precedes `push {r4,lr}` at `0x63930a3a`,
   so the real span is `0x63930a34..0x63930a5a`. It passes `r0 = 0x64369140` from
   `0x63930a1c(1)` after the `[..+0x23] & 8` gate that logs `ALL::SndHFRPin`
   (`0x63f2ec5a`). The second site is **missing from `call_edge`** (which lists only
   `0x63907f7a`); `rea xrefs` finds both (`ev_64655e21...`). `0x63907d00` is in turn
   called from `0x639325c4` at `0x6393275e`.

## 4. Bounded av-cam-only replay

Method: the whole image is mapped at `0x635c6000`, plus a scratch context, stack and
null page; no external file, driver or MMIO model is used. Execution starts at
`0x63939b24|1` with `r0` = a two-level context object and stops at the `pop`.
Every out-of-body `BL/BLX` target is stubbed (default `r0 = 0`, per-scenario table
overrides); `0x63d4f3ba`, `0x639393d4` and `0x639393e8` run **natively** because they
are leaves inside the image (the `0x639393d4` table byte `*(u8*)(0x63e31efc + i)` is
real). Seeded values: state words `0x643761a0[0..3]`, the four geometry records at
`0x643761b0` (`rx=0x1000+k`, `ry=0x2000+k`, `vx=0x3000+k`, `vy=0x4000+k`),
`*(0x645c61d0) = sb` and the `sb+3`, `sb+0x44`, `sb+0x45` bytes.

Branch accounting: a **conditional site** is any `b<cond>` (including `.w`) plus
`cbz`/`cbnz`; the body has **100** of them (72 + 28). The **67** unconditional `b`/`b.w`
sites are excluded from the conditional denominator; the `uncond b/b.w` column reports
**executed / 67** for them (execution count only, no taken/not-taken split).

| scenario | seed | insns | cond sites | uncond b/b.w |
| --- | --- | --- | --- | --- |
| S1 all ready | states 2, `sb+3=0x80` | 2329 | 75/100 | 20/67 |
| S2 all not ready | states 0, `sb+3=0x80` | 102 | 5/100 | 1/67 |
| S3 guard bit clear | states 2, `sb+3=0x00` | 2264 | 73/100 | 19/67 |
| S4 send error negative | `0x638b7e3x/7e4x` return -27 | 2136 | 66/100 | 18/67 |
| S5 send error positive | `0x638b7e3x/7e4x` return 5 | 2152 | 68/100 | 18/67 |
| S6 err text + EE line | states 2, `sb+3=0xc4` | 2497 | 78/100 | 23/67 |
| S7 `sb+0x44/0x45` set | states 2, both bytes 1 | 2461 | 75/100 | 20/67 |
| S8 sds mem missing | `0x63901950` returns 0 | 963 | 43/100 | 10/67 |
| S9 mixed states | states 2,0,0,0, `sb+3=0x82` | 1359 | 76/100 | 20/67 |

Union: **84 of 100 conditional sites** (687 taken / 529 not-taken), **29 of 67**
unconditional `b`/`b.w` executed, 70 stub targets, 1358 stub calls.

**What the replay proves**

- S1 calls `0x6394ec5c` from `0x6393a924` twice, with
  `r0=0x63f2fff4, r1=0x3001, r2=0x4001, r3=0x1001, [sp]=0x2001` (slot 1) and
  `r0=0x63f3001d, r1=0x3002, r2=0x4002, r3=0x1002, [sp]=0x2002` (slot 2). The
  operands are exactly `vx=+0x20`, `vy=+0x22`, `rx=+0x14`, `ry=+0x16` of the slot
  record, in format order — the operand-order and field mapping of §3.2 is confirmed
  by execution, not only by reading.
- S3 (`sb+3` bit 7 clear) issues **no** `RECPin`/`PROXYPin` line: `0x6393a8e4` `bge`
  is taken **2 / not taken 10 in the union**; all 2 taken are in S3, where the site is
  **2 taken / 0 not taken** (the 10 not-taken come from the bit-7-set scenarios). The
  guard is the sign bit.
- S2 (all state words != 2) takes the `b.w` at `0x63939b8a` (to `0x6393abf8`) after 102
  instructions and returns via the `pop.w` at `0x6393ac00`: the function does nothing at
  all unless at least one slot state word equals 2.
- S9 (states 2,0,0,0, `sb+3=0x82`) prints `REC PIN_OUT_STATE is not READY 1`
  (`0x63f2fdce`), `PROXY ... 2` (`0x63f2fdf4`), `4K EE ... 3` (`0x63f2fe1c`) through
  `0x6393a32a` for slots 1-3. It **does** reach the geometry gate `0x6393a8d4` once
  (slot 0, the only state-2 slot), but `0x6393a8e6` and the log call `0x6393a924` get
  **0 hits**: slot 0 fails the `0x63d4f3ba` index gate and slots 1-3 never reach the
  block. A slot that is not state 2 cannot emit `RECPin`.
- S4/S5 cover the `SendYCPin[%d] is error %x!` branches. These are **union** counts:
  `0x6393a956` taken 4 / not taken 21, all 4 taken in S4 (`r2` = -27 < -0x1a);
  `0x6393a964` taken 4 / not taken 17, all 4 taken in S5 (`r2` = 5, `r7 != 0`).

**Every exercised stub** (70 of the 80 stubbed targets, call counts over all scenarios):
`0x635d9bb0` 8, `0x635d9e28` 8, `0x638b7800` 18, `0x638b782c` 9, `0x638b784c` 9,
`0x638b7880` 9, `0x638b7e38` 7, `0x638b7e4c` 6, `0x638b7e60` 6, `0x638b7e74` 6,
`0x63901950` 29, `0x63907ae0` 8, `0x63938c7c` 8, `0x6394ec5c` 47, `0x63aa0dc8` 25,
`0x63aa0de0` 25, `0x63aa0ea4` 13, `0x63aa0ebc` 13, `0x63aa0f34` 25, `0x63aa0f4c` 25,
`0x63aa0f80` 13, `0x63aa0f98` 13, `0x63aa0fcc` 25, `0x63aa0fe4` 25, `0x63aa1018` 25,
`0x63aa1030` 25, `0x63aa1060` 13, `0x63aa1078` 13, `0x63aa10f0` 25, `0x63aa1108` 25,
`0x63aa1188` 13, `0x63aa11a0` 13, `0x63aa12f4` 25, `0x63aa130c` 25, `0x63aa1510` 25,
`0x63aa1528` 25, `0x63ac8054` 25, `0x63ce2f7e` 4, `0x63ce38da` 29, `0x63ce38e8` 42,
`0x63ce38fe` 29, `0x63d0f56c` 48, `0x63d4c566` 9, `0x63d4f3ac` 5, `0x63d4f3c6` 8,
`0x63d51e0c` 14, `0x63d51e38` 4, `0x63d51fea` 25, `0x63d51ff0` 25, `0x63d5202e` 55,
`0x63d98044` 25, `0x63d980c8` 13, `0x63d98154` 25, `0x63d98192` 13,
`0x63d981be` 25, `0x63d9822a` 25, `0x63d983f2` 13, `0x63d98444` 25,
`0x63d984d4` 13, `0x63d985be` 25, `0x63d98ad0` 25, `0x63d98ae8` 25,
`0x63d98b00` 25, `0x63d98b30` 25, `0x63d98b48` 25, `0x63d98b60` 25,
`0x63d98bb4` 13, `0x63d98bc0` 13, `0x63d98bcc` 13, `0x63d98bf0` 13.

**Unreached conditional sites (16 of 100), i.e. not established here:**
`0x63939b6e` (`cbz`), `0x63939c72`, `0x63939c7c`, `0x63939f7c`, `0x6393a05c`,
`0x6393a060`, `0x6393a08a`, `0x6393a08c` (`cbz`), `0x6393a09e`, `0x6393a0b6` (`cbz`),
`0x6393a0ba`, `0x6393a0e6`, `0x6393a170`, `0x6393a186`, `0x6393a9f4` (`cbnz`),
`0x6393abb2`. They are the `PIN_YC_FACE` error/geometry paths
(`0x63939c72..0x6393a186`), the event-buffer check at `0x6393a9f4`, the prologue
`cbz` at `0x63939b6e` and the mode switch at `0x6393abb2`.

## 5. Still open

- Units and sign of `vx/vy/rx/ry`; nothing in the body converts them.
- Who fills `0x643761b0 +0x14/+0x16/+0x20/+0x22` per slot, and what state value 2
  (as opposed to any other value) means. The body only tests `== 2`.
- Which consumer drains the level-1/level-3 records posted by `0x6394e4e4`: both
  `0x635dd534` and `0x635dd470` dispatch through `obj = *(0x645c1798 + 0x6964)`
  (slots `+0x1f0` / `+0x1d4`), so no writer is reachable in-image and the dispatch
  target is not identified ("OS object" is a label, not proven).
- `[sb+3]` bit 7, bit 2, bit 6 and `sb+0x44/0x45` semantics; `r7` error codes
  (`-0x1a`, `-0x19`, 0) are only tested, not named.

**No `SPEC_READY`:** the 133 `BL/BLX` sites of the body reach 83 distinct targets, of
which 3 run natively, so **80 distinct targets are stubbed and 70 exercised**; with
84/100 conditional sites covered, so the `stub_hits == []` condition of E4001/E4005/E4010 is not met. The item
stays `DECOMPILED`.

## 6. Reproduction

Scratch (gitignored, `loop/scratch/s2a-ship/`): `replay_recpin.py` (Unicorn
harness, 9 scenarios), `literals_recpin.py` (125-load / 119-pair literal ledger),
`replay_recpin.json`, `literals.json`, `replay_recpin.log`.

```bash
python3 loop/scratch/s2a-ship/literals_recpin.py
python3 loop/scratch/s2a-ship/replay_recpin.py
python3 loop/tools/avdis.py range 0x63939b24 0x63939be0 --limit 0
python3 loop/tools/avdis.py range 0x6393a8d4 0x6393a950 --limit 0
```

## 7. Conclusion

On `dd8f8d0c` the `RECPin` string `0x63f2fff4` is consumed inside the true function
`0x63939b24..0x6393ac7c` (4440 bytes), slot 1 of a four-slot PIN loop whose geometry
comes from the `.bss` array `0x643761b0` (`vx=+0x20`, `vy=+0x22`, `rx=+0x14`,
`ry=+0x16`), gated by `0x63d4f3ba(index) != 0` and `sb+3 < 0`, and queued twice through
`0x6394ec5c` → `0x6394e4e4`. The index row `0x6393a7ac` is a literal-pool word, the
`call_edge` table misses the tail call at `0x63930a5a`, and the replay confirms the
operand order, the sign-bit guard and the state-2 precondition. State unchanged:
`DECOMPILED`.
