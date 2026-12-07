# E4022 - S2A `seq_panoramaParallelStitch`: eleven error gates, status map and state machine

- **Date:** 2026-11-30
- **Status:** `verified` (offline static decode of the pinned image; no replay, no runtime, no camera)
- **Slot:** Shard `2A` (`docs/avcam-map/shards/S2A_mode_sequencer.json`), item `seq_panoramaParallelStitch`
- **Predecessor:** E4013 re-baselined the 12 string sites on `dd8f8d0c` and named the four open
  questions. E2347/E0782 carry the older replay text. This record answers those four
  (callee semantics and error map, state machine, sink destination, the double report) and
  keeps the item `DECOMPILED` for the reasons in section 9.
- **Ledger:** `docs/avcam-map/seq-parallel-stitch-map.jsonl` (28 rows: 1 meta, 12 gates,
  12 phases, 2 status rows, 1 sink row).

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Base | `0x635c6000` |
| Function | `0x638cc738`, index size 3020 B |
| Read window | `0x638cc738..0x638cd304`: code to `0x638cd14a`, literal pool from `0x638cd14c` (last referenced word `0x638cd300`) |
| Call surface | 68 `BL/BLX` sites, 26 distinct callees (`call_edge`) |
| Sole caller | `0x638c9404` at `BL 0x638c96f0` |
| REA evidence | `ev_309b942b625e6ebabeb0f4854a6b4a831ac327930ee06dcd1807ce9ec63f6976` (`rea xrefs 0x638cc738` returns exactly `0x638c96f0`) |
| Disassembler | capstone 5.0.7 Thumb, `loop/tools/avdis.py` |
| Decompiler | one-off Ghidra export `loop/scratch/avcam-map/decomp-dd8f8d0cc74a/638c/638cc738.c` (used only as a reading aid) |

The caller reads its request from a record at `r5` and passes
`param_1 = u32[r5+0x10]` (32-bit `ldr` at `0x638c96ee`), `param_2 = u8[r5+0x14]`,
`param_3 = u8[r5+0x15]`, register `r3 = u8[r5+0x1a]`, then seven words and one halfword on the
stack (`u8[r5+0x1c]`, `u8[r5+0x1e]`, `[sp+0x50]`, `[sp+0x58]`, `r6`, `fp`, `[sp+0x54]`,
`u16[r5+0x98]`) at `0x638c96c8..0x638c96f0`. So the nine in-stack pointers below are caller
objects, not internal state.

**Index observations seen while reading** (reported, not repaired):

- the row `0x638cc738`+3020 ends at `0x638cd304` and does contain its whole literal pool,
  including `0x638cd2fc` (`0x00653f57`, `LDR` at `0x638cd138`) and `0x638cd300`
  (`0x006539d1`, `LDR` at `0x638cd13e`); there is no size defect here;
- the log sink `0x638ca678` is not a whole row: its first four bytes (`push {r0,r1,r2,r3}`) sit
  in the 528-byte row `0x638ca46c`, which merges the family of 0x44-byte descriptor stubs
  (`0x638ca46c`, `0x638ca4b0`, `0x638ca4f4`, `0x638ca538`, `0x638ca57c`, `0x638ca5c0`,
  `0x638ca604`; `0x638ca5fc` is a literal and `0x638ca606` is mid-stub), and the rest of the
  sink is the separate split-prologue row at `0x638ca67c`;
- five of the callees are mid-row entries with their own registers: `0x63d3cc62` and
  `0x63d3cc76` live in row `0x63d3cbea` (406 B), `0x63d3c97a` in row `0x63d3c95c` (78 B),
  `0x63d3c8d6` in row `0x63d3c6b0` (554 B), `0x638c7a28` in row `0x638c797c` (238 B); gate 1
  `0x63d3d1cc` is a 22-byte entry inside the 74-byte row `0x63d3d198` (52-byte body). Calling
  the row instead of the entry would pass the wrong arguments.
- `0x63d3c3d8` is a 4-byte `b.w 0x63d3d058`, not a 20-byte thunk.

## 2. The eleven gates at a glance

`r0` always carries the format, `r1` the code, `r2` `still_seq_panoramaStitch.cpp`
(`0x63f20b17`), `r3` the line; every gate ends in the same formatter (section 6).

| # | Gate (message text) | Call site(s) | Callee(s) | Line | Status | Log site / format |
| --- | --- | --- | --- | --- | --- | --- |
| 0 | entry (silent) | `0x638cc766` | `0x638c916c` | - | `0x520000` (`|code`) | none |
| 1 | `getJPGListI` | `0x638cc7b2` | `0x63d3d1cc` | `0x144` | `0x410000` | `0x638cc7fe` / `0x63f20b99` |
| 2 | `setStitchImageObjectInfo` | `0x638cc7e4` | `0x638cb8a0` | `0x14c` | `0x410000` | `0x638cc7fe` / `0x63f20bd6` |
| 3 | `DecodeControl` | `0x638cc856`, `0x638cc86e`, `0x638cc944` | `0x63d3cc76`, `0x638ca730`, `0x638cc1e8` | `0x155` | `0x420000` | `0x638cc95e` / `0x63f20c20` |
| 4 | `SRotateControl` | `0x638cc990`, `0x638cc9d6`, `0x638cc9f0`, `0x638cca0a`, `0x638cca98` | `0x63d3cbea`, `0x63d3d198`, `0x63d3cc76`, `0x638ca730`, `0x63d3c3a8`->`0x638cabf4` | `0x160` | `0x480000` | `0x638ccab6` / `0x63f20c5f` |
| 5 | `StitchControl` | `0x638ccacc`, `0x638ccafc`, `0x638ccb40`, `0x638ccbd4`, `0x638ccc08` | `0x63d3cc62`, `0x63d3cbea`, `0x63d3d198`, `0x63d3c3fc`, `0x63d3c3e8` | `0x169` | `0x4b0000` | `0x638ccc22` / `0x63f20c9f` |
| 6 | `wai_flg` | `0x638ccc3c` | `0x635dcff0` | `0x177` | `0x4e0000` | `0x638ccc84` / `0x63f20cde` |
| 7 | `clr_flg` | `0x638ccc4c` | `0x635dcfd4` | `0x184` | `0x4e0000` | `0x638ccc84` / `0x63f20d17` |
| 8 | `Decode Interrupt` | `0x638cccb2`, `0x638cccbe` | `0x63d3cb98`, `0x63d3c97a` | `0x18f` | `0x430000`/`0x440000` | `0x638cccda` / `0x63f20d50` |
| 9 | `SRotate Interrupt` | `0x638ccd1e`, `0x638ccd36`, `0x638ccd42` | `0x63d3cbc2`, `0x63d3cb98`, `0x63d3c97a` | `0x19a` | `0x490000`/`0x4a0000` | `0x638ccd56` / `0x63f20d92` |
| 10 | `Stitch Interrupt` | `0x638ccd96` .. `0x638ccf50` (10 sites) | `0x63d3c97a`, `0x63d3cc62`, `0x63d3cbea`, `0x63d3cbc2`, `0x635dcfd4`, `0x63d3c3d8`, `0x635dcff0` | `0x1a4` | `0x4c0000`/`0x4d0000`/`0x400000` | `0x638ccf64` then `0x638ccf6a` / `0x63f20fd8` |
| 11 | `cmp_getBackStitchParam` | `0x638ccf8c` | `0x63d3c8d6` -> `0x638c7a28` | `0x1b8` | none (raw code) | `0x638ccfa0` / `0x63f2101a` |

The gate **name** is attached to the message text only: `av-cam.bin` has no symbol table, so
"this call is `getJPGListI`" is an inference from the format string, not a proof. For gate 3 and
gate 4 the message covers a small chain of callees, so the name belongs to the phase, not to one
address. All other attributions here are read from code.

## 3. What each callee does (read, not inferred)

**`0x63d3d1cc` (gate 1, 22 B).** `r3=[r2+4]; cmp r1, r3-1; bhi -> 0x63d3d1de (return 1)`;
otherwise `r0[0] = r1 + [r2+8]`, return `0`. A list-index bounds check that maps an entry field
to a byte. Nothing else.

**`0x638cb8a0` (gate 2, 2376 B).** Uses the same 6-byte list stride as the caller
(`mla r3,#6,[sp+0x164],[sp+0x160]` at `0x638cb8be`), reads `u16[entry+2]` and `u16[entry+4]`,
builds a 0x58-byte descriptor block, mode 4 replaces the geometry through `0x638cb7f4`
(`0x638cb8f8..0x638cb90c`), copies 6 words into `*(0x6434ad98)+8`, calls `0x63d3c944`
(`0x638ca904`), `0x63d3c932` and `0x63d3c95a` (one site each), 7 memsets (`0x63ac8054`), 21 calls
of the 16-bit align-up helper `0x63d3c9a8` (17) / `0x63d3c9ca` (4) — both divide through the
clz-based unsigned divide at `0x635d9bb0` — and 8 record stores through `0x63d3c8f6`. Every error
exit funnels to `0x638cc1b4`. **Read: head `0x638cb8a0..0x638cb960`
plus the 40-site call ledger; the remaining ~0x880 bytes were not decoded instruction by
instruction, so the descriptor layout it builds is only partly described.**

**`0x638cc1e8` (gate 3, 160 B, read in full).** Zero-tests `u16[hdr+0x1c/0x1e/0x24/0x26]`; if any
is zero it calls the caller's callback `[sp+0x58]` (`0x638cb86d`) with `(hdr, 0)` and returns 0
(`0x638cc20a..0x638cc214`). Otherwise `0x63d3c8f6(hdr)`, `0x63d3c204(r8, sb+0x10, &local, [0x6434ad8c])`,
`0x63d3c208(...)` (thunk to `0x638ca948`), and on failure it logs its own
`[seq_panoramaClippingDecode] cmp_decode Err` (`0x63f20adb`) at `0x638cc264..0x638cc266` line
`0x767` and returns that code; on success it calls the callback with `([hdr], 0)`.

**`0x63d3cc76` / `0x63d3cc62` / `0x63d3cbea` / `0x63d3cb98` / `0x63d3cbc2` (ring API).**
A ring object is `{+0 base, +4 ?, +8 read, +0xc write, +0x10 count}`.
`0x63d3cc62(ring,&count)` returns 1 for a null argument and else stores `[ring+0x10]`.
`0x63d3cc76(ring)` returns 1 only for a null ring; otherwise it resets read and write to base when
the ring is empty and the count is zero. `0x63d3cbea(ring,n,&ptr,&hdr,&extra)` pops up to `n`
entries of 20-byte header (`ptr = [ring+8]`, `hdr = ptr+0x14`, `hdr[4] = [ptr+0x10]`, two words
copied from `[ptr+4]`), advancing the read pointer through `0x63d3caf6`; it returns 1 for a null
argument or the `0x63d3caf6` code. `0x63d3cb98(a,b)` and `0x63d3cbc2(a,b)` move one produced slot
between two objects (`[a+0xc]`, `[a+8]`, `[a+0x10] ± 1`), returning 1 for a null argument.

**`0x638cabf4` (gate 4, 116 B, read in full).** Returns 1 when `u16[r0+0x24]` or `u16[r0+0x26]`
is zero; else allocates 0x50 bytes from pool `0x0061003c` through `0x635dd534` (`0x638cac10`),
builds two 0x18-byte parameter blocks with `0x63d3cf76`, calls `0x638c7284` with the callback
`0x638cb80d` and then `0x638cabdc`, and returns through the shared mapper `0x638cac50`
(`cmp r0,#6; bhi 0x20; else table 0x63e31b18[r0]`).

**`0x63d3d198` (gates 4 and 5, 74 B).** Fills a 3-byte parameter `{0, 0x80, 0x80}` and calls
`0x638c8d18(r0, &param, r1+0x10, 3, 0)`; on failure returns
`0x63d3c97a(0x530000, code)` — so a `0x53xxxx` status can reach the caller from inside this gate
and `0x63d3c97a` then keeps it instead of the gate's own class.

**`0x635dcff0` / `0x635dcfd4` (gates 6 and 7, OS externals).** Both load
`obj = *(0x645c1798+0x6964)`, then `[obj+0x14]`, and `blx` slot `+0xa4` (`wai_flg`) or `+0xa0`
(`clr_flg`). The vtable is installed at run time. **These are OS/UIPC services and are not
decidable from `av-cam.bin` alone**; the same holds for `0x635dd534`, `0x635dd470`, `0x635dd4a8`
and therefore for the whole log sink (section 6).

**`0x63d3c3d8` (gate 10, stop/cancel).** 4-byte `b.w` to `0x63d3d058`, which calls `0x638c78f0`
(a 0x2c-byte request built from `0x63ac8054`/`mvn #0x7f`/`bfi`), and on failure to
`0x638cac50`. `0x638c7a28` (gate 11, 30 B, read in full) returns 6 for a null pointer, else copies
`[0x64349da4+4/+0x24/+0x34/+0x38]` into `r0+4/+0x24/+0x34/+0x38` and returns 0.

## 4. Status algebra: `0x63d3c97a` (44 B, read in full)

```
tst r0,#0xff000000 ; bne -> mask=0xff000000
tst r0,#0x00ff0000 ; bne -> mask=0x00ff0000
ands r2,r0,#0x0000ff00 ; if nonzero mask=0xff00
tst mask,r1 ; if the callee code does not already carry that class -> return r1|r0
```

So each gate returns `merge(gate_status, callee_code)`: the printed value (`r1` at the log) is
the raw callee code, the **returned** value is the merged one. The three interrupt exits
(`0x638ccfae`) log and return that merged value without a second merge; gate 11 returns the raw
code because no merge is applied on its path.

Status map actually returned by this function: `0x410000` (gate 1 and 2), `0x420000` (3),
`0x430000`/`0x440000` (decode pending / decode release), `0x480000` (4), `0x490000`/`0x4a0000`
(rotate pending / rotate release), `0x4b0000` (5), `0x4c0000`/`0x4d0000`/`0x400000` (stitch
state word 4 / stitch ring / stop-cancel), `0x4e0000` (6 and 7, code always `0x20`), `0x520000`
(entry), `0x4f0000` (back-stitch end status, message `0x63f21062`
`[panoramaSRotateLeftStitchImage][Debug] End  err`, not a tag string), plus `0x530000` produced
inside `0x63d3d198` and the fixed code `0x20` at seven sites (five `mov r1,#0x20`, two
`mov r4,#0x20`).

## 5. State machine of `0x638cc738`

One `do/while(1)` at `0x638cc784` with the back edge `0x638ccf9c`. There is **no iteration
counter**: the only bound is the 20000-unit `wai_flg` timeout of each pass.

1. **Entry** (`0x638cc738..0x638cc77e`). `param_1-1 <= 1` (i.e. 1 or 2) requires
   `0x638c916c(…)` to return 0; the callee reads `*(0x645c1798+0x2dec)` bytes `+0x18`/`+0x1a`,
   uses `0x63d3c660` for mode 1, and writes a scaled count to `local_34`. Failure returns
   `0x520000|code` (merged at `0x638cd112`) with no message. Out of `{1,2}` the predicate is
   skipped. The halfword at
   `0x64438232` is overwritten with the u16 stack argument at `0x638cc780`.
2. **List ingest** (`0x638cc784`). Runs when `u16[arg9] > u16[0x644381b0]` and
   `*(0x6434ad98) == 0`. One list entry (6-byte stride, field at `+0`) goes through gate 1, then
   gate 2. `arg9` is `in_stack_00000014`: `u16[arg9]` is the count and `[[arg9]+4]` the array.
3. **Decode submit** (`0x638cc80c`). Runs when `*(0x6434ad98) == 1`, byte `0x644ac6e3 != 1` and
   `u16[0x644381b0] <= u16[0x6434ad9c]`. Allocates
   `u16[s+0x3c]*u16[s+0x3e]*2` bytes (`0x63d3c9ba` with align `0x1000`, `0x63d3c9d8` with
   `0x800000`), pops an entry through `0x63d3cc76`/`0x638ca730`, memsets two 0x58-byte blocks
   (`0x63ac8054`), memcpy 0x2e4 (`0x63ac7970`), sets `0x644ac6e3=1`, increments `0x644381b0`,
   then gate 3 with callback `0x638cb86d`.
4. **SRotate** (`0x638cc968`, `param_3 < 2` and `0x644ac6e4 != 1`). Pop, geometry check
   `u16[hdr] >= u16[0x64438236]`, property 3 via `0x63d3d198`, alloc + memcpy 0x2e4, set
   `0x644ac6e4=1`, `u16[0x64438236]++`, then gate 4 with callback `0x638cb80d`.
5. **Stitch** (`0x638ccac2`, `param_3 >= 2`, or `0x638cd120` when `0x644ac6e4 != 1`). Count from
   `*(0x6434ad90)+0x10`, per entry pop + geometry check + property 3 (only `param_3` in `{2,3}`),
   payload stored at `[hdr+0xd4]` and `u32[0x6434ad98+0xd8]`, `u16[0x64438234] = u16[hdr]+1`,
   `u16[0x64438238]++`, `0x63d3c3e4` per entry; after the loop `0x644ac6e4=1` and the mode
   submit (gate 5). An entry shorter than `u16[0x64438234]` breaks out to the flag wait.
6. **Flag wait** (`0x638ccc2c`). Gates 6 then 7 on flag id 14 with bits 25/26/27. The raw result
   stays in `local_30`.
7. **Decode done** (bit 25). Pending word `[0x6434ad84]` must be zero, then `0x63d3cb98` releases
   the decode slot and clears `0x644ac6e3` and `*(0x6434ad98)`.
8. **Rotate done** (bit 26, `param_3 < 2`). Pending word `[0x6434ad94]` must be zero, then
   `0x63d3cbc2` + `0x63d3cb98`, then `0x644ac6e4=0`.
9. **Stitch done** (bit 27). Clears bits `0x41` of `*(0x6434b080)`; `== 4` takes the `0x4c`
   path, else the ring is drained (`0x63d3cc62` count, `0x63d3cbea` pop, `0x63d3cbc2` release,
   break when `u8[data]+1 > count`); bit 0 sets `0x644ac6e2=1`, `0x644ac6e4=0`; bit 6 with
   `param_3 < 2` runs the stop/cancel handshake (`0x63d3c3d8`, `wai_flg` 0x8000000 with timeout
   `-1`) and, if `*(0x6434b080) == 2`, clears `0x644ac6e4`.
10. **Exit or repeat** (`0x638ccf7a`). If `0x644ac6e2 == 0`, `local_30 = 0xf1ffffff` and the loop
    restarts; every gated error path returns before this test. Otherwise gate 11 runs; on success the function writes 7 fields into `arg10`
    (`+0x4a/+0x4c/+0x50/+0x52/+0x68/+0x54/+0x74`, `0x638ccfb4..0x638ccff8`), and when the end
    slot `*(0x6434ad94)` is zero it writes **the eleven ordered fields** into `arg7`
    (`+0x18, +0x00, +0x1e, +0x20, +0x14, +0x22, +0x1a, +0x28, +0x24, +0x1c, +0x26` at
    `0x638cd0da..0x638cd0fe`, values from `u16[arg8+0x14/+0x1c/+0x24/+0x26]`,
    `[*(0x6434ad98)+0x2e4]`, `[sp+0x38]`, and constants 0 and 1), logs `[OK]` at `0x638cd144`
    line `0x1d3` and returns 0. A nonzero end slot returns `0x4f0000` after
    `0x63f21062` at `0x638cd108`.

Every other branch leaves the function (section 2). Phase order per pass is
ingest -> decode -> rotate *or* stitch -> flag wait -> interrupt handling; rotate and stitch
are mutually exclusive on `param_3 < 2`.

## 6. Where the text goes

`0x638ca678` (the sink, own prologue, first instruction `push {r0,r1,r2,r3}`) is

1. `vsnprintf` into a 0x81-byte stack buffer: `r1=0x81`, `r2=format`, `r3=&saved r1` (the
   varargs), `0x63ace2fc` at `0x638ca68a`; the length is clamped to `0x81` (`0x638ca692..0x638ca69c`);
2. allocate `len+0x20` bytes from pool `0x008f013a` with `0x635dd534(id, &ptr, len+0x20, 0)` at
   `0x638ca6a8`;
3. header at the record: `u16[+0]=2`, `u16[+2]=3`, `u32[+4]=1` (level 1), `u32[+8]=len`
   (`0x638ca6b2..0x638ca6c0`); the pool id `0x008f013a` is stamped at `record-4` by
   `0x638ca648` (8-byte helper `ldr r3,#0x8f013a; str r3,[r0,-4]`);
4. the 8-byte descriptor at `+0x10` is filled by `0x638ca46c`, which calls `0x635dd4a8` with id
   `0x00910042` and a 0x20-byte request (`word0=0x20`) and copies back two words;
5. `memcpy(record+0x18, buffer, len)` (`0x63ac7970` at `0x638ca6ce`), then
   `0x635dd470(0x008f013a, record)` at `0x638ca6dc`.

So the message leaves as a **pool-`0x008f013a` record with a 0x18-byte header and level 1**, the
same record shape E4017 established for the sibling helper `0x6394e4e4` (which posts levels 1
and 3). The three calls all dispatch through `obj = *(0x645c1798+0x6964)`, then `[obj+0x14]`,
slots `+0x1f0` (allocate), `+0x1dc` (descriptor) and `+0x1d4` (submit/release). **The consumer
(tag, queue or UIPC channel) is not decidable from `av-cam.bin`**: the vtable is written at run
time by code that is not in this image. Left open, and the reason the sink row of the ledger
carries `"external": true`.

## 7. The second report at `0x638ccf6a`

`0x638ccf64` is the shared sink of the whole bit-27 block. Nine error paths reach it, each after
computing `r4 = 0x63d3c97a(gate_status, code)` and each with its own `[StitchInterrupt]` message
and line:

| path | message | line |
| --- | --- | --- |
| state word `== 4` | `0x63f20dd5` | `0x602` |
| `0x63d3cc62` count fails | `0x63f20e0c` | `0x60b` |
| `0x63d3cbea` pop fails | `0x63f20e4a` | `0x61a` |
| null data header | `0x63f20e8b` | `0x621` |
| `0x63d3cbc2` release fails | `0x63f20ecc` | `0x645` |
| stop `clr_flg` fails | `0x63f20f0c` | `0x675` |
| stop/cancel fails | `0x63f20f3a` | `0x67d` |
| stop `wai_flg` fails | `0x63f20f6f` | `0x68a` |
| stop not applied | `0x63f20f9d` | `0x6a1` |

`0x638ccf64` logs that line, then `0x638ccf68: cbz r4` tests **the same value**. When it is
nonzero the code loads `0x63f20fd8` at `0x638ccf6a` and logs a second line,
`[seq_panoramaParallelStitch] Stitch Interrupt Err: 0x%08x : %s:%d`, line `0x1a4`, and returns the
value through `0x638ccfae`.

The two strings are different; the **status value is printed twice**. `r4` cannot be zero on any
of these paths: it is `0x63d3c97a(status, code)` with a nonzero class byte in `status`, and the
routine returns `code|status` unless the code already carries that class — in both cases nonzero.
So the guard at `0x638ccf68` is dead in practice and **every** stitch-interrupt failure prints the
specific `[StitchInterrupt]` line and then the tag-level line. That is the "second report after
`0x638ccf64` already logged": not two branches reaching one sink, but one sink followed by a
tag-level escalation of the same status.

## 8. Negative results

- No other reference to `0x638cc738` exists: `rea xrefs` returns only `0x638c96f0`
  (`ev_309b942b...`), matching `call_edge`.
- `0x638c916c` writes only `local_34`; it does not touch any of the three phase flags, so the
  entry gate cannot pre-satisfy a phase.
- The 11 error lines and the `[OK]` line are the only messages of this tag; the back-stitch end
  failure (`0x4f0000`) and the `0x520000` entry failure are silent/other-tag respectively.
- No `DECOMPILED` -> `SPEC_READY` claim: see section 9.

## 9. Still open (why the item stays `DECOMPILED`)

- **Runtime-dispatched callees.** `0x635dcff0`, `0x635dcfd4`, `0x635dd534`, `0x635dd470`,
  `0x635dd4a8` and `0x63d3c9a8`'s divide helper `0x635d9bb0` leave the image through
  `*(0x645c1798+0x6964)`/`*(0x645c1798+0x2dec)`. The flag-14 owner, the pool-`0x008f013a`
  allocator, the submit consumer and the meaning of ids `0x008f013a`, `0x00910042`, `0x0061003c`
  need the linked OS binaries (`liro.ko`, `osal_uipc.ko`, kernel), which are not on this server.
- **`0x638cb8a0` not read end to end** (2376 B): its descriptor layout and the 12
  `0x63d3c944/932/95a` calls are summarised, not proved.
- **Who writes the pending slots** `0x6434ad84` and `0x6434ad94`, and the meaning of state word
  values `4` and `2` at `0x6434b080`, of `*(0x6434ad98) == 1`, and of the bytes
  `0x644ac6e2/e3/e4`: nothing in this function writes the slots it tests.
- **Units** of the `wai_flg` timeout `20000`, of the align constants `0x1000` and `0x800000`, and
  of the `0x2e4` memcpy (the stitch image header size).
- **`0x638c7284`, `0x638c77c8`, `0x63d39112`** read only at their heads, so the geometry they
  submit is described by its arguments, not by its effect.

No replay was run for this record: the three OS-dispatched services would all be stubs, and the
`stub_hits == []` condition of E4001/E4005/E4010 cannot be met.

## 10. Reproduction

```bash
IMG=artifacts/qemu-a6400/inputs-a/av-cam.bin
python3 loop/tools/avdis.py range 0x638cc738 0x638cd304 --limit 0   # body + pool
python3 loop/tools/avdis.py func 0x638cb8a0                        # gate 2
python3 loop/tools/avdis.py range 0x63d3c95c 0x63d3c9aa --limit 0  # status algebra
python3 loop/tools/avdis.py range 0x63d3cbea 0x63d3cd80 --limit 0  # ring API
python3 loop/tools/avdis.py range 0x638ca678 0x638ca6e0 --limit 0  # sink
rea xrefs $IMG 0x638cc738                                          # ev_309b942b...
python3 loop/tools/avcam.py verify
```

Image SHA-256 for every address above:
`dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`.
