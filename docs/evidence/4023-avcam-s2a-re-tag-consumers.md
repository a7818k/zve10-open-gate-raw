# E4023 - S2A `RE`: the 33 consumers decoded, fourteen entry corrections and the compiled-out sink

- **Date:** 2026-11-30
- **Status:** `verified` (offline static decode of the pinned image; no replay, no runtime, no camera)
- **Slot:** Shard `2A` (`docs/avcam-map/shards/S2A_mode_sequencer.json`), item `RE` (30 strings, tags
  `[VDF][RE]`, `[VEF][RE]`, `[SFR][RE]`)
- **Predecessor:** E4013 re-baselined the 30 strings / 33 sites on `dd8f8d0c` and left five questions
  open: thunk reachability, the real log destination, vtable/object identity, VFC operand naming and
  `uniqueId` provenance, and why `SubsystemAccessorIf::SetMode` appears twice. This record answers
  them and keeps the item `DECOMPILED` for the reasons in section 10.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Base | `0x635c6000` |
| Strings / sites / functions | 30 / 33 / 15 |
| String-base rule | register-form `add r0,pc` reads `address_of_add + 4`, **not** 4-byte aligned |

The `add rd,pc` rule was checked on all 33 sites. Five sites (e.g. `add` at `0x6374a812`,
`0x6374ae8a`, `0x6374fd9a`, `0x6374fdea`, `0x637502ce`) would land two bytes early (on the NUL tail
of the preceding string) if the PC were cleared to 4 bytes, so the emitted literals prove the
unaligned `+4` rule for this instruction form.

## 2. The log sink is a discard stub, so every `[RE]` line is compiled out

`0x63c26e94` is the whole sink of all 33 sites (30 direct `bl`, plus `0x6374a7f6` branching into
the shared tail `0x6374a814` that `0x6374a810` falls into, and the `pop.w`+`b.w` /
`b.w` tail calls at `0x637543e2` and `0x63a9cab8`):

```
63c26e94  0f b4        push {r0,r1,r2,r3}
63c26e96  00 20        movs r0,#0
63c26e98  04 b0        add  sp,#0x10        ; balances the push
63c26e9a  70 47        bx   lr
```

It returns 0 and drops `r0` (the format pointer) and `r1`/`r2`/`r3` (the `%d` arguments). No memory
is written, so no downstream formatter, buffer or queue receives the text. Further:

- no 4-byte aligned word in the image equals `0x63c26e94` or `0x63c26e95`, and `avdis.py refs
  0x63c26e94` finds no pointer or found-only-by-Ghidra site, so the stub is not installed as a
  callback either;
- the old-build helper `0x63c154f4` is on this image an interior instruction (`str r2,[r0]` of the
  zero-init stub `0x63c154ec`) with **0** `call_edge` callers, so nothing kept a link to it;
- the stub has 7,050 `bl` call edges image-wide, i.e. it is the shared "logging disabled" build
  stub, not an `[RE]`-specific trick.

Consequence: the 33 sites still evaluate their guards and format their `%d`/`%x` operands, but the
text and its arguments are discarded. The messages are a dead diagnostic in this build; their value
here is as structural evidence for the state machines below, not as runtime behaviour.

## 3. Fourteen entry corrections (the index starts these functions after their lead-in)

Every class in this slice loads its vtable in a hidden lead-in (`ldr r3,[r1]` + `mov r0,r1`, or
`ldr r3,[r2]`), and the `push` that the indexer treats as the entry follows it. Two thunks load
their literal before the push in the same way. Byte-exact:

| index entry | true entry | lead-in | index size |
| --- | --- | --- | --- |
| `0x63749a18` | `0x63749a14` | `0b 68 08 46` = `ldr r3,[r1]`; `mov r0,r1` | 278 |
| `0x63749b2e` | `0x63749b2c` | `0b 68` = `ldr r3,[r1]` | 234 |
| `0x63749cb2` | `0x63749cb0` | `0b 68` | 918 |
| `0x6374a048` | `0x6374a044` | `0b 68 08 46` | 260 |
| `0x6374a14c` | `0x6374a148` | `0b 68 08 46` | 264 |
| `0x6374a2d0` | `0x6374a2d0` (exact) | `push` is the entry; size is 152 B, not 154 | 154 |
| `0x6374a36a` (thunk) | `0x6374a368` | `03 48` = `ldr r0,[pc,#0xc]` | 44 |
| `0x6374a6a8` | `0x6374a6a8` (exact) | — | 624 |
| `0x6374add0` | `0x6374add0` (exact) | — | 646 |
| `0x6374fb6c` | `0x6374fb6c` (exact) | — | 266 |
| `0x6374fc76` (thunk) | `0x6374fc74` | `03 48` | 18 |
| `0x6374fd88` | `0x6374fd84` | `0b 68 08 46` | 242 |
| `0x637502ba` | `0x637502b8` | `0b 68` | 140 |
| `0x63750346` | `0x63750344` | `0b 68` with `r2` | 716 |
| `0x637543d2` | `0x637543d0` | `03 68` = `ldr r3,[r0]` | 34 |
| `0x63a9caa6` | `0x63a9caa4` | `03 68` | 58 |

Both thunks are 14-byte straight-line functions that lose their `ldr r0,[pc,#0xc]` at the indexed
start, so from `0x6374a36a` / `0x6374fc76` `r0` is undefined at the following `add r0,pc`:

```
6374a368  03 48        ldr  r0,[pc,#0xc]     ; 0x6374a378 = 0x007b2852
6374a36a  08 b5        push {r3,lr}
6374a36c  78 44        add  r0,pc            ; -> 0x63efcbc2
6374a36e  dc f0 91 f5  bl   0x63c26e94
6374a372  00 20        movs r0,#0
6374a374  08 bd        pop  {r3,pc}
```

`0x6374fc74` has the same six instructions with literal `0x7ad624` -> `0x63efd2a0`; its `bl` is at
`0x6374fc7a`. With the sink discarding `r0`, the mis-start is harmless; it only explains why the
`add`/`bl` appeared "past the cited extent" in E4013.

## 4. RTTI / vtable identity (the `[RE]` classes are inside the image)

The classes are ordinary Itanium-ABI objects with `{0, type_info*}` headers. Names are the
type_info strings, read from the bytes:

| type_info | name | vtable | `[RE]` slot(s) |
| --- | --- | --- | --- |
| `0x64544c68` | `N3VEF28VefEffectCmdEffectCancelCompE` (`0x63efde5a`) | `0x64515b90` (6 slots) | +0x14 = `0x63749a15` -> `0x63749a14` |
| `0x64544c84` | `N3VEF24VefEffectCmdEffectCancelE` (`0x63efdeb2`) | `0x64515be0` (10 slots) | +0x10 = `0x63749b2d` -> Activate `0x63749b2c`; +0x14 = `0x63749cb1` -> Execute `0x63749cb0` |
| `0x64544c90` | `N3VEF27VefEffectCmdEffectReadyCompE` (`0x63efded3`) | `0x64515c10` | +0x14 @`0x64515c2c` = `0x6374a045` |
| `0x64544c9c` | `N3VEF29VefEffectCmdEffectReadyNotifyE` (`0x63efdef7`) | `0x64515c30` | +0x14 @`0x64515c4c` = `0x6374a149` |
| `0x64544ca8` | `N3VEF23VefEffectCmdEffectReadyE` (`0x63efdf1d`) | `0x64515c50` | +0x10 @`0x64515c68` = `0x6374a2d1` |
| `0x64544cb4` | `N3VEF25VefEffectCmdSetEffectCompE` (`0x63efdf3d`) | `0x64515c78` | +0x14 @`0x64515c94` = `0x6374a369` (SET_EFFECT COMP thunk) |
| `0x64546348` | `N3VEF17SubsystemAccessorE` (`0x63efe682`) | `0x645169e0` | +0x4c = `0x637543d1` |
| `0x64546354` | `N3VEF19SubsystemAccessorIfE` (`0x63efe69c`) | `0x64516b78` | +0x4c = `0x637543d1` |
| `0x6457ad1c` | `N15NS_SCALAR_INFRA19SubsystemAccessorIfE` (`0x63f7ecd9`) | `0x6451ee80` | +0x38 = `0x63a9caa5` |
| `0x6457ad10` | `N15NS_SCALAR_INFRA17SubsystemAccessorE` (`0x63f7ed02`) | `0x6451f008` | +0x38 = `0x63a9caa5` |

`avdis.py refs` finds no code reference to the Cancel vtables because every dispatch comes from
`*(0x645c1798+off)` runtime slots, which is why a code-only search for the entry words returns 0
hits. That negative must not be read as "no vtable exists".

Slot 2 of both Cancel family vtables (`+8`) is the shared bridge `0x63cc1f03`, i.e. the `uniqueId`
fetch below goes through a common adapter, not a per-class method. The Ready/SetEffect vtables use
`0x63cc1f03` in the same position.

## 5. EffectCancel family: sites, status machine, `uniqueId`

Functions: `CancelComp::Execute` `0x63749a14`, `Cancel::Activate` `0x63749b2c`,
`Cancel::Execute` `0x63749cb0`.

| string | site | guard |
| --- | --- | --- |
| `0x63efc750` Received EFFECT_CANCEL COMP (uniqueId = %d) | ldr `0x63749a26` / add `0x63749a2a` | none, first statement; `r1` = `[slot2_ret+8]` |
| `0x63efc786` Comp::Execute  SetStatus( COMP_SEND ) | `0x63749a5c` / `0x63749a5e` | element `uniqueId` match (`0x63749a4e`) **and** node status `==2` (`0x63cc8180`, `cmp #2`) |
| `0x63efc7ce` Comp::Execute  Continue | `0x63749a6e` / `0x63749a70` | same match, status `!=2` |
| `0x63efc87c` Cancel::Activate - VFC Sync!!! | `0x63749b8c` / `0x63749b8e` | record `[r6,#2]==0` and message byte flags `0x63cc3dc8` (bit7) and `0x63cc3dce` (bit6) both non-zero |
| `0x63efc8b7` Execute COMP_WAIT | `0x63749cec` / `0x63749cee` | GetStatus (`slot 0x54`) `==2` |
| `0x63efc8ed` Execute COMP_SEND | `0x63749d1a` / `0x63749d1c` | GetStatus `==3` |
| `0x63efc923` currentVfc(%d) >= targetVfc(%d) | `0x63749dc4` / `0x63749dca` | `bl 0x63cc3e40` != 0 |
| `0x63efc971` currentVfc(%d) <  targetVfc(%d) | `0x63749dd2` / `0x63749dd8` | same call == 0 |

Status: `Activate` calls `slot 0x5c(0)` at entry (`0x63749b56`), then arms `slot 0x6c(1)` and
`slot 0x5c(2)` on every tail (`0x63749bc0`); `0x6c` receives 6 instead of 1 when `[r6,#2]==2`.
`Execute` reads `slot 0x54`: 1 returns, 2 logs COMP_WAIT and writes 3 unless `[comp+0x10]==1`,
3 logs COMP_SEND and dispatches through `slot 0x18`. After a full scan it writes `slot 0x5c(2)` at
`0x63749fec`. The setter is the same node helper the Ready family uses (`strb r1,[[iter+4]+0x11]`).

`uniqueId` provenance at the entry site: `ldr r3,[r1]` (`0x63749a14`) -> `ldr r3,[r3,#8]`
(`0x63749a1c`) -> `blx r3` (`0x63749a22`, shared bridge `0x63cc1f03`, index 2) ->
`ldr r6,[r0,#8]` (`0x63749a24`) -> `mov r1,r6` (`0x63749a28`). The value is compared with the
queued element's id at payload `+0xc` (`0x63cc8132` then `ldr r3,[r0,#0xc]`). "`[ret+8]` is the
command's id field" is an inference from the format string: index 2 is a shared bridge, so the
concrete class behind it is not named by RTTI.

`currentVfc` / `targetVfc`:

- current: `0x6374b9d0` copies the 16-byte global `0x641cd098` (word, halfword, halfword, word)
  under lock id `0xd` (`0x636e77b0` / `0x636e77d2`) and returns word 0 (`0x6374b9ea`);
- target: `0x63cc42a0(&tmp, msg[+7], current)` replaces the low two bits with the message's
  (`0x63cc42a2..0x63cc42b6`) and adds 4 on rollover (`0x63cc0c6e` -> `0x63cc0c7e`);
- compare: `0x63cc3e40` is `!0x63cc3dfe` (`eor #1` at `0x63cc3e46`) with a `0x800000` half-range
  test (`0x63cc3e20` / `0x63cc3e2c`), i.e. wrap-aware "current >= target". The top-byte clear at
  `0x63cc0c56` is conditional (only when the operand is `>= 0x1000000`), not an unconditional mask.

## 6. EffectReady family: COMP and NOTIFY classes share one node status byte

Functions: `ReadyComp::Execute` `0x6374a044`, `ReadyNotify::Execute` `0x6374a148`,
`Ready` base slot `0x6374a2d0`. Sites: `0x63efc9bf` 1, `0x63efc9f4` 2, `0x63efca15` 2,
`0x63efca38` 1, `0x63efcac5` 2 (the draft's "4" for the first string counted the `mov r1,r6` at
`0x6374a058`; the `add r0,pc` is `0x6374a05a`).

Status values are the same byte `[[iter+4]+0x11]`: 4 -> 5 in the COMP class (`0x6374a096` /
`0x6374a0b0`) and 6 -> 7 in the NOTIFY class (`0x6374a0ae` / `0x6374a1bc`), with the log emitted
before the setter in both. The same guards pick COMP_SEND (status 4) vs NOTIFY_SEND (status 6), so
the receiving value, not the class, selects the branch; the "Received ... COMP/NOTIFY" line is
emitted immediately before its SetStatus line in Notify and at entry in Comp.

`0x6374a2d0` is the base-slot (index 4) body: slot 2 -> *command*, `slot 0x10c` -> *map object*,
`slot 0x6c`, key lookups on slots `0x14` with keys 1/2/3, `slot 0x5c(4)` and the else path
`slot 0x3c(serialNo)` + `slot 0x5c(0)`. It writes `0x1005` (`movw r3,#0x1005`) or `2` to `[r6+4]`
and returns 0. It also logs `0x63efcb8c` and `0x6374a110` logs `0x63efca71`, so the family carries
more text than the five tag strings.

`0x63cca4c8` (`subs` + `it ne`) returns 0/1, not a raw difference.

Seven `.data` words hold the Ready/SetEffect chunk heads, and none of them is loaded by an in-image
literal (`literal_ref` 0, raw scan 0). The consumer that installs these chunks is therefore outside
`av-cam.bin`.

## 7. SetEffect / SetPath family: NO MEM, VFC sync, allocations, ERR

Functions: `SetEffect::Activate` `0x6374a6a8`, `SetEffect::Execute` `0x6374add0`,
`0x6374fb6c` (static constructor), `PathSetPathComp::Execute` `0x6374fd84`,
`PathSetPath::Execute` `0x637502b8` (COMP_SEND) and `0x63750344` (COMP_WAIT/ERR), plus the
PATH_INPUT_INFO thunk `0x6374fc74`.

- NO MEM: guard `[drv]->0x84() == 1` (`cmp #1` at `0x6374a6f2`, `bne 0x6374a78a`) logs
  `0x63efcc63` at `0x6374a6f6`/`0x6374a6f8`.
- VFC sync: ids 8 / 0x10 (COLORBAR / DATE, `0x6374a7dc`) and 0x100 (FADE, `0x6374a7fc`) each
  require the two message flag bytes (`0x63cc3dc8`, `0x63cc3dce`) and `[payload+2]==0`.
- VFC compare: current from `0x6374b9d0` into r8 (`0x6374ae42`), target from `0x63cc42a0` into sb
  (`0x6374ae56`), predicate `0x63cc3e40`; the `<` branch cancels through `cmd[0x74]` and returns 0.
- Allocations: `0x635dd534(size 0x50)` at `0x637429d6`, reached from `0x6375031a` via `0x637429c4`
  and freed by `0x635dd48c` at `0x63742a4c`; list node `0x635dd3c8(0x10)` at `0x63ac5d44`, reached
  from `0x6374fb6c` via `0x63ac209c` -> `0x63ac5d28`; node = `{next, func, arg, dso}` and `arg` is
  the shared data pointer `0x6457dd14` (`[0x645c1798+0x4844]`), not a length.
- ERR: `slot 0x54 == 6` logs `0x63efd4ad` at `0x637503ca`/`0x637503cc`; the path returns 0
  (`0x637505d8`).
- `0x6374fb6c` constructs eight objects, writing `0x645c1798+0x2330 = 0x641ec578` and the
  companions `0x641ec564`, `0x641ec57c`, `0x641ec574`, `0x641ec560`, `0x641ec580`, `0x641ec55c`,
  `0x641ec570`.
- Pointer words exist for `0x6374fd84` (`0x6451611c = 0x6374fd85`) and `0x63750344`
  (`0x6451613c = 0x63750345`); `0x637502b8` has no pointer word and is proved only by
  `bl 0x637502b8` at `0x637503b8` and `0x63750518`.

## 8. `[VDF][RE]` NeedSubOn

Function `0x6370aaf8`, extent `0x6370aaf8..0x6370b454` (pool at `0x6370b454`). Sites:
`ldr 0x6370ac9c` / `add 0x6370ac9e` -> `0x63ef014c`; `ldr 0x6370acb2` / `add 0x6370acb4` ->
`0x63ef0171`. Guard: `bl 0x63ca8884(arg2->slot8(), arg3)` at `0x6370ac96`, `cbz` at
`0x6370ac9a`. Send path: virtual slot 0 of `*(arg0+4)` at `0x6370aca4..0x6370acae`, with `r7` from
`0x63ca8410`, and the common tail `bl 0x6370ca04` at `0x6370ad18`. The entry `0x6370b45e` has no
pointer word and no `call_edge` caller; `0x63ca8a68` -> `0x6370aaf8` is the only in-image path.

## 9. Why `SubsystemAccessorIf::SetMode` appears twice

The two thunks are different module-local classes of the same source method, and the class/layout
question is statically decidable:

| | VEF `0x637543d0` | SFR `0x63a9caa4` |
| --- | --- | --- |
| vptr load | `ldr r3,[r0]` | `ldr r3,[r0]` |
| accessor slot | `+0x174` | `+0x160` |
| store after the call | `[ret+0x4f4]` | `add #0x5000` then `[r0+0x2c]` = `[ret+0x502c]` |
| log site | `0x637543e2` -> `0x63efd6a0` | `0x63a9cab8` -> `0x63f7b7bc` |
| vtable slot words | `0x637543d1` @`0x64516a2c`, `0x64516bc4` | `0x63a9caa5` @`0x6451eeb8`, `0x6451f040` |
| classes | `N3VEF17SubsystemAccessorE`, `N3VEF19SubsystemAccessorIfE` | `N15NS_SCALAR_INFRA19SubsystemAccessorIfE`, `N15NS_SCALAR_INFRA17SubsystemAccessorE` |

The two families are distinct C++ types with different object layouts, so the duplicated log text
is the same header string compiled into two modules (the VEF subsystem and the NS_SCALAR_INFRA
subsystem), not one instance logged twice. The runtime table `0x645c1798` resolves statically:
`+0x2c30` -> `0x645c43c8` -> vtable `0x64516b78`, `+0x4aa0` -> `0x645c6238` -> `0x645169e0`,
`+0x5c90` -> `0x645c7428` -> `0x6451f008`, `+0xa964` -> `0x645cc0fc` -> `0x6451ee80`. What is *not*
decidable is which live instance called a given thunk, because the vptr is written at run time.

## 10. What remains open, and why the item stays `DECOMPILED`

- The object that receives `slot 0x54` / `0x5c` / `0x68` / `0x74` / `0x78` in the Cancel family is
  not an instance of either Cancel vtable found (those have 6 and 10 slots and none of these
  offsets); `GetStatus`/`SetStatus` are named by effect only.
- The live instance behind each `SetMode` thunk, and the writer of the runtime vptrs.
- The installer of the seven Ready/SetEffect `.data` chunk heads (no in-image literal).
- The real consumer of the sink does not exist, so the `[RE]` behaviour is "guard evaluates, text
  discarded"; what `RE` stands for is not established by any in-image string.
- No `SPEC_READY`: the item would need the live objects and the (absent) log path; the 33 sites are
  structurally mapped but their output never reaches a consumer.

## 11. How this was checked

Four independent `avcam-mapper` reads (one per family) and four independent `avcam-verifier`
checks against the bytes. Corrections folded in: the Cancel-family "no vtable" negative (refuted by
RTTI), the `add r0,pc` alignment caveat, the Ready site counts and first `add` address, the
`0x63cca4c8` return contract, the SetMode "not decidable" limitation (layout *is* decidable), the
`0x6374fb6c` object count (eight, not seven), the `arg3` description, the sink size (8 B) and the
"unbalanced push" wording (the `add sp,#0x10` balances it; the registers are discarded).

Reproduce: `python3 loop/tools/avdis.py func <VA>`, `python3 loop/tools/avdis.py refs 0x63c26e94`,
`python3 loop/tools/avcam.py dossier RE`, and raw reads of the sixteen cited `.data` words.
