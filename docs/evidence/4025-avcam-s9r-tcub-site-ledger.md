# E4025 - S9R `TCUB` site ledger on `dd8f8d0c`: 83 log sites, one discard sink, and the timecode contracts

- **Date:** 2026-11-30
- **Status:** `verified` (offline static decode plus four independent per-band red-teams; no runtime, no camera)
- **Slot:** Shard `9R` (`S9R_residue.json`), item `TCUB`
- **Predecessor:** E1845/E1846 (eight shared frame/second/minute/hour formats of the original 74-string set),
  E7033 (`LOCATED -> DECOMPILED` on the older `90d515cf` map build), E4015 (the sibling per-site static-ledger method).
- **State:** no change: the tag stays `DECOMPILED` (section 6).

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size / base | `16,803,048` bytes, base `0x635c6000` |
| Disassembler | capstone 5.0.7, Thumb (`loop/tools/avdis.py`) |
| Site census | 74 `TCUB` strings, 83 `LDR`/`ADD` PC-relative pairs, 42 consumer functions |
| New ledger | `docs/avcam-map/tcub-site-ledger.jsonl` (83 rows, this record) |
| Guard | `tests/test_avcam_s9r_tcub_ledger.py` (row counts, pool arithmetic, sink, late entries, stack sites) |

E7033's figures (109 string refs, 40 consumers) belong to the `90d515cf` map build. On `dd8f8d0c` the
whole-image `LDR`-literal + `ADD Rd,pc` census finds 83 pairs for the same 74 strings, in 42 functions.
The set of strings is unchanged; the number of printed copies per string is not.

## 2. Question

The tag is a log/diagnostic surface, so the useful question is not whether the text is traceable but what
each consumer *does*: which object fields the format is handed, under which branch, and which state or
message the consumer drives. E7033 answered that for the older build with a linked-Unicorn replay; the
linked `vmlinux.bin`/`.ko` images are not present on this host, so this record instead supplies the
per-site static contract on `dd8f8d0c` and the consumer-level contracts the four bands re-derived.

## 3. Method

1. **Fixed bands.** All sites were sorted by consumer VA and cut into four contiguous bands
   (17 / 24 / 17 / 25 sites; A `0x636fad04..0x636fe898`, B `0x6370062e..0x63700c7a`,
   C `0x63702e90..0x63702fe4`, D `0x637036f8..0x63703afc`). One read-only worker per band re-derived
   every site from the image bytes: literal pool word, same-register `add Rd,pc`, target equal to the
   tagged string VA, and the string bytes.
2. **Contract.** For every site the worker recorded the format register (`r0`), the transfer that consumes
   it (`BL`, `B.W` or none), the last writer of `r1`, `r2`, `r3` on that path, every `[sp+off]` store in
   the call's argument frame, the `%`-conversion count, the guarding branch, the consumer role and a
   one-sentence reading of the consumer.
3. **Merge.** A mechanical merge (scratch, not committed) required one row per census site, byte-equal
   string and pool arithmetic, a consumer equal to the enclosing function (or its verified 2-byte-earlier
   entry, below), in-consumer `defined_at` writers (or `none` / `callee 0x..` / `clobbered 0x..`), and
   `conversions` equal to the format's specifier count. It rejected every partial or extra row.
4. **Red-team.** Four independent `avcam-verifier` runs, one per band, re-enumerated the pairs from the
   image, re-decoded every transfer and target, and re-derived the class/vtable, object-layout and
   record-media claims. Every row was upheld; the red-teams refuted two dozen prose/field details (a
   return value, one transmitted status word, a report block, several `r2`/`r3` attributions and three
   branch annotations), all corrected before this record. Two band statements were also narrowed:
   band B's "all 24 are rejects" is 23 rejects plus the one `EventDisconnect -> Exec Disconnect` path,
   and band C's "16 formats" is 16 *sites* over 15 distinct strings.

### Corrected consumer entries (11)

Eleven indexed function-table entries are 2 bytes late. The class vtables store `entry|1`, which proves
the real entry:

| Indexed entry | True entry | First instruction | Vtable slot |
| --- | --- | --- | --- |
| `0x63700662` | `0x63700660` | `ldr r0,[pc,#0x14]` | `0x6450fb80` |
| `0x6370067e` | `0x6370067c` | `ldr r0,[pc,#0x14]` | `0x6450fb78` |
| `0x637006c6` | `0x637006c4` | `ldr r0,[pc,#0x14]` | `0x6450fbc8` |
| `0x637006fa` | `0x637006f8` | `ldr r0,[pc,#0x14]` | `0x6450fbbc` |
| `0x63700716` | `0x63700714` | `ldr r0,[pc,#0x14]` | `0x6450fbb4` |
| `0x63700bd6` | `0x63700bd4` | `ldr r0,[pc,#0x14]` | `0x6450fda8` |
| `0x63700c3a` | `0x63700c38` | `ldr r0,[pc,#0x14]` | `0x6450fde0` |
| `0x63700c7a` | `0x63700c78` | `ldr r0,[pc,#0x14]` | `0x6450fdcc` |
| `0x636fc702` | `0x636fc700` | `ldrb r3,[r0,#0x1c]` | `0x6450ed18` |
| `0x636fc72a` | `0x636fc728` | `ldrb r3,[r0,#0x1c]` | `0x6450ed40` |
| `0x636fc752` | `0x636fc750` | `ldrb r3,[r0,#0x1c]` | `0x6450ed68` |

The ledger's `consumer_va` is the true entry; `consumer_size` is the table's size unchanged (true entry +
size = the next true entry). The eight `ldr` entries each also put their own log site's `LDR` in the
pre-prologue slot, which is why the indexed table credits it to the preceding function.

## 4. Census and the sink

- **83/83 sites reach `0x63c26e94`**: 67 `BL` and 16 `B.W`. That function is eight bytes,
  `push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`: it reads neither the format nor any argument and
  returns 0. So in this build every `[TCUB]` format, every `%x` operand and every stack word is compiled
  out; on the `B.W` rows the returned 0 is also the handler's return value.
- 51 sites have at least one conversion (histogram 1:36, 2:7, 3:4, 4:1, 5:1, 7:2); 32 have none.
  The ledger still records the last writers of `r1..r3` on all rows, consumed or not.
- 157 register argument entries and 16 stack words at five sites
  (`0x636fad2c`, `0x636fad8e`, `0x636fc13e`, `0x63702eee`, `0x6370388c`). The two `printStream`
  sites prepare nine values against seven `%x` (the excess is `sp+0x10`/`sp+0x14`).

## 5. The timecode contracts

`TCUB` is the `tcub` C++ namespace (timecode unit block). Its class names are visible as Itanium
mangled strings: `N4tcub3msg18TcPresetMsgHandlerE` (`0x63eecf91`), `N4tcub3msg15TcRunMsgHandlerE`
(`0x63eecfb1`), `N4tcub7payload13PayloadKeeperE` (`0x63eed372`), `N4tcub6regene13RegeneHandlerE`
(`0x63eeedfd`), `N4tcub3pin8PinStateE` (`0x63eee430`), `N4tcub8TCRunnerE` (`0x63eea882`), with
`NullTCRunMode`/`RegeneTCRunner`/`PresetTCRunner`/`FrameRate24HzMergeConverter` siblings.

### 5.1 Pin-state machine (`tcub::pin`)

Four states, one 8-slot event vtable each. Slot order is the same in all four:
`0 EventConnect, 1 EventDisconnect, 2 EventRequestConnect, 3 EventRequestDisconnect,
4 EventConnectComp, 5 EventDisconnectComp, 6 EventPinSend, 7 EventPinSendComp`.

| State (vptr, typeinfo -> name) | Rejected slots (log a site below) | Accepted |
| --- | --- | --- |
| `ConnectedPinState` (`0x6450fb78`, `0x64542154` -> `0x63eee463`) | 0, 2, 4, 5 | 1, 3, 6, 7 (no-op `bx lr`) |
| `DisconnectedPinState` (`0x6450fbb0`, `0x64542160` -> `0x63eee482`) | 1, 3, 4, 5, 6, 7 | 0 (`0x63ca2504`), 2 (`0x63ca24dc`) |
| `WaitConnectCompPinState` (`0x6450fd90`, `0x645421b8` -> `0x63eee59b`) | 0, 1, 2, 3, 5, 6, 7 | 4 (`0x63ca281c`) |
| `WaitDisconnectCompPinState` (`0x6450fdc8`, `0x645421c4` -> `0x63eee5c0`) | 0, 2, 3, 4, 6, 7 | 5 (`0x63ca2852`); slot 1 logs `-> Exec Disconnect` and tail-calls event `vptr[0x1c]` |

An accepting handler asks the object at `this+8` for a successor state (four getter slots at
`0x63ca27c4/c8/cc/d0`, a factory shape) and installs it through the second argument's vtable slot 0.
The dispatcher that maps an event id to a vtable slot is outside these eleven functions.

### 5.2 Payload keepers (`tcub::payload`)

`0x636fc700`, `0x636fc728` and `0x636fc750` (`RecTriggerStart`, `TcFormat`, `TcFrameRate` keeper `Get`)
share one shape: if the byte at `[r0+0x1c]` is zero they log `Get INVALID`; otherwise they copy 20 bytes
from `r0+8` to `r1`; either way they return the `[r0+0x1c]` flag. On the zero path nothing is copied.

### 5.3 Timecode message handlers (`tcub::msg`)

- `TcPresetMsgHandler` (`0x636fc0e4`): converts the 4 bytes at `param_3+8` through `0x63c9f5dc` into a
  frame word at `sp+0x14`, maps the framerate byte `param_3+0xc` through `0x636fbd94`, then calls
  `[*[param_1+4]+0x14]` with `(frame word, mapped framerate, param_4)`. Its log, however, reads five
  raw bytes `param_3+8..+0xc`, so the `frame` directive receives a byte while the real frame word is
  passed to the handler and never logged.
- `TcRunMsgHandler` (`0x636fc17c`): the first `%x` is the two-entry filter at `0x63df1330`
  (`{1,2}`, `(mode-1)>1 -> 0`) applied to `[param_2+8]`; the `payload` field is the raw mode byte.
  It then calls `0x63c9f5fe`, a mode dispatch (compare, memset, query id `0x10a`), not a release.

### 5.4 Regene handler (`tcub::regene`)

One 13-slot virtual interface, two sibling implementations installed through GOT words:

- `RegeneHandlerImpl`: vptr `0x64510710`, typeinfo `0x645424e0` (`N4tcub6regene17RegeneHandlerImplE`),
  ctor `0x63702c5c`; `Print` `+0x14` = `0x63702fe4`, `IsMine` `+0x18` = `0x63702fb0` (byte `+9`),
  `+0x1c` = `0x63702f7c` (byte `+5`), `IsNotRegistered` `+0x20` = `0x63702f5c`.
- `RegeneHandlerErrImpl`: vptr `0x645106d0`, typeinfo `0x645424d4`
  (`N4tcub6regene20RegeneHandlerErrImplE`), ctor `0x63702c90`; `Get` `+0x0c` = `0x63702ec0`,
  `Set` `+0x10` = `0x63702ea8`, `Print` `+0x14` = `0x63702e90`, `+0x24` = `0x63702ed8`,
  `+0x28` = `0x63702f28`, with `+0x18/+0x1c/+0x20` left at the defaults `0x63ca3d31/35/39`.

The object layout is `+0x04 handlerNo`, `+0x08 registered u8`, `+0x0c rec_format`,
`+0x10 mediaId`, `+0x14 deviceType`, `+0x18..+0x1b tc frame/second/minute/hour`, `+0x20` a
collaborator (slot 0 = register, `+0x0c` = get, `+0x14`/`+0x18` = error replies for commands
`0x1106`/`0x110b`). The factory `0x63702cf0` constructs ten `Impl` handlers (`handlerNo 0..9`,
`0x63702d06..0x63702df8`) plus one `ErrImpl` sentinel (`handlerNo 0xa`, `0x63702e10`); no capacity
field is read. `0x63702ed8` does not iterate: it sends the pre-built reply through collaborator `+0x14`
with status 0 when `*(u8*)(desc+8)==0`, `0xf1000006` when 1 and `0xf1000004` when >1. The real
`+0x28` twin is `0x637030c0`, and the real `+0x24` twin `0x6370306c` calls collaborator slot 0 and sets
`*(u8*)(this+8)=1` only on a nonzero return.

### 5.5 Record media and TC restore (`tcub::regene` / runners)

- `0x637038f4` **Register**: request `{mediaId W@0, tc B@4..7, valid B@8, rec_format B@9,
  deviceType W@0xc gated 1..8}`; writes the caller's record
  `{rec_format@0, mediaId@4, deviceType@8, tc@0xc..0xf, valid@0x10}`, calls `vtbl+0x24(base, record+4)`
  and sends a 12-byte command `0x1106` through `vtbl+0x34` (`movw 0x1106` at `0x63ca3d42`). A
  `deviceType` outside 1..8 sends status `0xf1000006` (stored at `0x63703908`, not zeroed on that path).
- `0x637039e0` **Regenerate**: record `{mediaId@4, deviceType@8}` -> `vtbl+0x30`, command `0x110b`
  (`0x63ca3d5c`).
- `0x637038ac` **UnRegister**: record `{mediaId@4}` -> `vtbl+0x28`, command `0x1106`; it zeroes the
  message word at `+8` unconditionally at `0x637038d4` before sending.
- `0x63703788` **ComparePriority**: two 12-byte entries of table A (20 entries at `base+0x7c`, filled at
  `0x63703716/1a`); returns 1 when `pri0 >= pri1`, 0 only when `pri0 < pri1`; equal priorities log
  `ComparePriority err` with `pri0` twice and still return 1.
- `0x637037e4` **Swap**: gate is `byte[desc+0xc]==1`; two table-B lookups (`0x63ca4312`, 10 entries of
  12 bytes, field `+0xc`) select `IsNeeded` (`0x6370381c`, exchange of words 0-1 with 2-3),
  `NOT Needed` (`0x63703816`) or `NOT Needed2` (`0x6370382e`, no lookup); all three return 1.
- `0x63703afc` **classic regene-load**: copies `tc` from `record+0xc` to `sp+0x14`, logs its four dash
  bytes, then calls `vtbl[0](obj, &tc, 0x1e, valid, &report)` through `[arg0+0xc]+0x4d8`; the report
  block is `{0,0,0}` because `0x63703b14` clears the byte a helper had set.

### 5.6 Messaging paths

- `SendTo` (`0x636fd924`): `try_valloc` and `osal_handle2mem` error logs share one `BL` at
  `0x636fd95e`; the handle2mem error word is the constant 0 (the `cmp r8,#0`/`bne` at `0x636fd94a/4e`
  force it). The function returns at `0x636fd98e`.
- `sendCmp` (`0x636fdc78`): logs `(dst, msgId, err)` read from the message at `r4+4`, `r4+0xa`,
  `r4+0x10`, then calls `vtable[0](dst, msg+8, u16+0xc)` iff `dst != 0`.
- `Exec ConnectComp` / `DisconnectComp` (`0x636fe84c`/`0x636fe898`): gated by
  `0x63c9e53e(0x636f9a18(...))`, log `no=[sp+0x14]` and `dir=[sp+0x10]`, then forward to
  `0x63d98e08` / `0x63d98fc2`; both return 1 iff the gate was 0.
- Reply handlers `0x636fbdc0` (RecMedia) and `0x636fc07c` (RegeneLoad) log `replyId` and two/one
  5-byte Info entries and forward the 16-byte record to `[*[param_1+8]+4]` / `[*[param_1+8]]`.

## 6. State

`TCUB` stays `DECOMPILED`. The ledger is a static contract: it shows what each consumer would print and
which object fields and states it passes, and it proves that the print itself is compiled out here. It is
not a replay, so it cannot meet the `SPEC_READY` bar the S9R tag series uses (a linked-Unicorn run with
`stub_hits == []`), and the linked images are absent on this host. No state promotion is claimed.

## 7. Limits

- The event-id -> vtable-slot dispatcher and the caller of every top-level record-media entry are outside
  the 42 consumer functions; several collaborators' classes are inferred from vtable shape, not RTTI.
- `0x63c26e94` discards the format, so no runtime string or argument value can be recovered from it.
- The concrete state each factory getter returns, and the owner of the `this+8` object, are not decided
  here.
- `printStream`'s descriptor source (`[*[param_1+0xc]]` call) and the fill callees at
  `0x636fad20`/`0x636fc070` are read as call shapes only.
- Only the `LDR`-literal + `ADD Rd,pc` idiom was enumerated; a format reached by a different PIC idiom
  inside these functions would be missed (the four bands found none in their own ranges).

## 8. Reproduction

```
python3 loop/tools/avdis.py func 0x6370062e          # pin-state reject block and its vtable slot
python3 loop/tools/avdis.py range 0x636fc0e4 0x636fc180   # TcPresetMsgHandler frame/log split
python3 loop/tools/avdis.py range 0x637038f4 0x637039e0   # Register request -> record -> 0x1106
python3 -m unittest tests.test_avcam_s9r_tcub_ledger       # committed-ledger invariants
```

Row shape (one JSON object per line, keys in order): `string_va`, `text`, `consumer_va`,
`consumer_size`, `ldr_va`, `add_va`, `pool_va`, `pool_word`, `target`, `format_reg`, `log_va`,
`log_target`, `log_kind`, `conversions`, `args[]`, `stack_args[]`, `gate`, `consumer_role`,
`behaviour`, `notes`. `args[]` entries are `{slot: r1|r2|r3, value, defined_at}`; `stack_args[]` are
`{offset: sp+0x.., value, defined_at}`.
