# E3006 — S1B `VEF` consumers on `dd8f8d0c`

2026-11-30. Offline static analysis of the packaged ILCE-6400 2.00 updater.
No camera, USB or network. Input `artifacts/qemu-a6400/inputs-a/av-cam.bin`,
16,803,048 bytes, base `0x635c6000`, SHA-256
`dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`.
Index `loop/scratch/avcam-map/avcam_map.sqlite` (58,626 functions, 21,112 strings;
image SHA and function count in `meta`). Capstone 5.0.7.

This record promotes shard `S1B_liro_ipc_commands` item `VEF` from `LOCATED` to
`DECOMPILED`. The previous note was E1839's single-build survey on `90d515cf`;
every claim below is re-derived on `dd8f8d0c`, where the 135 `[VEF]` strings
occupy `0x63efc43b..0x63efdd1a`.

## Census

- **135 strings** are tagged `VEF` in the index.
- **178 verified string-load sites** in **92 functions**. The index's own
  `string_ref` rows are not used as the census; the sites are recovered from the
  code image.
- **131/135 strings are referenced.** Four strings have no reference at all
  (see below).
- Every load is the in-function `LDR`/`LDR.W` `Rd,[pc,#imm]` + `ADD`/`ADD.W`
  `Rd,pc` idiom: the pool word `W` at `((ldr_va+4)&~3)+disp` and the later `ADD`
  give `target = W + (add_va + 4)`. The low two PC bits are not cleared for the
  16-bit `ADD`; every recorded site reproduces under that rule.
- **All 178 sites pass the loaded pointer as the `r0` format to the no-op sink
  `0x63c26e94`**: 163 sites call it directly with `BL`; 15 reach it through a
  `b`/`b.w` or shared tail block (listed under Sink).
- Subsystem split (a function can log in more than one family, so function
  counts overlap):

| family | representative functions |
| --- | --- |
| Effect command objects | `0x63749a18`, `0x63749b2e`, `0x63749cb2`, `0x6374a048`, `0x6374a14c`, `0x6374a6a8`, `0x6374a918`, `0x6374ace0`, `0x6374add0` |
| Path commands | `0x6374fc76`, `0x6374fc88`, `0x6374fd88`, `0x6374feb0`, `0x637502ba`, `0x63750346`, `0x63754ff0` |
| Scroll / zoom | `0x637411b4`, `0x637413b6`, `0x63741420`, `0x6374148a`, `0x637418a8`, `0x6375069c`, `0x637507e4`, `0x63759d14`, `0x63759d9a`, `0x6375a1a0` |
| Effect data / map / DATEREC | `0x6374bd18`, `0x6374c1cc`, `0x6374c3d4`, `0x6374d720`, `0x6374df90`, `0x6374ec18`, `0x63751e54`, `0x63752df8`, `0x6375634a` |
| RC / VFX callbacks and drivers | `0x63742b68`, `0x63742bc0`, `0x63743058`, `0x63743a48`, `0x63743e34`, `0x63744278`, `0x63759058`, `0x637594ac`, `0x637599dc` |
| InfraMulticast | `0x63758896`, `0x637588b6`, `0x637588d6`, `0x637588f6`, `0x63758994`, `0x637589dc`, `0x63758a20`, `0x63758a64` |
| YC / SDS memory helpers | `0x6375374a`, `0x63753950`, `0x63753984`, `0x637539b8`, `0x63759160` |
| Worker tables / task priority | `0x637422a4`, `0x637422d8`, `0x6374ca94`, `0x6374d378`, `0x6374d438`, `0x6374e496` |
| OSAL messaging / callbacks | `0x6374b73c`, `0x6374b82c`, `0x63754b14`, `0x63754ef0` |
| Downconvert clock selector | `0x6375406c` |
| Face / misc senders | `0x6374a254`, `0x6374a294`, `0x6374cef8`, `0x6374e46c`, `0x6374eab2`, `0x637567c0` |

## Sink

`0x63c26e94` is `push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`. It discards
all arguments, writes nothing and returns 0, so the `[VEF]` diagnostics in this
build are compiled to no-ops once their operands are evaluated. The old note's
`0x63c154f4` helper is a different routine (`str r2,[r0]; str r2,[r0,#4];
str r2,[r1,#4]; str r2,[r0,#0x10]; bx lr`) and is not reached by any recorded
`VEF` site.

163 sites reach `0x63c26e94` with a direct `BL`. The 15 remaining sites branch
to a shared tail that ends in the same logger:

- `0x63754130` -> `0x63754172` (`pop.w {r4,lr}; b.w 0x63c26e94`),
  `0x6375416e` and `0x637543e2` are the same two-instruction tail;
- `0x6374a7f6` -> `0x6374a814` (`bl 0x63c26e94`);
- `0x6374e4b4` and the six `0x6374e4c4` sites (`0x6374e52a`, `0x6374e53c`,
  `0x6374e54e`, `0x6374e560`, `0x6374e572`, `0x6374e582`, `0x6374e594`) ->
  `0x6374e5c0` (`bl 0x63c26e94`);
- `0x63759082` -> `0x637590a0`, `0x637595ae` -> `0x6375961a`,
  `0x63759a70` -> `0x63759b5c` (all `bl 0x63c26e94`).

The earlier linear-BL heuristic in the first worker pass labelled
`0x6374a7f6`, `0x6374e582`, `0x6374e594`, `0x637595ae` and `0x63759a70` with a
nearby non-logger callee; the red-team pass corrected them to the shared-tail
logger above.

## Consumer families

Names in this section are inferred from the logged strings; they are labels, not
runtime facts.

### Effect command objects (`0x63749a18..0x6374a918`)

The names embedded in the formats are `VefEffectCmdEffectCancelComp`,
`VefEffectCmdEffectCancel`, `VefEffectCmdEffectReadyComp`,
`VefEffectCmdEffectReadyNotify` and `VefEffectCmdSetEffect`. The bodies compare
a `uniqueId` against an iterator field (`+0xc` or `+0x14`), switch on a status
word (2 = `COMP_WAIT`, 3/4 = `COMP_SEND`, 6 = `NOTIFY_SEND`) and otherwise log
`Continue`; sends go through vtable slot `+0x84`. `0x6374a6a8` logs
`receive setEffect id = %x, ptm = %x`, then logs `NO MEM!!!` when the
`+0x84` dispatch returns exactly 1 and otherwise dispatches; ids `8`, `0x10`
and `0x100` select the `COLORBAR / DATE` and `FADE` sync logs.
`0x6374a36a`/`0x6374a396` are two-instruction log-only stubs.

### Path commands (`0x6374fc76..0x637507e4`, `0x63754ff0`)

`VefPathCmdSetInputInfo` logs the input pin and calls the `+0x5c` setter.
`VefPathCmdSetPathComp::Execute` logs the receive, then `COMP_SEND` for state 4
and `Continue` otherwise; `VefPathCmdSetPath::Execute` logs `COMP_SEND`,
`COMP_WAIT` (state 4) and `ERR` (state 6); `0x6374feb0` is the `Activate`
`setPath 0x%02x` site. `0x63754ff0` is a dispatcher on the first header byte
with the `0xe2`/`0xe3` exec-time logs and five `send set path` sites at
`0x63755998`, `0x637559da`, `0x63755ab2`, `0x63755af2`, `0x63755b32`.

### Scroll and zoom (`0x637411b4..0x637418a8`, `0x6375069c..0x63759d9a`, `0x6375a1a0`)

`0x637411b4` logs two `scroll dmm err open` failures; `0x637413b6` logs
`RC err` when the scroll state is `0xa00` and a helper returns nonzero;
`0x63741420` and `0x6374148a` are the `set_effect scroll ack` (message `0x3002`,
0xc bytes) and `scroll comp` (message `0x2002`, 0x14 bytes) senders.
`0x637418a8` is the scroll state machine: it logs `start`, `end`,
`ref/tim/mirror` and `Mode/speed` when `[r4+0x18]==1` and `fp==1`, and
`receive stop` otherwise. The same ack/comp pair reappears at
`0x6375069c`/`0x637507e4` and `0x63759d14`/`0x63759d9a`. `0x6375a1a0` logs
`zoom start`, `zoom end` and `dmm alloc err`.

### Effect data, map and DATEREC (`0x6374bd18..0x6375634a`)

`0x6374bd18`, `0x6374c3d4` and `0x6374d720` are the effect receive/run handlers:
they log `mute Off`, `effect duplication`, `Receive Stream End`, `cancel`,
`Not Finish Create Map` (value `0x1005`) and `Not Match Map Size`; `0x6374d720`
is the RDV twin. `0x6374c1cc`, `0x6374ca94` and `0x6374d438` loop over 3/4
work-handle slots and log `workHandle`; `0x6374d438` and `0x6374d378` also log
the MapGen task-priority change (the latter initialises four slots through
`0x63742888`). `0x6374ec18` logs Sepia `NO_REC`, duplicate effects,
`Alloc YCMem` and `cancel`. `0x6374df90` logs a `map size error`; `0x63751e54`
logs `Map Area alloc` failure for `0x84`-stride DATEREC records; `0x63752df8`
logs `PathPrmsList OverFlow` at the eighth `0x2f8`-byte slot; `0x6375634a` logs
`free DMM_UNITTYPE_DATEREC_WORK_YC`.

### RC / VFX callbacks and drivers (`0x63742b68..0x63744278`, `0x63759058..0x637599dc`)

The callback wrappers `0x63742b68` and `0x63744278` log `rc callback` and
`vfx callback` when a helper returns nonzero and then tail-call `0x63cc70e6`.
`0x63742bc0`, `0x63743058`, `0x63743a48` and `0x63743e34` are `0xc8`/`0xa0`-stride
record builders that log `rc result error` on the same failure. `0x63759058`
logs `release vfx`/`release rc` and their error variants. `0x637594ac` accepts
codes `0x149`/`0x14a`, builds `0x4c` descriptors through
`0x63759274`/`0x637593b4`, keys an `0x18`-stride table by a halfword compared
with `0x1ffb`, and logs `RC call`, `VFX err`, `VFX2 err` and `err fatal`.
`0x637599dc` logs `dmm err open`, `iib driver ena_sync err`, `RC err` and
`VFX err` from the same driver path.

### InfraMulticast (`0x63758896..0x63758a64`)

Four receive handlers log `PauseReleaseNotify`, `PauseNotify`, `RegistComp` and
`UnregistComp` unconditionally, then call vtable `+0x3c` with argument
0/1/0/0 and return 1. Four send wrappers log `Unegist Pause Release`,
`Unegist Pause`, `Regist Pause Release` and `Regist Pause` while filling the
static `0x2007` message. The LDR for `0x63758896` is two bytes before its
indexed entry; the PIC pair still resolves to the string.

### YC / SDS memory helpers (`0x6375374a..0x63759160`)

`0x6375374a` logs `NotConnect YC FRee`; `0x63753950`, `0x63753984` and
`0x637539b8` log `SndSdsAddrErr`, `RcvSdsAddrErr` and `AddSndSds AddrErr`.
`0x63759160` opens the YC pin memory manager (three open calls; only the first
logs `YcPin MemMgrOpenErr`) and then scans an 18-entry, `0x18`-stride table,
logging `size %d %d`.

### Worker tables and task priority (`0x637422a4..0x6374e496`)

`0x637422a4` and `0x637422d8` log `change VEF Tsk Priority`; the second runs
after three helper calls store priority and a global flag. `0x6374ca94` logs
`workHandle` inside a 3-slot loop and does not log a priority change.
`0x6374e496` is a constructor/stub whose logged site is a tail `b.w` to the
logger.

### OSAL messaging and callbacks (`0x6374b73c..0x63754ef0`)

`0x6374b73c` and `0x6374b82c` log `reply_osal_id`/`my_osal_id` and the mirror
id after building `0x48B` packets. `0x63754b14` logs `Recieve CpuSelectComp`
when the packet type is 2 and the parsed tag is `0x00ff0481`; its log `BL` is
`0x63754cda`. `0x63754ef0` logs `SystemCallbackExec id:%x err:%x` when the
callback record at `[r0+4]` is nonzero.

### Downconvert clock selector (`0x6375406c`)

`0x6375406c` uses `tbb [pc,r0]` for `r0 = 0..9` and selects
`PAL 50i50p` (`r3==1 && r1==1`), `PAL 25p` (`r3==1 && r1==2`),
`NTSC 60i60p` (`r3!=1 && r1==1`) and `NTSC 30p24p` (`r3!=1 && r1==2`), logging
`Invalid clk_rate` in the two remaining lanes. Its recorded sites include two
`b.w` tails to the logger.

### Face and misc senders (`0x6374a254..0x637567c0`)

`0x6374a254`/`0x6374a294` log `EffectReadyNotify`/`EffectReadyComp` before
sending message types `0x2005`/`0x1005` (0xc bytes). `0x6374e46c` logs
`transTime` when a descriptor halfword is `0x100`; `0x6374eab2` logs `vfx ret`;
`0x6374cef8` logs `send setEffect comp`; `0x637567c0` logs `face No!` when the
face-record lookup returns `r7==0`.

## Orphan strings

Four `[VEF]` strings are not referenced by this build:

| string | text |
| --- | ---: |
| `0x63efc6fb` | `[VEF][RC_Acquire] id:0x%X, Func:0x%X` |
| `0x63efc720` | `[VEF][ERR] VefVfxEffectDrvAccessor::Exec err %d` |
| `0x63efcc19` | `[VEF]send scnenarioEnd out_pin%x` |
| `0x63efcfb0` | `[VEF] Overflow MemoryPool` |

For each, no little-endian pointer word (`VA` or `VA|1`) exists anywhere in the
image, and a whole-code scan found no `ADR`, `MOVW`/`MOVT` or `LDR`/`ADD`
construction of the address. They are counted as unreferenced data, not as
consumers.

## Method

1. A whole-image 16-bit halfword scan and a whole-code capstone 5.0.7 linear
   sweep (16- and 32-bit `LDR`, `ADD`/`ADD.W` with a PC operand and matching
   destination register) were unioned by `(ldr_va, add_va)`. The union produced
   179 sites; the red-team found one sweep-only cross-pair artifact at
   `0x636447ca`: its pool word pairs with the next switch lane's `ADD` at
   `0x636447d2` only when the PC is 4-byte aligned, while the genuine adjacent
   `ADD` at `0x636447cc` yields `0x63efd681` (`60p`, not a tagged string). That
   site was dropped, leaving 178 sites in 92 functions. The string
   `0x63efd685` is still referenced from `0x63754156` in `0x6375406c`.
2. Five read-only workers read the 93 candidate functions in disjoint groups;
   a separate read-only verifier per group re-disassembled every function,
   recomputed every pool word and target, re-derived every site count and
   audited the prose. All 178 sites and 92 functions reproduced; no invented
   VAs, callers, callees or strings were found. The corrections above (the
   artifact site, the `0x6374a6a8` NO-MEM branch direction, the shared-tail
   sinks, the `0x637567c0` guard, the `0x63759d14` field register, the
   `0x63754b14` log site, and the `0x6374d378` helper list) are applied here.
3. No emulation, MMIO observation or camera run was used. The grade is
   `DECOMPILED` (every consumer body was read), not `SPEC_READY` (the no-op sink
   and the vtable/branch paths were not replayed end to end).

## Not established

- The expansion and ownership of `VEF`, and the services behind the vtable
  slots (`+0x3c`, `+0x54`, `+0x5c`, `+0x6c`, `+0x84`) and the helpers
  (`0x63cc1a90`, `0x63d7ca14`, `0x63cc19c2`, `0x639c04f4`, `0x63cc70e6`,
  `0x637427e0`, `0x63742594`) are not established from these bodies.
- Because `0x63c26e94` discards its arguments, the format operands and the
  runtime frequency of each log are not observable at the sink.
- The four orphan strings have no code reference; whether they are dead
  leftovers or reached by a mechanism outside the scanned code is not
  established.

## Appendix — consumer functions

### Consumer functions (92)

| function | size | sites | strings | representative logs |
| --- | ---: | ---: | ---: | --- |
| `0x6374090e` | 0x42 | 1 | 1 | [VEF]SetEffect Comp %x |
| `0x637409c8` | 0x4ae | 1 | 1 | [VEF]dmm alloc rdv err |
| `0x63740e90` | 0x94 | 2 | 2 | [VEF]free receive mem; [VEF]release rc |
| `0x637411b4` | 0x202 | 2 | 1 | [VEF]scroll dmm err open %x |
| `0x637413b6` | 0x6a | 1 | 1 | [VEF]RC err %x |
| `0x63741420` | 0x6a | 1 | 1 | [VEF]set_effect scroll ack %x |
| `0x6374148a` | 0x6e | 1 | 1 | [VEF]set_effect scroll comp %x off=(%d, %d), siz=(%d |
| `0x637418a8` | 0x20a | 5 | 5 | [VEF] Mode=%d  speed X=(%d,%d,%d) Y=(%d,%d,%d); [VEF] end   (%d, %d),(%d, %d); [VEF] ref=%x, tim = %x, mirror(%d, %d) |
| `0x63741ed6` | 0x4a | 1 | 1 | [VEF]SetEffectComp id = %x %x |
| `0x637422a4` | 0x34 | 1 | 1 | [VEF] change VEF Tsk Priority to %d |
| `0x637422d8` | 0x60 | 1 | 1 | [VEF] change VEF Tsk Priority to %d |
| `0x6374236c` | 0x1b8 | 1 | 1 | [VEF]dmm alloc err |
| `0x63742b68` | 0x58 | 1 | 1 | [VEF] rc callback v:%x error:%x |
| `0x63742bc0` | 0x498 | 1 | 1 | [VEF] rc result error:%x |
| `0x63743058` | 0x470 | 1 | 1 | [VEF] rc result error:%x |
| `0x63743a48` | 0x3ec | 1 | 1 | [VEF] rc result error:%x |
| `0x63743e34` | 0x444 | 1 | 1 | [VEF] rc result error:%x |
| `0x63744278` | 0x80 | 1 | 1 | [VEF] vfx callback v:%x error:%x |
| `0x63749a18` | 0x116 | 3 | 3 | [VEF][RE] Received EFFECT_CANCEL COMP (uniqueId = %d; [VEF][RE] VefEffectCmdEffectCancelComp::Execute  Con; [VEF][RE] VefEffectCmdEffectCancelComp::Execute  Set |
| `0x63749b2e` | 0xea | 2 | 2 | [VEF] receive cancel effect %x; [VEF][RE] VefEffectCmdEffectCancel::Activate - VFC S |
| `0x63749cb2` | 0x396 | 4 | 4 | [VEF][RE] VefEffectCmdEffectCancel::Execute - curren; [VEF][RE] VefEffectCmdEffectCancel::Execute COMP_SEN; [VEF][RE] VefEffectCmdEffectCancel::Execute COMP_WAI |
| `0x6374a048` | 0x104 | 4 | 4 | [VEF][RE] Received EFFECT_READY COMP (uniqueId = %d); [VEF][RE] SetStatus( COMP_SEND ); [VEF][RE] SetStatus( NOTIFY_SEND ) |
| `0x6374a14c` | 0x108 | 4 | 3 | [VEF][RE] Received EFFECT_READY NOTIFY (uniqueId = %; [VEF][RE] SetStatus( COMP_SEND ); [VEF][RE] SetStatus( NOTIFY_SEND ) |
| `0x6374a254` | 0x40 | 1 | 1 | [VEF] EffectReadyNotify %x %x |
| `0x6374a294` | 0x3c | 1 | 1 | [VEF] EffectReadyComp %x %x |
| `0x6374a2d0` | 0x9a | 1 | 1 | [VEF] Receive EffectReady serialNo = %x, mapType = % |
| `0x6374a36a` | 0x2c | 1 | 1 | [VEF][RE] Received SET_EFFECT COMP |
| `0x6374a396` | 0x2c | 1 | 1 | [VEF]receive effectEnd  |
| `0x6374a4b4` | 0x2c | 1 | 1 | [VEF]EffectEnd Ack err = %x |
| `0x6374a6a8` | 0x270 | 4 | 4 | [VEF][RE] VefEffectCmdSetEffect::Activate - NO MEM!!; [VEF][RE] VefEffectCmdSetEffect::Activate - VFC Sync; [VEF]receive setEffect id = %x, ptm = %x |
| `0x6374a918` | 0x3c8 | 1 | 1 | [VEF] reverse %x %x |
| `0x6374ace0` | 0x24 | 1 | 1 | [VEF]send SetEffectComp |
| `0x6374add0` | 0x286 | 2 | 2 | [VEF][RE] VefEffectCmdSetEffect::Execute - currentVf |
| `0x6374b73c` | 0xf0 | 1 | 1 | [VEF] reply_osal_id=%#x, mirror_osal_id=%#x |
| `0x6374b82c` | 0x11c | 1 | 1 | [VEF] my_osal_id=%#x, mirror_osal_id=%#x |
| `0x6374bd18` | 0x3f2 | 6 | 6 | [VEF] Not Finish Create Map; [VEF] Not Match Map Size (%d, %d) (%d, %d) ; [VEF] effect duplication %x |
| `0x6374c1cc` | 0x208 | 1 | 1 | [VEF] workHandle = %x addr = %x  |
| `0x6374c3d4` | 0x6a6 | 8 | 8 | [VEF] Not Finish Create Map; [VEF] Not Match Map Size (%d, %d) (%d, %d) ; [VEF] effect duplication %x |
| `0x6374ca94` | 0x198 | 1 | 1 | [VEF] workHandle = %x addr = %x  |
| `0x6374cef8` | 0x180 | 1 | 1 | [VEF]send setEffect comp %x |
| `0x6374d378` | 0xc0 | 1 | 1 | [VEF] change MapGen Tsk Priority to %d |
| `0x6374d438` | 0x190 | 2 | 2 | [VEF] change MapGen Tsk Priority to %d; [VEF] workHandle = %x addr = %x |
| `0x6374d720` | 0x5f0 | 8 | 8 | [VEF] Not Finish Create Map; [VEF] Not Match Map Size (%d, %d) (%d, %d) ; [VEF] effect duplication %x |
| `0x6374df90` | 0x2cc | 1 | 1 | [VEF] map size error %d %d |
| `0x6374e46c` | 0x2a | 1 | 1 | [VEF] transTime = %x |
| `0x6374e496` | 0x2e | 1 | 1 | [VEF] vfx callback = %x |
| `0x6374e4c4` | 0x14c | 8 | 1 | [VEF]set effect comp id = %x, err = %x |
| `0x6374eab2` | 0x166 | 1 | 1 | [VEF] vfx ret = %x |
| `0x6374ec18` | 0x810 | 4 | 4 | [VEF] NO_REC Sepia Err =%x; [VEF] effect duplication %x seq = %x; [VEF]Alloc YCMem |
| `0x6374f600` | 0x228 | 1 | 1 | [VEF] EFFECT NO_REC WIPE PARAM ERR |
| `0x6374f828` | 0x6c | 4 | 4 | [VEF]overflow: y = %x; [VEF]overflow:ret = %x; [VEF]overflow:x1 = %x |
| `0x6374f894` | 0x76 | 4 | 4 | [VEF]overflow: y = %x; [VEF]overflow:ret = %x; [VEF]overflow:x1 = %x |
| `0x6374fc76` | 0x12 | 1 | 1 | [VEF][RE] Received PATH_INPUT_INFO COMP |
| `0x6374fc88` | 0x46 | 1 | 1 | [VEF]VefPathCmdSetInputInfo InPin:%x |
| `0x6374fd88` | 0xf2 | 3 | 3 | [VEF][RE] Received PATH_SET_PATH COMP (uniqueId = %d; [VEF][RE] VefPathCmdSetPathComp::Execute  Continue; [VEF][RE] VefPathCmdSetPathComp::Execute SetStatus(  |
| `0x6374feb0` | 0x40a | 1 | 1 | [VEF]VefPathCmdSetPath::Activate setPath 0x%02x |
| `0x637502ba` | 0x8c | 1 | 1 | [VEF][RE] VefPathCmdSetPath::Execute  COMP_SEND |
| `0x63750346` | 0x2cc | 2 | 2 | [VEF][RE] VefPathCmdSetPath::Execute  COMP_WAIT; [VEF][RE] VefPathCmdSetPath::Execute  ERR |
| `0x6375069c` | 0x44 | 1 | 1 | [VEF]set_effect scroll ack %x |
| `0x637507e4` | 0x68 | 1 | 1 | [VEF]set_effect scroll comp %x |
| `0x63750afc` | 0x14c | 2 | 2 | [VEF] can't detect R Image info; [VEF]scroll fatal err 1 |
| `0x63750c48` | 0x74 | 1 | 1 | [VEF]scroll fatal err 2 |
| `0x63751e54` | 0x154 | 1 | 1 | [VEF]Map Area alloc %x err |
| `0x63752df8` | 0xdc | 1 | 1 | [VEF]PathPrmsList OverFlow |
| `0x6375374a` | 0x206 | 1 | 1 | [VEF]NotConnect YC FRee |
| `0x63753950` | 0x34 | 1 | 1 | [VEF] SndSdsAddrErr |
| `0x63753984` | 0x34 | 1 | 1 | [VEF] RcvSdsAddrErr |
| `0x637539b8` | 0x76 | 1 | 1 | [VEF] AddSndSds AddrErr |
| `0x6375406c` | 0x216 | 6 | 5 | [VEF] DOWNCON: NTSC 30p24p; [VEF] DOWNCON: NTSC 60i60p; [VEF] DOWNCON: PAL 25p |
| `0x637543d2` | 0x22 | 1 | 1 | [VEF][RE] SubsystemAccessorIf::SetMode %d |
| `0x63754b14` | 0x24c | 1 | 1 | [VEF]Recieve CpuSelectComp |
| `0x63754ef0` | 0x7a | 1 | 1 | [VEF]SystemCallbackExec id:%x err:%x |
| `0x63754ff0` | 0xc92 | 7 | 3 | [VEF] exec time Initialize; [VEF] exec time max = %x, ave = %x; [VEF] send set path |
| `0x6375634a` | 0x3d8 | 1 | 1 | [VEF] free DMM_UNITTYPE_DATEREC_WORK_YC |
| `0x637567c0` | 0x398 | 1 | 1 | [VEF] face No! |
| `0x63756cf0` | 0x1a4 | 1 | 1 | [VEF]snd clone pin Error |
| `0x63758840` | 0x56 | 1 | 1 | [VEF]SystemVfxCallbackExec id:%x err:%x |
| `0x63758896` | 0x20 | 1 | 1 | [VEF] Receive InfraMulticast PauseReleaseNotify |
| `0x637588b6` | 0x20 | 1 | 1 | [VEF] Receive InfraMulticast PauseNotify |
| `0x637588d6` | 0x20 | 1 | 1 | [VEF] Receive InfraMulticast RegistComp |
| `0x637588f6` | 0x20 | 1 | 1 | [VEF] Receive InfraMulticast UnregistComp |
| `0x63758994` | 0x48 | 1 | 1 | [VEF] Send InfraMulticast Unegist Pause Release |
| `0x637589dc` | 0x44 | 1 | 1 | [VEF] Send InfraMulticast Unegist Pause |
| `0x63758a20` | 0x44 | 1 | 1 | [VEF] Send InfraMulticast Regist Pause Release |
| `0x63758a64` | 0x62 | 1 | 1 | [VEF] Send InfraMulticast Regist Pause |
| `0x63759058` | 0xd4 | 4 | 4 | [VEF]release rc; [VEF]release rc err %x; [VEF]release vfx |
| `0x63759160` | 0x114 | 2 | 2 | [VEF] YcPin MemMgrOpenErr %x; [VEF] size %d %d |
| `0x637594ac` | 0x1ac | 5 | 4 | [VEF] err fatal; [VEF]RC call %x; [VEF]VFX err %x |
| `0x637599dc` | 0x1cc | 4 | 4 | [VEF]RC err %x; [VEF]VFX err %x; [VEF]dmm err open %x |
| `0x63759d14` | 0x86 | 1 | 1 | [VEF]set_effect scroll ack %x |
| `0x63759d9a` | 0x92 | 1 | 1 | [VEF]set_effect scroll comp %x (%d, %d) (%d, %d) |
| `0x6375a1a0` | 0x1c8 | 3 | 3 | [VEF] zoom end   (%d, %d),(%d, %d); [VEF] zoom start (%d, %d),(%d, %d); [VEF]dmm alloc err |

### Referenced strings (131)

| string | text | sites | first ldr |
| --- | --- | ---: | --- |
| `0x63efc43b` | `[VEF]SetEffect Comp %x` | 1 | `0x63740920` |
| `0x63efc452` | `[VEF]dmm alloc rdv err` | 2 | `0x63740ddc` |
| `0x63efc469` | `[VEF]release rc` | 2 | `0x63740ea4` |
| `0x63efc479` | `[VEF]free receive mem` | 1 | `0x63740ec8` |
| `0x63efc48f` | `[VEF]scroll dmm err open %x` | 2 | `0x637411fa` |
| `0x63efc4ab` | `[VEF]RC err %x` | 2 | `0x637413fa` |
| `0x63efc4ba` | `[VEF]set_effect scroll ack %x` | 3 | `0x6374143e` |
| `0x63efc4d8` | `[VEF]set_effect scroll comp %x off=(%d, %d), siz=(%d, %d)` | 1 | `0x637414bc` |
| `0x63efc512` | `[VEF] start (%d, %d),(%d, %d)` | 1 | `0x6374191c` |
| `0x63efc530` | `[VEF] end   (%d, %d),(%d, %d)` | 1 | `0x6374192e` |
| `0x63efc54e` | `[VEF] ref=%x, tim = %x, mirror(%d, %d)` | 1 | `0x63741940` |
| `0x63efc575` | `[VEF] Mode=%d  speed X=(%d,%d,%d) Y=(%d,%d,%d)` | 1 | `0x63741966` |
| `0x63efc5a4` | `[VEF]receive stop` | 1 | `0x637419ec` |
| `0x63efc5b6` | `[VEF]SetEffectComp id = %x %x` | 1 | `0x63741ee4` |
| `0x63efc656` | `[VEF] change VEF Tsk Priority to %d` | 2 | `0x637422b8` |
| `0x63efc67a` | `[VEF]dmm alloc err` | 2 | `0x6374240a` |
| `0x63efc68d` | `[VEF] rc callback v:%x error:%x` | 1 | `0x63742b7a` |
| `0x63efc6ad` | `[VEF] rc result error:%x` | 4 | `0x63743008` |
| `0x63efc6c6` | `[VEF] vfx callback v:%x error:%x` | 1 | `0x6374428a` |
| `0x63efc750` | `[VEF][RE] Received EFFECT_CANCEL COMP (uniqueId = %d)` | 1 | `0x63749a26` |
| `0x63efc786` | `[VEF][RE] VefEffectCmdEffectCancelComp::Execute  SetStatus( COMP_SEND )` | 1 | `0x63749a5c` |
| `0x63efc7ce` | `[VEF][RE] VefEffectCmdEffectCancelComp::Execute  Continue` | 1 | `0x63749a6e` |
| `0x63efc85d` | `[VEF] receive cancel effect %x` | 1 | `0x63749b58` |
| `0x63efc87c` | `[VEF][RE] VefEffectCmdEffectCancel::Activate - VFC Sync!!!` | 1 | `0x63749b8c` |
| `0x63efc8b7` | `[VEF][RE] VefEffectCmdEffectCancel::Execute COMP_WAIT` | 1 | `0x63749cec` |
| `0x63efc8ed` | `[VEF][RE] VefEffectCmdEffectCancel::Execute COMP_SEND` | 1 | `0x63749d1a` |
| `0x63efc923` | `[VEF][RE] VefEffectCmdEffectCancel::Execute - currentVfc(%d) >= targetVfc(%d)` | 1 | `0x63749dc4` |
| `0x63efc971` | `[VEF][RE] VefEffectCmdEffectCancel::Execute - currentVfc(%d) <  targetVfc(%d)` | 1 | `0x63749dd2` |
| `0x63efc9bf` | `[VEF][RE] Received EFFECT_READY COMP (uniqueId = %d)` | 1 | `0x6374a056` |
| `0x63efc9f4` | `[VEF][RE] SetStatus( COMP_SEND )` | 2 | `0x6374a08c` |
| `0x63efca15` | `[VEF][RE] SetStatus( NOTIFY_SEND )` | 2 | `0x6374a0a4` |
| `0x63efca38` | `[VEF][RE] VefEffectCmdEffectReadyComp::Execute  Continue` | 1 | `0x6374a0b6` |
| `0x63efcac5` | `[VEF][RE] Received EFFECT_READY NOTIFY (uniqueId = %d)` | 2 | `0x6374a186` |
| `0x63efcb52` | `[VEF] EffectReadyNotify %x %x` | 1 | `0x6374a268` |
| `0x63efcb70` | `[VEF] EffectReadyComp %x %x` | 1 | `0x6374a2a8` |
| `0x63efcb8c` | `[VEF] Receive EffectReady serialNo = %x, mapType = %x` | 1 | `0x6374a2e2` |
| `0x63efcbc2` | `[VEF][RE] Received SET_EFFECT COMP` | 1 | `0x6374a368` |
| `0x63efcbe5` | `[VEF]receive effectEnd ` | 1 | `0x6374a394` |
| `0x63efcbfd` | `[VEF]EffectEnd Ack err = %x` | 1 | `0x6374a4b8` |
| `0x63efcc3a` | `[VEF]receive setEffect id = %x, ptm = %x` | 1 | `0x6374a6c4` |
| `0x63efcc63` | `[VEF][RE] VefEffectCmdSetEffect::Activate - NO MEM!!!` | 1 | `0x6374a6f6` |
| `0x63efcc99` | `[VEF][RE] VefEffectCmdSetEffect::Activate - VFC Sync(COLORBAR / DATE)!!!` | 1 | `0x6374a7f6` |
| `0x63efcce2` | `[VEF][RE] VefEffectCmdSetEffect::Activate - VFC Sync(FADE)!!!` | 1 | `0x6374a810` |
| `0x63efcd51` | `[VEF] reverse %x %x` | 1 | `0x6374a9d2` |
| `0x63efcd65` | `[VEF]send SetEffectComp` | 1 | `0x6374ace4` |
| `0x63efcd7d` | `[VEF][RE] VefEffectCmdSetEffect::Execute - currentVfc(%d) >= targetVfc(%d)` | 1 | `0x6374ae76` |
| `0x63efcdc8` | `[VEF][RE] VefEffectCmdSetEffect::Execute - currentVfc(%d) <  targetVfc(%d)` | 1 | `0x6374ae84` |
| `0x63efcf5b` | `[VEF] reply_osal_id=%#x, mirror_osal_id=%#x` | 1 | `0x6374b7c4` |
| `0x63efcf87` | `[VEF] my_osal_id=%#x, mirror_osal_id=%#x` | 1 | `0x6374b8ae` |
| `0x63efcfea` | `[VEF]mute Off` | 3 | `0x6374bde6` |
| `0x63efcff8` | `[VEF] effect duplication %x` | 3 | `0x6374be24` |
| `0x63efd014` | `[VEF]Receive Stream End` | 3 | `0x6374be56` |
| `0x63efd02c` | `[VEF]cancel` | 4 | `0x6374bf7e` |
| `0x63efd038` | `[VEF] Not Finish Create Map` | 3 | `0x6374c062` |
| `0x63efd054` | `[VEF] Not Match Map Size (%d, %d) (%d, %d) ` | 3 | `0x6374c07c` |
| `0x63efd080` | `[VEF] workHandle = %x addr = %x ` | 2 | `0x6374c376` |
| `0x63efd0a1` | `[VEF] receive duplication` | 1 | `0x6374c508` |
| `0x63efd0bb` | `[VEF]dmm alloc err %x` | 1 | `0x6374c63e` |
| `0x63efd0d1` | `[VEF]send setEffect comp %x` | 1 | `0x6374cf42` |
| `0x63efd0ed` | `[VEF] change MapGen Tsk Priority to %d` | 2 | `0x6374d414` |
| `0x63efd114` | `[VEF] workHandle = %x addr = %x` | 1 | `0x6374d482` |
| `0x63efd134` | `[VEF] receive duplication %x` | 1 | `0x6374d82a` |
| `0x63efd151` | `[VEF] map size error %d %d` | 1 | `0x6374e09e` |
| `0x63efd16c` | `[VEF] transTime = %x` | 1 | `0x6374e47e` |
| `0x63efd181` | `[VEF] vfx callback = %x` | 1 | `0x6374e4b4` |
| `0x63efd199` | `[VEF]set effect comp id = %x, err = %x` | 8 | `0x6374e52a` |
| `0x63efd1c0` | `[VEF] vfx ret = %x` | 1 | `0x6374ebd4` |
| `0x63efd1d3` | `[VEF] effect duplication %x seq = %x` | 1 | `0x6374ed6c` |
| `0x63efd1f8` | `[VEF]Alloc YCMem` | 1 | `0x6374eece` |
| `0x63efd209` | `[VEF] NO_REC Sepia Err =%x` | 1 | `0x6374f07e` |
| `0x63efd224` | `[VEF] EFFECT NO_REC WIPE PARAM ERR` | 1 | `0x6374f77e` |
| `0x63efd247` | `[VEF]overflow:x1 = %x` | 2 | `0x6374f850` |
| `0x63efd25d` | `[VEF]overflow:x2 = %x` | 2 | `0x6374f85a` |
| `0x63efd273` | `[VEF]overflow: y = %x` | 2 | `0x6374f864` |
| `0x63efd289` | `[VEF]overflow:ret = %x` | 2 | `0x6374f86e` |
| `0x63efd2a0` | `[VEF][RE] Received PATH_INPUT_INFO COMP` | 1 | `0x6374fc74` |
| `0x63efd2c8` | `[VEF]VefPathCmdSetInputInfo InPin:%x` | 1 | `0x6374fc96` |
| `0x63efd2ed` | `[VEF][RE] Received PATH_SET_PATH COMP (uniqueId = %d)` | 1 | `0x6374fd96` |
| `0x63efd323` | `[VEF][RE] VefPathCmdSetPathComp::Execute SetStatus( COMP_SEND )` | 1 | `0x6374fdd6` |
| `0x63efd363` | `[VEF][RE] VefPathCmdSetPathComp::Execute  Continue` | 1 | `0x6374fde8` |
| `0x63efd407` | `[VEF]VefPathCmdSetPath::Activate setPath 0x%02x` | 1 | `0x6374fece` |
| `0x63efd44d` | `[VEF][RE] VefPathCmdSetPath::Execute  COMP_SEND` | 1 | `0x637502cc` |
| `0x63efd47d` | `[VEF][RE] VefPathCmdSetPath::Execute  COMP_WAIT` | 1 | `0x63750392` |
| `0x63efd4ad` | `[VEF][RE] VefPathCmdSetPath::Execute  ERR` | 1 | `0x637503ca` |
| `0x63efd4d7` | `[VEF]set_effect scroll comp %x` | 1 | `0x637507f4` |
| `0x63efd4f6` | `[VEF] can't detect R Image info` | 1 | `0x63750bca` |
| `0x63efd516` | `[VEF]scroll fatal err 1` | 1 | `0x63750c2a` |
| `0x63efd52e` | `[VEF]scroll fatal err 2` | 1 | `0x63750caa` |
| `0x63efd565` | `[VEF]Map Area alloc %x err` | 1 | `0x63751f30` |
| `0x63efd5a3` | `[VEF]PathPrmsList OverFlow` | 1 | `0x63752e78` |
| `0x63efd5be` | `[VEF]NotConnect YC FRee` | 1 | `0x63753846` |
| `0x63efd5d6` | `[VEF] SndSdsAddrErr` | 1 | `0x63753958` |
| `0x63efd5ea` | `[VEF] RcvSdsAddrErr` | 1 | `0x6375398c` |
| `0x63efd5fe` | `[VEF] AddSndSds AddrErr` | 1 | `0x637539ca` |
| `0x63efd616` | `[VEF] DOWNCON: PAL 50i50p` | 1 | `0x637540f8` |
| `0x63efd630` | `[VEF] DOWNCON: PAL 25p` | 1 | `0x63754116` |
| `0x63efd647` | `[VEF][ERROR] Invalid clk_rate (%d)` | 2 | `0x63754130` |
| `0x63efd66a` | `[VEF] DOWNCON: NTSC 60i60p` | 1 | `0x6375413a` |
| `0x63efd685` | `[VEF] DOWNCON: NTSC 30p24p` | 1 | `0x63754156` |
| `0x63efd6a0` | `[VEF][RE] SubsystemAccessorIf::SetMode %d` | 1 | `0x637543e2` |
| `0x63efd6ef` | `[VEF]Recieve CpuSelectComp` | 1 | `0x63754c28` |
| `0x63efd70a` | `[VEF]SystemCallbackExec id:%x err:%x` | 1 | `0x63754f04` |
| `0x63efd813` | `[VEF] exec time Initialize` | 1 | `0x637558e6` |
| `0x63efd82e` | `[VEF] exec time max = %x, ave = %x` | 1 | `0x63755940` |
| `0x63efd851` | `[VEF] send set path` | 5 | `0x63755998` |
| `0x63efd95a` | `[VEF] free DMM_UNITTYPE_DATEREC_WORK_YC` | 1 | `0x63756576` |
| `0x63efd9c8` | `[VEF] face No!` | 1 | `0x63756a32` |
| `0x63efd9fc` | `[VEF]snd clone pin Error` | 1 | `0x63756e50` |
| `0x63efda52` | `[VEF]SystemVfxCallbackExec id:%x err:%x` | 1 | `0x63758852` |
| `0x63efda7a` | `[VEF] Receive InfraMulticast PauseReleaseNotify` | 1 | `0x63758894` |
| `0x63efdaaa` | `[VEF] Receive InfraMulticast PauseNotify` | 1 | `0x637588b4` |
| `0x63efdad3` | `[VEF] Receive InfraMulticast RegistComp` | 1 | `0x637588d4` |
| `0x63efdafb` | `[VEF] Receive InfraMulticast UnregistComp` | 1 | `0x637588f4` |
| `0x63efdb25` | `[VEF] Send InfraMulticast Unegist Pause Release` | 1 | `0x6375899e` |
| `0x63efdb55` | `[VEF] Send InfraMulticast Unegist Pause` | 1 | `0x637589e6` |
| `0x63efdb7d` | `[VEF] Send InfraMulticast Regist Pause Release` | 1 | `0x63758a28` |
| `0x63efdbac` | `[VEF] Send InfraMulticast Regist Pause` | 1 | `0x63758a6c` |
| `0x63efdbd3` | `[VEF]release vfx err %x` | 1 | `0x63759082` |
| `0x63efdbeb` | `[VEF]release vfx` | 1 | `0x63759088` |
| `0x63efdbfc` | `[VEF]release rc err %x` | 1 | `0x6375909a` |
| `0x63efdc22` | `[VEF] YcPin MemMgrOpenErr %x` | 1 | `0x6375917c` |
| `0x63efdc3f` | `[VEF] size %d %d` | 1 | `0x637591b8` |
| `0x63efdc50` | `[VEF] err fatal` | 1 | `0x637594dc` |
| `0x63efdc60` | `[VEF]RC call %x` | 2 | `0x63759588` |
| `0x63efdc70` | `[VEF]VFX err %x` | 2 | `0x637595ae` |
| `0x63efdc80` | `[VEF]VFX2 err %x` | 1 | `0x63759616` |
| `0x63efdc91` | `[VEF]dmm err open %x` | 1 | `0x63759a70` |
| `0x63efdca6` | `[VEF]iib driver ena_sync err %x` | 1 | `0x63759acc` |
| `0x63efdcc6` | `[VEF]set_effect scroll comp %x (%d, %d) (%d, %d)` | 1 | `0x63759df4` |
| `0x63efdcf7` | `[VEF] zoom start (%d, %d),(%d, %d)` | 1 | `0x6375a212` |
| `0x63efdd1a` | `[VEF] zoom end   (%d, %d),(%d, %d)` | 1 | `0x6375a224` |

### Orphan strings (4)

| string | text |
| --- | --- |
| `0x63efc6fb` | `[VEF][RC_Acquire] id:0x%X, Func:0x%X` |
| `0x63efc720` | `[VEF][ERR] VefVfxEffectDrvAccessor::Exec err %d` |
| `0x63efcc19` | `[VEF]send scnenarioEnd out_pin%x` |
| `0x63efcfb0` | `[VEF] Overflow MemoryPool` |
