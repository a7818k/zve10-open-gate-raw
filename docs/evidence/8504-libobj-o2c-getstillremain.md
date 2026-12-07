# E8504 - libObj.so O2C `GetStillRemain` tag and its six `[TAG]` loaders

Date: 2026-11-30. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or
network access; no firmware code was executed. This record raises, in shard O2C
(`docs/libobj-map/shards/O2C_effect_decoder_still.json`), exactly one entry:

- tag `GetStillRemain` (13 occurrences, `sample_vaddr` 0x0101bc47) `LOCATED -> DECOMPILED`, with
  `E8504` added to its evidence list. Occurrences and `sample_vaddr` are unchanged.

The six functions below are named internal functions; they are not shard `exports` items and are not
counted in the shard's `functions` block (total 21, `located` 12, `decompiled` 7, `spec_ready` 2,
`unmapped` 0), so no function count moves and no ledger is written here. Nothing is raised above
`DECOMPILED`: no byte was executed, so no `SPEC_READY` is claimed.

## Inputs and tools

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |

The hash is the map's `image_sha256`; addresses are file addresses (load base 0). Method: the loop's
`loop/tools/libobj.py` `dossier`/`disasm`/`refs` over the exact bodies below (capstone 5, Thumb-2),
plus direct `struct`/string reads of `.rodata`, `.data.rel.ro` and the GOT through the second
`PT_LOAD`. Every one of the six bodies was read to its last instruction (the `pop {…, pc}`); the
bytes after each body are the C++ exception-cleanup stubs (`__cxa_end_cleanup` 0x000fee50) and the
literal pool, and were checked to be data, not code. Ghidra C output was not used.

## What the tag and the six functions are

`GetStillRemain` is a MonCmd (monitor-command) command family, not capture-path code. The strings it
loads are the command's usage/seed text and its per-argument log lines:

| String | Addr | Loaded by |
| --- | --- | --- |
| `GetStillRemain` (command name) | 0x0101ca21 | `.data.rel.ro` 0x01355d74 only (the record at that address) |
| `GetStillRemain (Still/Panorama/Movie/Golfshot/PBCap)` | 0x0101ca30 | `.data.rel.ro` 0x01355d7c (usage of that record) |
| `GetStillRemain PBCapSize […]` usage block | 0x0101bd27 | 0x008854b4 |
| `GetStillRemain Golfshot […]` usage block | 0x0101bf07 | 0x00885624 |
| `GetStillRemain Movie […]` usage block | 0x0101c058 | 0x008856ec |
| `GetStillRemain Panorama […]` usage block | 0x0101c295 | 0x00885960 |
| `GetStillRemain Still […]` usage block | 0x0101c4e3 | 0x00885b80 |
| ` [GetStillRemain] : Param (…)` x12 | 0x0101bc47…0x0101c6ff | see the per-function tables |
| ` [GetStillRemain] : err=0x%x` | 0x0101beea | 0x008854b4, 0x00885624, 0x008856ec, 0x00885960, 0x00885b80 |

The record at 0x01355d74 is `{name 0x0101ca21, handler 0x00883499, usage 0x0101ca30}`, in the
name-record table reached through GOT 0x0136eb40 -> 0x01355c30; 0x00883498 is
`adds r2, r1, #4; subs r4, r0, #1; ldr r0, [GOT 0x01373408 -> 0x01355c60]` (the load at 0x008834a6);
`b.w MonLib::MonCmdParseSubCmd(0x00103f20)`, i.e. the parent command "GetStillRemain" with one sub-command
table. That table at 0x01355c60 is five 12-byte records `{name, handler|1, usage}`:

| Index | Name | Handler | Usage | Mode param 0x1067 |
| ---: | --- | --- | --- | ---: |
| 0 | `Still` 0x0101449b | 0x00885b81 | 0x0101ce81 | 0 |
| 1 | `Panorama` 0x00fd6225 | 0x00885961 | 0x0101cee9 | 1 |
| 2 | `Movie` 0x0101446a | 0x008856ed | 0x0101cf5a | 3 |
| 3 | `Golfshot` 0x0101cfc4 | 0x00885625 | 0x0101cfcd | 4 |
| 4 | `PBCap` 0x0101d01b | 0x008854b5 | 0x0101d021 | 5 |

(0x01355c9c = 0 terminates the table.) So the six items are the five sub-command handlers requested
plus their shared argument-parser, and the tag is the command's help/log text. Value 2 of the mode
PARAMID is not produced by any of the six; it is either assigned by another MonCmd of the same family
(`GetMediaRemain` 0x0101ca12 and `GetMovieRemain` 0x0101ca65 sit in the same record block) or dead in
this image - not established here.

## Common shape of the five sub-command handlers

All five are MonCmd handlers: `r0 = argc`, `r1 = argv` (argv[0] is the sub-command token, the argument
strings start at `argv+4`). Each:

1. constructs one `MWF::ObjMsg` with id **0x3700** and code **0x1031**
   (`MWF::ObjMsg::ObjMsg(unsigned int, unsigned int)` 0x000fff98, `mov.w r1,#0x3700`,
   `movw r2,#0x1031`);
2. adds PARAMID **0x1067** (int, `MWF::ParamStd_Template<unsigned int, (MWF::Param::Type)8>` ctor
   0x0010338c, `MWF::ObjMsg::AddParam` 0x00101d60, dtor 0x000fda0c) with the mode constant of the
   table above;
3. compares `argc - 1` against a per-command bound (`subs r0, r0, #1; cmp r0, #N; bgt …`). If too
   few arguments it logs that command's usage block through `MonCtrl::ConPrintfMessage`
   (0x001036dc on the `MonCtrl` singleton read through GOT 0x0142535c) and returns 1 without issuing;
4. otherwise calls the shared parser 0x0088516c with `(argv+4, &msg)`, which adds the five base
   PARAMIDs and returns 0 if any of them was not recognised (then the command returns 1 without
   issuing);
5. parses its own mode-specific arguments with `StrUtil::StrICmp` (0x0010135c) against the literal
   strings `"1"` (0x0107b606), `"2"` (0x00e75763), `"3"` (0x01068c70), `"4"` (0x00f4ce2c),
   `"5"` (0x00f4cec2), `"6"` (0x00f4cf58) - the numeric index is stored as the parameter value and the
   matched symbolic name (`STD`, `L`, `16_9`, …) is only used as the `%s` of the log line. An
   unrecognised string logs `UNDEFINE` (0x0106b1f5), adds nothing and aborts the command;
6. issues the message: reads the 32-bit `.bss` word at 0x01425334 (through GOT slot 0x0137267c), uses
   it as an index into the five-slot `.bss` pointer array at 0x01425344 (GOT slot 0x013720d4), loads
   that object's vtable slot at offset **+0x3c**, calls it to obtain an `MWF::ObjIf`, and calls
   `MWF::ObjIf::IssueCommandAsync(void*, MWF::ObjMsg*)` 0x000fd9b8 with the message; the returned
   status is logged as `err=0x%x`;
7. destroys the message (`MWF::ObjMsg::~ObjMsg` 0x000ff798) and returns **1** on every path.

The index at 0x01425334 is written by the `cntmgr idchange` handler 0x00884ce4 (its usage string
0x0101bb74 is `IdChange : cntmgr idchange <id>`): it parses `argv[1]` with
`StrUtil::StrDecToUInt32` 0x000fff8c, rejects >4 with `Bad id !!` (0x00e87139), requires the slot to be
non-null, then `str r6,[r3]` at 0x00884d54 stores the chosen 0..4. So the request is delivered to the
**currently selected** object of a five-entry table, not to the object matching the sub-command.

## The six functions, read in full

### 0x0088516c / 840 B - shared argument parser (body 0x0088516c..0x008853d6, EH 0x008853da..0x0088540a)

Signature in effect: `int f(char** argv, MWF::ObjMsg* msg)` (`r0` unused; `r1` = `argv` where the
five base arguments start, `r2` = message). Five blocks; each matches one string, logs, and only then
adds the parameter:

| Block | Argument | StrICmp sites | PARAMID added at | Symbol values (log string → stored) |
| --- | --- | --- | --- | --- |
| 1 | `argv[1]` JpgQuality | 0x00885184, 0x00885190, 0x0088519c | **0x105c** @ 0x008851f0 | `STD` 0x0102d9ce→0, `FINE` 0x0102d9e1→1, `EX` 0x00f9cc30→2 |
| 2 | `argv[2]` RawQuality | 0x00885204, 0x00885210 | **0x1084** @ 0x00885254 | `COMP` 0x0102da2a→0, `UNCOMP` 0x0102da3e→1 |
| 3 | `argv[3]` FileFormat | 0x00885268, 0x00885274, 0x00885280, 0x0088528c, 0x00885298, 0x008852a4 | **0x105d** @ 0x00885306 | `JPG` 0x0102da73→0, `JPG_RAW` 0x0102da86→1, `RAW` 0x0102da9d→2, `S3` 0x0102dab0→3, `S3_SMV` 0x0102dac2→4, `3D` 0x0102dad8→5 |
| 4 | `argv[4]` CropType | 0x0088531a, 0x00885326 | **0x106d** @ 0x00885368 | `NONE` 0x0102db09→0, `APSC` 0x0102db1d→1 |
| 5 | `argv[5]` DimType | 0x0088537a, 0x00885386 | **0x106e** @ 0x008853c2 | `2D` 0x0102db52→0, `3D` 0x0102dad8→1 |

Log strings (each `MonCtrl::ConPrintfMessage` at the given call site, no `__LINE__` argument in this
family): JpgQuality 0x0101bc47 @ 0x008851d2, RawQuality 0x0101bc71 @ 0x00885236, FileFormat
0x0101bc9b @ 0x008852ea, CropType 0x0101bcc5 @ 0x0088534c, DimType 0x0101bced @ 0x008853ac. On a
mismatch the same call logs `UNDEFINE` 0x0106b1f5 and the function returns 0 immediately
(`cmp r4,#0; beq 0x008853ce` after blocks 1-4 at 0x008851d6/0x0088523a/0x008852ee/0x00885352, and
`cbz r4,0x008853ce` at 0x008853b0 for block 5); otherwise `r4` is set to 1 at 0x008853c8 before the
last destructor and the return value is that `r4` (`mov r0, r4` at 0x008853ce, `pop` at 0x008853d6). Parameters already added are not rolled back when a later block
fails, so a failing call still leaves a partially populated message (which the callers discard).
Callees: `StrUtil::StrICmp` 0x0010135c ×15, `MonCtrl::ConPrintfMessage` 0x001036dc ×5,
`ParamStd_Template<unsigned int,Type 8>` ctor 0x0010338c / dtor 0x000fda0c, `ObjMsg::AddParam`
0x00101d60 ×5, `__cxa_end_cleanup` 0x000fee50 (unwind only). The literal pool follows from 0x0088540c.

### 0x008854b4 / 368 B - `PBCap` sub-command (body to 0x008855ca, EH 0x008855ce..0x008855e8)

Message id 0x3700/0x1031 built first at 0x008854ce; PARAMID **0x1067 = 5** at 0x008854ea. Bound
`argc-1 > 5` (0x008854f6..0x008854fc else usage); usage log 0x0101bd27 @ 0x00885506. Parser call
0x00885514; on 1 it parses `argv[6]` PBCapSize (sites 0x00885524, 0x00885530, 0x0088553c): `HD`
0x01022f16→0, `STD(16:9)` 0x0101bd14→1, `STD(4:3)` 0x0101bd1e→2 (log 0x0101bec1 @ 0x0088556c),
PARAMID **0x106f** @ 0x00885588, then issues at 0x008855a4/0x008855aa and logs 0x0101beea @ 0x008855b6.
Returns 1 at 0x008855c2.

### 0x00885624 / 200 B - `Golfshot` sub-command (body to 0x008856bc, EH 0x008856be..0x008856d0)

ObjMsg 0x3700/0x1031 @ 0x0088563c; PARAMID **0x1067 = 4** @ 0x00885654; bound `argc-1 > 4` (usage log
0x0101bf07 @ 0x0088566e). Parser call 0x0088567a, then no mode-specific argument: issues at
0x00885692/0x00885698, logs 0x0101beea @ 0x008856a8, returns 1 at 0x008856b4. The Golfshot usage block
mentions RawQuality in its text but the parser still adds PARAMID 0x1084 (shared block 2).

### 0x008856ec / 628 B - `Movie` sub-command (body to 0x008858c4, EH 0x008858c8..0x008858ec)

ObjMsg @ 0x00885706; PARAMID **0x1067 = 3** @ 0x00885722; bound `argc-1 > 6` (usage 0x0101c058 @
0x0088573e). Parser 0x0088574c. `argv[6]` DualRecSize (StrICmp calls 0x00885762…0x00885786, final
`cbnz` at 0x0088578a): `L` 0x0102db99→0,
`M` 0x0102dbaa→1, `S` 0x0102dbbb→2, `VGA` 0x0102dbcc→3 (log 0x0101c23f @ 0x008857be), PARAMID
**0x1070** @ 0x008857de. `argv[7]` movieAspect (StrICmp calls 0x008857f2…0x0088582a, final `cbnz` at
0x0088582e): `4_3` 0x00e98d82→0,
`16_9` 0x00e98da7→1, `3_2` 0x0111a053→2, `1_1` 0x0115aa92→3, `17_9` 0x0102aed6→4 (log 0x0101c26a @
0x00885866), PARAMID **0x1071** @ 0x00885882. Issues 0x0088589e/0x008858a4, err log @ 0x008858b0,
returns 1 at 0x008858bc.

### 0x00885960 / 544 B - `Panorama` sub-command (body to 0x00885afa, EH 0x00885afe..0x00885b22)

ObjMsg @ 0x0088597a; PARAMID **0x1067 = 1** @ 0x00885996; bound `argc-1 > 6` (usage 0x0101c295 @
0x008859b2). Parser 0x008859c0. `argv[6]` PanoramaDirection: `V` 0x0104aaac→0, `H` 0x0102d05b→1
(log 0x0101c486 @ 0x00885a0c), PARAMID **0x1068** @ 0x00885a2a. `argv[7]` PanoramaSize: `WIDE`
0x0102dce2→0, `STD` 0x0102d9ce→1, `16_9` 0x00e98da7→2, `360DEG` 0x0102dd20→3 (log 0x0101c4b7 @
0x00885a9e), PARAMID **0x1069** @ 0x00885ab6. Issues 0x00885ad2/0x00885ad8, err log @ 0x00885ae6,
returns 1 at 0x00885af2.

### 0x00885b80 / 628 B - `Still` sub-command (body to 0x00885d58, EH 0x00885d5c..0x00885d80)

The only one that checks the argument count *before* building the message: `subs r4, r0, #1; cmp r4, #6;
bgt` at 0x00885b84..0x00885b92, usage 0x0101c4e3 logged @ 0x00885b9e, then `ObjMsg` @ 0x00885bb0,
PARAMID **0x1067 = 0** @ 0x00885bca, parser call 0x00885be0 (`r0` = argc-1, which the parser ignores).
`argv[6]` StillSize: `L` 0x0102db99→0, `M` 0x0102dbaa→1, `S` 0x0102dbbb→2, `VGA` 0x0102dbcc→3 (log
0x0101c6d6 @ 0x00885c52), PARAMID **0x1002** @ 0x00885c72. `argv[7]` StillAspect: `3_2` 0x0111a053→0,
`4_3` 0x00e98d82→1, `16_9` 0x00e98da7→2, `1_1` 0x0115aa92→3, `17_9` 0x0102aed6→4 (log 0x0101c6ff @
0x00885cfa), PARAMID **0x105b** @ 0x00885d16. Issues 0x00885d32/0x00885d38, err log @ 0x00885d44,
returns 1 at 0x00885d50.

## What this means for the still-remain estimate

These six bodies do **not** compute a still-remain count. They are the request builder of a debug
command: the five base items (JpgQuality 0x105c, RawQuality 0x1084, FileFormat 0x105d, CropType
0x106d, DimType 0x106e) plus the mode PARAMID 0x1067 (0/1/3/4/5 = Still/Panorama/Movie/Golfshot/PBCap)
and, per mode, DualRecSize 0x1070 + MovieAspect 0x1071, PanoramaDirection 0x1068 + PanoramaSize
0x1069, StillSize 0x1002 + StillAspect 0x105b, or PBCapSize 0x106f, are packed as `unsigned int`
parameters of one `ObjMsg(0x3700, 0x1031)` and issued asynchronously to the object currently selected
in the five-entry table. The only value any of them sees back is that call's status, logged as
`err=0x%x`; whether the reply of 0x3700/0x1031 carries the estimate, and which module consumes it, is
not in this slice. The estimate tags of this shard (`CalcStillRemainNormal` 0x0102537c,
`CalcStillRemainDual` 0x01025114, `CalcStillRemainMargin` 0x01024a41, `GetStillRemainQuality`
0x0102138e, `GetStillRemainInWriting` 0x01025495) are separate items and are not graded here.

## Confirmed / not claimed

Confirmed by reading every byte of the six bodies: addresses/sizes, the single `ObjMsg(0x3700, 0x1031)`
per handler, the PARAMIDs and their value tables above, the `argc`/`argv` shapes (usage when
`argc-1 <= N`), the `StrICmp` literal strings, all log strings and call sites, the issue path
(0x01425334 index, 0x01425344 five-slot table, vtable +0x3c, `ObjIf::IssueCommandAsync` 0x000fd9b8),
the return value 1 of all five handlers and the 0/1 result of 0x0088516c, and the MonCmd registration
chain (record 0x01355d74 -> 0x00883498 -> `MonCmdParseSubCmd` 0x00103f20 -> table 0x01355c60).

Not decoded / not claimed: the object class behind the five table entries at 0x01425344 and the
`+0x3c` slot (no RTTI or vtable for it in this slice); the owner that populates that table (no writer
of 0x01425344 found by GOT/relocation search); the handler of `ObjMsg` 0x3700/0x1031 and whether its
reply carries the still-remain number; the meaning of mode value 2 (not produced by any of the six);
the identity of PARAMIDs 0x1002/0x105b, 0x1067-0x1071, 0x105c/0x105d/0x1084 beyond the `%s` names
logged next to them; nothing above `DECOMPILED` is claimed because no byte was executed.

Image SHA-256: `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`.
