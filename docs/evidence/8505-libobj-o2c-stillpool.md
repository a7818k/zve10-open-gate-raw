# E8505 - libObj.so O2C `StillPool`: the fifteen InfraStillPool command wrappers

- **Date:** 2026-11-30
- **Scope:** 100 % offline. Static read-only decode of fifteen internal (`.ARM.exidx`-only,
  unnamed) Thumb-2 bodies of `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared
  object, load base 0 (map addresses are file addresses).
- **Status:** the tag `StillPool` (23 occurrences, sample `0x0105a7cb`) moves `LOCATED -> DECOMPILED`
  in shard O2C (`docs/libobj-map/shards/O2C_effect_decoder_still.json`); `E8505` is appended to its
  evidence list, its `occurrences` and `sample_vaddr` are unchanged. Nothing is `SPEC_READY`: no
  original byte was executed in this slice, so no replay contract exists.
- **Related:** E2742 (the tag-string xref scan that made `StillPool` `LOCATED`; ledger
  `docs/libobj-map/tag-xrefs.jsonl`); E2746 (PLT/GOT of this image; the unlock PLT 0x00104770);
  E2745/E2749/E2751 (broad linked scans that already touch these addresses without decoding them).
- **Not a map item:** these fifteen functions are not exports, are not part of the shard's `functions`
  counts and get no ledger row. `functions` is unchanged by this record.

## 1. Input and method

| Item | Value |
| --- | --- |
| Image | `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`) |
| SHA-256 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| Architecture | ARMv7 Thumb-2, `.ARM.exidx` rows for every body (no export, no symbol) |

Every body was disassembled instruction by instruction with the loop's
`loop/tools/libobj.py disasm <va> --lines 1200` (capstone 5) from its exact row start to its last
own byte, then read in full; the trailing lines that decode as `ldm`/`lsls`/`bkpt` garbage are the
literal pool inside the row and were read as words, not as code. String targets were re-resolved
from the literal and the `add rX, pc` instruction. Nothing below comes from decompiled C.

The bodies are the client half of the `InfraStillPool` command module: the string block at
`0x011750d6..0x011751ed` carries `[InfraStillPool] `, `InfraStillPool`, `Infra StillPool Command`,
`[Mcmd] SendAndRecvSyncCmd`, `InfraStillPoolMcmd.cpp`. Eleven bodies print their `[StillPool] <name>`
line through 0x00976990; the other four print it through `MonCtrl::ConPrintfMessage` 0x001036dc:
0x0095f098 (call at 0x0095f0b6), 0x0095f1bc (0x0095f1dc), 0x0095f300 (0x0095f320) and 0x0095f444
(0x0095f464). All twenty-three `[StillPool]`-prefixed
strings in the image (the tag's 23 occurrences) are loaded only from these fifteen bodies; the index
reports no other code loader for any of them.

### 1.1 Arguments, return values and the shared helper

`r0` is an object with these members, observed at the call sites (member types are what the bodies do
with them, not RTTI): `+0x0` pointer to the object that owns the `pthread_mutex_t` at `+4` (the bodies
load `[r0]` and call 0x001377b0, which does `adds r0,#4; b pthread_mutex_lock` 0x000fe578);
`+0x4` and `+0x8` `MonCtrl*` loggers; `+0xc` a third `MonCtrl*` used by the helper; `+0x10` the
`MWF::EventWrapper*` used for `SendAndRecv`; `+0x14` a `u32` copied into the request-event payload of
0x0095f098. Every body has exactly one `bl 0x001377be` (which does `adds r0,#4; b.w` the PLT stub
0x00104770 = `pthread_mutex_unlock`) on its normal return path; the cleanup blocks reached from the
exception tables (e.g. 0x0095df56, 0x0095eaa0) call only destructors and `__cxa_end_cleanup` 0x000fee50,
never the unlock, so an unwind leaks the lock.

The large request object is passed by value, split: its first 8 bytes in `r2:r3` (staged at
`r7+0x70`, resp. `r7+0x50`/`r7+0x60`/`r7+0x68` per frame) and its remaining `0x4c` bytes on the
caller's stack, and the body wraps both with `MWF::Struct(ptr, 0x54, 1)` (0x001023d8). The next
argument is a second, `0x10`-byte by-value struct at `r7+0xc4` (resp. `0xa4`/`0x9c`/`0xb4`); its log
lines in the getters label its four words `groupType`, `categoryType`, `groupId`, `contentId`, and
the reply-read of PARAMID 0x1004 hands that same 0x10-byte record back. Trailing scalars follow at
`r7+0xd4..` (`0xd0..0xe8` in the widest frames). Verified against the first caller,
0x00952a3e inside 0x009529c8: it `memcpy`s 0x4c bytes to `sp`, writes the two pointers as `r2:r3`,
and stores the trailing values at `[sp+0x5c..]`.

**Shared helper 0x0095dd50 (88 B, `0x0095dd50..0x0095dda4` + literal at `0x0095dda4`).** It is not a
tag loader and not one of the fifteen; all fifteen call it with `r1 = &request ObjMsg` and
`r2 = &reply ObjMsg`:

1. prints `[Mcmd] SendAndRecvSyncCmd` (`0x01175123`; the immediate at `0x95dda4` resolves through
   `add r1, pc` to `0x01175129`, the suffix ` SendAndRecvSyncCmd` of that same literal) through
   `MonCtrl::ConPrintfMessage` 0x001036dc with `[this+0xc]`;
2. builds the 12-byte payload `{u32 magic 0x504c5453 ("STLP"), ObjMsg* request, ObjMsg* reply}` at
   `r7+4` with 0x007f2e5c (writes the magic, zeroes +4/+8), stores the two pointers;
3. calls `MWF::EventWrapper::SendAndRecv` 0x00101794 on `[this+0x10]` with `(&payload, 0xc, 0, 0)`;
4. returns 2 when either message pointer is null (impossible for these callers, both point at stack
   locals), 0 when `SendAndRecv` returned 0, 5 otherwise.

So the 0/2/5 codes of every body are: 0 = round trip accepted, 2 = missing local message, 5 =
`SendAndRecv` failure. Codes 7 and the getters' 1/2 come from each body (below).

Callees reused by nearly every body (each body also has the destructor chain
`MWF::Struct::~Struct` 0x00100754, `MWF::ObjMsg::~ObjMsg` 0x000ff798 and `__cxa_end_cleanup`
0x000fee50 on its unwind path, not repeated in the table):

| Callee | Meaning (from the call and its own body) |
| --- | --- |
| 0x00976990 | `MonCtrl::ConPutMessageHeader` 0x001039ac + `ConPutStr` 0x00104268 + optional `ConPutCRLF` 0x00100e8c: prints one tagged log line |
| 0x001036dc / 0x001030f8 | `MonCtrl::ConPrintfMessage(char const*, ...)` / `MonCtrl::ConPrintf` |
| 0x000fff98 | `MWF::ObjMsg::ObjMsg(unsigned int, unsigned int)` |
| 0x00101d60 / 0x0010303c | `MWF::ObjMsg::AddParam(unsigned int, MWF::Param const&)` / `(..., MWF::Param const*)` |
| 0x001000f0 | `MWF::ObjMsg::GetParam(unsigned int, MWF::Param::Type) const` |
| 0x0010338c / 0x000fe20c / 0x000fda0c | `ParamStd_Template<unsigned int,8>` ctor / `GetValue` / dtor |
| 0x00100ae8 / 0x000ffda0 / 0x000ff114 | `ParamStd_Template<int,7>` ctor / `GetValue` / dtor |
| 0x00100f38 / 0x000ff770 / 0x00104274 | `ParamStd_Template<bool,1>` ctor / `GetValue` / dtor |
| 0x001003a8 | `ParamStd_Template<unsigned short,6>::GetValue` |
| 0x000ff8e8 / 0x000fdf24 | `ParamStd_Template<void*,9>` ctor / dtor |
| 0x001029dc | `ParamArray_Template<bool,39>::GetValue` |
| 0x000fd168 | `MWF::Struct::GetValue` (the 4-word copy source) |
| 0x000fe08c | `MWF::ObjMsg::operator=` (copies the reply into the caller's message object) |
| 0x002ccaec | memcpy thunk -> `memcpy` 0x00102594 |
| 0x001377b0 / 0x001377be | `pthread_mutex_lock` / `pthread_mutex_unlock` on `[this]+4` |

## 2. The fifteen bodies (each read to its last byte)

Message-id notation `0x6108/<id>`: the first constructor argument is 0x6108 in all fifteen (the
command-module id; its meaning is not established), the second is the per-command id. "adds" lists
`PARAMID -> ParamStd type` written into the request, "reads" the `GetParam (id, type)` on the reply.

| # | Address / size | Log line (string, call site) | Msg id | Request adds | Reply reads | Return |
| ---: | --- | --- | --- | --- | --- | --- |
| 1 | `0x0095dda8` / 528 B `..0x0095df54` | `[StillPool] GetImage` `0x0105a7cb` @0x0095ddce | `0x6108/0x1009` | 0x1002 uint(media id), 0x1006 Struct(0x54), 0x1004 Struct(0x10), 0x3001 int(0), 0x1007 bool([r7+0xd4]), 0x5002 bool(same value) | 0x1001 int, then `operator=` of the reply into `*[r7+0xd8]` | helper 0/2/5; 2 if 0x1001 absent; 7 after `[StillPool] GetImage Err[%x] #contentId=0x%x` `0x0105a7e0` @0x0095df08 (args: code, `[r7+0xd0]`); 0 on success |
| 2 | `0x0095dfb8` / 332 B `..0x0095e0c8` | `[StillPool] ReleaseImage` `0x0105a80d` @0x0095dfda | `0x6108/0x100b` | 0x1002, 0x1006, 0x1004 | 0x1001 int | helper 0/2/5; 2 if 0x1001 absent; else 7 after ` ReleaseImage Error[%x] ###contentId=0x%x###` `0x0105a826` @0x0095e08c (`adds r5,#7`); 0 on success |
| 3 | `0x0095e104` / 376 B `..0x0095e23c` | `[StillPool] GetContentsCountInFolder` `0x0105a853` @0x0095e126 | `0x6108/0x2003` | 0x1002, 0x1006, 0x1004 | 0x1001 int, then **0x1005 int -> `*[r7+0xac]`** | helper 0/2/5; 2 if 0x1001 absent; 7 after ` GetContentsCountInFolder Error[%x]` `0x0105a878` @0x0095e1d4 or after ` GetContentsCountInFolder Error[ p_param = 0 ]` `0x0105a89c` @0x0095e1f2 (0x1005 absent); 0 on success |
| 4 | `0x0095e27c` / 752 B `..0x0095e4ec` | `[StillPool] GetSkippedEntryId` `0x0105a8cb` @0x0095e2ac, then `[StillPool] GetSkippedEntryId: skipType=0x%x -> filterInfo=0x%x` `0x0105a8e9` @0x0095e2e2 | `0x6108/0x2009` | 0x1002, 0x1006, 0x1004, 0x1005 int([r7+0xd4]), 0x501c uint(filterInfo), 0x501d bool([r7+0xe8]) | 0x1001 int, 0x5001 int -> `*[r7+0xe0]`, 0x1004 Struct(0x28) -> 4 words to `*[r7+0xdc]`, 0x100d uint -> `*[r7+0xe4]` | helper 0/2/5; 2 if 0x1001 absent; 7 after ` GetSkippedEntryId Error[%x]` `0x0105a929` @0x0095e402 unless the code equals `0x00015002` (literal 0x95e540), which is kept in `r5` and the read continues; 7 after ` GetSkippedEntryId  PARAMID_COUNT Error[ p_param = 0 ]` `0x0105a946`, `... PARAMID_ENTRY_ID Error[ p_param = 0 ]` `0x0105a97d` @0x0095e44a, or `GetSkippedEntryId PARAMID_ENTRY_CONTENT_TYPE Error[ p_param = 0]` `0x0105aa87` @0x0095e4a2; otherwise `r5` |
| 5 | `0x0095e56c` / 448 B `..0x0095e6dc` | `[StillPool] GetFirstEntryId` `0x0105aac8` @0x0095e592 | `0x6108/0x200d` | 0x1002, 0x1006, 0x1004 | 0x1001 int, 0x1004 Struct(0x28) -> 4 words to `*[r7+0xb4]`, then four `ConPrintf` lines | helper 0/2/5; 2 if 0x1001 absent; 7 after ` GetFirstEntryId Error[%x]` `0x0105aae4` @0x0095e644 or ` GetFirstEntryId  PARAMID_ENTRY_ID Error[ p_param = 0 ]` `0x0105aaff` @0x0095e662; 0 on success |
| 6 | `0x0095e72c` / 448 B `..0x0095e89c` | `[StillPool] GetLastEntryId` `0x0105ac0b` @0x0095e752 | `0x6108/0x200b` | 0x1002, 0x1006, 0x1004 | 0x1001 int, 0x1004 Struct(0x28) -> `*[r7+0xb4]`, four `ConPrintf` lines | helper 0/2/5; 2 if 0x1001 absent; 7 after ` GetLastEntryId Error[%x]` `0x0105ac26` @0x0095e804 or ` GetLastEntryId  PARAMID_ENTRY_ID Error[ p_param = 0 ]` `0x0105ac40` @0x0095e822; 0 on success |
| 7 | `0x0095e8ec` / 524 B `..0x0095ea9e` | `[StillPool] CheckImage` `0x0105ad47` @0x0095e918 | `0x6108/0x100f` | 0x1002, 0x1006, 0x1004, 0x1007 bool([r7+0xc4]), and **0x501e bool(1) only if the content-info out pointer `[r7+0xc8]` is non-null** | 0x1001 int; if it is 0 and the out pointer is non-null: 0x4001 ushort -> `*[r6]`, 0x4002 ushort -> `*[r6+2]` | 0 or 1 only, in **all** paths: 0 if the helper failed, if 0x1001 is absent, or after ` CheckImage Error[%x] #contentId=0x%x` `0x0105ad5e` @0x0095ea14; 1 otherwise (a missing 0x4001/0x4002 logs `[StillPool] GetContentInfo Error[ p_param = 0 ]` `0x0105ad84` @0x0095ea34 / @0x0095ea58 and still returns 1) |
| 8 | `0x0095eaf8` / 556 B `..0x0095ecd2` | `[StillPool] GetRestRegisterImage` `0x0105adb4` @0x0095eb1c | `0x6108/0x2021` | 0x1002, 0x1006, 0x1004 | 0x1001 int, 0x500b uint -> `*[r7+0xc4]`, 0x500c uint -> `*[r7+0xc8]`, 0x501a uint -> `*[r7+0xcc]`, 0x501b uint -> `*[r7+0xd0]` | helper 0/2/5; 7 when 0x1001 is absent (`PARAMID_ERR_CD Err`), when its value is non-zero (`infraErr [%x]`), or when any of 0x500b/0x500c/0x501a/0x501b is absent (` PARAMID_REST_REGISTER_IMAGE Err`, ` PARAMID_TOTAL_CONTENTS Err`, ` PARAMID_REST_REGISTER_IMAGE_IN_GROUPING Err`, ` PARAMID_TOTAL_CONTENTS_IN_GROUPING Err`, `0x0105add5/0x0105adf6/0x0105ae12/0x0105ae3f`); 0 otherwise. A missing sub-parameter logs and continues to the next read, so 7 can accompany the other outputs being written |
| 9 | `0x0095ed24` / 408 B `..0x0095ee78` | `[StillPool] GetIsRegsisterImaged` `0x0105ae67` @0x0095ed48 | `0x6108/0x2023` | 0x1002, 0x1006, 0x1004 | 0x1001 int, 0x500d bool -> `*[r7+0xb4]` (byte) | helper 0/2/5; 7 for a missing 0x1001 (`PARAMID_ERR_CD Err` @0x0095ee3a) or a non-zero code other than `0x12000` (`infraErr [%x]` @0x0095ee12); **1 when the code is `0x12000`**; 7 when 0x500d is absent (` PARAMID_IS_REGISTER_IMAGED Err` `0x0105ae88`); 0 on the normal read |
| 10 | `0x0095eebc` / 476 B `..0x0095f044` | `[StillPool] GetIsRegsisterImagedList` `0x0105aea8` @0x0095eeda | `0x6108/0x2023` (same id as #9) | 0x1002 uint, 0x5012 uint(r2), 0x5014 void*(r3), 0x5013 void*([r7+0x50]) | 0x1001 int, 0x5012 uint (list count), 0x5015 `ParamArray<bool,39>` (0x27); then `memcpy(*[r7+0x54], array, count)` via 0x002ccaec | helper 0/2/5; 7 for a missing 0x1001 (`[StillPool] PARAMID_ERR_CD Err`), a non-zero code other than `0x12000` (`[StillPool] infraErr [%x]` `0x0105aecd` @0x0095efd8), a missing 0x5012 (`[StillPool] PARAMID_LIST_COUNT Err` `0x0105af17` @0x0095f01a) or a missing 0x5015 (`[StillPool] PARAMID_LIST_IS_REGISTER_IMAGED Err` `0x0105aee7` @0x0095f01a); **1 when the code is `0x12000`**; 0 after the copy |
| 11 | `0x0095f098` / 292 B `..0x0095f186` | `[StillPool] ReqEventToStillPool(type=0x%x)` `0x0105af59` @0x0095f0b6 | `0x6108/0x2025` | 0x1002 uint, 0x500e Struct(0x10) = `{type, this[0x14], (type==0xff?0:r3), (type==0xff?0:[r7+0x50])}` | 0x1001 int | helper 0/2/5; then 0, or 7 after ` ReqNotifyEvent Error[%x]` `0x0105af84` @0x0095f15c when the code is non-zero. When 0x1001 is absent it returns 0 silently (no log) |
| 12 | `0x0095f1bc` / 324 B `..0x0095f2c2` | `[StillPool] SetResumePoint` `0x0105af9e` @0x0095f1dc | `0x6108/0x2015` | 0x1002, 0x1006, 0x1004 | 0x1001 int | helper 0/2/5; 0, or 7 after ` SetResumePoint Error[%x]` `0x0105afb9` @0x0095f28a |
| 13 | `0x0095f300` / 324 B `..0x0095f406` | `[StillPool] FocusPoint` `0x0105afd3` @0x0095f320 | `0x6108/0x200f` | 0x1002, 0x1006, 0x1004 | 0x1001 int | helper 0/2/5; 0, or 7 after the error branch at 0x0095f3ce whose literal is **`0x0105afb9`, the same ` SetResumePoint Error[%x]` text as #12** (verified from the word at `0x95f440` = `0x006fbbe9`; it is not a distinct `FocusPoint` string) |
| 14 | `0x0095f444` / 424 B `..0x0095f59a` | `[StillPool] SetContentsCount` `0x0105afea` @0x0095f464 | `0x6108/0x1023` | 0x1002, 0x1006 Struct(0x54), 0x1004 Struct(0x10), 0x5005 Struct(0x8), 0x5004 Struct(0x8) | 0x1001 int | helper 0/2/5; 0, or 7 after ` SetContentsCount Error[%x]` `0x0105b007` @0x0095f552 |
| 15 | `0x0095f5ec` / 424 B `..0x0095f750` (last instruction `bx lr`; row ends 0x0095f794) | `[StillPool] GetContentInfo` `0x0105b023` @0x0095f60e | `0x6108/0x2007` | 0x1002, then 0x1006 Struct(0x54), 0x1004 Struct(0x10) (the 0x54 struct is built after the uint is added) | 0x1001 int, 0x4001 ushort -> `*[r7+0xac]`, 0x4002 ushort -> `*[r7+0xb0]` | helper 0/2/5; 7 for a missing 0x1001 (`declines to 7` at 0x0095f71c, unlike #1-#6 which return 2), 7 after `[StillPool] GetContentInfo Error[%x]` `0x0105b03e` @0x0095f6c0, or 7 after `[StillPool] GetContentInfo Error[ p_param = 0 ]` `0x0105ad84` @0x0095f6de / @0x0095f70a when 0x4001/0x4002 is absent; 0 on success |

Notes that hold for the table:

- The `0x54`-byte struct goes out under PARAMID 0x1006 and the `0x10`-byte entry-id record under
  PARAMID 0x1004 in every body that has them; the getters #5/#6 receive the 0x1004 record back as a
  `MWF::Struct` (type 0x28) and copy its four words out. #4 receives it the same way and additionally
  prints the four words with `[ObjPlayer] [SkipEntryId]groupType : %x\n` `0x0105a9b7`,
  `categoryType` `0x0105a9eb`, `groupId` `0x0105aa1f`, `contentId` `0x0105aa53` at 0x0095e462 /
  0x0095e46e / 0x0095e47a / 0x0095e486 through `MonCtrl::ConPrintf` 0x001030f8. #5 and #6 do the
  same with `[ObjPlayer] [FirstEntryId]...` `0x0105ab37/ab6c/aba1/abd6` (0x0095e67a..0x0095e69e) and
  `[ObjPlayer] [LastEntryId]...` `0x0105ac77/acab/acdf/ad13` (0x0095e83a..0x0095e85e).
- Some log literals are suffixes of the tagged `[StillPool]` strings and are reached with the
  computed pointer, not with a separate literal: `infraErr [%x]` = `0x0105aecd`+11 and
  `PARAMID_ERR_CD Err` = `0x0105af3a`+11, both confirmed from the literal words (e.g.
  `0x006fc2c4` at `0x95ed0c` for 0x0105aed8, `0x006fc109` at `0x95eeb8` for 0x0105af45; the literal
  at `0x95f088` holds `0x006fbef3`).
- 0x1002 carries the id the caller passes first in `r1`; the one caller decoded here
  (0x00952a3e in 0x009529c8) puts `MprCtrl::GetMediaId([this+0x190])` (0x0010294c) in `r1` before
  `GetImage`. 0x1002 is therefore the media id in that call; the image carries no name for the
  PARAMID itself.
- 0x1001 is the error-code parameter: the bodies that name a missing 0x1001 call it
  `PARAMID_ERR_CD Err`, and every body reads it back as `int` and tests it for zero.
- 0x15002 (GetSkippedEntryId) and 0x12000 (GetIsRegsisterImaged / GetIsRegsisterImagedList) are
  compared against the returned code; their meaning is not established.

## 3. What was not decoded

- The meaning of the message-class constant 0x6108 and of message ids 0x1009/0x100b/0x100f/0x1023/
  0x2003/0x2007/0x2009/0x200b/0x200d/0x200f/0x2015/0x2021/0x2023/0x2025 (no symbol, table or server
  handler was located in this slice; the server side of the `SendAndRecv` round trip is not in the
  fifteen bodies).
- The names of PARAMIDs 0x3001, 0x4001, 0x4002, 0x5002, 0x5004, 0x5005, 0x5012, 0x5013, 0x5014,
  0x501e, 0x501c, 0x501d, 0x1002, 0x1006, 0x1007, 0x500e and of the two struct layouts (only the
  ids that their own log strings name are labelled: 0x1001, 0x1004, 0x1005, 0x100d, 0x5001, 0x500b,
  0x500c, 0x500d, 0x501a, 0x501b, 0x5012, 0x5015).
- The concrete type of the `r0` object and of the two/three `MonCtrl` members; the class owning the
  mutex behind `[this+0]`; the type of the 0x54-byte struct.
- No caller of the fifteen was decoded beyond the one `GetImage` call site used to pin the argument
  layout, and no `MWF::ObjMsg` server dispatch was followed.
- Nothing was executed: no replay, so no runtime contract and no `SPEC_READY`.

## 4. Tag and count effects

- Shard O2C, tag `StillPool`: `LOCATED -> DECOMPILED`, `evidence` `["E2742"] -> ["E2742","E8505"]`;
  `occurrences` 23 and `sample_vaddr` `0x0105a7cb` unchanged. Its 23 strings load only inside the
  fifteen bodies above.
- No export, no `functions` total, no ledger row: the fifteen rows are internal and unnamed.

## Confirmed / not claimed

Confirmed by reading the instruction stream of all fifteen bodies to their last own byte plus the
helper 0x0095dd50: the message ids, every PARAMID added and read with its `Param` type, every branch
and the return codes above, every logged string with its address and call site, and the callee list.
Not claimed: `SPEC_READY`, runtime behaviour, the semantics of 0x6108 and of the unnamed PARAMIDs, and
the server side. Image SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`.
