# E8568 - libObj.so O2B tags CallbackPointForMprAcsr, MP4, MP4AVC, PARAMID_HAS_XAVC_ERROR, SetMp4CompositeConfig

Date: 2026-12-02. Offline static analysis of the packaged ILCE-6400 2.00 updater. Image: `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`, SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, load base 0 (addresses are file addresses). No camera, USB or network access; no firmware code was executed.

This record raises, in shard O2B (`docs/libobj-map/shards/O2B_movie_encoder_mpracsr.json`), five tag entries `LOCATED -> DECOMPILED`, with `E8568` added after the existing `E2742`:

| Tag | Occurrences (unchanged) | sample_vaddr (unchanged) | Loader functions read in full |
| --- | --- | --- | --- |
| CallbackPointForMprAcsr | 1 | 0x0104d094 | 0x0091b100 |
| MP4 | 9 | 0x01004e7e | 0x0084e3a8, 0x009084f8, 0x0090965c, 0x009b4f38 |
| MP4AVC | 1 | 0x01054328 | 0x00946b3c |
| PARAMID_HAS_XAVC_ERROR | 1 | 0x00fa14d1 | 0x005d5454 |
| SetMp4CompositeConfig | 1 | 0x01042af1 | 0x008f61a8 |

Eight distinct functions, no function shared between tags. No function count moves: none of the eight is in the shard's `functions` block (14 exports, all DECOMPILED), so no ledger rows are written. The same rule was applied in E8504 (shard O2C). Names, `vaddr`, `size` and totals are not changed. The XAVC and PARAMID_XAVC_REPAIR items of PR #1141 are not touched, and their records are not used.

## Method

- Load sites and function ranges came from `libobj.py dossier` (function entry and size are the dossier's). Each loader was read in full with `libobj.py disasm` from its entry to the last code instruction. Bytes after the code (literal pools, jump tables, data decoded as instructions) were identified and excluded from "code"; no real branch targets them (checked by scanning every branch target in the listings).
- Callers came from `libobj.py refs` (direct `bl`/`blx` sites and `.got` pointers; the index does not see indirect calls).
- Dossier `size` is an extent that includes the trailing pool or table. The sizes below are code spans: entry to the end of the last instruction, including any table or data embedded between instructions.

Code spans: 130 + 442 + 2768 + 4238 + 2928 + 238 + 310 + 98 = 11152 B.

## Per-function reading

1. **0x0091b100** (130 B; code 0x0091b100..0x0091b182; pool word 0x0091b184, used by `ldr` at 0x0091b110). Loads `[CallbackPointForMprAcsr] call` (0x0104d094) at 0x0091b118, printed through the call at 0x00976990 with its argument 1. If `r0` is 0 it builds `MWF::ObjMsg(0x3600, 0x2006)`, adds an int parameter 0x200e holding `*r1`, calls vtable slot +0x0c of the object at `[r3+4]` with the message, and destroys the temporaries; otherwise it returns. Callers: no direct `bl`; the only reference is the `.got` pointer at 0x0136d824.

2. **0x008f61a8** (98 B; code 0x008f61a8..0x008f620a; pool from 0x008f620c). Loads `[SetMp4CompositeConfig] Call` (0x01042af1) at 0x008f61b8 and the unbracketed name `SetMp4CompositeConfig` (0x01042ea1) at 0x008f61ea (the second string is not in the tag count). It prints the call, calls `MprIf::SetMp4CompositeConfig` (0x001001a0) on the object at `[this+0x2c]` with `(bool, unsigned long*, unsigned long)` taken from `r1`-`r3`, and on a nonzero result calls 0x009129ac with the name and line 0x5bb. It always calls 0x009140b2 with line 0x5bd and returns the result. Callers: 0x008ffed0 (in 0x008ffce0), 0x009068b8 and 0x009068e2 (both in 0x00905b1c).

3. **0x00946b3c** (MP4AVC, 238 B; code 0x00946b3c..0x00946c2a; pool from 0x00946c2c). Loads `GetMovieInhInfo[MP4AVC]` (0x01054328) at 0x00946bf8. Flag bits of `r1`: 0x10 selects the M2PS log and mode 0x10; 0x08 reads the media id and device type and logs `[DVD_MOVIE]` (device type 1 or 7) or `[AVCHD]`; 0x04 logs `[MP4AVC]`, then tail-calls 0x0097d3c8 with mode 6, the object at `[this+0x3680+0x70]`, `[this+0x190]` and the byte pointer `this+0x2566`. When bit 0x04 is clear it stores 0 to `this+0x2566`. Callers: 0x00950dc2 and 0x00950df0, both in 0x00950cd8.

4. **0x005d5454** (PARAMID_HAS_XAVC_ERROR, 310 B; code 0x005d5454..0x005d558a; data from 0x005d558c). Loads `[M_MEDIA] testGetHasXavcError() l_pBool2 NULL[PARAMID_HAS_XAVC_ERROR]` (0x00fa14d1) at 0x005d552e. It also loads the unbracketed format `...PARAMID_HAS_XAVC_ERROR(Type:0x%X) :0x%X` (0x00fa1489) at 0x005d5518, which the tag index does not count (occurrences 1). The function walks the list whose count is at `[r4+0x98]` (records of 0x14 bytes at `[r4+0x9c]`), allocates three objects (two `ParamList` and one built through 0x00345604), calls vtable slot +0x48 of `r4`, and looks up the parameter with immediate 0x56 (`PARAMID_IS_VALID` log) and with immediate 0x63 (the id the `PARAMID_HAS_XAVC_ERROR` log names) through 0x003490d8 and 0x003490d0; a null pointer takes the `NULL` log. Callers: 0x005d64ae in 0x005d6358 only.

5. **0x0084e3a8** (MP4 PrintInfo, 442 B; code 0x0084e3a8..0x0084e562; data from 0x0084e564). Loads `[InfraSalvageStatus]         - [MP4]                :` (0x01004e7e) at 0x0084e4de. It prints `= = = = = PrintInfo = = = = =`, the MonCtrl sub-object pointers, then for each entry of the count at `[this+0x11c]` (stride 0x34) prints `FirstMountInfo[%d]`, `media_id`, and six `ContentInfo` slots. Each slot's type word (entry+0x1c+8*slot) selects the tag: 0 DVD, 1 M2PS, 2 AVCHD, 3 MP4, 4 STILL, 7 XAVC, 8 WAV, 0xff INVALID; other values print no tag line. Caller: 0x00850af4 in 0x00850abc.

6. **0x009084f8** (ProcSeparateRecStart, 2768 B; code 0x009084f8..0x00908fc8). Jump tables at 0x00908a5c and 0x00908a74 and data bytes at 0x00908bf0..0x00908cc2 are excluded; code resumes at 0x00908cc4. The loop over four slots calls 0x008f8c0c(this, slot) and tests the result against 3 (0x00908738). The MP4 branch loads `[ProcSeparateRecStart][MP4]` (0x0104897a) at 0x00908742, `[ProcSeparateRecStart][MP4] don't have RecTrigger Resource` (0x01048996) at 0x00908760, and `...Acquiring resource is failure. retrying RecStart` (0x010489d1) at 0x00908784 (sleep 10, then vtable slot +0x0c of `[this+0x18]`). The non-MP4 branch (0x009087b4) logs `[ProcRecStart][Not MP4]` and, after a successful 0x008f3530(this, 0x8000), loads `[ProcRecStart][MP4] RecTrigger Resource is acquired` (0x01048a36) at 0x009087da. Caller: tail call at 0x00908fea (in 0x00908fdc).

7. **0x0090965c** (ProcRecStart, 4238 B; code 0x0090965c..0x0090a6ea, with data at 0x00909ee0..0x00909f72, 0x0090a31c..0x0090a3a2 and 0x0090a6a0..0x0090a6ae; code resumes at 0x00909f74 and 0x0090a6b0). The same type test (0x008f8c0c == 3 at 0x00909a0c) selects the MP4 branch, which loads `[ProcRecStart][MP4]` (0x01048ecd) at 0x00909a18, `...don't have RecTrigger Resource` (0x01048ee1) at 0x00909a36 and `...Acquiring resource is failure. retrying RecStart` (0x01048f14) at 0x00909a5a. The non-MP4 branch logs `[ProcRecStart][Not MP4]` at 0x00909a94 and loads `[ProcRecStart][MP4] RecTrigger Resource is acquired` (0x01048a36) at 0x00909aae. Caller: tail call at 0x0090a6fa (in 0x0090a6ec).

8. **0x009b4f38** (JpgCnvInfo dump, 2928 B; code 0x009b4f38..0x009b5aa8; data from 0x009b5aa8 to 0x009b5ce4). Loads ` |     |  orgContentType          : [MP4]` (0x01073e0c) twice: at 0x009b536a (SrcJpgInfo block, value at `[this+0xac]`) and at 0x009b55ba (DstJpgInfo block, value at `[this+0xc8]`). The value switch is 0 JPG, 1 MPO, 2 RAW, 3 MP4, 4 AVCHD, 5 M2PS, otherwise UNKNOWN. Entry returns at once when `r1` is 0; the regionId block is skipped when `r1` is at most 1. Callers: 0x009bb9e0 (in 0x009bb4b0) and 0x009bc01c (in 0x009bbda8).

## Counts (named)

- Tags promoted: 5 (of the shard's 9 tag entries; the other four are not in this record).
- MP4 load sites: 11 (`add rN,pc` instructions that load an MP4 string); distinct MP4 strings: 9 (the tag's occurrence count); loader functions: 4.
- Distinct loader functions over the five tags: 8.

## Not claimed

- No SPEC_READY: no emulation or replay was run; these are DECOMPILED only.
- Helpers used but not attributed here: 0x00913f30, 0x009129ac, 0x009140b2, 0x008f8c0c, 0x008f3530, 0x008f1fdc, 0x008f3440, 0x00976990, 0x0097d3c8, 0x003490d8, 0x003490d0, 0x00912914, 0x00912a44.
- The MP4 log `[ProcRecStart][MP4] RecTrigger Resource is acquired` and its counterpart in 0x009084f8 sit on the non-MP4 path (the type test failed); this is recorded as found, not interpreted.
- Callers are as `libobj.py refs` reports them; indirect calls are not indexed.
