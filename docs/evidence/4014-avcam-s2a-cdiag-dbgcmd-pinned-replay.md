# E4014 - S2A `CDIAG` and `DBGCMD` re-baselined on `dd8f8d0c`

- **Date:** 2026-11-30
- **Status:** `verified` (offline static re-derivation; no runtime, no camera)
- **Slot:** Shard `2A` (`S2A_mode_sequencer.json`)
- **Predecessor:** E4013 (open PR #867) re-baselined the other three `S2A`
  `DECOMPILED` tags and deferred `CDIAG`/`DBGCMD` as the larger surfaces.

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| ORIL base | `0x635c6000` |
| Index | `loop/scratch/avcam-map/avcam_map.sqlite` (`meta.image_sha256` = the same SHA-256) |
| Disassembler | capstone 5.0.7, Thumb |

This record appends a pinned-image (`dd8f8d0c`) re-baseline to the two `S2A` tags that
were still carrying `90d515cf`-era notes. It changes no item state: both stay
`DECOMPILED`. The old sink `0x63c154f4` and the old console table `0x6450cf0c` /
registrar `0x6360dfc4` are stale on this build.

## 2. Method

1. **Validated whole-image PIC census.** The scan walks every even Thumb halfword in
   `0x635c6000..0x63de6000` for a 16-bit `LDR Rt,[pc,#imm]` (`0x48xx`) or 32-bit
   `LDR.W Rt,[pc,#imm12]` (`0xF8DF`), takes the literal word at `((LDR+4)&~3)+disp`,
   and requires a following same-`Rt` `add(,pc)`/`add.w` within 60 bytes; target =
   `word + (ADD+4) + imm`. On the pinned image it reproduces `TRK` exactly
   (**582 sites / 339 `string_tag` rows / 338 distinct strings**), the calibration
   figure used by E3015/E4013.
2. **Independent workers.** One read-only worker per tag re-decoded every site from
   raw bytes, re-queried the index, read the enclosing handler bodies, and wrote a
   facts JSON under `loop/scratch/avcam-map/s2a/`.
3. **Independent red-team.** A separate read-only verifier per tag re-derived the
   sites with its own decoder, re-checked the sink, function containment and the
   console-table words, and looked for inflation; a third verifier checked image SHA,
   range, string-text equality, census subset/symmetric difference, shard state and
   `git status`. All verifications passed except one prose count on `CDIAG` (two tiny
   helpers, not three), which is corrected below.

## 3. `CDIAG` results

- Tagged strings: **37**; native sites: **44**; enclosing functions: **29**.
- Every one of the 44 sites loads the string into `r0` and reaches the common sink
  **`0x63c26e94`**, an 8-byte stub (bytes `0f b4 00 20 04 b0 70 47` =
  `push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`) that discards the format pointer,
  so no downstream log destination is reachable in-image. Many functions also build
  file/line context via `0x63a10b40` and call the variadic loggers
  `0x63d7ac04` / `0x63d7ac50`.
- Routers: EXEC-mode `0x63a0f6d8` (message 2 -> SetMemArea `0x63a0f248`, 3 ->
  RelMemArea `0x63a0f0f4`, `0x11` -> RunCodec `0x63a0ef6c`) and CTRLIF EXEC-CMD
  `0x63a0f89c`. No row of the 285-entry `command` table maps to these functions.
- **Index corrections.** Only 27 of the 44 sites have `string_ref` rows; the 17
  missing raw-verified rows are:

  `0x63a0eea2->0x63f706fc`, `0x63a0eef6->0x63f707a6`, `0x63a0efe2->0x63f708e2`,
  `0x63a0f15e->0x63f70a33`, `0x63a0f28a->0x63f70b18`, `0x63a0f2de->0x63f707a6`,
  `0x63a0f58a->0x63f70dd7`, `0x63a0f5aa->0x63f707a6`, `0x63a0fc92->0x63f7127b`,
  `0x63a0fd0a->0x63f712d3`, `0x63a0fd4e->0x63f71348`, `0x63a0fe0a->0x63f71348`,
  `0x63a10016->0x63f714d9`, `0x63a10086->0x63f71534`, `0x63a100fe->0x63f7158c`,
  `0x63a10142->0x63f71601`, `0x63a101fe->0x63f71601`.

  The 27 present rows are byte-exact (`site_va` = ADD VA, `string_va` = string start).
  Two strings have zero references: `0x63f71365`
  `[CDIAG][CTRLJPGDEC]MEM SHARE err [0x%08X]` and `0x63f7161e`
  `[CDIAG][CTRLJPGENC]MEM SHARE err [0x%08X]`.
- **Function-boundary correction.** Index row `0x63a0f390` (size 764) overextends: the
  handler body ends at `0x63a0f5fe`, followed by its literal pool at `0x63a0f684` and
  **two** distinct tiny helpers at `0x63a0f65c` and `0x63a0f674`. No CDIAG site lies
  in the swallowed tail.

## 4. `DBGCMD` results

- Tagged strings: **89**; native sites: **91**; true handler entries: **79**.
- All 91 sites load the string into `r0` and `BL 0x63c26e94` (the same 8-byte
  return-0 discard stub), so the old sink `0x63c154f4` has 0 uses on this image.
- **Function-boundary off-by-two.** Nine handlers begin with a 2-byte literal `LDR`
  omitted by the Phase-0 function table, which starts them 2 bytes late. The `adf`
  console command table points at the `LDR` (`entry|1`), proving the true entry:

  | true entry | index fn | table row |
  | --- | --- | --- |
  | `0x6360b0b4` | `0x6360b0b6` | `0x6452bab0` |
  | `0x6360b1c4` | `0x6360b1c6` | `0x6452b6cc` |
  | `0x6360b3e8` | `0x6360b3ea` | `0x6452b6fc` |
  | `0x6360b404` | `0x6360b406` | `0x6452b6f0` |
  | `0x6360b8ac` | `0x6360b8ae` | `0x6452b0d8` |
  | `0x6360b900` | `0x6360b902` | `0x6452b0c0` |
  | `0x6360bb9c` | `0x6360bb9e` | `0x6452afac` |
  | `0x6360c1e8` | `0x6360c1ea` | `0x6452b15c` |
  | `0x6360db08` | `0x6360db0a` | `0x6452ba44` |

  For example `0x6360b0b4 = 0x4807` (`ldr r0,[pc,#0x1c]`), `0x6360b0b6 = 0xb508`
  (`push {r3,lr}`), `0x6360b0b8 = 0x4478` (`add r0,pc`), `0x6360b0ba`
  `bl 0x63c26e94`; table word `u32@0x6452bab0 = 0x6360b0b5 = 0x6360b0b4|1`.
- **Console table (pinned).** Base `0x6452aecc`, registered by `0x6360e04c`:
  `'adf'` at `0x63ea8b3f` via LDR/ADD `0x6360e058`/`0x6360e05c`, table via
  `0x6360e05a`/`0x6360e05e`, `BL 0x636427f8` at `0x6360e060`. DBGCMD handler rows
  span `0x6452af88..0x6452bab0`; **75 of the 79** handlers have a direct row. The 4
  without a row are internal helpers `0x6360c71c` and `0x6360cda8`, and scenario
  wrappers `0x6360e26c` / `0x6360e414`.
- The 89 strings fall into 19 families (System ExecTime, GetPIN/GetMSGQ, LpcmBuffer,
  Input, Input Shoe, Output, Porisp get/set, External codec, LinearPhase, Zoom,
  RecReady, SystemSound, SoundAnalyzer GolfShot, ...). Per-site and per-function
  ledgers are in `loop/scratch/avcam-map/s2a/DBGCMD.pinned.facts.json`.

### 4.1 Coverage gap: 33 untagged `[ADF][DBGCMD]` strings

The same census finds **122 distinct `[ADF][DBGCMD]` strings at 136 LDR+add sites** in
the image, of which the Phase-0 table tagged only the 89 above (91 sites). The
remaining **33 strings / 45 sites** are real native sites that are absent from the
`string`/`string_tag` tables and are therefore **not** mapped by this record:

| string VA | text | site(s) |
| --- | --- | --- |
| `0x63ea7a5b` | `System CountMSGQ MsgqNum = %d` | `0x6360b42c` |
| `0x63ea7ab4` | `System BootExit` | `0x6360b54c` |
| `0x63ea7ad2` | `AdfBootExit` | `0x6360b570`, `0x6360b584` |
| `0x63ea7aec` | `AudioIpBootExit` | `0x6360b57e`, `0x6360b590` |
| `0x63ea7b0a` | `arg err` | `0x6360b5b2` |
| `0x63ea7b20` | `System ClearExecTime` | `0x6360b5d8` |
| `0x63ea7b43` | `System GetMemMgrComm` | `0x6360b5f4` |
| `0x63ea7b8b` | `INPUT GetShoeWaitMsComp() Err : %x` | `0x6360b68a` |
| `0x63ea7bde` | `INPUT GetShoeIdComp() Err : %x` | `0x6360b734` |
| `0x63ea7c2d` | `INPUT SetShoeOnComp() Err : %x` | `0x6360b7ce` |
| `0x63ea809b` | `ZOOM[0] (v,p,s,f) (%x,%x,%x,%x)` | `0x6360bbc8` |
| `0x63ea80c9` | `ZOOM[1] (v,p,s,f) (%x,%x,%x,%x)` | `0x6360bbfa` |
| `0x63ea80f7` | `ZOOM[2] (v,p,s,f) (%x,%x,%x,%x)` | `0x6360bc0a` |
| `0x63ea8125` | `Proc SetPath` | `0x6360bc38` |
| `0x63ea8140` | `Proc SetMixRatio` | `0x6360bcbc` |
| `0x63ea815f` | `Proc GetMixRatio` | `0x6360bd90` |
| `0x63ea817e` | `Proc SetFader` | `0x6360be00` |
| `0x63ea819a` | `illegal argument number` | `0x6360beb2`, `0x6360bf32` |
| `0x63ea8578` | `Output SetAntiClipping` | `0x6360cb30` |
| `0x63ea8807` | `InputPro SetIntMicSens` | `0x6360d404` |
| `0x63ea882c` | `ILEGAL PARAM` | `0x6360d44e`, `0x6360d4e0`, `0x6360d570`, `0x6360d600`, `0x6360d690`, `0x6360d716`, `0x6360d79e`, `0x6360d830`, `0x6360d8b6` |
| `0x63ea8847` | `InputPro SetInputType` | `0x6360d48c` |
| `0x63ea886b` | `InputPro SetInputTrim` | `0x6360d51c` |
| `0x63ea888f` | `InputPro SetChSource` | `0x6360d5ac` |
| `0x63ea88b2` | `InputPro SetRecLevelMode` | `0x6360d63c` |
| `0x63ea88d9` | `InputPro SetAgcLink` | `0x6360d6cc` |
| `0x63ea88fb` | `InputPro SetManualGainLink` | `0x6360d754` |
| `0x63ea8924` | `InputPro SetRecLevelLimitter` | `0x6360d7dc` |
| `0x63ea894f` | `InputPro SetShoeMic` | `0x6360d86c` |
| `0x63ea8a73` | `SystemSound RequestPin underconstruction..` | `0x6360dcc0` |
| `0x63ea8ad0` | `Cant Get Sds Sysnd Mem Area` | `0x6360dd26`, `0x6360e4ba` |
| `0x63ea8afa` | `RequestPinConnetct` | `0x6360deec` |
| `0x63ea8b1b` | `RequestPinDisConnetct` | `0x6360dfac` |

(Text shown without the common `[ADF][DBGCMD]` prefix.) This is recorded as a
**coverage gap and next-slice candidate**, not as a promoted item; the tag count stays
89 and the state stays `DECOMPILED`.

## 5. Why no `SPEC_READY` promotion

`SPEC_READY` requires replaying the whole local body through real callees with
`stub_hits == []` (E4001/E4005/E4010 pattern). The linked VM needs `osal_uipc.ko`,
`liro.ko`, `backup.ko`, `dmm.ko`, `osal_utm.ko`, `utimer.ko` and `CX62600_UC2.bin`;
none are present in this tree. In addition, the immediate consumer `0x63c26e94` is a
discard stub on `dd8f8d0c`, so even a fully linked run would not reach a real log
backend for these strings. `CDIAG` and `DBGCMD` stay `DECOMPILED`.

## 6. Reproduction

Scratch (gitignored): `loop/scratch/avcam-map/s2a/`.

```bash
# validated census (reproduces TRK 582 sites / 339 string_tag rows / 338 distinct strings)
PYTHONPATH=tools/research python3 loop/scratch/avcam-map/s2a/s2a_tools.py census
PYTHONPATH=tools/research python3 loop/scratch/avcam-map/s2a/s2a_tools.py tag CDIAG --json
PYTHONPATH=tools/research python3 loop/scratch/avcam-map/s2a/s2a_tools.py tag DBGCMD --json
```

Worker/verifier receipts: `CDIAG.pinned.facts.json`, `DBGCMD.pinned.facts.json`,
`CDIAG.verify2.json`, `DBGCMD.verify2.json`, `scope.verify2.json`,
`census_calibration.json`, `census_independent_scan.py` (all under the scratch path).

## 7. Conclusion

On the pinned `dd8f8d0c` image, `CDIAG` (37 strings / 44 sites / 29 functions) and
`DBGCMD` (89 tagged strings / 91 sites / 79 true handlers) are recorded with exact
site, handler, sink and console-table VAs, the 17 missing `CDIAG` `string_ref` rows,
the 9-handler off-by-two, the relocated console table, and a 33-string / 45-site
untagged DBGCMD coverage gap. States stay `DECOMPILED`; no runtime behaviour is
claimed.
