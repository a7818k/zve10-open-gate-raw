# E5004 — Shard 2C CamPig/CamCore/CAM-HEAD/NR_STL MMIO closure (19/19), ASTRA & CC tags, and 22 UIPC-linked contracts

- **Date:** 2026-11-30
- **Slot / Shard:** `SESSION_SLOT: 3` — `docs/avcam-map/shards/S2C_isp_imaging.json`
- **Status:** Verified offline via UIPC-linked `av-cam.bin` + `osal_uipc.ko` Unicorn execution (`tests/test_avcam_s2c_camcore_pages_and_uipc_contracts.py`) and physical live-oracle cross-check ([E2291](2291-a6400-live-mmio-msc-vs-liveview.md))

## 1. Inputs and tool identities

| Input / Tool | Identity / Path |
| --- | --- |
| Target firmware | Sony ILCE-6400 v2.00 `av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`), SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Kernel UIPC module | Sony ILCE-6400 v2.00 `osal_uipc.ko`, SHA-256 `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| Live MMIO diff | `docs/avcam-map/live-mmio-msc-vs-liveview.jsonl` ([E2291](2291-a6400-live-mmio-msc-vs-liveview.md)) |
| Verification suite | `python -m unittest tests.test_avcam_s2c_camcore_pages_and_uipc_contracts -v` (Unicorn ARM/Thumb-2 + Capstone 5.0.9) |

## 2. Exact commands executed

```powershell
python -m tools.research.knowledge_map query 0xf3000000
python -m tools.research.knowledge_map query 0xf3003000
python -m tools.research.knowledge_map query 0xf3010000
python -m tools.research.knowledge_map query 0xf3014000
python -m tools.research.knowledge_map query 0xf3100000
python -m tools.research.knowledge_map query 0xf3103000
python -m tools.research.knowledge_map query 0xf3114000
python -m tools.research.knowledge_map query ASTRA
python -m unittest tests.test_avcam_s2c_camcore_pages_and_uipc_contracts -v
```

## 3. Observations and verified contracts

### 3.1 All 7 remaining `S2C` MMIO pages (`19/19 = 100.00% SPEC_READY`)

1. **`0xf3000000` (`CamPig0 / SGC0`, IRQ 36 per [E0569](0569-a6400-qemu-irq-table-record-alignment.md)) & `0xf3100000` (`CamPig1 / SGC1`)**:
   - Physical camera dump [E2291](2291-a6400-live-mmio-msc-vs-liveview.md) (`campig_f3000`) confirms active hardware transitions between MSC and Live View.
   - Diagnostic dumpers `0x63756cb4` (indexed `0x63756cb8`, printing `TOP%d` `+0x414` and `HEAD%d`/`ARC%d`/`CAS%d`/`DEV%d` SGC `+0x400`/`+0x800`/`+0x900`/`+0xc00` across both `0xf3000000` and `0xf3100000`) and `0x63756ef0` (`AIF%d R0..W2`) execute 100% of their CFG instructions through relocated `osal_uipc.ko` (`0x6393ff0c` -> `osal_snd_msg` on queue `0x8f013a`) with zero non-UIPC service calls.
   - CamCore0 hardware configurator `0x638492ac` and all **105** function-pointer sub-routines in `0x638492ac..0x6384b00c` (`108` total routines including `0x638493e4` and `0x6384944c`, with singleton holders `[0x642fdba8]` and `[0x642fe098]`) execute cleanly in Unicorn.

2. **`0xf3003000` (`CAM-HEAD_0`) & `0xf3103000` (`CAM-HEAD_1`)**:
   - Diagnostic dumpers `0x63950b98` (indexed `0x63950b9e`, gated by `[0x6421dc44 + 0x1c0]` across both `== 5` and `!= 5` branches) and `0x63951038` (indexed `0x6395103a`, `YC: HEAD ..._0/_1`) execute 100% of their CFG instructions through `osal_uipc.ko` (`0x8f013a`).
   - Exif/MakerNote hardware tag serializer `0x63bb4610..0x63bb5930` (spanning in-function literal pool `0x63bb5104..0x63bb534b` via `0x63bb5100: b #0x63bb534c`, serializing 108 8-byte `{tag_id:u16, width:u8, pad:u8, src_ptr:u32}` descriptor table invocations across modes `0, 1, 2` and flag offsets `[0x64429e48 + 0x03..+0x1f]`) executes 100% of its CFG instructions; Phase-0 row `0x63bb52ec` (`0x009bb506` inside `0x63bb5104..0x63bb534b`) is documented as an in-function literal-pool word and left `UNMAPPED`.
   - Computed-base `CAM-HEAD` register writers `0x63cc80ec` (`+0x3180`), `0x63cc95f0` (`+0x3c00` CHO), and `0x63cc992e` (`+0x3380` ZDL) execute identically across `0xf3000000` and `0xf3100000`.

3. **`0xf3010000` (`CamCore0`)**:
   - Replayed through `0x638492ac..0x6384b00c`, `CamCore` commit strobe `0x63cc13e0` (`+0x1001c := 1`), WB gain/threshold writer `0x63ccdd10` (`+0x10a38`), and `CC` color-correction updater `0x63bece48` across both `CamCore0` (`0xf3010000`) and `CamCore1` (`0xf3110000`).
   - Unicorn execution establishes the exact 8-word hardware layout at `+0x10a38..+0x10a57`: four 32-bit RGGB white-balance gains at `+0x10a38..+0x10a44`, a reserved untouched gap word at `+0x10a48`, and three 32-bit RGB clip/threshold words at `+0x10a4c..+0x10a54` loaded from `[singleton + 0xbe..+0xca]`.

4. **`0xf3014000` (`NR_STL0`) & `0xf3114000` (`NR_STL1`)**:
   - Dual-instance dumpers `0x63951510` (indexed `0x63951512`, `YC: NR_STL0/1 CLAMP` at `0xf3014a00..+0xa0c` and `0xf3114a00..+0xa0c`) and `0x63951628` (indexed `0x6395162a`, `YC: NR_STL_0/1 Clamp`) execute 100% of their CFG instructions through `osal_uipc.ko` (`0x8f013a`), alongside computed-base `NR_STL` writers/readers `0x63cc09c0` (`+0x14300`), `0x63cc99a8` (`+0x14100`), `0x63ccd802` (`+0x14204[10:0]`), and `0x63cce592` (`+0x14800..`).

### 3.2 Two `S2C` tags promoted to `SPEC_READY`

1. **`CC` (`DECOMPILED -> SPEC_READY`)**:
   - `0x63bece48..0x63becf1a` replayed at **100% CFG instruction coverage** across single-pipe (`[mgr + 0x7c8] == 0 -> CamCore0 0xf3010000`) and dual-pipe (`[mgr + 0x7c8] == 1 -> CamCore1 0xf3110000`) configurations, programming `+0x10a38..+0x10a44` (4 WB gains), `+0x10a4c..+0x10a54` (3 thresholds), and commit strobe `+0x1001c = 1`, and emitting both `CC:` diagnostic strings over UIPC queue `0x8f013a` via `0x6393ff0c`.
2. **`ASTRA` (`DECOMPILED -> SPEC_READY`)**:
   - Both uppercase `[ASTRA]` sites — `0x638aa590..0x638aa5b4` (gate `[0x643335ce]` bit `0`, storing bits `1..2` to `[ctx + 0x580]` and tail-calling `0x6393ff0c`) and `0x6392cfe4..0x6392d012` (gate `[0x643335ce]` bit `4`, calling `0x6393ff0c` and storing `[ctx + 0x63e] := 1` after original `osal_uipc.ko` return) — execute 100% of their CFG instructions with zero synthesized callee returns.

### 3.3 Function accounting in `S2C_isp_imaging.json`

- **22 `S2C` indexed functions promoted `UNMAPPED -> SPEC_READY`** (`unmapped: 120 -> 98`, `located: 3`, `decompiled: 3`, `spec_ready: 30 -> 52`; `98 + 3 + 3 + 52 == 156`):
  - **6 `FW:`/`YC:` hardware dumpers:** `0x63756cb8` (`0x63756cb4`), `0x63756ef0`, `0x63950b9e` (`0x63950b98`), `0x6395103a` (`0x63951038`), `0x63951512` (`0x63951510`), `0x6395162a` (`0x63951628`);
  - **2 hardware serializer / configurator roots:** `0x63bb4610` and `0x638492ac`;
  - **9 `[TRK]`/`[FACE]`/`[Staple]` async UIPC senders** (100% CFG coverage across normal enqueue on `0x000b047e` and genuine `osal_uipc.ko` `alloc_fblock`/`vpool_alloc` slab exhaustion): `0x637658c0`, `0x63765934`, `0x63769d5c`, `0x63769d90`, `0x63769dc4`, `0x63774388`, `0x637743f8`, `0x63774434`, `0x63774470`;
  - **5 `[TRK]`/`[STAPLE]` sync UIPC senders** (100% CFG coverage across disabled byte, unregistered queue `0x00910040`, peer-ok `[sp+0x14]==0`, and peer-error `[sp+0x14]==5` via `osal_reg_sync_msg_queue_cb` + `osal_snd_sync_direct`): `0x6376ad4e` (`0x6376ad48`), `0x6376bdb6` (`0x6376bdb0`), `0x63772fba` (`0x63772fb4`), `0x63773b86` (`0x63773b80`), `0x63774812` (`0x6377480c`).

## 4. Assumptions, boundaries, and what is not established

- **Assumptions:** Relocated `osal_uipc.ko` (`k_uipc_init`) services ORIL UIPC slots `0x1A8..0x1E0`; runtime-patched `.data` Exif tag `src_ptr == 0` entries in `0x645654c8..0x64566320` and singleton holders `[0x642fdba8]`/`[0x642fe098]` point to zero-initialized scratch RAM; a 6-byte Thumb peer callback on Linux queue `0x00910040` writes `user_data` (`0` or `5`) into `[sp + 0x14]`.
- **Not established:** Full optical/analog meaning of individual `CAM-HEAD` OPB/DCL/ZDL calibration subfields and Phase-0 pseudo-function `0x63bb52ec` (`0x009bb506` literal-pool word inside `0x63bb4610`, left `UNMAPPED` for catalogue cleanup).
