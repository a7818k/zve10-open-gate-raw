# E3006 — ILCE-6400 v2.00 `av-cam.bin` S1B `VEF-ABT` `SPEC_READY` Closure, `ADF`/`SDF`/`VDF`/`VEF` PIC & Unicorn Decode, and 151 S1B Function Promotions

- **Date:** 2026-11-30
- **Status:** Complete (`VEF-ABT` `LOCATED -> SPEC_READY`; `ADF`, `SDF`, `VDF`, `VEF` `LOCATED -> DECOMPILED`; `49` `S1B` functions `UNMAPPED -> SPEC_READY` [`11 -> 60`] and `102` `S1B` functions `UNMAPPED -> DECOMPILED` [`1 -> 103`])
- **Related Evidence:** `E0528`, `E0529`, `E1839`, `E1911`, `E1967`, `E2704`, `E2712`, `E3001`, `E3002`, `E3004`, `E3005`

## 1. Inputs & Exact Tool Identities

| Artifact | Path (relative to unpacked ILCE-6400 v2.00 updater) | SHA-256 | Load / Relocation Base |
| --- | --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | `0x635c6000` (`.bss` zeroed `0x6403a000+0x497a26`; `.data` LMA `0x644d3380 -> 0x645acf00`, `0xcee64`) |
| `vmlinux.bin` | `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` | `0x60108000` (`arch_phys_to_cache` `0x6011f07c`, `arch_phys_to_noncache` `0x6011f130`, `arch_va_to_phys` `0x6011f410`, `arch_phys_to_cachetype` `0x6011ef9c`) |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` | `0x00100000` (`k_uipc_init`) |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` | `0x00120000` (`malloc_init(0x00a00000, 0x00400000)`, `.rel.init.data` ORIL service table `0x635c60d8`) |
| `backup.ko` + `CX62600_UC2.bin` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` + `0800_appli/ preset` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` / `DEFAULT_PRESET_SHA256` | `0x00240000` (`Data_init(0x00700000)`, `Backup_read_4Byte` at service slot `+0x2bc`) |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` | `0x00280000` (`utimer_init`) |

Note: `backup.ko` exact SHA-256 verified in `tests/test_avcam_s1b_vef_vdf_sdf_adf_closure.py` is `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6`.

- **Verification Commands:**
  ```powershell
  .\venv\Scripts\python.exe -m unittest tests.test_avcam_s1b_vef_vdf_sdf_adf_closure tests.test_avcam_status_svg tests.test_avcam_dashboard -v
  .\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
  .\venv\Scripts\python.exe -m tools.research.knowledge_map check
  .\venv\Scripts\python.exe -m tools.research.ci_check --summary
  ```

## 2. Architectural Findings & 6-Binary Linked Unicorn Contracts (`0` Unlinked Service Stubs)

1. **`VEF` Subsystem Initialization & `VEF-ABT` Complete Contract (`LOCATED -> SPEC_READY`):**
   - `VEF::CmdFactory::Initialize` (`0x63742230`) calls `Backup_read_4Byte` (`LIRO` service `+0x2bc` in `backup.ko`) and registers the three 8-byte `(cmd_obj*, u16 cid, u16 mid)` command tables at `0x645257d0` (`SystemCmd*`, e.g. `t0[4] = {0x641d423c, vptr 0x644f8e40, cid 0x1000, mid 0x0100}` -> `SystemCmdPinConnect::Execute` `0x6374703c`), `0x64525740` (`VefEffectCmd*`), and `0x64525790` (`VefPathCmd*`).
   - `VEF::SubsystemMain::Initialize` (`0x63746070`) initializes `VEF::SubsystemFactory` (`0x640baf50`), `VEF` context (`0x640b9980`, `+0x14ec = 0x641d0c44`, `+0x14f8 = 0x640b9988`), and `VEF::WaitQueue` (`0x641d4418`, list sentinel `0x640bca40`) with `stub_hits == []`.
   - `VEF::MsgIterator` (`0x637438e4(it, msg_buf, state, aux_ptr)`) exposes `msg_buf + 0x28` via `[vptr + 0x08]`, and `0x6373b6a4` maps `kemco.txt` physical buffer descriptors (`PA = 0x14800000 -> VA = 0x74800000`) through `0x63c01d7c -> vmlinux arch_phys_to_cache (0x6011f07c)`.
   - All **22/22** `VEF-ABT` functions (`40` whole-image PIC load sites across `0x6373b990`, `0x6373c3c4`/`0x6373c3c6`, `0x6373cfb4`/`0x6373cfb6`, `0x63741198`, `0x6374162c`/`0x6374162e`, `0x637421d0`/`0x637421d6`, `0x63745ad0`, `0x63745cd8`, `0x63745d84`, `0x63745dfc`, `0x6374703c`/`0x63747040`, `0x637470f0`/`0x637470f4`, `0x63747280`, `0x63747390`, `0x63747630`/`0x63747632`, `0x63747aa8`, `0x63747fd8`, `0x637481b8`/`0x637481ba`, `0x63749fb4`, `0x6374a008`, `0x6374a170`/`0x6374a172`, `0x6374a228`/`0x6374a22a`) execute with `stub_hits == []`, and all **3/3** `[VEF-ABT]` format strings (`0x63ee5817`, `0x63ee590a`, `0x63ee61c1`) fire at `0x63c154f4`.
2. **Whole-Image Thumb-2 PIC Audit & Unicorn Replay of `ADF`, `SDF`, `VDF`, and `VEF` (`LOCATED -> DECOMPILED`):**
   - `VEF` (`135` strings): whole-image PIC scan (`LDR + ADD pc <= 768 B`) resolves `131/135` strings across `105` functions (`198` PIC sites), while `0x63ee51f2`, `0x63ee5217`, `0x63ee5710`, and `0x63ee5aa7` are verified to have zero PIC or 32-bit pointer references in `av-cam.bin`.
   - `VDF` (`120` strings): whole-image PIC scan resolves all **`120/120` strings (`100%`)** across `104` functions (`202` PIC sites, recovering all `65` hoisted-literal strings missed by Phase 0 `string_ref`). Replayed `0x63714db4(flag_ptr, vdf_obj)` (`Phase 0 0x63714db6`), verifying both `[0x636f8fd4()] == 0` (returning the counted `0x18`-strided face frames `2`) and `[0x636f8fd4()] == 1` via `0x63c96568` (returning `0`).
   - `SDF` (`177` strings): whole-image PIC scan resolves `133/177` strings across `324` functions (`820` PIC sites; remaining `44` are unreferenced `SDF_ERR_*` / `SDF_INTRA_ERR_*` strings). Replayed C++ method `0x636a2164(this, sdf_msg)` (`Phase 0 0x636a2166`), firing all 4 `[SDF]` message-header strings (`0x63ec620d`, `0x63ec623d`, `0x63ec626d`, `0x63ec629d`) via `0x63c154f4`.
   - `ADF` (`506` rows / `487` distinct strings): whole-image PIC scan resolves `484/487` distinct strings across `345` functions (`561` PIC sites), with `65+` `S1B` `ADF` functions replayed in 6-binary Unicorn (`stub_hits == []`).
3. **`S1B` Function Promotions (`total: 218` -> `unmapped: 55, located: 0, decompiled: 103, spec_ready: 60`):**
   - **49 newly promoted `SPEC_READY` `S1B` functions** (`100%` local CFG instruction coverage + `100%` conditional branch outcomes + `PC == ret_base`, `SP` & `r4..r11` preserved, `stub_hits == []`):
     `0x635e6208`, `0x635ea2c6`, `0x635ea36c`, `0x635ea8a8`, `0x635eeb04`, `0x635fd2ec`, `0x635fdcc8`, `0x635fe228`, `0x635fe528`, `0x635feef8`, `0x635ff9b6`, `0x635ffbb6`, `0x635ffc4e`, `0x635ffe4e`, `0x6360a7d4`, `0x6360c020`, `0x6360e268`, `0x6360f150`, `0x63613234`, `0x636133f0`, `0x63641ed4`, `0x636a2840`, `0x636af268`, `0x636af84a`, `0x636cad70`, `0x636dfd1a`, `0x636ec2fa`, `0x636ec528`, `0x636f07cc`, `0x636f6620`, `0x6372ff20`, `0x637311c8`, `0x63732772`, `0x63733e50`, `0x63735560`, `0x63740b10`, `0x63740b7c`, `0x63741984`, `0x63744ca0`, `0x63749cc4`, `0x63749d08`, `0x63749d4c`, `0x6378a2aa`, `0x6383076c`, `0x6387a7c4`, `0x639ad154`, `0x639b083c`, `0x63b12148`, `0x63c02e04`.
   - **102 newly promoted `DECOMPILED` `S1B` functions** (`103` total including prior `0x635e47c8`, all verified to execute cleanly in the 6-binary linked Unicorn VM with `stub_hits == []`, listed verbatim in `E3006_DECOMPILED_FNS` in `tests/test_avcam_s1b_vef_vdf_sdf_adf_closure.py`).

## 3. Assumptions, Boundaries & What Remains Not Established

- **Assumptions / Fixtures:** `osal_uipc.ko`, `liro.ko`, `backup.ko` (`CX62600_UC2.bin`), and `utimer.ko` execute relocated ARM instructions alongside `vmlinux.bin` address-conversion routines under `kemco.txt` (`lim0=0x14000000`, `lim1=0x80000000`, `adrs_conv.null=Y`) with `current_thread_info()` stack alignment (`SP` within `threads + 0x0000..0x1FFF`).
- **Not Established:** Full branch-complete closure of the 4 multi-hundred-string umbrella tags (`ADF`, `SDF`, `VDF`, `VEF`), the `103` `DECOMPILED` `S1B` functions whose sub-branches await specialized pin/DSP states, and the remaining `55` `UNMAPPED` `S1B` functions.
