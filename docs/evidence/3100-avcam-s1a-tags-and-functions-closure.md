# E3100 — ILCE-6400 v2.00 `av-cam.bin` S1A Tags 100% Completion (`5/5 SPEC_READY`) & 143 Function Contracts (`53 SPEC_READY` + `90 DECOMPILED`)

- **Date:** 2026-11-30
- **Status:** Complete (`CTRLCORE`, `DBG`, `SYS`, and `SYS_SENSER_CA_PUTS` promoted to `SPEC_READY`, bringing `S1A` `tags` to **`5/5 = 100.00%`** alongside `abi = 17/17 = 100.00%` and `mmio = 36/36 = 100.00%`; `53` `S1A` functions promoted `UNMAPPED -> SPEC_READY` [`36 -> 89`] and `90` `S1A` functions promoted `UNMAPPED -> DECOMPILED` [`1 -> 91`])
- **Related Evidence:** `E0758`, `E0759`, `E0764`, `E0776`, `E1825`, `E1830`, `E1838`, `E1910`, `E2715`, `E2735`, `E3000`, `E3003`, `E3005`

## 1. Inputs & Exact Tool Identities

| Artifact | Path (relative to unpacked ILCE-6400 v2.00 updater) | SHA-256 | Load / Relocation Base |
| --- | --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | `0x635c6000` (`.bss` zeroed `0x6403a000+0x497a26`; `.data` LMA `0x644d3380 -> 0x645acf00`, `0xcee64`) |
| `vmlinux.bin` | `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` | `0x60108000` (`arch_phys_to_cache` `0x6011f07c`, `arch_phys_to_noncache` `0x6011f130`, `arch_va_to_phys` `0x6011f410`, `arch_phys_to_cachetype` `0x6011ef9c`) |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` | `0x00100000` (`k_uipc_init`) |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` | `0x00120000` (`malloc_init`, `.rel.init.data` 209-slot ORIL service table at `0x635c60d8`) |
| `backup.ko` + `CX62600_UC2.bin` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` / `241c8521035bc9ff1edbe66cf3d42d81879a4bef8ff9e21cbfb84530a1446154` | `0x00240000` (`init_module` + `Data_init` on `0x00700000`) |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` | `0x00280000` (`utimer_init`) |

- **Verification Commands:**
  ```powershell
  .\venv\Scripts\python.exe -m unittest tests.test_avcam_s1a_tags_and_functions_closure -v
  .\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
  .\venv\Scripts\python.exe -m tools.research.knowledge_map check
  .\venv\Scripts\python.exe -m tools.research.ci_check --summary
  ```

## 2. S1A Tag Closure (`4` Promoted -> `5/5 = 100.00% SPEC_READY`)

### 2.1 `SYS_SENSER_CA_PUTS` (`LOCATED -> SPEC_READY`)

- String `0x63ee7a8c` (`"[SYS_SENSER_CA_PUTS]"`) is row `0x011c` (`284`) at `0x645281a0` (`{name_va = 0x63ee7a8c, meta = 0x0300011c, payload_len = 0}`) of the `0x190`-entry (`400`-row) stride-12 trace-tag table `0x64527450..0x64529250` (linked via GOT `0x645aa56c -> 0x644f9190 -> 0x64527430`).
- Trace dispatcher `0x6374c9d8(id, payload_ptr)` indexes `0x64527454 + 12 * id`:
  - Returns `0xfffffc00` (`-1024`) when `id >= 0x190`, when `payload_ptr == NULL && payload_len != 0`, or when `payload_len > 0x12`.
  - For `id = 0x011c` (`payload_len == 0`, `prio = 0x00` at byte `+6`, `cat = 0x03` at byte `+7`), accepts both `payload_ptr == NULL` and non-NULL `payload_ptr`, packs `{0x1c, 0x80}` (`id & 0xff`, `((id >> 1) & ~0x7f) | payload_len`) at `sp+4..5`, and calls `0x6374c89c(0x15, 0x00, &sp[4], 2)`, returning `0` with `0` unlinked stubs (`SPEC_READY`).

### 2.2 `DBG` (`DECOMPILED -> SPEC_READY`, Superseding `E2735`'s OSAL-Stub Limitation)

- `E2735` previously graded `DBG` (`19` `[GENLOCK][DBG]` strings `0x63ea3748..0x63ea39c3` across `0x63634860..0x63634e54` and sender `0x636349bc`) as `DECOMPILED` solely because `"Err : %x"` (`0x63ea3773`) and `osal_valloc_msg Error` (`0x63ea37fe`) had been exercised behind constructed OSAL return codes.
- In the 6-binary linked VM with real `osal_uipc.ko` (`k_uipc_init`):
  - Calling all `12` GENLOCK console entry points (`0x63634860..0x63634e54`) across `argc=0` and `argc=3`, then draining the `442`-block UIPC variable message pool via real `0x635dd4ac` (`osal_valloc_msg_wait(0x02330662, ..., 0x100, 1)`) and re-invoking the handlers fires **`18/19`** `[GENLOCK][DBG]` strings (including both `0x63ea37fe` and `0x63ea3773`) as `100%` original `av-cam.bin` + `osal_uipc.ko` code (`stub_hits == []`).
  - Cross-binary disassembly of `osal_uipc.ko` proves `0x63ea3827` (`"[DBG]Error : osal_snd_msg Error : %d"` at `0x63634a08`) is **unreachable in steady-state execution**: `0x636349bc` passes the same `r5` (`q_id`) to `osal_valloc_msg_wait(r5, &sp[4], 0x100, 1)` (`0x636349d0`) and, only when `r0 == 0`, to `osal_snd_msg(r5, sp[4])` (`0x636349f4`). Inside `osal_uipc.ko`, `osal_valloc_msg_wait == 0` (`+0x36e4` -> `+0x295c`) establishes `!(r5 & 0x8000)` (`+0x36f4`), `sp[4] != NULL`, and `lookup_msgq(r5 & 0xFFFF) != NULL`, which are the exact three error guards in `osal_snd_msg` (`+0x317c..+0x31bc`; every non-NULL queue path reaches `+0x32bc: mov r0, #0`).

### 2.3 `CTRLCORE` (`LOCATED -> SPEC_READY`)

- All **`14/14`** (`100%`) `[CDIAG][CTRLCORE]` (`0x63f59183..0x63f598ed` in `JpegDiag::CdCtrlCore`, `cdCtrlCore.cpp`) and `[MCSENS][CTRLCORE]` (`0x63ea4a29` at `0x63639f74`/`0x63639fb4`) strings fire at `0x63c154f4` across 6-binary Unicorn replay of all `15` `CTRLCORE` routines (`0x63639f74`, `0x63639fb4`, `0x639ffd68`, `0x639ffdcc`, `0x639ffe28`, `0x639ffe80`, `0x639ffee4`, `0x639fffe8`, `0x63a00170`, `0x63a002c4`, `0x63a003b0`, `0x63a0040c`, `0x63a00754`, `0x63a012f0`, `0x63a01394`) across `NULL`-pointer error branches, unsupported `execMode` (`0x0000`), `CDIAG_INVALID_ID` (`0xeeee`), and valid `0x0103` (`JPG ENC`) / `0x0203` (`JPG DEC`) handle table matches (`+0x14c` / `+0x2ac`) with `0` unlinked service stubs.

### 2.4 `SYS` (`LOCATED -> SPEC_READY`)

- All **`18/18`** `[SYS]` strings (`0x63e9378a..0x63e93a84`) are the long help names of console rows `0x6450d5fc..0x6450dad4` (`gmem`, `gmempeak`, `gtime`, `ctime`, `gcnt`, `gpinc`, `pinc`, `pindc`, `eboot`, `glog`, `getqid`, `gmsgcnt`, `gmsgmax`, `cmsghis`, `gmsghis`, `smsglog`, `spincap`, `gpincap`) in the `"adf"` debug-console table `0x6450cf0c..0x6450daf3` (registered at `0x6360dfd8: bl #0x63633a90`, adjacent to the `[SYSTEM]` rows proven in `E2715`).
- Initializing `backup.ko`'s `init_module`, `ADF::PinFactory::Initialize` (`0x636106a8`, constructing all `11` `0x38`-byte `Pin` descriptors in `ADF::PinManager` `0x6360fa84`), `ADF::BootInit` (`0x63c0cb00` -> `0x6360eba0`), and `System::BootInit` (`0x63d65548` -> `0x639ed2cc(1/2)` vtable `+8`) allows **all `18/18` handlers** (`0x6360b56c..0x6360b15c`) and **all `7` `eboot` (`0x6360b4c0`) switch modes (`"0".."6"`) + `argc<=1` usage paths** to execute end to end as original firmware + kernel module code with **`stub_hits == []`**.

## 3. S1A Function Contract Closure (`53 SPEC_READY` + `90 DECOMPILED`, `0` Unlinked Stubs)

- **Hoisted Thumb-2 Prologue Resolution:** Scanning whole-image `BL` targets identifies `19` `S1A` functions where GCC scheduled `ldr rX, [pc, #imm]` or `push {r3, lr}` `2..8` bytes ahead of the Phase 0 symbol address (e.g. `0x635eb29e` -> `0x635eb298`, `0x635fe2da` -> `0x635fe2d4`, `0x636b5b76` -> `0x636b5b70`, `0x63a5fc34` -> `0x63a5fc2c`, `0x63c10d5a` -> `0x63c10d54`).
- **53 `UNMAPPED -> SPEC_READY` (`36 -> 89`):** Every promoted function is a single-body routine (`phase0_size - (max_insn_va + 4 - phase0_va) <= 64` bytes of trailing literal pool, explicitly excluding multi-entry Phase 0 containers such as `0x639f05ac` [`4,042 B`]) whose complete reachable CFG and both taken/fallthrough edges of every conditional branch execute cleanly with `stub_hits == []` (`E3100_SPEC_READY_53` in `tests/test_avcam_s1a_tags_and_functions_closure.py`).
- **90 `UNMAPPED -> DECOMPILED` (`1 -> 91`):** Execute cleanly from entry to `ret_base` with `stub_hits == []` in the 6-binary VM (`E3100_DECOMPILED_90`, including the `5` multi-entry Phase 0 containers `0x638b7198`, `0x639f05ac`, `0x63a5ae1a`, `0x63a5fc34`, `0x63c10d5a` whose primary entry executes `100%` of its local CFG while sibling sub-entries share the Phase 0 extent), reducing `S1A` `unmapped` from `189 -> 46` (`46 + 0 + 91 + 89 == 226`).

## 4. Assumptions, Boundaries & What Remains Not Established

1. **Downstream Consumer Semantics:** While GENLOCK UIPC messages (`0x02330662`), `CdCtrlCore` handle tables, and `ADF` pin/boot console commands execute end to end through `osal_uipc.ko`, `liro.ko`, `backup.ko`, and `utimer.ko`, asynchronous worker-task consumers on peer subsystems and physical sensor/JPEG DMA transfers remain outside single-call console/method scope.
2. **Remaining 46 `S1A` Functions (`UNMAPPED`):** Require subsystem-specific C++ receiver object graphs or secondary-core/RTOS task-context structures beyond generic data-pointer sweeps; kept strictly at `UNMAPPED`.
