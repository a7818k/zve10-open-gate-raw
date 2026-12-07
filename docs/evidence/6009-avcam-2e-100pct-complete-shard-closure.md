# E6009: Shard 2E — 100.00% Complete Shard Closure (`AVIO`, `SYSV`, `SndINF`, `Sysv`, and Final 3 Functions `0x6360fb9a`, `0x636d8844`, `0x639dc6a8` to `SPEC_READY`)

- **Date:** 2026-11-30
- **Status:** `SPEC_READY` (**`100.00%` complete shard closure** of `docs/avcam-map/shards/S2E_display_audio.json`: `10/10` tags `SPEC_READY`, `26/26` MMIO pages `SPEC_READY`, `50/50` functions `SPEC_READY`, `0 DECOMPILED`, `0 LOCATED`, `0 UNMAPPED`)
- **Domain:** `2E` (`docs/avcam-map/shards/S2E_display_audio.json`)

## Inputs and Tool Provenance

| Artifact | Path / Role | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `vmlinux.bin` | `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` (`4,085,888` B, base `0x60108000`) | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `kemco.txt` | `0800_appli/setting/kemco.txt` (`1,655` B, `memrsv=` + `adrs_conv` config) | `5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` (`k_uipc_init`) | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` (`209`-slot service table) | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` (`Data_init` on `CX62600_UC2.bin`) | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |

- **Tools & verification suite:** Python 3, `capstone 5.0.7`, `pyelftools`, `unicorn 2.1.4`, `tests/test_avcam_s2e_100pct_complete_closure.py` (`.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2e_tags_and_functions_replay tests.test_avcam_s2e_5binary_spec_ready_closure tests.test_avcam_s2e_100pct_complete_closure -v`)

## 1. Final Four Shard-2E Tags Promoted `DECOMPILED -> SPEC_READY` (`6 -> 10 / 10 = 100%`)

With `[tasks + 8] = threads`, `TPIDRURO` (`UC_ARM_REG_C13_C0_3`), SRAM `0xFE000000` mapped for `arch_phys_to_noncache`, and relocated `-fPIC` `.data` C++ vtables (`0x644d3380..0x645a21e4`), all referencing functions of the final 4 `S2E` tags execute with `stub_hits == []`:

1. **`AVIO` (`47/47` referencing functions `0x6361ddfc..0x63623a08`, `34` proven zero-reference `.rodata` strings):** Replays all 47 `[AVIO][Glee*]`/`[AVIO][glee_drv]` functions across `Glee` (`5`), `GleeInput` (`8`), `GleeOutput` (`8`), `GleePower` (`10`), and `glee_drv` (`16`, including pre-push `0x6361ddfc` and `0x63620e70` across modes `0..3`) using `.data` vtables `0x644e5d68..0x644e5de0`.
2. **`SYSV` (`8/8` referencing functions `0x636d8348`, `0x63a8765c`, `0x63a87974`, `0x63a879b4`, `0x63a87a44`, `0x63a87c90`, `0x63a87df0`, `0x63a87e60`, `14` proven zero-reference `.rodata` strings):**
   - `0x636d8348` dequeues messages from OSAL queue `0x00c20219` via `liro_osal_rcv_msg_tmo -> osal_rcv_msg_tmo`, dispatches `TBH` `0..3` + out-of-range `4` (setting shutdown flag `r4 = 1` on `cmd == 3`), frees the message via `osal_free_msg`, and runs `0x636d80e8` (`0x636d8348 -> 0x636d855e`).
   - `0x63a8765c..0x63a87e60` execute against singleton `0x643a726c` (`0x63a866f4`), SRAM `0xFE000000` (`0x63c01d7c(0xFE000000, 0x10, 3) -> 0xFE000000`), and concrete `.data` vtable `0x64500928`.
3. **`SndINF` (`7/7` referencing functions `0x639cefb0`, `0x639d0068`, `0x639d0240`, `0x639d035c`, `0x639d0e20`, `0x639dc6a8`, `0x639dc90c`, `12` proven zero-reference `.rodata` strings):** Calls real sub-constructor `0x63d5a064`, configures non-zero audio channel/width/sample-rate parameters (`+0x1c..+0x24`, avoiding `__aeabi_idiv0` `0x63c01dee`), free-slot count `[this + 0x2650] = 0x20`, and concrete `.data` observer vtable `0x644e72d0`.
4. **`Sysv` (`1/1` referencing function `0x636d8844`, `0` unreferenced strings):** Enqueues a message on OSAL queue `0x00c2019f` via `osal_valloc_msg` (`0x635dd4ac`) + `osal_snd_msg` (`0x635dd3e8`) and runs `0x636d8844 -> 0x636d8912` through `liro.ko` task startup (`0x635dd324`, `0x635dd308`), `osal_rcv_msg_tmo(0x00c2019f, -1)`, timestamp sample `0x635dd20c` + `0x636d8624`, handler `0x636d8678`, `osal_free_msg`, empty poll `osal_rcv_msg_tmo(0x00c2019f, 0)`, 64-bit elapsed delta & max-time update (`0x636d88d2..0x636d890e`), and `[Sysv]` logger `0x63c154f4`.

## 2. Final Three Shard-2E Functions Promoted `DECOMPILED -> SPEC_READY` (`47 -> 50 / 50 = 100%`)

- **`0x6360fb9a` (pre-push `0x6360fb98`):** Formats and logs display/audio parameter sub-descriptors through `0x63c154f4`, `0x63c0f384`, `0x63c0f3bc`, and `0x63614980` (`stub_hits == []`).
- **`0x636d8844` (`Sysv` setup + worker loop):** Complete setup + message-processing + 64-bit max-elapsed-time reporting cycle `0x636d8844 -> 0x636d8912` (`stub_hits == []`).
- **`0x639dc6a8` (`SndINF` encoder status handler):** Copies the 44-byte status payload into `this + 0x208`, formats status blocks via `0x63c15e7a` / `0x63d5f496` / `0x63c16054` / `0x63d5f16a` / `0x639db1e4` / `0x63d5f06c`, and returns `1` (`stub_hits == []`).

## Assumptions, Boundaries, and Repeatability

- **Shard status:** All `10/10` tags, `26/26` MMIO pages, and `50/50` functions in `docs/avcam-map/shards/S2E_display_audio.json` are `SPEC_READY` (`status: "COMPLETE"`, `100.00%`). Hardware register side effects on live display/codec buses remain governed by `E6000`–`E6003` and live camera traces.
- **Repeatability:** `.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2e_tags_and_functions_replay tests.test_avcam_s2e_5binary_spec_ready_closure tests.test_avcam_s2e_100pct_complete_closure -v` passes `13/13` in `~1.05s` (`6/6` + `3` clean skips when firmware is absent).
