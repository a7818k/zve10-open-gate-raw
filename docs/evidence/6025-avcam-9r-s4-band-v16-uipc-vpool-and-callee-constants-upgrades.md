# E6025 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) v16 Non-Overlapping `osal_uipc.ko` `vpool` Arenas, Sony Assert-Crash Guard, 1-Hop Callee Constants & `.data` Descriptor Function-Pointer Witnesses (`38` `DECOMPILED -> SPEC_READY` Upgrades)

- **Date:** 2026-11-30
- **Status:** Verified (`38` cold-verified `DECOMPILED -> SPEC_READY` upgrades in `docs/avcam-map/s4-band-upgrades-11.jsonl`, `0` drops)
- **Inputs & Tool Identities:**
  - Firmware image: ILCE-6400 v2.00 `av-cam.bin` (`SHA-256: 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL v4 base `0x635c6000`, size `16,674,456` bytes)
  - Linked kernel & module binaries: `vmlinux.bin`, `osal_uipc.ko` (`k_uipc_init` + `k_osal_init`), `osal_utm.ko` / `utimer.ko`, `liro.ko`, `backup.ko` (`CX62600_UC2.bin`), `dmm.ko` (`DmmConfig.bin`), `av-cam.bin` `.data` LMA->VMA + `630` `.init_array` constructors + genuine `std::locale::_S_initialize_once()` (`0x63aa2cec` -> `[0x643a8da4] = 0x643a908c`)
  - Index database: `artifacts/analysis/avcam-map/avcam_map.sqlite` (`58,144` Phase-0 function rows; `56,782` Shard `9R` rows)
  - Committed ledger: `docs/avcam-map/s4-band-upgrades-11.jsonl` (`38` rows in `[0x63aa48b4, 0x63c3ec88]`, SHA-256 `ddca8a9167ff7ba8449ed8d15a23c0c463243423c703d074ecc41dc29f340f0b`)
  - Verification suite: `tests/test_avcam_s9r_s4_band_uipc_vpool_v16_upgrades.py`

## 1. Root-Cause Findings & `S4HarnessV16` Mechanics

Auditing the remaining `DECOMPILED` functions in Slot 4's VA band (`0x63aa0000..0x63c40000`) uncovered four coupled execution/witness blockers:

1. **`osal_uipc.ko` `__get_free_pages` Arena Collision (`0x00300000` vs `0x00400000`):**
   - In `TagHarnessV2` and `LinkedHarnessV6..V9`, `__get_free_pages` returned the same fixed `self.uipc_reg = 0x00300000` during both `k_uipc_init()` and `k_osal_init()`. Consequently, `k_osal_init()` overwrote the `1 MiB` `vpool` free-list initialized by `k_uipc_init()`, causing every call to `osal_valloc_msg_wait` (`0x001037b8`, invoked via `0x63b1ce9c`) to return `-1023` (`OSAL_ERR_OOM`) instead of allocating a UIPC message buffer!
   - Assigning `self.uipc_reg = 0x00300000` before `k_uipc_init()` and `self.uipc_reg = 0x00400000` before `k_osal_init()` separates the UIPC `vpool` slab (`0x00300000..0x003fffff`) from the OSAL queue/pool slab (`0x00400000..0x004fffff`), restoring live `osal_valloc_msg_wait(msg_pp, size <= 0x1000)` (`rc == 0`, allocated `msg_va = 0x004fffac`) and unlocking `0x63b1ce9c` (`rv = 1`), `0x63b1cf20` (`rv = 1`), and `0x63b1cf9c` (`rv = 1`) on UIPC sender wrappers (`0x63b137fc`, `0x63b13848`, `0x63b13a30`, `0x63bdfa22`) as well as pre-allocated `msg_va` consumers (`0x63aa48b4`).
2. **Sony Runtime Fatal-Assert Configuration Byte (`0x643b66d7` via `0x63b1c02c`):**
   - Sony's `SONY_ASSERT` macro (`147+` direct callers in `[0x63aa0000, 0x63c40000)`) invokes `0x63b1d2ec` + `0x63b1abb4`, routing through `0x63d97f74 -> 0x63dac110 -> 0x63b1c02c()` (`ldrb r0, [0x643b65d8 + 0xff]` = `0x643b66d7`).
   - When `[0x643b66d7] == 0` (stock initialized `.bss`), `0x63dac110` logs and returns cleanly; when `callee_reads` mutation (`bp_ones` / `bp_grad`) flipped `0x643b66d4..0x643b66d7` to non-zero, `0x63dac11c: strb r2, [r3]` (`r3 = 0`) intentionally triggered a NULL-dereference crash, aborting the assert-failed branch before reaching `pop {..., pc}`. Excluding word `0x643b66d4` from `on_mr` callee-read mutation allows both the passing and failing arms of `SONY_ASSERT` callers (`0x63b137fc`, `0x63b13848`, `0x63b13a30`, `0x63b1fc5c`) to complete cleanly through original code.
3. **1-Hop Direct-Callee Constant/Literal Propagation & 3-State `liro.ko` Eventflags/Semaphores:**
   - Scanning direct callees (`callees[:12]`) for `cmp`/`mov`/`movw`+`movt` immediates and PC-relative literal pool words injects helper-checked magic IDs into concolic candidate values (e.g. `0x00920021` checked inside `0x635eb70c`, unlocking `0x63c05624`), while 3-state `liro.ko` `set_flg(fid, 0xffffffff)` / `sig_sem` / `del_flg` / `del_sem` replay exercises RTOS wait/error branches.
4. **Relocated `.data` Struct Function-Pointer (`data-pointer`) Entry Witnesses (`0x645035ec`, `0x6457744c..0x6457832c`):**
   - `WitnessBookV3`'s contiguous pointer-table detector required adjacent words to both be Thumb pointers, missing single function-pointer fields inside stride-16/stride-24 `.data` command/event descriptor structs at VMA `0x645035ec` and `0x6457744c..0x6457832c` (including split pre-prologue entries `cand = va - d`, `d in {2, 4}`). Resolving exact `.rodata`/relocated-`.data` Thumb pointer words (`w & 1`, `(w & ~1) in [0x63aa0000, 0x63c40000)`) unblocked `19` previously unwitnessed `DECOMPILED` handlers (`0x63bcdab4`..`0x63be0508`).

## 2. Cold-Verified Results (`s4-band-upgrades-11.jsonl`)

Every candidate was verified across two independent fresh `S4HarnessV16` VM instances (`dropped = 0`), requiring `100%` local instruction coverage (`visited_insns == body_insns`), `100%` local conditional-branch edge coverage (`all(e in edges_seen for e in req_edges)`), `>= 2` clean `ret_base` returns preserving AAPCS `r4..r11`, `stub_hits == []`, and `unhandled_ext_hits == []`:

- **Upgraded rows (`DECOMPILED -> SPEC_READY`):** `38` functions (`0x63aa48b4 .. 0x63c3ec88`)
- **Total instructions proven `100%`:** `2,358` local Thumb-2 instructions (`max = 812` instructions at `0x63baf62c`)
- **Total conditional branches proven (`taken` + `fall-through`):** `110` conditional-branch sites (`max = 11` branches at `0x63bbe522`; `9` at `0x63baf62c`; `8` at `0x63ad1cd4`, `0x63b72d4e`, `0x63beccdc`; `7` at `0x63ace640`, `0x63af5a24`)
- **Representative contracts:**
  - `0x63b137fc` (`28` insns, `1` branch), `0x63b13848` (`54` insns, `1` branch), `0x63b13a30` (`26` insns, `1` branch), and `0x63bdfa22` (`ent = 0x63bdfa20`, `24` insns, `1` branch): UIPC queue packet allocators/senders calling `0x63b1ce9c` (`osal_valloc_msg_wait`) + `0x63b1cf9c` + `0x63b1d2ec`, proven across both live `vpool` allocation (`0x004fffac`) and `SONY_ASSERT` guard arms.
  - `0x63baf62c` (`812` insns, `9` branches) & `0x63bbe522` (`ent = 0x63bbe518`, `107` insns, `11` branches): large multi-guard handlers proven across `100%` of instructions and branch edges.
  - `0x63bcdab4` (`slot = 0x645035ec`, `25` insns, `3` branches) & `0x63bdb828..0x63be0508` (`18` handlers across `.data` descriptor slots `0x6457744c..0x6457832c`, `17..69` insns): relocated `.data` struct function-pointer callbacks (including pre-prologue entries `ent = va - 2` / `va - 4`).
- **Shard `9R` function state transition (stacked on `E6024` / PR `#941`):**
  - `unmapped`: `1,452` (unchanged)
  - `located`: `141` (unchanged)
  - `decompiled`: `14,968 -> 14,930` (`-38`)
  - `spec_ready`: `40,221 -> 40,259` (`+38`)
  - `total`: `56,782` (`1,452 + 141 + 14,930 + 40,259 == 56,782`)
  - Overall `avcam_dashboard` maturity (on stack): `95.01307536% -> 95.02091792%` (`+0.00784256%`)

## 3. Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_uipc_vpool_v16_upgrades -v
$env:AVCAM_BIN="__missing__"; .\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_uipc_vpool_v16_upgrades -v; Remove-Item Env:AVCAM_BIN
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 4. Assumptions, Boundaries & What Is Not Established

- **Assumptions & boundaries:** Bounded offline 9-binary Unicorn execution proves deterministic Thumb-2 instruction/branch contracts against initialized `av-cam.bin` + `.ko` state (`stub_hits == []`, `unhandled_ext_hits == []`); it does not model asynchronous DMA interrupts, multi-core SMP races, or physical sensor/ISP timing.
- **Next boundary (`E6026`):** `1,634` `DECOMPILED` functions remain in `[0x63aa0000, 0x63c40000)`, led by unconditional tail-call `b #callee` functions (`0x63ac3410`, `0x63ac36b8`), `cmp rX, #max; bhi`-bounded backward-branching `tbb`/`tbh` switch functions (`0x63af6b0a`, `0x63affe74`), UIPC `osal_rcv_msg_tmo` queue consumers, and cold `__throw_*` libstdc++ paths.
