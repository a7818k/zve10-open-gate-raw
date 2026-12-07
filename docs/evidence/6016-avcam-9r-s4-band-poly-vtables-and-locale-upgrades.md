# E6016 â€” Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) Polymorphic Sony C++ Base-Vtables, `std::locale::classic()`, Pre-`push` Function-Pointer Entry Resolution, and `IT`-Block Frontier Search (`220` `DECOMPILED -> SPEC_READY`)

- **Date:** 2026-11-30
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`9R`, Session Slot 4 VA band `0x63aa0000..0x63c40000`)
- **Prior evidence:** `E6015`, `E6014`, `E6013`, `E6012`, `E7034`

## 1. Inputs & Tool Identities

| Artifact | Path (local unpacked) | Size (B) | SHA-256 / Identity |
| --- | --- | ---: | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (ORIL v4 base `0x635c6000`) |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `124,028` | Linked @ `0x00100000` (`k_uipc_init` @ `0x00300000`, `k_osal_init` @ `0x00380000`) |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `35,632` | Linked @ `0x00130000` |
| `libctl.a.so` | `0800_appli/lib/libctl.a.so` | `181,648` | Linked @ `0x00150000` |
| `libcommon.a.so` | `0800_appli/lib/libcommon.a.so` | `203,912` | Linked @ `0x00180000` |
| `libppr.a.so` | `0800_appli/lib/libppr.a.so` | `83,468` | Linked @ `0x001B0000` |
| Ledger | `docs/avcam-map/s4-band-upgrades-5.jsonl` | `258,975` | `220` cold-verified `DECOMPILED -> SPEC_READY` records (`0` overlap with `PR #856`) |
| Verifier | `tests/test_avcam_s9r_s4_band_poly_vtable_v8_upgrades.py` | â€” | Unicorn `2.1.x` + Capstone `5.x` (`ARM:LE:32:v7` Thumb-2) |

## 2. Commands Executed

```powershell
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0x63aa205c
.\venv\Scripts\python.exe -m tools.research.knowledge_map query 0x63c02bfa
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_poly_vtable_v8_upgrades -v
$env:AVCAM_BIN="__missing__"; .\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_poly_vtable_v8_upgrades -v; Remove-Item Env:\AVCAM_BIN
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.render_research_status --write
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Root-Cause Findings & Architectural Unlocks

Four concrete structural blockers held `220` polymorphic C++, `libstdc++`, and cached-singleton functions in `[0x63aa0000, 0x63c40000)` at `DECOMPILED` in `E6012`â€“`E6015`:

1. **Collaborator & Singleton Polymorphic C++ Vtables (`VT_BX_35 = 0x644e6370`, `VT_RET0_10 = 0x644f8748`):**
   - `E6012`â€“`E6015` wrote a TU-local `.rodata` vtable only at `[r0]` and `[low_lvl1]`, leaving collaborator object parameters (`p1..p3`), deeper pointer levels (`low_lvl2`, `0x00044000`, `0x00054000`), and `.bss` workspace singletons (`0x20204000 + i * 0x10000`) with non-executable data words at offset `+0` (`UC_ERR_FETCH_PROT` on `ldr r3, [obj]; ldr r3, [r3, #off]; blx r3`).
   - Seeding genuine `av-cam.bin` `.data` vtables `VT_BX_35` (`0x644e6370`, 35 consecutive `bx lr` Thumb entries returning `this != 0`) and `VT_RET0_10` (`0x644f8748`, 10 consecutive `movs r0, #0; bx lr` entries returning `0`) across `(p0..p3, low_lvl1..2, 0x00044000, 0x00054000, ws_addr, and pre-prologue r3)` exercises both non-null/error and zero/OK virtual return branches with zero synthesized stubs (`385` `VT_BX_35` runs + `176` `VT_RET0_10` runs across `580` total winning runs).
   - **Representative contract (`0x63c02bfa`, `36` B, `18` insns, `cb = 2`):** Iterates `i = 0..3` over listener pointers `[r0 + 0x10 + 4*i]`:
     - `r2 == 0` (`mode = 1`): skips `blx` via `cbz r2, #0x63c02c14`, loops 4 slots, returns `1`.
     - `r2 != 0` with `[r2] = VT_RET0_10`: `vtable[+0x10](r2, r1)` returns `0`, taking `cbz r0, #0x63c02c1c` early exit (`r0 = 0`).
     - `r2 != 0` with `[r2] = VT_BX_35`: `vtable[+0x10](r2, r1)` returns `r2 != 0` (`0x00014000`), completing all 4 slots (`r0 = 0x00014000`).

2. **Boot-Time `std::locale::classic()` (`0x63aa205c`) & Warm `.bss` Singleton Reads (`0x635ec084` / `0x635ec1c0`):**
   - Executing `0x63aa205c` once during VM boot initializes `libstdc++` classic locale/facet singletons in `.bss` (`0` stub hits) and snapshots them into `rw_snap`.
   - Recording `UC_HOOK_MEM_READ` scalar/singleton addresses on the warm discovery pass (after one-time `.bss` `init_done` flags such as `0x635ec084` / `[r6 + 4]` in `0x635ec1c0` settle) exposes cached payload offsets (`[r6 + 8 .. +0x28]`), closing callers such as `0x63c04302` and `0x63c047f6` across both `r0 != 0` and `[sp + 0x1c] == 0 / != 0`.

3. **`.rodata`/`.data` Pre-`push` Function-Pointer Entry Resolution (`fptr-shrink-wrap`):**
   - `WitnessBookV3` scanned direct `BL` instructions, missing indirect-only vtable methods whose `.rodata`/`.data` function pointer targets `cand = va - d` (`2 <= d <= 32` bytes before `push`). Matching `(cand | 1)` against aligned Thumb pointers in `av-cam.bin` recovers exact entries such as `0x63aae444` (`sub sp, #8` before `0x63aae446`), `0x63aafa2c` (`sub sp, #8` before `0x63aafa2e`), `0x63aafa84` (`ldr r2, [r0]` before `0x63aafa86` `std::basic_streambuf::uflow`), and `0x63bdf8d4` (`ldr r3, [pc, #0x28]` before `0x63bdf8d6`).

4. **`IT` / `ITE` / `ITTT` Predicated Instruction Frontier & Bit-Index (`ctz`/`msb`) Immediates:**
   - Unicorn fires `UC_HOOK_CODE` only on predicated `IT`-block instructions whose condition holds, while `decode_local_cfg_v2` records `req_edges = []` when no `b<cond>`/`cbz` exists. Targeting predecessors of `local_pcs - clean_vis` in frontier search plus `ctz`/`msb` bit indices `0..31` flips predicated `IT` blocks (e.g., `0x63aafa94: ittt ne; ldrne; ldrbne; strne` and `0x63c27b78: ite eq; moveq r0, #0; movne r0, #1`) to `100.00%` instruction coverage.

## 4. Verification Summary & Scope Boundaries

- **Upgraded ledger (`docs/avcam-map/s4-band-upgrades-5.jsonl`):** **`220` `DECOMPILED -> SPEC_READY`** functions across `0x63aa1f34..0x63c3ec7a` (`4,563` Thumb-2 instructions, `142` conditional branch sites, `580` clean AAPCS-preserving runs, `stub_hits == []`, `unhandled_ext_hits == []`, `0` overlap with `PR #856` and all prior `SPEC_READY` ledgers).
- **Shard `9R` counters (`docs/avcam-map/shards/S9R_residue.json`):** `total: 56,782`, `unmapped: 4,071`, `located: 141`, `decompiled: 17,567 -> 17,347` (`-220`), `spec_ready: 35,003 -> 35,223` (`+220`).
- **What is NOT established:** Hardware peripheral semantics outside `av-cam.bin` / `osal_uipc.ko` / `utimer.ko` / `lib{ctl,common,ppr}.a.so` and the remaining `1,811` non-setting `DECOMPILED` functions in `[0x63aa0000, 0x63c40000)` (e.g., `dmm.ko` handle callers and multi-collaborator state machines) remain open for subsequent slices.
