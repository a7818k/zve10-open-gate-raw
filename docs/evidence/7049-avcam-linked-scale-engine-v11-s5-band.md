# E7049: Linked Unicorn Function Scale Engine v11 — Slot-5 Band (`0x63c40000..0x63dd6000`) `433` Contracts (`95.81% -> 95.90%`)

- **Date:** 2026-11-30
- **Status:** Verified offline (9-binary `LinkedHarnessV11` concolic Unicorn execution + cold reverse-order verification across `12` workers with `0` diffs)
- **Shard:** `docs/avcam-map/shards/S9R_residue.json` (`SESSION_SLOT: 5` exclusive VA band `0x63c40000..0x63dd6000`: `427` `DECOMPILED -> SPEC_READY` upgrades strictly below `.text` end `0x63dc7280` + all `6` remaining strictly-uncited `>= 0x63dc7280` `.rodata` false-prologue rows audited `UNMAPPED -> LOCATED`; `tags` untouched)
- **Maturity Advancement:** `95.80845505% -> 95.89735502%` (`+0.08889997%` overall; `functions`: `87.9667% -> 88.2630%`; `S9R` `functions`: `unmapped: 1,274 -> 1,268`, `located: 385 -> 391`, `decompiled: 13,317 -> 12,890`, `spec_ready: 41,806 -> 42,233`, `total == 56,782`)

## 1. Input & Tool Identities

| Artifact / Binary | Base / Path | SHA-256 / Provenance |
| --- | --- | --- |
| `av-cam.bin` | `0x635C6000` (ORIL v4) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (Sony ILCE-6400 Ver. 2.00 updater `00016147`) |
| Companion `.ko` & shared archives | `osal_uipc.ko`, `osal_utm.ko`, `liro.ko`, `backup.ko`, `dmm.ko`, `lib{ctl,common,ppr}.a.so` | Linked via `LinkedHarnessV10` / `LinkedHarnessV9` (`CX62600_UC2.bin` preset loaded) |
| Engine & Test Suite | `tools/research/avcam_linked_v11_specs.py`, `tests/test_avcam_linked_v11_specs.py` | Cleanroom unit + ledger disjointness tests + cold reverse-order parallel verifier |
| Tracked Ledgers | `docs/avcam-map/linked-v11-upgrades-1.jsonl`, `docs/avcam-map/linked-v11-located-1.jsonl` | `427` `DECOMPILED -> SPEC_READY` + `6` `UNMAPPED -> LOCATED` (`433` total) |

## 2. Architectural Unlocks in `LinkedHarnessV11`

1. **3-Level Vtable-Equipped `pImpl` Object Graph (`PIMPL_L1_TAG`, `PIMPL_L2_TAG`) & `6-MiB` `MEGA_PIMPL` Arena (`0x24000000..0x24600000`):**
   - Preserves `[p0..p3 + 0..0x80] -> low_lvl1` (`pImpl` pointer slots) while installing valid 8-KiB Itanium RTTI vtables (`VT_ITA_BX`, `VT_ITA_RET0`, `VT_ITA_RET1`, `VT_ITA_NEG1`, `VT_ITA_DEREF4`, and relocated `.data`/`.rodata` `own_vptr`) at `[low_lvl1 + 0]`, `[low_lvl2 + 0]`, and `[low_leaf + 0]` (`PIMPL_L1_TAG`), or at `[low_lvl2 + 0]` + `[low_leaf + 0]` with `[low_lvl1 + 0..0x400] -> low_lvl2` (`PIMPL_L2_TAG`).
   - Maps a `6-MiB` `4-KiB`-COW-restored `MEGA_PIMPL` arena (`0x24000000..0x24600000`) populated with `low_lvl2` pointers across large `CamCore` sub-object offsets (`+0x847b0`, `+0x8f288`, `+0xc2cc0`) without clobbering `p1..p3` argument buffers.
2. **Non-Overlapping Live `osal_uipc.ko` `vpool` Arenas + `thread_info` + ARM ELF TLS `DTV` + Immutable `.text`/`.rodata` COW Guard:**
   - Maps `0x22000000..0x22300000` (`3 MiB` RW) so `k_uipc_init` (`0x22000000`) and `k_osal_init` (`0x22100000`) each own a disjoint `1-MiB` `vpool`, configures Linux `current_thread_info()->task` (`[0x0020000c] = 0x00220000`) and ARM ELF TLS `DTV` (`[0x00200000] = 0x22200000 -> 0x22210000`, low `TIF_*` bits `0`), and clears `0x643b66d7` in `rw_snap`, letting IPC callers execute both OOM (`-1023`) and live `osal_valloc_msg_wait` / `osal_snd_msg` (`rc == 0`) paths.
   - Enforces `UC_PROT_READ | UC_PROT_EXEC` on `[0x635c6000, 0x63dd6000)` and tracks `ext_base` host `memcpy`/`memset` writes into `[0x635c6000, 0x63dd6000)` with `4-KiB` COW restoration, guaranteeing zero cross-function state drift (`0` reverse-order diffs across `433` contracts).
3. **Polymorphic Container Modes (`+4/+8` Pointer Arrays & `std::vector<Obj*>` Spans), AAPCS Stack-Argument Seeding (`[sp_init + 0..0x40]`), 1-Hop Callee Enum Extraction, & 8-Deep `CMP`-First Concolic Hill-Climber:**
   - Exercises 1-element live (`cont_mode=6`), 2-element `{NULL, live}` (`cont_mode=7`), and `std::vector<Obj*>` (`cont_mode=8`) member containers, pointer/nonzero stack arguments `[sp_init + 0..0x40]` for 5..12-arg AAPCS functions, 1-hop callee `mov`/`cmp` immediate extraction (e.g. `0x63c41374` `#0x24`), `IT`-predicated instruction completion (`clean_vis != local_pcs`), relocated `.data` (`0x64400000..0x64551d1c`) vtable discovery, tail-call `B`/`B.W` + `CMP`-bounded `TBB`/`TBH` CFG decoding, and an 8-deep greedy concolic hill-climber across `40` merged memory/stack reads.
4. **100% Closure of Strict `UNMAPPED` Rows in Slot 5's `[0x63c40000, 0x63dd6000)` Band:**
   - Audits all `6` remaining strictly-uncited `>= 0x63dc7280` false-prologue `.rodata` numeric/lookup-table entries (`0x63dcb992`, `0x63dd0d46`, `0x63dd0eda`, `0x63dd225a`, `0x63dd5394`, `0x63dd5cfc`) to `UNMAPPED -> LOCATED` (`docs/avcam-map/linked-v11-located-1.jsonl`) with byte-exact `SHA-256` digests and `.text` literal-word cross-references.

## 3. Promoted Ledgers (`433` Cold-Verified Contracts in `[0x63c40000, 0x63dd6000)`)

- **`docs/avcam-map/linked-v11-upgrades-1.jsonl` (`427` `DECOMPILED -> SPEC_READY`):**
  - Range `0x63c49b58..0x63dc376a` (strictly `< 0x63dc7280`): `10,563 / 10,563` (`100.00%`) local Thumb-2 instructions and `698` satisfiable conditional-branch sites executed across `2,293` clean AAPCS-preserving runs (`stub_hits == []`, `unhandled_ext_hits == []`, `0` cold reverse-order diffs).
- **`docs/avcam-map/linked-v11-located-1.jsonl` (`6` `UNMAPPED -> LOCATED`):**
  - `0x63dcb992` (`21,428 B`, `.rodata`, `2` `.text` literal refs), `0x63dd0d46` (`404 B`, `.rodata` monotonic byte table `b4 b5 b6 b7...`), `0x63dd0eda` (`4,992 B`, `.rodata` IEEE-754 double table, `6` `.text` literal refs), `0x63dd225a` (`12,602 B`, `.rodata` table), `0x63dd5394` (`256 B`, `.rodata` Q16.16 table `0x0001b589, 0x0001c4e3...`), and `0x63dd5cfc` (`64 B`, `.rodata` Q16.16 table `0x0008b591, 0x000897b4...`).

## 4. Verification Commands & Repeatable Results

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_linked_v11_specs verify --tar-root <tar_root> --database <avcam_map.sqlite> --jobs 12 docs/avcam-map/linked-v11-upgrades-1.jsonl docs/avcam-map/linked-v11-located-1.jsonl
.\venv\Scripts\python.exe -m unittest tests.test_avcam_linked_v3_specs tests.test_avcam_linked_v4_specs tests.test_avcam_linked_v5_specs tests.test_avcam_linked_v6_specs tests.test_avcam_linked_v7_specs tests.test_avcam_linked_v8_specs tests.test_avcam_linked_v9_specs tests.test_avcam_linked_v10_specs tests.test_avcam_linked_v11_specs -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 5. Assumptions, Boundaries & What Is Not Established

- Scoped strictly to `SESSION_SLOT: 5`'s assigned Shard-`9R` VA band (`0x63c40000..0x63dd6000`), with zero overlap against any other slot's VA band and `tags` untouched.
- The `6` `>= 0x63dc7280` `.rodata` lookup-table/float entries whose leading bytes coincidentally matched Phase-0 `push` patterns are graded `LOCATED` (`0.25`, non-code `.rodata` tables), never fake `SPEC_READY`. No physical camera hardware or `/dev/mem` reads were exercised.
