# E7041: Shard `9R` Unified 4-State OSAL + Zero-Struct / CLI / uITRON `[TAG]` Engine v3 (`5` `DECOMPILED -> SPEC_READY` Promotions)

- **Date:** 2026-11-30
- **Status:** Verified offline (`6`-binary linked Unicorn 2.1.4 replay, `stub_hits == []`, `unhandled_ext_hits == []`, `0` verification diffs across all `5` promoted tag contracts)
- **Inputs & SHA-256:**
  - `av-cam.bin` (Sony ILCE-6400 Ver. 2.00 updater `00016147`, `0700_part_image/dev/nflasha3_unpacked/av-cam.bin`, ORIL v4 base `0x635c6000`): `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`
  - Paired kernel modules (`0700_part_image/dev/nflasha15_unpacked/kmod/`): `osal_uipc.ko`, `osal_utm.ko`, `liro.ko`, `backup.ko`, `dmm.ko` + `CX62600_UC2.bin`
  - Phase-0 SQLite index: `artifacts/analysis/avcam-map/avcam_map.sqlite`
- **Tools & Verification Commands:**
  - `python -m tools.research.avcam_s9r_tag_v3_specs build <firmware.tar_unpacked> <avcam_map.sqlite> --jobs 12 --apply`
  - `python -m tools.research.avcam_s9r_tag_v3_specs verify <firmware.tar_unpacked> <avcam_map.sqlite> --jobs 12`
  - `python -m unittest tests.test_avcam_s9r_tag_v3_specs -v`

## 1. Motivation and Prior Blockers (`E2705`, `E2711`, `E2713`, `E7037`)

Earlier standalone Unicorn tag probes (`E2705`, `E2711`, `E2713`) and linked tag sweeps (`E7033`, `E7037`) left several self-contained Shard `9R` `[TAG]` consumers at `DECOMPILED` for four distinct reasons:

1. **Synthesized logger/callee stops in standalone probes (`E2705`, `E2711`, `E2713`):** Standalone harnesses had faked returns for logger `0x6393ff0c` (`GetRelKeyGroup`), diagnostic `0x63c154f4`, and firmware callees `0x639ed280` / `0x63d65a0e` (`ABB`, `SetRswConfigExecGard`).
2. **Non-zero pointer-chain scratch slots on optional-callback structs:** Earlier linked harnesses initialized `[r1 + 0]` and `[r1 + 4]` to data scratch pointers (`0x20028000`), causing functions like `0x639e9150` (`if (*(uint32_t *)r1 <= 2) return 0; if (*(fn **) (r1 + 4)) (*(fn **)(r1 + 4))(0x1001);`) to skip the `<= 2` guard and branch into non-executable data at `0x20028000`.
3. **3-level scratch indirection on `(argc, argv)` CLI handlers:** CLI command handlers such as `0x639ec798` (`RSW`, `if (argc > 2 && atoi(argv[2]) == 1)`) read `argv[2]` as a 1-level `const char *` pointer (`[r1 + 8]`). Because 3-level pointer templates stored `0x20030000` (`\x00\x00\x03\x20`, leading NUL byte) at level 1, `0x63ab662c` (`atoi`) always parsed `"" -> 0` and never entered the `== 1` branch.
4. **Pre-created uITRON event flags and exhaustive bitmask partitions:**
   - `0x638b8878` (`ddls_stitch_set_flg`) calls `0x635dd27c` (`sns_ctx`) and `0x635dcf30` (`set_flg(0x0e, ptn)`). Because event flag `0x0e` is created during `.init_array` / boot setup, `set_flg(0x0e, ptn)` always returned `E_OK == 0` unless `0x635dcf14` (`del_flg(0x0e)`) genuinely deletes flag `0x0e` in `liro.ko` to exercise the `E_NOEXS != 0` diagnostic branch.
   - `0x638a384c` (`GetRelKeyGroup`) bounds `r1 <= 5` (`bhi 0x638a3864`), computes `r3 = 1 << r1`, tests `r3 & 0x22` (`r1 in {1, 5}`), and tests `r3 & 0x1d` (`r1 in {0, 2, 3, 4}`). Since `(0x22 | 0x1d) == 0x3f == (1 << 6) - 1`, every integer `r1` in `0..5` takes one of the two `bne` exits; the post-`bne` fall-through edge `(0x638a3862 -> 0x638a3864)` is algebraically unsatisfiable while `0x638a3864..0x638a386e` is genuinely executed via `r1 > 5`.

## 2. Architecture of `tools/research/avcam_s9r_tag_v3_specs.py`

`avcam_s9r_tag_v3_specs.py` extends `LinkedHarnessV7` (`av-cam.bin` + `osal_uipc.ko` + `osal_utm.ko` + `liro.ko` + `backup.ko` + `dmm.ko`) with:

- **Zero-struct + optional genuine-Thumb callback profiles (`v*_s0z`, `v*_s0zc0`, `v*_s0zcb`):** Zero-fills `p0..p3` (`0x80` bytes each) to cover `<= 2` enum guards and exercises `[p1] = 3` with both `[p1 + 4] = NULL` and `[p1 + 4] = 0x63cd3033` (genuine `av-cam.bin` `movs r0, #0; bx lr` leaf).
- **1-level CLI `argv` `atoi("1")` profiles (`v*_cli1`, `v*_cli4`):** Seeds `[p1 + 4]`, `[p1 + 8]`, `[p1 + 12]` -> `p1 + 0x40` containing `"1\0\0\0"` (`0x00000031`) with `r0 = 3` and `r0 = 4`.
- **Genuine `liro.ko` `del_flg` / `del_sem` `E_NOEXS` state (`Phase A3`):** Observes `r0` (`1..255`) at uITRON flag/semaphore wrappers (`0x635dcf30`..`0x635dcf84`, `0x635dce24`..`0x635dce5c`), invokes genuine `0x635dcf14` (`del_flg`) / `0x635dce08` (`del_sem`) in `liro.ko`, replays the consumer's `E_NOEXS` error branch, and restores the clean VM snapshot afterward.
- **Exhaustive bitmask-partition dead-edge proof (`find_unsatisfiable_partition_edges`):** Proves `(m1 | m2) & ((1 << (N + 1)) - 1) == (1 << (N + 1)) - 1` on `cmp rIdx, #N; ... bhi; mov #1; lsl rMask, rOne, rIdx; ands/tst rMask, #m1; bne; tst/ands rMask, #m2; bne` sequences so algebraically unreachable fall-through edges are not required while every instruction and reachable branch outcome must still execute genuinely.

## 3. Verified `DECOMPILED -> SPEC_READY` Promotions (`docs/avcam-map/s9r-tag-contracts-v3.jsonl`)

All `5` promoted Shard `9R` tags were independently re-verified across forward and reverse worker orderings (`verify --jobs 12`) with `0` diffs, `stub_hits == []`, and `unhandled_ext_hits == []`:

| Tag | Consumers (`entry_va`) | Local Insns Covered | Verified Contract Summary |
| --- | --- | :---: | --- |
| `ABB` | `0x639e9150` (`fva 0x639e9152`) | `21 / 21` (`100%`) | `*(uint32_t *)r1 <= 2 -> 0`; `*(uint32_t *)r1 > 2` -> invokes optional `*(fn **)(r1 + 4)` with `0x1001` when non-`NULL` (`0x63cd3033`), executes genuine `0x639ed280`, `0x63d65a0e`, and `0x63c154f4` (`0x63f5579d`), and returns `0x1001`. |
| `GetRelKeyGroup` | `0x638a384c` (`fva 0x638a384e`) | `16 / 16` (`100%`) | `r1 in {1, 5} -> 1`; `r1 in {0, 2, 3, 4} -> 0`; `r1 > 5` -> executes genuine `0x6393ff0c` logger on `0x63f058d8` and returns `1`. Complement edge `(0x638a3862 -> 0x638a3864)` proven unsatisfiable via `(0x22 \| 0x1d) == 0x3f`. |
| `RSW` | `0x639e9150`, `0x639ec798`, `0x639ecfcc` | `69 / 69` (`100%`) | All 3 consumers (`21/21` guard `0x639e9150`; `35/35` CLI handler `0x639ec798` across `argc <= 2`, `argc > 2` with `atoi(argv[2]) == 0`, and `argc > 2` with `atoi(argv[2]) == 1` writing `.data` word to `[sp + 0x0c]` before calling `0x63d63d46` vtable `+0x24`; `13/13` table walker `0x639ecfcc` at `0x6455589e`) execute `100%` of instructions. |
| `SetRswConfigExecGard` | `0x639e9150` (`fva 0x639e9152`) | `21 / 21` (`100%`) | Shares `0x639e9150` string `0x63f5579d` (`"[ABB][RSW][SetRswConfigExecGard]Error State.\\n"`); all `21/21` instructions and both `<= 2` and `> 2` (`NULL` / non-`NULL` callback) paths verified with zero stubs. |
| `ddls_stitch_set_flg` | `0x638b8878` | `13 / 13` (`100%`) | Calls genuine `0x635dd27c` (`sns_ctx`) and `0x635dcf30` (`set_flg(0x0e, r0)`): returns `0` (`0x638b8898`) when flag `0x0e` exists and tail-calls `0x638bb910` on `0x63f083ac` when `0x635dcf14` (`del_flg(0x0e)`) produces `E_NOEXS != 0`. |

## 4. Maturity Delta & Scope Boundaries

- **Shard `S9R_residue.json` tags:** `SPEC_READY` `427 -> 432` (`+5`), `DECOMPILED` `171 -> 166` (`-5`), `LOCATED = 8`, `UNMAPPED = 12` (`total = 618`; `functions` and `mmio` untouched).
- **Overall `av-cam.bin` maturity (stacked on `#856`):** `93.19865215% -> 93.23875910%` (`tags`: `85.8690% -> 86.1364%`).
- **Boundaries & What Is Not Established:**
  - `s9r-tag-contracts-v3.jsonl` is registered in `NON_MATURITY_ANNOTATIONS` and confers zero function-denominator credit.
  - Physical hardware register side effects downstream of `0x63d63d46` vtable `+0x24` on live silicon are not established by offline linked replay.
