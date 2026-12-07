# E6013 — Shard 9R Slot-4 VA-Band (`0x63aa0000..0x63c40000`) Six Tags (`APL`, `CompFace`, `DRT`, `KickPrc`, `KickFOPD`, `job_SB_ConvZpdHiResFrame`) & `237` Disjoint Concolic `SPEC_READY` Upgrades

- **Date:** 2026-11-30
- **Status:** `SPEC_READY` (`6` pure Slot-4 VA-band `S9R` tags promoted `DECOMPILED -> SPEC_READY`, plus `237` cold-verified `DECOMPILED` Shard-9R functions in `[0x63aa0000, 0x63c40000)` strictly disjoint from PR `#843` upgraded to `SPEC_READY` in `docs/avcam-map/s4-band-upgrades-2.jsonl`; `S9R` `decompiled: 18,020 -> 17,783`, `spec_ready: 34,526 -> 34,763`)
- **Domain:** `9R` (`docs/avcam-map/shards/S9R_residue.json`, Slot-4 VA band `0x63aa0000..0x63c40000`)
- **Maturity Delta:** `91.62514794% -> 91.72218932%` (`+0.09704138%` overall; `tags: 84.9799% -> 85.3008%`, `functions: 79.5939% -> 79.7569%`)

## 1. Input & Tool Identities

| Input / Tool | Path / Version | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `vmlinux.bin` | `0700_part_image/dev/nflasha2_unpacked/vmlinux.bin` | `f6eb48155a93192be34df74c2aa5e5dcdeef1f72191bb33ca06dc48188730a5a` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `utimer.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `dmm.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` + `0800_appli/setting/DmmConfig.bin` | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| Runtime | Python 3.12+, Unicorn 2.1.4, Capstone 5.x | `tests/test_avcam_s9r_s4_band_tags_and_v5_upgrades.py` |

## 2. Six Pure Slot-4 VA-Band (`0x63aa0000..0x63c40000`) `S9R` Tags (`DECOMPILED -> SPEC_READY`)

All 6 remaining non-`SPEC_READY` `S9R` tags whose consumer functions reside exclusively inside `[0x63aa0000, 0x63c40000)` are proven end-to-end in unmodified linked Unicorn execution (`stub_hits == []`, zero synthesized callee returns):

1. **`APL` (`41` strings across all `5` consumers `0x63afb240`, `0x63afb348`, `0x63afb470`, `0x63afb504`, `0x63afb858`):**
   - Executed in the 7-binary `DmmConfig.bin`-linked VM (`av-cam.bin` + `vmlinux.bin` + `osal_uipc.ko` + `liro.ko` + `backup.ko` + `utimer.ko` + `dmm.ko`).
   - Allocating 7 live DMM handles (`0x0403..0x040b` for `DmmConfig.bin` units `0x0160..0x0183` via `0x63940be4`) proves both live `Open` pass (`0x63d97656 == 0` -> `Free & Close Err1` in `0x63afb470`) and clean 7-handle `Close` (`0x63d9766a == 0` across all 7 slots with zero `Close Err1..7` in `0x63afb348`), alongside invalid-handle/SA error paths (`SA Open Err`, `SA Open Err2`, `Open Err1`, `Close Err1..7`, `GetZimaNo Err %d`) via `0x6393ff0c`.
2. **`CompFace` (`4` indexed strings across `0x63b04e34`, `0x63b04ec8`, `0x63b0501c`):**
   - Constructed via unmodified `av-cam.bin` C++ constructors `0x63b053b8` (`[this+4]`), `0x63b05264` (`[this+8]`), and `0x63b04e84` (`this`, `limit = 3`) with trace category `1` bit `0x0f` enabled at `[0x643b64d8 + 0xe4]`.
   - Proves `0x63b04e34` (`[CompFace] init`), empty body-vector `0x63b04ec8` (`[CompFace] Human body is not detected!!`), `0x63b0501c` steps `1..3 <= 3` (`[CompFace] Stabilization mode (1..3 th time/3)`), and step `4 > 3` invoking `this->vtable[+8]` (`0x63b04e34` resetting `+0x15` count to `0`) followed by `[CompFace] Expired` via `0x63dac866 -> vsnprintf 0x63abea24`.
3. **`DRT` (`4` strings across `0x63b14d1c`, `0x63b14e5c`, `0x63b14ea0`, `0x63b14f14`, `0x63da9092`):**
   - Constructed via unmodified `av-cam.bin` constructor `0x63b14d1c` with trace category `1` bit `0x17` enabled at `[0x643b64d8 + 0xe4]`.
   - Proves `0x63b14e5c` (`cancel Human Detection` -> `RotateDrvImpl::api_sendMessage_abort`), `0x63b14f14` (`[DRT] target frame 320/240/24/24.` halving `640x480` + `check rotate` + `start Human Detection` -> `0x63b14ea0` `DrtDrv::api_sendMessage_start`), and `0x63da9092` HumanBody score threshold (`score < [this+0x38] -> 1`, `>= -> 0`).
4. **`KickPrc` (`0x63b1dd80`):**
   - Proves all 3 branches of `[0x6443a11e + 0xf9]` bit 3 (`0x08`) and `p_dist_data`: quiet (`0x00`), `NULL` (`[Astra]p_dist_data = NULL_point`), and mapped distortion vector buffers (`[KickPrc]p_dist_data( dist_hvector:0x20204000, dist_vvector:0x20205000, float:1,2, shift:3,4)` + `center:960,540, form:16,9, en_roll:1, en_itp:1, st_img_size:3840,2160)` + `[Astra]SetDistAsync`).
5. **`KickFOPD` (`0x63b37fc0` and shrink-wrapped `0x63b384ec` / Phase-0 `0x63b384f6`):**
   - Root-caused `0x63b384f6`'s 10-byte pre-`push` GOT setup at `0x63b384ec` (`ldr.w r3, [pc, #0x4f0]; ldr.w r2, [pc, #0x4f0]; add r3, pc`), and proved all 3 `([0x6449a9e0], once_flag)` states (`(0, 0)` warning + `once_flag=1`, `(0, 1)` suppressed, `(1, 0)` active path) across both functions (`0x6449a9de` and `0x6449a9d9`).
6. **`job_SB_ConvZpdHiResFrame` (`0x63bb94a4..0x63bbb4fc`, `8,332` B):**
   - Proves end-to-end execution across both `[r7 + 0x2cd] == 0` invalid geometry (`0x63db5ca2 -> 3` -> `EC: [job_SB_ConvZpdHiResFrame] ERR_SETINFO: %d` via `0x6393ff0c` -> `0x63bb9bae` continuation) and valid-geometry ZPD conversion (`0x63db5ca2 == 0`).

## 3. `237` Disjoint Concolic `DECOMPILED -> SPEC_READY` Function Upgrades (`docs/avcam-map/s4-band-upgrades-2.jsonl`)

Extending `LinkedHarnessV4` (`E7034`) with (a) two-pass `.bss`-singleton discovery into isolated `64 KiB` workspaces (`0x20204000 + i*0x10000`), (b) zero-initialized C++ member profiles (`cbz` smart-pointer/callback safety) + translation-unit nearby `.rodata`/`.data` vtable resolution, (c) width-exact `1`/`2`/`4`-byte scalar mutations (`LDRB`/`LDRH`/`LDR`), and (d) 3-round frontier-guided concolic branch flipping upgrades **`237` prior `DECOMPILED` functions in `[0x63aa0000, 0x63c40000)` (strictly disjoint from Slot 5's `linked-v5-*.jsonl` in PR `#843`) to `SPEC_READY`**, each cold-verified from `reset_for_fn()` with `100.00%` local instruction coverage, `100.00%` conditional-branch edge coverage, `>= 2` clean AAPCS-preserving runs, and `stub_hits == []`.

## 4. Verification Commands & Boundaries

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s4_band_tags_and_v5_upgrades tests.test_avcam_s9r_s4_band_unmapped_and_upgrades tests.test_avcam_linked_v4_specs tests.test_avcam_status_svg tests.test_avcam_dashboard -v
# Offline CI: AVCAM_BIN=__missing__ -> 3 passed, 1 skipped
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

- **What is not established:** Full local branch closure of the large `852`-byte (`0x63afb504`) and `8,332`-byte (`0x63bb94a4`) tag consumer bodies (kept at `DECOMPILED` in function counts), and remaining multi-invariant `DECOMPILED` functions in `[0x63aa0000, 0x63c40000)`.
