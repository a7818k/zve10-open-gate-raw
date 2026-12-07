# E2870 — `av-cam.bin` Scanless AF gates, `0x6442fa48` config mutability, and ZPD fallback boundaries (offline)

Date: 2026-12-03. **Strictly offline.** No camera, no USB, no firmware write.

## 0. Inputs

| Item | Value |
| --- | --- |
| Map-build `av-cam.bin` | `artifacts/qemu-a6400/capture-20261117/run/av-cam.bin` (16,674,456 B, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`) |
| Camera-build `av-cam.bin` | `artifacts/hardware/av-cam-camera-original.bin` (16,803,048 B, SHA-256 `dd8f8d0c…`) |
| Index DB | `artifacts/analysis/avcam-map/avcam_map.sqlite` |
| Prior baseline | [E1794](1794-avcam-scanless-focus-decision.md) (`0x63816ba0`, `0x6383a1c8`, `0x63d03cac`, `0x63d100e2`, partial `0x635cb240`) |

## 1. Full gate map of `0x635cb240` (Scanless AF decision, 2,144 B)

Beyond the selector-4 threshold and selector-2 AF-A gates recorded in E1794, static disassembly and Unicorn replay establish the remaining selector-2 gates, the post-decision output mask, and the `0x639ad830` threshold table:

- **Entry guard:** `r0 == 4` immediately forces `r5 = 0` and jumps to the output mask (`0x635cb990`).
- **Selector 2 (`[r1 + 0x3c] == 2`) rejection codes** logged via `0x6379d5d8(3, 0x0d090d, code)`:
  - `code = 0`: Focus mode != AF-A (`0x637bc81c() != 4`) when `0x6442fa48+0x7b` bit 5 is clear (`LC: [ScanlessDisabled] FOCUS MODE is not AF-A`).
  - `code = 18 (0x12)`: Focus mode == AF-A when `0x6442fa48+0x77 != 0` (`LC: [ScanlessDisabled] FOCUS MODE is AF-A.`).
  - `code = 1`: Animal AF active (`0x6380d328() != 0`, `FW: Scanless NG because of Animal AF`) or Face AF active (`+0x170 != 0` and `0x63ce611c() != 0`, `LC: Scanless NG because of Face AF`).
  - `code = 2`: `CenterOnlyLens` (`0x63d030a4() == 1`, `LC: Scanless NG because of CenterOnlyLens`).
  - `code = 3`: Selected AF area `(x, y)` (`[r1+0x34]`, `[r1+0x36]` signed halfwords) outside the computed window `[0x64204284..0x64204008]` × `[0x64204288..0x642042a0]` (`LC: Select AF Area is out of SCANLESS-RANGE x %d y %d`).
  - `code = 4`: F-number (`0x637bd130()`) strictly greater than `[r6+0xe3]` (default `0x3f`, F6.3) (`LC: NG fno limit %d > %d`).
  - `code = 5`: `abs(defocus)` (`[r1+0x1c]`) >= `([r1+0x4] * [0x64204000] * 3) >> 8`, or `0x63d0d554`/`0x63d0dd30` bypass fails (`LC: NG df over %d > %d`).
  - `code = 6`: `0x63d0dd30() == 0` (`LC: this lens is not permitted`).
  - `code = 7`: `ympc` (`[r1+0x24]`) > `ympc_max` (`LC: NG ympc %d > %d`).
  - `code = 8`: `cpeak` (`[r1+0x2c]`) < `cpeak_min` (`LC: NG cpeak %d < %d`).
  - `code = 9`: `csum` (`[r1+0x28]`) < `csum_min` (`LC: NG csum %d < %d`).
  - `code = 10 (0xa)`: `analoggain` (`[r1+0xc]`) unsigned `<` `gain_limit` (`[r6+0xeb]`, default `0xd00` = `3328`) (`LC: NG analoggain %d < %d`).
  - `code = 20 (0x14)` / `21 (0x15)`: `0x635cb68e` / `0x635cb69c` when `[r1+0x14] == 0` or scaled `0x635d9da0` bound exceeded.
- **Static 3-tier threshold table `0x63e22074` (`.data`, read by `0x639ad830`):**
  - Defocus tier multipliers (`[+0x04..+0x0c]`): `10`, `12`, `15` (compared as `abs(defocus) < (r1 * r2 * mult) >> 8`).
  - `ympc_max` (`[+0x10..+0x18]`): `153` (tier 0), `77` (tier 1), `26` (tier 2).
  - `cpeak_min` (`[+0x1c..+0x24]`): `6000` (tier 0), `9000` (tier 1), `12000` (tier 2).
  - `csum_min` (`[+0x28..+0x30]`): `2000` (tier 0), `3000` (tier 1), `4000` (tier 2).
  - Note: if `r6+0xec != 0` and `r6+0xe8/+0xe9/+0xea` are non-zero, `0x635cb240` overrides those limits with `100 * byte`.
- **Output mask (`0x635cb980..0x635cb9ec`):**
  - Checks `0x638a5b70()` (`0x6448f9a6` flag) and `0x63ce7afe()`.
  - Reads `r4 = *(uint8_t*)(0x6442fa48 + 0x6c)` (shifted `>> 4` when `0x63cee066() != 0`, separating live-view/movie from still mode).
  - Returns `1` (Scanless One-Move), `2`, `3`, `4`, or `0` depending on `r5` and bits `1`, `2`, `3` of `r4`.

## 2. Caller `0x637fb608` (`WorldFastest` / `SCANLESS_ONEMOVE`)

- Calls `0x635cb240` at `0x637fb908` and stores its return code at `[sp + 4]` (`r6` at `0x637fb932`).
- Checks `0x637fae58()` and `r6`:
  - If not `SCANLESS_ONEMOVE`, logs `LC: WorldFastest NG because of Not SCANLESS_ONEMOVE`.
  - If `r7 == 1` (`is_afc`), logs `LC: WorldFastest NG because of is_afc` (`0x6379d5d8` code `0xc`).
  - If `0x63d0d554()` fails lens check, logs `LC: WorldFastest NG because of VX9109,VX8001 or DSC Lens` (`0x6379d5d8` code `0xd`).

## 3. Config struct `0x6442fa48` mutability (GOT slot `0x2724`)

`0x6442fa48` resides in `.bss` (zero-filled in the image, populated at runtime) and is referenced across `av-cam.bin` via GOT base `0x645a21e4 + 0x2724` (`0x645a4908`). A full-image Thumb-2 scan of all functions referencing GOT offset `0x2724` (201 sites) found **281 accesses: 272 reads and 9 writes**:

- `0x637a4464`: writes `+0x07` (`strb`, 2 sites) and `+0x36` (`strh`, 1 site).
- `0x637b8090`: writes `+0x49`, `+0x4a`, `+0x59`, `+0x5a` (`strb.w`, 1 site each).
- `0x637ea8c0`: writes `+0x7b` bit 4 (`strb.w`, 2 sites) only when debug/toggle getter `0x6379db20(3)` or `(4)` returns non-zero.
- **Zero `str`/`strb`/`strh` writes** exist via GOT slot `0x2724` to `+0x6c`, `+0x72`, `+0x77`, `+0xba`, or `+0xbb`.

## 4. ZPD fallback & pre-capture boundaries

- `0x6377e942` (`IMG:[StartZpdPre]id%d mode%d`) and `0x6377ead4` (`IMG:[SetZpdPreOutParams]id%d,ptn%d,axiAddr%x` / `Last frame misfire?:Resource%d`) dispatch ZPD pre-capture via `0x6377df9c`, `0x6377e1a8`, and `0x6377e420` gated by status bits in the descriptor at `[r4+6]`/`[r4+7]` and `[r7+0xb]`.
- `0x6380e69e` (`zpd_capture_sequence.cpp`) installs vtable `0x642a09f4` and logs `FW: FATAL! %s:%d` on non-zero `r3`.

## 5. Unicorn 2.1.4 replay verification

Running `artifacts/tests/b1-af-scan/replay_b1_gates.py` twice against read-only `av-cam.bin` (`90d515cf…`) produced identical JSON (`artifacts/tests/b1-af-scan/unicorn_b1_receipt.json`, SHA-256 `23f2149a2192165f616830833748c9a27ce4c230f92cf77f99464ca8c6c94d0d`):
- `0x639ad830` returned `(ympc_max, cpeak_min, csum_min) = (153, 6000, 2000)` at defocus 2000, `(77, 9000, 3000)` at 2800, and `(26, 12000, 4000)` at 4000.
- `0x635cb240` selector 2 reached `SCANLESS OK!` (`r5 = 1` at `0x635cb980`) for passing inputs and recorded exact rejection codes `3` (`SCANLESS-RANGE`), `4` (`fno limit`), `5` (`df over`), `7` (`ympc`), `8` (`cpeak`), `9` (`csum`), and `10` (`analoggain`).

## 6. Cross-build translation (`90d515cf…` → `dd8f8d0c…`)

Verified with `python -m tools.research.avcam_xbuild translate`:

| Map-build VA (`90d515cf…`) | Camera-build VA (`dd8f8d0c…`) | Match class | Notes |
| --- | --- | --- | --- |
| `0x635cb240` | `0x635cb240` | `function-aligned` | Scanless AF decision |
| `0x637fb608` | `0x6380a384` | `function-aligned` | `WorldFastest` / `SCANLESS_ONEMOVE` caller |
| `0x639ad830` | `0x639bc580` | `function-exact` | 3-tier `ympc`/`cpeak`/`csum` threshold lookup |
| `0x6380e69e` | `0x6381d406` | `function-exact` | `zpd_capture_sequence.cpp` |
| `0x6377e942` | `0x6378d65a` | `function-aligned` | `StartZpdPre` |
| `0x6377ead4` | `0x6378d7ec` | `function-exact` | `SetZpdPreOutParams` |
| `0x637ea8c0` | `0x637f95d8` | `function-aligned` | `+0x7b` bit-4 toggle writer |
| `0x637b8090` | `0x637c6da8` | `function-exact` | `+0x49/+0x4a/+0x59/+0x5a` writer |
| `0x63e22074` | `0x63e345fc` | `data-bracketed` (`bytes-equal`) | Static 3-tier threshold table |
| `0x6442fa48` | `0x6444c324` | `data-bracketed` (`bytes-equal`) | Runtime AF config struct (PA `0x0444c324`) |

## 7. Verdict for Track B2 / B3

- **Cleanest tuning candidates:** static `.data` table `0x63e22074` (`90d515cf…`) / `0x63e345fc` (`dd8f8d0c…`) and runtime config bytes `+0x6c`, `+0x77`, `+0xba`, `+0xbb` in `0x6442fa48` / `0x6444c324` (which have zero dynamic `str` writers after init).
- **Next (Track B2, optional):** read-only single-page `ro_page` inspection of `PA 0x0444c324` on the physical camera in AF-S, AF-C, and Movie modes to observe live runtime values before designing any `AfTune.mod` (Track B3).
