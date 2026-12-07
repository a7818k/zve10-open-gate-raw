# E5001 - S2C AIF0/AIF1 (`0xF3002000`, `0xF3102000`) & PQD0/PQD1 (`0xF3015000`, `0xF3115000`) register contracts and 9 S2C functions

- **Date:** 2026-11-29
- **Scope:** 100% offline static Thumb-2 disassembly (`Capstone 5.0.7`), whole-image literal/immediate scans, bounded original-code `Unicorn 2.1.4` execution on stock ILCE-6400 v2.00 `av-cam.bin` (`16,674,456` B, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`), and cross-verification against the committed live-camera MSC/Live-View dumps in `docs/avcam-map/live-mmio-msc.jsonl` and `docs/avcam-map/live-mmio-msc-vs-liveview.jsonl` ([E2291](2291-avcam-live-msc-vs-liveview-mmio-diff-and-pointers.md)).

## Summary of Graded Changes (`docs/avcam-map/shards/S2C_isp_imaging.json`)

Every graded function and MMIO accessor bank executes 100% of its instructions as original `av-cam.bin` code with **zero synthesized callee returns**:

| Category | Item | Transition | Complete Verified Contract |
| :--- | :--- | :---: | :--- |
| `mmio` | `0xf3002000` (AIF0) | `LOCATED -> SPEC_READY` | AIF channel table `0x63e2374c` (`GOT[0x645ab0bc]`, `ch=0..5` -> `R0..W2` at `+0x200..+0x480`) + 20-accessor `aif_drv` bank `0x639af9dc..0x639afe4a` replayed at 100% instruction coverage, reproducing live camera MSC W1 words (`0x400 = 0x00000802`, `0x420 = 0xff000000`, `0x424 = 0x00000f60`) and Live View `run` bit 31 (`0x80000000`) / `cuAdrs` (`+0x10`) |
| `mmio` | `0xf3102000` (AIF1) | `LOCATED -> SPEC_READY` | Whole-image scan (`0` `MOVW`/`MOVT #0xf310`) + `0x63e2374c` (`ch=6..11` -> `R0..W2` at `+0x200..+0x480`) + 100% replay of `0x639af9dc..0x639afe4a`, reproducing live MSC W1 (`0x400 = 0x00010802`, `0x420 = 0xff000000`) and Live View `en` bit 0 (`0x200: 2 -> 3`) and `run` bit 31 (`+0x284/+0x404/+0x484 = 0x80000000`) |
| `mmio` | `0xf3015000` (PQD0) | `DECOMPILED -> SPEC_READY` | Combines Ydet window writers `0x63cc7f76..0x63cc7f9c` (`+0x840..+0x854` from base `0xf3000000`, matching QEMU E0564 & live MSC `+0x848..+0x854 = 0x2c/0x780/0x06/0x948`), dual-instance snapshotter `0x63bb54c4..0x63bb5594` (`+0x800..+0x854` -> `0x64448dd2`), and `+0xe00..+0xe3b` 7-segment overlay programmers (`0x63afa110`, `0x63afa39c`, `0x63afa454`, `0x63afa4dc`) |
| `mmio` | `0xf3115000` (PQD1) | `LOCATED -> SPEC_READY` | Whole-image scan (`0` `MOVW`/`MOVT #0xf311`; only `0x63bb5600..0x63bb563c` and descriptor table `0x63e423ac..` hold `0xf3115xxx`) + original-code replay of `0x63cc7f76..0x63cc7f9c` (`+0x840..+0x854` from base `0xf3100000`) and `0x63bb54c4..0x63bb5594` (`+0x800..+0x854` -> `0x64448d3a`) |
| `function` | `0x63614980` | `UNMAPPED -> SPEC_READY` | `AdfSenserCtrl` singleton getter (`0x641905e0`, guard `0x641905dc`): guard-set return + guard-clear init through `0x63614968` and stop at `0x63ab27c4` (`__aeabi_atexit`) with shared continuation `0x636149ae..0x636149b2` |
| `function` | `0x63641e44` | `UNMAPPED -> SPEC_READY` | Imola channel teardown: runs `0x639d3d68`, `0x63c15e4a`, suppressed `0x63d5ad58` (`[0x64386fa4]=1`), `0x63c16f52`, `0x63c19d30`, `0x63c19d34 -> 0x63c17086`, `0x63c16f54`, and tail-calls `0x63c235da` |
| `function` | `0x6375a9a6` (+ `0x6375a9d0`) | `UNMAPPED -> SPEC_READY` | Dual vtable initializer (`0x63758e24`, `0x6375a8a8`) plus unsplit SGC1 IRQ-35 ack leaf `0x6375a9d0` (`[0xf3120048] = r0`) |
| `function` | `0x6375bbbc` | `UNMAPPED -> SPEC_READY` | Reads `[0xf3402028] & 1` (`0x63d67532 -> 0x63d66a3c -> 0x63d66a38`) and writes `~bit0 & 1` into bit 16 of `0xf3120038`, `0xf3000038`, and `0xf3100038` (`0x63cc3b92`, `0x63cc3b64`) |
| `function` | `0x6376a0b0` (+ 6 leaves) | `UNMAPPED -> SPEC_READY` | Null-checked `[TRK]` callback invoker: runs original `[TRK]` logger `0x63763eb4` through stock `snprintf` (`0x63abea24`) via ring-full `[0x641dd018]=0x200` on null, or calls `r0` (`0x63cd1e5e`); plus 6 `[TRK]` state getters/setters `0x6376a0d0..0x6376a112` |
| `function` | `0x637749d0` | `UNMAPPED -> SPEC_READY` | `[STAPLE]` `comp_cbfunc`: reads OSAL handle (`0x637748c8`); on null tail-calls original `0x63763eb4` through `bx lr`; on non-null copies `[r0+0x0a/+6/+7]`, clears handle (`0x637748bc`), and tail-calls `0x63763f6c` |
| `function` | `0x6395aad8` | `UNMAPPED -> SPEC_READY` | CamPig0/CamPig1 `128` KiB window selector: calls `0x6395aab8`, returns on null buffer, else selects `0xf3000000` (`flag==0`) or `0xf3100000` (`flag!=0`) with `r2 = 0x20000` and tail-calls `0x639c0010` (`memcpy`) |
| `function` | `0x63afa112` (true entry `0x63afa110`, + `0x63afa194`, `0x63afa1b0`) | `UNMAPPED -> SPEC_READY` | Searches 6-row table `0x63e699c2` (`0x0b00..0x0b20`), evaluates `0x638a5afc` / `0x6386c6ec` / `+0x484` / `+0x13c` / `+0x90`, and tail-calls `0x6386c70c`; unsplit leaves `0x63afa194` & `0x63afa1b0` set/clear `0xf3015e00[16]` and zero 64 bytes |
| `function` | `0x63afa4dc` | `UNMAPPED -> SPEC_READY` | Unpacks BCD nibbles via `0x6393e1e8` (or fills `0x10` blank codes when disabled) and programs `0xf3015e00..0xf3015e3b` via `0x63afa39c`, `0x63afa3d8`, and `0x63afa404` |

## 1. AIF0 (`0xF3002000`) & AIF1 (`0xF3102000`) Master Channel Table and Accessor Bank

`GOT[0x645ab0bc]` (`GOT + 0x8ed8`) points to `.data` table `0x63e2374c`, which maps 12-byte `{core_base, chan_base, (sub_idx << 8) | is_write}` records:
- `ch = 0..5`: `core_base = 0xf3002000` (`AIF0`), `chan_base = 0xf3002200 + ch * 0x80` (`R0`, `R1`, `R2`, `W0`, `W1`, `W2`), `is_write = 0` (`R0..R2`) or `1` (`W0..W2`).
- `ch = 6..11`: `core_base = 0xf3102000` (`AIF1`), `chan_base = 0xf3102200 + (ch - 6) * 0x80` (`R0..W2`).
- `ch = 12..16`: unpopulated (`0x00000000` — every accessor guards `cbz` on `core_base`/`chan_base`).
- `ch = 17..22`: `0xf3020000` (`R0..W2`); `ch = 23` (`0x17`): `0xf3041000` (`+0x200`, PRC).

The 20-function accessor bank `0x639af9dc..0x639afe4a` defines every register field observed on the physical `ILCE-6400` in [E2291](2291-avcam-live-msc-vs-liveview-mmio-diff-and-pointers.md):
- **Core IRQ status/clear & mask:** `+0x000` 4-bit nibble `sub_idx * 4` (`0x639afb20` read, `0x639afb4c` write), `+0x008` 4-bit nibble RMW (`0x639afad8`).
- **Channel control `+0x00` (`en`):** `0x639af9dc` packs `cfg[0]` into bits `2:1`, `cfg[1..3]` into bits `3..5`, and on `cfg[5] == 3` packs `cfg[4]` into bits `19:16` with bit 11 (`0x800`) set and writes `0xff000000` (`moveq.w r2, #-0x1000000`) to `+0x20`. Replaying `0x639af9dc` on `ch=4` (`b4=0`) and `ch=10` (`b4=1`) reproduces the exact live MSC hardware words `0xf3002400 = 0x00000802`, `0xf3102400 = 0x00010802`, and `+0x420 = 0xff000000`! `0x639afc24` sets bit 0 (`en`), `0x639afcb0` clears bit 0, and `0x639afc84` reads bit 0 (matching `0xf3102200: 0x2 -> 0x3` in Live View).
- **Channel status `+0x04` (`run`):** `0x639afcec` shifts bit 31 (`lsrs r0, r0, #0x1f` -> `0x80000000`, matching `+0x404/+0x484/+0x284 = 0x80000000` in Live View), `0x639afc54` sets bit 30 (`0x40000000`), and `0x639afd0c`/`0x639afd30` read/clear bit 0.
- **Channel config/address/descriptors:** `+0x08` bits `4:0` (`0x639afd80`), bits `19:16` (`0x639afda4`), bit 31 (`0x639afdc8`); `+0x0c` (`0x639afa3c`); `+0x10` `cuAdrs` (`0x639afd60`); `+0x14[3:0]` (`0x639afe24`); `+0x1c` bit 14 (`0x4000`, `0x639afdf8`); `+0x20/+0x24` base/size (`0x639afaa4`); `+0x28..+0x44` four `{addr, u16 stride/loop}` pairs (`0x639afb84`); `+0x50..+0x5c` (`0x639afbd0`). Every write flushes by reading back the MMIO register and storing into `*0x645aa858` (`0x643681a4`).

## 2. Original-Code `[TRK]` Logger (`0x63763eb4`) Ring-Full Method

In `0x63763eb4`, after stock `snprintf` (`0x63abea24`) formats the message onto `[sp]`, `0x63763edc..0x63763f16` loads `[0x6445e1b1 + 1]` (`0` in packaged `.bss` -> `r3 = 1`) and tests ring-cursor word `0x641dd020` (`level == 1`) or `0x641dd018` (`level != 1`) against `0x200` (`cmp.w r1, #0x200; bhi #0x63763f22`). Setting constructed state `[0x641dd018] = 0x200` executes the entire formatting path of `0x63763eb4` and returns cleanly via `bx lr` at `0x63763f2a` with **zero synthesized callee returns**.

## 3. Verification & Receipts

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2c_aif_pqd_and_trk_contracts -v
```

```text
test_constructed_aif_mode3_and_ydet_window_contract (tests.test_avcam_s2c_aif_pqd_and_trk_contracts.TestAvcamS2cAifPqdAndTrkContracts.test_constructed_aif_mode3_and_ydet_window_contract) ... ok
test_real_avcam_aif_pqd_pages_and_9_s2c_functions (tests.test_avcam_s2c_aif_pqd_and_trk_contracts.TestAvcamS2cAifPqdAndTrkContracts.test_real_avcam_aif_pqd_pages_and_9_s2c_functions) ... ok
----------------------------------------------------------------------
Ran 2 tests in 0.574s

OK
```

## 4. Assumptions & Boundaries Not Established

- **Assumptions:** GOT slots `0x645ab0bc` (`0x63e2374c`) and `0x645aa858` (`0x643681a4`) retain their packaged values; constructed state sets `[0x641dd018] = 0x200` (`[TRK]` ring full) and `[0x64386fa4] = 1` (`0x63d5ad58` suppression).
- **Not established:** Downstream bodies of tail-called targets `0x63c235da`, `0x63763f6c`, `0x639c0010`, and `0x6386c70c`; physical bus arbitration behind the `0xff000000` mode-3 sentinel; and unreferenced `.data` register-table entries at `0x63e41570..0x63e42ff4` / `0x64572ff4..0x6457312c`.
