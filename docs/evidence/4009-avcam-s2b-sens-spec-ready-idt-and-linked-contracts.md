# E4009 — `av-cam.bin` `S2B` `SENS -> SPEC_READY` (`514 / 514` insns), `IDT -> DECOMPILED`, `NSX_OPD` (`10 / 10`), and 64 Function Contracts

- **Date:** 2026-11-30
- **Status:** `verified` (offline bounded original-code execution across 6 linked Sony firmware binaries + `DmmConfig.bin` + `CX62600_UC2.bin`)
- **Author / Slot:** Slot 2 (`S2B_sensor_readout.json`)

## 1. Inputs & Identities

| Artifact | Size (B) | SHA-256 |
| --- | ---: | --- |
| `av-cam.bin` (`0700_part_image/dev/nflasha3_unpacked/av-cam.bin`, ORIL base `0x635c6000`) | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `dmm.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko`) | `84,896` | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| `DmmConfig.bin` (`0800_appli/setting/DmmConfig.bin`) | `77,108` | `3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd` |
| `utimer.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko`) | `20,156` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `osal_uipc.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko`) | `24,992` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko`) | `161,808` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` (`0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko`) | `46,356` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `CX62600_UC2.bin` (`0800_appli/preset/CX62600_UC2.bin`) | `131,072` | `30e8a5e09fe70140ed85c510a5e9a374129b4d0f561a3b7be3e32c5f9b4d2e99` |

## 2. Method & Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2_s2b_sens_idt_and_linked_contracts -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 3. Technical Findings

### 3.1 `SENS` (`34` Strings): `DECOMPILED -> SPEC_READY` (`514 / 514` Instructions)

`E4007` left `SENS` (`[MC][SENS]` `resource_senser.cpp` service-packet handler) at `DECOMPILED` because its 3-slot DMM hardware-log buffer allocator (`0x639defc8`) had no booted `dmm.ko` unit table and secondary `GET_HW_LOG` (`0x639df204`) `enc`/`dec` UIPC roundtrips were unexercised.

In the 6-binary DMM-linked VM (`stub_hits == []`):
1. Constructing `sens_obj` via `0x63d61de4` and calling `0x639defc8` allocates all 3 real DMM unit `0x3a1` (`929`) hardware-log buffers (`hdl = 0x0403, 0x0404, 0x0405`, `size = 0x80000 = 512 KiB` each at `PA = 0x16c8c480, 0x16d0c480, 0x16d8c480`), while a 4th allocation hits genuine `dmm.ko` unit-exhaustion error logging (`0x639defec..0x639deffe`); `0x639df018` executes all 3 deallocator paths (valid free, zero-handle error, invalid-handle `0xffff` error).
2. `0x639df414` (`145 / 145` insns), `0x639df0d8` (`EXEC_ECHO_BACK`, `100 / 100` insns), `0x639df204` (`GET_HW_LOG`, `179 / 179` insns), `0x639def54` (`19 / 19` insns), and `0x639def98` (`14 / 14` insns) execute **514 / 514 (100.00%)** decoded instructions across `< 0x140` vs `>= 0x140` UIPC packet sizes, `CommandCode` `0x10` / `0x20` / invalid `0x99`, `GET_HW_LOG` mode `0x10` / `0x00` / `0x01` (`slot > 6` zero-PA, `[pkt+0x1e] == 0` skip, and `[pkt+0x1e] == 1` stage-1 and stage-2 UIPC roundtrips on `0x006800f3` / `0x006800f5` / `0x0068030c` with `status_word = 0` vs `!= 0` and genuine `osal_uipc.ko` `vpool` exhaustion), promoting `SENS` to `SPEC_READY` (`4 / 6` `S2B` tags now `SPEC_READY`).

### 3.2 `IDT` (`LOCATED -> DECOMPILED`) & `NSX_OPD` (`10 / 10` Functions Replayed)

- **`IDT` (`391` strings, `LOCATED -> DECOMPILED`):** Combining Phase-0 literal references (`218` strings across `115` functions) with 16-bit and 32-bit Thumb PIC `ldr [pc, #imm] + add Rd, pc` resolution resolves **`385 / 391` (`98.5%`)** `[IDT]` diagnostic strings across `0x63769610..0x637696e6` and the `IDT` sensor/AF/OPD/Astra parameter-validation subsystem `0x63b261d4..0x63b417dc`. Fifty-four shard-`2B` `[IDT]` functions (`11` `SPEC_READY` + `43` `DECOMPILED` below, plus `0x63b26394`/`0x63b267a0` in `E4006`) execute cleanly in `LinkedHarnessV2` with `stub_hits == []`.
- **`NSX_OPD` (`59` strings, `DECOMPILED` strengthened to `10 / 10` functions):** Replays the final two `NSX_OPD` functions (`0x63767774` and pre-prologue entry `0x6376873c` of `0x63768740`) end-to-end in the 4-binary linked VM with `stub_hits == []`, completing execution of all `10 / 10` `NSX_OPD` functions; kept at `DECOMPILED` because secondary OPD mismatch-logging sub-branches inside `0x63767774` / `0x63768740` remain unexercised.

### 3.3 `S2B` Function Contracts (`+16 SPEC_READY`, `+48 DECOMPILED`)

- **16 new `SPEC_READY` `S2B` functions (`spec_ready: 48 -> 64`):**
  - `2` upgrade `DECOMPILED -> SPEC_READY` (`0x637688ac`, `0x63775c10`) and `14` upgrade `UNMAPPED -> SPEC_READY` (`0x63775d5a`, `0x637858bc`, `0x637883c8`, `0x63b29644`, `0x63b3756c`, `0x63b39898`, `0x63b39a34`, `0x63b39ac6`, `0x63b39b18`, `0x63b3b764`, `0x63b3cae0`, `0x63b3efe4`, `0x63b3f7b8`, `0x63b3f850`) with 100% local instruction + branch coverage in `LinkedHarnessV2` (`stub_hits == []`).
- **48 new `DECOMPILED` `S2B` functions (`decompiled: 23 -> 69`):**
  - `48` disjoint `UNMAPPED` `S2B` functions (`0x63769612`, `0x637842f8`, `0x63784438`, `0x63788260`, `0x63797c7e`, and `43` `[IDT]` routines `0x63b261d4..0x63b417dc`) decoded and cleanly replayed in `LinkedHarnessV2` (`stub_hits == []`).
- **Updated `S2B` function counters:** `total = 167`, `unmapped: 95 -> 33`, `located: 1 -> 1`, `decompiled: 23 -> 69` (`23 - 2 + 48`), `spec_ready: 48 -> 64` (`48 + 16`); `33 + 1 + 69 + 64 == 167` (`167 / 167` unique effective entry addresses).

## 4. Assumptions, Boundaries & What Is Not Established

- Downstream receiver processing on UIPC queues `0x006800f3` and `0x006800f5` (the hardware-log producer side of `GET_HW_LOG`) is represented by enqueued UIPC reply packets on `0x0068030c`.
- Six of the `391` `[IDT]` strings remain unreferenced by static literal/PIC scans, and `33` `S2B` functions remain `UNMAPPED`.
