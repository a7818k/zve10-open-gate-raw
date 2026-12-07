# E8105 — DFE output path O1A: `0x6377dc08` 17-code DFE top ISR, VIC (`0xfc01f000`), DfeTop status (`0xfc0a0000`), and SRAM (`0xfc040000`/`0xfc060000`) (ILCE-6400 2.00)

- **Date:** 2026-12-01
- **Status:** Verified (offline original-code Unicorn Cortex-A9 execution on `av-cam.bin`, `stub_hits == []` for `0x6377dc08` codes `0..15`, `0x6377d9f0` codes `0..15`, `0x6377daae`, `0x63788cf0`, `0x639ad62c`, `0x639ad64c`, `0x6378236c`, `0x63cd84b2`, `0x6378059c`, and `0x6378621c`; `0x6377dc08` code `16`, `0x63782130`, `0x63780ed4`, and `0x63780910` stopped at logger `0x6393ff0c`, import stubs `0x635dcfa4`/`0x635dd340`, or `blx r3`)
- **Domain / Shard:** `O1A` ([`docs/dfeout-map/shards/O1A_dfetop_irq_status.json`](../dfeout-map/shards/O1A_dfetop_irq_status.json))
- **Related:** `E0757:dfe`, `E4003`, `E4004`, `E4006`, `E4007`, `E4011`, `E8100`, `E8102`

## 1. Inputs and Provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 v2.00 ORIL image, base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| E8105 replay suite | [`tests/test_dfeout_o1a_dfetop_replay.py`](../../tests/test_dfeout_o1a_dfetop_replay.py) | tracked | Unicorn `UC_CPU_ARM_CORTEX_A9` (`UC_MODE_THUMB`) |

Exact commands run:

```bash
python -m unittest tests.test_dfeout_o1a_dfetop_replay -v
python -m tools.research.knowledge_map build
python -m tools.research.knowledge_map check
python -m tools.research.dfeout_dashboard --check --out docs/dfeout-map
python -m tools.research.dfeout_dashboard --out docs/dfeout-map
python -m tools.research.render_dfeout_status --write
python -m unittest tests.test_dfeout_phase0 -q
python -m tools.research.ci_check --summary
```

- `tests.test_dfeout_o1a_dfetop_replay` passed (`5/5` tests in `0.219s`), executing original `av-cam.bin` instructions at `0x635c6000`.

## 2. 17-Code DFE Top ISR (`0x6377dc08`) & VIC Registration (`0x6377d9f0`/`0x6377daae`) -> `SPEC_READY`

- ISR table entry at `0x64504710` binds `0x6377dc09` (Thumb `0x6377dc08`, 498 B) to GIC IRQ `0x85` (133).
- On entry, `0x6377dc08` executes `dmb sy`, reads `0xFC01FF00` via `0x63cd790c` -> `0x63cd766a(0xFC000000)`, dispatches `0..15` via `tbb [pc, r0]` at `0x6377dc18` (table `0x6377dc1c..0x6377dc2b`), and branches `> 15` (`r0 >= 16`) to `0x6377dd64` (`0x6393ff0c(0x63ef2287, 0)`).
- After each `0..15` branch clears/reads its source status, it loads `r3 = [0x641e3658 + 4*code]`, calls `blx r3` if non-zero, and acknowledges the VIC by writing `0xFC01FF00 = 1` via `0x63cd7902` -> `0x63cd7676(0xFC000000, 1)`.
- `0x6377d9f0(code, cb)` writes `0x641e3658[code] = cb` and enables the matching VIC slot (`0xFC01F110..0xFC01F17C`) + `0xFC01F010` enable bit (`0x63cd7682..0x63cd77ac`); `0x6377daae(code)` clears the slot (`0`) and writes `0xFC01F014` (W1C disable). All 19 `0xFC01F000` registers in `O1A_dfetop_irq_status.json` were verified in `stub_hits == []` Unicorn replays.

| Code | `tbb` Target | VIC Bit (`0xFC01F010`) | VIC Slot Reg | Status / Clear Registers in ISR & Callback | `r0` to Callback | `0x641e3658` Offset | Registered Caller -> Callback |
| ---: | --- | --- | --- | --- | --- | --- | --- |
| `0` | `0x6377dc2c` | `0x00040000` | `0xFC01F148` | None in ISR | `0` | `+0x00` | `0x6378b310` -> `0x6378b245`/`0x6378b229` |
| `1` | `0x6377dc34` | `0x00080000` | `0xFC01F14C` | None in ISR | `0` | `+0x04` | `0x6378b310` -> `0x6378b20d` |
| `2` | `0x6377dc3c` | `0x00200000` | `0xFC01F154` | `0xFC098904` (AIF-1): read via `0x63780d3c`, write `r4 & ~0x3e0000` via `0x63780d54` | `r4` | `+0x08` | None via direct `bl` |
| `3` | `0x6377dc4e` | `0x00400000` | `0xFC01F158` | `0xFC02BC04` (AIF-2): read via `0x63780d48`, write `r4 & ~0x3e0000` via `0x63780dc8` | `r4` | `+0x0c` | `0x639ad3dc` -> `0x639ad569` |
| `4` | `0x6377dc68` | `0x00000010` | `0xFC01F110` | `0xFC01D014`: read via `0x637804d4(0)`, write `r4 & ~0x70000` via `0x637804bc` | `r4 & 0x70000` | `+0x10` | `0x637803d4` -> `0x63cd70ab` |
| `5` | `0x6377dc82` | `0x00000020` | `0xFC01F114` | `0xFC01D024`: read via `0x637804d4(1)`, write `r4 & ~0x70000` via `0x637804bc` | `r4 & 0x70000` | `+0x14` | `0x637803d4` -> `0x63cd70a3` |
| `6` | `0x6377dc9c` | `0x00000040` | `0xFC01F118` | `0xFC01D034`: read via `0x637804d4(2)`, write `r4 & ~0x70000` via `0x637804bc` | `r4 & 0x70000` | `+0x18` | `0x637803d4` -> `0x63cd709b` |
| `7` | `0x6377dcb6` | `0x00000080` | `0xFC01F11C` | `0xFC01D044`: read via `0x637804d4(3)`, write `r4 & ~0x70000` via `0x637804bc` | `r4 & 0x70000` | `+0x1c` | `0x637803d4` -> `0x63cd7093` |
| `8` | `0x6377dcd0` | `0x00004000` | `0xFC01F138` | `0xFC01D054`: read via `0x637804d4(4)`, write `r4 & ~0x70000` via `0x637804bc` | `r4 & 0x70000` | `+0x20` | `0x637803d4` -> `0x63cd708b` |
| `9` | `0x6377dcf2` | `0x04000000` | `0xFC01F168` | `0xFC01F018` read (`0x63cd78fa`), `0xFC01F01C = 0x04000000` W1C (`0x63cd78f6`) | `r4 & 0x04000000` | `+0x24` | `0x639ad3dc` -> `0x639ad54d` |
| `10` | `0x6377dd10` | `0x00800000` | `0xFC01F15C` | Callback `0x637825a4` calls `0x6378236c` (reads/W1C-clears `0xFC0A002C` & `0xFC0A0014`) | `0` | `+0x28` | `0x637828ec` -> `0x637825a5` |
| `11` | `0x6377dd18` | `0x01000000` | `0xFC01F160` | Callback `0x63782498` calls `0x63cd84b2` (reads/W1C-clears `0xFC0A0020`) | `0` | `+0x2c` | `0x637828ec` -> `0x63782499` |
| `12` | `0x6377dd20` | `0x02000000` | `0xFC01F164` | None in ISR | `0` | `+0x30` | None via direct `bl` |
| `13` | `0x6377dd2c` | `0x00010000` | `0xFC01F140` | `0xFC080104` (SyncSeq bank 0): read & W1C write-back via `0x63cda826` | `r0` | `+0x34` | None via direct `bl` |
| `14` | `0x6377dd38` | `0x00020000` | `0xFC01F144` | `0xFC080110` (SyncSeq bank 1): read & W1C write-back via `0x63cda83a` | `r0` | `+0x38` | `0x639ad3dc` -> `0x639ad531` |
| `15` | `0x6377dd46` | `0x80000000` | `0xFC01F17C` | `0xFC01F018` read (`0x63cd78fa`), `0xFC01F01C = 0x80000000` W1C (`0x63cd78f6`) | `r4 & 0x80000000` | `+0x3c` | `0x63784790` -> `0x63784691` |
| `>15` | `0x6377dd64` | N/A | N/A | Calls logger `0x6393ff0c` with `r0 = 0x63ef2287`, `r1 = 0` (replay stops at `0x6393ff0c`; static path then writes `0xFC01FF00 = 1`) | N/A | N/A | Default branch |

## 3. Verified `O1A` Pages, Functions, and Registers

- **`SPEC_READY` (`stub_hits == []`):**
  - Pages `0xfc01f000` (all 19 VIC registers + `0xFC01FF00`), `0xfc040000` & `0xfc060000` (`0x63788cf0` copies filtered 32-bit words to `0xFC040100`/`0xFC060200` and outputs `0xFF040100`/`0xFF060200`), and `0xfc0a0000` (`0x6378236c` reads/W1C-clears `0xFC0A0014` and `0xFC0A002C`; `0x63cd84b2` reads/W1C-clears `0xFC0A0020`).
  - Functions `0x63788cf0` (140 B, SRAM bank 0/1 filter copy), `0x639ad62c` (32 B, `0xFC030000` ctor), and `0x639ad64c` (24 B, `0xFC030000` ctor).
  - Leaf `bof` bit-0 readers `0x6378059c` (`0xFC0A112C` bit 0) and `0x6378621c` (`0xFC0AD64C` bit 0).
- **`DECOMPILED` (stopped at import stubs / logger / indirect call):**
  - `0x63782130` (414 B): pre-lock helpers write `0xFC021000..0xFC021014` (`0x111`) with `stub_hits == []`, then stop at `0x635dcfa4` (`r0 = 0x29`, `liro.ko` lock); invalid mode (`r0 = 0`) stops at logger `0x6393ff0c` (`r0 = 0x63ef2ef3`).
  - `0x63780ed4` (2828 B, DfeTop crossbar `0xFC0A0150..0xFC0A018C`): stops at import stub `0x635dd340`.
  - `0x63780910` (388 B, VIC dumper; literal pool references non-shard string `0x63ef2d1d`): replay stops earlier at `vtable[6]` `blx r3` (`0x6378093e`).
  - Page `0xfc030000` (`0x639ad62c`/`0x639ad64c` store base without dereferencing `0xfc030000`), `0xfc0a0000`/`0xfc0a0004`/`0xfc0a0018`/`0xfc0a0024`/`0xfc0a0030` + `0x63780ed4` crossbar (`0xfc0a0150..0xfc0a018c`), contract `formatter-bof-semantics`, and `O1A` shard string `0x63ef2287` (`0x63ef2ef3` is observed as a logger argument in `0x63782130(0)` and `0x63ef2d1d` in `0x63780910`'s literal pool, but neither is tracked in `O1A_dfetop_irq_status.json`).

## 4. Assumptions and Open Items

- **Assumptions / fixtures:** MMIO pages are backed by zero-initialized Unicorn RAM; `0x641e3658` is zeroed for `0x6377dc08` codes `0..15`; `0xFC098904`/`0xFC02BC04` are seeded with `0x1` (without bits `17..21`, which dispatch into `.bss` `0x6452c368` `Aif` pointers); `0xFC021050/54/58` are seeded with `1` for `0x63782130`.
- **Open in `O1A`:** `dfe-mailbox-protocol` (`0xfc0300f4..fc` command/ack words) remains `UNMAPPED`; end-to-end `formatter-bof-semantics` latch/clear order in stock preview (`O2E`) remains open (`DECOMPILED` here); remaining `156` `O1A` DFE-path strings remain `UNMAPPED`.
