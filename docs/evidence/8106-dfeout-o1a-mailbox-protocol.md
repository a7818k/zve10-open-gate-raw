# E8106 — DFE output path O1A: `dfe-mailbox-protocol` (`0xFC0300EC..0xFC0300FC` + `0xFC01E018` doorbell) (ILCE-6400 2.00)

- **Date:** 2026-12-01
- **Status:** Verified (offline original-code Unicorn Cortex-A9 execution on `av-cam.bin`, `stub_hits == []` across all replayed paths: `0x63d48ebc`, `0x63d48dba`, `0x63d4c0ae`, `0x63d4c162`, `0x63d4c1ba`, `0x63d4c1de`, `0x63d4c258`, `0x63d4c2de`, `0x63d4c360`, `0x63d4c39a`, and `0x63d4c3b2`)
- **Domain / Shard:** `O1A` ([`docs/dfeout-map/shards/O1A_dfetop_irq_status.json`](../dfeout-map/shards/O1A_dfetop_irq_status.json))
- **Related:** `E0757:dfe`, `E4006`, `E4007`, `E8105`

## 1. Inputs and Provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 v2.00 ORIL image, base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| E8106 replay suite | [`tests/test_dfeout_o1a_mailbox_replay.py`](../../tests/test_dfeout_o1a_mailbox_replay.py) | tracked | Unicorn `UC_CPU_ARM_CORTEX_A9` (`UC_MODE_THUMB`) |

Exact verification commands:

```bash
python -m unittest tests.test_dfeout_o1a_mailbox_replay -v
python -m tools.research.knowledge_map build
python -m tools.research.knowledge_map check
python -m tools.research.render_research_status --write
python -m tools.research.dfeout_dashboard --check --out docs/dfeout-map
python -m tools.research.dfeout_dashboard --out docs/dfeout-map
python -m tools.research.render_dfeout_status --write
python -m tools.research.render_dfeout_status --check
python -m unittest tests.test_dfeout_phase0 -q
python -m tools.research.ci_check --summary
```

## 2. DFE ARM Mailbox Register Map (`0xFC0300EC..0xFC0300FC`) & Doorbell (`0xFC01E018`)

- **Descriptor setup (`0x63d48ebc`) and base binding (`0x63d48dba`):** `0x63d48ebc(desc)` initializes the descriptor (`0x50` bytes), calling `0x639ad62c(desc + 0x4)` (`[desc+0x10] = [desc+0x18] = 0xFC030000`) and `0x639ad64c(desc + 0x1c)` (`[desc+0x28] = 0xFC030000`), and clearing `[desc+0x0]` and `[desc+0x34..0x4c]`. `0x63d48dba(sub)` copies `[sub+0xc]` into `[sub+0x0]` and clears byte `0` of `[sub+0x4]`; calling it on `desc + 0x4` and `desc + 0x1c` binds both `[desc+0x4] = 0xFC030000` (write base) and `[desc+0x1c] = 0xFC030000` (read base).
- **MMIO registers verified under `stub_hits == []`:**

| Address | Access | Leaf Helper | Role in `dfe-mailbox-protocol` |
| --- | --- | --- | --- |
| `0xFC0300EC` | `R` | `0x63d4c780` (`0x63d4cab4`) | Inbound mailbox word read by `0x63d4c3b2(desc)` and dispatched to `[desc+0x48]([desc+0x3c], val)` |
| `0xFC0300F0` | `R` | `0x63d4c786` (`0x63d4cac2`) | Inbound mailbox word read by `0x63d4c39a(desc)` and dispatched to `[desc+0x44]([desc+0x38], val)` |
| `0xFC0300F4` | `R` + `W(0)` | `0x63d4c76c` (`0x63d4caa6`) | Read-and-clear-to-zero status/error latch read-cleared in `0x63d4c0ae`, `0x63d4c162` timeout, `0x63d4c1de`, `0x63d4c258`, and `0x63d4c2de` |
| `0xFC0300F8` | `R` | `0x63d4c77a` (`0x63d4ca86`) | Status/ack word: bits `4..5` (`0x30`) busy/error mask (must be `0`), bits `15:8` ack byte (`0x00`, `0xFE`, `0xFF`), bits `31:24` sequence/tag byte (`[desc+0x4c]`) |
| `0xFC0300FC` | `R`/`W` | `0x63d4c766` / `0x63d4c78c` / `0x63d4c792` / `0x63d4c7a0` / `0x63d4c7ae` (`0x63d4ca38` bit 0) | Control word: bit `0` enable (cleared by `0x63d4c1de` via `0x63d4ca38(desc + 4, 0)`), bit `4` mode (`0`/`1`), bit `12` (`!arg3`), bit `16` doorbell trigger (`0x63d4c1ba`), bit `20` (`1` in `0x63d4c258`, `0` in `0x63d4c2de`), bit `24` (`arg2`), bit `28` (`0` in `0x63d4c258`, `1` in `0x63d4c2de`) |
| `0xFC01E018` | `W(0x08000000)` | `0x639ad594` -> `0x63d4c452` | Host-to-DFE ARM doorbell pulse (`[0xFC01E000 + 0x18] = 0x08000000`) fired by `0x63d4c1ba`, `0x63d4c258`, and `0x63d4c2de` |

## 3. Replayed Protocol Sequences (`stub_hits == []`)

- **`0x63d4c0ae(desc, mode, flag, bit12_inv, out_f4, out_f8)`:** Reads `0xFC0300FC`, `0xFC0300F8`, and read-clears `0xFC0300F4` to `0`, stores `*out_f4`/`*out_f8`, checks `0xFC0300F8` ready bit (`0x10` for `mode == 0`, `0x20` for `mode == 1`), updates `[desc+0x4c] = (f8 >> 24) & 0xff`, and writes `0xFC0300FC` with `bit0=1`, `bit4=mode`, `bit12=!bit12_inv`, `bit24=flag`, and bits `16,20` cleared (`0x01001011` in replay, returning `0`).
- **`0x63d4c162(desc, expected_ack, out_f4, out_f8)`:** Polls `0xFC0300F8` up to `0x3e8` (`1000`) iterations until `(f8 & 0x30) == 0` and `((f8 >> 8) & 0xff) == expected_ack` (returns `1`). On timeout (`0x3e8` iterations), reads `0xFC0300F8`, read-clears `0xFC0300F4`, writes `*out_f4`/`*out_f8`, and returns `0`.
- **`0x63d4c1ba(desc, out_f4, out_f8)`:** Sets `0xFC0300FC` bit `16 = 1`, pulses `0xFC01E018 = 0x08000000`, and tail-calls `0x63d4c162(desc, 0x00, out_f4, out_f8)`.
- **`0x63d4c1de(desc, mode, out_f4, out_f8)`:** Reads `0xFC0300FC` (`0x63d4ca96`), reads `0xFC0300F8` (`0x63d4ca86`), read-clears `0xFC0300F4` (`0x63d4caa6`), and stores `*out_f4`/`*out_f8`. For `mode == 0`/`1` with the corresponding `0xFC0300F8` bit (`0x10`/`0x20`) clear: if `(f8 & 0x30) == 0` and `((fc >> 4) & 1) == mode`, clears `0xFC0300FC` bit `0` via `0x63d4ca38(desc + 4, 0)` and returns `1`; otherwise falls back to `0x63d4c1ba(desc, out_f4, out_f8)` and returns `0`.
- **`0x63d4c258(desc, out_f4, out_f8)`:** Reads `0xFC0300FC`/`0xFC0300F8`, read-clears `0xFC0300F4`, clears `0xFC0300FC` bits `0,16,20` and sets bit `20 = 1`, clears bit `28 = 0`, pulses `0xFC01E018 = 0x08000000`, and polls `0xFC0300F8` for ack byte `0xFE`.
- **`0x63d4c2de(desc, out_f4, out_f8)`:** Reads `0xFC0300FC`/`0xFC0300F8`, read-clears `0xFC0300F4`, clears `0xFC0300FC` bits `0,16,20`, sets bit `28 = 1`, pulses `0xFC01E018 = 0x08000000`, and polls `0xFC0300F8` for ack byte `0xFF`.
- **`0x63d4c360` / `0x63d4c39a` / `0x63d4c3b2`:** Read `0xFC0300F8` (mapping `0x10 -> 0`, `0x20 -> 1`, else `0x80` for `[desc+0x40]`), `0xFC0300F0` (for `[desc+0x44]`), and `0xFC0300EC` (for `[desc+0x48]`).

## 4. Shard State Transitions (`O1A_dfetop_irq_status.json`)

- **Promoted to `SPEC_READY`:**
  - Contract `dfe-mailbox-protocol`: `UNMAPPED -> SPEC_READY` (`evidence: ["E8106"]`).
  - Page `0xfc030000`: `DECOMPILED -> SPEC_READY` (`evidence: ["E8105", "E8106"]`).
- **Unchanged:** `formatter-bof-semantics` remains `DECOMPILED`, and all `156` `O1A` shard strings remain `UNMAPPED`.
