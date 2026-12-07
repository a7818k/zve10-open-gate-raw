# E8103 — DFE output path O2C: `Camera::DFECore::Aif` constructor, channel dispatchers, and `Aif-1..4` MMIO pages (ILCE-6400 2.00)

- **Date:** 2026-12-01
- **Status:** Verified (offline original-code Unicorn Cortex-A9 execution on `av-cam.bin` + `osal_uipc.ko` + `liro.ko`, `stub_hits == []`, 100% instruction coverage)
- **Domain / Shard:** `O2C` ([`docs/dfeout-map/shards/O2C_rdcw0_aif_dma.json`](../dfeout-map/shards/O2C_rdcw0_aif_dma.json))
- **Related:** `E0757:dfe`, `E4003`, `E4006`

## 1. Inputs and Provenance

| Artifact | Path (git-ignored) | Size | SHA-256 |
| --- | --- | ---: | --- |
| `av-cam.bin` (ILCE-6400 v2.00 ORIL image, base `0x635c6000`) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `16,674,456` B | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `osal_uipc.ko` | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `38,940` B | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `65,276` B | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| E4003 replay suite | [`tests/test_avcam_s2_s2b_dfe_mmio_and_ctors.py`](../../tests/test_avcam_s2_s2b_dfe_mmio_and_ctors.py) | tracked | Unicorn `UC_CPU_ARM_CORTEX_A9` (Thumb-2) |
| E4006 replay suite | [`tests/test_avcam_s2_s2b_liro_linked_mmio_and_tags.py`](../../tests/test_avcam_s2_s2b_liro_linked_mmio_and_tags.py) | tracked | Unicorn `UC_CPU_ARM_CORTEX_A9` (Thumb-2, 4-binary linked) |

Exact commands run:

```bash
sha256sum firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
for addr in 0x637801cc 0x63780bd8 0x63780cd4 0x63780d54 0x63780dc8 0xfc02b000 0xfc098000 0xfc0a9000 0xfc0ac000; do
  python3 -m tools.research.knowledge_map query "$addr"
done
python3 -m unittest tests.test_avcam_s2_s2b_dfe_mmio_and_ctors tests.test_avcam_s2_s2b_liro_linked_mmio_and_tags -v
python3 -m tools.research.dfeout_dashboard --check --out docs/dfeout-map
```

- `tests.test_avcam_s2_s2b_dfe_mmio_and_ctors` passed (`5/5` tests in `0.241s`), proving `0x637801cc`, `0xfc0a9000`, and `0xfc0ac000` with zero synthesized callee returns.
- `tests.test_avcam_s2_s2b_liro_linked_mmio_and_tags` ran its 2 synthetic tests (`OK`) and skipped `OriginalFirmwareS2bLiroLinkedTests` because `CX62600_UC2.bin` (required by `s1b_harness` for `backup.ko`) is not staged on this host.
- Because `0x63780bd8`, `0x63780cd4`, `0x63780d54`, and `0x63780dc8` only depend on `av-cam.bin`, `osal_uipc.ko`, and `liro.ko` (not `backup.ko`), we also ran a direct 3-binary Unicorn replay of those 4 functions (plus `0x637801cc` types `1..4` and leaf accessors `0x63780d24`, `0x63780d30`, `0x63780d3c`) on this host, confirming `stub_hits == []` and `0` missing instructions across all four spans.

## 2. Verified `O2C` Pages (`4` Pages -> `SPEC_READY`)

All four `Aif` MMIO pages share the `Camera::DFECore::Aif` (`0x637801cc`, vtable `0x644fac30`) per-instance base at `[this + 4]` and channel register layout:

| Page | Block | `Aif` type | Verified Register Offsets & Behaviour (Unicorn MMIO trace) |
| --- | --- | ---: | --- |
| `0xfc098000` | `Aif-1` | `1` | Base `[this+4] = 0xFC098000`. Vtable `[0..8]` + `0x63780bd8` (`0xFC098908` bit 17 RMW, `0xFC098008` bit 0 RMW), `0x63780d3c` (`0xFC098904` read), `0x63780d54` (`0xFC098904` write + channel ack `0xFC098000`). |
| `0xfc02b000` | `Aif-2` | `2` | Base `[this+4] = 0xFC02B000`. Vtable `[0..8]` + `0x63780d24` (`0xFC02BC08` write), `0x63780d30` (`0xFC02BC08` read), `0x63780dc8` (`0xFC02BC04` write + channel ack `0xFC02B000`). |
| `0xfc0a9000` | `Aif type 3 + DFE AIF RdcW0` | `3` | Base `[this+4] = 0xFC0A9000`. Replayed across `0x637801cc` + all 9 non-deleting vtable `[0..8]` methods (`E4003`). |
| `0xfc0ac000` | `Aif type 4` | `4` | Base `[this+4] = 0xFC0AC000`. Replayed across `0x637801cc` + all 9 non-deleting vtable `[0..8]` methods (`E4003`). |

Common `Camera::DFECore::Aif` (`0x644fac30`) MMIO register offsets observed in Unicorn for `base in {0xFC098000, 0xFC02B000, 0xFC0A9000, 0xFC0AC000}`:
- `+0x000`: written `0x4` then `0x2` by `vtable[0] 0x63cd6b94`; written `1 << (4*ch)` (`0x1, 0x10, 0x100, 0x1000, 0x10000`) by `0x63cd6dd4`.
- `+0x004`: read twice by `vtable[7] 0x6378013c` (register dumper -> `0x6393f794`).
- `+0x008`: RMW bit `0` (`0x1`) by `0x63780bd8 -> 0x63cd6daa`.
- `+0x200 + 0x80*ch`:
  - `+0x00`: read/write (`vtable[5] 0x63cd6bfd`, `vtable[1] 0x63cd6da2`, `vtable[7] 0x6378013c`).
  - `+0x04`: read/write (`vtable[2] 0x637800bc`, `vtable[6] 0x63cd6ca6`, `vtable[1] 0x63cd6da2` writing `0x40000000`, `vtable[7] 0x6378013c`).
  - `+0x08`, `+0x10`, `+0x20`: read (`vtable[1] 0x63cd6da2`, `vtable[7] 0x6378013c`).

## 3. Verified `O2C` Functions (`5` Functions -> `SPEC_READY`)

1. **`0x637801cc` (`104` B, `0x637801cc..0x63780234`) — `Camera::DFECore::Aif::Aif(this, type, ch)`:**
   - Calls base init `0x637800a0`, stores vtable `0x644fac30` at `[this+0x00]`, dispatches `type <= 4` via `tbb [pc, r6]` to `0x63cd6b68(this+4, base)` (`0 -> 0`, `1 -> 0xFC098000`, `2 -> 0xFC02B000`, `3 -> 0xFC0A9000`, `4 -> 0xFC0AC000`, `>4` skipped), and zeroes `u8[this+9]` and `u32[this+0xc]`.
   - Replayed in `test_avcam_s2_s2b_dfe_mmio_and_ctors.py` (`inst = 0, 1, 2, 5, 3, 4`) with 100% instruction coverage and zero stubbed calls.

2. **`0x63780bd8` (`56` B span `0x63780bd8..0x63780c10`) — `Aif-1` channel wrapper:**
   - Code `0x63780bd8..0x63780bf2` (`26` B) calls `0x63cd7b1a(0xFC098900, 1)` (RMW bit 17 `0x20000` at `0xFC098908`) and tail-calls `0x63cd6daa([this+0x10], arg1)` (RMW bit 0 `0x1` at `0xFC098008`). Literal pool `0x63780bf4` (`0xFC098900`) and adjacent tiny vtable setter `0x63780bf8..0x63780c04` follow.
   - Replayed in Unicorn (`arg1 = 1, 0`) with 100% instruction coverage (`0x63780bd8..0x63780bf2`) and `stub_hits == []`.

3. **`0x63780cd4` (`128` B span `0x63780cd4..0x63780d54`) — `Aif` channel diagnostic logger + top leaf accessors:**
   - Code `0x63780cd4..0x63780d20` (`76` B) calls `0x63cd6b64(chan+4)`, `0x63cd7ccc`, `0x63cd7cd8` (twice), vtable slots `[+0x18]` and `[+0x14]`, and logs via `0x6393ff0c -> osal_uipc.ko`.
   - Trailing 8-byte leaf accessors in the same span (`0x63780d24` writing `0xFC02BC08`, `0x63780d30` reading `0xFC02BC08`, `0x63780d3c` reading `0xFC098904`) also replayed with `stub_hits == []`.

4. **`0x63780d54` (`116` B span `0x63780d54..0x63780dc8`) — `Aif-1` 5-channel bitmask dispatcher:**
   - Code `0x63780d54..0x63780dbc` (`104` B + literal pool `0x63780dbc..0x63780dc8`) calls `0x63cd7cfa(0xFC098900, arg0 & ~0x3e0000)` (writing `0xFC098904`), then tests bits `17..21` (`0x20000..0x200000`) and calls `0x63cd6dd4(ch_obj[0..4])` from `[0x6452c368 + 4*k]`.
   - Replayed in Unicorn (`0x15`, `0x3e0015`) with 100% instruction coverage and `stub_hits == []`.

5. **`0x63780dc8` (`146` B span `0x63780dc8..0x63780e5a`) — `Aif-2` 5-channel bitmask dispatcher:**
   - Code `0x63780dc8..0x63780e30` (`104` B + literal pool `0x63780e30..0x63780e3c` + adjacent vtable setter `0x63780e3c`) mirrors `0x63780d54` for `0xFC02BC00` (`0xFC02BC04` write + 5-channel `0x63cd6dd4` dispatch).
   - Replayed in Unicorn (`0x15`, `0x3e0015`) with 100% instruction coverage and `stub_hits == []`.

## 4. Assumptions and What Remains Open in `O2C`

- **Assumptions / fixtures:** MMIO windows (`0xF0000000..0xFFFEFFFF`) are backed by zero/sentinel-seeded Unicorn RAM; `TPIDRURO` points to a valid uITRON TCB (`tskid = 1`) for `liro.ko`; `0x6452c368[0..4]` holds 5 constructed `Aif` channel objects for `0x63780d54`/`0x63780dc8`.
- **Open in `O2C`:**
  - Page `0xfc0e1000` (`RdcW0 standalone writer (0xFC0E1100)`) has no Phase 0 literal reference and remains `UNMAPPED`.
  - All 3 `O2C` research contracts (`rdcw0-arm-sequence`, `rdcw0-wp-advance-condition`, `rdcw0-writer-select`) remain `UNMAPPED` pending standalone/AIF RdcW0 base/stride/size/start register resolution (`0xFC0A9200` vs `0xFC0E1100`).
  - All `O2C` DFE-path strings (`97` items) remain `UNMAPPED`.
