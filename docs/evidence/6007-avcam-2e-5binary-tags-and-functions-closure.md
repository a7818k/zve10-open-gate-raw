# E6007: Shard 2E — 5-Binary Linked Unicorn Closure of `AIP`, `PNL`, `SYSND`, and `SndRMC` Tags (`SPEC_READY`) and 8 Additional `SPEC_READY` Functions (`47/50 = 94%`)

- **Date:** 2026-11-29
- **Status:** `SPEC_READY` (`AIP`, `PNL`, `SYSND`, and `SndRMC` tags `DECOMPILED -> SPEC_READY` -> `6/10` `SPEC_READY`; 8 additional `2E` functions `DECOMPILED -> SPEC_READY` -> `47/50 = 94%` `SPEC_READY`)
- **Domain:** `2E` (`docs/avcam-map/shards/S2E_display_audio.json`)

## Inputs and Tool Provenance

| Artifact | Path / Role | SHA-256 |
| --- | --- | --- |
| `av-cam.bin` | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`16,674,456` B, ORIL base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `vmlinux.bin` | `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` (`4,085,888` B, base `0x60108000`) | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `kemco.txt` | `0800_appli/setting/kemco.txt` (`1,655` B, `memrsv=` + `adrs_conv.null=Y` + `adrs_conv.debug=1`) | `5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca` |
| `osal_uipc.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` (`k_uipc_init`) | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `liro.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` (`209`-slot service table + `TPIDRURO`) | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `backup.ko` | `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` (`Data_init` on `CX62600_UC2.bin`) | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |

- **Tools & verification suite:** Python 3, `capstone 5.0.7`, `pyelftools`, `unicorn 2.1.4`, `tests/test_avcam_s2e_5binary_spec_ready_closure.py` (`.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2e_5binary_spec_ready_closure -v`)

## 1. Four Shard-2E Tags Promoted `DECOMPILED -> SPEC_READY` (Zero Unlinked Service Stubs)

Linking `vmlinux.bin` `adrs_conv` exports (`arch_va_to_phys` `0x6011f410`, `arch_phys_to_noncache` `0x6011f130`, `arch_phys_to_cache` `0x6011f07c`), cross-linking `liro.ko` against `osal_uipc.ko`, and initializing `TPIDRURO` (`c13, c0, 3`) for `liro.ko` `dly_tsk` (`0x635dce18`) eliminates all remaining non-hardware boundaries recorded in `E6005` for four `2E` tags:

1. **`AIP` (`10` strings across 9 functions -> `SPEC_READY`):** All 9 functions (`0x635d1438` VFP fader, `0x639ed7f8` LPS `arch_va_to_phys` 3-pointer packer, `0x639ed8d4` `dly_tsk` mailbox getter + `1..255` wrap counter `0x639ed8b0`, `0x639edac8`, `0x639eead8`, `0x639eeccc` `arch_phys_to_noncache(0x14001000) -> 0x74001000` shared-buffer initializer, `0x639ef428`, `0x639efb9c`, and `0x639efc18`) execute end-to-end with `stub_hits == []`.
2. **`SYSND` (`13` strings: `11` referenced across 5 functions + `2` unreferenced -> `SPEC_READY`):** All 5 `[ADF][SYSND]` functions (`0x63614ff8`, `0x636151dc`, `0x636154d4`, `0x63615720`, and `0x6361630c` through `vmlinux.bin` `arch_phys_to_cache`) execute end-to-end with `stub_hits == []`.
3. **`SndRMC` (`16` strings across 16 functions -> `SPEC_READY`):** With sample-rate descriptor `[this + 0x1178]` (`divisor = 48000` at `+0x10`, remainder table at `+0x0c`) and `[this + 0x6c]` initialized, the final 3 functions (`0x6365c7c4` `AUDIO_DEC_PAUSE_DECODE`, `0x6365d09c` `AUDIO_DEC_DISCARD_SAMPLE`, `0x6365d304` `AUDIO_DEC_RESUME_DECODE`) execute end-to-end alongside the 13 functions from `E6001`/`E6005` (**`16 / 16` functions with `stub_hits == []`**).
4. **`PNL` (`37` strings across 11 functions -> `SPEC_READY`):** All 11 `[PNL]` functions (`0x63a95b3c`, `0x63a95d18`, `0x63a99144`, `0x63a9b084`, `0x63a9b1ec`, `0x63a9b7a0`, `0x63a9bacc`, `0x63a9bd44`, `0x63a9bdec`, `0x63a9c400`, `0x63aa023a`) execute end-to-end across inactive (`[0x644d2fc0 + 0x10] == 0`), `cb == NULL` (`[0x644d2eb4 + 8] == 0`), and active `cb != NULL` completion-callback paths with `stub_hits == []`.

## 2. Eight Additional Shard-2E Functions Promoted `DECOMPILED -> SPEC_READY` (`39 -> 47 / 50 = 94%`)

All branches of 8 `DECOMPILED` `2E` functions execute with `stub_hits == []`:
1. **`0x6365323c`**: Disabled (`+0x1f8 == 0`) and enabled (`+0x1f8 == 1`) audio timestamp conversion paths (`48000` Hz).
2. **`0x63854690`**: Both `[0x645a5694]->[+0xe0] == 0` and `== 1` modes across `+0x06 in {0, 0x1ff, 5}` (`0x645a7848`, `0x645a40cc`).
3. **`0x639edd78`**: Counter `<= 10` and `> 10` wrap paths (`dly_tsk` via `0x639ed8d4`), plus `0x639eddb8` and `0x639eddd8` across `TBB` `0..4`.
4. **`0x639f1576`**: All 6 sub-entries (`0x639f1574`, `0x639f1590`, `0x639f15a8`, `0x639f15c0`, `0x639f15d8`, `0x639f15f0`) through `vmlinux.bin` `arch_va_to_phys`.
5. **`0x63a2b4d8`**: True entry `0x63a2b4d4` VPH coordinate/status packer.
6. **`0x63a9bacc`**: Both `cb == NULL` (`sequence_off_cb_NULL_ERR`) and `cb != NULL` (`sequence_off_cb_ERR_CLK_PS_OK`) paths.
7. **`0x63a9bdec`**: Both `cb == NULL` (`handler_panel_evf_cb_NULL_ERR`) and `cb != NULL` (`handler_panel_evf_cb_ERR_OK`) paths.
8. **`0x63afa668`**: Geometry/scaling configurator with `stub_hits == []`.

## Assumptions, Boundaries, and What Is Not Established

- **Remaining `DECOMPILED` items in `2E` (`4` tags `AVIO`, `SYSV`, `SndINF`, `Sysv` and `3` functions `0x6360fb9a`, `0x636d8844`, `0x639dc6a8`):** `Sysv` / `0x636d8844` query external kernel `udm` service `0x00910042`; `SndINF` (`0x639cefb0`, `0x639d0e20`) and `0x6360fb9a` / `0x639dc6a8` invoke C++ virtual vtable methods (`blx r3`), keeping those items honestly at `DECOMPILED`.
