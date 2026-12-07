# E5007 — Shard 2C 7-Binary Linked Closure of `STAPLE`, `Staple`, `CMR`, `FACE`, `Astra`, and 44 ISP/Tracking Functions

- **Date:** 2026-11-30
- **Domain:** `S2C_isp_imaging.json` (`2C` — ISP, imaging pipeline and AE/AF/AWB front end)
- **Status:** `SPEC_READY` (5 tags / 195 strings promoted `LOCATED -> SPEC_READY`; 44 `S2C` shard functions promoted to `SPEC_READY`: `3 DECOMPILED + 1 LOCATED + 40 UNMAPPED -> SPEC_READY`)

## 1. Input & Tool Provenance

All replay and static-census steps execute against unmodified Sony `ILCE-6400` v2.00 updater (`00016147`) binaries and setting files:

| Input | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` (`ORIL` base `0x635c6000`) | `16,674,456` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` (`0x60008000`) | `4,085,888` | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `38,940` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `65,276` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko` | `73,860` | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko` | `20,156` | `10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436` |
| `0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko` | `84,896` | `c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f` |
| `0110_backup/SYSASTRA-DSLR/DX2/CX62600_UC2.bin` | `1,148,036` | `241c8521035bc9ff1edbe66cf3d42d81879a4bef8ff9e21cbfb84530a1446154` |
| `0800_appli/setting/DmmConfig.bin` | `77,108` | `3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd` |
| `0800_appli/setting/kemco.txt` | `1,655` | `5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca` |

Verification commands:

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s2c_five_tags_and_isp_closure -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 2. Seven-Binary Execution & Protocol Contracts

Using the 7-binary Unicorn Cortex-A9 VM (`TestAvcamS2dSevenBinaryTagsAndContracts._build_seven_binary_vm`, with all ten `vmlinux.bin` `adrs_conv` ORIL entries `+0x2e0..+0x310`, `dmm_direct_call` `+0x2c0`, `osal_rcv_msg_tmo` `+0x1bc`, and `.init_array` + `kernel_cfg` `0x635dcb22` executed), every replayed function completes with `stub_hits == []` and zero synthesized callee returns:

1. **`STAPLE` (9 strings) and `Staple` (49 strings) -> `SPEC_READY`**:
   - Whole-image PIC and literal-pool census locates all 9 `[TRK]: [STAPLE]` strings (`0x63ef01e8`, `0x63ef02f6`, `0x63ef0315`, `0x63ef0a30`, `0x63ef0a59`, `0x63ef0aa8`, `0x63ef0add`, `0x63ef0b11`, `0x63ef0b37`) in `0x637749d0` and `0x63774bbe`, and all 49 `[Staple]` strings across 8 functions (`0x63774388`, `0x637743f8`, `0x63774434`, `0x63774470`, `0x637749d0`, `0x63774a34`, `0x63774bbe`, `0x63775adc`).
   - All 8 functions execute end-to-end across both error/closed-mode routes and valid `16x16..20x20` patch geometries, plus the complete 6-message DDL `0x009306cc` MMU allocation/query/commit sequence (`0x63d7eadc -> 0x63a737a0`) backed by `DmmConfig.bin` unit `0x017b` (`PA = 0x09916000`, `size = 0x100 < 0x10000000`) opened via `0x63940be4` and converted through `vmlinux.bin:arch_phys_to_va` (`0x6011f1f4`).

2. **`CMR` (22 strings) -> `SPEC_READY`**:
   - Per-function Thumb-2 PIC census covers all `22 / 22` `[CMR]` strings (`0x63f00d7d..0x63f01217`) across 6 functions (`0x63846814`, `0x638469e6`, `0x63846c52`, `0x63846efa`, `0x6384706c`, `0x6384b4d4`).
   - All 6 functions execute end-to-end across `r3 = 0` and `r3 = 1` with original `osal_uipc.ko` log delivery (`stub_hits == []`).

3. **`FACE` (72 strings) -> `SPEC_READY`**:
   - Per-function Thumb-2 PIC census covers all `72 / 72` `[FACE]` strings (`0x63e86722..0x63eecd17`) across 26 functions (`0x635ed550`, `0x635ed644`, `0x637650cc`, `0x6376525c`, `0x637652dc`, `0x63765450`, `0x63765558`, `0x63765760`, `0x63765798`, `0x637657dc`, `0x63765828`, `0x63765874`, `0x637658c0`, `0x637658f8`, `0x63765934`, `0x6376596c`, `0x637659a4`, `0x63766208`, `0x637662fc`, `0x63766424`, `0x63766538`, `0x63766760`, `0x63766924`, `0x63766b88`, `0x63766da8`, `0x637670a8`).
   - All 26 functions execute end-to-end in the 7-binary VM (`stub_hits == []`), promoting the 6 remaining `S2C` `[FACE]` shard functions (`0x637652dc`, `0x63765450`, `0x63765558`, `0x63766208`, `0x637662fc`, `0x63766424`) to `SPEC_READY`.

4. **`Astra` (43 strings) -> `SPEC_READY`**:
   - Per-function Thumb-2 PIC + `string_ref` census covers all `43 / 43` `[Astra]` strings (`0x63f0ce7c..0x63f732f1`) across 25 functions (`0x638d21f0`, `0x638d23dc`, `0x638d3fec`, `0x63b080f0`, `0x63b082d0`, `0x63b087d8`, `0x63b1093c`, `0x63b10a26`, `0x63b11694`, `0x63b11e1e`, `0x63b14158`, `0x63b1d8a0`, `0x63b1da5a`, `0x63b1dc36`, `0x63b1dd80`, `0x63b1e3ac`, `0x63b1e5f4`, `0x63b1e840`, `0x63b1e928`, `0x63b1e9c8`, `0x63b1eab0`, `0x63b1eb90`, `0x63b1eee6`, `0x63b1f122`, `0x63b1f678`).
   - In `0x638d3fec(b0, idx)` (`0x638d3fec..0x638d40b6`), `0x63d261be` dereferences `big_obj = [b0]`, switches via `tbb [pc, r6]` (`r6 = 0..3`, plus `r6 > 3` error logger at `0x638d407a`), extracts crop geometry from `sub_big = [big_obj + 0x6680]` via `0x63d36218` (`+0x4ad8..+0x4ade`), invokes `0x63b371bc(sub_big + 0x5188, sp, big_obj + 0x6c48, 0)` (after `0x63db2386()` populates the `.bss` callback table `r5 + 4..0xc`, using `:uc` physical base `[big_obj + 0x6c70] = 0x14200000` and non-zero crop halfwords at `big_obj + 0x6c5c..0x6cb0` and `sub_big + 0x6310`), and finishes through `0x63db22f0 -> 0x63b363a0`. Replaying `r1_idx = 0..5` exercises all 5 `tbb`/default routes (`stub_hits == []`).

5. **44 `S2C` Shard Functions Promoted to `SPEC_READY` (`97 -> 141 / 156`)**:
   - **`3 DECOMPILED -> SPEC_READY`** (`decompiled: 3 -> 0`): `0x63b1dc36`, `0x63b1e840`, `0x63b1e9c8`.
   - **`1 LOCATED -> SPEC_READY`** (`located: 3 -> 2`): `0x63b087d8` (`E2078` Astra distortion selector).
   - **`40 UNMAPPED -> SPEC_READY`** (`unmapped: 53 -> 13`):
     - `6` `[FACE]`: `0x637652dc`, `0x63765450`, `0x63765558`, `0x63766208`, `0x637662fc`, `0x63766424`.
     - `9` `Camera::Minna` (`54/54` `Minna` `S2C` functions now closed, decoding `0x63cd3370` at `[vtable + 0x34]` as `findOutputSlot` looping `0..[obj + 0x8c] - 1`): `0x6376de40`, `0x6376ed20`, `0x6376fbf8`, `0x6377172a`, `0x63771a7e`, `0x63771dd2`, `0x637722fc`, `0x63772464`, `0x637725cc`.
     - `2` `Staple`/`STAPLE`: `0x63774a34`, `0x63774bbe`.
     - `1` `CMR`: `0x6384706c`.
     - `7` `Astra`/`IDT`: `0x63b1093c`, `0x63b10a26`, `0x63b1da5a`, `0x63b1e5f4`, `0x63b1eee6`, `0x63b1f122`, `0x63b371bc`.
     - `15` CamPig / IIF / MIF / `TRK` / `GOLFSHOT` helpers: `0x6375b03e`, `0x6375b6d8`, `0x6375bbf2`, `0x6375bcc8`, `0x63768d20`, `0x6376a3e0`, `0x63774638`, `0x6378adb4`, `0x637a5c48`, `0x63848ff4`, `0x638f7418`, `0x6390a924`, `0x6390b95c`, `0x6390e6b8`, `0x63b41024`.

## 3. Assumptions, Boundaries, and Remaining `S2C` Items

- Zero-reference dead-string tags `cmp_fill_validArea` and `cmp_resizeMirror` (`E1842`) remain `UNMAPPED` per repository convention.
- Three live `S2C` tags (`CMP`, `GOLFSHOT`, `TRK`) and 15 `S2C` shard functions (`13 UNMAPPED` + `2 LOCATED`, including the in-function literal pool pseudo-entry `0x63bb52ec` inside `0x63bb4610`) remain open for the final `S2C` slice.
- Physical sensor/SA DSP timing and motor waveforms are outside bounded offline ARM/Thumb-2 contract execution.
