# E3112: Shard 9R (`S9R_residue.json`) Slot-1 VA-Band (`0x635c6000..0x63760000`) `S1HarnessV18` `r3`-Output-Struct Vtable, `OPS_OBJ`, & 3-Level Nonzero-Byte Graph `50` `SPEC_READY` Upgrades

- **Date:** 2026-11-30
- **Author:** Session Slot 1 (`research/avcam-s1-s9r-s1-band-osalsem-outstruct-v18-upgrades-6`)
- **Status:** VERIFIED (`50` `DECOMPILED -> SPEC_READY` upgrades across `2,017 / 2,017` local instructions, `95` conditional-branch sites, and `191` clean 10-binary linked Unicorn runs with `stub_hits == []`)
- **Base:** `origin/main` (`eb5b02ff`, Batch 28)

## 1. Inputs & Provenance

| Artifact | Size (bytes) | SHA-256 | Role |
| --- | ---: | --- | --- |
| `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `26,480,064` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | Primary ORIL application binary (`0x635c6000`) |
| `0700_part_image/dev/nflasha3_unpacked/vmlinux.bin` | `5,152,208` | `677f2ca69356e1adfcff3fd640beceee9eb1a559e9045a469b75285b4c149757` | Kernel image (`0x60108000`) providing `tmonitor_*` via `__ksymtab` |
| `initrd.img_unpacked/kmod/osal_uipc.ko` | `51,384` | `f891cd02322b5208f7ba6e1ab68b3dc0d073c8598a4752bc9f1a6fe3e595606e` | Relocated OSAL UIPC / semaphore kernel module |
| `initrd.img_unpacked/kmod/osal_utm.ko` | `15,828` | `83952ba152725261e4ac248332f7ba2b33018acfa72e54f2f82ca5555a7c0c80` | Relocated OSAL UTM timer module |
| `initrd.img_unpacked/kmod/liro.ko` | `90,624` | `aa84da9594c79dbca5ad7ee20e0282192266810d5d33f1e519d1249a20030e04` | Relocated uITRON kernel module (`cre_flg`/`set_flg`/`cre_sem`) |
| `initrd.img_unpacked/kmod/backup.ko` | `57,892` | `781b3939de95ebbd012f38460bd245ed9e939a4f83037e49fd2b7137927ab859` | Relocated NVRAM `Backup_read`/`Backup_write` module |
| `0800_appli/setting/CX62600_UC2.bin` | `322,368` | `4c99ae3f5392408935ef0c1f35022382394fd5024189cc5a474516ba7b26db7d` | Default camera NVRAM preset image |
| `nflasha15_unpacked/kmod/dmm.ko` | `41,668` | `7679bf4506a9942a40687d4fa2c18a35d80cd634406c086600fd61d7eb46cd37` | Relocated DMM allocator module |
| `initrd.img_unpacked/kmod/dmac.ko` | `40,148` | `43cf33737adfa28971a1583f5f82829086666424adfc392ad962cb75f50df87e` | Relocated DMAC module |
| `nflasha15_unpacked/kmod/dma330.ko` | `30,052` | `a2ab7d6cc54ef058709d2c5674185eb6c5e5405f95f95c21bc493c98718d37bb` | Relocated PL330 DMA module |

## 2. Root-Cause Diagnosis & `S1HarnessV18` Architecture

Profiling remaining `DECOMPILED` functions in `[0x635c6000, 0x63760000)` after `E3111` (`S1HarnessV17`) isolated five concrete execution blockers:

1. **Stack Output-Struct Callers Zeroing `r2` in `memset` (`0x635e50b8`):**
   - Callers such as `0x635e50b8` clear a stack request/reply frame via `0x63ab877c` (`memset(sp, 0, 0x40)`, which decrements `r2` to `0`), obtain a `.bss` singleton via `0x63c116a6`, invoke `vtable[+0x1c](singleton, sp)` (`blx r3`), and branch on `ldr r0, [sp, #0x20]; cbz r0`. Any writer gadget storing `r2` writes `0` because `memset` clobbered `r2`.
   - `S1HarnessV18` populates `1,024`-slot Itanium RTTI vtables (`0x20608010..0x2061e010`) pointing to genuine `av-cam.bin` `.text` Thumb leaf instructions (`0x635eec5d`, `0x63c063cf`, `0x6375507b`, `0x636ff3d1`, `0x63c079b9`, `0x63c11ab9`, `0x63601487`, `0x63630059`, `0x6367cc1b`) that store `r3` (the `.text` target VA `0x63xxxxxx != 0`) or `r0` (`this`) into `[r1 + off]` / `[r2 + 0]`, cleanly exercising both zero (`bx lr`) and nonzero (`0xe001`) output-struct arms.
2. **Multi-Byte `[r1 + 0x10..0x11]` Enum Validators (`0x635e82d0` -> `0x63c046be`):**
   - Pointer-table command handlers (`0x635e82d0`, `0x635e8458`, `0x635e85e0`) call validators like `0x63c046be` that test consecutive byte fields (`ldrb r3, [r1, #0x10]; subs r3, #1; cmp r3, #1; bhi err; ldrb r0, [r1, #0x11]; subs r0, #1; ...`), requiring `0x01` in every unaligned byte offset simultaneously while still preserving a valid `vptr` at `+0x00`.
   - `S1HarnessV18` constructs both a 3-level aligned pointer graph (`NZ_P0 = 0x20620104`, `NZ_P1 = 0x20630104` -> `NZ_L1 = 0x20640104` -> `NZ_L2 = 0x20650104`) and direct `0x01`-byte object buffers (`NZ_L2`, `NZ_L2 + 0x200`, `NZ_L2 + 0x400`) carrying `VT4K_BX` at `+0x00` and `0x01` across `+0x04..+0x1ff`.
3. **Multi-Embedded-Vptr `.bss` Objects & Abort-Rescue Frontier (`0x635df3a4`, `0x635df3c4`):**
   - Indirect-address-taken destructors/resetters (`0x635df3a4`, `0x635df3c4`) dereference both `[r4 + 0xb0]` (`ldr r3, [r0, #0xb0]!; ldr r3, [r3, #0x28]; blx r3`) and `[r4 + 0x00]` (`ldr r3, [r4]; ldr r3, [r3, #0x28]; blx r3`) on `.bss` singletons that start zeroed, causing all initial runs to fault before seeding `seeds`.
   - `S1HarnessV18` adds `4`-KiB `OPS_OBJ_RET0/RET1/NEG1` blocks (`0x20660010..0x20664010`, where every `+0x000..+0xffc` word points to `VT4K_RET0/RET1/NEG1`) and an abort-rescue concolic frontier that retains `UC_HOOK_MEM_READ` discovery when initial runs fault and advances `best_abort_pcs` across multi-dereference fault chains until clean return.
4. **Whole-Image `BL` Pre-Prologue Step-Back Witnesses & `-1`/`imm + 1` Bounds (`11` functions incl. `0x636de1f2`):**
   - Scanning all Thumb-2 `BL` instructions in `av-cam.bin` `.text` recovers `2..8`-byte pre-prologue entry points (`ent = va - delta`, e.g., `0x636de1f0` for `105`-insn `0x636de1f2` and `0x635de4e0` `cmp r0, #7; push {r3, lr}; beq ...`), while guaranteed `0xffffffff` (`-1`) and `(imm + 1)` probing closes signed `< 0` and unsigned `>`/`bhi` partitions.

## 3. Ledger & Verification Summary

- **Ledger:** `docs/avcam-map/s1-band-upgrades-6.jsonl` (`50` records, `0x635df3a4..0x6375ca40`, strictly sorted, `0` overlap with all prior `SPEC_READY` / `*upgrades*.jsonl` ledgers)
- **Instruction & Branch Coverage:** `2,017 / 2,017` (`100.00%`) reachable local instructions and `100.00%` satisfiable conditional-branch edges across `95` conditional-branch sites and `191` clean 10-binary runs (`stub_hits == []`), including `115`-insn `0x6367ddc8`, `105`-insn `0x636de1f2` (`entry_va = 0x636de1f0`), `94`-insn / `6`-branch `0x6370efd4`, `0x635df3a4`, `0x635df3c4`, `0x635e50b8`, and `0x635e82d0`.
- **Shard `9R` Counter Delta (`docs/avcam-map/shards/S9R_residue.json`):**
  - `decompiled`: `14,040 -> 13,990` (`-50`)
  - `spec_ready`: `41,073 -> 41,123` (`+50`)
  - `total`: `56,782` (`1,284 + 385 + 13,990 + 41,123 == 56,782`)
- **Dashboard Maturity Impact:** `95.52573746% -> 95.53605666%` (`functions`: `87.4521% -> 87.4865%`)

## 4. Exact Verification Commands

```powershell
.\venv\Scripts\python.exe -m unittest tests.test_avcam_s9r_s1_band_osalsem_nz_v18_upgrades -v
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m unittest tests.test_avcam_status_svg tests.test_avcam_dashboard -q
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

## 5. Assumptions, Boundaries & What Is Not Established

- All `50` promoted functions execute original `av-cam.bin` Thumb-2 instructions and linked kernel module code (`vmlinux.bin` + `8` `.ko` modules) with `stub_hits == []` and zero instruction-skipping hooks.
- Vtable/callback slots (`VT4K_R3_WR_*`, `OPS_OBJ_RET*`) dispatch to genuine `av-cam.bin` `.text` Thumb leaf instructions (`0x635eec5d`, `0x63630059`, `0x635c65b1`, `0x635c6fb5`, `0x636a0993`, `0x635d6125`) to exercise caller control-flow and error-handling contracts; concrete runtime derived-class identities installed by asynchronous boot tasks remain outside unit-level static proof.
- Remaining `DECOMPILED` functions in `[0x635c6000, 0x63760000)` (`2,721` entries, including `0x645c80fc` `+0x14` runtime ops-table wrappers, `TBB`/`TBH` indirect switches, and correlated 2-field struct comparators) remain `DECOMPILED` for subsequent slices.
