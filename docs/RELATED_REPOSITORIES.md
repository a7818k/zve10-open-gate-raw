# Related Research Repositories

An agent-facing discovery map for Sony camera emulation, firmware formats,
hardware contracts, service protocols and application research. Consult the
relevant entries before implementing a new contract or repeating an experiment.

## Scope and provenance

- Initial catalog: 2026-11-16, based on the twelve upstream READMEs linked below.
  Descriptions summarize upstream scope, not findings reproduced in this project.
- 2026-11-27: added voxivoid/a6000-qemu, from its README at commit `62cf3bc`, by
  its author; its machine was ported and re-run here (see the linked receipt).
- 2026-11-28: added [qn06142/zv-e10-re](https://github.com/qn06142/zv-e10-re),
  reviewed at commit `9b5debdd5f33f18166fb347a5245ac0c3bdeb3d7` (`2026-11-28`,
  with consolidated sensor pipeline documentation in
  `docs/hardware/SENSOR_PIPELINE.md` from commit
  `5937639cd3e2c55bb367e0d4ee9ca5d2c8fee330`), licensed under `MIT`
  (`LICENSE.txt`, with `GPL-2.0` headers on derived QEMU/pipeline files under
  `research/device/zve10_ram_boot/`).
- 2026-11-30: added [Himpq/FireHydrant](https://github.com/Himpq/FireHydrant),
  reviewed at commit `a2bd27196a98d0392900eb1c8ba0bdd52e9d3a9b`, licensed under
  `MIT`. Its CP-side `cpapp-b.bin` was matched byte-for-byte to the local a6700
  image. Its write-path procedures are excluded from local authorization.
- 2026-11-30: added [Himpq/Pilot](https://github.com/Himpq/Pilot),
  reviewed at commit `3762a82f04a162a367704f9c05e805a0a48771bd`, licensed under
  `GPL-3.0`, described upstream as a "Magisk-like modular framework for Sony
  cameras (ILCE-6700 firmware 2.00) with reversible runtime AP/CP memory
  patching". Its AP/CP flashing and runtime write tooling is excluded from local
  authorization. Its `cpapp-b.bin` and `appFw` hash strings matched our recorded
  identities string-wise only; no byte-level comparison was made.
- 2026-12-01: added [nolan2628/ZVE10-Plugin](https://github.com/nolan2628/ZVE10-Plugin),
  reviewed at commit `44d74f5b82184b7c4cb60d2d9e1e9399e49f7114` (`2026-11-30`),
  licensed under `GPL-3.0` (`LICENSE`, with third-party `MIT` submodules/references).
  Targets Gen 1 Sony `ZV-E10` (`ILCE-ZV-E10`, `CXD90045`, firmware `2.01`/`2.02`/`2.03`).
  Its USB staging, `dmode=3p`/`preload` and `/setting/kemco.txt` (`warm.mode=0`) writes,
  `zvc_fl4.ko` loading, `/dev/mem` writes, and on-camera LIRO code injection are excluded
  from local camera authorization.
- 2026-12-03: added [slicey64/a7iii](https://github.com/slicey64/a7iii), reviewed at
  commit `b0860edbc9` (`2026-12-02`), licensed under `GPL-3.0` (fork of
  `ArcaneLantern/a7iii-open-gate-test`). Targets `ILCE-7M3` firmware `4.04`
  (`av-cam.bin` at `0x635C6000`). Its `GPL-3.0` code/prose is not copied into `MIT`
  files, and its Senser/Jiritsu `libJit.so` and `/dev/mem` write tooling is excluded
  from local camera authorization.
- 2026-12-03 (later): re-reviewed [slicey64/a7iii](https://github.com/slicey64/a7iii)
  at commit `4a2910769f8180abc6d6575fc4b4a0da1976dfc6` (deep-analysis waves 3-24
  merged). The repository was cloned to a temporary folder and read only; none of
  its tools were run. Its static claims that this project relies on were re-derived
  from the local `av-cam.bin` (`e1b0f84e...`) in
  [SENSOR_WINDOWS_AND_EE_RATE_404.md](avcam-map-a7m3/SENSOR_WINDOWS_AND_EE_RATE_404.md).
- 2026-12-03: the fork's A7III `av-cam` video findings were re-derived against the
  local `ILCE-7M3` `4.04` image (`e1b0f84e…`) and recorded as facts in
  [E0822](evidence/0822-ilce-7m3-hd-comp0-422-1080p-port-three-missing-imola-patches.md)
  (the three IMOLA edits the `comp=0` 4:2:2 1080p port needs over the `abetllacer`
  24-block base; closes the [E0808](evidence/0808-ilce-7m3-volatile-ram-launcher-libjiritsu-404-and-hooked-smod-in-qemu.md)
  "stock bytes, not run on hardware" boundary),
  [E0823](evidence/0823-ilce-7m3-config-start-param-avc-bitrate-table-full-map.md)
  (`config_start_param_avc` 66-record map + the 4K 100M→200M raise),
  [E0824](evidence/0824-ilce-7m3-10bit-internal-video-is-architectural-8bit-yc-sizer.md)
  (internal 10-bit is architecturally walled: the YC producer path is 8-bit),
  [E0825](evidence/0825-ilce-7m3-open-gate-path-a-vtotal-generator-fun-63b74f28.md)
  (open-gate Path A: the VTOTAL generator `FUN_63b74f28`), and
  [E0826](evidence/0826-ilce-7m3-mod-portability-triage-from-shared-avcam-tables.md)
  (which of this repository's mods port to the A7III `av-cam`). The two ported rows
  (`C0169`, `C0171`) were confirmed by the fork on the owner's own camera through its
  own `/dev/mem` transport, which stays outside this repository's camera
  authorization; the records are cross-checked firmware facts, not harness runs.
- This is a reference catalog, not a dependency manifest, compatibility matrix,
  source audit or authorization to run upstream tools. No upstream tools were
  cloned or executed to create it.
- Links follow upstream `HEAD` and can change. Before relying on a finding,
  record the repository, exact commit, file/section, camera body, firmware
  version and relevant input hashes in a local evidence record.

## How agents should use this catalog

1. Read the [current checkpoint](CURRENT_STATE.md), relevant local
   [evidence](evidence/README.md) first.
2. Select references by the contract being investigated, not just camera name:
   - Boot, QEMU, timers, interrupts or display: [emulation](#emulation-and-hardware-contracts).
   - Update packages, partitions or UI containers: [formats](#firmware-formats-and-storage-layouts).
   - USB service protocols or runtime tooling: [service interfaces](#service-interfaces-and-runtime-tooling).
   - Product gates or newer architectures: [cross-generation comparisons](#cross-generation-boot-and-feature-research).
3. Follow the upstream README to the actual code or evidence. Treat upstream
   claims as leads until checked against identity-matched local inputs. Shared
   symbols, product families or SoC names do not prove identical register maps,
   interrupts, ABIs, settings identifiers or UI behavior.
4. Distinguish upstream observations, local observations and inference. If
   sources disagree, preserve their dates and input identities and resolve the
   discrepancy; do not replace newer local evidence with an upstream summary.
   Record material conclusions in [evidence/](evidence/) using the
   [validation rules](VALIDATION.md).
5. Inspect tools before execution. Several references include service-mode
   transitions, persistent settings/preload changes, raw storage writes,
   firmware installation or driver changes. Listing them here grants no
   permission for those operations; local safety boundaries remain in force.
6. Check the license and attribution requirements of each file before reuse.
   Keep proprietary inputs, dumps, credentials and keys out of this repository.
   Summaries and additions here must remain English-only.

## Emulation and hardware contracts

| Repository | Upstream scope | Research starting points | Transfer boundary |
| --- | --- | --- | --- |
| [Oein/a5000-emulator](https://github.com/Oein/a5000-emulator) | ILCE-5000 full-system QEMU emulation | [README](https://github.com/Oein/a5000-emulator/blob/HEAD/README.md): QEMU overlay, device models, boot hand-off and hardware notes | Earlier camera generation. Re-derive each contract for `CXD90045`; emulated or host-injected behavior is not automatically original-firmware behavior. |
| [voxivoid/a6000-qemu](https://github.com/voxivoid/a6000-qemu) | ILCE-6000 full-system QEMU emulation (fork of Oein/a5000-emulator) | [README](https://github.com/voxivoid/a6000-qemu/blob/HEAD/README.md): NAND two-stage boot, USB, NFC, Wi-Fi, HDMI; ported here as `sony-a6000` ([receipt](evidence/external-a6000-emulator/README.md)) | `CXD90014` body. Same transfer limits as the a5000 entry; boots only with the owner's NAND dump. |
| [cokeenet/zve10-qemu](https://github.com/cokeenet/zve10-qemu) | ZV-E10 / `CXD90045` firmware execution, system mapping and menu research | [README](https://github.com/cokeenet/zve10-qemu/blob/HEAD/README.md): QEMU workstream, firmware/system reports, display and menu work | Same SoC family is a comparison lead, not an a6400 profile. Separate stock execution, instrumentation and menu-port results; hardware recovery instructions are not approved procedures here. |
| [qn06142/zv-e10-re](https://github.com/qn06142/zv-e10-re) (pinned commit `9b5debdd5f33f18166fb347a5245ac0c3bdeb3d7`, `MIT` / `GPL-2.0` device headers) | Reverse engineering of Sony `ZV-E10` (`2.02` / `2.03`, `av-cam.bin` `bc6cba98...`): `IMX284` + `CXD90057`/`CXD90045` DFE sensor bring-up (`Leo` PLL/CRG `0xFC021000`, `64 KiB` DFE ARM coprocessor `dfe_dat.bin` `703f457a...` mailbox `0xFC0300F4..FC`, `SyncSeq` `0xFC080000`, `P2S` Ch 1 `0xFC088000`, `DrvSGC0` `0xFC0A1100`, `SLVS-EC RX` `0xFC0F0000`, standalone resource `0x2f` RdcW0/AIF at [`0xFC0A9200`](https://github.com/qn06142/zv-e10-re/blob/9b5debdd5f33f18166fb347a5245ac0c3bdeb3d7/research/device/zve10_ram_boot/cxd90057_hw.h)), OSAL/UIPC vocabulary, UXC resource formats, `ZVOS` bare-metal RAM runtime, and QEMU `11.1.2` `-M zve10` machine | [README](https://github.com/qn06142/zv-e10-re/blob/9b5debdd5f33f18166fb347a5245ac0c3bdeb3d7/README.md) (`README.md`), `docs/hardware/SENSOR_PIPELINE.md` (commit `5937639cd3e2c55bb367e0d4ee9ca5d2c8fee330`), `research/device/zve10_ram_boot/cxd90057_hw.h`, and `research/device/zve10_ram_boot/cxd90057_pipeline.h` | `dfe_dat.bin` (`65,536` B), `bonobo.bin`, `lif_app.bin`, and `0xFC0xxxxx` front-end MMIO bases match `ILCE-6400` / `ILCE-6400A` (`CXD90045`), whereas `av-cam.bin` code addresses differ per firmware build and must be re-verified against local `ILCE-6400` (`90d515cf...`) / `ILCE-6400A` (`3029a174...`) binaries. Upstream USB Senser `/dev/mem` write scripts, `boot.ko` RAM takeover modules, and firmware update attack-surface/staging scripts are **excluded** from local camera authorization (standing read-only + `tools/devmem_policy.py` rules apply). Upstream standalone `cxd90057_pipeline.h` omits upstream `SYSV` (`0xF3402000`) / `SUGI_CLK` (`0xF3400000`) / `CLKGEN` (`0xF2800000`), which local `av-cam.bin` disassembly identifies as the master `VD` clock feeding `SyncSeq` (`0xFC080030`) and `DrvSGC0` (`trig_mode = 1`). |

## Firmware formats and storage layouts

| Repository | Upstream scope | Research starting points | Transfer boundary |
| --- | --- | --- | --- |
| [ma1co/fwtool.py](https://github.com/ma1co/fwtool.py) | Sony firmware unpacking across multiple container and chip families, including `CXD90045` FDAT | [README](https://github.com/ma1co/fwtool.py/blob/HEAD/README.md): supported formats and updater/dump extraction inputs | Confirm the exact container and supported variant. Extraction support does not establish runtime compatibility or safe repacking/flashing. |
| [Lost-week-1025/CXD90045-FPSU](https://github.com/Lost-week-1025/CXD90045-FPSU) | ZV-1F / ZV-E10 package structures and UI/input-layer comparison | [README](https://github.com/Lost-week-1025/CXD90045-FPSU/blob/HEAD/README.md): nested containers, integrity layers, partition tables, UXC resources and touch-input analysis | Static comparison and feasibility analysis, not a hardware-verified UI transplant. Translate research summaries into English and independently verify format/ABI claims. |
| [CliffVale/sony-a6000-firmware-research](https://github.com/CliffVale/sony-a6000-firmware-research) | ILCE-6000 firmware 3.21 unpacking and raw-dump comparison | [README](https://github.com/CliffVale/sony-a6000-firmware-research/blob/HEAD/README.md): partition verification, region mapping and Android userdata analysis | Earlier body and storage layout. Do not generalize its Android runtime, partition offsets or updater-shell procedure to the a6400. |

## Service interfaces and runtime tooling

| Repository | Upstream scope | Research starting points | Transfer boundary |
| --- | --- | --- | --- |
| [DevCrashDay/a6400](https://github.com/DevCrashDay/a6400) | ILCE-6400 firmware 2.00 homebrew and runtime hooks | [README](https://github.com/DevCrashDay/a6400/blob/HEAD/README.md): native ARM execution, preload hooks, camera controls and reported verification limits | Same body still requires exact firmware/library identity checks. Persistent hooks and settings changes are outside ordinary offline/read-only work; compare historical limitations with current local evidence. |
| [masterflai/pmca-re-reloaded](https://github.com/masterflai/pmca-re-reloaded) | Cross-platform Rust Sony USB toolkit spanning multiple device generations | [README](https://github.com/masterflai/pmca-re-reloaded/blob/HEAD/README.md): shared GUI/CLI core, device information, settings memory and device support | Inspect the specific protocol/backend. App installation, firmware updates, settings writes and automatic driver handling are not authorized by this reference. |
| [dino2048/zv-e10-toolkit](https://github.com/dino2048/zv-e10-toolkit) | ZV-E10 Linux service-interface and BootROM/fastboot tooling; reported firmware 2.02/2.03 coverage | [README](https://github.com/dino2048/zv-e10-toolkit/blob/HEAD/README.md): Linux file/backup verification route and separate fastboot route | Keep Linux service observations separate from bare-metal recovery behavior. Bulk reads, mode changes and partition restore require their own scope; upstream hardware receipts do not verify our device. |
| [YuuLuo/a7c2-service-preload](https://github.com/YuuLuo/a7c2-service-preload) | ILCE-7CM2 firmware 2.01 service-session and temporary loader execution research | [README](https://github.com/YuuLuo/a7c2-service-preload/blob/HEAD/README.md): protocol notes, Jiritsu path behavior, dynamic-loader chain and execution evidence | Newer body and firmware-specific behavior. Preload/file writes are not read-only operations; temporary execution does not imply persistent firmware modification or an a6400 execution path. |
| [Himpq/FireHydrant](https://github.com/Himpq/FireHydrant) (pinned commit `a2bd27196a98d0392900eb1c8ba0bdd52e9d3a9b`, `MIT`) | ILCE-6700 (`CXD90057`) firmware research notebook: AP-to-CP physical memory access through the AP `pciedma` driver | [CP_RESEARCH.md](https://github.com/Himpq/FireHydrant/blob/a2bd27196a98d0392900eb1c8ba0bdd52e9d3a9b/CP_RESEARCH.md): `/dev/pcidma` ioctl `_IOW('P',1,…)` = `0x40185001`, CP enumerated as PCI `1556:1100` bound by `pci_ep_cp.ko`, five DMA channels, and a reported `dmac_ch=0` link wedge versus working `dmac_ch=7` | Upstream claims are leads only. Their `cpapp-b.bin` (`61b7fe5c...23559`) matches `artifacts/a6700-boot/cp-fw/cpapp-b.bin` byte-for-byte, and its load base agrees with [`A6700_ADDRESS_MAP.md`](A6700_ADDRESS_MAP.md). Cross-check the ioctl, BAR and channel claims against [evidence 9249](evidence/9249-a6700-pciedma-cp-transfer.md) and local kernel sources before any contract; the `dmac_ch=0` wedge is an unverified hypothesis. `CP/` and `scripts/` paths are unpublished (404). Their write-path procedures (`fl2_fl3/delta/cpdelta.py`, Jiritsu `libJit.so` triggers, on-camera file patching, `/dev/mem` writes) are excluded from read-only authorization and must not be used. Other folders (`wbi/`, `upm/`, `ai_af/`, `cine_ei/`, `bypass_sd_limit/`, `1080p_binning/`) are feature research, not currently relevant. |
| [Himpq/Pilot](https://github.com/Himpq/Pilot) (pinned commit `3762a82f04a162a367704f9c05e805a0a48771bd`, `GPL-3.0`) | ILCE-6700 (`CXD90057`) firmware 2.00 modular patching framework: runtime AP/CP memory access through `/dev/pcidma` and UIPC patch frames | [pilot_cp_mem.c](https://github.com/Himpq/Pilot/blob/3762a82f04a162a367704f9c05e805a0a48771bd/patch/pilot_cp_mem.c): `/dev/pcidma` ioctl `0x40185001`, `dmac_ch=7`, 24-byte transfer struct, UIPC route `0x90030001`; [patch_handler.c](https://github.com/Himpq/Pilot/blob/3762a82f04a162a367704f9c05e805a0a48771bd/patch/cp/uipc_v4/patch_handler.c): UIPC v4 frame command `0x7E` and CP code/data address windows | Leads only. Cross-check the ioctl, channel, transfer-struct and UIPC claims against [evidence 9249](evidence/9249-a6700-pciedma-cp-transfer.md), [evidence 9270](evidence/9270-a6700-imaging-90030001.md) and [`A6700_ADDRESS_MAP.md`](A6700_ADDRESS_MAP.md) before any contract. Their `cpapp-b.bin` (`61b7fe5c...23559`) and `appFw` (`e65fd595...`) hash strings match our recorded identities (string match, not byte-compared). Excluded and never to be used: AP/CP flashing (`patch/pilot_ap_flash.c`, `patch/cp_flash.py`, `patch/cpload_run.py`, `patch/on_camera.py`, `tools/pilot_tool/`), WBI2 `/dev/nflasha5` header writes, Jiritsu triggers and runtime CP writes. `modules/` are SD-card UI features and are not relevant. |
| [nolan2628/ZVE10-Plugin](https://github.com/nolan2628/ZVE10-Plugin) (pinned commit `44d74f5b82184b7c4cb60d2d9e1e9399e49f7114`, `GPL-3.0`) | Gen 1 `ILCE-ZV-E10` (`CXD90045`, FW `2.01`/`2.02`/`2.03`) `LD_PRELOAD` (`dmode=3p`) `im.elf` plugin: LVGL v9.2.2 RGBA4444 overlay, VPH 11-bit LCD calibration (`0xF3445300` 3x3 CCM + `0xF3445400` 3x33 1D LUT), experimental 2K `cRAW` `av-cam.bin` LIRO hook (`CamRdc`/`RdcW0`/`RdcW1`/`CamAif`/`SplitEEController`/`Sequence_Movie`), `zvc_fl4.ko`/`ZVLOOK01` custom LUTs, 24 kHz Sony `F0` WAV shutter-sound encoder + OSAL exposure hook, `MTF2` native MENU/Fn/playback touch, 5 GHz Wi-Fi unlock, and `glibc 2.11.2` soft-float ABI verification | [README.en.md](https://github.com/nolan2628/ZVE10-Plugin/blob/44d74f5b82184b7c4cb60d2d9e1e9399e49f7114/README.en.md), [include/zvp_abi.h](https://github.com/nolan2628/ZVE10-Plugin/blob/44d74f5b82184b7c4cb60d2d9e1e9399e49f7114/include/zvp_abi.h), [include/zvp_color_cal.h](https://github.com/nolan2628/ZVE10-Plugin/blob/44d74f5b82184b7c4cb60d2d9e1e9399e49f7114/include/zvp_color_cal.h), [include/zvp_craw_shm.h](https://github.com/nolan2628/ZVE10-Plugin/blob/44d74f5b82184b7c4cb60d2d9e1e9399e49f7114/include/zvp_craw_shm.h), [liro/zvp_liro_hook.c](https://github.com/nolan2628/ZVE10-Plugin/blob/44d74f5b82184b7c4cb60d2d9e1e9399e49f7114/liro/zvp_liro_hook.c), [include/zvp_sound.h](https://github.com/nolan2628/ZVE10-Plugin/blob/44d74f5b82184b7c4cb60d2d9e1e9399e49f7114/include/zvp_sound.h), [cmake/dl_stub.c](https://github.com/nolan2628/ZVE10-Plugin/blob/44d74f5b82184b7c4cb60d2d9e1e9399e49f7114/cmake/dl_stub.c), and [tools/verify_elf_abi.py](https://github.com/nolan2628/ZVE10-Plugin/blob/44d74f5b82184b7c4cb60d2d9e1e9399e49f7114/tools/verify_elf_abi.py) | Leads only. `ILCE-ZV-E10` shares `CXD90045` and the `0x635C6000` `av-cam.bin` load base with `ILCE-6400`/`ILCE-6400A`, but every library offset (`libObj.so`, `libNetService.so`, `CautionConfig.so`), `av-cam.bin` vtable/slot address, Backup ID, and drive-letter mapping (`B:` SD on ZV-E10 vs `A:` SD on `ILCE-6400`) is model/firmware-specific and must be re-verified locally. Upstream code is `GPL-3.0`; do not copy code into non-GPL files without license review. Excluded from local camera authorization: USB `camtool`/Jiritsu staging, `/setting/mode/dmode`/`preload` and `/setting/kemco.txt` (`warm.mode=0`) writes, `zvc_fl4.ko` loading, `/dev/mem` writes, and on-camera LIRO code injection. |

For ZV-E10 OSAL/UIPC notes, USB Senser probes, and `ZVOS` / `boot.ko` RAM runtime
references, see the `qn06142/zv-e10-re` entry under
[Emulation and hardware contracts](#emulation-and-hardware-contracts); its
`/dev/mem` write scripts, `boot.ko` RAM takeover modules, and updater staging
tooling are excluded from local camera authorization.

## Cross-generation boot and feature research

These are comparative references, not declarations of `CXD90045` compatibility.

| Repository | Upstream scope | Research starting points | Transfer boundary |
| --- | --- | --- | --- |
| [DavidBuchanan314/ILCE-7M4-RE](https://github.com/DavidBuchanan314/ILCE-7M4-RE) | ILCE-7M4 / A7 IV boot and hardware reverse engineering | [README](https://github.com/DavidBuchanan314/ILCE-7M4-RE/blob/HEAD/README.md): serial boot, fastboot payloads, eMMC organization and memory map | Different platform. Do not transplant addresses, storage/crypto assumptions or BootROM procedures; flash/restore operations are not approved here. |
| [OlliV/fx30_fw](https://github.com/OlliV/fx30_fw) | ILME-FX30 firmware 6.01 extraction and feature survey | [README](https://github.com/OlliV/fx30_fw/blob/HEAD/README.md): UFU/FDAT extraction, application strings, menu survey and feature probes | Different generation/container variant. Separate offline findings from service probes and RAM/settings writes; dormant code is not proof of an available feature. |
| [leogenot/sony-a7iv-feature-research](https://github.com/leogenot/sony-a7iv-feature-research) | ILCE-7M4 firmware 6.02 extraction, product classes and feature availability | [README](https://github.com/leogenot/sony-a7iv-feature-research/blob/HEAD/README.md): research evidence, product-class analysis, feature inventory and runtime gates | Shared implementation or an accepted backup setting does not prove a reachable menu or recording path. Do not carry setting identifiers or hardware verification across models. |
| [ArcaneLantern/a7iii-open-gate-test](https://github.com/ArcaneLantern/a7iii-open-gate-test) | ILCE-7M3 (4.04) squeezed 3:2 Open Gate RAM test kit (`og_m3_v2` / `m3og_v3`) | `K2_TEST.md`, `predictions.json`, and `m3og_design.h` at commit `1644dac1c30a037f76064b410a96712edda7ed1b`: `reglist` Y-window shift, 65 vertical FE record fields scaled into `3840x2160`, lockstep timing `(h, v)` scaling, and `S-Ele Refresh` root cause | Different sensor (`IMX410` vs ILCE-6400 `IMX284`), firmware (`4.04` vs `dd8f8d0c`), timing symmetry (`h1 != h2` vs `h1 == h2`), and OB reglist entries (absent on ILCE-6400). Re-map every address/contract locally and obtain explicit user GO before physical RAM writes. |
| [abetllacer/a7iii-1080p-10bit-comp0](https://github.com/abetllacer/a7iii-1080p-10bit-comp0) | ILCE-7M3 (4.04) RAM patch for 1080p comp=0 4:2:2 recording | `patch/m3hd_comp0.c` at commit `609677e`: 24 av-cam blocks (YC mode table pool/comp words, four 50M AVC start and channel rows, VFX formats, AIC enables, SAIC port counts); all 24 hold their stock bytes in 4.04 / live QEMU RAM ([E0808](evidence/0808-ilce-7m3-volatile-ram-launcher-libjiritsu-404-and-hooked-smod-in-qemu.md)) | Uses the open-gate kit's Senser/Jiritsu transport (writes `libJit.so` to `nflasha6`, then deletes it) and writes av-cam DRAM through `/dev/mem`, which [AGENTS.MD](../AGENTS.MD) forbids on a camera. Not verified on hardware here. |
| [slicey64/a7iii](https://github.com/slicey64/a7iii) (pinned commit `4a2910769f`, `GPL-3.0`; first reviewed at `b0860edbc9`) | ILCE-7M3 (`4.04`) fork of `ArcaneLantern/a7iii-open-gate-test`: `av-cam.bin` `4.04` address map, `av_command_table` names (269 of 322 recovered from the firmware's own strings), the LiroSeq parameter block `0x645ff774` and its getters, the open-gate receiver V-total chain, bitrate and 10-bit analysis | `docs/03-address-map.md`; `docs/01-open-gate.md` (receiver V-total 3734 = `0x1296` base - `0x400`, `movw #0x1296` at `0x63b7536c`/`0x63b7539c`/`0x63b75414`, `add.w #0x1000` baselines at `0x63b65f48`/`0x63b65f5e`/`0x63b66126`/`0x63b6613c` in `FUN_63b652d0`; on-camera test18 reports that RAM code patches there reverted while data patches persisted); `research/deep_analysis/AV_COMMAND_NAMES.md` (command table `0x64739ca0`); `docs/09-bitrate-table-map.md` (`0x63e34054..0x63e35a1b`); `docs/06-real-10bit.md` | Leads and cross-check anchors only; the items above were re-checked against the local `ILCE-7M3` `4.04` `av-cam.bin` (`e1b0f84e...`); the runtime tables (`rt_t18` `0x641fece8`, `rt_t40` `0x641ff674`) are zero in the image; QEMU `sony-a7m3` reproduces the 3734/4758/3478 entries in still live view, written by `0x635ca230` and not by `FUN_63b652d0`, which did not run; 3734 is a two-line period (14.586 µs × 256 at HMAX 525 / 72 MHz), not a V-total, and H455/V3300 at `0x63e21120` is mode 19's sensor HMAX/VMAX record (see `avcam-map-a7m3/SENSOR_WINDOWS_AND_EE_RATE_404.md` sections 5–6; earlier `b0860edbc9` findings cross-checked in `E0822`–`E0826`). Upstream code and prose are `GPL-3.0` — do not copy into `MIT` files. Excluded from local camera authorization: Senser/Jiritsu USB staging, `libJit.so` writes to `nflasha6`, and `/dev/mem` RAM writes (including the prebuilt `research/aic_uncompressed_1080p/*/libJit_*.so`). |

## Maintaining the catalog

- Add a row to the closest section with the canonical repository URL, explicit
  body/firmware scope where known, an upstream starting point, concrete research
  topics and a transfer limitation. Mark unknown scope as unknown.
- When changing a description, record its review date and source. The date above
  covers the initial inventory only; it is not a rolling verification date.
- Keep detailed findings and pinned citations in evidence records, not in this
  navigation list. Link any local result that supersedes an upstream assumption
  without silently rewriting historical evidence.
- Do not turn this catalog into automatic cloning, dependency installation,
  firmware downloading or camera probing.
