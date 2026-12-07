# E1880 — Live av-cam service table, LIRO IRQ routing and the running build

- **Date:** 2026-11-28
- **Scope:** Physical `ILCE-6400` in normal MSC mode, native USB debugger (`tools/camera_debugger.py`,
  `transport=usb_extcmd`, debugger pid 703, protocol 2). Read-only: `/proc` files, two ORIL RAM pages
  through `/dev/mem` with `ro_page` v2, and one read of `/usr/kmod/liro.ko`. The user approved
  step 1 (`/proc`) and the ORIL page reads in chat on 2026-11-28. No writes outside `/tmp_bt`, no mode
  switch, no SD access, `/dev/stream` not touched.
- **Receipts:** `artifacts/tests/avcam-live-1803/` (not versioned): `proc_*.txt`, `uptime_*.txt`,
  `oril_push.txt`, `oril_reads.txt`, `service_table_live.tsv`, `service_table_resolved.tsv`,
  `liro_camera.ko`.

## Inputs and tools

| Input | Identity |
| --- | --- |
| Indexed image used by the av-cam map (firmware 2.00 package) | `av-cam.bin`, 16,674,456 B, `90d515cf…125e` |
| Camera's own image (copied earlier, E0727) | `artifacts/hardware/av-cam-camera-original.bin`, 16,803,048 B, `dd8f8d0c…0209` |
| Camera `/system/av-cam.bin` (listed only) | 16,803,048 B, dated 2021-08-10 |
| Camera `/usr/kmod/liro.ko` (read in this run) | 65,212 B, `ca5fa9ec…f535` |
| Package `liro.ko` (E0028) | 65,276 B, `72cb5700…d9f7` |
| Reader | `artifacts/tests/ro-page-check/ro_page`, 623,556 B, `55144dad…9dd7`, same code as `tools/native_camera/ro_page.c` (header comment only differs) |

## Method

1. `camera_debugger.py read` of `/proc/iomem`, `/proc/vmallocinfo`, `/proc/interrupts`, `/proc/modules`
   (`exec` output stops at about 4 KiB, so `read` is used for complete files). Two more
   `/proc/interrupts` snapshots, each between two `/proc/uptime` reads.
2. `tools/devmem_policy.py` was extended with an `ORIL_RAM` class (PA `0x035C6000..0x048C5FFF`, from the
   preload address in E0521 and the descriptor limit word in E0765). It is a per-address `GO` only for a
   SIGBUS-catching reader. The rest of DRAM stays `FORBIDDEN`. Tests: `tests/test_devmem_policy.py`.
3. Push `ro_page` to `/tmp_bt/ro_page` (read-back verified, `chmod 700`). Run
   `ro_page 0x035C6000 {0x000,0x100,0x200,0x300} 256` and `ro_page 0x04504000 0x100 256`. All calls
   returned 0. Then `rm /tmp_bt/ro_page`.
4. Camera health: `/proc/uptime` 37720.36 → 38112.21 s, increasing across every step. `ping` answered after
   the run. `/tmp_bt` lists the same entries before and after the run.

## Observations

### The camera does not run the image that the av-cam map indexes

The live header page matches `dd8f8d0c…` byte for byte except at `0x635c60d8..0x635c63ff`, which the loader
fills at run time. Page `0x64504100..0x645041ff` matches `dd8f8d0c…` exactly. Against `90d515cf…`, the
header differs already at `+0x48`. The first three ARM stubs' BLX targets move by 0x88 bytes, and the later ones move further. The descriptor
differs as well:

| Field | Live = `dd8f8d0c…` | `90d515cf…` |
| --- | --- | --- |
| RAM | `0x644f1000` + `0xd0798` | `0x644d3380` + `0xcee64` |
| BSS | `0x63fa1734` + `0x49d625` | `0x63f8a5a7` + `0x497a26` |
| tail | `0x6469cd00` | `0x6467be00` |
| limit | `0x648c5ffc` | `0x648c5ffc` |

E0685 had already printed the live descriptor values. Before any live address is used, an address from
the map (`90d515cf…`) needs a translation to `dd8f8d0c…`. Without it, the result is a read of an
unrelated location. In this run the "phase record" page `0x04504000` (E0765, `90d515cf…`) therefore
reads unrelated static data and is not a phase observation.

### Service table at `0x635c60d8` (runtime contents)

The first 202 of the 209 words (`+0x000..+0x327`) were read. The last 7 words lie beyond the 1 KiB
that was read. Relocations from the camera's own `liro.ko` `.rel.init.data` were resolved against the
live module bases in `/proc/modules` (`liro` `0x5f4e0000`, `backup` `0x5f05d000`, `osal_uipc`
`0x5f046000`, `osal_utm` `0x5f042000`, `dma330` `0x5f499000`, `devno` `0x5f000000`):

| Result | Words |
| --- | ---: |
| `liro` `.text` symbol, live value = base + offset exactly | 109 |
| constant zero (no relocation), live value = file word exactly | 16 |
| undefined symbol, live value inside `backup` | 32 |
| undefined symbol, live value inside `osal_uipc` | 19 |
| undefined symbol, live value in kernel text (`0x6011xxxx..0x6025xxxx`) | 16 |
| undefined symbol, live value inside `osal_utm` / `dmm` / `dmac` / `dma330` | 7 / 1 / 1 / 1 |
| mismatches | **0** |

The task ABI from E0766 is confirmed physically: `cre_tsk` +0x04 = `liro+0x264c`, `sta_tsk` +0x18 =
`+0x29b4`, `ext_tsk` +0x1c = `+0x2a28`, `cre_sem` +0x50 = `+0x1890`, `sig_sem` +0x5c = `+0x1aa8`,
`twai_sem` +0x60 = `+0x1b40`, `cre_flg` +0x6c = `+0x37a0`, `set_flg` +0x78 = `+0x39b8`, `twai_flg` +0x80 =
`+0x3ab4`, `get_tim` +0xf8 = `+0x761c`. The camera and package `liro.ko` have the same section sizes
(`.text` 0x8204, `.init.data` 0x344, `.rel.init.data` 0x5d8, 349 symbols) but different hashes.

### IRQs that LIRO forwards to av-cam

`/proc/interrupts` lists **95** GIC lines that `liro` requests (`liro-N`): 35–38, 40–56, 58, 61–75, 77–79,
81–84, 88–94, 98, 99, 101, 102, 110, 122, 129, 130, 133, 135, 136, 139, 141–143, 150, 151, 163–168, 173,
174, 177–188, 201–205, 215, 216. Linux keeps its own lines (ticks 153/155–157, hwtimers 158–161, `xdmac`
189–196, `dm330` 115–119, `i2c` 199/200, `mmc`/`emmc` 218/221/227, `dwc3` 229, `ldec` 171, `dmpgles2` 76,
uart 120, `sircs`, `nfc`, `pmn`, `rstreq` 254, `L2` 255).

Rates over the 21.1 s between snapshots B and C. The bracket is coarse, so each rate is also
given as a ratio to the 100 Hz Linux tick (`tick0` total 3,797,010 at about 37,960 s = 100.0 Hz):

| IRQ | CPU | Rate / tick | Read as (MSC mode, no live view) |
| --- | --- | ---: | --- |
| liro-35 (`0xF3120000` input block, E0569) | 2 | 0.60 | 60 Hz |
| liro-98, liro-99, liro-101, liro-129 | 1 | 0.60 | 60 Hz |
| liro-102 | 1 | 0.50 | 50 Hz |
| liro-83 | 0 | 1.20 | 120 Hz |
| liro-202 | 0 | 0.90 | 90 Hz |
| liro-204 | 1 | 1.80 | 180 Hz |
| liro-215 | 0 | 2.40 | 240 Hz |
| liro-216 | 1 | 1.00 | 100 Hz |
| liro-84 | 0 | 7.20 | 720 Hz |
| liro-36 (CamPig `0xF3000000`, E0569) | 2 | 0 | idle (26,958 total) |

Each liro line is affine to one CPU (0, 1 or 2). CPU 3 serves none.

### MMIO ownership in `/proc/iomem`

Linux claims only `dwc3.0` `0xF0200000..0xF02FFFFF`, `uart0` `0xF2000000` and `uart3` `0xF2003000`.
`/proc/vmallocinfo` lists 14 `ioremap` windows (`mcmn_drv`, `udif_ioremap`, `ms_drv`, boot-time klog,
one 0xF5000-byte `devm_ioremap_nocache`) without physical addresses. The other pages go through the
static io table, so `/proc` cannot tell Linux from av-cam ownership for them.

## Static finding during target selection (`90d515cf…`)

The two callback loops in `entry(main)` `0x635dc9f4` read their bounds through the GOT at `0x645a21e4`.
Loop A (`+0x1d6c`/`+0xa534`) is empty (`0x63dca700..0x63dca700`). Loop B (`+0x689c`/`+0x64b8`) is a static
table of **632** Thumb function pointers at `0x63dca700..0x63dcb0e0` in the image. It is a constructor-style
array, not a runtime list, and it needs no live read. The first entries are `0x635de465`, `0x6360e605`,
`0x63610715`. The clear at `+0x2774` targets `0x635c60a4`.

## Assumptions and limits

- Service owners are inferred from address ranges in `/proc/modules` and kernel text. Symbol names of
  the externals were not matched against those modules' symbol tables.
- IRQ rates are averaged over 21 s in MSC mode. They say nothing about live-view or recording modes.
- One run, no repeat. The 7 service words beyond `+0x327` were not read.

## Next boundary

- Translate `90d515cf…` map addresses to `dd8f8d0c…` before any further live read, for example with the
  13-body signature scanner or a function-level diff. Alternatively, index `dd8f8d0c…` as the physical
  reference.
- Read the remaining 7 service words (`0x035C6400`, 0x20 bytes) and match the externals to symbols.
- Assign the 95 liro IRQ numbers to av-cam handlers through the IRQ table from E0569.
