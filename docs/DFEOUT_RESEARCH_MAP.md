# DFE output-path research map (Phase 0 output)

![DFE output-path progress](https://raw.githubusercontent.com/ivica00/bionz-x-research/status-assets/dfeout-status.svg)

This page is the **Phase 0 map** of a static mass-research project on the ILCE-6400
2.00 `av-cam.bin`. It covers the DFE sensor front-end and formatter output path:
formatter → `Ofmt_OutSgc`/`Ofmt_Mwrap` → `RdcW0`/AIF → IIF/MIF.

**Why:** a contributor's standalone bring-up locks the sensor link and moves the receive
counters, but the formatter latches `bof` and the armed RdcW0 stays busy with its write
pointer at the buffer base. Stock preview keeps `bof` clear and has an active Mwrap
output. The project aims to recover, from firmware alone, the **stock arming order**
(Mwrap enable, output routing, RdcW0 base/size/start) and the **meaning of the status
bits**. With those, the standalone path can be compared with stock without new
`/dev/mem` reads.

| Item | Value |
| --- | --- |
| Input (FW 2.00 updater) | `firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin` |
| SHA-256 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` (`16,674,456` B, ORIL v4 at `0x635c6000`) |
| Depends on | `avcam_indexer` map of the same image (`artifacts/analysis/avcam-map/avcam_map.sqlite`): function extents, call edges, strings |
| Generated data | `artifacts/analysis/dfeout-map/` (`dfeout_map.sqlite`, `access-sites.jsonl`, `call-chains.jsonl`, `dfeout_index_report.json`) |
| Tracked shards | [`docs/dfeout-map/`](dfeout-map/README.md) |

## Verified offline coverage on ILCE-6400 v2.00

The dashboard reaches **96.07%** (96.0729621712055 before rounding). It credits 592 of 592 register sites, 66 of 66 accessor functions, 28 of 29 pages, 460 of 477 strings and 13 of 21 research contracts as `SPEC_READY`. The remaining eight contracts have `DECOMPILED` evidence. The denominator and maturity weights are the original ones. The last accessor, `0x6378a3e0`, now completes the ready and timeout paths through the original kernel scheduler and timer interrupt using the packaged warm-boot state. [E8142](evidence/8142-dfeout-formatter-warm-boot-timer-irq.md)

| Outstanding entries | Weighted points to 100 | Evidence needed |
| --- | ---: | --- |
| 8 contracts | 3.04762 | Each requires a separate observation described below. |
| 1 page | 0.34483 | A stock writer attributed to 0xfc0e1000. The stock kernel maps this page and the retained camera sample contains 256 zero bytes. Identifying the writer still requires a stock store. [E8136](evidence/8136-dfeout-rdcw-aif-reporting.md) · [E8144](evidence/8144-dfeout-standalone-kernel-address-map.md) |
| 17 strings | 0.53459 | An original consumer for each byte address. Direct, table, suffix and PC-relative searches have positive controls. Neither the 535 retained warm-boot ranges nor two 24 MiB samples of live firmware contain a pointer to these addresses. Two further stock P/shutter and 60p recording runs read none of the 811 bytes occupied by the 17 strings. Both runs exercised known DFE diagnostic strings in the original formatter. [E8154](evidence/8154-dfeout-stock-string-read-observation.md) Computed or externally supplied references remain possible. [E8140](evidence/8140-dfeout-formatter-link-flag-and-residual-format.md) · [E8141](evidence/8141-dfeout-string-consumer-boundary.md) · [E8145](evidence/8145-dfeout-warm-boot-string-addresses.md) |

| Contract group | Established on the pinned image | Missing discriminator |
| --- | --- | --- |
| `formatter-bof-semantics` | Native link status reads bit zero and acquisition clears it. | An ILCE-6400 sequence capturing the event that latches the flag. The saved M-mode observation already has it clear, and a timed 89 s read-only trace through stock P/M live-view start keeps it 0 in every sample, so a latch needs a non-stock condition. [E8140](evidence/8140-dfeout-formatter-link-flag-and-residual-format.md) · [E8158](evidence/8158-dfeout-physical-bof-trace.md) |
| `p2s-sensor-mode-commands` | All 19 original mode-controller calls return after two supplied P2S interrupts. The serializer sends 124 + 48 register writes per mode. Two packaged boots upload 12 and 15 payloads before the first observed OfSgc0 start. [E8157](evidence/8157-dfeout-p2s-events-and-first-arm.md) · [E8148](evidence/8148-dfeout-stock-p2s-and-receiver.md) | The time the sensor applies a mode change, correlated with the first accepted frame. [E8135](evidence/8135-dfeout-sensor-mode-wire-payloads.md) |
| `slvsec-link-window`, `ifmt-rcv-framing` | All 19 native modes enable eight lanes across the two four-pair groups shown in the ILCE-6400 schematic. A separate lookup gives three format classes, one spanning multiple sensor precisions. [E8156](evidence/8156-dfeout-receiver-lane-count-and-mode-class.md) Key `0x03` uniquely fits the physical M-mode sample, with 85/85 receiver and link words matching its alternate program under the same byte-selection rule. [E8150](evidence/8150-dfeout-physical-preview-receiver-profile.md) · [E8151](evidence/8151-dfeout-preview-link-window-selector.md) | Mode-labeled packet data, window boundaries and a complete accepted frame. [E8125](evidence/8125-dfeout-receiver-and-zpd-script-words.md) · [E8131](evidence/8131-dfeout-receiver-mode-descriptors-and-formatter-banks.md) |
| `ofmt-ofsgc-timing` | Real still, 60p and HFR scripts program bank zero. The third bank receives no observed writes. | The actual timing state in bank two or the producer that sets it. [E8146](evidence/8146-dfeout-resource-mask-lifetime.md) · [E8130](evidence/8130-dfeout-crossbar-clocks-and-native-graph.md) · [E8131](evidence/8131-dfeout-receiver-mode-descriptors-and-formatter-banks.md) |
| `outsgc-routing` | The selector propagates to either or both OutSgc units. All 26 populated stock resource masks omit these selector bits. | A stock selector value linked to a separately identified destination. [E8126](evidence/8126-dfeout-output-unit-linked-accessors.md) |
| `mif-handoff` | The original still-mode sensor worker selects the secondary descriptor (1, 0, 0x2d, 0, 0). Its 15-store replay programs both MIF banks and the formatter. [E8155](evidence/8155-dfeout-stock-writer-roots.md) | A frame correlated across the MIF producer and the receiver. [E8128](evidence/8128-dfeout-iif-controller-and-mif-selection.md) · [E8135](evidence/8135-dfeout-sensor-mode-wire-payloads.md) |
| `standalone-diff-checklist` | The stock and standalone source comparison locates and ranks candidate differences. | A matched working and stalled standalone sequence on the same body to isolate the writes that are necessary. [E8129](evidence/8129-dfeout-preview-setup-and-standalone-comparison.md) |

The `preview-call-chain` contract reached `SPEC_READY`. The stock 60p transition accounts for all 355 writer instructions and 1,205 writer/address pairs. Still and high-rate capture bring the three action windows to 436 distinct writers. The manifests give their firmware callers and observed order. The startup census separately identifies 172 instructions outside the 60p action window. Native replays check the driver, worker and interrupt branches against the original image. [Writer manifests and replay evidence](evidence/8155-dfeout-stock-writer-roots.md)

Stock still, 59.94p and 119.88p first-arm sequences independently match original-code replays. The stock setup contains 791 writes for still and 345 for each movie setting. [E8143](evidence/8143-dfeout-mode-timing-and-preview-callers.md) · [Reproduction procedure](evidence/8149-dfeout-stock-mode-trace-recipe.md)

During acquisition, all 35 preview writes and all 46 recording writes match the original formatter input and enable order. IIF0 input selection and raster programming also match original-code replays during stock preview and 60p recording. [E8146](evidence/8146-dfeout-resource-mask-lifetime.md) · [E8147](evidence/8147-dfeout-stock-preview-iif.md)

The retained ILCE-6400 hardware evidence includes a 1024 × 680 live-view JPEG and independent post-RAW-still geometry at 0xf3102200. They come from different observations. Neither associates the receiver timing or BOF flag with the specific output frame. A physical ZV-E10 still trace identifies an ISP0 write and ISP1 read across the same Bayer frame while RdcW0 remains idle. That comparison supplies downstream addresses to check in a future identity-matched ILCE-6400 trace. [ILCE-6400 JPEG](evidence/0256-control-ptp-liveview-captured.md) · [ILCE-6400 post-shot registers](evidence/0755-a6400-live-tcp-10bit-hevc-raw-and-craw2-ddr-check.md) · [ZV-E10 physical handoff](https://github.com/qn06142/zv-e10-re/blob/dd362bbd514527d1148d330ee7ee811d00dfc469/research/device/zve10_ram_boot/BAYER_HANDOFF.md#stock-still-capture-through-isp-aif)

The listed gaps account for all 3.92704 outstanding percentage points. This is the coverage supported by the audited inputs and replays. A new caller, identity-matched capture or restored guest execution context can change it.

## 1. Reproduce

```powershell
.\venv\Scripts\python.exe -m tools.research.dfeout_indexer build `
    firmware\extracted_a6400\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --avcam-db artifacts\analysis\avcam-map\avcam_map.sqlite `
    --out artifacts\analysis\dfeout-map --map-out docs\dfeout-map
.\venv\Scripts\python.exe -m tools.research.dfeout_dashboard --check --out docs/dfeout-map
.\venv\Scripts\python.exe -m tools.research.render_dfeout_status --write
```

The scan covers all 58,144 candidate functions (3.02 M Thumb-2 instructions, 274,951
literal-pool halfwords skipped, 5 extents truncated at 16 KiB) in about one minute. The
build refuses an image whose SHA-256 differs from the avcam map's.

## 2. Method (`tools/research/dfeout_scan.py`)

The scan runs a bounded intra-function constant propagation over each extent. Constants
come from literal pools, `MOVW`/`MOVT`, `MOV`/`MVN` immediates, and
`ADD`/`SUB`/`ORR`/`BIC`/`AND`/`EOR`/`LSL`/`LSR` with an immediate. Calls clobber
`r0..r3`, `r12` and `lr`. At a join, only single-assignment registers and spill slots
keep their value. The scan records every load or store whose base resolves into one of
the 29 target pages or the register windows (below), with width, direction and the
stored constant. It also records a
target-page constant that only reaches a callee argument or an object field (`base`).
These sites are **static candidates (LOCATED leads)**, not runtime proof.

**Object-base origins (Phase 1, `tools/research/dfeout_objbase.py`).** Two more origins
cover registers the literal scan cannot see:

- `objbase-replay`: each class declared in `dfeout_objbase.CLASSES` (now `Ofmt_OutSgc`
  and `Ofmt_Mwrap`, see [E8100](evidence/8100-dfeout-o2b-outsgc-mwrap-object-base-census.md),
  and `TrsSgc`, see [E8102](evidence/8102-dfeout-o2b-trssgc-object-base-census.md))
  is constructed with its original constructor, and its declared methods run on the
  original bytes in Unicorn. Accesses to target pages and register windows are recorded
  per method and per instance. Each method runs with MMIO reading all zeros and all ones,
  and a written value is kept only if both runs agree. Values that come from a call's
  fixture arguments (the `TrsSgc` size setters and slot [4]) are never kept. The logger,
  the `liro.ko` lock/unlock stubs and the Mwrap pre-check are intercepted; the build
  report lists every interception and every call that did not return.
- `objbase-script`: the per-drive-mode header records come from replaying the
  original lookup `0x637899bc` for drive IDs 0..255 (13 headers,
  [E8101](evidence/8101-dfeout-drive-mode-header-lookup-and-script-players.md)). Scripts
  in the replay-verified header slots become `write` sites of the player `0x63789740`.
  Every slot is played by vtable slot [3] of one DFECore class
  ([E8108](evidence/8108-dfeout-header-slot-players.md)): `+0x00`/`+0x04`
  `Ifmt_RcvSgc`, `+0x08`/`+0x0c` `Ifmt_LnkSgc`, `+0x10`/`+0x14` `Ifmt_LnkSgcSub`,
  `+0x18`/`+0x1c` `Img_imgSgc`, `+0x20` `Nr_nrSgc`, `+0x24..+0x2c` `Ofmt_OfSgc`,
  `+0x30`/`+0x34` `Ofmt_OutSgc`, `+0x38`/`+0x3c`/`+0x44` `Ofmt_Mwrap`, `+0x48`/`+0x4c`
  `TrsSgc` and `+0x54` `ZpdPre_PreSgc`. Other pointer-referenced scripts on target pages
  are only counted (`objbase.script_leads` in `dfeout_index_report.json`). Today these
  are 18 four-pair scripts on `0xFC0A1350..0xFC0A135C`, referenced from the per-header
  `+0xb8 + 4*r2` table area, not from a slot [3] header word.

**Register windows (`dfeout_domains.REGISTER_WINDOWS`).** A window is a register block
smaller than a page with its own owning domain. It is a target range even on a page that
is not a target page, and it overrides the page's domain for the addresses it covers.
It does not add to the `pages` metric. The only windows are the three `TrsSgc` blocks
`0xFC0A1500`, `0xFC0A2500` and `0xFC0AB500` `+0x00..+0x2C`, all `O2B`
([E8102](evidence/8102-dfeout-o2b-trssgc-object-base-census.md) addendum explains the
choice). An accessor function's domain is the majority over the distinct registers it
touches.

## 3. Measured Phase 0 profile

| Metric | Weight | Denominator | Notes |
| --- | ---: | ---: | --- |
| Research contracts | 20% | **21** | The questions the project must answer (`dfeout_domains.CONTRACTS`) |
| Target MMIO pages | 10% | **29** | DfeTop, VIC, mailbox, SRAM, DrvSGC, SyncSeq, P2S, SLVS-EC, Ifmt, DFE setters, Ofmt, Mwrap, TrsSgc, RdcW0/AIF, IIF/MIF |
| Register sites | 30% | **545** | Distinct addresses read or written: 319 literal-resolved (357 reads, 127 writes) plus 226 object-base only (144 `O1B`, 80 `O2B`, 2 `O1A`; `0xFC0A0000`/`0xFC0A0004` are also literal-resolved) |
| Accessor functions | 25% | **66** | Scan derefs + base holders, unioned with avcam E4000 MMIO refs (43), plus 22 object-base methods and the script player |
| DFE-path strings | 15% | **477** | Keyword-matched strings (address + keyword only in shards) |

| Domain | Contracts | Pages | Registers | Functions | Strings |
| --- | ---: | ---: | ---: | ---: | ---: |
| `O1A` DfeTop IRQ router, mailbox & status bits | 3 | 5 | 44 | 6 | 157 |
| `O1B` Sensor timing: DrvSGC, SyncSeq & P2S | 3 | 5 | 168 | 5 | 39 |
| `O1C` Receiver: SLVS-EC & Ifmt framing | 2 | 2 | 73 | 4 | 78 |
| `O2A` Formatter core & Ofmt_OfSgc | 2 | 6 | 168 | 5 | 23 |
| `O2B` Formatter output: Ofmt_OutSgc, Mwrap & TrsSgc | 3 | 2 | 80 | 25 | 13 |
| `O2C` RdcW0 & AIF RAW DMA writers | 3 | 5 | **0** | 5 | 97 |
| `O2D` IIF/MIF handoff into the ISP | 2 | 4 | 12 | 16 | 10 |
| `O2E` Stock preview arming sequence | 3 | 0 | 0 | 0 | 60 |
| `O9R` Residue | 0 | 0 | 0 | 0 | 0 |

**Correction (2026-11-30): 44 → 43 accessor functions.** The first Phase 0 shards
listed `0x637a5c48` (396 B) in O2D with origin `avcam-mmio-ref` only, page `0xF3123000`
(MIF1), and no scan reads, writes or bases. [E5000](evidence/5000-avcam-s2c-mif-pages-and-isp-contracts.md)
already proved that this `mmio_ref` row, `(0x637a5c48, 0xf312301b)`, is a literal-pool
misdecode: it points at the `add.w r0, r4, #0x26c00` + `blx #0x63ab8098` pair at
`0x637a5df4` in the next function, `0x637a5dd4`. E5000 also names the four functions that
do access `0xF3123000..0xF3123FFF`.

An independent rebuild agrees with E5000. With `avcam_indexer index` at `75bd1751` on
this image, `mmio_ref` has no row for `0x637a5c48`. Capstone Thumb disassembly shows that
the PC-relative load which reaches `0x637a5df4` is the halfword at `0x637a5dc0`
(`ldr r6, [pc, #0x30]`). That halfword lies inside `0x637a5c48`'s own literal pool
(`0x637a5dbc..0x637a5dd3`, read by the function's six real `ldr` instructions), so it is
the pool word `0x00a44e0c` decoded as code.

The entry was removed, and O2D went from 17 to 16 functions. The other four
denominators and all per-domain contract, page, register and string counts are
unchanged. E5007 lists `0x637a5c48` as a CamPig/IIF/MIF helper. That classification is
separate from this register-accessor census and is not changed here.

### Phase 0 observations (static, ILCE-6400 2.00)

- **Mwrap and RdcW0 are only reached through object-held bases.** O2B and O2C have no
  literal-resolved register site. The `0xFC0A7000` bases appear only as constants
  stored by two short functions, `0x63780ac0` and `0x63785d98` (64 and 68 B). Those are
  constructor-like base holders for `Ofmt_OutSgc`/`Ofmt_Mwrap`. The Aif-1..4 bases
  (`0xFC098000`, `0xFC02B000`, `0xFC0A9000`, `0xFC0AC000`) come from `0x637801cc` (the
  E4003 Aif type 3/4 constructor) and `0x63780bd8..0x63780dc8`. Every register write
  happens in vtable methods that load the base from `this`. Phase 0 cannot see those
  writes.
- The Phase 0 literal scan found no reference to `0xFC0E1000`. The
  [local QEMU test](../tests/test_qemu_dfe_sensor.py) writes to `0xFC0E1100`.
  The ZV-E10 standalone runner and the original ILCE-6400 AIF arm use
  `0xFC0A9200`. The stock writer for `0xFC0E1000` remains unidentified.
  [Register evidence and upstream sources](evidence/8136-dfeout-rdcw-aif-reporting.md#standalone-writer-page)
- The same literal scan found no reference to `0xFC0A1000` (DrvSGC0),
  `0xFC0AF000` or the P2S pages `0xFC088000/0xFC089000`. In E4003
  `Ofmt_OfSgc` computes `0xFC0AF004` from `0xFC002000`.
- The literal-resolved bulk sits in the DFE register dumpers (`0x63951742`,
  `0x63951bf6`: 276 reads over `0xFC0A3000..0xFC0A6000`) and in the SLVS-EC
  setter/dumper (`0x6378a462`: 48 writes, `0x6377ddfa`: 40 reads). The DfeTop/VIC setup
  is `0x63780ed4`, `0x63782130` and `0x63780910` (19 VIC writes). SyncSeq is set up by
  `0x63786fd0`, with 21 writes.
- Direct-`BL` call chains reach a live-view/mode string from only one accessor
  (IIF accessor `0x63756bc8` ← `0x63758988`, depth 2). The arming sequence is dispatched through
  vtables and message queues, so O2E needs indirect-call resolution
  (`avcam_indirect`, vtable slots) rather than a plain call graph.

## 4. Deep research required per area (next phases)

1. **Phase 1, object-base resolution (O2B, O2C first).** For each base holder
   (`0x63780ac0`, `0x63785d98`, `0x637801cc`, `0x63780bd8..0x63780dc8`, `0x63787264`),
   find the object field that receives the base. Then find the vtable methods of the same
   class (`.rodata` vtables, see E4003 vtable `0x644fac30`) that load the field, and
   re-run the scan with `this->field` seeded. Expected result: the Mwrap/OutSgc/RdcW0
   register sites, which become the denominators for `mwrap-enable-sequence`,
   `outsgc-routing` and `rdcw0-arm-sequence`.
   - **O2B done for `Ofmt_OutSgc` and `Ofmt_Mwrap` ([E8100](evidence/8100-dfeout-o2b-outsgc-mwrap-object-base-census.md)).**
     Both keep the base at `this+4`. Replays of every vtable method give the register
     contract. Mwrap start writes DfeTop `0xFC0A0200 = 1 << (4 + id)` and then `+0x00`
     (sub 0) or `+0x04` (sub 1). Stop `0x63785ddc` writes `+0x00 = 0`, polls the status
     bit and clears `0xFC0A0204` only when the per-instance start count reaches 0.
     Per-mode configuration comes from twelve 25-write register scripts played by
     `0x63789740` (five match ZV-E10 movie scripts). The indexer now emits these sites
     (object-base origins in §2): `O2B` has 50 registers and 16 functions, `O1A` gains
     `0xFC0A0200`/`0xFC0A0204`. `TrsSgc` (`0x63787264`) and O2C are still open.
   - **Header lookup ([E8101](evidence/8101-dfeout-drive-mode-header-lookup-and-script-players.md)).**
     `0x637899bc(_, drive)` returns the 13 per-mode header records. The `Ifmt_LnkSgc`
     (`+0x08`) and `Img_imgSgc` (`+0x18`) header scripts add 144 registers on
     `0xFC0A1000` (`O1B` by page). The Mwrap script is at `+0x38` (sub 0).
   - **Header slot players ([E8108](evidence/8108-dfeout-header-slot-players.md)).**
     Every header slot is played by vtable slot [3] of one DFECore class. `+0x00` is
     `Ifmt_RcvSgc` [3] `0x63cd90ce` (35 pairs on `0xFC0A1208..0xFC0A12C0`, 13/13
     headers), `+0x24` is `Ofmt_OfSgc` [3] (19 pairs on `0xFC0AD000`, not a target
     page), and `+0x54` is `ZpdPre_PreSgc` [3] `0x63cd7c56` (12 pairs on
     `0xFC099100..0xFC09913C`, 10/13). The other slots are 0 in every header. `O1B`
     registers 168 → 215, overall 545 → 592, `LOCATED` with E8108; overall maturity
     24.71 % → 24.81 %.
   - **`TrsSgc` ([E8102](evidence/8102-dfeout-o2b-trssgc-object-base-census.md)).**
     `0xFC00A000` is only the id 2 *bias*: the constructor `0x63787264` stores
     `0xFC000000`/`0xFC001000`/`0xFC00A000` and every helper adds `0xA1500`, so the
     registers are `0xFC0A1500`, `0xFC0A2500` and `0xFC0AB500` `+0x00..+0x2C`. Start/stop
     gate `0xFC021024` bits 8..10 and DfeTop bits `0x0A`/`0x0B`/`0x17`. The constructor is
     `SPEC_READY`; the page is `DECOMPILED`. `dfeout_objbase.CLASSES` now has a `TrsSgc`
     entry, so the 30 registers (10 offsets per id) and 10 methods are `O2B`
     denominators, `LOCATED` with E8102 (register windows, §2). `O2B` has 80 registers and
     25 functions; overall maturity 6.48 % → 7.31 %.
2. **Status bits (`formatter-bof-semantics`, `dfetop-isr-source-map`).** Decode the
   17-code DFE top ISR `0x6377dc08` and the dumpers `0x63951742`/`0x63951bf6`. For each
   bit, record where it is read and which source it clears, and which strings name it
   (157 O1A strings).
3. **Per-mode tables (`drvsgc-window-per-mode`, `slvsec-link-window`,
   `ofmt-ofsgc-timing`).** Find the `.rodata` tables the setters index by drive mode
   (NLR LUT `0xFC0A1B80..BE0`, SLVS-EC window, OfSgc `0xFC0AF004..0xFC0AF64C`) and
   diff them across the 13 bodies (`signature_scanner`).
4. **Arming order (O2E).** Resolve the live-view/mode-change roots through
   `service-roots.tsv`, the command table and vtables down to the O1/O2 writers. Emit a
   golden ordered write script per drive mode and the `standalone-diff-checklist`.
   - **Start leg ([E8109](evidence/8109-dfeout-o2e-channel-start-order.md)).** The driver
     API `Start` `0x63d1fc4e` reaches the channel start routine `0x6377f1d0`, which
     starts each unit enabled in the channel mask `ch+0x28` in a fixed order: OutSgc
     (`0xFC0A7C10`), OfSgc (`0xFC0AD610..F610`), the RdcW0 AIF channel (`0xFC0A9200`),
     `Nr`, `Img`, `IfmtSub`, then `Ifmt` (`Ifmt_LnkSgc` `0xFC0A1310`, `Ifmt_RcvSgc`
     `0xFC0A1210`), `Aif` type 4 and `TrsSgc`. The output side is started before the
     input formatter. Mwrap, the DfeTop enables and the header scripts are not on this
     path, and the mode-set `0x6377d57c` writes no registers. `preview-call-chain` is
     `LOCATED`. The per-mode mask and the header-script caller are still open.
   - **Per drive mode ([E8110](evidence/8110-dfeout-o2e-resources-and-default-start-order.md)).**
     The channels are the 26 DFE resources constructed by `0x6377fce8`, each with a fixed
     unit mask. `0x637898ac(drive)` picks the default resource: 19 drive IDs map to
     `0x36`/`0x37`/`0x38`/`0x39`/`0x48`, identical to the ZV-E10 lookup. The firmware's
     table `0x6452c134` names the unit of every mask bit (13..16 are `Ofmt_Mwrap`).
     Every default resource starts OfSgc0, then (`0x38`/`0x39`) Img0, then the input
     formatter, and enables Mwrap (0,0). None starts the RdcW0 AIF channel; only the
     non-default resource `0x2f` does. `per-mode-arm-order` is `LOCATED`. Where Mwrap,
     ZpdPre and Aif type 4 channels 0/1 start was open; see E8111.
   - **Acquire ([E8111](evidence/8111-dfeout-o2e-resource-acquire.md)).** Acquire
     `0x6377f56c` (via `0x63cd64b6(type, &id)`) assigns the id, writes the DfeTop
     crossbar (`0xFC0A0150..018C`, matching the live ZV-E10 preview and `res=0x2f`
     values), then calls `vptr[0]` of every unit in the mask, in bit-table order. This
     is where Mwrap (0,0) starts (`0xFC0A0200 = 0x10`, `0xFC0A7000 = 1`), and where
     Ifmt0 stores `0xFC0A13DC` (`bof`) = 0 before the formatter `Start`. ZpdPre
     acquire writes `0xFC099100`/`0xFC098908`/`0xFC098008`, and `Start` with `flags[0]`
     starts ZpdPre first. The stock order is acquire → `Start`. Where `SetSyncParam`
     and the header scripts fall in it is still open.

5. **Replay.** Promote items to `SPEC_READY` only with original-code Unicorn replays
   (`stub_hits == []`, same harness as E4006).

## 5. Discord status

`.github/workflows/update-dfeout-discord-status.yml` follows the avcam/libmpr/libobj
pattern. It validates the shards, renders `dfeout-status.svg`, publishes it to
`status-assets`, converts it to PNG and posts or edits the Discord message. It uses the
secrets `DFEOUT_DISCORD_WEBHOOK_URL` and `DFEOUT_DISCORD_MESSAGE_ID`.
