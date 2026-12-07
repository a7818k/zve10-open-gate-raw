# E8156. The ILCE-6400 receiver selects eight lanes in all 19 mode rows

The original receiver builds an eight-bit enable mask in every populated mode. The ILCE-6400 board schematic independently accounts for the eight differential data pairs. A second native lookup distinguishes three format classes. The evidence identifies the programmed lane count and the class selected for each firmware row. The sensor packet encoding and the boundaries of an accepted frame remain open.

## Physical routing

Sony's *ILCE-6400/6400L/6400M Level 3 Service Manual*, version 1.0, January 2019, identifies the sensor as IC6001, IMX284AQL-13. On printed sheet 4-2 the IS-1027 board routes eight differential pairs through CN6002. Sheet 4-8 shows the nets at the SY-1094 connector. Sheet 4-18 terminates them at IC6300 in the following groups. This identifies the board routing. The manual supplies no mode-specific packet trace. The page references identify the edition used here. A full-file PDF checksum was unavailable. [Sensor sheet, PDF page 115](https://documents.cdn.ifixit.com/CMgAqtsSCoKQOlkn.pdf#page=115) · [Connector, page 121](https://documents.cdn.ifixit.com/CMgAqtsSCoKQOlkn.pdf#page=121) · [Receiver, page 131](https://documents.cdn.ifixit.com/CMgAqtsSCoKQOlkn.pdf#page=131)

| Board data pairs, in order | IC6300 receiver | Receiver lane numbers, in order |
| --- | --- | --- |
| D0, D1, D2, D3 | MPHY1 | 3, 2, 1, 0 |
| D4, D5, D6, D7 | MPHY0 | 0, 1, 2, 3 |

## Original-code discriminators

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Cortex-A9 Unicorn 2.1.4 executes the original Thumb instructions with the E8131 linked modules, RAM-backed registers and a bounded return sentinel. The two lane-permutation bytes at runtime-object offsets `+0x7a/+0x7b` are set to the observed pair `3,2`. [Fixture and register order](8131-dfeout-receiver-mode-descriptors-and-formatter-banks.md) · [Observed runtime configuration](8148-dfeout-stock-p2s-and-receiver.md)

For each public key, native lookup `0x63cdde38` returns the row ordinal in the 19-entry table at `0x63e12f8c`. Setup `0x637913b4` invokes `0x63791164` on subobject `0x641e4330`. On the aggregate path, every original descriptor at `0x63e13b78 + 32*ordinal` has selector zero at byte `+0x0a`. The call at `0x637911e0` passes that selector to `0x6378a9f4`. Its return value is eight. Instructions starting at `0x637911e6` construct `(1 << count) - 1`. Both PHY masks end at `0xf` and both receiver port gates at `0xfc0f0050` and `0xfc0f0150` end at one.

A separate experiment changes just the selector byte of the key-3 row in guest memory. These are controlled inputs. All five original setup calls reach the return sentinel with zero external adapters or service stubs. The two independently recorded PHY masks have exactly as many set bits as the helper returns.

| Selector | Native count | Mask at 0xfc02a04c | Mask at 0xfc02a05c |
| ---: | ---: | ---: | ---: |
| 0 | 8 | 0xf | 0xf |
| 1 | 6 | 0x3 | 0xf |
| 2 | 4 | 0x0 | 0xf |
| 3 | 2 | 0x0 | 0xc |
| 4 | 1 | 0x0 | 0x8 |

## Mode classes

The MIF setup at `0x637910d8` copies two 20-byte descriptors, from `0x63e1379c + 20*ordinal` and `0x63e13918 + 20*ordinal`. A read watch during both calls to `0x6378afec` finds accesses to other descriptor fields. The word at `+8` is consumed on a separate path. Routine `0x637914b0` selects the descriptor for the requested port and passes it to `0x63791420`, which reads the code at `+8`. Both ports agree in all 19 original rows. The other input word at `+4` is zero throughout this table.

| Mode keys, hexadecimal | Word at +8 | Native return, decimal |
| --- | ---: | ---: |
| 0b, 37, 2f | 0x2d | 10 |
| 68, 4e, 13, 1f, 89 | 0x31 | 7 |
| 01, 12, 08, 66, 0a, 03, 44, 05, 07, 46, 0f | 0x2c | 9 |

A class alone does not determine sensor precision. Keys `0x03` and `0x44` both yield class 9, with original sensor profiles 1996 × 800 at precision 11 and 1996 × 1332 at precision 12. Geometry alone is also ambiguous. At 6000 × 4000, keys `0x0b` and `0x68` select classes 10 and 7 respectively. The geometry and precision fields come from the independent profile tables used in [E8150](8150-dfeout-physical-preview-receiver-profile.md).

## Where the format class goes

The original sensor initializer at `0x63cde7ac` reaches the converter from `0x6378e85c` for ordinals 0 through 18, always using the primary table. At `0x63cde6c4` it stores the result into `0x641e4ae8 + 0x78*ordinal + 0x64`. Calling the original mode-record exporter for each public key copies the selected value to word `+0x94` of the software mode packet. The word at `+0x30` independently identifies the requested key. [Original export and request path](8153-dfeout-iif-stream-mode-publication.md)

To test causation, the regression changes only the two class words of key 3 in the guest's copies of the input tables, initializes the rows again, and repeats the native export and MIF programming. Inputs `0x2c`, `0x31` and `0x2d` produce 9, 7 and 10 at packet offset `+0x94`. All three executions reproduce the same nine ordered MMIO stores, including their PCs and full values. Six stores reach MIF0 and three reach the formatter. This identifies a software metadata path and distinguishes it from the immediate hardware programming for this mode.

## Two stock 60p captures

A stock QEMU boot from the packaged image and same-body warm-boot state independently reached all 19 class conversions and original row stores. A passive observer recorded 2,699 events in original ORIL code, including 96 pairs of MIF descriptor reads, 266 copies of sensor-row words and 2,144 copies of the three watched packet fields. The mode builder changed from key 3 to key 5 at 6.248 seconds after MOVIE. The run ended at 11.540 seconds. In an independent boot, the same transition occurred at 2.711 seconds, the original encoder entry was reached and observation ended at 11.536 seconds. That observer paired original word loads and stores on the same core, preserving a tag only if the addresses and value agreed. It followed 2,065 copies to 19 destinations. Neither observer recorded scalar consumption of the copied class within its scope. The second observer covered six aligned copy sites in the original ORIL and identified RAM aliases. Other code, unaligned copies, hardware accesses and later time windows remain outside that result.

Use the stock 60p boot and MOVIE procedure in [E8149](8149-dfeout-stock-mode-trace-recipe.md). For the positive observations, include `63791420 class_input r0 5`, `6378e860 class_result - 0`, `63cde6c4 class_store r0 1`, `638a6954 mode_builder - 0` and `639c838c encoder - 0` in the public call observer's watch file. The two broader memory-observer receipts are local. Their normalized event hashes, with host timestamps omitted, are `f70c4e8c5449356d83341cc7777baf0bae8b1806313f7d686047ff0aabe1da25` and `75b737bad4ea1c303b1d6b15005e5e7748a1f298bee8bed90e300c9ba57382a6` respectively.

## Physical measurement still needed

The primary receiver diagnostic reads the two header-status words at `0xfc0f00c0` and `0xfc0f01c0` for arguments 9 and 10 of report `0x63ef23dd`. Both words were zero inside the two successful 256-byte reads in the retained physical M-mode sample. That sample carries no packet header or frame identifier. It cannot resolve the wire interpretation of these three class codes or identify a completed frame. [Original diagnostic reads](8117-dfeout-receiver-report-and-register-accessors.md) · [Physical receipt](../dfeout-map/live-mmio-m-mode.jsonl) · [Window comparison](8151-dfeout-preview-link-window-selector.md)

For a discriminating capture, keys `0x03` and `0x44` provide an explicit comparison. Hold the firmware identity and class fixed, label the active key, and correlate the captured line payload length and active pixel count with the frame-start, frame-end and line-valid indications. Key `0x05` is a same-class, same-precision control with different height. A receiver implementation for Sony SLVS-EC illustrates how the packet header supplies the line and frame indications. The ILCE-6400 assignment still needs its own observation. [Microchip receiver guide, packet layout](https://www.microchip.com/content/dam/mchp/documents/FPGA/ProductDocuments/UserGuides/polarfire_fpga_slvs_ec_user_guide.pdf#page=7)

Run the firmware regression from the repository root with the matching updater available. A real-image run executes each case without skips.

```sh
python -m unittest -v tests.test_dfeout_receiver_lane_format tests.test_dfeout_receiver_mode_programs
```
