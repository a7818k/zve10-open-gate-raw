# E8136 — RdcW and AIF status operands and the standalone page

ILCE-6400 2.00 `av-cam.bin`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`,
loaded at `0x635c6000`. E8126 identifies the three linked modules, warm-up
transaction and original-code fixture. Unicorn 2.1.4 executes the complete
entry point for each case. The return sentinel is `0x001ff000`. The external
adapter and service stub observations are both empty for every measured call.
Nine tests across both modules pass on the local updater contents.

```sh
python -m unittest -v tests.test_dfeout_output_units_linked tests.test_dfeout_aif_status_messages
```

| String | Entry | Observation |
| --- | --- | --- |
| `0x63ef42a3` | `0x63786568` | Slot 7 on the object constructed by `0x63786fb0` reads one 32-bit word at `0xfc0a8014` (PC `0x63cd9e1c`). The native logger receives the string in r0 and bits 1:0 in r1. |
| `0x63ef42b0` | `0x63786588` | Slot 7 on the object constructed by `0x63786fd0` reads one 32-bit word at `0xfc0a8018` (PC `0x63cd9e36`). The same mask yields 1 or 2 from the two input fixtures. |
| `0x63ef2b6a` | `0x637802d0` | AIF constructor `0x637801cc` creates the object. Values 1 and 0xfe take the non-multiple-of-eight branch. The method clears byte +9, passes the held base, instance byte and rejected argument to the native logger, and makes no MMIO access. |
| `0x63ef2bc5` | `0x63780344` | The unaligned cases similarly pass the held base, instance byte and rejected value to the native logger. The original routines form the two separate pointers at PCs `0x637802fa/0x63780366`. |
| `0x63ee98b7` | `0x637594e8` | The caller supplies channel 0, an empty first parameter block and a second block with mode 0 and nonzero words at +0x0c/+0x10. The original register calls stay within `0xf3002000`. The ordered logger arguments include channel 0, mode 0 and the word at +0x0c (0x24 or 0x55). |
| `0x63f3ded0` | `0x639b1198` | Putting mask 1 or 7 at descriptor +8 on channel 0 selects `0x639b11a8..0x639b11ba`. Native `0x63c154f4` receives the pointer, channel and mask, discards them, and returns. The caller returns -8. |
| `0x63f3dfd1` | `0x639b13bc` | A fixture at `0x6436a8d8` holds 0x345, and `0x6436ab48` holds 0x1234 or 0xffffffff. The original handle check rejects it. The discard call receives the string, channel 0, prior handle and 0x345. The caller stores 0x22b at `0x6436a8d8` and returns -3. |

The five native logger cases check CPU reads of all string bytes through the
terminator. The two stock discard cases test the argument at actual control
transfer and the enclosing return. They make no claim of rendered output.
The RAM-backed registers and invalid-handle cases describe software behavior
under the stated inputs.

## Standalone writer page

An unaligned little-endian word search over the entire stock `av-cam.bin`,
`dfe_dat.bin`, `dfe_app.bin`, `bonobo.bin` and `lif_app.bin` finds zero words
in `0xfc0e1000..0xfc0e1fff`. The replay test pins each auxiliary input
by SHA-256. The search misses addresses synthesized arithmetically.
E8104 separately reports zero matching base literals and upper-immediate
hits in the stock kernel module scan.

The retained M-mode observation in `docs/dfeout-map/live-mmio-m-mode.jsonl`
explicitly gives **offset 0x100**, length 256, zero nonzero words, and no
bus fault. It covers `0xfc0e1100..0xfc0e11ff`. The existing capture
establishes that a read of this range completed in that mode.
The two RdcW status calls above use `0xfc0a8014/0xfc0a8018`.
E8104 separately traces the stock AIF arm through `0xfc0a9200`.

The ZV-E10 reference at commit `9b5debdd5f33f18166fb347a5245ac0c3bdeb3d7`
also identifies **0xfc0a9200** for its standalone resource 0x2f route. Its
hardware header defines the base at that address. The local E0757 emulator
includes the alternate `0xfc0e1100` writer. Upstream does not thereby supply
a stock observation for the alternate address. [Pinned pipeline description](https://github.com/qn06142/zv-e10-re/blob/9b5debdd5f33f18166fb347a5245ac0c3bdeb3d7/docs/hardware/SENSOR_PIPELINE.md#L158) and [pinned hardware header](https://github.com/qn06142/zv-e10-re/blob/9b5debdd5f33f18166fb347a5245ac0c3bdeb3d7/research/device/zve10_ram_boot/cxd90057_hw.h#L312-L320).
 An identity-matched stock writer with a computed
address in the standalone page, or a retained stock trace with an attributed
transaction there, would reopen this entry. Its dashboard state remains
`UNMAPPED`.
