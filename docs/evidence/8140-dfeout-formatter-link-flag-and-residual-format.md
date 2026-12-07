# E8140 — Link-formatter flag provenance and residual TrsSgc diagnostic

ILCE-6400 2.00, original ORIL code at `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
E8126 identifies the three original linked modules, initialization and
measurement boundary. The original loader `bin/im.elf` has SHA-256
`866729eb0bc1e6f5aba04d8bf8e45491985afe89a078ccb106a1ce2476865225`.
Unicorn 2.1.4 and pyelftools were used. Four tests passed on the local updater:

```sh
python -m unittest -v tests.test_dfeout_link_flag_observations
```

## Which flag is reported and who clears it?

The native constructor `0x63783b84` selects `0xfc000000` or `0xfc001000` for
Ifmt_LnkSgc 0 or 1. Slot 7 (`0x63783bcc`) calls `0x63783adc`, whose load
at `0x63783ade` reads an entire word at bias +0xa13dc. It takes bit 0 and
passes it as the last format argument (stack +0x14) to the live original
logger at `0x6393ff0c` with format address `0x63ef343c`. Both instances
report 0 for 0x12345678 and 1 for 0x12345679. This places the diagnostic
field at **0xfc0a13dc bit 0** or **0xfc0a23dc bit 0**.

In slot 0, `0x63cd8666` sets r1 to zero. The tail branch at `0x63cd866c`
reaches `0x63783aec`. The store at `0x63783aee` writes a full 32-bit zero
to the corresponding word after the unit-enable write. The register fixture
clears on that store. The enclosing stock resource-acquire replay in E8111 and
E8129 establishes its position before channel start. Every measured call
here returns to the sentinel with zero external adapter and service stub
visits. This proves CPU store and reporting behavior. The modeled register
bank supplies the initial bit value.

## What the camera and application records establish

The retained a6400 M-mode windows have file SHA-256
`062a2a6bdd8aa95346edb44d7cc2cf3fd5742de05f6634f0eef1fc239040916f`.
A bounded lookup checks that a queried word lies in a successfully sampled
window before interpreting a missing sparse word as zero.

| Address | Retained word |
| --- | --- |
| 0xfc0a13dc, Ifmt_LnkSgc 0 | 0 |
| 0xfc0a112c, separate DrvSgc field | 0x00010001 |
| 0xfc0a7000, Mwrap0 local enable | 0x00010001 |
| 0xfc0a9200 / 0xfc0a9210, RdcW0 AIF arm / cursor | 0 / 0 |
| 0xfc0ad64c, separate Ofmt field | Outside those windows |

The retained a6400 sample contains no transition of the link flag. The
records at these addresses are separate read windows. A single enable
word cannot show a moving counter. The snapshot has no frame marker or
consumer-stall timestamp with which to order a potential latch event.

The application-partition search covers all 223 ET_EXEC/ET_DYN files in
`nflasha15_unpacked`, including `im.elf` and `libObj.so`. None of their
loadable segments contains an unaligned little-endian word equal to the two
link registers, the Ofmt flag register, the ORIL format pointer, or the Thumb
pointer to its sender. A relative offset of 0xa13dc alone appears as data in
`viewUnified3.so`'s relocation section at VA 0x98e0. Computed addresses, IPC,
kernel modules and runtime events are outside this literal test. No causal
im.elf notification follows from these results.

On the **ZV-E10**, one saved experiment first observed receive active at
9,947 µs, writer busy at 10,057 µs and the link flag at 10,067 µs. A separate
intervention removed bridge bit 4 while stock preview was running. Mwrap0's
counter stopped and the flag latched while the RdcW0 writer remained idle.
The bridge state changed again during the subsequent 43 ms, and the camera
lost connectivity after the recovery attempt. These different-body
observations support loss of the output consumer as a hypothesis. They do
not discriminate overflow, frame end or consumer backpressure on ILCE-6400.
The vendored report is pinned by repository commit `5ae6d6d4` and SHA-256
`0d6a5edeb0e786ade14e2b24569dc1efcfadb4cdcecaf1d692a4c94eeca46573`.
[ZV-E10 timing and gate observations](../../research/zve10/docs/hardware/SENSOR_PIPELINE.md#218-link-formatter-flag-and-writer-stall).

`formatter-bof-semantics` stays `DECOMPILED`. An identity-matched transition
trace that distinguishes frame edge, incoming activity, downstream progress
and the flag would settle the remaining causal question.

## Does the unmatched O2B format have a suffix reference?

`0x63ef28ad` starts immediately after a NUL and has 28 bytes before its
terminator at `0x63ef28c9`. Its complete terminated sequence occurs once.
For every byte from the start through the terminator, the entire image contains
zero little-endian 32-bit matches for the absolute address, the offset from
the ORIL base or the signed displacement from GOT anchor `0x645a21e4`.
This includes unaligned pointer positions. The bytes are omitted here.

For Thumb instructions throughout `0x635c6000..0x63dd5fff`, the test also
checks 16-bit PC literal loads and positive/negative 32-bit PC literal loads
followed within 96 bytes by a same-register PC addition. No candidate forms
the start or an interior address. The adjacent string at `0x63ef28ca` is a
positive control: the test recovers literal load `0x6377ef6e` and addition
`0x6377ef70`. A propagated register, alternative instruction sequence or
a dynamically computed pointer could escape this scan. The O2B string stays
`UNMAPPED` pending an original consumer.
