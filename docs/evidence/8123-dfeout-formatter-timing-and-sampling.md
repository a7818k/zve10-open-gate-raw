# E8123 — Formatter mode programs, bank bias and sampled pages

Input is ILCE-6400 2.00 av-cam.bin at 0x635c6000, 16,674,456 bytes, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Run the following on the unpacked image with Unicorn 2.1.4.

```sh
python -m unittest -v tests.test_dfeout_driver_banks tests.test_dfeout_report_operands
python -m unittest -v tests.test_avcam_s2_s2b_dfe_mmio_and_ctors tests.test_dfeout_header_slot_players_replay
python -m unittest -v tests.test_dfeout_o2e_acquire_replay tests.test_dfeout_o2e_resources_replay
```

Constructor 0x63786248 places the vtable 0x644fb008 at object +0. The third
instance stores 0xfc002000 at +4. Its accessors add offsets in the 0xad000
range. Thus 0xfc002000 is an address bias, while 0xfc0af000 is the accessed
page. With instance 2, the stock idle/status accessors inspect +0x610,
including bit 16. The script replay writes the distinct marker 0xcafe1234 to
+0x618 using an explicitly supplied instance-2 script. The real mode headers
contain no such script at +0x2c.

For instance 0, each of the 13 original headers supplies a 19-write program at
+0x24. The original slot player consumes them in order with zero stubs. The
table gives three observed output fields. Every program writes 1 at 0xfc0ad604
and 0x10000 at 0xfc0ad648. The +0x314 column distinguishes even the two
headers whose +0x620 and +0x62c agree.

| Header | 0xfc0ad620 | 0xfc0ad62c | 0xfc0ad314 |
| --- | --- | --- | --- |
| 0x6452c680 | 0x5e81012 | 0x5e71012 | 0xbde06 |
| 0x6452c748 | 0x5f00d76 | 0x5ef0d76 | 0x9fe4f |
| 0x6452c810 | 0x20001d9 | 0x1ff01d9 | 0x767f |
| 0x6452c914 | 0x1fc03fe | 0x1fb03fe | 0xfdbf |
| 0x6452c9dc | 0x1fc0263 | 0x1fb0263 | 0x97cd |
| 0x6452cb58 | 0x1fc0492 | 0x1fb0492 | 0x12275 |
| 0x6452cc48 | 0x5f802f8 | 0x5f702f8 | 0x237c6 |
| 0x6452cd10 | 0x1fc034c | 0x1fb034c | 0xd198 |
| 0x6452cdec | 0x5f00b0e | 0x5ef0b0e | 0x8351f |
| 0x6452ceb4 | 0x200055f | 0x1ff055f | 0x157ff |
| 0x6452cf7c | 0x5e8101f | 0x5e7101f | 0xbe79d |
| 0x6452d0d0 | 0x5e8101f | 0x5e7101f | 0xbe79f |
| 0x6452d1c0 | 0x20001de | 0x1ff01de | 0x77bf |

This supports DECOMPILED for OfSgc timing. The observed per-mode table
applies to instance 0. Bank-2 values observed under the supplied test
descriptor are fixture-dependent. The physical origin of bank-2 timing
during preview remains open.

The reports at 0x63951740 and 0x63951bf4 sample 120 and 162 words across
0xfc0a3000, 0xfc0a4000, 0xfc0a5000 and 0xfc0a6000. Two marker patterns
reproduce the identified address and native diagnostic argument for each
word, including the corrected 0xfc0a3988 read. Pages receive credit for their
replayed register access contracts. See the [complete operand table](8115-dfeout-formatter-report-operands.md).

The function indexed as 0x6395162a actually starts at 0x63951628. On a
warm logger it returns after exactly 22 word reads across six CamCore/ISP
pages. Each of two independent page marker patterns was returned by those
reads. No device write, import stub or external kernel stub was observed.
This routine is adjacent to the formatter dumpers but has a different
footprint.

At 0x6378a3e0, any of four nonzero readiness words at 0xfc038000 produced
one read and returned zero. A zero word generated 1,000 reads, 1,000 calls
to the modeled kernel delay at 0x001f02ac, then a diagnostic and return one.
The function is DECOMPILED because the timeout depends on that modeled delay.

The formatter input-selection contract is LOCATED through the recovered
route and enable order. For resource 0x39, 0x63781af0 updates 0xfc0a3008/301c and
the crossbar before Ifmt0 acquire clears 0xfc0a13dc, Ofmt0 writes
0xfc0ad600=1 and Mwrap writes 0xfc0a7000=1. The source selection that a
particular physical live-view session makes remains open. See the
[resource and write-order replay](8111-dfeout-o2e-resource-acquire.md).
