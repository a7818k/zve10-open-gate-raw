# E8121 — P2S payload and sequencer banks on both DFE channels

A table at 0x63e1225c explains why the literal-access index finds neither P2S
page in the accessor. At 0x6378b544 the original routine indexes a row of
three absolute addresses using `12 * r2`. The indexed function key 0x6378b546
omits the first literal load. Caller 0x6378b3f4 branches to the real entry
at 0x6378b438.

| Selector | Payload base | Control base | Status/control base |
| --- | --- | --- | --- |
| 1 | 0xfc088300 | 0xfc088e00 | 0xfc088f00 |
| 3 | 0xfc088300 | 0xfc088800 | 0xfc088900 |
| 4 | 0xfc089300 | 0xfc089800 | 0xfc089900 |

For lengths 0, 1, 255 and 256 the routine returns one. Store 0x6378b562
writes each successive input byte as a full zero-extended word at payload
base + 0x40 + 4*i. With length 257 it returns zero before any device write.
Length zero returns one with no device write.

At 0x6378b578 the first input is written to the control base. A value of two
also writes 1, 0, 1 in order at control +8. Helpers 0x6378b59c and 0x6378b5c0
set bit 0 of status/control +4 and respectively clear or set bit 0 of +8.
The getter at 0x6378b600 returns this latter bit. Mixed initial words verify
the preserved bits independently on each of the three rows.

## Reproduce

ILCE-6400 2.00 ORIL at 0x635c6000, 16,674,456 bytes, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Run with Unicorn 2.1.4 and the unpacked image.

```sh
python -m unittest -v tests.test_dfeout_p2s_table
```

The test checks ordered direction, address, width, value, guest return and
instruction addresses. Both MMIO pages are fixture RAM. Every executed PC
belongs to the original transfer or control helpers. There are zero stubs.
The two page entries are SPEC_READY for these software contracts. The
sensor-mode command contract is LOCATED. The stock byte sequence that puts
each sensor mode into operation and its timing relative to formatter start
remain open.
