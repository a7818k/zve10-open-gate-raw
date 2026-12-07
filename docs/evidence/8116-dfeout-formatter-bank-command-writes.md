# E8116 — Formatter command dispatch to two banks of three registers

2026-12-02. Original ILCE-6400 2.00 `av-cam.bin`, ORIL base `0x635c6000`,
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

The command at `0x6378a460` reads the bank selector as a 32-bit word from
[r1]. For selector 0 or 1, two unsigned bytes at +4 and +5 and a 32-bit
word at +8 become three successive 32-bit stores. The last call uses a tail
branch. Replay of the original dispatch distinguishes the two banks and
establishes both argument widths and store order.

| Order | Source offset | Bank 0 store PC / destination | Bank 1 store PC / destination |
| --- | --- | --- | --- |
| 1 | +4, byte | `0x6378a41a / 0xfc0a3200` | `0x6378a426 / 0xfc0a4200` |
| 2 | +5, byte | `0x6378a432 / 0xfc0a3204` | `0x6378a43e / 0xfc0a4204` |
| 3 | +8, word | `0x6378a44a / 0xfc0a3208` | `0x6378a456 / 0xfc0a4208` |

Run `python -m unittest -v tests.test_dfeout_register_setters.RegisterSetters.test_formatter_bank_dispatch`
with the stock extraction described in E8115. The test checks the image
identity and maps the single original code page at `0x6378a000` read/execute,
two formatter pages, one receiver page, and bounded scratch/return storage.
The only executed addresses are on the original code page, with no imported
or stubbed calls. Unicorn 2.1.4 executed both selectors against triples
`(0x96, 0x3c, 0xdeadbeef)` and `(0x69, 0xc3, 0x21524110)`. Each returned
within 64 instructions and produced precisely the three expected device writes
and zero device reads. The experiment covers the two valid selectors.
The camera-side producer of these command values and their physical effects
remain open.
