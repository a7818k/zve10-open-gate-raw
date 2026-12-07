# E8131. SLVS receiver mode rows and the third OfSgc bank

On ILCE-6400 v2.00 the original receiver configuration at `0x637913b4` reads mode-specific descriptor bytes for both ports. Four sentinel fields are supplied at runtime. The two observed masks and the written configuration words establish a software contract for receiver programming. The association of a particular programmed window with the acceptance of an entire sensor frame remains open.

Run `python -m unittest -v tests.test_dfeout_receiver_mode_programs` from the repository root with Unicorn 2.1.4, Cortex-A9, and the original `av-cam.bin` (16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`). The first replay uses the checked four-image linkage of E8126. The formatter experiment also uses the hash-checked original kernel and 32-byte slab fixture of E8130. All measured paths return without a service stub or external kernel adapter.

## Two-port configuration

At `0x63790be0` the caller sets lookup count 19 and supplies table `0x63e12f8c` to `0x63cdde38`. In this particular caller r1 is 1. Its ordinal selects a 32-byte descriptor at `0x63e13b78 + 32*ordinal` via `0x63791164`. The test calls the original lookup for every key, passes its result to `0x637913b4` on the native controller subobject at `0x641e42a4 + 0x8c`, and compares the resulting bus transactions. The unused key 0xfe returns 0xff and triggers no device accesses. Calling all 19 keys describes what the table supports. It does not show that the named caller requested 19 keys at runtime.

| Keys in row order, hexadecimal | Both ports +0x54 / +0x88 | Both ports +0x84 |
| --- | ---: | ---: |
| 0b, 37, 2f | 0x70 | 4 |
| 68, 4e, 01, 12, 08, 66, 0a, 03, 44, 05, 07, 46, 0f, 13, 1f, 89 | 0x60 | 3 |

The native writer `0x6378ab64` selects `0xfc0f0000` for selector 1. The port stride is 0x100. For the 19 keys, the four derived mask bytes at subobject +0x8c..8f are all 0x0f. The firmware clears the two port gates at +0x50/+0x150, updates configuration and control, then writes 1 to both gates. From zero, the last four writes at the common base are 0x01000000, 0x01030000, 0x0103ff00 and 0x0103ffff.

Four 0xff fields are replaced from a runtime object. Its GOT slot at 0x645a7e8c contains 0x64040460. The pair of differentiated inputs below verifies the data flow for every row and rules out four hardcoded register constants.

| Runtime offsets in order | Destination addresses in order | Trial A | Trial B |
| --- | --- | --- | --- |
| 0x7a, 0x7b, 0x7e, 0x7f | 0xfc0f00c4, 0xfc0f01c4, 0xfc0f0074, 0xfc0f0174 | 3, 2, 15, 15 | 1, 0, 10, 5 |

The retained M-mode observation reads 0x00030003 and 0x00020002 at +0xc4/+0x1c4, and 0x000f000f at both +0x80/+0x180. The low fields agree with one test configuration. The recorded words have mirrored halves. The capture contains one operating state and no selection history. A time-correlated mode key, receiver windows and sensor packet identifiers would distinguish the wire data type, accepted lines and frame geometry.

## OfSgc bank two across the native programs

All 26 populated stock resource masks exclude bit 10 (Ofmt2). Seventeen include bit 8 (Ofmt0). Every one of the 13 original mode headers has a null instance-two script at +0x2c. A fresh replay of each of the 19 default drive-ID programs and the dedicated comparison path of E8129 gives zero writes to the entire 0xfc0af000 page. Every default program makes 27 writes to the instance-zero page at 0xfc0ad000. This includes the 19 script words in E8123.

These results answer which instance the enumerated drivers program. No observed instruction in those sequences assigns a timing value to bank two. An untouched register cannot supply a numeric initial value or exclude programming by another path. A record of a stock path enabling bit 10, or a mode-qualified observation of the bank and its producer, is needed for the outstanding bank-two timing contract.
