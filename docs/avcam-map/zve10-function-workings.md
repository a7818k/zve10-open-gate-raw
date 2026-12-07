# ZV-E10 function workings and ILCE-6400 cross-build notes

This note covers the six entries in [the cross-build name table](zve10-function-names.tsv).
The [map README](README.md) pins both `av-cam.bin` images and describes the
address matching. Addresses below are Thumb entry VAs with bit 0 clear.
The ZV-E10 evidence includes disassembly and bounded execution of original
instructions. The ILCE-6400 2.00 evidence is static and applies to the updater
image. Camera timing, signal polarity, and pixel transfer require runtime
evidence for the relevant camera build.

## GPIO bit writer

`IMG_gpio_0xfc029020_set` (ZV-E10 `0x63d232c0`, a6400 `0x63cd6750`) accepts
an unsigned pin in `r0` and a value in `r1`. It returns zero for both valid
and out-of-range pins. Pins 0 through 31 select `bank = pin >> 3` and
`bit = pin & 7`. The wrapper forwards `value ^ 1` to its callee. Bank 1
uses a separate XOR instruction and jumps past the common XOR. The callee
clears the selected bit for a nonzero forwarded value and sets it for zero.
The resulting register operation is a read–modify–write at
`0xfc029020 + 4*bank`. For inputs 0 and 1, the resulting register bit equals
the input. The remaining bits are preserved. An out-of-range pin returns
without a register write.

On the ZV-E10, bounded replay checked the first and last pin in each bank
with values 0 through 3 and checked that pins 32 and `0xffffffff` write
nothing. For the a6400, the relocated call at `0x63cd6788` reaches
`0x63cd7180` and then `0x63cd7134`, which implements the same branch and
word update. A caller may use this operation to select a sensor GPIO mode.
The pin's board assignment and the meaning of each bit value for the pad
remain open. [Related a6400 register analysis](../evidence/0601-av-cam-sigitp-bayer-detail-and-pqd-stage-map.md)

## Timer configuration and ZPD trigger

For the two timer leaves, `r0` supplies a register base, `r1` the channel,
and `r2` the new field value. Set `C = base + 0x200 + 0x80*channel`.

| Name | ZV-E10 VA | a6400 VA | Instruction-level operation |
| --- | --- | --- | --- |
| `DfeTimer_ch_mode_bits12` | `0x63d261ec` | `0x63cd6c24` | Replace bits [2:1] at `C` with `r2 & 3`. |
| `DfeTimer_ch_ctrl204_bit0` | `0x63d2623c` | `0x63cd6c74` | Replace bit 0 at `C + 4` with `r2 & 1`. |
| `DfeZpd_trigger_bit0` | `0x63d26f3c` | `0x63cd7984` | Replace bit 0 at `r0 + 0x10` with `r1 & 1`. |

All three leaves read and update a 32-bit word, preserving the other bits
in the value they write. The ZV-E10 replay covered timer channels 0, 1, and 3
with values 0, 1, 2, 3, and 7 against a seeded register image. The ZPD leaf
was exercised with values 0 through 3 and a supplied base of `0xfc099100`.
That fixture demonstrates the write at `0xfc099110` for that base. It does
not establish the effective base at every caller.

The ZV-E10 controller `DfeZpdCtl_trigger` at `0x63d2702e` tests the byte at
`this + 0x14`. If it is zero, the function returns. Otherwise it calls
vtable slot `+0x08` on the child at `this + 0x10` and then the same slot on
the child at `this + 0x0c`. The original child vtables at `0x64588c08` and
`0x64588c68` resolve those calls to the timer at `0x637a3ad0` and ZPD at
`0x637a44a8`, respectively. The ZPD method reads bit 0 and uses the leaf
with value 1. The controller makes both calls in order without branching on
the first child's return value. Bounded replay with flag bytes 0, 1, and 2
used original vtables and intercepted child entries to verify dispatch
order. That check ends at the child entries.

On the a6400, the controller at `0x63cd7a76` has the same software gate and
call order as the ZV-E10 controller. The controller vtable address point
`0x644facc0` places the trigger at `+0x08` and the header method at
`+0x0c`. The header method calls timer setup `0x63cd6de8` with trailing
arguments 0 and 1. That setup reads the base from the timer object at
`+0x04` and the channel byte at `+0x08`. It clears bit 0 at `C + 4`,
writes 1 into bits [2:1] at `C`, and clears bit 4 at `C`, in that order.
This suggests a configure-then-trigger sequence shared by the two models.
A runtime trace is needed to identify the a6400 children for a selected
mode and determine which MMIO transition and IRQ, if any, follow the
trigger. The software guard and the bit writes alone cannot establish
frame delivery.

## ZpdPre descriptor arithmetic and routing

`DfeZpdCtl_compute_window` (ZV-E10 `0x63d27158`, a6400 `0x63cd7ba4`)
computes ten 32-bit descriptor words in memory. The ZV-E10 header method
`0x63d271aa` reads a pointer from the selected mode owner at `+0x58`.
In the table below, `a` through `f` are consecutive halfwords at offsets
`0x00` through `0x0a` in that record. The caller loads `c` and `d` as
signed and the other four as unsigned. It passes `this, a, b, c` in
`r0..r3` and `d, e, f, out` on the stack. The builder stores
`p = 2*(a*d + c)` at `this + 0x18` and uses `n = a*b`.
The results below wrap to 32 bits.

| Output offset | Value |
| --- | --- |
| `0x00` | `p - 0x60000` |
| `0x04` | `0x20` |
| `0x08` | `2*(n - 16)` |
| `0x0c` | `1` |
| `0x10` | `-2*n` |
| `0x14` | `(e >> 4) - 1` |
| `0x18` | `2*(a - n - e)` |
| `0x1c` | `f - 1` |
| `0x20`, `0x24` | `0` |

The ZV-E10 header method passes the descriptor to `0x63d264ac` at call site
`0x63d271e6`. Four archived original-code traces (sensor IDs `0x05`,
`0x07`, `0x1f`, and `0xb5`) reached that site with bank `0xfc098000`,
port 1, and words `fffa0000 20 c9c0 1 ffff3620 5e ffff3620 10 0 0`. The same
trace found zero writes in the `0xfc0ac000` bank during header and parameter
setup. That separates this descriptor from the two movie AIF channels
under investigation in those modes. The traces used RAM-backed MMIO.
[ZV-E10 findings](https://github.com/qn06142/zv-e10-re/blob/9b5debdd5f33f18166fb347a5245ac0c3bdeb3d7/research/firmware/zve10-session-2026-11/movie-bayer-audit/RAW-GEOMETRY-FINDINGS.md)
[Trace receipt](https://github.com/qn06142/zv-e10-re/blob/9b5debdd5f33f18166fb347a5245ac0c3bdeb3d7/research/firmware/zve10-session-2026-11/movie-bayer-audit/native-dfe-geometry-diagnostics.json)

The a6400 header at `0x63cd7bf6` also reads six halfwords through
`owner + 0x58` with the same signedness, calls the byte-identical builder,
and passes its stack output to `0x63cd6ee4` at `0x63cd7c32`. The writer
reads the descriptor and obtains the bank and channel from the child.
This supports a corresponding ZpdPre setup path. Identical arithmetic
predicts identical words for identical input records. Bank `0xfc098000`,
port 1, the ZV-E10 input values, and any transfer completion remain
unverified for a selected a6400 mode. A trace at the writer entry would
test the predicted record-to-descriptor mapping and identify the selected
bank and port before interpreting any frame or IRQ behavior.

## Offline verification

Rizin disassembly used `rizin -q -a arm -b 16 -m 0x635c6000 <av-cam.bin>`.
For each VA in the TSV, `pd` shows the instruction path. `af` followed by
`pdg` on the GPIO wrapper, controller, and builder provides a second view
of the branches and data flow. Signedness in the descriptor is taken from
the header's `ldrh` and `ldrsh` instructions.

The new ZV-E10 checks ran under Unicorn 2.1.4, with the original image
mapped at the ORIL base and fixtures for register memory, stack, and object
fields. Each direct call had a 256-instruction bound and had to reach its
sentinel return. In addition to the leaf and dispatch cases above, the
builder was checked against the arithmetic table with the following
`(a, b, c, d, e, f)` vectors. The first reproduces the archived descriptor.
The second and third exercise signed inputs, truncation, and 32-bit wrap.

- `(1520, 17, -1520, 1, 1520, 17)`
- `(48, 5, -7, -2, 63, 0)`
- `(65535, 65535, 32767, -32768, 0, 65535)`
