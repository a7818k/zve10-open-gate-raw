# E8126 — Linked OutSgc and TrsSgc register accessors

ILCE-6400 2.00, ORIL base `0x635c6000`, 16,674,456 bytes, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The original modules `osal_uipc.ko`, `liro.ko` and `backup.ko` have SHA-256
`3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567`,
`72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` and
`63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6`.
The replay uses Unicorn 2.1.4, Cortex-A9, VFP enabled. Run from the repository root:

```sh
python -m unittest -v tests.test_dfeout_output_units_linked
```

All four methods in the test module passed with the local firmware. The linked
loader builds a synthetic task environment. A separate logger warm-up visits
kernel adapter `0x001f0020` once. Every measured constructor and method returns
to `0x001ff000` with zero visits to either the external adapter range or ORIL
service stubs. The test records the complete ordered MMIO trace for each
measured method. The CPU reads and writes 32-bit words. Emulated register
initial values and object arguments are fixtures. The attached camera was
unused.

## OutSgc

`0x63780ac0` installs vtable `0x644fac90`. Instances 0/1 store
`0xfc0a7c00/0xfc0a7d00` at object +4. Index 2 preserves the prior +4 word.
These are sub-blocks of the same page as the two Mwrap instances in E8110.
Offsets below apply to **both** OutSgc bases.

| Method | Verified accesses |
| --- | --- |
| `0x63cd7956`, slot 0 | Write 1 to +0x00. |
| `0x63780a94`, slot 2 | Read +0x10 twice, write prior word OR 1. When bit 0 is already set, the original logger consumes the full string at `0x63ef2d55`. |
| `0x63cd79b6`, slot 4 | Write the byte at argument +8 to +0x1c. Inputs with high word `0xabcd` and low bytes 0, 1, 2 and 0xfe produce 0, 1, 2 and 0xfe. |
| `0x63cd7970/0x63cd7996`, slots 5/6 | Return bits 0/16 of +0x10. Both 0 and 1 tested. |
| `0x63780b00`, slot 7 | Read +0x20 twice, twice write 1 to +0x14 then read +0x18, read +0x10 twice. All returned device words match the fixtures. |
| `0x63cd79d4`, slot 1 | Clear +0x1c, clear bit 0 in +0x10, write 0 to +0x00, poll +0x10 bit 16. The ready fixture returns after one poll. E8100 separately records its bounded busy run. |

## TrsSgc

`0x63787264` installs vtable `0x644fb180`. The held words for instances
0, 1 and 2 are `0xfc000000`, `0xfc001000` and `0xfc00a000`. Device offsets
in the following table are relative to the **effective** register block
`0xfc0a1500`, `0xfc0a2500` or `0xfc0ab500`, respectively.

| Method | Verified accesses |
| --- | --- |
| `0x63cda932`, slot 0 | Clear bit 8/9/10 of `0xfc021024`, write bit 10/11/23 to `0xfc0a0000`, write 1 to +0x00. |
| `0x63cdaa10`, slot 1 | Clear +0x2c, clear bit 0 of +0x10, clear +0x00, sample +0x10 bit 16, write the instance bit to `0xfc0a0004`, set the instance clock bit in `0xfc021024`. E8102 separately records the held-busy condition. |
| `0x637871d8`, slot 2 | When enabled, read +0x10 twice and write prior word OR 1. If bit 0 is set on entry, log `0x63ef42bd`. Disabled object makes no MMIO access. |
| `0x63cda9e6`, slot 4 | Copy the nested descriptor flag at +0x10 to object byte +9, write the argument byte at +8 to +0x2c. |
| `0x63cda97e/0x63cda992`, slots 5/6 | Sample +0x10 bit 0/16, respectively. |
| `0x637872b4` | On enabled objects, bit 0 set, bit 16 set or mode bit 0 clear at +0x08 selects `0x63ef42e5/0x63ef430a/0x63ef4325`, respectively. Each rejection reads exactly the predicates through its first failure and makes zero writes. With status 0 and mode 1 the request sets +0x10 bit 0. |
| `0x63cdaae6/0x63cdab18` | Update the low and high 14-bit fields of +0x20, or the high field only. Dimensions (1125, 2000) become (1124, 1999). Both routines write the decremented high dimension to +0x24. Initial words 0 and 0xffffffff preserve the respective reserved bits. |
| `0x63787310`, slot 7 | Read +0x20, twice write 1 to +0x14 then read +0x18, set and clear +0x1c bit 0 with two read-modify-writes, read +0x28 and read +0x10 twice. |

## Diagnostic and RTTI operands

The original logger receives the four TrsSgc diagnostic pointers and the
OutSgc pending pointer directly from the methods above. A memory observer
checks reads covering every byte through the terminator. Resource lookup
`0x6377ff28` with IDs `0xff` and `0xabcd` logs `0x63ef2ad1` with the same
ID in r1, returns 3 and touches no MMIO. The native comparator `0x63ab30d4`
compares each constructor's original RTTI descriptor against equal and
last-byte-different names. It returns 1 and 0, respectively, and reads the
distinguishing byte in the original name.

| Constructor | Vtable | Descriptor | Name |
| --- | --- | --- | --- |
| `0x63780ac0` | `0x644fac90` | `0x6452c344` | `0x63ef44bc` |
| `0x63785d98` | `0x644fafa0` | `0x6452c4ac` | `0x63ef4be3` |
| `0x63787264` | `0x644fb180` | `0x6452c518` | `0x63ef4cca` |

## Boundaries

The TrsSgc instance-2 bias is a pointer component. All its observed unit
transactions go to `0xfc0ab500` plus the offsets above. For the dashboard page `0xfc00a000`, this resolves the block association
as a constructor-held bias, following the identically scoped instance-bias
entry in E8123. Every tested method either returns without a unit access or
uses the effective bank above. Direct access to the page is unobserved. The stock writers identify
the OutSgc selector byte width, source offset and destination register. A mapping
from each selector to an active downstream transport requires a stock caller
supplying the selector and an independently identified receiver for that
setting. String `0x63ef28ad` occurs once in the image. An absolute pointer or
valid PC-relative consumer for that exact address has yet to be demonstrated.

## Routing selector at the enclosing dispatcher

```sh
python -m unittest -v tests.test_dfeout_output_selector_dispatch
```

This additional linked replay starts the stock resource constructor
`0x6377fce8`. All 26 records in `0x6452c244` have identical mask words
at +0x20/+0x28, and **none** includes bits 11 or 12. Registry entries 22/23
in `0x6452c134` pair those bits with **Ofmt_Swrap** objects at
`0x641e3ff4/0x641e4058`. The original E8126 fixture constructed OutSgc
directly at the two wrapper addresses. E8146's full-system guest RAM and
the linked graph identify the actual OutSgc children at wrapper +0xc as
`0x641e3fa4/0x641e3cdc`. The corrected replay keeps both wrapper and
child vtables intact. Stock masks skip both wrappers in the loop at
`0x6377ec6e..0x6377ec8a`. [E8146](8146-dfeout-resource-mask-lifetime.md)

The earlier slot-4 interpretation in E8100 described +8 as a destination
object ID. The stock caller at `0x6377d7e8..0x6377d7fc` passes a **stack
configuration record**, built by `0x6377d318`. The builder stores the low
byte of r3 at offset +8. Immediately before this, `0x6377d788` reads the
candidate byte from the mode parameter block at +0x30. The upper nibble at
offset +0x26 in a second input can override it with 0 (nibble 1) or 1
(nibble 2). The caller's dispatcher passes the same record as r1 to every
selected unit's slot 4 at `0x6377ec84`.

With only mask bits 11/12 set in a fixture, the original constructor,
configuration builder, dispatcher and the native wrapper slot at
`0x63cd9c82` deliver input values 0, 1 and 0x97
unchanged to `0xfc0a7c1c`, `0xfc0a7d1c` or both, in that order. Mask zero
makes no write. All measured calls return with zero service/adapter visits.
This establishes the software selection and propagation path. No mapping
from these byte values to Mwrap versus RdcW0 versus AIF follows from it.
The hardware destination contract reaches `DECOMPILED`.
