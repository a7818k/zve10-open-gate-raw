# E8130. DFE clock selection, crossbar and native graph construction

The ILCE-6400 v2.00 graph initializer returns through original code, including 70 allocations in the stock kernel. The crossbar commits fifteen words for each of the five stock default resources and for the comparison resource 0x2f. The original DrvSgc reporter dispatches through the two constructed objects.

## Reproduction

Run `python -m unittest -v tests.test_dfeout_dfetop_linked` after extracting the local 00016147 updater. The five tests use Unicorn 2.1.4, Cortex-A9, the 16,674,456-byte ORIL at 0x635c6000 with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, and the same three checked kernel modules and warm logging fixture as [E8126](8126-dfeout-output-unit-linked-accessors.md). Every measured call returns to 0x001ff000 with zero visits to the external adapters and service stubs. The logger warm-up and initial module setup precede measurement.

## The initialization entry and its two reporters

In the four-image control, 0x63780ed4 returns with 70 visits to modeled kernel service 0x001f02a8. Identification of the module relocation and the stock kernel symbol table resolves this service to `__kmalloc`, VA 0x601b0a54 in `vmlinux.bin`, SHA-256 `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707`. The test applies the ARM branch relocation at 0x001211f4 to a nearby executable alias of the identical kernel bytes, and places kernel globals at their linked addresses. The stock 32-byte size class starts with 100 distinct modeled free objects. CPU zero's local cache lock is held by the current modeled task at depth one. All 70 requests for 24 bytes execute the original allocator. The cache count falls to 30 and the final lock depth is one. There is no MMIO in this initializer. This experiment establishes the initialized graph on an already linked runtime. It does not measure a kernel boot or allocation refill.

At 0x641e3e08 and 0x641e3de4, the original vtable is 0x644fac60. Slot seven points at 0x63780910. For unit 0/1 its 13 word transactions use 0xfc0a1100/2100, respectively. Relative offsets in order are R20, W14=1, R18, W14=1, R18, R1c, W1c=set bit 0, R1c, W1c=clear bit 0, R28, R10, R10, R2c (hex). Two complementary patterns verify both the sampled values and bit preservation. The original reporting call and both virtual status methods return.

## Clock and interrupt registers

0x63782130 polls 0xfc021050, 54 and 58. Each ready word requires one read. Holding all three at zero gives 1,002 reads of each, a native diagnostic for each timeout and a normal return. After a zero reset, the input-to-word mapping at 0xfc021014 is 0x48→0x111, 0x6c→0x222, 0x90→0, 0x36→0x333 and 0xff→0x333. These clock inputs are distinct from the crossbar resource IDs below.

Adjacent leaf routines fall inside the broad indexed span of 0x63782130. They have separate entry and return instructions. Readers at 0x6378224c/70/94 and writers at 0x63782258/7c/a0 access 0xfc0a0018/24/30. Two different 32-bit markers round-trip on each. 0x637822ac/bc write a single shifted bit to 0xfc0a0000/0004, including a zero result for shift 32. At 0xfc0a0200/0204 the two Mwrap masks use shifts 4/5. Inputs 0, 1 and 0x1234 reproduce all four resulting stores.

## Crossbar order and formatter input

The routed object at 0x641e40e8 is the one passed by the resource acquire path to 0x63781af0. With r1 set to the resource ID and r2=1, fifteen words are read and written in ascending order at 0xfc0a0150..018c, omitting 0x16c. The table gives all nonzero crossbar writes over a zero fill. Every other word in the sequence is written zero.

| Resource | Offset = value, hexadecimal | Formatter writes before crossbar stores |
| --- | --- | --- |
| 0x2f | `0x154=0x40000000`, `0x180=0x10000` | none |
| 0x36 | `0x150=0x2000000`, `0x178=0x20000` | none |
| 0x37 | `0x150=0x2000000`, `0x178=0x20000` | clear bit 16 at 0xfc0a3008, write 1 at 0xfc0a301c |
| 0x38 | `0x150=0x40000`, `0x15c=0x2000000`, `0x160=0x20400`, `0x164=0x8000000`, `0x178=0x100000`, `0x184=0x80010` | none |
| 0x39 | `0x150=0x40000`, `0x15c=0x2000000`, `0x160=0x20400`, `0x164=0x8000000`, `0x178=0x100000`, `0x184=0x80010` | clear bit 16 at 0xfc0a3008, write 1 at 0xfc0a301c |
| 0x48 | `0x150=0x2000000`, `0x178=0x20000`, `0x17c=0x80000` | clear bit 16 at 0xfc0a3008, write 1 at 0xfc0a301c |

The regression pins complete ordered (PC, access kind, address, width, value) digests for every resource over both zero and 0xa5a5a5a5 fills. The register accesses and conditional selection for the enumerated resources are reproducible. The resource and signal source actually selected in a particular physical live-view session still need a correlated observation. The static label of a field and the software write do not establish its electrical effect.
