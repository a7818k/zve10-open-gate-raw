# E8141. Sixteen indexed literals without an identified stock consumer

The ILCE-6400 2.00 ORIL image, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`,
contains the following complete, NUL-delimited values. The absolute-pointer
and bounded code searches below yielded no producer for these addresses.

| Shard | String VAs |
| --- | --- |
| O1A | `0x63ee5aa7`, `0x63ef2439`, `0x63ef5dc6`, `0x63ef5e3b`, `0x63ef5f12`, `0x63ef5f5a`, `0x63efa4f9`, `0x63f094da`, `0x63f1673f`, `0x63f167b0`, `0x63f493a4` |
| O1B | `0x63ef59ef`, `0x63ef5a98` |
| O1C | `0x63efa018` |
| O2D | `0x63eea666` |
| O2E | `0x63ee9f30` |

Run `python -m unittest tests.test_dfeout_unresolved_string_operands -v`
with the stock image installed. The test scans every byte alignment in
the entire image for each absolute little-endian pointer. It also examines
every halfword position from `0x635c6000` through `0x63dca6ec`
for Thumb 16-bit and signed-displacement
32-bit PC-relative literal loads into registers 0 through 12. It pairs
each load with a potential `ADD Rd, PC` within 16 KiB, checks the exact
target address, and searches for a direct path of at most 256 instructions
that preserves the register. Capstone 5 decodes register writes and
branches. Indirect control flow, call returns and arithmetic requiring
another register fall outside this path search. All four absolute-pointer
controls and all five independently replayed PIC controls were found.
The control VAs and all sixteen searched VAs are in the test.

The original scan stopped at `0x63dc7280`, inside a Thumb routine.
Extending the search to the exclusive end `0x63dca6ee` added 13,422
bytes and found no additional operand for the sixteen targets. The
terminal ARM exception-index record at `0x640395e8` holds
`(0x7fd91106, 1)`. Its signed 31-bit displacement resolves to
`0x63dca6ee`. Two bytes of padding and two eight-byte interworking
veneers follow before the constructor pointer table at `0x63dca700`.
As an independent check within the added interval, Cortex-A9 Unicorn
executes the original dispatch at `0x63dc746c`. Inputs zero through four
select `0x63dc747a/7482/7486/748e/7496` via the Thumb branch table.
Input five takes the default at `0x63dc749e`. Each replay stops at the
selected destination with no stubbed calls.

The image's `string_ref` index also has zero rows for each target,
including the base-propagation and table resolvers. Reproduce this lookup
after rebuilding the index with the pinned image by querying
`SELECT via, function_va, site_va FROM string_ref WHERE string_va = ?`
for each VA. The independent [E3006 search](3006-avcam-s1b-vef-abt-and-tag-function-closure.md)
previously reported the same absence for `0x63ee5aa7` using its
768-byte PIC window.

The static checks do not prove dead code. An executed stock consumer
forming one of these addresses by another route, for example a descriptor
populated at runtime or a pointer carried through an indirect call, would
reopen that specific entry. Creating a caller or supplying the desired
VA as an argument would bypass the missing producer. This record leaves
the sixteen maturities unchanged.
