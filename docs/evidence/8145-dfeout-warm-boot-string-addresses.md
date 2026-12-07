# E8145. Outstanding DFE literal addresses in the packaged warm-boot image

The ILCE-6400 v2.00 updater includes a saved kernel and process-memory image
in `nflasha5`. It provides a second place to look for pointers initialized
at run time. The input SHA-256 is
`19a702b030306a32f4287131da314e5c89d66163997f0f9a23b0967981b0001b`.
The original ORIL used to identify the seventeen literals has SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -m unittest -v tests.test_dfeout_wbi_string_addresses
```

The test decodes all 644 WBI1 sections using the project decoder. It joins
adjacent physical regions and checks every byte alignment, including words
that straddle adjacent sections. Its 535 disjoint physical ranges contain
145,162,240 bytes. All four known positive-control address values occur,
at ten positions in total. These are byte matches. None alone identifies a
running consumer.

No retained range contains a little-endian 32-bit pointer to any of the
sixteen [E8141 addresses](8141-dfeout-string-consumer-boundary.md) or the
[E8140 TrsSgc address](8140-dfeout-formatter-link-flag-and-residual-format.md).
The entire ORIL load interval, PA `0x035c6000..0x045ace98` (exclusive),
falls in a hole. The observation applies to this saved state. Another mode,
an omitted page or an address formed in registers could still supply an
original consumer. All seventeen entries keep their existing maturity.

## Running ORIL memory

Two independent packaged-QEMU boots fill the WBI gap for the running firmware.
A 24 MiB physical sample starting at `0x035c6000` covers the entire ORIL
image and adjacent runtime storage. One sample comes from P-mode preview,
the other from an active 60p recording with the idle NFC input. Their
SHA-256 identities are recorded in the test. Each contains the same ten
positive-control pointer matches and zero matches for the seventeen
outstanding addresses. These point-in-time samples cannot rule out pointers
held in registers, other guest memory or a different firmware path.

## Original diagnostic arguments during preview and movie startup

A third packaged-QEMU boot recorded argument registers at five original
sinks while starting stock preview and pressing MOVIE. The observer used
the passive plugin and media setup from [E8149](8149-dfeout-stock-mode-trace-recipe.md),
with the following watch file. The last address marks encoder entry.

```text
6393ff0c log0 - 0
637645e0 log1 - 0
63b1d2ec log2 - 0
63c154f4 discard - 0
63abea24 format - 0
639c838c encoder - 0
```

The local `formats/trace.txt` SHA-256 is
`aa481f8dbfcf6d0c4f2ac21bab0531676b38950109fac94077be3ef09b7e1ad9`.
The formatter received 1,587 calls (argument r2), the first logging wrapper
received 767 (r0), and the discard function received 600 (r0).
The other two wrappers had zero visits. After MOVIE, the observer recorded
788 formatter calls, 36 first-wrapper calls, 189 discard calls and one encoder
entry. Three known DFE addresses (`0x63ef3414`, `0x63ef360e`, `0x63f46f63`)
accounted for 1,426 of the 2,954 argument observations, counting wrapper and
formatter visits separately. None of the seventeen outstanding addresses
appeared in registers r0 through r8 at any of the five sinks. Other modes,
other consumers and paths that build text in temporary storage remain open.
