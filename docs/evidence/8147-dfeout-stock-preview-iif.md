# E8147. IIF input selection and raster timing during stock preview

In the packaged ILCE-6400 v2.00 boot, the stock P-mode view programs IIF0
for 619 horizontal and 1940 vertical timing counts. Starting XAVC S HD
60p recording changes those counts to 840 and 1430. They are raster
counts, independent of the encoded clip dimensions. The second IIF bank
receives initialization writes. No observed geometry call in these two
stable intervals writes the IIF1 raster at `0xf3121220`.

## Inputs and observation

The updater ORIL SHA-256 is
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The original modules and kernel are identified in [E8128](8128-dfeout-iif-controller-and-mif-selection.md)
and [E8142](8142-dfeout-formatter-warm-boot-timer-irq.md). The QEMU board
was built from commit `005c61c0ef6f6ae615283440b4bb7be51b2c6ddd` with
the overlay from research commit `4585a3549a25eb71006425c168348d91870fd631`.
The packaged `setting.tar`, IDT and powered submicro inputs match E0786.
The logging configuration came from the a6400 WBI
(SHA-256 `a7b1aa1919c3f3273baa1e4a9ece71c620e0d755b9d9c197e49be74c4a790a44`).
The WBI media flow uses a virtual U3 SDHC card and synthetic live-view bars.
The IIF1 timing model was enabled. The observer made no guest writes.

Start the packaged movie flow with the stock 60p 50M preset. Watch the
following original entries with the repository's `inject_trace.c` observer.
In a second run watch `6375bcc8 iif_geometry_args sp 10` to capture
the stack arguments. The trace used for the write comparison has SHA-256
`a99bf49616004f74959f0a26641c550b42bafe8fb234f3dffb789f9f4763f502`.

```text
6375576c iifroot r1 20
637557c4 iifcall r1 20
6375b6d8 iifcontroller r1 32
6375c0a8 iifchild r3 32
6375bcc8 iifgeom r0 8
WSTORE f3120000 f3124000 635c6000 63dd0000
```

The stock caller at `0x637557c4` passes the controller `0x640bcab8`
and a real configuration with five consumed fields. Offsets 4, 8, 12
and 48 hold 3, 5, 3 and 2. The halfword at offset 52 is `0x48`. Its
child at `0x640bdb78` receives IIF0 base `0xf3120000`. The replay of
this call matches all 25 observed IIF stores in order, including the
shared setup at IIF1 offsets `0x100/0x110/0x120/0x20c/0x234/0x238`.

## Input selection and timing

Before the movie-button edge, 192 consecutive calls in the last sampled
16.48 seconds of preview use geometry mode 1 and (619, 1940). In an
independent 20-second interval during REC, 170 consecutive calls use mode
1 and (840, 1430). Each interval is delimited using the observer's
monotonic clock. The last IIF0 raster store before the preview RAM dump
is `0x026a0793`. The last store before the recording dump is
`0x03470595`. The corresponding files have SHA-256
`502cad4e87651fdc215ff39211beca4bb0722c72119685b0bdfed92032b27cc0`
and `311b6820796b83c63ff8c45271b91441257c4ec37a21d8264597100ea42c654d`.

The mode-1 path at `0x6375be54` chooses the low input-select bit from
the sum of the two controller counts at child offsets `0x24/0x28`.
Both snapshots hold 0 and 1. The original setter at `0x6375ba28`
sets bit 8, writes the selected low bit and preserves the supplied
bit-16 phase. During both stable intervals the actual writes to
`0xf3120038` alternate between `0x101` and `0x10101`. The last
value before each RAM sample is `0x101`, also observed on the physical
camera in the separate M-mode receipt. The geometry leaf at
`0x63cc2d2c` writes `(H - 1) << 16 | (V - 1)` to `0xf3120220`.
No electrical routing decision or successful sensor packet follows from
the modeled bar source.

```sh
python -m unittest -v tests.test_dfeout_stock_preview_iif tests.test_dfeout_iif_linked_handoff
```

Unicorn 2.1.4 executes the original controller and four geometry programs.
The configuration acknowledgement and the input bit-16 phase are explicit
device conditions. The two five-word stack descriptors use scratch storage.
For each completed program the test checks the return sentinel, absence
of service and import substitutions, and every observed IIF store as an
ordered (PC, address, value) triple. The four programs match 14, 13, 13
and 12 stores respectively. Omitting the observed active route counts and
phase gives the wrong input word even when the dimensions agree.
The bounded stock-preview programming contract qualifies as `SPEC_READY`.
Frame acceptance and the MIF handoff remain separate open questions.
The full-system trace later encountered a guest NFC exception. The two
positive observation windows end before that exception.
