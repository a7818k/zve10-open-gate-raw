# E8146. OutSgc resource masks during acquisition, parameter setting and disposal

The ILCE-6400 v2.00 resource constructor supplies 26 masks. None selects
OutSgc. This replay measures whether acquisition or mode parameter-setting
can add either OutSgc bit, and searches the packaged warm-boot state for an
initialized selector. The earlier forced-bit replay established that the
generic dispatcher can reach the selector. [E8126](8126-dfeout-output-unit-linked-accessors.md)

## Inputs and reproduction

```sh
python -m unittest -v tests.test_dfeout_output_resource_masks
```

The test uses the hash-checked ORIL, LIRO, OSAL and backup module inputs of
the linked fixture. The original kernel SHA-256 is
`12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707`.
The original `nflasha5` SHA-256 is
`19a702b030306a32f4287131da314e5c89d66163997f0f9a23b0967981b0001b`.
[Linked input identities](8110-dfeout-o2b-mwrap-spec-ready.md)

## Original resource operations

For each resource the test creates a fresh ARM Cortex-A9 instance with
the primed CPU-0 slab from E8130. It additionally resolves the two LIRO
`R_ARM_CALL` relocations at text offsets `0x4748/0x4758` to kernel
`memcpy` at `0x60258b80` through the nearby original-code alias
`0x01158b80`. In an earlier run without the second relocation, acquisition
visited the external adapter at `0x001f0058` on resource `0x3b`. The two
targets are checked against the ELF relocation symbol and kernel kallsyms.
The fixture retains its warm initialization and uncontended lock assumptions.
Each measured call has a five-million-instruction bound. [E8130](8130-dfeout-crossbar-clocks-and-native-graph.md)

Original acquisition `0x63cd64b6` returns 0 for each resource. Beginning from
each acquired state, the test independently calls parameter setter
`0x63d1fc34` with each of the 19 public drive-mode representatives in the
E8129 sequence manifest. Public input flags are `0x101` and the scratch
parameter block starts zero. The test restores CPU state and all guest-written
pages between cases. The matrix includes explicit non-default resource/mode
pairings as probes. [Mode representatives](manifests/8129-dfeout-driver-sequences.csv)

| Observed outcome | Count |
| --- | ---: |
| Parameter setters returning 0 at the caller sentinel | 452 |
| Boundaries at PC `0x63cd7c0e`, unmapped 16-bit read at address 6 | 42 |
| Mask writes during acquisition or the measured parameter paths | 0 |
| Selector slot `0x63cd79b6` entries or writes to `0xfc0a7c1c/0xfc0a7d1c` | 0 |
| Disposals returning 0 and restoring the original mask | 26 |

The 42 stops are exactly the 14 masks with ZpdPre bit 20 set paired with
public IDs `0x0a`, `0x0f` or `0x2f`. The missing input at that read remains
unmodeled. No suffix of those calls contributes evidence. All 26 acquisitions,
452 returning parameter calls, 42 stopped prefixes and 26 disposals had zero
external-adapter and service visits. Constructor warmup precedes measurement.

The disposal at `0x6377f3d4` reads the baseline at resource +0x20 at PC
`0x6377f52c` and writes it to the live mask at +0x28 at PC `0x6377f530`.
This is the sole write to the live word across each measured lifetime. The
test preserves the original 26 masks throughout all acquisitions and
parameter calls. No claim follows about an arbitrary writer outside these
calls.

## Saved state

The second test decodes all 644 WBI sections into 535 contiguous physical
ranges, totaling 145,162,240 bytes. It scans every byte alignment, including
adjacent section boundaries. The retained physical ranges omit both OutSgc
objects and the resource table at their normal a6400 runtime addresses.
[E8145](8145-dfeout-warm-boot-string-addresses.md)

| Target value | WBI physical matches | ORIL identity at the center of the matching 36-byte window |
| --- | --- | --- |
| Swrap0 object `0x641e3ff4` | `0x01b3f25f`, `0x01b9fd9b`, `0x08dc621b` | GOT `0x645a522c`, registry `0x6452c1e8` twice |
| Swrap1 object `0x641e4058` | `0x01b3c57b`, `0x01b9fda3`, `0x08dc6223` | GOT `0x645a2548`, registry `0x6452c1f0` twice |
| OutSgc0 child `0x641e3fa4` | `0x01b46b2b` | GOT `0x645acaf8` |
| OutSgc1 child `0x641e3cdc` | `0x01b3d13b` | GOT `0x645a3108` |
| Resource table `0x6452c244` | `0x01b405b3` | GOT `0x645a6580` |

There are zero hits for any OutSgc, Mwrap or Swrap constructor vptr
(`0x644fac90/0x644fafa0/0x644fb038`), either selector-register address, or the second
bank base `0xfc0a7d00`. The single first-bank base match, `0xfc0a7c00` at
unaligned PA `0x00fb440f`, spans the aligned words `0x000000fb` and
`0x60fc0a7c`. These matches identify no runtime selector. The saved
state's acquisition phase is unknown. A register-computed value, another
mode or an omitted range may carry additional state.

The O2B routing contract remains `DECOMPILED`. An active stock selector
and a receiver identified for that selector would establish its downstream
destination.

## Stock preview and recording on the full-system emulator

A later experiment booted the packaged warm-boot state in the a6400 QEMU
machine, with the modeled IIF1 enabled. The stock UI reached live view, then
received the movie-record button. A TCG store observer recorded guest
instructions in `0x635c6000..0x63dd0000` writing the modeled DFE range
`0xfc098000..0xfc0e2000`. The two instruction watches delimiting an acquire
were `0x63cd64b6` and `0x63cd64dc`. Three QMP RAM snapshots cover PA
`0x035c6000..0x04dc5fff`. They contain the running resource records at
their normal ORIL addresses. The initial standalone Unicorn runs above
and the WBI scan did not have these live resource records.

| Captured state | Sole acquired resource and address | Handle | Drive at +8 | Baseline and active mask | SHA-256 of 24 MiB RAM capture |
| --- | --- | ---: | --- | --- | --- |
| Preview 60p setting | `0x37` at `0x641e395c` | 2 | `0x1e` | `0x00102101` | `5b3c6a95a666b90777d38906b4fc075f76c168cc2be6ace9bf13474cfc948ae6` |
| After REC | `0x39` at `0x641e3a7c` | 3 | `0x17` | `0x01902111` | `98bf264b6a48e8031f6b972f5128dfe5c0592ab75acec42a149d664beeb4aad1` |
| Second REC sample | `0x39` at `0x641e3a7c` | 3 | `0x17` | `0x01902111` | `ce177351b45b61325c622578900af45454139788ffa0aba36d85fb84cf079c3d` |

The baseline and active masks of all 26 records matched the constructed
defaults in every capture. The trace contains two successive acquisitions
of resource `0x37`, handles 1 and 2. At observer time 935478.135765, after
the REC button at 935473.194386, the original code acquired `0x39`,
returning handle 3. The captured RAM and acquire return agree on both
live handles.

The independent Unicorn regression calls original `0x63cd64b6` with the
observed resource IDs. Both invocations return 0 with zero adapter or
service visits. The **entire ordered store sequence** within the watched
address range matches every event's PC, address and value. The row digest
uses three little-endian 32-bit words per store in execution order.

| Segment | Count | SHA-256 of ordered stores |
| --- | ---: | --- |
| Each preview acquire | 35 | `532bd0b03628b5f1e77c80a1e09a76013cd1ab52e50d5c45fda7e2e39a3e247a` |
| REC acquire | 46 | `e932ddc027f22fc364e0d272846e08e66beca5f5a17ca4a24ddda0b01d80eb29` |

In preview, the first two stores are `0x637819b4 → 0xfc0a3008 = 0` and
`0x637819be → 0xfc0a301c = 1`. The original code clears bit 16 in the
first word and then enables the second. The next fifteen stores write the
crossbar. The only nonzero words are `0xfc0a0150 = 0x02000000` and
`0xfc0a0178 = 0x00020000`. Ifmt0, ZpdPre, Ofmt0 and Mwrap follow in
that order. In particular `0xfc0a13dc = 0` precedes `0xfc0ad600 = 1`
and `0xfc0a7000 = 1`. The recorded `0x39` route additionally selects
both AIF4 channels and Img0, with the six nonzero crossbar words given in
[E8130](8130-dfeout-crossbar-clocks-and-native-graph.md). This qualifies
the **software selection and enable order in stock preview** at
`SPEC_READY`. The electrical sensor input and physical sample delivery
remain unmeasured.

The three captures also verify that bit 11/12 registry entries point to
Swrap0/1, vptr `0x644fb038`, with OutSgc0/1 children at
`0x641e3fa4/0x641e3cdc`. The child vptr is `0x644fac90`; its held base
is `0xfc0a7c00/0xfc0a7d00`. The corrected linked replay uses both levels
of the native graph. Swrap slot 4 (`0x63cd9c82`) copies the parameter's
gate byte into wrapper +0x10 and calls child slot 4 with the same descriptor,
including when the gate byte is zero. When bits 11/12 are set only as a
control, child slot 4 issues the selected per-bank write. Stock `0x37` and
`0x39` have neither bit. Neither active route associates any OutSgc
selector value with a downstream receiver. O2B remains `DECOMPILED`.

```sh
python -m unittest -v tests.test_dfeout_full_system_routing tests.test_dfeout_output_selector_dispatch tests.test_dfeout_output_resource_masks
```

The native tests use the stock updater without the QEMU snapshots. The
full-system capture comparison additionally consumes local
`artifacts/analysis/dfeout-qemu-8143/run60/{trace.txt,preview60.bin,rec60a.bin,rec60b.bin}`.
It checks the independently pinned store digests, snapshot hashes, masks,
handles and wrapper/child identities.

## Which formatter bank the still, 60p and 120p programs write

Three complete QEMU store traces cover the third OfSgc bank at `0xfc0af000`,
the OutSgc pair at `0xfc0a7c00/7d00` and the candidate standalone page at
`0xfc0e1000`. The two `full*` sessions watched
`0xfc021000..0xfc0e2000`, and the 120p session watched
`0xfc098000..0xfc0e2000`. All three selected writers from the original
ORIL PC range `0x635c6000..0x63dd0000`. Counts cover the entire traced
session, including preview and transitions. Each mode's script match in the
last column refers to its specific setup event.

| Session | Observed stores in range | Bank zero `0xfc0ad000` | `0xfc0a7000` / `0xfc0ac000` | Mode header / bank-zero +0x314 |
| --- | ---: | ---: | --- | --- |
| Still capture (`fullmodes`) | 69,203 | 514 | 7 / 8 | `0x6452d0d0 / 0xbe79f` |
| 60p REC (`full-idle`) | 743,852 | 2,440 | 5 / 4 | `0x6452cb58 / 0x12275` |
| 120p REC (`runHFR/idle`) | 93,582 | 2,045 | 8 / 8 | `0x6452c914 / 0xfdbf` |

All 906,637 observed stores contain **zero writes** to either bank-one or
bank-two page (`0xfc0ae000..0xfc0affff`), either OutSgc register window
(`0xfc0a7c00..0xfc0a7dff`), or the standalone page
(`0xfc0e1000..0xfc0e1fff`). Each recording mode selected resource
`0x39`, channel 3. The 120p program selected public key `0x46`, internal
drive `0x3a` and DrvSgc0 timing word `0x0221044b`. This genuine HFR
selection still supplies no OutSgc selector or standalone-page producer.
The test pins the complete mode-specific 19-write bank-zero script from the
original linked player, and checks for its exact occurrence in each full-system
trace. The script writer PC is `0x6378974e`. Six distinct original PCs wrote
the bank-zero page across the three sessions. The activation writes at
`0xfc0a7000` and `0xfc0ac000` independently check visibility of Mwrap and
AIF4. The traces also contain no stores on `0xfc0a8000..0xfc0a9fff` during
these sessions.

The three full trace SHA-256 identities, in table order, are
`3c927062cc01df15b32aaba6fef5969c5eb42d42a9cd7f8b00d750ce9f98107d`,
`f20457134501ba28b86e590d832cc421cf37ad2197fc45de194c819ff63d06f4`,
and `74dce69ee594b18dbe13123df2c290f86e16e98edcfcb251d5d114bd147194a0`.

### Addressing control and retained register values

The original OfSgc graph holds children at
`0x641e3ca0/0x641e3fc8/0x641e3ce8` with respective biases
`0xfc000000/0xfc001000/0xfc002000` and the same vptr `0x644fb008`.
For every one of the 13 original mode headers, the actual bank-two slot-3
player at `0x63cd9ae2` returned zero, performed zero device accesses and
preserved a differentiated 4 KiB marker page at `0xfc0af000`. A separate
control copied only the respective mode's **bank-zero script pointer**
from header +0x24 into a fixture header's bank-two slot +0x2c. Through
the genuine bank-two object the same player then issued all 19 original
**bank-zero** addresses and values, with zero adapter or service visits.
The register list uses absolute addresses. Changing the object alone does
not rebase it. [All 13 stock header slots](8131-dfeout-receiver-mode-descriptors-and-formatter-banks.md)

Additional byte-alignment searches of the retained 24 MiB still
(`afterstill.bin`), 60p (`actual60.bin`) and 120p-run
(`hfr_preview.bin`) snapshots found 295 four-byte values in the bank-zero
range in each snapshot. There are 270 aligned adjacent pairs at the
stock script stride of eight bytes. No such pair exists in the bank-two
range in any of these snapshots. The HFR preview snapshot preceded REC.
Address-like words by themselves do not establish another producer, and
these searches would miss an independently encoded or computed script.

The software result is that the observed mode programs leave bank two's
prior values intact. No matching session observes an initial numeric
timing value, a physical register latch, a writer outside the monitored
ORIL range, or a hardware-side update. The bank-two timing contract
therefore remains `DECOMPILED`. The standalone page retains `UNMAPPED`.
[Kernel section mapping and attribution boundary](8144-dfeout-standalone-kernel-address-map.md)

```sh
python -m unittest -v tests.test_dfeout_full_system_routing
```

## Independent controls on retained timing and output allocation

```sh
python -m unittest -v tests.test_dfeout_residual_output_controls
```

Using the same original ORIL, modules, warmed allocation fixture and Cortex-A9 as above, two runs per key initialize the complete third OfSgc page before acquisition. At each aligned page offset `n`, one run starts with `0xa5a50000+n` and the other with `0x5a5a0000+n`. The original firmware performs acquisition `0x63d37fbc`, manager preparation `0x63d200e8`, parameter setting `0x63d1fc34` and start `0x63d20078`. The test uses the original mode lookup, sync flags `(1,1)` and previously observed clock state `(1,72)` in both runs. It records every guest read and write in `0xf0000000..0xffffffff`. Each pair has identical ordered `(PC, access kind, address, width, value)` tuples. The SHA-256 column hashes these tuples as five little-endian `u32` values. [Clock inputs and caller sequence](8143-dfeout-mode-timing-and-preview-callers.md)

| Public key | Register accesses | Writes | Bank-zero accesses | Bank-two accesses | Complete trace SHA-256 for both seeds |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x03` | 305 | 254 | 30 | 0 | `d3835219a16cc39cbb1af189847ac1d2d2f7a774dabde9f1b929e6d3f2c3af51` |
| `0x05` | 478 | 420 | 30 | 0 | `001b17de5ddf41b08a75e088817bd735a050055133bb40755ee4f7e5beb90bd9` |
| `0x46` | 478 | 420 | 30 | 0 | `574a675224e798cf19680ef932b622d14dbd641e1235d26f0de58a0a07ac899d` |

Every measured call returns with zero adapter or service visits. Readback preserves all 4,096 initial bytes in each run, including the two different values `0xa5a50620` and `0x5a5a0620` at `0xfc0af620`. These fixture values give two distinct timing states compatible with exactly the same observed transaction. Identifying the actual numeric state requires an attributable initializer, an independently identified reset default, or a mode-qualified observation of the bank.

A separate test calls the original OutSgc child slot 4 to write selector values `0`, `1` and `2` to `+0x1c`. On each constructed Swrap instance it then calls original slot 3 `0x63786324` with the stock key-3 header `0x6452cd10`. The test independently supplies `0` or `6` as the child’s `+0x50` register value. Register PC `0x63cd7a1c` reads `+0x50`. Low-three-bit codes `0` and `6` produce counts `12` and `1`. The allocator at `0x63785a2c` receives manager `0x641e410c` and output index `1` from both wrappers. The first of its eleven stores sets `0xfc0a7804` to `0xfff` or `0x800`, respectively. All twelve slot-3 calls return `1` with zero adapter or service visits. For each wrapper and count code, all three selector values produce the same complete register trace, including zero accesses to `+0x1c` during allocation.

The directly invoked slot establishes how the owner-map programming depends on the count code. Its invocation is a fixture choice. The receiver of data for a particular OutSgc selector value still requires an independent observation or an original writer that explicitly identifies the receiver.
