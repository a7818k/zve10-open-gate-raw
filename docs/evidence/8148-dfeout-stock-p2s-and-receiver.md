# E8148. Sensor serial transfers and receiver programming in stock preview and REC

On the emulated ILCE-6400 v2.00, stock firmware submits three P2S payloads
whose contents can be independently regenerated from two original sensor
register lists in captured guest RAM. The full-system trace also identifies
the two selected SLVS receiver descriptor rows. Their 33 issued writes per
configuration match a separate execution of the original driver.

## Session and inputs

The run booted the packaged WBI in the a6400 emulator with its IIF1 model
enabled. Stock live view stabilized, and the original UI received the movie
button. The observation includes a second REC sample, a second button event
and a later sample, followed by emulated SD eject and QEMU exit. Inputs were
the ILCE-6400 2.00 ORIL and the kernel modules hash-checked by the four-image
Cortex-A9 fixture. The ORIL SHA-256 is
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
[E8135, original firmware and fixture](8135-dfeout-sensor-mode-wire-payloads.md)

The local trace is `artifacts/analysis/dfeout-qemu-8143/runrx/trace.txt`,
19,008,490 bytes, 245,313 lines, SHA-256
`1a9cb05fc23eb2299b1e9063cbe1bcf38b3e2a2438e63ec94aad1743e4d25bab`.
The observer recorded original PC ranges `0x635c6000..0x63dd0000` writing
`0xfc016000..0xfc0f0200`, and the entries to receiver, driver and resource
calls. The executable SHA-256 was
`0d749026d3f13fc131bb69837eb2df2f488a403e19bf13df558bfba02c66d441`,
observer `f6b6943438a0ad7612e6753a5004b3faa4e994e274c618d4f1f59b672c9a936c`,
watch configuration `533cdb47714a27cde264a469ce22e9c99f0c3c46ac79b2f265429d341e4dab66`.
Each QMP snapshot contains 24 MiB at PA `0x035c6000`.

| Capture | Controller mode byte | Active resource / handle | RAM SHA-256 |
| --- | ---: | --- | --- |
| Still preview | 9 | `0x37 / 2` | `ab06bb3f4d35491bb068b0b5a425244b0bb53b88efd13a45dd71cdf870bb23ee` |
| 60p REC | 11 | `0x39 / 3` | `3767c7fffe1b42e8a45ca62d18c1f50af9227b1ff9be23bb3215f119f9fb19e4` |
| Second REC sample | 11 | `0x39 / 3` | `f414a741ca3da873c85c2401fc62f3eb7d70fe7e56dfd66dc88f8c4d52b350d7` |
| After second button | 11 | `0x39 / 3` | `eff3455c735c153dd5cbfab48ad21961974763d7810515db24bc141caed7bc46` |

The after-button sample still contains the REC resource. The second REC
sample differs in five of the first list's values from its closest captured
payload pair. No identical three-payload sequence was attributed to this
intermediate sample.

## Both serial lists and the second trigger

The original controller first loads `0x6452de74` via GOT slot
`0x645a4234` and calls `0x63cdea1a` with transfer kind 2 at
`0x63790abe`. The table has 124 entries. After this packer it calls
`0x6378b3bc`, loads a second pointer through GOT slot `0x645a308c`, then
calls the **same packer** with transfer kind 0 at `0x63790ad2`. This
second table at `0x6452dda8` holds 48 entries. Both tables terminate at a
null pointer. Each non-null pointer supplies a 16-bit address and an 8-bit
value. The native packer preserves the order of the repeated addresses.

For each of the two identified operating states, the test copies only these
three-byte entries from the captured lists into fresh linked instances.
The first native packer writes 251 then 45 bytes to P2S channel 1, each
byte zero-extended into a word at `0xfc088340 + 4*i`. It then reaches the
same pre-kernel wait boundary at `0x00123bf4` as E8135. The second packer
runs independently to the return sentinel and writes 124 bytes starting at
slot zero. Neither replay uses a service stub or kernel adapter. Decoding
the three produced frames yields 110, 14 and 48 register writes, respectively.
The full-system trace matches the three byte streams consecutively, at
every slot, 22 times for the preview snapshot and 203 times for the REC
snapshot.

| State | SHA-256 of first two payloads, concatenated | SHA-256 of third payload |
| --- | --- | --- |
| Still preview | `3e7364f90cdf205622e7cbd038f3a8e1b7e2855c16392cd7cb5b63f34fcdaa0a` | `1f5b5a17a2d3c246a0d6b70e059dd6dd5cac7a868b653e8467e4332c362f160b` |
| 60p REC | `7597caf8a851eeda5b43b22b8cdb33b97dcb64be3ccf525c0362ef0d559d8e1e` | `042232b36fec480041089e80e96eace2a59ec72d2a91622de7a4bc2acea204c8` |

In a matching preview cycle at observer time 935826.051356 and a matching
REC cycle at 935854.694665, these were the stock bus operations:

1. The first 251 writes are followed by transfer kind 2 at `0xfc088e00`
   and the `1,0,1` trigger sequence at `0xfc088e08`.
2. After loading the 45 bytes the firmware acknowledges the first event with
   `0xfc088f04 = 1` at PC `0x6378b5f6`. It sets kind 2, issues the second
   `1,0,1` trigger and acknowledges the next event at the same PC.
3. The next 124-byte payload is followed by kind 0 at `0xfc088e00`. The
   model implements a separate frame-sync release for this kind if gating
   is active. The observed stores give no independent timestamp for a
   physical sensor applying that last payload.

In these examples the **OfSgc0 start request preceded the sensor list**,
by 251 and 279 microseconds of observer time, respectively. Neither interval
is a sensor timing specification. These are repeated stock programs after
start. The trace does not demonstrate that the first successful physical
frame required these exact transfers before start. The E8135 wait routine's
error branch can rejoin the trigger path. A later guest trigger by itself
does not identify the wait's return value.

## SLVS receiver rows and line/window limits

The observed calls to `0x637913b4` passed the original receiver at
`0x641e4330`. Five completed 33-write programs selected ordinals 4, 4,
9, 9 and 11. One intervening rejected ordinal `0xff` made zero receiver
stores before the next call. The original key table `0x63e12f8c` pairs
ordinals 4, 9 and 11 with public keys `0x01`, `0x03` and `0x05`. The
preview resource used row 9, and the 60p REC transition reached row 11.
The four live bytes from runtime object `0x64040460`, at offsets
`0x7a/0x7b/0x7e/0x7f`, were `3/2/15/15`.

Using these bytes and the preceding observed receiver-register state, the
independent native replay returned one and matched every guest PC, address
and value in each 33-write program. There were zero kernel-adapter and
service visits. Starting from a cleared common control word gives ordered
store SHA-256 `61f0c75c168704432840ae495574fc66fbfa1773be7ebf2dd49affcd4bf6b907`;
the previously enabled state gives
`9188efee674a981b7740aaba6926b403106e293b4c40db3746462e9a6610e4a2`.
Both use three little-endian 32-bit words per bus store.

Port gates at +0x50/+0x150 are cleared before configuration and enabled last.
Both modes write bandwidth field 0x60 at +0x54/+0x154, lane select 0 at
+0x58/+0x158 and the four-lane configuration field 0 at +0x60. Per-port
+0x84 receives 3, +0x88 receives 0x60 and +0x74 receives 0xf. These
field identities follow the original diagnostic and its proved argument
positions. The selected values are shared by the two rows. Neither supplies
an unambiguous per-lane wire data type or packet window. [Receiver operand
mapping](8117-dfeout-receiver-report-and-register-accessors.md)

The P2S model parses guest-supplied payloads into a register array and
sets its completion status after a fixed 50 virtual microseconds. The
SLVS model returns a Boolean lock from gate, SGC state and the modeled
sensor stream register. Other receiver words retain the last guest write.
Consequently these runs convey no independent sensor acknowledgment, accepted
lane packet type, pixel count per line, or accepted frame boundary.
An offline discriminator would be an existing time-correlated acquisition
from this same camera containing both P2S activity and independent receiver
packet headers or complete line/frame counters. A rerun against the same
modeled lock cannot supply those observations. O1B sensor mode commands
and both O1C receive contracts remain `DECOMPILED`. [P2S model](../../emulators/qemu-a6400/qemu-overlay/hw/misc/cxd90014_p2s.c)
and [SLVS model](../../emulators/qemu-a6400/qemu-overlay/hw/misc/cxd90045_dfe.c)

```sh
python -m unittest -v tests.test_dfeout_full_system_sensor
```

The test requires the original updater, the retained local trace and its
two matched RAM snapshots. It checks all four native byte-stream digests,
the two guest trigger sequences, and exact register writes across all five
SLVS programs.
