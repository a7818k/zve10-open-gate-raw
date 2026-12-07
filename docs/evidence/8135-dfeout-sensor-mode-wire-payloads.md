# E8135. Stock mode staging and P2S payloads before the event wait

For all 19 IMX284 mode indices the ILCE-6400 2.00 controller generated two serial payloads, containing 124 sensor register writes in total. The transfer reached the native LIRO wait before it could complete the second request. That distinguishes the register program available to the transport from a completed sensor mode change. The O1B sensor command contract reaches DECOMPILED.

## Reproduction and identities

```sh
python -m unittest -v tests.test_dfeout_sensor_mode_bursts
```

The test ran 19 cases on the original sensor controller plus two alternate-bank controls against SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, 16,674,456 bytes, ORIL base `0x635c6000`. It reuses the four-binary Unicorn Cortex-A9 fixture and its pinned LIRO, backup and UIPC module hashes from [E8128](8128-dfeout-iif-controller-and-mif-selection.md). Cold initialization is separate. Both measured stages have zero unresolved kernel calls and zero service stub hits. The second stage explicitly stops at the instruction before an unresolved kernel wait, without supplying a delay return.

The earlier staging-table study uses a 16,803,048-byte runtime image, SHA-256 `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`. Its addresses for the selector map and table point to other contents in this updater. On the target, original PC-relative instructions at `0x6378e900/04` resolve the selector map to `0x63ef94d8`. The GOT load at `0x6378e90e` reads `0x645a45bc` and resolves the table to `0x6452d3a4`. See [the distinct-image results](0727-a6400-open-gate-r5-r6-and-still-vs-4k-diff.md).

## Measured program

1. The linked controller at `0x641e42a4` has vptr `0x644fb4a0`. Its vtable entries +0x100 and +0x44 select staging routine `0x6378e900` and controller routine `0x6379093c` respectively. The actual initialized transfer fields at controller +0x288 are the two event masks 0x10/0x20 and channel selector 1. The test enters the two routines with the same controller. The first takes the mode as a parameter. The second reads the modeled mode byte at controller +0x128.
2. Each of the 19 mode indices selects one of 13 columns. The mode routine at `0x6378e918` stores exactly 125 bytes into the destination addresses given by the table. The test checks all 125 addresses, widths and values for each mode and the null table terminator at `0x6452dd68`. There is no device access in this stage.
3. Before sending the register list, the controller runs its own configuration. At `0x63790abc` it loads the stock 124-entry pointer list at `0x6452de74`, then calls the native packer `0x63cdea1a`. From each list entry the packer reads a halfword address and byte value, supplying command tag 0x81 to `0x63790564`. Some values have changed since staging. The [per-mode receipt](manifests/8135-dfeout-sensor-wire.csv) records the exact number of changed list entries and the payload digest.
4. `0x6378b3f4` calls the actual page writer `0x6378b544` twice, with 251 and 45 bytes. The stores at `0x6378b562` have width four and zero-extend each successive byte to `0xfc088340+4*i`, restarting from slot zero for the second payload. Decoding the bytes written by the original CPU yields 28 segments carrying 110 register writes, then six segments carrying 14. All 124 decoded (address,value) pairs match the controller's actual send list captured at packer entry, including repeats. Replaying modes 0 and 16 against a deliberately changed channel 4 writes the same byte streams at `0xfc089340+4*i`. Channel 1 is the stock initialized choice.
5. The second send reaches the event wait at `0x6378b450`. It reaches the LIRO kernel import call site `0x00123bf4`, where the probe stops. The path to that point has exposed both software payloads. It has not observed the sensor accepting them. Runtime completion, the remaining sequence, and the relationship to the first successful formatter start all require the matching interrupt/event producer.

## Concurrent MIF and formatter evidence

The controller's native virtual dispatch at `0x63790a88` reaches `0x63cde836` and `0x637910d8`. This is a second MIF producer beyond the index-selection caller in [E8128](8128-dfeout-iif-controller-and-mif-selection.md). It accesses mode-indexed descriptor groups starting at `0x63e1379c` and `0x63e13918`, 20 bytes per entry, plus a separate 12-byte formatter descriptor. In mode 16 the MIF0 and MIF1 stores at +0x130, +0x138, +0x148, +0x160 (twice) and +0x144 all carry zero. It then writes the formatter bank at `0xfc0a3200/04/08` with 0, 1 and 0x76543210. These writes occur before the serial transfer in this replay. They do not prove physical frame arrival, live input selection or the result of an independent task scheduling the formatter.
