# E8157. P2S event completion and sensor commands before the first formatter start

All 19 stock ILCE-6400 v2.00 mode-controller calls return in an original-code Unicorn replay when the two explicit transfers receive interrupt source zero. The complete sequence sends 172 sensor register writes per mode. Two independent packaged QEMU boots also establish that the firmware uploads sensor commands before the first observed formatter start. Neither observation includes the sensor's physical application of the commands or identifies the first accepted frame.

## The original event producer

The replay loads the 16,674,456-byte updater ORIL at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, alongside its hash-checked LIRO, backup and UIPC modules. It uses Cortex-A9 Unicorn 2.1.4, the original OS object startup and the E8135 controller and selector. Device registers are RAM-backed. [Native fixture and earlier wait boundary](8135-dfeout-sensor-mode-wire-payloads.md)

Native registration `0x6378b310` puts `0x6378b245` in DFE vector zero at `0x641e3658`. The P2S object at `0x641e452c` has masks `0x10/0x20` and channel selector 1. Mode staging `0x6378e900` and controller `0x6379093c` then execute with the selected ordinal. The test stops at `0x6378b47c` after each kind-2 hardware trigger. It supplies pending source zero at `0xfc01ff00` and enters original IRQ 136 dispatcher `0x6377dc08` on a separate guest stack. The handler returns to a sentinel. The test restores the interrupted CPU registers and resumes at the same instruction. All handler memory effects survive. This tests early interrupt delivery with no contending waiter. Linux exception entry and the elapsed sensor transfer time are outside the replay.

| Event | Producer in the original image | Observable result |
| --- | --- | --- |
| Prepare a list | `0x63cdd926` | Clears mask `0x20`, then sets mask `0x10` in event flag `0x18`. The first transmit wait can already succeed. |
| Submit either kind-2 payload | `0x6378b578` | Writes kind 2 at `0xfc088e00` and 1, 0, 1 at `0xfc088e08`. |
| Interrupt on channel 1 | `0x6378b244` dispatches `0x63cdd958` | Acknowledges the controller at `0xfc088f04`, writes 2 at `0xfc088e00`, then posts flag `0x18`, mask `0x10`. The outer handler acknowledges the DFE vector. |
| Finish serializing a list | `0x63cdd99e`, tail call at `0x63cdd9ba` | Posts mask `0x20` in the same flag. This has a separate software producer. |
| Wait for both masks | `0x6378b3d6` | Returns zero with pattern `0x30`. The controller then submits the 48-entry list using kind zero. |

In every original mode the three outbound buffers contain 251, 45 and 124 bytes. The first 110 + 14 decoded register writes reproduce the E8135 per-mode digest. The final 48 match, in order, the second list as read by the native packer. All four waits return zero. The successive returned patterns in the isolated fixture are `0x10,0x30,0x30,0x10`. All foreground and interrupt executions reach their expected boundaries with zero service or external stub calls.

The controls omit the first interrupt, deliver an interrupt from the other registered channel, or omit the second interrupt. All reach the original timed-sleep call at LIRO `0x00123bf4` before the kind-zero submission. In the alternate-channel control, native registration installs `0x6378b20d` in vector one. Its callback posts `0x40` on flag `0x18` while the first channel requires `0x10`. These controls stop before the kernel import. They measure entry to a pending wait. [Executable positive and negative controls](../../tests/test_dfeout_sensor_event_completion.py)

## First stock arm

In the retained E8148 run, 12 complete P2S uploads preceded the first original OfSgc0 start request at `0xfc0ad610`. Their byte counts were 37, 37, 25, 169, 251, 45, 124, 7, 7, 251, 45 and 124. Together they contain 1,122 payload bytes and 425 decoded register writes. The interval beginning at the first payload byte contains ten explicit triggers, two frame-sync submissions and nine IRQ-handler clears. One further clear occurs before the first byte. A count of clears alone cannot attribute a sensor response to each upload. The two seven-byte uploads contain single writes of `0x80` then `0x90` to sensor register `0x00b3`. Two receiver setup calls used row 4, public key `0x01`. The first observed start stores to OfSgc0, link and receiver occurred at host-monotonic 935817.778518, 935817.778714 and 935817.778780 seconds respectively. The next payload began at 935817.779050. [Earlier steady-state observations](8148-dfeout-stock-p2s-and-receiver.md) · [Startup trace regression](../../tests/test_dfeout_sensor_first_arm.py)

An independent cold boot with a passive observer reproduced both row-4 setup calls, the first four byte-identical uploads and the same three ordered start stores. It recorded 15 complete uploads before OfSgc0. An extra three-payload group occurred before the start, and two earlier groups appeared in the opposite order around the register `0x00b3` writes. All 15 transmit waits and seven combined waits returned zero in that interval. Both runs establish software ordering. The different counts exclude an invariant twelve-upload prerequisite.

A separate boot followed preview through entry to the 60p encoder. Its observer captured 616 transmit waits and 204 combined waits. Every recorded return was zero. All 417 entries at the interrupt's posting instruction supplied flag `0x18` and mask `0x10`. Firmware produced 416 kind-2 triggers and 200 kind-zero submissions. The flag patterns also contained unrelated bits in some calls. The stock QEMU controller supplies the emulated interrupt. No physical sensor reply or accepted frame is part of these measurements. The P2S contract retains its partial grade.

## Did the wait enter the scheduler?

A third stock 60p boot added two probes at relocated LIRO offsets `+0x3bf4` and `+0x3bf8`. The updater's `liro.ko` SHA-256 is `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7`. Its relocation identifies the first instruction as the call to `hwtimer_schedule_timeout`. In the matching kernel (SHA-256 `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707`) the positive timeout values 1,000 and 2,000 reach `schedule` at callsite `0x60125690`. The LIRO event setter unlinks the waiter at `0x5f4e5a24/28`, sets its completion word at `0x5f4e5a30`, then calls `wake_up_process` at `0x5f4e5a3c`.

Of 358 transmit waits, 113 entered this timed kernel path. All 118 combined waits entered it. Each of those 231 intervals contains exactly one original P2S interrupt post. The caller's stack address, task-control block, flag and mask agree at entry and return. The interrupt ran on the same core using a different stack. At the original LIRO return the waiter's completion word had changed from zero to one. The firmware reported success in all 231 cases. In 227 the kernel returned with time remaining. In four transmit waits the remaining time was zero, so the trace cannot distinguish which event caused the scheduler to return. The other 245 transmit waits had no timed wait or in-call post. In 17 of the 231 timed waits (15 combined and two transmit), another LIRO task returned from its own wait on the same core before the original waiter resumed. Its task-control block and stack differ from both the waiting task and the interrupt context. This establishes that another task ran in those 17 intervals.

For example, one combined wait at guest SP `0x60aa3e88` entered the timed wait at 942768.550357, the interrupt posted at 942768.552158, and the same LIRO stack returned at 942768.552208 with 461 timer units remaining. The calling firmware returned zero at 942768.552227. Times are host-monotonic seconds. These observations measure queue completion. Exact off-CPU duration and sensor application of a command remain unobserved.

## Reproduction

Run from the repository root with the matching updater available. The retained-trace test additionally needs the E8148 recording or an identity-matched reconstruction of its input for independent analysis.

```sh
python -m unittest -v tests.test_dfeout_sensor_event_completion tests.test_dfeout_sensor_first_arm
```

For the stock runs, follow the packaged boot and 60p procedure in [E8149](8149-dfeout-stock-mode-trace-recipe.md). The following are the complete lines of the passive watch used during the 60p run. The confirmation boot adds the last three lines shown separately and ends at initial live view. A fresh boot can differ in scheduling.

```text
6379093c sensor_update - 0
6378b3f4 send_len - 0
6378b450 wait_tx r0 0
6378b454 wait_tx_return sp 6
6378b3d6 wait_pair sp 4
6378b3da wait_pair_return sp 4
6378b464 recovery - 0
6378b3e8 recovery_pair - 0
6378b478 trigger_kind - 0
6378b592 trigger_edge - 0
6378b244 p2s_vector0 - 0
63cdd958 p2s_isr r0 3
63cdd970 post_flag - 0
638a6954 mode_builder - 0
639c838c encoder - 0
```

```text
637913b4 rx_row r0 1
6377f1d0 native_start - 0
WSTORE fc016000 fc0f0200 635c6000 63dd0000
```

| Local receipt | 60p wait observer, SHA-256 | Independent boot confirmation, SHA-256 |
| --- | --- | --- |
| Watch file | `a62b87b59a528792518fe97291be5dde79eda3f4d72130dc1298e5b94c4bf5e2` | `baac217a2ea24a5bb7b5cf9fed51bfc71eb0fad051c8a34dfc4e732a5e688cc4` |
| Trace | `1dcc6f002e63924d8da18f5bc4fae02bc59185c3901ca568ddcfd5f183890bd5` | `3429109e7e6a703c4c4d25894c8dd6f1ce3b332d9d7827a6cdcd02d0be9b166c` |
| Event markers | `5c84d5743899a09df1a6b6f13dd76dd0d521ad14802e6b8f02a83c29061b9af8` | `198b521b9a6975f5d02f830b3e709f89850684df6d34a11cbb14a29d68263f94` |

For the timed-wait boot, append `5f4e5bf4 liro_timed_sleep sp 24` and `5f4e5bf8 liro_sleep_return sp 24` to the 60p watch. Pair each transmit or combined wait with its return on the same stack. Within that interval, match entry and return of the kernel call using its own exact stack, task-control block and requested flag. Check the waiter completion word at stack offset `+0x10` and bracket the interrupt. The watch, trace and event-marker hashes are `cd44adac22cbae66626ef1e22804e2da830f68c7a6ead4e5cc4bce65dffd76e3`, `ac96507f27503e31887afe03a31a8a250097ed3820f9536a1f1551b8aec20565` and `14c01007f07d1bdcef49fad65ee60ba84f00006cd4dc2c76765961d70813cc36`. An earlier watch used the unsupported register spelling `fp` and QEMU rejected it before boot.
