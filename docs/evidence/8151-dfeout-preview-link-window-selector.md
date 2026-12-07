# E8151. The native link-window selector reproduces both preview profiles

The ILCE-6400 v2.00 updater’s original formatter code has two distinct preview programs for public key `3`, internal drive `0x1e`. One reproduces the four link-window words in the retained physical M-mode observation. The stock guest ran that program twice during a single half-press. On both occasions the most recent writes to all 36 receiver and 49 link registers matched the physical receipt under the byte correspondence independently selected in E8150. [Physical profile and comparison rule](8150-dfeout-physical-preview-receiver-profile.md)

## Native path

The test uses the hash-checked ORIL `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, original LIRO/OSAL/backup modules and the linked allocation fixture. It acquires resource `0x37` through the public stock caller, obtains a key-3 sensor descriptor from the original lookup, and runs public parameter setter `0x63d1fc34`. Measurements begin after the warm-up. Every measured call returns to the caller sentinel with zero external-adapter or service entries. [Linked fixture and mode records](8143-dfeout-mode-timing-and-preview-callers.md)

The manager reads sync descriptor bytes `+4` and `+5` at `0x63d2005c` and `0x63d20048`. At `0x63d20066` it passes the former in `r3` and the latter on the stack to `0x6377d57c`. For boolean inputs, code at `0x6377d5ae..0x6377d5d8` selects `index = flag4 + 2 * effective_flag5`. The original guard at `0x6377d2c4` suppresses the second flag if either byte `0x64040240` or `0x64040281` is nonzero. Separate replays set each guard byte and observe row 1 even with incoming flags `(1,1)`.

The call at `0x6377d7b2` supplies resource `0x37`, drive `0x1e` and the selected index. Lookup `0x63789760` loads a subdescriptor from header `0x6452cd10 + 0xb8 + 4*index`, or uses the original fallback for a null pointer. Link instance zero at `0x641e406c` dispatches vtable slot `+0x10`, native entry `0x63784004`. It reads `subdescriptor + 8` and calls the original script player at `0x63784050`. Actual device stores are at PC `0x6378974e` in the RAM-backed replay. [Original drive-header area](8108-dfeout-header-slot-players.md)

| Index | Sync bytes with clear guard | Subdescriptor | Instance-zero script | Values written at `0xfc0a1350`, `54`, `58`, `5c` |
| --- | --- | --- | --- | --- |
| 0 | `0, 0` | `0x63e06c10` (fallback) | null | no row writes |
| 1 | `1, 0` | `0x6452d080` | `0x63e09d2c` | `0`, `0x01fb034c`, `0x3ffe3ffe`, `0x3ffe3ffe` |
| 2 | `0, 1` | `0x6452d288` | `0x63e0ce94` | `0x3ffe3ffe`, `0x3ffe3ffe`, `0x000d0351`, `0x05f10361` |
| 3 | `1, 1` | `0x6452cc34` | `0x63e0f1d8` | `0`, `0x01fb034c`, `0x000d0351`, `0x05f10361` |

## Independent receiver/link comparison

The physical file `docs/dfeout-map/live-mmio-m-mode.jsonl` has SHA-256 `062a2a6bdd8aa95346edb44d7cc2cf3fd5742de05f6634f0eef1fc239040916f`. The comparison applies E8150’s fixed rule to each guest `u32`, taking little-endian bytes `(0,3,0,3)` in that order. For row 1 this yields the actual four physical words `0`, `0x014c014c`, `0x3ffe3ffe`, `0x3ffe3ffe`. Cold linked state `(mode=3, divisor=54)` writes `0x08980000` at `0xfc0a13d0`. That register alone differs for row 1 (84/85). With the same cold state, row 3 matches 82/85. The prior and event graph snapshots from the stock session below both contain cached mode `1` at `0x641e3e94` and divisor `72` at `0x641e3e14`. Supplying those two observed values leads to a native store of `0x06720000` at `0xfc0a13d0`. Row 1 now matches 85/85 and row 3 matches 83/85. [Earlier matched-clock replay](8143-dfeout-mode-timing-and-preview-callers.md)

The independent whole-system check replays the *recorded stores* of the original guest, with no substitution of clock, flags or rows. In `artifacts/analysis/dfeout-qemu-8143/still-params`, the S1 edge occurred at observer time `936394.624631` and S2 at `936396.125988`. The original frame setter received channel `2` and a descriptor with key `3` for both events. The last observed values at each of the 85 addresses give the following comparison. The four individually tracked stores are consecutive during each selected row. The next difference was a write of `0x3ffe3ffe` to `0xfc0a1350` in each case.

| Frame-setter occurrence | Match immediately before row 1 | Match on its last store | Next differing store |
| --- | --- | --- | --- |
| 117 | 81/85 | 85/85 at `936395.610351` | `936395.764534` |
| 121 | 81/85 | 85/85 at `936395.908475` | `936396.064110` |

Both comparisons begin with discrepancies at exactly the four addresses in the table. The guest retained the matching state for about 154 and 156 ms of observer time. The public sync bytes and suppression guard are distinguishable in isolated replays. The stock trace captures the channel, key and resulting row. Assigning a unique incoming `+5` value to these events would also require its sync or guard read at the time of selection.

| Retained file | SHA-256 |
| --- | --- |
| `trace.txt` | `e57ea426c07dc88efaf35ff1e776d707df1342398271e2f89ffb47ae8925e3e1` |
| `events.jsonl` | `26c858dda9a5f3a4062b12d11ba91de09c212b49b5ab1f48e357f91aff7e1da3` |
| `prior-graph.bin` | `3f0b6519a61a0d869b26dfac98ada3d68be6b683ef6c05c948f890d67f050655` |
| `event-graph.bin` | `476c3302f71afb75d08548ea09d6173adfb41318ce89d3dce9f1e1ca2b18b088` |

```sh
python -m unittest -v tests.test_dfeout_link_window_selector
```

The physical M-mode receipt carries neither an ORIL hash nor a shutter-edge timestamp. A separate physical ILCE-6400 acquisition identified a `dd8f8d0c…` ORIL build. The numerical configuration match leaves the physical button state, hardware packet acceptance, register-field semantics and cause of the byte correspondence unresolved. [Physical build identification](1880-avcam-live-service-table-irq-routing-and-build-identity.md)
