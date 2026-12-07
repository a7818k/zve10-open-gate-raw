# E8115 — Formatter diagnostic registers and their variadic arguments

2026-12-02. ILCE-6400 2.00, ORIL base `0x635c6000`, 16,674,456-byte
`av-cam.bin`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

## What the two diagnostics measure

The compact routine starts at `0x63951740` and issues 34 reports from 120
distinct 32-bit device reads. The extended routine starts at `0x63951bf4`
and issues 48 reports from 162 distinct reads. Both start one Thumb instruction
before the indexed function keys. Starting at the indexed push would skip the
PC-relative load that supplies the first address. For example, the extended
routine supplies the two banks' optical-window measurements in separate
reports at format VAs `0x63f213c7` and `0x63f21401`. The table identifies
the original load, report call, format address and one-based argument for
each tracked register. Argument 1 is r1, 2 is r2, 3 is r3 and 4 is [sp].
The two routines have overlapping footprints. The union includes genuine
reads outside the tracked register list, which receive no dashboard credit.

One static site is misattributed. The extended dump reads `0xfc0a3984` at
`0x639520b6` and increments the base by four at `0x639520b8`. Consequently
the load at `0x639520ba` reads `0xfc0a3988`. This yields arguments 2 and 3 of
the same report, independently distinguished by both marker runs. The Phase 0
access-site ledger assigns the latter PC to `0xfc0a3984` a second time.
The published denominator and the original index metadata are preserved.

## Inputs and verification

From the repository root, unpack the official updater with
`python -m tools.research.unpack_firmware /path/to/Update_ILCE6400V200.exe`.
Run `python -m unittest -v tests.test_dfeout_report_operands`. A successful
real-image run executes the test without skips. The existing S2B loader
hash-checks the ORIL image, osal_uipc.ko, liro.ko, backup.ko and the stock
CX62600_UC2 preset before building the linked Cortex-A9 instance.
The observed toolchain was Unicorn 2.1.4 and Capstone distribution 5.0.9.

Each experiment begins with a fresh VM and one cold call to initialize the
firmware logger. That control reaches the modeled kernel external at
`0x001f0020` once. The cold call and VM setup are outside the measured interval.
The warm call runs with the original logger at `0x6393ff0c`. Both the external
and service stub ranges are monitored. The warmed calls returned to
`0x001ff000` with zero hits and zero device writes. An instruction-count
limit of five million bounds each invocation. Reaching the limit without
the return sentinel fails the check. Hooks are observation-only. The test
flushes the translation cache after installing them. A preliminary run
without the flush missed memory observations on already translated blocks.

The register pages contain unique fixture values. For address A the word is
`0x81230000 XOR (A & 0xfffff)` in one fresh run and
`0x56540000 XOR (A & 0xfffff)` in the other. The check compares all native
loads with exactly the arguments consumed by each numeric format, including
stack operands. The ordered receipts agree across both seeds. The test pins
the full receipt digest for each function and returns the rows for inspection.
The SPEC_READY scope is the firmware's diagnostic sampling behavior. Sensor
timing, electrical state and hardware effects of writes are separate questions.

### Registers `0xfc0a3900..0xfc0a3924`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a3900` | `+0x900` | `0x6395174e` / `0x63951758` / `0x63f20f08` / 1 | `0x63951c02` / `0x63951c0c` / `0x63f213c7` / 1 |
| `0xfc0a3904` | `+0x904` | `0x63951752` / `0x63951758` / `0x63f20f08` / 2 | `0x63951c06` / `0x63951c0c` / `0x63f213c7` / 2 |
| `0xfc0a3908` | `+0x908` | `0x63951756` / `0x63951758` / `0x63f20f08` / 3 | `0x63951c0a` / `0x63951c0c` / `0x63f213c7` / 3 |
| `0xfc0a3910` | `+0x910` | `0x639517d0` / `0x639517da` / `0x63f20fe8` / 1 | `0x63951d06` / `0x63951d10` / `0x63f2160b` / 1 |
| `0xfc0a3914` | `+0x914` | `0x639517d4` / `0x639517da` / `0x63f20fe8` / 2 | `0x63951d0a` / `0x63951d10` / `0x63f2160b` / 2 |
| `0xfc0a3918` | `+0x918` | `0x639517d8` / `0x639517da` / `0x63f20fe8` / 3 | `0x63951d0e` / `0x63951d10` / `0x63f2160b` / 3 |
| `0xfc0a391c` | `+0x91c` | `0x639517c8` / `0x639517da` / `0x63f20fe8` / 4 | `0x63951cfe` / `0x63951d10` / `0x63f2160b` / 4 |
| `0xfc0a3920` | `+0x920` | `0x639517ea` / `0x639517f4` / `0x63f21010` / 1 | `0x63951d20` / `0x63951d2a` / `0x63f21645` / 1 |
| `0xfc0a3924` | `+0x924` | `0x639517ee` / `0x639517f4` / `0x63f21010` / 2 | `0x63951d24` / `0x63951d2a` / `0x63f21645` / 2 |

### Registers `0xfc0a3928..0xfc0a3964`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a3928` | `+0x928` | `0x639517f2` / `0x639517f4` / `0x63f21010` / 3 | `0x63951d28` / `0x63951d2a` / `0x63f21645` / 3 |
| `0xfc0a392c` | `+0x92c` | `0x639517e2` / `0x639517f4` / `0x63f21010` / 4 | `0x63951d18` / `0x63951d2a` / `0x63f21645` / 4 |
| `0xfc0a3930` | `+0x930` | — | `0x639520f8` / `0x639520fc` / `0x63f21c63` / 1 |
| `0xfc0a3950` | `+0x950` | `0x63951b02` / `0x63951b0c` / `0x63f2133d` / 1 | `0x63952030` / `0x6395203a` / `0x63f21a93` / 1 |
| `0xfc0a3954` | `+0x954` | `0x63951b06` / `0x63951b0c` / `0x63f2133d` / 2 | `0x63952034` / `0x6395203a` / `0x63f21a93` / 2 |
| `0xfc0a3958` | `+0x958` | `0x63951b0a` / `0x63951b0c` / `0x63f2133d` / 3 | `0x63952038` / `0x6395203a` / `0x63f21a93` / 3 |
| `0xfc0a395c` | `+0x95c` | `0x63951afa` / `0x63951b0c` / `0x63f2133d` / 4 | `0x63952028` / `0x6395203a` / `0x63f21a93` / 4 |
| `0xfc0a3960` | `+0x960` | `0x63951b1c` / `0x63951b26` / `0x63f2135a` / 1 | `0x6395204a` / `0x63952054` / `0x63f21acd` / 1 |
| `0xfc0a3964` | `+0x964` | `0x63951b20` / `0x63951b26` / `0x63f2135a` / 2 | `0x6395204e` / `0x63952054` / `0x63f21acd` / 2 |

### Registers `0xfc0a3968..0xfc0a3988`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a3968` | `+0x968` | `0x63951b24` / `0x63951b26` / `0x63f2135a` / 3 | `0x63952052` / `0x63952054` / `0x63f21acd` / 3 |
| `0xfc0a396c` | `+0x96c` | `0x63951b14` / `0x63951b26` / `0x63f2135a` / 4 | `0x63952042` / `0x63952054` / `0x63f21acd` / 4 |
| `0xfc0a3970` | `+0x970` | `0x63951b36` / `0x63951b40` / `0x63f21377` / 1 | `0x63952098` / `0x639520a2` / `0x63f21b7b` / 1 |
| `0xfc0a3974` | `+0x974` | `0x63951b3a` / `0x63951b40` / `0x63f21377` / 2 | `0x6395209c` / `0x639520a2` / `0x63f21b7b` / 2 |
| `0xfc0a3978` | `+0x978` | `0x63951b3e` / `0x63951b40` / `0x63f21377` / 3 | `0x639520a0` / `0x639520a2` / `0x63f21b7b` / 3 |
| `0xfc0a397c` | `+0x97c` | `0x63951b2e` / `0x63951b40` / `0x63f21377` / 4 | `0x63952090` / `0x639520a2` / `0x63f21b7b` / 4 |
| `0xfc0a3980` | `+0x980` | `0x63951b50` / `0x63951b5a` / `0x63f21396` / 1 | `0x639520b2` / `0x639520bc` / `0x63f21bb5` / 1 |
| `0xfc0a3984` | `+0x984` | `0x63951b54` / `0x63951b5a` / `0x63f21396` / 2 | `0x639520b6` / `0x639520bc` / `0x63f21bb5` / 2 |
| `0xfc0a3988` | `+0x988` | `0x63951b58` / `0x63951b5a` / `0x63f21396` / 3 | `0x639520ba` / `0x639520bc` / `0x63f21bb5` / 3 |

### Registers `0xfc0a398c..0xfc0a3a1c`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a398c` | `+0x98c` | `0x63951b48` / `0x63951b5a` / `0x63f21396` / 4 | `0x639520aa` / `0x639520bc` / `0x63f21bb5` / 4 |
| `0xfc0a3a00` | `+0xa00` | `0x63951768` / `0x63951772` / `0x63f20f30` / 1 | `0x63951c36` / `0x63951c40` / `0x63f2143b` / 1 |
| `0xfc0a3a04` | `+0xa04` | `0x6395176c` / `0x63951772` / `0x63f20f30` / 2 | `0x63951c3a` / `0x63951c40` / `0x63f2143b` / 2 |
| `0xfc0a3a08` | `+0xa08` | `0x63951770` / `0x63951772` / `0x63f20f30` / 3 | `0x63951c3e` / `0x63951c40` / `0x63f2143b` / 3 |
| `0xfc0a3a0c` | `+0xa0c` | `0x63951760` / `0x63951772` / `0x63f20f30` / 4 | `0x63951c2e` / `0x63951c40` / `0x63f2143b` / 4 |
| `0xfc0a3a10` | `+0xa10` | `0x63951782` / `0x6395178c` / `0x63f20f5e` / 1 | `0x63951c50` / `0x63951c5a` / `0x63f21475` / 1 |
| `0xfc0a3a14` | `+0xa14` | `0x63951786` / `0x6395178c` / `0x63f20f5e` / 2 | `0x63951c54` / `0x63951c5a` / `0x63f21475` / 2 |
| `0xfc0a3a18` | `+0xa18` | `0x6395178a` / `0x6395178c` / `0x63f20f5e` / 3 | `0x63951c58` / `0x63951c5a` / `0x63f21475` / 3 |
| `0xfc0a3a1c` | `+0xa1c` | `0x6395177a` / `0x6395178c` / `0x63f20f5e` / 4 | `0x63951c48` / `0x63951c5a` / `0x63f21475` / 4 |

### Registers `0xfc0a3a20..0xfc0a3a48`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a3a20` | `+0xa20` | `0x6395179c` / `0x639517a6` / `0x63f20f8c` / 1 | `0x63951c6a` / `0x63951c74` / `0x63f214af` / 1 |
| `0xfc0a3a24` | `+0xa24` | `0x639517a0` / `0x639517a6` / `0x63f20f8c` / 2 | `0x63951c6e` / `0x63951c74` / `0x63f214af` / 2 |
| `0xfc0a3a28` | `+0xa28` | `0x639517a4` / `0x639517a6` / `0x63f20f8c` / 3 | `0x63951c72` / `0x63951c74` / `0x63f214af` / 3 |
| `0xfc0a3a2c` | `+0xa2c` | `0x63951794` / `0x639517a6` / `0x63f20f8c` / 4 | `0x63951c62` / `0x63951c74` / `0x63f214af` / 4 |
| `0xfc0a3a30` | `+0xa30` | `0x639517b6` / `0x639517c0` / `0x63f20fba` / 1 | `0x63951c84` / `0x63951c8e` / `0x63f214e9` / 1 |
| `0xfc0a3a34` | `+0xa34` | `0x639517ba` / `0x639517c0` / `0x63f20fba` / 2 | `0x63951c88` / `0x63951c8e` / `0x63f214e9` / 2 |
| `0xfc0a3a38` | `+0xa38` | `0x639517be` / `0x639517c0` / `0x63f20fba` / 3 | `0x63951c8c` / `0x63951c8e` / `0x63f214e9` / 3 |
| `0xfc0a3a3c` | `+0xa3c` | `0x639517ae` / `0x639517c0` / `0x63f20fba` / 4 | `0x63951c7c` / `0x63951c8e` / `0x63f214e9` / 4 |
| `0xfc0a3a48` | `+0xa48` | `0x63951838` / `0x63951842` / `0x63f21088` / 1 | `0x63951d6e` / `0x63951d78` / `0x63f216f3` / 1 |

### Registers `0xfc0a3a4c..0xfc0a3a6c`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a3a4c` | `+0xa4c` | `0x6395183c` / `0x63951842` / `0x63f21088` / 2 | `0x63951d72` / `0x63951d78` / `0x63f216f3` / 2 |
| `0xfc0a3a50` | `+0xa50` | `0x63951840` / `0x63951842` / `0x63f21088` / 3 | `0x63951d76` / `0x63951d78` / `0x63f216f3` / 3 |
| `0xfc0a3a54` | `+0xa54` | `0x63951830` / `0x63951842` / `0x63f21088` / 4 | `0x63951d66` / `0x63951d78` / `0x63f216f3` / 4 |
| `0xfc0a3a58` | `+0xa58` | `0x63951852` / `0x6395185c` / `0x63f210b3` / 1 | `0x63951d88` / `0x63951d92` / `0x63f2172d` / 1 |
| `0xfc0a3a5c` | `+0xa5c` | `0x63951856` / `0x6395185c` / `0x63f210b3` / 2 | `0x63951d8c` / `0x63951d92` / `0x63f2172d` / 2 |
| `0xfc0a3a60` | `+0xa60` | `0x6395185a` / `0x6395185c` / `0x63f210b3` / 3 | `0x63951d90` / `0x63951d92` / `0x63f2172d` / 3 |
| `0xfc0a3a64` | `+0xa64` | `0x6395184a` / `0x6395185c` / `0x63f210b3` / 4 | `0x63951d80` / `0x63951d92` / `0x63f2172d` / 4 |
| `0xfc0a3a68` | `+0xa68` | `0x6395186c` / `0x63951876` / `0x63f210de` / 1 | `0x63951da2` / `0x63951dac` / `0x63f21767` / 1 |
| `0xfc0a3a6c` | `+0xa6c` | `0x63951870` / `0x63951876` / `0x63f210de` / 2 | `0x63951da6` / `0x63951dac` / `0x63f21767` / 2 |

### Registers `0xfc0a3a70..0xfc0a3a90`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a3a70` | `+0xa70` | `0x63951874` / `0x63951876` / `0x63f210de` / 3 | `0x63951daa` / `0x63951dac` / `0x63f21767` / 3 |
| `0xfc0a3a74` | `+0xa74` | `0x63951864` / `0x63951876` / `0x63f210de` / 4 | `0x63951d9a` / `0x63951dac` / `0x63f21767` / 4 |
| `0xfc0a3a78` | `+0xa78` | `0x63951886` / `0x63951890` / `0x63f21109` / 1 | `0x63951dbc` / `0x63951dc6` / `0x63f217a1` / 1 |
| `0xfc0a3a7c` | `+0xa7c` | `0x6395188a` / `0x63951890` / `0x63f21109` / 2 | `0x63951dc0` / `0x63951dc6` / `0x63f217a1` / 2 |
| `0xfc0a3a80` | `+0xa80` | `0x6395188e` / `0x63951890` / `0x63f21109` / 3 | `0x63951dc4` / `0x63951dc6` / `0x63f217a1` / 3 |
| `0xfc0a3a84` | `+0xa84` | `0x6395187e` / `0x63951890` / `0x63f21109` / 4 | `0x63951db4` / `0x63951dc6` / `0x63f217a1` / 4 |
| `0xfc0a3a88` | `+0xa88` | `0x639518a0` / `0x639518aa` / `0x63f21134` / 1 | `0x63951dd6` / `0x63951de0` / `0x63f217db` / 1 |
| `0xfc0a3a8c` | `+0xa8c` | `0x639518a4` / `0x639518aa` / `0x63f21134` / 2 | `0x63951dda` / `0x63951de0` / `0x63f217db` / 2 |
| `0xfc0a3a90` | `+0xa90` | `0x639518a8` / `0x639518aa` / `0x63f21134` / 3 | `0x63951dde` / `0x63951de0` / `0x63f217db` / 3 |

### Registers `0xfc0a3a94..0xfc0a3ab4`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a3a94` | `+0xa94` | `0x63951898` / `0x639518aa` / `0x63f21134` / 4 | `0x63951dce` / `0x63951de0` / `0x63f217db` / 4 |
| `0xfc0a3a98` | `+0xa98` | `0x639518ba` / `0x639518c4` / `0x63f2115f` / 1 | `0x63951df0` / `0x63951dfa` / `0x63f21815` / 1 |
| `0xfc0a3a9c` | `+0xa9c` | `0x639518be` / `0x639518c4` / `0x63f2115f` / 2 | `0x63951df4` / `0x63951dfa` / `0x63f21815` / 2 |
| `0xfc0a3aa0` | `+0xaa0` | `0x639518c2` / `0x639518c4` / `0x63f2115f` / 3 | `0x63951df8` / `0x63951dfa` / `0x63f21815` / 3 |
| `0xfc0a3aa4` | `+0xaa4` | `0x639518b2` / `0x639518c4` / `0x63f2115f` / 4 | `0x63951de8` / `0x63951dfa` / `0x63f21815` / 4 |
| `0xfc0a3aa8` | `+0xaa8` | `0x639518d4` / `0x639518de` / `0x63f2118a` / 1 | `0x63951e0a` / `0x63951e14` / `0x63f2184f` / 1 |
| `0xfc0a3aac` | `+0xaac` | `0x639518d8` / `0x639518de` / `0x63f2118a` / 2 | `0x63951e0e` / `0x63951e14` / `0x63f2184f` / 2 |
| `0xfc0a3ab0` | `+0xab0` | `0x639518dc` / `0x639518de` / `0x63f2118a` / 3 | `0x63951e12` / `0x63951e14` / `0x63f2184f` / 3 |
| `0xfc0a3ab4` | `+0xab4` | `0x639518cc` / `0x639518de` / `0x63f2118a` / 4 | `0x63951e02` / `0x63951e14` / `0x63f2184f` / 4 |

### Registers `0xfc0a3ab8..0xfc0a4908`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a3ab8` | `+0xab8` | `0x639518ee` / `0x639518f8` / `0x63f211b5` / 1 | `0x63951e24` / `0x63951e2e` / `0x63f21889` / 1 |
| `0xfc0a3abc` | `+0xabc` | `0x639518f2` / `0x639518f8` / `0x63f211b5` / 2 | `0x63951e28` / `0x63951e2e` / `0x63f21889` / 2 |
| `0xfc0a3ac0` | `+0xac0` | `0x639518f6` / `0x639518f8` / `0x63f211b5` / 3 | `0x63951e2c` / `0x63951e2e` / `0x63f21889` / 3 |
| `0xfc0a3ac4` | `+0xac4` | `0x639518e6` / `0x639518f8` / `0x63f211b5` / 4 | `0x63951e1c` / `0x63951e2e` / `0x63f21889` / 4 |
| `0xfc0a3ad0` | `+0xad0` | — | `0x63952110` / `0x63952114` / `0x63f21cb9` / 1 |
| `0xfc0a3d00` | `+0xd00` | `0x63951b62` / `0x63951b66` / `0x63f20403` / 1 | `0x63952128` / `0x6395212c` / `0x63f21d0f` / 1 |
| `0xfc0a4900` | `+0x900` | — | `0x63951c1c` / `0x63951c26` / `0x63f21401` / 1 |
| `0xfc0a4904` | `+0x904` | — | `0x63951c20` / `0x63951c26` / `0x63f21401` / 2 |
| `0xfc0a4908` | `+0x908` | — | `0x63951c24` / `0x63951c26` / `0x63f21401` / 3 |

### Registers `0xfc0a490c..0xfc0a492c`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a490c` | `+0x90c` | — | `0x63951c14` / `0x63951c26` / `0x63f21401` / 4 |
| `0xfc0a4910` | `+0x910` | `0x63951804` / `0x6395180e` / `0x63f21038` / 1 | `0x63951d3a` / `0x63951d44` / `0x63f2167f` / 1 |
| `0xfc0a4914` | `+0x914` | `0x63951808` / `0x6395180e` / `0x63f21038` / 2 | `0x63951d3e` / `0x63951d44` / `0x63f2167f` / 2 |
| `0xfc0a4918` | `+0x918` | `0x6395180c` / `0x6395180e` / `0x63f21038` / 3 | `0x63951d42` / `0x63951d44` / `0x63f2167f` / 3 |
| `0xfc0a491c` | `+0x91c` | `0x639517fc` / `0x6395180e` / `0x63f21038` / 4 | `0x63951d32` / `0x63951d44` / `0x63f2167f` / 4 |
| `0xfc0a4920` | `+0x920` | `0x6395181e` / `0x63951828` / `0x63f21060` / 1 | `0x63951d54` / `0x63951d5e` / `0x63f216b9` / 1 |
| `0xfc0a4924` | `+0x924` | `0x63951822` / `0x63951828` / `0x63f21060` / 2 | `0x63951d58` / `0x63951d5e` / `0x63f216b9` / 2 |
| `0xfc0a4928` | `+0x928` | `0x63951826` / `0x63951828` / `0x63f21060` / 3 | `0x63951d5c` / `0x63951d5e` / `0x63f216b9` / 3 |
| `0xfc0a492c` | `+0x92c` | `0x63951816` / `0x63951828` / `0x63f21060` / 4 | `0x63951d4c` / `0x63951d5e` / `0x63f216b9` / 4 |

### Registers `0xfc0a4930..0xfc0a4970`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a4930` | `+0x930` | — | `0x63952104` / `0x63952108` / `0x63f21c8e` / 1 |
| `0xfc0a4950` | `+0x950` | — | `0x63952064` / `0x6395206e` / `0x63f21b07` / 1 |
| `0xfc0a4954` | `+0x954` | — | `0x63952068` / `0x6395206e` / `0x63f21b07` / 2 |
| `0xfc0a495c` | `+0x95c` | — | `0x6395205c` / `0x6395206e` / `0x63f21b07` / 4 |
| `0xfc0a4960` | `+0x960` | — | `0x6395207e` / `0x63952088` / `0x63f21b41` / 1 |
| `0xfc0a4964` | `+0x964` | — | `0x63952082` / `0x63952088` / `0x63f21b41` / 2 |
| `0xfc0a4968` | `+0x968` | — | `0x63952086` / `0x63952088` / `0x63f21b41` / 3 |
| `0xfc0a496c` | `+0x96c` | — | `0x63952076` / `0x63952088` / `0x63f21b41` / 4 |
| `0xfc0a4970` | `+0x970` | — | `0x639520cc` / `0x639520d6` / `0x63f21bef` / 1 |

### Registers `0xfc0a4974..0xfc0a4a04`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a4974` | `+0x974` | — | `0x639520d0` / `0x639520d6` / `0x63f21bef` / 2 |
| `0xfc0a4978` | `+0x978` | — | `0x639520d4` / `0x639520d6` / `0x63f21bef` / 3 |
| `0xfc0a497c` | `+0x97c` | — | `0x639520c4` / `0x639520d6` / `0x63f21bef` / 4 |
| `0xfc0a4980` | `+0x980` | — | `0x639520e6` / `0x639520f0` / `0x63f21c29` / 1 |
| `0xfc0a4984` | `+0x984` | — | `0x639520ea` / `0x639520f0` / `0x63f21c29` / 2 |
| `0xfc0a4988` | `+0x988` | — | `0x639520ee` / `0x639520f0` / `0x63f21c29` / 3 |
| `0xfc0a498c` | `+0x98c` | — | `0x639520de` / `0x639520f0` / `0x63f21c29` / 4 |
| `0xfc0a4a00` | `+0xa00` | — | `0x63951c9e` / `0x63951ca8` / `0x63f21523` / 1 |
| `0xfc0a4a04` | `+0xa04` | — | `0x63951ca2` / `0x63951ca8` / `0x63f21523` / 2 |

### Registers `0xfc0a4a08..0xfc0a4a28`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a4a08` | `+0xa08` | — | `0x63951ca6` / `0x63951ca8` / `0x63f21523` / 3 |
| `0xfc0a4a0c` | `+0xa0c` | — | `0x63951c96` / `0x63951ca8` / `0x63f21523` / 4 |
| `0xfc0a4a10` | `+0xa10` | — | `0x63951cb8` / `0x63951cc2` / `0x63f2155d` / 1 |
| `0xfc0a4a14` | `+0xa14` | — | `0x63951cbc` / `0x63951cc2` / `0x63f2155d` / 2 |
| `0xfc0a4a18` | `+0xa18` | — | `0x63951cc0` / `0x63951cc2` / `0x63f2155d` / 3 |
| `0xfc0a4a1c` | `+0xa1c` | — | `0x63951cb0` / `0x63951cc2` / `0x63f2155d` / 4 |
| `0xfc0a4a20` | `+0xa20` | — | `0x63951cd2` / `0x63951cdc` / `0x63f21597` / 1 |
| `0xfc0a4a24` | `+0xa24` | — | `0x63951cd6` / `0x63951cdc` / `0x63f21597` / 2 |
| `0xfc0a4a28` | `+0xa28` | — | `0x63951cda` / `0x63951cdc` / `0x63f21597` / 3 |

### Registers `0xfc0a4a2c..0xfc0a4a54`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a4a2c` | `+0xa2c` | — | `0x63951cca` / `0x63951cdc` / `0x63f21597` / 4 |
| `0xfc0a4a30` | `+0xa30` | — | `0x63951cec` / `0x63951cf6` / `0x63f215d1` / 1 |
| `0xfc0a4a34` | `+0xa34` | — | `0x63951cf0` / `0x63951cf6` / `0x63f215d1` / 2 |
| `0xfc0a4a38` | `+0xa38` | — | `0x63951cf4` / `0x63951cf6` / `0x63f215d1` / 3 |
| `0xfc0a4a3c` | `+0xa3c` | — | `0x63951ce4` / `0x63951cf6` / `0x63f215d1` / 4 |
| `0xfc0a4a48` | `+0xa48` | `0x63951908` / `0x63951912` / `0x63f211e0` / 1 | `0x63951e3e` / `0x63951e48` / `0x63f218c3` / 1 |
| `0xfc0a4a4c` | `+0xa4c` | `0x6395190c` / `0x63951912` / `0x63f211e0` / 2 | `0x63951e42` / `0x63951e48` / `0x63f218c3` / 2 |
| `0xfc0a4a50` | `+0xa50` | `0x63951910` / `0x63951912` / `0x63f211e0` / 3 | `0x63951e46` / `0x63951e48` / `0x63f218c3` / 3 |
| `0xfc0a4a54` | `+0xa54` | `0x63951900` / `0x63951912` / `0x63f211e0` / 4 | `0x63951e36` / `0x63951e48` / `0x63f218c3` / 4 |

### Registers `0xfc0a4a58..0xfc0a4a78`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a4a58` | `+0xa58` | `0x63951922` / `0x6395192c` / `0x63f2120b` / 1 | `0x63951e58` / `0x63951e62` / `0x63f218fd` / 1 |
| `0xfc0a4a5c` | `+0xa5c` | `0x63951926` / `0x6395192c` / `0x63f2120b` / 2 | `0x63951e5c` / `0x63951e62` / `0x63f218fd` / 2 |
| `0xfc0a4a60` | `+0xa60` | `0x6395192a` / `0x6395192c` / `0x63f2120b` / 3 | `0x63951e60` / `0x63951e62` / `0x63f218fd` / 3 |
| `0xfc0a4a64` | `+0xa64` | `0x6395191a` / `0x6395192c` / `0x63f2120b` / 4 | `0x63951e50` / `0x63951e62` / `0x63f218fd` / 4 |
| `0xfc0a4a68` | `+0xa68` | `0x6395193c` / `0x63951946` / `0x63f21236` / 1 | `0x63951f94` / `0x63951f9e` / `0x63f21937` / 1 |
| `0xfc0a4a6c` | `+0xa6c` | `0x63951940` / `0x63951946` / `0x63f21236` / 2 | `0x63951f98` / `0x63951f9e` / `0x63f21937` / 2 |
| `0xfc0a4a70` | `+0xa70` | `0x63951944` / `0x63951946` / `0x63f21236` / 3 | `0x63951f9c` / `0x63951f9e` / `0x63f21937` / 3 |
| `0xfc0a4a74` | `+0xa74` | `0x63951934` / `0x63951946` / `0x63f21236` / 4 | `0x63951f8c` / `0x63951f9e` / `0x63f21937` / 4 |
| `0xfc0a4a78` | `+0xa78` | `0x63951956` / `0x63951960` / `0x63f21261` / 1 | `0x63951fae` / `0x63951fb8` / `0x63f21971` / 1 |

### Registers `0xfc0a4a7c..0xfc0a4a9c`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a4a7c` | `+0xa7c` | `0x6395195a` / `0x63951960` / `0x63f21261` / 2 | `0x63951fb2` / `0x63951fb8` / `0x63f21971` / 2 |
| `0xfc0a4a80` | `+0xa80` | `0x6395195e` / `0x63951960` / `0x63f21261` / 3 | `0x63951fb6` / `0x63951fb8` / `0x63f21971` / 3 |
| `0xfc0a4a84` | `+0xa84` | `0x6395194e` / `0x63951960` / `0x63f21261` / 4 | `0x63951fa6` / `0x63951fb8` / `0x63f21971` / 4 |
| `0xfc0a4a88` | `+0xa88` | `0x63951970` / `0x6395197a` / `0x63f2128c` / 1 | `0x63951fc8` / `0x63951fd2` / `0x63f219ab` / 1 |
| `0xfc0a4a8c` | `+0xa8c` | `0x63951974` / `0x6395197a` / `0x63f2128c` / 2 | `0x63951fcc` / `0x63951fd2` / `0x63f219ab` / 2 |
| `0xfc0a4a90` | `+0xa90` | `0x63951978` / `0x6395197a` / `0x63f2128c` / 3 | `0x63951fd0` / `0x63951fd2` / `0x63f219ab` / 3 |
| `0xfc0a4a94` | `+0xa94` | `0x63951968` / `0x6395197a` / `0x63f2128c` / 4 | `0x63951fc0` / `0x63951fd2` / `0x63f219ab` / 4 |
| `0xfc0a4a98` | `+0xa98` | `0x6395198a` / `0x63951994` / `0x63f212b7` / 1 | `0x63951fe2` / `0x63951fec` / `0x63f219e5` / 1 |
| `0xfc0a4a9c` | `+0xa9c` | `0x6395198e` / `0x63951994` / `0x63f212b7` / 2 | `0x63951fe6` / `0x63951fec` / `0x63f219e5` / 2 |

### Registers `0xfc0a4aa0..0xfc0a4ac0`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a4aa0` | `+0xaa0` | `0x63951992` / `0x63951994` / `0x63f212b7` / 3 | `0x63951fea` / `0x63951fec` / `0x63f219e5` / 3 |
| `0xfc0a4aa4` | `+0xaa4` | `0x63951982` / `0x63951994` / `0x63f212b7` / 4 | `0x63951fda` / `0x63951fec` / `0x63f219e5` / 4 |
| `0xfc0a4aa8` | `+0xaa8` | `0x639519a4` / `0x639519ae` / `0x63f212e2` / 1 | `0x63951ffc` / `0x63952006` / `0x63f21a1f` / 1 |
| `0xfc0a4aac` | `+0xaac` | `0x639519a8` / `0x639519ae` / `0x63f212e2` / 2 | `0x63952000` / `0x63952006` / `0x63f21a1f` / 2 |
| `0xfc0a4ab0` | `+0xab0` | `0x639519ac` / `0x639519ae` / `0x63f212e2` / 3 | `0x63952004` / `0x63952006` / `0x63f21a1f` / 3 |
| `0xfc0a4ab4` | `+0xab4` | `0x6395199c` / `0x639519ae` / `0x63f212e2` / 4 | `0x63951ff4` / `0x63952006` / `0x63f21a1f` / 4 |
| `0xfc0a4ab8` | `+0xab8` | `0x63951ae0` / `0x63951aea` / `0x63f2130d` / 1 | `0x63952016` / `0x63952020` / `0x63f21a59` / 1 |
| `0xfc0a4abc` | `+0xabc` | `0x63951ae4` / `0x63951aea` / `0x63f2130d` / 2 | `0x6395201a` / `0x63952020` / `0x63f21a59` / 2 |
| `0xfc0a4ac0` | `+0xac0` | `0x63951ae8` / `0x63951aea` / `0x63f2130d` / 3 | `0x6395201e` / `0x63952020` / `0x63f21a59` / 3 |

### Registers `0xfc0a4ac4..0xfc0a6d00`

| Register | Page offset | Compact dump (load / call / format / argument) | Extended dump (load / call / format / argument) |
| --- | --- | --- | --- |
| `0xfc0a4ac4` | `+0xac4` | `0x63951ad8` / `0x63951aea` / `0x63f2130d` / 4 | `0x6395200e` / `0x63952020` / `0x63f21a59` / 4 |
| `0xfc0a4ad0` | `+0xad0` | — | `0x6395211c` / `0x63952120` / `0x63f21ce4` / 1 |
| `0xfc0a4d00` | `+0xd00` | — | `0x63952134` / `0x63952138` / `0x63f21d3a` / 1 |
| `0xfc0a5100` | `+0x100` | — | `0x63952140` / `0x63952144` / `0x63f21d65` / 1 |
| `0xfc0a5104` | `+0x104` | `0x63951b7a` / `0x63951b7e` / `0x63f213b5` / 1 | — |
| `0xfc0a5500` | `+0x500` | `0x63951b6e` / `0x63951b72` / `0x63f2041a` / 1 | — |
| `0xfc0a5d00` | `+0xd00` | `0x63951b86` / `0x001feffc` / `0x63f2042c` / 1 | `0x63952158` / `0x6395215c` / `0x63f21dbb` / 1 |
| `0xfc0a6100` | `+0x100` | — | `0x6395214c` / `0x63952150` / `0x63f21d90` / 1 |
| `0xfc0a6d00` | `+0xd00` | — | `0x63952164` / `0x001feffc` / `0x63f21de6` / 1 |
