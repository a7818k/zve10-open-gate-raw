# E8117 — Receiver status report order and per-register accessors

2026-12-02. ILCE-6400 2.00, ORIL base `0x635c6000`,
`av-cam.bin` SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Run `python -m unittest -v tests.test_dfeout_report_operands tests.test_dfeout_register_setters`
from the repository root with the E8115 extraction and the pinned dependencies.

The receiver dump begins at `0x6377ddf8`, two bytes before the indexed push.
That initial instruction supplies `0xfc0f0150`; its sampled word is the
fourth diagnostic argument, on the stack. The three calls consume 13, 16 and
12 device samples. Their format VAs are `0x63ef22fa`, `0x63ef2361` and
`0x63ef23dd`. The first reports clock, reset and lane configuration. The
second reports paired link and lane status including alignment and skew. The
third reports paired receiver errors and related fields. The table gives
exactly which address reaches which argument. A status name establishes the
firmware's interpretation of a sample. Its physical bit polarity, cause and
update timing require separate evidence.

**Diagnostic replay.** Under the E8115 warm logger policy, both independent
marker patterns reached the same argument positions at the original logger.
Each call returned at `0x001ff000` with zero stub hits and zero device writes.
The separate cold control reaches one modeled kernel external. Formula, input
hash checks, return guard and full ordered-trace digest are in the E8115
method and `tests.test_dfeout_report_operands`.

**Accessor replay.** A second Cortex-A9 instance maps a single original
code page RX, declared fixture pages and the return sentinel. Each small
accessor returns within 64 instructions with zero stubs. The harness tests
the full-width stores and status getters with `0xa5963cf0` and `0x5a69c30f`.
It verifies the exact device address, width, PC and value. The six status
getters additionally return the sampled word in r0. Accessors in the table
are individual routines within the broad Phase 0 extent keyed at
`0x6378a462`. Firmware callers and sensor-mode configuration order remain
open. All device accesses in this record used host-side Unicorn fixtures.

| Control entry | Read PC | Write PC | Field replaced at receiver +0x000 |
| --- | --- | --- | --- |
| `0x6378a69c` | `0x6378a69e` | `0x6378a6a4` | Bits 25..24 |
| `0x6378a6ac` | `0x6378a6ae` | `0x6378a6b4` | Bits 19..16 |
| `0x6378a6bc` | `0x6378a6c0` | `0x6378a6c6` | Bits 15..8 |
| `0x6378a6d0` | `0x6378a6d4` | `0x6378a6da` | Bits 7..0 |

Each control routine reads and writes a full word. Replays crossed three
initial words with three r0 inputs and verified every preserved bit.
The separate write at +0x004 retains the low two argument bits and issues
no device read. Each remaining direct setter transfers r0 unchanged.
The access width is four bytes throughout. In the diagnostic column the
last number is the one-based variadic argument, with position 4 at [sp].

### Registers `0xfc0f0000..0xfc0f0028`

| Register | Receiver page offset | Diagnostic load / call / format / argument | Other original accessor |
| --- | --- | --- | --- |
| `0xfc0f0000` | `+0x000` | `0x6377de3e` / `0x6377de48` / `0x63ef22fa` / 1 | Four bit-field updates. See the control-word table above. |
| `0xfc0f0004` | `+0x004` | `0x6377de42` / `0x6377de48` / `0x63ef22fa` / 2 | `0x6378a6e4` writes r0 & 3 at `0x6378a6ea`. |
| `0xfc0f0008` | `+0x008` | — | `0x6378a6f4` writes r0 at `0x6378a6f6`. |
| `0xfc0f0010` | `+0x010` | — | `0x6378a700` writes r0 at `0x6378a702`. |
| `0xfc0f001c` | `+0x01c` | — | `0x6378a70c` writes r0 at `0x6378a70e`. |
| `0xfc0f0020` | `+0x020` | — | `0x6378a718` writes r0 at `0x6378a71a`. |
| `0xfc0f0024` | `+0x024` | — | `0x6378a724` writes r0 at `0x6378a726`. |
| `0xfc0f0028` | `+0x028` | — | `0x6378a730` writes r0 at `0x6378a732`. |

### Registers `0xfc0f002c..0xfc0f0048`

| Register | Receiver page offset | Diagnostic load / call / format / argument | Other original accessor |
| --- | --- | --- | --- |
| `0xfc0f002c` | `+0x02c` | — | `0x6378a73c` writes r0 at `0x6378a73e`. |
| `0xfc0f0030` | `+0x030` | — | `0x6378a748` writes r0 at `0x6378a74a`. |
| `0xfc0f0034` | `+0x034` | — | `0x6378a754` writes r0 at `0x6378a756`. |
| `0xfc0f0038` | `+0x038` | — | `0x6378a760` writes r0 at `0x6378a762`. |
| `0xfc0f003c` | `+0x03c` | — | `0x6378a76c` writes r0 at `0x6378a76e`. |
| `0xfc0f0040` | `+0x040` | — | `0x6378a778` writes r0 at `0x6378a77a`. |
| `0xfc0f0044` | `+0x044` | — | `0x6378a784` writes r0 at `0x6378a786`. |
| `0xfc0f0048` | `+0x048` | — | `0x6378a790` writes r0 at `0x6378a792`. |

### Registers `0xfc0f004c..0xfc0f0068`

| Register | Receiver page offset | Diagnostic load / call / format / argument | Other original accessor |
| --- | --- | --- | --- |
| `0xfc0f004c` | `+0x04c` | — | `0x6378a79c` writes r0 at `0x6378a79e`. |
| `0xfc0f0050` | `+0x050` | `0x6377de46` / `0x6377de48` / `0x63ef22fa` / 3 | `0x6378a7a8` writes r0 at `0x6378a7aa`. |
| `0xfc0f0054` | `+0x054` | `0x6377de08` / `0x6377de48` / `0x63ef22fa` / 5 | `0x6378a7b4` writes r0 at `0x6378a7b6`. |
| `0xfc0f0058` | `+0x058` | `0x6377de14` / `0x6377de48` / `0x63ef22fa` / 7 | `0x6378a7c0` writes r0 at `0x6378a7c2`. |
| `0xfc0f005c` | `+0x05c` | — | `0x6378a7cc` writes r0 at `0x6378a7ce`. |
| `0xfc0f0060` | `+0x060` | `0x6377de20` / `0x6377de48` / `0x63ef22fa` / 9 | `0x6378a7d8` writes r0 at `0x6378a7da`. |
| `0xfc0f0064` | `+0x064` | — | `0x6378a7e4` writes r0 at `0x6378a7e6`. |
| `0xfc0f0068` | `+0x068` | — | `0x6378a7f0` writes r0 at `0x6378a7f2`. |

### Registers `0xfc0f006c..0xfc0f0088`

| Register | Receiver page offset | Diagnostic load / call / format / argument | Other original accessor |
| --- | --- | --- | --- |
| `0xfc0f006c` | `+0x06c` | — | `0x6378a7fc` writes r0 at `0x6378a7fe`. |
| `0xfc0f0070` | `+0x070` | — | `0x6378a808` writes r0 at `0x6378a80a`. |
| `0xfc0f0074` | `+0x074` | — | `0x6378a814` writes r0 at `0x6378a816`. |
| `0xfc0f0078` | `+0x078` | `0x6377de26` / `0x6377de48` / `0x63ef22fa` / 10 | — |
| `0xfc0f007c` | `+0x07c` | `0x6377de32` / `0x6377de48` / `0x63ef22fa` / 12 | `0x6378a820` returns the word read at `0x6378a822`. |
| `0xfc0f0080` | `+0x080` | `0x6377dea0` / `0x6377deaa` / `0x63ef2361` / 1 | — |
| `0xfc0f0084` | `+0x084` | — | `0x6378a82c` writes r0 at `0x6378a82e`. |
| `0xfc0f0088` | `+0x088` | `0x6377dea8` / `0x6377deaa` / `0x63ef2361` / 3 | `0x6378a838` writes r0 at `0x6378a83a`. |

### Registers `0xfc0f008c..0xfc0f00ac`

| Register | Receiver page offset | Diagnostic load / call / format / argument | Other original accessor |
| --- | --- | --- | --- |
| `0xfc0f008c` | `+0x08c` | — | `0x6378a844` writes r0 at `0x6378a846`. |
| `0xfc0f0090` | `+0x090` | — | `0x6378a850` writes r0 at `0x6378a852`. |
| `0xfc0f0098` | `+0x098` | `0x6377de58` / `0x6377deaa` / `0x63ef2361` / 5 | — |
| `0xfc0f009c` | `+0x09c` | `0x6377de64` / `0x6377deaa` / `0x63ef2361` / 7 | — |
| `0xfc0f00a0` | `+0x0a0` | `0x6377de70` / `0x6377deaa` / `0x63ef2361` / 9 | — |
| `0xfc0f00a4` | `+0x0a4` | `0x6377de7c` / `0x6377deaa` / `0x63ef2361` / 11 | — |
| `0xfc0f00a8` | `+0x0a8` | `0x6377de88` / `0x6377deaa` / `0x63ef2361` / 13 | — |
| `0xfc0f00ac` | `+0x0ac` | `0x6377de94` / `0x6377deaa` / `0x63ef2361` / 15 | — |

### Registers `0xfc0f00b0..0xfc0f014c`

| Register | Receiver page offset | Diagnostic load / call / format / argument | Other original accessor |
| --- | --- | --- | --- |
| `0xfc0f00b0` | `+0x0b0` | `0x6377deea` / `0x6377def4` / `0x63ef23dd` / 1 | `0x6378a85c` returns the word read at `0x6378a85e`. |
| `0xfc0f00b4` | `+0x0b4` | `0x6377def2` / `0x6377def4` / `0x63ef23dd` / 3 | — |
| `0xfc0f00b8` | `+0x0b8` | `0x6377deba` / `0x6377def4` / `0x63ef23dd` / 5 | `0x6378a868` returns the word read at `0x6378a86a`. |
| `0xfc0f00bc` | `+0x0bc` | `0x6377dec6` / `0x6377def4` / `0x63ef23dd` / 7 | — |
| `0xfc0f00c0` | `+0x0c0` | `0x6377ded2` / `0x6377def4` / `0x63ef23dd` / 9 | — |
| `0xfc0f00c4` | `+0x0c4` | `0x6377dede` / `0x6377def4` / `0x63ef23dd` / 11 | `0x6378a874` writes r0 at `0x6378a876`. |
| `0xfc0f00c8` | `+0x0c8` | — | `0x6378a880` writes r0 at `0x6378a882`. |
| `0xfc0f014c` | `+0x14c` | — | `0x6378a940` writes r0 at `0x6378a942`. |

### Registers `0xfc0f0150..0xfc0f0178`

| Register | Receiver page offset | Diagnostic load / call / format / argument | Other original accessor |
| --- | --- | --- | --- |
| `0xfc0f0150` | `+0x150` | `0x6377ddfe` / `0x6377de48` / `0x63ef22fa` / 4 | `0x6378a94c` writes r0 at `0x6378a94e`. |
| `0xfc0f0154` | `+0x154` | `0x6377de0e` / `0x6377de48` / `0x63ef22fa` / 6 | `0x6378a958` writes r0 at `0x6378a95a`. |
| `0xfc0f0158` | `+0x158` | `0x6377de1a` / `0x6377de48` / `0x63ef22fa` / 8 | `0x6378a964` writes r0 at `0x6378a966`. |
| `0xfc0f015c` | `+0x15c` | — | `0x6378a970` writes r0 at `0x6378a972`. |
| `0xfc0f0164` | `+0x164` | — | `0x6378a97c` writes r0 at `0x6378a97e`. |
| `0xfc0f0170` | `+0x170` | — | `0x6378a988` writes r0 at `0x6378a98a`. |
| `0xfc0f0174` | `+0x174` | — | `0x6378a994` writes r0 at `0x6378a996`. |
| `0xfc0f0178` | `+0x178` | `0x6377de2c` / `0x6377de48` / `0x63ef22fa` / 11 | — |

### Registers `0xfc0f017c..0xfc0f01a0`

| Register | Receiver page offset | Diagnostic load / call / format / argument | Other original accessor |
| --- | --- | --- | --- |
| `0xfc0f017c` | `+0x17c` | `0x6377de38` / `0x6377de48` / `0x63ef22fa` / 13 | `0x6378a9a0` returns the word read at `0x6378a9a2`. |
| `0xfc0f0180` | `+0x180` | `0x6377dea4` / `0x6377deaa` / `0x63ef2361` / 2 | — |
| `0xfc0f0184` | `+0x184` | — | `0x6378a9ac` writes r0 at `0x6378a9ae`. |
| `0xfc0f0188` | `+0x188` | `0x6377de50` / `0x6377deaa` / `0x63ef2361` / 4 | `0x6378a9b8` writes r0 at `0x6378a9ba`. |
| `0xfc0f018c` | `+0x18c` | — | `0x6378a9c4` writes r0 at `0x6378a9c6`. |
| `0xfc0f0198` | `+0x198` | `0x6377de5e` / `0x6377deaa` / `0x63ef2361` / 6 | — |
| `0xfc0f019c` | `+0x19c` | `0x6377de6a` / `0x6377deaa` / `0x63ef2361` / 8 | — |
| `0xfc0f01a0` | `+0x1a0` | `0x6377de76` / `0x6377deaa` / `0x63ef2361` / 10 | — |

### Registers `0xfc0f01a4..0xfc0f01c4`

| Register | Receiver page offset | Diagnostic load / call / format / argument | Other original accessor |
| --- | --- | --- | --- |
| `0xfc0f01a4` | `+0x1a4` | `0x6377de82` / `0x6377deaa` / `0x63ef2361` / 12 | — |
| `0xfc0f01a8` | `+0x1a8` | `0x6377de8e` / `0x6377deaa` / `0x63ef2361` / 14 | — |
| `0xfc0f01ac` | `+0x1ac` | `0x6377de9a` / `0x6377deaa` / `0x63ef2361` / 16 | — |
| `0xfc0f01b0` | `+0x1b0` | `0x6377deee` / `0x6377def4` / `0x63ef23dd` / 2 | `0x6378a9d0` returns the word read at `0x6378a9d2`. |
| `0xfc0f01b4` | `+0x1b4` | `0x6377deb2` / `0x6377def4` / `0x63ef23dd` / 4 | — |
| `0xfc0f01b8` | `+0x1b8` | `0x6377dec0` / `0x6377def4` / `0x63ef23dd` / 6 | `0x6378a9dc` returns the word read at `0x6378a9de`. |
| `0xfc0f01bc` | `+0x1bc` | `0x6377decc` / `0x6377def4` / `0x63ef23dd` / 8 | — |
| `0xfc0f01c0` | `+0x1c0` | `0x6377ded8` / `0x6377def4` / `0x63ef23dd` / 10 | — |
| `0xfc0f01c4` | `+0x1c4` | `0x6377dee4` / `0x6377def4` / `0x63ef23dd` / 12 | `0x6378a9e8` writes r0 at `0x6378a9ea`. |
