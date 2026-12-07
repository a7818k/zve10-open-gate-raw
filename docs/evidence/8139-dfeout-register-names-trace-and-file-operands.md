# E8139. Original lookup tables, kernel trace records and a stock request filename

The SHA-256 of ILCE-6400 2.00 `av-cam.bin` is
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Run `python -m unittest tests.test_dfeout_string_tables -v` with that
image and its matching extracted system modules. The five tests use
Unicorn 2.1.4. The linked harness verifies every additional local binary's
SHA-256 before execution. Both external-call counters stay zero throughout
the measured sequences.

| Inputs | Stock transfer and replay result |
| --- | --- |
| Resource IDs 4, 5 and 7 | The 42-row lookup at `0x638f2cf0` returns the second word of the matching 8-byte record in `0x64542668`. Results are `0x63f135a5`, `0x63f135b5` and `0x63f135cb`. An unknown ID reaches the fallback. |
| Event table indices 23 and 26 | The separate getters at `0x63688208` and `0x6368fe44` both return `0x63eb3d76`. The preceding indices return different values. |
| Mailbox row 24 | The original registration at `0x639ecfcc` installs `0x645558a0`. The listing code from E8127 renders that row's description at `0x63f56a4d` into its stack buffer. |
| Monitoring descriptors | With the two gates at `0x644d1405` and `0x644d1409` enabled, selector 1 at `0x63bea8b0` renders all 24 records from `0x6457d16c` into 525 bytes. A read at `0x63bea862` selects each 16-byte row's first word. The output contains each indexed name, including `0x63f87c8e`, `0x63f87d0a`, `0x63f87d19`, `0x63f87d70` and `0x63f87e05`. Disabling the gates produces zero bytes. |
| Two horizontal-sequence markers | The original callers at `0x63923c98` and `0x63924102` pass `0x63f17cc1` and `0x63f17dce` to the stock kernel trace writer at `0x60123644`. A disabled ring stays untouched. An enabled two-record ring receives each string at record offset 16, and the cursor advances to one and two. |
| DFE filename | From `0x639a8b52` the guest follows the stock table's first entry and passes `0x63f3d5fb` into the native request constructor. At `0x639ae344` the code calls the bounded copy with this source and a capacity of 64. Both the original pointer and stored bytes are checked. The stop at `0x639ae34a` precedes submission of the request. |

The four-image replay initially reached an unresolved kernel service for
both trace markers. The `liro.ko` relocation at `.rel.init.data + 0x2c4`
names `tmonitor_write`. Kallsyms from the matching kernel supplies the
implementation. The filename case also required the two real kernel
targets of the UIPC module's `__memzero` and `_find_first_zero_bit_le`
relocations. The two in-range ARM jump veneers transfer directly to stock
instructions at `0x602592e0` and `0x6025803c`. The tests verify all three
addresses against the hash-checked kernel's own kallsyms. The earlier
stubbed variants earn no credit.

The gates, writable output, trace ring, and two descriptor live-ins on
the filename caller's stack are bounded guest fixtures. None of these
results establishes a physical sensor schedule, a live trace event, or
successful loading of firmware by the camera.
