# E8138 — Formatter readiness wait through the stock timer and scheduler

ILCE-6400 2.00 `av-cam.bin`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`,
and `vmlinux.bin`, SHA-256
`12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707`.
The linked OSAL, LIRO and backup modules and the logger warm-up policy have
the identities in E8126. Unicorn 2.1.4 executes the unchanged formatter and
stock kernel instructions. From the repository root:

```sh
python -m unittest -v tests.test_dfeout_formatter_native_timer
```

The test passed on the local image. Both negative-control runs executed freely
to an unmapped read without GDB or instruction stepping. A preliminary run
with the kernel's uninitialized device table failed earlier: clock reader
`0x60124ce0` attempted a 32-bit read from address 0x0c.

## Resolving the delay

The image's kallsyms resolves `hwtimer_schedule_timeout` at `0x60125640`.
As in the allocator replay, the fixture maps a read/execute copy of the same
kernel text at `0x01008000` and the normal kernel mapping at `0x60108000`.
The relocated LIRO branch at `0x001233e4` originally targeted the harness
adapter `0x001f02ac`. The test checks the loaded ARM branch word
`0xeb0333b0` and resolves that relocation to the stock kernel alias. Original
absolute pointers continue to address the normal kernel mapping.

The kernel's `hwtimer_devs` table leads to the CPU-0 channel base
`0xf2403500`. The test executes the original per-CPU queue initialization at
`0x60125368..0x6012539c` with that device pointer and CPU ID 0. The resulting
register base, bidirectional empty-list sentinel and zero lock words are
checked independently. The counter register uses one explicitly supplied
fixed value per run. No timer interrupt or scheduler result is supplied.

## First wait transaction

| Event | Observed value |
| --- | --- |
| ORIL `0x63cdd71a` | Read 0 at `0xfc038000`. |
| Kernel `0x60125640` | Delay argument 1000. |
| `0x60124ce0`, `0x60124cac` | Two 32-bit reads of counter `0xf240350c`. |
| `0x60124e10` | Comparator write at `0xf2403508` equals counter + 1000 modulo 2³². Counter 0x1234 produces 0x161c. Counter 0xffffffc0 produces 0x3a8. |
| `0x60124e18`, `0x60124e1c` | Write 0x1132 to `0xf2403500`, then read the same counter again. |
| Scheduler | Enter `schedule` at `0x603c4e68`, then `__schedule` at `0x603c45d0`. The current task loaded from runqueue +0x5d4 is null. At `0x603c4644` the original ARM instruction attempts to read 4 bytes from 0xa8. Both runs terminate with `UC_ERR_READ_UNMAPPED`. |

The measured path has zero service stub and external adapter visits. It
makes one formatter status read. The kernel programs its first deadline and
never returns to ORIL in this fixture. E8122 separately demonstrates the
ready-at-entry paths and a 1,000-poll run with intercepted scheduling.
A verified return of the stock timeout path requires a live kernel runqueue,
an actual timer expiry and wakeup, and resumption of the waiting task
through the original service. The formatter function remains `DECOMPILED`.
