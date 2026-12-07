# E8142 — Formatter wait returns through the warm-boot scheduler and IRQ 158

The ILCE-6400 formatter at `0x6378a3e0` resumes after its original Linux
sleep. The firmware returns 0 when a later status read is ready and 1 when
all 1,000 reads are busy. This closes the missing timer condition for the
O2A function at `0x6378a3e0` (`DECOMPILED` to `SPEC_READY`).
The status register values are device inputs to this offline replay.

## Inputs and procedure

The ILCE-6400 2.00 updater supplies the following SHA-256 identities.

| File | SHA-256 |
| --- | --- |
| `nflasha5` warm-boot snapshot | `19a702b030306a32f4287131da314e5c89d66163997f0f9a23b0967981b0001b` |
| `nflasha3_unpacked/vmlinux.bin` | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |
| `nflasha3_unpacked/av-cam.bin` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |

The linked OSAL and backup modules, preset, and logger warm-up have the
E8126/E8138 identities and checks. The measured call starts after warm-up.
The replay uses Python 3.15.2, Unicorn 2.1.4, pyelftools 0.33 and
Capstone 5.0.9. Run both the E8138 control and the warm-boot replay from
the repository root.

```sh
python -m unittest -v tests.test_dfeout_formatter_native_timer tests.test_dfeout_formatter_wbi_irq
```

The test decodes physical pages from the hash-checked WBI on demand.
At eight kernel entries it compares the first 32 captured bytes with the
updater kernel. The high vector uses the captured first-level descriptor
`0x00102c01` and second-level descriptor mapping VA `0xffff0000` to
PA `0x00103000`. The LIRO delay import uses the original E8138 branch
relocation to the kernel text alias. Absolute kernel calls execute from
the captured canonical pages. Unsupported memory faults stop execution.

## Scheduler and peripheral conditions

- The captured per-CPU offset at `0x604c9548` selects CPU0 runqueue
  `0x60582d80`. Its current task is `0x68c16800` (`im.elf`), its
  idle task is `0x604cce20`, and the current task's stack starts at
  `0x68614000`. The captured thread-info task backlink and CPU number
  are checked. The isolated call uses SP `0x68615f00`. The CPU0 banked
  IRQ scratch stack follows the original `cpu_init` layout at `0x604ed980`.
- The WBI timer-0 queue already names device `0xf2403500`. The stock
  `hwtimer_resume(platform, 0)` writes bit 30 to GIC enable register
  `0xf8001110` for IRQ 158. The original LIRO
  `os_set_thread_register` binds the linked fixture's uITRON TCB
  `0x230000` to this Linux task in both TPIDRURO and thread-info +0x60.
  This constructs an isolated LIRO calling context from the captured
  scheduler. It does not identify the on-camera thread that calls the formatter.
- Original comparator/control writes drive the repository's `CxdCxTimer`
  channel 5. Upon idle WFI, the test advances virtual time to one microsecond
  before the first eligible match, verifies the line remains low, then advances
  to the match. The model raises IRQ 158. Channel 1 advances at 2 MHz.
  After the pending interrupt releases WFI and the native idle code unmasks
  IRQs, the fixture supplies the ARM banked exception entry and GIC interrupt
  ID. The original high-vector instructions, GIC dispatch, handler, wakeup,
  IRQ exception return and both scheduler switches execute in the guest.
  GIC EOI changes the next acknowledge value to the spurious ID 1023.
  Other MMIO uses the linked fixture's register image. Physical wake latency
  and a camera-produced formatter-ready edge remain outside the experiment.

## Observations

| Supplied status at `0xfc038000` | First counter | Deadline(s) | IRQs / switches | ORIL result |
| --- | --- | --- | ---: | ---: |
| Busy, then ready | `0x1234` | `0x161c` | 1 / 2 | 0 |
| Busy twice, then ready | `0xffffffc0` | `0x3a8`, `0x790` | 2 / 4 | 0 |
| Always busy | `0x1234` | successive 1,000-tick intervals | 1,000 / 2,000 | 1 |

Every sleep enters the idle task with current task state 2 and a programmed
comparator. The native IRQ path reaches `asm_do_IRQ`, `hwtimer_intr`,
`hwtimer_process_timeout` and `wake_up_process`. The callback receives the
same sleeping task pointer. Each resumption passes `hwtimer_del_timer`
and returns zero to LIRO with the original task running. The linked ORIL
returns at its ABI sentinel with the starting SP, both queue links restored
and IRQ 158 deasserted. Measured calls record zero service or external
adapter visits. The focused run passes all four tests, including the
E8138 empty-runqueue control.

In an additional control the original LIRO thread binding is omitted.
The real sleep completes, then `__switch_to` restores the captured
`im.elf` TLS value `0x040994c0`. LIRO's next TCB read at `0x001233ec`
faults at `0x04099500` in the isolated address space. The control checks the
fault and both context switches. E8138's raw-kernel-only scheduler fault
remains reproducible. The formatter result here applies to its polling
function. A sensor-mode burst, physical formatter-ready source and captured
hardware completion each require their own evidence.
