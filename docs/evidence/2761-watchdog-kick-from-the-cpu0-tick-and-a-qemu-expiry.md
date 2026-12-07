# E2761 — The hardware watchdog is kicked from CPU 0's timer tick, not by a thread; one QEMU expiry in six runs

Date: 2026-11-30. Static analysis of the stock kernel the emulator boots, plus local QEMU runs.
No camera. Extends [E0636](0636-qemu-cxd4115-hardware-watchdog-opt-in.md) (register contract of the
SoC watchdog at `0xF2402000`) and [E0706](0706-qemu-watchdog-default-on-boot-score.md) (the model is
on by default).

Labels: [C] confirmed by disassembly or a run log, [I] inference.

## Short answer

- [C] The SoC watchdog channel at `0xF2402000` (500 ms, E0636) is cleared by `watchdog_tick`
  only when the current CPU is CPU 0. `watchdog_tick` is called by `run_local_timers`, which is
  called by `update_process_times`, which is called by `tick_periodic`, which is called by
  `tick_handle_periodic`: the periodic timer tick.
- [C] On every CPU the same tick also reloads that CPU's private watchdog: `cpu_wdt_restart`
  writes the reload value to `0xF8000620`, the watchdog load register of the Cortex-A5 MPCore
  private region (GIC CPU interface at `0xF8000100`, E0416).
- [C] The kernel has no tickless or high-resolution tick: `tick_nohz_stop_sched_tick`,
  `tick_sched_timer` and `hrtimer_interrupt` are not in its 24,600 kallsyms entries.
- [I] So no user-space thread can postpone the kick, whatever its scheduling class or priority:
  the kick runs in the tick interrupt itself. What can postpone it is kernel code that keeps
  interrupts masked on CPU 0 for about 500 ms, or an emulator that delivers CPU 0's tick late.
- [C] In six local QEMU runs with the same 3,000-file test card, one run logged
  `cxd4115-wdt: ch0 expired (ctrl=0x80001012 cmp=0x0007a314)` and the emulated camera reset. The
  other five did not, including one with the same WiFiSync test build and one control without any
  mod.
- [C] The emulator console logs contain `hwtimer_on: counter(N) has caught up expire(M)!` lines.
  `hwtimer_on` prints this when it arms a hardware timer channel whose expiry time the free-running
  counter has already passed: the guest reached the arming code late relative to the emulated
  counter. No such line is in the two camera kernel logs available to this contributor.
- [I] The expiry is most likely an emulator timing artifact, not a defect of the mod under test.
  This is not proven: the expiry did not recur, so its cause was not observed directly.

## Inputs

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `nflasha3_unpacked/vmlinux.bin` of the public ILCE-6400 2.00 updater (8.2.5.7), the emulator's `nflasha3-Image` | 4,085,888 | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` (as in E0001) |

Image offset 0 is VA `0x60108000` (E0636). Symbols: `python -m tools.research.decode_kernel_kallsyms`
on that file (24,600 entries; `_stext` `0x60108160`, `_etext` `0x6048D024`). The function
prologues at the decoded addresses confirm the base.

## Kick path (static) [C]

| Function | VA | What it does here |
| --- | --- | --- |
| `__irq_svc`, `__irq_usr` | `0x6010D9E0`, `0x6010DC60` | IRQ exception entry; `+0x9C` branches to `do_local_timer` |
| `do_local_timer` | `0x6010830C` | per-CPU timer interrupt; calls `local_timer_ack` (`0x60120EB4`) then the clock-event handler |
| `tick_handle_periodic` | `0x6015BC18` | `BL tick_periodic` at `+0x28` and `+0x84`; installed as the handler by `tick_set_periodic_handler` (address word at `+0x20`) |
| `tick_periodic` | `0x6015BA9C` | `+0xC8`: `BL update_process_times` |
| `update_process_times` | `0x60140A88` | `+0x2C`: `BL run_local_timers` |
| `run_local_timers` | `0x60140A68` | `+0x18`: `BL watchdog_tick`, after raising the timer softirq |
| `watchdog_tick` | `0x601204E8` | returns if `*(0x604F84AC + 0x14)` is 0 (watchdog off); reads the CPU number from `thread_info` (`sp & ~0x1FFF`, `+0x14`); `BL cpu_wdt_restart`; if the CPU is 0, writes `0x10` to `0xF2402004` (CLR) |
| `cpu_wdt_restart` | `0x60120100` | writes `*(0x604F84AC + 4)` to `0xF8000620` |
| `watchdog_touch` | `0x601204B0` | same as `watchdog_tick` without the CPU test: `cpu_wdt_restart`, then CLR |
| `watchdog_touch_exception` | `0x60120534` | `BL watchdog_tick` and `BL cpu_wdt_restart`; called from `die+0x24` and `em_exception_monitor+0x88` |

The link from `do_local_timer` to `tick_handle_periodic` is an indirect call through the clock-event
handler pointer; every other edge above is a direct `BL`.

### Who else kicks it [C]

An ARM `BL`/`B`/`BLX` decode at every 4-byte offset of `_stext`..`_etext`, plus a search of every
32-bit word of the image for the address:

| Target | Direct callers | Address words |
| --- | --- | --- |
| `watchdog_tick` | 2: `run_local_timers+0x18`, `watchdog_touch_exception+0x38` | 1 (its kallsyms entry) |
| `watchdog_touch` | 12: `count_pages+0x48`, `cxd_create_warmbootimage+0xA0`, `warm_boot_pm_prepare+0xC4`, `wbi_exec+0xE8`, `wbi_exec+0x190`, `wbi_flush+0x168`, `wbi_send_sections+0x100`, `wbi_rewrite_header+0xE0`, `wbi_read_header+0xB8`, `cxd900x0_pm_begin+0x10`, `cxd900x0_pm_prepare+0xC`, `cxd900x0_pm_enter+0xC` | 1 (its kallsyms entry) |
| `run_local_timers` | 1: `update_process_times+0x2C` | 1 (kallsyms) |
| `update_process_times` | 1: `tick_periodic+0xC8` | 1 (kallsyms) |
| `cpu_wdt_restart` | 3: `watchdog_touch+0x1C`, `watchdog_tick+0x2C`, `watchdog_touch_exception+0x5C` | 1 (kallsyms) |

Every address word found lies in the kallsyms address table (`0x603E9780`..`0x604017E0`, the
decoder's `addresses_offset`), so none is a function pointer.

All twelve `watchdog_touch` callers are in the warm-boot image (WBI) and suspend paths: the kernel
kicks the watchdog explicitly while it writes the warm-boot image and enters suspend, when the tick
may not run. PC-relative address computations (`ADR`, `ADD Rd, PC`) were not searched; the image is
ARM code, so Thumb encodings were not decoded.

## QEMU runs

Six runs on 2026-11-30 with the `sony-a6400` board built from QEMU 11.1.3 and this repository's
overlay, inputs packaged from the public 2.00 updater, `-icount shift=0,sleep=on`, the watchdog
model on (E0706), and one test card holding 3,000 small JPEG files in `DCIM/100MSDCF` built with
`create_sdhc_fat32_image`. Three runs used one WiFiSync test build, one run each two other
WiFiSync test builds, and one run no mod at all. The builds are contributor builds, not in this
repository.

| Runs | Watchdog expiry |
| --- | --- |
| WiFiSync build A, 3 runs | 1 (`cxd4115-wdt: ch0 expired (ctrl=0x80001012 cmp=0x0007a314)`, then a reset to a second boot) |
| WiFiSync builds B and C, 1 run each | 0 |
| no mod, 1 run | 0 |

- `cmp=0x0007a314` is 500,500 = 1001 × 500, the 500 ms setting of E0636.
- A later attempt with the board set to pause instead of reset at an expiry (`-action watchdog=pause`)
  did not reproduce it.
- Over the contributor's whole local log directory (394 files, all emulator runs of
  2026-11-29 and 2026-11-30, many unrelated to this test), `grep` finds 79 `hwtimer_on … has caught
  up …` lines in 19 files, among them the second boot of the run that expired. The two camera
  kernel logs available (a `dmesg` and a `/proc/klog` read on an ILCE-6400 2.00) contain none.
- `hwtimer_on` (`0x60124DFC`, called from `hwtimer_intr` and `hwtimer_mod_timer`) writes the
  requested expiry to the channel's compare register, reads the counter at `+0xC`, and when the
  counter is already at or past the expiry it prints that line and retries 10 ticks later.

The receipts (QEMU console and serial logs) stay local; they are not needed to check the static
part of this record.

## Reproduce

```sh
python -m tools.research.decode_kernel_kallsyms --input vmlinux.bin \
  --sha256 12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707 --output syms.json
python -m tools.research.bl_disasm dis 0x60140a68 0x20 --file vmlinux.bin --base 0x60108000 --arm   # run_local_timers
python -m tools.research.bl_disasm dis 0x601204e8 0x4c --file vmlinux.bin --base 0x60108000 --arm   # watchdog_tick
python -m tools.research.bl_disasm dis 0x60120100 0x24 --file vmlinux.bin --base 0x60108000 --arm   # cpu_wdt_restart
python -m tools.research.bl_disasm dis 0x60124dfc 0x50 --file vmlinux.bin --base 0x60108000 --arm   # hwtimer_on
```

Caller scan (ARM `B`/`BL`/`BLX` at every word of the kernel text, and address words anywhere):

```python
import json, struct, sys
d = open('vmlinux.bin', 'rb').read(); base = 0x60108000
syms = sorted((s['address'], s['name']) for s in json.load(open('syms.json'))['symbols'] if s['type'] in 'tT')
def owner(va):
    a, n = max((x for x in syms if x[0] <= va), default=(0, '?')); return f'{n}+0x{va - a:x}'
for t in (0x601204e8, 0x601204b0, 0x60140a68, 0x60140a88, 0x60120100):
    hits = []
    for off in range(0, len(d) - 3, 4):
        w = struct.unpack_from('<I', d, off)[0]; va = base + off
        if w == t: hits.append(('word', va))
        if 0x60108160 <= va < 0x6048d024 and (w >> 25) & 7 == 5:
            imm = w & 0xffffff; imm -= (imm & 0x800000) << 1
            h = ((w >> 24) & 1) << 1 if w >> 28 == 0xf else 0
            if va + 8 + (imm << 2) + h == t: hits.append(('call', va))
    print(hex(t), [(k, owner(v)) for k, v in hits])
```

## Alternative explanations

- A kernel path that masks interrupts on CPU 0 for 500 ms while the card is busy (for example in
  the SD or FAT code): possible in principle, not observed; the run that expired left no Oops or
  stack before the reset.
- A late tick on CPU 0 in QEMU: with `-icount`, QEMU runs the four vCPUs round-robin on one host
  thread, so CPU 0's tick can be handled late while other vCPUs run. The `caught up` lines show
  that timer events do arrive late in these runs; whether that is what happened in the run that
  expired is not observed.

## Not established

- Whether the private watchdogs at `0xF8000620` are enabled and in watchdog mode on the camera.
- The cause of the one expiry.
- Behaviour on a physical camera with the same card.
