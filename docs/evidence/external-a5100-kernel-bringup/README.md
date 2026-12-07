# ILCE-5100 (CXD90014, firmware 3.10): data for a custom kernel bring-up

This was collected read-only for a custom-kernel bring-up on CXD90014. It comes from two places:

- the unpacked 3.10 updater;
- `adb shell` reads on a stock a5100 (OpenMemories-Tweak adb, uid 2000).

Nothing was written to the camera. Serial numbers and device IDs are not included, and the kernel builder's
login was replaced by a placeholder.

## Files

| File | Source | Notes |
|---|---|---|
| `kemco_cmdline.txt` | updater `0800_appli/setting/kemco.txt` | The full kernel command line. `/proc/cmdline` is not readable as uid 2000 |
| `proc_version.txt` | live | `Linux 3.0.27_nl-rt106`, SMP PREEMPT RT, gcc 4.5.1 (Sony CE Linux 8.2.1.9), built 2016-02-19 |
| `proc_cpuinfo.txt` | live | 4 x ARMv7 rev 1 (Cortex-A5), 334.23 BogoMIPS each |
| `proc_iomem.txt` | live | System RAM 0x80000000-0x8fffffff, plus the MMIO ranges |
| `proc_interrupts.txt` | live | GIC lines for timers, SD, USB, GPIO, GPU and so on (134 lines) |
| `proc_modules.txt` | live | 41 loaded modules |
| `proc_partitions.txt` | live | Block devices. `/proc/mtd` does not exist |
| `proc_meminfo.txt` | live | |
| `proc_bus_input_devices.txt` | live | Buttons and dial input devices |

## Boot contract (from `kemco_cmdline.txt`)

**Memory**
- `mem=256M@0x80000000@0` and `mem=576M@0x9C000000@2`.
- `secgrp=8M@0x90000000@1:offline` (24 groups).
- `memrsv` reserves 0x80000000 (0x28000), 0x82D90000 (0x13B1000; av-cam is loaded at 0x83541000 inside it) and
  0x8E680000 (0x1980000).

**Boot images**
- `initrd=0x80628000,8M`, `root=/dev/ram0`, `rootfstype=ext2`, `init=/sbin/init`.
- `pm.resume=0x80021054`.
- The warm-boot image regions are the `wbimem=` lines (0x80021000 and others).

**Early output and logs**
- `console=ttynull`, `cfg.uart=5`.
- Sony's kernel log ring is at `klog.addr=0x834E0000`, size `0x20000`, and there is an `alog` at 0x8345ffc0.
  This ring is a candidate place to read panic output on a sealed body.

**Watchdog**
- `wdt.timeout=500`, `wdt.mode=1`, `exception.reboot=1`, `softlockup_thresh=30`.
- A replacement kernel has to keep feeding or disable this watchdog. Nothing was written here.

## Not collected (uid 2000 has no access)

- `/proc/cmdline`: use `kemco_cmdline.txt` instead.
- `uname`.
- `/proc/config.gz`: does not exist.
- `/proc/mtd`.
- `/proc/ioports`: empty on ARM.
- `/sys/class/udc` and `/sys/bus/*/devices` listings.

For the kernel config, run `extract-ikconfig` on the updater's `vmlinux.bin`. Not done yet.

## Related

- The a5100 3.10 firmware boots to its shooting screen in the `sony-a6000` emulator. Only `DMM_BSS = 0x3F0E7728`
  differs from 3.21.
- Kernel load and handoff details are best taken from the emulator's boot stub
  (`emulators/a6000/qemu-overlay/hw/arm/sony_a6000.c`, `run.sh`), which boots this kernel unchanged.
