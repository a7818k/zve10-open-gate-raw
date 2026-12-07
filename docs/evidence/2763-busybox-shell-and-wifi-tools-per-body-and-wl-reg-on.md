# E2763 — Shell and Wi-Fi tools on ILCE-6400 2.00 and ILCE-6400A 1.01 for script authors, and WL_REG_ON on both bodies

Date: 2026-11-30. Offline static analysis of firmware files. No camera, no emulator. ILCE-6400 2.00 files
come from the public updater (build 8.2.5.7); ILCE-6400A 1.01 files from an owner's dump (build 8.2.7.6).
Nothing from either is committed.

Labels: [C] confirmed from the files, [I] inference.

## Short answer

- [C] BusyBox is v1.13.4 with 90 applets on the ILCE-6400 2.00 and v1.34.1 with 200 applets on the
  ILCE-6400A 1.01.
- [C] Neither body has `tee`, `head`, `awk`, `seq` or `stat`: no BusyBox applet, no other binary in
  `/bin`, `/sbin`, `/usr/bin` or `/usr/sbin`.
- [C] `printf` exists only on the ILCE-6400A, and only as an ash built-in. On the ILCE-6400 2.00 a
  script has no `printf` at all.
- [C] Neither ash has a `command` built-in. Both have `type`. The ILCE-6400 ash has `source`; the
  ILCE-6400A ash does not (use `.`).
- [C] `wpa_cli` and `iw` are in `/usr/bin` on the ILCE-6400 2.00 and absent on the ILCE-6400A 1.01.
  `wl`, `wpa_supplicant` and `dhcpd` are present on both.
- [C] Consequence for this repository: the four `printf … | tee /proc/sys/net/…` lines of
  `mods/wifisync/wifisync_ap.sh` (`up`) never set the socket buffers on either body (the failure is
  hidden by `|| true`), and its `wpa_cli … status` check cannot succeed on an ILCE-6400A.
- [C] WL_REG_ON is port group 9, bit 18 on both bodies: Backup units `0x00F905ED` = 9 and
  `0x00F905EE` = 18 (`0x12`) in all eleven ILCE-6400 2.00 factory presets and in the ILCE-6400A's
  `Backup.bin` and `Backup.bak`. Sony's `initializePort_bcm4339` reads those two units and issues
  the same `/dev/gpio` ioctl `0xC0104702` with the same request layout and mode 17 on both bodies.
  `mods/wifisync/wifisync_mod.c` uses the same group, bit, ioctl and layout.

## Inputs

| Body | File | Bytes | SHA-256 |
| --- | --- | ---: | --- |
| ILCE-6400 2.00 | `nflasha7_unpacked/bin/busybox` | 228,444 | `c8aff800b28c9e61d3a857e146926b3ee9cec1ae93133805479d17f60199970a` |
| ILCE-6400A 1.01 | `/bin/busybox` (root file system of the dump) | 433,504 | `a10bf06b887e18bd3388836fa226e16cbe96138849131b2a4a075a7216e553c7` |
| ILCE-6400 2.00 | `nflasha15_unpacked/lib/libWlanResource.so` | 35,248 | `1892e7684090972fbb04e8aaaad2fee3d1d8aaba20d32e0aa51aca7012587d1a` |
| ILCE-6400A 1.01 | `/usr/lib/libWlanResource.so` | 35,236 | `e3915d6061e92ff10adafee8adc4c589cc98821eed91f467d73af26bf56a49c9` |
| ILCE-6400 2.00 | `0110_backup/SYSASTRA-DSLR/DX2/CX6260*.bin`, the eleven regional presets of the updater | | |
| ILCE-6400A 1.01 | `Backup.bin` and `Backup.bak` of the settings partition (`nflasha2`, FAT12) | | not published (camera settings) |

## Method

1. Directory listings of `/bin` and `/sbin` of the root file system and of `/usr/bin` and `/usr/sbin`
   (ILCE-6400: the unpacked updater trees; ILCE-6400A: `debugfs -R ls -l` on the dump's partitions,
   read-only, in a container without network).
2. BusyBox applet table: the longest sorted run of NUL-terminated names starting with `[` and
   `[[` (`applet_names`). Version string: `BusyBox v…`.
3. ash built-ins: the sorted run of NUL-terminated `builtintab` names, each a flag digit followed by
   the name (`2echo`, `3exit`, …).
4. `initializePort_bcm4339` (`_Z22initializePort_bcm4339v` in `.dynsym`): Thumb disassembly with
   capstone, PLT calls resolved through `.rel.plt`, PC-relative literals read from the file.
5. Backup units read with the repository's `BK4PresetState.read_unit()`; for the ILCE-6400A the
   settings partition was opened with `guest_vfat.VfatImage` and only the two units above were
   printed, from both copies (`select_setting_backup` picks `Backup.bin`).

## Results

### Commands a script may expect [C]

| Command | ILCE-6400 2.00 (8.2.5.7) | ILCE-6400A 1.01 (8.2.7.6) |
| --- | --- | --- |
| BusyBox | v1.13.4 (built 2017-04-15), 90 applets | v1.34.1 (built 2024-03-18), 200 applets |
| `tee` | absent | absent |
| `printf` | absent (no applet, no binary, no built-in) | ash built-in only |
| `head`, `awk`, `seq`, `stat`, `which` | absent | absent |
| `timeout` | absent | applet, no link in `/bin` |
| `tail`, `killall`, `wc`, `cut`, `sort`, `xargs`, `expr`, `readlink` | applets, no link in `/bin` | applets, no link in `/bin` |
| `sysctl` | absent | `/sbin/sysctl` (separate binary) |
| `ifconfig`, `insmod`, `rmmod`, `lsmod`, `route` | `/sbin` links to BusyBox | same |
| `cat` | `/bin` link to BusyBox | `/bin/cat` separate binary |
| `wpa_cli` | `/usr/bin/wpa_cli` | absent |
| `iw` | `/usr/bin/iw` | absent |
| `wl`, `wpa_supplicant` | `/usr/bin` | `/usr/bin` |
| `dhcpd` | `/usr/sbin/dhcpd` | `/usr/sbin/dhcpd` |

ash built-ins (39 on the ILCE-6400, 40 on the ILCE-6400A):

- both: `.` `:` `[` `alias` `bg` `break` `cd` `chdir` `continue` `echo` `eval` `exec` `exit`
  `export` `false` `fg` `hash` `help` `jobs` `kill` `let` `local` `pwd` `read` `readonly` `return`
  `set` `shift` `test` `times` `trap` `true` `type` `ulimit` `umask` `unalias` `unset` `wait`;
- ILCE-6400 only: `source`;
- ILCE-6400A only: `history`, `printf`;
- neither: `command`, `printf` on the ILCE-6400.

Applets without a link are reachable as `busybox NAME` [I]. Whether ash also runs them by their bare
name (BusyBox's standalone-shell option) was not determined from the binaries.

### WL_REG_ON [C]

| | ILCE-6400 2.00 | ILCE-6400A 1.01 |
| --- | --- | --- |
| `0x00F905ED` (port group) | 9 in all 11 presets (E0410: 9 live) | 9 in `Backup.bin` and `Backup.bak` |
| `0x00F905EE` (port bit) | 18 in all 11 presets (E0410: `0x12` live) | 18 in both |
| `initializePort_bcm4339` | `0x6AA8`, 176 bytes | `0x6AE8`, 172 bytes |

On both bodies the function opens `/dev/gpio` with `O_RDWR`, stores 0 at request `+0`, the low byte
of `Backup_read_4Byte(0x00F905ED)` at `+4`, of `Backup_read_4Byte(0x00F905EE)` at `+8`, and 17 at
`+12`, skips the ioctl and logs an error when either byte is `0xFF`, then calls
`ioctl(fd, 0xC0104702, &req)`. When `GetWifiCh()` returns 1 or 2 it then calls a local helper with
10,000 and then 1,000. The two copies differ only in PLT and literal offsets, the error-trace line
number (`0x33F` and `0x348`), and the ILCE-6400A closing the file on its error path as well.

The two units are the only Backup values read for this record. E0407 names them as the WLAN GPIO
pair; this record adds the ILCE-6400A values and the ILCE-6400 factory presets.

## Reproduce

```sh
python - busybox <<'PY'
import re, sys
d = open(sys.argv[1], 'rb').read()
print(sorted({m.group(0).decode() for m in re.finditer(rb'BusyBox v[0-9.]+', d)}))
best = []
for m in re.finditer(rb'\[\x00\[\[\x00', d):                       # applet_names
    run = []
    for t in d[m.start():m.start() + 20000].split(b'\x00'):
        if not re.fullmatch(rb'[a-z0-9_\[\].-]{1,32}', t) or (run and t < run[-1]): break
        run.append(t)
    best = max(best, run, key=len)
print(len(best), b' '.join(best).decode())
run, best = [], []                                                    # ash builtintab
for t in d.split(b'\x00'):
    if re.fullmatch(rb'[0-7][a-z.:\[]{1,12}', t): run.append(t.decode())
    else: best, run = max(best, run, key=len), []
print(len(best), ' '.join(best))
PY
```

## Not established

- Bodies and builds other than these two; the ILCE-6400 8.2.6.0 file set was not listed.
- Whether ash runs unlinked applets by bare name.
- The kernel driver behind `/dev/gpio` on the ILCE-6400A was not located, and mode 9 (output
  high) has not been exercised on an ILCE-6400A.
- Other camera-side scripts in this repository were not audited for these commands.
