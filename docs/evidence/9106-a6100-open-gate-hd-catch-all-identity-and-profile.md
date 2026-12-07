# E9106 — ILCE-6100 1.00: Open Gate's HD sites are selector catch-alls, the a6100/a6400 header words that differ, and the a6100 profile re-sourced from the 1.00 dump

- **Date:** 2026-12-03
- **Scope:** Offline static disassembly and byte comparison of captured firmware images, plus
  owner observations from one physical ILCE-6100. Section 8 is one supervised RAM-only run of
  the fixed ILCE-6100 build on that camera (5.1K tier only); the 6K and Full-FOV tiers, HD
  routing and the ILCE-6100 profile are untested on hardware.

## 1. Inputs and tools

| Input | Size (B) | SHA-256 | Source |
| --- | --- | --- | --- |
| ILCE-6100 1.00 `av-cam.bin` | 16,803,048 | `58b2118db858f3eb1594ae6cef3f628b7fa3cc6db9173b094565535d48e6ff9e` | `nflasha3.img` of the E0707 set, FAT member (equal to the bytes from file offset `0x10200`) |
| ILCE-6100 1.00 `vmlinux.bin` | 4,085,888 | `3cbbac3542b388ad30a317440739ebf922843e822ae1a8b082abf5920512d264` | same FAT volume |
| ILCE-6100 1.00 `libmpr.so` | — | `2a6ed00d3b0413025aeb0f96943b0a4411131057f62cb27b14f8f1fb6c0fee5e` | working copy kept beside the same `av-cam.bin`; extraction from this set not repeated here |
| ILCE-6100 1.00 `kmod/devno.ko` | 4,308 | `d8115717d7596760907dc96cf02aae5d9941c9400b8d5d16ef368f338b8db402` | `nflasha7.img` (ext2) |
| ILCE-6400 2.00 captured `av-cam.bin` | 16,803,048 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` | camera capture used by E0741 |
| ILCE-6400 2.00 retail (8.2.5.7) `av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` | public updater extract |

The ILCE-6100 set is the one E0707 verifies (19/19 checksums; `version.txt`
`38115_03.2021040601`; kernel banner `3.0.27_nl-rt106+ ... Sony CE Linux 8.2.6.0 ... Tue Apr 6
04:11:46 JST 2021`). No firmware byte is committed.

Tools: GNU `arm-linux-gnueabi-objdump` (Thumb, `--adjust-vma=0x635C6000`, VA = `0x635C6000` +
file offset, PA = VA − `0x60000000`); `tools/research/qemu_boot_inputs_a6100.py`
(`_fat_members`); `tools/research/decode_kernel_kallsyms.py`; `debugfs` 1.47.2; Python 3.14.

## 2. The HD sites Open Gate rewrites are catch-all fallbacks (static)

Open Gate rewrites one return-key instruction per movie selector to Mode 10 (`0x44`). In every
selector checked, that instruction is the last one of a compare chain: the selector reaches it
whenever the call is not the 4K case and none of the special cases before it match.

ILCE-6100 1.00, 24p selector (entry `0x63909E08`; `r3 == 4` takes the 4K path, key `0x1F`).
Any other call walks a compare chain (`0x63909ebc`–`0x63909ece`) before falling through to the default return:

- `r5 == 1` (`0x63909ebc`) -> `0x63909e38` (key `0x3B`)
- `r5 == 3` (`0x63909ec0`) -> `0x63909e48` (key `0x3C`)
- `r6 == 0` (`0x63909ec4`) -> `0x63909e58` (key `0x19`)
- `r7 == 1` (`0x63909ec8`) -> `0x63909e68` (key `0x6D`, or `0x07` at `0x63909e78`)
- `r7 == 2` (`0x63909ecc`) -> `0x63909e7c` (key `0x6E`, or `0x07` at `0x63909e8c`)
- Fallback (`0x63909ed0`, PA `0x03909ED0`, Open Gate HD site): `movs r0, #7` (`0x2007`), `pop {r3, r4, r5, r6, r7, pc}` (`0xBDF8`)

The same shape holds at the other sites (last instruction after the compare chain):

| Body | Selector | Site PA | Stock |
| --- | --- | --- | --- |
| ILCE-6100 1.00 | 24p | `0x03909ED0` | `movs r0, #7` |
| ILCE-6100 1.00 | 25p | `0x0390A002` | `movs r0, #5` |
| ILCE-6100 1.00 | 30p | `0x03D4DB2E` | `movs r0, #5` |
| ILCE-6400 2.00 captured | 30p | `0x03D4DAC8` | `movs r0, #5` (instruction-for-instruction the a6100 30p tail) |

**Consequence.** A byte patch at these sites reroutes every HD call that reaches the fallback,
not only 24p/25p/30p. Which frame rates arrive with which `r5`/`r6`/`r7` was not traced here.
C495 (E0803, a6400 QEMU) records that stock 59.94p REC programs the Mode 11 timing row; an
earlier session identified key `0x05` (the 30p fallback's key) as Mode 11. That key-to-mode
mapping is **not** re-derived in this record. `isSupported` (`0x63CEF5C8`), called before each
special case, was not read.

## 3. Physical observations (owner, ILCE-6100 1.00, earlier test build)

Build on the card: `mods/OpenGate32.mod` `b0cd5f80…`, an earlier ILCE-6100 test build; its
exact menu settings for each clip were not recorded.

- Clip `C0003`: 1080p 59.94 with the mod ON had wrong colours in live view and in the file.
  This fits section 2 (59.94p reaching the patched fallback) but does not prove it.
- Clips `C0004` / `C0005` (4K) encoded at stock 3840x2160: the 3:2 canvas change was apparently
  not in effect for them. Cause not established.
- ILCE-6400 (E0813): HD routed to Mode 10 tore the live view; at record start the camera became
  unreachable (apparently rebooting).

## 4. Header words that tell ILCE-6100 1.00 from ILCE-6400 2.00

The ORIL data VA/size words (`+0xB8`/`+0xBC`) that Open Gate's identity check reads are equal in
ILCE-6100 1.00 and ILCE-6400 2.00 captured (`0x644F1000` / `0x000D0798`). A word-by-word diff of
the header page shows the first difference at `+0x48`. Three words differ from both ILCE-6400
images and sit in the page the check already maps:

| File offset | ILCE-6100 1.00 | ILCE-6400 captured | ILCE-6400 retail |
| --- | --- | --- | --- |
| `0x048` | `0xFA005A0E` | `0xFA005A12` | `0xFA0059F0` |
| `0x0C0` | `0x63FA17B4` | `0x63FA1734` | `0x63F8A5A7` |
| `0x0C4` | `0x0049D635` | `0x0049D625` | `0x00497A26` |

Their meaning was not decoded; they are used only because they differ. `/version.txt`
prefixes: ILCE-6100 `38115_` (E0707), ILCE-6400 `38111_` (E0521, E0665), ILCE-6400A `38117_`
(E0643).

## 5. ILCE-6100 profile values from the 1.00 dump

`src/a6400/targets/bodies/ilce_6100.py` cited E0482, whose "ILCE-6100" column is the ILCE-6100A
1.01 updater (`vmlinux.bin` `51c1289c…`, build 8.2.7.6). E9102 records that Sony published no
updater for the original ILCE-6100 and that the ILCE-6100A 1.01 package is a different model.
Values re-read from the 1.00 dump:

| Field | ILCE-6100 1.00 (this record) | Previously (ILCE-6100A 1.01, E0482) |
| --- | --- | --- |
| firmware | 1.00 (`version.txt` `38115_03.2021040601`, E0707) | 1.01 |
| kernel vermagic | `3.0.27_nl-rt106+ SMP preempt mod_unload ARMv7` (`nflasha7`, `nflasha15`) | same string |
| kernel build | Sony CE Linux 8.2.6.0, 2021-04-06 | 8.2.7.6 |
| `usb_gadgetcore_ioctl` | `0x602B8844` | `0x602BC864` |
| `usb_gadgetcore_register_driver` | `0x602B8610` | `0x602BC630` |
| `usb_gadgetcore_unregister_driver` | `0x602B8560` | `0x602BC584` |
| `usb_gcw_start` | `0x602BD7F8` | `0x602C1818` |
| `usb_gcw_stop` | `0x602BD834` | `0x602C1854` |
| `setup_req` | `0x602B94A4` | `0x602BD4C4` |
| `make_config_desc` | `0x602BBC54` | `0x602BFC74` |
| stock USB PIDs | not found (no `normalUsbDescriptors` text in any `nflasha*` image of the set) | 12 pairs from the ILCE-6100A `config.yaml` |
| `devno.ko` | 4,308 B, `d8115717…` (node table not decoded) | 4,308 B, `74096566…` |

The decoder reports 24,600 symbols; each of the seven names resolves once. The seven
addresses equal the ILCE-6600 column of E0482 (also an 8.2.6.0-generation kernel); that is an
observation, not a claim that the kernels are identical. The profile now carries only the 1.00
values; the PID set and the `devno.ko` boundary are dropped until sourced from this body.

## 6. Reproduce

```bash
D=dumps/a6100-dump-20261120
# av-cam.bin and vmlinux.bin from the nflasha3 FAT volume
python3 -c 'import sys,hashlib; sys.path.insert(0,"."); from pathlib import Path; \
  from tools.research.qemu_boot_inputs_a6100 import _fat_members; \
  m=_fat_members(Path(sys.argv[1]).read_bytes(),("vmlinux.bin","av-cam.bin")); \
  [Path(f"/tmp/a6100-{k}").write_bytes(v) or print(k,hashlib.sha256(v).hexdigest()) for k,v in m.items()]' \
  $D/nflasha3.img
# selector tails (section 2)
arm-linux-gnueabi-objdump -D -b binary -m arm -M force-thumb --adjust-vma=0x635C6000 \
  --start-address=0x63909E08 --stop-address=0x63909ED4 /tmp/a6100-av-cam.bin
#   25p: 0x63909FE0..0x6390A006   30p: 0x63D4DB0C..0x63D4DB32   (a6400 captured 30p: 0x63D4DAA6..0x63D4DACC)
# header words (section 4): compare 4-byte words of the first 0x1000 bytes of each av-cam.bin
# symbols (section 5)
python3 -I tools/research/decode_kernel_kallsyms.py --input /tmp/a6100-vmlinux.bin \
  --sha256 3cbbac3542b388ad30a317440739ebf922843e822ae1a8b082abf5920512d264 --output /tmp/a6100-kallsyms.json
strings -a /tmp/a6100-vmlinux.bin | grep 'Linux version'
grep -a -o -m1 'vermagic=[^[:cntrl:]]*' $D/nflasha7.img
debugfs -R 'dump /kmod/devno.ko /tmp/a6100-devno.ko' $D/nflasha7.img
for f in $D/nflasha*.img; do grep -a -c normalUsbDescriptors "$f"; done
```

## 7. Assumptions, failures, boundaries

- Open Gate's Movie Scope gates only the Mode 10 sensor routing: the ExlHelper 3:2 crop patch applies to every movie mode while the mod is ON, HD included. On the ILCE-6100 a 1080p 59.94 clip with the mod ON matched the OFF clip (section 8); other HD frame rates were not checked.
- **Static only** for sections 2, 4 and 5. Section 3 is owner observation with an earlier
  build; no log of those runs is in the repository.
- The ILCE-6400A image (`3029a174…`) was not available here; its ORIL data words already differ
  from the ILCE-6100 build's, so the existing check refuses it.
- `uvc_module_imports.py` now requires kernel symbols, so the 1.00 `devno.ko` node table was not
  decoded; the profile drops that boundary instead of carrying the ILCE-6100A one.
- **Superseded:** the ILCE-6100 profile values sourced from E0482 (they describe the
  ILCE-6100A 1.01). E0482 itself is correct for the ILCE-6100A and is unchanged.
- **Next boundary:** trace which frame rates reach each fallback (`r5`/`r6`/`r7` at the
  callers) before any frame-rate-aware HD routing; why the ILCE-6100 stops a 3240x2160 4K
  recording (section 8); a read-only `/proc/kallsyms` or USB descriptor capture from the
  ILCE-6100 to restore the PID set.

## 8. Hardware check of the fixed build (ILCE-6100 1.00, 2026-12-03)

Supervised by the owner, RAM-only. `OpenGate32.mod` `11291adfd76d33cf31a7ee740d929e4e6e956e981258cd307ef27b3f24e7dba7`
(12,028 B, built from this branch with `--target ilce_6100`) and `PhotonBin6MP.mod` `f759afcf…`
were loaded with the Mod Manager's one-click install (Mod Loader v2 `core.bin` `2678042e…`; the
guard found the three menu hooks stock, the install read each file back). Nothing was written to
flash. Log lines are from `/tmp_bt/mods/open_gate_32.log`, read with `tools/camera_debugger.py`.

| Step | Submenu (`cfg` = gate, canvas, M10 timing, scope) | Log | Result |
| --- | --- | --- | --- |
| ON, 4K 24p, twice | `0001` 5.1K, Native 3:2 4K, 24p, 4K Only | `OG32_ON rsn=1 cfg=0001 st=ok w=029 u=13b nhv=294x71c mpr=06eee000` | Recording stopped in under 1 s, no file, no error message, no restart |
| ON, 4K 24p | `0301` Canvas Anamorphic (stock 3840x2160 encoder) | `OG32_ON rsn=2 cfg=0301 st=ok w=054 …` | Recorded: 3840x2160 23.976p, 108 frames (`73d9fdb9…`), picture narrower and stretched sideways; squeeze not measured |
| OFF, 4K 24p | — | `OG32_OFF rsn=0 cfg=0301 st=ok w=004 …` | Recorded normally: 3840x2160 23.976p, 84 frames (`e2d5e7b2…`) |
| ON, 1080p 59.94 | `0001` | `OG32_ON rsn=1 cfg=0001 st=ok …` | Recorded: 1920x1080 59.94p, 210 frames (`0be1caf9…`) |
| OFF, 1080p 59.94 | — | `OG32_OFF rsn=0 cfg=0001 st=ok …` | Recorded: 1920x1080 59.94p, 300 frames (`3ef334ba…`); same framing as the ON clip |

- The ILCE-6100 body check passed on the real camera, and every write applied (`st=ok`).
- The only difference between the failing and the working 4K step is the encoder canvas
  (3240x2160 vs stock 3840x2160), so the canvas is the likely cause; not traced in firmware.
  The kernel log showed nothing at the stop; Sony's binary `kikilog` was not decoded.
- Changing Movie Scope to options with HD (`cfg` `0002`, `0000`) applied without error, but
  nothing was recorded with them.
- Clips stay with the owner; only hashes are recorded here.
