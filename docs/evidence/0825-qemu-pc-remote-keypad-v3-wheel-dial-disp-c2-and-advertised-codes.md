# E0825 — Remote Keypad v3 in QEMU `sony-a6400`: wheel, dial, DISP and C2, self re-arm, advertised codes

- **ID:** E0825
- **Date:** 2026-12-03
- **Claim:** Remote Keypad v3 (`mods/remote_keypad`, guard `kpguard3`) replaces v2 (E0820) with a text-only patch of `libInfraRemote.so`. The new `CtrlCode2InputKey` body posts the body-input message `{phys, 0, state, 0}` straight to InfraInput for `0xD2F1`–`0xD2FD`, so no remote index, heap table or `tbh` entry is touched. Two 4-byte patches in `MakeSupportedCodeList` make `0x9202` list 31 controls instead of 18. In the emulator, one notch of the control wheel posts `{0x10000016, 0, ±24, 0}` then `{0x10000016, 0, 0, 0}`, and the new wheel code `0xD2FC` posts the same bytes. The wheel, the dial, DISP and C2 acted; Fn + wheel changed Drive Mode (`0x5013` 1 → 2 → 1). The keys kept working after a VBUS cycle with no reinstall. Setting the stock property `0xD232` posts `{0x1A000019, value, 1/0, 0}`. After `remove`, the MD5 of the text mapping equals the library file's.
- **Status:** verified in QEMU only. **Never run on a camera.** No lens, no SD card, no real body.
- **Firmware hash / camera configuration:** the E0818 inputs and recipe (`av-cam.bin` `90d515cf…`, `IDT_CAM`, `NFC_RFDET_IDLE=1`, USB Connection = PC Remote set through the stock menu, `EMOUNT_LENS=none`, no SD card). `libInfraRemote.so` SHA-256 `5e4685fb86497a25eaa13e4427a81a1de6c2bd4c5c3088c33166db641ff1662b` (public updater `8.2.5.7`).
- **Source:**
  - Mod: [mods/remote_keypad](../../mods/remote_keypad/README.md) (`ctrl2key3.S`, `kpguard3.c`, `gen_patch3.py`, `verify_c2k3.py`, `build_wsl.sh`); offline test [test_remote_keypad_mod.py](../../tests/test_remote_keypad_mod.py).
  - Host: [qemu_pc_remote_ptp.py](../../tools/research/qemu_pc_remote_ptp.py) `--control CODE:VALUE` (E0820).
  - Supersedes the mod design of [E0820](0820-qemu-pc-remote-0x9207-controls-and-remote-keypad.md) part 2 (v2). E0820's stock `0x9207` results (part 1) still stand; this record observes its static `0xD232` reading.

## Evidence classes

| Class | Meaning here |
| --- | --- |
| **A** | observed in this emulator (LCD screendumps, `0x9209` properties, `0x9202` data, guest `/proc`, QEMU gdbstub breakpoints), or read in the retail `libInfraRemote.so` disassembly |
| **B** | external: libgphoto2's Sony PC-control value convention (2 = press, 1 = release; it sends 2, then 1) |
| **C** | inference, not observed |

## What changed from v2

| | v2 (E0820) | v3 (this record) |
| --- | --- | --- |
| Codes | 9: `0xD2F1`–`0xD2FA`, no `0xD2F4` | 13: `0xD2F1`–`0xD2FD` (adds C2, DISP, wheel, dial) |
| How a code becomes a key | remote index → `tbh` click handler → heap PhyKeyConfig(`0x1A`) copy → body input | the body posts the body input itself (same message as `SendEvtToInput` `0x98d0`) |
| Writes | 158 B of code, 18 B of `tbh`, 9 heap entries | 274 B of code, 2 × 4 B in `MakeSupportedCodeList`; no heap |
| After a USB reconnect | heap copy rebuilt stock: keys inert until `install` again | nothing to rebuild: keys keep working |
| `0x9202` | 18 controls | 31 controls (from the next connection) |
| Install / remove time (emulator) | about 8 s (heap scan) | about 1 s |

## Method

1. **Session.** The E0818 recipe from a saved snapshot after the menu steps (lab runs q01 and q02,
   and the v3a runs), VBUS, then OpenSession, SDIOConnect 1/2/3 and `0x9209` polling until the
   live-view status `0xD221` = 1.
2. **Wheel trace (q01, no mod).** A QEMU gdbstub breakpoint where the body-input message is received
   (`pc 0x0637AA92` in the traces) dumped the 16-byte message for each notch of the emulated
   control wheel, and for a stock `0xD232` set.
3. **Mod.** `kpguard3` built from the repository sources (8,660 B, SHA-256 `10a63eb0…7a09f235`),
   pushed to a tmpfs `/tmp_bt` in the guest over the serial console, `install`, then the new codes,
   stock re-checks, a VBUS cycle with the mod installed, and `remove`. Keys were sent as libgphoto2
   does (value 2, then 1); wheels as one call with the signed notch count.
4. **Offline proof.** [`verify_c2k3.py`](../../mods/remote_keypad/verify_c2k3.py) in Unicorn, on the retail library.

## Results

### Wheel message format (A)

| Source | Messages (`phys`, 0, `state`, 0) |
| --- | --- |
| one physical control-wheel notch, clockwise | `16000010 00000000 18000000 00000000`, then `16000010 00000000 00000000 00000000` |
| one notch the other way | `… e8ffffff …` (−24), then `… 00000000 …` |
| `0x9207` `0xD2FC` value `+1` with v3 | byte-identical to the clockwise pair |

So one notch is `{0x10000016, 0, ±24, 0}` followed by `{0x10000016, 0, 0, 0}`. v3 posts that pair
`|v|` times for value `v`. The dial (`0xD2FD`) uses `0x10000017` (`KEY_OTHER_WHEEL2`) with the same
format (C: by analogy; the physical dial was not traced).

### New codes with v3 (A)

| Code and value | Seen |
| --- | --- |
| `0xD2FC` +1, −2 in the menu | cursor one row down, then back up |
| `0xD2FD` +1, −1 in the menu | next menu page (Setup4 → Setup5), and back |
| `0xD2F2` Fn, then `0xD2FC` +1, −1 | Drive Mode: Continuous Shooting Hi (`0x5013` 1 → 2), then Single Shooting (2 → 1) |
| `0xD2FB` DISP | cycles the display modes, back to the full info screen |
| `0xD2F4` C2 | opens White Balance (C2's default function); MENU cancels it and `0x5005` is unchanged |
| `0xD2FC` / `0xD2FD` +2 in live view | no change (no lens; C: expected, nothing to adjust) |
| `0xD2F1` MENU, `0xD2F3` C1, `0xD2F5` Enter, `0xD2F6` Play, arrows | as in v2: MENU, Enter and the arrows navigate; C1 shows the "Lens" dialog; Play is refused in PC Remote |

### Stock codes with v3 loaded (A)

AEL (`0xD2C3`: ✱ and ISO 6400, `0xD217` 1 → 2 → 1), the ISO step, S1, the magnifier, the stock
arrows and cancel behaved as without the mod.

### Re-arm after VBUS (A)

With v3 installed, a VBUS cycle and a new PTP session: MENU, the wheel and Fn + wheel worked with no
reinstall. The mapping is in text pages that stay mapped; v2's heap
copy was what the camera rebuilt.

### Advertising (A)

`0x9202` (SDIOGetExtDeviceInfo) data: 136 B with 18 control codes before `install` and on the same
connection after it; 162 B with 31 control codes (the 18 stock codes, then `0xD2F1`–`0xD2FD`) on the
next connection. The camera builds the list in `MakeSupportedCodeList` at connection time. After
`remove` and a reconnect it lists 18 again.

### AF point through stock `0xD232` (A, frame unverified)

Setting `0xD232` (UINT32) on stock firmware posts, from the same receive breakpoint:

```
1900001a 64006400 01000000 00000000   {0x1A000019, 0x00640064, 1, 0}
1900001a 64006400 00000000 00000000   {0x1A000019, 0x00640064, 0, 0}
1900001a 6801e001 01000000 00000000   {0x1A000019, 0x01E00168, 1, 0}
1900001a 6801e001 00000000 00000000   {0x1A000019, 0x01E00168, 0, 0}
```

`0x1A000019` is PhyKeyConfig(`0x1A`) entry `0x19` (`KEY_REMOTE_AF_AREA_POINT`), which observes
E0820's static reading. The value is passed through as `x << 16 | y` (C: on a 640 × 480 grid);
`0xD232` reads `enabled = 0` in MF and `0xD230` reads (320, 240). **The AF frame was not seen:** there
is no lens, and a cold boot with `EMOUNT_LENS=selp1650` stopped the display output in this emulator.
No mod is needed for the AF point.

### Offline proof (A)

`verify_c2k3.py` PASS: the 65,523 other codes × 6 values (−128, −1, 0, 1, 2, 127) return what stock
returns (126 non-zero stock results), with no calls and r4–r11 and sp kept; the 13 new codes × 256
values post only the expected messages on queue `0x7A0020` (id `0x016A8471`) and return 0;
`adv_hook` appends `0xD2F1`–`0xD2FD`. `tests.test_remote_keypad_mod`: 12/12 with the retail library
and binutils present.

## Safety record

| What it writes | Where | How long |
| --- | --- | --- |
| 274 B of code + 2 × 4 B | private copy-on-write text pages of `im.elf`'s `libInfraRemote.so` mapping (file on `/usr` untouched) | until `remove` or a reboot; survives USB reconnects |
| `kpguard3`, 8,660 B | tmpfs `/tmp_bt` | until a reboot |

- No heap, Backup, NAND, `/setting` or file writes.
- The guard checks the original bytes of the three sites and that the `tbh` table is stock; anything
  else (v2 installed included) is refused with no write. It stops all 178 `im.elf` threads, refuses
  while any thread's PC, LR or a stacked return address is inside the patched code, reads every
  write back and rolls back on error. `install` and `remove` each took about 1 s.
- Keys act only on value 1 as one click (press and release in the same call); power and format are
  not mapped.
- **After `remove`, the MD5 of the `libInfraRemote.so` text mapping equals the library file's**, and `0x9202` lists 18 controls after a reconnect.

## Still faked or unqualified

- **No lens:** the AF frame, its coordinate scale, and the wheel and dial in the shooting modes.
- **Not traced:** the physical `WHEEL2` dial (which control it is on the body).
- **Emulator stand-ins:** bars live view, ZV-E10 `ulogio.bin`, guest at about 0.05× real time, so the
  install pause on a camera is unknown.
- **Lab drivers:** the q01/q02/v3a runs used lab-local host scripts (serial guest shell, file push,
  gdbstub tracing, PTP steps) that are not in this repository.

## Inference status (class C)

- `0xD2FD` drives the dial the firmware calls `WHEEL2`; the emulator showed page turns in the menu.
- The `0xD232` value is `x << 16 | y` on a 640 × 480 grid (centre (320, 240) in `0xD230`).

- **Confidence and limitations:** high for the message format (byte-identical traces), the menu and
  Fn-panel effects, the re-arm and the advertised list; the Unicorn proof covers the whole code space
  of the rewritten function. The shooting-mode effect of the wheels is untested.
- **Dependent implementation/scenarios:** PTP hosts that drive menus over USB; USB frontier F01 (`usb-emulated`).
- **Next experiment:** a modelled lens (or a real body) for the AF point and the wheels in shooting
  modes; trace the physical dial.

## Reproduce

Offline (the real-library cases need the retail `libInfraRemote.so` under `firmware/extracted_a6400/`,
or `BIONZ_LIBINFRAREMOTE`):

```bash
python -m unittest tests.test_remote_keypad_mod
PYTHON=venv/bin/python bash mods/remote_keypad/build_wsl.sh "$LIB" artifacts/tests/remote-keypad
```

The mod in QEMU: stage `kpguard3` in a tmpfs `/tmp_bt` through the guest serial console, connect PC
Remote (E0818), run `/tmp_bt/kpguard3 install`, then send the codes in the same session. The runs
here used lab drivers for the guest shell and the PTP steps; the repository tool
[`qemu_pc_remote_ptp`](../../tools/research/qemu_pc_remote_ptp.py) boots its own session and does not
stage the guard, but its `--control CODE:VALUE` option takes the same pairs. Example sequence (MENU,
wheel +1, wheel −1, MENU, then Fn, wheel +1, wheel −1, Fn):

```
D2F1:1 D2FC:1 D2FC:0xffff D2F1:1 D2F2:1 D2FC:1 D2FC:0xffff D2F2:1
```
