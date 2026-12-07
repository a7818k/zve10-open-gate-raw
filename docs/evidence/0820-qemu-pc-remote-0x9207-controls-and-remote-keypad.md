# E0820 — Stock PC Remote `0x9207` controls and a RAM-only "remote keypad" in QEMU `sony-a6400`

- **ID:** E0820
- **Date:** 2026-12-02
- **Claim:** On the E0818 PC Remote session (packaged ILCE-6400 2.00 inputs, QEMU only), the stock `SetControlDeviceB` (`0x9207`) codes act on value 2 = press / 1 = release, except the four remote arrows `0xD2CD`–`0xD2D0`, which act **only on value 1** (the value libgphoto2 sends last), and `ControlDevice` answers `0x2001` to every call. A RAM-only patch of `libInfraRemote.so` (`mods/remote_keypad`, guard `kpguard`) adds nine codes `0xD2F1`–`0xD2FA` (no `0xD2F4`) that press MENU, Fn, C1, Enter, Play and the four body arrows; every new key acted in the emulator, the stock codes behaved as without it, `remove` and a fresh boot gave stock, and after a VBUS cycle the new keys were inert until `install` ran again.
- **Status:** verified in QEMU only. **Never run on a camera.** No lens, no SD card, no real body.
- **Firmware hash / camera configuration:** the E0818 inputs and recipe (`av-cam.bin` `90d515cf…`, `IDT_CAM` `d21e2c0b…`, `NFC_RFDET_IDLE=1`, USB Connection = PC Remote set through the stock menu, no lens, no SD card). `libInfraRemote.so` SHA-256 `5e4685fb86497a25eaa13e4427a81a1de6c2bd4c5c3088c33166db641ff1662b` (public updater `8.2.5.7`).
- **Source:**
  - Mod: [mods/remote_keypad](../../mods/remote_keypad/README.md) (`ctrl2key.S`, `kpguard.c`, `gen_patch.py`, `verify_c2k.py`, `build_wsl.sh`); offline test [test_remote_keypad_mod.py](../../tests/test_remote_keypad_mod.py).
  - Host: [qemu_pc_remote_ptp.py](../../tools/research/qemu_pc_remote_ptp.py) `--control CODE:VALUE` (added here; E0818 tool).
  - Builds on [E0818](0818-qemu-stock-pc-remote-ptp-session-on-packaged-inputs.md) (session, DWC3 odd-resource bulk OUT fix).

## Evidence classes

| Class | Meaning here |
| --- | --- |
| **A** | observed in this emulator (LCD screendumps, `0x9209` properties, PTP responses, guest `/proc`), or read in the retail `libInfraRemote.so` disassembly |
| **B** | external: libgphoto2's Sony PC-control driver (value convention 2 = press, 1 = release; it sends 2, then 1) |
| **C** | inference, not observed |

## Method

1. **Session.** The E0818 recipe (saved snapshot after the menu steps in the lab runs k01–k04; a cold boot with `--control` for the re-run below), VBUS, then OpenSession, SDIOConnect 1/2/3 and `0x9209` polling until the live-view status `0xD221` = 1.
2. **Stock controls (part 1, no mod).** One `0x9207` call per step with a 2-byte UINT16 payload, then a screendump and a `0x9209` diff.
3. **Static map (A).** The control-code → remote-index table in `CtrlCode2InputKey` (file `0xb522`), the `actionControlDevice` `tbh` dispatch (file `0xb8f6`), `SendEvtToInput`'s look-up of the PhyKeyConfig(`0x1A`) heap copy, and `ControlDevice` (`0xde28`).
4. **Mod (part 2).** `kpguard` built from the repository sources (SHA-256 `7ec47540…5c68b67`, 8,664 B), pushed to a tmpfs `/tmp_bt` in the guest over the serial console, `install`, then the nine keys and stock re-checks, `remove`, a VBUS cycle with the mod installed, re-arm, remove, and a fresh boot. Each key is sent as libgphoto2 does: value 2, then value 1.

## Part 1: stock `0x9207`

- **Value convention** (B, checked against the handlers, A): 2 = press, 1 = release, as a 2-byte UINT16.
- **Every call returns `0x2001`.** `ControlDevice` (`0xde28`) always returns 0, so the response says nothing about the effect (A, static; every call in the runs).

| Code | Effect | Class |
| --- | --- | --- |
| `0xD2C1` S1 | ISO AUTO → 6400 and 30" shown; release restores. With no lens, `0xD213` is unchanged | A |
| `0xD2C1` + `0xD2C2`, then release | `0xD215` 0 → `0x8001`. GetObjectInfo(`0xFFFFC001`) = `DSC00001.JPG`, 799,297 B, in camera RAM. GetObject fails: the QEMU model caps one transfer at 256 KiB | A |
| `0xD2C2` alone, or `0xD2C7` | LCD goes black and the session stops answering (emulator; cause unknown, C) | A |
| `0xD2C8` movie | "No memory card. Cannot record movie." | A |
| `0xD2C3` AEL | ✱ shown, `0xD217` 1 → 2, then back to 1 on release | A |
| `0xD2C4` AFL | accepted, no visible effect (MF, no lens) | A/C |
| `0xD2CB` / `0xD2CC` | magnifier ×1.0, then ×5.9; cancel exits | A |
| `0xD2CD`–`0xD2D0` arrows | act **only on value 1** (handler `0xbbfc`); value 2 does nothing. They move only the magnifier frame | A |

### Arrows: value 1 only

The four remote arrows dispatch through `tbh` to the handler at `0xbbfc`, which presses and
releases on value 1 and does nothing on value 2. libgphoto2 sends 2 and then 1, so its arrow press
still lands, on the release; a host that sends only 2 moves nothing (A). Outside the magnifier the
arrows have no visible effect: their indices `0x21`–`0x24` are remote events
(`KEY_REMOTE_UP`…), not the body arrows.

### Payload size

`ControlDevice` copies the `0x9207` data phase into a 2-byte stack slot (`memcpy` at `0xde3e`). A payload longer than 6 bytes would overwrite saved registers. Send exactly
2 bytes (A, static; **not tested**, and must not be tried on a camera).

### AF point is reachable on stock

Setting property `0xD232` sends remote index `0x19` (`KEY_REMOTE_AF_AREA_POINT`) from
`OsalSyncRcvMsgCb` (`0xa964`), so the AF point does not need a new code (A, static; not run). This
corrects an earlier static reading that listed `0x19` as reachable by no control code.

### Emulator limits

- **Full-press blackout:** `0xD2C2` alone or `0xD2C7` blanks the LCD and stops the session. A
  modelled lens or a real body may behave differently (C).
- **256 KiB GetObject cap:** the still's object info is served, but its 799,297 B GetObject
  fails because the QEMU model caps one transfer at 256 KiB.

## Part 2: the remote keypad mod

| Code | Key | Remote index | Body physical code |
| --- | --- | --- | --- |
| `0xD2F1` | MENU | `0x1A` | `0x1AB` |
| `0xD2F2` | Fn | `0x1B` | `0x7095` |
| `0xD2F3` | C1 | `0x1C` | `0x66` |
| `0xD2F5` | Enter | `0x1D` | `0x1AC` |
| `0xD2F6` | Play | `0x1E` | `0x1F7` |
| `0xD2F7`–`0xD2FA` | Up, Down, Left, Right | `0x1F`, `0x13`, `0x15`, `0x26` | `0x3`, `0x30`, `0x15`, `0x1AF` |

**Patch sites in `libInfraRemote.so`** (base from `/proc/<im.elf>/maps`):

1. **`CtrlCode2InputKey`** (`0xb522`): 158 of its 274 bytes rewritten as a table lookup. Unicorn
   over all 65,536 codes × 6 values (−128, −1, 0, 1, 2, 127): stock gives 126 non-zero results
   (21 codes), and the only 54 differences are the nine new codes, for which stock returns 0.
2. **The `tbh` table** (`0xb8f6`): 9 halfwords from the no-op `0xbc76` to `0xbbfc`. Value 1
   presses and releases in one call, so no key can be left held; value 2 is ignored.
3. **The heap copy of PhyKeyConfig(`0x1A`):** 9 entries, in the slots of indices `0x2F`–`0x34`
   (never sent by `libInfraRemote.so`) and of `0x13`, `0x15`, `0x26` (no `viewUnified2`
   subscriber). An earlier version used `0x0C` (MOV_REC) and `0x19` (also reachable through
   `0xD232`); this one does not, so a stale state stays inert.

**Guard:** freestanding ptrace guard (`install | status | remove`), on the Mod Loader v2 guard
protocol: a read-only scan attached to the main thread only (about 8 s in the emulator), then all
178 `im.elf` threads stopped for the writes, a check that no thread is inside the function, the
original bytes verified, writes read back, rollback on any error.

**Results (A, contact sheet in the mod folder):**

| Test | Result |
| --- | --- |
| Keys | MENU opens Setup4; Down, Up, Right (to Setup5) and Left move the cursor; Enter opens HDMI Settings; MENU goes back and closes. Fn opens the panel, Right selects Focus Mode, Fn closes it. C1 shows the "Lens" dialog. Play is refused by the firmware ("not available: PC Remote On") |
| Stock codes with the mod | AEL (✱, ISO 6400), S1, magnifier, arrow value 1 and cancel behave as without it |
| `remove` | stock again (MENU code inert) |
| VBUS cycle with the mod installed | the text patch stays, the heap copy comes back stock, the new keys are inert; `install` re-arms them |
| Fresh boot | stock |

### Safety record

| What | Where | How long |
| --- | --- | --- |
| 158 B of code + 18 B of `tbh` | one copy-on-write page of `im.elf`; the file on read-only `/usr` is untouched | until `remove` or a reboot (survives VBUS cycles) |
| 9 × 8 B table entries | the heap copy of PhyKeyConfig(`0x1A`) | until `remove` or a USB disconnect |
| `kpguard`, 8,664 B | tmpfs `/tmp_bt` | until a reboot |

Nothing is written to Backup, NAND, files or `/tmp` (persistent vfat on this body). Excluded:
power and format (`KEY_REMOTE_FORMAT` `0x2E` and its slot untouched).

## Re-run with the repository tool

One cold boot of `qemu_pc_remote_ptp` from this branch (no snapshot; QEMU `qemu-system-arm`
`3f3196e2…`, the E0818 branch build; 225.7 s wall, E0818 rungs 10/10, 0 `kernel BUG` lines), with
`--control D2C3:2 D2C3:1 D2CB:2 D2CB:1 D2CD:2 D2CD:1 D2CC:2 D2CC:1 D2F1:2 D2F1:1` (no mod). Every
call answered `0x2001`. Properties that changed after each call, and the LCD (A):

| Call | `0x9209` change | LCD |
| --- | --- | --- |
| `0xD2C3` 2 | `0xD217` 1 → 2 | ✱, ISO 6400 |
| `0xD2C3` 1 | `0xD217` 2 → 1 | ISO AUTO |
| `0xD2CB` 2 | `0xD22D` 0 → 1, `0xD22F` 0 → 10 | magnifier ×1.0 with its frame |
| `0xD2CB` 1 | none | unchanged |
| `0xD2CD` 2 | none | frame does not move |
| `0xD2CD` 1 | `0xD230` `0x014000D6` → `0x014000C8` | frame moved |
| `0xD2CC` 2 | `0xD22D` 1 → 0, `0xD22F` 10 → 0, `0xD230` back to `0x014000D6` | magnifier closed |
| `0xD2CC` 1 | none | unchanged |
| `0xD2F1` 2, 1 (keypad code, stock firmware) | none | unchanged |

The last row is the negative control: without the mod, a new code is answered `0x2001` and does
nothing. The value-1-only arrow and the AEL and magnifier rows repeat the lab runs.

## Still faked or unqualified

- **No real body:** AF, AFL, capture to card, movie, the C1/Center functions and the full GetObject of a still are not verified.
- **Emulator stand-ins:** no lens (`EMOUNT_LENS=none`), no SD card, bars live view, ZV-E10 `ulogio.bin`; the guest runs at about 0.05× real time, so the install pause on a camera is unknown.
- **Not tested:** payloads longer than 2 bytes (do not), the wheel (payload format unknown), DISP, C2 (`0xD2F4`).
- **Static only:** `0xD232` → index `0x19`; whether indices `0x13`/`0x15`/`0x26` have subscribers outside `viewUnified2`.
- **Lab drivers:** the k01–k04 runs used lab-local host scripts (serial guest shell, file push, PTP steps) that are not in this repository; the guard install in QEMU is not automated here.

## Inference status (class C)

- The full-press blackout may be an emulator artefact (no lens, no card); not diagnosed.
- AFL (`0xD2C4`) is accepted and probably dispatched (no filter against the advertised list in `MakeSupportedCodeList`), but with MF and no lens nothing can show it.

- **Confidence and limitations:** high for the stock code table, the value-1 arrows and the mod's behaviour in QEMU (screendumps, properties, guard read-back); the Unicorn proof covers the whole code space of the rewritten function. Medium for the stale-state inertness on a real body (one VBUS cycle in the emulator).
- **Dependent implementation/scenarios:** PTP hosts that need the body keys (menus over USB); USB frontier F01 (`usb-emulated`).
- **Next experiment:** raise the bulk limit or split TRBs in the DWC3 model so the still's GetObject completes; diagnose the full-press blackout with a modelled lens; re-arm automatically after reconnect; add the wheel and DISP; advertise the new codes in GetExtDeviceInfo.

## Reproduce

Offline (any host; the real-library cases need the retail `libInfraRemote.so` under `firmware/extracted_a6400/`, or `BIONZ_LIBINFRAREMOTE`):

```bash
python -m unittest tests.test_remote_keypad_mod tests.test_qemu_pc_remote_ptp
PYTHON=venv/bin/python bash mods/remote_keypad/build_wsl.sh "$LIB" artifacts/tests/remote-keypad
```

Stock controls in QEMU (Linux, the E0818 setup):

```bash
python3 -m tools.research.qemu_pc_remote_ptp --qemu-dir "$Q" --data-dir "$DATA" --ulogio "$ULOGIO" \
    --report-dir artifacts/qemu-a6400/pc-remote-controls-1 \
    --control D2C3:2 --control D2C3:1 --control D2CB:2 --control D2CB:1 --control D2CD:2 \
    --control D2CD:1 --control D2CC:2 --control D2CC:1 --control D2F1:2 --control D2F1:1
```

The mod in QEMU: stage `kpguard` in a tmpfs `/tmp_bt` through the guest serial console, connect
PC Remote (E0818), run `/tmp_bt/kpguard install`, then send `0x9207` `0xD2F1` with value 2 and
value 1 ([mods/remote_keypad](../../mods/remote_keypad/README.md)).
