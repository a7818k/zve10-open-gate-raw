# E0818 — Stock PC Remote (PTP) session in QEMU `sony-a6400` on packaged inputs

- **ID:** E0818
- **Date:** 2026-12-02
- **Claim:** With the packaged ILCE-6400 2.00 inputs, the body's own `sabin/idt_cam.bin` (`IDT_CAM`) and PC Remote selected through the stock menu, the original firmware starts its PC Remote gadget on VBUS and holds a complete Sony PTP session over the `cxd90045-dwc3` virtual host socket: enumeration as `054C:0CAA`, GetDeviceInfo, OpenSession, SDIOConnect 1/2/3, GetExtDeviceInfo, GetAllDevicePropData (62 properties), a SetControlDeviceA on white balance that the camera acts on and reads back, and a live-view JPEG from GetObject(`0xFFFFC002`). Two things had blocked it: the E0654/E0655 recipe never placed `IDT_CAM`, and the strict bulk-OUT resolver of the DWC3 model looked only at even physical endpoint resources, while Sony serves bulk OUT `0x02` from resource 3, so every PTP command NAKed.
- **Status:** verified (QEMU only; no camera). The causal chain IDT → `ModelCamera` readiness → release of the USB-key inhibit is an inference (class C, below).
- **Firmware hash / camera configuration:** packaged ILCE-6400 2.00 inputs of E0786: `av-cam.bin` SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, `idt_cam.bin` (176,528 B) `d21e2c0b6b87f49f70ccf451781093037db8093b5a378587ec0029a16dcaef92`, the pinned file `run.sh` admits for this body. `ulogio.bin` stand-in (3,796 B, from the ZV-E10 2.03 updater `setting/`) `5def1fa87d8d19e895f848572d995e377099e865ddcde37cb22d12f885eceb7e`. No firmware byte, setting file or readiness flag was patched; the eMMC overlay is disposable and starts from the packaged settings on each cold boot.
- **Source:**
  - Model: [cxd90045_dwc3.c](../../emulators/qemu-a6400/qemu-overlay/hw/usb/cxd90045_dwc3.c) (`strict_bulk_out`, `trace-epcmd`).
  - qtest: [qemu_ep0_contract_check.py](../../tools/research/qemu_ep0_contract_check.py) `--strict-bulk-out` (6 new checks).
  - Run tool: [qemu_pc_remote_ptp.py](../../tools/research/qemu_pc_remote_ptp.py); unit test [test_qemu_pc_remote_ptp.py](../../tests/test_qemu_pc_remote_ptp.py).
  - QEMU 11.1.3 built from this branch (`main` + this change only, Linux aarch64): `qemu-system-arm` SHA-256 `3f3196e2c0acffc135386512224748f8f7a75b134cdfffa1f56a6073789a6110`. The lab runs r02–r04 used `7593872bc83c37e4…` (same overlay change on the previous `main`) and, before the fix, `dfb1240e…`.

## Evidence classes

| Class | Meaning here |
| --- | --- |
| **A** | observed in this emulator: guest registers, guest-produced USB bytes, LCD screendumps, `/proc/<pid>/maps` |
| **B** | external specification: ISO 15740 containers; the Sony vendor sequence (`0x9201` phases 1–3, `0x9202`, `0x9205`, `0x9209`) as used by libgphoto2's Sony PC-control driver; the DWC3 programming model (DEPCFG parameter 1 bits 29:25 = USB endpoint number and direction) |
| **C** | inference, not observed directly |

## Method

1. **IDT_CAM bisect (A).** On the packaged F01 profile (`qemu_wbi_media_flows.build_wbi_env`), cold boots without `IDT_CAM` (n = 3) start no gadget on VBUS and show a partial OSD; with it (5/5 cold boots) DWC3 RUN is set after VBUS and the OSD is complete.
2. **Stock menu only (A, screendumps).** «USB Connection» is greyed out while «Ctrl w/ Smartphone» is On (the camera says so when it is selected). With rear keys only: Network → Ctrl w/ Smartphone → Off, then Setup4 → USB Connection → PC Remote, then MENU back to shooting. The tool takes a screendump at each checkpoint.
3. **The USB server loads at plug-in (A).** Before VBUS only `libUsbControl.so` is mapped in the owner processes. After VBUS `libInfraRemote.so` and `libInfraPtpControl.so` are mapped, `usbg_stillimage` / `usbg_storage` are loaded, the UDC reaches `configured`, and the LCD shows «Connecting...» then «Check the connected device.».
4. **DWC3 model fix (A for the observation, B for the programming model).** The original kernel programs physical resource 3 with DEPCFG parameter 1 = `0x08000500` (bits 29:25 = 4, USB EP2 OUT), writes DALEPENA = `0x9B` (USB indexes 0, 1, 3, 4, 7, i.e. indexed by USB endpoint, not by resource) and arms a 256 KiB receive TRB on resource 3. The strict resolver scanned only even resources (the Linux dwc3 numbering), so a PTP command never reached a TRB: the r02 negative control NAKed `OUT 4` 8,000 times. The fix: when the even scan finds nothing and DALEPENA enables that USB OUT endpoint, accept an odd resource whose own DEPCFG names it; two matches are refused (`ERROR ambiguous-bulk-out-endpoint`). The path exists only with `strict-ep0=on strict-bulk=on`; defaults are unchanged. `trace-epcmd=on` (default off) prints each endpoint command with its parameters.
5. **Host side (A).** Every byte checked came from the guest through the model; the host only sends tokens and container bytes. The camera's property cache starts empty: the host polls `0x9209` until live-view status `0xD221` = 1 before using the live-view object (before that GetObject returns `0x200F`).

## Observation

Two cold-boot runs of `qemu_pc_remote_ptp` on the branch build (packaged inputs, no snapshot), each 142 s wall from QEMU start to the last PTP reply: **10/10 rung checks pass in both (2/2)**, with identical results (the values below; 0 `kernel BUG` lines). The lab runs r03/r04 (saved snapshot after the same menu steps, previous `main`) gave the same results.

| Rung | Result |
| --- | --- |
| a. DWC3 RUN after VBUS | `DCTL` bit 31 set 2.4 s after VBUS; LCD «Connecting...» |
| b. Enumeration | `054C:0CAA`; one interface 06/01/01 with EP `0x81` bulk IN 512, `0x02` bulk OUT 512, `0x83` interrupt; GET_CONFIGURATION reads back 1 |
| c. GetDeviceInfo / OpenSession | `0x2001`, 247 B: «Sony PTP Extensions», vendor extension `0x11`, Sony Corporation ILCE-6400; operations: 11 standard plus `0x9201`, `0x9202`, `0x9205`, `0x9207`, `0x9209`. OpenSession `0x2001` |
| d. SDIOConnect 1/2/3, `0x9202`, `0x9209` | all `0x2001`; `0x9202` version 200, 45 properties + 18 controls; `0x9209` 1,803 B, 62 properties (the same count read from a real ILCE-6400 on 2026-11-27) |
| e. SetControlDeviceA white balance `0x5005` | before 2 (AWB), set 6 → `0x2001`, read back 6 on the next `0x9209`; the LCD shows the Incandescent icon and «-PC-» |
| live view | GetObject(`0xFFFFC002`) `0x2001`, 36,468 B, JPEG SOI at 1,012 with EOI (1024×680 in r04) |
| interrupt endpoint | event `0xC203`, parameter `0xD21D` |

- Exposure compensation `0x5010` reports `getset = 0` in the r04 data: a set returns OK but the value does not change (not a rung).
- USB unit tests on the branch build: 75 run, 5 skipped, 1 failure (`test_qemu_dwc3_composite` applies `cxd90045-dwc3.strict-composite`, which the overlay on `main` does not define; it fails the same way without this change).
- qtests on the branch build: `qemu_ep0_contract_check --strict-bulk-out` 69/69 (6 new), legacy `qemu_ep0_contract_check` 33/33, `qemu_dwc3_profile_check` 44/44.

## Still faked or unqualified

- **Live view content:** the `LIVEVIEW_SOURCE=bars` fixture. The JPEG's colours are magenta/green while the LCD is grey, so the JPEG colour path is not qualified; the JPEG proves only that the stock live-view object path runs.
- **Stand-ins:** the ZV-E10 `ulogio.bin`; `NFC_RFDET_IDLE=1` (without it `nfc.ko` BUGs at ~34 s); no lens (`EMOUNT_LENS=none`), no SD card, HDMI unplugged.
- **Speed:** the guest runs at about 0.05× real time; the host uses long NAK retry budgets.
- **Coverage:** one control (white balance) was tested. The `0x9207` buttons (S1, S2, movie), still capture (`0xFFFFC001`) and the 18 controls were not exercised.
- **The DWC3 model** is a contract model of the programming interface, not hardware timing.

## Inference status (class C)

`IDT_CAM` is what turns a VBUS edge into a gadget start in these runs (A, bisect). Why is inferred: IDT initialisation completes `ModelCamera` readiness (the E0619 binding-group check), which lets the still-recording initialisation run the original clear helper of the reason-`0x11` USB-key inhibit (E0613). The release itself was not observed: a breakpoint on `setPhysicalKeyInh` failed because ASLR moves `libObj.so` between boots.

- **Alternative explanations:** another IDT-dependent readiness path could release the inhibit; the menu change (PC Remote) could matter independently of IDT for the gadget start. The bisect held the menu settings fixed, so it separates IDT only for the gadget start, not for the inhibit path.
- **Confidence and limitations:** high for the model fix and the PTP session (2/2 cold-boot runs on the branch build, r03/r04 on the lab build, matched negative control for the fix). Medium for the IDT → inhibit chain until the release is observed.
- **Dependent implementation/scenarios:** PC Remote and PTP-based tools (`sony_ptp_controls`, CinemaHUD-style hosts) can now be tested against the stock firmware in QEMU; USB frontier F01 (`usb-emulated`).
- **Next experiment:** resolve the `libObj.so` base under ASLR and break on `setPhysicalKeyInh` to observe the release; exercise `0x9207` (AF half-press, shutter, movie) and capture a still (`0xFFFFC001`); qualify the live-view JPEG colour path.

## Reproduce

On Linux from the repository root, with QEMU built from this branch and the packaged inputs from `python -m tools.research.qemu_packaged_inputs` (the output directory must contain `idt_cam.bin`):

```bash
python3 -m tools.research.qemu_ep0_contract_check --qemu-dir "$Q" --report-dir artifacts/ep0-bulk --strict-bulk-out
python3 -m tools.research.qemu_pc_remote_ptp --qemu-dir "$Q" --data-dir "$DATA" \
    --ulogio "$ULOGIO" --report-dir artifacts/qemu-a6400/pc-remote-1
```

The run writes `report.json` (rungs, PTP log with data hashes, DWC3 registers, LCD hashes), the checkpoint screendumps, `console.log` and `serial.log`; it exits 0 only when all rungs pass.
