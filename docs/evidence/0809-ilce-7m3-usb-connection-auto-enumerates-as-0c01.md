# E0809 — ILCE-7M3 4.04: USB Connection "Auto" enumerates as `054C:0C01`, "Mass Storage" as `054C:0C02`

Date: 2026-11-30. Physical, host-side read-only: the owner's own a7 III on firmware 4.04, connected
to a macOS host four times in one session. This record extends
[E0789](0789-ilce-7m3-host-usb-identity-and-pmbp-lun.md) section 3.

Only the host's own state was read: the macOS I/O Registry, `diskutil info` and the host mount
table. The host sent no Sony vendor command and no SCSI command of its own, and issued no mode switch.
No driver was changed, and nothing was written to the camera's internal storage. No service mode
(Senser/Jiritsu), debugger, `/proc`, `/dev/mem` or partition read inside the camera took place. Every
command was shown to the owner and approved individually before it ran.

## 0. What changes, in one paragraph

The ILCE-7M3 does not have a single host-visible USB identity on 4.04. The camera menu's Setup →
USB Connection setting selects it:

- **Auto** enumerates as **`054C:0C01`**.
- **Mass Storage** enumerates as **`054C:0C02`**, the E0789 value.

Each setting gave the same PID with and without SD cards inserted, so the cards do not select it.
Both PIDs are among the ten stock pairs of this body's `config.yaml` (E0482 section 4), and in every
run the host bound its mass-storage stack. Everything else that the host read was the same in both
modes:

- `bcdDevice` `0x0100` and `bcdUSB` `0x0310` (SuperSpeed);
- three SCSI LUNs answering `Sony` / `DSC` / `1.00`;
- the read-only 2 MiB FAT12 LUN 2.

The first connection also showed that macOS
automounts the camera's exFAT SD LUNs **read-write**, a hazard for every later read-only session
(section 4).

## 1. Host and commands

| item | value |
| --- | --- |
| host | macOS 27.2.1 (arm64), Python 3.15.2 (`python3 -I`) |
| repository base | `main` `eb5b02ff` |
| camera | owner's ILCE-7M3; Setup → Version shows **4.04** (owner-read from the menu) |
| camera settings, all four runs | USB LUN Setting = **Multi**, USB Power Supply = **Off**; Setup → USB Connection per run (section 2) |

The owner's local script ran only these host commands, and printed only a fixed set of fields:

```bash
ioreg -a -l -w0 -r -c IOUSBHostDevice     # USB descriptor fields and the subtree below the Sony device
diskutil info -plist <diskN>              # per-LUN whole-disk facts
```

The fixed set of fields:

- **USB device:** `USB Product Name`, `USB Vendor Name`, `idVendor`, `idProduct`, `bcdDevice`,
  `bcdUSB`, `Device Speed`, `USBSpeed`, `bDeviceClass`, `kUSBCurrentConfiguration`.
- **Per LUN:** `SCSI Logical Unit Number`, the INQUIRY strings, and for each `IOMedia`: `BSD Name`,
  `Whole`, `Size`, `Preferred Block Size`, `Writable`, `Content`.
- **From `diskutil`:** size, block size, writability, removability, content and mount point.

Serial numbers, UUIDs and volume identifiers were never printed or recorded. The INQUIRY strings and
the capacities are the values macOS cached when the camera enumerated (the INQUIRY and READ CAPACITY
it issued itself); the script sent nothing to the device. After run A the host mount table was read
once, and the two SD volumes were unmounted:

```bash
mount | grep -E '/dev/disk(7|8|9)s'
diskutil unmount /dev/disk7s1
diskutil unmount /dev/disk8s1
```

## 2. Results

Runs A to D are in order. Between runs the owner unplugged the cable, changed the camera menu, and
plugged it in again. Run C was taken as an "Auto, no cards" control, but the owner then read the
menu and corrected it to Mass Storage; it is a repeat of run B and is kept as such. Run D is the
"Auto, no cards" control.

| field | run A | run B | run C | run D | E0789 (2026-11-28) |
| --- | --- | --- | --- | --- | --- |
| Setup → USB Connection | **Auto** | **Mass Storage** | **Mass Storage** | **Auto** | Mass Storage |
| SD cards in the camera | two | none | none | none | two |
| product / vendor string | `ILCE-7M3` / `Sony` | same | same | same | same |
| VID:PID | **`054C:0C01`** | **`054C:0C02`** | **`054C:0C02`** | **`054C:0C01`** | `054C:0C02` |
| `bcdDevice` | `0x0100` | `0x0100` | `0x0100` | `0x0100` | `0x0100` |
| `bcdUSB`, speed | `0x0310`, SuperSpeed (`USBSpeed` 4) | same | same | same | `0x0310`, 5 Gb/s |
| `bDeviceClass`, configuration | `0`, configuration 1 | same | same | same | 1 configuration, 1 interface `08/06/50` |
| SCSI LUNs | 0, 1, 2 | 0, 1, 2 | 0, 1, 2 | 0, 1, 2 | 0, 1, 2 |
| INQUIRY, each LUN | `Sony` / `DSC` / `1.00` | same | same | same | same |
| LUN 0 | 127,865,454,592 B medium, 512 B blocks, writable; partition 127,848,677,376 B, MBR type `0x07` (`Windows_NTFS` content hint), exFAT | no medium | no medium | no medium | 127,865,454,592 B, MBR `0x07` |
| LUN 1 | same as LUN 0 | no medium | no medium | no medium | same as LUN 0 |
| LUN 2 | 2,097,152 B, 512 B blocks, **not writable**; partition 2,096,640 B, `DOS_FAT_12` | same | same | same | same (`PMHOME`) |

The interface descriptors were not printed in runs A to D. That the host bound its mass-storage
stack follows from the three SCSI LUN nubs and their `IOMedia` objects.

## 3. Interpretation

- **Observed:** the PID follows the USB Connection setting, with and without cards:

  | USB Connection | two SD cards | no SD card |
  | --- | --- | --- |
  | Auto | `0x0C01` (run A) | `0x0C01` (run D) |
  | Mass Storage | `0x0C02` (E0789) | `0x0C02` (runs B, C) |

- **Observed:** both identities expose the same three LUNs, INQUIRY strings, `bcdDevice` and LUN 2
  geometry.
- **Limits:**
  - each cell is one session on one macOS host;
  - E0789 did not record the USB LUN and USB Power Supply settings, so the "Mass Storage, two cards"
    cell comes from another day with those two settings unknown.
- **Not established:**
  - which Auto identity the camera presents to other hosts (Windows, or a host that opens a PTP/MTP
    session);
  - how `0x0C01` and `0x0C02` map to the firmware's internal device ids (E0678 traced that path for
    the ILCE-7RM4A through `libInfraUsbCmn.so` and BK4 presets; it was not repeated for this body);
  - what the other eight stock pairs (`0448 047D 07C7 07C8 0BEE 0BEF 0BFE 0BFF`) are.
- The SCSI revision `1.00` is not a firmware version (E0509, E0646, E0789). The 4.04 firmware is read
  from the camera menu, not confirmed on the wire.

## 4. Hazard: macOS automounts the SD LUNs read-write

In run A, before any command ran, macOS had already mounted both SD LUNs read-write. LUN 2, read-only
media, was mounted read-only:

| partition | mount point | file system | options |
| --- | --- | --- | --- |
| LUN 2 `disk9s1` | `/Volumes/PMHOME` | `msdos` | `read-only`, `noatime`, `nodev`, `nosuid`, `noowners` |
| LUN 0 `disk7s1` | `/Volumes/Untitled` | `exfat` | **read-write**, `noatime`, `nodev`, `nosuid`, `noowners` |
| LUN 1 `disk8s1` | `/Volumes/Untitled 1` | `exfat` | **read-write**, `noatime`, `nodev`, `nosuid`, `noowners` |

Both SD volumes were unmounted cleanly (`diskutil unmount`) once this was seen. Their contents were
not listed, so whether macOS wrote its own metadata (for example `.fseventsd`) during those minutes
is not known. The camera's internal storage was never exposed writable.

Rule for host-side read-only sessions on this body: remove both SD cards before connecting, or
unmount them before anything else. In both cases, check the partitions (`diskutil` `disk<N>s1`),
not only the whole disks, because the whole-disk entries report no mount point.

## 5. Dependent implementation

- `src/a6400/targets/bodies/ilce_7m3.py`:
  - adds `usb_auto: UsbPid(0x0C01, PID_TIER_OBSERVED)` beside `mass_storage` (`0x0C02`);
  - cites this record in the `usb` sources;
  - adds a boundary on what the Auto identity does and does not establish.
- `docs/map/sources/platform-multidevice.toml`:
  - claim C18 on the per-setting identity;
  - hazard H01 on SD automount;
  - the `054C:0C01` alias on `platform.ilce7m3`.

## 6. Next boundary

- An offline DID → PID trace of the 4.04 package (`tools/research/usb_did_pid_trace.py`, E0678) to
  name all ten stock pairs, including the PC Remote identity.
- The in-camera boundaries of E0789 section 7 are unchanged: no qualified read-only route into the
  camera exists for this body.
