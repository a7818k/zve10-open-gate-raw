# E9400 - viewUnified2.so V2A: CmnViewDisplayDeviceControl singleton, LCD/EVF toggle, EVF popup status, concurrent HDMI/USB mode management

Date: 2026-12-04. Offline static analysis of the packaged ILCE-6400 2.00 updater. No
camera, USB or network access; no firmware code was executed. This record raises, in
shard V2A (`docs/viewunified2-map/shards/V2A_panel_aspect_disp.json`) only, from
`UNMAPPED`:

- 6 exports `-> DECOMPILED` (full bodies read):
  `_ZN27CmnViewDisplayDeviceControl11getInstanceEv`,
  `_ZN27CmnViewDisplayDeviceControl12LcdEvfToggleEv`,
  `_ZN27CmnViewDisplayDeviceControl23getIntEVFPopUpOffStatusEv`,
  `_ZN27CmnViewDisplayDeviceControl26enterConcurrentHdmiUsbModeEv`,
  `_ZN27CmnViewDisplayDeviceControl22exitConcurrentHdmiModeEv`,
  `_ZN27CmnViewDisplayDeviceControl23enterConcurrentHdmiModeEb`.

Nothing is raised above `DECOMPILED`: no function was replayed, so no `SPEC_READY` is
claimed.

## Inputs and tools

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/viewUnified2.so` (updater 2.00, `0700_part_image`) | 11,530,552 | `1e2867b6bff2d4fd4d3b93bacf8c7da0b9a86f266b4ba1763230e33badb6e7f2` |

The hash is the map's `image_sha256`. Addresses are ELF virtual addresses at
load base 0. For file-backed bytes in the writable load segment, subtract
`0x8000` from the virtual address. Addresses in the executable load segment
equal their file offsets.

The analysis used Capstone 5.0.9 for Thumb-2 disassembly, `struct` reads for
pool literals and GOT slot resolution, and pyelftools 0.33 for `.rel.plt`
symbol lookup. PLT stubs were decoded using the same ARM immediate-rotation
technique documented in E9319.

## Class overview: CmnViewDisplayDeviceControl

A singleton manager for the camera's display output device (LCD panel vs. EVF
viewfinder vs. HDMI). The singleton lives in `.bss` at `0xB2FA7C` with its
`__cxa_guard` byte at `0xB2FA78`. The object is 24 bytes; the constructor
at `0x4096DE` initialises it:

| Offset | Type | Init | Role |
| --- | --- | --- | --- |
| `+0x00` | `uint8` | 0 | flags byte |
| `+0x04` | `uint32` | 0 | field (purpose open) |
| `+0x0C` | `uint32` | 0 | field (purpose open) |
| `+0x10` | `uint8` | 0 | flags byte |
| `+0x11` | `uint8` | 2 | current display device (2 = LCD default) |
| `+0x12` | `uint8` | 2 | display device shadow (2 = LCD default) |
| `+0x13` | `uint8` | 0 | flags byte |
| `+0x14`..`+0x17` | 4 `uint8` | 0 | flags bytes |

The constructor does not call any external function. The atexit callback at
`0x4096D8` (Thumb, GOT slot `0x94F290` holds addend `0x4096D9`) is a no-op
return. The DSO handle is at GOT slot `0x94A6B8` (value `0x94FB30`).

## Private helpers

The class uses private `BackupManager::Bkup_Read` / `Bkup_Write` wrappers that
share a common reader at `0x4096FE`:

| Helper | Address | Bkup param | Purpose |
| --- | --- | --- | --- |
| `getCurrentDevice` | `0x409750` | `0x010708E0` | Read display-device setting; clamps unknown values to 2 (LCD) |
| `isEvfPopupDevice` | `0x409728` | `0x01070400` | Tail-calls the reader with EVF popup param |
| `setDevice` | `0x409788` | `0x010708E0` | Writes display device via `Bkup_Write` only if value changed |
| `getEvfPopUpOff` | `0x40A2D4` | `0x15090030` | Reads EVF popup-off via `0x4097AC`; returns 1 (off) or 2 (on) |

The reader at `0x4096FE` calls `BackupManager::Bkup_Read` (PLT `0x150784`)
with the passed param id. On error (non-zero return), it returns `-1`; on
success it returns the byte at `[sp+7]`.

## Export bodies

### `_ZN27CmnViewDisplayDeviceControl11getInstanceEv` (0x00409E2C, 96 B)

Standard C++ singleton with `__cxa_guard_acquire` / `__cxa_guard_release`.
Guard byte at `0xB2FA78`, singleton object at `0xB2FA7C`. First 8 file bytes:
`2de9f04100af104d`. The initialization path calls the constructor at `0x4096DE`
(passing `r1 = 0`), registers the atexit callback (`0x4096D9` via GOT
`0x94F290`) with `__aeabi_atexit` (PLT `0x1563BC`, DSO handle from GOT
`0x94A6B8`). All paths return `0xB2FA7C`.

### `_ZN27CmnViewDisplayDeviceControl12LcdEvfToggleEv` (0x0040A188, 42 B)

Reads the current display device via `getCurrentDevice` (`0x409750`,
`Bkup_Read` param `0x010708E0`). If the result is 1 (EVF), sets the new
device to 2 (LCD). If 2 (LCD), sets to 1 (EVF). For any other value, keeps
the result of the conditional encoding (which yields 1 for value 2, else
the original). Calls `setDevice` (`0x409788`) to persist the change via
`Bkup_Write`, then stores the new device byte to both `this+0x11` and
`this+0x12`. First 8 file bytes: `b0b500af0546fff7`.

The toggle logic:
- `cmp r0, #1` / `beq -> movs r4, #2` : EVF(1) -> LCD(2)
- `cmp r0, #2` / `it eq; moveq r4, #1` : LCD(2) -> EVF(1)
- else: keeps `r4 = r0` (passthrough)

### `_ZN27CmnViewDisplayDeviceControl23getIntEVFPopUpOffStatusEv` (0x0040A2F0, 50 B)

Three-stage check:

1. Calls `isEvfPopupDevice` (`0x409728`, `Bkup_Read` param `0x01070400`);
   returns 0 if the result is not 1 (device is not EVF popup type).
2. Calls `isIntEVF` (`0x4099A4`, which queries `InputService` with param
   `0x150600B0` and reply list `0x17005003`); returns 0 if not 1.
3. Calls `getEvfPopUpOff` (`0x40A2D4`, reads `Bkup` param `0x15090030`);
   returns 1 when the popup-off value is 1 (via `sub/rsbs/adc` idiom:
   `r0 = (r0 - 1 == 0) ? 1 : 0`), else 0.

First 8 file bytes: `98b500af0446fff7`.

### `_ZN27CmnViewDisplayDeviceControl26enterConcurrentHdmiUsbModeEv` (0x0040B1B4, 144 B)

Orchestrates the entry into concurrent HDMI+USB display mode:

1. Initialises a local display-state object (`0x2A9128`).
2. Reads three device states: EVF status (`0x4098D8`), HDMI status
   (`0x409FD4`), USB status (`0x40A004`).
3. Builds a device-state tuple (`0x2A9170`) from the three results.
4. Computes a combined display-state (`0x2DC618`) and applies it
   (`0x409AC0` with the computed value from `[r7+8]`).
5. Post-condition check: if USB is not active (`0x40A004` returns 0) AND
   HDMI is active (`0x409FD4` returns non-zero):
   - If EVF is active (`0x4098D8` non-zero), call EVF handler (`0x40AE08`).
   - Call HDMI setup (`0x40A048`) then enter HDMI mode (`0x40A098`).
6. Cleans up the local state (`0x2DC248`).

Exception path: cleanup + `__cxa_end_cleanup` (PLT `0x1506D8`).
First 8 file bytes: `f0b587b000af0446`.

### `_ZN27CmnViewDisplayDeviceControl22exitConcurrentHdmiModeEv` (0x0040B244, 136 B)

Same structure as `enterConcurrentHdmiUsbMode` for steps 1-4. The
post-condition differs:

5. If HDMI is active (`0x409FD4` non-zero):
   - If EVF is active, call EVF handler (`0x40AE08`).
   - Call HDMI setup (`0x40A048`) then **exit** HDMI mode (`0x40A138`).

No USB check gate. First 8 file bytes: `f0b587b000af0446`.

### `_ZN27CmnViewDisplayDeviceControl23enterConcurrentHdmiModeEb` (0x0040B2CC, 156 B)

Steps 1-4 are identical to the two siblings. Accepts a `bool` parameter
(`r1 -> r8`):

5. If USB is not active AND HDMI is active:
   - If EVF is active, call EVF handler (`0x40AE08`).
   - If `r8 == 0` (the bool parameter is false), call non-exclusive HDMI
     entry (`0x40A0E8`).
   - Call enter HDMI mode (`0x40A098`).

The bool parameter controls whether the non-exclusive HDMI initialisation
at `0x40A0E8` runs: `false` includes it, `true` skips it.

First 8 file bytes: `2de9f04186b000af`.

## PLT stubs used

| PLT address | GOT slot | Symbol |
| --- | --- | --- |
| `0x1508E8` | `0x945170` | `__cxa_guard_acquire` |
| `0x156344` | `0x946C04` | `__cxa_guard_release` |
| `0x1563BC` | `0x946C24` | `__aeabi_atexit` |
| `0x150784` | `0x945104` | `BackupManager::Bkup_Read` |
| `0x1509F0` | `0x9451BC` | `BackupManager::Bkup_Write` |
| `0x153C28` | `0x946074` | `ParamList::ParamList(unsigned int)` |
| `0x14F254` | `0x944ABC` | `operator new(unsigned int)` |
| `0x150794` | `0x945108` | `operator delete(void*)` |
| `0x1506D8` | `0x9450D4` | `__cxa_end_cleanup` |

## Assumptions

- The display device enum `{1 = EVF, 2 = LCD}` is inferred from the toggle
  logic and the constructor default of 2. Other values (0, 3+) are assumed
  unused based on the clamping in `getCurrentDevice`.
- The `BackupManager::Bkup_Read` parameter IDs (`0x010708E0`, `0x01070400`,
  `0x15090030`) are hardware/firmware-specific identifiers; their symbolic
  names are unknown.
- The concurrent-mode functions share a common device-state computation
  pattern (`0x2A9128` / `0x2A9170` / `0x2DC618` / `0x2DC248`); those
  four helpers are outside `CmnViewDisplayDeviceControl` and not analysed
  here.

## Still open

- The `BackupManager` param IDs for display device, EVF popup, and popup-off
  lack symbolic names.
- The `InputService` param `0x150600B0` and reply `0x17005003` used by
  `isIntEVF` have unknown semantics beyond "is internal EVF".
- The four shared device-state helpers at `0x2A9128`, `0x2A9170`, `0x2DC618`,
  `0x2DC248` are not analysed.
- The private post-condition handlers (`0x40AE08`, `0x40A048`, `0x40A098`,
  `0x40A138`, `0x40A0E8`) remain opaque.
- Object fields at `+0x04`, `+0x0C` and `+0x13`..`+0x17` are not traced to
  their consumers.
- No Unicorn replay was performed; `SPEC_READY` is not claimed.
