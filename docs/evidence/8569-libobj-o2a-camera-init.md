# E8569 - libObj.so shard O2A: the camera/media init exports and the CAMPRF_SRV tag

- **Date:** 2026-12-02
- **Scope:** 100 % offline. Static read-only decode of seven exported Thumb-2 bodies and one
  tag consumer of `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared
  object, load base 0 (map addresses are file addresses). No camera, USB, `/dev/mem`, SD or
  emulator operation was performed. Disassembly came from `loop/tools/libobj.py disasm`.
- **Status:** seven export items (shard O2A `docs/libobj-map/shards/O2A_model_camera_media.json`)
  move `LOCATED -> DECOMPILED`, and the tag `CAMPRF_SRV` moves `LOCATED -> DECOMPILED`. The
  function rollup in the same shard moves by exactly seven (`located` 136 -> 129,
  `decompiled` 48 -> 55; total 188 and `spec_ready` 4 unchanged). Nothing is `SPEC_READY`:
  no original byte was executed here.
- **Ledger:** `docs/libobj-map/O2A-camera-init.jsonl`, one row per export (seven rows).
- **Claim:** C8569.

## 1. The seven exports (whole body read to its last byte)

Sizes are code ranges (entry to the end of the last instruction, landing pads included). The
dossier's larger extents also count the trailing literal pool, which was read as well.

| Export | Address | Code range | Bytes | What the body does (disassembly) |
| --- | --- | --- | ---: | --- |
| `InfraMediaConfig_Init` | `0x0011f8f8` | `0x11f8f8..0x11f924` | 44 | `bl 0x11fd68`; `operator new(0x28)` (`blx 0x000fd974`); `bl 0x11f7f0`; stores the new pointer to the data word `0x013ec860`; `b.w 0x11fed4`. Landing pad `0x11f91a..0x11f924`: `operator delete` then `__cxa_end_cleanup`. |
| `InfraAdjMedia_Init` | `0x0014f61c` | `0x14f61c..0x14f644` | 40 | `operator new(0xf0)`; `bl 0x153504`; stores to `0x013ec89c`; `b.w 0x14f8fc`. Landing pad `0x14f63a..0x14f644`. |
| `CameraBackground_act` | `0x0019bfd4` | `0x19bfd4..0x19bfe4` | 16 | `r0 = 0x013ec8bc` (pc-relative); `b.w 0x19bf50` (tail call). |
| `CameraBackground_init` | `0x0019c164` | `0x19c164..0x19c174` | 16 | `r0 = 0x013ec8bc` (same pc-relative word as `_act`); `b.w 0x19bfe8` (a different entry point, not read here). |
| `CameraBackground_inact` | `0x0019c5a0` | `0x19c5a0..0x19c5b0` | 16 | `r0 = 0x013ec8bc`; `b.w 0x19c4f8` (tail call, not read). |
| `initializeModelConfig` | `0x0038e608` | `0x38e608..0x38e620` | 24 | `operator new(8)`; `bl 0x38e5e4`; stores to `0x013ee49c`; `pop {r3,r4,r7,pc}`. |
| `initializeModelTree` | `0x0039cc98` | `0x39cc98..0x39ccb0` | 24 | `operator new(4)`; `bl 0x39cc74`; stores to `0x013eec64`; `pop {r3,r4,r7,pc}`. |

Each `*_Init` allocates one object with `operator new`, calls one helper, and writes the
pointer into a data word. The `CameraBackground_*` trio does not allocate. It passes one
pc-relative address to a shared target. The helpers (`0x11f7f0`, `0x11fd68`, `0x11fed4`,
`0x153504`, `0x14f8fc`, `0x38e5e4`, `0x39cc74`, `0x19bf50`, `0x19c4f8`) are not read here and
are not graded by this record.

## 2. The CAMPRF_SRV tag (consumer read in full)

- The tag has 7 strings (`0x00f24002`, `0x00f2403a`, `0x00f24073`, `0x00f240cd`,
  `0x00f2410e`, `0x00f2414d`, `0x00f2417c`). The xref index links all 7 string loads to one
  function, `0x003e4a00`, so there are 7 load sites in 1 distinct function.
- `0x003e4a00` is unnamed. The dossier gives 424 B, which is the `.ARM.exidx`-derived extent.
  The code ends at `0x003e4b70` (last instruction `pop {r4,r5,r7,pc}` at `0x003e4b6e`). The
  bytes from `0x003e4b70` to `0x003e4ba8` are a literal pool and are not code. The code range
  is therefore 368 B, and the extent was not changed.
- Read in full. It branches on the `Event::getId()` result (`0x003e4a12`): the ACTIVATE event
  path (`0x003e4a2a..0x003e4a4a`, reached when the id equals the third compare constant
  after `subs r3,#2`), the WRITEDATA_FILEID path (`0x003e4a4c..0x003e4b0c`, which
  calls `0x003e49d8` with the file name built by `snprintf`; `0x003e49d8` is not read here),
  and the READDATA_FILEID path (`0x003e4b0e..0x003e4b64`). That path prints
  `PARAMID_CAMERAPROFILE_FILEID = %d` (`0x00f2414d`) and calls
  `CameraProfileServiceIf::read_data_byFileId` (`0x00101ccc`). Every other event id falls
  through to the epilogue at `0x003e4b68`.
- The tag names are `testmode_debugPrint` traces; they describe the test path of the camera
  profile service. This record does not claim what the caller does with them.

## 3. Boundaries

- Read: the seven export bodies and the `CAMPRF_SRV` consumer `0x003e4a00`, all bytes of
  each code range.
- Not read: any helper or tail-call target listed in section 1, the `0x003e49d8` write
  helper, and the `CameraProfileServiceIf` methods. These stay as they were in the map.
- Not claimed: runtime behaviour, correctness of the data-word targets, or any `SPEC_READY`
  state for these items.
- Open PRs #1138 and #1140 also edit the O2A shard file. The changes in this record touch
  only the seven export entries, the `CAMPRF_SRV` tag entry and the `functions` rollup.
