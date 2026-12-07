# E1933: `av-cam.bin` Shard 9R: `CTRLIF` / `CTRLJPGDEC` / `CTRLJPGENC` / `CdDummyAvCtrlMemoryManager` / `DISCARDCTRL` / `CUT` / `IMLCMNSTATE` / `IMLDMACAPI` Tags Located

- **ID:** E1933
- **Claim:** Offline static disassembly and PIC/xref analysis of `ILCE-6400` 2.00 `av-cam.bin` (`90d515cf...`) locate all 8 assigned Shard 9R residue tags. Three tags (`CTRLIF`, `CTRLJPGDEC`, `CTRLJPGENC`) are trace markers of the JpegDiag codec-control (CdCtrl) cluster inside the E0764 range; `CdDummyAvCtrlMemoryManager`, `DISCARDCTRL`, `CUT`, `IMLCMNSTATE`, `IMLDMACAPI` are codec/IML/image-pipeline trace markers with verified exact code sites.
- **Status:** verified
- **Firmware hash / camera configuration:** `ILCE-6400` Ver. 2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`, VA `0x635c6000..0x645ace98`). No camera, QEMU, or firmware execution.
- **Source:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (E0759 index) and Capstone Thumb disassembly of `firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin`.
- **Method:** SQLite `string_tag`/`string_ref`/`function`/`call_edge` inspection, then per-site PIC verification (`ldr rX,[pc,#imm]` + `add rX,pc` resolved to the exact string VA) and Capstone Thumb disassembly (VA->offset = VA - `0x635c6000`). Offline static analysis only.

## Observation

All addresses are virtual addresses in the ORIL mapping. Function sizes are the E0759 `function` table sizes. Log sites resolve the trace strings through the shared diagnostic logger `0x63c154f4` (format-only) or `0x63d5ad58` (leveled logger, called after `0x639d3d68` tick/count fetch and `0x63c15e4a` level lookup).

### Per-tag results

| Tag | Strings | State | Functions (sites) |
| --- | ---: | --- | --- |
| `CTRLIF` | 3 | LOCATED | `0x63a008ac` (108 B), `0x63a00918` (472 B) |
| `CTRLJPGDEC` | 10 | LOCATED | `0x63a00cf0`, `0x63a00dec`, `0x63a00e1a`, `0x63a00efc`, `0x63a01040` |
| `CTRLJPGENC` | 10 | LOCATED | `0x63a010e4`, `0x63a011e0`, `0x63a0120e`, `0x63a012f0`, `0x63a013e0` |
| `CdDummyAvCtrlMemoryManager` | 2 | LOCATED | `0x6362f8bc` (500 B) |
| `DISCARDCTRL` | 2 | LOCATED | `0x636791e0` (318 B) |
| `CUT` | 13 | LOCATED | 11 fns `0x63699ffa..0x6369ea1a` |
| `IMLCMNSTATE` | 8 | LOCATED | `0x639bd6f4` (356 B), `0x639be6a4` (232 B) |
| `IMLDMACAPI` | 2 | LOCATED | `0x639c7e2e` (90 B), `0x639c7e88` (92 B) |

### `CTRLIF` -- codec-control IF, JpegDiag CdCtrl cluster

- Strings: `0x63f599e8` `[ERR][CDIAG][CTRLIF]SEND MSG EXEC CMD err[...]`, `0x63f59a40` `[CDIAG][CTRLIF]SEND MSG EXEC CMD cmd[...]`, `0x63f59ac5` `[CDIAG][CTRLIF]Data0[...] Data1[...]`.
- `0x63a008ac` (108 B) zeroes a 12-byte stack message (`blx 0x63ab877c` memcpy at `0x63a008bc`), copies cmd/data bytes in (`0x63a008c0..0x63a008d2`), posts it via `0x63a00840`, and logs error/ok: `0x63a008ec ldr r0,[pc,#0x20]` (lit `0x5590f0` @ `0x63a00910`) + `0x63a008f4 add r0,pc` -> `0x63f599e8`; `0x63a008fa ldr` (lit `0x55913c` @ `0x63a00914`) + `0x63a00900 add` -> `0x63f59a40`.
- `0x63a00918` (472 B) is the EXEC CMD dispatcher: switches on cmd values `0x1,0x2,0x3,0x11,0x12,0x21,0x22,0x32,0x33,0x41` (`0x63a00956..0x63a00990`), tail-calls the send path at `0x63a009c2 b.w 0x63a008ac`, and logs `0x63f59ac5` at `0x63a00998 add r0,pc` (lit `0x559129` @ `0x63a00ab8`), reading `Data0/Data1` from the message at `[r4,#0x1c]/[r4,#0x1d]`.
- Callers: `0x63a00918` <- `0x63d69000` at `0x63d6901a` (command-message unpacker). Both functions sit inside the E0764 JpegDiag CdCtrl range `0x639ffd68..0x63a01888`, matching the `CdCtrlIf` module name from E0764.

### `CTRLJPGDEC` -- JPEG decode control, JpegDiag CdCtrl cluster

- References: `0x63f59dbb` (MEM ALLOC COUNT NOT 1) in `0x63a00cf0` (66 B) at `0x63a00d1c`, caller `0x63a00d32` at `0x63a00d5c`; `0x63f59ea5` (MEM FREE err) in `0x63a00dec` (46 B) at `0x63a00e08`, called from `0x63a00e1a` at `0x63a00e32`; `0x63f59ece` (free index/unit/addr/size) in `0x63a00e1a` (70 B) at `0x63a00e48`; `0x63f59f96` (Invalid File ID) in `0x63a00efc` (68 B) at `0x63a00f2c`, caller `0x63a0040c` at `0x63a00568`; `0x63f59fc9` (`Run Codec JPEG DEC`) in `0x63a01040` (134 B) at `0x63a01048`.
- `0x63a01040` passes the codec-object fields `+0x180..+0x26c` (buffers, sizes, params) to the actual decoder `0x63a01df4` at `0x63a01088`, and on nonzero status logs `0x63f59fef` (`JPEG DEC FAILED !!`) at `0x63a01094` and returns `0xe`. Caller: `0x639fffe8` at `0x63a00084`. Matches the E0764 `CdCtrlJpgDec` module.

### `CTRLJPGENC` -- JPEG encode control, JpegDiag CdCtrl cluster

- References: `0x63f5a074` in `0x63a010e4` (66 B) at `0x63a01110`, caller `0x63a01126` at `0x63a01150`; `0x63f5a15e` in `0x63a011e0` (46 B) at `0x63a011fc`, called from `0x63a0120e` at `0x63a01226`; `0x63f5a187` in `0x63a0120e` (70 B) at `0x63a0123c`; `0x63f5a24e` (Invalid File ID) in `0x63a012f0` (68 B) at `0x63a01320`, caller `0x63a0040c` at `0x63a004a4`; `0x63f5a281` (`Run Codec JPEG ENC`) and `0x63f5a2a7` (`JPEG ENC FAILED !!`) in `0x63a013e0` (112 B) at `0x63a013e8`/`0x63a01424`.
- `0x63a013e0` passes codec-object fields `+0x180..+0x25c` to the encoder `0x63a01fc4` at `0x63a01fca`->`0x63a0141a`, returning status `0xd` on failure. Caller: `0x639fffe8` at `0x63a00052`. Mirror image of `CTRLJPGDEC`; matches E0764 `CdCtrlJpgEnc`.

### `CdDummyAvCtrlMemoryManager` -- dummy AV-control memory setup

- Strings `0x63e9f024` (`m_areaDecOpenParam.u32Address`) and `0x63e9f065` (`m_areaDecStartParam.u32Address`), both referenced in `0x6362f8bc` (500 B) at `0x6362fa10` and `0x6362fa38` (`ldr r3,[pc,#...]` + `add r3,pc`, lits `0x86f610`/`0x86f629`).
- The function allocates buffers via `0x63c14646` and stores address/size pairs at codec-object offsets `+0x180/+0x184`, `+0x208/+0x20c`, `+0x210/+0x214`, `+0x218/+0x21c`, and a count at `+0x224`; each address is then logged through `0x6362f700` (a leveled trace wrapper with `r2=2`). Caller: `0x6362c4d4` at `0x6362c570`.

### `DISCARDCTRL` -- movie stream discard control

- `0x63eb1cfd` (`discard by samplingrate and framerate is not supported`) at `0x6367924c` in `0x636791e0` (318 B). The function guards on a config byte `[r6,#4]` and a 64-bit value `[r6,#8]`; the warning path runs `0x63d3d68`/`0x63c15e4a` then logs via `0x63d5ad58`; the alternate path branches on `[r6,#0x20]` (sampling-rate selection) and `[r6,#0x30]` (64-bit rate pair).
- `0x63eb1cdd` (`there is no yc pin`) has no `string_ref` row and no literal load found -- noted as unreferenced in the shard row.
- Caller: `0x6367a858` at `0x6367a942` (function with a `0x640+0xc`-byte stack frame, part of the YC/movie pipeline).

### `CUT` -- movie cut-mark handling

- 14 references over 11 sibling functions `0x63699ffa, 0x6369a2fe, 0x6369a6ca, 0x6369b96e, 0x6369be1e, 0x6369c39e, 0x6369c8b2, 0x6369d14e, 0x6369e406, 0x6369e712, 0x6369ea1a` (192-280 B each), one per movie format: `TIMING SEI` (`0x63eb7e9e` at `0x6369a03c` and `0x6369a340`), `TIMING SQ` (`0x63eb8035` at `0x6369a70c`), `TIMING120p` (`0x63eb85d8` at `0x6369b9b0`), `TIMING240p` (`0x63eb8765` at `0x6369be60`), `TIMING 24p` (`0x63eb8963` at `0x6369c3e0`), `TIMING 30p` (`0x63eb8b55` at `0x6369c8f4`), `TIMING 60I` (`0x63eb8e39` at `0x6369d190`), `AR PROXY` (`0x63eb9343`/`0x63eb9371` at `0x6369e448`/`0x6369e4e4`, `0x6369e754`/`0x6369e7f0`, `0x6369ea5c`/`0x6369eae8`).
- Shared shape: `cmp r3,#2` (marking_type==2 fetches a mark via `0x63d5a8f8`) / `cmp r3,#3` (no-op) / else the `unexpected marking_type(%d)` warning through `0x63d5ad58`; the `AR PROXY` variants additionally log `mark:%llu,marker_id:%d`.
- Unreferenced strings: `0x63eb7c9a`, `0x63eb7cc8` (`AR NORMAL`), `0x63eb8d01` (`TIMING 60P`), `0x63eb8f56` (`TIMING DV`). No `call_edge` callers recorded for these functions (likely reached through dispatch tables).

### `IMLCMNSTATE` -- IML common-state allocation/reset

- `0x63f427c6` (`create_getresult_mem_pool fail`) at `0x639bd784` and `0x63f42822` (`alloc_dec_bin_buf fail`) at `0x639bd828`, both in `0x639bd6f4` (356 B): a guarded one-time initializer (guard bytes at object `+0xdb34`, `+0xdb35`, `+0xda136`, `+0xda137`, `+0xdb37`) that calls pool/buffer create helpers `0x639bb120`, `0x639bb3e8`, `0x639bb050`, `0x639bb0b8` on an IML object (context pointer at object `+0xd96c`) and logs failures via `0x63d5ad58`. Caller: `0x63d50cd8` at `0x63d50ce6`.
- `0x63f42e6e` (`action_reset_command`) at `0x639be6c8` in `0x639be6a4` (232 B): the IML reset action -- iterates a queue at object `+0xd9f8` (`0x63d5127e`/`0x63d50efa`/`0x63d5130e` loop), invokes each entry's vtable method `[entry->vt+8]` (`0x639be756..0x639be758`), and returns 1.
- Unreferenced strings: `0x63f42797`, `0x63f427f8`, `0x63f4284c`, `0x63f428d6`, `0x63f42905`.

### `IMLDMACAPI` -- IML DMA-channel handler registry

- `0x63f4573f` (`no handler ch:%d`) at `0x639c7e54` in `0x639c7e2e` (90 B): bounds-checks the channel (`bls` at `0x639c7e34`, 3-entry limit); out-of-range logs via `0x63d5ad58` and returns 0; in range loads the handler from a 3-word table based at `0x64551e68` (literal `0x00b8a000` at `0x639c7e84` + pc `0x639c7e68`; `ldm {r0,r1,r2}` at `0x639c7e66`, indexed load `0x639c7e74`).
- `0x63f4575c` (`handler list shortage ch:%d`) at `0x639c7ebc` in `0x639c7e88` (92 B): `ch>2` (via `cmp r5,#2` at `0x639c7e96`) logs and returns; otherwise stores the handler word into the registry array at `0x64385664` (literal `0x009bd796` at `0x639c7ee0` + pc `0x639c7ece`; `str.w r6,[r3,r5,lsl #2]` at `0x639c7ecc`). Caller: `0x639cd9fc` at `0x639cda04`.

## Confidence and limitations

- High confidence for every promoted row: each `string_ref` was PIC-verified at the exact `site_va` by resolving the literal load and `add rX,pc` against the string VA, and the surrounding function behavior was read in Capstone Thumb disassembly.
- All 8 tags are promoted to `LOCATED` only -- no ABI contract, object layout beyond the noted field offsets, or runtime behavior is claimed. Function sizes come from the E0759 prologue scanner, so listed sizes are lower bounds for functions with tail calls.
- The `IMLDMACAPI` registry base `0x64551e68` and array `0x64385664` are inside the ORIL image; both are zero-filled in the static image (runtime-initialized data), so the table contents are unknown offline.
- Unreferenced strings per tag are listed in the shard notes; their absence of references is a negative result of the `string_ref` index plus a literal-pool scan of the referencing functions, not a proof that no runtime path emits them (they may be loaded from tables the scanner does not model).
- Callers listed are only those present in the `call_edge` table; table-dispatched functions (e.g. the `CUT` family) may have additional indirect callers.

## Next experiment

- Decompile the CdCtrl core (`0x639ffd68..0x63a01888`, E0764 cluster) to extract the codec-control object ABI shared by `CTRLIF`/`CTRLJPGDEC`/`CTRLJPGENC` (message layout of the 12-byte EXEC CMD frame, command enum `0x1..0x41`, and the `+0x180..+0x26c` buffer/param field map), and decompile `0x63a01df4`/`0x63a01fc4` to identify the underlying JPEG codec entry points.
- Decompile the IML common-state object around `0x639bd6f4`/`0x639be6a4` and the DMA registry `0x639c7e2e`/`0x639c7e88` to recover the IML object layout (guards at `+0xdb34` etc., queue at `+0xd9f8`) and the three DMA channels' handler signatures.
