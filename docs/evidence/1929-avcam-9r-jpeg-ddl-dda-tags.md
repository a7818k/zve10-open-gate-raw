# E1929: `av-cam.bin` Shard 9R JPEG `ddl`/`dda`/`ddls` Tag Locations

- **ID:** E1929
- **Claim:** Offline static disassembly and PIC/xref analysis of `ILCE-6400` 2.00 `av-cam.bin` (`90d515cf...`) locate all 10 `UNMAPPED` Shard 9R JPEG library tags (`ddl_jpeg_open`, `ddl_jpeg_close`, `ddl_jpeg_sort_open`, `ddl_jpeg_sort_close`, `ddl_jpeg_decode_sync`, `ddl_jpeg_encode_syncFirst`, `ddl_set_rcraw_params`, `dda_jpg_close`, `dda_jpg_stream_anlyze`, `ddls_srotate_sa_start_cb`): every tag has at least one code-referenced diagnostic string whose `ldr rX,[pc,#k] ; add rX, pc` literal was re-computed and matched exactly at the SQLite-reported site (23/23 references verified). Tags with additional unreferenced sibling strings are noted per row.
- **Status:** verified
- **Firmware hash / camera configuration:** `ILCE-6400` Ver. 2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`, VA `0x635c6000..0x645ace98`).
- **Source:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (read-only) and Capstone Thumb disassembly of `firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin`.
- **Method:** SQLite `string_tag`/`string`/`string_ref`/`function`/`call_edge` inspection; for each reference the owning function was disassembled with Capstone (`CS_MODE_THUMB`), the literal-pool word at `((ldr.site+4)&~3)+k` was read from the file (VA - `0x635c6000`) and `add rX, pc` recomputed; all 23 sites reproduced the SQLite string VA exactly. Offline static analysis only.

## Observation

Per-tag results (all 10 promoted `UNMAPPED` -> `LOCATED` in `docs/avcam-map/shards/S9R_residue.json`):

| Tag | Strings (referenced) | Referenced functions (size) | Sites | Verdict |
|---|---|---|---|---|
| `ddl_jpeg_open` | 8 (4) | `0x639f5e08` (288 B), `0x63a01c8e` (180 B) | `0x639f5e8c`, `0x63a01cc8`, `0x63a01cf4`, `0x63a01d0c` | LOCATED |
| `ddl_jpeg_close` | 8 (4) | `0x639f5714` (88 B), `0x639f5d70` (152 B), `0x63a01d70` (132 B) | `0x639f575c`, `0x639f5d88`, `0x639f5d90`, `0x63a01d9c`, `0x63a01dd4` | LOCATED |
| `ddl_jpeg_sort_open` | 6 (4) | `0x639f5e08` (288 B) | `0x639f5eb8`, `0x639f5ec0`, `0x639f5ec8`, `0x639f5ed0` | LOCATED |
| `ddl_jpeg_sort_close` | 5 (3) | `0x639f5714` (88 B), `0x639f5d70` (152 B) | `0x639f574c`, `0x639f5db8`, `0x639f5dc0` | LOCATED |
| `ddl_jpeg_decode_sync` | 2 (1) | `0x639f5714` (88 B) | `0x639f573c` | LOCATED |
| `ddl_jpeg_encode_syncFirst` | 1 (1) | `0x639f6108` (156 B) | `0x639f6170` | LOCATED |
| `ddl_set_rcraw_params` | 2 (1) | `0x63768740` (364 B) | `0x637687b8` | LOCATED |
| `dda_jpg_close` | 1 (1) | `0x638bbad8` (48 B) | `0x638bbaf4` | LOCATED |
| `dda_jpg_stream_anlyze` | 1 (1) | `0x638bbb08` (148 B) | `0x638bbb68` | LOCATED |
| `ddls_srotate_sa_start_cb` | 3 (2) | `0x638b8464` (184 B) | `0x638b8478`, `0x638b84e4` | LOCATED |

Structural findings:

- **`ddl` JPEG codec dispatch cluster (`0x639f4ed8`..`0x639f6192`).** `0x639f5e08` is the open/sort-open dispatcher: `tbb [pc, r0]` over 11 modes, `cbz r5` selects open worker `0x639f4ed8` vs sort-open worker `0x639f4fc8` (both send IPC messages via `0x639fcd28`/`0x639fccf4`). `0x639f5d70` is the close dispatcher: `cbz r1` selects close worker `0x639f4f4c` vs sort-close worker `0x639f5038`. `0x639f5714` is a shared `[cb] err` callback trampoline tail-calling logger `0x63c154f4` for `ddl_jpeg_decode_sync`, `ddl_jpeg_sort_close`, `ddl_jpeg_close`. `0x63a01c8e`/`0x63a01d70` are synchronous wrappers: they post an IPC request (`0x635dcf4c`, kind `0xc`, ~`0x3000000` / ~`0xc000000`) then wait on an event flag (`0x635dcf68`, flag `0x1000000` / `0x4000000`, timeout `0x1388` = 5000 ms), reporting `TIME OUT` / `HW TROUBLE` via `0x63c154f4`.
- **Callers.** `0x639f5e08` is called from `0x63d67e3a` (passes `r0=0xa, r1=1`) and `0x63d67e44` (single u32 argument unpacked via `0x63ab662c`); `0x639f5d70` from `0x63d67dc6`/`0x63d67dfe` (both reassemble a 32-bit value from four message words and pass `r1=1`/`r1=0`). These four callers are themselves uncalled in the index (likely command-table or vtable targets). `0x638bbb08` is called by `0x638bbb9c`, whose strings include `still_dda_jpg.cpp`.
- **`ddl_jpeg_encode_syncFirst` (`0x639f6108`).** Extracts three u32 args from an input struct via `0x63ab662c`, `tbb [pc, r6]` over 11 modes; mode dispatch calls workers `0x639f5bd0`, `0x639f5c9c`, `0x639f5ab4`, `0x639f5930`, `0x639f5fd0`, `0x639f57ec`, `0x639f6060`, `0x639f5f28`; the unsupported mode logs `Not Support` via `0x63c154f4`.
- **`dda_jpg_close` (`0x638bbad8`) / `dda_jpg_stream_anlyze` (`0x638bbb08`).** Thin application-layer wrappers in the `still_dda_jpg.cpp` cluster: close calls `0x63d2bbf0` then error getter `0x63d2b05e`; stream-analyze memsets a `0x58`-byte request plus `0x14`-byte result record, copies fields from the input struct, calls `0x63d2b306` then `0x63d2b860` (`WrapJpegAnalyzeStream_Exec`), and on success copies the `0x14`-byte analysis result to the caller's output. Errors log via `0x638bb910` (`err 0x%08x : %s:%d`, lines `0x15b`/`0x24c`).
- **`ddls_srotate_sa_start_cb` (`0x638b8464`).** Smart-rotate SA start callback in the `SectionController`/`SectionQueueManager` source cluster: validates request bytes `r0[6]`/`r0[7]`, maps `r0[0xa]` to mode constants (`1`->`0`, `4`->`6`, else `3`/`0xff`) stored into a state word, then tail-calls a registered callback (table word `r2[8]`) with an argument from a 7-entry pointer table (index > 6 -> `0x20`); a NULL callback logs `[Debug NG] CallBack Addr = NULL` via `0x638bb910` (line `0x1d3`).
- **`ddl_set_rcraw_params` (`0x63768740`).** `NSX_OPD` RAW-capture depth parameter validator adjacent to the `ddl/ddl_minna_*.cpp` string cluster: splits a packed Still/Movie depth selector from `r1`, reads context state (`r4+0x16/0x18` dims, `r4+0xe0`, `r4+0x64` handle), validates each depth against per-context tables via `0x63767acc` (parameter record at `r4+0xd8`, outputs at `sp+0x50`/`sp+0x7c` filled via `0x63778ab4`/`0x63778b38`), logs `StillDepth param err.` via `0x637645e0` with a one-shot flag byte, returns `0`/`1`/`2`.
- **Unreferenced strings (negative results, kept out of notes but recorded here):** `ddl_jpeg_open` `0x63f58484`/`0x63f584a1`/`0x63f5872c`/`0x63f5a6a7`, `ddl_jpeg_close` `0x63f585f5`/`0x63f5861a`/`0x63f5a6c6`/`0x63f5a6e4`, `ddl_jpeg_sort_open` `0x63f58439`/`0x63f5845b`, `ddl_jpeg_sort_close` `0x63f58685`/`0x63f586af`, `ddl_jpeg_decode_sync` `0x63f58843` (`Not Support`), `ddl_set_rcraw_params` `0x63eed499` (`MovieDepth param err.`), `ddls_srotate_sa_start_cb` `0x63f08340` (`SA Err`) -- each has no `string_ref` row in the index (dead or scanner-unseen strings; no reference was guessed).
- Shared logging sinks: `0x63c154f4` (7018 indexed callers, `ddl` cluster NG/OK diagnostics) and `0x638bb910` (64 callers, `%s:%d` style `dda`/`ddls` diagnostics). Neither is in the `function` table.

## Confidence and limitations

- High confidence for the reference verification itself: every one of the 23 SQLite `string_ref` sites was reproduced by literal-pool recomputation (`((ldr.site+4)&~3)+k` + `add rX, pc`), matching the expected string VA exactly.
- Function boundaries, caller sets, and worker-role attributions (open vs sort-open vs close) are inferred from control flow (`cbz r5`/`cbz r1` selection, argument marshalling, shared `[cb]` trampoline) and from the neighboring source-file strings (`still_dda_jpg.cpp`, `ddl/ddl_minna_*.cpp`, `SectionController.cpp`); no decompilation or execution was performed. The mapping of `0x639f4ed8` = open vs `0x639f4fc8` = sort-open follows the `r5==0`/`r5!=0` branch that selects which NG/OK format pair is logged.
- The unreferenced sibling strings are reported as negative results; whether they are dead code or referenced through an index the scanner missed is out of scope.
- Offline static analysis only; no camera, no QEMU run, no firmware execution.

## Next experiment

- Decompile the open/close pair `0x639f4ed8`/`0x639f4f4c` and the IPC workers `0x639fcd28`/`0x639fccf4` to recover the JPEG codec object layout (request/response records, event-flag bit assignments `0x1000000`/`0x4000000`) and the message kind `0xc` contract.
