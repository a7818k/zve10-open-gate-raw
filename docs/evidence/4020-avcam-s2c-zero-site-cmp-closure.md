# E4020 - S2C `cmp_fill_validArea` / `cmp_resizeMirror`: zero-site closure on `dd8f8d0c`

- **Date:** 2026-11-30
- **Status:** `verified` (offline static census of the pinned image and of every packaged body on this server; no camera, no emulator run)
- **Slot:** Shard `2C` (`S2C_isp_imaging.json`), items `cmp_fill_validArea` and `cmp_resizeMirror`

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | 16,803,048 bytes (`0x10064e8`) |
| Base | `0x635c6000` (file end `0x645c64e8`) |
| Code region | `0x635c6000..0x63dec000` (8,519,680 bytes, one region) |
| Index | `loop/scratch/avcam-map/avcam_map.sqlite` (`meta.image_sha256` = the same SHA-256) |
| Decoder | capstone 5.0.7, Thumb, Python 3.14.4 |

Both items are `UNMAPPED` with one string each. The notes they carried before this record
(`0x63f085f9`, `0x63f08622`) are `90d515cf` addresses and do not denote these strings on the
pinned image. On `dd8f8d0c`:

| tag | string VA | text |
| --- | --- | --- |
| `cmp_fill_validArea` | `0x63f1fae3` | `[cmp_fill_validArea] Err: 0x%08x : %s:%d` |
| `cmp_resizeMirror` | `0x63f1fb0c` | `[cmp_resizeMirror] dda_rc_resize Err: 0x%08x : %s:%d` |

A byte search of the whole image finds exactly **one** copy of each text (`0x63f1fae3`,
`0x63f1fb0d` for the unbracketed `cmp_resizeMirror` substring): there is no duplicated rodata
copy that another body could own.

## 2. Method

Five independent censuses, each run from the image bytes with `loop/tools/avdis.py` (chunked
generator, no whole-image `disasm`) and checked against the raw bytes:

1. **PIC pair census** — `LDR`/`LDR.W Rt,[pc,#imm]` followed by the next same-`Rt`
   `ADD`/`ADD.W ,pc`, target `((LDR+4)&~3)+imm+ADD+4`, over the whole code region.
2. **Raw-word census** — every byte offset of the 16.8 MB image, `struct.pack("<I", VA)`.
   This is the pointer-table / aligned-literal floor (also reports the control VAs).
3. **`add`/`adr` pc-base census** — all 3,340,734 decoded Thumb instructions, every
   `add`/`add.w`/`adr`/`adr.w` carrying the PC operand, target `Align(addr+4,4)+imm`.
4. **`movw`/`movt` census** — 386,698 candidate halves re-decoded with detail; any `movw`
   whose low half is a target's low half, and every `movw`+`movt` pair in one register
   building a value in `0x63f1f000..0x63f20100`.
5. **Base+offset census** — all 443 pairs whose base lands in `0x63f1e000..0x63f20100`;
   inside each containing function, every immediate `add`/`sub` on that destination register
   was evaluated for a result of either target VA (register overwrite ends the walk). Also
   `u16` occurrences of the low halves were classified by region, to test offset tables.

Finally, the absolute-word test was repeated over every other packaged body on this server:
`Backup.bin` (1,171,036 B), `nflasha3-Image` (4,085,888 B), `nflasha3-initrd` (2,184,192 B)
and `emmc.img` (2,147,483,648 B), all in `artifacts/qemu-a6400/inputs-a/`.

SQLite is a floor, not a census: `string_ref` holds 10,994 rows while the pair index holds
25,452 pairs onto 13,438 distinct strings, and **6,096** referenced strings have no
`string_ref` row at all. `string_ref` reports 0 sites for `cmp_fill`'s `0x63f1faaf`, yet the
pair `0x638c8d2e`/`0x638c8d36` exists (section 4). "Zero SQLite sites" therefore proves
nothing; only the byte-level censuses below do.

## 3. Census result

| probe | `0x63f1fae3` | `0x63f1fb0c` | control `0x63f1faaf` | control `0x63f1face` |
| --- | ---: | ---: | ---: | ---: |
| PIC `LDR`+`ADD ,pc` pairs | **0** | **0** | 1 (`0x638c8d2e`/`0x638c8d36`) | 1 (`0x638c8d32`/`0x638c8d38`) |
| 4-byte word at any byte offset | **0** | **0** | 0 | 0 |
| `add`/`adr` pc-base targets (151 total) | **0** | **0** | 0 | 0 |
| `movw`/`movt` constructions | **0** | **0** | 0 | 0 |
| base+immediate chain from the 443 page pairs | **0** | **0** | 0 | 0 |
| duplicates of the text | 1 | 1 | 1 | 1 |
| absolute 4-byte word in any other packaged body | **0** | **0** | n/a | n/a |

- 443 pairs land in `0x63f1e000..0x63f20100` and 232 in the `0x63f1f000` page; every one of
  them resolves elsewhere in the page (none onto either target), and none of their
  function-local immediate add/sub chains reaches either target.
- `u16 0xfae3` occurs 111 times and `u16 0xfb0c` 342 times; the 3 + 8 occurrences outside the
  code region are unaligned noise or the low half of a different address (e.g. the data table
  at `0x645845b0`/`0x645845b8` holds `0x63dcfb0d`/`0x63dcfae3`, not `0x63f1fae3`). There is no
  table of 16-bit offsets to these strings.
- No other packaged body contains the 4-byte little-endian address of either target (nor of
  the `dda_rc_resize` control `0x63f20495`).

## 4. Nearest live code

Every live format in these two rodata pages is emitted by the same idiom: `LDR` literal +
`ADD ,pc` for the format, the same for the source-file string, `movs r3,#line`, then
`bl 0x638ca678`.

| VA | bytes | sites | role |
| --- | ---: | --- | --- |
| `0x638c8d18` | 76 | 2 | `cmp_fill` wrapper: `r0` selects `0x638caa4c` (`[dda_jpg_fill] WrapJpegFill_Exec`) or `0x638cab1c` (`[dda_rc_fill] WrapRcrtFill_Exec`); entry `cmp r3,#5; push; bne`, called by `bl` from `0x63d3d1b4`; on non-zero it loads `0x63f1faaf` (`0x638c8d2e`/`0x638c8d36`) and `0x63f1face` `'still_cmp_effect.cpp'` (`0x638c8d32`/`0x638c8d38`), `r3 = 0x2f`, `bl 0x638ca678` |
| `0x638cab1c` | 216 | 4 pairs (2 formats + 2 file loads) | `dda_rc_fill` executor of `still_dda_rc.cpp`: ldr/add `0x638cab3a`/`0x638cab42` -> `0x63f2057d` `[dda_rc_fill] csl_checkImageObjectArea` with ldr/add `0x638cab3e`/`0x638cab44` -> `0x63f204ce`, `r3 = 0xb7`; ldr/add `0x638cabb4`/`0x638cabbc` -> `0x63f205b8` `[dda_rc_fill] WrapRcrtFill_Exec` with ldr/add `0x638cabb8`/`0x638cabbe` -> `0x63f204ce`, `r3 = 0xc5`; both `bl 0x638ca678` |
| `0x638c9404` | 0x524 | 5 | panorama stitch logger block; `0x638c950a` (and four more) -> `0x63f1fb41` `[PanoramaStitch] UnitOpen()`, 0x35 bytes after `cmp_resizeMirror`; 10 `bl 0x638ca678` |
| `0x638ca678` | unindexed entry, ends `0x638ca726` | 64 call sites, 20 callers | error-log thunk: `push {r0-r3}` (format, code, file, line), formats into a 0x81-byte stack buffer via `0x63ace2fc`, sends through `0x635dd534`/`0x635dd470`/`0x635dd48c`/`0x635dd550` |

So the nearest live consumers are `0x638c8d18` (log refs `0x638c8d2e`/`0x638c8d36`) (0x34 bytes before
`cmp_fill_validArea`, in the same `still_cmp_effect.cpp` pool, with that TU's file string in
the same sequence) and `0x638c950a` in `0x638c9404` (0x35 bytes after `cmp_resizeMirror`).
For the sibling `[dda_rc_resize]` formats `0x63f20495`, `0x63f2050c`, `0x63f20544` the nearest
live code is `0x638cab1c`, which uses the same `still_dda_rc.cpp` file string but logs only
the two `[dda_rc_fill]` formats.

Sibling corrections against the pre-scan this slice inherited: `cmp_fill`'s `0x63f1faaf` **is**
referenced (`0x638c8d2e`/`0x638c8d36`), and `[dda_rc_fill] csl_checkImageObjectArea`
`0x63f2057d` **is** referenced (`0x638cab3a`/`0x638cab42`). The three `[dda_rc_resize]` strings
are indeed unreferenced.

## 5. Decision

- **A consumer in a separately loaded body is unsupported.** Such a body could only reach a
  fixed rodata VA in `av-cam.bin` by holding the absolute address; no packaged body on this
  server (including the 2 GiB `emmc.img`) contains that word, and each format exists exactly
  once in the image, so no module carries a private copy either.
- **The emitting call is absent from this build.** The translation units that would emit these
  formats are present and live in this image (`0x638c8d18` uses `still_cmp_effect.cpp` at
  `0x63f1face`; `0x638cab1c` uses `still_dda_rc.cpp` at `0x63f204ce`), and every live format in
  the same pages goes through the `fmt`/`code`/`file`/`line` + `0x638ca678` sequence. Only these
  pooled literals have no such pair: the statements were compiled out (macro/`ifdef`, dead-code
  elimination, or an unreferenced inline) and the literals were left in the pool.
- **Residual (not resolved here):** which of those compile-time reasons applies cannot be read
  from a stripped image, and a runtime-loaded module that resolves an import at load time
  cannot be excluded by a static byte scan of bodies that are not on this server.

Both items stay `UNMAPPED`: a format with no site is dead, and a dead format is never
promoted.

## 6. Reproduce

```
python3 loop/tools/avdis.py tag cmp_fill_validArea     # 1 string, 0 sites
python3 loop/tools/avdis.py tag cmp_resizeMirror       # 1 string, 0 sites
python3 loop/tools/avdis.py func 0x638c8d18            # live cmp_fill site
python3 loop/tools/avdis.py func 0x638cab1c            # live still_dda_rc.cpp sites
python3 loop/tools/avdis.py range 0x638ca678 0x638ca730  # logger thunk
```

Census scripts (throwaway, `_tmp/`, not kept): chunked pair-target scan of the pair index for
`0x63f1e000..0x63f20100`, `bytes.find` word/u16 scans, a one-pass mnemonic screen plus a
detail re-decode for `add`/`adr`/`movw`/`movt`, and the package-wide absolute-word search.
