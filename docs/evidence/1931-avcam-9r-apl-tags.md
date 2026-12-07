# E1931: `av-cam.bin` Shard 9R `APL*` Residue Tags (APL, APL_ADDR, APL_ESR, APL_REF, APL_TAR)

- **ID:** E1931
- **Claim:** Offline static disassembly and PIC/xref analysis of `ILCE-6400` 2.00 `av-cam.bin` (`90d515cf...`) locate all 5 remaining `UNMAPPED` Shard 9R `APL*` tags (`APL`, `APL_ADDR`, `APL_ESR`, `APL_REF`, `APL_TAR`): 41 PIC string references in 8 functions are verified byte-exact, each referencing function is classified (unit open/close error layer, gated YC buffer-address reports, ESRAM bookkeeping, reference/target table bookkeeping), and the reporting functions' linkage to the E0775 `0xF3A50000` APL register bank is recorded.
- **Status:** verified
- **Firmware hash / camera configuration:** `ILCE-6400` Ver. 2.00 `av-cam.bin` (`16,674,456` bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, ORIL base `0x635c6000`).
- **Source:** `artifacts/analysis/avcam-map/avcam_map.sqlite` (read-only) and Capstone 5.x Thumb disassembly of the ORIL image; shard `docs/avcam-map/shards/S9R_residue.json`.
- **Method:** SQLite `string_ref`/`function`/`call_edge`/`mmio_ref`/`literal_ref` inspection, per-site PIC verification (`ldr rN, [pc, #imm]` + `add rN, pc`, literal-pool displacement recomputed from the image bytes, target compared to the SQLite `string_va` for all 41 references of the 5 tags -- 41/41 match), and Capstone Thumb disassembly around every referencing site. Offline static analysis only; no camera, no QEMU run, no firmware execution.

## Observation

Image identity re-verified (SHA-256 `90d515cf...`, `16,674,456` bytes) before disassembly. "APL" here is the firmware's own motion-compensation/HME engine naming (HME base target/reference addresses, TAR/REF buffers), consistent with the sibling `APL_SIZE`/`APL_UPDT`/`APL_PARM` records (E1796) and the E0775 APL register banks at `0xF3850000`/`0xF3950000`/`0xF3A50000`; it is **not** the photographic aperture-lens subsystem.

### Per-tag results

| Tag | Strings | State | Referencing functions (size) | Verified sites | Role |
| --- | --- | --- | --- | --- | --- |
| `APL` | 41 (`0x63f6c245..0x63f6c7d8`) | LOCATED | `0x63afb240` (264), `0x63afb348` (296), `0x63afb504` (852), `0x63afb858` (104) | 19 | `FW: [APL]` unit open/close/get-mem-info error reports |
| `APL_ADDR` | 11 (`0x63ee882d..0x63ee899f`) | LOCATED | `0x63753948` (2620) | 11 | `YC: [APL_ADDR]` buffer-address reports, gated block |
| `APL_ESR` | 11 (`0x63ee81c3..0x63ee83f9`) | LOCATED | `0x637525d8` (400), `0x63752768` (262), `0x6375286e` (252) | 6 | `YC: [APL_ESR]` ESRAM open/free/info bookkeeping |
| `APL_REF` | 7 (`0x63ee841d..0x63ee851f`) | LOCATED | `0x637529fc` (156) | 2 | `YC: [APL_REF]` reference-table info init |
| `APL_TAR` | 5 (`0x63ee8546..0x63ee85fc`) | LOCATED | `0x63752cb8` (164), `0x63752e28` (184) | 3 | `YC: [APL_TAR]` target-table info init / free-all |

### `APL` -- FW unit-management error layer

Four functions in the `0x63afb2xx..0x63afb8xx` cluster hold all 19 indexed references. Verified PIC sites:
`0x63afb240`: `0x63afb284` (`SA Open Err`), `0x63afb298` (`HW Close Err1`), `0x63afb2e0` (`Open InputPrm Err`), `0x63afb300` (`SA & HW Close Err2`); on error it calls SA close `0x63d97854`, HW close `0x63cba36e`, logger `0x6393ff0c`.
`0x63afb348`: `0x63afb38c`/`0x63afb3c0`/`0x63afb3ec` (`Close Err2/4/6 (unit_hndl:0x%x)`), a per-halfword `[r4+8..0x14]` unit-handle close sequence calling `0x63d9766a` per handle.
`0x63afb504` (main open, 12 sites `0x63afb58c..0x63afb7a4`): builds a stack input record from `[r4+8..0x12]`, calls mode builder `0x63afc640`, per-buffer query `0x63afc9ec`, `0x63cba436`, `0x63cba3be`; validates `HME_BaseTar_Addr` (`0x63f6c542`), `HME_BaseRef_Addr` (`0x63f6c5a6`), `Work_Addr`, `Vec_Addr`, `Result_Addr`, `HME_BaseTar_LineAddAddr` against masks and writes checked words into the control block at `[r6+0x274..0x324]`; reports `HW GetCoreNum` (`0x63afb6fc`), `HW SetMode` (`0x63afb734`), `MmuMakeParam` (`0x63afb758`), `HW TimeOut` (`0x63afb7a4`).
`0x63afb858`: single `SA Open Err2` site `0x63afb884`.
Callers (SQLite `call_edge`): `0x63931d5a` in `0x63931d58` -> `0x63afb858`; `0x63931dd0` in `0x63931d74` -> `0x63afb240`; `0x63931e3c` and `0x63931e62` in `0x63931dfc` -> `0x63afb504`/`0x63afb348`; all reached from dispatcher `0x6392eee8` (`bl` at `0x6392ef2c`/`0x6392ef56`/`0x6392ef82`), itself called from the `0x6392c48c`/`0x6392c7b8`/`0x6392ca34` group.

### `APL_ADDR` -- gated YC buffer-address reports in `0x63753948`

All 11 formats sit in one block. Gate: `ldr r3, [pc, #0x700]` at `0x63753bca` -> `0x644124ec`, `and r3, #8` at `0x63753bd2`, skip to `0x63753c62` when clear (the same `0x644124ec` flag byte gates `APL_SIZE` bit `0x10` and `APL_UPDT` bit `0x04`, E1796). Enabled path `0x63753bdc..0x63753c5e` forwards record words to logger `0x6393ff0c`: `TAR__IN__ADDR` from `[r7+r8]` (site `0x63753be4`) and the other ten from `[r6+off]` (sites `0x63753bf0..0x63753c5c`, offsets `0x30/0x14/0x20/0x28/0x2c/0x1c/0x0c/0x10/0x34/0x24` for `MBL__OUT/ME___OUT/COPY_SRC/REF0_OUT/REF1_OUT/SML_POST/SML_REF0/SML_REF1/LGR_DL/MV___OUT`). The record is the per-selector `0xac`-byte table (`r6 = table_base + 0xac*sel`, `r7/r8` an index pair) also used by the APL_SIZE block. Immediately after the record walk `0x63753948` calls `0x637503b0..0x63750628` per entry, and further down it calls the E0775 selector-2 register primitives `0x6374f904` (at `0x63753992`), `0x63751448` (at `0x63753f02`) and `0x63751528` (at `0x63753f2c`), tying the reported addresses to the `0xF3A50000` bank program flow. Callers: `bl 0x6392c654` in `0x6392c48c`, `0x6392c9da` in `0x6392c7b8`, `0x6392cca2` in `0x6392ca34`.

### `APL_ESR` -- ESRAM bookkeeping

`0x637525d8` (open): selector 0/1 dispatch via `0x637520e4`; two `0x63940284` allocations (`r0=0x292, r1=0x11, size 0xa, class 2` stack args), results stored at `0x641d52f6`/`0x641d519a` (first block) and `0x641d519a`+`0x28000` (second block) -- ESRAM carve-outs inside the image's data region. Verified sites `0x6375265c` (`Small_ESRAM_ADDRESS[CORE1]`, value `[r5+4]`), `0x637526c8` (`ESRMOPEN_DONE CORE`). Caller `bl 0x6375354e` in `0x637534cc`.
`0x63752768` (free): mirrored close, `ESRMFREE_DONE CORE` site `0x6375282c`, gated on bit `0x80` of `0x644124ec`. Caller `bl 0x637537d8` in `0x637536b0`.
`0x6375286e` (info): copies a 2-word ESRAM descriptor from a `0x8*index` table to `0x63dfb7da`, conditionally copies core-1 words via `0x63dfb880`, then (bit `0x80` gate) reports `ESRMINFO_CORE` (`0x637528d4`), `CURRENT_INDEX` (`0x637528e4`, from the `0xc*core` record), `OFFSET__PARAM` (`0x637528f8`, `[r6+4]`), ending with `ESRAM_ADDRESS` (`0x63ee83f5`, tail-call `b.w 0x6393ff0c`). No `call_edge` caller (address-taken/dispatch).
No MMIO page is touched by any APL_ESR function; the ESRAM is firmware-managed memory, not `0xf3a5xxxx` registers.

### `APL_REF` -- reference-table info init

[E1888](1888-avcam-yc-reference-and-target-records.md) corrects the reference and target layouts below. Its 250 original-instruction windows include banks 0 and 1. The reference initializer starts at `0x637529f8`, four bytes before the indexed prologue. It selects `0x641d51a8 + 0x40 × bank`, clears the current-index byte at +0 and clears three validity bytes at +4, +0x18 and +0x2c. For selectors 0, 14 and 21 it stores the stock table byte from `0x63ee8e1f + selector` at `0x6445dfb8 + bank`. Selector `0xffffffff` stores zero.

Bit 0 of byte `0x644124ef` gates the core report. Separate windows load the current index, report the three validity bytes using the single format at `0x63ee8465`, and read the saved table number before the tail branch at `0x63752a88`. `FREE_RDV_REF_ADDR`/`FREE_ALL_REF_ADDR` have no `string_ref` row in this index. The E1888 replay covers the four ordinary reference formats.

### `APL_TAR` -- target-table info init and free-all

The original initializer at `0x63752cb8` selects `0x641d5304 + 0x54 × bank`. It clears the low two bits of the current-index byte at +0 and writes zero to the four validity bytes at +4, +0x18, +0x2c and +0x40. Bit 1 of byte `0x644124ef` gates the core report. The current-index report takes the low two bits. The validity loop uses the format at `0x63ee858e` for slots 0–3, advancing 0x14 bytes between flags within one bank.
`0x63752e28` (free-all): loops core `0..3`, calls `0x63752d8c` (single-slot free) then allocator `0x63940720` (size `0xa`, class `2`); `FREE_ALL_TAR_ADDR` reported at site `0x63752e7c` from `[sp+0xc]` under the same bit `0x02` gate. Caller `bl 0x637537ea` in `0x637536b0`.

### Cross-checks

- `mmio_ref` for all 8 referencing functions: no `0xf3a5xxxx` rows. The functions that do touch page `0xf3a50000` are `0x6374f870`, `0x6375160a`, `0x63751296` (E0775/E0728 register primitives); `0x63753948` (APL_ADDR) calls three of those primitives (`0x6374f904`, `0x63751448`, `0x63751528`) directly, which is the program-flow link between the YC reports and the register bank.
- The two `literal_ref` values `0xfa36f7fe`/`0xfa8ef7fe` recorded against `0x63753948` are literal-pool data words (decoded at `0x637542e4..0x637542f8`, inside a trailing `ldr/lsls` data block), not code MMIO dereferences -- consistent with the E1912 Phase-0 false-positive pattern.
- The original static analysis identified the `APL_ADDR` and `APL_ESR` report masks as `0x08` and `0x80`. E1888 separately verifies the `APL_REF` and `APL_TAR` initializer masks at byte `0x644124ef`.

## Confidence and limitations

High confidence for the locations (all 41 PIC references recomputed from image bytes and matched against the index; function sizes from the `function` table). The original classifications came from Capstone disassembly. E1888 subsequently verified the ordinary reference and target initializer stores and report operands on the stock image. Whether "APL" names an aperture-lens unit is ruled out by the string content itself (HME/TAR/REF/motion-vector buffers) but no Sony documentation confirms the acronym. The `APL_REF`/`APL_TAR` free-address formats without `string_ref` rows remain unlocated as individual strings (the tags are LOCATED on their verified references).

## Next experiment

- Unicorn-replay the gated blocks of `0x63753948` (`APL_ADDR` bit `0x08`) with constructed selector records, the E1796 style, to fix exact report operand sources and stride semantics.
- Tie `APL_ESR`/`APL_REF`/`APL_TAR` state bytes to the E0775 selector-2 register block fields (`+0x000` control word, `+0x200..+0x224` RMW pair words) by replaying `0x6374f904`/`0x63751448`/`0x63751528` after the table init.
- Decompile `0x63afb504` (852 B) for the full `HME_Base*` validation masks and control-block layout at `[r6+0x274..0x324]`.
