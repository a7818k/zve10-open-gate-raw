# E3007 - S1A residual tags: `CTRLCORE`, `SYS`, `SYS_SENSER_CA_PUTS` on `dd8f8d0c`

2026-11-30. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera,
USB or network. Input `artifacts/qemu-a6400/inputs-a/av-cam.bin`, 16,803,048 bytes, base
`0x635c6000`, SHA-256
`dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`. Index
`loop/scratch/avcam-map/avcam_map.sqlite` (58,626 functions, 21,112 strings; image SHA in
`meta`). capstone 5.0.7.

This record changes shard `S1A_oril_boot_rtos` item `CTRLCORE` and `SYS` from `LOCATED`
to `DECOMPILED`, and keeps `SYS_SENSER_CA_PUTS` at `LOCATED` with a corrected negative
note. Three read-only workers read disjoint workstreams; three independent read-only
verifiers re-derived every site and body from bytes and the index. The verifiers found
the CTRLCORE worker undercounted 8 loads (4 unindexed strings); those sites are folded in
below and the grade is based on the corrected census. The verifier also corrected the
`SYS_SENSER_CA_PUTS` table row by one record; the corrected facts are used here.

## Method

1. Whole-image, boundary-free scan decodes every 16-bit `LDR Rt,[pc,#imm]` (`0x48xx`) and
   `ADD/ADD.W Rd,pc` (`0x44xx`/`0x44xx` high-register form) pair, independent of the index.
   The pool word is `W` at `((LDR+4)&~3)+imm8*4`; the target is `W + (ADD+4)` with the
   PC operand **not** rounded down. Each site was re-decoded by raw halfwords, and the
   first same-`Rd` `ADD pc` within 48 bytes was paired (clobber-aware).
2. Table-only tags (`SYS`, `SYS_SENSER_CA_PUTS`) were resolved from the pointer tables
   (`string_pointer` locations) and the handler words, then each handler body was
   disassembled from its true Thumb entry (`handler & ~1`, checking `VA-2`/`VA-4`).
3. The index `string_ref` rows were audited separately and every disagreement recorded.

## `CTRLCORE` (LOCATED -> DECOMPILED)

- **18 `[CTRLCORE]` strings** exist in the image: 14 are tagged in the index, plus 4
  unindexed `[CDIAG][CTRLCORE]` strings at `0x63f706df`, `0x63f7084d`, `0x63f70c05`,
  `0x63f70d16`. **30 verified PIC sites** in **12 functions**, 0 missing.
- Every site is a `LDR r0,[pc,#imm]` + `add r0,pc` pair (the `ADD` may be up to 8 bytes
  after the `LDR`) whose `r0` is then passed to the no-op sink `0x63c26e94`
  (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`). In this image the CTRLCORE formats
  are therefore compiled out; structured emitters `0x63d7ac50` (trace) and `0x63d7ac04`
  (error report) are reached by the same functions.
- Families:
  - MCSENS: `0x63ebbfae` loaded at `0x63648ce0/ce8` (`McSensCtrlCore::SetCompNormal`,
    `0x63648cdc`) and `0x63648d20/d28` (`SetCompRamRead`, `0x63648d1c`).
  - CDIAG `JpegDiag::CdCtrlCore`: packet builders `0x63a0ecec` (SetCompNormal),
    `0x63a0ed50` (SetCompSetData), `0x63a0edac` (SetCompGetData), `0x63a0ee04`
    (SetCompDeleteData); EXEC dispatchers `0x63a0ee68` (CmpData), `0x63a0ef6c`
    (RunCodec), `0x63a0f0f4` (RelMemArea), `0x63a0f248` (SetMemArea), `0x63a0f390`
    (SetData); `SET_DIAG_MODE` report `0x63a0f334`.
  - Selector: `movw r3,#0x103; cmp` = JPEG ENC; `movw r3,#0x203; cmp` = JPEG DEC; any
    other value takes the `[CDIAG][CTRLCORE]No Support EXEC MODE!!` arm. The dispatchers
    call `0x63d7a8a2` for the selector and return through `0x63d7a8b8`, which stores the
    result into `[this+0x2d8]`.
- **Index discrepancy** (index PC-alignment limitation): `tools/research/avcam_xrefs.py`
  uses `(ADD+4)&~3`. Eight `ADD`s are at `addr%4==2`, where the true target is
  `W+(ADD+4)`. Those sites are rejected, so the index tags only 14 strings (14
  `string_ref` rows over 10 strings); the four strings `0x63f706fc`, `0x63f708e2`,
  `0x63f70a33`, `0x63f70b18` are loaded only at those misaligned sites and so look
  orphan. They are genuine consumers (e.g. `0x63a0eea0/eea2` -> `0x63f706fc`).
- Red-team additions folded into the census (all raw-byte verified, same 12 functions):
  `0x63a0ee86/ee88` -> `0x63f706df`; `0x63a0ef8e/ef92` -> `0x63f7084d`;
  `0x63a0f11c/f11e` -> `0x63f706df`; `0x63a0f26e/f270` -> `0x63f706df`;
  `0x63a0f344/f346` -> `0x63f70c05`; `0x63a0f3ec/f3ee` -> `0x63f706df`;
  `0x63a0f474/f47c` -> `0x63f70d16`; `0x63a0f546/f54e` -> `0x63f70d16`.
- All 12 bodies were read from their true entries. Not established: the unread codec
  worker bodies (`0x63a10220`, `0x63a0fe2c`, `0x63a101d8`, `0x63a0fde4`, `0x63a1011c`,
  `0x63a0fd28`, `0x63a10274`, `0x63a0fe80`, ...), the selector source `0x63d7a8a2`, and
  the runtime receiver of the no-op sink.

## `SYS` (LOCATED -> DECOMPILED)

- The 18 `[SYS]` long names are the `+4` words of 12-byte command rows in the relocated
  debug-console table **`0x6452aecc..0x6452bab4`** (exclusive), stride `0xc`, layout
  `{short_ptr, long_ptr, handler(Thumb)}`, **254 records** = 105 command rows + 149 help
  rows (`{empty, text, 0}`). First row `0x6452aecc {spath, [PRC]SetPath, 0x6360bc35}`;
  last command rows `0x6452ba9c {getime, [SYSTEM]GetExecTime, 0x6360b0d9}` and
  `0x6452baa8 {cetime, [SYSTEM]ClearExecTime, 0x6360b0b5}`.
- `0x6452b5c0` is the long-name word of the `gmem` row `0x6452b5bc`. The old note's
  `0x6450d5fc` / `0x6450cf0c..0x6450daf3` are from the older `90d515cf` image and do not
  decode as stride-12 rows here; the old handlers `0x6360b051`/`0x6360b02d` are stale
  (they now belong to an unrelated routine). The live table is `0x6452aecc..0x6452bab4`.
- **18/18 SYS rows have real Thumb handlers**, each disassembled from `handler & ~1` to
  its return; no help-only/data-only SYS row, no shared handler.

| # | short | long string VA | row | handler (entry) |
| ---: | --- | --- | --- | --- |
| 1 | gmem | 0x63ea9cd5 | 0x6452b5bc | 0x6360b5f5 (0x6360b5f4) |
| 2 | gtime | 0x63ea9cee | 0x6452b5c8 | 0x63c1c485 (0x63c1c484) |
| 3 | ctime | 0x63ea9d05 | 0x6452b5d4 | 0x6360b5d9 (0x6360b5d8) |
| 4 | gcnt | 0x63ea9d1d | 0x6452b5e0 | 0x63c1c477 (0x63c1c476) |
| 5 | gpinfo | 0x63ea9d36 | 0x6452b5ec | 0x63c1c469 (0x63c1c468) |
| 6 | rpinc | 0x63ea9d52 | 0x6452b5f8 | 0x6360dee9 (0x6360dee8) |
| 7 | rpindc | 0x63ea9d6f | 0x6452b604 | 0x6360dfa9 (0x6360dfa8) |
| 8 | eboot | 0x63ea9d8e | 0x6452b610 | 0x6360b549 (0x6360b548) |
| 9 | getqv | 0x63ea9f01 | 0x6452b6c4 | 0x6360b1c5 (0x6360b1c4) |
| 10 | getq | 0x63ea9f0f | 0x6452b6d0 | 0x6360e1f9 (0x6360e1f8) |
| 11 | countq | 0x63ea9f23 | 0x6452b6dc | 0x6360b421 (0x6360b420) |
| 12 | clearq | 0x63ea9f39 | 0x6452b6e8 | 0x6360b405 (0x6360b404) |
| 13 | clearCompq | 0x63ea9f53 | 0x6452b6f4 | 0x6360b3e9 (0x6360b3e8) |
| 14 | sapinv | 0x63ea9fb6 | 0x6452b718 | 0x6360e2f1 (0x6360e2f0) |
| 15 | sypin | 0x63eaa178 | 0x6452b820 | 0x6360c0a9 (0x6360c0a8) |
| 16 | gapinv | 0x63eaa223 | 0x6452b880 | 0x6360b155 (0x6360b154) |
| 17 | lpcmbuf | 0x63eaa238 | 0x6452b88c | 0x6360b26d (0x6360b26c) |
| 18 | cframe | 0x63eaa281 | 0x6452b8a4 | 0x6360b1e5 (0x6360b1e4) |

- Behaviour (all bodies read): `gmem` -> memory-manager dumps `0x6360f088`/`0x6360f0d4`;
  `gtime`/`ctime` -> exec-time report/clear `0x6360e860` etc.; `gcnt` -> exec count;
  `gpinfo` -> pin-connect dump; `rpinc`/`rpindc` build a `0x28`/`0x14`-byte ADF request
  and send with category/reply id `0x0058003f`; `eboot` switches on `argv[1]` 0..4 via the
  TBB table `0x6360b56a` (bytes `03 0a 0d 1a 1f`) selecting Adf/AudioIp/Both; `getqv`/
  `getq`/`countq`/`clearq`/`clearCompq` drive the message queue
  (`0x6360f514`,`0x63c1d466`,...); `sapinv` requires argc 23 and sends a `0x58`-byte
  audio-pin struct; `sypin` requires argc 8 and sends a `0x74`-byte YC-pin request;
  `gapinv` reads pin state and increments a 24-bit vfc counter at `0x641a5dbc`;
  `lpcmbuf` allocs/frees the LPCM decoder and clears two words at `0x6406a128`;
  `cframe` toggles ChkframeEdge and clears `0x6406a128`.
- Five extra `[SYS]` component strings are unindexed: console names `0x63ea9dcf`
  `[SYS]SetMsg` and `0x63ea9e5f` `[SYS]SetMsgV` (same table, rows `0x6452b628`/`0x6452b670`,
  handlers `0x6360b43c`/`0x6360e0c8`), plus three `[ADF][SYS][ERR]PIN TRANS` lines with 3
  real PIC sites in `0x636109dc` (`0x63610a46/4a` -> `0x63eab3ab`,
  `0x63610ae2/e8` -> `0x63eab3e9`, `0x63610afe/04` -> `0x63eab43e`). The index-defined
  `SYS` set is the 18 rows above (0 PIC sites; table-only, as expected).

## `SYS_SENSER_CA_PUTS` (stays LOCATED, corrected negative)

- `[SYS_SENSER_CA_PUTS]` occurs exactly once, at `0x63efef95`. It is the name pointer of a
  record in the **trace-tag table `0x64546534..0x645477f4`** (400 records, stride `0xc`,
  layout `{u32 id; u32 field; u32 name_ptr}`). The owning record is 0-based **283** at
  **`0x64547278`**: id **`0x0300011b`**, field **`0x1`**, name `0x63efef95`; the
  `string_pointer` location `0x64547280` is that record's `+8` name word.
- The table is walked by **`0x6375b6f0`** (`cmp r0,#0x190` = 400; `mla #12`; it reads the
  id byte at `+2` and the field byte at `+4`), but it **never loads the name pointer**.
  There is no PIC `LDR`+`ADD pc`, literal, `MOVW/MOVT`, or immediate reference to
  `0x63efef95`; the u32 `0x63efef95` occurs only at `0x64547280`. No consumer body exists,
  so the item cannot be `DECOMPILED` without inventing one: it stays `LOCATED` (table-only).
- **Errata.** E1838's `0x63ee7a8c` is not this string: it is byte `+3` of the mangled
  symbol at `0x63ee7a89`
  (`N4tcub4util20AttachableLoggerBaseINS_19FrameCountConverterEEE`), and no u32
  `0x63ee7a8c` exists. E1838's `0x645281a0` (zero words), `0x64527450` (small ints) and
  `0x644f9190/0x644f9194` (`0x06400c12`/`0x06500c12`, a `0x..0c12` word array) do not
  describe this table, and `0x63749f19..0x6374a0b5` is mid-instruction (`0x63749f19` is
  byte 1 of `BL 0x63749f18`; `0x6374a0b5` is byte 1 of `B 0x6374a0b4`). The 9 PIC loads in
  those two `[VEF][RE]` functions target `0x63efc8b7..0x63efca71`, not this string.

## Verification

- Whole-image sweep: `PYTHONPATH=tools/research python3 loop/scratch/avcam-map/vef_sweep.py CTRLCORE`
  -> 14/14 index strings, 22 sites; the independent text census and the red-team add 4
  strings / 8 sites -> 18/30. `... SYS` -> 0 PIC sites (table-only). `... SYS_SENSER_CA_PUTS`
  -> 0 PIC sites.
- Index audit: `resolve_tag.py --json CTRLCORE SYS SYS_SENSER_CA_PUTS`; all index
  disagreements are the PC-alignment undercount and the unindexed component strings above.
- Bodies: `resolve_tag.py --dump <VA>` (capstone 5.0.7) for the 12 CTRLCORE functions and
  the 18 SYS handlers.
- Red-team: three independent read-only verifiers reproduced every VA; the CTRLCORE
  undercount and the `SYS_SENSER_CA_PUTS` row offset were corrected here.

## Grade

`CTRLCORE` and `SYS` are `DECOMPILED`: every consumer body was read from its true entry
and every PIC load of the tag is accounted for. They are not `SPEC_READY` (callees and
branch paths were not replayed). `SYS_SENSER_CA_PUTS` stays `LOCATED`: it is a table-only
trace-tag name with no consumer body in this image.
