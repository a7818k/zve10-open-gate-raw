# E4018 - S2A zero-site `seq_bigImage*`, `seq_makePanoramaMakerNoteData` and `seq_panoramaResize` strings: no consumer inside `dd8f8d0c`

- **Date:** 2026-11-30
- **Status:** `verified` (offline static census + Ghidra cross-check; no runtime, no camera)
- **Slot:** Shard `2A` (`S2A_mode_sequencer.json`)
- **Scope:** the five `UNMAPPED` tags whose notes were derived only from the older
  `90d515cf` build and that show 0 reference sites: `seq_bigImageClippingDecode`,
  `seq_bigImageEncode`, `seq_bigImageResizeEncode`, `seq_makePanoramaMakerNoteData`,
  `seq_panoramaResize` (17 strings in total).

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size / base | `16,803,048` bytes (`0x10064e8`), base `0x635c6000` |
| Code region | `0x635c6000..0x63de6000` (`0x820000` bytes, index `region` table) |
| Index | `loop/scratch/avcam-map/avcam_map.sqlite` |
| Disassembler | capstone 5.0.7, Thumb (`loop/tools/avdis.py`) |

The five tags keep `0` `string_ref`, `0` `string_pointer` and `0` `literal_ref` rows for
all 17 string VAs, so the indexed census alone cannot separate "no consumer" from an
index miss (E4013 found one such miss for `RECPin`, `0x63f2fff4`). This record therefore
runs its own census and uses a neighbouring live tag as the control.

## 2. Question

For each of the 17 string VAs, is there *any* in-image instruction or data word that
materialises an address inside that string (the start, or any interior byte)? If not, the
string is orphan rodata and the tag has no producer/consumer in this Image and must stay
`UNMAPPED` with a negative note rather than be promoted.

## 3. Method

**Probes.** Every byte VA of each string is a probe (`1,856` probe VAs: `969` for the 17
strings of the five tags, `770` for the 12 control strings, `117` for two extra live
neighbours).
Testing the interior bytes as well means a consumer that loads `T+3` (a suffix, e.g. the
` : %s:%d` tail) is not missed.

**Five passes over the whole image** (`loop/scratch/s2a-ship/e4018/pic_scan_final.py`).
Nothing per instruction is retained; the code-region sweep uses `avdis.insns`:

| Pass | What it decodes | Coverage |
| --- | --- | --- |
| **P** | 16-bit `LDR Rt,[pc,#imm8]` (`0x48xx`) and 32-bit `LDR.W Rt,[pc,#imm12]` (`0xF8DF`/`0xF85F`), paired with the nearest same-`Rt` 16-bit `add(,pc)` (mask `(hw&0xFF78)==0x4478`) within `0x400` bytes; target = `pool_word + add_va + 4`. For a 32-bit `LDR.W` the add search starts at `LDR+4`, so the `LDR.W`'s own second halfword is never taken for the add | every even halfword offset of the image (all Thumb-2 alignments), `218,579` literal-LDR sites, `109,905` `add(,pc)` sites, `143,909` pairs |
| **W** | 4-byte LE word equal to a probe VA, at **every byte offset** (absolute pointer words, pointer-to-pointer tables, function tables) | `16,803,045` positions, `1,856` needles; result: **0 aligned**, **6 unaligned coincidences inside instruction bytes** (4.7) |
| **A** | 16-bit `ADR` (`0xA0xx`), 32-bit `add.w pc,#imm` (`0xF10F`/`0xF50F`), `addw/subw pc,#imm` (`0xF20F`/`0xF60F`/`0xF2AF`/`0xF6AF`), `add.w rd,pc,rM` (`0xEB0F`) | every even halfword offset; `18,691` `adr16`, `563` `addimm32`, `185` `subimm32`, `162` `addreg32` candidates |
| **M** | `MOVW`/`MOVT` immediate halves, merged per register within `0x20` bytes | every even halfword offset; `33,204` halfword sites, `1,116` merged pairs |
| **T** | canonical capstone sweep with per-register constant taint (literal-pool load, `movw`+`movt`, `add/sub #imm`, `adr`) then `base+imm12` loads/stores and add/sub chains | code region; `81,329` memory operations with a tainted base, `113,484` materialised image constants |

**Strict re-derivation.** Every P hit whose target is a probe VA is re-decoded with
capstone from the `LDR` to the `ADD`, requiring the literal form, the same register, no
intervening write to that register, and the exact target. All `14` hits passed (`12`
control, `2` extra); none was rejected.

**Control.** `seq_panoramaParallelStitch` (`0x63f20b99..0x63f2109b`, 12 strings) is the
live sibling in the same rodata block. The scanner must find its 12 sites; it does, and
they are byte-identical to the index's `pairs_to` rows.

**Self-check against the index.** The P pair set is a strict superset of
`avdis.build_index()`: `143,909` vs `109,599` pairs, `109,599` in both, **0** index-only.
The extra `34,310` pairs come from the halfword-offset streams and from not clearing a
literal on an intermediate write; none of them resolves to any probe VA. Across the whole
index the P pass covers `13,442` of `21,112` string VAs (the index's own LDR+add census
covers `13,438`, i.e. the scanner finds 4 strings the index missed and none the reverse).

**Pass sensitivity (proves the zero is not a dead scanner).** Run against all 21,112
indexed strings: P covers `13,442`; W finds an exact word for `6,546`; A resolves
`1`; M merges `57`; T resolves `4,176` memory accesses over `715` strings. Each pass
therefore demonstrably resolves this string family. For the 29 probe strings, P/A/M/T
resolve nothing and W resolves only the 6 unaligned instruction-byte coincidences of 4.7
(0 aligned).

**Ghidra cross-check** (`rea xrefs`, independent of the capstone scan, includes data
references): `normalized_result: []` for `0x63f208eb` (`ev_1c11b36f417edf31e05a670ffe7c1d7e56b6c01d8a41a585375ed442e3eb7a8c`),
`0x63f2110b` (`ev_f1bafd29a43c2ef1689c4c0e9427dfbf126b1303ba1e1cdf0c9cec0e87b9dc32`),
`0x63f20b34` (`ev_32e6fbb4960aa89469ac71e3e17af8320b61f476f328bd555c1b8ba694f2fb43`),
`0x63f210d7` (`ev_3899239a5acbed41770b22bf8d967afdeff166ae64b2f47720edabd7ec160843`);
for the control `0x63f20b99` it returns the `ADD` at `0x638cc7ca`
(`ev_5dbabd6bf137d8a5ce10693f5d0432b2107870b9b64751f6115f719338c98853`).

## 4. Results - the 17 strings

No string has a hit in P, A, M or T: **0** pairs, **0** ADR/add.w-pc targets, **0**
MOVW/MOVT constants, **0** base+imm12 taint hits. W finds **0 aligned** pointer words and
**6 unaligned 4-byte coincidences inside instruction bytes** (four in these strings, two in
control-string interiors; 4.7) - none is a reference. Counts below are of probe VAs
(`len(text)+1`).

### 4.1 `seq_bigImageResizeEncode` (4 strings)

| VA | bytes | text |
| --- | --- | --- |
| `0x63f2081e` | 63 | `[seq_bigImageResizeEncode][Err] getJPGListID(): 0x%08x : %s:%d` |
| `0x63f2085d` | 65 | `[seq_bigImageResizeEncode][Err] setDecodeParam(): 0x%08x : %s:%d` |
| `0x63f2089e` | 77 | `[seq_bigImageResizeEncode][Err] seq_bigImageClippingDecode(): 0x%08x : %s:%d` |
| `0x63f20a2d` | 69 | `[seq_bigImageResizeEncode][Err] seq_bigImageEncode(): 0x%08x : %s:%d` |

### 4.2 `seq_bigImageEncode` (6 strings)

| VA | bytes | text |
| --- | --- | --- |
| `0x63f208eb` | 68 | `[seq_bigImageEncode] csl_checkImageObjectArea() Err: 0x%08x : %s:%d` |
| `0x63f2092f` | 44 | `[seq_bigImageEncode] Jpeg Open  err: 0x%08x` |
| `0x63f2095b` | 46 | `[seq_bigImageEncode] RetryEnc : qvalue = 0x%f` |
| `0x63f20989` | 59 | `[seq_bigImageEncode][Err] RetryEnc err: 0x%08x qvalue : %f` |
| `0x63f209c4` | 60 | `[seq_bigImageEncode] OverFlow err: 0x%08x codeSize: 0x%08x ` |
| `0x63f20a00` | 45 | `[seq_bigImageEncode] Jpeg Close  err: 0x%08x` |

### 4.3 `seq_bigImageClippingDecode` (4 strings)

| VA | bytes | text |
| --- | --- | --- |
| `0x63f2110b` | 52 | `[seq_bigImageClippingDecode] Jpeg Open  err: 0x%08x` |
| `0x63f2113f` | 54 | `[seq_bigImageClippingDecode] cmp_decode() err: 0x%08x` |
| `0x63f21175` | 61 | `[seq_bigImageClippingDecode] cmp_stream_anlyze() err: 0x%08x` |
| `0x63f211b2` | 53 | `[seq_bigImageClippingDecode] Jpeg Close  err: 0x%08x` |

### 4.4 `seq_makePanoramaMakerNoteData` (1 string)

| VA | bytes | text |
| --- | --- | --- |
| `0x63f210d7` | 52 | `[seq_makePanoramaMakerNoteData] Err: 0x%08x : %s:%d` |

### 4.5 `seq_panoramaResize` (2 strings)

| VA | bytes | text |
| --- | --- | --- |
| `0x63f20b34` | 53 | `[seq_panoramaResize] effectImage Err: 0x%08x : %s:%d` |
| `0x63f20b69` | 48 | `[seq_panoramaResize][OK] effectImage OK : %s:%d` |

### 4.6 Stage context (not one of the five tags)

The whole `PanoramaResize` / `PanoramaResizeEncode` stage is absent from this build, not
just these functions: the stage's own call-site error strings have 0 sites too -
`0x63f1fcec` `[PanoramaResize] seq_panoramaResize() Err!`, `0x63f1fd29`
`[PanoramaResize] seq_makePanoramaMakerNoteData() Err!`, `0x63f20182`
`[PanoramaResizeEncode] Err seq_bigImageResizeEncode()`, `0x63f1fcbc`/`0x63f20049`/
`0x63f20123`/`0x63f202a5` (UnitOpen / Err Mode / End like formats). By contrast the
`PanoramaStitch` sibling is live (`0x63f1fb41` `[PanoramaStitch] UnitOpen()` = 5 sites,
`0x63f1fbec` `[PanoramaStitch] seq_panoramaParallelStitch()` = 1 site at
`0x638c96fc`/`0x638c9706`). The orphan strings are therefore static formats of code that is
not linked into this image; the earlier `90d515cf` note also recorded zero references, so the
producers were absent there as well (E1841).

### 4.7 Unaligned word coincidences (W)

Pass W also finds 6 four-byte words anywhere in the image that equal a probe VA by
coincidence. All 6 sit at an unaligned source address, inside a decoded instruction (never
on an instruction boundary, never in a literal pool), and each target is an interior byte,
not the string start:

| source VA | align | bytes | word (probe) | string (+offset) | covering instruction |
| --- | --- | --- | --- | --- | --- |
| `0x63615bcf` | 3 | `40 09 f2 63` | `0x63f20940` | `0x63f2092f` (+0x11, interior) | 3 bytes into `pop.w {r4,r5,r6,lr}` at `0x63615bcc` (fn `0x63615b90`) |
| `0x63a1d7c9` | 1 | `44 09 f2 63` | `0x63f20944` | `0x63f2092f` (+0x15, interior) | inside `add r0,pc` at `0x63a1d7c8` (fn `0x63a1d78c`) |
| `0x63616081` | 1 | `78 09 f2 63` | `0x63f20978` | `0x63f2095b` (+0x1d, interior) | inside `ldrb r1,[r4,#2]` at `0x63616080` (fn `0x63615fd4`) |
| `0x63a1c3c9` | 1 | `44 0a f2 63` | `0x63f20a44` | `0x63f20a2d` (+0x17, interior) | inside `add r3,pc` at `0x63a1c3c8` (fn `0x63a1c16c`) |
| `0x6361042f` | 3 | `af 0d f2 63` | `0x63f20daf` | `0x63f20d92` (+0x1d, interior) | inside `add r7,sp,#0x24` at `0x6361042e` (fn `0x63610378`) |
| `0x63a16dc9` | 1 | `44 10 f2 63` | `0x63f21044` | `0x63f2101a` (+0x2a, interior) | inside `add r0,pc` at `0x63a16dc8` (fn `0x63a16d6c`) |

The first four are in strings of the five tags (`0x63f20940`/`0x63f20944` in
`seq_bigImageEncode` `0x63f2092f`, `0x63f20978` in `0x63f2095b`, `0x63f20a44` in
`seq_bigImageResizeEncode` `0x63f20a2d`); the last two fall in control-string interiors
(`seq_panoramaParallelStitch` `0x63f20d92` and `0x63f2101a`) although the control's own
sites are ordinary aligned literal-pool pairs (section 5). Every window starts inside a
decoded instruction, and its high halfword is `0x63f2`, the high half of every string VA
in this rodata block - which is exactly why an accidental match is possible - while the
target lands at `+0x11..+0x2a` in the format text (`%08x`, `%f`, `%s:%d`), never on the
string start. None is a pointer reference: a pointer word would be 4-aligned (a literal
pool entry is word-aligned) and would be reached from an `LDR` literal site, which pass P
does not see for any of these VAs. Measured with
`loop/scratch/s2a-ship/e4018/w_coincidences.py` (output
`loop/scratch/s2a-ship/e4018/w-coincidences.json`).

Note the harness lesson: the first version of `scan-final.json` reported W per string with
`words.get(start_va)`, which hides exactly these interior-byte keys; the fixed harness
aggregates every probe VA of a string (1,856 probes) and is what produced the 6 rows above.

**Conclusion per tag.** The strings are present as NUL-terminated rodata in one block
(`0x63f2081e..0x63f211b2`) interleaved with live `seq_panoramaParallelStitch` strings.
There is no consumer inside this image in any of P/A/M/T and no aligned pointer word; the
four unaligned 4-byte coincidences in these strings are instruction bytes and not
references (4.7). There is no producer to attribute them to, so all five tags stay
`UNMAPPED` with a negative note.



## 5. Control - `seq_panoramaParallelStitch` (12/12 found)

| string VA | LDR | ADD | target |
| --- | --- | --- | --- |
| `0x63f20b99` | `0x638cc7be` | `0x638cc7ca` | `0x63f20b99` |
| `0x63f20bd6` | `0x638cc7f0` | `0x638cc7fc` | `0x63f20bd6` |
| `0x63f20c20` | `0x638cc94c` | `0x638cc95a` | `0x63f20c20` |
| `0x63f20c5f` | `0x638ccaa4` | `0x638ccab2` | `0x63f20c5f` |
| `0x63f20c9f` | `0x638ccc10` | `0x638ccc1e` | `0x63f20c9f` |
| `0x63f20cde` | `0x638ccc54` | `0x638ccc62` | `0x63f20cde` |
| `0x63f20d17` | `0x638ccc72` | `0x638ccc80` | `0x63f20d17` |
| `0x63f20d50` | `0x638cccda` | `0x638ccce8` | `0x63f20d50` |
| `0x63f20d92` | `0x638ccd56` | `0x638ccd64` | `0x63f20d92` |
| `0x63f20fd8` | `0x638ccf6a` | `0x638ccf74` | `0x63f20fd8` |
| `0x63f2101a` | `0x638ccfa0` | `0x638ccfaa` | `0x63f2101a` |
| `0x63f2109b` | `0x638cd138` | `0x638cd140` | `0x63f2109b` |

Each row is the same `LDR.W`/`LDR` literal plus 16-bit `add rX,pc` pair recorded by
`avdis.py tag seq_panoramaParallelStitch` (E4013), re-derived here from raw bytes and
strict-verified. Two further live neighbours in the same block were found as an extra
control: `0x63f21062` `[panoramaSRotateLeftStitchImage][Debug] End` at
`0x638cd102`/`0x638cd106`, and `0x63f20adb` `[seq_panoramaClippingDecode] cmp_decode` at
`0x638cc258`/`0x638cc262`.

A scanner that finds 12/12 control sites - 9 of them through the 32-bit `LDR.W`
(`0xF8DF`) form and 3 through the 16-bit `LDR` (`0x48xx`) form, all with the 16-bit
`add rX,pc` - cannot be silently missing either literal encoding.

## 6. Residual risk

1. **Consumer outside this image.** The most likely explanation is that the code emitting
   these formats is not linked here (the stage context in 4.6 supports this). A consumer in
   a different image or a later stage binary cannot be excluded by any scan of this file.
2. **Offset/relative table.** A table of 4-byte words `W = target - base`, indexed with a
   base materialised in code, would not be found by the absolute-word, ADR, MOVW/MOVT or
   taint passes. Such a value-only check cannot be attributed (any small word fits some
   base), so it was deliberately not cited as evidence. The live control family uses
   absolute pc-relative literal pools, so this logging scheme is not used here.
3. **Register-indexed pointer table.** A `[base + index*4]` table of absolute string
   pointers *would* be found by pass W, which tests every byte offset for the exact VA;
   the only strict-4-aligned rule is that a literal pool entry is word-aligned, and there
   are 0 aligned hits.
4. **Self-modifying / generated code.** None observed in this Thumb image; not tested
   beyond the static census.

## 7. Files and reproduction

| File | Role |
| --- | --- |
| `loop/scratch/s2a-ship/e4018/pic_scan_final.py` | the five passes, strict verification, control and sensitivity runs |
| `loop/scratch/s2a-ship/e4018/selfcheck.py` | P-pair set vs `avdis.build_index()` (`143,909` vs `109,599`, 0 index-only) |
| `loop/scratch/s2a-ship/e4018/scan-final.json` | full per-VA output of the five passes |
| `loop/scratch/s2a-ship/e4018/selfcheck.json` | superset check and the extra probe hits |
| `loop/scratch/s2a-ship/e4018/enc_probe.py` | encoding probe used to derive the 16/32-bit masks from capstone |
| `loop/scratch/s2a-ship/e4018/taint_sens.py` | taint-pass sensitivity run (`4,176` accesses / `715` indexed strings) |
| `loop/scratch/s2a-ship/e4018/w_coincidences.py` | classifies every exact 4-byte word hit as aligned pointer word or unaligned instruction-byte coincidence, with the covering instruction |
| `loop/scratch/s2a-ship/e4018/w-coincidences.json` | the six coincidence rows of 4.7 |
| `loop/scratch/s2a-ship/e4018/frag-S2A-zero.json` | copy of the shard fragment kept outside `_tmp/` |

## 8. Effect on the map

No item is promoted. The five tags keep `UNMAPPED`; their notes are replaced with the
pinned-image negative result: no consumer inside this image in P/A/M/T and no aligned
pointer word, the four unaligned coincidences are instruction bytes, 12/12 control,
0 Ghidra xrefs, residual risk = consumer outside the image (E4018).
