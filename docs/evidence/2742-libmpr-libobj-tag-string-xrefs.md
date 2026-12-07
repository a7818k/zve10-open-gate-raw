# E2742 - libmpr.so and libObj.so [TAG] string cross-references

Date: 2026-11-29. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, no USB, no network, no execution of firmware code. This record raises `[TAG]` items of the two new map projects ([docs/libmpr-map/](../libmpr-map/README.md), [docs/libobj-map/](../libobj-map/README.md)) from `UNMAPPED` to `LOCATED` only, using a new reusable tool, `tools/research/elf_tag_xrefs.py`.

## Inputs and tools

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libmpr.so` (updater 2.00, `0700_part_image`) | 12,740,352 | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `nflasha15_unpacked/lib/libObj.so` (same tree) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |

Both hashes equal `image_sha256` in the maps' `denominators.json`; the tool refuses to run otherwise. Tool `tools/research/elf_tag_xrefs.py` (SHA-256 `3819c9d3fc8613b0ec56328f99c05b2f24fe3cb8562c1fe397c2319823967edf`) reuses the map indexer's string scanner and tag regex from `tools/research/libmpr_image.py` (SHA-256 `bacc1dc9dd1a39ee479321fa4ca51ff32447ca32a77c113deef624dd2313c63b`; `libobj_indexer.py` imports the same module). Python 3.14.5, capstone 5.0.7. No pyelftools: ELF headers, sections, `PT_LOAD` segments, `.dynsym`, `.rel.dyn` and `.ARM.exidx` are parsed with `struct`.

## Grading rule

A tag becomes `LOCATED` when at least one of its strings has a verified code reference inside a function; otherwise it stays `UNMAPPED`. No item is raised above `LOCATED`, and no item that was not `UNMAPPED` is changed (the 14 libmpr and 15 libObj tags that were already `LOCATED` keep their state and their empty evidence lists). A verified code reference is one of the instruction patterns below, decoded by capstone along the control flow from a function start, with the register check passed.

## Results

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| `[TAG]` items examined | 998 | 1,548 |
| `LOCATED` before (not changed) | 14 | 15 |
| `UNMAPPED` before | 984 | 1,533 |
| newly `LOCATED` (state `LOCATED`, evidence `["E2742"]`) | **876** | **1,505** |
| still `UNMAPPED`: no string found | 0 | 0 |
| still `UNMAPPED`: string without code reference | 0 | 0 |
| still `UNMAPPED`: only data reference (`R_ARM_RELATIVE` pointer words) | 102 | 6 |
| still `UNMAPPED`: code candidate found but not verified (site not reached by flow decoding) | 6 | 22 |
| `[TAG]` metric (15 % weight) | 0.35 % -> 22.29 % | 0.24 % -> 24.55 % |
| overall maturity (dashboard) | 13.74 % -> 17.04 % | 13.28 % -> 16.93 % |

Tags left unverified, by name. libmpr: `AppFormat`, `AppFormatSub`, `CMD_FACE_SET`, `CMD_NEXT_PHOTO_MOVIE`, `cache`, `mbpMemMgr`. libObj: `0-3`, `0-A`, `1-8`, `CropType`, `DimensionType`, `DualRecSize`, `ENG`, `FileFormat`, `GPS`, `JpgQuqlity`, `MovieAspect`, `NUM`, `PanoramaDirection`, `PanoramaSize`, `PbCapSize`, `Rotate`, `RotateImageSize`, `RotateSize`, `SetDisableTargetMedia`, `StillAspect`, `StillSize`, `direction`. libObj data-only: `ParamId`, `handle`, `itemNo`, `pbSpeed`, `rootHandle`, `value`. The 102 libmpr data-only tags are listed in the ledger (`reason` `data_reference_only`).

Pattern statistics (ledger header lines):

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| raw candidates | 8,534 (all `thumb_ldr_literal_reloc`) | 136,824 (136,224 `thumb_ldr_add_pc`, 600 `thumb_ldr_literal_reloc`) |
| verified sites by kind | 8,411 `thumb_ldr_literal_reloc` | 33,764 `thumb_ldr_add_pc`, 591 `thumb_ldr_literal_reloc` |
| rejected: register has another reaching definition | 0 | 98,950 |
| rejected: not reached by flow decoding | 123 | 3,519 |
| verified function start source | exidx 7,141, export 416, `BL` target 672, code pointer 182 | exidx 32,836, export 141, `BL` target 1,046, code pointer 332 |
| covering export vs exidx start | equal 388, export after exidx start 28, no export 7,995 | equal 122, after 19, no export 34,214 |
| data words pointing into tag strings | 331 relocated in data, 7,846 relocated literal words in `.text`, 1 unrelocated | 26 relocated in data, 586 relocated literal words in `.text`, 33 unrelocated |
| newly `LOCATED` tags: distinct sites / functions / exported symbols | 3,625 / 1,575 / 118 | 11,809 / 3,822 / 44 |

No verified site uses ADR/ADDW/SUBW, MOVW/MOVT or any ARM (A32) pattern. The counts above are per (site, kind) for the verification rows and per tag string for the per-tag rows. No `ADD` site is verified with two different loads in either library.

## Observations that change the task brief

- **The code is Thumb-2, not ARM.** All 3,020 libmpr and 1,853 libObj exported `FUNC` symbols have odd `st_value` (Thumb bit set). The shards show even addresses because `libmpr_image` stores `value & ~1`. The `.ARM.exidx` PREL31 starts are even (36,842 libmpr, 59,614 libObj entries); they carry no instruction-set bit. Neither file has a `.symtab`, so there are no `$a`/`$t`/`$d` mapping symbols. The tool therefore decodes Thumb by default and uses ARM only for ARM-pattern candidates in regions that no Thumb export starts.
- **libmpr.so is not position-independent code.** Its `.dynamic` has `DT_TEXTREL`, and 131,554 of its 166,652 `R_ARM_RELATIVE` entries patch words inside `.text`. String addresses are absolute words in literal pools, loaded by `LDR Rt,[PC,#imm]` and relocated by the loader; no `LDR`+`ADD Rd,PC` pair forms a tag string. libObj.so is mostly PIC (`LDR`+`ADD Rt,PC`), but also has `DT_TEXTREL` with 2,489 `R_ARM_RELATIVE` words in `.text`.
- **`.ARM.exidx` starts are not every function start.** GNU ld merges adjacent entries that have identical unwind data, so one exidx region can hold several functions. 735 libmpr and 599 libObj exports have no exidx entry of their own. Functions entered only by call or pointer inside a merged region are not reached by flow from the region start (the secondary starts below handle most of them).

## Method

1. **Tag strings (the indexer's rule).** `libmpr_image.scan_rodata_strings` (NUL-terminated runs of at least 4 printable ASCII bytes in `.rodata`) and `libmpr_image._TAG_RE` = `\[([A-Za-z0-9_.-]{2,24})\]`. The per-tag occurrence counts equal the shards' `occurrences` for every tag in both libraries (fail-closed check). A referenced address resolves to a tag when the C string starting there still carries the tag: either an address inside an indexer string whose suffix still matches, or an address between the previous NUL and the indexer string start. The second case covers C strings that begin with bytes outside `[ -~]` (for example a tab), which the indexer skips. It adds 5 libmpr and 463 libObj raw candidates and does not change which tags are `LOCATED` in this run.
2. **Raw candidates (`.text`).** Thumb: 16-bit `LDR Rt,[PC,#imm8*4]` and 32-bit `LDR.W Rt,[PC,#+/-imm12]` at every halfword, literal at `Align(addr+4,4)+imm`. Paired with every 16-bit `ADD Rt,PC` of the same register in the same function region, the value is `literal word + ADD address + 4` (`thumb_ldr_add_pc`). A literal word carrying an `R_ARM_RELATIVE` (or `R_ARM_ABS32`) entry in `.rel.dyn` whose value (implicit addend, load base 0) is in a tag string gives `thumb_ldr_literal_reloc`. Also `MOVW`+`MOVT` (same register, at most 64 bytes apart) with `ADD Rt,PC` or as an absolute value, and `ADR`/`ADDW`/`SUBW Rd,PC,#imm`. ARM at every word: `LDR Rt,[PC,#+/-imm12]` (PC = address + 8) with `ADD Rd,PC,Rt` / `ADD Rd,Rt,PC`, relocated literal words, `MOVW`/`MOVT`, and `ADD/SUB Rd,PC,#imm`.
3. **Function regions and starts.** Region boundaries are the union of exidx starts and exported symbol starts (`value & ~1`) inside `.text`: 37,576 for libmpr, which equals the map's `function_count`, and 60,212 for libObj (the map's 60,213 also counts one export outside `.text`). A pair must lie inside one region. The site is decoded from the region start (`function_source` `export` when an export starts there, which also fixes Thumb, otherwise `exidx`). If the site is not reached from there, the tool tries up to 8 secondary starts between the region start and the site, nearest first: odd relocated words that point into `.text` (`code_pointer`), and targets of raw Thumb `BL`/`BLX` encodings (`bl_target`). A secondary start counts only if flow decoding from it reaches the site and the pattern verifies.
4. **Flow-following verification.** Recursive-descent capstone decoding within the region keeps IT-block state across each linear run, follows `B`/`B<c>`/`CBZ`/`CBNZ` targets inside the region, continues after `BL`/`BLX`, stops at unconditional PC writes (`POP {..pc}`, `BX`, `LDR PC`), and resolves `TBB`/`TBH` tables whose size comes from a preceding `CMP Rn,#imm` on the index register. capstone's operands must agree with the raw match: the same register, base PC, the same literal address and the same computed target. For pair kinds, a reaching-definitions pass over the decoded control-flow graph must show that the only definition of the register reaching the `ADD` (for `MOVW`/`MOVT`, reaching the `MOVT` and then the `ADD`) is the pattern's own instruction. The function entry, every other write, a conditional write inside an IT block, and the AAPCS call clobbers (`r0-r3`, `r12`, `lr` at every `BL`/`BLX`) count as other definitions. A relocated literal load needs only the `LDR` decoded in flow.
5. **Symbols.** For each site the ledger gives the decode start (`function`), its source, the greatest exidx start at or below the site when it differs from `function` (`exidx_start`), and the exported symbol whose `[start, start+st_size)` covers the site (`symbol`).
6. **Data references.** All `.rel.dyn` `R_ARM_RELATIVE`/`R_ARM_ABS32` words whose stored value resolves into a tag string (inside `.text` these are literal-pool words), plus unrelocated aligned words equal to such an address in `.rodata`, `.data.rel.ro`, `.got`, `.data`, `.init_array`, `.fini_array`. Data references never make a tag `LOCATED`.

Reason assigned to a tag without a verified code reference, in this order: `code_reference_unverified` (a candidate failed only because the flow decoding did not reach it, or for a mode conflict or a missing region), `data_reference_only` (relocated pointer words), `absolute_word_only`, `string_without_reference`, `no_string`. Candidates rejected for `register_redefined` or `decode_mismatch` are not references and do not count as unverified.

## Worked examples

All addresses are virtual addresses; in both files the text segment has vaddr equal to file offset. Each can be re-decoded with capstone (Thumb mode), for example `python -I -c "import capstone as c,sys;d=open(sys.argv[1],'rb').read();a=int(sys.argv[2],16);[print(hex(i.address),i.mnemonic,i.op_str) for i in c.Cs(c.CS_ARCH_ARM,c.CS_MODE_THUMB).disasm(d[a:a+12],a)]" libObj.so 0x843262`.

1. libObj `[FMWK]`, export `Application_System_Init` (`st_value` 0x0084320d, Thumb; the same address as claim C38 of the l3-userspace map). `0x00843262 ldr r3, [pc, #0x34]` (literal at 0x00843298), then `movs r0,#4`, `movs r1,#8`, `movs r2,#0`, then `0x0084326a add r3, pc`. Literal word + 0x0084326e = 0x010027e4, the start of an indexer string that carries `[FMWK]`. Decoded from 0x0084320c (`function_source` `export`); the only reaching definition of r3 at 0x0084326a is 0x00843262.
2. libObj `[FMWK]`, export `_ZN12EventManager4pushEP5Eventb`. `0x008425fc ldr r3, [pc, #0x48]` (literal 0x00842648), `movs r0,#1`, `movs r1,#8`, `mov r2,r5`, `0x00842604 add r3, pc`. Literal word + 0x00842608 = 0x01002772, the other `[FMWK]` string. Function 0x00842598 (`export`).
3. libmpr `[0-7]`, export `_ZN9MprIfMcmd16SetStillFileTypeElPPc`. `0x00883b6a ldr r1, [pc, #0x60]` loads the literal at 0x00883bcc. `.rel.dyn` has `R_ARM_RELATIVE` at 0x00883bcc with implicit addend 0x00b32c8f, the start of the only `[0-7]` string. Function 0x00883b28 (`export`).
4. libmpr `[AVCHD]`, export `_ZN7AviMMgr14FirstMountExecEPKcPN3MPR11ContentTypeEmPNS2_14FirstMountInfoE`. `0x0073ac92 ldr r0, [pc, #0x228]` loads the literal at 0x0073aebc (`R_ARM_RELATIVE`, addend 0x00a5f349 = the shard's `sample_vaddr` of `AVCHD`). Function 0x0073ac10 (`export`). The same string is also loaded at 0x0073bd90 and 0x0073dcac in two other `AviMMgr` exports.
5. Not verified: libObj `[SetDisableTargetMedia]`. `0x00980030 ldr r1, [pc, #0x70]` and `0x0098003c add r1, pc` give exactly the string start 0x01064050. They follow `push {r4, r5, r7, lr}` at 0x0098002c, which comes after the literal pool that ends exidx-region function 0x0097ffa4's flow (`pop {r4, r5, r7, pc}` at 0x0098001e). No exidx entry, export, relocated word, raw `BL`/`BLX` target, aligned word in the file, or same-region `LDR`/`LDR.W`+`ADD PC` pair gives 0x0098002c or 0x0098002d. The tool therefore does not reach it, and the tag stays `UNMAPPED`.

## Reproduce

From the checkout root, with the extracted updater tree at `firmware/extracted_Update_ILCE6400V200` (any path works; only the bytes are checked):

```sh
LIB=firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib
python -m tools.research.elf_tag_xrefs --image $LIB/libmpr.so --map-dir docs/libmpr-map \
  --ledger docs/libmpr-map/tag-xrefs.jsonl --update-shards --evidence E2742
python -m tools.research.elf_tag_xrefs --image $LIB/libObj.so --map-dir docs/libobj-map \
  --ledger docs/libobj-map/tag-xrefs.jsonl --update-shards --evidence E2742
python -m tools.research.libmpr_dashboard --out docs/libmpr-map
python -m tools.research.libobj_dashboard --out docs/libobj-map
python -m tools.research.render_libmpr_status --write
python -m tools.research.render_libobj_status --write
```

`--evidence E2742` makes the tool treat an item that is `LOCATED` with exactly `["E2742"]` as its pre-run `UNMAPPED` state, so the same command on the committed shards rewrites identical ledgers and changes no shard item (`shard items raised to LOCATED: 0`). Runtime on the host used: 15 s (libmpr) and 86 s (libObj).

## Receipts

- Three runs per library on this checkout: before the shard update into scratch, the updating run into `docs/`, and after the update into scratch again. All three give the same ledger. `docs/libmpr-map/tag-xrefs.jsonl` is 850,306 bytes with SHA-256 `edf7dbe837fecc68edee1f540a416093dd241831723c1f283721edc0c9b894d5`. `docs/libobj-map/tag-xrefs.jsonl` is 1,976,207 bytes with SHA-256 `ccebfd889f739a04ad2f45d6bac0db4f5eb5463453a5317010a6213a9618ff2a`.
- A fourth run per library with the final committed tool (after removing unused names only) into scratch gives the same two hashes.
- Shard diff check (old shards from `HEAD` against the new ones): every changed item went from `UNMAPPED`/`[]` to `LOCATED`/`["E2742"]` with all other fields equal. 876 changed items in libmpr, 1,505 in libObj, and no other field of any shard changed.
- `python -m tools.research.libmpr_dashboard --check --out docs/libmpr-map` -> `libmpr shards ok: {'abi': 12, 'exports': 3020, 'tags': 998, 'functions': 37576, 'imports': 586}, overall 17.04 %`; `python -m tools.research.libobj_dashboard --check --out docs/libobj-map` -> `libobj shards ok: {'abi': 10, 'exports': 1853, 'tags': 1548, 'functions': 60213, 'imports': 1919}, overall 16.93 %`.
- `docs/images/libmpr-status.svg` and `docs/images/libobj-status.svg` were re-rendered and are committed. Unlike `avcam-status.svg` after #192, they are tracked, and `test_tracked_map_validates_and_matches_svg` in `tests/test_libmpr_phase0.py` / `tests/test_libobj_phase0.py` requires them to match the shards. `libmpr_progress.{json,md}` and `libobj_progress.{json,md}` were regenerated by the dashboards.
- `python -m tools.research.ci_check --summary`: 6/6 checks pass. Full offline suite `python -m unittest discover -s tests -q`: 3,279 tests, 387 skipped, 1 error, and that error is `test_camera_gui_window`, which fails to import because this host Python has no `_tkinter` (unrelated to this change). `tests.test_libmpr_phase0`, `tests.test_libobj_phase0`, `tests.test_knowledge_map` and the research-status tests pass.
- Unit tests `tests/test_elf_tag_xrefs.py` (8 tests) use a hand-assembled ELF32 fixture with no firmware bytes. It covers a Thumb PIC pair with an export, a relocated literal into a tab-prefixed C string, ADR, MOVW/MOVT+ADD, an ARM LDR+ADD pair, a rewritten register, a conditional rewrite inside an IT block, unreached code after a return, data-only and unreferenced strings, an already-`LOCATED` item left unchanged, deterministic output, re-run idempotence and fail-closed hash/occurrence checks.

## Ledger format

`tag-xrefs.jsonl`: one header line (`record` `header`: schema `elf-tag-xrefs-v1`, image name, SHA-256 and size, the rule, the tag regex, `code_ref_columns`, function-start counts, and candidate/verified/rejected/data counts), then one line per tag sorted by name. Each tag line has `tag`, `domain`, `prior_state`, `state`, `reason`, `occurrences`, `strings` (addresses only), `code_ref_count`, `data_refs` (address, kind, target), `text_literal_words` and `rejected_counts`. Tags whose prior state is `UNMAPPED` also have `code_refs`, rows in the order `site, kind, load, movt, target, function, function_source, exidx_start, symbol` (`exidx_start` is null when it equals `function`). Tags without a verified reference also have `unverified_sites`. Tags already above `UNMAPPED` keep only the count, because this record does not change them. The ledger contains tag names and addresses only: no string text and no firmware bytes.

## Not established

- **What the strings mean or do.** A `LOCATED` tag means that an address inside a string carrying it is materialized by code in a decoded function. It does not establish that the string is printed, which subsystem the tag names, or that the function belongs to that subsystem. Of the distinct verified references of the newly `LOCATED` tags, 85 libmpr and 45 libObj point inside a string and 5 libmpr and 2 libObj point into the non-printable prefix; the rest (3,535 and 11,762) point at the string start. Any of these addresses could also serve as a base for neighbouring data.
- **Function boundaries.** `function` is the decode start used: an exidx or export boundary, or a secondary start (`BL` target from a raw scan, or relocated Thumb pointer). It is not a full function-boundary recovery, and a site reached by flow from a region start may belong to a later function that the flow enters by fall-through or a branch. No function is graded by this record.
- **Unreached code.** 123 libmpr and 3,519 libObj candidates were not reached by flow decoding. For the tags that stay `UNMAPPED` these are 110 distinct libObj and 10 libmpr (site, load) pairs in `unverified_sites`. Some are probably real (example 5). Many libObj ones are coincidental pairings into long strings (the same tags show hundreds of `register_redefined` rejections). Code reached only through exception landing pads, unresolved jump tables, indirect calls from other libraries, or pointers formed by other code was not explored.
- **Patterns not searched.** GOT-relative (`GOTOFF`) addressing, section-anchor base+offset addressing, `LDRD`/`LDM` from literal pools, `R_ARM_GLOB_DAT`/`JUMP_SLOT` paths, strings outside `.rodata`, and code outside `.text` (`.init`, `.fini`, `.plt`).
- **Data-only tags.** For the 108 data-only tags, the code that reads the relocated pointer tables was not followed.
- **Build identity.** These are the updater 2.00 builds. The captured camera `libmpr.so` (`bb31351c...`, E0795) and any captured `libObj.so` differ, and addresses do not transfer without a cross-build translation.
- **ARM-mode code.** No verified site is ARM, and no claim is made that the libraries contain no ARM code.

## Files

`tools/research/elf_tag_xrefs.py`, `tests/test_elf_tag_xrefs.py`, `docs/libmpr-map/tag-xrefs.jsonl`, `docs/libobj-map/tag-xrefs.jsonl`, shards under `docs/libmpr-map/shards/` and `docs/libobj-map/shards/`, the regenerated progress files and status SVGs, `docs/evidence/README.md`, and `docs/map/sources/l3-userspace.toml` (claim C1242) with the generated map pages.
