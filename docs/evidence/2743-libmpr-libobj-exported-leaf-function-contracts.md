# E2743 - Complete local contracts of 583 exported leaf functions of libmpr.so and libObj.so

2026-11-29. Offline analysis of two shared objects from the packaged ILCE-6400 2.00 updater. No camera, USB or network access. This record applies the E1966 leaf-contract engine (`thumb_leaf_contract`, `thumb_leaf_replay`) unchanged to the exported functions of `libmpr.so` and `libObj.so`, through a thin ELF adapter, `tools/research/elf_leaf_specs.py`. The method and the acceptance rules are those of [E1966](1966-avcam-leaf-function-contracts-pilot.md) and [E2113](2113-avcam-leaf-function-contracts-batch-2.md). The adapter adds two rules that a relocatable shared object needs.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libmpr.so` (ELF32 LE ARM, `ET_DYN`) | 12,740,352 | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `nflasha15_unpacked/lib/libObj.so` (ELF32 LE ARM, `ET_DYN`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| Map indexes (`libmpr_indexer build`, `libobj_indexer build`) at `fa7efbe8` | 37,576 and 60,213 function rows | rebuilt for this record; the `functions` and `exports` tables and `denominators.json` are identical to the tracked ones and to an earlier independent build |

Tools: Python 3.14.5, Capstone 5.0.7, Unicorn 2.1.4, `tools/research/thumb_leaf_contract.py` and `thumb_leaf_replay.py` as merged with E1966, new `tools/research/elf_leaf_specs.py`.

## Method

**Image.** Every `PT_LOAD` segment is mapped at its link-time `p_vaddr` (load base 0). Only the file-backed bytes (`p_filesz`) can be read. A read of `.bss` or of a gap between segments is a rejection (`outside-image`). Both libraries have two segments: `PT_LOAD[0] r-x` at `0x0` (libmpr 12,581,604 bytes, libObj 19,879,616 bytes) and `PT_LOAD[1] rw-` (libmpr at `0x00c07ae4`, libObj at `0x012fd6c0`).

**Entries.** The entries are the exported `STT_FUNC` symbols of `.dynsym`. They are read with the maps' own parser (`libmpr_image.parse_dynsym`) and deduplicated by name exactly as the maps' indexers do it. Every exported function has bit 0 of `st_value` set (Thumb): 3,020 of 3,020 in libmpr.so and 1,853 of 1,853 in libObj.so. The entry is `st_value & ~1`, and `st_size` bounds the recursive-descent decode. The export itself is the entry witness, so no call site is needed. Symbols that share an address (C1/C2 and D1/D2 pairs) form one entry. libmpr.so has 2,997 distinct exported addresses and libObj.so has 1,851.

**Engine, unchanged from E1966.** Decoding is recursive descent from the entry only. Every path is executed symbolically. A body is accepted only when all of these hold:

- it has no call, no indirect branch other than the return, no `SVC` and no system or coprocessor instruction;
- it stays within the bounded budgets (160 instructions, 320 steps, 32 paths, 96 events, 160 expression nodes);
- it returns to the entry LR with SP and r4-r11 preserved;
- it reads no entry flags and depends only on r0-r3, stack arguments and memory.

The original bytes are then replayed under Unicorn on path witnesses, comparison boundaries, pointer-alias cases and 64 random cases. Each replay compares r0-r12, SP, LR, NZCV, the return target and state, every memory access in order and the final content of every mapped page. One mismatch rejects the function, and so does one path without a replayed input or one decoded instruction that never ran. Literal words read PC-relative from the image are part of the contract, as in E1966. The seed of each function is its entry address, so the cases are deterministic.

**Added for a relocatable shared object.** The contract is stated at load base 0, so the adapter adds two rules:

- `load-base-dependent`: the body reads PC as a value (`adr`, or `pc` as a register operand), other than through a PC-relative literal load. Such a value is different at every load base.
- `relocated-code` / `relocated-literal`: a dynamic relocation writes into a decoded instruction or into a literal word. The relocations are read through `PT_DYNAMIC`, from the `DT_REL`, `DT_RELA` and `DT_JMPREL` tables. Both libraries carry `DT_TEXTREL`. libmpr.so has 167,961 `DT_REL` entries, and 163,331 of them write into the `r-x` segment. libObj.so has 97,195 entries, 4,401 of which write into the `r-x` segment. A literal word must also lie in a non-writable segment.

**Admission after the proof (same as `avcam_leaf_specs select --max-contract 480`).** The contract line is at most 480 characters and contains no raw carry or overflow term. Every export item at the address must be `LOCATED` in the map's shards, because an item in any other state is never changed. A proven body that shares a halfword with another proven body would also be left out; no such overlap occurred.

**Grading.** Each proven export item moves `LOCATED -> SPEC_READY` with evidence `["E2743"]`. The function rows are also moved, under these checks:

- The indexers make one function row per `.ARM.exidx` or exported address, named after the first export at that address.
- For every proven address, the rebuilt index has a row at the same address, in the same shard, under the same first symbol name. `apply` refuses to move anything otherwise.
- In both maps the named rows of each shard are exactly that shard's `located + decompiled` total. The unnamed residue rows are the `unmapped` ones.
- A proven address therefore moves one row of its shard's totals from `located` to `spec_ready`. This holds when the shard has no decompiled row, or when its decompiled count equals the number of addresses whose export items are not all `LOCATED`. That condition holds for every shard touched here: M1B 1 = 1, M2B 1 = 1, O2D 1 = 1. M2D (11 decompiled rows, 9 addresses) would not qualify, but no M2D export was proven.
- No row moves from `unmapped`, because no export row is unmapped.

## Results

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| exported FUNC symbols | 3,020 | 1,853 |
| distinct exported addresses examined | 2,997 | 1,851 |
| rejected: call | 2,407 | 1,182 |
| rejected: target outside the symbol's body (tail branch or shared tail) | 173 | 256 |
| rejected: system or coprocessor instruction | 0 | 47 |
| rejected: indirect branch | 45 | 3 |
| rejected: relocated literal word | 74 | 1 |
| rejected: load-base-dependent PC value | 0 | 21 |
| rejected: stack address escapes | 9 | 1 |
| rejected: step / event / path budget, body too large | 9 / 1 / 1 / 5 | 2 / 2 / 0 / 1 |
| rejected: no symbol size (`_init`) | 0 | 1 |
| rejected: path not witnessed by any replayed input | 0 | 1 |
| proven but contract longer than 480 characters (left out) | 16 | 6 |
| proven but an export item is not `LOCATED` (left out) | 1 (`0x0087f5d8`, DECOMPILED by E0795) | 0 |
| **proven and recorded (addresses)** | **256** | **327** |
| export items moved `LOCATED -> SPEC_READY` | 260 | 327 |
| function rows moved `located -> spec_ready` | 256 | 327 |
| paths, all replayed | 320 | 374 |
| Unicorn inputs (path / boundary / alias / random) | 320 / 660 / 37 / 16,384 | 374 / 329 / 93 / 20,928 |
| memory accesses compared | 90,327 | 126,430 |
| rows with literal words (none relocated) | 61 | 3 |
| map overall maturity (dashboard) | 13.74 % -> 15.19 % | 13.28 % -> 16.05 % |

No proven row was left out for a raw carry term, and none for a body overlap.

Per shard, libmpr.so: M1A 9, M1B 24, M1C 10, M2A 128, M2B 4, M2C 5, M2E 24, M2F 23, M9R 29 addresses. M9R holds 33 export items, because four addresses carry a C1/C2 or D1/D2 pair. libObj.so: O1B 114, O1C 106, O2A 4, O2C 2, O2D 5, O2F 3, O9R 93.

Shapes, libmpr.so: constant 180, no-op 24, setter 21, update 8, arithmetic+branch 7, getter 6, getter+branch 4, setter+branch 3, update+branch 2, arithmetic 1. libObj.so: setter 85, getter 65, constant 59, no-op 40, update 37, update+branch 12, getter+branch 9, arithmetic 7, arithmetic+branch 6, setter+branch 6, setter+loop 1. In libmpr.so, 16 rows have more than one path (at most 8); in libObj.so, 33 do (at most 6).

Ledgers: `docs/libmpr-map/leaf-functions.jsonl` and `docs/libobj-map/leaf-functions.jsonl` use the fields of the av-cam ledger. In them, `index_size` is the symbol size, `region` the load segment, `origins` is `["dynsym-export"]`, and `entry_witness` names `st_value` and the symbols. They hold addresses, sizes, contracts and digests, but no firmware bytes.

## Worked examples

| Library | Entry | Symbol (shard) | Contract | Receipt |
| --- | --- | --- | --- | --- |
| libmpr | `0x001cf8dc` | `CS_AviMprIf::IsMprErr(unsigned long)` (M9R) | `in r0; if (r0 & 0xff00) == 0x2000 { ret r0=1 } else { if (r0 & 0xff00) != 0x2100 { ret r0=0 } else { ret r0=1 } }; stack 8; return by pop pc` | `1e35d70a...` (3 paths; 5 boundary, 3 path, 64 random) |
| libmpr | `0x005311e4` | `FeaCore::SetRecSimultRecInternalStopMode(...)` (M1B) | `in r0,r1; if (u32[r0+0x2bc]-3) >u 1 { ret r0=0xa (clobbers r3) } else { if r1 == 0 { ret r0=5 (clobbers r3) } else { u32[r0+0x1aa8]=u32[r1]; ret r0=0 (clobbers r3) } }; stack 8; return by pop pc` | `b60076f6...` (3 paths; 5 alias, 13 boundary) |
| libmpr | `0x00391940` | `FinFormat::ExecIPicRecModeIn(...)` (M9R) | `in none; ret r0=0x1f00000f; stack 8; return by pop pc` (the constant is an unrelocated literal word) | `0313ab4f...` |
| libmpr | `0x002e7e88` | `CS_Common::TransTLTM_CSDefToMpr(...)` (M9R) | `in r0,r1; u16[r1]=u16[r0]; u16[r1+2]=u16[r0+2]; u8[r1+4]=u8[r0+4]; ... u8[r1+8]=u8[r0+8]; ret r0=r0 (clobbers r3); stack 8; return by pop pc` | `1a19ef91...` (4 alias cases) |
| libObj | `0x003cf880` | `InputService::changeTactStatus(int)` (O1B) | `in r0; if r0 == 1 { ret r0=2 } else { if r0 >s 1 { if r0 == 0x7ffffffe { ret r0=6 ... } else { if r0 == 0x7fffffff { ret r0=5 ... } else { ret r0=0 ... } } } else { if r0 == 0 { ret r0=1 } else { ret r0=0 } } }; stack 8; return by pop pc` | `65f1211a...` (6 paths; 54 boundary) |
| libObj | `0x003f8d46` | `GEN_Button::setHighlightPosNotifyEnable(bool)` (O1C) | `in r0,r1; u8[r0+0x37c]=r1 & 0xff; ret r0=r0; stack 8; return by pop pc` | `0ada7da1...` |
| libObj | `0x003f980a` | `GEN_Button::calcWorldPosForTap()` (O1C) | `in r0,r1; t1=u32[r1+0x3a0]; u32[r0]=u32[r1+0x39c]; u32[r0+4]=t1; ret r0=r0, r1=t1 (clobbers r3); stack 8; return by pop pc` | `88162c5c...` (2 alias cases) |
| libObj | `0x003ec5c4` | `ViewBase::clearLayouts(unsigned int*)` (O1B) | `in r1; u32[r1]=0x35cc4d2e; ... u32[r1+0x14]=0x35cc4d2e; ret r0=r0 (clobbers r2,r3); stack 8; return by pop pc` (unrelocated literal word) | `4d6160a2...` |

Rejection examples:

- `FlashLib::DbgSetSectorStatus` at `0x0034b334` in libmpr.so reads the literal word at `0x0034b348`. A `DT_REL` entry writes that word, so the function is `relocated-literal`.
- `getModelConfig` at `0x0038e63c` in libObj.so computes `add r0, pc` at `0x0038e640`, so the function is `load-base-dependent`.
- `UtilList::RemoveCellFromList` at `0x00d685ae` in libObj.so has a path, returning at `0x00d685d8`, for which the designer found no replayable input (`path-not-witnessed`).

The symbol names in the table above are demangled for reading. The ledgers keep the mangled names.

## Reproduce

```
PY=python   # Python 3.14.5 with capstone 5.0.7, unicorn 2.1.4
LIB=<extracted updater>/0700_part_image/dev/nflasha15_unpacked/lib
OUT=<scratch dir outside the worktree>
$PY -m tools.research.libmpr_indexer build "$LIB/libmpr.so" --out "$OUT/idx-libmpr"
$PY -m tools.research.libobj_indexer build "$LIB/libObj.so" --out "$OUT/idx-libobj"
# from the parent commit fa7efbe8 (shards before this record):
$PY -m tools.research.elf_leaf_specs scan libmpr "$LIB/libmpr.so" --out "$OUT/run1" --jobs 8
$PY -m tools.research.elf_leaf_specs scan libobj "$LIB/libObj.so" --out "$OUT/run1" --jobs 8
$PY -m tools.research.elf_leaf_specs ledger libmpr "$OUT/run1/libmpr_leaf_scan.json"
$PY -m tools.research.elf_leaf_specs ledger libobj "$OUT/run1/libobj_leaf_scan.json"
$PY -m tools.research.elf_leaf_specs apply libmpr --db "$OUT/idx-libmpr/libmpr_map.sqlite"
$PY -m tools.research.elf_leaf_specs apply libobj --db "$OUT/idx-libobj/libobj_map.sqlite"
# at this commit:
$PY -m tools.research.elf_leaf_specs verify libmpr "$LIB/libmpr.so" --db "$OUT/idx-libmpr/libmpr_map.sqlite"
$PY -m tools.research.elf_leaf_specs verify libobj "$LIB/libObj.so" --db "$OUT/idx-libobj/libobj_map.sqlite"
```

`verify` printed `verified 256 ledger rows: {'M1A': 9, 'M1B': 24, 'M1C': 10, 'M2A': 128, 'M2B': 4, 'M2C': 5, 'M2E': 24, 'M2F': 23, 'M9R': 29}` and `verified 327 ledger rows: {'O1B': 114, 'O1C': 106, 'O2A': 4, 'O2C': 2, 'O2D': 5, 'O2F': 3, 'O9R': 93}`. It re-derives and replays every ledger row from the image and requires the fresh record to equal the tracked one field for field. It also checks that every symbol of the row is `SPEC_READY` in the row's shard and that the index has the matching function row. A second `apply` changes nothing.

Receipts, identical across two runs. Two complete scans (`run1`, `run2`) produced byte-identical scan files:

| | libmpr.so | libObj.so |
| --- | --- | --- |
| scan file SHA-256 (run1 = run2) | `ebc76620dd3c3ab7ab7d3dd741030c3ec567186e1291a71ed995ac0c3471b043` | `09a1a3b94ec8526dba402dcbb1593ff97a96326eaa9155238d4f9febb712ce54` |
| SHA-256 of the `va receipt_sha256` list of proven rows | `3486a2f2926e502ba1d38bf5db7400c0c21350e76b8d6f99176fa531d4f9fd15` | `36668a9347b0462ccd903610feefe1dcf8d72a3a4fb741cff4a8864b8cc70aae` |
| ledger SHA-256 | `f8953746924cfac1ed4d3c37a128c68377675a6302a9b1ac80b7368cc7192f8c` | `05971555c1469e658d4383082029cd9368441436483a2efff956f18f9c52d45f` |

## Not established

- **Load base.** A contract describes the instructions between the entry and the return at load base 0, under the E1966 assumptions. A function is admitted only when no instruction and no literal word it reads is a relocation target, and it reads PC only through literal loads, so the stated behaviour does not depend on the load base. That conclusion rests on the dynamic tables named above being complete. A loader that patches code by any other means is not covered.
- **Unrelocated literal words.** A constant such as `0x35cc4d2e` or `0x1f00000f` is the value of an unrelocated literal word. What it means (error code, colour, handle) is not established.
- **Meaning.** Nothing is said about callers, about the meaning of a touched offset (for example `+0x37c` in `GEN_Button`), about C++ object layout beyond the accessed offsets, or about which `this` or hidden return pointer register a C++ method receives. The symbol names are the exporter's names and are not verified behaviour.
- **Coverage.** The 4,265 export addresses not recorded (2,741 + 1,524) are not graded by this record. That includes 22 proven rows left out for contract length and one left out because its item is DECOMPILED. The 34,579 + 58,362 unnamed residue function rows (`.ARM.exidx` only) were not examined.
- **Function-row split.** The located/decompiled split of the function totals is kept as counts only. Moving rows in M1B, M2B and O2D relies on the decompiled count of each of those shards equalling the number of addresses with a non-`LOCATED` export item, as described under Method. Which row a decompiled count stands for is not recorded in the maps.
- **Replay inputs.** Random and boundary inputs exercise each path; they do not prove that no other input exists for which the bytes and the contract differ. The completeness comes from the symbolic derivation, and the replay is the check on it, exactly as in E1966.
