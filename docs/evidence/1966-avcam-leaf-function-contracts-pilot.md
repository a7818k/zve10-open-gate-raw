# E1966 - Complete local contracts of 200 av-cam leaf functions (pilot)

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 `av-cam.bin`. No camera, USB or network access. This record is a pilot: it adds a tool that derives the complete local contract of a small Thumb-2 leaf function and replays it against the original bytes, and it records 200 functions with that tool so the maintainers can decide whether the format is wanted at scale. Nothing beyond the 200 is recorded.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha3/av-cam.bin` (flat ORIL, VA `0x635c6000`) | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| Phase 0 SQLite index (`avcam_indexer build`, E0759) | 58,144 function rows | image hash checked through its `meta` table |
| Repository text used as the "already cited" set | commit `6cb5338c` | 2,414 text files |

Tools: Python 3.14.5, Capstone 5.0.7, Unicorn 2.1.4. Map-first: `knowledge_map query leaf` returns C209 (E1911, thirteen pure-leaf command handlers); the per-address function ledger is the one of E0779. Neither covers the functions below.

## 1. Result

- `tools/research/thumb_leaf_contract.py` decodes a function by recursive descent from its entry and derives every path symbolically. `tools/research/thumb_leaf_replay.py` replays the derived contract against the function's own bytes in Unicorn. `tools/research/avcam_leaf_specs.py` applies both to the Phase 0 function table.
- All 58,144 index rows were examined. 2,381 are leaf bodies under the rules of section 3. 1,711 of them have a contract that survived replay. 600 of those also satisfy the two admission rules (called by a confirmed `BL`, not cited anywhere in the repository).
- 200 of the 600 are recorded in `docs/avcam-map/leaf-functions.jsonl` with state `SPEC_READY`: 199 in shard 9R and one in shard 1C. Their 361 paths were replayed on 14,717 inputs, with 168,532 memory accesses and every register compared, and no difference.
- The functions metric moves from 0.7024 % to 1.0464 % and the overall dashboard figure from 39.2355 % to 39.3387 % (+0.1032 points, exactly `0.30 * 200 / 58,144`).
- The method is narrow. Section 9 puts its reach at about 600 functions under the present admission rules, which is about 0.31 points of the overall figure including this pilot.

## 2. How a function state is recorded, and what this record adds

The dashboard reads function states only as per-shard totals (`functions.unmapped`, `located`, `decompiled`, `spec_ready` in `docs/avcam-map/shards/S*.json`); `avcam_dashboard --check` verifies that the totals sum to 58,144. The address of each graded function lives in the evidence record that graded it, and, for the 392 setting handlers and checkers of E0779, in the ledger `docs/avcam-map/setting-functions.jsonl` with its verifier `verify_avcam_setting_functions`. A pull request changes the shard totals by its own delta.

This record follows that mechanism and proposes one extension: a sibling ledger `docs/avcam-map/leaf-functions.jsonl` with the fields of the E0779 ledger (`va`, `roles`, `shard`, `index_size`, `region`, `origins`, `body_instruction_count`, `return_sites`, `body_sha256`, `proof`, `state`) plus `literal_sha256`, `entry_witness`, `shape`, `paths`, `stack_bytes`, `contract` and `receipt_sha256`. `avcam_leaf_specs verify` re-derives and replays every line from the image. The shard delta is S9R `unmapped` -199 and `spec_ready` +199, S1C `unmapped` -1 and `spec_ready` +1. Shard ownership is recomputed with `avcam_shards._propagate`, as the E0779 verifier does.

No existing grade is touched. A row is excluded when any address inside its indexed range `[va, va + size)` appears, as eight hex digits or as a decimal number, in any text file of commit `6cb5338c`, the parent of this change. That scan found 19,324 distinct code addresses and removed 161 otherwise proven rows. The diffs of the seventeen pull requests open at the time were scanned the same way (section 6); three admitted rows that one of them cites are left out of the pilot.

## 3. Method

### 3.1 Decode

The body is decoded by recursive descent from the row's address and nothing else. A branch target must be even, inside the row's indexed range and at an instruction start. An `IT` instruction and its members are decoded in one decoder call, and the member conditions are recomputed from the `IT` halfword and compared with the decoder's; a branch into the middle of an `IT` block is a rejection. Bytes after a return are never decoded, so a literal pool or the next function cannot leak into the body. A PC-relative word load is read as a constant and must lie in a code region of the index.

A body is rejected when it contains `BL` or `BLX`, a register `BX` other than `bx lr`, `TBB`/`TBH`, any other write to PC that is not a return, `SVC`, or a system, coprocessor or VFP instruction.

### 3.2 Derive

The body is executed symbolically over the entry registers. Every conditional instruction (conditional branch, `CBZ`/`CBNZ`, member of an `IT` block) whose condition is not already decided forks the path. A side is dropped only when the comparisons collected so far about one term contradict each other; that test is exact for comparisons of one term with constants and treats everything else as satisfiable. The result is a tree whose leaves are returns. A loop is followed only while its condition is concrete, so a constant-count loop unrolls and a data-dependent loop runs into the budget (320 steps per path, 32 paths, 96 memory accesses per path, 160 nodes per expression) and is rejected.

A function is accepted only if on every path it returns to the entry LR, leaves SP and r4-r11 as they were, never reads the entry flags, and its visible behaviour (addresses, stored values, branch conditions, returned r0-r3) depends on nothing but r0-r3, stack arguments and memory. These rules also remove index rows that are not function entries: a `PUSH` in the middle of a function typically reads flags or callee-saved registers set before it.

### 3.3 Replay

For every path the tool searches an input that takes it, by solving the path's comparisons one at a time. It adds variants that put each comparison on its boundary and one step to either side, cases in which two pointer arguments coincide or overlap, and 64 random cases. Each input is evaluated on the contract and run in Unicorn on a machine that maps only the function's instruction bytes and literal words as code; every other readable byte is generated from the case seed. The comparison covers r0-r12, SP, LR, the four flags, the return address and state, every memory access in order (address, width, value, read or write) and the full final content of every mapped data page. A function is recorded only if every path and every decoded instruction ran and nothing differed.

### 3.4 Admission

- The row must be the target of a `BL` that recursive descent from the calling row reaches. The Phase 0 edge list comes from a linear sweep; the edge is used only after the calling row was decoded from its own start and the site found there. This is the evidence that the row is a function entry.
- The row must not be cited (section 2).

## 4. What "complete local contract" means here

It is a statement about the instructions between the entry and the return: which memory the function reads and writes, in which order, with which values, what it returns in r0 and r1, which scratch registers it changes, how much stack it uses and how it returns. It holds under four assumptions, also listed in the tool as `ASSUMPTIONS`:

1. the instruction and literal-pool bytes are the ones in the image;
2. every access succeeds (no data abort, no alignment fault);
3. the bytes below the entry SP, down to the recorded stack depth, are private to the call;
4. no exception, interrupt or other task changes the registers or the touched memory.

It does not say who calls the function, what a touched address is, whether an address is RAM or a device register, what a field means, or how long anything takes. An absolute address in a contract is a virtual address of the image at its base `0x635c6000`; several functions reach globals through a GOT slot, which the contract shows as a read of that slot. The agreement between the symbolic model and Unicorn is evidence over the tested inputs, with every path covered; it is not a machine-checked proof of the instruction semantics.

## 5. Scan of the function table

Scan `leaf_scan.json`, SHA-256 `7e5f303edf84d24bb2ba16ba2d93c5ead1aa966fb08c372d8a2a40d38cf984f0`, identical in two runs with different `PYTHONHASHSEED` and worker counts.

| Outcome | Rows |
| --- | ---: |
| contains a call | 53,493 |
| branches outside the indexed range (tail jump) | 1,177 |
| indirect branch | 722 |
| system, coprocessor or VFP instruction | 251 |
| more than 160 instructions | 59 |
| undecodable on a reached path | 57 |
| `SVC` | 4 |
| **leaf bodies** | **2,381** |
| step budget (data-dependent loop) | 283 |
| path budget | 147 |
| entry flags read | 88 |
| access budget | 36 |
| path with no input found | 24 |
| stack not balanced at return | 23 |
| SP not of the form entry SP plus a constant | 19 |
| instruction outside the modelled subset | 16 |
| depends on r4-r12 or LR at entry | 14 |
| expression budget | 13 |
| stack address not constant, or escaping | 6 |
| decoded instruction never executed | 1 |
| **contract replayed without a difference** | **1,711** |
| of which already cited | 161 |
| of which without a confirmed direct call | 950 |
| of which admitted | 600 |

No row ended as a replay mismatch. During development the replay flagged 26 rows; all were traced to two tool behaviours, recorded here because they affect anyone who repeats this kind of work:

- Capstone 5.0.7 reports `update_flags` for the 32-bit `ADC` and `SBC` forms that do not set flags (68 instructions in 43 of the leaf bodies; 22 rows differed, in the final flags only). The tool now takes the flag-setting form from the mnemonic and requires the S bit of the 32-bit data-processing encodings to agree.
- Unicorn 2.1.4 leaves CPSR.IT set after an `IT` block that contains a memory access, when a memory hook is installed; the first instruction of the next translation block then runs under the stale condition and can be skipped (4 rows). This is the behaviour E0657 describes. The replay clears the stale bits inside the memory hook, counts the repairs in the receipt, and a constructed fixture reproduces the case. Six pilot functions needed it.

## 6. The pilot

`avcam_leaf_specs select --count 200 --max-contract 480` groups the admitted rows by shard, shape and the shards of their callers, visits the groups in turn, and inside a group takes rows in the order of a hash of the address. Rows whose contract line is longer than 480 characters or still contains a raw carry or overflow term (multi-word compares) are left out.

Open pull requests were read at these heads: #364 `7050a053`, #367 `f0c69d0f`, #368 `8c635c4a`, #369 `84f832d9`, #371 `68ec2832`, #373 `2972ecc2`, #374 `7452f768`, #375 `6b4aacb8`, #376 `62edeb51`, #377 `33b42256`, #378 `18b52bfd`, #379 `6c25f6b3`, #380 `12ff2f1c`, #381 `9903f33d`, #382 `da6b4d18`, #383 `611cb72d`, #384 `7554a984`. Their diffs cite an address inside three admitted rows, `0x63c16ffc`, `0x63c19c72` and `0x63c237ce` (all #373). Those three are passed to `select --exclude`. 456 rows were eligible.

| Property | Pilot |
| --- | --- |
| Shard of the function | 9R 199, 1C 1 |
| Functions with a caller outside 9R | 33 (callers in 1A, 1B, 1C, 2B, 2C, 2D, 2E) |
| Shape | update 60, setter 41, update+branch 40, getter+branch 22, getter 15, setter+branch 13, arithmetic 3, no-op 2, arithmetic+branch 1, constant 1, setter+loop 1, update+loop 1 |
| Paths | 361 in total; 124 functions have one path, the largest has seven |
| Body size | 2,560 instructions and 5,890 bytes in total; 3 to 47 instructions; 79 literal words |
| Replayed inputs | 14,717: 361 path witnesses, 1,248 boundary, 308 alias, 12,800 random; 21 skipped for an address wrap |
| Compared | 168,532 memory accesses; every register, flag and mapped page |
| Comparisons | 161 sites; 454 of the 483 on, below and above cases reached |
| Return | all 200 by `pop {..., pc}` |

Every function in the denominator that this method reaches starts with `PUSH {..., lr}`, because that is how Phase 0 finds function starts. A leaf that only does `bx lr` is not an index row unless a command or a vector points at it. This is why even the one constant function and the two empty functions of the pilot have a push and a pop.

Few leaf functions carry an MMIO literal or a tagged string, and a leaf has no callee to inherit a domain from, so the Phase 0 attribution places 598 of the 600 admitted rows in 9R. The spread across domains is visible mainly through their callers.

## 7. Contract line

One ASCII line, read in program order:

- `in r0,r1` lists the entry registers the visible behaviour depends on.
- `uN[a]` is an N-bit little-endian read of address `a` at that point of the line, `sN[a]` the same sign-extended. A read stays inline only when the function writes nothing between the read and every use of its value; otherwise it is bound to a name `tK` where it happens. `read uN[a]` is a read whose value reaches nothing shown.
- `uN[a]=v` is a write. `sp` is the entry stack pointer, so `u32[sp+4]` is the second stack argument.
- `if c { ... } else { ... }` follows a branch. `<u`, `>=u` are unsigned and `<s`, `>=s` signed comparisons. Arithmetic is modulo 2^32. `lsl(x, n)`, `lsr(x, n)`, `asr(x, n)` are shifts by a register amount (low eight bits of `n`).
- `ret r0=...` gives r0, and r1 when it changed; `(clobbers r2,r3)` names the other scratch registers that changed. Their values are compared in the replay but not printed.
- `stack N` is the deepest use below the entry SP; `return by` is the return instruction.

Examples from the ledger:

| Entry | Contract |
| --- | --- |
| `0x63d8727c` | `in none; ret r0=0x140; stack 8; return by pop pc` |
| `0x63d865a4` | `in r0; ret r0=u32[r0+4]; stack 8; return by pop pc` |
| `0x63d86ef2` | `in r0; if r0 == 0 { ret r0=0xffffffff } else { ret r0=u32[r0+4] }; stack 8; return by pop pc` |
| `0x63d86cf6` | `in r0,r1; if r0 == 0 { ret r0=r0 } else { u32[r0+4]=r1; ret r0=1 }; stack 8; return by pop pc` |
| `0x63d6ae9a` | `in r0,r1,r2,r3; u32[r0]=r1; u32[r0+4]=r2; u32[r0+8]=r3; u32[r0+0xc]=u32[sp]; ret r0=r0; stack 16; return by pop pc` |
| `0x63c6cebc` | `in r1,r2,r3; ret r0=((r3*0x80-r1*0x2b-r2*0x55+0x8000) >> 8) & 0xffff; stack 12; return by pop pc` |
| `0x63d02e9a` | `in r0,r1,r2,r3; if (r1 >> 8) == 0xffff { ret r0=r3 } else { ret r0=r1+(r0*r2) }; stack 8; return by pop pc` |
| `0x63d8315e` | `in r0,r1,r2,r3; if u8[r0+r1*0xc] != 1 { ret r0=0x8000, r1=r1*0xc } else { u8[r0+r1*0xc]=(u8[r0+r1*0xc]+1) & 0xff; u16[r0+r1*0xc+2]=r2 & 0xffff; u32[r0+r1*0xc+4]=r3 & 0xffffff; u32[r0+r1*0xc+8]=0; ret r0=0, r1=r1*0xc (clobbers r3) }; stack 12; return by pop pc` |
| `0x636845ec` (1C) | `in r0,r1,r2,r3; u32[r0+0x8480c]=r1; u32[r0+0x84810]=r2; u32[r0+0x84824]=r3; u32[r0+0x84828]=u32[sp]; u32[r0+0x847f4]=u32[sp+4]; u32[r0+0x847f8]=u32[sp+8]; ret r0=r0, r1=0x84810 (clobbers r2,r3); stack 8; return by pop pc` |

## 8. Score effect

`avcam_dashboard` on the ten shards before and after:

| | Before | After |
| --- | ---: | ---: |
| Functions `SPEC_READY` | 114 | 314 |
| Functions `UNMAPPED` | 57,460 | 57,260 |
| Functions metric | 0.7024 % | 1.0464 % |
| Overall | 39.2355 % | 39.3387 % |

## 9. How far the method reaches

- Admitted today: 600 rows, the 200 of this pilot and 400 more that are proven and not recorded (three of them are described by an open pull request). All 600 would be `0.30 * 600 / 58,144 = 0.3096` points of the overall figure.
- 950 proven rows have no confirmed direct call. The opt-in indirect-edge pass of E1882, applied to a scratch copy of the index, gives a table or address-taken edge for 31 of them. For the other 919 this record has no evidence that the row is a function entry; a `PUSH` inside a longer function also produces such a row.
- 161 proven rows are already cited; whether a contract would raise their grade needs their present grade per address, which only the 17 that sit in the E0779 ledger have.
- 479 leaf bodies stop at a budget, 283 of them at a data-dependent loop. They need loop summaries, which this tool does not have.
- 53,493 rows contain a call. Only 91 of them call nothing but rows proven here (Phase 0 direct edges), so composing contracts one level up adds little until shared callees have contracts of their own.

The functions metric therefore stays near 1.7 % with everything this method can admit today. It does not open the bulk of the 30 % functions weight.

## 10. Reproduce

```sh
IMG=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
OUT=artifacts/analysis/avcam-leaf
python -m tools.research.avcam_indexer build "$IMG" --out "$OUT"

# the scan behind section 5 (about one minute on ten cores)
python -m tools.research.avcam_leaf_specs scan "$IMG" "$OUT/avcam_map.sqlite" --out "$OUT" \
    --cited-rev 6cb5338c --jobs 10
sha256sum "$OUT/leaf_scan.json"

# the ledger: select again, or verify the tracked one from the image
python -m tools.research.avcam_leaf_specs select "$OUT/leaf_scan.json" --count 200 \
    --max-contract 480 --exclude 0x63c16ffc 0x63c19c72 0x63c237ce \
    --ledger "$OUT/leaf-functions.jsonl"
cmp "$OUT/leaf-functions.jsonl" docs/avcam-map/leaf-functions.jsonl
python -m tools.research.avcam_leaf_specs verify "$IMG" "$OUT/avcam_map.sqlite" \
    docs/avcam-map/leaf-functions.jsonl
python -m tools.research.avcam_leaf_specs counts docs/avcam-map/leaf-functions.jsonl

# tests (constructed fixtures only)
python -m unittest tests.test_thumb_leaf_contract tests.test_avcam_leaf_specs -q
python -m tools.research.avcam_dashboard --check --out docs/avcam-map
```

Receipts:

| Item | SHA-256 |
| --- | --- |
| `leaf_scan.json` (two runs) | `7e5f303edf84d24bb2ba16ba2d93c5ead1aa966fb08c372d8a2a40d38cf984f0` |
| `docs/avcam-map/leaf-functions.jsonl` | `1f790df66c590553c023782508affa85dc02e8d71df8825f9536f7eb23921daf` |
| the 200 `receipt_sha256` values, concatenated in ledger order | `4a2003f5d3f024d65c0375f0e9c1b188d2e296f5459917485c7601069e1f6ead` |

Each ledger line carries the hash of its own receipt (contract line, body and literal hashes, inputs per class and per path, compared accesses, and a digest of every input and result). `verify` printed `verified 200 ledger rows: {'1C': 1, '9R': 199}`.

## 11. Not established

- Nothing about callers, call frequency, or whether a function runs in any camera mode.
- The meaning of any address, field or constant. No function is named.
- Whether a touched address is a device register. A contract lists accesses; it does not model side effects of the access itself.
- Behaviour when an access faults, when a pointer argument points into the function's own stack frame, or when an interrupt changes the touched memory.
- That the 950 proven rows without a confirmed call are function entries.
- The same contracts on the physical camera build `dd8f8d0c` (E1880); the ledger is for `90d515cf` only.
- Instruction-set coverage beyond what the 1,711 replayed bodies and the constructed fixtures exercise.
- The same hashes under other tool versions. Everything here ran with Capstone 5.0.7 and Unicorn 2.1.4 on one host; the repository pins Capstone 5.0.9. The scan file carries decoder text in its rejection details, so its hash can differ with another Capstone; the ledger carries none, but `verify` was not rerun under 5.0.9.

## 12. Question for the maintainers

Is this ledger format wanted for the remaining 400 admitted functions, and should a row without a confirmed direct call be admitted on a table edge from E1882? Nothing further is recorded until that is answered.
