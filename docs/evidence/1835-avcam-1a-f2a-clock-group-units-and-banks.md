# E1835 - `av-cam.bin` shard 1A: the `0xF2A0..0xF2A2` clock/reset group, banks and units

- **Date:** 2026-11-29
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** the original code treats the group in two ways. The bank pages
  `0xF2A00000` and `0xF2A10000` are written only through a SET (`+0x4`) / CLR (`+0x8`)
  helper pair. The five unit pages `0xF2A01000`, `0xF2A11000`, `0xF2A12000`,
  `0xF2A21000` and `0xF2A22000` share one register layout and are programmed with
  plain read-modify-write. Shard 1A: 6 MMIO pages `UNMAPPED` -> `LOCATED`, page
  `0xF2A00000` stays `LOCATED` with extended notes, 14 functions `UNMAPPED` ->
  `LOCATED`.
- **Related:** E0694 (QEMU ZERO rules on the bank pages, separate read-back model on the
  unit pages), E0715 (QEMU `clkrst-model` with a `0x10`-stride STAT/SET/CLR model over
  `0xF2A00000..0xF2A32000`), E1830 (the load-site check used in 2).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. All addresses are virtual addresses in the ORIL mapping.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200_fixed\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map-lens
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages in 77.3 s
```

Tool revision: `main` at `c72af3f`; `c776497`, the base of this change, changes only
`tools/research/qemu_media.py`, `qemu_packaged_inputs.py` and `qemu_wbi_media_flows.py`
under `tools/research/` since then, none of which the av-cam index uses. Access sites were collected with a
scratch script (not added to the repository): for each `mmio_ref` literal load on the
pages below it follows the register linearly, records every load/store that uses it as
a base with an immediate offset (effective address, kind, and the stored constant when
known), follows `mov`/`add #imm` copies, and records calls that pass the address in
`r0` to a direct callee whose first instructions are `str r1, [r0]` or `ldr rX, [r0]`.
Every helper and sequence quoted in 3 was then read in Capstone by hand.

## 3. Findings

### 3.1 Access summary

| Page | Accesses | Kinds by offset within a 16-byte lane |
| --- | ---: | --- |
| `0xF2A00000` | 3 | store `+0x4` (1), store `+0x8` (2) |
| `0xF2A10000` | 13 | store `+0x4` (6), store `+0x8` (7) |
| `0xF2A01000` | 24 | load `+0x0` (6), store `+0x0` (13), others 5 |
| `0xF2A11000` | 27 | load `+0x0` (8), store `+0x0` (14), others 5 |
| `0xF2A12000` | 21 | load `+0x0` (5), store `+0x0` (13), others 3 |
| `0xF2A21000` | 17 | load `+0x0` (6), store `+0x0` (8), others 3 |
| `0xF2A22000` | 16 | load `+0x0` (6), store `+0x0` (7), others 3 |

On the two bank pages every access is a store at lane `+0x4` or `+0x8`; on the five unit
pages most accesses are loads and stores at lane `+0x0`.

### 3.2 Bank pages: SET/CLR helpers

- `0x639f04dc(group, reg, mask)` computes `0xF2A00004 + group + reg` and writes `mask`
  through `0x639f04c4`; `0x639f04ec(group, reg, mask)` does the same with `0xF2A00008`.
  The two literals are at `0x639f04e8` (`0xF2A00004`) and `0x639f04f8` (`0xF2A00008`);
  the second helper only decodes correctly from `0x639f04ec`.
- `0x63d66b68(x)` calls the SET helper with `(0, 0x20, 1)` when `x != 0` and the CLR
  helper with `(0, 0x20, 1)` otherwise, that is a write of 1 to `0xF2A00024` or
  `0xF2A00028`.
- Bank accesses seen: `0xF2A00000 +0x24/+0x28` (`0x63a948f4`, `0x63a93f6c`) and
  `0xF2A10000 +0x4/+0x8/+0x24/+0x28/+0x114/+0x118/+0x164/+0x168` (`0x63a94044`,
  `0x63a948f4`, `0x63a93f6c`).

This is the SET (`+0x4`) / CLR (`+0x8`) half of the model E0715 implements; the STAT
(`+0x0`) half is not read on these two pages in the index.

### 3.3 Unit pages: one register layout, programmed by read-modify-write

`0x639f04c4(addr, value)` is `str r1, [r0]` followed by a read-back into a global (the
E0640 posted-write pattern); `0x63d66a38(addr)` is `ldr r0, [r0]`. The five unit pages
share these offsets:

| Offset | Accesses seen |
| --- | --- |
| `+0x000`, `+0x004` | load and store |
| `+0x008` | store (`0xF2A01000`, `0xF2A11000`) |
| `+0x010` | store |
| `+0x020` | load and store |
| `+0x024` | store of `1` |
| `+0x02C` | load |
| `+0x030` | load, store of `1` |
| `+0x100 + n * 0x10` | store of a small constant per entry |

The `+0x100` table values differ by unit: `0xF2A01000` `0xB, 0x17, 0x2F, ..., 0x7`
(`+0x100/+0x110/+0x120/+0x160`), `0xF2A11000` `1|3|7, 3, 7, 0xF, 1`,
`0xF2A12000` `3, 3, 7, 0xF, 3`, `0xF2A21000` `0x4A, 0xF, 0x1F`, `0xF2A22000` `0x1D`.

Functions:

| Function | Units | Offsets |
| --- | --- | --- |
| `0x639f3b58` | `0xF2A01000` | `+0x0..+0x30`, `+0x100..+0x160` |
| `0x639f3c38` | `0xF2A11000`, `0xF2A12000` | `+0x0..+0x30`, `+0x100..+0x140` |
| `0x639f39d0` | `0xF2A21000`, `0xF2A22000` | `+0x0..+0x30`, `+0x100..+0x120` |
| `0x639f3ffc` | all five | `+0x0` |
| `0x639f1e2a`, `0x639f1ed0`, `0x639f1f2a`, `0x639f1f7a` | `0xF2A01000` | `+0x130`, `+0x140`, `+0x150`, `+0x180` |
| `0x639f201e` | `0xF2A11000`, `0xF2A12000` | `+0x100` |
| `0x639f20b8` | `0xF2A11000` | `+0x150` |
| `0x639f2114` | `0xF2A12000` | `+0x150` |
| `0x63a94044` | `0xF2A01000`, `0xF2A11000` | `+0x4`, `+0x8` |

The 276-byte index function `0x639f3ffc` holds three entry sequences:
`0x639f3ffc` (unit `0xF2A01000`, after `0x63d66b68(0)`, i.e. `0xF2A00028 = 1`),
`0x639f402e` (`0xF2A12000` then `0xF2A11000`, after `0x639f201c(-1)`) and
`0x639f4086` (`0xF2A22000` then `0xF2A21000`, after `0x63d66d42(0)`). Each runs the
same steps per unit: read `+0x0`, set bit 24 (`orr #0x1000000`) and write; read `+0x0`
again, clear bits 0..5 (`bic #0x3f`) and write. A SET/CLR register would not need the
read before each write.

### 3.4 Relation to the emulator records

- E0694 already separates the bank pages (per-offset ZERO rules at `+0x004/+0x008/
  +0x024/+0x028` and `0xF2A10000 +0x004`) from a read-back model on the unit pages
  `0xF2A01000/0xF2A11000/0xF2A12000/0xF2A21000/0xF2A22000/0xF2A30000`. The original
  code matches that split.
- E0715 describes `0x10`-stride `STAT/SET/CLR` banks over `0xF2A00000..0xF2A32000`.
  The code supports that model for the bank pages. For the unit pages the code uses
  `+0x0` as a read-modify-write control register and writes the `+0x100` table at lane
  `+0x0`, which a write-1-to-set lane would not need. `0x63a94044`'s stores at `+0x4`
  and `+0x8` on two unit pages are the only lane-4/8 accesses there. This record does
  not test E0715's QEMU model itself.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 1A | pages `0xF2A01000`, `0xF2A11000`, `0xF2A12000`, `0xF2A21000`, `0xF2A22000` | `UNMAPPED` -> `LOCATED` (unit layout, 3.3) |
| 1A | page `0xF2A10000` | `UNMAPPED` -> `LOCATED` (bank, 3.2) |
| 1A | page `0xF2A00000` | stays `LOCATED`; notes add the SET/CLR helpers |
| 1A | the 14 functions in 3.2 and 3.3 tables (`0x639f3b58`, `0x639f3c38`, `0x639f39d0`, `0x639f3ffc`, `0x639f1e2a`, `0x639f1ed0`, `0x639f1f2a`, `0x639f1f7a`, `0x639f201e`, `0x639f20b8`, `0x639f2114`, `0x63a94044`, `0x63a948f4`, `0x63a93f6c`) | `UNMAPPED` -> `LOCATED` (functions: unmapped 225 -> 211, located 0 -> 14) |

Function ownership was taken from `avcam_shards._own_domains` and `_propagate`: all 14
are in 1A. Four of them appear in the shard's automatic `entry_points` list, which is
not a promotion; `git grep` on `c776497` found none of the 14 in any evidence record or
in `docs/avcam-map/*.jsonl`. The helpers `0x639f04c4`, `0x63d66a38`, `0x639f04dc`,
`0x639f04ec` and `0x63d66b68` are not index function starts and are not counted.
`0xF2A30000`, `0xF2A31000` and `0xF2A32000` (1 to 4 accesses each) are not promoted.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every address, offset, constant, helper body and call order above.
- Inferred: that the unit pages are clock-generator blocks of the clock/reset group and
  that the `+0x100` table holds per-output divider or mask values (from the group
  name in E0715 and the values `1, 3, 7, 0xF, 0x1F, 0x2F, 0x3F`); the function of
  bit 24 and bits 0..5 of `+0x0`, and of `+0x24/+0x2C/+0x30`, is not named.
- The access collection is linear and follows one level of direct callees; it can miss
  accesses through stored base pointers. The counts in 3.1 are lower bounds.

## 7. Next boundary

Decode `0x639f3b58`/`0x639f3c38`/`0x639f39d0` in order to name the `+0x20..+0x30`
handshake (write `+0x24 = 1`, read `+0x2C`, `+0x30`); find the readers of the bank
STAT lanes; then decide with the QEMU owners whether `clkrst-model` should give the unit
pages a plain register model, as E0694 does.
