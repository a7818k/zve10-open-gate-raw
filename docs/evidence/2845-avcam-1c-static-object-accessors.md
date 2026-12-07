# E2845 - `av-cam.bin` shard 1C: 21 function-local static object accessors

- **Date:** 2026-11-30
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:**
  - 21 shard-1C index functions have the same 23-instruction body as the 21 1A
    accessors of E2840. Each is a C++ function-local static object accessor: test a
    guard word; on the first call, construct the object, set the guard, and register
    the destructor through `0x63ab27c4`; return the object.
  - 18 classes are named from RTTI. 12 of them are `ProcMsgSetPathSequencer*` audio
    path sequencers. The others are `ProcTimeKeeperAudioAc3Stop`,
    `ProcVirtualPointerStatusMgrDownConvIn1`, `AdfPinCtrl`, `SaBackUpCtrl`,
    `CdCtrlJpgDec` and `SpicaFactory`.
  - None of the 21 touches hardware. As in E2840, they are in 1C only through false
    MMIO references in the E0759 index (3.3).
  - 9 of the 21 are already `SPEC_READY` under E4008. They are listed in `LV2_SR_ROWS` of
    `tests/test_avcam_s2_s1c_dmm_linked_tags_and_contracts.py`, and they are exactly the
    9 that have index callers. This record does not regrade them.
  - Shard 1C: the other 12 functions `UNMAPPED` -> `DECOMPILED` (unmapped 152 -> 140,
    decompiled 77 -> 89). That test pins the 1C counts, so its expected tuple is updated
    to match.
- **Related:** E4008 (Unicorn replay of 1C functions, including 9 of these accessors),
  E2840 (the method, `0x63ab27c4` and `0x63ab6450`, and the stale shard
  totals), E1840 (the `0xF8xxxxxx` range is not MMIO), E2723 and the S9R tag note for
  `JpgDec` (callers of two of these accessors).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`.

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

The method is that of E2840, section 2. Of the 336 index callers of `0x63ab27c4` whose
first 0x34 bytes match the template exactly, 21 are owned by 1C. For each one:

1. the literals and pointer-table slots were resolved;
2. the class was read from the RTTI of the vtable that its constructor and destructor
   store;
3. the constructors without a vtable were read in full.

## 3. Findings

### 3.1 The common body

The body is the same 23 instructions as E2840 3.1. In all 21:

- the pointer table is `0x645a21e4`;
- the `dso` slot is `0x645a69ec`, which holds `0x6455e7a0`;
- the registration call is `0x63ab27c4`;
- the returned address equals the constructed object.

The index sizes are 76 bytes (18 functions), 82 (2) and 84 (1). The 0x34-byte body is
followed by the six-word literal pool.

### 3.2 The 21 accessors

| Accessor | Guard | Object | Constructor | Destructor | Class (RTTI) | Index callers (sites / functions) |
| --- | --- | --- | --- | --- | --- | ---: |
| `0x635ef224` | `0x6417f364` | `0x6417f2e0` | `0x635ef1a8` | `0x635ef108` | `ProcMsgSetPathSequencerAdjChkMic` | 0 / 0 |
| `0x635efd3c` | `0x6417f428` | `0x6417f42c` | `0x635efcc0` | `0x635efc20` | `ProcMsgSetPathSequencerAdjChkSnd` | 0 / 0 |
| `0x635f0854` | `0x6417f570` | `0x6417f574` | `0x635f07d8` | `0x635f0738` | `ProcMsgSetPathSequencerAdjMicSns` | 0 / 0 |
| `0x635f1760` | `0x6417f638` | `0x6417f63c` | `0x635f1704` | `0x635f1664` | `ProcMsgSetPathSequencerIdle` | 1 / 1 |
| `0x635f1e2c` | `0x6417f848` | `0x6417f7c0` | `0x635f1da8` | `0x635f1ce8` | `ProcMsgSetPathSequencerIoy011` | 0 / 0 |
| `0x635f2fa8` | `0x6417f990` | `0x6417f90c` | `0x635f2f2c` | `0x635f2dc4` | `ProcMsgSetPathSequencerIoy110` | 0 / 0 |
| `0x635f3b1c` | `0x6417fa90` | `0x6417fa14` | `0x635f3ac0` | `0x635f3a60` | `ProcMsgSetPathSequencerIoy111Proisp` | 0 / 0 |
| `0x635f4420` | `0x6417fbd8` | `0x6417fb54` | `0x635f43a8` | `0x635f4308` | `ProcMsgSetPathSequencerIoy201_LP` | 0 / 0 |
| `0x635f4f28` | `0x6417fd20` | `0x6417fc9c` | `0x635f4eb0` | `0x635f4e10` | `ProcMsgSetPathSequencerIoy201Mix_LP` | 0 / 0 |
| `0x635f5a2c` | `0x6417fde4` | `0x6417fde8` | `0x635f59b4` | `0x635f5914` | `ProcMsgSetPathSequencerIoy201Mix` | 0 / 0 |
| `0x635f6534` | `0x6417ffb0` | `0x6417ff2c` | `0x635f64b8` | `0x635f6418` | `ProcMsgSetPathSequencerIoy201` | 0 / 0 |
| `0x635f703c` | `0x64180074` | `0x64180078` | `0x635f6fc4` | `0x635f6f24` | `ProcMsgSetPathSequencerIoy211Mix` | 0 / 0 |
| `0x635fa988` | `0x641802e4` | `0x641802e8` | `0x63c08278` | `0x63c08146` | none (see below) | 7 / 6 |
| `0x63607cc0` | `0x6418d5b4` | `0x6418d5b8` | `0x63607c90` | `0x63607c70` | `ProcTimeKeeperAudioAc3Stop` | 0 / 0 |
| `0x636086e8` | `0x6418d754` | `0x6418d69c` | `0x636086c8` | `0x636086a8` | `ProcVirtualPointerStatusMgrDownConvIn1` | 1 / 1 |
| `0x6360fa84` | `0x6418e4dc` | `0x6418e4ac` | `0x6360fa60` | `0x6360fa48` | `AdfPinCtrl` | 9 / 9 |
| `0x6362a2c8` | `0x64191e98` | `0x64191e9c` | `0x63c128a2` | `0x63c128a0` (`bx lr`) | none (see below) | 4 / 3 |
| `0x6380e6c8` | `0x642a0750` | `0x642a09e0` | `0x63d00732` | `0x63d0069c` (`bx lr`) | none (see below) | 25 / 25 |
| `0x639ee04c` | `0x6438d198` | `0x6438d194` | `0x639edfa0` | `0x639edea0` | `SaBackUpCtrl` | 10 / 10 |
| `0x63a00fa0` | `0x6438dde4` | `0x6438db78` | `0x63a00f40` | `0x63a00ccc` | `CdCtrlJpgDec` | 6 / 5 |
| `0x63a1b750` | `0x64393a10` | `0x64393a14` | `0x63a1b6e8` | `0x63a1b6b8` | `SpicaFactory` | 22 / 11 |

Notes on the table:

- **Columns:** destructors and class names were obtained as in E2840 (slot values are
  `| 1`; class names drop their length prefix).
- **The 12 `ProcMsgSetPathSequencer*` constructors** each call `0x635f1238` first, and
  the destructors each end by calling `0x635f1108`. These look like a shared base
  class's constructor and destructor; their meaning is not established. Each class
  then calls between two and five of its own member constructors.
- **The constructors without a vtable:**
  - `0x63c08278` constructs members at `+4` (`0x635fa930`) and `+0x34` (`0x63610db0`),
    clears `+0`, calls `0x63c08268(obj+4)`, and zeroes two 5-byte fields at `+0x22C`
    with the ARM fill routine `0x63ab877c`. It also clears `+0x238` and `+0x23C`; the
    rest was not read.
  - `0x63c128a2` zeroes ten 8-byte entries (halfword `+4` and word `+8` of each entry at
    `+0x00, +0x08, ..., +0x48`), then the byte at `+0`.
  - `0x63d00732` zeroes `+0`, `+4`, byte `+8` and `+0xC`, then calls `0x6380e69c(obj)`.
- **Index callers:** twelve of the 21 have none: every `ProcMsgSetPathSequencer*`
  accessor except `Idle`, and `ProcTimeKeeperAudioAc3Stop`. Their callers may be computed
  or indirect; that was not searched.
- **Already `SPEC_READY` under E4008:** the other nine, the ones with index callers.
  They are `0x635f1760`, `0x635fa988`, `0x636086e8`, `0x6360fa84`, `0x6362a2c8`,
  `0x6380e6c8`, `0x639ee04c`, `0x63a00fa0` and `0x63a1b750`. E4008 replayed them
  through their callers. This record adds their class names and constructor details,
  but does not change their state.

### 3.3 Why these are in shard 1C

None of the 21 bodies loads, stores or computes a hardware address. All literals are
small PC-relative offsets. The E0759 index still lists one "MMIO" address for each:

- `0xF8564606` for all twelve `ProcMsgSetPathSequencer*` accessors;
- `0xF019F581` for `0x635fa988`;
- an address in `0xF804xxxx..0xF8E4xxxx` for each of the others.

E1840 settles that the `0xF8xxxxxx` range is not MMIO. None of these 21 words appears
as a 32-bit value, aligned or not, anywhere in the function's index span.

The index was rebuilt from the same image with the indexer on main (E4000 scanner), as
in E2840 3.5. In it, none of the 21 has an `mmio_ref` row, and all 21 are owned by 9R.
With that index, 1C owns 8 functions, against a tracked total of 336. This record
grades the 12 new ones where the tracked shard counts them, in 1C. As in E2840, regenerating
the shard totals is left to the maintainer.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 1C | the 12 accessors of 3.2 without index callers (`0x635ef224`, `0x635efd3c`, `0x635f0854`, `0x635f1e2c`, `0x635f2fa8`, `0x635f3b1c`, `0x635f4420`, `0x635f4f28`, `0x635f5a2c`, `0x635f6534`, `0x635f703c`, `0x63607cc0`) | `UNMAPPED` -> `DECOMPILED` (read in full) |
| 1C | the other 9 accessors | no change (`SPEC_READY` under E4008) |
| 1C | function counts | unmapped 152 -> 140, decompiled 77 -> 89 |
| test | `tests/test_avcam_s2_s1c_dmm_linked_tags_and_contracts.py` | the pinned 1C counts change from `(152, 4, 77, 103)` to `(140, 4, 89, 103)` |

Before promoting, `git grep` over the whole tree at `f798ddf9` (including `tests/`)
searched for the 21 addresses and the 18 class names. An earlier version of this record
searched only `docs/` and missed the first hit below. It found:

- **E4008's test, `tests/test_avcam_s2_s1c_dmm_linked_tags_and_contracts.py`.** It lists
  the nine accessors of 3.2 that have index callers in its `LV2_SR_ROWS` set, as
  `SPEC_READY`.

- **The S9R tag note for `JpgDec`** (in `docs/avcam-map/shards/S9R_residue.json`). It
  names the `CdCtrlJpgDec` singleton `0x6438db78`, reached through "GetInstance
  `0x63a00fa0`", with vtable `0x644ff430`. That matches 3.2: `0x644ff438` is
  `0x644ff430 + 8`.
- **The S9R note for the ZoomNr backup functions, and E2723.** Both name `0x639ee04c`
  only as a callee.
- **Earlier records that name two of the classes:**
  - E0529 names `ProcMsgSetPathSequencerAdjMicSns` as the class that registers an
    AudioIp callback during QEMU boot.
  - E0764, E1933 and the S2A and S9R shard notes name `CdCtrlJpgDec` as a JpegDiag
    module and source of log strings.
- **Nothing else.** No contract-ledger row under `docs/avcam-map/` has any of the 21
  as its own `va`. The other 16 class names appear nowhere.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every instruction, literal, slot value, RTTI string and caller count above.
- Inferred: the C++ reading, as in E2840.
- Not read:
  - the constructors and destructors beyond their vtable stores, except the three
    constructors described in 3.2;
  - `0x635f1238` and `0x635f1108`.
- Not established:
  - what the `Ioy011`, `Ioy201`, `_LP` and `Mix` suffixes of the path sequencers mean;
  - who reaches the twelve accessors that have no index caller.

## 7. Next boundary

The remaining matching accessors (288 in 9R, 3 in 2F, and 1 each in 1B, 2C and 2B) can
be graded the same way. A shard recount with the current indexer would move most of
them, and these 42 1A/1C accessors, into 9R.
