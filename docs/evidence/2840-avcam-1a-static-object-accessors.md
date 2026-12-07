# E2840 - `av-cam.bin` shard 1A: 21 function-local static object accessors and the destructor registration path

- **Date:** 2026-11-30
- **Scope:** 100 % offline. Static read-only analysis of `av-cam.bin` taken from the
  public Sony ILCE-6400 updater, using the E0759 SQLite index and Capstone 5.0.9 Thumb
  disassembly. No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:**
  - 21 unmapped shard-1A index functions share one 23-instruction body. Each is a C++
    function-local static object accessor (a "construct on first use" getter):
    - test a guard word;
    - on the first call, construct the object, set the guard, and register the
      destructor with `0x63ab27c4`;
    - return the object's address.
  - They differ only in their literals: guard, object, constructor, destructor slot.
  - 17 of the objects have a vtable whose RTTI names the class. Examples:
    `AccyUmDeviceHello`, `ProcAudioInfoEntryCreater`, `AdfSystemSoundPath`, `AbbSysnd`,
    `Glee`, `Camera::FC3Alg::ZpdInfoManager`.
  - None of the 21 touches hardware. The tracked shards put them in 1A only because of
    false MMIO references in the E0759 index. With the current (E4000) indexer they
    fall to 9R, and 1A would own 56 functions instead of 226 (3.5).
  - `0x63ab27c4` and `0x63ab6450` are read. E2715 and E2735 left the body of
    `0x63ab6450` open. It has the shape of `__cxa_atexit`: it pushes a
    `{next, fn, arg, dso}` node onto a list.
  - Shard 1A: 21 functions `UNMAPPED` -> `DECOMPILED` (unmapped 189 -> 168, decompiled
    1 -> 22).
- **Related:** E2715 and E2735 (the same getter shape in `0x63614734`, replayed in
  Unicorn), E1830 and E1840 (constants miscounted as MMIO), E4000 (the hardened MMIO
  scanner), E0784 (`Glee`).

## 1. Input (read-only)

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `firmware/Update_ILCE6400V200.exe` (Sony download 00016147) | 314,230,712 | `ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6` |
| `.../0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

ORIL base `0x635c6000`. `0x645a21e4` is the pointer table that this code indexes
PC-relatively (as in E2830).

## 2. Exact commands

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_indexer build `
    firmware\extracted_Update_ILCE6400V200\firmware.tar_unpacked\0700_part_image\dev\nflasha3_unpacked\av-cam.bin `
    --out artifacts\analysis\avcam-map
```

```
indexed 58144 functions, 285 commands, 748 tags, 1220 MMIO pages
```

The method:

1. The 1A function list came from the shard ownership model (`avcam_shards._own_domains`
   and `_propagate`).
2. Every index caller of `0x63ab27c4` (654 functions) was disassembled for its first
   0x34 bytes, and the instruction sequence was compared with `0x635dece8`. 336
   functions match exactly; 21 of them are owned by 1A.
3. For each of the 21, every PC-relative literal was resolved, together with the
   pointer-table slots it indexes.
4. Each object's class was read from the RTTI of the vtable that its constructor and
   destructor store: vtable word -1 is the typeinfo, and typeinfo word +4 is the name.

## 3. Findings

### 3.1 The common body

All 21 functions have this body (addresses for `0x635dece8`; literal values differ per
function):

```
push  {r4, r5, r6, lr}
ldr   r6, =guard - pc ; ldr r4, =table - pc ; add r6, pc ; add r4, pc
ldr   r3, [r6]
tst.w r3, #1
bne   done
ldr   r5, =obj - pc ; add r5, pc
mov   r0, r5
bl    ctor                    ; construct
movs  r3, #1 ; str r3, [r6]   ; guard = 1
mov   r0, r5
ldr   r3, =dtor_slot ; ldr r1, [r4, r3]   ; r1 = destructor
ldr   r3, =dso_slot  ; ldr r2, [r4, r3]   ; r2 = 0x6455e7a0
bl    0x63ab27c4              ; register (obj, dtor, dso)
done:
ldr   r0, =obj - pc ; add r0, pc
pop   {r4, r5, r6, pc}        ; return obj
```

In every one of the 21:

- the pointer table is `0x645a21e4`;
- the `dso` slot is `0x645a69ec`, which holds `0x6455e7a0`;
- the returned address equals the constructed object.

The index sizes are 76 bytes (18 functions), 78, 88 and 100. The body is always 0x34
bytes. The rest is the six-word literal pool, plus padding or the next function's
start.

### 3.2 The 21 accessors

| Accessor | Guard | Object | Constructor | Destructor | Class (RTTI) | Index callers (sites / functions) |
| --- | --- | --- | --- | --- | --- | ---: |
| `0x635dece8` | `0x6417ce80` | `0x6445caa4` | `0x63c01f24` (`bx lr`) | `0x63c01f22` (`bx lr`) | none, empty | 4 / 3 |
| `0x635e0998` | `0x6417ced4` | `0x640b1e58` | `0x63c02362` (zeroes 0x18 bytes) | `0x63c02360` (`bx lr`) | none | 6 / 3 |
| `0x635e1538` | `0x6417cf84` | `0x6417cf4c` | `0x635e14f8` | `0x635e1498` | `AccyUmDeviceHello` | 2 / 2 |
| `0x635e27bc` | `0x6417d00c` | `0x640b1e80` | `0x635e2748` | `0x635e2724` | `AccyUmDeviceWaterHousing` | 2 / 2 |
| `0x635e7494` | `0x6417dd58` | `0x6417dd48` | `0x635e7474` | `0x635e745c` | `AdfStartAdjMicSnsCtrl` | 2 / 2 |
| `0x635f87bc` | `0x641801d8` | `0x641801bc` | `0x635f877c` | `0x635f862c` | `ProcMsgSetZoomNrEeProc` | 11 / 6 |
| `0x635f92c8` | `0x64180268` | `0x64180248` | `0x635f9260` | `0x635f8ea4` | `ProcMsgSetZoomNr` | 0 / 0 |
| `0x635f9d58` | `0x6418028c` | `0x64180290` | `0x635f9d20` | `0x635f9d00` | `ProcAudioInfoEntryCreater` | 3 / 2 |
| `0x635fa290` | `0x641802e0` | `0x641802bc` | `0x635fa25c` | `0x635fa23c` | `ProcAudioInfoEntryCreaterProisp` | 1 / 1 |
| `0x635fd88c` | `0x6418892c` | `0x641888ec` | `0x635fd854` | `0x635fd834` | `ProcPinInfoMgrIoy201Mix` | 0 / 0 |
| `0x635fe330` | `0x64188a0c` | `0x64188a10` | `0x635fe2f4` | `0x635fe2d4` | `ProcAipCmdExecuterDownConvAudio0` | 0 / 0 |
| `0x635fe634` | `0x64188a40` | `0x64188a44` | `0x635fe5f4` | `0x635fe5d4` | `ProcAipCmdExecuterDownConvAudio1` | 0 / 0 |
| `0x635fe974` | `0x64188a90` | `0x64188a78` | `0x635fe94c` | `0x635fe92c` | `ProcAipCmdExecuterPbAudio0` | 1 / 1 |
| `0x6360f2f4` | `0x6418e498` | `0x6418e49c` | `0x6360f2dc` | `0x6360f2c4` | `AdfMsgAnalizer` | 3 / 3 |
| `0x63614cb0` | `0x64190604` | `0x641905fc` | `0x63614c94` | `0x63614c7c` | `AdfSystemSoundPath` | 6 / 6 |
| `0x6362267c` | `0x64191854` | `0x64191834` | `0x63622604` | `0x636220e0` | `Glee` (E0784) | 0 / 0 |
| `0x6362a110` | `0x64191e94` | `0x6445cfeb` | `0x63c1289e` (`bx lr`) | `0x63c1289c` (`bx lr`) | none, empty | 3 / 3 |
| `0x6362aa60` | `0x64191f60` | `0x64191f54` | `0x63c12ed4` (`strb #0` at `+0`) | `0x63c12ed2` (`bx lr`) | none | 2 / 2 |
| `0x6362d03c` | `0x64194c78` | `0x64194c7c` | `0x6362d024` | `0x6362d00c` | `CdCtrlIf` | 4 / 4 |
| `0x639e9730` | `0x64389a0c` | `0x64389a1c` | `0x639e96e0` | `0x639e96c8` | `AbbSysnd` | 15 / 15 |
| `0x63b04b88` | `0x643b72b0` | `0x643b72dc` | `0x63b04b40` | `0x63b04b28` | `N6Camera2FC3Alg14ZpdInfoManagerE` | 8 / 7 |

Notes on the table:

- **Destructors:** each was read from the pointer-table slot named in the literal.
  The slot values are the Thumb addresses (`| 1`) of the functions listed.
- **Class names:** these are the RTTI names without their length prefix (for example
  `17AccyUmDeviceHello`). Each was found the same way in both the constructor and the
  destructor, which both store `table_word + 8` as the vtable pointer.
- **Empty objects:** two objects have trivial (`bx lr`) constructors and destructors.
  One of them, `0x6445cfeb`, is at an odd address, as a 1-byte empty object can be.
- **Index callers:** six accessors have no index caller. Their callers may be computed
  or indirect; that was not searched.

### 3.3 `0x63ab27c4`: registration

`0x63ab27c4(obj, dtor, dso)` swaps `r0` and `r1` and branches to `0x63ab6450(dtor,
obj, dso)` (`b.w` at `0x63ab27d2`). This is the argument order of the ARM EABI
`__aeabi_atexit` wrapper around `__cxa_atexit`. E2735 records the same call from
`0x63614734`.

### 3.4 `0x63ab6450(fn, arg, dso)`

1. Calls `0x63abb644(0x6455e558)`. `0x63abb644` is `push {r7}; movs r0, #0; ...; bx
   lr`, so this lock call does nothing in this image.
2. **When `dso` is not 0** (all 21 accessors pass `0x6455e7a0`):
   - allocates 16 bytes with `0x635dd340`. That function calls slot `+0x1AC` of the
     object at word `+0x14` of a table entry; it was not read further;
   - fills the node: `node[4] = fn`, `node[8] = arg`, `node[0xC] = dso`;
   - links it in: `node[0] = *0x644d30f0`, then `*0x644d30f0 = node`;
   - calls `0x63abb644` again and returns 0.
3. **When `dso` is 0:** it first scans a table at `0x643a96bc` of 16-byte entries (up
   to `0x23` entries) for a free entry before taking the same allocation path. This
   branch was read but its slot logic was not traced in full.
4. **When the allocation fails:** it calls `0x63abb644` and returns -1.

So each accessor's first call adds its object's destructor to the exit list headed by
`0x644d30f0`. This matches `__cxa_atexit`.

### 3.5 Why these are in shard 1A

None of the 21 bodies loads, stores or computes a hardware address. All six literals
of each function are small PC-relative offsets. The shard model assigns them to 1A
anyway, because the E0759 index lists one "MMIO" address for each of them, for example
`0xF223FE23` (page `0xF223F000`) for `0x635dece8` and `0xF0029301` for `0x639e9730`.

These addresses are not loaded by any instruction of the body. In 20 of the 21
functions they also do not appear anywhere in the index span as 32-bit words, aligned
or not. For `0x6362267c` the word is at offset `0x68`, inside the next function's code,
which its 100-byte index span covers. They are artifacts of the MMIO pass of the
indexer that built the E0759 index.

The index was rebuilt from the same image with the indexer on main (`c448938f`, the
E4000 scanner) into a scratch directory, and the same ownership model was run on it:

| Index | `mmio_ref` rows for the 21 | Owner of the 21 | Functions owned by 1A | ... by 1C |
| --- | ---: | --- | ---: | ---: |
| E0759 build used here | 21 | 1A | 226 | 336 |
| rebuilt with the E4000 scanner | 0 | 9R | 56 | 8 |

The tracked shard totals (1A `226`, 1C `336`) match the first row. So under the current
indexer, these 21 functions, and most of the other 1A and 1C functions, belong to 9R.
This record grades them where the tracked shard counts them, in 1A. The `functions`
metric is a sum over all shards, so the overall figure does not depend on the shard.
Regenerating the shard function totals with the current indexer is a separate,
maintainer-level change and is not done here.

## 4. Shard changes

| Shard | Item | Change |
| --- | --- | --- |
| 1A | the 21 accessors of 3.2 | `UNMAPPED` -> `DECOMPILED` (read in full) |
| 1A | function counts | unmapped 189 -> 168, decompiled 1 -> 22 |

Before promoting, `git grep` over the whole tree at `c448938f` searched for the 21
addresses, the class names of 3.2, `0x63ab27c4` and `0x63ab6450`.

- **The 21 addresses** appear only in the generated contract ledgers
  `docs/avcam-map/dag-functions-*.jsonl`, `linked-*.jsonl` and `linked-v*-*.jsonl`.
  There they are named as a `direct_callees` entry or as the `caller` of an
  `entry_witness` for other functions. No ledger row has one of them as its own `va`.
- **The class names** appear nowhere, except `CdCtrlIf`: it is named in E0764, E1933
  and the S2A and S9R shard notes, as a source-file or class name in log strings.
- **`0x63ab27c4` and `0x63ab6450`** appear in E2715, E2735, the S1A shard note and the
  ledgers. E2735 calls `0x63ab27c4` a swap-and-branch to `0x63ab6450`. E2715 lists the
  body of `0x63ab6450` as not established.

## 5. Verification

```powershell
.\venv\Scripts\python.exe -m tools.research.avcam_dashboard --check --out docs/avcam-map
.\venv\Scripts\python.exe -m tools.research.knowledge_map build
.\venv\Scripts\python.exe -m tools.research.knowledge_map check
.\venv\Scripts\python.exe -m tools.research.ci_check --summary
```

Results are recorded in the pull request.

## 6. Inference and limits

- Observed: every instruction, literal, slot value, RTTI string and call count above.
- Inferred:
  - the C++ reading (function-local static, `__aeabi_atexit`, `__cxa_atexit`), from the
    code shape and argument order;
  - that the `0x6455e7a0` word is the module's `__dso_handle`, from its use as the
    third argument everywhere.
- Not read: the non-trivial constructors and destructors beyond their vtable stores,
  `0x635dd340`'s allocator, and the classes' methods.
- Not established:
  - when the exit list at `0x644d30f0` is run, if ever;
  - who calls the six accessors that have no index caller.
- The other 315 matching accessors (288 in 9R, 21 in 1C, 3 in 2F, and 1 each in 1B, 2C
  and 2B) are not graded here.

## 7. Next boundary

Grade the 21 matching accessors in 1C with the same check. Then use the RTTI names of
3.2 to name the classes' method tables (for example `AdfSystemSoundPath`, `AbbSysnd`).
