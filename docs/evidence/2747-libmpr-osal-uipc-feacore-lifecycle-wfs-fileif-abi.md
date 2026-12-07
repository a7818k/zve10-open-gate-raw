# E2747 - libmpr.so ABI: the OSAL/UIPC bridge, the FeaIf/FeaCore request lifecycle and the WFS/MprFileIf I/O contract

2026-11-30. Offline analysis of one shared object from the packaged ILCE-6400 2.00 updater. No camera, USB or network access. This record decodes three `libmpr.so` ABI items from their exported (or census-found) entries, with exact addresses, and replays their code paths in Unicorn as original instructions. Every call that leaves the library is an import stop.

| Item (shard) | Old | New | One-line evidence |
| --- | --- | --- | --- |
| `osal-uipc-bridge` (M1A) | UNMAPPED | DECOMPILED | Census: 14 `osal_*` imports, 128 call sites, 45 function rows, all sites reached by recursive descent; no other branch encoding, relocation or data word refers to an `osal_*` PLT entry; the 90 queue-id literal loads carry no relocation. Seven wrapper families are decoded, with their queue ids and message layouts. 23 replays over 14 wrapper rows run to an import stop or a return. DECOMPILED covers the libmpr.so side only; the av-cam.bin end is not established. |
| `fea-core-lifecycle` (M1B) | LOCATED | DECOMPILED | Decode of FeaCore construction (`0x51b698`) and destruction (`0x51b374`), and of the path MprIf facade -> FeaIf (API-class locks, accept, stage, post) -> FeaCore ring queue -> core thread -> API dispatcher -> handler. Replays cover the 220-case accept matrix, five facade calls, one core-thread step and four handler paths. |
| `wfs-fsys-io-contract` (M1C) | LOCATED | DECOMPILED | Device-name factory (6 replays), check tables (complete enumeration), `CanAccess`, `ChangeSeparator`, `SyncIfNeeded`, `DeleteUtilityFile`, and the MprFileIf registry (`Init`, `RegisterMMgrIf`, `ClearRegisteredMMgrIf`). Path routing and the MMgr virtual slot of each of 18 file operations are replayed. |

The three optional DECOMPILED items (`mpr-if-command-bus`, `tkhd-stsd-writer-abi`, `ifo-metadata-abi`) were not attempted. They are unchanged.

## 1. Inputs and tools

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libmpr.so` (ELF32 LE ARM, `ET_DYN`, Thumb-2) | 12,740,352 | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `nflasha15_unpacked/lib/libosal_uipc.so` (provider of 9 of the imports; read for its exports and for the code of `osal_snd_sync_direct` `0x4134` and `u_osal_snd_sync_direct` `0x26a8`) | 26,692 | `b6ded35add9582413b401cf4db78ec2c9a201b632e78c2731d6bbb379249b3eb` |
| `nflasha15_unpacked/lib/libosal_utm.so` (provider of 5 of the imports, read for exports only) | 4,900 | `dcdb2ac0cae38fe6a1960e3bc9d9aca9cfdf117068db06fecf76ffbaab1023e8` |
| map index `libmpr_indexer build` | 37,576 function rows | `meta.image_sha256` equals the libmpr.so pin |

Tools: Python 3.14.5, Capstone 5.0.7, Unicorn 2.1.4. The new tool is `tools/research/libmpr_abi_replay.py`. Unit tests are in `tests/test_libmpr_abi_replay.py`; they use synthetic bytes, and a firmware class runs only when `BIONZ_LIBMPR_SO` names the pinned file.

### Replay rules

- **Load.** `PT_LOAD` segments are mapped at their link addresses (load base 0). `R_ARM_RELATIVE` words stay as they are. A symbol relocation to an undefined import gets a recording stop address.
- **Import stops.** A call through `.plt` reaches either the ARM stub or the 4-byte Thumb `bx pc` veneer in front of it (48 veneers in this image). Either one is an *import stop*: the call is recorded with the first stack words, 32 bytes behind every argument that points to stack or heap, and r0-r3 as raw registers. The exception is `osal_snd_sync_direct`, which is recorded with only the two arguments its provider code reads (section 2.2). Unless the scenario's policy names the import, the replay stops there.
- **Caller-saved registers.** After a served import or constructed slot, r1-r3 and r12 hold the marker `0xcccccccc`: under the AAPCS a callee does not preserve them, so a value left over from a host model can never pass for an argument of the next recorded call. Served internal stops (the logger elisions) do not set the marker, because caller and callee are in one image.
- **Policy entries.** A policy entry is a *labelled constructed result*. The labels are of two kinds:
  - `constructed ...` (an OSAL or pthread status, a fresh heap block, a constructed object address);
  - `host model of libc/libgcc ...` (memcpy, memset, strlen, strcmp, strncmp, `__aeabi_uidivmod`).
  Every label a replay used is listed in its `constructed` field. This includes each of the 6 factory calls, the 9 `CanAccess` probes and the 220 accept-matrix cases. Logger elisions are labelled `logger elided`; they are listed in section 4.2.
- **Internal stops.** A blocking wait (`0x721da6`) and the entries of out-of-scope classes (`MMgrMbpAcsr` at `0x7c7cd4` and `0x7c7d54`) are internal stops.
- **Constructed state.** It is listed per scenario. It only places objects (a FeaCore with its real vtable, an MMgr whose virtuals are recording slots) or selects a path.

Because constructed callee results are used, nothing here meets the SPEC_READY bar. All three items are graded DECOMPILED.

## 2. M1A `osal-uipc-bridge`: Linux user-space OSAL/UIPC message bridge

### 2.1 Imports, providers and call sites (complete enumeration)

`libmpr.so` imports 14 OSAL functions:

- 9 from `libosal_uipc.so`: `osal_dynamic_id`, `osal_free_msg`, `osal_rcv_msg_tmo`, `osal_reg_msg_queue_cb`, `osal_snd_msg`, `osal_snd_sync_direct`, `osal_snd_sync_msg`, `osal_unreg_msg_queue_cb`, `osal_valloc_msg_wait`;
- 5 from `libosal_utm.so`: `osal_create_waitable_thread`, `osal_exit_thread`, `osal_set_cpu`, `osal_thread_id`, `osal_wait_thread_exit`.

Neither library is in libmpr.so's `DT_NEEDED` closure. In `import-providers.json` these entries are `null`; E2741 found them defined by exactly one library outside the closure. The census scanned every halfword of `.text` for `BL`, `BLX #imm` and `B.W` (T4) encodings. A `BLX` counts only when it reaches an ARM stub; a `BL` or `B.W` counts only when it reaches a Thumb veneer. The same census audits the other ways to reach these imports, and finds none:

- no `B<c>.W` (T3), `B<c>` (T1) or `B` (T2) at any halfword of `.text` targets an `osal_*` stub or veneer;
- the 14 symbols carry only `R_ARM_JUMP_SLOT` relocations, so no GOT-loaded function pointer exists;
- no aligned word of any `PT_LOAD` file image equals an `osal_*` PLT address, with or without bit 0.

A control run of the same audit over all imports does find references (1,309 non-`JUMP_SLOT` relocations and 3 such words), so the audit can detect them.

| Import | PLT stub (veneer) | Call sites |
| --- | --- | ---: |
| `osal_snd_sync_direct` | `0x191ccc` | 22 |
| `osal_snd_sync_msg` | `0x19201c` | 10 |
| `osal_reg_msg_queue_cb` | `0x192548` | 3 |
| `osal_wait_thread_exit` | `0x19273c` (`0x192738`) | 1 |
| `osal_valloc_msg_wait` | `0x1928e8` | 26 |
| `osal_dynamic_id` | `0x192b1c` | 15 |
| `osal_exit_thread` | `0x192d80` (`0x192d7c`) | 1 |
| `osal_free_msg` | `0x192fa8` (`0x192fa4`) | 22 |
| `osal_unreg_msg_queue_cb` | `0x192fc0` | 2 |
| `osal_thread_id` | `0x1930a8` | 2 |
| `osal_rcv_msg_tmo` | `0x1930b4` | 6 |
| `osal_create_waitable_thread` | `0x19316c` | 1 |
| `osal_set_cpu` | `0x1932ec` | 1 |
| `osal_snd_msg` | `0x193454` | 16 |
| **total** | | **128 sites in 45 function rows** |

Each site was checked by recursive descent (fall-through, conditional and unconditional branches, `CBZ`/`CBNZ`) inside its index row:

- 122 sites are reached from the row start;
- the other 6 are in row `0x7199f4`. That row holds a second function at `0x719b58`, which has no `.ARM.exidx` start of its own and is entered by `BL` from `0x719ed4`. The 6 sites are reached from that entry.

No site is unreached and no row has an open `TBB`/`TBH` table.

The census also checks the queue ids used below (tool constant `QUEUE_IDS`, the 16 destination queues of section 2.2):

- it decodes every instruction reached in the 45 rows and finds 309 `LDR rX,[pc,#imm]` literal loads;
- 90 of them load one of the 16 ids, and each id has at least one such site;
- none of these 90 literal words carries a dynamic relocation, so the ids are absolute constants and not pointers.

This matters because three of them lie inside `.rodata` (`0x00a00214`, `0x00a08216`, `0x00af816f`).

### 2.2 Wrapper families (decoded)

| Family | Rows | Destination queue | Contract (decoded) |
| --- | --- | --- | --- |
| Request/reply over a private reply queue | `0x718db0` `Mem_DmmAccess` `SendAndReceiveDmmMsg`; `0x7195e0` `SacLib::CallSaLoad`, `0x71980c` `CallSaUnload`, `0x7199f4` `CallSaMakeMMUParam`, `0x719b58` `CallSaConvMemAXIAddr` (the second function in row `0x7199f4`), `0x71a098` `CallSaTransfer` | `0x0061003c` (DMM), `0x00930101` (SacLib) | `osal_dynamic_id(0x2a, 0x3c, &rq)` allocates a reply queue. `osal_valloc_msg_wait(dest, &m, n, 1)` follows; the request is copied into `m` and `rq` is stored at `m-4`. Then `osal_snd_msg(dest, m)`, `osal_rcv_msg_tmo(rq, &r, -1)`, `osal_free_msg(rq, r)` and `osal_dynamic_id(0x4a, 0, rq)`, which releases the queue (type bit `0x40`, as in E0022). DMM: n = `0x18`. The reply error is the s16 at `r+2`; nonzero goes through `0x718d8c`. A reply count at `r+8` gives a copy of `(count+2)*8` bytes into a new buffer. |
| Synchronous direct call | `0x33ab0c`, `0x3449dc`, `0x6cec0c`, `0x711194`, `0x71c744`, `0x71cd1c` (`0x910042`); `0x7111ec` (`0x910041`); `0x51b374` FeaCore destructor, `0x51b698` FeaCore constructor, `0x51c4fc` (`0x910040`); `0x4a70e4`, `0x71c790` (`0x0090013d`); `0x7272bc`, `0x727480` `UpmCtrl::SetFullPower` / `SetHalfPower` (`0x00920277`) | as listed | A stack block is zeroed and its word `+0` is set to its own size (`0x20` or `0x28`). `osal_snd_sync_direct(q, block)` takes two arguments; the reply is read back from the same block. In the provider (libosal_uipc.so `0x4134`), a null block or a size word of `0x10` or less returns `0xfffffc00`. For a queue without bit 15 (every queue here), it calls `u_osal_snd_sync_direct` `0x26a8`, which passes only `{queue, block}` to ioctl `0x80000006` (E0018). r2 is not an argument: the provider overwrites it at `0x41a2` and `0x26ae` before any read, and in the callers r2 holds only the earlier `memset` length (`0x33ab24`, `0x7111fc`, `0x72730c`). `0x33ab0c` copies the u64 at `+0x18` to `*r0` and returns the OSAL status, or the reply word `+0x14` when the status is 0; it returns `0xfffffc00` for a null `r0`. `SetFullPower` sends `{+0 0x20, +0x10 0x00920114, +0x14 = UPM reply queue}`. |
| Log records | `0x33ab64`, `0x344a34`, `0x6cec64` (`0x008f013a`, fallback `0x008f0313`); `0x504af8`, `0x506974`, `0x721dec` (`0x008f0139`); `0x277c0c` (`0x008f013a`, synchronous) | as listed | `0x33ab64(text, len)`: `valloc(0x8f013a, len+0x20, 0)`. Header `{u16 2, u16 0x3c, u32 0, u32 len}`, a u64 timestamp at `+0x10` (from `0x33ab0c`), text at `+0x18`, then `snd_msg(0x8f013a)`. If the allocation or the send fails it falls back to `valloc(0x8f0313, 0x20)` with type `0xf`, then `snd_sync_msg` and `free_msg`. `0x504af8(id, w, h, fmt, ...)`: `valloc(0x8f0139, 0x9a, 0)`. Message `{u16 1, u16 id, u32 w, u64 timestamp (0x910042 reply +0x18), u16 h, u16 len+1, text}`; `vsnprintf` is capped at 0x80; `m-4 = 0x8f0139`; then `snd_msg`. This is the same three-call shape as the av-cam.bin logger of E1905 and E1908. |
| Query (allocate, synchronous send, free) | `0x4ff1c4`, `0x4ff2a8` `MovieRecEtcGpsLogMgr` (`0x00a00214`, `OSAL_MSGQ_GID_GPS_GET`); `0x4fff80`, `0x503450` (`0x00a08216`, `OSAL_MSGQ_LID_GPS_GET`); `0x505fe8` `MovieRecEtcHLMetaInfoMgr` (`0x019c0506`, `OSAL_MSGQ_GID_META_SUPPLIER`); `0x7a0090` (`0x00af816f`) | as listed | `valloc(q, n, 1)`, then `snd_sync_msg(q, m)`, then the reply is read in place and `free_msg`. The queue names are the row's own log strings. `0x7a0090` first takes a reply id (`osal_dynamic_id(0x29, 0x3c)`) and writes `{u32 0x11002, u16 1, u16 0x18, u32 0x1000, u32 0}`. |
| Codec driver messages | `0x361058` "MsgSnd" (`0x0055001f`); `0x361128` "MsgRcv" (`0x00c70047`); `0x3571f0`, `0x35ae74` (`0x0055001f`); `0x35b890` (frees on `0x00c70047`) | as listed | `valloc(q, 0x24, 1)`, a 0x24-byte message, then `snd_msg`. The replies arrive through callback `0x35b891` (section 2.3). |
| Callback registration | `0x360104` (callback `0x35b891`); FeaCore constructor `0x51b698` (callback `0x51b2b9`, the `[UTIMER]` receiver, census row `0x51b2b8`) with FeaCore destructor `0x51b374` (unregister), both in section 3.1; `0x727250` (callback `0x727225` on a dynamic queue) | - | `osal_reg_msg_queue_cb(q, &out, cb, arg)`. Each callback address is an `R_ARM_RELATIVE` literal word: `0x35b891` at `0x360294`, `0x51b2b9` at `0x51ba88`, `0x727225` at `0x7272b8`. `0x727250` allocates the UPM reply queue with `osal_dynamic_id(0x2a, 0x3c, &0xce9e4c)` and registers `0x727225` on it. `0x727224` frees each received message on that queue. |
| Threads | `0x721a10` (create), `0x720cbe` (trampoline), `0x721a64` (join), `0x721a76` (id) | - | `osal_create_waitable_thread(&blk, &obj[4], ...)` with `blk = {name (table 0xb5b338, 20-byte rows, name at +0xc; "dummy" fallback), obj[0xc], 0x720cbf, obj, u16 0x3c, cpu (obj[0x10] only when obj[0xc]==4)}`. The trampoline registers the thread (`0x8e84a8`), then calls `osal_thread_id`, `osal_set_cpu(tid, obj[0x14])`, `obj[0x18](obj[0x1c])` and finally tail-calls `osal_exit_thread`. |

Where these rows have no dynsym name, the names above come from log strings referenced by the function's own code through `R_ARM_RELATIVE` literal words, not from symbols:

- `[Mem_DmmAccess][SendAndReceiveDmmMsg]` (`0xad0b38`);
- `SacLib::CallSaLoad()` (`0xad0e5d`), `CallSaUnload()` (`0xad0ff8`), `CallSaMakeMMUParam()` (`0xad1181`), `CallSaConvMemAXIAddr()` (`0xad12b2`), `CallSaTransfer()` (`0xad1742`);
- `[UpmCtrl] SetFullPower` (`0xad431a`), `[UpmCtrl] SetHalfPower` (`0xad441c`);
- `MovieRecEtcGpsLogMgr::IsGpsPowerOn()` (`0xa2f6dc`), `MovieRecEtcGpsLogMgr::GetGpsLogFormatInfoFromGpsSubsystem()` (`0xa2f793`), `MovieRecEtcGpsLogMgr::GetGpsInfoFromGpsSubsystem()` (`0xa2fc25`), `MovieRecEtcGpsMgr::GetGpsInfo()` (`0xa30966`), `MovieRecEtcHLMetaInfoMgr::GetAndSetHLMetaInfo()` (`0xa318dd`);
- `MsgSnd : [MsgID] ...` (`0x9aec25`), `MsgRcv : [MsgID] ...` (`0x9aec80`);
- `MMgrMbpAcsr mbpMifFSwfsSync.` (`0xb1397a`) and `MMgrMbpAcsr mbpMifFSwfsFileDelete.` (`0xb13997`), used in section 4.

The FeaCore constructor and destructor and the FeaIf constructor of section 3.1 are identified through the vptr each one stores or occupies (typeinfo name strings `7FeaCore` and `5FeaIf`).

### 2.3 Replays (23 scenarios over 14 wrapper rows)

| Scenario | Policy | Observation |
| --- | --- | --- |
| `0x718db0` strict | none | Stops at `osal_dynamic_id(0x2a, 0x3c, sp+4)`. |
| `0x718db0` round trip | constructed OSAL results, host memcpy | Sequence: `dynamic_id` -> `valloc(0x61003c, 0x18, 1)` -> memcpy -> `snd_msg(0x61003c)`, with the message starting `01100080`+request (the reply queue `0x80001001` at `m-4`) -> `rcv_msg_tmo(0x80001001, -1)` -> `free_msg(0x80001001, reply)` -> `dynamic_id(0x4a, 0, 0x80001001)`. Returns 0. With reply error `-3` it returns `0x20000003`. |
| `0x7195e0` strict | none | Stops at `osal_dynamic_id(0x2a, 0x3c, ...)`. |
| `0x7272bc` `SetFullPower` | constructed UPM handle `0x00abcd01`, uncontended locks | Strict: stops at `osal_snd_sync_direct(0x920277, blk)`, with `blk = 20000000 00000000 00000000 00000000 14019200 01cdab00 ...` (`+0` size `0x20`, `+0x10` command `0x00920114`, `+0x14` the handle). With reply word `+0x1c = 0` it takes the "already full power" path and returns 0. With handle 0 it reaches the logger `0x7cce48` (stop). |
| `0x33ab0c` | none | `r0 = 0` returns `0xfffffc00`; otherwise it stops at `osal_snd_sync_direct(0x910042, blk)` with block size word `0x20`. |
| `0x33ab64` | none / constructed | Null returns `0xfffffc00`. Strict stops at `valloc(0x8f013a, 0x30, 0)`. Constructed: the sent record is `02003c00 00000000 10000000 ...` followed by the 16 text bytes at `+0x18`. |
| `0x504af8` | none / constructed | Strict stops at `valloc(0x8f0139, 0x9a, 0)`. Constructed: `01003412 bc9a7856 <u64 time> 7700 0100 0a00`, with `m-4 = 0x8f0139`. |
| `0x721dec`, `0x4ff1c4`, `0x505fe8`, `0x361058`, `0x361128`, `0x7111ec`, `0x721a10` | none | First import stops, respectively: `valloc(0x8f0139, 0x9a, 0)`; `valloc(0xa00214, 0x5b0, 1)`; `valloc(0x19c0506, 0x2c, 1)`; `valloc(0x55001f, 0x24, 1)`; `valloc(0xc70047, 0x24, 1)`; `snd_sync_direct(0x910041, blk)` with block size word `0x28`; `osal_create_waitable_thread` with the block above. |
| `0x727250` | constructed `new`, mutex/cond init, `dynamic_id = 0x80001002` | Stops at `osal_reg_msg_queue_cb(0x80001002, sp+4, 0x727225, 0)`. `*(0xce9e4c) = 0x80001002`. |

### 2.4 Where the queues go (cited, not re-derived here)

| Fact | Evidence |
| --- | --- |
| The user-space OSAL calls are `ioctl`s on `/dev/uipc` (`osal_uipc.ko`): `valloc 0x8000000a`, `snd_sync 0x80000005`, `snd_sync_direct 0x80000006`, `rcv 0x80000007`, `free 0x8000000b`, `dynamic_id 0x8000000c`. | E0017, E0018, E0021, E0022 |
| av-cam.bin's own OSAL calls dispatch through the `osal_uipc.ko` service table; there is no shared ring. | E1880, E1910 |
| Queue `0x8f013a` is the log queue served by `osal_ulogio.ko`. The av-cam.bin logger uses the same `valloc(0x8f013a)` + `sync_direct(0x910042)` + `snd_msg` shape. | E0525, E1905, E1908 |
| `0x910040/41/42` are `utimer.ko` services. | E9215 |
| Queue `0x0061003c` is the DMM request queue. im.elf's `ma_dmm_open_send_recv` allocates a 0x18-byte message on it with flag 1 (E0046). E0532 adds a reply queue written at message-4 and released with `osal_dynamic_id` type `0x4a`, as here. The request field contents are not compared. | E0046, E0532 |
| av-cam.bin code (`IMLDECSTAT`) also uses `0x0061003c` synchronously. | E5003 |

This record does not establish which side serves `0x0061003c`, `0x00930101`, `0x00920277`, `0x0055001f`, `0x00c70047`, `0x00a00214`, `0x00a08216`, `0x019c0506`, `0x0090013d` or `0x00af816f`. In particular it does not establish that any of them is served by av-cam.bin.

**What would raise this item to SPEC_READY.** A linked replay of libmpr.so, `libosal_uipc.so` (real code, not constructed results) and `osal_uipc.ko`, in the manner of E5003 and E6005, plus the consumer of at least the DMM and SacLib queues.

## 3. M1B `fea-core-lifecycle`: FeaIf / FeaCore enter-rec, pre-proc and teardown

### 3.1 Decoded path

1. **MprIf facade.**
   - It logs the API id through `MprIfLog::AsyncApiCall` (`0x8827be`; EnterRec uses the template instance `MprIfLog::AsyncApiCall<unsigned short>` `0x882a48`). That log is itself a UIPC record (`0x6cec64`: `valloc(0x8f013a, 0x2c)`, `sync_direct(0x910042)`, `snd_msg`).
   - It then enters FeaIf. EnterRec, PreRecStart and both ExitRec facades do this by a tail branch (`B.W`). PostRecStop uses `bl #0x552ac0` instead, passing a stack `PostRecStopParam` whose first byte is 0 (`strb` at `0x89bd5a`).

   | Facade | Address | API id | FeaIf target |
   | --- | --- | --- | --- |
   | `MprIf::EnterRec(EnterRecParam*, n, m)` | `0x8a1304` | `0x4000000c` (when byte `[this+4]` is set, it writes 1 to byte `param+0x18`, the same byte, `n` times) | `0x5533d8` |
   | `MprIf::PreRecStart` | `0x89bce8` | `0x40000098` (test override: when byte `[this+0x18]` is set by `MprIf::testPreRecStartEnable` `0x899b88`, it forces OUCrank 1, buffering 0, frame rate `[this+0x1c]` and imaging rate u16 `[this+0x20]`) | `0x552dac` |
   | `MprIf::ExitRec(ExitRecParam*, n)` | `0x89bc68` | `0x4000000d` | `0x553290` |
   | `MprIf::ExitRec()` | `0x89bc4c` | `0x4000000d` | `0x553370` |
   | `MprIf::PostRecStop` | `0x89bd44` | `0x40000099` | `0x552ac0` |

2. **FeaIf common shape** (`0x5533d8`, `0x552dac`, `0x553290`, `0x552ac0`):
   1. An optional trace runs when byte `0xcef2dd` is set; it is in `.bss`, so it is 0 at load.
   2. `0x54b878(this, api)` takes the API-class locks. It first calls `UpmCtrl::SetFullPower` (`0x7272bc`). It then locks the mutex wrappers at `this+8`, `+0x24`, `+0x40`, `+0x5c` and `+0x78` by API class, tested in this order:
      - `0x40000012`: `+8`;
      - `0x40000011`: `+0x24`, `+0x40`, `+0x78`;
      - `0x40000077`: `+0x24`, `+0x40`;
      - `0x40000084`: `+0x5c`, `+0x78`;
      - `0x4100004e`, `0x4100004f`, `0x4100005e`, `0x4100008d`: all five;
      - `0x40000023`, `0x4000007c`: `+0x78`;
      - `0x40000001..0x400000a1` and `0x4f000001` (this covers EnterRec, ExitRec, PreRecStart and PostRecStop): all five;
      - any other id takes no lock.

      `0x54b9cc` releases with the same classes and then tail-calls `UpmCtrl::SetHalfPower` on every path, mirroring the unconditional `SetFullPower`:
      - every class path joins at the last unlock `bl` at `0x54bad0`;
      - then `0x54bad4` is `pop.w {r4, r5, r7, lr}` and `0x54bad8` is `b.w #0x727480` (`SetHalfPower`, entry `push {r4, r5, r6, r7, lr}`);
      - the no-lock path reaches the `pop.w` by `bne #0x54bad4` at `0x54ba8a`.
   3. Accept: `core = [this+4]`, then `core->vtbl[+0x18](api)`. If it returns 0, the path is `MprIfLog::AsyncApiDone(api, 9)`, then `0x54b9cc`, and the call returns 9.
   4. Stage: `0x51bc08(core, payload, size, &out, 0)` copies the payload to `[core+0xc0]` and sets `[core+0xb8] = 1`, `[core+0xb9] = flag`, `out = 0`. Payload sizes:
      - EnterRec: `0x39c` (u8 valid flag, set when `1 <= n <= 4`; up to four 0xe4-byte `EnterRecParam` at `+4`; `n` at `+0x394`; `m` at `+0x398`). When any parameter's content type is a movie (`FeaCore::IsContentTypeMovie` `0x51c284`), the same block is also copied to `[core+0x234]` (`0x51bd80`);
      - PreRecStart: `0x18` (api, 0x14-byte parameter);
      - ExitRec: `0x24` (n 8-byte entries, n);
      - PostRecStop: 8.
   5. Post: `core->vtbl[+0x20](api, &out, 4)`. The FeaIf call returns 0 whatever the post returns.
   6. A null parameter returns 5.
3. **FeaCore.**
   - The vtable's address point is `0xa35e18`. Its words start at `0xa35e10`, and dynsym has no `_ZTV7FeaCore` symbol.
   - Word `0xa35e14` points to the typeinfo at `0xa35e48`, a `__si_class_type_info` whose name string is `7FeaCore`. Dynsym has no `_ZTI7FeaCore` symbol either.

   Every slot word is an `R_ARM_RELATIVE` literal word:

   | Slot | Function |
   | --- | --- |
   | `+0x00` | `0x51b374`, D1 destructor (below) |
   | `+0x04` | `0x51b454`, D0 destructor: calls `0x51b374`, then `operator delete` |
   | `+0x08` | `0x51b0c2` (stores a callback triple at `[+0x10..+0x18]`; needs state `[+0x2bc] == 2`, else returns `0xa`; a null callback returns 5) |
   | `+0x0c` | `0x51b0e4` (registers the done-callback triple at `0xca3d0c`; needs state `[+0x2bc] == 2`, else returns `0xa`; a null callback returns 5) |
   | `+0x10` | `0x51acfc` (returns 1 when a done callback is registered, `[0xca3d0c] != 0`, else 0; reads no object field) |
   | `+0x14` | `0x51ad10` (returns the ready byte `[+0x1c]`) |
   | `+0x18` | `0x51b158` accept |
   | `+0x1c` | `0x51b468` reply |
   | `+0x20` | `0x51b108` post |
   | `+0x24` | `0x51bf6c` thread step |
   | `+0x28` | `0x51c54c` API dispatcher |
   | `+0x2c` | `0x51e620` internal events |

   - **Construction.** FeaIf's constructor (row `0x549a8c`; it stores the vptr `0xa3cb00`, whose typeinfo name string is `5FeaIf`) does `operator new(0x308f8)` at `0x549a9e`. It calls the FeaCore constructor `0x51b698` by `BL` at `0x549aa4` (the only `BL` to it in a halfword scan of `.text`) and stores the object at `[FeaIf+4]`.
     - `0x51b698` calls the base constructor `0x51ae58`, stores the vptr `0xa35e18` (`0x51b6aa`) and initialises its members. The member layout is not described here.
     - It then sets up a timer on the utimer.ko queue `0x910040` with 0x30-byte `osal_snd_sync_direct` blocks:
       1. It sends `{+0 0x30, +0x10 0}` (`0x51b9ae`). The reply carries a status at `+0x14`, a timer id at `+0x18` and a queue at `+0x20`. A failed send or a nonzero status skips steps 2 to 4.
       2. It calls `osal_reg_msg_queue_cb(queue, &handle, 0x51b2b9, 0)` (`0x51b9dc`).
       3. When that returns 0, it sends `{+0 0x30, +0x10 1, +0x18 id, +0x20 0x51e32d, +0x24 this, +0x28 handle}` (`0x51ba0e`). When the send and the reply status are both 0, it writes `[this+0x3898] = id` and byte `[this+0x3894] = 1`.
       4. Otherwise it calls `osal_unreg_msg_queue_cb(queue, handle)` (`0x51ba2a`; only when step 2 succeeded) and sends `{+0 0x30, +0x10 5, +0x18 id}` (`0x51ba46`).
     - It ends by writing the u64 `0x7a120` (500,000) to `[this+0x38a0]` and 0 to `[this+0x308e4]`.
     - The meaning of the command words 0, 1 and 5 is not established.
   - **Destruction, `0x51b374` (vtable `+0x00`, D1).** It writes the vptr `0xa35e18`. When byte `[this+0x3894]` is set, it releases the timer:
     1. It sends `{+0 0x30, +0x10 4, +0x18 [this+0x3898]}` to `0x910040` (`0x51b3a4`).
     2. When that send and its reply status are both 0, it calls `osal_unreg_msg_queue_cb` with the reply words `+0x20` and `+0x24` (`0x51b3b4`).
     3. When that returns 0, it sends `{+0 0x30, +0x10 5, +0x18 id}` (`0x51b3d8`). When that send and its reply status are both 0, it writes `[this+0x3898] = 0`.
     4. It clears byte `[this+0x3894]`.

     It then:
     - frees `[+0xb4]`, `[+0xbc]`, `[+0xc0]` and `[+0x234]` (`0x2cd1b2`);
     - calls the virtual destructor (vtable `+4`) of the queue object at `[this+0x3864]`, which init creates (below);
     - destroys the member at `this+0x3878` (`0x720ce8`);
     - calls the base destructor `0x51ade8`.
   - **`[UTIMER]` callback `0x51b2b8`** (census row; registered as `0x51b2b9` by step 2 of construction):
     - It reads the sender from the message header word `msg-4` (`0x51b0b8`).
     - For a sender other than `0x910040`, it prints `[UTIMER]ERR! Recv Unknwon UIPC Msg from 0x%x` (`0xa35c00`, sic) and the first 0x18 message bytes. On that path it does not free the message.
     - For `0x910040`, it calls the function word at `msg+0` with r0 = a pointer to a stack copy of `msg+0xc` and r1 = `msg+4`.
     - Then, when the u64 at `msg+0x10` is nonzero, it sends `{+0 0x30, +0x10 2, +0x18 msg+0xc, +0x20 u64 msg+0x10, +0x28 3}` to `0x910040` (`0x51b33a`, one of the row's two census sites).
     - Finally it calls `osal_free_msg(msg+8, msg)` (`0x51b342`, the other site).
     - The constructor's command 1 carries `0x51e32d` and `this` at `+0x20`/`+0x24`. `0x51e32d` calls `0x51af18` with r0 = `0x10e0` and `this` on the stack. That utimer.ko delivers those two words at `msg+0`/`+4` is not established here.
   - **Start, `0x51aea8(core, item)`.** It is called from FeaCore init `0x51ba98` (BL at `0x51baca`), with `item` from `0x51b640` (= max(table `0xa35df4`, `0x340`) = `0x3d4`). Before that call, init sets the state `[+0x2bc] = 2` (`0x51ba9e`) and builds a second 32-slot ring queue, `0x7214a8(operator new(0x98), 0x20, item)`, at `[+0x3864]`. `0x51aea8` creates:
     - `[+0x2c]` an event (0x50 bytes);
     - `[+0x30]` a thread object, whose entry `0x51afad` runs the loop `0x51af7a`;
     - `[+0x34]` a ring queue `0x7214a8(32, item)`: vptr `0xad3358`, capacity `+4`, item size `+8`, head `+0xc`, count `+0x10`, storage `+0x14` (32 x (item+0xc) bytes), mutex `+0x18`, two condition variables.

     It then sets `[+0x38] = 1` and starts the thread through `0x721a10`, which calls `osal_create_waitable_thread`.
   - **Accept `0x51b158`.**
     - It returns 0, after `AsyncApiDone(api, 9)`, when no callback is registered (`[0xca3d0c] == 0`).
     - When the ready byte `[+0x1c]` is nonzero, it accepts.
     - When the ready byte is 0 (a request in progress, current api `[+0x20]`), the decoded code is a whitelist. It compares the api only with `0x40000011`, `0x40000012`, `0x40000023`, `0x40000077`, `0x4000007c` and `0x40000084`, and the current api only with those six and with `0x40000000`. Every pair it does not name reaches the reject block `0x51b28e` (`AsyncApiDone(api, 9)`, return 0).
     - It accepts exactly the pairs listed in the matrix of section 3.2, and logs `MprIfLog::Set` codes 3, 4, 5, 6, `0xf21` or `0xf22` (`0x51b286`) before returning 1.
   - **Post `0x51b108`.** It enqueues `{type 0x100, api, size 4, payload}` with `0x721514(queue, 0x100, api, &out, 4, timeout 0)`. A full queue returns 2 and the post reports 0. On success it sets `[+0x20] = api`, or `0x40000016` for api `0x101..0x102`. It then signals the event: `0x721478` sets `+0x48 = api` and `+0x4c = 1`, but only when `+0x4c` was 0.
   - **Core thread `0x51af7a`.** While `[+0x38]` is set, it waits on the event (`0x721da6`) when the queue is empty and calls `vtbl[+0x24]`. The step `0x51bf6c` dequeues (`0x721788`), passes items of type `0x100` through the pre-filter `0x51d9a8`, and then calls `vtbl[+0x28]` = `0x51c54c`. The dispatcher clears the ready byte (`[+0x1c] = 0`) unless api == `0x203`, then switches on the API id to the handler.
   - **Handler `FeaCore::PreRecStart` `0x532a30`** (the pre-proc step):
     - a null parameter replies 5 through `vtbl[+0x1c](api, &err, 4)`;
     - state `[+0x2bc] == 0xe` sets `[+0x1a8a] = 1` and replies 0;
     - otherwise it calls `MprLib::PreProc` (`0x88045c` -> `MprLibCore::PreProc` `0x87f760`). That maps `{contentType, VResolution, frameRate, quality, OUCrank flags}` through `GetPictureSize`, `GetCodecInfoForCodecDrv` and `GetPictureQualityForCodecDrv`; any failure returns 5. It then sends a codec-driver request (`0x35f64c`, which calls `0x35aed4(0x210, 0x8001, ...)`) to queue `0x55001f` and waits for the reply on an event (`0x721da6`).

       On PreProc success the handler copies the 0x14-byte parameter to `[+0xc8]`, sets `[+0x1a8a]` and `[+0x1a8b]` to 1 and `[+0xc4] = 0x40000098`, and does not reply: the reply comes later, asynchronously. On failure it replies the error.

     Teardown is the same chain with `0x4000000d` (ExitRec) and `0x40000099` (PostRecStop).

### 3.2 Replays

Constructed state, labelled:

- a FeaCore object with the real vtable `0xa35e18`, placed in a 0x4000-byte heap block instead of being built by the constructor `0x51b698` (the real object is 0x308f8 bytes);
- a FeaIf whose `[+4]` is that FeaCore;
- an MprIf whose `[+0]` is that FeaIf;
- a UPM mutex wrapper and handle;
- the staging buffers at `+0xb4`, `+0xbc`, `+0xc0` and `+0x234`, with the sizes FeaCore init `0x51bace..0x51bb16` allocates (`0x1918`, `0x39c`).

The queue, event and thread objects are built by the original `0x51aea8`. Constructed results:

- `operator new`;
- `pthread_mutex_init` and `pthread_cond_init`;
- `pthread_cond_signal`;
- `osal_create_waitable_thread` (the thread is not run);
- uncontended locks;
- OSAL log and time sends;
- host models of libc and of `__aeabi_uidivmod`.

The constructor and destructor of section 3.1 are decoded, not replayed.

| Scenario | Observation |
| --- | --- |
| `0x51b640`, `0x51aea8` | Item size `0x3d4`. `core+0x28..` = `{0x3d4, event, thread, queue, 1}`. Queue words: vptr `0xad3358`, capacity `0x20`, item `0x3d4`, head 0, count 0. |
| `0x51b0e4` | State 2 returns 0 and writes `0xca3d0c`. State 3 returns `0xa`. A null callback returns 5. |
| Accept matrix `0x51b158` | 220 cases = ready {1, 0} x current {idle `0x40000000` + 10 ids} x api {10 ids: `0x0c`, `0x0d`, `0x98`, `0x99`, `0x11` RecStop, `0x12` WriteStill, `0x23` PlayStillSingleByAddress, `0x77` FlushWriteStill, `0x7c` EncodeStill, `0x84` ClearStillCache, all `0x400000xx`}. Ready=1 accepts all 110. Ready=0 accepts only: current idle: `0x12`, `0x23`, `0x77`, `0x7c`; current `0x11`: `0x12`, `0x84`; current `0x12`: `0x11`, `0x23`, `0x7c`, `0x84`; current `0x23`: `0x12`, `0x77`; current `0x77`: `0x23`, `0x7c`, `0x84`; current `0x7c`: `0x12`, `0x77`; current `0x84`: `0x11`, `0x12`, `0x77`. While EnterRec, ExitRec, PreRecStart or PostRecStop is current, none of the 10 tested ids is accepted. By the whitelist decode of section 3.1 this holds for every api id, because none of these four current values is a whitelist constant. With no registered callback the result is 0. Each case records its constructed labels. |
| `MprIf::PreRecStart` `0x89bce8` | Returns 0. Sequence: API log to `0x8f013a` -> `SetFullPower` `sync_direct(0x920277)` -> five class locks -> accept (real `0x51b158`) -> stage (`[core+0xc0]` = `98000040 00200000 03000000 04000000 01000000 00000000`, `b8/b9 = 01 00`) -> post. Queue item `00010000 98000040 04000000 00000000`; event `+0x48/+0x4c = 0x40000098 / 1`; `[+0x20] = 0x40000098`. |
| Core thread step `0x51bf6c` | Dequeues the item (head 1, count 0) and dispatches it through `0x51c54c` (ready byte now 0, current `0x40000098`) into `0x532a30` -> `0x87f760` -> `0x35f64c`. It sends the codec request to `0x55001f` (`00000180 00000000 18000000 00000000 20000000 07000000 00000000 10020000 ...`) and stops at the blocking reply wait `0x721da6`. |
| `EnterRec` `0x8a1304` (n=1) | Returns 0. Stage head `01 000000 01000000 00200000` (valid flag + EnterRecParam). Item `{0x100, 0x4000000c, 4, 0}`. |
| `ExitRec` `0x89bc68` (n=2), `ExitRec()` `0x89bc4c`, `PostRecStop` `0x89bd44` | Each returns 0. Items carry `0x4000000d`, `0x4000000d` and `0x40000099`. The event already pending keeps `+0x48` (`0x721478` writes only when `+0x4c` is 0). |
| `PreRecStart` refused (ready 0, current idle) | Returns 9. Sequence: `AsyncApiDone` log record, five unlocks, `SetHalfPower`. |
| `PreRecStart` with a full queue (count `0x20`) | The facade returns 0 and nothing is enqueued. |
| `0x532a30` direct (reply slot constructed) | Null parameter replies 5. State `0xe` replies 0. Resolution 13 replies 5. A valid parameter stops at the codec reply wait, with `[+0x1a8a]` set. |

What would raise this item to SPEC_READY: the codec-driver reply (`0x55001f` -> callback `0x35b891`) and the asynchronous reply path `0x51b468` -> registered callback, replayed with real producers; and the EnterRec/ExitRec handlers reached through `0x51c54c` with real FeaCore init state instead of constructed placement.

## 4. M1C `wfs-fsys-io-contract`: MMgrWfsFileAccessCtrl / MprFileIf

### 4.1 Decoded contract

- **Factory `MMgrFileAccessCtrl::CreateFileAccessCtrl(dev, mcmd, log)`** (`0x7c68f4`).
  - A null `dev`, `mcmd` or `log` returns 0 (null).
  - It `strcmp`s `dev` (through the in-`.text` wrapper `0x350c3e`, which tail-branches by `B.W` to the `strcmp` PLT veneer `0x192d24`) against `/dev/sxs_blk0`, `/dev/sxs_blk1`, `/dev/mssdadp0` and `/dev/mssdadp1`. A match builds a 0x18-byte `MMgrWfsFileAccessCtrl` (constructor `0x7ca174`, vptr `0xb14c88`); anything else builds `MMgrDfsFileAccessCtrl` (`0x7c3a30`, vptr `0xb12708`).
  - Object layout: `{vptr, Mcmd*, Log*, u32 1, u8 sync-pending, MMgrMbpAcsr* (set by SetFileSystemAcsr 0x7ca002)}`.
- **Vtable `_ZTV21MMgrWfsFileAccessCtrl`** (`0xb14c80`, address point `0xb14c88`). Slots: D1 `0x7ca148`, D0 `0x7ca160`, `SetFileSystemAcsr` `0x7ca002`, `ChangeSeparator` `0x7ca12c`, `CanAccess` `0x7ca118` (slot `+0x10`), `DeleteUtilityFile` `0x7ca05c`, `SyncIfNeeded` `0x7ca00c`. The Dfs vtable `0xb12700` and the base vtable `0xb130b8` were enumerated the same way. The Dfs class inherits `SyncIfNeeded` from the base. The base's `SetFileSystemAcsr`, `ChangeSeparator`, `CanAccess`, `DeleteUtilityFile` and `SyncIfNeeded` are E2743 leaves.
- **`CanAccess(path, kind)`** = base `0x7c6a10` with a table: Wfs `0xb14e1c`, Dfs `0xb123b4`.
  - Rows are 0x104 bytes, `{u32 kind, char prefix[0x100]}`, terminated by kind 1. Complete enumeration: Wfs has one row, `{0, "/General/Sony"}`; Dfs has one row, `{0, "\PRIVATE\PXROOT\General\Sony"}`.
  - A path is accepted (1) when the kind is equal and `strncmp(prefix, path, strlen(prefix)) == 0`.
  - A null path or table logs "Invalid argument" and returns 0.
- **`ChangeSeparator(path)`** (Wfs): base `0x7c69a0` with the characters at `0xb1309a` (`\`) and `0xb12f3e` (`/`). It replaces every `\` in place and returns 0 (null returns `0x31000001`).
- **`SyncIfNeeded(path)`**:
  - null returns `0x31000001`;
  - no MbpAcsr returns `0x31000003`;
  - when the pending byte `+0x10` is set, it clears it and calls `MMgrMbpAcsr::mbpMifFSwfsSync` (`0x7c7cd4`);
  - otherwise it returns 0.
- **`DeleteUtilityFile(a, path, c, trigger)`**:
  - a null `a`, `path` or `c` returns `0x31000001`;
  - no MbpAcsr returns `0x31000003`;
  - `vtbl[+0x10](path, 0)` = 0 logs "Filepath is not permitted" and returns `0x31000003`;
  - trigger 1: pending = 0, passes 1;
  - trigger 2: pending = 1, passes 0;
  - otherwise: pending = 0, passes 0;
  - then `MMgrMbpAcsr::mbpMifFSwfsFileDelete(mbp, a, path, c, t)` (`0x7c7d54`); a nonzero result logs "Delete error".
- **MprFileIf.**
  - The 22 `MprFileIf::*` exports are 12- or 14-byte wrappers that branch to `MprFileIfCore::*`. For example, `Close(void*)` `0x882490` calls `Close(h, false)`.
  - Registry at `0xcef060`: up to 5 x `{MMgr*, HandleList head, tail}`; count at `0xcef0ac`.
  - `Init(list, n)`:
    - `n > 5` returns 5;
    - a null entry returns 5;
    - otherwise each MMgr is `MMgrIf->[+0x24]->vtbl[+0x18]()` (accessor `0x7af0a0`), and a null MMgr returns 8.
  - `RegisterMMgrIf(list, n)` (`0x88252e` -> `MprFileIfCore::RegisterMMgrIf` `0x880714`):
    - It takes the lock object `0xcef168` (`0x72102c`, timeout `0x2710`); a timeout returns 8.
    - When `count + n > 5`, it returns 5 and registers nothing.
    - Otherwise it walks the list: a null entry returns 5, and a null MMgr from `0x7af0a0` returns 8. Each MMgr is appended as `{mmgr, 0, 0}` at row `count`, and `count` is incremented. Entries appended before an error stay registered.
    - It unlocks with `0x7211cc`.
  - `ClearRegisteredMMgrIf(list, n)` (`0x88253a` -> `0x880804`):
    - It takes the same lock; a timeout returns 8.
    - When `n > count`, it returns 5.
    - For each entry, a null entry returns 5 and a null MMgr returns 8. Otherwise it zeroes the first registry row holding that MMgr, moves the later rows down by one 12-byte row, and decrements `count`.
    - The removed row's handle list is dropped without closing its handles.
  - `Sub_FindMMgrIf(path)` (`0x880b74`) matches the MMgr's mount prefix (`0x799454`: `MMgr+0x10`) case-insensitively (`0x725eae`, upper-casing `0x725ddc`) over its full length, and requires `\` or `/` right after it. Otherwise it logs "not full path" or "does not exsit" and returns 5.
  - `Open` calls `MMgr vtbl[+0x2b8](path, mode, &h)`. It then adds a handle cell (`0x880948`, 12 bytes) under the lock object `0xcef0c0` (`0x72102c`, timeout `0x2710`; its mutex is at `0xcef0dc`). If the lock times out (8) or the cell cannot be added, it closes the handle through `+0x2c8` and returns that error.
  - Handle-based calls look the handle up in the lists (`0x881030`).

### 4.2 Replays

Constructed state, labelled: an MMgr whose virtuals are recording slots and whose prefix is `"/mnt/sd"`, plus the MMgrIf accessor returning it. Logger elisions (`0x7871f2`, `0x7870dc`, `0x7cce48`) were needed because the print ring of `0x7cce48` is not initialised in this state. The level bytes `0xc2b9f6`/`0xc2b9fa` are in `.data` and enable the prints.

| Scenario | Observation |
| --- | --- |
| `0x7c68f4` x 6 devices | `sxs_blk0`, `sxs_blk1`, `mssdadp0`, `mssdadp1` give vptr `0xb14c88` (words `884cb100 mcmd log 01000000 00 0`). `mmcblk0` and `sxs_blk2` give `0xb12708`. The `strcmp` count per device is 1, 2, 3, 4, 4 and 4. A null device returns 0. Each call records its labels: host `strcmp`, constructed `operator new`, and the `0x7871f2` logger elision. |
| `CanAccess` `0x7ca118` | 9 cases (3 paths x kinds {0, 2, 3}): only `kind 0` with `/General/SonyX/file` returns 1. The test is a bare prefix match with no separator check, so `/General/SonyX` passes. Null logs and returns 0. Each case records its host `strlen`/`strncmp` labels. |
| `ChangeSeparator` | `A:\DCIM\100MSDCF\DSC0001.JPG` becomes `A:/DCIM/100MSDCF/DSC0001.JPG`; returns 0. |
| `SyncIfNeeded` | Null: `0x31000001`. No MbpAcsr: `0x31000003`. Not pending: 0. Pending: the byte is cleared and the replay stops at `0x7c7cd4`. |
| `DeleteUtilityFile` | Null arguments: `0x31000001`. `/not/listed`: `0x31000003`. `/General/Sony/UTIL.DAT` with trigger 0/1/2/3 stops at `0x7c7d54`, with trigger argument 0/1/0/0 and pending byte 0/0/1/0. |
| `MprFileIfCore::Init` | `n = 6`: 5. Null entry: 5. One MMgr: 0, registry `{mmgr, 0, 0}`, count 1. |
| `Open` | `/mnt/sd/DCIM/100MSDCF/DSC00001.JPG` and `/MNT/SD\DCIM` reach `+0x2b8` with mode 1 and return 0 with handle `0xc0ffee` and a handle cell. `/mnt/sdX/DCIM` and `/mnt/ms/DCIM` return 5. |
| Routing slot per operation | Open `+0x2b8`, Read `+0x2bc`, Seek `+0x2c0`, Close `+0x2c8` (then frees its cell), FindFirst `+0x2cc`, FindNext `+0x2d0`, GetFileSize `+0x2d4`, Access `+0x2d8`, Chmod `+0x2dc`, Fstat `+0x2e0`, Mkdir `+0x2e4`, Mkpath `+0x2e8`, Rename `+0x2ec`, Remove `+0x2f0`, Stat `+0x2f4`, Write `+0x2f8`, WriteAndFlush `+0x2fc`, GetMediaRemainInfo `+0x300`. An unknown handle returns 5. |
| `RegisterMMgrIf`, `ClearRegisteredMMgrIf` (run last) | Register one entry: 0, count 2, row 1 = `{mmgr, 0, 0}`. Clear it: 0, count 1; row 0, which held the open handle list, is removed and the new row moves down. Register with `n = 5`: 5, count unchanged. Clear with `n = 3`: 5. |

What would raise this item to SPEC_READY:

- the concrete MMgr class whose vtable holds these slots, and its WFS media path;
- `MMgrMbpAcsr` sync and delete (`0x7c7cd4`, `0x7c7d54`, with their internal callees `0x7c7a20` and `0x7c7928`) replayed to their imports, and on into `libInfraFsys.so` (in `DT_NEEDED`) if they reach it;
- the factory's caller and its device-name source.

## 5. Not established

- Which process or core serves each libmpr.so destination queue. Section 2.4 cites prior results only for `0x8f013a`, `0x910040..42` and the DMM queue `0x0061003c`. That any queue is served by av-cam.bin itself is not established. The shard title of `osal-uipc-bridge` says "to av-cam.bin"; its DECOMPILED state covers the libmpr.so side only, and the shard item carries a note saying so.
- The meaning of the utimer.ko command words 0, 1, 2, 4 and 5 used by the FeaCore constructor, destructor and `[UTIMER]` callback. Also not established: that utimer.ko delivers the start command's function and argument words at `msg+0`/`+4`, and the meaning of event `0x10e0` passed by `0x51e32d`.
- That the hosting process loads `libosal_uipc.so` and `libosal_utm.so` before libmpr.so. They are outside its `DT_NEEDED` closure (E2741).
- The meaning of the fields of the codec request to `0x55001f`, the SacLib messages and the `0x00920114` UPM command beyond their byte layouts.
- The concrete MMgr subclass and mount prefix used on the camera. `"/mnt/sd"` is constructed.
- Any physical behaviour. Nothing here ran on a camera.

## 6. Reproduce

```sh
PY=python   # Python 3.14.5 with capstone 5.0.7, unicorn 2.1.4
LIB=<extracted updater>/0700_part_image/dev/nflasha15_unpacked/lib
OUT=<scratch dir outside the worktree>
$PY -m tools.research.libmpr_indexer build "$LIB/libmpr.so" --out "$OUT/idx-libmpr"
$PY -m tools.research.libmpr_abi_replay census "$LIB/libmpr.so" --db "$OUT/idx-libmpr/libmpr_map.sqlite" --out "$OUT/census.json"
$PY -m tools.research.libmpr_abi_replay replay "$LIB/libmpr.so" --out "$OUT/replay.json"
BIONZ_LIBMPR_SO="$LIB/libmpr.so" $PY -m unittest tests.test_libmpr_abi_replay
```

- **Census.** The census prints:
  - 14 imports, 128 sites, 45 rows, 0 sites not reached and 0 rows with open tables;
  - 0 other branch encodings, 0 non-`JUMP_SLOT` relocations and 0 words equal to an `osal_*` PLT address;
  - 309 PC-relative literal loads in the rows, 90 queue-id literal sites, 0 of them relocated, 0 queue ids without a site, and 3 queue ids inside `.rodata`.

  The census JSON SHA-256 was `490c985c6caf5692c6fa71762586d9da6042cad4a95af237dc9e9996d7b42931`.
- **Replay.** It runs 85 scenario calls (23 OSAL, 18 FeaCore, 44 WFS), plus the 6 factory calls, the 220-case accept matrix and the 9 `CanAccess` probes. It printed receipt `598a6bbd407a62af27fcccdeb3880e428f54f99c6e3fc7e6f0dd38cfb49b2bb4`. The report file SHA-256 was `3f6aacd1934fe2538b2b3643c35463cfafbb90bd196178e640ef4b38b013ce03`.
- **Repeatability.** Two consecutive runs produced byte-identical reports.
- **Outcomes.** Of the 85 calls: 59 returned, 15 stopped at an import, 8 at an internal stop and 3 at a constructed reply slot. All 6 factory calls, 220 matrix cases and 9 probes returned. None faulted.
- **Tests.** 13 tests pass, including the pinned-firmware class.

## 7. Scope

- **Changed.** The states and evidence of `osal-uipc-bridge`, `fea-core-lifecycle` and `wfs-fsys-io-contract` in `docs/libmpr-map/shards/M1A_*`, `M1B_*` and `M1C_*` (evidence `E2747`), plus a `notes` field on `osal-uipc-bridge` limiting its DECOMPILED state to the libmpr.so side. No export, import, tag or function row changed state.
- **Unchanged.** `mpr-if-command-bus`, `tkhd-stsd-writer-abi` and `ifo-metadata-abi` stay DECOMPILED (E0795).
