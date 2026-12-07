# E8514 - libObj.so shard O2F: the ObjNet factory lifecycles, LkmWIFI's layer-status cache and the SvcCautionIF facade

- **Date:** 2026-12-01
- **Scope:** offline, read-only static decode. Image
  `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`), SHA-256
  `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared object,
  load base 0 (map addresses are file addresses). No camera, USB, SD or emulator
  operation; no bytes were executed.
- **Status:** the fifteen listed exports of shard
  `docs/libobj-map/shards/O2F_usb_ptp_network.json` are `LOCATED` and move to
  `DECOMPILED`; every body was read to its last byte, together with the helpers its
  factory/destructor path reaches (the five class constructors, the virtual deleting
  destructors, the two osal trace emitters, LkmWIFI's status publisher and the
  `SvcCaution` singleton factory). Nothing rises above `DECOMPILED`: no original bytes
  were replayed.
- **Related:** E2742 (shard tag/string table), E2749 (the linked-export ledger rows that
  grade these addresses `LOCATED`), E8507 (the O2A export-promotion precedent and record
  shape), E8502 (the O2E factory precedent).

## 1. The ten `ObjNet*_Create` / `ObjNet*_Destroy` exports

The ten bodies are:

| Export | Address / size | Extent read | Body |
| --- | --- | --- | --- |
| `ObjNetUploader_Create` | `0x002b80f0` / 150 B | `0x002b80f0..0x002b8186` (landing pads `0x002b8154`, `0x002b8160`, `0x002b8168`) | section 2.1 |
| `ObjNetUploader_Destroy` | `0x002b705a` / 30 B | `0x002b705a..0x002b7078` | trace, then slot `+4` if non-NULL |
| `ObjNetMediaServer_Create` | `0x002c8560` / 56 B | `0x002c8560..0x002c8598` (pad `0x002c857c`) | `new(0x268)` + ctor, status 0 |
| `ObjNetMediaServer_Destroy` | `0x002c8598` / 14 B | `0x002c8598..0x002c85a6` | slot `+4` if non-NULL |
| `ObjNetBackupServer_Create` | `0x002dc384` / 194 B | `0x002dc384..0x002dc446` (pads `0x002dc404`, `0x002dc410`, `0x002dc418`) | section 2.2 |
| `ObjNetBackupServer_Destroy` | `0x002dc198` / 48 B | `0x002dc198..0x002dc1c8` | trace in/out, then slot `+4` |
| `ObjNetSetting_Create` | `0x002f4a04` / 54 B | `0x002f4a04..0x002f4a3a` (pad `0x002f4a1c`) | `new(0x44)` + ctor, status untouched |
| `ObjNetSetting_Destroy` | `0x002f4998` / 14 B | `0x002f4998..0x002f49a6` | slot `+4` if non-NULL |
| `ObjNetExternalStreaming_Create` | `0x003163f8` / 54 B | `0x003163f8..0x0031642e` (pad `0x00316412`) | `new(0xc0)` + ctor, status 0 |
| `ObjNetExternalStreaming_Destroy` | `0x0031642e` / 14 B | `0x0031642e..0x0031643c` | slot `+4` if non-NULL |

Every `_Create` has the same shape: `char* p = operator new(N)` (PLT `0x000fd974`),
`ctor(p, ...)`, then a status write through the second argument (only
`ObjNetSetting_Create` leaves that word untouched on success and writes just `1` in its
catch handler); the catch handler at the landing pad does `operator delete(p)` (PLT
`0x000fef74`) and writes a non-zero status. Only
`ObjNetUploader_Create` and `ObjNetBackupServer_Create` look at the message argument; the
other three overwrite `r0` with the allocation size before any use of it, so their first
parameter is dead.

`_Destroy` bodies are 14 B except the two traced ones: `if (p) ((void (**)(void))p)[1]()`,
i.e. **vtable slot `+4`**, the class's virtual deleting destructor `D0`. The five `D0`
bodies are 20 B each and are exactly `D2(this); operator delete(this); return this`:
`0x002b6dc4` (Uploader), `0x002bfc58` (MediaServer), `0x002db400` (BackupServer),
`0x002f4984` (Setting), `0x00314b58` (ExternalStreaming). None of them nulls the caller's
pointer or logs after the delete.

The five constructors and the objects they build (each is reached only from its `_Create`):

| Ctor | Size | Base ctor call | vptr installed | vtable label / typeinfo |
| --- | --- | --- | --- | --- |
| `0x002b7cb8` | 1080 B | `MWF::ObjActiveBase::ObjActiveBase(int, char const*, unsigned int)` PLT `0x00100330` with `(0, "ObjNetUploader" 0x00ee96b4, 0x13f)` at `0x002b7cce` | `0x13316a0` at `0x002b7ce2` | `0x1331698` via GOT `0x0136dec8`; typeinfo `0x1331710` = `N15NetUploaderUser14ObjNetUploaderE` |
| `0x002bfcb4` | 408 B | same, `(7, "ObjNetMediaServer" 0x00eea230, 0x140)` at `0x002bfcca` | `0x1331960` at `0x002bfcde` | `0x1331958` via GOT `0x013703a4`; typeinfo `0x133194c` = `17ObjNetMediaServer` |
| `0x002dc1c8` | 444 B | same, `(0, "ObjNetBackupServer" 0x00ef1d00, 0x144)` at `0x002dc1dc` | `0x1333e98` at `0x002dc1ec` | `0x1333e90` via GOT `0x013707e0`; typeinfo `0x1333e80` = `N19NetBackupServerUser18ObjNetBackupServerE` |
| `0x002f49b8` | 76 B | `MWF::ObjActiveBase::ObjActiveBase(DefObjThread::OBJ_THREAD_PRIORITY, char const*, unsigned int)` PLT `0x000ff2b0` with `(0, "ObjNetSettingMain" 0x00ef427e, 0x292)`, then `SetWaitTime(0xffffffff)` and `StartThread()` (`0x002f49de`, `0x002f49e4`) | `0x13354b0` at `0x002f49dc` | `0x13354a8` via GOT `0x0136f288`; typeinfo `0x1335520` = `N14NetSettingUser13ObjNetSettingE` |
| `0x00315194` | 240 B | `(7, "ObjNetExternalStreaming" 0x00ef783c, 0x175)` at `0x003151a8`, zeroes `[this+0x44]`/`[this+0x48]`, runs member ctors `0x00315186` and `0x00314b6c` | `0x13376c8` at `0x003151be` | `0x13376c0` via GOT `0x0136f29c`; typeinfo `0x1337738` = `23ObjNetExternalStreaming` |

Each vtable label holds `[0] = 0` (offset-to-top), `[1] = &typeinfo`, `[2] = D2`,
`[3] = D0`; the vptr is label `+8`. Only `ObjNetSetting`'s constructor starts the object
thread, so `ObjNetSetting_Create` returns an object that is already running.

### 2.1 `ObjNetUploader_Create(char const* msg, int* status)`

`r6 = msg`, `r4 = status`. It first emits the trace record `(1, 0x31, 1, 0)` through
`0x002b1c2c`, stores `0` into `*status`, then reads
`MWF::ObjMsg::GetCategoryId()` (PLT `0x00101c40`, call at `0x002b810a`) and accepts the
categories `0` (`0x002b8126`), `0xffff` (`0x002b8118`), `0x3a45` (`0x002b811c`) and `1`
(`0x002b8120`):

- accepted: `operator new(0x380)`, ctor `0x002b7cb8`, `*status = 0`, return the object;
- rejected: `0x002b1c5c(1, 8, 1, 0x5c6)` (`0x002b8142`), the unnamed notice dispatcher
  `0x002b31e4(msg)`, `*status = 3` (`0x002b814e`), return NULL;
- exception: delete, `0x002b1c5c(1, 8, 1, 0x5bd)` (`0x002b8176`), `*status = 1`, return
  NULL.

`0x002b31e4` (88 B, `0x002b31e4..0x002b323c`) re-reads `GetCategoryId` and switches to
`0x002b31ba` for `0x2000`, `0x002b318e` for `0x200c`, `0x002b3098` for `0x3a20` and
`0x3a45`, `0x002b2dba` for `0x200b` and `0x3a10`, and returns 0 on every path.

### 2.2 `ObjNetBackupServer_Create(char const* msg, int* status)`

`0x002da398(3, 0x10, 0x3000, 0)` at entry, `*status = 0`, then the same
`GetCategoryId` test with `0x3a47` in place of `0x3a45` (`0x002dc3ae`): accepted ->
`new(0x154)` + ctor `0x002dc1c8`; rejected -> `*status = 3`, `0x002da3c8(3, 8, 0x3000,
0x19d)` and `0x002da3c8(3, 0, 0x1200, *status)`; exception -> delete, `*status = 1`,
`0x002da3c8(3, 8, 0x3000, 0x192)` and `0x002da3c8(3, 0, 0x1200, *status)`. All paths end
at `0x002da398(3, 0x11, 0x3000, *status)` and the reject/exception paths return NULL.
`ObjNetBackupServer_Destroy` brackets the delete with `0x002da398(3, 0x10, 0x3001, 0)`
and a tail `0x002da398(3, 0x11, 0x3001, 0)`.

### 2.3 The trace emitters

`0x002b1c2c` and `0x002b1c5c` (48 B and 56 B) marshal `(r0, r1, r2, r3)` into an 8-byte
stack record `{u8 at +0, u8 at +1, u16 at +2, u32 at +4}` and post it through
`0x002b1b78`: message id `0x13f` from `0x002b1c2c`, ids `0xa5` then `0x13f` from
`0x002b1c5c`. `0x002da398`/`0x002da3c8` are the same pair built on `0x002da2e4`.
`0x002b1b78` (180 B) calls `osal_valloc_msg_wait(0x008f013a, &m, 0x28, 0)` (literal
`0x002b1c20`); on success it writes `u16 2` at `m+0`, the 16-bit id at `m+2`, `0` at
`m+4`, the constant `8` at `m+8`, calls `0x002b1b20(m+0x10)` and `memcpy`s the 8-byte
record to `m+0x18` (`0x002b1bac`..`0x002b1bc0`), then `osal_snd_msg(0x008f013a, m)`; when
that fails it retries synchronously with a `0x20`-byte message to `0x008f0313` (literal
`0x002b1c24`) whose header is `u16 0x000f` at `+0`, the id at `+2`, zeros at `+4`/`+8`,
calling `0x002b1b20(m+0x10)`, sending through `osal_snd_sync_msg` and freeing with
`osal_free_msg`. `0x002b1b20` (72 B) issues a `0x20`-byte `osal_snd_sync_direct`
(PLT `0x0010155c`) request and copies two reply words from the stack record into its
argument. A NULL record pointer returns `0xfffffc00` (`0x002b1b84` -> `0x002b1c10`,
literal `0x002b1c28`); otherwise the async send's (or the fallback's) status is returned.
The record contents are logged verbatim and their consumer is not decoded here.

## 3. `LkmWIFI`

- `LkmWIFI::LkmWIFI()` `0x003e5cf8` (84 B, body to `0x003e5d34`, landing pad
  `0x003e5d36`): `LkmBase::LkmBase(char*)` (PLT `0x0010021c`) with `"WIFI"` `0x013817db`
  in `.data`, vptr `0x133c320` (label `0x133c318` via relative GOT slot `0x0137217c`,
  typeinfo `_ZTI7LkmWIFI` `0x133c338`), `[this+0x14] = LkmLayerinfoIF::GetLogicalLayerNum()`
  (PLT `0x000fe824`), `[this+0xc] = operator new[](4 * [this+0x14])` (PLT `0x00102a5c`) and
  a signed loop (`0x003e5d2c`/`0x003e5d30`) that stores `2` in every element.
- `LkmWIFI::~LkmWIFI()` `0x003e5cb8` (44 B; the row's tail `0x003e5cdc..0x003e5ce2` is
  literal data): re-stores vptr `0x133c320`, `operator delete[]([this+0xc])` (PLT
  `0x00100b74`) when non-NULL, then `LkmBase::~LkmBase()` (PLT `0x00103bc4`) and returns
  `this`. The deleting form is `0x003e5ce4` (20 B) = `~LkmWIFI()` + `operator delete` +
  return `this`.
- `LkmWIFI::reqestWIFIStatus(int layer, int status)` `0x003e5d80` (20 B):
  `((int*)[this+0xc])[layer] = status` with no bounds check on `layer`, then tail call
  `0x003e5d4c(this, status)`.
- `0x003e5d4c` (52 B) is the publisher: `n = [this+0x14]`, walks `i = n-1 .. 0`, and for
  the first `i` with `LkmLayerinfoIF::IsVisibleLayer(i)` (PLT `0x00102d9c`) non-zero and
  `[this+0xc][i] != 2` calls vtable slot `+0x14` with `(this, [this+0xc][i])`.
  LkmWIFI's own vtable has `__cxa_pure_virtual` in that slot (`0x133c334`, ABS32 reloc), so
  the dispatch is meant for a derived override; the rest of the table is `D2`, `D0`,
  `0x3d9a15` (`LkmArenaManagerIF::GetArenaID`), `0x3cc089`, `0x3cc08f`.

## 4. `SvcCautionIF::GetHitCaution` and `IsAppFactorOn`

- `SvcCautionIF::GetHitCaution(unsigned short)` `0x003ff148` (32 B; body to the `pop` at
  `0x003ff15e`, literal pool `0x003ff160..0x003ff168`) and
  `SvcCautionIF::IsAppFactorOn(unsigned short)` `0x003ff1d0` (32 B; body to `0x003ff1e6`,
  pool to `0x003ff1f0`) are the same 8-instruction template: `r1 = r0` (the id), load the
  `.bss` pointer `0x013ef1e0` through the relative GOT slot `0x0136f1f8`, `r0 = *0x013ef1e0`,
  `r3 = [r0]`, read `[r3+0x2c]` (`GetHitCaution`) or `[r3+0x28]` (`IsAppFactorOn`) and
  `blx` it with `(object, id)`, returning the callee's value. Both are static-style
  entry points: `r0` is the id, not a `this` (the same shape as `SetTrigger` `0x003ff0a0`
  slot `+0x10`, `SetFactor` `0x003ff100` slot `+0x18`, `IsCautionInvalid` `0x003ff1b0`
  slot `+0x24`, `IsCautionHit` `0x003ff190` slot `+0x30`).
- `0x013ef1e0` is an unnamed `.bss` pointer written by the setter `0x003ff024` and read by
  the getter `0x003ff00c` (both inside the 76-byte row `0x003ff00c..0x003ff058`, which also
  holds the `SvcCautionIF` subobject ctor `0x003ff03c` installing vptr `0x133e690`; label
  `0x133e688`, typeinfo `0x133e67c` = `12SvcCautionIF`, two entries `0x3fefdd`,
  `0x3feff9`).
- The pointer is filled lazily by `0x003ff4f8` (56 B): if the getter is non-NULL it
  returns, otherwise `operator new(0x184c)`, ctor `0x003ff448(p, a, b)`, then the setter.
  `0x003ff448` (176 B) calls `0x003ff03c`, constructs the members, then installs vptr
  `0x133e6e0` (`0x003ff47c`) - vtable label `0x133e6d8`, typeinfo `0x133e758` =
  `10SvcCaution` - plus secondary vptrs `[this+4] = label+0x5c` (`0x003ff48a`) and
  `[this+0xc] = label+0x74` (`0x003ff484`).
- Therefore the two exports dispatch, after the singleton exists, into:
  - slot `+0x28` -> `0x133e708` = `0x003ff355` -> `0x003ff354` (tail to
    `0x003f3f5c` with `this+0xc`): if `0x003f2fc2` is non-zero, tail-call `0x003f3494`,
    which throws `std::__throw_out_of_range("bitset::test" 0x00f24542)` for `id >= 0x200`
    and otherwise tail-calls `0x003f3476`, a `std::bitset<512>::test` on the bitset at
    `+0x414`;
  - slot `+0x2c` -> `0x133e70c` = `0x003ff309` -> `0x003ff308` (tail to `0x003f2ea4`
    with `this+0xc`): a switch on the id returning a `u16` field guarded by a `u32` word -
    `1` -> `[+0x17e2]` if `[+0x17fc] == 0`; `2` -> `[+0x17e6]` if `[+0x1800] == 0`;
    `4` -> `[+0x17ea]` if `[+0x1804] == 0`; `8` -> `[+0x17ee]` if `[+0x1808] == 0`;
    `0x10` -> `[+0x17f2]` if `[+0x180c] == 0`; `0x20` -> `[+0x17f6]` if `[+0x1810] == 0`;
    every other id and every non-zero guard returns `0xffff`.
  The consumers of the two return values, the concrete values stored in those guard
  words, and the `0x003f2fc2` predicate are not established here.

## 5. Map effect

Shard `O2F_usb_ptp_network.json`: the fifteen export entries above move
`LOCATED -> DECOMPILED` with evidence `E8514`; the shard `functions` block moves
`located 39 -> 24`, `decompiled 6 -> 21` (`total` 48 unchanged, `unmapped` 0 and
`spec_ready` 3 unchanged). No ledger row is added because nothing moves out of
`UNMAPPED`; nothing is added or renamed. No byte was executed, so no
`SPEC_READY` claim is made and the shard's ABI list stays empty.
