# E8570 - libObj.so shard O2A: sixteen `Model*ToInstance` export factories and their constructor helpers

- **Date:** 2026-12-02
- **Scope:** offline, read-only static decode. Image
  `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`), SHA-256
  `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared object, load base 0
  (map addresses are file addresses). No camera, USB, SD or emulator operation; no bytes were executed.
- **Claim:** C8570.
- **Status:** the sixteen O2A exports listed in sections 1, 6, 7 and 8 move `LOCATED -> DECOMPILED`: each factory body and
  each constructor helper it calls was read to its last instruction. Nothing is raised above
  `DECOMPILED`; no original byte was replayed.
- **Related:** E8526 (the twelve other `Model*ToInstance` factories of shard O2A; the same
  `new` + ctor + `+0x20` store shape), E8506 (the `ModelManager` status cluster that the `+0x20`
  pointer feeds).

## 1. The sixteen factories (sizes and addresses from the fact sheets)

Columns used in sections 1, 6, 7 and 8: the real GOT slot is the `.rel.dyn` `R_ARM_RELATIVE` (type `0x17`) location
whose relocated content is the vtable group `V`; the class name is read from the ELF (`[V+4]` is the group descriptor,
`[[V+4]+4]` the name string).

| Export | Range | Code size | `operator new` size | Constructor helper | Real GOT slot (R_ARM_RELATIVE) | Vtable group V | Class name |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ModelCautionToInstance` | `0x004e722c..0x004e724e` | 34 B | `0x94` | `0x004e71fc` | `0x0136d6a4` | `0x01341b68` | `12ModelCaution` |
| `ModelCecToInstance` | `0x004efa2c..0x004efa4e` | 34 B | `0x98` | `0x004efa04` | `0x01372acc` | `0x01342040` | `8ModelCec` |
| `ModelCleaningToInstance` | `0x004f04dc..0x004f04fe` | 34 B | `0x8c` | `0x004f04b4` | `0x01372f50` | `0x013420a8` | `13ModelCleaning` |
| `ModelClockToInstance` | `0x004f1e5c..0x004f1e7e` | 34 B | `0xa8` | `0x004f1e34` | `0x013738cc` | `0x01342138` | `10ModelClock` |

The other twelve exports are in sections 6, 7 and 8, in the same columns.

Each factory is one shape, read in full: `push {r4,r5,r7,lr}`; `movs r0,#size`; `add r7,sp,#0`;
`mov r5,r1` (the single argument is saved); `blx operator new(unsigned int)` (PLT `0x000fd974`);
`mov r4,r0`; `bl <helper>(r4)`; `str r5,[r4,#0x20]`; `mov r0,r4`; `pop {r4,r5,r7,pc}`. There is no null
check on the `new` result. The landing pad (`0x004e7244`, `0x004efa44`, `0x004f04f4`, `0x004f1e74`)
calls `operator delete` on the new object and then `__cxa_end_cleanup`. The fact sheets show no direct
caller and no data pointer to any of the four.

## 2. The constructor helpers (each read in full)

Every helper is the same ctor shape as in E8526 section 2: `push {r4,r5,r7,lr}`; `bl 0x003fe58c`
(the base constructor that E8526 section 3 covers) on `this`; load the real GOT slot with the
`add r5,pc; ldr r3,[r5,r3]` idiom (the loaded word is the vtable group `V`); `add.w r2,r3,#8; adds r3,#0x5c; str r2,[this]; str r3,[this+0x24]`;
`pop`. The real GOT slots are `0x0136d6a4` (Caution, V `0x01341b68`), `0x01372acc` (Cec, V `0x01342040`),
`0x01372f50` (Cleaning, V `0x013420a8`) and `0x013738cc` (Clock, V `0x01342138`). So each object carries two vptrs
taken from the group V: the primary one (`V+8`) at `+0` and a secondary one (`V+0x5c`) at `+0x24`. The helper does not receive the factory argument.

**`ModelCautionToInstance` helper `0x004e71fc` has one extra step.** After the base ctor and the two
vptrs, it calls `0x004e71ee` with `r0 = this+0x84`. That routine calls `0x004e71da(this+0x84)`, which
calls `0x004e71ce` (stores `0` at `[sub+0]` and `[sub+4]`) and then `0x004e707e` (stores `sub` at
`[sub+0]` and `[sub+4]`). The net effect is that the two words at `this+0x84`/`this+0x88` become a
self-linked two-word head, the shape of an empty intrusive list; the zero stores are overwritten.
The fact sheets name no callee for `0x004e71fc` itself; the sub-routines were read here.

**Cec `0x004efa04`, Cleaning `0x004f04b4` and Clock `0x004f1e34`** have no extra work beyond the
base ctor and the two vptrs.

## 3. What the factory stores at `+0x20`

The factory argument `r1` is stored at `[obj+0x20]` for all four classes. E8526 section 4 reads the
same word in four `ModelBase` accessors and forwards it as the `this` of the `ModelManager`
status calls (`acquireStatus`, `releaseStatus`, `checkStatus`). From those accessors, `+0x20` is **inferred**
to be the `ModelManager*` through which the model reads and writes its status counters. That inference
is taken from E8526's `ModelBase` accessors and was not read for these classes; this record reads only the store.

## 4. Not established

- The vtable group `V` and the class name are resolved for all sixteen (sections 1, 6, 7 and 8). Each
  real GOT slot carries an `R_ARM_RELATIVE` relocation whose relocated content is `V`, and each class name
  is resolved from the ELF bytes (`[V+4]` then `[[V+4]+4]`). The class identity is therefore not taken from the
  export symbol name alone.
- No caller of any factory was traced inside libObj.so (none are direct) and no runtime value of `r1`.
- The base constructor `0x003fe58c` is taken from E8526 and not re-read in this record.

## 5. Shard effect

`docs/libobj-map/shards/O2A_model_camera_media.json`: the sixteen exports listed in sections 1, 6, 7 and 8 move
`LOCATED -> DECOMPILED` with `evidence: ["E8570"]`. Cumulative `functions` counts after this record: `total 188`,
`located 120`, `decompiled 64`, `spec_ready 4` (HEAD: `located 136`, `decompiled 48`). The ledger
`docs/libobj-map/o2a-model-factories-a.jsonl` holds one row per export (16 rows). No `vaddr`, `size`, symbol name or
`total` value is changed.

## 6. Second batch: `ModelDaNeutralToInstance`, `ModelDeleteToInstance`, `ModelDeleteFolderToInstance`, `ModelDivideToInstance`

Same image and SHA-256 as sections 1 to 5. Sizes and addresses are from the fact sheets (34 B each). Each factory
has the section 1 shape: `push {r4,r5,r7,lr}`; `movs r0,#size`; `add r7,sp,#0`; `mov r5,r1`;
`blx operator new` (PLT `0x000fd974`); `mov r4,r0`; `bl <helper>(r4)`; `str r5,[r4,#0x20]`; `mov r0,r4`;
`pop {r4,r5,r7,pc}`. No null check on `new`; the landing pad calls `operator delete` then `__cxa_end_cleanup`.

| Export | Range | Code size | `operator new` size | Constructor helper | Real GOT slot (R_ARM_RELATIVE) | Vtable group V | Class name |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ModelDaNeutralToInstance` | `0x005228f8..0x0052291a` | 34 B | `0x90` | `0x005228c8` | `0x0136d7bc` | `0x013442c0` | `14ModelDaNeutral` |
| `ModelDeleteToInstance` | `0x00522c1c..0x00522c3e` | 34 B | `0xc4` | `0x00522bf4` | `0x013708b4` | `0x01344338` | `11ModelDelete` |
| `ModelDeleteFolderToInstance` | `0x0052646c..0x0052648e` | 34 B | `0xe8` | `0x00526444` | `0x01373bcc` | `0x013443b0` | `17ModelDeleteFolder` |
| `ModelDivideToInstance` | `0x00537f2c..0x00537f4e` | 34 B | `0xa4` | `0x00537f04` | `0x01372324` | `0x013446f0` | `11ModelDivide` |

Each helper was read to its `pop`: `push {r4,r5,r7,lr}`; `bl 0x003fe58c` (base ctor) on `this`; the real GOT slot
through `add rN,pc; ldr r3,[rN,r3]` (the loaded word is `V`); `add.w r2,r3,#8; adds r3,#0x5c; str r2,[this]; str r3,[this+0x24]`; `pop`.
So each object carries the same two vptrs as section 2 (`V+8` at `+0`, `V+0x5c` at `+0x24`).

- **`ModelDaNeutralToInstance` helper `0x005228c8` has one extra step.** After the vptr pair it calls
  `0x0035b7d0` with `r0 = this+0x84`. `0x0035b7d0` calls `0x0035b7c2`, which calls `0x0035b7b4`. `0x0035b7b4`
  stores `0` to `[r0+0]`, `[r0+4]` and `[r0+8]`, so the three words at `this+0x84..0x8c` are zeroed (a
  cleared three-word record; its meaning is not established here).
- **Delete `0x00522bf4`, DeleteFolder `0x00526444` and Divide `0x00537f04`** have no extra work beyond the
  base ctor and the vptr pair.

The factory argument `r1` is stored at `[obj+0x20]` for all four, the `ModelManager*` slot inferred in
section 3 (not read for these classes). Not established, as in section 4: no caller of any of the four was traced
(the fact sheets show none direct); no runtime value of `r1` was observed; no original byte was executed.

Shard effect (section 5 applies): `docs/libobj-map/shards/O2A_model_camera_media.json`, these four exports
`LOCATED -> DECOMPILED` with `evidence: ["E8570"]`. Ledger rows: `docs/libobj-map/o2a-model-factories-a.jsonl`.

## 7. Second group: four more export factories

| Export | Range | Code size | `operator new` size | Constructor helper | Real GOT slot (R_ARM_RELATIVE) | Vtable group V | Class name |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ModelCompassCalibrateToInstance` | `0x004fc0ec..0x004fc10e` | 34 B | `0x94` | `0x004fc0c4` | `0x01370664` | `0x013422a8` | `21ModelCompassCalibrate` |
| `ModelCopyToInstance` | `0x004ff200..0x004ff224` | 36 B | `0x104` | `0x004ff1d8` | `0x0136cb48` | `0x013426e8` | `9ModelCopy` |
| `ModelCopyDiffExtDvdToInstance` | `0x00502304..0x00502328` | 36 B | `0x1dc` | `0x005022dc` | `0x013725f0` | `0x01342750` | `19ModelCopyDiffExtDvd` |
| `ModelCopyDiffExtStorageToInstance` | `0x00518ad8..0x00518afa` | 34 B | `0xd8` | `0x00518ab0` | `0x01371740` | `0x01344068` | `23ModelCopyDiffExtStorage` |

Each factory has the section 1 shape: `push {r4,r5,r7,lr}`; `movs`/`mov.w r0,#size`; `add r7,sp,#0`;
`mov r5,r1`; `blx operator new` (PLT `0x000fd974`); `mov r4,r0`; `bl <helper>`; `str r5,[r4,#0x20]`;
`mov r0,r4`; `pop {r4,r5,r7,pc}`. There is no null check on the `new` result; the landing pad calls
`operator delete` and then `__cxa_end_cleanup`. The fact sheets show no direct caller and no data
pointer for any of the four.

Each helper was read to its last instruction and has the section 2 body with no extra step:
`push {r4,r5,r7,lr}`; `bl 0x003fe58c` (base ctor) on `this`; the real GOT slot loaded by `ldr r3,[r4,r3]` (the loaded word is `V`);
`add.w r2,r3,#8; adds r3,#0x5c; str r2,[this]; str r3,[this+0x24]`; `pop`. The helper does not take the
factory argument, so `+0x20` holds the factory's `r1`, as in section 3.

The vtable group `V` and the class name of each of the four are resolved from the ELF bytes, by the method of
section 4 (no class name is inferred from the export symbol). Nothing was replayed; no byte was executed.

Shard effect for section 7: the four exports above `LOCATED -> DECOMPILED` with `evidence: ["E8570"]`
(cumulative counts in section 5). Ledger rows: `docs/libobj-map/o2a-model-factories-a.jsonl`. No `vaddr`, `size`,
symbol name or `total` value is changed.

## 8. Second group: ModelCopySelect, ModelCopySelectExtDvd, ModelCreateAppStructure, ModelCreateFolder

Same image and scope as sections 1 to 5 (SHA-256 `60ffd2b0...`, load base 0; static read, nothing executed).
Sizes and `operator new` sizes come from the fact sheets (`python3 loop/tools/libobj_facts.py facts <ItemName>`), and each
factory has no direct caller and no data pointer there. Each factory is the section 1 shape: `push {r4,r5,r7,lr}`, `r1`
saved in `r5`, `operator new` (PLT `0x000fd974`), `bl <helper>(r4)`, `str r5,[r4,#0x20]`, `mov r0,r4`, `pop`; the landing
pad calls `operator delete` (`0x000fef74`) and `__cxa_end_cleanup` (`0x000fee50`); no null guard.

| Export | Range | Code size | `operator new` size | Constructor helper | Real GOT slot (R_ARM_RELATIVE) | Vtable group V | Class name |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ModelCopySelectToInstance` | `0x0051afe4..0x0051b008` | 36 B | `0x150` | `0x0051afac` | `0x0136eaf0` | `0x013440e8` | `15ModelCopySelect` |
| `ModelCopySelectExtDvdToInstance` | `0x0051eca0..0x0051ecc4` | 36 B | `0x1c0` | `0x0051ec70` | `0x01372da0` | `0x01344160` | `21ModelCopySelectExtDvd` |
| `ModelCreateAppStructureToInstance` | `0x00520f9c..0x00520fbe` | 34 B | `0x90` | `0x00520f6c` | `0x0136d430` | `0x013441c8` | `23ModelCreateAppStructure` |
| `ModelCreateFolderToInstance` | `0x00521c18..0x00521c3a` | 34 B | `0xc8` | `0x00521bf0` | `0x013708c4` | `0x01344248` | `17ModelCreateFolder` |

Each helper runs the base constructor `0x003fe58c` (section 2 of E8526) on `this`, loads the real GOT slot
(`ldr r3,[r5,r3]`; the loaded word is `V`), and stores `V+8` at `+0` and `V+0x5c` at `+0x24`. Each real GOT slot
has an `R_ARM_RELATIVE` relocation (`.rel.dyn` type `0x17`) whose relocated content is `V`, so the group is resolved
(unlike the earlier pass). The group descriptor is `[V+4]` and the class name is `[[V+4]+4]`, read
from the ELF bytes for all four.

Field effects beyond the two vptrs:

- **ModelCopySelect** `0x0051afac`: zeroes the two-word struct at `this+0xa0` (`0x00349080`: `str 0` to `[+0]` and `[+4]`),
  and zeroes the struct at `this+0x120` (`0x0034908c`: words at `+0x120`, `+0x124`, `+0x128`, `+0x12c`, `+0x134`, `+0x13c`,
  `+0x144`; bytes at `+0x130`, `+0x138`, `+0x139`, `+0x13a`, `+0x13b`, `+0x140`). The zeros are not self-linked.
- **ModelCopySelectExtDvd** `0x0051ec70`: zeroes the two-word struct at `this+0xc4` (`0x00349080`).
- **ModelCreateAppStructure** `0x00520f6c`: zeroes three words at `this+0x84`, `+0x88`, `+0x8c` (`0x00520f5c` -> `0x00520f4e`
  -> `0x00520f40`, `str 0` to `[+0]`, `[+4]`, `[+8]`).
- **ModelCreateFolder** `0x00521bf0`: base constructor and the vptr pair only.

Every `+0x20` store above is the factory argument `r1`, the inferred `ModelManager*` reading of section 3.

**Not established:** no caller of any of the four was traced (none are direct), no runtime value of `r1`, and the base
constructor is taken from E8526, not re-read here. The sub-object types behind the zeroed structs at `+0xa0`, `+0xc4`,
`+0x84` and `+0x120` are not named; this record gives only the stored zeros. Nothing is replayed, so nothing is above
`DECOMPILED`.

**Shard effect:** `docs/libobj-map/shards/O2A_model_camera_media.json`: the four exports above `LOCATED -> DECOMPILED`
with `evidence: ["E8570"]` (cumulative counts in section 5). Ledger rows: `docs/libobj-map/o2a-model-factories-a.jsonl`,
sixteen in total, one per export in sections 1, 6, 7 and 8.
