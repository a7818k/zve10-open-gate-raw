# E8501 - libObj.so shard O1B: the ViewBase model bridge (9 exports) decoded

- **Date:** 2026-11-30
- **Scope:** 100 % offline. Static read-only decode of nine exported Thumb-2 bodies of
  `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF shared
  object, load base 0 (map addresses are file addresses), every export `st_value` odd (Thumb).
  No camera, USB, `/dev/mem`, SD or emulator operation was performed.
- **Status:** the nine `ViewBase` model-bridge exports are `LOCATED -> DECOMPILED`. Each body
  was read instruction by instruction to its last byte; the addresses below are the disassembly
  addresses, not decompiler output. Nothing is `SPEC_READY`: none of these bodies was executed
  here.
- **Related:** E2748 (model framework `FSM <- Model <- ModelBase`, `ModelManager::acquireStatus`
  / `releaseStatus` / `checkStatus`, and `ViewBase::getModelInfo` named there as an unproven
  candidate route from a view to the model); E2749 (the `linked-functions.jsonl` rows these nine
  already have, all `LOCATED`); E2746 (PLT/GOT table of this image).

## 1. Input

| Item (shard O1B) | Address | Size | Symbol extent read (every byte decoded) |
| --- | --- | --- | --- |
| `ViewBase::requestModelExecute(char const*, unsigned long, ParamList*)` | `0x003ec4e6` | 58 B | `0x003ec4e6..0x003ec51f` |
| `ViewBase::getModelInfo(char const*, int, ParamList*, ParamList const*)` | `0x003ec520` | 66 B | `0x003ec520..0x003ec561` |
| `ViewBase::requestModel(char const*)` | `0x003ec564` | 96 B | `0x003ec564..0x003ec5c3` (code ends at the `pop.w` of `0x003ec5b8`) |
| `ViewBase::ActivateModelPrepare(bool, int)` | `0x003ed69e` | 78 B | `0x003ed69e..0x003ed6eb` |
| `ViewBase::IsModelPrepare(int)` | `0x003ed6ec` | 26 B | `0x003ed6ec..0x003ed705` |
| `ViewBase::DetachModelPrepare(int)` | `0x003ee1e4` | 98 B | `0x003ee1e4..0x003ee245` |
| `ViewBase::AddModelPrepare(char const*, int)` | `0x003ee5c8` | 36 B | `0x003ee5c8..0x003ee5eb` |
| `ViewBase::AttachModelPrepareAndTreeComp(char const*, int)` | `0x003ee622` | 74 B | `0x003ee622..0x003ee66b` |
| `ViewBase::AttachModelPrepare(char const*, int)` | `0x003ee66c` | 74 B | `0x003ee66c..0x003ee6b5` |

Supporting rows, read to give the callees their meaning (none of them is a map item or a symbol):

| Address | What the bytes do |
| --- | --- |
| `0x003ed42a` | linear search of the model-prepare list (below) for the record whose word `+0` equals its `int` argument; returns the record pointer or 0 (`ldr r3,[r0]` at `0x003ed448` is the comparison) |
| `0x003ed55c` | per-model readiness test of one model-prepare record (section 4) |
| `0x003ed600` | fires the prepare event of one record when it is armed and ready (section 4) |
| `0x003ed0a4` | leaf of 22 read bytes, its only caller `0x003ed574` (no function row in the index; it is not an export); returns 1 only when the counter described in section 5 is 0. `ldr r0,[r3]` / `rsbs.w r0,r0,#1` / `it lo`+`movlo r0,#0` at `0x003ed0b0..0x003ed0b8` |
| `0x003ee5ec` | model-prepare record constructor, 12 bytes (section 3) |
| `0x003ee57c` | append to the model-prepare list: constructs at `end` (`0x3ed706`) and `end += 4`, else grows (`0x003ee4b8`) |
| `0x003ee184` | erase one element of that list at an iterator |
| `0x003ed85e` | destroys a record's `+8` container and frees it (`operator delete` at `0x003ed870`) |
| `0x00402ec4` | name -> id resolution: `'@'`-prefixed names take the `IdGenerator::Get` id with base `0x12000000` for `'M'`, `0x13000000` for `'V'` (`0x00402f74`, `0x00402f7e`), other names a registry lookup + virtual call (`0x00402f30..0x00402f58`); returns `-1` when nothing matches |
| `0x0041c644` | local registry lookup of a model name, fills the caller's `ParamList` through `0x008413fc` and returns 1 on a hit (`0x0041c698`), 0 otherwise |
| `0x003e6024` | debug/telemetry store: if the block at `.bss 0x013ef058` is non-null, writes `*arg2` into `block[0xe3 + arg1]` (`0x003e602c..0x003e6034`) |

## 2. The request side: three exports

**`0x003ec4e6 requestModelExecute(char const* name, unsigned long a2, ParamList* a3)`**

```
0x003ec4ee  ldr.w  sb,[r0,#0x7c]              ; manager pointer of this ViewBase
0x003ec4fa  blx    0x00101b2c IdGenerator::Get(name)  -> r8 (int model id)
0x003ec4f6  r5 = name, r6 = a3, sl = a2
0x003ec504  bl     0x00402ec4(name, sl)       -> r0 (resolved value, see above)
0x003ec510  blx    0x00101764 AbstractUtilityManager::createRequestModelExecuteEvent(
                    int = r8, unsigned long = r0, ParamList* = r6)   ; called on [this+0x7c]
0x003ec51c  b.w    0x000fcd20 View::requestApplicationExecute(Event*)   ; tail call
```

It creates no object of its own: the only new object is the `Event*` built by the imported
`AbstractUtilityManager` factory, called on the field at `this+0x7c`, and forwarded to
`View::requestApplicationExecute`, whose return value becomes its own. It builds no
`ParamList`; the caller's `a3` is passed through unchanged. Whether `this+0x7c` holds a
`ModelManager` (E2748) or another `AbstractUtilityManager` implementation is **not
established** - only the imported factory name and the field are.

**`0x003ec520 getModelInfo(char const* name, int a2, ParamList* out, ParamList const* in)`**

```
0x003ec52a  r6 = name, r8 = int a2, r5 = 5th argument (in), r4 = out
0x003ec532  blx 0x000fed8c ParamList::clear()          ; on `out`
0x003ec53e  bl  0x0041c644(name = r6, r1 = a2, r2 = out, r3 = in)
0x003ec542  cbnz r0 -> 0x003ec55c  ; return 1
0x003ec546  IdGenerator::Get(name) -> r1
0x003ec54a  [r7,#0x20] = r5                             ; restore the 5th argument
0x003ec558  b.w 0x00100e08 View::getModelInfo(int id, int a2, ParamList* out, ParamList const* in)
```

Order is: clear the caller's list, try the local registry route (`0x0041c644`), and only on a
miss delegate to the imported `View::getModelInfo` with `IdGenerator::Get(name)` as the id.
It returns 1 on the registry hit and the delegate's value otherwise. It reads neither `+0x7c`
nor `+0x100` and creates no `Event` or `ParamList`.

**`0x003ec564 requestModel(char const* name)`**

```
0x003ec570  blx 0x000fe48c View::hasModelControl()   -> r5 (return value)
0x003ec57a  cbz r5 -> 0x003ec59c
  ; has model control:
0x003ec580  r1 = GOT[0x01372570] -> the .bss counter 0x013ef0b4
0x003ec582  ldr r3,[r1]; adds r3,#1; str r3,[r1]      ; ++*counter
0x003ec588  bl 0x003e6024(0, &counter)               ; debug slot 0xe3
0x003ec58e  IdGenerator::Get(name) -> id
0x003ec596  blx 0x001012d4 View::requestModel(int id)
  ; no model control:
0x003ec59e  blx 0x000fe26c View::getView(); push the pointer
0x003ec5ac  bl 0x003e6024(1, &view_pointer)          ; debug slot 0xe4
0x003ec5b0  return 0
```

So `requestModel` returns the `hasModelControl()` result: it requests the model (by generated
id) only when the view already holds model control, and otherwise only records the view
pointer in the debug block. The incremented counter is the one section 5 describes.

## 3. The prepare bookkeeping at `ViewBase+0x100`

`this+0x100` is a pointer field of `ViewBase` (`ldr r0,[rX,#0x100]` at `0x003ee1ee`,
`0x003ee64c`, `0x003ee696`, `0x003ed434`) to a three-word sequence container (`begin` at
`+0`, `end` at `+4`, capacity end at `+8`; elements are 4-byte pointers, `0x3ee57c` compares
`+4` with `+8`, `0x3ed3b6`/`0x3ed3ee` yield `+0`/`+4`, `0x3ee184` erases). Which component of
`ViewBase` (or of the derived view) allocates that container is not established.

Each element is a 4-byte pointer to a separate 12-byte record (`operator new(0xc)` at
`0x003ee682`); the container has no 12-byte stride. The record is built by
`0x003ee5ec(rec, r1 = modelId, r2 = key, r3 = treeComp)`:

```
rec+0x0  int    key        (the `int` argument of Attach*/Add/Detach/Activate/IsModelPrepare)
rec+0x4  byte   treeComp   (1 only for AttachModelPrepareAndTreeComp)
rec+0x5  byte   armed      (0 at construction; set and consumed by ActivateModelPrepare)
rec+0x8  std::vector<int>* model ids, 12-byte heap object (ctor 0x00345ac4, push_back
                 0x003469fc, begin 0x00345b1e, end 0x00345b06, element 0x00345ad8)
```

**`0x003ee66c AttachModelPrepare(name, key)`** - `IdGenerator::Get(name)`, `operator new(0xc)`,
construct with `r3 = 0`, then append to the list at `[this+0x100]`.
**`0x003ee622 AttachModelPrepareAndTreeComp(name, key)`** - identical, `r3 = 1`. Neither
checks for an existing record with the same key.
**`0x003ee5c8 AddModelPrepare(name, key)`** - looks the record up by key (`0x003ed42a`) and
returns silently when it is absent, else appends `IdGenerator::Get(name)` to its `+8` vector
(`0x003ee5aa`: `r0 = [rec+8]`, `0x003469fc(container, &id)`).
**`0x003ee1e4 DetachModelPrepare(key)`** - walks `[this+0x100]` from `begin` to `end`; for the
first record whose `+0` word equals `key` it destroys the `+8` container (`0x003ed85e`),
`operator delete`s the record and erases that list element (`0x003ee184`), then stops. Other
records are skipped.

## 4. The prepare side: readiness and event firing

**`0x003ed55c(this, rec)`** - the readiness test, fully read:

```
0x003ed566  begin = vec_begin(rec+8) -> [r7+0x1c]      ; 0x00345b1e
0x003ed56c  if rec+4 (treeComp) != 0:
0x003ed572      if 0x003ed0a4(this) == 0 -> return 0    ; outstanding-request counter != 0
0x003ed5d4  end = vec_end(rec+8) -> [r7+0x18]           ; 0x00345b06
loop per id:
0x003ed57e      ParamList tmp(0); tmp.clear()
0x003ed594      blx 0x00100e0c View::getModelInfo(int id, int 0x7fffffff, &tmp, 0)
0x003ed5a8      if result == 0 -> destroy tmp, return 0
0x003ed5ae      f = 0x003490d8(&tmp, 0)   (tail b.w 0x0010460c ParamList::get)
0x003ed5b2      if 0x003490d0(f) == 0 -> destroy tmp, return 0   (byte +0x10 of the value)
0x003ed5c2      destroy tmp; advance (0x003ed53c); compare with end (0x003c5d38); loop
exhausted -> return 1
```

So the readiness of a record is: (only for a tree-comp record) no outstanding model request,
and for every model id in the record the imported `View::getModelInfo` succeeds on a fresh
`ParamList` and a following helper check passes. The `int 0x7fffffff` is `mvn r2,#0x80000000`
at `0x003ed598`. Which byte `0x003490d0` tests (`+0x10` of the value `0x3490d8` returns) is
**not established**; only the mechanics above are read.

**`0x003ed600(this, rec)`** - the firing path, fully read:

```
0x003ed60a  return unless rec != 0 && rec+5 (armed) != 0
0x003ed610  0x003ed55c(this, rec) must return non-zero, else return
0x003ed618  view = View::getView()
0x003ed61e  code = 0x003ebc34(view, rec+0)    ; 0x003ebc34 returns arg2 unchanged when
                                              ; (arg2 & 0xfffff000) != 0, otherwise
                                              ; arg2 + (arg1 << 12) + 0x13000000
0x003ed630  Event::Event(code, 4, 0)          ; 16-byte heap Event
0x003ed63a  View::pushEvent(Event*)
0x003ed640  rec+5 = 0                          ; the armed flag is consumed
```

The `0x13000000` base is the same one `0x00402ec4` uses for `'@V'` names, so the event code
is a ViewBase-space model id built from the record key plus the `View::getView()` id shifted
left by 12. Whether `getView()` is small enough for that term not to collide with the key bits
is not established. The event type byte is 4.

**`0x003ed69e ActivateModelPrepare(bool enable, int key)`** - `View::getView()`, then
`blogEventSequence(1, view, 7, 0xfffffff6, 0xfffffff6, 0xffffffff, key)`
(`0x003ed6c0`: `r0=1`, `r1=view`, `r2=7`, `r3=-10`, `[sp]=-10`, `[sp+4]=-1`, `[sp+8]=key`),
then the record lookup by `key`; if found it stores `enable` in `rec+5` and tail-calls
`0x003ed600`. `enable == 0` therefore only disarms; `enable != 0` arms and fires at once if
the test in `0x003ed55c` passes.

**`0x003ed6ec IsModelPrepare(int key)`** - record lookup by `key`; absent -> 0, else the
`0x003ed55c` result. No side effect beyond the `ParamList` churn of the test.

## 5. The outstanding-request counter

`requestModel` (`0x003ec582..0x003ec586`) increments the `.bss` word `0x013ef0b4`, reached
through the `.got` slot `0x01372570` (`R_ARM_RELATIVE`, no symbol). The only decrement read
is `0x003edcae..0x003edcb2` inside `0x003edc7c`, which runs after
`Event::getId()` matched and `Event::getParameter(0x1a, 5) == 0` (`0x003edca0..0x003edca6`);
that body continues past `0x003edcc0` and was **not** decoded here. `0x003ed0a4` is the
predicate "counter == 0" used by the tree-comp gate. The counter is *not*
`ModelManager`'s per-index array at `[this+0x14]` from E2748.

## 6. What this settles about E2748's candidate route

- `ViewBase::getModelInfo` does not reach the model through the `ModelManager` status
  counters and does not touch `this+0x7c`: it is a name -> id translation (`IdGenerator::Get`)
  plus a local registry probe (`0x0041c644`) and a delegate to the imported
  `View::getModelInfo`. The delegate is outside `libObj.so`; E2748's `ViewManager::getModelInfo`
  chain (`0x849590` / `0x8411ba` -> `ModelBase` slot `+0x2c`) is a candidate continuation, not
  a link established here.
- The ViewBase side of the model bridge is the three-part pattern above: a manager factory
  call on `this+0x7c` for requests, a per-record model-id vector at `this+0x100` with a
  readiness test and an armed flag for prepares, and one `View::pushEvent` with a
  `0x13xxxxxx` model-id code when a prepare is activated.
- Not established: the concrete type at `this+0x7c`; whether `this+0x100` is initialised by
  the constructor of `ViewBase` or of a derived class (no constructor was read); which
  `Event` ids `0x003edc7c` dispatches; the byte tested at `0x003490d0`; and any caller - all
  nine exports have no direct `bl`, tail `b` or relocated pointer reference inside
  `libObj.so` (`libobj.py refs` on each address and on address|1 returns only the row
  itself), so their only established reachability is from another library, which was not
  decoded.

## 7. Shard effect

`docs/libobj-map/shards/O1B_ux_viewbase_input.json`: the nine entries above move
`LOCATED -> DECOMPILED` with `evidence: ["E8501"]`. No `vaddr`, `size`, name, the `functions`
block or the `ux-viewbase-abi` item (stays `LOCATED`) is touched.

## 8. Next experiment

Replay the nine bodies in linked Unicorn with the `elf_linked_specs` linked tier (E2749) to
attack their recorded blockers (`linked-functions.jsonl`: `clean-runs-0-of-4` /
`1-of-4`, `indirect-call libc.so.6+0x5b5b8`, `kuser-helper`, `svc`) - a clean run would make
these rows `DECOMPILED` by the E7020 convention too. Decode the `BlogEventSequenceType` value
7 and event type 4 consumers in `viewUnified2.so` to close the prepare -> event loop.
