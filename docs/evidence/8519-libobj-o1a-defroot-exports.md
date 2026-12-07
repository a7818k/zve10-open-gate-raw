# E8519 - libObj.so shard O1A: the ten DefRootView framework exports decoded

- **Date:** 2026-12-01
- **Scope:** 100 % offline. Static read-only decode of ten exported Thumb-2 bodies of
  `libObj.so`, FW 2.00 updater image
  `/home/alex/Bionz-x-research-QEMU/firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so`,
  SHA-256 `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1`, ELF32 ARM
  little-endian shared object, load base 0 (map addresses are file addresses). Every
  `.dynsym` `st_value` of these ten is odd (`0x003dcd15`, `0x003dcfcb`, ...), so the bodies
  are Thumb; the map records the even entry address. No camera, USB, `/dev/mem`, SD or
  emulator operation was performed.
- **Status:** ten `DefRootView` framework exports `LOCATED -> DECOMPILED`. Each body was read
  instruction by instruction to its last byte, and every direct `BL`/`BLX` target was read as
  well. Nothing is raised to `SPEC_READY`: no original byte was executed here, and the
  virtual calls these bodies make land on `__cxa_pure_virtual` in `libObj.so` itself (the
  concrete overrides live in `viewUnified2.so`, which was not replayed).
- **Related:** E2748 (first decode of the four `DefRootView` bases, their vtables and field
  offsets, from the `def-root-view-boot` ABI item; used here only as a cross-check, every
  number below is re-read from the bytes); E2749 (the `linked-functions.jsonl` rows these ten
  already carry, all `LOCATED`); E2746 (PLT/GOT table of this image).

## 1. Input

| Item (shard O1A) | Address | Size | Symbol extent read (every byte decoded) |
| --- | --- | --- | --- |
| `ActionCheckerListBase::Exec()` | `0x003dcd14` | 12 B | `0x003dcd14..0x003dcd20` (6 x 16-bit, no branch) |
| `ActionCheckerListBase::IsReadyExec()` | `0x003dcfca` | 150 B | `0x003dcfca..0x003dd060` (ends with `b 0x003dd030`) |
| `ActionCheckerListBase::~ActionCheckerListBase()` | `0x003dd7ac` | 88 B | `0x003dd7ac..0x003dd804`: code to `0x003dd7fc`, then the two literal words at `0x003dd7fc`/`0x003dd800` |
| `ActionCheckerListBase::addChecker(int, CheckerBase*)` | `0x003de1e2` | 112 B | `0x003de1e2..0x003de252` (ends at `pop {r4,r5,r6,r7,pc}`, `0x003de252` is padding) |
| `ActionCheckerListBase::addAction(int, ActionBase*)` | `0x003de67a` | 34 B | `0x003de67a..0x003de69c` |
| `ActionEventMapBase::DispatchEvent(unsigned long)` | `0x003e81d8` | 12 B | `0x003e81d8..0x003e81e4` |
| `ActionEventMapBase::~ActionEventMapBase()` | `0x003e8294` | 56 B | `0x003e8294..0x003e82cc`: code to `0x003e82c2` (`nop`), pool `0x003e82c4`/`0x003e82c8` |
| `ActionEventMapBase::addAction(int, ActionBase*)` | `0x003e838c` | 34 B | `0x003e838c..0x003e83ae` |
| `CheckerBase::~CheckerBase()` | `0x00418e98` | 56 B | `0x00418e98..0x00418ed0`: code to `0x00418ec6` (`nop`), pool `0x00418ec8`/`0x00418ecc` |
| `CheckerBase::addUpdateEvent(unsigned long)` | `0x00418fa2` | 30 B | `0x00418fa2..0x00418fc0` |

Supporting bodies read to give the callees their meaning (none of them is a symbol in
`.dynsym`; they are internal rows):

| Address | What the bytes do |
| --- | --- |
| `0x003dcd82` | `{ *(u32*)out = 0; }` - clears an iterator slot |
| `0x003dcd8c`, `0x003dcdc4` | `iterator != end` test for the map at +4 / the list at +8: `subs` plus `it ne`/`movne r0,#1` |
| `0x003dcd9c` | `_Rb_tree` iterator increment: calls `std::_Rb_tree_increment` through PLT `0x0010274c` (GOT `0x0136c050`), stores the old node back |
| `0x003dcdaa`-family | `0x003dcdb0` returns `node+0x10` (start of the `_Rb_tree_node` value), `0x003dcde2` returns `node+0x8` (start of the `std::list` node value), `0x003dcdd4` is `list` iterator increment (`it = it->next`, second argument ignored), `0x003dce1a` returns `node+0x10` |
| `0x003dcfa6`/`0x003dcfc0` | begin of a tree: loads `[obj+0xc]` (leftmost) and stores it as the iterator |
| `0x003dcf84`/`0x003dcf9c` | end of a tree: the iterator is `obj+4`, the `_Rb_tree` header |
| `0x003dce4e`/`0x003dce56`/`0x003dce70` | `std::list` begin (`[obj]`, the header's `next`) and end (`obj`, the header itself) as iterators |
| `0x003ddd5e` | unique insert into the tree at its 2nd argument: builds a node pointer (`0x003ddc78`), copies the 4-byte key (`0x003dce88`) and writes the `{iterator,bool}` result (`0x003dce92`); result discarded by `addChecker` |
| `0x003de11a`, `0x003de5ba` | `std::map<int,T*>::operator[]`: lower-bound (`0x003dda2a` / `0x003ddbba`), compare with end (`0x003dceaa` / `0x003dcee6`), allocate and link a node when absent (`0x003dcebc` / `0x003dcefc`, node alloc `0x003ca9ec`), return the address of the 4-byte mapped slot |
| `0x003dd4de`, `0x003dd5a0`, `0x003dd6be` | three `_Rb_tree` erase-all instantiations: recursive post-order walk of the left child, then the right spine, freeing each node with `0x003dd4d2` / `0x003dd594` / `0x003dd6b2` -> `operator delete(void*)` PLT `0x000fef70` (GOT `0x0136aea8`, `_ZdlPv`) |
| `0x003dd50e`, `0x003dd5d0`, `0x003dd6ee` | clear helpers: erase-all, then re-initialise the header (self-links at `0x003dd0c6`/`0x003dd0ce`/`0x003dd0d6`/`0x003dd0de` -> `+4`,`+0xc`,`+8`,`+0x10`) and store 0 in the node count at `+0x14` |
| `0x003dd548`, `0x003dd60a`, `0x003dd728` | thin wrappers: clear the tree at `this+4`, `this+0x1c`, `this+0x34` respectively |
| `0x003dd554`, `0x003dd672`, `0x003dd788` | thin wrappers: erase all nodes of the tree at their argument (no header re-init, the object is dying) |
| `0x003dd616` | delete every element of the checker map (`+4`), then clear the map and clear the set at `+0x1c` (see section 5.1) |
| `0x003dd734` | delete every element of the action map (`+0x34`), then clear that map |
| `0x003e8240` | same as `0x003dd734` for the action map of `ActionEventMapBase` at `+4` |
| `0x00418d98` | `CheckerBase` check helper: if `[obj+4] != 0` call `obj->vptr[+0xc]()`, else return -1 |
| `0x00418dae` | `CheckerBase` ready helper: if `[obj+4] != 0` call `obj->vptr[+8]()`, else return 0 |
| `0x00418dc2` | `return (char*)obj + 8` - address of the `CheckerBase` update-event list |
| `0x00418e3e`/`0x00418e30` | `std::list` node-freeing loop (`r1 = [list]`, until `r1 == list`), each node through `operator delete(void*)` PLT `0x000fef70` |
| `0x00418dca` | `std::list` header re-init (`[obj] = obj; [obj+4] = obj`) |
| `0x00418e58` | `std::list` destructor: the freeing loop `0x00418e3e`, then tail to the header re-init `0x00418dca` |
| `0x00418e6c` | wrapper: `~list(this+8)` (tail `0x00418e58`) |
| `0x00418e7a`/`0x00418e88` | wrapper/wrapper: clear the list at their argument (freeing loop only) |
| `0x00418de0`, `0x00418dd4`, `0x00418e02` | list constructor/`_M_init` chain used by `addUpdateEvent` (`0x00418dd4` zeroes both words, `0x00418dca` self-links) |
| `0x00418e0a` -> `0x00418e02` | list node allocator: `operator new` and store the node pointer |
| `0x00418f50` | list node constructor: allocate (`0x00418f40` -> `0x00418f20`, `operator new`), write the 4-byte value at `node+8` (`0x003dd898`) |
| `0x00418f74`/`0x00418f8a` | `push_back`: construct the node then `_List_node_base::_M_hook` through PLT `0x000ffd38` (GOT `0x0136b2f8`, `_ZNSt15_List_node_base7_M_hookEPS_`) |
| PLT stubs reached | `0x00103ac8` = `blogEventSequence` (GOT `0x0136c674`, `_Z17blogEventSequence15BlogViewOrModeli21BlogEventSequenceTypeiii`, target `0x00847f5d`), `0x000fee50` = `__cxa_end_cleanup` (GOT `0x0136ae4c`), `0x000fef74` (veneer `0x000fef70`) = `operator delete(void*)` (GOT `0x0136aea8`, `_ZdlPv`) |

## 2. The three objects, as these bodies read and write them

**`ActionCheckerListBase` (`this` size 0x60, typeinfo `0x0133b838`, a `__class_type_info`
with no base class - the `R_ARM_ABS32` at `0x0133b838` targets
`_ZTVN10__cxxabiv117__class_type_infoE`, the 8-byte object has only `{vptr,name}`).**

| Offset | Content | Evidence in this slice |
| --- | --- | --- |
| `+0x00` | vptr = `0x0133b820` | the two setters below write it; the address point is `_ZTV`+8 |
| `+0x04` | `std::map<int, CheckerBase*>` (checkers) | `addChecker` writes it (`0x003de244`), both destructors erase it (`0x003dd56a`, `0x003dd616`) |
| `+0x1c` | `std::set<unsigned long>` (update events) | `addChecker` inserts every checker event here (`0x003de210..0x003de21a`), `0x003dd616` clears it, `0x003dd688` erases it |
| `+0x34` | `std::map<int, ActionBase*>` (actions) | `addAction` writes it (`0x003de684`), `0x003dd734` deletes it, `0x003dd79e` erases it |
| `+0x4c`,`+0x50`,`+0x54`,`+0x58`,`+0x5c` | five `int` blog words | `IsReadyExec` reads `+0x4c` and `+0x54`; the five one-instruction setters at `0x003dcd20`, `0x003dcd28`, `0x003dcd30`, `0x003dcd38`, `0x003dcd40` store `r1` there (`+0x4c`..`+0x5c`) |

**`ActionEventMapBase` (`this` size 0x2c, typeinfo `0x0133c8f8`, also a
`__class_type_info` with no base class).** `+0x00` vptr = `0x0133c8e8`; `+0x04`
`std::map<int, ActionBase*>` written by `addAction` (`0x003e8396`), whose mapped pointers are
deleted and whose nodes are erased by `~ActionEventMapBase`; `+0x1c`..`+0x28` the four blog
words (`SetBlogParam` `0x003e8212`, E2748), not touched by these three items.

**`CheckerBase` (`this` size 0x10, typeinfo `0x013409d0`, `__class_type_info`, no base
class).** `+0x00` vptr = `0x013409e0`; `+0x04` `ViewFunctionImplIf*` (the non-null guard of
the ready/check helpers `0x00418dae`/`0x00418d98`); `+0x08` `std::list<unsigned long>` with a
two-word header (`next` at `+0x08`, `prev` at `+0x0c`: `0x00418dd4`/`0x00418dca`), filled by
`addUpdateEvent`.

**Vtables (address point = `_ZTV`+8, all three read word by word from `.data.rel.ro` and
`.rel.dyn`; the `__cxa_pure_virtual` slots are `R_ARM_ABS32` relocations to the undefined
import, so the file word is 0 and the load-time value is the libstdc++ trap).**

| Class | `_ZTV` | address point | slots |
| --- | --- | --- | --- |
| `ActionCheckerListBase` | `0x0133b818` | `0x0133b820` | `+0` `0x003dd7ac` (D1, rel. `0x0133b820`); `+4` `0x003dd804` (D0, rel. `0x0133b824`); `+8`,`+0xc`,`+0x10`,`+0x14` `__cxa_pure_virtual` (rel. `0x0133b828`/`828`+4/`830`/`834`) |
| `ActionEventMapBase` | `0x0133c8e0` | `0x0133c8e8` | `+0` `0x003e8294` (D1); `+4` `0x003e82cc` (D0); `+8`,`+0xc` `__cxa_pure_virtual` (rel. `0x0133c8f0`/`f4`) |
| `CheckerBase` | `0x013409d8` | `0x013409e0` | `+0` `0x00418e98` (D1); `+4` `0x00418ed0` (D0); `+8`,`+0xc` `__cxa_pure_virtual` (rel. `0x013409e8`/`ec`) |

`Exec` calls `+0xc` and `DispatchEvent` and the checker ready helper call `+8`; in
`libObj.so` both are the trap. E2749's concrete derived classes (`HaltedCheck`,
`WaitingCheck`, `FirstViewExec`, `PreStableViewExec` from `ActionCheckerListBase`;
`AlwaysExec`, `StableExec`, `InitialExec`, `PreStableExec` from `ActionEventMapBase`; 12
checkers from `CheckerBase`, all in `viewUnified2.so`) are the overrides, and E2748 records
that libObj.so defines none of them.

## 3. The ten bodies

### 3.1 `ActionCheckerListBase::Exec()` `0x003dcd14` (12 B)

```
003dcd14  ldr  r3,[r0]        ; r3 = vptr (0x0133b820 at run time)
003dcd16  push {r7, lr}
003dcd18  add  r7, sp, #0
003dcd1a  ldr  r3,[r3,#0xc]   ; slot +0x0c
003dcd1c  blx  r3             ; this->vtable[+0xc]()  -- r0 = this, no other argument
003dcd1e  pop  {r7, pc}
```
No branch, no literal, no field access; the whole body is one virtual dispatch on slot
`+0xc`, whose `libObj.so` value is `__cxa_pure_virtual`. No caller inside `libObj.so`.

### 3.2 `ActionCheckerListBase::IsReadyExec()` `0x003dcfca` (150 B)

Registers used: `r4 = this`, `r8 = this+4` (checker map), `r6` = the sixth blog argument, a
counter seeded from `[this+0x54]` at `0x003dcfd8` and bumped by `adds r6,#1` at `0x003dd058`,
`r5` = one checker's ready result, `sb` = `[this+0x54]` reloaded in each pass plus the ready
flag (the fourth argument).

```
003dcfca  push.w {r4,r5,r6,r7,r8,sb,lr} ; sub sp,#0x14 ; r4=this ; r7=sp+8
003dcfd4  r8 = this+4
003dcfd8  r6 = [this+0x54]                ; sixth blog argument: counter, +1 per pass (0x003dd058)
003dcfda  bl 0x003dcd82(&it)            ; it = 0
003dcfe0  bl 0x003dcfc0(this+4)         ; it = begin()  = [this+4+0xc]
003dcfe6  [r7+4] = r0
003dce8.. loop head at 0x003dd030:
003dd030   bl 0x003dcf9c(this+4)        ; end() = this+4+4
003dd036   [r7] = r0
003dd03a   bl 0x003dcd8c(&it, &end)     ; 1 while it != end
003dd040   cmp r0,#0 ; bne body 0x003dcfea ; else return 0 (0x003dd04c..0x003dd052)
body 0x003dcfea:
003dcfec   sb = [this+0x54]
003dcff0   bl 0x003dcdb0(&it)           ; r0 = node+0x10 (the pair<int,CheckerBase*>)
003dcff4   r0 = [r0+4]                  ; the mapped CheckerBase*
003dcff6   bl 0x00418dae                ; ready helper: 0 if checker+4 == 0, else checker->vptr[+8]()
003dcffc   r5 = r0
003dcffe   if (r5) sb += 1              ; 0x003dcffe
003dd002   r3 = -10 (mvn r3,#9) ; r0 = 1 ; stm sp,{r3,r6}   ; stack args: -10, the counter r6
003dd00e   r1 = [this+0x4c] ; r2 = 0 ; r3 = sb
003dd012   blx 0x00103ac8             ; blogEventSequence(1, [this+0x4c], 0, sb, -10, r6)
003dd016   if (r5 == 0) goto 0x003dd046: return r5 = 0
003dd01e   r3 = [this]->vptr ; r3 = [r3+8] ; r2 = node+0x10 ; r1 = [r2]   ; the int checker key
003dd024   r0 = this ; blx r3         ; this->vtable[+8](key)
003dd02c   if (r0 != 0) { movs r0,#1 ; return 1 }   ; 0x003dd04a
003dd056   else: r0 = &it ; r6 += 1 (0x003dd058) ; it = 0x003dcd9c(&it) ; goto loop head
```

Call edges: `0x003dcd82`, `0x003dcfc0`, `0x003dcf9c`, `0x003dcd8c`, `0x003dcdb0` (twice),
`0x00418dae` (the `CheckerBase` ready helper), PLT `0x00103ac8` -> `blogEventSequence`
6-argument overload `0x00847f5c` (GOT slot `0x0136c674`, target `0x00847f5d`), `0x003dcd9c`
(`_Rb_tree_increment` through PLT `0x0010274c`), and the indirect `this->vtable[+8](int)`.
Literals: `1` (BlogViewOrModel argument), `0` (BlogEventSequenceType argument), `-10`
(0xfffffff6, the fifth blog argument), the `+1`/`0` ready increment of `sb`, and the offsets
`+0x4c`, `+0x54`. The sixth blog argument is not a constant: `r6` starts at `[this+0x54]` and
each completed pass adds 1 (`0x003dd058`), so pass n sends `[this+0x54]+n`. Result: 1 when
some checker is attached (`checker+4 != 0`), its own `vptr[+8]()` reports ready, and
`vtable[+8](key)` then returns non-zero; 0 otherwise.

### 3.3 `ActionCheckerListBase::addChecker(int key, CheckerBase* c)` `0x003de1e2` (112 B)

```
key -> [r7+4] ; r4 = r2 = c ; r5 = this
r6 = 0x00418dc2(c) = (char*)c + 8      ; the checker's update-event list
it = 0 ; it = 0x003dce56(r6)           ; begin() of that list
loop head 0x003de228: end = 0x003dce70(r6) ; while (0x003dcdc4(&it,&end) != 0):
    v = 0x003dcde2(&it)                ; node+8 -> the unsigned long event
    0x003ddd5e(&tmp, this+0x1c, v)     ; updateEvents.insert(v), result discarded
    0x003dcdd4(&it, 0)                 ; it = it->next
slot = 0x003de11a(this+4, &key)        ; checkers[key] (operator[])
*slot = c
```
Call edges: `0x00418dc2`, `0x003dcdba`, `0x003dce56`, `0x003dce70`, `0x003dcdc4`,
`0x003dcde2`, `0x003ddd5e`, `0x003dcdd4`, `0x003de11a`, and the `std::map` node allocation
`0x003ca9ec` reached inside `0x003de11a`. Branch: one loop test (`bne 0x003de208` /
`b 0x003de228`). No literal beyond the frame offsets.

### 3.4 `ActionCheckerListBase::addAction(int key, ActionBase* a)` `0x003de67a` (34 B)

`slot = 0x003de5ba(this+0x34, &key)` then `*slot = a` - i.e. `actions[key] = a` on the map
at `+0x34`, nothing else. `0x003de5ba` is the same `std::map<int, ActionBase*>::operator[]`
instantiation `ActionEventMapBase::addAction` uses.

### 3.5 `ActionEventMapBase::DispatchEvent(unsigned long ev)` `0x003e81d8` (12 B)

```
003e81d8  ldr r3,[r0] ; push {r7,lr} ; add r7,sp,#0
003e81de  ldr r3,[r3,#8]
003e81e0  blx r3                      ; this->vtable[+8](ev)  -- r1 = ev is preserved
003e81e2  pop {r7, pc}
```
Slot `+8` is `__cxa_pure_virtual` in `libObj.so` (`0x0133c8f0`); the concrete
`AlwaysExec`/`StableExec`/`InitialExec`/`PreStableExec` overrides are in `viewUnified2.so`
(E2748/E2749). No caller inside `libObj.so`.

### 3.6 `ActionEventMapBase::addAction(int key, ActionBase* a)` `0x003e838c` (34 B)

`slot = 0x003de5ba(this+4, &key)`; `*slot = a`. Identical shape to 3.4 with the map at `+4`.

### 3.7 `CheckerBase::addUpdateEvent(unsigned long ev)` `0x00418fa2` (30 B)

```
00418fa2  push {r7,lr} ; sub sp,#8 ; r7 = sp
00418fa8  r3 = r7+8 ; r0 = this+8 (the list) ; str r1,[r3,#-4]!   ; stack slot = ev
00418fb2  r1 = &ev ; bl 0x00418f8a(this+8, &ev)                   ; list.push_back(ev)
00418fb8  sp += 8 ; pop {r7, pc}
```
`0x00418f8a` = `0x00418e0a` (allocate the node) + `0x00418f74` (write the value at
`node+8`, `0x003dd898`) + `_List_node_base::_M_hook` through PLT `0x000ffd38` (GOT
`0x0136b2f8`). Return value unused; the function returns whatever `_M_hook` left.

## 4. The three destructors

All three are `D2` (base-object) destructors with `noexcept`-style double paths: a normal
path ending in `pop {..., pc}` and an exception landing pad ending in
`__cxa_end_cleanup` (PLT `0x000fee50`). **None of the three calls a base-class destructor**,
because none of the three has a base class (`__class_type_info`, no base pointer in the
typeinfo object) and none ends in a tail branch: the normal path returns after tearing down
its own members.

### 4.1 `~ActionCheckerListBase()` `0x003dd7ac` (88 B), deleting sibling `0x003dd804`

```
003dd7ac  ldr r3,[pc,#0x4c]  -> 0x00f8cb6c ; ldr r2,[pc,#0x50] -> 0x00009030
003dd7b0  add r3, pc         ; pc = 0x003dd7b4 -> r3 = 0x0136a320 (GOT base)
003dd7b6  ldr r3,[r3,r2]     ; GOT slot 0x01373350 (R_ARM_RELATIVE, content 0x0133b818)
003dd7bc  adds r3, #8        ; r3 = 0x0133b820, the address point
003dd7be  str r3,[r4], #0x34 ; this->vptr = 0x0133b820 ; r4 = this+0x34
003dd7c2  bl 0x003dd616      ; delete all checkers and clear +4 map / +0x1c set
003dd7c8  bl 0x003dd734      ; delete all actions and clear +0x34 map
003dd7ce  bl 0x003dd79e(this+0x34)  ; erase the action map's nodes
003dd7d6  bl 0x003dd688(this+0x1c)  ; erase the update-event set's nodes
003dd7dc  bl 0x003dd56a(this+4)     ; erase the checker map's nodes
003dd7e0  mov r0, r5 (this) ; pop {r4,r5,r7,pc}
pad 0x003dd7e4: 0x003dd79e(this+0x34) ; 0x003dd688(this+0x1c) ; 0x003dd56a(this+4) ;
                blx 0x000fee50 (__cxa_end_cleanup)
pool 0x003dd7fc = 0x00f8cb6c, 0x003dd800 = 0x00009030
```
Member teardown order: (1) vptr reset, (2) checkers map + update-event set emptied with
each `CheckerBase` deleted through `vptr[+4]`, (3) actions map emptied with each
`ActionBase` deleted through `vptr[+4]`, (4) the actions map object, (5) the set object,
(6) the checkers map object. The deleting destructor `D0` at `0x003dd804` (20 B,
`0x003dd804..0x003dd818`, E2748's vtable slot `+4`) is
`0x003dd7ac(this); operator delete(this)` (PLT `0x000fef74`, `_ZdlPv`) and returns `this`;
it is reachable only through vtable slot `+4` (`0x0133b824`), it has no `.dynsym` name and no
other caller. The stray-looking words at `0x003dd7fc..0x003dd804` are the literal pool, not
code (`ldr r3,[pc,#0x4c]` of `0x003dd7ac` reads `0x003dd7fc`).

### 4.2 `~ActionEventMapBase()` `0x003e8294` (56 B), deleting sibling `0x003e82cc`

```
003e8294  ldr r3,[pc,#0x2c] -> 0x00f82084 ; ldr r2,[pc,#0x30] -> 0x00005b68
003e8298  add r3, pc        ; r3 = 0x0136a320 ; ldr r3,[r3,r2] ; GOT 0x0136fe88
003e82a4  adds r3, #8       ; r3 = 0x0133c8e8 ; str r3,[r4],#4   ; r4 = this+4
003e82aa  bl 0x003e8240(this) ; delete every ActionBase of the +4 map, then clear it
003e82b0  bl 0x003dd79e(this+4) ; erase the +4 map's nodes
003e82b4  mov r0, r5 ; pop {r4,r5,r7,pc}
pad 0x003e82b8: 0x003dd79e(this+4) ; blx __cxa_end_cleanup
nop at 0x003e82c2 ; pool 0x003e82c4 = 0x00f82084, 0x003e82c8 = 0x00005b68
```
Order: vptr, delete and clear the single map at `+4`, erase its nodes. No base destructor.
`D0` = `0x003e82cc`: `0x003e8294(this); operator delete(this)`.

### 4.3 `~CheckerBase()` `0x00418e98` (56 B), deleting sibling `0x00418ed0`

```
00418e98  ldr r3,[pc,#0x2c] -> 0x00f51480 ; ldr r2,[pc,#0x30] -> 0x00007ce0
00418e9c  add r3, pc        ; r3 = 0x0136a320 ; ldr r3,[r3,r2] ; GOT 0x01372000
00418ea8  adds r3, #8       ; r3 = 0x013409e0 ; str r3,[r4],#8   ; r4 = this+8
00418eae  bl 0x00418e6c(this) ; ~list(this+8): free every node, re-init the header
00418eb4  bl 0x00418e88(this+8) ; clear this+8 again (freeing loop only)
00418eba  mov r0, r5 ; pop {r4,r5,r7,pc}
pad 0x00418ebc: 0x00418e88(this+8) ; blx __cxa_end_cleanup
nop at 0x00418ec6 ; pool 0x00418ec8 = 0x00f51480, 0x00418ecc = 0x00007ce0
```
Order: vptr, the `std::list` at `+8` (nodes freed through `operator delete`, header
re-initialised by `0x00418dca`), then a second clear of the same
list (redundant after the destructor, but that is what the bytes do). The `ViewFunctionImplIf*`
at `+4` is not an owning pointer and is not touched. No base destructor. `D0` = `0x00418ed0`:
`0x00418e98(this); operator delete(this)`.

## 5. What is established, what is not

1. **`0x003dd616` semantics.** It iterates the checker map at `+4` (`0x003dcf9c`/`0x003dcdb0`),
   calls `vptr[+4]` (the deleting destructor) on every non-null mapped `CheckerBase*`
   (`0x003dd63a..0x003dd63e`), then clears the `+4` map (`0x003dd548`) and the `+0x1c` set
   (`0x003dd60a`). The same helper is entered from `ActionCheckerListBase`'s constructor
   (E2748), where it runs on the empty containers.
2. **Virtual targets in `libObj.so` are the trap.** `Exec` (`+0xc`), `DispatchEvent` (`+8`),
   `IsReadyExec`'s own `+8` call and the checker ready helper's `+8` call all read a slot
   that is `__cxa_pure_virtual` in these three vtables, so `libObj.so` itself never runs a
   concrete checker or action here; the behaviour at run time is fixed by `viewUnified2.so`
   overrides, which were not executed or decoded in this record.
3. **Blog trace shape.** `IsReadyExec` emits one `blogEventSequence(1, [this+0x4c], 0,
   [this+0x54]+ready, -10, counter)` per map entry, before the `vtable[+8](key)` query; the
   call also runs when the mapped pointer is null (`0x00418dae` then returns 0). `counter`
   is seeded from `[this+0x54]` and incremented once per completed pass (`adds r6,#1` at
   `0x003dd058`), so it is not the constant `[this+0x54]`. The numeric meaning of
   `BlogViewOrModel = 1`, of the 0 type and of the `-10` code is not established; E2748 uses
   the same 6-argument overload from `ActionEventMapBase::execAction`.
4. **Checker ownership.** Checkers and actions are owned (`vptr[+4]` delete), not borrowed.
   `addChecker` additionally copies each checker's update events into the list-owner's
   `+0x1c` set; the set is never consulted by the ten bodies read here (E2748 names
   `IsUpdateEvent` `0x003dd3c6`, not re-read in this slice).
5. **Frames and results.** `addChecker` and `addAction` leave `r0` holding the address of the
   mapped slot they just wrote (nothing in `libObj.so` reads that value back); `Exec`,
   `DispatchEvent` and `addUpdateEvent` return what they call through; `IsReadyExec` returns
   int 0/1. No `SVC`, no `mrc`, no absolute literal other than the three vtable GOT arches
   (which are GOT-base + small index, load-base independent).
6. **No execution.** Because nothing was run, none of the ten is `SPEC_READY`
   (E2748's replay covered the constructors only, and explicitly left the non-empty map
   paths of `0x003dd616`/`0x003dd734` undecoded).

## 6. Map effect

Shard `docs/libobj-map/shards/O1A_elf_abi_defroot.json`: ten export items
`LOCATED -> DECOMPILED` (evidence `E8519`), shard `functions` block `located: 10 -> 0`,
`decompiled: 12 -> 22`, `total` and `unmapped` unchanged (22/0); the ABI item
`def-root-view-boot` (DECOMPILED, E2748) is not touched. Ledger
`docs/libobj-map/O1A-defroot-exports.jsonl` has one row per promoted export.
