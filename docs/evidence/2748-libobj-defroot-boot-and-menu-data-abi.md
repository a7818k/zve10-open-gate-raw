# E2748 - libObj.so ABI items O1A def-root-view-boot and O1C gen-menu-data-abi: decoded and partly replayed

2026-11-30. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or network access. This record grades two `libObj.so` ABI items:

| Item | Shard | Old | New | Evidence tag |
| --- | --- | --- | --- | --- |
| `def-root-view-boot` "DefRootView / CheckerBootState / ObjPower startup contract" | O1A | LOCATED | **DECOMPILED** | `E2748:O1A:defroot-mroot` |
| `gen-menu-data-abi` "GEN_* widget hierarchy and CmnViewMenuData menu binding" | O1C | LOCATED | **DECOMPILED** | `E2748:O1C:menu-gen` |

No export item, function row, tag or import changes state. The other items of this task (`ux-viewbase-abi`, `model-camera-state`, and the DECOMPILED `inf-movie-encoder-abi` and `obj-display-renderer`) are unchanged; section 5 says why.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libObj.so` (ELF32 LE ARM, `ET_DYN`, Thumb-2) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| `nflasha15_unpacked/lib/viewUnified2.so` (read for RTTI only, by `defroot`) | 11,530,552 | `1e2867b6bff2d4fd4d3b93bacf8c7da0b9a86f266b4ba1763230e33badb6e7f2` |
| `nflasha15_unpacked`, `nflasha7_unpacked` (string search only, by `defroot`) | 919 regular files | - |
| Map index `libobj_indexer build` (same build as E2745) | 60,213 function rows | image hash checked through the `meta` table |

Tools: Python 3.14.5, Capstone 5.0.7, Unicorn 2.1.4, pyelftools 0.33. New `tools/research/libobj_abi_replay.py` (replays, RTTI enumeration, PLT closure, reference search `refs`, DefRootView subclass and string scan `defroot`); `tools/research/arm_plt.py` (unchanged) resolves the PLT. Unit tests: `tests/test_libobj_abi_replay.py`. Map-first: `knowledge_map query DefRootView` and `query ObjPower` return frontier F01 of `l3-userspace` (E0657), which this record extends; no claim there is retracted.

## 1. Method

**Image.** Every `PT_LOAD` is mapped at its link address (load base 0), `p_memsz` zero-filled. `R_ARM_RELATIVE` words already hold their final value at base 0 (`DT_REL`). A symbol relocation to a defined symbol receives its `st_value`; one to an undefined symbol receives a sentinel `0xEE000000 + 8*k` in an unmapped page.

**Stops, never synthesized returns.**

- `plt-stop`: any instruction fetch inside `.plt`. The import name, r0-r11, LR and four stack words are recorded. Providers come from `docs/libobj-map/import-providers.json` (E2741): `memset`, `strncpy` in `libc.so.6`; `_Znwj`, `__cxa_pure_virtual` and the `_Rb_tree_*` helpers in `libstdc++.so.6`. Some PLT targets are libObj's own exports (`blogEventSequence`, `testmode_debugPrint`, `setBlogData`, `CmnViewMenuData::getId`, `CmnViewMenuData::initMenuData`, `ActionCheckerListBase::SetBlogParam`); they are called through the PLT because they are preemptible, so they are stops too.
- `import-fetch-stop`: a fetch of an undefined-symbol sentinel. Here it is always `__cxa_pure_virtual`, reached through a pure slot of a real vtable.
- `logger-stop`: the entry of three in-library blog helpers. Their static call closure (`libobj_abi_replay closure`, four functions each) reaches only these PLT stubs: `0x6b4c52` -> `memset`, `setBlogData`; `0x3fe464` -> `memset`, `setBlogData`, `strncpy`; `0x3fe3d4` -> `memset`, `setBlogData`. `closure` also lists every site it cannot follow (`tbb`/`tbh`, a register branch other than `bx lr`, a write to pc that is not a return); for the three helpers that list is empty, so these PLT sets are the whole closures. A logger call is an accepted stop.

**Constructed state (labelled, path selection only).** Objects live in a heap at `0x20000000` with labels (`ACLB`, `CB`, `M_ROOT`, `CVMD`, ...). They carry the real vtable pointers recovered from RTTI (section 1.1). `std::map` members are built as libstdc++ `_Rb_tree` (header at map+4, node: color, parent, left, right, key at +0x10, mapped value at +0x14, count at map+0x14). `std::list` members are built as circular node lists. Each replay enters a function at its own start with r0-r3 and stack arguments set, LR = a return trap, and a 20,000-instruction ceiling. A receipt records the stop, every heap write with its writing PC, and a SHA-256 of the executed-address trace.

### 1.1 RTTI and vtables

`rtti_tables` finds every typeinfo object by its `R_ARM_ABS32` to `__cxxabiv1::__class_type_info`, `__si_class_type_info` or `__vmi_class_type_info` with in-place addend 8. It reads the name through the relocated name pointer and the bases through relocated words. A vtable is a relocated word that points at a typeinfo, preceded by an offset-to-top word that is 0 or negative; its slots are the following relocated words that are odd `.text` addresses or undefined symbols. libObj.so has 3,655 typeinfo objects (3,104 `si`, 505 `class`, 46 `vmi`) and 4,010 vtables. `defroot` applies the same reader to `viewUnified2.so` (2,429 typeinfo objects), where a base can also be an undefined `_ZTI...` symbol.

### 1.2 Reference search

`refs` lists every site of libObj.so that reaches a set of target addresses (bit 0 ignored), by three searches over the whole image:

- branch: a Thumb `BL`, `BLX`, `B.W`, `B<c>.W`, `B` or `B<c>` decoded at every halfword offset of `.text`, kept only when Capstone decodes the same branch at that site;
- word: a relocated word (`R_ARM_RELATIVE` value, or the value of a symbol relocation) equal to a target; words inside the item's own vtables and typeinfo are dropped;
- PIC: `ADD rX, pc` at A preceded within 64 bytes by `LDR rX,[pc,#imm]` whose literal L gives L + A + 4 = target.

It does not see calls through a vtable or another register value loaded at run time. A unit test checks the PIC search on a known site (`0x6b6caa` builds `0xfc4645` from `LDR r3,[pc,#0x98]` at `0x6b6c9c`).

## 2. O1A `def-root-view-boot`

### 2.1 What libObj.so holds, and what it does not

- `libObj.so` exports the four `DefRootView` framework base classes: `ActionCheckerListBase`, `ActionEventMapBase`, `ActionBase`, `CheckerBase` (all 22 O1A exports). `defroot` checks the bases of all 3,655 typeinfo objects in libObj.so: none has one of the four as a base (`libobj_children` is empty), so libObj.so defines no concrete checker or action class.
- `defroot` searches the bytes of the 919 regular files of `nflasha15_unpacked` and `nflasha7_unpacked` (symlinks not followed). `CheckerBootState` occurs only in `viewUnified2.so`; `ObjPower` occurs in none of them. A missing string does not locate the producer: E0657 places the `ObjPower` producer (`0x0059000E` -> `0x0055011E..0x00550123`) in `av-cam.bin` RTOS / sub-micro code. This record does not decode it.
- `defroot` reads the RTTI of `viewUnified2.so`. It derives its concrete classes from the libObj.so typeinfo through undefined-symbol relocations: 12 classes derive from `_ZTIN11DefRootView11CheckerBaseE` (`CheckerBootKey`, `CheckerBootState`, `CheckerBootType`, `CheckerNeedSalvage`, `CheckerUUGUpdateInit`, `CheckerUSBAndClockReady`, `CheckerUSBAndClockReady4FirstView`, `CheckerUSBCharge`, `CheckerUSBConnect`, `CheckerInputActive`, `CheckerTimeSetteled`, `CheckerPreStableViewEnd`); `CheckerBootStateWaiting` and `CheckerBootStateHalted` derive from `CheckerBootState`. `HaltedCheck`, `WaitingCheck`, `FirstViewExec`, `PreStableViewExec` derive from `_ZTIN11DefRootView21ActionCheckerListBaseE`; `AlwaysExec`, `StableExec`, `InitialExec`, `PreStableExec` derive from `_ZTIN11DefRootView18ActionEventMapBaseE`. `ActionBase` has no exported typeinfo in libObj.so; `viewUnified2.so` carries its own `N11DefRootView10ActionBaseE` (`class`) and 104 classes derive from it.
- The link from the checkers to `M_ROOT` comes from E0657, not from this record: E0657 reports `CheckerBootState` waiting on `model/ROOT` param 0x104 and on 0x10B. `M_ROOT` is libObj.so's class `ModelRoot` (primary base chain `ModelRoot <- ModelBase <- Model <- FSM`, vtable `0x134ec30`, factory `ModelRootToInstance` `0x6b4534` allocating `0xe8` bytes). Sections 2.4-2.6 decode its `onGetInfo` and one candidate query route from a view, `View::getModelInfo` (section 2.5). The checker bodies that would make the query are in `viewUnified2.so` and were not decoded, so which route they use is not established.

### 2.2 Framework layouts and vtables

| Class | Size | vtable (address point) | Slots |
| --- | ---: | --- | --- |
| `ActionCheckerListBase` | 0x60 | `0x133b818` (`0x133b820`) | +0 D1 `0x3dd7ac`, +4 D0 `0x3dd804`, +8 pure (called by `IsReadyExec` with a checker key), +0xc pure (called by `Exec`), +0x10 pure, +0x14 pure (both called by `Initialize`) |
| `ActionEventMapBase` | 0x2c | `0x133c8e0` (`0x133c8e8`) | +0 D1 `0x3e8294`, +4 D0 `0x3e82cc`, +8 pure (called by `DispatchEvent`), +0xc pure (called by `Initialize`) |
| `ActionBase` | 8 | `0x133f638` (`0x133f640`) | +0 D1 `0x404b54`, +4 D0 `0x404b70`, +8 pure (called by the run helper `0x404ba0`) |
| `CheckerBase` | 0x10 | `0x13409d8` (`0x13409e0`) | +0 D1 `0x418e98`, +4 D0 `0x418ed0`, +8 pure (called by the ready helper `0x418dae`), +0xc pure (called by the check helper `0x418d98`) |

No symbol names the pure slots; the table says which libObj.so function calls each one. Words such as "ready", "check" and "run" below are descriptive names, not symbols.

Fields. `ActionCheckerListBase`: +4 `std::map<int, CheckerBase*>` (checkers), +0x1c `std::set<unsigned long>` (update events), +0x34 `std::map<int, ActionBase*>` (actions), +0x4c..+0x5c five blog words. `ActionEventMapBase`: +4 `std::map<int, ActionBase*>`, +0x1c, +0x20, +0x24, +0x28 blog words. `ActionBase` and `CheckerBase`: +4 `ViewFunctionImplIf*`; `CheckerBase` +8 `std::list<unsigned long>` (update events).

### 2.3 Framework code paths

| Function | Path (exact addresses) |
| --- | --- |
| `ActionCheckerListBase()` `0x3dd818` | vptr at `0x3dd836`; map/set constructors `0x3dd214` (+4), `0x3dd260` (+0x1c), `0x3dd2ac` (+0x34); then `0x3dd616` and `0x3dd734` (also called by the destructor, where they return on empty maps); `SetBlogParam(this, 2, 0, 0x2000, 0x3000, 0x4000)` through the PLT at `0x3dd86e` |
| `SetBlogParam(a,b,c,d,e)` `0x3dcd48` | `+0x4c=a` (`0x3dcd20`), `+0x50=b` (`0x3dcd28`), `+0x54=c` (`0x3dcd30`), `+0x58=d` (`0x3dcd38`), `+0x5c=e` (tail `0x3dcd7e` -> `0x3dcd40`) |
| `Initialize(vf)` `0x3dccf8` | `vf == NULL` returns; else `vptr[+0x10](this)` (`0x3dcd06`), `vptr[+0x14](this, vf)` (`0x3dcd10`) |
| `Exec()` `0x3dcd14` | `vptr[+0xc](this)` (`0x3dcd1c`) |
| `addChecker(key, c)` `0x3de1e2` | for each event of `c`'s list (`0x418dc2` gives `c+8`): insert into the +0x1c set (`0x3ddd5e` at `0x3de21a`); then `checkers[key] = c` (`0x3de11a` at `0x3de244`, store `0x3de248`) |
| `addAction(key, a)` `0x3de67a` | `actions[key] = a` (`0x3de5ba` at `0x3de68e`, store `0x3de692`) |
| `IsUpdateEvent(ev)` `0x3dd3c6` | `set(+0x1c).count(ev) != 0` (`0x3dd39a` at `0x3dd3d8`) |
| `execCheck(key)` `0x3de184` | key absent (`0x3dd98e` at `0x3de1a2`) -> -1 (`0x3de1d2`); else `r = check(checkers[key])` (`0x418d98`: `vf ? vptr[+0xc] : -1`), `blogEventSequence(1, [+0x4c], 0, r+[+0x58], -10, key+[+0x58])` (`0x3de1cc`), return r |
| `execAction(key)` `0x3de624` | key absent (`0x3ddb1e` at `0x3de642`) -> return; else `blogEventSequence(1, [+0x4c], 0, [+0x5c], -10, key+[+0x5c])` (`0x3de65e`), then run `actions[key]` (`0x404ba0`: `vf ? vptr[+8]`) |
| `IsReadyExec()` `0x3dcfca` | over the checkers in key order: `ready = vf ? vptr[+8] : 0` (`0x418dae` at `0x3dcff6`); `blogEventSequence(1, [+0x4c], 0, [+0x54]+(ready != 0), -10, [+0x54]+i)` (`0x3dd012`; the 1 is added only when ready is nonzero, `cbz` at `0x3dcffc`, `add` at `0x3dcffe`); not ready -> return 0 (`0x3dd046`); `this->vptr[+8](this, key)` (`0x3dd028`) nonzero -> return 1 (`0x3dd04a`); else next (`0x3dd05a`, `_Rb_tree_increment` through the PLT); end -> 0 |
| `ActionEventMapBase()` `0x3e82e0` | vptr at `0x3e82f4`; map `0x3dd2ac` (+4); `SetBlogParam(this, 2, 0, 0x1000, 0x1000)` through the PLT at `0x3e8310` |
| `ActionEventMapBase::SetBlogParam(a,b,c,d)` `0x3e8212` | `+0x24=a`, `+0x28=b`, `+0x1c=c`, `+0x20=d` (`0x3e81f2`, `0x3e81fa`, `0x3e8202`, `0x3e820a`) |
| `DispatchEvent(ev)` `0x3e81d8`; `Initialize(vf)` `0x3e81e4` | `vptr[+8](this, ev)` (`0x3e81e0`); `vf ? vptr[+0xc](this, vf)` (`0x3e81ee`) |
| `ActionEventMapBase::execAction(key)` `0x3e832c` | absent -> return; else `blogEventSequence(1, [+0x24], 0, [+0x28]+[+0x20], -10, key+[+0x1c])` (`0x3e8370`), run `actions[key]` (`0x3e837e`) |
| `ActionEventMapBase::addAction(key, a)` `0x3e838c` | `actions[key] = a` on the +4 map (`0x3de5ba` at `0x3e83a0`, store `0x3e83a4`) |
| `ActionBase(vf)` `0x404b84` | `+4 = vf` (`0x404b90`), vptr (`0x404b94`) |
| `CheckerBase(vf)` `0x418ee4`; `addUpdateEvent(ev)` `0x418fa2` | `+4 = vf` (`0x418ef4`), vptr (`0x418efa`), empty list at +8; `push_back` into the +8 list (`0x418f8a`, `_Znwj(0xc)` then `_List_node_base::_M_hook`) |
| `~ActionCheckerListBase()` `0x3dd7ac` | vptr (`0x3dd7be`); `0x3dd616` and `0x3dd734` (each with one indirect call; only their empty-map paths are replayed); member destructors `0x3dd79e` (+0x34), `0x3dd688` (+0x1c), `0x3dd56a` (+4). The other two destructors are replayed on empty containers only; their non-empty paths are not decoded. |

**No startup order is claimed for libObj.so.** `refs o1a` (section 1.2) searches for references to the 22 exports, their PLT stubs and the four vtables. It finds no branch, relocated word or PIC site for 17 exports, among them `addChecker`, `addAction`, `Initialize`, `IsReadyExec`, `execCheck` and `execAction` of both classes, `DispatchEvent`, `Exec`, `IsUpdateEvent`, `addUpdateEvent` and the four constructors. The 11 sites it finds are: the two constructors calling their `SetBlogParam` through the PLT (`0x3dd86e`, `0x3e8310`), three D0 calling their D2 (`0x3dd80a`, `0x3e82d2`, `0x418ed6`), the two `SetBlogParam` PLT GOT entries and the GOT slots of the four vtables. `Initialize(vf)` only dispatches the pure slots +0x10 and +0x14 (`0x3dcd06`, `0x3dcd10`), and a subclass may build its lists inside them. The order in which lists are built, armed and evaluated is therefore set by callers in `viewUnified2.so`, which were not decoded. Within one call, `IsReadyExec` visits the checker map from its leftmost node through `_Rb_tree_increment`, so in ascending key order; `execCheck`/`execAction` run one entry with a blog record.

### 2.4 M_ROOT boot information (`onGetInfo`, ModelRoot vtable slot 18 `+0x48`, `0x6b2c18`)

Guards: byte `+0xe4` (`m_getEnable`) zero -> log `[M_ROOT] onGetInfo() m_getEnable==false` (`0x6b2c38`), return -1 (`0x6b2c56`); `params == NULL` -> logger, return 0 (`0x6b30e4`); id > 10 -> logger "Unknown InformationID" (`0x6b30b4`). Otherwise `tbh` at `0x6b2c66`. Each case allocates a `PrmNumber` (`_Znwj(0x14)`; constructor `0x345604` calls `ParamBase(1)` through the PLT, stores the field word at +0x10 and the `9PrmNumber` vtable `0xf05640` address point) from one field and adds it to the `ParamList` (`ParamList::add`, `0x6b2e56`/`0x6b2d86`), then returns 0. The INFO name of each case is the one in its own failure log string.

| id | Case | INFO (log string) | ParamList id <- field |
| ---: | --- | --- | --- |
| 0 | `0x6b2cc2` | `INFO_BOOT_INFO` | six numbers, added only when all six are allocated: 0x102 <- +0xa8, 0x100 <- +0x88, 0x101 <- +0x90, 0x10a <- +0x9c, 0x103 <- +0xa4, 0x104 <- +0x84 (`0x6b2d4a..0x6b2d86`) |
| 1 | `0x6b2e3e` | `INFO_IS_TIME_SETTLED` | 0x102 <- +0xa8 |
| 2 | `0x6b2e82` | `INFO_BOOT_KEY` | 0x100 <- +0x88 |
| 3 | `0x6b2ec4` | `INFO_BOOT_TYPE` | 0x101 <- +0x90 |
| 4 | `0x6b2f06` | `INFO_POWER_OFF_CANCEL_KEY` | 0x10a <- +0x9c |
| 5 | `0x6b2f48` | `INFO_SALVAGE_INFO` | 0x103 <- +0xa4 |
| 6 | `0x6b2f8a` | `INFO_BOOT_STATE` | 0x104 <- +0x84 |
| 7 | `0x6b2c80` | `INFO_EE_CAP` | 0x10b <- +0xac |
| 8 | `0x6b2fcc` | `INFO_BOOT_KEY_LEVELS` | 0x10c <- `PrmNumberList` (`_Znwj(0x1c)`) of 25 values `0x6b5630(this, [+0x8c], i)`, i = 0..24 |
| 9 | `0x6b302c` | `INFO_POWER_OFF_FACTOR` | 0x105 <- +0xa0 |
| 10 | `0x6b306e` | `INFO_BOOT_BIS` | 0x10d <- +0x94 |

`0x6b5630(this, mask, i)` searches a 24-entry table of 12-byte records at `0x12ff528` for `entry[+4] == i` and returns `(mask >> entry[+0]) & 1`, or 0 when no entry matches; it then calls the logger helper `0x6b4c52`.

Value mappings (each path reaches the logger helper `0x6b4c52`; the unknown-value paths then also call `testmode_debugPrint` through the PLT, at `0x6b504a`, `0x6b5196` and `0x6b5252`; the result register is then copied to r0):

- `getAppBootType` `0x6b4f84`: 1->1, 2->2, 4->3, 8->4, -1->0; any other value -> 0 and `[M_ROOT] getAppBootType() BootType:Unknown Value` (`0x6b5046`).
- `getAppEeCap` `0x6b510c` (`tbb` at `0x6b511a`): 1..4 -> unchanged; other -> 0 and `getAppEeCap() EECAP:Unknown Value` (`0x6b5192`).
- `getModelBaseBootType` `0x6b51a4`: 1->1, 4->2, 8->3, 2->0, -1->0; other -> 0 and `getModelBaseBootType() BootType:Unknown Value` (`0x6b524e`). The map index has no `.ARM.exidx` row at `0x6b51a4`; row `0x6b510c` covers both functions. E2742's ledger already names `0x6b51a4` (a `bl_target` start) as the function of the `0x6b524e` string site.
- The action at `0x6b6c9c` calls blog helper `0x3fe464(this, 0xd, 0x3f7, "ActionStartStillEdit")` (`0x6b6cae`), builds `MWF::ObjMsg(0x3900, 0x3003)` (`0x6b6cbe`) with `ParamStd<uint8>(4)` as parameter 0x1025 (`0x6b6cd4`), sends it with `0x6b69b4(this, msg, 9)` (`0x6b6ce0`; closure reaches `MWF::ObjIf::IssueCommandAsync`), then stores `+0x8c = 1` (`0x6b6ce8`) and `+0x90 = -1` (`0x6b6cf2`) and calls blog helper `0x3fe3d4` (`0x6b6d0a`).

E0657 describes `M_ROOT + 0x8C` as the boot type and the CheckerBootState wait as "param 0x104 == 1, waiting for 0x10B == 4". In this decode the `INFO_BOOT_TYPE` answer reads `+0x90`, `+0x8c` is the mask behind `INFO_BOOT_KEY_LEVELS`, ParamList id 0x104 comes from `+0x84` (`INFO_BOOT_STATE`) and 0x10b from `+0xac` (`INFO_EE_CAP`). This record did not re-run E0657's checkpoint and does not decide which field E0657's log line refers to.

### 2.5 The query path from a view into M_ROOT

`View::getModelInfo` `0x840dda` loads `[this+0x24]` and calls `ViewManager::getModelInfo` through the PLT. `ViewManager::getModelInfo` `0x8448f4` loads `[this+0x18]` (`0x8448f8`) and tail-branches in-library to `0x849590` (`0x8448fe`):

1. `0x84903e` finds the model id in a `std::map<int, entry*>` at `+0x88` (`0x849598`); absent -> return 0.
2. The entry kind `[entry+8]` must satisfy `kind - 0x10001 <=u 0x5fffe` (`0x8495a2..0x8495a8`), else 0.
3. `0x8411ba`: model `[entry+0x1c]`; NULL -> -1; else `model->vptr[+0x2c](model, info, params, arg)` (`0x8411c6`).
4. The result is inverted: 1 when the model returned 0, else 0 (`0x8495b4..0x8495ba`).

Slot `+0x2c` is `ModelBase` `0x3fdcf8` (inherited by ModelRoot): info `0x7fffffff` answers a `PrmBool` of byte `[model+0x64]` as ParamList id 0 (`0x3fdd10..0x3fdd20`; constructor `0x345638` calls `ParamBase(5)`, stores the byte at +0x10 and the `7PrmBool` vtable `0xf05670` address point), or returns 0 when `params` is NULL; any other id calls `vptr[+0x48]` (`0x3fdd2c`), which is `0x6b2c18` for ModelRoot (ModelBase's own slot 18 is `0x348b04`).

### 2.6 Replays (87 cases, all PASS)

| Group | Cases | Outcome |
| --- | ---: | --- |
| Constructors `CheckerBase(vf)`, `ActionBase(vf)` | 2 | return; vptr and `+4` written (`0x418efa`/`0x418ef4`, `0x404b94`/`0x404b90`), list self-linked (`0x418dce`, `0x418dd0`) |
| `ActionCheckerListBase()`, `ActionEventMapBase()` | 2 | vptr written (`0x3dd836`, `0x3e82f4`), then `plt-stop` `memset(this+8, 0, 0x10)` |
| Both `SetBlogParam` with the constructor arguments | 2 | return; the five / four stores above |
| `IsUpdateEvent` over set {5, 9, 0x20} | 6 | 1 for 5, 9, 0x20; 0 for 6, 0, 0xffffffff |
| `execCheck` | 4 | empty map and absent key -> -1; checker without `vf` -> `blogEventSequence(1, 2, 0, 0x2fff, -10, 0x3003)`; with `vf` -> `__cxa_pure_virtual` |
| `execAction` (both classes) | 4 | absent -> return; present -> `blogEventSequence(1, 2, 0, 0x4000, -10, 0x4004)` / `(1, 2, 0, 0x1000, -10, 0x1004)` |
| `addAction` (both), `addChecker` | 5 | present key -> return, node `+0x14` overwritten (`0x3de692`, `0x3e83a4`, `0x3de248`); absent key -> `_Znwj(0x18)`; new update event -> `_Znwj(0x14)` |
| `IsReadyExec` | 3 | empty -> 0; first checker without `vf` -> `blogEventSequence(1, 2, 0, 0x2000, -10, 0x2000)` with r5 (ready) = 0; with `vf` -> `__cxa_pure_virtual` |
| `Exec`, `Initialize`, `DispatchEvent`, run helper `0x404ba0`, `addUpdateEvent` | 9 | real vtables reach `__cxa_pure_virtual`; `Initialize(NULL)` and run without `vf` return; `addUpdateEvent` -> `_Znwj(0xc)` |
| Destructors on empty containers | 3 | return |
| `onGetInfo` guards and 11 dispatch cases | 14 | `m_getEnable==false` -> `testmode_debugPrint` with the string at `0xfc32ca`; NULL params and id 11 -> logger `0x6b4c52`; ids 0..10 -> `_Znwj(0x14)` (id 8: `0x1c`) with LR at the case's own allocation site |
| `getAppBootType`, `getAppEeCap`, `getModelBaseBootType` | 22 | logger stop at `0x6b4c52`; the value in the callee-saved result register (r4, or r5 on the unknown-value paths, which execute `mov r4, r5` at `0x6b504e`/`0x6b5256` after the logger) equals the mapping above for each of the 22 tested inputs. The copy after the stop (`mov r4, r5`, `mov r0, r4`) and the `testmode_debugPrint` call on the unknown-value paths are read from the decode, not executed; the reading assumes both callees preserve r4/r5 (AAPCS) |
| Action `0x6b6c9c` | 1 | logger stop `0x3fe464(this, 0xd, 0x3f7, 0xfc4645)` |
| `ViewManager::getModelInfo` chain (real ModelRoot vtable `0x134ec38`) | 10 | info 6, 0, 7 -> M_ROOT case allocation sites `0x6b2f90`, `0x6b2cc8`, `0x6b2c86`; info `0x7fffffff` -> `_Znwj` at `0x3fdd0c` (with params) or return 1 (NULL params); unknown model id, kind `0x10000`, kind `0x70000`, NULL model -> 0; `m_getEnable==false` -> `testmode_debugPrint` |

Totals: 29 returns, 26 `plt-stop`, 7 `import-fetch-stop`, 25 `logger-stop`.

## 3. O1C `gen-menu-data-abi`

**How this record reads the item.** "GEN_* widget hierarchy" is read as the C++ class hierarchy of the GEN_ classes. It is recovered from RTTI only (section 3.1); no GEN_ method body is decoded. "CmnViewMenuData menu binding" is read as CmnViewMenuData's own menu data model (section 3.2). libObj.so holds no direct link from a GEN_ widget to CmnViewMenuData:

- `refs o1c` (section 1.2) searches for references to 80 targets: CmnViewMenuData's 22 exports and their PLT stubs, the slots of the `CmnViewMenuData` and `CmnViewMenuDataIF` vtables, the two vtables, the two typeinfo objects and the singleton getter `0x4087ec`.
- It finds 16 branch sites, no PIC site, and 9 relocated words (7 PLT GOT entries and the GOT slots of the two vtables).
- The 16 branches lie in 11 index rows: CmnViewMenuData's own exports or vtable slots, the internal rows `0x40c720` and `0x40d734`, and `0x4087ec`. None of the 11 is a GEN_ export or a slot of a GEN_ vtable (1,115 such functions).
- `0x4087ec` is a singleton getter. When the global at `0x13ef268` (GOT slot `0x136f650`) is NULL, it calls `_Znwj(0x50)` (`0x4087fe`) and `CmnViewMenuData::CmnViewMenuData()` through the PLT (`0x408804`), stores the object in the global (`0x408808`), and returns it. `refs o1c` finds no branch, relocated word or PIC site that reaches `0x4087ec`, so how a client obtains the object is not established.

The search does not see calls made through a `CmnViewMenuDataIF*` held in a register or field, so a GEN_ widget that receives the interface from its client is not excluded.

### 3.1 GEN_* class hierarchy (complete enumeration)

71 typeinfo objects have a `GEN_` name (69 `si`, 2 `class`). Cross-checks:

- `.rodata` holds 67 NUL-delimited GEN_ type-name strings; the other 4 names (`14GEN_ButtonDrag`, `16GEN_AbstractIcon`, `N10GEN_Button16reset_event_typeE`, `N10GEN_Button16state_hover_typeE`) follow a non-NUL data byte. 67 + 4 = 71, and every name string is the name of a found typeinfo.
- All 31 GEN_ classes that own exports in the O1C shard have a typeinfo; they cover 450 of the 472 O1C exports (the other 22 are `CmnViewMenuData`).
- Each of the 71 classes has exactly one primary vtable (offset-to-top 0) and no secondary vtable (`classes_without_one_primary_vtable` and `classes_with_secondary_vtable` are both empty).

57 widget classes descend, by single inheritance only, from `ux::wgtsys::WidgetBase` through `ux::wgtsys::Widget <- AbstractAppWidgetBase <- AppWidgetBase <- GeneralWidgetBase` (depth 5 is a direct `GeneralWidgetBase` child). The 14 others are `GEN_Button`'s nested state machine: `GEN_Button::event_type` (6 slots, 2 pure) with `mouse_event_type`, `reset_event_type`, `destruct_event_type`; `GEN_Button::state_type` (14 slots) with `state_normal_type`, `state_hover_type`, `state_leave_type` (-> `state_long_press_leave_type`) and `state_press_base_type` (16 slots) -> `state_press_type`, `state_long_press_type`, `state_double_press_type`, `state_tap_type`.

| Class | Base | Depth | Typeinfo | Primary vtable | Slots (pure) | Exports |
| --- | --- | ---: | --- | --- | ---: | ---: |
| `GEN_AbstractButton` | `GeneralWidgetBase` | 5 | `0x133ae38` | `0x133ad28` | 65 (2) | 0 |
| `GEN_AbstractIcon` | `GeneralWidgetBase` | 5 | `0x133bc6c` | `0x133bc78` | 67 (5) | 0 |
| `GEN_AbstractLabel` | `GeneralWidgetBase` | 5 | `0x133a9fc` | `0x133aa08` | 68 (5) | 0 |
| `GEN_AbstractList` | `GeneralWidgetBase` | 5 | `0x133c690` | `0x133c548` | 80 (17) | 0 |
| `GEN_AbstractPanel` | `GeneralWidgetBase` | 5 | `0x133f778` | `0x133f658` | 69 (6) | 0 |
| `GEN_AudioLvMeter` | `GeneralWidgetBase` | 5 | `0x133e22c` | `0x133e238` | 65 (0) | 0 |
| `GEN_AudioLvMeterBI` | `GeneralWidgetBase` | 5 | `0x133c42c` | `0x133c438` | 65 (0) | 7 |
| `GEN_Balloon` | `GEN_Label` | 7 | `0x133b1c0` | `0x133b050` | 89 (0) | 22 |
| `GEN_BarImage` | `GeneralWidgetBase` | 5 | `0x133e220` | `0x133e110` | 65 (0) | 10 |
| `GEN_BarScroll` | `GeneralWidgetBase` | 5 | `0x133ae44` | `0x133ae50` | 70 (0) | 10 |
| `GEN_BarTimeLine` | `GeneralWidgetBase` | 5 | `0x133cc48` | `0x133cc58` | 77 (0) | 0 |
| `GEN_BarZoom` | `GeneralWidgetBase` | 5 | `0x133fe64` | `0x133fe70` | 65 (0) | 5 |
| `GEN_Button` | `GEN_AbstractButton` | 6 | `0x133d884` | `0x133d738` | 77 (0) | 30 |
| `GEN_ButtonBase` | `GEN_ButtonState` | 7 | `0x133d3a8` | `0x133d230` | 92 (0) | 0 |
| `GEN_ButtonDrag` | `GeneralWidgetBase` | 5 | `0x13409a0` | `0x1340890` | 65 (0) | 16 |
| `GEN_ButtonHousing` | `GeneralWidgetBase` | 5 | `0x133d58c` | `0x133d598` | 65 (0) | 0 |
| `GEN_ButtonState` | `GEN_AbstractButton` | 6 | `0x133f470` | `0x133f340` | 73 (0) | 0 |
| `GEN_CacheInsBase` | `GeneralWidgetBase` | 5 | `0x1340b30` | `0x1340b40` | 76 (0) | 12 |
| `GEN_CacheInsImg` | `GeneralWidgetBase` | 5 | `0x133f498` | `0x133f4a8` | 87 (0) | 18 |
| `GEN_CalcHltInfo` | `GeneralWidgetBase` | 5 | `0x133f908` | `0x133f7c8` | 77 (0) | 10 |
| `GEN_Calendar` | `GeneralWidgetBase` | 5 | `0x133bc60` | `0x133bac8` | 99 (0) | 34 |
| `GEN_Clstr` | `GeneralWidgetBase` | 5 | `0x133b320` | `0x133b330` | 94 (0) | 0 |
| `GEN_ClstrList` | `GeneralWidgetBase` | 5 | `0x1340204` | `0x1340210` | 66 (0) | 0 |
| `GEN_ClstrThumb` | `GeneralWidgetBase` | 5 | `0x1341180` | `0x1341190` | 70 (0) | 0 |
| `GEN_ContShot` | `GeneralWidgetBase` | 5 | `0x133fbb0` | `0x133fa50` | 85 (0) | 0 |
| `GEN_ContentsListBase` | `GEN_GridList` | 7 | `0x133e7a8` | `0x133e7b8` | 155 (0) | 13 |
| `GEN_Drag` | `GeneralWidgetBase` | 5 | `0x133dd08` | `0x133dbf8` | 65 (0) | 0 |
| `GEN_Drop` | `GeneralWidgetBase` | 5 | `0x1340a14` | `0x1340a20` | 65 (0) | 0 |
| `GEN_EditBox` | `GeneralWidgetBase` | 5 | `0x133d580` | `0x133d440` | 78 (0) | 20 |
| `GEN_FlexItemMove` | `GeneralWidgetBase` | 5 | `0x1340d90` | `0x1340c78` | 67 (0) | 13 |
| `GEN_GridList` | `GEN_AbstractList` | 6 | `0x133cb20` | `0x133c900` | 134 (0) | 45 |
| `GEN_GridListContent` | `GEN_GridList` | 7 | `0x133ea30` | `0x133ea40` | 150 (0) | 12 |
| `GEN_Histogram` | `GeneralWidgetBase` | 5 | `0x133b620` | `0x133b510` | 65 (0) | 9 |
| `GEN_Icon` | `GEN_AbstractIcon` | 6 | `0x133bd90` | `0x133bda0` | 93 (0) | 17 |
| `GEN_IconBalloon` | `GEN_Icon` | 7 | `0x133a750` | `0x133a5d0` | 93 (0) | 14 |
| `GEN_IconLevelBar` | `GeneralWidgetBase` | 5 | `0x133d0f8` | `0x133d108` | 72 (0) | 11 |
| `GEN_IconLoop` | `GeneralWidgetBase` | 5 | `0x133c8d0` | `0x133c7c0` | 65 (0) | 5 |
| `GEN_IconMulti` | `GeneralWidgetBase` | 5 | `0x1340620` | `0x1340510` | 65 (0) | 14 |
| `GEN_IconSizeChange` | `GeneralWidgetBase` | 5 | `0x133f934` | `0x133f940` | 65 (0) | 12 |
| `GEN_ImageString` | `GeneralWidgetBase` | 5 | `0x133b650` | `0x133b660` | 81 (0) | 2 |
| `GEN_Index` | `GEN_GridListContent` | 8 | `0x133de70` | `0x133de80` | 150 (0) | 20 |
| `GEN_IndexGridList` | `GEN_AbstractList` | 6 | `0x133ffac` | `0x133ffb8` | 101 (0) | 0 |
| `GEN_IndexKey` | `GeneralWidgetBase` | 5 | `0x133cdb0` | `0x133cdc0` | 105 (0) | 0 |
| `GEN_IndexTp` | `GEN_ContentsListBase` | 8 | `0x133ef80` | `0x133eca0` | 181 (0) | 17 |
| `GEN_Label` | `GEN_AbstractLabel` | 6 | `0x133ab20` | `0x133ab30` | 89 (0) | 25 |
| `GEN_Lines` | `GeneralWidgetBase` | 5 | `0x1340db8` | `0x1340dc8` | 68 (0) | 7 |
| `GEN_PaintCanvas` | `GeneralWidgetBase` | 5 | `0x1341038` | `0x1341048` | 65 (0) | 0 |
| `GEN_Panel` | `GEN_AbstractPanel` | 6 | `0x134062c` | `0x1340638` | 75 (0) | 11 |
| `GEN_PanelRetouchCenterFrame` | `GeneralWidgetBase` | 5 | `0x133ef8c` | `0x133ef98` | 65 (0) | 0 |
| `GEN_PanelZoom` | `GEN_CacheInsBase` | 6 | `0x133cf70` | `0x133cf80` | 92 (0) | 0 |
| `GEN_PanoramaSweepPosition` | `GeneralWidgetBase` | 5 | `0x133a928` | `0x133a818` | 65 (0) | 5 |
| `GEN_ProtoAbstractButton` | `GeneralWidgetBase` | 5 | `0x133de64` | `0x133f0c0` | 71 (8) | 0 |
| `GEN_ProtoAbstractPushButton` | `GEN_ProtoAbstractButton` | 6 | `0x133de58` | `0x133dd18` | 78 (15) | 0 |
| `GEN_ProtoPushButtonBase` | `GEN_ProtoAbstractPushButton` | 7 | `0x133f330` | `0x133f1e8` | 80 (3) | 0 |
| `GEN_ProtoPushButtonPoint` | `GEN_ProtoPushButtonBase` | 8 | `0x133b1cc` | `0x133b1d8` | 80 (0) | 0 |
| `GEN_QRCode` | `GeneralWidgetBase` | 5 | `0x133ba70` | `0x133b960` | 65 (0) | 4 |
| `GEN_SingleTp` | `GEN_ContentsListBase` | 8 | `0x133c060` | `0x133c070` | 167 (0) | 0 |

Classes with pure slots are the abstract layers: `GEN_AbstractButton` 2, `GEN_AbstractIcon` 5, `GEN_AbstractLabel` 5, `GEN_AbstractList` 17, `GEN_AbstractPanel` 6, `GEN_ProtoAbstractButton` 8, `GEN_ProtoAbstractPushButton` 15, `GEN_ProtoPushButtonBase` 3. SHA-256 of the row list (`rows_sha256`): `706d653392c83acc024df598e5591580ef50e653c17af127809a8d341f2813c2`.

### 3.2 CmnViewMenuData menu binding

`CmnViewMenuData` derives from `CmnViewMenuDataIF` (typeinfo `0x133fe58`, base `0x133fcf8`); vtable `0x133fda8`, 42 slots (`CmnViewMenuDataIF`: `0x133fd00`, 39 slots). The constructor `0x40bd1c` first writes the `CmnViewMenuDataIF` address point `0x133fd08` (`0x40b4aa`), then `0x133fdb0` (`0x40bd32`), builds members at +0x14, +0x2c, +0x44 and zeroes +4, +8, +0xc, +0x10, +0x4c.

`CmnViewMenuItemStruct` (0x28 bytes): +0 child array (0x28-byte items; child i at `[item] + 0x28*i`), +4 u8 child count, +8 id, +0xc text, +0x10 text line 2, +0x18 icon resource id (-1: taken from the child at the cursor through `getIconResID` via the PLT), +0x1d u8 exec type, +0x20 option number, +0x24 option string. Offsets +0x14 and +0x1c were not seen read.

`CmnViewMenuData` fields: +4 root item, +0xc "inconst part" (3 bytes per item id), +0x10 deepest level seen, +0x14 `std::map<int id, uint8_t[3]*>` (used when +0xc is NULL), +0x2c `std::map<int id, record*>` with `record+4` = the parent item, +0x4c text/icon provider object.

Per-id state record: byte 0 = cursor (index of the selected child), byte 1 = attribute, byte 2 = written 1 by the registration pass (`0x40d79e`, `0x40d842`; its reader was not traced). Attributes: 2 normal, 3 selected, 4 greyed, 5 greyed and selected; a child with attribute 0 or 1 fails the selectable test `0x40c550` (`attr > 1`, then `0x40c328`).

| Function | Path |
| --- | --- |
| `getCountAll` `0x40b902`, `getSubItem` `0x40b91a`, `getOptionNum(item,i)` `0x40b6a0`, `getOptionString(item,i,out)` `0x40b680` | NULL item or NULL child array (`0x40b5cc`) -> -1 / 0; else count byte, child address, child +0x20, child +0x24 |
| `getText` `0x40b84a`, `getTextLine2` `0x40b7ee`, `getIconResID` `0x40b8d0` | dispatch to vtable +0x38 (`0x40b554`), +0x40 (`0x40b50e`), +0x30 (`0x40ca72`) on child i; each returns the child's +0xc / +0x10 / +0x18 unless the provider at +0x4c answers through its slot +8 / +0xc / +0x14 with `getId(child)` |
| `isItemGreyout(item)` `0x40c50e` | attribute (`0x40c4a8`) in {4, 5} |
| `setGreyOut(item, on)` `0x40c802` -> `0x40c7b0`; indexed form `0x40c83a` -> `0x40c80e` | on: 2->4, 3->5; off: 4->2, 5->3; other attributes unchanged (write `0x40c6c0`, store `0x40c716`) |
| select `0x40c846` (internal) | on: 2->3, 4->5; off: 3->2, 5->4 |
| `getIndexCursor` `0x40ca66` -> `0x40c94e` | byte 0 of the record; -1 for NULL item or an id absent from the +0x14 map |
| `cursorMoveTo(item, idx)` `0x40ca42` -> `0x40c9dc` | target not selectable, idx == cursor, idx < 0 or idx >= count -> 0; else deselect the old child (`0x40c898`, r3 = 0), write the cursor byte (`0x40c8f0`, store `0x40c944`), select the new child (`0x40c898`, r3 = 1), return 1 |
| `getSuperItemById(id, out)` `0x40ce06` | id < 0 -> 0; find in +0x2c; found -> `*out = record[+4]`, return `*out != NULL` |
| `cursorMoveToById(id)` `0x40ce62` | `getSuperItemById` through the PLT, then index by id (`0x40c3c0`) and `0x40c9dc` |
| `initMenuData(root, excl)` `0x40d90e` | NULL -> 0; `+4 = root` (`0x40d91a`); clear the +0x14 map (`0x40bfe0`) and the +0x2c map (`0x40c0f2`) when not empty; register every item reachable from the root (`0x40d734`, recursive at `0x40d88c`: when +0xc is NULL, a 3-byte state record in +0x14 with bytes {0, 2, 1}, the 1 stored at `0x40d79e` for the root, a branch taken only at level 1, and at `0x40d842` for each child; a super-item record in +0x2c); then `0x40cbc8(this, root, 1, excl, 0)`, a recursive pass that records the deepest level in +0x10, calls vtable +0x78 per child and the exclusive interface's slot +8 |
| `initMenuData(root, inconst, excl)` `0x40d95e` | `inconst != NULL` -> `+0xc = inconst` (`0x40d964`); then the two-argument form through the PLT |

### 3.3 Replays (60 cases, all PASS)

Constructed menu: root id 1 with three children (ids 10, 11, 12) and marker values in every child field.

| Group | Cases | Outcome |
| --- | ---: | --- |
| Count, child, option accessors | 9 | 3 / 0 / -1; child address = child array + 0x28*i; option 0x31; option string 0x7e300002; -1 without array |
| Text, text line 2, icon (no provider) | 4 | child markers `0x7e000001`, `0x7e100002`, `0x7e200000`; icon index -1 -> -1 |
| Text with a provider | 1 | `plt-stop` at `CmnViewMenuData::getId` |
| `isItemGreyout` attributes 0..5, NULL | 7 | 1 only for 4 and 5 |
| `setGreyOut` both forms, on and off, attributes 0..5 | 24 | the transitions above, exactly one store at `0x40c716` (state byte `inconst+0x22` = id 11), none otherwise |
| `getIndexCursor` (inconst part, NULL, map absent, map present) | 4 | 2, -1, -1, 1 |
| `cursorMoveTo` from cursor 0 | 4 | idx 1: writes id 10 -> 2, cursor -> 1, id 11 -> 3; idx 2 (greyed child): id 10 -> 2, cursor -> 2, id 12 -> 5; idx 0 and 3 -> 0, no write |
| `getSuperItemById` | 3 | present -> 1 and `*out = root`; empty map and -1 -> 0 |
| `initMenuData` both forms, constructor | 4 | NULL root -> 0; `+4` stored then `plt-stop` at `getId` (`0x40d74a`); `+0xc` stored then `plt-stop` at the two-argument form; constructor -> `plt-stop` `memset` |

## 4. Grades

**O1A `def-root-view-boot`: LOCATED -> DECOMPILED.** The libObj.so side of the startup contract is decoded with exact addresses: the four framework classes with layouts, vtables and the exported paths of section 2.3 (destructors decoded and replayed on empty containers only); the M_ROOT boot-information dispatch and value mappings; the path from `ViewManager::getModelInfo` through two vtable slots into M_ROOT. 87 original-code replays exercise it. Not SPEC_READY because:

- the concrete checkers (`CheckerBootState` and the others) and actions are in `viewUnified2.so`, and every subclass slot here is a `__cxa_pure_virtual` stop;
- container insertion (`_Znwj`, `_Rb_tree_*`) and iteration past the first element stop at libstdc++ PLT stubs;
- the `ObjPower` producer, which E0657 places in `av-cam.bin`, is not decoded;
- libObj.so does not fix the startup order (section 2.3); its callers in `viewUnified2.so` were not decoded;
- the send path of `0x6b6c9c` and the writers of the other M_ROOT fields were not replayed.

**O1C `gen-menu-data-abi`: LOCATED -> DECOMPILED**, under the reading at the start of section 3. The hierarchy part is a complete, three-way cross-checked RTTI enumeration; no GEN_ method body is decoded. The `CmnViewMenuData` accessors, attribute transitions, cursor move and super-item lookup replay from entry to return (56 returns). Not SPEC_READY because:

- the registration pass `0x40d734` needs `operator new` and libstdc++ tree insertion (PLT stops);
- `cursorMoveToById`, the provider paths and `initMenuData` cross the PLT;
- `0x40cbc8` and the exclusive interface were decoded but not replayed.

## 5. Items not raised

- **O1B `ux-viewbase-abi`** stays LOCATED. `ViewBase::Main` `0x3eddc4`, `onLoad` `0x3ec2c6`, `Constructor` `0x3ec098` and `transformByTriggerTable` `0x3ebc50` dispatch through vtable slots and PLT imports (`View::pushEvent`, `View::getView`, `Event::getId`, `EventManager::push`) at almost every step. A DECOMPILED grade needs their dispatch tables decoded first.
- **O2A `model-camera-state`** stays LOCATED. The model framework is located: `FSM <- Model <- ModelBase`, 335 vtables whose typeinfo has `ModelBase` as first base, and `ModelManager::acquireStatus` / `releaseStatus` / `checkStatus` (a per-index counter array at `[this+0x14]`: acquire increments unless the value is `0x7fffffff`, release decrements only a positive value, each change calls `0x848308`, and both then tail-call `0x848898`). The ModelCamera bodies are too large to decode here: `ModelCameraToInstance` `0x4d32e0` allocates `0x6434` bytes; its vtable `0x1341ae8` reaches rows of 70,988 bytes (`0x4d346c`), 39,188 bytes (`0x492d6c`, slot 18) and 8,052 bytes (`0x4a52ec`). Neither the mode-transition paths nor the M_MEDIA readiness accessors were decoded.
- **O2B `inf-movie-encoder-abi`** and **O2D `obj-display-renderer`** stay DECOMPILED (E0795). Nothing here completes their contracts.

## 6. Reproduce

```
PY=python   # Python 3.14.5 with capstone 5.0.7, unicorn 2.1.4, pyelftools 0.33
DEV=<extracted updater>/0700_part_image/dev
LIB=$DEV/nflasha15_unpacked/lib
OUT=<scratch dir outside the worktree>
$PY -m tools.research.libobj_abi_replay replay o1a "$LIB/libObj.so" --out "$OUT/o1a.json"
$PY -m tools.research.libobj_abi_replay replay o1c "$LIB/libObj.so" --out "$OUT/o1c.json"
$PY -m tools.research.libobj_abi_replay hierarchy "$LIB/libObj.so" --map docs/libobj-map --out "$OUT/gen.json"
$PY -m tools.research.libobj_indexer build "$LIB/libObj.so" --out "$OUT/idx-libobj"
$PY -m tools.research.libobj_abi_replay closure "$LIB/libObj.so" --db "$OUT/idx-libobj/libobj_map.sqlite" 0x6b4c52 0x3fe464 0x3fe3d4
$PY -m tools.research.libobj_abi_replay refs o1a "$LIB/libObj.so" --db "$OUT/idx-libobj/libobj_map.sqlite" --out "$OUT/refs-o1a.json"
$PY -m tools.research.libobj_abi_replay refs o1c "$LIB/libObj.so" --db "$OUT/idx-libobj/libobj_map.sqlite" --out "$OUT/refs-o1c.json"
$PY -m tools.research.libobj_abi_replay defroot "$LIB/libObj.so" --view "$LIB/viewUnified2.so" \
    --trees "$DEV/nflasha15_unpacked" "$DEV/nflasha7_unpacked" --out "$OUT/defroot.json"
LIBOBJ_SO="$LIB/libObj.so" $PY -m unittest tests.test_libobj_abi_replay -v
$PY -m tools.research.libobj_dashboard --check --out docs/libobj-map
```

Output lines:

- `o1a: 87 cases, 0 FAIL, kinds {'return': 29, 'plt-stop': 26, 'import-fetch-stop': 7, 'logger-stop': 25}, cases_sha256 998be83470c99c9c1fc1b1a71e63ff4e63030ec79ff964e9c82f86fd935eab58`
- `o1c: 60 cases, 0 FAIL, kinds {'return': 56, 'plt-stop': 4}, cases_sha256 7959549524738267106bfb964a8baed4d4ee44a1224c8ce36fd3bca0546bbddb`
- `closure`: each of the three helpers has `"functions": 4` and `"unfollowed": []`, with the PLT sets of section 1.
- `refs o1a`: `"exports": 22`, `"counts": {"branch": 5, "word": 6}`, 17 entries in `exports_without_reference`.
- `refs o1c`: `"targets": 80`, `"counts": {"branch": 16, "word": 9}`, `"caller_rows_outside_targets": ["0x40c720", "0x40d734"]`, `"gen_functions": 1115`, `"caller_rows_in_gen_functions": []`.
- `defroot`: `"libobj_children": []`, `"view_typeinfo": 2429`, children 4 / 4 / 0 / 12 of `ActionCheckerListBase` / `ActionEventMapBase` / `ActionBase` / `CheckerBase`, local `ActionBase` with 104 children, `"files": 919`, `CheckerBootState` in `nflasha15_unpacked/lib/viewUnified2.so` only, `ObjPower` in none.
- `hierarchy`: `classes_without_one_primary_vtable` and `classes_with_secondary_vtable` both `[]`; `rows_sha256` as in section 3.1.

Two complete runs gave byte-identical receipt files:

| File | SHA-256 (run 1 = run 2) |
| --- | --- |
| `o1a.json` | `72480132a0574f30b423ea0be55b7e0a0215d6edf35d7beeac6237874077f256` |
| `o1c.json` | `20eaf435981a971968152ec1d33fb034bb0b2a8059a3a49bc2cb0a6da8513fbb` |
| `gen.json` | `8f6a6cfc72e59a166a33639d146c956e71dc9a71a05d354eef993def09271cfc` |
| `refs-o1a.json` | `ae3dc24e3bde0b05df849cfe6adeac746d643c33ec7b34afcb5380a819602490` |
| `refs-o1c.json` | `7ad2f4036619641636fbe34d7b3ed528f128298359b0d15b3acd5943f09f0e9b` |
| `defroot.json` | `4da4edf56572835144d6ff711771bff644e1a061838f9d23fd5f86004014f2f7` |

Dashboard: libObj.so `abi` metric 47.00 % -> 54.00 %, overall 25.06 % -> 26.11 % (the `abi` weight is 0.15). The O1A and O1C shard maturities move with it (25.97 % -> 26.20 %, 41.97 % -> 42.01 %); no other metric changes.

## 7. Not established

- **Meaning.** Class, field and INFO names come from symbols, RTTI and log strings. The meaning of the ParamList ids, of the M_ROOT field values and of the `0x3900/0x3003` message is not established.
- **Resolution of self-exports.** Calls to libObj.so's own exports go through the PLT. Which definition the loader binds depends on the global lookup order of the process; this record treats them as stops and does not assume libObj.so's own definition.
- **Startup order.** No libObj.so code calls `addChecker`, `addAction`, `Initialize`, `IsReadyExec`, `execCheck` or `execAction` (section 2.3, `refs o1a`). The order in which a checker list is built, armed and evaluated is set in `viewUnified2.so` and is not established here.
- **Menu binding.** No GEN_ function in libObj.so reaches CmnViewMenuData by a branch, relocated word or PIC address (section 3, `refs o1c`). Calls through a `CmnViewMenuDataIF*` held at run time are not visible to that search, and no caller of the singleton getter `0x4087ec` was found. How widgets and menu data are bound is not established.
- **Checker query route.** The link from the checkers to `M_ROOT` params 0x104/0x10B is E0657's. `View::getModelInfo` is a candidate route; the checker bodies were not decoded.
- **Static closure.** `closure` does not follow `tbb`/`tbh` tables or register branches; it lists them as `unfollowed`. The three logger helpers have none.
- **Constructed state.** Every object is constructed. The layouts are inferred from the accesses decoded above, not from a live process. In particular, the size of `ModelRoot`'s entry record, `ViewManager`'s map offset +0x88 and the entry kind range come from this decode only.
- **viewUnified2.so.** Only its RTTI was read. Its checker bodies, the order in which it builds the lists and the `viewRootPowerSw.uxc` behaviour of E0657 were not decoded or replayed here.
- **Coverage.** In O1A, `ActionCheckerListBase` with several checkers, the `_Rb_tree_increment` iteration and the helpers `0x3dd616` / `0x3dd734` (each with one indirect call) on non-empty maps were not replayed. In O1C, `0x40cbc8`, `0x40d734` and the +0x44 member were not replayed.
