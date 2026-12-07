# E2746 - libmpr.so and libObj.so: init/fini tables, PLT/GOT lazy-binding tables, and the updater 2.00 dynamic loader code that handles them

2026-11-30. Offline static analysis and bounded Unicorn replay of three ELF files from the packaged ILCE-6400 2.00 updater. No camera, USB, emulator or network access.

This record grades four ABI items of the two library maps:

| Map | Item | Before | After |
| --- | --- | --- | --- |
| libmpr (M1A) | `init-array-ctors` | LOCATED | **SPEC_READY** |
| libmpr (M1A) | `plt-rel-plt-abi` | LOCATED | **DECOMPILED** |
| libObj (O1A) | `init-array-ctors` | LOCATED | **SPEC_READY** |
| libObj (O1A) | `plt-rel-plt-abi` | LOCATED | **DECOMPILED** |

The two init items are structural: every table word is enumerated, every cross-check passes, and the order in which the loader runs one object's initialisers is decoded from the updater 2.00 loader (`ld-2.11.2.so`) and replayed with its original code. The two PLT items are structural for the stubs and slots, which are complete and replayed. They stay DECOMPILED because the items also cover external symbol resolution, and the defining library of some slot symbols is not established (see Grading).

## Inputs

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libmpr.so` (ELF32 LE ARM, `ET_DYN`) | 12,740,352 | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `nflasha15_unpacked/lib/libObj.so` (ELF32 LE ARM, `ET_DYN`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| `nflasha7_unpacked/lib/ld-2.11.2.so` (updater 2.00 dynamic loader, stripped, Thumb-2; see "Which loader") | 101,720 | `7c215cee6c4175079d69cb1433c6be90189e793f6e44f068ed6ac97621dd7a2c` (pinned in the tool) |
| `docs/libmpr-map/import-providers.json` (E2741) | | `518f59894e5338133694f3b39d96db91e3e1bc284a8c7e8bdd5a3fff95ee3064` |
| `docs/libobj-map/import-providers.json` (E2741) | | `f72d5ca3f4304538b13528822aaceed1518613c62ffdda47f5dceede990418f0` |
| map indexes (`libmpr_indexer build`, `libobj_indexer build`) | 37,576 and 60,213 function rows | image hash checked through the `meta` table |

Tools: Python 3.14.5, Capstone 5.0.7, Unicorn 2.1.4. New tool `tools/research/elf_abi_tables.py` (struct-based ELF reader, no third-party parser) and its tests `tests/test_elf_abi_tables.py` (constructed ELF fixture, no firmware bytes).

## Method

`elf_abi_tables build` reads the section headers, `.dynamic`, `.dynsym`, `.rel.dyn`, `.rel.plt` and `.ARM.exidx` of one library. It writes one ledger with addresses, names and counts only. All checks below are recorded in the ledger with pass/fail and a detail line (38 per library).

### Initialisers and finalisers

- `DT_INIT` and `DT_FINI` must be the Thumb start (`addr | 1`) of `.init` and `.fini`. Their bodies are decoded, and each direct `BL` target must be a function start.
- Every `DT_INIT_ARRAY` / `DT_FINI_ARRAY` word must have exactly one `.rel.dyn` relocation: `R_ARM_RELATIVE` (target = the word in place, since `DT_REL` has no explicit addend) or `R_ARM_ABS32` against a defined symbol. The target must have bit 0 set (Thumb) and lie in `.text`.
- **Function start.** A target must be one of:
  - an exact `.ARM.exidx` row start (the convention of E2743/E2745);
  - or, when it is not, inside a row whose entry is an inline compact unwind word (a row the linker may have merged with an identical previous one). Then a recursive-descent Thumb decode from the covering row's start must end at or before the target, and a decode from the target must stay inside the row. GNU ld merges adjacent `.ARM.exidx` entries that have identical unwind data (E2742). The decoder fails closed on undecodable bytes, `UDF`, a budget overrun, or a `TBB`/`TBH` not bounded by the `cmp Rm,#N; bhi/bcs` right before it.
- With `--db`, each target is looked up as a map-index function row (its shard is recorded).

### PLT and GOT

- `DT_JMPREL`/`DT_PLTRELSZ`/`DT_PLTREL` must match `.rel.plt` with `DT_PLTREL = DT_REL`, and `DT_PLTGOT` must be the start of `.got`.
- **Reserved words.** `GOT[0]` must equal the address of `.dynamic`, `GOT[1]` and `GOT[2]` must be 0 in the file, and no `.rel.dyn` relocation may touch them.
- **PLT0.** The four words must be the binutils ARM `PLT0` (`str lr,[sp,#-4]!; ldr lr,[pc,#4]; add lr,pc,lr; ldr pc,[lr,#8]!`). Capstone must give the same text, and its literal must point to `DT_PLTGOT`.
- **`.plt` decomposition.** `.plt` must decompose exactly into `PLT0` plus one 12-byte ARM entry per relocation, in order. Each entry may be preceded by a 4-byte Thumb stub `bx pc; nop`. Each entry (`add ip,pc,#a; add ip,ip,#b; ldr pc,[ip,#c]!`) is decoded twice, by a bit-pattern decoder and by Capstone (including Capstone's two-operand form of a non-canonical rotated immediate). Both must give the same GOT slot.
- **Per-relocation checks.** For relocation `n`:
  - its type must be `R_ARM_JUMP_SLOT`;
  - its `r_offset` must be `DT_PLTGOT + 12 + 4n`, the relation the loader's trampoline uses below;
  - PLT entry `n` must load exactly that slot;
  - the slot's initial word must be the `PLT0` address;
  - no `.rel.dyn` relocation may also touch the slot;
  - stubs = slots = `DT_PLTRELSZ / 8`.
- **Providers.** The provider of each undefined slot symbol is joined from E2741's `import-providers.json`. Its key set must equal the library's undefined GLOBAL/WEAK names.
- **Imports.** Every such import is classified as having a JUMP_SLOT, being used only by `.rel.dyn` (by type), or having no relocation. The three counts must add up.

### The updater 2.00 loader (`--ld`)

**Which loader.** libmpr.so and libObj.so have no `PT_INTERP`; the interpreter of the process that loads them maps them. A walk of every regular (non-symlink) ELF file under `nflasha7_unpacked` and `nflasha15_unpacked` finds 75 with a `PT_INTERP`, and all 75 name `//lib/ld-linux.so.3`. The extracted tree has no `lib/ld-linux.so.3` entry, so that symlink is not observed. A name search (`ld-*`, `ld.so*`) over the whole extracted updater finds two files, `nflasha7_unpacked/lib/ld-2.11.2.so` and `nflasha3_unpacked/initrd.img_unpacked/lib/ld-2.11.2.so`, with the same SHA-256 (Inputs). Its `DT_SONAME` is `ld-linux.so.3`, which the tool checks. The interpreter is identified with this file by that name and because it is the only loader file found; this record calls it the updater 2.00 loader. A camera running other firmware may have another loader.

The tool refuses any `ld-2.11.2.so` other than the pinned hash. Two kinds of evidence come from it:

- **Fingerprint.** 51 decoded instructions at fixed addresses must match, and `DT_SONAME` must be `ld-linux.so.3`. The binary is stripped. The function and field names used here (`call_init`, `_dl_fini`, `_dl_relocate_object`, `_dl_runtime_resolve`, `_dl_fixup`, `_dl_lookup_symbol_x`, `l_init_called`, `l_mach.plt`, `dl_bind_not`) are role labels by analogy with glibc 2.11. No glibc source was consulted; every behaviour below is read from the decoded instructions.
- **Replays.** Two Unicorn replays of the original loader code, described below.

| Function (ld.so address) | Decoded behaviour |
| --- | --- |
| `call_init` `0xaf6c` (Thumb) | Returns if `l_init_called` (bit 3 of `link_map+0x194`) is set, then sets it. An empty `l_name` takes the branch at `0xaf94` (not exercised here). If `l_info[DT_INIT]` (`+0x50`) is set, calls `l_addr + d_val` with `(argc, argv, env)` (`0xafb6 add.w ip,lr,r3; 0xafba blx ip`). Then, if `l_info[DT_INIT_ARRAY]` (`+0x84`) is set: `n = l_info[DT_INIT_ARRAYSZ]->d_val >> 2` (`+0x8c`, `0xafd2`), `array = l_addr + d_ptr`. It calls `array[0]` (`0xafe2 blx r6`); when `n-1` is odd, `array[1]` (`0xb002 blx r6`); then a loop unrolled by two (`0xb00a..0xb028`: `ldr.w r3,[r8,r6,lsl #2]; adds r6,#1; ... blx r3`, twice, `cmp sb,r6; bhi`) calls the remaining entries up to `array[n-1]`, in increasing index order. |
| `_dl_fini` `0xb340` (Thumb) | For each object of its sorted list (`0xb4a0`): only if `l_init_called` is set (`0xb4a4..0xb4b2`, otherwise skip to `0xb55a`), clears it (`0xb4b8 bfc r2,#3,#1`). Then, if `l_info[DT_FINI_ARRAY]` (`+0x88`) is set, walks the array **backwards** from `array + 4*(FINI_ARRAYSZ>>2)` (`0xb4f0 ldr r1,[r3,#-4]!; blx r1`), then calls `DT_FINI` (`+0x54`, `0xb548 blx ip`). |
| `_dl_relocate_object` `0x8628`, lazy setup `0x87ce` | `got = l_info[DT_PLTGOT]->d_ptr`; if `got[1]` is non-zero, `got[1] + l_addr` is saved as `l_mach.plt` (`link_map+0x210`, the prelink case); then `got[1] = link_map` (`0x87e0`). `got[2]` = the ld.so GOT word `0x2002c`, which holds `_dl_runtime_resolve` (`0xf5c0`, `R_ARM_RELATIVE`) (`0x8ec4..0x8ecc`; the GOT origin register `r5 = 0x20000` is set at `0x862e..0x863a`), or, when profiling is requested, the word `0x20030` = `0xf5e4` (`0x87e8..0x87fa`). The condition that selects this lazy branch is not decoded. |
| `_dl_relocate_object` lazy PLT pass `0x871e` | For each `.rel.plt` entry: the type byte must be `0x16` (`R_ARM_JUMP_SLOT`), otherwise `bl 0x85dc` (the bad-relocation error path). If `l_mach.plt` is 0: `*(l_addr + r_offset) += l_addr` (`0x8740..0x8744`); otherwise the slot is set to `l_mach.plt`. |
| `_dl_runtime_resolve` `0xf5c0` (ARM) | `push {r0-r4}; r0 = [lr,#-4]` (`GOT[1]`), `r1 = (ip - lr - 4) * 2` with `ip = &GOT[n+3]`, `lr = &GOT[2]`, so `r1 = 8n`, the byte offset of relocation `n` in `DT_JMPREL`; `blx _dl_fixup` (`0xa6f4`); `pop {r0-r4, lr}; bx ip` to the returned address. |
| `_dl_fixup` `0xa6f4` (Thumb) | `reloc = l_info[DT_JMPREL]->d_ptr + r1`. The type must be `0x16`, otherwise an assertion. A symbol with non-default visibility binds to `l_addr + st_value`. Otherwise, if `l_info[VERSYM]` (`+0xe4`) is set, the symbol's version entry is selected for the lookup (`0xa738..0xa756`); `_dl_lookup_symbol_x` (`bl 0x7534`) runs over `l_scope` (`link_map+0x1cc`); `value = sym_map->l_addr + st_value`, or 0 when no symbol is found (`0xa790`). If the found symbol has type 10 (`STT_GNU_IFUNC`), `value` is called and its result used (`0xa79a..0xa7a4`, `0xa7ca blx r0`); no ELF file with a `.dynsym` in `nflasha7_unpacked/lib` or `nflasha15_unpacked/lib` (139 files, every symbol read) defines such a symbol. Unless the word at `_rtld_global_ro+0x2c` (exported `_rtld_global_ro` = `0x1fe00`; role label `dl_bind_not`) is set, it stores `value` at `l_addr + r_offset` (`0xa7ae`). |

**Replay 1: `call_init`.** The original `call_init` code (ld.so `0xaf6c`) runs under Unicorn. Every constructed element is listed in the ledger (`call_init_replay.constructed_state`):

- ld.so at its link address, without its own relocations; the debug-mask word that `0xafa0` reads (`_rtld_global_ro+0`) is 0 in the file, so no debug print path runs;
- a link_map at `0x30000000`: `l_addr 0x40000000`, `l_name` "x", `l_init_called` clear, and only `l_info[DT_INIT]`, `[DT_INIT_ARRAY]` and `[DT_INIT_ARRAYSZ]`, pointing at three constructed `Elf32_Dyn` entries that carry the library's own values;
- the init_array words, relocated as `R_ARM_RELATIVE` at `l_addr` by the tool (not by the loader's relocation code); the rest of the library range is zero-filled;
- `argc` 3, `argv` `0x33000010`, `env` `0x33000020`, a stack at `0x31000000` and a return sentinel at `0x32000000`;
- each call the loader makes into the library is recorded (address, Thumb state, `r0..r2`) and returned from at entry with registers unchanged, so the constructors are **not** executed. `call_init` uses no value returned by these calls.

The recorded order must equal `DT_INIT` followed by every init_array word in index order.

**Replay 2: PLT entries.** Every PLT entry, and separately every Thumb stub, runs with:

- the library's own `.plt` and `.got` bytes at `l_addr 0x40000000`;
- each slot lazy-adjusted as decoded at `0x8740`;
- `GOT[1]` = a link_map label and `GOT[2]` = ld.so `_dl_runtime_resolve` (ld.so mapped at `0x20000000`).

The run executes `PLT0` and the original trampoline and stops at `_dl_fixup` entry, which is not executed. It requires `r0 = GOT[1]`, `r1 = 8n`, Thumb state, and the caller's `lr` stacked above the five words the trampoline pushes. A second run writes a label into the slot (the bound case) and requires a direct jump to it with `lr` untouched and `ip = &slot`.

### Source of the order rule

No glibc source was consulted, so none is cited as evidence. The rule rests only on the updater 2.00 `ld-2.11.2.so`: the decode in the table above, plus Replay 1 for the init order. For readers, the role labels point to glibc 2.11 `elf/dl-init.c` (`call_init`), `elf/dl-fini.c` (`_dl_fini`), `elf/dl-runtime.c` (`_dl_fixup`) and `sysdeps/arm/dl-trampoline.S` (`_dl_runtime_resolve`); this correspondence was not checked here.

## Results

### Init and fini tables

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| `DT_INIT` | `0x001919b9` = `.init` start \| 1 | `0x000fcb31` = `.init` start \| 1 |
| `.init` body | `push {r3,lr}; bl 0x193560; nop; pop {r3,pc}` | `push {r3,lr}; bl 0x104910; nop; pop {r3,pc}` |
| `DT_INIT_ARRAY`, entries | `0x00c07ae4`, 711 (2,844 B) | `0x012fd6c0`, 269 (1,076 B) |
| relocation of every word | `R_ARM_RELATIVE` 711/711 | `R_ARM_RELATIVE` 269/269 |
| distinct targets | 711 | 269 |
| first / last target | `0x001935b9` / `0x0095dc39` | `0x00104969` / `0x00e3898d` |
| target unwind entry (covering row): `.ARM.extab` / inline | 642 / 69 | 7 / 262 |
| function start: exact `.ARM.exidx` row / elided inline row | 706 / 5 | 216 / 53 |
| targets that are map-index function rows (shard) | 706 (M9R) | 216 (O9R) |
| targets with a `.dynsym` symbol | 0 | 0 |
| `DT_FINI`, body | `0x0095dd75`; `push {r3,lr}; nop; pop {r3,pc}` | `0x00e39c81`; same |
| `DT_FINI_ARRAY` | 1 entry: `0x00193579` (exact row, M9R) | 2 entries: `0x00104929` (exact row, O9R), `0x00e389bb` (elided inline row) |
| `DT_PREINIT_ARRAY` | absent | absent |

The `.init` callee at `.text` start (`0x00193560`, `0x00104910`) lies before the first `.ARM.exidx` row (`0x00193578`, `0x00104928`). It is entered by the Thumb `BL` from `.init` and decodes, within its row gap, to (libmpr.so, libObj.so in brackets):

- `ldr r3,[pc,#0xc]` loads `0x00a751e8` [`0x01265a08`], and `add r3,pc` adds `0x00193568` [`0x00104918`], so `r3 = 0x00c08750` [`0x0136a320`] = `DT_PLTGOT`;
- `ldr r2,[pc,#0x10]` loads `0x8f8` [`0x7084`], and `ldr r3,[r3,r2]` reads `0x00c09048` [`0x013713a4`], the `R_ARM_GLOB_DAT` word of the weak `__gmon_start__`;
- `cbz r3` to `bx lr`, otherwise `b.w` to the `__gmon_start__` **Thumb stub** (`0x001920f4` [`0x00101d00`], PLT entry 148 [1656]; see the PLT ledger).

So `DT_INIT` calls `__gmon_start__` only when the loader resolved that weak symbol to a non-zero address.

Elided-row targets: libmpr.so init_array indexes 5, 6, 582, 586 and 589 (`0x0033d921`, `0x003449ad`, `0x008cbb19`, `0x008e604d`, `0x008e85a1`); libObj.so 53 init_array targets and fini_array[1]. Each is listed with its covering row and decode bounds in the ledger (`function_start_detail`). Example: `0x008cbb19` lies inside row `0x008cba20`. The body of that row (including a 4-way `tbb` bounded by `cmp r3,#3; bhi`) ends at `0x008cba84`, and the target body `0x008cbb18..0x008cbb64` starts with `push {r4,r5,r7,lr}`. All 59 elided-row targets begin with a `push`, in some cases after PC-relative literal loads. These 59 entry points (58 init_array targets and libObj.so fini_array[1]) are **not** rows of the map index, whose function rows are `.ARM.exidx` starts plus exports. E2742 already found that GNU ld merges adjacent `.ARM.exidx` entries with identical unwind data (735 libmpr.so and 599 libObj.so exports have no entry of their own).

Observation, not a claim: the item text calls the table "static C++ constructor[s]", which this record does not test. In both libraries fini_array[0] (`0x00193579`, `0x00104929`) and init_array[0] (`0x001935b9`, `0x00104969`) are the first two `.ARM.exidx` rows. Their first instructions have the shape of the crtstuff routines `__do_global_dtors_aux` (`ldrb` of a flag byte, `cbnz`) and `frame_dummy` (load of a word, `cbz`). They are not identified as such here.

Replay 1, `call_init`:

| | libmpr.so | libObj.so |
| --- | --- | --- |
| calls recorded | 712 = 1 + 711 | 270 = 1 + 269 |
| first / last call | `0x001919b9` / `0x0095dc39` | `0x000fcb31` / `0x00e3898d` |
| order equals `DT_INIT` then init_array[0..n-1] | yes | yes |
| every call in Thumb state with `(argc, argv, env)` | yes | yes |
| returned to the caller; `l_init_called` set | yes | yes |
| SHA-256 of the recorded order | `de1c5c3e070e59b2bea4760f15bb6ea6cbbf655025fab56c8d9341d4537f1686` | `1899a587102ea2b8f0f4452725f3839347d9b1db1025603bbe79e8688b2929e3` |

### PLT and GOT tables

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| `DT_PLTGOT` = `.got`; `GOT[0]` = `.dynamic` | `0x00c08750`; `0x00c08608` | `0x0136a320`; `0x0136a198` |
| `GOT[1]`, `GOT[2]` in the file; relocated by `.rel.dyn` | 0, 0; no | 0, 0; no |
| `.rel.plt` entries = `DT_PLTRELSZ/8` | 571 = 4,568/8 | 2,547 = 20,376/8 |
| all `R_ARM_JUMP_SLOT`; slot `n` at `DT_PLTGOT+12+4n` | 571/571; 571/571 | 2,547/2,547; 2,547/2,547 |
| `PLT0` | `0x001919c4` (literal -> `0x00c08750`) | `0x000fcb3c` (literal -> `0x0136a320`) |
| `.plt` bytes = 20 + 12 x entries + 4 x Thumb stubs | 7,064 = 20 + 6,852 + 192 (48 stubs) | 32,200 = 20 + 30,564 + 1,616 (404 stubs) |
| PLT entry `n` loads slot `n` (two decoders) | 571/571 | 2,547/2,547 |
| initial slot word = `PLT0` | 571/571 | 2,547/2,547 |
| `.got` words after the PLT slots (`GLOB_DAT` etc.) | 5 | 7,330 |
| `DT_BIND_NOW` / `DF_BIND_NOW` / `DF_1_NOW` | absent: no BIND_NOW flag in the object; binding mode not established | absent (same) |
| `DT_SYMBOLIC` | present | absent |
| slots on undefined / on defined (preemptible) symbols | 571 / 0 | 1,839 / 708 |
| Replay 2: entries reaching `_dl_fixup` with `r0=GOT[1]`, `r1=8n` | 571/571 | 2,547/2,547 |
| Replay 2: Thumb stubs, same | 48/48 | 404/404 |
| Replay 2: entries jumping to a bound slot | 571/571 | 2,547/2,547 |
| Replay 2 receipt SHA-256 | `bac56917f0e812f39f5c21add0dede63459534a088fcf4bf0f98b1f2ee98c2cb` | `4c9dcafcca2381a3f1a8f1e04c35d16136edfdade8c5a1f37fcb5e5e87bacdc0` |

Imports (undefined GLOBAL/WEAK `.dynsym` symbols, the maps' `imports` denominator):

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| imports | 586 | 1,919 |
| with a JUMP_SLOT (of these, also `.rel.dyn`) | 571 (7) | 1,839 (141) |
| `.rel.dyn` only | 12 (`ABS32` 10, `GLOB_DAT` 1, both 1) | 78 (`ABS32` 60, `GLOB_DAT` 18) |
| no relocation | 3 (`__aeabi_unwind_cpp_pr0`, `__aeabi_unwind_cpp_pr1`, `__timezone`) | 2 (`__aeabi_unwind_cpp_pr0`, `__aeabi_unwind_cpp_pr1`) |
| E2741 key set equals the import names | yes | yes |
| imports without a provider in the `DT_NEEDED` closure (E2741) | 307 | 8 |
| of these with a JUMP_SLOT | 306 | 7 |
| the one without a JUMP_SLOT | weak `_Jv_RegisterClasses` | weak `_Jv_RegisterClasses` |

For libmpr.so, E2741's prose counts 304 UNMAPPED imports; its `import-providers.json` has 307 `null` providers. The difference is the 3 `XavcMultiplexFilter` imports that E0795 had already graded DECOMPILED.

Slot providers (E2741):

- **libmpr.so:** none in closure 306, libc.so.6 81, libInfraFsys.so 54, libstdc++.so.6 51, libclema.so 34, libpthread.so.0 29, libgcc_s.so.1 9, libbackup.so 5, libm.so.6 2.
- **libObj.so:** defined in libObj.so itself 708, libmpr.so 370, libMWF.so 318, libBizFw.so 203, libBizFw2.so 184, libc.so.6 157, dataflowInfraFramework.so 138, libmprctrl.so 91, libstdc++.so.6 82, 20 more libraries with 1 to 37 each, none in closure 7.
- **libObj.so slots with no provider:** `InfraRemoteUsb::InfraRemoteUsb()`, `InfraRemoteUsb::~InfraRemoteUsb()`, `InfraCameraProfile::ReleaseInstance()`, `arch_phys_to_cache`, `kikilog_clear_notify_cb`, `kikilog_set_notify_cb`, and the weak `__gmon_start__`.

The libObj item text "1,919 external symbol imports" counts these 1,919 undefined symbols. `.rel.plt` has 2,547 entries, because libObj.so (no `DT_SYMBOLIC`) also calls 708 of its own preemptible exported functions through the PLT.

### Negative controls (real images, in memory only)

Each control patches an in-memory copy of one input and calls the tool's functions directly; the CLI would refuse the patched loader, whose hash is pinned. Nothing was written. The snippet is under Reproduce.

1. libmpr.so PLT entry 10, third word + 4 (it then loads slot 11). Of the 35 checks that `build` runs without `--db` and `--ld`, `plt.entry-n-loads-slot-n` is the one that fails. Replay 2 reports exactly entry 10, so with `--ld` the check `loader.plt-replay` fails as well.
2. The trampoline's `add r1,r1,r1` (ld.so `0xf5d0`) replaced by `nop` (the fingerprint fails too). Replay 2 passes for entry 0 only: lazy 1/571, Thumb stubs 0/48, failures from entry 1.
3. libmpr.so init_array[1] + 8 (into the body of its target). Of the same 35 checks, `init_array.targets-are-function-starts` is the one that fails.

## Grading

Each item's evidence is `["E2746"]`. No other item, state or count is changed.

- **`init-array-ctors` (libmpr, libObj): LOCATED -> SPEC_READY.** The items are structural: the table, and the order in which the loader runs it within one object. The order between the objects of a process is not part of this grade (see Not established).
  - The enumeration is complete (711 and 269 words; also `DT_INIT`, `DT_FINI` and `DT_FINI_ARRAY`), and every cross-check passes.
  - The in-object order is decoded from the updater 2.00 loader's `call_init` and replayed with its original code.
  - Replay 1 constructs the link_map (`l_addr`, `l_name`, `l_init_called` clear, three `l_info` pointers to constructed `Elf32_Dyn` entries with the library's values), the relocated init_array words (relocated by the tool, not by the loader), the `argc`/`argv`/`env` labels, the stack and return sentinel, and an immediate return from each call into the library. `call_init` uses no value returned by those calls, so no constructed callee result reaches the recorded order.
  - The target bodies are not graded here. 706 of 711 (libmpr.so) and 216 of 269 (libObj.so) init_array targets are function rows of the `functions` metric. 5 and 53 init_array targets and libObj.so fini_array[1] (59 entry points) are not; the `functions` denominators are unchanged.
- **`plt-rel-plt-abi` (libmpr, libObj): LOCATED -> DECOMPILED.** The stub, slot and reserved-word tables are complete, every cross-check passes, and every entry is replayed through `PLT0` and the original trampoline to `_dl_fixup`. These items also cover external symbol resolution, and that is not established for every slot:
  - libmpr.so: 306 JUMP_SLOT symbols have no provider in its `DT_NEEDED` closure. 288 are defined by no ELF file of the nflasha15, nflasha7 and nflasha3 trees and 18 by one library outside the closure (E2741, E2744 count 289 imports defined nowhere; the 289th is `_Jv_RegisterClasses`, which has no slot; a search of the 342 ELF files with a `.dynsym` in those trees finds no definition of it).
  - libObj.so: 7 such symbols (6 strong, plus the weak `__gmon_start__`), plus one non-PLT import (`_Jv_RegisterClasses`).
  - libObj.so (no `DT_SYMBOLIC`): 708 slots name its own default-visibility definitions; they bind there unless an object searched earlier in the lookup scope defines the same name, and that scope is not established.
  - `_dl_fixup` itself was decoded, not replayed (a replay needs `_dl_lookup_symbol_x` over a real scope).

  **What would raise them to SPEC_READY:** identify the processes that load each library and their global lookup scope (executable, `DT_NEEDED` and `dlopen` order); provide the missing definitions or record their absence; and replay `_dl_fixup` over that scope.

Dashboards (regenerated; at the parent commit the committed progress files equal a fresh regeneration):

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| ABI metric | 53.33 % -> 62.50 % | 47.00 % -> 58.00 % |
| M1A / O1A domain maturity | 26.77 % -> 27.04 % | 25.97 % -> 26.69 % |
| overall maturity | 21.71 % -> 23.09 % | 25.06 % -> 26.71 % |

## Reproduce

```
PY=python   # Python 3.14.5 with capstone 5.0.7, unicorn 2.1.4
FW=<extracted updater>/0700_part_image/dev
OUT=<scratch dir outside the worktree>
$PY -m tools.research.libmpr_indexer build "$FW/nflasha15_unpacked/lib/libmpr.so" --out "$OUT/idx-libmpr"
$PY -m tools.research.libobj_indexer build "$FW/nflasha15_unpacked/lib/libObj.so" --out "$OUT/idx-libobj"
$PY -m tools.research.elf_abi_tables build libmpr.so "$FW/nflasha15_unpacked/lib/libmpr.so" \
    --providers docs/libmpr-map/import-providers.json --db "$OUT/idx-libmpr/libmpr_map.sqlite" \
    --ld "$FW/nflasha7_unpacked/lib/ld-2.11.2.so" --out docs/libmpr-map/abi-tables.json
$PY -m tools.research.elf_abi_tables build libObj.so "$FW/nflasha15_unpacked/lib/libObj.so" \
    --providers docs/libobj-map/import-providers.json --db "$OUT/idx-libobj/libobj_map.sqlite" \
    --ld "$FW/nflasha7_unpacked/lib/ld-2.11.2.so" --out docs/libobj-map/abi-tables.json
# check: same arguments with "verify" instead of "build" and --ledger <tracked file> instead of --out
$PY -m tools.research.libmpr_dashboard --out docs/libmpr-map
$PY -m tools.research.libobj_dashboard --out docs/libobj-map
$PY -m unittest tests.test_elf_abi_tables
# negative controls (in memory only), from the worktree root:
$PY - "$FW" <<'EOF'
import json, struct, sys
from tools.research import elf_abi_tables as abi
fw = sys.argv[1]
lib = open(fw + "/nflasha15_unpacked/lib/libmpr.so", "rb").read()
ld = open(fw + "/nflasha7_unpacked/lib/ld-2.11.2.so", "rb").read()
prov = json.load(open("docs/libmpr-map/import-providers.json"))
img = abi.ElfImage(lib)
failed = lambda led: [c["id"] for c in led["checks"] if not c["pass"]]
def patched(data, vaddr, fn):
    b = bytearray(data); o = abi.ElfImage(data).file_offset(vaddr)
    struct.pack_into("<I", b, o, fn(struct.unpack_from("<I", b, o)[0])); return bytes(b)
# 1: PLT entry n=10, third word +4 (loads slot 11)
plt = img.sections[".plt"]; cur, ents = plt["addr"] + 20, []
while cur < plt["addr"] + plt["size"]:
    if struct.unpack_from("<HH", img.read(cur, 4)) == abi.THUMB_STUB: cur += 4
    ents.append(cur); cur += 12
c1 = patched(lib, ents[10] + 8, lambda w: w + 4)
led = abi.build(c1, "libmpr.so", prov)
print("1:", len(led["checks"]), "checks, failed", failed(led), "; replay failures", abi.replay_plt(ld, c1)["failures"])
# 2: trampoline "add r1, r1, r1" (ld.so 0xf5d0) -> nop
p = abi.replay_plt(patched(ld, 0xF5D0, lambda w: 0xE320F000), lib)
print("2: lazy ok", p["lazy_ok"], "/", p["entries"], "first failures", p["failures"][:3], "stubs ok", p["thumb_stub_lazy_ok"])
# 3: init_array[1] + 8 (into its function body)
c3 = patched(lib, img.dyn_value("DT_INIT_ARRAY") + 4, lambda w: w + 8)
print("3: failed", failed(abi.build(c3, "libmpr.so", prov)))
EOF
```

Output of `build` and `verify`:

```
libmpr.so: 38 checks, failed []; init_array 711, plt 571 (thumb stubs 48); sha256 9a27b51dd78f6f00cae212f2efd5329e4b58cb0835d6d86b56d2bddfb03a4903
libObj.so: 38 checks, failed []; init_array 269, plt 2547 (thumb stubs 404); sha256 29e7871f7b1437f988dc424f9d5b45b35d02eda8f32b14652ab49a9efaaeb6b8
verified docs/libmpr-map/abi-tables.json: 38 checks, all pass: True
verified docs/libobj-map/abi-tables.json: 38 checks, all pass: True
```

Output of the negative-control snippet:

```
1: 35 checks, failed ['plt.entry-n-loads-slot-n'] ; replay failures [10]
2: lazy ok 1 / 571 first failures [1, 2, 3] stubs ok 0
3: failed ['init_array.targets-are-function-starts']
```

Two complete runs gave byte-identical ledgers. Their SHA-256 values are `9a27b51d...` (`docs/libmpr-map/abi-tables.json`, 1,492 lines) and `29e7871f...` (`docs/libobj-map/abi-tables.json`, 3,048 lines), as printed above. Both are plain ASCII and contain no firmware bytes: only addresses (the raw init_array words are link-time addresses), names, counts, decoded instruction text of `.init`/`.fini`/`PLT0`, check details and receipts.

## Not established

- **Loader identity.** The symlink `/lib/ld-linux.so.3` is not in the extracted tree. The interpreter is identified with `ld-2.11.2.so` by its `DT_SONAME` and because it is the only loader file found (see Which loader). The loader of a camera running other firmware is not examined.
- **Binding mode.** Neither object has a BIND_NOW flag. Whether the loading processes bind lazily or immediately (environment, `dlopen` mode, profiling, prelink) is not established; the lazy branch at `0x87ce` is decoded, the condition that selects it is not.
- **Process-level order.** Only the order inside one object is established. The relative order of the libraries in a process (glibc runs the dependencies' initialisers first, in `l_initfini` order, from `_dl_init`) and the process that loads each library are not decoded or replayed here. `_dl_fini` is decoded, not replayed.
- **Constructor and destructor bodies.** They are not executed or described here; Replay 1 returns from each at entry. The 59 entry points without their own `.ARM.exidx` row are missing from the map index's function rows. The `functions` denominators are not changed by this record.
- **Elided-row rule.** The function-start rule for these targets assumes that a target inside an inline-compact row, after the end of that row's decoded body, is a separate function. That the linker merged identical adjacent rows here is inferred from the unwind words and E2742's observation, not from the linker's own record.
- **Resolution.** See Grading. Symbol versioning (`.gnu.version`) is not applied. The prelink branch (`l_mach.plt`), the profiling resolver and the `STT_GNU_IFUNC` branch of `_dl_fixup` are decoded, not replayed.
- **Camera build.** As in E0795/E2741, these are the updater 2.00 builds; the captured camera `libmpr.so` and `libObj.so` differ.
