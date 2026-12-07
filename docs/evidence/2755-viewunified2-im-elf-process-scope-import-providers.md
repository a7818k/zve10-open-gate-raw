# E2755 - viewUnified2.so in the im.elf process: load site, lookup scope and the provider of 1,632 of its 1,639 imports

2026-12-03. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB, emulator or network access.

## Question

`docs/viewunified2-map/` lists 1,639 undefined dynamic symbols of viewUnified2.so (`imports`, 20 % of its score). All were UNMAPPED, and the library stood at 0.59 %. [E2741](2741-libmpr-libobj-import-providers.md) located libmpr.so's and libObj.so's imports by walking each library's own `DT_NEEDED` list. [E2752](2752-libmpr-im-elf-process-scope-import-providers.md) then established that im.elf opens libObj.so with `dlopen("/usr/lib/libObj.so", 0x101)` and used that process scope for libmpr.so. This record does the same for viewUnified2.so: it finds where and how the library is loaded, builds the lookup scope that follows, and locates each import's provider in it.

Applying E2741's rule alone to viewUnified2.so locates only 472 imports: 1,167 have no definition in its own list (CautionConfig.so, libgcc_s, libc, libpthread, libstdc++, libm, libdl, librt, ld-linux). They are the names viewUnified2.so expects from the process that loads it.

## Inputs

| Input | SHA-256 |
| --- | --- |
| `nflasha15_unpacked/lib/viewUnified2.so` (11,530,552 B) | `1e2867b6bff2d4fd4d3b93bacf8c7da0b9a86f266b4ba1763230e33badb6e7f2` (= `denominators.json`) |
| `nflasha15_unpacked/lib/libObj.so` | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| `nflasha15_unpacked/bin/im.elf`, `bin/bootin.elf`, `nflasha7_unpacked/lib/ld-2.11.2.so`, `lib/libmpr.so` | pinned in `libmpr_process_scope.FILES` (E2752), unchanged |
| Library search set | `nflasha15_unpacked/lib` and `nflasha7_unpacked/lib`, indexed by `DT_SONAME` then file name (E2741) |

Tools: Python 3.14.5, Capstone 5.0.7, pyelftools 0.33. New tool `tools/research/viewunified2_process_scope.py` (`build`, `verify`, `apply`, `check`). It reuses E2752's `host_facts`, `scopes`, `lookup` and `tree_definers` unchanged.

## Method

### 1. How viewUnified2.so is loaded

E2752's eleven im.elf and bootin.elf checks run again first and all pass: im.elf opens libObj.so with mode `0x101` (`RTLD_LAZY | RTLD_GLOBAL`). Then libObj.so is checked. Each row below is an exact instruction or byte check, and any mismatch stops the tool.

| Check | Result |
| --- | --- |
| `tree.only-libobj-names-it` | Of every regular file in `nflasha15`, `nflasha7` and `nflasha3`, only libObj.so and viewUnified2.so itself contain `viewUnified2.so`. |
| `obj.string`, `obj.string-once` | libObj.so holds the name once, at `0x00f24d04`. |
| `obj.string-no-absolute-word` | No aligned word of a libObj.so `PT_LOAD` segment equals `0x00f24d04`, so no relocated pointer or absolute literal holds it. |
| `obj.string-one-pc-pair` | Thumb code forms such an address as `ldr rX, [pc, #imm]` then `add rX, pc`. A raw scan pairs every `add rX, pc` with every PC-relative `ldr` of the same register whose literal gives the address, and every `movw`/`movt` pair of that register in the 32 bytes before it. That gives 497 candidates. Only one survives a straight-line decode from the `ldr` to the `add` (no branch, `IT` or table branch, and no write to the register in between, within 4 KiB): `0x3fd7d4 ldr r0,[pc,#0xa0]` (literal `0x3fd878`) and `0x3fd7da add r0,pc`. |
| `obj.caller-sequence` | `0x3fd7d4`..`0x3fd7e2` loads `r0` (`viewUnified2.so`), `r1`, `r2` and `r3` (two symbol names and a slot), and nothing rewrites `r0` before `0x3fd7e4 bl 0x3fd6a0`. |
| `obj.helper-sequence` | The helper `0x3fd6a0` starts `push.w {r4-r8, lr}; mov r4, r1; add r7, sp, #0; movw r1, #0x101; mov r8, r3; mov r6, r2`. `r0` reaches the call untouched. |
| `obj.helper-dlopen` | `0x3fd6b0 blx 0x102930` is libObj.so's `dlopen` PLT entry (from the entry's own GOT arithmetic). |
| `obj.helper-is-a-dlopen-site` | A raw `BL`/`BLX`/`B` scan finds 10 `dlopen` call sites in libObj.so, and `0x3fd6b0` is one of them. |

So libObj.so calls `dlopen("viewUnified2.so", 0x101)`. The mode is a constant (`movw`), not a variable, so it is `RTLD_LAZY | RTLD_GLOBAL` whatever the command line says. The helper then calls `dlsym` for the names in `r1` and `r2`, and prints `dlerror()` if either step fails. Those names are `initializeViewConfig` and `getViewConfig`, read only as the positive control below. The other nine `dlopen` sites were not decoded. None of them can name viewUnified2.so, because libObj.so holds that name only once.

### 2. The lookup scope

When glibc 2.11 relocates an object opened by `dlopen`, it searches the global scope first, then the object's own breadth-first list. `RTLD_GLOBAL` appends an object's list to the global scope, so libObj.so (opened by im.elf with `RTLD_GLOBAL`) and its 42 dependencies are already global when libObj.so opens viewUnified2.so. The order (47 objects, each searched once) is:

- global, from im.elf: `im.elf`, `libjemalloc_ds.so.1`, `libIMDB.so`, `libosal_uipc.so`, `libosal_utm.so`, `libbackup.so`, `libdl.so.2`, `libpthread.so.0`, `libstdc++.so.6`, `libm.so.6`, `libgcc_s.so.1`, `libc.so.6`, `librt.so.1`, `ld-linux.so.3`;
- global, from libObj.so: `libObj.so`, `libInfraFsys.so`, `libmprctrl.so`, `libMWF.so`, `libmpr.so`, ... (31 objects, E2752's local list);
- viewUnified2.so's own list: `viewUnified2.so`, `CautionConfig.so` (the other eight are already in the scope).

Each import is looked up with E2752's `lookup` (glibc's `do_lookup_x` / `check_match`: `SHN_UNDEF` and non-TLS `st_value 0` entries skipped, allowed types and bindings, `.gnu.version` matched). It is looked up once with the PLT class for its `.rel.plt` slot (1,070 imports), and once with class 0 when a `.rel.dyn` relocation names it or it has no slot.

## Results

| | Imports |
| --- | ---: |
| provider found in the process scope | **1,632** |
| of these, same provider as E2741's rule on viewUnified2.so's own list | 471 |
| of these, provider differs from that rule | 1 (`raise`, below) |
| of these, no provider under that rule, one in the process scope | 1,160 |
| no definition in the scope, and none in any `ET_DYN` file of nflasha15/nflasha7 (265 scanned) | 7 |

Providers: libObj.so 1,146, CautionConfig.so 388, libstdc++.so.6 49, libc.so.6 24, libosal_uipc.so 7, libMWF.so 6, libm.so.6 5, libdl.so.2 3, libgcc_s.so.1 2, libbackup.so 1, libpthread.so.0 1. By scope part: im.elf's list 92, libObj.so's list 1,152, viewUnified2.so's own list 388.

- **The 1,160 gained imports** are each defined by exactly one `ET_DYN` file of the two trees, and that file is the provider. Scope order cannot change them. libObj.so provides 1,146 (Sony view, model and widget classes), libosal_uipc.so 7, libMWF.so 6 and libbackup.so 1.
- **`raise` (`GLIBC_2.4`)** is defined by libc.so.6 and by libpthread.so.0. viewUnified2.so's own list puts libc first. im.elf's list puts libpthread first, so in the process libpthread.so.0 provides it. This is the same libc/libpthread ordering E2752 met.
- **Eight names have more than one definer** in the trees. One is `raise` (above). Another is `__aeabi_atexit`, requested as `GLIBC_2.4`: libstdc++.so.6 comes before libc.so.6 in im.elf's list, but its definition is versioned `CXXABI_ARM_1.3.3`, so the version check rejects it and libc.so.6 provides it, as under E2741's rule. The other six are the allocator (`malloc`, `free`) and the C++ `new`/`delete` operators. Their extra definers are glibc's loader `ld-2.11.2.so` (after libc.so.6 in the scope) and four debugging libraries in `nflasha15/tool` (`LeakTracer.so`, `libefence.so`, `libmcheckb.so`, `libjemalloc_tsh.so.1`). None of the four is in the scope. They could only enter it through `LD_PRELOAD`. [E0418b](0418b-userspace-ld-preload-and-runtime-mounts.md) observed no `LD_PRELOAD` in the running im.elf environment. bootin.elf sets one only in its `k`, `e` and `d` debug modes, and with other libraries.
- **No import binds to im.elf itself**, and the PLT and class-0 lookups agree for every import. (In libmpr.so, `malloc` and `free` had a data relocation that bound to im.elf; viewUnified2.so has none.)
- **The 7 without a provider**: the weak hooks `__gmon_start__` and `_Jv_RegisterClasses`, and five Sony methods defined nowhere in the image: `ViewStlrec::doTestCommand`, `ViewPanoramaStl::doTestCommand`, `ViewMovieRecPatch::doTestCommand`, `ViewPanoramaStl::setCautionFactorForRecMode` and `ViewRootRemote::ActionModelUpdateInhWrapper`. With `RTLD_LAZY` an unresolved function import fails only if it is called. These stay UNMAPPED.

### Grading

- Imports: every import with a provider that was UNMAPPED is now LOCATED, evidence `E2755`. That is 1,630: V1A 22, V1B 947, V1C 423, V2F 3, V9R 235. The other two with a provider (V2A) were already LOCATED by E9319 and are unchanged. V2B's single import is one of the seven, and V2C, V2D and V2E list no imports.
- ABI item V1A `plt-rel-plt-abi` ("`.rel.plt` / `.plt` lazy-binding stubs and 1,639 external symbol imports"): UNMAPPED -> LOCATED, evidence `E2755`. The binding mode (lazy, global) and every slot's provider are now identified. It is not DECOMPILED: no `_dl_fixup` replay was run for viewUnified2.so (E2752 did this for libmpr.so).

Imports maturity: 0.03 % -> 24.89 %. viewUnified2.so overall: **0.59 % -> 5.93 %**. No export, tag or function row changes, and nothing is lowered.

### Ledger

`docs/viewunified2-map/process-scope-providers.jsonl`: a header (inputs, the im.elf facts, the libObj.so load facts, the lookup order, counts) and one line per import (symbol, `.dynsym` index, binding, type, requested version, PLT slot, `.rel.dyn` types, the provider under E2741's rule, the process-scope provider, scope part and position, every `ET_DYN` file defining the name). 1,640 lines, 412,168 B, SHA-256 (LF) `2ce70f5df54eb3b109e180eda5ae7c2ffb6c3ee3d05357dcdbba2f966080c7e5`, pinned in the tool and the tests. It holds symbol names, library names, addresses and hashes only.

### Reproducibility

`build` and `verify` reproduced the ledger byte for byte (two runs). `apply` on the tracked map moved 1,630 imports and one ABI item. A second `apply` changed nothing. Taking the E2755 states back out of a copy and applying again reproduces the committed shards byte for byte: each change is an exact text substitution, so V2A's hand-kept indentation and every untouched line survive.

**Positive control.** The same scan, run for the next string, `initializeViewConfig` (`0x00f24d14`), finds the neighbouring pair `0x3fd7d6 ldr r1` / `0x3fd7de add r1, pc` (literal `0x3fd87c`). So the scan finds real pairs other than the one it was built for.

## Not established

- **The `dlsym` results and what `initializeViewConfig` / `getViewConfig` do.** Neither was decoded.
- **When libObj.so's `0x3fd7a0` path runs**, and the other nine `dlopen` sites in libObj.so. Objects those sites open with `RTLD_GLOBAL` before viewUnified2.so would join the global scope. That could only change an import defined by more than one file, and the eight such names are listed above.
- **`_dl_fixup` replay of viewUnified2.so's 1,070 PLT slots.** E2752's harness could run it, and `plt-rel-plt-abi` would then be a DECOMPILED candidate.
- **Other builds.** These results are for the updater 2.00 image. The ILCE-6400A 1.01 viewUnified2.so is a different file (11,534,720 B, `a51e120f...`, [E2764](2764-ilce-6400a-e0679-identity-table-and-menu-touch-port-sites.md)) and was not analysed.

## Reproduce

```bash
PY=venv/Scripts/python.exe
$PY -m tools.research.viewunified2_process_scope build      # writes the ledger; prints every check
$PY -m tools.research.viewunified2_process_scope verify     # rebuilds and compares byte for byte
$PY -m tools.research.viewunified2_process_scope apply      # idempotent
$PY -m tools.research.viewunified2_process_scope check
$PY -m tools.research.viewunified2_dashboard --out docs/viewunified2-map
$PY -m tools.research.render_viewunified2_status --write
$PY -m unittest tests.test_viewunified2_process_scope
```

## Files

- `tools/research/viewunified2_process_scope.py` (new)
- `docs/viewunified2-map/process-scope-providers.jsonl` (new)
- `docs/viewunified2-map/shards/V1A_elf_abi_viewbase.json`, `V1B_ux_widgets_pas.json`, `V1C_menus_fn_settings.json`, `V2F_network_bt_remote.json`, `V9R_residue.json`
- `docs/viewunified2-map/viewunified2_progress.json`, `viewunified2_progress.md`, `docs/images/viewunified2-status.svg`
- `tests/test_viewunified2_process_scope.py` (11 tests; `Firmware` runs only with the pinned tree)
