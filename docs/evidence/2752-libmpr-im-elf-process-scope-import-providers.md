# E2752 - libmpr.so in the im.elf process: lookup scope, 18 more import providers, and `plt-rel-plt-abi` to SPEC_READY

Date: 2026-12-03. Offline static analysis and bounded Unicorn replay of the packaged ILCE-6400 2.00 updater. No camera, USB, emulator or network access.

| Map | Item | Before | After |
| --- | --- | --- | --- |
| libmpr (M1A) | `plt-rel-plt-abi` | DECOMPILED | **SPEC_READY** |
| libmpr (M1A 16, M9R 2) | 18 imports (list below) | UNMAPPED | **LOCATED** |
| libmpr | overall maturity | 30.03 % | **30.69 %** (ABI 73.33 % -> 76.67 %, imports 12.82 % -> 13.59 %) |

## Question

[E2741](2741-libmpr-libobj-import-providers.md) found each import's provider by walking libmpr.so's own `DT_NEEDED` list. That left 304 imports without a provider. It listed "the process that loads each library and its global symbol scope" as not established. [E2744](2744-libmpr-dead-imports-and-xavc-callers.md) showed that 289 of those names are defined by no ELF file at all. The other 18 are defined by libraries outside libmpr.so's own list. [E2746](2746-libmpr-libobj-init-array-and-plt-abi-tables.md) kept the M1A ABI item `plt-rel-plt-abi` at DECOMPILED for exactly this reason. Its stated next step was to "identify the processes that load each library and their global lookup scope (executable, `DT_NEEDED` and `dlopen` order); provide the missing definitions or record their absence; and replay `_dl_fixup` over that scope." [E2747](2747-libmpr-osal-uipc-feacore-lifecycle-wfs-fileif-abi.md) left the matching OSAL question open: "that the hosting process loads `libosal_uipc.so` and `libosal_utm.so` before libmpr.so". [E8518](8518-libobj-o1a-plt-slot-providers.md) closed the libObj.so twin of this ABI item, but it did not establish the consumer process either.

This record establishes that process and its scope for the updater image, then applies E2741's own rule to it: an import is LOCATED when the library that provides it at dynamic-link time is identified.

## Inputs

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libmpr.so` | 12,740,352 | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `nflasha15_unpacked/lib/libObj.so` | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| `nflasha15_unpacked/bin/im.elf` | 21,868 | `866729eb0bc1e6f5aba04d8bf8e45491985afe89a078ccb106a1ce2476865225` |
| `nflasha15_unpacked/bin/bootin.elf` | 13,116 | `44788cd57d3befcb5552006d73e7b5a3d92847a5710c084c696564673e09aad7` |
| `nflasha7_unpacked/lib/ld-2.11.2.so` (pinned by E8518's tool) | 101,720 | `7c215cee6c4175079d69cb1433c6be90189e793f6e44f068ed6ac97621dd7a2c` |
| `docs/libmpr-map/import-providers.json` (E2741, LF text) | | `518f59894e5338133694f3b39d96db91e3e1bc284a8c7e8bdd5a3fff95ee3064` |
| Library search set | E2741's: top-level files of `nflasha15_unpacked/lib` and `nflasha7_unpacked/lib`, by `DT_SONAME` | |

Tools: Python 3.14.5, Capstone 5.0.7, Unicorn 2.1.4, pyelftools 0.33. New tool `tools/research/libmpr_process_scope.py` (`build`, `verify`, `replay`, `apply`). E8518's `elf_plt_providers.py` was refactored so its `_dl_fixup` harness (`replay_plan`) takes any plan. Its libObj.so receipt is unchanged: `e4b22ff34fb8531382faa2ea4f916360735507b134287bfeeb3d52bd258a1e0e`, 2,547/2,547.

## Method and results

### 1. The host process (im.elf), checked instruction by instruction

All addresses are im.elf virtual addresses (Thumb, non-PIC executable). Every row is a fail-closed check in `build`.

| Check | Result |
| --- | --- |
| `im.dt-needed` | `libjemalloc_ds.so.1 libIMDB.so libosal_uipc.so libosal_utm.so libbackup.so libdl.so.2 libpthread.so.0 libstdc++.so.6 libm.so.6 libgcc_s.so.1 libc.so.6 librt.so.1`. Neither libObj.so nor libmpr.so is a direct dependency. |
| `im.dlopen-sites` | A raw scan of every Thumb `BL`/`BLX` and ARM `B`/`BL`/`BLX` encoding in `.text` finds two callers of the `dlopen` PLT entry `0x8f38`: `0xb190` and `0xb21c`. A raw scan can only add false callers, so the list is complete. |
| `im.dlopen-libobj` | `0xb20a ldrh r0,[r0,#0xe]; 0xb20e ldr r3,[pc,#0x64]; cmp r0,#0; ite eq; mov r0,r2; mov r0,r3; 0xb218 ldr r3,[pc,#0x5c]; 0xb21a ldr r1,[r3,#0x20]; 0xb21c blx 0x8f38`. The `0xb20e` literal points to `/usr/lib/libObj.so`. This is E0002's loader routine. |
| `im.dlopen-mode-operand` | At both sites `r1` is the word at `0x14f7c + 0x20`. `r3` comes from the literal word `0x14f7c` at `0xb182` and `0xb218`. |
| `im.mode-word-initial` | `.data` word `0x14f9c` holds `0x101` in the file, with no dynamic relocation in `0x14f7c..0x14fbc`. |
| `im.mode-word-writers` | 23 literal loads of `0x14f7c` were each followed in a straight line until the base register changes. The accesses at `+0x20` are `0xabbe` store, `0xb186` load and `0xb21a` load. |
| `im.mode-setter` | The writer is the function `0xabb8` (`ldr r3,[pc,#8]; push {r7,lr}; add r7,sp,#0; str r0,[r3,#0x20]; pop {r7,pc}`). Its only caller is `0xa014`, directly after `bl 0xa4d0` at `0xa010`. `0xa4d0` returns the word at `0x14edc + 0x14`. |
| `im.option-word` | `0x14edc + 0x14` holds `0x101` in the file. Its only store is `0xa682 str r2,[r3,#0x14]`. |
| `im.mode-options` | The argv parser `0xa4e8` compares each argument with `strcmp`. `global` and `lazy-global` store `0x101` (`0xa66e`), `lazy-local` stores `0x1` (`0xa67e`), `now` and `now-local` store `0x2` (`0xa69a`), and `now-global` stores `0x102` (`0xa6a8`). These values agree with glibc's `RTLD_LAZY 1`, `RTLD_NOW 2` and `RTLD_GLOBAL 0x100`. |
| `bootin.mode-options` | The only mode option string in bootin.elf, which builds the im.elf command line (E0002), is `lazy-global ` (= `0x101`). No file of the nflasha15, nflasha7 and nflasha3 trees other than bootin.elf and im.elf contains any of the option names. |

So `dlopen("/usr/lib/libObj.so", 0x101)` (`RTLD_LAZY | RTLD_GLOBAL`) is the default and the only mode the shipped launcher names. The same mode word serves the other `dlopen` site, `0xb190`.

Physical context, not used for grading: [E0757](0757-opengate-a1-captured-libmpr-hooks-and-fast-loop-kit.md) observed on a live ILCE-6400 that only im.elf maps libmpr.so. The camera's libmpr.so is a different build (`bb31351c...`, [E0795](0795-a6400-libmpr-libobj-opengate-swarm.md)). Lazy binding is also consistent with libmpr.so's 287 strong imports that nothing defines: with `RTLD_NOW` the `dlopen` would fail.

### 2. The lookup scope and rules

For an object loaded by that `dlopen`, glibc searches the global scope first. That is the executable and its breadth-first `DT_NEEDED` list, loaded at process start. Next comes the breadth-first list of the `dlopen`ed object, which `RTLD_GLOBAL` also appends to the global scope in the same order. libmpr.so has `DT_SYMBOLIC`, but it defines none of its own imports, so that changes nothing here. The scope used (45 objects):

- global: `im.elf`, then `libjemalloc_ds.so.1`, `libIMDB.so`, `libosal_uipc.so`, `libosal_utm.so`, `libbackup.so`, `libdl.so.2`, `libpthread.so.0`, `libstdc++.so.6`, `libm.so.6`, `libgcc_s.so.1`, `libc.so.6`, `librt.so.1`, `ld-linux.so.3`;
- then libObj.so's list: `libObj.so`, `libInfraFsys.so`, `libmprctrl.so`, `libMWF.so`, `libmpr.so`, `libutil_date.so`, ... (36 more; the full list is in the ledger header). 11 of its 42 names are already in the global scope and are not searched twice.

The match rules follow glibc 2.11 `do_lookup_x` and `check_match`:

- a `SHN_UNDEF` entry is skipped for a `JUMP_SLOT` lookup but accepted for an `ABS32`/`GLOB_DAT` lookup when it has a value (the executable's canonical PLT address);
- an entry with `st_value` 0 is skipped unless it is TLS;
- the type must be `NOTYPE`, `OBJECT`, `FUNC`, `COMMON`, `TLS` or `IFUNC`, and the binding `GLOBAL` or `WEAK`;
- symbol versions are matched against `l_versions`, built from `Verneed` and non-base `Verdef` entries. An unversioned request uses the single non-default version when it is the only one.

These rules were taken from the glibc 2.11 sources and not replayed. Unit tests exercise each branch.

| Result over 586 imports | Count |
| --- | ---: |
| E2741 provider confirmed (same library under the process scope) | 279 |
| E2741 provider changed | **0** |
| no E2741 provider, provider in the process scope | **18** |
| no definition in the scope and none in any `ET_DYN` file of nflasha15/nflasha7 (E2744's 289 orphans) | 289 |

The 18 imports and their providers. Each provider is the only `ET_DYN` file in nflasha15/nflasha7 that defines the name:

| Provider | Scope (position) | Imports |
| --- | --- | --- |
| `libosal_uipc.so` | global (3) | `osal_dynamic_id`, `osal_free_msg`, `osal_rcv_msg_tmo`, `osal_reg_msg_queue_cb`, `osal_snd_msg`, `osal_snd_sync_direct`, `osal_snd_sync_msg`, `osal_unreg_msg_queue_cb`, `osal_valloc_msg_wait` |
| `libosal_utm.so` | global (4) | `osal_create_waitable_thread`, `osal_exit_thread`, `osal_set_cpu`, `osal_thread_id`, `osal_wait_thread_exit` |
| `libmprctrl.so` | libObj.so list (16) | `DmmAccess::AllocDmmMemory(int, unsigned short*)`, `DmmAccess::DmmCloseAndFree(unsigned short)`, `DmmAccess::DmmAllocateAndOpen(unsigned int)` |
| `libutil_date.so` | libObj.so list (19) | `date_time_add_seconds` |

Two relocation classes bind differently. libmpr.so takes the addresses of `malloc` and `free` (`R_ARM_ABS32` in `.rel.dyn`, besides their `JUMP_SLOT`s), and im.elf carries canonical PLT entries for both (`SHN_UNDEF` with a value). The data words therefore bind to im.elf's PLT addresses, while the PLT slots bind to `libc.so.6`. A call through either ends in libc's code. The ledger records this as `data_prov`.

The global scope puts `libjemalloc_ds.so.1` first after im.elf. It defines none of libmpr.so's import names, so it interposes nothing here. 35 names have more than one definer in the two trees:

- 24 have both definers inside the scope, where the scope order decides as E2741 did: 23 `libc`/`libpthread` and 1 `libc`/`libstdc++`.
- 6 `operator new`/`delete` forms are also defined by `nflasha15_unpacked/tool/LeakTracer.so`.
- 3 allocator names are also defined by `ld-2.11.2.so` (in scope, after `libc.so.6`) and by four `tool` debugging libraries (`LeakTracer.so`, `libefence.so`, `libmcheckb.so`, `libjemalloc_tsh.so.1`).
- `time` and `gettimeofday` are also defined by `libgenuinetime.so`.

None of the `tool` libraries or `libgenuinetime.so` is in either list.

### 3. Ledger

`docs/libmpr-map/process-scope-providers.jsonl`, 587 lines, 143,379 B, SHA-256 `8b935b779ffe63675f507888a5395c18b624b87dd5082170257fd207f6237e7b` (LF). The header has the input pins, every host fact above, both scope lists, the rules, counts and the multi-definer names. Each import row has `sym`, `.dynsym` index, bind/type, requested version, `JUMP_SLOT` `r_offset`, `.rel.dyn` types, E2741 provider, process-scope provider, scope and position, and every `ET_DYN` definer in nflasha15/nflasha7. It holds names and addresses only, no firmware bytes. `verify` rebuilds it and requires byte equality.

### 4. `_dl_fixup` replay

`replay` runs the updater loader's original `_dl_fixup` (`ld-2.11.2.so` `0xa6f4`, fingerprint checked) once for each of libmpr.so's 571 `.rel.plt` slots. It uses the library's real `.dynsym`, `.dynstr`, `.rel.plt` and `.gnu.version`, with E8518's harness unchanged. At `_dl_lookup_symbol_x` (`0x7534`) the harness records the request and supplies the ledger's result: the provider at a distinct base with its real `st_value` and type, or "not found". The fixup decision and the slot write run as original code. The one `mrc p15, c13` read of the thread pointer at `0xa758` gets a constructed value, as in E8518.

**Result: 571/571 slots match** (global 191, libObj.so list 92, strong undefined 287, weak undefined 1, the weak one being `__gmon_start__`). Every request names the slot's symbol with the expected version pointer, and every slot holds the forecast value. Receipt `07e5792643648768de493adbc0b004d9b9a94ae032e9cc8c33a2a3092dba5cfe`.

### 5. Negative controls (tests, in memory only)

- A plan whose slot 7 names another symbol fails exactly slot 7.
- im.elf with the mode word `0x14f9c` changed to `0x102` fails exactly `im.mode-word-initial`.
- Unit tests check each lookup rule, and that `apply` refuses an unexpected prior state of an import or of the ABI item.

## Failures and corrections

The first `build` failed 4 of 17 checks and was not used:

- Two instruction fingerprints were written with `moveq`/`movne`. Capstone prints IT-block members without the condition when they are decoded one at a time, so the expectation now uses `mov` and keeps the `ite eq` check.
- One check took the `r3` literal load to be the instruction just before each mode load. At `0xb186` it is two instructions earlier (`0xb182`, with `ldrh r0,[r4,#0xe]` between). The check now names both load sites.
- The first lookup merged relocation classes and put `malloc`/`free` on im.elf. Splitting the `JUMP_SLOT` lookup from the class-0 lookup gives the result above. `l_versions` was also completed with `Verneed` entries, which glibc fills too. That did not change any provider.

## Grading

- **18 imports UNMAPPED -> LOCATED**, evidence `["E2752"]`. E2741's rule applies: the library that provides each import at dynamic-link time in its host process is identified, and it is the only definer in the shipped trees.
- **M1A `plt-rel-plt-abi` DECOMPILED -> SPEC_READY**, evidence `["E2746", "E2752:M1A:process-scope"]`, with a `notes` text. E2746's three conditions are met. The process and its scope are identified. The 288 slot symbols that nothing defines are recorded as absent (287 strong, `__gmon_start__` weak); E2744 shows 281 of the 289 orphans have direct callers, so those code paths cannot have run on this build without a lookup failure. And `_dl_fixup` is replayed for every slot over that scope. This matches E8518's standard for libObj.so and goes one step further, since the consumer's scope is now established.
- No other item changes. The 289 orphans stay UNMAPPED, or DECOMPILED for E2744's six dead imports and E0795's three.

`tests/test_elf_abi_tables.py` allowed SPEC_READY on this item only for E8518's tag; it now accepts `E2752:M1A:process-scope` in the same way.

## Reproduce

From the repository root, with the updater tree extracted as in [LIBMPR_RESEARCH_MAP.md](../LIBMPR_RESEARCH_MAP.md):

```powershell
.\venv\Scripts\python.exe -m tools.research.libmpr_process_scope verify    # 17 checks, ledger equal
.\venv\Scripts\python.exe -m tools.research.libmpr_process_scope replay    # 571 / 571, receipt 07e57926...
.\venv\Scripts\python.exe -m tools.research.libmpr_process_scope apply     # second run: 0 and 0
.\venv\Scripts\python.exe -m tools.research.elf_plt_providers replay       # E8518 receipt e4b22ff3... unchanged
.\venv\Scripts\python.exe -m tools.research.libmpr_dashboard --check --out docs/libmpr-map
.\venv\Scripts\python.exe -m unittest tests.test_libmpr_process_scope tests.test_elf_abi_tables
```

Two `build` runs and two `replay` runs on the base commit `d2eadce5` gave identical ledger and receipt hashes. `build` takes about 18 s and `replay` about 8 s on the host used.

## Not established

- **What a strong undefined lookup does at run time.** The replay supplies "not found" at `_dl_lookup_symbol_x`. In glibc 2.11 a lazy lookup of a strong undefined name ends the process with a symbol lookup error, but that path was not replayed. Which of the 281 called orphan imports, if any, the camera ever reaches is not established.
- **Other `RTLD_GLOBAL` objects.** The `0xb190` site opens IMDB-selected modules with the same mode word, so objects opened before libObj.so join the global scope ahead of libObj.so's list. For the 18 new providers this cannot change the answer, because each has a single definer in the trees. For the 35 multi-definer names it could, only if one of the tool libraries or `libgenuinetime.so` were opened or preloaded first. bootin.elf contains `LD_PRELOAD` and "clearing env" strings, whose code was not decoded.
- **Run-time argv.** The parser default and the launcher's only mode option are both `0x101`. A command line built at run time from other input was not traced.
- **The camera build.** The live camera's libmpr.so differs from the updater file (E0795), and this record grades the updater file only.

## Files

- `tools/research/libmpr_process_scope.py`: new tool.
- `tools/research/elf_plt_providers.py`: `replay_plan` split out of `fixup_replay`, with the E8518 receipt unchanged.
- `docs/libmpr-map/process-scope-providers.jsonl`: new ledger.
- `docs/libmpr-map/shards/M1A_elf_abi_osal_log.json`, `M9R_residue.json`: the 19 grades above.
- `docs/libmpr-map/libmpr_progress.{json,md}`, `docs/images/libmpr-status.svg`: regenerated.
- `docs/map/sources/l3-userspace.toml` (claim C1252) and the generated map files.
- `tests/test_libmpr_process_scope.py` (new, 19 tests) and `tests/test_elf_abi_tables.py` (tag accepted).
