# E2749 - Linked replay of the LOCATED exports of libmpr.so and libObj.so

2026-11-30. Offline analysis of shared objects from the packaged ILCE-6400 2.00 updater. No camera, USB or network access.

E2743 and E2745 prove contracts of functions that stay inside one shared object. A call through the PLT stops them (`plt-call`). This record maps each target library together with every library of its `DT_NEEDED` closure, binds the imports eagerly, and examines every LOCATED export again. A call through the PLT now runs the provider's original code.

There are two tiers:

- **SPEC_READY tier.** This is the unchanged E7001 symbolic call-DAG engine and the E1966 replay, extended across the PLT.
- **DECOMPILED tier.** This is a complete own-row decode plus concrete linked Unicorn runs, graded by the accepted av-cam linked convention (E7020, E7023).

Only export items in state `LOCATED`, and the function rows of their addresses, are examined. No ABI item, tag, import, internal row or item above `LOCATED` is changed.

## Inputs

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libmpr.so` (ELF32 LE ARM, `ET_DYN`) | 12,740,352 | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `nflasha15_unpacked/lib/libObj.so` (ELF32 LE ARM, `ET_DYN`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| Map indexes (`libmpr_indexer build`, `libobj_indexer build`) | 37,576 and 60,213 function rows | the builds of E2743 and E2745; the image hash is checked through the `meta` table |
| Provider table | `docs/*-map/import-providers.json` (E2741) | cross-checked at every scan and verify (below) |

Tools: Python 3.14.5, Capstone 5.0.7, Unicorn 2.1.4. The new tool is `tools/research/elf_linked_specs.py`, with unit tests in `tests/test_elf_linked_specs.py`. The tool reuses, unchanged:

- `thumb_dag_contract` (E7001);
- `thumb_leaf_contract` and `thumb_leaf_replay` (E1966);
- `elf_leaf_specs.RowIndex` and the E2743 shared-object rules;
- `elf_dag_specs.export_items`.

### Linked set

Each library is found by `DT_SONAME`, falling back to the file name, in `nflasha15_unpacked/lib` and then `nflasha7_unpacked/lib`. The closure is walked breadth-first from the target, exactly as in E2741. The libmpr.so closure has 17 files and the libObj.so closure has 42. Every file is pinned by SHA-256 in `elf_linked_specs.PINS`, and any other file is refused.

In the symbolic tier the target keeps its link-time addresses (base 0, the map's addresses). Every other library gets a 1 MiB aligned base from `0x10000000`, in closure order. In the concrete runs the target is moved to `0x02000000`, so that page 0 is unmapped and a NULL access faults instead of reading the ELF header. The providers stay at the same bases.

| `DT_SONAME` | File | SHA-256 | Base (libmpr set) | Base (libObj set) |
| --- | --- | --- | --- | --- |
| `libmpr.so` | `nflasha15_unpacked/lib/libmpr.so` | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` | `0x00000000` | `0x10600000` |
| `libObj.so` | `nflasha15_unpacked/lib/libObj.so` | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` | - | `0x00000000` |
| `libInfraFsys.so` | `nflasha15_unpacked/lib/libInfraFsys.so` | `75f24fd03f4a187563622d6320f0690108fa6e231ac6e84cbda9303b8dc9af2c` | `0x10000000` | `0x10000000` |
| `libInfraMediaDetect.so` | `nflasha15_unpacked/lib/libInfraMediaDetect.so` | `c983799c8a7647797c6f4072821dbe7c75aca81bcbcdfb41dd4a3ffbf46e7025` | `0x10200000` | `0x14100000` |
| `libInfraMediaMount.so` | `nflasha15_unpacked/lib/libInfraMediaMount.so` | `bec1c09e6c56ddcb51c0837ccc1d8fde33cc34f01c2d51a9f8a783ca309f84e4` | `0x10400000` | `0x14300000` |
| `libclema.so` | `nflasha15_unpacked/lib/libclema.so` | `aa82e72025c57e5b4c91dd42ec53195c0d4742839fd997ffe872165950fb88f9` | `0x10600000` | `0x14500000` |
| `libpthread.so.0` | `nflasha7_unpacked/lib/libpthread-2.11.2.so` | `938387093567f5721bdeafa5bf68275d3a8705c8c6536745358e229af27fcab8` | `0x10800000` | `0x13400000` |
| `libstdc++.so.6` | `nflasha7_unpacked/lib/libstdc++.so.6.0.14` | `aee778e0f0d6a4dc6031d3e50940ff831a4222d9efa438fcdd28599e07e75918` | `0x10a00000` | `0x13600000` |
| `libm.so.6` | `nflasha7_unpacked/lib/libm-2.11.2.so` | `242ead6d18e4daf0654e77dacab176a6bda111e2471295a90c41e1808e01dcf2` | `0x10c00000` | `0x13800000` |
| `libdl.so.2` | `nflasha7_unpacked/lib/libdl-2.11.2.so` | `ec86a3438cf7df1951be3023b3ddc90d5b6360fa48e60d20cc8b497a6345ef35` | `0x10e00000` | `0x13a00000` |
| `libgcc_s.so.1` | `nflasha7_unpacked/lib/libgcc_s.so.1` | `8bd5d5090857668a81b23077a662a7749279ff1c729fb205b9c886d2178a51a9` | `0x11000000` | `0x13000000` |
| `libc.so.6` | `nflasha7_unpacked/lib/libc-2.11.2.so` | `bceb5cfb7769b54bf9c9d178b8a5f4579531c0f60e673cbcae872a8c7a3508fb` | `0x11200000` | `0x13200000` |
| `librt.so.1` | `nflasha7_unpacked/lib/librt-2.11.2.so` | `99bde73892bff8c0de68cba6945ba3bf7b58841b39f9bfe2576c80a8d194c16c` | `0x11400000` | `0x13c00000` |
| `libInfraMediaCommon.so` | `nflasha15_unpacked/lib/libInfraMediaCommon.so` | `e03083e92240f752959449ccf7aaca185a937d14f34902eda39b9ee76850b86c` | `0x11600000` | `0x12c00000` |
| `libMWF.so` | `nflasha15_unpacked/lib/libMWF.so` | `a79dc0d558e6454e31e57ea3b026364be924d0e78c1b6101015125a249f7e274` | `0x11800000` | `0x10400000` |
| `ld-linux.so.3` | `nflasha7_unpacked/lib/ld-2.11.2.so` | `7c215cee6c4175079d69cb1433c6be90189e793f6e44f068ed6ac97621dd7a2c` | `0x11a00000` | `0x15b00000` |
| `libbackup.so` | `nflasha15_unpacked/lib/libbackup.so` | `ab3ad7b492a1654bfa3f1468106785f933539fffcbe709f808af8dc2c59bbc15` | `0x11c00000` | `0x12e00000` |
| `libSysDef.so` | `nflasha15_unpacked/lib/libSysDef.so` | `4b132f759fd427872de01f25fdc6d4d3d02b3dd294d143436627f32e7c93a6f7` | `0x11e00000` | `0x13e00000` |
| `libmprctrl.so` | `nflasha15_unpacked/lib/libmprctrl.so` | `c2a2512a8c4f59addb2fbd4c8f658fc74b62a3a7eed0e281ce09d03c20e1bdd9` | - | `0x10200000` |
| `libutil_date.so` | `nflasha15_unpacked/lib/libutil_date.so` | `2b8a0b4f24039940ffe55b58ca530b5d18cbdf054a99f1604e9405291bf61143` | - | `0x11400000` |
| `libcompassutil.so` | `nflasha15_unpacked/lib/libcompassutil.so` | `67f6dd3624b8146489d8e043045da8bf507f6275afab02b18a32833495267559` | - | `0x11600000` |
| `libInfraUsbCmn.so` | `nflasha15_unpacked/lib/libInfraUsbCmn.so` | `5338bafbb545ebc223fac15c9253a41ac9fe49c01fe32c73af40c3fb50eec0a6` | - | `0x11800000` |
| `libsencore.so` | `nflasha15_unpacked/lib/libsencore.so` | `768bf23f48371538a01a681db4e8b24b9910aa2612b9a54133d7cf30f4d0dcc5` | - | `0x11a00000` |
| `libBizFw.so` | `nflasha15_unpacked/lib/libBizFw.so` | `f2e786235890bd008ea8212741dbcb45bd95979a75b045d23177ecf568dea332` | - | `0x11c00000` |
| `libBizFw2.so` | `nflasha15_unpacked/lib/libBizFw2.so` | `de69eb5e61f92651d8750dadaa3296479f925f69ce8b43067708836ac43b7525` | - | `0x11e00000` |
| `libNetContUtil.so` | `nflasha15_unpacked/lib/libNetContUtil.so` | `d58322c2ce0364d4257c76c00543c2656d5dcf6734fb53fd6e768e18782b2f25` | - | `0x12000000` |
| `libUsbControl.so` | `nflasha15_unpacked/lib/libUsbControl.so` | `70cd5742fde9eea78c60905e4015531b4c3ab2668d2cb85c934531f451f1211f` | - | `0x12200000` |
| `libpwinfo.so` | `nflasha15_unpacked/lib/libpwinfo.so` | `c54bac6587a3b32e1fb3f6a34e3bf9fe56ea154a9b3d26753e5c3fec01cc1f0b` | - | `0x12400000` |
| `libNetRemote.so` | `nflasha15_unpacked/lib/libNetRemote.so` | `704efc885c90f1f3f1a3baf30fe1c0d26c1ae70b51a668335142ecb6a9d57789` | - | `0x12600000` |
| `libNetCommon.so` | `nflasha15_unpacked/lib/libNetCommon.so` | `2eeb3ada40190287c8d5dd75ccc7b64a1ee281e70ad5a4ffc8b34e6516b1607d` | - | `0x12800000` |
| `libGOConnectionManager.so` | `nflasha15_unpacked/lib/libGOConnectionManager.so` | `1b267eeb73134a16861d9a1685dec72fa7f38447d3e09f7e4f532e03b59fed2e` | - | `0x12a00000` |
| `libAK8975.so` | `nflasha15_unpacked/lib/libAK8975.so` | `286e684899ecb2806373129c1bf78a7b9f0cd5c8738f4f36e2c63a6fb3abc05c` | - | `0x14700000` |
| `libssl.so.1.0.0` | `nflasha15_unpacked/lib/libssl.so.1.0.0` | `524f9198e5641570494c1f5dba98e4360c3b8de3236200f60d10bdd17b583763` | - | `0x14900000` |
| `libcrypto.so.1.0.0` | `nflasha15_unpacked/lib/libcrypto.so.1.0.0` | `7dd0e53d1e3a7fc9c69228fea06219f9466d7624d48f5c6cc799cf308ab0891a` | - | `0x14b00000` |
| `libpro00.so` | `nflasha15_unpacked/lib/libpro00.so` | `d39d2979917b0e880600e8aafc62e59f39ee93b53bbc805596654e3bd9b7f7b0` | - | `0x14e00000` |
| `libtestcmd.so` | `nflasha15_unpacked/lib/libtestcmd.so` | `73a821223927d905208d64aacbacc1182822b70dc2e272f08e71ed4382d94359` | - | `0x15000000` |
| `libosal_uipc.so` | `nflasha15_unpacked/lib/libosal_uipc.so` | `b6ded35add9582413b401cf4db78ec2c9a201b632e78c2731d6bbb379249b3eb` | - | `0x15200000` |
| `libosal_utm.so` | `nflasha15_unpacked/lib/libosal_utm.so` | `dcdb2ac0cae38fe6a1960e3bc9d9aca9cfdf117068db06fecf76ffbaab1023e8` | - | `0x15400000` |
| `dataflowInfraFramework.so` | `nflasha15_unpacked/lib/dataflowInfraFramework.so` | `a8319725c8be5d41b2bbd359f1a9003878c005cc211b14aa8f958e9621d31d67` | - | `0x15600000` |
| `libmintx.so` | `nflasha15_unpacked/lib/libmintx.so` | `937d68d1e3ca79300d1b8892b0e04e36d1c6d6a52c68ef594f5a43a06dafe252` | - | `0x15800000` |
| `libssp.so.0` | `nflasha15_unpacked/lib/libssp.so.0.0.0` | `ab8da476bd2511f0b5173adbab0bb72d76e64728f6f2a1af0f8eda80319c6a8e` | - | `0x15d00000` |
| `libexpat.so.1` | `nflasha15_unpacked/lib/libexpat.so.1.5.2` | `93884b6171e954ff5491d60da57a0aa1efd8607dbcc967437257be0a1a6b1a81` | - | `0x15f00000` |

The digest of the `soname=sha256@base` lines (`LinkedImage.set_sha256`) is:

| Layout | libmpr set | libObj set |
| --- | --- | --- |
| symbolic | `cd3000234aeb8f8b2b6e782d3993cb91f3fbde75d897023cb47b26bceb8797d7` | `42fe497973c6a341beb777b21ea257133a9c50513d23969a95f841766596d360` |
| run (target at `0x02000000`) | `ac5c0ea1f1bb1764bb265ccda3a3e76f95a39f0d47a73f188d671c7383414a71` | `16c395a2049a9ffddfa2a45a0faf2cf9f105819f4b2b21887bd9c1528e7b0b37` |

## Method

### Loading and binding

- **Segments.** Every `PT_LOAD` segment is mapped at `base + p_vaddr`, with its file bytes followed by zero `.bss`. No initializer, constructor or `.init_array` entry is run.
- **Relocations.** The `DT_REL` and `DT_JMPREL` tables (`DT_PLTREL = DT_REL`) of every library are applied, with the addend in place:

  | Type | Value written |
  | --- | --- |
  | `R_ARM_RELATIVE` | `base + A` |
  | `R_ARM_ABS32` | `S + A` |
  | `R_ARM_GLOB_DAT` and `R_ARM_JUMP_SLOT` | `S`, bound eagerly (as with `LD_BIND_NOW`) |

- **Symbol lookup.** `S` is the first definition in the scope `[target] + BFS order`, the E2741 provider rule. A definition is GLOBAL or WEAK, not `SHN_UNDEF`, of type NOTYPE, OBJECT or FUNC. A TLS or IFUNC definition is treated as unbound.
- **Unbound symbols.** A symbol with no definition is *unbound*:
  - a weak data reference reads 0, as in glibc;
  - every other reference holds the unmapped address `0xE0000000 + 16*k`, where k = 0, 1, 2, ... numbers the unbound symbols in the order the relocation pass first meets them, so a call or load through it stops and is reported with the symbol name.
- **Unbound counts.** 311 symbols are unbound in the libmpr set and 303 in the libObj set, counting references from every library of the set. The libmpr.so imports with no provider are the 307 with a null provider in `import-providers.json`; E2741's breakdown (289 defined by no library of the search set, 18 defined only outside the closure) also adds up to 307, although its text says 304. The most frequent in this record is `osal_valloc_msg_wait`, which `libosal_uipc.so` defines outside libmpr.so's closure.
- **Not applied.** TLS relocations (types 17, 18 and 19) are not applied: 13 in libc, 4 in libpthread and 3 in libstdc++. A run that reads such a place stops with `unapplied-relocation`.
- **Provider cross-check.** For every import of the target, scan and verify require that the binding names exactly the provider of `import-providers.json`, or none. This holds for 586 of 586 libmpr.so imports and 1,919 of 1,919 libObj.so imports, and the closure order is equal too.
- **PLT entries.** A PLT entry is the A32 sequence `add ip, pc, #a; add ip, ip, #b; ldr pc, [ip, #c]!`. Its GOT slot `entry + 8 + a + b + c` is computed from the three words. Some entries are preceded by the Thumb stub `bx pc; nop`, which Thumb `B.W` tail calls use, and the stub is recorded too. Every one of the 3,801 and 15,389 entries found in the two sets loads an `R_ARM_JUMP_SLOT` place.

### Candidates

A candidate is an exported address whose items are all `LOCATED` in one shard, with a Thumb `st_value` and a symbol size. This is the E2743 export rule. E2749 items are read as `LOCATED` again, so scan and verify are repeatable. The row is bounded by the symbol size.

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| exported addresses with an item not `LOCATED` (left out) | 272 | 343 |
| exported addresses without a Thumb `st_value` or a size (left out) | 0 | 1 |
| **candidates** | **2,725** | **1,507** |

### SPEC_READY tier: the E7001 engine across the PLT

The derivation is `thumb_dag_contract._DagDeriver` with two additions:

- Code may lie in any executable segment of the linked set, not only the target's `.text`.
- On reaching a PLT entry in A32 state, the three original stub instructions are decoded and kept in the body. The engine then sets `r12` to the GOT slot address and records the slot word as a literal, whose value is the eagerly bound provider address. It continues at that address, in Thumb state when bit 0 is set and A32 otherwise. A Thumb `bx pc` stub continues at the A32 entry 4 bytes on.

Everything else is unchanged:

- direct `BL`/`BLX` calls with a call stack;
- returns to the recorded link register;
- E7001 budgets: 640 instructions, 1,920 steps, 32 paths, 400 events, 240 expression nodes, call depth 14, 32 callees.

The following reject the row: an `SVC`; a coprocessor or system instruction (this includes the TLS read `mrc p15, 0, rN, c13, c0, 3`); an indirect call or branch; a kernel user helper; an unbound import. The E2743 shared-object rules (no PC value, no relocated instruction, no relocated or writable literal) hold for every executed instruction and literal. The only exceptions are the PLT stub instructions and the GOT slots they load. The row must reach at least one PLT entry, otherwise it is `no-plt-call` (E2745's domain).

`thumb_leaf_replay.prove` then replays, under Unicorn and with no synthesized return:

- the entry;
- the stubs;
- every target and provider instruction.

The replay must witness every path and execute every decoded instruction, which is the E2743/E2745 coverage rule. The contract line must have at most 480 characters and no raw carry term. The own-row body may share no halfword with an E2743/E2745 body or with another graded row. The contract text names `r12` only as clobbered; its value after a PLT call is the GOT slot address, which depends on the base.

### DECOMPILED tier: complete decode and concrete linked runs

**Decode.** A recursive descent from the entry over the own row (Thumb, IT blocks decoded with their `IT`) records every reached instruction, conditional branch, in-row branch edge (site and target), direct call, PLT call with its bound provider, indirect call (`blx rN`, recorded and followed by fall-through), tail branch and return. The decode is complete only when all of the following hold:

- no reached byte is undecodable;
- no path leaves the row or goes through a register or table branch;
- no instruction overlaps another;
- every call or tail target is executable;
- no system instruction is reached (`svc`, `udf`, `bkpt`, `mrc`, `mcr`, `mrs`, `msr`);
- at most 480 instructions are reached.

These are the limits of the accepted av-cam decode, E7020 `decode_local_cfg_v2`.

**Runs.** One Unicorn ARM machine holds the run layout, with page permissions from the segment flags and VFP enabled. Each run starts at the entry in Thumb state with:

- `LR` = sentinel `0x7FFF0001`;
- `r4`-`r11` = markers `0xC0DE0004`..`0xC0DE000B`;
- `r12` = 0;
- `SP` = `0x7F03F000` on a zeroed 256 KiB stack;
- `NZCVQ/GE/IT` clear and VFP registers zeroed.

The image pages a run writes are restored from the relocated file bytes before the next run. The four labelled constructed profiles below are the only constructed state:

| Profile | Constructed state |
| --- | --- |
| `args-zero` | `r0`-`r3` and the first 16 stack words are 0 |
| `this-object-zero` | `r0` points `0x8000` into a zero-filled 64 KiB object; `r1`-`r3` and the stack words are 0 |
| `args-object-zero` | `r0`-`r3` and the 16 stack words point `0x8000` into eight distinct zero-filled 64 KiB objects |
| `args-object-self` | as `args-object-zero`, but every aligned word of each object holds its own address |

A run ends in one of these ways:

- **Clean return.** The sentinel is reached with `SP` and `r4`-`r11` restored.
- **Return with an ABI violation.**
- **Stop.** The instruction that would start the stop is recorded with its module and offset:
  - `svc`;
  - `tls` (`mrc`/`mcr` on `c13`);
  - `indirect-call` (`blx rN`; a target in `0xFFFF0F60..0xFFFF0FFF` is reported as `kuser-helper`);
  - `indirect-branch` (any other write of PC that is not a return, a PLT stub or `tbb`/`tbh`);
  - `unbound-import`;
  - `unapplied-relocation`.
- **Fault.** An unmapped or protected access.
- **Budget.** 200,000 instructions.

**Startup-state reads.** Every run also hooks the data reads of the target's own writable `PT_LOAD` segment (`.data`, `.bss` and the GOT, at `0x02000000 +` link address). A read counts as a *startup zero read* when none of its bytes was written earlier in the same run, it does not touch a relocation place (a GOT slot or any other relocated word, whose value is the linker's), and every byte read is 0. Each run records the number of distinct addresses so read and the first one in execution order (as a link-time address). Such a read takes its value from the startup state alone, because no constructor, `.init_array` entry or initializer ran (below). Whether a constructed library would hold another value there is not established by the run; a constructed library may leave some of these words zero too. Reads of non-zero file-initialized data that the run never wrote are counted separately in the scan file and do not set the flag. The memory hooks clear the stale `CPSR.IT` copy that Unicorn 2.1.4 materialises before a memory-hook callback, as the existing write hook and the E1966 replay do (E0657).

No callee return is ever synthesized; there is nothing to synthesize, because every instruction run is original code of the target or a provider.

**Grade.** A row is `DECOMPILED` when its decode is complete and at least two profiles return cleanly. A run that ends at a stop is recorded, but it does not count toward the two, as in E7020/E7023, where any service stub hit disqualified a run. In the clean runs the executed own-row instructions must all be decoded instructions.

**Startup-state flag.** A DECOMPILED row is flagged `startup_state` when every one of its clean runs has at least one startup zero read. The flag records the number of clean runs, and the count and first address of the startup zero reads of the first clean run in profile order. A flagged row is graded on the uninitialised-state path: every clean run reads at least one global whose zero comes only from the unconstructed startup state, and the path taken may be selected by it, as with the "not initialized: log and return" guards of the MprIfMcmd handlers (Results). This still meets the E7023 partial-branch rule: E7023 grades a row `DECOMPILED` when original-code linked runs return cleanly while one or more guarded local branches stay unexercised, with the visited and decoded counts recorded, and it keeps such rows below `SPEC_READY` until inputs that exercise every branch are established. The flag does not change any grade. A grade would change only for a row with no own instruction run in its clean runs, and there is none: every clean run starts at the row's entry, and every DECOMPILED row runs at least 4 of its own instructions in its clean runs.

No call is treated as an accepted logger stop. Logger calls are not classified here. A run that reaches a logger runs its original code and ends wherever that code ends.

The receipt (`receipt_sha256`) hashes the following:

- the entry;
- the canonical decode (every instruction address and size, conditional branch site, in-row branch edge, call, PLT call, indirect call site, tail branch and return; `decode_sha256`);
- the decode summary;
- each run: outcome, stop site, instruction counts, `r0`/`r1` at a clean return, the startup zero read count and first address, the startup data read count, and the SHA-256 of the executed `(address, state)` sequence;
- the profile list, budget and run-layout digest.

### Grade application

`elf_linked_specs apply` follows E2745's `apply_exports`:

- Each item of a graded row moves `LOCATED -> SPEC_READY` or `LOCATED -> DECOMPILED`, with evidence `["E2749"]`.
- The function row moves `located -> spec_ready` or `located -> decompiled`. This happens only where the shard's `located` count equals its number of addresses whose items are all `LOCATED`, and only when the index row at the address carries the first symbol name in the same shard. Every touched shard met this condition, so no function row was left.
- The operation is idempotent.

## Results

### Per library

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| candidates | 2,725 | 1,507 |
| **SPEC_READY** | **0** | **14** |
| **DECOMPILED** | **914** | **465** |
| kept LOCATED | 1,811 | 1,028 |
| kept LOCATED: decode complete, 0 of 4 clean runs | 1,547 | 860 |
| kept LOCATED: decode complete, 1 of 4 clean runs | 115 | 151 |
| kept LOCATED: decode has a register or table branch | 122 | 15 |
| kept LOCATED: decode longer than 480 instructions | 27 | 2 |
| body overlaps a recorded body | 0 | 0 |

The ledger also records why each DECOMPILED or kept row is not SPEC_READY (the first symbolic rejection):

| First symbolic rejection | libmpr.so | libObj.so |
| --- | ---: | ---: |
| `unbound-import` (all `osal_valloc_msg_wait` except 4) | 1,394 | 0 |
| `indirect-call` (virtual calls, function pointers, libc internals) | 546 | 685 |
| `system-or-coprocessor`: TLS `mrc` in libpthread or libc, `pld` in libc string functions, VFP in libObj | 340 | 182 |
| `step-budget` / `path-budget` / `event-budget` / `expression-too-large` / `call-depth` | 195 / 48 / 1 / 2 / 0 | 234 / 13 / 6 / 4 / 12 |
| `relocated-literal` / `load-base-dependent` | 93 / 0 | 3 / 56 |
| `svc` | 9 | 133 |
| stack rules (`stack-address-escapes`, `uninitialized-stack-read`, `variable-stack-address`) | 53 | 98 |
| `indirect-branch` / `unsupported-instruction` | 10 / 3 | 6 / 3 |
| `no-plt-call`: derived without crossing the PLT, not replayed here (E2745's domain) | 31 | 58 |
| proven | 0 | 14 |

| Run outcomes (4 profiles per complete decode) | libmpr.so (10,304 runs) | libObj.so (5,960 runs) |
| --- | ---: | ---: |
| clean `return` | 3,037 | 1,558 |
| `fault` (mostly NULL or constructed-pointer accesses) | 3,481 | 1,820 |
| `unbound-import` | 3,180 | 0 |
| `indirect-call` | 221 | 1,501 |
| `svc` / `tls` / `kuser-helper` | 36 / 123 / 13 | 550 / 296 / 125 |
| `indirect-branch` / `instruction-budget` | 199 / 14 | 53 / 57 |
| `unapplied-relocation` / `return-abi-violation` | 0 / 0 | 0 / 0 |

The run table counts the concrete runs of every candidate with a complete decode. For libObj.so this includes the 56 runs of the 14 SPEC_READY rows (41 clean returns and 15 faults), whose ledger records hold the symbolic proof and not the runs. The libObj.so ledger therefore lists 5,904 runs: 1,517 clean returns, 1,805 faults, and the other outcomes as in the table. The libmpr.so ledger lists all 10,304.

DECOMPILED rows in detail:

| | libmpr.so | libObj.so |
| --- | ---: | ---: |
| rows with 2 / 3 / 4 clean runs | 337 / 60 / 517 | 176 / 142 / 147 |
| own-row instructions executed in clean runs / decoded | 14,497 / 42,511 | 6,055 / 10,842 |
| rows with every decoded own-row instruction executed | 148 | 239 |
| rows whose own row calls the PLT: `blx` to an A32 entry / `b.w` tail through a Thumb `bx pc` stub / either | 145 / 0 / 145 | 144 / 33 / 161 |
| rows where a clean run executed code of another library | 20 | 73 |
| rows flagged `startup_state` (every clean run reads an unwritten zero word of the library's own writable segment) | 516 | 92 |
| rows where at least one clean run reads such a word | 521 | 100 |
| rows where every clean run reads unwritten non-zero data of that segment (not flagged) | 9 | 2 |

No DECOMPILED row reaches a Thumb `bx pc` stub with `bl`. The linked sets hold 610 (libmpr.so set) and 2,188 (libObj.so set) Thumb stubs in all.

**Startup-state flag.** 516 of 914 libmpr.so rows and 92 of 465 libObj.so rows are flagged, so they are graded on the uninitialised-state path (method above). By shard: M1A 49, M1B 418, M1C 25, M2E 7, M2F 8, M9R 9; O1B 24, O1C 2, O2A 14, O2B 1, O2C 2, O2D 2, O2F 2, O9R 45. In libmpr.so, 364 flagged rows first read one of the 12 bytes at `0xcef4a0`..`0xcef4ab` in `.bss` (which starts at `0xc2e1a4`): 320 read `MprIfMcmd::mp_mprIf` (`0xcef4a8`, 4 bytes) first and 44 read `MprIfMcmd::m_msg` + 8 (`0xcef4a4`; `m_msg` is 12 bytes at `0xcef49c`) first. The independent review counted by lowest address instead and found 342 rows whose lowest such address is `0xcef4a0`, inside `m_msg`. 362 of these 364 rows are `MprIfMcmd` methods (the command handlers) and 2 are the `MprIf` constructor and destructor. The handlers are graded on their "not initialized: log and return" path. For example, `MprIfMcmd::ExitMoviePbStillRec` at `0x896378` loads the address of `mp_mprIf` from its literal, then `ldr r0, [r3]` (`0x89637e`) reads 0 and `cbnz r0` (`0x896380`) falls through to `bl 0x876c50` and `b 0x896398` (`movs r0, #1; pop {r7, pc}`). The branch to `0x89638a` (`bl 0x89c000` and a second guarded call) never runs. All four runs return after 152 instructions with 3 startup zero reads, the first at `0xcef4a8`; 10 of the 15 decoded own instructions run. The other frequent first reads are `FlashLib::m_enableFlag` (`0xc8a2dc`, 40 rows), `MprIfMcmd::mb_isApiTraceEnable` (`0xcef2dd`, 34) and `MprIfMcmd::mb_isFileIfTraceEnable` (`0xcef344`, 24). In libObj.so the most frequent first read is `ux::core::ID::ZERO` (`0x13ef7c4`, 8 rows); the libObj.so `.bss` starts at `0x13ec854`.

Most DECOMPILED rows return on paths that make no call into another library: early returns on a NULL or zero field, or rows without a PLT call. For those rows the linked set changes nothing; the grade rests on the complete decode and the original-code runs.

The 14 SPEC_READY rows are all in libObj.so (O1B 5, O1C 6, O9R 3). Their PLT calls bind to libObj.so itself: these are default-visibility C++ methods called through the PLT, the first definition in the scope. Their totals are 19 paths, 299 body instructions and 16,749 memory accesses compared. Two exports of each kind are shown in the spot checks.

### Grading and dashboards

| Shard | Export items -> DECOMPILED / SPEC_READY | Function rows `located ->` decompiled / spec_ready |
| --- | --- | --- |
| M1A | 83 / 0 | 81 / 0 |
| M1B | 614 / 0 | 612 / 0 |
| M1C | 67 / 0 | 63 / 0 |
| M2A | 10 / 0 | 10 / 0 |
| M2C | 2 / 0 | 2 / 0 |
| M2E | 24 / 0 | 24 / 0 |
| M2F | 30 / 0 | 30 / 0 |
| M9R | 94 / 0 | 92 / 0 |
| O1A | 12 / 0 | 12 / 0 |
| O1B | 77 / 5 | 75 / 5 |
| O1C | 154 / 6 | 154 / 6 |
| O2A | 21 / 0 | 21 / 0 |
| O2B | 3 / 0 | 3 / 0 |
| O2C | 7 / 0 | 7 / 0 |
| O2D | 10 / 0 | 10 / 0 |
| O2E | 4 / 0 | 4 / 0 |
| O2F | 6 / 0 | 6 / 0 |
| O9R | 173 / 3 | 173 / 3 |

The export item counts are larger than the address counts where several symbols share one address (C1/C2 constructors and destructors). Totals:

- libmpr.so: 924 items on 914 addresses;
- libObj.so: 467 + 14 items on 465 + 14 addresses.

Dashboards (`libmpr_dashboard`, `libobj_dashboard`). Before is the committed `*_progress.json` of the base commit `c448938f`, which includes E2746-E2748; after is this record:

| Dashboard | libmpr.so before -> after | libObj.so before -> after |
| --- | --- | --- |
| ABI metric (no ABI item is changed here) | 73.33 % -> 73.33 % | 65.00 % -> 65.00 % |
| exports metric | 31.72 % -> 42.43 % | 38.80 % -> 48.18 % |
| functions metric | 4.86 % -> 5.71 % | 5.29 % -> 5.57 % |
| overall maturity | 24.71 % -> 27.11 % | 27.76 % -> 29.72 % |

Ledgers: `docs/libmpr-map/linked-functions.jsonl` (2,725 records, 1,864,181 bytes) and `docs/libobj-map/linked-functions.jsonl` (1,507 records, 897,335 bytes). They hold one record per candidate, in address order. They contain addresses, sizes, names, states, blockers, decode summaries, the exact addresses of each graded row's decode, body and decode digests, run outcomes, startup-state flags and receipt digests, and no firmware bytes.

- SPEC_READY records have the `dag-functions.jsonl` fields. Their callees are written as target addresses or `soname+offset`. `plt_calls` lists each PLT entry with its symbol and provider. `own_decode` adds the exact addresses of the own-row decode, with the fields listed next for DECOMPILED records.
- DECOMPILED records have the decode summary and runs, and the exact addresses of the own-row decode, as the E7023 ledger records `direct_callees` and `body_sha256`. All addresses are link-time addresses of the target, written as `0x%08x`:
  - `decode_sha256`: the SHA-256 of the canonical decode (the receipt field);
  - `body_sha256`: the SHA-256 of the decoded own-row instruction bytes, concatenated in address order;
  - `direct_callees`: the targets of every `BL`/`BLX #imm`, including A32 PLT entries and Thumb `bx pc` stubs;
  - `branches`: `[site, target]` of every direct branch, conditional or not, whose target is in the row (`b`, `b<cond>`, `cbz`, `cbnz`);
  - `tail_branches`: `[site, target]` of every direct branch that leaves the row;
  - `plt_calls`: `[site, A32 PLT entry, symbol, provider]` of every `BLX` to an A32 PLT entry;
  - `indirect_call_sites` and `return_sites`.

  So the decode can be checked against the pinned file without re-running the scan. Each run is `[profile, outcome, instructions, instructions in other libraries, own-row instructions, stop site, startup zero reads]`. A flagged row has `startup_state: {clean_runs, zero_reads, first_zero_read}`.
- Kept records have the two blockers and the run outcomes.

## Spot checks

Each row was read against Capstone disassembly of the pinned files (scratch script, not committed). Addresses are link-time addresses of the target, or `soname+offset`.

| # | Library, entry, state | Decoded code and observation |
| ---: | --- | --- |
| 1 | libObj `0x005ed4e2` `ux::wgtsys::Widget::getLocalPos() const`, SPEC_READY | `adds r0, #0x30` (`0x5ed4e4`), `pop.w {r7, lr}`, `b.w 0xff074`. `0xff074` is `bx pc; nop`, a Thumb stub of the A32 PLT entry `0xff078`, whose slot binds `ux::gfxeng::Element::getLocalPos() const` in libObj at `0x601710`: `adds r0, #0x1c`, `pop {r7, pc}` (`0x601716`). The contract is `in r0; ret r0=r0+0x4c (clobbers r12)`, with return site `0x00601716`. 0x30 + 0x1c = 0x4c. |
| 2 | libObj `0x003e0c72` `GEN_Calendar::getItemCount()`, SPEC_READY | `add.w r4, r0, #0x160`, then `blx 0x10182c` twice (`0x3e0c7c`, `0x3e0c84`). This is the PLT entry of `GEN_GridList::getScrollAreaStepNum()`, bound to `0x3e8442: ldr.w r0, [r0, #0x318]`. Then `muls r0, r5, r0` and `pop {r4, r5, r7, pc}`. The contract `ret r0=u32[r0+0x478]*u32[r0+0x478]` matches 0x160 + 0x318 = 0x478. |
| 3 | libObj `0x0063dd84` `ux::core::ID::genIDForSystem(unsigned int)`, SPEC_READY | `mov r4, r0`, `adds r0, r7, #4`, `blx 0x1029a0`. This is the PLT entry of `ux::core::ID::ID()` at `0x63dce6`: `movs r2, #0; str r2, [r0]` on the caller's stack. Then `mov r0, r4` and `pop {r4, r7, pc}`. The contract `ret r0=r0 (clobbers r2,r12,lr); stack 32` matches. |
| 4 | libObj `0x003ed080` `ViewBase::GetEventParamList() const`, SPEC_READY | `ldr r0, [r0, #0x14]`, then `cbz r0` (`0x3ed086`) to `pop {r7, pc}` at `0x3ed090`. Otherwise `b.w 0xfd554`, a Thumb stub of the PLT entry `0xfd558` of `Event::getParamList() const`, bound to libObj `0x35dbb4` (return at `0x35dbba`). There are 2 paths, and the contract is `if u32[r0+0x14] == 0 { ret r0=u32[r0+0x14] } else { ret r0=u32[u32[r0+0x14]+0xc] }`. |
| 5 | libmpr `0x001cf884` `CS_AviMprIf::MPR2AVIErr(MPR::ErrCd)`, DECOMPILED | A 63-entry loop (`0x1cf88a`..`0x1cf8a0`, `cmp r3, #0x3f`) over 8-byte pairs at the table address loaded from the literal at `0x1cf8a8` (`ldr r2, [pc, #0x1c]` at `0x1cf88a`, reloaded on every iteration; its word is `0x963d24`). A hit returns `ldr r0, [r2, #4]` at `0x1cf89a`; a miss returns `movw r0, #0x2116` at `0x1cf8a6`. `args-zero` returns after 11 instructions (key 0 in the first pair). The three pointer profiles return 0x2116 after 509 instructions. All 16 own instructions run. SPEC_READY is blocked by the 32-path budget. |
| 6 | libmpr `0x007af810` `MMgrAvcHdIfoAcsr::UpdateParams(MPR::TvSystem, char*)`, DECOMPILED | `strb r3, [r0, #0x18]!` at `0x7af818`, then `bl 0x33f554`. `0x33f554` tail-calls through the Thumb PLT stub `0x192274` into `strncat` in `libc.so.6+0x5e380`, with `r2 = 0xc`. Then `strb.w r5, [r4, #0x25]` with r5 = (TvSystem == 1). The runs: `args-zero` faults at `0x7af818` (write to 0x18); `this-object-zero` faults in `libc.so.6+0x5e392` reading 0x0 (NULL source); both object profiles return `r0 = this + 0x18` after 17 libc instructions. SPEC_READY is blocked by the step budget (string loop). |
| 7 | libmpr `0x0053decc` `FeaSalvage::SetSalvageCtrl(...)`, DECOMPILED | `bl 0x53de00`, then five stores of `r0`, `r1` (byte), `r2`, `r3` and the stack argument at `+0`, `+0x11`, `+0x14`, `+0x18` and `+0x2c` of the structure whose address is loaded from the literal at `0x53def4`. Then `pop.w {..., pc}` at `0x53deee`. All four profiles return after 228 instructions, 40 of them in another library. The row is flagged `startup_state`: each run has 4 startup zero reads, the first at `0xca3d54` in `.bss`. SPEC_READY is blocked by an indirect call in `libc.so.6+0x5698a`. |
| 8 | libObj `0x0011f928` `InfraMediaConfig_Exit`, DECOMPILED | `bl 0x11ff10`, then a global pointer is loaded with `ldr`/`add pc`/`ldr` (`0x11f930`..`0x11f934`). `cbz r0` at `0x11f936` skips the virtual call (`ldr r3, [r0]; ldr r3, [r3, #4]; blx r3`, `0x11f938`..`0x11f93c`), because the pointer is 0 in the load-time state. Then a second global is cleared (`0x11f93e`..`0x11f944`) and the function tail-branches to `0x11fe14`. The four runs return with 13 of 16 own instructions; the virtual-call block never runs. The row is flagged `startup_state`: each run has 5 startup zero reads, the first at `0x13ec860` in `.bss`. |
| 9 | libmpr `0x001a5a34` `avi_sdk_SetThumbPictFileAccessFlag(CS_AviAcsr*, bool)`, kept LOCATED | The decode is complete: 38 instructions, 9 direct calls (`0x2505be`, `0x1ca4ac`, `0x1a5046`, `0x1a4ffa`, `smf_AviApi_SetThumbPictFileAccessFlag`, ...) and 1 conditional branch. Three profiles stop at the TLS read `mrc p15, 0, r0, c13, c0, 3` in `libpthread.so.0+0x5f8c`. `args-zero` faults in `0x1a5032` reading 0x40. The symbolic tier stops at the same `mrc`. There is no clean run. |
| 10 | libmpr `0x00377294` `DubLog::DubListPostProcessEnd(MPR::ErrCd)`, kept LOCATED | `mov r1, r0; movw r0, #0x3014; pop.w {r7, lr}; b.w 0x377274`. `0x377274` packs the arguments and calls `0x6cec64`, which reaches the PLT entry `0x1928e8` of `osal_valloc_msg_wait`. That entry has no provider in libmpr.so's closure. All four runs stop at its `ldr pc, [ip, #0x34c]!` (`0x1928f0`) with `unbound-import`. |

## Reproduce

```
PY=python   # Python 3.14.5 with capstone 5.0.7, unicorn 2.1.4
DEV=<extracted updater>/firmware.tar_unpacked/0700_part_image/dev
OUT=<scratch dir outside the worktree>
$PY -m tools.research.libmpr_indexer build "$DEV/nflasha15_unpacked/lib/libmpr.so" --out "$OUT/idx-libmpr"
$PY -m tools.research.libobj_indexer build "$DEV/nflasha15_unpacked/lib/libObj.so" --out "$OUT/idx-libobj"
$PY -m tools.research.elf_linked_specs pins libmpr "$DEV"        # prints the linked set and its digest
for L in libmpr libobj; do
  $PY -m tools.research.elf_linked_specs scan $L "$DEV" --db "$OUT/idx-$L/${L}_map.sqlite" --out "$OUT/run1" --jobs 12
  $PY -m tools.research.elf_linked_specs scan $L "$DEV" --db "$OUT/idx-$L/${L}_map.sqlite" --out "$OUT/run2" --jobs 7
  shasum -a 256 "$OUT/run1/${L}_linked_scan.json" "$OUT/run2/${L}_linked_scan.json"
  $PY -m tools.research.elf_linked_specs ledger $L "$OUT/run1/${L}_linked_scan.json"
  $PY -m tools.research.elf_linked_specs apply $L --db "$OUT/idx-$L/${L}_map.sqlite"
  $PY -m tools.research.elf_linked_specs verify $L "$DEV" --db "$OUT/idx-$L/${L}_map.sqlite" --jobs 12
done
$PY -m tools.research.libmpr_dashboard --out docs/libmpr-map
$PY -m tools.research.libobj_dashboard --out docs/libobj-map
```

Expected output:

| Command | libmpr.so | libObj.so |
| --- | --- | --- |
| `scan` | `2725 candidates: {'DECOMPILED': 914, 'LOCATED': 1811}` | `1507 candidates: {'DECOMPILED': 465, 'LOCATED': 1028, 'SPEC_READY': 14}` |
| `verify` | `verified 2725 linked ledger rows: {'DECOMPILED': 914, 'LOCATED': 1811}` | `verified 1507 linked ledger rows: {'DECOMPILED': 465, 'LOCATED': 1028, 'SPEC_READY': 14}` |

The scan is independent of the order of rows and of `--jobs`: runs with 12 and 7 workers gave equal files.

`verify` does the following:

- recomputes the closure from the pinned files and the provider cross-check;
- requires that the ledger holds exactly the current candidates;
- re-runs both tiers for every candidate and requires every record to equal the tracked one field for field;
- checks every graded item in the shards (state, evidence `["E2749"]`, shard).

A second `apply` prints nothing. The E2743 and E2745 verifies still pass on the graded maps:

- `verified 256 ledger rows`, `verified 777 internal leaf rows` and `verified 105 call-DAG rows` (libmpr);
- `verified 327 ledger rows`, `verified 1939 internal leaf rows` and `verified 538 call-DAG rows` (libObj).

Receipts. Two complete scans per library (`run1` with 12 workers, `run2` with 7) gave byte-identical files:

| | libmpr.so | libObj.so |
| --- | --- | --- |
| scan file SHA-256 (run1 = run2) | `c1359ad2e1927006a67fec38efeec478742fd8974b430ff16bcc1e4031a47ee9` | `788ccfa0b5773e11bb76f8d3bfc5965973f0398dba46ebcce1f367d519cdfca8` |
| `linked-functions.jsonl` SHA-256 | `00094ba62ccab56a604964097af620bbef16b580070027b798a65b5bc1314663` | `729bd8ece0061bc4dcb2532cf306b5fec32e8ab3f374799598ea399ffcd126bf` |
| SHA-256 of the `va receipt_sha256` lines of the graded rows (`"%s %s\n" % (va, receipt_sha256)`, address order) | `a3f991da3311d58a660eb17e9e178df4ea0dd83ee7bca818183a0c1d6e7af9e9` (914 rows) | `f85be099b0d966262bb486f336b4f02da25a23c614ca1a238c04c6101348ef27` (479 rows) |

## Not established

- **Process scope.** The lookup scope is the target's own closure, `[target] + BFS order`, as in E2741. The process that loads each library, its executable and its global scope are not known. A definition in the executable or in an earlier global-scope library would interpose. This applies to imports, and also to libObj.so's own default-visibility methods called through the PLT, which is all 14 SPEC_READY rows. Symbol versions are not applied. Lazy binding would resolve each slot through `_dl_runtime_resolve` to the same definition. This assumes nothing writes the GOT after relocation.
- **Load-time state.** The runs start from the relocated file bytes and zero `.bss`. No constructor, `.init_array` entry, `DT_INIT` or library initializer ran, and no thread, TLS block or heap is set up. 516 of 914 libmpr.so and 92 of 465 libObj.so DECOMPILED rows are flagged `startup_state`: every clean run reads a zero word of the library's own writable segment that the run never wrote, for example a NULL global singleton as in spot check 8 or `MprIfMcmd::mp_mprIf` in the MprIfMcmd handlers. These rows are graded on the uninitialised-state path, which meets the E7023 partial-branch rule; the paths a constructed library would take are decoded but not replayed. The flag covers zero reads only: 9 libmpr.so and 2 libObj.so rows read unwritten non-zero file-initialized data in every clean run without being flagged, and whether a constructor would change such data is not established. The constructed profiles select paths only and are labelled. The `r0`/`r1` values in the receipts are values of the run layout.
- **DECOMPILED is partial by definition.** On average, only 34 % (libmpr.so) and 56 % (libObj.so) of the decoded own-row instructions of a DECOMPILED row run in its clean runs. Paths behind faults, stops or unselected branches are decoded but not replayed. SPEC_READY needs every path, and the first symbolic rejection is recorded per row as what blocks it. The main blockers:
  - `osal_valloc_msg_wait`, which has no provider in libmpr.so's closure (E2741: `libosal_uipc.so` defines it outside the closure);
  - virtual and function-pointer calls;
  - TLS reads in libpthread and libc (mutex code);
  - `SVC`;
  - the E7001 step budget on loops.
- **What would raise more rows.** Establishing the hosting process's global scope would bind `osal_valloc_msg_wait` and the other imports that E2741 found defined only outside the closure (18 in total; `libosal_uipc.so` defines `osal_valloc_msg_wait`). Part of this is already in hand. libObj.so's own linked set contains `libmpr.so` (base `0x10600000`) and `libosal_uipc.so` (base `0x15200000`), and in that set libmpr.so's `R_ARM_JUMP_SLOT` for `osal_valloc_msg_wait` (place `0x11208c3c`) binds to `libosal_uipc.so` (`0x15203fed`); it is not unbound there. `osal_valloc_msg_wait` is the first symbolic blocker of 1,390 libmpr.so rows. That set is not the host process's scope, though. It is the closure scope `[libObj.so] + BFS order` of this record, and the process that loads libObj.so, with its global scope, is not established. E0002 shows `im.elf` selecting `/usr/lib/libObj.so` and calling `dlopen` on it when a table entry is selected; the global scope of that process (its executable and the libraries loaded before libObj.so) is not graded here. Other routes are a TLS model of the thread pointer as a labelled contract, and indirect-call targets taken from relocated vtables. None of these is assumed here.
- **Logger calls.** No call is classified as a logger and none is an accepted stop. A row whose every path reaches a logger that ends in an unbound import, an `SVC` or a TLS read stays LOCATED (spot check 10).
- **`no-plt-call` rows.** 31 libmpr.so and 58 libObj.so candidates have a complete symbolic derivation that never crosses the PLT. They were not replayed here, and their grade is DECOMPILED or LOCATED from the concrete tier only. Their SPEC_READY question belongs to the E2745 method.
- **Instruction support.** Unicorn 2.1.4 ran the ARM and Thumb code of the providers. The symbolic tier rejects instructions it does not model, such as `pld` and VFP. No decoder disagreement was seen, but the concrete runs trust Unicorn's semantics for A32 provider code.
- **Camera build.** The live camera's libmpr.so differs from the updater build (E0795). Nothing here was compared on the camera.
