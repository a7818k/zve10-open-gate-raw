# E8518 — libObj.so: the provider of every `.rel.plt` slot, closing O1A `plt-rel-plt-abi`

2026-12-01. Offline static analysis and bounded Unicorn replay of one ELF file plus the
updater 2.00 dynamic loader. No camera, USB, emulator or network access.

E2746 enumerated libObj.so's PLT/GOT tables, decoded every stub, replayed every entry through
`PLT0` to `_dl_fixup` and graded the ABI item `O1A plt-rel-plt-abi` `DECOMPILED`, keeping it
below `SPEC_READY` for one stated reason: the item also covers the external symbol imports, and
the *defining library* of seven slot symbols was not established. This record closes exactly that
gap and nothing else. It does not re-derive E2746's stub or slot arithmetic, it cites it.

| Map | Item | Before | After |
| --- | --- | --- | --- |
| libObj (O1A) | `plt-rel-plt-abi` | DECOMPILED | **SPEC_READY** |

## Inputs

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libObj.so` (ELF32 LE ARM, `ET_DYN`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| `nflasha7_unpacked/lib/ld-2.11.2.so` (updater 2.00 loader, pinned by the tool) | 101,720 | `7c215cee6c4175079d69cb1433c6be90189e793f6e44f068ed6ac97621dd7a2c` |
| `docs/libobj-map/import-providers.json` (E2741) | | `f72d5ca3f4304538b13528822aaceed1518613c62ffdda47f5dceede990418f0` |
| `docs/libobj-map/abi-tables.json` (E2746) | | `29e7871f7b1437f988dc424f9d5b45b35d02eda8f32b14652ab49a9efaaeb6b8` |

Output ledger: `docs/libobj-map/plt-slot-providers.jsonl`, 2,547 rows, 542,359 B,
SHA-256 `a09ad1fd027fbffc344227b9f9b416d650828ff5da926b32f9e1ebd429cd9cc0`.

Tools: Python 3.14, pyelftools, Capstone, Unicorn 2.1.4. New tool
`tools/research/elf_plt_providers.py` with `build`, `verify` and `replay`; `verify` rebuilds the
ledger from the image and requires byte equality with the committed file, so the ledger is
reproducible from the tool and the firmware alone. No firmware bytes are written: the ledger holds
addresses, names, counts and decoded `.dynsym` fields.

## Method

### 1. Provider re-derivation (E2741's method, unchanged)

The search set is E2741's: the top-level non-symlink files of `nflasha15_unpacked/lib` and
`nflasha7_unpacked/lib`, indexed by `DT_SONAME` then file name. For each of the 1,919 undefined
GLOBAL/WEAK `.dynsym` imports the tool runs the same breadth-first walk over `DT_NEEDED`, taking
the first object that exports a defined symbol of that name with E2741's filters (bind GLOBAL or
WEAK, type NOTYPE/OBJECT/FUNC/TLS/IFUNC, not `SHN_UNDEF`). **1,911 of the 1,919 keys compare
equal to `import-providers.json`, 0 mismatches, key sets equal.** (The earlier note "1,912" was
one too high; the measured non-null count is 1,911.)

The 8 keys E2741 left null: `_Jv_RegisterClasses`, `_ZN14InfraRemoteUsbC1Ev`,
`_ZN14InfraRemoteUsbD1Ev`, `_ZN18InfraCameraProfile15ReleaseInstanceEv`, `arch_phys_to_cache`,
`kikilog_clear_notify_cb`, `kikilog_set_notify_cb`, `__gmon_start__`. `_Jv_RegisterClasses` has no
`JUMP_SLOT` (it is `.rel.dyn`-only), so seven slot symbols remain, as E2746 recorded.

### 2. Per-slot ledger

One JSON line per `.rel.plt` entry, in index order: `i`, `reloc`, `r_offset`, `sym`, `defined`
(the symbol is defined in libObj.so itself), `.dynsym` `bind`/`type`, `.gnu.version` `ver`,
`prov`, `prov_def` (the provider really defines it), `closure` (the provider is in libObj.so's
`DT_NEEDED` closure), and for the seven `site` — or `null` — the definition in every ELF with a
`.dynsym` under the updater `dev` tree: file, `DT_SONAME`, symbol index, `st_value`, `st_size`,
`st_info` bind/type, visibility, `st_shndx`, version.

Every slot row equals its `abi-tables.json` row (symbol, slot, defined, relocation, provider), and
the provider histogram (30 labels) is identical, so the two ledgers cannot drift apart silently.

### 3. `_dl_fixup` replay

`replay` executes the loader's original `_dl_fixup` (`ld-2.11.2.so` `0xa6f4`, Thumb) for every
slot over the library's real `.dynsym`/`.dynstr`/`.rel.plt`/`.gnu.version`. The lookup itself is
not executed: at `_dl_lookup_symbol_x` (`0x7534`) the replay supplies the result recorded by the
static derivation and records the request, so the replay proves the fixup decision and the slot
write, not the scope search. One instruction, the `mrc p15, #0, lr, c13, c0, 3` at `0xa758`
(`RTLD_SINGLE_THREAD_P`) that Unicorn cannot execute, runs with a constructed thread pointer
`0x50000000`; every other byte is the original.

**Result: 2,547 / 2,547 slots match**, kinds `self` 708, `closure` 1832, `global` 5,
`weak-null` 1, `strong-null` 1; no failures, no wrong version. Receipt
`e4b22ff34fb8531382faa2ea4f916360735507b134287bfeeb3d52bd258a1e0e`. Fingerprint (first words of
`_dl_fixup`): `push.w {r4-r8, sb, sl, lr}`, `mov r4, r0`, `ldr r5, [r0, #0x7c]`,
`sub sp, #0x18`, `ldr r3, [r0, #0x38]`, `ldr r0, [r0, #0x34]`, `ldr r5, [r5, #4]`.

## The seven slot symbols

| `i` | GOT slot (`r_offset`) | Symbol | Provider | Definition (`site`) |
| ---: | --- | --- | --- | --- |
| 1130 | `0x0136b4d4` | `InfraRemoteUsb::InfraRemoteUsb()` | `libInfraRemote.so` | sym 237, `0x9ca9`, 460 B |
| 2102 | `0x0136c404` | `InfraRemoteUsb::~InfraRemoteUsb()` | `libInfraRemote.so` | sym 438, `0x9f19`, 288 B |
| 1588 | `0x0136bbfc` | `InfraCameraProfile::ReleaseInstance()` | `libInfraCameraProfile.so` | sym 99, `0x672d`, 128 B |
| 1646 | `0x0136bce4` | `arch_phys_to_cache` | none in the tree | — |
| 1418 | `0x0136b954` | `kikilog_clear_notify_cb` | `libInfraKikiLogGenerator.so` | sym 28, `0x0be5`, 36 B |
| 1017 | `0x0136b310` | `kikilog_set_notify_cb` | `libInfraKikiLogGenerator.so` | sym 45, `0x0bb5`, 48 B |
| 1656 | `0x0136bd0c` | `__gmon_start__` | none in the tree (weak) | — |

All five definitions are GLOBAL, type FUNC, `STV_DEFAULT`, unversioned (`.gnu.version` index 1,
i.e. base definition), `st_shndx` 10 (a loaded section). **None of the three provider libraries is
among libObj.so's 20 direct `DT_NEEDED` entries** (the library's breadth-first `DT_NEEDED` closure
computed by the tool is 41 names; the 20 direct entries are `libInfraFsys`, `libmprctrl`, `libMWF`,
`libmpr`, `libutil_date`, `libcompassutil`, `libInfraUsbCmn`, `libsencore`, `libBizFw`,
`libBizFw2`, `libNetContUtil`, `libUsbControl`, `libpwinfo`, `libNetRemote`, `libNetCommon`,
`libGOConnectionManager`, `libInfraMediaCommon`, `libbackup`, `libgcc_s.so.1`, `libc.so.6`), so
these five strong slots are resolved only if the process's global scope contains the provider.
Under the loader's own search rule they are ordinary strong undefined references: the first
object in scope that defines the name binds, and if none does `_dl_fixup` writes 0 into the slot.

`arch_phys_to_cache` is defined by no ELF with a `.dynsym` anywhere under
`0700_part_image/dev` (465 ELF32 little-endian objects, including the `.ko` files, which only
import it). It is a kernel-side symbol (`vmlinux.bin` `0x6011f07c`); the entry is a strong undefined reference, so the slot
holds 0 until bound and a call through it would branch to 0. Its one call site in libObj.so is
`0x0030ce86`, a `b.w 0x00101c7c` tail call from the 10-byte thunk `0x0030ce7c`
(`push {r7,lr}; add r7,sp,#0; ldr r0,[r0,#0x18]; pop.w {r7,lr}`). The thunk restores `r7`/`lr`
before the branch, so the callee returns to the thunk's caller; a scan of the image's decoded
branches finds `0x0030ce86` as the only branch to the slot stub `0x00101c7c` (the other hit,
`0x0010175a`, is inside a `.plt` ARM body).

`__gmon_start__` is weak and defined nowhere. It has both a `JUMP_SLOT` (`0x0136bd0c`) and a
`R_ARM_GLOB_DAT` at `0x013713a4`. The only reader of the `GLOB_DAT` word found by a branch and
data-reference scan is libObj.so's `.init` callee `0x00104910` (`.init` `0x000fcb30` `bl
0x00104910`; `0x0010491a` is the only branch to the stub `0x00101d00`): `ldr r3,[pc,#0xc]; ldr r2,[pc,#0x10]; add r3,pc; ldr r3,[r3,r2];
cbz r3,#0x10491e; b.w 0x101d00; bx lr`. The weak definition is absent, so the loader writes 0
there, the `cbz` always skips, and the Thumb stub at `0x00101d00` (`bx pc; nop`, ARM entry
`0x00101d04`) is never entered. This is the standard "no gmon profiling" shape, not a live call.

## Cross-checks

`elf_plt_providers build` (and `verify`, which also rebuilds the whole ledger) runs 14 checks;
all pass:

| Check | Result |
| --- | --- |
| `imports.count` | 1,919 import-providers keys = 1,919 re-derived undefined GLOBAL/WEAK names |
| `imports.providers-exact` | 1,911 non-null providers reproduce E2741, 0 mismatches, 0 key-set differences |
| `imports.null-set` | the 8 null keys are exactly the set above |
| `slots.count` | 2,547 `.rel.plt` entries = 20,376 B / 8 = `abi-tables` `plt.count` |
| `slots.type` | all 2,547 are `R_ARM_JUMP_SLOT` |
| `slots.offset` | every `r_offset` = `DT_PLTGOT 0x0136a320` + 12 + 4n |
| `slots.table-rows` | 2,547 / 2,547 rows equal `abi-tables.json` on symbol, slot, defined and relocation; the five out-of-closure rows differ only in `provider`, where `abi-tables.json` (E2746) has null and this ledger names the library |
| `imports.with-slot` | 1,839 imports have a `JUMP_SLOT` |
| `imports.with-slot-and-rel-dyn` | 141 imports have both a `JUMP_SLOT` and a `.rel.dyn` relocation |
| `slots.on-defined` | 708 slots name a symbol defined in libObj.so |
| `slots.provider-counts` | provider histogram equals `abi-tables.json` (30 labels) |
| `outside-closure.definitions` | the five strong out-of-closure slots resolve as the table above |
| `unresolved.absent` | no ELF under `dev` defines `arch_phys_to_cache` or `__gmon_start__` |
| `sites.version-fields` | the five definitions are GLOBAL FUNC, `STV_DEFAULT`, unversioned, in a loaded section |

The E2746 structural facts the ledger depends on (2,547 12-byte entries, 404 Thumb stubs, `PLT0`,
`GOT[0..2]`, the loader's lazy pass and trampoline) are not re-derived here and are cited from
E2746; the slot arithmetic above is a second, independent measurement of the same relation.

## ABI statement (the reason for `SPEC_READY`)

The item's remaining unknown was attribution, and it is now closed for every slot: 708 slots are
bound to libObj.so's own definitions, 1,832 to a provider inside libObj.so's `DT_NEEDED` closure,
5 to a definition that exists in the shipped updater tree but outside that closure, one weak slot
whose symbol is defined nowhere and is guarded to be never called, and one strong slot whose
symbol is defined by no userspace object in the tree. With the stub layout, the slot relation and
the fixup rule taken from E2746, the ABI of `.rel.plt`/`.plt` in this image is fully specified.

Scope boundary, stated so it is not over-read: which of the five out-of-closure providers the
camera process actually has in its global scope cannot be established from libObj.so alone. That
is a property of the consumer executable's `DT_NEEDED` closure, not of this library's ABI; the
library itself neither needs nor names those three libraries.

## Files

- `docs/libobj-map/plt-slot-providers.jsonl` — new, 2,547 rows (the ledger above).
- `docs/libobj-map/shards/O1A_elf_abi_defroot.json` — `plt-rel-plt-abi` `DECOMPILED -> SPEC_READY`,
  evidence `["E2746", "E8518:O1A:plt-providers"]`; no measured field and no other item changes.
- `tools/research/elf_plt_providers.py` — new tool (`build`, `verify`, `replay`).
- No function count changes: this record grades an ABI item, not functions.
