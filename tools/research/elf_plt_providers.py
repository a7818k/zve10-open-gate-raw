#!/usr/bin/env python3
"""Per-slot provider ledger of libObj.so's ``.rel.plt`` and a ``_dl_fixup`` replay.

Item O1A ``plt-rel-plt-abi`` (libObj.so, updater 2.00, load base 0). E2746
enumerated the PLT/GOT tables, decoded the lazy-binding stubs and replayed every
entry through PLT0 and the original trampoline to ``_dl_fixup`` entry. This tool
closes the remaining gap: the provider of every slot, including the seven slot
symbols that E2741 left without a provider in libObj's ``DT_NEEDED`` closure.

1. **Re-derivation.** E2741's method is re-run from scratch over the same search
   set (the top-level files of ``nflasha15_unpacked/lib`` and
   ``nflasha7_unpacked/lib``, indexed by ``DT_SONAME`` then file name): BFS over
   ``DT_NEEDED``, first object that defines the name. Every provider of the
   1,919 undefined GLOBAL/WEAK imports is compared with
   ``docs/libobj-map/import-providers.json``.
2. **Slot ledger.** One compact JSON line per ``.rel.plt`` entry: index,
   ``r_offset``, ``DT_PLTGOT + 12 + 4n`` slot, symbol, ``.dynsym`` bind/type,
   ``.gnu.version`` index, provider, whether the provider defines the symbol,
   whether the provider is inside libObj's ``DT_NEEDED`` closure. For the seven
   slots without a closure provider, the definition site in every ELF with a
   ``.dynsym`` under the updater ``dev`` tree (file, symbol index, ``st_value``,
   ``st_size``, ``st_info``, ``st_other``/visibility, ``st_shndx``, version), or
   ``null`` when no ELF defines it.
3. **Cross-checks.** 1,919 imports, 2,547 JUMP_SLOT slots, 1,839 imports with a
   slot, 141 with both JUMP_SLOT and ``.rel.dyn``, 708 slots on defined
   symbols, the slot arithmetic, and equality of every slot row with
   ``docs/libobj-map/abi-tables.json``.
4. **Replay.** ``replay`` runs the updater 2.00 loader's original ``_dl_fixup``
   (``ld-2.11.2.so``, hash-pinned) for every slot over the library's real
   ``.dynsym``/``.dynstr``/``.rel.plt``/``.gnu.version``. The lookup itself is
   not executed: at ``_dl_lookup_symbol_x`` entry the replay supplies the
   result recorded by the static derivation (provider link_map and symbol) and
   records the request. One ``mrc p15, #0, lr, c13, c0, 3`` (read the thread
   pointer, used by ``RTLD_SINGLE_THREAD_P``) is skipped with a constructed
   thread-pointer value because Unicorn does not implement that coprocessor
   read; everything else is original bytes.

No firmware bytes are written: the ledger holds addresses, names, counts and
decoded symbol fields only.

Commands::

    elf_plt_providers build  [--image P --tree DEV --providers JSON --tables JSON --out JSONL]
    elf_plt_providers verify [--image P --tree DEV --providers JSON --tables JSON --ledger JSONL]
    elf_plt_providers replay [--image P --ld P --tree DEV --providers JSON]
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[2]
DEV = ROOT / "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev"
IMAGE = DEV / "nflasha15_unpacked/lib/libObj.so"
LD = DEV / "nflasha7_unpacked/lib/ld-2.11.2.so"  # noqa: E501 - resolved from --tree unless overridden
PROVIDERS = ROOT / "docs/libobj-map/import-providers.json"
TABLES = ROOT / "docs/libobj-map/abi-tables.json"
LEDGER = ROOT / "docs/libobj-map/plt-slot-providers.jsonl"
SCHEMA = "elf-plt-slot-providers-v1"

IMAGE_SHA256 = "60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1"
LD_SHA256 = "7c215cee6c4175079d69cb1433c6be90189e793f6e44f068ed6ac97621dd7a2c"
DT_NEEDED, DT_SONAME = 1, 14
R_ARM_JUMP_SLOT = 22
STB = {"STB_LOCAL": 0, "STB_GLOBAL": 1, "STB_WEAK": 2}
STT = {"STT_NOTYPE": 0, "STT_OBJECT": 1, "STT_FUNC": 2, "STT_SECTION": 3, "STT_FILE": 4,
       "STT_COMMON": 5, "STT_TLS": 6, "STT_GNU_IFUNC": 10, "STT_LOOS": 10}
BIND_NAME = {1: "GLOBAL", 2: "WEAK", 0: "LOCAL"}
TYPE_NAME = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 6: "TLS", 10: "IFUNC"}

# The seven slot symbols E2741 leaves without a closure provider.
UNRESOLVED = ("_ZN14InfraRemoteUsbC1Ev", "_ZN14InfraRemoteUsbD1Ev",
              "_ZN18InfraCameraProfile15ReleaseInstanceEv", "arch_phys_to_cache",
              "kikilog_clear_notify_cb", "kikilog_set_notify_cb", "__gmon_start__")


class NotElf(ValueError):
    pass


def sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def hexva(value: int) -> str:
    return f"0x{value:08x}"


class Elf:
    """The fields of one ELF32 little-endian object that this tool needs."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.raw = self.path.read_bytes()
        if self.raw[:6] != b"\x7fELF\x01\x01":
            raise NotElf(str(path))
        self.e = ELFFile(io.BytesIO(self.raw))
        self.sections = {s.name: s for s in self.e.iter_sections() if s.name}
        self.dynsym: list[dict] = []
        if ".dynsym" in self.sections:
            for index, sym in enumerate(self.sections[".dynsym"].iter_symbols()):
                name = sym.name
                if not name:
                    continue
                self.dynsym.append({
                    "index": index, "name": name, "value": sym["st_value"],
                    "size": sym["st_size"], "bind": STB.get(sym["st_info"]["bind"], -1),
                    "type": STT.get(sym["st_info"]["type"], -1),
                    "visibility": sym["st_other"]["visibility"].replace("STV_", ""),
                    "other": sym["st_other"]["local"], "shndx": sym["st_shndx"],
                })
        self.symtab: list[dict] = []
        if ".symtab" in self.sections:
            for index, sym in enumerate(self.sections[".symtab"].iter_symbols()):
                if sym.name:
                    self.symtab.append({"index": index, "name": sym.name,
                                        "value": sym["st_value"], "size": sym["st_size"],
                                        "bind": STB.get(sym["st_info"]["bind"], -1),
                                        "type": STT.get(sym["st_info"]["type"], -1),
                                        "shndx": sym["st_shndx"]})
        self.needed: list[str] = []
        self.soname: str | None = None
        self.tags: dict[str, int] = {}
        if ".dynamic" in self.sections:
            for tag in self.sections[".dynamic"].iter_tags():
                name = tag.entry.d_tag
                if name == "DT_NEEDED":
                    self.needed.append(tag.needed)
                elif name == "DT_SONAME":
                    self.soname = tag.soname
                elif name != "DT_NULL":
                    self.tags[name] = tag.entry.d_val
        self.versym: list[int] = []
        if ".gnu.version" in self.sections:
            data = self.sections[".gnu.version"].data()
            self.versym = [struct.unpack_from("<H", data, 2 * i)[0] for i in range(len(data) // 2)]
        self.version_names = self._version_names()
        self.rel_plt = self._relocs(".rel.plt")
        self.rel_dyn = self._relocs(".rel.dyn")

    def _version_names(self) -> dict[int, str]:
        names: dict[int, str] = {}
        if ".gnu.version_r" in self.sections:
            for ver, aux in self.sections[".gnu.version_r"].iter_versions():
                for a in aux:
                    names[a.entry.vna_other] = f"{ver.name}:{a.name}"
        if ".gnu.version_d" in self.sections:
            for ver, aux in self.sections[".gnu.version_d"].iter_versions():
                index = getattr(ver.entry, "vd_ndx", None)
                for a in aux:
                    if index is not None:
                        names[index] = f"{ver.name}:{a.name}"
        return names

    def _relocs(self, name: str) -> list[tuple[int, int, int]]:
        if name not in self.sections:
            return []
        return [(r["r_offset"], r["r_info_sym"], r["r_info_type"])
                for r in self.sections[name].iter_relocations()]

    def defined(self, bind=(1, 2), types=(0, 1, 2, 6, 10)) -> dict[str, dict]:
        """First defined dynamic symbol of every name, E2741's filters."""
        out: dict[str, dict] = {}
        for sym in self.dynsym:
            if sym["shndx"] == "SHN_UNDEF":
                continue
            if sym["bind"] in bind and sym["type"] in types and sym["name"] not in out:
                out[sym["name"]] = sym
        return out

    def file_offset(self, vaddr: int) -> int:
        for seg in self.e.iter_segments():
            if seg["p_type"] == "PT_LOAD" and seg["p_vaddr"] <= vaddr < seg["p_vaddr"] + seg["p_filesz"]:
                return seg["p_offset"] + vaddr - seg["p_vaddr"]
        raise KeyError(hex(vaddr))

    def version_of(self, index: int) -> tuple[int, str | None]:
        if index >= len(self.versym):
            return 0, None
        value = self.versym[index]
        return value, self.version_names.get(value)


def library_index(tree: Path) -> tuple[dict[str, Elf], list[str]]:
    """E2741's search set: top-level ELF files of the two lib directories."""
    index: dict[str, Elf] = {}
    files: list[str] = []
    for sub in ("nflasha15_unpacked/lib", "nflasha7_unpacked/lib"):
        directory = tree / sub
        for name in sorted(os.listdir(directory)):
            path = directory / name
            if not path.is_file() or path.is_symlink():
                continue
            try:
                elf = Elf(path)
            except (NotElf, OSError):
                continue
            if not elf.dynsym:
                continue
            files.append(str(path.relative_to(tree)))
            for key in (elf.soname, name):
                if key and key not in index:
                    index[key] = elf
    return index, files


def closure(index: dict[str, Elf], library: Elf) -> list[str]:
    """E2741's BFS order, the library itself excluded."""
    order: list[str] = []
    seen = {library.soname or library.path.name}
    queue = list(library.needed)
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        seen.add(name)
        order.append(name)
        if name in index:
            queue += [n for n in index[name].needed if n not in seen]
    return order


def attribute(index: dict[str, Elf], library: Elf) -> dict[str, str | None]:
    """Re-derivation of E2741: first object of the closure that defines the name."""
    order = closure(index, library)
    defined = {name: index[name].defined() for name in order if name in index}
    result: dict[str, str | None] = {}
    order_set = set(order)
    for sym in library.dynsym:
        if sym["shndx"] != "SHN_UNDEF" or sym["bind"] not in (1, 2):
            continue
        result[sym["name"]] = next((name for name in order
                                    if name in order_set and sym["name"] in defined.get(name, {})), None)
    return result


def dev_definitions(tree: Path, names: set[str]) -> tuple[dict[str, list[dict]], int]:
    """Defined ``.dynsym`` symbols with one of ``names`` in every ELF under ``tree``."""
    found: dict[str, list[dict]] = {n: [] for n in names}
    scanned = 0
    for directory, _dirs, files in os.walk(tree):
        for name in sorted(files):
            path = Path(directory) / name
            if not path.is_file() or path.is_symlink():
                continue
            try:
                elf = Elf(path)
            except (NotElf, OSError, Exception):
                continue
            scanned += 1
            for sym in elf.dynsym:
                if sym["name"] in names and sym["shndx"] != "SHN_UNDEF":
                    version, version_name = elf.version_of(sym["index"])
                    found[sym["name"]].append({
                        "file": str(path.relative_to(tree)),
                        "soname": elf.soname or name,
                        "sym_index": sym["index"],
                        "value": hexva(sym["value"]),
                        "size": sym["size"],
                        "bind": BIND_NAME.get(sym["bind"], sym["bind"]),
                        "type": TYPE_NAME.get(sym["type"], sym["type"]),
                        "visibility": sym["visibility"],
                        "shndx": sym["shndx"],
                        "version": version,
                        "version_name": version_name,
                    })
    return found, scanned


def build_ledger(image: Path, tree: Path, providers_path: Path, tables_path: Path) -> dict:
    library = Elf(image)
    if sha256(image) != IMAGE_SHA256:
        raise SystemExit(f"{image}: SHA-256 is not the pinned libObj.so")
    index, search_files = library_index(tree)
    derived = attribute(index, library)
    e2741 = json.loads(providers_path.read_text())
    if e2741.get("library") != "libObj.so":
        raise SystemExit(f"{providers_path}: not the libObj.so provider ledger")
    expected = e2741["providers"]

    mismatches = sorted(name for name in expected if derived.get(name) != expected[name])
    missing = sorted(set(expected) ^ set(derived))
    nulls = sorted(name for name, provider in expected.items() if provider is None)

    pltgot = library.tags["DT_PLTGOT"]
    jmprel = library.rel_plt
    defined_syms = {name: sym for name, sym in library.defined().items()}
    rel_dyn_syms = {sym for _off, sym, _typ in library.rel_dyn}
    slot_syms = {sym for _off, sym, _typ in jmprel}
    imports_with_slot = {s["name"] for s in library.dynsym if s["shndx"] == "SHN_UNDEF"
                         and s["bind"] in (1, 2) and s["index"] in slot_syms}
    both = imports_with_slot & {s["name"] for s in library.dynsym if s["index"] in rel_dyn_syms}

    sites, scanned = dev_definitions(
        tree, {name for name in nulls if any(s["name"] == name for s in library.dynsym
                                             if s["index"] in slot_syms)})

    rows = []
    provider_counts: dict[str, int] = {}
    resolved_outside: dict[str, str] = {}
    closure_set = set(closure(index, library))
    for n, (rel_offset, sym_index, rel_type) in enumerate(jmprel):
        sym = next(s for s in library.dynsym if s["index"] == sym_index)
        is_defined = sym["shndx"] != "SHN_UNDEF"
        provider = "libObj.so" if is_defined else expected.get(sym["name"])
        site = None
        if is_defined:
            in_closure = True
            provider_defines = True
        elif provider is not None:
            in_closure = provider in closure_set
            provider_defines = True
        elif sites.get(sym["name"]):
            site = sites[sym["name"]][0]
            provider = site["soname"]
            in_closure = False
            provider_defines = True
        else:
            in_closure = False
            provider_defines = False
        version, _version_name = library.version_of(sym_index)
        row = {
            "i": n,
            "reloc": hexva(library.tags["DT_JMPREL"] + 8 * n),
            "r_offset": hexva(rel_offset),
            "sym": sym["name"],
            "defined": is_defined,
            "bind": BIND_NAME.get(sym["bind"], sym["bind"]),
            "type": TYPE_NAME.get(sym["type"], sym["type"]),
            "ver": version,
            "prov": provider,
            "prov_def": provider_defines,
            "closure": in_closure,
        }
        if sym["name"] in nulls:
            row["site"] = site
            if site is not None:
                resolved_outside[sym["name"]] = site["soname"]
        bucket = ("(defined in this object)" if is_defined else row["prov"]
                  if row["closure"] and row["prov"] else "(none in DT_NEEDED closure)")
        provider_counts[bucket] = provider_counts.get(bucket, 0) + 1
        rows.append(row)

    tables = json.loads(tables_path.read_text())
    table_imports = tables["imports"]
    slot_row_mismatches = []
    table_entries = tables["plt"]["entries"]
    for row, entry in zip(rows, table_entries):
        if (row["sym"] != entry["symbol"] or row["r_offset"] != entry["got_slot"]
                or row["defined"] != entry["defined"] or row["reloc"] != entry["rel"]):
            slot_row_mismatches.append(row["i"])
        if entry["defined"]:
            expected_provider = "libObj.so"
            actual_provider = row["prov"]
        else:
            expected_provider = entry.get("provider")
            actual_provider = row["prov"] if row["closure"] else None
        if actual_provider != expected_provider:
            slot_row_mismatches.append(row["i"])

    checks = [
        ("imports.count", len(expected) == 1919 == len(derived),
         f"{len(expected)} import-providers keys, {len(derived)} re-derived undefined GLOBAL/WEAK names"),
        ("imports.providers-exact", not mismatches and not missing,
         f"{len(expected) - len(nulls)} non-null providers reproduce E2741; "
         f"mismatches {len(mismatches)}, key-set differences {len(missing)}"),
        ("imports.null-set", nulls == sorted(UNRESOLVED + ("_Jv_RegisterClasses",)),
         f"{len(nulls)} null providers: {' '.join(nulls)}"),
        ("slots.count", len(rows) == tables["plt"]["count"] == library.tags["DT_PLTRELSZ"] // 8,
         f"{len(rows)} .rel.plt entries = {library.tags['DT_PLTRELSZ']} / 8 = abi-tables {tables['plt']['count']}"),
        ("slots.type", all(t == R_ARM_JUMP_SLOT for _s, _o, t in jmprel),
         f"{sum(1 for _s, _o, t in jmprel if t == R_ARM_JUMP_SLOT)} / {len(jmprel)} are R_ARM_JUMP_SLOT"),
        ("slots.offset", all(o == pltgot + 12 + 4 * n for n, (o, _s, _t) in enumerate(jmprel)),
         f"every r_offset equals DT_PLTGOT {hexva(pltgot)} + 12 + 4n"),
        ("slots.table-rows", not slot_row_mismatches,
         f"{len(rows) - len(slot_row_mismatches)} / {len(rows)} rows equal abi-tables.json "
         f"(symbol, slot, defined, rel; provider compared only where abi-tables links a closure "
         f"provider, so the {len(resolved_outside)} out-of-closure rows may name a library where "
         f"E2746 has null)"),
        ("imports.with-slot", len(imports_with_slot) == table_imports["with_jump_slot"] == 1839,
         f"{len(imports_with_slot)} imports have a JUMP_SLOT"),
        ("imports.with-slot-and-rel-dyn", len(both) == table_imports["with_jump_slot_and_rel_dyn"] == 141,
         f"{len(both)} imports have both a JUMP_SLOT and a .rel.dyn relocation"),
        ("slots.on-defined", sum(1 for r in rows if r["defined"]) ==
         table_imports["jump_slots_on_defined_symbols"] == 708,
         f"{sum(1 for r in rows if r['defined'])} slots name a symbol defined in libObj.so"),
        ("slots.provider-counts", provider_counts == table_imports["jump_slot_providers"],
         f"provider histogram equals abi-tables ({len(provider_counts)} labels)"),
        ("outside-closure.definitions",
         sorted(resolved_outside) == sorted(n for n in UNRESOLVED if n != "arch_phys_to_cache"
                                            and n != "__gmon_start__"),
         "; ".join(f"{n} -> {resolved_outside.get(n)}" for n in sorted(resolved_outside))),
        ("unresolved.absent",
         not sites.get("arch_phys_to_cache") and not sites.get("__gmon_start__"),
         f"no ELF under {tree.name} defines arch_phys_to_cache or __gmon_start__ "
         f"({scanned} ELF32LE files with .dynsym)"),
        ("sites.version-fields",
         all(s["version"] == 1 and s["visibility"] == "DEFAULT" and s["type"] == "FUNC"
             and s["bind"] == "GLOBAL" and s["shndx"] != "SHN_UNDEF"
             for name in resolved_outside for s in sites[name]),
         "the five outside-closure definitions are GLOBAL FUNC, DEFAULT visibility, "
         "unversioned (versym 1), in a loaded section"),
    ]
    return {"library": library, "index": index, "search_files": search_files, "derived": derived,
            "expected": expected, "mismatches": mismatches, "nulls": nulls, "rows": rows,
            "provider_counts": provider_counts, "sites": sites, "checks": checks,
            "imports_with_slot": imports_with_slot, "both": both, "scanned": scanned,
            "tables": tables, "resolved_outside": resolved_outside}


def ledger_text(rows: list[dict]) -> str:
    return "".join(json.dumps(row, separators=(",", ":"), ensure_ascii=True) + "\n" for row in rows)


def cmd_build(a) -> int:
    result = build_ledger(a.image, a.tree, a.providers, a.tables)
    rows = result["rows"]
    text = ledger_text(rows)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(text)
    failed = [cid for cid, ok, _detail in result["checks"] if not ok]
    print(f"{a.image.name}: {len(result['checks'])} checks, failed {failed}; "
          f"imports {len(result['expected'])}, slots {len(rows)}, nulls {len(result['nulls'])}; "
          f"ledger {Path(a.out).name} {len(text)} B sha256 {hashlib.sha256(text.encode()).hexdigest()}")
    for cid, ok, detail in result["checks"]:
        print(f"  {'PASS' if ok else 'FAIL'} {cid}: {detail}")
    return 1 if failed else 0


def cmd_verify(a) -> int:
    result = build_ledger(a.image, a.tree, a.providers, a.tables)
    tracked = Path(a.ledger).read_text()
    fresh = ledger_text(result["rows"])
    failed = [cid for cid, ok, _detail in result["checks"] if not ok]
    print(f"verify {a.ledger}: {len(result['checks'])} checks, all pass: {not failed}; "
          f"ledger {'equal' if tracked == fresh else 'DIFFERS'} "
          f"(sha256 {hashlib.sha256(tracked.encode()).hexdigest()})")
    if tracked != fresh:
        tracked_lines, fresh_lines = tracked.splitlines(), fresh.splitlines()
        bad = [i for i, (x, y) in enumerate(zip(tracked_lines, fresh_lines)) if x != y]
        print(f"  {len(tracked_lines)} vs {len(fresh_lines)} lines, {len(bad)} differ, first {bad[:5]}")
        return 1
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# _dl_fixup replay

LBASE, LDBASE, LM = 0x40000000, 0x20000000, 0x30000000
STACK, RT, TP = 0x31000000, 0x32000000, 0x50000000
LD_FIXUP, LD_LOOKUP, LD_MRC = 0xA6F4, 0x7534, 0xA758
PROV_PAGE = 0x60000000


def _mapped_segments(elf: Elf, base: int) -> list[tuple[int, int, bytes]]:
    raw = elf.raw
    out = []
    for seg in elf.e.iter_segments():
        if seg["p_type"] != "PT_LOAD":
            continue
        out.append((base + seg["p_vaddr"], base + seg["p_vaddr"] + seg["p_memsz"],
                    raw[seg["p_offset"]:seg["p_offset"] + seg["p_filesz"]]))
    return out


def fixup_replay(image: Path, ld: Path, tree: Path, providers_path: Path) -> dict:
    """Run the updater loader's original _dl_fixup for every slot."""
    import capstone
    from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                   UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)

    if sha256(ld) != LD_SHA256:
        raise SystemExit(f"{ld}: SHA-256 is not the pinned ld-2.11.2.so")
    library, loader = Elf(image), Elf(ld)
    index, _files = library_index(tree)
    providers = json.loads(providers_path.read_text())["providers"]
    order = closure(index, library)
    outside, _scanned = dev_definitions(tree, set(UNRESOLVED))

    plan: list[dict] = []
    for n, (_offset, sym_index, _typ) in enumerate(library.rel_plt):
        sym = next(s for s in library.dynsym if s["index"] == sym_index)
        if sym["shndx"] != "SHN_UNDEF":
            plan.append({"kind": "self", "base": LBASE, "value": sym["value"], "info": sym["type"],
                         "name": sym["name"], "found": True, "error": False})
            continue
        provider = providers.get(sym["name"])
        if provider is not None:
            provider_elf = index[provider]
            definition = provider_elf.defined().get(sym["name"])
            if definition is None:
                raise SystemExit(f"{sym['name']}: {provider} does not define it")
            k = order.index(provider) if provider in order else order.__len__()
            plan.append({"kind": "closure" if provider in order else "global",
                         "base": PROV_PAGE + 0x100000 * (k + 1), "value": definition["value"],
                         "info": definition["type"], "name": sym["name"], "found": True, "error": False})
            continue
        site = (outside.get(sym["name"]) or [None])[0]
        if site is not None:
            provider_elf = Elf(tree / site["file"])
            definition = provider_elf.defined()[sym["name"]]
            plan.append({"kind": "global", "base": PROV_PAGE + 0x800000, "value": definition["value"],
                         "info": definition["type"], "name": sym["name"], "found": True, "error": False})
        else:
            weak = sym["bind"] == 2
            plan.append({"kind": "weak-null" if weak else "strong-null", "base": 0, "value": 0,
                         "info": sym["type"], "name": sym["name"], "found": False,
                         "error": not weak})

    receipt = replay_plan(library, loader, plan)
    receipt["constructed_state"] = receipt["constructed_state"].replace("library at", "libObj at", 1)
    return receipt


def replay_plan(library: Elf, loader: Elf, plan: list[dict]) -> dict:
    """Run the pinned loader's original ``_dl_fixup`` once per ``.rel.plt`` slot.

    ``plan[n]`` is the lookup result supplied at ``_dl_lookup_symbol_x`` for slot ``n``
    (``kind``, ``base``, ``value``, ``info``, ``name``, ``found``). The caller has already
    checked the loader's SHA-256. Shared by E8518 (libObj.so) and E2752 (libmpr.so).
    """
    import capstone
    from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
    from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                                   UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)

    if len(plan) != len(library.rel_plt):
        raise SystemExit(f"plan has {len(plan)} rows for {len(library.rel_plt)} .rel.plt slots")
    forecast = [(p["base"] + p["value"]) & 0xFFFFFFFF if p["found"] else 0 for p in plan]

    # Fingerprint the loader before running it.
    text = loader.sections[".text"]
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB | capstone.CS_MODE_MCLASS)
    at = loader.raw[text["sh_offset"] + LD_FIXUP - text["sh_addr"]:
                    text["sh_offset"] + LD_FIXUP - text["sh_addr"] + 16]
    fingerprint = [(i.address, i.mnemonic, i.op_str) for i in md.disasm(at, LD_FIXUP)]
    want = [(0xA6F4, "push.w", "{r4, r5, r6, r7, r8, sb, sl, lr}"),
            (0xA6F8, "mov", "r4, r0"), (0xA6FA, "ldr", "r5, [r0, #0x7c]"),
            (0xA6FC, "sub", "sp, #0x18"), (0xA6FE, "ldr", "r3, [r0, #0x38]")]
    if fingerprint[:5] != want:
        raise SystemExit(f"_dl_fixup fingerprint mismatch: {fingerprint[:5]}")
    mrc_bytes = loader.raw[text["sh_offset"] + LD_MRC - text["sh_addr"]:
                           text["sh_offset"] + LD_MRC - text["sh_addr"] + 4]
    if mrc_bytes != bytes.fromhex("1dee70ef"):
        raise SystemExit(f"_dl_fixup mrc at {hexva(LD_MRC)} is {mrc_bytes.hex()}, not the decoded instruction")
    bl = loader.raw[text["sh_offset"] + 0xA780 - text["sh_addr"]:
                    text["sh_offset"] + 0xA780 - text["sh_addr"] + 4]
    if bl != bytes.fromhex("fcf7d8fe"):
        raise SystemExit(f"_dl_fixup does not call _dl_lookup_symbol_x at {hexva(LD_LOOKUP)}")

    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    for elf, load_base in ((library, LBASE), (loader, LDBASE)):
        for base, end, data in _mapped_segments(elf, load_base):
            lo = base & ~0xFFF
            try:
                uc.mem_map(lo, ((end - lo) + 0xFFF) & ~0xFFF)
            except Exception:  # a segment that shares a page with the previous one
                pass
            uc.mem_write(base, data)
    uc.mem_map(LM, 0x10000)
    dyn = {0x34: ("DT_STRTAB", "DT_STRTAB"), 0x38: ("DT_SYMTAB", "DT_SYMTAB"),
           0x7C: ("DT_JMPREL", "DT_JMPREL"), 0xE4: ("DT_VERSYM", "DT_VERSYM")}
    table = {"DT_STRTAB": library.tags.get("DT_STRTAB"), "DT_SYMTAB": library.tags.get("DT_SYMTAB"),
             "DT_JMPREL": library.tags.get("DT_JMPREL"), "DT_VERSYM": library.tags.get("DT_VERSYM")}
    uc.mem_write(LM, struct.pack("<I", LBASE))
    for k, (offset, (tag_name, addr_tag)) in enumerate(dyn.items()):
        address = LM + 0x1000 + 8 * k
        uc.mem_write(LM + offset, struct.pack("<I", address))
        uc.mem_write(address, struct.pack("<iI", {"DT_STRTAB": 5, "DT_SYMTAB": 6,
                                                  "DT_JMPREL": 23, "DT_VERSYM": 0x6FFFFFF0}[tag_name],
                                          LBASE + table[addr_tag]))
    uc.mem_write(LM + 0x170, struct.pack("<I", LM + 0x2000))
    uc.mem_write(LM + 0x1CC, struct.pack("<I", LM + 0x3000))
    uc.mem_write(LM + 0x3000, struct.pack("<I", 0))
    uc.mem_write(LM + 0x2000, bytes(16 * 512))
    for i in range(1, 512):
        uc.mem_write(LM + 0x2000 + 16 * i + 4, struct.pack("<I", 1))
    uc.mem_map(0x4FFFF000, 0x2000)
    uc.mem_write(0x4FFFFB40, bytes(8))
    uc.mem_map(STACK - 0x10000, 0x10000)
    uc.mem_map(RT, 0x1000)

    state: dict = {"lookup": None, "lookups": 0, "name": None, "version_ptr": 0, "mrc": 0}

    def hook(u, address, _size, _ud):
        if address == LDBASE + LD_MRC:
            state["mrc"] += 1
            u.reg_write(UC_ARM_REG_LR, TP)
            u.reg_write(UC_ARM_REG_PC, (address + 4) | 1)
            return
        if address == LDBASE + LD_LOOKUP:
            state["lookups"] += 1
            r0, r1, r2 = (u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1),
                          u.reg_read(UC_ARM_REG_R2))
            sp = u.reg_read(UC_ARM_REG_SP)
            state["name"] = u.mem_read(r0, 256).split(b"\0")[0].decode("latin1")
            state["scope"] = r3 = u.reg_read(UC_ARM_REG_R3)
            state["version_ptr"] = struct.unpack("<I", bytes(u.mem_read(sp, 4)))[0]
            plan_now = state["plan"]
            if plan_now["found"]:
                link_map = LM + 0x5000
                u.mem_write(link_map, struct.pack("<I", plan_now["base"]))
                uc.mem_write(LM + 0x4000, struct.pack("<IIIBBH", 0, plan_now["value"], 0,
                                                      0x10 | plan_now["info"], 0, 1))
                u.mem_write(r2, struct.pack("<I", LM + 0x4000))
                u.reg_write(UC_ARM_REG_R0, link_map)
            else:
                u.reg_write(UC_ARM_REG_R0, 0)
            u.reg_write(UC_ARM_REG_PC, (u.reg_read(UC_ARM_REG_LR) & ~1) | 1)
            return

    uc.hook_add(UC_HOOK_CODE, hook)
    digest = hashlib.sha256()
    failures: list[int] = []
    wrong_version: list[int] = []
    kinds = {"self": 0, "closure": 0, "global": 0, "weak-null": 0, "strong-null": 0}
    for p in plan:
        kinds.setdefault(p["kind"], 0)
    for n, p in enumerate(plan):
        state.update(lookup=None, lookups=0, name=None, version_ptr=0, mrc=0, plan=p)
        sym_index = library.rel_plt[n][1]
        versym = library.version_of(sym_index)[0]
        expect_version = 0 if versym == 0 else LM + 0x2000 + 16 * versym
        uc.reg_write(UC_ARM_REG_SP, STACK - 0x100)
        uc.reg_write(UC_ARM_REG_LR, RT | 1)
        uc.reg_write(UC_ARM_REG_R0, LM)
        uc.reg_write(UC_ARM_REG_R1, 8 * n)
        error = ""
        try:
            uc.emu_start(LDBASE + LD_FIXUP | 1, RT, count=4000)
        except UcError as exc:  # a fault is a failed slot, never a pass
            error = str(exc)
        off = library.rel_plt[n][0]
        got = struct.unpack("<I", bytes(uc.mem_read(LBASE + off, 4)))[0]
        ok = (not error and state["lookups"] == 1 and state["mrc"] == 1
              and state["name"] == p["name"] and state["version_ptr"] == expect_version
              and got == forecast[n])
        if not ok:
            failures.append(n)
        if state["version_ptr"] != expect_version:
            wrong_version.append(n)
        kinds[p["kind"]] += 1
        digest.update(f"{n}:{p['kind']}:{p['name']}:{state['name']}:{expect_version:x}:"
                      f"{state['version_ptr']:x}:{got:08x}:{forecast[n]:08x}\n".encode())

    return {
        "slots": len(plan), "ok": len(plan) - len(failures), "failures": failures[:16],
        "wrong_version": wrong_version[:16], "kinds": kinds,
        "receipt_sha256": digest.hexdigest(),
        "fingerprint": [f"{a:08x} {m} {o}" for a, m, o in fingerprint],
        "mrc_skipped": state["mrc"] and "mrc at 0x0000a758 reads TPIDRURO; Unicorn 2.1.4 cannot "
                                       "execute it, so the replay writes the constructed thread pointer "
                                       "0x50000000 and continues at 0x0000a75c",
        "constructed_state": "library at 0x40000000 (file PT_LOADs), ld-2.11.2.so at 0x20000000, "
                             "link_map at 0x30000000 with l_addr and l_info[DT_STRTAB/SYMTAB/JMPREL/"
                             "VERSYM] pointing at constructed Elf32_Dyn entries of the library's values, "
                             "l_versions at +0x2000 (hash 1 for indices >=1), stack 0x31000000, "
                             "return trap 0x32000000; _dl_lookup_symbol_x entry is a constructed "
                             "result from the static ledger, not executed",
    }


def cmd_replay(a) -> int:
    receipt = fixup_replay(a.image, a.ld, a.tree, a.providers)
    print(f"_dl_fixup replay: {receipt['ok']} / {receipt['slots']} slots match; "
          f"kinds {receipt['kinds']}; failures {receipt['failures']}; "
          f"wrong version {receipt['wrong_version']}; receipt {receipt['receipt_sha256']}")
    print(f"  fingerprint {' | '.join(receipt['fingerprint'])}")
    print(f"  {receipt['mrc_skipped']}")
    if a.out:
        Path(a.out).write_text(json.dumps(receipt, indent=1) + "\n")
    return 0 if not receipt["failures"] else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Per-slot providers of libObj.so's .rel.plt and a _dl_fixup replay.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("build", "verify"):
        p = sub.add_parser(name)
        p.add_argument("--tree", type=Path, default=DEV)
        p.add_argument("--image", type=Path)
        p.add_argument("--providers", type=Path, default=PROVIDERS)
        p.add_argument("--tables", type=Path, default=TABLES)
        p.add_argument("--out" if name == "build" else "--ledger", type=Path,
                       default=LEDGER)
    r = sub.add_parser("replay")
    r.add_argument("--tree", type=Path, default=DEV)
    r.add_argument("--image", type=Path)
    r.add_argument("--ld", type=Path)
    r.add_argument("--providers", type=Path, default=PROVIDERS)
    r.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    a.image = a.image or a.tree / "nflasha15_unpacked/lib/libObj.so"
    if a.cmd == "replay":
        a.ld = a.ld or a.tree / "nflasha7_unpacked/lib/ld-2.11.2.so"
    return {"build": cmd_build, "verify": cmd_verify, "replay": cmd_replay}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
