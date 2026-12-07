#!/usr/bin/env python3
"""libmpr.so inside its host process: lookup scope, import providers and ``_dl_fixup`` (E2752).

E2741 attributed libmpr.so's imports with the library's own ``DT_NEEDED`` closure only and
left "the process that loads each library and its global symbol scope" open. E2746 kept the
ABI item M1A ``plt-rel-plt-abi`` at DECOMPILED for the same reason. This tool closes that
gap for the updater 2.00 image (load base 0, no camera):

1. **Host process (static, fail-closed).** ``im.elf`` reaches libmpr.so only through
   ``dlopen("/usr/lib/libObj.so", mode)`` (E0002); libmpr.so is a ``DT_NEEDED`` entry of
   libObj.so. The tool decodes both ``dlopen`` call sites of ``im.elf``, the global word that
   supplies ``mode``, every write to it found through its literal-pool loads, the single
   setter call, the option word it copies, the command-line options that set that word, and
   the mode options that occur in the boot launcher ``bootin.elf``. Each step is an exact
   instruction or data check; any mismatch stops the tool.
2. **Scope.** The lookup scope of a relocation in an object loaded by that ``dlopen`` is the
   global scope (the executable and its breadth-first ``DT_NEEDED`` list) followed by the
   ``dlopen``ed object's own breadth-first list. Every import of libmpr.so is looked up in
   that order with the glibc 2.11 match rules (``SHN_UNDEF`` and ``st_value == 0`` skipped,
   allowed types, symbol versions), and compared with ``import-providers.json``.
3. **Ledger.** ``docs/libmpr-map/process-scope-providers.jsonl``: a header line and one line
   per import (586), with the E2741 provider, the process-scope provider, its scope and
   position, and every ``ET_DYN`` file of the ``nflasha15``/``nflasha7`` trees that defines
   the name.
4. **Replay.** The updater loader's original ``_dl_fixup`` runs for each of the 571
   ``.rel.plt`` slots (``elf_plt_providers.replay_plan``, E8518's harness): the lookup result
   is supplied from the ledger, the fixup decision and the slot write are executed.
5. **Apply.** M1A ``plt-rel-plt-abi`` DECOMPILED -> SPEC_READY and the 18 imports that gain
   a provider UNMAPPED -> LOCATED. Idempotent; any other prior state is refused.

No firmware bytes are written: ledgers hold names, addresses, counts and hashes only.

Commands::

    libmpr_process_scope build  [--tree DEV] [--out JSONL]
    libmpr_process_scope verify [--tree DEV] [--ledger JSONL]
    libmpr_process_scope replay [--tree DEV]
    libmpr_process_scope apply  [--ledger JSONL] [--shards DIR]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
from pathlib import Path

from tools.research import elf_plt_providers as epp

ROOT = Path(__file__).resolve().parents[2]
DEV = epp.DEV
MAP = ROOT / "docs/libmpr-map"
LEDGER = MAP / "process-scope-providers.jsonl"
SHARDS = MAP / "shards"
SCHEMA = "libmpr-process-scope-v1"
EVIDENCE = "E2752"
ABI_EVIDENCE = "E2752:M1A:process-scope"

FILES = {
    "libmpr": ("nflasha15_unpacked/lib/libmpr.so",
               "40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12"),
    "libobj": ("nflasha15_unpacked/lib/libObj.so",
               "60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1"),
    "im": ("nflasha15_unpacked/bin/im.elf",
           "866729eb0bc1e6f5aba04d8bf8e45491985afe89a078ccb106a1ce2476865225"),
    "bootin": ("nflasha15_unpacked/bin/bootin.elf",
               "44788cd57d3befcb5552006d73e7b5a3d92847a5710c084c696564673e09aad7"),
    "ld": ("nflasha7_unpacked/lib/ld-2.11.2.so", epp.LD_SHA256),
}

# glibc <bits/dlfcn.h> (generic, used by ARM): RTLD_LAZY 1, RTLD_NOW 2, RTLD_GLOBAL 0x100.
RTLD = {"RTLD_LAZY": 0x1, "RTLD_NOW": 0x2, "RTLD_GLOBAL": 0x100}
# Mode option strings parsed by im.elf (0xa4e8) and the value each stores at option+0x14.
MODE_OPTIONS = {"global": 0x101, "lazy-global": 0x101, "lazy-local": 0x1,
                "now": 0x2, "now-local": 0x2, "now-global": 0x102}

# im.elf facts that are checked, not assumed (Thumb addresses, load base 0).
IM = {
    "dlopen_sites": (0xB190, 0xB21C),
    "libobj_path_literal_load": 0xB20E,
    "mode_word": 0x14F7C,            # .data struct; dlopen mode at +0x20
    "mode_word_loads": (0xB186, 0xB21A),
    "mode_setter": 0xABB8,           # str r0, [r3, #0x20] at 0xabbe
    "mode_setter_store": 0xABBE,
    "mode_setter_call": 0xA014,
    "option_getter": 0xA4D0,         # returns option+0x14
    "option_getter_call": 0xA010,
    "option_word": 0x14EDC,
    "option_store": 0xA682,          # str r2, [r3, #0x14]
}
# Values stored by the option parser at 0xa682 and the instruction that sets r2 for each.
OPTION_VALUES = {0xA66E: ("movw", "r2, #0x101", 0x101), 0xA67E: ("movs", "r2, #1", 0x1),
                 0xA69A: ("movs", "r2, #2", 0x2), 0xA6A8: ("mov.w", "r2, #0x102", 0x102)}
# strcmp/strncmp option literal loads (site -> option text) that select those values.
OPTION_LITERALS = {0xA65C: "global", 0xA666: "lazy-global", 0xA676: "lazy-local",
                   0xA688: "now", 0xA692: "now-local", 0xA6A0: "now-global"}

ALLOWED_STT = (0, 1, 2, 5, 6, 10)   # NOTYPE OBJECT FUNC COMMON TLS GNU_IFUNC (dl-lookup.c)
VER_FLG_BASE = 0x1


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.replace("\r\n", "\n").encode()).hexdigest()


def hexva(value: int) -> str:
    return f"0x{value:08x}"


def load_inputs(tree: Path) -> dict:
    out = {}
    for key, (rel, digest) in FILES.items():
        path = tree / rel
        got = epp.sha256(path)
        if got != digest:
            raise SystemExit(f"{rel}: SHA-256 {got} is not the pinned {digest}")
        out[key] = epp.Elf(path)
    return out


# ---------------------------------------------------------------------------
# Instruction helpers (Thumb-2 code of im.elf, ARM PLT)

def _thumb():
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    return md


def read(elf: epp.Elf, va: int, size: int) -> bytes:
    off = elf.file_offset(va)
    return elf.raw[off:off + size]


def word(elf: epp.Elf, va: int) -> int:
    return struct.unpack("<I", read(elf, va, 4))[0]


def cstring(elf: epp.Elf, va: int) -> str:
    off = elf.file_offset(va)
    return elf.raw[off:elf.raw.index(b"\0", off)].decode("ascii")


def insn(elf: epp.Elf, va: int):
    return next(_thumb().disasm(read(elf, va, 4), va, count=1))


def insn_text(elf: epp.Elf, va: int) -> tuple[str, str]:
    i = insn(elf, va)
    return i.mnemonic, i.op_str


def plt_stubs(elf: epp.Elf) -> dict[str, int]:
    """Symbol name -> ARM PLT entry address, from the entry's own GOT arithmetic."""
    from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    md.detail = True
    plt = elf.sections[".plt"]
    ins = list(md.disasm(plt.data(), plt["sh_addr"]))
    by_got = {}
    for k in range(len(ins) - 2):
        a, b, c = ins[k:k + 3]
        if (a.mnemonic == "add" and a.op_str.startswith("ip, pc") and b.mnemonic == "add"
                and b.op_str.startswith("ip, ip") and c.mnemonic == "ldr"
                and c.op_str.startswith("pc, [ip")):
            got = a.address + 8 + a.operands[2].imm + b.operands[2].imm + c.operands[1].mem.disp
            by_got[got] = a.address
    names = {s["index"]: s["name"] for s in elf.dynsym}
    return {names[sym]: by_got[off] for off, sym, typ in elf.rel_plt
            if typ == epp.R_ARM_JUMP_SLOT and off in by_got}


def branch_targets(elf: epp.Elf) -> dict[int, list[int]]:
    """Every raw Thumb BL/BLX and ARM B/BL/BLX encoding in ``.text``: target -> sites.

    A raw scan can only add false sites, never hide a real one (E2744's argument), so
    "exactly these callers" is checked against a superset.
    """
    text = elf.sections[".text"]
    base, data = text["sh_addr"], text.data()
    out: dict[int, list[int]] = {}
    for i in range(0, len(data) - 3, 2):
        h1, h2 = struct.unpack_from("<HH", data, i)
        if (h1 & 0xF800) != 0xF000 or (h2 & 0xC000) != 0xC000:
            continue
        s = (h1 >> 10) & 1
        i1, i2 = 1 - (((h2 >> 13) & 1) ^ s), 1 - (((h2 >> 11) & 1) ^ s)
        imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
        if s:
            imm -= 1 << 25
        pc = base + i + 4
        target = (pc & ~3) + imm if not (h2 & 0x1000) else pc + imm
        out.setdefault(target, []).append(base + i)
    for i in range(0, len(data) - 3, 4):
        w, = struct.unpack_from("<I", data, i)
        if (w >> 25) & 7 == 5:
            imm = w & 0xFFFFFF
            imm = imm - (1 << 24) if imm & 0x800000 else imm
            target = base + i + 8 + (imm << 2) + (2 if (w >> 28) == 0xF and (w >> 24) & 1 else 0)
            out.setdefault(target, []).append(base + i)
    return out


def literal_loads(elf: epp.Elf, value: int) -> list[tuple[int, int]]:
    """Thumb ``LDR Rt,[PC,#imm]`` (T1 and T2) in ``.text`` whose literal word equals ``value``."""
    text = elf.sections[".text"]
    base, data = text["sh_addr"], text.data()
    end = base + len(data)
    found = []
    for i in range(0, len(data) - 1, 2):
        h, = struct.unpack_from("<H", data, i)
        site = base + i
        if (h & 0xF800) == 0x4800:
            rt, literal = (h >> 8) & 7, ((site + 4) & ~3) + (h & 0xFF) * 4
        elif h in (0xF8DF, 0xF85F) and i + 3 < len(data):
            h2, = struct.unpack_from("<H", data, i + 2)
            rt = h2 >> 12
            imm = h2 & 0xFFF
            literal = ((site + 4) & ~3) + (imm if h == 0xF8DF else -imm)
        else:
            continue
        if base <= literal <= end - 4 and struct.unpack_from("<I", data, literal - base)[0] == value:
            found.append((site, rt))
    return found


def base_accesses(elf: epp.Elf, value: int, limit: int = 16) -> list[dict]:
    """Memory accesses through a register loaded with ``value`` from a literal pool.

    From each literal load the following instructions are decoded linearly until the register
    is redefined, a call clobbers it, control leaves the straight line (branch, return, table
    branch) or ``limit`` instructions. Each load or store whose base is that register is
    listed with its displacement.
    """
    from capstone.arm import ARM_OP_MEM, ARM_OP_REG
    md = _thumb()
    out = []
    for site, rt in literal_loads(elf, value):
        reg_name = f"r{rt}" if rt < 13 else {13: "sp", 14: "lr", 15: "pc"}[rt]
        first = next(md.disasm(read(elf, site, 4), site, count=1))
        pc = site + first.size
        for ins in md.disasm(read(elf, pc, 4 * limit), pc, count=limit):
            mems = [op for op in ins.operands if op.type == ARM_OP_MEM
                    and ins.reg_name(op.mem.base) == reg_name]
            for op in mems:
                out.append({"load": site, "at": ins.address, "mnemonic": ins.mnemonic,
                            "disp": op.mem.disp, "store": ins.mnemonic.startswith("st")})
            regs_written = {ins.reg_name(r) for r in ins.regs_access()[1]}
            if ins.mnemonic.startswith("ld") and ins.operands and ins.operands[0].type == ARM_OP_REG:
                regs_written.add(ins.reg_name(ins.operands[0].reg))
            if reg_name in regs_written:
                break
            head = ins.mnemonic.split(".")[0]
            if head in ("bl", "blx"):
                if reg_name in ("r0", "r1", "r2", "r3", "r12"):
                    break                       # AAPCS call clobber
                continue
            if head in ("cbz", "cbnz", "tbb", "tbh", "pop") or (
                    head.startswith("b") and head not in ("bic", "bics", "bfi", "bfc")):
                break                           # leaves the straight line
    return out


# ---------------------------------------------------------------------------
# 1. Host process facts

def host_facts(inputs: dict, tree: Path) -> tuple[dict, list]:
    im, bootin = inputs["im"], inputs["bootin"]
    checks: list[tuple[str, bool, str]] = []
    facts: dict = {}

    expected_needed = ["libjemalloc_ds.so.1", "libIMDB.so", "libosal_uipc.so", "libosal_utm.so",
                       "libbackup.so", "libdl.so.2", "libpthread.so.0", "libstdc++.so.6",
                       "libm.so.6", "libgcc_s.so.1", "libc.so.6", "librt.so.1"]
    checks.append(("im.dt-needed", im.needed == expected_needed, " ".join(im.needed)))
    checks.append(("im.no-libobj-or-libmpr-needed",
                   not any(n in ("libObj.so", "libmpr.so") for n in im.needed),
                   "neither libObj.so nor libmpr.so is a DT_NEEDED entry of im.elf"))

    stubs = plt_stubs(im)
    targets = branch_targets(im)
    dl = stubs["dlopen"]
    sites = sorted(targets.get(dl, []) + targets.get(dl - 4, []))
    facts["dlopen_plt"] = hexva(dl)
    facts["dlopen_sites"] = [hexva(s) for s in sites]
    checks.append(("im.dlopen-sites", tuple(sites) == IM["dlopen_sites"],
                   f"raw BL/BLX/B scan of .text: dlopen PLT {hexva(dl)} called from "
                   f"{', '.join(hexva(s) for s in sites)}"))

    # dlopen("/usr/lib/libObj.so", [mode_word + 0x20]) at 0xb21c; same mode word at 0xb190.
    mode_word = IM["mode_word"]
    path_site = IM["libobj_path_literal_load"]
    path_ins = insn(im, path_site)
    path_literal = ((path_site + 4) & ~3) + path_ins.operands[1].mem.disp
    path = cstring(im, word(im, path_literal))
    facts["libobj_path"] = path
    seq = [insn_text(im, a) for a in (0xB20A, 0xB20E, 0xB210, 0xB212, 0xB214, 0xB216, 0xB218,
                                      0xB21A, 0xB21C)]
    want = [("ldrh", "r0, [r0, #0xe]"), ("ldr", "r3, [pc, #0x64]"), ("cmp", "r0, #0"),
            # Capstone prints IT-block members without the condition when decoded one by one.
            ("ite", "eq"), ("mov", "r0, r2"), ("mov", "r0, r3"), ("ldr", "r3, [pc, #0x5c]"),
            ("ldr", "r1, [r3, #0x20]"), ("blx", f"#{dl:#x}")]
    checks.append(("im.dlopen-libobj", path == "/usr/lib/libObj.so" and seq == want,
                   f"0xb20a..0xb21c: r0 = entry halfword +0xe != 0 ? \"{path}\" : entry +0x10; "
                   "r1 = word [mode +0x20]; blx dlopen"))
    loads = [(a, insn_text(im, a)) for a in IM["mode_word_loads"]]
    base_loads = {0xB186: 0xB182, 0xB21A: 0xB218}     # ldr r3, [pc, #imm] feeding each load
    lit_ok = all(insn_text(im, b)[1].startswith("r3, [pc, #")
                 and word(im, ((b + 4) & ~3) + insn(im, b).operands[1].mem.disp) == mode_word
                 for b in base_loads.values())
    between = insn_text(im, 0xB184) == ("ldrh", "r0, [r4, #0xe]")
    checks.append(("im.dlopen-mode-operand",
                   lit_ok and between and all(t == ("ldr", "r1, [r3, #0x20]") for _a, t in loads),
                   "both dlopen sites load r1 from [0x14f7c + 0x20]; r3 comes from the literal "
                   "word 0x14f7c at 0xb182 and 0xb218, and no instruction in between writes r3"))

    data = im.sections[".data"]
    in_data = data["sh_addr"] <= mode_word + 0x20 < data["sh_addr"] + data["sh_size"]
    initial = word(im, mode_word + 0x20)
    relocated = [off for off, _s, _t in im.rel_dyn if mode_word <= off < mode_word + 0x40]
    facts["mode_word_initial"] = hex(initial)
    checks.append(("im.mode-word-initial", in_data and initial == 0x101 and not relocated,
                   f".data word 0x14f9c (= 0x14f7c + 0x20) holds {initial:#x} = RTLD_LAZY | "
                   f"RTLD_GLOBAL in the file, with no dynamic relocation in 0x14f7c..0x14fbc"))

    acc = base_accesses(im, mode_word)
    at20 = sorted({(a["at"], a["store"]) for a in acc if a["disp"] == 0x20})
    facts["mode_word_plus_0x20_accesses"] = [[hexva(a), "store" if s else "load"] for a, s in at20]
    checks.append(("im.mode-word-writers",
                   at20 == [(0xABBE, True), (0xB186, False), (0xB21A, False)],
                   f"{len(literal_loads(im, mode_word))} literal loads of 0x14f7c; accesses at +0x20: "
                   + ", ".join(f"{hexva(a)} {'store' if s else 'load'}" for a, s in at20)))

    setter = [insn_text(im, a) for a in (0xABB8, 0xABBA, 0xABBC, 0xABBE, 0xABC0)]
    setter_callers = sorted(targets.get(IM["mode_setter"], []))
    getter = [insn_text(im, a) for a in (0xA4D0, 0xA4D2, 0xA4D4, 0xA4D6, 0xA4D8)]
    getter_literal = word(im, ((0xA4D0 + 4) & ~3) + 8)
    checks.append(("im.mode-setter",
                   setter == [("ldr", "r3, [pc, #8]"), ("push", "{r7, lr}"), ("add", "r7, sp, #0"),
                              ("str", "r0, [r3, #0x20]"), ("pop", "{r7, pc}")]
                   and setter_callers == [IM["mode_setter_call"]]
                   and insn_text(im, IM["option_getter_call"]) == ("bl", "#0xa4d0")
                   and getter == [("ldr", "r3, [pc, #8]"), ("push", "{r7, lr}"), ("add", "r7, sp, #0"),
                                  ("ldr", "r0, [r3, #0x14]"), ("pop", "{r7, pc}")]
                   and getter_literal == IM["option_word"],
                   "the only writer 0xabb8 stores r0 at +0x20; its only caller 0xa014 follows "
                   "bl 0xa4d0, which returns the word at 0x14edc + 0x14"))

    option_initial = word(im, IM["option_word"] + 0x14)
    option_reloc = [off for off, _s, _t in im.rel_dyn
                    if IM["option_word"] <= off < IM["option_word"] + 0x20]
    oacc = base_accesses(im, IM["option_word"])
    o14 = sorted({(a["at"], a["store"]) for a in oacc if a["disp"] == 0x14})
    facts["option_word_initial"] = hex(option_initial)
    facts["option_word_plus_0x14_accesses"] = [[hexva(a), "store" if s else "load"] for a, s in o14]
    checks.append(("im.option-word",
                   option_initial == 0x101 and not option_reloc
                   and o14 == [(0xA4D6, False), (0xA682, True)]
                   and insn_text(im, IM["option_store"]) == ("str", "r2, [r3, #0x14]"),
                   f"0x14edc + 0x14 holds {option_initial:#x} in the file; accesses at +0x14: "
                   + ", ".join(f"{hexva(a)} {'store' if s else 'load'}" for a, s in o14)))

    values_ok = all(insn_text(im, a) == (m, o) for a, (m, o, _v) in OPTION_VALUES.items())
    lits = {}
    for site, text in OPTION_LITERALS.items():
        i = insn(im, site)
        lits[site] = cstring(im, word(im, ((site + 4) & ~3) + i.operands[1].mem.disp))
    branch_ok = (insn_text(im, 0xA672) == ("b", "#0xa680") and insn_text(im, 0xA69C) == ("b", "#0xa680")
                 and insn_text(im, 0xA6AC) == ("b", "#0xa680"))
    facts["mode_options"] = {k: hex(v) for k, v in MODE_OPTIONS.items()}
    checks.append(("im.mode-options",
                   values_ok and branch_ok and lits == OPTION_LITERALS,
                   "option parser 0xa4e8: global|lazy-global -> 0x101, lazy-local -> 0x1, "
                   "now|now-local -> 0x2, now-global -> 0x102, stored by 0xa682"))

    # Mode options available to the boot launcher.
    strings = set()
    raw = bootin.raw
    for piece in raw.split(b"\0"):
        try:
            text = piece.decode("ascii")
        except UnicodeDecodeError:
            continue
        if text.strip() in MODE_OPTIONS:
            strings.add(text)
    facts["bootin_mode_strings"] = sorted(strings)
    holders = []
    needles = (b"lazy-global", b"lazy-local", b"now-global", b"now-local")
    for sub in ("nflasha15_unpacked", "nflasha7_unpacked", "nflasha3_unpacked"):
        for directory, _dirs, files in os.walk(tree / sub):
            for name in sorted(files):
                p = Path(directory) / name
                if p.is_symlink() or not p.is_file():
                    continue
                blob = p.read_bytes()
                if any(n in blob for n in needles):
                    holders.append(str(p.relative_to(tree)).replace(os.sep, "/"))
    facts["files_with_mode_option_names"] = sorted(holders)
    checks.append(("bootin.mode-options",
                   sorted(strings) == ["lazy-global "]
                   and sorted(holders) == ["nflasha15_unpacked/bin/bootin.elf",
                                           "nflasha15_unpacked/bin/im.elf"],
                   "the only mode option string in bootin.elf is 'lazy-global ' (0x101); only "
                   "bootin.elf and im.elf of the three trees contain any mode option name"))
    facts["dlopen_mode"] = "0x101 = RTLD_LAZY | RTLD_GLOBAL"
    return facts, checks


# ---------------------------------------------------------------------------
# 2. Scope and symbol lookup (glibc 2.11 dl-lookup.c rules)

def elf_hash(name: str) -> int:
    h = 0
    for c in name.encode():
        h = (h << 4) + c
        g = h & 0xF0000000
        if g:
            h ^= g >> 24
        h &= ~g
    return h & 0xFFFFFFFF


def definitions_by_name(elf: epp.Elf) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for sym in elf.dynsym:
        out.setdefault(sym["name"], []).append(sym)
    return out


def defined_versions(elf: epp.Elf) -> dict[int, tuple[int, str]]:
    """``l_versions`` of an object (``_dl_check_map_versions``): every ``Vernaux`` entry and
    every non-base ``Verdef`` entry, by version index; the base and index 0 stay hash 0."""
    out: dict[int, tuple[int, str]] = {}
    need = elf.sections.get(".gnu.version_r")
    if need is not None:
        for _ver, aux in need.iter_versions():
            for a in aux:
                out[a.entry.vna_other & 0x7FFF] = (a.entry.vna_hash, a.name)
    sec = elf.sections.get(".gnu.version_d")
    if sec is not None:
        for ver, aux in sec.iter_versions():
            if ver.entry.vd_flags & VER_FLG_BASE:
                continue
            names = [a.name for a in aux]
            out[ver.entry.vd_ndx & 0x7FFF] = (ver.entry.vd_hash, names[0])
    return out


def requested_versions(elf: epp.Elf) -> dict[int, dict]:
    out: dict[int, dict] = {}
    sec = elf.sections.get(".gnu.version_r")
    if sec is None:
        return out
    for ver, aux in sec.iter_versions():
        for a in aux:
            out[a.entry.vna_other & 0x7FFF] = {"name": a.name, "hash": a.entry.vna_hash,
                                               "hidden": bool(a.entry.vna_other & 0x8000),
                                               "file": ver.name}
    return out


def match(elf: epp.Elf, sym: dict, request: dict | None, versions: dict, plt_class: bool) -> str:
    """``check_match``: 'accept', 'reject' or 'versioned' (unversioned request, ndx >= 3)."""
    if sym["shndx"] == "SHN_UNDEF" and (plt_class or sym["value"] == 0):
        return "reject"
    if sym["value"] == 0 and sym["type"] != 6:
        return "reject"
    if sym["type"] not in ALLOWED_STT or sym["bind"] not in (1, 2):
        return "reject"
    vs = elf.versym[sym["index"]] if elf.versym else None
    if request is None:
        if vs is not None and (vs & 0x7FFF) >= 3:
            return "versioned" if not vs & 0x8000 else "reject"
        return "accept"
    if vs is None:
        return "accept"
    have = versions.get(vs & 0x7FFF)
    if have == (request["hash"], request["name"]):
        return "accept"
    if not request["hidden"] and have is None and not vs & 0x8000:
        return "accept"
    return "reject"


def lookup(name: str, request: dict | None, scope: list[tuple[str, epp.Elf]], tables: dict,
           plt_class: bool) -> tuple[int, str, dict] | None:
    """First object of ``scope`` with a matching definition (``do_lookup_x``)."""
    for position, (label, elf) in enumerate(scope):
        by_name, versions = tables[label]
        accepted, versioned = None, []
        for sym in by_name.get(name, []):
            verdict = match(elf, sym, request, versions, plt_class)
            if verdict == "accept":
                accepted = sym
                break
            if verdict == "versioned":
                versioned.append(sym)
        if accepted is None and len(versioned) == 1:
            accepted = versioned[0]
        if accepted is not None:
            return position, label, accepted
    return None


def scopes(inputs: dict, index: dict) -> tuple[list[tuple[str, epp.Elf]], list[tuple[str, epp.Elf]]]:
    im, obj = inputs["im"], inputs["libobj"]
    global_names = epp.closure(index, im)
    local_names = epp.closure(index, obj)
    missing = [n for n in global_names + local_names if n not in index]
    if missing:
        raise SystemExit(f"scope objects not found in the search set: {missing}")
    global_scope = [("im.elf", im)] + [(n, index[n]) for n in global_names]
    local_scope = [("libObj.so", obj)] + [(n, index[n]) for n in local_names]
    return global_scope, local_scope


def tree_definers(tree: Path, names: set[str]) -> tuple[dict[str, list[str]], int]:
    """``ET_DYN`` files of the nflasha15/nflasha7 trees defining each name (E2741 filters)."""
    out: dict[str, list[str]] = {n: [] for n in names}
    scanned = 0
    for sub in ("nflasha15_unpacked", "nflasha7_unpacked"):
        for directory, _dirs, files in os.walk(tree / sub):
            for fname in sorted(files):
                p = Path(directory) / fname
                if p.is_symlink() or not p.is_file():
                    continue
                try:
                    elf = epp.Elf(p)
                except Exception:  # noqa: BLE001 - not an ELF32 LE object
                    continue
                if elf.e["e_type"] != "ET_DYN" or not elf.dynsym:
                    continue
                scanned += 1
                defined = elf.defined()
                for n in names & defined.keys():
                    out[n].append(str(p.relative_to(tree)).replace(os.sep, "/"))
    return {n: sorted(v) for n, v in out.items()}, scanned


def build(tree: Path) -> dict:
    inputs = load_inputs(tree)
    lib = inputs["libmpr"]
    facts, checks = host_facts(inputs, tree)
    index, _files = epp.library_index(tree)
    global_scope, local_scope = scopes(inputs, index)
    seen = {label for label, _e in global_scope}
    scope = global_scope + [(label, e) for label, e in local_scope if label not in seen]
    tables = {label: (definitions_by_name(e), defined_versions(e)) for label, e in scope}
    requests = requested_versions(lib)

    e2741_path = MAP / "import-providers.json"
    e2741 = json.loads(e2741_path.read_text())
    providers = e2741["providers"]
    slot_of = {}
    for off, sym, typ in lib.rel_plt:
        slot_of[sym] = off
    rel_dyn = {}
    for off, sym, typ in lib.rel_dyn:
        if sym:
            rel_dyn.setdefault(sym, set()).add(typ)

    imports = [s for s in lib.dynsym if s["shndx"] == "SHN_UNDEF" and s["bind"] in (1, 2)]
    definers, scanned = tree_definers(tree, {s["name"] for s in imports})
    in_global = len(global_scope)
    rows = []
    for s in imports:
        vs = lib.versym[s["index"]] if lib.versym else 0
        request = requests.get(vs & 0x7FFF) if (vs & 0x7FFF) >= 2 else None
        # A JUMP_SLOT lookup is ELF_RTYPE_CLASS_PLT (skips SHN_UNDEF entries with a value, the
        # executable's canonical PLT addresses); ABS32/GLOB_DAT lookups are class 0 and may
        # bind to such an entry. An import with no relocation is looked up as class 0.
        has_slot = s["index"] in slot_of
        hit = lookup(s["name"], request, scope, tables, True) if has_slot else None
        data_hit = (lookup(s["name"], request, scope, tables, False)
                    if rel_dyn.get(s["index"]) or not has_slot else None)
        if not has_slot:
            hit = data_hit
        data_differs = data_hit is not None and hit is not None and data_hit[1] != hit[1]
        row = {
            "sym": s["name"], "dynsym": s["index"],
            "bind": epp.BIND_NAME.get(s["bind"], s["bind"]),
            "type": epp.TYPE_NAME.get(s["type"], s["type"]),
            "ver": f"{request['file']}:{request['name']}" if request else None,
            "slot": hexva(slot_of[s["index"]]) if s["index"] in slot_of else None,
            "rel_dyn": sorted(rel_dyn.get(s["index"], ())),
            "e2741": providers.get(s["name"]),
            "prov": hit[1] if hit else None,
            "scope": (None if hit is None else "global" if hit[0] < in_global else "local"),
            "pos": hit[0] if hit else None,
            "defs": definers[s["name"]],
        }
        if data_differs:
            row["data_prov"] = data_hit[1]
            row["data_note"] = ("class-0 relocation binds to the executable's canonical PLT "
                                "address (SHN_UNDEF with a value)"
                                if data_hit[2]["shndx"] == "SHN_UNDEF" else "class-0 lookup differs")
        rows.append(row)

    unchanged = [r for r in rows if r["e2741"] is not None and r["prov"] == r["e2741"]]
    changed = [r for r in rows if r["e2741"] is not None and r["prov"] != r["e2741"]]
    gained = [r for r in rows if r["e2741"] is None and r["prov"] is not None]
    absent = [r for r in rows if r["prov"] is None]
    exe_plt = [r for r in rows if r["prov"] == "im.elf"]
    data_split = [r for r in rows if "data_prov" in r]
    ambiguous = [r for r in rows if len(r["defs"]) > 1]
    checks += [
        ("imports.count", len(rows) == 586 == len(providers),
         f"{len(rows)} undefined GLOBAL/WEAK .dynsym names = {len(providers)} E2741 keys"),
        ("imports.e2741-unchanged", len(unchanged) == 279 and not changed,
         f"{len(unchanged)} E2741 providers equal the process-scope provider, {len(changed)} differ"),
        ("imports.gained", len(gained) == 18 and all(len(r["defs"]) == 1 and r["defs"][0].endswith(
            "/" + r["prov"]) for r in gained),
         f"{len(gained)} imports without an E2741 provider resolve in the process scope, each to "
         "the only ET_DYN file of nflasha15/nflasha7 that defines it"),
        ("imports.absent", len(absent) == 289 and all(not r["defs"] for r in absent),
         f"{len(absent)} imports have no definition in the scope and none in any ET_DYN file of "
         "nflasha15/nflasha7"),
        ("imports.not-from-executable", not exe_plt,
         "no PLT slot (and no import without a slot) binds to im.elf itself"),
        ("imports.data-relocations-to-executable",
         sorted(r["sym"] for r in data_split) == ["free", "malloc"]
         and all(r["data_prov"] == "im.elf" and r["prov"] == "libc.so.6" for r in data_split),
         "the R_ARM_ABS32 words of free and malloc bind to im.elf's canonical PLT addresses; "
         "their JUMP_SLOTs bind to libc.so.6"),
    ]
    header = {
        "record": "header", "schema": SCHEMA, "evidence": EVIDENCE, "library": "libmpr.so",
        "inputs": {k: {"path": v[0], "sha256": v[1]} for k, v in FILES.items()},
        "e2741_providers_sha256": sha256_text(e2741_path.read_text()),
        "host": facts,
        "global_scope": [label for label, _e in global_scope],
        "local_scope": [label for label, _e in local_scope],
        "lookup_order": [label for label, _e in scope],
        "rules": ("global scope then the dlopened object's breadth-first list; first object with "
                  "a matching definition; SHN_UNDEF and st_value 0 (non-TLS) skipped; types "
                  "NOTYPE/OBJECT/FUNC/COMMON/TLS/IFUNC; bind GLOBAL/WEAK; .gnu.version matched "
                  "as check_match (glibc 2.11)"),
        "et_dyn_files_scanned": scanned,
        "counts": {"imports": len(rows), "e2741_unchanged": len(unchanged), "gained": len(gained),
                   "absent": len(absent), "with_slot": sum(1 for r in rows if r["slot"]),
                   "data_relocation_to_executable": len(data_split),
                   "more_than_one_definer": len(ambiguous)},
        "more_than_one_definer": {r["sym"]: r["defs"] for r in ambiguous},
    }
    return {"rows": rows, "header": header, "checks": checks, "inputs": inputs,
            "scope": scope, "gained": gained}


def ledger_text(result: dict) -> str:
    lines = [result["header"]] + result["rows"]
    return "".join(json.dumps(r, separators=(",", ":"), sort_keys=False, ensure_ascii=True) + "\n"
                   for r in lines)


def report(result: dict) -> list[str]:
    failed = [cid for cid, ok, _d in result["checks"] if not ok]
    for cid, ok, detail in result["checks"]:
        print(f"  {'PASS' if ok else 'FAIL'} {cid}: {detail}")
    return failed


def cmd_build(a) -> int:
    result = build(a.tree)
    text = ledger_text(result)
    Path(a.out).write_text(text, newline="\n")
    failed = report(result)
    print(f"{len(result['checks'])} checks, failed {failed}; ledger {Path(a.out).name} "
          f"{len(text)} B sha256 {sha256_text(text)}; counts {result['header']['counts']}")
    return 1 if failed else 0


def cmd_verify(a) -> int:
    result = build(a.tree)
    fresh = ledger_text(result)
    tracked = Path(a.ledger).read_text().replace("\r\n", "\n")
    failed = report(result)
    same = tracked == fresh
    print(f"verify {Path(a.ledger).name}: {len(result['checks'])} checks, failed {failed}; "
          f"ledger {'equal' if same else 'DIFFERS'} (sha256 {sha256_text(tracked)})")
    return 0 if same and not failed else 1


# ---------------------------------------------------------------------------
# 3. _dl_fixup replay over the process-scope plan

def replay(tree: Path, ledger: Path) -> dict:
    inputs = load_inputs(tree)
    lib, loader = inputs["libmpr"], inputs["ld"]
    lines = [json.loads(s) for s in ledger.read_text().splitlines()]
    header, rows = lines[0], {r["dynsym"]: r for r in lines[1:]}
    index, _files = epp.library_index(tree)
    labels = header["lookup_order"]
    objects = {"im.elf": inputs["im"], "libObj.so": inputs["libobj"]}
    plan = []
    for _off, sym_index, _typ in lib.rel_plt:
        row = rows[sym_index]
        if row["prov"] is None:
            weak = row["bind"] == "WEAK"
            plan.append({"kind": "weak-null" if weak else "strong-null", "base": 0, "value": 0,
                         "info": 0, "name": row["sym"], "found": False, "error": not weak})
            continue
        elf = objects.get(row["prov"]) or index[row["prov"]]
        definition = elf.defined(types=ALLOWED_STT)[row["sym"]]
        plan.append({"kind": row["scope"], "base": epp.PROV_PAGE + 0x100000 * (labels.index(row["prov"]) + 1),
                     "value": definition["value"], "info": definition["type"], "name": row["sym"],
                     "found": True, "error": False})
    receipt = epp.replay_plan(lib, loader, plan)
    receipt["constructed_state"] = receipt["constructed_state"].replace("library at", "libmpr.so at", 1)
    return receipt


def cmd_replay(a) -> int:
    receipt = replay(a.tree, a.ledger)
    print(f"_dl_fixup replay: {receipt['ok']} / {receipt['slots']} slots match; kinds "
          f"{ {k: v for k, v in receipt['kinds'].items() if v} }; failures {receipt['failures']}; "
          f"wrong version {receipt['wrong_version']}; receipt {receipt['receipt_sha256']}")
    print(f"  fingerprint {' | '.join(receipt['fingerprint'])}")
    return 0 if not receipt["failures"] else 1


# ---------------------------------------------------------------------------
# 4. Shard grading

def abi_note(rows: list[dict]) -> str:
    slots = [r for r in rows if r["slot"]]
    bound = sum(1 for r in slots if r["prov"])
    null = [r for r in slots if not r["prov"]]
    weak = sum(1 for r in null if r["bind"] == "WEAK")
    return ("SPEC_READY with E2752: im.elf loads libmpr.so only as a DT_NEEDED entry of libObj.so, "
            "opened by dlopen with mode 0x101 (RTLD_LAZY | RTLD_GLOBAL). Every .rel.plt slot is "
            f"attributed in that process scope ({bound} of {len(slots)} bound; {len(null)} name "
            f"symbols that no ET_DYN file of nflasha15/nflasha7 defines, {weak} of them weak) and "
            "replayed through the updater loader's _dl_fixup. Not established: what "
            "_dl_lookup_symbol_x does when a strong undefined name is called at run time (the "
            "lookup is supplied, not replayed), and objects that other RTLD_GLOBAL dlopen calls "
            "add to the global scope before libObj.so. (E2752)")


def apply(ledger: Path, shard_dir: Path) -> dict:
    lines = [json.loads(s) for s in ledger.read_text().splitlines()]
    header, rows = lines[0], lines[1:]
    if header.get("schema") != SCHEMA:
        raise SystemExit(f"{ledger}: not a {SCHEMA} ledger")
    note = abi_note(rows)
    gained = {r["sym"] for r in rows if r["e2741"] is None and r["prov"] is not None}
    if len(gained) != 18:
        raise SystemExit(f"{ledger}: expected 18 gained imports, found {len(gained)}")
    changes = {"imports": 0, "abi": 0}
    seen = set()
    for path in sorted(shard_dir.glob("M*.json")):
        shard = json.loads(path.read_text())
        dirty = False
        for item in shard.get("imports", []):
            if item["symbol"] not in gained:
                continue
            seen.add(item["symbol"])
            if item["state"] == "LOCATED" and item["evidence"] == [EVIDENCE]:
                continue
            if item["state"] != "UNMAPPED" or item["evidence"]:
                raise SystemExit(f"{path.name}: {item['symbol']} is {item['state']} {item['evidence']}")
            item["state"], item["evidence"] = "LOCATED", [EVIDENCE]
            changes["imports"] += 1
            dirty = True
        for item in shard.get("abi_items", []):
            if item["id"] != "plt-rel-plt-abi" or shard["domain"] != "M1A":
                continue
            if item["state"] == "SPEC_READY" and ABI_EVIDENCE in item["evidence"]:
                continue
            if item["state"] != "DECOMPILED" or item["evidence"] != ["E2746"]:
                raise SystemExit(f"{path.name}: plt-rel-plt-abi is {item['state']} {item['evidence']}")
            item["state"] = "SPEC_READY"
            item["evidence"] = ["E2746", ABI_EVIDENCE]
            item["notes"] = note
            changes["abi"] += 1
            dirty = True
        if dirty:
            path.write_text(json.dumps(shard, indent=2) + "\n", newline="\n")
    if seen != gained:
        raise SystemExit(f"imports missing from the shards: {sorted(gained - seen)}")
    return changes


def cmd_apply(a) -> int:
    changes = apply(a.ledger, a.shards)
    print(f"apply {EVIDENCE}: imports UNMAPPED -> LOCATED {changes['imports']}, "
          f"plt-rel-plt-abi DECOMPILED -> SPEC_READY {changes['abi']}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="libmpr.so imports in the im.elf process scope (E2752).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--tree", type=Path, default=DEV)
    b.add_argument("--out", type=Path, default=LEDGER)
    v = sub.add_parser("verify")
    v.add_argument("--tree", type=Path, default=DEV)
    v.add_argument("--ledger", type=Path, default=LEDGER)
    r = sub.add_parser("replay")
    r.add_argument("--tree", type=Path, default=DEV)
    r.add_argument("--ledger", type=Path, default=LEDGER)
    p = sub.add_parser("apply")
    p.add_argument("--ledger", type=Path, default=LEDGER)
    p.add_argument("--shards", type=Path, default=SHARDS)
    a = ap.parse_args(argv)
    return {"build": cmd_build, "verify": cmd_verify, "replay": cmd_replay, "apply": cmd_apply}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
