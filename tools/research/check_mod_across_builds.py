"""Check that a relocatable SMOD v2 mod means the same thing on another build of its libraries.

Mod Loader v2 moves a mod by library base only (SMOD_V2_FLAG_RELOC, core.c reloc_apply()), and
before switching it on it compares each hook target with the mod's original bytes (toggle(),
tgl_err 2). It does not look at what the relocated words point to. So one .mod file is valid on
a second firmware build of the same body only when, in that build:

  1. every hook record finds its original bytes at the same library offset, and
  2. every relocated word (a call target, a resume address) lands in code that does the same
     thing: same offset, same instructions, PC-relative pointers to equal strings, PLT calls and
     GOT reads bound to the same symbols. Local functions it calls are compared the same way,
     one level deep.

Usage (firmware libraries are private inputs, never in Git; nothing is executed):

  python -m tools.research.check_mod_across_builds MOD \
      --ref 8.2.6.0 DIR [DIR...] --other 8.2.5.7 DIR [DIR...] [--json]

Each DIR is searched for the libraries named in the mod's relocation table (DIR/NAME,
DIR/usr/lib/NAME, DIR/lib/NAME). Exit 0 when every record holds on both builds, 1 otherwise.
Standard library only.
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

SMOD_MAGIC = 0x444F4D53
RELOC_MAGIC = 0x31434C52
FLAG_RELOC = 4
R_ARM_ABS32, R_ARM_GLOB_DAT, R_ARM_JUMP_SLOT = 2, 21, 22
MAX_BODY = 0x800


# ---------------------------------------------------------------- SMOD v2 ----------------------

def parse_mod(data: bytes) -> dict:
    """Hooks (target, original bytes) and relocated words (code offset, library, value)."""
    magic, version, flags = struct.unpack_from("<III", data, 0)
    if magic != SMOD_MAGIC or version != 2:
        raise ValueError("not an SMOD v2 file")
    if not flags & FLAG_RELOC:
        raise ValueError("SMOD v2 file without a relocation table: its addresses are fixed")
    name = data[12:44].split(b"\0", 1)[0].decode("ascii", "replace")
    code_size, _fnv, _bss, _on, _off, nhooks = struct.unpack_from("<6I", data, 44)
    hooks = []
    for i in range(nhooks):
        target, size, _fix, orig, _tmpl = struct.unpack_from("<IBB2x16s16s", data, 68 + 40 * i)
        hooks.append((target, orig[:size]))
    code_off = 68 + 40 * nhooks
    code = data[code_off:code_off + code_size]
    p = code_off + code_size
    rmagic, nlib, nrel = struct.unpack_from("<IHH", data, p)
    if rmagic != RELOC_MAGIC:
        raise ValueError("bad relocation table magic")
    libs = []
    for i in range(nlib):
        lo, hi, raw = struct.unpack_from("<II24s", data, p + 8 + 32 * i)
        libs.append((raw.split(b"\0", 1)[0].decode(), lo, hi))
    words = []
    for i in range(nrel):
        (entry,) = struct.unpack_from("<I", data, p + 8 + 32 * nlib + 4 * i)
        off, li = entry & 0xFFFFFF, entry >> 24
        words.append((off, li, struct.unpack_from("<I", code, off)[0]))
    return {"name": name, "hooks": hooks, "libs": libs, "words": words}


# ---------------------------------------------------------------- ELF32 ------------------------

class Image:
    """A shared library file read as its loaded image (PT_LOAD), with symbols and relocations."""

    def __init__(self, data: bytes):
        if data[:4] != b"\x7fELF" or data[4] != 1:
            raise ValueError("not an ELF32 file")
        self.data = data
        phoff, shoff = struct.unpack_from("<II", data, 28)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from("<HHHHH", data, 42)
        self.loads = []
        for i in range(phnum):
            p_type, off, va, _pa, filesz = struct.unpack_from("<5I", data, phoff + i * phentsize)
            if p_type == 1:
                self.loads.append((va, off, filesz))
        secs = [struct.unpack_from("<10I", data, shoff + i * shentsize) for i in range(shnum)]
        names = secs[shstrndx]
        self.sections = {}
        for s in secs:
            self.sections[self._cstr(names[4] + s[0])] = s
        self.funcs = []          # (start, size, name) of sized FUNC symbols
        self.dynsym_names = {}   # dynsym index -> name
        for s in secs:
            if s[1] not in (2, 11):        # SYMTAB, DYNSYM
                continue
            strtab = secs[s[6]]
            for idx, o in enumerate(range(0, s[5], 16)):
                st_name, value, size, info, _other, _shndx = struct.unpack_from("<IIIBBH", data, s[4] + o)
                nm = self._cstr(strtab[4] + st_name) if st_name else ""
                if s[1] == 11:
                    self.dynsym_names[idx] = nm
                if info & 0xF == 2 and size and value:
                    self.funcs.append((value & ~1, size, nm))
        self.relocs = {}         # address -> (type, symbol name)
        for sname in (".rel.dyn", ".rel.plt"):
            s = self.sections.get(sname)
            if s is None:
                continue
            for o in range(0, s[5], 8):
                where, info = struct.unpack_from("<II", data, s[4] + o)
                self.relocs[where] = (info & 0xFF, self.dynsym_names.get(info >> 8, ""))

    def _cstr(self, off: int) -> str:
        return self.data[off:self.data.index(b"\0", off)].decode("ascii", "replace")

    def read(self, va: int, n: int) -> bytes:
        for v, off, filesz in self.loads:
            if v <= va and va + n <= v + filesz:
                return self.data[off + va - v:off + va - v + n]
        raise ValueError(f"{va:#x}+{n} is not file-backed")

    def u16(self, va: int) -> int:
        return struct.unpack("<H", self.read(va, 2))[0]

    def u32(self, va: int) -> int:
        return struct.unpack("<I", self.read(va, 4))[0]

    def section_range(self, name: str) -> tuple[int, int]:
        s = self.sections.get(name)
        return (s[3], s[3] + s[5]) if s else (0, 0)

    def func_at(self, va: int):
        """The sized function symbol that contains va, or None."""
        va &= ~1
        best = None
        for start, size, name in self.funcs:
            if start <= va < start + size and (best is None or start > best[0]):
                best = (start, size, name)
        return best

    def text_at(self, va: int) -> bytes:
        """Bytes at va up to NUL (max 256): the data a PC-relative pointer names."""
        raw = self.read(va, 1)
        out = bytearray(raw)
        while out[-1] != 0 and len(out) < 256:
            try:
                out += self.read(va + len(out), 1)
            except ValueError:
                break
        return bytes(out)


# ---------------------------------------------------------------- Thumb-2 ----------------------

def _sx(v: int, bits: int) -> int:
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


def decode(img: Image, pc: int) -> dict:
    """Length, literal load, `add rX, pc`, return and branch target of the instruction at pc."""
    hw = img.u16(pc)
    out = {"len": 2, "lit": None, "rt": None, "add_pc": None, "ret": False, "branch": None, "call": False}
    if hw >> 11 in (0b11101, 0b11110, 0b11111):
        hw2 = img.u16(pc + 2)
        out["len"] = 4
        if hw & 0xFF7F == 0xF85F:                                    # ldr.w rt, [pc, #+-imm12]
            imm = hw2 & 0xFFF
            out["lit"] = ((pc + 4) & ~3) + (imm if hw & 0x80 else -imm)
            out["rt"] = hw2 >> 12
            if out["rt"] == 15:
                out["ret"] = True
        elif hw == 0xE8BD and hw2 & 0x8000:                           # ldmia.w sp!, {..., pc}
            out["ret"] = True
        elif hw == 0xF85D and hw2 == 0xFB04:                          # ldr.w pc, [sp], #4
            out["ret"] = True
        elif hw & 0xF800 == 0xF000 and hw2 & 0x8000:
            s, j1, j2 = (hw >> 10) & 1, (hw2 >> 13) & 1, (hw2 >> 11) & 1
            if hw2 & 0x5000 == 0x0000:                                # b<cond>.w (T3)
                imm = (s << 20) | (j2 << 19) | (j1 << 18) | ((hw & 0x3F) << 12) | ((hw2 & 0x7FF) << 1)
                out["branch"] = pc + 4 + _sx(imm, 21)
            else:                                                     # b.w (T4), bl, blx
                i1, i2 = 1 ^ (j1 ^ s), 1 ^ (j2 ^ s)
                imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
                target = pc + 4 + _sx(imm, 25)
                if hw2 & 0x5000 == 0x4000:                            # blx: ARM target, aligned
                    target = ((pc + 4) & ~3) + _sx(imm, 25)
                out["branch"] = target
                out["call"] = bool(hw2 & 0x4000)
        return out
    if hw & 0xF800 == 0x4800:                                         # ldr rt, [pc, #imm8*4]
        out["lit"] = ((pc + 4) & ~3) + (hw & 0xFF) * 4
        out["rt"] = (hw >> 8) & 7
    elif hw & 0xFF78 == 0x4478:                                       # add rd, pc
        out["add_pc"] = (hw & 7) | ((hw >> 4) & 8)
    elif hw & 0xFF00 == 0xBD00 or hw == 0x4770:                       # pop {..., pc} / bx lr
        out["ret"] = True
    elif hw & 0xF000 == 0xD000 and hw & 0x0F00 not in (0x0E00, 0x0F00):   # b<cond>
        out["branch"] = pc + 4 + _sx((hw & 0xFF) << 1, 9)
    elif hw & 0xF800 == 0xE000:                                       # b
        out["branch"] = pc + 4 + _sx((hw & 0x7FF) << 1, 12)
    elif hw & 0xF500 == 0xB100:                                       # cbz / cbnz
        out["branch"] = pc + 4 + ((((hw >> 9) & 1) << 6) | (((hw >> 3) & 0x1F) << 1))
    return out


def body(img: Image, start: int) -> tuple[int, int, list[dict]]:
    """(start, end, instructions) of the function at start: a sized symbol starting there, or the
    code up to its first literal pool (or last return), plus the literal words it loads."""
    start &= ~1
    sym = img.func_at(start)
    limit = start + sym[1] if sym and sym[0] == start else start + MAX_BODY
    insns, lits, far, pc = [], set(), start, start
    while pc < limit and not (lits and pc >= min(lits)):
        ins = decode(img, pc)
        ins["pc"] = pc
        insns.append(ins)
        if ins["lit"] is not None:
            lits.add(ins["lit"])
        if ins["branch"] is not None and not ins["call"]:
            far = max(far, ins["branch"])
        pc += ins["len"]
        if ins["ret"] and pc > far and not lits and not (sym and sym[0] == start):
            break
    end = max([pc] + [lit + 4 for lit in lits])
    if sym and sym[0] == start:
        end = max(end, limit)
    return start, end, insns


# ---------------------------------------------------------------- comparison -------------------

def _pointer_uses(insns: list[dict]) -> dict[int, int]:
    """Literal address -> pc of the `add rX, pc` that turns it into a pointer."""
    uses = {}
    for i, ins in enumerate(insns):
        if ins["lit"] is None or ins["rt"] is None:
            continue
        for nxt in insns[i + 1:i + 6]:
            if nxt["add_pc"] == ins["rt"]:
                uses[ins["lit"]] = nxt["pc"] + 4
                break
    return uses


def _slot_meaning(img: Image, slot: int):
    rel = img.relocs.get(slot)
    if rel and rel[0] in (R_ARM_GLOB_DAT, R_ARM_ABS32, R_ARM_JUMP_SLOT) and rel[1]:
        return ("symbol", rel[1])
    value = img.u32(slot)
    try:
        return ("data", img.text_at(value))
    except ValueError:
        return ("value", value)


def compare_function(a: Image, b: Image, start: int, notes: list[str], depth: int = 1) -> bool:
    """Same code at the same offset in both images, up to equal pointed-to data."""
    s, e, insns = body(a, start)
    sb, eb, _ = body(b, start)
    sym = a.func_at(s)
    label = sym[2] if sym and sym[2] else f"code at {s:#x}"
    if (s, e) != (sb, eb):
        notes.append(f"{label}: function extent differs ({s:#x}..{e:#x} vs {sb:#x}..{eb:#x})")
        return False
    ra, rb = a.read(s, e - s), b.read(s, e - s)
    ok = True
    uses = _pointer_uses(insns)
    got_lo, got_hi = a.section_range(".got")
    got_base_used = any(((pc + a.u32(lit)) & 0xFFFFFFFF) == got_lo for lit, pc in uses.items())
    lits = {ins["lit"] for ins in insns if ins["lit"] is not None}
    for off in range(0, e - s, 2):
        if ra[off:off + 2] == rb[off:off + 2]:
            continue
        word = (s + off) & ~3
        if word in uses:
            da = a.text_at((uses[word] + a.u32(word)) & 0xFFFFFFFF)
            db = b.text_at((uses[word] + b.u32(word)) & 0xFFFFFFFF)
            if da == db:
                notes.append(f"{label}: +{word - s:#x} is a PC-relative pointer to equal data ({len(da)} bytes)")
                continue
        notes.append(f"{label}: +{off:#x} differs")
        ok = False
    for word in sorted(lits - set(uses)) if got_base_used else ():
        slot_off = a.u32(word)
        if slot_off == b.u32(word) and got_lo + slot_off < got_hi:
            ma, mb = _slot_meaning(a, got_lo + slot_off), _slot_meaning(b, got_lo + slot_off)
            if ma != mb:
                notes.append(f"{label}: GOT slot {got_lo + slot_off:#x} is bound differently ({ma} vs {mb})")
                ok = False
            elif ma[0] == "symbol":
                notes.append(f"{label}: GOT slot {got_lo + slot_off:#x} is {ma[1]} in both")
    plt_lo, plt_hi = a.section_range(".plt")
    for ins in insns:
        if not ins["call"] or ins["branch"] is None:
            continue
        target = ins["branch"]
        if plt_lo <= target < plt_hi:
            continue
        if not depth:
            continue
        if compare_function(a, b, target, notes, depth - 1):
            notes.append(f"{label}: calls code at {target & ~1:#x}, the same in both")
        else:
            ok = False
    return ok


def compare_library(a: Image, b: Image) -> list[str]:
    """What must hold library-wide for calls into the PLT to mean the same."""
    problems = []
    if a.section_range(".plt") != b.section_range(".plt"):
        problems.append(".plt moved")
    elif a.read(*_span(a, ".plt")) != b.read(*_span(b, ".plt")):
        problems.append(".plt bytes differ")
    plt_a = sorted((k, v) for k, v in a.relocs.items() if v[0] == R_ARM_JUMP_SLOT)
    plt_b = sorted((k, v) for k, v in b.relocs.items() if v[0] == R_ARM_JUMP_SLOT)
    if plt_a != plt_b:
        problems.append("PLT slots bind different symbols")
    return problems


def _span(img: Image, name: str) -> tuple[int, int]:
    lo, hi = img.section_range(name)
    return lo, hi - lo


def check(mod: dict, ref: dict[str, Image], other: dict[str, Image]) -> list[dict]:
    """One row per hook record and relocated word."""
    rows = []
    for name, *_ in mod["libs"]:
        problems = compare_library(ref[name], other[name])
        rows.append({"record": "library", "lib": name, "offset": None, "symbol": None,
                     "same": not problems, "notes": problems or ["PLT identical"]})

    def lib_of(va):
        return next((n, lo) for n, lo, hi in mod["libs"] if lo <= va < hi)

    for target, orig in mod["hooks"]:
        name, lo = lib_of(target)
        off = target - lo
        got = [img[name].read(off, len(orig)) for img in (ref, other)]
        sym = ref[name].func_at(off)
        rows.append({"record": "hook", "lib": name, "offset": off, "symbol": sym and sym[2],
                     "same": got[0] == orig and got[1] == orig,
                     "notes": [f"original bytes {orig.hex()}: ref {'match' if got[0] == orig else 'DIFFER'}, "
                               f"other {'match' if got[1] == orig else 'DIFFER'}"]})
    for code_off, li, value in mod["words"]:
        name, lo, _ = mod["libs"][li]
        off = value - lo
        sym = ref[name].func_at(off)
        start = sym[0] if sym else off
        notes: list[str] = []
        same = compare_function(ref[name], other[name], start, notes)
        rows.append({"record": f"word +{code_off:#x}", "lib": name, "offset": off,
                     "symbol": (f"{sym[2]}+{(off & ~1) - sym[0]:#x}" if sym else None),
                     "same": same, "notes": notes or ["identical bytes"]})
    return rows


def find_lib(dirs: list[Path], name: str) -> Path:
    for d in dirs:
        for p in (d / name, d / "usr" / "lib" / name, d / "lib" / name):
            if p.is_file():
                return p
    raise SystemExit(f"{name} not found in {', '.join(map(str, dirs))}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("mod", type=Path)
    ap.add_argument("--ref", nargs="+", required=True, metavar=("LABEL", "DIR"))
    ap.add_argument("--other", nargs="+", required=True, metavar=("LABEL", "DIR"))
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    mod = parse_mod(a.mod.read_bytes())
    (ref_label, *ref_dirs), (other_label, *other_dirs) = a.ref, a.other
    ref = {n: Image(find_lib([Path(d) for d in ref_dirs], n).read_bytes()) for n, *_ in mod["libs"]}
    other = {n: Image(find_lib([Path(d) for d in other_dirs], n).read_bytes()) for n, *_ in mod["libs"]}
    rows = check(mod, ref, other)
    ok = all(r["same"] for r in rows)
    if a.json:
        print(json.dumps({"mod": mod["name"], "ref": ref_label, "other": other_label, "same": ok,
                          "rows": rows}, indent=2))
    else:
        print(f"{mod['name']}: {ref_label} -> {other_label}")
        for r in rows:
            where = f"{r['lib']}+{r['offset']:#x}" if r["offset"] is not None else r["lib"]
            print(f"  {'same' if r['same'] else 'DIFF'}  {r['record']:12} {where:28} {r['symbol'] or ''}")
            for n in r["notes"]:
                print(f"        {n}")
        print("same file valid on both builds" if ok else "NOT the same on both builds: port it")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
