"""Masked signatures for the WiFiSync resolver (mods/wifisync/wifisync_resolver_sigs.h).

A masked signature says which bytes of a function must be the same on every firmware of
one code family, without holding those bytes: the function's size, the runs of fixed
bytes (offset and length from the function's start) and one 32-bit FNV-1a over the whole
function with every byte outside the runs read as 0, split in two 16-bit halves like the
mod's other hashes (no table word looks like a library address to pack_mod_v2).

A byte is fixed when it is equal in every member file of the family and no relocation of
any member covers it (libmpr.so has DT_TEXTREL: the dynamic linker rewrites words of
ConPutWriteStill). The members are named below by the SHA-256 of their file; nothing is
taken from a file that is not one of them. The signatures are refused unless each one
matches exactly one place in each member library (2-byte steps over its executable
segment) and none in the other 32-bit files found of the same library.

Usage (firmware sets as tools/fw_profiles caches them, <set>/usr/lib/*.so, or flat folders):
    python -m tools.research.wifisync_resolver_sigs --fw DIR [--fw DIR ...] [--write | --check]
    FW_PROFILES_CACHE=DIR python -m tools.research.wifisync_resolver_sigs --check

--check exits 0 when the committed header equals the one these files give, 2 when the
member files are not all at hand (nothing to compare: a skip), 1 otherwise. Output: names,
sizes, offsets and hashes only.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HEADER = ROOT / "mods" / "wifisync" / "wifisync_resolver_sigs.h"

CONPUT = "_ZNK10MprMonCtrl16ConPutWriteStillEPN5MprIf13Cb_WriteStillE"
FSYS = ["Fsys_Open", "Fsys_Read", "Fsys_Close", "Fsys_Stat", "Fsys_FindFirst", "Fsys_FindNext"]
LITERAL_OFF = 0x10C
TEXT_LEN = 12

# libmpr.so of the seven 32-bit firmware sets read by the universal study (ILCE-6400 8.2.5.7
# and 8.2.6.0, ILCE-6100 8.2.6.0, ILCE-6400A 8.2.7.6, ILCE-7RM3A 8.2.6.0, ILCE-7C 8.2.6.0,
# ZV-E10 8.2.7.6) and of the two bodies profiled from Sony's updaters since (ILCE-6600 1.10
# 8.2.6.0, ILCE-7M3 4.04 8.2.7.6): ConPutWriteStill is the same code on all of them.
CONPUT_MEMBERS = {
    "40a86215": "ILCE-6400 8.2.5.7",
    "bb31351c": "ILCE-6400 8.2.6.0",
    "2a6ed00d": "ILCE-6100 8.2.6.0",
    "dfca4696": "ILCE-6400A 8.2.7.6",
    "4a291b85": "ILCE-7RM3A 8.2.6.0",
    "b4c0f0e8": "ILCE-7C 8.2.6.0",
    "68f426bf": "ZV-E10 8.2.7.6",
    "0a57805b": "ILCE-6600 8.2.6.0",
    "16b0260a": "ILCE-7M3 8.2.7.6",
}
# libInfraFsys.so of Fsys family A: ILCE-6400 8.2.5.7; ILCE-6400 8.2.6.0, ILCE-6100,
# ILCE-6600 and ILCE-7RM3A (one file); ILCE-6400A; ILCE-7M3.
FSYS_A_MEMBERS = {
    "75f24fd0": "ILCE-6400 8.2.5.7",
    "0cc7cd1f": "ILCE-6400 8.2.6.0, ILCE-6100 8.2.6.0, ILCE-6600 8.2.6.0, ILCE-7RM3A 8.2.6.0",
    "31cedd4f": "ILCE-6400A 8.2.7.6",
    "1c029fe4": "ILCE-7M3 8.2.7.6",
}
# Fsys family B: ILCE-7C 2.00 and ZV-E10 2.02. Their calling contract on every input the mod
# gives was proven offline against family A (docs/WIFISYNC_PORTING.md, "Fsys family B: offline
# proof only"; mods/wifisync/test_fsys_family_unicorn.py); never yet on a real body.
FSYS_B_MEMBERS = {
    "cd5da9bd": "ILCE-7C 8.2.6.0",
    "90c6a1bf": "ZV-E10 8.2.7.6",
}


def fnv1a(data: bytes) -> int:
    h = 0x811C9DC5
    for b in data:
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


class Elf32:
    """The parts of a 32-bit little-endian ARM ELF file the generator needs."""

    def __init__(self, data: bytes):
        if data[:4] != b"\x7fELF" or data[4] != 1 or data[5] != 1:
            raise ValueError("not a 32-bit little-endian ELF")
        self.data = data
        phoff, shoff = struct.unpack_from("<II", data, 0x1C)
        phentsize, phnum, shentsize, shnum, shstrndx = struct.unpack_from("<HHHHH", data, 0x2A)
        self.loads = []
        for i in range(phnum):
            t, off, va, _, fsz, msz, fl, _ = struct.unpack_from("<8I", data, phoff + i * phentsize)
            if t == 1:
                self.loads.append((va, off, fsz, msz, fl))
        self.sections = [struct.unpack_from("<10I", data, shoff + i * shentsize) for i in range(shnum)]
        shstr = self.sections[shstrndx]
        self.names = {}
        for s in self.sections:
            n = data[shstr[4] + s[0]:data.index(b"\0", shstr[4] + s[0])].decode()
            self.names[n] = s

    def off(self, va: int, n: int = 1) -> int | None:
        for lva, off, fsz, _, _ in self.loads:
            if lva <= va and va + n <= lva + fsz:
                return off + va - lva
        return None

    def read(self, va: int, n: int) -> bytes:
        o = self.off(va, n)
        if o is None:
            raise ValueError(f"{va:#x}+{n} is not in the file")
        return self.data[o:o + n]

    def dynsym(self) -> list[tuple[str, int, int, int, int]]:
        s = self.names[".dynsym"]
        strtab = self.sections[s[6]]
        out = []
        for k in range(s[5] // 16):
            name, value, size, info, _, shndx = struct.unpack_from("<IIIBBH", self.data, s[4] + k * 16)
            o = strtab[4] + name
            out.append((self.data[o:self.data.index(b"\0", o)].decode(errors="replace"), value, size, info, shndx))
        return out

    def defined(self, name: str) -> tuple[int, int]:
        hits = [(v, sz) for n, v, sz, _, sh in self.dynsym() if n == name and sh != 0]
        if len(hits) != 1:
            raise ValueError(f"{name}: {len(hits)} definitions")
        return hits[0]

    def reloc_offsets(self) -> set[int]:
        out = set()
        for n, s in self.names.items():
            if s[1] == 9:                                    # SHT_REL
                for k in range(s[5] // 8):
                    out.add(struct.unpack_from("<I", self.data, s[4] + k * 8)[0])
        return out

    def exec_bytes(self):
        for va, off, fsz, _, fl in self.loads:
            if fl & 1:
                yield va, self.data[off:off + fsz]


def find_libs(dirs: list[Path], name: str) -> dict[str, Path]:
    """SHA-256 -> path of every 32-bit file called `name` under the given folders."""
    out: dict[str, Path] = {}
    for d in dirs:
        if not d.is_dir():
            continue
        for p in sorted(d.rglob(name)):
            if not p.is_file():
                continue
            data = p.read_bytes()
            if data[:5] != b"\x7fELF\x01":
                continue
            out.setdefault(hashlib.sha256(data).hexdigest(), p)
    return out


def members_of(found: dict[str, Path], wanted: dict[str, str]) -> tuple[list[tuple[str, Path]], list[str]]:
    got, missing = [], []
    for prefix in wanted:
        hits = [(h, p) for h, p in found.items() if h.startswith(prefix)]
        if len(hits) == 1:
            got.append(hits[0])
        else:
            missing.append(prefix)
    return got, missing


def runs_of(mask: list[bool]) -> list[tuple[int, int]]:
    runs, i = [], 0
    while i < len(mask):
        if mask[i]:
            j = i
            while j < len(mask) and mask[j]:
                j += 1
            runs.append((i, j - i))
            i = j
        else:
            i += 1
    return runs


def masked(body: bytes, runs: list[tuple[int, int]]) -> bytes:
    out = bytearray(len(body))
    for off, ln in runs:
        out[off:off + ln] = body[off:off + ln]
    return bytes(out)


def matches(elf: Elf32, body: bytes, runs: list[tuple[int, int]]) -> int:
    """Places (2-byte steps) of the executable segments where the masked signature fits."""
    ln, at = max((ln, off) for off, ln in runs)
    anchor = body[at:at + ln]
    n = 0
    for va, blob in elf.exec_bytes():
        k = blob.find(anchor)
        while k >= 0:
            start = k - at
            if start >= 0 and start + len(body) <= len(blob) and (va + start) % 2 == 0:
                if all(blob[start + o:start + o + m] == body[o:o + m] for o, m in runs):
                    n += 1
            k = blob.find(anchor, k + 1)
    return n


def signature(name: str, elfs: list[Elf32], others: list[Elf32]) -> dict:
    bodies, relmasks = [], []
    for e in elfs:
        va, size = e.defined(name)
        va &= ~1
        bodies.append(e.read(va, size))
        rel = [o - va for o in e.reloc_offsets() if va - 3 <= o < va + size]
        relmasks.append(rel)
    sizes = {len(b) for b in bodies}
    if len(sizes) != 1:
        raise SystemExit(f"{name}: sizes differ between members: {sorted(sizes)}")
    size = sizes.pop()
    mask = [all(b[i] == bodies[0][i] for b in bodies) for i in range(size)]
    for rel in relmasks:
        for o in rel:
            for k in range(4):
                if 0 <= o + k < size:
                    mask[o + k] = False
    runs = runs_of(mask)
    if not runs:
        raise SystemExit(f"{name}: no fixed byte")
    fnv = fnv1a(masked(bodies[0], runs))
    own = [matches(e, bodies[0], runs) for e in elfs]
    other = [matches(e, bodies[0], runs) for e in others]
    if any(n != 1 for n in own) or any(n != 0 for n in other):
        raise SystemExit(f"{name}: the signature is not unique: {own} in its members, {other} elsewhere")
    return {"name": name, "size": size, "fixed": sum(ln for _, ln in runs), "runs": runs, "fnv": fnv,
            "own": own, "other": other, "relocated": sorted({o for r in relmasks for o in r if 0 <= o < size})}


def conput_text(elfs: list[Elf32]) -> int:
    """FNV-1a of the first TEXT_LEN bytes the word at ConPutWriteStill+0x10C points at (the
    file word, the address before relocation); the same on every member."""
    hashes = set()
    for e in elfs:
        va, _ = e.defined(CONPUT)
        word = struct.unpack("<I", e.read((va & ~1) + LITERAL_OFF, 4))[0]
        hashes.add(fnv1a(e.read(word, TEXT_LEN)))
    if len(hashes) != 1:
        raise SystemExit("the text at ConPutWriteStill+0x10C differs between members")
    return hashes.pop()


def render(conput: dict, fsys: list[dict], fsys_b: list[dict], text_fnv: int, conput_members, fsys_members,
           fsys_b_members) -> str:
    sigs = [conput] + fsys + fsys_b
    lines = [
        "/* Generated by tools/research/wifisync_resolver_sigs.py from the firmware files named",
        " * below by the first bytes of their SHA-256. Do not edit: regenerate with",
        " *   python -m tools.research.wifisync_resolver_sigs --fw DIR... --write",
        " * A signature is the function's size, the runs of bytes equal in every member file and",
        " * not relocated in any (offset and length from its start), and FNV-1a 32 of the whole",
        " * function with every byte outside the runs read as 0, in two 16-bit halves. It holds",
        " * offsets, lengths and hashes, never code bytes.",
        " *",
        " * ConPutWriteStill: libmpr.so " + ", ".join(f"{h[:8]} ({lab})" for h, lab in conput_members) + ".",
        " * Fsys family A: libInfraFsys.so " + ", ".join(f"{h[:8]} ({lab})" for h, lab in fsys_members) + ".",
        " * Fsys family B: libInfraFsys.so " + ", ".join(f"{h[:8]} ({lab})" for h, lab in fsys_b_members) + ",",
        " * its calling contract proven offline only (docs/WIFISYNC_PORTING.md). */",
        "#ifndef WIFISYNC_RESOLVER_SIGS_H",
        "#define WIFISYNC_RESOLVER_SIGS_H",
        "",
        "#include <stdint.h>",
        "",
        "#define RS_SIG_CONPUT  0u",
        "#define RS_SIG_FSYS_A  1u   /* six entries, in RS_FSYS_* order */",
        "#define RS_SIG_FSYS_B  7u   /* six entries, in RS_FSYS_* order */",
        f"#define RS_SIG_COUNT   {len(sigs)}u",
        f"#define RS_SIG_RUNS    {sum(len(s['runs']) for s in sigs)}u",
        "",
        "/* The text the relocated word at ConPutWriteStill+0x10C points at: its first",
        " * RS_CONPUT_TEXT_LEN bytes hash (FNV-1a 32) as these two halves on every member. */",
        f"#define RS_CONPUT_TEXT_LEN    {TEXT_LEN}u",
        f"#define RS_CONPUT_TEXT_FNV_LO 0x{text_fnv & 0xFFFF:04x}u",
        f"#define RS_CONPUT_TEXT_FNV_HI 0x{text_fnv >> 16:04x}u",
        "",
        "typedef struct {",
        "    uint32_t off, len;            /* a run of fixed bytes, from the function's start */",
        "} rs_sig_run;",
        "",
        "typedef struct {",
        "    char     name[64];            /* exact .dynsym name */",
        "    uint32_t size;                /* st_size it must have */",
        "    uint32_t fixed;               /* bytes in its runs */",
        "    uint32_t fnv_lo, fnv_hi;      /* masked FNV-1a 32, low and high 16 bits */",
        "    uint32_t run_first, run_count;",
        "} rs_sig;",
        "",
        "static const rs_sig rs_sigs[RS_SIG_COUNT] = {",
    ]
    first = 0
    for s in sigs:
        lines.append(f'    {{ "{s["name"]}", {s["size"]}u, {s["fixed"]}u, 0x{s["fnv"] & 0xFFFF:04x}u, '
                     f'0x{s["fnv"] >> 16:04x}u, {first}u, {len(s["runs"])}u }},')
        first += len(s["runs"])
    lines += ["};", "", "static const rs_sig_run rs_sig_runs[RS_SIG_RUNS] = {"]
    for s in sigs:
        lines.append(f"    /* {s['name'][:40]} */")
        cells = [f"{{ {o}u, {ln}u }}" for o, ln in s["runs"]]
        for i in range(0, len(cells), 6):
            lines.append("    " + ", ".join(cells[i:i + 6]) + ",")
    lines += ["};", "", "#endif", ""]
    return "\n".join(lines)


def fw_dirs(args_fw: list[str]) -> list[Path]:
    dirs = [Path(d) for d in args_fw]
    env = os.environ.get("FW_PROFILES_CACHE")
    if env:
        dirs.append(Path(env))
    dirs += [Path(d) for d in os.environ.get("WIFISYNC_FIRMWARE_DIRS", "").split(os.pathsep) if d]
    return [d for d in dirs if d.is_dir()]


def generate(dirs: list[Path]) -> tuple[str | None, list[str], list[str]]:
    """(header text or None when member files are missing, report lines, missing members)."""
    mprs = find_libs(dirs, "libmpr.so")
    fsyss = find_libs(dirs, "libInfraFsys.so")
    cm, cmiss = members_of(mprs, CONPUT_MEMBERS)
    fm, fmiss = members_of(fsyss, FSYS_A_MEMBERS)
    bm, bmiss = members_of(fsyss, FSYS_B_MEMBERS)
    missing = ([f"libmpr.so {m}" for m in cmiss] + [f"libInfraFsys.so {m}" for m in fmiss] +
               [f"libInfraFsys.so {m}" for m in bmiss])
    if missing:
        return None, [], missing
    c_elfs = [Elf32(p.read_bytes()) for _, p in cm]
    f_elfs = [Elf32(p.read_bytes()) for _, p in fm]
    b_elfs = [Elf32(p.read_bytes()) for _, p in bm]
    other_mpr = [Elf32(p.read_bytes()) for h, p in mprs.items() if h not in {x for x, _ in cm}]
    # Each family's signatures must match nowhere in the other family's files (nor in any
    # other libInfraFsys.so found).
    other_a = [Elf32(p.read_bytes()) for h, p in fsyss.items() if h not in {x for x, _ in fm}]
    other_b = [Elf32(p.read_bytes()) for h, p in fsyss.items() if h not in {x for x, _ in bm}]
    conput = signature(CONPUT, c_elfs, other_mpr)
    fsys = [signature(n, f_elfs, other_a) for n in FSYS]
    fsys_b = [signature(n, b_elfs, other_b) for n in FSYS]
    text = conput_text(c_elfs)
    report = []
    for s in [conput] + fsys + fsys_b:
        report.append(f"{s['name'][:40]:40} size {s['size']:5} fixed {s['fixed']:5} runs {len(s['runs']):3} "
                      f"fnv 0x{s['fnv']:08x} own {s['own']} other {s['other']} relocated {len(s['relocated'])}")
    report.append(f"conput text fnv 0x{text:08x} ({TEXT_LEN} bytes)")
    labels_c = [(h, CONPUT_MEMBERS[h[:8]]) for h, _ in cm]
    labels_f = [(h, FSYS_A_MEMBERS[h[:8]]) for h, _ in fm]
    labels_b = [(h, FSYS_B_MEMBERS[h[:8]]) for h, _ in bm]
    return render(conput, fsys, fsys_b, text, labels_c, labels_f, labels_b), report, []


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--fw", action="append", default=[], help="a folder of firmware sets (repeatable)")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--write", action="store_true", help="write mods/wifisync/wifisync_resolver_sigs.h")
    g.add_argument("--check", action="store_true", help="compare with the committed header")
    a = ap.parse_args(argv)
    text, report, missing = generate(fw_dirs(a.fw))
    if text is None:
        print("member files not found: " + ", ".join(missing))
        return 2 if a.check else 1
    print("\n".join(report))
    if a.write:
        HEADER.write_text(text, encoding="utf-8")
        print(f"written {HEADER.relative_to(ROOT)}")
        return 0
    if a.check:
        same = HEADER.is_file() and HEADER.read_text(encoding="utf-8") == text
        print("committed header is up to date" if same else "committed header DIFFERS from the firmware files")
        return 0 if same else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
