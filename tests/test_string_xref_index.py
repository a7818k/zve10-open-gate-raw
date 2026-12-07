"""Synthetic-fixture tests for tools.research.string_xref_index (no proprietary bytes)."""
from __future__ import annotations

import contextlib
import io
import sqlite3
import struct
import tempfile
import unittest
from pathlib import Path

from tools.research import string_xref_index as sx

STP, RET = 0xA9BF7BFD, 0xD65F03C0


def words(*w):
    return struct.pack(f"<{len(w)}I", *w)


def build_elf(etype, machine, sections):
    """sections: list of (name, type, flags, addr, data, link, info, entsize); index 0 is the null section."""
    shstr = b"\0"
    name_off = {}
    for s in sections:
        name_off[s[0]] = len(shstr)
        shstr += s[0].encode() + b"\0"
    name_off[".shstrtab"] = len(shstr)
    shstr += b".shstrtab\0"
    body, offs = b"", []
    pos = 64
    for s in sections + [(".shstrtab", 3, 0, 0, shstr, 0, 0, 0)]:
        offs.append(pos)
        body += s[4]
        pos += len(s[4])
    shoff = pos
    hdrs = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    for s, off in zip(sections + [(".shstrtab", 3, 0, 0, shstr, 0, 0, 0)], offs):
        hdrs += struct.pack("<IIQQQQIIQQ", name_off[s[0]], s[1], s[2], s[3], off, len(s[4]), s[5], s[6], 8, s[7])
    n = len(sections) + 2
    ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8 + struct.pack(
        "<HHIQQQIHHHHHH", etype, machine, 1, 0, 0, shoff, 0, 64, 0, 0, 64, n, n - 1)
    return ehdr + body + hdrs


def sym(name_off, info, shndx, value, size):
    return struct.pack("<IBBHQQ", name_off, info, 0, shndx, value, size)


RODATA = b"\0hello world\0abcd\0ab\0"


def make_dyn(symbols=True):
    text = words(STP, 0xB0000000, 0x91000400, RET)  # adrp x0,#0x2000 ; add x0,x0,#1 ; ret
    strtab = b"\0f1\0"
    secs = [
        (".text", 1, 6, 0x1000, text, 0, 0, 0),
        (".rodata", 1, 2, 0x2000, RODATA, 0, 0, 0),
    ]
    if symbols:
        secs += [(".symtab", 2, 0, 0, sym(0, 0, 0, 0, 0) + sym(1, 0x12, 1, 0x1000, 16), 4, 1, 24),
                 (".strtab", 3, 0, 0, strtab, 0, 0, 0)]
    return build_elf(3, 183, secs)


def make_rel():
    text = words(STP, 0, 0, RET)
    rela = struct.pack("<QQq", 4, (1 << 32) | 275, 1) + struct.pack("<QQq", 8, (1 << 32) | 277, 1)
    symtab = sym(0, 0, 0, 0, 0) + sym(0, 0x03, 2, 0, 0) + sym(1, 0x12, 1, 0, 16)
    return build_elf(1, 183, [
        (".text", 1, 6, 0, text, 0, 0, 0),
        (".rodata.str1.1", 1, 2, 0, RODATA, 0, 0, 0),
        (".rela.text", 4, 0x40, 0, rela, 4, 1, 24),
        (".symtab", 2, 0, 0, symtab, 5, 2, 24),
        (".strtab", 3, 0, 0, b"\0kf\0", 0, 0, 0),
    ])


class StringXrefTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "root"
        (self.root / "lib").mkdir(parents=True)
        self.out = Path(self.tmp.name) / "out"
        self.dbs = []
        (self.root / "lib" / "a.so").write_bytes(make_dyn())
        (self.root / "lib" / "stripped.so").write_bytes(make_dyn(symbols=False))
        (self.root / "lib" / "m.ko").write_bytes(make_rel())
        (self.root / "lib" / "note.txt").write_text("hello world\n")
        (self.root / "lib" / "arm32.so").write_bytes(build_elf(3, 40, [(".text", 1, 6, 0x1000, words(RET), 0, 0, 0)]))

    def tearDown(self):
        # Windows refuses to delete a SQLite file while its handle is open
        # (WinError 32), so every query connection is closed before cleanup.
        for db in self.dbs:
            db.close()
        self.dbs.clear()
        self.tmp.cleanup()

    def db(self, name):
        db = sqlite3.connect(self.out / sx.db_name(name))
        self.dbs.append(db)
        return db

    def build(self):
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            sx.cmd_build(self.root, self.out, 1)
        return buf.getvalue()

    def test_skip_reasons(self):
        self.assertEqual(sx.classify(self.root / "lib" / "note.txt"), "not an ELF")
        self.assertIn("not AArch64", sx.classify(self.root / "lib" / "arm32.so"))
        self.assertIsNone(sx.classify(self.root / "lib" / "a.so"))
        text = self.build()
        self.assertIn("built 3 modules; skipped 2", text)
        self.assertEqual({p.name for p in self.out.glob("*.sqlite")},
                         {"lib__a.so.sqlite", "lib__stripped.so.sqlite", "lib__m.ko.sqlite"})

    def test_strings_and_adrp_add(self):
        self.build()
        db = self.db("lib/a.so")
        self.assertEqual(db.execute("SELECT va,section,text FROM strings ORDER BY va").fetchall(),
                         [(0x2001, ".rodata", "hello world"), (0x200D, ".rodata", "abcd")])  # "ab" < 4 chars
        self.assertEqual(db.execute("SELECT start,end,name,source FROM functions").fetchall(),
                         [(0x1000, 0x1010, "f1", "symtab")])
        self.assertEqual(db.execute("SELECT func_start,site_va,string_va,kind FROM refs").fetchall(),
                         [(0x1000, 0x1008, 0x2001, "adrp+add")])
        self.assertEqual(db.execute("SELECT value FROM meta WHERE key='sha256'").fetchone()[0],
                         sx.sha256_file(self.root / "lib" / "a.so"))

    def test_heuristic_function_label(self):
        self.build()
        db = self.db("lib/stripped.so")
        self.assertEqual(db.execute("SELECT start,source FROM functions").fetchall(), [(0x1000, "heuristic")])
        self.assertEqual(db.execute("SELECT kind FROM refs").fetchall(), [("adrp+add",)])

    def test_reloc_resolution(self):
        self.build()
        db = self.db("lib/m.ko")
        base = 1 << 32
        self.assertEqual(db.execute("SELECT value FROM meta WHERE key='va_mode'").fetchone()[0], "shndx<<32|section_off")
        self.assertEqual(db.execute("SELECT func_start,site_va,string_va,kind FROM refs").fetchall(),
                         [(base, base + 4, (2 << 32) + 1, "reloc:ADR_PREL_PG_HI21")])  # LO12 duplicate dropped
        self.assertEqual(db.execute("SELECT name,source FROM functions").fetchall(), [("kf", "symtab")])

    def test_query_output(self):
        self.build()

        def run(*argv):
            with contextlib.redirect_stdout(io.StringIO()) as buf:
                sx.main([argv[0], *argv[1:]])
            return buf.getvalue()

        o = str(self.out)
        self.assertIn("lib/a.so\t0x2001\t.rodata\t'hello world'", run("query", "--out", o, "lib/a.so", "strings", "hello"))
        res = run("query", "--out", o, "--all", "xref", "hello")
        self.assertIn("f1@0x1000 (symtab) site=0x1008 [adrp+add]", res)
        self.assertIn("kf@0x100000000 (symtab)", res)
        self.assertIn("f1@0x1000", run("query", "--out", o, "a.so", "xref", "0x2001"))
        run("summary", "--out", o)
        self.assertTrue((self.out / "summary.json").exists())


if __name__ == "__main__":
    unittest.main()
