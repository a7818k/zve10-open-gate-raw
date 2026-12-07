"""tools/research/check_mod_across_builds.py on synthetic libraries (no firmware needed)."""
from __future__ import annotations

import struct
import unittest

from tools.research import check_mod_across_builds as cmab

LIB_LO, LIB_HI = 0x40000000, 0x40010000
FUNC, CALLEE, STRINGS = 0x1000, 0x1100, 0x2000


def _thumb_function(string_va: int) -> bytes:
    """ldr r0, =lit; add r0, pc; bl CALLEE; bx lr; nop; .word string - pc."""
    code = struct.pack("<HH", 0x4802, 0x4478)          # ldr r0, [pc, #8]; add r0, pc
    code += struct.pack("<HH", 0xF000, 0xF87C)         # bl 0x1100
    code += struct.pack("<HH", 0x4770, 0xBF00)         # bx lr; nop
    return code + struct.pack("<I", string_va - (FUNC + 2 + 4))


def _elf(string: bytes, string_shift: int = 0, callee: bytes = b"\x01\x20\x70\x47") -> bytes:
    """One PT_LOAD at 0 (file offset = address) with .text, .rodata, .plt, .got and symbols."""
    image = bytearray(0x4000)
    string_va = STRINGS + string_shift
    image[FUNC:FUNC + 16] = _thumb_function(string_va)
    image[CALLEE:CALLEE + len(callee)] = callee
    image[string_va:string_va + len(string) + 1] = string + b"\0"
    image[0x3000:0x3010] = b"\x04\xe0\x2d\xe5" * 4                       # .plt
    dynstr = b"\0f\0"
    image[0x3300:0x3300 + len(dynstr)] = dynstr
    image[0x3200:0x3220] = bytes(16) + struct.pack("<IIIBBH", 1, FUNC | 1, 16, 0x12, 0, 1)
    shstr = b"\0.text\0.rodata\0.plt\0.got\0.dynsym\0.dynstr\0.shstrtab\0"
    image[0x3600:0x3600 + len(shstr)] = shstr

    def sh(name, sh_type, addr, size, link=0, entsize=0):
        return struct.pack("<10I", shstr.index(name.encode() + b"\0"), sh_type, 2, addr, addr, size, link, 0, 4, entsize)

    shdrs = bytes(40) + sh(".text", 1, FUNC, 0x200) + sh(".rodata", 1, STRINGS, 0x100) + sh(".plt", 1, 0x3000, 0x10)
    shdrs += sh(".got", 1, 0x3100, 0x10) + sh(".dynsym", 11, 0x3200, 0x20, link=6, entsize=16)
    shdrs += sh(".dynstr", 3, 0x3300, len(dynstr)) + sh(".shstrtab", 3, 0x3600, len(shstr))
    image[0x3700:0x3700 + len(shdrs)] = shdrs
    ehdr = b"\x7fELF\x01\x01\x01" + bytes(9) + struct.pack(
        "<HHIIIIIHHHHHH", 3, 40, 1, 0, 52, 0x3700, 0x5000000, 52, 32, 1, 40, 8, 7)
    image[0:52] = ehdr
    image[52:84] = struct.pack("<8I", 1, 0, 0, 0, len(image), len(image), 5, 0x1000)
    return bytes(image)


def _mod(hook_orig: bytes) -> bytes:
    code = struct.pack("<II", 0x4770BF00, LIB_LO + FUNC + 1)       # code; the second word is relocated
    hdr = struct.pack("<III32s6I", cmab.SMOD_MAGIC, 2, cmab.FLAG_RELOC, b"Test", len(code), 0, 0, 0, 0, 1)
    hook = struct.pack("<IBB2x16s16s", LIB_LO + FUNC, len(hook_orig), 0xFF, hook_orig, bytes(len(hook_orig)))
    table = struct.pack("<IHH", cmab.RELOC_MAGIC, 1, 1) + struct.pack("<II24s", LIB_LO, LIB_HI, b"libtest.so")
    table += struct.pack("<I", 4)                                   # word at code offset 4, library 0
    return hdr + hook + code + table + struct.pack("<I", 0)


class CheckModAcrossBuildsTest(unittest.TestCase):
    ORIG = _thumb_function(STRINGS)[:4]

    def run_check(self, other: bytes, orig: bytes | None = None) -> list[dict]:
        mod = cmab.parse_mod(_mod(orig or self.ORIG))
        ref = {"libtest.so": cmab.Image(_elf(b"Hello"))}
        return cmab.check(mod, ref, {"libtest.so": cmab.Image(other)})

    def test_parse_mod_reads_hooks_and_relocated_words(self) -> None:
        mod = cmab.parse_mod(_mod(self.ORIG))
        self.assertEqual(mod["hooks"], [(LIB_LO + FUNC, self.ORIG)])
        self.assertEqual(mod["libs"], [("libtest.so", LIB_LO, LIB_HI)])
        self.assertEqual(mod["words"], [(4, 0, LIB_LO + FUNC + 1)])

    def test_identical_library_is_the_same(self) -> None:
        rows = self.run_check(_elf(b"Hello"))
        self.assertTrue(all(r["same"] for r in rows), rows)
        self.assertIn("f", [r["symbol"] for r in rows if r["record"] == "hook"])

    def test_moved_string_with_equal_text_is_the_same(self) -> None:
        rows = self.run_check(_elf(b"Hello", string_shift=0x20))
        self.assertTrue(all(r["same"] for r in rows), rows)
        word = next(r for r in rows if r["record"].startswith("word"))
        self.assertTrue(any("PC-relative pointer to equal data" in n for n in word["notes"]), word)

    def test_changed_string_is_not_the_same(self) -> None:
        rows = self.run_check(_elf(b"Howdy", string_shift=0x20))
        word = next(r for r in rows if r["record"].startswith("word"))
        self.assertFalse(word["same"], word)

    def test_other_original_bytes_fail_the_hook(self) -> None:
        rows = self.run_check(_elf(b"Hello"), orig=b"\x00\xbf\x00\xbf")
        hook = next(r for r in rows if r["record"] == "hook")
        self.assertFalse(hook["same"], hook)

    def test_changed_callee_is_not_the_same(self) -> None:
        rows = self.run_check(_elf(b"Hello", callee=b"\x02\x20\x70\x47"))
        word = next(r for r in rows if r["record"].startswith("word"))
        self.assertFalse(word["same"], word)

    def test_thumb_branch_decoding(self) -> None:
        img = cmab.Image(_elf(b"Hello"))
        bl = cmab.decode(img, FUNC + 4)
        self.assertEqual((bl["len"], bl["branch"], bl["call"]), (4, CALLEE, True))
        self.assertEqual(cmab.decode(img, FUNC)["lit"], FUNC + 0xC)
        self.assertEqual(cmab.decode(img, FUNC + 2)["add_pc"], 0)
        self.assertTrue(cmab.decode(img, FUNC + 8)["ret"])
        self.assertEqual(cmab.body(img, CALLEE)[:2], (CALLEE, CALLEE + 4))


if __name__ == "__main__":
    unittest.main()
