"""Tests for the init/fini and PLT/GOT table enumerator ``elf_abi_tables`` (E2746).

Every enumeration test runs on a small ELF32 ARM shared object built here, byte
by byte; no firmware byte is involved. The fixture has ``.init`` (with a ``BL``
to the start of ``.text``), a two-word ``.init_array`` (one exact
``.ARM.exidx`` row start and one function inside an inline row, as left by the
linker's duplicate-row elision), a one-word ``.fini_array``, a ``.plt`` with
``PLT0``, one entry behind a Thumb ``bx pc`` stub and one plain entry, and a
``.got`` with the three reserved words, two lazy slots and one ``GLOB_DAT``
word. The last class checks the tracked ledgers and shard grades.
"""
from __future__ import annotations

import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.research import elf_abi_tables as abi  # noqa: E402

try:
    import capstone  # noqa: F401
    HAVE_CAPSTONE = True
except ImportError:  # pragma: no cover
    HAVE_CAPSTONE = False


def thumb_bl(site: int, target: int) -> bytes:
    offset = target - (site + 4)
    sign = 1 if offset < 0 else 0
    j1 = (~((offset >> 23) & 1 ^ sign)) & 1
    j2 = (~((offset >> 22) & 1 ^ sign)) & 1
    hw1 = 0xF000 | (sign << 10) | ((offset >> 12) & 0x3FF)
    hw2 = 0xD000 | (j1 << 13) | (j2 << 11) | ((offset >> 1) & 0x7FF)
    return struct.pack("<HH", hw1, hw2)


def plt_entry(entry: int, slot: int) -> bytes:
    off = slot - (entry + 8)
    return struct.pack("<III", 0xE28FC600 | ((off >> 20) & 0xFF), 0xE28CCA00 | ((off >> 12) & 0xFF), 0xE5BCF000 | (off & 0xFFF))


# Fixture layout: vaddr == file offset, one RWX PT_LOAD.
A = {"dynsym": 0x100, "dynstr": 0x200, "rel.dyn": 0x300, "rel.plt": 0x380, "init": 0x400, "plt": 0x440,
     "text": 0x500, "exidx": 0x600, "init_array": 0x700, "fini_array": 0x708, "dynamic": 0x710, "got": 0x7C0,
     "shstrtab": 0x800, "shdr": 0x900}
TEXT_SIZE = 0x60
PUSH_R7_LR, POP_R7_PC, BX_LR = 0xB580, 0xBD80, 0x4770


def build_fixture(mutate=None) -> bytes:
    """Return the fixture bytes; ``mutate(parts)`` may edit the named parts before assembly."""
    p: dict = {}
    names = b"\0ext_func\0ext_data\0local_def\0unref\0"
    off = {n: names.index(n.encode() + b"\0") for n in ("ext_func", "ext_data", "local_def", "unref")}
    syms = [(0, 0, 0, 0, 0, 0),
            (off["ext_func"], 0, 0, 0x12, 0, 0),           # GLOBAL FUNC UND
            (off["ext_data"], 0, 0, 0x11, 0, 0),           # GLOBAL OBJECT UND
            (off["local_def"], 0x521, 4, 0x12, 0, 8),      # GLOBAL FUNC defined in .text (section index 8)
            (off["unref"], 0, 0, 0x12, 0, 0)]              # GLOBAL FUNC UND, no relocation
    p["dynsym"] = b"".join(struct.pack("<IIIBBH", *s) for s in syms)
    p["dynstr"] = names
    got = A["got"]
    plt0 = A["plt"]
    # .plt: PLT0, Thumb stub + entry 0, entry 1
    e0_stub, e0 = plt0 + 20, plt0 + 24
    e1 = e0 + 12
    p["plt_words"] = [(e0, got + 12), (e1, got + 16)]
    p["rel.plt"] = [(got + 12, 22, 1), (got + 16, 22, 3)]
    p["rel.dyn"] = [(A["init_array"], 23, 0), (A["init_array"] + 4, 23, 0), (A["fini_array"], 23, 0), (got + 20, 21, 2)]
    p["init_array"] = [0x511, 0x531]
    p["fini_array"] = [0x521]
    p["got"] = [A["dynamic"], 0, 0, plt0, plt0, 0]
    p["stub"] = True
    p["exidx"] = [(0x510, 0x80B0B0B0), (0x520, 0x80B0B0B0), (0x540, 1)]
    if mutate:
        mutate(p)

    img = bytearray(0xA00 + 40 * 15)
    img[A["dynsym"]:A["dynsym"] + len(p["dynsym"])] = p["dynsym"]
    img[A["dynstr"]:A["dynstr"] + len(p["dynstr"])] = p["dynstr"]
    for i, (o, t, s) in enumerate(p["rel.dyn"]):
        struct.pack_into("<II", img, A["rel.dyn"] + 8 * i, o, (s << 8) | t)
    for i, (o, t, s) in enumerate(p["rel.plt"]):
        struct.pack_into("<II", img, A["rel.plt"] + 8 * i, o, (s << 8) | t)
    init = struct.pack("<H", 0xB508) + thumb_bl(A["init"] + 2, A["text"]) + struct.pack("<HH", 0xBF00, 0xBD08)
    img[A["init"]:A["init"] + len(init)] = init
    struct.pack_into("<5I", img, plt0, *abi.PLT0_WORDS, (got - (plt0 + 16)) & 0xFFFFFFFF)
    if p["stub"]:
        struct.pack_into("<HH", img, e0_stub, *abi.THUMB_STUB)
    for ent, slot in p["plt_words"]:
        img[ent:ent + 12] = plt_entry(ent, slot)
    t = A["text"]
    struct.pack_into("<H", img, t, BX_LR)                          # 0x500: called from .init
    struct.pack_into("<HH", img, t + 0x10, PUSH_R7_LR, POP_R7_PC)  # 0x510: exidx row
    struct.pack_into("<HH", img, t + 0x20, PUSH_R7_LR, POP_R7_PC)  # 0x520: exidx row (inline)
    struct.pack_into("<HH", img, t + 0x30, PUSH_R7_LR, POP_R7_PC)  # 0x530: no row of its own
    struct.pack_into("<HH", img, t + 0x40, PUSH_R7_LR, POP_R7_PC)  # 0x540: exidx row (cantunwind)
    for i, (fn, w1) in enumerate(p["exidx"]):
        row = A["exidx"] + 8 * i
        struct.pack_into("<II", img, row, (fn - row) & 0x7FFFFFFF, w1)
    struct.pack_into(f"<{len(p['init_array'])}I", img, A["init_array"], *p["init_array"])
    struct.pack_into(f"<{len(p['fini_array'])}I", img, A["fini_array"], *p["fini_array"])
    dyn = [(12, A["init"] | 1), (25, A["init_array"]), (27, 4 * len(p["init_array"])),
           (26, A["fini_array"]), (28, 4 * len(p["fini_array"])), (5, A["dynstr"]), (6, A["dynsym"]),
           (3, got), (2, 8 * len(p["rel.plt"])), (20, 17), (23, A["rel.plt"]),
           (17, A["rel.dyn"]), (18, 8 * len(p["rel.dyn"])), (19, 8), (0x6FFFFFFA, 3), (0, 0)]
    for i, (tag, val) in enumerate(dyn):
        struct.pack_into("<iI", img, A["dynamic"] + 8 * i, tag, val)
    struct.pack_into(f"<{len(p['got'])}I", img, got, *p["got"])
    shstr = b"\0.dynsym\0.dynstr\0.rel.dyn\0.rel.plt\0.init\0.plt\0.text\0.ARM.exidx\0.init_array\0.fini_array\0.dynamic\0.got\0.shstrtab\0"
    img[A["shstrtab"]:A["shstrtab"] + len(shstr)] = shstr

    def nm(s):
        return shstr.index(s.encode() + b"\0")

    secs = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (nm(".dynsym"), 11, 2, A["dynsym"], A["dynsym"], len(p["dynsym"]), 2, 1, 4, 16),
            (nm(".dynstr"), 3, 2, A["dynstr"], A["dynstr"], len(names), 0, 0, 1, 0),
            (nm(".rel.dyn"), 9, 2, A["rel.dyn"], A["rel.dyn"], 8 * len(p["rel.dyn"]), 1, 0, 4, 8),
            (nm(".rel.plt"), 9, 2, A["rel.plt"], A["rel.plt"], 8 * len(p["rel.plt"]), 1, 0, 4, 8),
            (nm(".init"), 1, 6, A["init"], A["init"], len(init), 0, 0, 2, 0),
            (nm(".plt"), 1, 6, plt0, plt0, e1 + 12 - plt0, 0, 0, 4, 4),
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),  # unused slot keeps .text at index 8
            (nm(".text"), 1, 6, A["text"], A["text"], TEXT_SIZE, 0, 0, 4, 0),
            (nm(".ARM.exidx"), 0x70000001, 0x82, A["exidx"], A["exidx"], 8 * len(p["exidx"]), 8, 0, 4, 0),
            (nm(".init_array"), 14, 3, A["init_array"], A["init_array"], 4 * len(p["init_array"]), 0, 0, 4, 0),
            (nm(".fini_array"), 15, 3, A["fini_array"], A["fini_array"], 4 * len(p["fini_array"]), 0, 0, 4, 0),
            (nm(".dynamic"), 6, 3, A["dynamic"], A["dynamic"], 8 * len(dyn), 2, 0, 4, 8),
            (nm(".got"), 1, 3, got, got, 4 * len(p["got"]), 0, 0, 4, 4),
            (nm(".shstrtab"), 3, 0, 0, A["shstrtab"], len(shstr), 0, 0, 1, 0)]
    for i, s in enumerate(secs):
        struct.pack_into("<10I", img, A["shdr"] + 40 * i, *s)
    hdr = b"\x7fELF\x01\x01\x01" + bytes(9)
    img[0:16] = hdr
    struct.pack_into("<HHIIIIIHHHHHH", img, 16, 3, 40, 1, 0, 0x34, A["shdr"], 0x05000002, 52, 32, 1, 40, len(secs), len(secs) - 1)
    struct.pack_into("<8I", img, 0x34, 1, 0, 0, 0, len(img), len(img), 7, 0x1000)
    return bytes(img)


PROVIDERS = {"providers": {"ext_data": "libc.so.6", "ext_func": "libc.so.6", "unref": None}}


def failed(ledger) -> list[str]:
    return sorted(c["id"] for c in ledger["checks"] if not c["pass"])


@unittest.skipUnless(HAVE_CAPSTONE, "capstone not installed")
class FixtureTests(unittest.TestCase):
    def test_clean_fixture_passes_every_check(self):
        led = abi.build(build_fixture(), "fixture.so", PROVIDERS)
        self.assertEqual(failed(led), [])
        self.assertTrue(led["all_checks_pass"])
        ia = led["init"]["init_array"]
        self.assertEqual(ia["count"], 2)
        self.assertEqual(ia["relocation_types"], {"R_ARM_RELATIVE": 2})
        self.assertEqual(ia["function_start_witness"], {"elided-inline-row": 1, "exidx-row-start": 1})
        self.assertEqual([e["target"] for e in ia["entries"]], ["0x00000511", "0x00000531"])
        self.assertEqual(led["init"]["fini_array"]["count"], 1)
        call = led["init"]["dt_init"]["direct_calls"][0]
        self.assertEqual((call["bl_target"], call["function_start"], call["before_first_exidx_row"]),
                         ("0x00000500", "direct-bl", True))
        plt = led["plt"]
        self.assertEqual((plt["count"], plt["thumb_stubs"]), (2, 1))
        e0, e1 = plt["entries"]
        self.assertEqual((e0["symbol"], e0["got_slot"], e0["thumb_stub"], e0["plt_entry"], e0["provider"]),
                         ("ext_func", "0x000007cc", "0x00000454", "0x00000458", "libc.so.6"))
        self.assertEqual((e1["symbol"], e1["defined"], e1["definition"], e1["thumb_stub"]),
                         ("local_def", True, "0x00000521", None))
        self.assertEqual(e0["initial_got"], "0x00000440")
        self.assertEqual(plt["got"]["GOT0"], "0x00000710")
        imp = led["imports"]
        self.assertEqual((imp["undefined_global_weak"], imp["with_jump_slot"], imp["jump_slots_on_defined_symbols"]), (3, 1, 1))
        self.assertEqual(imp["rel_dyn_only_by_type"], {"R_ARM_GLOB_DAT": 1})
        self.assertEqual(imp["no_relocation"], ["unref"])
        self.assertEqual(imp["without_provider"], 1)
        self.assertEqual(imp["without_provider_with_jump_slot"], [])

    def test_ledger_is_deterministic_json(self):
        a = abi.dump(abi.build(build_fixture(), "fixture.so", PROVIDERS))
        b = abi.dump(abi.build(build_fixture(), "fixture.so", PROVIDERS))
        self.assertEqual(a, b)
        self.assertEqual(json.loads(a)["schema"], abi.SCHEMA)

    def test_plt_relocation_type_must_be_jump_slot(self):
        def m(p):
            p["rel.plt"][1] = (p["rel.plt"][1][0], 21, 3)
        self.assertIn("plt.all-jump-slot", failed(abi.build(build_fixture(m), "f")))

    def test_slot_order_must_follow_relocation_order(self):
        def m(p):
            p["rel.plt"].reverse()
        f = failed(abi.build(build_fixture(m), "f"))
        self.assertIn("plt.slot-n-at-pltgot+12+4n", f)
        self.assertIn("plt.entry-n-loads-slot-n", f)

    def test_plt_entry_must_load_its_slot(self):
        def m(p):
            p["plt_words"][1] = (p["plt_words"][1][0], A["got"] + 20)
        self.assertEqual(failed(abi.build(build_fixture(m), "f")), ["plt.entry-n-loads-slot-n"])

    def test_initial_got_word_must_be_plt0(self):
        def m(p):
            p["got"][4] = 0x500
        self.assertEqual(failed(abi.build(build_fixture(m), "f")), ["plt.initial-got-is-plt0"])

    def test_reserved_got_words(self):
        def m(p):
            p["got"][2] = 0x1234
        self.assertEqual(failed(abi.build(build_fixture(m), "f")), ["got.reserved-words"])

    def test_init_target_inside_a_function_body_is_rejected(self):
        def m(p):
            p["init_array"][1] = 0x523  # second halfword of the 0x520 body
        self.assertEqual(failed(abi.build(build_fixture(m), "f")), ["init_array.targets-are-function-starts"])

    def test_init_target_needs_thumb_bit(self):
        def m(p):
            p["init_array"][0] = 0x510
        self.assertIn("init_array.targets-thumb-in-text", failed(abi.build(build_fixture(m), "f")))

    def test_elided_row_needs_inline_covering_entry(self):
        def m(p):
            p["exidx"][1] = (0x520, 1)  # EXIDX_CANTUNWIND rows are not taken as elided inline rows
        self.assertEqual(failed(abi.build(build_fixture(m), "f")), ["init_array.targets-are-function-starts"])

    def test_init_word_without_relocation_is_rejected(self):
        def m(p):
            p["rel.dyn"] = [r for r in p["rel.dyn"] if r[0] != A["init_array"] + 4]
        f = failed(abi.build(build_fixture(m), "f"))
        self.assertIn("init_array.one-resolvable-relocation-per-word", f)

    def test_missing_thumb_stub_changes_decomposition(self):
        def m(p):
            p["stub"] = False
        self.assertIn("plt.decomposes-exactly", failed(abi.build(build_fixture(m), "f")))

    def test_providers_must_match_undefined_symbols(self):
        prov = {"providers": {"ext_func": "libc.so.6"}}
        self.assertIn("imports.match-e2741", failed(abi.build(build_fixture(), "f", prov)))

    def test_capstone_cross_decoder_handles_rotated_immediates(self):
        # 0xE28CCA6C prints as "add ip, ip, #108, #20" (two immediates); value 0x6C000.
        code = struct.pack("<III", 0xE28FC612, 0xE28CCA6C, 0xE5BCFFFC)
        self.assertEqual(abi.capstone_plt_entry(code, 0xFD6C8), abi.decode_plt_entry(struct.unpack("<3I", code), 0xFD6C8))


class TrackedLedgerTests(unittest.TestCase):
    MAPS = {"libmpr": ("docs/libmpr-map", "M1A_elf_abi_osal_log.json", 711),
            "libobj": ("docs/libobj-map", "O1A_elf_abi_defroot.json", 269)}

    def load(self, key):
        d, shard, _n = self.MAPS[key]
        led = json.loads((ROOT / d / "abi-tables.json").read_text())
        den = json.loads((ROOT / d / "denominators.json").read_text())
        items = {i["id"]: i for i in json.loads((ROOT / d / "shards" / shard).read_text())["abi_items"]}
        return led, den, items

    def test_ledgers_identity_and_counts(self):
        for key, (_d, _s, n) in self.MAPS.items():
            led, den, _items = self.load(key)
            self.assertEqual(led["schema"], abi.SCHEMA)
            self.assertEqual(led["image_sha256"], den["image_sha256"])
            self.assertTrue(led["all_checks_pass"], key)
            self.assertEqual(led["init"]["init_array"]["count"], n)
            self.assertEqual(len(led["init"]["init_array"]["entries"]), n)
            self.assertEqual(len(led["plt"]["entries"]), led["plt"]["count"])
            self.assertEqual(led["plt"]["count"] * 8, led["dynamic"]["DT_PLTRELSZ"])
            self.assertEqual(led["imports"]["undefined_global_weak"], den["import_count"])
            self.assertEqual(led["loader"]["sha256"], abi.LD_SHA256)
            self.assertEqual(led["loader"]["soname"], abi.LD_SONAME)
            self.assertTrue(led["loader"]["call_init_replay"]["order_equals_dt_init_then_init_array"])
            self.assertTrue(led["loader"]["plt_replay"]["all_ok"])

    def test_grades_follow_the_ledgers(self):
        for key in self.MAPS:
            led, _den, items = self.load(key)
            init_item, plt_item = items["init-array-ctors"], items["plt-rel-plt-abi"]
            self.assertEqual(init_item["evidence"], ["E2746"])
            self.assertIn("E2746", plt_item["evidence"])
            self.assertEqual(init_item["state"], "SPEC_READY")
            resolved = (
                led["imports"]["without_provider"] == 0
                and not led["imports"]["without_provider_with_jump_slot"]
            ) or "E8518:O1A:plt-providers" in plt_item["evidence"] \
                or "E2752:M1A:process-scope" in plt_item["evidence"]
            self.assertEqual(plt_item["state"], "SPEC_READY" if resolved else "DECOMPILED", key)


if __name__ == "__main__":
    unittest.main()
