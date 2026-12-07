"""Tests for the ELF32 shared-object adapter of the Thumb-2 leaf tools (E2743).

Every test runs on a small ELF32 ARM shared object built here, byte by byte,
from functions written for the test; no firmware byte is involved. The first
test decodes the fixture functions again and compares them with the listing
they were written from. The last class checks the tracked ledgers and shards
for the rules that need no firmware.
"""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.research import elf_leaf_specs as specs  # noqa: E402
from tools.research import thumb_leaf_contract as leaf  # noqa: E402

try:
    import unicorn  # noqa: F401
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False

# vaddr: (hex bytes, listing). Code lives in PT_LOAD[0] at file offset == vaddr.
FUNCTIONS = {
    0x100: ("80b5406880bd", "push {r7, lr}; ldr r0, [r0, #4]; pop {r7, pc}"),
    0x108: ("00487047", "ldr r0, [pc, #0]; bx lr"),          # literal word at 0x10c
    0x110: ("00487047", "ldr r0, [pc, #0]; bx lr"),          # literal word at 0x114, relocated
    0x118: ("01a07047", "adr r0, #4; bx lr"),
    0x11C: ("80b5884780bd", "push {r7, lr}; blx r1; pop {r7, pc}"),
    0x128: ("01607047", "str r1, [r0]; bx lr"),
}
LITERALS = {0x10C: 0x12345678, 0x114: 0x00000400}
RELOCATED = 0x114
DATA_OFFSET, DATA_VADDR, DATA_FILESZ, DATA_MEMSZ = 0x400, 0x1400, 0x40, 0x80
# (name, st_value, st_size): the getter has two names (C1/C2 style), 0x124 is A32,
# 0x12c has no size, and the setter's export item is DECOMPILED in the map.
SYMBOLS = [
    ("getter_C1", 0x101, 6), ("getter_C2", 0x101, 6), ("literal_const", 0x109, 8),
    ("relocated_const", 0x111, 8), ("pc_value", 0x119, 4), ("caller", 0x11D, 6),
    ("arm_mode", 0x124, 4), ("no_size", 0x12D, 0), ("setter", 0x129, 4),
    ("getter_C1", 0x101, 6),  # a duplicate name: the indexers keep the first
]


def build_elf() -> bytes:
    image = bytearray(0x500)
    for va, (hexbytes, _listing) in FUNCTIONS.items():
        code = bytes.fromhex(hexbytes)
        image[va:va + len(code)] = code
    for va, word in LITERALS.items():
        struct.pack_into("<I", image, va, word)
    struct.pack_into("<I", image, 0x124, 0xE12FFF1E)  # bx lr (A32)
    # .dynstr / .dynsym
    dynstr = bytearray(b"\0")
    names = {}
    for name, _value, _size in SYMBOLS:
        if name not in names:
            names[name] = len(dynstr)
            dynstr += name.encode() + b"\0"
    dynsym = bytearray(16)
    for name, value, size in SYMBOLS:
        dynsym += struct.pack("<IIIBBH", names[name], value, size, 0x12, 0, 1)
    dynsym_off, dynstr_off, rel_off, shstr_off = 0x140, 0x240, 0x2C0, 0x2D0
    image[dynsym_off:dynsym_off + len(dynsym)] = dynsym
    image[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    image[rel_off:rel_off + 8] = struct.pack("<II", RELOCATED, 0x17)  # R_ARM_RELATIVE
    shstr = b"\0.dynsym\0.dynstr\0.shstrtab\0"
    image[shstr_off:shstr_off + len(shstr)] = shstr
    # .dynamic in PT_LOAD[1]
    dynamic = b"".join(struct.pack("<II", tag, value) for tag, value in (
        (specs.DT_REL, rel_off), (specs.DT_RELSZ, 8), (specs.DT_RELENT, 8),
        (specs.DT_TEXTREL, 0), (specs.DT_NULL, 0)))
    image[DATA_OFFSET:DATA_OFFSET + len(dynamic)] = dynamic
    # section headers
    shoff = 0x440
    sections = [(0, 0, 0, 0, 0, 0), (1, 11, dynsym_off, dynsym_off, len(dynsym), 16),
                (9, 3, dynstr_off, dynstr_off, len(dynstr), 0),
                (17, 3, 0, shstr_off, len(shstr), 0)]
    for index, (name, kind, addr, offset, size, entsize) in enumerate(sections):
        struct.pack_into("<10I", image, shoff + 40 * index, name, kind, 0, addr, offset, size,
                         2 if kind == 11 else 0, 0, 4, entsize)
    # program headers
    phoff = 0x34
    phdrs = [(specs.PT_LOAD, 0, 0, 0, 0x300, 0x300, 5, 0x1000),
             (specs.PT_LOAD, DATA_OFFSET, DATA_VADDR, DATA_VADDR, DATA_FILESZ, DATA_MEMSZ, 6, 0x1000),
             (specs.PT_DYNAMIC, DATA_OFFSET, DATA_VADDR, DATA_VADDR, len(dynamic), len(dynamic), 6, 4)]
    for index, phdr in enumerate(phdrs):
        struct.pack_into("<8I", image, phoff + 32 * index, *phdr)
    header = b"\x7fELF\x01\x01\x01" + bytes(9)
    header += struct.pack("<HHIIIIIHHHHHH", 3, 40, 1, 0, phoff, shoff, 0x05000000, 52, 32,
                          len(phdrs), 40, len(sections), 3)
    image[:52] = header
    return bytes(image)


def states(**override) -> dict:
    out = {name: ("T1", "LOCATED") for name, _value, _size in SYMBOLS}
    out.update(override)
    return out


class FixtureListing(unittest.TestCase):
    def test_fixture_functions_decode_to_their_listing(self) -> None:
        from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        for va, (hexbytes, listing) in FUNCTIONS.items():
            text = "; ".join(f"{i.mnemonic} {i.op_str}".strip()
                             for i in md.disasm(bytes.fromhex(hexbytes), va))
            self.assertEqual(text, listing, f"{va:#x}")


class ElfImageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.data = build_elf()
        self.image = specs.ElfImage(self.data)

    def test_segments_are_mapped_at_their_vaddr(self) -> None:
        self.assertEqual([seg.label for seg in self.image.segments],
                         ["PT_LOAD[0] r-x", "PT_LOAD[1] rw-"])
        self.assertEqual(self.image.read(0x100, 2), bytes.fromhex("80b5"))
        self.assertEqual(self.image.read(DATA_VADDR, 4), struct.pack("<I", specs.DT_REL))

    def test_bss_and_gaps_are_not_readable(self) -> None:
        for address in (DATA_VADDR + DATA_FILESZ, 0x300, 0x2FE):
            with self.assertRaises(leaf.Reject) as caught:
                self.image.read(address, 4)
            self.assertEqual(caught.exception.reason, "outside-image")

    def test_dynamic_relocations_and_textrel(self) -> None:
        self.assertTrue(self.image.text_relocations)
        self.assertEqual(self.image.relocations, frozenset(range(RELOCATED, RELOCATED + 4)))
        self.assertTrue(self.image.relocated(RELOCATED + 2, 4))
        self.assertFalse(self.image.relocated(0x10C, 4))

    def test_entries_follow_the_indexers_export_rules(self) -> None:
        entries = {entry.va: entry for entry in specs.exported_entries(self.data)}
        self.assertEqual(entries[0x100].symbols, ("getter_C1", "getter_C2"))
        self.assertTrue(entries[0x100].thumb)
        self.assertFalse(entries[0x124].thumb)
        self.assertEqual(entries[0x12C].size, 0)
        self.assertEqual(len(entries), 8)

    def test_not_an_arm_elf(self) -> None:
        data = bytearray(self.data)
        struct.pack_into("<H", data, 18, 3)
        with self.assertRaises(ValueError):
            specs.ElfImage(bytes(data))


class ExamineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = build_elf()
        cls.image = specs.ElfImage(cls.data)
        cls.entries = {entry.va: entry for entry in specs.exported_entries(cls.data)}

    def examine(self, va: int, **override) -> dict:
        return specs.examine(self.image, self.entries[va], states(**override))

    def test_static_rejections(self) -> None:
        self.assertEqual(self.examine(0x11C)["reason"], "call")
        self.assertEqual(self.examine(0x124)["reason"], "not-thumb")
        self.assertEqual(self.examine(0x12C)["reason"], "no-symbol-size")

    def test_load_base_dependent_value_is_rejected(self) -> None:
        row = self.examine(0x118)
        self.assertEqual(row["reason"], "load-base-dependent")

    def test_relocated_literal_is_rejected(self) -> None:
        self.assertEqual(self.examine(0x110)["reason"], "relocated-literal")

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_getter_with_two_names_is_proven(self) -> None:
        row = self.examine(0x100)
        self.assertEqual(row["status"], "proven", row)
        self.assertEqual(row["symbols"], ["getter_C1", "getter_C2"])
        self.assertEqual(row["shape"], "getter")
        self.assertIn("ret r0=u32[r0+4]", row["contract"])
        self.assertEqual(row["segment"], "PT_LOAD[0] r-x")

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_unrelocated_literal_is_part_of_the_contract(self) -> None:
        row = self.examine(0x108)
        self.assertEqual(row["status"], "proven", row)
        self.assertIn("0x12345678", row["contract"])
        self.assertEqual(row["literal_words"], 1)

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_proven_item_that_is_not_located_is_not_admitted(self) -> None:
        row = self.examine(0x128, setter=("T1", "DECOMPILED"))
        self.assertEqual(row["reason"], "proven-but-export-not-located")
        self.assertEqual(self.examine(0x128)["status"], "proven")

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_examination_is_repeatable(self) -> None:
        self.assertEqual(self.examine(0x100)["receipt_sha256"],
                         self.examine(0x100)["receipt_sha256"])


@unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
class LedgerAndApplyTests(unittest.TestCase):
    def setUp(self) -> None:
        data = build_elf()
        image = specs.ElfImage(data)
        entries = specs.exported_entries(data)
        rows = specs.mark_overlaps(image, [specs.examine(image, entry, states())
                                           for entry in entries])
        self.records = [specs.ledger_record(row) for row in rows if row["status"] == "proven"]
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write_map(self, decompiled: int = 0) -> Path:
        exports = [{"symbol": name, "vaddr": f"{value & ~1:#010x}", "size": size,
                    "cpp_class": "", "state": "LOCATED", "evidence": []}
                   for name, value, size in SYMBOLS[:-1]]
        shard = {"domain": "T1", "exports": exports,
                 "functions": {"total": 8, "unmapped": 0, "located": 8 - decompiled,
                               "decompiled": decompiled, "spec_ready": 0,
                               "sample_entries": [], "states": {}}}
        (self.root / "shards").mkdir(exist_ok=True)
        (self.root / "shards" / "T1_test.json").write_text(json.dumps(shard), encoding="utf-8")
        database = self.root / "map.sqlite"
        connection = sqlite3.connect(database)
        connection.execute("CREATE TABLE functions (vaddr INTEGER PRIMARY KEY, name TEXT, "
                           "domain TEXT NOT NULL)")
        seen: dict[int, str] = {}
        for name, value, _size in SYMBOLS:
            seen.setdefault(value & ~1, name)
        connection.executemany("INSERT INTO functions VALUES (?, ?, 'T1')",
                               sorted(seen.items()))
        connection.commit()
        connection.close()
        return database

    def shard(self) -> dict:
        return json.loads((self.root / "shards" / "T1_test.json").read_text(encoding="utf-8"))

    def test_ledger_holds_the_three_proven_addresses(self) -> None:
        self.assertEqual([record["va"] for record in self.records],
                         ["0x00000100", "0x00000108", "0x00000128"])
        self.assertEqual(specs.check_ledger(self.records), {"T1": 3})
        self.assertEqual(self.records[0]["entry_witness"],
                         {"kind": "dynsym-export", "st_value": "0x00000101",
                          "symbols": ["getter_C1", "getter_C2"]})

    def test_check_ledger_rejects_disorder_and_long_contracts(self) -> None:
        with self.assertRaises(ValueError):
            specs.check_ledger(list(reversed(self.records)))
        bad = dict(self.records[0], contract="x" * (specs.MAX_CONTRACT + 1))
        with self.assertRaises(ValueError):
            specs.check_ledger([bad])

    def test_apply_moves_items_and_function_rows_once(self) -> None:
        database = self.write_map()
        library = specs.LIBRARIES["libobj"]
        report = specs.apply(library, self.records, self.root, database)
        self.assertEqual(report["T1"], {"exports": 4, "function_rows": 3,
                                        "function_rows_left": 0})
        shard = self.shard()
        moved = {item["symbol"] for item in shard["exports"] if item["state"] == "SPEC_READY"}
        self.assertEqual(moved, {"getter_C1", "getter_C2", "literal_const", "setter"})
        self.assertTrue(all(item["evidence"] == ["E2743"] for item in shard["exports"]
                            if item["state"] == "SPEC_READY"))
        self.assertEqual((shard["functions"]["located"], shard["functions"]["spec_ready"]), (5, 3))
        again = specs.apply(library, self.records, self.root, database)
        self.assertEqual(again["T1"]["exports"], 0)
        self.assertEqual(self.shard(), shard)

    def test_function_rows_stay_when_their_split_is_not_known(self) -> None:
        database = self.write_map(decompiled=1)
        report = specs.apply(specs.LIBRARIES["libobj"], self.records, self.root, database)
        self.assertEqual(report["T1"]["function_rows"], 0)
        self.assertEqual(report["T1"]["function_rows_left"], 3)
        self.assertEqual(self.shard()["functions"]["spec_ready"], 0)

    def test_apply_refuses_an_item_that_is_not_located(self) -> None:
        database = self.write_map()
        path = self.root / "shards" / "T1_test.json"
        shard = self.shard()
        shard["exports"][-1]["state"] = "DECOMPILED"
        path.write_text(json.dumps(shard), encoding="utf-8")
        with self.assertRaises(SystemExit):
            specs.apply(specs.LIBRARIES["libobj"], self.records, self.root, database)


class TrackedLedgers(unittest.TestCase):
    """Rules on the tracked ledgers and shards that need no firmware."""

    def test_ledgers_agree_with_the_shards(self) -> None:
        for library in specs.LIBRARIES.values():
            map_dir = ROOT / library.map_dir
            ledger = map_dir / "leaf-functions.jsonl"
            if not ledger.is_file():
                continue
            with self.subTest(library=library.name):
                records = specs.read_ledger(ledger)
                by_shard = specs.check_ledger(records)
                graded = {}
                spec_rows = {}
                for path in sorted((map_dir / "shards").glob("*.json")):
                    shard = json.loads(path.read_text(encoding="utf-8"))
                    spec_rows[shard["domain"]] = shard["functions"]["spec_ready"]
                    for item in shard["exports"]:
                        if specs.EVIDENCE in item["evidence"]:
                            self.assertEqual(item["state"], specs.STATE)
                            graded[item["symbol"]] = (shard["domain"], item["vaddr"])
                expected = {name: (record["shard"], record["va"]) for record in records
                            for name in record["entry_witness"]["symbols"]}
                self.assertEqual(graded, expected)
                for shard_id, count in by_shard.items():
                    self.assertGreaterEqual(spec_rows[shard_id], count)


if __name__ == "__main__":
    unittest.main()
