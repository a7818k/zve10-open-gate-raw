"""Tests for the internal-row leaf entries and the call-DAG levels on ELF32 shared objects (E2745).

Every test runs on a small ELF32 ARM shared object built here, byte by byte;
no firmware byte is involved. The fixture has three exported functions, six
internal (.ARM.exidx-only) rows, two ``R_ARM_RELATIVE`` Thumb pointers and a
``.plt``. The last class checks the tracked ledgers and shards for the rules
that need no firmware.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.research import elf_dag_specs as dagspecs  # noqa: E402
from tools.research import elf_leaf_specs as specs  # noqa: E402

try:
    import unicorn  # noqa: F401
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False


def bl(site: int, target: int, exchange: bool = False) -> bytes:
    """Thumb-2 ``BL``/``BLX`` immediate at ``site``."""
    base = (site + 4) & ~3 if exchange else site + 4
    offset = target - base
    sign = 1 if offset < 0 else 0
    j1 = (~((offset >> 23) & 1 ^ sign)) & 1
    j2 = (~((offset >> 22) & 1 ^ sign)) & 1
    hw1 = 0xF000 | (sign << 10) | ((offset >> 12) & 0x3FF)
    low = (offset >> 1) & (0x7FE if exchange else 0x7FF)
    hw2 = (0xC000 if exchange else 0xD000) | (j1 << 13) | (j2 << 11) | low
    return struct.pack("<HH", hw1, hw2)


PUSH, POP = bytes.fromhex("80b5"), bytes.fromhex("80bd")
PLT = 0x0C0
# vaddr: (bytes, listing, row name or None for an internal row)
CODE = {
    0x100: (PUSH + bl(0x102, 0x120) + POP, "push {r7, lr}; bl #0x120; pop {r7, pc}", "f_export"),
    0x120: (bytes.fromhex("40687047"), "ldr r0, [r0, #4]; bx lr", None),       # leaf, BL from export
    0x128: (bytes.fromhex("01607047"), "str r1, [r0]; bx lr", None),           # leaf, pointer only
    0x130: (PUSH + bl(0x132, 0x140) + POP, "push {r7, lr}; bl #0x140; pop {r7, pc}", None),
    0x140: (bytes.fromhex("01207047"), "movs r0, #1; bx lr", None),            # leaf, BL from 0x130
    0x148: (PUSH + bl(0x14A, 0x150) + POP, "push {r7, lr}; bl #0x150; pop {r7, pc}", None),
    0x150: (bytes.fromhex("40687047"), "ldr r0, [r0, #4]; bx lr", None),       # leaf, BL from 0x148
    0x160: (PUSH + bl(0x162, 0x148) + POP, "push {r7, lr}; bl #0x148; pop {r7, pc}", "g_export"),
    0x170: (PUSH + bl(0x172, PLT, True) + POP, "push {r7, lr}; blx #0xc0; pop {r7, pc}", "h_export"),
}
POINTERS = {0x1440: 0x129, 0x1444: 0x131}   # R_ARM_RELATIVE words: Thumb pointers to 0x128, 0x130
TEXT = (0x100, 0x180)
DATA_OFFSET, DATA_VADDR, DATA_FILESZ = 0x400, 0x1400, 0x60


def build_elf() -> bytes:
    image = bytearray(0x600)
    for va, (code, _listing, _name) in CODE.items():
        image[va:va + len(code)] = code
    image[PLT:PLT + 12] = bytes.fromhex("00c68fe200ca8ce2f4ffbce5")  # an A32 PLT entry
    symbols = [(name, va | 1, len(code)) for va, (code, _l, name) in CODE.items() if name]
    dynstr = bytearray(b"\0")
    offsets = {}
    for name, _value, _size in symbols:
        offsets[name] = len(dynstr)
        dynstr += name.encode() + b"\0"
    dynsym = bytearray(16)
    for name, value, size in symbols:
        dynsym += struct.pack("<IIIBBH", offsets[name], value, size, 0x12, 0, 1)
    dynsym_off, dynstr_off, rel_off, shstr_off = 0x200, 0x280, 0x2C0, 0x2E0
    image[dynsym_off:dynsym_off + len(dynsym)] = dynsym
    image[dynstr_off:dynstr_off + len(dynstr)] = dynstr
    rels = b"".join(struct.pack("<II", place, specs.R_ARM_RELATIVE) for place in POINTERS)
    image[rel_off:rel_off + len(rels)] = rels
    shstr = b"\0.dynsym\0.dynstr\0.shstrtab\0.text\0.plt\0"
    image[shstr_off:shstr_off + len(shstr)] = shstr
    dynamic = b"".join(struct.pack("<II", tag, value) for tag, value in (
        (specs.DT_REL, rel_off), (specs.DT_RELSZ, len(rels)), (specs.DT_RELENT, 8),
        (specs.DT_TEXTREL, 0), (specs.DT_NULL, 0)))
    image[DATA_OFFSET:DATA_OFFSET + len(dynamic)] = dynamic
    for place, value in POINTERS.items():
        struct.pack_into("<I", image, DATA_OFFSET + place - DATA_VADDR, value)
    shoff = 0x480
    sections = [(0, 0, 0, 0, 0, 0), (1, 11, dynsym_off, dynsym_off, len(dynsym), 16),
                (9, 3, dynstr_off, dynstr_off, len(dynstr), 0),
                (17, 3, 0, shstr_off, len(shstr), 0),
                (27, 1, TEXT[0], TEXT[0], TEXT[1] - TEXT[0], 0),
                (33, 1, PLT, PLT, 0x20, 0)]
    for index, (name, kind, addr, offset, size, entsize) in enumerate(sections):
        struct.pack_into("<10I", image, shoff + 40 * index, name, kind, 0, addr, offset, size,
                         2 if kind == 11 else 0, 0, 4, entsize)
    phoff = 0x34
    phdrs = [(specs.PT_LOAD, 0, 0, 0, 0x380, 0x380, 5, 0x1000),
             (specs.PT_LOAD, DATA_OFFSET, DATA_VADDR, DATA_VADDR, DATA_FILESZ, 0x80, 6, 0x1000),
             (specs.PT_DYNAMIC, DATA_OFFSET, DATA_VADDR, DATA_VADDR, len(dynamic), len(dynamic),
              6, 4)]
    for index, phdr in enumerate(phdrs):
        struct.pack_into("<8I", image, phoff + 32 * index, *phdr)
    header = b"\x7fELF\x01\x01\x01" + bytes(9)
    header += struct.pack("<HHIIIIIHHHHHH", 3, 40, 1, 0, phoff, shoff, 0x05000000, 52, 32,
                          len(phdrs), 40, len(sections), 3)
    image[:52] = header
    return bytes(image)


def write_index(path: Path, sha: str) -> None:
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    connection.execute("CREATE TABLE functions (vaddr INTEGER PRIMARY KEY, name TEXT, "
                       "domain TEXT NOT NULL)")
    connection.execute("INSERT INTO meta VALUES ('image_sha256', ?)", (sha,))
    connection.executemany("INSERT INTO functions VALUES (?, ?, ?)",
                           [(va, name, "T1" if name else "T9R")
                            for va, (_c, _l, name) in CODE.items()])
    connection.commit()
    connection.close()


class Fixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        cls.data = build_elf()
        cls.sha = hashlib.sha256(cls.data).hexdigest()
        cls.library = specs.Library("libtest", cls.sha, cls.root, "map.sqlite")
        cls.database = cls.root / "map.sqlite"
        write_index(cls.database, cls.sha)
        cls.image = specs.ElfImage(cls.data)
        cls.index = specs.RowIndex(cls.library, cls.data, cls.database)
        cls.witnesses, cls.stats = specs.thumb_closure(cls.image, cls.index)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()


class FixtureListing(unittest.TestCase):
    def test_fixture_functions_decode_to_their_listing(self) -> None:
        from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        for va, (code, listing, _name) in CODE.items():
            text = "; ".join(f"{i.mnemonic} {i.op_str}".strip() for i in md.disasm(code, va))
            self.assertEqual(text, listing, f"{va:#x}")


class RowsAndWitnesses(Fixture):
    def test_extents_follow_symbol_size_or_next_row(self) -> None:
        self.assertEqual(self.index.extent(0x100), 8)       # st_size
        self.assertEqual(self.index.extent(0x120), 8)       # next row 0x128
        self.assertEqual(self.index.extent(0x150), 0x10)    # next row 0x160
        self.assertTrue(self.index.internal(0x130))
        self.assertFalse(self.index.internal(0x100))

    def test_relative_thumb_pointers(self) -> None:
        self.assertEqual(self.image.thumb_pointers(), {0x128: 0x1440, 0x130: 0x1444})

    def test_bl_witnesses_come_from_thumb_known_callers(self) -> None:
        w = self.witnesses
        self.assertEqual(w[0x120], {"kind": "direct-bl", "site": "0x00000102",
                                    "caller": "0x00000100", "caller_thumb": "dynsym-export",
                                    "caller_level": 0})
        self.assertEqual(w[0x140]["caller_thumb"], "relative-thumb-pointer")
        self.assertEqual(w[0x148]["caller"], "0x00000160")
        self.assertEqual((w[0x150]["caller"], w[0x150]["caller_thumb"], w[0x150]["caller_level"]),
                         ("0x00000148", "direct-bl", 1))
        # A pointer alone is not an entry witness, and BLX into the PLT is never one.
        self.assertNotIn(0x128, w)
        self.assertNotIn(0x130, w)
        self.assertEqual(self.stats["relative-thumb-pointer level 0"], 2)

    def test_cited_addresses(self) -> None:
        text = "see 0x122, 00000150 and 0x1000; sha 0123456789abcdef0123; 1234567"
        self.assertEqual(specs.cited_code_addresses([text], 0x100, 0x180), [0x122, 0x150])
        self.assertTrue(specs.range_cited([0x122], 0x120, 0x128))
        self.assertFalse(specs.range_cited([0x122], 0x128, 0x130))


@unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
class InternalLeaves(Fixture):
    def examine(self, va: int, cited=()) -> dict:
        return specs.examine_internal(self.image, self.index, self.witnesses, list(cited), va)

    def test_witnessed_leaf_is_proven(self) -> None:
        row = self.examine(0x120)
        self.assertEqual(row["status"], "proven", row)
        self.assertIn("ret r0=u32[r0+4]", row["contract"])
        record = specs.internal_ledger_record(row)
        self.assertEqual(specs.check_internal_ledger([record]), {"T9R": 1})
        self.assertEqual(record["origins"], ["arm-exidx"])

    def test_rejections(self) -> None:
        self.assertEqual(self.examine(0x128)["reason"], "proven-but-no-direct-call-witness")
        self.assertEqual(self.examine(0x130)["reason"], "call")
        self.assertEqual(self.examine(0x120, cited=[0x124])["reason"], "proven-but-already-cited")
        self.assertEqual(self.examine(0x100)["reason"], "exported-row")

    def test_overlap_with_a_recorded_body_is_rejected(self) -> None:
        rows = [self.examine(0x120)]
        rows = specs.mark_internal_overlaps(self.image, rows, {0x122})
        self.assertEqual(rows[0]["reason"], "proven-but-body-overlaps-another-row")


@unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
class CallDag(Fixture):
    def context(self) -> dagspecs.Context:
        states = {"f_export": ("T1", "LOCATED"), "g_export": ("T1", "LOCATED"),
                  "h_export": ("T1", "LOCATED")}
        return dagspecs.Context(self.library, self.data, self.database, self.witnesses, [], states)

    def test_levels(self) -> None:
        ctx = self.context()
        level0 = dagspecs.Proven({0x120: 8, 0x140: 8, 0x150: 0x10})
        row = dagspecs.examine(ctx, level0, 0x100)
        self.assertEqual(row["status"], "proven", row)
        self.assertEqual(row["callees"], ["0x00000120"])
        self.assertEqual(row["entry_witness"]["kind"], "dynsym-export")
        self.assertEqual(dagspecs.examine(ctx, level0, 0x148)["status"], "proven")
        self.assertEqual(dagspecs.examine(ctx, level0, 0x160)["reason"], "callee-not-proven")
        level1 = dagspecs.Proven({**level0.extents, 0x148: 8})
        row = dagspecs.examine(ctx, level1, 0x160)
        self.assertEqual(row["status"], "proven", row)
        self.assertEqual(row["callees"], ["0x00000148", "0x00000150"])
        self.assertEqual(row["max_call_depth"], 2)
        row["level"] = 2
        records = [dict(dagspecs.ledger_record(row))]
        self.assertEqual(dagspecs.check_ledger(records, {0x120: 8, 0x150: 0x10,
                                                         0x148: 0}), {"T1": 1})

    def test_plt_call_and_missing_witness(self) -> None:
        ctx = self.context()
        level0 = dagspecs.Proven({0x120: 8, 0x140: 8, 0x150: 0x10})
        self.assertEqual(dagspecs.examine(ctx, level0, 0x170)["reason"], "plt-call")
        self.assertEqual(dagspecs.examine(ctx, level0, 0x130)["reason"], "no-direct-call-witness")
        self.assertEqual(dagspecs.examine(ctx, level0, 0x120)["reason"], "pure-leaf")

    def test_check_ledger_needs_lower_level_callees(self) -> None:
        ctx = self.context()
        row = dagspecs.examine(ctx, dagspecs.Proven({0x120: 8}), 0x100)
        row["level"] = 1
        record = dagspecs.ledger_record(row)
        with self.assertRaises(ValueError):
            dagspecs.check_ledger([record], {})


class ShardUpdates(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "shards").mkdir()
        self.database = self.root / "map.sqlite"
        write_index(self.database, "x")
        residue = {"domain": "T9R", "exports": [],
                   "functions": {"total": 6, "unmapped": 6, "located": 0, "decompiled": 0,
                                 "spec_ready": 0, "sample_entries": [], "states": {}}}
        self.residue = self.root / "shards" / "T9R.json"
        self.residue.write_text(json.dumps(residue), encoding="utf-8")
        exports = [{"symbol": name, "vaddr": f"{va:#010x}", "state": "LOCATED", "evidence": []}
                   for va, (_c, _l, name) in CODE.items() if name]
        named = {"domain": "T1", "exports": exports,
                 "functions": {"total": 3, "unmapped": 0, "located": 3, "decompiled": 0,
                               "spec_ready": 0, "sample_entries": [], "states": {}}}
        self.named = self.root / "shards" / "T1.json"
        self.named.write_text(json.dumps(named), encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def ledger(self, name: str, rows: list[dict]) -> None:
        specs.write_ledger(self.root / name, rows)

    def block(self, path: Path) -> dict:
        return json.loads(path.read_text(encoding="utf-8"))["functions"]

    def test_internal_rows_move_once(self) -> None:
        self.ledger(specs.INTERNAL_LEDGER, [{"va": "0x00000120", "shard": "T9R",
                                             "origins": ["arm-exidx"]}])
        self.ledger(specs.DAG_LEDGER, [{"va": "0x00000148", "shard": "T9R",
                                        "origins": ["arm-exidx"]}])
        report = specs.apply_internal(self.root, self.database)
        self.assertEqual(report["T9R"], {"internal_rows": 2, "function_rows_moved": 2})
        self.assertEqual((self.block(self.residue)["unmapped"],
                          self.block(self.residue)["spec_ready"]), (4, 2))
        again = specs.apply_internal(self.root, self.database)
        self.assertEqual(again["T9R"]["function_rows_moved"], 0)
        self.assertEqual(specs.check_internal_shards(self.root, self.database), {"T9R": 2})

    def test_internal_row_must_be_unnamed(self) -> None:
        self.ledger(specs.INTERNAL_LEDGER, [{"va": "0x00000100", "shard": "T9R",
                                             "origins": ["arm-exidx"]}])
        with self.assertRaises(SystemExit):
            specs.apply_internal(self.root, self.database)

    def test_exports_move_with_their_function_rows(self) -> None:
        record = {"va": "0x00000100", "shard": "T1", "origins": ["dynsym-export"],
                  "entry_witness": {"kind": "dynsym-export", "symbols": ["f_export"]}}
        report = dagspecs.apply_exports([record], self.root, self.database)
        self.assertEqual(report["T1"], {"exports": 1, "function_rows": 1,
                                        "function_rows_left": 0})
        block = self.block(self.named)
        self.assertEqual((block["located"], block["spec_ready"]), (2, 1))
        self.assertEqual(dagspecs.apply_exports([record], self.root, self.database)["T1"]["exports"],
                         0)
        items = json.loads(self.named.read_text(encoding="utf-8"))["exports"]
        self.assertEqual([item["evidence"] for item in items if item["symbol"] == "f_export"],
                         [["E2745"]])


class TrackedLedgers(unittest.TestCase):
    """Rules on the tracked E2745 ledgers and shards that need no firmware."""

    def test_ledgers_agree_with_the_shards(self) -> None:
        for library in specs.LIBRARIES.values():
            map_dir = ROOT / library.map_dir
            internal = map_dir / specs.INTERNAL_LEDGER
            dag_path = map_dir / specs.DAG_LEDGER
            if not internal.is_file() or not dag_path.is_file():
                continue
            with self.subTest(library=library.name):
                leaves = specs.read_ledger(internal)
                by_shard = specs.check_internal_ledger(leaves)
                records = specs.read_ledger(dag_path)
                dag_by_shard = dagspecs.check_ledger(records, dagspecs.leaf_extents(map_dir))
                leaf_vas = {record["va"] for record in specs.read_ledger(
                    map_dir / "leaf-functions.jsonl")}
                self.assertFalse(leaf_vas & {record["va"] for record in leaves + records})
                graded, blocks = {}, {}
                for path in sorted((map_dir / "shards").glob("*.json")):
                    shard = json.loads(path.read_text(encoding="utf-8"))
                    blocks[shard["domain"]] = shard["functions"]
                    for item in shard["exports"]:
                        if item["evidence"] == [specs.INTERNAL_EVIDENCE]:
                            self.assertEqual(item["state"], specs.STATE)
                            graded[item["symbol"]] = (shard["domain"], item["vaddr"])
                expected = {name: (record["shard"], record["va"]) for record in records
                            if record["origins"] == ["dynsym-export"]
                            for name in record["entry_witness"]["symbols"]}
                self.assertEqual(graded, expected)
                for shard_id, count in (by_shard + dag_by_shard).items():
                    self.assertGreaterEqual(blocks[shard_id]["spec_ready"], count)
                for block in blocks.values():
                    self.assertEqual(block["total"], block["unmapped"] + block["located"]
                                     + block["decompiled"] + block["spec_ready"])


if __name__ == "__main__":
    unittest.main()
