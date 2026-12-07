"""Tests for the linked replay of the internal rows of libmpr.so / libObj.so (E2751).

The tier tests reuse the byte-built ELF fixture of ``test_elf_linked_specs``
(no firmware byte) and treat its function as an internal ``.ARM.exidx`` row.
The ledger and apply tests use temporary map directories. The last class
checks the tracked ledger parts against their index and the shards.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from tools.research import elf_leaf_specs as specs  # noqa: E402
from tools.research import elf_linked_specs as linked  # noqa: E402
import test_elf_linked_specs as base  # noqa: E402

try:
    import unicorn  # noqa: F401
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False

SHA = "a" * 64


class FakeIndex:
    """The ``RowIndex`` surface ``examine_internal`` uses: one internal row at ``ENTRY``."""

    def __init__(self, size: int) -> None:
        self.rows = {base.ENTRY: (None, "T9R")}
        self.size = size
        self.text_low, self.text_high = base.ENTRY, base.ENTRY + 0x40

    def internal(self, va: int) -> bool:
        return va in self.rows and self.rows[va][0] is None

    def extent(self, va: int) -> int:
        return self.size

    def domain(self, va: int) -> str:
        return self.rows[va][1]


@unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
class InternalTiers(base.Fixture):
    def context(self, witnesses=None, pointers=None, cited=(), exidx=None):
        return linked.InternalContext(
            self.image(), linked.Machine(self.image(linked.RUN_BASE)),
            FakeIndex(len(base.TARGET_CODE)), {base.ENTRY} if exidx is None else exidx,
            witnesses or {}, pointers or {}, list(cited))

    def test_direct_bl_witness_admits_the_spec_ready_tier(self) -> None:
        row = linked.examine_internal(self.context({base.ENTRY: "bl 0x00000200"}), base.ENTRY)
        self.assertEqual(row["state"], linked.STATE_SPEC)
        line = linked.internal_line(row)
        self.assertEqual(line[:3], [f"{base.ENTRY:#010x}", "S", "bl 0x00000200"])
        self.assertEqual(line[7], "RRRR")
        self.assertEqual(linked.check_internal_lines([line]), {"S": 1})
        record = linked.internal_spec_record(row)
        self.assertEqual(record["roles"], {"linked": ["E2751"]})
        self.assertIn(record["receipt_sha256"], record["proof"][0])

    def test_pointer_witness_is_decompiled_only(self) -> None:
        row = linked.examine_internal(self.context(pointers={base.ENTRY: "ptr 0x00001010"}),
                                      base.ENTRY)
        self.assertEqual(row["state"], linked.STATE_DECOMPILED)
        self.assertEqual(row["symbolic"]["reason"], "no-direct-bl-witness")
        line = linked.internal_line(row)
        self.assertEqual(line[1:4], ["D", "ptr 0x00001010", 4])
        self.assertEqual(line[6], hashlib.sha256(base.TARGET_CODE).hexdigest())
        self.assertEqual(linked.check_internal_lines([line]), {"D": 1})

    def test_rows_without_witness_or_already_cited_or_not_exidx_are_kept(self) -> None:
        cases = (({}, (), None, "no-entry-witness"),
                 ({base.ENTRY: "bl 0x00000200"}, (base.ENTRY + 4,), None, "already-cited"),
                 ({base.ENTRY: "bl 0x00000200"}, (), set(), "not-an-exidx-row-start"))
        for witnesses, cited, exidx, reason in cases:
            row = linked.examine_internal(self.context(witnesses, cited=cited, exidx=exidx),
                                          base.ENTRY)
            self.assertEqual((row["state"], row["reason"]), (linked.STATE_UNGRADED, reason))

    def test_overlap_with_a_recorded_body_keeps_the_row(self) -> None:
        row = linked.examine_internal(self.context({base.ENTRY: "bl 0x00000200"}), base.ENTRY)
        linked.settle_internal([row], {base.ENTRY + 2})
        self.assertEqual((row["state"], row["reason"]),
                         (linked.STATE_UNGRADED, "body-overlaps-recorded-body"))


def line(va: int, state: str = "D", witness: str = "bl 0x00000010", outcomes: str = "RRFF",
         startup=0) -> list:
    return [f"{va:#010x}", state, witness, 10, 4, SHA, SHA, outcomes, startup, SHA]


class LineRules(unittest.TestCase):
    def test_valid_lines(self) -> None:
        self.assertEqual(linked.check_internal_lines(
            [line(0x100), line(0x104, startup=[2, 1, "0x00001300"]),
             line(0x108, "S", outcomes="")]), {"D": 2, "S": 1})

    def test_rejected_lines(self) -> None:
        bad = ([line(0x100), line(0x100)],                       # not ascending
               [line(0x101)],                                     # odd
               [line(0x100, outcomes="RFFF")],                    # one clean run
               [line(0x100, outcomes="RRF")],                     # not one run per profile
               [line(0x100, startup=[3, 1, "0x00001300"])],       # flag disagrees with runs
               [line(0x100, "S", witness="ptr 0x00001010")],      # SPEC_READY needs a BL
               [line(0x100, witness="x")],
               [line(0x100, "K")],
               [line(0x100)[:-1]])
        for lines in bad:
            with self.assertRaises(ValueError, msg=str(lines)):
                linked.check_internal_lines(lines)


def payload(lines: list[list], shard: str = "T9R") -> dict:
    return {"library": "libt", "image_sha256": SHA, "linked_set_sha256": SHA,
            "run_linked_set_sha256": SHA, "internal_rows": 6, "e2745_rows": 1, "cited": {},
            "prefix": {"rows": 5, "first": "0x00000100", "last": "0x00000140",
                       "next_row": None},
            "summary": {}, "lines": lines, "spec_records": [],
            "rows": [{"va": item[0], "shard": shard} for item in lines]}


class LedgerParts(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "shards").mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_parts_round_trip_and_hashes(self) -> None:
        old = linked.PART_ROWS
        linked.PART_ROWS = 2
        try:
            index = linked.write_internal_ledger(
                payload([line(0x100), line(0x110), line(0x120, "S", outcomes="")]), self.root)
        finally:
            linked.PART_ROWS = old
        self.assertEqual([part["rows"] for part in index["parts"]], [2, 1])
        self.assertEqual(index["totals"], {"DECOMPILED": 2, "SPEC_READY": 1})
        _index, lines = linked.read_internal_ledger(self.root)
        self.assertEqual([item[0] for item in lines], ["0x00000100", "0x00000110", "0x00000120"])
        part = self.root / index["parts"][1]["file"]
        part.write_text(part.read_text().replace("S", "D"))
        with self.assertRaises(SystemExit):
            linked.read_internal_ledger(self.root)

    def database(self, rows) -> Path:
        path = self.root / "index.sqlite"
        connection = sqlite3.connect(path)
        connection.execute("CREATE TABLE functions (vaddr INTEGER, name TEXT, domain TEXT)")
        connection.executemany("INSERT INTO functions VALUES (?, ?, ?)", rows)
        connection.commit()
        connection.close()
        return path

    def shard(self, unmapped: int) -> Path:
        path = self.root / "shards" / "T9R.json"
        path.write_text(json.dumps({"domain": "T9R", "exports": [], "functions": {
            "total": 6, "unmapped": unmapped, "located": 0, "decompiled": 0,
            "spec_ready": 6 - unmapped}}))
        return path

    def block(self, path: Path) -> dict:
        return json.loads(path.read_text())["functions"]

    def pins(self) -> dict:
        """The fixture's E2751 index pinned for E2745's ``apply_internal``."""
        raw = (self.root / linked.INTERNAL_INDEX).read_bytes()
        return {"libt": hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()}

    def e2745_and_e2751(self) -> Path:
        """Six unnamed rows: one E2745 row and three E2751 rows (before: 5, after: 2)."""
        database = self.database([(0x100 + 0x10 * n, None, "T9R") for n in range(6)])
        (self.root / specs.INTERNAL_LEDGER).write_text(json.dumps(
            {"va": "0x00000150", "origins": ["arm-exidx"], "shard": "T9R"}) + "\n")
        linked.write_internal_ledger(payload([line(0x100), line(0x110),
                                              line(0x120, "S", outcomes="")]), self.root)
        return database

    def test_e2745_apply_accepts_only_before_or_after_e2751(self) -> None:
        database = self.e2745_and_e2751()
        for unmapped, moved in ((6, 1), (5, 0), (2, 0)):
            path = self.shard(unmapped)
            report = specs.apply_internal(self.root, database, self.pins())
            self.assertEqual(report["T9R"], {"internal_rows": 1, "function_rows_moved": moved})
            self.assertEqual(self.block(path)["unmapped"], 5 if unmapped > 2 else 2)
        for unmapped in (4, 3, 1, 7):                  # in between, below after, above unnamed
            self.shard(unmapped)
            with self.assertRaises(SystemExit, msg=str(unmapped)):
                specs.apply_internal(self.root, database, self.pins())

    def test_e2745_apply_refuses_an_unpinned_e2751_index(self) -> None:
        database = self.e2745_and_e2751()
        self.shard(2)
        with self.assertRaises(SystemExit):
            specs.apply_internal(self.root, database, {"libt": "0" * 64})
        with self.assertRaises(SystemExit):
            specs.apply_internal(self.root, database)          # the tracked pins name no libt
        pins = self.pins()
        index = self.root / linked.INTERNAL_INDEX
        index.write_text(index.read_text().replace('"rows": 3', '"rows": 2'))
        with self.assertRaises(SystemExit):
            specs.apply_internal(self.root, database, pins)

    def test_apply_moves_once_and_e2745_apply_still_passes(self) -> None:
        database = self.database([(0x100 + 0x10 * n, None, "T9R") for n in range(6)])
        (self.root / specs.INTERNAL_LEDGER).write_text(json.dumps(
            {"va": "0x00000150", "origins": ["arm-exidx"], "shard": "T9R"}) + "\n")
        linked.write_internal_ledger(payload([line(0x100), line(0x110),
                                              line(0x120, "S", outcomes="")]), self.root)
        path = self.shard(5)
        report = linked.apply_internal(self.root, database)
        self.assertEqual(report["T9R"], {"decompiled": 2, "spec_ready": 1})
        self.assertEqual(self.block(path), {"total": 6, "unmapped": 2, "located": 0,
                                            "decompiled": 2, "spec_ready": 2})
        self.assertEqual(linked.apply_internal(self.root, database)["T9R"],
                         {"decompiled": 0, "spec_ready": 0})
        self.assertEqual(specs.apply_internal(self.root, database, self.pins())["T9R"],
                         {"internal_rows": 1, "function_rows_moved": 0})
        self.assertEqual(self.block(path)["unmapped"], 2)
        index, lines = linked.read_internal_ledger(self.root)
        linked.check_internal_shards(self.root, index, lines)
        self.shard(4)
        with self.assertRaises(SystemExit):
            linked.apply_internal(self.root, database)

    def test_apply_refuses_a_named_row(self) -> None:
        database = self.database([(0x100, "f", "T9R")])
        linked.write_internal_ledger(payload([line(0x100)]), self.root)
        self.shard(6)
        with self.assertRaises(SystemExit):
            linked.apply_internal(self.root, database)


class FakeCode:
    """``LinkedImage.read`` over bytes at ``low``."""

    def __init__(self, low: int, code: bytes) -> None:
        self.low, self.code = low, code

    def read(self, address: int, size: int) -> bytes:
        return self.code[address - self.low:address - self.low + size]


class FakeRows:
    """The ``RowIndex`` surface ``text_literal_load`` uses."""

    def __init__(self, starts: list[int], high: int) -> None:
        self.starts, self.text_low, self.text_high = starts, starts[0], high

    def extent(self, va: int) -> int:
        later = [start for start in self.starts if start > va]
        return (later[0] if later else self.text_high) - va


class LiteralLoads(unittest.TestCase):
    # Row 0x1000: ldr r2, [pc, #4] (T1, loads 0x1008); bx lr; ldr.w r3, [pc, #-8]
    # (T2 at 0x1004, loads 0x1000); then the words 0x1008 and 0x100c. Row 0x1010: a word.
    CODE = (bytes.fromhex("014a") + bytes.fromhex("7047") + bytes.fromhex("5ff80830")
            + bytes.fromhex("01020000") + bytes.fromhex("05060000") + bytes.fromhex("090a0000"))

    def setUp(self) -> None:
        self.image = FakeCode(0x1000, self.CODE)
        self.rows = FakeRows([0x1000, 0x1010], 0x1014)

    def test_both_encodings_are_read(self) -> None:
        self.assertEqual(linked.literal_loads(self.image, 0x1000, 0x1010),
                         {0x1008: [0x1000], 0x1000: [0x1004]})

    def test_a_loaded_word_of_the_row_is_accepted(self) -> None:
        load = linked.text_literal_load(self.image, self.rows, 0x1008)
        self.assertEqual(load, {"row": "0x00001000", "site": "0x00001000",
                                "insn": "ldr r2, [pc, #4]"})

    def test_a_word_not_loaded_by_its_row_is_refused(self) -> None:
        self.assertIsNone(linked.text_literal_load(self.image, self.rows, 0x100c))
        self.assertIsNone(linked.text_literal_load(self.image, self.rows, 0x1010))


class TrackedInternalLedgers(unittest.TestCase):
    """The tracked E2751 parts agree with their index and the shards (no firmware needed)."""

    def test_parts_index_and_shards(self) -> None:
        for library in specs.LIBRARIES.values():
            map_dir = ROOT / library.map_dir
            if not (map_dir / linked.INTERNAL_INDEX).is_file():
                continue
            with self.subTest(library=library.name):
                index, lines = linked.read_internal_ledger(map_dir)
                raw = (map_dir / linked.INTERNAL_INDEX).read_bytes()
                self.assertEqual(hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest(),
                                 specs.LINKED_INTERNAL_INDEX_SHA256[index["library"]])
                for part in index["parts"]:
                    self.assertLess((map_dir / part["file"]).stat().st_size, 2 * 1024 * 1024)
                counts = linked.check_internal_lines(lines)
                self.assertEqual(index["totals"], {linked.SHORT_STATE_NAME[state]: count
                                                   for state, count in sorted(counts.items())})
                self.assertEqual(index["prefix"]["rows"], index["summary"]["examined"])
                linked.check_internal_shards(map_dir, index, lines)
                if index["spec_ready"]:
                    records = specs.read_ledger(map_dir / index["spec_ready"]["file"])
                    self.assertEqual([record["va"] for record in records],
                                     [item[0] for item in lines if item[1] == "S"])
                for path in sorted((map_dir / "shards").glob("*.json")):
                    block = json.loads(path.read_text(encoding="utf-8"))["functions"]
                    self.assertEqual(block["total"], block["unmapped"] + block["located"]
                                     + block["decompiled"] + block["spec_ready"])


if __name__ == "__main__":
    unittest.main()
