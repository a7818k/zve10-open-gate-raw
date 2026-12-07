"""Tests for the E2753 / E2754 tail-branch witnesses of libmpr.so / libObj.so internal rows.

The rule tests need no firmware: hand-encoded Thumb ``B.W`` / ``BL`` sites, ledger
lines, and temporary map directories for the shard accounting together with E2745
and E2751. The tracked-ledger class checks the committed ledger and shards. The
firmware class (skipped without the updater tree) recomputes the witness closure.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.research import elf_leaf_specs as specs  # noqa: E402
from tools.research import elf_linked_specs as linked  # noqa: E402
from tools.research import libmpr_tail_witnesses as tail  # noqa: E402

SHA = "ab" * 32
TREE = ROOT / "firmware" / "extracted_a6400" / "firmware.tar_unpacked" / "0700_part_image" / "dev"

#: What the tracked ledger holds (E2753).
MAPS = {"libmpr": ROOT / "docs" / "libmpr-map", "libobj": ROOT / "docs" / "libobj-map"}
#: Commit whose tracked text E2753 and E2754 exclude (the cited set).
BASE_REV = "36653406a7d48e39b9d8664db1024a11df374c3b"


def _has_commit(rev: str) -> bool:
    """CI checks out a shallow clone, which does not hold the base revision."""
    probe = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", f"{rev}^{{commit}}"],
                           capture_output=True)
    return probe.returncode == 0
TRACKED_SHARDS = {"libmpr": {"M9R": 462}, "libobj": {"O9R": 1544}}
CLOSURE = {
    "libmpr": {"internal_rows": 34579, "bl_witnessed": 14324, "pointer_witnessed": 8067,
               "unwitnessed_before": 12188, "witnessed_total": 2041,
               "witnessed": {"call": 913, "tail": 1128}},
    "libobj": {"internal_rows": 58362, "bl_witnessed": 21742, "pointer_witnessed": 16102,
               "unwitnessed_before": 20518, "witnessed_total": 4725,
               "witnessed": {"call": 2293, "tail": 2432}},
}


def thumb_branch(site: int, target: int, link: bool) -> bytes:
    """``BL`` (``link``) or ``B.W`` (T4) from ``site`` to ``target``."""
    off = target - (site + 4)
    s, i1, i2 = (off >> 24) & 1, (off >> 23) & 1, (off >> 22) & 1
    hi = 0xF000 | (s << 10) | ((off >> 12) & 0x3FF)
    lo = ((0xD000 if link else 0x9000) | ((1 - (i1 ^ s)) << 13) | ((1 - (i2 ^ s)) << 11)
          | ((off >> 1) & 0x7FF))
    return struct.pack("<HH", hi, lo)


class Bytes:
    def __init__(self, low: int, code: bytes) -> None:
        self.low, self.code = low, code

    def read(self, address: int, size: int) -> bytes:
        start = address - self.low
        return self.code[start:start + size]


class SiteCheck(unittest.TestCase):
    def test_tail_and_call_sites(self) -> None:
        code = thumb_branch(0x1000, 0x2000, False) + thumb_branch(0x1004, 0x2040, True)
        image = Bytes(0x1000, code + b"\0" * 8)
        self.assertEqual(tail.site_instruction(image, 0x1000), ("b", 0x2000))
        self.assertEqual(tail.site_instruction(image, 0x1004), ("bl", 0x2040))
        tail.check_site(image, "tail", 0x1000, 0x2000)
        tail.check_site(image, "call", 0x1004, 0x2040)

    def test_wrong_kind_or_target_fails_closed(self) -> None:
        code = thumb_branch(0x1000, 0x2000, False) + thumb_branch(0x1004, 0x2040, True)
        image = Bytes(0x1000, code + b"\0" * 8)
        for kind, site, target in (("call", 0x1000, 0x2000), ("tail", 0x1004, 0x2040),
                                   ("tail", 0x1000, 0x2002), ("call", 0x1004, 0x2000)):
            with self.assertRaises(SystemExit, msg=(kind, hex(site), hex(target))):
                tail.check_site(image, kind, site, target)


def line(va: int, witness: str = "tail 0x00000010", state: str = "D", outcomes: str = "RRFF",
         shard: str = "T9R", level: int = 1, caller: str = "0x00000010") -> list:
    return [f"{va:#010x}", state, witness, 10, 4, SHA, SHA, outcomes, 0, SHA, shard, level,
            caller]


class LineRules(unittest.TestCase):
    def test_valid_lines(self) -> None:
        self.assertEqual(tail.check_lines([line(0x100), line(0x104, "call 0x00000200", level=2),
                                           line(0x108, shard="T9X")]), {"T9R": 2, "T9X": 1})

    def test_rejected_lines(self) -> None:
        bad = ([line(0x100), line(0x100)],                   # not ascending
               [line(0x101)],                                # odd
               [line(0x100, state="S", outcomes="")],        # SPEC_READY is never graded here
               [line(0x100, witness="bl 0x00000010")],       # E2751 witness kinds are not ours
               [line(0x100, witness="ptr 0x00000010")],
               [line(0x100, outcomes="RFFF")],               # one clean run
               [line(0x100, level=0)],
               [line(0x100)[:-1]])
        for lines in bad:
            with self.assertRaises(ValueError, msg=str(lines)):
                tail.check_lines(lines)


def e2751_payload(lines: list[list]) -> dict:
    return {"library": "libt", "image_sha256": SHA, "linked_set_sha256": SHA,
            "run_linked_set_sha256": SHA, "internal_rows": 8, "e2745_rows": 1, "cited": {},
            "prefix": {"rows": 7, "first": "0x00000100", "last": "0x00000170",
                       "next_row": None},
            "summary": {}, "lines": lines, "spec_records": [],
            "rows": [{"va": item[0], "shard": "T9R"} for item in lines]}


class Accounting(unittest.TestCase):
    """Eight unnamed rows: one E2745 row, two E2751 rows, two E2753 rows.

    unnamed 8; after E2745 7; after E2751 5; after E2753 3.
    """

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "shards").mkdir()
        self.database = self.root / "index.sqlite"
        connection = sqlite3.connect(self.database)
        connection.execute("CREATE TABLE functions (vaddr INTEGER, name TEXT, domain TEXT)")
        connection.executemany("INSERT INTO functions VALUES (?, ?, ?)",
                               [(0x100 + 0x10 * n, None, "T9R") for n in range(8)])
        connection.commit()
        connection.close()
        (self.root / specs.INTERNAL_LEDGER).write_text(json.dumps(
            {"va": "0x00000170", "origins": ["arm-exidx"], "shard": "T9R"}) + "\n")
        e2751 = [[f"{va:#010x}", "D", "bl 0x00000010", 10, 4, SHA, SHA, "RRFF", 0, SHA]
                 for va in (0x100, 0x110)]
        linked.write_internal_ledger(e2751_payload(e2751), self.root)
        raw = (self.root / linked.INTERNAL_INDEX).read_bytes()
        self.linked_pins = {"libt": hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()}
        text = tail.dump([line(0x120), line(0x130, "call 0x00000124", level=2)])
        (self.root / specs.TAIL_WITNESS_LEDGER).write_text(text, encoding="utf-8", newline="\n")
        self.tail_pins = {"libt": hashlib.sha256(text.encode()).hexdigest()}
        self.saved = dict(specs.LINKED_INTERNAL_INDEX_SHA256), dict(specs.TAIL_WITNESS_SHA256)
        specs.LINKED_INTERNAL_INDEX_SHA256.update(self.linked_pins)
        specs.TAIL_WITNESS_SHA256.update(self.tail_pins)

    def tearDown(self) -> None:
        specs.LINKED_INTERNAL_INDEX_SHA256.clear()
        specs.LINKED_INTERNAL_INDEX_SHA256.update(self.saved[0])
        specs.TAIL_WITNESS_SHA256.clear()
        specs.TAIL_WITNESS_SHA256.update(self.saved[1])
        self.tmp.cleanup()

    def shard(self, unmapped: int, decompiled: int = 2) -> Path:
        path = self.root / "shards" / "T9R.json"
        path.write_text(json.dumps({"domain": "T9R", "exports": [], "functions": {
            "total": 8, "unmapped": unmapped, "located": 0, "decompiled": decompiled,
            "spec_ready": 8 - unmapped - decompiled}}))
        return path

    def block(self, path: Path) -> dict:
        return json.loads(path.read_text())["functions"]

    def test_apply_moves_once_then_every_earlier_apply_still_passes(self) -> None:
        path = self.shard(5)
        self.assertEqual(tail.apply(self.root, self.database), {"T9R": {"decompiled": 2}})
        self.assertEqual(self.block(path), {"total": 8, "unmapped": 3, "located": 0,
                                            "decompiled": 4, "spec_ready": 1})
        self.assertEqual(tail.apply(self.root, self.database), {"T9R": {"decompiled": 0}})
        tail.check_shards(self.root, self.database)
        self.assertEqual(linked.apply_internal(self.root, self.database)["T9R"],
                         {"decompiled": 0, "spec_ready": 0})
        index, lines = linked.read_internal_ledger(self.root)
        linked.check_internal_shards(self.root, index, lines)
        self.assertEqual(specs.apply_internal(self.root, self.database)["T9R"],
                         {"internal_rows": 1, "function_rows_moved": 0})
        self.assertEqual(self.block(path)["unmapped"], 3)

    def test_apply_refuses_other_counts(self) -> None:
        for unmapped in (4, 6, 2):
            self.shard(unmapped)
            with self.assertRaises(SystemExit, msg=str(unmapped)):
                tail.apply(self.root, self.database)

    def test_shard_checks_see_the_tail_rows(self) -> None:
        self.shard(5)                                   # E2753 not applied
        with self.assertRaises(SystemExit):
            tail.check_shards(self.root, self.database)
        index, lines = linked.read_internal_ledger(self.root)
        with self.assertRaises(SystemExit):
            linked.check_internal_shards(self.root, index, lines)

    def test_an_unpinned_or_edited_ledger_is_refused(self) -> None:
        self.assertEqual(specs.tail_witness_rows(self.root), {"T9R": 2})
        with self.assertRaises(SystemExit):
            specs.tail_witness_rows(self.root, {"libt": "0" * 64})
        path = self.root / specs.TAIL_WITNESS_LEDGER
        path.write_text(path.read_text().replace("T9R", "T9X", 1))
        with self.assertRaises(SystemExit):
            specs.tail_witness_rows(self.root)

    def test_a_named_row_is_refused(self) -> None:
        connection = sqlite3.connect(self.database)
        connection.execute("UPDATE functions SET name = 'f' WHERE vaddr = 0x120")
        connection.commit()
        connection.close()
        self.shard(5)
        with self.assertRaises(SystemExit):
            tail.apply(self.root, self.database)


LIBRARIES = ("libmpr", "libobj")


class TrackedLedger(unittest.TestCase):
    """The committed E2753 (libmpr) and E2754 (libObj) ledgers and shards (no firmware)."""

    def test_ledger_hash_lines_and_counts(self) -> None:
        for library in LIBRARIES:
            with self.subTest(library=library):
                raw = (MAPS[library] / specs.TAIL_WITNESS_LEDGER).read_bytes()
                self.assertEqual(hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest(),
                                 specs.TAIL_WITNESS_SHA256[library])
                lines = tail.read_ledger(MAPS[library])
                self.assertEqual(dict(tail.check_lines(lines)), TRACKED_SHARDS[library])
                self.assertEqual(dict(specs.tail_witness_rows(MAPS[library])),
                                 TRACKED_SHARDS[library])
                self.assertLess(len(raw), 2 * 1024 * 1024)

    def test_no_row_is_graded_twice(self) -> None:
        for library in LIBRARIES:
            with self.subTest(library=library):
                lines = {item[0] for item in tail.read_ledger(MAPS[library])}
                _index, e2751 = linked.read_internal_ledger(MAPS[library])
                earlier = {item[0] for item in e2751}
                earlier |= {record["va"] for record in specs.internal_rows_of(MAPS[library])}
                self.assertFalse(lines & earlier)

    def test_shards_hold_the_rows(self) -> None:
        for library in LIBRARIES:
            with self.subTest(library=library):
                index, lines = linked.read_internal_ledger(MAPS[library])
                linked.check_internal_shards(MAPS[library], index, lines)
                for path in sorted((MAPS[library] / "shards").glob("*.json")):
                    block = json.loads(path.read_text(encoding="utf-8"))["functions"]
                    self.assertEqual(block["total"], block["unmapped"] + block["located"]
                                     + block["decompiled"] + block["spec_ready"])

    @unittest.skipUnless(_has_commit(BASE_REV), "base revision not in this clone (shallow checkout)")
    def test_hand_ledgers_are_read_at_a_revision(self) -> None:
        """libmpr's map holds no hand ledger; libObj's O* and o2* ledgers are found."""
        mpr, _ = tail.hand_ledger_cited(ROOT, BASE_REV, "docs/libmpr-map", 0, 1 << 32)
        obj, addresses = tail.hand_ledger_cited(ROOT, BASE_REV, "docs/libobj-map", 0, 1 << 32)
        self.assertEqual(mpr, [])
        self.assertEqual(len(obj), 56)
        self.assertIn("O1B-appwidget.jsonl", obj)
        self.assertFalse(set(obj) & tail.GENERATED_MAP_FILES)
        self.assertTrue(addresses)


DATABASES = {"libmpr": os.environ.get("LIBMPR_MAP_DB"), "libobj": os.environ.get("LIBOBJ_MAP_DB")}


@unittest.skipUnless(TREE.is_dir(), "needs the updater tree")
class Firmware(unittest.TestCase):
    """Set LIBMPR_MAP_DB / LIBOBJ_MAP_DB to a libmpr_indexer / libobj_indexer build."""

    def test_closure_reproduces(self) -> None:
        for library in LIBRARIES:
            if not DATABASES[library]:
                continue
            with self.subTest(library=library):
                found, stats = tail.witness_closure(TREE, Path(DATABASES[library]), 4, library)
                self.assertEqual({key: stats[key] for key in CLOSURE[library]},
                                 CLOSURE[library])
                rows = {item[0] for item in tail.read_ledger(MAPS[library])}
                self.assertTrue(rows <= {f"{va:#010x}" for va in found})


if __name__ == "__main__":
    unittest.main()
