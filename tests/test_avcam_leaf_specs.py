"""Tests for the av-cam leaf-function ledger tool.

The admission tests run on a synthetic image made of functions written for
the test; no firmware byte is involved. The last class checks the tracked
ledger for the rules that need no firmware: unique ascending addresses, no
overlap with the E0779 ledger, and shard counts that cover the ledger.
"""
from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.research import avcam_leaf_specs as specs  # noqa: E402
from tools.research import thumb_leaf_contract as leaf  # noqa: E402

try:
    import unicorn  # noqa: F401
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False

BASE = 0x10000
# +0x00 caller:  push {r4, lr}; bl +0x0a; adds r0, #1; pop {r4, pc}
# +0x0a getter:  push {r4, lr}; ldr r0, [r0, #4]; pop {r4, pc}
# +0x10 orphan:  push {r4, lr}; ldr r0, [r0, #8]; pop {r4, pc}      (never called)
# +0x16 setter:  push {r4, lr}; str r1, [r0, #4]; pop {r4, pc}      (called from +0x1c)
# +0x1c caller2: push {r4, lr}; bl +0x16; pop {r4, pc}
# +0x24 data:    a word that happens to look like "bl +0x10"
CODE = bytes.fromhex(
    "10b500f002f8013010bd"
    "10b5406810bd"
    "10b5806810bd"
    "10b5416010bd"
    "10b5fff7faff10bd"
    "fff7f4ff")
CALLER, GETTER, ORPHAN, SETTER, CALLER2, DATA = (BASE + offset for offset in
                                                 (0x00, 0x0A, 0x10, 0x16, 0x1C, 0x24))


class FakeIndex:
    """The four things ``examine`` reads from the Phase 0 index."""

    def __init__(self) -> None:
        starts = [CALLER, GETTER, ORPHAN, SETTER, CALLER2]
        ends = starts[1:] + [DATA]
        self.rows = {start: (end - start, "code", "prologue") for start, end in zip(starts, ends)}
        # (site, caller) per callee, as the linear Phase 0 sweep would list them:
        # it also "finds" the data word at +0x24 as a call to the orphan.
        self.callers = {GETTER: [(CALLER + 2, CALLER)], SETTER: [(CALLER2 + 2, CALLER2)],
                        ORPHAN: [(DATA, CALLER2)]}

    def shard(self, va: int) -> str:
        return "2B" if va == CALLER else "9R"

    def in_code(self, address: int) -> bool:
        return BASE <= address < BASE + len(CODE)


def image() -> leaf.CodeImage:
    return leaf.CodeImage(CODE, BASE)


class FixtureSanityTests(unittest.TestCase):
    def test_setter_call_site_targets_the_setter(self) -> None:
        self.assertEqual(leaf.direct_call_sites(image(), CALLER2, DATA), {CALLER2 + 2: SETTER})
        self.assertEqual(leaf.direct_call_sites(image(), CALLER, GETTER), {CALLER + 2: GETTER})


class CitationScanTests(unittest.TestCase):
    def test_hex_and_decimal_forms_inside_the_range(self) -> None:
        text = ("entry `0x635c85f0`, bare 635C8600, Thumb pointer 0x635c8611, decimal "
                "1667991536, outside 0x735c85f0, longer 0x635c85f012 and 16679915360.")
        self.assertEqual(specs.cited_addresses([text], 0x635C6000, 0x63DD6000),
                         [0x635C85F0, 0x635C8600, 0x635C8611, 1667991536])

    def test_range_lookup_covers_interior_addresses(self) -> None:
        cited = [0x1000, 0x1011]
        self.assertTrue(specs._range_cited(cited, 0x1010, 0x1020))   # odd pointer inside
        self.assertFalse(specs._range_cited(cited, 0x1012, 0x1020))
        self.assertFalse(specs._range_cited(cited, 0x0F00, 0x1000))  # end is exclusive


class AdmissionTests(unittest.TestCase):
    def test_entry_witness_needs_a_call_reached_by_descent(self) -> None:
        index = FakeIndex()
        witness = specs.entry_witness(image(), index, GETTER)
        self.assertEqual(witness, {"site": f"{CALLER + 2:#010x}", "caller": f"{CALLER:#010x}",
                                   "indexed_bl_sites": 1, "indexed_callers": 1})
        # The index lists a call from the data word; descent from CALLER2 never reaches it.
        self.assertIsNone(specs.entry_witness(image(), index, ORPHAN))

    def test_function_with_a_call_is_rejected_before_any_proof(self) -> None:
        row = specs.examine(image(), FakeIndex(), [], CALLER)
        self.assertEqual((row["status"], row["reason"]), ("rejected", "call"))

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_called_leaf_is_proven_and_recorded(self) -> None:
        row = specs.examine(image(), FakeIndex(), [], GETTER)
        self.assertEqual(row["status"], "proven")
        self.assertEqual(row["contract"],
                         "in r0; ret r0=u32[r0+4]; stack 8; return by pop pc")
        self.assertEqual((row["shape"], row["paths"], row["caller_shards"]),
                         ("getter", 1, ["2B"]))
        self.assertEqual(row["return_sites"], [f"{GETTER + 4:#010x}"])
        record = specs.ledger_record(row)
        self.assertEqual(record["state"], "SPEC_READY")
        self.assertEqual(record["roles"], {"leaf": ["E1966"]})
        self.assertIn(row["receipt_sha256"], record["proof"][0])
        self.assertIn("1 path(s), all replayed", record["proof"][0])
        self.assertNotIn("receipt", {key for key in record if key != "receipt_sha256"})
        json.dumps(record)

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_proven_leaf_without_witness_or_already_cited_is_not_admitted(self) -> None:
        orphan = specs.examine(image(), FakeIndex(), [], ORPHAN)
        self.assertEqual(orphan["reason"], "proven-but-no-direct-call-witness")
        cited = specs.examine(image(), FakeIndex(), [SETTER + 3], SETTER)
        self.assertEqual(cited["reason"], "proven-but-already-cited")
        self.assertEqual(specs.examine(image(), FakeIndex(), [SETTER + 6], SETTER)["status"],
                         "proven")


def _record(va: int, shard: str = "9R") -> dict:
    return {"va": f"{va:#010x}", "roles": {"leaf": ["E1966"]}, "shard": shard,
            "contract": "in none; ret r0=0; stack 0; return by bx lr",
            "return_sites": [f"{va + 2:#010x}"], "proof": ["method; receipt sha256 ab12"],
            "receipt_sha256": "ab12", "state": "SPEC_READY"}


class LedgerRuleTests(unittest.TestCase):
    def test_counts_per_shard(self) -> None:
        records = [_record(0x1000), _record(0x1010, "1C"), _record(0x1020)]
        self.assertEqual(specs.check_ledger(records), {"9R": 2, "1C": 1})

    def test_rejects_disorder_duplicates_and_odd_addresses(self) -> None:
        for records in ([_record(0x1010), _record(0x1000)],
                        [_record(0x1000), _record(0x1000)],
                        [_record(0x1001)]):
            with self.assertRaises(ValueError):
                specs.check_ledger(records)

    def test_rejects_an_address_of_the_prior_ledger(self) -> None:
        with self.assertRaises(ValueError):
            specs.check_ledger([_record(0x1000)], prior=[{"va": "0x00001000"}])

    def test_rejects_another_state_or_a_proof_without_its_receipt(self) -> None:
        downgraded = dict(_record(0x1000), state="DECOMPILED")
        unbound = dict(_record(0x1000), receipt_sha256="cd34")
        for record in (downgraded, unbound):
            with self.assertRaises(ValueError):
                specs.check_ledger([record])


class SelectionTests(unittest.TestCase):
    def _scan(self, tmp: Path) -> Path:
        rows = []
        for index in range(40):
            shape = ("setter", "getter", "update", "constant")[0 if index < 30 else index % 4]
            rows.append({
                "va": f"{0x2000 + 0x10 * index:#010x}", "status": "proven", "shard": "9R",
                "index_size": 16, "region": "code", "origins": ["prologue"],
                "body_instruction_count": 3, "return_sites": ["0x00002004"],
                "body_sha256": "00", "literal_sha256": "11",
                "entry_witness": {"site": "0x00003000", "caller": "0x00003000",
                                  "indexed_bl_sites": 1, "indexed_callers": 1},
                "caller_shards": ["2B"] if index % 10 == 0 else ["9R"], "shape": shape,
                "paths": 1, "stack_bytes": 8,
                "contract": "x" * (900 if index == 5 else 40),
                "receipt": {"cases": {"path": 1, "random": 64}, "accesses_compared": 10},
                "receipt_sha256": f"{index:064x}"})
        rows.append({"va": "0x00009000", "status": "rejected", "reason": "call"})
        path = tmp / "leaf_scan.json"
        path.write_text(json.dumps({"rows": rows}), encoding="utf-8")
        return path

    def test_selection_is_deterministic_spread_and_sorted(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            scan = self._scan(Path(directory))
            first = specs.select(scan, 12, 700)
            second = specs.select(scan, 12, 700)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 12)
        addresses = [int(record["va"], 16) for record in first]
        self.assertEqual(addresses, sorted(addresses))
        self.assertNotIn(0x2050, addresses, "the over-long contract is left out")
        shapes = {record["shape"] for record in first}
        self.assertEqual(shapes, {"setter", "getter", "update", "constant"})
        specs.check_ledger(first)

    def test_excluded_address_is_replaced_by_the_next_row(self) -> None:
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            scan = self._scan(Path(directory))
            first = specs.select(scan, 12, 700)
            dropped = int(first[0]["va"], 16)
            second = specs.select(scan, 12, 700, frozenset({dropped}))
        addresses = [int(record["va"], 16) for record in second]
        self.assertEqual(len(addresses), 12)
        self.assertNotIn(dropped, addresses)


class TrackedLedgerTests(unittest.TestCase):
    """Rules of the tracked ledger that can be checked without the image."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.ledger = specs.read_ledger(ROOT / specs.LEDGER)
        cls.prior = specs.read_ledger(ROOT / specs.PRIOR_LEDGER)

    def test_structure_and_disjointness_from_the_setting_ledger(self) -> None:
        by_shard = specs.check_ledger(self.ledger, self.prior)
        self.assertEqual(sum(by_shard.values()), len(self.ledger))
        self.assertGreater(len(self.ledger), 0)

    def test_every_record_has_the_agreed_fields(self) -> None:
        expected = {"va", "roles", "shard", "index_size", "region", "origins",
                    "body_instruction_count", "return_sites", "body_sha256", "literal_sha256",
                    "entry_witness", "shape", "paths", "stack_bytes", "contract", "proof",
                    "receipt_sha256", "state"}
        for record in self.ledger:
            self.assertEqual(set(record), expected, record["va"])
            self.assertEqual(record["region"], "code")
            self.assertTrue(0x635C6000 <= int(record["va"], 16) < 0x63DD6000)
            self.assertRegex(record["body_sha256"], r"^[0-9a-f]{64}$")
            self.assertRegex(record["receipt_sha256"], r"^[0-9a-f]{64}$")
            self.assertTrue(record["contract"].startswith("in "))
            self.assertIn("; return by ", record["contract"])
            self.assertGreaterEqual(record["paths"], 1)

    def test_shard_counts_cover_the_ledger(self) -> None:
        by_shard = specs.check_ledger(self.ledger, self.prior)
        shard_dir = ROOT / "docs" / "avcam-map" / "shards"
        counts = {}
        for path in shard_dir.glob("S*.json"):
            payload = json.loads(path.read_text(encoding="utf-8"))
            counts[payload["domain"]] = payload["functions"]["spec_ready"]
        for shard, count in by_shard.items():
            self.assertGreaterEqual(counts[shard], count, shard)


if __name__ == "__main__":
    unittest.main()
