"""Guards for the committed newline-terminated IMOLA OPA/DMM band (E4053).

The band lives in ``docs/avcam-map/imola-nl-opa-c-*.jsonl`` and is derived from ``av-cam.bin``
(SHA-256 ``dd8f8d0c...``). CI has no firmware image, so this test checks the committed
artifacts' internal consistency and the facts the evidence record claims about them.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
SITES = MAP / "imola-nl-opa-c-site-ledger.jsonl"
CONSUMERS = MAP / "imola-nl-opa-c-consumers.jsonl"
EVIDENCE = ROOT / "docs" / "evidence" / "4053-avcam-s2d-imola-nl-opa-c.md"
LIVE_LOGGER = "0x63d6c784"
DISCARD_STUB = "0x63c26e94"
SITE_KEYS = {
    "band", "tagged", "string_va", "text", "subsystem", "ldr_va", "add_va", "fn_va",
    "fn_size", "transfer_va", "transfer_kind", "transfer_target", "r0", "r1", "r2", "r3",
    "stack_args", "gate", "reachable_by", "notes",
}
CONSUMER_KEYS = {
    "fn_va", "fn_size", "subsystem", "identity", "role", "inputs", "outputs", "calls",
    "returns", "notes",
}
TEXTS = {
    "Copy OPA Error\n": 15,
    "Alloc OPA Error\n": 10,
    "inappropriate FieldPairFlag:%d\n": 2,
    "free dmm area error\n": 3,
    "illegal unit_handle\n": 2,
    " dmm alloc error\n": 2,
    "opa empty\n": 1,
    "opa[%d]     :0x%08X\n": 1,
    "fail to alloc Frame Buffer dmm area\n": 1,
    "fail to alloc ES buffer dmm area\n": 1,
    "fail to alloc RIO MAP dmm area\n": 1,
}
HOSTS = {
    "0x639c38dc": 752, "0x639c3bcc": 1672, "0x639c4434": 572, "0x639c5cb4": 9936,
    "0x639c8384": 4712, "0x639c9684": 280, "0x639c979c": 184, "0x639c9df8": 84,
    "0x639c9e60": 84, "0x639c9eb4": 712, "0x639ca17c": 236, "0x639cd520": 1540,
}
BANDS = {
    "dec-opa": 10, "enc-params-opa": 11, "enc-start-opa": 4, "dec-start-opa": 2,
    "base-finalize": 3, "state-dmm-alloc": 3, "unit-get": 2, "mem-mgr-init": 2,
    "opa-copy": 1, "mem-mgr-queue": 1,
}


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class ImolaNewlineOpaBandTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sites = load(SITES)
        cls.consumers = load(CONSUMERS)

    def test_counts(self) -> None:
        self.assertEqual(len(self.sites), 39)
        self.assertEqual(len({r["string_va"] for r in self.sites}), 11)
        self.assertEqual(len({r["text"] for r in self.sites}), 11)
        self.assertEqual(len({r["fn_va"] for r in self.sites}), 12)
        self.assertEqual(len(self.consumers), 12)
        self.assertEqual({c["fn_va"] for c in self.consumers}, set(HOSTS))

    def test_sites_are_unique_and_sorted(self) -> None:
        ldr = [int(r["ldr_va"], 16) for r in self.sites]
        self.assertEqual(len(ldr), len(set(ldr)))                 # no duplicate site
        self.assertEqual(ldr, sorted(ldr))
        self.assertEqual(len({r["add_va"] for r in self.sites}), len(self.sites))
        self.assertEqual(len({r["string_va"] for r in self.sites}), 11)

    def test_texts_are_newline_terminated(self) -> None:
        for row in self.sites:
            self.assertTrue(row["text"].endswith("\n"), row["ldr_va"])
            self.assertNotIn("\n", row["text"][:-1], row["ldr_va"])
            body = row["text"][:-1]
            self.assertTrue(all(0x20 <= ord(c) <= 0x7E or c == " " for c in body), row["ldr_va"])
        self.assertEqual({r["text"] for r in self.sites}, set(TEXTS))

    def test_text_arithmetic(self) -> None:
        got: dict[str, int] = {}
        for row in self.sites:
            got[row["text"]] = got.get(row["text"], 0) + 1
        self.assertEqual(got, TEXTS)
        bands: dict[str, int] = {}
        for row in self.sites:
            bands[row["band"]] = bands.get(row["band"], 0) + 1
        self.assertEqual(bands, BANDS)
        self.assertEqual(sum(bands.values()), 39)

    def test_required_keys(self) -> None:
        for row in self.sites:
            self.assertEqual(set(row), SITE_KEYS, row["ldr_va"])
            self.assertFalse(row["tagged"])
            self.assertIsInstance(row["stack_args"], list)
            self.assertTrue(row["stack_args"], row["ldr_va"])
            for slot in row["stack_args"]:
                self.assertEqual(set(slot), {"offset", "source"})
            self.assertTrue(row["notes"].startswith("img sha256 dd8f8d0c"), row["ldr_va"])
            self.assertIn("dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209", row["notes"])
        for row in self.consumers:
            self.assertEqual(set(row), CONSUMER_KEYS, row["fn_va"])
            self.assertIsInstance(row["calls"], list)

    def test_transfer_reaches_live_wrapper(self) -> None:
        for row in self.sites:
            self.assertEqual(row["transfer_target"], LIVE_LOGGER, row["ldr_va"])
            self.assertNotEqual(row["transfer_target"], DISCARD_STUB)
            self.assertIn(row["transfer_kind"], {"b->bl", "fallthrough->bl"}, row["ldr_va"])
            self.assertIn("NOT the 0x63c26e94 discard stub", row["notes"], row["ldr_va"])

    def test_transfer_kinds(self) -> None:
        kinds: dict[str, int] = {}
        for row in self.sites:
            kinds[row["transfer_kind"]] = kinds.get(row["transfer_kind"], 0) + 1
        self.assertEqual(kinds, {"b->bl": 31, "fallthrough->bl": 8})
        fallthrough = {r["ldr_va"] for r in self.sites if r["transfer_kind"] == "fallthrough->bl"}
        self.assertEqual(fallthrough, {
            "0x639c5d2c", "0x639c83f4", "0x639c96da", "0x639c9830",
            "0x639c9e30", "0x639c9e98", "0x639c9ef4", "0x639c9ffa",
        })

    def test_host_extents(self) -> None:
        got = {c["fn_va"]: c["fn_size"] for c in self.consumers}
        self.assertEqual(got, HOSTS)
        self.assertEqual(got["0x639c4434"], 572)                  # next routine starts at 0x639c4670
        for row in self.sites:
            self.assertEqual(row["fn_size"], HOSTS[row["fn_va"]], row["ldr_va"])

    def test_site_hosts_match_consumers(self) -> None:
        self.assertEqual({r["fn_va"] for r in self.sites}, {c["fn_va"] for c in self.consumers})
        for row in self.sites:
            fn = int(row["fn_va"], 16)
            self.assertLessEqual(fn, int(row["ldr_va"], 16), row["ldr_va"])
            self.assertLess(int(row["ldr_va"], 16), fn + row["fn_size"], row["ldr_va"])
            self.assertLessEqual(fn, int(row["transfer_va"], 16), row["ldr_va"])
            self.assertLess(int(row["transfer_va"], 16), fn + row["fn_size"], row["ldr_va"])
        counts: dict[str, int] = {}
        for row in self.sites:
            counts[row["fn_va"]] = counts.get(row["fn_va"], 0) + 1
        self.assertEqual(counts, {
            "0x639c38dc": 4, "0x639c3bcc": 6, "0x639c4434": 2, "0x639c5cb4": 4,
            "0x639c8384": 11, "0x639c9684": 3, "0x639c979c": 1, "0x639c9df8": 1,
            "0x639c9e60": 1, "0x639c9eb4": 2, "0x639ca17c": 1, "0x639cd520": 3,
        })

    def test_evidence_record(self) -> None:
        text = EVIDENCE.read_text(encoding="utf-8")
        self.assertIn("Status:** `verified`", text)
        self.assertIn("dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209", text)
        self.assertIn("imola-nl-opa-c-site-ledger.jsonl", text)
        self.assertIn("imola-nl-opa-c-consumers.jsonl", text)
        self.assertIn("Consumer prose corrected after a re-check", text)
        self.assertNotIn("1570", text)                            # refuted extent must not reappear
        self.assertNotIn("578 B", text)                           # withdrawn extent must not reappear


if __name__ == "__main__":
    unittest.main()
