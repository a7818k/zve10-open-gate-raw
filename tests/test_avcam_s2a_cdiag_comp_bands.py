"""Guards for the newline-terminated ``[CDiag Cd<Component>]`` diagnostic bands (E4045-E4047).

The family has no ``string`` row: ``tools/research/avcam_image.py extract_strings``
accepts ``0x20..0x7e`` only, so every text that ends ``0x0a`` is invisible to the map
DB.  The three site ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``)
and committed as ``docs/avcam-map/cdiag-comp-{core,seq,mem-io}-{site-ledger,consumers}.jsonl``.
CI has no firmware image, so this test checks the committed artifacts' internal
consistency, the facts the evidence records claim about them, and that no site or
text re-claims one of another committed ledger.
"""
from __future__ import annotations

import json
from pathlib import Path

import unittest

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
EVIDENCE = ROOT / "docs" / "evidence"
SOURCES = ROOT / "docs" / "map" / "sources"

BANDS = ("core", "seq", "mem-io")
LEDGERS = {b: MAP / f"cdiag-comp-{b}-site-ledger.jsonl" for b in BANDS}
CONSUMERS = {b: MAP / f"cdiag-comp-{b}-consumers.jsonl" for b in BANDS}
RECORDS = {
    "core": EVIDENCE / "4045-avcam-s2a-cdiag-comp-core-band.md",
    "seq": EVIDENCE / "4046-avcam-s2a-cdiag-comp-seq-band.md",
    "mem-io": EVIDENCE / "4047-avcam-s2a-cdiag-comp-mem-io-band.md",
}

SITES = {"core": 101, "seq": 63, "mem-io": 97}
TEXTS = {"core": 81, "seq": 63, "mem-io": 81}
CONSUMER_ROWS = {"core": 29, "seq": 33, "mem-io": 33}
TOTAL_SITES = 261
TOTAL_TEXTS = 225
TOTAL_FUNCTIONS = 95

IMAGE_SHA8 = "dd8f8d0c"
QUEUE_TERMINAL = "0x635dd470"
DISCARD_STUB = "0x63c26e94"
EMITTERS = {"0x6363e408", "0x6363e468", "0x63d7ac04", "0x63d7ac50"}
SINKS = {"logger", "record"}
KINDS = {"bl", "b", "b.w"}


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class CdiagCompNewlineBandTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sites = {b: load(p) for b, p in LEDGERS.items()}
        cls.cons = {b: load(p) for b, p in CONSUMERS.items()}
        cls.all_sites = [row for b in BANDS for row in cls.sites[b]]

    def test_cut_is_complete_and_disjoint(self) -> None:
        self.assertEqual(len(self.all_sites), TOTAL_SITES)
        for band in BANDS:
            rows = self.sites[band]
            self.assertEqual(len(rows), SITES[band], band)
            self.assertEqual(len({row["string_va"] for row in rows}), TEXTS[band], band)
            for row in rows:
                self.assertEqual(row["band"], f"cdiag-comp-{band}")
        keys = [row["ldr_va"] for row in self.all_sites]
        self.assertEqual(len(set(keys)), TOTAL_SITES, "an LDR site appears twice")
        self.assertEqual(len({row["string_va"] for row in self.all_sites}), TOTAL_TEXTS)
        self.assertEqual(len({row["fn_va"] for row in self.all_sites}), TOTAL_FUNCTIONS)

    def test_every_text_is_one_newline_statement(self) -> None:
        for row in self.all_sites:
            text = row["text"]
            self.assertTrue(text.startswith("[CDiag "), row["ldr_va"])
            self.assertTrue(text.endswith("\n"), row["ldr_va"])
            self.assertNotIn("\x00", text, row["ldr_va"])
            self.assertNotIn("\n", text[:-1], row["ldr_va"])
            self.assertTrue(row["subsystem"].startswith("JpegDiag::"), row["ldr_va"])

    def test_transfers_and_sinks(self) -> None:
        for row in self.all_sites:
            self.assertNotEqual(row["transfer_target"], DISCARD_STUB, row["ldr_va"])
            self.assertIn(row["sink"], SINKS, row["ldr_va"])
            self.assertIn(row["transfer_kind"].split()[0], KINDS, row["ldr_va"])
            chain = row["sink_chain"]
            self.assertTrue(chain, row["ldr_va"])
            self.assertEqual(chain[0], row["transfer_target"], row["ldr_va"])
            terminal = row["terminal_va"]
            self.assertTrue(terminal and terminal.startswith("0x"), row["ldr_va"])
            if row["sink"] == "logger":
                self.assertEqual(terminal, QUEUE_TERMINAL, row["ldr_va"])
            else:
                self.assertNotEqual(terminal, QUEUE_TERMINAL, row["ldr_va"])

    def test_every_site_lies_in_its_declared_extent(self) -> None:
        for row in self.all_sites:
            fn, size = int(row["fn_va"], 16), row["fn_size"]
            self.assertGreater(size, 0, row["ldr_va"])
            self.assertNotEqual(fn & 1, 1, "fn_va is not halfword aligned")
            for key in ("ldr_va", "add_va", "transfer_va"):
                site = int(row[key], 16)
                self.assertGreaterEqual(site, fn, (row["ldr_va"], key))
                self.assertLess(site, fn + size, (row["ldr_va"], key))
            self.assertLessEqual(int(row["ldr_va"], 16), int(row["add_va"], 16))
            self.assertGreaterEqual(int(row["add_va"], 16), int(row["ldr_va"], 16) + 2)

    def test_consumers_cover_the_ledgers(self) -> None:
        for band in BANDS:
            rows = self.cons[band]
            self.assertEqual(len(rows), CONSUMER_ROWS[band], band)
            ledger_fns = {row["fn_va"] for row in self.sites[band]}
            ledger_sites = {row["ldr_va"] for row in self.sites[band]}
            seen: set[str] = set()
            for row in rows:
                self.assertEqual(row["band"], f"cdiag-comp-{band}")
                self.assertIn(row["fn_va"], ledger_fns, band)
                self.assertIsInstance(row["sites"], int, row["fn_va"])
                self.assertEqual(row["sites"], len(row["site_ldr_vas"]), row["fn_va"])
                self.assertTrue(set(row["site_ldr_vas"]) <= ledger_sites, row["fn_va"])
                seen.update(row["site_ldr_vas"])
            self.assertEqual(seen, ledger_sites, band)
            self.assertEqual(sum(row["sites"] for row in rows), SITES[band], band)

    def test_no_site_or_text_is_claimed_by_another_ledger(self) -> None:
        ours = {p.name for p in LEDGERS.values()} | {p.name for p in CONSUMERS.values()}
        claimed: set[str] = set()
        for path in sorted(MAP.glob("*.jsonl")):
            if path.name in ours:
                continue
            for row in load(path):
                for key in ("ldr_va", "site_ldr_va", "site_va", "string_va"):
                    value = row.get(key)
                    if isinstance(value, str) and value.startswith("0x"):
                        claimed.add(value)
                for value in row.get("site_ldr_vas") or ():
                    if isinstance(value, str) and value.startswith("0x"):
                        claimed.add(value)
        overlaps = [row["ldr_va"] for row in self.all_sites if row["ldr_va"] in claimed]
        self.assertEqual(overlaps, [], "CDiag component site re-claimed from another ledger")
        text_overlaps = [row["string_va"] for row in self.all_sites if row["string_va"] in claimed]
        self.assertEqual(text_overlaps, [], "CDiag component text already in another ledger")

    def test_emitters_are_known_and_shared(self) -> None:
        targets = {row["transfer_target"] for row in self.all_sites}
        self.assertLessEqual(targets - EMITTERS, {
            "0x6363c758", "0x6363c336", "0x6363c710", "0x6363c34a",
            "0x6363e19c", "0x6363eb36", "0x636414a2", "0x63641556", "0x63a109b4",
        })
        self.assertIn("0x6363e408", targets)
        self.assertIn("0x6363e468", targets)

    def test_evidence_records_state_the_family(self) -> None:
        for band, path in RECORDS.items():
            self.assertTrue(path.is_file(), path.name)
            text = path.read_text(encoding="utf-8")
            self.assertIn(IMAGE_SHA8, text, path.name)
            self.assertIn(str(SITES[band]), text, path.name)
            self.assertIn(QUEUE_TERMINAL, text, path.name)
        for band, path in RECORDS.items():
            record_id = f"E{path.name[:4]}"
            registered = any(
                record_id in source.read_text(encoding="utf-8")
                for source in sorted(SOURCES.glob("*.toml"))
            )
            self.assertTrue(registered, f"{path.name} is registered in no map area")


if __name__ == "__main__":
    unittest.main()
