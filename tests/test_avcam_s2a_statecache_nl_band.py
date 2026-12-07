"""Guards for the newline-terminated ``[STATECACHE]`` bands (E4039-E4042).

The family has no ``string`` row: ``tools/research/avcam_image.py extract_strings``
accepts ``0x20..0x7e`` only, so every text that ends ``0x0a`` is invisible to the map
DB.  The four site ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and
committed as ``docs/avcam-map/statecache-nl-{a,b,c,d}-{site-ledger,consumers,params}.jsonl``.
CI has no firmware image, so this test checks the committed artifacts' internal
consistency, the facts the evidence records claim about them, and that no site or text
re-claims one of another committed ledger.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
EVIDENCE = ROOT / "docs" / "evidence"
SOURCES = ROOT / "docs" / "map" / "sources"

BANDS = ("a", "b", "c", "d")
LEDGERS = {b: MAP / f"statecache-nl-{b}-site-ledger.jsonl" for b in BANDS}
CONSUMERS = {b: MAP / f"statecache-nl-{b}-consumers.jsonl" for b in BANDS}
PARAMS = {b: MAP / f"statecache-nl-{b}-params.jsonl" for b in ("a", "b", "c")}
RECORDS = {b: EVIDENCE / f"40{39 + i}-avcam-s2a-statecache-nl-band-{b}.md"
           for i, b in enumerate(BANDS)}

SITES = {"a": 38, "b": 24, "c": 24, "d": 33}
TEXTS = {"a": 38, "b": 24, "c": 23, "d": 31}
CONSUMER_ROWS = {"a": 1, "b": 1, "c": 5, "d": 22}
PARAM_ROWS = {"a": 67, "b": 46, "c": 30}

IMAGE_SHA8 = "dd8f8d0c"
SHIM = "0x63d6c784"
QUEUE = "0x639e2854"
JOIN_VA = "0x6369d346"
JOIN_SITE = "0x6369d2d2"
EXTRA_CONSUMER = "0x6369aafc"
SUBSYSTEM = "sfmc_enc::sfmc_enc_state_cacherec"
STACK_RE = re.compile(r"^sp\+0x[0-9a-f]+$")


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class StateCacheNewlineBandTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sites = {b: load(p) for b, p in LEDGERS.items()}
        cls.cons = {b: load(p) for b, p in CONSUMERS.items()}
        cls.params = {b: load(p) for b, p in PARAMS.items()}
        cls.all_sites = [row for b in BANDS for row in cls.sites[b]]

    def test_cut_is_complete_and_disjoint(self) -> None:
        self.assertEqual(len(self.all_sites), 119)
        for band in BANDS:
            rows = self.sites[band]
            self.assertEqual(len(rows), SITES[band], band)
            self.assertEqual(len({row["string_va"] for row in rows}), TEXTS[band], band)
            for row in rows:
                self.assertEqual(row["band"], f"statecache-nl-{band}")
        keys = [row["ldr_va"] for row in self.all_sites]
        self.assertEqual(len(set(keys)), 119, "an LDR site appears twice")
        text_vas = [row["string_va"] for row in self.all_sites]
        self.assertEqual(len(set(text_vas)), 116, "a text is shared by two bands")

    def test_every_text_is_one_newline_statement(self) -> None:
        for row in self.all_sites:
            self.assertTrue(row["text"].startswith("[STATECACHE]"), row["ldr_va"])
            self.assertTrue(row["text"].endswith("\n"), row["ldr_va"])
            self.assertNotIn("\x00", row["text"])
            self.assertNotIn("\n", row["text"][:-1], row["ldr_va"])

    def test_transfers_and_sink(self) -> None:
        kinds = {"bl": 0, "b": 0, "b.w": 0}
        for row in self.all_sites:
            self.assertEqual(row["sink"], "live-formatter")
            self.assertEqual(row["terminal_va"], QUEUE)
            self.assertGreater(row["fn_size"], 0, row["ldr_va"])
            kinds[row["transfer_kind"]] += 1
            if row["ldr_va"] == JOIN_SITE:
                self.assertEqual(row["transfer_kind"], "b")
                self.assertEqual(row["transfer_target"], JOIN_VA)
                self.assertIn(JOIN_VA, row["sink_chain"])
            else:
                self.assertEqual(row["transfer_kind"], "bl")
                self.assertEqual(row["transfer_target"], SHIM)
            self.assertIn(SHIM, row["sink_chain"])
        self.assertEqual(kinds, {"bl": 118, "b": 1, "b.w": 0})
        self.assertEqual(sum(1 for row in self.all_sites if row["ldr_va"] == JOIN_SITE), 1)

    def test_stack_layout_names_the_format_pointer(self) -> None:
        for row in self.all_sites:
            slots = {slot["offset"]: slot["value"] for slot in row["stack_args"]}
            for offset in ("sp+0x0", "sp+0x4", "sp+0x8", "sp+0xc", "sp+0x10"):
                self.assertIn(offset, slots, row["ldr_va"])
                self.assertRegex(offset, STACK_RE)
            if "%" in row["text"]:
                # every conversion site writes its operands from sp+0x14 on; a banner has none
                self.assertIn("sp+0x14", slots, row["ldr_va"])
            self.assertIn(row["string_va"], slots["sp+0x10"], row["ldr_va"])
            for value in slots.values():
                self.assertIsInstance(value, str)
                self.assertTrue(value.strip(), row["ldr_va"])

    def test_every_site_lies_in_its_declared_extent(self) -> None:
        for row in self.all_sites:
            fn, size, site = int(row["fn_va"], 16), row["fn_size"], int(row["ldr_va"], 16)
            self.assertGreaterEqual(site, fn, row["ldr_va"])
            self.assertLess(site, fn + size, row["ldr_va"])
            self.assertNotEqual(fn & 1, 1, "fn_va is not halfword aligned")

    def test_consumers_cover_the_ledgers(self) -> None:
        total = 0
        for band in BANDS:
            rows = self.cons[band]
            self.assertEqual(len(rows), CONSUMER_ROWS[band], band)
            ledger_fns = {row["fn_va"] for row in self.sites[band]}
            extra = {row["fn_va"] for row in rows} - ledger_fns
            self.assertLessEqual(extra, {EXTRA_CONSUMER}, band)
            for row in rows:
                self.assertEqual(row["band"], f"statecache-nl-{band}")
                self.assertEqual(row["subsystem"], SUBSYSTEM)
                self.assertIsInstance(row["sites"], int)
                if row["fn_va"] == EXTRA_CONSUMER:
                    self.assertEqual(row["sites"], 0, "the neighbour row carries no site")
            self.assertEqual(sum(row["sites"] for row in rows), SITES[band], band)
            total += sum(row["sites"] for row in rows)
        self.assertEqual(total, 119)

    def test_params_cover_every_specifier_of_their_band(self) -> None:
        for band, rows in self.params.items():
            self.assertEqual(len(rows), PARAM_ROWS[band], band)
            text_vas = {row["string_va"] for row in self.sites[band]}
            site_keys = {row["ldr_va"] for row in self.sites[band]}
            for row in rows:
                self.assertEqual(row["band"], f"statecache-nl-{band}")
                self.assertIn(row["site_ldr_va"], site_keys, row["format_va"])
                self.assertIn(row["format_va"], text_vas, row["format_va"])
                self.assertGreaterEqual(int(row["width"]), 1)
                self.assertIn(row["signed"], (True, False))
                self.assertTrue(str(row["field_name"]).strip(), row["format_va"])

    def test_no_site_or_text_is_claimed_by_another_ledger(self) -> None:
        claimed: dict[str, str] = {}
        for path in sorted(MAP.glob("*.jsonl")):
            if path.name.startswith("statecache-nl-"):
                continue
            for row in load(path):
                for key in ("ldr_va", "site_ldr_va", "site_va", "string_va"):
                    value = row.get(key)
                    if isinstance(value, str) and value.startswith("0x"):
                        claimed.setdefault(value, path.name)
        overlaps = [row["ldr_va"] for row in self.all_sites if row["ldr_va"] in claimed]
        self.assertEqual(overlaps, [], "STATECACHE newline site re-claimed from another ledger")
        for row in self.all_sites:
            self.assertNotIn(row["string_va"], claimed, "STATECACHE newline text already in another ledger")

    def test_evidence_records_state_the_family(self) -> None:
        for band, path in RECORDS.items():
            self.assertTrue(path.is_file(), path.name)
            text = path.read_text(encoding="utf-8")
            self.assertIn(IMAGE_SHA8, text, path.name)
            self.assertIn(str(SITES[band]), text, path.name)
            self.assertIn(SHIM, text, path.name)
        for band, path in RECORDS.items():
            record_id = f"E{path.name[:4]}"
            registered = any(
                record_id in source.read_text(encoding="utf-8")
                for source in sorted(SOURCES.glob("*.toml"))
            )
            self.assertTrue(registered, f"{path.name} is registered in no map area")


if __name__ == "__main__":
    unittest.main()
