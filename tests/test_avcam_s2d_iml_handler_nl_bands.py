"""Guards for the committed newline-terminated IMOLA handler ledgers (E4032).

The six ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and committed as
``docs/avcam-map/enchandler-nl-*.jsonl`` / ``dechandler-nl-*.jsonl``. CI has no firmware
image, so this test checks the committed artifacts' internal consistency and the facts the
evidence record claims about them.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
ENC_SITES = MAP / "enchandler-nl-site-ledger.jsonl"
ENC_CONS = MAP / "enchandler-nl-consumers.jsonl"
ENC_PARAMS = MAP / "enchandler-nl-params.jsonl"
DEC_SITES = MAP / "dechandler-nl-site-ledger.jsonl"
DEC_CONS = MAP / "dechandler-nl-consumers.jsonl"
DEC_PARAMS = MAP / "dechandler-nl-params.jsonl"
EVIDENCE = ROOT / "docs" / "evidence" / "4032-avcam-s2d-iml-handler-nl-bands.md"
IMAGE_SHA8 = "dd8f8d0c"
LIVE_LOGGER = "0x63d6c784"
DISCARD_STUB = "0x63c26e94"
ENC_BANDS = {"enc-start": 44, "enc-start-codec1": 42, "enc-start-codec2": 41,
             "enc-start-codec0": 27, "enc-start-tail": 47, "enc-params": 34}
DEC_BANDS = {"dec-start": 44, "dec-parse": 14, "dec-stop": 4, "error": 1}
DEC_EXTENT = {"0x639c4434": 572}


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class ImlHandlerNewlineBandsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.enc = load(ENC_SITES)
        cls.enc_cons = load(ENC_CONS)
        cls.enc_params = load(ENC_PARAMS)
        cls.dec = load(DEC_SITES)
        cls.dec_cons = load(DEC_CONS)
        cls.dec_params = load(DEC_PARAMS)

    def test_counts(self) -> None:
        self.assertEqual(len(self.enc), 235)
        self.assertEqual(len({r["string_va"] for r in self.enc}), 181)
        self.assertEqual(len(self.enc_cons), 2)
        self.assertEqual({c["fn_va"] for c in self.enc_cons}, {"0x639c5cb4", "0x639c8384"})
        self.assertEqual(len(self.dec), 63)
        self.assertEqual(len({r["string_va"] for r in self.dec}), 63)
        self.assertEqual(len(self.dec_cons), 5)
        self.assertEqual({c["fn_va"] for c in self.dec_cons},
                         {"0x639c1b30", "0x639c1d8c", "0x639c258c", "0x639c38dc", "0x639c4434"})

    def test_sites_are_unique_and_sorted(self) -> None:
        for rows in (self.enc, self.dec):
            ldr = [int(r["ldr_va"], 16) for r in rows]
            self.assertEqual(len(ldr), len(set(ldr)))
            self.assertEqual(ldr, sorted(ldr))
            self.assertEqual(len({r["add_va"] for r in rows}), len(rows))

    def test_band_arithmetic(self) -> None:
        enc: dict[str, int] = {}
        for row in self.enc:
            enc[row["band"]] = enc.get(row["band"], 0) + 1
        dec: dict[str, int] = {}
        for row in self.dec:
            dec[row["band"]] = dec.get(row["band"], 0) + 1
        self.assertEqual(enc, ENC_BANDS)
        self.assertEqual(dec, DEC_BANDS)
        self.assertEqual(sum(enc.values()), 235)
        self.assertEqual(sum(dec.values()), 63)

    def test_texts_are_newline_terminated_and_live_sink(self) -> None:
        for rows, prefix in ((self.enc, "[ENCHANDLER]"), (self.dec, "[DECHANDLER]")):
            for row in rows:
                self.assertTrue(row["text"].startswith(prefix), row["text"])
                self.assertTrue(row["text"].endswith("\n"), row["text"])
                self.assertFalse(row["tagged"])
                self.assertEqual(row["transfer_target"], LIVE_LOGGER)
                self.assertNotEqual(row["transfer_target"], DISCARD_STUB)
                self.assertIn(IMAGE_SHA8, row["notes"])

    def test_index_extent_correction(self) -> None:
        # E4032 sections 7.1: the Phase-0 row 0x639c4434 is 6 B too long; the ledger carries 572.
        rows = [r for r in self.dec if r["fn_va"] == "0x639c4434"]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["fn_size"], DEC_EXTENT["0x639c4434"])
        self.assertIn("0x639c4670", rows[0]["notes"])
        other = [r for r in self.dec if r["fn_va"] != "0x639c4434"]
        self.assertEqual({(r["fn_va"], r["fn_size"]) for r in other},
                         {("0x639c1b30", 404), ("0x639c1d8c", 2048), ("0x639c258c", 620), ("0x639c38dc", 752)})

    def test_params_are_one_to_one_with_sites(self) -> None:
        for sites, params, expected in ((self.enc, self.enc_params, 234), (self.dec, self.dec_params, 51)):
            self.assertEqual(len(params), expected)
            by_ldr = {r["ldr_va"]: r for r in sites}
            self.assertEqual(len({r["site_ldr_va"] for r in params}), len(params))
            for row in params:
                self.assertIn(row["site_ldr_va"], by_ldr)
                self.assertEqual(row["format_va"], by_ldr[row["site_ldr_va"]]["string_va"])
                self.assertEqual(row["confidence"], "derived")
        # the only ENC site without a parameters row is the specifier-free ImolaEncStart banner
        covered = {r["site_ldr_va"] for r in self.enc_params}
        self.assertEqual([r["text"] for r in self.enc if r["ldr_va"] not in covered],
                         ["[ENCHANDLER]ImolaEncStart\n"])
        # null struct_offset only for the channel byte and the block-4 copy status
        nulls = {r["field_name"] for r in self.enc_params if r["struct_offset"] is None}
        self.assertEqual(nulls, {"m_ch_id", "chip_id"})

    def test_evidence_record_names_the_ledgers(self) -> None:
        text = EVIDENCE.read_text(encoding="utf-8")
        self.assertTrue(text.splitlines()[0].startswith("# E4032 "))
        for name in ("enchandler-nl-site-ledger.jsonl", "enchandler-nl-consumers.jsonl",
                     "enchandler-nl-params.jsonl", "dechandler-nl-site-ledger.jsonl",
                     "dechandler-nl-consumers.jsonl", "dechandler-nl-params.jsonl"):
            self.assertIn(name, text)
        self.assertIn(IMAGE_SHA8, text)
        # the corrected sink chain (E4032 sections 5.4 and 7.5-7.6)
        self.assertIn("0x639e2b10", text)
        self.assertIn("0x1bac", text)
        self.assertIn("0x63d6c7ac", text)


if __name__ == "__main__":
    unittest.main()
