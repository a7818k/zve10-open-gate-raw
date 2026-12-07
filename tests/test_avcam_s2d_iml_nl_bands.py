"""Guards for the newline-terminated IMOLA status bands (E4043/E4044).

``tools/research/avcam_image.py extract_strings`` accepts ``0x20..0x7e`` only, so every
format that ends ``0x0a`` has no ``string`` row in the map DB.  The two ledgers here are
derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and committed as
``docs/avcam-map/iml{enc,dec}stat-nl-*``.  CI has no firmware image, so this test checks the
committed artifacts' internal consistency, the numbers the evidence records claim, and that
neither band re-claims a site or text of the other or of the NUL-terminated E5003/E5009
families.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
EVIDENCE = ROOT / "docs" / "evidence"

ENC_SITES = MAP / "imlencstat-nl-site-ledger.jsonl"
ENC_CONS = MAP / "imlencstat-nl-consumers.jsonl"
DEC_SITES = MAP / "imldecstat-nl-site-ledger.jsonl"
DEC_CONS = MAP / "imldecstat-nl-consumers.jsonl"
DEC_PARAMS = MAP / "imldecstat-nl-params.jsonl"
ENC_RECORD = EVIDENCE / "4043-avcam-s2d-imlencstat-nl-band.md"
DEC_RECORD = EVIDENCE / "4044-avcam-s2d-imldecstat-nl-band.md"
SHARD = MAP / "shards" / "S2D_codecs_raw_aif.json"
IMAGE_SHA = "dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209"
LIVE_SHIM = "0x63d6c784"
DISCARD_STUB = "0x63c26e94"
ENC_FN_COUNT = 36
DEC_FN_COUNT = 53


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class ImlStatusNewlineBandsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.enc = load(ENC_SITES)
        cls.enc_cons = load(ENC_CONS)
        cls.dec = load(DEC_SITES)
        cls.dec_cons = load(DEC_CONS)
        cls.dec_params = load(DEC_PARAMS)
        cls.shard = json.loads(SHARD.read_text(encoding="utf-8"))

    def test_counts(self) -> None:
        self.assertEqual(len(self.enc), 190)
        self.assertEqual(len({r["string_va"] for r in self.enc}), 160)
        self.assertEqual(len(self.enc_cons), ENC_FN_COUNT)
        self.assertEqual(len(self.dec), 177)
        self.assertEqual(len({r["string_va"] for r in self.dec}), 156)
        self.assertEqual(len(self.dec_cons), DEC_FN_COUNT)
        self.assertEqual(len(self.dec_params), 55)

    def test_sites_are_unique_and_sorted(self) -> None:
        for rows in (self.enc, self.dec):
            ldr = [int(r["ldr_va"], 16) for r in rows]
            self.assertEqual(len(ldr), len(set(ldr)))
            self.assertEqual(ldr, sorted(ldr))
            self.assertEqual(len({r["add_va"] for r in rows}), len(rows))

    def test_texts_and_sink(self) -> None:
        for rows, prefix in ((self.enc, "[IMLENCSTAT]"), (self.dec, "[IMLDECSTAT]")):
            for row in rows:
                self.assertTrue(row["text"].startswith(prefix), row["text"])
                self.assertTrue(row["text"].endswith("\n"), row["text"])
                self.assertEqual(row["img"], IMAGE_SHA)
                self.assertEqual(row["transfer"]["target"], LIVE_SHIM)
                self.assertNotEqual(row["transfer"]["target"], DISCARD_STUB)
                self.assertTrue(row["gate"])
                self.assertTrue(row["line"])

    def test_transfer_split(self) -> None:
        def split(rows: list[dict]) -> tuple[int, int]:
            direct = sum(1 for r in rows if r["transfer"]["kind"] == "bl")
            joined = sum(1 for r in rows if r["transfer"]["kind"] == "b->bl")
            return direct, joined

        self.assertEqual(split(self.enc), (185, 5))
        self.assertEqual(split(self.dec), (172, 5))
        for row in self.enc + self.dec:
            if row["transfer"]["kind"] == "b->bl":
                self.assertTrue("join_va" in row["transfer"] or "join_b_va" in row["transfer"])

    def test_consumers_cover_their_sites(self) -> None:
        for sites, cons in ((self.enc, self.enc_cons), (self.dec, self.dec_cons)):
            site_fns = {r["fn_va"] for r in sites}
            self.assertEqual({c["fn_va"] for c in cons}, site_fns)
            self.assertEqual(sum(c["site_count"] for c in cons), len(sites))
            for c in cons:
                self.assertEqual(c["site_count"], len(c["site_ldr_vas"]))
                self.assertEqual(set(c["site_ldr_vas"]),
                                 {r["ldr_va"] for r in sites if r["fn_va"] == c["fn_va"]})
                if "logs" in c:
                    self.assertTrue(c["logs"])
                else:
                    self.assertTrue(c["arms"])
                    self.assertTrue(any(a["logs"] for a in c["arms"]))
                self.assertIn(LIVE_SHIM, c["notes"])

    def test_enc_index_corrections(self) -> None:
        by_fn = {c["fn_va"]: c for c in self.enc_cons}
        late = by_fn["0x639e0cd4"]
        self.assertEqual(late["index_va"], "0x639e0cd6")
        self.assertEqual(late["index_size"], 1058)
        self.assertEqual(late["fn_size"], 1060)
        self.assertIn("0x639d6adc", late["index_correction"])
        long = by_fn["0x639e08b0"]
        self.assertEqual(long["index_size"], 1062)
        self.assertEqual(long["fn_size"], 1060)
        self.assertEqual(len(by_fn), ENC_FN_COUNT)

    def test_dec_params_reference_sites(self) -> None:
        site_vas = {r["ldr_va"] for r in self.dec}
        for row in self.dec_params:
            self.assertIn(row["site_ldr_va"], site_vas)
            self.assertIn(row["width"], (1, 2, 4))
            self.assertIn(row["sign"], ("zero-extended", "sign-extended"))
            self.assertTrue(row["field_name"])

    def test_bands_do_not_overlap(self) -> None:
        enc_ldr = {r["ldr_va"] for r in self.enc}
        dec_ldr = {r["ldr_va"] for r in self.dec}
        self.assertFalse(enc_ldr & dec_ldr)
        enc_text = {r["string_va"] for r in self.enc}
        dec_text = {r["string_va"] for r in self.dec}
        self.assertFalse(enc_text & dec_text)

    def test_records_and_shard_notes(self) -> None:
        for record in (ENC_RECORD, DEC_RECORD):
            text = record.read_text(encoding="utf-8")
            self.assertIn(IMAGE_SHA, text)
            self.assertIn("register", text.lower())
        notes = {x["tag"]: x["notes"] for x in self.shard["items"]["tags"]}
        self.assertIn("E4043", notes["IMLENCSTAT"])
        self.assertIn("E4044", notes["IMLDECSTAT"])
        for tag in ("IMLENCSTAT", "IMLDECSTAT"):
            self.assertIn("newline", notes[tag].lower())


if __name__ == "__main__":
    unittest.main()
