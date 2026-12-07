"""Guards for the committed `[IMLENCPRM ]` / `[IMLENCCTRL]` newline band ledgers (E4054).

The three ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and committed as
``docs/avcam-map/imola-nl-prm-*.jsonl``. CI has no firmware image, so this test checks the committed
artifacts' internal consistency and the facts the evidence record claims about them.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
SITES = MAP / "imola-nl-prm-site-ledger.jsonl"
CONS = MAP / "imola-nl-prm-consumers.jsonl"
PARAMS = MAP / "imola-nl-prm-params.jsonl"
EVIDENCE = ROOT / "docs" / "evidence" / "4054-avcam-s2d-imola-nl-prm.md"
IMAGE_SHA8 = "dd8f8d0c"
LIVE_LOGGER = "0x63d6c784"
DISCARD_STUB = "0x63c26e94"
PREFIXES = ("[IMLENCPRM ]", "[IMLENCCTRL]")
BANDS = {"enc-ctrl": 2, "enc-param-guard": 13, "enc-param-cfg": 5, "enc-queue": 21}
SITE_KEYS = {"band", "tagged", "string_va", "text", "subsystem", "ldr_va", "add_va", "fn_va",
             "fn_size", "transfer_va", "transfer_kind", "transfer_target", "r0", "r1", "r2", "r3",
             "stack_args", "gate", "reachable_by", "notes"}
CONS_KEYS = {"fn_va", "fn_size", "subsystem", "identity", "role", "inputs", "outputs", "calls",
             "returns", "notes"}
PARAM_KEYS = {"format_va", "text", "field_name", "site_ldr_va", "band", "block", "operand_register",
              "chain", "base", "struct_offset", "width", "sign", "in_request_struct", "confidence",
              "site_transfer_va", "notes"}


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class ImolaNlPrmBandTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sites = load(SITES)
        cls.cons = load(CONS)
        cls.params = load(PARAMS)

    def test_counts(self) -> None:
        self.assertEqual(len(self.sites), 41)
        self.assertEqual(len({r["ldr_va"] for r in self.sites}), 41)
        self.assertEqual(len({r["string_va"] for r in self.sites}), 32)
        self.assertEqual(len({r["fn_va"] for r in self.sites}), 23)
        self.assertEqual(len(self.cons), 23)
        self.assertEqual({c["fn_va"] for c in self.cons}, {r["fn_va"] for r in self.sites})
        self.assertEqual(len(self.params), 14)

    def test_sites_are_unique_and_sorted(self) -> None:
        ldr = [int(r["ldr_va"], 16) for r in self.sites]
        self.assertEqual(len(ldr), len(set(ldr)))
        self.assertEqual(ldr, sorted(ldr))
        self.assertEqual(len({r["add_va"] for r in self.sites}), len(self.sites))
        # the ADD follows the LDR by 2..12 bytes (five pairs have a store between)
        for row in self.sites:
            gap = int(row["add_va"], 16) - int(row["ldr_va"], 16)
            self.assertIn(gap, (2, 4, 6, 8, 10, 12), row["ldr_va"])

    def test_band_arithmetic(self) -> None:
        bands: dict[str, int] = {}
        for row in self.sites:
            bands[row["band"]] = bands.get(row["band"], 0) + 1
        self.assertEqual(bands, BANDS)
        self.assertEqual(sum(bands.values()), 41)
        # the two [IMLENCCTRL] texts sit below the [IMLENCPRM ] window
        ctrl = {r["string_va"] for r in self.sites if r["text"].startswith("[IMLENCCTRL]")}
        self.assertEqual(ctrl, {"0x63f5cbb4", "0x63f5cbe1"})

    def test_texts_are_newline_terminated_and_live_sink(self) -> None:
        for row in self.sites:
            self.assertTrue(row["text"].startswith(PREFIXES), row["text"])
            self.assertTrue(row["text"].endswith("\n"), row["text"])
            self.assertFalse(row["tagged"])
            self.assertNotEqual(row["transfer_target"], DISCARD_STUB)
            self.assertIn(LIVE_LOGGER, row["notes"])
            self.assertIn(DISCARD_STUB, row["notes"])
            self.assertIn(IMAGE_SHA8, row["notes"])
        # both transfer kinds are present: direct bl and the b/b.w thunk into a shared log block
        kinds = {r["transfer_kind"] for r in self.sites}
        self.assertEqual(kinds, {"bl", "b", "b.w"})
        self.assertEqual(sum(1 for r in self.sites if r["transfer_kind"] == "bl"), 29)
        self.assertEqual(sum(1 for r in self.sites if r["transfer_kind"] in ("b", "b.w")), 12)

    def test_required_keys(self) -> None:
        for rows, keys in ((self.sites, SITE_KEYS), (self.cons, CONS_KEYS), (self.params, PARAM_KEYS)):
            for row in rows:
                self.assertEqual(set(row), keys)
        for row in self.sites:
            for arg in ("r0", "r1", "r2", "r3"):
                self.assertTrue(row[arg])
            self.assertTrue(row["stack_args"])
            self.assertIn("offset", row["stack_args"][0])
            self.assertIn("source", row["stack_args"][0])

    def test_params_point_at_known_sites(self) -> None:
        by_ldr = {r["ldr_va"]: r for r in self.sites}
        self.assertEqual(len({p["site_ldr_va"] for p in self.params}), len(self.params))
        for row in self.params:
            self.assertIn(row["site_ldr_va"], by_ldr)
            self.assertEqual(row["format_va"], by_ldr[row["site_ldr_va"]]["string_va"])
            self.assertEqual(row["text"], by_ldr[row["site_ldr_va"]]["text"])
            self.assertEqual(row["confidence"], "derived")
            self.assertIn(IMAGE_SHA8, row["notes"])
            self.assertTrue(row["struct_offset"].startswith("0x"))
            if row["site_ldr_va"] == "0x639d6dc0":
                self.assertEqual(row["struct_offset"], "0x7b4")
            if row["site_ldr_va"] >= "0x639d7854":
                self.assertIn("r4", row["base"])
                self.assertNotIn("r0/r5", row["base"])
        self.assertEqual({p["field_name"] for p in self.params},
                         {"total_chip_num", "ScanMode", "InputFormat", "discriminator", "CodingStr",
                          "enc_30p_type", "VuiFlags", "RcMethod",
                          "stream_type (m_open_param.stream_type)", "gate_7b4"})

    def test_evidence_record_names_the_ledgers(self) -> None:
        text = EVIDENCE.read_text(encoding="utf-8")
        self.assertTrue(text.splitlines()[0].startswith("# E4054 "))
        self.assertIn("ev_9297f395fa4908cc7b10a522650bcdc2cd499e3b75dad2b1303a8d92a609b5b3", text)
        for name in ("imola-nl-prm-site-ledger.jsonl", "imola-nl-prm-consumers.jsonl",
                     "imola-nl-prm-params.jsonl", "test_avcam_s2d_imola_nl_prm.py"):
            self.assertIn(name, text)
        self.assertIn(IMAGE_SHA8, text)
        self.assertIn("20 small helpers", text)
        self.assertNotIn("19 small helpers", text)
        self.assertIn("0x639e2c80", text)
        for addr in ("0x63d6c784", "0x639e2b60", "0x639e2b10", "0x63c26e94", "0x639d6f3e",
                     "0x639d77be", "0x639d6e12"):
            self.assertIn(addr, text)
        self.assertIn("ledger census, transfers and extents verified by an independent verifier", text)


    def test_entries_extents_and_callers(self) -> None:
        fns = {r["fn_va"]: r["fn_size"] for r in self.cons}
        self.assertEqual(fns["0x639d6a48"], 236)
        self.assertEqual(fns["0x639d8704"], 112)
        self.assertEqual(fns["0x639d86a4"], 96)
        self.assertNotIn("0x639d6a4a", fns)
        self.assertNotIn("0x639d8706", fns)
        # the small helpers tile exactly: each entry is the previous end
        chain = sorted(v for v in fns if 0x639d8468 <= int(v, 16) <= 0x639d8cbc)
        for prev, nxt in zip(chain, chain[1:]):
            self.assertEqual(int(prev, 16) + fns[prev], int(nxt, 16), prev)
        self.assertEqual(len(chain), 20)
        self.assertEqual(int("0x639d8cbc", 16) + fns["0x639d8cbc"], 0x639d8d20)
        self.assertEqual(int("0x639d6a48", 16) + fns["0x639d6a48"], 0x639d6b34)
        for row in self.sites:
            self.assertNotEqual(row["reachable_by"], "no indexed call site")
        ctrl = [r for r in self.sites if r["fn_va"] == "0x639d6a48"]
        self.assertEqual(len(ctrl), 2)
        for r in ctrl:
            self.assertIn("0x6451c884", r["reachable_by"])
        enq = [r for r in self.sites if r["fn_va"] == "0x639d8704"]
        self.assertEqual(len(enq), 1)
        self.assertEqual(enq[0]["reachable_by"], "0x639df0b8 (bl 0x639df114, bl 0x639df16a)")
        for c in self.cons:
            if c["fn_va"] in ("0x639d6a48", "0x639d8704"):
                self.assertNotIn("Callers (call_edge): none", c["notes"])
        self.assertIn("0x639df114", json.dumps(self.cons))


if __name__ == "__main__":
    unittest.main()
