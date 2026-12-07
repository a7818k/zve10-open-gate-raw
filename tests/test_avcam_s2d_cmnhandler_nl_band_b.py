"""Guards for the committed newline-terminated [CMNHANDLER] band-b artifacts (E4049).

The ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and committed as
``docs/avcam-map/cmnhandler-nl-b-*.jsonl``. CI has no firmware image, so this test checks the
committed artifacts' internal consistency and the facts the evidence record claims about them.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
SITES = MAP / "cmnhandler-nl-b-site-ledger.jsonl"
CONS = MAP / "cmnhandler-nl-b-consumers.jsonl"
EVIDENCE = ROOT / "docs" / "evidence" / "4049-avcam-s2d-cmnhandler-nl-band-b.md"
IMAGE_SHA = "dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209"
FN_VA = "0x639c1400"
FN_SIZE = 1092
LIVE_LOGGER = "0x63d6c784"
GATE_FORWARD = "0x639e2b60"
TERMINAL = "0x639e2b10"
DISCARD_STUB = "0x63c26e94"
BANDS = {"cmn-create": 1, "cmn-mode": 1, "cmn-params-fields": 14,
         "cmn-params-buffers": 8, "cmn-error": 1}
ROW_KEYS = {"band", "string_va", "text", "ldr_va", "add_va", "fn_va", "fn_size",
            "transfer_va", "transfer_kind", "transfer_target", "sink", "sink_chain",
            "terminal_va", "r0", "r1", "r2", "r3", "stack_args", "gate",
            "reachable_by", "tagged", "notes"}
CONS_KEYS = {"fn_va", "fn_size", "subsystem", "identity", "role", "inputs",
             "outputs", "calls", "returns", "notes"}


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class CmnHandlerNewlineBandBTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load(SITES)
        cls.cons = load(CONS)

    def test_counts_and_contracts(self) -> None:
        self.assertEqual(len(self.rows), 25)
        self.assertEqual(len(self.cons), 1)
        self.assertEqual(set(self.rows[0]), ROW_KEYS)
        self.assertEqual(set(self.cons[0]), CONS_KEYS)
        self.assertEqual((self.cons[0]["fn_va"], self.cons[0]["fn_size"]), (FN_VA, FN_SIZE))
        self.assertEqual(len({r["ldr_va"] for r in self.rows}), 25)
        self.assertEqual(len({r["add_va"] for r in self.rows}), 25)
        self.assertEqual(len({r["string_va"] for r in self.rows}), 25)
        self.assertEqual(len({r["text"] for r in self.rows}), 25)

    def test_sites_are_sorted_and_in_extent(self) -> None:
        ldr = [int(r["ldr_va"], 16) for r in self.rows]
        self.assertEqual(ldr, sorted(ldr))
        text = [int(r["string_va"], 16) for r in self.rows]
        self.assertEqual(text, sorted(text))
        self.assertEqual(min(ldr), 0x639C1446)
        self.assertEqual(max(ldr), 0x639C17C0)
        self.assertEqual((min(text), max(text)), (0x63F558D8, 0x63F55C18))
        self.assertEqual({(r["fn_va"], r["fn_size"]) for r in self.rows}, {(FN_VA, FN_SIZE)})

    def test_band_arithmetic(self) -> None:
        counts: dict[str, int] = {}
        for row in self.rows:
            counts[row["band"]] = counts.get(row["band"], 0) + 1
        self.assertEqual(counts, BANDS)
        self.assertEqual(sum(counts.values()), 25)

    def test_texts_and_live_sink(self) -> None:
        for row in self.rows:
            self.assertTrue(row["text"].startswith("[CMNHANDLER]"), row["text"])
            self.assertTrue(row["text"].endswith("\n"), row["text"])
            self.assertFalse(row["tagged"])
            self.assertEqual(row["transfer_kind"], "bl")
            self.assertEqual(row["transfer_target"], LIVE_LOGGER)
            self.assertNotEqual(row["transfer_target"], DISCARD_STUB)
            self.assertEqual(row["sink"], "logger")
            self.assertEqual(row["sink_chain"], [LIVE_LOGGER, GATE_FORWARD])
            self.assertEqual(row["terminal_va"], TERMINAL)
            self.assertNotEqual(row["terminal_va"], LIVE_LOGGER)
            self.assertTrue(row["notes"].endswith(IMAGE_SHA))

    def test_transfer_sites(self) -> None:
        self.assertEqual(len({r["transfer_va"] for r in self.rows}), 25)
        self.assertEqual(min(int(r["transfer_va"], 16) for r in self.rows), 0x639C1456)
        self.assertEqual(max(int(r["transfer_va"], 16) for r in self.rows), 0x639C17D0)

    def test_argument_contract(self) -> None:
        self.assertEqual(self.rows[0]["text"], "[CMNHANDLER]ImolaCreateCh\n")
        self.assertEqual(self.rows[-1]["text"], "[CMNHANDLER]ImolaCreateCh Error\n")
        for row in self.rows:
            self.assertEqual(len(row["stack_args"]), 6)
            self.assertEqual([a["offset"] for a in row["stack_args"]],
                             ["sp+0x0", "sp+0x4", "sp+0x8", "sp+0xc", "sp+0x10", "sp+0x14"])
            self.assertIn("0x639c1410 ldr r6,[pc,#0x3c8]", row["stack_args"][2]["source"])
            self.assertNotIn("#0x3c]", row["stack_args"][2]["source"])
            self.assertIn("0x639c1420 add r6,pc", row["stack_args"][2]["source"])
            self.assertIn("0x63f5559d", row["stack_args"][2]["source"])
            self.assertIn(row["string_va"], row["stack_args"][4]["source"])
            self.assertIn("0x639cd798", row["reachable_by"])
        # the banner has no formatter value; the gated error line leaves the RoiMapBuf size
        # word stored at 0x639c1760 live in the [sp,#0x14] slot; both log level 0
        banner, error = self.rows[0], self.rows[-1]
        self.assertTrue(banner["stack_args"][5]["source"].startswith("no store"))
        self.assertIn("0x639c1760 str r3, [sp, #0x14]", error["stack_args"][5]["source"])
        self.assertIn("0x639c17b6..0x639c17d0", error["stack_args"][5]["source"])
        self.assertNotIn("no store", error["stack_args"][5]["source"])
        for row in (banner, error):
            self.assertTrue(row["r3"].endswith("(log level 0)"))
        for row in self.rows[1:-1]:
            self.assertTrue(row["r3"].endswith("(log level 3)"))
        mode = self.rows[1]
        self.assertEqual(mode["band"], "cmn-mode")
        self.assertIn("str.w sl, [sp, #0x14]", mode["stack_args"][5]["source"])
        self.assertIn("0x639c1408 mov sl, r2", mode["stack_args"][5]["source"])
        codec = next(r for r in self.rows if "CodecType" in r["text"])
        self.assertIn("0x639c1536 str.w r8, [sp, #0xc]", codec["stack_args"][3]["source"])
        self.assertIn("0x639c1422 mov.w r8, #0x68", codec["stack_args"][3]["source"])
        self.assertTrue(self.rows[-1]["gate"].startswith("0x639c17b0 cmp r0, #0xff"))
        self.assertIn("0x639c17b4", self.rows[-1]["gate"])
        self.assertTrue(self.rows[0]["gate"].startswith("none:"))

    def test_extent_is_not_corrected(self) -> None:
        for row in self.rows:
            self.assertEqual(row["fn_size"], 1092)
            self.assertIn("0x639c1844", row["notes"])
            self.assertIn("0x639c17dc..0x639c1843", row["notes"])

    def test_consumer_contract(self) -> None:
        c = self.cons[0]
        for key in ("identity", "role", "inputs", "outputs", "returns", "notes"):
            self.assertTrue(c[key], key)
        self.assertEqual(c["calls"], ["0x63c11654", "0x639e2ac4", "0x63d6c784",
                                      "0x63ac7970", "0x639e13ac"])
        for token in ("0x63f5559d", "0x639e13ac", "0x63ac7970", "0x63d6c784", "0x639cd798"):
            self.assertIn(token, c["notes"] + c["identity"] + c["role"] + c["inputs"])
        self.assertIn("0x34-byte", c["inputs"])
        self.assertIn("0xff", c["outputs"])
        self.assertIn("sp+0x28..sp+0x2b", c["role"])
        self.assertIn("no stack argument", c["role"])
        self.assertNotIn("0x2c-byte", c["role"] + c["outputs"] + c["notes"])
        self.assertTrue(c["notes"].endswith(IMAGE_SHA))

    def test_evidence_record_names_the_artifacts(self) -> None:
        text = EVIDENCE.read_text(encoding="utf-8")
        self.assertTrue(text.splitlines()[0].startswith("# E4049 "))
        self.assertIn("- **Status:** `verified`", text)
        for name in ("cmnhandler-nl-b-site-ledger.jsonl", "cmnhandler-nl-b-consumers.jsonl",
                     "test_avcam_s2d_cmnhandler_nl_band_b.py", "0x639c1400", "1092"):
            self.assertIn(name, text)
        self.assertIn(IMAGE_SHA, text)
        self.assertIn("ev_ece653b8ec2c16d1c99b78ac617cd2d82c1df5bed4176e31671a70488803694a", text)
        # the live-logger chain does not stop at the wrapper: it forwards to 0x639e2b60 and the
        # terminal routine is the 80-byte 0x639e2b10
        for token in ("0x63d6c7a4", GATE_FORWARD, TERMINAL, "0x639e2b58", "0x639e2b5c",
                      "0x63f606a1", "0x63ace2fc", "80 B"):
            self.assertIn(token, text)
        self.assertIn(f'`sink_chain = ["{LIVE_LOGGER}", "{GATE_FORWARD}"]`', text)
        self.assertIn("sp+0x28..sp+0x2b", text)
        self.assertIn("59", text)
        self.assertNotIn("0x2c-byte payload", text)
        self.assertNotIn("NUL-terminated, not part of this LF band", text)


if __name__ == "__main__":
    unittest.main()
