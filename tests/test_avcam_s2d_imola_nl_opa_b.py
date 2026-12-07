"""Guards for the second half of the newline-terminated ``can't …`` OPA texts (E4052).

The ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and committed as
``docs/avcam-map/imola-nl-opa-b-{site-ledger,consumers}.jsonl``.  CI has no firmware image, so this
test checks the committed artifacts' internal consistency and the facts the evidence record claims
about them, and that no site of this slice re-claims a site of the sibling half
(``imola-nl-opa-a-site-ledger.jsonl``, ``ldr_va <= 0x639c5408``).
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
LEDGER = MAP / "imola-nl-opa-b-site-ledger.jsonl"
CONSUMERS = MAP / "imola-nl-opa-b-consumers.jsonl"
SIBLING = MAP / "imola-nl-opa-a-site-ledger.jsonl"

IMAGE_SHA = "dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209"
WRAPPER = "0x63d6c784"
STUB = "0x63c26e94"
LDR_LO = 0x639C54B2
LDR_HI = 0x639CD874
SITES = 30
TEXTS = 6
FUNCTIONS = 8
TEXT_COUNTS = {
    "can't release OPA\n": 9,
    "can't insert map\n": 17,
    "can't push opa queue\n": 1,
    "can't find handler.\n": 1,
    "can't find roi map element\n": 1,
    "can't release roi map element\n": 1,
}
FUNCTION_SITES = {
    "0x639c4f28": 5, "0x639c58b8": 4, "0x639c5cb4": 4, "0x639c8384": 11,
    "0x639c98b0": 1, "0x639cccb4": 1, "0x639cd0d8": 2, "0x639cd520": 2,
}
SITE_KEYS = (
    "band", "tagged", "string_va", "text", "subsystem", "ldr_va", "add_va", "fn_va",
    "fn_size", "transfer_va", "transfer_kind", "transfer_target", "r0", "r1", "r2", "r3",
    "stack_args", "gate", "reachable_by", "notes",
)
CONSUMER_KEYS = ("fn_va", "fn_size", "subsystem", "identity", "role", "inputs", "outputs",
                 "calls", "returns", "notes")
STACK_OFFSETS = ["sp+0x0", "sp+0x4", "sp+0x8", "sp+0xc", "sp+0x10"]
FILE_COUNTS = {
    "common/imola_common_api_enc_handler.cpp": 24,
    "common/imola_common_enc_dec_base_handler.cpp": 1,
    "common/imola_common_state.cpp": 5,
}
FILE_BY_VA = {
    "0x63f56cce": "common/imola_common_api_enc_handler.cpp",
    "0x63f59576": "common/imola_common_enc_dec_base_handler.cpp",
    "0x63f59c63": "common/imola_common_state.cpp",
}
# sites whose channel word (sp+0x4) is -1 (subs r3,#4), not a channel byte
MINUS_ONE = {"0x639cce92", "0x639cd24e", "0x639cd296", "0x639cd7e8", "0x639cd874", "0x639c98e8"}
# __LINE__ immediate per site, read from the bytes (sp+0xc writer)
LINE_PINS = {
    "0x639c54b2": 979, "0x639c5582": 1005, "0x639c562a": 1022, "0x639c56fe": 1050,
    "0x639c57a4": 1068, "0x639c5974": 1127, "0x639c5a14": 1147, "0x639c5ab4": 1167,
    "0x639c5b58": 1187, "0x639c5d7e": 0x43, "0x639c5df4": 0x54, "0x639c5e68": 0x65,
    "0x639c5ee0": 0x76, "0x639c844a": 0x181, "0x639c84cc": 0x192, "0x639c854c": 0x1A5,
    "0x639c85e0": 0x1BA, "0x639c8658": 0x1CD, "0x639c86f0": 0x1E2, "0x639c8768": 0x1F2,
    "0x639c87da": 0x204, "0x639c884e": 0x217, "0x639c88c4": 0x22A, "0x639c893a": 0x23D,
    "0x639c98e8": 0xB7, "0x639cce92": 0x304, "0x639cd24e": 0x144, "0x639cd296": 0x14C,
    "0x639cd7e8": 0x279, "0x639cd874": 0x285,
}


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class ImolaNlOpaBTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = load(LEDGER)
        cls.consumers = load(CONSUMERS)

    def test_counts(self) -> None:
        self.assertEqual(len(self.rows), SITES)
        self.assertEqual(len({r["ldr_va"] for r in self.rows}), SITES)
        self.assertEqual(len({r["string_va"] for r in self.rows}), TEXTS)
        self.assertEqual(len({r["text"] for r in self.rows}), TEXTS)
        self.assertEqual(len({r["fn_va"] for r in self.rows}), FUNCTIONS)
        counts: dict[str, int] = {}
        for r in self.rows:
            counts[r["text"]] = counts.get(r["text"], 0) + 1
        self.assertEqual(counts, TEXT_COUNTS)
        per_fn: dict[str, int] = {}
        for r in self.rows:
            per_fn[r["fn_va"]] = per_fn.get(r["fn_va"], 0) + 1
        self.assertEqual(per_fn, FUNCTION_SITES)

    def test_texts(self) -> None:
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                self.assertTrue(r["text"].startswith("can't "), r["text"])
                self.assertTrue(r["text"].endswith("\n"), r["text"])
                self.assertNotIn("\x00", r["text"])
                self.assertFalse(r["tagged"])
                self.assertEqual(r["string_va"], r["string_va"].lower())

    def test_ranges_and_placement(self) -> None:
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                ldr, add = int(r["ldr_va"], 16), int(r["add_va"], 16)
                fn, size = int(r["fn_va"], 16), r["fn_size"]
                self.assertGreaterEqual(ldr, LDR_LO)
                self.assertLessEqual(ldr, LDR_HI)
                self.assertGreater(add, ldr)
                self.assertLessEqual(add, ldr + 0x400)
                self.assertLessEqual(fn, ldr)
                self.assertLess(ldr, fn + size)
                self.assertIn(r["subsystem"], {
                    "common/imola_common_api_enc_handler.cpp",
                    "common/imola_common_enc_dec_base_handler.cpp",
                    "common/imola_common_state.cpp",
                })

    def test_transfer(self) -> None:
        kinds: dict[str, int] = {}
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                self.assertEqual(r["transfer_target"], WRAPPER)
                self.assertNotEqual(r["transfer_target"], STUB)
                self.assertIn(r["transfer_kind"], ("bl", "b"))
                kinds[r["transfer_kind"]] = kinds.get(r["transfer_kind"], 0) + 1
                self.assertIn("not the 0x63c26e94 discard stub", r["notes"])
        self.assertEqual(kinds, {"bl": 15, "b": 15})

    def test_rows_are_self_consistent(self) -> None:
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                self.assertEqual(tuple(r.keys()), SITE_KEYS)
                self.assertEqual(len(r["stack_args"]), 5)
                self.assertEqual([a["offset"] for a in r["stack_args"]], STACK_OFFSETS)
                for a in r["stack_args"]:
                    self.assertIn("last writer of", a["source"])
                for key in ("r0", "r1", "r2", "r3", "gate", "reachable_by", "notes"):
                    self.assertTrue(isinstance(r[key], str) and r[key].strip(), key)
                self.assertIn(IMAGE_SHA, r["notes"])
                # the row must quote its own re-derivation and the resolved format address
                self.assertIn(r["ldr_va"], r["notes"])
                self.assertIn(r["string_va"], r["notes"])

    def test_consumers(self) -> None:
        self.assertEqual(len(self.consumers), FUNCTIONS)
        self.assertEqual({c["fn_va"] for c in self.consumers}, set(FUNCTION_SITES))
        for c in self.consumers:
            with self.subTest(fn=c["fn_va"]):
                self.assertEqual(tuple(c.keys()), CONSUMER_KEYS)
                self.assertTrue(c["identity"].strip() and c["role"].strip())
                self.assertTrue(c["inputs"].strip() and c["outputs"].strip())
                self.assertTrue(c["returns"].strip() and c["notes"].strip())
                self.assertTrue(c["calls"])
        sizes = {c["fn_va"]: c["fn_size"] for c in self.consumers}
        self.assertEqual(sizes["0x639cd520"], 1540, "corrected extent (index row says 1570, E4052 said 1564)")
        self.assertIn("1540", next(c["notes"] for c in self.consumers if c["fn_va"] == "0x639cd520"))

    def test_stack_args_pinned(self) -> None:
        """Each stack word is quoted from its own block (E4052 section 5 and the b-row correction)."""
        files: dict[str, int] = {}
        minus_one: set[str] = set()
        self.assertEqual(set(LINE_PINS), {r["ldr_va"] for r in self.rows})
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                args = r["stack_args"]
                # sp+0xc: the __LINE__ immediate of the writer of r3 that the store at sp+0xc copies
                line_src = args[3]["source"]
                self.assertIn(" str r3, [sp, #0xc]; last writer of r3: ", line_src)
                imm = int(re.search(r"#(0x[0-9a-f]+|\d+)", line_src.split("last writer of r3: ")[1]).group(1), 0)
                self.assertEqual(imm, LINE_PINS[r["ldr_va"]])
                # sp+0x8: the file string VA quoted by the writer of r3
                file_va = re.search(r"-> (0x[0-9a-f]+) ", args[2]["source"]).group(1)
                files[FILE_BY_VA[file_va]] = files.get(FILE_BY_VA[file_va], 0) + 1
                # sp+0x4: channel byte, or the -1 of the subs r3,#4 pattern
                if "subs r3, #4" in args[1]["source"]:
                    minus_one.add(r["ldr_va"])
                # sp+0x10: format string (the site's own add) and, for b rows, the tail store
                self.assertIn("str r3, [sp, #0x10]", args[4]["source"])
                if r["transfer_kind"] == "b":
                    self.assertIn("(tail chain of the b at " + r["transfer_va"], args[4]["source"])
                    self.assertNotIn("Copy OPA", args[4]["source"])
                else:
                    self.assertNotIn("tail chain", args[4]["source"])
        self.assertEqual(files, FILE_COUNTS)
        self.assertEqual(minus_one, MINUS_ONE)

    def test_no_overlap_with_the_sibling_half(self) -> None:
        self.assertTrue(SIBLING.exists(), SIBLING)
        sibling = load(SIBLING)
        self.assertEqual(len(sibling), 30)
        sibling_sites = {r["ldr_va"] for r in sibling}
        mine = {r["ldr_va"] for r in self.rows}
        self.assertFalse(mine & sibling_sites)
        self.assertLessEqual(max(int(v, 16) for v in sibling_sites), 0x639C5408)
        self.assertGreaterEqual(min(int(v, 16) for v in mine), LDR_LO)

    def test_entries_and_extents(self) -> None:
        """Entries and extents settled from the bytes (E4052 S1, S2): the late 0x639cccb6 entry is gone."""
        self.assertNotIn("0x639cccb6", {r["fn_va"] for r in self.rows} | {c["fn_va"] for c in self.consumers})
        sizes = {c["fn_va"]: c["fn_size"] for c in self.consumers}
        ends = {
            "0x639cccb4": 0x639CD0D8, "0x639cd0d8": 0x639CD344, "0x639cd520": 0x639CDB24,
            "0x639c4f28": 0x639C58B8, "0x639c8384": 0x639C95EC, "0x639c98b0": 0x639C9904,
        }
        for fn, end in ends.items():
            with self.subTest(fn=fn):
                self.assertEqual(int(fn, 16) + sizes[fn], end)
        for r in self.rows:
            with self.subTest(site=r["ldr_va"]):
                self.assertEqual(r["fn_size"], sizes[r["fn_va"]])


if __name__ == "__main__":
    unittest.main()
