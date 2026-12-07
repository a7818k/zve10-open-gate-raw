"""Guards for the committed IMOLA newline `[ENCSTATE_I]` / result-dump ledgers (E4056).

The two ledgers are derived from ``av-cam.bin`` (SHA-256 ``dd8f8d0c...``) and committed as
``docs/avcam-map/imola-nl-encstate-*.jsonl``. CI has no firmware image, so this test checks the
committed artifacts' internal consistency and the facts the evidence record claims about them.
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAP = ROOT / "docs" / "avcam-map"
SITES = MAP / "imola-nl-encstate-site-ledger.jsonl"
CONS = MAP / "imola-nl-encstate-consumers.jsonl"
EVIDENCE = ROOT / "docs" / "evidence" / "4056-avcam-s2d-imola-nl-encstate.md"
IMAGE_SHA = "dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209"
LIVE_LOGGER = "0x63d6c784"
DISCARD_STUB = "0x63c26e94"
PREFIXES = ("[ENCSTATE_I]", "result_value:", "result_info", "seq_id")
BANDS = {"process-event-err": 20, "dec-event-result": 18, "enc-event-result": 1, "dec-state-seq": 3}
HOSTS = {
    "0x639c27f8", "0x639c2928", "0x639c2afc", "0x639c2c68", "0x639c30dc", "0x639c33b4",
    "0x639c4f28", "0x639d5540", "0x639d600c",
}
WRAPPER_VAS = [0x639d9dc4 + 0x200 * k for k in range(20)]
WRAPPERS = {"0x%x" % va for va in WRAPPER_VAS}
# table index per instantiation k, from the add r1,pc pair at copy+0x8a (copy = wrapper - 0x1a8)
TABLE_IDX = [4, 17, 6, 3, 0, 13, 1, 12, 2, 8, 9, 15, 10, 11, 7, 18, 14, 16, 5, 19]
TABLE_BASE = 0x645710DC
STRIDE = 0x9C
# dispatcher case -> wrapper, from the bl sites of the dispatcher (entry 0x639e0cd4)
EVENT_ID_OF = {
    0x639DC3C4: "0x100", 0x639DBFC4: "0x101", 0x639DBBC4: "0x102", 0x639DB5C4: "0x103",
    0x639DB7C4: "0x103", 0x639DB9C4: "0x104", 0x639DBDC4: "0x105", 0x639DC1C4: "0x106",
    0x639DB3C4: "0x107", 0x639DADC4: "0x108", 0x639DB1C4: "0x109", 0x639DAFC4: "0x10c",
    0x639DA5C4: "0x501",
}
SITE_KEYS = {
    "band", "tagged", "string_va", "text", "subsystem", "ldr_va", "add_va", "fn_va", "fn_size",
    "transfer_va", "transfer_kind", "transfer_target", "r0", "r1", "r2", "r3", "stack_args", "gate",
    "reachable_by", "notes",
}
CONS_KEYS = {
    "fn_va", "fn_size", "subsystem", "identity", "role", "inputs", "outputs", "calls", "returns",
    "notes", "event_id", "event_name",
}
FRAME_OFFSETS = {"sp+0x0", "sp+0x4", "sp+0x8", "sp+0xc", "sp+0x10", "sp+0x14"}


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class ImolaNewlineEncstateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sites = load(SITES)
        cls.cons = load(CONS)
        cls.by_fn = {c["fn_va"]: c for c in cls.cons}

    def test_counts(self) -> None:
        self.assertEqual(len(self.sites), 42)
        self.assertEqual(len({r["ldr_va"] for r in self.sites}), 42)
        self.assertEqual(len({r["string_va"] for r in self.sites}), 7)
        self.assertEqual(len({r["text"] for r in self.sites}), 7)
        self.assertEqual(len({r["fn_va"] for r in self.sites}), 29)
        self.assertEqual({r["fn_va"] for r in self.sites}, HOSTS | WRAPPERS)
        self.assertEqual(len(self.cons), 29)
        self.assertEqual({c["fn_va"] for c in self.cons}, HOSTS | WRAPPERS)

    def test_sites_unique_and_sorted(self) -> None:
        ldr = [int(r["ldr_va"], 16) for r in self.sites]
        self.assertEqual(ldr, sorted(ldr))
        self.assertEqual(len({r["add_va"] for r in self.sites}), len(self.sites))
        for row in self.sites:
            self.assertEqual(int(row["ldr_va"], 16) + 2, int(row["add_va"], 16))

    def test_texts_are_newline_terminated_with_scope_prefix(self) -> None:
        for row in self.sites:
            self.assertTrue(row["text"].startswith(PREFIXES), row["text"])
            self.assertTrue(row["text"].endswith("\n"), row["text"])
            self.assertNotIn("\x00", row["text"])
            self.assertIs(row["tagged"], False)

    def test_band_arithmetic(self) -> None:
        bands: dict[str, int] = {}
        for row in self.sites:
            bands[row["band"]] = bands.get(row["band"], 0) + 1
        self.assertEqual(bands, BANDS)
        self.assertEqual(sum(bands.values()), 42)

    def test_transfer_reaches_live_wrapper(self) -> None:
        for row in self.sites:
            self.assertEqual(row["transfer_target"], LIVE_LOGGER)
            self.assertNotEqual(row["transfer_target"], DISCARD_STUB)
            self.assertIn(row["transfer_kind"], {"bl", "blx"})

    def test_required_keys_and_evidence(self) -> None:
        for row in self.sites:
            self.assertEqual(SITE_KEYS - set(row), set())
            self.assertIsInstance(row["stack_args"], list)
            self.assertTrue(row["stack_args"])
            self.assertIn(IMAGE_SHA, row["notes"])
        for row in self.cons:
            self.assertEqual(CONS_KEYS - set(row), set())
            self.assertIn(IMAGE_SHA, row["notes"])

    def test_frame_words_are_the_log_frame_only(self) -> None:
        for row in self.sites:
            offsets = {e["offset"] for e in row["stack_args"]}
            self.assertLessEqual(offsets, FRAME_OFFSETS, row["ldr_va"])

    def test_r1_r2_r3_values(self) -> None:
        for row in self.sites:
            self.assertIn("movs r1, #0x68", row["r1"], row["ldr_va"])
            if row["fn_va"] in WRAPPERS:
                self.assertIn("(value 0)", row["r2"], row["ldr_va"])
                self.assertIn("movs r3, #1", row["r3"], row["ldr_va"])
        by_ldr = {r["ldr_va"]: r for r in self.sites}
        self.assertIn("(value 3)", by_ldr["0x639d58a4"]["r2"])
        self.assertIn("movs r3, #6", by_ldr["0x639d58a4"]["r3"])
        self.assertIn("movs r3, #6", by_ldr["0x639d6090"]["r3"])
        self.assertIn("mov r3, r2", by_ldr["0x639d63c8"]["r3"])
        for row in self.sites:
            self.assertNotIn("(value 2)", row["r2"], row["ldr_va"])

    def test_gates_name_the_guard(self) -> None:
        for row in self.sites:
            self.assertIn("dominating guard:", row["gate"], row["ldr_va"])
            if row["fn_va"] in WRAPPERS:
                self.assertIn("cbz r0", row["gate"], row["ldr_va"])
        self.assertIn("bne.w at 0x639d637a not taken (r3 == 1)", by_ldr_gate(self.sites, "0x639d63c8"))
        self.assertIn("cmp r3,#9", by_ldr_gate(self.sites, "0x639c2860"))
        gate_20 = by_ldr_gate(self.sites, "0x639d58a4")
        self.assertIn("UNRESOLVED", gate_20)
        self.assertNotIn("r3 != 0", gate_20)

    def test_wrapper_group_is_twenty_instantiations(self) -> None:
        wraps = [c for c in self.cons if c["fn_va"] in WRAPPERS]
        self.assertEqual(len(wraps), 20)
        for row in wraps:
            self.assertEqual(row["fn_size"], 88)

        # the dispatcher proves an event id for 13 of the 20; the other seven stay null
        self.assertEqual(sum(1 for r in wraps if r["event_id"]), 13)
        self.assertEqual(sum(1 for r in wraps if r["event_id"] is None), 7)

    def test_dispatcher_ids_match_the_bl_sites(self) -> None:
        for row in self.cons:
            va = int(row["fn_va"], 16)
            if va in WRAPPER_VAS:
                self.assertEqual(row["event_id"], EVENT_ID_OF.get(va), row["fn_va"])
        ids = [r["event_id"] for r in self.cons if r["event_id"]]
        self.assertNotIn("0x10a", ids)
        self.assertNotIn("0x10b", ids)
        only_501 = [r for r in self.cons if r["fn_va"] == "0x639da5c4"][0]
        self.assertEqual(only_501["event_id"], "0x501")
        self.assertIsNone(only_501["event_name"])

    def test_table_and_copy_addresses_per_wrapper(self) -> None:
        for k, va in enumerate(WRAPPER_VAS):
            row = self.by_fn["0x%x" % va]
            table = TABLE_BASE + STRIDE * TABLE_IDX[k]
            self.assertIn("0x%x" % table, row["identity"], row["fn_va"])
            self.assertIn("0x%x" % (va - 0x1A8), row["identity"], row["fn_va"])
            self.assertIn("0x645710dc+0x9c*%d" % TABLE_IDX[k], row["identity"], row["fn_va"])

    def test_record_has_no_refuted_claims(self) -> None:
        text = EVIDENCE.read_text(encoding="utf-8") + CONS.read_text(encoding="utf-8") + SITES.read_text(encoding="utf-8")
        for phrase in ("42 distinct `string_va`", "No store outside the", "only reached from the `exec_host_msg`",
                       "each case calls a distinct wrapper", "the tail of the 18-byte function",
                       "r0+0xedc4", "equals the state word", "shared emit tail", "event id ?)",
                       "0x10a/0x10b/0x501", "instruction-identical",
                       "numbering shown in the consumers", "three to ten stores", "12 stores through",
                       "the only return value read", "the only return values read", "other than the `movs r0,#1`",
                       "the call index labels it"):
            self.assertNotIn(phrase, text, phrase)

    def test_corrections_are_pinned(self) -> None:
        cons = self.by_fn
        for fn in ("0x639c2928", "0x639c2c68", "0x639c30dc", "0x639c33b4"):
            self.assertNotIn("5-byte", cons[fn]["inputs"], fn)
        self.assertIn("639c2a30 stm", cons["0x639c2928"]["outputs"])
        self.assertIn("639c2d68 stm", cons["0x639c2c68"]["outputs"])
        self.assertIn("639c2f6c bl", cons["0x639c2c68"]["outputs"])
        self.assertIn("0x63d6c8e6", cons["0x639c2c68"]["calls"])
        self.assertIn("0x639c4f34", cons["0x639c4f28"]["inputs"])
        self.assertNotIn("ldrsb", cons["0x639c4f28"]["inputs"])
        for fn in ("0x639d5540", "0x639d600c"):
            self.assertTrue(cons[fn]["returns"].startswith("UNRESOLVED"), fn)
        for fn in ("0x639c4f28", "0x639d5540", "0x639d600c"):
            self.assertNotIn("movs r0,#1 at 0x639d5868 is the only", cons[fn]["returns"])

    def test_literal_pool_words_are_not_stores(self) -> None:
        pool = ("639c3378", "639c3380", "639c37d8", "639c37e0", "639c51a2", "639c5826", "639d5828", "639d582c",
                "639d5830", "639d5834", "639d5838", "639d5840", "639d636c", "639d6628", "639d665c", "639d6734",
                "639d6738")
        for row in self.cons:
            text = row["outputs"] + row["role"]
            for addr in pool:
                self.assertNotIn(addr, text, (row["fn_va"], addr))

    def test_wrapper_selectors_and_event_ids(self) -> None:
        self.assertIn("[r1+0x1c]", self.by_fn["0x639db5c4"]["notes"])
        self.assertIn("[r1+0x1c]", self.by_fn["0x639db7c4"]["notes"])
        self.assertIn("not taken", self.by_fn["0x639db7c4"]["notes"])
        self.assertIn("(event id 0x501)", [r for r in self.sites if r["fn_va"] == "0x639da5c4"][0]["reachable_by"])
        for fn in ("0x639d9fc4", "0x639da1c4", "0x639da3c4", "0x639da7c4", "0x639da9c4", "0x639dabc4", "0x639d9dc4"):
            for row in self.sites:
                if row["fn_va"] == fn:
                    self.assertNotIn("(event id ?)", row["reachable_by"], fn)

    def test_late_entries_are_renamed(self) -> None:
        text = CONS.read_text(encoding="utf-8") + SITES.read_text(encoding="utf-8") + EVIDENCE.read_text(encoding="utf-8")
        for late in ("0x639e0cd6", "0x639cccb6", "0x639dcdd0", "0x639dcd64", "0x639dc844"):
            self.assertNotIn(late, text)

    def test_evidence_record_exists(self) -> None:
        text = EVIDENCE.read_text(encoding="utf-8")
        self.assertIn("E4056", text)
        self.assertIn(IMAGE_SHA, text)
        self.assertIn("`verified`", text)
        self.assertIn("independent verifier", text)
        self.assertIn("not been independently re-checked again", text)
        self.assertIn("ldrsb [[r4]]", text)
        self.assertIn("r4+0x44f60", text)


def by_ldr_gate(rows: list[dict], ldr: str) -> str:
    return [r for r in rows if r["ldr_va"] == ldr][0]["gate"]


if __name__ == "__main__":
    unittest.main()
