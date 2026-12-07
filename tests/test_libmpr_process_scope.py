"""Tests for ``libmpr_process_scope`` (E2752): libmpr.so imports in the im.elf process scope.

The first classes use constructed symbol tables and temporary shard copies, no firmware.
``TrackedLedger`` checks the committed ledger against the committed shards and E2741's
provider file. ``Firmware`` runs only when the pinned updater tree is present: it rebuilds
the ledger byte for byte, replays ``_dl_fixup`` and runs negative controls in memory.
"""
from __future__ import annotations

import copy
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

try:
    from tools.research import libmpr_process_scope as ps  # noqa: E402
    from tools.research import elf_plt_providers as epp  # noqa: E402
    HAVE_TOOLS = True
except ImportError:  # pragma: no cover - pyelftools missing
    HAVE_TOOLS = False

MAP = ROOT / "docs/libmpr-map"
LEDGER = MAP / "process-scope-providers.jsonl"
LEDGER_SHA256 = "8b935b779ffe63675f507888a5395c18b624b87dd5082170257fd207f6237e7b"
REPLAY_RECEIPT = "07e5792643648768de493adbc0b004d9b9a94ae032e9cc8c33a2a3092dba5cfe"
E8518_RECEIPT = "e4b22ff34fb8531382faa2ea4f916360735507b134287bfeeb3d52bd258a1e0e"
GAINED = {
    "_ZN9DmmAccess14AllocDmmMemoryEiPt": "libmprctrl.so",
    "_ZN9DmmAccess15DmmCloseAndFreeEt": "libmprctrl.so",
    "_ZN9DmmAccess18DmmAllocateAndOpenEj": "libmprctrl.so",
    "date_time_add_seconds": "libutil_date.so",
    "osal_create_waitable_thread": "libosal_utm.so",
    "osal_exit_thread": "libosal_utm.so",
    "osal_set_cpu": "libosal_utm.so",
    "osal_thread_id": "libosal_utm.so",
    "osal_wait_thread_exit": "libosal_utm.so",
    "osal_dynamic_id": "libosal_uipc.so",
    "osal_free_msg": "libosal_uipc.so",
    "osal_rcv_msg_tmo": "libosal_uipc.so",
    "osal_reg_msg_queue_cb": "libosal_uipc.so",
    "osal_snd_msg": "libosal_uipc.so",
    "osal_snd_sync_direct": "libosal_uipc.so",
    "osal_snd_sync_msg": "libosal_uipc.so",
    "osal_unreg_msg_queue_cb": "libosal_uipc.so",
    "osal_valloc_msg_wait": "libosal_uipc.so",
}


def read_ledger() -> tuple[dict, list[dict]]:
    lines = [json.loads(s) for s in LEDGER.read_text().splitlines()]
    return lines[0], lines[1:]


class FakeElf:
    """The fields ``match``/``lookup`` read: ``versym`` and nothing else."""

    def __init__(self, versym=None):
        self.versym = versym or []


def sym(index, name="f", value=0x100, shndx=7, bind=1, typ=2):
    return {"index": index, "name": name, "value": value, "shndx": shndx, "bind": bind, "type": typ}


@unittest.skipUnless(HAVE_TOOLS, "pyelftools/capstone not installed")
class LookupRules(unittest.TestCase):
    REQ = {"name": "GLIBC_2.4", "hash": 0x0D696914, "hidden": False, "file": "libc.so.6"}

    def test_elf_hash_of_glibc_version(self):
        self.assertEqual(ps.elf_hash("GLIBC_2.4"), 0x0D696914)

    def test_undefined_entries_by_relocation_class(self):
        elf = FakeElf()
        canonical_plt = sym(1, shndx="SHN_UNDEF", value=0x8F38)
        self.assertEqual(ps.match(elf, canonical_plt, None, {}, plt_class=True), "reject")
        self.assertEqual(ps.match(elf, canonical_plt, None, {}, plt_class=False), "accept")
        self.assertEqual(ps.match(elf, sym(1, shndx="SHN_UNDEF", value=0), None, {}, False), "reject")

    def test_value_zero_type_and_binding(self):
        elf = FakeElf()
        self.assertEqual(ps.match(elf, sym(1, value=0), None, {}, True), "reject")
        self.assertEqual(ps.match(elf, sym(1, value=0, typ=6), None, {}, True), "accept")   # TLS
        self.assertEqual(ps.match(elf, sym(1, typ=3), None, {}, True), "reject")            # SECTION
        self.assertEqual(ps.match(elf, sym(1, bind=0), None, {}, True), "reject")           # LOCAL
        self.assertEqual(ps.match(elf, sym(1, bind=2), None, {}, True), "accept")           # WEAK

    def test_versioned_request(self):
        req = self.REQ
        versions = {2: (req["hash"], req["name"]), 3: (0x1234, "OTHER_1.0")}
        self.assertEqual(ps.match(FakeElf(), sym(1), req, versions, True), "accept")        # no versym
        self.assertEqual(ps.match(FakeElf([0, 2]), sym(1), req, versions, True), "accept")  # same version
        self.assertEqual(ps.match(FakeElf([0, 1]), sym(1), req, versions, True), "accept")  # base, not hidden
        self.assertEqual(ps.match(FakeElf([0, 0x8001]), sym(1), req, versions, True), "reject")
        self.assertEqual(ps.match(FakeElf([0, 3]), sym(1), req, versions, True), "reject")  # other version
        hidden = dict(req, hidden=True)
        self.assertEqual(ps.match(FakeElf([0, 1]), sym(1), hidden, versions, True), "reject")

    def test_unversioned_request(self):
        self.assertEqual(ps.match(FakeElf([0, 2]), sym(1), None, {}, True), "accept")
        self.assertEqual(ps.match(FakeElf([0, 3]), sym(1), None, {}, True), "versioned")
        self.assertEqual(ps.match(FakeElf([0, 0x8003]), sym(1), None, {}, True), "reject")

    def test_first_object_in_scope_wins(self):
        a, b, c = FakeElf(), FakeElf(), FakeElf()
        scope = [("exe", a), ("liba", b), ("libb", c)]
        tables = {"exe": ({}, {}), "liba": ({"f": [sym(1)]}, {}), "libb": ({"f": [sym(4)]}, {})}
        pos, label, found = ps.lookup("f", None, scope, tables, True)
        self.assertEqual((pos, label, found["index"]), (1, "liba", 1))
        self.assertIsNone(ps.lookup("g", None, scope, tables, True))

    def test_single_versioned_definition_is_used(self):
        elf = FakeElf([0, 0, 0, 0, 0, 3])
        tables = {"lib": ({"f": [sym(5)]}, {})}
        pos, label, found = ps.lookup("f", None, [("lib", elf)], tables, True)
        self.assertEqual((label, found["index"]), ("lib", 5))
        two = FakeElf([0, 0, 0, 0, 0, 3, 4])
        tables = {"lib": ({"f": [sym(5), sym(6)]}, {})}
        self.assertIsNone(ps.lookup("f", None, [("lib", two)], tables, True))


@unittest.skipUnless(HAVE_TOOLS, "pyelftools/capstone not installed")
class Apply(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.shards = self.tmp / "shards"
        shutil.copytree(MAP / "shards", self.shards)
        for path in self.shards.glob("M*.json"):     # restore the pre-E2752 states
            shard = json.loads(path.read_text())
            for item in shard["imports"]:
                if item["evidence"] == [ps.EVIDENCE]:
                    item["state"], item["evidence"] = "UNMAPPED", []
            for item in shard["abi_items"]:
                if item["id"] == "plt-rel-plt-abi":
                    item["state"], item["evidence"] = "DECOMPILED", ["E2746"]
                    item.pop("notes", None)
            path.write_text(json.dumps(shard, indent=2) + "\n")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_apply_reproduces_the_committed_shards_and_is_idempotent(self):
        self.assertEqual(ps.apply(LEDGER, self.shards), {"imports": 18, "abi": 1})
        self.assertEqual(ps.apply(LEDGER, self.shards), {"imports": 0, "abi": 0})
        for path in sorted((MAP / "shards").glob("M*.json")):
            self.assertEqual(json.loads((self.shards / path.name).read_text()),
                             json.loads(path.read_text()), path.name)

    def test_apply_refuses_an_unexpected_prior_state(self):
        path = self.shards / "M1A_elf_abi_osal_log.json"
        shard = json.loads(path.read_text())
        next(i for i in shard["imports"] if i["symbol"] == "osal_snd_msg")["state"] = "DECOMPILED"
        path.write_text(json.dumps(shard, indent=2) + "\n")
        with self.assertRaises(SystemExit):
            ps.apply(LEDGER, self.shards)

    def test_apply_refuses_a_changed_abi_item(self):
        path = self.shards / "M1A_elf_abi_osal_log.json"
        shard = json.loads(path.read_text())
        next(i for i in shard["abi_items"] if i["id"] == "plt-rel-plt-abi")["evidence"] = ["E9999"]
        path.write_text(json.dumps(shard, indent=2) + "\n")
        with self.assertRaises(SystemExit):
            ps.apply(LEDGER, self.shards)


class TrackedLedger(unittest.TestCase):
    def test_ledger_hash_and_header(self):
        text = LEDGER.read_text().replace("\r\n", "\n")
        import hashlib
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), LEDGER_SHA256)
        header, rows = read_ledger()
        self.assertEqual(header["schema"], "libmpr-process-scope-v1")
        self.assertEqual(header["host"]["dlopen_mode"], "0x101 = RTLD_LAZY | RTLD_GLOBAL")
        self.assertEqual(header["global_scope"][:4],
                         ["im.elf", "libjemalloc_ds.so.1", "libIMDB.so", "libosal_uipc.so"])
        self.assertEqual(header["local_scope"][0], "libObj.so")
        self.assertIn("libmpr.so", header["local_scope"])
        self.assertEqual(header["counts"], {
            "imports": 586, "e2741_unchanged": 279, "gained": 18, "absent": 289, "with_slot": 571,
            "data_relocation_to_executable": 2, "more_than_one_definer": 35})

    def test_rows_agree_with_e2741(self):
        _header, rows = read_ledger()
        providers = json.loads((MAP / "import-providers.json").read_text())["providers"]
        self.assertEqual({r["sym"] for r in rows}, set(providers))
        for r in rows:
            if providers[r["sym"]] is not None:
                self.assertEqual(r["prov"], providers[r["sym"]], r["sym"])
        gained = {r["sym"]: r["prov"] for r in rows if providers[r["sym"]] is None and r["prov"]}
        self.assertEqual(gained, GAINED)
        absent = {r["sym"] for r in rows if r["prov"] is None}
        orphans = set(json.loads((MAP / "orphan-imports.json").read_text())["symbols"])
        self.assertEqual(absent, orphans)
        self.assertTrue(all(not r["defs"] for r in rows if r["prov"] is None))

    def test_data_relocations_of_malloc_and_free(self):
        _header, rows = read_ledger()
        split = {r["sym"]: (r["prov"], r["data_prov"]) for r in rows if "data_prov" in r}
        self.assertEqual(split, {"free": ("libc.so.6", "im.elf"), "malloc": ("libc.so.6", "im.elf")})

    def test_shards_follow_the_ledger(self):
        states = {}
        for path in sorted((MAP / "shards").glob("M*.json")):
            shard = json.loads(path.read_text())
            for item in shard["imports"]:
                states[item["symbol"]] = (item["state"], item["evidence"])
            if shard["domain"] == "M1A":
                plt = next(i for i in shard["abi_items"] if i["id"] == "plt-rel-plt-abi")
                self.assertEqual(plt["state"], "SPEC_READY")
                self.assertEqual(plt["evidence"], ["E2746", "E2752:M1A:process-scope"])
                self.assertIn("283 of 571 bound", plt["notes"])
        for name in GAINED:
            self.assertEqual(states[name], ("LOCATED", ["E2752"]), name)
        self.assertEqual(sum(1 for s, e in states.values() if e == ["E2752"]), 18)


FIRMWARE = HAVE_TOOLS and all((ps.DEV / rel).exists() for rel, _ in ps.FILES.values())


@unittest.skipUnless(FIRMWARE, "pinned updater tree not extracted")
class Firmware(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = ps.build(ps.DEV)

    def test_all_checks_pass_and_ledger_is_reproduced(self):
        failed = [cid for cid, ok, _d in self.result["checks"] if not ok]
        self.assertEqual(failed, [])
        self.assertEqual(ps.ledger_text(self.result), LEDGER.read_text().replace("\r\n", "\n"))

    def test_replay_matches_every_slot(self):
        receipt = ps.replay(ps.DEV, LEDGER)
        self.assertEqual((receipt["ok"], receipt["slots"]), (571, 571))
        self.assertEqual({k: v for k, v in receipt["kinds"].items() if v},
                         {"global": 191, "local": 92, "strong-null": 287, "weak-null": 1})
        self.assertEqual(receipt["receipt_sha256"], REPLAY_RECEIPT)

    def test_negative_control_wrong_symbol_fails_one_slot(self):
        inputs = ps.load_inputs(ps.DEV)
        lib = inputs["libmpr"]
        plan = [{"kind": "strong-null", "base": 0, "value": 0, "info": 0, "found": False,
                 "error": True, "name": next(s["name"] for s in lib.dynsym if s["index"] == sym_index)}
                for _o, sym_index, _t in lib.rel_plt]
        plan[7] = dict(plan[7], name="not_the_slot_symbol")
        receipt = epp.replay_plan(lib, inputs["ld"], plan)
        self.assertEqual(receipt["failures"], [7])

    def test_negative_control_changed_mode_word_fails(self):
        inputs = ps.load_inputs(ps.DEV)
        im = inputs["im"]
        off = im.file_offset(ps.IM["mode_word"] + 0x20)
        patched = copy.copy(im)
        patched.raw = im.raw[:off] + (0x102).to_bytes(4, "little") + im.raw[off + 4:]
        _facts, checks = ps.host_facts(dict(inputs, im=patched), ps.DEV)
        failed = [cid for cid, ok, _d in checks if not ok]
        self.assertEqual(failed, ["im.mode-word-initial"])

    def test_e8518_receipt_unchanged_by_the_shared_replay(self):
        receipt = epp.fixup_replay(epp.DEV / "nflasha15_unpacked/lib/libObj.so",
                                   epp.DEV / "nflasha7_unpacked/lib/ld-2.11.2.so", epp.DEV, epp.PROVIDERS)
        self.assertEqual(receipt["receipt_sha256"], E8518_RECEIPT)
        self.assertTrue(receipt["constructed_state"].startswith("libObj at 0x40000000"))


if __name__ == "__main__":
    unittest.main()
