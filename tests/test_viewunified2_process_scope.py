"""Tests for ``viewunified2_process_scope`` (E2755): viewUnified2.so imports in the im.elf process.

``Scanners`` uses constructed Thumb bytes. ``Apply`` works on temporary copies of the
shards with the E2755 states taken back out. ``TrackedLedger`` checks the committed ledger
against the committed shards. ``Firmware`` runs only when the pinned updater tree is
present: it rebuilds the ledger byte for byte and runs a positive control on the scan.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

try:
    from tools.research import viewunified2_process_scope as vs  # noqa: E402
    HAVE_TOOLS = True
except ImportError:  # pragma: no cover - pyelftools/capstone missing
    HAVE_TOOLS = False

MAP = ROOT / "docs/viewunified2-map"
LEDGER = MAP / "process-scope-providers.jsonl"
LEDGER_SHA256 = "2ce70f5df54eb3b109e180eda5ae7c2ffb6c3ee3d05357dcdbba2f966080c7e5"
ABSENT = {
    "_ZN10ViewStlrec13doTestCommandEP9ParamList",
    "_ZN14ViewRootRemote27ActionModelUpdateInhWrapperEv",
    "_ZN15ViewPanoramaStl13doTestCommandEP9ParamList",
    "_ZN15ViewPanoramaStl26setCautionFactorForRecModeEv",
    "_ZN17ViewMovieRecPatch13doTestCommandEP9ParamList",
    "_Jv_RegisterClasses",
    "__gmon_start__",
}


def read_ledger():
    lines = [json.loads(x) for x in LEDGER.read_text(encoding="utf-8").splitlines() if x.strip()]
    return lines[0], lines[1:]


def unapply(shard_dir: Path) -> None:
    """Take the E2755 states back out, keeping each file's own formatting."""
    for path in shard_dir.glob("V*.json"):
        text = path.read_text(encoding="utf-8")
        new = re.sub(r'"state": "(?:LOCATED|DECOMPILED|SPEC_READY)",(\s+)"evidence": \[\s+"E2755"(?:,\s+"[^"]+")*\s+\]',
                     r'"state": "UNMAPPED",\1"evidence": []', text)
        new = re.sub(r'("id": "plt-rel-plt-abi",\s+)"state": "(?:LOCATED|DECOMPILED|SPEC_READY)",(\s+"description": "[^"]*",)'
                     r'(\s+)"evidence": \[\s+"E2755"(?:,\s+"[^"]+")*\s+\]',
                     r'\1"state": "UNMAPPED",\2\3"evidence": []', new)
        path.write_text(new, encoding="utf-8")


@unittest.skipUnless(HAVE_TOOLS, "pyelftools/capstone not installed")
class Scanners(unittest.TestCase):
    def test_pc_literal_loads_t1_and_t2(self):
        base = 0x1000
        # 0x1000: ldr r2, [pc, #8] (T1) -> literal 0x100c; 0x1002: ldr.w r9, [pc, #4] (T2)
        data = struct.pack("<HHH", 0x4A02, 0xF8DF, 0x9004) + b"\0" * 10
        loads = vs._pc_literal_loads(data, base)
        self.assertEqual(loads[0x100C], [(0x1000, 2)])
        self.assertEqual(loads[((0x1002 + 4) & ~3) + 4], [(0x1002, 9)])

    def test_movw_movt_pair(self):
        base = 0x2000

        def t3(op, rd, imm):
            h1 = op | ((imm >> 12) & 0xF) | (((imm >> 11) & 1) << 10)
            h2 = (((imm >> 8) & 7) << 12) | (rd << 8) | (imm & 0xFF)
            return struct.pack("<HH", h1, h2)
        data = t3(0xF240, 3, 0x5678) + t3(0xF2C0, 3, 0x1234) + struct.pack("<H", 0x447B)
        self.assertEqual(vs._movw_movt(data, base, base + 8, 3), 0x12345678)
        self.assertIsNone(vs._movw_movt(data, base, base + 8, 4))


@unittest.skipUnless(HAVE_TOOLS, "pyelftools/capstone not installed")
class Apply(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        shutil.copytree(MAP / "shards", self.tmp / "shards")
        unapply(self.tmp / "shards")
        _header, self.rows = read_ledger()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def test_apply_reproduces_the_committed_shards_byte_for_byte(self):
        moved = vs.apply(self.rows, self.tmp)
        self.assertEqual(dict(moved), {"V1A": 22, "V1B": 947, "V1C": 423, "V2F": 3,
                                       "V9R": 235, "abi": 1})
        self.assertEqual(dict(vs.apply(self.rows, self.tmp)), {})
        result = vs.check(self.rows, self.tmp)
        self.assertEqual(result["located_by_e2755"], 1630)
        self.assertEqual(result["abi"], {"plt-rel-plt-abi": "LOCATED"})

    def test_check_refuses_an_unapplied_map(self):
        with self.assertRaises(SystemExit):
            vs.check(self.rows, self.tmp)

    def test_apply_refuses_a_changed_abi_item(self):
        path = self.tmp / "shards" / "V1A_elf_abi_viewbase.json"
        text = path.read_text(encoding="utf-8")
        path.write_text(text.replace('"id": "plt-rel-plt-abi",\n      "state": "UNMAPPED"',
                                     '"id": "plt-rel-plt-abi",\n      "state": "DECOMPILED"'),
                        encoding="utf-8")
        with self.assertRaises(SystemExit):
            vs.apply(self.rows, self.tmp)

    def test_apply_refuses_a_different_import_set(self):
        with self.assertRaises(SystemExit):
            vs.apply(self.rows[:-1], self.tmp)


class TrackedLedger(unittest.TestCase):
    def test_ledger_hash_and_header(self):
        text = LEDGER.read_text(encoding="utf-8").replace("\r\n", "\n")
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), LEDGER_SHA256)
        header, _rows = read_ledger()
        self.assertEqual(header["schema"], "viewunified2-process-scope-v1")
        self.assertEqual(header["host"]["dlopen_mode"], "0x101 = RTLD_LAZY | RTLD_GLOBAL")
        load = header["libobj_load"]
        self.assertEqual(load["mode"], {"value": 0x101, "flags": "RTLD_LAZY | RTLD_GLOBAL"})
        self.assertEqual(load["string_refs"]["pc_pairs"], [["0x003fd7da", "r0", "0x003fd878"]])
        self.assertEqual(load["string_refs"]["absolute"], [])
        self.assertIn("0x003fd6b0", load["dlopen_sites"])
        order = header["lookup_order"]
        self.assertEqual(order[0], "im.elf")
        self.assertLess(order.index("libpthread.so.0"), order.index("libc.so.6"))
        self.assertLess(order.index("libc.so.6"), order.index("libObj.so"))
        self.assertLess(order.index("libObj.so"), order.index("viewUnified2.so"))
        self.assertEqual(order[-2:], ["viewUnified2.so", "CautionConfig.so"])
        self.assertEqual(header["counts"]["imports"], 1639)
        self.assertEqual(header["counts"]["with_provider"], 1632)
        self.assertEqual(header["counts"]["by_scope"], {"libobj": 1152, "local": 388, "global": 92})

    def test_rows(self):
        _header, rows = read_ledger()
        self.assertEqual(len(rows), 1639)
        self.assertEqual({r["sym"] for r in rows if r["prov"] is None}, ABSENT)
        self.assertTrue(all(not r["defs"] for r in rows if r["prov"] is None))
        diff = [(r["sym"], r["closure"], r["prov"]) for r in rows
                if r["closure"] is not None and r["prov"] != r["closure"]]
        self.assertEqual(diff, [("raise", "libc.so.6", "libpthread.so.0")])
        gained = [r for r in rows if r["closure"] is None and r["prov"]]
        self.assertEqual(len(gained), 1160)
        for r in gained:
            self.assertEqual(len(r["defs"]), 1, r["sym"])
            self.assertTrue(r["defs"][0].endswith("/" + r["prov"]), r)
        self.assertFalse(any(r["prov"] == "im.elf" or "data_prov" in r for r in rows))

    @unittest.skipUnless(HAVE_TOOLS, "pyelftools/capstone not installed")
    def test_shards_follow_the_ledger(self):
        _header, rows = read_ledger()
        result = vs.check(rows, MAP)
        self.assertEqual(result["located_by_e2755"], 1630)
        self.assertIn(result["abi"]["plt-rel-plt-abi"], {"LOCATED", "DECOMPILED", "SPEC_READY"})


FIRMWARE = HAVE_TOOLS and (vs.DEV / vs.VU2[0]).exists() and all(
    (vs.DEV / rel).exists() for rel, _ in vs.lps.FILES.values())


@unittest.skipUnless(FIRMWARE, "pinned updater tree not extracted")
class Firmware(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = vs.build(vs.DEV)

    def test_all_checks_pass_and_ledger_is_reproduced(self):
        failed = [cid for cid, ok, _d in self.result["checks"] if not ok]
        self.assertEqual(failed, [])
        self.assertEqual(vs.ledger_text(self.result),
                         LEDGER.read_text(encoding="utf-8").replace("\r\n", "\n"))

    def test_positive_control_second_argument(self):
        """The same scan finds the neighbouring argument, ``initializeViewConfig`` in ``r1``."""
        obj = vs.epp.Elf(vs.DEV / vs.lps.FILES["libobj"][0])
        self.assertEqual(vs.lps.cstring(obj, 0xF24D14), "initializeViewConfig")
        refs = vs.string_references(obj, 0xF24D14)
        self.assertIn((0x3FD7DE, 1, 0x3FD87C), refs["pc_pairs"])


if __name__ == "__main__":
    unittest.main()
