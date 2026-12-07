"""Tests for tools.research.libobj_abi_replay (E2748).

The layout tests need no firmware. The replay tests run only when the pinned
updater 2.00 libObj.so is available (``LIBOBJ_SO`` or the usual extracted tree)
and skip cleanly otherwise.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct
import tempfile
import unittest

try:
    import unicorn  # noqa: F401
    import capstone  # noqa: F401
    import elftools  # noqa: F401
    HAVE_DEPS = True
except ImportError:  # pragma: no cover
    HAVE_DEPS = False

ROOT = Path(__file__).resolve().parents[1]
REL = Path("firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so")


class FakeEmu:
    """Minimal stand-in for Emu: a dict of words and a bump allocator."""

    def __init__(self):
        self.mem = {}
        self.top = 0x1000
        self.labels = {}

    def alloc(self, size, label, fill=0):
        addr = self.top
        self.labels[addr] = label
        self.top += (size + 15) & ~15
        return addr

    def w32(self, addr, value):
        self.mem[addr] = value & 0xFFFFFFFF

    def r32(self, addr):
        return self.mem.get(addr, 0)


def _find_libobj():
    env = os.environ.get("LIBOBJ_SO")
    candidates = [Path(env)] if env else []
    candidates.append(ROOT / "firmware" / "extracted_Update_ILCE6400V200" / REL)
    git_file = ROOT / ".git"
    if git_file.is_file():
        text = git_file.read_text(encoding="utf-8", errors="replace").strip()
        if text.startswith("gitdir:"):
            main_root = Path(text.split(":", 1)[1].strip()).resolve().parents[2]
            candidates.append(main_root / "firmware" / "extracted_Update_ILCE6400V200" / REL)
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


@unittest.skipUnless(HAVE_DEPS, "unicorn/capstone/pyelftools not installed")
class LayoutTests(unittest.TestCase):
    def test_empty_map_header(self):
        from tools.research.libobj_abi_replay import build_map
        e = FakeEmu()
        obj = e.alloc(0x18, "m")
        self.assertEqual(build_map(e, obj, [], "m"), [])
        self.assertEqual(e.r32(obj + 8), 0)           # root
        self.assertEqual(e.r32(obj + 0xC), obj + 4)   # leftmost = header
        self.assertEqual(e.r32(obj + 0x10), obj + 4)  # rightmost = header
        self.assertEqual(e.r32(obj + 0x14), 0)

    def test_three_node_map_is_ordered_and_linked(self):
        from tools.research.libobj_abi_replay import build_map
        e = FakeEmu()
        obj = e.alloc(0x18, "m")
        left, root, right = build_map(e, obj, [(1, 0x11), (5, 0x55), (9, 0x99)], "m")
        header = obj + 4
        self.assertEqual(e.r32(header + 4), root)
        self.assertEqual((e.r32(header + 8), e.r32(header + 0xC)), (left, right))
        self.assertEqual((e.r32(root + 8), e.r32(root + 0xC), e.r32(root + 4)), (left, right, header))
        self.assertEqual((e.r32(root), e.r32(left), e.r32(right)), (1, 0, 0))
        self.assertEqual([e.r32(n + 0x10) for n in (left, root, right)], [1, 5, 9])
        self.assertEqual(e.r32(root + 0x14), 0x55)
        self.assertEqual(e.r32(obj + 0x14), 3)

    def test_list_is_circular(self):
        from tools.research.libobj_abi_replay import build_list
        e = FakeEmu()
        base = e.alloc(8, "l")
        a, b = build_list(e, base, [7, 8], "l")
        self.assertEqual([e.r32(base), e.r32(a), e.r32(b)], [a, b, base])
        self.assertEqual([e.r32(base + 4), e.r32(a + 4), e.r32(b + 4)], [b, base, a])
        self.assertEqual([e.r32(a + 8), e.r32(b + 8)], [7, 8])

    def test_thumb_branch_encodings(self):
        # Halfword pairs taken from libObj.so sites quoted in E2748.
        from tools.research.libobj_abi_replay import thumb_branch
        cases = [((0xF001, 0xFFFE), 0x6B2C52, ("bl", 0x6B4C52)),
                 ((0xF64B, 0xE3C4), 0x6B2C38, ("blx", 0xFE3C4)),
                 ((0xF004, 0xBE47), 0x8448FE, ("b.w", 0x849590)),
                 ((0xF000, 0x8242), 0x6B2C5C, ("b<c>.w", 0x6B30E4)),
                 ((0xE259, 0x2A00), 0x6B2C58, ("b.n", 0x6B310E)),
                 ((0xD016, 0xD804), 0x6B4F90, ("b<c>.n", 0x6B4FC0))]
        for (h1, h2), pc, want in cases:
            self.assertEqual(thumb_branch(h1, h2, pc), want)
        self.assertIsNone(thumb_branch(0x4478, 0, 0x1000))   # add r0, pc

    def test_outside_drops_only_words_in_ranges(self):
        from tools.research.libobj_abi_replay import _outside
        sites = [{"how": "word", "site": 0x10}, {"how": "word", "site": 0x30}, {"how": "branch", "site": 0x10}]
        self.assertEqual(_outside(sites, [(0x0, 0x20)]), sites[1:])

    def test_find_strings_counts_regular_files_only(self):
        from tools.research.libobj_abi_replay import find_strings
        with tempfile.TemporaryDirectory() as tmp:
            tree = Path(tmp) / "tree"
            (tree / "lib").mkdir(parents=True)
            (tree / "lib" / "a.so").write_bytes(b"\0xxCheckerBootState\0")
            (tree / "b.bin").write_bytes(b"nothing here")
            (tree / "link.so").symlink_to(tree / "lib" / "a.so")
            out = find_strings([tree], ("CheckerBootState", "ObjPower"))
        self.assertEqual(out, {"files": 2, "hits": {"CheckerBootState": ["tree/lib/a.so"], "ObjPower": []}})

    def test_too_many_nodes_rejected(self):
        from tools.research.libobj_abi_replay import ReplayError, build_map
        e = FakeEmu()
        with self.assertRaises(ReplayError):
            build_map(e, e.alloc(0x18, "m"), [(i, 0) for i in range(4)], "m")


@unittest.skipUnless(HAVE_DEPS, "unicorn/capstone/pyelftools not installed")
class FirmwareReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from tools.research import libobj_abi_replay as tool
        path = _find_libobj()
        if path is None:
            raise unittest.SkipTest("updater 2.00 libObj.so not available")
        if hashlib.sha256(path.read_bytes()).hexdigest() != tool.LIBOBJ_SHA256:
            raise unittest.SkipTest("libObj.so present but not the pinned updater 2.00 build")
        cls.tool = tool
        cls.path = path
        cls.image = tool.Image(path)

    def test_o1a_replays(self):
        result = self.tool.run_replays(self.image, "o1a")
        self.assertEqual(result["fail"], [])
        self.assertEqual(result["cases"], 87)
        self.assertEqual(result["cases_sha256"],
                         "998be83470c99c9c1fc1b1a71e63ff4e63030ec79ff964e9c82f86fd935eab58")

    def test_o1c_replays(self):
        result = self.tool.run_replays(self.image, "o1c")
        self.assertEqual(result["fail"], [])
        self.assertEqual(result["cases"], 60)
        self.assertEqual(result["cases_sha256"],
                         "7959549524738267106bfb964a8baed4d4ee44a1224c8ce36fd3bca0546bbddb")

    def test_gen_hierarchy(self):
        summary = self.tool.gen_hierarchy(self.image, ROOT / "docs" / "libobj-map")["summary"]
        self.assertEqual(summary["gen_typeinfo"], 71)
        self.assertEqual(summary["gen_names_nul_led_in_rodata"] + len(summary["gen_names_not_nul_led"]), 71)
        self.assertEqual(summary["gen_name_strings_without_typeinfo"], [])
        self.assertEqual(summary["gen_export_classes_without_typeinfo"], [])
        self.assertEqual(summary["classes_without_one_primary_vtable"], [])
        self.assertEqual(summary["classes_with_secondary_vtable"], [])
        self.assertEqual(summary["rows_sha256"],
                         "706d653392c83acc024df598e5591580ef50e653c17af127809a8d341f2813c2")

    def _index(self, tmp):
        from tools.research.libobj_indexer import build_index
        return build_index(self.path, Path(tmp))

    def test_pic_search_positive_control(self):
        # 0x6b6c9c builds "ActionStartStillEdit" (0xfc4645) with LDR r3,[pc,#0x98] + ADD r3, pc.
        sites = self.tool.reference_sites(self.image, {0xFC4645})
        self.assertIn({"how": "pic", "site": 0x6B6CAA, "kind": "ldr 0x6b6c9c + add pc", "target": 0xFC4645}, sites)

    def test_closure_of_logger_helpers(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = self.tool.plt_closure(self.image, self._index(tmp), [0x6B4C52, 0x3FE464, 0x3FE3D4, 0x8411BA])
        self.assertEqual(out["0x6b4c52"], {"functions": 4, "plt": ["memset", "setBlogData"], "unfollowed": []})
        self.assertEqual(out["0x3fe464"]["plt"], ["memset", "setBlogData", "strncpy"])
        self.assertEqual(out["0x3fe464"]["unfollowed"], [])
        self.assertEqual(out["0x3fe3d4"]["unfollowed"], [])
        self.assertEqual(out["0x8411ba"]["unfollowed"], ["0x8411c6"])   # blx r4: the model vtable call

    def test_framework_refs(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.tool.framework_refs(self.image, self._index(tmp))
        self.assertEqual(result["exports"], 22)
        self.assertEqual(len(result["exports_without_reference"]), 17)
        for name in ("addChecker", "addAction", "Initialize", "IsReadyExec", "execCheck", "execAction"):
            self.assertFalse([s for s in result["sites"] if name in s["target_name"]], name)
        plt = [(s["site"], s["row_name"]) for s in result["sites"] if s["target_name"].startswith("PLT")]
        self.assertEqual(plt, [("0x3dd86e", "_ZN11DefRootView21ActionCheckerListBaseC2Ev"),
                               ("0x3e8310", "_ZN11DefRootView18ActionEventMapBaseC2Ev")])
        self.assertFalse([s for s in result["sites"] if s["how"] == "pic"])

    def test_menu_refs(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = self.tool.menu_refs(self.image, self._index(tmp))
        self.assertEqual(result["caller_rows_outside_targets"], ["0x40c720", "0x40d734"])
        self.assertIn("0x4087ec", result["caller_rows"])
        self.assertFalse([s for s in result["sites"] if s["target_name"].startswith("singleton")])
        self.assertEqual(result["caller_rows_in_gen_functions"], [])
        self.assertEqual(result["gen_functions"], 1115)
        self.assertEqual(len([s for s in result["sites"] if s["how"] == "branch"]), 16)
        self.assertFalse([s for s in result["sites"] if s["how"] == "pic"])

    def test_defroot_scan(self):
        view = self.path.parent / "viewUnified2.so"
        dev = self.path.parents[2]
        trees = [dev / "nflasha15_unpacked", dev / "nflasha7_unpacked"]
        if not view.is_file() or not all(t.is_dir() for t in trees):
            self.skipTest("viewUnified2.so or the nflasha7 tree not available")
        result = self.tool.defroot_scan(self.image, self.tool.Image(view, check_hash=False), trees)
        self.assertEqual(result["view_sha256"], self.tool.VIEW_SHA256)
        self.assertEqual(result["libobj_children"], [])
        children = result["view_children_of_libobj_typeinfo"]
        self.assertEqual([len(children[n]) for n in self.tool.DEFROOT_TI], [4, 4, 0, 12])
        self.assertEqual(result["view_local_defroot_typeinfo"],
                         {"N11DefRootView10ActionBaseE": {"kind": "class", "children": 104}})
        self.assertEqual(result["view_children_of_CheckerBootState"],
                         ["N11DefRootView22CheckerBootStateHaltedE", "N11DefRootView23CheckerBootStateWaitingE"])
        self.assertEqual(result["strings"], {"files": 919, "hits": {
            "CheckerBootState": ["nflasha15_unpacked/lib/viewUnified2.so"], "ObjPower": []}})


if __name__ == "__main__":
    unittest.main()
