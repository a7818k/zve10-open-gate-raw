"""bss caps for Mod Loader v2 reference layouts: an anonymous neighbour of a library is not its bss."""
import json
import tempfile
import unittest
from pathlib import Path

from tools.research.layout_bss_caps import anon_bss_bytes, layout_libraries, resolve
from tools.research.pack_mod_v2 import bss_caps_path, layout_sha256, load_bss_caps, read_layout

ROOT = Path(__file__).resolve().parents[1]
MLV2 = ROOT / "tools/native_camera/mlv2"

SYNTHETIC = """\
04000000-04002000 r-xp 00000000 fc:0f 11 /usr/lib/liba.so
04002000-04003000 rw-p 00002000 fc:0f 11 /usr/lib/liba.so
04003000-04033000 rw-p 00000000 00:00 0
04040000-04041000 r-xp 00000000 fc:0f 12 /usr/lib/libb.so
04041000-04042000 rw-p 00001000 fc:0f 12 /usr/lib/libb.so
04042000-04052000 rw-p 00000000 00:00 0
"""


class BssCapsTests(unittest.TestCase):
    def write_layout(self, folder: Path, caps=None) -> Path:
        layout = folder / "layout.txt"
        layout.write_text(SYNTHETIC)
        if caps is not None:
            doc = {"layout_sha256": layout_sha256(layout),
                   "libraries": {k: {"anon_bss": v} for k, v in caps.items()}}
            bss_caps_path(layout).write_text(json.dumps(doc))
        return layout

    def test_anon_bss_from_last_pt_load(self):
        self.assertEqual(anon_bss_bytes([(0, 0x2000, 0x2000), (0x2000, 0x100, 0x3100)]), 0x3000)
        self.assertEqual(anon_bss_bytes([(0, 0x2000, 0x2000), (0x2000, 0x100, 0x800)]), 0)   # fits in its page
        with self.assertRaises(ValueError):
            anon_bss_bytes([])

    def test_neighbour_is_not_bss(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = self.write_layout(Path(tmp), {"liba.so": 0x1000, "libb.so": 0})
            ranges = read_layout(layout)
            self.assertEqual(ranges["liba.so"], (0x04000000, 0x04004000))   # rw end + its own 4 KiB bss
            self.assertEqual(ranges["libb.so"], (0x04040000, 0x04042000))   # no bss: neighbour excluded
            self.assertFalse(any(lo <= 0x04010000 < hi for lo, hi in ranges.values()))
            self.assertEqual(read_layout(layout, bss_caps={})["liba.so"], (0x04000000, 0x04033000))

    def test_without_sidecar_behaviour_is_unchanged(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = self.write_layout(Path(tmp))
            self.assertIsNone(load_bss_caps(layout))
            self.assertEqual(read_layout(layout)["libb.so"], (0x04040000, 0x04052000))
        a6400 = MLV2 / "reference_layout_ilce6400.txt"
        self.assertEqual(read_layout(a6400), read_layout(a6400, bss_caps={}))

    def test_sidecar_for_another_layout_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = self.write_layout(Path(tmp), {"liba.so": 0})
            layout.write_text(SYNTHETIC + "# edited\n")
            with self.assertRaises(ValueError):
                read_layout(layout)

    def test_crlf_checkout_keeps_the_sidecar(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            for name in ("reference_layout_ilce7m3.txt", "reference_layout_ilce7m3.bss.json"):
                (folder / name).write_bytes((MLV2 / name).read_bytes())
            layout = folder / "reference_layout_ilce7m3.txt"
            layout.write_bytes(layout.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
            self.assertEqual(load_bss_caps(layout), load_bss_caps(MLV2 / "reference_layout_ilce7m3.txt"))
            self.assertEqual(read_layout(layout), read_layout(MLV2 / "reference_layout_ilce7m3.txt"))

    def test_resolve_longest_prefix(self):
        roots = [("/", Path("/r7")), ("/usr", Path("/r15"))]
        self.assertEqual(resolve("/usr/lib/libObj.so", roots), Path("/r15/lib/libObj.so"))
        self.assertEqual(resolve("/lib/ld-2.11.2.so", roots), Path("/r7/lib/ld-2.11.2.so"))

    def test_ilce7m3_sidecar(self):
        layout = MLV2 / "reference_layout_ilce7m3.txt"
        caps = load_bss_caps(layout)
        self.assertEqual(set(caps), set(layout_libraries(layout.read_text())))
        capped, full = read_layout(layout), read_layout(layout, bss_caps={})
        trimmed = {n for n in full if full[n] != capped[n]}
        self.assertEqual(len(trimmed), 12)
        self.assertIn("libInfraBluetooth.so", trimmed)
        self.assertEqual(full["libInfraBluetooth.so"][1] - capped["libInfraBluetooth.so"][1], 200704)
        self.assertEqual(capped["libObj.so"], full["libObj.so"])          # g_pEvtMgr lives in its real .bss
        lo, hi = capped["libbackup.so"]
        self.assertTrue(lo <= lo + 0x1213 < hi)                            # RearLcd60fps relocation word


if __name__ == "__main__":
    unittest.main()
