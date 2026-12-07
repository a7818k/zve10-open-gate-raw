"""Offline synthetic unit tests for Layer 4A (mods/film_sims/raw_visual_eval.py)."""
from __future__ import annotations

import tempfile
import unittest
import unittest.mock
from pathlib import Path

try:
    import numpy as np
    from PIL import Image
except ImportError:  # pragma: no cover - optional in stdlib-only CI
    np = None  # type: ignore[assignment]
    Image = None  # type: ignore[assignment]

if np is not None:
    from mods.film_sims import raw_visual_eval as rve
    from mods.film_sims import verify_official_luts as vol


@unittest.skipIf(np is None or Image is None, "numpy and Pillow are required")
class TestRawVisualEval(unittest.TestCase):
    def test_provenance_is_real_camera_capture(self) -> None:
        self.assertEqual(rve.PROVENANCE, "real-camera-capture")

    def test_compute_pixel_de_map_zero_and_regions(self) -> None:
        img = np.zeros((16, 16, 3), dtype=np.float64)
        img[:8, :, :] = 0.85   # highlights
        img[8:, :, :] = 0.05   # shadows
        de_zero, stats_zero = rve.compute_pixel_de_map(img, img)
        self.assertEqual(de_zero.shape, (16, 16))
        self.assertAlmostEqual(stats_zero["mean"], 0.0, places=9)
        self.assertAlmostEqual(stats_zero["pct_gt_5_de00"], 0.0, places=9)

        shifted = img.copy()
        shifted[:8, :, 0] = 0.40  # big highlight color shift
        de_map, stats = rve.compute_pixel_de_map(img, shifted)
        self.assertGreater(stats["highlights_mean"], 10.0)
        self.assertAlmostEqual(stats["shadows_mean"], 0.0, places=6)
        self.assertGreater(stats["pct_gt_5_de00"], 40.0)

    def test_render_de_heatmap_shape_and_clipping(self) -> None:
        de_map = np.array([[0.0, 5.0], [15.0, 40.0]], dtype=np.float64)
        hm = rve.render_de_heatmap(de_map, vmax=15.0)
        self.assertEqual(hm.shape, (2, 2, 3))
        self.assertEqual(hm.dtype, np.uint8)
        # Values >= vmax clamp to identical top stop
        np.testing.assert_array_equal(hm[1, 0], hm[1, 1])

    def test_contact_sheet_and_overview_grid_and_write_confinement(self) -> None:
        ref = np.full((32, 48, 3), 0.5, dtype=np.float64)
        ours = np.full((32, 48, 3), 0.52, dtype=np.float64)
        de_map, stats = rve.compute_pixel_de_map(ref, ours)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            with unittest.mock.patch.object(vol, "WRITE_ROOT", tmp_root):
                sheet1 = rve.build_contact_sheet(
                    ref, ours, de_map, title="scene1 | velvia", stats=stats, out_path=tmp_root / "s1.png"
                )
                sheet2 = rve.build_contact_sheet(
                    ref, ours, de_map, title="scene2 | velvia", stats=stats, out_path=tmp_root / "s2.png"
                )
                ov = rve.build_overview_grid([sheet1, sheet2], tmp_root / "ov.png", cols=1)
                with Image.open(ov) as im:
                    self.assertEqual(im.mode, "RGB")
                    self.assertGreater(im.width, 48 * 3)
                    self.assertGreater(im.height, 32 * 2)

                rc_bad = rve.main(["--arw", "dummy.arw", "--out-dir", "/tmp/outside-write-root"])
                self.assertEqual(rc_bad, 2)

    def test_decode_arw_linear_cache_keys_ev_and_distinct_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            a_dir = tmp_root / "a"
            b_dir = tmp_root / "b"
            cache_dir = tmp_root / "cache"
            a_dir.mkdir()
            b_dir.mkdir()
            arw_a = a_dir / "DSC00001.ARW"
            arw_b = b_dir / "DSC00001.ARW"
            arw_a.write_bytes(b"raw-a")
            arw_b.write_bytes(b"raw-b")

            calls: list[list[str]] = []

            def fake_run(cmd, **_kwargs):
                calls.append(list(cmd))
                out_path = Path(cmd[cmd.index("-o") + 1])
                np.save(out_path, np.full((2, 2, 3), float(cmd[cmd.index("--ev") + 1]), dtype=np.float32))

            with unittest.mock.patch.object(vol, "WRITE_ROOT", tmp_root), unittest.mock.patch.object(
                rve.subprocess, "run", side_effect=fake_run
            ):
                out_a0 = rve.decode_arw_linear(arw_a, cache_dir, max_side=64, ev=0.0, cli=Path("bionz-cli"))
                out_a1 = rve.decode_arw_linear(arw_a, cache_dir, max_side=64, ev=1.0, cli=Path("bionz-cli"))
                out_b0 = rve.decode_arw_linear(arw_b, cache_dir, max_side=64, ev=0.0, cli=Path("bionz-cli"))
                self.assertEqual(len(calls), 3)
                self.assertAlmostEqual(float(out_a0[0, 0, 0]), 0.0)
                self.assertAlmostEqual(float(out_a1[0, 0, 0]), 1.0)
                self.assertAlmostEqual(float(out_b0[0, 0, 0]), 0.0)

    def test_compute_pixel_de_map_extreme_white_has_none_midtones(self) -> None:
        white = np.ones((8, 8, 3), dtype=np.float64)
        _, stats = rve.compute_pixel_de_map(white, white)
        self.assertIsNone(stats["midtones_mean"])
        self.assertIsNone(stats["shadows_mean"])
        self.assertAlmostEqual(stats["highlights_mean"], 0.0, places=9)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
