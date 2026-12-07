"""Synthetic unit tests for Layers 1-2 dynamic evaluation (mods/film_sims/dynamic_eval.py)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

try:
    import numpy as np
except ImportError:  # pragma: no cover - optional in stdlib-only CI
    np = None  # type: ignore[assignment]

ROOT = Path(__file__).resolve().parents[1]
CONVERTER = ROOT / "apps/lut-converter"
if str(CONVERTER) not in sys.path:
    sys.path.insert(0, str(CONVERTER))

if np is not None:
    from lut_core.color import slog3_encode, srgb_oetf  # noqa: E402
    from lut_core.cube import Cube  # noqa: E402

    from mods.film_sims import dynamic_eval as de  # noqa: E402
    from mods.film_sims import verify_official_luts as vol  # noqa: E402


def _synthetic_flog2_provia_cube(size: int = 17) -> Cube:
    """Synthetic F-Log2/Rec.2020 -> sRGB cube for offline unit tests."""
    from lut_core.aces_fuji import FUJI_SPACES

    space = FUJI_SPACES["flog2-rec2020"]
    ax = np.linspace(0.0, 1.0, size, dtype=np.float64)
    grid = np.stack(np.meshgrid(ax, ax, ax, indexing="ij"), -1)
    lin = np.maximum(space.decode(grid), 0.0)
    # Soft Reinhard shoulder so highlights above +4.94 EV still separate cleanly.
    mapped = lin / (lin + 0.82)
    table = np.clip(srgb_oetf(mapped), 0.0, 1.0)
    return Cube(size=size, domain_min=np.zeros(3), domain_max=np.ones(3), table=table, title="Synthetic F-Log2")


def _synthetic_slog3_provia_cube(size: int = 17) -> Cube:
    """Synthetic S-Log3/S-Gamut3.Cine -> sRGB cube for offline unit tests."""
    from lut_core.color import slog3_decode

    ax = np.linspace(0.0, 1.0, size, dtype=np.float64)
    grid = np.stack(np.meshgrid(ax, ax, ax, indexing="ij"), -1)
    lin = np.maximum(slog3_decode(grid), 0.0)
    mapped = lin / (lin + 0.82)
    table = np.clip(srgb_oetf(mapped), 0.0, 1.0)
    return Cube(size=size, domain_min=np.zeros(3), domain_max=np.ones(3), table=table, title="Synthetic S-Log3")


@unittest.skipIf(np is None, "numpy is not installed")
class TestDynamicEvalLayer1And2(unittest.TestCase):
    def test_probe_banks_shapes_and_pr865_split(self) -> None:
        banks = de.build_probe_banks()
        self.assertEqual(set(banks["exposure_sweep"].keys()), {-2, -1, 0, 1, 2, 3})
        self.assertEqual(banks["exposure_sweep"][0]["colorchecker"].shape, (24, 3))
        self.assertEqual(banks["exposure_sweep"][0]["skin"].shape, (5, 3))
        self.assertEqual(banks["exposure_sweep"][0]["neutral_18"].shape, (1, 3))

        hs = banks["highlight_shoulder"]
        self.assertEqual(hs["neutral_ramp"].shape, (64, 3))
        self.assertTrue(np.any(hs["neutral_in_slog3_headroom"]))
        self.assertTrue(np.any(hs["neutral_above_slog3_ceiling"]))
        # PR #865 ceiling is ~ +4.94 EV (linear ~5.528)
        self.assertAlmostEqual(de.SLOG3_STOCK_CEILING_CODE, 803)
        self.assertGreater(de.SLOG3_STOCK_CEILING_EV, 4.90)
        self.assertLess(de.SLOG3_STOCK_CEILING_EV, 5.00)

        wb = banks["wb_and_wide_gamut"]
        self.assertIn("3200K", wb["wb"])
        self.assertIn("5500K", wb["wb"])
        self.assertIn("7500K", wb["wb"])
        self.assertEqual(wb["rec2020_out_of_709"].shape, (12, 3))
        self.assertEqual(wb["fgamutc_out_of_709"].shape, (12, 3))

        cont = banks["continuity_ramps"]
        self.assertEqual(cont["neutral_512"].shape, (512, 3))
        self.assertEqual(cont["hue_rings"]["mid"].shape, (360, 3))

    def test_score_rgb_pair_zero_and_signed_deltas(self) -> None:
        rgb = np.array([[0.5, 0.3, 0.2], [0.2, 0.6, 0.4]], dtype=np.float64)
        zero = de.score_rgb_pair(rgb, rgb)
        self.assertAlmostEqual(zero["de00"]["max"], 0.0, places=9)
        self.assertAlmostEqual(zero["rgb_mae_pct"], 0.0, places=9)

        brighter = np.clip(rgb + 0.08, 0.0, 1.0)
        shifted = de.score_rgb_pair(rgb, brighter)
        self.assertGreater(shifted["delta_L"]["mean"], 0.0)
        self.assertGreater(shifted["de00"]["mean"], 0.0)

    def test_load_bzlook_and_hardware_health_on_velvia(self) -> None:
        tables = de.load_bzlook_tables(de.PRESETS_DIR / "velvia.bzlook", target="a6400")
        self.assertIsNotNone(tables.photo)
        self.assertIsNotNone(tables.movie)
        hw = de.measure_hardware_health(tables.photo, tables.waivers)
        self.assertEqual(hw["provenance"], de.PROVENANCE_MODEL_CONSISTENCY)
        self.assertIn(hw["look_lint_full"]["verdict"], ("pass", "warn"))
        self.assertIn(hw["look_lint_legal"]["verdict"], ("pass", "warn"))

    def test_evaluate_preset_dynamic_synthetic_and_pr865_ceiling(self) -> None:
        flog2_cube = _synthetic_flog2_provia_cube()
        slog3_cube = _synthetic_slog3_provia_cube()
        row = de.evaluate_preset_dynamic(
            "velvia",
            official_cube=flog2_cube,
            official_cube_name="synthetic_flog2.cube",
            provia_bridged=slog3_cube,
        )
        self.assertEqual(row["photo"]["provenance"], de.PROVENANCE_LUT_GROUND_TRUTH)
        self.assertEqual(row["movie"]["provenance"], de.PROVENANCE_LUT_GROUND_TRUTH)
        self.assertEqual(row["hardware_health"]["provenance"], de.PROVENANCE_MODEL_CONSISTENCY)
        self.assertEqual(row["self_continuity"]["provenance"], de.PROVENANCE_MODEL_CONSISTENCY)

        # Verify PR #865 stock code-803 vs SLog3Ext diverges above +4.94 EV and agrees at 0 EV.
        tables = de.load_bzlook_tables(de.PRESETS_DIR / "velvia.bzlook", target="a6400")
        low_rgb = np.array([[0.18, 0.18, 0.18]], dtype=np.float64)
        hi_rgb = np.array([[8.5, 8.5, 8.5]], dtype=np.float64)
        out_low_stk = de.eval_movie_slog3_ceiling(tables.photo, slog3_cube, low_rgb, use_slog3_ext=False)
        out_low_ext = de.eval_movie_slog3_ceiling(tables.photo, slog3_cube, low_rgb, use_slog3_ext=True)
        np.testing.assert_allclose(out_low_stk, out_low_ext, atol=1e-9)

        out_hi_stk = de.eval_movie_slog3_ceiling(tables.photo, slog3_cube, hi_rgb, use_slog3_ext=False)
        out_hi_ext = de.eval_movie_slog3_ceiling(tables.photo, slog3_cube, hi_rgb, use_slog3_ext=True)
        self.assertGreater(float(out_hi_ext.mean()), float(out_hi_stk.mean()))

    def test_verify_official_luts_dynamic_flag_and_write_confinement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            drop = tmp_root / "drop"
            drop.mkdir()
            # Minimal valid official-header cube in drop folder
            lines = ["#FUJIFILM Corporation", "#Gamma:F-Log2", "#Gamut:Rec.2020", "LUT_3D_SIZE 3"]
            ax = np.linspace(0.0, 1.0, 3)
            for rgb in np.stack(np.meshgrid(ax, ax, ax, indexing="ij"), -1).reshape(-1, 3):
                lines.append(f"{rgb[0]:.6f} {rgb[1]:.6f} {rgb[2]:.6f}")
            (drop / "FLog2_to_PROVIA_33grid_V.1.00.cube").write_text("\n".join(lines) + "\n", encoding="utf-8")

            with unittest.mock.patch.object(vol, "WRITE_ROOT", tmp_root):
                rc = vol.main([
                    "--drop", str(drop),
                    "--out-dir", str(tmp_root / "out"),
                    "--json", str(tmp_root / "out/r.json"),
                    "--markdown", str(tmp_root / "out/s.md"),
                    "--dynamic",
                ])
                self.assertEqual(rc, 0)
                rep = json.loads((tmp_root / "out/r.json").read_text(encoding="utf-8"))
                self.assertIn("dynamic_eval", rep)
                self.assertEqual(rep["dynamic_eval"]["provenance"], de.PROVENANCE_LUT_GROUND_TRUTH)
                md = (tmp_root / "out/s.md").read_text(encoding="utf-8")
                self.assertIn("Dynamic Scene-Referred Evaluation", md)

                # Write confinement refuses out-of-root --out-dir
                rc_bad = de.main(["--drop", str(drop), "--out-dir", "/tmp/outside-write-root"])
                self.assertEqual(rc_bad, 2)

    def test_evaluate_all_presets_picks_unbridged_cubes_and_bridges_provia(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            drop = tmp_root / "drop"
            drop.mkdir()
            lines = ["#FUJIFILM Corporation", "#Gamma:F-Log2", "#Gamut:Rec.2020", "LUT_3D_SIZE 3"]
            ax = np.linspace(0.0, 1.0, 3)
            for rgb in np.stack(np.meshgrid(ax, ax, ax, indexing="ij"), -1).reshape(-1, 3):
                lines.append(f"{rgb[0]:.6f} {rgb[1]:.6f} {rgb[2]:.6f}")
            text = "\n".join(lines) + "\n"
            (drop / "FLog2_to_PROVIA_33grid_V.1.00.cube").write_text(text, encoding="utf-8")
            (drop / "FLog2_to_Velvia_33grid_V.1.00.cube").write_text(text, encoding="utf-8")

            with unittest.mock.patch.object(vol, "WRITE_ROOT", tmp_root):
                cubes = vol.load_official_cubes(drop)
            self.assertTrue(all(c.bridged is None for c in cubes))
            self.assertIsNone(vol._pick_reference_cube(cubes, "velvia"))
            self.assertIsNotNone(vol._pick_reference_cube(cubes, "velvia", require_bridged=False))

            presets_dir = tmp_root / "presets"
            presets_dir.mkdir()
            (presets_dir / "velvia.bzlook").symlink_to(de.PRESETS_DIR / "velvia.bzlook")

            rep = de.evaluate_all_presets(cubes, target="a6400", presets_dir=presets_dir)
            self.assertEqual(rep["provenance"], de.PROVENANCE_LUT_GROUND_TRUTH)
            velvia = next(r for r in rep["presets"] if r["slug"] == "velvia")
            self.assertIsNotNone(velvia["photo"])
            self.assertIn("movie_slog3_ceiling", velvia["movie"])

    def test_check_preset_budget_fails_when_official_lut_missing(self) -> None:
        budget = de._check_preset_budget("velvia", {"photo": None, "movie": None, "hardware_health": {}})
        self.assertTrue(budget["checked"])
        self.assertFalse(budget["passed"])
        self.assertIn("photo official LUT evaluation missing", budget["violations"])
        self.assertIn("movie S-Log3 official LUT evaluation missing", budget["violations"])

    def test_still_standard_fc_matches_rust_constant(self) -> None:
        import re

        src = (ROOT / "apps/isp-studio/crates/bionz-core/src/integer.rs").read_text(encoding="utf-8")
        m = re.search(r"pub const STILL_STANDARD_FC:\s*\[i32;\s*96\]\s*=\s*\[(.*?)\];", src, re.S)
        self.assertIsNotNone(m)
        rust_vals = tuple(int(x.strip()) for x in m.group(1).split(",") if x.strip())
        self.assertEqual(de.STILL_STANDARD_FC, rust_vals)

    def test_relative_fc_and_q10_matrix_known_answer_parity(self) -> None:
        # Pinned against apps/isp-studio/crates/bionz-preset/src/lib.rs::relative_fc_and_matrix_match_python
        base = np.array([((i * 1023) // 95) for i in range(96)], dtype=np.float64)
        stock_fc = np.array([min(1023, int(round((i / 95.0) ** 0.9 * 1023))) for i in range(96)], dtype=np.int64)
        sim_fc = np.array([min(1023, int(round((i / 95.0) ** 1.15 * 1023))) for i in range(96)], dtype=np.int64)
        rel_fc = de._compose_relative_fc(base, sim_fc, stock_fc)
        self.assertEqual((int(rel_fc[0]), int(rel_fc[10]), int(rel_fc[48]), int(rel_fc[95])), (0, 57, 426, 1023))

        sim_m = np.array([1180, -120, -36, 40, 1090, -106, 15, -180, 1189], dtype=np.int16).reshape(3, 3)
        stock_m = np.array([1241, -205, -12, 62, 1116, -154, 30, -251, 1245], dtype=np.int16).reshape(3, 3)
        rel_m = de._relative_q10_matrix(sim_m, stock_m)
        self.assertEqual(rel_m.reshape(-1).tolist(), [971, 65, -12, -18, 1005, 37, -14, 54, 984])

    def test_parse_mod_pp8_acros_is_monochrome_and_sg3c_matches_arrivederci(self) -> None:
        m_sg3c_to_709, _ = de._sg3c_matrices()
        stock_b8 = np.array([[1181, -188, 31], [51, 1024, -51], [118, -356, 1263]], dtype=np.float64) / 1024.0
        arr_b8 = np.round((m_sg3c_to_709 @ stock_b8) * 1024.0).astype(int).tolist()
        self.assertEqual(arr_b8, [[1884, -828, -32], [-167, 1571, -380], [84, -634, 1575]])

        if not de.LIVE_MOD_DEFAULT.is_file():
            self.skipTest("FilmSimulations.mod not present")
        parsed = de.parse_film_simulations_mod_pp8(de.LIVE_MOD_DEFAULT, de.LIVE_TEMPLATE_JSON)
        acros = next(s for s in parsed["slots"] if s["name"] == "Acros")
        self.assertFalse(acros["lut_enabled"], "Acros PP8 must disable RefAdr for zero chroma")
        self.assertEqual(acros["b8"][0].tolist(), acros["b8"][1].tolist())
        self.assertEqual(acros["b8"][0].tolist(), acros["b8"][2].tolist())

        banks = de.build_probe_banks()
        cc_lin = banks["exposure_sweep"][0]["colorchecker"]
        rgb_ac = de.eval_movie_pp8_hw(
            cc_lin,
            acros["b8"],
            acros["ec"],
            acros["refadr"],
            parsed["b8_stock"],
            parsed["slog3_ec_stock"],
            acros["lut_enabled"],
        )
        lab_ac = vol.display_rgb_to_lab(rgb_ac)
        max_chroma = float(np.max(np.hypot(lab_ac[:, 1], lab_ac[:, 2])))
        self.assertLess(max_chroma, 0.05, f"Acros PP8 chroma {max_chroma} != 0")

        velvia = next(s for s in parsed["slots"] if s["name"] == "Velvia")
        self.assertTrue(velvia["lut_enabled"])
        rgb_ve = de.eval_movie_pp8_hw(
            cc_lin,
            velvia["b8"],
            velvia["ec"],
            velvia["refadr"],
            parsed["b8_stock"],
            parsed["slog3_ec_stock"],
            velvia["lut_enabled"],
        )
        lab_ve = vol.display_rgb_to_lab(rgb_ve)
        mean_chroma_ve = float(np.mean(np.hypot(lab_ve[:, 1], lab_ve[:, 2])))
        self.assertGreater(mean_chroma_ve, 35.0, f"Velvia PP8 chroma {mean_chroma_ve} too low (gamut bug)")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
