"""Layer 3 (model-consistency): slider monotonicity & stacked Fuji recipe stress suite.

Runs in CI with zero proprietary LUTs or av-cam.bin assets.  Every check is
explicitly tagged ``model-consistency`` so internal recipe invariants are never
confused with Fujifilm ground truth.
"""
from __future__ import annotations

import sys
import unittest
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
    from lut_core.color import COLORCHECKER_SRGB, delta_e00, display_rgb_to_lab, srgb_eotf, srgb_oetf  # noqa: E402
    from lut_core.decompose import decompose  # noqa: E402
    from lut_core.model import apply_ycc, simulate_8bit  # noqa: E402
    from lut_profiles.a6400 import a6400_profile  # noqa: E402

    from mods.film_sims import look_lint  # noqa: E402
    from mods.film_sims.dynamic_eval import (  # noqa: E402
        PROVENANCE_MODEL_CONSISTENCY,
        build_probe_banks,
        score_rgb_pair,
    )
    from mods.film_sims.fuji_recipe import (  # noqa: E402
        FujiRecipe,
        FujiRecipeOverlay,
        build_recipe_lut,
        parse_fuji_recipe,
    )

    PROVENANCE = PROVENANCE_MODEL_CONSISTENCY


def _eval_overlay_linear(recipe: FujiRecipe, lin_rgb: np.ndarray) -> np.ndarray:
    """Evaluate FujiRecipeOverlay on scene-linear Rec.709 clipped to display sRGB."""
    srgb_in = srgb_oetf(np.clip(lin_rgb, 0.0, 1.0))
    return FujiRecipeOverlay(recipe=recipe).evaluate(srgb_in)


@unittest.skipIf(np is None, "numpy is not installed")
class TestSliderMonotonicity(unittest.TestCase):
    """Monotonicity invariants on DR100/200/400, Highlight/Shadow tone, and WB Shift."""

    def test_provenance_is_model_consistency(self) -> None:
        self.assertEqual(PROVENANCE, "model-consistency")

    def test_dynamic_range_monotonic_highlight_headroom(self) -> None:
        # Test across 4 diverse color bases on a 128-step linear ramp up to 1.0 (0..+2.47 EV over 0.18).
        ramp = np.repeat(np.linspace(0.02, 1.0, 128)[:, None], 3, axis=1)
        bright_mask = ramp[:, 0] >= 0.45
        shadow_mask = ramp[:, 0] <= 0.12
        sat_hues = np.array(
            [
                [0.80, 0.20, 0.10],
                [0.80, 0.55, 0.10],
                [0.15, 0.75, 0.20],
                [0.15, 0.65, 0.85],
                [0.20, 0.25, 0.85],
                [0.85, 0.20, 0.50],
            ],
            dtype=np.float64,
        )

        for sim in ("PROVIA", "Classic Chrome", "Classic Neg", "ETERNA"):
            outputs = {}
            hue_refs = {}
            for dr in ("DR100", "DR200", "DR400"):
                rec = FujiRecipe(name=f"{sim}-{dr}", film_simulation=sim, dynamic_range=dr)
                out = _eval_overlay_linear(rec, ramp)
                luma = 0.2126 * out[:, 0] + 0.7152 * out[:, 1] + 0.0722 * out[:, 2]
                outputs[dr] = luma
                # Deep shadows remain virtually untouched across DR100/200/400.
                hue_refs[dr] = _eval_overlay_linear(rec, sat_hues)

            # DR400 <= DR200 <= DR100 in bright region, with strict separation near top.
            self.assertTrue(np.all(outputs["DR200"][bright_mask] <= outputs["DR100"][bright_mask] + 1e-6), sim)
            self.assertTrue(np.all(outputs["DR400"][bright_mask] <= outputs["DR200"][bright_mask] + 1e-6), sim)
            self.assertLess(outputs["DR400"][-10], outputs["DR200"][-10], sim)
            self.assertLess(outputs["DR200"][-10], outputs["DR100"][-10], sim)
            self.assertLess(float(np.max(np.abs(outputs["DR400"][shadow_mask] - outputs["DR100"][shadow_mask]))), 1e-5, sim)

            # No hue flips on saturated highlights.
            for dr in ("DR200", "DR400"):
                metrics = score_rgb_pair(hue_refs["DR100"], hue_refs[dr])
                self.assertLess(metrics["delta_h_deg"]["max"], 3.0, f"{sim} {dr}")

    def test_highlight_tone_strictly_monotonic(self) -> None:
        ramp = np.repeat(np.linspace(0.0, 1.0, 512)[:, None], 3, axis=1)
        bright_band = (ramp[:, 0] >= 0.65) & (ramp[:, 0] <= 0.90)
        prev_bright = None
        for hi in (-2, -1, 0, 1, 2, 3, 4):
            rec = FujiRecipe(name=f"hi-{hi}", film_simulation="PROVIA", highlight_tone=float(hi))
            out = _eval_overlay_linear(rec, ramp)
            luma = 0.2126 * out[:, 0] + 0.7152 * out[:, 1] + 0.0722 * out[:, 2]
            inversions = int(np.count_nonzero(np.diff(luma) < -1e-6))
            self.assertEqual(inversions, 0, f"highlight_tone={hi} caused luma inversion")
            mean_bright = float(luma[bright_band].mean())
            if prev_bright is not None:
                self.assertGreater(mean_bright, prev_bright, f"highlight_tone={hi} not strictly increasing")
            prev_bright = mean_bright

    def test_shadow_tone_strictly_monotonic(self) -> None:
        ramp = np.repeat(np.linspace(0.0, 1.0, 512)[:, None], 3, axis=1)
        shadow_band = (ramp[:, 0] >= 0.01) & (ramp[:, 0] <= 0.08)
        prev_shadow = None
        for sh in (-2, -1, 0, 1, 2, 3, 4):
            rec = FujiRecipe(name=f"sh-{sh}", film_simulation="PROVIA", shadow_tone=float(sh))
            out = _eval_overlay_linear(rec, ramp)
            luma = 0.2126 * out[:, 0] + 0.7152 * out[:, 1] + 0.0722 * out[:, 2]
            inversions = int(np.count_nonzero(np.diff(luma) < -1e-6))
            self.assertEqual(inversions, 0, f"shadow_tone={sh} caused luma inversion")
            mean_shadow = float(luma[shadow_band].mean())
            if prev_shadow is not None:
                # Positive shadow_tone deepens shadows (lower output luma).
                self.assertLess(mean_shadow, prev_shadow, f"shadow_tone={sh} not strictly deepening")
            prev_shadow = mean_shadow

    def test_wb_shift_monotonic_warmth(self) -> None:
        neutral = np.array([[0.18, 0.18, 0.18]], dtype=np.float64)
        cc_lin = srgb_eotf(COLORCHECKER_SRGB)
        prev_rb = None
        prev_bstar = None
        for r_shift, b_shift in ((-6, 6), (-3, 3), (0, 0), (3, -3), (6, -6)):
            rec = FujiRecipe(
                name=f"wb-{r_shift}-{b_shift}",
                film_simulation="PROVIA",
                wb_shift_red=r_shift,
                wb_shift_blue=b_shift,
            )
            out_n = _eval_overlay_linear(rec, neutral)
            rb_ratio = float(out_n[0, 0] / max(out_n[0, 2], 1e-6))
            out_cc = _eval_overlay_linear(rec, cc_lin)
            b_star_mean = float(display_rgb_to_lab(out_cc, "srgb")[:, 2].mean())
            if prev_rb is not None:
                self.assertGreater(rb_ratio, prev_rb)
                self.assertGreater(b_star_mean, prev_bstar)
            prev_rb = rb_ratio
            prev_bstar = b_star_mean


STACKED_RECIPES: tuple[tuple[str, str], ...] = (
    (
        "Classic Neg Extreme",
        "Classic Neg Extreme\nFilm Simulation: Classic Neg\nDynamic Range: DR400\nHighlight: -2\nShadow: +3\nColor: +4\nWhite Balance: Daylight, +4 Red & -5 Blue\n",
    ),
    (
        "Classic Cuban Negative",
        "Classic Cuban Negative\nFilm Simulation: Classic Neg\nDynamic Range: DR400\nHighlight: -2\nShadow: +1\nColor: +4\nColor Chrome Effect: Strong\nColor Chrome FX Blue: Strong\nWhite Balance: Auto, +4 Red & -5 Blue\n",
    ),
    (
        "Kodachrome 64",
        "Kodachrome 64\nFilm Simulation: Classic Chrome\nDynamic Range: DR200\nHighlight: +2\nShadow: +1\nColor: +2\nWhite Balance: Daylight, +2 Red & -5 Blue\n",
    ),
    (
        "Portra 400 Warm",
        "Portra 400 Warm\nFilm Simulation: Classic Chrome\nDynamic Range: DR400\nHighlight: -1.5\nShadow: -2\nColor: +2\nColor Chrome Effect: Strong\nColor Chrome FX Blue: Weak\nWhite Balance: 5500K, +3 Red & -5 Blue\n",
    ),
    (
        "Velvia Punch",
        "Velvia Punch\nFilm Simulation: Velvia\nDynamic Range: DR200\nHighlight: +1\nShadow: +2\nColor: +3\nColor Chrome FX Blue: Strong\nWhite Balance: Daylight, +1 Red & -2 Blue\n",
    ),
    (
        "ETERNA Flat Cinema",
        "ETERNA Flat Cinema\nFilm Simulation: ETERNA\nDynamic Range: DR400\nHighlight: -2\nShadow: -2\nColor: -2\nWhite Balance: 5500K, R:0 B:0\n",
    ),
    (
        "Bleach Bypass Harsh",
        "Bleach Bypass Harsh\nFilm Simulation: Eterna Bleach Bypass\nDynamic Range: DR200\nHighlight: +3\nShadow: +3\nColor: -2\n",
    ),
    (
        "Astia Soft Portrait",
        "Astia Soft Portrait\nFilm Simulation: Astia\nDynamic Range: DR200\nHighlight: -1\nShadow: -0.5\nColor: +1\nWhite Balance: Daylight, +2 Red & -1 Blue\n",
    ),
    (
        "Reala Ace Balanced",
        "Reala Ace Balanced\nFilm Simulation: Reala Ace\nDynamic Range: DR200\nHighlight: -0.5\nShadow: +1\nColor: +1\nColor Chrome Effect: Weak\n",
    ),
    (
        "Pro Negative Cool",
        "Pro Negative Cool\nFilm Simulation: PRO Neg. Std\nDynamic Range: DR200\nHighlight: -1\nShadow: +1\nColor: -1\nWhite Balance: Daylight, -2 Red & +3 Blue\n",
    ),
    (
        "Acros+R High Contrast",
        "Acros+R High Contrast\nFilm Simulation: Acros + Red Filter\nDynamic Range: DR200\nHighlight: +2\nShadow: +3\nMonochromatic Color: WC +4 MG -2\n",
    ),
    (
        "Nostalgic Neg Golden",
        "Nostalgic Neg Golden\nFilm Simulation: Nostalgic Neg\nDynamic Range: DR400\nHighlight: -1\nShadow: +1.5\nColor: +2\nWhite Balance: Cloudy, +3 Red & -4 Blue\n",
    ),
)


@unittest.skipIf(np is None, "numpy is not installed")
class TestStackedRecipesStress(unittest.TestCase):
    """Stress 12 stacked Fuji X Weekly-style recipes through decompose + look_lint."""

    def test_stacked_recipes_lint_pack_and_no_runaway_saturation(self) -> None:
        banks = build_probe_banks()
        # Concatenate -2..+2 EV ColorChecker + skin in [0, 1] display sRGB domain.
        probe_lin = np.concatenate(
            [
                banks["exposure_sweep"][ev]["colorchecker"]
                for ev in (-2, -1, 0, 1, 2)
            ]
            + [banks["exposure_sweep"][0]["skin"]],
            axis=0,
        )
        probe_srgb = srgb_oetf(np.clip(probe_lin, 0.0, 1.0))

        for label, card_text in STACKED_RECIPES:
            with self.subTest(recipe=label):
                recipe = parse_fuji_recipe(card_text)
                cube = build_recipe_lut(recipe, size=33)
                preset, rep = decompose(cube, a6400_profile, source=None, edge_compression=0.0, interpolation="trilinear")

                # 1. No runaway int8 node saturation
                self.assertLessEqual(float(rep.get("clamped_nodes_pct", 0.0)), 2.5, label)
                self.assertLessEqual(int(rep.get("at_rail_nodes", 0)), 40, label)

                # 2. Tight packing fidelity across -2..+2 EV between FujiRecipeOverlay and fitted BIONZ ISP
                ref_rgb = np.clip(FujiRecipeOverlay(recipe=recipe).evaluate(probe_srgb), 0.0, 1.0)
                isp_rgb = simulate_8bit(apply_ycc(preset, a6400_profile, probe_srgb, "trilinear"), a6400_profile, "full")
                de_mean = float(delta_e00(display_rgb_to_lab(ref_rgb, "srgb"), display_rgb_to_lab(isp_rgb, "srgb")).mean())
                self.assertLessEqual(de_mean, 2.5, f"{label} packing dE00={de_mean:.3f}")

                # 3. look_lint at 65^3 intermediate (0 inversions, bounded banding)
                cube65 = build_recipe_lut(recipe, size=65)
                preset65, _ = decompose(cube65, a6400_profile, source=None, edge_compression=0.0, interpolation="trilinear")
                waivers = ("neutral-axis", "skin-hue") if (recipe.is_monochrome or recipe.is_sepia) else ()
                lint_rep = look_lint.lint_preset(preset65, a6400_profile, waivers=waivers, domain="photo")
                by_gate = {r.gate: r for r in lint_rep.results}
                self.assertNotEqual(by_gate["monotonic-luminance"].status, look_lint.FAIL, label)
                self.assertNotEqual(by_gate["banding"].status, look_lint.FAIL, label)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
