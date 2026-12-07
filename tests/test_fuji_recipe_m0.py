"""M0 unit tests: real Fujifilm FP1/FR1/JSON/OCR recipe import, validation, and stage composer."""
from __future__ import annotations

import base64
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

try:
    import numpy as np
except ImportError:  # pragma: no cover - optional in stdlib-only CI
    np = None  # type: ignore[assignment]

if np is not None:
    from mods.film_sims.film_recipes_3d import RECIPES_3D, build_recipe_cube
    from mods.film_sims.fuji_recipe import (
        FujiRecipeOverlay,
        RecipeValidationError,
        build_recipe_lut,
        encode_fr1,
        export_recipe_cube,
        parse_fuji_recipe,
    )


def _import_parse_cube():
    import sys

    root = Path(__file__).resolve().parents[1] / "apps/lut-converter"
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from lut_core.cube import parse_cube

    return parse_cube


# 22 Fuji X Weekly / OCR text recipes + 4 FP1/JSON/FR1 = 26 recipes total
SAMPLE_TEXT_RECIPES: list[tuple[str, str]] = [
    (
        "Kodachrome 64",
        "Kodachrome 64\nFilm Simulation: Classic Chrome\nDynamic Range: DR200\nHighlight: +2\nShadow: +1\nColor: +2\nWhite Balance: Daylight, +2 Red & -5 Blue\nGrain: Weak, Small\nSharpness: +1\nNoise Reduction: -4\nClarity: +3\nExposure Compensation: +1/3 to +2/3\n",
    ),
    (
        "Portra 400 Warm",
        "Portra 400 Warm\nFilm Simulation: Classic Chrome\nDynamic Range: DR400\nHighlight: -1.5\nShadow: -2\nColor: +2\nColor Chrome Effect: Strong\nColor Chrome FX Blue: Weak\nWhite Balance: 5500K, +3 Red & -5 Blue\nGrain: Weak, Large\nSharpness: -2\nNoise Reduction: -4\nExposure Compensation: +1/3 to +1\n",
    ),
    (
        "Classic Cuban Negative",
        "Classic Cuban Negative\nFilm Simulation: Classic Neg\nDynamic Range: DR400\nHighlight: -2\nShadow: +1\nColor: +4\nColor Chrome Effect: Strong\nColor Chrome FX Blue: Strong\nWhite Balance: Auto, +4 Red & -5 Blue\nGrain: Strong, Large\nClarity: -4\n",
    ),
    (
        "Acros+R Street",
        "Acros+R Street\nFilm Simulation: Acros + Red Filter\nDynamic Range: DR200\nHighlight: +2\nShadow: +2.5\nWhite Balance: Daylight\nMonochromatic Color: WC +4 MG -2\nGrain: Strong, Small\nSharpness: +2\n",
    ),
    (
        "Acros+Ye Documentary",
        "Acros+Ye Documentary\nFilm Simulation: Acros+Ye\nDynamic Range: DR400\nHighlight: +1\nShadow: +1.5\nMonochromatic Color: WC -18 MG +18\n",
    ),
    (
        "Acros+G Portrait",
        "Acros+G Portrait\nFilm Simulation: Acros+G\nDynamic Range: DR200\nHighlight: -0.5\nShadow: +0.5\nSmooth Skin: Weak\n",
    ),
    (
        "Monochrome+R Dramatic",
        "Monochrome+R Dramatic\nFilm Simulation: Mono R\nDynamic Range: DR100\nHighlight: +3\nShadow: +3\nMonochromatic Color: WC +12 MG -6\n",
    ),
    (
        "Monochrome+Ye Classic",
        "Monochrome+Ye Classic\nFilm Simulation: Monochrome + Yellow Filter\nDynamic Range: DR200\nHighlight: +1\nShadow: +1\n",
    ),
    (
        "Monochrome+G Soft",
        "Monochrome+G Soft\nFilm Simulation: Monochrome+G\nDynamic Range: DR200\nHighlight: -1\nShadow: -1\n",
    ),
    (
        "Sepia Vintage",
        "Sepia Vintage\nFilm Simulation: Sepia\nDynamic Range: DR200\nHighlight: +1\nShadow: +2\nGrain: Weak, Large\n",
    ),
    (
        "D-Range Priority Strong",
        "D-Range Priority Strong\nFilm Simulation: PROVIA\nD-Range Priority: Strong\nDynamic Range: DR100\nHighlight: +3\nShadow: +3\n",
    ),
    (
        "D-Range Priority Weak",
        "D-Range Priority Weak\nFilm Simulation: Astia\nD-Range Priority: Weak\n",
    ),
    (
        "Velvia Vivid Landscape",
        "Velvia Vivid Landscape\nFilm Simulation: Velvia\nDynamic Range: DR200\nHighlight: +0.5\nShadow: +1\nColor: +1\nColor Chrome FX Blue: Strong\nWhite Balance: Sunny, +1 Red & -2 Blue\n",
    ),
    (
        "ETERNA Cinema",
        "ETERNA Cinema\nFilm Simulation: ETERNA\nDynamic Range: DR400\nHighlight: -1\nShadow: -0.5\nColor: -1\nWhite Balance: 5500K, R:0 B:0\n",
    ),
    (
        "Bleach Bypass Moody",
        "Bleach Bypass Moody\nFilm Simulation: Eterna Bleach Bypass\nDynamic Range: DR200\nHighlight: +2\nShadow: +2\nColor: -2\n",
    ),
    (
        "Nostalgic Neg Amber",
        "Nostalgic Neg Amber\nFilm Simulation: Nostalgic Neg\nDynamic Range: DR400\nHighlight: -1\nShadow: +1.5\nColor: +2\nWhite Balance: Cloudy, +3 Red & -4 Blue\n",
    ),
    (
        "Reala Ace Clean",
        "Reala Ace Clean\nFilm Simulation: Reala Ace\nDynamic Range: DR200\nHighlight: -0.5\nShadow: +0.5\nColor: +1\n",
    ),
    (
        "PRO Neg Hi Studio",
        "PRO Neg Hi Studio\nFilm Simulation: PRO Neg. Hi\nDynamic Range: DR100\nHighlight: +0.5\nShadow: +1\nSmooth Skin: Strong\n",
    ),
    (
        "PRO Neg Std Soft",
        "PRO Neg Std Soft\nFilm Simulation: PRO Neg. Std\nDynamic Range: DR200\nHighlight: -1\nShadow: -1\n",
    ),
    (
        "Tilde OCR Card",
        "Tilde OCR\nFilm Simulation: Classic Neg\nDynamic Range: DR200\nHighlight: ~1.5\nShadow: \u20131\nWB: 4800K, +2 Red & \u22123 Blue\n",
    ),
    (
        "Legacy Scale X-Trans III",
        "Legacy X-T2\nFilm Simulation: Classic Chrome\nDynamic Range: DR200\nHighlight: -3\nShadow: -4\n",
    ),
    (
        "Fluorescent Night",
        "Fluorescent Night\nFilm Simulation: ETERNA\nDynamic Range: DR400\nWhite Balance: Auto (Ambience Priority), -2 Red & +4 Blue\nISO: Auto up to 6400\n",
    ),
]


# Real X RAW Studio .FP1 XML (BOM, PropertyGroup@label/device, actual Fujifilm tags & tenths)
REAL_FP1_COLOR = """\ufeff<?xml version="1.0" encoding="UTF-8"?>
<ConversionProfile>
  <PropertyGroup label="Classic Cuban by Osan" device="X-T5">
    <FilmSimulation>ClassicNEGA</FilmSimulation>
    <DynamicRange>400</DynamicRange>
    <WhiteBalance>Temperature</WhiteBalance>
    <WBColorTemp>5500</WBColorTemp>
    <WBShiftR>4</WBShiftR>
    <WBShiftB>-5</WBShiftB>
    <GrainEffect>Strong</GrainEffect>
    <GrainEffectSize>Large</GrainEffectSize>
    <ChromeEffect>Strong</ChromeEffect>
    <ColorChromeBlue>Strong</ColorChromeBlue>
    <HighlightTone>-20</HighlightTone>
    <ShadowTone>15</ShadowTone>
    <Color>4</Color>
    <Sharpness>0</Sharpness>
    <NoisReduction>-4</NoisReduction>
    <Clarity>-4</Clarity>
    <ExposureBias>P0P67</ExposureBias>
  </PropertyGroup>
</ConversionProfile>
"""

REAL_FP1_BW = """<?xml version="1.0" encoding="UTF-8"?>
<ConversionProfile>
  <PropertyGroup label="Mono Red Street" device="X-Pro3">
    <FilmSimulation>BR</FilmSimulation>
    <DynamicRange>200</DynamicRange>
    <HighlightTone>10</HighlightTone>
    <ShadowTone>15</ShadowTone>
    <BlackImageTone>-12</BlackImageTone>
    <MonochromaticColor_RG>8</MonochromaticColor_RG>
  </PropertyGroup>
</ConversionProfile>
"""

TWO_COLUMN_OCR_CARD = """Classic Documentary Card
Film Simulation\tDynamic Range
Classic Chrome\tDR200
Highlight\tShadow
~1.5\t+2
Colour Chrome\tWB
Strong\tAuto (Ambience Priority)
"""


@unittest.skipIf(np is None, "numpy is not installed")
class TestFujiRecipeM0(unittest.TestCase):
    def test_26_recipes_parse_across_all_4_formats(self) -> None:
        parsed = [parse_fuji_recipe(txt, name=title) for title, txt in SAMPLE_TEXT_RECIPES]
        self.assertEqual(len(parsed), 22)

        fp1_c = parse_fuji_recipe(REAL_FP1_COLOR)
        fp1_bw = parse_fuji_recipe(REAL_FP1_BW)
        json_r = parse_fuji_recipe(fp1_c.to_json())
        fr1_r = parse_fuji_recipe(encode_fr1(fp1_bw))

        all_26 = parsed + [fp1_c, fp1_bw, json_r, fr1_r]
        self.assertEqual(len(all_26), 26)
        self.assertEqual(fp1_c.name, "Classic Cuban")
        self.assertEqual(fp1_c.author, "Osan")
        self.assertEqual(fp1_c.camera_hint, "X-T5")
        self.assertEqual(fp1_c.film_simulation, "Classic Neg")
        self.assertEqual(fp1_c.wb_mode, "Color Temp")
        self.assertEqual(fp1_c.wb_kelvin, 5500)
        self.assertEqual(fp1_c.wb_shift_red, 4)
        self.assertEqual(fp1_c.wb_shift_blue, -5)
        self.assertEqual(fp1_c.grain_effect, "Strong")
        self.assertEqual(fp1_c.grain_size, "Large")
        self.assertEqual(fp1_c.color_chrome_effect, "Strong")
        self.assertEqual(fp1_c.color_chrome_fx_blue, "Strong")
        self.assertEqual(fp1_c.highlight_tone, -2.0)
        self.assertEqual(fp1_c.shadow_tone, 1.5)
        self.assertEqual(fp1_c.noise_reduction, -4)
        self.assertEqual(fp1_c.exposure_compensation, "+0.67 EV")

        self.assertEqual(fp1_bw.film_simulation, "Monochrome+R")
        self.assertEqual(fp1_bw.mono_wc, -12)
        self.assertEqual(fp1_bw.mono_mg, 8)
        self.assertEqual(fr1_r.film_simulation, "Monochrome+R")
        self.assertEqual(fr1_r.mono_wc, -12)

    def test_sadziu_fr1_url_and_wrapped_json(self) -> None:
        sadziu_obj = {
            "name": "Sadziu Chrome",
            "filmSim": "classic-chrome",
            "dynamicRange": "dr400",
            "whiteBalance": "kelvin",
            "kelvin": 5500,
            "wbShiftRed": 2,
            "wbShiftBlue": -4,
            "highlight": -1.5,
            "shadow": 1.0,
            "color": -2,
            "colorChromeEffect": "weak",
            "colorChromeFxBlue": "strong",
            "grainEffect": "weak",
            "grainSize": "large",
            "noiseReduction": -4,
            "exposureComp": "+1/3 EV",
        }
        b64 = base64.urlsafe_b64encode(json.dumps(sadziu_obj).encode()).decode().rstrip("=")
        url_code = f"https://example.org/converter?r=FR1.{b64}"
        r_url = parse_fuji_recipe(url_code)
        self.assertEqual(r_url.film_simulation, "Classic Chrome")
        self.assertEqual(r_url.dynamic_range, "DR400")
        self.assertEqual(r_url.wb_mode, "Color Temp")
        self.assertEqual(r_url.wb_kelvin, 5500)
        self.assertEqual(r_url.wb_shift_red, 2)
        self.assertEqual(r_url.wb_shift_blue, -4)
        self.assertEqual(r_url.highlight_tone, -1.5)
        self.assertEqual(r_url.color_chrome_fx_blue, "Strong")
        self.assertEqual(r_url.exposure_compensation, "+1/3 EV")

        wrapped = json.dumps({"recipe": sadziu_obj})
        r_json = parse_fuji_recipe(wrapped)
        self.assertEqual(r_json.film_simulation, "Classic Chrome")
        self.assertEqual(r_json.wb_kelvin, 5500)

    def test_two_column_ocr_and_word_boundary_safety(self) -> None:
        r = parse_fuji_recipe(TWO_COLUMN_OCR_CARD)
        self.assertEqual(r.film_simulation, "Classic Chrome")
        self.assertEqual(r.dynamic_range, "DR200")
        self.assertEqual(r.highlight_tone, -1.5)
        self.assertEqual(r.shadow_tone, 2.0)
        self.assertEqual(r.color_chrome_effect, "Strong")
        self.assertEqual(r.wb_mode, "Auto (Ambience Priority)")
        # Ensure DR200 / Color never false-matched wb_shift_red
        self.assertEqual(r.wb_shift_red, 0)
        self.assertEqual(r.wb_shift_blue, 0)

    def test_5500k_explicit_serialization(self) -> None:
        r = parse_fuji_recipe({"film_simulation": "PROVIA", "wb_mode": "Color Temp", "wb_kelvin": 5500})
        d = json.loads(r.to_json())
        self.assertEqual(d["wb_mode"], "Color Temp")
        self.assertEqual(d["wb_kelvin"], 5500)

    def test_drange_priority_overrides_dr_h_s(self) -> None:
        r_strong = parse_fuji_recipe(SAMPLE_TEXT_RECIPES[10][1])
        self.assertEqual(r_strong.d_range_priority, "Strong")
        self.assertEqual(r_strong.effective_dynamic_range, "DR400")
        self.assertEqual(r_strong.effective_highlight_tone, -2.0)
        self.assertEqual(r_strong.effective_shadow_tone, -2.0)

        r_weak = parse_fuji_recipe(SAMPLE_TEXT_RECIPES[11][1])
        self.assertEqual(r_weak.effective_dynamic_range, "DR200")
        self.assertEqual(r_weak.effective_highlight_tone, -1.0)
        self.assertEqual(r_weak.effective_shadow_tone, -1.0)

    def test_legacy_tone_warning_and_strict_reject(self) -> None:
        r = parse_fuji_recipe(SAMPLE_TEXT_RECIPES[20][1], allow_legacy_tone=True)
        self.assertTrue(r.legacy_tone_scale)
        with self.assertRaises(RecipeValidationError):
            parse_fuji_recipe(SAMPLE_TEXT_RECIPES[20][1], allow_legacy_tone=False)

    def test_hardware_validation_errors(self) -> None:
        with self.assertRaises(RecipeValidationError):
            parse_fuji_recipe({"film_simulation": "Sepia", "mono_wc": 4})
        with self.assertRaises(RecipeValidationError):
            parse_fuji_recipe({"film_simulation": "Classic Chrome", "mono_mg": -3})
        with self.assertRaises(RecipeValidationError):
            parse_fuji_recipe({"film_simulation": "Acros", "color": 2})
        with self.assertRaises(RecipeValidationError):
            parse_fuji_recipe({"film_simulation": "Sepia", "color": -1})
        with self.assertRaises(RecipeValidationError):
            parse_fuji_recipe({"film_simulation": "Acros", "mono_wc": 19})
        with self.assertRaises(RecipeValidationError):
            parse_fuji_recipe({"film_simulation": "PROVIA", "highlight_tone": 0.3})
        with self.assertRaises(RecipeValidationError):
            parse_fuji_recipe({"film_simulation": "PROVIA", "wb_shift_red": 10})
        with self.assertRaises(RecipeValidationError):
            parse_fuji_recipe({"film_simulation": "PROVIA", "wb_mode": "Color Temp"})

    def test_exposure_compensation_is_hint_only_and_trademark_sanitize(self) -> None:
        base = parse_fuji_recipe({"film_simulation": "Classic Chrome", "dynamic_range": "DR400"})
        with_ev = parse_fuji_recipe({
            "name": "My Classic Chrome",
            "film_simulation": "Classic Chrome",
            "dynamic_range": "DR400",
            "exposure_compensation": "+2/3",
        })
        lut_a = build_recipe_lut(base, size=9)
        lut_b = build_recipe_lut(with_ev, size=9)
        np.testing.assert_allclose(lut_a.table, lut_b.table, atol=1e-12)
        self.assertEqual(with_ev.shooting_hints()["exposure_compensation"], "+2/3")
        self.assertEqual(with_ev.public_display_name(sanitize_trademarks=True), "My Classic Documentary")

    def test_all_missing_bases_present_and_sepia_warm(self) -> None:
        expected = [
            "PROVIA", "PRO Neg. Hi", "Monochrome", "Monochrome+Ye",
            "Monochrome+R", "Monochrome+G", "Acros+Ye", "Acros+R", "Acros+G", "Sepia",
        ]
        for name in expected:
            self.assertIn(name, RECIPES_3D)
            cube = build_recipe_cube(name, size=9)
            self.assertEqual(cube.table.shape, (9, 9, 9, 3))
        sepia = build_recipe_cube("Sepia", size=9).table[4, 4, 4]
        self.assertGreater(sepia[0], sepia[2])

    def test_mono_wc_mg_tints_midtones_and_anchors_extremes(self) -> None:
        r = parse_fuji_recipe({
            "film_simulation": "Acros+R",
            "mono_wc": 18,
            "mono_mg": -18,
        })
        overlay = FujiRecipeOverlay(r)
        pts = np.array([[0.0, 0.0, 0.0], [0.5, 0.5, 0.5], [1.0, 1.0, 1.0]])
        out = overlay.evaluate(pts)
        np.testing.assert_allclose(out[0], [0.0, 0.0, 0.0], atol=1e-6)
        self.assertGreater(out[1, 0], out[1, 2])
        self.assertGreater(out[1, 1], out[1, 2])
        self.assertGreater(out[2, 0], 0.99)

    def test_display_spline_and_optical_filter_on_external_cube(self) -> None:
        parse_cube = _import_parse_cube()
        ext_cube = build_recipe_cube("Stock (Reset)", size=17)
        r_color = parse_fuji_recipe(SAMPLE_TEXT_RECIPES[0][1])
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "kodachrome64.cube"
            exported = export_recipe_cube(r_color, out_path, base_look=ext_cube, mode="display_spline", size=33)
            reparsed = parse_cube(out_path.read_text(encoding="utf-8"))
            self.assertEqual(reparsed.size, 33)
            np.testing.assert_allclose(reparsed.table, exported.table, atol=1e-5)

        r_red = parse_fuji_recipe({"film_simulation": "Acros+R"})
        out_red = FujiRecipeOverlay(r_red, base_look=ext_cube, mode="display_spline").evaluate(
            np.array([[0.8, 0.2, 0.2], [0.2, 0.2, 0.8]])
        )
        # Red patch stays much brighter than blue patch under +R filter
        self.assertGreater(out_red[0, 0], out_red[1, 0] + 0.3)

    def test_nostalgic_neg_bzlook_shipped_with_zero_clamping(self) -> None:
        bz_path = Path(__file__).resolve().parents[1] / "mods/film_sims/presets/nostalgic-neg.bzlook"
        self.assertTrue(bz_path.is_file(), f"missing {bz_path}")
        with zipfile.ZipFile(bz_path) as zf:
            names = set(zf.namelist())
            for target in ("a6400", "a6100"):
                self.assertIn(f"compiled/{target}.bin", names)
                self.assertIn(f"compiled/{target}_movie.bin", names)
                rep = json.loads(zf.read(f"compiled/{target}.json"))
                self.assertEqual(rep["clamped_nodes"], 0)
                self.assertEqual(rep["at_rail_nodes"], 0)


if __name__ == "__main__":
    unittest.main()
