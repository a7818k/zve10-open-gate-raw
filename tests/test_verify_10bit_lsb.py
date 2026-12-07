"""Deterministic unit tests for tools.research.verify_10bit_lsb."""

from __future__ import annotations

from array import array
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import math
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from tools.research import verify_10bit_lsb as v10
from tools.research.verify_10bit_lsb import (
    Verdict,
    analyze_mp4_file,
    analyze_plane,
    analyze_raw_yuv_file,
    analyze_yuv422p10le_bytes,
    analyze_yuv422p10le_frame,
    analyze_yuv422p10le_planes,
    format_human_report,
    frame_byte_size,
    main,
)


REPO_ROOT = Path(__file__).resolve().parents[1]
TMP_ROOT = REPO_ROOT / "artifacts" / "tests"


def _temp_test_dir() -> tempfile.TemporaryDirectory[str]:
    TMP_ROOT.mkdir(parents=True, exist_ok=True)
    return tempfile.TemporaryDirectory(prefix="verify-10bit-lsb-", dir=TMP_ROOT)


BAYER_4X4 = (
    (0, 8, 2, 10),
    (12, 4, 14, 6),
    (3, 11, 1, 9),
    (15, 7, 13, 5),
)


def _clamp10(value: int) -> int:
    return max(0, min(1023, value))


def _clamp8(value: int) -> int:
    return max(0, min(255, value))


def _pack_u16le(samples: list[int]) -> bytes:
    arr = array("H", samples)
    if sys.byteorder != "little":
        arr.byteswap()
    return arr.tobytes()


def _pack_frame(y: list[int], cb: list[int], cr: list[int]) -> bytes:
    return _pack_u16le(y) + _pack_u16le(cb) + _pack_u16le(cr)


def _horizontal_ramp(width: int, height: int, start: int = 64, step: int = 1) -> list[int]:
    return [_clamp10(start + step * x) for _y in range(height) for x in range(width)]


def _vertical_ramp(width: int, height: int, start: int = 64, step: int = 1) -> list[int]:
    return [_clamp10(start + step * y) for y in range(height) for _x in range(width)]


def _diagonal_ramp(
    width: int, height: int, start: int = 64, step_x: int = 1, step_y: int = 1
) -> list[int]:
    return [
        _clamp10(start + step_x * x + step_y * y)
        for y in range(height)
        for x in range(width)
    ]


def _make_yuv422_ramps(
    width: int = 256,
    height: int = 64,
    *,
    y_start: int = 64,
    cb_start: int = 256,
    cr_start: int = 384,
    step: int = 1,
    orientation: str = "horizontal",
) -> tuple[list[int], list[int], list[int]]:
    cw = width // 2
    if orientation == "horizontal":
        y = _horizontal_ramp(width, height, start=y_start, step=step)
        cb = _horizontal_ramp(cw, height, start=cb_start, step=step)
        cr = _horizontal_ramp(cw, height, start=cr_start, step=step)
    elif orientation == "vertical":
        y = _vertical_ramp(width, height, start=y_start, step=step)
        cb = _vertical_ramp(cw, height, start=cb_start, step=step)
        cr = _vertical_ramp(cw, height, start=cr_start, step=step)
    elif orientation == "diagonal":
        y = _diagonal_ramp(width, height, start=y_start, step_x=step, step_y=step)
        cb = _diagonal_ramp(cw, height, start=cb_start, step_x=step, step_y=step)
        cr = _diagonal_ramp(cw, height, start=cr_start, step_x=step, step_y=step)
    else:
        raise ValueError(f"Unknown orientation: {orientation}")
    return y, cb, cr


def _add_gaussian_noise(samples: list[int], sigma: float, seed: int) -> list[int]:
    rng = random.Random(seed)
    return [_clamp10(round(v + rng.gauss(0.0, sigma))) for v in samples]


def _bayer_dither_to_8bit(samples: list[int], width: int, height: int) -> list[int]:
    """Quantize 10-bit plane to 8-bit using a 4x4 Bayer dither matrix."""
    out: list[int] = []
    for y in range(height):
        row = y * width
        b_row = BAYER_4X4[y & 3]
        for x in range(width):
            # Scale 0..15 Bayer threshold to 0..3 sub-step dither before >> 2.
            dither = b_row[x & 3] >> 2
            v8 = _clamp8((samples[row + x] + dither) >> 2)
            out.append(v8)
    return out


class TestTrue10BitSignal(unittest.TestCase):
    """Verify TRUE_10BIT_SIGNAL classification on clean and realistically noisy ramps."""

    def test_clean_horizontal_10bit_gradient_passes(self) -> None:
        w, h = 256, 64
        y, cb, cr = _make_yuv422_ramps(w, h)
        result = analyze_yuv422p10le_frame(_pack_frame(y, cb, cr), w, h)

        self.assertEqual(result.verdict, Verdict.TRUE_10BIT_SIGNAL)
        self.assertEqual(result.verified_planes, ("Y", "Cb", "Cr"))
        self.assertEqual(result.failed_planes, ())
        self.assertEqual(result.inconclusive_planes, ())
        for name in ("Y", "Cb", "Cr"):
            plane = result.planes[name]
            self.assertEqual(plane.verdict, Verdict.TRUE_10BIT_SIGNAL)
            self.assertAlmostEqual(plane.boundary_lockstep_score, 1.0, places=6)
            self.assertAlmostEqual(plane.boundary_wrap_net_bias, 1.0, places=6)
            self.assertAlmostEqual(plane.lsb_entropy_bits, 2.0, places=4)
            self.assertAlmostEqual(plane.multi_code_bin_fraction, 1.0, places=6)
            self.assertAlmostEqual(plane.monotonic_10bit_preservation_fraction, 1.0, places=6)

    def test_clean_vertical_10bit_gradient_passes(self) -> None:
        w, h = 128, 128
        y, cb, cr = _make_yuv422_ramps(w, h, orientation="vertical")
        result = analyze_yuv422p10le_frame(_pack_frame(y, cb, cr), w, h)

        self.assertEqual(result.verdict, Verdict.TRUE_10BIT_SIGNAL)
        for name in ("Y", "Cb", "Cr"):
            self.assertEqual(result.planes[name].verdict, Verdict.TRUE_10BIT_SIGNAL)
            self.assertAlmostEqual(result.planes[name].boundary_lockstep_score, 1.0, places=6)

    def test_clean_2d_diagonal_10bit_gradient_passes(self) -> None:
        w, h = 128, 64
        cw = w // 2
        # step_x=2, step_y=1 populates all four 2-LSB codes while testing slope-2 horizontal
        # transitions alongside slope-1 vertical transitions.
        y = _diagonal_ramp(w, h, start=64, step_x=2, step_y=1)
        cb = _diagonal_ramp(cw, h, start=256, step_x=2, step_y=1)
        cr = _diagonal_ramp(cw, h, start=384, step_x=2, step_y=1)
        result = analyze_yuv422p10le_frame(_pack_frame(y, cb, cr), w, h)

        self.assertEqual(result.verdict, Verdict.TRUE_10BIT_SIGNAL)
        for name in ("Y", "Cb", "Cr"):
            plane = result.planes[name]
            self.assertEqual(plane.verdict, Verdict.TRUE_10BIT_SIGNAL)
            self.assertGreater(plane.boundary_lockstep_score, 0.70)
            self.assertAlmostEqual(plane.monotonic_10bit_preservation_fraction, 1.0, places=6)

    def test_noisy_10bit_gradient_passes_across_realistic_sensor_noise(self) -> None:
        w, h = 256, 64
        y_base, cb_base, cr_base = _make_yuv422_ramps(w, h)
        for sigma in (0.5, 1.0, 1.5):
            with self.subTest(sigma=sigma):
                y = _add_gaussian_noise(y_base, sigma, seed=1001)
                cb = _add_gaussian_noise(cb_base, sigma, seed=1002)
                cr = _add_gaussian_noise(cr_base, sigma, seed=1003)
                result = analyze_yuv422p10le_frame(_pack_frame(y, cb, cr), w, h)

                self.assertEqual(result.verdict, Verdict.TRUE_10BIT_SIGNAL)
                for name in ("Y", "Cb", "Cr"):
                    plane = result.planes[name]
                    self.assertEqual(plane.verdict, Verdict.TRUE_10BIT_SIGNAL)
                    self.assertGreater(plane.boundary_lockstep_score, 0.35)
                    self.assertGreater(plane.boundary_wrap_net_bias, 0.55)

    def test_nonlinear_true_10bit_sine_and_gamma_gradients_pass(self) -> None:
        w, h = 256, 64
        sine = [
            _clamp10(round(512.0 + 300.0 * math.sin(x / 60.0 + y / 50.0)))
            for y in range(h)
            for x in range(w)
        ]
        gamma = [
            _clamp10(round(64.0 + 320.0 * ((x / (w - 1)) ** 2.2)))
            for _y in range(h)
            for x in range(w)
        ]
        for label, samples in (
            ("sine_clean", sine),
            ("sine_gauss_1.0", _add_gaussian_noise(sine, 1.0, seed=2101)),
            ("gamma_clean", gamma),
            ("gamma_gauss_1.0", _add_gaussian_noise(gamma, 1.0, seed=2102)),
        ):
            with self.subTest(case=label):
                plane = analyze_plane(samples, w, h, plane_name="Y")
                self.assertEqual(plane.verdict, Verdict.TRUE_10BIT_SIGNAL)
                self.assertGreaterEqual(plane.min_phase_boundary_lockstep, 0.25)
                self.assertGreaterEqual(plane.min_phase_run_progression, 0.30)

    def test_monochrome_10bit_gradient_with_flat_chroma_passes_with_note(self) -> None:
        w, h = 256, 64
        cw = w // 2
        y = _horizontal_ramp(w, h, start=64, step=1)
        cb = [512] * (cw * h)
        cr = [512] * (cw * h)
        result = analyze_yuv422p10le_planes(y, cb, cr, w, h)

        self.assertEqual(result.verdict, Verdict.TRUE_10BIT_SIGNAL)
        self.assertEqual(result.planes["Y"].verdict, Verdict.TRUE_10BIT_SIGNAL)
        self.assertEqual(result.planes["Cb"].verdict, Verdict.INCONCLUSIVE)
        self.assertEqual(result.planes["Cr"].verdict, Verdict.INCONCLUSIVE)
        self.assertEqual(result.verified_planes, ("Y",))
        self.assertEqual(result.inconclusive_planes, ("Cb", "Cr"))


class TestFake10BitDetection(unittest.TestCase):
    """Verify reliable rejection of zero-padded, bit-replicated, trash, and Bayer 8-bit inputs."""

    def test_eight_bit_zero_padded_detected(self) -> None:
        w, h = 256, 64
        y_src, cb_src, cr_src = _make_yuv422_ramps(w, h)
        y = [(v >> 2) << 2 for v in y_src]
        cb = [(v >> 2) << 2 for v in cb_src]
        cr = [(v >> 2) << 2 for v in cr_src]
        result = analyze_yuv422p10le_frame(_pack_frame(y, cb, cr), w, h)

        self.assertEqual(result.verdict, Verdict.EIGHT_BIT_ZERO_PADDED)
        self.assertEqual(result.failed_planes, ("Y", "Cb", "Cr"))
        for name in ("Y", "Cb", "Cr"):
            plane = result.planes[name]
            self.assertEqual(plane.verdict, Verdict.EIGHT_BIT_ZERO_PADDED)
            self.assertAlmostEqual(plane.lsb_fractions[0], 1.0, places=6)
            self.assertAlmostEqual(plane.multi_code_bin_fraction, 0.0, places=6)

    def test_mixed_10bit_luma_and_8bit_zero_padded_chroma_fails_closed(self) -> None:
        w, h = 256, 64
        y_src, cb_src, cr_src = _make_yuv422_ramps(w, h)
        cb_8 = [(v >> 2) << 2 for v in cb_src]
        cr_8 = [(v >> 2) << 2 for v in cr_src]
        result = analyze_yuv422p10le_planes(y_src, cb_8, cr_8, w, h)

        self.assertEqual(result.verdict, Verdict.EIGHT_BIT_ZERO_PADDED)
        self.assertEqual(result.planes["Y"].verdict, Verdict.TRUE_10BIT_SIGNAL)
        self.assertEqual(result.planes["Cb"].verdict, Verdict.EIGHT_BIT_ZERO_PADDED)
        self.assertEqual(result.planes["Cr"].verdict, Verdict.EIGHT_BIT_ZERO_PADDED)
        self.assertEqual(result.verified_planes, ("Y",))
        self.assertEqual(result.failed_planes, ("Cb", "Cr"))

    def test_eight_bit_bit_replicated_full_range_detected(self) -> None:
        # Full 0..255 8-bit ramp yields uniform 25% global 2-LSB histogram under bit-replication,
        # confirming the detector does not rely solely on 2-LSB uniformity.
        w, h = 256, 64
        cw = w // 2
        y = [((x) << 2) | (x >> 6) for _y in range(h) for x in range(w)]
        cb = [((2 * x) << 2) | ((2 * x) >> 6) for _y in range(h) for x in range(cw)]
        cr = [((2 * x + 1) << 2) | ((2 * x + 1) >> 6) for _y in range(h) for x in range(cw)]
        result = analyze_yuv422p10le_frame(_pack_frame(y, cb, cr), w, h)

        self.assertEqual(result.verdict, Verdict.EIGHT_BIT_BIT_REPLICATED)
        for name in ("Y", "Cb", "Cr"):
            plane = result.planes[name]
            self.assertEqual(plane.verdict, Verdict.EIGHT_BIT_BIT_REPLICATED)
            self.assertAlmostEqual(plane.bit_replication_fraction, 1.0, places=6)
            self.assertAlmostEqual(plane.multi_code_bin_fraction, 0.0, places=6)

    def test_eight_bit_bit_replicated_single_nonzero_quadrant_detected(self) -> None:
        # All 8-bit values in 128..191 -> msb2 == 2, lsb2 == 2 everywhere.
        w, h = 256, 64
        y_src = _horizontal_ramp(w, h, start=512, step=1)
        y = [((v >> 2) << 2) | ((v >> 8) & 3) for v in y_src]
        plane = analyze_plane(y, w, h, plane_name="Y")

        self.assertEqual(plane.verdict, Verdict.EIGHT_BIT_BIT_REPLICATED)
        self.assertAlmostEqual(plane.bit_replication_fraction, 1.0, places=6)
        self.assertAlmostEqual(plane.lsb_fractions[2], 1.0, places=6)

    def test_eight_bit_random_2bit_trash_detected(self) -> None:
        w, h = 256, 64
        y_src, cb_src, cr_src = _make_yuv422_ramps(w, h)
        rng = random.Random(20261202)
        y = [((v >> 2) << 2) | rng.randint(0, 3) for v in y_src]
        cb = [((v >> 2) << 2) | rng.randint(0, 3) for v in cb_src]
        cr = [((v >> 2) << 2) | rng.randint(0, 3) for v in cr_src]
        result = analyze_yuv422p10le_frame(_pack_frame(y, cb, cr), w, h)

        self.assertEqual(result.verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED)
        for name in ("Y", "Cb", "Cr"):
            plane = result.planes[name]
            self.assertEqual(plane.verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED)
            # Global 2-LSB histogram and sub-step density look full, but lockstep is ~0.
            self.assertGreater(plane.lsb_entropy_bits, 1.95)
            self.assertGreater(plane.multi_code_bin_fraction, 0.95)
            self.assertLess(abs(plane.boundary_lockstep_score), 0.10)

    def test_eight_bit_1d_column_constant_trash_detected(self) -> None:
        # Adversarial trash that is constant vertically (faking high same-MSB continuity)
        # while random along the horizontal ramp axis.
        w, h = 256, 64
        rng = random.Random(77)
        col_trash = [rng.randint(0, 3) for _ in range(w)]
        y = [(((64 + x) >> 2) << 2) | col_trash[x] for _y in range(h) for x in range(w)]
        plane = analyze_plane(y, w, h, plane_name="Y")

        self.assertEqual(plane.verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED)
        self.assertLess(plane.boundary_lockstep_score, 0.15)

    def test_eight_bit_smooth_2d_uncorrelated_lsb_wave_detected(self) -> None:
        # Adversarial spatially smooth 2-LSB wave independent of the top 8-bit ramp.
        w, h = 256, 64
        y = [
            (((64 + x) >> 2) << 2)
            | (int(1.999 * (1.0 + math.sin(x / 17.0 + y_idx / 13.0))) & 3)
            for y_idx in range(h)
            for x in range(w)
        ]
        plane = analyze_plane(y, w, h, plane_name="Y")

        self.assertEqual(plane.verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED)
        self.assertLess(abs(plane.boundary_lockstep_score), 0.10)

    def test_eight_bit_zero_padded_with_rare_stray_lsb_still_detected(self) -> None:
        w, h = 256, 64
        y_src = _horizontal_ramp(w, h, start=64, step=1)
        # 1 stray LSB=1 sample per 128 samples (~0.8% noise) across all 8-bit bins.
        y = [(((v >> 2) << 2) | (1 if (idx % 128 == 0) else 0)) for idx, v in enumerate(y_src)]
        plane = analyze_plane(y, w, h, plane_name="Y")
        self.assertEqual(plane.verdict, Verdict.EIGHT_BIT_ZERO_PADDED)
        self.assertGreater(plane.lsb_fractions[0], 0.98)

    def test_eight_bit_low2_bit_replication_deterministic_mapping_rejected(self) -> None:
        # Adversarial mapping: copy bottom 2 bits of v8 into 2-LSB ((v8 << 2) | (v8 & 3)).
        w, h = 256, 64
        y_src = _horizontal_ramp(w, h, start=64, step=1)
        y = [(((v >> 2) << 2) | ((v >> 2) & 3)) for v in y_src]
        plane = analyze_plane(y, w, h, plane_name="Y")
        self.assertEqual(plane.verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED)
        self.assertAlmostEqual(plane.multi_code_bin_fraction, 0.0, places=6)

    def test_eight_bit_constant_nonzero_lsb_padding_detected(self) -> None:
        w, h = 256, 64
        y_src = _horizontal_ramp(w, h, start=64, step=1)
        y = [((v >> 2) << 2) | 2 for v in y_src]
        plane = analyze_plane(y, w, h, plane_name="Y")

        self.assertEqual(plane.verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED)
        self.assertAlmostEqual(plane.lsb_fractions[2], 1.0, places=6)
        self.assertAlmostEqual(plane.multi_code_bin_fraction, 0.0, places=6)

    def test_eight_bit_bayer_dithered_zero_padded_is_not_true_10bit(self) -> None:
        # Models ILCE-6400 DEV CalcDither (4x4 Bayer 10->8 quantization) packed as v8 << 2.
        w, h = 256, 64
        cw = w // 2
        y_src, cb_src, cr_src = _make_yuv422_ramps(w, h)
        y = [v8 << 2 for v8 in _bayer_dither_to_8bit(y_src, w, h)]
        cb = [v8 << 2 for v8 in _bayer_dither_to_8bit(cb_src, cw, h)]
        cr = [v8 << 2 for v8 in _bayer_dither_to_8bit(cr_src, cw, h)]
        result = analyze_yuv422p10le_frame(_pack_frame(y, cb, cr), w, h)

        self.assertNotEqual(result.verdict, Verdict.TRUE_10BIT_SIGNAL)
        self.assertEqual(result.verdict, Verdict.EIGHT_BIT_ZERO_PADDED)

    def test_eight_bit_bayer_dithered_bit_replicated_and_trash_rejected(self) -> None:
        w, h = 256, 64
        y_src = _horizontal_ramp(w, h, start=64, step=1)
        y8 = _bayer_dither_to_8bit(y_src, w, h)

        # Bit-replicated Bayer-dithered 8-bit
        y_rep = [(v8 << 2) | (v8 >> 6) for v8 in y8]
        p_rep = analyze_plane(y_rep, w, h, plane_name="Y")
        self.assertEqual(p_rep.verdict, Verdict.EIGHT_BIT_BIT_REPLICATED)

        # Random 2-LSB trash on Bayer-dithered 8-bit
        rng = random.Random(555)
        y_trash = [(v8 << 2) | rng.randint(0, 3) for v8 in y8]
        p_trash = analyze_plane(y_trash, w, h, plane_name="Y")
        self.assertEqual(p_trash.verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED)

        # 4x4 Bayer pattern stuffed directly into the 2-LSBs
        y_bayer_lsb = [
            (((64 + x) >> 2) << 2) | (BAYER_4X4[y_idx & 3][x & 3] >> 2)
            for y_idx in range(h)
            for x in range(w)
        ]
        p_bayer_lsb = analyze_plane(y_bayer_lsb, w, h, plane_name="Y")
        self.assertEqual(p_bayer_lsb.verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED)

    def test_eight_bit_bars_plus_additive_10bit_noise_rejected(self) -> None:
        # Flat 8-bit vertical bars + additive 10-bit Gaussian noise (zero true 10-bit gradient).
        w, h = 256, 64
        bars = [((64 + (x // 16)) << 2) for _y in range(h) for x in range(w)]
        for sigma in (1.0, 1.5, 2.0):
            with self.subTest(sigma=sigma):
                noisy = _add_gaussian_noise(bars, sigma, seed=3100 + int(sigma * 10))
                plane = analyze_plane(noisy, w, h, plane_name="Y")
                self.assertNotEqual(plane.verdict, Verdict.TRUE_10BIT_SIGNAL)
                self.assertEqual(plane.verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED)

    def test_eight_bit_ramp_plus_additive_noise_models_rejected(self) -> None:
        # 8-bit quantized ramp + Gaussian, uniform, or TPDF 10-bit quantization/codec noise.
        w, h = 256, 64
        ramp8 = [((64 + x) >> 2) << 2 for _y in range(h) for x in range(w)]
        for sigma in (0.5, 0.8, 1.0, 1.5, 2.0):
            with self.subTest(noise=f"gauss_{sigma}"):
                noisy = _add_gaussian_noise(ramp8, sigma, seed=3200 + int(sigma * 10))
                plane = analyze_plane(noisy, w, h, plane_name="Y")
                self.assertNotEqual(plane.verdict, Verdict.TRUE_10BIT_SIGNAL)
                self.assertEqual(plane.verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED)

        rng_u1 = random.Random(3301)
        unif1 = [_clamp10(v + rng_u1.randint(-1, 1)) for v in ramp8]
        self.assertEqual(
            analyze_plane(unif1, w, h).verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED
        )

        rng_u2 = random.Random(3302)
        unif2 = [_clamp10(v + rng_u2.randint(-2, 2)) for v in ramp8]
        self.assertEqual(
            analyze_plane(unif2, w, h).verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED
        )

        rng_t = random.Random(3303)
        tpdf2 = [_clamp10(v + rng_t.randint(-1, 1) + rng_t.randint(-1, 1)) for v in ramp8]
        self.assertEqual(
            analyze_plane(tpdf2, w, h).verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED
        )

    def test_eight_bit_bayer_and_bitrep_plus_additive_noise_rejected(self) -> None:
        # 8-bit Bayer-dithered and bit-replicated ramps + 10-bit codec/sensor noise.
        w, h = 256, 64
        y_src = _horizontal_ramp(w, h, start=64, step=1)
        bayer8 = [v8 << 2 for v8 in _bayer_dither_to_8bit(y_src, w, h)]
        bitrep_mid = [
            (((64 + x) >> 2) << 2) | (((64 + x) >> 8) & 3)
            for _y in range(h)
            for x in range(w)
        ]
        # Smooth full-range 8-bit bit-replicated ramps spanning all 4 2-MSB quadrants
        # (slope 2 at 512px and slope 1 at 1024px) plus additive noise.
        w_full, h_full = 512, 32
        bitrep_full_smooth = [
            ((x // 2) << 2) | ((x // 2) >> 6)
            for _y in range(h_full)
            for x in range(w_full)
        ]
        w_1024, h_1024 = 1024, 32
        bitrep_full_1024 = [
            ((x // 4) << 2) | ((x // 4) >> 6)
            for _y in range(h_1024)
            for x in range(w_1024)
        ]

        for label, base, bw, bh, sigmas in (
            ("bayer", bayer8, w, h, (1.0, 1.5, 2.0)),
            ("bitrep_mid", bitrep_mid, w, h, (1.0, 1.5)),
            ("bitrep_full_smooth", bitrep_full_smooth, w_full, h_full, (1.0, 1.5)),
            ("bitrep_full_1024", bitrep_full_1024, w_1024, h_1024, (0.8, 1.0, 1.5, 2.0)),
        ):
            for sigma in sigmas:
                with self.subTest(case=f"{label}_gauss_{sigma}"):
                    noisy = _add_gaussian_noise(base, sigma, seed=3400 + int(sigma * 10))
                    plane = analyze_plane(noisy, bw, bh, plane_name="Y")
                    self.assertNotEqual(plane.verdict, Verdict.TRUE_10BIT_SIGNAL)
                    self.assertEqual(plane.verdict, Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED)

        # Steep full-range bit-replicated ramp (slope 4 codes/px) + noise also never passes.
        bitrep_steep = [(x << 2) | (x >> 6) for _y in range(h) for x in range(w)]
        for sigma in (1.0, 1.5):
            with self.subTest(case=f"bitrep_steep_gauss_{sigma}"):
                noisy = _add_gaussian_noise(bitrep_steep, sigma, seed=3500 + int(sigma * 10))
                plane = analyze_plane(noisy, w, h, plane_name="Y")
                self.assertNotEqual(plane.verdict, Verdict.TRUE_10BIT_SIGNAL)


class TestEdgeCasesAndFailClosedErrors(unittest.TestCase):
    """Verify INCONCLUSIVE edge cases and fail-closed validation errors."""

    def test_constant_frames_are_inconclusive(self) -> None:
        w, h = 64, 32
        cw = w // 2
        # Include 0, 512 (lsb=00), 514 (msb2==lsb2==2), and 1023 (clipped & msb2==lsb2==3).
        for const_val in (0, 512, 514, 1023):
            with self.subTest(const_val=const_val):
                y = [const_val] * (w * h)
                cb = [const_val] * (cw * h)
                cr = [const_val] * (cw * h)
                result = analyze_yuv422p10le_frame(_pack_frame(y, cb, cr), w, h)
                self.assertEqual(result.verdict, Verdict.INCONCLUSIVE)
                for name in ("Y", "Cb", "Cr"):
                    self.assertEqual(result.planes[name].verdict, Verdict.INCONCLUSIVE)

    def test_clipped_and_high_noise_inputs_are_inconclusive(self) -> None:
        w, h = 256, 64
        n = w * h

        # 98% clipped at 1023
        clipped = [1023 if i < int(0.98 * n) else (64 + (i % 256)) for i in range(n)]
        self.assertEqual(analyze_plane(clipped, w, h).verdict, Verdict.INCONCLUSIVE)

        # Flat grey wall with sigma=1.0 noise (only ~3 8-bit bins populated)
        rng = random.Random(303)
        flat_noisy = [_clamp10(round(511.5 + rng.gauss(0.0, 1.0))) for _ in range(n)]
        self.assertEqual(analyze_plane(flat_noisy, w, h).verdict, Verdict.INCONCLUSIVE)

        # Pure uniform white noise 0..1023 (no smooth gradients)
        white_noise = [rng.randint(0, 1023) for _ in range(n)]
        self.assertEqual(analyze_plane(white_noise, w, h).verdict, Verdict.INCONCLUSIVE)

        # High Gaussian noise (sigma=25) swamping gradient smoothness
        ramp = _horizontal_ramp(w, h, start=64, step=1)
        hi_noise = _add_gaussian_noise(ramp, 25.0, seed=404)
        self.assertEqual(analyze_plane(hi_noise, w, h).verdict, Verdict.INCONCLUSIVE)

    def test_9bit_quantized_gradient_never_claims_true_10bit(self) -> None:
        w, h = 256, 64
        y_9bit = [v & ~1 for v in _horizontal_ramp(w, h, start=64, step=1)]
        plane = analyze_plane(y_9bit, w, h)
        self.assertNotEqual(plane.verdict, Verdict.TRUE_10BIT_SIGNAL)
        self.assertEqual(plane.verdict, Verdict.INCONCLUSIVE)
        self.assertAlmostEqual(plane.lsb_entropy_bits, 1.0, places=4)
        self.assertAlmostEqual(plane.full_4code_bin_fraction, 0.0, places=6)

    def test_out_of_range_values_raise_fail_closed_error(self) -> None:
        w, h = 16, 8
        cw = w // 2
        y_ok = [512] * (w * h)
        cb_ok = [512] * (cw * h)
        cr_ok = [512] * (cw * h)

        # Out-of-range (> 1023) in Y, Cb, and Cr raw uint16 buffers.
        for bad_plane_name, bad_val in (("Y", 1024), ("Cb", 1024), ("Cr", 65535)):
            with self.subTest(bad_plane=bad_plane_name, bad_val=bad_val):
                y = list(y_ok)
                cb = list(cb_ok)
                cr = list(cr_ok)
                if bad_plane_name == "Y":
                    y[5] = bad_val
                elif bad_plane_name == "Cb":
                    cb[3] = bad_val
                else:
                    cr[2] = bad_val
                raw = _pack_frame(y, cb, cr)
                with self.assertRaises(ValueError):
                    analyze_yuv422p10le_frame(raw, w, h)

        # Direct plane API rejects > 1023, negative values, and bools.
        for bad in (1024, -1, True):
            with self.subTest(direct_bad=bad):
                samples = [512] * (w * h)
                samples[0] = bad  # type: ignore[assignment]
                with self.assertRaises(ValueError):
                    analyze_plane(samples, w, h)

    def test_invalid_dimensions_and_buffer_sizes_fail_closed(self) -> None:
        with self.assertRaises(ValueError):
            frame_byte_size(63, 32)  # Odd width invalid for 4:2:2
        with self.assertRaises(ValueError):
            frame_byte_size(0, 32)
        with self.assertRaises(ValueError):
            frame_byte_size(32, -4)
        with self.assertRaises(ValueError):
            analyze_yuv422p10le_bytes(b"", 16, 8)
        with self.assertRaises(ValueError):
            analyze_yuv422p10le_frame(b"\x00" * (frame_byte_size(16, 8) - 2), 16, 8)
        with self.assertRaises(ValueError):
            analyze_yuv422p10le_bytes(b"\x00" * (frame_byte_size(16, 8) + 4), 16, 8)


class TestMultiFrameAndCLI(unittest.TestCase):
    """Verify multi-frame raw YUV streaming, JSON/human output, CLI exit codes, and MP4 path."""

    def test_multiframe_raw_yuv_file_and_cli_outputs(self) -> None:
        w, h = 128, 32
        y1, cb1, cr1 = _make_yuv422_ramps(w, h, y_start=64, cb_start=200, cr_start=300)
        y2, cb2, cr2 = _make_yuv422_ramps(w, h, y_start=128, cb_start=264, cr_start=364)
        two_frames = _pack_frame(y1, cb1, cr1) + _pack_frame(y2, cb2, cr2)

        with _temp_test_dir() as tmpdir:
            yuv_path = Path(tmpdir) / "true10.yuv"
            json_path = Path(tmpdir) / "report.json"
            yuv_path.write_bytes(two_frames)

            # Direct multi-frame API
            res = analyze_raw_yuv_file(yuv_path, w, h)
            self.assertEqual(res.frames_analyzed, 2)
            self.assertEqual(res.verdict, Verdict.TRUE_10BIT_SIGNAL)
            self.assertIn("TRUE_10BIT_SIGNAL", format_human_report(res))

            # CLI with --json and --output-json
            stdout_buf = io.StringIO()
            stderr_buf = io.StringIO()
            with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
                rc = main(
                    [
                        str(yuv_path),
                        "--width",
                        str(w),
                        "--height",
                        str(h),
                        "--max-frames",
                        "1",
                        "--json",
                        "--output-json",
                        str(json_path),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(stderr_buf.getvalue(), "")
            parsed = json.loads(stdout_buf.getvalue())
            self.assertEqual(parsed["verdict"], "TRUE_10BIT_SIGNAL")
            self.assertEqual(parsed["frames_analyzed"], 1)
            self.assertEqual(json.loads(json_path.read_text(encoding="utf-8")), parsed)

    def test_cli_exit_codes_for_failure_inconclusive_and_error(self) -> None:
        w, h = 128, 32
        cw = w // 2
        y_src, cb_src, cr_src = _make_yuv422_ramps(w, h)
        zero_pad_bytes = _pack_frame(
            [(v >> 2) << 2 for v in y_src],
            [(v >> 2) << 2 for v in cb_src],
            [(v >> 2) << 2 for v in cr_src],
        )
        const_bytes = _pack_frame([512] * (w * h), [512] * (cw * h), [512] * (cw * h))

        with _temp_test_dir() as tmpdir:
            zp_path = Path(tmpdir) / "zp.yuv"
            const_path = Path(tmpdir) / "const.yuv"
            zp_path.write_bytes(zero_pad_bytes)
            const_path.write_bytes(const_bytes)

            # Exit 1 for 8-bit zero-padded failure
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_fail = main([str(zp_path), "--width", str(w), "--height", str(h)])
            self.assertEqual(rc_fail, 1)
            self.assertIn("EIGHT_BIT_ZERO_PADDED", buf.getvalue())

            # Exit 2 for INCONCLUSIVE constant frame
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc_inc = main([str(const_path), "--width", str(w), "--height", str(h)])
            self.assertEqual(rc_inc, 2)
            self.assertIn("INCONCLUSIVE", buf.getvalue())

            # Exit 3 for missing --width/--height error
            err = io.StringIO()
            with redirect_stderr(err):
                rc_err = main([str(zp_path)])
            self.assertEqual(rc_err, 3)
            self.assertIn("ERROR:", err.getvalue())

            # Exit 3 (fail-closed, no traceback) when --output-json targets an unwritable directory
            err = io.StringIO()
            with redirect_stderr(err):
                rc_out_err = main(
                    [
                        str(zp_path),
                        "--width",
                        str(w),
                        "--height",
                        str(h),
                        "--output-json",
                        tmpdir,
                    ]
                )
            self.assertEqual(rc_out_err, 3)
            self.assertIn("ERROR:", err.getvalue())

    def test_mp4_decode_path_and_pix_fmt_fail_closed(self) -> None:
        w, h = 128, 32
        y, cb, cr = _make_yuv422_ramps(w, h, y_start=200, cb_start=256, cr_start=512)
        frame_bytes = _pack_frame(y, cb, cr)

        with _temp_test_dir() as tmpdir:
            mp4_path = Path(tmpdir) / "clip.mp4"
            mp4_path.write_bytes(b"synthetic-mp4-placeholder")

            # Case 1: native yuv422p10le stream decodes and verifies cleanly.
            probe_10bit = json.dumps(
                {
                    "streams": [
                        {
                            "width": w,
                            "height": h,
                            "pix_fmt": "yuv422p10le",
                            "bits_per_raw_sample": "10",
                            "codec_name": "h264",
                            "profile": "High 4:2:2",
                        }
                    ]
                }
            )

            def fake_run_10bit(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[object]:
                if "ffprobe" in cmd[0]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=probe_10bit, stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout=frame_bytes, stderr=b"")

            with mock.patch.object(v10.subprocess, "run", side_effect=fake_run_10bit):
                res = analyze_mp4_file(
                    mp4_path,
                    max_frames=1,
                    ffmpeg_bin="ffmpeg",
                    ffprobe_bin="ffprobe",
                )
            self.assertEqual(res.verdict, Verdict.TRUE_10BIT_SIGNAL)
            self.assertEqual(res.source_metadata["source_pix_fmt"], "yuv422p10le")
            self.assertFalse(res.source_metadata["pix_fmt_converted"])

            # Case 2: 8-bit yuv420p stream is refused fail-closed without explicit override.
            probe_8bit = json.dumps(
                {
                    "streams": [
                        {
                            "width": w,
                            "height": h,
                            "pix_fmt": "yuv420p",
                            "bits_per_raw_sample": "8",
                            "codec_name": "h264",
                            "profile": "High",
                        }
                    ]
                }
            )

            def fake_run_8bit(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[object]:
                return subprocess.CompletedProcess(cmd, 0, stdout=probe_8bit, stderr="")

            with mock.patch.object(v10.subprocess, "run", side_effect=fake_run_8bit):
                with self.assertRaises(ValueError):
                    analyze_mp4_file(
                        mp4_path,
                        max_frames=1,
                        ffmpeg_bin="ffmpeg",
                        ffprobe_bin="ffprobe",
                    )

            # Case 3: explicit allow_pix_fmt_conversion records pix_fmt_converted=True.
            def fake_run_8bit_converted(
                cmd: list[str], **kwargs: object
            ) -> subprocess.CompletedProcess[object]:
                if "ffprobe" in cmd[0]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=probe_8bit, stderr="")
                # Simulate swscale 8->10 bit-replicated output
                rep_frame = _pack_frame(
                    [((v >> 2) << 2) | ((v >> 8) & 3) for v in y],
                    [((v >> 2) << 2) | ((v >> 8) & 3) for v in cb],
                    [((v >> 2) << 2) | ((v >> 8) & 3) for v in cr],
                )
                return subprocess.CompletedProcess(cmd, 0, stdout=rep_frame, stderr=b"")

            with mock.patch.object(v10.subprocess, "run", side_effect=fake_run_8bit_converted):
                res_conv = analyze_mp4_file(
                    mp4_path,
                    max_frames=1,
                    allow_pix_fmt_conversion=True,
                    ffmpeg_bin="ffmpeg",
                    ffprobe_bin="ffprobe",
                )
            self.assertEqual(res_conv.verdict, Verdict.EIGHT_BIT_BIT_REPLICATED)
            self.assertTrue(res_conv.source_metadata["pix_fmt_converted"])

            # Case 4: missing ffmpeg/ffprobe fails closed with RuntimeError.
            with mock.patch.object(v10.shutil, "which", return_value=None):
                with self.assertRaises(RuntimeError):
                    analyze_mp4_file(mp4_path, max_frames=1)


if __name__ == "__main__":
    unittest.main()
