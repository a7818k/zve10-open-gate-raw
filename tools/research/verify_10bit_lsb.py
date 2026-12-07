"""Falsifiable 10-bit 4:2:2 LSB verification tool (yuv422p10le).

Mathematically distinguishes genuine 10-bit 4:2:2 signal from:
- 8-bit zero-padded data (``v8 << 2``),
- 8-bit MSB-to-LSB bit-replicated data (``(v8 << 2) | (v8 >> 6)``),
- 8-bit data with uncorrelated / random-trash 2-LSB values,
- 8-bit quantized data (ramps, flat bars, 4x4 Bayer-dithered, or
  bit-replicated) perturbed by additive 10-bit noise or codec quantization
  error (detected via 4-phase modulo-4 grid-invariance, within-bin monotonic
  run LSB progression, and 2-LSB period-4 comb checks),
- flat, clipped, high-noise, or partial-depth inputs lacking verifiable
  10-bit gradient evidence (classified fail-closed as ``INCONCLUSIVE``).

The core analyzer uses only the Python standard library and operates directly
on raw little-endian 10-bit planar YUV 4:2:2 (``yuv422p10le``) buffers or files.
An optional CLI path decodes container files (e.g. ``.mp4``) via ``ffprobe``
and ``ffmpeg`` subprocesses.

CLI exit codes:
- ``0``: ``TRUE_10BIT_SIGNAL``
- ``1``: 8-bit failure (``EIGHT_BIT_ZERO_PADDED``, ``EIGHT_BIT_BIT_REPLICATED``,
  or ``EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED``)
- ``2``: ``INCONCLUSIVE``
- ``3``: input validation, I/O, or decode error (fail-closed)
"""

from __future__ import annotations

import argparse
from array import array
from collections import Counter
from dataclasses import dataclass
from enum import Enum
import json
import math
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Sequence


MAX_10BIT_VALUE = 1023
MP4_EXTENSIONS = frozenset({".mp4", ".mov", ".mkv", ".mxf", ".ts", ".m2ts"})


class Verdict(str, Enum):
    """Falsifiable 10-bit signal classification verdicts."""

    TRUE_10BIT_SIGNAL = "TRUE_10BIT_SIGNAL"
    EIGHT_BIT_ZERO_PADDED = "EIGHT_BIT_ZERO_PADDED"
    EIGHT_BIT_BIT_REPLICATED = "EIGHT_BIT_BIT_REPLICATED"
    EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED = "EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED"
    INCONCLUSIVE = "INCONCLUSIVE"


EIGHT_BIT_FAILURE_VERDICTS = frozenset(
    {
        Verdict.EIGHT_BIT_ZERO_PADDED,
        Verdict.EIGHT_BIT_BIT_REPLICATED,
        Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED,
    }
)


@dataclass(frozen=True)
class Thresholds:
    """Decision thresholds for per-plane 10-bit LSB classification."""

    min_populated_8bit_bins: int = 4
    max_dominant_code_fraction: float = 0.95
    max_clipped_fraction: float = 0.90

    zero_pad_lsb0_fraction: float = 0.98
    zero_pad_max_multi_code_bin_fraction: float = 0.05
    zero_pad_max_within_bin_uniformity: float = 0.15

    bit_rep_min_fraction: float = 0.95
    bit_rep_max_multi_code_bin_fraction: float = 0.10
    bit_rep_max_within_bin_uniformity: float = 0.15

    degenerate_single_code_max_multi_fraction: float = 0.10

    min_smooth_region_pair_fraction: float = 0.10
    min_boundary_transitions: int = 32
    min_monotonic_runs: int = 16

    true_min_lsb_state_fraction: float = 0.05
    true_max_lsb_deviation: float = 0.15
    true_max_lsb_comb_imbalance: float = 0.16
    true_min_lsb_entropy_bits: float = 1.70
    true_min_multi_code_bin_fraction: float = 0.50
    true_min_within_bin_uniformity: float = 0.50
    true_max_bit_replication_fraction: float = 0.85

    true_min_boundary_lockstep_score: float = 0.25
    true_min_boundary_wrap_net_bias: float = 0.30
    true_min_boundary_lockstep_zscore: float = 5.0
    true_max_phase_lockstep_spread: float = 0.15
    true_min_run_progression: float = 0.30
    true_min_monotonic_preservation_fraction: float = 0.58

    trash_max_boundary_lockstep_score: float = 0.15
    trash_max_boundary_wrap_net_bias: float = 0.25
    trash_max_run_progression: float = 0.15
    trash_min_phase_lockstep_spread: float = 0.15


DEFAULT_THRESHOLDS = Thresholds()


@dataclass(frozen=True)
class PlaneMetrics:
    """Quantitative 10-bit LSB diagnostics for a single Y, Cb, or Cr plane."""

    plane: str
    width: int
    height: int
    frames: int
    sample_count: int
    min_value: int
    max_value: int
    distinct_10bit_codes: int
    populated_8bit_bins: int
    well_populated_8bit_bins: int
    dominant_code_fraction: float
    clipped_fraction: float

    # (a) 2-LSB histogram and period-4 comb metrics
    lsb_counts: tuple[int, int, int, int]
    lsb_fractions: tuple[float, float, float, float]
    lsb_max_deviation: float
    lsb_comb_imbalance: float
    lsb_entropy_bits: float
    lsb_uniformity: float
    lsb_chi_square: float

    # (b) 8-to-10 bit MSB-to-LSB replication check
    bit_replication_matches: int
    bit_replication_fraction: float

    # (c) Smooth-gradient / spatial LSB continuity and 4-phase invariance metrics
    total_adjacent_pairs: int
    smooth_region_pairs: int
    smooth_region_pair_fraction: float
    boundary_transition_count: int
    boundary_lockstep_score: float
    boundary_lockstep_zscore: float
    boundary_mean_oriented_step: float
    boundary_wrap_fraction: float
    boundary_antiwrap_fraction: float
    boundary_wrap_net_bias: float
    boundary_small_step_fraction: float
    phase_boundary_counts: tuple[int, int, int, int]
    phase_boundary_lockstep_scores: tuple[float, float, float, float]
    min_phase_boundary_lockstep: float
    phase_lockstep_spread: float
    min_phase_wrap_net_bias: float
    min_phase_lockstep_zscore: float
    phase_run_counts: tuple[int, int, int, int]
    phase_run_progressions: tuple[float, float, float, float]
    min_phase_run_count: int
    min_phase_run_progression: float
    same_msb_pair_count: int
    same_msb_mean_abs_lsb_diff: float
    same_msb_smooth_fraction: float
    same_msb_lsb_autocorrelation: float | None
    monotonic_8bit_triple_count: int
    monotonic_10bit_preservation_fraction: float

    # (d) Sub-step density and within-bin uniformity metrics
    multi_code_bin_fraction: float
    well_populated_multi_code_bin_fraction: float
    full_4code_bin_fraction: float
    mean_distinct_codes_per_bin: float
    mean_within_bin_uniformity: float

    # (e) Verdict and human-readable reasons
    verdict: Verdict
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "plane": self.plane,
            "width": self.width,
            "height": self.height,
            "frames": self.frames,
            "sample_count": self.sample_count,
            "min_value": self.min_value,
            "max_value": self.max_value,
            "distinct_10bit_codes": self.distinct_10bit_codes,
            "populated_8bit_bins": self.populated_8bit_bins,
            "well_populated_8bit_bins": self.well_populated_8bit_bins,
            "dominant_code_fraction": round(self.dominant_code_fraction, 6),
            "clipped_fraction": round(self.clipped_fraction, 6),
            "lsb_histogram": {
                "counts": {
                    "00": self.lsb_counts[0],
                    "01": self.lsb_counts[1],
                    "10": self.lsb_counts[2],
                    "11": self.lsb_counts[3],
                },
                "fractions": {
                    "00": round(self.lsb_fractions[0], 6),
                    "01": round(self.lsb_fractions[1], 6),
                    "10": round(self.lsb_fractions[2], 6),
                    "11": round(self.lsb_fractions[3], 6),
                },
                "max_deviation_from_uniform": round(self.lsb_max_deviation, 6),
                "comb_imbalance": round(self.lsb_comb_imbalance, 6),
                "entropy_bits": round(self.lsb_entropy_bits, 6),
                "uniformity": round(self.lsb_uniformity, 6),
                "chi_square": round(self.lsb_chi_square, 6),
            },
            "bit_replication": {
                "matches": self.bit_replication_matches,
                "fraction": round(self.bit_replication_fraction, 6),
            },
            "spatial_continuity": {
                "total_adjacent_pairs": self.total_adjacent_pairs,
                "smooth_region_pairs": self.smooth_region_pairs,
                "smooth_region_pair_fraction": round(self.smooth_region_pair_fraction, 6),
                "boundary_transition_count": self.boundary_transition_count,
                "boundary_lockstep_score": round(self.boundary_lockstep_score, 6),
                "boundary_lockstep_zscore": round(self.boundary_lockstep_zscore, 6),
                "boundary_mean_oriented_step": round(self.boundary_mean_oriented_step, 6),
                "boundary_wrap_fraction": round(self.boundary_wrap_fraction, 6),
                "boundary_antiwrap_fraction": round(self.boundary_antiwrap_fraction, 6),
                "boundary_wrap_net_bias": round(self.boundary_wrap_net_bias, 6),
                "boundary_small_step_fraction": round(self.boundary_small_step_fraction, 6),
                "four_phase_invariance": {
                    "boundary_counts": list(self.phase_boundary_counts),
                    "boundary_lockstep_scores": [
                        round(x, 6) for x in self.phase_boundary_lockstep_scores
                    ],
                    "min_boundary_lockstep": round(self.min_phase_boundary_lockstep, 6),
                    "lockstep_spread": round(self.phase_lockstep_spread, 6),
                    "min_wrap_net_bias": round(self.min_phase_wrap_net_bias, 6),
                    "min_lockstep_zscore": round(self.min_phase_lockstep_zscore, 6),
                    "monotonic_run_counts": list(self.phase_run_counts),
                    "monotonic_run_progressions": [
                        round(x, 6) for x in self.phase_run_progressions
                    ],
                    "min_monotonic_run_count": self.min_phase_run_count,
                    "min_monotonic_run_progression": round(self.min_phase_run_progression, 6),
                },
                "same_msb_pair_count": self.same_msb_pair_count,
                "same_msb_mean_abs_lsb_diff": round(self.same_msb_mean_abs_lsb_diff, 6),
                "same_msb_smooth_fraction": round(self.same_msb_smooth_fraction, 6),
                "same_msb_lsb_autocorrelation": (
                    None
                    if self.same_msb_lsb_autocorrelation is None
                    else round(self.same_msb_lsb_autocorrelation, 6)
                ),
                "monotonic_8bit_triple_count": self.monotonic_8bit_triple_count,
                "monotonic_10bit_preservation_fraction": round(
                    self.monotonic_10bit_preservation_fraction, 6
                ),
            },
            "substep_density": {
                "multi_code_bin_fraction": round(self.multi_code_bin_fraction, 6),
                "well_populated_multi_code_bin_fraction": round(
                    self.well_populated_multi_code_bin_fraction, 6
                ),
                "full_4code_bin_fraction": round(self.full_4code_bin_fraction, 6),
                "mean_distinct_codes_per_bin": round(self.mean_distinct_codes_per_bin, 6),
                "mean_within_bin_uniformity": round(self.mean_within_bin_uniformity, 6),
            },
            "verdict": self.verdict.value,
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class AnalysisResult:
    """Complete yuv422p10le multi-plane 10-bit LSB verification result."""

    width: int
    height: int
    pixel_format: str
    frames_analyzed: int
    verdict: Verdict
    verified_planes: tuple[str, ...]
    failed_planes: tuple[str, ...]
    inconclusive_planes: tuple[str, ...]
    notes: tuple[str, ...]
    planes: dict[str, PlaneMetrics]
    source_metadata: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return {
            "width": self.width,
            "height": self.height,
            "pixel_format": self.pixel_format,
            "frames_analyzed": self.frames_analyzed,
            "verdict": self.verdict.value,
            "verified_planes": list(self.verified_planes),
            "failed_planes": list(self.failed_planes),
            "inconclusive_planes": list(self.inconclusive_planes),
            "notes": list(self.notes),
            "source_metadata": dict(self.source_metadata),
            "planes": {name: metrics.to_dict() for name, metrics in self.planes.items()},
        }


def validate_yuv422_dimensions(width: int, height: int) -> None:
    """Validate yuv422p10le frame dimensions (fail-closed)."""
    if not isinstance(width, int) or isinstance(width, bool) or width <= 0:
        raise ValueError(f"Frame width must be a positive integer, got {width!r}")
    if not isinstance(height, int) or isinstance(height, bool) or height <= 0:
        raise ValueError(f"Frame height must be a positive integer, got {height!r}")
    if width % 2 != 0:
        raise ValueError(f"yuv422p10le requires an even width, got {width}")


def frame_byte_size(width: int, height: int) -> int:
    """Return exact byte size of one yuv422p10le frame."""
    validate_yuv422_dimensions(width, height)
    # Y: W*H uint16, Cb: (W/2)*H uint16, Cr: (W/2)*H uint16 -> 2*W*H uint16 -> 4*W*H bytes
    return 4 * width * height


def _unpack_u16le(buf: bytes | bytearray | memoryview, expected_samples: int, label: str) -> array:
    """Unpack little-endian uint16 samples and validate 10-bit range 0..1023."""
    expected_bytes = expected_samples * 2
    if len(buf) != expected_bytes:
        raise ValueError(
            f"{label} buffer length mismatch: expected {expected_bytes} bytes "
            f"({expected_samples} uint16 samples), got {len(buf)} bytes"
        )
    arr = array("H")
    arr.frombytes(buf)
    if sys.byteorder != "little":
        arr.byteswap()
    if arr:
        max_val = max(arr)
        if max_val > MAX_10BIT_VALUE:
            raise ValueError(
                f"{label} contains out-of-range 10-bit sample value {max_val} "
                f"(valid range is 0..{MAX_10BIT_VALUE})"
            )
    return arr


def _validate_sample_sequence(
    samples: Sequence[int], width: int, height: int, label: str
) -> Sequence[int]:
    """Validate plane dimensions, length, and strict 0..1023 sample bounds."""
    if not isinstance(width, int) or isinstance(width, bool) or width <= 0:
        raise ValueError(f"{label} width must be a positive integer, got {width!r}")
    if not isinstance(height, int) or isinstance(height, bool) or height <= 0:
        raise ValueError(f"{label} height must be a positive integer, got {height!r}")
    expected = width * height
    if len(samples) != expected:
        raise ValueError(
            f"{label} length mismatch: expected {expected} samples ({width}x{height}), "
            f"got {len(samples)}"
        )
    if isinstance(samples, array) and samples.typecode == "H":
        if samples:
            max_val = max(samples)
            if max_val > MAX_10BIT_VALUE:
                raise ValueError(
                    f"{label} contains out-of-range 10-bit sample value {max_val} "
                    f"(valid range is 0..{MAX_10BIT_VALUE})"
                )
        return samples

    for idx, val in enumerate(samples):
        if isinstance(val, bool) or not isinstance(val, int):
            raise ValueError(
                f"{label} sample at index {idx} must be an integer, got {type(val).__name__}"
            )
        if val < 0 or val > MAX_10BIT_VALUE:
            raise ValueError(
                f"{label} sample at index {idx} has out-of-range value {val} "
                f"(valid range is 0..{MAX_10BIT_VALUE})"
            )
    return samples


class _PhaseAccumulator:
    """Streaming continuity accumulator for one modulo-4 quantization grid phase."""

    __slots__ = (
        "boundary_count",
        "boundary_w_sum",
        "boundary_w_sq_sum",
        "boundary_wrap_count",
        "boundary_antiwrap_count",
        "boundary_small_step_count",
        "run_count",
        "run_progression_sum",
    )

    def __init__(self) -> None:
        self.boundary_count = 0
        self.boundary_w_sum = 0
        self.boundary_w_sq_sum = 0
        self.boundary_wrap_count = 0
        self.boundary_antiwrap_count = 0
        self.boundary_small_step_count = 0
        self.run_count = 0
        self.run_progression_sum = 0.0

    def scan_line(self, seq_m: list[int], seq_l: list[int]) -> None:
        """Scan one 1D row or column of phase-shifted (m, l) values."""
        length = len(seq_m)
        if length < 3:
            return

        b_cnt = 0
        b_w_sum = 0
        b_w_sq = 0
        b_wrap = 0
        b_anti = 0
        b_small = 0
        r_cnt = 0
        r_prog = 0.0

        # 1. Monotonic within-bin runs of length >= 2 flanked by m-d and m+d (d in {-1, +1}).
        #    Conditioned strictly on shifted top 8 bits; eliminates oscillating m-1 <-> m jitter.
        i = 0
        while i < length:
            m = seq_m[i]
            j = i + 1
            while j < length and seq_m[j] == m:
                j += 1
            run_len = j - i
            if run_len >= 2 and i > 0 and j < length:
                d_left = m - seq_m[i - 1]
                d_right = seq_m[j] - m
                if (d_left == 1 and d_right == 1) or (d_left == -1 and d_right == -1):
                    half = run_len // 2
                    left_avg = sum(seq_l[i : i + half]) / half
                    right_avg = sum(seq_l[j - half : j]) / half
                    r_cnt += 1
                    r_prog += d_left * (right_avg - left_avg)
            i = j

        # 2. Low-slope non-oscillating boundary transitions across 4-pixel windows:
        #    dm = m[k+1] - m[k] in {-1, +1}, 0 <= dl <= 1, 0 <= dr <= 1, and (dl == 0 or dr == 0)
        #    so steep slopes (>= 4 codes/px) and oscillating noise reversals are excluded.
        if length >= 4:
            for k in range(1, length - 2):
                mk = seq_m[k]
                mk1 = seq_m[k + 1]
                dm = mk1 - mk
                if dm != 1 and dm != -1:
                    continue
                dl = dm * (mk - seq_m[k - 1])
                if dl < 0 or dl > 1:
                    continue
                dr = dm * (seq_m[k + 2] - mk1)
                if dr < 0 or dr > 1:
                    continue
                if dl != 0 and dr != 0:
                    continue
                w_val = dm * (seq_l[k + 1] - seq_l[k])
                b_cnt += 1
                b_w_sum += w_val
                b_w_sq += w_val * w_val
                if w_val < 0:
                    b_wrap += 1
                    if w_val <= -2:
                        b_small += 1
                elif w_val > 0:
                    b_anti += 1

        self.boundary_count += b_cnt
        self.boundary_w_sum += b_w_sum
        self.boundary_w_sq_sum += b_w_sq
        self.boundary_wrap_count += b_wrap
        self.boundary_antiwrap_count += b_anti
        self.boundary_small_step_count += b_small
        self.run_count += r_cnt
        self.run_progression_sum += r_prog

    def summary(self) -> tuple[int, float, float, float, float, float, float, float, int, float]:
        """Return finalized phase statistics."""
        nb = self.boundary_count
        if nb > 0:
            mean_w = self.boundary_w_sum / nb
            lockstep_score = -mean_w / 3.0
            emp_var = max(0.0, (self.boundary_w_sq_sum / nb) - (mean_w * mean_w))
            # Null variance of (l_b - l_a) for uniform i.i.d. {0,1,2,3} is 2.5.
            conservative_var = max(2.5, emp_var)
            lockstep_zscore = (-self.boundary_w_sum) / math.sqrt(conservative_var * nb)
            mean_oriented_step = 4.0 + mean_w
            wrap_frac = self.boundary_wrap_count / nb
            antiwrap_frac = self.boundary_antiwrap_count / nb
            wrap_net_bias = wrap_frac - antiwrap_frac
            small_step_frac = self.boundary_small_step_count / nb
        else:
            lockstep_score = 0.0
            lockstep_zscore = 0.0
            mean_oriented_step = 0.0
            wrap_frac = 0.0
            antiwrap_frac = 0.0
            wrap_net_bias = 0.0
            small_step_frac = 0.0

        run_prog = (self.run_progression_sum / self.run_count) if self.run_count > 0 else 0.0
        return (
            nb,
            lockstep_score,
            lockstep_zscore,
            mean_oriented_step,
            wrap_frac,
            antiwrap_frac,
            wrap_net_bias,
            small_step_frac,
            self.run_count,
            run_prog,
        )


class _PlaneAccumulator:
    """Streaming single- or multi-frame statistical accumulator for one 10-bit plane."""

    def __init__(self, plane: str, width: int, height: int) -> None:
        self.plane = plane
        self.width = width
        self.height = height
        self.frames = 0
        self.sample_count = 0
        self.hist10 = [0] * (MAX_10BIT_VALUE + 1)

        self.total_adjacent_pairs = 0
        self.smooth_region_pairs = 0

        # Four modulo-4 grid phases (phi = 0, 1, 2, 3) plus a 5th bit-replication-aligned
        # phase (v + 6 - ((v >> 8) & 3)) test grid-shift invariance: genuine 10-bit gradients
        # are invariant across all 5 phases, whereas 8-bit quantized or bit-replicated signals
        # plus additive noise collapse when shifted to bin centers.
        self.phases = (
            _PhaseAccumulator(),
            _PhaseAccumulator(),
            _PhaseAccumulator(),
            _PhaseAccumulator(),
        )
        self.derep_phase = _PhaseAccumulator()

        self.same_msb_count = 0
        self.same_msb_abs_diff_sum = 0
        self.same_msb_le1_count = 0
        self.same_msb_sum_a = 0
        self.same_msb_sum_b = 0
        self.same_msb_sum_aa = 0
        self.same_msb_sum_bb = 0
        self.same_msb_sum_ab = 0

        self.monotonic_triple_count = 0
        self.monotonic_preserved_count = 0

    def add_frame(self, samples: Sequence[int]) -> None:
        """Accumulate histogram and spatial continuity metrics from one plane frame."""
        w = self.width
        h = self.height
        self.frames += 1
        self.sample_count += len(samples)

        # C-speed frequency counting in CPython via Counter.
        hist10 = self.hist10
        for code, count in Counter(samples).items():
            hist10[code] += count

        # Phase-0 top 8 bits (m = v >> 2) and bottom 2 bits (l = v & 3).
        ms0 = [v >> 2 for v in samples]
        ls0 = [v & 3 for v in samples]

        # 4-phase + bit-replication-aligned phase boundary lockstep & within-bin run progression.
        for phi in range(4):
            phase_acc = self.phases[phi]
            if phi == 0:
                ms_p = ms0
                ls_p = ls0
            else:
                ms_p = [(v + phi) >> 2 for v in samples]
                ls_p = [(v + phi) & 3 for v in samples]
            if w >= 3:
                for y in range(h):
                    row = y * w
                    phase_acc.scan_line(ms_p[row : row + w], ls_p[row : row + w])
            if h >= 3:
                for x in range(w):
                    phase_acc.scan_line(ms_p[x::w], ls_p[x::w])

        ms_dr = [(v + 6 - ((v >> 8) & 3)) >> 2 for v in samples]
        ls_dr = [(v + 6 - ((v >> 8) & 3)) & 3 for v in samples]
        if w >= 3:
            for y in range(h):
                row = y * w
                self.derep_phase.scan_line(ms_dr[row : row + w], ls_dr[row : row + w])
        if h >= 3:
            for x in range(w):
                self.derep_phase.scan_line(ms_dr[x::w], ls_dr[x::w])

        # Phase-0 smooth-region fraction, same-MSB LSB continuity, and 3-pixel monotonic triples.
        total_adj = 0
        smooth_adj = 0

        s_cnt = 0
        s_abs = 0
        s_le1 = 0
        s_a = 0
        s_b = 0
        s_aa = 0
        s_bb = 0
        s_ab = 0

        mono_tot = 0
        mono_ok = 0

        if w >= 2:
            w_minus_1 = w - 1
            w_minus_2 = w - 2
            for y in range(h):
                row = y * w
                for x in range(w_minus_1):
                    total_adj += 1
                    i = row + x
                    j = i + 1
                    mi = ms0[i]
                    mj = ms0[j]
                    dm = mj - mi
                    if dm < -1 or dm > 1:
                        continue
                    if x > 0:
                        d_prev = mi - ms0[i - 1]
                        if d_prev < -1 or d_prev > 1:
                            continue
                    if x < w_minus_2:
                        d_next = ms0[j + 1] - mj
                        if d_next < -1 or d_next > 1:
                            continue
                    smooth_adj += 1
                    if dm == 0:
                        li = ls0[i]
                        lj = ls0[j]
                        diff = lj - li
                        if diff < 0:
                            diff = -diff
                        s_cnt += 1
                        s_abs += diff
                        if diff <= 1:
                            s_le1 += 1
                        s_a += li
                        s_b += lj
                        s_aa += li * li
                        s_bb += lj * lj
                        s_ab += li * lj

                if w >= 3:
                    for x in range(w_minus_2):
                        i = row + x
                        ma = ms0[i]
                        mb = ms0[i + 1]
                        mc = ms0[i + 2]
                        d1 = mb - ma
                        d2 = mc - mb
                        if -1 <= d1 <= 1 and -1 <= d2 <= 1:
                            if d1 >= 0 and d2 >= 0 and (d1 + d2) >= 1:
                                mono_tot += 1
                                va = samples[i]
                                vb = samples[i + 1]
                                vc = samples[i + 2]
                                if 0 <= vb - va <= 4 and 0 <= vc - vb <= 4:
                                    mono_ok += 1
                            elif d1 <= 0 and d2 <= 0 and (d1 + d2) <= -1:
                                mono_tot += 1
                                va = samples[i]
                                vb = samples[i + 1]
                                vc = samples[i + 2]
                                if 0 <= va - vb <= 4 and 0 <= vb - vc <= 4:
                                    mono_ok += 1

        if h >= 2:
            h_minus_1 = h - 1
            h_minus_2 = h - 2
            for y in range(h_minus_1):
                row0 = y * w
                row1 = row0 + w
                has_prev = y > 0
                has_next = y < h_minus_2
                row_prev = row0 - w
                row_next = row1 + w
                for x in range(w):
                    total_adj += 1
                    i = row0 + x
                    j = row1 + x
                    mi = ms0[i]
                    mj = ms0[j]
                    dm = mj - mi
                    if dm < -1 or dm > 1:
                        continue
                    if has_prev:
                        d_prev = mi - ms0[row_prev + x]
                        if d_prev < -1 or d_prev > 1:
                            continue
                    if has_next:
                        d_next = ms0[row_next + x] - mj
                        if d_next < -1 or d_next > 1:
                            continue
                    smooth_adj += 1
                    if dm == 0:
                        li = ls0[i]
                        lj = ls0[j]
                        diff = lj - li
                        if diff < 0:
                            diff = -diff
                        s_cnt += 1
                        s_abs += diff
                        if diff <= 1:
                            s_le1 += 1
                        s_a += li
                        s_b += lj
                        s_aa += li * li
                        s_bb += lj * lj
                        s_ab += li * lj

            if h >= 3:
                for y in range(h_minus_2):
                    row0 = y * w
                    row1 = row0 + w
                    row2 = row1 + w
                    for x in range(w):
                        ia = row0 + x
                        ib = row1 + x
                        ic = row2 + x
                        ma = ms0[ia]
                        mb = ms0[ib]
                        mc = ms0[ic]
                        d1 = mb - ma
                        d2 = mc - mb
                        if -1 <= d1 <= 1 and -1 <= d2 <= 1:
                            if d1 >= 0 and d2 >= 0 and (d1 + d2) >= 1:
                                mono_tot += 1
                                va = samples[ia]
                                vb = samples[ib]
                                vc = samples[ic]
                                if 0 <= vb - va <= 4 and 0 <= vc - vb <= 4:
                                    mono_ok += 1
                            elif d1 <= 0 and d2 <= 0 and (d1 + d2) <= -1:
                                mono_tot += 1
                                va = samples[ia]
                                vb = samples[ib]
                                vc = samples[ic]
                                if 0 <= va - vb <= 4 and 0 <= vb - vc <= 4:
                                    mono_ok += 1

        self.total_adjacent_pairs += total_adj
        self.smooth_region_pairs += smooth_adj

        self.same_msb_count += s_cnt
        self.same_msb_abs_diff_sum += s_abs
        self.same_msb_le1_count += s_le1
        self.same_msb_sum_a += s_a
        self.same_msb_sum_b += s_b
        self.same_msb_sum_aa += s_aa
        self.same_msb_sum_bb += s_bb
        self.same_msb_sum_ab += s_ab

        self.monotonic_triple_count += mono_tot
        self.monotonic_preserved_count += mono_ok

    def finalize(self, thresholds: Thresholds = DEFAULT_THRESHOLDS) -> PlaneMetrics:
        """Compute final plane metrics and falsifiable classification."""
        n = self.sample_count
        if n <= 0:
            raise ValueError(f"Plane {self.plane} has no samples to analyze")

        hist10 = self.hist10
        nonzero_codes = [code for code, count in enumerate(hist10) if count > 0]
        min_val = nonzero_codes[0]
        max_val = nonzero_codes[-1]
        distinct_10bit_codes = len(nonzero_codes)
        dominant_code_fraction = max(hist10) / n
        clipped_fraction = (hist10[0] + hist10[MAX_10BIT_VALUE]) / n

        # (a) 2-LSB histogram and period-4 comb imbalance
        lsb_c = [0, 0, 0, 0]
        rep_matches = 0
        for code in nonzero_codes:
            c = hist10[code]
            lsb = code & 3
            lsb_c[lsb] += c
            if lsb == ((code >> 8) & 3):
                rep_matches += c

        lsb_counts = (lsb_c[0], lsb_c[1], lsb_c[2], lsb_c[3])
        lsb_fractions = (lsb_c[0] / n, lsb_c[1] / n, lsb_c[2] / n, lsb_c[3] / n)
        lsb_max_deviation = max(abs(f - 0.25) for f in lsb_fractions)
        lsb_comb_imbalance = max(
            abs(lsb_fractions[0] - lsb_fractions[2]),
            abs(lsb_fractions[1] - lsb_fractions[3]),
        )
        lsb_entropy_bits = -sum(f * math.log2(f) for f in lsb_fractions if f > 0.0)
        if lsb_entropy_bits < 0.0:
            lsb_entropy_bits = 0.0
        lsb_uniformity = lsb_entropy_bits / 2.0
        expected_lsb = n / 4.0
        lsb_chi_square = sum(((c - expected_lsb) ** 2) / expected_lsb for c in lsb_counts)

        # (b) Bit-replication check
        bit_replication_fraction = rep_matches / n

        # (d) Sub-step density and within-bin uniformity across 256 8-bit bins
        populated_bins = 0
        well_pop_bins = 0
        multi_bins = 0
        well_pop_multi_bins = 0
        well_pop_full4_bins = 0
        pop_full4_bins = 0
        distinct_sum = 0
        within_uniformity_sum = 0.0

        for m in range(256):
            base = m << 2
            c0 = hist10[base]
            c1 = hist10[base + 1]
            c2 = hist10[base + 2]
            c3 = hist10[base + 3]
            bin_total = c0 + c1 + c2 + c3
            if bin_total == 0:
                continue
            populated_bins += 1
            distinct = (1 if c0 else 0) + (1 if c1 else 0) + (1 if c2 else 0) + (1 if c3 else 0)
            distinct_sum += distinct
            if distinct > 1:
                multi_bins += 1
            if distinct == 4:
                pop_full4_bins += 1
            if bin_total >= 4:
                well_pop_bins += 1
                if distinct > 1:
                    well_pop_multi_bins += 1
                if distinct == 4:
                    well_pop_full4_bins += 1
                ent = 0.0
                for sub_c in (c0, c1, c2, c3):
                    if sub_c > 0:
                        p = sub_c / bin_total
                        ent -= p * math.log2(p)
                within_uniformity_sum += max(0.0, ent) / 2.0

        multi_code_bin_fraction = (multi_bins / populated_bins) if populated_bins else 0.0
        well_pop_multi_fraction = (
            (well_pop_multi_bins / well_pop_bins) if well_pop_bins else multi_code_bin_fraction
        )
        full_4code_bin_fraction = (
            (well_pop_full4_bins / well_pop_bins)
            if well_pop_bins >= thresholds.min_populated_8bit_bins
            else ((pop_full4_bins / populated_bins) if populated_bins else 0.0)
        )
        mean_distinct_codes_per_bin = (distinct_sum / populated_bins) if populated_bins else 0.0
        mean_within_bin_uniformity = (
            within_uniformity_sum / well_pop_bins if well_pop_bins > 0 else 0.0
        )

        # (c) Spatial LSB continuity and 4-phase grid-invariance summaries
        smooth_frac = (
            self.smooth_region_pairs / self.total_adjacent_pairs
            if self.total_adjacent_pairs > 0
            else 0.0
        )

        phase_summaries = [acc.summary() for acc in self.phases]
        derep_summary = self.derep_phase.summary()
        all_phase_summaries = [*phase_summaries, derep_summary]
        (
            nb,
            lockstep_score,
            lockstep_zscore,
            mean_oriented_step,
            wrap_frac,
            antiwrap_frac,
            wrap_net_bias,
            small_step_frac,
            _run_cnt0,
            _run_prog0,
        ) = phase_summaries[0]

        phase_boundary_counts = (
            phase_summaries[0][0],
            phase_summaries[1][0],
            phase_summaries[2][0],
            phase_summaries[3][0],
        )
        phase_locksteps = (
            phase_summaries[0][1],
            phase_summaries[1][1],
            phase_summaries[2][1],
            phase_summaries[3][1],
        )
        min_phase_boundary_count = min(s[0] for s in all_phase_summaries)
        all_locks = [s[1] for s in all_phase_summaries]
        min_phase_lockstep = min(all_locks)
        phase_lockstep_spread = max(all_locks) - min_phase_lockstep
        min_phase_wrap_bias = min(s[6] for s in all_phase_summaries)
        min_phase_zscore = min(s[2] for s in all_phase_summaries)

        phase_run_counts = (
            phase_summaries[0][8],
            phase_summaries[1][8],
            phase_summaries[2][8],
            phase_summaries[3][8],
        )
        phase_run_progressions = (
            phase_summaries[0][9],
            phase_summaries[1][9],
            phase_summaries[2][9],
            phase_summaries[3][9],
        )
        min_phase_run_count = min(s[8] for s in all_phase_summaries)
        min_phase_run_progression = min(s[9] for s in all_phase_summaries)

        ns = self.same_msb_count
        if ns > 0:
            same_mean_abs = self.same_msb_abs_diff_sum / ns
            same_smooth_frac = self.same_msb_le1_count / ns
            cov = self.same_msb_sum_ab - (self.same_msb_sum_a * self.same_msb_sum_b) / ns
            var_a = self.same_msb_sum_aa - (self.same_msb_sum_a * self.same_msb_sum_a) / ns
            var_b = self.same_msb_sum_bb - (self.same_msb_sum_b * self.same_msb_sum_b) / ns
            if var_a > 1e-12 and var_b > 1e-12:
                autocorr = max(-1.0, min(1.0, cov / math.sqrt(var_a * var_b)))
            else:
                autocorr = None
        else:
            same_mean_abs = 0.0
            same_smooth_frac = 0.0
            autocorr = None

        mono_pres_frac = (
            self.monotonic_preserved_count / self.monotonic_triple_count
            if self.monotonic_triple_count > 0
            else 0.0
        )

        # (e) Falsifiable classification
        verdict, reasons = _classify_plane(
            populated_bins=populated_bins,
            well_pop_bins=well_pop_bins,
            dominant_code_fraction=dominant_code_fraction,
            clipped_fraction=clipped_fraction,
            lsb_fractions=lsb_fractions,
            lsb_max_deviation=lsb_max_deviation,
            lsb_comb_imbalance=lsb_comb_imbalance,
            lsb_entropy_bits=lsb_entropy_bits,
            bit_replication_fraction=bit_replication_fraction,
            multi_code_bin_fraction=multi_code_bin_fraction,
            well_pop_multi_fraction=well_pop_multi_fraction,
            mean_within_bin_uniformity=mean_within_bin_uniformity,
            smooth_region_pair_fraction=smooth_frac,
            phase0_boundary_count=nb,
            min_phase_boundary_count=min_phase_boundary_count,
            min_phase_lockstep=min_phase_lockstep,
            phase_lockstep_spread=phase_lockstep_spread,
            min_phase_wrap_bias=min_phase_wrap_bias,
            min_phase_zscore=min_phase_zscore,
            min_phase_run_count=min_phase_run_count,
            min_phase_run_progression=min_phase_run_progression,
            monotonic_triple_count=self.monotonic_triple_count,
            monotonic_preservation_fraction=mono_pres_frac,
            thresholds=thresholds,
        )

        return PlaneMetrics(
            plane=self.plane,
            width=self.width,
            height=self.height,
            frames=self.frames,
            sample_count=n,
            min_value=min_val,
            max_value=max_val,
            distinct_10bit_codes=distinct_10bit_codes,
            populated_8bit_bins=populated_bins,
            well_populated_8bit_bins=well_pop_bins,
            dominant_code_fraction=dominant_code_fraction,
            clipped_fraction=clipped_fraction,
            lsb_counts=lsb_counts,
            lsb_fractions=lsb_fractions,
            lsb_max_deviation=lsb_max_deviation,
            lsb_comb_imbalance=lsb_comb_imbalance,
            lsb_entropy_bits=lsb_entropy_bits,
            lsb_uniformity=lsb_uniformity,
            lsb_chi_square=lsb_chi_square,
            bit_replication_matches=rep_matches,
            bit_replication_fraction=bit_replication_fraction,
            total_adjacent_pairs=self.total_adjacent_pairs,
            smooth_region_pairs=self.smooth_region_pairs,
            smooth_region_pair_fraction=smooth_frac,
            boundary_transition_count=nb,
            boundary_lockstep_score=lockstep_score,
            boundary_lockstep_zscore=lockstep_zscore,
            boundary_mean_oriented_step=mean_oriented_step,
            boundary_wrap_fraction=wrap_frac,
            boundary_antiwrap_fraction=antiwrap_frac,
            boundary_wrap_net_bias=wrap_net_bias,
            boundary_small_step_fraction=small_step_frac,
            phase_boundary_counts=phase_boundary_counts,
            phase_boundary_lockstep_scores=phase_locksteps,
            min_phase_boundary_lockstep=min_phase_lockstep,
            phase_lockstep_spread=phase_lockstep_spread,
            min_phase_wrap_net_bias=min_phase_wrap_bias,
            min_phase_lockstep_zscore=min_phase_zscore,
            phase_run_counts=phase_run_counts,
            phase_run_progressions=phase_run_progressions,
            min_phase_run_count=min_phase_run_count,
            min_phase_run_progression=min_phase_run_progression,
            same_msb_pair_count=ns,
            same_msb_mean_abs_lsb_diff=same_mean_abs,
            same_msb_smooth_fraction=same_smooth_frac,
            same_msb_lsb_autocorrelation=autocorr,
            monotonic_8bit_triple_count=self.monotonic_triple_count,
            monotonic_10bit_preservation_fraction=mono_pres_frac,
            multi_code_bin_fraction=multi_code_bin_fraction,
            well_populated_multi_code_bin_fraction=well_pop_multi_fraction,
            full_4code_bin_fraction=full_4code_bin_fraction,
            mean_distinct_codes_per_bin=mean_distinct_codes_per_bin,
            mean_within_bin_uniformity=mean_within_bin_uniformity,
            verdict=verdict,
            reasons=tuple(reasons),
        )


def _classify_plane(
    *,
    populated_bins: int,
    well_pop_bins: int,
    dominant_code_fraction: float,
    clipped_fraction: float,
    lsb_fractions: tuple[float, float, float, float],
    lsb_max_deviation: float,
    lsb_comb_imbalance: float,
    lsb_entropy_bits: float,
    bit_replication_fraction: float,
    multi_code_bin_fraction: float,
    well_pop_multi_fraction: float,
    mean_within_bin_uniformity: float,
    smooth_region_pair_fraction: float,
    phase0_boundary_count: int,
    min_phase_boundary_count: int,
    min_phase_lockstep: float,
    phase_lockstep_spread: float,
    min_phase_wrap_bias: float,
    min_phase_zscore: float,
    min_phase_run_count: int,
    min_phase_run_progression: float,
    monotonic_triple_count: int,
    monotonic_preservation_fraction: float,
    thresholds: Thresholds,
) -> tuple[Verdict, list[str]]:
    """Apply fail-closed decision tree to plane metrics."""
    # Step 1: Reject flat, constant, clipped, or overly narrow-range planes.
    if populated_bins < thresholds.min_populated_8bit_bins:
        return (
            Verdict.INCONCLUSIVE,
            [
                f"insufficient dynamic range: only {populated_bins} populated 8-bit bins "
                f"(minimum {thresholds.min_populated_8bit_bins})"
            ],
        )
    if dominant_code_fraction >= thresholds.max_dominant_code_fraction:
        return (
            Verdict.INCONCLUSIVE,
            [
                f"plane is nearly flat: single 10-bit code covers "
                f"{dominant_code_fraction:.2%} of samples"
            ],
        )
    if clipped_fraction >= thresholds.max_clipped_fraction:
        return (
            Verdict.INCONCLUSIVE,
            [
                f"plane is heavily clipped: {clipped_fraction:.2%} of samples are at 0 or 1023"
            ],
        )

    # Step 2: Detect 8-bit zero-padding (v8 << 2), allowing rare stray LSB pixels.
    if lsb_fractions[0] >= thresholds.zero_pad_lsb0_fraction and (
        multi_code_bin_fraction <= thresholds.zero_pad_max_multi_code_bin_fraction
        or mean_within_bin_uniformity <= thresholds.zero_pad_max_within_bin_uniformity
    ):
        return (
            Verdict.EIGHT_BIT_ZERO_PADDED,
            [
                f"2-LSB == 00 accounts for {lsb_fractions[0]:.2%} of samples "
                f"(multi_code_bins={multi_code_bin_fraction:.2%}, "
                f"within_bin_uniformity={mean_within_bin_uniformity:.3f})"
            ],
        )

    # Step 3: Detect 8-bit MSB-to-LSB bit replication ((v8 << 2) | (v8 >> 6)).
    if bit_replication_fraction >= thresholds.bit_rep_min_fraction and (
        multi_code_bin_fraction <= thresholds.bit_rep_max_multi_code_bin_fraction
        or mean_within_bin_uniformity <= thresholds.bit_rep_max_within_bin_uniformity
    ):
        return (
            Verdict.EIGHT_BIT_BIT_REPLICATED,
            [
                f"(v & 3) == ((v >> 8) & 3) holds for {bit_replication_fraction:.2%} of samples "
                f"(multi_code_bins={multi_code_bin_fraction:.2%}, "
                f"within_bin_uniformity={mean_within_bin_uniformity:.3f})"
            ],
        )

    # Step 4: Detect non-zero constant 2-LSB padding or any deterministic 1-to-1
    # 8-bit-to-10-bit LUT where populated 8-bit bins hold only a single code.
    if (
        well_pop_bins >= thresholds.min_populated_8bit_bins
        and well_pop_multi_fraction <= thresholds.degenerate_single_code_max_multi_fraction
    ):
        return (
            Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED,
            [
                f"only {well_pop_multi_fraction:.2%} of well-populated 8-bit bins contain >1 "
                f"10-bit code (constant non-zero 2-LSB or deterministic 8-to-10 mapping)"
            ],
        )

    # Step 5: Require sufficient locally smooth 8-bit gradient support.
    if (
        smooth_region_pair_fraction < thresholds.min_smooth_region_pair_fraction
        or phase0_boundary_count < thresholds.min_boundary_transitions
    ):
        return (
            Verdict.INCONCLUSIVE,
            [
                f"insufficient smooth-gradient support: smooth_region_pair_fraction="
                f"{smooth_region_pair_fraction:.3f}, boundary_transitions="
                f"{phase0_boundary_count} "
                f"(need >= {thresholds.min_smooth_region_pair_fraction:.2f} and "
                f">= {thresholds.min_boundary_transitions})"
            ],
        )

    # Step 6: Fail-closed conjunction for TRUE_10BIT_SIGNAL.
    substep_ok = (
        min(lsb_fractions) >= thresholds.true_min_lsb_state_fraction
        and lsb_max_deviation <= thresholds.true_max_lsb_deviation
        and lsb_comb_imbalance <= thresholds.true_max_lsb_comb_imbalance
        and lsb_entropy_bits >= thresholds.true_min_lsb_entropy_bits
        and multi_code_bin_fraction >= thresholds.true_min_multi_code_bin_fraction
        and mean_within_bin_uniformity >= thresholds.true_min_within_bin_uniformity
        and bit_replication_fraction < thresholds.true_max_bit_replication_fraction
    )
    lockstep_ok = (
        min_phase_boundary_count >= thresholds.min_boundary_transitions
        and min_phase_lockstep >= thresholds.true_min_boundary_lockstep_score
        and phase_lockstep_spread <= thresholds.true_max_phase_lockstep_spread
        and min_phase_wrap_bias >= thresholds.true_min_boundary_wrap_net_bias
        and min_phase_zscore >= thresholds.true_min_boundary_lockstep_zscore
    )
    run_prog_ok = (
        min_phase_run_count >= thresholds.min_monotonic_runs
        and min_phase_run_progression >= thresholds.true_min_run_progression
    )
    monotonic_ok = (
        monotonic_triple_count < thresholds.min_boundary_transitions
        or monotonic_preservation_fraction >= thresholds.true_min_monotonic_preservation_fraction
    )

    if substep_ok and lockstep_ok and run_prog_ok and monotonic_ok:
        return (
            Verdict.TRUE_10BIT_SIGNAL,
            [
                f"all four 2-LSB states uniform (entropy={lsb_entropy_bits:.3f} bits, "
                f"comb_imbalance={lsb_comb_imbalance:.3f}, "
                f"within-bin uniformity={mean_within_bin_uniformity:.3f})",
                f"phase-invariant cross-MSB boundary lockstep "
                f"(min_lockstep={min_phase_lockstep:.3f}, spread={phase_lockstep_spread:.3f}, "
                f"min_wrap_bias={min_phase_wrap_bias:.3f}, min_z={min_phase_zscore:.1f})",
                f"positive within-bin monotonic run LSB progression "
                f"(min_run_prog={min_phase_run_progression:.3f} over >= {min_phase_run_count} runs)",
            ],
        )

    # Step 7: Uncorrelated trash 2-LSB or 8-bit quantized signal + additive noise.
    # Caught by collapse of boundary lockstep, collapse of non-oscillating phase transitions,
    # collapse of within-bin run progression, or strong period-4 grid phase dependence.
    phase_collapsed = min_phase_boundary_count < thresholds.min_boundary_transitions
    uncorrelated_lockstep = (
        min_phase_lockstep < thresholds.trash_max_boundary_lockstep_score
        and min_phase_wrap_bias < thresholds.trash_max_boundary_wrap_net_bias
    )
    flat_within_bin_runs = (
        min_phase_run_count >= thresholds.min_monotonic_runs
        and min_phase_run_progression < thresholds.trash_max_run_progression
    )
    grid_phase_locked = phase_lockstep_spread > thresholds.trash_min_phase_lockstep_spread

    if phase_collapsed or uncorrelated_lockstep or flat_within_bin_runs or grid_phase_locked:
        fail_reasons: list[str] = []
        if phase_collapsed:
            fail_reasons.append(
                f"shifted grid phase collapsed to {min_phase_boundary_count} non-oscillating "
                f"boundary transitions (phase-0 had {phase0_boundary_count})"
            )
        if uncorrelated_lockstep:
            fail_reasons.append(
                f"weakest-phase boundary lockstep collapsed "
                f"(min_lockstep={min_phase_lockstep:.3f}, "
                f"min_wrap_bias={min_phase_wrap_bias:.3f})"
            )
        if flat_within_bin_runs:
            fail_reasons.append(
                f"no directional 2-LSB progression inside monotonic 8-bit bins "
                f"(min_run_prog={min_phase_run_progression:.3f} across "
                f"{min_phase_run_count} runs)"
            )
        if grid_phase_locked:
            fail_reasons.append(
                f"period-4 8-bit quantization grid dependence detected "
                f"(phase_lockstep_spread={phase_lockstep_spread:.3f}, "
                f"comb_imbalance={lsb_comb_imbalance:.3f})"
            )
        return (Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED, fail_reasons)

    # Step 8: Borderline or partial bit-depth (e.g. 9-bit ramp missing odd LSBs).
    missing_reasons: list[str] = []
    if not substep_ok:
        missing_reasons.append(
            f"sub-step criteria not met (min_lsb_frac={min(lsb_fractions):.3f}, "
            f"comb_imbalance={lsb_comb_imbalance:.3f}, entropy={lsb_entropy_bits:.3f}, "
            f"within_bin_uniformity={mean_within_bin_uniformity:.3f})"
        )
    if not lockstep_ok:
        missing_reasons.append(
            f"borderline 4-phase boundary lockstep (min_lockstep={min_phase_lockstep:.3f}, "
            f"spread={phase_lockstep_spread:.3f}, min_wrap_bias={min_phase_wrap_bias:.3f}, "
            f"min_z={min_phase_zscore:.1f})"
        )
    if not run_prog_ok:
        missing_reasons.append(
            f"borderline within-bin run progression "
            f"(min_run_prog={min_phase_run_progression:.3f}, "
            f"min_runs={min_phase_run_count})"
        )
    if not monotonic_ok:
        missing_reasons.append(
            f"monotonic 10-bit triple preservation below threshold "
            f"({monotonic_preservation_fraction:.3f})"
        )
    return (Verdict.INCONCLUSIVE, missing_reasons)


def combine_plane_verdicts(
    planes: dict[str, PlaneMetrics],
) -> tuple[Verdict, tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Combine Y, Cb, Cr verdicts into a fail-closed overall frame verdict."""
    order = ("Y", "Cb", "Cr")
    verified: list[str] = []
    failed: list[str] = []
    inconclusive: list[str] = []
    notes: list[str] = []

    for name in order:
        if name not in planes:
            continue
        v = planes[name].verdict
        if v == Verdict.TRUE_10BIT_SIGNAL:
            verified.append(name)
        elif v in EIGHT_BIT_FAILURE_VERDICTS:
            failed.append(name)
        else:
            inconclusive.append(name)

    if failed:
        # Fail-closed: any failing plane invalidates a TRUE_10BIT_SIGNAL claim.
        if "Y" in failed:
            overall = planes["Y"].verdict
        else:
            # Deterministic priority when only chroma planes fail.
            fail_verdicts = {planes[name].verdict for name in failed}
            if Verdict.EIGHT_BIT_ZERO_PADDED in fail_verdicts:
                overall = Verdict.EIGHT_BIT_ZERO_PADDED
            elif Verdict.EIGHT_BIT_BIT_REPLICATED in fail_verdicts:
                overall = Verdict.EIGHT_BIT_BIT_REPLICATED
            else:
                overall = Verdict.EIGHT_BIT_TRASH_LSB_OR_UNCORRELATED
        notes.append(
            "8-bit signature detected on plane(s): "
            + ", ".join(f"{name}={planes[name].verdict.value}" for name in failed)
        )
        if verified:
            notes.append(
                "mixed bit-depth pipeline: other plane(s) passed ("
                + ", ".join(verified)
                + ")"
            )
        return (overall, tuple(verified), tuple(failed), tuple(inconclusive), tuple(notes))

    if verified:
        if inconclusive:
            notes.append(
                "plane(s) "
                + ", ".join(inconclusive)
                + " were INCONCLUSIVE (e.g. flat/monochrome chroma); "
                + "verified on "
                + ", ".join(verified)
            )
        else:
            notes.append("all three planes (Y, Cb, Cr) verified as TRUE_10BIT_SIGNAL")
        return (
            Verdict.TRUE_10BIT_SIGNAL,
            tuple(verified),
            tuple(failed),
            tuple(inconclusive),
            tuple(notes),
        )

    notes.append("all planes were INCONCLUSIVE; no plane had sufficient smooth 10-bit evidence")
    return (
        Verdict.INCONCLUSIVE,
        tuple(verified),
        tuple(failed),
        tuple(inconclusive),
        tuple(notes),
    )


def analyze_plane(
    samples: Sequence[int],
    width: int,
    height: int,
    *,
    plane_name: str = "Y",
    thresholds: Thresholds = DEFAULT_THRESHOLDS,
) -> PlaneMetrics:
    """Analyze a single 10-bit sample plane (values strictly in 0..1023)."""
    validated = _validate_sample_sequence(samples, width, height, plane_name)
    acc = _PlaneAccumulator(plane_name, width, height)
    acc.add_frame(validated)
    return acc.finalize(thresholds)


def analyze_yuv422p10le_planes(
    y_samples: Sequence[int],
    cb_samples: Sequence[int],
    cr_samples: Sequence[int],
    width: int,
    height: int,
    *,
    thresholds: Thresholds = DEFAULT_THRESHOLDS,
    source_metadata: dict[str, Any] | None = None,
) -> AnalysisResult:
    """Analyze one yuv422p10le frame given explicit Y, Cb, Cr sample sequences."""
    validate_yuv422_dimensions(width, height)
    cw = width // 2
    y_val = _validate_sample_sequence(y_samples, width, height, "Y")
    cb_val = _validate_sample_sequence(cb_samples, cw, height, "Cb")
    cr_val = _validate_sample_sequence(cr_samples, cw, height, "Cr")

    planes = {
        "Y": analyze_plane(y_val, width, height, plane_name="Y", thresholds=thresholds),
        "Cb": analyze_plane(cb_val, cw, height, plane_name="Cb", thresholds=thresholds),
        "Cr": analyze_plane(cr_val, cw, height, plane_name="Cr", thresholds=thresholds),
    }
    overall, verified, failed, inconclusive, notes = combine_plane_verdicts(planes)
    return AnalysisResult(
        width=width,
        height=height,
        pixel_format="yuv422p10le",
        frames_analyzed=1,
        verdict=overall,
        verified_planes=verified,
        failed_planes=failed,
        inconclusive_planes=inconclusive,
        notes=notes,
        planes=planes,
        source_metadata=dict(source_metadata or {}),
    )


def analyze_yuv422p10le_frame(
    frame_bytes: bytes | bytearray | memoryview,
    width: int,
    height: int,
    *,
    thresholds: Thresholds = DEFAULT_THRESHOLDS,
    source_metadata: dict[str, Any] | None = None,
) -> AnalysisResult:
    """Analyze exactly one raw yuv422p10le frame buffer."""
    expected = frame_byte_size(width, height)
    if len(frame_bytes) != expected:
        raise ValueError(
            f"Single yuv422p10le frame for {width}x{height} must be exactly "
            f"{expected} bytes, got {len(frame_bytes)} bytes"
        )
    return analyze_yuv422p10le_bytes(
        frame_bytes,
        width,
        height,
        max_frames=1,
        thresholds=thresholds,
        source_metadata=source_metadata,
    )


def analyze_yuv422p10le_bytes(
    data: bytes | bytearray | memoryview,
    width: int,
    height: int,
    *,
    max_frames: int | None = None,
    thresholds: Thresholds = DEFAULT_THRESHOLDS,
    source_metadata: dict[str, Any] | None = None,
) -> AnalysisResult:
    """Analyze one or more concatenated raw yuv422p10le frames."""
    fsize = frame_byte_size(width, height)
    total_bytes = len(data)
    if total_bytes == 0:
        raise ValueError("Raw yuv422p10le buffer is empty")
    if total_bytes % fsize != 0:
        raise ValueError(
            f"Raw yuv422p10le buffer size ({total_bytes} bytes) is not an exact multiple "
            f"of one {width}x{height} frame ({fsize} bytes)"
        )
    if max_frames is not None:
        if not isinstance(max_frames, int) or isinstance(max_frames, bool) or max_frames <= 0:
            raise ValueError(f"max_frames must be a positive integer, got {max_frames!r}")

    total_frames = total_bytes // fsize
    frames_to_read = min(total_frames, max_frames) if max_frames is not None else total_frames

    cw = width // 2
    y_samples_len = width * height
    c_samples_len = cw * height
    y_bytes_len = y_samples_len * 2
    c_bytes_len = c_samples_len * 2

    acc_y = _PlaneAccumulator("Y", width, height)
    acc_cb = _PlaneAccumulator("Cb", cw, height)
    acc_cr = _PlaneAccumulator("Cr", cw, height)

    view = memoryview(data)
    for frame_idx in range(frames_to_read):
        offset = frame_idx * fsize
        y_end = offset + y_bytes_len
        cb_end = y_end + c_bytes_len
        cr_end = cb_end + c_bytes_len

        y_arr = _unpack_u16le(view[offset:y_end], y_samples_len, f"frame[{frame_idx}].Y")
        cb_arr = _unpack_u16le(view[y_end:cb_end], c_samples_len, f"frame[{frame_idx}].Cb")
        cr_arr = _unpack_u16le(view[cb_end:cr_end], c_samples_len, f"frame[{frame_idx}].Cr")

        acc_y.add_frame(y_arr)
        acc_cb.add_frame(cb_arr)
        acc_cr.add_frame(cr_arr)

    planes = {
        "Y": acc_y.finalize(thresholds),
        "Cb": acc_cb.finalize(thresholds),
        "Cr": acc_cr.finalize(thresholds),
    }
    overall, verified, failed, inconclusive, notes = combine_plane_verdicts(planes)
    return AnalysisResult(
        width=width,
        height=height,
        pixel_format="yuv422p10le",
        frames_analyzed=frames_to_read,
        verdict=overall,
        verified_planes=verified,
        failed_planes=failed,
        inconclusive_planes=inconclusive,
        notes=notes,
        planes=planes,
        source_metadata=dict(source_metadata or {}),
    )


def analyze_raw_yuv_file(
    path: str | Path,
    width: int,
    height: int,
    *,
    max_frames: int | None = None,
    thresholds: Thresholds = DEFAULT_THRESHOLDS,
) -> AnalysisResult:
    """Stream and analyze one or more yuv422p10le frames from a raw file."""
    fsize = frame_byte_size(width, height)
    if max_frames is not None:
        if not isinstance(max_frames, int) or isinstance(max_frames, bool) or max_frames <= 0:
            raise ValueError(f"max_frames must be a positive integer, got {max_frames!r}")

    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Raw YUV file not found: {file_path}")

    file_size = file_path.stat().st_size
    if file_size == 0:
        raise ValueError(f"Raw YUV file is empty: {file_path}")
    if file_size % fsize != 0:
        raise ValueError(
            f"Raw YUV file size ({file_size} bytes) is not an exact multiple of one "
            f"{width}x{height} yuv422p10le frame ({fsize} bytes)"
        )

    total_frames = file_size // fsize
    frames_to_read = min(total_frames, max_frames) if max_frames is not None else total_frames

    cw = width // 2
    y_samples_len = width * height
    c_samples_len = cw * height
    y_bytes_len = y_samples_len * 2
    c_bytes_len = c_samples_len * 2

    acc_y = _PlaneAccumulator("Y", width, height)
    acc_cb = _PlaneAccumulator("Cb", cw, height)
    acc_cr = _PlaneAccumulator("Cr", cw, height)

    with file_path.open("rb") as fh:
        for frame_idx in range(frames_to_read):
            chunk = fh.read(fsize)
            if len(chunk) != fsize:
                raise ValueError(
                    f"Unexpected EOF at frame {frame_idx}: read {len(chunk)} of {fsize} bytes"
                )
            view = memoryview(chunk)
            y_arr = _unpack_u16le(view[:y_bytes_len], y_samples_len, f"frame[{frame_idx}].Y")
            cb_arr = _unpack_u16le(
                view[y_bytes_len : y_bytes_len + c_bytes_len],
                c_samples_len,
                f"frame[{frame_idx}].Cb",
            )
            cr_arr = _unpack_u16le(
                view[y_bytes_len + c_bytes_len :],
                c_samples_len,
                f"frame[{frame_idx}].Cr",
            )
            acc_y.add_frame(y_arr)
            acc_cb.add_frame(cb_arr)
            acc_cr.add_frame(cr_arr)

    planes = {
        "Y": acc_y.finalize(thresholds),
        "Cb": acc_cb.finalize(thresholds),
        "Cr": acc_cr.finalize(thresholds),
    }
    overall, verified, failed, inconclusive, notes = combine_plane_verdicts(planes)
    return AnalysisResult(
        width=width,
        height=height,
        pixel_format="yuv422p10le",
        frames_analyzed=frames_to_read,
        verdict=overall,
        verified_planes=verified,
        failed_planes=failed,
        inconclusive_planes=inconclusive,
        notes=notes,
        planes=planes,
        source_metadata={
            "source_type": "raw_yuv422p10le",
            "path": str(file_path),
            "file_size_bytes": file_size,
            "total_frames_in_file": total_frames,
        },
    )


def _probe_video_stream(path: Path, ffprobe_bin: str) -> dict[str, Any]:
    """Query first video stream metadata via ffprobe (fail-closed)."""
    cmd = [
        ffprobe_bin,
        "-v",
        "error",
        "-select_streams",
        "v:0",
        "-show_entries",
        "stream=width,height,pix_fmt,bits_per_raw_sample,codec_name,profile",
        "-of",
        "json",
        str(path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"ffprobe failed (rc={proc.returncode}) on {path}: {proc.stderr.strip()}"
        )
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"ffprobe returned invalid JSON: {exc}") from exc

    streams = payload.get("streams") or []
    if not streams:
        raise ValueError(f"No video stream found in {path}")
    stream = streams[0]
    width = stream.get("width")
    height = stream.get("height")
    if (
        isinstance(width, bool)
        or not isinstance(width, int)
        or isinstance(height, bool)
        or not isinstance(height, int)
    ):
        raise ValueError(f"ffprobe did not report integer dimensions for {path}: {stream}")
    validate_yuv422_dimensions(width, height)
    return stream


def analyze_mp4_file(
    path: str | Path,
    *,
    max_frames: int = 5,
    allow_pix_fmt_conversion: bool = False,
    ffmpeg_bin: str | None = None,
    ffprobe_bin: str | None = None,
    thresholds: Thresholds = DEFAULT_THRESHOLDS,
) -> AnalysisResult:
    """Decode frames from an MP4/container video via ffmpeg and verify 10-bit LSBs."""
    if not isinstance(max_frames, int) or isinstance(max_frames, bool) or max_frames <= 0:
        raise ValueError(f"max_frames must be a positive integer, got {max_frames!r}")

    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Video file not found: {file_path}")

    resolved_ffprobe = ffprobe_bin or shutil.which("ffprobe")
    resolved_ffmpeg = ffmpeg_bin or shutil.which("ffmpeg")
    if not resolved_ffprobe:
        raise RuntimeError("ffprobe executable not found in PATH")
    if not resolved_ffmpeg:
        raise RuntimeError("ffmpeg executable not found in PATH")

    stream = _probe_video_stream(file_path, resolved_ffprobe)
    width = int(stream["width"])
    height = int(stream["height"])
    source_pix_fmt = str(stream.get("pix_fmt", ""))

    if source_pix_fmt != "yuv422p10le" and not allow_pix_fmt_conversion:
        raise ValueError(
            f"Refusing implicit pixel-format conversion from {source_pix_fmt!r} to "
            f"'yuv422p10le' (swscale upscaling injects synthetic bit-replicated LSBs); "
            f"pass --allow-pix-fmt-conversion to override"
        )

    cmd = [
        resolved_ffmpeg,
        "-v",
        "error",
        "-i",
        str(file_path),
        "-map",
        "0:v:0",
        "-f",
        "rawvideo",
        "-pix_fmt",
        "yuv422p10le",
        "-vframes",
        str(max_frames),
        "pipe:1",
    ]
    proc = subprocess.run(cmd, capture_output=True, check=False)
    if proc.returncode != 0:
        stderr_text = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"ffmpeg decode failed (rc={proc.returncode}): {stderr_text}")
    if not proc.stdout:
        raise RuntimeError(f"ffmpeg produced 0 bytes for {file_path}")

    metadata = {
        "source_type": "ffmpeg_decode",
        "path": str(file_path),
        "codec_name": stream.get("codec_name"),
        "profile": stream.get("profile"),
        "source_pix_fmt": source_pix_fmt,
        "bits_per_raw_sample": stream.get("bits_per_raw_sample"),
        "pix_fmt_converted": source_pix_fmt != "yuv422p10le",
    }
    return analyze_yuv422p10le_bytes(
        proc.stdout,
        width,
        height,
        max_frames=max_frames,
        thresholds=thresholds,
        source_metadata=metadata,
    )


def format_human_report(result: AnalysisResult) -> str:
    """Format an AnalysisResult as a concise human-readable report."""
    lines = [
        f"10-bit LSB Verification Verdict: {result.verdict.value}",
        (
            f"Input: {result.width}x{result.height} {result.pixel_format} "
            f"({result.frames_analyzed} frame(s))"
        ),
    ]
    if result.source_metadata.get("path"):
        lines.append(f"Source: {result.source_metadata['path']}")
    if result.source_metadata.get("source_pix_fmt"):
        lines.append(
            "Stream: "
            f"codec={result.source_metadata.get('codec_name')} "
            f"profile={result.source_metadata.get('profile')} "
            f"pix_fmt={result.source_metadata.get('source_pix_fmt')} "
            f"bits_per_raw_sample={result.source_metadata.get('bits_per_raw_sample')}"
        )
    for note in result.notes:
        lines.append(f"Note: {note}")

    for name in ("Y", "Cb", "Cr"):
        if name not in result.planes:
            continue
        p = result.planes[name]
        autocorr_str = (
            "n/a"
            if p.same_msb_lsb_autocorrelation is None
            else f"{p.same_msb_lsb_autocorrelation:+.3f}"
        )
        lines.extend(
            [
                "",
                f"Plane {name} ({p.width}x{p.height}) -> {p.verdict.value}",
                (
                    f"  Range: [{p.min_value}, {p.max_value}] | "
                    f"10b_codes={p.distinct_10bit_codes} | "
                    f"8b_bins={p.populated_8bit_bins} | "
                    f"dominant={p.dominant_code_fraction:.2%} | "
                    f"clipped={p.clipped_fraction:.2%}"
                ),
                (
                    f"  2-LSB hist: 00={p.lsb_fractions[0]:.3f} "
                    f"01={p.lsb_fractions[1]:.3f} "
                    f"10={p.lsb_fractions[2]:.3f} "
                    f"11={p.lsb_fractions[3]:.3f} | "
                    f"comb_imbal={p.lsb_comb_imbalance:.3f} | "
                    f"entropy={p.lsb_entropy_bits:.3f}/2.000 bits"
                ),
                (
                    f"  Bit-replication ((v&3)==((v>>8)&3)): "
                    f"{p.bit_replication_fraction:.3f} "
                    f"({p.bit_replication_matches}/{p.sample_count})"
                ),
                (
                    f"  Sub-step density: multi_code_bins={p.multi_code_bin_fraction:.3f} | "
                    f"full_4code_bins={p.full_4code_bin_fraction:.3f} | "
                    f"within_bin_uniformity={p.mean_within_bin_uniformity:.3f}"
                ),
                (
                    f"  4-phase continuity: smooth_pairs={p.smooth_region_pair_fraction:.3f} | "
                    f"min_lockstep={p.min_phase_boundary_lockstep:+.3f} "
                    f"(spread={p.phase_lockstep_spread:.3f}, "
                    f"min_z={p.min_phase_lockstep_zscore:+.1f}) | "
                    f"min_wrap_bias={p.min_phase_wrap_net_bias:+.3f} | "
                    f"min_run_prog={p.min_phase_run_progression:+.3f} "
                    f"(min_runs={p.min_phase_run_count})"
                ),
                (
                    f"  Same-MSB & triples: mean_|dLSB|={p.same_msb_mean_abs_lsb_diff:.3f} | "
                    f"autocorr={autocorr_str} | "
                    f"monotonic_10b={p.monotonic_10bit_preservation_fraction:.3f} "
                    f"(n={p.monotonic_8bit_triple_count})"
                ),
            ]
        )
        for reason in p.reasons:
            lines.append(f"  Reason: {reason}")
    return "\n".join(lines)


def verdict_exit_code(verdict: Verdict) -> int:
    """Map classification verdict to CLI exit code."""
    if verdict == Verdict.TRUE_10BIT_SIGNAL:
        return 0
    if verdict in EIGHT_BIT_FAILURE_VERDICTS:
        return 1
    return 2


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="verify_10bit_lsb",
        description=(
            "Falsifiable 10-bit 4:2:2 (yuv422p10le) LSB verification tool. "
            "Distinguishes genuine 10-bit signal from 8-bit zero-padding, "
            "MSB-to-LSB bit replication, or uncorrelated/noisy 2-LSB data."
        ),
    )
    parser.add_argument("input", help="Path to raw yuv422p10le (.yuv) or video (.mp4) file")
    parser.add_argument(
        "--format",
        choices=("auto", "yuv422p10le", "mp4"),
        default="auto",
        help="Input format (default: auto-detect from file extension)",
    )
    parser.add_argument("--width", type=int, help="Frame width in pixels (required for raw .yuv)")
    parser.add_argument("--height", type=int, help="Frame height in pixels (required for raw .yuv)")
    parser.add_argument(
        "--max-frames",
        type=int,
        default=None,
        help="Maximum number of frames to analyze (default: all for raw .yuv, 5 for .mp4)",
    )
    parser.add_argument(
        "--allow-pix-fmt-conversion",
        action="store_true",
        help="Allow ffmpeg conversion when source video pix_fmt is not yuv422p10le",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Print JSON report to stdout instead of human-readable text",
    )
    parser.add_argument(
        "--output-json",
        type=str,
        default=None,
        help="Optional file path to write the structured JSON report",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    input_path = Path(args.input)
    fmt = args.format
    if fmt == "auto":
        fmt = "mp4" if input_path.suffix.lower() in MP4_EXTENSIONS else "yuv422p10le"

    try:
        if fmt == "mp4":
            max_frames = 5 if args.max_frames is None else args.max_frames
            result = analyze_mp4_file(
                input_path,
                max_frames=max_frames,
                allow_pix_fmt_conversion=args.allow_pix_fmt_conversion,
            )
        else:
            if args.width is None or args.height is None:
                raise ValueError("--width and --height are required for raw yuv422p10le inputs")
            result = analyze_raw_yuv_file(
                input_path,
                width=args.width,
                height=args.height,
                max_frames=args.max_frames,
            )

        payload = result.to_dict()
        if args.output_json:
            out_path = Path(args.output_json)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    except (ValueError, FileNotFoundError, RuntimeError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3

    if args.emit_json:
        print(json.dumps(payload, indent=2))
    else:
        print(format_human_report(result))

    return verdict_exit_code(result.verdict)


if __name__ == "__main__":
    raise SystemExit(main())
