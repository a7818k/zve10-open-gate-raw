"""Clean-room Python model of the ILCE-6400 ``av-cam.bin`` ISP crop, aspect, and resizer chain.

Models the ``og-isp-crop-rsz`` (``S2C_isp_imaging``) pipeline in ``av-cam.bin``
(``90d515cf...`` / ``dd8f8d0c...``):
- Imager aspect ratios (``0x6375c59c`` / ``0x6376b2b4``)
- Exposure-control (EC) waku aspect bounds (``0x63bad278``, ``0x63bad3fc``, ``0x63badcf4``)
- Q14 resizer step/phase calculation (``0x635c8518``)
- Resizer crop/window calculation (``0x6375f740``)
- Q16/Q17 horizontal/vertical crop-step calculation (``0x6375f464`` / ``0x6376e17c``)
- ``ExlHelper_CalcCrop`` shadow-register packer (``0x63cd0866`` / ``0x63ce2232``)
- ``CamPig`` (``0xF3000000`` / ``0xF3100000``) and ``CamCore`` (``0xF3010000`` / ``0xF3110000``)
  MMIO register-copy tables (``0x6452b96c..0x6452bd44``)
- 3:2 sensor geometry mapping into ``1920x1080`` (anamorphic 3:2 vs 16:9 crop) and
  native 3:2 ``1620x1080`` / ``3240x2160``.
"""
from __future__ import annotations

import math
import struct
from dataclasses import dataclass

# ---------------------------------------------------------------------------
# Hardware / firmware constants
# ---------------------------------------------------------------------------

Q14_ONE = 16384  # 1 << 14, used by 0x635c8518 and 0x6375f740
Q16_3_2 = 0x18000  # 1.5 * 65536, used by 0x6375f464
Q17_ONE = 0x20000  # 2.0 * 65536, used by 0x6375f464

CAMCORE_MAX_HSIZ_NR = 2240   # 0x8C0 (0x63761fea: "FW: Error  : hsiz_nr =(%d)>2240")
CAMCORE_MAX_HSIZ_SIG = 2240  # 0x8C0 (0x6376203a: "FW:  hsiz_sig =(%d)>2240")
CAMCORE_ARC_ALIGN = 8        # 0x63761faa: "FW:  hsiz_arc(=%d) can't be divided by 8"

CAMPIG0_BASE = 0xF3000000
CAMCORE0_BASE = 0xF3010000
CAMPIG1_BASE = 0xF3100000
CAMCORE1_BASE = 0xF3110000
IIF_BASE = 0xF3120000

# Imager aspect ratio table from 0x6375c6b4 (tbb [pc, r1] for imager_aspect 0..6)
IMAGER_ASPECT_RATIOS: dict[int, tuple[int, int]] = {
    0: (16, 9),
    1: (3, 2),
    2: (8, 3),
    3: (6, 2),
    4: (17, 9),
    5: (2, 1),
    6: (4, 3),
}

# EC (Exposure Control / AE Waku) coordinate bounds from 0x63bad3fc
# (0x63e7cf48, 0x63e7cf4c, 0x63e7ce84)
EC_ASPECT_BOUNDS: dict[int, tuple[int, int]] = {
    0: (320, 240),  # 4:3
    1: (352, 240),  # ~3:2
    2: (384, 208),  # ~16:9
}

# All 13 CamPig / CamCore MMIO register-copy tables (0x6452b96c..0x6452bd44 in 90d515cf)
# Each entry: (copy_fn_va, shadow_start_off, shadow_end_off, table_va, mmio_offsets)
CAM_PIG_CORE_MMIO_TABLES: tuple[tuple[int, int, int, int, tuple[int, ...]], ...] = (
    (0x6375F1AC, 0x0DC, 0x0E4, 0x6452B96C, (0x00820, 0x00828)),
    (
        0x6375F404,
        0x110,
        0x164,
        0x6452B9A0,
        (
            0x00920, 0x00928, 0x0092C, 0x00930, 0x00934, 0x00938, 0x0093C,
            0x00904, 0x00908, 0x00980, 0x00990, 0x00994, 0x00998,
            0x12058, 0x12060, 0x12064, 0x12070, 0x12074, 0x12078, 0x1207C, 0x12080,
        ),
    ),
    (
        0x6375F424,
        0x1D0,
        0x1F0,
        0x6452B9F4,
        (0x00F20, 0x00F28, 0x00F2C, 0x00F30, 0x00F34, 0x00F38, 0x00F3C, 0x00F08),
    ),
    (
        0x6375F444,
        0x164,
        0x1D0,
        0x6452BA14,
        (
            0x00E20, 0x00E28, 0x00E2C, 0x00E30, 0x00E34, 0x00E38, 0x00E3C,
            0x00E40, 0x00E44, 0x00E48, 0x00E04, 0x00E08, 0x00E50, 0x00E80,
            0x00E84, 0x00E88, 0x00E90, 0x00E94, 0x00E98,
            0x13008, 0x1300C, 0x13014, 0x13018, 0x13020, 0x13024, 0x13028, 0x13004,
        ),
    ),
    (
        0x6375F800,
        0x3D8,
        0x424,
        0x6452BA80,
        (
            0x00D20, 0x00D28, 0x00D2C, 0x00D30, 0x00D34, 0x00D38, 0x00D3C,
            0x00D40, 0x00D08, 0x00D90, 0x00D94, 0x00D98, 0x00D9C, 0x00DA0,
            0x150CC, 0x150D0, 0x150D8, 0x150D4, 0x15034,
        ),
    ),
    (
        0x6375FA78,
        0x340,
        0x3D8,
        0x6452BACC,
        (
            0x00C20, 0x00C28, 0x00C2C, 0x00C38, 0x00C3C, 0x00C30, 0x00C34,
            0x00C40, 0x00C44, 0x00C48, 0x00C4C, 0x00C50, 0x00C54, 0x00C58,
            0x00C5C, 0x00C60, 0x00C64, 0x00C74, 0x00C04, 0x00C08, 0x00C80,
            0x00C8C, 0x00C90, 0x00C94, 0x00C98, 0x00C9C, 0x00CA0, 0x00CA4,
            0x00CA8, 0x00C88, 0x00CE0, 0x00CE4, 0x00CE8, 0x00CEC, 0x00CF0,
            0x15018, 0x1501C, 0x15020,
        ),
    ),
    (
        0x6375FFE4,
        0x088,
        0x0DC,
        0x6452BB64,
        (
            0x00420, 0x00428, 0x0042C, 0x00430, 0x00434, 0x00438, 0x0043C,
            0x00440, 0x00444, 0x00448, 0x0044C, 0x00450, 0x00454, 0x00490,
            0x00458, 0x0045C, 0x00488, 0x0048C, 0x00408, 0x0040C, 0x03C80,
        ),
    ),
    (
        0x63760004,
        0x1F0,
        0x250,
        0x6452BBB8,
        (
            0x00A20, 0x00A28, 0x00A2C, 0x00A30, 0x00A34, 0x00A38, 0x00A3C,
            0x00A40, 0x00A44, 0x00A50, 0x00A54, 0x00A58, 0x00A5C, 0x00A04,
            0x00A08, 0x00A80, 0x00A90, 0x00A94, 0x00A98, 0x00A9C, 0x00AA0,
            0x00AA4, 0x00AA8, 0x00AB0,
        ),
    ),
    (
        0x63760244,
        0x250,
        0x2B0,
        0x6452BC18,
        (
            0x00620, 0x00628, 0x0062C, 0x00630, 0x00634, 0x00638, 0x0063C,
            0x00640, 0x00644, 0x00648, 0x00650, 0x00654, 0x00658, 0x00604,
            0x00608, 0x00680, 0x00690, 0x00694, 0x00698, 0x0069C, 0x006A0,
            0x006A4, 0x006A8, 0x006B0,
        ),
    ),
    (
        0x63762308,
        0x2B0,
        0x2EC,
        0x6452BC78,
        (
            0x00B20, 0x00B28, 0x00B2C, 0x00B30, 0x00B34, 0x00B38, 0x00B50,
            0x00B54, 0x00B04, 0x00B08, 0x00B80, 0x00B90, 0x00B94, 0x00B98, 0x00B9C,
        ),
    ),
    (0x63762328, 0x2EC, 0x2F0, 0x6452BCB4, (0x00720,)),
    (0x63762548, 0x000, 0x008, 0x6452BD08, (0x00320, 0x00324)),
    (
        0x63762AB4,
        0x03C,
        0x088,
        0x6452BD44,
        (
            0x00420, 0x00428, 0x0042C, 0x00438, 0x0043C, 0x00440, 0x00444,
            0x00450, 0x00460, 0x00464, 0x00468, 0x0046C, 0x00480, 0x00484,
            0x00490, 0x00494, 0x00498, 0x0049C, 0x00408,
        ),
    ),
)


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Q14StepPhase:
    """Output of ``0x635c8518``: Q14 resizer step and initial phase."""

    h_step_q14: int
    v_step_q14: int
    h_phase_q14: int
    v_phase_q14: int


@dataclass(frozen=True)
class RszWindowResult:
    """Output of ``0x6375f740``: hardware resizer window and phase."""

    valid: bool
    phase_rem: int
    start_px: int
    end_px_m1: int
    init_phase_q14: int
    span_px: int


@dataclass(frozen=True)
class Q16Q17CropStep:
    """Output of ``0x6375f464`` / ``0x6376e17c``."""

    valid: bool
    h_step: int
    h_phase: int
    v_step: int
    v_phase: int


@dataclass(frozen=True)
class ExlCropShadow:
    """Output of ``ExlHelper_CalcCrop`` (``0x63cd0866`` / ``0x63ce2232``)."""

    regs: tuple[int, ...]
    out_w: int
    out_h: int
    crop_start: int
    crop_end: int
    flag: int


@dataclass(frozen=True)
class IspCropRszSolution:
    """Complete 3:2 -> output ISP crop and resizer geometry solution."""

    sensor_w: int
    sensor_h: int
    crop_w: int
    crop_h: int
    crop_x_offset: int
    crop_y_offset: int
    pre_bin_h: int
    rsz_in_w: int
    rsz_in_h: int
    out_w: int
    out_h: int
    anamorphic: bool
    par_num: int
    par_den: int
    q14: Q14StepPhase
    h_window: RszWindowResult
    v_window: RszWindowResult


# ---------------------------------------------------------------------------
# Clean-room firmware functions
# ---------------------------------------------------------------------------

def _f32(val: float) -> float:
    """Round a Python float to IEEE-754 single precision (matching ARM VFP s-reg)."""
    return struct.unpack("<f", struct.pack("<f", val))[0]


def _s32_floor_f32(val: float) -> int:
    """Match ``vcvt.s32.f32`` + ``if s7 > s8: r1 -= 1`` in ``0x635c858a..0x635c85a6``."""
    return math.floor(_f32(val))


def calc_q14_resizer_step_phase(
    out_w: int,
    out_h: int,
    h_scale_f32: float,
    v_scale_f32: float,
) -> Q14StepPhase:
    """Clean-room model of ``0x635c8518`` (Q14 resizer step and initial phase).

    In firmware, ``out_w * h_scale_f32`` equals ``out_w / in_w`` when
    ``h_scale_f32 = 1.0 / in_w`` (or ``1.0 / (in_w / pre_bin)``).
    """
    if out_w <= 0 or out_h <= 0 or h_scale_f32 <= 0.0 or v_scale_f32 <= 0.0:
        raise ValueError("out dimensions and scales must be positive")

    hw = _f32(_f32(float(out_w)) * _f32(h_scale_f32))
    vw = _f32(_f32(float(out_h)) * _f32(v_scale_f32))

    h_step = int(16384.0 / float(hw))
    v_step = int(16384.0 / float(vw))

    h_ph_f = _f32(((0.5 / float(hw)) - 0.5) * 16384.0)
    v_ph_f = _f32(((0.5 / float(vw)) - 0.5) * 16384.0)

    return Q14StepPhase(
        h_step_q14=h_step,
        v_step_q14=v_step,
        h_phase_q14=_s32_floor_f32(h_ph_f),
        v_phase_q14=_s32_floor_f32(v_ph_f),
    )


def _c_div_trunc(a: int, b: int) -> int:
    """Signed integer division truncating toward zero (ARM ``__aeabi_idiv``)."""
    return int(a / b)


def _c_mod_trunc(a: int, b: int) -> int:
    """Signed remainder matching ARM ``__aeabi_idivmod``."""
    return a - _c_div_trunc(a, b) * b


def calc_rsz_window(
    out_size: int,
    start_out: int,
    denom: int,
    phase_init: int,
    step_q14: int,
    max_in_size: int,
) -> RszWindowResult:
    """Clean-room model of ``0x6375f740`` (resizer input window & Q14 phase)."""
    if denom <= 0 or max_in_size <= 0:
        raise ValueError("denom and max_in_size must be positive")

    rem = denom - _c_mod_trunc(phase_init, denom)
    if rem >= denom:
        rem = 0

    q_start = _c_div_trunc(start_out, denom) * step_q14 + phase_init
    start_px = (q_start >> 14) if q_start > 0 else 0

    q_end = _c_div_trunc(start_out - 1 + out_size, denom) * step_q14 + phase_init
    end_frac = q_end & 0x3FFF
    end_px_m1 = (q_end >> 14) + (1 if end_frac != 0 else 0)
    if end_px_m1 >= max_in_size:
        end_px_m1 = max_in_size - 1

    valid = q_end > 0
    if not valid:
        end_px_m1 = 0

    unclamped_start = start_px
    if start_px >= max_in_size:
        start_px = max_in_size - 1

    init_phase = q_start & 0x3FFF
    span_px = (1 - unclamped_start) + end_px_m1
    if (span_px & 0xFFFFFFFF) > max_in_size:
        span_px = max_in_size
        valid = False

    return RszWindowResult(
        valid=valid,
        phase_rem=rem,
        start_px=start_px,
        end_px_m1=end_px_m1,
        init_phase_q14=init_phase,
        span_px=span_px,
    )


def calc_q16_q17_crop_step(
    in_w: int,
    in_h: int,
    out_w: int,
    out_h: int,
    denom: int,
) -> Q16Q17CropStep:
    """Clean-room model of ``0x6375f464`` (``dd8f8d0c`` ``0x6376e17c``)."""
    if out_w >= denom or in_w <= 1 or in_h <= 1 or out_h <= 0 or denom <= 0:
        return Q16Q17CropStep(valid=False, h_step=0, h_phase=0, v_step=0, v_phase=0)

    wm1 = in_w - 1
    hm1 = in_h - 1
    h_step = (Q16_3_2 * out_h) // wm1
    h_phase = (h_step >> 1) + ((Q16_3_2 - (wm1 * h_step) // out_h) >> 1)

    v_step = (denom << 17) // hm1
    v_phase = (v_step >> 1) - (out_w * v_step) // denom + ((Q17_ONE - (hm1 * v_step) // denom) >> 1)

    return Q16Q17CropStep(valid=True, h_step=h_step, h_phase=h_phase, v_step=v_step, v_phase=v_phase)


def _calc_cd07e4(a0: int, a1: int, a2: int, a3: int) -> tuple[int, int]:
    """Clean-room model of ``0x63cd07e4`` (``dd8f8d0c`` ``0x63ce21b0``)."""
    if a2 == 0:
        return 0, (a1 + 1 - a3) if a3 != 0 else a3
    sb = a0 + 1
    if sb > a2:
        return sb - a2, a1 - a3
    rem = _c_mod_trunc(a2, sb)
    if rem == 0:
        return 0, (a1 - a3) - _c_div_trunc(a3, sb) + 1
    return sb - rem, (a1 - a3) - _c_div_trunc(a3, sb)


def calc_exl_crop(
    cam_mode: int,
    output_aspect: int,
    in_w_unit: int,
    in_h_unit: int,
) -> ExlCropShadow:
    """Clean-room model of ``ExlHelper_CalcCrop`` (``0x63cd0866`` / ``0x63ce2232``)."""
    is_special_mode = 1 if cam_mode in (6, 8) else 0
    if cam_mode in (3, 4):
        if output_aspect == 0:
            r7, r6, flag = 20 * in_w_unit, 3 * in_h_unit, 0
        else:
            r7, r6, flag = 14 * in_w_unit, 1 * in_h_unit, 0
    elif output_aspect == 1 or is_special_mode != 0:
        r7, r6, flag = 21 * in_w_unit, 2 * in_h_unit, 1
    else:
        r7, r6, flag = 12 * in_w_unit, 6 * in_h_unit, 1

    r7_m1 = r7 - 1
    r8 = r6 - 1
    r6_p2 = r6 + 2
    crop_start, crop_end = _calc_cd07e4(r7_m1, r6_p2, 3 if flag != 0 else 0, 0)

    out_w = r7_m1 + 1
    out_h = r6_p2
    regs = (
        (r7_m1 << 16) | r6_p2,
        0,
        (r7_m1 << 16) | r8,
        0,
        (r7_m1 << 16) | r8,
        (crop_start << 16) | crop_end,
        flag,
        0,
    )
    return ExlCropShadow(
        regs=regs,
        out_w=out_w,
        out_h=out_h,
        crop_start=crop_start,
        crop_end=crop_end,
        flag=flag,
    )


def validate_ec_waku(aspect_id: int, x_sta: int, x_end: int, y_sta: int, y_end: int) -> bool:
    """Validate AE/EC waku coordinates against ``0x63badcf4`` bounds."""
    if aspect_id not in EC_ASPECT_BOUNDS:
        return False
    max_x, max_y = EC_ASPECT_BOUNDS[aspect_id]
    if x_sta >= max_x or x_end >= max_x or y_sta >= max_y or y_end >= max_y:
        return False
    return x_sta < x_end and y_sta < y_end


def solve_isp_crop_rsz_geometry(
    sensor_w: int,
    sensor_h: int,
    out_w: int = 1920,
    out_h: int = 1080,
    anamorphic_3_2: bool = True,
) -> IspCropRszSolution:
    """Solve the 3:2 sensor -> ISP crop -> CamCore/RSZ -> output geometry chain.

    When ``anamorphic_3_2=True`` and ``out_w x out_h == 1920x1080``:
      - Full 3:2 sensor area (or 3:2 horizontal crop of a 16:9 readout, e.g. ``5064x3376``
        from ``6000x3376``, ``4140x2760`` from ``4896x2760``) is preserved.
      - Horizontal and vertical Q14 resizer steps are decoupled
        (``h_step != v_step``, ratio ``v_step / h_step = (16/9) / (3/2) = 32/27``),
        mapping 3:2 full-gate sensor geometry into ``1920x1080`` with PAR ``27:32``
        (``DAR = 3:2`` on playback).
    When ``anamorphic_3_2=False``:
      - Square-pixel ``1:1`` PAR is preserved: if sensor is 3:2 and output is 16:9,
        vertical crop extracts ``round(sensor_w * 9 / 16)`` lines (even-aligned).
    """
    if sensor_w <= 0 or sensor_h <= 0 or out_w <= 0 or out_h <= 0:
        raise ValueError("all dimensions must be positive")

    # Step 1: ISP aspect crop (matching ExlHelper 3:2 vs 16:9 crop)
    is_16_9_sensor = abs(sensor_w / sensor_h - 16 / 9) < 0.02
    is_3_2_out = abs(out_w / out_h - 3 / 2) < 0.02

    if anamorphic_3_2 or is_3_2_out:
        if is_16_9_sensor:
            # 16:9 -> 3:2 horizontal crop (e.g. 6000x3376 -> 5064x3376, 4896x2760 -> 4140x2760)
            crop_h = sensor_h
            crop_w = ((sensor_h * 3) // 2 + 7) & ~7
            if crop_w > sensor_w:
                crop_w = sensor_w & ~7
            crop_x = ((sensor_w - crop_w) // 2) & ~1
            crop_y = 0
        else:
            # Native 3:2 sensor (6000x4000, 1996x1332): full-gate, no aspect crop
            crop_w = sensor_w
            crop_h = sensor_h
            crop_x = 0
            crop_y = 0
    else:
        # 16:9 square-pixel output: crop vertically if sensor is 3:2
        target_h = (sensor_w * out_h) // out_w
        target_h &= ~1
        if target_h < sensor_h:
            crop_w = sensor_w
            crop_h = target_h
            crop_x = 0
            crop_y = ((sensor_h - crop_h) // 2) & ~1
        else:
            crop_w = ((sensor_h * out_w) // out_h) & ~7
            crop_h = sensor_h
            crop_x = ((sensor_w - crop_w) // 2) & ~1
            crop_y = 0

    # Step 2: CamCore hsiz_nr <= 2240 (0x8C0) pre-binning / stripe factor
    pre_bin_h = 1
    while (crop_w // pre_bin_h) > CAMCORE_MAX_HSIZ_NR:
        pre_bin_h += 1
    rsz_in_w = crop_w // pre_bin_h
    rsz_in_h = crop_h

    # Step 3: Q14 resizer step & phase (0x635c8518 + 0x6375f740)
    q14 = calc_q14_resizer_step_phase(out_w, out_h, 1.0 / rsz_in_w, 1.0 / rsz_in_h)
    h_win = calc_rsz_window(out_w, 0, 1, q14.h_phase_q14, q14.h_step_q14, rsz_in_w)
    v_win = calc_rsz_window(out_h, 0, 1, q14.v_phase_q14, q14.v_step_q14, rsz_in_h)

    if anamorphic_3_2 and not is_3_2_out:
        # PAR = (3/2) / (out_w / out_h); for 1920x1080 -> 27:32
        g = math.gcd(3 * out_h, 2 * out_w)
        par_num = (3 * out_h) // g
        par_den = (2 * out_w) // g
    else:
        par_num, par_den = 1, 1

    return IspCropRszSolution(
        sensor_w=sensor_w,
        sensor_h=sensor_h,
        crop_w=crop_w,
        crop_h=crop_h,
        crop_x_offset=crop_x,
        crop_y_offset=crop_y,
        pre_bin_h=pre_bin_h,
        rsz_in_w=rsz_in_w,
        rsz_in_h=rsz_in_h,
        out_w=out_w,
        out_h=out_h,
        anamorphic=anamorphic_3_2 and not is_3_2_out,
        par_num=par_num,
        par_den=par_den,
        q14=q14,
        h_window=h_win,
        v_window=v_win,
    )
