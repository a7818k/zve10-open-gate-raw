"""Clean-room model of the ILCE-6400 video encoder dimension & buffer validation chain.

Covers:
  - libmpr.so MprLibCore::GetPictureSize (+0x87F6AC) & MprLibCore::EncOpen (+0x87FAB0)
  - libmpr.so AviSeqCommon Gate B lookup (+0x272570, table +0x97A0AC)
  - libmpr.so tkhd 16.16 dimension serialization (+0x836FA4 / +0x827B24)
  - av-cam.bin rec_fmt_tbl lookup (0x6375523C / 0x63763F54)
  - av-cam.bin height classifier (0x63D557C8), width > 1920 gate (0x63C9D13A / 0x63CAEADA)
  - av-cam.bin DMM/VPI tile/plane sizing (0x63CD07E4, 0x63CD0866) & stride align (0x63D3C23A)
"""
from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Sequence

GATE_B_MISS = 0x32000002

# MprLibCore::GetPictureSize (+0x87F6AC) TBB over MPR::VResolution 0..12
VRESOLUTION_MAP: dict[int, tuple[int, int]] = {
    0: (1280, 720),
    1: (1440, 1080),
    2: (1920, 1080),
    3: (3840, 2160),
    5: (720, 480),
    6: (720, 576),
    7: (640, 480),
    8: (800, 480),
    9: (640, 360),
    12: (480, 270),
}

# MprLibCore::EncOpen validator 3 (+0x87F64C) TBB over 0..14
ENC_OPEN_VAL3_TABLE: tuple[int, ...] = (
    2, 1, 0, 3, 4, 5, 6, 7, 8, 0x20, 0x33, 0x32, 0x31, 0x30, 0x34,
)

# MprLibCore::EncOpen validator 5 (+0x87F474) contentType bitmask -> (buf_class, sub_type)
ENC_OPEN_VAL5_MAP: dict[int, tuple[int, int]] = {
    0x6: (0x20, 0x2),
    0x8: (0x20, 0x1),
    0x10: (0x10, 0x3),
    0x20: (0x10, 0x3),
    0x40: (0x30, 0x44),
    0x80: (0x40, 0x4),
    0x100: (0x20, 0x5),
    0x200: (0x20, 0x44),
    0x400: (0x20, 0x9),
    0x800: (0x20, 0x6),
    0x1000: (0x20, 0xC),
    0x2000: (0x20, 0x7),
    0x4000: (0x20, 0x8),
    0x8000: (0x40, 0xB),
    0x10000: (0x20, 0xD),
    0x20000: (0x20, 0xE),
    0x40000: (0x20, 0xA),
    0x80000: (0x40, 0x4),
    0x100000: (0x20, 0x30),
    0x200000: (0x20, 0x5),
    0x400000: (0x20, 0x10),
}


@dataclass(frozen=True)
class GateBRow:
    w: int
    h: int
    flag: int
    size_id: int


STOCK_GATE_B_TABLE: tuple[GateBRow, ...] = (
    GateBRow(3840, 2160, 0, 13),
    GateBRow(3840, 2160, 1, 14),
    GateBRow(1920, 1080, 0, 11),
    GateBRow(1440, 1080, 0, 9),
    GateBRow(1920, 1080, 1, 12),
    GateBRow(1440, 1080, 1, 10),
    GateBRow(1280, 720, 1, 8),
    GateBRow(720, 576, 0, 1),
    GateBRow(720, 480, 0, 1),
    GateBRow(720, 576, 1, 1),
    GateBRow(720, 480, 1, 1),
    GateBRow(640, 480, 1, 5),
    GateBRow(800, 480, 1, 7),
    GateBRow(128, 96, 1, 2),
    GateBRow(176, 144, 1, 3),
    GateBRow(208, 160, 1, 6),
    GateBRow(320, 240, 1, 4),
    GateBRow(640, 360, 1, 15),
)


@dataclass(frozen=True)
class RecFmtRow:
    w: int
    h: int
    progressive: int
    section: int
    ident: int


STOCK_REC_FMT_TABLE: tuple[RecFmtRow, ...] = (
    RecFmtRow(3840, 2160, 1, 2, 0),
    RecFmtRow(3840, 2160, 1, 3, 19),
    RecFmtRow(4096, 2160, 1, 2, 1),
    RecFmtRow(4096, 2160, 1, 3, 20),
    RecFmtRow(1920, 1080, 1, 1, 3),
    RecFmtRow(2048, 1080, 1, 1, 4),
    RecFmtRow(960, 1080, 1, 1, 5),
    RecFmtRow(640, 480, 1, 1, 6),
    RecFmtRow(768, 480, 1, 1, 7),
    RecFmtRow(1280, 720, 1, 1, 8),
    RecFmtRow(1440, 812, 1, 1, 9),
    RecFmtRow(1440, 920, 1, 1, 10),
    RecFmtRow(1440, 1080, 1, 1, 11),
    RecFmtRow(960, 540, 1, 1, 12),
    RecFmtRow(1440, 540, 0, 1, 14),
    RecFmtRow(1920, 540, 0, 1, 15),
    RecFmtRow(960, 540, 0, 1, 16),
    RecFmtRow(720, 240, 0, 1, 17),
    RecFmtRow(720, 288, 0, 1, 18),
)


@dataclass(frozen=True)
class EncOpenResult:
    ok: bool
    error_code: int
    width: int | None
    height: int | None
    val3_out: int
    buf_class: int | None
    sub_type: int | None


@dataclass(frozen=True)
class ChainGateReport:
    width: int
    height: int
    gate_b_size_id: int | None
    gate_b_ok: bool
    rec_fmt_id: int
    rec_fmt_ok: bool
    height_class: int
    stride_aligned: int
    width_gate_class: int
    buf_sel_id: int
    tkhd_be_dims: bytes
    all_gates_ok: bool
    blockers: tuple[str, ...]


def get_picture_size(vres: int) -> tuple[int, int] | None:
    """Clean-room model of MprLibCore::GetPictureSize (+0x87F6AC)."""
    return VRESOLUTION_MAP.get(vres)


def enc_open_validate(vres: int, content_type: int, val3_code: int = 0) -> EncOpenResult:
    """Clean-room model of MprLibCore::EncOpen (+0x87FAB0) validators 1, 3, and 5."""
    dims = get_picture_size(vres)
    val3_out = ENC_OPEN_VAL3_TABLE[val3_code] if 0 <= val3_code < len(ENC_OPEN_VAL3_TABLE) else 0xFF
    if dims is None:
        return EncOpenResult(False, 5, None, None, val3_out, None, None)
    val5 = ENC_OPEN_VAL5_MAP.get(content_type)
    if val5 is None:
        return EncOpenResult(False, 5, dims[0], dims[1], val3_out, None, None)
    return EncOpenResult(True, 0, dims[0], dims[1], val3_out, val5[0], val5[1])


def gate_b_lookup(
    width: int,
    height: int,
    flag: int,
    table: Sequence[GateBRow] = STOCK_GATE_B_TABLE,
) -> int:
    """Clean-room model of AviSeqCommon size lookup (+0x272570)."""
    for row in table:
        if row.w == width and row.h == height and row.flag == flag:
            return row.size_id
    return GATE_B_MISS


def rec_fmt_lookup(
    width: int,
    height: int,
    progressive: int = 1,
    table: Sequence[RecFmtRow] = STOCK_REC_FMT_TABLE,
) -> int:
    """Clean-room model of av-cam.bin rec_fmt_tbl lookup (0x6375523C / 0x63763F54)."""
    for row in table:
        if row.w == width and row.h == height and row.progressive == progressive:
            return row.ident
    return -1


def classify_height(width: int, height: int) -> int:
    """Clean-room model of av-cam.bin height classifier (0x63D557C8)."""
    if height in (720, 1080, 2160):
        return 2
    if height == 480:
        if width == 640:
            return 0
        if width == 800:
            return 4
    return 6


def dram_stride_align_bank_avoid(stride: int) -> int:
    """Clean-room model of av-cam.bin 0x63D3C23A DRAM bank-collision-avoiding alignment."""
    if ((stride + 0x7F) & 0x300) != 0:
        return (stride + 0x3F) & ~0x3F
    return ((stride + 0x37F) & ~0x3FF) + 0x80


def vdf_width_1920_gate(r1: int, r2: int, r3_w: int, r0_w: int) -> int:
    """Clean-room model of av-cam.bin 0x63C9D13A / 0x63CAEADA (> 1920 width gate)."""
    if r1 != 6:
        return 0
    if r2 == 0:
        if r3_w <= 0x780:
            return 5
        return 2 if r0_w > 0x780 else 5
    if r2 == 1:
        if r3_w <= 0x780:
            return r1
        return 3 if r0_w > 0x780 else 6
    if r3_w <= 0x780:
        return 4
    return 1 if r0_w > 0x780 else 4


def dmm_vpi_tile_div(r0: int, r1: int, r2: int, r3: int) -> tuple[int, int]:
    """Clean-room model of av-cam.bin 0x63CD07E4 / 0x63CE21B0."""
    if r2 == 0:
        out_x = 0
        out_y = r3 if r3 == 0 else (r1 + 1 - r3)
        return out_x, out_y
    sb = r0 + 1
    if sb > r2:
        return sb - r2, r1 - r3
    rem = r2 % sb
    q = r2 // sb
    if rem == 0:
        return 0, r1 - r3 - q + 1
    return sb - rem, r1 - r3 - q


def dmm_vpi_plane_calc(mode: int, wide_flag: int, width: int, height: int) -> tuple[int, ...]:
    """Clean-room model of av-cam.bin 0x63CD0866 / 0x63CE2232 (8-word descriptor)."""
    is_special = 1 if mode == 6 else (0 if mode == 8 else 1)
    if (mode - 3) <= 1:
        if wide_flag == 0:
            w_mul, h_mul, r5 = 0x14, 3, 0
        else:
            w_mul, h_mul, r5 = 0x0E, 1, 0
    elif wide_flag == 1 or is_special != 0:
        w_mul, h_mul, r5 = 0x15, 2, 1
    else:
        w_mul, h_mul, r5 = 0x0C, 6, 1

    r7 = width * w_mul - 1
    r8 = height * h_mul - 1
    r6 = height * h_mul + 2
    out_x, out_y = dmm_vpi_tile_div(r7, r6, 3 if r5 != 0 else 0, 0)
    w0 = (r7 << 16) + r6
    w2 = (r7 << 16) + r8
    w5 = (out_x << 16) + out_y
    return (w0 & 0xFFFFFFFF, 0, w2 & 0xFFFFFFFF, 0, w2 & 0xFFFFFFFF, w5 & 0xFFFFFFFF, r5, 0)


def build_tkhd_payload_tail(width: int, height: int) -> bytes:
    """Emit big-endian 16.16 fixed-point tkhd width/height (+0x24/+0x28)."""
    return struct.pack(">II", width << 16, height << 16)


def evaluate_open_gate_chain(
    width: int,
    height: int,
    *,
    flag: int = 1,
    progressive: int = 1,
    gate_b_table: Sequence[GateBRow] = STOCK_GATE_B_TABLE,
    rec_fmt_table: Sequence[RecFmtRow] = STOCK_REC_FMT_TABLE,
    bufsel_override: int | None = None,
    bypass_1920_gate: bool = False,
) -> ChainGateReport:
    """Evaluate all gates in the og-venc-dim-chain for a target (width, height)."""
    blockers: list[str] = []
    gb_ret = gate_b_lookup(width, height, flag, gate_b_table)
    gb_ok = gb_ret != GATE_B_MISS
    if not gb_ok:
        blockers.append("gate_b_miss_0x32000002")

    rf_id = rec_fmt_lookup(width, height, progressive, rec_fmt_table)
    rf_ok = rf_id >= 0
    if not rf_ok:
        blockers.append("rec_fmt_tbl_miss")

    h_class = classify_height(width, height)
    stride = dram_stride_align_bank_avoid(width)
    w_gate = 5 if bypass_1920_gate else vdf_width_1920_gate(6, 0, width, width)
    if width > 1920 and not bypass_1920_gate:
        blockers.append("width_gt_1920_gate")

    buf_sel = bufsel_override if bufsel_override is not None else (0x44 if width <= 1920 else 0x05)
    tkhd_tail = build_tkhd_payload_tail(width, height)

    return ChainGateReport(
        width=width,
        height=height,
        gate_b_size_id=gb_ret if gb_ok else None,
        gate_b_ok=gb_ok,
        rec_fmt_id=rf_id,
        rec_fmt_ok=rf_ok,
        height_class=h_class,
        stride_aligned=stride,
        width_gate_class=w_gate,
        buf_sel_id=buf_sel,
        tkhd_be_dims=tkhd_tail,
        all_gates_ok=len(blockers) == 0,
        blockers=tuple(blockers),
    )
