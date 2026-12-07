"""Deterministic ``ram_patch_ctl`` RAM patch ``.spec`` generator for ``ILCE-6100`` V1.00.

Targets ``ILCE-6100`` V1.00 ``av-cam.bin`` (SHA-256
``58b2118db858f3eb1594ae6cef3f628b7fa3cc6db9173b094565535d48e6ff9e``, ORIL VA base
``0x635C6000``, physical RAM ``PA = VA - 0x60000000``).

All generated ``.spec`` files conform to ``tools/native_camera/ram_patch_ctl.c``
syntax (``ORIL``, ``U16``, ``U32``, ``BYTES``, max 512 sites, < 64 KiB).
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import struct
from typing import List, Literal, Tuple

AVCAM_ORIL_BASE = 0x635C6000
AVCAM_PHYS_BASE = 0x035C6000
AVCAM_PHYS_DELTA = 0x60000000
AVCAM_SIZE = 16_803_048
AVCAM_SHA256 = "58b2118db858f3eb1594ae6cef3f628b7fa3cc6db9173b094565535d48e6ff9e"
ORIL_MAGIC_0 = 0xEA00000A
ORIL_MAGIC_1 = 0x4C49524F
ORIL_VERSION = 0x00000004
ORIL_DATA_VA = 0x644F1000
ORIL_DATA_SZ = 0x000D0798

RAM_PATCH_MAX_SITES = 512
RAM_PATCH_MAX_BYTES = 32
RAM_PATCH_SPEC_BUF_SIZE = 65536

# ILCE-6100 V1.00 VAs for Patch B / Patch B v2 (6K Full-Gate 6000x4000)
FE_REC_0A_VA = 0x63E14F14
FE_REC_19_VA = 0x63E15ED4
FE_BASE_HEIGHT = 3392
FE_SCALE_BASE_20E = 5818

FE_OFFSETS_PLUS_DY: Tuple[int, ...] = (
    0x002, 0x00A, 0x012, 0x016, 0x01E, 0x026, 0x02A, 0x032, 0x03A, 0x03E,
    0x046, 0x04E, 0x082, 0x08A, 0x092, 0x0AA, 0x0B2, 0x0BA, 0x0BE, 0x0C6,
    0x0CE, 0x0FA, 0x108, 0x114, 0x11C, 0x144, 0x14C, 0x154, 0x15C, 0x160,
    0x190, 0x198, 0x1A0, 0x1A8, 0x1B0, 0x1B8, 0x1BC, 0x1C0, 0x1C4, 0x1CC,
    0x1D4, 0x202, 0x206, 0x218, 0x220, 0x228, 0x22C, 0x230, 0x242, 0x3B8,
    0x3C0, 0x3C8, 0x3CC, 0x3E6, 0x3F4, 0x3FC, 0x404, 0x408, 0x40C, 0x426,
    0x432,
)
FE_OFFSETS_PLUS_HALF_DY: Tuple[int, ...] = (0x1E4, 0x1EC)
FE_OFFSETS_PLUS_QUARTER_DY: Tuple[int, ...] = (0x250, 0x254)
FE_OFFSET_SCALED = 0x20E
FE_ALL_OFFSETS: Tuple[int, ...] = (
    FE_OFFSETS_PLUS_DY + FE_OFFSETS_PLUS_HALF_DY + FE_OFFSETS_PLUS_QUARTER_DY + (FE_OFFSET_SCALED,)
)

RCV_DESC_FIELDS: Tuple[Tuple[int, int, str], ...] = (
    (0x63E197D4, 3396, "rcv_a_ysize"),
    (0x63E197E8, 3392, "rcv_a_fe_h"),
    (0x63E19814, 3396, "rcv_b_ysize"),
    (0x63E19818, 3376, "rcv_b_vact"),
    (0x63E1982A, 3392, "rcv_b_fe_h"),
    (0x63E19830, 3447, "rcv_b_vtot"),
)

REGLIST_VA = 0x6454C484
REGLIST_ROW_STRIDE = 20
REGLIST_COL_4K = 11
REGLIST_COL11_Y_ROWS: Tuple[Tuple[int, int, str], ...] = (
    (10, 0x000A, "Y_START_LO"),
    (11, 0x000B, "Y_START_HI"),
    (12, 0x000C, "Y_SIZE_LO"),
    (13, 0x000D, "Y_SIZE_HI"),
)

TIMING_NTSC_VA = 0x63E2588C
TIMING_PAL_VA = 0x63E25A54
TIMING_ROM_STRIDE = 24
SIZE_ROWS_VA = 0x63E24FF0
SIZE_ROWS_STRIDE = 0x4C
SIZE_ROWS_VACTIVE_OFF = 0x3C

RT_T14_VA = 0x64201294
RT_T14_STRIDE = 0x78
RT_T14_H1_OFF = 0x08
RT_T14_V1_OFF = 0x0C
RT_T14_VACTIVE_OFF = 0x50
RT_T14_H2_OFF = 0x68
RT_T14_V2_OFF = 0x6C

SELE_GUARD_VA = 0x639078D4

PATCH_B_DY = 624
PATCH_B_Y_START = 30
PATCH_B_Y_SIZE = 4020
PATCH_B_TIMING_HV = {
    16: ((862, 1740), (731, 2052)),  # Mode 16 (0x1F) 24p
    17: ((827, 1740), (701, 2052)),  # Mode 17 (0x89) 25p
}

# ILCE-6100 V1.00 VAs for Patch A v4 (Anamorphic 3:2 in 1920x1080 via Mode 10 drive_key=0x44)
PATCH_A_DRIVE_KEY_SITES: Tuple[Tuple[int, int, str], ...] = (
    (0x63909E78, 0x2007, "GetInfo_MainLsi 24p HD drive_key A 0x07 -> 0x44"),
    (0x63909E8C, 0x2007, "GetInfo_MainLsi 24p HD drive_key B 0x07 -> 0x44"),
    (0x63909ED0, 0x2007, "GetInfo_MainLsi 24p HD drive_key fallback 0x07 -> 0x44"),
    (0x63909F6C, 0x2005, "GetInfo_MainLsi 25p HD drive_key A 0x05 -> 0x44"),
    (0x63909F80, 0x2005, "GetInfo_MainLsi 25p HD drive_key B 0x05 -> 0x44"),
    (0x6390A002, 0x2005, "GetInfo_MainLsi 25p HD drive_key C 0x05 -> 0x44"),
    (0x63D4DAFE, 0x2005, "GetInfo_MainLsi 30p/60p HD drive_key A 0x05 -> 0x44"),
    (0x63D4DB12, 0x2005, "GetInfo_MainLsi 30p/60p HD drive_key B 0x05 -> 0x44"),
    (0x63D4DB2E, 0x2005, "GetInfo_MainLsi 30p/60p HD drive_key fallback 0x05 -> 0x44"),
)
EXL_CALC_CROP_ASPECT_CALLER_SITES: Tuple[Tuple[int, str], ...] = (
    (0x6376F41E, "0x6376F238 -> ExlHelper_CalcCrop movs r1, #1 -> #0 (3:2)"),
    (0x63CE28F6, "0x63CE27E2 -> ExlHelper_CalcCrop movs r1, #1 -> #0 (3:2)"),
)
CAMCORE_0X44_BASE_VA = 0x63E14494
CAMCORE_0X44_STOCK_3C_50 = struct.pack("<10H", 1616, 1192, 0, 0, 1616, 1192, 6, 2, 1600, 1188)
CAMCORE_0X44_STOCK_6C_80_94 = struct.pack("<10H", 1632, 1192, 8, 0, 1616, 1192, 14, 2, 1600, 1188)
CAMCORE_0X44_STOCK_D0 = struct.pack("<8H", 1600, 1188, 400, 297, 0, 0, 400, 297)
CAMCORE_0X44_UNCROP_3C_50 = struct.pack("<10H", 2008, 1336, 0, 0, 2008, 1336, 4, 2, 1996, 1332)
CAMCORE_0X44_UNCROP_6C_80_94 = struct.pack("<10H", 2024, 1336, 8, 0, 2008, 1336, 12, 2, 1996, 1332)
CAMCORE_0X44_UNCROP_D0 = struct.pack("<8H", 1996, 1332, 499, 333, 0, 0, 499, 333)
CAMCORE_0X44_MAX_IN_VA = 0x63E14724
CAMCORE_0X44_ASPECT_VA = 0x63E14784
CAMCORE_OUTPUT_ASPECT_OFF = 0x2F0

SiteKind = Literal["U16", "U32", "BYTES"]


@dataclass(frozen=True)
class PatchSite:
    """Single ``ram_patch_ctl`` patch directive."""

    group: str
    kind: SiteKind
    va: int
    stock: bytes
    patched: bytes
    note: str = ""
    is_bss: bool = False

    @property
    def pa(self) -> int:
        return self.va - AVCAM_PHYS_DELTA

    @property
    def file_offset(self) -> int:
        return self.va - AVCAM_ORIL_BASE

    def format_directive(self) -> str:
        if self.kind == "U16":
            st = struct.unpack("<H", self.stock)[0]
            pt = struct.unpack("<H", self.patched)[0]
            return f"U16 0x{self.pa:08x} 0x{st:04x} 0x{pt:04x}"
        if self.kind == "U32":
            st = struct.unpack("<I", self.stock)[0]
            pt = struct.unpack("<I", self.patched)[0]
            return f"U32 0x{self.pa:08x} 0x{st:08x} 0x{pt:08x}"
        return f"BYTES 0x{self.pa:08x} {self.stock.hex()} {self.patched.hex()}"


@dataclass(frozen=True)
class PatchSpec:
    """Complete declarative ``ram_patch_ctl`` patch specification."""

    name: str
    description: str
    oril_pa: int
    oril_data_va: int
    oril_data_sz: int
    sites: Tuple[PatchSite, ...]


def verify_oril_a6100(image: bytes) -> None:
    """Fail closed unless ``image`` is the exact ILCE-6100 V1.00 ``av-cam.bin``."""
    if len(image) != AVCAM_SIZE:
        raise ValueError(f"Expected {AVCAM_SIZE} bytes, got {len(image)}")
    sha = hashlib.sha256(image).hexdigest()
    if sha != AVCAM_SHA256:
        raise ValueError(f"SHA-256 mismatch: {sha} != {AVCAM_SHA256}")
    m0, m1, ver = struct.unpack_from("<3I", image, 0)
    data_va, data_sz = struct.unpack_from("<2I", image, 0xB8)
    if (m0, m1, ver, data_va, data_sz) != (ORIL_MAGIC_0, ORIL_MAGIC_1, ORIL_VERSION, ORIL_DATA_VA, ORIL_DATA_SZ):
        raise ValueError(f"ORIL header mismatch: {(m0, m1, ver, data_va, data_sz)}")


def _compute_fe_value(offset: int, stock_val: int, dy: int) -> int:
    if offset in FE_OFFSETS_PLUS_DY:
        return stock_val + dy
    if offset in FE_OFFSETS_PLUS_HALF_DY:
        return stock_val + (dy // 2)
    if offset in FE_OFFSETS_PLUS_QUARTER_DY:
        return stock_val + (dy // 4)
    if offset == FE_OFFSET_SCALED:
        return round(FE_SCALE_BASE_20E * (FE_BASE_HEIGHT + dy) / FE_BASE_HEIGHT)
    raise KeyError(f"Unsupported FE offset {offset:#x}")


def _reglist_col_va(row_idx: int, col: int) -> int:
    return REGLIST_VA + row_idx * REGLIST_ROW_STRIDE + 4 + col


def build_patch_b_spec(image: bytes, *, include_bss: bool = True) -> PatchSpec:
    """Build Patch B (6K Full-Gate ``6000x4000``) ``ram_patch_ctl`` spec for ``ILCE-6100``."""
    verify_oril_a6100(image)
    sites: List[PatchSite] = []

    sites.append(
        PatchSite(
            group="imx284_reglist",
            kind="BYTES",
            va=_reglist_col_va(1, REGLIST_COL_4K),
            stock=bytes([0x41]),
            patched=bytes([0x40]),
            note="col 11 row 1 reg 0x0001: 0x41 (16:9 clamp) -> 0x40 (full-gate 3:2)",
        )
    )

    y_old = {0x000A: 342 & 0xFF, 0x000B: 342 >> 8, 0x000C: 3396 & 0xFF, 0x000D: 3396 >> 8}
    y_new = {
        0x000A: PATCH_B_Y_START & 0xFF,
        0x000B: PATCH_B_Y_START >> 8,
        0x000C: PATCH_B_Y_SIZE & 0xFF,
        0x000D: PATCH_B_Y_SIZE >> 8,
    }
    for row_idx, reg_id, label in REGLIST_COL11_Y_ROWS:
        sites.append(
            PatchSite(
                group="imx284_reglist",
                kind="BYTES",
                va=_reglist_col_va(row_idx, REGLIST_COL_4K),
                stock=bytes([y_old[reg_id]]),
                patched=bytes([y_new[reg_id]]),
                note=f"col 11 row {row_idx} reg {reg_id:#06x} {label}",
            )
        )

    for rec_name, rec_va in (("fe_rec_0a", FE_REC_0A_VA), ("fe_rec_19", FE_REC_19_VA)):
        base_off = rec_va - AVCAM_ORIL_BASE
        for off in FE_ALL_OFFSETS:
            stock_val = struct.unpack_from("<H", image, base_off + off)[0]
            new_val = _compute_fe_value(off, stock_val, PATCH_B_DY)
            sites.append(
                PatchSite(
                    group=rec_name,
                    kind="U16",
                    va=rec_va + off,
                    stock=struct.pack("<H", stock_val),
                    patched=struct.pack("<H", new_val),
                    note=f"{rec_name}+0x{off:03x}: {stock_val} -> {new_val}",
                )
            )

    for mode_idx in (16, 17):
        sites.append(
            PatchSite(
                group="size_rows",
                kind="U32",
                va=SIZE_ROWS_VA + mode_idx * SIZE_ROWS_STRIDE + SIZE_ROWS_VACTIVE_OFF,
                stock=struct.pack("<I", 3376),
                patched=struct.pack("<I", 4000),
                note=f"size_rows[{mode_idx}]+0x3C v_active: 3376 -> 4000",
            )
        )

    for va, stock_val, label in RCV_DESC_FIELDS:
        sites.append(
            PatchSite(
                group="rcv_desc",
                kind="U16",
                va=va,
                stock=struct.pack("<H", stock_val),
                patched=struct.pack("<H", stock_val + PATCH_B_DY),
                note=f"{label}: {stock_val} -> {stock_val + PATCH_B_DY}",
            )
        )

    for tv_name, table_va in (("timing_ntsc", TIMING_NTSC_VA), ("timing_pal", TIMING_PAL_VA)):
        for mode_idx in (16, 17):
            (h0, v0), (h1, v1) = PATCH_B_TIMING_HV[mode_idx]
            row_va = table_va + mode_idx * TIMING_ROM_STRIDE
            for slot_off, slot_name in ((0x00, "hv1"), (0x0C, "hv2")):
                sites.append(
                    PatchSite(
                        group=tv_name,
                        kind="U32",
                        va=row_va + slot_off,
                        stock=struct.pack("<I", h0),
                        patched=struct.pack("<I", h1),
                        note=f"{tv_name}[{mode_idx}] {slot_name}.h: {h0} -> {h1}",
                    )
                )
                sites.append(
                    PatchSite(
                        group=tv_name,
                        kind="U32",
                        va=row_va + slot_off + 4,
                        stock=struct.pack("<I", v0),
                        patched=struct.pack("<I", v1),
                        note=f"{tv_name}[{mode_idx}] {slot_name}.v: {v0} -> {v1}",
                    )
                )

    sites.append(
        PatchSite(
            group="s_ele_guard",
            kind="U16",
            va=SELE_GUARD_VA,
            stock=struct.pack("<H", 0x603F),
            patched=struct.pack("<H", 0xBF00),
            note="S-Ele Refresh fault guard: 0x603F -> 0xBF00 (NOP)",
        )
    )

    if include_bss:
        for mode_idx in (16, 17):
            (h0, v0), (h1, v1) = PATCH_B_TIMING_HV[mode_idx]
            entry_va = RT_T14_VA + mode_idx * RT_T14_STRIDE
            for h_off, v_off, label in (
                (RT_T14_H1_OFF, RT_T14_V1_OFF, "hv1"),
                (RT_T14_H2_OFF, RT_T14_V2_OFF, "hv2"),
            ):
                sites.append(
                    PatchSite(
                        group="rt_t14_bss",
                        kind="U32",
                        va=entry_va + h_off,
                        stock=struct.pack("<I", h0),
                        patched=struct.pack("<I", h1),
                        note=f"rt_t14[{mode_idx}] {label}.h: {h0} -> {h1}",
                        is_bss=True,
                    )
                )
                sites.append(
                    PatchSite(
                        group="rt_t14_bss",
                        kind="U32",
                        va=entry_va + v_off,
                        stock=struct.pack("<I", v0),
                        patched=struct.pack("<I", v1),
                        note=f"rt_t14[{mode_idx}] {label}.v: {v0} -> {v1}",
                        is_bss=True,
                    )
                )
            sites.append(
                PatchSite(
                    group="rt_t14_bss",
                    kind="U32",
                    va=entry_va + RT_T14_VACTIVE_OFF,
                    stock=struct.pack("<I", 3376),
                    patched=struct.pack("<I", 4000),
                    note=f"rt_t14[{mode_idx}]+0x50 v_active: 3376 -> 4000",
                    is_bss=True,
                )
            )

    spec = PatchSpec(
        name="patch_b_6k_full_gate_a6100",
        description="ILCE-6100 Patch B: 6K Full-Gate 6000x4000",
        oril_pa=AVCAM_PHYS_BASE,
        oril_data_va=ORIL_DATA_VA,
        oril_data_sz=ORIL_DATA_SZ,
        sites=tuple(sites),
    )
    verify_spec_against_image(spec, image)
    return spec


def build_patch_b_v2_spec(image: bytes, *, include_bss: bool = True) -> PatchSpec:
    """Build Patch B v2 (6K Full-Gate ``6000x4000`` with ``3:2`` ``v_step`` aspect unlock)."""
    v1_spec = build_patch_b_spec(image, include_bss=include_bss)
    sites: List[PatchSite] = list(v1_spec.sites)

    for va, note in EXL_CALC_CROP_ASPECT_CALLER_SITES:
        sites.append(
            PatchSite(
                group="exl_calc_crop_aspect",
                kind="U16",
                va=va,
                stock=struct.pack("<H", 0x2101),
                patched=struct.pack("<H", 0x2100),
                note=note,
            )
        )

    for rec_name, rec_va in (("fe_rec_0a", FE_REC_0A_VA), ("fe_rec_19", FE_REC_19_VA)):
        sites.append(
            PatchSite(
                group="camcore_4k_output_aspect",
                kind="U32",
                va=rec_va + CAMCORE_OUTPUT_ASPECT_OFF,
                stock=struct.pack("<I", 1),
                patched=struct.pack("<I", 0),
                note=f"{rec_name}+0x2F0 output_aspect: 1 (16:9) -> 0 (3:2)",
            )
        )

    spec = PatchSpec(
        name="patch_b_v2_6k_full_gate_a6100",
        description="ILCE-6100 Patch B v2: 6K Full-Gate 6000x4000 -> 3840x2160 with 3:2 output_aspect",
        oril_pa=AVCAM_PHYS_BASE,
        oril_data_va=ORIL_DATA_VA,
        oril_data_sz=ORIL_DATA_SZ,
        sites=tuple(sites),
    )
    verify_spec_against_image(spec, image)
    return spec


def build_patch_a_spec(image: bytes, *, include_bss: bool = True) -> PatchSpec:
    """Build Patch A v4 (Anamorphic 3:2 in ``1920x1080`` via Mode 10) spec for ``ILCE-6100``."""
    verify_oril_a6100(image)
    sites: List[PatchSite] = []

    for va, stock_u16, note in PATCH_A_DRIVE_KEY_SITES:
        sites.append(
            PatchSite(
                group="hd_drive_key_mode10",
                kind="U16",
                va=va,
                stock=struct.pack("<H", stock_u16),
                patched=struct.pack("<H", 0x2044),
                note=note,
            )
        )

    for va, note in EXL_CALC_CROP_ASPECT_CALLER_SITES:
        sites.append(
            PatchSite(
                group="exl_calc_crop_aspect",
                kind="U16",
                va=va,
                stock=struct.pack("<H", 0x2101),
                patched=struct.pack("<H", 0x2100),
                note=note,
            )
        )

    for off, stock_bytes, patched_bytes, label in (
        (0x3C, CAMCORE_0X44_STOCK_3C_50, CAMCORE_0X44_UNCROP_3C_50, "+0x3C uncrop 1600x1188 -> 1996x1332"),
        (0x50, CAMCORE_0X44_STOCK_3C_50, CAMCORE_0X44_UNCROP_3C_50, "+0x50 uncrop 1600x1188 -> 1996x1332"),
        (0x6C, CAMCORE_0X44_STOCK_6C_80_94, CAMCORE_0X44_UNCROP_6C_80_94, "+0x6C uncrop 1600x1188 -> 1996x1332"),
        (0x80, CAMCORE_0X44_STOCK_6C_80_94, CAMCORE_0X44_UNCROP_6C_80_94, "+0x80 raw_cut uncrop 1600x1188 -> 1996x1332"),
        (0x94, CAMCORE_0X44_STOCK_6C_80_94, CAMCORE_0X44_UNCROP_6C_80_94, "+0x94 uncrop 1600x1188 -> 1996x1332"),
        (0xD0, CAMCORE_0X44_STOCK_D0, CAMCORE_0X44_UNCROP_D0, "+0xD0..+0xDC uncrop 1600x1188 -> 1996x1332"),
    ):
        sites.append(
            PatchSite(
                group="camcore_mode10_uncrop",
                kind="BYTES",
                va=CAMCORE_0X44_BASE_VA + off,
                stock=stock_bytes,
                patched=patched_bytes,
                note=f"CamCore 0x44 {label}",
            )
        )

    sites.append(
        PatchSite(
            group="camcore_mode10_uncrop",
            kind="U32",
            va=CAMCORE_0X44_MAX_IN_VA,
            stock=struct.pack("<HH", 1195, 1591),
            patched=struct.pack("<HH", 1339, 1983),
            note="CamCore 0x44 max_in (1195,1591) -> (1339,1983)",
        )
    )
    sites.append(
        PatchSite(
            group="camcore_mode10_uncrop",
            kind="U32",
            va=CAMCORE_0X44_ASPECT_VA,
            stock=struct.pack("<I", 1),
            patched=struct.pack("<I", 0),
            note="CamCore 0x44 default output_aspect 1 (16:9) -> 0 (3:2)",
        )
    )
    for off, stock_u16, patched_u16, label in (
        (0x208, 1616, 2008, "+0x208 tail w 1616 -> 2008"),
        (0x20A, 1192, 1336, "+0x20A tail h 1192 -> 1336"),
        (0x230, 1195, 1339, "+0x230 tail h 1195 -> 1339"),
        (0x242, 1192, 1336, "+0x242 tail h 1192 -> 1336"),
        (0x25A, 1616, 2008, "+0x25A tail w 1616 -> 2008"),
        (0x288, 1196, 1340, "+0x288 tail h 1196 -> 1340"),
        (0x28C, 1195, 1339, "+0x28C tail h 1195 -> 1339"),
        (0x2A2, 1188, 1332, "+0x2A2 tail h 1188 -> 1332"),
        (0x2B8, 1616, 2008, "+0x2B8 tail w 1616 -> 2008"),
        (0x2BA, 1192, 1336, "+0x2BA tail h 1192 -> 1336"),
    ):
        sites.append(
            PatchSite(
                group="camcore_mode10_uncrop_tail",
                kind="U16",
                va=CAMCORE_0X44_BASE_VA + off,
                stock=struct.pack("<H", stock_u16),
                patched=struct.pack("<H", patched_u16),
                note=f"CamCore 0x44 {label}",
            )
        )

    mode10_ntsc_va = TIMING_NTSC_VA + 10 * TIMING_ROM_STRIDE
    for off, label in ((0x04, "v1"), (0x10, "v2")):
        sites.append(
            PatchSite(
                group="mode10_24p_timing_ntsc",
                kind="U32",
                va=mode10_ntsc_va + off,
                stock=struct.pack("<I", 1820),
                patched=struct.pack("<I", 2275),
                note=f"TIMING_NTSC[10] {label} 1820 -> 2275 (24p)",
            )
        )
    # The 25p drive keys also select Mode 10, so PAL needs its own timing (same values as open_gate.c).
    mode10_pal_va = TIMING_PAL_VA + 10 * TIMING_ROM_STRIDE
    for off, stock_u32, patched_u32, label in (
        (0x00, 660, 600, "h1"),
        (0x04, 2180, 2400, "v1"),
        (0x0C, 660, 600, "h2"),
        (0x10, 2180, 2400, "v2"),
    ):
        sites.append(
            PatchSite(
                group="mode10_25p_timing_pal",
                kind="U32",
                va=mode10_pal_va + off,
                stock=struct.pack("<I", stock_u32),
                patched=struct.pack("<I", patched_u32),
                note=f"TIMING_PAL[10] {label} {stock_u32} -> {patched_u32} (25p)",
            )
        )
    if include_bss:
        mode10_t14_va = RT_T14_VA + 10 * RT_T14_STRIDE
        for off, label in ((RT_T14_V1_OFF, "v1"), (RT_T14_V2_OFF, "v2")):
            sites.append(
                PatchSite(
                    group="mode10_24p_rt_t14_bss",
                    kind="U32",
                    va=mode10_t14_va + off,
                    stock=struct.pack("<I", 1820),
                    patched=struct.pack("<I", 2275),
                    is_bss=True,
                    note=f"live .bss rt_t14[10] {label} 1820 -> 2275 (24p)",
                )
            )

    sites.append(
        PatchSite(
            group="s_ele_guard",
            kind="U16",
            va=SELE_GUARD_VA,
            stock=struct.pack("<H", 0x603F),
            patched=struct.pack("<H", 0xBF00),
            note="NOP S-Ele deliberate null-deref",
        )
    )

    for row, stock_b, patched_b, label in (
        (10, 0x6A, 0x1E, "Y_START_LO 106 -> 30"),
        (12, 0x6C, 0x44, "Y_SIZE_LO 1132 -> 1348"),
        (13, 0x04, 0x05, "Y_SIZE_HI 1132 -> 1348"),
    ):
        sites.append(
            PatchSite(
                group="imx284_reglist_col12",
                kind="BYTES",
                va=REGLIST_VA + row * REGLIST_ROW_STRIDE + 4 + 12,
                stock=bytes([stock_b]),
                patched=bytes([patched_b]),
                note=f"IMX284 col 12 row {row} {label}",
            )
        )

    spec = PatchSpec(
        name="patch_a_anamorphic_hd_3to2_a6100",
        description="ILCE-6100 Patch A v4: Anamorphic 3:2 in 1920x1080 via Mode 10",
        oril_pa=AVCAM_PHYS_BASE,
        oril_data_va=ORIL_DATA_VA,
        oril_data_sz=ORIL_DATA_SZ,
        sites=tuple(sites),
    )
    verify_spec_against_image(spec, image)
    return spec


def verify_spec_against_image(spec: PatchSpec, image: bytes) -> None:
    """Verify every site's alignment, page bounds, and stock bytes against ``ILCE-6100`` ``av-cam.bin``."""
    verify_oril_a6100(image)
    if len(spec.sites) > RAM_PATCH_MAX_SITES:
        raise ValueError(f"Spec has {len(spec.sites)} sites > MAX_SITES ({RAM_PATCH_MAX_SITES})")

    for idx, site in enumerate(spec.sites):
        n = len(site.stock)
        if n != len(site.patched) or n == 0 or n > RAM_PATCH_MAX_BYTES:
            raise ValueError(f"Site {idx} ({site.note}) invalid length {n}")
        if site.kind == "U16" and (site.pa & 1 or n != 2):
            raise ValueError(f"Site {idx} U16 alignment/len error at PA 0x{site.pa:08x}")
        if site.kind == "U32" and (site.pa & 3 or n != 4):
            raise ValueError(f"Site {idx} U32 alignment/len error at PA 0x{site.pa:08x}")
        if (site.pa & 0xFFF) + n > 4096:
            raise ValueError(f"Site {idx} crosses 4 KiB page boundary at PA 0x{site.pa:08x}")
        if site.is_bss:
            continue
        off = site.file_offset
        if off < 0 or off + n > len(image):
            raise ValueError(f"Site {idx} out of image bounds at offset {off:#x}")
        actual = image[off : off + n]
        if actual != site.stock:
            raise ValueError(
                f"Site {idx} ({site.note}) stock mismatch at PA 0x{site.pa:08x}: "
                f"expected {site.stock.hex()}, got {actual.hex()}"
            )


def format_spec(spec: PatchSpec) -> str:
    """Render a ``PatchSpec`` as a ``ram_patch_ctl`` ``.spec`` text document."""
    lines = [
        f"# {spec.name}",
        f"# {spec.description}",
        f"ORIL 0x{spec.oril_pa:08x} 0x{spec.oril_data_va:08x} 0x{spec.oril_data_sz:08x}",
    ]
    for site in spec.sites:
        lines.append(site.format_directive())
    text = "\n".join(lines) + "\n"
    if len(text.encode("utf-8")) >= RAM_PATCH_SPEC_BUF_SIZE:
        raise ValueError(f"Formatted spec exceeds {RAM_PATCH_SPEC_BUF_SIZE} bytes")
    return text
