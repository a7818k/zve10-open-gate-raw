"""Deterministic ``ram_patch_ctl`` RAM patch ``.spec`` generator and stock-byte verifier.

Targets physical camera ``ILCE-6400`` 2.00 ``av-cam.bin`` (SHA-256
``dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209``, ORIL VA base
``0x635C6000``, physical RAM ``PA = VA - 0x60000000``).

All generated ``.spec`` files conform to ``tools/native_camera/ram_patch_ctl.c``
syntax (``ORIL``, ``U16``, ``U32``, ``BYTES``, max 512 sites, < 64 KiB).
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import struct
import subprocess
from typing import Iterable, List, Literal, Optional, Sequence, Tuple

from project_paths import PROJECT_ROOT
from src.a6400.avcam import og_sensor_mode_state as sms

AVCAM_ORIL_BASE = 0x635C6000
AVCAM_PHYS_BASE = 0x035C6000
AVCAM_PHYS_DELTA = 0x60000000
AVCAM_SIZE = 16_803_048
AVCAM_SHA256 = "dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209"
ORIL_MAGIC_0 = 0xEA00000A
ORIL_MAGIC_1 = 0x4C49524F
ORIL_VERSION = 0x00000004
ORIL_DATA_VA = 0x644F1000
ORIL_DATA_SZ = 0x000D0798

RAM_PATCH_MAX_SITES = 512
RAM_PATCH_MAX_BYTES = 32
RAM_PATCH_SPEC_BUF_SIZE = 65536

# dd8f8d0c VAs for Patch B (6K Full-Gate 6000x4000)
FE_REC_0A_VA = 0x63E14E94
FE_REC_19_VA = 0x63E15E54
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
    (0x63E19754, 3396, "rcv_a_ysize"),
    (0x63E19768, 3392, "rcv_a_fe_h"),
    (0x63E19794, 3396, "rcv_b_ysize"),
    (0x63E19798, 3376, "rcv_b_vact"),
    (0x63E197AA, 3392, "rcv_b_fe_h"),
    (0x63E197B0, 3447, "rcv_b_vtot"),
)

REGLIST_VA = sms.ADDRESS_PINS["table_reglist_1"].va_dd8f8d0c
REGLIST_ROW_STRIDE = sms.REGLIST_ROW_STRIDE
REGLIST_COL_4K = 11
REGLIST_COL11_Y_ROWS: Tuple[Tuple[int, int, str], ...] = (
    (10, 0x000A, "Y_START_LO"),
    (11, 0x000B, "Y_START_HI"),
    (12, 0x000C, "Y_SIZE_LO"),
    (13, 0x000D, "Y_SIZE_HI"),
)

TIMING_NTSC_VA = sms.ADDRESS_PINS["table_timing_ntsc"].va_dd8f8d0c
TIMING_PAL_VA = sms.ADDRESS_PINS["table_timing_pal"].va_dd8f8d0c
TIMING_ROM_STRIDE = 24
SIZE_ROWS_VA = sms.ADDRESS_PINS["table_size_rows"].va_dd8f8d0c
SIZE_ROWS_STRIDE = 0x4C
SIZE_ROWS_VACTIVE_OFF = 0x3C

RT_T14_VA = sms.BSS_INDICATORS["rt_t14"].va_dd8f8d0c
RT_T14_STRIDE = 0x78
RT_T14_H1_OFF = 0x08
RT_T14_V1_OFF = 0x0C
RT_T14_VACTIVE_OFF = 0x50
RT_T14_H2_OFF = 0x68
RT_T14_V2_OFF = 0x6C

SELE_GUARD_VA = sms.ADDRESS_PINS["s_ele_refresh_guard"].va_dd8f8d0c  # 0x63907870

PATCH_B_DY = 624
PATCH_B_Y_START = 30
PATCH_B_Y_SIZE = 4020
PATCH_B_TIMING_HV = {
    16: ((862, 1740), (731, 2052)),  # Mode 16 (0x1F) 24p
    17: ((827, 1740), (701, 2052)),  # Mode 17 (0x89) 25p
}

# dd8f8d0c VAs for Patch A (Anamorphic 3:2 in 1920x1080 via Mode 10 drive_key=0x44)
PATCH_A_DRIVE_KEY_SITES: Tuple[Tuple[int, int, str], ...] = (
    (0x63909E1C, 0x2007, "GetInfo_MainLsi 24p HD drive_key A 0x07 -> 0x44"),
    (0x63909E30, 0x2007, "GetInfo_MainLsi 24p HD drive_key B 0x07 -> 0x44"),
    (0x63909E74, 0x2007, "GetInfo_MainLsi 24p HD drive_key fallback 0x07 -> 0x44"),
    (0x63909F10, 0x2005, "GetInfo_MainLsi 25p HD drive_key A 0x05 -> 0x44"),
    (0x63909F24, 0x2005, "GetInfo_MainLsi 25p HD drive_key B 0x05 -> 0x44"),
    (0x63909FA6, 0x2005, "GetInfo_MainLsi 25p HD drive_key C 0x05 -> 0x44"),
    (0x63D4DA98, 0x2005, "GetInfo_MainLsi 30p/60p HD drive_key A 0x05 -> 0x44"),
    (0x63D4DAAC, 0x2005, "GetInfo_MainLsi 30p/60p HD drive_key B 0x05 -> 0x44"),
    (0x63D4DAC8, 0x2005, "GetInfo_MainLsi 30p/60p HD drive_key fallback 0x05 -> 0x44"),
)
PATCH_A_ASPECT_CALLER_SITES: Tuple[Tuple[int, str], ...] = (
    (0x6376F4F2, "0x6376F30C -> ExlHelper_CalcCrop movs r1, #1 -> #0 (3:2)"),
    (0x63CE28AE, "0x63CE279A -> ExlHelper_CalcCrop movs r1, #1 -> #0 (3:2)"),
)
CAMCORE_0X44_BASE_VA = 0x63E14414
CAMCORE_0X44_STOCK_3C_50 = struct.pack("<10H", 1616, 1192, 0, 0, 1616, 1192, 6, 2, 1600, 1188)
CAMCORE_0X44_STOCK_6C_80_94 = struct.pack("<10H", 1632, 1192, 8, 0, 1616, 1192, 14, 2, 1600, 1188)
CAMCORE_0X44_STOCK_D0 = struct.pack("<8H", 1600, 1188, 400, 297, 0, 0, 400, 297)
CAMCORE_0X44_UNCROP_3C_50 = struct.pack("<10H", 2008, 1336, 0, 0, 2008, 1336, 4, 2, 1996, 1332)
CAMCORE_0X44_UNCROP_6C_80_94 = struct.pack("<10H", 2024, 1336, 8, 0, 2008, 1336, 12, 2, 1996, 1332)
CAMCORE_0X44_UNCROP_D0 = struct.pack("<8H", 1996, 1332, 499, 333, 0, 0, 499, 333)
CAMCORE_0X44_MAX_IN_VA = 0x63E146A4
CAMCORE_0X44_ASPECT_VA = 0x63E14704
CAMCORE_OUTPUT_ASPECT_OFF = 0x2F0
EXL_CALC_CROP_ASPECT_CALLER_SITES = PATCH_A_ASPECT_CALLER_SITES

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
        """Render as a ``ram_patch_ctl`` directive line."""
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


def resolve_dd8f8d0c_path() -> Path:
    """Locate ``artifacts/hardware/av-cam-camera-original.bin`` across main or worktree checkouts."""
    env_path = os.environ.get("A6400_AVCAM_DD8F8D0C")
    if env_path:
        p = Path(env_path)
        if p.is_file():
            return p

    rel = Path("artifacts") / "hardware" / "av-cam-camera-original.bin"
    direct = PROJECT_ROOT / rel
    if direct.is_file():
        return direct

    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--git-common-dir"],
            cwd=str(PROJECT_ROOT),
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        if out:
            common = Path(out)
            if not common.is_absolute():
                common = (PROJECT_ROOT / common).resolve()
            candidate = common.parent / rel
            if candidate.is_file():
                return candidate
    except (OSError, subprocess.CalledProcessError):
        pass

    raise FileNotFoundError(f"Could not locate {rel} (set A6400_AVCAM_DD8F8D0C if outside repo)")


def verify_oril_dd8f8d0c(image: bytes) -> None:
    """Verify ``image`` matches ``dd8f8d0c...`` and its ORIL header identity."""
    if len(image) != AVCAM_SIZE:
        raise ValueError(f"Unexpected av-cam.bin size: {len(image)} != {AVCAM_SIZE}")
    digest = hashlib.sha256(image).hexdigest()
    if digest != AVCAM_SHA256:
        raise ValueError(f"SHA-256 mismatch: {digest} != {AVCAM_SHA256}")
    m0, m1, ver = struct.unpack_from("<III", image, 0x00)
    if (m0, m1, ver) != (ORIL_MAGIC_0, ORIL_MAGIC_1, ORIL_VERSION):
        raise ValueError(f"Unexpected ORIL header: ({m0:#x}, {m1:#x}, {ver:#x})")
    _zero, data_va, data_sz = struct.unpack_from("<III", image, 0xB4)
    if (data_va, data_sz) != (ORIL_DATA_VA, ORIL_DATA_SZ):
        raise ValueError(f"Unexpected ORIL data identity: ({data_va:#x}, {data_sz:#x})")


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
    """Build Patch B (6K Full-Gate ``6000x4000``) ``ram_patch_ctl`` spec for ``dd8f8d0c``."""
    verify_oril_dd8f8d0c(image)
    sites: List[PatchSite] = []

    # 1. IMX284 col 11 reg 0x0001: 0x41 -> 0x40 (clear 16:9 vertical window clamp)
    reg01_va = _reglist_col_va(1, REGLIST_COL_4K)
    sites.append(
        PatchSite(
            group="imx284_reglist",
            kind="BYTES",
            va=reg01_va,
            stock=bytes([0x41]),
            patched=bytes([0x40]),
            note="col 11 row 1 reg 0x0001: 0x41 (16:9 clamp) -> 0x40 (full-gate 3:2)",
        )
    )

    # 2. IMX284 col 11 rows 10..13: Y_START=30 (0x001E), Y_SIZE=4020 (0x0FB4)
    y_old = {
        0x000A: 342 & 0xFF,
        0x000B: (342 >> 8) & 0xFF,
        0x000C: 3396 & 0xFF,
        0x000D: (3396 >> 8) & 0xFF,
    }
    y_new = {
        0x000A: PATCH_B_Y_START & 0xFF,
        0x000B: (PATCH_B_Y_START >> 8) & 0xFF,
        0x000C: PATCH_B_Y_SIZE & 0xFF,
        0x000D: (PATCH_B_Y_SIZE >> 8) & 0xFF,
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

    # 3. FE[6] (fe_rec_0a) and FE[9] (fe_rec_19) 66 vertical offsets each (+624 -> 4016 active)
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

    # 4. size_rows[16, 17]+0x3C v_active: 3376 -> 4000
    for mode_idx in (16, 17):
        va = SIZE_ROWS_VA + mode_idx * SIZE_ROWS_STRIDE + SIZE_ROWS_VACTIVE_OFF
        sites.append(
            PatchSite(
                group="size_rows",
                kind="U32",
                va=va,
                stock=struct.pack("<I", 3376),
                patched=struct.pack("<I", 4000),
                note=f"size_rows[{mode_idx}]+0x3C v_active: 3376 -> 4000",
            )
        )

    # 5. rcv_desc (6 halfwords +624)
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

    # 6. Lockstep timing in TIMING_NTSC and TIMING_PAL (hv1 and hv2 for modes 16, 17)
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

    # 7. S-Ele crash guard at 0x63907870: str r7, [r7] (0x603F) -> nop (0xBF00)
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

    # 8. Live .bss rt_t14[16, 17] (populated at boot by 0x63CF0018)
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
        name="patch_b_6k_full_gate",
        description="Patch B: 6K Full-Gate 6000x4000 (reg 0x0001 0x41->0x40, Y_START=30, Y_SIZE=4020, FE+624, rcv_desc+624, lockstep timing, S-Ele guard)",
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

    # 9. ExlHelper_CalcCrop callers: movs r1, #1 (16:9) -> movs r1, #0 (3:2)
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

    # 10. FE[6] (fe_rec_0a) and FE[9] (fe_rec_19) +0x2F0 (+0x108+0x1E8) output_aspect: 1 -> 0 (3:2)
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
        name="patch_b_v2_6k_full_gate",
        description=(
            "Patch B v2: 6K Full-Gate 6000x4000 -> 3840x2160 with 3:2 output_aspect "
            "(172 v1 sites + 4 ExlHelper_CalcCrop/FE output_aspect sites for ~1.185x v_step)"
        ),
        oril_pa=AVCAM_PHYS_BASE,
        oril_data_va=ORIL_DATA_VA,
        oril_data_sz=ORIL_DATA_SZ,
        sites=tuple(sites),
    )
    verify_spec_against_image(spec, image)
    return spec


def build_patch_a_spec(image: bytes, *, include_bss: bool = True) -> PatchSpec:
    """Build Patch A (Anamorphic 3:2 in ``1920x1080`` via Mode 10) ``ram_patch_ctl`` spec."""
    verify_oril_dd8f8d0c(image)
    sites: List[PatchSite] = []

    # 1. GetInfo_MainLsi HD movie drive_key -> 0x44 (Mode 10, 1996x1332, reg 0x0001=0x40)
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

    # 2. ExlHelper_CalcCrop callers: hardcoded movs r1, #1 (16:9) -> movs r1, #0 (3:2)
    for va, note in PATCH_A_ASPECT_CALLER_SITES:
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

    # 3. CamCore drive_key=0x44 descriptor (0x63E14414): uncrop 1600x1188 -> 1996x1332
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
            note="CamCore 0x44 +0x108+0x164+0x24 max_in (1195,1591) -> (1339,1983)",
        )
    )
    sites.append(
        PatchSite(
            group="camcore_mode10_uncrop",
            kind="U32",
            va=CAMCORE_0X44_ASPECT_VA,
            stock=struct.pack("<I", 1),
            patched=struct.pack("<I", 0),
            note="CamCore 0x44 +0x108+0x1E8 default output_aspect 1 (16:9) -> 0 (3:2)",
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

    # 4. Mode 10 24p lockstep NTSC timing (VMAX 1820 -> 2275, 29.97p -> 23.976p)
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

    # 5. S-Ele crash guard (0x63907870: str r7, [r7] -> nop)
    sites.append(
        PatchSite(
            group="s_ele_guard",
            kind="U16",
            va=SELE_GUARD_VA,
            stock=struct.pack("<H", 0x603F),
            patched=struct.pack("<H", 0xBF00),
            note="NOP S-Ele deliberate null-deref at 0x63907870",
        )
    )

    # 6. IMX284 REGLIST_1 col 12 (Mode 10): Y_START 106 -> 30, Y_SIZE 1132 -> 1348
    for row, stock_b, patched_b, label in (
        (10, 0x6A, 0x1E, "Y_START_LO 106 -> 30"),
        (12, 0x6C, 0x44, "Y_SIZE_LO 1132 -> 1348"),
        (13, 0x04, 0x05, "Y_SIZE_HI 1132 -> 1348"),
    ):
        sites.append(
            PatchSite(
                group="imx284_reglist_col12",
                kind="U8",
                va=REGLIST_VA + row * REGLIST_ROW_STRIDE + 4 + 12,
                stock=bytes([stock_b]),
                patched=bytes([patched_b]),
                note=f"IMX284 col 12 row {row} {label}",
            )
        )

    spec = PatchSpec(
        name="patch_a_anamorphic_hd_3to2",
        description="Patch A: Anamorphic 3:2 in 1920x1080 via Mode 10 (drive_key=0x44, 1996x1332 -> 1920x1080, no libmpr.so changes)",
        oril_pa=AVCAM_PHYS_BASE,
        oril_data_va=ORIL_DATA_VA,
        oril_data_sz=ORIL_DATA_SZ,
        sites=tuple(sites),
    )
    verify_spec_against_image(spec, image)
    return spec


def verify_spec_against_image(spec: PatchSpec, image: bytes) -> None:
    """Verify every site's alignment, page bounds, and stock bytes against ``dd8f8d0c``."""
    verify_oril_dd8f8d0c(image)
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

        off = site.file_offset
        if off < 0 or off + n > len(image):
            raise ValueError(f"Site {idx} VA 0x{site.va:08x} outside av-cam.bin")
        actual = image[off : off + n]
        if site.is_bss:
            if actual != b"\x00" * n:
                raise ValueError(f"BSS site {idx} at 0x{site.va:08x} is non-zero in file: {actual.hex()}")
        else:
            if actual != site.stock:
                raise ValueError(
                    f"Stock mismatch at site {idx} ({site.note}, VA 0x{site.va:08x}): "
                    f"file={actual.hex()}, spec={site.stock.hex()}"
                )


def render_spec(spec: PatchSpec) -> str:
    """Render ``PatchSpec`` into ``ram_patch_ctl`` ``.spec`` text."""
    lines: List[str] = [
        f"# {spec.name}",
        f"# {spec.description}",
        f"ORIL 0x{spec.oril_pa:08x} 0x{spec.oril_data_va:08x} 0x{spec.oril_data_sz:08x}",
    ]
    current_group: Optional[str] = None
    for site in spec.sites:
        if site.group != current_group:
            current_group = site.group
            lines.append(f"# [{current_group}]")
        lines.append(site.format_directive())
    text = "\n".join(lines) + "\n"
    if len(text.encode("utf-8")) >= RAM_PATCH_SPEC_BUF_SIZE:
        raise ValueError(f"Rendered spec exceeds SPEC_BUF_SIZE ({RAM_PATCH_SPEC_BUF_SIZE})")
    return text


def parse_spec_text(text: str) -> Tuple[Tuple[int, int, int], List[Tuple[str, int, bytes, bytes]]]:
    """Parse and validate ``ram_patch_ctl`` ``.spec`` text using the C parser's exact rules."""
    raw = text.encode("utf-8")
    if len(raw) >= RAM_PATCH_SPEC_BUF_SIZE:
        raise ValueError("Spec exceeds SPEC_BUF_SIZE")
    oril: Optional[Tuple[int, int, int]] = None
    parsed: List[Tuple[str, int, bytes, bytes]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        toks = stripped.split()
        if len(toks) != 4:
            raise ValueError(f"Line {lineno}: expected 4 tokens, got {len(toks)}")
        op = toks[0]
        pa = int(toks[1], 16)
        if op == "ORIL":
            oril = (pa, int(toks[2], 16), int(toks[3], 16))
        elif op == "U16":
            if pa & 1:
                raise ValueError(f"Line {lineno}: unaligned U16 PA 0x{pa:08x}")
            st = int(toks[2], 16)
            pt = int(toks[3], 16)
            if not (0 <= st <= 0xFFFF and 0 <= pt <= 0xFFFF):
                raise ValueError(f"Line {lineno}: U16 value out of range")
            parsed.append((op, pa, struct.pack("<H", st), struct.pack("<H", pt)))
        elif op == "U32":
            if pa & 3:
                raise ValueError(f"Line {lineno}: unaligned U32 PA 0x{pa:08x}")
            st = int(toks[2], 16)
            pt = int(toks[3], 16)
            if not (0 <= st <= 0xFFFFFFFF and 0 <= pt <= 0xFFFFFFFF):
                raise ValueError(f"Line {lineno}: U32 value out of range")
            parsed.append((op, pa, struct.pack("<I", st), struct.pack("<I", pt)))
        elif op == "BYTES":
            st_b = bytes.fromhex(toks[2])
            pt_b = bytes.fromhex(toks[3])
            if len(st_b) != len(pt_b) or not (1 <= len(st_b) <= RAM_PATCH_MAX_BYTES):
                raise ValueError(f"Line {lineno}: invalid BYTES length")
            if (pa & 0xFFF) + len(st_b) > 4096:
                raise ValueError(f"Line {lineno}: BYTES crosses 4 KiB page")
            parsed.append((op, pa, st_b, pt_b))
        else:
            raise ValueError(f"Line {lineno}: unknown directive {op!r}")
    if len(parsed) > RAM_PATCH_MAX_SITES:
        raise ValueError(f"Too many sites: {len(parsed)} > {RAM_PATCH_MAX_SITES}")
    if oril is None:
        raise ValueError("Missing ORIL directive")
    return oril, parsed


def apply_spec_to_image(image: bytearray, spec: PatchSpec, *, include_bss: bool = False) -> None:
    """Apply ``spec`` in-memory to ``image`` (ROM sites by default; BSS sites if ``include_bss``)."""
    for site in spec.sites:
        if site.is_bss and not include_bss:
            continue
        off = site.file_offset
        cur = bytes(image[off : off + len(site.stock)])
        if cur != site.stock:
            raise ValueError(f"Refusing write at 0x{site.va:08x}: got {cur.hex()}, expected {site.stock.hex()}")
        image[off : off + len(site.patched)] = site.patched
