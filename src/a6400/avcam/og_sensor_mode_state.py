"""Clean-room model of IMX284 sensor mode state, 13-column reglist, and FE/CAMOUT_V timing.

Covers batch ``og-sensor-mode-state`` (``S2B_sensor_readout``) across both
ILCE-6400 2.00 ``av-cam.bin`` builds:
- Map / QEMU capture build: ``90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e``
- Physical camera build:    ``dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209``

All physical camera addresses follow ``PA = VA - 0x60000000`` for ORIL RAM.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Dict, Literal, Optional, Tuple

BuildId = Literal["90d515cf", "dd8f8d0c"]

AVCAM_ORIL_BASE = 0x635C6000
AVCAM_PHYS_DELTA = 0x60000000
IMX284_PIXEL_CLOCK_HZ = 36_000_000
IMX284_MODE_COUNT = 19
REGLIST_ROWS = 125
REGLIST_ROW_STRIDE = 20
REGLIST_ACTIVE_COLS = 13

# E0728 / E0725 hardware-verified FE vertical ceiling on stock 6000x3376 (col 11)
FE_STOCK_MAX_V = 3445
FE_STALL_MIN_V = 3453
FE_ACTIVE_HEIGHT_4K_STOCK = 3392
RCV_Y_SIZE_4K_STOCK = 3396
RCV_VTOT_4K_STOCK = 3447


def va_to_pa(va: int) -> int:
    """Convert an ORIL virtual address (>= 0x60000000) to physical RAM address."""
    if va < AVCAM_PHYS_DELTA:
        raise ValueError(f"VA 0x{va:08x} is below ORIL phys delta 0x{AVCAM_PHYS_DELTA:08x}")
    return va - AVCAM_PHYS_DELTA


@dataclass(frozen=True)
class AddressPin:
    """Cross-build pinned address across 90d515cf (map) and dd8f8d0c (camera)."""

    name: str
    kind: str  # "code", "table", "bss", "bss_field"
    va_90d515cf: Optional[int]
    va_dd8f8d0c: int
    size: int = 4
    notes: str = ""

    @property
    def pa_dd8f8d0c(self) -> int:
        return va_to_pa(self.va_dd8f8d0c)


@dataclass(frozen=True)
class BssIndicator:
    """Live .bss indicator of active drive_key, sensor mode, or timing/latch state."""

    name: str
    va_90d515cf: Optional[int]
    va_dd8f8d0c: int
    width_bytes: int
    encoding: str
    description: str

    @property
    def pa_dd8f8d0c(self) -> int:
        return va_to_pa(self.va_dd8f8d0c)


@dataclass(frozen=True)
class Imx284ModeSpec:
    """Complete descriptor for one of the 19 IMX284 sensor readout modes."""

    index: int
    drive_key: int
    reglist_col: int
    width: int
    height: int
    adc_bits: int
    channels: int
    ntsc_hmax: int
    ntsc_vmax: int
    pal_hmax: int
    pal_vmax: int
    reg_0000: int
    reg_0001: int
    y_start: int
    y_size: int
    role: str

    @property
    def is_full_gate_3_2(self) -> bool:
        """True when reg 0x0001 == 0x40 (full-gate 3:2 continuous readout, bit 0 clear)."""
        return self.reg_0001 == 0x40

    @property
    def is_16_9_window(self) -> bool:
        """True when reg 0x0001 == 0x41 (16:9 vertical window crop, bit 0 set)."""
        return self.reg_0001 == 0x41

    @property
    def ntsc_fps(self) -> float:
        denom = self.ntsc_hmax * self.ntsc_vmax
        return IMX284_PIXEL_CLOCK_HZ / denom if denom else 0.0

    @property
    def pal_fps(self) -> float:
        denom = self.pal_hmax * self.pal_vmax
        return IMX284_PIXEL_CLOCK_HZ / denom if denom else 0.0


@dataclass(frozen=True)
class FeCamoutVerdict:
    """Result of evaluating FE/CAMOUT_V timing boundaries."""

    fe_max_v: int
    reg_0001: int
    dy: int
    within_stock_fe_envelope: bool
    triggers_lost_camout_v: bool
    full_gate_6k_ready: bool
    reasons: Tuple[str, ...]


# Pinned addresses across both builds
ADDRESS_PINS: Dict[str, AddressPin] = {
    "anchor_movie_dk_dispatch": AddressPin(
        name="anchor_movie_dk_dispatch",
        kind="code",
        va_90d515cf=0x638F6F4C,
        va_dd8f8d0c=0x63905C9C,
        size=0x84,
        notes="TBB frame-rate enum -> drive_key selector dispatch inside GetInfo_MainLsi.cpp (0x638F6B30 / 0x63905880).",
    ),
    "selector_24p_ntsc": AddressPin(
        name="selector_24p_ntsc",
        kind="code",
        va_90d515cf=0x638FB05C,
        va_dd8f8d0c=0x63909DAC,
        notes="24p NTSC movie drive_key selector (4K=0x201F, HD=0x2007).",
    ),
    "selector_25p_pal": AddressPin(
        name="selector_25p_pal",
        kind="code",
        va_90d515cf=0x638FB130,
        va_dd8f8d0c=0x63909E80,
        notes="25p PAL movie drive_key selector (4K=0x2089, HD=0x2005).",
    ),
    "selector_30p_ntsc": AddressPin(
        name="selector_30p_ntsc",
        kind="code",
        va_90d515cf=0x63D3C034,
        va_dd8f8d0c=0x63D4DA60,
        notes="30p/60p NTSC movie drive_key selector (4K=0x2013, HD=0x2005).",
    ),
    "imx284_singleton_factory": AddressPin(
        name="imx284_singleton_factory",
        kind="code",
        va_90d515cf=0x6378D7F0,
        va_dd8f8d0c=0x6379C508,
        notes="Constructs static C_ImagerCtrl_IMX284 singleton in .bss.",
    ),
    "imx284_set_mode": AddressPin(
        name="imx284_set_mode",
        kind="code",
        va_90d515cf=0x63790668,
        va_dd8f8d0c=0x6379F380,
        notes="C_ImagerCtrl_IMX284::SetMode (vtable +0x28).",
    ),
    "reglist_apply": AddressPin(
        name="reglist_apply",
        kind="code",
        va_90d515cf=0x6378E900,
        va_dd8f8d0c=0x6379D618,
        notes="Applies 125-row x 13-col reglist to P2S staging cells (vtable +0x100).",
    ),
    "rt_t10_populate": AddressPin(
        name="rt_t10_populate",
        kind="code",
        va_90d515cf=0x63CDE582,
        va_dd8f8d0c=0x63CEFF4E,
        notes="Populates .bss rt_t10 (stride 0x30) from ROM timing tables.",
    ),
    "rt_t14_populate": AddressPin(
        name="rt_t14_populate",
        kind="code",
        va_90d515cf=0x63CDE64C,
        va_dd8f8d0c=0x63CF0018,
        notes="Populates .bss rt_t14 (stride 0x78) from ROM timing & size tables.",
    ),
    "camout_v_supervisor": AddressPin(
        name="camout_v_supervisor",
        kind="code",
        va_90d515cf=0x638F8FB0,
        va_dd8f8d0c=0x63907D00,
        notes="CAMOUT_V frame supervisor; logs Lost CAMOUT_V at 0x63907E4E / 0x63907E6A.",
    ),
    "s_ele_refresh_guard": AddressPin(
        name="s_ele_refresh_guard",
        kind="code",
        va_90d515cf=0x638F8B20,
        va_dd8f8d0c=0x63907870,
        size=2,
        notes="S-Ele Refresh deliberate null-deref crash (0x603F -> 0xBF00 NOP).",
    ),
    "table_drive_keys": AddressPin(
        name="table_drive_keys",
        kind="table",
        va_90d515cf=0x63E12F8C,
        va_dd8f8d0c=0x63E25514,
        size=19 * 4,
        notes="19 uint32 drive_key values indexed by mode_idx 0..18.",
    ),
    "table_mode_to_col": AddressPin(
        name="table_mode_to_col",
        kind="table",
        va_90d515cf=0x63EF94D8,
        va_dd8f8d0c=0x63F109E1,
        size=19,
        notes="19 uint8 reglist column indices (0..12) indexed by mode_idx 0..18.",
    ),
    "table_config": AddressPin(
        name="table_config",
        kind="table",
        va_90d515cf=0x63E12610,
        va_dd8f8d0c=0x63E24B98,
        size=19 * 0x20,
        notes="19 x 0x20-byte IMX284 config entries (ADC bits at bw[4]>>8, channels at bw[3]>>16).",
    ),
    "table_size_rows": AddressPin(
        name="table_size_rows",
        kind="table",
        va_90d515cf=0x63E129E8,
        va_dd8f8d0c=0x63E24F70,
        size=19 * 0x4C,
        notes="19 x 0x4C-byte geometry rows (width at +0x1C, height at +0x3C).",
    ),
    "table_timing_ntsc": AddressPin(
        name="table_timing_ntsc",
        kind="table",
        va_90d515cf=0x63E13284,
        va_dd8f8d0c=0x63E2580C,
        size=19 * 0x18,
        notes="19 x 0x18-byte NTSC timing rows (hmax=w[0], vmax=w[1]).",
    ),
    "table_timing_pal": AddressPin(
        name="table_timing_pal",
        kind="table",
        va_90d515cf=0x63E1344C,
        va_dd8f8d0c=0x63E259D4,
        size=19 * 0x18,
        notes="19 x 0x18-byte PAL timing rows (hmax=w[0], vmax=w[1]).",
    ),
    "table_reglist_1": AddressPin(
        name="table_reglist_1",
        kind="table",
        va_90d515cf=0x6452D3A4,
        va_dd8f8d0c=0x6454C484,
        size=125 * 20,
        notes="125-row x 20-byte (u32 dest + 16 col bytes, cols 0..12 active) IMX284 P2S reglist.",
    ),
    "fe_rec_0a": AddressPin(
        name="fe_rec_0a",
        kind="table",
        va_90d515cf=0x63E0290C,
        va_dd8f8d0c=0x63E14E94,
        size=1344,
        notes="FE record variant 0x0A for 4K 24p/25p (FE max V=3445).",
    ),
    "fe_rec_19": AddressPin(
        name="fe_rec_19",
        kind="table",
        va_90d515cf=0x63E038CC,
        va_dd8f8d0c=0x63E15E54,
        size=1344,
        notes="FE record variant 0x19 for 4K 24p/25p (FE max V=3445).",
    ),
    "rcv_desc_a": AddressPin(
        name="rcv_desc_a",
        kind="table",
        va_90d515cf=0x63E071B8,
        va_dd8f8d0c=0x63E19740,
        size=64,
        notes="Receiver frame descriptor A for 6000x3376.",
    ),
    "rcv_desc_b": AddressPin(
        name="rcv_desc_b",
        kind="table",
        va_90d515cf=0x63E071F8,
        va_dd8f8d0c=0x63E19780,
        size=64,
        notes="Receiver frame descriptor B for 6000x3376.",
    ),
}

BSS_INDICATORS: Dict[str, BssIndicator] = {
    "imx284_active_drive_key": BssIndicator(
        name="imx284_active_drive_key",
        va_90d515cf=0x641E43C0,
        va_dd8f8d0c=0x64200B64,
        width_bytes=4,
        encoding="uint32_le",
        description="C_ImagerCtrl_IMX284+0x11C: active drive_key passed to SetMode (e.g. 0x1F, 0x89, 0x13, 0x44).",
    ),
    "imx284_prev_drive_key": BssIndicator(
        name="imx284_prev_drive_key",
        va_90d515cf=0x641E43C4,
        va_dd8f8d0c=0x64200B68,
        width_bytes=4,
        encoding="uint32_le",
        description="C_ImagerCtrl_IMX284+0x120: previous drive_key.",
    ),
    "imx284_next_drive_key": BssIndicator(
        name="imx284_next_drive_key",
        va_90d515cf=0x641E43C8,
        va_dd8f8d0c=0x64200B6C,
        width_bytes=4,
        encoding="uint32_le",
        description="C_ImagerCtrl_IMX284+0x124: staged/pending drive_key.",
    ),
    "imx284_active_mode_idx": BssIndicator(
        name="imx284_active_mode_idx",
        va_90d515cf=0x641E43CC,
        va_dd8f8d0c=0x64200B70,
        width_bytes=1,
        encoding="uint8",
        description="C_ImagerCtrl_IMX284+0x128: resolved mode index 0..18 (0xFF if invalid).",
    ),
    "imx284_ntpal_flag": BssIndicator(
        name="imx284_ntpal_flag",
        va_90d515cf=0x641E44F8,
        va_dd8f8d0c=0x64200C9C,
        width_bytes=1,
        encoding="uint8",
        description="C_ImagerCtrl_IMX284+0x254: 0=NTSC (REGLIST_1), 1=PAL (also applies REGLIST_2).",
    ),
    "imx284_drive_key_byte_prev": BssIndicator(
        name="imx284_drive_key_byte_prev",
        va_90d515cf=0x641E42AE,
        va_dd8f8d0c=0x64200A52,
        width_bytes=1,
        encoding="uint8",
        description="C_ImagerCtrl_IMX284+0x00A: low byte of previous drive_key.",
    ),
    "imx284_drive_key_byte_curr": BssIndicator(
        name="imx284_drive_key_byte_curr",
        va_90d515cf=0x641E42AF,
        va_dd8f8d0c=0x64200A53,
        width_bytes=1,
        encoding="uint8",
        description="C_ImagerCtrl_IMX284+0x00B: low byte of active drive_key.",
    ),
    "rt_t10": BssIndicator(
        name="rt_t10",
        va_90d515cf=0x641E4758,
        va_dd8f8d0c=0x64200EFC,
        width_bytes=19 * 0x30,
        encoding="struct[19]",
        description="Runtime timing table rt_t10 (stride 0x30); +0x12=round(h1*133/72), +0x24=round(24*h2/h1).",
    ),
    "rt_t14": BssIndicator(
        name="rt_t14",
        va_90d515cf=0x641E4AE8,
        va_dd8f8d0c=0x6420128C,
        width_bytes=19 * 0x78,
        encoding="struct[19]",
        description="Runtime timing & geometry table rt_t14 (stride 0x78); +0x08/+0x0C=(h1,v1), +0x50=v_active, +0x68/+0x6C=(h2,v2).",
    ),
    "reglist_2_bss": BssIndicator(
        name="reglist_2_bss",
        va_90d515cf=0x641E4710,
        va_dd8f8d0c=0x64200EB4,
        width_bytes=4,
        encoding="uint32_le",
        description="Secondary reglist pointer in .bss (zero in stock ROM).",
    ),
    "lost_camout_v_latch": BssIndicator(
        name="lost_camout_v_latch",
        va_90d515cf=None,
        va_dd8f8d0c=0x644B02B9,
        width_bytes=1,
        encoding="uint8",
        description="Set to 1 by 0x63907B74 on Lost CAMOUT_V event.",
    ),
    "lost_camout_v_sticky": BssIndicator(
        name="lost_camout_v_sticky",
        va_90d515cf=None,
        va_dd8f8d0c=0x644B02BB,
        width_bytes=1,
        encoding="uint8",
        description="Write-once sticky latch set to 1 by 0x63907B84 on Lost CAMOUT_V.",
    ),
    "sele_debug_flags": BssIndicator(
        name="sele_debug_flags",
        va_90d515cf=None,
        va_dd8f8d0c=0x6434FD7E,
        width_bytes=1,
        encoding="uint8_bitmask",
        description="S-Ele debug byte: bit 0x40 skips 0x63907870 fault store; bit 0x02 skips refresh body.",
    ),
    "sele_state_flags": BssIndicator(
        name="sele_state_flags",
        va_90d515cf=None,
        va_dd8f8d0c=0x6434D9AB,
        width_bytes=1,
        encoding="uint8_bitmask",
        description="S-Ele state byte: bits 0x81 arm refresh body.",
    ),
}


# All 19 IMX284 sensor modes extracted from ILCE-6400 2.00 av-cam.bin
IMX284_MODES: Tuple[Imx284ModeSpec, ...] = (
    Imx284ModeSpec(0,  0x0B,  0, 6000, 4000, 14, 1, 1260, 4148, 1260, 4148, 0x04, 0x04, 106, 1132, "Single / uncompressed still (14-bit)"),
    Imx284ModeSpec(1,  0x37,  0, 6000, 4000, 14, 1, 1260, 4148, 1260, 4148, 0x04, 0x04, 106, 1132, "Single / compressed still (14-bit)"),
    Imx284ModeSpec(2,  0x68,  1, 6000, 4000, 12, 1,  831, 4148,  831, 4148, 0x0C, 0x04, 106, 1132, "Continuous Hi+ RAW burst A (12-bit)"),
    Imx284ModeSpec(3,  0x4E,  2, 6000, 4000, 12, 1,  831, 4148,  831, 4148, 0x0C, 0x04, 106, 1132, "Continuous Hi+ RAW burst B (12-bit)"),
    Imx284ModeSpec(4,  0x01,  3, 1996,  570, 11, 1,  619, 1940,  619, 2325, 0x2C, 0x40, 106, 1132, "LiveView 3:2 subsampled A"),
    Imx284ModeSpec(5,  0x12,  3, 1996,  570, 11, 1,  619,  970,  620, 1161, 0x2C, 0x40, 106, 1132, "LiveView 3:2 subsampled B"),
    Imx284ModeSpec(6,  0x08,  8, 1996,  438, 11, 1,  546,  550,  547,  657, 0x54, 0x40, 106, 1132, "High-rate AF / EVF A (120fps)"),
    Imx284ModeSpec(7,  0x66,  5, 1996,  438, 11, 1,  546,  550,  547,  657, 0x54, 0x00, 106, 1132, "High-rate AF / EVF B (120fps)"),
    Imx284ModeSpec(8,  0x0A,  8, 1996,  438, 11, 1,  546,  550,  546,  550, 0x54, 0x40, 106, 1132, "High-rate AF / EVF C (120fps)"),
    Imx284ModeSpec(9,  0x03,  4, 1996,  800, 11, 1,  619, 1940,  619, 2325, 0x24, 0x40, 106, 1132, "LiveView 3:2 1996x800"),
    Imx284ModeSpec(10, 0x44, 12, 1996, 1332, 12, 1,  660, 1820,  660, 2180, 0x1C, 0x40, 106, 1132, "Full-width 3:2 capacitive-avg LiveView / 2K OpenGate"),
    Imx284ModeSpec(11, 0x05,  6, 1996, 1122, 11, 1,  840, 1430,  960, 1500, 0x1C, 0x41, 338, 1138, "Full HD 16:9 movie 30p/60p/25p/50p"),
    Imx284ModeSpec(12, 0x07,  6, 1996, 1122, 11, 1,  858, 1750,  858, 1750, 0x1C, 0x41, 338, 1138, "Full HD 16:9 movie 24p"),
    Imx284ModeSpec(13, 0x46,  7, 1752,  986, 11, 1,  546, 1100,  600, 1200, 0x1C, 0x41, 542,  998, "1080p120/100p S&Q 16:9 readout"),
    Imx284ModeSpec(14, 0x0F,  9, 1024,  684, 11, 1, 1232,  975, 1232, 1168, 0x0C, 0x41,  30,  708, "Focus magnifier / crop LiveView"),
    Imx284ModeSpec(15, 0x13, 10, 4896, 2760, 11, 2,  840, 1430,  900, 1600, 0x0C, 0x41, 650, 2780, "4K30/25p 16:9 unbinned (~1.23x crop)"),
    Imx284ModeSpec(16, 0x1F, 11, 6000, 3376, 11, 2,  862, 1740,  862, 1740, 0x0C, 0x41, 342, 3396, "4K24p 16:9 unbinned 6K->4K oversampled"),
    Imx284ModeSpec(17, 0x89, 11, 6000, 3376, 11, 2,  827, 1740,  827, 1740, 0x0C, 0x41, 342, 3396, "4K25p 16:9 unbinned 6K->4K oversampled"),
    Imx284ModeSpec(18, 0x2F,  0, 6000, 4000, 14, 1, 1260, 4835, 1260, 4835, 0x04, 0x04, 106, 1132, "Silent / long-exposure still (14-bit)"),
)

_BY_INDEX: Dict[int, Imx284ModeSpec] = {m.index: m for m in IMX284_MODES}
_BY_DRIVE_KEY: Dict[int, Imx284ModeSpec] = {m.drive_key: m for m in IMX284_MODES}


def mode_by_index(index: int) -> Imx284ModeSpec:
    """Return the IMX284ModeSpec for mode index 0..18."""
    return _BY_INDEX[index]


def mode_by_drive_key(drive_key: int) -> Imx284ModeSpec:
    """Return the IMX284ModeSpec for a bare drive_key (masks 0x2000 movie flag if present)."""
    return _BY_DRIVE_KEY[drive_key & 0xFF]


def select_movie_drive_key(
    fps_enum: int,
    is_4k: bool,
    pal_mode: bool = False,
    open_gate_mode10: bool = False,
) -> int:
    """Clean-room model of the 0x63905C9C movie drive_key dispatch.

    Args:
        fps_enum: Firmware frame-rate enum (2=24p, 3=25p, 4=30p/other).
        is_4k: True for XAVC S 4K, False for XAVC S HD.
        pal_mode: True when PAL region/mode is active.
        open_gate_mode10: True when Full-FOV 2K Mode 10 (0x44) routing is active.
    """
    if open_gate_mode10:
        return 0x2044
    if fps_enum == 2:
        return 0x201F if is_4k else 0x2007
    if fps_enum == 3 or pal_mode:
        return 0x2089 if is_4k else 0x2005
    return 0x2013 if is_4k else 0x2005


def evaluate_fe_camout_boundary(
    fe_max_v: int,
    reg_0001: int = 0x41,
    dy: int = 0,
    s_ele_guarded: bool = False,
    lockstep_timing_updated: bool = True,
) -> FeCamoutVerdict:
    """Evaluate E0728 FE/CAMOUT_V timing boundaries and 6K Full-Gate requirements.

    Empirical E0721-E0728 boundary:
    - All passing runs on col 11 with reg 0x0001 = 0x41 have FE max V <= 3445.
    - Any FE max V >= 3453 (+8 lines or more) triggers Lost CAMOUT_V (0x63907E6A).
    - 6K Full-Gate (6000x4000, dy=+624 -> FE max V=4069 / FE active=4016) requires
      clearing reg 0x0001 bit 0 (0x41 -> 0x40), Y_START=30, Y_SIZE=4020,
      FE+624, RCV_DESC+624, lockstep timing, and S-Ele crash guard (0x603F -> 0xBF00).
    """
    reasons = []
    within_stock = fe_max_v <= FE_STOCK_MAX_V
    stalls = (not within_stock) and (reg_0001 == 0x41) and (fe_max_v >= FE_STALL_MIN_V or dy > 0)
    if within_stock:
        reasons.append(f"FE max V={fe_max_v} <= {FE_STOCK_MAX_V} (stock CAMOUT_V safe envelope)")
    elif reg_0001 == 0x41:
        reasons.append(
            f"FE max V={fe_max_v} > {FE_STOCK_MAX_V} with reg 0x0001=0x41 (16:9 window): triggers Lost CAMOUT_V"
        )
    else:
        reasons.append(f"reg 0x0001=0x{reg_0001:02x} (full-gate 3:2 readout)")

    full_gate_ready = (
        reg_0001 == 0x40
        and dy == 624
        and s_ele_guarded
        and lockstep_timing_updated
    )
    if reg_0001 == 0x40 and not s_ele_guarded:
        reasons.append("Missing S-Ele crash guard (0x63907870: 0x603F -> 0xBF00)")
    if reg_0001 == 0x40 and not lockstep_timing_updated:
        reasons.append("Missing lockstep H/V timing update in ROM & rt_t14")

    return FeCamoutVerdict(
        fe_max_v=fe_max_v,
        reg_0001=reg_0001,
        dy=dy,
        within_stock_fe_envelope=within_stock,
        triggers_lost_camout_v=stalls,
        full_gate_6k_ready=full_gate_ready,
        reasons=tuple(reasons),
    )


def extract_modes_from_image(image: bytes, build: BuildId = "dd8f8d0c") -> Tuple[Imx284ModeSpec, ...]:
    """Extract all 19 IMX284 modes directly from raw av-cam.bin bytes."""
    def _va(pin_name: str) -> int:
        pin = ADDRESS_PINS[pin_name]
        v = pin.va_dd8f8d0c if build == "dd8f8d0c" else pin.va_90d515cf
        assert v is not None
        return v - AVCAM_ORIL_BASE

    dk_off = _va("table_drive_keys")
    mtc_off = _va("table_mode_to_col")
    cfg_off = _va("table_config")
    sz_off = _va("table_size_rows")
    ntsc_off = _va("table_timing_ntsc")
    pal_off = _va("table_timing_pal")
    rl_off = _va("table_reglist_1")

    modes = []
    for i in range(IMX284_MODE_COUNT):
        dk = struct.unpack_from("<I", image, dk_off + i * 4)[0]
        col = image[mtc_off + i]
        bw = struct.unpack_from("<8I", image, cfg_off + i * 0x20)
        adc_bits = (bw[4] >> 8) & 0xFF
        channels = (bw[3] >> 16) & 0xFFFF
        sz = struct.unpack_from("<19I", image, sz_off + i * 0x4C)
        width, height = sz[7], sz[15]
        nw = struct.unpack_from("<6I", image, ntsc_off + i * 0x18)
        pw = struct.unpack_from("<6I", image, pal_off + i * 0x18)

        reg0 = image[rl_off + 0 * REGLIST_ROW_STRIDE + 4 + col]
        reg1 = image[rl_off + 1 * REGLIST_ROW_STRIDE + 4 + col]
        y_start = image[rl_off + 10 * REGLIST_ROW_STRIDE + 4 + col] | (
            image[rl_off + 11 * REGLIST_ROW_STRIDE + 4 + col] << 8
        )
        y_size = image[rl_off + 12 * REGLIST_ROW_STRIDE + 4 + col] | (
            image[rl_off + 13 * REGLIST_ROW_STRIDE + 4 + col] << 8
        )
        modes.append(
            Imx284ModeSpec(
                index=i,
                drive_key=dk,
                reglist_col=col,
                width=width,
                height=height,
                adc_bits=adc_bits,
                channels=channels,
                ntsc_hmax=nw[0],
                ntsc_vmax=nw[1],
                pal_hmax=pw[0],
                pal_vmax=pw[1],
                reg_0000=reg0,
                reg_0001=reg1,
                y_start=y_start,
                y_size=y_size,
                role=IMX284_MODES[i].role,
            )
        )
    return tuple(modes)
