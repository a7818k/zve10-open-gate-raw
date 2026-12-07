#!/usr/bin/env python3
"""Domain definitions and item assignment for ``viewUnified2.so`` Phase 0 shards."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DomainDef:
    id: str
    phase: int
    milestone: str
    title: str
    filename: str
    description: str


DOMAINS: tuple[DomainDef, ...] = (
    DomainDef("V1A", 1, "M1", "ELF ABI, .init_array, ViewBaseProduct & OSAL",
              "V1A_elf_abi_viewbase.json",
              "ELF32 ABI, .init_array (1,429 ctors), ViewBaseProduct, ViewBaseForMR, OSAL & BackupManager."),
    DomainDef("V1B", 1, "M1", "PAS_*/GEN_* widgets, ux, InputService & Lkm",
              "V1B_ux_widgets_pas.json",
              "PAS_* and GEN_* widgets, ux framework, LayoutableWidgetBase, InputService & Lkm."),
    DomainDef("V1C", 1, "M1", "Menus, Fn, CmnZakoMenuUtil & Settings wrappers",
              "V1C_menus_fn_settings.json",
              "Menu tables, Fn belt, CmnZakoMenuUtil, CmnSettingNodeUtil & WrapperSettingUtil."),
    DomainDef("V2A", 2, "M2", "Panel display patterns, 3:2/16:9 aspect & ShootingInfo",
              "V2A_panel_aspect_disp.json",
              "CmnPanelCommonPattern, 3:2/16:9 aspect tables (0x77D090/0x7C35B4), ShootingInfoDisp & Histogram."),
    DomainDef("V2B", 2, "M2", "Movie REC, _169 layouts, HLG, TcUb & Audio UI",
              "V2B_movie_rec_hlg_audio.json",
              "MovieRecView, _169 movie REC layouts, ACT_HLG, PAS_TcUbCombo & AudioRecLevelDial."),
    DomainDef("V2C", 2, "M2", "Still REC, Drive, WB, ISO, Interval & Color UI",
              "V2C_still_drive_wb_iso.json",
              "stlRecView, DriveMode, WhiteBalance, IsoDataMgr, IntervalShoot & ColorMode."),
    DomainDef("V2D", 2, "M2", "Focus, AF draw, Focus Magnification & Orientation AF",
              "V2D_focus_af_magnify.json",
              "CmnViewFocus, CmnViewAfDraw, FocusMagnificationCoordinateMgr & OrientationRegisterAF."),
    DomainDef("V2E", 2, "M2", "Playback, PAS_Index, Calendar, Rating & Folder UI",
              "V2E_playback_index_rating.json",
              "ViewSinglePb, PAS_Index, PAS_GridListCalendar, CmnViewPbRating & ACT_FolderViewIf."),
    DomainDef("V2F", 2, "M2", "Network, Bluetooth Remote, USB/HDMI & External UI",
              "V2F_network_bt_remote.json",
              "LG_master_network, CmnViewBTRemoteCtrlUtil, USB/HDMI & external interfaces."),
    DomainDef("V9R", 2, "none", "Residue: unclassified tags, exports, imports & functions",
              "V9R_residue.json",
              "Items not yet attributed to a specific subsystem."),
)

DOMAIN_IDS = {d.id for d in DOMAINS}
RESIDUE_DOMAIN = "V9R"

ABI_CONTRACTS: tuple[tuple[str, str, str], ...] = (
    ("elf-header-phdr", "V1A", "ELF32 ARM little-endian header, PT_LOAD segments, and RELRO/GOT bounds"),
    ("init-array-ctors", "V1A", ".init_array static C++ constructor table (1,429 entries) and init order"),
    ("plt-rel-plt-abi", "V1A", ".rel.plt / .plt lazy-binding stubs and 1,639 external symbol imports"),
    ("arm-exidx-unwind", "V1A", ".ARM.exidx PREL31 / .ARM.extab C++ exception unwind ABI (30,463 entries)"),
    ("view-base-product-abi", "V1A", "ViewBaseProduct / ViewBaseForMR lifecycle and OSAL/BackupManager binding"),
    ("panel-aspect-tables-abi", "V2A", "CmnPanelCommonPattern, 0x77D090 f64 & 0x7C35B4 int aspect tables, isPanelAspect16_9"),
    ("movie-rec-169-layout-abi", "V2B", "MovieRecView and _169-only movie REC layout hierarchy"),
    ("menu-fn-binding-abi", "V1C", "CmnZakoMenuUtil, CmnMenuTableUtil, PAS_MenuSelectBeltFn & CmnViewMenuData binding"),
    ("af-draw-magnify-abi", "V2D", "CmnViewAfDraw and CmnViewFocusMagnificationCoordinateMgr overlay contract"),
    ("playback-index-abi", "V2E", "ViewSinglePb / PAS_Index / PAS_GridListCalendar playback view contract"),
)


def classify_export(symbol_name: str, cpp_class: str) -> str:
    low = symbol_name.lower()
    cls_low = cpp_class.lower()
    if (
        cpp_class in ("ViewBaseProduct", "ViewBaseForMR", "CmnModelAndTreeId")
        or "viewbaseproduct" in low
    ):
        return "V1A"
    if (
        cpp_class.startswith("PAS_")
        or cpp_class.startswith("GEN_")
        or "layoutable" in low
        or "inputservice" in low
    ):
        if any(k in low for k in ("index", "calendar", "thumbnail")):
            return "V2E"
        if "tcub" in low:
            return "V2B"
        if "expandfocus" in low or "rangegauge" in low:
            return "V2D"
        if "menu" in low or "fn" in low or "editbox" in low or "selectlist" in low:
            return "V1C"
        return "V1B"
    if any(k in low for k in ("menu", "zako", "setting", "wrapper", "cmnfnwrapper")):
        if "whitebalance" in low:
            return "V2C"
        return "V1C"
    if any(k in low for k in ("panel", "aspect", "shootinginfo", "disp", "histogram", "viewmode")):
        return "V2A"
    if any(k in low for k in ("movie", "hlg", "tcub", "audio", "yuvmute")):
        return "V2B"
    if any(k in low for k in ("stlrec", "drive", "whitebalance", "iso", "interval", "colormode", "still")):
        return "V2C"
    if any(k in low for k in ("focus", "afdraw", "registeraf", "magnif")):
        return "V2D"
    if any(k in low for k in ("playback", "pb", "index", "calendar", "rating", "folder")):
        return "V2E"
    if any(k in low for k in ("network", "btremote", "bluetooth", "browser", "usb", "hdmi", "wifi")) or cls_low == "lg_master_network":
        return "V2F"
    return RESIDUE_DOMAIN


def classify_import(symbol_name: str) -> str:
    low = symbol_name.lower()
    if any(k in low for k in ("osal", "uipc", "pthread", "malloc", "free", "memcpy", "memset", "dlopen", "backupmanager")):
        return "V1A"
    if (
        any(k in low for k in ("viewbase", "inputservice", "layoutable", "appwidget", "widget", "highlightmanager"))
        or symbol_name.startswith("_ZN2ux")
        or symbol_name.startswith("_ZNK2ux")
        or "gen_" in low
        or "lkm" in low
    ):
        return "V1B"
    if any(k in low for k in ("menu", "setting", "prm")):
        return "V1C"
    if any(k in low for k in ("panel", "aspect", "disp", "histogram")):
        return "V2A"
    if any(k in low for k in ("movie", "audio", "hlg")):
        return "V2B"
    if any(k in low for k in ("focus", "af")):
        return "V2D"
    if any(k in low for k in ("usb", "ptp", "net", "socket", "hdmi", "bt")):
        return "V2F"
    return RESIDUE_DOMAIN


def classify_tag(tag: str) -> str:
    low = tag.lower()
    if any(k in low for k in ("viewbase", "boot", "osal", "bkid")):
        return "V1A"
    if any(k in low for k in ("lkm", "layout", "input")):
        return "V1B"
    if any(k in low for k in ("menu", "setting")):
        return "V1C"
    if any(k in low for k in ("shootinginfo", "histro", "panel", "disp")):
        return "V2A"
    if any(k in low for k in ("movierec", "audio", "hlg")):
        return "V2B"
    if any(k in low for k in ("stlrec", "whitebalance", "interval", "colormode", "drive", "yuv")):
        return "V2C"
    if any(k in low for k in ("focus", "af")):
        return "V2D"
    if any(k in low for k in ("singlepb", "folder", "pb")):
        return "V2E"
    if any(k in low for k in ("btremote", "network", "usb", "hdmi")):
        return "V2F"
    return RESIDUE_DOMAIN
