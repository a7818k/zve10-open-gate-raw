#!/usr/bin/env python3
"""Domain definitions and item assignment for ``libObj.so`` Phase 0 shards."""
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
    DomainDef("O1A", 1, "M1", "ELF ABI, .init_array, OSAL/UIPC & DefRootView",
              "O1A_elf_abi_defroot.json",
              "ELF32 ABI, .init_array (269 ctors), OSAL/UIPC, DefRootView boot & ObjPower."),
    DomainDef("O1B", 1, "M1", "ux, ViewBase, InputService & Layout core",
              "O1B_ux_viewbase_input.json",
              "ux framework, ViewBase, LayoutableWidgetBase, InputService, AppWidgetBase."),
    DomainDef("O1C", 1, "M1", "GEN_* widgets & CmnViewMenuData",
              "O1C_gen_widgets_menus.json",
              "GEN_GridList, GEN_Button, GEN_Label, GEN_Calendar, CmnViewMenuData."),
    DomainDef("O2A", 2, "M2", "ModelCamera, M_MEDIA, M_REPAIR & InfBase",
              "O2A_model_camera_media.json",
              "ModelCamera, M_MEDIA, M_REPAIR, InfBase, system state & mode management."),
    DomainDef("O2B", 2, "M2", "InfMovieEncoder, MprAcsr & Movie/Open Gate",
              "O2B_movie_encoder_mpracsr.json",
              "InfMovieEncoder, MprAcsr (libmpr.so bridge), ModelMovieRec & movie settings."),
    DomainDef("O2C", 2, "M2", "ObjEffect, InfAVEFCT, InfDecoder & Still",
              "O2C_effect_decoder_still.json",
              "ObjEffect, InfAVEFCT, InfDecoder, ModelStillRec & image effects."),
    DomainDef("O2D", 2, "M2", "ObjRenderer, ObjDisplay & HighlightManager",
              "O2D_renderer_display.json",
              "ObjRenderer, ObjDisplay, HighlightManager & OSD/GLES composition."),
    DomainDef("O2E", 2, "M2", "ObjSpeaker, AudioProcessor & ObjMixer",
              "O2E_audio_speaker_mixer.json",
              "ObjSpeaker, ObjSystemSound, ObjAudioProcessor, ObjMixer."),
    DomainDef("O2F", 2, "M2", "USB, PTP, Network & External Interfaces",
              "O2F_usb_ptp_network.json",
              "USB/PTP readiness, network services, HDMI & external device control."),
    DomainDef("O9R", 2, "none", "Residue: unclassified tags, exports, imports & functions",
              "O9R_residue.json",
              "Items not yet attributed to a specific subsystem."),
)

DOMAIN_IDS = {d.id for d in DOMAINS}
RESIDUE_DOMAIN = "O9R"

ABI_CONTRACTS: tuple[tuple[str, str, str], ...] = (
    ("elf-header-phdr", "O1A", "ELF32 ARM little-endian header, PT_LOAD segments, and RELRO/GOT bounds"),
    ("init-array-ctors", "O1A", ".init_array static C++ constructor table (269 entries) and init order"),
    ("plt-rel-plt-abi", "O1A", ".rel.plt / .plt lazy-binding stubs and 1,919 external symbol imports"),
    ("arm-exidx-unwind", "O1A", ".ARM.exidx PREL31 / .ARM.extab C++ exception unwind ABI (59,614 entries)"),
    ("def-root-view-boot", "O1A", "DefRootView / CheckerBootState / ObjPower startup contract"),
    ("ux-viewbase-abi", "O1B", "ux / ViewBase / InputService event dispatch and widget lifecycle"),
    ("gen-menu-data-abi", "O1C", "GEN_* widget hierarchy and CmnViewMenuData menu binding"),
    ("model-camera-state", "O2A", "ModelCamera / M_MEDIA readiness and mode transition contract"),
    ("inf-movie-encoder-abi", "O2B", "InfMovieEncoder / MprAcsr bridge to libmpr.so (movie rec & Open Gate)"),
    ("obj-display-renderer", "O2D", "ObjRenderer / ObjDisplay / Sugilite GLES composition contract"),
)


def classify_export(symbol_name: str, cpp_class: str) -> str:
    low = symbol_name.lower()
    if cpp_class in ("DefRootView",) or "objpower" in low or "bootstate" in low:
        return "O1A"
    if cpp_class in ("ux", "ViewBase", "LayoutableWidgetBase", "InputService", "AppWidgetBase"):
        return "O1B"
    if cpp_class.startswith("GEN_") or cpp_class == "CmnViewMenuData":
        return "O1C"
    if any(k in low for k in ("movie", "mpracsr", "enc", "xavc", "mp4")):
        return "O2B"
    if any(k in low for k in ("effect", "decod", "still")):
        return "O2C"
    if cpp_class in ("HighlightManager",) or any(k in low for k in ("render", "display", "draw")):
        return "O2D"
    if any(k in low for k in ("audio", "speak", "sound", "mixer")):
        return "O2E"
    if any(k in low for k in ("usb", "ptp", "net", "wifi", "hdmi")):
        return "O2F"
    if any(k in low for k in ("model", "media", "cam")):
        return "O2A"
    return RESIDUE_DOMAIN


def classify_import(symbol_name: str) -> str:
    low = symbol_name.lower()
    if any(k in low for k in ("osal", "uipc", "pthread", "malloc", "free", "memcpy", "memset", "dlopen")):
        return "O1A"
    if any(k in low for k in ("mpr", "xavc", "mp4", "avc")):
        return "O2B"
    if any(k in low for k in ("gles", "egl", "gl", "disp", "dfb")):
        return "O2D"
    if any(k in low for k in ("audio", "alsa", "snd")):
        return "O2E"
    if any(k in low for k in ("usb", "ptp", "net", "socket", "hdmi")):
        return "O2F"
    return RESIDUE_DOMAIN


def classify_tag(tag: str) -> str:
    low = tag.lower()
    if any(k in low for k in ("power", "boot", "uipc", "osal")):
        return "O1A"
    if any(k in low for k in ("input", "key", "touch", "view")):
        return "O1B"
    if any(k in low for k in ("menu", "grid", "list", "btn")):
        return "O1C"
    if any(k in low for k in ("m_media", "m_repair", "infbase", "cam")):
        return "O2A"
    if any(k in low for k in ("movieenc", "mpracsr", "xavc", "mp4")):
        return "O2B"
    if any(k in low for k in ("objeffect", "infavefct", "infdecoder", "still")):
        return "O2C"
    if any(k in low for k in ("objrenderer", "objdisplay", "disp", "gles")):
        return "O2D"
    if any(k in low for k in ("objspeaker", "systemsound", "audioproc", "objmixer")):
        return "O2E"
    if any(k in low for k in ("usb", "ptp", "net", "wifi", "hdmi")):
        return "O2F"
    return RESIDUE_DOMAIN
