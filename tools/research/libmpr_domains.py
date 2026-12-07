#!/usr/bin/env python3
"""Domain definitions and item assignment for ``libmpr.so`` Phase 0 shards."""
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
    DomainDef("M1A", 1, "M1", "ELF ABI, .init_array, OSAL/UIPC & logging",
              "M1A_elf_abi_osal_log.json",
              "ELF32 ABI, .init_array constructors, MprIfLog, MemInfo, PubUtil, FlashLib."),
    DomainDef("M1B", 1, "M1", "MprIf, MprIfMcmd, FeaIf & FeaCore API",
              "M1B_mprif_feacore_api.json",
              "Public C++ command/state interfaces: MprIf, MprIfMcmd, FeaIf, FeaCore."),
    DomainDef("M1C", 1, "M1", "Storage, WFS file access & DFB/CPR buffers",
              "M1C_storage_wfs_buffers.json",
              "MprFileIf, MprFileIfCore, MMgrWfsFileAccessCtrl, DFB, CPR, MediaAcsr."),
    DomainDef("M2A", 2, "M2", "Sequence control, AviMMgr & MMgr state",
              "M2A_seq_avimmgr_state.json",
              "SEQ, AviMMgr, AviMMgrIf, MMgr, MMgrIf, PlaybackManager."),
    DomainDef("M2B", 2, "M2", "XAVC S, MP4 muxer, tkhd/stsd & Open Gate",
              "M2B_xavcs_mp4_muxer.json",
              "XavcMRecFltMgr_bni, XavcMultiplexFilter, MP4 tkhd/stsd/avc1 muxer & Open Gate."),
    DomainDef("M2C", 2, "M2", "AVCHD, M2PS & MPEG-2 recording",
              "M2C_avchd_m2ps_codec.json",
              "AvchdChpList, FinAvcHd, M2PS, MMgrAvcHdIfoAcsr, AVCHD pipelines."),
    DomainDef("M2D", 2, "M2", "MprLib, MprLibCore & encoder parameters",
              "M2D_mprlib_encoder_params.json",
              "MprLib, MprLibCore (EncOpen, GetPictureSize, ShowEncOpenParam), codec config."),
    DomainDef("M2E", 2, "M2", "IFO metadata, METAMGR, chapters & XML",
              "M2E_ifo_metadata_chapters.json",
              "IFO, METAMGR, CHP, MMgrMp4IfoAcsr, MMgrXavcIfoAcsr, mxfIfo_CommonSequence."),
    DomainDef("M2F", 2, "M2", "Playback, MON, dubbing & HDMI output",
              "M2F_playback_mon_hdmi.json",
              "PlayStill, MON, DubPlayRecToMp4, MsmIf, MsmAvi, TV/HDMI output."),
    DomainDef("M9R", 2, "none", "Residue: unclassified tags, exports, imports & functions",
              "M9R_residue.json",
              "Items not yet attributed to a specific subsystem."),
)

DOMAIN_IDS = {d.id for d in DOMAINS}
RESIDUE_DOMAIN = "M9R"

ABI_CONTRACTS: tuple[tuple[str, str, str], ...] = (
    ("elf-header-phdr", "M1A", "ELF32 ARM little-endian header, PT_LOAD segments, and RELRO/GOT bounds"),
    ("init-array-ctors", "M1A", ".init_array static C++ constructor table (711 entries) and order"),
    ("plt-rel-plt-abi", "M1A", ".rel.plt / .plt lazy-binding stubs and external symbol resolution"),
    ("arm-exidx-unwind", "M1A", ".ARM.exidx PREL31 / .ARM.extab C++ exception unwind ABI"),
    ("osal-uipc-bridge", "M1A", "Linux user-space OSAL/UIPC message bridge to av-cam.bin"),
    ("mpr-if-command-bus", "M1B", "MprIf / MprIfMcmd command dispatch and synchronous reply contract"),
    ("fea-core-lifecycle", "M1B", "FeaIf / FeaCore enter-rec, pre-proc, and teardown state machine"),
    ("wfs-fsys-io-contract", "M1C", "MMgrWfsFileAccessCtrl / MprFileIf WFS and SD media I/O contract"),
    ("xavc-multiplex-abi", "M2B", "XavcMultiplexFilter / XavcMRecFltMgr_bni MP4/XAVC S box emission ABI"),
    ("tkhd-stsd-writer-abi", "M2B", "MP4 tkhd/stsd/avc1 width/height and sample-entry writer contract"),
    ("mprlib-encopen-abi", "M2D", "MprLibCore::EncOpen / GetPictureSize resolution and bitrate contract"),
    ("ifo-metadata-abi", "M2E", "MMgrXavcIfoAcsr / MMgrMp4IfoAcsr CLIP/MEDIAPRO.XML metadata contract"),
)


def classify_export(symbol_name: str, cpp_class: str) -> str:
    low = symbol_name.lower()
    if cpp_class in ("MprIfLog", "PubUtil", "FlashLib") or "log" in low:
        return "M1A"
    if cpp_class in ("MprIf", "MprIfMcmd", "FeaIf", "FeaCore"):
        return "M1B"
    if cpp_class in ("MprFileIf", "MprFileIfCore", "FeaMediaAcsr") or "fileaccess" in low or "wfs" in low:
        return "M1C"
    if "xavc" in low or "mp4" in low:
        if "ifo" in low or "chp" in low:
            return "M2E"
        return "M2B"
    if "avchd" in low or "m2ps" in low:
        return "M2C"
    if cpp_class in ("MprLib", "MprLibCore") or "encopen" in low or "picturesize" in low or "bitrate" in low:
        return "M2D"
    if "ifo" in low or "meta" in low or "chp" in low or "mxf" in low:
        return "M2E"
    if cpp_class in ("PlayStill", "PlaybackManager", "MsmIf", "MsmAvi") or "play" in low or "dub" in low or "hdmi" in low:
        return "M2F"
    if cpp_class in ("AviMMgr", "AviMMgrIf", "MMgr", "MMgrIf"):
        return "M2A"
    return RESIDUE_DOMAIN


def classify_import(symbol_name: str) -> str:
    low = symbol_name.lower()
    if any(k in low for k in ("osal", "uipc", "pthread", "malloc", "free", "memcpy", "memset", "syslog", "print")):
        return "M1A"
    if any(k in low for k in ("wfs", "fsys", "fopen", "fread", "fwrite", "open", "read", "write", "ioctl")):
        return "M1C"
    if "xavcmultiplex" in low or "mp4" in low:
        return "M2B"
    if "avchd" in low or "m2ps" in low:
        return "M2C"
    if "codec" in low or "venc" in low or "enc" in low:
        return "M2D"
    if "ifo" in low or "xml" in low or "meta" in low:
        return "M2E"
    return RESIDUE_DOMAIN


def classify_tag(tag: str) -> str:
    low = tag.lower()
    if low in ("meminfo", "mprlib", "log", "osal", "uipc", "flash"):
        return "M1A"
    if low in ("mmgrtomprif", "mprif", "fea"):
        return "M1B"
    if low in ("dfb", "cpr", "wfs", "fsys"):
        return "M1C"
    if low in ("seq", "avi", "mmgr"):
        return "M2A"
    if any(k in low for k in ("xavc", "mp4", "tkhd", "stsd")):
        return "M2B"
    if any(k in low for k in ("m2ps", "avchd")):
        return "M2C"
    if any(k in low for k in ("enc", "vbr", "cbr", "codec")):
        return "M2D"
    if low in ("ifo", "metamgr", "chp", "xml"):
        return "M2E"
    if low in ("mon", "play", "hdmi", "disp"):
        return "M2F"
    return RESIDUE_DOMAIN
