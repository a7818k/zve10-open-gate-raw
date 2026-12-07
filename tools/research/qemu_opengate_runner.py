#!/usr/bin/env python3
"""Fail-closed QEMU Open Gate Test & Transfer Harness.

Provides:
1. Bidirectional ``dd8f8d0c`` <-> ``90d515cf`` ``.spec`` translation via
   ``tools.research.avcam_xbuild`` with strict ``ORIL`` identity and stock-byte
   verification (fail-closed on any unmatched site or alignment error).
2. Snapshot-based QEMU runner wrapper (``tools.research.qemu_tcg_trace``) capturing
   ``CamPig``/``CamCore`` MMIO (``0xF3000000:0xF3020000``, ``0xF3100000:0xF3120000``)
   plus virtual SD MP4 inspection (``ffprobe``, ``tkhd``, ``avc1``, H.264 SPS).
3. Structured PASS/FAIL readiness report with ``ready_for_camera_transfer`` gate.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass, field
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from typing import Any, Literal, Optional, Sequence, Tuple

from project_paths import PROJECT_ROOT
from src.a6400.avcam import og_patch_specs as ops
from tools.research import avcam_xbuild as xbuild
from tools.research import qemu_tcg_trace as tcg_trace

BuildId = Literal["dd8f8d0c", "90d515cf"]

ORIL_IDENTITIES: dict[BuildId, dict[str, Any]] = {
    "90d515cf": {
        "sha256": xbuild.OLD_SHA256,
        "oril_pa": ops.AVCAM_PHYS_BASE,
        "data_va": 0x644D3380,
        "data_sz": 0x000CEE64,
        "rel_image": Path("artifacts") / "qemu-a6400" / "capture-20261117" / "run" / "av-cam.bin",
        "rel_db": Path("artifacts") / "analysis" / "avcam-map" / "avcam_map.sqlite",
    },
    "dd8f8d0c": {
        "sha256": xbuild.NEW_SHA256,
        "oril_pa": ops.AVCAM_PHYS_BASE,
        "data_va": ops.ORIL_DATA_VA,
        "data_sz": ops.ORIL_DATA_SZ,
        "rel_image": Path("artifacts") / "hardware" / "av-cam-camera-original.bin",
        "rel_db": Path("artifacts") / "analysis" / "avcam-map-dd8f8d0c" / "avcam_map.sqlite",
    },
}

DEFAULT_XBUILD_REL = Path("artifacts") / "analysis" / "avcam-xbuild"

CAMPIG_MMIO_RANGE = "0xF3000000:0xF3020000"
CAMCORE_MMIO_RANGE = "0xF3100000:0xF3120000"
CAMPIG_BASE = 0xF3000000
CAMPIG_END = 0xF3020000
CAMCORE_BASE = 0xF3100000
CAMCORE_END = 0xF3120000

# Key CamPig/CamCore resizer/crop offsets relative to 0xF3000000 or 0xF3100000
REG_RESIZER_PHASE_OFF = 0x150D4
REG_RESIZER_STEP_OFF = 0x150D8
REG_CROP_PACK_A_OFF = 0x150CC
REG_CROP_PACK_B_OFF = 0x150D0
REG_RSZ6K_IN_OFF = 0x11204
REG_RSZ6K_CROP_OFF = 0x11208
REG_RSZ6K_OUT_OFF = 0x1120C
REG_RSZ6K_STEP_OFF = 0x11210
TRACKED_CAM_OFFSETS = {
    0x00434, 0x00438, 0x0043C, 0x00440, 0x00444, 0x00448, 0x0044C, 0x00450,
    0x00F08, 0x00F20, 0x00F24, 0x00F28, 0x00F2C, 0x00F30, 0x00F34, 0x00F38, 0x00F3C,
    0x13014,
    REG_CROP_PACK_A_OFF, REG_CROP_PACK_B_OFF, REG_RESIZER_PHASE_OFF, REG_RESIZER_STEP_OFF,
    REG_RSZ6K_IN_OFF, REG_RSZ6K_CROP_OFF, REG_RSZ6K_OUT_OFF, REG_RSZ6K_STEP_OFF,
}

FATAL_LOG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("lost_camout_v", re.compile(r"Lost\s+CAMOUT_V", re.IGNORECASE)),
    ("recovering_data", re.compile(r"Recovering\s+data\.\s*Please\s+wait", re.IGNORECASE)),
    ("kernel_panic", re.compile(r"Kernel\s+panic|Unable\s+to\s+handle\s+kernel", re.IGNORECASE)),
    ("camcore_wrap_mismatch", re.compile(r"wrap[- ]?around\s+mismatch|v_step_q14.*unscaled", re.IGNORECASE)),
)


class SpecTranslationError(ValueError):
    """Raised when fail-closed .spec translation encounters an identity or site error."""


def resolve_repo_artifact(rel_path: Path | str) -> Path:
    """Resolve an artifact path across the active worktree or main git checkout."""
    rel = Path(rel_path)
    if rel.is_absolute():
        if rel.exists():
            return rel
        raise FileNotFoundError(f"Artifact not found: {rel}")

    direct = PROJECT_ROOT / rel
    if direct.exists():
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
            if candidate.exists():
                return candidate
    except (OSError, subprocess.CalledProcessError):
        pass

    raise FileNotFoundError(f"Could not locate {rel} in worktree or main checkout")


def verify_oril_image(image: bytes, build_id: BuildId) -> None:
    """Verify SHA-256 and ORIL header identity for ``90d515cf`` or ``dd8f8d0c``."""
    ident = ORIL_IDENTITIES[build_id]
    digest = hashlib.sha256(image).hexdigest()
    if digest != ident["sha256"]:
        raise SpecTranslationError(
            f"{build_id} image SHA-256 mismatch: {digest} != {ident['sha256']}"
        )
    if len(image) < 0xC0:
        raise SpecTranslationError(f"{build_id} image too small ({len(image)} bytes)")
    m0, m1, ver = struct.unpack_from("<III", image, 0x00)
    if (m0, m1, ver) != (ops.ORIL_MAGIC_0, ops.ORIL_MAGIC_1, ops.ORIL_VERSION):
        raise SpecTranslationError(f"{build_id} invalid ORIL header: ({m0:#x}, {m1:#x}, {ver:#x})")
    _zero, data_va, data_sz = struct.unpack_from("<III", image, 0xB4)
    if (data_va, data_sz) != (ident["data_va"], ident["data_sz"]):
        raise SpecTranslationError(
            f"{build_id} ORIL data identity mismatch: ({data_va:#x}, {data_sz:#x}) != "
            f"({ident['data_va']:#x}, {ident['data_sz']:#x})"
        )


def load_xbuild_translator(
    *,
    reverse: bool,
    xbuild_dir: Path | None = None,
    old_image: Path | None = None,
    old_db: Path | None = None,
    new_image: Path | None = None,
    new_db: Path | None = None,
) -> xbuild.Translator:
    """Load ``avcam_xbuild.Translator`` with worktree-safe artifact resolution."""
    xb_dir = xbuild_dir or resolve_repo_artifact(DEFAULT_XBUILD_REL)
    old_img_p = old_image or resolve_repo_artifact(ORIL_IDENTITIES["90d515cf"]["rel_image"])
    old_db_p = old_db or resolve_repo_artifact(ORIL_IDENTITIES["90d515cf"]["rel_db"])
    new_img_p = new_image or resolve_repo_artifact(ORIL_IDENTITIES["dd8f8d0c"]["rel_image"])
    new_db_p = new_db or resolve_repo_artifact(ORIL_IDENTITIES["dd8f8d0c"]["rel_db"])

    old = xbuild.Build.load(old_img_p, old_db_p, xbuild.OLD_SHA256)
    new = xbuild.Build.load(new_img_p, new_db_p, xbuild.NEW_SHA256)
    pairs: dict[int, int] = {}
    anchors: dict[int, int] = {}
    for line in (xb_dir / "function_pairs.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        a, b, *_ = line.split("\t")
        pairs[int(a, 16)] = int(b, 16)
    for line in (xb_dir / "data_anchors.tsv").read_text(encoding="utf-8").splitlines()[1:]:
        a, b = line.split("\t")
        anchors[int(a, 16)] = int(b, 16)
    if reverse:
        return xbuild.Translator(new, old, xbuild.invert(pairs), xbuild.invert(anchors))
    return xbuild.Translator(old, new, pairs, anchors)


@dataclass(frozen=True)
class TranslatedSite:
    kind: str
    src_pa: int
    src_va: int
    dst_pa: int
    dst_va: int
    size: int
    is_bss: bool
    method: str
    detail: str


@dataclass(frozen=True)
class SpecTranslationResult:
    source_build: BuildId
    target_build: BuildId
    site_count: int
    methods: dict[str, int]
    target_oril: tuple[int, int, int]
    spec_text: str
    sites: tuple[TranslatedSite, ...]


def _format_directive(op: str, pa: int, stock: bytes, patched: bytes) -> str:
    if op == "U16":
        return f"U16 0x{pa:08x} 0x{struct.unpack('<H', stock)[0]:04x} 0x{struct.unpack('<H', patched)[0]:04x}"
    if op == "U32":
        return f"U32 0x{pa:08x} 0x{struct.unpack('<I', stock)[0]:08x} 0x{struct.unpack('<I', patched)[0]:08x}"
    if op == "BYTES":
        return f"BYTES 0x{pa:08x} {stock.hex()} {patched.hex()}"
    raise SpecTranslationError(f"Unsupported directive {op!r}")


def translate_spec_text(
    spec_text: str,
    *,
    source_build: BuildId,
    target_build: BuildId,
    translator: xbuild.Translator | None = None,
    src_image: bytes | None = None,
    dst_image: bytes | None = None,
    verify_stock: bool = True,
    allow_bss: bool = True,
) -> SpecTranslationResult:
    """Translate a ``ram_patch_ctl`` ``.spec`` between ``dd8f8d0c`` and ``90d515cf``.

    Fail-closed on:
    - invalid ``.spec`` syntax or limits (> 512 sites or >= 64 KiB)
    - ``ORIL`` header identity mismatch against ``source_build``
    - any unmatched site (``Translation.new is None``)
    - alignment or 4 KiB page-boundary violation on the translated address
    - stock-byte mismatch on either source or target image
    """
    if source_build == target_build:
        raise SpecTranslationError(f"source_build and target_build must differ (got {source_build})")

    oril, parsed = ops.parse_spec_text(spec_text)
    src_ident = ORIL_IDENTITIES[source_build]
    dst_ident = ORIL_IDENTITIES[target_build]
    expected_src_oril = (src_ident["oril_pa"], src_ident["data_va"], src_ident["data_sz"])
    if oril != expected_src_oril:
        raise SpecTranslationError(
            f"Source ORIL mismatch for {source_build}: got "
            f"(0x{oril[0]:08x}, 0x{oril[1]:08x}, 0x{oril[2]:08x}), expected "
            f"(0x{expected_src_oril[0]:08x}, 0x{expected_src_oril[1]:08x}, 0x{expected_src_oril[2]:08x})"
        )

    reverse = source_build == "dd8f8d0c"
    if translator is None:
        translator = load_xbuild_translator(reverse=reverse)

    if src_image is None:
        src_image = translator.old.image
    if dst_image is None:
        dst_image = translator.new.image

    if verify_stock:
        verify_oril_image(src_image, source_build)
        verify_oril_image(dst_image, target_build)

    translated_sites: list[TranslatedSite] = []
    unmatched: list[str] = []
    lines: list[str] = [
        f"# Translated {source_build} -> {target_build} via avcam_xbuild",
        f"ORIL 0x{dst_ident['oril_pa']:08x} 0x{dst_ident['data_va']:08x} 0x{dst_ident['data_sz']:08x}",
    ]
    methods: Counter[str] = Counter()

    for idx, (op, src_pa, stock, patched) in enumerate(parsed):
        n = len(stock)
        src_va = src_pa + ops.AVCAM_PHYS_DELTA
        src_off = src_va - ops.AVCAM_ORIL_BASE

        is_bss = False
        if verify_stock:
            if src_off < 0 or src_off + n > len(src_image):
                if not allow_bss:
                    raise SpecTranslationError(f"Site {idx} VA 0x{src_va:08x} outside {source_build} image")
                is_bss = True
            else:
                actual_src = src_image[src_off : src_off + n]
                if actual_src == stock:
                    is_bss = False
                elif allow_bss and actual_src == b"\x00" * n:
                    is_bss = True
                else:
                    raise SpecTranslationError(
                        f"Source stock mismatch at site {idx} ({source_build} VA 0x{src_va:08x}): "
                        f"file={actual_src.hex()}, spec={stock.hex()}"
                    )

        tr = translator.translate(src_va)
        if tr.new is None:
            unmatched.append(f"site[{idx}] {op} VA 0x{src_va:08x} ({tr.method}: {tr.detail})")
            continue

        dst_va = tr.new
        dst_pa = dst_va - ops.AVCAM_PHYS_DELTA
        if op == "U16" and (dst_pa & 1):
            raise SpecTranslationError(f"Translated U16 PA 0x{dst_pa:08x} is unaligned (from 0x{src_pa:08x})")
        if op == "U32" and (dst_pa & 3):
            raise SpecTranslationError(f"Translated U32 PA 0x{dst_pa:08x} is unaligned (from 0x{src_pa:08x})")
        if (dst_pa & 0xFFF) + n > 4096:
            raise SpecTranslationError(f"Translated site {idx} crosses 4 KiB page at PA 0x{dst_pa:08x}")

        if verify_stock:
            dst_off = dst_va - ops.AVCAM_ORIL_BASE
            if 0 <= dst_off and dst_off + n <= len(dst_image):
                actual_dst = dst_image[dst_off : dst_off + n]
                if is_bss:
                    if actual_dst != b"\x00" * n:
                        raise SpecTranslationError(
                            f"Target BSS site {idx} ({target_build} VA 0x{dst_va:08x}) is non-zero: "
                            f"{actual_dst.hex()}"
                        )
                elif actual_dst != stock:
                    raise SpecTranslationError(
                        f"Target stock mismatch at site {idx} ({target_build} VA 0x{dst_va:08x}): "
                        f"file={actual_dst.hex()}, spec={stock.hex()}"
                    )

        methods[tr.method] += 1
        lines.append(_format_directive(op, dst_pa, stock, patched))
        translated_sites.append(
            TranslatedSite(
                kind=op,
                src_pa=src_pa,
                src_va=src_va,
                dst_pa=dst_pa,
                dst_va=dst_va,
                size=n,
                is_bss=is_bss,
                method=tr.method,
                detail=tr.detail,
            )
        )

    if unmatched:
        raise SpecTranslationError(
            f"Fail-closed: {len(unmatched)} unmatched site(s) translating {source_build} -> {target_build}: "
            + "; ".join(unmatched[:10])
        )

    out_text = "\n".join(lines) + "\n"
    target_oril = (dst_ident["oril_pa"], dst_ident["data_va"], dst_ident["data_sz"])
    parsed_out_oril, parsed_out_sites = ops.parse_spec_text(out_text)
    if parsed_out_oril != target_oril or len(parsed_out_sites) != len(parsed):
        raise SpecTranslationError("Post-translation validation failed")

    return SpecTranslationResult(
        source_build=source_build,
        target_build=target_build,
        site_count=len(translated_sites),
        methods=dict(methods),
        target_oril=target_oril,
        spec_text=out_text,
        sites=tuple(translated_sites),
    )


def analyze_mmio_trace(
    trace_jsonl: Path,
    *,
    expected_v_step_min: int | None = None,
    expected_v_step_max: int | None = None,
) -> dict[str, Any]:
    """Analyze ``0xF3000000:0xF3020000`` / ``0xF3100000:0xF3120000`` MMIO events."""
    if not trace_jsonl.is_file():
        return {
            "passed": False,
            "detail": f"Missing trace JSONL: {trace_jsonl}",
            "campig_events": 0,
            "camcore_events": 0,
            "resizer_writes": [],
            "tracked_writes": {},
        }

    campig_events = 0
    camcore_events = 0
    resizer_writes: list[dict[str, Any]] = []
    tracked_writes: dict[str, str] = {}

    for line in trace_jsonl.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("type") != "mem":
            continue
        pa_raw = ev.get("pa")
        if not isinstance(pa_raw, str):
            continue
        pa = int(pa_raw, 16)
        bank: str | None = None
        off: int | None = None
        if CAMPIG_BASE <= pa < CAMPIG_END:
            campig_events += 1
            bank = "campig"
            off = pa - CAMPIG_BASE
        elif CAMCORE_BASE <= pa < CAMCORE_END:
            camcore_events += 1
            bank = "camcore"
            off = pa - CAMCORE_BASE
        else:
            continue

        rw = ev.get("rw", "")
        val_raw = ev.get("val", "0x0")
        val = int(val_raw, 16) if isinstance(val_raw, str) else int(val_raw)
        if rw == "W" and off is not None:
            if off in TRACKED_CAM_OFFSETS:
                tracked_writes[f"{bank}+0x{off:05x}"] = f"0x{val:08x}"
            if off == REG_RSZ6K_STEP_OFF:
                h_step = val & 0xFFFF
                v_step = (val >> 16) & 0xFFFF
                resizer_writes.append(
                    {
                        "bank": bank,
                        "pa": f"0x{pa:08x}",
                        "format": "q12",
                        "h_step_q12": h_step,
                        "v_step_q12": v_step,
                        "val": f"0x{val:08x}",
                    }
                )
            elif off == REG_RESIZER_STEP_OFF:
                h_step = val & 0xFFFF
                v_step = (val >> 16) & 0xFFFF
                resizer_writes.append(
                    {
                        "bank": bank,
                        "pa": f"0x{pa:08x}",
                        "format": "q14",
                        "h_step_q14": h_step,
                        "v_step_q14": v_step,
                        "val": f"0x{val:08x}",
                    }
                )

    total_events = campig_events + camcore_events
    if total_events == 0:
        return {
            "passed": False,
            "detail": "No CamPig/CamCore MMIO events captured in 0xF3000000..0xF3120000",
            "campig_events": campig_events,
            "camcore_events": camcore_events,
            "resizer_writes": resizer_writes,
            "tracked_writes": tracked_writes,
        }

    if expected_v_step_min is not None or expected_v_step_max is not None:
        if not resizer_writes:
            return {
                "passed": False,
                "detail": "Expected resizer v_step write at +0x11210 or +0x150D8, but none observed",
                "campig_events": campig_events,
                "camcore_events": camcore_events,
                "resizer_writes": resizer_writes,
                "tracked_writes": tracked_writes,
            }
        q12_writes = [w for w in resizer_writes if w.get("format") == "q12"]
        chosen = q12_writes[-1] if q12_writes else resizer_writes[-1]
        if chosen.get("format") == "q12":
            last_v_step = chosen["v_step_q12"]
            step_label = "v_step_q12"
        else:
            last_v_step = chosen["v_step_q14"]
            step_label = "v_step_q14"
        if expected_v_step_min is not None and last_v_step < expected_v_step_min:
            return {
                "passed": False,
                "detail": f"{step_label}={last_v_step} < expected_min={expected_v_step_min} (unscaled/wrap-around risk)",
                "campig_events": campig_events,
                "camcore_events": camcore_events,
                "resizer_writes": resizer_writes,
                "tracked_writes": tracked_writes,
            }
        if expected_v_step_max is not None and last_v_step > expected_v_step_max:
            return {
                "passed": False,
                "detail": f"{step_label}={last_v_step} > expected_max={expected_v_step_max}",
                "campig_events": campig_events,
                "camcore_events": camcore_events,
                "resizer_writes": resizer_writes,
                "tracked_writes": tracked_writes,
            }

    return {
        "passed": True,
        "detail": f"Captured {total_events} CamPig/CamCore MMIO events ({len(resizer_writes)} resizer step writes)",
        "campig_events": campig_events,
        "camcore_events": camcore_events,
        "resizer_writes": resizer_writes,
        "tracked_writes": tracked_writes,
    }


def scan_fatal_logs(log_paths: Sequence[Path]) -> dict[str, Any]:
    """Scan serial/QEMU logs for fatal hardware or firmware error signatures."""
    hits: list[dict[str, str]] = []
    scanned = 0
    for p in log_paths:
        if not p.is_file():
            continue
        scanned += 1
        text = p.read_text(encoding="utf-8", errors="replace")
        for label, pat in FATAL_LOG_PATTERNS:
            m = pat.search(text)
            if m:
                hits.append({"file": p.name, "signature": label, "match": m.group(0)})
    if hits:
        return {
            "passed": False,
            "detail": f"Detected {len(hits)} fatal log signature(s): " + ", ".join(h["signature"] for h in hits),
            "scanned_files": scanned,
            "hits": hits,
        }
    return {
        "passed": True,
        "detail": f"No fatal signatures across {scanned} log file(s)",
        "scanned_files": scanned,
        "hits": [],
    }


class _BitReader:
    def __init__(self, data: bytes) -> None:
        self._data = data
        self._bit = 0

    def read_bits(self, n: int) -> int:
        val = 0
        for _ in range(n):
            if self._bit >= len(self._data) * 8:
                raise ValueError("Unexpected end of H.264 SPS bitstream")
            byte = self._data[self._bit >> 3]
            bit = (byte >> (7 - (self._bit & 7))) & 1
            val = (val << 1) | bit
            self._bit += 1
        return val

    def read_ue(self) -> int:
        zeros = 0
        while self.read_bits(1) == 0:
            zeros += 1
            if zeros > 31:
                raise ValueError("Invalid Exp-Golomb code in SPS")
        if zeros == 0:
            return 0
        return (1 << zeros) - 1 + self.read_bits(zeros)

    def read_se(self) -> int:
        u = self.read_ue()
        return (u + 1) >> 1 if (u & 1) else -(u >> 1)


def _rbsp_from_nal(nal: bytes) -> bytes:
    out = bytearray()
    i = 0
    while i < len(nal):
        if i + 2 < len(nal) and nal[i] == 0 and nal[i + 1] == 0 and nal[i + 2] == 3:
            out.extend((0, 0))
            i += 3
        else:
            out.append(nal[i])
            i += 1
    return bytes(out)


def parse_h264_sps(nal: bytes) -> dict[str, int]:
    """Decode H.264 SPS NAL unit dimensions (``pic_width_in_mbs_minus1``, crop, etc.)."""
    if not nal:
        raise ValueError("Empty SPS NAL")
    if (nal[0] & 0x1F) != 7:
        raise ValueError(f"Expected SPS NAL type 7, got {nal[0] & 0x1F}")
    rbsp = _rbsp_from_nal(nal[1:])
    br = _BitReader(rbsp)
    profile_idc = br.read_bits(8)
    _constraint_flags = br.read_bits(8)
    level_idc = br.read_bits(8)
    _sps_id = br.read_ue()

    chroma_format_idc = 1
    if profile_idc in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135):
        chroma_format_idc = br.read_ue()
        if chroma_format_idc == 3:
            br.read_bits(1)
        _bit_depth_luma_minus8 = br.read_ue()
        _bit_depth_chroma_minus8 = br.read_ue()
        br.read_bits(1)
        if br.read_bits(1):
            count = 8 if chroma_format_idc != 3 else 12
            for idx in range(count):
                if br.read_bits(1):
                    size = 16 if idx < 6 else 64
                    last_scale = 8
                    next_scale = 8
                    for _ in range(size):
                        if next_scale != 0:
                            delta = br.read_se()
                            next_scale = (last_scale + delta + 256) % 256
                        last_scale = next_scale if next_scale != 0 else last_scale

    _log2_max_frame_num_minus4 = br.read_ue()
    poc_type = br.read_ue()
    if poc_type == 0:
        br.read_ue()
    elif poc_type == 1:
        br.read_bits(1)
        br.read_se()
        br.read_se()
        for _ in range(br.read_ue()):
            br.read_se()
    _max_num_ref_frames = br.read_ue()
    br.read_bits(1)
    pic_width_in_mbs_minus1 = br.read_ue()
    pic_height_in_map_units_minus1 = br.read_ue()
    frame_mbs_only_flag = br.read_bits(1)
    if not frame_mbs_only_flag:
        br.read_bits(1)
    br.read_bits(1)
    frame_cropping_flag = br.read_bits(1)
    crop_l = crop_r = crop_t = crop_b = 0
    if frame_cropping_flag:
        crop_l = br.read_ue()
        crop_r = br.read_ue()
        crop_t = br.read_ue()
        crop_b = br.read_ue()

    sub_width_c = 1 if chroma_format_idc == 3 else 2
    sub_height_c = 2 if chroma_format_idc == 1 else 1
    crop_unit_x = 1 if chroma_format_idc == 0 else sub_width_c
    crop_unit_y = (2 - frame_mbs_only_flag) if chroma_format_idc == 0 else sub_height_c * (2 - frame_mbs_only_flag)
    width = (pic_width_in_mbs_minus1 + 1) * 16 - crop_unit_x * (crop_l + crop_r)
    height = (2 - frame_mbs_only_flag) * (pic_height_in_map_units_minus1 + 1) * 16 - crop_unit_y * (crop_t + crop_b)
    return {
        "profile_idc": profile_idc,
        "level_idc": level_idc,
        "pic_width_in_mbs_minus1": pic_width_in_mbs_minus1,
        "pic_height_in_map_units_minus1": pic_height_in_map_units_minus1,
        "frame_mbs_only_flag": frame_mbs_only_flag,
        "frame_cropping_flag": frame_cropping_flag,
        "crop_left": crop_l,
        "crop_right": crop_r,
        "crop_top": crop_t,
        "crop_bottom": crop_b,
        "width": width,
        "height": height,
    }


def _iter_bmff_boxes(data: bytes, start: int, end: int):
    pos = start
    while pos + 8 <= end:
        size, box_type = struct.unpack_from(">I4s", data, pos)
        hdr = 8
        if size == 1:
            if pos + 16 > end:
                break
            size = struct.unpack_from(">Q", data, pos + 8)[0]
            hdr = 16
        elif size == 0:
            size = end - pos
        if size < hdr or pos + size > end:
            break
        yield box_type, pos + hdr, pos + size
        pos += size


def parse_mp4_video_boxes(mp4_path: Path) -> dict[str, Any]:
    """Parse ``tkhd``, ``avc1``, and ``avcC`` SPS dimensions directly from an MP4 file."""
    data = mp4_path.read_bytes()
    tkhd_dims: tuple[int, int] | None = None
    avc1_dims: tuple[int, int] | None = None
    sps_list: list[dict[str, int]] = []

    def walk(start: int, end: int) -> None:
        nonlocal tkhd_dims, avc1_dims
        for box_type, body_start, body_end in _iter_bmff_boxes(data, start, end):
            if box_type in (b"moov", b"trak", b"mdia", b"minf", b"stbl"):
                walk(body_start, body_end)
            elif box_type == b"tkhd":
                version = data[body_start]
                w_off = body_start + (88 if version == 1 else 76)
                if w_off + 8 <= body_end:
                    w_fp, h_fp = struct.unpack_from(">II", data, w_off)
                    if w_fp > 0 and h_fp > 0:
                        tkhd_dims = (w_fp >> 16, h_fp >> 16)
            elif box_type == b"stsd":
                if body_start + 8 <= body_end:
                    walk(body_start + 8, body_end)
            elif box_type == b"avc1":
                if body_start + 78 <= body_end:
                    w, h = struct.unpack_from(">HH", data, body_start + 24)
                    avc1_dims = (w, h)
                    walk(body_start + 78, body_end)
            elif box_type == b"avcC":
                if body_start + 7 <= body_end:
                    num_sps = data[body_start + 5] & 0x1F
                    cur = body_start + 6
                    for _ in range(num_sps):
                        if cur + 2 > body_end:
                            break
                        nal_len = struct.unpack_from(">H", data, cur)[0]
                        cur += 2
                        if cur + nal_len > body_end:
                            break
                        sps_list.append(parse_h264_sps(data[cur : cur + nal_len]))
                        cur += nal_len

    walk(0, len(data))
    return {
        "tkhd": tkhd_dims,
        "avc1": avc1_dims,
        "sps": sps_list,
    }


def inspect_mp4_clip(
    mp4_path: Path,
    *,
    expected_size: tuple[int, int],
    require_ffprobe: bool = True,
) -> dict[str, Any]:
    """Verify MP4 ``tkhd``, ``avc1``, H.264 SPS, and optional ``ffprobe`` dimensions."""
    if not mp4_path.is_file():
        return {"passed": False, "detail": f"Missing MP4 clip: {mp4_path}"}

    try:
        boxes = parse_mp4_video_boxes(mp4_path)
    except (OSError, ValueError, struct.error) as exc:
        return {"passed": False, "detail": f"MP4 box/SPS parse failed: {exc}"}

    tkhd = boxes["tkhd"]
    avc1 = boxes["avc1"]
    sps_list = boxes["sps"]
    if tkhd is None or avc1 is None or not sps_list:
        return {
            "passed": False,
            "detail": f"Incomplete MP4 metadata (tkhd={tkhd}, avc1={avc1}, sps_count={len(sps_list)})",
            **boxes,
        }

    sps_dims = (sps_list[0]["width"], sps_list[0]["height"])
    if tkhd != expected_size or avc1 != expected_size or sps_dims != expected_size:
        return {
            "passed": False,
            "detail": (
                f"Dimension mismatch against expected {expected_size[0]}x{expected_size[1]}: "
                f"tkhd={tkhd}, avc1={avc1}, sps={sps_dims}"
            ),
            **boxes,
        }

    ffprobe_info: dict[str, Any] | None = None
    ffprobe_bin = shutil.which("ffprobe")
    if ffprobe_bin:
        res = subprocess.run(
            [
                ffprobe_bin,
                "-v",
                "error",
                "-select_streams",
                "V",
                "-show_entries",
                "stream=codec_name,width,height,sample_aspect_ratio,display_aspect_ratio,nb_frames",
                "-of",
                "json",
                str(mp4_path),
            ],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=60,
            check=False,
        )
        if res.returncode != 0:
            return {
                "passed": False,
                "detail": f"ffprobe failed: {res.stderr.strip()[:300]}",
                **boxes,
            }
        probe = json.loads(res.stdout)
        streams = probe.get("streams", [])
        if len(streams) != 1:
            return {
                "passed": False,
                "detail": f"ffprobe expected 1 video stream, got {len(streams)}",
                **boxes,
            }
        st = streams[0]
        if (st.get("width"), st.get("height")) != expected_size:
            return {
                "passed": False,
                "detail": f"ffprobe dimensions {st.get('width')}x{st.get('height')} != {expected_size[0]}x{expected_size[1]}",
                "ffprobe": st,
                **boxes,
            }
        ffprobe_info = st
    elif require_ffprobe:
        return {
            "passed": False,
            "detail": "ffprobe is required on PATH for live MP4 verification",
            **boxes,
        }

    return {
        "passed": True,
        "detail": f"Verified {expected_size[0]}x{expected_size[1]} across tkhd/avc1/SPS"
        + (" and ffprobe" if ffprobe_info else ""),
        "tkhd": list(tkhd),
        "avc1": list(avc1),
        "sps": sps_list[0],
        "ffprobe": ffprobe_info,
    }


def evaluate_opengate_run(
    *,
    trace_jsonl: Path,
    log_paths: Sequence[Path] = (),
    mp4_path: Path | None = None,
    expected_size: tuple[int, int] = (3840, 2160),
    expected_v_step_min: int | None = None,
    expected_v_step_max: int | None = None,
    require_ffprobe: bool = True,
    translation_result: SpecTranslationResult | None = None,
) -> dict[str, Any]:
    """Evaluate trace, logs, and virtual SD MP4 into a PASS/FAIL readiness report."""
    checks: dict[str, Any] = {}
    failures: list[str] = []

    if translation_result is not None:
        checks["spec_translation"] = {
            "passed": True,
            "detail": (
                f"Translated {translation_result.site_count} sites "
                f"{translation_result.source_build} -> {translation_result.target_build}"
            ),
            "site_count": translation_result.site_count,
            "methods": translation_result.methods,
        }

    mmio = analyze_mmio_trace(
        trace_jsonl,
        expected_v_step_min=expected_v_step_min,
        expected_v_step_max=expected_v_step_max,
    )
    checks["mmio_capture"] = mmio
    if not mmio["passed"]:
        failures.append(f"mmio_capture: {mmio['detail']}")

    logs = scan_fatal_logs(log_paths)
    checks["fatal_logs"] = logs
    if not logs["passed"]:
        failures.append(f"fatal_logs: {logs['detail']}")

    if mp4_path is not None:
        mp4 = inspect_mp4_clip(mp4_path, expected_size=expected_size, require_ffprobe=require_ffprobe)
        checks["mp4_container"] = mp4
        if not mp4["passed"]:
            failures.append(f"mp4_container: {mp4['detail']}")
    else:
        checks["mp4_container"] = {
            "passed": False,
            "detail": "No virtual SD MP4 clip provided",
        }
        failures.append("mp4_container: No virtual SD MP4 clip provided")

    ready = len(failures) == 0
    return {
        "status": "PASS" if ready else "FAIL",
        "ready_for_camera_transfer": ready,
        "expected_dimensions": list(expected_size),
        "failures": failures,
        "checks": checks,
    }


def _find_latest_mp4(sd_dir: Path) -> Path | None:
    if not sd_dir.is_dir():
        return None
    clips = sorted(sd_dir.rglob("*.MP4")) + sorted(sd_dir.rglob("*.mp4"))
    return clips[-1] if clips else None


def run_qemu_opengate(args: argparse.Namespace) -> dict[str, Any]:
    """Execute snapshot-based QEMU TCG trace run and emit readiness report."""
    if os.name != "posix":
        raise RuntimeError("QEMU TCG trace runs must execute inside WSL2/Linux")

    report_dir = args.report_dir.resolve()
    mem_ranges = list(args.mem)
    for required in (CAMPIG_MMIO_RANGE, CAMCORE_MMIO_RANGE):
        if required not in mem_ranges:
            mem_ranges.append(required)

    tcg_args = argparse.Namespace(
        report_dir=report_dir,
        from_snapshot=args.from_snapshot,
        inputs=args.inputs,
        probe=list(args.probe),
        deref=list(args.deref),
        mem=mem_ranges,
        vmem=list(args.vmem),
        ring=args.ring,
        ring_range=list(args.ring_range),
        max_events=args.max_events,
        dump_ring=args.dump_ring,
        exit_on_hit=args.exit_on_hit,
        seconds=args.seconds,
        observe_seconds=args.observe_seconds,
        wait_for=args.wait_for,
        guest_command=list(args.guest_command),
        maps=args.maps,
        db=args.db,
        default_binary=args.default_binary,
        body=args.body,
        plugin_so=args.plugin_so,
        rebuild=args.rebuild,
        skip_hash_check=args.skip_hash_check,
    )
    tcg_report = tcg_trace.run_trace(tcg_args)
    mp4_path = args.mp4 or (_find_latest_mp4(args.sd_dir) if args.sd_dir else None)

    readiness = evaluate_opengate_run(
        trace_jsonl=report_dir / "trace.jsonl",
        log_paths=(report_dir / "serial.log", report_dir / "qemu.log"),
        mp4_path=mp4_path,
        expected_size=(args.width, args.height),
        expected_v_step_min=args.expected_v_step_min,
        expected_v_step_max=args.expected_v_step_max,
        require_ffprobe=not args.skip_ffprobe,
    )
    readiness["tcg_elapsed_seconds"] = tcg_report.get("elapsed_seconds")
    (report_dir / "readiness-report.json").write_text(
        json.dumps(readiness, indent=2) + "\n", encoding="utf-8"
    )
    return readiness


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    tr = sub.add_parser("translate-spec", help="Translate a .spec between dd8f8d0c and 90d515cf")
    tr.add_argument("--in-spec", type=Path, required=True)
    tr.add_argument("--out-spec", type=Path, required=True)
    tr.add_argument("--from", dest="source_build", choices=("dd8f8d0c", "90d515cf"), required=True)
    tr.add_argument("--to", dest="target_build", choices=("dd8f8d0c", "90d515cf"), required=True)
    tr.add_argument("--no-bss", action="store_true")

    ev = sub.add_parser("evaluate", help="Evaluate captured QEMU trace, logs, and MP4 offline")
    ev.add_argument("--trace-jsonl", type=Path, required=True)
    ev.add_argument("--log", type=Path, action="append", default=[])
    ev.add_argument("--mp4", type=Path, default=None)
    ev.add_argument("--width", type=int, default=3840)
    ev.add_argument("--height", type=int, default=2160)
    ev.add_argument("--expected-v-step-min", type=int, default=None)
    ev.add_argument("--expected-v-step-max", type=int, default=None)
    ev.add_argument("--skip-ffprobe", action="store_true")
    ev.add_argument("--out-json", type=Path, default=None)

    rn = sub.add_parser("run", help="Run snapshot-based QEMU TCG trace and emit readiness report")
    rn.add_argument("--report-dir", type=Path, required=True)
    rn.add_argument("--from-snapshot", type=Path, required=True)
    rn.add_argument("--inputs", type=Path, default=None)
    rn.add_argument("--sd-dir", type=Path, default=None)
    rn.add_argument("--mp4", type=Path, default=None)
    rn.add_argument("--width", type=int, default=3840)
    rn.add_argument("--height", type=int, default=2160)
    rn.add_argument("--expected-v-step-min", type=int, default=None)
    rn.add_argument("--expected-v-step-max", type=int, default=None)
    rn.add_argument("--skip-ffprobe", action="store_true")
    rn.add_argument("--probe", action="append", default=[])
    rn.add_argument("--deref", action="append", default=[])
    rn.add_argument("--mem", action="append", default=[])
    rn.add_argument("--vmem", action="append", default=[])
    rn.add_argument("--ring", type=int, default=256)
    rn.add_argument("--ring-range", action="append", default=[])
    rn.add_argument("--max-events", type=int, default=10000)
    rn.add_argument("--dump-ring", action="store_true")
    rn.add_argument("--exit-on-hit", action="store_true")
    rn.add_argument("--seconds", type=float, default=30.0)
    rn.add_argument("--observe-seconds", type=float, default=2.0)
    rn.add_argument("--wait-for", default=None)
    rn.add_argument("--guest-command", action="append", default=[])
    rn.add_argument("--maps", type=Path, default=None)
    rn.add_argument("--db", type=Path, default=None)
    rn.add_argument("--default-binary", default=None)
    rn.add_argument("--body", default=None)
    rn.add_argument("--plugin-so", type=Path, default=tcg_trace.DEFAULT_PLUGIN_SO)
    rn.add_argument("--rebuild", action="store_true")
    rn.add_argument("--skip-hash-check", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "translate-spec":
        text = args.in_spec.read_text(encoding="utf-8")
        result = translate_spec_text(
            text,
            source_build=args.source_build,
            target_build=args.target_build,
            allow_bss=not args.no_bss,
        )
        args.out_spec.parent.mkdir(parents=True, exist_ok=True)
        args.out_spec.write_text(result.spec_text, encoding="utf-8")
        summary = {
            "source_build": result.source_build,
            "target_build": result.target_build,
            "site_count": result.site_count,
            "methods": result.methods,
            "out_spec": str(args.out_spec),
        }
        print(json.dumps(summary, indent=2))
        return 0

    if args.cmd == "evaluate":
        report = evaluate_opengate_run(
            trace_jsonl=args.trace_jsonl,
            log_paths=args.log,
            mp4_path=args.mp4,
            expected_size=(args.width, args.height),
            expected_v_step_min=args.expected_v_step_min,
            expected_v_step_max=args.expected_v_step_max,
            require_ffprobe=not args.skip_ffprobe,
        )
        out = json.dumps(report, indent=2) + "\n"
        if args.out_json is not None:
            args.out_json.parent.mkdir(parents=True, exist_ok=True)
            args.out_json.write_text(out, encoding="utf-8")
        print(out, end="")
        return 0 if report["ready_for_camera_transfer"] else 1

    if args.cmd == "run":
        report = run_qemu_opengate(args)
        print(json.dumps(report, indent=2))
        return 0 if report["ready_for_camera_transfer"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
