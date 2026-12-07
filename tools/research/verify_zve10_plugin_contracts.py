"""Offline cross-body verification of nolan2628/ZVE10-Plugin hardware and ELF leads.

Verifies static binary contracts from ``nolan2628/ZVE10-Plugin`` (pinned at
commit ``44d74f5b82184b7c4cb60d2d9e1e9399e49f7114``) against local unpacked
firmware images for:
  - ``zve10_203`` (ILCE-ZV-E10 2.03)
  - ``a6400_200`` (ILCE-6400 2.00)
  - ``a6400a_101`` (ILCE-6400A 1.01)

Pure offline analysis only: no network calls, no camera/USB access, and no
writes to firmware directories.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
from pathlib import Path
from typing import Any

from elftools.elf.elffile import ELFFile

import project_paths

AVCAM_VMA_BASE = 0x635C6000
EF_ARM_ABI_FLOAT_HARD = 0x00000400
EF_ARM_ABI_FLOAT_SOFT = 0x00000200
EF_ARM_EABI_MASK = 0xFF000000
EF_ARM_EABI_VER5 = 0x05000000

UPSTREAM_COMMIT = "44d74f5b82184b7c4cb60d2d9e1e9399e49f7114"

BODY_ROOTS = {
    "zve10_203": "firmware/extracted_zve10_v203_packman/firmware.tar_unpacked/0700_part_image/dev",
    "a6400_200": "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev",
    "a6400a_101": "firmware/extracted_a6400a_v101/firmware.tar_unpacked/0700_part_image/dev",
}

TARGET_FILES = {
    "av_cam": "nflasha3_unpacked/av-cam.bin",
    "libobj": "nflasha15_unpacked/lib/libObj.so",
    "libnetservice": "nflasha15_unpacked/lib/libNetService.so",
    "cautionconfig": "nflasha15_unpacked/lib/CautionConfig.so",
    "im_elf": "nflasha15_unpacked/bin/im.elf",
}

ZVE10_CRAW_SLOTS: tuple[tuple[str, int, int], ...] = (
    ("CAMRDC_CFG", 0x64587264, 0x63775281),
    ("RDCW0_S7", 0x645874A4, 0x637760E1),
    ("CAMAIF_S4", 0x64588798, 0x6379E1F5),
    ("IFMT_S4", 0x645887C8, 0x63D23BA5),
    ("IFMT_S10", 0x645887E0, 0x63D23B37),
    ("SEQ_MOVIE", 0x6463A01C, 0x6393DF75),
    ("G_AIF_MGR", 0x6463A2FC, 0x645BACF8),
    ("DFE_RDC_S10", 0x64587280, 0x63D0A877),
    ("DFE_RDC_CFG", 0x64587284, 0x63D0A8A1),
    ("DFE_MAIN", 0x64639128, 0x63940965),
    ("STATE_HDL", 0x64575E28, 0x636ACEA5),
    ("DFE_RDCW0", 0x64588B58, 0x637A32BD),
    ("RDCW1_S7", 0x645874D4, 0x6377600D),
    ("RDCW1_S8", 0x645874D8, 0x63D0DC5D),
    ("SPL_EE_S2", 0x645870A0, 0x637730C5),
    ("EE_S2", 0x64586F20, 0x637730C5),
    ("SPL_EE_S17", 0x645870DC, 0x637721ED),
    ("EE_S17", 0x64586F5C, 0x637721ED),
    ("SPL_EE_S22", 0x645870F0, 0x63774A69),
    ("SPL_CAP_S23", 0x6458708C, 0x63773D59),
)

AVCAM_STRINGS: tuple[bytes, ...] = (
    b"SplitEEController",
    b"EEController",
    b"SplitCapController",
    b"Sequence_Movie.cpp",
    b"RdcW0",
    b"RdcW1",
    b"CamAif",
    b"hsMovieRec",
)

LIBOBJ_SYMBOLS: tuple[str, ...] = (
    "_ZN15GEN_CacheInsImgC1Ev",
    "_ZN15GEN_CacheInsImg5resetEv",
    "_ZN2ux4core13GraphicsImage21sys_getInternalObjectEPv",
    "_ZN2ux6wgtsys10WidgetBase9onAnimateEv",
)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase SHA-256 hex digest for ``data``."""
    return hashlib.sha256(data).hexdigest()


def scan_literal_pool_u32(
    data: bytes,
    vma_base: int,
    target_values: tuple[int, ...],
    range_lo: int,
    range_hi: int,
) -> dict[str, Any]:
    """Scan 4-byte aligned little-endian words for exact values and a range."""
    hits: dict[int, list[int]] = {v: [] for v in target_values}
    range_vals: set[int] = set()
    limit = len(data) - (len(data) % 4)
    for off in range(0, limit, 4):
        val = struct.unpack_from("<I", data, off)[0]
        if val in hits:
            hits[val].append(vma_base + off)
        if range_lo <= val <= range_hi:
            range_vals.add(val)
    return {
        "exact_hits": {
            f"0x{k:08X}": {
                "count": len(v),
                "first_vma": f"0x{v[0]:08X}" if v else None,
                "stride": f"0x{v[1] - v[0]:X}" if len(v) >= 2 else None,
                "sample_vmas": [f"0x{a:08X}" for a in v[:8]],
            }
            for k, v in hits.items()
        },
        "distinct_in_range": [f"0x{v:08X}" for v in sorted(range_vals)],
    }


def verify_vma_slot_table(
    data: bytes,
    vma_base: int,
    slots: tuple[tuple[str, int, int], ...],
) -> dict[str, Any]:
    """Verify expected 32-bit values at fixed VMAs in a flat binary image."""
    results = []
    matched = 0
    for name, slot_vma, expected in slots:
        off = slot_vma - vma_base
        actual = struct.unpack_from("<I", data, off)[0] if 0 <= off <= len(data) - 4 else None
        ok = actual == expected
        if ok:
            matched += 1
        results.append(
            {
                "name": name,
                "slot_vma": f"0x{slot_vma:08X}",
                "expected": f"0x{expected:08X}",
                "actual": f"0x{actual:08X}" if actual is not None else None,
                "match": ok,
            }
        )
    return {"matched": matched, "total": len(slots), "slots": results}


def find_ascii_strings(data: bytes, vma_base: int, needles: tuple[bytes, ...]) -> dict[str, str | None]:
    """Return the first VMA where each byte string appears, or ``None``."""
    out: dict[str, str | None] = {}
    for needle in needles:
        idx = data.find(needle)
        out[needle.decode("ascii")] = f"0x{vma_base + idx:08X}" if idx >= 0 else None
    return out


def read_elf_vaddr(elf: ELFFile, vaddr: int, size: int) -> bytes | None:
    """Read ``size`` bytes from ``PT_LOAD`` segments covering ``vaddr``."""
    stream = elf.stream
    for seg in elf.iter_segments():
        if seg["p_type"] != "PT_LOAD":
            continue
        start = seg["p_vaddr"]
        end = start + seg["p_filesz"]
        if start <= vaddr and vaddr + size <= end:
            stream.seek(seg["p_offset"] + (vaddr - start))
            return stream.read(size)
    return None


def find_elf_symbols(elf: ELFFile, exact_names: tuple[str, ...]) -> dict[str, dict[str, Any]]:
    """Look up exact symbol names in ``.dynsym`` and ``.symtab``."""
    wanted = set(exact_names)
    found: dict[str, dict[str, Any]] = {}
    for sec_name in (".dynsym", ".symtab"):
        sec = elf.get_section_by_name(sec_name)
        if not sec:
            continue
        for sym in sec.iter_symbols():
            if sym.name in wanted and sym["st_value"] != 0 and sym.name not in found:
                found[sym.name] = {
                    "st_value": f"0x{sym['st_value']:08X}",
                    "addr_even": f"0x{sym['st_value'] & ~1:08X}",
                    "size": int(sym["st_size"]),
                    "section": sec_name,
                }
    return found


def search_elf_symbols(elf: ELFFile, pattern: str) -> list[dict[str, Any]]:
    """Return symbols matching case-insensitive regex ``pattern``."""
    rx = re.compile(pattern, re.IGNORECASE)
    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    for sec_name in (".dynsym", ".symtab"):
        sec = elf.get_section_by_name(sec_name)
        if not sec:
            continue
        for sym in sec.iter_symbols():
            if sym["st_value"] != 0 and rx.search(sym.name) and sym.name not in seen:
                seen.add(sym.name)
                hits.append(
                    {
                        "name": sym.name,
                        "st_value": f"0x{sym['st_value']:08X}",
                        "size": int(sym["st_size"]),
                    }
                )
    return hits


def inspect_elf_abi(elf: ELFFile) -> dict[str, Any]:
    """Check ARM EABI5 soft-float flags and ``.gnu.version_r`` requirements."""
    hdr = elf.header
    eflags = int(hdr["e_flags"])
    vers: set[str] = set()
    verneed = elf.get_section_by_name(".gnu.version_r")
    if verneed:
        for _, auxs in verneed.iter_versions():
            for aux in auxs:
                vers.add(aux.name)
    return {
        "e_type": hdr["e_type"],
        "e_machine": hdr["e_machine"],
        "e_flags": f"0x{eflags:08X}",
        "is_eabi5": (eflags & EF_ARM_EABI_MASK) == EF_ARM_EABI_VER5,
        "has_hard_float_flag": bool(eflags & EF_ARM_ABI_FLOAT_HARD),
        "has_soft_float_flag": bool(eflags & EF_ARM_ABI_FLOAT_SOFT),
        "version_needs": sorted(vers),
    }


def check_audio_bins(sound_dir: Path) -> dict[str, Any]:
    """Verify 32-byte block alignment for ``share/avsystemsound/*.bin``."""
    bins = sorted(sound_dir.glob("*.bin"))
    mod32_ok = 0
    sizes: dict[str, int] = {}
    sample_sha256: dict[str, str] = {}
    for p in bins:
        raw = p.read_bytes()
        sizes[p.name] = len(raw)
        if len(raw) > 0 and len(raw) % 32 == 0:
            mod32_ok += 1
        if p.name == "Dslr_Emnt_10FPS_Kasha.bin":
            sample_sha256[p.name] = sha256_bytes(raw)
    return {
        "total_bins": len(bins),
        "mod32_aligned": mod32_ok,
        "all_mod32": len(bins) > 0 and mod32_ok == len(bins),
        "sample_sha256": sample_sha256,
    }


def check_view_menu_strings(lib_dir: Path) -> list[dict[str, Any]]:
    """Scan ``*View*.so`` / ``view*.so`` libraries for ``PAS_MenuList*`` strings."""
    found = []
    for p in sorted(lib_dir.glob("*[Vv]iew*.so")):
        raw = p.read_bytes()
        has_tab = b"PAS_MenuListTab" in raw
        has_pop = b"PAS_MenuListPopup" in raw
        if has_tab or has_pop:
            found.append({"file": p.name, "PAS_MenuListTab": has_tab, "PAS_MenuListPopup": has_pop})
    return found


def verify_body(body: str, dev_root: Path) -> dict[str, Any]:
    """Run all offline checks for a single unpacked firmware body."""
    if not dev_root.is_dir():
        raise FileNotFoundError(f"Missing firmware root for {body}: {dev_root}")

    files_meta: dict[str, Any] = {}
    for key, rel in TARGET_FILES.items():
        path = dev_root / rel
        raw = path.read_bytes()
        files_meta[key] = {
            "relpath": rel,
            "size": len(raw),
            "sha256": sha256_bytes(raw),
        }

    avcam_data = (dev_root / TARGET_FILES["av_cam"]).read_bytes()
    vph = scan_literal_pool_u32(
        avcam_data,
        AVCAM_VMA_BASE,
        (0xF3445300, 0xF3445400),
        0xF3445000,
        0xF3445FFF,
    )
    avcam_strings = find_ascii_strings(avcam_data, AVCAM_VMA_BASE, AVCAM_STRINGS)
    avcam_info: dict[str, Any] = {
        "vma_base": f"0x{AVCAM_VMA_BASE:08X}",
        "vma_end": f"0x{AVCAM_VMA_BASE + len(avcam_data):08X}",
        "vph_mmio_literals": vph,
        "strings": avcam_strings,
    }
    if body == "zve10_203":
        avcam_info["zvp_craw_shm_slots"] = verify_vma_slot_table(
            avcam_data, AVCAM_VMA_BASE, ZVE10_CRAW_SLOTS
        )

    with open(dev_root / TARGET_FILES["libobj"], "rb") as f:
        libobj_elf = ELFFile(f)
        syms = find_elf_symbols(libobj_elf, LIBOBJ_SYMBOLS)
        c1_addr = int(syms["_ZN15GEN_CacheInsImgC1Ev"]["addr_even"], 16)
        c1_bytes = read_elf_vaddr(libobj_elf, c1_addr, 144) or b""
        sys_addr = int(syms["_ZN2ux4core13GraphicsImage21sys_getInternalObjectEPv"]["addr_even"], 16)
        sys_bytes = read_elf_vaddr(libobj_elf, sys_addr, 52) or b""
        anim_addr = int(syms["_ZN2ux6wgtsys10WidgetBase9onAnimateEv"]["addr_even"], 16)
        anim_bytes = read_elf_vaddr(libobj_elf, anim_addr, 6) or b""
        libobj_info = {
            "symbols": syms,
            "has_add_r6_r4_0x15c": bytes.fromhex("04f5ae76") in c1_bytes,
            "has_ldr_r0_r4_0x18": bytes.fromhex("a069") in sys_bytes,
            "on_animate_hex": anim_bytes.hex(),
            "sys_getInternalObject_hex": sys_bytes.hex(),
        }

    with open(dev_root / TARGET_FILES["libnetservice"], "rb") as f:
        net_elf = ELFFile(f)
        wifi_syms = search_elf_symbols(net_elf, r"wifi5g|5ghz|isvalidwifi")
        is_valid_prefix = None
        if wifi_syms:
            va = int(wifi_syms[0]["st_value"], 16) & ~1
            pref = read_elf_vaddr(net_elf, va, 8)
            is_valid_prefix = pref.hex() if pref else None

    caution_info: dict[str, Any] = {}
    if body == "zve10_203":
        with open(dev_root / TARGET_FILES["cautionconfig"], "rb") as f:
            caution_elf = ELFFile(f)
            b = read_elf_vaddr(caution_elf, 0x00D778E4, 4)
            caution_info["addr_0x00D778E4_hex"] = b.hex() if b else None

    with open(dev_root / TARGET_FILES["im_elf"], "rb") as f:
        im_abi = inspect_elf_abi(ELFFile(f))

    audio_info = check_audio_bins(dev_root / "nflasha15_unpacked/share/avsystemsound")
    view_info = check_view_menu_strings(dev_root / "nflasha15_unpacked/lib")

    return {
        "files": files_meta,
        "av_cam": avcam_info,
        "libobj": libobj_info,
        "wifi5g": {
            "libnetservice_matches": wifi_syms,
            "isValidWifi5GHz_prefix_hex": is_valid_prefix,
            "cautionconfig": caution_info,
        },
        "im_elf_abi": im_abi,
        "avsystemsound": audio_info,
        "view_menu_libraries": view_info,
    }


def run_verification(root: Path = project_paths.PROJECT_ROOT) -> dict[str, Any]:
    """Run cross-body verification across ZV-E10 2.03, ILCE-6400 2.00, and ILCE-6400A 1.01."""
    bodies = {
        body: verify_body(body, root / rel)
        for body, rel in BODY_ROOTS.items()
    }
    failures: list[str] = []

    for body, info in bodies.items():
        vph_exact = info["av_cam"]["vph_mmio_literals"]["exact_hits"]
        if vph_exact["0xF3445300"]["count"] != 54 or vph_exact["0xF3445400"]["count"] != 3:
            failures.append(f"{body}: unexpected VPH literal counts")
        if not info["libobj"]["has_add_r6_r4_0x15c"] or not info["libobj"]["has_ldr_r0_r4_0x18"]:
            failures.append(f"{body}: missing expected libObj Thumb-2 offset encoding")
        if info["libobj"]["on_animate_hex"] != "80b500af80bd":
            failures.append(f"{body}: unexpected WidgetBase::onAnimate bytes")
        if not info["im_elf_abi"]["is_eabi5"] or info["im_elf_abi"]["has_hard_float_flag"]:
            failures.append(f"{body}: unexpected im.elf ABI flags")
        if not info["avsystemsound"]["all_mod32"]:
            failures.append(f"{body}: non-32B-aligned avsystemsound .bin found")

    zslots = bodies["zve10_203"]["av_cam"]["zvp_craw_shm_slots"]
    if zslots["matched"] != zslots["total"]:
        failures.append(f"zve10_203: zvp_craw_shm slot mismatch {zslots['matched']}/{zslots['total']}")
    if bodies["zve10_203"]["wifi5g"]["isValidWifi5GHz_prefix_hex"] != "90b595b00e4900af":
        failures.append("zve10_203: isValidWifi5GHz prefix mismatch")
    if (bodies["zve10_203"]["wifi5g"]["cautionconfig"].get("addr_0x00D778E4_hex") or "")[:2] != "20":
        failures.append("zve10_203: CautionConfig 0x00D778E4 byte != 0x20")
    for body in ("a6400_200", "a6400a_101"):
        if bodies[body]["wifi5g"]["libnetservice_matches"]:
            failures.append(f"{body}: unexpected 5GHz symbol in libNetService.so")

    return {
        "upstream_repo": "https://github.com/nolan2628/ZVE10-Plugin",
        "upstream_commit": UPSTREAM_COMMIT,
        "upstream_license": "GPL-3.0",
        "bodies": bodies,
        "failures": failures,
        "all_checks_passed": len(failures) == 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=Path,
        default=project_paths.PROJECT_ROOT / "artifacts/analysis/e0810-zve10-plugin-contracts/report.json",
        help="Path to write JSON verification report.",
    )
    args = parser.parse_args(argv)

    report = run_verification()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {args.out} (all_checks_passed={report['all_checks_passed']}, failures={len(report['failures'])})")
    if report["failures"]:
        for err in report["failures"]:
            print(f"FAIL: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
