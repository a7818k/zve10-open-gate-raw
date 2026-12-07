"""Removable SD card staging and SHA-256 verified mod synchronization."""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
from typing import Callable

from .catalog import RETIRED_MANAGED_MOD_FILENAMES
from .smod import validate_mod_filename

DRIVE_REMOVABLE = 2
SONY_MARKERS = ("DCIM", "PRIVATE", "AVF_INFO")
_LINUX_SYSTEM_MOUNTS = frozenset({
    "/", "/boot", "/boot/efi", "/home", "/usr", "/var", "/etc", "/opt", "/tmp", "/proc", "/sys", "/dev",
})
_LINUX_SKIP_DEV_PREFIXES = ("/dev/loop", "/dev/ram", "/dev/zram", "/dev/mapper/", "/dev/md", "/dev/dm-")


_LINUX_SD_FS_TYPES = frozenset({"vfat", "msdos", "fat", "exfat", "fuseblk"})
_WINDOWS_SD_FS_TYPES = frozenset({"FAT", "FAT32", "EXFAT"})


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _disk_usage_mb(root_path: Path) -> tuple[int, int]:
    try:
        usage = shutil.disk_usage(root_path)
        return round(usage.total / (1024 * 1024)), round(usage.free / (1024 * 1024))
    except OSError:
        return 0, 0


def _detect_windows_removable_drives() -> list[dict[str, object]]:
    drives: list[dict[str, object]] = []
    if os.name != "nt":
        return drives
    import ctypes

    kernel32 = ctypes.windll.kernel32
    bitmask = kernel32.GetLogicalDrives()
    for idx in range(26):
        if not (bitmask & (1 << idx)):
            continue
        letter = chr(ord("A") + idx)
        root_str = f"{letter}:\\"
        if kernel32.GetDriveTypeW(root_str) != DRIVE_REMOVABLE:
            continue
        root_path = Path(root_str)
        if not root_path.exists():
            continue
        vol_buf = ctypes.create_unicode_buffer(261)
        fs_buf = ctypes.create_unicode_buffer(64)
        ok = kernel32.GetVolumeInformationW(
            root_str, vol_buf, len(vol_buf), None, None, None, fs_buf, len(fs_buf)
        )
        label = vol_buf.value if ok else ""
        fs_type = fs_buf.value if ok else ""
        if fs_type and fs_type.upper() not in _WINDOWS_SD_FS_TYPES:
            continue
        total_mb, free_mb = _disk_usage_mb(root_path)
        drives.append(
            {
                "root": str(root_path),
                "letter": letter,
                "label": label or "Removable Drive",
                "fs_type": fs_type or "Unknown",
                "total_mb": total_mb,
                "free_mb": free_mb,
            }
        )
    return drives


def _linux_base_block_device(dev_name: str) -> str:
    if dev_name.startswith(("mmcblk", "nvme")):
        return re.sub(r"p\d+$", "", dev_name)
    return re.sub(r"\d+$", "", dev_name)


def _unescape_proc_mounts(raw: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), raw)


def _detect_linux_removable_drives(
    *,
    mounts_path: Path = Path("/proc/mounts"),
    sys_block_root: Path = Path("/sys/block"),
) -> list[dict[str, object]]:
    drives: list[dict[str, object]] = []
    if not mounts_path.is_file():
        return drives
    seen_roots: set[str] = set()
    for line in mounts_path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        dev, mount_raw, fs_type, mount_opts = parts[0], parts[1], parts[2], parts[3]
        if not dev.startswith("/dev/") or dev.startswith(_LINUX_SKIP_DEV_PREFIXES):
            continue
        fs_lower = fs_type.lower()
        if fs_lower.startswith("fuse."):
            sub = fs_lower.split(".", 1)[1]
            if "exfat" not in sub and "fat" not in sub:
                continue
        elif fs_lower not in _LINUX_SD_FS_TYPES:
            continue
        if "ro" in mount_opts.split(","):
            continue

        mount_str = _unescape_proc_mounts(mount_raw)
        if mount_str in _LINUX_SYSTEM_MOUNTS:
            continue
        if mount_str == "/run" or (mount_str.startswith("/run/") and not mount_str.startswith("/run/media/")):
            continue
        mount_path = Path(mount_str)
        if not mount_path.is_dir():
            continue

        dev_path = Path(dev)
        try:
            if dev_path.is_symlink():
                dev_path = dev_path.resolve()
        except OSError:
            pass
        base_dev = _linux_base_block_device(dev_path.name)
        sys_dev = sys_block_root / base_dev
        is_removable = False
        rem_file = sys_dev / "removable"
        if rem_file.is_file():
            try:
                is_removable = rem_file.read_text(encoding="ascii", errors="replace").strip() == "1"
            except OSError:
                is_removable = False
        if not is_removable and base_dev.startswith("mmcblk"):
            mmc_type_file = sys_dev / "device" / "type"
            if mmc_type_file.is_file():
                try:
                    mmc_type = mmc_type_file.read_text(encoding="ascii", errors="replace").strip()
                    if mmc_type in ("SD", "SDcombo"):
                        is_removable = True
                except OSError:
                    pass
        if not is_removable:
            dev_link = sys_dev / "device"
            try:
                if dev_link.exists() and "/usb" in str(dev_link.resolve()):
                    is_removable = True
            except OSError:
                pass
        if not is_removable:
            continue

        resolved_str = str(mount_path)
        if resolved_str in seen_roots:
            continue
        seen_roots.add(resolved_str)
        total_mb, free_mb = _disk_usage_mb(mount_path)
        drives.append(
            {
                "root": resolved_str,
                "letter": mount_path.name or resolved_str,
                "label": mount_path.name or "Removable Drive",
                "fs_type": fs_type or "Unknown",
                "total_mb": total_mb,
                "free_mb": free_mb,
            }
        )
    return drives


def _default_diskutil_info(vol: Path) -> dict[str, object]:
    raw = subprocess.check_output(["diskutil", "info", "-plist", str(vol)], timeout=5)
    parsed = plistlib.loads(raw)
    return parsed if isinstance(parsed, dict) else {}


def _detect_macos_removable_drives(
    *,
    volumes_root: Path = Path("/Volumes"),
    diskutil_info_fn: Callable[[Path], dict[str, object]] | None = None,
    check_root_dev: bool = True,
) -> list[dict[str, object]]:
    drives: list[dict[str, object]] = []
    if not volumes_root.is_dir():
        return drives
    info_fn = diskutil_info_fn or _default_diskutil_info
    root_dev = None
    if check_root_dev:
        try:
            root_dev = os.stat("/").st_dev
        except OSError:
            root_dev = None

    for vol in sorted(volumes_root.iterdir(), key=lambda p: p.name.lower()):
        if not vol.is_dir() or vol.is_symlink():
            continue
        try:
            if root_dev is not None and os.stat(vol).st_dev == root_dev:
                continue
        except OSError:
            continue
        try:
            info = info_fn(vol)
        except Exception:
            continue
        if info.get("WritableVolume") is False:
            continue
        bus_proto = str(info.get("BusProtocol") or "").strip().lower()
        if bus_proto == "disk image":
            continue
        is_removable = bool(
            info.get("RemovableMedia")
            or info.get("Ejectable")
            or info.get("Internal") is False
            or bus_proto in ("usb", "secure digital")
        )
        if not is_removable:
            continue
        fs_type_raw = str(info.get("FilesystemType") or "").lower()
        fs_name_raw = str(info.get("FilesystemName") or "").lower()
        if not (
            fs_type_raw in ("msdos", "exfat", "fat32", "vfat")
            or "fat" in fs_name_raw
            or "ms-dos" in fs_name_raw
        ):
            continue
        label = str(info.get("VolumeName") or vol.name or "Removable Drive")
        fs_type = str(info.get("FilesystemName") or info.get("FilesystemType") or "Unknown")
        total_mb, free_mb = _disk_usage_mb(vol)
        drives.append(
            {
                "root": str(vol),
                "letter": vol.name,
                "label": label,
                "fs_type": fs_type,
                "total_mb": total_mb,
                "free_mb": free_mb,
            }
        )
    return drives


def _inspect_sd_root(entry: dict[str, object]) -> dict[str, object]:
    root = Path(str(entry["root"]))
    markers = [m for m in SONY_MARKERS if (root / m).is_dir()]
    mods_dir = root / "mods"
    mlv2_tar = root / "MLV2.TAR"
    existing_mods: list[dict[str, object]] = []
    if mods_dir.is_dir():
        for mod_file in sorted(mods_dir.glob("*.mod"), key=lambda p: p.name.lower()):
            try:
                data = mod_file.read_bytes()
                existing_mods.append(
                    {
                        "filename": mod_file.name,
                        "bytes": len(data),
                        "sha256": _sha256_bytes(data),
                    }
                )
            except OSError:
                continue
    return {
        **entry,
        "sony_markers": markers,
        "looks_like_sony_sd": bool(markers),
        "has_mods_dir": mods_dir.is_dir(),
        "has_mlv2_tar": mlv2_tar.is_file(),
        "existing_mods": existing_mods,
    }


def list_sd_drives(
    drive_provider: Callable[[], list[dict[str, object]]] | None = None,
) -> list[dict[str, object]]:
    """List removable drives safe for SD staging (never returns fixed system disks)."""
    if drive_provider is not None:
        raw = drive_provider()
    elif os.name == "nt":
        raw = _detect_windows_removable_drives()
    elif sys.platform == "darwin":
        raw = _detect_macos_removable_drives()
    elif sys.platform.startswith("linux"):
        raw = _detect_linux_removable_drives()
    else:
        raw = []
    return [_inspect_sd_root(item) for item in raw]


def _resolve_mods_dir(drive_root: Path) -> Path:
    root = Path(drive_root).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"SD drive root does not exist: {drive_root}")
    mods_dir = (root / "mods").resolve()
    if not mods_dir.is_relative_to(root):
        raise ValueError("Invalid SD mods directory path")
    return mods_dir


def plan_sd_sync(
    drive_root: Path | str,
    desired_mods: list[dict[str, object]],
    managed_filenames: set[str] | frozenset[str],
) -> dict[str, object]:
    """Compute the exact diff required to sync toggled-ON mods to ``<drive>/mods/``."""
    root = Path(drive_root).resolve()
    mods_dir = _resolve_mods_dir(root)
    managed_lower = {name.lower() for name in managed_filenames} | {
        name.lower() for name in RETIRED_MANAGED_MOD_FILENAMES
    }

    desired_by_lower: dict[str, dict[str, object]] = {}
    for mod in desired_mods:
        fname = validate_mod_filename(str(mod["filename"]))
        src = Path(str(mod["path"])).resolve()
        if not src.is_file():
            raise FileNotFoundError(f"Mod binary missing on host: {src}")
        sha = _sha256_bytes(src.read_bytes())
        desired_by_lower[fname.lower()] = {
            "id": mod["id"],
            "title": mod["title"],
            "filename": fname,
            "source_path": str(src),
            "sha256": sha,
            "bytes": src.stat().st_size,
        }

    existing_by_lower: dict[str, tuple[Path, str]] = {}
    if mods_dir.is_dir():
        for existing in sorted(mods_dir.glob("*.mod"), key=lambda p: p.name.lower()):
            existing_by_lower[existing.name.lower()] = (
                existing,
                _sha256_bytes(existing.read_bytes()),
            )

    to_add: list[dict[str, object]] = []
    to_update: list[dict[str, object]] = []
    to_keep: list[dict[str, object]] = []
    to_remove: list[dict[str, object]] = []

    for key, item in desired_by_lower.items():
        if key not in existing_by_lower:
            to_add.append(item)
        else:
            _existing_path, existing_sha = existing_by_lower[key]
            if existing_sha == item["sha256"]:
                to_keep.append(item)
            else:
                to_update.append(item)

    for key, (existing_path, existing_sha) in existing_by_lower.items():
        if key not in desired_by_lower and key in managed_lower:
            to_remove.append(
                {
                    "filename": existing_path.name,
                    "path": str(existing_path),
                    "sha256": existing_sha,
                }
            )

    return {
        "drive_root": str(root),
        "mods_dir": str(mods_dir),
        "to_add": to_add,
        "to_update": to_update,
        "to_keep": to_keep,
        "to_remove": to_remove,
        "has_changes": bool(to_add or to_update or to_remove),
    }


def execute_sd_sync(
    drive_root: Path | str,
    plan: dict[str, object],
    *,
    data_dir: Path | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, object]:
    """Apply an SD sync plan atomically under ``<drive>/mods/`` with SHA-256 readback."""
    root = Path(drive_root).resolve()
    mods_dir = _resolve_mods_dir(root)
    mods_dir.mkdir(parents=True, exist_ok=True)

    copied: list[dict[str, object]] = []
    removed: list[str] = []

    for item in [*plan["to_add"], *plan["to_update"]]:
        fname = validate_mod_filename(str(item["filename"]))
        src = Path(str(item["source_path"]))
        payload = src.read_bytes()
        expected_sha = _sha256_bytes(payload)
        dest = (mods_dir / fname).resolve()
        if dest.parent != mods_dir:
            raise ValueError(f"Refusing SD write outside mods/: {dest}")
        tmp = mods_dir / f".{fname}.tmp"
        if progress_cb:
            progress_cb(f"Copying {fname} to {mods_dir}...")
        tmp.write_bytes(payload)
        readback = tmp.read_bytes()
        if _sha256_bytes(readback) != expected_sha:
            tmp.unlink(missing_ok=True)
            raise RuntimeError(f"SD card read-back SHA-256 mismatch for {fname}")
        os.replace(tmp, dest)
        if _sha256_bytes(dest.read_bytes()) != expected_sha:
            raise RuntimeError(f"SD card final verification failed for {fname}")
        copied.append({"filename": fname, "bytes": len(payload), "sha256": expected_sha})

    for item in plan["to_remove"]:
        fname = validate_mod_filename(str(item["filename"]))
        target = (mods_dir / fname).resolve()
        if target.parent != mods_dir:
            raise ValueError(f"Refusing SD removal outside mods/: {target}")
        if target.is_file():
            if progress_cb:
                progress_cb(f"Removing toggled-OFF mod {fname} from {mods_dir}...")
            target.unlink()
            removed.append(fname)

    # Refresh SHA256SUMS.txt inside mods/ for deterministic inspection.
    sum_lines: list[str] = []
    for mod_file in sorted(mods_dir.glob("*.mod"), key=lambda p: p.name.lower()):
        digest = _sha256_bytes(mod_file.read_bytes())
        sum_lines.append(f"{digest}  {mod_file.name}")
    sums_path = mods_dir / "SHA256SUMS.txt"
    sums_tmp = mods_dir / ".SHA256SUMS.txt.tmp"
    sums_tmp.write_text("\n".join(sum_lines) + ("\n" if sum_lines else ""), encoding="utf-8")
    os.replace(sums_tmp, sums_path)

    receipt: dict[str, object] = {
        "operation": "sd_sync",
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "drive_root": str(root),
        "mods_dir": str(mods_dir),
        "copied": copied,
        "kept": [item["filename"] for item in plan["to_keep"]],
        "removed": removed,
        "sha256sums": sum_lines,
    }
    if data_dir is not None:
        receipts_dir = Path(data_dir) / "receipts"
        receipts_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        receipt_path = receipts_dir / f"sd-sync-{stamp}.json"
        counter = 1
        while receipt_path.exists():
            receipt_path = receipts_dir / f"sd-sync-{stamp}-{counter}.json"
            counter += 1
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        receipt["receipt_path"] = str(receipt_path)

    return receipt


def export_sd_boot_package(
    drive_root: Path | str,
    mlv2_build_dir: Path | str,
    desired_mods: list[dict[str, object]],
    *,
    target_id: str = "ilce_6400",
    data_dir: Path | None = None,
) -> dict[str, object]:
    """Package and write ``<drive>/MLV2.TAR`` (with SHA-256 readback) and ``mlv2_sd_boot.sh``."""
    from tools.research.package_mlv2_sd import build_mlv2_sd_package
    from .tools_bundle import validate_mlv2_build

    root = Path(drive_root).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"SD drive root does not exist: {drive_root}")
    build_dir = Path(mlv2_build_dir).resolve()
    verified_mlv2 = validate_mlv2_build(build_dir)
    if verified_mlv2.get("target_id") != target_id:
        raise ValueError(
            f"Mod Loader v2 build target {verified_mlv2.get('target_id')!r} does not match {target_id!r}"
        )

    mod_paths = [Path(str(m["path"])) for m in desired_mods if m.get("path")]
    if not mod_paths:
        raise ValueError("Enable at least one runtime mod before exporting MLV2.TAR.")

    stage_dir = Path(data_dir) / "sd-boot" / target_id if data_dir is not None else build_dir / "sd-boot-export"
    stage_dir.mkdir(parents=True, exist_ok=True)
    staged_tar = stage_dir / "MLV2.TAR"
    staged_sh = stage_dir / "mlv2_sd_boot.sh"

    pkg = build_mlv2_sd_package(
        build_dir,
        target=target_id,
        mods=mod_paths,
        card_out=staged_tar,
        script_out=staged_sh,
    )
    expected_sha = str(pkg["tar_sha256"])
    tar_bytes = staged_tar.read_bytes()

    dest_tar = (root / "MLV2.TAR").resolve()
    if dest_tar.parent != root:
        raise ValueError("Invalid SD MLV2.TAR path")
    tmp_tar = root / ".MLV2.TAR.tmp"
    tmp_tar.write_bytes(tar_bytes)
    if _sha256_bytes(tmp_tar.read_bytes()) != expected_sha:
        tmp_tar.unlink(missing_ok=True)
        raise RuntimeError("SD card read-back SHA-256 mismatch for MLV2.TAR")
    os.replace(tmp_tar, dest_tar)
    if _sha256_bytes(dest_tar.read_bytes()) != expected_sha:
        raise RuntimeError("SD card final verification failed for MLV2.TAR")

    receipt: dict[str, object] = {
        "operation": "sd_boot_tar",
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "target_id": target_id,
        "drive_root": str(root),
        "tar_path": str(dest_tar),
        "tar_bytes": len(tar_bytes),
        "tar_sha256": expected_sha,
        "script_path": str(staged_sh),
        "members": pkg["members"],
    }
    if data_dir is not None:
        receipts_dir = Path(data_dir) / "receipts"
        receipts_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        receipt_path = receipts_dir / f"sd-boot-{stamp}.json"
        counter = 1
        while receipt_path.exists():
            receipt_path = receipts_dir / f"sd-boot-{stamp}-{counter}.json"
            counter += 1
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
        receipt["receipt_path"] = str(receipt_path)

    return receipt
