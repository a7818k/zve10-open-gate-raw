#!/usr/bin/env python3
"""Unified host orchestrator for autonomous ILCE-6400 lab testing.

Combines:
  - RAM-only Wi-Fi TCP debugger (192.168.100.17:4640)
  - Read-only SD clip reader (/tmp_bt/sd_clip_read on /dev/mmca1)
  - Generic fail-closed RAM patch controller (/tmp_bt/ram_patch_ctl)
  - One-shot USB PC Remote PTP control & liveview JPEG capture (ptp_cli.py)

All camera-side artifacts stay in /tmp_bt (RAM-only). Nothing writes to flash,
/setting, or the SD card.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import datetime as dt
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import camera_debugger as cd  # noqa: E402

DEFAULT_BUILD_DIR = ROOT / "artifacts" / "tests" / "camera-lab-build-1"
REMOTE_SD_READ = "/tmp_bt/sd_clip_read"
REMOTE_PATCH_CTL = "/tmp_bt/ram_patch_ctl"
REMOTE_SPEC = "/tmp_bt/.lab_active.spec"
REMOTE_SLICE = "/tmp_bt/.lab_clip_slice"
REMOTE_LIST = "/tmp_bt/.cam_lab_list.txt"


@dataclass(frozen=True)
class ClipEntry:
    name: str
    size: int
    cluster: int


def parse_clip_list(text: str) -> list[ClipEntry]:
    """Parse stdout of `sd_clip_read list` into ClipEntry objects."""
    clips: list[ClipEntry] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 3:
            continue
        name, sz_s, clu_s = parts
        clips.append(ClipEntry(name=name, size=int(sz_s), cluster=int(clu_s)))
    return clips


def parse_clip_stat(text: str) -> tuple[int, int]:
    """Parse `SIZE <bytes> CLUSTER <cluster>` from `sd_clip_read stat`."""
    parts = text.strip().split()
    if len(parts) != 4 or parts[0] != "SIZE" or parts[2] != "CLUSTER":
        raise ValueError(f"Unexpected sd_clip_read stat output: {text!r}")
    return int(parts[1]), int(parts[3])


def find_new_mp4(before: list[ClipEntry], after: list[ClipEntry]) -> ClipEntry | None:
    """Return the newest MP4 clip present in `after` that was not in `before`."""
    before_names = {c.name.upper() for c in before}
    added = [c for c in after if c.name.upper() not in before_names and c.name.upper().endswith(".MP4")]
    if not added:
        return None
    added.sort(key=lambda c: c.name.upper())
    return added[-1]


def _default_exec(host: str, cmd: str) -> tuple[int, str]:
    with cd.connect(host=host) as dbg:
        res = dbg.request(cd.OP_EXEC, cmd.encode())
        return 0, res["payload"].decode(errors="replace")


def _default_push(host: str, remote: str, data: bytes) -> None:
    with cd.connect(host=host) as dbg:
        dbg.push(remote, data)


def _default_read(host: str, remote: str) -> bytes:
    with cd.connect(host=host) as dbg:
        data, _ = dbg.read_all(remote)
        return data


def _default_ping(host: str) -> dict[str, Any]:
    with cd.connect(host=host) as dbg:
        res = dbg.request(cd.OP_PING, b"")
        return {"ok": True, "raw": res["payload"].decode(errors="replace").strip()}


def _default_ptp(args: list[str]) -> dict[str, Any]:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "research" / "ptp_cli.py"), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"ptp_cli {args} failed ({proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}")
    return json.loads(proc.stdout)


class CameraLabClient:
    """Composable client for autonomous camera lab operations."""

    def __init__(
        self,
        host: str,
        *,
        exec_fn: Callable[[str, str], tuple[int, str]] = _default_exec,
        push_fn: Callable[[str, str, bytes], None] = _default_push,
        read_fn: Callable[[str, str], bytes] = _default_read,
        ping_fn: Callable[[str], dict[str, Any]] = _default_ping,
        ptp_fn: Callable[[list[str]], dict[str, Any]] = _default_ptp,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self.host = host
        self.exec_fn = exec_fn
        self.push_fn = push_fn
        self.read_fn = read_fn
        self.ping_fn = ping_fn
        self.ptp_fn = ptp_fn
        self.sleep_fn = sleep_fn

    def sh(self, cmd: str) -> str:
        _, out = self.exec_fn(self.host, cmd)
        return out

    def uptime(self) -> float:
        out = self.sh("cat /proc/uptime").strip()
        return float(out.split()[0])

    def deploy(self, build_dir: Path = DEFAULT_BUILD_DIR) -> dict[str, Any]:
        pairs = [
            (build_dir / "sd_clip_read_arm", REMOTE_SD_READ),
            (build_dir / "ram_patch_ctl_arm", REMOTE_PATCH_CTL),
        ]
        results: dict[str, Any] = {}
        for local_path, remote_path in pairs:
            if not local_path.is_file():
                raise FileNotFoundError(f"Missing built binary: {local_path}")
            data = local_path.read_bytes()
            expected = hashlib.sha256(data).hexdigest()
            self.push_fn(self.host, remote_path, data)
            out = self.sh(f"chmod 700 {remote_path} && /bin/busybox sha256sum {remote_path}").strip()
            got = out.split()[0] if out else ""
            if got != expected:
                raise RuntimeError(f"SHA-256 mismatch for {remote_path}: {got} != {expected}")
            results[remote_path] = {"bytes": len(data), "sha256": got}
        return results

    def list_clips(self, subdir: str = "PRIVATE/M4ROOT/CLIP") -> list[ClipEntry]:
        cmd = f"{REMOTE_SD_READ} list {subdir} > {REMOTE_LIST} && echo LIST_OK || echo LIST_ERR"
        out = self.sh(cmd)
        if "LIST_OK" not in out:
            self.sh(f"rm -f {REMOTE_LIST}")
            raise RuntimeError(f"sd_clip_read list failed for {subdir}: {out.strip()}")
        try:
            raw = self.read_fn(self.host, REMOTE_LIST)
        finally:
            self.sh(f"rm -f {REMOTE_LIST}")
        return parse_clip_list(raw.decode("utf-8", errors="replace"))

    def stat_clip(self, name: str, subdir: str = "PRIVATE/M4ROOT/CLIP") -> tuple[int, int]:
        out = self.sh(f"{REMOTE_SD_READ} stat {name} {subdir}")
        return parse_clip_stat(out)

    def pull_slice(self, name: str, offset: int, length: int, subdir: str = "PRIVATE/M4ROOT/CLIP") -> bytes:
        chunk_max = 262144  # 256 KiB chunks fit safely inside ~1 MiB /tmp_bt tmpfs
        if length <= chunk_max:
            cmd = (
                f"{REMOTE_SD_READ} dump {name} {offset} {length} {subdir} > {REMOTE_SLICE} "
                f"&& echo DUMP_OK || echo DUMP_ERR"
            )
            out = self.sh(cmd)
            if "DUMP_OK" not in out:
                self.sh(f"rm -f {REMOTE_SLICE}")
                raise RuntimeError(f"sd_clip_read dump failed for {name}: {out.strip()}")
            try:
                return self.read_fn(self.host, REMOTE_SLICE)
            finally:
                self.sh(f"rm -f {REMOTE_SLICE}")

        parts: list[bytes] = []
        pos = offset
        rem = length
        while rem > 0:
            step = min(rem, chunk_max)
            part = self.pull_slice(name, pos, step, subdir=subdir)
            parts.append(part)
            if len(part) < step:
                break
            pos += len(part)
            rem -= len(part)
        return b"".join(parts)

    def health(self, include_ptp: bool = True) -> dict[str, Any]:
        ping_info = self.ping_fn(self.host)
        up = self.uptime()
        rx1 = self.sh("cat /sys/class/net/wlan0/statistics/rx_packets 2>/dev/null || echo 0").strip()
        tools_present = self.sh(
            f"ls -1 {REMOTE_SD_READ} {REMOTE_PATCH_CTL} 2>/dev/null | /bin/busybox wc -l"
        ).strip()
        clips: list[dict[str, Any]] = []
        if int(tools_present or 0) >= 1:
            try:
                clips = [c.__dict__ for c in self.list_clips()]
            except Exception:
                clips = []
        ptp_info: dict[str, Any] | None = None
        if include_ptp:
            try:
                ptp_info = self.ptp_fn(["status"])
            except Exception as exc:
                ptp_info = {"error": str(exc)}
        return {
            "host": self.host,
            "ping": ping_info,
            "uptime_s": up,
            "wlan0_rx_packets": rx1,
            "deployed_tools": int(tools_present or 0),
            "clip_count": len(clips),
            "latest_clips": clips[-5:],
            "ptp": ptp_info,
        }

    def snap(self, out_jpg: Path) -> dict[str, Any]:
        return self.ptp_fn(["snap", "--out", str(out_jpg)])

    def wait_new_clip(
        self, before: list[ClipEntry], *, timeout_s: float = 20.0, subdir: str = "PRIVATE/M4ROOT/CLIP"
    ) -> ClipEntry:
        deadline = time.monotonic() + timeout_s
        found: ClipEntry | None = None
        while time.monotonic() < deadline:
            after = self.list_clips(subdir)
            found = find_new_mp4(before, after)
            if found is not None and found.size > 0:
                break
            self.sleep_fn(0.5)
        if found is None:
            raise RuntimeError("No new MP4 clip appeared on SD card after recording")

        prev_size = -1
        while time.monotonic() < deadline:
            cur_size, cur_clu = self.stat_clip(found.name, subdir)
            if cur_size > 0 and cur_size == prev_size:
                return ClipEntry(name=found.name, size=cur_size, cluster=cur_clu)
            prev_size = cur_size
            self.sleep_fn(0.5)
        return found

    def rec(
        self,
        out_dir: Path,
        *,
        seconds: float = 3.0,
        pull: str = "probe",
        probe_bytes: int = 524288,
    ) -> dict[str, Any]:
        out_dir.mkdir(parents=True, exist_ok=True)
        before = self.list_clips()
        ptp_res = self.ptp_fn(["rec", "--seconds", str(seconds)])
        clip = self.wait_new_clip(before)
        pulled: dict[str, Any] = {"mode": pull, "clip": clip.__dict__}

        if pull == "full":
            data = self.pull_slice(clip.name, 0, clip.size)
            mp4_path = out_dir / clip.name
            mp4_path.write_bytes(data)
            pulled["file"] = str(mp4_path)
            pulled["bytes_pulled"] = len(data)
            pulled["ffprobe"] = run_ffprobe(mp4_path)
            frame_path = out_dir / "frame0.png"
            if extract_first_frame(mp4_path, frame_path):
                pulled["frame0"] = str(frame_path)
        elif pull == "probe":
            head = self.pull_slice(clip.name, 0, min(probe_bytes, clip.size))
            tail_off = max(0, clip.size - probe_bytes)
            tail = self.pull_slice(clip.name, tail_off, clip.size - tail_off)
            head_path = out_dir / f"{clip.name}.head.bin"
            tail_path = out_dir / f"{clip.name}.tail.bin"
            head_path.write_bytes(head)
            tail_path.write_bytes(tail)
            pulled["head_file"] = str(head_path)
            pulled["tail_file"] = str(tail_path)
            pulled["bytes_pulled"] = len(head) + len(tail)

        xml_name = f"{clip.name[:-4]}M01.XML"
        try:
            xsz, _ = self.stat_clip(xml_name)
            xml_bytes = self.pull_slice(xml_name, 0, min(xsz, 65536))
            xml_path = out_dir / xml_name
            xml_path.write_bytes(xml_bytes)
            pulled["xml_file"] = str(xml_path)
        except Exception:
            pass

        result = {"ptp": ptp_res, "pulled": pulled}
        (out_dir / "rec.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
        return result

    def patch_cmd(self, action: str, spec_path: Path) -> str:
        if action not in ("check", "apply", "restore"):
            raise ValueError(f"Unsupported patch action: {action}")
        spec_bytes = spec_path.read_bytes()
        self.push_fn(self.host, REMOTE_SPEC, spec_bytes)
        try:
            out = self.sh(f"{REMOTE_PATCH_CTL} {action} {REMOTE_SPEC}").strip()
        finally:
            self.sh(f"rm -f {REMOTE_SPEC}")
        if "STATE=MISMATCH" in out or "STATE=ORIL_MISMATCH" in out or "STATE=WRITE_ERR" in out or "STATE=BAD_SPEC" in out:
            raise RuntimeError(f"ram_patch_ctl {action} failed: {out}")
        return out

    def ab_test(
        self,
        spec_path: Path,
        out_dir: Path,
        *,
        seconds: float = 3.0,
        pull: str = "probe",
    ) -> dict[str, Any]:
        out_dir.mkdir(parents=True, exist_ok=True)
        u0 = self.uptime()
        pre_state = self.patch_cmd("check", spec_path)

        a_dir = out_dir / "A_stock"
        a_dir.mkdir(parents=True, exist_ok=True)
        a_snap = self.snap(a_dir / "liveview.jpg")
        a_rec = self.rec(a_dir, seconds=seconds, pull=pull)

        apply_out = self.patch_cmd("apply", spec_path)
        restore_out = ""
        post_state = ""
        try:
            u1 = self.uptime()
            if u1 < u0:
                raise RuntimeError(f"Camera rebooted during apply ({u1} < {u0})")

            b_dir = out_dir / "B_patched"
            b_dir.mkdir(parents=True, exist_ok=True)
            b_snap = self.snap(b_dir / "liveview.jpg")
            b_rec = self.rec(b_dir, seconds=seconds, pull=pull)
        finally:
            try:
                restore_out = self.patch_cmd("restore", spec_path)
                post_state = self.patch_cmd("check", spec_path)
            except Exception as exc:
                restore_out = f"RESTORE_ERROR: {exc}"

        u2 = self.uptime()
        if u2 < u1:
            raise RuntimeError(f"Camera rebooted during B/restore ({u2} < {u1})")

        report = {
            "spec": str(spec_path),
            "uptime": {"start": u0, "after_apply": u1, "after_restore": u2, "monotonic": u0 <= u1 <= u2},
            "patch": {"pre": pre_state, "apply": apply_out, "restore": restore_out, "post": post_state},
            "A_stock": {"snap": a_snap, "rec": a_rec},
            "B_patched": {"snap": b_snap, "rec": b_rec},
        }
        (out_dir / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
        summary = (
            f"# Camera Lab A/B Report\n\n"
            f"- **Spec:** `{spec_path}`\n"
            f"- **Uptime:** `{u0:.2f} -> {u1:.2f} -> {u2:.2f}` (monotonic={u0 <= u1 <= u2})\n"
            f"- **Patch:** pre=`{pre_state}` | apply=`{apply_out}` | restore=`{restore_out}` | post=`{post_state}`\n"
            f"- **A clip:** `{a_rec['pulled']['clip']}`\n"
            f"- **B clip:** `{b_rec['pulled']['clip']}`\n"
        )
        (out_dir / "summary.md").write_text(summary, encoding="utf-8")
        return report


def run_ffprobe(mp4_path: Path) -> dict[str, Any] | None:
    if not shutil.which("ffprobe"):
        return None
    proc = subprocess.run(
        ["ffprobe", "-v", "quiet", "-print_format", "json", "-show_streams", "-show_format", str(mp4_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return json.loads(proc.stdout)


def extract_first_frame(mp4_path: Path, out_png: Path) -> bool:
    if not shutil.which("ffmpeg"):
        return False
    proc = subprocess.run(
        ["ffmpeg", "-y", "-v", "quiet", "-i", str(mp4_path), "-frames:v", "1", str(out_png)],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0 and out_png.is_file()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Autonomous ILCE-6400 Lab Orchestrator")
    parser.add_argument("--host", default="192.168.100.17", help="Camera TCP debugger IP")
    sub = parser.add_subparsers(dest="command", required=True)

    p_dep = sub.add_parser("deploy", help="Push sd_clip_read and ram_patch_ctl to /tmp_bt")
    p_dep.add_argument("--build-dir", type=Path, default=DEFAULT_BUILD_DIR)

    p_hlth = sub.add_parser("health", help="Read-only camera health check")
    p_hlth.add_argument("--no-ptp", action="store_true")

    p_snap = sub.add_parser("snap", help="Capture PTP liveview JPEG")
    p_snap.add_argument("--out", type=Path, required=True)

    p_rec = sub.add_parser("rec", help="Trigger PTP REC and pull clip via sd_clip_read")
    p_rec.add_argument("--seconds", type=float, default=3.0)
    p_rec.add_argument("--pull", choices=("none", "probe", "full"), default="probe")
    p_rec.add_argument("--out-dir", type=Path, default=None)

    p_ab = sub.add_parser("ab-test", help="Closed-loop A/B test with automatic restore")
    p_ab.add_argument("--spec", type=Path, required=True)
    p_ab.add_argument("--seconds", type=float, default=3.0)
    p_ab.add_argument("--pull", choices=("none", "probe", "full"), default="probe")
    p_ab.add_argument("--out-dir", type=Path, default=None)

    args = parser.parse_args(argv)
    lab = CameraLabClient(args.host)
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")

    if args.command == "deploy":
        print(json.dumps(lab.deploy(args.build_dir), indent=2))
        return 0
    if args.command == "health":
        print(json.dumps(lab.health(include_ptp=not args.no_ptp), indent=2))
        return 0
    if args.command == "snap":
        print(json.dumps(lab.snap(args.out), indent=2))
        return 0
    if args.command == "rec":
        out = args.out_dir or (ROOT / "artifacts" / "tests" / f"lab-rec-{ts}")
        print(json.dumps(lab.rec(out, seconds=args.seconds, pull=args.pull), indent=2))
        return 0
    if args.command == "ab-test":
        out = args.out_dir or (ROOT / "artifacts" / "tests" / f"lab-ab-{ts}")
        print(json.dumps(lab.ab_test(args.spec, out, seconds=args.seconds, pull=args.pull), indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
