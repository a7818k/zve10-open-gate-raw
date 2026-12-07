"""Unit tests for PTP MovieRec (0xD2C8) and tools/kits/camera_lab.py."""
from __future__ import annotations

from pathlib import Path
import shutil
import struct
import tempfile
import unittest

from tools.kits.camera_lab import (
    CameraLabClient,
    ClipEntry,
    find_new_mp4,
    parse_clip_list,
    parse_clip_stat,
)
from tools.research.sony_ptp_controls import SONY_PROP_MOVIE_REC, SonySettings


def _build_0x9209(props: list[tuple[int, int, int, int, int]]) -> bytes:
    """Build a minimal 0x9209 property payload: (code, dtype, access, enabled, current)."""
    buf = bytearray(struct.pack("<II", len(props), 0))
    fmt = {1: "b", 2: "B", 3: "h", 4: "H", 5: "i", 6: "I"}
    for code, dtype, access, enabled, current in props:
        buf.extend(struct.pack("<HHBB", code, dtype, access, enabled))
        buf.extend(struct.pack("<" + fmt[dtype], current))
        buf.extend(struct.pack("<" + fmt[dtype], current))
        buf.append(0)  # form = 0
    return bytes(buf)


class _FakePtpDriver:
    def __init__(self, payload: bytes, rc: int = 0x2001) -> None:
        self.payload = payload
        self.rc = rc
        self.writes: list[tuple[int, list[int], bytes]] = []

    def sendReadCommand(self, code: int, params: list[int]) -> tuple[int, bytes]:
        if code == 0x9209:
            return 0x2001, self.payload
        raise AssertionError(f"Unexpected read code 0x{code:04x}")

    def sendWriteCommand(self, code: int, params: list[int], data: bytes) -> int:
        self.writes.append((code, list(params), bytes(data)))
        return self.rc


class TestPtpMovieRec(unittest.TestCase):
    def test_toggle_movie_rec_press_and_release(self) -> None:
        payload = _build_0x9209([(SONY_PROP_MOVIE_REC, 4, 2, 1, 1)])
        drv = _FakePtpDriver(payload)
        s = SonySettings(drv)
        s.toggle_movie_rec(press_hold=0.0)
        self.assertEqual(
            drv.writes,
            [
                (0x9207, [SONY_PROP_MOVIE_REC], b"\x02\x00"),
                (0x9207, [SONY_PROP_MOVIE_REC], b"\x01\x00"),
            ],
        )

    def test_toggle_movie_rec_fails_closed_when_disabled(self) -> None:
        payload = _build_0x9209([(SONY_PROP_MOVIE_REC, 4, 2, 0, 1)])
        drv = _FakePtpDriver(payload)
        s = SonySettings(drv)
        with self.assertRaises(RuntimeError):
            s.toggle_movie_rec(press_hold=0.0)
        self.assertEqual(drv.writes, [])


class TestCameraLabOrchestrator(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="cam_lab_test_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_clip_parsers_and_find_new(self) -> None:
        before = parse_clip_list("C0001.MP4 1000 5\nC0001M01.XML 200 6\n")
        after = parse_clip_list("C0001.MP4 1000 5\nC0002.MP4 4096 10\n")
        self.assertEqual(find_new_mp4(before, after), ClipEntry("C0002.MP4", 4096, 10))
        self.assertEqual(parse_clip_stat("SIZE 4096 CLUSTER 10"), (4096, 10))

    def test_ab_test_happy_path_and_reboot_guard(self) -> None:
        spec = self.tmp / "demo.spec"
        spec.write_text("U16 0x035C7010 0x6F05 0x2500\n", encoding="utf-8")

        state = {
            "uptime": 100.0,
            "clips": ["C0001.MP4 1000 5"],
            "next_clip": 2,
            "applied": False,
        }

        def fake_exec(_host: str, cmd: str) -> tuple[int, str]:
            state["uptime"] += 1.0
            if "cat /proc/uptime" in cmd:
                return 0, f"{state['uptime']:.2f} 400.00\n"
            if "sd_clip_read list" in cmd:
                return 0, "LIST_OK\n"
            if "sd_clip_read stat" in cmd:
                name = cmd.split()[2]
                for c in state["clips"]:
                    if c.startswith(name):
                        _, sz, clu = c.split()
                        return 0, f"SIZE {sz} CLUSTER {clu}\n"
                return 1, ""
            if "sd_clip_read dump" in cmd:
                return 0, "DUMP_OK\n"
            if "ram_patch_ctl check" in cmd:
                return 0, ("STATE=APPLIED sites=1" if state["applied"] else "STATE=STOCK sites=1")
            if "ram_patch_ctl apply" in cmd:
                state["applied"] = True
                return 0, "STATE=APPLIED written=1 unchanged=0"
            if "ram_patch_ctl restore" in cmd:
                state["applied"] = False
                return 0, "STATE=STOCK written=1 unchanged=0"
            return 0, ""

        def fake_ptp(args: list[str]) -> dict:
            if args[0] == "snap":
                Path(args[args.index("--out") + 1]).write_bytes(b"\xff\xd8FAKE\xff\xd9")
                return {"width": 1024, "height": 680, "bytes": 8}
            if args[0] == "rec":
                idx = state["next_clip"]
                state["next_clip"] += 1
                state["clips"].append(f"C{idx:04d}.MP4 2048 {10 + idx}")
                return {"recorded_seconds": 1.0, "status": "ok"}
            return {"battery": 95}

        def fake_read(_host: str, remote_path: str) -> bytes:
            if remote_path == "/tmp_bt/.cam_lab_list.txt":
                return ("\n".join(state["clips"]) + "\n").encode("utf-8")
            return b"SLICE_BYTES"

        lab = CameraLabClient(
            "192.168.100.17",
            exec_fn=fake_exec,
            push_fn=lambda _h, _r, _d: None,
            read_fn=fake_read,
            ping_fn=lambda _h: {"ok": True},
            ptp_fn=fake_ptp,
            sleep_fn=lambda _dt: None,
        )
        rep = lab.ab_test(spec, self.tmp / "ab_out", seconds=1.0, pull="probe")
        self.assertTrue(rep["uptime"]["monotonic"])
        self.assertEqual(rep["A_stock"]["rec"]["pulled"]["clip"]["name"], "C0002.MP4")
        self.assertEqual(rep["B_patched"]["rec"]["pulled"]["clip"]["name"], "C0003.MP4")
        self.assertIn("STATE=STOCK", rep["patch"]["post"])
        self.assertTrue((self.tmp / "ab_out" / "summary.md").is_file())

    def test_ab_test_attempts_restore_when_b_rec_fails(self) -> None:
        spec = self.tmp / "fail.spec"
        spec.write_text("U16 0x035C7010 0x6F05 0x2500\n", encoding="utf-8")
        events: list[str] = []
        rec_calls = 0

        def fake_exec(_host: str, cmd: str) -> tuple[int, str]:
            if "cat /proc/uptime" in cmd:
                return 0, "100.00 200.00\n"
            if "sd_clip_read list" in cmd:
                return 0, "LIST_OK\n"
            if "sd_clip_read stat" in cmd:
                return 0, "SIZE 2048 CLUSTER 10\n"
            if "ram_patch_ctl check" in cmd:
                events.append("check")
                return 0, "STATE=STOCK sites=1"
            if "ram_patch_ctl apply" in cmd:
                events.append("apply")
                return 0, "STATE=APPLIED written=1 unchanged=0"
            if "ram_patch_ctl restore" in cmd:
                events.append("restore")
                return 0, "STATE=STOCK written=1 unchanged=0"
            return 0, ""

        def fake_ptp(args: list[str]) -> dict:
            nonlocal rec_calls
            if args[0] == "snap":
                Path(args[args.index("--out") + 1]).write_bytes(b"\xff\xd8FAKE\xff\xd9")
                return {"width": 1024, "height": 576, "bytes": 8}
            if args[0] == "rec":
                rec_calls += 1
                if rec_calls == 2:
                    raise RuntimeError("PTP b_rec failure")
                return {"recorded_seconds": 1.0, "status": "ok"}
            return {}

        def fake_read(_host: str, remote_path: str) -> bytes:
            if remote_path == "/tmp_bt/.cam_lab_list.txt":
                text = "C0001.MP4 1000 5\n" if rec_calls == 0 else "C0001.MP4 1000 5\nC0002.MP4 2048 10\n"
                return text.encode("utf-8")
            return b""

        lab = CameraLabClient(
            "192.168.100.17",
            exec_fn=fake_exec,
            push_fn=lambda _h, _r, _d: None,
            read_fn=fake_read,
            ping_fn=lambda _h: {"ok": True},
            ptp_fn=fake_ptp,
            sleep_fn=lambda _dt: None,
        )
        with self.assertRaises(RuntimeError):
            lab.ab_test(spec, self.tmp / "ab_fail", seconds=1.0, pull="none")
        self.assertEqual(events, ["check", "apply", "restore", "check"])

    def test_list_clips_handles_large_listing_without_stdout_truncation(self) -> None:
        lines = [f"C{i:04d}.MP4 {1024 + i} {100 + i}" for i in range(1, 301)]
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        self.assertGreater(len(payload), 4096)
        removed: list[str] = []

        def fake_exec(_host: str, cmd: str) -> tuple[int, str]:
            if "sd_clip_read list" in cmd:
                return 0, "LIST_OK\n"
            if cmd.startswith("rm -f "):
                removed.append(cmd)
            return 0, ""

        lab = CameraLabClient(
            "192.168.100.17",
            exec_fn=fake_exec,
            read_fn=lambda _h, r: payload if r == "/tmp_bt/.cam_lab_list.txt" else b"",
        )
        clips = lab.list_clips()
        self.assertEqual(len(clips), 300)
        self.assertEqual(clips[-1], ClipEntry("C0300.MP4", 1324, 400))
        self.assertEqual(removed, ["rm -f /tmp_bt/.cam_lab_list.txt"])


if __name__ == "__main__":
    unittest.main()
