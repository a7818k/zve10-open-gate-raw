"""Tests for tools/wifisync_diag.py using a fake debugger (no camera, no USB)."""
from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from src.a6400 import usb_debug_ring
from tools import camera_debugger as cd
from tools import wifisync_diag as wd

KLOG = (
    "[    1.0] WARMBOOT\n"
    "[    2.0] dhd: request_cmd52 fail\n"
    "[    3.0] dhd: request_cmd52 fail\n"
    "[    4.0] Entering exception monitor\n"
    "[    5.0] mmc: page allocation failure: order:4\n"
    "[    0.5] WARMBOOT\n"
    "[    1.5] Oops: 17 mac 00:11:22:AA:bb:CC\n"
    "[    2.5] Kernel panic - not syncing\n"
)
WIFISYNC_LOG = "mod_on 0\nworker_start 0\nreq 1\nreq_end 1\nap_up 0\nfolder_changed 1\nwake_detected 0\nmod_off 0\nlog_full 0\nnoise 5\n"
DF = "Filesystem 1K-blocks Used Available Use% Mounted on\ntmpfs 10000 2500 7500 25% /tmp_bt\n"


class FakeDebugger:
    """Mimics the camera_debugger.Debugger methods that wifisync_diag may call."""

    def __init__(self, files=None, execs=None, v1=False, ring_error=None):
        self.files = files or {}
        self.execs = execs or {}
        self.v1 = v1
        self.ring_error = ring_error
        self.exec_log = []
        self.read_log = []
        self.ring_calls = 0
        self.writes = []

    def read_all(self, path, limit=0):
        self.read_log.append(path)
        if path not in self.files:
            raise cd.DebuggerError(-2, b"No such file")
        return self.files[path].encode(), False

    def request(self, op, payload=b"", arg0=0, arg1=0):
        if op != cd.OP_EXEC:
            self.writes.append(op)
            raise AssertionError(f"unexpected op {op}")
        command = payload.decode()
        self.exec_log.append(command)
        flags = 1 if command in getattr(self, "truncated_execs", ()) else 0   # daemon TRUNCATED bit
        status = getattr(self, "exit_codes", {}).get(command, 0)
        return {"status": status, "flags": flags, "payload": self.execs.get(command, "").encode(), "arg0": 0, "arg1": 0}

    def dmesg(self):
        if self.v1:
            raise cd.DebuggerError(-38, b"")
        return b"kernel text", 11, None

    def ring_capture(self):
        self.ring_calls += 1
        if self.v1:
            raise cd.DebuggerError(-38, b"")
        if self.ring_error:
            raise self.ring_error
        return b"ring", {}, {}, {}

    def push(self, *a, **k):  # must never be called
        raise AssertionError("push called")


def good_debugger(v1=False):
    return FakeDebugger(
        files={"/tmp_bt/mods/wifisync.log": WIFISYNC_LOG, "/tmp_bt/wifisync/ap.state": "up 36",
               "/proc/klog": KLOG},
        execs={"df /tmp_bt": DF, "cat /proc/uptime": "123.4 100.0\n",
               wd.DMESG_GREP: "dhd: wlan0 up\n"}, v1=v1)


class AllowListTest(unittest.TestCase):
    def test_refuses_commands_outside_allow_list(self):
        fake = FakeDebugger()
        ro = wd.ReadOnlyDebugger(fake)
        for bad in ("rm -rf /tmp_bt", "cat /proc/uptime; reboot", "ls -l /", "echo x > /tmp_bt/a",
                    "dmesg | grep -i foo"):
            with self.assertRaises(wd.RefusedCommand):
                ro.exec_readonly(bad)
        self.assertEqual(fake.exec_log, [])

    def test_allowed_commands_pass_through(self):
        fake = FakeDebugger(execs={"cat /proc/uptime": "1 2"})
        self.assertEqual(wd.ReadOnlyDebugger(fake).exec_readonly("cat /proc/uptime"), (b"1 2", False, 0))

    def test_collect_only_sends_allow_listed_commands(self):
        fake = good_debugger()
        with tempfile.TemporaryDirectory() as tmp:
            wd.collect(fake, tmp)
        self.assertEqual(sorted(fake.exec_log), sorted(wd.EXEC_ALLOWLIST))
        self.assertEqual(fake.writes, [])


class SummaryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.steps, self.summary = wd.collect(good_debugger(), self.tmp.name)

    def test_artifacts_saved(self):
        out = Path(self.tmp.name)
        self.assertEqual((out / "klog.txt").read_text(), KLOG)
        self.assertTrue((out / "summary.txt").is_file())

    def test_klog_split_and_flags(self):
        boots = wd.analyze_klog(KLOG)
        self.assertEqual(len(boots), 2)
        self.assertEqual(boots[0]["cmd52"], 2)
        self.assertEqual(boots[0]["flags"], {"exception monitor": 1, "page allocation failure": 1})
        self.assertEqual(boots[1]["flags"], {"Oops": 1, "panic": 1})
        self.assertIn("2 boot segment(s)", self.summary)
        self.assertIn("request_cmd52 x2", self.summary)

    def test_older_boot_without_marker(self):
        boots = wd.analyze_klog("old tail\n[ 1.0] WARMBOOT\nnew\n")
        self.assertEqual([b["starts_with_warmboot"] for b in boots], [False, True])

    def test_events(self):
        counts, lines = wd.extract_events(WIFISYNC_LOG)
        self.assertEqual(counts["req"], 1)
        self.assertEqual(counts["req_end"], 1)
        for name in ("mod_on", "mod_off", "ap_up", "wake_detected", "worker_start", "folder_changed", "log_full"):
            self.assertEqual(counts[name], 1, name)
        self.assertNotIn("noise", counts)
        self.assertEqual(len(lines), 9)

    def test_tmp_bt_usage(self):
        self.assertEqual(wd.parse_df(DF)["use_percent"], 25)
        self.assertIn("/tmp_bt: 2500 of 10000 KB used (25%)", self.summary)

    def test_missing_file_reported(self):
        by_name = {s["name"]: s for s in self.steps}
        self.assertEqual(by_name["ap.log"]["status"], "missing")
        self.assertIn("ap.log: not available", self.summary)


class V1DebuggerTest(unittest.TestCase):
    def test_minus_38_reported_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            steps, summary = wd.collect(good_debugger(v1=True), tmp, with_ring=True)
            by_name = {s["name"]: s for s in steps}
            self.assertEqual(by_name["dmesg-op.txt"]["status"], "unsupported")
            self.assertEqual(by_name["klog-ring.bin"]["status"], "unsupported")
            self.assertIn("error -38", summary)
            self.assertEqual(by_name["klog.txt"]["status"], "ok")
            self.assertFalse((Path(tmp) / "dmesg-op.txt").exists())


class RingFailureTest(unittest.TestCase):
    """ring_capture() raises RingFormatError (a ValueError) when the kept ring is
    invalid or changes between the receipt and the dump; that must not lose the summary."""

    def test_invalid_ring_is_reported_and_summary_still_written(self):
        fake = good_debugger()
        fake.ring_error = usb_debug_ring.RingFormatError("klog ring unavailable: klog_magic_mismatch(0x00000000)")
        with tempfile.TemporaryDirectory() as tmp:
            steps, summary = wd.collect(fake, tmp, with_ring=True)
            by_name = {s["name"]: s for s in steps}
            self.assertEqual(by_name["klog-ring.bin"]["status"], "error")
            self.assertIn("klog_magic_mismatch", by_name["klog-ring.bin"]["detail"])
            self.assertEqual(by_name["klog.txt"]["status"], "ok")
            self.assertTrue((Path(tmp) / "summary.txt").is_file())
            self.assertFalse((Path(tmp) / "klog-ring.bin").exists())

    def test_main_does_not_blame_a_missing_camera_for_a_bad_ring(self):
        @contextlib.contextmanager
        def fake(*a, **k):
            debugger = good_debugger()
            debugger.ring_error = usb_debug_ring.RingFormatError("ring/receipt mismatch: crc32")
            yield debugger
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err), \
                tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(wd.main(["collect", "--out", tmp, "--with-ring"], connect=fake), 0)
        self.assertNotIn("No camera found", err.getvalue())


class RingOptInTest(unittest.TestCase):
    """The ring readout makes the camera daemon pread() the whole 128 KiB klog region
    from /dev/mem on every request; /proc/klog already gives the same text."""

    def test_default_collect_never_asks_for_the_ring(self):
        fake = good_debugger()
        with tempfile.TemporaryDirectory() as tmp:
            steps, summary = wd.collect(fake, tmp)
            self.assertEqual(fake.ring_calls, 0)
            self.assertNotIn("klog-ring.bin", [s["name"] for s in steps])
            self.assertFalse((Path(tmp) / "klog-ring.bin").exists())
            self.assertEqual({s["name"]: s for s in steps}["klog.txt"]["status"], "ok")

    def test_with_ring_reads_it_once(self):
        fake = good_debugger()
        with tempfile.TemporaryDirectory() as tmp:
            steps, _summary = wd.collect(fake, tmp, with_ring=True)
            self.assertEqual(fake.ring_calls, 1)
            self.assertEqual((Path(tmp) / "klog-ring.bin").read_bytes(), b"ring")

    def test_cli_flag(self):
        args = wd.build_parser().parse_args(["collect", "--out", "x"])
        self.assertFalse(args.with_ring)
        self.assertTrue(wd.build_parser().parse_args(["collect", "--out", "x", "--with-ring"]).with_ring)


class RedactionTest(unittest.TestCase):
    def test_redact_macs(self):
        self.assertEqual(wd.redact_macs("a 00:11:22:AA:bb:CC b 00-11-22-33-44-55"),
                         "a xx:xx:xx:xx:xx:xx b xx:xx:xx:xx:xx:xx")

    def test_summary_redacted_but_artifact_raw(self):
        with tempfile.TemporaryDirectory() as tmp:
            _steps, summary = wd.collect(good_debugger(), tmp)
            self.assertNotIn("00:11:22", summary)
            self.assertIn("00:11:22", (Path(tmp) / "klog.txt").read_text())


class SsidRedactionTest(unittest.TestCase):
    """wifisync_ap.sh writes "state=ACTIVE chanspec=<spec> ssid=<ssid> ip=<ip>" to ap.state."""

    def test_ssid_from_ap_state_is_not_in_the_summary(self):
        fake = good_debugger()
        fake.files["/tmp_bt/wifisync/ap.state"] = "state=ACTIVE chanspec=36/80 ssid=Maison Dupont 5G ip=192.168.122.1\n"
        with tempfile.TemporaryDirectory() as tmp:
            _steps, summary = wd.collect(fake, tmp)
            self.assertNotIn("Dupont", summary)
            self.assertNotIn("Maison", summary)
            self.assertIn("state=ACTIVE chanspec=36/80 ssid=<redacted>", summary)
            self.assertIn("Maison Dupont 5G", (Path(tmp) / "ap.state").read_text())

    def test_redact_ssid(self):
        self.assertEqual(wd.redact_ssid("state=ACTIVE chanspec=36/80 ssid=a b ip=192.168.122.1"),
                         "state=ACTIVE chanspec=36/80 ssid=<redacted> ip=192.168.122.1")
        self.assertEqual(wd.redact_ssid("state=OFF"), "state=OFF")
        self.assertEqual(wd.redact_ssid("ssid=tail with spaces"), "ssid=<redacted>")


class ApLogTest(unittest.TestCase):
    """The lines wifisync_ap.sh really writes with say(): "[wifisync] <word> ..."."""

    AP_LOG = ("[wifisync] down\n[wifisync] bands a b\n[wifisync] chanspec 36/80\n"
              "[wifisync] up ok 36/80\n[wifisync] busy Sony WiFi ON\n[wifisync] dhcpd_failed\n"
              "insmod: can't insert '/usr/kmod/compat.ko': File exists\n")

    def test_ap_script_lines_are_events(self):
        counts, lines = wd.extract_events(self.AP_LOG)
        self.assertEqual(counts, {"down": 1, "bands": 1, "chanspec": 1, "up": 1, "busy": 1, "dhcpd_failed": 1})
        self.assertEqual(len(lines), 6)

    def test_summary_shows_the_ap_log(self):
        fake = good_debugger()
        fake.files["/tmp_bt/wifisync/ap.log"] = self.AP_LOG
        with tempfile.TemporaryDirectory() as tmp:
            _steps, summary = wd.collect(fake, tmp)
        self.assertIn("up ok 36/80", summary)
        self.assertNotIn("ap.log: no events", summary)


class ReadAllowListTest(unittest.TestCase):
    def test_refuses_paths_outside_the_read_allow_list(self):
        fake = FakeDebugger()
        ro = wd.ReadOnlyDebugger(fake)
        for bad in ("/dev/stream", "/dev/mem", "/dev/kmem", "/setting/Backup.bin", "/proc/kcore",
                    "/tmp_bt/wifisync/wpa.conf", "/tmp_bt/wifisync/../../dev/mem"):
            with self.assertRaises(wd.RefusedCommand):
                ro.read_file(bad)
        self.assertEqual(fake.read_log, [])

    def test_collect_reads_exactly_the_documented_files(self):
        fake = good_debugger()
        with tempfile.TemporaryDirectory() as tmp:
            wd.collect(fake, tmp)
        self.assertEqual(sorted(fake.read_log), sorted([
            "/proc/klog", "/tmp_bt/mods/wifisync.log", "/tmp_bt/wifisync/ap.log", "/tmp_bt/wifisync/ap.state"]))


class MainTest(unittest.TestCase):
    def test_no_camera_message(self):
        @contextlib.contextmanager
        def no_camera(*a, **k):
            raise RuntimeError("Expected one existing MSC/MTP camera; found 0.")
            yield
        err = io.StringIO()
        with contextlib.redirect_stderr(err), tempfile.TemporaryDirectory() as tmp:
            code = wd.main(["collect", "--out", tmp], connect=no_camera)
        self.assertEqual(code, 2)
        self.assertIn("Mass Storage", err.getvalue())

    def test_main_success(self):
        @contextlib.contextmanager
        def fake(*a, **k):
            yield good_debugger()
        with contextlib.redirect_stdout(io.StringIO()), tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(wd.main(["collect", "--out", tmp], connect=fake), 0)


class FindPmcaTest(unittest.TestCase):
    def _make(self, base):
        pm = base / ".cache" / "Sony-PMCA-RE" / "pmca" / "usb"
        pm.mkdir(parents=True)
        (pm / "sony.py").write_text("")
        return base / ".cache" / "Sony-PMCA-RE"

    def test_found_from_nested_worktree(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            want = self._make(repo)
            root = repo / ".claude" / "worktrees" / "wt"
            root.mkdir(parents=True)
            self.assertEqual(wd.find_pmca(root), want)

    def test_the_repo_cache_of_the_tool_itself_is_found_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            self._make(outer)
            inner = outer / "repo"
            want = self._make(inner)
            self.assertEqual(wd.find_pmca(inner / "tools"), want)

    def test_no_private_layout_is_searched(self):
        """ref/sony-pmca-re (the owner's own layout) is not part of the search."""
        with tempfile.TemporaryDirectory() as tmp:
            for rel in ("ref/sony-pmca-re", "photo/ref/sony-pmca-re"):
                pm = Path(tmp) / rel / "pmca" / "usb"
                pm.mkdir(parents=True)
                (pm / "sony.py").write_text("")
            root = Path(tmp) / "photo" / "repo"
            root.mkdir(parents=True, exist_ok=True)
            self.assertIsNone(wd.find_pmca(root))
        self.assertNotIn("sony-pmca-re", Path(wd.__file__).read_text())

    def test_explicit_wins_and_missing_is_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            want = Path(tmp) / "other"
            pm = want / "pmca" / "usb"
            pm.mkdir(parents=True)
            (pm / "sony.py").write_text("")
            self._make(Path(tmp) / "x")
            self.assertEqual(wd.find_pmca(Path(tmp) / "x", explicit=want), want)
            self.assertIsNone(wd.find_pmca(Path(tmp) / "nowhere"))

    def test_the_located_copy_is_the_one_camera_debugger_imports(self):
        """camera_debugger's own search must not put another copy in front of ours."""
        with tempfile.TemporaryDirectory() as tmp:
            ours = Path(tmp) / "ours"
            other = Path(tmp) / "other"
            for base in (ours, other):
                (base / "pmca" / "usb").mkdir(parents=True)
                (base / "pmca" / "usb" / "sony.py").write_text("")
                (base / "config.py").write_text("")
            saved = list(sys.path)
            try:
                with mock.patch.object(cd, "ROOT", other.parent / "x"), \
                        mock.patch.object(cd, "_PINNED_PMCA", None):
                    (other.parent / "x" / ".cache").mkdir(parents=True)
                    (other.parent / "x" / ".cache" / "Sony-PMCA-RE").symlink_to(other)
                    wd.ensure_pmca(explicit=ours)
                    self.assertEqual(cd._ensure_pmca_path(), ours)
                    self.assertEqual(sys.path[0], str(ours))
                    self.assertNotIn(str(other), sys.path)
            finally:
                sys.path[:] = saved


class OutputDirTest(unittest.TestCase):
    """A second run into the same folder must not replace the first klog.txt (the kept
    ring of a crash is overwritten on the camera by the next boot), nor leave the first
    run's files next to a new summary when a step fails the second time."""

    def test_collect_refuses_a_folder_that_holds_a_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            wd.collect(good_debugger(), tmp)
            first = (Path(tmp) / "klog.txt").read_text()
            second = good_debugger()
            second.files["/proc/klog"] = "[    1.0] WARMBOOT\nnothing left of the crash\n"
            with self.assertRaises(wd.OutputDirNotEmpty):
                wd.collect(second, tmp)
            self.assertEqual((Path(tmp) / "klog.txt").read_text(), first)
            self.assertEqual(second.read_log, [])
            self.assertEqual(second.exec_log, [])

    def test_other_files_in_the_folder_do_not_matter(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".DS_Store").write_bytes(b"x")
            (Path(tmp) / "notes.txt").write_text("mine")
            steps, _summary = wd.collect(good_debugger(), tmp)
            self.assertTrue((Path(tmp) / "summary.txt").is_file())

    def test_main_refuses_before_it_talks_to_the_camera(self):
        def never(*a, **k):
            raise AssertionError("connect called")
        err = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "summary.txt").write_text("earlier run")
            with contextlib.redirect_stderr(err):
                code = wd.main(["collect", "--out", tmp], connect=never)
            self.assertEqual(code, 2)
            self.assertIn(tmp, err.getvalue())
            self.assertNotIn("No camera found", err.getvalue())
            self.assertEqual((Path(tmp) / "summary.txt").read_text(), "earlier run")


class MainErrorsTest(unittest.TestCase):
    """Only "found 0" means no camera. Anything else is reported as what it is."""

    def _run(self, exc, argv=None):
        @contextlib.contextmanager
        def failing(*a, **k):
            raise exc
            yield
        err = io.StringIO()
        with contextlib.redirect_stderr(err), tempfile.TemporaryDirectory() as tmp:
            code = wd.main(argv or ["collect", "--out", tmp], connect=failing)
        return code, err.getvalue()

    def test_two_cameras_is_not_no_camera(self):
        code, err = self._run(RuntimeError("Expected one existing MSC/MTP camera; found 2. No mode switch attempted."))
        self.assertEqual(code, 2)
        self.assertIn("found 2", err)
        self.assertNotIn("No camera found", err)

    def test_busy_debugger_is_not_no_camera(self):
        code, err = self._run(TimeoutError("Another workspace client is using the camera debugger"))
        self.assertEqual(code, 2)
        self.assertIn("Another workspace client", err)
        self.assertNotIn("No camera found", err)

    def test_tcp_without_host_is_a_message_not_a_traceback(self):
        code, err = self._run(ValueError("TCP transport requires --host or A6400_DEBUG_HOST"))
        self.assertEqual(code, 2)
        self.assertIn("--host", err)
        self.assertNotIn("No camera found", err)

    def test_found_0_still_explains_how_to_plug_the_camera(self):
        code, err = self._run(RuntimeError("Expected one existing MSC/MTP camera; found 0."))
        self.assertEqual(code, 2)
        self.assertIn("No camera found", err)

    def test_unwritable_output_folder_is_not_a_camera_problem(self):
        @contextlib.contextmanager
        def fake(*a, **k):
            yield good_debugger()
        err = io.StringIO()
        with contextlib.redirect_stderr(err), tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "file"
            blocker.write_text("not a folder")
            code = wd.main(["collect", "--out", str(blocker / "diag")], connect=fake)
        self.assertEqual(code, 2)
        self.assertIn("cannot write", err.getvalue())
        self.assertNotIn("No camera found", err.getvalue())
        self.assertNotIn("could not talk to the camera", err.getvalue())


class PmcaOptionTest(unittest.TestCase):
    """--pmca names the checkout to use. A folder that is not one must stop the run:
    falling back to another copy would run code the user did not choose, under sudo."""

    def test_find_pmca_rejects_an_explicit_folder_that_is_not_a_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            photo = Path(tmp) / "photo"
            pm = photo / ".cache" / "Sony-PMCA-RE" / "pmca" / "usb"
            pm.mkdir(parents=True)
            (pm / "sony.py").write_text("")
            wrong = Path(tmp) / "typo"
            wrong.mkdir()
            with self.assertRaises(wd.PmcaNotFound):
                wd.find_pmca(photo / "repo", explicit=wrong)

    def test_main_stops_before_the_camera_on_a_wrong_pmca(self):
        def never(*a, **k):
            raise AssertionError("connect called")
        err = io.StringIO()
        before = list(sys.path)
        with contextlib.redirect_stderr(err), tempfile.TemporaryDirectory() as tmp:
            code = wd.main(["collect", "--out", str(Path(tmp) / "d"), "--pmca", str(Path(tmp) / "nope")],
                           connect=never)
        self.assertEqual(code, 2)
        self.assertIn("--pmca", err.getvalue())
        self.assertIn("nope", err.getvalue())
        self.assertEqual(sys.path, before)

    def test_a_wrong_pmca_leaves_no_output_folder_behind(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "d"
            with contextlib.redirect_stderr(io.StringIO()):
                code = wd.main(["collect", "--out", str(out), "--pmca", str(Path(tmp) / "nope")],
                               connect=lambda *a, **k: None)
            self.assertEqual(code, 2)
            self.assertFalse(out.exists())

    def test_an_injected_connect_does_not_put_a_checkout_on_sys_path(self):
        """Tests (and other callers with their own transport) must not get whatever
        ref/sony-pmca-re sits above the repository added to the import path."""
        @contextlib.contextmanager
        def fake(*a, **k):
            yield good_debugger()
        before = list(sys.path)
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(wd, "find_pmca", return_value=Path(tmp) / "some-checkout") as finder, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(wd.main(["collect", "--out", str(Path(tmp) / "d")], connect=fake), 0)
        self.assertEqual(sys.path, before)
        finder.assert_not_called()


class ExecTruncationTest(unittest.TestCase):
    """The camera daemon keeps the first 4064 bytes of a command's output and drops the
    rest, so a long `dmesg | grep` loses its newest lines: the ones about the failure."""

    def _collect(self, v1):
        fake = good_debugger(v1=v1)
        fake.truncated_execs = {wd.DMESG_GREP}
        with tempfile.TemporaryDirectory() as tmp:
            return wd.collect(fake, tmp)

    def test_step_says_which_end_is_missing(self):
        steps, _summary = self._collect(v1=False)
        step = {s["name"]: s for s in steps}["dmesg-grep.txt"]
        self.assertEqual(step["status"], "truncated")
        self.assertIn("newest lines are missing", step["detail"])

    def test_summary_points_to_the_full_log_on_a_v2_debugger(self):
        _steps, summary = self._collect(v1=False)
        line = [l for l in summary.splitlines() if l.strip().startswith("dmesg grep lines")][0]
        self.assertIn("newest lines are missing", line)
        self.assertIn("dmesg-op.txt", line)

    def test_summary_does_not_point_to_a_file_a_v1_debugger_cannot_give(self):
        _steps, summary = self._collect(v1=True)
        line = [l for l in summary.splitlines() if l.strip().startswith("dmesg grep lines")][0]
        self.assertIn("newest lines are missing", line)
        self.assertNotIn("dmesg-op.txt", line)

    def test_a_truncated_file_read_keeps_its_own_wording(self):
        class Capped(FakeDebugger):
            def read_all(self, path, limit=0):
                data, _ = super().read_all(path, limit)
                return data, path == "/proc/klog"
        fake = Capped(files={"/proc/klog": KLOG})
        with tempfile.TemporaryDirectory() as tmp:
            steps, _summary = wd.collect(fake, tmp)
        step = {s["name"]: s for s in steps}["klog.txt"]
        self.assertEqual(step["status"], "truncated")
        self.assertNotIn("newest", step["detail"])


if __name__ == "__main__":
    unittest.main()


class ExecExitStatusTest(unittest.TestCase):
    """A command that ran but exited non-zero must not look like a clean read."""

    def _collect(self, codes, execs=None):
        fake = good_debugger()
        fake.exit_codes = codes
        if execs:
            fake.execs.update(execs)
        with tempfile.TemporaryDirectory() as tmp:
            steps, summary = wd.collect(fake, tmp)
        return {s["name"]: s for s in steps}, summary

    def test_nonzero_exit_is_recorded_in_the_step(self):
        steps, _ = self._collect({"cat /proc/modules": 1}, {"cat /proc/modules": "cat: no such file"})
        step = steps["modules.txt"]
        self.assertEqual(step["status"], "failed")
        self.assertEqual(step["exit_status"], 1)
        self.assertIn("exit status 1", step["detail"])
        self.assertEqual(step["data"], b"cat: no such file")  # the output is still kept

    def test_nonzero_exit_is_in_the_summary(self):
        _, summary = self._collect({"cat /proc/modules": 127})
        line = [l for l in summary.splitlines() if l.strip().startswith("modules.txt")][0]
        self.assertIn("failed", line)
        self.assertIn("exit status 127", line)

    def test_failed_output_is_not_counted_as_data(self):
        _, summary = self._collect({"cat /proc/modules": 1}, {"cat /proc/modules": "cat: error\nline2"})
        self.assertIn("loaded modules: not available", summary)

    def test_zero_exit_has_no_exit_note(self):
        steps, summary = self._collect({})
        self.assertEqual(steps["uptime.txt"]["exit_status"], 0)
        self.assertNotIn("exit status", summary)

    def test_grep_without_a_match_is_not_a_failure(self):
        steps, summary = self._collect({wd.DMESG_GREP: 1}, {wd.DMESG_GREP: ""})
        step = steps["dmesg-grep.txt"]
        self.assertEqual(step["status"], "ok")
        self.assertEqual(step["exit_status"], 1)
        self.assertIn("no line matched", step["detail"])

    def test_file_reads_have_no_exit_status(self):
        steps, _ = self._collect({})
        self.assertIsNone(steps["klog.txt"]["exit_status"])
