"""Host report rules for tools.research.host_check, platform-parametrised; no real processes.

The process listing is injected or mocked, so the Windows and POSIX branches are both
exercised on every host.
"""
import os
import tempfile
import unittest
from unittest import mock

from tools.research import host_check as hc

PROCESS_LISTING = (
    "101 01:02:03 /x/qemu-system-aarch64 -M sony-a6700\n"
    "202 00:01 java -classpath x com.xebyte.headless.GhidraMCPHeadlessServer\n"
    "303 00:00 python -m tools.research.a6700_run\n"
)


class ToolsRootStateTests(unittest.TestCase):
    def test_macos_does_not_require_tools_root(self):
        self.assertEqual(hc.tools_root_state("~/a6400-rea-tools", "macos"),
                         "not required on this platform")
        self.assertEqual(hc.tools_root_state("", "macos"), "not required on this platform")

    def test_platform_defaults_to_the_host(self):
        with mock.patch.object(hc, "host_platform", return_value="macos"):
            self.assertEqual(hc.tools_root_state("/nonexistent/rea"),
                             "not required on this platform")

    def test_linux_wsl_and_windows_keep_path_states(self):
        with tempfile.TemporaryDirectory() as tmp:
            for platform in ("linux", "wsl", "windows"):
                with self.subTest(platform=platform):
                    self.assertEqual(hc.tools_root_state(tmp, platform), "set")
                    self.assertEqual(hc.tools_root_state(os.path.join(tmp, "absent"), platform),
                                     "missing")
                    self.assertEqual(hc.tools_root_state("", platform), "-")


class ProcessListingTests(unittest.TestCase):
    def test_posix_uses_ps_with_etime(self):
        with mock.patch.object(hc.os, "name", "posix"), \
                mock.patch.object(hc.subprocess, "run",
                                  return_value=mock.Mock(stdout="", returncode=0)) as run:
            self.assertEqual(hc.process_listing(), "")
        self.assertEqual(run.call_args.args[0], ["ps", "-axo", "pid=,etime=,command="])

    def test_windows_uses_powershell_cim(self):
        with mock.patch.object(hc.os, "name", "nt"), \
                mock.patch.object(hc.subprocess, "run",
                                  return_value=mock.Mock(stdout=PROCESS_LISTING, returncode=0)) as run:
            self.assertEqual(hc.process_listing(), PROCESS_LISTING)
        argv = run.call_args.args[0]
        self.assertEqual(argv[0], "powershell")
        self.assertIn("Win32_Process", argv[-1])

    def test_failed_or_missing_listing_is_none(self):
        with mock.patch.object(hc.subprocess, "run", side_effect=OSError("no ps")):
            self.assertIsNone(hc.process_listing())
        with mock.patch.object(hc.subprocess, "run",
                               return_value=mock.Mock(stdout="", returncode=1)):
            self.assertIsNone(hc.process_listing())


class RunningProcessTests(unittest.TestCase):
    def test_qemu_and_ghidra_are_split_by_command(self):
        with mock.patch.object(hc, "process_listing", return_value=PROCESS_LISTING):
            procs = hc.running_heavy_processes()
        self.assertEqual(procs, {"qemu": [101], "ghidra": [202]})

    def test_unlistable_host_is_unknown_not_idle(self):
        with mock.patch.object(hc, "process_listing", return_value=None):
            procs = hc.running_heavy_processes()
        self.assertEqual(procs, {"qemu": None, "ghidra": None})
        report = {"processes": procs}
        self.assertFalse(hc.sync_safe(report))
        self.assertTrue(hc.handoff_state(report).startswith("UNKNOWN"))

    def test_idle_host_is_safe_and_busy_host_waits(self):
        idle = {"processes": {"qemu": [], "ghidra": []}}
        busy = {"processes": {"qemu": [7], "ghidra": []}}
        self.assertTrue(hc.sync_safe(idle))
        self.assertEqual(hc.handoff_state(idle), "SAFE")
        self.assertEqual(hc.handoff_state(busy), "wait: stop QEMU/Ghidra first")


if __name__ == "__main__":
    unittest.main()
