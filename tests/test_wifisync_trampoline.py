"""Runs mods/wifisync/test_wifisync_trampoline.py: the generic capture trampoline's
host checks (needs a C compiler), its ARM build and Unicorn paths (need
arm-linux-gnueabi-gcc and unicorn; skipped by the script otherwise).

Firmware sets come from WIFISYNC_FIRMWARE_DIRS (folders holding libmpr.so, or
usr/lib/libmpr.so, or folders that do); without it only the synthetic function
runs. WIFISYNC_RESOLVER_DIR (the folder of wifisync_resolver.h) adds the adapter.
"""
from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "mods" / "wifisync" / "test_wifisync_trampoline.py"


class GenericTrampolineTest(unittest.TestCase):
    def test_trampoline(self) -> None:
        r = subprocess.run([sys.executable, str(SCRIPT)], cwd=ROOT, capture_output=True, text=True, timeout=1800)
        fails = [line for line in r.stdout.splitlines() if line.startswith("FAIL")]
        self.assertEqual(fails, [], r.stdout[-4000:])
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-2000:])
        self.assertRegex(r.stdout, r"checks=\d+ failures=0")


if __name__ == "__main__":
    unittest.main()
