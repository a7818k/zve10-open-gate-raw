"""artifacts_gc only plans deletions of derived or stale unpinned run data."""
import os
import tempfile
import time
import unittest
from pathlib import Path

from tools.research import artifacts_gc as gc


def _mk(p: Path, size=1, age_days=0):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b"x" * size)
    t = time.time() - age_days * 86400
    os.utime(p, (t, t))


class ArtifactsGcTests(unittest.TestCase):
    def test_plan(self):
        with tempfile.TemporaryDirectory() as d:
            art = Path(d)
            an = art / "a6700-boot" / "analysis"
            _mk(an / "run-new" / "emmc.qcow2")
            _mk(an / "run-new" / "uart0.log")
            _mk(an / "run-new" / "unimp.log", 3 * 1048576)
            _mk(an / "run-old" / "uart0.log")
            _mk(an / "run-pinned" / "uart0.log")
            _mk(an / "run-kept" / "uart0.log")
            _mk(an / "run-kept" / ".keep")
            for n in ("run-old", "run-pinned", "run-kept"):
                t = time.time() - 40 * 86400
                os.utime(an / n, (t, t))
            _mk(art / "firmware" / "fw.bin", 5)
            got = {p.relative_to(art).as_posix(): why
                   for p, _, why in gc.plan(art, {"run-pinned"}, 14, 1)}
            self.assertEqual(set(got), {
                "a6700-boot/analysis/run-new/emmc.qcow2",
                "a6700-boot/analysis/run-new/unimp.log",
                "a6700-boot/analysis/run-old"})
            self.assertTrue((art / "firmware" / "fw.bin").exists())


if __name__ == "__main__":
    unittest.main()
