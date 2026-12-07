#!/usr/bin/env python3
"""Unit tests for ``tools.research.avcam_batch_map``."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from tools.research import avcam_batch_map as batch


class DiscoverCamerasTests(unittest.TestCase):
    def test_discovers_subdirs_and_bin_files_ignoring_hidden(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".hidden" / "av-cam.bin").parent.mkdir(parents=True)
            (root / ".hidden" / "av-cam.bin").write_bytes(b"x")
            (root / ".ignored.bin").write_bytes(b"x")

            (root / "a7c").mkdir()
            (root / "a7c" / "av-cam.bin").write_bytes(b"a7c")
            (root / "a6600.bin").write_bytes(b"a6600")
            (root / "empty_dir").mkdir()

            cams = batch.discover_cameras(root)
            self.assertEqual([(c.name, c.image_path.name) for c in cams], [
                ("a6600", "a6600.bin"),
                ("a7c", "av-cam.bin"),
            ])

    def test_dry_run_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "zve10").mkdir()
            (root / "zve10" / "av-cam.bin").write_bytes(b"zve10")
            rc = batch.main(["--input-dir", str(root), "--out-dir", str(root / "out"), "--dry-run"])
            self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
