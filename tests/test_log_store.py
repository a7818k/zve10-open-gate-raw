import gzip
import hashlib
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from tools.research import log_store as ls

TEXT = ("A6700 line %d: " + "x" * 60 + "\n")


def _mk(path: Path, lines: int = 2000, age_s: float = 3600) -> bytes:
    data = "".join(TEXT % i for i in range(lines)).encode()
    path.write_bytes(data)
    t = time.time() - age_s
    os.utime(path, (t, t))
    return data


class LogStoreTests(unittest.TestCase):
    def setUp(self):
        self._t = tempfile.TemporaryDirectory()
        self.d = Path(self._t.name)

    def tearDown(self):
        self._t.cleanup()

    def test_roundtrip_and_sidecar(self):
        f = self.d / "stderr.log"
        data = _mk(f)
        r = ls.compress_file(f, min_bytes=1000)
        self.assertFalse(f.exists())
        gz = self.d / "stderr.log.gz"
        self.assertEqual(gzip.decompress(gz.read_bytes()), data)
        side = json.loads((self.d / "compressed.json").read_text())["stderr.log"]
        self.assertEqual(side["original_sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(side["original_bytes"], len(data))
        self.assertEqual(side["gz_sha256"], hashlib.sha256(gz.read_bytes()).hexdigest())
        self.assertEqual(side["gz_bytes"], gz.stat().st_size)
        self.assertEqual(r.original_sha256, side["original_sha256"])
        self.assertGreater(r.ratio, 5)
        self.assertEqual([x[1] for x in ls.verify_dir(self.d)], [True])
        self.assertEqual(list(self.d.glob(".*tmp*")), [])   # no temp left behind

    def test_verify_detects_corruption(self):
        f = self.d / "model.log"
        _mk(f)
        ls.compress_file(f, min_bytes=1000)
        gz = self.d / "model.log.gz"
        raw = bytearray(gz.read_bytes())
        raw[len(raw) // 2] ^= 0xFF
        gz.write_bytes(bytes(raw))
        self.assertFalse(ls.verify_dir(self.d)[0][1])

    def test_refuses_recent_file(self):
        f = self.d / "uart0.log"
        _mk(f, age_s=5)
        with self.assertRaisesRegex(ls.CompressRefused, "modified"):
            ls.compress_file(f, min_bytes=1000, min_age_s=600)
        self.assertTrue(f.exists())

    def test_refuses_small_and_wrong_suffix_and_existing_gz(self):
        small = self.d / "a.log"
        _mk(small, lines=2)
        with self.assertRaises(ls.CompressRefused):
            ls.compress_file(small, min_bytes=1 << 20)
        img = self.d / "disk.img"
        _mk(img)
        with self.assertRaisesRegex(ls.CompressRefused, "suffix"):
            ls.compress_file(img, min_bytes=1)
        binf = self.d / "x.bin"
        _mk(binf)
        with self.assertRaises(ls.CompressRefused):
            ls.compress_file(binf, min_bytes=1)
        f = self.d / "b.log"
        _mk(f)
        (self.d / "b.log.gz").write_bytes(b"x")
        with self.assertRaisesRegex(ls.CompressRefused, "already exists"):
            ls.compress_file(f, min_bytes=1)

    def test_refuses_file_open_by_process(self):
        f = self.d / "stderr.log"
        _mk(f)
        with mock.patch.object(ls, "open_by_process", return_value=[4242]):
            with self.assertRaisesRegex(ls.CompressRefused, "open by pid"):
                ls.compress_file(f, min_bytes=1000)
        self.assertTrue(f.exists())

    def test_real_open_file_is_detected(self):
        if os.name == "nt":
            self.skipTest("no lsof")
        f = self.d / "stderr.log"
        _mk(f)
        with open(f, "rb"):
            holders = ls.open_by_process(f)
        self.assertIn(os.getpid(), holders or [])
        self.assertEqual(ls.open_by_process(f), [])

    def test_changed_during_compress_aborts(self):
        f = self.d / "stderr.log"
        _mk(f)
        real = ls._sha256_gz

        def grow(p):
            with open(f, "ab") as fh:
                fh.write(b"late\n")
            return real(p)

        with mock.patch.object(ls, "_sha256_gz", grow):
            with self.assertRaises(ls.CompressRefused):
                ls.compress_file(f, min_bytes=1000)
        self.assertTrue(f.exists())
        self.assertFalse((self.d / "stderr.log.gz").exists())

    def test_open_log_fallback_text_and_binary(self):
        f = self.d / "stderr.log"
        data = _mk(f)
        self.assertEqual(ls.read_log_text(f).encode(), data)       # plain
        ls.compress_file(f, min_bytes=1000)
        self.assertTrue(ls.log_exists(f))
        self.assertEqual(ls.resolve_log(f), self.d / "stderr.log.gz")
        self.assertEqual(ls.read_log_text(f).encode(), data)       # .gz
        self.assertEqual(ls.read_log_bytes(f), data)
        with ls.open_log(f) as fh:
            self.assertTrue(next(iter(fh)).startswith("A6700 line 0"))
        self.assertEqual(sum(1 for _ in ls.iter_log_lines(f)), 2000)
        self.assertFalse(ls.log_exists(self.d / "missing.log"))
        with self.assertRaises(FileNotFoundError):
            ls.open_log(self.d / "missing.log")
        with self.assertRaises(ValueError):
            ls.open_log(f, "w")

    def test_compress_run_logs_and_summary(self):
        _mk(self.d / "stderr.log")
        _mk(self.d / "cp-uart.log", lines=3)
        (self.d / "summary.json").write_text(json.dumps({"verdict": "exited"}))
        res = ls.compress_run_logs(self.d, min_bytes=1000)
        ls.add_compressed_logs_to_summary(self.d, res)
        self.assertEqual(list(res["compressed"]), ["stderr.log"])
        s = json.loads((self.d / "summary.json").read_text())
        self.assertEqual(s["verdict"], "exited")
        self.assertIn("stderr.log", s["compressed_logs"]["compressed"])
        self.assertTrue((self.d / "cp-uart.log").exists())
        self.assertIsNone(ls.finish_run_logs(self.d, False))

    def test_cli_dry_run_compress_verify_and_recent_dir_skip(self):
        a, b = self.d / "run-a", self.d / "run-b"
        a.mkdir(), b.mkdir()
        _mk(a / "stderr.log")
        _mk(b / "stderr.log")
        os.utime(a, (time.time() - 7200, time.time() - 7200))
        (b / "fresh.txt").write_text("x")     # run-b has a young entry
        self.assertEqual(ls.main(["compress", str(self.d), "--min-bytes", "1000", "--dry-run"]), 0)
        self.assertTrue((a / "stderr.log").exists())
        ls.main(["compress", str(self.d), "--min-bytes", "1000", "--skip-recent-hours", "1"])
        self.assertFalse((a / "stderr.log").exists())
        self.assertTrue((b / "stderr.log").exists())
        self.assertEqual(ls.main(["verify", str(self.d)]), 0)

    def test_protected_segment_skipped(self):
        p = self.d / "usr_full"
        p.mkdir()
        _mk(p / "x.log")
        self.assertEqual(list(ls.iter_candidates([self.d])), [])
        with self.assertRaisesRegex(ls.CompressRefused, "protected"):
            ls.compress_file(p / "x.log", min_bytes=1)


if __name__ == "__main__":
    unittest.main()
