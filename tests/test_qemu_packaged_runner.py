"""Offline checks for the headless packaged QEMU runner (QM-1)."""
from __future__ import annotations

import inspect
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from tools.research import qemu_packaged_runner as runner
from tools.research.qemu_media import sd_image_file


def _packaged(tmp: str) -> Path:
    data = Path(tmp) / "data"
    data.mkdir()
    (data / "manifest.json").write_text("{}\n")
    return data


class PackagedPresetTests(unittest.TestCase):
    def test_data_dir_requires_a_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(SystemExit):
                runner.resolve_packaged_data_dir(Path(tmp))

    def test_data_dir_is_resolved_from_the_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "data"
            root.mkdir()
            (root / "manifest.json").write_text("{}\n")
            self.assertEqual(runner.resolve_packaged_data_dir(root), root.resolve())

    def test_receipt_inside_the_data_dir_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = _packaged(tmp)
            with self.assertRaises(SystemExit):
                runner.main(["--out-dir", str(data / "run"), "--data-dir", str(data)])

    def test_loadvm_requires_a_snapshot_overlay(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = _packaged(tmp)
            with self.assertRaises(SystemExit):
                runner.main(["--out-dir", str(Path(tmp) / "run"), "--data-dir", str(data),
                             "--loadvm", "ready"])

    def test_mod_requires_the_loader(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = _packaged(tmp)
            mod = Path(tmp) / "x.mod"
            mod.write_bytes(b"mod")
            with self.assertRaises(SystemExit):
                runner.main(["--out-dir", str(Path(tmp) / "run"), "--data-dir", str(data),
                             "--mod", str(mod), "--no-loader"])

    def test_parser_defaults_are_the_packaged_conventions(self):
        args = runner.build_parser().parse_args(["--out-dir", "x"])
        self.assertEqual(args.mode, "boot")
        self.assertTrue(args.nfc_rfdet_idle)
        self.assertTrue(args.norandmaps)
        self.assertFalse(args.packaged)


class OutputPathGuardTests(unittest.TestCase):
    """Every writable destination is refused when it lands in the data dir."""

    def _paths(self, tmp: str, extra: list[str]):
        data = _packaged(tmp)
        args = runner.build_parser().parse_args(
            ["--out-dir", str(Path(tmp) / "run"), "--data-dir", str(data), *extra])
        return runner.resolve_packaged_data_dir(data), args

    def test_snapshot_out_inside_the_data_dir_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            data, args = self._paths(
                tmp, ["--savevm", "ready", "--snapshot-out",
                      str(Path(tmp) / "data" / "snap.qcow2")])
            with self.assertRaises(SystemExit) as ctx:
                runner.resolve_output_paths(args, data)
            self.assertIn("--snapshot-out", str(ctx.exception))

    def test_nested_snapshot_out_inside_the_data_dir_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            data, args = self._paths(
                tmp, ["--savevm", "ready", "--snapshot-out",
                      str(Path(tmp) / "data" / "nested" / "deeper" / "snap.qcow2")])
            with self.assertRaises(SystemExit) as ctx:
                runner.resolve_output_paths(args, data)
            self.assertIn("--snapshot-out", str(ctx.exception))

    def test_snapshot_overlay_inside_the_data_dir_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            data, args = self._paths(
                tmp, ["--loadvm", "ready", "--snapshot-overlay",
                      str(Path(tmp) / "data" / "overlay.qcow2")])
            with self.assertRaises(SystemExit) as ctx:
                runner.resolve_output_paths(args, data)
            self.assertIn("--snapshot-overlay", str(ctx.exception))

    def test_sd_image_inside_the_data_dir_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = _packaged(tmp)
            sd = data / "sd.img"
            sd.write_bytes(b"\0" * 1024)
            args = runner.build_parser().parse_args(
                ["--out-dir", str(Path(tmp) / "run"), "--data-dir", str(data),
                 "--sd-image", str(sd)])
            with self.assertRaises(SystemExit) as ctx:
                runner.resolve_output_paths(args, data.resolve())
            self.assertIn("--sd-image", str(ctx.exception))

    def test_legitimate_outside_paths_are_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            sd = Path(tmp) / "sd.img"
            sd.write_bytes(b"\0" * 1024)
            data, args = self._paths(
                tmp, ["--savevm", "ready",
                      "--snapshot-out", str(Path(tmp) / "snap.qcow2"),
                      "--loadvm", "ready",
                      "--snapshot-overlay", str(Path(tmp) / "overlay.qcow2"),
                      "--sd-image", str(sd)])
            paths = runner.resolve_output_paths(args, data)
            self.assertEqual(paths["out"], (Path(tmp) / "run").resolve())
            self.assertEqual(paths["snapshot_out"], (Path(tmp) / "snap.qcow2").resolve())
            self.assertEqual(paths["overlay"], (Path(tmp) / "overlay.qcow2").resolve())
            self.assertEqual(paths["sd"], sd.resolve())


class SdImageSafetyTests(unittest.TestCase):
    """The SD path is validated as a plain file before any digest or open."""

    def test_missing_path_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                sd_image_file(Path(tmp) / "missing.img")

    def test_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError) as ctx:
                sd_image_file(Path(tmp))
            self.assertIn("directory", str(ctx.exception))

    @unittest.skipIf(os.name == "nt" or not Path("/dev/null").exists(), "POSIX /dev/null required")
    def test_device_node_is_refused_after_symlink_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            link = Path(tmp) / "sd.img"
            os.symlink("/dev/null", link)
            with self.assertRaises(ValueError) as ctx:
                sd_image_file(link)
            self.assertIn("regular file", str(ctx.exception))

    def test_regular_file_is_accepted_and_resolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "sd.img"
            image.write_bytes(b"\0" * 1024)
            link = Path(tmp) / "sd-link.img"
            os.symlink(image, link)
            self.assertEqual(sd_image_file(link), image.resolve())

    @unittest.skipIf(os.name == "nt" or not Path("/dev/null").exists(), "POSIX /dev/null required")
    def test_device_node_is_refused_before_any_digest(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = _packaged(tmp)
            link = Path(tmp) / "sd.img"
            os.symlink("/dev/null", link)
            args = runner.build_parser().parse_args(
                ["--out-dir", str(Path(tmp) / "run"), "--data-dir", str(data),
                 "--sd-image", str(link)])
            with mock.patch.object(runner, "digest",
                                   side_effect=AssertionError("digest ran before validation")):
                with self.assertRaises(SystemExit) as ctx:
                    runner.resolve_output_paths(args, data.resolve())
            self.assertIn("regular file", str(ctx.exception))


class ReceiptHelpersTests(unittest.TestCase):
    def test_fingerprint_tree_reports_a_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.bin").write_bytes(b"one")
            before = runner.fingerprint_tree(root)
            self.assertEqual(before["a.bin"]["size"], 3)
            (root / "a.bin").write_bytes(b"three")
            after = runner.fingerprint_tree(root)
            self.assertNotEqual(before, after)
            self.assertEqual(after["a.bin"]["size"], 5)

    def test_fingerprint_tree_is_recursive_and_content_addressed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.bin").write_bytes(b"one")
            nested = root / "sub"
            nested.mkdir()
            (nested / "b.bin").write_bytes(b"two")
            before = runner.fingerprint_tree(root)
            self.assertEqual(set(before), {"a.bin", "sub/b.bin"})
            summary = runner.fingerprint_summary(before)
            self.assertEqual(summary["depth"], "recursive")
            self.assertEqual(summary["files"], 2)
            self.assertEqual(summary["bytes"], 6)
            (nested / "b.bin").write_bytes(b"TWO")
            after = runner.fingerprint_tree(root)
            self.assertNotEqual(before, after)
            self.assertNotEqual(summary["sha256"],
                                runner.fingerprint_summary(after)["sha256"])

    def test_jpeg_core_size_spans_dqt_to_eoi(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "core.jpg"
            path.write_bytes(b"\xff\xd8\xff\xdb" + b"abc" + b"\xff\xc0" + b"xy"
                             + b"\xff\xda" + b"zz" + b"\xff\xd9")
            info = runner.jpeg_core_size(path)
            self.assertEqual(info["dqt_offset"], 2)
            self.assertEqual(info["eoi_offset"], 15)
            self.assertEqual(info["core_bytes"], 15)
            self.assertEqual(info["file_bytes"], 17)

    def test_jpeg_core_size_without_markers_is_null(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "empty.jpg"
            path.write_bytes(b"not a jpeg")
            info = runner.jpeg_core_size(path)
            self.assertIsNone(info["core_bytes"])

    def test_extra_mod_parser_and_session_wiring(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a = root / "a.mod"
            b = root / "b.mod"
            a.write_bytes(b"A")
            b.write_bytes(b"B")
            args = runner.build_parser().parse_args([
                "--out-dir", str(root / "out"),
                "--mod", str(a),
                "--extra-mod", str(b),
                "--extra-mod", str(a),
            ])
            self.assertEqual(args.extra_mods, [b, a])
            sess = runner.PackagedSession(
                root / "out", root / "data", mod=a, extra_mods=[b], attach_sd=False)
            self.assertEqual(sess.extra_mods, [b])

    def test_no_nfc_rfdet_idle_overrides_the_f01_default(self):
        # build_wbi_env now sets NFC_RFDET_IDLE=1, so the session must write
        # "0" for --no-nfc-rfdet-idle instead of only adding "1".
        src = inspect.getsource(runner.PackagedSession.__enter__)
        self.assertIn('self.env["NFC_RFDET_IDLE"] = "1" if self.nfc_rfdet_idle else "0"', src)

    def test_extra_mod_rejects_missing_and_no_loader(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data_dir = root / "data"
            data_dir.mkdir()
            loader = root / "loader"
            loader.mkdir()
            (loader / "core.bin").write_bytes(b"C")
            extra = root / "extra.mod"
            extra.write_bytes(b"E")
            with self.assertRaises(SystemExit):
                runner.main([
                    "--out-dir", str(root / "out"),
                    "--data-dir", str(data_dir),
                    "--loader", str(loader),
                    "--extra-mod", str(root / "missing.mod"),
                ])
            with self.assertRaises(SystemExit):
                runner.main([
                    "--out-dir", str(root / "out"),
                    "--data-dir", str(data_dir),
                    "--no-loader",
                    "--extra-mod", str(extra),
                ])


if __name__ == "__main__":
    unittest.main()
