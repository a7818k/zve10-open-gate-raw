#!/usr/bin/env python3
"""Unit tests for unified firmware auto-detection, AArch64 ORIL, and batch mapping."""
from __future__ import annotations

from pathlib import Path
import struct
import tempfile
import unittest

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs

from tools.research import (
    arm64_leaf_dag_contract as arm64_prove,
    avcam_arm64_image as arm64_img,
    avcam_arm64_indexer as arm64_idx,
    avcam_dashboard as dashboard,
    avcam_shards as shards,
    firmware_batch_map as fbm,
)


def _make_arm32_oril(base: int) -> bytearray:
    buf = bytearray(0x100)
    struct.pack_into("<I", buf, 0, 0xEA00000A)
    buf[4:8] = b"ORIL"
    struct.pack_into("<I", buf, 8, 4)
    struct.pack_into("<I", buf, 0x0C, base + 0x44)
    return buf


def _make_arm64_oril_fixture() -> bytes:
    """Construct a valid AArch64 ORIL binary with a leaf and a call-DAG function."""
    buf = bytearray(0x2000)
    buf[8:12] = b"ORIL"
    struct.pack_into("<I", buf, 12, 4)

    # Leaf at +0xA8: add w0, w0, w1 (0x0b010000); ret (0xd65f03c0)
    leaf_off = 0xA8
    struct.pack_into("<II", buf, leaf_off, 0x0B010000, 0xD65F03C0)

    # DAG caller at +0xC0:
    # stp x29, x30, [sp, #-16]!  -> 0xa9bf7bfd
    # mov x29, sp                -> 0x910003fd
    # bl  -0x20 (to 0xA8 from 0xC8) -> 0x97fffff8
    # ldp x29, x30, [sp], #16    -> 0xa8c17bfd
    # ret                        -> 0xd65f03c0
    dag_off = 0xC0
    struct.pack_into("<IIIII", buf, dag_off, 0xA9BF7BFD, 0x910003FD, 0x97FFFFF8, 0xA8C17BFD, 0xD65F03C0)

    # Put a string in a second block? Keep rodata string after 0x1000? Single block is code.
    return bytes(buf)


def _make_elf_header(ei_class: int, e_machine: int) -> bytes:
    buf = bytearray(64)
    buf[0:4] = b"\x7fELF"
    buf[4] = ei_class
    buf[5] = 1  # little-endian
    struct.pack_into("<H", buf, 18, e_machine)
    return bytes(buf)


class FormatDetectionTests(unittest.TestCase):
    def test_detects_all_supported_formats(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a6400_avcam.bin").write_bytes(_make_arm32_oril(0x635C6000))
            (root / "a6000_avcam.bin").write_bytes(_make_arm32_oril(0x43541000))
            (root / "a6700_avcam.bin").write_bytes(_make_arm64_oril_fixture())
            (root / "cpapp-b.bin").write_bytes(struct.pack("<I", 0xEA000010) + b"\x00" * 60)
            (root / "libObj.so").write_bytes(_make_elf_header(1, 40))
            (root / "libmpr.so").write_bytes(_make_elf_header(1, 40))
            (root / "viewUnified2.so").write_bytes(_make_elf_header(1, 40))
            (root / "im.elf").write_bytes(_make_elf_header(1, 40))
            (root / "appFw.so").write_bytes(_make_elf_header(2, 183))
            (root / "dfe_dat.bin").write_bytes(b"\x00" * 65536)
            (root / "notes.txt").write_text("ignore me", encoding="utf-8")

            cases = {
                "a6400_avcam.bin": ("avcam_cxd90045", "arm32", "0x635c6000"),
                "a6000_avcam.bin": ("avcam_cxd90014", "arm32", "0x43541000"),
                "a6700_avcam.bin": ("avcam_bionz_xr_arm64", "aarch64", "0xffffffc001000000"),
                "cpapp-b.bin": ("cpapp_arm32", "arm32", "0x108000"),
                "libObj.so": ("elf_libobj", "arm32", "elf"),
                "libmpr.so": ("elf_libmpr", "arm32", "elf"),
                "viewUnified2.so": ("elf_viewunified2", "arm32", "elf"),
                "im.elf": ("elf_generic_arm32", "arm32", "elf"),
                "appFw.so": ("elf_generic_arm64", "aarch64", "elf"),
                "dfe_dat.bin": ("dfe_bin", "arm32", "0x0"),
                "notes.txt": ("unknown", "unknown", "-"),
            }
            for fname, expected in cases.items():
                det = fbm.detect_firmware_format(root / fname)
                self.assertEqual((det.fmt, det.arch, det.base_va), expected, fname)

    def test_dry_run_exits_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "cam1").mkdir()
            (root / "cam1" / "av-cam.bin").write_bytes(_make_arm32_oril(0x635C6000))
            rc = fbm.main(["--input-dir", str(root), "--out-dir", str(root / "out"), "--dry-run"])
            self.assertEqual(rc, 0)


class Arm64PipelineTests(unittest.TestCase):
    def test_arm64_index_proof_and_dashboard_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            img_path = root / "av-cam.bin"
            raw = _make_arm64_oril_fixture()
            img_path.write_bytes(raw)

            work = root / "work"
            out = root / "out"
            idx = arm64_img.scan_arm64_image(raw, img_path)
            self.assertGreaterEqual(len(idx.functions), 2)

            db_path = work / "avcam_map.sqlite"
            arm64_idx.build_database(idx, db_path)
            shards.write_shards(out, db=db_path)

            # Verify leaf and DAG directly with Arm64Harness
            base = arm64_img.ARM64_ORIL_BASE
            harness = arm64_prove.Arm64Harness(raw, base)
            md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
            md.detail = True
            func_ranges = {f.va: f.size for f in idx.functions}

            st_leaf, kind_leaf, _ = arm64_prove.prove_arm64_function(
                harness, md, raw, base, base + 0xA8, 8, base, base + len(raw), func_ranges
            )
            self.assertEqual((st_leaf, kind_leaf), ("SPEC_READY", "leaf"))

            st_dag, kind_dag, _ = arm64_prove.prove_arm64_function(
                harness, md, raw, base, base + 0xC0, 20, base, base + len(raw), func_ranges
            )
            self.assertEqual((st_dag, kind_dag), ("SPEC_READY", "dag"))

            rc = arm64_prove.main([
                "--image", str(img_path),
                "--db", str(db_path),
                "--shards", str(out / "shards"),
                "--out-dir", str(out),
                "--receipt", str(out / "arm64_receipt.json"),
                "--workers", "1",
                "--apply",
            ])
            self.assertEqual(rc, 0)
            dashboard.write(out, db_path)
            dashboard.validate(dashboard.load_shards(out), dashboard.load_denominators(out, db_path))


if __name__ == "__main__":
    unittest.main()
