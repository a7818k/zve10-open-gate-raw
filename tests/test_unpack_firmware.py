"""Tests for the updater DAT carving in ``tools/research/unpack_firmware.py``.

Every fixture is constructed here from the chunk layout fwtool reads (UFU magic,
then big-endian ``(size, type)`` chunk headers ending with ``DEND``). No Sony
updater is required, and fwtool is never invoked.
"""
from __future__ import annotations

import shutil
import struct
import sys
import unittest
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.research import unpack_firmware as unpacker  # noqa: E402

ARTIFACTS = ROOT / "artifacts" / "tests"


def _chunk(chunk_type: bytes, payload: bytes) -> bytes:
    return struct.pack(">I4s", len(payload), chunk_type) + payload


def _container(fdat_payload: bytes) -> bytes:
    return (unpacker.UFU_MAGIC
            + _chunk(b"DATV", b"\x01\x00\x00\x00")
            + _chunk(b"PROV", b"\x01\x00\x00\x00")
            + _chunk(b"FDAT", fdat_payload)
            + _chunk(b"DEND", b"\xde\xad\xbe\xef"))


# FDAT payload that holds the bytes "DEND" by chance, as the real 2.00 updater does.
DECOY_PAYLOAD = b"\x11" * 64 + b"DEND" + b"\x22" * 64


class DatContainerSizeTests(unittest.TestCase):
    def test_decoy_dend_bytes_inside_payload_do_not_truncate(self) -> None:
        container = _container(DECOY_PAYLOAD)
        prefix = b"MZ" + b"\x00" * 30
        data = prefix + container + b"trailing installer bytes"
        self.assertEqual(unpacker.dat_container_size(data, len(prefix)), len(container))
        # The old byte search stopped at the decoy, well short of the real end.
        self.assertLess(data.find(b"DEND", len(prefix)) + 8 - len(prefix), len(container))

    def test_wrong_magic_is_refused(self) -> None:
        data = b"\x00" * 8 + _container(b"x")[8:]
        with self.assertRaisesRegex(ValueError, "No UFU magic"):
            unpacker.dat_container_size(data, 0)

    def test_chunk_past_end_of_file_is_refused(self) -> None:
        data = _container(DECOY_PAYLOAD)[:-20]
        with self.assertRaisesRegex(ValueError, "runs past the end"):
            unpacker.dat_container_size(data, 0)

    def test_missing_dend_is_refused(self) -> None:
        data = unpacker.UFU_MAGIC + _chunk(b"DATV", b"\x01\x00\x00\x00") + _chunk(b"FDAT", b"y" * 16)
        with self.assertRaisesRegex(ValueError, "before a DEND chunk"):
            unpacker.dat_container_size(data, 0)


class ExtractDatFromExeTests(unittest.TestCase):
    def setUp(self) -> None:
        ARTIFACTS.mkdir(parents=True, exist_ok=True)
        self.dir = ARTIFACTS / f"unpack-firmware-{uuid.uuid4().hex[:8]}"
        self.dir.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_extracts_whole_container_and_nothing_after_it(self) -> None:
        container = _container(DECOY_PAYLOAD)
        exe = self.dir / "Update_fixture.exe"
        exe.write_bytes(b"MZ" + b"\x00" * 100 + container + b"\x00" * 50)
        out = self.dir / "firmware_extracted.dat"
        unpacker.extract_dat_from_exe(str(exe), str(out))
        self.assertEqual(out.read_bytes(), container)


if __name__ == "__main__":
    unittest.main()
