"""Contract tests for building QEMU inputs from the public a6400 updater.

What these protect: the SDM table the kernel parses (a wrong magic, count or row order makes
the guest reject every partition), the power-of-two backing size the eMMC model requires, and
the powered sub-micro transformation, which must change slot B TLV 0x03 and its CRC and
nothing else, or the replay would claim a camera state the frames do not carry.
The per-body address table is protected too: the a7 III frames sit 0x11000 below the a6400
ones (E0792), and reading a body's image at another body's address must fail closed.
"""
from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.a6400.execution.submicro_link import (  # noqa: E402
    decode_slot_b_frame, encode_slot_b_frame, stamp_frame_crc, verify_frame_crc)
from tools.research.qemu_packaged_inputs import (  # noqa: E402
    DEFAULT_BODY, SUBMICRO_RX, SUBMICRO_RX_BY_BODY, TLV03_HIBERNATE, TLV03_POWERED,
    USER_AREA_OFFSET, backing_size, build, encode_sdm_header, parse_mount_conf, parse_partinf,
    power_slot_b, submicro_frames_from_wbi)

PARTINF = """
# /dev/nflasha1    7.9375MB(System Group  SYSTEM (Updater)  /dev/nflasha1  )
0x00010000,0x007F0000,0x00000001,0xFFFFFFFF

# /dev/nflasha2        20MB(System Group  SYSTEM (Setting)  /dev/nflasha2  )
0x00800000,0x01400000,0x00000001,0xFFFFFFFF
# /dev/nflasha3 reserved, size = 0
0x01C00000,0x00000000,0x00000000,0x00000000
"""


def _frames(tlv03: bytes) -> bytes:
    slot_a = bytearray(128)
    slot_a[0] = 0x20
    slot_c = bytearray(128)
    slot_c[0] = 0x60
    slot_b = encode_slot_b_frame(0x30, [(0x00, bytes.fromhex("01020138")), (0x03, tlv03),
                                        (0x0A, bytes(8))])
    return stamp_frame_crc(slot_a) + stamp_frame_crc(slot_c) + slot_b


class PartitionTableTests(unittest.TestCase):
    def test_rows_keep_device_order_and_values(self) -> None:
        rows = parse_partinf(PARTINF)
        self.assertEqual([r["device"] for r in rows], ["nflasha1", "nflasha2", "nflasha3"])
        self.assertEqual((rows[1]["start"], rows[1]["bytes"]), (0x00800000, 0x01400000))
        self.assertEqual(rows[2]["flags"], 0)

    def test_header_is_what_the_kernel_parser_reads(self) -> None:
        table = encode_sdm_header(parse_partinf(PARTINF))
        self.assertEqual(table[:8], b"82461.00")
        self.assertEqual(struct.unpack_from("<I", table, 8)[0], 3)
        self.assertEqual(struct.unpack_from("<4I", table, 32 + 16),
                         (0x00800000, 0x01400000, 1, 0xFFFFFFFF))

    def test_a_table_that_overlaps_the_first_partition_is_refused(self) -> None:
        rows = [dict(device="nflasha1", start=0x20, bytes=0x200, type=1, flags=1)]  # table is 48 bytes
        with self.assertRaises(ValueError):
            encode_sdm_header(rows)

    def test_backing_file_is_a_power_of_two_holding_every_partition(self) -> None:
        rows = parse_partinf(PARTINF)
        size = backing_size(rows)
        self.assertEqual(size & (size - 1), 0)
        self.assertGreaterEqual(size, USER_AREA_OFFSET + 0x00800000 + 0x01400000)

    def test_mount_conf_names_the_vfat_geometry(self) -> None:
        table = parse_mount_conf("/dev/nflasha2 /setting vfat 20971520 16384\n")
        self.assertEqual(table["nflasha2"], dict(mount="/setting", fstype="vfat",
                                                 bytes=20971520, cluster=16384))


class PoweredFramesTests(unittest.TestCase):
    def test_only_tlv03_and_the_slot_b_crc_change(self) -> None:
        packaged = _frames(TLV03_HIBERNATE)
        powered = power_slot_b(packaged)
        changed = [i for i in range(384) if packaged[i] != powered[i]]
        self.assertTrue(changed)
        self.assertTrue(all(i >= 256 for i in changed))
        self.assertTrue(verify_frame_crc(powered[256:]))
        records = {r.tlv_id: r.data for r in decode_slot_b_frame(powered[256:]).records}
        self.assertEqual(records[0x03], TLV03_POWERED)
        self.assertEqual(records[0x0A], bytes(8))

    def test_frames_not_in_hibernate_are_refused(self) -> None:
        with self.assertRaises(ValueError):
            power_slot_b(_frames(TLV03_POWERED))

    def test_a_bad_crc_is_refused(self) -> None:
        broken = bytearray(_frames(TLV03_HIBERNATE))
        broken[5] ^= 0xFF
        with self.assertRaises(ValueError):
            power_slot_b(bytes(broken))


SECTION_BASE = 0x03400000


def _warm_boot_memory(at: int) -> bytes:
    """One decoded 1 MiB section holding hibernate frames at physical address ``at``."""
    memory = bytearray(0x100000)
    offset = at - SECTION_BASE
    memory[offset:offset + 384] = _frames(TLV03_HIBERNATE)
    return bytes(memory)


def _with_section(memory: bytes):
    section = {"physical": SECTION_BASE, "size": len(memory)}
    return (mock.patch("tools.research.wbi_memory.parse_sections",
                       return_value=({}, [section])),
            mock.patch("tools.research.wbi_memory.decode_section",
                       return_value=(memory, 1, 0)))


class BodyAddressTests(unittest.TestCase):
    def test_table_keeps_the_a6400_default_and_pins_the_a7m3_block(self) -> None:
        self.assertEqual(DEFAULT_BODY, "ilce_6400")
        self.assertEqual(SUBMICRO_RX_BY_BODY["ilce_6400"], SUBMICRO_RX)
        low, high = SUBMICRO_RX_BY_BODY["ilce_7m3"]
        self.assertEqual((low, high), (0x034323A4, 0x03432524))
        self.assertEqual(SUBMICRO_RX[0] - low, 0x11000)
        for low, high in SUBMICRO_RX_BY_BODY.values():
            self.assertEqual(high - low, 384)

    def test_the_a7rm4a_block_is_its_own_entry(self) -> None:
        # E0812: the ILCE-7RM4A 1.13 scan found the block at the a6400 address.
        self.assertEqual(SUBMICRO_RX_BY_BODY["ilce_7rm4a"], (0x034433A4, 0x03443524))
        memory = _warm_boot_memory(SUBMICRO_RX_BY_BODY["ilce_7rm4a"][0])
        parse, decode = _with_section(memory)
        with parse, decode:
            packaged, powered = submicro_frames_from_wbi(b"", "ilce_7rm4a")
        self.assertEqual(packaged, _frames(TLV03_HIBERNATE))
        self.assertEqual(powered, power_slot_b(packaged))

    def test_the_selected_body_reads_its_own_address(self) -> None:
        memory = _warm_boot_memory(SUBMICRO_RX_BY_BODY["ilce_7m3"][0])
        parse, decode = _with_section(memory)
        with parse, decode:
            packaged, powered = submicro_frames_from_wbi(b"", "ilce_7m3")
        self.assertEqual(packaged, _frames(TLV03_HIBERNATE))
        self.assertEqual(powered, power_slot_b(packaged))

    def test_another_body_address_fails_closed(self) -> None:
        memory = _warm_boot_memory(SUBMICRO_RX_BY_BODY["ilce_7m3"][0])
        parse, decode = _with_section(memory)
        with parse, decode, self.assertRaises(ValueError):
            submicro_frames_from_wbi(b"")

    def test_an_unknown_body_is_refused_before_any_output(self) -> None:
        with self.assertRaises(ValueError):
            submicro_frames_from_wbi(b"", "ilce_9")
        missing = ROOT / "artifacts/tests/qemu-packaged-inputs-unknown-body"
        with self.assertRaises(ValueError):
            build(missing / "updater", missing / "out", "ilce_9")
        self.assertFalse(missing.exists())


if __name__ == "__main__":
    unittest.main()
