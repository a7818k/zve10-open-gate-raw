"""Tests for tools/native_camera/sd_clip_read.c (synthetic FAT32 & exFAT images)."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
HOST_BIN = ROOT / "artifacts" / "tests" / "camera-lab-build-1" / "sd_clip_read_host"


def _win_to_wsl(p: Path) -> str:
    s = str(p.resolve())
    if len(s) >= 2 and s[1] == ":":
        return f"/mnt/{s[0].lower()}" + s[2:].replace("\\", "/")
    return s.replace("\\", "/")


def _fat32_sfn_entry(name8: str, ext3: str, attr: int, cluster: int, size: int) -> bytes:
    raw = bytearray(32)
    raw[0:8] = name8.ljust(8).encode("ascii")[:8]
    raw[8:11] = ext3.ljust(3).encode("ascii")[:3]
    raw[11] = attr
    struct.pack_into("<H", raw, 20, (cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", raw, 26, cluster & 0xFFFF)
    struct.pack_into("<I", raw, 28, size)
    return bytes(raw)


def build_synthetic_fat32(path: Path, clip_bytes: bytes, xml_bytes: bytes) -> None:
    """Build a minimal 2 MiB FAT32 image with PRIVATE/M4ROOT/CLIP/C0001.MP4 (fragmented)."""
    sector = 512
    spc = 2  # 1024 B clusters
    rsvd = 32
    fatsz = 32
    nfats = 2
    data_lba = rsvd + nfats * fatsz
    total_secs = 4096
    img = bytearray(total_secs * sector)

    # VBR
    struct.pack_into("<H", img, 11, sector)
    img[13] = spc
    struct.pack_into("<H", img, 14, rsvd)
    img[16] = nfats
    struct.pack_into("<I", img, 32, total_secs)
    struct.pack_into("<I", img, 36, fatsz)
    struct.pack_into("<I", img, 44, 2)  # root cluster 2
    struct.pack_into("<H", img, 510, 0xAA55)

    def set_fat(clu: int, val: int) -> None:
        for f in range(nfats):
            off = (rsvd + f * fatsz) * sector + clu * 4
            struct.pack_into("<I", img, off, val)

    def write_clu(clu: int, data: bytes) -> None:
        off = (data_lba + (clu - 2) * spc) * sector
        img[off : off + len(data)] = data

    # Clusters: 2=root, 3=PRIVATE, 4=M4ROOT, 5=CLIP, 6->8->7=C0001.MP4 (fragmented!), 9=C0001M01.XML
    for c in (2, 3, 4, 5, 9):
        set_fat(c, 0x0FFFFFFF)
    set_fat(6, 8)
    set_fat(8, 7)
    set_fat(7, 0x0FFFFFFF)

    write_clu(2, _fat32_sfn_entry("PRIVATE", "", 0x10, 3, 0))
    write_clu(3, _fat32_sfn_entry("M4ROOT", "", 0x10, 4, 0))
    write_clu(4, _fat32_sfn_entry("CLIP", "", 0x10, 5, 0))
    clip_dir = _fat32_sfn_entry("C0001", "MP4", 0x20, 6, len(clip_bytes)) + _fat32_sfn_entry(
        "C0001M01", "XML", 0x20, 9, len(xml_bytes)
    )
    write_clu(5, clip_dir)

    clu_sz = spc * sector
    write_clu(6, clip_bytes[:clu_sz])
    write_clu(8, clip_bytes[clu_sz : 2 * clu_sz])
    write_clu(7, clip_bytes[2 * clu_sz : 3 * clu_sz])
    write_clu(9, xml_bytes[:clu_sz])

    path.write_bytes(img)


def _exfat_entry_set(name: str, is_dir: bool, cluster: int, size: int, no_chain: bool = True) -> bytes:
    out = bytearray()
    sec_cnt = 2  # stream ext + 1 name entry (up to 15 chars)
    e85 = bytearray(32)
    e85[0] = 0x85
    e85[1] = sec_cnt
    struct.pack_into("<H", e85, 4, 0x10 if is_dir else 0x20)
    out.extend(e85)

    ec0 = bytearray(32)
    ec0[0] = 0xC0
    ec0[1] = 0x02 if no_chain else 0x00
    ec0[3] = len(name)
    struct.pack_into("<Q", ec0, 8, size)
    struct.pack_into("<I", ec0, 20, cluster)
    struct.pack_into("<Q", ec0, 24, size)
    out.extend(ec0)

    ec1 = bytearray(32)
    ec1[0] = 0xC1
    for i, ch in enumerate(name[:15]):
        struct.pack_into("<H", ec1, 2 + i * 2, ord(ch))
    out.extend(ec1)
    return bytes(out)


def build_synthetic_exfat(path: Path, clip_bytes: bytes) -> None:
    """Build a minimal 2 MiB exFAT image with PRIVATE/M4ROOT/CLIP/C0001.MP4."""
    sector = 512
    spc_shift = 1  # 1024 B clusters
    spc = 1 << spc_shift
    fat_off = 32
    fat_len = 16
    heap_off = 64
    clu_cnt = 1000
    total_secs = heap_off + clu_cnt * spc
    img = bytearray(total_secs * sector)

    img[3:11] = b"EXFAT   "
    struct.pack_into("<Q", img, 72, total_secs)
    struct.pack_into("<I", img, 80, fat_off)
    struct.pack_into("<I", img, 84, fat_len)
    struct.pack_into("<I", img, 88, heap_off)
    struct.pack_into("<I", img, 92, clu_cnt)
    struct.pack_into("<I", img, 96, 2)  # root cluster 2
    img[108] = 9  # 512 B/sec
    img[109] = spc_shift
    img[110] = 1
    struct.pack_into("<H", img, 510, 0xAA55)

    def write_clu(clu: int, data: bytes) -> None:
        off = (heap_off + (clu - 2) * spc) * sector
        img[off : off + len(data)] = data

    write_clu(2, _exfat_entry_set("PRIVATE", True, 3, 1024))
    write_clu(3, _exfat_entry_set("M4ROOT", True, 4, 1024))
    write_clu(4, _exfat_entry_set("CLIP", True, 5, 1024))
    write_clu(5, _exfat_entry_set("C0001.MP4", False, 6, len(clip_bytes), no_chain=True))
    write_clu(6, clip_bytes)
    path.write_bytes(img)


class TestSdClipRead(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not HOST_BIN.is_file() or not shutil.which("wsl.exe"):
            raise unittest.SkipTest("sd_clip_read_host or wsl.exe unavailable")
        cls.tmp = Path(tempfile.mkdtemp(prefix="sd_clip_test_"))

    @classmethod
    def tearDownClass(cls) -> None:
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def _run_host(self, img: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
        wsl_bin = _win_to_wsl(HOST_BIN)
        wsl_img = _win_to_wsl(img)
        cmd = f"SD_CLIP_IMAGE='{wsl_img}' '{wsl_bin}' " + " ".join(f"'{a}'" for a in args)
        return subprocess.run(["wsl.exe", "--exec", "bash", "-lc", cmd], capture_output=True)

    def test_fat32_list_stat_dump_fragmented_and_traversal_guard(self) -> None:
        clip = bytes((i * 37 + 11) & 0xFF for i in range(2500))  # spans 3 fragmented clusters
        xml = b"<NonRealTimeMeta>ok</NonRealTimeMeta>"
        img = self.tmp / "fat32.img"
        build_synthetic_fat32(img, clip, xml)

        r_list = self._run_host(img, "list")
        self.assertEqual(r_list.returncode, 0, r_list.stderr)
        lines = r_list.stdout.decode().splitlines()
        self.assertIn("C0001.MP4 2500 6", lines)
        self.assertIn("C0001M01.XML 37 9", lines)

        r_stat = self._run_host(img, "stat", "C0001.MP4")
        self.assertEqual(r_stat.returncode, 0)
        self.assertEqual(r_stat.stdout.decode().strip(), "SIZE 2500 CLUSTER 6")

        # Full dump across fragmented chain 6 -> 8 -> 7
        r_full = self._run_host(img, "dump", "C0001.MP4", "0", "4096")
        self.assertEqual(r_full.returncode, 0)
        self.assertEqual(r_full.stdout, clip)

        # Mid-file slice crossing cluster boundary (900..2100)
        r_mid = self._run_host(img, "dump", "C0001.MP4", "900", "1200")
        self.assertEqual(r_mid.returncode, 0)
        self.assertEqual(r_mid.stdout, clip[900:2100])

        # Path traversal must fail closed
        r_bad = self._run_host(img, "stat", "../C0001.MP4")
        self.assertEqual(r_bad.returncode, 1)
        r_bad2 = self._run_host(img, "list", "PRIVATE/../M4ROOT")
        self.assertEqual(r_bad2.returncode, 1)

    def test_exfat_list_and_dump(self) -> None:
        clip = b"EXFAT_MP4_HEAD" + os.urandom(1800) + b"TAIL"
        img = self.tmp / "exfat.img"
        build_synthetic_exfat(img, clip)

        r_list = self._run_host(img, "list")
        self.assertEqual(r_list.returncode, 0)
        self.assertIn(f"C0001.MP4 {len(clip)} 6", r_list.stdout.decode().splitlines())

        r_dump = self._run_host(img, "dump", "C0001.MP4", "0", str(len(clip)))
        self.assertEqual(r_dump.returncode, 0)
        self.assertEqual(r_dump.stdout, clip)


if __name__ == "__main__":
    unittest.main()
