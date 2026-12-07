"""Byte-exact and Unicorn verification for the HD 3:2 -> 1920x1080 caller trace."""
from __future__ import annotations

import hashlib
import struct
import subprocess
import unittest
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_FPEXC,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_S0,
    UC_ARM_REG_SP,
)

ORIL_BASE = 0x635C6000
SHA_90D5 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SHA_DD8F = "dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209"


def _find_artifact(rel_path: str) -> Path | None:
    rel = Path(rel_path)
    repo_root = Path(__file__).resolve().parents[1]
    cand = repo_root / rel
    if cand.is_file():
        return cand
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--git-common-dir"],
            cwd=repo_root,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
        cand2 = Path(out).resolve().parent / rel
        if cand2.is_file():
            return cand2
    except Exception:
        pass
    return None


def _decode_thumb_b_bl(data: bytes, site_va: int) -> int:
    off = site_va - ORIL_BASE
    hw1, hw2 = struct.unpack_from("<HH", data, off)
    assert (hw1 & 0xF800) == 0xF000, f"Not Thumb-2 branch at 0x{site_va:08X}"
    s = (hw1 >> 10) & 1
    j1 = (hw2 >> 13) & 1
    j2 = (hw2 >> 11) & 1
    i1 = ~(j1 ^ s) & 1
    i2 = ~(j2 ^ s) & 1
    imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((hw1 & 0x3FF) << 12) | ((hw2 & 0x7FF) << 1)
    if s:
        imm -= 1 << 25
    return site_va + 4 + imm


def _new_thumb_uc(image: bytes) -> Uc:
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpacr = uc.reg_read(UC_ARM_REG_C1_C0_2)
    uc.reg_write(UC_ARM_REG_C1_C0_2, cpacr | (0xF << 20))
    uc.reg_write(UC_ARM_REG_FPEXC, 0x40000000)

    img_size = (len(image) + 0xFFF) & ~0xFFF
    uc.mem_map(ORIL_BASE, img_size)
    uc.mem_write(ORIL_BASE, image)

    stack_base = 0x70000000
    uc.mem_map(stack_base, 0x10000)
    uc.reg_write(UC_ARM_REG_SP, stack_base + 0xE000)

    scratch_base = 0x70100000
    uc.mem_map(scratch_base, 0x10000)
    return uc


class TestOgIspHd3to2Caller(unittest.TestCase):
    """Verify HD 3:2 -> 1920x1080 caller chain and minimal dd8f8d0c patch sites."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.p90 = _find_artifact("artifacts/qemu-a6400/capture-20261117/run/av-cam.bin")
        cls.pdd = _find_artifact("artifacts/hardware/av-cam-camera-original.bin")
        if cls.p90 is None or cls.pdd is None:
            raise unittest.SkipTest("av-cam.bin / av-cam-camera-original.bin not present")
        cls.b90 = cls.p90.read_bytes()
        cls.bdd = cls.pdd.read_bytes()
        if hashlib.sha256(cls.b90).hexdigest() != SHA_90D5:
            raise unittest.SkipTest("90d515cf SHA-256 mismatch")
        if hashlib.sha256(cls.bdd).hexdigest() != SHA_DD8F:
            raise unittest.SkipTest("dd8f8d0c SHA-256 mismatch")

    def test_caller_chain_edges_both_builds(self) -> None:
        """Verify direct BL and B.W edges in the HD 3:2 caller chain."""
        edges_90 = [
            (0x63902DC2, 0x63755FE8),
            (0x63903048, 0x63755FE8),
            (0x63903142, 0x63755FE8),
            (0x63756046, 0x63CBCA06),
            (0x63CBCB0A, 0x637605F4),
            (0x6376076A, 0x6375F740),
            (0x63760790, 0x6375F740),
            (0x637607DC, 0x63CD0866),
            (0x63CBB75C, 0x63CD0DCE),
            (0x63CD0E7A, 0x6375F740),
            (0x63CD0EA0, 0x6375F740),
            (0x63CD0EE4, 0x63CD0866),
            (0x63CD091E, 0x6375F4F4),
            (0x63760F56, 0x635C8518),
            (0x63761976, 0x635C8518),
            (0x63761D7A, 0x635C8518),
        ]
        for site, target in edges_90:
            self.assertEqual(_decode_thumb_b_bl(self.b90, site), target, f"90d5 edge @ 0x{site:08X}")

        edges_dd = [
            (0x63911B12, 0x63764D00),
            (0x63764D5E, 0x63CCE3D2),
            (0x63CCE4D6, 0x6376F30C),
            (0x6376F482, 0x6376E458),
            (0x6376F4A8, 0x6376E458),
            (0x6376F4F4, 0x63CE2232),
            (0x63CCD128, 0x63CE279A),
            (0x63CE2846, 0x63CE28B0 - 0x63CE28B0 + 0x6376E458),
            (0x63CE28B0, 0x63CE2232),
            (0x63CE22EA, 0x6376E20C),
            (0x6376FC6E, 0x635C8518),
            (0x6377068E, 0x635C8518),
            (0x63770A92, 0x635C8518),
        ]
        for site, target in edges_dd:
            self.assertEqual(_decode_thumb_b_bl(self.bdd, site), target, f"dd8f edge @ 0x{site:08X}")

    def test_dd8f8d0c_patch_sites_stock_bytes_and_pa(self) -> None:
        """Verify exact stock bytes and PA = VA - 0x60000000 for all patch sites."""
        sites = [
            (0x638FB0CC, 0x63909E1C, bytes.fromhex("0720")),
            (0x638FB1C0, 0x63909F10, bytes.fromhex("0520")),
            (0x638FB1D4, 0x63909F24, bytes.fromhex("0520")),
            (0x638FB256, 0x63909FA6, bytes.fromhex("0520")),
            (0x63D3C06C, 0x63D4DA98, bytes.fromhex("0520")),
            (0x637607DA, 0x6376F4F2, bytes.fromhex("0121")),
            (0x63CD0EE2, 0x63CE28AE, bytes.fromhex("0121")),
            (0x63E01EC8, 0x63E14450, bytes.fromhex("5006a804000000005006a804060002004006a404")),
            (0x63E01F0C, 0x63E14494, bytes.fromhex("6006a804080000005006a8040e0002004006a404")),
            (0x63E01F5C, 0x63E144E4, bytes.fromhex("4006a404900129010000000090012901")),
            (0x63E0211C, 0x63E146A4, bytes.fromhex("ab043706")),
            (0x63E0217C, 0x63E14704, bytes.fromhex("01000000")),
        ]
        for va90, vadd, expected in sites:
            pa = vadd - 0x60000000
            self.assertEqual(pa, vadd & 0x0FFFFFFF)
            b90 = self.b90[va90 - ORIL_BASE : va90 - ORIL_BASE + len(expected)]
            bdd = self.bdd[vadd - ORIL_BASE : vadd - ORIL_BASE + len(expected)]
            self.assertEqual(b90, expected, f"90d5 mismatch @ 0x{va90:08X}")
            self.assertEqual(bdd, expected, f"dd8f mismatch @ 0x{vadd:08X} (PA=0x{pa:08X})")

    def test_unicorn_drive_key_0x44_lookup_both_builds(self) -> None:
        """Execute 0x63762F60 (90d5) and 0x63771C78 (dd8f) in Unicorn for drive_key=0x44."""
        for img, fn_va, expected_va in [
            (self.b90, 0x63762F60, 0x63E01E8C),
            (self.bdd, 0x63771C78, 0x63E14414),
        ]:
            uc = _new_thumb_uc(img)
            key_struct = 0x70100000
            uc.mem_write(key_struct, struct.pack("<III", 0x44, 0, 0))
            sentinel = 0x7010F000
            uc.reg_write(UC_ARM_REG_R0, key_struct)
            uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
            uc.emu_start(fn_va | 1, sentinel, count=200)
            self.assertEqual(uc.reg_read(UC_ARM_REG_R0), expected_va)

    def test_unicorn_exl_calc_crop_aspect_toggle(self) -> None:
        """Execute ExlHelper_CalcCrop (0x63CD0866) with output_aspect=1 (16:9) vs 0 (3:2)."""
        def run_calc_crop(output_aspect: int) -> tuple[int, ...]:
            uc = _new_thumb_uc(self.b90)
            out_buf = 0x70101000
            sp = uc.reg_read(UC_ARM_REG_SP)
            uc.mem_write(sp, struct.pack("<I", out_buf))
            sentinel = 0x7010F000
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_R1, output_aspect)
            uc.reg_write(UC_ARM_REG_R2, 16)
            uc.reg_write(UC_ARM_REG_R3, 12)
            uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
            uc.emu_start(0x63CD0866 | 1, sentinel, count=500)
            return struct.unpack("<8I", uc.mem_read(out_buf, 32))

        regs_16_9 = run_calc_crop(1)
        regs_3_2 = run_calc_crop(0)
        self.assertEqual(regs_16_9[6], 1)
        self.assertEqual(regs_3_2[6], 1)
        self.assertNotEqual(regs_16_9[0], regs_3_2[0])
        self.assertNotEqual(regs_16_9[2], regs_3_2[2])

    def test_unicorn_q14_and_window_mode10_anamorphic_3to2(self) -> None:
        """Execute 0x635C8518 and 0x6375F740 in Unicorn for Mode 10 (1996x1332 -> 1920x1080)."""
        uc = _new_thumb_uc(self.b90)
        out_base = 0x70102000
        sentinel = 0x7010F000

        # 0x635C8518(h_out=1920, v_out=1080, inv_h=1/1996, inv_v=1/1332, &hs, &vs, &hp, &vp)
        sp = uc.reg_read(UC_ARM_REG_SP)
        uc.mem_write(sp, struct.pack("<4I", out_base, out_base + 4, out_base + 8, out_base + 12))
        uc.reg_write(UC_ARM_REG_R0, 1920)
        uc.reg_write(UC_ARM_REG_R1, 1080)
        uc.reg_write(UC_ARM_REG_R2, struct.unpack("<I", struct.pack("<f", 1.0 / 1996.0))[0])
        uc.reg_write(UC_ARM_REG_R3, struct.unpack("<I", struct.pack("<f", 1.0 / 1332.0))[0])
        uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
        uc.emu_start(0x635C8518 | 1, sentinel, count=500)
        h_step, v_step, h_phase, v_phase = struct.unpack("<4I", uc.mem_read(out_base, 16))
        self.assertEqual((h_step, v_step), (17032, 20206))

        # 0x6375F740(start_out=0, out_size=1080, denom=1, phase=v_phase, step, max_in=1332, &rem, &sta, &init_ph, &span)
        sp = uc.reg_read(UC_ARM_REG_SP)
        uc.mem_write(
            sp,
            struct.pack(
                "<6I",
                v_step,
                1332,
                out_base + 0x20,
                out_base + 0x24,
                out_base + 0x28,
                out_base + 0x2C,
            ),
        )
        uc.reg_write(UC_ARM_REG_R0, 0)
        uc.reg_write(UC_ARM_REG_R1, 1080)
        uc.reg_write(UC_ARM_REG_R2, 1)
        uc.reg_write(UC_ARM_REG_R3, v_phase & 0xFFFFFFFF)
        uc.reg_write(UC_ARM_REG_LR, sentinel | 1)
        uc.emu_start(0x6375F740 | 1, sentinel, count=500)
        rv = uc.reg_read(UC_ARM_REG_R0)
        rem, sta, init_ph, span = struct.unpack("<4I", uc.mem_read(out_base + 0x20, 16))
        self.assertEqual((bool(rv), sta, span), (True, 0, 1332))


if __name__ == "__main__":
    unittest.main()
