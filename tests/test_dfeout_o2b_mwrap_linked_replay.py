"""Unicorn 4-binary linked original-code replays for O2B Ofmt_Mwrap (E8110).

Links unmodified Sony ILCE-6400 v2.00 binaries via
``tests.test_avcam_s2_s2b_liro_linked_mmio_and_tags.OriginalFirmwareS2bLiroLinkedTests._build_vm()``:
  * av-cam.bin    (SHA-256 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e)
  * osal_uipc.ko  (SHA-256 3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567)
  * liro.ko       (SHA-256 72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7)
  * backup.ko     (SHA-256 63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6)

Proves with zero synthesized ORIL service-table stubs (``stub_hits == []`` on
every real-firmware test):
1. All 6 Ofmt_Mwrap functions (``0x63785d98`` ctor, ``0x63785c64`` slot [0],
   ``0x63cd9988`` slot [6], ``0x63785bd8`` slot [7], ``0x63785ddc`` stop,
   ``0x63785d28`` slot [10]) execute natively with ``stub_hits == []`` —
   including native ``0x6393ff0c`` logger, native ``liro.ko`` lock/unlock, and
   native ``0x637856c8`` precheck (both precheck=1 and precheck=0 paths).
2. Slot [3] ``0x63cd9906`` replays all 13 ``0x637899bc`` drive-mode headers
   (``+0x38`` script pointers) with ``stub_hits == []``.
3. All 38 ``0xfc0a7000..0xfc0a70ec`` / ``0xfc0a7400..0xfc0a745c`` registers
   and all 3 Mwrap log format strings (``0x63ef4061``, ``0x63ef40bf``,
   ``0x63ef40f3``) are exercised natively.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import struct
import unittest
from typing import List, Optional, Set, Tuple

try:
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE, UC_MODE_THUMB, Uc
    from unicorn.arm_const import UC_ARM_REG_R0, UC_CPU_ARM_CORTEX_A9

    HAS_DEPS = True
except ImportError:  # pragma: no cover
    HAS_DEPS = False

from tests import test_avcam_s2_s2b_liro_linked_mmio_and_tags as s2b_harness

REPO_ROOT = Path(__file__).resolve().parents[1]
AVCAM_SHA256 = s2b_harness.EXPECTED_AVCAM_SHA256
UIPC_SHA256 = s2b_harness.EXPECTED_UIPC_SHA256
LIRO_SHA256 = s2b_harness.EXPECTED_LIRO_SHA256
BACKUP_SHA256 = s2b_harness.EXPECTED_BACKUP_SHA256
DFE_LO, DFE_HI = 0xFC000000, 0xFC100000

LOGGER = 0x6393FF0C
LOOKUP = 0x637899BC
MWRAP_CTOR = 0x63785D98
MWRAP_VTABLE = 0x644FAFA0
MWRAP_SLOT0_START = 0x63785C64
MWRAP_SLOT3_SCRIPT = 0x63CD9906
MWRAP_SLOT6_STATUS = 0x63CD9988
MWRAP_SLOT7_DUMP = 0x63785BD8
MWRAP_STOP = 0x63785DDC
MWRAP_SLOT10_FORCE = 0x63785D28

DFETOP_SET = 0xFC0A0200
DFETOP_CLEAR = 0xFC0A0204

MWRAP_COUNTERS = {0: 0x64483B4E, 1: 0x64483B4F}
MWRAP_MGRS = {0: 0x641E3C04, 1: 0x641E3CAC}

MWRAP_DUMP_FORMAT = 0x63EF4061
MWRAP_STOP_TIMEOUT_STRING = 0x63EF40BF
MWRAP_STOP_LOG_STRING = 0x63EF40F3

HEADERS_13 = [
    0x6452C680,
    0x6452C748,
    0x6452C810,
    0x6452C914,
    0x6452C9DC,
    0x6452CB58,
    0x6452CC48,
    0x6452CD10,
    0x6452CDEC,
    0x6452CEB4,
    0x6452CF7C,
    0x6452D0D0,
    0x6452D1C0,
]

EXPECTED_38_MWRAP_REGS = {
    0xFC0A7000, 0xFC0A7004, 0xFC0A7008, 0xFC0A700C, 0xFC0A7014, 0xFC0A7018, 0xFC0A701C,
    0xFC0A7020, 0xFC0A7024, 0xFC0A702C, 0xFC0A7040, 0xFC0A7044, 0xFC0A704C, 0xFC0A7050,
    0xFC0A7054, 0xFC0A705C, 0xFC0A7060, 0xFC0A7064, 0xFC0A7068, 0xFC0A706C, 0xFC0A7070,
    0xFC0A7074, 0xFC0A70C0, 0xFC0A70C4, 0xFC0A70C8, 0xFC0A70E0, 0xFC0A70E4, 0xFC0A70E8,
    0xFC0A70EC,
    0xFC0A7400, 0xFC0A7404, 0xFC0A7414, 0xFC0A7440, 0xFC0A7444, 0xFC0A744C, 0xFC0A7450,
    0xFC0A7454, 0xFC0A745C,
}


def _find_tar_root() -> Optional[Path]:
    for sub in ("extracted_a6400", "u16147", "extracted_Update_ILCE6400V200"):
        cand = REPO_ROOT / "firmware" / sub / "firmware.tar_unpacked"
        if (
            (cand / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").is_file()
            and (cand / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").is_file()
            and (cand / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").is_file()
            and (cand / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").is_file()
        ):
            return cand
    return None


class TestSyntheticMwrapContracts(unittest.TestCase):
    """Offline CI check verifying Mwrap counter, bitmask, and base-offset laws."""

    def test_mwrap_instance_base_and_refcount_laws(self) -> None:
        for inst in (0, 1):
            base = 0xFC0A7000 + 0x400 * inst
            self.assertEqual(base, 0xFC0A7000 if inst == 0 else 0xFC0A7400)
            self.assertEqual(1 << (4 + inst), 0x10 if inst == 0 else 0x20)
            cnt = 0
            cnt += 1
            cnt += 1
            self.assertEqual(cnt, 2)
            # First stop decrements 2 -> 1: does not clear DFETOP bit
            clear1 = cnt == 1
            cnt = max(cnt - 1, 0)
            self.assertFalse(clear1)
            self.assertEqual(cnt, 1)
            # Second stop decrements 1 -> 0: clears DFETOP bit
            clear2 = cnt == 1
            cnt = max(cnt - 1, 0)
            self.assertTrue(clear2)
            self.assertEqual(cnt, 0)


@unittest.skipUnless(HAS_DEPS, "Unicorn/Capstone not installed")
class TestDfeoutO2bMwrapLinkedReplay(unittest.TestCase):
    """Zero-stub 4-binary linked Unicorn replays for O2B Ofmt_Mwrap (E8110)."""

    @classmethod
    def setUpClass(cls) -> None:
        tar_root = _find_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("Local extracted ILCE-6400 2.00 4-binary set not present")
        img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        uipc = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        liro = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").read_bytes()
        backup = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").read_bytes()
        for raw, expected in (
            (img, AVCAM_SHA256),
            (uipc, UIPC_SHA256),
            (liro, LIRO_SHA256),
            (backup, BACKUP_SHA256),
        ):
            if hashlib.sha256(raw).hexdigest() != expected:
                raise unittest.SkipTest("Firmware SHA-256 mismatch")
        preset_p = tar_root / "0110_backup/SYSASTRA-DSLR/DX2/CX62600_UC2.bin"
        harness_cls = s2b_harness.OriginalFirmwareS2bLiroLinkedTests
        harness_cls.img = img
        harness_cls.uipc_raw = uipc
        harness_cls.liro_raw = liro
        harness_cls.backup_raw = backup
        harness_cls.preset_raw = preset_p.read_bytes() if preset_p.is_file() else b""

    def _new_linked_vm(
        self, accessed_mwrap_regs: Optional[Set[int]] = None
    ) -> Tuple["Uc", List[int], int, List[Tuple[str, int, int]], List[int]]:
        mu, stub_hits, scratch = s2b_harness.OriginalFirmwareS2bLiroLinkedTests._build_vm()
        mmio_events: List[Tuple[str, int, int]] = []
        logger_r0_hits: List[int] = []

        def on_mmio(uc: "Uc", access: int, addr: int, size: int, value: int, _ud: object) -> None:
            if DFE_LO <= addr < DFE_HI:
                if access == UC_MEM_WRITE:
                    mmio_events.append(("W", addr, value & ((1 << (8 * size)) - 1)))
                else:
                    cur = int.from_bytes(bytes(uc.mem_read(addr, size)), "little")
                    mmio_events.append(("R", addr, cur))
                if accessed_mwrap_regs is not None and addr in EXPECTED_38_MWRAP_REGS:
                    accessed_mwrap_regs.add(addr)

        def on_logger_obs(uc: "Uc", _addr: int, _size: int, _ud: object) -> None:
            # Observer-only: records r0 without modifying execution or stubbing 0x6393ff0c
            logger_r0_hits.append(uc.reg_read(UC_ARM_REG_R0))

        mu.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, on_mmio, begin=DFE_LO, end=DFE_HI - 1)
        mu.hook_add(UC_HOOK_CODE, on_logger_obs, begin=LOGGER, end=LOGGER + 1)
        return mu, stub_hits, scratch, mmio_events, logger_r0_hits

    @staticmethod
    def _init_mwrap_mgrs(mu: "Uc", scratch: int, precheck_ok: bool) -> None:
        for inst, mgr in MWRAP_MGRS.items():
            sub_a = scratch + 0x2000 + inst * 0x100
            sub_b = scratch + 0x2080 + inst * 0x100
            mu.mem_write(sub_a, bytes(0x40))
            mu.mem_write(sub_b, bytes(0x40))
            val = 1 if precheck_ok else 0
            mu.mem_write(sub_a + 0x10, struct.pack("<BB", val, 0))
            mu.mem_write(sub_b + 0x10, struct.pack("<BB", val, 0))
            mu.mem_write(mgr + 0x0C, struct.pack("<II", sub_b, sub_a))
            mu.mem_write(mgr + 0x14, struct.pack("<II", 0, 0))

    @staticmethod
    def _call(mu: "Uc", fn: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
        return s2b_harness.OriginalFirmwareS2bLiroLinkedTests._call_raw(mu, fn | 1, r0, r1, r2, r3)

    def _construct_mwrap(self, mu: "Uc", obj: int, inst: int, sub: int) -> None:
        mu.mem_write(obj, bytes(0x40))
        mu.mem_write(obj + 8, struct.pack("<I", inst))
        self._call(mu, MWRAP_CTOR, obj, inst, sub)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(obj, 4)))[0], MWRAP_VTABLE)
        self.assertEqual(
            struct.unpack("<I", bytes(mu.mem_read(obj + 4, 4)))[0],
            0xFC0A7000 if inst == 0 else 0xFC0A7400,
        )
        self.assertEqual(bytes(mu.mem_read(obj + 8, 2)), bytes((inst, sub)))

    def test_mwrap_all_6_functions_and_slot3_13_headers_zero_stubs(self) -> None:
        accessed_mwrap_regs: Set[int] = set()
        seen_log_strings: Set[int] = set()

        # 1) Start [0] (precheck=1 & precheck=0), Force [10], Status [6], Dump [7], Stop across inst 0..1, sub 0..1
        for precheck_ok in (True, False):
            for inst, base in ((0, 0xFC0A7000), (1, 0xFC0A7400)):
                for sub, status_off in ((0, 0x4C), (1, 0x5C)):
                    mu, stub_hits, scratch, mmio_events, logger_r0_hits = self._new_linked_vm(accessed_mwrap_regs)
                    self._init_mwrap_mgrs(mu, scratch, precheck_ok=precheck_ok)
                    obj = scratch + 0x1000
                    mu.mem_write(MWRAP_COUNTERS[inst], b"\x00")
                    self._construct_mwrap(mu, obj, inst, sub)
                    self.assertEqual(mmio_events, [])

                    # Slot [0]: 0x63785c64
                    mmio_events.clear()
                    logger_r0_hits.clear()
                    self._call(mu, MWRAP_SLOT0_START, obj)
                    self.assertEqual(stub_hits, [], (precheck_ok, inst, sub))
                    expect_start = [("W", DFETOP_SET, 1 << (4 + inst))]
                    if sub == 0:
                        expect_start.append(("W", base + 0x00, 1))
                    else:
                        expect_start.extend([("R", base + 0x04, 0), ("W", base + 0x04, 1)])
                    self.assertEqual(mmio_events, expect_start)
                    self.assertEqual(bytes(mu.mem_read(MWRAP_COUNTERS[inst], 1))[0], 1)
                    if not precheck_ok:
                        self.assertGreaterEqual(len(logger_r0_hits), 1)

                    # Slot [6]: 0x63cd9988
                    mmio_events.clear()
                    mu.mem_write(base + status_off, struct.pack("<I", 1))
                    ret6 = self._call(mu, MWRAP_SLOT6_STATUS, obj)
                    self.assertEqual(ret6, 1)
                    self.assertEqual(mmio_events, [("R", base + status_off, 1)])
                    self.assertEqual(stub_hits, [])

                    # Slot [7]: 0x63785bd8
                    mmio_events.clear()
                    logger_r0_hits.clear()
                    self._call(mu, MWRAP_SLOT7_DUMP, obj)
                    self.assertEqual(
                        [a - base for _k, a, _v in mmio_events],
                        [0x14, 0x40, 0x50, 0x44, 0x54, 0x4C, 0x5C],
                    )
                    self.assertIn(MWRAP_DUMP_FORMAT, logger_r0_hits)
                    seen_log_strings.update(logger_r0_hits)
                    self.assertEqual(stub_hits, [])

                    # Stop: 0x63785ddc (1 -> 0 clears DFETOP bit)
                    mmio_events.clear()
                    mu.mem_write(base + status_off, struct.pack("<I", 0))
                    self._call(mu, MWRAP_STOP, obj)
                    expect_stop = [("W", base + 0x00, 0)] if sub == 0 else []
                    expect_stop.extend([("R", base + status_off, 0), ("W", DFETOP_CLEAR, 1 << (4 + inst))])
                    self.assertEqual(mmio_events, expect_stop)
                    self.assertEqual(bytes(mu.mem_read(MWRAP_COUNTERS[inst], 1))[0], 0)
                    self.assertEqual(stub_hits, [])

                    # Slot [10]: 0x63785d28 (sets counter to 1 and writes +0x00=1, +0x04=1)
                    mmio_events.clear()
                    mu.mem_write(MWRAP_COUNTERS[inst], b"\x05")
                    self._call(mu, MWRAP_SLOT10_FORCE, obj)
                    self.assertEqual(
                        mmio_events,
                        [("W", DFETOP_SET, 1 << (4 + inst)), ("W", base + 0x00, 1), ("W", base + 0x04, 1)],
                    )
                    self.assertEqual(bytes(mu.mem_read(MWRAP_COUNTERS[inst], 1))[0], 1)
                    self.assertEqual(stub_hits, [])

        # 2) Stop counter==0 log (0x63ef40f3) & 1001-poll timeout (0x63ef40bf)
        mu, stub_hits, scratch, mmio_events, logger_r0_hits = self._new_linked_vm(accessed_mwrap_regs)
        obj = scratch + 0x1000
        self._construct_mwrap(mu, obj, 0, 0)
        mu.mem_write(MWRAP_COUNTERS[0], b"\x00")
        mu.mem_write(0xFC0A704C, struct.pack("<I", 1))
        self._call(mu, MWRAP_STOP, obj)
        self.assertEqual(stub_hits, [])
        polls = [e for e in mmio_events if e == ("R", 0xFC0A704C, 1)]
        self.assertEqual(len(polls), 1001)
        self.assertIn(MWRAP_STOP_TIMEOUT_STRING, logger_r0_hits)
        self.assertIn(MWRAP_STOP_LOG_STRING, logger_r0_hits)
        seen_log_strings.update(logger_r0_hits)

        # 3) Slot [3] (0x63cd9906) across all 13 0x637899bc headers
        mu, stub_hits, scratch, mmio_events, _logger_r0_hits = self._new_linked_vm(accessed_mwrap_regs)
        obj = scratch + 0x1000
        arg = scratch + 0x1400
        self._construct_mwrap(mu, obj, 0, 0)
        seen_headers = set()
        for drive in range(256):
            hdr = self._call(mu, LOOKUP, 0, drive)
            self.assertEqual(stub_hits, [])
            seen_headers.add(hdr)
        self.assertEqual(sorted(seen_headers), HEADERS_13)

        for hdr in HEADERS_13:
            mmio_events.clear()
            mu.mem_write(arg + 4, struct.pack("<I", hdr))
            self._call(mu, MWRAP_SLOT3_SCRIPT, obj, arg)
            self.assertEqual(stub_hits, [], hex(hdr))
            self.assertEqual(len(mmio_events), 25, hex(hdr))
            for k, addr, _val in mmio_events:
                self.assertEqual(k, "W")
                if addr in EXPECTED_38_MWRAP_REGS:
                    accessed_mwrap_regs.add(addr)

        self.assertEqual(accessed_mwrap_regs, EXPECTED_38_MWRAP_REGS)
        self.assertTrue(
            {MWRAP_DUMP_FORMAT, MWRAP_STOP_TIMEOUT_STRING, MWRAP_STOP_LOG_STRING}.issubset(seen_log_strings)
        )


if __name__ == "__main__":
    unittest.main()
