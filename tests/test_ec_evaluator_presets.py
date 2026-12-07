"""Unicorn Cortex-A5 Thumb tests replaying all shipped .bzlook EC tables through Sony's 0x63BA88B8 evaluator.

Uses the verified retail ILCE-6400 8.2.5.7 ``av-cam.bin`` image (``emulators/qemu-a6400/data/av-cam.bin``)
and the three-stage EC evaluator at ``0x63BA88B8`` with the same work-record layout established in
``tests/test_slog3_ext_mod.py``.
"""
from __future__ import annotations

import hashlib
import struct
import unittest
from pathlib import Path

try:
    import numpy as np
except ImportError:  # pragma: no cover - optional in stdlib-only CI
    np = None  # type: ignore[assignment]

if np is not None:
    from mods.film_sims.dynamic_eval import load_bzlook_tables
from project_paths import PROJECT_ROOT

try:
    import unicorn as uc
    from unicorn import arm_const as A
except ImportError:  # pragma: no cover - optional in minimal envs
    uc = None  # type: ignore[assignment]
    A = None  # type: ignore[assignment]

AVCAM_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
AVCAM_CANDIDATES = (
    PROJECT_ROOT / "emulators/qemu-a6400/data/av-cam.bin",
    PROJECT_ROOT / "firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin",
)
PRESETS_DIR = PROJECT_ROOT / "mods/film_sims/presets"

B = 0x635C6000
REC31 = 0x63E3C9D8
EC_3STAGE = 0x63BA88B8
EC_FLAGS = 0x64490B59
STOP = 0x3F000000
STACK = 0x20000000
WREC = 0x21000000

_PHOTO_POSITIONS = [round(i * 8191 / 95) for i in range(96)]
_MID_IDENTITY = [round(i * 13312 / 27) for i in range(28)]
_Q_SWEEP = [round(i * 1023 / 32) for i in range(33)]


def _find_avcam() -> Path | None:
    for path in AVCAM_CANDIDATES:
        if path.is_file():
            return path
    return None


def _positions(exps: tuple[int, ...] | list[int]) -> list[int]:
    out: list[int] = []
    start = 0
    for e, end in zip(exps, (32, 64, 128, 256, 512, 1024, 2048, 4096, 8192)):
        n = 1 << int(e)
        out += [start + (end - start) // n * (i + 1) for i in range(n)]
        start = end
    out[-1] = min(out[-1], 8191)
    return out


class _EcEvaluatorMachine:
    def __init__(self, image: bytes) -> None:
        if uc is None or A is None:
            raise unittest.SkipTest("unicorn is not installed")
        mu = self.mu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
        img_size = (len(image) + 0xFFF) & ~0xFFF
        mu.mem_map(B, img_size)
        mu.mem_write(B, image)
        mu.mem_map(STOP, 0x1000)
        mu.mem_map(STACK, 0x100000)
        mu.mem_map(WREC, 0x2000)
        self.saved_flags = bytes(mu.mem_read(EC_FLAGS, 2))

    def eval_ec(self, codes: list[int], positions: list[int], q: int, wide: int = 0) -> int:
        assert len(codes) == 96 and len(positions) == 96
        work = bytearray(0x800)
        struct.pack_into("<96I", work, 0x000, *codes)
        struct.pack_into("<96I", work, 0x330, *positions)
        struct.pack_into("<28H", work, 0x64E, *_MID_IDENTITY)
        struct.pack_into("<28H", work, 0x686, *_MID_IDENTITY)
        struct.pack_into("<H", work, 0x6BE, int(q))
        work[0x6DB] = 1

        mu = self.mu
        mu.mem_write(EC_FLAGS, bytes((0, wide)))
        mu.mem_write(WREC, bytes(work))
        mu.reg_write(A.UC_ARM_REG_R0, WREC)
        mu.reg_write(A.UC_ARM_REG_SP, STACK + 0x80000)
        mu.reg_write(A.UC_ARM_REG_LR, STOP | 1)
        mu.emu_start(EC_3STAGE | 1, STOP, count=5000)
        assert mu.reg_read(A.UC_ARM_REG_PC) == STOP
        mu.mem_write(EC_FLAGS, self.saved_flags)
        return struct.unpack("<H", mu.mem_read(WREC + 0x6C0, 2))[0]


@unittest.skipIf(np is None, "numpy is not installed")
class TestEcEvaluatorPresets(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if uc is None:
            raise unittest.SkipTest("unicorn is not installed")
        avcam = _find_avcam()
        if avcam is None:
            raise unittest.SkipTest("ILCE-6400 8.2.5.7 av-cam.bin not staged locally")
        img = avcam.read_bytes()
        if hashlib.sha256(img).hexdigest() != AVCAM_SHA:
            raise AssertionError(f"{avcam} SHA-256 mismatch (expected {AVCAM_SHA})")
        cls.img = img
        cls.machine = _EcEvaluatorMachine(img)
        cls.presets = sorted(PRESETS_DIR.glob("*.bzlook"))
        if len(cls.presets) != 13:
            raise AssertionError(f"expected 13 .bzlook presets, found {len(cls.presets)}")

    def _assert_ec_table(self, label: str, codes: list[int], positions: list[int]) -> None:
        outputs = [self.machine.eval_ec(codes, positions, q, wide=0) for q in _Q_SWEEP]
        for q, val in zip(_Q_SWEEP, outputs):
            self.assertGreaterEqual(val, 0, f"{label} q={q} underflow: {val}")
            self.assertLessEqual(val, 1023, f"{label} q={q} overflow: {val}")
        for i in range(len(outputs) - 1):
            self.assertGreaterEqual(
                outputs[i + 1],
                outputs[i],
                f"{label} non-monotone at q={_Q_SWEEP[i]}->{_Q_SWEEP[i+1]}: "
                f"{outputs[i]} -> {outputs[i+1]}",
            )
        self.assertLessEqual(outputs[0], 16, f"{label} lifted black: {outputs[0]}")
        self.assertGreaterEqual(outputs[-1], 250, f"{label} collapsed top: {outputs[-1]}")

    def test_positive_control_record31_stock(self) -> None:
        rec = struct.unpack_from("<105I", self.img, REC31 - B)
        codes = [w >> 6 for w in rec[:96]]
        positions = _positions(rec[96:])
        self._assert_ec_table("record31-stock", codes, positions)
        # Stock S-Log3 3-stage EC at q=1023 clips near code 798 (10-bit)
        top = self.machine.eval_ec(codes, positions, 1023, wide=0)
        self.assertGreaterEqual(top, 795)
        self.assertLessEqual(top, 803)

    def test_all_13_shipped_bzlook_ec_tables(self) -> None:
        for path in self.presets:
            tables = load_bzlook_tables(path, target="a6400")
            with self.subTest(preset=path.stem, mode="photo"):
                p_codes = [int(v) >> 6 for v in tables.photo.ec.tolist()]
                self._assert_ec_table(f"{path.stem}/photo", p_codes, _PHOTO_POSITIONS)
            with self.subTest(preset=path.stem, mode="movie"):
                assert tables.movie.ec_exponents is not None
                m_codes = [int(v) >> 6 for v in tables.movie.ec.tolist()]
                m_pos = _positions(tables.movie.ec_exponents)
                self._assert_ec_table(f"{path.stem}/movie", m_codes, m_pos)
