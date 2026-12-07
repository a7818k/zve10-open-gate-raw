"""ILCE-7M3 removable SD slot: card detect, hot attach after start-up, and the 4.04 contracts it follows.

ILCE-7M3 4.04 mcmn_drv.ko (mcmnd_core_getmmccddata, .text+0x6FC) reads MISCREG MODEREAD
0xF2915010 bit 24 (active low) for MCMND_TARGET_MMC0 (0x20) / RM1 (0x101) and bit 26 for
MMC1 (0x21) / RM2 (0x102); MMC2 (0x22) uses mcmnd_core_getmmccddata_always_ok.  av-cam 4.04
decodes sub-micro slot A byte 2 bit 4 as media A (0x63A90BD6) and bit 5 as media B (0x63A90D54).
The machine's opt-in a6400-sd slot (mmc0) drives bit 24 and slot A byte 2 bit 4, which the
firmware shows as SLOT 1 (E0805).  The card can be attached over QMP after loadvm
(qemu_media sd-attach), so a snapshot can be taken with the slot empty.
"""

import hashlib
import struct
import tempfile
import time
import unittest
from pathlib import Path

from project_paths import PROJECT_ROOT
from tests import test_qemu_liveview
from tests.test_qemu_emmc import NATIVE_AVAILABLE
from tools.research.inventory import digest
from tools.research.qemu_media import create_sdhc_fat32_image, sd_attach

MODEREAD = 0xF2915010
MMC0_CAPS = 0xF0300040
CARD_ABSENT = 1 << 24
MS_ABSENT = 1 << 16

FW = PROJECT_ROOT / 'firmware/extracted_a7iii_v4.04/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked'
MCMN_DRV = FW / 'kmod/mcmn_drv.ko'
MCMN_DRV_SHA256 = 'ba016807e0678c8f6f46eabf2b7a0d196015138cafe3e9d5f5524c2579ffc220'
AVCAM = PROJECT_ROOT / 'artifacts/qemu-a7m3-4.04/data-e0791/av-cam.bin'
AVCAM_SHA256 = 'e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7'
AVCAM_BASE = 0x635C6000


@unittest.skipUnless(NATIVE_AVAILABLE, 'Optional native sony-a6400 QEMU build absent')
class QemuA7m3SdSlotTests(unittest.TestCase):
    start_qtest = test_qemu_liveview.QemuLiveViewPipelineTests.start_qtest
    _stop_proc = test_qemu_liveview.QemuLiveViewPipelineTests._stop_proc
    qtest = test_qemu_liveview.QemuLiveViewPipelineTests.qtest

    def card(self, root: Path) -> Path:
        path = root / 'card.img'
        create_sdhc_fat32_image(path, size_gib=4, volume_label='A7M3_TEST',
                                files={'MODS/README.TXT': b'test\r\n'})
        return path

    def test_empty_slot_reports_no_card_and_exposes_mmc0(self):
        proc, _ = self.start_qtest('sony-a7m3', '-drive', 'if=none,id=a6400-sd')
        pending = [b'']
        value = self.qtest(proc, pending, f'readl {MODEREAD:#x}')
        self.assertEqual(value & (CARD_ABSENT | MS_ABSENT), CARD_ABSENT | MS_ABSENT)
        self.assertEqual(self.qtest(proc, pending, f'readl {MMC0_CAPS:#x}'), 0x016830B0)

    def test_card_present_at_start_clears_bit_24(self):
        (PROJECT_ROOT / 'artifacts/tests').mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=PROJECT_ROOT / 'artifacts/tests') as tmp:
            card = self.card(Path(tmp))
            proc, _ = self.start_qtest(
                'sony-a7m3', '-drive', f'if=none,id=a6400-sd,file={card},format=raw')
            value = self.qtest(proc, [b''], f'readl {MODEREAD:#x}')
            self.assertEqual(value & (CARD_ABSENT | MS_ABSENT), MS_ABSENT)

    def test_sd_attach_over_qmp_after_start(self):
        from tools.research.qemu_boot_probe import Qmp

        (PROJECT_ROOT / 'artifacts/tests').mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=PROJECT_ROOT / 'artifacts/tests') as tmp:
            root = Path(tmp)
            card = self.card(root)
            inputs, run_dir = root / 'inputs', root / 'run'
            inputs.mkdir()
            run_dir.mkdir()
            sock = Path(tempfile.mkdtemp(prefix='a7sd')) / 'q.sock'
            proc, _ = self.start_qtest('sony-a7m3', '-drive', 'if=none,id=a6400-sd',
                                       '-qmp', f'unix:{sock},server=on,wait=off')
            pending = [b'']
            before = self.qtest(proc, pending, f'readl {MODEREAD:#x}')
            qmp = Qmp(sock, time.monotonic() + 60)
            try:
                result = sd_attach(qmp, card, digest(card), inputs, run_dir)
            finally:
                qmp.close()
            after = self.qtest(proc, pending, f'readl {MODEREAD:#x}')
            self.assertTrue(before & CARD_ABSENT)
            self.assertFalse(after & CARD_ABSENT)
            self.assertEqual(result['sha256'], digest(card))
            sock.unlink(missing_ok=True)
            sock.parent.rmdir()


@unittest.skipUnless(MCMN_DRV.is_file() and AVCAM.is_file(), 'Private ILCE-7M3 4.04 inputs absent')
class A7m3SdFirmwareContractTests(unittest.TestCase):
    def test_mcmn_drv_card_detect_bits(self):
        data = MCMN_DRV.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), MCMN_DRV_SHA256)
        from elftools.elf.elffile import ELFFile
        import io

        elf = ELFFile(io.BytesIO(data))
        text = elf.get_section_by_name('.text')
        body = text.data()[0x6FC:0x7EC]
        # cmp r4,#0x21 / cmp r4,#0x20 / movw r3,#0x101 / mov r4,#24 / mov r4,#26 / literal 0xF2915010
        for word in (0xE3540021, 0xE3540020, 0xE3003101, 0xE3A04018, 0xE3A0401A, 0xF2915010):
            self.assertIn(struct.pack('<I', word), body)
        self.assertLess(body.index(struct.pack('<I', 0xE3A04018)),
                        body.index(struct.pack('<I', 0xE3A0401A)))

    def test_avcam_slot_a_media_bits(self):
        data = AVCAM.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), AVCAM_SHA256)

        def at(va, n):
            return data[va - AVCAM_BASE:va - AVCAM_BASE + n]

        # ldrb r2,[r1,#2]; ldrb r3,[r0,#0x1a]; ubfx r2,r2,#4,#1; bfi r3,r2,#1,#1  (media A)
        self.assertEqual(at(0x63A90BD6, 12).hex(), '8a78837ec2f3001262f34103')
        # ldrb r2,[r1,#2]; ldrb r3,[r0,#0x1b]; ubfx r2,r2,#5,#1; bfi r3,r2,#1,#1  (media B)
        self.assertEqual(at(0x63A90D54, 12).hex(), '8a78c37ec2f3401262f34103')
        # the front-media message sender uses queue 0x0028017C
        self.assertEqual(struct.unpack('<I', at(0x63A90B80, 4))[0], 0x0028017C)


if __name__ == '__main__':
    unittest.main()
