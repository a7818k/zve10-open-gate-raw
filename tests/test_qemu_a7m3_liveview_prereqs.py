"""ILCE-7M3 live-view prerequisites: DFE DDR low power, imager thermistor, IDT_CAM (E0795).

Replays the ILCE-7M3 4.04 av-cam sequence at 0x637A75B8: it writes a
low-power command to the Cadence Denali controller at 0xFC01C060 and
pollingWait_Denali_060 (0x637A68C4) waits for bits 21:16 to report the
matching state (0x066 -> 0x24, 0x16E -> 0x33).  The C_Imager temperature
getter 0x635C9F30 reads ADC unit 0 channel 1 (0xF2406018) as an NTC divider
and fails at full scale.  Also checks that run.sh admits the ILCE-7M3 4.04
av-cam and kernel for IDT_CAM.
"""

from pathlib import Path
import subprocess
import tempfile
import time
import unittest

from tests.test_qemu_emmc import NATIVE_AVAILABLE, QEMU
from tests import test_qemu_liveview
from project_paths import PROJECT_ROOT
from tools.research.qemu_boot_probe import Qmp

DENALI = 0xFC01C000
LP = DENALI + 0x060
INT_STATUS = DENALI + 0x0E8
STATE_MASK = 0x003F0000
FULL = 'sony-a7m3,dfe-ddr-ready=on,dfe-ddr-lp=on'


@unittest.skipUnless(NATIVE_AVAILABLE, 'Optional WSL/Linux sony-a6400 QEMU build absent')
class QemuDfeDdrLowPowerTests(unittest.TestCase):
    start_qtest = test_qemu_liveview.QemuLiveViewPipelineTests.start_qtest
    _stop_proc = test_qemu_liveview.QemuLiveViewPipelineTests._stop_proc
    qtest = test_qemu_liveview.QemuLiveViewPipelineTests.qtest

    def command(self, machine, value):
        proc, _ = self.start_qtest(machine)
        pending = [b'']
        self.qtest(proc, pending, f'writel {LP:#x} {value:#x}')
        return proc, pending, self.qtest(proc, pending, f'readl {LP:#x}')

    def test_firmware_commands_report_their_state(self):
        # av-cam 0x637A75EE: +0x060 = 0x066, then wait for state 0x24 (id 1).
        _, _, value = self.command(FULL, 0x066)
        self.assertEqual(value & STATE_MASK, 0x240000)
        self.assertEqual(value & 0x1FF, 0x066)
        # av-cam 0x637A75DC: +0x060 = 0x16E, then wait for state 0x33 (id 0).
        proc, pending, value = self.command(FULL, 0x16E)
        self.assertEqual(value & STATE_MASK, 0x330000)
        self.assertEqual(value & 0x1FF, 0x16E)
        # The existing dfe-ddr-ready INT_STATUS contract is unchanged.
        self.assertEqual(self.qtest(proc, pending, f'readl {INT_STATUS:#x}') & 0x00010008,
                         0x00010008)

    def test_other_values_are_plain_storage(self):
        _, _, value = self.command(FULL, 0x055)
        self.assertEqual(value, 0x055)

    def test_ready_without_lp_keeps_plain_storage(self):
        _, _, value = self.command('sony-a7m3,dfe-ddr-ready=on', 0x066)
        self.assertEqual(value, 0x066)

    def test_lp_requires_ready(self):
        result = subprocess.run(
            [str(QEMU), '-M', 'sony-a7m3,dfe-ddr-lp=on', '-accel', 'qtest',
             '-display', 'none', '-monitor', 'none', '-serial', 'none',
             '-net', 'none', '-qtest', 'stdio'],
            input=b'', capture_output=True, timeout=20)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'dfe-ddr-lp=on requires dfe-ddr-ready=on', result.stderr)


@unittest.skipUnless(NATIVE_AVAILABLE, 'Optional WSL/Linux sony-a6400 QEMU build absent')
class QemuImagerThermistorTests(unittest.TestCase):
    start_qtest = test_qemu_liveview.QemuLiveViewPipelineTests.start_qtest
    _stop_proc = test_qemu_liveview.QemuLiveViewPipelineTests._stop_proc
    qtest = test_qemu_liveview.QemuLiveViewPipelineTests.qtest

    @staticmethod
    def celsius(adc):
        """The firmware's own conversion at 0x635C9F30 (constants from its pool)."""
        import math
        v = 3.1 * adc / 1023.0
        r = 4700.0 * v / (3.1 - v)
        return 1.0 / (1.0 / 298.15 + math.log(r / 10000.0) / 3380.0) - 273.15

    def read_channels(self, machine):
        proc, _ = self.start_qtest(machine)
        pending = [b'']
        return [self.qtest(proc, pending, f'readl {0xF2406014 + 4 * ch:#x}') & 0x3FF
                for ch in range(12)]

    def test_option_sets_unit0_channel1_to_25c(self):
        values = self.read_channels('sony-a7m3,imager-thermistor=on')
        self.assertEqual(values[1], 696)
        self.assertAlmostEqual(self.celsius(values[1]), 25.0, delta=0.1)
        # Every other unit-0 channel keeps the released / full-scale level.
        self.assertEqual([v for i, v in enumerate(values) if i != 1], [1023] * 11)

    def test_default_machine_keeps_full_scale(self):
        self.assertEqual(self.read_channels('sony-a7m3'), [1023] * 12)


@unittest.skipUnless(NATIVE_AVAILABLE, 'Optional WSL/Linux sony-a6400 QEMU build absent')
class QemuDfeDramModeRegisterTests(unittest.TestCase):
    """av-cam 0x637A73B4 / 0x637A7234 mode-register reads through Denali +0x080/+0x084."""
    start_qtest = test_qemu_liveview.QemuLiveViewPipelineTests.start_qtest
    _stop_proc = test_qemu_liveview.QemuLiveViewPipelineTests._stop_proc
    qtest = test_qemu_liveview.QemuLiveViewPipelineTests.qtest

    def mrr(self, proc, pending, command):
        self.qtest(proc, pending, f'writel {DENALI + 0x080:#x} {command:#x}')
        return self.qtest(proc, pending, f'readl {DENALI + 0x084:#x}')

    def test_mr8_on_both_ranks_and_unknown_manufacturer(self):
        proc, _ = self.start_qtest('sony-a7m3,dfe-ddr-ready=on,dfe-dram-mr8=0x1f')
        pending = [b'']
        self.assertEqual(self.mrr(proc, pending, 0x1000800), 0x1F)   # MR8, CS0
        self.assertEqual(self.mrr(proc, pending, 0x1010800), 0x1F)   # MR8, CS1
        self.assertEqual(self.mrr(proc, pending, 0x1000500), 0)      # MR5 stays unknown

    def test_without_option_mrr_data_stays_zero(self):
        proc, _ = self.start_qtest('sony-a7m3,dfe-ddr-ready=on')
        pending = [b'']
        self.assertEqual(self.mrr(proc, pending, 0x1000800), 0)

    def test_option_requires_ready_and_a_byte(self):
        for machine, message in (('sony-a7m3,dfe-dram-mr8=0x1f', b'requires dfe-ddr-ready=on'),
                                 ('sony-a7m3,dfe-ddr-ready=on,dfe-dram-mr8=0x100', b'0x01..0xff')):
            result = subprocess.run(
                [str(QEMU), '-M', machine, '-accel', 'qtest', '-display', 'none',
                 '-monitor', 'none', '-serial', 'none', '-net', 'none', '-qtest', 'stdio'],
                input=b'', capture_output=True, timeout=20)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(message, result.stderr)


@unittest.skipUnless(NATIVE_AVAILABLE, 'Optional WSL/Linux sony-a6400 QEMU build absent')
class QemuIdtRegisterReadbackTests(unittest.TestCase):
    """idt-reg-readback: write-only RCRAW/IDT words read back (ILCE-7M3 av-cam 0x63B3EB4E)."""
    start_qtest = test_qemu_liveview.QemuLiveViewPipelineTests.start_qtest
    _stop_proc = test_qemu_liveview.QemuLiveViewPipelineTests._stop_proc
    qtest = test_qemu_liveview.QemuLiveViewPipelineTests.qtest

    PAGE = 0xF3030000
    WRITE_ONLY = PAGE + 0x17C4   # a6400 rule: write-only 0x16796000, reads 0
    READ_AFTER_WRITE = PAGE + 0x17C0
    NEVER_WRITTEN = PAGE + 0x0000  # a6400 rule: read, never written

    def readback(self, machine):
        proc, _ = self.start_qtest(machine)
        pending = [b'']
        self.qtest(proc, pending, f'writel {self.WRITE_ONLY:#x} 0x16796000')
        self.qtest(proc, pending, f'writel {self.READ_AFTER_WRITE:#x} 0xfe413e80')
        return [self.qtest(proc, pending, f'readl {address:#x}')
                for address in (self.WRITE_ONLY, self.READ_AFTER_WRITE, self.NEVER_WRITTEN)]

    def test_option_returns_written_words(self):
        self.assertEqual(self.readback('sony-a7m3,idt-reg-readback=on'),
                         [0x16796000, 0xFE413E80, 0])

    def test_default_keeps_a6400_zero_reply(self):
        self.assertEqual(self.readback('sony-a7m3'), [0, 0xFE413E80, 0])

    def wait_migration(self, qmp):
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            status = qmp.request('query-migrate').get('status')
            if status in ('completed', 'failed', 'cancelled'):
                return status
            time.sleep(0.1)
        self.fail('migration did not finish')

    def test_snapshot_state_carries_written_words(self):
        """E0797: a migration stream restores the window words and the read-back flags."""
        machine = 'sony-a7m3,idt-reg-readback=on'
        sockets = tempfile.TemporaryDirectory(dir=PROJECT_ROOT / 'artifacts/tests')
        self.addCleanup(sockets.cleanup)
        sock_a, sock_b = Path(sockets.name) / 'a.sock', Path(sockets.name) / 'b.sock'
        source, root = self.start_qtest(machine, '-qmp', f'unix:{sock_a},server=on,wait=off')
        pending = [b'']
        self.qtest(source, pending, f'writel {self.WRITE_ONLY:#x} 0x16796000')
        self.qtest(source, pending, f'writel {self.READ_AFTER_WRITE:#x} 0xfe413e80')
        stream = root / 'state.bin'
        qmp = Qmp(sock_a, time.monotonic() + 30)
        self.addCleanup(qmp.close)
        qmp.request('stop')
        qmp.request('migrate', {'uri': f'file:{stream}'})
        self.assertEqual(self.wait_migration(qmp), 'completed')

        target, _ = self.start_qtest(machine, '-qmp', f'unix:{sock_b},server=on,wait=off',
                                     '-incoming', f'file:{stream}')
        qmp_b = Qmp(sock_b, time.monotonic() + 30)
        self.addCleanup(qmp_b.close)
        self.assertEqual(self.wait_migration(qmp_b), 'completed')
        pending = [b'']
        self.assertEqual([self.qtest(target, pending, f'readl {address:#x}')
                          for address in (self.WRITE_ONLY, self.READ_AFTER_WRITE,
                                          self.NEVER_WRITTEN)],
                         [0x16796000, 0xFE413E80, 0])


class RunShIdtCamGateTests(unittest.TestCase):
    RUN_SH = PROJECT_ROOT / 'emulators/qemu-a6400/run.sh'
    A7M3_AVCAM = 'e1b0f84e8323005a34b43de6dd0083fca712d2c654f0d9716512e0a54631bbe7'
    A7M3_IMAGE = '175df4fc47ddf51c1677cb71066e76552c62cfbe0df1ea5fe752589098a06f4d'
    IDT_CAM = 'd21e2c0b6b87f49f70ccf451781093037db8093b5a378587ec0029a16dcaef92'

    def test_ilce_7m3_pair_is_admitted_and_idt_hash_is_unchanged(self):
        text = self.RUN_SH.read_text(encoding='utf-8')
        start = text.index('IDT_BOOT=()')
        gate = text[start:text.index('SD=()', start)]
        self.assertIn(f'{self.A7M3_AVCAM} "$AVCAM"', gate)
        self.assertIn(f'{self.A7M3_IMAGE} "$D/nflasha3-Image"', gate)
        # The pair is checked together, inside the packaged/prepared branch.
        self.assertLess(gate.index(self.A7M3_AVCAM), gate.index(self.A7M3_IMAGE))
        self.assertIn('if [ "$PREPARED" = 1 ] || [ "$PACKAGED" = 1 ]', gate)
        # The pinned file hash defaults to the shared ILCE-6400 / 7M3 file and is
        # checked both on the input and on the staged copy.
        self.assertIn(f'IDT_SHA={self.IDT_CAM}\n', text)
        self.assertIn('"$IDT_SHA" "$IDT_CAM"', gate)
        self.assertIn('"$IDT_SHA" "$R/idt_cam.bin"', text)
        self.assertIn('[ "$(file_size "$IDT_CAM")" != 176528 ]', gate)

    def test_ilce_7rm4a_pair_pins_its_own_idt_file(self):
        # E0816: the ILCE-7RM4A 1.13 pair is admitted only with its own idt_cam.bin.
        text = self.RUN_SH.read_text(encoding='utf-8')
        start = text.index('IDT_BOOT=()')
        gate = text[start:text.index('SD=()', start)]
        avcam = '44e0c17bde9477fca8e2b3b6c2b0c93f309491a78134a4ec230dceeecb9c49fa'
        image = '8d02896458cd8927d3122d72548852d274c21962f5130faba71361ad10f44905'
        idt = '45ffdff1354dd236111572df69b63e902c3d4603e0a04016706de6b163794778'
        branch = gate[gate.index(avcam):]
        branch = branch[:branch.index('fi\n')]
        self.assertIn(f'{image} "$D/nflasha3-Image"', branch)
        self.assertIn(f'IDT_SHA={idt}', branch)
        self.assertEqual(text.count(f'IDT_SHA={idt}'), 1)

    def test_dfe_ddr_lp_maps_to_machine_option(self):
        text = self.RUN_SH.read_text(encoding='utf-8')
        self.assertIn('if [ "${DFE_DDR_LP:-0}" = 1 ]; then\n'
                      '    MACHINE="$MACHINE,dfe-ddr-lp=on"', text)
        self.assertIn('if [ "${IMAGER_THERMISTOR:-0}" = 1 ]; then\n'
                      '    MACHINE="$MACHINE,imager-thermistor=on"', text)
        self.assertIn('if [ -n "${DFE_DRAM_MR8:-}" ]; then\n'
                      '    MACHINE="$MACHINE,dfe-dram-mr8=$DFE_DRAM_MR8"', text)
        self.assertIn('if [ "${IDT_REG_READBACK:-0}" = 1 ]; then\n'
                      '    MACHINE="$MACHINE,idt-reg-readback=on"', text)



class RunShSettingPersistenceTests(unittest.TestCase):
    """E0797: reused-overlay /setting extraction, Backup.bin/.bak pick and macOS snapshot copy."""
    RUN_SH = PROJECT_ROOT / 'emulators/qemu-a6400/run.sh'

    def test_whole_setting_partition_is_read_back(self):
        text = self.RUN_SH.read_text(encoding='utf-8')
        # qemu-img dd counts from the start of the input, skipped blocks included.
        self.assertIn('count=$(((SET_OFF + SET_LEN) >> 20)) if="$EMMC_OVERLAY"', text)
        self.assertNotIn('count=$((SET_LEN >> 20)) \\\n        if="$EMMC_OVERLAY"', text)

    def test_backup_pick_newer_is_opt_in(self):
        text = self.RUN_SH.read_text(encoding='utf-8')
        self.assertIn('BACKUP_PICK=bin\n'
                      '    if [ "${BACKUP_PICK_NEWER:-0}" = 1 ]; then BACKUP_PICK=newer; fi', text)
        self.assertIn('--pick "$BACKUP_PICK"', text)

    def test_snapshot_copy_falls_back_without_reflink(self):
        text = self.RUN_SH.read_text(encoding='utf-8')
        self.assertIn('cp --reflink=auto -- "$SNAPSHOT_OVERLAY" "$EMMC_OVERLAY" 2>/dev/null ||\n'
                      '        cp -- "$SNAPSHOT_OVERLAY" "$EMMC_OVERLAY"', text)


if __name__ == '__main__':
    unittest.main()
