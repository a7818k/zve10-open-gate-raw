"""ILCE-7M3 HDMI TX wait status: opt-in hdmi-lwaitstat (E0798).

hdmi.ko 4.04 reads 0xF292C160 through its executor (read_sync_burst of the
register object addr_0xF292_C160_0, mask 1, ioread32) and
hdmi_core_check_oLWAITSTAT (+0xA534) accepts the read only when bit 0 is set,
otherwise it asks for a retry.  With hdmi-cec the word is the
cxd90045.hdmi-phy-wait region, which follows the sink (1 only with
hdmi-plugged=on).  Unplugged, the executor ends with -5 after 21 retries and the
HDMI TX worker deadlocks on its own stop request, which later blocks a warm
suspend in hdmi_detect_exec_suspend.  hdmi-lwaitstat=on makes the bit read 1
with no sink as well; the defaults are unchanged.
"""

import subprocess
import unittest

from tests.test_qemu_emmc import NATIVE_AVAILABLE, QEMU
from tests import test_qemu_liveview
from project_paths import PROJECT_ROOT

LWAITSTAT = 0xF292C160
WRITE_ONLY = 0xF292C004   # F-0101: written at PC 0x5F519BEC, never read
BASE = 'sony-a7m3,hdmi-cec=on'


@unittest.skipUnless(NATIVE_AVAILABLE, 'Optional WSL/Linux sony-a6400 QEMU build absent')
class QemuHdmiLwaitstatTests(unittest.TestCase):
    start_qtest = test_qemu_liveview.QemuLiveViewPipelineTests.start_qtest
    _stop_proc = test_qemu_liveview.QemuLiveViewPipelineTests._stop_proc
    qtest = test_qemu_liveview.QemuLiveViewPipelineTests.qtest

    def read_page(self, machine):
        proc, _ = self.start_qtest(machine)
        pending = [b'']
        first = self.qtest(proc, pending, f'readl {LWAITSTAT:#x}')
        # A guest write does not change the status word.
        self.qtest(proc, pending, f'writel {LWAITSTAT:#x} 0x0')
        after_write = self.qtest(proc, pending, f'readl {LWAITSTAT:#x}')
        self.qtest(proc, pending, f'writel {WRITE_ONLY:#x} 0x10000')
        other = self.qtest(proc, pending, f'readl {WRITE_ONLY:#x}')
        return first, after_write, other

    def test_option_reports_wait_done_without_a_sink(self):
        self.assertEqual(self.read_page(f'{BASE},hdmi-plugged=off,hdmi-lwaitstat=on'),
                         (1, 1, 0))

    def test_default_follows_the_sink(self):
        self.assertEqual(self.read_page(f'{BASE},hdmi-plugged=off'), (0, 0, 0))
        self.assertEqual(self.read_page(f'{BASE},hdmi-plugged=on'), (1, 1, 0))

    def test_without_hdmi_cec_the_f0101_rule_still_reads_zero(self):
        self.assertEqual(self.read_page('sony-a7m3'), (0, 0, 0))

    def test_option_needs_the_hdmi_device(self):
        result = subprocess.run(
            [str(QEMU), '-M', 'sony-a7m3,hdmi-lwaitstat=on', '-accel', 'qtest',
             '-display', 'none', '-monitor', 'none', '-serial', 'none', '-net', 'none',
             '-qtest', 'stdio'],
            input=b'', capture_output=True, timeout=30)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'hdmi-lwaitstat=on needs hdmi-cec=on or peripherals=on',
                      result.stderr)


class RunShHdmiLwaitstatTests(unittest.TestCase):
    RUN_SH = PROJECT_ROOT / 'emulators/qemu-a6400/run.sh'

    def test_hdmi_lwaitstat_maps_to_machine_option(self):
        text = self.RUN_SH.read_text(encoding='utf-8')
        self.assertIn('if [ "${HDMI_LWAITSTAT:-0}" = 1 ]; then\n'
                      '    MACHINE="$MACHINE,hdmi-lwaitstat=on"', text)


if __name__ == '__main__':
    unittest.main()
