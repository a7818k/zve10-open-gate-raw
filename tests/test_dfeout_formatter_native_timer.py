"""E8138. Trace the formatter's wait to the stock CPU-0 timer and scheduler."""

import hashlib
import unittest

from unicorn import UC_ERR_READ_UNMAPPED, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_PROT_EXEC, UC_PROT_READ, UcError
from unicorn import UC_MEM_READ as R, UC_MEM_WRITE as W
from unicorn import arm_const as arm

from tests import test_dfeout_driver_banks as banks
from tests.test_avcam_s2c_mif_and_isp_contracts import _find_avcam_image
from tests.test_dfeout_dfetop_linked import put, word
from tools.research.decode_kernel_kallsyms import decode


class FormatterNativeTimer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()
        vmlinux_path = _find_avcam_image().with_name("vmlinux.bin")
        if not vmlinux_path.is_file():
            raise unittest.SkipTest("vmlinux.bin not available")
        cls.kernel = vmlinux_path.read_bytes()
        if hashlib.sha256(cls.kernel).hexdigest() != "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707":
            raise ValueError("unexpected ILCE-6400 kernel image")
        cls.symbols = {s["name"]: s["address"] for s in decode(cls.kernel)["symbols"]}

    def test_deadline_and_scheduler_boundary(self):
        for counter in (0x1234, 0xFFFFFFC0):
            machine = banks.DriverBanks()
            machine.setUp()
            vm = machine.vm
            kernel_base, alias = 0x60108000, 0x01008000
            delta = kernel_base - alias
            vm.mem_map(0x60100000, 0x600000)
            vm.mem_write(kernel_base, self.kernel)
            vm.mem_map(0x01000000, 0x600000, UC_PROT_READ | UC_PROT_EXEC)
            vm.mem_write(alias, self.kernel)
            site = 0x001233E4
            instruction = word(vm, site)
            self.assertEqual(instruction, 0xEB0333B0)
            self.assertEqual(site + 8 + ((instruction & 0xFFFFFF) << 2), 0x001F02AC)
            timer = self.symbols["hwtimer_schedule_timeout"]
            self.assertEqual(timer, 0x60125640)
            put(vm, site, 0xEB000000 | (((timer - delta - site - 8) // 4) & 0xFFFFFF))

            # CPU-0 device pointer and empty list from the original probe's queue setup.
            platform = word(vm, self.symbols["hwtimer_devs"])
            devices = word(vm, platform + 0x14)
            timer_base = word(vm, devices + 0x10)
            self.assertEqual(timer_base, 0xF2403500)
            self.assertEqual(word(vm, 0x604BE020), 0)
            vm.reg_write(arm.UC_ARM_REG_R3, timer_base)
            vm.reg_write(arm.UC_ARM_REG_R4, 0)
            vm.emu_start(0x60125368 - delta, 0x601253A0 - delta, count=100)
            self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC), 0x601253A0 - delta)
            self.assertEqual([word(vm, 0x604BE020 + i*4) for i in range(5)],
                             [timer_base, 0x604BE024, 0x604BE024, 0, 0])

            visits = []
            for name in ("hwtimer_schedule_timeout", "hwtimer_read_clock", "hwtimer_init_timer",
                         "hwtimer_mod_timer", "schedule", "__schedule", "hwtimer_del_timer"):
                pc = self.symbols[name] - delta
                vm.hook_add(UC_HOOK_CODE, lambda uc, addr, *_: visits.append((addr + delta, uc.reg_read(
                    arm.UC_ARM_REG_R0))), begin=pc, end=pc)
            faults = []

            def fault(uc, _kind, address, width, _value, _data):
                faults.append((uc.reg_read(arm.UC_ARM_REG_PC) + delta, address, width))
                return False

            vm.hook_add(UC_HOOK_MEM_INVALID, fault)
            vm.ctl_flush_tb()
            put(vm, timer_base + 0x0C, counter)
            machine.io.clear()
            with self.assertRaises(UcError) as error:
                machine.harness._call_raw(vm, 0x6378A3E1)
            self.assertEqual(error.exception.errno, UC_ERR_READ_UNMAPPED)
            self.assertEqual(faults, [(0x603C4644, 0xA8, 4)])
            self.assertEqual([pc for pc, _ in visits], [self.symbols[name] for name in
                             ("hwtimer_schedule_timeout", "hwtimer_read_clock", "hwtimer_init_timer",
                              "hwtimer_mod_timer", "schedule", "__schedule")])
            self.assertEqual(visits[0][1], 1000)
            self.assertEqual([e[1:] for e in machine.io], [
                (R, 0xFC038000, 4, 0), (R, timer_base + 12, 4, counter), (R, timer_base + 12, 4, counter),
                (W, timer_base + 8, 4, (counter + 1000) & 0xFFFFFFFF), (W, timer_base, 4, 0x1132),
                (R, timer_base + 12, 4, counter)])
            self.assertEqual((machine.external, machine.service), ([], []))
