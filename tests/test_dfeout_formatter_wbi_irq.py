"""E8142. Replay the formatter wait across two stock scheduler context switches."""

import hashlib
import unittest
from collections import Counter

from unicorn import (UC_ERR_READ_UNMAPPED, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE,
                     UC_MEM_READ, UC_PROT_EXEC, UC_PROT_READ, UcError)
from unicorn import arm_const as arm

from src.a6400.devices.cxd90045_peripherals import CxdCxTimer
from tests import test_dfeout_driver_banks as banks
from tests.test_avcam_s1b_liro_backup_commands import _find_extracted_tar_root
from tests.test_dfeout_dfetop_linked import put, word
from tools.research.decode_kernel_kallsyms import decode
from tools.research.wbi_logging_trace import PackageMemory


class FormatterWbiTimer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()
        root = _find_extracted_tar_root() / "0700_part_image/dev"
        if not (root / "nflasha5").is_file() or not (root / "nflasha3_unpacked/vmlinux.bin").is_file():
            raise unittest.SkipTest("The updater kernel and warm-boot image are required")
        image = (root / "nflasha5").read_bytes()
        cls.kernel = (root / "nflasha3_unpacked/vmlinux.bin").read_bytes()
        if hashlib.sha256(image).hexdigest() != "19a702b030306a32f4287131da314e5c89d66163997f0f9a23b0967981b0001b":
            raise ValueError("Unexpected warm-boot image identity")
        if hashlib.sha256(cls.kernel).hexdigest() != "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707":
            raise ValueError("Unexpected kernel identity")
        cls.memory = PackageMemory(image)
        cls.symbols = {s["name"]: s["address"] for s in decode(cls.kernel)["symbols"]}

    def replay(self, initial_count, ready_after, bind_tcb=True):
        machine = banks.DriverBanks()
        machine.setUp()
        vm = machine.vm
        reg = vm.reg_read
        kernel_offset = 0x60000000
        delta = 0x5F100000
        target = 0x1FF000
        status = 0xFC038000
        timer_base = 0xF2403500
        gic = 0xF8000100

        def saved_word(va):
            return int.from_bytes(self.memory.read(va - kernel_offset, 4), "little")

        # The updater's two-level page tables map the real ARM high-vector page.
        l1 = saved_word(0x60107FFC)
        l2 = self.memory.read((l1 & ~0x3FF) + 0xF0 * 4, 4)
        vector_pa = int.from_bytes(l2, "little") & ~0xFFF
        self.assertEqual((l1, vector_pa), (0x102C01, 0x103000))
        missing = []

        def page(va):
            base = va & ~0xFFF
            pa = vector_pa if base == 0xFFFF0000 else base - kernel_offset
            contents = self.memory.read(pa, 4096)
            vm.mem_map(base, 4096)
            vm.mem_write(base, contents)

        def fault(uc, _kind, address, _width, _value, _data):
            try:
                page(address)
            except ValueError:
                missing.append((reg(arm.UC_ARM_REG_PC), address))
                return False
            return True

        vm.hook_add(UC_HOOK_MEM_INVALID, fault)
        vm.mem_map(0x01008000, (len(self.kernel) + 4095) & ~4095, UC_PROT_EXEC | UC_PROT_READ)
        vm.mem_write(0x01008000, self.kernel)
        for name in ("asm_do_IRQ", "__switch_to", "hwtimer_resume", "hwtimer_intr",
                     "hwtimer_schedule_timeout", "hwtimer_process_timeout", "__schedule", "wake_up_process"):
            pc = self.symbols[name]
            offset = pc - 0x60108000
            self.assertEqual(self.memory.read(pc - kernel_offset, 32), self.kernel[offset:offset + 32], name)
        site = 0x1233E4
        self.assertEqual(word(vm, site), 0xEB0333B0)
        displacement = (self.symbols["hwtimer_schedule_timeout"] - delta - site - 8) // 4
        put(vm, site, 0xEB000000 | (displacement & 0xFFFFFF))
        vm.ctl_flush_tb()

        rq = 0x604B9D80 + saved_word(0x604C9548)
        task, idle = saved_word(rq + 0x5D4), saved_word(rq + 0x5D8)
        stack = saved_word(task + 8)
        self.assertEqual((rq, task, idle, stack), (0x60582D80, 0x68C16800, 0x604CCE20, 0x68614000))
        self.assertEqual((saved_word(stack + 12), saved_word(stack + 20)), (task, 0))
        self.assertEqual(self.memory.read(task - kernel_offset + 0x1E8, 7), b"im.elf\0")
        self.assertEqual(saved_word(0x604BE020), timer_base)
        self.assertEqual(saved_word(0x604C9328), gic)
        for va in (task, stack, rq):
            page(va)

        # The CPU0 banked IRQ stack follows cpu_init's original r4 + cpu*64.
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0xD2)
        vm.reg_write(arm.UC_ARM_REG_SP, 0x604ED980)
        vm.reg_write(arm.UC_ARM_REG_CPSR, 0x13)
        vm.reg_write(arm.UC_ARM_REG_SP, stack + 0x1F00)

        def call(entry, r0=0):
            vm.reg_write(arm.UC_ARM_REG_LR, target)
            vm.reg_write(arm.UC_ARM_REG_R0, r0)
            vm.reg_write(arm.UC_ARM_REG_R1, 0)
            vm.emu_start(entry, target, count=100_000)
            self.assertEqual(reg(arm.UC_ARM_REG_PC), target)
            self.assertEqual(reg(arm.UC_ARM_REG_R0), 0)

        machine.io.clear()
        call(self.symbols["hwtimer_resume"], saved_word(self.symbols["hwtimer_devs"]))
        self.assertEqual([e[2:] for e in machine.io], [(0xF8001110, 4, 1 << (158 % 32))])
        if bind_tcb:
            # os_set_thread_register binds the existing isolated uITRON TCB to
            # this Linux task. The scheduler later restores TLS from thread_info.
            vm.reg_write(arm.UC_ARM_REG_R0, 0x230000)
            vm.reg_write(arm.UC_ARM_REG_LR, target)
            vm.emu_start(0x120FE0, target, count=30)
            self.assertEqual(reg(arm.UC_ARM_REG_PC), target)
            self.assertEqual((word(vm, stack + 0x60), reg(arm.UC_ARM_REG_C13_C0_3)), (0x230000, 0x230000))

        now = 0
        lines = {}
        timer = CxdCxTimer(lambda irq, level: lines.update({irq: level}), lambda: now)
        timer.base_count[5] = initial_count
        put(vm, timer_base + 12, initial_count)
        timer.write(0x100, 0x1031)  # Channel 1 is the 2 MHz clocksource.

        def timer_write(uc, _kind, address, _width, value, _data):
            timer.write(address - timer.BASE, value)

        def eoi(uc, _kind, address, _width, value, _data):
            self.assertEqual(value, 158)
            put(uc, gic + 12, 1023)

        vm.hook_add(UC_HOOK_MEM_WRITE, timer_write, begin=timer_base, end=timer_base + 11)
        vm.hook_add(UC_HOOK_MEM_WRITE, eoi, begin=gic + 16, end=gic + 16)
        counts = Counter()
        switches = []
        for name in ("__switch_to", "hwtimer_intr", "hwtimer_process_timeout", "wake_up_process",
                     "hwtimer_del_timer", "asm_do_IRQ"):
            def visit(uc, _pc, _size, _data, name=name):
                counts[name] += 1
                if name == "__switch_to":
                    switches.append(reg(arm.UC_ARM_REG_R0))
                elif name in ("hwtimer_process_timeout", "wake_up_process"):
                    self.assertEqual((reg(arm.UC_ARM_REG_R0), word(uc, task)), (task, 2))

            for pc in (self.symbols[name], self.symbols[name] - delta):
                vm.hook_add(UC_HOOK_CODE, visit, begin=pc, end=pc)
        def returned_to_liro(uc, _pc, _width, _data):
            self.assertEqual((reg(arm.UC_ARM_REG_R0), word(uc, task), word(uc, rq + 0x5D4)), (0, 0, task))
            counts["liro_return"] += 1

        vm.hook_add(UC_HOOK_CODE, returned_to_liro, begin=site + 4, end=site + 4)
        awaiting_unmask = False

        def unmasked(uc, _pc, _width, _data):
            if awaiting_unmask:
                uc.emu_stop()

        vm.hook_add(UC_HOOK_CODE, unmasked, begin=0x6010EC2C, end=0x6010EC2C)
        vm.ctl_flush_tb()
        machine.io.clear()
        vm.reg_write(arm.UC_ARM_REG_LR, target | 1)
        vm.reg_write(arm.UC_ARM_REG_R0, 0)
        pc = 0x6378A3E1
        wakes = 0
        while True:
            try:
                vm.emu_start(pc, target, count=100_000)
            except UcError as error:
                if bind_tcb:
                    raise
                self.assertEqual(error.errno, UC_ERR_READ_UNMAPPED)
                self.assertEqual(missing, [(0x1233EC, 0x04099500)])
                self.assertEqual((wakes, switches, counts["liro_return"]), (1, [task, idle], 1))
                self.assertEqual(reg(arm.UC_ARM_REG_C13_C0_3), saved_word(stack + 0x60))
                self.assertEqual((machine.external, machine.service), ([], []))
                return
            pc = reg(arm.UC_ARM_REG_PC)
            if pc == target:
                break
            self.assertEqual(pc, 0x6011A33C)  # Unicorn yielded immediately after the idle task's WFI.
            self.assertEqual((word(vm, task), word(vm, rq + 0x5D4)), (2, idle))
            self.assertLess(wakes, 1000)
            self.assertEqual(timer.remaining_us(now), 1000)
            self.assertEqual(timer.cmp[5], (initial_count + (wakes + 1) * 1000) & 0xFFFFFFFF)
            self.assertFalse(lines[158])
            timer.complete_if_due(now + 999)
            self.assertFalse(lines[158])
            now += 1000
            timer.complete_if_due(now)
            self.assertTrue(lines[158])
            self.assertEqual(timer.read(0x50C), timer.cmp[5])
            put(vm, timer_base + 12, timer.read(0x50C))
            put(vm, 0xF240310C, timer.read(0x10C))
            wakes += 1
            if wakes == ready_after:
                put(vm, status, 1)

            # A pending IRQ releases WFI with CPSR.I set. Let original idle code
            # unmask interrupts before the architectural banked exception entry.
            self.assertTrue(reg(arm.UC_ARM_REG_CPSR) & 0x80)
            awaiting_unmask = True
            vm.emu_start(pc, target, count=100)
            awaiting_unmask = False
            resume = reg(arm.UC_ARM_REG_PC)
            cpsr = reg(arm.UC_ARM_REG_CPSR)
            self.assertEqual((resume, cpsr & 0xBF), (0x6010EC2C, 0x13))
            put(vm, gic + 12, 158)
            vm.reg_write(arm.UC_ARM_REG_CPSR, (cpsr & ~0x3F) | 0x192)
            vm.reg_write(arm.UC_ARM_REG_SPSR, cpsr)
            vm.reg_write(arm.UC_ARM_REG_LR, resume + 4)
            pc = 0xFFFF0018

        self.assertTrue(bind_tcb)
        self.assertEqual((machine.external, machine.service, missing), ([], [], []))
        self.assertEqual((reg(arm.UC_ARM_REG_SP), word(vm, task), word(vm, rq + 0x5D4)),
                         (stack + 0x1F00, 0, task))
        self.assertEqual(switches, [task, idle] * wakes)
        for name in ("asm_do_IRQ", "hwtimer_intr", "hwtimer_process_timeout", "wake_up_process",
                     "hwtimer_del_timer", "liro_return"):
            self.assertEqual(counts[name], wakes)
        for i in (4, 8):
            self.assertEqual(word(vm, 0x604BE020 + i), 0x604BE024)
        self.assertFalse(lines[158])
        samples = [e[4] for e in machine.io if e[2] == status and e[1] == UC_MEM_READ]
        if ready_after:
            self.assertEqual((wakes, samples, reg(arm.UC_ARM_REG_R0)), (ready_after, [0] * wakes + [1], 0))
        else:
            self.assertEqual((wakes, samples, reg(arm.UC_ARM_REG_R0)), (1000, [0] * 1000, 1))

    def test_completed_and_wrapping_deadlines(self):
        for counter, wake in ((0x1234, 1), (0xFFFFFFC0, 2)):
            with self.subTest(counter=counter, wake=wake):
                self.replay(counter, wake)

    def test_thousand_sleeps_with_busy_formatter(self):
        self.replay(0x1234, None)

    def test_unbound_liro_task_retains_original_linux_tls(self):
        self.replay(0x1234, 1, bind_tcb=False)
