"""E8126. Resource mask and stock source of the OutSgc slot-4 selector."""

import unittest

from unicorn import UC_HOOK_CODE
from unicorn import arm_const as arm

from tests import test_dfeout_output_units_linked as output
from tests.test_dfeout_o2e_resources_replay import BIT_REGISTRY, RESOURCE_INIT, RESOURCE_TABLE, RESOURCES


class SelectorDispatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        output.OutputUnits.setUpClass()

    def test_resource_masks_and_descriptor(self):
        f = output.OutputUnits()
        f.setUp()
        f.call(RESOURCE_INIT)
        masks = {}
        for i in range(26):
            resource = f.word(RESOURCE_TABLE + 4*i)
            mask = f.word(resource + 0x28)
            self.assertEqual(f.word(resource + 0x20), mask)
            masks[f.word(resource + 4)] = mask
        self.assertEqual(masks, {rid: pair[0] for rid, pair in RESOURCES.items()})
        self.assertTrue(all(mask & 0x1800 == 0 for mask in masks.values()))
        for i, obj in enumerate((0x641E3FF4, 0x641E4058)):
            entry = BIT_REGISTRY + 8*(22+i)
            self.assertEqual((f.word(entry), f.word(entry+4)), (0x800 << i, obj))
            child = (0x641E3FA4, 0x641E3CDC)[i]
            self.assertEqual((f.word(obj), f.word(obj + 12)), (0x644FB038, child))
            self.assertEqual((f.word(child), f.word(child + 4)), (0x644FAC90, 0xFC0A7C00 + 0x100*i))

        visits = []

        def observe(uc, _pc, _width, _data):
            visits.append((_pc, uc.reg_read(arm.UC_ARM_REG_R0), uc.reg_read(arm.UC_ARM_REG_R1)))

        for pc in (0x63CD9C82, 0x63CD79B6):
            f.vm.hook_add(UC_HOOK_CODE, observe, begin=pc, end=pc)
        f.vm.ctl_flush_tb()
        for mask, indexes in ((0, ()), (0x800, (0,)), (0x1000, (1,)), (0x1800, (0, 1))):
            f.put(f.obj, 1)
            f.put(f.obj + 0x28, mask)
            for value in (0, 1, 0x97):
                f.put(f.obj + 0x210, int(value == 1))
                f.call(0x6377D318, f.arg, f.obj + 0x200, f.obj + 0x400, value)
                self.assertEqual(f.vm.mem_read(f.arg + 8, 1)[0], value)
                visits.clear()
                self.assertEqual(f.call(0x6377EC4C, f.obj, 1, f.arg, 0), 0)
                expected = []
                for i in indexes:
                    wrapper, child = ((0x641E3FF4, 0x641E3FA4), (0x641E4058, 0x641E3CDC))[i]
                    expected.extend([(0x63CD9C82, wrapper, f.arg), (0x63CD79B6, child, f.arg)])
                    self.assertEqual(f.vm.mem_read(wrapper + 16, 1)[0], int(value == 1))
                self.assertEqual(visits, expected)
                f.check_io([(output.W, 0xFC0A7C1C + 0x100*i, value) for i in indexes])
