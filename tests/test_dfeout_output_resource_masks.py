"""E8146. OutSgc selector reachability during native DFE resource lifetimes."""

import csv
import hashlib
import io
import struct
import unittest

from elftools.elf.elffile import ELFFile
from unicorn import UC_ERR_READ_UNMAPPED, UC_HOOK_CODE, UC_HOOK_MEM_INVALID, UC_HOOK_MEM_WRITE, UcError
from unicorn import arm_const as arm

from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_dfetop_linked import link_allocation, put, word
from tests.test_dfeout_diagnostic_references import IMAGE_SHA256, _find_avcam_image
from tests.test_dfeout_o2e_resources_replay import RESOURCES, RESOURCE_TABLE
from tests.test_dfeout_preview_driver_sequence import GOLDEN
from tests.test_dfeout_wbi_string_addresses import physical_runs
from tools.research.decode_kernel_kallsyms import decode
from tools.research.wbi_memory import parse_sections


class OutputResourceMasks(unittest.TestCase):
    def test_population_acquire_parameters_and_dispose(self):
        banks.DriverBanks.setUpClass()
        with GOLDEN.open() as inp:
            modes = [int(row["public"], 0) for row in csv.DictReader(inp)
                     if int(row["resource"], 0) != 0x2F]
        self.assertEqual(len(set(modes)), 19)
        kernel = _find_avcam_image().with_name("vmlinux.bin").read_bytes()
        self.assertEqual([s["address"] for s in decode(kernel)["symbols"] if s["name"] == "memcpy"],
                         [0x60258B80])
        module = ELFFile(io.BytesIO(banks.linked.OriginalFirmwareS2bLiroLinkedTests.liro_raw))
        rel = module.get_section_by_name(".rel.text")
        symbols = module.get_section(rel["sh_link"])
        sites = {r["r_offset"]: symbols.get_symbol(r["r_info_sym"]).name for r in rel.iter_relocations()
                 if r["r_offset"] in (0x4748, 0x4758) and r["r_info_type"] == 28}
        self.assertEqual(sites, {0x4748: "memcpy", 0x4758: "memcpy"})
        complete = stopped = 0
        for index, (resource, (mask, _)) in enumerate(RESOURCES.items()):
            with self.subTest(resource=hex(resource)):
                machine = banks.DriverBanks()
                machine.setUp()
                vm = machine.vm
                vm.reg_write(arm.UC_ARM_REG_C1_C0_2, 0xF00000)
                vm.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
                link_allocation(machine)
                for offset in sites:
                    site = 0x00120000 + offset
                    old = word(vm, site)
                    self.assertEqual(site + 8 + ((old & 0xFFFFFF) << 2), 0x1F0058)
                    target = 0x01008000 + 0x60258B80 - 0x60108000
                    put(vm, site, (old & 0xFF000000) | (((target - site - 8) // 4) & 0xFFFFFF))
                obj = word(vm, RESOURCE_TABLE + 4 * index)
                self.assertEqual((word(vm, obj + 4), word(vm, obj + 32), word(vm, obj + 40)),
                                 (resource, mask, mask))
                mask_writes, selectors, slot_calls, faults = [], [], [], []
                vm.hook_add(UC_HOOK_MEM_WRITE, lambda uc, k, a, n, v, _:
                            mask_writes.append((uc.reg_read(arm.UC_ARM_REG_PC), n, v)),
                            begin=obj + 40, end=obj + 43)
                for address in (0xFC0A7C1C, 0xFC0A7D1C):
                    vm.hook_add(UC_HOOK_MEM_WRITE, lambda uc, k, a, n, v, _: selectors.append((a, v)),
                                begin=address, end=address + 3)
                vm.hook_add(UC_HOOK_CODE, lambda uc, pc, *_: slot_calls.append(pc),
                            begin=0x63CD79B6, end=0x63CD79B6)

                def note_fault(uc, _kind, address, width, *_):
                    faults.append((uc.reg_read(arm.UC_ARM_REG_PC), address, width))
                    return False

                vm.hook_add(UC_HOOK_MEM_INVALID, note_fault)
                vm.ctl_flush_tb()
                arg = machine.scratch + 0x1100
                self.assertEqual(machine.call(0x63CD64B6, resource, arg), 0)
                context = vm.context_save()
                pages = {}

                def snapshot(uc, _kind, address, width, *_):
                    for page in {address & ~4095, (address + width - 1) & ~4095}:
                        if page not in pages:
                            pages[page] = bytes(uc.mem_read(page, 4096))

                hook = vm.hook_add(UC_HOOK_MEM_WRITE, snapshot)
                for mode in modes:
                    put(vm, arg + 0x200, mode)
                    put(vm, arg + 0x204, 0x101)
                    args = word(vm, arg), arg + 0x500, arg + 0x200
                    if mask & 0x100000 and mode in (0x0A, 0x0F, 0x2F):
                        with self.assertRaises(UcError) as error:
                            machine.call(0x63D1FC34, *args)
                        self.assertEqual(error.exception.errno, UC_ERR_READ_UNMAPPED)
                        self.assertEqual(faults, [(0x63CD7C0E, 6, 2)])
                        self.assertEqual((machine.external, machine.service), ([], []))
                        stopped += 1
                    else:
                        self.assertEqual(machine.call(0x63D1FC34, *args), 0)
                        self.assertEqual(faults, [])
                        complete += 1
                    self.assertEqual(word(vm, obj + 40), mask)
                    for page, data in pages.items():
                        vm.mem_write(page, data)
                    pages.clear()
                    faults.clear()
                    vm.context_restore(context)
                vm.hook_del(hook)
                self.assertEqual(mask_writes, [])
                self.assertEqual(machine.call(0x6377F3D4, obj), 0)
                self.assertEqual(mask_writes, [(0x6377F530, 4, mask)])
                self.assertEqual((slot_calls, selectors), ([], []))
        self.assertEqual((complete, stopped), (452, 42))

    def test_saved_image_outsgc_state(self):
        image = _find_avcam_image()
        if image is None:
            self.skipTest("local ILCE-6400 v2.00 updater required")
        firmware = image.read_bytes()
        self.assertEqual(hashlib.sha256(firmware).hexdigest(), IMAGE_SHA256)
        wbi = image.parents[1] / "nflasha5"
        if not wbi.is_file():
            self.skipTest("local ILCE-6400 v2.00 warm-boot image required")
        raw = wbi.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "19a702b030306a32f4287131da314e5c89d66163997f0f9a23b0967981b0001b")
        header, sections = parse_sections(raw)
        self.assertEqual((len(sections), header["expanded_size"]), (644, 145162240))
        expected = {
            0x641E3FF4: {0x01B3F25F: 0x645A522C, 0x01B9FD9B: 0x6452C1E8, 0x08DC621B: 0x6452C1E8},
            0x641E4058: {0x01B3C57B: 0x645A2548, 0x01B9FDA3: 0x6452C1F0, 0x08DC6223: 0x6452C1F0},
            0x641E3FA4: {0x01B46B2B: 0x645ACAF8}, 0x641E3CDC: {0x01B3D13B: 0x645A3108},
            RESOURCE_TABLE: {0x01B405B3: 0x645A6580},
            0xFC0A7C00: {0x00FB440F: None},
            0xFC0A7D00: {}, 0xFC0A7C1C: {}, 0xFC0A7D1C: {}, 0x644FAC90: {}, 0x644FAFA0: {}, 0x644FB038: {},
        }
        hits = {target: set() for target in expected}
        total = regions = 0
        for start, data in physical_runs(raw, sections):
            regions += 1
            total += len(data)
            for runtime_pa in (0x041E3FF4, 0x041E4058, 0x041E3FA4, 0x041E3CDC, 0x0452C244):
                self.assertFalse(start <= runtime_pa < start + len(data))
            for target, sources in expected.items():
                packed = struct.pack("<I", target)
                at = data.find(packed)
                while at >= 0:
                    pa = start + at
                    hits[target].add(pa)
                    if pa in sources:
                        va = sources[pa]
                        if va is None:
                            self.assertEqual(struct.unpack_from("<2I", data, at - 3), (0xFB, 0x60FC0A7C))
                        else:
                            original = va - 0x635C6000
                            self.assertEqual(data[at-16:at+20], firmware[original-16:original+20])
                    at = data.find(packed, at + 1)
        self.assertEqual((regions, total), (535, header["expanded_size"]))
        self.assertEqual(hits, {target: set(sources) for target, sources in expected.items()})
