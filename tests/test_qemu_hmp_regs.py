import unittest

from tools.research.qemu_hmp_regs import (
    Symbolizer,
    group_by_symbol,
    load_kallsyms,
    parse_info_registers,
    parse_x_output,
    walk_frame_chain,
)

REGS = """\
i[Kinfo registers -a
CPU#0
 PC=ffffff80082c5c90 X00=ffffff8009001040 X01=0000000000000004
X02=ffffff8008683e10 X03=0000000000000001 X04=0000000000000080
X29=ffffff8008683d40 X30=ffffff80082c5db8  SP=ffffff8008683d00
PSTATE=600001c5 -ZC- NS EL1h     FPCR=00000000 FPSR=00000000
CPU#1
 PC=ffffff80084a6174 X00=0000000000000000 X30=0000000000000000  SP=0000000000000000
"""

KALLSYMS = """\
ffffff8008080000 T _text
ffffff80082c5c40 t dw_pcie_read.part.0
ffffff80082c5dc8 T dw_pcie_write
ffffff80082c5f20 T __dw_pcie_write_dbi
ffffff8008090000 D some_data
"""


class RegisterParserTest(unittest.TestCase):
    def test_parses_pc_sp_and_x_registers_per_cpu(self):
        regs = parse_info_registers(REGS)
        self.assertEqual(sorted(regs), [0, 1])
        cpu0 = regs[0]
        self.assertEqual(cpu0["PC"], 0xFFFFFF80082C5C90)
        self.assertEqual(cpu0["X00"], 0xFFFFFF8009001040)
        self.assertEqual(cpu0["X01"], 4)
        self.assertEqual(cpu0["X30"], 0xFFFFFF80082C5DB8)
        self.assertEqual(cpu0["X29"], 0xFFFFFF8008683D40)
        self.assertEqual(cpu0["SP"], 0xFFFFFF8008683D00)
        self.assertNotIn("PSTATE", cpu0)

    def test_cpu_without_pc_is_omitted(self):
        text = "CPU#2\n X00=0000000000000001\n"
        self.assertEqual(parse_info_registers(text), {})

    def test_escape_codes_do_not_hide_cpu_header(self):
        text = "\x1b[K\x1b[DCPU#3\n PC=0000000000000010 X00=0000000000000002\n"
        regs = parse_info_registers(text)
        self.assertEqual(regs[3]["PC"], 0x10)
        self.assertEqual(regs[3]["X00"], 2)


class XOutputTest(unittest.TestCase):
    def test_values_in_order_without_address(self):
        text = (
            "ffffff8008683d40: 0xffffff8008683e20 0xffffff80082c5db8\n"
            "(qemu) \n"
            "ffffff8008683d50: 0x0000000000000001\n"
            "error: Cannot access memory\n"
        )
        self.assertEqual(
            parse_x_output(text),
            [0xFFFFFF8008683E20, 0xFFFFFF80082C5DB8, 1],
        )

    def test_empty_when_no_dump_line(self):
        self.assertEqual(parse_x_output("(qemu) "), [])


class SymbolizerTest(unittest.TestCase):
    def setUp(self):
        self.sym = Symbolizer(load_kallsyms(KALLSYMS))

    def test_load_keeps_text_symbols_only(self):
        names = [n for _, n in load_kallsyms(KALLSYMS)]
        self.assertNotIn("some_data", names)
        self.assertIn("dw_pcie_read.part.0", names)

    def test_offset_and_exact_match(self):
        self.assertEqual(self.sym.name(0xFFFFFF80082C5DB8), "dw_pcie_read.part.0+0x178")
        self.assertEqual(self.sym.name(0xFFFFFF80082C5DC8), "dw_pcie_write")

    def test_group_by_symbol_sums_offsets_together(self):
        counts = [(0xFFFFFF80082C5C90, 5), (0xFFFFFF80082C5C9C, 3), (0xFFFFFF80082C5E1C, 2)]
        grouped = group_by_symbol(counts, self.sym)
        self.assertEqual(grouped, {"dw_pcie_read.part.0": 8, "dw_pcie_write": 2})


class FrameWalkTest(unittest.TestCase):
    def test_walk_returns_lr_then_saved_return_addresses(self):
        # fp chain: 0x1000 -> 0x1100 -> 0x1200 -> (unreadable)
        mem = {
            0x1000: (0x1100, 0xAAA1),
            0x1100: (0x1200, 0xAAA2),
            0x1200: (0x1200, 0xAAA3),  # does not move up: stop
        }
        chain = walk_frame_chain(lambda a: mem.get(a), 0x1000, lr=0xBEEF, max_frames=12)
        self.assertEqual(chain, [0xBEEF, 0xAAA1, 0xAAA2, 0xAAA3])

    def test_unreadable_frame_stops_walk(self):
        chain = walk_frame_chain(lambda a: None, 0x2000, lr=None)
        self.assertEqual(chain, [])

    def test_span_limit_stops_walk(self):
        mem = {0x1000: (0x90000, 0x1)}
        chain = walk_frame_chain(lambda a: mem.get(a), 0x1000, max_span=0x1000)
        self.assertEqual(chain, [0x1])


if __name__ == "__main__":
    unittest.main()
