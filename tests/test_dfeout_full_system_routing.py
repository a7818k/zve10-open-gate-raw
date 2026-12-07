"""E8146. Stock preview and recording resource selection on the a6400 emulator."""

import hashlib
import io
from collections import Counter
import re
import struct
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_MEM_WRITE

from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_diagnostic_references import _find_avcam_image
from tests.test_dfeout_dfetop_linked import link_allocation, put, word
from tests.test_dfeout_header_lookup_replay import HEADERS
from tests.test_dfeout_o2e_resources_replay import RESOURCES, RESOURCE_TABLE


CAPTURE = Path(__file__).resolve().parents[1] / "artifacts/analysis/dfeout-qemu-8143/run60"
PREVIEW = (35, "532bd0b03628b5f1e77c80a1e09a76013cd1ab52e50d5c45fda7e2e39a3e247a")
RECORD = (46, "e932ddc027f22fc364e0d272846e08e66beca5f5a17ca4a24ddda0b01d80eb29")
STAGES = {0x37: PREVIEW, 0x39: RECORD}
SNAPSHOTS = {
    # SHA-256, sole active resource ID, acquired channel handle, drive ID
    "preview60.bin": ("5b3c6a95a666b90777d38906b4fc075f76c168cc2be6ace9bf13474cfc948ae6", 0x37, 2, 0x1E),
    "rec60a.bin": ("98bf264b6a48e8031f6b972f5128dfe5c0592ab75acec42a149d664beeb4aad1", 0x39, 3, 0x17),
    "rec60b.bin": ("ce177351b45b61325c622578900af45454139788ffa0aba36d85fb84cf079c3d", 0x39, 3, 0x17),
}


def capture_digest(events):
    stream = b"".join(struct.pack("<III", *event) for event in events)
    return len(events), hashlib.sha256(stream).hexdigest()


class FullSystemRouting(unittest.TestCase):
    def test_native_iif_interrupt_and_bank_update(self):
        from tests.test_dfeout_mode_timing_callers import initialized_guest, writes

        ram = CAPTURE.parent / "full-idle/actual60.bin"
        if not ram.is_file():
            self.skipTest("local stock E8143 recording RAM required")
        data = ram.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "9c7ca8f75c9bec484e5b7e367b1cef0fd10b1c9d0f7d4be3756ac735acd8f26b")
        banks.DriverBanks.setUpClass()
        for status_48, status_4c in ((0, 0), (0, 1), (1, 0), (1, 1)):
            with self.subTest(status_48=status_48, status_4c=status_4c):
                guest, _ = initialized_guest()
                for start, end, _ in guest.vm.mem_regions():
                    low, high = max(start, 0x64000000), min(end + 1, 0x645C6000)
                    if low < high:
                        guest.vm.mem_write(low, data[low - 0x635C6000:high - 0x635C6000])
                put(guest.vm, 0xF3120048, status_48)
                put(guest.vm, 0xF312004C, status_4c)
                self.assertEqual(guest.call(0x6375B08C, 35, 0x6375B08D), status_48)
                expected = []
                if status_4c:
                    expected.append((0x6375A9DE, 0xF312004C, 1))
                if status_48:
                    expected.extend([
                        (0x6375A9D2, 0xF3120048, 1),
                        (0x6375BA32, 0xF3120038, 0x101),
                        (0x63CC3B76, 0xF3000038, 1),
                        (0x63CC3B76, 0xF3100038, 0),
                    ])
                self.assertEqual(writes(guest), expected)

    def test_full_system_interrupt_caller(self):
        image = _find_avcam_image()
        ram = CAPTURE.parent / "full-idle/actual60.bin"
        trace = CAPTURE.parent.parent / "dfeout-preview-census/stock-families/movie60/trace.txt"
        if image is None or not ram.is_file() or not trace.is_file():
            self.skipTest("local E8143 packaged inputs, firmware RAM and interrupt trace required")
        module = (image.parents[1] / "nflasha15_unpacked/kmod/liro.ko").read_bytes()
        self.assertEqual(hashlib.sha256(module).hexdigest(),
                         "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7")
        memory = ram.read_bytes()
        self.assertEqual(hashlib.sha256(memory).hexdigest(),
                         "9c7ca8f75c9bec484e5b7e367b1cef0fd10b1c9d0f7d4be3756ac735acd8f26b")
        elf = ELFFile(io.BytesIO(module))
        text_index = elf.get_section_index(".text")
        symbols = elf.get_section_by_name(".symtab")
        initial = elf.get_section_by_name(".init.data").data()
        bases = Counter()
        for reloc in elf.get_section_by_name(".rel.init.data").iter_relocations():
            symbol = symbols.get_symbol(reloc["r_info_sym"])
            if symbol["st_shndx"] == text_index:
                offset = reloc["r_offset"]
                addend, = struct.unpack_from("<I", initial, offset)
                resolved, = struct.unpack_from("<I", memory, 0xD8 + offset)
                bases[resolved - addend - symbol["st_value"]] += 1
        self.assertEqual(bases, {0x5F4E2000: 109})
        wrapper, = symbols.get_symbol_by_name("isr_wrapper")
        self.assertEqual((wrapper["st_value"], wrapper["st_size"]), (0x12E0, 100))
        # Original A32 mov r0,r4 and blx r5. LR points just after this pair.
        self.assertEqual(struct.unpack_from("<II", elf.get_section(text_index).data(), 0x1318),
                         (0xE1A00004, 0xE12FFF35))
        log = trace.read_bytes()
        self.assertEqual(hashlib.sha256(log).hexdigest(),
                         "7d200a50b343ab6aa5a265ef462a83a81585119aee27ae5087a4b64ea4adac96")
        entries = re.findall(rb"\bt=[0-9.]+ cpu=\d+ o1c_6377dc08 +n=\d+ r0=(\w+)"
                             rb".*? r5=(\w+).*? lr=(\w+)", log)
        self.assertEqual(Counter(entries), {(b"00000088", b"6377dc09", b"5f4e3320"): 220})

    def test_native_routing_replay(self):
        banks.DriverBanks.setUpClass()
        for resource, expected in STAGES.items():
            guest = banks.DriverBanks()
            guest.setUp()
            link_allocation(guest)
            self.assertEqual(guest.call(0x63CD64B6, resource, guest.scratch + 0x1100), 0)
            writes = [(pc, address, value) for pc, op, address, width, value in guest.io
                      if op == UC_MEM_WRITE and 0xFC098000 <= address < 0xFC0E2000]
            self.assertEqual(capture_digest(writes), expected)
            self.assertEqual(writes[:2], [(0x637819B4, 0xFC0A3008, 0), (0x637819BE, 0xFC0A301C, 1)])
            self.assertEqual([address for _, address, _ in writes[2:17]],
                             [a for a in range(0xFC0A0150, 0xFC0A0190, 4) if a != 0xFC0A016C])
            self.assertEqual(writes[-5:], [
                (0x63CD9A5A, 0xFC0A0200, 1), (0x63CD9B20, 0xFC0AD600, 1),
                (0x6378622E, 0xFC0AD64C, 0), (0x63CD99D2, 0xFC0A0200, 0x10),
                (0x63CD9940, 0xFC0A7000, 1),
            ])

    def test_full_system_capture(self):
        if not (CAPTURE / "trace.txt").is_file() or any(not (CAPTURE / f).is_file() for f in SNAPSHOTS):
            self.skipTest("local E8146 stock preview and 60p REC captures required")
        records = []
        writes = None
        store = re.compile(r"STORE pc=([0-9a-f]+) addr=([0-9a-f]+) val=([0-9a-f]+)")
        with (CAPTURE / "trace.txt").open() as stream:
            for line in stream:
                if " cpu=" not in line:
                    continue
                if " acquire_resource " in line:
                    self.assertIsNone(writes)
                    resource = int(re.search(r"r0=([0-9a-f]+)", line)[1], 16)
                    writes = []
                if " acquired_channel " in line:
                    self.assertIsNotNone(writes)
                    handle = int(re.search(r"m\[[0-9a-f]+\]=([0-9a-f]+)", line)[1], 16)
                    records.append((resource, handle, capture_digest(writes)))
                    writes = None
                    if len(records) == 3:
                        break
                match = store.search(line)
                if writes is not None and match:
                    writes.append(tuple(int(field, 16) for field in match.groups()))
        self.assertEqual(records, [(0x37, 1, PREVIEW), (0x37, 2, PREVIEW), (0x39, 3, RECORD)])
        for name, (digest, expected_resource, handle, drive) in SNAPSHOTS.items():
            data = (CAPTURE / name).read_bytes()
            self.assertEqual((len(data), hashlib.sha256(data).hexdigest()), (0x1800000, digest))

            def word(va):
                return struct.unpack_from("<I", data, va - 0x635C6000)[0]

            active = []
            for index in range(len(RESOURCES)):
                address = word(RESOURCE_TABLE + 4 * index)
                resource = word(address + 4)
                self.assertEqual((word(address + 0x20), word(address + 0x28)), (RESOURCES[resource][0],) * 2)
                if word(address) != 0xFFFFFF:
                    active.append((resource, word(address), word(address + 8)))
            self.assertEqual(active, [(expected_resource, handle, drive)])
            for wrapper, child, base in ((0x641E3FF4, 0x641E3FA4, 0xFC0A7C00),
                                         (0x641E4058, 0x641E3CDC, 0xFC0A7D00)):
                self.assertEqual((word(wrapper), word(wrapper + 12), word(child), word(child + 4)),
                                 (0x644FB038, child, 0x644FAC90, base))

    def test_unused_formatter_banks_and_standalone_page(self):
        cases = (
            ("fullmodes", "3c927062cc01df15b32aaba6fef5969c5eb42d42a9cd7f8b00d750ce9f98107d",
             69203, 514, 7, 8, 0x6452D0D0),
            ("full-idle", "f20457134501ba28b86e590d832cc421cf37ad2197fc45de194c819ff63d06f4",
             743852, 2440, 5, 4, 0x6452CB58),
            ("runHFR/idle", "74dce69ee594b18dbe13123df2c290f86e16e98edcfcb251d5d114bd147194a0",
             93582, 2045, 8, 8, 0x6452C914),
        )
        banks.DriverBanks.setUpClass()
        run = banks.DriverBanks()
        run.setUp()
        vm = run.vm
        arg = run.scratch + 0x200
        ram_header = run.scratch + 0xC00
        before = bytes((0xA7 + 31*i) & 255 for i in range(4096))
        vm.mem_write(0xFC0AF000, before)
        for header in HEADERS:
            put(vm, arg + 4, header)
            self.assertEqual(word(vm, header + 0x2C), 0)
            self.assertEqual(run.call(0x63CD9AE2, 0x641E3CE8, arg), 0)
            self.assertEqual(run.io, [])
            self.assertEqual(bytes(vm.mem_read(0xFC0AF000, 4096)), before)
        for name, digest, total, bank0, mwrap, aif4, header in cases:
            with self.subTest(session=name):
                path = CAPTURE.parent / name / "trace.txt"
                if not path.is_file():
                    self.skipTest("local E8146 still, 60p and 120p QEMU traces required")
                raw = path.read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                pattern = rb"STORE pc=([a-f0-9]+) addr=([a-f0-9]+) val=([a-f0-9]+)"
                events = [tuple(int(x, 16) for x in m.groups()) for m in re.finditer(pattern, raw)]
                self.assertEqual(len(events), total)
                addrs = [address for _, address, _ in events]
                self.assertEqual(sum(0xFC0AD000 <= a < 0xFC0AE000 for a in addrs), bank0)
                self.assertEqual((addrs.count(0xFC0A7000), addrs.count(0xFC0AC000)), (mwrap, aif4))
                self.assertFalse(any(0xFC0AE000 <= a < 0xFC0B0000 or 0xFC0E1000 <= a < 0xFC0E2000
                                     or 0xFC0A7C00 <= a < 0xFC0A7E00 for a in addrs))
                put(vm, arg + 4, header)
                run.call(0x63CD9AE2, 0x641E3CA0, arg)
                script = [(pc, a, v) for pc, op, a, width, v in run.io if op == UC_MEM_WRITE and width == 4]
                self.assertEqual(len(script), 19)
                walker = [event for event in events if event[0] == 0x6378974E and 0xFC0AD000 <= event[1] < 0xFC0AE000]
                self.assertEqual(sum(walker[i:i+19] == script for i in range(len(walker)-18)), 1)
                # Select the genuine bank-zero absolute script through bank two.
                vm.mem_write(ram_header, bytes(vm.mem_read(header, 0x80)))
                put(vm, ram_header + 0x2C, word(vm, header + 0x24))
                put(vm, arg + 4, ram_header)
                run.call(0x63CD9AE2, 0x641E3CE8, arg)
                self.assertEqual([(pc, a, v) for pc, op, a, width, v in run.io], script)
                self.assertEqual(bytes(vm.mem_read(0xFC0AF000, 4096)), before)
