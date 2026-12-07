"""E8148. Actual P2S transfer phases and SLVS programming on the a6400 emulator."""

import hashlib
import re
import struct
import unittest

from unicorn import UC_HOOK_CODE, UC_MEM_WRITE
from unicorn import arm_const as arm

from project_paths import PROJECT_ROOT
from src.a6400.sensor.imx284_p2s import decode_p2s_frame
from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_dfetop_linked import put
from tests.test_dfeout_full_system_routing import capture_digest


CAPTURE = PROJECT_ROOT / "artifacts/analysis/dfeout-qemu-8143/runrx"
BASE = 0x635C6000
SENSOR = 0x641E42A4
PHASES = (
    ("still-preview.bin", "ab06bb3f4d35491bb068b0b5a425244b0bb53b88efd13a45dd71cdf870bb23ee", 9, 22,
     "3e7364f90cdf205622e7cbd038f3a8e1b7e2855c16392cd7cb5b63f34fcdaa0a",
     "1f5b5a17a2d3c246a0d6b70e059dd6dd5cac7a868b653e8467e4332c362f160b"),
    ("movie-rec.bin", "3767c7fffe1b42e8a45ca62d18c1f50af9227b1ff9be23bb3215f119f9fb19e4", 11, 203,
     "7597caf8a851eeda5b43b22b8cdb33b97dcb64be3ccf525c0362ef0d559d8e1e",
     "042232b36fec480041089e80e96eace2a59ec72d2a91622de7a4bc2acea204c8"),
)
COLD = "61f0c75c168704432840ae495574fc66fbfa1773be7ebf2dd49affcd4bf6b907"
WARM = "9188efee674a981b7740aaba6926b403106e293b4c40db3746462e9a6610e4a2"


def decoded_rows(packet):
    return [(part.reg_addr + i, value) for part in decode_p2s_frame(packet)
            for i, value in enumerate(part.data)]


def capture_state(lines):
    """Split bursts on native writes to slot zero and finish receiver sequences on gate 1."""
    store = re.compile(r"t=([.\d]+) cpu=\d+ STORE pc=([a-f0-9]+) addr=([a-f0-9]+) val=([a-f0-9]+)")
    row = re.compile(r" rx_row +n=\d+ r0=641e4330 r1=([a-f0-9]+) r2=([a-f0-9]+)")
    payloads, configured = [], []
    registers, receiver = {}, None
    last_start = None
    for line in lines:
        selected = row.search(line)
        if selected:
            receiver = (int(selected[1], 16), int(selected[2], 16), dict(registers), [])
        hit = store.search(line)
        if not hit:
            continue
        time = float(hit[1])
        pc, address, value = (int(v, 16) for v in hit.groups()[1:])
        if address == 0xFC0AD610 and value == 1:
            last_start = time
        if pc == 0x6378B562:
            if address == 0xFC088340:
                payloads.append((time, last_start, bytearray(), []))
            data = payloads[-1][2]
            if address != 0xFC088340 + len(data) * 4:
                raise ValueError(f"Unordered P2S data at {address:#x}")
            data.append(value)
        elif payloads and pc in (0x6378B586, 0x6378B58E, 0x6378B590, 0x6378B592, 0x6378B5F6):
            payloads[-1][3].append((address, value))
        if 0xFC0F0000 <= address < 0xFC0F0200:
            registers[address] = value
            if receiver is not None:
                receiver[3].append((pc, address, value))
                if (address, value) == (0xFC0F0150, 1):
                    configured.append(receiver)
                    receiver = None
    return payloads, configured


class FullSystemSensor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        trace = CAPTURE / "trace.txt"
        if not trace.exists() or any(not (CAPTURE / name).is_file() for name, *_ in PHASES):
            raise unittest.SkipTest("local E8148 receiver/P2S captures required")
        data = trace.read_bytes()
        if hashlib.sha256(data).hexdigest() != "1a9cb05fc23eb2299b1e9063cbe1bcf38b3e2a2438e63ec94aad1743e4d25bab":
            raise ValueError("Unexpected E8148 trace identity")
        cls.payloads, cls.configured = capture_state(data.decode().splitlines())
        banks.DriverBanks.setUpClass()

    def test_native_sensor_lists_and_matching_stock_transmits(self):
        for name, snapshot_hash, mode, count, first_hash, third_hash in PHASES:
            data = (CAPTURE / name).read_bytes()
            self.assertEqual((len(data), hashlib.sha256(data).hexdigest()), (0x1800000, snapshot_hash))
            self.assertEqual(data[SENSOR + 0x128 - BASE], mode)
            output = []
            for slot, table, length, kind in ((0x645A4234, 0x6452DE74, 124, 2), (0x645A308C, 0x6452DDA8, 48, 0)):
                self.assertEqual(struct.unpack_from("<I", data, slot - BASE)[0], table)
                pointers = struct.unpack_from(f"<{length+1}I", data, table - BASE)
                self.assertEqual(pointers[-1], 0)
                guest = banks.DriverBanks()
                guest.setUp()
                rows = []
                for address in pointers[:-1]:
                    original = data[address - BASE:address - BASE + 3]
                    guest.vm.mem_write(address, original)
                    rows.append(struct.unpack("<HB", original))
                guest.vm.hook_add(UC_HOOK_CODE, lambda uc, *_: uc.emu_stop(), begin=0x00123BF4, end=0x00123BF4)
                guest.vm.ctl_flush_tb()
                guest.harness._call_raw(guest.vm, 0x63CDEA1B, SENSOR, kind, table)
                self.assertEqual(guest.vm.reg_read(arm.UC_ARM_REG_PC), 0x00123BF4 if kind == 2 else 0x001FF000)
                self.assertEqual((guest.external, guest.service), ([], []))
                wire = bytes(v for pc, op, _, width, v in guest.io
                             if pc == 0x6378B562 and op == UC_MEM_WRITE and width == 4)
                pieces = (wire[:251], wire[251:]) if kind == 2 else (wire,)
                self.assertEqual([len(x) for x in pieces], [251, 45] if kind == 2 else [124])
                self.assertEqual([r for packet in pieces for r in decoded_rows(packet)], rows)
                self.assertEqual(hashlib.sha256(wire).hexdigest(), first_hash if kind == 2 else third_hash)
                output.extend(pieces)
            matches = []
            for i in range(len(self.payloads) - 2):
                cycle = self.payloads[i:i+3]
                if [event[2] for event in cycle] == output:
                    matches.append(cycle)
            self.assertEqual(len(matches), count)
            first, second, third = matches[0]
            trigger = [(0xFC088E00, 2), (0xFC088E08, 1), (0xFC088E08, 0), (0xFC088E08, 1)]
            ack = [(0xFC088F04, 1)]
            self.assertEqual(first[3], trigger)
            self.assertEqual(second[3], ack + trigger + ack)
            self.assertEqual(third[3], [(0xFC088E00, 0)])
            self.assertLess(first[1], first[0])
            self.assertLess(first[0] - first[1], 0.001)

    def test_receiver_programming_from_stock_rows(self):
        self.assertEqual([row for row, *_ in self.configured], [4, 4, 9, 9, 11])
        for (row, flags, prior, measured), digest in zip(self.configured, (COLD, WARM, WARM, COLD, WARM)):
            guest = banks.DriverBanks()
            guest.setUp()
            for address, value in prior.items():
                put(guest.vm, address, value)
            for offset, value in zip((0x7A, 0x7B, 0x7E, 0x7F), (3, 2, 15, 15)):
                guest.vm.mem_write(0x64040460 + offset, bytes([value]))
            self.assertEqual(guest.call(0x637913B4, SENSOR + 0x8C, row, flags), 1)
            replay = [(pc, address, value) for pc, op, address, width, value in guest.io
                      if op == UC_MEM_WRITE and width == 4 and 0xFC0F0000 <= address < 0xFC0F0200]
            self.assertEqual(replay, measured)
            self.assertEqual(capture_digest(measured), (33, digest))
