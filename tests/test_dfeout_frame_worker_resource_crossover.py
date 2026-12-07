"""E8155. Original ILCE-6400 frame workers across the preview/record slot exchange."""

import hashlib
import struct
import unittest

from unicorn import UC_HOOK_CODE
from unicorn import arm_const as arm

from tests import test_dfeout_driver_banks as banks
from tests.test_dfeout_dfetop_linked import put, word
from tests.test_dfeout_diagnostic_references import BASE
from tests.test_dfeout_full_system_routing import CAPTURE
from tests.test_dfeout_mode_timing_callers import initialized_guest, writes

SNAPSHOTS = {
    "preview": ("before60.bin", "c12b5260d37e2872feb8eff1a38e0047a55364dc6c6bdefb314820f0c59dca81"),
    "record": ("actual60.bin", "9c7ca8f75c9bec484e5b7e367b1cef0fd10b1c9d0f7d4be3756ac735acd8f26b"),
}
RESOURCE_GROUP = 0x6433D980
CALLBACK = 0x64341090
EMPTY = (0, hashlib.sha256(b"").hexdigest())
GEOMETRY = (12, "13c56dad0b9e55783f7e4305dea995cd8a7e0f69ca7b2b1a5f6d6a154809d068")

# SHA-256 of all ordered (original PC, DFE address) pairs in the watched window.
# Each profile retains its own frame data, descriptor and calibration.
WORKERS = (
    # SetIDTWak/VD_Post, SetDevPrm/VD_Drive, then the two setHeadParam passes.
    (0x63D3DCF8, (CALLBACK,), EMPTY,
     (20, "7d1f999352867e20760baed3cb44c381b64d791d2ad94ba955ed31df7396b2d9")),
    (0x63D3DC0A, (CALLBACK, 0x64351F40), EMPTY,
     (211, "ea7fefc6b9fe9bdb2a6243de11b52b7c6065c2416f86753215b305b90d3176c9")),
    (0x63D3DBDC, (CALLBACK, 0x64353160),
     (42, "ffeb2fae94261b1ac22bf25d615b98b1272eca17c49ac9aaad18f1fcd25c51bc"),
     (49, "219a15411f404bf52d61b05c80d77fe69e3212c0157586f4ce76c42a6e9d32ac")),
    (0x639A2478, (0x6434CA54,), GEOMETRY, GEOMETRY),
)

# The complete SetDevPrm also reads other mode-dependent data beyond those slots.
FULL_CALLBACK = {
    ("preview", "preview"): (81, "56200568688b2160a5527f2cb06a1e23410086c3bb681a8c62b65d33c0e9d3ab"),
    ("preview", "record"): (292, "dfc34caaf86179893c6dc478b124c4825939b57019d74b284aa3f3d0e7555442"),
    ("record", "preview"): (199, "5ef377ca2ad6fb33416e5c8bbbcf0596526df731a39470ee11eaf536d60ce696"),
    ("record", "record"): (410, "95387b770b6b3561ab2b634a228b3ea23b64554de2451a18373c0650ab81a750"),
}


# Per phase: ring index, sampled hardware tick, old row flags, written row flags.
# E8155 traces the kernel record at the same SetDevPrm call before and after REC.
MONITOR_RECORDS = {
    "preview": (0x39D, 0x030D2032, 0x32, 0x31),
    "record": (0x219, 0x032E6C22, 0x90, 0x91),
}


def dfe_writes(guest):
    pairs = [(pc, addr) for pc, addr, _value in writes(guest) if 0xFC0A3000 <= addr < 0xFC0A6000]
    packed = b"".join(struct.pack("<II", *pair) for pair in pairs)
    return len(pairs), hashlib.sha256(packed).hexdigest()


class FrameWorkerResourceCrossover(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        records = CAPTURE.parent / "full-idle"
        cls.ram = {}
        for profile, (name, digest) in SNAPSHOTS.items():
            path = records / name
            if not path.is_file():
                raise unittest.SkipTest(f"local E8143 full-system RAM capture required: {name}")
            data = path.read_bytes()
            if len(data) != 0x01800000 or hashlib.sha256(data).hexdigest() != digest:
                raise AssertionError(f"unexpected E8143 full-system RAM capture: {name}")
            cls.ram[profile] = data
        banks.DriverBanks.setUpClass()

    def frame_guest(self, profile, slots):
        guest, _ = initialized_guest()
        lo, hi = 0x64000000, 0x645C6000
        ram = self.ram[profile]
        guest.vm.mem_write(lo, ram[lo - BASE:hi - BASE])
        # Each 12-byte resource record holds a hardware base at +4.
        for offset in range(0x18, 0x178, 12):
            address = RESOURCE_GROUP + offset + 4
            index = address - BASE
            guest.vm.mem_write(address, self.ram[slots][index:index + 4])
        return guest

    def test_paired_frame_workers(self):
        changed = {}
        for offset in range(0x18, 0x178, 12):
            index = RESOURCE_GROUP + offset + 4 - BASE
            values = tuple(struct.unpack_from("<I", self.ram[p], index)[0] for p in ("preview", "record"))
            if values[0] != values[1]:
                changed[offset] = values
        self.assertEqual(changed, dict.fromkeys((0x9C, 0xCC, 0xF0, 0x108, 0x120, 0x138, 0x150),
                                               (0, 0xFC000000)))
        for profile, slots in FULL_CALLBACK:
            for pc, args, preview, recording in WORKERS:
                with self.subTest(profile=profile, slots=slots, pc=hex(pc)):
                    guest = self.frame_guest(profile, slots)
                    guest.call(pc, *args)
                    self.assertEqual(dfe_writes(guest), recording if slots == "record" else preview)

    def test_complete_setdevprm_with_original_kernel_monitor(self):
        for (profile, slots), expected in FULL_CALLBACK.items():
            with self.subTest(profile=profile, slots=slots):
                guest = self.frame_guest(profile, slots)
                vm = guest.vm
                # Retain this actual slot from the full-system image. initialized_guest
                # already mapped the exact hash-checked kernel at its original base.
                slot = 0x635C60D8 + 0x2C4
                target, = struct.unpack_from("<I", self.ram[profile], slot - BASE)
                self.assertEqual(target, 0x60123644)
                put(vm, slot, target)
                # The WBI restores the active kernel ring after early boot.
                monitor, ring = 0x604F8D8C, 0x60F00000
                index, tick, old_flags, written_flags = MONITOR_RECORDS[profile]
                row = ring + 32 * index
                # The harness uses a relocated kernel stack. Restore the three
                # thread_info fields read by the stock lock and trace routines.
                thread = 0x00200000
                put(vm, thread, 0)         # flags
                put(vm, thread + 4, 1)     # preempt_count
                put(vm, thread + 0x14, 0)  # cpu
                vm.mem_map(ring, 0x8000)
                vm.mem_write(monitor, struct.pack("<20I", 0xF00000, 0x8000, 0xF, index, 1,
                                                 ring, 0x400, *([0] * 13)))
                vm.mem_write(row + 12, bytes([old_flags]))
                put(vm, 0xF240310C, tick)
                entries, masks = [], []

                def monitor_entry(cpu, *_):
                    entries.append((cpu.reg_read(arm.UC_ARM_REG_R0), cpu.reg_read(arm.UC_ARM_REG_LR)))

                def monitor_mask(cpu, *_):
                    masks.append((cpu.reg_read(arm.UC_ARM_REG_R3), cpu.reg_read(arm.UC_ARM_REG_R5)))

                vm.hook_add(UC_HOOK_CODE, monitor_entry, begin=target, end=target)
                vm.hook_add(UC_HOOK_CODE, monitor_mask, begin=0x60123678, end=0x60123678)
                vm.ctl_flush_tb()
                self.assertEqual(guest.call(0x63903614, CALLBACK), 0x644D13DC)
                self.assertEqual(entries, [(0x63F14B15, 0x635DD79F)])
                self.assertEqual(bytes(vm.mem_read(entries[0][0], 10)), b"SetDevPrm\0")
                self.assertEqual(masks, [(0xF, monitor)])
                self.assertEqual(word(vm, thread + 4), 1)
                self.assertEqual(word(vm, monitor + 12), index + 1)
                self.assertEqual(word(vm, row), tick)
                self.assertEqual(vm.mem_read(row + 12, 1)[0], written_flags)
                self.assertEqual(bytes(vm.mem_read(row + 16, 16)), b"SetDevPrm" + bytes(7))
                self.assertEqual(dfe_writes(guest), expected)
