"""Tests for the libmpr.so ABI census and bounded replay tool (E2747).

The pure tests build Thumb-2 branch encodings and ARM PLT stubs byte by byte.
The Unicorn tests run a tiny hand-written image through ``Machine`` to check
the import-stop and labelled-policy rules. The firmware test runs only when
``BIONZ_LIBMPR_SO`` points to the pinned updater 2.00 ``libmpr.so``.
"""
from __future__ import annotations

import os
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.research import libmpr_abi_replay as rep  # noqa: E402

try:
    import unicorn  # noqa: F401
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False


def t32(site: int, target: int, kind: str) -> tuple[int, int]:
    """Encode a Thumb-2 BL / BLX(imm) / B.W (T4) at ``site``."""
    base = (site + 4) & ~3 if kind == "blx" else site + 4
    off = target - base
    s = 1 if off < 0 else 0
    j1 = (~((off >> 23) & 1 ^ s)) & 1
    j2 = (~((off >> 22) & 1 ^ s)) & 1
    h1 = 0xF000 | (s << 10) | ((off >> 12) & 0x3FF)
    top = {"bl": 0xD000, "blx": 0xC000, "b.w": 0x9000}[kind]
    low = (off >> 1) & (0x7FE if kind == "blx" else 0x7FF)
    return h1, top | (j1 << 13) | (j2 << 11) | low


def arm_plt_stub(stub: int, got: int) -> bytes:
    """add ip, pc, #hi ; add ip, ip, #mid ; ldr pc, [ip, #lo]! reaching ``got``."""
    delta = got - (stub + 8)
    hi, mid, lo = delta & 0xFF00000, delta & 0xFF000, delta & 0xFFF
    def imm(v: int) -> int:
        for rot in range(16):
            r = ((v << (2 * rot)) | (v >> (32 - 2 * rot))) & 0xFFFFFFFF if rot else v
            if r < 0x100:
                return (rot << 8) | r
        raise ValueError(v)
    return struct.pack("<III", 0xE28FC000 | imm(hi), 0xE28CC000 | imm(mid), 0xE5BCF000 | lo)


class BranchDecode(unittest.TestCase):
    def test_round_trip_all_kinds_and_directions(self):
        for kind in ("bl", "blx", "b.w"):
            for site, target in ((0x718DCA, 0x192B1C), (0x1000, 0x1004), (0x2000, 0x3FFFFC), (0x400000, 0x1000)):
                h1, h2 = t32(site, target, kind)
                got = rep.decode_t32_branch(h1, h2, site)
                want = target & ~3 if kind == "blx" else target
                self.assertEqual(got, (want, kind), (kind, hex(site), hex(target)))

    def test_known_firmware_encoding(self):
        # 0x00718dca: 79f6a8e6  blx #0x192b1c (osal_dynamic_id, E2747 census)
        h1, h2 = struct.unpack("<HH", bytes.fromhex("79f6a8e6"))
        self.assertEqual(rep.decode_t32_branch(h1, h2, 0x718DCA), (0x192B1C, "blx"))

    def test_non_branches_and_undefined_blx(self):
        self.assertIsNone(rep.decode_t32_branch(0x4770, 0xBF00, 0))      # bx lr ; nop
        self.assertIsNone(rep.decode_t32_branch(0xF000, 0x8000, 0))      # B<c>.W (T3), not counted
        h1, h2 = t32(0x100, 0x200, "blx")
        self.assertIsNone(rep.decode_t32_branch(h1, h2 | 1, 0x100))      # BLX with H=1 is UNDEFINED


class PltDecode(unittest.TestCase):
    def test_stub_and_thumb_veneer(self):
        plt_addr = 0x1000
        data = bytearray(0x100)
        data[20:24] = rep.THUMB_VENEER                       # veneer at 0x1014
        data[24:36] = arm_plt_stub(0x1018, 0x2008)           # stub 0x1018 -> GOT 0x2008
        data[36:48] = arm_plt_stub(0x1024, 0x200C)           # stub 0x1024 -> GOT 0x200c (no veneer)
        plt, veneers = rep.decode_plt(bytes(data), plt_addr, 0, 48, {0x2008: "osal_snd_msg", 0x200C: "memcpy"})
        self.assertEqual(plt, {0x1018: "osal_snd_msg", 0x1014: "osal_snd_msg", 0x1024: "memcpy"})
        self.assertEqual(veneers, {0x1014})


def tiny_lib(name: str = "osal_snd_msg") -> rep.Lib:
    """One RX segment: .plt at 0x100 (stub 0x114 = ``name``), code at 0x400."""
    data = bytearray(0x1000)
    data[0x114:0x120] = arm_plt_stub(0x114, 0x800)
    code = bytearray()
    code += bytes.fromhex("80b5")                 # 0x400 push {r7, lr}
    code += bytes.fromhex("0520")                 # 0x402 movs r0, #5
    h1, h2 = t32(0x404, 0x114, "blx")
    code += struct.pack("<HH", h1, h2)            # 0x404 blx #0x114
    code += bytes.fromhex("0130")                 # 0x408 adds r0, #1
    h1, h2 = t32(0x40A, 0x420, "bl")
    code += struct.pack("<HH", h1, h2)            # 0x40a bl #0x420
    code += bytes.fromhex("80bd")                 # 0x40e pop {r7, pc}
    data[0x400:0x400 + len(code)] = code
    data[0x420:0x424] = bytes.fromhex("02307047")  # 0x420 adds r0, #2 ; bx lr
    return rep.Lib(Path("tiny"), bytes(data), [(0, 0, 0x1000, 0x1000, 5)],
                   {".plt": (0x100, 0x100, 0x40), ".text": (0x400, 0x400, 0x100)},
                   [("", 0, 0, 0, 0), (name, 0, 0, 2, 0)], {}, {0x800: (22, name)},
                   {0x114: name}, set())


@unittest.skipUnless(HAVE_UNICORN, "unicorn not installed")
class MachineRules(unittest.TestCase):
    def test_unserved_import_is_a_recorded_stop(self):
        m = rep.Machine(tiny_lib())
        r = m.call(0x400)
        self.assertEqual(r["stop"], "import-stop:osal_snd_msg")
        self.assertEqual(len(r["events"]), 1)
        self.assertEqual(r["events"][0]["args"][0], "0x5")
        self.assertEqual(r["events"][0]["served"], "stop")
        self.assertEqual(r["events"][0]["return_to"], "0x408")
        self.assertEqual(r["constructed"], [])

    def test_policy_result_is_labelled_and_execution_continues(self):
        m = rep.Machine(tiny_lib())
        r = m.call(0x400, policy={"osal_snd_msg": rep.ret(40, "constructed osal_snd_msg = 40")})
        self.assertEqual(r["stop"], "returned")
        self.assertEqual(r["r0"], hex(43))
        self.assertEqual(r["constructed"], ["osal_snd_msg: constructed osal_snd_msg = 40"])

    def test_internal_stop(self):
        m = rep.Machine(tiny_lib())
        m.add_internal_stop(0x420, "callee 0x420")
        r = m.call(0x400, policy={"osal_snd_msg": rep.ret(0)})
        self.assertEqual(r["stop"], "internal-stop-stop:callee 0x420")
        self.assertEqual(r["events"][-1]["args"][0], "0x1")

    def test_served_import_clobbers_caller_saved_registers(self):
        # 0x40a bl #0x420 is an internal stop: its recorded r1-r3 are what the
        # served import at 0x404 left behind, which must be the AAPCS marker.
        m = rep.Machine(tiny_lib())
        m.add_internal_stop(0x420, "callee 0x420")
        r = m.call(0x400, args=[0, 0x11, 0x22, 0x33], policy={"osal_snd_msg": rep.ret(0)})
        self.assertEqual(r["events"][-1]["args"][1:], [hex(rep.CLOBBERED)] * 3)

    def test_decoded_import_arity(self):
        m = rep.Machine(tiny_lib("osal_snd_sync_direct"))
        r = m.call(0x400, args=[0, 0x11, 0x22, 0x33])
        self.assertEqual(r["events"][0]["args"], ["0x5", "0x11"])

    def test_pc_literal_address(self):
        self.assertEqual(rep.pc_literal(0x33AB2A, "r0, [pc, #0x20]"), 0x33AB4C)
        self.assertEqual(rep.pc_literal(0x1002, "r1, [pc, #-0x8]"), 0xFFC)
        self.assertIsNone(rep.pc_literal(0x1000, "r0, [r1, #4]"))

    def test_host_uidivmod_sets_both_results(self):
        m = rep.Machine(tiny_lib())
        label, q = rep.host_uidivmod(m, [33, 0x20, 0, 0])
        self.assertEqual((q, m.reg(1)), (1, 1))
        self.assertIn("host model", label)


LIBMPR = os.environ.get("BIONZ_LIBMPR_SO")


@unittest.skipUnless(LIBMPR and Path(LIBMPR).is_file() and HAVE_UNICORN, "pinned libmpr.so not supplied")
class PinnedFirmware(unittest.TestCase):  # pragma: no cover - needs the proprietary input
    @classmethod
    def setUpClass(cls):
        cls.lib = rep.load_lib(Path(LIBMPR))
        if cls.lib.sha256 != rep.EXPECTED_SHA256:
            raise unittest.SkipTest("libmpr.so hash differs from the pin")

    def test_osal_call_sites(self):
        sites = rep.import_call_sites(self.lib, "osal_")
        self.assertEqual(len(sites), 128)
        self.assertEqual(len({s["import"] for s in sites}), 14)

    def test_key_replays(self):
        report = rep.run_replays(self.lib)
        osal, fea, wfs = report["osal"], report["fea"], report["wfs"]
        self.assertEqual(osal["dmm_send_receive_roundtrip"]["sent_message"][:8], "01100080")
        # osal_snd_sync_direct(queue, block): the size is the block's word +0.
        ev = osal["upm_setfullpower_strict"]["events"][-1]
        self.assertEqual((ev["name"], ev["args"]), ("osal_snd_sync_direct", ["0x920277", "0x7effefc0"]))
        self.assertEqual(ev["deref"]["r1"][:48], "200000000000000000000000000000001401920001cdab00")
        self.assertEqual(fea["mprif_prerecstart"]["last_queue_item"], "00010000980000400400000000000000")
        self.assertEqual(fea["mprif_prerecstart_refused"]["r0"], "0x9")
        self.assertEqual(wfs["create_file_access_ctrl"]["/dev/sxs_blk0"]["vptr"], "0xb14c88")
        self.assertEqual(wfs["create_file_access_ctrl"]["/dev/mmcblk0"]["vptr"], "0xb12708")
        self.assertEqual(wfs["fileif_routing_slots"]["Close"]["mmgr_slots"], ["MMgr vtable +0x2c8"])
        self.assertIn("strcmp: host model of libc strcmp (sign only)",
                      wfs["create_file_access_ctrl"]["/dev/sxs_blk0"]["constructed"])
        self.assertEqual((wfs["fileif_register_one"]["count"], wfs["fileif_clear_one"]["count"]), (2, 1))


if __name__ == "__main__":
    unittest.main()
