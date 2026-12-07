"""Tests for the 37 UIPC-linked ``S1B_liro_ipc_commands`` command contracts (E3001).

Offline tracked-shard and clean-room synthetic checks run unconditionally in CI
without proprietary firmware. Full linked ``av-cam.bin`` + ``osal_uipc.ko``
Unicorn replays execute automatically when local extracted ILCE-6400 2.00 images
are present and skip cleanly otherwise.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.research import avcam_dashboard as dashboard  # noqa: E402

try:
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_SP,
    )
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False

AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OSAL_UIPC_SHA256 = "3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567"

E3001_COHORT_IDS: tuple[int, ...] = (
    16389,
    16393,
    16394,
    16399,
    16426,
    16437,
    16466,
    16467,
    16476,
    16501,
    16502,
    16503,
    16504,
    16505,
    16514,
    16515,
    16524,
    16526,
    16528,
    16533,
    16550,
    16561,
    16564,
    16568,
    16572,
    16573,
    16578,
    16588,
    16589,
    16630,
    16642,
    16649,
    16650,
    16669,
    16673,
    16685,
    16688,
)
REFUSAL_IDS: frozenset[int] = frozenset({16394, 16669, 16673})


def _find_extracted_tar_root() -> Path | None:
    candidates = [
        ROOT / "firmware" / "extracted_a6400" / "firmware.tar_unpacked",
        ROOT / "firmware" / "u16147" / "firmware.tar_unpacked",
        ROOT / "firmware" / "extracted_Update_ILCE6400V200" / "firmware.tar_unpacked",
    ]
    git_common = ROOT / ".git"
    if git_common.is_file():
        txt = git_common.read_text(encoding="utf-8", errors="replace").strip()
        if txt.startswith("gitdir:"):
            main_root = Path(txt.split(":", 1)[1].strip()).resolve().parents[2]
            candidates.extend(
                [
                    main_root / "firmware" / "extracted_a6400" / "firmware.tar_unpacked",
                    main_root / "firmware" / "u16147" / "firmware.tar_unpacked",
                    main_root / "firmware" / "extracted_Update_ILCE6400V200" / "firmware.tar_unpacked",
                ]
            )
    for cand in candidates:
        if (cand / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").is_file() and (
            cand / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko"
        ).is_file():
            return cand
    return None


class TrackedS1bUipcCommandTests(unittest.TestCase):
    """Offline CI checks using tracked shard JSON and clean-room synthetic Thumb code."""

    def test_all_37_e3001_commands_are_spec_ready_in_s1b(self) -> None:
        map_dir = ROOT / "docs" / "avcam-map"
        shards = dashboard.load_shards(map_dir)
        dashboard.validate(shards, dashboard.load_denominators(map_dir))
        computed = dashboard.compute(shards)
        self.assertGreaterEqual(computed["metrics"]["commands"]["score"], 0.9552)

        by_id = {int(c["id"]): c for c in shards["1B"]["items"]["commands"]}
        self.assertEqual(len(E3001_COHORT_IDS), 37)
        for cid in E3001_COHORT_IDS:
            self.assertIn(cid, by_id)
            self.assertEqual(by_id[cid]["state"], "SPEC_READY", f"command {cid} ({cid:#06x})")
            self.assertIn("E3001", by_id[cid]["notes"])

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_synthetic_sender_prefix_gate_in_unicorn(self) -> None:
        """Clean-room Thumb fixture checking (sender >> 16) in (0xbf, 0xdc) suppression."""
        # Clean-room synthetic Thumb routine (no firmware bytes):
        #   lsrs r3, r0, #16; cmp r3, #0xbf; beq +6; cmp r3, #0xdc; beq +2; movs r0, #1; bx lr; movs r0, #0; bx lr
        code = bytes.fromhex("030cbf2b03d0dc2b01d00120704700207047")
        u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        u.mem_map(0x10000, 0x1000)
        u.mem_map(0x20000, 0x1000)
        u.mem_write(0x10000, code)
        for sender, expected in ((0x00BF0100, 0), (0x00DC0100, 0), (0x00A10100, 1)):
            u.reg_write(UC_ARM_REG_R0, sender)
            u.reg_write(UC_ARM_REG_LR, 0x20001)
            u.emu_start(0x10001, 0x20000, count=20)
            self.assertEqual(u.reg_read(UC_ARM_REG_R0), expected)


class OriginalFirmwareS1bUipcCommandReplayTests(unittest.TestCase):
    """Linked av-cam.bin + osal_uipc.ko Unicorn replay for all 37 E3001 commands."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_UNICORN:
            raise unittest.SkipTest("unicorn is not installed")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("local extracted ILCE-6400 2.00 firmware images not present")
        cls.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        cls.uipc = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        assert hashlib.sha256(cls.img).hexdigest() == AVCAM_SHA256
        assert hashlib.sha256(cls.uipc).hexdigest() == OSAL_UIPC_SHA256

    def _build_vm(self):
        base, table = 0x635C6000, 0x645773C8
        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        layout = {".text": 0x100000, ".rodata": 0x108000, ".rodata.str1.1": 0x109000, ".data": 0x10A000, ".bss": 0x10B000}
        ext_base, ret_base, threads, tasks = 0x110000, 0x111000, 0x200000, 0x220000
        region, msg_buf, svc_stub = 0x400000, 0x600000, 0x620000

        shoff = struct.unpack_from("<I", self.uipc, 0x20)[0]
        entsz, num, stridx = struct.unpack_from("<HHH", self.uipc, 0x2E)
        sh = [struct.unpack_from("<10I", self.uipc, shoff + i * entsz) for i in range(num)]
        cstr = lambda o: self.uipc[o : self.uipc.index(b"\0", o)].decode("latin-1")
        names = [cstr(sh[stridx][4] + h[0]) for h in sh]
        sec = lambda n: self.uipc[sh[names.index(n)][4] : sh[names.index(n)][4] + sh[names.index(n)][5]]
        symh = sh[names.index(".symtab")]
        strs = sh[symh[6]][4]
        syms = [
            (cstr(strs + nm), val, shn)
            for nm, val, _, _, _, shn in (
                struct.unpack_from("<IIIBBH", self.uipc, symh[4] + 16 * k) for k in range(symh[5] // 16)
            )
        ]
        rels = lambda n: [
            (off, info & 0xFF, info >> 8)
            for off, info in (
                struct.unpack_from("<II", self.uipc, sh[names.index(n)][4] + 8 * k)
                for k in range(sh[names.index(n)][5] // 8)
            )
        ]
        uipc_slots = {
            0x1A8: "osal_stat_msgq",
            0x1AC: "osal_set_msgq_broadcast_mode",
            0x1B0: "osal_snd_msg",
            0x1B4: "osal_snd_sync_msg",
            0x1B8: "osal_snd_sync_direct",
            0x1BC: "osal_rcv_msg_tmo",
            0x1C0: "osal_reg_msg_queue_cb",
            0x1C4: "osal_unreg_msg_queue_cb",
            0x1C8: "osal_reg_sync_msg_queue_cb",
            0x1CC: "osal_valloc_msg_wait",
            0x1D0: "osal_free_msg",
            0x1D4: "osal_set_msg_pri",
            0x1D8: "osal_get_msg_pri",
            0x1DC: "osal_dynamic_id",
            0x1E0: "osal_msg_size",
        }

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        for addr, size in (
            (0x100000, 0x10000),
            (ext_base, 0x1000),
            (ret_base, 0x1000),
            (threads, 0x10000),
            (tasks, 0x1000),
            (region, 0x100000),
            (msg_buf, 0x10000),
            (svc_stub, 0x1000),
        ):
            mu.mem_map(addr, size)
        mu.mem_map(base, 0x64700000 - base)
        mu.mem_write(base, self.img)

        secbase = {names.index(n): a for n, a in layout.items()}
        for n, a in layout.items():
            if n != ".bss":
                mu.mem_write(a, sec(n))
        fn_map = {n: layout[".text"] + v for n, v, shn in syms if shn == names.index(".text") and n}
        ext: dict[str, int] = {}
        extname: dict[int, str] = {}
        for dsec in (".data", ".rodata"):
            blob = bytearray(sec(dsec))
            for off, _typ, si in rels(".rel" + dsec):
                _nm, val, shn = syms[si]
                w = struct.unpack_from("<I", blob, off)[0]
                s_val = secbase[shn] + val if shn in secbase else 0
                struct.pack_into("<I", blob, off, (s_val + w) & 0xFFFFFFFF if s_val else 0)
            mu.mem_write(layout[dsec], bytes(blob))
        text = bytearray(sec(".text"))
        for off, typ, si in rels(".rel.text"):
            nm, val, shn = syms[si]
            if shn in secbase:
                s_val = secbase[shn] + val
            else:
                if nm not in ext:
                    ext[nm] = ext_base + 4 * len(ext)
                    extname[ext[nm]] = nm
                s_val = ext[nm]
            p_val = layout[".text"] + off
            w = struct.unpack_from("<I", text, off)[0]
            if typ == 2:
                struct.pack_into("<I", text, off, (s_val + w) & 0xFFFFFFFF)
            else:
                addend = ((w & 0xFFFFFF) ^ 0x800000) - 0x800000
                struct.pack_into("<I", text, off, (w & 0xFF000000) | (((s_val - p_val + 4 * addend) >> 2) & 0xFFFFFF))
        mu.mem_write(layout[".text"], bytes(text))
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * 0x400)
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 0x400)

        mu.mem_write(threads + 0x0C, struct.pack("<I", tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))

        non_uipc: list[int] = []
        snd_queues: list[int] = []
        for i in range(0x100):
            slot = 4 * i
            mu.mem_write(svc_stub + slot, b"\x00\x20\x70\x47")
            target = fn_map[uipc_slots[slot]] if slot in uipc_slots else ((svc_stub + slot) | 1)
            mu.mem_write(0x635C60D8 + slot, struct.pack("<I", target))
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: non_uipc.append(a - svc_stub) if (a - svc_stub) % 4 == 0 else None,
            begin=svc_stub,
            end=svc_stub + 0x400,
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: snd_queues.append(u.reg_read(UC_ARM_REG_R0)),
            begin=fn_map["osal_snd_msg"],
            end=fn_map["osal_snd_msg"],
        )

        def on_ext(u, addr, _sz, _d):
            nm = extname.get(addr & ~3)
            args = [u.reg_read(r) for r in regs]
            rv = 0
            if nm == "__memzero":
                u.mem_write(args[0], bytes(args[1]))
            elif nm == "memset":
                u.mem_write(args[0], bytes([args[1] & 0xFF]) * args[2])
                rv = args[0]
            elif nm == "memcpy":
                u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
                rv = args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1]
            elif nm == "__get_free_pages":
                rv = region
            elif nm == "_find_first_zero_bit_le":
                word = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                rv = next((idx for idx in range(args[1]) if not ((word >> idx) & 1)), args[1])
            elif nm == "wake_up_process":
                rv = 1
            u.reg_write(UC_ARM_REG_R0, rv)

        mu.hook_add(UC_HOOK_CODE, on_ext, begin=ext_base, end=ext_base + 0xFFF)
        mu.reg_write(UC_ARM_REG_SP, threads + 0x1F00)
        mu.reg_write(UC_ARM_REG_LR, ret_base)
        mu.emu_start(fn_map["k_uipc_init"], ret_base, count=2_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)

        uipc_bss_snap = bytes(mu.mem_read(layout[".bss"], 0x3000))
        uipc_reg_snap = bytes(mu.mem_read(region, 0x100000))
        img_rw_snap = self.img[0x64300000 - base : 0x645ACE98 - base]
        row_idx = {struct.unpack_from("<H", self.img, table - base + 16 * idx)[0]: idx for idx in range(285)}

        def run_case(
            cid: int,
            *,
            marker: int = 1,
            log_b: int = 0,
            payload: bytes = b"\x01" * 24,
            sender: int = 0xA10100,
            extra_writes: tuple[tuple[int, bytes], ...] = (),
            entry: int = 0x63BE0CD4,
        ) -> tuple[int, list[int]]:
            idx = row_idx[cid]
            row_va = table + 16 * idx
            mu.mem_write(layout[".bss"], uipc_bss_snap)
            mu.mem_write(region, uipc_reg_snap)
            mu.mem_write(0x64300000, img_rw_snap)
            mu.mem_write(row_va + 9, bytes([marker]))
            mu.mem_write(0x643334E8 + 0x32, bytes([log_b]))
            mu.mem_write(0x643334E8 + 0xE0, b"\x01")
            for va, raw in extra_writes:
                mu.mem_write(va, raw)
            non_uipc.clear()
            snd_queues.clear()
            msg_va = msg_buf + 0x100
            mu.mem_write(msg_va - 16, b"\x00" * 128)
            mu.mem_write(msg_va - 4, struct.pack("<I", sender))
            mu.mem_write(msg_va + 2, struct.pack("<H", cid))
            mu.mem_write(msg_va + 4, struct.pack("<I", 0x11223344))
            mu.mem_write(msg_va + 8, payload)
            mu.reg_write(UC_ARM_REG_R0, msg_va)
            mu.reg_write(UC_ARM_REG_R1, sender if entry == 0x63BE0CD4 else marker)
            mu.reg_write(UC_ARM_REG_SP, threads + 0x1F00)
            mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
            mu.emu_start(entry | 1, ret_base, count=200_000)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)
            self.assertEqual(non_uipc, [], f"unexpected non-UIPC slots for {cid:#06x}: {non_uipc}")
            return mu.reg_read(UC_ARM_REG_R0), list(snd_queues)

        return run_case, row_idx

    def test_all_37_commands_and_special_branch_states_in_unicorn(self) -> None:
        run_case, row_idx = self._build_vm()
        total_cases = 0

        # Matrix sweep across all 37 commands: marker (0, 1) x log_b (0, 1, 0x10) x fill (0, 1, 0xff) x sender (0xbf0100, 0xa10100).
        for cid in E3001_COHORT_IDS:
            expected_r0 = 0 if cid in REFUSAL_IDS else 1
            for marker in (0, 1):
                for log_b in (0x00, 0x01, 0x10):
                    for fill in (0x00, 0x01, 0xFF):
                        for sender in (0xBF0100, 0xA10100):
                            r0, qs = run_case(cid, marker=marker, log_b=log_b, payload=bytes([fill]) * 24, sender=sender)
                            self.assertEqual(r0, expected_r0, f"command {cid:#06x}")
                            if cid in REFUSAL_IDS:
                                self.assertIn(0x20002, qs)
                            total_cases += 1

        # Special branch states: 0x402a mode word, 0x408c focus-hold gate, 0x40c2 trace mask, 0x4109 readiness + valid/invalid,
        # 0x63bdfce0 occupied completion slots, 0x40cc crank gate, and standalone callbacks for refusal rows.
        for mw in (0, 1, 2, 3):
            self.assertEqual(run_case(0x402A, extra_writes=((0x6453964C, struct.pack("<I", mw)),))[0], 1)
            total_cases += 1
        self.assertIn(
            0x302D9,
            run_case(
                0x408C,
                payload=b"\x00" * 24,
                extra_writes=((0x64487059, b"\x01"), (0x64408168, struct.pack("<I", 1))),
            )[1],
        )
        total_cases += 1
        for mask in (0x0000, 0xFFEF, 0xFFFF):
            r0, qs = run_case(0x40C2, marker=0, extra_writes=((0x6443054C, struct.pack("<H", mask)),))
            self.assertEqual(r0, 1)
            if mask == 0xFFEF:
                self.assertEqual(qs, [])
            else:
                self.assertEqual(qs, [0x8F013A])
            total_cases += 1
        for ready, pay in ((1, bytes([1, 1, 0, 0, 2, 3])), (0, bytes([1, 1, 0, 0, 2, 3])), (0, bytes([8, 6, 0, 11, 2, 3]))):
            self.assertEqual(run_case(0x4109, payload=pay.ljust(24, b"\x00"), extra_writes=((0x643305E0, struct.pack("<I", ready)),))[0], 1)
            total_cases += 1
        for scid in (0x4075, 0x40BD, 0x40CC, 0x40CD, 0x412D):
            self.assertEqual(run_case(scid, extra_writes=((0x64407ADC + 0xC, struct.pack("<I", 1)),))[0], 1)
            self.assertEqual(run_case(scid, extra_writes=((0x6440858C + 0xC, struct.pack("<I", 1)),))[0], 1)
            total_cases += 2
        for cg in (0, 1):
            self.assertEqual(run_case(0x40CC, extra_writes=((0x645A21E0, bytes([cg])),))[0], 1)
            total_cases += 1
        for rcid in (0x400A, 0x411D, 0x4121):
            idx = row_idx[rcid]
            _, h_raw, _, c_raw = struct.unpack_from("<4I", self.img, 0x645773C8 - 0x635C6000 + 16 * idx)
            run_case(rcid, entry=c_raw & ~1)
            run_case(rcid, entry=h_raw & ~1)
            total_cases += 2

        self.assertEqual(total_cases, 1361)


if __name__ == "__main__":
    unittest.main()
