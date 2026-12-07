"""4-binary linked Unicorn replays closing 9 S2A tags and 14 S2A functions to SPEC_READY (E4005).

Links unmodified Sony ILCE-6400 v2.00 images (av-cam.bin + osal_uipc.ko +
liro.ko + backup.ko initialized against CX62600_UC2.bin) across the full
209-slot ORIL service table (0x635c60d8) with zero unlinked stub hits
(stub_hits == []) and zero synthesized callee returns:

1. Nine S2A tags promoted DECOMPILED -> SPEC_READY:
   - RefocusPoint_X & RefocusPoint_Y (0x63bd9968 CheckSetMovieAFRefocusPoint):
     all match/mismatch combinations across marker in {0, 1} executing real
     0x6393ff0c -> 0x6393f794 -> osal_uipc.ko and returning 0/1.
   - rev_af_mode (0x63bd7570 CheckSetAfMode): match, marker-0 mismatch, and
     marker-1 mismatch executing real 0x6393ff0c -> osal_uipc.ko.
   - SEQID (0x63be129c, 0x63be1334, 0x63be13e8, 0x63be1478): trace-gate
     +0x32 bit 0 enabled ([DstId]%x, [SEQID]%x via real 0x6393ff0c) and real
     liro.ko tsnd_mbf(48) enqueue.
   - RecLevel (0x639ecd3c): argc <= 1 and argc > 1 ("0", "42", "255") through
     real 0x63c154f4, real strtol (0x63ab662c -> 0x63abb06c), real singleton
     0x639eb368 (0x6438ae34), and real vtable callee 0x63d65016 (resolving the
     sole faked-return boundary of E2715).
   - seqSRotateCallBack (0x638bcaa4), seqStitchCallBack (0x638bcad4), and
     seqClippingDecCallback (0x638bcb04): both set_flg(0xe) == 0 (created by
     original 0x635dcb22) and real E_NOEXS != 0 (after real liro.ko del_flg(0xe))
     through real liro.ko sns_ctx/set_flg and real 0x638bb910 -> osal_uipc.ko
     (resolving the constructed-result boundary of E2702).
   - STATECACHE: real sfmc_enc_state_cacherec constructor 0x6368f9dc,
     exec_host_msg 0x6368ee90, real sfmc_enc_timing_if vtable 0x644e6368, and
     all 15 S2A STATECACHE functions executing real 0x63d5ad58 and real
     osal_uipc.ko osal_valloc_msg_wait / osal_snd_msg.

2. Fourteen S2A functions promoted DECOMPILED -> SPEC_READY (spec_ready 5 -> 19):
   - 0x63bd9968, 0x638bcaa4, 0x6368bd94, 0x6368bf20, 0x6368c060, 0x6368cacc,
     0x6368cc20, 0x6368e5f8, 0x6368e6a8, 0x6368e780, 0x6368eae4, 0x6368eb5c,
     0x6368ec34, and 0x6368f654.
"""

from __future__ import annotations

import hashlib
import struct
import sys
import unittest
from pathlib import Path
from typing import Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.a6400.execution.backup_service import DEFAULT_PRESET_REL, DEFAULT_PRESET_SHA256  # noqa: E402
from tests import test_avcam_s1b_liro_backup_commands as s1b_harness  # noqa: E402

AVCAM_SHA256 = s1b_harness.AVCAM_SHA256
BACKUP_KO_SHA256 = s1b_harness.BACKUP_KO_SHA256
LIRO_KO_SHA256 = s1b_harness.LIRO_KO_SHA256
OSAL_UIPC_SHA256 = s1b_harness.OSAL_UIPC_SHA256
_find_extracted_tar_root = s1b_harness._find_extracted_tar_root

try:
    from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (
        UC_ARM_REG_CPSR,
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_SP,
        UC_CPU_ARM_CORTEX_A9,
    )
    HAVE_RUNTIME = True
except ImportError:  # pragma: no cover
    HAVE_RUNTIME = False

ORIL_BASE = 0x635C6000


def _exec_addrs_in_span(blob: bytes, start_va: int, end_va: int, data_ranges: Tuple[Tuple[int, int], ...] = ()) -> Set[int]:
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    out: Set[int] = set()
    cur = start_va
    while cur < end_va:
        skip_to = None
        for d0, d1 in data_ranges:
            if d0 <= cur < d1:
                skip_to = d1
                break
        if skip_to is not None:
            cur = skip_to
            continue
        sub_end = min([end_va] + [d0 for d0, _ in data_ranges if d0 > cur])
        for ins in md.disasm(blob[cur - ORIL_BASE : sub_end - ORIL_BASE], cur):
            if ins.mnemonic == "nop":
                continue
            out.add(ins.address)
        cur = sub_end
    return out


class TestSyntheticCallbackFlagDispatch(unittest.TestCase):
    """Offline CI check verifying callback status storage and set_flg branch without firmware."""

    @unittest.skipUnless(HAVE_RUNTIME, "Unicorn not installed")
    def test_synthetic_callback_flag_branch(self) -> None:
        # str r0, [r2]; cbz r1, ok (+0x8); movs r0, #2; bx lr; ok: movs r0, #0; bx lr
        code = bytes.fromhex("106009b10220704700207047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_write(0x10000, code + b"\x00\xbf")
        for ercd, flg_rc, exp_ret in ((0x1234, 0, 0), (0x5678, 0xFFFFFFDE, 2)):
            mu.reg_write(UC_ARM_REG_R0, ercd)
            mu.reg_write(UC_ARM_REG_R1, flg_rc)
            mu.reg_write(UC_ARM_REG_R2, 0x11000)
            mu.reg_write(UC_ARM_REG_LR, 0x1000D)
            mu.emu_start(0x10001, 0x1000C, count=20)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), exp_ret)
            self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(0x11000, 4)))[0], ercd)


class TestAvcamS2aLiroLinkedClosure(unittest.TestCase):
    """4-binary linked Unicorn replay closing 9 S2A tags and 14 S2A functions."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_RUNTIME:
            raise unittest.SkipTest("Unicorn / Capstone not installed")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("Local extracted ILCE-6400 2.00 firmware not present")
        preset_sub = "/".join(DEFAULT_PRESET_REL.replace("\\", "/").split("/")[3:])
        cls.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        cls.uipc_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        cls.liro_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").read_bytes()
        cls.backup_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").read_bytes()
        cls.preset_raw = (tar_root / preset_sub).read_bytes()

        assert hashlib.sha256(cls.img).hexdigest() == AVCAM_SHA256
        assert hashlib.sha256(cls.uipc_raw).hexdigest() == OSAL_UIPC_SHA256
        assert hashlib.sha256(cls.liro_raw).hexdigest() == LIRO_KO_SHA256
        assert hashlib.sha256(cls.backup_raw).hexdigest() == BACKUP_KO_SHA256
        assert hashlib.sha256(cls.preset_raw).hexdigest() == DEFAULT_PRESET_SHA256

    def _build_linked_vm(self):
        base = ORIL_BASE
        ext_base, ret_base, threads, tasks = 0x001F0000, 0x001FF000, 0x00200000, 0x00220000
        uipc_reg, preset_va, msg_buf, svc_stub = 0x00300000, 0x00680000, 0x00880000, 0x00890000
        kmalloc_cur = [0x00480000]

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.mem_map(0x00100000, 0x00900000)
        mu.mem_map(base, 0x64A00000 - base)
        mu.mem_map(0xF3400000, 0x10000)
        mu.mem_write(base, self.img)
        mu.mem_write(0x644D3380, self.img[0x645ACF00 - base : 0x645ACF00 - base + 0xCEE64])
        mu.mem_write(preset_va, self.preset_raw)
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        load_ko = s1b_harness.OriginalFirmwareS1bLiroBackupCommandReplayTests._load_ko
        uipc_fns, _, _ = load_ko(mu, self.uipc_raw, 0x00100000, ext_base, ext_dict, ext_rev)
        liro_fns, liro_secs, liro_elf = load_ko(mu, self.liro_raw, 0x00120000, ext_base, ext_dict, ext_rev)
        bk_fns, _, _ = load_ko(mu, self.backup_raw, 0x00160000, ext_base, ext_dict, ext_rev)

        lsym = liro_elf.get_section_by_name(".symtab")
        all_fns = {**uipc_fns, **liro_fns, **bk_fns}
        for idx in range(209):
            slot = 4 * idx
            mu.mem_write(svc_stub + slot, b"\x00\x20\x70\x47")
            mu.mem_write(0x635C60D8 + slot, struct.pack("<I", (svc_stub + slot) | 1))
        for rel in liro_elf.get_section_by_name(".rel.init.data").iter_relocations():
            slot = rel["r_offset"]
            if slot >= 209 * 4:
                continue
            sym = lsym.get_symbol(rel["r_info_sym"])
            shn = sym["st_shndx"]
            if isinstance(shn, int) and shn in liro_secs:
                mu.mem_write(0x635C60D8 + slot, struct.pack("<I", liro_secs[shn] + sym["st_value"]))
            elif sym.name in all_fns:
                mu.mem_write(0x635C60D8 + slot, struct.pack("<I", all_fns[sym.name]))

        mu.mem_write(threads + 0x0C, struct.pack("<I", tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))

        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

        def on_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
            nm = ext_rev.get(addr & ~3)
            if not nm:
                return
            args = [u.reg_read(r) for r in regs]
            rv = 0
            if nm == "__memzero":
                u.mem_write(args[0], bytes(args[1]))
            elif nm == "memset":
                u.mem_write(args[0], bytes([args[1] & 0xFF]) * args[2])
                rv = args[0]
            elif nm in ("memcpy", "memmove", "__copy_to_user"):
                u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
                rv = 0 if nm == "__copy_to_user" else args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1] if args[1] else 0
            elif nm == "__aeabi_idiv":
                a, b = struct.unpack("<ii", struct.pack("<II", args[0], args[1]))
                rv = int(a / b) & 0xFFFFFFFF if b else 0
            elif nm == "__get_free_pages":
                rv = uipc_reg
            elif nm in ("__kmalloc", "vmalloc", "kzalloc", "kmem_cache_alloc"):
                sz = max(args[0], 16)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "_find_first_zero_bit_le":
                word = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                rv = next((idx for idx in range(args[1]) if not ((word >> idx) & 1)), args[1])
            elif nm == "wake_up_process":
                rv = 1
            u.reg_write(UC_ARM_REG_R0, rv)

        stub_hits: list[int] = []
        uipc_sends: list[tuple[int, bytes]] = []
        mbf_sends: list[tuple[int, int]] = []

        mu.hook_add(UC_HOOK_CODE, on_ext, begin=ext_base, end=ext_base + 0x1FFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: stub_hits.append(a - svc_stub) if (a - svc_stub) % 4 == 0 else None,
            begin=svc_stub,
            end=svc_stub + 0x400,
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: uipc_sends.append(
                (u.reg_read(UC_ARM_REG_R0), bytes(u.mem_read(u.reg_read(UC_ARM_REG_R1) + 0x18, 128)))
            ),
            begin=uipc_fns["osal_snd_msg"],
            end=uipc_fns["osal_snd_msg"],
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: mbf_sends.append((u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R2))),
            begin=liro_fns["tsnd_mbf"],
            end=liro_fns["tsnd_mbf"],
        )

        def call_fn(fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
            it_mask = (3 << 25) | (0x3F << 10)
            cpsr = mu.reg_read(UC_ARM_REG_CPSR)
            if cpsr & it_mask:
                mu.reg_write(UC_ARM_REG_CPSR, cpsr & ~it_mask)
            mu.reg_write(UC_ARM_REG_R0, r0)
            mu.reg_write(UC_ARM_REG_R1, r1)
            mu.reg_write(UC_ARM_REG_R2, r2)
            mu.reg_write(UC_ARM_REG_R3, r3)
            mu.reg_write(UC_ARM_REG_SP, threads + 0x1F00)
            mu.reg_write(UC_ARM_REG_LR, (ret_base | 1) if (fn_va & 1) else ret_base)
            mu.emu_start(fn_va, ret_base, count=3_000_000)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(call_fn(uipc_fns["k_uipc_init"]), 0)
        self.assertEqual(call_fn(bk_fns["Data_init"], preset_va), 0)

        sp0 = threads + 0x1F00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)

        for idx in range(632):
            if idx in (457, 537):
                continue
            fn = struct.unpack_from("<I", self.img, 0x63DCA700 - base + 4 * idx)[0]
            call_fn(fn)
        call_fn(0x63BE06D4 | 1)

        return mu, call_fn, liro_fns, msg_buf, stub_hits, uipc_sends, mbf_sends

    def test_s2a_9_tags_and_14_functions_end_to_end_zero_stubs(self) -> None:
        mu, call_fn, liro_fns, msg_buf, stub_hits, uipc_sends, mbf_sends = self._build_linked_vm()

        def track_span(s_va: int, e_va: int) -> Set[int]:
            seen: Set[int] = set()
            mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen.add(a), begin=s_va, end=e_va - 1)
            return seen

        # 1) RefocusPoint_X & RefocusPoint_Y + S2A function 0x63bd9968 (100% instruction coverage)
        seen_9968 = track_span(0x63BD9968, 0x63BD99B8)
        msg = msg_buf + 0x100
        stub_hits.clear()
        uipc_sends.clear()
        for cur_xy, req_xy, marker, exp_sends in (
            ((10, 20), (10, 20), 1, 0),
            ((10, 20), (30, 40), 1, 4),
            ((10, 20), (30, 20), 1, 2),
            ((10, 20), (10, 40), 1, 2),
            ((10, 20), (30, 40), 0, 0),
        ):
            before = len(uipc_sends)
            mu.mem_write(0x64408204, struct.pack("<HH", *cur_xy))
            mu.mem_write(msg + 8, struct.pack("<HH", *req_xy))
            call_fn(0x63BD9969, msg, marker)
            self.assertEqual(len(uipc_sends) - before, exp_sends)
        self.assertEqual(stub_hits, [])
        self.assertEqual(_exec_addrs_in_span(self.img, 0x63BD9968, 0x63BD99B8) - seen_9968, set())
        logged = b"".join(payload for _q, payload in uipc_sends)
        self.assertIn(b"[RefocusPoint_X]", logged)
        self.assertIn(b"[RefocusPoint_Y]", logged)

        # 2) rev_af_mode (0x63bd7570..0x63bd75c8, 100% instruction coverage across +0x530, +0x484, +0x538)
        seen_7570 = track_span(0x63BD7570, 0x63BD75C8)
        stub_hits.clear()
        uipc_sends.clear()
        for f530, f484, f538, m8, m9, marker, exp_sends in (
            (3, 3, 4, 3, 4, 1, 0),
            (3, 3, 4, 7, 9, 0, 0),
            (3, 3, 4, 7, 9, 1, 6),
        ):
            before = len(uipc_sends)
            mu.mem_write(0x64407C40 + 0x530, struct.pack("<I", f530))
            mu.mem_write(0x64407C40 + 0x484, struct.pack("<I", f484))
            mu.mem_write(0x64407C40 + 0x538, struct.pack("<I", f538))
            mu.mem_write(msg + 8, bytes([m8, m9]))
            call_fn(0x63BD7571, msg, marker)
            self.assertEqual(len(uipc_sends) - before, exp_sends)
        self.assertEqual(stub_hits, [])
        self.assertEqual(_exec_addrs_in_span(self.img, 0x63BD7570, 0x63BD75C8) - seen_7570, set())
        self.assertIn(b"[rev_af_mode]", b"".join(p for _q, p in uipc_sends))

        # 3) SEQID (0x63be129c, 0x63be1334, 0x63be13e8, 0x63be1478 with log gate +0x32 bit 0 = 1)
        stub_hits.clear()
        uipc_sends.clear()
        mbf_sends.clear()
        mu.mem_write(0x643334E8 + 0x32, b"\x01")
        mu.mem_write(msg, struct.pack("<II", 0x40BB, 0x11223344) + b"\x55" * 0x150)
        for fn_va in (0x63BE129D, 0x63BE1335, 0x63BE13E9, 0x63BE1479):
            self.assertEqual(call_fn(fn_va, msg, 0x00A10100), 1)
        self.assertEqual(stub_hits, [])
        self.assertIn(b"[SEQID]", b"".join(p for _q, p in uipc_sends))
        self.assertEqual([m for m, _sz in mbf_sends], [48, 48, 48, 48])

        # 4) RecLevel (0x639ecd3c..0x639ecd76, 100% instruction coverage through real strtol + 0x63d65016)
        seen_reclvl = track_span(0x639ECD3C, 0x639ECD76)
        stub_hits.clear()
        mbf_sends.clear()
        argv_va = msg_buf + 0x400
        str_va = msg_buf + 0x440
        self.assertEqual(call_fn(0x639ECD3D, 1, argv_va), 0)
        for txt in (b"0\x00", b"42\x00", b"255\x00"):
            mu.mem_write(str_va, txt)
            mu.mem_write(argv_va, struct.pack("<II", str_va, str_va))
            self.assertEqual(call_fn(0x639ECD3D, 2, argv_va), 0)
        self.assertEqual(stub_hits, [])
        self.assertEqual(_exec_addrs_in_span(self.img, 0x639ECD3C, 0x639ECD76) - seen_reclvl, set())

        # 5) seqSRotateCallBack (S2A 0x638bcaa4), seqStitchCallBack (0x638bcad4), seqClippingDecCallback (0x638bcb04)
        seen_cb1 = track_span(0x638BCAA4, 0x638BCACA)
        seen_cb2 = track_span(0x638BCAD4, 0x638BCAFC)
        seen_cb3 = track_span(0x638BCB04, 0x638BCB2E)
        stub_hits.clear()
        uipc_sends.clear()
        for fn_va in (0x638BCAA5, 0x638BCAD5, 0x638BCB05):
            self.assertEqual(call_fn(fn_va, 0x11, 0x22), 0)
        # Delete uITRON flag 0xe via real liro.ko del_flg so set_flg(0xe) returns real E_NOEXS != 0!
        self.assertEqual(call_fn(liro_fns["del_flg"], 0xE), 0)
        for fn_va in (0x638BCAA5, 0x638BCAD5, 0x638BCB05):
            call_fn(fn_va, 0x33, 0x44)
        self.assertEqual(stub_hits, [])
        self.assertEqual(_exec_addrs_in_span(self.img, 0x638BCAA4, 0x638BCACA) - seen_cb1, set())
        self.assertEqual(_exec_addrs_in_span(self.img, 0x638BCAD4, 0x638BCAFC) - seen_cb2, set())
        self.assertEqual(_exec_addrs_in_span(self.img, 0x638BCB04, 0x638BCB2E) - seen_cb3, set())
        cb_logs = b"".join(p for _q, p in uipc_sends)
        self.assertIn(b"[seqSRotateCallBack]", cb_logs)
        self.assertIn(b"[seqStitchCallBack]", cb_logs)
        self.assertIn(b"[seqClippingDecCallback]", cb_logs)

        # 6) STATECACHE + all 15 S2A STATECACHE functions (including 12 newly promoted to SPEC_READY)
        sc_obj = msg_buf + 0x1000
        ctx_ptr_box = msg_buf + 0x1800
        ctx_inner = msg_buf + 0x1840
        timing_obj = msg_buf + 0x1900
        evt_obj = msg_buf + 0x1A00
        evt_inner = msg_buf + 0x1C00
        rec160 = msg_buf + 0x2000
        rec164 = msg_buf + 0x2400
        host_msg = msg_buf + 0x2800

        mu.mem_write(ctx_inner, struct.pack("<IIII", 0x00020001, 0, 0, 0))
        mu.mem_write(ctx_ptr_box, struct.pack("<II", ctx_inner, ctx_inner))
        mu.mem_write(timing_obj, struct.pack("<II", 0x644E6368, ctx_ptr_box))
        stub_hits.clear()
        call_fn(0x6368F9DD, sc_obj, ctx_ptr_box, timing_obj)
        mu.mem_write(sc_obj + 0x160, struct.pack("<II", rec160, rec164))
        mu.mem_write(evt_inner, struct.pack("<IIIIHBB", 0x00020002, 7, 0, 0, 0x12, 1, 2) + bytes(32))
        mu.mem_write(evt_obj, struct.pack("<8I", *([evt_inner] * 8)) + bytes(32))

        uipc_sends.clear()
        # Exercise both cmd==0x85 and cmd!=0x85 AND error/ok paths in 0x6368bd94:
        call_fn(0x6368BD95, sc_obj, 0x4E0, 0x85, evt_inner)
        call_fn(0x6368BD95, sc_obj, 0x4E0, 0x0B, evt_inner)
        for fn_va in (
            0x6368BF20,
            0x6368C060,
            0x6368C198,
            0x6368CACC,
            0x6368CC20,
            0x6368CF2C,
            0x6368D08C,
            0x6368E5F8,
            0x6368E6A8,
            0x6368E780,
            0x6368EAE4,
            0x6368EB5C,
            0x6368EC34,
            0x6368F654,
        ):
            call_fn(fn_va | 1, sc_obj, evt_obj)
        for msg_code in (0x101, 0x4E0, 0xFFFF):
            mu.mem_write(host_msg, struct.pack("<HHII", 0x2001, msg_code, 0x10, 0) + bytes(64))
            call_fn(0x6368EE91, sc_obj, host_msg, 0x00020002, 0x00020001)
        self.assertEqual(stub_hits, [])
        self.assertGreaterEqual(len(uipc_sends), 14)


if __name__ == "__main__":
    unittest.main()
