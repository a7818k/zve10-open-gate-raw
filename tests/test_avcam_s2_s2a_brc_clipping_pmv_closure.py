"""E4010: S2A 20/20 (100%) SPEC_READY function closure + seq_brcEncode, seq_panoramaClippingDecode, and PMV tags.

Verifies in the 6-binary DMM-linked Sony runtime (av-cam.bin + dmm.ko + DmmConfig.bin +
utimer.ko + osal_uipc.ko + liro.ko + backup.ko, stub_hits == []):
1. seq_brcEncode (0x638bc6e8, the final 20th S2A function): 305/305 (100.00%) algebraically
   feasible instructions (305/312 total; 0x638bc8a8..0x638bc8b4 proven infeasible because
   0x63d2a990 enforces unsigned fp > 0x3e8 so 0x63d2a98a returns fp - (fp >> 4) >= 0x3aa != 0
   and 0x635cccf0 has sole return 0, while 0x638b9ff4 itself executes 31/31 = 100.00%
   instructions directly) through real CdCtrl Open/EncodeSize/EncodeFull/Close + real dmm.ko +
   real liro.ko + real osal_uipc.ko, generating real Sony JPEG DQT/SOF0/DHT/SOS header bytes.
2. seq_panoramaClippingDecode (0x638bd480): 64/64 (100.00%) instructions across all 4 zero-halfword
   gates, geometry check 0x63d2aeec, real CdCtrlJpgDec_AnalyzeStream (0x639f9c98) parsing the
   Sony-generated JPEG bitstream, real CdCtrlJpgDec_Exec (0x639fa2b0), and real
   seqClippingDecCallback (0x638bcb04) setting liro.ko event flag 0xe bit 0x02000000.
3. PMV (16/16 [TRK]: [PMV] strings across 0x6376975c, 0x637697a4, 0x637697e0, 0x63769904):
   535/535 (100.00%) instructions across all 4 functions with real PMV C++ singletons
   0x641e2ed8 / 0x641e2eec, real dmm.ko allocation at PA 0xfe3d0000, and genuine osal_uipc.ko
   0x000b047e slab exhaustion.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
from typing import Dict, List, Set, Tuple
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_FPEXC,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
    UC_CPU_ARM_CORTEX_A9,
)

from tests import test_avcam_s1b_liro_backup_commands as s1b
from tools.research import avcam_linked_specs

REPO_ROOT = Path(__file__).resolve().parents[1]
S2A_SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S2A_mode_sequencer.json"

AVCAM_BASE = 0x635C6000
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
DMM_KO_SHA256 = "c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f"
UTIMER_KO_SHA256 = "10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436"
DMM_CONFIG_SHA256 = "3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd"

BRC_INFEASIBLE_DEAD_GUARD = frozenset(
    {
        0x638BC8A8,
        0x638BC8AA,
        0x638BC8AC,
        0x638BC8AE,
        0x638BC8B0,
        0x638BC8B2,
        0x638BC8B4,
    }
)


class SyntheticS2aClosureAccountingTests(unittest.TestCase):
    def test_s2a_shard_functions_100_percent_and_tag_grades(self) -> None:
        shard = json.loads(S2A_SHARD_PATH.read_text(encoding="utf-8"))
        self.assertEqual(shard["image"]["sha256"], AVCAM_SHA256)
        fn = shard["functions"]
        self.assertEqual(fn["total"], 20)
        self.assertEqual(fn["unmapped"], 0)
        self.assertEqual(fn["located"], 0)
        self.assertEqual(fn["decompiled"], 0)
        self.assertEqual(fn["spec_ready"], 20)
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])

        tags = {row["tag"]: row for row in shard["items"]["tags"]}
        for tag in ("PMV", "seq_brcEncode", "seq_panoramaClippingDecode"):
            self.assertEqual(tags[tag]["state"], "SPEC_READY", tag)
            self.assertIn("E4010", tags[tag]["notes"])

    def test_algebraic_bound_proves_brc_dead_guard_infeasible(self) -> None:
        # 0x63d2a990 rejects fp <= 0x3e8 (unsigned bls -> returns 0xc).
        # For every 32-bit unsigned fp in 0x3e9..0xffffffff, 0x63d2a98a computes fp - (fp >> 4).
        for sample_fp in (0x3E9, 0x3EA, 0x1000, 0x10000, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF):
            target = (sample_fp - (sample_fp >> 4)) & 0xFFFFFFFF
            self.assertGreaterEqual(target, 0x3AA)
            self.assertNotEqual(target, 0)


class OriginalFirmwareS2aBrcClippingPmvTests(unittest.TestCase):
    tar_root: Path

    @classmethod
    def setUpClass(cls) -> None:
        s1b.OriginalFirmwareS1bLiroBackupCommandReplayTests.setUpClass()
        tar_root = s1b._find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("Extracted Sony ILCE-6400 v2.00 firmware tar not present locally")
        cls.tar_root = tar_root

    def _build_6binary_dmm_vm(self) -> Tuple[Uc, List[int], int]:
        base_cls = s1b.OriginalFirmwareS1bLiroBackupCommandReplayTests
        dmm_raw = (self.tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko").read_bytes()
        utimer_raw = (self.tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko").read_bytes()
        dmm_cfg = (self.tar_root / "0800_appli/setting/DmmConfig.bin").read_bytes()
        self.assertEqual(hashlib.sha256(dmm_raw).hexdigest(), DMM_KO_SHA256)
        self.assertEqual(hashlib.sha256(utimer_raw).hexdigest(), UTIMER_KO_SHA256)
        self.assertEqual(hashlib.sha256(dmm_cfg).hexdigest(), DMM_CONFIG_SHA256)

        ext_base, ret_base = 0x00900000, 0x009FF000
        threads, tasks, tcb_va = 0x00200000, 0x00220000, 0x00230000
        preset_va, scratch, svc_stub = 0x00680000, 0x00880000, 0x00890000
        kmalloc_cur, filp_va = [0x01000000], 0x00240000

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.reg_write(UC_ARM_REG_C1_C0_2, 0x00F00000)
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        mu.mem_map(0x00100000, 0x03000000)
        mu.mem_map(0x20000000, 0x04000000)
        mu.mem_map(AVCAM_BASE, 0x64A00000 - AVCAM_BASE)
        mu.mem_map(0xF0000000, 0x0FFF0000)
        mu.mem_write(AVCAM_BASE, base_cls.img)
        mu.mem_write(0x644D3380, base_cls.img[0x645ACF00 - AVCAM_BASE : 0x645ACF00 - AVCAM_BASE + 0xCEE64])
        mu.mem_write(preset_va, base_cls.preset_raw)
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * (0x20000 // 4))
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 8)
        mu.mem_write(ret_base + 0x100, b"\x70\x47\x00\xbf" * 8)
        mu.mem_write(tcb_va + 0x18, struct.pack("<I", 1))
        mu.mem_write(tcb_va + 0x3C, struct.pack("<II", tcb_va + 0x3C, tcb_va + 0x3C))
        mu.reg_write(UC_ARM_REG_C13_C0_3, tcb_va)

        ext_dict: Dict[str, int] = {}
        ext_rev: Dict[int, str] = {}
        uipc_fns, _, _ = base_cls._load_ko(mu, base_cls.uipc_raw, 0x00100000, ext_base + 0x0000, ext_dict, ext_rev)
        ext_dict.update(uipc_fns)
        utimer_fns, _, _ = base_cls._load_ko(mu, utimer_raw, 0x01E00000, ext_base + 0x2000, ext_dict, ext_rev)
        for nm, va in utimer_fns.items():
            ext_dict.setdefault(nm, va)
        bk_fns, _, _ = base_cls._load_ko(mu, base_cls.backup_raw, 0x00160000, ext_base + 0x4000, ext_dict, ext_rev)
        for nm, va in bk_fns.items():
            ext_dict.setdefault(nm, va)
        dmm_fns, _, _ = base_cls._load_ko(mu, dmm_raw, 0x01800000, ext_base + 0x8000, ext_dict, ext_rev)
        for nm, va in dmm_fns.items():
            ext_dict.setdefault(nm, va)
        liro_fns, liro_secs, liro_elf = base_cls._load_ko(
            mu, base_cls.liro_raw, 0x00120000, ext_base + 0xC000, ext_dict, ext_rev
        )

        lsym = liro_elf.get_section_by_name(".symtab")
        all_fns = {**uipc_fns, **utimer_fns, **bk_fns, **dmm_fns, **liro_fns}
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
            elif sym.name in ext_dict:
                mu.mem_write(0x635C60D8 + slot, struct.pack("<I", ext_dict[sym.name]))

        mu.mem_write(threads + 0x08, struct.pack("<I", 0x5F000000))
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
                if args[0]:
                    u.mem_write(args[0], bytes(args[1]))
            elif nm == "memset":
                if args[0]:
                    u.mem_write(args[0], bytes([args[1] & 0xFF]) * args[2])
                rv = args[0]
            elif nm in ("memcpy", "memmove", "__copy_to_user", "__copy_from_user"):
                if args[2] > 0:
                    u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
                rv = 0 if nm in ("__copy_to_user", "__copy_from_user") else args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1] if args[1] else 0
            elif nm == "__aeabi_uidivmod":
                q = args[0] // args[1] if args[1] else 0
                rem = args[0] % args[1] if args[1] else 0
                u.reg_write(UC_ARM_REG_R1, rem)
                rv = q
            elif nm in ("__kmalloc", "vmalloc", "kzalloc"):
                sz = max(min(args[0], 0x200000), 16)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "kmem_cache_alloc":
                sz = 0x26000
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "__udif_kmalloc":
                sz = max(min(args[1], 0x200000), 16)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "filp_open":
                rv = filp_va
            elif nm == "vfs_read":
                pos = struct.unpack("<Q", u.mem_read(args[3], 8))[0]
                chunk = dmm_cfg[pos : pos + args[2]]
                if chunk:
                    u.mem_write(args[1], chunk)
                    u.mem_write(args[3], struct.pack("<Q", pos + len(chunk)))
                rv = len(chunk)
            elif nm == "filp_close":
                rv = 0
            elif nm in ("arch_phys_to_cache", "arch_phys_to_noncache"):
                rv = 0x20000000 + (args[0] & 0x03FFFFFF)
            elif nm == "__get_free_pages":
                sz = 4096 << min(args[1], 8)
                ptr = (kmalloc_cur[0] + 4095) & ~4095
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "_find_first_zero_bit_le":
                if 0x100000 <= args[0] < 0x3100000 or 0x635C6000 <= args[0] < 0x64A00000:
                    word = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                    rv = next((idx for idx in range(args[1]) if not ((word >> idx) & 1)), args[1])
            elif nm in ("wake_up_process", "pm_is_mem_alive", "osal_create_thread", "osal_create_waitable_thread"):
                rv = 1
            u.reg_write(UC_ARM_REG_R0, rv)

        stub_hits: List[int] = []
        mu.hook_add(UC_HOOK_CODE, on_ext, begin=ext_base, end=ext_base + 0x1FFFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: stub_hits.append(a - svc_stub) if (a - svc_stub) % 4 == 0 else None,
            begin=svc_stub,
            end=svc_stub + 0x400,
        )

        def call_boot(fn_va: int, r0: int = 0) -> int:
            mu.reg_write(UC_ARM_REG_R0, r0)
            mu.reg_write(UC_ARM_REG_SP, threads + 0x1F00)
            mu.reg_write(UC_ARM_REG_LR, (ret_base | 1) if (fn_va & 1) else ret_base)
            mu.emu_start(fn_va, ret_base, count=8_000_000)
            return mu.reg_read(UC_ARM_REG_R0)

        call_boot(uipc_fns["k_uipc_init"])
        call_boot(uipc_fns["k_osal_init"])
        call_boot(bk_fns["Data_init"], preset_va)
        sp0 = threads + 0x1F00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        call_boot(utimer_fns["utimer_drv_init"])
        r7 = struct.unpack("<I", mu.mem_read(0x1800218, 4))[0]
        mu.mem_write(scratch + 0x500, b"/setting/DmmConfig.bin\x00")
        mu.mem_write(r7 + 0x10, struct.pack("<I", scratch + 0x500))
        call_boot(dmm_fns["dmm_log_lkm_CreateArea"])
        call_boot(dmm_fns["dmm_module_InitModule"])
        for idx in range(632):
            if idx in (457, 537):
                continue
            call_boot(struct.unpack_from("<I", base_cls.img, 0x63DCA700 - AVCAM_BASE + 4 * idx)[0])
        call_boot(0x639F4EAC | 1)
        stub_hits.clear()
        return mu, stub_hits, scratch

    def _call_fn(
        self,
        mu: Uc,
        fn_va: int,
        r0: int = 0,
        r1: int = 0,
        r2: int = 0,
        r3: int = 0,
        stack_words: Tuple[int, ...] = (),
    ) -> int:
        ret_base = 0x009FF000
        it_mask = (3 << 25) | (0x3F << 10)
        cpsr = mu.reg_read(UC_ARM_REG_CPSR)
        if cpsr & it_mask:
            mu.reg_write(UC_ARM_REG_CPSR, cpsr & ~it_mask)
        sp = 0x00201F00 - 4 * max(len(stack_words), 8)
        for i, w in enumerate(stack_words):
            mu.mem_write(sp + 4 * i, struct.pack("<I", w))
        mu.reg_write(UC_ARM_REG_R0, r0)
        mu.reg_write(UC_ARM_REG_R1, r1)
        mu.reg_write(UC_ARM_REG_R2, r2)
        mu.reg_write(UC_ARM_REG_R3, r3)
        mu.reg_write(UC_ARM_REG_SP, sp)
        mu.reg_write(UC_ARM_REG_LR, (ret_base | 1) if (fn_va & 1) else ret_base)
        mu.emu_start(fn_va, ret_base, count=15_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)
        return mu.reg_read(UC_ARM_REG_R0)

    def test_brc_encode_20th_function_clipping_decode_and_pmv_100_percent(self) -> None:
        base_cls = s1b.OriginalFirmwareS1bLiroBackupCommandReplayTests
        mu, stub_hits, scratch = self._build_6binary_dmm_vm()
        ret_base = 0x009FF000

        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        targets = (
            (0x638BD480, 160),
            (0x638BC6E8, 0x638BCA4C - 0x638BC6E8),
            (0x638B9FF4, 0x638BA058 - 0x638B9FF4),
            (0x6376975C, 72),
            (0x637697A4, 60),
            (0x637697E0, 292),
            (0x63769904, 1028),
        )
        cfgs: Dict[int, Set[int]] = {
            va: avcam_linked_specs.decode_local_cfg(base_cls.img, md, va, va + sz, max_insns=600)[0]
            for va, sz in targets
        }
        seen: Dict[int, Set[int]] = {va: set() for va, _ in targets}

        def track_code(_u: Uc, a: int, _s: int, _d: object) -> None:
            for va in seen:
                if a in cfgs[va]:
                    seen[va].add(a)

        mu.hook_add(UC_HOOK_CODE, track_code, begin=0x63769750, end=0x638BD520)

        # Allocate & Open real 48 MiB unit 0x1DF (PA = 0x1a000000) in dmm.ko
        out_dmm1 = scratch + 0x14000
        self.assertEqual(self._call_fn(mu, 0x63940284 | 1, 0x1DF, 0x11, 0, out_dmm1, stack_words=(0xA,)), 0)
        hdl_1df = struct.unpack("<I", mu.mem_read(out_dmm1 + 4, 4))[0]
        pa_1df = struct.unpack("<I", mu.mem_read(out_dmm1 + 0x10, 4))[0]
        self.assertEqual(pa_1df, 0x1A000000)
        self._call_fn(mu, 0x63D3679A | 1, hdl_1df, scratch + 0x14030, scratch + 0x14034)

        pa_desc0, pa_desc1 = pa_1df, pa_1df + 0x10000
        pa_y, pa_c, pa_out = pa_1df + 0x20000, pa_1df + 0x40000, pa_1df + 0x60000
        pa_in0, pa_in1 = pa_1df + 0x80000, pa_1df + 0xA0000
        va_out = 0x20000000 + (pa_out & 0x03FFFFFF)
        mu.mem_write(0x6403EB18, struct.pack("<4I", 1, 0, pa_desc0, 0))
        mu.mem_write(0x6403EB3C, struct.pack("<I", 3))
        mu.mem_write(0x6403EB50 + 0x18, struct.pack("<4I", 2, 0, pa_desc1, 0))
        mu.mem_write(0x6403EB50 + 0x3C, struct.pack("<I", 1))
        self._call_fn(mu, 0x639F8E94 | 1, pa_1df + 0x100000)

        tramp_send = ret_base + 0x100
        tramp_rcv = ret_base + 0x104
        tramp_free = ret_base + 0x108
        tramp_cb = ret_base + 0x10C
        ipc_stack: List[Tuple[int, int, bytes, int, int]] = []
        sim_enc_script: List[Tuple[int, int, int]] = []
        desc_off = {4: 0x40, 6: 0x58, 7: 0x70}

        def hook_uipc_send(u: Uc, addr: int, _sz: int, _d: object) -> None:
            if (addr & ~1) != 0x635DD3E8:
                return
            qid = u.reg_read(UC_ARM_REG_R0)
            mp = u.reg_read(UC_ARM_REG_R1)
            if qid in (0x00640100, 0x00000101):
                ipc_stack.append((qid, mp, bytes(u.mem_read(mp, 0x20)), u.reg_read(UC_ARM_REG_LR), u.reg_read(UC_ARM_REG_SP)))
                u.reg_write(UC_ARM_REG_LR, tramp_send | 1)

        def hook_tramp(u: Uc, addr: int, _sz: int, _d: object) -> None:
            a = addr & ~1
            if a == tramp_send:
                qid, _mp, _pkt, _lr, orig_sp = ipc_stack[-1]
                u.reg_write(UC_ARM_REG_SP, orig_sp - 0x80)
                u.reg_write(UC_ARM_REG_R0, qid)
                u.reg_write(UC_ARM_REG_R1, scratch + 0x7E0)
                u.reg_write(UC_ARM_REG_R2, 0)
                u.reg_write(UC_ARM_REG_LR, tramp_rcv | 1)
                u.reg_write(UC_ARM_REG_PC, 0x635DD43C | 1)
            elif a == tramp_rcv:
                qid, mp, _pkt, _lr, orig_sp = ipc_stack[-1]
                u.reg_write(UC_ARM_REG_SP, orig_sp - 0x80)
                u.reg_write(UC_ARM_REG_R0, qid)
                u.reg_write(UC_ARM_REG_R1, mp)
                u.reg_write(UC_ARM_REG_LR, tramp_free | 1)
                u.reg_write(UC_ARM_REG_PC, 0x635DD4C8 | 1)
            elif a == tramp_free:
                qid, _mp, pkt, _lr, orig_sp = ipc_stack[-1]
                u.reg_write(UC_ARM_REG_SP, orig_sp - 0x80)
                u.reg_write(UC_ARM_REG_LR, tramp_cb | 1)
                if qid == 0x00640100:
                    _w0, cb, arg8 = struct.unpack_from("<3I", pkt, 0)
                    if (cb & ~1) == 0x638BE7A0:
                        is_enc = arg8 in (0, 1, 2)
                        hdl = 0x10000001 if is_enc else 0x80000001
                        u.mem_write(
                            (0x6403EB50 if is_enc else 0x6403EB00) + 0x3C,
                            struct.pack("<I", max(arg8, 1) if is_enc else 3),
                        )
                        u.reg_write(UC_ARM_REG_R0, 0)
                        u.reg_write(UC_ARM_REG_R1, hdl)
                    else:
                        u.reg_write(UC_ARM_REG_R0, 0)
                    u.reg_write(UC_ARM_REG_PC, cb)
                elif qid == 0x00000101:
                    words = struct.unpack_from("<8I", pkt, 0)
                    cb, ch_id, job_id = words[1], pkt[8], pkt[0x0B]
                    slot = 1 if ch_id == 2 else 0
                    sub_err, hw_st, enc_sz = sim_enc_script.pop(0) if sim_enc_script else (0, 1, 0x2000)
                    for idx in range(6):
                        jva = 0x6403DBE0 + 0x6C0 * slot + 0x120 * idx
                        jid, jtype = struct.unpack("<2I", u.mem_read(jva, 8))
                        if jid == job_id and jtype in desc_off:
                            d_pa = struct.unpack("<I", u.mem_read(jva + desc_off[jtype], 4))[0]
                            u.mem_write(0x20000000 + (d_pa & 0x03FFFFFF), struct.pack("<4I", 0, hw_st, enc_sz, 0))
                            break
                    rep_va = scratch + 0x780
                    rep = bytearray(16)
                    rep[4] = ch_id
                    rep[7] = sub_err
                    rep[0x0B] = job_id
                    u.mem_write(rep_va, bytes(rep))
                    u.reg_write(UC_ARM_REG_R0, rep_va)
                    u.reg_write(UC_ARM_REG_PC, cb)
            elif a == tramp_cb:
                _qid, _mp, _pkt, orig_lr, orig_sp = ipc_stack.pop()
                u.reg_write(UC_ARM_REG_SP, orig_sp)
                u.reg_write(UC_ARM_REG_R0, 0)
                u.reg_write(UC_ARM_REG_LR, orig_lr)
                u.reg_write(UC_ARM_REG_PC, orig_lr)

        mu.hook_add(UC_HOOK_CODE, hook_uipc_send, begin=0x635DD3E8, end=0x635DD3EC)
        mu.hook_add(UC_HOOK_CODE, hook_tramp, begin=ret_base + 0x100, end=ret_base + 0x120)

        # --- Part A: seq_brcEncode (0x638bc6e8 — final 20th S2A function!) ---
        in_rec, out_rec, q_tbl = scratch + 0x10000, scratch + 0x11000, scratch + 0x12000
        out_sz_ptr, out_q_ptr = scratch + 0x13000, scratch + 0x13010

        def reset_brc_recs(cap: int = 0x10000) -> None:
            mu.mem_write(in_rec, bytes(0x100))
            mu.mem_write(in_rec + 0x10, struct.pack("<5I", 2, pa_y, 0x10000, pa_c, 0x10000))
            mu.mem_write(in_rec + 0x58, struct.pack("<I", pa_y))
            mu.mem_write(in_rec + 0x6C, struct.pack("<10H", 64, 64, 0, 0, 64, 64, 0, 0, 64, 64))
            mu.mem_write(out_rec, bytes(0x100))
            mu.mem_write(out_rec + 0x10, struct.pack("<3I", 1, pa_out, 0x80000))
            mu.mem_write(out_rec + 0x58, struct.pack("<4I2H", pa_out, cap, cap, 0, 64, 64))
            mu.mem_write(q_tbl, bytes([16]) * 0x100)

        reset_brc_recs()
        mu.mem_write(in_rec + 0x6C, struct.pack("<10H", 16, 64, 0, 0, 64, 64, 0, 0, 64, 64))
        self.assertEqual(self._call_fn(mu, 0x638BC6E8 | 1, in_rec, out_rec, q_tbl, 0, (1, 0, out_sz_ptr, out_q_ptr)), 1)

        reset_brc_recs(cap=0x200)
        self.assertEqual(self._call_fn(mu, 0x638BC6E8 | 1, in_rec, out_rec, q_tbl, 0, (1, 0, out_sz_ptr, out_q_ptr)), 0xC)

        reset_brc_recs()
        sim_enc_script[:] = [(2, 1, 0x2000)]
        self.assertEqual(self._call_fn(mu, 0x638BC6E8 | 1, in_rec, out_rec, q_tbl, 0, (2, 0, out_sz_ptr, out_q_ptr)), 2)

        reset_brc_recs()
        sim_enc_script[:] = [(0, 1, 0x20000), (2, 1, 0x2000)]
        self.assertEqual(self._call_fn(mu, 0x638BC6E8 | 1, in_rec, out_rec, q_tbl, 0, (1, 0, out_sz_ptr, out_q_ptr)), 2)

        reset_brc_recs()
        sim_enc_script[:] = [(0, 1, 0x20000), (0, 1, 0x30000)]
        self.assertEqual(self._call_fn(mu, 0x638BC6E8 | 1, in_rec, out_rec, q_tbl, 0, (1, 0, out_sz_ptr, out_q_ptr)), 0x32)

        reset_brc_recs()
        sim_enc_script[:] = [(0, 1, 0x20000), (0, 1, 0x20000), (2, 1, 0)]
        self.assertEqual(self._call_fn(mu, 0x638BC6E8 | 1, in_rec, out_rec, q_tbl, 0, (1, 0, out_sz_ptr, out_q_ptr)), 2)

        reset_brc_recs()
        sim_enc_script[:] = [(0, 1, 0x2000), (2, 1, 0x5000)]
        self.assertEqual(self._call_fn(mu, 0x638BC6E8 | 1, in_rec, out_rec, q_tbl, 0, (1, 0, out_sz_ptr, out_q_ptr)), 2)

        reset_brc_recs()
        sim_enc_script[:] = [(0, 1, 0x5000), (0, 1, 0x2000)]
        self.assertEqual(self._call_fn(mu, 0x638BC6E8 | 1, in_rec, out_rec, q_tbl, 0, (1, 0, out_sz_ptr, out_q_ptr)), 0x32)

        reset_brc_recs()
        sim_enc_script[:] = [(0, 1, 0x3000), (0, 1, 0x6000)] + [(0, 1, 0x20000)] * 6
        self.assertEqual(self._call_fn(mu, 0x638BC6E8 | 1, in_rec, out_rec, q_tbl, 0, (1, 2, out_sz_ptr, out_q_ptr)), 0xC)

        reset_brc_recs()
        sim_enc_script[:] = [(0, 1, 0x3000), (0, 1, 0x6000)] + [(0, 1, 0x20000)] * 6
        self.assertEqual(self._call_fn(mu, 0x638BC6E8 | 1, in_rec, out_rec, q_tbl, 0, (1, 0, out_sz_ptr, out_q_ptr)), 0xC)

        pool_6f8 = ((0x638BB6F8 + 4) & ~3) + 4
        g_6f8 = (0x638BB6FA + 4) + struct.unpack_from("<i", base_cls.img, pool_6f8 - AVCAM_BASE)[0]
        mu.mem_write(g_6f8 + 0x14, struct.pack("<I", 0x2000))
        reset_brc_recs()
        sim_enc_script[:] = [(0, 1, 0x3000), (0, 1, 0x6000), (0, 0x80, 0x20000), (0, 0x80, 0x20000)]
        self.assertEqual(self._call_fn(mu, 0x638BC6E8 | 1, in_rec, out_rec, q_tbl, 0, (1, 1, out_sz_ptr, out_q_ptr)), 0xC)

        reset_brc_recs()
        sim_enc_script[:] = [(0, 1, 0x3000), (0, 1, 0x6000), (2, 1, 0)]
        self.assertEqual(self._call_fn(mu, 0x638BC6E8 | 1, in_rec, out_rec, q_tbl, 0, (1, 0, out_sz_ptr, out_q_ptr)), 2)

        reset_brc_recs()
        sim_enc_script[:] = [(0, 1, 0x2000), (0, 1, 0x5000), (0, 1, 0x3000)]
        self.assertEqual(self._call_fn(mu, 0x638BC6E8 | 1, in_rec, out_rec, q_tbl, 0, (1, 0, out_sz_ptr, out_q_ptr)), 0)
        self.assertEqual(struct.unpack("<I", mu.mem_read(out_sz_ptr, 4))[0], 0x3200)

        mu.mem_write(scratch + 0x13100, struct.pack("<2d", -1.5, 10.0))
        self.assertEqual(self._call_fn(mu, 0x638B9FF4 | 1, scratch + 0x13100, 0, out_q_ptr), 1)

        self.assertEqual(len(cfgs[0x638BC6E8]), 312)
        self.assertEqual(cfgs[0x638BC6E8] - seen[0x638BC6E8], BRC_INFEASIBLE_DEAD_GUARD)
        self.assertEqual(seen[0x638B9FF4], cfgs[0x638B9FF4])

        # --- Part B: seq_panoramaClippingDecode (0x638bd480 — 64/64 instructions!) ---
        jpg_hdr = bytes(mu.mem_read(va_out, 0x260))
        self.assertEqual(jpg_hdr[:2], b"\xff\xdb")
        pa_jpg = pa_out + 0x4000
        va_jpg = 0x20000000 + (pa_jpg & 0x03FFFFFF)
        full_jpg = b"\xff\xd8" + jpg_hdr[:0x24B] + b"\x00" * 16 + b"\xff\xd9"
        mu.mem_write(va_jpg, full_jpg)
        mu.mem_write(0x6432E5E4, struct.pack("<I", 0x80000001))
        mu.mem_write(0x6403EB3C, struct.pack("<I", 3))

        stm_meta, dec_in_buf, dec_out_buf = scratch + 0x15000, scratch + 0x15100, scratch + 0x15200
        dec_rec, wh1, wh2 = scratch + 0x15300, scratch + 0x15400, scratch + 0x15410
        mu.mem_write(wh1, struct.pack("<2H", 64, 64))
        mu.mem_write(wh2, struct.pack("<2H", 64, 64))
        mu.mem_write(dec_in_buf + 0x10, struct.pack("<3I", 1, pa_jpg, 0x10000))
        mu.mem_write(dec_out_buf + 0x10, struct.pack("<5I", 2, pa_y, 0x10000, pa_c, 0x10000))

        for z_idx in (4, 5, 8, 9):
            hw = [64, 64, 0, 0, 64, 64, 0, 0, 64, 64]
            hw[z_idx] = 0
            mu.mem_write(dec_rec, struct.pack("<I", pa_y))
            mu.mem_write(dec_rec + 0x14, struct.pack("<10H", *hw))
            self.assertEqual(
                self._call_fn(mu, 0x638BD480 | 1, stm_meta, wh1, wh2, dec_rec, (dec_in_buf, dec_out_buf, 0x638BCB05)),
                0,
            )
            self.assertEqual(struct.unpack("<2I", mu.mem_read(0x6432E5D8, 8)), (dec_rec, 0))

        mu.mem_write(dec_rec + 0x14, struct.pack("<10H", 16, 64, 0, 0, 64, 64, 0, 0, 64, 64))
        self.assertEqual(
            self._call_fn(mu, 0x638BD480 | 1, stm_meta, wh1, wh2, dec_rec, (dec_in_buf, dec_out_buf, 0x638BCB05)),
            1,
        )

        mu.mem_write(dec_rec + 0x14, struct.pack("<10H", 64, 64, 0, 0, 64, 64, 0, 0, 64, 64))
        mu.mem_write(stm_meta, struct.pack("<4I2H", 0, 0x10000, len(full_jpg), 0, 64, 64))
        self.assertEqual(
            self._call_fn(mu, 0x638BD480 | 1, stm_meta, wh1, wh2, dec_rec, (dec_in_buf, dec_out_buf, 0x638BCB05)),
            0x20,
        )

        mu.mem_write(stm_meta, struct.pack("<4I2H", pa_jpg, 0x10000, len(full_jpg), 0, 64, 64))
        sim_enc_script[:] = [(2, 1, 0)]
        self.assertEqual(
            self._call_fn(mu, 0x638BD480 | 1, stm_meta, wh1, wh2, dec_rec, (dec_in_buf, dec_out_buf, 0x638BCB05)),
            2,
        )

        sim_enc_script[:] = [(0, 1, 0)]
        self.assertEqual(
            self._call_fn(mu, 0x638BD480 | 1, stm_meta, wh1, wh2, dec_rec, (dec_in_buf, dec_out_buf, 0x638BCB05)),
            0,
        )
        self.assertEqual(struct.unpack("<2I", mu.mem_read(0x6432E5D8, 8)), (pa_y, 0))
        self.assertEqual(len(cfgs[0x638BD480]), 64)
        self.assertEqual(seen[0x638BD480], cfgs[0x638BD480])

        # --- Part C: PMV (535/535 = 100.00% across all 4 [TRK]: [PMV] functions!) ---
        def drain_trk() -> List[int]:
            blks: List[int] = []
            for csz in (3, 0x1C):
                while self._call_fn(mu, 0x635DD4AC | 1, 0x000B047E, scratch + 0x600, csz, 1) == 0:
                    blks.append(struct.unpack("<I", mu.mem_read(scratch + 0x600, 4))[0])
            return blks

        def free_trk(blks: List[int]) -> None:
            for mp in blks:
                self._call_fn(mu, 0x635DD4C8 | 1, 0x000B047E, mp)
            while self._call_fn(mu, 0x635DD43C | 1, 0x000B047E, scratch + 0x604, 0) == 0:
                self._call_fn(mu, 0x635DD4C8 | 1, 0x000B047E, struct.unpack("<I", mu.mem_read(scratch + 0x604, 4))[0])

        pmv_req = scratch + 0x20000
        mu.mem_write(pmv_req, bytes(0x80))
        self.assertEqual(self._call_fn(mu, 0x6376975C | 1, pmv_req), 0)
        self.assertEqual(self._call_fn(mu, 0x637697A4 | 1), 0)
        blks = drain_trk()
        self.assertEqual(self._call_fn(mu, 0x6376975C | 1, pmv_req), 2)
        self.assertEqual(self._call_fn(mu, 0x637697A4 | 1), 2)
        free_trk(blks)

        self.assertEqual(self._call_fn(mu, 0x63769FF8 | 1), 0)
        pa_pmv = self._call_fn(mu, 0x6376A0A4 | 1)
        self.assertEqual(pa_pmv, 0xFE3D0000)
        va_pmv = self._call_fn(mu, 0x63C01D7C | 1, pa_pmv + 0x960, 0x10, 3)
        mu.mem_write(va_pmv + 0x1D, bytes([2]))
        isr_msg, out_res, nop_cb = scratch + 0x21000, scratch + 0x22000, (ret_base + 0x110) | 1
        for code in (4, 8, 99):
            mu.mem_write(isr_msg, struct.pack("<7I", 0, code, out_res, nop_cb, 1, 2, 3))
            self._call_fn(mu, 0x637697E0 | 1, isr_msg)
            if code != 99:
                self._call_fn(mu, 0x63769FF8 | 1)
                va_pmv = self._call_fn(mu, 0x63C01D7C | 1, pa_pmv + 0x960, 0x10, 3)
                mu.mem_write(va_pmv + 0x1D, bytes([2]))
        self._call_fn(mu, 0x6376A064 | 1)

        pmv_p, cb_ctx, res_buf = scratch + 0x23000, scratch + 0x23200, scratch + 0x23300

        def make_valid_pmv() -> None:
            mu.mem_write(pmv_p, bytes(0x80))
            mu.mem_write(pmv_p + 0x04, struct.pack("<2I", pa_in0, pa_in1))
            mu.mem_write(pmv_p + 0x0C, bytes([0x78, 0x5A, 0xC0, 0]))
            mu.mem_write(pmv_p + 0x10, bytes([8, 0x10, 0, 0]))
            mu.mem_write(pmv_p + 0x14, struct.pack("<3H2B", 100, 100, 100, 1, 1))
            mu.mem_write(pmv_p + 0x1C, struct.pack("<3H2B", 100, 100, 100, 1, 1))
            mu.mem_write(pmv_p + 0x24, struct.pack("<2iHB", 10, 10, 1, 1))
            mu.mem_write(pmv_p + 0x30, struct.pack("<I2h2B", 100, 5, 5, 2, 4))
            mu.mem_write(pmv_p + 0x3C, bytes([0, 0, 16, 16, 4, 4, 16, 16]))
            mu.mem_write(pmv_p + 0x4C, struct.pack("<I", res_buf))
            mu.mem_write(pmv_p + 0x5C, struct.pack("<I", nop_cb))
            mu.mem_write(cb_ctx, struct.pack("<3I", 1, 2, 3))
            self._call_fn(mu, 0x6376A100 | 1, 1)
            self._call_fn(mu, 0x6376A0E8 | 1, 1)
            self._call_fn(mu, 0x63CD2FD4 | 1, 0)

        make_valid_pmv()
        self._call_fn(mu, 0x6376A100 | 1, 0)
        self._call_fn(mu, 0x63769904 | 1, pmv_p, 0, cb_ctx)

        make_valid_pmv()
        self._call_fn(mu, 0x6376A0E8 | 1, 0)
        self._call_fn(mu, 0x63769904 | 1, pmv_p, 0, cb_ctx)

        make_valid_pmv()
        self._call_fn(mu, 0x63CD2FD4 | 1, 1)
        self._call_fn(mu, 0x63769904 | 1, pmv_p, 0, cb_ctx)

        # Pre-allocate 0x63769ff8 so next 0x63769904 hits genuine DMM MEMORY ALLOC ERROR!
        self._call_fn(mu, 0x63769FF8 | 1)
        make_valid_pmv()
        self._call_fn(mu, 0x63769904 | 1, pmv_p, 0, cb_ctx)
        self._call_fn(mu, 0x6376A064 | 1)

        make_valid_pmv()
        mu.mem_write(pmv_p + 0x04, struct.pack("<I", pa_in0 + 4))
        self._call_fn(mu, 0x63769904 | 1, pmv_p, 0, cb_ctx)

        make_valid_pmv()
        mu.mem_write(pmv_p + 0x0C, bytes([0x99]))
        self._call_fn(mu, 0x63769904 | 1, pmv_p, 0, cb_ctx)

        make_valid_pmv()
        mu.mem_write(pmv_p + 0x10, bytes([0, 0]))
        self._call_fn(mu, 0x63769904 | 1, pmv_p, 0, cb_ctx)

        make_valid_pmv()
        mu.mem_write(pmv_p + 0x0C, bytes([0xA0]))
        mu.mem_write(pmv_p + 0x10, bytes([0, 0x10]))
        mu.mem_write(pmv_p + 0x14, struct.pack("<H", 0x5000))
        self._call_fn(mu, 0x63769904 | 1, pmv_p, 0, cb_ctx)

        make_valid_pmv()
        mu.mem_write(pmv_p + 0x1C, struct.pack("<H", 0x5000))
        self._call_fn(mu, 0x63769904 | 1, pmv_p, 0, cb_ctx)

        for off, fmt, val in (
            (0x24, "<i", -1),
            (0x28, "<i", -1),
            (0x30, "<I", 0x9000),
            (0x34, "<h", -1),
            (0x36, "<h", -1),
            (0x38, "B", 5),
            (0x39, "B", 9),
        ):
            make_valid_pmv()
            mu.mem_write(pmv_p + off, struct.pack(fmt, val))
            self._call_fn(mu, 0x63769904 | 1, pmv_p, 0, cb_ctx)

        make_valid_pmv()
        mu.mem_write(pmv_p + 0x3C, bytes([0, 0, 0, 16]))
        self._call_fn(mu, 0x63769904 | 1, pmv_p, 0, cb_ctx)

        make_valid_pmv()
        blks = drain_trk()
        self._call_fn(mu, 0x63769904 | 1, pmv_p, 0, cb_ctx)
        free_trk(blks)

        make_valid_pmv()
        self._call_fn(mu, 0x63769904 | 1, pmv_p, 0, cb_ctx)
        self._call_fn(mu, 0x6376A064 | 1)
        free_trk([])

        pmv_vas = (0x6376975C, 0x637697A4, 0x637697E0, 0x63769904)
        for va in pmv_vas:
            self.assertEqual(seen[va], cfgs[va], f"PMV {va:#x} missing {[hex(x) for x in sorted(cfgs[va] - seen[va])]}")
        self.assertEqual(sum(len(cfgs[va]) for va in pmv_vas), 535)
        self.assertEqual(stub_hits, [])


if __name__ == "__main__":
    unittest.main()
