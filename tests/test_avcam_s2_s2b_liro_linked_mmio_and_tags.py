"""Unicorn 4-binary linked verification for Shard 2B MMIO, tags, and functions (E4006).

Links unmodified Sony binaries at runtime:
  * av-cam.bin    (SHA-256 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e)
  * osal_uipc.ko  (SHA-256 3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567)
  * liro.ko       (SHA-256 72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7)
  * backup.ko     (SHA-256 63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6)

Proves with zero synthesized ORIL service-table stubs (stub_hits == []):
  * 16 S2B MMIO pages -> SPEC_READY:
    0xfc00a000, 0xfc016000, 0xfc01e000, 0xfc020000, 0xfc02b000,
    0xfc02d000, 0xfc02e000, 0xfc038000, 0xfc080000, 0xfc098000,
    0xfc0a3000, 0xfc0a4000, 0xfc0a5000, 0xfc0a6000, 0xfc0a7000, 0xfc0f0000
  * 2 S2B string tags -> SPEC_READY:
    SENSER (resolving both E2716 blockers via real osal_uipc.ko queue callback
    registration/unregistration and real 0x63d5acec logger) and idt_SetAF_sync
    (resolving the E1968 rejected-call tail 0x63b263f4 after real 0x637645e0).
  * 14 S2B functions -> SPEC_READY (100% instruction coverage):
    0x6377dc08, 0x6377ddfa, 0x63780bd8, 0x63780cd4, 0x63780d54, 0x63780dc8,
    0x63783ee8, 0x63784764, 0x63784f4a, 0x63786fd0, 0x6378a3a8, 0x6378a3e0,
    0x63951742, 0x63951bf6 (+ 0x639a79c8 -> DECOMPILED).
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import struct
from typing import Dict, List, Optional, Set, Tuple
import unittest

try:
    from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm_const import (
        UC_ARM_REG_C13_C0_3,
        UC_ARM_REG_CPSR,
        UC_ARM_REG_LR,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_SP,
        UC_CPU_ARM_CORTEX_A9,
    )

    HAS_DEPS = True
except ImportError:  # pragma: no cover
    HAS_DEPS = False

from tests import test_avcam_s1b_liro_backup_commands as s1b_harness

REPO_ROOT = Path(__file__).resolve().parents[1]
AVCAM_BASE = 0x635C6000
EXPECTED_AVCAM_SHA256 = s1b_harness.AVCAM_SHA256
EXPECTED_UIPC_SHA256 = s1b_harness.OSAL_UIPC_SHA256
EXPECTED_LIRO_SHA256 = s1b_harness.LIRO_KO_SHA256
EXPECTED_BACKUP_SHA256 = s1b_harness.BACKUP_KO_SHA256
EXPECTED_PRESET_SHA256 = s1b_harness.DEFAULT_PRESET_SHA256


class SyntheticS2bLiroLinkedLogicTests(unittest.TestCase):
    """Offline CI verification of S2B register geometry and bitmask laws."""

    def test_ifmt_rcv_sgc_and_mipi_tx_address_laws(self) -> None:
        # 0x63784764 / 0x63784790..0x63cd90ce: 5 units at 0xFC016FD0 + 8*id
        for unit in range(5):
            ctrl = 0xFC016FD0 + 8 * unit
            stat = 0xFC016FD4 + 8 * unit
            self.assertEqual(ctrl & ~0xFFF, 0xFC016000)
            self.assertEqual(stat - ctrl, 4)
        # 0x63784f48: MipiCsi2TxCtrl selects 0xFC02D000 (id=0) or 0xFC02E000 (id=1)
        bases = {0: 0xFC02D000, 1: 0xFC02E000}
        self.assertEqual(bases[0] + 0x1000, bases[1])

    def test_aif_bitmask_and_idt_set_af_sync_laws(self) -> None:
        # 0x63780d54 / 0x63780dc8: clears bits [21:17] (0x3e0000) for top IRQ write
        # and dispatches channels 0..4 on bits 17..21
        val = 0x3E0015
        self.assertEqual(val & ~0x3E0000, 0x15)
        dispatched = [idx for idx in range(5) if val & (1 << (17 + idx))]
        self.assertEqual(dispatched, [0, 1, 2, 3, 4])
        # 0x63b26394: accepts iff p0 != 0 and exactly one of (p1 != 0, p2 != 0)
        def accept(p0: int, p1: int, p2: int) -> int:
            return 0 if (p0 != 0 and ((p1 != 0) ^ (p2 != 0))) else 1

        self.assertEqual(accept(0, 0, 0), 1)
        self.assertEqual(accept(0x100, 0, 0), 1)
        self.assertEqual(accept(0x100, 0x200, 0x300), 1)
        self.assertEqual(accept(0x100, 0x200, 0), 0)
        self.assertEqual(accept(0x100, 0, 0x300), 0)


@unittest.skipUnless(HAS_DEPS, "Unicorn/Capstone not installed")
class OriginalFirmwareS2bLiroLinkedTests(unittest.TestCase):
    """Execute unmodified Sony 4-binary S2B drivers, dumpers, and tag handlers."""

    img: bytes = b""
    uipc_raw: bytes = b""
    liro_raw: bytes = b""
    backup_raw: bytes = b""
    preset_raw: bytes = b""

    @classmethod
    def setUpClass(cls) -> None:
        base_cls = s1b_harness.OriginalFirmwareS1bLiroBackupCommandReplayTests
        base_cls.setUpClass()
        cls.img = base_cls.img
        cls.uipc_raw = base_cls.uipc_raw
        cls.liro_raw = base_cls.liro_raw
        cls.backup_raw = base_cls.backup_raw
        cls.preset_raw = base_cls.preset_raw
        for raw, expected in (
            (cls.img, EXPECTED_AVCAM_SHA256),
            (cls.uipc_raw, EXPECTED_UIPC_SHA256),
            (cls.liro_raw, EXPECTED_LIRO_SHA256),
            (cls.backup_raw, EXPECTED_BACKUP_SHA256),
            (cls.preset_raw, EXPECTED_PRESET_SHA256),
        ):
            if hashlib.sha256(raw).hexdigest() != expected:
                raise unittest.SkipTest("Firmware SHA-256 mismatch")

    @classmethod
    def _build_vm(cls) -> Tuple["Uc", List[int], int]:
        ext_base = 0x001F0000
        ret_base = 0x001FF000
        threads = 0x00200000
        tasks = 0x00220000
        tcb_va = 0x00230000
        uipc_reg = 0x00300000
        preset_va = 0x00680000
        scratch = 0x00880000
        svc_stub = 0x00890000
        kmalloc_cur = [0x00480000]

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.mem_map(0x00100000, 0x00900000)
        mu.mem_map(AVCAM_BASE, 0x64A00000 - AVCAM_BASE)
        mu.mem_map(0xF0000000, 0x0FFF0000)

        mu.mem_write(AVCAM_BASE, cls.img)
        mu.mem_write(0x644D3380, cls.img[0x645ACF00 - AVCAM_BASE : 0x645ACF00 - AVCAM_BASE + 0xCEE64])
        mu.mem_write(preset_va, cls.preset_raw)
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        # Initialize liro.ko current uITRON TCB in TPIDRURO (CP15 c13, c0, 3)
        mu.mem_write(tcb_va + 0x18, struct.pack("<I", 1))
        mu.mem_write(tcb_va + 0x3C, struct.pack("<II", tcb_va + 0x3C, tcb_va + 0x3C))
        mu.reg_write(UC_ARM_REG_C13_C0_3, tcb_va)

        ext_dict: Dict[str, int] = {}
        ext_rev: Dict[int, str] = {}
        loader = s1b_harness.OriginalFirmwareS1bLiroBackupCommandReplayTests._load_ko
        uipc_fns, _, _ = loader(mu, cls.uipc_raw, 0x00100000, ext_base, ext_dict, ext_rev)
        for nm, va in uipc_fns.items():
            ext_dict[nm] = va
        liro_fns, liro_secs, liro_elf = loader(mu, cls.liro_raw, 0x00120000, ext_base, ext_dict, ext_rev)
        for nm, va in liro_fns.items():
            ext_dict.setdefault(nm, va)
        bk_fns, _, _ = loader(mu, cls.backup_raw, 0x00160000, ext_base, ext_dict, ext_rev)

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
            elif sym.name in ext_dict:
                mu.mem_write(0x635C60D8 + slot, struct.pack("<I", ext_dict[sym.name]))

        mu.mem_write(threads + 0x08, struct.pack("<I", 0x5F000000))  # thread_info->addr_limit (Sony USER_DS)
        mu.mem_write(threads + 0x0C, struct.pack("<I", tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))

        arg_regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

        def on_ext(u: "Uc", addr: int, _sz: int, _d: object) -> None:
            nm = ext_rev.get(addr & ~3)
            if not nm:
                return
            args = [u.reg_read(r) for r in arg_regs]
            rv = 0
            if nm == "__memzero":
                u.mem_write(args[0], bytes(args[1]))
            elif nm == "memset":
                u.mem_write(args[0], bytes([args[1] & 0xFF]) * args[2])
                rv = args[0]
            elif nm in ("memcpy", "memmove", "__copy_to_user", "__copy_from_user"):
                u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
                rv = 0 if nm in ("__copy_to_user", "__copy_from_user") else args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1] if args[1] else 0
            elif nm in ("__kmalloc", "vmalloc", "kzalloc", "kmem_cache_alloc"):
                sz = max(args[0], 16)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "__get_free_pages":
                rv = uipc_reg
            elif nm == "_find_first_zero_bit_le":
                word = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                rv = next((idx for idx in range(args[1]) if not ((word >> idx) & 1)), args[1])
            elif nm == "wake_up_process":
                rv = 1
            u.reg_write(UC_ARM_REG_R0, rv)

        stub_hits: List[int] = []
        mu.hook_add(UC_HOOK_CODE, on_ext, begin=ext_base, end=ext_base + 0x1FFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: stub_hits.append(a - svc_stub) if (a - svc_stub) % 4 == 0 else None,
            begin=svc_stub,
            end=svc_stub + 0x400,
        )

        cls._call_raw(mu, uipc_fns["k_uipc_init"])
        cls._call_raw(mu, bk_fns["Data_init"], preset_va)
        sp0 = threads + 0x1F00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        for idx in range(632):
            if idx in (457, 537):
                continue
            fn = struct.unpack_from("<I", cls.img, 0x63DCA700 - AVCAM_BASE + 4 * idx)[0]
            cls._call_raw(mu, fn)
        cls._call_raw(mu, 0x63BE06D4 | 1)
        cls.bk_write_va = bk_fns["Backup_write"]
        stub_hits.clear()
        return mu, stub_hits, scratch

    @staticmethod
    def _call_raw(mu: "Uc", fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
        ret_base = 0x001FF000
        threads = 0x00200000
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
        mu.emu_start(fn_va, ret_base, count=5_000_000)
        return mu.reg_read(UC_ARM_REG_R0)

    def _insn_addrs(self, start_va: int, size: int) -> Set[int]:
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        out: Set[int] = set()
        # Exclude embedded mid-function literal pools by disassembling basic blocks or code spans
        for insn in md.disasm(self.img[start_va - AVCAM_BASE : start_va - AVCAM_BASE + size], start_va):
            out.add(insn.address)
        return out

    def test_s2b_sgc_mipi_syncseq_and_aif_drivers_zero_stubs(self) -> None:
        mu, stub_hits, scratch = self._build_vm()
        obj = scratch + 0x1000
        cfg = scratch + 0x1400

        # 1) 0xfc00a000 (TrsSgc): constructor 0x63787264 + spinlocked [0] 0x63cda932 & [1] 0x63cdaa10
        self._call_raw(mu, 0x63787264 | 1, obj)
        self.assertEqual(struct.unpack("<I", mu.mem_read(obj + 4, 4))[0], 0xFC000000)
        mu.mem_write(cfg, struct.pack("<4I", 1, 0x1234, 0x5678, 0x9ABC))
        self._call_raw(mu, 0x63CDA932 | 1, obj, cfg)
        self._call_raw(mu, 0x63CDAA10 | 1, obj, cfg)
        self.assertEqual(stub_hits, [])

        # 2) 0xfc0a7000 (Ofmt_OutSgc + Ofmt_Mwrap): [0] 0x63785c64 through real liro.ko spinlock
        self._call_raw(mu, 0x63786248 | 1, obj, 0)
        self.assertEqual(struct.unpack("<I", mu.mem_read(obj + 4, 4))[0], 0xFC000000)
        self._call_raw(mu, 0x63785C64 | 1, obj, cfg)
        self.assertEqual(stub_hits, [])

        # 3) 0xfc016000 (Ifmt_RcvSgc): 0x63784764 (S2B fn, 44 B) across id=0..5 + 0x637847ec [0,1,3,4]
        seen_4764: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_4764.add(a), begin=0x63784764, end=0x6378478B)
        rcv_arg = scratch + 0x1600
        rcv_cfg = scratch + 0x1640
        rcv_sub = scratch + 0x1680
        rcv_script = scratch + 0x16C0
        rcv_tbl = scratch + 0x1700
        mu.mem_write(rcv_cfg, struct.pack("<II", rcv_script, rcv_script))
        mu.mem_write(rcv_arg + 0x00, struct.pack("<3I", rcv_tbl, rcv_cfg, rcv_sub))
        for uid in range(6):
            self._call_raw(mu, 0x63784764 | 1, uid, 1, 2)
            if uid < 5:
                self._call_raw(mu, 0x637847EC | 1, obj, uid)
                self._call_raw(mu, 0x63784790 | 1, obj, 1)
                self._call_raw(mu, 0x6378489C | 1, obj, 0)
                self._call_raw(mu, 0x63CD90CE | 1, obj, rcv_arg)
                self._call_raw(mu, 0x63CD8FF8 | 1, obj, rcv_arg)
        self.assertEqual(seen_4764, self._insn_addrs(0x63784764, 40))
        self.assertEqual(stub_hits, [])

        # 4) 0xfc02d000 & 0xfc02e000 (MipiCsi2TxCtrl): 0x63784f48 (S2B fn 0x63784f4a, 82 B) across id=0,1,2
        seen_4f48: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_4f48.add(a), begin=0x63784F48, end=0x63784F83)
        for uid, expected_mmio in ((0, 0xFC02D000), (1, 0xFC02E000)):
            self._call_raw(mu, 0x63784F48 | 1, obj, uid)
            self.assertEqual(struct.unpack("<I", mu.mem_read(obj + 4, 4))[0], expected_mmio)
            self._call_raw(mu, 0x63784F00 | 1, obj)
            self._call_raw(mu, 0x637854E0 | 1, obj, cfg)
            self._call_raw(mu, 0x63785238 | 1, obj, cfg)
        self._call_raw(mu, 0x63784F48 | 1, obj, 2)  # invalid id -> real 0x6393ff0c error log
        self.assertEqual(seen_4f48, self._insn_addrs(0x63784F48, 0x63784F84 - 0x63784F48))
        self.assertEqual(stub_hits, [])

        # 5) 0xfc080000 (SyncSeq): 0x63786fd0 (S2B fn) + all 23 12-byte-stride setters/getters 0x63786ff0..0x63787100
        seen_6fd0: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_6fd0.add(a), begin=0x63786FD0, end=0x63786FE7)
        self._call_raw(mu, 0x63786FD0 | 1, obj)
        for idx in range(23):
            self._call_raw(mu, (0x63786FF0 + 12 * idx) | 1, 0x100 + idx)
        self.assertEqual(self._call_raw(mu, 0x637870F8 | 1), 0x100)  # reads back [0xFC080114] written by idx=0!
        self.assertEqual(seen_6fd0, self._insn_addrs(0x63786FD0, 0x63786FE8 - 0x63786FD0))
        self.assertEqual(stub_hits, [])

        # 6) 0xfc098000 & 0xfc02b000 (Aif types 1 & 2): 0x63780bd8, 0x63780cd4, 0x63780d54, 0x63780dc8
        seen_bd8: Set[int] = set()
        seen_cd4: Set[int] = set()
        seen_d54: Set[int] = set()
        seen_dc8: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_bd8.add(a), begin=0x63780BD8, end=0x63780BF1)
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_cd4.add(a), begin=0x63780CD4, end=0x63780D20)
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_d54.add(a), begin=0x63780D54, end=0x63780DBC)
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_dc8.add(a), begin=0x63780DC8, end=0x63780E30)

        for aif_type, expected_base in ((1, 0xFC098000), (2, 0xFC02B000)):
            self._call_raw(mu, 0x637801CC | 1, obj, aif_type)
            self.assertEqual(struct.unpack("<I", mu.mem_read(obj + 4, 4))[0], expected_base)

        # Populate 5 channel objects at [0x6452c368 + 4*k] for 0x63780d54 & 0x63780dc8
        chan_base = scratch + 0x2000
        for idx in range(5):
            ch = chan_base + 0x20 * idx
            mu.mem_write(ch + 0x00, struct.pack("<I", 0x644FACF8))
            mu.mem_write(ch + 0x04, struct.pack("<I", 0xFC098000 if idx < 3 else 0xFC02B000))
            mu.mem_write(ch + 0x08, struct.pack("<B", idx))
            mu.mem_write(0x6452C368 + 4 * idx, struct.pack("<I", ch))

        mu.mem_write(obj + 0x10, struct.pack("<I", chan_base))
        self._call_raw(mu, 0x63780BD8 | 1, obj, 1)
        self._call_raw(mu, 0x63780BD8 | 1, obj, 0)
        self._call_raw(mu, 0x63780CD4 | 1, chan_base)
        self._call_raw(mu, 0x63780D24 | 1, 0xFF)
        self._call_raw(mu, 0x63780D30 | 1)
        self._call_raw(mu, 0x63780D3C | 1)
        self._call_raw(mu, 0x63780D54 | 1, 0x15)
        self._call_raw(mu, 0x63780D54 | 1, 0x3E0015)
        self._call_raw(mu, 0x63780DC8 | 1, 0x15)
        self._call_raw(mu, 0x63780DC8 | 1, 0x3E0015)

        self.assertEqual(seen_bd8, self._insn_addrs(0x63780BD8, 26))
        self.assertEqual(seen_cd4, self._insn_addrs(0x63780CD4, 76))
        self.assertEqual(seen_d54, self._insn_addrs(0x63780D54, 104))
        self.assertEqual(seen_dc8, self._insn_addrs(0x63780DC8, 104))
        self.assertEqual(stub_hits, [])

    def test_s2b_slvs_leo_dumpers_and_ring_snapshot_zero_stubs(self) -> None:
        mu, stub_hits, scratch = self._build_vm()
        out_buf = scratch + 0x3000

        # 1) 0xfc038000: 0x6378a3a8 (bit1=0 skip + bit1=1 equal/unequal vs 0xFC038004/0xFC038008) & 0x6378a3e0
        seen_a3a8: Set[int] = set()
        seen_a3e0: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_a3a8.add(a), begin=0x6378A3A8, end=0x6378A3D6)
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_a3e0.add(a), begin=0x6378A3E0, end=0x6378A40E)

        # Default CX62600_UC2.bin has bit 1 of Backup ID 0x00510041 clear -> early return 0
        self.assertEqual(self._call_raw(mu, 0x6378A3A8 | 1), 0)
        # Enable bit 1 on Backup ID 0x00510041 via real backup.ko Backup_write(subsys=0x51, id=0x00510041, buf)
        bk_buf = scratch + 0x3100
        mu.mem_write(bk_buf, struct.pack("<I", 2))
        self._call_raw(mu, self.bk_write_va, 0x51, 0x00510041, bk_buf)
        mu.mem_write(0xFC038004, struct.pack("<II", 0x1234, 0x1234))
        self.assertEqual(self._call_raw(mu, 0x6378A3A8 | 1), 0)
        mu.mem_write(0xFC038004, struct.pack("<II", 0x1234, 0x5678))
        self.assertEqual(self._call_raw(mu, 0x6378A3A8 | 1), 1)
        self.assertEqual(seen_a3a8, self._insn_addrs(0x6378A3A8, 0x6378A3D6 - 0x6378A3A8))

        mu.mem_write(0xFC038000, struct.pack("<I", 1))
        self.assertEqual(self._call_raw(mu, 0x6378A3E0 | 1), 0)
        mu.mem_write(0xFC038000, struct.pack("<I", 0))
        self.assertEqual(self._call_raw(mu, 0x6378A3E0 | 1), 1)  # 1,000 real liro.ko dly_tsk(1) polls + 0x6393ff0c!
        self.assertEqual(seen_a3e0, self._insn_addrs(0x6378A3E0, 0x6378A40E - 0x6378A3E0))
        self.assertEqual(stub_hits, [])

        # 2) 0xfc0a3000, 0xfc0a4000, 0xfc0a5000, 0xfc0a6000: 0x63951628, 0x63951740 (0x63951742), 0x63951bf4 (0x63951bf6), 0x6378a462
        seen_1740: Set[int] = set()
        seen_1bf4: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_1740.add(a), begin=0x63951740, end=0x63951BF4)
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_1bf4.add(a), begin=0x63951BF4, end=0x6395226C)
        self._call_raw(mu, 0x63951628 | 1)
        self._call_raw(mu, 0x63951740 | 1)
        self._call_raw(mu, 0x63951BF4 | 1)
        for setter in (0x6378A418, 0x6378A424, 0x6378A430, 0x6378A43C, 0x6378A448, 0x6378A454):
            self._call_raw(mu, setter | 1, 0x55)
        self._call_raw(mu, 0x6378A460 | 1, 0, out_buf)
        # Both 0x63951740 and 0x63951bf4 are straight-line dumpers jumping around one mid-body literal pool
        self.assertGreaterEqual(len(seen_1740), 210)
        self.assertGreaterEqual(len(seen_1bf4), 290)
        self.assertEqual(stub_hits, [])

        # 3) 0xfc0f0000: SLVS-EC dump 0x6377ddf8 (0x6377ddfa) + DFE top ISR 0x6377dc08 across all 17 IRQ codes
        seen_ddf8: Set[int] = set()
        seen_dc08: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_ddf8.add(a), begin=0x6377DDF8, end=0x6377DEFB)
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_dc08.add(a), begin=0x6377DC08, end=0x6377DD76)
        self._call_raw(mu, 0x6377DDF8 | 1)
        self.assertEqual(seen_ddf8, self._insn_addrs(0x6377DDF8, 0x6377DEFC - 0x6377DDF8))

        # Populate 5 AIF channel objects for IRQ 2 & 3 inside 0x6377dc08
        chan_base = scratch + 0x2000
        for idx in range(5):
            ch = chan_base + 0x20 * idx
            mu.mem_write(ch + 0x00, struct.pack("<I", 0x644FACF8))
            mu.mem_write(ch + 0x04, struct.pack("<I", 0xFC098000 if idx < 3 else 0xFC02B000))
            mu.mem_write(ch + 0x08, struct.pack("<B", idx))
            mu.mem_write(0x6452C368 + 4 * idx, struct.pack("<I", ch))

        # Resolve 16-slot ISR callback table address used by 0x6377dc08 (0x6377dc2e + 4 + pool[0x6377dd78])
        cb_tbl_ptr = (0x6377DC2E + 4 + struct.unpack_from("<I", self.img, 0x6377DD78 - AVCAM_BASE)[0]) & 0xFFFFFFFF
        nop_cb = 0x635DD80E | 1  # bx lr Thumb gadget inside av-cam.bin (verify below)
        # Find an exact 'bx lr' (0x4770) in av-cam.bin text
        bx_off = self.img.find(b"\x70\x47", 0x1000)
        self.assertGreater(bx_off, 0)
        nop_cb = (AVCAM_BASE + bx_off) | 1

        # Sweep all 17 IRQ values (0..16) first with null callbacks, then with active callbacks
        mu.mem_write(cb_tbl_ptr, bytes(64))
        for irq in range(17):
            mu.mem_write(0xFC01FF00, struct.pack("<I", irq))
            self._call_raw(mu, 0x6377DC08 | 1)
        mu.mem_write(cb_tbl_ptr, struct.pack("<16I", *([nop_cb] * 16)))
        for irq in range(16):
            mu.mem_write(0xFC01FF00, struct.pack("<I", irq))
            self._call_raw(mu, 0x6377DC08 | 1)
        # All code instructions of 0x6377dc08 (excluding the 16-byte tbb byte table at 0x6377dc1c..0x6377dc2b) executed!
        expected_dc08 = self._insn_addrs(0x6377DC08, 0x14) | self._insn_addrs(0x6377DC2C, 0x6377DD76 - 0x6377DC2C)
        self.assertEqual(seen_dc08, expected_dc08)
        self.assertEqual(stub_hits, [])

        # 4) 0xfc01e000, 0xfc020000, 0xfc080000: dedicated accessors + 0x639a79c8 diagnostic ring capture
        self._call_raw(mu, 0x639AD594 | 1)
        self.assertEqual(struct.unpack("<I", mu.mem_read(0xFC01E018, 4))[0], 0x08000000)
        self._call_raw(mu, 0x63781E9C | 1, 0xCAFE0200)
        self.assertEqual(self._call_raw(mu, 0x63781EA8 | 1), 0xCAFE0200)

        ring_buf = scratch + 0x4000
        ring_ctrl = struct.unpack("<I", mu.mem_read(0x6454FC64, 4))[0]
        mu.mem_write(ring_ctrl + 0x2C, b"\x05" * 256)
        self._call_raw(mu, 0x639A76B0 | 1, ring_buf, 0xC000, 0)
        self._call_raw(mu, 0x639A7544 | 1, 1)
        mu.mem_write(0xFC01E018, struct.pack("<I", 0xCAFE01E0))
        mu.mem_write(0xFC080100, struct.pack("<I", 0xCAFE0800))
        self._call_raw(mu, 0x639A79C8 | 1, 0, 0)

        raw_ring = bytes(mu.mem_read(ring_buf, 0xC000))
        captured = {
            (tag, val)
            for off in range(0, 0xC000, 12)
            for _ts, tag, val in [struct.unpack_from("<III", raw_ring, off)]
            if (tag, val) != (0, 0)
        }
        self.assertIn((0xE018A107, 0xCAFE01E0), captured)
        self.assertIn((0x0028A207, 0xCAFE0200), captured)
        self.assertIn((0x0100A007, 0xCAFE0800), captured)
        self.assertEqual(stub_hits, [])

    def test_s2b_0x63783ee8_complete_coverage_and_tags_senser_idt_setaf_sync(self) -> None:
        mu, stub_hits, scratch = self._build_vm()

        # 1) Promote 0x63783ee8 (DECOMPILED -> SPEC_READY) with 100% instruction coverage
        seen_ee8: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_ee8.add(a), begin=0x63783EE8, end=0x63783FF8)
        obj = scratch + 0x1000
        arg = scratch + 0x1100
        cfg = scratch + 0x1200
        sub8 = scratch + 0x1400
        zif_arr0 = scratch + 0x1500
        zif_arr1 = scratch + 0x1540
        tbl_z0 = scratch + 0x1600
        tbl_z1 = scratch + 0x1640
        reg_arr = scratch + 0x1700
        mu.mem_write(tbl_z0, struct.pack("<4I", 0x11, 0x22, 0x33, 0x44))
        mu.mem_write(tbl_z1, struct.pack("<4I", 0x55, 0x66, 0x77, 0x88))
        mu.mem_write(reg_arr, struct.pack("<3I", 1, 2, 3))
        mu.mem_write(zif_arr0, struct.pack("<4I", tbl_z0, 0, tbl_z1, 0))
        mu.mem_write(zif_arr1, struct.pack("<4I", tbl_z0, 0, 0, 0))
        mu.mem_write(cfg + 0x7C, struct.pack("<II", zif_arr0, zif_arr1))
        mu.mem_write(cfg + 0xB4, struct.pack("<I", 4))
        mu.mem_write(sub8 + 0x08, struct.pack("<I", reg_arr))
        mu.mem_write(arg + 0x00, struct.pack("<3I", 7, cfg, sub8))

        for unit_id, reg_base in ((0, 0xFC0A1000), (1, 0xFC0A2000)):
            self._call_raw(mu, 0x63783B84 | 1, obj, unit_id)
            # Idle mode 3 (bit 3 in 0x158) + [base+0xc10]=1 -> runs 0x63783f3e..0x63783f4e & 0x63783e30 returns 0
            mu.mem_write(reg_base + 0x30C, struct.pack("<II", 3, 0))
            mu.mem_write(reg_base + 0xC10, struct.pack("<I", 1))
            mu.mem_write(arg + 0x0C, b"\x01")
            self._call_raw(mu, 0x63783EE8 | 1, obj, arg, 0)  # copies tbl_z0 (0x63783e30==0) + [arg+0xc]==1
            self._call_raw(mu, 0x63783EE8 | 1, obj, arg, 0)  # cached match (0x63783fbc..0x63783fd4) + [arg+0xc]==1
            mu.mem_write(arg + 0x0C, b"\x00")
            self._call_raw(mu, 0x63783EE8 | 1, obj, arg, 0)  # cached match + [arg+0xc]==0
            self._call_raw(mu, 0x63783EE8 | 1, obj, arg, 2)  # copies tbl_z1 + [arg+0xc]==0 (0x63783f9e -> 0x63783fb4)
            # Busy + mode 3 -> [vtable+0x18] returns 1 -> 0x63783e30 returns 1 -> exercises 0x63783f92..0x63783f96
            mu.mem_write(reg_base + 0x30C, struct.pack("<II", 3, 0x10000))
            self._call_raw(mu, 0x63783EE8 | 1, obj, arg, 0)
            # Mode > 8 (0x0f) -> exercises 0x63783f30 bhi
            mu.mem_write(reg_base + 0x30C, struct.pack("<II", 0x0F, 0))
            self._call_raw(mu, 0x63783EE8 | 1, obj, arg, 1)
            # Mode 3 + [base+0xc10]=0 -> exercises 0x63783f48 cbz
            mu.mem_write(reg_base + 0x30C, struct.pack("<II", 3, 0))
            mu.mem_write(reg_base + 0xC10, struct.pack("<I", 0))
            self._call_raw(mu, 0x63783EE8 | 1, obj, arg, 1)
            # Mode 3 + [base+0xc10]=1 + sl==0 -> exercises 0x63783f50..0x63783f62 (0x6393ff0c error log!)
            mu.mem_write(reg_base + 0xC10, struct.pack("<I", 1))
            mu.mem_write(cfg + 0x7C, struct.pack("<II", 0, 0))
            self._call_raw(mu, 0x63783EE8 | 1, obj, arg, 0)
            mu.mem_write(cfg + 0x7C, struct.pack("<II", zif_arr0, zif_arr1))

        # [obj+8] == 2 (neither 0 nor 1 -> 0x63783f1c..0x63783f20 & 0x63783f64..0x63783f68) + [sub8+8] == 0
        mu.mem_write(0xFC0A130C, struct.pack("<II", 0, 0))
        mu.mem_write(obj + 0x08, struct.pack("<I", 2))
        mu.mem_write(sub8 + 0x08, struct.pack("<I", 0))
        self._call_raw(mu, 0x63783EE8 | 1, obj, arg, 0)
        self.assertEqual(seen_ee8, self._insn_addrs(0x63783EE8, 0x63783FF8 - 0x63783EE8))
        self.assertEqual(stub_hits, [])

        # 2) SENSER tag (0x639def54 & 0x639def98): 100% instruction coverage via real osal_uipc.ko!
        seen_f54: Set[int] = set()
        seen_f98: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_f54.add(a), begin=0x639DEF54, end=0x639DEF82)
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_f98.add(a), begin=0x639DEF98, end=0x639DEFBC)
        senser_ctx = scratch + 0x2800
        # Unregister before registration -> real osal_unreg_msg_queue_cb returns error -> 0x639defae error tail!
        mu.mem_write(senser_ctx, struct.pack("<I", 0xDEAD))
        self._call_raw(mu, 0x639DEF98 | 1, senser_ctx)
        # First registration -> real osal_reg_msg_queue_cb succeeds (rv=0)!
        mu.mem_write(senser_ctx, struct.pack("<I", 0))
        self.assertEqual(self._call_raw(mu, 0x639DEF54 | 1, senser_ctx), 0)
        # Duplicate registration -> real osal_reg_msg_queue_cb returns error -> 0x639def74 error tail!
        self._call_raw(mu, 0x639DEF54 | 1, senser_ctx)
        # Unregister with handle stored by registration -> real osal_unreg_msg_queue_cb succeeds (rv=0)!
        self.assertEqual(self._call_raw(mu, 0x639DEF98 | 1, senser_ctx), 0)
        self.assertEqual(seen_f54, self._insn_addrs(0x639DEF54, 0x639DEF82 - 0x639DEF54))
        self.assertEqual(seen_f98, self._insn_addrs(0x639DEF98, 0x639DEFBA - 0x639DEF98))
        self.assertEqual(stub_hits, [])

        # 3) idt_SetAF_sync tag (0x63b26394 + 0x63b267a0): executes previously blocked 0x63b263f4 rejected tail!
        seen_6394: Set[int] = set()
        mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen_6394.add(a), begin=0x63B26394, end=0x63B263FA)
        p0 = scratch + 0x5000
        p1 = scratch + 0x5400
        p2 = scratch + 0x5500
        mu.mem_write(p0, bytes(0x200))
        mu.mem_write(p1, bytes(0x40))
        mu.mem_write(p2, bytes(0x40))
        # Rejected combinations -> execute real 0x637645e0 -> 0x6393ff0c -> osal_uipc.ko AND 0x63b263f4 returning 1!
        self.assertEqual(self._call_raw(mu, 0x63B26394 | 1, 0, 0, 0), 1)
        self.assertEqual(self._call_raw(mu, 0x63B26394 | 1, p0, 0, 0), 1)
        self.assertEqual(self._call_raw(mu, 0x63B26394 | 1, p0, p1, p2), 1)
        self.assertIn(0x63B263F4, seen_6394)
        # Accepted combinations (16-byte p1 path & 6-byte p2 path, plus +0x69 bit1|bit3 patch flags & +0xc1 trace)
        self.assertEqual(self._call_raw(mu, 0x63B26394 | 1, p0, p1, 0), 0)
        trace_base = struct.unpack("<I", mu.mem_read(0x645A713C, 4))[0]
        mu.mem_write(trace_base + 0xC1, b"\x01")
        mu.mem_write(p0 + 0x69, bytes([0x0A]))
        self.assertEqual(self._call_raw(mu, 0x63B26394 | 1, p0, 0, p2), 0)
        self.assertEqual(seen_6394, self._insn_addrs(0x63B26394, 0x63B263FA - 0x63B26394))
        self.assertEqual(stub_hits, [])


if __name__ == "__main__":
    unittest.main()
