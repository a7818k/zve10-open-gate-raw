"""Verification tests for E5020: Shard 9R Slot-3 VA-band 8-subsystem boot, VT4K_PER_SLOT 30-getter vtable, output-struct writers & OPS_OBJ COW upgrades (28 contracts)."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct
import unittest
from unittest import mock

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R3, UC_ARM_REG_SP

from tests.test_avcam_s9r_s3_band_v15_exif_ifd_upgrades import (
    AVCAM_NEG1_BX,
    AVCAM_SHA256,
    BASE,
    P_NZ_OBJ,
    SLOT3_BAND_MAX,
    SLOT3_BAND_MIN,
    _find_tar_and_db,
)
from tests.test_avcam_s9r_s3_band_v22_dmm_cow_tls_upgrades import (
    ARENA,
    AVCAM_BX_LR,
    AVCAM_LDR_R0_R0_4_BX,
    AVCAM_RET0_BX,
    BKUP_COUNT_VA,
    KBASE,
    LOW_LVL1,
    LVL1,
    LVL2,
    P0,
    P1,
    P2,
    P3,
    POOL1_ARENA_VA,
    POOL1_SINGLETON_VA,
    POOL2_ARENA_VA,
    POOL2_SINGLETON_VA,
    P_NZ_LVL2,
    TINFO_OBJ,
    VT4K_BX,
    VT4K_DEREF4,
    VT4K_NEG1,
    VT4K_RET0,
    VT4K_RET1,
    _ReplayHarnessE5019,
    _decode_local_cfg_v22,
)
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_s9r_tag_v3_specs as tv3

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
UP7_LEDGER = MAP_DIR / "s3-band-upgrades-7.jsonl"
EVIDENCE_PATH = REPO_ROOT / "docs" / "evidence" / "5020-avcam-9r-s3-band-v23-subsys-perslot-outstruct-upgrades.md"

VT4K_PER_SLOT = 0x2060C010
VT4K_WR_04 = 0x2060E010
VT4K_R3_WR_00 = 0x20610010
VT4K_R3_WR_04 = 0x20612010
VT4K_R3_WR_08 = 0x20614010
VT4K_R3_WR_0C = 0x20616010
VT4K_R3_WR_10 = 0x20618010
VT4K_R3_WR_18 = 0x2061A010
VT4K_R3_WR_1C2024 = 0x2061C010
VT4K_R3_WR_R2_00 = 0x2061E010

AVCAM_WR_R1_04 = 0x63D2BB7F
AVCAM_R3_WR_R1_00 = 0x635EEC5D
AVCAM_R3_WR_R1_04 = 0x63C063CF
AVCAM_R3_WR_R1_08 = 0x6375507B
AVCAM_R3_WR_R1_0C = 0x636FF3D1
AVCAM_R3_WR_R1_10 = 0x63C079B9
AVCAM_R3_WR_R1_18 = 0x63601487
AVCAM_R3_WR_R1_1C2024 = 0x63630059
AVCAM_R3_WR_R2_00 = 0x6367CC1B

OPS_OBJ_RET0 = 0x20660010
OPS_OBJ_RET1 = 0x20662010
OPS_OBJ_NEG1 = 0x20664010
OPS_OBJ_PERSLOT = 0x20666010
NZ1_OBJ = 0x20650104
POOL3_SINGLETON_VA, POOL3_ARENA_VA = 0x64407240, 0x20840000

SUBSYS_INITS = (
    0x6388EB70,
    0x639220A0,
    0x638B24A4,
    0x638B6140,
    0x638EDF6C,
    0x63A81CB4,
    0x63A7D558,
    0x639E8480,
)

# Verbatim 8-byte output-struct writer at 0x63630058..0x63630060 from av-cam.bin (90d515cf...):
#   0x63630058: str  r3, [r1, #0x1c]
#   0x6363005a: strh r3, [r1, #0x20]
#   0x6363005c: str  r3, [r1, #0x24]
#   0x6363005e: bx   lr
VERBATIM_R3_WR_1C2024_0X63630058_HEX = "cb610b844b627047"


def _find_per_slot_getters(img: bytes) -> list[int]:
    code_end_off = 0x63DC7280 - BASE
    getters: list[int] = []
    for k in range(1, 32):
        pat = struct.pack("<HH", 0x6800 | (k << 6), 0x4770)
        off = 0
        while True:
            pos = img.find(pat, off, code_end_off)
            if pos == -1 or pos % 2 == 0:
                break
            off = pos + 1
        if pos != -1 and pos % 2 == 0:
            getters.append((BASE + pos) | 1)
    return getters


from unicorn import UC_HOOK_INTR, UC_HOOK_MEM_WRITE, UC_MODE_ARM
from unicorn.arm_const import (
    UC_ARM_REG_C13_C0_3, UC_ARM_REG_C1_C0_2, UC_ARM_REG_CPSR,
    UC_ARM_REG_D0, UC_ARM_REG_D1, UC_ARM_REG_D2, UC_ARM_REG_D3,
    UC_ARM_REG_D4, UC_ARM_REG_D5, UC_ARM_REG_D6, UC_ARM_REG_D7,
    UC_ARM_REG_FPEXC, UC_ARM_REG_FPSCR, UC_ARM_REG_PC, UC_ARM_REG_R2, UC_ARM_REG_R4,
    UC_ARM_REG_S0, UC_ARM_REG_S1, UC_ARM_REG_S2, UC_ARM_REG_S3, UC_CPU_ARM_CORTEX_A9,
)
import time
from unicorn import UcError
from src.a6400.execution.backup_service import DEFAULT_PRESET_REL
from tests import test_avcam_s1b_liro_backup_commands as s1b_harness
from tests.test_avcam_s9r_s3_band_v15_exif_ifd_upgrades import EXIF_CTX, EXIF_HOLDER, IFD2_VA, IFD4_VA, ZERO_CTX, ZERO_HOLDER
from tests.test_avcam_s9r_s3_band_v22_dmm_cow_tls_upgrades import (
    CALLEE_SAVED, PRESET_VA, SENTINELS, SUB_D1, SUB_D2, SUB_VT1, SUB_VT2,
    VEC_BUF, VEC_OBJ, VFP_F32_PRESETS, VFP_F64_PRESETS, _parse_vmlinux_ksyms,
)
find_per_slot_getters = _find_per_slot_getters


class _ReplayHarnessE5020:
    """10-Binary + 8-Subsystem + 3-Pool + VT_PER_SLOT + VT_OUT_STRUCT + OPS_OBJ COW VM."""

    def __init__(self, tar_root: Path) -> None:
        preset_sub = "/".join(DEFAULT_PRESET_REL.replace("\\", "/").split("/")[3:])
        self.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        self.ker = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()

        def _read_kmod_opt(nm: str) -> bytes | None:
            for sub in ("0700_part_image/dev/nflasha15_unpacked/kmod", "0700_part_image/dev/nflasha3_unpacked/initrd.img_unpacked/kmod"):
                p = tar_root / sub / nm
                if p.is_file():
                    return p.read_bytes()
            hits_k = list(tar_root.rglob(nm))
            return hits_k[0].read_bytes() if hits_k else None

        uipc_raw = _read_kmod_opt("osal_uipc.ko")
        liro_raw = _read_kmod_opt("liro.ko")
        backup_raw = _read_kmod_opt("backup.ko")
        utimer_raw = _read_kmod_opt("utimer.ko")
        dmm_raw = _read_kmod_opt("dmm.ko")
        merlot_raw = _read_kmod_opt("Merlot_driver.ko")
        dmac_raw = _read_kmod_opt("dmac.ko")
        dma330_raw = _read_kmod_opt("dma330.ko")
        assert uipc_raw and liro_raw and backup_raw and utimer_raw and dmm_raw and dmac_raw and dma330_raw
        preset_raw = (tar_root / preset_sub).read_bytes()
        self.dmm_cfg = (tar_root / "0800_appli/setting/DmmConfig.bin").read_bytes()
        kemco = (tar_root / "0800_appli/setting/kemco.txt").read_bytes()

        off_ret1 = self.img.find(b"\x01\x20\x70\x47", 0, 0x63DC7280 - BASE)
        assert off_ret1 >= 0 and (off_ret1 & 1) == 0
        self.avcam_ret1_cb = (BASE + off_ret1) | 1
        self.avcam_ret0_cb = AVCAM_RET0_BX
        self.per_slot_getters = find_per_slot_getters(self.img)
        assert len(self.per_slot_getters) >= 28

        self.ext_base = 0x01F80000
        self.veneer_base = 0x01FF0000
        self.ret_base = 0x01FF8000
        self.threads = 0x01F00000
        self.tasks = 0x01F20000
        self.svc_stub = 0x01F40000
        self.sp_init = self.threads + 0x1BF00
        self.uipc_reg = 0x00A00000
        self.kmalloc_cur = [0x61300000]
        self.vfs_off = [0]
        self.hwtimer_tick = [0x1000]

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.mu = mu
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.reg_write(UC_ARM_REG_C1_C0_2, mu.reg_read(UC_ARM_REG_C1_C0_2) | (0xF << 20))
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)

        mu.mem_map(0x00010000, 0x01FF0000, UC_PROT_ALL)
        mu.mem_map(0x09000000, 0x37000000, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(0x60000000, 0xB0000000 - 0x60000000, UC_PROT_ALL)
        mu.mem_map(0xF0000000, 0x0FF00000, UC_PROT_READ | UC_PROT_WRITE)
        mu.mem_map(0xFFFF0000, 0x00010000, UC_PROT_ALL)
        mu.mem_write(0xFFFF0FA0, struct.pack("<2I", 0xF57FF05F, 0xE12FFF1E))
        mu.mem_write(0xFFFF0FC0, struct.pack("<6I", 0xE5923000, 0xE0533000, 0x05821000, 0xE2730000, 0xE3E00000, 0xE12FFF1E))
        mu.mem_write(0xFFFF0FE0, struct.pack("<2I", 0xEE1D0F70, 0xE12FFF1E))

        mu.mem_write(KBASE, self.ker)
        mu.mem_write(BASE, self.img)
        mu.mem_write(0x644D3380, self.img[0x645ACF00 - BASE : 0x645ACF00 - BASE + 0xCEE64])
        mu.mem_write(PRESET_VA, preset_raw)
        mu.mem_write(self.ext_base, struct.pack("<I", 0xE12FFF1E) * 0x1000)
        mu.mem_write(self.ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        ksym = _parse_vmlinux_ksyms(self.ker)
        adrs_conv_fns = {
            "arch_phys_to_noncache": 0x6011F130,
            "arch_phys_to_cache": 0x6011F07C,
            "arch_va_to_phys": 0x6011F410,
            "arch_va_to_noncache": 0x6011F354,
            "arch_va_to_cache": 0x6011F2A0,
            "arch_phys_to_va": 0x6011F1F4,
            "arch_phys_to_memtype": 0x6011EF40,
            "arch_va_to_memtype": 0x6011EFF4,
            "arch_phys_to_cachetype": 0x6011EF9C,
            "arch_va_to_cachetype": 0x6011F03C,
        }
        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        for idx_v, (nm, kva) in enumerate(adrs_conv_fns.items()):
            v_va = self.veneer_base + 8 * idx_v
            mu.mem_write(v_va, struct.pack("<2I", 0xE51FF004, kva))
            ext_dict[nm] = v_va

        load_ko = s1b_harness.OriginalFirmwareS1bLiroBackupCommandReplayTests._load_ko
        self.uipc_fns, _, _ = load_ko(mu, uipc_raw, 0x00100000, self.ext_base, ext_dict, ext_rev)
        ext_dict.update(self.uipc_fns)
        bk_fns, _, _ = load_ko(mu, backup_raw, 0x00400000, self.ext_base, ext_dict, ext_rev)
        ext_dict.update(bk_fns)
        liro_fns, liro_secs, liro_elf = load_ko(mu, liro_raw, 0x00300000, self.ext_base, ext_dict, ext_rev)
        ext_dict.update(liro_fns)
        utimer_fns, _, _ = load_ko(mu, utimer_raw, 0x01100000, self.ext_base, ext_dict, ext_rev)
        ext_dict.update(utimer_fns)
        dmm_fns, _, _ = load_ko(mu, dmm_raw, 0x01200000, self.ext_base, ext_dict, ext_rev)
        ext_dict.update(dmm_fns)
        merlot_fns: dict[str, int] = {}
        if merlot_raw is not None:
            merlot_fns, _, _ = load_ko(mu, merlot_raw, 0x01300000, self.ext_base, ext_dict, ext_rev)
        dmac_fns, _, _ = load_ko(mu, dmac_raw, 0x01400000, self.ext_base, ext_dict, ext_rev)
        dma330_fns, _, _ = load_ko(mu, dma330_raw, 0x01480000, self.ext_base, ext_dict, ext_rev)

        # Wire liro.ko dma_ops ([0x00300a54] + 0x1c -> genuine vmlinux ARM bx lr) & outer_cache = NULL!
        k_bx_off = self.ker.find(struct.pack("<I", 0xE12FFF1E))
        if k_bx_off >= 0 and (k_bx_off & 3) == 0:
            dma_ops_va = ARENA + 0x6000
            outer_va = ARENA + 0x6100
            mu.mem_write(dma_ops_va + 0x1C, struct.pack("<I", KBASE + k_bx_off))
            mu.mem_write(outer_va + 0x04, struct.pack("<I", 0))
            mu.mem_write(0x00300A54, struct.pack("<2I", dma_ops_va, outer_va))

        all_fns = {
            **ksym, **self.uipc_fns, **liro_fns, **bk_fns, **utimer_fns,
            **dmm_fns, **merlot_fns, **dmac_fns, **dma330_fns, **adrs_conv_fns,
        }
        lsym = liro_elf.get_section_by_name(".symtab")
        for idx_s in range(209):
            slot = 4 * idx_s
            mu.mem_write(self.svc_stub + slot, b"\x00\x20\x70\x47")
            mu.mem_write(0x635C60D8 + slot, struct.pack("<I", (self.svc_stub + slot) | 1))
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
        mu.mem_write(0x635C60D8 + 0x1BC, struct.pack("<I", self.uipc_fns["osal_rcv_msg_tmo"]))
        for off, sym_nm in (
            (0x2C4, "tmonitor_write"),
            (0x2F4, "dmac_mem_transfer_async"),
            (0x314, "dma330_mem_transfer_async"),
            (0x320, "tmonitor_start"),
            (0x324, "tmonitor_stop"),
            (0x328, "tmonitor_dump"),
        ):
            if sym_nm in all_fns:
                mu.mem_write(0x635C60D8 + off, struct.pack("<I", all_fns[sym_nm]))

        for pg in range(0, 0x20000, 0x2000):
            mu.mem_write(self.threads + pg + 0x04, struct.pack("<I", 0))
            mu.mem_write(self.threads + pg + 0x08, struct.pack("<I", 0xFFFFFFFF))
            mu.mem_write(self.threads + pg + 0x0C, struct.pack("<I", self.tasks))
            mu.mem_write(self.threads + pg + 0x14, struct.pack("<I", 0))
        mu.mem_write(self.tasks + 8, struct.pack("<I", self.threads))
        mu.mem_write(self.tasks + 0x104, struct.pack("<I", 0x101))
        self.tinfo_preempt_va = (self.sp_init & ~0x1FFF) + 0x04
        self.tinfo_cpu_va = (self.sp_init & ~0x1FFF) + 0x14
        mu.reg_write(UC_ARM_REG_C13_C0_3, self.threads)
        mu.mem_write(self.threads, struct.pack("<I", self.threads + 0x4000))
        mu.mem_write(self.threads + 0x4000, struct.pack("<2I", 8, 0) + struct.pack("<2I", self.threads + 0x5000, 0) * 8)

        for kaddr in (0x603C44B8, 0x60257EFC, 0x60256B78):
            mu.hook_add(
                UC_HOOK_CODE,
                lambda uc, _a, _s, _d: (
                    uc.reg_write(UC_ARM_REG_R0, 0),
                    uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR)),
                ),
                begin=kaddr,
                end=kaddr,
            )
        mu.hook_add(UC_HOOK_INTR, lambda u, intno, _d: u.reg_write(UC_ARM_REG_R0, 0) if intno == 2 else None)

        self.cow: dict[int, bytes] = {}
        self.cow_enabled = False
        self.stub_hits: list[int] = []
        self.unhandled_ext_hits: list[str] = []
        arg_regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

        safe_void_exts = {
            "printk", "vprintk", "osal_GetLogSwitch", "osal_PrintTime",
            "up", "down", "down_interruptible", "down_trylock",
            "down_read", "up_read", "down_write", "up_write",
            "rt_down_read", "rt_up_read", "rt_down_write", "rt_up_write", "__rt_rwsem_init", "__init_rwsem",
            "mutex_lock", "mutex_unlock", "mutex_init", "__mutex_init", "__mutex_do_init", "rt_mutex_lock", "rt_mutex_unlock", "__rt_mutex_init",
            "_raw_spin_lock", "_raw_spin_unlock", "_raw_spin_lock_irqsave", "_raw_spin_unlock_irqrestore",
            "kfree", "vfree", "kmem_cache_free", "free_pages", "filp_close",
            "__udif_kfree", "__udif_free", "wbi_drop", "vfs_stat", "vfs_fstat", "vfs_getattr",
            "snprintf", "vsnprintf", "sprintf", "sscanf",
            "udif_create_proc", "udif_remove_proc", "udif_cdev_register", "create_proc_entry", "remove_proc_entry", "proc_mkdir",
            "osal_create_waitable_thread", "kthread_create", "kthread_stop",
            "init_timer_key", "add_timer", "del_timer", "del_timer_sync", "mod_timer",
            "hwtimer_mod_timer", "hwtimer_add_timer", "hwtimer_del_timer", "hwtimer_init_timer",
            "hwtimer_start_timer", "hwtimer_stop_timer", "hwtimer_cancel_timer",
            "schedule", "schedule_timeout", "schedule_timeout_interruptible", "msleep", "udelay", "__const_udelay",
            "__init_waitqueue_head", "prepare_to_wait", "finish_wait", "__wake_up", "complete", "wait_for_completion",
            "flush_cache_all", "v7_dma_clean_range", "v7_dma_inv_range", "v7_dma_flush_range",
            "outer_clean_range", "outer_inv_range", "outer_flush_range",
            "request_irq", "free_irq", "enable_irq", "disable_irq",
            "ioremap", "__arm_ioremap", "iounmap", "__arm_iounmap",
            "try_module_get", "module_put",
        }

        def _ext_write(u_w: Uc, dst: int, blob_w: bytes) -> None:
            if self.cow_enabled:
                self.cow_write(dst, blob_w)
            else:
                u_w.mem_write(dst, blob_w)

        def on_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
            nm = ext_rev.get(addr & ~3)
            if not nm:
                return
            r0, r1, r2, r3 = [u.reg_read(r) for r in arg_regs]
            rv = 0
            if nm == "__memzero":
                if 0 < r1 <= 0x200000:
                    _ext_write(u, r0, bytes(r1))
            elif nm == "memset":
                if 0 < r2 <= 0x200000:
                    _ext_write(u, r0, bytes([r1 & 0xFF]) * r2)
                rv = r0
            elif nm in ("memcpy", "memmove", "__copy_to_user", "__copy_from_user"):
                if 0 < r2 <= 0x200000:
                    _ext_write(u, r0, bytes(u.mem_read(r1, r2)))
                rv = 0 if nm in ("__copy_to_user", "__copy_from_user") else r0
            elif nm == "strlen":
                b = bytes(u.mem_read(r0, 256))
                rv = b.find(b"\x00")
                if rv < 0:
                    rv = 256
            elif nm in ("strcmp", "strncmp"):
                n_max = min(r2, 256) if nm == "strncmp" else 256
                b0 = bytes(u.mem_read(r0, n_max)).split(b"\x00", 1)[0]
                b1 = bytes(u.mem_read(r1, n_max)).split(b"\x00", 1)[0]
                rv = 0 if b0 == b1 else (1 if b0 > b1 else 0xFFFFFFFF)
            elif nm == "__aeabi_uidiv":
                rv = r0 // r1 if r1 else 0
            elif nm == "__aeabi_uidivmod":
                q, rm = (r0 // r1, r0 % r1) if r1 else (0, 0)
                u.reg_write(UC_ARM_REG_R0, q & 0xFFFFFFFF)
                u.reg_write(UC_ARM_REG_R1, rm & 0xFFFFFFFF)
                return
            elif nm == "__aeabi_idiv":
                a, b = struct.unpack("<ii", struct.pack("<II", r0, r1))
                rv = int(a / b) & 0xFFFFFFFF if b else 0
            elif nm == "__aeabi_idivmod":
                a, b = struct.unpack("<ii", struct.pack("<II", r0, r1))
                q = int(a / b) if b else 0
                rm = (a - q * b) if b else 0
                u.reg_write(UC_ARM_REG_R0, q & 0xFFFFFFFF)
                u.reg_write(UC_ARM_REG_R1, rm & 0xFFFFFFFF)
                return
            elif nm == "__aeabi_uldivmod":
                num = r0 | (r1 << 32)
                den = r2 | (r3 << 32)
                q, rem_v = (num // den, num % den) if den else (0, 0)
                u.reg_write(UC_ARM_REG_R0, q & 0xFFFFFFFF)
                u.reg_write(UC_ARM_REG_R1, (q >> 32) & 0xFFFFFFFF)
                u.reg_write(UC_ARM_REG_R2, rem_v & 0xFFFFFFFF)
                u.reg_write(UC_ARM_REG_R3, (rem_v >> 32) & 0xFFFFFFFF)
                return
            elif nm == "__get_free_pages":
                rv = self.uipc_reg
            elif nm == "__udif_kmalloc":
                sz = min(max(r1, 256), 0x100000)
                p = (self.kmalloc_cur[0] + 15) & ~15
                self.kmalloc_cur[0] = p + sz
                _ext_write(u, p, bytes(sz))
                rv = p
            elif nm == "kmem_cache_alloc":
                sz = 0x25800 if u.reg_read(UC_ARM_REG_LR) >= 0x01200000 else 4096
                p = (self.kmalloc_cur[0] + 15) & ~15
                self.kmalloc_cur[0] = p + sz
                _ext_write(u, p, bytes(sz))
                rv = p
            elif nm in ("__kmalloc", "vmalloc", "kzalloc"):
                sz = min(max(r0, 64), 0x100000)
                p = (self.kmalloc_cur[0] + 15) & ~15
                self.kmalloc_cur[0] = p + sz
                _ext_write(u, p, bytes(sz))
                rv = p
            elif nm == "_find_first_zero_bit_le":
                nb = min((r1 + 7) // 8, 4096)
                buf = u.mem_read(r0, nb)
                rv = r1
                for bi, bv in enumerate(buf):
                    if bv != 0xFF:
                        for bit in range(8):
                            idx_b = bi * 8 + bit
                            if idx_b < r1 and not ((bv >> bit) & 1):
                                rv = idx_b
                                break
                        break
            elif nm == "wake_up_process":
                rv = 1
            elif nm in ("hwtimer_read_clock_cpu", "sched_clock", "jiffies"):
                self.hwtimer_tick[0] = (self.hwtimer_tick[0] + 100) & 0xFFFFFFFF
                u.reg_write(UC_ARM_REG_R0, self.hwtimer_tick[0])
                u.reg_write(UC_ARM_REG_R1, 0)
                return
            elif nm == "filp_open":
                self.vfs_off[0] = 0
                rv = ARENA + 0xF000
            elif nm == "vfs_read":
                rem = self.dmm_cfg[self.vfs_off[0] : self.vfs_off[0] + r2]
                _ext_write(u, r1, rem)
                self.vfs_off[0] += len(rem)
                if r3:
                    _ext_write(u, r3, struct.pack("<Q", self.vfs_off[0]))
                rv = len(rem)
            elif nm in ("ioremap", "__arm_ioremap"):
                rv = r0
            elif nm not in safe_void_exts:
                self.unhandled_ext_hits.append(nm)
            u.reg_write(UC_ARM_REG_R0, rv & 0xFFFFFFFF)

        mu.hook_add(UC_HOOK_CODE, on_ext, begin=self.ext_base, end=self.ext_base + 0x3FFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: self.stub_hits.append(a - self.svc_stub) if (a - self.svc_stub) % 4 == 0 else None,
            begin=self.svc_stub,
            end=self.svc_stub + 0x400,
        )

        # Save pre-init snapshots for BOTH osal_uipc.ko AND backup.ko!
        self.uipc_pre_snap = bytes(mu.mem_read(0x00100000, 0x80000))
        self.bkup_pre_snap = bytes(mu.mem_read(0x00400000, 0x18000))

        kemco_tokens = [
            tok
            for ln in kemco.decode("ascii").splitlines()
            if ln and not ln.startswith(("kemco", "*"))
            for tok in ln.split()
        ]
        memrsv_tokens = [tok.split("=", 1)[1] for tok in kemco_tokens if tok.startswith("memrsv=")]
        mu.mem_write(0x604F81A0, struct.pack("<I", 1))
        mu.mem_write(0x604F81A4, struct.pack("<I", 1))
        mu.mem_write(0x604F7838, struct.pack("<I", 3))
        mu.reg_write(UC_ARM_REG_R4, 0x603C7AE8)
        mu.reg_write(UC_ARM_REG_SP, self.sp_init)
        mu.emu_start(0x60491A58, 0x60491AA4)
        for idx_m, spec_m in enumerate(memrsv_tokens):
            mu.mem_write(ARENA + 0x8000 + 64 * idx_m, spec_m.encode("ascii") + b"\0")
            self.call_boot(0x60492D54, ARENA + 0x8000 + 64 * idx_m)

        self.uipc_reg = 0x00A00000
        assert self.call_boot(self.uipc_fns["k_uipc_init"]) == 0
        self.uipc_reg = 0x00B00000
        assert self.call_boot(self.uipc_fns["k_osal_init"]) == 0
        if "uipc_opt" in self.uipc_fns:
            mu.mem_write(self.uipc_fns["uipc_opt"] + 4, struct.pack("<I", 0x2000))
        assert self.call_boot(bk_fns["Data_init"], PRESET_VA) == 0
        assert self.call_boot(utimer_fns["utimer_init"]) == 0

        r7_dmm = struct.unpack_from("<I", bytes(mu.mem_read(0x01200218, 4)), 0)[0]
        mu.mem_write(ARENA + 0xE000, b"/setting/DmmConfig.bin\x00")
        mu.mem_write(r7_dmm + 0x10, struct.pack("<I", ARENA + 0xE000))
        assert self.call_boot(dmm_fns["dmm_module_InitModule"], max_insns=60_000_000) == 0

        mu.mem_write(self.sp_init - 16, struct.pack("<4I", 0, 0, 0, self.ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, self.sp_init - 16)
        mu.emu_start(0x635DCB22 | 1, self.ret_base, count=3_000_000)
        assert mu.reg_read(UC_ARM_REG_R0) == 0

        for idx_c in range(632):
            if idx_c in (457, 537):
                continue
            self.call_boot(struct.unpack_from("<I", self.img, 0x63DCA700 - BASE + 4 * idx_c)[0])
        self.call_boot(0x63BE06D4 | 1)
        self.call_boot(0x63AA2CEC | 1)
        # Initialize ALL 3 Sony C++ ref-counted Pool singletons!
        self.call_boot(0x63BCACEC | 1, POOL1_SINGLETON_VA, POOL1_ARENA_VA, 0x30000, 0)
        self.call_boot(0x63BCACEC | 1, POOL3_SINGLETON_VA, POOL3_ARENA_VA, 0x30000, 0)
        self.call_boot(0x63BCACEC | 1, POOL2_SINGLETON_VA, POOL2_ARENA_VA, 0x80000, 0)
        # Temporarily map 0x00000000..0x00010000 only while SUBSYS_INITS run with r0=0, then unmap so NULL faults stay strict!
        mu.mem_map(0x00000000, 0x00010000, UC_PROT_READ | UC_PROT_WRITE)
        for sub_va in SUBSYS_INITS:
            if sub_va == 0x63A81CB4:
                mu.reg_write(UC_ARM_REG_SP, self.sp_init)
                mu.reg_write(UC_ARM_REG_LR, self.ret_base | 1)
                mu.emu_start(sub_va | 1, self.ret_base, count=150_000)
            else:
                self.call_boot(sub_va | 1, max_insns=2_000_000)
        mu.mem_unmap(0x00000000, 0x00010000)

        self.dmm_handles: list[int] = []
        h_scr = ARENA + 0x20000
        for idx_u, uid in enumerate((0x113, 0x115, 0x121, 0x125, 0x126, 0x127, 0x12D, 0x145)):
            slot = h_scr + 16 * idx_u
            mu.mem_write(slot, b"\x00" * 16)
            if self.call_boot(0x63940BE4 | 1, slot, uid, 1, 0, stack4=5) == 0:
                self.dmm_handles.append(struct.unpack("<I", bytes(mu.mem_read(slot, 4)))[0])

        self._setup_static_arenas()
        assert self.stub_hits == []
        assert self.unhandled_ext_hits == []
        self.km_boot = self.kmalloc_cur[0]
        self.hwtimer_boot = self.hwtimer_tick[0]

        self.watch_uipc_all = {
            v & ~1 for k, v in self.uipc_fns.items()
            if any(sub in k for sub in ("snd", "rcv", "valloc", "free_msg", "wai_sem", "pol_sem", "sig_sem"))
        }
        self.wai_sem_va = self.uipc_fns.get("osal_wai_sem_tmo", 0) & ~1

        self.cow_enabled = True

        def _on_cow_write(u: Uc, _acc: int, addr: int, sz: int, _val: int, _d: object) -> None:
            if not self.cow_enabled:
                return
            lo = addr & ~0xFFF
            hi = ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                if pg not in self.cow:
                    try:
                        self.cow[pg] = bytes(u.mem_read(pg, 0x1000))
                    except UcError:
                        pass

        mu.hook_add(UC_HOOK_MEM_WRITE, _on_cow_write)

    def call_boot(
        self,
        fn_va: int,
        r0: int = 0,
        r1: int = 0,
        r2: int = 0,
        r3: int = 0,
        stack4: int | None = None,
        max_insns: int = 5_000_000,
    ) -> int:
        mu = self.mu
        it_mask = (3 << 25) | (0x3F << 10)
        cpsr = mu.reg_read(UC_ARM_REG_CPSR)
        if cpsr & it_mask:
            mu.reg_write(UC_ARM_REG_CPSR, cpsr & ~it_mask)
        for r, v in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), (r0, r1, r2, r3)):
            mu.reg_write(r, v & 0xFFFFFFFF)
        if stack4 is not None:
            mu.mem_write(self.sp_init, struct.pack("<I", stack4 & 0xFFFFFFFF))
        mu.reg_write(UC_ARM_REG_SP, self.sp_init)
        mu.reg_write(UC_ARM_REG_LR, (self.ret_base | 1) if (fn_va & 1) else self.ret_base)
        mu.emu_start(fn_va, self.ret_base, count=max_insns)
        assert mu.reg_read(UC_ARM_REG_PC) == self.ret_base
        return mu.reg_read(UC_ARM_REG_R0)

    def _setup_static_arenas(self) -> None:
        mu = self.mu
        mu.mem_write(TINFO_OBJ, struct.pack("<4I", VT4K_RET0, 0x63F00000, 0, 0))
        ita_hdr = struct.pack("<4I", 0, 0, TINFO_OBJ, 0)
        for vt_va, fn_cb in (
            (VT4K_BX, AVCAM_BX_LR),
            (VT4K_RET0, AVCAM_RET0_BX),
            (VT4K_RET1, self.avcam_ret1_cb),
            (VT4K_NEG1, AVCAM_NEG1_BX),
            (VT4K_DEREF4, AVCAM_LDR_R0_R0_4_BX),
            (VT4K_WR_04, AVCAM_WR_R1_04),
            (VT4K_R3_WR_00, AVCAM_R3_WR_R1_00),
            (VT4K_R3_WR_04, AVCAM_R3_WR_R1_04),
            (VT4K_R3_WR_08, AVCAM_R3_WR_R1_08),
            (VT4K_R3_WR_0C, AVCAM_R3_WR_R1_0C),
            (VT4K_R3_WR_10, AVCAM_R3_WR_R1_10),
            (VT4K_R3_WR_18, AVCAM_R3_WR_R1_18),
            (VT4K_R3_WR_1C2024, AVCAM_R3_WR_R1_1C2024),
            (VT4K_R3_WR_R2_00, AVCAM_R3_WR_R2_00),
        ):
            mu.mem_write(vt_va - 16, ita_hdr + struct.pack("<I", fn_cb) * 1020)

        # Build VT4K_PER_SLOT cycling all 30 genuine `ldr r0, [r0, #4*k]; bx lr` getters!
        ng = len(self.per_slot_getters)
        ps_slots = [self.per_slot_getters[s % ng] for s in range(1020)]
        mu.mem_write(VT4K_PER_SLOT - 16, ita_hdr + struct.pack(f"<{len(ps_slots)}I", *ps_slots))

        # Build OPS_OBJ multi-embedded-vptr arenas (0x20660010..0x20666010) + NZ1_OBJ (0x20650104)!
        for ops_va, vt_t in (
            (OPS_OBJ_RET0, VT4K_RET0),
            (OPS_OBJ_RET1, VT4K_RET1),
            (OPS_OBJ_NEG1, VT4K_NEG1),
            (OPS_OBJ_PERSLOT, VT4K_PER_SLOT),
        ):
            mu.mem_write(ops_va - 16, struct.pack("<I", vt_t) * 1024)
        mu.mem_write(0x20650000, b"\x01" * 0x4000)
        mu.mem_write(NZ1_OBJ, struct.pack("<I", VT4K_BX))

        mu.mem_write(LVL1, struct.pack("<I", LVL2) * (0x10000 // 4))
        mu.mem_write(LVL2, struct.pack("<I", LOW_LVL1) * (0x10000 // 4))
        mu.mem_write(LOW_LVL1, struct.pack("<I", 0x00034000) * (0x8000 // 4))
        mu.mem_write(0x00034000, struct.pack("<I", 0x00044000) * (0x8000 // 4))
        mu.mem_write(0x00044000, struct.pack("<I", 0x00054000) * (0x8000 // 4))
        mu.mem_write(0x00054000, struct.pack("<I", 0x00010001) * (0x8000 // 4))

        obj_default = struct.pack("<I", LVL1) * (0xC000 // 4)
        for p in (P0, P1, P2, P3):
            mu.mem_write(p - 0x4000, struct.pack("<I", LVL1) * (0x4000 // 4))
            mu.mem_write(p - 16, struct.pack("<4I", 0, 0, 0, TINFO_OBJ))
            mu.mem_write(p, obj_default)
        mu.mem_write(LVL2 - 16, struct.pack("<4I", 0, 0, 0, TINFO_OBJ))

        pnz1 = bytearray(struct.pack("<I", P_NZ_LVL2) * (0x10000 // 4))
        struct.pack_into("<I", pnz1, P_NZ_OBJ - 0x20340000, VT4K_RET0)
        mu.mem_write(0x20340000, bytes(pnz1))
        mu.mem_write(0x20350000, struct.pack("<I", 0x01010101) * (0x10000 // 4))
        self.obj_nz_4k = struct.pack("<I", P_NZ_OBJ) * (0x4000 // 4)
        self.obj_zero_4k = b"\x00" * 0x4000

        vt2_pg = struct.pack("<I", VT4K_BX) + b"\x00" * 4092
        vt1_pg = struct.pack("<I", VT4K_BX) + struct.pack("<I", SUB_VT2) * 1023
        cam_vt_pg = struct.pack("<I", SUB_VT1) * 1024
        mu.mem_write(SUB_VT2, vt2_pg)
        mu.mem_write(SUB_VT1, vt1_pg)
        for pg in range(0x20200000, 0x20310000, 0x1000):
            mu.mem_write(pg, cam_vt_pg)
        d2_pg = struct.pack("<I", SUB_VT2) * 1024
        d1_pg = struct.pack("<I", SUB_D2) * 1024
        cam_d_pg = struct.pack("<I", SUB_D1) * 1024
        mu.mem_write(SUB_D2, d2_pg)
        mu.mem_write(SUB_D1, d1_pg)
        for pg in range(0x20400000, 0x20580000, 0x1000):
            mu.mem_write(pg, cam_d_pg)
        vec_buf_pg = struct.pack("<I", SUB_VT2) * 32 + b"\x00" * (4096 - 128)
        vec_triples = struct.pack("<3I", VEC_BUF, VEC_BUF + 0x10, VEC_BUF + 0x80) * 85
        mu.mem_write(VEC_BUF, vec_buf_pg)
        mu.mem_write(VEC_OBJ, struct.pack("<I", VT4K_BX) + vec_triples[:4092])

        ifd4 = bytearray(0x4000)
        tags_list = [0x0100, 0x0101, 0x010F, 0x0110, 0x0112, 0x829A, 0x829D, 0x8827, 0x9000, 0x9201, 0x9202, 0x9204, 0x9207, 0x9209, 0x920A, 0x9400, 0x9405, 0xA002, 0xA003, 0xB020]
        struct.pack_into("<H", ifd4, 0, len(tags_list))
        for ti, tg in enumerate(tags_list):
            struct.pack_into("<HHII", ifd4, 2 + 12 * ti, tg, 4, 1, 1)
        ifd2 = bytearray(0x4000)
        struct.pack_into("<H", ifd2, 0, len(tags_list))
        for ti, tg in enumerate(tags_list):
            struct.pack_into("<HHII", ifd2, 2 + 12 * ti, tg, 3, 1, 1)
        mu.mem_write(IFD4_VA, bytes(ifd4))
        mu.mem_write(IFD2_VA, bytes(ifd2))
        mu.mem_write(EXIF_CTX, struct.pack("<I", IFD4_VA) * (0x8000 // 4))
        mu.mem_write(EXIF_HOLDER, struct.pack("<I", EXIF_CTX) * (0x2000 // 4))
        mu.mem_write(ZERO_CTX, b"\x00" * 0x8000)
        mu.mem_write(ZERO_HOLDER, struct.pack("<I", ZERO_CTX) * (0x2000 // 4))

        self.dmm_obj_va = 0x205B0000
        self.dmm_hptr_va = 0x205B4000
        h0 = self.dmm_handles[0] if self.dmm_handles else 0x01010403
        mu.mem_write(self.dmm_obj_va + 0x2000, struct.pack("<4I", VT4K_RET0, h0, 0x113, 1) * 256)
        mu.mem_write(self.dmm_obj_va, struct.pack("<I", self.dmm_obj_va + 0x2000) * 1024)
        mu.mem_write(self.dmm_hptr_va, struct.pack("<I", h0) * 1024)

    def cow_write(self, addr: int, data: bytes) -> None:
        if not data:
            return
        lo = addr & ~0xFFF
        hi = ((addr + len(data) - 1) & ~0xFFF) + 0x1000
        for pg in range(lo, hi, 0x1000):
            if pg not in self.cow:
                self.cow[pg] = bytes(self.mu.mem_read(pg, 0x1000))
        self.mu.mem_write(addr, data)

    def cow_rollback(self) -> None:
        self.cow_enabled = False
        try:
            for pg, orig in self.cow.items():
                self.mu.mem_write(pg, orig)
            self.cow.clear()
            self.kmalloc_cur[0] = self.km_boot
            self.hwtimer_tick[0] = self.hwtimer_boot
        finally:
            self.cow_enabled = True

    def _call_helper_cow(self, fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> None:
        mu = self.mu
        it_mask = (3 << 25) | (0x3F << 10)
        cpsr = mu.reg_read(UC_ARM_REG_CPSR)
        if cpsr & it_mask:
            mu.reg_write(UC_ARM_REG_CPSR, cpsr & ~it_mask)
        mu.reg_write(UC_ARM_REG_R0, r0 & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_R1, r1 & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_R2, r2 & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_R3, r3 & 0xFFFFFFFF)
        mu.reg_write(UC_ARM_REG_SP, self.sp_init - 0x800)
        mu.reg_write(UC_ARM_REG_LR, (self.ret_base | 1) if (fn_va & 1) else self.ret_base)
        try:
            mu.emu_start(fn_va, self.ret_base, count=25_000)
        except UcError:
            pass

    def run_spec_v23(self, entry_va: int, spec: dict, tpcs: list[int]) -> tuple[int | None, bool]:
        mu = self.mu
        tpcs.clear()
        self.stub_hits.clear()
        self.unhandled_ext_hits.clear()
        mu.reg_write(UC_ARM_REG_C13_C0_3, self.threads)
        try:
            if spec.get("uipc_off", False):
                self.cow_write(0x00100000, self.uipc_pre_snap)
            else:
                q_cb = spec.get("q_cb")
                q_ids = spec.get("q_ids", [])
                sem_ids = spec.get("sem_ids", [])
                enq = bool(spec.get("enq", False))
                if q_cb and (q_ids or sem_ids):
                    cb = (
                        self.avcam_ret1_cb if q_cb == "ret1"
                        else AVCAM_NEG1_BX if q_cb == "neg1"
                        else self.avcam_ret0_cb
                    )
                    ret_f = 0 if q_cb == "ret0" else (2 if q_cb == "neg1" else 1)
                    for idx_q, q in enumerate(q_ids[:10]):
                        self._call_helper_cow(self.uipc_fns["osal_reg_msg_queue_cb"], q, cb, 16, 0)
                        self._call_helper_cow(self.uipc_fns["osal_reg_sync_msg_queue_cb"], q, ARENA + 0x74000 + 8 * idx_q, cb, ret_f)
                        if enq:
                            slot = ARENA + 0x72000
                            self.cow_write(slot, b"\x00" * 16)
                            self._call_helper_cow(self.uipc_fns["osal_valloc_msg_wait"], q, slot, 0x40, 0)
                            mp = struct.unpack_from("<I", bytes(mu.mem_read(slot, 4)), 0)[0]
                            if mp:
                                self.cow_write(mp, struct.pack("<4I", 1, 0, 0, 0))
                                self._call_helper_cow(self.uipc_fns["osal_snd_msg"], q, mp, 0, 0)
                        for _ in range(3):
                            self._call_helper_cow(self.uipc_fns["osal_sig_sem"], q)
                    for sid in sem_ids[:8]:
                        for _ in range(4):
                            self._call_helper_cow(self.uipc_fns["osal_sig_sem"], sid)

            rtos_mode = int(spec.get("rtos", 0))
            for fid in spec.get("flg_ids", [])[:8]:
                if rtos_mode == 1:
                    self._call_helper_cow(0x635DCEF8 | 1, fid, 0xFFFFFFFF)
                elif rtos_mode == 2:
                    self._call_helper_cow(0x635DCF06 | 1, fid, 0)
                elif rtos_mode == 3:
                    self._call_helper_cow(0x635DCF14 | 1, fid, 0)
            if rtos_mode == 3:
                for sid in spec.get("lsem_ids", [])[:8]:
                    self._call_helper_cow(0x635DCE08 | 1, sid, 0)

            if spec.get("pool_off", False):
                self.cow_write(POOL1_SINGLETON_VA, b"\x00" * 64)
                self.cow_write(POOL2_SINGLETON_VA, b"\x00" * 64)
                self.cow_write(POOL3_SINGLETON_VA, b"\x00" * 64)
            if spec.get("bkup_off", False):
                self.cow_write(0x00400000, self.bkup_pre_snap)
                self.cow_write(BKUP_COUNT_VA, struct.pack("<I", 0))

            zs = bool(spec.get("zs", False))
            nz_objs = bool(spec.get("nz_objs", False))
            lf = spec.get("lf", "ptr")
            if zs:
                for p in (P0, P1, P2, P3):
                    self.cow_write(p, self.obj_zero_4k)
                self.cow_write(LOW_LVL1, b"\x00" * 0x1000)
                self.cow_write(LVL1, b"\x00" * 0x1000)
            elif nz_objs:
                for p in (P0, P1, P2, P3):
                    self.cow_write(p, self.obj_nz_4k)
            if lf == "one":
                self.cow_write(LOW_LVL1, struct.pack("<I", 1) * 1024)
            elif lf == "zero" and not zs:
                self.cow_write(LOW_LVL1, b"\x00" * 0x1000)

            vt = spec.get("vt")
            if vt is not None and not zs:
                vb = struct.pack("<I", vt)
                for p in (P0, P1, P2, P3, P_NZ_OBJ, P_NZ_LVL2, LVL1, LVL2):
                    self.cow_write(p, vb)
                if vt == VT4K_DEREF4:
                    lb = struct.pack("<I", LOW_LVL1)
                    for p in (P0, P1, P2, P3, P_NZ_OBJ, LVL1):
                        self.cow_write(p + 4, lb)

            cont_m = int(spec.get("cont", 0))
            if cont_m == 1:
                pair = struct.pack("<2I", LOW_LVL1, 1) * 16
                for p in (P0, P1, P2, P3):
                    self.cow_write(p + 8, pair)
            elif cont_m == 2:
                pair = struct.pack("<2I", 1, LOW_LVL1) * 16
                for p in (P0, P1, P2, P3):
                    self.cow_write(p + 8, pair)
            elif cont_m == 5:
                cb_b = struct.pack("<I", AVCAM_RET0_BX) * 64
                for p in (P0, P1, P2, P3, P_NZ_OBJ, P_NZ_LVL2, LOW_LVL1, LVL1):
                    self.cow_write(p, cb_b)
            elif cont_m == 6:
                cb_b = struct.pack("<I", self.avcam_ret1_cb) * 64
                for p in (P0, P1, P2, P3, P_NZ_OBJ, P_NZ_LVL2, LOW_LVL1, LVL1):
                    self.cow_write(p, cb_b)

            pbss_m = spec.get("pbss", "pnz")
            if pbss_m == "pnz":
                pnz_b = struct.pack("<I", P_NZ_OBJ)
                for ba in spec.get("zb", []):
                    self.cow_write(ba, pnz_b)
            elif pbss_m == "ones":
                ones_b = struct.pack("<I", 0x01010101)
                for ba in spec.get("zb", []):
                    self.cow_write(ba, ones_b)
            elif pbss_m == "ops0":
                ops_b = struct.pack("<I", OPS_OBJ_RET0)
                for ba in spec.get("zb", []):
                    self.cow_write(ba, ops_b)
            elif pbss_m == "opsps":
                ops_b = struct.pack("<I", OPS_OBJ_PERSLOT)
                for ba in spec.get("zb", []):
                    self.cow_write(ba, ops_b)

            stk_m = int(spec.get("stk", 0))
            if stk_m == 1:
                mu.mem_write(self.sp_init, struct.pack("<I", P_NZ_OBJ) * 14)
            elif stk_m == 2:
                mu.mem_write(self.sp_init, struct.pack("<I", 1) * 14)
            else:
                mu.mem_write(self.sp_init, b"\x00" * 56)

            for a, rsz, v in spec.get("bp", []):
                fmt = "<B" if rsz == 1 else ("<H" if rsz == 2 else "<I")
                mask = (1 << (8 * rsz)) - 1
                if self.sp_init <= a < self.sp_init + 0x40:
                    mu.mem_write(a, struct.pack(fmt, v & mask))
                else:
                    self.cow_write(a, struct.pack(fmt, v & mask))

            it_mask = (3 << 25) | (0x3F << 10)
            cpsr = mu.reg_read(UC_ARM_REG_CPSR)
            if cpsr & it_mask:
                mu.reg_write(UC_ARM_REG_CPSR, cpsr & ~it_mask)
            mu.reg_write(UC_ARM_REG_FPSCR, 0)

            f64_m = int(spec.get("f64", 0))
            for dr, dv in zip((UC_ARM_REG_D0, UC_ARM_REG_D1, UC_ARM_REG_D2, UC_ARM_REG_D3), VFP_F64_PRESETS.get(f64_m, VFP_F64_PRESETS[0])):
                mu.reg_write(dr, dv)
            for dr in (UC_ARM_REG_D4, UC_ARM_REG_D5, UC_ARM_REG_D6, UC_ARM_REG_D7):
                mu.reg_write(dr, 0)

            f32_m = int(spec.get("f32", 0))
            if f32_m != 0:
                for sr, sv in zip((UC_ARM_REG_S0, UC_ARM_REG_S1, UC_ARM_REG_S2, UC_ARM_REG_S3), VFP_F32_PRESETS[f32_m]):
                    mu.reg_write(sr, sv)

            r0, r1, r2, r3 = spec["regs"]
            mu.reg_write(UC_ARM_REG_R0, r0 & 0xFFFFFFFF)
            mu.reg_write(UC_ARM_REG_R1, r1 & 0xFFFFFFFF)
            mu.reg_write(UC_ARM_REG_R2, r2 & 0xFFFFFFFF)
            mu.reg_write(UC_ARM_REG_R3, r3 & 0xFFFFFFFF)
            for reg_cs, sent in zip(CALLEE_SAVED, SENTINELS):
                mu.reg_write(reg_cs, sent)
            mu.reg_write(UC_ARM_REG_SP, self.sp_init)
            mu.reg_write(UC_ARM_REG_LR, self.ret_base | 1)

            self.stub_hits.clear()
            self.unhandled_ext_hits.clear()
            tpcs.clear()

            t0 = time.perf_counter()
            ok = False
            try:
                mu.emu_start(entry_va | 1, self.ret_base, count=65_000)
                ok = True
            except UcError:
                ok = False
            dt = time.perf_counter() - t0

            if (
                not ok
                or mu.reg_read(UC_ARM_REG_PC) != self.ret_base
                or mu.reg_read(UC_ARM_REG_SP) != self.sp_init
                or self.stub_hits
                or self.unhandled_ext_hits
            ):
                was_to = (dt >= 0.0025 and mu.reg_read(UC_ARM_REG_PC) != self.ret_base)
                return None, was_to
            for reg_cs, sent in zip(CALLEE_SAVED, SENTINELS):
                if mu.reg_read(reg_cs) != sent:
                    return None, False
            return mu.reg_read(UC_ARM_REG_R0), False
        finally:
            self.cow_rollback()

    def run_spec_e5020(self, entry_va: int, spec: dict, tpcs: list[int]) -> int | None:
        rv, _ = self.run_spec_v23(entry_va, spec, tpcs)
        return rv


class OfflineS9RS3BandV23SubsysPerSlotOutstructTests(unittest.TestCase):
    """Offline CI checks for s3-band-upgrades-7.jsonl and verbatim 0x63630058 output-struct writer."""

    def test_ledger_is_sorted_disjoint_and_shard_synced(self) -> None:
        self.assertTrue(UP7_LEDGER.is_file())
        self.assertTrue(EVIDENCE_PATH.is_file())

        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        fn = shards["9R"]["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])
        self.assertTrue(any("E5020" in n for n in shards["9R"]["notes"]))

        up7_rows = leaf_specs.read_ledger(UP7_LEDGER)
        self.assertEqual(len(up7_rows), 28)

        up7_vas = [int(r["va"], 16) for r in up7_rows]
        self.assertEqual(up7_vas, sorted(set(up7_vas)))
        self.assertTrue(all(SLOT3_BAND_MIN <= v < SLOT3_BAND_MAX for v in up7_vas))

        prior_dec_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*functions*.jsonl")):
            for rec in leaf_specs.read_ledger(p):
                st = rec.get("state") or ("DECOMPILED" if "decompiled" in p.name else "SPEC_READY")
                if st == "DECOMPILED":
                    prior_dec_vas.add(int(rec["va"], 16))
        self.assertTrue(set(up7_vas).issubset(prior_dec_vas))

        other_up_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*upgrades*.jsonl")):
            if p.name == UP7_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                other_up_vas.add(int(rec["va"], 16))
        self.assertEqual(set(up7_vas) & other_up_vas, set())

    def test_verbatim_r3_outstruct_writer_0x63630058_in_unicorn(self) -> None:
        blob = bytes.fromhex(VERBATIM_R3_WR_1C2024_0X63630058_HEX)
        self.assertEqual(len(blob), 8)
        insns = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(blob, 0x63630058))
        self.assertEqual([i.mnemonic for i in insns], ["str", "strh", "str", "bx"])

        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for pg in (0x20020000, 0x63630000, 0x71000000):
            mu.mem_map(pg, 0x2000, UC_PROT_ALL)
        mu.mem_write(0x63630058, blob)
        mu.mem_write(0x20020000, b"\x00" * 64)
        mu.reg_write(UC_ARM_REG_SP, 0x71001F00)
        mu.reg_write(UC_ARM_REG_LR, 0x63630100 | 1)
        mu.reg_write(UC_ARM_REG_R1, 0x20020000)
        mu.reg_write(UC_ARM_REG_R3, 0x63630059)
        mu.emu_start(0x63630058 | 1, 0x63630100, count=16)
        self.assertEqual(struct.unpack("<I", mu.mem_read(0x2002001C, 4))[0], 0x63630059)
        self.assertEqual(struct.unpack("<H", mu.mem_read(0x20020020, 2))[0], 0x0059)
        self.assertEqual(struct.unpack("<I", mu.mem_read(0x20020024, 4))[0], 0x63630059)

    def test_live_suite_skips_cleanly_without_firmware(self) -> None:
        with mock.patch.dict(os.environ, {"AVCAM_BIN": "__missing__"}):
            self.assertIsNone(_find_tar_and_db())
            with self.assertRaises(unittest.SkipTest):
                LiveS9RS3BandV23SubsysPerSlotOutstructTests.setUpClass()


class LiveS9RS3BandV23SubsysPerSlotOutstructTests(unittest.TestCase):
    """Live forward and reverse-order cold re-verification of all 28 SPEC_READY E5020 contracts."""

    harness: _ReplayHarnessE5020 | None = None
    index: leaf_specs.Index | None = None
    book: lv3.WitnessBookV3 | None = None

    @classmethod
    def setUpClass(cls) -> None:
        found = _find_tar_and_db()
        if found is None:
            raise unittest.SkipTest("Local ILCE-6400 firmware or avcam_map.sqlite not present")
        tar_root, db_path = found
        cls.harness = _ReplayHarnessE5020(tar_root)
        cls.index = leaf_specs.Index(db_path)
        cls.book = lv3.WitnessBookV3(cls.harness.img, cls.index, db_path, REPO_ROOT)

    def test_per_slot_getters_and_forward_and_reverse_re_verify_all_28_e5020_contracts(self) -> None:
        assert self.harness is not None and self.index is not None and self.book is not None
        h = self.harness
        self.assertEqual(hashlib.sha256(h.img).hexdigest(), AVCAM_SHA256)
        self.assertEqual(len(h.per_slot_getters), 30)

        h.cow_write(P0, struct.pack("<3I", VT4K_PER_SLOT, 0x11112222, 0x33334444))
        r_g0 = h.call_boot(h.per_slot_getters[0], P0)
        r_g1 = h.call_boot(h.per_slot_getters[1], P0)
        h.cow_rollback()
        self.assertEqual(r_g0, 0x11112222)
        self.assertEqual(r_g1, 0x33334444)

        up7_rows = leaf_specs.read_ledger(UP7_LEDGER)
        self.assertEqual(len(up7_rows), 28)

        for ordered_rows in (up7_rows, list(reversed(up7_rows))):
            for row in ordered_rows:
                va = int(row["va"], 16)
                sz, _reg, orig = self.index.rows[va]
                raw = h.img[va - BASE : va - BASE + sz]
                self.assertEqual(hashlib.sha256(raw).hexdigest(), row["body_sha256"], row["va"])

                entry_va = int(row.get("entry_va", row["va"]), 16)
                decode_end_va = int(row["decode_end_va"], 16)
                res = lv6.resolve_and_decode_v6(self.book, va, sz, orig)
                if res is not None and res[2] is not None and decode_end_va == va + sz and entry_va == res[0]:
                    local_pcs, req_raw, *_ = res[2]
                else:
                    cfg_ext = _decode_local_cfg_v22(h.img, self.book.md_strict, entry_va, decode_end_va, max_insns=2048)
                    self.assertIsNotNone(cfg_ext, row["va"])
                    assert cfg_ext is not None
                    local_pcs, req_raw, *_ = cfg_ext

                dead = tv3.find_unsatisfiable_partition_edges(h.img, self.book.md_strict, local_pcs, req_raw)
                req_set = {e for e in req_raw if e not in dead}
                min_pc = min(entry_va, min(local_pcs))
                end_bound = max(decode_end_va, max(local_pcs) + 4)

                v_tpcs: list[int] = []
                vhk = h.mu.hook_add(
                    UC_HOOK_CODE,
                    lambda _u, a, _s, _d, lp=local_pcs: v_tpcs.append(a) if a in lp else None,
                    begin=min_pc,
                    end=end_bound,
                )
                vis: set[int] = set()
                edg: set[tuple[int, int]] = set()
                rets: list[str] = []
                try:
                    for sp in row["winning_specs"]:
                        rv = h.run_spec_e5020(entry_va, sp, v_tpcs)
                        self.assertIsNotNone(rv, f"Failed spec on {row['va']}")
                        assert rv is not None
                        rets.append(f"0x{rv:08x}")
                        vis.update(v_tpcs)
                        edg.update(set(zip(v_tpcs, v_tpcs[1:])) & req_set)
                finally:
                    h.mu.hook_del(vhk)

                self.assertEqual(vis, local_pcs, f"Incomplete insns on {row['va']}")
                self.assertTrue(req_set.issubset(edg), f"Missing edges on {row['va']}")
                self.assertEqual(rets, row["sample_returns"], f"Return mismatch on {row['va']}")


if __name__ == "__main__":
    unittest.main()
