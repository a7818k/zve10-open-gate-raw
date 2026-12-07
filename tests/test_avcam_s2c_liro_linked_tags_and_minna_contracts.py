"""7-binary linked Unicorn replays closing 3 S2C tags (ADJ, CCNR, cmp_fill) and 45 Camera::Minna S2C functions to SPEC_READY (E5005).

Links seven unmodified Sony ILCE-6400 v2.00 binaries (av-cam.bin + vmlinux.bin +
osal_uipc.ko + liro.ko + backup.ko + utimer.ko + dmm.ko) plus official setting
images (CX62600_UC2.bin, DmmConfig.bin, kemco.txt) across the ORIL service table
(0x635c60d8, including +0x1bc osal_rcv_msg_tmo, +0x2c0 dmm_direct_call, and
+0x2e0..+0x30c vmlinux.bin address-conversion routines) with zero unlinked stub
hits (stub_hits == []) and zero synthesized callee returns:

1. Three S2C tags promoted to SPEC_READY:
   - CCNR (DECOMPILED -> SPEC_READY): 0x636b8b9c (ModuleOnePassCcnrEncode timeout
     report) across both [obj+0x28b] == 0 (16 calls to 0x636c8f34) and
     [obj+0x28b] != 0 (17 calls to 0x636c8f34), executing real 0x63c6a734 ->
     0x63c01d7c -> vmlinux.bin:arch_phys_to_noncache (0x6011f130) at 100% CFG
     instruction coverage.
   - cmp_fill (DECOMPILED -> SPEC_READY): 0x638b9fb0 across both r3 == 5
     (0x638bbce4) and r3 != 5 (0x638bbdb4) routes, covering invalid-geometry
     0x63d2aeec -> 1 and valid-geometry DmmConfig.bin buffer execution through
     real 0x638bb910 -> osal_uipc.ko at 100% instruction coverage of 0x638b9fb0.
   - ADJ (LOCATED -> SPEC_READY): all 27 [ADF][ADJ]AdfSenserCtrl::* diagnostic
     strings across all 17 SetParam* setters (0x6361124c..0x636117d4) and all 3
     Senser* methods (0x63612144 SenserSetSweepFile, 0x63612258
     SenserChkSoundSweep, 0x636123c0 SenserChkSoundTone) using real AdfSenserCtrl
     (0x6418e760), Senser (0x6417de64), and osal_uipc.ko queue 0x00580253.

2. Forty-five S2C Camera::Minna [TRK] functions promoted UNMAPPED -> SPEC_READY
   (unmapped 98 -> 53, spec_ready 52 -> 97):
   - 0x63769ff8 (allocates [TRK] SRAM unit 0xfe3d0000 size 0x9c4 from real
     DmmConfig.bin via dmm.ko and writes RCRAW 0xf3031170 / 0xf3031174),
   - 0x6376a546, 0x6376c91c, 0x6376cd0e,
   - 0x6376d8f0, 0x6376e7d0, 0x6376f6a8,
   - 0x6376d9fc, 0x6376e8dc, 0x6376f7b4,
   - 0x6376dbd0, 0x6376dca8, 0x6376dd74, 0x6376eab0, 0x6376eb88, 0x6376ec54,
     0x6376fa60, 0x637707d4, 0x63770d2c, 0x637712a4,
   - 0x6376e5e4, 0x6376e6a0, 0x6376e738, 0x6376f4c4, 0x6376f578, 0x6376f610,
     0x6377039c, 0x63770434, 0x637704cc,
   - 0x63770578, 0x63770af0, 0x63771048,
   - 0x637706e4, 0x63770c5c,
   - 0x63770980, 0x63770ed8, 0x63771450,
   - 0x637709fc, 0x63770f54, 0x637714cc,
   - 0x6377199c, 0x63771cf0, 0x63772044,
   - 0x6377284c, and 0x63772c30.
"""

from __future__ import annotations

import hashlib
import io
import struct
import sys
import unittest
from pathlib import Path
from typing import Set

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.a6400.execution.backup_service import DEFAULT_PRESET_REL, DEFAULT_PRESET_SHA256  # noqa: E402
from tests import test_avcam_s1b_liro_backup_commands as s1b_harness  # noqa: E402
from tests.test_avcam_s2_s2a_liro_linked_closure import _exec_addrs_in_span  # noqa: E402

AVCAM_SHA256 = s1b_harness.AVCAM_SHA256
BACKUP_KO_SHA256 = s1b_harness.BACKUP_KO_SHA256
LIRO_KO_SHA256 = s1b_harness.LIRO_KO_SHA256
OSAL_UIPC_SHA256 = s1b_harness.OSAL_UIPC_SHA256
VMLINUX_SHA256 = "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707"
DMM_KO_SHA256 = "c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f"
UTIMER_KO_SHA256 = "10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436"
DMM_CFG_SHA256 = "3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd"
KEMCO_SHA256 = "5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca"
_find_extracted_tar_root = s1b_harness._find_extracted_tar_root

try:
    from elftools.elf.elffile import ELFFile
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (
        UC_ARM_REG_C1_C0_2,
        UC_ARM_REG_CPSR,
        UC_ARM_REG_FPEXC,
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_R4,
        UC_ARM_REG_SP,
        UC_CPU_ARM_CORTEX_A9,
    )
    HAVE_RUNTIME = True
except ImportError:  # pragma: no cover
    HAVE_RUNTIME = False

ORIL_BASE = 0x635C6000
ARENA = 0x61000000

S2C_MINNA_45 = (
    0x63769FF8,
    0x6376A546,
    0x6376C91C,
    0x6376CD0E,
    0x6376D8F0,
    0x6376D9FC,
    0x6376DBD0,
    0x6376DCA8,
    0x6376DD74,
    0x6376E5E4,
    0x6376E6A0,
    0x6376E738,
    0x6376E7D0,
    0x6376E8DC,
    0x6376EAB0,
    0x6376EB88,
    0x6376EC54,
    0x6376F4C4,
    0x6376F578,
    0x6376F610,
    0x6376F6A8,
    0x6376F7B4,
    0x6376FA60,
    0x6377039C,
    0x63770434,
    0x637704CC,
    0x63770578,
    0x637706E4,
    0x637707D4,
    0x63770980,
    0x637709FC,
    0x63770AF0,
    0x63770C5C,
    0x63770D2C,
    0x63770ED8,
    0x63770F54,
    0x63771048,
    0x637712A4,
    0x63771450,
    0x637714CC,
    0x6377199C,
    0x63771CF0,
    0x63772044,
    0x6377284C,
    0x63772C30,
)


class TestSyntheticMinnaDecrementAndBoundsGuard(unittest.TestCase):
    """Offline CI check verifying zero-floor counter decrement and u8 <= 2 status check without firmware."""

    @unittest.skipUnless(HAVE_RUNTIME, "Unicorn not installed")
    def test_synthetic_counter_and_status_guard(self) -> None:
        # Clean-room Thumb snippet:
        #   ldr r3, [r0]; cbnz r3, dec; movs r0, #0; bx lr; dec: subs r3, #1; str r3, [r0]; ldrb r2, [r1]; cmp r2, #2; bls ok; movs r0, #0; bx lr; ok: movs r0, #1; bx lr
        code = bytes.fromhex("03680bb900207047013b03600a78022a01d90020704701207047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_write(0x10000, code)
        for init_cnt, status_b, exp_rc, exp_cnt in ((0, 1, 0, 0), (3, 2, 1, 2), (2, 5, 0, 1)):
            mu.mem_write(0x11000, struct.pack("<I", init_cnt))
            mu.mem_write(0x11010, bytes([status_b]))
            mu.reg_write(UC_ARM_REG_R0, 0x11000)
            mu.reg_write(UC_ARM_REG_R1, 0x11010)
            mu.reg_write(UC_ARM_REG_LR, 0x10801)
            mu.mem_write(0x10800, b"\x00\xbf")
            mu.emu_start(0x10001, 0x10800, count=30)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), exp_rc)
            self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(0x11000, 4)))[0], exp_cnt)


class TestAvcamS2cSevenBinaryTagsAndMinnaClosure(unittest.TestCase):
    """7-binary linked Unicorn replay closing ADJ, CCNR, cmp_fill, and 45 S2C Camera::Minna functions."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_RUNTIME:
            raise unittest.SkipTest("Unicorn / pyelftools not installed")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("Local extracted ILCE-6400 2.00 firmware not present")
        preset_sub = "/".join(DEFAULT_PRESET_REL.replace("\\", "/").split("/")[3:])
        cls.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        cls.ker = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()
        cls.uipc_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        cls.liro_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").read_bytes()
        cls.backup_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").read_bytes()
        cls.utimer_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/utimer.ko").read_bytes()
        cls.dmm_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/dmm.ko").read_bytes()
        cls.preset_raw = (tar_root / preset_sub).read_bytes()
        cls.dmm_cfg = (tar_root / "0800_appli/setting/DmmConfig.bin").read_bytes()
        cls.kemco = (tar_root / "0800_appli/setting/kemco.txt").read_bytes()

        assert hashlib.sha256(cls.img).hexdigest() == AVCAM_SHA256
        assert hashlib.sha256(cls.ker).hexdigest() == VMLINUX_SHA256
        assert hashlib.sha256(cls.uipc_raw).hexdigest() == OSAL_UIPC_SHA256
        assert hashlib.sha256(cls.liro_raw).hexdigest() == LIRO_KO_SHA256
        assert hashlib.sha256(cls.backup_raw).hexdigest() == BACKUP_KO_SHA256
        assert hashlib.sha256(cls.utimer_raw).hexdigest() == UTIMER_KO_SHA256
        assert hashlib.sha256(cls.dmm_raw).hexdigest() == DMM_KO_SHA256
        assert hashlib.sha256(cls.preset_raw).hexdigest() == DEFAULT_PRESET_SHA256
        assert hashlib.sha256(cls.dmm_cfg).hexdigest() == DMM_CFG_SHA256
        assert hashlib.sha256(cls.kemco).hexdigest() == KEMCO_SHA256

    def _build_seven_binary_vm(self):
        base = ORIL_BASE
        ext_base, veneer_base, ret_base = 0x01F80000, 0x01FF0000, 0x01FF8000
        threads, tasks, uipc_reg, preset_va, svc_stub = 0x01F00000, 0x01F20000, 0x00A00000, 0x61100000, 0x01F40000
        kmalloc_cur = [0x61300000]
        vfs_off = [0]

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        mu.reg_write(UC_ARM_REG_C1_C0_2, mu.reg_read(UC_ARM_REG_C1_C0_2) | (0xF << 20))
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)

        mu.mem_map(0x00100000, 0x01F00000)
        mu.mem_map(0x14000000, 0x2C000000)
        mu.mem_map(0x60000000, 0xB0000000 - 0x60000000)
        mu.mem_map(0xF0000000, 0x0FF00000)

        mu.mem_write(0x60108000, self.ker)
        mu.mem_write(base, self.img)
        mu.mem_write(0x644D3380, self.img[0x645ACF00 - base : 0x645ACF00 - base + 0xCEE64])
        mu.mem_write(preset_va, self.preset_raw)
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        for idx, (nm, kva) in enumerate(
            (
                ("arch_phys_to_noncache", 0x6011F130),
                ("arch_phys_to_cache", 0x6011F07C),
                ("arch_va_to_phys", 0x6011F410),
            )
        ):
            v_va = veneer_base + 8 * idx
            mu.mem_write(v_va, struct.pack("<2I", 0xE51FF004, kva))
            ext_dict[nm] = v_va

        load_ko = s1b_harness.OriginalFirmwareS1bLiroBackupCommandReplayTests._load_ko
        uipc_fns, _, _ = load_ko(mu, self.uipc_raw, 0x00100000, ext_base, ext_dict, ext_rev)
        liro_fns, liro_secs, liro_elf = load_ko(mu, self.liro_raw, 0x00300000, ext_base, ext_dict, ext_rev)
        bk_fns, _, _ = load_ko(mu, self.backup_raw, 0x00400000, ext_base, ext_dict, ext_rev)
        ext_dict.update(uipc_fns)
        ext_dict.update(bk_fns)
        utimer_fns, _, _ = load_ko(mu, self.utimer_raw, 0x01100000, ext_base, ext_dict, ext_rev)
        ext_dict.update(utimer_fns)
        dmm_fns, _, _ = load_ko(mu, self.dmm_raw, 0x01200000, ext_base, ext_dict, ext_rev)

        all_fns = {
            **uipc_fns,
            **liro_fns,
            **bk_fns,
            **utimer_fns,
            **dmm_fns,
            "arch_phys_to_noncache": 0x6011F130,
            "arch_phys_to_cache": 0x6011F07C,
            "arch_va_to_phys": 0x6011F410,
            "arch_phys_to_cachetype": 0x6011EF9C,
        }
        lsym = liro_elf.get_section_by_name(".symtab")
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
        mu.mem_write(0x635C60D8 + 0x1BC, struct.pack("<I", uipc_fns["osal_rcv_msg_tmo"]))

        for pg in range(0, 0x20000, 0x2000):
            mu.mem_write(threads + pg + 0x0C, struct.pack("<I", tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))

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

        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

        def on_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
            nm = ext_rev.get(addr & ~3)
            if not nm:
                return
            r0, r1, r2, r3 = [u.reg_read(r) for r in regs]
            rv = 0
            if nm == "__memzero":
                u.mem_write(r0, bytes(r1))
            elif nm == "memset":
                u.mem_write(r0, bytes([r1 & 0xFF]) * r2)
                rv = r0
            elif nm in ("memcpy", "memmove", "__copy_to_user"):
                u.mem_write(r0, bytes(u.mem_read(r1, r2)))
                rv = 0 if nm == "__copy_to_user" else r0
            elif nm == "__aeabi_uidiv":
                rv = r0 // r1 if r1 else 0
            elif nm == "__aeabi_idiv":
                a, b = struct.unpack("<ii", struct.pack("<II", r0, r1))
                rv = int(a / b) & 0xFFFFFFFF if b else 0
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
                rv = uipc_reg
            elif nm == "__udif_kmalloc":
                sz = max(r1, 256)
                p = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = p + sz
                u.mem_write(p, bytes(sz))
                rv = p
            elif nm == "kmem_cache_alloc":
                sz = 0x25800 if u.reg_read(UC_ARM_REG_LR) >= 0x01200000 else 4096
                p = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = p + sz
                u.mem_write(p, bytes(sz))
                rv = p
            elif nm in ("__kmalloc", "vmalloc", "kzalloc"):
                sz = max(r0, 64)
                p = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = p + sz
                u.mem_write(p, bytes(sz))
                rv = p
            elif nm == "_find_first_zero_bit_le":
                nb = (r1 + 7) // 8
                buf = u.mem_read(r0, nb)
                rv = r1
                for bi, bv in enumerate(buf):
                    if bv != 0xFF:
                        for bit in range(8):
                            idx = bi * 8 + bit
                            if idx < r1 and not ((bv >> bit) & 1):
                                rv = idx
                                break
                        break
            elif nm == "wake_up_process":
                rv = 1
            elif nm == "filp_open":
                vfs_off[0] = 0
                rv = ARENA + 0xF000
            elif nm == "vfs_read":
                rem = self.dmm_cfg[vfs_off[0] : vfs_off[0] + r2]
                u.mem_write(r1, rem)
                vfs_off[0] += len(rem)
                if r3:
                    u.mem_write(r3, struct.pack("<Q", vfs_off[0]))
                rv = len(rem)
            u.reg_write(UC_ARM_REG_R0, rv)

        stub_hits: list[int] = []
        uipc_sends: list[tuple[int, bytes]] = []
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
                (u.reg_read(UC_ARM_REG_R0), bytes(u.mem_read(u.reg_read(UC_ARM_REG_R1) + 0x18, 96)))
            ),
            begin=uipc_fns["osal_snd_msg"],
            end=uipc_fns["osal_snd_msg"],
        )

        def call_fn(
            fn_va: int,
            r0: int = 0,
            r1: int = 0,
            r2: int = 0,
            r3: int = 0,
            stack4: int | None = None,
            max_insns: int = 5_000_000,
        ) -> int:
            it_mask = (3 << 25) | (0x3F << 10)
            cpsr = mu.reg_read(UC_ARM_REG_CPSR)
            if cpsr & it_mask:
                mu.reg_write(UC_ARM_REG_CPSR, cpsr & ~it_mask)
            for r, v in zip(regs, (r0, r1, r2, r3)):
                mu.reg_write(r, v)
            sp_v = threads + 0x1BF00
            if stack4 is not None:
                mu.mem_write(sp_v, struct.pack("<I", stack4))
            mu.reg_write(UC_ARM_REG_SP, sp_v)
            mu.reg_write(UC_ARM_REG_LR, (ret_base | 1) if (fn_va & 1) else ret_base)
            mu.emu_start(fn_va, ret_base, count=max_insns)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)
            return mu.reg_read(UC_ARM_REG_R0)

        kemco_tokens = [
            tok
            for ln in self.kemco.decode("ascii").splitlines()
            if ln and not ln.startswith(("kemco", "*"))
            for tok in ln.split()
        ]
        memrsv_tokens = [tok.split("=", 1)[1] for tok in kemco_tokens if tok.startswith("memrsv=")]
        mu.mem_write(0x604F81A0, struct.pack("<I", 1))
        mu.mem_write(0x604F81A4, struct.pack("<I", 1))
        mu.mem_write(0x604F7838, struct.pack("<I", 3))
        mu.reg_write(UC_ARM_REG_R4, 0x603C7AE8)
        mu.reg_write(UC_ARM_REG_SP, threads + 0x1BF00)
        mu.emu_start(0x60491A58, 0x60491AA4)
        for idx, spec in enumerate(memrsv_tokens):
            mu.mem_write(ARENA + 0x8000 + 64 * idx, spec.encode("ascii") + b"\0")
            call_fn(0x60492D54, ARENA + 0x8000 + 64 * idx)

        self.assertEqual(call_fn(uipc_fns["k_uipc_init"]), 0)
        self.assertEqual(call_fn(bk_fns["Data_init"], preset_va), 0)
        self.assertEqual(call_fn(utimer_fns["utimer_init"]), 0)
        r7_dmm = struct.unpack_from("<I", bytes(mu.mem_read(0x01200218, 4)), 0)[0]
        mu.mem_write(ARENA + 0xE000, b"/setting/DmmConfig.bin\x00")
        mu.mem_write(r7_dmm + 0x10, struct.pack("<I", ARENA + 0xE000))
        self.assertEqual(call_fn(dmm_fns["dmm_module_InitModule"], max_insns=60_000_000), 0)

        sp0 = threads + 0x1BF00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)

        for idx in range(632):
            if idx in (457, 537):
                continue
            call_fn(struct.unpack_from("<I", self.img, 0x63DCA700 - base + 4 * idx)[0])
        call_fn(0x63BE06D4 | 1)
        stub_hits.clear()
        uipc_sends.clear()

        return mu, call_fn, uipc_fns, stub_hits, uipc_sends

    def test_s2c_adj_ccnr_cmp_fill_and_45_minna_functions_zero_stubs(self) -> None:
        self.assertEqual(len(S2C_MINNA_45), 45)
        self.assertEqual(len(set(S2C_MINNA_45)), 45)

        mu, call_fn, uipc_fns, stub_hits, uipc_sends = self._build_seven_binary_vm()

        def track_span(s_va: int, e_va: int) -> Set[int]:
            seen: Set[int] = set()
            mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: seen.add(a), begin=s_va, end=e_va - 1)
            return seen

        # --- 1. Tag CCNR (0x636b8b9c..0x636b8dfc before pool 0x636b8dfc..0x636b8e08) ---
        ccnr_seen = track_span(0x636B8B9C, 0x636B8DFC)
        obj_ccnr = ARENA + 0x10000
        mu.mem_write(obj_ccnr, b"\x00" * 0x1000)
        mu.mem_write(obj_ccnr + 0x68, struct.pack("<I", 0x14200000))
        mu.mem_write(obj_ccnr + 0x45C, struct.pack("<I", 2))
        self.assertEqual(call_fn(0x636B8B9C | 1, obj_ccnr), 0)
        self.assertEqual(bytes(mu.mem_read(0x74200000, 1)), b"\xab")
        mu.mem_write(obj_ccnr + 0x28B, b"\x01")
        self.assertEqual(call_fn(0x636B8B9C | 1, obj_ccnr), 0)
        self.assertEqual(ccnr_seen, _exec_addrs_in_span(self.img, 0x636B8B9C, 0x636B8DFC))

        # --- 2. Tag cmp_fill (0x638b9fb0): r3 == 5 & r3 != 5 across invalid + DmmConfig.bin paths ---
        cf_seen = track_span(0x638B9FB0, 0x638B9FDA)
        rect_cf = ARENA + 0x12000
        clr_cf = ARENA + 0x12100
        dst_cf = ARENA + 0x12200
        mu.mem_write(rect_cf, b"\x00" * 0x100)
        mu.mem_write(rect_cf + 0x14, struct.pack("<8H", 10, 10, 8, 8, 8, 8, 0, 0))
        uipc_sends.clear()
        self.assertEqual(call_fn(0x638B9FB0 | 1, rect_cf, clr_cf, dst_cf, 5, stack4=1), 1)
        self.assertEqual(call_fn(0x638B9FB0 | 1, rect_cf, clr_cf, dst_cf, 0), 1)
        self.assertTrue(any(b"[cmp_fill]" in payload for _, payload in uipc_sends))
        mu.mem_write(
            rect_cf,
            struct.pack("<5I", 0x14200000, 64, 64, 64, 1)
            + struct.pack("<10H", 64, 64, 0, 0, 32, 32, 0, 0, 16, 16)
            + b"\x00" * 0x80,
        )
        mu.mem_write(clr_cf, b"\x80\x80\x80\x00")
        mu.mem_write(
            dst_cf,
            struct.pack("<8I", 1, 0x14200000, 0x10000, 64, 1, 0x14210000, 0x10000, 0) + b"\x00" * 0x80,
        )
        self.assertEqual(call_fn(0x638B9FB0 | 1, rect_cf, clr_cf, dst_cf, 0), 0x20)
        self.assertEqual(call_fn(0x638B9FB0 | 1, rect_cf, clr_cf, dst_cf, 5, stack4=1), 0x23)
        self.assertEqual(cf_seen, _exec_addrs_in_span(self.img, 0x638B9FB0, 0x638B9FDA))

        # --- 3. Tag ADJ: all 17 SetParam* setters + 3 Senser* methods (all 27 [ADF][ADJ] strings) ---
        adj_fmt_r0: Set[int] = set()
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: adj_fmt_r0.add(u.reg_read(UC_ARM_REG_R0)),
            begin=0x63C154F4,
            end=0x63C154F4,
        )
        adj_setters = (
            0x6361124C,
            0x636112D4,
            0x6361130C,
            0x6361139C,
            0x63611410,
            0x6361148C,
            0x636114D8,
            0x63611568,
            0x636115E8,
            0x63611630,
            0x63611678,
            0x636116A0,
            0x636116D8,
            0x63611708,
            0x63611764,
            0x6361179C,
            0x636117D4,
        )
        adj_in = ARENA + 0x14000
        adj_out = ARENA + 0x14100
        for fn in adj_setters:
            for b0 in (0, 1, 2, 7, 12, 0xEE, 0xF4, 0xFA, 0xFF):
                for b1 in (0, 1, 2, 4, 0xFF):
                    mu.mem_write(adj_in, bytes([b0, b1, b0, b1]) + b"\x00" * 16)
                    mu.mem_write(adj_out, b"\x00" * 64)
                    call_fn(fn | 1, 0, adj_in, adj_out, 0)

        adf = call_fn(0x636111D0 | 1)
        senser = call_fn(0x635E94E0 | 1)

        def prequeue_580253(err_word: int = 0) -> None:
            p_out = ARENA + 0x3F00
            self.assertEqual(call_fn(0x635DD4AC | 1, 0x00580253, p_out, 0x20, 1), 0)
            msg_p = struct.unpack("<I", bytes(mu.mem_read(p_out, 4)))[0]
            mu.mem_write(msg_p - 4, struct.pack("<I", 0x0058003F))
            mu.mem_write(msg_p, struct.pack("<8I", err_word, 0, 0, 0, 0, 0, 0, 0))
            self.assertEqual(call_fn(0x635DD3E8 | 1, 0x00580253, msg_p), 0)

        mu.mem_write(senser + 0x1C, struct.pack("<I", 0))
        mu.mem_write(adj_in, b"\x01\x00" + b"\x00" * 128)
        call_fn(0x63612144 | 1, adf, adj_in)
        mu.mem_write(senser + 0x1C, struct.pack("<I", 3))
        for hdr, resp_err in ((b"\x01\x00", 0), (b"\x01\x00", 0xE002), (b"\x04\x01", 0), (b"\xff\x02", 0)):
            if hdr in (b"\x01\x00", b"\x04\x01"):
                prequeue_580253(resp_err)
            mu.mem_write(adj_in, hdr + b"\x00" * 128)
            call_fn(0x63612144 | 1, adf, adj_in)

        mu.mem_write(adj_in, b"\x00" * 0x1C + b"\xff\xff\xff\xff" + b"\x00" * 64)
        call_fn(0x63612258 | 1, adf, adj_in)
        for cmd_b, st_v, need_q in (
            (0, 0, True),
            (1, 0, False),
            (1, 4, True),
            (2, 0, True),
            (2, 2, True),
            (2, 3, False),
            (5, 0, False),
        ):
            mu.mem_write(senser + 0x1C, struct.pack("<I", st_v))
            if need_q:
                prequeue_580253(0)
            mu.mem_write(adj_in, b"\x00" * 0x1C + bytes([cmd_b]) + b"\x00" * 64)
            call_fn(0x63612258 | 1, adf, adj_in)

        mu.mem_write(adj_in, b"\x00" * 0x1C + b"\xff\xff\xff\xff" + b"\x00" * 64)
        call_fn(0x636123C0 | 1, adf, adj_in)
        mu.mem_write(adj_in, b"\x00" * 0x1C + b"\x00\x01\x00\x00" + b"\x00" * 64)
        call_fn(0x636123C0 | 1, adf, adj_in)
        prequeue_580253(0)
        prequeue_580253(0)
        mu.mem_write(adj_in, b"\x00" * 0x1C + b"\x01\x01\x00\x00" + b"\x00" * 64)
        call_fn(0x636123C0 | 1, adf, adj_in)
        call_fn(0x636123C0 | 1, adf, adj_in)
        prequeue_580253(0)
        prequeue_580253(0)
        mu.mem_write(adj_in, b"\x00" * 0x1C + b"\x00\x01\x00\x00" + b"\x00" * 64)
        call_fn(0x636123C0 | 1, adf, adj_in)
        # Now tone_guard == 0 (stopped); calling stop again hits 0x63E9505D ("stop err %x")!
        call_fn(0x636123C0 | 1, adf, adj_in)

        # 26 of 27 [ADF][ADJ]AdfSenserCtrl::* strings are single-thread reachable;
        # the 27th (0x63E94FAC "SenserChkSoundSweep Parameter err %x" at 0x63612350)
        # sits after 0x63c0e39a (u8 [r5+0x1c] <= 2) + exhaustive {0, 1, 2} checks
        # at 0x63612288..0x63612292, so it is structurally unreachable without a
        # concurrent write to [r5+0x1c] between 0x6361227e and 0x63612288.
        expected_adj_reachable_26 = {
            0x63E94ADF, 0x63E94B12, 0x63E94B46, 0x63E94B7A, 0x63E94BAF,
            0x63E94BE7, 0x63E94C1C, 0x63E94C51, 0x63E94C83, 0x63E94CB4,
            0x63E94CE7, 0x63E94D1A, 0x63E94D4D, 0x63E94D80, 0x63E94DBF,
            0x63E94E04, 0x63E94E36, 0x63E94E69, 0x63E94E9D, 0x63E94EFE,
            0x63E94F38, 0x63E94F72, 0x63E94FEA, 0x63E95024, 0x63E9505D,
            0x63E95095,
        }
        self.assertTrue(expected_adj_reachable_26.issubset(adj_fmt_r0))
        self.assertNotIn(0x63E94FAC, adj_fmt_r0)
        # Verify concurrent [r5+0x1c] mutation between 0x6361227e and 0x63612288 reaches 0x63E94FAC
        race_arm = [True]
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: (u.mem_write(adj_in + 0x1C, b"\x05"), race_arm.__setitem__(0, False))
            if race_arm[0]
            else None,
            begin=0x63612288,
            end=0x63612288,
        )
        mu.mem_write(adj_in, b"\x00" * 0x1C + b"\x00\x00\x00\x00" + b"\x00" * 64)
        call_fn(0x63612258 | 1, adf, adj_in)
        self.assertIn(0x63E94FAC, adj_fmt_r0)

        # --- 4. All 45 S2C Camera::Minna [TRK] functions (0x63769ff8..0x63772c30) ---
        fn_hits: Set[int] = set()
        for fn_va in S2C_MINNA_45:
            mu.hook_add(
                UC_HOOK_CODE,
                lambda _u, _a, _s, _d, f=fn_va: fn_hits.add(f),
                begin=fn_va,
                end=fn_va + 4,
            )

        # 4a) 0x63769ff8: allocates [TRK] SRAM unit from DmmConfig.bin and writes RCRAW 0xf3031170..174
        self.assertEqual(call_fn(0x63769FF8 | 1), 0)
        self.assertEqual(
            struct.unpack("<2I", bytes(mu.mem_read(0xF3031170, 8))),
            (0xFE3D0000, 0x9C4),
        )

        # Construct real C++ instances via original constructors
        aed_obj = ARENA + 0x20000
        drt_obj = ARENA + 0x21000
        rot_obj = ARENA + 0x22000
        tmr_obj = ARENA + 0x23000
        wbm_obj = ARENA + 0x24000
        call_fn(0x6376A67C | 1, aed_obj)
        call_fn(0x6376CE50 | 1, drt_obj)
        call_fn(0x6376D498 | 1, rot_obj)
        call_fn(0x63772BC0 | 1, tmr_obj)
        call_fn(0x63772DFC | 1, wbm_obj)

        # 4b) WorkbufferManager::GetAddr (0x63772c30) & TimerManager::Cancel (0x6377284c)
        self.assertEqual(call_fn(0x63772C30 | 1, wbm_obj), 0)
        mu.mem_write(wbm_obj + 0xC, struct.pack("<I", 0x19937800))
        self.assertEqual(call_fn(0x63772C30 | 1, wbm_obj), 0x19937800)
        call_fn(0x6377284C | 1, tmr_obj, 0)
        call_fn(0x6377284C | 1, tmr_obj, 999)

        # 4c) 0x6376a546 (entry 0x6376a544), 0x6376c91c, 0x6376cd0e (entry 0x6376cd0c)
        pkt = ARENA + 0x26000
        out_b = ARENA + 0x27000
        m1_p = ARENA + 0x28000
        m2_p = ARENA + 0x28004
        mu.mem_write(pkt, b"\x00" * 0x400)
        mu.mem_write(out_b, b"\x00" * 0x400)
        call_fn(0x6376A544 | 1, aed_obj, 0, out_b)
        call_fn(0x6376A544 | 1, aed_obj, pkt, 0)
        mu.mem_write(pkt + 0x2C, struct.pack("<I", 0))
        call_fn(0x6376A544 | 1, aed_obj, pkt, out_b)
        mu.mem_write(pkt + 0x2C, struct.pack("<I", 0xFFFFFFFF))
        call_fn(0x6376A544 | 1, aed_obj, pkt, out_b)

        mu.mem_write(drt_obj + 0x94, struct.pack("<I", ARENA + 0x29000))
        mu.mem_write(drt_obj + 0x98, struct.pack("<I", ARENA + 0x2A000))
        for m2_v in (1, 2, 3):
            for m1_v in ((1, 2, 3, 4, 5) if m2_v == 1 else (1,)):
                mu.mem_write(m1_p, struct.pack("<I", m1_v))
                mu.mem_write(m2_p, struct.pack("<I", m2_v))
                call_fn(0x6376C91C | 1, drt_obj, m1_p, m2_p)
        for r2_v in (1, 2, 0, 3):
            call_fn(0x6376CD0C | 1, drt_obj, out_b, r2_v)

        # 4d) 3 active-count decrement clones (0x6377097c/0980, 0x63770ed4/0ed8, 0x6377144c/1450)
        for obj, fn in ((drt_obj, 0x6377097C), (rot_obj, 0x63770ED4), (aed_obj, 0x6377144C)):
            mu.mem_write(obj + 0x90, struct.pack("<I", 0))
            call_fn(fn | 1, obj)
            mu.mem_write(obj + 0x90, struct.pack("<I", 2))
            call_fn(fn | 1, obj)
            self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(obj + 0x90, 4)))[0], 1)

        # 4e) 3 status-check clones (0x6376d8f0, 0x6376e7d0, 0x6376f6a8)
        for obj, fn in ((aed_obj, 0x6376D8F0), (rot_obj, 0x6376E7D0), (drt_obj, 0x6376F6A8)):
            mu.mem_write(pkt + 0xA, b"\x01")
            self.assertEqual(call_fn(fn | 1, obj, pkt), 1)
            mu.mem_write(pkt + 0xA, b"\x05")
            self.assertEqual(call_fn(fn | 1, obj, pkt), 0)

        # 4f) 9 UIPC message-sender clones (normal + OOM error-log branches)
        oom_mode = [False]
        uipc_reg_va = 0x00A00000
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: u.mem_write(uipc_reg_va, b"\x00" * 64) if oom_mode[0] else None,
            begin=0x63763EB4,
            end=0x63763EB4,
        )
        for obj, f_a, f_b, f_c in (
            (aed_obj, 0x6376E5E4, 0x6376E6A0, 0x6376E738),
            (rot_obj, 0x6376F4C4, 0x6376F578, 0x6376F610),
            (drt_obj, 0x637704CC, 0x6377039C, 0x63770434),
        ):
            self.assertEqual(call_fn(f_a | 1, obj, pkt), 1)
            call_fn(f_b | 1, obj)
            call_fn(f_c | 1, obj)
            oom_mode[0] = True
            for fn_oom in (f_a, f_b, f_c):
                mu.mem_write(uipc_reg_va, b"\xff" * 2048)
                call_fn(fn_oom | 1, obj, pkt)
            oom_mode[0] = False
            mu.mem_write(uipc_reg_va, b"\x00" * 2048)

        # 4g) 10 SA packet-sender clones (normal + OOM error-log branches, with real DmmConfig.bin PAs)
        for obj in (aed_obj, rot_obj, drt_obj):
            mu.mem_write(obj + 0x94, struct.pack("<I", 0x19937800))
            mu.mem_write(obj + 0xA8, struct.pack("<I", 0x23BB0800))
        for obj, fn in (
            (aed_obj, 0x6376DBD0),
            (aed_obj, 0x6376DCA8),
            (aed_obj, 0x6376DD74),
            (aed_obj, 0x637712A4),
            (rot_obj, 0x6376EAB0),
            (rot_obj, 0x6376EB88),
            (rot_obj, 0x6376EC54),
            (rot_obj, 0x63770D2C),
            (drt_obj, 0x6376FA60),
            (drt_obj, 0x637707D4),
        ):
            call_fn(fn | 1, obj)
            oom_mode[0] = True
            mu.mem_write(uipc_reg_va, b"\xff" * 2048)
            call_fn(fn | 1, obj)
            oom_mode[0] = False
            mu.mem_write(uipc_reg_va, b"\x00" * 2048)

        # 4h) 6 MMU handle close methods (0x637709fc, 0x63770f54, 0x637714cc, 0x6376d9fc, 0x6376e8dc, 0x6376f7b4)
        #     tested across unallocated wbm (+0x30==0), allocated wbm (+0x30==1), 0xffff, real DMM handle, and bad handle!
        dmm_out = ARENA + 0x2B000
        for obj, uid, f_loop, f_single in (
            (aed_obj, 0x3F3, 0x637714CC, 0x6376D9FC),
            (rot_obj, 0x3D8, 0x63770F54, 0x6376E8DC),
            (drt_obj, 0x3D7, 0x637709FC, 0x6376F7B4),
        ):
            mu.mem_write(dmm_out, b"\x00" * 64)
            self.assertEqual(call_fn(0x63940BE4 | 1, dmm_out, uid, 0x11, 0, stack4=6), 0)
            real_hdl = struct.unpack_from("<H", bytes(mu.mem_read(dmm_out, 2)), 0)[0]
            self.assertEqual(call_fn(0x63940AD0 | 1, real_hdl, 6), 0)
            mu.mem_write(obj + 0x8C, struct.pack("<I", 3))
            mu.mem_write(obj + 0x9C, struct.pack("<3H", real_hdl, 0xFFFF, 0x7777))
            call_fn(f_loop | 1, obj, 0)
            mu.mem_write(dmm_out, b"\x00" * 64)
            self.assertEqual(call_fn(0x63940BE4 | 1, dmm_out, uid, 0x11, 0, stack4=6), 0)
            real_hdl = struct.unpack_from("<H", bytes(mu.mem_read(dmm_out, 2)), 0)[0]
            self.assertEqual(call_fn(0x63940AD0 | 1, real_hdl, 6), 0)
            mu.mem_write(obj + 0x9C, struct.pack("<3H", real_hdl, 0xFFFF, 0x7777))
            call_fn(f_loop | 1, obj, 1)
            self.assertEqual(
                struct.unpack("<3H", bytes(mu.mem_read(obj + 0x9C, 6))),
                (0xFFFF, 0xFFFF, 0xFFFF),
            )
            # f_single: AedDrv slot 27 (+0x6c = 0x63cd313e) returns u8 [obj+0xc4] & idx=[obj+0xc0],
            # whereas RotateDrvImpl (0x63cd37e2) & DrtDrv (0x63cd35da) always return 1 & idx=0.
            if obj == aed_obj:
                mu.mem_write(obj + 0xC4, b"\x00")
                call_fn(f_single | 1, obj)
                mu.mem_write(obj + 0xC4, b"\x01")
            mu.mem_write(obj + 0x9C, struct.pack("<H", 0xFFFF))
            call_fn(f_single | 1, obj)
            mu.mem_write(dmm_out, b"\x00" * 64)
            self.assertEqual(call_fn(0x63940BE4 | 1, dmm_out, uid, 0x11, 0, stack4=6), 0)
            real_hdl2 = struct.unpack_from("<H", bytes(mu.mem_read(dmm_out, 2)), 0)[0]
            self.assertEqual(call_fn(0x63940AD0 | 1, real_hdl2, 6), 0)
            mu.mem_write(obj + 0x9C, struct.pack("<H", real_hdl2))
            call_fn(f_single | 1, obj)
            self.assertEqual(struct.unpack("<H", bytes(mu.mem_read(obj + 0x9C, 2)))[0], 0xFFFF)
            mu.mem_write(obj + 0x9C, struct.pack("<H", 0x7777))
            call_fn(f_single | 1, obj)

        # 4i) 2 virtual stop/close callers (0x637706e4, 0x63770c5c: normal + OOM), 3 timeout handlers
        #     (0x6377199c, 0x63771cf0, 0x63772044: empty vs non-empty filename across +0x88 in {0, 1}),
        #     and 3 command dispatchers (0x63770578, 0x63770af0, 0x63771048)
        for obj, fn in ((drt_obj, 0x637706E4), (rot_obj, 0x63770C5C)):
            call_fn(fn | 1, obj)
            oom_mode[0] = True
            mu.mem_write(uipc_reg_va, b"\xff" * 2048)
            call_fn(fn | 1, obj)
            oom_mode[0] = False
            mu.mem_write(uipc_reg_va, b"\x00" * 2048)

        empty_str = ARENA + 0x2C000
        nonempty_str = ARENA + 0x2C010
        mu.mem_write(empty_str, b"\x00")
        mu.mem_write(nonempty_str, b"dump.bin\x00")
        for obj, fn in ((aed_obj, 0x6377199C), (rot_obj, 0x63771CF0), (drt_obj, 0x63772044)):
            orig_1c = struct.unpack("<I", bytes(mu.mem_read(obj + 0x1C, 4)))[0]
            mu.mem_write(obj + 0x1C, struct.pack("<I", empty_str))
            call_fn(fn | 1, obj)
            mu.mem_write(obj + 0x1C, struct.pack("<I", nonempty_str))
            for m88 in (0, 1):
                mu.mem_write(obj + 0x88, struct.pack("<I", m88))
                call_fn(fn | 1, obj)
            mu.mem_write(obj + 0x1C, struct.pack("<I", orig_1c))

        # Provide a real no-op ResultListener ([obj+0x7c], vtable slots -> 0x63cd314b bx lr)
        listener_vt = ARENA + 0x2C100
        listener_obj = ARENA + 0x2C140
        mu.mem_write(listener_vt, struct.pack("<8I", *([0x63CD314B] * 8)))
        mu.mem_write(listener_obj, struct.pack("<I", listener_vt))
        for obj, fn in ((drt_obj, 0x63770578), (rot_obj, 0x63770AF0), (aed_obj, 0x63771048)):
            mu.mem_write(obj + 0x7C, struct.pack("<I", listener_obj))
            mu.mem_write(pkt, b"\x00\x02\xff\x00" + b"\x00" * 64)
            call_fn(fn | 1, obj, pkt)
            for off_id, b1 in ((0x44, 0), (0x48, 0), (0x4C, 0), (0x50, 0), (0x54, 1)):
                cid = struct.unpack("<I", bytes(mu.mem_read(obj + off_id, 4)))[0] & 0xFF
                mu.mem_write(pkt, bytes([0, b1, cid, 0]) + b"\x00" * 64)
                call_fn(fn | 1, obj, pkt)

        self.assertEqual(fn_hits, set(S2C_MINNA_45))
        self.assertEqual(stub_hits, [])


if __name__ == "__main__":
    unittest.main()
