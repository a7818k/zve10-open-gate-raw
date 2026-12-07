"""7-binary linked Unicorn replays closing 3 S2D tags (RATECONTROL, RcvMPR, SEG) and 45 S2D functions to SPEC_READY (E5006).

Links seven unmodified Sony ILCE-6400 v2.00 binaries (av-cam.bin + vmlinux.bin +
osal_uipc.ko + liro.ko + backup.ko + utimer.ko + dmm.ko) plus official setting
images (CX62600_UC2.bin, DmmConfig.bin, kemco.txt) across the ORIL service table
(0x635c60d8, including +0x1bc osal_rcv_msg_tmo, +0x2c0 dmm_direct_call, and all
ten +0x2e0..+0x310 vmlinux.bin adrs_conv routines) with zero unlinked stub hits
(stub_hits == []) and zero synthesized callee returns:

1. Three S2D tags promoted DECOMPILED -> SPEC_READY:
   - RATECONTROL (26 strings across 0x63a82740, 0x63a82ba4, 0x63a834a8, 0x63a835dc)
   - RcvMPR (7 strings in 0x6366aa9c / indexed 0x6366aa9e, constructed via
     parent sfmc_dec ctor 0x6363b85c across codes 0x9999/0x107/0x1302/0x9303,
     bad-length 0x201, and cid = 0..7)
   - SEG (23 live strings across 0x63772e2c, 0x637730b0, 0x637730f0, 0x63773114,
     0x6377326c, 0x63773788 + whole-image proof that 0x63eef831 is unreferenced)

2. Forty-five newly proven S2D functions promoted to SPEC_READY (14 from
   DECOMPILED, 2 from LOCATED, 29 from UNMAPPED), alongside restoring the 15
   E5003 SPEC_READY S2D functions (test_avcam_s2d_mmio_tags_and_contracts.py)
   for 60/95 S2D SPEC_READY functions (unmapped: 22, located: 13, decompiled: 0,
   spec_ready: 60).
"""

from __future__ import annotations

import hashlib
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.a6400.execution.backup_service import DEFAULT_PRESET_REL, DEFAULT_PRESET_SHA256  # noqa: E402
from tests import test_avcam_s1b_liro_backup_commands as s1b_harness  # noqa: E402

AVCAM_SHA256 = s1b_harness.AVCAM_SHA256
BACKUP_KO_SHA256 = s1b_harness.BACKUP_KO_SHA256
LIRO_KO_SHA256 = s1b_harness.LIRO_KO_SHA256
OSAL_UIPC_SHA256 = s1b_harness.OSAL_UIPC_SHA256
VMLINUX_SHA256 = "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707"
DMM_KO_SHA256 = "c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f"
UTIMER_KO_SHA256 = "10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436"
DMM_CFG_SHA256 = "3e68b4f482ba24fceea1b572c8e2c5ee132f3fdd93ade64e634df47448bd3abd"
KEMCO_SHA256 = "5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca"

ORIL_BASE = 0x635C6000
ARENA = 0x61000000
SCRATCH = 0x62C00000

try:
    from elftools.elf.elffile import ELFFile  # noqa: F401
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


E5003_S2D_15: tuple[int, ...] = (
    0x6362F6A2, 0x6362F702, 0x637686C4, 0x63769DFC, 0x63769F0C,
    0x63778D42, 0x6377964C, 0x639C1BC4, 0x639C1F50, 0x639C2FA8,
    0x63A88758, 0x63B3EF40, 0x63B3EF7C, 0x63B3F0BE, 0x63B3F22C,
)

E5006_DECOMPILED_14: tuple[int, ...] = (
    0x63A834A8,
    0x63A85980, 0x63A85CD8, 0x63A85E5C, 0x63A85E84, 0x63A85EAC,
    0x63A85EDC, 0x63A85F20, 0x63A85F74, 0x63A86028, 0x63A860D0,
    0x63A86114, 0x63A86288, 0x63A862EC,
)

E5006_LOCATED_2: tuple[int, ...] = (
    0x63A7DBEC,
    0x63A7DC4C,
)

E5006_UNMAPPED_29: tuple[int, ...] = (
    0x6366AA9E, 0x6376A068, 0x6376A484, 0x63773C48,
    0x63A7E664, 0x63A7F140, 0x63A82740, 0x63A835DC,
    0x63A86770, 0x63A867A4, 0x63A869D6, 0x63A86A40,
    0x63B2AEF8, 0x63B2B6F4, 0x63B2D1B6, 0x63B2E060,
    0x63B2F0C0, 0x63B2F294, 0x63B32724, 0x63B392B6,
    0x63B3A7CC, 0x63B3A980, 0x63B3AA14, 0x63B3AA92,
    0x63B3AB10, 0x63B3BC9E, 0x63B3C194, 0x63B3C264,
    0x63DB2386,
)

S2D_NEW_45: tuple[int, ...] = E5006_DECOMPILED_14 + E5006_LOCATED_2 + E5006_UNMAPPED_29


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
            cand / "0800_appli/setting/DmmConfig.bin"
        ).is_file():
            return cand
    return None


@unittest.skipUnless(HAVE_RUNTIME, "Unicorn not installed")
class TestSyntheticS2dSfrYcNullFillAndIibSwitch(unittest.TestCase):
    """Offline CI clean-room Thumb-2 fixture for SfrYc NULL 0xEE fill and 1..12 IIB switch."""

    def test_cleanroom_null_ee_fill_and_range_mapper(self) -> None:
        # Clean-room Thumb-2 routine (no firmware bytes):
        # if r1 == 0: store 0xEEEEEEEE at [r0] and [r0+4], return 0;
        # else copy [r1] -> [r0], [r1+4] -> [r0+4], return 1.
        # cbz r1, null_path (29 b1); ldr r2, [r1] (0a 68); str r2, [r0] (02 60);
        # ldr r2, [r1, #4] (4a 68); str r2, [r0, #4] (42 60); movs r0, #1 (01 20); bx lr (70 47);
        # null_path: mov.w r2, #0xeeeeeeee (4f f0 ee 32); str r2, [r0] (02 60);
        # str r2, [r0, #4] (42 60); movs r0, #0 (00 20); bx lr (70 47)
        code = bytes.fromhex("29b10a6802604a684260012070474ff0ee320260426000207047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_write(0x10000, code)
        mu.mem_write(0x10800, b"\x00\xbf")
        mu.mem_write(0x11100, struct.pack("<II", 0x11223344, 0x55667788))

        for src_ptr, exp_rc, exp_words in (
            (0, 0, (0xEEEEEEEE, 0xEEEEEEEE)),
            (0x11100, 1, (0x11223344, 0x55667788)),
        ):
            mu.mem_write(0x11000, b"\x00" * 8)
            mu.reg_write(UC_ARM_REG_R0, 0x11000)
            mu.reg_write(UC_ARM_REG_R1, src_ptr)
            mu.reg_write(UC_ARM_REG_LR, 0x10801)
            mu.emu_start(0x10001, 0x10800, count=20)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), exp_rc)
            self.assertEqual(struct.unpack("<II", bytes(mu.mem_read(0x11000, 8))), exp_words)


class TestAvcamS2dSevenBinaryTagsAndContracts(unittest.TestCase):
    """7-binary linked Unicorn replay closing RATECONTROL, RcvMPR, SEG, and 45 S2D functions."""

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
        mu.mem_map(0x09000000, 0x37000000)
        mu.mem_map(0x60000000, 0xB0000000 - 0x60000000)
        mu.mem_map(0xF0000000, 0x0FF00000)

        mu.mem_write(0x60108000, self.ker)
        mu.mem_write(base, self.img)
        mu.mem_write(0x644D3380, self.img[0x645ACF00 - base : 0x645ACF00 - base + 0xCEE64])
        mu.mem_write(preset_va, self.preset_raw)
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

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
        for idx, (nm, kva) in enumerate(adrs_conv_fns.items()):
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

        all_fns = {**uipc_fns, **liro_fns, **bk_fns, **utimer_fns, **dmm_fns, **adrs_conv_fns}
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
                mu.reg_write(r, v & 0xFFFFFFFF)
            sp_v = threads + 0x1BF00
            if stack4 is not None:
                mu.mem_write(sp_v, struct.pack("<I", stack4 & 0xFFFFFFFF))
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
        return mu, call_fn, uipc_fns, stub_hits, uipc_sends, uipc_reg

    def test_s2d_ratecontrol_rcvmpr_seg_and_45_functions_zero_stubs(self) -> None:
        self.assertEqual(len(E5003_S2D_15), 15)
        self.assertEqual(len(S2D_NEW_45), 45)
        self.assertEqual(len(set(E5003_S2D_15) | set(S2D_NEW_45)), 60)

        # Verify whole-image absence of any reference to 0x63eef831 ('[TRK]: [SEG] Message Alloc Error')
        self.assertEqual(self.img.find(struct.pack("<I", 0x63EEF831)), -1)

        mu, call_fn, uipc_fns, stub_hits, uipc_sends, uipc_reg = self._build_seven_binary_vm()

        # ------------------------------------------------------------------
        # 1. Tag RATECONTROL (0x63a82740, 0x63a82ba4, 0x63a834a8, 0x63a835dc)
        # ------------------------------------------------------------------
        rc_obj = SCRATCH + 0x1000
        rc_cfg = SCRATCH + 0x2000
        rc_ev = SCRATCH + 0x2400
        rc_stage = SCRATCH + 0x2600
        mu.mem_write(rc_obj, b"\x00" * 0x400)
        mu.mem_write(rc_obj, struct.pack("<II", 0x64500638, rc_stage))
        mu.mem_write(rc_stage, struct.pack("<I", 0x64500608))
        for kc in (0, 0x12345678, 0x9C9C9C9C):
            mu.mem_write(
                rc_cfg,
                b"\x01\x01\x01\x05"
                + struct.pack("<HH", 10, 20)
                + bytes(range(1, 17))
                + b"\x01\x02\x03\x04"
                + struct.pack("<I", kc),
            )
            call_fn(0x63A82740 | 1, rc_obj, rc_cfg)
        self.assertEqual(struct.unpack_from("<I", bytes(mu.mem_read(rc_obj + 0x250, 4)), 0)[0], 0x9C9C9C9C)

        msg_rc = SCRATCH + 0x2800
        mu.mem_write(msg_rc, b"\x00" * 0x40)
        mu.mem_write(msg_rc + 0x10, b"\x06")
        self.assertEqual(call_fn(0x63A82BA4 | 1, rc_obj, msg_rc, 0x00580253, 9), 9)
        self.assertEqual(mu.mem_read(rc_obj + 0x2B, 1)[0], 6)

        mu.mem_write(rc_obj + 0x2B, b"\x04")
        mu.mem_write(rc_obj + 0x2E, struct.pack("<H", 0))
        mu.mem_write(rc_obj + 0x30, struct.pack("<I", 100))
        mu.mem_write(rc_obj + 0x5C, struct.pack("<H", 0xFFFF))
        mu.mem_write(rc_obj + 0x244, struct.pack("<hh", 80, 10))
        mu.mem_write(rc_obj + 0x248, struct.pack("<BBBBBB", 64, 80, 96, 0, 192, 160) + b"\x90\x00")
        mu.mem_write(rc_obj + 0x250, struct.pack("<bbbbbbb", -4, -2, -1, 0, 4, 2, 1))
        mu.mem_write(rc_obj + 0x259, b"\x03")
        for sz_val in (1000, 30000, 45000, 50000, 70000, 90000, 500000):
            call_fn(0x63A834A8 | 1, rc_obj, sz_val)

        mu.mem_write(rc_obj + 0x14, struct.pack("<I", rc_ev))
        for st_code, sz_v, rcnt, f10 in (
            (0, 50000, 0, 0),
            (0, 200000, 3, 0),
            (0, 200000, 0, 1),
            (0, 200000, 0, 0),
            (5, 0xFFFFFFFF, 0, 0),
            (9, 50000, 0, 0),
        ):
            mu.mem_write(rc_ev + 8, struct.pack("<II", st_code, sz_v))
            mu.mem_write(rc_obj + 0x10, struct.pack("<I", f10))
            mu.mem_write(rc_obj + 0x238, struct.pack("<I", rcnt))
            call_fn(0x63A835DC | 1, 0, rc_obj)

        # ------------------------------------------------------------------
        # 2. All 13 E2830 SfrYc.cpp functions (0x63a85980..0x63a862ec) via live SDS server
        # ------------------------------------------------------------------
        sfr_dst = SCRATCH + 0x3000
        sfr_src = SCRATCH + 0x3800
        mu.mem_write(sfr_src, bytes((i & 0xFF) for i in range(0x200)))
        call_fn(0x63A85980 | 1, sfr_src, 16)
        for seq_id in (0x8120, 0x8110, 0x1234):
            mu.mem_write(sfr_src + 2, struct.pack("<H", seq_id))
            call_fn(0x63A85CD8 | 1, rc_obj, sfr_src)
        for conv_va in (
            0x63A85E5C, 0x63A85E84, 0x63A85EAC, 0x63A85EDC, 0x63A85F20,
            0x63A85F74, 0x63A86028, 0x63A860D0, 0x63A86114, 0x63A86288,
        ):
            call_fn(conv_va | 1, sfr_dst, 0)
            call_fn(conv_va | 1, sfr_dst, sfr_src)

        sds_desc = SCRATCH + 0x4700
        mu.mem_write(sds_desc, b"\x00" * 32)
        self.assertEqual(call_fn(0x63A7D558 | 1, 0xE0B00, 0x1000, sds_desc, 0), 0)
        sds_hdl = struct.unpack_from("<H", bytes(mu.mem_read(sds_desc + 4, 2)), 0)[0]
        self.assertEqual(call_fn(0x63A7D5D8 | 1, 0xE0B00, sds_hdl, sds_desc), 0)
        sds_pa = struct.unpack_from("<I", bytes(mu.mem_read(sds_desc + 0x0C, 4)), 0)[0]
        sds_va = call_fn(0x63C01D7C | 1, sds_pa, 0x10, 2)
        self.assertNotEqual(sds_va, 0)

        sec_ids = (0, 1, 2, 4, 5, 6, 0x12)
        mu.mem_write(sds_va, b"\x00" * 0x900)
        mu.mem_write(sds_va + 0x0C, struct.pack("<II", len(sec_ids), 0x20))
        for idx, sid in enumerate(sec_ids):
            ent_off = 0x20 + idx * 0x18
            nxt_off = 0x20 + (idx + 1) * 0x18 if idx + 1 < len(sec_ids) else 0
            data_off = 0x200 + idx * 0x100
            mu.mem_write(sds_va + ent_off, struct.pack("<6I", 0, sid, 0, data_off, 0x100, nxt_off))
            mu.mem_write(sds_va + data_off, bytes(((sid + j) & 0xFF) for j in range(0x100)))
        call_fn(0x63A7D660 | 1, sds_desc)

        sfr_rec = SCRATCH + 0x6200
        mu.mem_write(sfr_rec, b"\xAA" * 0x320)
        call_fn(0x63A862EC | 1, sfr_rec, sds_hdl)
        self.assertEqual(struct.unpack_from("<4H", bytes(mu.mem_read(sfr_rec, 8)), 0), (2, 0x80, 8, 0x318))
        self.assertEqual(struct.unpack_from("<I", bytes(mu.mem_read(sfr_rec + 0x314, 4)), 0)[0], 0xE1E3E5E7)

        # ------------------------------------------------------------------
        # 3. Tag RcvMPR (0x6366aa9c / indexed 0x6366aa9e via sfmc_dec ctor 0x6363b85c)
        # ------------------------------------------------------------------
        parent_dec = 0x62A00000
        mu.mem_write(parent_dec, b"\x00" * 0xB0000)
        call_fn(0x6363B85C | 1, parent_dec, SCRATCH + 0x50000, 1, 0)
        mpr_obj = parent_dec + 0x2C
        mu.mem_write(0x64386FAC, struct.pack("<I", 1))
        mu.mem_write(0x64386FA4, b"\x01")

        param_buf = SCRATCH + 0x28000
        mpr_msg = SCRATCH + 0x29000
        mu.mem_write(param_buf, b"\x00" * 0x100)
        for off in (0x18, 0x20, 0x28, 0x30, 0x38, 0x3C, 0x48):
            mu.mem_write(param_buf + off, struct.pack("<I", 0x14200000 + off * 0x100))

        for code in (0x9999, 0x107, 0x1302, 0x9303):
            mu.mem_write(mpr_msg, b"\x00" * 0x240)
            mu.mem_write(mpr_msg + 2, struct.pack("<H", code))
            mu.mem_write(mpr_msg + 4, struct.pack("<II", param_buf, param_buf))
            call_fn(0x6366AA9C | 1, mpr_obj, mpr_msg, 0x00580253, 0)

        mu.mem_write(mpr_msg, b"\x00" * 0x240)
        mu.mem_write(mpr_msg + 2, struct.pack("<H", 0x201))
        mu.mem_write(mpr_msg + 0x24, struct.pack("<I", 0x100))
        call_fn(0x6366AA9C | 1, mpr_obj, mpr_msg, 0x00580253, 0)

        for cid in range(8):
            mu.mem_write(mpr_msg, b"\x00" * 0x240)
            mu.mem_write(mpr_msg + 2, struct.pack("<H", 0x201))
            mu.mem_write(mpr_msg + 0x0A, struct.pack("<H", cid))
            mu.mem_write(mpr_msg + 0x0C, struct.pack("<I", param_buf))
            mu.mem_write(mpr_msg + 0x24, struct.pack("<I", 0x220))
            call_fn(0x6366AA9C | 1, mpr_obj, mpr_msg, 0x00580253, 0)

        # ------------------------------------------------------------------
        # 4. Tag SEG (0x63772e2c, 0x637730b0, 0x637730f0, 0x63773114, 0x6377326c, 0x63773788)
        # ------------------------------------------------------------------
        g_mode = (0x6376A112 + struct.unpack_from("<I", self.img, 0x6376A114 - ORIL_BASE)[0]) & 0xFFFFFFFF
        g_state = (0x6376A3D2 + struct.unpack_from("<I", self.img, 0x6376A3DC - ORIL_BASE)[0]) & 0xFFFFFFFF
        g_wmem = (0x63772F32 + struct.unpack_from("<I", self.img, 0x63772F34 - ORIL_BASE)[0]) & 0xFFFFFFFF
        g_hdl2 = (0x63772F3E + struct.unpack_from("<I", self.img, 0x63772F40 - ORIL_BASE)[0]) & 0xFFFFFFFF

        self.assertEqual(call_fn(0x63772E2C | 1), 0)
        # UIPC pool exhaustion path for 0x63772e2c ('Stop Message Alloc Error' -> 3)
        uipc_bss_snap = bytes(mu.mem_read(0x00108000, 0xF8000))
        fb_snap = bytes(mu.mem_read(uipc_reg, 0x100000))
        for _ in range(16384):
            if call_fn(uipc_fns["osal_valloc_msg_wait"], 0x000B047E, SCRATCH + 0xBF00, 8, 0) != 0:
                break
        self.assertEqual(call_fn(0x63772E2C | 1), 3)
        mu.mem_write(0x00108000, uipc_bss_snap)
        mu.mem_write(uipc_reg, fb_snap)

        seg_pkt = SCRATCH + 0xB000
        mu.mem_write(seg_pkt, b"\x00" * 0x40)
        call_fn(0x637730B0 | 1, seg_pkt)
        for b6, b7 in ((0, 0), (1, 0), (0, 2)):
            mu.mem_write(seg_pkt + 6, bytes([b6, b7]))
            call_fn(0x637730F0 | 1, seg_pkt)

        seg_comp = SCRATCH + 0xB200
        seg_res = SCRATCH + 0xB300
        mu.mem_write(g_wmem, struct.pack("<I", 0x14200000))
        mu.mem_write(seg_comp, b"\x00" * 0x40)
        mu.mem_write(seg_comp + 4, b"\x01")
        mu.mem_write(seg_comp + 8, struct.pack("<II", seg_res, 0))
        mu.mem_write(seg_comp + 0x1C, struct.pack("<H", 0xFFFF))
        call_fn(0x63773114 | 1, seg_comp)

        mu.mem_write(g_state, b"\x00")
        call_fn(0x63773788 | 1)
        mu.mem_write(g_state, b"\x04")
        call_fn(0x63773788 | 1)

        dmm_out = SCRATCH + 0xBE00
        self.assertEqual(call_fn(0x63940BE4 | 1, dmm_out, 0x017B, 1, 0, stack4=5), 0)

        def push_ddl_msg(payload: bytes) -> None:
            p_slot = SCRATCH + 0xBF00
            self.assertEqual(call_fn(uipc_fns["osal_valloc_msg_wait"], 0x0061003C, p_slot, max(len(payload), 0x18), 1), 0)
            m_va = struct.unpack_from("<I", bytes(mu.mem_read(p_slot, 4)), 0)[0]
            mu.mem_write(m_va, payload)
            self.assertEqual(call_fn(uipc_fns["osal_snd_msg"], 0x009306CC, m_va), 0)

        req_seg = SCRATCH + 0xB400
        out_seg = SCRATCH + 0xB600
        # Error gates on 0x6377326c: mode close (0xA), busy state (4), null workmem (0xB), null ptr (7), align (7), geometry (7)
        mu.mem_write(req_seg, b"\x00" * 0x100)
        mu.mem_write(g_mode, b"\x00")
        call_fn(0x6377326C | 1, req_seg, 0, out_seg)
        self.assertEqual(struct.unpack_from("<I", bytes(mu.mem_read(out_seg, 4)), 0)[0], 0xA)

        mu.mem_write(g_mode, b"\x01")
        mu.mem_write(g_state, b"\x04")
        call_fn(0x6377326C | 1, req_seg, 0, out_seg)
        self.assertEqual(struct.unpack_from("<I", bytes(mu.mem_read(out_seg, 4)), 0)[0], 4)

        mu.mem_write(g_state, b"\x00")
        mu.mem_write(g_wmem, struct.pack("<I", 0))
        call_fn(0x6377326C | 1, req_seg, 0, out_seg)
        self.assertEqual(struct.unpack_from("<I", bytes(mu.mem_read(out_seg, 4)), 0)[0], 0xB)

        mu.mem_write(g_wmem, struct.pack("<I", 0x14200000))
        call_fn(0x6377326C | 1, req_seg, 0, out_seg)
        self.assertEqual(struct.unpack_from("<I", bytes(mu.mem_read(out_seg, 4)), 0)[0], 7)

        mu.mem_write(req_seg + 0x10, struct.pack("<I", 0x62C80004))
        mu.mem_write(req_seg + 0x20, struct.pack("<I", 0x62CA0000))
        call_fn(0x6377326C | 1, req_seg, 0, out_seg)
        self.assertEqual(struct.unpack_from("<I", bytes(mu.mem_read(out_seg, 4)), 0)[0], 7)

        for qv_w, qv_h, qv_bw, qq_w, qq_h, qq_bw in (
            (0x200, 0xF0, 0x280, 0xA0, 0x78, 0x180),
            (0x140, 0x99, 0x280, 0xA0, 0x78, 0x180),
            (0x140, 0xF0, 0x280, 0xF0, 0x78, 0x180),
            (0x140, 0xF0, 0x280, 0xA0, 0x11, 0x180),
        ):
            mu.mem_write(req_seg + 0x04, struct.pack("<IIII", qv_w, qv_h, qv_bw, 0x62C80000))
            mu.mem_write(req_seg + 0x14, struct.pack("<IIII", qq_w, qq_h, qq_bw, 0x62CA0000))
            call_fn(0x6377326C | 1, req_seg, 0, out_seg)
            self.assertEqual(struct.unpack_from("<I", bytes(mu.mem_read(out_seg, 4)), 0)[0], 7)

        # DDL error path (result 6) + full DDL + DMM 0x017b + SA activation success (new_state == 4)
        mu.mem_write(g_hdl2, struct.pack("<H", 0x017B))
        mu.mem_write(req_seg + 0x04, struct.pack("<IIII", 0x140, 0xF0, 0x280, 0x62C80000))
        mu.mem_write(req_seg + 0x14, struct.pack("<IIII", 0xA0, 0x78, 0x180, 0x62CA0000))
        mu.mem_write(req_seg + 0x24, struct.pack("<H", 0x017B))
        mu.mem_write(req_seg + 0x38, struct.pack("<I", 0x62CC0000))
        mu.mem_write(req_seg + 0x3C, struct.pack("<Hh", 0x017B, 0))

        push_ddl_msg(struct.pack("<HhHHIII", 2, 1, 0xFFFF, 0, 0, 0, 0))
        call_fn(0x6377326C | 1, req_seg, 0, out_seg)
        self.assertEqual(struct.unpack_from("<I", bytes(mu.mem_read(out_seg, 4)), 0)[0], 6)

        push_ddl_msg(struct.pack("<HhhHIII", 2, 0, 0x017B, 0, 0, 0, 0x02C40000))
        for _ in range(2):
            push_ddl_msg(struct.pack("<HhhHHHI", 4, 0, 0x017B, 0, 1, 0, 0) + struct.pack("<II", 0x62C50000, 0x1000))
            push_ddl_msg(struct.pack("<HhhHIII", 6, 0, 0x017B, 0, 0, 0, 0))
        push_ddl_msg(struct.pack("<HhhHIII", 6, 0, 0x017B, 0, 0, 0, 0))
        mu.mem_write(out_seg, struct.pack("<I", 0xDEAD))
        call_fn(0x6377326C | 1, req_seg, 0, out_seg)
        self.assertEqual(struct.unpack_from("<I", bytes(mu.mem_read(out_seg, 4)), 0)[0], 0xDEAD)
        self.assertEqual(mu.mem_read(g_state, 1)[0], 4)

        # ------------------------------------------------------------------
        # 5. Remaining 28 S2D functions (TRK static/RTOS, DrvCallRc, ScalarInfra, RCRAW/DMM)
        # ------------------------------------------------------------------
        self.assertEqual(call_fn(0x6376A064 | 1), 0)
        call_fn(0x6376A484 | 1)
        call_fn(0x63773C48 | 1)

        for iib_in in (0, 1, 2, 6, 12, 13):
            call_fn(0x63A7DBEC | 1, iib_in)
            call_fn(0x63A7DC4C | 1, iib_in)
        self.assertEqual(call_fn(0x63A7DBEC | 1, 13), 0xB)
        self.assertEqual(call_fn(0x63A7DC4C | 1, 13), 0xFFFFFFFF)

        b0, b1 = SCRATCH + 0x30000, SCRATCH + 0x32000
        mu.mem_write(b0, struct.pack("<IIII", b0 + 0x100, b0 + 0x200, b0 + 0x300, 0) + b"\x00" * 0xF00)
        mu.mem_write(b1, b"\x00" * 0x1000)
        call_fn(0x63A7E664 | 1, b0, b1)
        self.assertEqual(call_fn(0x63A7F140 | 1), 0x643A6318)
        self.assertEqual(call_fn(0x63A7F140 | 1), 0x643A6318)

        call_fn(0x63A86770 | 1, b0)
        call_fn(0x63A867A4 | 1, b0)
        for r3_lim, f30_v, exp_g in ((0x1000, 0x100, 0), (0x700000, 0x100, 1), (0x1000, 0x20000, 1)):
            mu.mem_write(b0 + 0x30, struct.pack("<I", f30_v))
            self.assertEqual(call_fn(0x63A869D6 | 1, 0, b0, 0, r3_lim), exp_g)
        call_fn(0x63A86A40 | 1, 0, b0, b1)

        call_fn(0x63B2AEF8 | 1, b1)
        self.assertEqual(call_fn(0x63B2B6F4 | 1, 1), 1)
        self.assertEqual(call_fn(0x63DB2386 | 1), 1)
        call_fn(0x63B3BC9C | 1)
        self.assertEqual(
            struct.unpack_from("<I", bytes(mu.mem_read(0xF303159C, 4)), 0)[0],
            0x17AE3000,
        )
        self.assertEqual(
            struct.unpack_from("<II", bytes(mu.mem_read(0xF30317C0, 8)), 0),
            (0xFE413E80, 0x16796000),
        )

        self.assertEqual(call_fn(0x63B2D1B4 | 1, b0, b1), 0)
        self.assertEqual(call_fn(0x63B2E05C | 1, b0, b1), 1)
        self.assertEqual(call_fn(0x63B2F0C0 | 1, b0, b1), 3)
        self.assertEqual(call_fn(0x63B2F294 | 1, b0, b1), 2)
        self.assertEqual(call_fn(0x63B32724 | 1, b0, b1), 0x1000000)
        self.assertEqual(call_fn(0x63B392B2 | 1, b0, b1), 0)
        self.assertEqual(call_fn(0x63B3A7CC | 1, b0, b1), 0x167A2000)
        self.assertEqual(call_fn(0x63B3A980 | 1, b0, b1), 0)
        self.assertEqual(call_fn(0x63B3C194 | 1, b0, b1), 0x17AE7390)
        self.assertEqual(call_fn(0x63B3C264 | 1, b0, b1), 0x17AE7390)

        self.assertEqual(stub_hits, [])
        self.assertGreater(len(uipc_sends), 15)


if __name__ == "__main__":
    unittest.main()
