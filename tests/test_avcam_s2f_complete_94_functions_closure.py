"""Complete 94/94 Shard-2F function closure: LinkedHarnessV4 uncached MMIO aperture verification of all 7 remaining S2F dumpers (E6020)."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import struct
import unittest
from unittest import mock

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from elftools.elf import elffile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_WRITE, Uc, UcError
from unicorn.arm_const import (
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_FPSCR,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R12,
    UC_ARM_REG_SP,
)

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v4_specs as lv4

REPO_ROOT = Path(__file__).resolve().parent.parent
SHARD_2F_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S2F_peripherals_lens.json"

# Verbatim 52-byte instruction + literal-pool slice from av-cam.bin (90d515cf...) at VA 0x63a5bf90..0x63a5bfc4:
# 5-channel 0x200-stride SIO DMAC register dump loop (0xF2405000..0xF2405A00) + 5-channel 0..4 teardown loop.
SIO_DMAC_5CH_DUMPER_0X63A5BF90_HEX = (
    "10b5094c20460421fff798fe074b04f500749c42f6d10024204601341ef39bfa052cf9d1002010bd005040f2005a40f216490520"
)

# (indexed_va, entry_va, index_size, expected_insns, expected_req_edges, sample_uncached_va)
SEVEN_S2F_DUMPERS: tuple[tuple[int, int, int, int, int, int], ...] = (
    (0x63A5BD4C, 0x63A5BD4C, 96, 28, 0, 0x72405008),
    (0x63A5BDAC, 0x63A5BDAC, 484, 104, 0, 0x72405000),
    (0x63A5BF90, 0x63A5BF90, 52, 17, 4, 0x72405000),
    (0x63A5BFC4, 0x63A5BFC0, 104, 35, 4, 0x72405100),
    (0x63A5C02C, 0x63A5C02C, 120, 39, 4, 0x72405008),
    (0x63A5C0A4, 0x63A5C0A4, 92, 19, 2, 0x72405000),
    (0x639F02D0, 0x639F02D0, 604, 8, 0, 0x73802000),
)

EXTRA_OSAL_INIT_EXTS = frozenset({
    "__mutex_do_init",
    "__rt_mutex_init",
    "_mutex_lock",
    "_mutex_unlock",
    "__migrate_disable",
    "__migrate_enable",
    "create_proc_entry",
    "proc_mkdir",
    "remove_proc_entry",
    "free_pages",
    "udif_cdev_register",
    "udif_cdev_unregister",
    "udif_driver_register",
    "udif_driver_unregister",
    "osal_create_waitable_thread",
    "kthread_create_on_node",
    "kthread_bind",
    "preempt_schedule",
    "schedule",
})


def _find_tar_and_db() -> tuple[Path, Path] | None:
    if os.environ.get("AVCAM_BIN") == "__missing__":
        return None
    roots = [
        REPO_ROOT,
        Path(r"C:\Users\scosmiuc\OneDrive - Microsoft\Documents\VSCode Repos\sony-a6400-research"),
    ]
    tar_root = None
    db_path = None
    for r in roots:
        cand_tar = r / "firmware" / "extracted_a6400" / "firmware.tar_unpacked"
        if (cand_tar / "0700_part_image" / "dev" / "nflasha3_unpacked" / "av-cam.bin").is_file():
            tar_root = cand_tar
            break
    for r in roots:
        cand_db = r / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite"
        if cand_db.is_file():
            db_path = cand_db
            break
    if tar_root is None or db_path is None:
        return None
    return tar_root, db_path


class OfflineS2FComplete94FunctionsTests(unittest.TestCase):
    """Offline CI validation for S2F 94/94 SPEC_READY functions and verbatim 0x63a5bf90 5-channel SIO DMAC loop."""

    def test_s2f_all_94_of_94_functions_and_22_of_22_mmio_spec_ready(self) -> None:
        shard = json.loads(SHARD_2F_PATH.read_text(encoding="utf-8"))
        self.assertEqual(shard["domain"], "2F")
        fn = shard["functions"]
        self.assertEqual(fn["total"], 94)
        self.assertEqual(fn["spec_ready"], 94)
        self.assertEqual(fn["decompiled"], 0)
        self.assertEqual(fn["located"], 0)
        self.assertEqual(fn["unmapped"], 0)
        self.assertTrue(any("E6020" in n for n in shard["notes"]))

    def test_verbatim_sio_dmac_5ch_dumper_0x63a5bf90_in_unicorn(self) -> None:
        blob = bytes.fromhex(SIO_DMAC_5CH_DUMPER_0X63A5BF90_HEX)
        self.assertEqual(len(blob), 52)
        insns = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(blob[:40], 0x63A5BF90))
        self.assertEqual(len(insns), 17)
        self.assertEqual(insns[0].mnemonic, "push")
        self.assertEqual(insns[-1].mnemonic, "pop")

        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x63A5B000, 0x2000)
        mu.mem_map(0x63D7A000, 0x1000)
        mu.mem_map(0x20000000, 0x2000)
        ret_va = 0x63A5BFF0
        mu.mem_write(0x63A5BF90, blob)
        mu.mem_write(0x63A5BCCC, b"\x70\x47")
        mu.mem_write(0x63D7A4E6, b"\x70\x47")
        mu.mem_write(ret_va, b"\x70\x47")

        dump_calls: list[tuple[int, int]] = []
        teardown_calls: list[int] = []
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, a, _s, _d: dump_calls.append((u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1))) if a == 0x63A5BCCC else None,
            begin=0x63A5BCCC,
            end=0x63A5BCCE,
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, a, _s, _d: teardown_calls.append(u.reg_read(UC_ARM_REG_R0)) if a == 0x63D7A4E6 else None,
            begin=0x63D7A4E6,
            end=0x63D7A4E8,
        )

        mu.reg_write(UC_ARM_REG_SP, 0x20001E00)
        mu.reg_write(UC_ARM_REG_LR, ret_va | 1)
        mu.emu_start(0x63A5BF90 | 1, ret_va)

        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)
        self.assertEqual(
            dump_calls,
            [(0xF2405000 + 0x200 * ch, 4) for ch in range(5)],
        )
        self.assertEqual(teardown_calls, [0, 1, 2, 3, 4])

    def test_live_suite_skips_cleanly_without_firmware(self) -> None:
        with mock.patch.dict(os.environ, {"AVCAM_BIN": "__missing__"}):
            self.assertIsNone(_find_tar_and_db())
            with self.assertRaises(unittest.SkipTest):
                LinkedS2FComplete94FunctionsTests.setUpClass()


class LinkedS2FComplete94FunctionsTests(unittest.TestCase):
    """Live LinkedHarnessV4 + 0x70000000..0x80000000 uncached MMIO aperture verification of all 7 remaining S2F functions."""

    _orig_exts: frozenset[str] | None = None
    harness: lv4.LinkedHarnessV4 | None = None
    book: lv3.WitnessBookV3 | None = None

    @classmethod
    def setUpClass(cls) -> None:
        found = _find_tar_and_db()
        if found is None:
            raise unittest.SkipTest("Local extracted ILCE-6400 2.00 firmware or avcam_map.sqlite not present")
        tar_root, db_path = found
        cls._orig_exts = lv2.ALLOWED_KERNEL_EXTS_V2
        full_exts = frozenset(set(cls._orig_exts) | set(EXTRA_OSAL_INIT_EXTS))
        lv2.ALLOWED_KERNEL_EXTS_V2 = full_exts

        ffz_slot = 0x001F0000 + 4 * sorted(full_exts).index("_find_first_zero_bit_le")
        h = lv4.LinkedHarnessV4(tar_root)

        def on_multi_ffz_safe(u: Uc, _a: int, _s: int, _d: object) -> None:
            p = u.reg_read(UC_ARM_REG_R0)
            nbits = min(u.reg_read(UC_ARM_REG_R1), 4096)
            res_bit = nbits
            if nbits > 0:
                try:
                    buf = bytes(u.mem_read(p, (nbits + 7) // 8))
                    for bi, bv in enumerate(buf):
                        if bv != 0xFF:
                            for b in range(8):
                                idx = bi * 8 + b
                                if idx < nbits and not ((bv >> b) & 1):
                                    res_bit = idx
                                    break
                            break
                except UcError:
                    res_bit = 0
            u.reg_write(UC_ARM_REG_R0, res_bit)
            u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR))

        h.mu.hook_add(UC_HOOK_CODE, on_multi_ffz_safe, begin=ffz_slot, end=ffz_slot)
        for sp_pg in range(0x00200000, 0x00220000, 0x2000):
            h.mu.mem_write(sp_pg + 8, struct.pack("<II", 0x70000000, h.tasks))
        h.sp_init = 0x0021FE00

        kmod = tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod"
        elf = elffile.ELFFile(io.BytesIO((kmod / "osal_uipc.ko").read_bytes()))
        sec_bases, cur = {}, 0x00100000
        for i, sec in enumerate(elf.iter_sections()):
            if sec["sh_flags"] & 2:
                al = max(sec["sh_addralign"], 4)
                cur = (cur + al - 1) & ~(al - 1)
                sec_bases[i] = cur
                cur += max(sec["sh_size"], 4)
        symtab = elf.get_section_by_name(".symtab")
        uipc_fns = {
            s.name: sec_bases[s["st_shndx"]] + s["st_value"]
            for s in symtab.iter_symbols()
            if s.name and isinstance(s["st_shndx"], int) and s["st_shndx"] in sec_bases
        }

        h.uipc_reg = 0x00380000
        h.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
        h.mu.reg_write(UC_ARM_REG_SP, h.sp_init)
        h.mu.reg_write(UC_ARM_REG_LR, h.ret_base)
        h.mu.emu_start(uipc_fns["k_osal_init"], h.ret_base, count=400_000)
        h.uipc_reg = 0x00300000

        off_ret0 = h.img.find(b"\x00\x20\x70\x47")
        while off_ret0 >= 0 and off_ret0 % 2 != 0:
            off_ret0 = h.img.find(b"\x00\x20\x70\x47", off_ret0 + 1)
        ret0_cb = (lv4.BASE + off_ret0) | 1
        for q in (1, 2, 3, 4, 5):
            for reg_fn in ("osal_reg_msg_queue_cb", "osal_reg_sync_msg_queue_cb"):
                h.mu.reg_write(UC_ARM_REG_CPSR, 0x13)
                h.mu.reg_write(UC_ARM_REG_R0, q)
                h.mu.reg_write(UC_ARM_REG_R1, h.priv + 0x70000 + 16 * q)
                h.mu.reg_write(UC_ARM_REG_R2, ret0_cb)
                h.mu.reg_write(UC_ARM_REG_R3, 0)
                h.mu.reg_write(UC_ARM_REG_SP, h.sp_init)
                h.mu.reg_write(UC_ARM_REG_LR, h.ret_base)
                h.mu.emu_start(uipc_fns[reg_fn], h.ret_base, count=200_000)

        h.mod_snap = bytes(h.mu.mem_read(0x00100000, 0x100000))
        h.low_ram_snap = bytes(h.mu.mem_read(0x00200000, 0x690000))
        h.km_boot = h.kmalloc_cur[0]
        h.mu.mem_map(0x70000000, 0x10000000, UC_PROT_READ | UC_PROT_WRITE)
        h.reset_for_fn()

        cls.harness = h
        index = leaf_specs.Index(db_path)
        cls.book = lv3.WitnessBookV3(h.img, index, db_path, REPO_ROOT)

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._orig_exts is not None:
            lv2.ALLOWED_KERNEL_EXTS_V2 = cls._orig_exts

    def test_all_7_remaining_s2f_mmio_dumpers_execute_100pct_zero_stubs(self) -> None:
        assert self.harness is not None and self.book is not None
        h = self.harness
        mu = h.mu

        for fva, entry_va, sz, exp_insns, exp_edges, mmio_uncached_va in SEVEN_S2F_DUMPERS:
            cfg = lv2.decode_local_cfg_v2(h.img, self.book.md_strict, entry_va, fva + sz, max_insns=1000)
            self.assertIsNotNone(cfg, f"CFG decode failed on {fva:#010x}")
            assert cfg is not None
            local_pcs, req_edges, _callees, _imms, _bs = cfg
            self.assertEqual(len(local_pcs), exp_insns)
            self.assertEqual(len(req_edges), exp_edges)

            vis_all: set[int] = set()
            edg_all: set[tuple[int, int]] = set()
            for reg_pattern in (0x00000000, 0xA5A55A5A):
                h.reset_for_fn()
                mu.mem_write(mmio_uncached_va & ~0xFFF, struct.pack("<1024I", *([reg_pattern] * 1024)))
                v_pcs: list[int] = []
                hk = mu.hook_add(
                    UC_HOOK_CODE,
                    lambda _u, a, _s, _d, lp=local_pcs: v_pcs.append(a) if a in lp else None,
                    begin=entry_va,
                    end=fva + sz,
                )
                try:
                    for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                        mu.reg_write(cs_r, 0x55AA0000 | cs_r)
                    mu.reg_write(UC_ARM_REG_C13_C0_3, h.threads)
                    mu.reg_write(UC_ARM_REG_CPSR, 0x13)
                    mu.reg_write(UC_ARM_REG_FPSCR, 0)
                    mu.reg_write(UC_ARM_REG_R12, 0)
                    for dr in lv3.VFP_D_REGS:
                        mu.reg_write(dr, 0)
                    mu.reg_write(UC_ARM_REG_R0, 0)
                    mu.reg_write(UC_ARM_REG_R1, h.p1)
                    mu.reg_write(UC_ARM_REG_R2, h.p2)
                    mu.reg_write(UC_ARM_REG_R3, h.p3)
                    mu.reg_write(UC_ARM_REG_SP, h.sp_init)
                    mu.reg_write(UC_ARM_REG_LR, h.ret_base | 1)
                    mu.emu_start(entry_va | 1, h.ret_base, count=3_000_000)
                finally:
                    mu.hook_del(hk)

                self.assertEqual(mu.reg_read(UC_ARM_REG_PC), h.ret_base, f"Did not return on {fva:#010x}")
                self.assertEqual(mu.reg_read(UC_ARM_REG_SP), h.sp_init, f"SP mismatch on {fva:#010x}")
                self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0, f"Non-zero return on {fva:#010x}")
                self.assertEqual(h.stub_hits, [], f"Stub hits on {fva:#010x}")
                self.assertEqual(h.unhandled_ext_hits, [], f"Unhandled ext hits on {fva:#010x}")
                for cs_r in lv3.v2.CALLEE_SAVED_REGS:
                    self.assertEqual(mu.reg_read(cs_r), 0x55AA0000 | cs_r)
                vis_all.update(v_pcs)
                edg_all.update(zip(v_pcs, v_pcs[1:]))

            self.assertEqual(vis_all, local_pcs, f"Incomplete instruction coverage on {fva:#010x}")
            self.assertTrue(all(e in edg_all for e in req_edges), f"Missing branch edge on {fva:#010x}")


if __name__ == "__main__":
    unittest.main()
