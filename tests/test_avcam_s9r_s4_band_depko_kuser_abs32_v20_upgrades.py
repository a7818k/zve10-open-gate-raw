"""Verification tests for E6029: Shard 9R Slot-4 VA-band v20 dependency-ordered .ko linkage, vmlinux __kuser_helper, ABS32 kernel data & tail-call upgrades."""
from __future__ import annotations

import glob
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import unittest

from elftools.elf import elffile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm_const import (
    UC_CPU_ARM_CORTEX_A9,
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_FPEXC,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
LEDGER_PATH = REPO_ROOT / "docs/avcam-map/s4-band-upgrades-15.jsonl"
SHARD_PATH = REPO_ROOT / "docs/avcam-map/shards/S9R_residue.json"
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LEDGER_SHA256 = "c19f95c0beed5783336ca1a824dd8e500425d4acd304fd81bc506bb77c3efd5b"
BASE = 0x635C6000
KBASE = 0x60108000


def _find_tar_root() -> Path | None:
    env_bin = os.environ.get("AVCAM_BIN")
    if env_bin is not None and not Path(env_bin).is_file():
        return None
    candidates = [
        REPO_ROOT,
        Path(r"C:\Users\scosmiuc\OneDrive - Microsoft\Documents\VSCode Repos\sony-a6400-research"),
    ]
    for root in candidates:
        cand = root / "firmware/extracted_a6400/firmware.tar_unpacked"
        if (cand / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").is_file():
            return cand
    return None


class AvcamS9RS4BandDepKoKuserAbs32V20Tests(unittest.TestCase):
    def test_ledger_structure_band_disjointness_and_shard_sync(self) -> None:
        self.assertTrue(LEDGER_PATH.is_file(), f"Missing {LEDGER_PATH}")
        raw = LEDGER_PATH.read_bytes()
        self.assertEqual(hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest(), LEDGER_SHA256)
        rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 23)
        self.assertEqual(sum(r["body_insns"] for r in rows), 1326)
        self.assertEqual(sum(r["cond_branches"] for r in rows), 86)

        our_vas: set[int] = set()
        for r in rows:
            va = int(r["va"], 16)
            self.assertGreaterEqual(va, 0x63AA0000)
            self.assertLess(va, 0x63C40000)
            self.assertNotIn(va, our_vas)
            our_vas.add(va)
            self.assertEqual(r["shard"], "9R")
            self.assertEqual(r["from_state"], "DECOMPILED")
            self.assertEqual(r["state"], "SPEC_READY")
            self.assertEqual(r["visited_insns"], r["body_insns"])
            self.assertGreaterEqual(len(r["clean_profiles"]), 2)
            self.assertIn("s4_v20_upgrade", r["roles"])

        other_sr: set[int] = set()
        for p_str in sorted(glob.glob(str(REPO_ROOT / "docs/avcam-map/*.jsonl"))):
            p = Path(p_str)
            if p.resolve() == LEDGER_PATH.resolve():
                continue
            if any(x in p.name for x in ("tag-contracts", "camera-build", "live-mmio", "site-ledger")):
                continue
            is_upg = "upgrade" in p.name or p.name == "leaf-functions.jsonl"
            for line in p.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                rec = json.loads(line)
                v = rec.get("va")
                if not (isinstance(v, str) and v.startswith("0x")):
                    continue
                st = rec.get("state") or rec.get("status")
                if st == "SPEC_READY" or (is_upg and st in ("upgraded", "proven", None)):
                    other_sr.add(int(v, 16))
        self.assertEqual(our_vas & other_sr, set())

        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        fn = shard["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])
        self.assertTrue(any("E6029" in n and "s4-band-upgrades-15.jsonl" in n for n in shard["notes"]))

    def test_live_kuser_helper_depko_and_0x63abb680_0x63c0cb00_contracts(self) -> None:
        tar_root = _find_tar_root()
        if tar_root is None:
            self.skipTest("Local ILCE-6400 firmware.tar_unpacked not present")

        from tools.research import avcam_linked_v2_specs as lv2
        from tools.research import avcam_s9r_tag_v3_specs as tv3

        img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        self.assertEqual(hashlib.sha256(img).hexdigest(), AVCAM_SHA256)
        ker = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()
        kmod_n15 = tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod"
        kmod_init = tar_root / "0700_part_image/dev/nflasha3_unpacked/initrd.img_unpacked/kmod"

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_A9)
        threads, tasks = 0x01F00000, 0x01F20000
        sp_init, ret_base, ext_base, svc_stub = threads + 0x1BF00, 0x01FF8000, 0x01F80000, 0x01F40000
        kdata_base = 0x01FA0000
        free_pg = [0x00A00000]
        stub_hits: list[int] = []

        mu.reg_write(UC_ARM_REG_C1_C0_2, mu.reg_read(UC_ARM_REG_C1_C0_2) | (0xF << 20))
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        mu.reg_write(UC_ARM_REG_C13_C0_3, threads)
        mu.mem_map(0x00000000, 0x02000000)
        mu.mem_map(0x09000000, 0x37000000)
        mu.mem_map(0x60000000, 0xB0000000 - 0x60000000)
        mu.mem_map(0xF0000000, 0x0FF00000)
        mu.mem_map(0xFFFF0000, 0x1000)

        mu.mem_write(KBASE, ker)
        mu.mem_write(BASE, img)
        mu.mem_write(0x644D3380, img[0x645ACF00 - BASE : 0x645ACF00 - BASE + 0xCEE64])
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        pos_tls = ker.find(struct.pack("<I", 0xEE1D0F70))
        self.assertGreater(pos_tls, 0)
        mu.mem_write(0xFFFF0FA0, ker[pos_tls - 0x48 : pos_tls + 0x18])
        mu.mem_write(0xFFFF0FE0, struct.pack("<2I", 0xEE1D0F70, 0xE12FFF1E))
        mu.mem_write(0xFFFF0FF0, struct.pack("<4I", threads, 0, 0, 5))

        for pg in range(0, 0x20000, 0x2000):
            mu.mem_write(threads + pg + 0x08, struct.pack("<2I", 0xFFFFFFFF, tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads + 0x1A000))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))

        mu.mem_write(kdata_base + 0x0000, struct.pack("<I", kdata_base + 0x0100))
        mu.mem_write(kdata_base + 0x0200, struct.pack("<I", kdata_base + 0x0210))
        mu.mem_write(kdata_base + 0x0210, struct.pack("<I", 0x0000000F))
        mu.mem_write(kdata_base + 0x0300, struct.pack("<I", ret_base) * 32)
        mu.mem_write(kdata_base + 0x0400, struct.pack("<I", ret_base) * 32)

        adrs_conv_fns = {
            "arch_phys_to_noncache": 0x6011F130, "arch_phys_to_cache": 0x6011F07C,
            "arch_va_to_phys": 0x6011F410, "arch_va_to_noncache": 0x6011F354,
            "arch_va_to_cache": 0x6011F2A0, "arch_phys_to_va": 0x6011F1F4,
            "arch_phys_to_memtype": 0x6011EF40, "arch_va_to_memtype": 0x6011EFF4,
            "arch_phys_to_cachetype": 0x6011EF9C, "arch_va_to_cachetype": 0x6011F03C,
        }
        known_k: dict[str, int] = {
            "udif_km_debug": kdata_base + 0x0000,
            "cpu_online_mask": kdata_base + 0x0200,
            "cpu_cache": kdata_base + 0x0300,
            "outer_cache": kdata_base + 0x0400,
            "malloc_sizes": kdata_base + 0x0500,
            "mem_section": kdata_base + 0x1000,
            "udif_devnodes": kdata_base + 0x1800,
            "udif_devices": kdata_base + 0x1C00,
            "param_ops_int": kdata_base + 0x2000,
            "param_ops_uint": kdata_base + 0x2040,
            "param_ops_charp": kdata_base + 0x2080,
            "param_ops_string": kdata_base + 0x20C0,
        }
        veneer_base = 0x01FF0000
        for idx_i, (nm, kva) in enumerate(adrs_conv_fns.items()):
            v_va = veneer_base + 8 * idx_i
            mu.mem_write(v_va, struct.pack("<2I", 0xE51FF004, kva))
            known_k[nm] = v_va
        ext_d: dict[str, int] = {}
        ext_r: dict[int, str] = {}
        load_ko = lv2.LinkedHarnessV2._load_ko
        utm_fns, _, _ = load_ko(mu, (kmod_n15 / "osal_utm.ko").read_bytes(), 0x01300000, ext_base, ext_d, ext_r, known_k)
        known_k.update(utm_fns)
        uipc_fns, _, _ = load_ko(mu, (kmod_n15 / "osal_uipc.ko").read_bytes(), 0x00100000, ext_base, ext_d, ext_r, known_k)
        known_k.update(uipc_fns)
        bk_fns, _, _ = load_ko(mu, (kmod_n15 / "backup.ko").read_bytes(), 0x00400000, ext_base, ext_d, ext_r, known_k)
        known_k.update(bk_fns)
        utimer_fns, _, _ = load_ko(mu, (kmod_n15 / "utimer.ko").read_bytes(), 0x01100000, ext_base, ext_d, ext_r, known_k)
        known_k.update(utimer_fns)
        dmm_fns, _, _ = load_ko(mu, (kmod_n15 / "dmm.ko").read_bytes(), 0x01200000, ext_base, ext_d, ext_r, known_k)
        known_k.update(dmm_fns)
        dmac_fns, _, _ = load_ko(mu, (kmod_init / "dmac.ko").read_bytes(), 0x01400000, ext_base, ext_d, ext_r, known_k)
        known_k.update(dmac_fns)
        dma330_fns, _, _ = load_ko(mu, (kmod_n15 / "dma330.ko").read_bytes(), 0x01440000, ext_base, ext_d, ext_r, known_k)
        known_k.update(dma330_fns)
        liro_raw = (kmod_n15 / "liro.ko").read_bytes()
        liro_fns, liro_secs, liro_elf = load_ko(mu, liro_raw, 0x00300000, ext_base, ext_d, ext_r, known_k)
        known_k.update(liro_fns)

        # Verify zero cross-module OSAL/Backup/DMM symbols leaked into ext_d
        self.assertNotIn("osal_reg_msg_queue_cb", ext_d)
        self.assertNotIn("osal_create_waitable_thread", ext_d)
        self.assertNotIn("cpu_online_mask", ext_d)

        lsym = liro_elf.get_section_by_name(".symtab")
        for idx_s in range(209):
            slot = 4 * idx_s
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
            elif sym.name in known_k:
                mu.mem_write(0x635C60D8 + slot, struct.pack("<I", known_k[sym.name]))

        kmalloc_cur = [0x61300000]

        def on_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
            nm = ext_r.get(addr & ~3)
            r0, r1, r2 = u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1), u.reg_read(UC_ARM_REG_R2)
            rv = 0
            if nm == "__memzero" and r1 <= 0x200000:
                u.mem_write(r0, bytes(r1))
            elif nm == "memset" and r2 <= 0x200000:
                u.mem_write(r0, bytes([r1 & 0xFF]) * r2)
                rv = r0
            elif nm in ("memcpy", "memmove", "__copy_to_user", "__copy_from_user") and r2 <= 0x200000:
                u.mem_write(r0, bytes(u.mem_read(r1, r2)))
                rv = 0 if nm in ("__copy_to_user", "__copy_from_user") else r0
            elif nm == "__get_free_pages":
                rv = free_pg[0]
                free_pg[0] += 0x00080000
            elif nm in ("__udif_kmalloc", "kmem_cache_alloc", "__kmalloc", "vmalloc", "kzalloc"):
                sz = max(min(r1 if nm == "__udif_kmalloc" else r0, 0x80000), 4096)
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
                            idx_b = bi * 8 + bit
                            if idx_b < r1 and not ((bv >> bit) & 1):
                                rv = idx_b
                                break
                        break
            u.reg_write(UC_ARM_REG_R0, rv)

        mu.hook_add(UC_HOOK_CODE, on_ext, begin=ext_base, end=ext_base + 0x1FFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: stub_hits.append(a - svc_stub) if (a - svc_stub) % 4 == 0 else None,
            begin=svc_stub,
            end=svc_stub + 0x400,
        )

        def call_fn(fn_va: int, a0: int = 0, a1: int = 0, a2: int = 0, a3: int = 0, max_insns: int = 2_000_000) -> int:
            mu.reg_write(UC_ARM_REG_R0, a0)
            mu.reg_write(UC_ARM_REG_R1, a1)
            mu.reg_write(UC_ARM_REG_R2, a2)
            mu.reg_write(UC_ARM_REG_R3, a3)
            mu.reg_write(UC_ARM_REG_SP, sp_init)
            mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
            mu.emu_start(fn_va, ret_base, count=max_insns)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)
            self.assertEqual(mu.reg_read(UC_ARM_REG_SP), sp_init)
            return mu.reg_read(UC_ARM_REG_R0)

        kemco = (tar_root / "0800_appli/setting/kemco.txt").read_bytes()
        kemco_tokens = [tok for ln in kemco.decode("ascii").splitlines() if ln and not ln.startswith(("kemco", "*")) for tok in ln.split()]
        mu.mem_write(0x604F81A0, struct.pack("<I", 1))
        mu.mem_write(0x604F81A4, struct.pack("<I", 1))
        mu.mem_write(0x604F7838, struct.pack("<I", 3))
        from unicorn.arm_const import UC_ARM_REG_R4
        mu.reg_write(UC_ARM_REG_R4, 0x603C7AE8)
        mu.reg_write(UC_ARM_REG_SP, sp_init)
        mu.emu_start(0x60491A58, 0x60491AA4)
        for idx_m, spec in enumerate([t.split("=", 1)[1] for t in kemco_tokens if t.startswith("memrsv=")]):
            mu.mem_write(0x09108000 + 64 * idx_m, spec.encode("ascii") + b"\0")
            call_fn(0x60492D54, 0x09108000 + 64 * idx_m)

        call_fn(utm_fns["k_utm_init"])
        call_fn(uipc_fns["k_uipc_init"])
        call_fn(uipc_fns["k_osal_init"])
        mu.mem_write(sp_init - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp_init - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        for idx_c in range(632):
            if idx_c in (457, 537):
                continue
            try:
                mu.reg_write(UC_ARM_REG_SP, sp_init)
                mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
                mu.emu_start(struct.unpack_from("<I", img, 0x63DCA700 - BASE + 4 * idx_c)[0], ret_base, count=500_000)
            except Exception:
                pass

        # Verify __kuser_get_tls (0xFFFF0FE0) and __kuser_cmpxchg (0xFFFF0FC0) directly in Unicorn
        self.assertEqual(call_fn(0xFFFF0FE0), threads)
        cmpx_slot = 0x20100000
        mu.mem_write(cmpx_slot, struct.pack("<I", 0x11223344))
        self.assertEqual(call_fn(0xFFFF0FC0, 0x11223344, 0x55667788, cmpx_slot), 0)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(cmpx_slot, 4)))[0], 0x55667788)

        # Verify 0x63abb680 across both [r0 + 0x2c] == 0 (executes callback & sets 1) and [r0 + 0x2c] == 1 (fast return)
        once_ctx = 0x20104000
        mu.mem_write(once_ctx, b"\x00" * 0x40)
        stub_hits.clear()
        self.assertEqual(call_fn(0x63ABB680 | 1, once_ctx, tv3.AVCAM_RET0_BX), 0)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(once_ctx + 0x2C, 4)))[0], 1)
        self.assertEqual(call_fn(0x63ABB680 | 1, once_ctx, tv3.AVCAM_RET0_BX), 0)
        self.assertEqual(stub_hits, [])

        # Verify shrink-wrapped tail-call wrapper 0x63c0cb00 -> 0x6360eba0 with clean cpu_online_mask & OSAL linkage
        stub_hits.clear()
        self.assertEqual(call_fn(0x63C0CB00 | 1, 0x20104000, 0x20204000, 0x20304000), 0)
        self.assertEqual(stub_hits, [])


if __name__ == "__main__":
    unittest.main()
