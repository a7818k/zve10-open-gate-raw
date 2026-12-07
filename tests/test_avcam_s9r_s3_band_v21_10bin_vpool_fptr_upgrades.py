"""Verification tests for E5018: Shard 9R Slot-3 VA-band 10-binary 209-slot ORIL closure, non-overlapping UIPC vpools, VT_ITA_DEREF4 / 4-KiB vtables, and .rodata/.data fptr upgrades (47 contracts)."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct
import unittest
from unittest import mock

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import (
    UC_ARCH_ARM,
    UC_HOOK_CODE,
    UC_HOOK_MEM_WRITE,
    UC_MODE_THUMB,
    UC_PROT_ALL,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_SP

from tests.test_avcam_s9r_s3_band_v15_exif_ifd_upgrades import (
    AVCAM_NEG1_BX,
    AVCAM_SHA256,
    BASE,
    CODE_END,
    P_NZ_OBJ,
    SLOT3_BAND_MAX,
    SLOT3_BAND_MIN,
    _find_tar_and_db,
)
from tests.test_avcam_s9r_s3_band_v18_dmm_concolic_upgrades import _decode_local_cfg_v18
from tests.test_avcam_s9r_s3_band_v20_bkup_nzgraph_upgrades import (
    BKUP_BANK_COUNT_VA,
    P_NZ_LVL2,
    _ReplayHarnessE5017,
)
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_linked_v8_specs as lv8
from tools.research import avcam_linked_v9_specs as lv9
from tools.research import avcam_s9r_tag_v3_specs as tv3

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
UP5_LEDGER = MAP_DIR / "s3-band-upgrades-5.jsonl"
EVIDENCE_PATH = REPO_ROOT / "docs" / "evidence" / "5018-avcam-9r-s3-band-v21-10bin-vpool-fptr-upgrades.md"

KBASE = 0x60108000
POOL2_SINGLETON_VA = 0x644089E8
POOL2_ARENA_VA = 0x20880000
POOL2_ARENA_SZ = 0x80000

AVCAM_LDR_R0_R0_4_BX = 0x63C15E4A | 1
VT_ITA_DEREF4 = 0x20325100
VT4K_BX = 0x20600010
VT4K_RET0 = 0x20602010
VT4K_RET1 = 0x20604010
VT4K_NEG1 = 0x20606010

SUB_VT1 = 0x20390000
SUB_VT2 = 0x20392000
SUB_D1 = 0x20590000
SUB_D2 = 0x20592000
VEC_OBJ = 0x205A0000
VEC_BUF = 0x205A2000

# Verbatim 4-byte Thumb virtual getter gadget at 0x63c15e4a..0x63c15e4e from av-cam.bin (90d515cf...):
#   0x63c15e4a: ldr r0, [r0, #4]
#   0x63c15e4c: bx  lr
VERBATIM_LDR_R0_R0_4_BX_0X63C15E4A_HEX = "40687047"


def _parse_vmlinux_ksyms(ker: bytes) -> dict[str, int]:
    ksym: dict[str, int] = {}
    for off in range(0, len(ker) - 8, 4):
        v_va, n_va = struct.unpack_from("<2I", ker, off)
        if KBASE <= v_va < KBASE + len(ker) and KBASE + 0x200000 <= n_va < KBASE + len(ker) - 4:
            n_off = n_va - KBASE
            end = ker.find(b"\x00", n_off, n_off + 64)
            if end > n_off + 2:
                s = ker[n_off:end]
                if all(48 <= c <= 122 or c == 95 for c in s) and not (48 <= s[0] <= 57):
                    ksym[s.decode("ascii")] = v_va
    return ksym


class _ReplayHarnessE5018(_ReplayHarnessE5017):
    """Cold verification 10-binary VM for E5018 (209/209 ORIL closure, non-overlapping 0x300000/0x400000 vpool, Pool #2, VT_ITA_DEREF4, VT4K, CamCore arenas)."""

    def __init__(self, tar_root: Path) -> None:
        self._dirty_ko: set[int] = set()
        super().__init__(tar_root)
        self.pnz_bytes = self.v20_pnz_bytes

        def _ensure_rwx(base_va: int, sz_va: int) -> None:
            regs = list(self.mu.mem_regions())
            if not any(b <= base_va and e >= base_va + sz_va - 1 for b, e, _ in regs):
                try:
                    self.mu.mem_map(base_va, sz_va, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
                except UcError:
                    pass
            try:
                self.mu.mem_protect(base_va, sz_va, UC_PROT_READ | UC_PROT_WRITE | UC_PROT_EXEC)
            except UcError:
                pass

        if not any(b <= 0x70000000 < e for b, e, _ in self.mu.mem_regions()):
            self.mu.mem_map(0x70000000, 0x10000000, UC_PROT_READ | UC_PROT_WRITE)

        ker = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()
        _ensure_rwx(0x60100000, 0x00600000)
        self.mu.mem_write(KBASE, ker)
        ksym = _parse_vmlinux_ksyms(ker)

        ext_d: dict[str, int] = {}
        ext_r: dict[int, str] = {}
        known_k = dict(ksym)
        known_k.update(self.uipc_fns)
        _ensure_rwx(0x00C00000, 0x00100000)
        dmac_raw = (tar_root / "0700_part_image/dev/nflasha3_unpacked/initrd.img_unpacked/kmod/dmac.ko").read_bytes()
        dma330_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/dma330.ko").read_bytes()
        dmac_fns, _, _ = lv2.LinkedHarnessV2._load_ko(self.mu, dmac_raw, 0x00C00000, 0x00C80000, ext_d, ext_r, known_k)
        known_k.update(dmac_fns)
        dma330_fns, _, _ = lv2.LinkedHarnessV2._load_ko(self.mu, dma330_raw, 0x00C40000, 0x00C84000, ext_d, ext_r, known_k)
        known_k.update(dma330_fns)
        self.mu.mem_write(0x00C80000, struct.pack("<2I", 0xE3A00000, 0xE12FFF1E) * 0x800)

        for off, sym_nm in (
            (0x2C4, "tmonitor_write"),
            (0x2F4, "dmac_mem_transfer_async"),
            (0x314, "dma330_mem_transfer_async"),
            (0x320, "tmonitor_start"),
            (0x324, "tmonitor_stop"),
            (0x328, "tmonitor_dump"),
        ):
            self.mu.mem_write(0x635C60D8 + off, struct.pack("<I", known_k[sym_nm]))

        self.set_uipc_mode(False)
        for ti_base in range((self.sp_init - 0x20000) & ~0x1FFF, (self.sp_init + 0x4000) & ~0x1FFF, 0x2000):
            if 0x00200000 <= ti_base < 0x00890000:
                self.mu.mem_write(ti_base + 0xC, struct.pack("<I", self.tasks))
        self.mu.mem_write(self.tasks + 8, struct.pack("<I", self.tasks + 0x100))
        self.mu.mem_write(self.tasks + 0x100, struct.pack("<I", 0))
        self.low_ram_snap_s0 = bytes(self.mu.mem_read(0x00200000, len(self.low_ram_snap_s0)))

        self.mu.mem_write(0x00100000, self.mod_snap_s0)
        self.mu.mem_write(0x00200000, self.low_ram_snap_s0)
        self.kmalloc_cur[0] = self.km_boot_s0
        self.uipc_reg = 0x00300000
        self._call_arm(self.uipc_fns["k_uipc_init"])
        self.uipc_reg = 0x00400000
        self._call_arm(self.uipc_fns["k_osal_init"])
        if "uipc_opt" in self.uipc_fns:
            self.mu.mem_write(self.uipc_fns["uipc_opt"] + 4, struct.pack("<I", 0x2000))
        self._call_arm(self.uipc_fns["osal_reg_sync_msg_queue_cb"], 0x00910042, self.priv + 0x73000, self.avcam_ret0_cb, 1)
        self.mu.mem_write(0x0090EF38, self.dmm_ring_hdr)
        self.v21_mod_s1 = bytes(self.mu.mem_read(0x00100000, len(self.mod_snap_s0)))
        self.v21_low_s1 = bytes(self.mu.mem_read(0x00200000, len(self.low_ram_snap_s0)))
        self.v21_km_s1 = self.kmalloc_cur[0]
        self.mod_snap_s1 = self.v21_mod_s1
        self.low_ram_snap_s1 = self.v21_low_s1
        self.km_boot_s1 = self.v21_km_s1
        self.set_uipc_mode(False)

        if not any(b <= POOL2_ARENA_VA < e for b, e, _ in self.mu.mem_regions()):
            try:
                self.mu.mem_map(POOL2_ARENA_VA, POOL2_ARENA_SZ, UC_PROT_READ | UC_PROT_WRITE)
            except UcError:
                pass
        tp_boot: list[int] = []
        self.pool2_desc_s0 = bytes(self.mu.mem_read(POOL2_SINGLETON_VA, 0x100))
        self._run_v8(
            0x63BCACEC, None, (POOL2_SINGLETON_VA, POOL2_ARENA_VA, POOL2_ARENA_SZ, 0),
            self.zero_low4, False, False, [], [], tp_boot, step_cap=200_000,
        )
        self.pool2_desc_s1 = bytes(self.mu.mem_read(POOL2_SINGLETON_VA, 0x100))
        self.pool2_arena_s1 = bytes(self.mu.mem_read(POOL2_ARENA_VA, 0x38000))
        self.mu.mem_write(POOL2_SINGLETON_VA, self.pool2_desc_s0)

        self.wide48_ext = struct.pack("<I", self.lvl1) * 0x2000
        self.ita_deref4_page = (
            b"\x00" * 0xF4
            + struct.pack("<3I", 0, 0, lv9.TINFO_OBJ)
            + struct.pack("<I", AVCAM_LDR_R0_R0_4_BX) * 384
        )
        self.vt_bx_1024 = struct.pack("<I", tv3.AVCAM_BX_LR) * 1024
        self.mu.mem_write(0x00060000, self.vt_bx_1024)
        self.tracked_boot_pages[0x00060000] = self.vt_bx_1024[:0x1000]

        ita_hdr = struct.pack("<4I", 0, 0, 0x644E5CE8, 0)
        for vt_va, fn_cb in (
            (VT4K_BX, tv3.AVCAM_BX_LR),
            (VT4K_RET0, tv3.AVCAM_RET0_BX),
            (VT4K_RET1, self.avcam_ret1_cb),
            (VT4K_NEG1, AVCAM_NEG1_BX),
        ):
            blob = ita_hdr + struct.pack("<I", fn_cb) * 1020
            self.mu.mem_write(vt_va - 16, blob)
            for pgo in range(0, len(blob), 0x1000):
                pg_vt = ((vt_va - 16) + pgo) & ~0xFFF
                self.tracked_boot_pages[pg_vt] = bytes(self.mu.mem_read(pg_vt, 0x1000))

        vt2_pg = struct.pack("<I", lv8.POLY_VT_BX) + b"\x00" * 4092
        vt1_pg = struct.pack("<I", lv8.POLY_VT_BX) + struct.pack("<I", SUB_VT2) * 1023
        cam_vt_pg = struct.pack("<I", SUB_VT1) * 1024
        for pg, blob in ((SUB_VT2, vt2_pg), (SUB_VT1, vt1_pg)):
            self.mu.mem_write(pg, blob)
            self.tracked_boot_pages[pg] = blob
        for pg in range(0x20200000, 0x20310000, 0x1000):
            self.mu.mem_write(pg, cam_vt_pg)
            self.tracked_boot_pages[pg] = cam_vt_pg

        d2_pg = struct.pack("<I", SUB_VT2) * 1024
        d1_pg = struct.pack("<I", SUB_D2) * 1024
        cam_d_pg = struct.pack("<I", SUB_D1) * 1024
        for pg, blob in ((SUB_D2, d2_pg), (SUB_D1, d1_pg)):
            self.mu.mem_write(pg, blob)
            self.tracked_boot_pages[pg] = blob
        for pg in range(0x20400000, 0x20580000, 0x1000):
            self.mu.mem_write(pg, cam_d_pg)
            self.tracked_boot_pages[pg] = cam_d_pg

        vec_buf_pg = struct.pack("<I", SUB_VT2) * 32 + b"\x00" * (4096 - 128)
        vec_triples = struct.pack("<3I", VEC_BUF, VEC_BUF + 0x10, VEC_BUF + 0x80) * 85
        vec_obj_pg = struct.pack("<I", lv8.POLY_VT_BX) + vec_triples[:4092]
        self.mu.mem_write(VEC_BUF, vec_buf_pg)
        self.tracked_boot_pages[VEC_BUF] = vec_buf_pg
        self.mu.mem_write(VEC_OBJ, vec_obj_pg)
        self.tracked_boot_pages[VEC_OBJ] = vec_obj_pg

        for pg in range(0x60100000, 0x60700000, 0x1000):
            raw_pg = bytes(self.mu.mem_read(pg, 0x1000))
            if raw_pg != self.zero_page:
                self.tracked_boot_pages[pg] = raw_pg
        for pg in range(0x00C00000, 0x00C90000, 0x1000):
            raw_pg = bytes(self.mu.mem_read(pg, 0x1000))
            if raw_pg != self.zero_page:
                self.tracked_boot_pages[pg] = raw_pg

        def _mark_dirty_generic(_u, _acc, addr: int, sz: int, _v: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                self.dirty_pages.add(pg)

        def _mark_ko_dirty(_u, _acc, addr: int, sz: int, _v: int, _d: object) -> None:
            lo = addr & ~0xFFF
            hi = ((addr + max(sz, 1) - 1) & ~0xFFF) + 0x1000
            for pg in range(lo, hi, 0x1000):
                if 0x00100000 <= pg < 0x00890000 and not (0x00218000 <= pg < 0x00220000):
                    self._dirty_ko.add(pg)

        self.mu.hook_add(UC_HOOK_MEM_WRITE, _mark_dirty_generic, begin=0x20200000, end=0x2060FFFF)
        self.mu.hook_add(UC_HOOK_MEM_WRITE, _mark_dirty_generic, begin=0x60100000, end=0x606FFFFF)
        self.mu.hook_add(UC_HOOK_MEM_WRITE, _mark_dirty_generic, begin=0x00C00000, end=0x00C8FFFF)
        self.mu.hook_add(UC_HOOK_MEM_WRITE, _mark_dirty_generic, begin=0x70000000, end=0x7FFFFFFF)
        self.mu.hook_add(UC_HOOK_MEM_WRITE, _mark_ko_dirty, begin=0x00100000, end=0x0088FFFF)
        self._install_static_arenas(use_static_ifd=True)
        self.mu.mem_write(0x20350000, self.pnz_lvl2_bytes)
        for pgo in range(0, 0x10000, 0x1000):
            self.tracked_boot_pages[0x20350000 + pgo] = self.pnz_lvl2_bytes[pgo : pgo + 0x1000]
        self.dirty_pages.clear()
        self.dirty_rw.clear()
        self._dirty_low.clear()
        self._dirty_ko.clear()

    def _write_itanium_vtables(self) -> None:
        super()._write_itanium_vtables()
        self.mu.mem_write(VT_ITA_DEREF4 - 0x100, self.ita_deref4_page)

    def _set_pool_enabled(self, enabled: bool) -> None:
        super()._set_pool_enabled(enabled)
        if enabled:
            self.mu.mem_write(POOL2_SINGLETON_VA, self.pool2_desc_s1)
            self.mu.mem_write(POOL2_ARENA_VA, self.pool2_arena_s1)
        else:
            self.mu.mem_write(POOL2_SINGLETON_VA, self.pool2_desc_s0)

    def restore_guest_dirty_fast(self) -> None:
        super().restore_guest_dirty_fast()
        if self._dirty_ko:
            for pg in self._dirty_ko:
                if pg in self.tracked_boot_pages:
                    self.mu.mem_write(pg, self.tracked_boot_pages[pg])
                elif 0x00100000 <= pg < 0x00200000:
                    off = pg - 0x00100000
                    self.mu.mem_write(pg, self.mod_snap[off : off + 0x1000])
                elif 0x00200000 <= pg < 0x00890000:
                    off = pg - 0x00200000
                    if off <= len(self.low_ram_snap) - 0x1000:
                        self.mu.mem_write(pg, self.low_ram_snap[off : off + 0x1000])
            self._dirty_ko.clear()

    def run_spec_e5018(self, entry_va: int, spec: dict, tpcs: list[int]) -> int | None:
        self.mod_snap_s1 = self.v21_mod_s1
        self.low_ram_snap_s1 = self.v21_low_s1
        self.km_boot_s1 = self.v21_km_s1
        self.pnz_bytes = self.v20_pnz_bytes

        uipc = bool(spec["uipc"])
        q_ids = spec["q_ids"]
        sem_ids = spec.get("sem_ids", [])
        eff_qcb = spec["q_cb"]
        enq = bool(spec.get("enq", False))

        self.restore_guest_dirty_fast()
        self.set_uipc_mode(uipc)
        self._install_static_arenas(use_static_ifd=True)
        self.mu.mem_write(0x20350000, self.pnz_lvl2_bytes)
        self.mu.mem_write(0x0090EF38, self.dmm_ring_hdr)
        self.dirty_pages.clear()
        self.dirty_rw.clear()
        self._dirty_low.clear()
        self._dirty_ko.clear()

        if uipc and (q_ids or sem_ids) and eff_qcb:
            cb = (
                self.avcam_ret1_cb if eff_qcb == "ret1"
                else AVCAM_NEG1_BX if eff_qcb == "neg1"
                else self.avcam_ret0_cb
            )
            ret_flag = 0 if eff_qcb == "ret0" else (2 if eff_qcb == "neg1" else 1)
            for idx_q, q in enumerate(q_ids[:12]):
                try:
                    self._call_arm(self.uipc_fns["osal_reg_msg_queue_cb"], q, cb, 16, 0)
                except UcError:
                    pass
                try:
                    self._call_arm(self.uipc_fns["osal_reg_sync_msg_queue_cb"], q, self.priv + 0x74000 + 8 * idx_q, cb, ret_flag)
                except UcError:
                    pass
                if enq and "osal_valloc_msg_wait" in self.uipc_fns and "osal_snd_msg" in self.uipc_fns:
                    slot = self.priv + 0x72000
                    try:
                        self.mu.mem_write(slot, b"\x00" * 16)
                        self._call_arm(self.uipc_fns["osal_valloc_msg_wait"], q, slot, 0x40, 0)
                        mp = struct.unpack_from("<I", bytes(self.mu.mem_read(slot, 4)), 0)[0]
                        if mp:
                            self.mu.mem_write(mp, struct.pack("<4I", 1, 0, 0, 0))
                            self._call_arm(self.uipc_fns["osal_snd_msg"], q, mp, 0, 0)
                    except UcError:
                        pass
                for _ in range(4):
                    try:
                        self._call_arm(self.uipc_fns["osal_sig_sem"], q)
                    except UcError:
                        break
            for sid in sem_ids[:8]:
                for _ in range(6):
                    try:
                        self._call_arm(self.uipc_fns["osal_sig_sem"], sid)
                    except UcError:
                        break
        self.mod_snap = bytes(self.mu.mem_read(0x00100000, len(self.mod_snap)))
        self.low_ram_snap = bytes(self.mu.mem_read(0x00200000, len(self.low_ram_snap)))

        lf_kind = spec["lf"]
        lf = (
            self.one_low4 if lf_kind == "one"
            else self.u16_ones_low4 if lf_kind == "u16"
            else self.bytes1_low4 if lf_kind == "b1"
            else self.ptr_low4 if lf_kind == "ptr"
            else self.zero_low4
        )
        extra_bp: list[tuple[int, int, int]] = []
        pbss_mode = spec["pbss"]
        use_v8_pbss = pbss_mode == "p3"
        if pbss_mode == "pnz":
            for ba in spec["zb"]:
                extra_bp.append((ba, 4, P_NZ_OBJ))
        elif pbss_mode == "ones":
            for ba in spec["zb"]:
                extra_bp.append((ba, 4, 0x01010101))

        cont_mode = int(spec.get("cont", 0))
        if cont_mode == 1:
            for b in (self.p0, self.p1, self.p2, self.p3):
                for off in range(8, 0x88, 8):
                    extra_bp.extend([(b + off, 4, self.low_lvl1), (b + off + 4, 4, 1)])
        elif cont_mode == 2:
            for b in (self.p0, self.p1, self.p2, self.p3):
                for off in range(8, 0x88, 8):
                    extra_bp.extend([(b + off, 4, 1), (b + off + 4, 4, self.low_lvl1)])
        elif cont_mode == 3:
            for off in range(4, 0x84, 4):
                extra_bp.append((self.low_lvl1 + off, 4, 0x01010101))
                extra_bp.append((self.lvl1 + off, 4, 0x01010101))
        elif cont_mode == 4:
            for b in (self.p0, self.p1, self.p2, self.p3):
                for off in range(0, 0x80, 4):
                    extra_bp.append((b + off, 4, lv8.AVCAM_RET0_BX))
        elif cont_mode == 5:
            for b in (self.p0, self.p1, self.p2, self.p3):
                for off in range(0, 0x80, 4):
                    extra_bp.append((b + off, 4, self.avcam_ret1_cb))

        if spec["vt"] == VT_ITA_DEREF4:
            for b in (self.p0, self.p1, self.p2, self.p3, P_NZ_OBJ, self.lvl1):
                extra_bp.append((b + 4, 4, self.low_lvl1))

        stk_mode = int(spec.get("stk", 0))
        if stk_mode == 1:
            for soff in range(0, 0x28, 4):
                extra_bp.append((self.sp_init + soff, 4, P_NZ_OBJ))
        elif stk_mode == 2:
            for soff in range(0, 0x28, 4):
                extra_bp.append((self.sp_init + soff, 4, 1))

        for a, rsz, v in spec["bp"]:
            extra_bp.append((a, rsz, v))
        if spec.get("bkup_off", False):
            extra_bp.append((BKUP_BANK_COUNT_VA, 4, 0))

        nz_objs = bool(spec.get("nz_objs", False))
        wide48 = bool(spec.get("w48", True))
        orig_zblob = self.zero_struct_blob
        if nz_objs:
            self.zero_struct_blob = self.obj_nz_4k
        try:
            if wide48 and not spec["zs"] and not nz_objs:
                for b in (self.p0, self.p1, self.p2, self.p3):
                    self.mu.mem_write(b + 0x4000, self.wide48_ext)
            return self._run_v9(
                entry_va,
                spec["vt"],
                tuple(spec["regs"]),
                lf,
                use_v8_pbss,
                bool(spec["trc"]),
                list(spec["zb"]) if use_v8_pbss else [],
                extra_bp,
                tpcs,
                zero_structs=True if nz_objs else bool(spec["zs"]),
                ops_mode=int(spec.get("ops", 0)),
                ios_mode=bool(spec.get("ios", False)),
                pool_on=bool(spec.get("pl", False)),
                step_cap=26_000,
            )
        finally:
            self.zero_struct_blob = orig_zblob
            if wide48 and not spec["zs"] and not nz_objs:
                z32 = b"\x00" * 0x8000
                for b in (self.p0, self.p1, self.p2, self.p3):
                    self.mu.mem_write(b + 0x4000, z32)


class OfflineS9RS3BandV21TenBinVpoolFptrTests(unittest.TestCase):
    """Offline CI checks for s3-band-upgrades-5.jsonl and verbatim 0x63c15e4a VT_ITA_DEREF4 gadget."""

    def test_ledger_is_sorted_disjoint_and_shard_synced(self) -> None:
        self.assertTrue(UP5_LEDGER.is_file())
        self.assertTrue(EVIDENCE_PATH.is_file())

        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        fn = shards["9R"]["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])
        self.assertTrue(any("E5018" in n for n in shards["9R"]["notes"]))

        up5_rows = leaf_specs.read_ledger(UP5_LEDGER)
        self.assertEqual(len(up5_rows), 47)

        up5_vas = [int(r["va"], 16) for r in up5_rows]
        self.assertEqual(up5_vas, sorted(set(up5_vas)))
        self.assertTrue(all(SLOT3_BAND_MIN <= v < SLOT3_BAND_MAX for v in up5_vas))

        prior_dec_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*functions*.jsonl")):
            for rec in leaf_specs.read_ledger(p):
                st = rec.get("state") or ("DECOMPILED" if "decompiled" in p.name else "SPEC_READY")
                if st == "DECOMPILED":
                    prior_dec_vas.add(int(rec["va"], 16))
        self.assertTrue(set(up5_vas).issubset(prior_dec_vas))

        other_up_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*upgrades*.jsonl")):
            if p.name == UP5_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                other_up_vas.add(int(rec["va"], 16))
        self.assertEqual(set(up5_vas) & other_up_vas, set())

    def test_verbatim_vt_ita_deref4_gadget_0x63c15e4a_in_unicorn(self) -> None:
        blob = bytes.fromhex(VERBATIM_LDR_R0_R0_4_BX_0X63C15E4A_HEX)
        self.assertEqual(len(blob), 4)
        insns = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(blob, 0x63C15E4A))
        self.assertEqual(insns[0].mnemonic, "ldr")
        self.assertEqual(insns[1].mnemonic, "bx")

        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for pg in (0x20010000, 0x63C15000, 0x71000000):
            mu.mem_map(pg, 0x2000, UC_PROT_ALL)
        mu.mem_write(0x63C15E4A, blob)
        mu.mem_write(0x20010000, struct.pack("<2I", VT_ITA_DEREF4, 0x00024000))
        mu.reg_write(UC_ARM_REG_SP, 0x71001F00)
        mu.reg_write(UC_ARM_REG_LR, 0x63C15F00 | 1)
        mu.reg_write(UC_ARM_REG_R0, 0x20010000)
        mu.emu_start(0x63C15E4A | 1, 0x63C15F00, count=16)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x00024000)

    def test_live_suite_skips_cleanly_without_firmware(self) -> None:
        with mock.patch.dict(os.environ, {"AVCAM_BIN": "__missing__"}):
            self.assertIsNone(_find_tar_and_db())
            with self.assertRaises(unittest.SkipTest):
                LiveS9RS3BandV21TenBinVpoolFptrTests.setUpClass()


class LiveS9RS3BandV21TenBinVpoolFptrTests(unittest.TestCase):
    """Live cold re-verification of all 47 SPEC_READY E5018 contracts and non-overlapping UIPC vpools."""

    harness: _ReplayHarnessE5018 | None = None
    index: leaf_specs.Index | None = None
    book: lv3.WitnessBookV3 | None = None

    @classmethod
    def setUpClass(cls) -> None:
        found = _find_tar_and_db()
        if found is None:
            raise unittest.SkipTest("Local ILCE-6400 firmware or avcam_map.sqlite not present")
        tar_root, db_path = found
        cls.harness = _ReplayHarnessE5018(tar_root)
        cls.index = leaf_specs.Index(db_path)
        cls.book = lv3.WitnessBookV3(cls.harness.img, cls.index, db_path, REPO_ROOT)

    def test_non_overlapping_vpool_and_re_verify_all_47_spec_ready_e5018_contracts(self) -> None:
        assert self.harness is not None and self.index is not None and self.book is not None
        h = self.harness
        self.assertEqual(hashlib.sha256(h.img).hexdigest(), AVCAM_SHA256)

        # Verify non-overlapping k_uipc_init (0x300000) + k_osal_init (0x400000) allocates live UIPC msg buffer via 0x63b1ce9c
        h.set_uipc_mode(True)
        h.stub_hits.clear()
        h.mu.mem_write(0x20010000, struct.pack("<I", 0))
        rv_alloc = h._call_arm(0x63B1CE9C | 1, 0x20010000, 0x40, 0, 0)
        self.assertEqual(rv_alloc, 1)
        alloc_va = struct.unpack("<I", bytes(h.mu.mem_read(0x20010000, 4)))[0]
        self.assertTrue(0x00300000 <= alloc_va < 0x00500000)
        self.assertEqual(h.stub_hits, [])
        h.set_uipc_mode(False)

        up5_rows = leaf_specs.read_ledger(UP5_LEDGER)
        self.assertEqual(len(up5_rows), 47)

        for row in up5_rows:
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
                cfg_ext = _decode_local_cfg_v18(h.img, self.book.md_strict, entry_va, decode_end_va, max_insns=2048)
                self.assertIsNotNone(cfg_ext, row["va"])
                assert cfg_ext is not None
                local_pcs, req_raw, *_ = cfg_ext

            dead = tv3.find_unsatisfiable_partition_edges(h.img, self.book.md_strict, local_pcs, req_raw)
            req_set = {e for e in req_raw if e not in dead}
            min_pc = min(entry_va, min(local_pcs))
            end_bound = max(decode_end_va, max(local_pcs) + 4)

            h.reset_for_fn_mode(use_static_ifd=True)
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
                    rv = h.run_spec_e5018(entry_va, sp, v_tpcs)
                    self.assertIsNotNone(rv, f"Failed spec on {row['va']}")
                    assert rv is not None
                    rets.append(f"0x{rv:08x}")
                    vis.update(v_tpcs)
                    edg.update(set(zip(v_tpcs, v_tpcs[1:])) & req_set)
            finally:
                h.mu.hook_del(vhk)
                h.restore_guest_dirty_fast()
                h.set_uipc_mode(False)

            self.assertEqual(vis, local_pcs, f"Incomplete insns on {row['va']}")
            self.assertTrue(req_set.issubset(edg), f"Missing edges on {row['va']}")
            self.assertEqual(rets, row["sample_returns"], f"Return mismatch on {row['va']}")


if __name__ == "__main__":
    unittest.main()
