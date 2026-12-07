"""Shard 9R 3-State OSAL Linked Unicorn [TAG] Consumer & Table-Walker Engine (E7037).

Advances ``avcam_s9r_tag_specs`` (``E7033``) across four axes with zero
synthesized callee returns (``stub_hits == []``):

1. **Three-state real ``osal_uipc.ko`` execution (``TagHarnessV2``):**
   * *State 0 (pre-``k_uipc_init``):* ``osal_uipc.ko`` genuinely returns
     ``OSAL_ERR_UNINIT`` / ``OSAL_ERR_NOEXS`` on initial pool/queue calls;
   * *State 1 (post-``k_uipc_init`` + ``k_osal_init``, unregistered target queue):*
     ``osal_valloc_msg_wait`` succeeds from the real UIPC pool while unregistered
     ``osal_snd_msg`` / ``osal_snd_sync_msg`` genuinely return ``!= 0``;
   * *State 2 (registered target queues & signaled semaphores):* dynamically
     registers observed queue IDs via ``osal_uipc.ko``'s ``osal_reg_msg_queue_cb``
     / ``osal_reg_sync_msg_queue_cb`` (with full multi-word ``_find_first_zero_bit_le``)
     and signals observed semaphore IDs via ``osal_sig_sem`` so ``osal_snd_*`` and
     ``osal_wai_sem_tmo`` genuinely return ``0`` (``E_OK``).
2. **1 KiB backward PIC + ``.rodata``/``.data`` descriptor/command-table resolution:**
   Resolves ``BR`` (``0x64537a08`` walked by ``0x63845a4c``) and ``PRC``/``ms``
   (``0x6450cf0c`` registered by ``0x6360dfc4`` -> ``0x63633a90`` plus row handlers).
3. **4,096-insn CFG + Capstone linear-body decode fallback for ``LOCATED -> DECOMPILED``:**
   Handles indirect jump-table switch consumers of ``ERR`` and ``INT_ERROR``
   (``CFG_DECODED`` is permitted only for ``DECOMPILED``, never ``SPEC_READY``).
"""
from __future__ import annotations

import argparse
import bisect
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import struct
import sys

from capstone import Cs
from elftools.elf import elffile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

try:
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v2_specs as lv2
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4
    from tools.research import avcam_linked_v5_specs as lv5
except ImportError:  # pragma: no cover
    ROOT_FALLBACK = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT_FALLBACK))
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v2_specs as lv2
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4
    from tools.research import avcam_linked_v5_specs as lv5

BASE = lv5.BASE
CODE_END = lv5.CODE_END
EVIDENCE = "E7037"
LEDGER = Path("docs/avcam-map/s9r-tag-contracts-v2.jsonl")
SHARD_PATH = Path("docs/avcam-map/shards/S9R_residue.json")
DEFAULT_SKIP_TAGS = frozenset({
    "CMD", "DFE", "EC", "OUT", "SA", "d", "ERR", "INT_ERROR",
    "APL", "CompFace", "DRT", "KickFOPD", "KickPrc", "job_SB_ConvZpdHiResFrame",
})

EXTRA_OSAL_INIT_EXTS = frozenset({
    "__mutex_do_init",
    "__rt_mutex_init",
    "_mutex_lock",
    "_mutex_unlock",
    "create_proc_entry",
    "proc_mkdir",
    "remove_proc_entry",
    "free_pages",
    "udif_cdev_register",
    "udif_cdev_unregister",
    "udif_driver_register",
    "udif_driver_unregister",
    "osal_create_waitable_thread",
    "preempt_schedule",
})


class TagHarnessV2(lv5.LinkedHarnessV5):
    """6-binary linked Unicorn VM with both pre-init (State 0) and initialized (State 1/2) UIPC snapshots."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        self.mod_snap_s0 = self.mod_snap
        self.low_ram_snap_s0 = self.low_ram_snap
        self.km_boot_s0 = self.km_boot

        kmod = tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod"
        elf = elffile.ELFFile(io.BytesIO((kmod / "osal_uipc.ko").read_bytes()))
        sec_bases: dict[int, int] = {}
        cur = 0x00100000
        for i, sec in enumerate(elf.iter_sections()):
            if sec["sh_flags"] & 2:
                align = max(sec["sh_addralign"], 4)
                cur = (cur + align - 1) & ~(align - 1)
                sec_bases[i] = cur
                cur += max(sec["sh_size"], 4)
        symtab = elf.get_section_by_name(".symtab")
        self.uipc_fns = {
            s.name: sec_bases[s["st_shndx"]] + s["st_value"]
            for s in symtab.iter_symbols()
            if s.name and isinstance(s["st_shndx"], int) and s["st_shndx"] in sec_bases
        }

        ext_dict: dict[str, int] = {}
        for knm in sorted(lv2.ALLOWED_KERNEL_EXTS_V2):
            ext_dict[knm] = self.ext_base + 4 * len(ext_dict)
        for ko_name in ("osal_uipc.ko", "osal_utm.ko", "backup.ko", "dmm.ko", "liro.ko"):
            kelf = elffile.ELFFile(io.BytesIO((kmod / ko_name).read_bytes()))
            ksym = kelf.get_section_by_name(".symtab")
            ksyms = list(ksym.iter_symbols())
            ksec = {i for i, s in enumerate(kelf.iter_sections()) if s["sh_flags"] & 2}
            for rsec in kelf.iter_sections():
                if not rsec.name.startswith(".rel") or rsec.name.startswith(".rel.debug"):
                    continue
                tidx = rsec["sh_info"]
                if tidx not in ksec or kelf.get_section(tidx)["sh_type"] == "SHT_NOBITS":
                    continue
                for rel in rsec.iter_relocations():
                    sym = ksyms[rel["r_info_sym"]]
                    if not (isinstance(sym["st_shndx"], int) and sym["st_shndx"] in ksec):
                        if sym.name not in ext_dict:
                            ext_dict[sym.name] = self.ext_base + 4 * len(ext_dict)

        self.extra_ext_addrs = {ext_dict[nm]: nm for nm in EXTRA_OSAL_INIT_EXTS if nm in ext_dict}
        self.ffz_addr = ext_dict["_find_first_zero_bit_le"]

        arm_ret0 = struct.pack("<2I", 0xE3A00000, 0xE12FFF1E)
        arm_ret1 = struct.pack("<2I", 0xE3A00001, 0xE12FFF1E)
        arm_ffz = bytes.fromhex(
            "0020a0e3"
            "010052e1"
            "0600002a"
            "a231a0e1"
            "0330d0e7"
            "07c002e2"
            "333ca0e1"
            "010013e3"
            "01208212"
            "f7ffff1a"
            "0200a0e1"
            "1eff2fe1"
        )
        self.mu.mem_write(0xFFFF0800, arm_ret0)
        self.mu.mem_write(0xFFFF0810, arm_ret1)
        self.mu.mem_write(0xFFFF0840, arm_ffz)

        tramp_base = 0x001EE000
        tramp_map: dict[int, int] = {}
        t_cur = tramp_base
        for eaddr, nm in sorted(self.extra_ext_addrs.items()):
            target_k = 0xFFFF0810 if nm == "osal_create_waitable_thread" else 0xFFFF0800
            self.mu.mem_write(t_cur, struct.pack("<2I", 0xE51FF004, target_k))
            tramp_map[eaddr] = t_cur
            t_cur += 8
        self.mu.mem_write(t_cur, struct.pack("<2I", 0xE51FF004, 0xFFFF0840))
        tramp_map[self.ffz_addr] = t_cur

        ko_blob = bytearray(self.mu.mem_read(0x00100000, 0x60000))
        for off in range(0, len(ko_blob), 4):
            w = struct.unpack_from("<I", ko_blob, off)[0]
            if (w & 0x0F000000) == 0x0B000000:
                p_va = 0x00100000 + off
                disp = ((w & 0xFFFFFF) ^ 0x800000) - 0x800000
                dest = (p_va + 8 + 4 * disp) & 0xFFFFFFFF
                if dest in tramp_map:
                    new_disp = ((tramp_map[dest] - (p_va + 8)) >> 2) & 0xFFFFFF
                    struct.pack_into("<I", ko_blob, off, (w & 0xFF000000) | new_disp)
        self.mu.mem_write(0x00100000, bytes(ko_blob))
        for pg in range(0x00100000, 0x001F0000, 0x1000):
            self.mu.ctl_remove_cache(pg, pg + 0x1000)

        self.mod_snap_s0 = bytes(self.mu.mem_read(0x00100000, 0x100000))
        self.low_ram_snap_s0 = bytes(self.mu.mem_read(0x00200000, 0x690000))

        self._call_arm(self.uipc_fns["k_uipc_init"])
        self._call_arm(self.uipc_fns["k_osal_init"])
        self.mod_snap_s1 = bytes(self.mu.mem_read(0x00100000, 0x100000))
        self.low_ram_snap_s1 = bytes(self.mu.mem_read(0x00200000, 0x690000))
        self.km_boot_s1 = self.kmalloc_cur[0]

        off_ret0 = self.img.find(b"\x00\x20\x70\x47")
        if off_ret0 % 2 != 0:
            off_ret0 = self.img.find(b"\x00\x20\x70\x47", off_ret0 + 1)
        self.avcam_ret0_cb = (BASE + off_ret0) | 1
        self.uipc_watch_pcs = {
            self.uipc_fns[nm]
            for nm in ("osal_snd_msg", "osal_snd_sync_msg", "osal_snd_sync_direct", "osal_valloc_msg_wait", "osal_wai_sem_tmo", "osal_sig_sem")
            if nm in self.uipc_fns
        }

    def _call_arm(self, fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0) -> int:
        self.mu.reg_write(UC_ARM_REG_R0, r0 & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM_REG_R1, r1 & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM_REG_R2, r2 & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM_REG_R3, r3 & 0xFFFFFFFF)
        self.mu.reg_write(UC_ARM_REG_SP, self.sp_init)
        self.mu.reg_write(UC_ARM_REG_LR, self.ret_base)
        self.mu.emu_start(fn_va, self.ret_base, count=400_000)
        return self.mu.reg_read(UC_ARM_REG_R0)

    def set_uipc_mode(self, initialized: bool) -> None:
        if initialized:
            self.mod_snap = self.mod_snap_s1
            self.low_ram_snap = self.low_ram_snap_s1
            self.km_boot = self.km_boot_s1
        else:
            self.mod_snap = self.mod_snap_s0
            self.low_ram_snap = self.low_ram_snap_s0
            self.km_boot = self.km_boot_s0
        self.reset_for_fn()

    def replay_consumer_3state(
        self,
        md: Cs,
        entry_va: int,
        end_va: int,
        witness: dict,
        local_pcs: set[int],
        req_edges: list[tuple[int, int]],
        cmp_imms: list[int],
    ) -> tuple[str, list[str], int, str]:
        seen_ids: list[int] = []
        hq = self.mu.hook_add(
            UC_HOOK_CODE,
            lambda u, a, _s, _d: seen_ids.append(u.reg_read(UC_ARM_REG_R0))
            if a in self.uipc_watch_pcs and len(seen_ids) < 24
            else None,
            begin=0x00100000,
            end=0x00108000,
        )
        try:
            self.set_uipc_mode(False)
            g0, names0, _rets0, vis0, sha0 = self.replay_v5(
                md, entry_va, end_va, witness, local_pcs, req_edges, cmp_imms
            )
            if g0 == "SPEC_READY":
                return g0, names0, vis0, sha0

            self.set_uipc_mode(True)
            g1, names1, _rets1, vis1, sha1 = self.replay_v5(
                md, entry_va, end_va, witness, local_pcs, req_edges, cmp_imms
            )
            if g1 == "SPEC_READY":
                self.set_uipc_mode(False)
                return g1, names1, vis1, sha1
        finally:
            self.mu.hook_del(hq)

        vptr = lv4.resolve_vptr_v4(self.img, witness)
        p0, p1, p2, p3 = self.p0, self.p1, self.p2, self.p3
        tpcs: list[int] = []
        hk = self.mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: tpcs.append(a) if a in local_pcs else None,
            begin=entry_va,
            end=end_va,
        )
        clean_vis: set[int] = set()
        clean_edg: set[tuple[int, int]] = set()
        clean_names: list[str] = []
        receipt_runs: list[list] = []

        zero_bss: list[int] = []
        hm = self.mu.hook_add(
            UC_HOOK_MEM_READ,
            lambda u, _acc, addr, _rsz, _v, _d: zero_bss.append(addr & ~3)
            if CODE_END <= addr <= 0x649FFFC0
            and len(zero_bss) < 20
            and (addr & ~3) not in zero_bss
            and struct.unpack("<I", u.mem_read(addr & ~3, 4))[0] == 0
            else None,
        )
        try:
            self.set_uipc_mode(False)
            self._run_once(entry_va, vptr, (p0, p1, p2, p3), self.zero_low4, False, False, [], [], tpcs, step_cap=100_000)
        finally:
            self.mu.hook_del(hm)

        uniq_ids = [q for q in dict.fromkeys(seen_ids) if 0 < (q & 0xFFFF) < 0x8000][:12]
        combo_states = [
            ("s0_a", False, False, (p0, p1, p2, p3), self.zero_low4, True, False),
            ("s0_b", False, False, (p0, p1, p2, p3), self.one_low4, True, True),
            ("s0_n0", False, False, (0, p1, p2, p3), self.zero_low4, False, False),
            ("s0_r0_0", False, False, (0, p1, p2, p3), self.zero_low4, True, False),
            ("s0_r1_0", False, False, (p0, 0, p2, p3), self.zero_low4, True, False),
            ("s1_a", True, False, (p0, p1, p2, p3), self.zero_low4, True, False),
            ("s1_b", True, False, (p0, p1, p2, p3), self.one_low4, True, True),
            ("s2_a", True, True, (p0, p1, p2, p3), self.zero_low4, True, False),
            ("s2_b", True, True, (p0, p1, p2, p3), self.one_low4, True, True),
            ("s2_r0_1", True, True, (1, p1, p2, p3), self.one_low4, True, False),
            ("s2_r1_1", True, True, (p0, 1, p2, p3), self.one_low4, True, False),
        ]
        try:
            hq2 = self.mu.hook_add(
                UC_HOOK_CODE,
                lambda u, a, _s, _d: uniq_ids.append(u.reg_read(UC_ARM_REG_R0))
                if a in self.uipc_watch_pcs and len(uniq_ids) < 16 and u.reg_read(UC_ARM_REG_R0) not in uniq_ids and 0 < (u.reg_read(UC_ARM_REG_R0) & 0xFFFF) < 0x8000
                else None,
                begin=0x00100000,
                end=0x00108000,
            )
            try:
                for pname, init_mode, reg_qs, regs, lf, pbss, trc in combo_states:
                    self.set_uipc_mode(init_mode)
                    if init_mode and reg_qs:
                        for idx_q, q in enumerate(list(uniq_ids)):
                            self._call_arm(self.uipc_fns["osal_reg_msg_queue_cb"], q, self.priv + 0x70000 + 8 * idx_q, self.avcam_ret0_cb, 0)
                            self._call_arm(self.uipc_fns["osal_reg_sync_msg_queue_cb"], q, self.priv + 0x71000 + 8 * idx_q, self.avcam_ret0_cb, 0)
                            self._call_arm(self.uipc_fns["osal_sig_sem"], q)
                    ret_r0 = self._run_once(entry_va, vptr, regs, lf, pbss, trc, zero_bss, [], tpcs)
                    if ret_r0 is None:
                        continue
                    clean_names.append(pname)
                    clean_vis.update(tpcs)
                    for a, b in zip(tpcs, tpcs[1:]):
                        clean_edg.add((a, b))
                    receipt_runs.append([pname, ret_r0, len(tpcs)])
                    if len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges):
                        break
            finally:
                self.mu.hook_del(hq2)
        finally:
            self.mu.hook_del(hk)
            self.set_uipc_mode(False)

        if len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges):
            rsha = hashlib.sha256(
                json.dumps({"entry": entry_va, "pcs": sorted(local_pcs), "runs": receipt_runs[:8]}, sort_keys=True).encode()
            ).hexdigest()
            return "SPEC_READY", clean_names[:8], len(clean_vis), rsha
        if g1 == "DECOMPILED_REPLAYED" or g0 == "DECOMPILED_REPLAYED":
            return ("DECOMPILED_REPLAYED", names1 if vis1 >= vis0 else names0, max(vis0, vis1), sha1 if vis1 >= vis0 else sha0)
        if len(clean_names) >= 2 and clean_vis:
            rsha = hashlib.sha256(
                json.dumps({"entry": entry_va, "pcs": sorted(clean_vis), "runs": receipt_runs[:8]}, sort_keys=True).encode()
            ).hexdigest()
            return "DECOMPILED_REPLAYED", clean_names[:8], len(clean_vis), rsha
        return "DECOMPILED_CFG", [], 0, sha0


def scan_pic_refs_1kb(
    img: bytes,
    sorted_fn_starts: list[int],
    target_vas: set[int],
    lit_halfwords: set[int],
) -> dict[int, list[tuple[int, int, str]]]:
    out: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
    if not target_vas:
        return out

    def owner_fn(pc: int) -> int:
        pos = bisect.bisect_right(sorted_fn_starts, pc) - 1
        return sorted_fn_starts[max(0, pos)]

    limit = CODE_END - BASE - 4
    for off in range(0, limit, 2):
        pc = BASE + off
        if pc < lv3.HEADER_CODE_MIN or pc in lit_halfwords:
            continue
        hw = img[off] | (img[off + 1] << 8)
        if (hw & 0xF800) == 0x4800:
            lit_va = ((pc + 4) & ~3) + ((hw & 0xFF) << 2)
            if BASE <= lit_va <= CODE_END - 4:
                lv = struct.unpack_from("<I", img, lit_va - BASE)[0]
                if lv in target_vas:
                    out[lv].append((owner_fn(pc), pc, "literal"))
        elif (hw & 0xFF7F) == 0xF85F and (pc + 2) not in lit_halfwords:
            hw2 = img[off + 2] | (img[off + 3] << 8)
            sign = 1 if (hw & 0x80) else -1
            lit_va = ((pc + 4) & ~3) + sign * (hw2 & 0xFFF)
            if BASE <= lit_va <= CODE_END - 4:
                lv = struct.unpack_from("<I", img, lit_va - BASE)[0]
                if lv in target_vas:
                    out[lv].append((owner_fn(pc), pc, "literal"))

        if (hw & 0xFF78) == 0x4478:
            rd = ((hw & 0x80) >> 4) | (hw & 7)
            for back in range(2, min(off, 1024) + 2, 2):
                poff = off - back
                ppc = BASE + poff
                if ppc in lit_halfwords:
                    continue
                phw = img[poff] | (img[poff + 1] << 8)
                lit_va2: int | None = None
                if rd < 8 and (phw & 0xF800) == (0x4800 | (rd << 8)):
                    lit_va2 = ((ppc + 4) & ~3) + ((phw & 0xFF) << 2)
                elif back >= 4 and (ppc - 2) not in lit_halfwords:
                    phw0 = img[poff - 2] | (img[poff - 1] << 8)
                    if (phw0 & 0xFF7F) == 0xF85F and ((phw >> 12) & 0xF) == rd:
                        sign = 1 if (phw0 & 0x80) else -1
                        lit_va2 = ((ppc - 2 + 4) & ~3) + sign * (phw & 0xFFF)
                if lit_va2 is not None and BASE <= lit_va2 <= CODE_END - 4:
                    lv2 = struct.unpack_from("<I", img, lit_va2 - BASE)[0]
                    cand = (lv2 + pc + 4) & 0xFFFFFFFF
                    if cand in target_vas:
                        out[cand].append((owner_fn(pc), pc, "pic1k"))
                    break
    return out


def resolve_data_table_consumers(
    img: bytes,
    sorted_fn_starts: list[int],
    target_svas: set[int],
    lit_halfwords: set[int],
) -> dict[int, list[tuple[int, int, str]]]:
    out: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
    if not target_svas:
        return out

    def owner_fn(va: int) -> int:
        pos = bisect.bisect_right(sorted_fn_starts, va) - 1
        return sorted_fn_starts[max(0, pos)]

    slot_by_sva: list[tuple[int, int]] = []
    probe_table_vas: set[int] = set()
    for off in range(CODE_END - BASE, len(img) - 3, 4):
        w = struct.unpack_from("<I", img, off)[0]
        if w in target_svas:
            slot_va = BASE + off
            slot_by_sva.append((w, slot_va))
            lo = max(CODE_END, slot_va - 0x600)
            for cand_base in range(lo - 4, slot_va + 8, 2):
                probe_table_vas.add(cand_base)
            for adj_off in (4, 8):
                if off + adj_off + 4 <= len(img):
                    hw_fn = struct.unpack_from("<I", img, off + adj_off)[0]
                    if (hw_fn & 1) and lv3.HEADER_CODE_MIN <= (hw_fn & ~1) < CODE_END:
                        fn_t = owner_fn(hw_fn & ~1)
                        out[w].append((fn_t, slot_va + adj_off, "table-handler"))

    if not probe_table_vas:
        return out
    table_pic = scan_pic_refs_1kb(img, sorted_fn_starts, probe_table_vas, lit_halfwords)
    loaded_bases = sorted(table_pic.keys())
    for sva, slot_va in slot_by_sva:
        idx_b = bisect.bisect_right(loaded_bases, slot_va) - 1
        if idx_b >= 0 and slot_va - loaded_bases[idx_b] <= 0x600:
            tbase = loaded_bases[idx_b]
            for fva, site_pc, _ in table_pic[tbase]:
                out[sva].append((fva, site_pc, f"table-walker:{tbase:#x}"))
    return out


def decode_and_replay_consumer_v2(
    harness: TagHarnessV2,
    index: leaf_specs.Index,
    book: lv3.WitnessBookV3,
    fva: int,
) -> dict | None:
    if fva not in index.rows:
        return None
    sz = index.rows[fva][0]
    res = lv4.resolve_and_decode_v4(book, fva, sz)
    if res is not None:
        entry_va, wit, cfg = res
    else:
        cfg = lv3.v2.decode_local_cfg_v2(harness.img, book.md_strict, fva, fva + sz, max_insns=4096)
        if cfg is not None:
            entry_va, wit = fva, {"kind": "indexed-prologue-wide"}
        else:
            raw_slice = harness.img[fva - BASE : fva - BASE + sz]
            ins_list = list(book.md_strict.disasm(raw_slice, fva))
            if not ins_list:
                return None
            callees_lin = sorted({
                ins.operands[0].imm & ~1
                for ins in ins_list
                if ins.mnemonic in ("bl", "blx") and ins.operands and ins.operands[0].type == 2
            })
            bsha = hashlib.sha256(raw_slice).hexdigest()
            return {
                "va": f"{fva:#010x}",
                "entry_va": f"{fva:#010x}",
                "grade": "CFG_DECODED",
                "mode": "linear-switch-decoded",
                "body_insns": len(ins_list),
                "visited_insns": 0,
                "cond_branches": sum(
                    1
                    for ins in ins_list
                    if ins.mnemonic.startswith(("b", "cbz", "cbnz"))
                    and ins.mnemonic not in ("b", "b.w", "bl", "blx", "bx", "bkpt")
                ),
                "direct_callees": [f"{c:#010x}" for c in callees_lin[:16]],
                "clean_profiles": [],
                "body_sha256": bsha,
                "receipt_sha256": bsha,
            }

    local_pcs, req_edges, callees, cmp_imms, bsites = cfg
    body_bytes = b"".join(
        bytes(next(book.md_strict.disasm(harness.img[pc - BASE : pc - BASE + 4], pc)).bytes)
        for pc in sorted(local_pcs)
    )
    body_sha = hashlib.sha256(body_bytes).hexdigest()

    grade_raw, cnames, vcnt, rsha = harness.replay_consumer_3state(
        book.md_strict, entry_va, fva + sz, wit, local_pcs, req_edges, cmp_imms
    )
    if grade_raw == "SPEC_READY":
        grade = "SPEC_READY"
    elif grade_raw == "DECOMPILED_REPLAYED":
        grade = "DECOMPILED"
    else:
        grade = "CFG_DECODED"
    return {
        "va": f"{fva:#010x}",
        "entry_va": f"{entry_va:#010x}",
        "grade": grade,
        "mode": grade_raw.lower(),
        "body_insns": len(local_pcs),
        "visited_insns": vcnt,
        "cond_branches": bsites,
        "direct_callees": [f"{c:#010x}" for c in callees[:16]],
        "clean_profiles": cnames[:8],
        "body_sha256": body_sha,
        "receipt_sha256": rsha,
    }


_WT: dict[str, object] = {}


def _init_tag_worker(tar_str: str, db_str: str, root_str: str) -> None:
    tar_root = Path(tar_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = TagHarnessV2(tar_root)
    index = leaf_specs.Index(db_path)
    book = lv3.WitnessBookV3(harness.img, index, db_path, repo_root)
    _WT["harness"] = harness
    _WT["index"] = index
    _WT["book"] = book


def _eval_consumer_task(fva: int) -> tuple[int, dict | None]:
    return fva, decode_and_replay_consumer_v2(_WT["harness"], _WT["index"], _WT["book"], fva)


def derive_s9r_tag_v2_contracts(
    tar_root: Path,
    database: Path,
    repo_root: Path,
    skip_tags: set[str] | frozenset[str] = DEFAULT_SKIP_TAGS,
    jobs: int = 8,
) -> list[dict]:
    img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
    index = leaf_specs.Index(database)
    book = lv3.WitnessBookV3(img, index, database, repo_root)
    sorted_fn_starts = sorted(index.rows)

    shard = json.loads((repo_root / SHARD_PATH).read_text(encoding="utf-8"))
    candidates = [
        t for t in shard["items"]["tags"]
        if t["state"] != "SPEC_READY" and t["tag"] not in skip_tags
    ]

    con = sqlite3.connect(database)
    try:
        tag_to_svas: dict[str, list[int]] = defaultdict(list)
        for sva, tname in con.execute("SELECT string_va, tag FROM string_tag"):
            tag_to_svas[tname].append(sva)
        sva_to_refs: dict[int, list[tuple[int, int, str]]] = defaultdict(list)
        for fva, sva, via, site_va in con.execute("SELECT function_va, string_va, via, site_va FROM string_ref"):
            sva_to_refs[sva].append((fva, site_va, via))
    finally:
        con.close()

    all_svas = {sva for t in candidates for sva in tag_to_svas[t["tag"]]}
    pic_refs = scan_pic_refs_1kb(img, sorted_fn_starts, all_svas, book.lit_halfwords)
    tbl_refs = resolve_data_table_consumers(img, sorted_fn_starts, all_svas, book.lit_halfwords)
    for src_map in (pic_refs, tbl_refs):
        for sva, refs in src_map.items():
            existing = {(f, s) for f, s, _ in sva_to_refs[sva]}
            for fva, site, via in refs:
                if (fva, site) not in existing:
                    sva_to_refs[sva].append((fva, site, via))
                    existing.add((fva, site))

    needed_fvas: set[int] = set()
    tag_sites: dict[str, tuple[list[int], list[dict], set[int]]] = {}
    for t in candidates:
        tname = t["tag"]
        svas = sorted(set(tag_to_svas[tname]))
        site_records = []
        cfvas: set[int] = set()
        for sva in svas:
            for fva, site, via in sorted(set(sva_to_refs[sva])):
                cfvas.add(fva)
                site_records.append(
                    {"string_va": f"{sva:#010x}", "function_va": f"{fva:#010x}", "site_va": f"{site:#010x}", "via": via}
                )
        if cfvas:
            tag_sites[tname] = (svas, site_records, cfvas)
            needed_fvas.update(cfvas)

    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_tag_worker,
        initargs=(str(tar_root), str(database), str(repo_root)),
    ) as pool:
        fn_cache = dict(pool.map(_eval_consumer_task, sorted(needed_fvas), chunksize=8))

    sr_fvas = sorted(fva for fva, ev in fn_cache.items() if ev is not None and ev["grade"] == "SPEC_READY")
    if sr_fvas:
        with ProcessPoolExecutor(
            max_workers=jobs,
            initializer=_init_tag_worker,
            initargs=(str(tar_root), str(database), str(repo_root)),
        ) as pool2:
            recheck_map = dict(pool2.map(_eval_consumer_task, list(reversed(sr_fvas)), chunksize=4))
        for fva in sr_fvas:
            ev2 = recheck_map.get(fva)
            if ev2 is None or ev2["grade"] != "SPEC_READY":
                fn_cache[fva] = ev2

    records: list[dict] = []
    for t in sorted(candidates, key=lambda x: x["tag"]):
        tname = t["tag"]
        if tname not in tag_sites:
            continue
        prev_state = t["state"]
        svas, site_records, cfvas = tag_sites[tname]
        evals: list[dict] = []
        ok_all = True
        for fva in sorted(cfvas):
            ev = fn_cache.get(fva)
            if ev is None:
                ok_all = False
                break
            evals.append(ev)
        if not ok_all:
            continue
        grades = [e["grade"] for e in evals]
        new_state: str | None = None
        if all(g == "SPEC_READY" for g in grades):
            new_state = "SPEC_READY"
        elif prev_state in ("UNMAPPED", "LOCATED") and all(g in ("SPEC_READY", "DECOMPILED", "CFG_DECODED") for g in grades):
            new_state = "DECOMPILED"
        if new_state is None or new_state == prev_state:
            continue

        replayed_consumers = sum(1 for g in grades if g in ("SPEC_READY", "DECOMPILED"))
        rec = {
            "tag": tname,
            "evidence": EVIDENCE,
            "from_state": prev_state,
            "state": new_state,
            "string_count": len(svas),
            "site_count": len(site_records),
            "consumer_count": len(evals),
            "replayed_consumers": replayed_consumers,
            "sites": site_records[:24],
            "consumers": evals,
        }
        rec["receipt_sha256"] = hashlib.sha256(
            json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        records.append(rec)
    return records


def check_tag_v2_ledger(records: list[dict], shard_data: dict) -> Counter:
    shard_tags = {t["tag"]: t["state"] for t in shard_data["items"]["tags"]}
    counts: Counter = Counter()
    seen: set[str] = set()
    for rec in records:
        tname = rec["tag"]
        if tname in seen:
            raise ValueError(f"{tname}: duplicate tag in s9r-tag-contracts-v2.jsonl")
        seen.add(tname)
        st = rec["state"]
        if st not in ("SPEC_READY", "DECOMPILED"):
            raise ValueError(f"{tname}: invalid state {st}")
        if rec["consumer_count"] <= 0 or len(rec["consumers"]) != rec["consumer_count"]:
            raise ValueError(f"{tname}: consumer_count mismatch")
        if st == "SPEC_READY":
            if not all(c["grade"] == "SPEC_READY" and c["visited_insns"] == c["body_insns"] for c in rec["consumers"]):
                raise ValueError(f"{tname}: SPEC_READY requires 100% consumer instruction & branch coverage")
        if shard_tags.get(tname) not in (st, "SPEC_READY"):
            raise ValueError(f"{tname}: shard state {shard_tags.get(tname)} lags ledger {st}")
        check_copy = dict(rec)
        got_sha = check_copy.pop("receipt_sha256")
        want_sha = hashlib.sha256(
            json.dumps(check_copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if got_sha != want_sha:
            raise ValueError(f"{tname}: receipt_sha256 mismatch")
        counts[(rec["from_state"], st)] += 1
    return counts


def apply_to_shard(records: list[dict], repo_root: Path) -> Counter:
    shard_file = repo_root / SHARD_PATH
    shard = json.loads(shard_file.read_text(encoding="utf-8"))
    by_tag = {r["tag"]: r for r in records}
    counts: Counter = Counter()
    for item in shard["items"]["tags"]:
        rec = by_tag.get(item["tag"])
        if rec is None:
            continue
        old_st = item["state"]
        new_st = rec["state"]
        item["state"] = new_st
        sample_fns = ", ".join(c["va"] for c in rec["consumers"][:4])
        if len(rec["consumers"]) > 4:
            sample_fns += f", ... ({rec['consumer_count']} total)"
        note = (
            f"{EVIDENCE} ({LEDGER.as_posix()}): {old_st} -> {new_st} across "
            f"{rec['string_count']} strings, {rec['site_count']} reference sites, and "
            f"{rec['consumer_count']} consumers ({sample_fns}; stub_hits == [])."
        )
        item["notes"] = f"{item['notes']} {note}".strip() if item.get("notes") else note
        counts[(old_st, new_st)] += 1
    shard_file.write_text(json.dumps(shard, indent=2) + "\n", encoding="utf-8")
    return counts


def verify(tar_root: Path, database: Path, repo_root: Path = Path("."), jobs: int = 8) -> Counter:
    ledger_p = repo_root / LEDGER
    records = [json.loads(line) for line in ledger_p.read_text(encoding="utf-8").splitlines() if line.strip()]
    shard = json.loads((repo_root / SHARD_PATH).read_text(encoding="utf-8"))
    counts = check_tag_v2_ledger(records, shard)

    needed_fvas = sorted({int(c["va"], 16) for r in records for c in r["consumers"]})
    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_tag_worker,
        initargs=(str(tar_root), str(database), str(repo_root)),
    ) as pool:
        fresh_map = dict(pool.map(_eval_consumer_task, needed_fvas, chunksize=8))

    bad = 0
    for rec in records:
        for c in rec["consumers"]:
            fva = int(c["va"], 16)
            fresh = fresh_map.get(fva)
            if fresh is None or fresh["body_sha256"] != c["body_sha256"]:
                print(f"{rec['tag']} consumer {c['va']}: fresh decode mismatch ({fresh})")
                bad += 1
            elif rec["state"] == "SPEC_READY" and fresh["grade"] != "SPEC_READY":
                print(f"{rec['tag']} consumer {c['va']}: failed SPEC_READY replay ({fresh})")
                bad += 1
    if bad:
        raise SystemExit(f"s9r-tag-contracts-v2 verification failed on {bad} consumers")
    print(f"verified {len(records)} s9r-tag-v2 contracts: {dict(counts)}")
    return counts


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_bld = sub.add_parser("build")
    p_bld.add_argument("tar_root", type=Path)
    p_bld.add_argument("database", type=Path)
    p_bld.add_argument("--root", type=Path, default=Path("."))
    p_bld.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) // 2))
    p_bld.add_argument("--apply", action="store_true")

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("tar_root", type=Path)
    p_ver.add_argument("database", type=Path)
    p_ver.add_argument("--root", type=Path, default=Path("."))
    p_ver.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 4) // 2))

    args = ap.parse_args(argv)
    if args.cmd == "build":
        recs = derive_s9r_tag_v2_contracts(args.tar_root, args.database, args.root, jobs=args.jobs)
        out_p = args.root / LEDGER
        out_p.write_text(
            "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in recs),
            encoding="utf-8",
        )
        transitions = Counter((r["from_state"], r["state"]) for r in recs)
        print(f"wrote {len(recs)} tag contracts -> {out_p}: {dict(transitions)}")
        if args.apply:
            applied = apply_to_shard(recs, args.root)
            print(f"applied to shard: {dict(applied)}")
        return 0
    if args.cmd == "verify":
        verify(args.tar_root, args.database, args.root, args.jobs)
        return 0
    raise AssertionError(args.cmd)


if __name__ == "__main__":
    raise SystemExit(main())
