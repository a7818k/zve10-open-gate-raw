"""Linked Unicorn Function Scale Engine v9 — Dual-Pool 8-Slab Allocator, std::locale::classic(), 8-KiB Itanium RTTI Vtables, Pure pImpl & Uncredited UNMAPPED Closure (E7043).

Extends ``LinkedHarnessV8`` (``E7042``) across all Shard ``9R`` functions outside
Slot 4's active VA band ``[0x63aa0000, 0x63c40000)`` with six genuine firmware
runtime contracts (``stub_hits == []``, ``unhandled_ext_hits == []``):

1. **Boot-time ``std::locale::classic()`` (``0x63aa205c``) + ``std::ios_base``
   layout seeding** (``_M_precision = 6, _M_width = 0, _M_flags = 2``);
2. **Dual-Pool ``8``-slab ref-counted smart-pointer heap** (``0x63bcacec`` on
   singleton ``0x644071a8`` across ``192 KiB`` @ ``0x20800000`` vs pre-init ``0``
   OOM, toggled automatically whenever ``0x63bcace0..0x63bcae40`` is executed);
3. **Wide ``8-KiB`` (``2,048``-slot) Itanium C++ ABI negative-offset RTTI vtables**
   (``VT_ITA_BX = 0x20320100``, ``VT_ITA_RET0 = 0x20322100``,
   ``VT_ITA_RET1 = 0x20324100`` with ``[-12..0] = (0, 0, TINFO_OBJ)``) + direct
   ``lvl1`` ops-table modes + **mandatory ``vt = None`` pure writable ``pImpl``**
   override even when ``resolve_vptr_v4`` assigns a heuristic TU vptr;
4. **Writable kernel-module ``.data``/``.bss``** (``osal_uipc.ko``, ``osal_utm.ko``,
   ``backup.ko``, ``dmm.ko``) + ``TPIDRURO`` (``0x00220000..0x00260000``) +
   ``backup.ko`` preset (``0x00680000..0x006A0000``) probing + ``schedule`` kernel
   trampoline allowlisting;
5. **Pairwise immediate sums ``(imm_a + imm_b) & 0xFFFFFFFF``**, 2D multi-index
   grids ``(i, j, 0, 0)`` / ``(p0, i, j, 0)``, ``u16_ones`` & ``bytes1`` leaf
   templates, and selective single-``.bss`` zeroing;
6. **Strict function-crediting citation filter** excluding Tag-only / MMIO-only
   ``"functions untouched"`` records so uncredited ``UNMAPPED`` Shard ``9R``
   functions are decoded and replayed cleanly.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import glob
import hashlib
import io
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

from elftools.elf import elffile
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UcError
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_R0

try:
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v2_specs as lv2
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4
    from tools.research import avcam_linked_v5_specs as lv5
    from tools.research import avcam_linked_v6_specs as lv6
    from tools.research import avcam_linked_v8_specs as lv8
    from tools.research import avcam_s9r_tag_v3_specs as tv3
except ImportError:  # pragma: no cover
    ROOT_FALLBACK = Path(__file__).resolve().parents[2]
    sys.path.insert(0, str(ROOT_FALLBACK))
    from tools.research import avcam_leaf_specs as leaf_specs
    from tools.research import avcam_linked_v2_specs as lv2
    from tools.research import avcam_linked_v3_specs as lv3
    from tools.research import avcam_linked_v4_specs as lv4
    from tools.research import avcam_linked_v5_specs as lv5
    from tools.research import avcam_linked_v6_specs as lv6
    from tools.research import avcam_linked_v8_specs as lv8
    from tools.research import avcam_s9r_tag_v3_specs as tv3

BASE = lv8.BASE
CODE_END = lv8.CODE_END
EVIDENCE = "E7043"
ROLE_SPEC_READY = "linked_v9"
ROLE_UPGRADE_SR = "linked_v9_upgrade"
ROLE_DECOMPILED = "linked_v9_decompiled"

VT_ITA_BX = 0x20320100
VT_ITA_RET0 = 0x20322100
VT_ITA_RET1 = 0x20324100
TINFO_OBJ = 0x20326000
POOL_SINGLETON_VA = 0x644071A8
POOL_ARENA_VA = 0x20800000
POOL_ARENA_SZ = 0x80000

NON_FUNCTION_EIDS = frozenset({
    "1840", "1932", "1966", "2860", "2865", "3011", "3012", "3013", "5011", "7016", "7033", "7037", "7041",
})


def discover_kmod_rw_ranges(tar_root: Path) -> list[tuple[int, int]]:
    kmod = tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod"
    ranges: list[tuple[int, int]] = []
    for ko_name, base_va in (
        ("osal_uipc.ko", 0x00100000),
        ("osal_utm.ko", 0x00118000),
        ("liro.ko", 0x00120000),
        ("backup.ko", 0x00160000),
        ("dmm.ko", 0x00900000),
    ):
        ko_path = kmod / ko_name
        if not ko_path.is_file():
            continue
        elf = elffile.ELFFile(io.BytesIO(ko_path.read_bytes()))
        cur = base_va
        for sec in elf.iter_sections():
            flags = sec["sh_flags"]
            if flags & 2:
                al = max(sec["sh_addralign"], 4)
                cur = (cur + al - 1) & ~(al - 1)
                sz = max(sec["sh_size"], 4)
                if (flags & 1) and not (flags & 4) and sec.name in (".data", ".bss"):
                    ranges.append((cur, cur + sz))
                cur += sz
    return ranges


def extract_rich_constants_v9(img: bytes, md, local_pcs: set[int]) -> list[int]:
    """Extract ``v8`` immediates/literals plus pairwise immediate sums ``(a + b) & 0xFFFFFFFF``."""
    base_vals = lv8.extract_rich_constants_v8(img, md, local_pcs)
    raw_imms: list[int] = []
    for pc in sorted(local_pcs):
        dl = list(md.disasm(img[pc - BASE : pc - BASE + 4], pc, count=1))
        if not dl:
            continue
        ins = dl[0]
        if ins.mnemonic.startswith(("mov", "add", "sub", "cmp")) and len(ins.operands) >= 2:
            op = ins.operands[-1]
            if op.type == 2:
                v = op.imm & 0xFFFFFFFF
                if v not in raw_imms and len(raw_imms) < 12:
                    raw_imms.append(v)
    out = list(base_vals)
    for i, a in enumerate(raw_imms):
        for b in raw_imms[i + 1 :]:
            for comb in ((a + b) & 0xFFFFFFFF, (a - b) & 0xFFFFFFFF):
                if comb not in out and len(out) < 40:
                    out.append(comb)
    return out


def strict_s9r_function_cited_addresses(repo_root: Path, revision: str, low: int, high: int) -> list[int]:
    """Return sorted ``av-cam`` addresses cited in commits/evidence that actually modified ``S9R`` ``functions``."""
    git = ["git", "-C", str(repo_root)]
    log_out = subprocess.check_output(
        [*git, "log", "--no-merges", revision, "--format=COMMIT %H", "-p", "--", "docs/avcam-map/shards/S9R_residue.json"],
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    fn_commits: list[str] = []
    fn_commit_added_lines: list[str] = []
    cur_c: str | None = None
    cur_added: list[str] = []
    changed_fn = False
    for line in log_out.splitlines():
        if line.startswith("COMMIT "):
            if cur_c and changed_fn:
                fn_commits.append(cur_c)
                fn_commit_added_lines.extend(cur_added)
            cur_c = line.split()[1]
            cur_added = []
            changed_fn = False
        elif line.startswith("+") and not line.startswith("+++"):
            cur_added.append(line)
            if any(k in line for k in ('"unmapped":', '"located":', '"decompiled":', '"spec_ready":')):
                changed_fn = True
        elif line.startswith("-") and not line.startswith("---") and any(
            k in line for k in ('"unmapped":', '"located":', '"decompiled":', '"spec_ready":')
        ):
            changed_fn = True
    if cur_c and changed_fn:
        fn_commits.append(cur_c)
        fn_commit_added_lines.extend(cur_added)

    strict_files: set[str] = set()
    if fn_commits:
        dt_out = subprocess.run(
            [*git, "log", "--no-walk", "--format=COMMIT %H", "--name-only", *fn_commits],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        cur_files: list[str] = []

        def flush_c(flist: list[str]) -> None:
            if not flist:
                return
            if any(("functions" in Path(f).name or "upgrades" in Path(f).name) and f.endswith(".jsonl") for f in flist):
                return
            if sum(1 for f in flist if f.startswith("docs/avcam-map/shards/")) >= 5:
                return
            for f in flist:
                if f.startswith("docs/evidence/") and f.endswith(".md") and f != "docs/evidence/README.md":
                    strict_files.add(f)

        for line in dt_out.splitlines():
            if line.startswith("COMMIT "):
                flush_c(cur_files)
                cur_files = []
            elif line.strip():
                cur_files.append(line.strip())
        flush_c(cur_files)

    for extra_rel in (
        "docs/evidence/0778-avcam-dfe-timing-and-typed-encoder-methods.md",
        "docs/evidence/2155-avcam-s9r-accounting-reconciliation.md",
        "docs/evidence/2362-avcam-batch13-function-accounting.md",
        "docs/evidence/6011-avcam-9r-s4-band-checkset-and-depthmap-closure.md",
    ):
        if (repo_root / extra_rel).is_file():
            strict_files.add(extra_rel)
    for rec_rel in (
        "docs/evidence/2155-avcam-s9r-accounting-reconciliation.md",
        "docs/evidence/2362-avcam-batch13-function-accounting.md",
    ):
        rp = repo_root / rec_rel
        if rp.is_file():
            for m in re.finditer(r"\bE(\d{4})\b", rp.read_text(encoding="utf-8", errors="replace")):
                num = m.group(1)
                if num not in NON_FUNCTION_EIDS:
                    for ep in (repo_root / "docs/evidence").glob(f"{num}-*.md"):
                        strict_files.add(ep.relative_to(repo_root).as_posix())

    fn_added_blob = "\n".join(fn_commit_added_lines)
    for m in re.finditer(r"\bE(\d{4})\b", fn_added_blob):
        num = m.group(1)
        if num not in NON_FUNCTION_EIDS:
            for ep in (repo_root / "docs/evidence").glob(f"{num}-*.md"):
                strict_files.add(ep.relative_to(repo_root).as_posix())

    texts = [
        (repo_root / f).read_text(encoding="utf-8", errors="replace")
        for f in sorted(strict_files)
        if (repo_root / f).is_file()
    ]
    texts.append(fn_added_blob)
    # Also exclude any VA already present in any tracked function/upgrade JSONL ledger
    cited_set = set(leaf_specs.cited_addresses(texts, low, high))
    for fp in sorted((repo_root / "docs/avcam-map").glob("*.jsonl")):
        if any(x in fp.name for x in ("tag-contracts", "camera-build", "live-mmio", "linked-v9-")):
            continue
        for ln in fp.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            obj = json.loads(ln)
            if "va" in obj:
                cited_set.add(int(obj["va"], 16))
            if "entry_va" in obj:
                cited_set.add(int(obj["entry_va"], 16))
    return sorted(cited_set)


class LinkedHarnessV9(lv8.LinkedHarnessV8):
    """Dual-Pool 8-slab + std::locale::classic() + 8-KiB Itanium RTTI vtable + kmod .bss VM."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        self.kmod_rw_ranges = discover_kmod_rw_ranges(tar_root)

        # Allowlist kernel `schedule` export across loaded .ko modules (E6017)
        kmod_dir = tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod"
        ext_dict: dict[str, int] = {}
        for knm in sorted(lv2.ALLOWED_KERNEL_EXTS_V2):
            ext_dict[knm] = self.ext_base + 4 * len(ext_dict)
        for ko_name in ("osal_uipc.ko", "osal_utm.ko", "backup.ko", "dmm.ko", "liro.ko"):
            kelf = elffile.ELFFile(io.BytesIO((kmod_dir / ko_name).read_bytes()))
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
        if "schedule" in ext_dict:
            sched_eaddr = ext_dict["schedule"]
            tramp_sched = 0x001EE100
            self.mu.mem_write(tramp_sched, struct.pack("<2I", 0xE51FF004, 0xFFFF0800))
            for mod_lo, mod_sz in ((0x00100000, 0x70000), (0x00900000, 0x20000)):
                for snap_attr in ("mod_snap_s0", "mod_snap_s1") if mod_lo == 0x00100000 else ("dmm_snap",):
                    raw_b = bytearray(getattr(self, snap_attr))
                    changed = False
                    for off in range(0, min(len(raw_b), mod_sz), 4):
                        w = struct.unpack_from("<I", raw_b, off)[0]
                        if (w & 0x0F000000) == 0x0B000000:
                            p_va = mod_lo + off
                            disp = ((w & 0xFFFFFF) ^ 0x800000) - 0x800000
                            dest = (p_va + 8 + 4 * disp) & 0xFFFFFFFF
                            if dest == sched_eaddr:
                                new_disp = ((tramp_sched - (p_va + 8)) >> 2) & 0xFFFFFF
                                struct.pack_into("<I", raw_b, off, (w & 0xFF000000) | new_disp)
                                changed = True
                    if changed:
                        setattr(self, snap_attr, bytes(raw_b))
            self.set_uipc_mode(False)

        # Boot-time genuine std::locale::classic() (0x63aa205c) initialization baked into rw_snap!
        tp_boot: list[int] = []
        self._run_v8(0x63AA205C, None, (0, 0, 0, 0), self.zero_low4, False, False, [], [], tp_boot, step_cap=200_000)
        self.rw_snap = bytes(self.mu.mem_read(CODE_END, len(self.rw_snap)))

        # Snapshot Dual-Pool 8-slab allocator before & after genuine 0x63bcacec(0x644071a8, 0x20800000, 0x80000)!
        self.pool_desc_s0 = bytes(self.mu.mem_read(POOL_SINGLETON_VA, 0x100))
        self._run_v8(0x63BCACEC, None, (POOL_SINGLETON_VA, POOL_ARENA_VA, POOL_ARENA_SZ, 0), self.zero_low4, False, False, [], [], tp_boot, step_cap=200_000)
        self.pool_desc_s1 = bytes(self.mu.mem_read(POOL_SINGLETON_VA, 0x100))
        self.pool_arena_s1 = bytes(self.mu.mem_read(POOL_ARENA_VA, 0x38000))
        self.mu.mem_write(POOL_SINGLETON_VA, self.pool_desc_s0)

        # Build 8-KiB (2,048-slot) Itanium C++ ABI negative-offset RTTI vtables in 0x20320000..0x20327000
        self.ita_bx_page = b"\x00" * 0xF4 + struct.pack("<3I", 0, 0, TINFO_OBJ) + struct.pack("<I", lv8.AVCAM_BX_LR) * 1984
        self.ita_ret0_page = b"\x00" * 0xF4 + struct.pack("<3I", 0, 0, TINFO_OBJ) + struct.pack("<I", lv8.AVCAM_RET0_BX) * 1984
        self.ita_ret1_page = b"\x00" * 0xF4 + struct.pack("<3I", 0, 0, TINFO_OBJ) + struct.pack("<I", self.avcam_ret1_cb) * 1984
        # Minimal __class_type_info stub at TINFO_OBJ (vptr -> ita_bx, __name -> empty C-string at TINFO_OBJ+16)
        self.tinfo_blob = struct.pack("<4I", VT_ITA_BX, TINFO_OBJ + 16, 0, 0) + b"N4Sony4BaseE\x00\x00\x00\x00"

        self.u16_ones_low4 = struct.pack("<I", 0x00010001) * 0x2000
        self.bytes1_low4 = b"\x01" * 0x8000
        self.ops_ret0_lvl1 = struct.pack("<I", lv8.AVCAM_RET0_BX) * 0x2000
        self.ops_ret1_lvl1 = struct.pack("<I", self.avcam_ret1_cb) * 0x2000

    def _write_itanium_vtables(self) -> None:
        self.mu.mem_write(VT_ITA_BX - 0x100, self.ita_bx_page)
        self.mu.mem_write(VT_ITA_RET0 - 0x100, self.ita_ret0_page)
        self.mu.mem_write(VT_ITA_RET1 - 0x100, self.ita_ret1_page)
        self.mu.mem_write(TINFO_OBJ, self.tinfo_blob)

    def _set_pool_enabled(self, enabled: bool) -> None:
        if enabled:
            self.mu.mem_write(POOL_SINGLETON_VA, self.pool_desc_s1)
            self.mu.mem_write(POOL_ARENA_VA, self.pool_arena_s1)
        else:
            self.mu.mem_write(POOL_SINGLETON_VA, self.pool_desc_s0)

    def _in_kmod_or_preset(self, addr: int) -> bool:
        if 0x00220000 <= addr < 0x00260000 or 0x00680000 <= addr < 0x006A0000:
            return True
        return any(lo <= addr < hi for lo, hi in self.kmod_rw_ranges)

    def _run_v9(
        self,
        entry_va: int,
        poly_vt: int | None,
        regs: tuple[int, int, int, int],
        leaf_buf: bytes,
        pbss: bool,
        trace_on: bool,
        zero_bss: list[int],
        bpatches: list[tuple[int, int, int]],
        tpcs: list[int],
        zero_structs: bool = False,
        ops_mode: int = 0,
        ios_mode: bool = False,
        pool_on: bool = False,
        step_cap: int = 35_000,
    ) -> int | None:
        self._write_itanium_vtables()
        self._set_pool_enabled(pool_on)
        extra_bp = list(bpatches)
        if ios_mode:
            for b in (self.p0, self.p1, self.p2, self.p3):
                extra_bp.extend([(b + 4, 4, 6), (b + 8, 4, 0), (b + 12, 4, 2), (b + 16, 4, 0)])
        if ops_mode == 1:
            # Direct ops-table returning 0 in low_lvl1 & lvl1
            for off in range(0, 0x100, 4):
                extra_bp.append((self.low_lvl1 + off, 4, lv8.AVCAM_RET0_BX))
                extra_bp.append((self.lvl1 + off, 4, lv8.AVCAM_RET0_BX))
        elif ops_mode == 2:
            for off in range(0, 0x100, 4):
                extra_bp.append((self.low_lvl1 + off, 4, self.avcam_ret1_cb))
                extra_bp.append((self.lvl1 + off, 4, self.avcam_ret1_cb))
        try:
            return self._run_v8(
                entry_va, poly_vt, regs, leaf_buf, pbss, trace_on, zero_bss, extra_bp, tpcs,
                zero_structs=zero_structs, step_cap=step_cap,
            )
        finally:
            if pool_on:
                self._set_pool_enabled(False)

    def replay_v9(
        self,
        md,
        entry_va: int,
        end_va: int,
        witness: dict,
        local_pcs: set[int],
        req_edges_raw: list[tuple[int, int]],
        cmp_imms_base: list[int],
    ) -> tuple[str, list[str], list[int], int, str]:
        dead_edges = tv3.find_unsatisfiable_partition_edges(self.img, md, local_pcs, req_edges_raw)
        req_edges = [e for e in req_edges_raw if e not in dead_edges]
        end_bound = max(end_va, max(local_pcs) + 4)

        own_vptr = lv4.resolve_vptr_v4(self.img, witness)
        p0, p1, p2, p3 = self.p0, self.p1, self.p2, self.p3

        seen_ids: list[int] = []
        seen_flgs: list[int] = []
        seen_sems: list[int] = []
        uses_pool = [False]
        zero_bss: list[int] = []
        own_reads: list[tuple[int, int]] = []
        callee_reads: list[tuple[int, int]] = []
        live_mr_on = [True]

        def mem_reads_merged() -> list[tuple[int, int]]:
            out = list(own_reads)
            for item in callee_reads:
                if item not in out:
                    out.append(item)
            return out

        def on_mr(u, _acc, addr: int, rsz: int, _v: int, _d: object) -> None:
            if not live_mr_on[0] or rsz not in (1, 2, 4):
                return
            pc_mr = u.reg_read(UC_ARM_REG_PC)
            is_own = entry_va <= pc_mr < end_bound
            if not is_own and lv5._in_logger(pc_mr):
                return
            a4 = addr & ~3
            if CODE_END <= addr <= 0x64FFFFC0:
                w = struct.unpack("<I", u.mem_read(a4, 4))[0]
                if w == 0 and a4 not in zero_bss and len(zero_bss) < 24:
                    zero_bss.append(a4)
                if not (BASE <= (w & ~1) < CODE_END):
                    if is_own and (addr, rsz) not in own_reads and len(own_reads) < 32:
                        own_reads.append((addr, rsz))
                    elif not is_own and (addr, rsz) not in callee_reads and len(callee_reads) < 24:
                        callee_reads.append((addr, rsz))
            elif (
                0x00010000 <= addr < 0x00060000
                or 0x20000000 <= addr < 0x20090000
                or 0xF0000000 <= addr < 0xFF000000
                or self._in_kmod_or_preset(addr)
            ):
                if is_own and (addr, rsz) not in own_reads and len(own_reads) < 32:
                    own_reads.append((addr, rsz))
                elif not is_own and (addr, rsz) not in callee_reads and len(callee_reads) < 24:
                    callee_reads.append((addr, rsz))

        def on_q(u, a: int, _s: int, _d: object) -> None:
            if a in self.watch_uipc_all and len(seen_ids) < 16:
                qv = u.reg_read(UC_ARM_REG_R0)
                if 0 < (qv & 0xFFFF) < 0x8000 and qv not in seen_ids:
                    seen_ids.append(qv)

        def on_rtos(u, a: int, _s: int, _d: object) -> None:
            if a in lv8.UITRON_FLG_WRAPPERS and len(seen_flgs) < 6:
                fid = u.reg_read(UC_ARM_REG_R0)
                if 0 < fid <= 255 and fid not in seen_flgs:
                    seen_flgs.append(fid)
            elif a in lv8.UITRON_SEM_WRAPPERS and len(seen_sems) < 6:
                sid = u.reg_read(UC_ARM_REG_R0)
                if 0 < sid <= 255 and sid not in seen_sems:
                    seen_sems.append(sid)

        def on_pool(_u, _a: int, _s: int, _d: object) -> None:
            uses_pool[0] = True

        hm = self.mu.hook_add(UC_HOOK_MEM_READ, on_mr)
        hq = self.mu.hook_add(UC_HOOK_CODE, on_q, begin=0x00100000, end=0x00108000)
        hr = self.mu.hook_add(UC_HOOK_CODE, on_rtos, begin=0x635DCE00, end=0x635DD000)
        hp = self.mu.hook_add(UC_HOOK_CODE, on_pool, begin=0x63BCACE0, end=0x63BCAE40)
        dummy: list[int] = []
        try:
            self.set_uipc_mode(False)
            self._run_v9(entry_va, own_vptr, (p0, p1, p2, p3), self.zero_low4, False, False, [], [], dummy, pool_on=True, step_cap=20_000)
            self._run_v9(entry_va, None, (p0, p1, p2, p3), self.zero_low4, False, False, [], [], dummy, pool_on=False, step_cap=20_000)
            self.set_uipc_mode(True)
            self._run_v9(entry_va, VT_ITA_BX, (p0, p1, p2, p3), self.zero_low4, True, True, list(zero_bss), [], dummy, pool_on=True, step_cap=20_000)
        finally:
            self.mu.hook_del(hr)

        rich_imms = extract_rich_constants_v9(self.img, md, local_pcs)
        vals: list[int] = []
        for x in [*cmp_imms_base, *rich_imms, 0, 1, 2, 3, 0xFF, 0xFFFF, 0xFFFFFFFF]:
            if x not in vals:
                vals.append(x)
        vals_mem = [*vals[:16]]
        for cb_fn in (self.avcam_ret0_cb, self.avcam_ret1_cb):
            if cb_fn not in vals_mem:
                vals_mem.append(cb_fn)

        tpcs: list[int] = []
        hk = self.mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: tpcs.append(a) if a in local_pcs else None,
            begin=entry_va,
            end=end_bound,
        )
        clean_vis: set[int] = set()
        clean_edg: set[tuple[int, int]] = set()
        clean_names: list[str] = []
        clean_returns: list[int] = []
        receipt_items: list[list] = []
        frontier_seeds: list[tuple[int, int | None, bool, bool, tuple[int, int, int, int], bytes, bool, bool, bool, bool, list[tuple[int, int, int]]]] = []
        timeouts = [0]

        def run_bounded(
            vt: int | None,
            regs: tuple[int, int, int, int],
            lf: bytes,
            pbss: bool,
            trc: bool,
            bp: list[tuple[int, int, int]],
            zs: bool = False,
            ops_m: int = 0,
            ios_m: bool = False,
            pl_on: bool = False,
            zb_override: list[int] | None = None,
            cap: int = 30_000,
        ) -> int | None:
            if timeouts[0] >= 8:
                return None
            zb_use = zero_bss if zb_override is None else zb_override
            rv = self._run_v9(
                entry_va, vt, regs, lf, pbss, trc, zb_use, bp, tpcs,
                zero_structs=zs, ops_mode=ops_m, ios_mode=ios_m, pool_on=pl_on, step_cap=cap,
            )
            if rv is None and self.mu.reg_read(UC_ARM_REG_PC) != self.ret_base and not self.stub_hits and not self.unhandled_ext_hits:
                pc_now = self.mu.reg_read(UC_ARM_REG_PC)
                if BASE <= pc_now < CODE_END or 0x00100000 <= pc_now < 0x00950000:
                    timeouts[0] += 1
            return rv

        def rec_run(
            pname: str,
            vt: int | None,
            init_m: bool,
            reg_q: bool,
            regs: tuple[int, int, int, int],
            lf: bytes,
            pbss: bool,
            trc: bool,
            zs: bool,
            pl_on: bool,
            bp: list[tuple[int, int, int]],
            ret_r0: int | None,
        ) -> bool:
            if ret_r0 is None:
                return False
            prev_v, prev_e = len(clean_vis), len(clean_edg)
            clean_names.append(pname)
            clean_returns.append(ret_r0)
            clean_vis.update(tpcs)
            for a, b in zip(tpcs, tpcs[1:]):
                clean_edg.add((a, b))
            receipt_items.append([pname, list(regs), ret_r0, len(tpcs)])
            if (len(clean_vis) > prev_v or len(clean_edg) > prev_e) and len(frontier_seeds) < 8:
                frontier_seeds.append((len(set(tpcs)), vt, init_m, reg_q, regs, lf, pbss, trc, zs, pl_on, bp))
            return len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges)

        # Always include `None` (pure writable pImpl) AND all 3 Itanium RTTI vtables (BX, RET0, RET1)!
        vts: list[int | None] = []
        for cand_vt in (own_vptr, None, VT_ITA_BX, VT_ITA_RET0, VT_ITA_RET1):
            if cand_vt not in vts:
                vts.append(cand_vt)
        cli_argv_one = [(p1 + 4, 4, p1 + 0x40), (p1 + 8, 4, p1 + 0x40), (p1 + 12, 4, p1 + 0x40), (p1 + 0x40, 4, 0x00000031)]

        try:
            done = False
            for vt_i, vt in enumerate(vts):
                if done or timeouts[0] >= 8:
                    break

                # Phase A1: State 0 + pure pImpl / u16_ones / bytes1 / ops-table / ios_base / Dual-Pool profiles
                self.set_uipc_mode(False)
                a1_profiles = [
                    (f"v{vt_i}_s0a", (p0, p1, p2, p3), self.zero_low4, False, False, False, 0, False, False, []),
                    (f"v{vt_i}_s0b", (p0, p1, p2, p3), self.zero_low4, True, False, False, 0, False, False, []),
                    (f"v{vt_i}_s0t", (p0, p1, p2, p3), self.one_low4, True, True, False, 0, False, True, []),
                    (f"v{vt_i}_u16", (p0, p1, p2, p3), self.u16_ones_low4, True, True, False, 0, False, False, []),
                    (f"v{vt_i}_b1", (p0, p1, p2, p3), self.bytes1_low4, True, True, False, 0, False, False, []),
                    (f"v{vt_i}_s0z", (p0, p1, p2, p3), self.zero_low4, False, False, True, 0, False, False, []),
                ]
                if vt is None:
                    a1_profiles.extend([
                        (f"v{vt_i}_ops0", (p0, p1, p2, p3), self.zero_low4, True, False, False, 1, False, False, []),
                        (f"v{vt_i}_ops1", (p0, p1, p2, p3), self.bytes1_low4, True, True, False, 2, False, False, []),
                        (f"v{vt_i}_ios", (p0, p1, p2, p3), self.zero_low4, True, False, False, 0, True, True, []),
                    ])
                for pname, regs, lf, pbss, trc, zs, ops_m, ios_m, pl_on, bp in a1_profiles:
                    rv = run_bounded(vt, regs, lf, pbss, trc, bp, zs=zs, ops_m=ops_m, ios_m=ios_m, pl_on=pl_on)
                    if rec_run(pname, vt, False, False, regs, lf, pbss, trc, zs, pl_on, bp, rv):
                        done = True
                        break
                if done or timeouts[0] >= 8:
                    break

                # If Dual-Pool 0x63bcace0..0x63bcae40 was touched, explicitly contrast pl_on=False (OOM) vs pl_on=True!
                if uses_pool[0]:
                    for pl_val in (False, True):
                        for pb_val in (False, True):
                            rv_pl = run_bounded(vt, (p0, p1, p2, p3), self.zero_low4, pb_val, True, [], pl_on=pl_val)
                            if rec_run(f"v{vt_i}_pl{int(pl_val)}_b{int(pb_val)}", vt, False, False, (p0, p1, p2, p3), self.zero_low4, pb_val, True, False, pl_val, [], rv_pl):
                                done = True
                                break
                        if done:
                            break
                    if done:
                        break

                # Selective single-.bss zeroing (skipping one zero_bss singleton at a time!)
                if len(zero_bss) >= 2:
                    for sk_i in range(min(len(zero_bss), 6)):
                        zb_sub = [z for idx_z, z in enumerate(zero_bss) if idx_z != sk_i]
                        rv_sk = run_bounded(vt, (p0, p1, p2, p3), self.zero_low4, True, True, [], pl_on=uses_pool[0], zb_override=zb_sub)
                        if rec_run(f"v{vt_i}_bsk{sk_i}", vt, False, False, (p0, p1, p2, p3), self.zero_low4, True, True, False, uses_pool[0], [], rv_sk):
                            done = True
                            break
                    if done:
                        break

                # Phase A2: Null / 2D multi-index grids / CLI argv in State 0
                if vt_i <= 1:
                    grid_runs = [
                        (f"v{vt_i}_n0", (0, p1, p2, p3), self.zero_low4, False, False, []),
                        (f"v{vt_i}_n1", (p0, 0, p2, p3), self.zero_low4, False, False, []),
                        (f"v{vt_i}_n2", (p0, p1, 0, p3), self.zero_low4, False, False, []),
                        (f"v{vt_i}_n3", (p0, p1, p2, 0), self.zero_low4, False, False, []),
                        (f"v{vt_i}_cli1", (3, p1, p2, p3), self.zero_low4, False, True, cli_argv_one),
                    ]
                    for gi in (0, 1, 2, 3):
                        for gj in (0, 1, 2, 3):
                            grid_runs.append((f"v{vt_i}_g_{gi}_{gj}_0", (gi, gj, 0, 0), self.zero_low4, False, False, []))
                            grid_runs.append((f"v{vt_i}_g_{gi}_{gj}_1", (gi, gj, 1, 0), self.one_low4, True, True, []))
                            grid_runs.append((f"v{vt_i}_gp_{gi}_{gj}", (p0, gi, gj, 0), self.zero_low4, True, False, []))
                    for pname, regs, lf, pbss, trc, bp in grid_runs:
                        if timeouts[0] >= 5:
                            break
                        rv = run_bounded(vt, regs, lf, pbss, trc, bp, pl_on=uses_pool[0], cap=14_000)
                        if rec_run(pname, vt, False, False, regs, lf, pbss, trc, False, uses_pool[0], bp, rv):
                            done = True
                            break
                    if done:
                        break

                best_seed = max(frontier_seeds, key=lambda x: x[0]) if frontier_seeds else None
                base_regs = best_seed[4] if best_seed else (p0, p1, p2, p3)
                base_pbss = best_seed[6] if best_seed else False
                base_zs = best_seed[8] if best_seed else False
                base_pl = best_seed[9] if best_seed else uses_pool[0]
                if best_seed is not None and timeouts[0] < 8:
                    timeouts[0] = min(timeouts[0], 3)

                # Phase A3: uITRON deleted-flag / deleted-semaphore E_NOEXS state
                if seen_flgs or seen_sems:
                    self.set_uipc_mode(False)
                    d_tmp: list[int] = []
                    for fid in seen_flgs:
                        self._run_v8(0x635DCF14, None, (fid, 0, 0, 0), self.zero_low4, False, False, [], [], d_tmp, step_cap=12_000)
                    for sid in seen_sems:
                        self._run_v8(0x635DCE08, None, (sid, 0, 0, 0), self.zero_low4, False, False, [], [], d_tmp, step_cap=12_000)
                    rv_u = run_bounded(vt, base_regs, self.zero_low4, base_pbss, True, [], zs=base_zs, pl_on=base_pl)
                    self.set_uipc_mode(False)
                    if rec_run(f"v{vt_i}_rtos_noexs", vt, False, False, base_regs, self.zero_low4, base_pbss, True, base_zs, base_pl, [], rv_u):
                        done = True
                        break

                # Phase B: State 1 (initialized UIPC pools, unregistered target queues)
                self.set_uipc_mode(True)
                for pname, regs, lf, pbss, trc, pl_on in (
                    (f"v{vt_i}_s1a0", base_regs, self.zero_low4, False, False, False),
                    (f"v{vt_i}_s1a1", base_regs, self.zero_low4, True, True, True),
                    (f"v{vt_i}_s1b", base_regs, self.one_low4, base_pbss, True, base_pl),
                ):
                    rv = run_bounded(vt, regs, lf, pbss, trc, [], zs=base_zs, pl_on=pl_on)
                    if rec_run(pname, vt, True, False, regs, lf, pbss, trc, base_zs, pl_on, [], rv):
                        done = True
                        break
                if done or timeouts[0] >= 8:
                    break

                # Phase C: State 2A + pairwise-sum / kmod-.bss / preset / sub-object sweeps
                if seen_ids:
                    self._reg_both_queues(list(seen_ids), self.avcam_ret0_cb)
                cur_mrs = mem_reads_merged()
                bp_ones = [(a, rsz, 1) for a, rsz in cur_mrs[:24]]
                bp_grad = [(a, rsz, 0xFF if rsz == 1 else (0xFFFF - i if rsz == 2 else 0x100 + i)) for i, (a, rsz) in enumerate(cur_mrs[:24])]
                c_runs: list[tuple[str, tuple[int, int, int, int], bytes, bool, bool, list[tuple[int, int, int]]]] = [
                    (f"v{vt_i}_s2a", base_regs, self.zero_low4, base_pbss, False, []),
                    (f"v{vt_i}_s2b", base_regs, self.one_low4, base_pbss, True, []),
                    (f"v{vt_i}_ones", base_regs, self.zero_low4, base_pbss, True, bp_ones),
                    (f"v{vt_i}_grad", base_regs, self.zero_low4, base_pbss, True, bp_grad),
                ]
                if vt_i <= 2:
                    for v in vals[:14]:
                        c_runs.append((f"v{vt_i}_r0_{v:#x}", (v, base_regs[1], base_regs[2], base_regs[3]), self.zero_low4, base_pbss, True, []))
                        c_runs.append((f"v{vt_i}_r1_{v:#x}", (base_regs[0], v, base_regs[2], base_regs[3]), self.zero_low4, base_pbss, True, []))
                        c_runs.append((f"v{vt_i}_r2_{v:#x}", (base_regs[0], base_regs[1], v, base_regs[3]), self.zero_low4, base_pbss, True, []))
                    for a, rsz in cur_mrs[:24]:
                        for v in vals_mem[:10]:
                            c_runs.append((f"v{vt_i}_m_{a:#x}_{v:#x}", base_regs, self.zero_low4, base_pbss, True, [(a, rsz, v)]))
                for pname, regs, lf, pb_c, trc, bp in c_runs:
                    if timeouts[0] >= 8:
                        break
                    for q in seen_ids[:4]:
                        try:
                            self._call_arm(self.uipc_fns["osal_sig_sem"], q)
                        except UcError:
                            pass
                    rv = run_bounded(vt, regs, lf, pb_c, trc, bp, zs=base_zs, pl_on=base_pl)
                    if rec_run(pname, vt, True, True, regs, lf, pb_c, trc, base_zs, base_pl, bp, rv):
                        done = True
                        break
                if done or timeouts[0] >= 8:
                    break

                # Phase D: State 2B (queues registered with ret1 peer callback)
                if seen_ids:
                    self.set_uipc_mode(True)
                    self._reg_both_queues(list(seen_ids), self.avcam_ret1_cb)
                    for pname, regs, lf, trc, bp in (
                        (f"v{vt_i}_s2ea", base_regs, self.zero_low4, False, []),
                        (f"v{vt_i}_s2eb", base_regs, self.one_low4, True, bp_grad),
                    ):
                        rv = run_bounded(vt, regs, lf, base_pbss, trc, bp, zs=base_zs, pl_on=base_pl)
                        if rec_run(pname, vt, True, True, regs, lf, base_pbss, trc, base_zs, base_pl, bp, rv):
                            done = True
                            break

            # Phase E: 2-variable frontier combinations
            live_mr_on[0] = False
            if not done and timeouts[0] < 8 and frontier_seeds and req_edges:
                top_seeds = sorted(frontier_seeds, key=lambda x: x[0], reverse=True)[:4]
                last_state = None
                for s_idx, (_scnt, s_vt, s_init, s_regq, s_regs, s_lf, s_pbss, s_trc, s_zs, s_pl, s_bp) in enumerate(top_seeds):
                    if done or timeouts[0] >= 8:
                        break
                    cur_state = (s_init, s_regq)
                    if cur_state != last_state:
                        self.set_uipc_mode(s_init)
                        if s_init and s_regq and seen_ids:
                            self._reg_both_queues(list(seen_ids), self.avcam_ret0_cb)
                        last_state = cur_state
                    used_a = {a for a, _, _ in s_bp}
                    for a, rsz in mem_reads_merged()[:14]:
                        if a in used_a or done or timeouts[0] >= 8:
                            continue
                        for v in vals_mem[:6]:
                            pname = f"f{s_idx}_{a:#x}_{v:#x}"
                            bp2 = [*s_bp, (a, rsz, v)]
                            for q in seen_ids[:4]:
                                try:
                                    self._call_arm(self.uipc_fns["osal_sig_sem"], q)
                                except UcError:
                                    pass
                            rv = run_bounded(s_vt, s_regs, s_lf, s_pbss, s_trc, bp2, zs=s_zs, pl_on=s_pl)
                            if rec_run(pname, s_vt, s_init, s_regq, s_regs, s_lf, s_pbss, s_trc, s_zs, s_pl, bp2, rv):
                                done = True
                                break
        finally:
            self.mu.hook_del(hp)
            self.mu.hook_del(hm)
            self.mu.hook_del(hk)
            self.mu.hook_del(hq)
            self.set_uipc_mode(False)

        if len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges):
            grade = "SPEC_READY"
        elif len(clean_names) >= 2 and clean_vis:
            grade = "DECOMPILED_REPLAYED"
        else:
            grade = "DECOMPILED_CFG"
        digest = hashlib.sha256(
            json.dumps(
                {
                    "entry": f"{entry_va:#010x}",
                    "grade": grade,
                    "local_pcs": sorted(local_pcs),
                    "visited_pcs": sorted(clean_vis),
                    "runs": receipt_items[:8],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        return grade, clean_names[:8], clean_returns[:4], len(clean_vis), digest


def examine_row_v9(
    harness: LinkedHarnessV9,
    index: leaf_specs.Index,
    book: lv3.WitnessBookV3,
    cited: list[int],
    va: int,
    upgrade_mode: bool = False,
) -> dict:
    size, region, origins = index.rows[va]
    row = {"va": f"{va:#010x}", "shard": index.shard(va), "index_size": size}
    if region != "code":
        row.update(status="rejected", reason="not-in-code")
        return row
    resolved = lv6.resolve_and_decode_v6(book, va, size, origins)
    # Bypass false lit_halfwords membership for verified push-prologue DECOMPILED functions (per E6017)
    if resolved is None and upgrade_mode and "prologue" in origins and va >= lv3.HEADER_CODE_MIN:
        res_base = book.base_book.resolve(va)
        wit_f = res_base[1] if (res_base is not None and res_base[0] == va) else book.extra_witness.get(va)
        if wit_f is not None:
            cfg_f = lv2.decode_local_cfg_v2(book.img, book.md_strict, va, va + size, max_insns=768)
            if cfg_f is not None and va in cfg_f[0]:
                resolved = (va, dict(wit_f), cfg_f)
    if resolved is None:
        row.update(status="rejected", reason="no-cfg")
        return row
    entry_va, witness, cfg = resolved
    if cfg is None:
        if upgrade_mode or leaf_specs._range_cited(cited, min(entry_va, va) - 2, va + 4):
            row.update(status="rejected", reason="no-strict-cfg")
            return row
        raw_slice = harness.img[va - BASE : va - BASE + size]
        ins_list = list(book.md_strict.disasm(raw_slice, va))
        if not ins_list:
            row.update(status="rejected", reason="empty-switch-disasm")
            return row
        lin_pcs = {ins.address for ins in ins_list if BASE <= ins.address <= CODE_END - 4}
        frame_bytes, field_specs = lv4.decode_frame_and_fields(harness.img, book.md_strict, lin_pcs)
        callees_lin = sorted({
            ins.operands[0].imm & ~1
            for ins in ins_list
            if ins.mnemonic in ("bl", "blx") and ins.operands and ins.operands[0].type == 2
        })
        bsha = hashlib.sha256(raw_slice).hexdigest()
        if entry_va != va:
            row["entry_va"] = f"{entry_va:#010x}"
        row.update(
            status="decompiled",
            from_state="UNMAPPED",
            state="DECOMPILED",
            roles=[ROLE_DECOMPILED],
            origins=list(origins),
            decode_mode="DECOMPILED_SWITCH_CFG",
            body_insns=len(ins_list),
            visited_insns=0,
            cond_branches=sum(
                1
                for ins in ins_list
                if ins.mnemonic.startswith(("b", "cbz", "cbnz"))
                and ins.mnemonic not in ("b", "b.w", "bl", "blx", "bx", "bkpt")
            ),
            frame_bytes=frame_bytes,
            field_accesses=field_specs,
            body_sha256=bsha,
            entry_witness=witness,
            direct_callees=[f"{c:#010x}" for c in callees_lin[:16]],
            clean_profiles=[],
            sample_returns=[],
            receipt_sha256=bsha,
        )
        return row

    if upgrade_mode and witness.get("kind") == "prologue-cfg":
        row.update(status="rejected", reason="unwitnessed-prologue")
        return row
    if not upgrade_mode and leaf_specs._range_cited(cited, min(entry_va, va) - 2, va + 4):
        row.update(status="rejected", reason="already-cited")
        return row

    local_pcs, req_edges, callees, cmp_imms, branch_sites = cfg
    if len(local_pcs) > 768:
        row.update(status="rejected", reason="too-large")
        return row
    grade, clean_names, clean_returns, visited_cnt, receipt_sha = harness.replay_v9(
        book.md_strict, entry_va, va + size, witness, local_pcs, req_edges, cmp_imms
    )
    if witness.get("kind") == "prologue-cfg" and grade == "SPEC_READY":
        grade = "DECOMPILED_REPLAYED"
    if upgrade_mode and grade != "SPEC_READY":
        row.update(status="rejected", reason="not-upgraded")
        return row

    frame_bytes, field_specs = lv4.decode_frame_and_fields(harness.img, book.md_strict, local_pcs)
    body_bytes = b"".join(
        bytes(next(book.md_strict.disasm(harness.img[pc - BASE : pc - BASE + 4], pc)).bytes)
        for pc in sorted(local_pcs)
    )
    if entry_va != va:
        row["entry_va"] = f"{entry_va:#010x}"
    final_state = "SPEC_READY" if grade == "SPEC_READY" else "DECOMPILED"
    role = ROLE_UPGRADE_SR if upgrade_mode else (ROLE_SPEC_READY if final_state == "SPEC_READY" else ROLE_DECOMPILED)
    row.update(
        status="upgraded" if upgrade_mode else ("proven" if final_state == "SPEC_READY" else "decompiled"),
        from_state="DECOMPILED" if upgrade_mode else "UNMAPPED",
        state=final_state,
        roles=[role],
        origins=list(origins),
        decode_mode=grade,
        body_insns=len(local_pcs),
        visited_insns=visited_cnt,
        cond_branches=branch_sites,
        frame_bytes=frame_bytes,
        field_accesses=field_specs,
        body_sha256=hashlib.sha256(body_bytes).hexdigest(),
        entry_witness=witness,
        direct_callees=[f"{c:#010x}" for c in callees[:16]],
        clean_profiles=clean_names,
        sample_returns=[f"{r:#010x}" for r in clean_returns],
        receipt_sha256=receipt_sha,
    )
    return row


def ledger_record(row: dict) -> dict:
    rec = lv4.ledger_record(row)
    rec["roles"] = list(row["roles"])
    return rec


def check_v9_ledger(records: list[dict], prior_decompiled_vas: set[int] | None = None) -> Counter:
    seen: set[int] = set()
    transitions: Counter = Counter()
    prev_va = -1
    for rec in records:
        va = int(rec["va"], 16)
        if va <= prev_va:
            raise ValueError(f"{rec['va']}: ledger is not strictly sorted by va")
        prev_va = va
        if va in seen:
            raise ValueError(f"{rec['va']}: duplicate va in v9 ledger")
        f_st = rec["from_state"]
        t_st = rec["state"]
        roles = rec.get("roles", [])
        if f_st == "DECOMPILED" and t_st == "SPEC_READY":
            if roles != [ROLE_UPGRADE_SR] or rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                raise ValueError(f"{rec['va']}: invalid v9 upgrade contract")
            if prior_decompiled_vas is not None and va not in prior_decompiled_vas:
                raise ValueError(f"{rec['va']}: upgraded VA not present in prior DECOMPILED ledgers")
        elif f_st == "UNMAPPED" and t_st == "SPEC_READY":
            if roles != [ROLE_SPEC_READY] or rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                raise ValueError(f"{rec['va']}: invalid v9 UNMAPPED->SPEC_READY contract")
        elif f_st == "UNMAPPED" and t_st == "DECOMPILED":
            if roles != [ROLE_DECOMPILED] or rec["body_insns"] < 1:
                raise ValueError(f"{rec['va']}: invalid v9 UNMAPPED->DECOMPILED contract")
        else:
            raise ValueError(f"{rec['va']}: unsupported transition {f_st}->{t_st}")
        seen.add(va)
        transitions[(rec["shard"], f_st, t_st)] += 1
    return transitions


_W9: dict[str, object] = {}


def _init_worker(tar_str: str, db_str: str, root_str: str, cited: list[int]) -> None:
    tar_root = Path(tar_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = LinkedHarnessV9(tar_root)
    index = leaf_specs.Index(db_path)
    book = lv3.WitnessBookV3(harness.img, index, db_path, repo_root)
    _W9["harness"] = harness
    _W9["index"] = index
    _W9["book"] = book
    _W9["cited"] = cited


def _worker_task(item: tuple[int, bool]) -> dict | None:
    va, upg = item
    try:
        res = examine_row_v9(_W9["harness"], _W9["index"], _W9["book"], _W9["cited"], va, upgrade_mode=upg)
    except UcError:
        return None
    return ledger_record(res) if res["status"] in ("upgraded", "proven", "decompiled") else None


def collect_unmapped_candidates_9r(index: leaf_specs.Index, repo_root: Path, cited: list[int]) -> list[int]:
    led_vas: set[int] = set()
    for fp in sorted((repo_root / "docs/avcam-map").glob("*.jsonl")):
        if any(x in fp.name for x in ("tag-contracts", "camera-build", "live-mmio", "linked-v9-")):
            continue
        for ln in fp.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            obj = json.loads(ln)
            if "va" in obj:
                led_vas.add(int(obj["va"], 16))
    out: list[int] = []
    for va in sorted(index.rows):
        if index.shard(va) != "9R" or (lv6.SLOT4_MIN <= va < lv6.SLOT4_MAX) or va in led_vas:
            continue
        if not leaf_specs._range_cited(cited, va - 2, va + 4):
            out.append(va)
    return out


def cmd_build(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    index = leaf_specs.Index(args.database)
    cited = strict_s9r_function_cited_addresses(repo_root, args.cited_rev, BASE, CODE_END)
    upg_cands = sorted(lv8._collect_prior_decompiled_9r(args.prior, args.already_upgraded))
    unm_cands = collect_unmapped_candidates_9r(index, repo_root, cited)
    if args.limit > 0:
        upg_cands = upg_cands[: args.limit]
    tasks = [(va, True) for va in upg_cands] + [(va, False) for va in unm_cands]
    print(f"Scanning {len(upg_cands)} DECOMPILED upgrades + {len(unm_cands)} UNMAPPED candidates across {args.jobs} workers...")
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker,
        initargs=(str(args.tar_root), str(args.database), str(repo_root), cited),
    ) as pool:
        all_recs = [r for r in pool.map(_worker_task, tasks, chunksize=8) if r is not None]

    upg_recs = sorted([r for r in all_recs if r["from_state"] == "DECOMPILED"], key=lambda x: int(x["va"], 16))
    sr_recs = sorted([r for r in all_recs if r["from_state"] == "UNMAPPED" and r["state"] == "SPEC_READY"], key=lambda x: int(x["va"], 16))
    dec_recs = sorted([r for r in all_recs if r["from_state"] == "UNMAPPED" and r["state"] == "DECOMPILED"], key=lambda x: int(x["va"], 16))

    for out_path, subset in (
        (args.out_upgrades, upg_recs),
        (args.out_functions, sr_recs),
        (args.out_decompiled, dec_recs),
    ):
        if subset:
            cnt = check_v9_ledger(subset)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text("".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in subset), encoding="utf-8")
            print(f"wrote {len(subset)} -> {out_path}: {dict(cnt)}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    cited = strict_s9r_function_cited_addresses(repo_root, args.cited_rev, BASE, CODE_END)
    prior_dec = lv8._collect_prior_decompiled_9r(args.prior, args.already_upgraded) if args.prior else None
    all_records: list[dict] = []
    for lp in args.ledgers:
        recs = [json.loads(ln) for ln in lp.read_text(encoding="utf-8").splitlines() if ln.strip()]
        check_v9_ledger(recs, prior_dec if any(r["from_state"] == "DECOMPILED" for r in recs) else None)
        all_records.extend(recs)
    tasks_rev = [(int(r["va"], 16), r["from_state"] == "DECOMPILED") for r in reversed(all_records)]
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker,
        initargs=(str(args.tar_root), str(args.database), str(repo_root), cited),
    ) as pool:
        re_map = {(int(r["va"], 16), r["from_state"]): r for r in pool.map(_worker_task, tasks_rev, chunksize=4) if r is not None}
    diffs = [
        r["va"]
        for r in all_records
        if (int(r["va"], 16), r["from_state"]) not in re_map
        or re_map[(int(r["va"], 16), r["from_state"])]["state"] != r["state"]
        or re_map[(int(r["va"], 16), r["from_state"])]["body_sha256"] != r["body_sha256"]
    ]
    if diffs:
        raise SystemExit(f"v9 verify failed on {len(diffs)} rows: {diffs[:10]}")
    tot = Counter((r["shard"], r["from_state"], r["state"]) for r in all_records)
    print(f"verified {len(all_records)} v9 contracts (0 diffs): {dict(tot)}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build")
    b.add_argument("tar_root", type=Path)
    b.add_argument("database", type=Path)
    b.add_argument("--out-upgrades", type=Path, default=Path("docs/avcam-map/linked-v9-upgrades-1.jsonl"))
    b.add_argument("--out-functions", type=Path, default=Path("docs/avcam-map/linked-v9-functions-1.jsonl"))
    b.add_argument("--out-decompiled", type=Path, default=Path("docs/avcam-map/linked-v9-decompiled-functions-1.jsonl"))
    b.add_argument("--prior", nargs="+", default=["docs/avcam-map/*decompiled-functions*.jsonl"])
    b.add_argument(
        "--already-upgraded",
        nargs="+",
        default=[
            "docs/avcam-map/linked-v4-upgrades-1.jsonl",
            "docs/avcam-map/linked-v5-upgrades-1.jsonl",
            "docs/avcam-map/linked-v6-upgrades-1.jsonl",
            "docs/avcam-map/linked-v7-upgrades-1.jsonl",
            "docs/avcam-map/linked-v8-upgrades-1.jsonl",
            "docs/avcam-map/s4-band-upgrades-*.jsonl",
        ],
    )
    b.add_argument("--cited-rev", default="origin/main")
    b.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 8) - 2))
    b.add_argument("--limit", type=int, default=0)
    b.set_defaults(func=cmd_build)

    vr = sub.add_parser("verify")
    vr.add_argument("tar_root", type=Path)
    vr.add_argument("database", type=Path)
    vr.add_argument("ledgers", type=Path, nargs="+")
    vr.add_argument("--prior", nargs="*", default=[])
    vr.add_argument("--already-upgraded", nargs="*", default=[])
    vr.add_argument("--cited-rev", default="origin/main")
    vr.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 8) - 2))
    vr.set_defaults(func=cmd_verify)

    ns = ap.parse_args(argv)
    return ns.func(ns)


if __name__ == "__main__":
    raise SystemExit(main())
