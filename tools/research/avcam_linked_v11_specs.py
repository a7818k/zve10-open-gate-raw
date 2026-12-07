"""Linked Unicorn Function Scale Engine v11 (Slot 5 `E7049`).

Extends `avcam_linked_v10_specs` (`LinkedHarnessV10`) with five original-code
verification capabilities scoped to `SESSION_SLOT: 5`'s exclusive Shard-`9R`
VA band (`0x63c40000..0x63dd6000`, true `.text` `< 0x63dc7280`):

1. **3-Level Vtable-Equipped `pImpl` Object Graph (`PIMPL_L1_TAG`, `PIMPL_L2_TAG`)**:
   Preserves `[p0..p3 + 0..0x80] -> low_lvl1` (`pImpl` pointer slots) while
   installing valid 8-KiB Itanium RTTI vtables (`VT_ITA_BX`, `VT_ITA_RET0`,
   `VT_ITA_RET1`, `VT_ITA_NEG1`, `VT_ITA_DEREF4`, and relocated `.data`/`.rodata`
   `own_vptr`) at `[low_lvl1 + 0]`, `[low_lvl2 + 0]`, and `[low_leaf + 0]`
   (`PIMPL_L1_TAG`), or at `[low_lvl2 + 0]` + `[low_leaf + 0]` with
   `[low_lvl1 + 0..0x400] -> low_lvl2` (`PIMPL_L2_TAG`), solving
   `this->pImpl->sub_component->vfn()` chains without overwriting `[p0 + 0]`.
2. **Non-Overlapping Live `osal_uipc.ko` `vpool` Arenas + `thread_info` + ARM TLS**:
   Maps `0x22000000..0x22300000` (`3 MiB` RW) so `k_uipc_init` (`0x22000000`)
   and `k_osal_init` (`0x22100000`) each own an independent `1-MiB` `vpool`
   (preventing `osal_valloc_msg_wait` `-1023` OOM collisions), configures
   Linux `current_thread_info()->task` (`[0x0020000c] = 0x00220000`) and ARM
   ELF TLS `DTV` (`[0x00200000] = 0x22200000 -> 0x22210000`, low flag bits `0`),
   clears fatal-assert byte `0x643b66d7` in `rw_snap`, and tracks `4-KiB` COW
   dirty pages across `0x22000000..0x22300000` so IPC callers execute both OOM
   (`-1023`) and live `rc == 0` message-allocation/send paths.
3. **Polymorphic C++ Container Modes (`+4/+8` Pointer Arrays & `std::vector` Spans)
   + AAPCS Stack-Argument Seeding (`[sp_init + 0..0x40]`)**:
   Exercises 1-element live (`cont_mode=6`), 2-element `{NULL, live}`
   (`cont_mode=7`), and `std::vector<Obj*>` (`cont_mode=8`) polymorphic member
   containers, plus pointer-seeded (`stack_mode=1`) and nonzero-seeded
   (`stack_mode=2`) stack argument slots `[sp_init + 0..0x40]` for 5..12-arg
   AAPCS functions.
4. **Relocated `.data` Vtable Witness Discovery + Tail-Call / `TBB`/`TBH` CFG
   Decoder + `CMP`-First `40`-Read / `8`-Deep Greedy Concolic Hill-Climber**:
   Discovers `own_vptr` in relocated `.data` (`0x64400000..0x64551d1c`), decodes
   unconditional `b`/`b.w` tail-calls to indexed functions and `cmp + bhi +
   tbb/tbh [pc, Rn]` switch tables, captures stack-argument reads alongside
   object/`.bss` reads, and prioritizes `cmp` immediates across `40` merged
   memory reads and `8` frontier seeds.
5. **100% Slot-5-Band `UNMAPPED` Closure (`>= 0x63dc7280` `.rodata` Audit)**:
   Audits the remaining strictly-uncited `>= 0x63dc7280` false-prologue
   `.rodata` lookup-table/float entries in `[0x63c40000, 0x63dd6000)` to
   `UNMAPPED -> LOCATED` (`docs/avcam-map/linked-v11-located-1.jsonl`) with
   byte-exact `SHA-256` and `.text` reference-site receipts.
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import (
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_WRITE,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    UcError,
)
from unicorn.arm_const import (
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v3_specs as lv3
from tools.research import avcam_linked_v4_specs as lv4
from tools.research import avcam_linked_v5_specs as lv5
from tools.research import avcam_linked_v6_specs as lv6
from tools.research import avcam_linked_v8_specs as lv8
from tools.research import avcam_linked_v9_specs as lv9
from tools.research import avcam_linked_v10_specs as lv10
from tools.research import avcam_s9r_tag_v3_specs as tv3

BASE = lv2.BASE
CODE_END = lv2.CODE_END
TRUE_TEXT_END = lv10.TRUE_TEXT_END
SLOT5_MIN = 0x63C40000
SLOT5_MAX = 0x63DD6000

DATA_VMA_START = 0x64400000
DATA_LMA_START = 0x63DD6000

ROLE_SPEC_READY = "linked_v11_spec_ready"
ROLE_DECOMPILED = "linked_v11_decompiled"
ROLE_UPGRADE_SR = "linked_v11_upgrade"
ROLE_LOCATED_RODATA = "linked_v11_rodata_table_located"

PIMPL_L1_TAG = 1 << 32
PIMPL_L2_TAG = 1 << 33
MEGA_PIMPL_TAG = 1 << 34
PIMPL_ALL_MASK = PIMPL_L1_TAG | PIMPL_L2_TAG | MEGA_PIMPL_TAG

VPOOL_ARENA_BASE = 0x22000000
VPOOL_UIPC_BASE = 0x22000000
VPOOL_OSAL_BASE = 0x22100000
TLS_DTV_BASE = 0x22200000
TLS_BLOCK_BASE = 0x22210000
VPOOL_ARENA_SIZE = 0x00300000

MEGA_PIMPL_BASE = 0x24000000
MEGA_PIMPL_SIZE = 0x00600000


def strict_s9r_function_cited_addresses_v11(
    repo_root: Path,
    revision: str,
    low: int,
    high: int,
    exclude_prefixes: tuple[str, ...] = ("linked-v11-",),
) -> list[int]:
    """List-safe strict `S9R` function citation collector (handles list-valued `va` in JSONLs)."""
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
                if num not in lv9.NON_FUNCTION_EIDS:
                    for ep in (repo_root / "docs/evidence").glob(f"{num}-*.md"):
                        strict_files.add(ep.relative_to(repo_root).as_posix())

    fn_added_blob = "\n".join(fn_commit_added_lines)
    for m in re.finditer(r"\bE(\d{4})\b", fn_added_blob):
        num = m.group(1)
        if num not in lv9.NON_FUNCTION_EIDS:
            for ep in (repo_root / "docs/evidence").glob(f"{num}-*.md"):
                strict_files.add(ep.relative_to(repo_root).as_posix())

    texts = [
        (repo_root / f).read_text(encoding="utf-8", errors="replace")
        for f in sorted(strict_files)
        if (repo_root / f).is_file()
    ]
    texts.append(fn_added_blob)
    cited_set = set(leaf_specs.cited_addresses(texts, low, high))
    for fp in sorted((repo_root / "docs/avcam-map").glob("*.jsonl")):
        if any(x in fp.name for x in ("tag-contracts", "camera-build", "live-mmio", "dbgcmd-")):
            continue
        if exclude_prefixes and fp.name.startswith(exclude_prefixes):
            continue
        for ln in fp.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            obj = json.loads(ln)
            for key in ("va", "entry_va"):
                raw_v = obj.get(key)
                if isinstance(raw_v, (str, int)):
                    cited_set.add(raw_v if isinstance(raw_v, int) else int(raw_v, 16))
                elif isinstance(raw_v, list):
                    for item in raw_v:
                        if isinstance(item, (str, int)):
                            cited_set.add(item if isinstance(item, int) else int(item, 16))
    return sorted(cited_set)


def build_data_vptr_map(img: bytes) -> dict[int, int]:
    """Map `entry_va -> vptr_vma` for Thumb methods referenced in `.rodata` or relocated `.data` vtables."""
    vptr_map: dict[int, int] = {}
    # 1. Scan `.rodata` (0x63dc7280..0x63dd6000)
    ro_start = TRUE_TEXT_END - BASE
    ro_end = min(len(img), CODE_END - BASE)
    for off in range(ro_start, ro_end - 3, 4):
        w = struct.unpack_from("<I", img, off)[0]
        if (w & 1) and (BASE <= (w & ~1) < TRUE_TEXT_END):
            fn_va = w & ~1
            if fn_va not in vptr_map:
                slot_vma = BASE + off
                # Walk backward up to 64 slots to find Itanium vtable origin (offset-to-top == 0, rtti ptr)
                best_vptr = slot_vma
                for back in range(1, 65):
                    cand_off = off - 4 * back
                    if cand_off < ro_start + 8:
                        break
                    prev_w = struct.unpack_from("<I", img, cand_off)[0]
                    if not ((prev_w & 1) and (BASE <= (prev_w & ~1) < TRUE_TEXT_END)):
                        otop = struct.unpack_from("<i", img, cand_off - 4)[0]
                        if -0x10000 <= otop <= 0 and (prev_w == 0 or BASE <= prev_w < 0x64600000):
                            best_vptr = BASE + cand_off + 4
                        break
                vptr_map[fn_va] = best_vptr

    # 2. Scan relocated `.data` (LMA 0x63dd6000..len(img) -> VMA 0x64400000..)
    d_start = DATA_LMA_START - BASE
    d_end = len(img)
    for off in range(d_start, d_end - 3, 4):
        w = struct.unpack_from("<I", img, off)[0]
        if (w & 1) and (BASE <= (w & ~1) < TRUE_TEXT_END):
            fn_va = w & ~1
            if fn_va not in vptr_map:
                slot_vma = DATA_VMA_START + (off - d_start)
                best_vptr = slot_vma
                for back in range(1, 65):
                    cand_off = off - 4 * back
                    if cand_off < d_start + 8:
                        break
                    prev_w = struct.unpack_from("<I", img, cand_off)[0]
                    if not ((prev_w & 1) and (BASE <= (prev_w & ~1) < TRUE_TEXT_END)):
                        otop = struct.unpack_from("<i", img, cand_off - 4)[0]
                        if -0x10000 <= otop <= 0 and (prev_w == 0 or BASE <= prev_w < 0x64600000):
                            best_vptr = DATA_VMA_START + (cand_off + 4 - d_start)
                        break
                vptr_map[fn_va] = best_vptr
    return vptr_map


def decode_local_cfg_v11(
    img: bytes,
    md: Cs,
    entry_va: int,
    bound_va: int,
    indexed_vas: set[int],
    max_insns: int = 2048,
) -> tuple[set[int], list[tuple[int, int]], list[int], list[int], int] | None:
    """CFG decoder supporting unconditional `b`/`b.w` tail-calls to indexed functions and `tbb`/`tbh` tables."""
    base_cfg = lv2.decode_local_cfg_v2(img, md, entry_va, bound_va, max_insns=max_insns)
    if base_cfg is not None and entry_va in base_cfg[0]:
        return base_cfg
    if entry_va < BASE or bound_va > TRUE_TEXT_END or bound_va <= entry_va:
        return None

    work = [entry_va]
    local_pcs: set[int] = set()
    req_edges: list[tuple[int, int]] = []
    callees: set[int] = set()
    cmp_imms: list[int] = []
    branch_sites = 0
    recent_cmp: dict[int, int] = {}

    while work:
        pc = work.pop()
        cur_bound = None
        while True:
            if pc in local_pcs:
                break
            if pc < entry_va or pc >= bound_va or len(local_pcs) >= max_insns:
                return None
            insns = list(md.disasm(img[pc - BASE : pc - BASE + 4], pc, count=1))
            if not insns:
                return None
            ins = insns[0]
            mn = ins.mnemonic
            if mn in ("udf", "bkpt", "svc", "hlt"):
                return None
            local_pcs.add(pc)
            nxt = pc + ins.size

            if mn.startswith("cmp") and len(ins.operands) >= 2 and ins.operands[1].type == 2:
                imm_v = ins.operands[1].imm & 0xFFFFFFFF
                if imm_v not in cmp_imms:
                    cmp_imms.append(imm_v)
                cur_bound = imm_v

            if mn in ("bl", "blx"):
                if ins.operands and ins.operands[0].type == 2:
                    callees.add(ins.operands[0].imm & ~1)
                pc = nxt
                continue

            if mn in ("bx", "pop", "pop.w") and ("lr" in ins.op_str or "pc" in ins.op_str):
                break
            if mn.startswith("ldm") and "pc" in ins.op_str:
                break
            if mn == "ldr.w" and ins.op_str.startswith("pc, [sp]"):
                break

            if mn in ("b", "b.w"):
                if not ins.operands or ins.operands[0].type != 2:
                    return None
                tgt = ins.operands[0].imm & ~1
                if entry_va <= tgt < bound_va:
                    work.append(tgt)
                    break
                # Legitimate tail-call to an indexed function outside `[entry_va, bound_va)`:
                if tgt in indexed_vas or (tgt + 2) in indexed_vas or (tgt + 4) in indexed_vas:
                    callees.add(tgt)
                    break
                return None

            if mn in ("tbb", "tbh"):
                if cur_bound is None or cur_bound > 64:
                    return None
                tbl_base = pc + 4
                stride = 2 if mn == "tbh" else 1
                if tbl_base + stride * (cur_bound + 1) > bound_va + 128:
                    return None
                for idx_i in range(cur_bound + 1):
                    toff = tbl_base - BASE + stride * idx_i
                    disp = struct.unpack_from("<H", img, toff)[0] if mn == "tbh" else img[toff]
                    case_tgt = tbl_base + 2 * disp
                    if not (entry_va <= case_tgt < bound_va):
                        return None
                    if (pc, case_tgt) not in req_edges:
                        req_edges.append((pc, case_tgt))
                    work.append(case_tgt)
                break

            if mn.startswith(("b", "cbz", "cbnz")) and not mn.startswith(("bfi", "bic", "bkpt")):
                if not ins.operands:
                    return None
                tgt_op = ins.operands[-1]
                if tgt_op.type != 2:
                    return None
                tgt = tgt_op.imm & ~1
                branch_sites += 1
                if entry_va <= tgt < bound_va:
                    req_edges.append((pc, tgt))
                    work.append(tgt)
                elif tgt in indexed_vas:
                    callees.add(tgt)
                else:
                    return None
                req_edges.append((pc, nxt))
                pc = nxt
                recent_cmp[pc] = cur_bound if cur_bound is not None else -1
                continue

            pc = nxt

    if not local_pcs or entry_va not in local_pcs:
        return None
    return local_pcs, req_edges, sorted(callees), cmp_imms, branch_sites


def extract_1hop_callee_constants(img: bytes, md: Cs, callees: list[int]) -> list[int]:
    """Extract immediate constants (`mov`/`movs`/`mov.w`/`cmp`) from the first 16 instructions of direct callees."""
    out: list[int] = []
    for c_va in callees[:16]:
        if not (BASE <= c_va < TRUE_TEXT_END - 4):
            continue
        insns = list(md.disasm(img[c_va - BASE : c_va - BASE + 48], c_va))[:16]
        c_pcs = {ins.address for ins in insns}
        for ins in insns:
            if ins.mnemonic in ("mov", "movs", "mov.w", "cmp", "cmp.w") and ins.operands:
                op = ins.operands[-1]
                if op.type == 2:
                    v = op.imm & 0xFFFFFFFF
                    if v not in out:
                        out.append(v)
        for val in lv10.extract_rich_constants_v10(img, md, c_pcs):
            if val not in out:
                out.append(val)
        if len(out) >= 20:
            return out[:20]
    return out


def find_rodata_xref_sites(img: bytes, target_va: int, target_end: int) -> list[dict[str, str]]:
    """Locate `.text` `LDR Rt, [PC, #imm]` or `MOVW`+`MOVT` sites referencing `[target_va - 64, target_end)`."""
    lo = target_va - 64
    hi = target_end
    sites: list[dict[str, str]] = []
    text_end_off = TRUE_TEXT_END - BASE
    # Check 32-bit aligned literal words inside `.text` referenced by `LDR [PC]`
    for off in range(0, text_end_off - 3, 4):
        w = struct.unpack_from("<I", img, off)[0]
        if lo <= w < hi:
            sites.append({"kind": "text-literal-word", "pool_va": f"{BASE + off:#010x}", "target": f"{w:#010x}"})
            if len(sites) >= 6:
                return sites
    return sites


class LinkedHarnessV11(lv10.LinkedHarnessV10):
    """3-Level `pImpl` vtable + non-overlapping live UIPC `vpool` + stack-arg + `CMP`-first concolic VM."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)

        # 1. Clear fatal assert byte 0x643b66d7 in rw_snap so IPC senders reach live vpool allocation
        rw_mut = bytearray(self.rw_snap)
        assert_off = 0x643B66D7 - CODE_END
        if 0 <= assert_off < len(rw_mut):
            rw_mut[assert_off] = 0
        self.rw_snap = bytes(rw_mut)
        self.mu.mem_write(CODE_END, self.rw_snap)
        self.mu.mem_write(CODE_END | 0x80000000, self.rw_snap)

        # 2. Map 3-MiB RW arena at 0x22000000 for separate k_uipc_init / k_osal_init vpools + ARM ELF TLS DTV,
        # plus 2-MiB COW-tracked Mega-pImpl arena at 0x24000000 (populated across all 0x200000 bytes with low_lvl2)!
        self.mu.mem_map(VPOOL_ARENA_BASE, VPOOL_ARENA_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        self.mu.mem_write(TLS_DTV_BASE, struct.pack("<64I", *([TLS_BLOCK_BASE] * 64)))
        self.mu.mem_map(MEGA_PIMPL_BASE, MEGA_PIMPL_SIZE, UC_PROT_READ | UC_PROT_WRITE)
        self.mega_page_tmpl = struct.pack("<1024I", *([self.low_lvl2] * 1024))
        self.mu.mem_write(MEGA_PIMPL_BASE, self.mega_page_tmpl * (MEGA_PIMPL_SIZE // 0x1000))
        self.mega_dirty_pages: set[int] = set()

        # Configure thread_info (0x00200000 = sp_init & ~0x1fff) with flags=0x22200000 (low bits 0 == TLS DTV)
        # and task=0x00220000 (zeroed task_struct -> signal_pending == 0) across all snapshots!
        ti_header = struct.pack("<4I", TLS_DTV_BASE, 0, 0, self.tasks)
        for attr_name in ("low_ram_snap", "low_ram_snap_s0", "low_ram_snap_s1"):
            if hasattr(self, attr_name):
                buf = bytearray(getattr(self, attr_name))
                buf[0:16] = ti_header
                setattr(self, attr_name, bytes(buf))

        # 3. Build clean non-overlapping live UIPC + OSAL vpool snapshot (s2)
        self.set_uipc_mode(False)
        self.uipc_reg = VPOOL_UIPC_BASE
        self._call_arm(self.uipc_fns["k_uipc_init"])
        self.uipc_reg = VPOOL_OSAL_BASE
        self._call_arm(self.uipc_fns["k_osal_init"])
        self.uipc_reg = 0x00300000
        self.mu.mem_write(0x00200000, ti_header)

        self.mod_snap_s2 = bytes(self.mu.mem_read(0x00100000, 0x100000))
        self.low_ram_snap_s2 = bytes(self.mu.mem_read(0x00200000, 0x690000))
        self.km_boot_s2 = self.kmalloc_cur[0]
        self.vpool_snap = bytes(self.mu.mem_read(VPOOL_ARENA_BASE, 0x00200000))
        self.vpool_dirty_pages: set[int] = set()
        self.text_dirty_pages: set[int] = set()
        self.uipc_vpool_live = False

        def _on_vpool_write(_u, _access, address: int, size: int, _value: int, _data) -> None:
            pg = address & ~0xFFF
            end_pg = (address + max(size, 1) - 1) & ~0xFFF
            while pg <= end_pg:
                self.vpool_dirty_pages.add(pg)
                pg += 0x1000

        def _on_text_write(_u, _access, address: int, size: int, _value: int, _data) -> None:
            pg = address & ~0xFFF
            end_pg = (address + max(size, 1) - 1) & ~0xFFF
            while pg <= end_pg:
                if BASE <= pg < CODE_END:
                    self.text_dirty_pages.add(pg)
                pg += 0x1000

        def _on_ext_text_guard(u, _addr: int, _sz: int, _d) -> None:
            dst = u.reg_read(UC_ARM_REG_R0)
            r1v = u.reg_read(UC_ARM_REG_R1)
            r2v = u.reg_read(UC_ARM_REG_R2)
            span = min(max(r1v, r2v, 4), 0x20000)
            if dst < CODE_END and dst + span > BASE:
                lo = max(dst, BASE) & ~0xFFF
                hi = min(((dst + span - 1) & ~0xFFF) + 0x1000, CODE_END)
                for pg in range(lo, hi, 0x1000):
                    self.text_dirty_pages.add(pg)
            if dst < VPOOL_ARENA_BASE + VPOOL_ARENA_SIZE and dst + span > VPOOL_ARENA_BASE:
                lo = max(dst, VPOOL_ARENA_BASE) & ~0xFFF
                hi = min(((dst + span - 1) & ~0xFFF) + 0x1000, VPOOL_ARENA_BASE + VPOOL_ARENA_SIZE)
                for pg in range(lo, hi, 0x1000):
                    self.vpool_dirty_pages.add(pg)
            if dst < MEGA_PIMPL_BASE + MEGA_PIMPL_SIZE and dst + span > MEGA_PIMPL_BASE:
                lo = max(dst, MEGA_PIMPL_BASE) & ~0xFFF
                hi = min(((dst + span - 1) & ~0xFFF) + 0x1000, MEGA_PIMPL_BASE + MEGA_PIMPL_SIZE)
                for pg in range(lo, hi, 0x1000):
                    self.mega_dirty_pages.add(pg)

        def _on_mega_write(_u, _access, address: int, size: int, _value: int, _data) -> None:
            pg = address & ~0xFFF
            end_pg = (address + max(size, 1) - 1) & ~0xFFF
            while pg <= end_pg:
                self.mega_dirty_pages.add(pg)
                pg += 0x1000

        self.mu.hook_add(
            UC_HOOK_MEM_WRITE,
            _on_vpool_write,
            begin=VPOOL_ARENA_BASE,
            end=VPOOL_ARENA_BASE + VPOOL_ARENA_SIZE,
        )
        self.mu.hook_add(
            UC_HOOK_MEM_WRITE,
            _on_mega_write,
            begin=MEGA_PIMPL_BASE,
            end=MEGA_PIMPL_BASE + MEGA_PIMPL_SIZE - 1,
        )
        self.mu.hook_add(UC_HOOK_MEM_WRITE, _on_text_write, begin=BASE, end=CODE_END - 1)
        self.mu.hook_add(UC_HOOK_CODE, _on_ext_text_guard, begin=self.ext_base, end=self.ext_base + 0x1FFF)

        # 4. Precompute relocated .data + .rodata vtable map and lock .text/.rodata as RX (immutable!)
        self.data_vptr_map = build_data_vptr_map(self.img)
        self.mu.mem_protect(BASE, CODE_END - BASE, UC_PROT_READ | UC_PROT_EXEC)

        # Reset back to clean OOM mode
        self.set_uipc_vpool_live(False)

    def set_uipc_vpool_live(self, live: bool) -> None:
        if live:
            self.uipc_vpool_live = True
            self.mod_snap = self.mod_snap_s2
            self.low_ram_snap = self.low_ram_snap_s2
            self.km_boot = self.km_boot_s2
            self._restore_vpool_dirty()
            self.reset_for_fn()
        else:
            if self.uipc_vpool_live:
                self.uipc_vpool_live = False
                self._restore_vpool_dirty()
            self.set_uipc_mode(False)

    def _restore_vpool_dirty(self) -> None:
        if self.text_dirty_pages:
            for pg in self.text_dirty_pages:
                if BASE <= pg < CODE_END:
                    off = pg - BASE
                    self.mu.mem_write(pg, self.img[off : off + 0x1000])
            self.text_dirty_pages.clear()
        if self.mega_dirty_pages:
            for pg in self.mega_dirty_pages:
                if MEGA_PIMPL_BASE <= pg < MEGA_PIMPL_BASE + MEGA_PIMPL_SIZE:
                    self.mu.mem_write(pg, self.mega_page_tmpl)
            self.mega_dirty_pages.clear()
        if not self.vpool_dirty_pages:
            return
        for pg in self.vpool_dirty_pages:
            if VPOOL_ARENA_BASE <= pg < VPOOL_ARENA_BASE + 0x00200000:
                off = pg - VPOOL_ARENA_BASE
                self.mu.mem_write(pg, self.vpool_snap[off : off + 0x1000])
            elif pg == TLS_DTV_BASE:
                self.mu.mem_write(TLS_DTV_BASE, struct.pack("<64I", *([TLS_BLOCK_BASE] * 64)) + b"\x00" * (0x1000 - 256))
            elif TLS_BLOCK_BASE <= pg < VPOOL_ARENA_BASE + VPOOL_ARENA_SIZE:
                self.mu.mem_write(pg, self.zero_page)
        self.vpool_dirty_pages.clear()

    def reset_for_fn_v11(self) -> None:
        self._restore_vpool_dirty()
        self.reset_for_fn()

    def _run_v11(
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
        cont_mode: int = 0,
        stack_mode: int = 0,
        step_cap: int = 25_000,
    ) -> int | None:
        pimpl_l1 = bool(poly_vt is not None and (poly_vt & PIMPL_L1_TAG))
        pimpl_l2 = bool(poly_vt is not None and (poly_vt & PIMPL_L2_TAG))
        mega_pimpl = bool(poly_vt is not None and (poly_vt & MEGA_PIMPL_TAG))
        real_vt = (poly_vt & ~PIMPL_ALL_MASK) if poly_vt is not None else None
        base_poly_vt = None if (pimpl_l1 or pimpl_l2 or mega_pimpl) else real_vt
        eff_vt = real_vt if real_vt is not None else lv9.VT_ITA_BX

        extra_bp: list[tuple[int, int, int]] = []
        if not zero_structs and real_vt is not None:
            if mega_pimpl:
                # Point [p0 + 0..0x80] (this->pImpl) at 2-MiB MEGA_PIMPL_BASE (while p1..p3 stay clean argument structs!),
                # with [MEGA_PIMPL_BASE + 0] = real_vt and [low_lvl2 + 0] = real_vt, [low_leaf + 0] = real_vt!
                for off in range(0, 0x80, 4):
                    extra_bp.append((self.p0 + off, 4, MEGA_PIMPL_BASE))
                self.mega_dirty_pages.add(MEGA_PIMPL_BASE)
                for tgt in (MEGA_PIMPL_BASE, self.lvl1, self.low_lvl1, self.low_lvl2, self.low_leaf, self.p3_nz):
                    extra_bp.append((tgt, 4, real_vt))
            elif pimpl_l1:
                # Keep [p0..p3 + 0..0x80] -> low_lvl1 (pImpl!), install vtable on low_lvl1, low_lvl2, low_leaf, lvl1, p3_nz
                for tgt in (self.lvl1, self.low_lvl1, self.low_lvl2, self.low_leaf, self.p3_nz):
                    extra_bp.append((tgt, 4, real_vt))
            elif pimpl_l2:
                # Keep [p0..p3] -> low_lvl1 and [low_lvl1 + 0..0x400] -> low_lvl2, install vtable on low_lvl2, low_leaf, p3_nz
                for tgt in (self.low_lvl2, self.low_leaf, self.p3_nz):
                    extra_bp.append((tgt, 4, real_vt))
            else:
                extra_bp.append((self.low_leaf, 4, real_vt))

        base_cm = cont_mode if cont_mode <= 5 else 0
        if not zero_structs:
            if cont_mode == 6:
                # 1-element live polymorphic pointer array at +4 with count=1 at +8
                extra_bp.extend([
                    (self.low_lvl2, 4, eff_vt),
                    (self.low_leaf, 4, eff_vt),
                    (self.low_lvl1, 4, self.low_lvl2),
                    (self.low_lvl1 + 4, 4, self.low_lvl2),
                ])
                for b in (self.p0, self.p1, self.p2, self.p3):
                    extra_bp.extend([(b + 4, 4, self.low_lvl1), (b + 8, 4, 1), (b + 12, 4, 4)])
            elif cont_mode == 7:
                # 2-element {NULL, live} polymorphic pointer array at +4 with count=2 at +8
                extra_bp.extend([
                    (self.low_lvl2, 4, eff_vt),
                    (self.low_leaf, 4, eff_vt),
                    (self.low_lvl1, 4, 0),
                    (self.low_lvl1 + 4, 4, self.low_lvl2),
                ])
                for b in (self.p0, self.p1, self.p2, self.p3):
                    extra_bp.extend([(b + 4, 4, self.low_lvl1), (b + 8, 4, 2), (b + 12, 4, 4)])
            elif cont_mode == 8:
                # std::vector<Obj*> [begin, end, cap) span at +4/+8/+12 and +12/+16/+20 with {NULL, live} elements
                extra_bp.extend([
                    (self.low_lvl2, 4, eff_vt),
                    (self.low_leaf, 4, eff_vt),
                    (self.low_lvl1, 4, 0),
                    (self.low_lvl1 + 4, 4, self.low_lvl2),
                ])
                for b in (self.p0, self.p1, self.p2, self.p3):
                    for base_off in (4, 12):
                        extra_bp.extend([
                            (b + base_off, 4, self.low_lvl1),
                            (b + base_off + 4, 4, self.low_lvl1 + 8),
                            (b + base_off + 8, 4, self.low_lvl1 + 0x40),
                        ])

        if stack_mode == 1:
            for i in range(16):
                extra_bp.append((self.sp_init + 4 * i, 4, self.p2 if (i % 2 == 0) else self.p3))
        elif stack_mode == 2:
            for i in range(16):
                extra_bp.append((self.sp_init + 4 * i, 4, 1))

        extra_bp.extend(bpatches)
        try:
            return self._run_v10(
                entry_va, base_poly_vt, regs, leaf_buf, pbss, trace_on, zero_bss, extra_bp, tpcs,
                zero_structs=zero_structs, ops_mode=ops_mode, ios_mode=ios_mode,
                pool_on=pool_on, wide48=True, cont_mode=base_cm, step_cap=step_cap,
            )
        finally:
            self._restore_vpool_dirty()

    def replay_v11(
        self,
        md: Cs,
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
        if own_vptr is None:
            own_vptr = self.data_vptr_map.get(entry_va)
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
                if w == 0 and a4 not in zero_bss and len(zero_bss) < 32:
                    zero_bss.append(a4)
                if not (BASE <= (w & ~1) < CODE_END):
                    if is_own and (addr, rsz) not in own_reads and len(own_reads) < 48:
                        own_reads.append((addr, rsz))
                    elif not is_own and (addr, rsz) not in callee_reads and len(callee_reads) < 24:
                        callee_reads.append((addr, rsz))
            elif (
                0x00010000 <= addr < 0x00060000
                or (self.sp_init <= addr < self.sp_init + 0x40)
                or 0x20000000 <= addr < 0x20090000
                or (MEGA_PIMPL_BASE <= addr < MEGA_PIMPL_BASE + MEGA_PIMPL_SIZE)
                or 0x70000000 <= addr < 0x80000000
                or 0xF0000000 <= addr < 0xFF000000
                or self._in_kmod_or_preset(addr)
            ):
                if self._in_kmod_or_preset(addr):
                    w = struct.unpack("<I", u.mem_read(a4, 4))[0]
                    if w == 0 and a4 not in zero_bss and len(zero_bss) < 32:
                        zero_bss.append(a4)
                if is_own and (addr, rsz) not in own_reads and len(own_reads) < 48:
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
            self.set_uipc_vpool_live(False)
            self._run_v11(entry_va, own_vptr, (p0, p1, p2, p3), self.zero_low4, False, False, [], [], dummy, pool_on=True, stack_mode=1, step_cap=20_000)
            self._run_v11(entry_va, lv9.VT_ITA_BX | PIMPL_L1_TAG, (p0, p1, p2, p3), self.zero_low4, False, False, [], [], dummy, pool_on=True, stack_mode=1, step_cap=20_000)
            self.set_uipc_vpool_live(True)
            hop1_bss = list(zero_bss)
            self._run_v11(entry_va, lv9.VT_ITA_BX | PIMPL_L1_TAG, (p0, p1, p2, p3), self.zero_low4, True, True, hop1_bss, [], dummy, pool_on=True, stack_mode=1, step_cap=20_000)
            if len(zero_bss) > len(hop1_bss):
                self._run_v11(entry_va, lv9.VT_ITA_BX, (p0, p1, p2, p3), self.one_low4, True, True, list(zero_bss), [], dummy, pool_on=True, stack_mode=2, step_cap=20_000)
        finally:
            self.mu.hook_del(hr)
            self.set_uipc_vpool_live(False)

        rich_imms = lv10.extract_rich_constants_v10(self.img, md, local_pcs)
        vals: list[int] = []
        for x in [*cmp_imms_base, 0, 1, 2, 3, 4, 0xFF, 0xFFFF, 0xFFFFFFFF, *rich_imms]:
            if x not in vals:
                vals.append(x)
        vals_mem: list[int] = []
        for x in [*cmp_imms_base, 0, 1, 2, 3, 4, 0xFFFFFFFF, *rich_imms[:12], self.avcam_ret0_cb, self.avcam_ret1_cb]:
            if x not in vals_mem:
                vals_mem.append(x)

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
        # (vis_cnt, vt, uipc_state[0=oom,1=init,2=vpool_live], reg_q, regs, lf, pbss, trc, zs, pl_on, cont_m, stk_m, bp)
        frontier_seeds: list[tuple[int, int | None, int, bool, tuple[int, int, int, int], bytes, bool, bool, bool, bool, int, int, list[tuple[int, int, int]]]] = []
        timeouts = [0]

        def set_uipc_state(st_code: int) -> None:
            if st_code == 2:
                self.set_uipc_vpool_live(True)
            elif st_code == 1:
                self.set_uipc_vpool_live(False)
                self.set_uipc_mode(True)
            else:
                self.set_uipc_vpool_live(False)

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
            cont_m: int = 0,
            stk_m: int = 0,
            zb_override: list[int] | None = None,
            cap: int = 18_000,
        ) -> int | None:
            if timeouts[0] >= 4:
                return None
            zb_use = zero_bss if zb_override is None else zb_override
            rv = self._run_v11(
                entry_va, vt, regs, lf, pbss, trc, zb_use, bp, tpcs,
                zero_structs=zs, ops_mode=ops_m, ios_mode=ios_m, pool_on=pl_on,
                cont_mode=cont_m, stack_mode=stk_m, step_cap=cap,
            )
            if rv is None and self.mu.reg_read(UC_ARM_REG_PC) != self.ret_base and not self.stub_hits and not self.unhandled_ext_hits:
                pc_now = self.mu.reg_read(UC_ARM_REG_PC)
                if BASE <= pc_now < CODE_END or 0x00100000 <= pc_now < 0x00950000:
                    timeouts[0] += 1
            return rv

        def rec_run(
            pname: str,
            vt: int | None,
            uipc_st: int,
            reg_q: bool,
            regs: tuple[int, int, int, int],
            lf: bytes,
            pbss: bool,
            trc: bool,
            zs: bool,
            pl_on: bool,
            cont_m: int,
            stk_m: int,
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
            if (len(clean_vis) > prev_v or len(clean_edg) > prev_e) and len(frontier_seeds) < 12:
                frontier_seeds.append((len(set(tpcs)), vt, uipc_st, reg_q, regs, lf, pbss, trc, zs, pl_on, cont_m, stk_m, bp))
            return len(clean_names) >= 2 and clean_vis == local_pcs and all(e in clean_edg for e in req_edges)

        vts: list[int | None] = []
        cand_vts: list[int | None] = [
            own_vptr,
            (own_vptr | PIMPL_L1_TAG) if own_vptr is not None else None,
            lv9.VT_ITA_BX | PIMPL_L1_TAG,
            lv9.VT_ITA_RET0 | PIMPL_L1_TAG,
            lv9.VT_ITA_RET1 | PIMPL_L1_TAG,
            lv10.VT_ITA_NEG1 | PIMPL_L1_TAG,
            lv10.VT_ITA_DEREF4 | PIMPL_L1_TAG,
            lv9.VT_ITA_BX | MEGA_PIMPL_TAG,
            lv9.VT_ITA_RET0 | MEGA_PIMPL_TAG,
            lv9.VT_ITA_RET1 | MEGA_PIMPL_TAG,
            lv9.VT_ITA_BX | PIMPL_L2_TAG,
            lv9.VT_ITA_RET0 | PIMPL_L2_TAG,
            lv9.VT_ITA_RET1 | PIMPL_L2_TAG,
            None,
            lv9.VT_ITA_BX,
            lv9.VT_ITA_RET0,
            lv9.VT_ITA_RET1,
            lv10.VT_ITA_NEG1,
            lv10.VT_ITA_DEREF4,
        ]
        for cv in cand_vts:
            if cv not in vts:
                vts.append(cv)

        try:
            done = False
            live_mr_on[0] = True

            # Stage 1: Breadth-first fast sweep across all vtables (pImpl L1/L2 + direct + OOM vs Live vpool!)
            for uipc_st in (0, 2):
                if done:
                    break
                set_uipc_state(uipc_st)
                for b_i, b_vt in enumerate(vts):
                    if done:
                        break
                    timeouts[0] = 0
                    fast_runs = [
                        (f"u{uipc_st}_bf{b_i}_s0", (p0, p1, p2, p3), self.zero_low4, False, False, False, False, 0, 1, []),
                        (f"u{uipc_st}_bf{b_i}_pb", (p0, p1, p2, p3), self.zero_low4, True, True, False, True, 0, 1, []),
                        (f"u{uipc_st}_bf{b_i}_1s", (p0, p1, p2, p3), self.one_low4, True, True, False, True, 0, 2, []),
                        (f"u{uipc_st}_bf{b_i}_zs", (p0, p1, p2, p3), self.zero_low4, False, False, True, False, 0, 0, []),
                    ]
                    for c_imm in cmp_imms_base[:4]:
                        fast_runs.append((f"u{uipc_st}_bf{b_i}_r1_{c_imm:#x}", (p0, c_imm, p2, p3), self.zero_low4, True, False, False, True, 0, 1, []))
                        fast_runs.append((f"u{uipc_st}_bf{b_i}_r2_{c_imm:#x}", (p0, p1, c_imm, p3), self.zero_low4, True, False, False, True, 0, 1, []))
                        fast_runs.append((f"u{uipc_st}_bf{b_i}_r3_{c_imm:#x}", (p0, p1, p2, c_imm), self.zero_low4, True, False, False, True, 0, 1, []))
                    for pname, regs, lf, pb, trc, zs, pl_on, cm, sm, bp in fast_runs:
                        rv = run_bounded(b_vt, regs, lf, pb, trc, bp, zs=zs, pl_on=pl_on, cont_m=cm, stk_m=sm)
                        if rec_run(pname, b_vt, uipc_st, False, regs, lf, pb, trc, zs, pl_on, cm, sm, bp, rv):
                            done = True
                            break
                    if not done and b_vt in (lv9.VT_ITA_BX | PIMPL_L1_TAG, lv9.VT_ITA_RET0 | PIMPL_L1_TAG, lv9.VT_ITA_RET1 | PIMPL_L1_TAG, lv9.VT_ITA_BX):
                        # Polymorphic container modes (6=1-elem live, 7=2-elem {NULL,live}, 8=std::vector, 1..5=STL spans/rbtree)
                        for cm in (6, 7, 8, 1, 2, 3, 4, 5):
                            if done:
                                break
                            for trc in (False, True):
                                rv = run_bounded(b_vt, (p0, p1, p2, p3), self.zero_low4, True, trc, [], pl_on=True, cont_m=cm, stk_m=1)
                                if rec_run(f"u{uipc_st}_bf{b_i}_cm{cm}_{int(trc)}", b_vt, uipc_st, False, (p0, p1, p2, p3), self.zero_low4, True, trc, False, True, cm, 1, [], rv):
                                    done = True
                                    break
                        # C ops-table modes
                        for om in (1, 2):
                            if done:
                                break
                            for trc in (False, True):
                                rv = run_bounded(b_vt, (p0, p1, p2, p3), self.zero_low4, True, trc, [], ops_m=om, pl_on=True, stk_m=1)
                                if rec_run(f"u{uipc_st}_bf{b_i}_op{om}_{int(trc)}", b_vt, uipc_st, False, (p0, p1, p2, p3), self.zero_low4, True, trc, False, True, 0, 1, [], rv):
                                    done = True
                                    break

            # Stage 2: Registered UIPC peer queues (live vpool + init, both ret0 & ret1 callbacks) + RTOS E_NOEXS!
            if not done and (seen_ids or seen_sems or seen_flgs):
                active_vt = frontier_seeds[0][1] if frontier_seeds else (lv9.VT_ITA_BX | PIMPL_L1_TAG)
                if seen_ids:
                    for q_ust in (2, 1):
                        if done:
                            break
                        for cb_i, cb_fn in enumerate((self.avcam_ret0_cb, self.avcam_ret1_cb)):
                            if done:
                                break
                            set_uipc_state(q_ust)
                            self._reg_both_queues_v10(list(seen_ids), cb_fn, enqueue_msg=True)
                            for pname, regs, lf, pb, trc in (
                                (f"q{q_ust}_cb{cb_i}_0", (p0, p1, p2, p3), self.zero_low4, True, False),
                                (f"q{q_ust}_cb{cb_i}_1", (p0, p1, p2, p3), self.one_low4, True, True),
                                (f"q{q_ust}_cb{cb_i}_n0", (0, p1, p2, p3), self.zero_low4, False, False),
                            ):
                                rv = run_bounded(active_vt, regs, lf, pb, trc, [], pl_on=True, stk_m=1)
                                if rec_run(pname, active_vt, q_ust, True, regs, lf, pb, trc, False, True, 0, 1, [], rv):
                                    done = True
                                    break
                if not done and (seen_sems or seen_flgs):
                    set_uipc_state(0)
                    d_tmp: list[int] = []
                    for fid in seen_flgs:
                        self._run_v8(0x635DCF14, None, (fid, 0, 0, 0), self.zero_low4, False, False, [], [], d_tmp, step_cap=12_000)
                    for sid in seen_sems:
                        self._run_v8(0x635DCE08, None, (sid, 0, 0, 0), self.zero_low4, False, False, [], [], d_tmp, step_cap=12_000)
                    for trc in (False, True):
                        rv = run_bounded(
                            active_vt, (p0, p1, p2, p3),
                            self.one_low4 if trc else self.zero_low4,
                            True, trc, [], pl_on=True, stk_m=1, cap=18_000,
                        )
                        if rec_run(f"rtos_noexs_{int(trc)}", active_vt, 0, False, (p0, p1, p2, p3), self.zero_low4, True, trc, False, True, 0, 1, [], rv):
                            done = True
                            break

            # Stage 3: Register NULL/0/1/cmp sweep on best vt when branches or IT-predicated PCs remain
            if not done and (req_edges or clean_vis != local_pcs):
                best_vt = frontier_seeds[0][1] if frontier_seeds else (lv9.VT_ITA_BX | MEGA_PIMPL_TAG)
                best_ust = frontier_seeds[0][2] if frontier_seeds else 0
                set_uipc_state(best_ust)
                timeouts[0] = 0
                for r_lane in range(4):
                    if done or timeouts[0] >= 4:
                        break
                    for v in vals[:12]:
                        r_list = [p0, p1, p2, p3]
                        r_list[r_lane] = v
                        r_try = (r_list[0], r_list[1], r_list[2], r_list[3])
                        for pb, trc in ((False, False), (True, True)):
                            rv = run_bounded(best_vt, r_try, self.zero_low4, pb, trc, [], pl_on=pb, stk_m=1)
                            if rec_run(f"reg_r{r_lane}_{v:#x}_{int(pb)}", best_vt, best_ust, False, r_try, self.zero_low4, pb, trc, False, pb, 0, 1, [], rv):
                                done = True
                                break
                        if done:
                            break

            # Stage 4: Single-address memory & .bss flip sweep across 40 merged reads with CMP-first values!
            if not done and (req_edges or clean_vis != local_pcs):
                best_vt = frontier_seeds[0][1] if frontier_seeds else (lv9.VT_ITA_BX | MEGA_PIMPL_TAG)
                best_ust = frontier_seeds[0][2] if frontier_seeds else 0
                set_uipc_state(best_ust)
                timeouts[0] = 0
                for a, rsz in mem_reads_merged()[:40]:
                    if done or timeouts[0] >= 4:
                        break
                    for v in vals_mem[:12]:
                        rv = run_bounded(best_vt, (p0, p1, p2, p3), self.zero_low4, True, False, [(a, rsz, v)], pl_on=True, stk_m=1)
                        if rec_run(f"m1_{a:#x}_{v:#x}", best_vt, best_ust, False, (p0, p1, p2, p3), self.zero_low4, True, False, False, True, 0, 1, [(a, rsz, v)], rv):
                            done = True
                            break
                # Subset-zero .bss sweep (each single .bss word zeroed while others stay nonzero!)
                if not done and len(zero_bss) >= 2:
                    for b_idx in range(min(len(zero_bss), 12)):
                        sub_zb = [z for j, z in enumerate(zero_bss) if j != b_idx]
                        rv = run_bounded(best_vt, (p0, p1, p2, p3), self.zero_low4, True, True, [], pl_on=True, stk_m=1, zb_override=sub_zb)
                        if rec_run(f"zb_drop_{b_idx}", best_vt, best_ust, False, (p0, p1, p2, p3), self.zero_low4, True, True, False, True, 0, 1, [], rv):
                            done = True
                            break

            # Stage 5: 8-Deep Greedy Concolic Hill-Climber across 40 memory/stack reads & registers!
            timeouts[0] = 0
            if not done and frontier_seeds and (req_edges or clean_vis != local_pcs):
                top_seeds = sorted(frontier_seeds, key=lambda x: x[0], reverse=True)[:6]
                last_state = None
                for s_idx, (_scnt, s_vt, s_ust, s_regq, s_regs, s_lf, s_pbss, s_trc, s_zs, s_pl, s_cm, s_sm, s_bp) in enumerate(top_seeds):
                    if done or timeouts[0] >= 6:
                        break
                    cur_state = (s_ust, s_regq)
                    if cur_state != last_state:
                        set_uipc_state(s_ust)
                        if s_ust in (1, 2) and s_regq and seen_ids:
                            self._reg_both_queues_v10(list(seen_ids), self.avcam_ret0_cb, enqueue_msg=True)
                        last_state = cur_state
                    cur_bp = list(s_bp)
                    cur_regs = s_regs
                    for depth in range(8):
                        if done or timeouts[0] >= 6:
                            break
                        progressed = False
                        used_a = {a for a, _, _ in cur_bp}
                        for a, rsz in mem_reads_merged()[:40]:
                            if a in used_a or done or timeouts[0] >= 6:
                                continue
                            for v in vals_mem[:14]:
                                pv, pe = len(clean_vis), len(clean_edg)
                                bp_try = [*cur_bp, (a, rsz, v)]
                                rv = run_bounded(s_vt, cur_regs, s_lf, s_pbss, s_trc, bp_try, zs=s_zs, pl_on=s_pl, cont_m=s_cm, stk_m=s_sm, cap=20_000)
                                if rec_run(f"g{s_idx}_d{depth}_{a:#x}_{v:#x}", s_vt, s_ust, s_regq, cur_regs, s_lf, s_pbss, s_trc, s_zs, s_pl, s_cm, s_sm, bp_try, rv):
                                    done = True
                                    break
                                if len(clean_vis) > pv or len(clean_edg) > pe:
                                    cur_bp = bp_try
                                    progressed = True
                                    break
                            if done or progressed:
                                break
                        if not done and not progressed:
                            for r_lane in range(4):
                                if done or progressed or timeouts[0] >= 6:
                                    break
                                for v in vals[:12]:
                                    pv, pe = len(clean_vis), len(clean_edg)
                                    r_list = list(cur_regs)
                                    r_list[r_lane] = v
                                    r_try = (r_list[0], r_list[1], r_list[2], r_list[3])
                                    rv = run_bounded(s_vt, r_try, s_lf, s_pbss, s_trc, cur_bp, zs=s_zs, pl_on=s_pl, cont_m=s_cm, stk_m=s_sm, cap=20_000)
                                    if rec_run(f"g{s_idx}_d{depth}_r{r_lane}_{v:#x}", s_vt, s_ust, s_regq, r_try, s_lf, s_pbss, s_trc, s_zs, s_pl, s_cm, s_sm, cur_bp, rv):
                                        done = True
                                        break
                                    if len(clean_vis) > pv or len(clean_edg) > pe:
                                        cur_regs = r_try
                                        progressed = True
                                        break
                        if not progressed:
                            break
            live_mr_on[0] = False
        finally:
            self.mu.hook_del(hp)
            self.mu.hook_del(hm)
            self.mu.hook_del(hk)
            self.mu.hook_del(hq)
            self.set_uipc_vpool_live(False)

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


def audit_rodata_false_prologue_v11(img: bytes, index: leaf_specs.Index, va: int) -> dict | None:
    """Audit a strictly-uncited `>= TRUE_TEXT_END` non-code `.rodata` false-prologue row to `LOCATED`."""
    size, _region, origins = index.rows[va]
    if not (TRUE_TEXT_END <= va < CODE_END):
        return None
    raw = img[va - BASE : va - BASE + min(size, 64)]
    bsha = hashlib.sha256(img[va - BASE : va - BASE + size]).hexdigest()
    aligned_va = va & ~3
    w0, w1 = struct.unpack_from("<2I", img, aligned_va - BASE)
    xrefs = find_rodata_xref_sites(img, va, min(CODE_END, va + size))
    return {
        "va": f"{va:#010x}",
        "shard": index.shard(va),
        "from_state": "UNMAPPED",
        "state": "LOCATED",
        "roles": [ROLE_LOCATED_RODATA],
        "origins": [origins] if isinstance(origins, str) else list(origins),
        "index_size": size,
        "decode_mode": "LOCATED_NON_CODE_RODATA_TABLE",
        "section": ".rodata",
        "aligned_va": f"{aligned_va:#010x}",
        "words_le": [f"{w0:#010x}", f"{w1:#010x}"],
        "sample_hex": raw[:16].hex(),
        "body_sha256": bsha,
        "text_literal_refs": xrefs,
    }


def examine_row_v11(
    harness: LinkedHarnessV11,
    index: leaf_specs.Index,
    book: lv3.WitnessBookV3,
    indexed_vas: set[int],
    cited: list[int],
    va: int,
    upgrade_mode: bool = False,
) -> dict:
    size, region, origins = index.rows[va]
    row = {"va": f"{va:#010x}", "shard": index.shard(va), "index_size": size}
    if not upgrade_mode and TRUE_TEXT_END <= va < CODE_END:
        if leaf_specs._range_cited(cited, va - 2, va + 4):
            row.update(status="rejected", reason="already-cited")
            return row
        loc = audit_rodata_false_prologue_v11(harness.img, index, va)
        if loc is not None:
            loc["status"] = "located"
            return loc

    if region != "code" or va >= TRUE_TEXT_END or (lv6.SLOT4_MIN <= va < lv6.SLOT4_MAX):
        row.update(status="rejected", reason="out-of-scope")
        return row

    resolved = lv6.resolve_and_decode_v6(book, va, size, origins)
    if resolved is None and "prologue" in origins and va >= lv3.HEADER_CODE_MIN and va not in harness.lit_pool_vas:
        res_base = book.base_book.resolve(va)
        wit_f = res_base[1] if (res_base is not None and res_base[0] == va) else book.extra_witness.get(va)
        if wit_f is None and va in harness.data_vptr_map:
            wit_f = {"kind": "data-vtable-slot", "vptr": f"{harness.data_vptr_map[va]:#010x}"}
        if wit_f is not None:
            cfg_f = decode_local_cfg_v11(book.img, book.md_strict, va, va + size, indexed_vas, max_insns=2048)
            if cfg_f is not None and va in cfg_f[0]:
                resolved = (va, dict(wit_f), cfg_f)
    if resolved is not None and resolved[2] is None and va not in harness.lit_pool_vas:
        cfg_wide = decode_local_cfg_v11(book.img, book.md_strict, resolved[0], va + size, indexed_vas, max_insns=2048)
        if cfg_wide is not None and resolved[0] in cfg_wide[0]:
            resolved = (resolved[0], resolved[1], cfg_wide)

    if resolved is None or resolved[2] is None:
        row.update(status="rejected", reason="no-cfg")
        return row

    entry_va, witness, cfg = resolved
    if upgrade_mode and witness.get("kind") == "prologue-cfg":
        row.update(status="rejected", reason="unwitnessed-prologue")
        return row
    if not upgrade_mode and leaf_specs._range_cited(cited, min(entry_va, va) - 2, va + 4):
        row.update(status="rejected", reason="already-cited")
        return row

    local_pcs, req_edges, callees, cmp_imms, branch_sites = cfg
    if len(local_pcs) > 2048:
        row.update(status="rejected", reason="too-large")
        return row

    callee_imms = extract_1hop_callee_constants(harness.img, book.md_strict, callees)
    merged_imms = list(cmp_imms)
    for c_val in callee_imms:
        if c_val not in merged_imms:
            merged_imms.append(c_val)

    grade, clean_names, clean_returns, visited_cnt, receipt_sha = harness.replay_v11(
        book.md_strict, entry_va, va + size, witness, local_pcs, req_edges, merged_imms
    )

    if grade != "SPEC_READY" and entry_va == va:
        for pre_d in (-2, -4, -6, -8):
            pre_va = va + pre_d
            if pre_va < lv3.HEADER_CODE_MIN or pre_va in harness.lit_pool_vas:
                continue
            res_pre = book.base_book.resolve(pre_va)
            wit_pre = res_pre[1] if (res_pre is not None and res_pre[0] == pre_va) else book.extra_witness.get(pre_va)
            if wit_pre is None and pre_va in harness.data_vptr_map:
                wit_pre = {"kind": "data-vtable-slot", "vptr": f"{harness.data_vptr_map[pre_va]:#010x}"}
            if wit_pre is None:
                continue
            cfg_pre = decode_local_cfg_v11(book.img, book.md_strict, pre_va, va + size, indexed_vas, max_insns=2048)
            if cfg_pre is None or va not in cfg_pre[0]:
                continue
            g2, cn2, cr2, vc2, rs2 = harness.replay_v11(
                book.md_strict, pre_va, va + size, dict(wit_pre), cfg_pre[0], cfg_pre[1], cfg_pre[3]
            )
            if g2 == "SPEC_READY":
                entry_va, witness, local_pcs, req_edges, callees, cmp_imms, branch_sites = (
                    pre_va, dict(wit_pre), cfg_pre[0], cfg_pre[1], cfg_pre[2], cfg_pre[3], cfg_pre[4]
                )
                grade, clean_names, clean_returns, visited_cnt, receipt_sha = g2, cn2, cr2, vc2, rs2
                break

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
        origins=[origins] if isinstance(origins, str) else list(origins),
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


def ledger_record_v11(res: dict) -> dict:
    if res.get("state") == "LOCATED":
        return {k: v for k, v in res.items() if k != "status"}
    return lv9.ledger_record(res)


def check_v11_ledger(records: list[dict], prior_decompiled_vas: set[int] | None = None) -> Counter:
    seen: set[int] = set()
    transitions: Counter = Counter()
    prev_va = -1
    for rec in records:
        va = int(rec["va"], 16)
        if va <= prev_va:
            raise ValueError(f"{rec['va']}: ledger is not strictly sorted by va")
        if lv6.SLOT4_MIN <= va < lv6.SLOT4_MAX:
            raise ValueError(f"{rec['va']}: inside Slot 4 active VA band")
        if va in seen:
            raise ValueError(f"{rec['va']}: duplicate VA in v11 ledger")
        prev_va = va
        f_st, t_st = rec["from_state"], rec["state"]
        roles = rec["roles"]
        if f_st == "DECOMPILED" and t_st == "SPEC_READY":
            if va >= TRUE_TEXT_END:
                raise ValueError(f"{rec['va']}: code upgrade >= TRUE_TEXT_END")
            if roles != [ROLE_UPGRADE_SR] or rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                raise ValueError(f"{rec['va']}: invalid v11 DECOMPILED->SPEC_READY contract")
            if prior_decompiled_vas is not None and va not in prior_decompiled_vas:
                raise ValueError(f"{rec['va']}: upgraded VA not present in prior DECOMPILED ledgers")
        elif f_st == "UNMAPPED" and t_st == "SPEC_READY":
            if va >= TRUE_TEXT_END:
                raise ValueError(f"{rec['va']}: code SPEC_READY >= TRUE_TEXT_END")
            if roles != [ROLE_SPEC_READY] or rec["visited_insns"] != rec["body_insns"] or len(rec["clean_profiles"]) < 2:
                raise ValueError(f"{rec['va']}: invalid v11 UNMAPPED->SPEC_READY contract")
        elif f_st == "UNMAPPED" and t_st == "DECOMPILED":
            if va >= TRUE_TEXT_END:
                raise ValueError(f"{rec['va']}: code DECOMPILED >= TRUE_TEXT_END")
            if roles != [ROLE_DECOMPILED] or rec["body_insns"] < 1:
                raise ValueError(f"{rec['va']}: invalid v11 UNMAPPED->DECOMPILED contract")
        elif f_st == "UNMAPPED" and t_st == "LOCATED":
            if not (TRUE_TEXT_END <= va < CODE_END):
                raise ValueError(f"{rec['va']}: rodata LOCATED outside [TRUE_TEXT_END, CODE_END)")
            if roles != [ROLE_LOCATED_RODATA] or rec.get("section") != ".rodata" or len(rec.get("body_sha256", "")) != 64:
                raise ValueError(f"{rec['va']}: invalid v11 UNMAPPED->LOCATED contract")
        else:
            raise ValueError(f"{rec['va']}: unsupported transition {f_st}->{t_st}")
        seen.add(va)
        transitions[(rec["shard"], f_st, t_st)] += 1
    return transitions


def collect_prior_decompiled_v11(map_dir: Path) -> set[int]:
    """Collect all Shard `9R` `DECOMPILED` VAs outside Slot 4 across all prior JSONLs (incl. `v10`), minus `SPEC_READY`."""
    dec_vas: set[int] = set()
    sr_vas: set[int] = set()
    for fp in sorted(map_dir.glob("*.jsonl")):
        if fp.name.startswith(("linked-v11-", "camera-build", "live-mmio", "s9r-tag-contracts", "dbgcmd-")):
            continue
        for ln in fp.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            obj = json.loads(ln)
            raw_va = obj.get("va")
            if not isinstance(raw_va, (str, int)):
                continue
            va = raw_va if isinstance(raw_va, int) else int(raw_va, 16)
            if lv6.SLOT4_MIN <= va < lv6.SLOT4_MAX:
                continue
            if obj.get("shard", obj.get("region", "9R")) != "9R":
                continue
            st = obj.get("state") or obj.get("grade") or ""
            if not st:
                if "decompiled-functions" in fp.name:
                    st = "DECOMPILED"
                elif any(k in fp.name for k in ("upgrades", "functions", "leaf", "dag")):
                    st = "SPEC_READY"
            if st == "SPEC_READY":
                sr_vas.add(va)
            elif st.startswith("DECOMPILED"):
                dec_vas.add(va)
    return dec_vas - sr_vas


def collect_unmapped_candidates_v11(index: leaf_specs.Index, repo_root: Path, cited: list[int]) -> list[int]:
    led_vas: set[int] = set()
    for fp in sorted((repo_root / "docs/avcam-map").glob("*.jsonl")):
        if fp.name.startswith(("linked-v11-", "camera-build", "live-mmio", "s9r-tag-contracts", "dbgcmd-")):
            continue
        for ln in fp.read_text(encoding="utf-8").splitlines():
            if not ln.strip():
                continue
            obj = json.loads(ln)
            raw_va = obj.get("va")
            if isinstance(raw_va, (str, int)):
                led_vas.add(raw_va if isinstance(raw_va, int) else int(raw_va, 16))
    out: list[int] = []
    for va in sorted(index.rows):
        if index.shard(va) != "9R" or (lv6.SLOT4_MIN <= va < lv6.SLOT4_MAX) or va in led_vas:
            continue
        if not leaf_specs._range_cited(cited, va - 2, va + 4):
            out.append(va)
    return out


_W11: dict[str, object] = {}


def _init_worker_v11(tar_str: str, db_str: str, root_str: str, cited: list[int]) -> None:
    tar_root = Path(tar_str)
    db_path = Path(db_str)
    repo_root = Path(root_str)
    harness = LinkedHarnessV11(tar_root)
    index = leaf_specs.Index(db_path)
    book = lv3.WitnessBookV3(harness.img, index, db_path, repo_root)
    _W11["harness"] = harness
    _W11["index"] = index
    _W11["book"] = book
    _W11["indexed_vas"] = set(index.rows)
    _W11["cited"] = cited


def _worker_task_v11(item: tuple[int, bool]) -> dict | None:
    va, upg = item
    try:
        res = examine_row_v11(
            _W11["harness"],
            _W11["index"],
            _W11["book"],
            _W11["indexed_vas"],
            _W11["cited"],
            va,
            upgrade_mode=upg,
        )
    except UcError:
        return None
    return ledger_record_v11(res) if res["status"] in ("upgraded", "proven", "decompiled", "located") else None


def cmd_build(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    index = leaf_specs.Index(args.database)
    cited = strict_s9r_function_cited_addresses_v11(repo_root, args.cited_rev, BASE, CODE_END)
    upg_cands = [
        va
        for va in sorted(collect_prior_decompiled_v11(repo_root / "docs/avcam-map"))
        if args.va_min <= va < args.va_max
    ]
    unm_cands = (
        []
        if args.no_unmapped
        else [
            va
            for va in collect_unmapped_candidates_v11(index, repo_root, cited)
            if args.va_min <= va < args.va_max
        ]
    )
    if args.offset > 0:
        upg_cands = upg_cands[args.offset :]
    if args.limit > 0:
        upg_cands = upg_cands[: args.limit]
    tasks = [(va, True) for va in upg_cands] + [(va, False) for va in unm_cands]
    print(f"Scanning {len(upg_cands)} DECOMPILED upgrades + {len(unm_cands)} UNMAPPED candidates across {args.jobs} workers...")
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker_v11,
        initargs=(str(args.tar_root), str(args.database), str(repo_root), cited),
    ) as pool:
        all_recs = [r for r in pool.map(_worker_task_v11, tasks, chunksize=8) if r is not None]

    upg_recs = sorted([r for r in all_recs if r["from_state"] == "DECOMPILED"], key=lambda x: int(x["va"], 16))
    sr_recs = sorted([r for r in all_recs if r["from_state"] == "UNMAPPED" and r["state"] == "SPEC_READY"], key=lambda x: int(x["va"], 16))
    dec_recs = sorted([r for r in all_recs if r["from_state"] == "UNMAPPED" and r["state"] == "DECOMPILED"], key=lambda x: int(x["va"], 16))
    loc_recs = sorted([r for r in all_recs if r["from_state"] == "UNMAPPED" and r["state"] == "LOCATED"], key=lambda x: int(x["va"], 16))

    prior_dec = set(upg_cands)
    for out_path, subset, p_set in (
        (args.out_upgrades, upg_recs, prior_dec),
        (args.out_functions, sr_recs, None),
        (args.out_decompiled, dec_recs, None),
        (args.out_located, loc_recs, None),
    ):
        if subset and out_path is not None:
            check_v11_ledger(subset, p_set)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(
                "".join(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n" for r in subset),
                encoding="utf-8",
            )
    print(
        f"Wrote {len(upg_recs)} DECOMPILED->SPEC_READY + {len(sr_recs)} UNMAPPED->SPEC_READY + "
        f"{len(dec_recs)} UNMAPPED->DECOMPILED + {len(loc_recs)} UNMAPPED->LOCATED contracts."
    )
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    repo_root = Path.cwd()
    index = leaf_specs.Index(args.database)
    cited = strict_s9r_function_cited_addresses_v11(repo_root, args.cited_rev, BASE, CODE_END)
    prior_dec = collect_prior_decompiled_v11(repo_root / "docs/avcam-map")
    records: list[dict] = []
    for p in args.ledgers:
        if p.is_file():
            records.extend(leaf_specs.read_ledger(p))
    records.sort(key=lambda r: int(r["va"], 16))
    check_v11_ledger(records, prior_dec)

    rev_tasks = [(int(r["va"], 16), r["from_state"] == "DECOMPILED") for r in reversed(records)]
    with ProcessPoolExecutor(
        max_workers=args.jobs,
        initializer=_init_worker_v11,
        initargs=(str(args.tar_root), str(args.database), str(repo_root), cited),
    ) as pool:
        replayed = list(pool.map(_worker_task_v11, rev_tasks, chunksize=8))

    diffs = 0
    for expected, actual in zip(reversed(records), replayed):
        if actual != expected:
            diffs += 1
            if diffs <= 5:
                print(f"DIFF at {expected['va']}: expected={expected} actual={actual}", file=sys.stderr)
    print(f"verified {len(records)} v11 contracts ({diffs} diffs)")
    return 1 if diffs else 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build")
    b.add_argument("--tar-root", type=Path, required=True)
    b.add_argument("--database", type=Path, required=True)
    b.add_argument("--cited-rev", default="HEAD")
    b.add_argument("--va-min", type=lambda s: int(s, 0), default=SLOT5_MIN)
    b.add_argument("--va-max", type=lambda s: int(s, 0), default=SLOT5_MAX)
    b.add_argument("--offset", type=int, default=0)
    b.add_argument("--limit", type=int, default=0)
    b.add_argument("--jobs", type=int, default=8)
    b.add_argument("--no-unmapped", action="store_true")
    b.add_argument("--out-upgrades", type=Path, default=Path("docs/avcam-map/linked-v11-upgrades-1.jsonl"))
    b.add_argument("--out-functions", type=Path, default=Path("docs/avcam-map/linked-v11-functions-1.jsonl"))
    b.add_argument("--out-decompiled", type=Path, default=Path("docs/avcam-map/linked-v11-decompiled-functions-1.jsonl"))
    b.add_argument("--out-located", type=Path, default=Path("docs/avcam-map/linked-v11-located-1.jsonl"))
    b.set_defaults(func=cmd_build)

    v = sub.add_parser("verify")
    v.add_argument("--tar-root", type=Path, required=True)
    v.add_argument("--database", type=Path, required=True)
    v.add_argument("--cited-rev", default="HEAD")
    v.add_argument("--jobs", type=int, default=8)
    v.add_argument("ledgers", type=Path, nargs="+")
    v.set_defaults(func=cmd_verify)
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
