"""Slot-1 S9R VA-band (0x635c6000..0x63760000) 271 v19 base-.ko vmlinux relinking & E_TMOUT upgrades (E3113)."""

from __future__ import annotations

import hashlib
import io
from pathlib import Path
import struct
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_PROT_ALL, Uc, UcError
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_SP

from tests.test_avcam_s9r_s1_band_10bin_v16_upgrades import KBASE, _parse_vmlinux_ksyms
from tests.test_avcam_s9r_s1_band_osalsem_nz_v18_upgrades import AVCAM_WR_R1_14, S1HarnessV18
from tests.test_avcam_s9r_s4_band_wide_ops_v9_upgrades import _find_tar_and_db
from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_leaf_specs as leaf_specs
from tools.research import avcam_linked_v2_specs as lv2
from tools.research import avcam_linked_v9_specs as lv9
from tools.research import avcam_s9r_tag_v3_specs as tv3

REPO_ROOT = Path(__file__).resolve().parent.parent
MAP_DIR = REPO_ROOT / "docs" / "avcam-map"
S1_UPGRADES_7_LEDGER = MAP_DIR / "s1-band-upgrades-7.jsonl"
EVIDENCE_PATH = (
    REPO_ROOT
    / "docs"
    / "evidence"
    / "3113-avcam-9r-s1-band-v19-kolink-etmout-and-2pair-upgrades.md"
)

SLOT1_BAND_MIN = 0x635C6000
SLOT1_BAND_MAX = 0x63760000

KO_VMLINUX_DATA_SYMS = frozenset({
    "cpu_online_mask",
    "mem_section",
    "malloc_sizes",
    "cpu_cache",
    "outer_cache",
    "udif_km_debug",
    "param_ops_int",
    "param_ops_uint",
    "param_ops_string",
    "param_ops_charp",
})

KO_REAL_CODE_SYMS = frozenset({
    "simple_strtoul",
    "strncpy",
    "strcat",
    "strstr",
    "__aeabi_uldivmod",
    "__put_user_4",
    "hwtimer_read_clock",
    "hwtimer_read_clock_cpu",
    "hwtimer_init_timer",
    "hwtimer_mod_timer",
    "hwtimer_del_timer",
    "wbi_drop",
    "tmonitor_write",
    "tmonitor_start",
    "tmonitor_stop",
    "tmonitor_dump",
    "boot_time_add",
    "pm_get_state",
    "pm_is_mem_alive",
    "mm_domain_access",
    "___dma_single_cpu_to_dev",
    "__rt_mutex_init",
    "__mutex_do_init",
    "__rt_rwsem_init",
    "__migrate_disable",
    "__migrate_enable",
    "preempt_schedule",
    "dmac_mem_transfer_async",
    "dma330_mem_transfer_async",
})

KO_SINGLE_THREAD_SYNC_SYMS = frozenset({
    "schedule",
    "schedule_timeout",
    "msleep",
    "wait_for_completion",
    "_mutex_lock",
    "_mutex_unlock",
    "free_pages",
    "kthread_bind",
    "subsys_request_irq",
    "subsys_free_irq",
})

# Verbatim 28-byte ORIL +0x11c wrapper 0x635dd0bc..0x635dd0d8 -> liro.ko 0x12761c -> hwtimer_read_clock:
ORIL_HWTIMER_WRAPPER_0X635DD0BC_HEX = "08b5044b044a7b449b585b69d3f81c31984708bd1e51fc0014690000"


class S1HarnessV19(S1HarnessV18):
    """10-binary Slot-1 S9R v19 VM: full base-.ko vmlinux/dmac/dma330 relinking, OSAL E_TMOUT (-1021), and queue-unreg pairing."""

    def __init__(self, tar_root: Path) -> None:
        super().__init__(tar_root)
        ker = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()
        ksym = _parse_vmlinux_ksyms(ker)

        cpumask_ptr = struct.unpack("<I", self.mu.mem_read(ksym["cpu_online_mask"], 4))[0]
        if KBASE <= cpumask_ptr < 0x60700000:
            self.mu.mem_write(cpumask_ptr, struct.pack("<I", 1))
        for cpu_i in range(4):
            self.mu.mem_write(0x604BE020 + 0x14 * cpu_i, struct.pack("<I", 0xF2400000))
        self.mu.mem_write(0x604F7A64 + 0x2C, struct.pack("<I", 1))
        self.mu.mem_write(0xF240000C, struct.pack("<I", 0x1000))
        self.tracked_boot_pages[0xF2400000] = bytes(self.mu.mem_read(0xF2400000, 0x1000))

        extra_code = dict(ksym)
        extra_code["dmac_mem_transfer_async"] = struct.unpack("<I", self.mu.mem_read(0x635C60D8 + 0x2F4, 4))[0]
        extra_code["dma330_mem_transfer_async"] = struct.unpack("<I", self.mu.mem_read(0x635C60D8 + 0x314, 4))[0]

        veneer_va: dict[str, int] = {}
        v_cur = 0x001E0000
        for nm in sorted(KO_REAL_CODE_SYMS):
            if nm in extra_code:
                veneer_va[nm] = v_cur
                self.mu.mem_write(v_cur, struct.pack("<2I", 0xE51FF004, extra_code[nm]))
                v_cur += 8
        for nm in sorted(KO_SINGLE_THREAD_SYNC_SYMS):
            veneer_va[nm] = v_cur
            self.mu.mem_write(v_cur, struct.pack("<2I", 0xE3A00000, 0xE12FFF1E))
            v_cur += 8
        veneer_bytes = bytes(self.mu.mem_read(0x001E0000, v_cur - 0x001E0000))

        kmod = tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod"
        ko_specs = [
            ("osal_uipc.ko", 0x00100000),
            ("osal_utm.ko", 0x00118000),
            ("backup.ko", 0x00160000),
            ("dmm.ko", self.dmm_base),
            ("liro.ko", 0x00120000),
        ]

        ko_patches: list[tuple[int, int, str, int]] = []
        known_local: set[str] = set()
        for ko_nm, mod_base in ko_specs:
            raw = (kmod / ko_nm).read_bytes()
            elf = ELFFile(io.BytesIO(raw))
            sec_bases: dict[int, int] = {}
            cur = mod_base
            for i, sec in enumerate(elf.iter_sections()):
                if sec["sh_flags"] & 2:
                    align = max(sec["sh_addralign"], 4)
                    cur = (cur + align - 1) & ~(align - 1)
                    sec_bases[i] = cur
                    cur += max(sec["sh_size"], 4)
            symtab = elf.get_section_by_name(".symtab")
            syms = list(symtab.iter_symbols())
            local_here = set()
            for s in syms:
                shn = s["st_shndx"]
                if s.name and isinstance(shn, int) and shn in sec_bases:
                    local_here.add(s.name)
            for rsec in elf.iter_sections():
                if not rsec.name.startswith(".rel") or rsec.name.startswith(".rel.debug"):
                    continue
                tidx = rsec["sh_info"]
                if tidx not in sec_bases or elf.get_section(tidx)["sh_type"] == "SHT_NOBITS":
                    continue
                tbase = sec_bases[tidx]
                orig_sec = elf.get_section(tidx).data()
                for rel in rsec.iter_relocations():
                    off = rel["r_offset"]
                    rtyp = rel["r_info_type"]
                    sym = syms[rel["r_info_sym"]]
                    shn = sym["st_shndx"]
                    if (isinstance(shn, int) and shn in sec_bases) or sym.name in known_local:
                        continue
                    if sym.name in lv2.ALLOWED_KERNEL_EXTS_V2:
                        continue
                    orig_w = struct.unpack_from("<I", orig_sec, off)[0]
                    ko_patches.append((tbase + off, rtyp, sym.name, orig_w))
            known_local.update(local_here)

        for init_flag in (False, True):
            self.set_uipc_mode(init_flag)
            self.mu.mem_write(0x001E0000, veneer_bytes)
            for p_val, rtyp, nm, orig_w in ko_patches:
                if rtyp == 2 and nm in KO_VMLINUX_DATA_SYMS and nm in ksym:
                    s_val = ksym[nm]
                    self.mu.mem_write(p_val, struct.pack("<I", (s_val + orig_w) & 0xFFFFFFFF))
                elif rtyp == 2 and nm in veneer_va:
                    s_val = extra_code.get(nm, veneer_va[nm])
                    self.mu.mem_write(p_val, struct.pack("<I", (s_val + orig_w) & 0xFFFFFFFF))
                elif rtyp in (28, 29, 1) and nm in veneer_va:
                    s_val = veneer_va[nm]
                    addend = ((orig_w & 0xFFFFFF) ^ 0x800000) - 0x800000
                    patched = (orig_w & 0xFF000000) | (((s_val - p_val + 4 * addend) >> 2) & 0xFFFFFF)
                    self.mu.mem_write(p_val, struct.pack("<I", patched))
            if init_flag:
                self.mod_snap_s1 = bytes(self.mu.mem_read(0x00100000, 0x100000))
            else:
                self.mod_snap_s0 = bytes(self.mu.mem_read(0x00100000, 0x100000))
                self.mod_snap = self.mod_snap_s0
        for pg in range(self.dmm_base, self.dmm_base + 0x400000, 0x1000):
            raw_pg = bytes(self.mu.mem_read(pg, 0x1000))
            if raw_pg != self.zero_page:
                self.tracked_boot_pages[pg] = raw_pg
        if hasattr(self, "dmm_snap"):
            self.dmm_snap = bytes(self.mu.mem_read(self.dmm_base, len(self.dmm_snap)))
        self.set_uipc_mode(False)

        self.dirty_pages.clear()
        self._dirty_ko.clear()
        self._dirty_rw.clear()
        self._dirty_m7.clear()

    def _reg_unreg_pairs(self, pairs: list[tuple[int, int]]) -> None:
        for qid, cb_va in pairs[:6]:
            cb_use = cb_va if cb_va != 0 else self.avcam_ret0_cb
            try:
                self._call_arm(0x103B50, qid, cb_use, 0, 0)
            except UcError:
                pass
        for pg in list(self._dirty_ko):
            if 0x00100000 <= pg < 0x00890000:
                self.tracked_boot_pages[pg] = bytes(self.mu.mem_read(pg, 0x1000))
        self._dirty_ko.clear()

    def verify_spec_record_v19(self, rec: dict, md_strict: Cs) -> bool:
        entry_va = int(rec.get("entry_va", rec["va"]), 16)
        end_va = int(rec["end_va"], 16)
        cfg = lv2.decode_local_cfg_v2(self.img, md_strict, entry_va, end_va, max_insns=1024)
        if cfg is None:
            return False
        local_pcs, req_edges_raw, *_ = cfg
        if len(local_pcs) != rec["body_insns"]:
            return False
        body_bytes = b"".join(
            bytes(next(md_strict.disasm(self.img[pc - lv9.BASE : pc - lv9.BASE + 4], pc)).bytes)
            for pc in sorted(local_pcs)
        )
        if hashlib.sha256(body_bytes).hexdigest() != rec["body_sha256"]:
            return False
        dead = tv3.find_unsatisfiable_partition_edges(self.img, md_strict, local_pcs, req_edges_raw)
        req_edges = [e for e in req_edges_raw if e not in dead]
        min_pc = min(entry_va, min(local_pcs))
        end_bound = max(end_va, max(local_pcs) + 4)

        tpcs: list[int] = []
        hk = self.mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: tpcs.append(a) if a in local_pcs else None,
            begin=min_pc,
            end=end_bound,
        )
        clean_vis: set[int] = set()
        clean_edg: set[tuple[int, int]] = set()
        rets: list[str] = []
        cur_mode: list = [None, None, None, None, None, None, None, None]
        try:
            self.set_uipc_mode(False)
            for spec in rec["profile_specs"]:
                vt = int(spec["vt"], 16) if spec["vt"] is not None else None
                init_m = bool(spec["init_m"])
                q_ids = [int(x, 16) for x in spec.get("q_ids", [])]
                q_cb_mode = int(spec.get("q_cb_mode", 0))
                unreg_pairs = [(int(a, 16), int(b, 16)) for a, b in spec.get("unreg_pairs", [])]
                osem_ids = [int(x, 16) for x in spec.get("osem_ids", [])]
                flg_ids = [int(x, 16) for x in spec.get("flg_ids", [])]
                flg_ptn = int(spec.get("flg_ptn", "0x0"), 16)
                sem_ids = [int(x, 16) for x in spec.get("sem_ids", [])]
                mode_key = [
                    init_m,
                    tuple(q_ids),
                    q_cb_mode,
                    tuple(unreg_pairs),
                    tuple(osem_ids),
                    tuple(flg_ids),
                    flg_ptn,
                    tuple(sem_ids),
                ]
                if cur_mode != mode_key:
                    self.set_uipc_mode(init_m)
                    if init_m and q_ids:
                        cb_fn = AVCAM_WR_R1_14 if q_cb_mode == 1 else self.avcam_ret0_cb
                        self._reg_both_queues(q_ids, cb_fn)
                        for pg in list(self._dirty_ko):
                            if 0x00100000 <= pg < 0x00890000:
                                self.tracked_boot_pages[pg] = bytes(self.mu.mem_read(pg, 0x1000))
                        self._dirty_ko.clear()
                    if init_m and unreg_pairs:
                        self._reg_unreg_pairs(unreg_pairs)
                    if init_m and osem_ids:
                        self._signal_osal_sems(osem_ids)
                    if flg_ids or sem_ids:
                        self._setup_liro_objs(flg_ids, flg_ptn, sem_ids)
                    cur_mode = mode_key
                regs = tuple(int(x, 16) for x in spec["regs"])
                lf = self.one_low4 if spec["lf"] == 1 else self.zero_low4
                zero_bss = [int(x, 16) for x in spec.get("zero_bss", [])]
                bp = [(int(a, 16), int(rsz), int(mv, 16)) for a, rsz, mv in spec.get("bp", [])]
                rv = self._run_v8(
                    entry_va,
                    vt,
                    regs,
                    lf,
                    bool(spec["pbss"]),
                    bool(spec["trc"]),
                    zero_bss,
                    bp,
                    tpcs,
                    zero_structs=bool(spec["zs"]),
                    step_cap=18_000,
                )
                if rv is None:
                    return False
                rets.append(f"{rv:#010x}")
                clean_vis.update(tpcs)
                clean_edg.update(zip(tpcs, tpcs[1:]))
        finally:
            self.mu.hook_del(hk)
            self.set_uipc_mode(False)
        return (
            len(rets) >= 2
            and rets == rec["sample_returns"]
            and clean_vis == local_pcs
            and all(e in clean_edg for e in req_edges)
        )


class OfflineS9RS1BandKolinkV19UpgradesTests(unittest.TestCase):
    """Offline CI checks for s1-band-upgrades-7.jsonl and verbatim 0x635dd0bc -> veneer -> hwtimer_read_clock replay."""

    def test_s1_band_upgrades_7_ledger_is_valid_sorted_and_disjoint(self) -> None:
        self.assertTrue(S1_UPGRADES_7_LEDGER.is_file())
        self.assertTrue(EVIDENCE_PATH.is_file())

        shards = dashboard.load_shards(MAP_DIR)
        dashboard.validate(shards, dashboard.load_denominators(MAP_DIR))
        fn = shards["9R"]["functions"]
        self.assertEqual(fn["total"], 56782)
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], 56782)
        self.assertTrue(any("E3113" in n for n in shards["9R"]["notes"]))

        rows = leaf_specs.read_ledger(S1_UPGRADES_7_LEDGER)
        self.assertEqual(len(rows), 271)
        vas = [int(r["va"], 16) for r in rows]
        self.assertEqual(vas, sorted(set(vas)))
        self.assertTrue(all(SLOT1_BAND_MIN <= v < SLOT1_BAND_MAX for v in vas))

        for r in rows:
            self.assertEqual(r["from_state"], "DECOMPILED")
            self.assertEqual(r["state"], "SPEC_READY")
            self.assertEqual(r["visited_insns"], r["body_insns"])
            self.assertGreaterEqual(len(r["clean_profiles"]), 2)
            self.assertEqual(len(r["profile_specs"]), len(r["clean_profiles"]))

        prior_dec_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*functions*.jsonl")):
            for rec in leaf_specs.read_ledger(p):
                st = rec.get("state") or ("DECOMPILED" if "decompiled" in p.name else "SPEC_READY")
                if st == "DECOMPILED":
                    prior_dec_vas.add(int(rec["va"], 16))
        self.assertTrue(set(vas).issubset(prior_dec_vas))

        other_up_vas: set[int] = set()
        for p in sorted(MAP_DIR.glob("*upgrades*.jsonl")):
            if p.name == S1_UPGRADES_7_LEDGER.name:
                continue
            for rec in leaf_specs.read_ledger(p):
                other_up_vas.add(int(rec["va"], 16))
        self.assertEqual(set(vas) & other_up_vas, set())

    def test_verbatim_oril_hwtimer_wrapper_0x635dd0bc_via_arm_veneer(self) -> None:
        """Execute verbatim 0x635dd0bc -> ORIL +0x11c -> liro.ko -> 0x001e0000 ARM veneer -> vmlinux hwtimer_read_clock."""
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x00120000, 0x000E0000, UC_PROT_ALL)
        mu.mem_map(0x20000000, 0x00020000, UC_PROT_ALL)
        mu.mem_map(0x60120000, 0x00400000, UC_PROT_ALL)
        mu.mem_map(0x635C0000, 0x00030000, UC_PROT_ALL)
        mu.mem_map(0x645A0000, 0x00010000, UC_PROT_ALL)
        mu.mem_map(0xF2400000, 0x00010000, UC_PROT_ALL)

        mu.mem_write(0x635DD0BC, bytes.fromhex(ORIL_HWTIMER_WRAPPER_0X635DD0BC_HEX))
        # GOT[0x645a8af8] -> 0x635c6000; [0x635c6014] -> 0x635c60b4; [0x635c60b4 + 0x11c] = [0x635c61d0] -> 0x0012761c
        mu.mem_write(0x645A8AF8, struct.pack("<I", 0x635C6000))
        mu.mem_write(0x635C6014, struct.pack("<I", 0x635C60B4))
        mu.mem_write(0x635C61D0, struct.pack("<I", 0x0012761C))

        # ARM liro.ko stub at 0x0012761c: push {r4, lr}; mov r4, r0; bl 0x001e0000; str r0, [r4]; mov r0, #0; pop {r4, pc}
        bl_disp = ((0x001E0000 - (0x00127624 + 8)) >> 2) & 0xFFFFFF
        mu.mem_write(
            0x0012761C,
            struct.pack("<6I", 0xE92D4010, 0xE1A04000, 0xEB000000 | bl_disp, 0xE5840000, 0xE3A00000, 0xE8BD8010),
        )
        # 0x001E0000 ARM veneer -> 0x60124CB4 (vmlinux hwtimer_read_clock: ldr r3, [pc]; ldr r0, [r3, #0xc]; bx lr; .word 0xF2400000)
        mu.mem_write(0x001E0000, struct.pack("<2I", 0xE51FF004, 0x60124CB4))
        mu.mem_write(0x60124CB4, struct.pack("<4I", 0xE59F3004, 0xE593000C, 0xE12FFF1E, 0xF2400000))
        mu.mem_write(0xF240000C, struct.pack("<I", 0x12345678))

        visited: set[int] = set()
        stop_va = 0x2000F000
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, addr, _sz, _d: visited.add(addr) if 0x635DD0BC <= addr <= 0x635DD0CE else None,
        )
        out_ptr = 0x20010000
        mu.reg_write(UC_ARM_REG_R0, out_ptr)
        mu.reg_write(UC_ARM_REG_SP, 0x2000E000)
        mu.reg_write(UC_ARM_REG_LR, stop_va | 1)
        mu.emu_start(0x635DD0BC | 1, stop_va, count=200)

        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)
        self.assertEqual(struct.unpack("<I", mu.mem_read(out_ptr, 4))[0], 0x12345678)
        self.assertEqual(len(visited), 9)


class LiveS9RS1BandKolinkV19UpgradesTests(unittest.TestCase):
    """Live 10-binary Unicorn cold-replay verification of all 271 s1-band-upgrades-7.jsonl contracts."""

    def test_live_all_271_s1_band_v19_upgrades(self) -> None:
        found = _find_tar_and_db()
        if found is None or found[0] is None or found[1] is None:
            self.skipTest("Local extracted firmware / avcam_map.sqlite not present")
        tar_root, db_path = found

        harness = S1HarnessV19(tar_root)
        self.assertEqual(
            hashlib.sha256(harness.img).hexdigest(),
            "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
        )
        md_strict = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md_strict.detail = True

        rows = leaf_specs.read_ledger(S1_UPGRADES_7_LEDGER)
        self.assertEqual(len(rows), 271)
        for rec in rows:
            self.assertTrue(harness.verify_spec_record_v19(rec, md_strict), f"Verification failed on {rec['va']}")


if __name__ == "__main__":
    unittest.main()
