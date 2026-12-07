"""Tests closing the final 17 ``S1B_liro_ipc_commands`` contracts to 100% (E3002).

Offline tracked-shard and clean-room synthetic checks run unconditionally in CI
without proprietary firmware. Full 4-binary linked Unicorn replays
(``av-cam.bin`` + ``osal_uipc.ko`` + ``liro.ko`` + ``backup.ko`` with
``CX62600_UC2.bin``) execute automatically when local extracted ILCE-6400 2.00
images are present and skip cleanly otherwise.
"""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.a6400.execution.backup_service import DEFAULT_PRESET_REL, DEFAULT_PRESET_SHA256  # noqa: E402
from tools.research import avcam_dashboard as dashboard  # noqa: E402

try:
    import elftools.elf.elffile as elffile
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, Uc
    from unicorn.arm_const import (
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_SP,
    )
    HAVE_RUNTIME = True
except ImportError:  # pragma: no cover
    HAVE_RUNTIME = False

AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OSAL_UIPC_SHA256 = "3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567"
LIRO_KO_SHA256 = "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7"
BACKUP_KO_SHA256 = "63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6"

E3002_COHORT_IDS: tuple[int, ...] = (
    16384,  # 0x4000
    16411,  # 0x401b
    16438,  # 0x4036
    16487,  # 0x4067
    16488,  # 0x4068
    16500,  # 0x4074
    16525,  # 0x408d
    16535,  # 0x4097
    16570,  # 0x40ba
    16571,  # 0x40bb
    16594,  # 0x40d2
    16596,  # 0x40d4
    16606,  # 0x40de
    16638,  # 0x40fe
    16639,  # 0x40ff
    16674,  # 0x4122
    16684,  # 0x412c
)


def _find_extracted_tar_root() -> Path | None:
    preset_sub = "/".join(DEFAULT_PRESET_REL.replace("\\", "/").split("/")[3:])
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
        if (
            (cand / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").is_file()
            and (cand / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").is_file()
            and (cand / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").is_file()
            and (cand / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").is_file()
            and (cand / preset_sub).is_file()
        ):
            return cand
    return None


class TrackedS1bLiroBackupCommandTests(unittest.TestCase):
    """Offline CI checks verifying 100% (285/285) S1B command completion."""

    def test_all_285_s1b_commands_are_spec_ready(self) -> None:
        map_dir = ROOT / "docs" / "avcam-map"
        shards = dashboard.load_shards(map_dir)
        dashboard.validate(shards, dashboard.load_denominators(map_dir))
        computed = dashboard.compute(shards)
        self.assertEqual(computed["metrics"]["commands"]["score"], 1.0)

        commands = shards["1B"]["items"]["commands"]
        self.assertEqual(len(commands), 285)
        non_ready = [c["id"] for c in commands if c["state"] != "SPEC_READY"]
        self.assertEqual(non_ready, [])

        by_id = {int(c["id"]): c for c in commands}
        self.assertEqual(len(E3002_COHORT_IDS), 17)
        for cid in E3002_COHORT_IDS:
            self.assertEqual(by_id[cid]["state"], "SPEC_READY", f"command {cid} ({cid:#06x}) not SPEC_READY")
            self.assertIn("E3002", by_id[cid]["notes"], f"command {cid} ({cid:#06x}) missing E3002 citation")

    @unittest.skipUnless(HAVE_RUNTIME, "Unicorn not installed")
    def test_synthetic_mbf_error_throttle_in_unicorn(self) -> None:
        """Clean-room Thumb fixture modeling the 10-count MBF error throttle in 0x6393ff78."""
        # r0 = counter_ptr, r1 = tsnd_status:
        #   cbz r1, ok (0x1008); ldrb r2, [r0]; cmp r2, #9; bhi suppressed (0x100a);
        #   adds r2, #1; strb r2, [r0]; movs r0, #2; bx lr;
        # ok: movs r0, #1; bx lr; suppressed: movs r0, #0; bx lr
        code = bytes.fromhex("31b10278092a05d801320270022070470120704700207047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_write(0x10000, code)
        mu.mem_write(0x10100, b"\x00\xbf")
        cnt_va = 0x11000
        mu.mem_write(cnt_va, b"\x00")

        def step(status: int) -> int:
            mu.reg_write(UC_ARM_REG_R0, cnt_va)
            mu.reg_write(UC_ARM_REG_R1, status)
            mu.reg_write(UC_ARM_REG_SP, 0x11F00)
            mu.reg_write(UC_ARM_REG_LR, 0x10101)
            mu.emu_start(0x10001, 0x10100, count=32)
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(step(0), 1)
        for _ in range(10):
            self.assertEqual(step(1), 2)
        self.assertEqual(mu.mem_read(cnt_va, 1)[0], 10)
        self.assertEqual(step(1), 0)
        self.assertEqual(mu.mem_read(cnt_va, 1)[0], 10)


class OriginalFirmwareS1bLiroBackupCommandReplayTests(unittest.TestCase):
    """End-to-end 4-binary Unicorn replay of all 17 final S1B commands."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_RUNTIME:
            raise unittest.SkipTest("Unicorn / pyelftools not installed")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("Local extracted ILCE-6400 2.00 firmware not present")
        preset_sub = "/".join(DEFAULT_PRESET_REL.replace("\\", "/").split("/")[3:])
        cls.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        cls.uipc_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        cls.liro_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").read_bytes()
        cls.backup_raw = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/backup.ko").read_bytes()
        cls.preset_raw = (tar_root / preset_sub).read_bytes()

        assert hashlib.sha256(cls.img).hexdigest() == AVCAM_SHA256
        assert hashlib.sha256(cls.uipc_raw).hexdigest() == OSAL_UIPC_SHA256
        assert hashlib.sha256(cls.liro_raw).hexdigest() == LIRO_KO_SHA256
        assert hashlib.sha256(cls.backup_raw).hexdigest() == BACKUP_KO_SHA256
        assert hashlib.sha256(cls.preset_raw).hexdigest() == DEFAULT_PRESET_SHA256

    @staticmethod
    def _load_ko(mu: Uc, raw: bytes, mod_base: int, ext_base: int, ext_dict: dict[str, int], ext_rev: dict[int, str]):
        elf = elffile.ELFFile(io.BytesIO(raw))
        sec_bases: dict[int, int] = {}
        cur = mod_base
        for idx, sec in enumerate(elf.iter_sections()):
            if sec["sh_flags"] & 2:
                align = max(sec["sh_addralign"], 4)
                cur = (cur + align - 1) & ~(align - 1)
                sec_bases[idx] = cur
                if sec["sh_type"] != "SHT_NOBITS" and sec["sh_size"] > 0:
                    mu.mem_write(cur, sec.data())
                cur += max(sec["sh_size"], 4)
        symtab = elf.get_section_by_name(".symtab")
        syms = list(symtab.iter_symbols())
        fn_map: dict[str, int] = {}
        for sym in syms:
            shn = sym["st_shndx"]
            if isinstance(shn, int) and shn in sec_bases and sym.name:
                fn_map[sym.name] = sec_bases[shn] + sym["st_value"]
        for sec in elf.iter_sections():
            if not sec.name.startswith(".rel") or sec.name.startswith(".rel.debug"):
                continue
            tgt_idx = sec["sh_info"]
            if tgt_idx not in sec_bases:
                continue
            tbase = sec_bases[tgt_idx]
            tsize = elf.get_section(tgt_idx)["sh_size"]
            if tsize == 0:
                continue
            blob = bytearray(mu.mem_read(tbase, tsize))
            for rel in sec.iter_relocations():
                off = rel["r_offset"]
                rtyp = rel["r_info_type"]
                sym = syms[rel["r_info_sym"]]
                shn = sym["st_shndx"]
                if isinstance(shn, int) and shn in sec_bases:
                    s_val = sec_bases[shn] + sym["st_value"]
                else:
                    nm = sym.name
                    if nm not in ext_dict:
                        addr = ext_base + 4 * len(ext_dict)
                        ext_dict[nm] = addr
                        ext_rev[addr] = nm
                    s_val = ext_dict[nm]
                p_val = tbase + off
                word = struct.unpack_from("<I", blob, off)[0]
                if rtyp == 2:
                    struct.pack_into("<I", blob, off, (s_val + word) & 0xFFFFFFFF)
                elif rtyp in (28, 29, 1):
                    addend = ((word & 0xFFFFFF) ^ 0x800000) - 0x800000
                    disp = ((s_val - p_val + 4 * addend) >> 2) & 0xFFFFFF
                    struct.pack_into("<I", blob, off, (word & 0xFF000000) | disp)
                elif rtyp == 43:
                    imm = ((word >> 4) & 0xF000) | (word & 0xFFF)
                    val16 = (s_val + imm) & 0xFFFF
                    struct.pack_into("<I", blob, off, (word & 0xFFF0F000) | ((val16 & 0xF000) << 4) | (val16 & 0xFFF))
                elif rtyp == 44:
                    imm = ((word >> 4) & 0xF000) | (word & 0xFFF)
                    val16 = ((s_val + imm) >> 16) & 0xFFFF
                    struct.pack_into("<I", blob, off, (word & 0xFFF0F000) | ((val16 & 0xF000) << 4) | (val16 & 0xFFF))
            mu.mem_write(tbase, bytes(blob))
        return fn_map, sec_bases, elf

    def _build_vm(self):
        base, table = 0x635C6000, 0x645773C8
        ext_base, ret_base, threads, tasks = 0x001F0000, 0x001FF000, 0x00200000, 0x00220000
        uipc_reg, preset_va, msg_buf, svc_stub = 0x00300000, 0x00680000, 0x00880000, 0x00890000
        kmalloc_cur = [0x00480000]

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x00100000, 0x00900000)
        mu.mem_map(base, 0x64A00000 - base)
        mu.mem_map(0xF3400000, 0x10000)
        mu.mem_write(base, self.img)
        mu.mem_write(0x644D3380, self.img[0x645ACF00 - base : 0x645ACF00 - base + 0xCEE64])
        mu.mem_write(preset_va, self.preset_raw)
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        uipc_fns, _, _ = self._load_ko(mu, self.uipc_raw, 0x00100000, ext_base, ext_dict, ext_rev)
        liro_fns, liro_secs, liro_elf = self._load_ko(mu, self.liro_raw, 0x00120000, ext_base, ext_dict, ext_rev)
        bk_fns, _, _ = self._load_ko(mu, self.backup_raw, 0x00160000, ext_base, ext_dict, ext_rev)

        lsym = liro_elf.get_section_by_name(".symtab")
        all_fns = {**uipc_fns, **liro_fns, **bk_fns}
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

        mu.mem_write(threads + 0x0C, struct.pack("<I", tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))

        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

        def on_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
            nm = ext_rev.get(addr & ~3)
            if not nm:
                return
            args = [u.reg_read(r) for r in regs]
            rv = 0
            if nm == "__memzero":
                u.mem_write(args[0], bytes(args[1]))
            elif nm == "memset":
                u.mem_write(args[0], bytes([args[1] & 0xFF]) * args[2])
                rv = args[0]
            elif nm in ("memcpy", "memmove", "__copy_to_user"):
                u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
                rv = 0 if nm == "__copy_to_user" else args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1] if args[1] else 0
            elif nm == "__aeabi_idiv":
                a, b = struct.unpack("<ii", struct.pack("<II", args[0], args[1]))
                rv = int(a / b) & 0xFFFFFFFF if b else 0
            elif nm == "__get_free_pages":
                rv = uipc_reg
            elif nm in ("__kmalloc", "vmalloc", "kzalloc", "kmem_cache_alloc"):
                sz = max(args[0], 16)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "_find_first_zero_bit_le":
                word = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                rv = next((idx for idx in range(args[1]) if not ((word >> idx) & 1)), args[1])
            elif nm == "wake_up_process":
                rv = 1
            u.reg_write(UC_ARM_REG_R0, rv)

        stub_hits: list[int] = []
        snd_q: list[int] = []
        mbf_sends: list[tuple[int, int]] = []
        bk_reads: list[int] = []

        mu.hook_add(UC_HOOK_CODE, on_ext, begin=ext_base, end=ext_base + 0x1FFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: stub_hits.append(a - svc_stub) if (a - svc_stub) % 4 == 0 else None,
            begin=svc_stub,
            end=svc_stub + 0x400,
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: snd_q.append(u.reg_read(UC_ARM_REG_R0)),
            begin=uipc_fns["osal_snd_msg"],
            end=uipc_fns["osal_snd_msg"],
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: mbf_sends.append((u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R2))),
            begin=liro_fns["tsnd_mbf"],
            end=liro_fns["tsnd_mbf"],
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: bk_reads.append(u.reg_read(UC_ARM_REG_R0)),
            begin=bk_fns["Backup_read"],
            end=bk_fns["Backup_read"],
        )

        def call_fn(fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0) -> int:
            mu.reg_write(UC_ARM_REG_R0, r0)
            mu.reg_write(UC_ARM_REG_R1, r1)
            mu.reg_write(UC_ARM_REG_R2, r2)
            mu.reg_write(UC_ARM_REG_SP, threads + 0x1F00)
            mu.reg_write(UC_ARM_REG_LR, (ret_base | 1) if (fn_va & 1) else ret_base)
            mu.emu_start(fn_va, ret_base, count=3_000_000)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(call_fn(uipc_fns["k_uipc_init"]), 0)
        self.assertEqual(call_fn(bk_fns["Data_init"], preset_va), 0)

        sp0 = threads + 0x1F00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)

        for idx in range(632):
            if idx in (457, 537):
                continue
            fn = struct.unpack_from("<I", self.img, 0x63DCA700 - base + 4 * idx)[0]
            call_fn(fn)

        scratch = msg_buf + 0x2000
        mu.mem_write(scratch, b"\x00" * 0x200)
        call_fn(0x6388EB70 | 1, scratch + 0x12C)
        call_fn(0x63BE06D4 | 1)
        call_fn(0x639220A0 | 1, scratch, 0, 0)
        call_fn(0x638B24A4 | 1)
        call_fn(0x638B6140 | 1)
        call_fn(0x638EDF6C | 1)

        mod_snap = bytes(mu.mem_read(0x00100000, 0x90000))
        reg_snap = bytes(mu.mem_read(uipc_reg, 0x200000))
        img_rw_snap = bytes(mu.mem_read(0x64300000, 0x645ACE98 - 0x64300000))
        kmalloc_snap = kmalloc_cur[0]
        row_idx = {struct.unpack_from("<H", self.img, table - base + 16 * idx)[0]: idx for idx in range(285)}

        def run_case(
            cid: int,
            *,
            marker: int = 1,
            log_b: int = 0,
            payload: bytes = b"\x01" * 340,
            sender: int = 0xA10100,
            extra_writes: tuple[tuple[int, bytes], ...] = (),
            pre_call: tuple[int, int] | None = None,
        ):
            mu.mem_write(0x00100000, mod_snap)
            mu.mem_write(uipc_reg, reg_snap)
            mu.mem_write(0x64300000, img_rw_snap)
            kmalloc_cur[0] = kmalloc_snap
            if pre_call is not None:
                call_fn(pre_call[0], pre_call[1])
            row_va = table + 16 * row_idx[cid]
            mu.mem_write(row_va + 9, bytes([marker]))
            mu.mem_write(0x643334E8 + 0x32, bytes([log_b]))
            mu.mem_write(0x643334E8 + 0xE0, b"\x01")
            for va, raw in extra_writes:
                mu.mem_write(va, raw)
            stub_hits.clear()
            snd_q.clear()
            mbf_sends.clear()
            bk_reads.clear()
            msg_va = msg_buf + 0x100
            mu.mem_write(msg_va - 16, b"\x00" * 512)
            mu.mem_write(msg_va - 4, struct.pack("<I", sender))
            mu.mem_write(msg_va + 2, struct.pack("<H", cid))
            mu.mem_write(msg_va + 4, struct.pack("<I", 0x11223344))
            mu.mem_write(msg_va + 8, payload)
            r0 = call_fn(0x63BE0CD4 | 1, msg_va, sender)
            self.assertEqual(stub_hits, [], f"unexpected unlinked service slots for {cid:#06x}: {stub_hits}")
            return r0, list(snd_q), list(mbf_sends), list(bk_reads), mu

        return run_case, liro_fns

    def test_all_17_commands_and_branch_closures_in_unicorn(self) -> None:
        run_case, liro_fns = self._build_vm()
        total_cases = 0

        # 1. Full 36-case baseline matrix across all 17 commands (612 runs)
        mbf48_ids = {16487, 16488, 16570, 16571, 16638, 16639}
        mbf55_ids = {16525, 16535, 16684}
        for cid in E3002_COHORT_IDS:
            seen_q: set[int] = set()
            seen_mbf: set[tuple[int, int]] = set()
            seen_bk: set[int] = set()
            for marker in (0, 1):
                for log_b in (0x00, 0x01, 0x10):
                    for fill in (0x00, 0x01, 0xFF):
                        for sender in (0xBF0100, 0xA10100):
                            r0, qs, mbfs, bks, _ = run_case(
                                cid,
                                marker=marker,
                                log_b=log_b,
                                payload=bytes([fill]) * 340,
                                sender=sender,
                            )
                            self.assertEqual(r0, 1)
                            seen_q.update(qs)
                            seen_mbf.update(mbfs)
                            seen_bk.update(bks)
                            total_cases += 1
            if cid == 16384:
                self.assertIn(0x20002, seen_q)
            elif cid == 16411:
                self.assertIn(0x40193, seen_q)
                self.assertIn(0x502BC, seen_bk)
            elif cid == 16438:
                self.assertTrue({0x502B9, 0x502BA, 0x502BD, 0x502C2}.issubset(seen_bk))
            elif cid in mbf48_ids:
                self.assertEqual(seen_mbf, {(48, 28)})
            elif cid in mbf55_ids:
                self.assertEqual(seen_mbf, {(55, 28)})
            elif cid == 16500:
                self.assertIn(0x302D9, seen_q)
                self.assertIn(0x502BC, seen_bk)
            elif cid in (16596, 16606):
                self.assertEqual(seen_bk, {0x5028F, 0x502BC})

        # 2. 0x401b: msg[8] == 0x19 branch + all 8 [0x643334e8 + 0xb8] override modes
        r0, qs, _, _, _ = run_case(0x401B, payload=bytes([0x19]) + b"\x02" * 339)
        self.assertEqual(r0, 1)
        self.assertIn(0x40193, qs)
        total_cases += 1
        for ovr in (0, 3, 5, 0x13, 0x17, 0x1A, 0x1C, 0x21):
            r0, _, _, _, _ = run_case(0x401B, extra_writes=((0x643334E8 + 0xB8, bytes([ovr])),))
            self.assertEqual(r0, 1)
            total_cases += 1

        # 3. 0x40de: all 6 (mode_90 in {0x1f, 0x20, 0}) x (frame_1ec in {0, 1}) Backup_read branches
        for mode_90 in (0x1F, 0x20, 0x00):
            for frame_1ec in (0, 1):
                r0, _, _, bks, _ = run_case(
                    0x40DE,
                    extra_writes=(
                        (0x64407C40 + 0x90, struct.pack("<I", mode_90)),
                        (0x64407C40 + 0x1EC, struct.pack("<I", frame_1ec)),
                    ),
                )
                self.assertEqual(r0, 1)
                self.assertGreaterEqual(len(bks), 3)
                total_cases += 1

        # 4. 0x4067: sender == 0xbf0274 primary slot vs alternate slot + del_mbf(48) error path
        r0, _, mbfs, _, _ = run_case(0x4067, sender=0xBF0274)
        self.assertEqual((r0, mbfs), (1, [(48, 28)]))
        r0, qs, mbfs, _, _ = run_case(0x4067, pre_call=(liro_fns["del_mbf"], 48))
        self.assertEqual(r0, 1)
        self.assertEqual(mbfs, [(48, 28)])
        self.assertIn(0x8F013A, qs)
        total_cases += 2

        # 5. 0x40d2 & 0x40d4: singleton [0x64351898 + 0xfc] nonzero override + 0x64329e5c state 0..3
        for cid, off in ((0x40D2, 0x1E8), (0x40D4, 0x1EC)):
            r0, _, _, _, mu = run_case(
                cid,
                payload=b"\x05" * 340,
                extra_writes=((0x64351898 + 0xFC, struct.pack("<I", 1)),),
            )
            self.assertEqual(r0, 1)
            self.assertEqual(struct.unpack("<I", mu.mem_read(0x64407C40 + off, 4))[0], 0)
            total_cases += 1
        for st_val in (0, 1, 2, 3):
            r0, qs, _, _, mu = run_case(
                0x40D2,
                extra_writes=((0x64329E5C, struct.pack("<I", st_val)),),
            )
            self.assertEqual(r0, 1)
            if st_val == 1:
                self.assertIn(0x40193, qs)
                self.assertEqual(struct.unpack("<I", mu.mem_read(0x64329E5C, 4))[0], 2)
            total_cases += 1

        # 6. 0x40ba & 0x40fe: verify exact 0x90-byte and 0x140-byte profile copy into RAM
        pat90 = bytes((idx * 7 + 3) & 0xFF for idx in range(0x90)) + b"\x00" * 200
        r0, _, mbfs, _, mu = run_case(0x40BA, payload=pat90)
        self.assertEqual((r0, mbfs), (1, [(48, 28)]))
        self.assertEqual(bytes(mu.mem_read(0x6440859C + 4, 0x90)), pat90[:0x90])
        pat140 = bytes((idx * 11 + 5) & 0xFF for idx in range(0x140)) + b"\x00" * 20
        r0, _, mbfs, _, mu = run_case(0x40FE, payload=pat140)
        self.assertEqual((r0, mbfs), (1, [(48, 28)]))
        self.assertEqual(bytes(mu.mem_read(0x64407AEC + 4, 0x140)), pat140[:0x140])
        total_cases += 2

        # 7. 0x4122: inactive ([0x643544d0 + 0x2f1] == 0) vs active (== 1 -> 0x63b13848 UIPC AF send)
        xy_payload = struct.pack("<HH", 0x0123, 0x01AB) + b"\x00" * 336
        r0, qs0, _, _, mu = run_case(0x4122, marker=0, payload=xy_payload)
        self.assertEqual(r0, 1)
        self.assertEqual(struct.unpack("<HH", mu.mem_read(0x64407C40 + 0x5C4, 4)), (0x0123, 0x01AB))
        self.assertEqual(qs0, [])
        r0, qs1, _, _, mu = run_case(
            0x4122,
            marker=0,
            payload=xy_payload,
            extra_writes=((0x643544D0 + 0x2F1, b"\x01"),),
        )
        self.assertEqual(r0, 1)
        self.assertEqual(mu.mem_read(0x64407C40 + 0x7D4, 1)[0], 1)
        self.assertGreaterEqual(len(qs1), 1)
        total_cases += 2

        self.assertEqual(total_cases, 639)


if __name__ == "__main__":
    unittest.main()
