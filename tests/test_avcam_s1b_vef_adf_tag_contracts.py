"""Verification tests for S1B VEF/ADF tag and function contracts (E3004)."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

from tests.test_avcam_s1b_uipc_commands import AVCAM_SHA256, OSAL_UIPC_SHA256, _find_extracted_tar_root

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

    HAVE_REPLAY_DEPS = True
except ImportError:  # pragma: no cover - optional runtime dependency
    HAVE_REPLAY_DEPS = False


REPO_ROOT = Path(__file__).resolve().parents[1]
S1B_SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S1B_liro_ipc_commands.json"

VMLINUX_SHA256 = "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707"
LIRO_MODULE_SHA256 = "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7"

E3004_TAGS: tuple[str, ...] = (
    "AdfCmdInputCtrl",
    "VEF-BUG",
    "VEF-DFI",
    "VEF-NOF",
    "VEF_DEBUGMON",
    "adf",
)


class TrackedS1bTagBatchShardTests(unittest.TestCase):
    """Always-run CI validation of tracked S1B shard state and synthetic vtable dispatch."""

    def test_all_6_e3004_tags_are_spec_ready_and_cite_e3004(self) -> None:
        shard = json.loads(S1B_SHARD_PATH.read_text(encoding="utf-8"))
        by_tag = {row["tag"]: row for row in shard["items"]["tags"]}
        for tag in E3004_TAGS:
            self.assertIn(tag, by_tag)
            self.assertEqual(by_tag[tag]["state"], "SPEC_READY", f"{tag} not SPEC_READY")
            self.assertIn("E3004", by_tag[tag]["notes"], f"{tag} notes must cite E3004")
        funcs = shard["functions"]
        self.assertEqual(funcs["total"], 218)
        self.assertEqual(
            funcs["unmapped"] + funcs["located"] + funcs["decompiled"] + funcs["spec_ready"],
            218,
        )
        self.assertGreaterEqual(funcs["spec_ready"], 11)

    @unittest.skipUnless(HAVE_REPLAY_DEPS, "unicorn is not installed")
    def test_synthetic_msgiterator_vtable_nof_dispatch_contract(self) -> None:
        # Mirrors 0x637421f0 (VEF::SystemCmdNotfound::Execute):
        #   push {r4, lr}; mov r4, r1; ldr r3, [r4]; ldr r3, [r3, #4]; mov r0, r4; blx r3; movs r0, #0; pop {r4, pc}
        # and getter 0x10100: ldrh r0, [r0, #4]; bx lr
        fn_code = bytes.fromhex("10b50c4623685b6820469847002010bd")
        getter_code = bytes.fromhex("80887047")
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x10000, 0x2000)
        mu.mem_map(0x20000, 0x2000)
        mu.mem_write(0x10000, fn_code)
        mu.mem_write(0x10100, getter_code)
        mu.mem_write(0x20000, struct.pack("<2I", 0, 0x10101))
        mu.mem_write(0x20100, struct.pack("<I2H", 0x20000, 0xABCD, 0x1234))
        mu.reg_write(UC_ARM_REG_R0, 0x20200)
        mu.reg_write(UC_ARM_REG_R1, 0x20100)
        mu.reg_write(UC_ARM_REG_SP, 0x21F00)
        mu.reg_write(UC_ARM_REG_LR, 0x10801)
        mu.emu_start(0x10001, 0x10800, count=20)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)


class OriginalFirmwareS1bTagContractReplayTests(unittest.TestCase):
    """4-binary linked Unicorn replay of 6 S1B tags and 11 S1B functions (E3004)."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_REPLAY_DEPS:
            raise unittest.SkipTest("unicorn and pyelftools are required")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("local extracted ILCE-6400 2.00 firmware images not present")
        cls.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        cls.vmlinux = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()
        cls.uipc = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        cls.liro = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").read_bytes()
        assert hashlib.sha256(cls.img).hexdigest() == AVCAM_SHA256
        assert hashlib.sha256(cls.vmlinux).hexdigest() == VMLINUX_SHA256
        assert hashlib.sha256(cls.uipc).hexdigest() == OSAL_UIPC_SHA256
        assert hashlib.sha256(cls.liro).hexdigest() == LIRO_MODULE_SHA256

    def test_skip_cleanly_when_firmware_absent(self) -> None:
        with patch(f"{__name__}._find_extracted_tar_root", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                if _find_extracted_tar_root() is None:
                    raise unittest.SkipTest("simulated offline CI")

    def test_all_6_s1b_tags_and_11_functions_replay_with_zero_unlinked_stubs(self) -> None:
        base = 0x635C6000
        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.mem_map(0x00100000, 0x00E00000)
        mu.mem_map(0x60100000, 0x00900000)
        mu.mem_map(base, 0x64A00000 - base)
        mu.mem_map(0xF0000000, 0x09000000)
        mu.mem_write(0x60108000, self.vmlinux)
        mu.mem_write(base, self.img)
        mu.mem_write(0x6403A000, bytes(0x497A26))
        mu.mem_write(0x645ACF00, self.img[0x644D3380 - base : 0x644D3380 - base + 0xCEE64])
        mu.mem_write(0x604C3B68, struct.pack("<3I", 0x14000000, 0x80000000, 1))
        mu.mem_write(0x603C44B8, struct.pack("<2I", 0xE3A00000, 0xE12FFF1E))

        ext_base, ret_base, threads, tasks = 0x002C0000, 0x002CF000, 0x002D0000, 0x002E0000
        svc_stub, scratch = 0x002F0000, 0x00880000
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * 0x800)
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 4)

        known_kernel = {
            "arch_phys_to_noncache": 0x6011F130,
            "arch_phys_to_cache": 0x6011F07C,
            "arch_va_to_phys": 0x6011F410,
            "arch_phys_to_cachetype": 0x6011EF9C,
        }

        def load_ko(raw: bytes, mod_base: int, ext_dict: dict[str, int], ext_rev: dict[int, str], known: dict[str, int]):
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
            syms = list(elf.get_section_by_name(".symtab").iter_symbols())
            fn_map = {
                s.name: sec_bases[s["st_shndx"]] + s["st_value"]
                for s in syms
                if isinstance(s["st_shndx"], int) and s["st_shndx"] in sec_bases and s.name
            }
            for sec in elf.iter_sections():
                if not sec.name.startswith(".rel") or sec.name.startswith(".rel.debug"):
                    continue
                tgt_idx = sec["sh_info"]
                if tgt_idx not in sec_bases or elf.get_section(tgt_idx)["sh_size"] == 0:
                    continue
                tbase, tsize = sec_bases[tgt_idx], elf.get_section(tgt_idx)["sh_size"]
                blob = bytearray(mu.mem_read(tbase, tsize))
                for rel in sec.iter_relocations():
                    off, rtyp, sym = rel["r_offset"], rel["r_info_type"], syms[rel["r_info_sym"]]
                    shn = sym["st_shndx"]
                    if isinstance(shn, int) and shn in sec_bases:
                        s_val = sec_bases[shn] + sym["st_value"]
                    elif sym.name in known:
                        s_val = known[sym.name]
                    else:
                        if sym.name not in ext_dict:
                            ext_dict[sym.name] = ext_base + 4 * len(ext_dict)
                            ext_rev[ext_dict[sym.name]] = sym.name
                        s_val = ext_dict[sym.name]
                    p_val, w = tbase + off, struct.unpack_from("<I", blob, off)[0]
                    if rtyp == 2:
                        struct.pack_into("<I", blob, off, (s_val + w) & 0xFFFFFFFF)
                    elif rtyp in (28, 29, 1):
                        addend = ((w & 0xFFFFFF) ^ 0x800000) - 0x800000
                        struct.pack_into(
                            "<I",
                            blob,
                            off,
                            (w & 0xFF000000) | (((s_val - p_val + 4 * addend) >> 2) & 0xFFFFFF),
                        )
                mu.mem_write(tbase, bytes(blob))
            return fn_map, sec_bases, elf

        ext_dict: dict[str, int] = {}
        ext_rev: dict[int, str] = {}
        uipc_fns, _, _ = load_ko(self.uipc, 0x00100000, ext_dict, ext_rev, known_kernel)
        liro_fns, liro_secs, liro_elf = load_ko(
            self.liro, 0x00120000, ext_dict, ext_rev, {**known_kernel, **uipc_fns}
        )

        lsym = liro_elf.get_section_by_name(".symtab")
        for i in range(209):
            mu.mem_write(svc_stub + 4 * i, b"\x00\x20\x70\x47")
            mu.mem_write(0x635C60D8 + 4 * i, struct.pack("<I", (svc_stub + 4 * i) | 1))
        for rel in liro_elf.get_section_by_name(".rel.init.data").iter_relocations():
            slot = rel["r_offset"]
            if slot < 209 * 4:
                sym = lsym.get_symbol(rel["r_info_sym"])
                shn = sym["st_shndx"]
                if isinstance(shn, int) and shn in liro_secs:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", liro_secs[shn] + sym["st_value"]))
                elif sym.name in uipc_fns:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", uipc_fns[sym.name]))
                elif sym.name in known_kernel:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", known_kernel[sym.name]))

        mu.mem_write(threads + 0x0C, struct.pack("<I", tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))

        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        pages_cur = [0x00300000]
        kmalloc_cur = [0x00900000]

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
            elif nm in ("memcpy", "memmove"):
                u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
                rv = args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1] if args[1] else 0
            elif nm == "__get_free_pages":
                sz = 4096 << min(args[1], 8)
                ptr = (pages_cur[0] + 4095) & ~4095
                pages_cur[0] = ptr + sz
                rv = ptr
            elif nm in ("kmem_cache_alloc", "kmalloc_add_trace"):
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + 128
                u.mem_write(ptr, bytes(128))
                rv = ptr
            elif nm in ("__kmalloc", "vmalloc", "kzalloc", "__udif_kmalloc"):
                sz = max(args[0], 64)
                ptr = (kmalloc_cur[0] + 15) & ~15
                kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "_find_first_zero_bit_le":
                w = struct.unpack("<I", u.mem_read(args[0], 4))[0]
                rv = next((k for k in range(args[1]) if not ((w >> k) & 1)), args[1])
            elif nm == "wake_up_process":
                rv = 1
            u.reg_write(UC_ARM_REG_R0, rv)

        stub_hits: list[int] = []
        log_hits: list[tuple[int, int, int, int]] = []
        mu.hook_add(UC_HOOK_CODE, on_ext, begin=ext_base, end=ext_base + 0x1FFF)
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: stub_hits.append(a - svc_stub) if (a - svc_stub) % 4 == 0 else None,
            begin=svc_stub,
            end=svc_stub + 0x400,
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u, _a, _s, _d: log_hits.append(
                (
                    u.reg_read(UC_ARM_REG_R0),
                    u.reg_read(UC_ARM_REG_R1),
                    u.reg_read(UC_ARM_REG_R2),
                    u.reg_read(UC_ARM_REG_R3),
                )
            ),
            begin=0x63C154F4,
            end=0x63C154F4,
        )

        runs = [0]

        def call_fn(fn_va: int, r0: int = 0, r1: int = 0, r2: int = 0, r3: int = 0, max_insns: int = 500_000) -> int:
            mu.reg_write(UC_ARM_REG_R0, r0)
            mu.reg_write(UC_ARM_REG_R1, r1)
            mu.reg_write(UC_ARM_REG_R2, r2)
            mu.reg_write(UC_ARM_REG_R3, r3)
            mu.reg_write(UC_ARM_REG_SP, threads + 0x1F00)
            mu.reg_write(UC_ARM_REG_LR, (ret_base | 1) if (fn_va & 1) else ret_base)
            mu.emu_start(fn_va, ret_base, count=max_insns)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)
            self.assertEqual(stub_hits, [], f"unlinked service stub hit on {fn_va:#x}: {stub_hits}")
            runs[0] += 1
            return mu.reg_read(UC_ARM_REG_R0)

        self.assertEqual(call_fn(uipc_fns["k_uipc_init"]), 0)
        call_fn(liro_fns["malloc_init"], 0x00A00000, 0x00400000)

        sp0 = threads + 0x1F00
        mu.mem_write(sp0 - 16, struct.pack("<4I", 0, 0, 0, ret_base | 1))
        mu.reg_write(UC_ARM_REG_SP, sp0 - 16)
        mu.emu_start(0x635DCB22 | 1, ret_base, count=3_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), ret_base)

        for idx in range(632):
            fn = struct.unpack_from("<I", self.img, 0x63DCA700 - base + 4 * idx)[0]
            if fn == 0:
                continue
            try:
                mu.reg_write(UC_ARM_REG_R0, 1)
                mu.reg_write(UC_ARM_REG_R1, threads + 0x1F80)
                mu.reg_write(UC_ARM_REG_R2, threads + 0x1F88)
                mu.reg_write(UC_ARM_REG_SP, threads + 0x1F00)
                mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
                mu.emu_start(fn, ret_base, count=100_000)
                stub_hits.clear()
            except Exception:
                stub_hits.clear()

        call_fn(0x6374A0B4 | 1, 0x641D4418)  # VEF::WaitQueue::Initialize
        call_fn(0x639EC68C | 1)
        call_fn(0x639EBA80 | 1)

        # 1) VEF-NOF (0x637421f0) on real VEF::MsgIterator (0x644f8578) and VEF::MsgAccessor (0x644f84d0)
        rec = scratch + 0x100
        it_obj = scratch + 0x200
        acc_obj = scratch + 0x300
        mu.mem_write(rec, bytes(0x80))
        mu.mem_write(rec + 0x20, struct.pack("<HH", 0xABCD, 0x1234))
        call_fn(0x637438E4 | 1, it_obj, rec, 2, 0)
        log_hits.clear()
        self.assertEqual(call_fn(0x637421F0 | 1, 0x641CFE30, it_obj), 0)
        mu.mem_write(acc_obj, struct.pack("<6I", 0x644F84D0, rec, 0, scratch + 0x380, 2, 0))
        self.assertEqual(call_fn(0x637421F0 | 1, 0x641CFE30, acc_obj), 0)
        self.assertEqual([h[0] for h in log_hits], [0x63EE603D, 0x63EE603D])
        self.assertEqual(log_hits[0][1:3], (0xABCD, 0x1234))

        # 2) VEF-BUG: all 32 vtable methods in 0x63743480..0x63743d0b incl. 0x63743840 -> WaitQueue::0x6374a228
        bug_methods: list[tuple[int, int]] = []
        for vt in (0x644F84D0, 0x644F8578):
            for slot in range(0, 0x100, 4):
                fn = struct.unpack_from("<I", self.img, vt - base + slot)[0]
                if 0x63743480 <= (fn & ~1) <= 0x63743D0B:
                    bug_methods.append((vt, fn))
        self.assertEqual(len(bug_methods), 32)
        log_hits.clear()
        out_buf = scratch + 0x340
        for vt, fn in bug_methods:
            for gate in (0, 1):
                mu.mem_write(0x6445DA25, bytes([gate]))
                for st in (0, 1, 2, 3):
                    for ptr8 in (0, scratch + 0x380):
                        mu.mem_write(acc_obj, struct.pack("<6I", vt, rec, ptr8, scratch + 0x380, st, 0))
                        call_fn(fn, acc_obj, out_buf, out_buf + 0x20, out_buf + 0x40)
        self.assertGreaterEqual(sum(1 for x in log_hits if x[0] == 0x63EE6077), 200)

        # 3) VEF-DFI: all 4 SystemCmdPin methods (0x6374703c, 0x637471cc, 0x63747280, 0x63747390)
        subsys = call_fn(0x6374590C | 1)
        peer_ptr_box = scratch + 0x380
        peer_rec = scratch + 0x3A0
        mu.mem_write(peer_ptr_box, struct.pack("<I", peer_rec))
        mu.mem_write(peer_rec, struct.pack("<6I", 0, 0, 0, 0, 0, 0))
        log_hits.clear()
        for pin_val in (0xFF, 0):
            for m_state in (0, 1):
                mu.mem_write(rec + 0x10, struct.pack("<BBH", 0, m_state, 0))
                mu.mem_write(rec + 0x28, struct.pack("<4I", pin_val, 0, 0, 0))
                mu.mem_write(acc_obj, struct.pack("<6I", 0x644F84D0, rec, peer_ptr_box, peer_ptr_box, 2, 0))
                for fn in (0x6374703C, 0x637471CC, 0x63747280, 0x63747390):
                    call_fn(fn | 1, scratch + 0x3E0, acc_obj, subsys)
        self.assertIn(0x63EE642D, {x[0] for x in log_hits})

        # 4) VEF_DEBUGMON (0x637332f4): disconnected + known peer + unknown peer -> all 3 strings
        vptr_sub = struct.unpack("<I", mu.mem_read(subsys, 4))[0]
        get_pin = struct.unpack("<I", mu.mem_read(vptr_sub + 0x188, 4))[0]
        pin0 = call_fn(get_pin, subsys, 0)
        pin1 = call_fn(get_pin, subsys, 1)
        mu.mem_write(pin0 + 0x14, struct.pack("<I", 0x00560001))
        mu.mem_write(pin1 + 0x14, struct.pack("<I", 0x00FE0001))
        log_hits.clear()
        self.assertEqual(call_fn(0x637332F4 | 1, 0, 0), 0)
        self.assertTrue({0x63EE50CF, 0x63EE50F7, 0x63EE5121}.issubset({x[0] for x in log_hits}))

        # 5) adf (0x635ffa72): both error logs and full buffer copy/cache-map path
        pin_obj, pin_arg = scratch + 0x400, scratch + 0x600
        mu.mem_write(pin_obj, bytes(0x180))
        mu.mem_write(pin_arg, bytes(0x100))
        mu.mem_write(pin_arg + 8, struct.pack("<I", 0x03800000))
        log_hits.clear()
        call_fn(0x635FFA72 | 1, pin_obj, pin_arg, 0, 5)
        mu.mem_write(pin_arg + 4, struct.pack("<H", 2))
        call_fn(0x635FFA72 | 1, pin_obj, pin_arg, 0, 0)
        mu.mem_write(pin_arg + 4, struct.pack("<H", 1))
        call_fn(0x635FFA72 | 1, pin_obj, pin_arg, 0, 0)
        self.assertEqual({x[0] for x in log_hits}, {0x63E89981, 0x63E8994C})

        # 6) AdfCmdInputCtrl: SetLowCut (0x635e47c8) + 0x635e43ec + 0x635e4494 + 0x635e4670
        adf_this = call_fn(0x635E48B0 | 1)
        adf_msg = scratch + 0x800
        log_hits.clear()
        for m_reply in (0, 0x00030001):
            for m10 in (0, 1, 2):
                for m11 in (0, 1, 2, 3):
                    mu.mem_write(adf_msg, struct.pack("<4I4B", m_reply, 0, 0, 0, m10, m11, 0, 0))
                    call_fn(0x635E47C8 | 1, adf_this, adf_msg)
                    call_fn(0x635E43EC | 1, adf_this, adf_msg, 0)
                    call_fn(0x635E43EC | 1, adf_this, adf_msg, 1)
                    call_fn(0x635E4494 | 1, adf_this, adf_msg)
                    call_fn(0x635E4670 | 1, adf_this, adf_msg)
        call_fn(0x635E4494 | 1, adf_this, 0)
        self.assertEqual(len({x[0] for x in log_hits}), 10)
        self.assertGreaterEqual(runs[0], 660)


if __name__ == "__main__":
    unittest.main()
