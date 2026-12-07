"""UIPC-linked Unicorn verification for all 3 S2D MMIO pages, 4 S2D tags, and 15 S2D functions (E5003).

Links unmodified ILCE-6400 v2.00 ``av-cam.bin`` (SHA-256 90d515cf...) with ``osal_uipc.ko``
(SHA-256 3743275b..., initialized via ``k_uipc_init`` per E1909/E3001) and verifies with
zero non-UIPC service calls and zero synthesized callee returns:
1. All 3 S2D MMIO pages (bringing S2D MMIO to 3/3 = 100% SPEC_READY):
   - 0xf3030000 (cRAW2 ARW 2.3 hardware encoder: 51 register literals + 3 .text bl.w pairs,
     leaf bank 0x63778e14..0x6377931c, wrappers 0x63cd5d60..0x63cd5dd6, and status/ISR
     dispatcher 0x637790f0 + live oracle E2291);
   - 0xf3031000 (RCRAW/IDT register block: 25 live-changing registers in E2291 MSC vs LiveView,
     512-word LUT 0x637792e8/0x63779300, plus 0x63778d40, 0x637686c4, 0x63769dfc, 0x63769f0c,
     0x63b3ef40, 0x63b3ef7c, 0x63b3f0b8, and 0x63b3f22c);
   - 0xf3040000 (Camera::Prc block: 20 register literals, 0x6377964c, 0x637793a0, 0x637793b8,
     20 leaves 0x63779680..0x637797f0, Stop 0x637794a0, and IntSrc 0x637795ec).
2. 4 S2D tags (SPEC_READY):
   - CODEC_DIAG (0x6362f6a0 & 0x6362f700, DECOMPILED -> SPEC_READY);
   - SFR_ERR_NOTREADY (0x63a88758 & 0x63a84b64, DECOMPILED -> SPEC_READY);
   - rcraw_spatial_equal (0x63767774 & caller 0x637686c4, LOCATED -> SPEC_READY);
   - IMLDECSTAT (0x639c1bc4, 0x639c1f50, 0x639c2fa8, LOCATED -> SPEC_READY).
3. 15 S2D indexed functions (-> SPEC_READY: 14 from UNMAPPED, 1 [0x637686c4] from LOCATED):
   0x6362f6a2, 0x6362f702, 0x637686c4, 0x63769dfc, 0x63769f0c, 0x63778d42, 0x6377964c,
   0x639c1bc4, 0x639c1f50, 0x639c2fa8, 0x63a88758, 0x63b3ef40, 0x63b3ef7c, 0x63b3f0be,
   and 0x63b3f22c.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_FPEXC,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

from project_paths import PROJECT_ROOT
from tests.test_avcam_s1b_uipc_commands import (
    AVCAM_SHA256,
    OSAL_UIPC_SHA256,
    _find_extracted_tar_root,
)
from tests.test_avcam_s2c_iif_arc_and_isp_contracts import _cfg_thumb

AVCAM_BASE = 0x635C6000


class TestAvcamS2dMmioTagsAndContracts(unittest.TestCase):
    """Offline CI + full UIPC-linked Unicorn verification for S2D (E5003)."""

    def test_cleanroom_craw2_status_and_live_rcraw_oracle(self) -> None:
        """Offline CI check of live E2291 0xf3030000/0xf3031000 dumps and RCRAW nibble mask."""
        live_diff_path = PROJECT_ROOT / "docs" / "avcam-map" / "live-mmio-msc-vs-liveview.jsonl"
        rows = [json.loads(ln) for ln in live_diff_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        by_page = {int(r["page"], 16): r for r in rows}
        self.assertIn(0xF3030000, by_page)
        self.assertEqual(by_page[0xF3030000]["changed_count"], 0)
        self.assertIn(0xF3031000, by_page)
        self.assertEqual(by_page[0xF3031000]["changed_count"], 25)
        self.assertEqual(by_page[0xF3031000]["changes"]["0x178"]["liveview"], "0xfe4ce000")
        self.assertEqual(by_page[0xF3031000]["changes"]["0x1a0"]["liveview"], "0x1bdd1b97")

        # Clean-room Thumb-2 nibble-mask expander matching 0x63778d6a..0x63778da6:
        # ands.w r1, r0, #0x200; it ne; movne r1, #0xf; tst.w r0, #0x400; it ne; orrne r1, r1, #0xf0; mov r0, r1; bx lr
        code = bytes.fromhex("10f4007118bf0f2110f4806f18bf41f0f00108467047")
        vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        vm.mem_map(0x10000, 0x1000)
        vm.mem_map(0x20000, 0x1000)
        vm.mem_write(0x10000, code)
        for raw_stat, exp_mask in ((0x000, 0x00), (0x200, 0x0F), (0x400, 0xF0), (0x600, 0xFF)):
            vm.reg_write(UC_ARM_REG_R0, raw_stat)
            vm.reg_write(UC_ARM_REG_LR, 0x20001)
            vm.emu_start(0x10001, 0x20000, count=20)
            self.assertEqual(vm.reg_read(UC_ARM_REG_R0), exp_mask)

    def test_real_uipc_linked_s2d_mmio_pages_tags_and_15_functions(self) -> None:
        """Full linked av-cam.bin + osal_uipc.ko Unicorn verification for S2D (E5003)."""
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            self.skipTest("Local extracted ILCE-6400 2.00 firmware images not present")

        img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        uipc = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        self.assertEqual(hashlib.sha256(img).hexdigest(), AVCAM_SHA256)
        self.assertEqual(hashlib.sha256(uipc).hexdigest(), OSAL_UIPC_SHA256)

        # Verify whole-image literal scans for 0xf3030000..0xf3030fff (51 real + 3 .text bl.w) and 0xf3040000..0xf3040fff (20 real)
        hits_f3030 = [
            AVCAM_BASE + off
            for off in range(0, len(img) - 3, 4)
            if 0xF3030000 <= struct.unpack_from("<I", img, off)[0] < 0xF3031000
        ]
        self.assertEqual(len(hits_f3030), 54)
        self.assertEqual([hex(x) for x in hits_f3030[-3:]], ["0x63a7e170", "0x63a7e278", "0x63a7e58c"])
        hits_f3040 = [
            AVCAM_BASE + off
            for off in range(0, len(img) - 3, 4)
            if 0xF3040000 <= struct.unpack_from("<I", img, off)[0] < 0xF3041000
        ]
        self.assertEqual(len(hits_f3040), 20)

        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        layout = {".text": 0x100000, ".rodata": 0x108000, ".rodata.str1.1": 0x109000, ".data": 0x10A000, ".bss": 0x10B000}
        ext_base, ret_base, threads, tasks = 0x110000, 0x111000, 0x200000, 0x220000
        region, scratch, svc_stub, cb_stub = 0x400000, 0x700000, 0x620000, 0x621000

        shoff = struct.unpack_from("<I", uipc, 0x20)[0]
        entsz, num, stridx = struct.unpack_from("<HHH", uipc, 0x2E)
        sh = [struct.unpack_from("<10I", uipc, shoff + i * entsz) for i in range(num)]
        cstr = lambda o: uipc[o : uipc.index(b"\0", o)].decode("latin-1")
        names = [cstr(sh[stridx][4] + h[0]) for h in sh]
        sec = lambda n: uipc[sh[names.index(n)][4] : sh[names.index(n)][4] + sh[names.index(n)][5]]
        symh = sh[names.index(".symtab")]
        strs = sh[symh[6]][4]
        syms = [
            (cstr(strs + nm), val, shn)
            for nm, val, _, _, _, shn in (
                struct.unpack_from("<IIIBBH", uipc, symh[4] + 16 * k) for k in range(symh[5] // 16)
            )
        ]
        rels = lambda n: [
            (off, info & 0xFF, info >> 8)
            for off, info in (
                struct.unpack_from("<II", uipc, sh[names.index(n)][4] + 8 * k)
                for k in range(sh[names.index(n)][5] // 8)
            )
        ]
        uipc_slots = {
            0x1A8: "osal_stat_msgq",
            0x1AC: "osal_set_msgq_broadcast_mode",
            0x1B0: "osal_snd_msg",
            0x1B4: "osal_snd_sync_msg",
            0x1B8: "osal_snd_sync_direct",
            0x1BC: "osal_rcv_msg_tmo",
            0x1C0: "osal_reg_msg_queue_cb",
            0x1C4: "osal_unreg_msg_queue_cb",
            0x1C8: "osal_reg_sync_msg_queue_cb",
            0x1CC: "osal_valloc_msg_wait",
            0x1D0: "osal_free_msg",
            0x1D4: "osal_set_msg_pri",
            0x1D8: "osal_get_msg_pri",
            0x1DC: "osal_dynamic_id",
            0x1E0: "osal_msg_size",
        }

        mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        mu.reg_write(UC_ARM_REG_C1_C0_2, mu.reg_read(UC_ARM_REG_C1_C0_2) | (0xF << 20))
        mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
        for addr, size in (
            (0x100000, 0x10000),
            (ext_base, 0x1000),
            (ret_base, 0x1000),
            (threads, 0x10000),
            (tasks, 0x1000),
            (region, 0x100000),
            (scratch, 0x100000),
            (svc_stub, 0x2000),
            (0xF0000000, 0x0FF00000),
        ):
            mu.mem_map(addr, size)
        mu.mem_map(AVCAM_BASE, 0x64700000 - AVCAM_BASE)
        mu.mem_write(AVCAM_BASE, img)

        secbase = {names.index(n): a for n, a in layout.items()}
        for n, a in layout.items():
            if n != ".bss":
                mu.mem_write(a, sec(n))
        fn_map = {n: layout[".text"] + v for n, v, shn in syms if shn == names.index(".text") and n}
        ext: dict[str, int] = {}
        extname: dict[int, str] = {}
        for dsec in (".data", ".rodata"):
            blob = bytearray(sec(dsec))
            for off, _typ, si in rels(".rel" + dsec):
                _nm, val, shn = syms[si]
                w = struct.unpack_from("<I", blob, off)[0]
                s_val = secbase[shn] + val if shn in secbase else 0
                struct.pack_into("<I", blob, off, (s_val + w) & 0xFFFFFFFF if s_val else 0)
            mu.mem_write(layout[dsec], bytes(blob))
        text = bytearray(sec(".text"))
        for off, typ, si in rels(".rel.text"):
            nm, val, shn = syms[si]
            if shn in secbase:
                s_val = secbase[shn] + val
            else:
                if nm not in ext:
                    ext[nm] = ext_base + 4 * len(ext)
                    extname[ext[nm]] = nm
                s_val = ext[nm]
            p_val = layout[".text"] + off
            w = struct.unpack_from("<I", text, off)[0]
            if typ == 2:
                struct.pack_into("<I", text, off, (s_val + w) & 0xFFFFFFFF)
            else:
                addend = ((w & 0xFFFFFF) ^ 0x800000) - 0x800000
                struct.pack_into("<I", text, off, (w & 0xFF000000) | (((s_val - p_val + 4 * addend) >> 2) & 0xFFFFFF))
        mu.mem_write(layout[".text"], bytes(text))
        mu.mem_write(ext_base, struct.pack("<I", 0xE12FFF1E) * 0x400)
        mu.mem_write(ret_base, struct.pack("<I", 0xE12FFF1E) * 0x400)
        for pg in range(0, 0x10000, 0x2000):
            mu.mem_write(threads + pg + 0x0C, struct.pack("<I", tasks))
        mu.mem_write(tasks + 8, struct.pack("<I", threads))
        mu.mem_write(tasks + 0x104, struct.pack("<I", 0x101))

        non_uipc: list[int] = []
        snd_queues: list[int] = []
        executed: set[int] = set()
        for i in range(0x100):
            slot = 4 * i
            mu.mem_write(svc_stub + slot, b"\x00\x20\x70\x47")
            target = fn_map[uipc_slots[slot]] if slot in uipc_slots else ((svc_stub + slot) | 1)
            mu.mem_write(0x635C60D8 + slot, struct.pack("<I", target))
        mu.hook_add(
            UC_HOOK_CODE,
            lambda _u, a, _s, _d: non_uipc.append(a - svc_stub) if (a - svc_stub) % 4 == 0 else None,
            begin=svc_stub,
            end=svc_stub + 0x400,
        )
        mu.hook_add(
            UC_HOOK_CODE,
            lambda u_vm, _a, _s, _d: snd_queues.append(u_vm.reg_read(UC_ARM_REG_R0)),
            begin=fn_map["osal_snd_msg"],
            end=fn_map["osal_snd_msg"],
        )

        def on_ext(u_vm, addr, _sz, _d):
            nm = extname.get(addr & ~3)
            args = [u_vm.reg_read(r) for r in regs]
            rv = 0
            if nm == "__memzero":
                u_vm.mem_write(args[0], bytes(args[1]))
            elif nm == "memset":
                u_vm.mem_write(args[0], bytes([args[1] & 0xFF]) * args[2])
                rv = args[0]
            elif nm == "memcpy":
                u_vm.mem_write(args[0], bytes(u_vm.mem_read(args[1], args[2])))
                rv = args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1]
            elif nm == "__get_free_pages":
                rv = region
            elif nm == "_find_first_zero_bit_le":
                raw_bm = u_vm.mem_read(args[0], (args[1] + 7) // 8)
                rv = next((idx for idx in range(args[1]) if not ((raw_bm[idx >> 3] >> (idx & 7)) & 1)), args[1])
            elif nm == "wake_up_process":
                rv = 1
            u_vm.reg_write(UC_ARM_REG_R0, rv)

        mu.hook_add(UC_HOOK_CODE, on_ext, begin=ext_base, end=ext_base + 0xFFF)
        mu.reg_write(UC_ARM_REG_SP, threads + 0x8F00)
        mu.reg_write(UC_ARM_REG_LR, ret_base)
        mu.emu_start(fn_map["k_uipc_init"], ret_base, count=2_000_000)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)

        uipc_bss_snap = bytes(mu.mem_read(layout[".bss"], 0x3000))
        uipc_reg_snap = bytes(mu.mem_read(region, 0x100000))
        img_rw_snap = img[0x64180000 - AVCAM_BASE : 0x645ACE98 - AVCAM_BASE]

        stop_pc = [0]

        def on_target_code(u_vm, pc, _s, _d):
            executed.add(pc)
            if pc == stop_pc[0]:
                u_vm.emu_stop()

        for lo_t, hi_t in (
            (0x6362F6A0, 0x6362F760),
            (0x63767770, 0x6376A510),
            (0x63773C40, 0x63773C90),
            (0x63778A50, 0x63779800),
            (0x639C1AF0, 0x639C3000),
            (0x63A84B60, 0x63A84BC8),
            (0x63A88750, 0x63A887D0),
            (0x63AB27C0, 0x63AB27D0),
            (0x63B3EF40, 0x63B3F2B0),
            (0x63CD5D60, 0x63CD60C0),
        ):
            mu.hook_add(UC_HOOK_CODE, on_target_code, begin=lo_t, end=hi_t)

        def run_fn(
            entry: int,
            r_args: tuple[int, int, int, int] = (0, 0, 0, 0),
            *,
            stack_words: tuple[int, ...] = (),
            stop: int = ret_base,
            extra: tuple[tuple[int, bytes], ...] = (),
            reset_uipc: bool = True,
            count: int = 1_000_000,
        ) -> tuple[int, list[int]]:
            if reset_uipc:
                mu.mem_write(layout[".bss"], uipc_bss_snap)
                mu.mem_write(region, uipc_reg_snap)
                mu.mem_write(0x64180000, img_rw_snap)
            for va, raw in extra:
                mu.mem_write(va, raw)
            non_uipc.clear()
            snd_queues.clear()
            stop_pc[0] = stop if stop != ret_base else 0
            sp_val = threads + 0x8F00
            if stack_words:
                mu.mem_write(sp_val, struct.pack(f"<{len(stack_words)}I", *stack_words))
            for r, v in zip(regs, r_args):
                mu.reg_write(r, v & 0xFFFFFFFF)
            mu.reg_write(UC_ARM_REG_SP, sp_val)
            mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
            mu.emu_start(entry | 1, stop, count=count)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), stop)
            self.assertEqual(non_uipc, [], f"Non-UIPC slots hit in {entry:#x}: {non_uipc}")
            return mu.reg_read(UC_ARM_REG_R0), list(snd_queues)

        # Tiny callback stub at cb_stub: adds r1, #1 (record call in [cb_stub+0x10]); bx lr
        # ldr r3, [pc, #4]; adds r3, #1; str r3, [pc, #4]; bx lr -> use simple str r0, [r3]; bx lr
        mu.mem_write(cb_stub, bytes.fromhex("014b1860704700bf10106200"))

        # ------------------------------------------------------------------
        # 1. Page 0xf3030000 (cRAW2 ARW 2.3 encoder) & 0xf3031000 512-word LUT: leaves, wrappers, 0x637790f0
        # ------------------------------------------------------------------
        # Replay 512-word LUT zeroer 0x637792e8 and LUT reader 0x63779300 on 0xf3031000..0xf30317fc
        mu.mem_write(0xF3031000, struct.pack("<I", 0xCAFEBABE) * 512)
        r_lut, _ = run_fn(0x63779300, (7, 0, 0, 0), reset_uipc=False)
        self.assertEqual(r_lut, 0xCAFEBABE)
        run_fn(0x637792E8, reset_uipc=False)
        self.assertEqual(struct.unpack("<I", mu.mem_read(0xF3031000 + 7 * 4, 4))[0], 0)

        # Replay 0xf3030000 cRAW2 leaf accessors & wrapper clear 0x63cd5d80 (+4 status=0xFF, +8 mask=0 across 7 channels)
        for c_leaf in (0x63778E14, 0x63778E24, 0x63778E34, 0x63778E40, 0x63779250, 0x63779260, 0x63779270, 0x63779288, 0x6377930C):
            run_fn(c_leaf, (1, 0, 0, 0), reset_uipc=False)
        for ch_base in (0x100, 0x140, 0x200, 0x300, 0x400, 0x500, 0x600):
            mu.mem_write(0xF3030000 + ch_base + 8, struct.pack("<I", 0xFFFFFFFF))
        run_fn(0x63CD5D80, reset_uipc=False)
        for ch_base in (0x100, 0x140, 0x200, 0x300, 0x400, 0x500, 0x600):
            self.assertEqual(struct.unpack("<I", mu.mem_read(0xF3030000 + ch_base + 4, 4))[0], 0xFF)
            self.assertEqual(struct.unpack("<I", mu.mem_read(0xF3030000 + ch_base + 8, 4))[0], 0x00)

        # Replay 0x637790f0 across all 4 (bit28, bit29) combinations + optional callback
        stat_reg_90f0 = struct.unpack_from("<I", img, 0x63779144 - AVCAM_BASE)[0]
        cb_slot_90f0 = (0x63779134 + struct.unpack_from("<I", img, 0x6377914C - AVCAM_BASE)[0]) & 0xFFFFFFFF
        cnt_90f0 = (0x63778DF6 + struct.unpack_from("<I", img, 0x63778E04 - AVCAM_BASE)[0]) & 0xFFFFFFFF
        for st_word, cb_ptr, init_cnt in (
            (0x10000000, 0, 0),
            (0x20000000, cb_stub | 1, 2),
            (0x00000000, cb_stub | 1, 0),
            (0x20000000, 0, 0),
        ):
            mu.mem_write(stat_reg_90f0, struct.pack("<I", st_word))
            mu.mem_write(0xF3031598, struct.pack("<3I", 0x7E00, 0x7E00, 0x7E00))
            run_fn(
                0x637790F0,
                extra=(
                    (cb_slot_90f0, struct.pack("<I", cb_ptr)),
                    (cnt_90f0, bytes([init_cnt])),
                ),
            )
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x637790F0,), 0x637790F0, 0x63779144) - executed)), [])

        # ------------------------------------------------------------------
        # 2. Page 0xf3040000 (Camera::Prc): 0x6377964c, 20 leaves, Stop 0x637794a0, IntSrc 0x637795ec
        # ------------------------------------------------------------------
        # 0x6377964c static constructor builds Camera::Prc singleton 0x641e33bc via 0x637793b8 and tail-calls 0x63ab27c4
        run_fn(0x6377964C, stop=0x63AB27C4)
        self.assertEqual(struct.unpack("<3I", mu.mem_read(0x641E33BC, 12)), (0x644FAB88, 0xFFFF, 0xFFFFFFFF))
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x6377964C,), 0x6377964C, 0x6377966E) - executed)), [])

        # Replay all 20 register leaves on 0xf3040000..0xf304013c
        prc_leaves = [
            0x63779680, 0x6377968C, 0x6377969C, 0x637796AC, 0x637796BC, 0x637796C8,
            0x637796D4, 0x637796E8, 0x637796F8, 0x63779708, 0x63779714, 0x63779720,
            0x6377972C, 0x63779738, 0x63779744, 0x63779750, 0x637797B8, 0x637797C8,
            0x637797D8, 0x637797E8,
        ]
        for lva in prc_leaves:
            run_fn(lva, (0xA5, 0, 0, 0), reset_uipc=False)
        self.assertEqual(struct.unpack("<I", mu.mem_read(0xF3040004, 4))[0], 0x5)
        self.assertEqual(struct.unpack("<I", mu.mem_read(0xF3040120, 4))[0] & 0x3FF, 0xA5)

        # Replay Prc::Stop (0x637794a0) across handle mismatch (-> 3) and match (-> 0, clearing +0x100 & polling +0x110==0)
        prc_obj = (0x637794AA + struct.unpack_from("<I", img, 0x63779510 - AVCAM_BASE)[0]) & 0xFFFFFFFF
        r_stop_bad, _ = run_fn(0x637794A0, (99, 0, 0, 0), extra=((prc_obj + 4, struct.pack("<I", 1)),))
        self.assertEqual(r_stop_bad, 3)
        mu.mem_write(0xF3040100, struct.pack("<I", 1))
        mu.mem_write(0xF3040110, struct.pack("<I", 0))
        mu.mem_write(0xF3040004, struct.pack("<I", 0))
        r_stop_ok, _ = run_fn(0x637794A0, (1, 0, 0, 0), extra=((prc_obj + 4, struct.pack("<I", 1)), (prc_obj + 0xC, b"\x01")))
        self.assertEqual(r_stop_ok, 0)
        self.assertEqual(struct.unpack("<I", mu.mem_read(0xF3040100, 4))[0], 0)

        # Replay Prc::IntSrc (0x637795ec) across cb==NULL, bits 1&2, and unsupported bit -> 0x6393ff0c UIPC logger
        cb_slot_prc = (0x637795FE + struct.unpack_from("<I", img, 0x63779644 - AVCAM_BASE)[0]) & 0xFFFFFFFF
        for int_val, cb_val, flag_c in (
            (0x2, 0, 0),
            (0x6, cb_stub | 1, 0),
            (0x2, cb_stub | 1, 1),
            (0x1, cb_stub | 1, 0),
        ):
            mu.mem_write(0xF3040004, struct.pack("<I", int_val))
            _, qs_prc = run_fn(
                0x637795EC,
                extra=((cb_slot_prc, struct.pack("<I", cb_val)), (prc_obj + 0xC, bytes([flag_c]))),
            )
            if cb_val and (int_val & 6) == 0:
                self.assertIn(0x8F013A, qs_prc)
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x637795EC,), 0x637795EC, 0x63779640) - executed)), [])

        # ------------------------------------------------------------------
        # 3. Page 0xf3031000 (RCRAW/IDT) + 11 S2D functions & tag rcraw_spatial_equal
        # ------------------------------------------------------------------
        # 0x63778d40 (indexed 0x63778d42): interrupt status decoder reading table 0x63e06a8c (0xf3020724..0xf3020734)
        tbl_8d4 = (0x63778D5C + struct.unpack_from("<I", img, 0x63778DE4 - AVCAM_BASE)[0]) & 0xFFFFFFFF
        got_8d4 = (0x63778D5E + struct.unpack_from("<I", img, 0x63778DE8 - AVCAM_BASE)[0] + struct.unpack_from("<I", img, 0x63778DEC - AVCAM_BASE)[0]) & 0xFFFFFFFF
        obj_8d4 = struct.unpack_from("<I", img, got_8d4 - AVCAM_BASE)[0]
        gate_8d2c = (0x63778D32 + struct.unpack_from("<I", img, 0x63778D3C - AVCAM_BASE)[0]) & 0xFFFFFFFF
        for ch, stat_w, b3, g_2c in ((0, 0x0000, 0, 0), (1, 0x7E00, 1, 0), (2, 0x7E00, 1, 1)):
            reg_va = struct.unpack_from("<I", img, tbl_8d4 + 4 * ch - AVCAM_BASE)[0]
            mu.mem_write(reg_va, struct.pack("<I", stat_w))
            run_fn(0x63778D40, (ch, 0, 0, 0), extra=((obj_8d4 + 3, bytes([b3])), (gate_8d2c, bytes([g_2c]))))
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x63778D40,), 0x63778D40, 0x63778DDC) - executed)), [])

        # 0x63769dfc (async UIPC sender: normal + OOM), 0x63769f0c, 0x6376a064 (0x6376a068), 0x6376a484, 0x63773c48
        mu.mem_write(layout[".bss"], uipc_bss_snap)
        mu.mem_write(region, uipc_reg_snap)
        for _ in range(16384):
            mu.reg_write(UC_ARM_REG_R0, 0x000B047E)
            mu.reg_write(UC_ARM_REG_R1, scratch + 0xB000)
            mu.reg_write(UC_ARM_REG_R2, 8)
            mu.reg_write(UC_ARM_REG_R3, 0)
            mu.reg_write(UC_ARM_REG_SP, threads + 0x8F00)
            mu.reg_write(UC_ARM_REG_LR, ret_base)
            mu.emu_start(fn_map["osal_valloc_msg_wait"], ret_base, count=50_000)
            if mu.reg_read(UC_ARM_REG_R0) != 0:
                break
        self.assertNotEqual(mu.reg_read(UC_ARM_REG_R0), 0)
        uipc_oom_bss = bytes(mu.mem_read(layout[".bss"], 0x3000))
        uipc_oom_reg = bytes(mu.mem_read(region, 0x100000))

        _, qs_dfc = run_fn(0x63769DFC, (0x12345678, 0, 0, 0))
        self.assertIn(0x000B047E, qs_dfc)
        run_fn(
            0x63769DFC,
            (0x12345678, 0, 0, 0),
            extra=((layout[".bss"], uipc_oom_bss), (region, uipc_oom_reg), (0x644939CE, b"\x06"), (0x641DD018, struct.pack("<I", 0x200))),
        )
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x63769DFC,), 0x63769DFC, 0x63769E34) - executed)), [])

        run_fn(0x63769F0C, (0, 0x55, 0, 0))
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x63769F0C,), 0x63769F0C, 0x63769F2C) - executed)), [])

        # 0x63b3ef40 & 0x63b3ef7c: conditional clear of RCRAW/cRAW2 registers
        reg_ef40 = struct.unpack_from("<I", img, 0x63B3EF70 - AVCAM_BASE)[0]
        st_ef40 = (0x63B3EF48 + struct.unpack_from("<I", img, 0x63B3EF74 - AVCAM_BASE)[0]) & 0xFFFFFFFF
        fl_ef40 = (0x63B3EF62 + struct.unpack_from("<I", img, 0x63B3EF78 - AVCAM_BASE)[0]) & 0xFFFFFFFF
        reg_ef7c = struct.unpack_from("<I", img, 0x63B3EFAC - AVCAM_BASE)[0]
        st_ef7c = (0x63B3EF84 + struct.unpack_from("<I", img, 0x63B3EFB0 - AVCAM_BASE)[0]) & 0xFFFFFFFF
        fl_ef7c = (0x63B3EF9E + struct.unpack_from("<I", img, 0x63B3EFB4 - AVCAM_BASE)[0]) & 0xFFFFFFFF
        for st_v, fl_b, mm_w in ((0, 0, 0), (1, 1, 0), (3, 1, 0x1234)):
            mu.mem_write(reg_ef40, struct.pack("<I", mm_w))
            run_fn(0x63B3EF40, extra=((st_ef40, struct.pack("<I", st_v)), (fl_ef40, bytes([fl_b, fl_b]))))
            mu.mem_write(reg_ef7c, struct.pack("<I", mm_w))
            run_fn(0x63B3EF7C, extra=((st_ef7c, struct.pack("<I", st_v)), (fl_ef7c, bytes([fl_b, fl_b]))))
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x63B3EF40,), 0x63B3EF40, 0x63B3EF70) - executed)), [])
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x63B3EF7C,), 0x63B3EF7C, 0x63B3EFAC) - executed)), [])

        # 0x63b3f0b8 (indexed 0x63b3f0be) & 0x63b3f22c: 6-way and 7-way tbb switches reading 0xf3031xxx
        got_f0b = (0x63B3F0C0 + struct.unpack_from("<I", img, 0x63B3F138 - AVCAM_BASE)[0] + struct.unpack_from("<I", img, 0x63B3F13C - AVCAM_BASE)[0]) & 0xFFFFFFFF
        obj_f0b = struct.unpack_from("<I", img, got_f0b - AVCAM_BASE)[0]
        for nib in range(7):
            b_cf = (nib << 4) | min(nib, 6)
            run_fn(0x63B3F0B8, (0x11, 0, 0, 0), extra=((obj_f0b + 0xCF, bytes([b_cf])),))
            run_fn(0x63B3F22C, (0x22, 0, 0, 0), extra=((obj_f0b + 0xCF, bytes([b_cf])),))
        cfg_f0b = _cfg_thumb(
            img,
            (0x63B3F0B8, 0x63B3F0DA, 0x63B3F0DE, 0x63B3F0E4, 0x63B3F0F6, 0x63B3F0FA),
            0x63B3F0B8,
            0x63B3F126,
        ) - {0x63B3F0D4, 0x63B3F0D6, 0x63B3F0D8}
        cfg_f22c = _cfg_thumb(
            img,
            (0x63B3F22C, 0x63B3F252, 0x63B3F258, 0x63B3F268, 0x63B3F26C, 0x63B3F278),
            0x63B3F22C,
            0x63B3F2AC,
        ) - {0x63B3F24C, 0x63B3F24E, 0x63B3F250}
        self.assertEqual(sorted(hex(x) for x in (cfg_f0b - executed)), [])
        self.assertEqual(sorted(hex(x) for x in (cfg_f22c - executed)), [])

        # Tag rcraw_spatial_equal (0x63767774) + S2D caller 0x637686c4
        got_7774 = (0x63767788 + struct.unpack_from("<I", img, 0x63767A90 - AVCAM_BASE)[0] + struct.unpack_from("<I", img, 0x63767AA0 - AVCAM_BASE)[0]) & 0xFFFFFFFF
        obj_7774 = struct.unpack_from("<I", img, got_7774 - AVCAM_BASE)[0]
        in_rec = scratch + 0x10000
        out_rec = scratch + 0x11000
        for mode_42 in (0, 1, 2, 5):
            mu.mem_write(in_rec, b"\x00" * 0x100)
            mu.mem_write(in_rec + 0x42, bytes([mode_42]))
            mu.mem_write(in_rec + 0x64, struct.pack("<I", 0))
            mu.mem_write(in_rec + 0x68, struct.pack("<4H", 640, 480, 640, 480))
            run_fn(0x637686C4, (in_rec, out_rec, 0, 0), extra=((obj_7774 + 0x13, b"\x01"),))
        # Direct calls on 0x63767774:
        # (a) full entry-to-return on 6000x4000 (enters spatial search loop r8=0..15, r7 <= 0xf, returns 0) and idx=3
        mu.mem_write(in_rec + 0x68, struct.pack("<4H", 6000, 4000, 0, 0))
        r_ok_7774, _ = run_fn(
            0x63767774,
            (0, in_rec + 0x68, 0, 0),
            stack_words=(1, 1, scratch + 0x12000, scratch + 0x12100),
            extra=((obj_7774 + 0x13, b"\x01"),),
        )
        self.assertEqual(r_ok_7774, 0)
        run_fn(
            0x63767774,
            (0, in_rec + 0x68, 3, 0),
            stack_words=(1, 1, scratch + 0x12000, scratch + 0x12100),
            extra=((obj_7774 + 0x13, b"\x01"),),
        )
        # (b) 19200x4080 (lr=60, sl=17, fp=1024 -> r7=16 > 0xf) triggers 0x637679d8 "[rcraw_spatial_equal]Invalid idx:%d"
        #     over UIPC (stopped at 0x637679e2 right after 0x637645e0 returns, before out-of-bounds slot 16 stomps [sp+0x10a]=0)
        mu.mem_write(in_rec + 0x68, struct.pack("<4H", 19200, 4080, 0, 0))
        _, qs_rcraw = run_fn(
            0x63767774,
            (0, in_rec + 0x68, 0, 0),
            stack_words=(1, 1, scratch + 0x12000, scratch + 0x12100),
            stop=0x637679E2,
            extra=((obj_7774 + 0x13, b"\x01"),),
        )
        self.assertTrue(len(qs_rcraw) > 0)
        self.assertIn(0x637679D8, executed)
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x637686C4,), 0x637686C4, 0x6376872C) - executed)), [])

        # ------------------------------------------------------------------
        # 4. Tag CODEC_DIAG (0x6362f6a0 / 0x6362f6a2 and 0x6362f700 / 0x6362f702)
        # ------------------------------------------------------------------
        fmt_va = scratch + 0x14000
        mu.mem_write(fmt_va, b"test=%d\x00")
        for fn_cd, end_cd in ((0x6362F6A0, 0x6362F6F8), (0x6362F700, 0x6362F758)):
            for r2_lvl in (0, 3, 1):
                r_cd, qs_cd = run_fn(
                    fn_cd,
                    (0, 0, r2_lvl, fmt_va),
                    stack_words=(42,),
                    extra=((0x64386FAC, struct.pack("<I", 1)), (0x64386FA4, b"\x01")),
                )
                if r2_lvl in (0, 3):
                    self.assertEqual(r_cd, 0)
                    self.assertEqual(qs_cd, [])
                else:
                    self.assertTrue(len(qs_cd) > 0)
            self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (fn_cd,), fn_cd, end_cd) - executed)), [])

        # ------------------------------------------------------------------
        # 5. Tag SFR_ERR_NOTREADY (0x63a88758 and 0x63a84b64)
        # ------------------------------------------------------------------
        # 0x63a87f68 returns 0x6414fba8 when guard word 0x643a7900 == 1
        ctx_sfr = 0x6414FBA8
        for src_h, held_h in ((0xFFFF, 0xFFFF), (0x1234, 0xFFFF), (0x1234, 0x0001)):
            r_sfr, _ = run_fn(
                0x63A88758,
                (scratch + 0x15000, 0, 0, 0),
                extra=(
                    (0x643A7900, struct.pack("<I", 1)),
                    (ctx_sfr + 0x55C, struct.pack("<H", src_h)),
                    (ctx_sfr + 0x7BC, struct.pack("<H", held_h)),
                    (ctx_sfr + 0x85A, b"\x00"),
                ),
            )
            self.assertEqual(r_sfr, 8 if src_h == 0xFFFF else 0)
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x63A88758,), 0x63A88758, 0x63A887CC) - executed)), [])

        obj_4b64 = scratch + 0x16000
        for src_h, held_h in ((0xFFFF, 0xFFFF), (0x1234, 0xFFFF), (0x1234, 0x0001)):
            mu.mem_write(obj_4b64, b"\x00" * 0x500)
            r_4b, _ = run_fn(
                0x63A84B64,
                (obj_4b64, 0, 0, 0),
                extra=(
                    (obj_4b64 + 0x200, struct.pack("<H", src_h)),
                    (obj_4b64 + 0x24C, struct.pack("<H", held_h)),
                    (obj_4b64 + 0x3A2, b"\x00"),
                ),
            )
            self.assertEqual(r_4b, 8 if src_h == 0xFFFF else 0)
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x63A84B64,), 0x63A84B64, 0x63A84BBC) - executed)), [])

        # ------------------------------------------------------------------
        # 6. Tag IMLDECSTAT (0x639c1bc4, 0x639c1f50, 0x639c2fa8)
        # ------------------------------------------------------------------
        dec_obj = scratch + 0x20000  # size >= 0x46000 so +0x45c00 stays inside scratch
        dec_sub = scratch + 0x68000
        dec_sm = scratch + 0x69000
        dec_id = scratch + 0x6A000
        dec_arg1 = scratch + 0x6B000
        dec_arg2 = scratch + 0x6C000
        # Populate dec_obj: [dec_obj]=dec_id, [dec_obj+4]=dec_sub, [dec_sub]=dec_sm, [dec_sm+4]=0x12 (transitions 0x12 -> 0x13!)
        base_dec_extra = (
            (dec_id, b"\x02"),
            (dec_obj, struct.pack("<2I", dec_id, dec_sub)),
            (dec_sub, struct.pack("<I", dec_sm)),
            (dec_sm + 4, struct.pack("<I", 0x12)),
            (0x64386FAC, struct.pack("<I", 1)),
            (0x64386FA4, b"\x01"),
        )
        run_fn(0x639C2FA8, (dec_obj, 0, 0, 0), extra=base_dec_extra)
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x639C2FA8,), 0x639C2FA8, 0x639C2FF4) - executed)), [])

        # Peer sync handler on Imola UIPC queue q_iml (0x639d3aa4): shifts bitmask [r1] right by 1;
        # when shifted-out bit == 1 writes [msg+6]=0x1111 & [msg+2]=0 (RPC ok), else [msg+6]=0 (RPC error)
        cb_iml = cb_stub + 0x20
        mask_addr = scratch + 0x6D000
        mu.mem_write(cb_iml, bytes.fromhex("0a7853080b702cbf41f211130023c3800022428000207047"))
        q_iml = struct.unpack_from("<I", img, 0x639D3AA4 - AVCAM_BASE)[0]

        def run_iml_with_mask(fn_iml: int, st_val: int, mask_val: int) -> None:
            mu.mem_write(layout[".bss"], uipc_bss_snap)
            mu.mem_write(region, uipc_reg_snap)
            mu.mem_write(0x64180000, img_rw_snap)
            mu.reg_write(UC_ARM_REG_R0, q_iml)
            mu.reg_write(UC_ARM_REG_R1, scratch + 0x6E000)
            mu.reg_write(UC_ARM_REG_R2, cb_iml | 1)
            mu.reg_write(UC_ARM_REG_R3, mask_addr)
            mu.reg_write(UC_ARM_REG_SP, threads + 0x8F00)
            mu.reg_write(UC_ARM_REG_LR, ret_base)
            mu.emu_start(fn_map["osal_reg_sync_msg_queue_cb"], ret_base, count=50_000)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)
            run_fn(
                fn_iml,
                (dec_obj, dec_arg1, dec_arg2, 0),
                extra=base_dec_extra + ((dec_obj + 0x1888, struct.pack("<I", st_val)), (mask_addr, bytes([mask_val]))),
                reset_uipc=False,
            )

        # 0x639c1bc4 across state {0, 1, 2} and RPC success/error masks -> 100% instruction coverage
        for st_1888, m_v in ((0, 0b00), (0, 0b01), (1, 0b00), (1, 0b01), (1, 0b11), (2, 0b00)):
            run_iml_with_mask(0x639C1BC4, st_1888, m_v)
        self.assertIn(0x639C1C8A, executed)
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x639C1BC4, 0x639C1C8A), 0x639C1BC4, 0x639C1CEE) - executed)), [])

        # 0x639c1f50 across state {0, 1} and RPC success/error masks -> 100% instruction coverage
        for st_1888, m_v in ((0, 0b000), (0, 0b001), (1, 0b000), (1, 0b001), (1, 0b101), (1, 0b111)):
            run_iml_with_mask(0x639C1F50, st_1888, m_v)
        self.assertIn(0x639C2002, executed)
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x639C1F50, 0x639C1FF6, 0x639C2002), 0x639C1F50, 0x639C200A) - executed)), [])


if __name__ == "__main__":
    unittest.main()
