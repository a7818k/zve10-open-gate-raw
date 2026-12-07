"""UIPC-linked Unicorn verification for all 7 remaining S2C MMIO pages, tags ASTRA & CC, and 22 S2C functions (E5004).

Links unmodified ILCE-6400 v2.00 ``av-cam.bin`` (SHA-256 90d515cf...) with ``osal_uipc.ko``
(SHA-256 3743275b..., initialized via ``k_uipc_init`` per E1909/E3001) and verifies with
zero non-UIPC service calls and zero synthesized callee returns:
1. All 7 remaining real S2C MMIO pages (LOCATED -> SPEC_READY, bringing S2C MMIO to 19/19 = 100%):
   0xf3000000 (CamPig0/SGC0, IRQ 36 per E0569 & live-oracle E2291), 0xf3010000 (CamCore0),
   0xf3100000 (CamPig1/SGC1), 0xf3003000 (CAM-HEAD_0), 0xf3103000 (CAM-HEAD_1),
   0xf3014000 (NR_STL0), and 0xf3114000 (NR_STL1).
2. S2C tags ASTRA and CC (DECOMPILED -> SPEC_READY) across all quiet and formatted UIPC routes.
3. 22 S2C indexed functions (UNMAPPED -> SPEC_READY):
   - 6 FW:/YC: hardware dumpers: 0x63756cb8 (true 0x63756cb4), 0x63756ef0, 0x63950b9e
     (true 0x63950b98), 0x6395103a (true 0x63951038), 0x63951512 (true 0x63951510),
     0x6395162a (true 0x63951628);
   - Exif/MakerNote hardware serializer 0x63bb4610..0x63bb5930 (note: 0x63bb52ec = 0x009bb506
     is an in-function literal-pool offset inside 0x63bb5104..0x63bb534b, left UNMAPPED)
     and CamCore0 bank 0x638492ac (all 108 routines in 0x638492ac..0x6384b00c);
   - 9 [TRK]/[FACE]/[Staple] async UIPC senders: 0x637658c0, 0x63765934, 0x63769d5c,
     0x63769d90, 0x63769dc4, 0x63774388, 0x637743f8, 0x63774434, 0x63774470;
   - 5 [TRK]/[STAPLE] sync UIPC senders: 0x6376ad4e (true 0x6376ad48), 0x6376bdb6
     (true 0x6376bdb0), 0x63772fba (true 0x63772fb4), 0x63773b86 (true 0x63773b80),
     0x63774812 (true 0x6377480c).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import unittest

import unicorn as u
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


class TestAvcamS2cCamcorePagesAndUipcContracts(unittest.TestCase):
    """Offline CI + real UIPC-linked Unicorn verification for E5004."""

    def test_cleanroom_astra_crop_extract_and_live_campig0_oracle(self) -> None:
        """Offline CI check of ASTRA crop-bits extraction and E2291 live 0xf3000000 dump."""
        live_diff_path = PROJECT_ROOT / "docs" / "avcam-map" / "live-mmio-msc-vs-liveview.jsonl"
        rows = [json.loads(ln) for ln in live_diff_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        by_page = {int(r["page"], 16): r for r in rows}
        self.assertIn(0xF3000000, by_page)
        self.assertGreater(by_page[0xF3000000]["changed_count"], 0)

        # Clean-room synthetic Thumb routine matching ASTRA bit-0 gate & bits 1..2 extraction:
        # ldrb r1, [r1]; tst r1, #1; beq +8; and r1, r1, #6; asrs r1, r1, #1; str r1, [r0]; bx lr
        code = bytes.fromhex("097811f0010f04d001f00601491001607047")
        vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        vm.mem_map(0x10000, 0x1000)
        vm.mem_map(0x20000, 0x1000)
        vm.mem_map(0x30000, 0x1000)
        vm.mem_write(0x10000, code)
        for gate, exp_written in ((0x00, 0xDEAD), (0x01, 0), (0x03, 1), (0x05, 2), (0x07, 3)):
            vm.mem_write(0x20000, struct.pack("<I", 0xDEAD))
            vm.mem_write(0x20100, bytes([gate]))
            vm.reg_write(UC_ARM_REG_R0, 0x20000)
            vm.reg_write(UC_ARM_REG_R1, 0x20100)
            vm.reg_write(UC_ARM_REG_LR, 0x30001)
            vm.emu_start(0x10001, 0x30000, count=20)
            self.assertEqual(struct.unpack("<I", vm.mem_read(0x20000, 4))[0], exp_written)

    def test_real_uipc_linked_s2c_camcore_pages_tags_and_22_functions(self) -> None:
        """Full linked av-cam.bin + osal_uipc.ko Unicorn verification for E5004."""
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            self.skipTest("Local extracted ILCE-6400 2.00 firmware images not present")

        img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        uipc = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko").read_bytes()
        self.assertEqual(hashlib.sha256(img).hexdigest(), AVCAM_SHA256)
        self.assertEqual(hashlib.sha256(uipc).hexdigest(), OSAL_UIPC_SHA256)

        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
        layout = {".text": 0x100000, ".rodata": 0x108000, ".rodata.str1.1": 0x109000, ".data": 0x10A000, ".bss": 0x10B000}
        ext_base, ret_base, threads, tasks = 0x110000, 0x111000, 0x200000, 0x220000
        region, scratch, svc_stub, sync_cb_va = 0x400000, 0x700000, 0x620000, 0x621000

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

        # Record executed PCs only within our target av-cam.bin functions/banks for fast coverage checks
        for lo_t, hi_t in (
            (0x63756CB0, 0x63757050),
            (0x637658C0, 0x63774880),
            (0x638492A0, 0x6384B010),
            (0x638AA590, 0x638AA5B8),
            (0x6392CFE4, 0x6392D018),
            (0x63950B98, 0x63951750),
            (0x63BB4610, 0x63BB5A70),
            (0x63BECE48, 0x63BECF20),
            (0x63CC09B0, 0x63CD0480),
        ):
            mu.hook_add(UC_HOOK_CODE, lambda _u, pc, _s, _d: executed.add(pc), begin=lo_t, end=hi_t)

        def run_fn(
            entry: int,
            r_args: tuple[int, int, int, int] = (0, 0, 0, 0),
            *,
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
            for r, v in zip(regs, r_args):
                mu.reg_write(r, v & 0xFFFFFFFF)
            mu.reg_write(UC_ARM_REG_SP, threads + 0x8F00)
            mu.reg_write(UC_ARM_REG_LR, ret_base | 1)
            mu.emu_start(entry | 1, stop, count=count)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), stop)
            self.assertEqual(non_uipc, [], f"Non-UIPC slots hit in {entry:#x}: {non_uipc}")
            return mu.reg_read(UC_ARM_REG_R0), list(snd_queues)

        # ------------------------------------------------------------------
        # 1. All 6 FW:/YC: MMIO dumpers (0xf3000000, 0xf3100000, 0xf3003000, 0xf3103000,
        #    0xf3014000, 0xf3114000, plus AIF/IIF/ARC) run end-to-end through osal_uipc.ko
        # ------------------------------------------------------------------
        mu.mem_write(0xF3014A00, struct.pack("<4I", 0x101, 0x102, 0x103, 0x104))
        mu.mem_write(0xF3114A00, struct.pack("<4I", 0x201, 0x202, 0x203, 0x204))
        mu.mem_write(0xF3003480, struct.pack("<I", 0x301))
        mu.mem_write(0xF3103480, struct.pack("<I", 0x401))

        for entry_va, lo_va, hi_va in (
            (0x63756CB4, 0x63756CB4, 0x63756E5C),
            (0x63756EF0, 0x63756EF0, 0x63756FFE),
            (0x63951038, 0x63951038, 0x639514A2),
            (0x63951510, 0x63951510, 0x639515C8),
            (0x63951628, 0x63951628, 0x639516E0),
        ):
            _, qs = run_fn(entry_va)
            self.assertIn(0x8F013A, qs)
            cfg = _cfg_thumb(img, (entry_va,), lo_va, hi_va)
            self.assertEqual(sorted(hex(x) for x in (cfg - executed)), [])

        # 0x63950b9e (true entry 0x63950b98): test [ptr+0x1c0] in 4..6 (bls taken) vs outside 4..6 (fallthrough)
        w0_95, w1_95 = struct.unpack_from("<2I", img, 0x63950EE4 - AVCAM_BASE)
        got_950 = (0x63950BA0 + w0_95 + w1_95) & 0xFFFFFFFF
        ptr_950 = struct.unpack_from("<I", img, got_950 - AVCAM_BASE)[0]
        for b1c0 in (0, 5):
            _, qs = run_fn(0x63950B98, extra=((ptr_950 + 0x1C0, bytes([b1c0])),))
            self.assertIn(0x8F013A, qs)
        cfg_950 = _cfg_thumb(img, (0x63950B98,), 0x63950B98, 0x63950EE4)
        self.assertEqual(sorted(hex(x) for x in (cfg_950 - executed)), [])

        # ------------------------------------------------------------------
        # 2. Exif/MakerNote hardware serializer 0x63bb4610..0x63bb5930 (0xf3003000 & 0xf3103000;
        #    spans in-function constant pool 0x63bb5104..0x63bb534b via 0x63bb5100: b #0x63bb534c)
        # ------------------------------------------------------------------
        # Resolve r7 flag-object GOT slot in 0x63bb4610 (ldr.w r8, [pc, #0x1c] at 0x63bb4616 -> 0x63bb4634;
        # ldr.w r3, [pc, #0xaac] at 0x63bb4660 -> 0x63bb5110)
        got_base_bb = (0x63BB4624 + struct.unpack_from("<I", img, 0x63BB4634 - AVCAM_BASE)[0]) & 0xFFFFFFFF
        off_r7_a = struct.unpack_from("<I", img, 0x63BB5110 - AVCAM_BASE)[0]
        ptr_r7_a = struct.unpack_from("<I", img, ((got_base_bb + off_r7_a) & 0xFFFFFFFF) - AVCAM_BASE)[0]

        # Bind runtime-patched RAM tag-table src_ptr==0 entries in .data 0x645654c8..0x64566320
        data_tbl_blob = bytearray(img[0x645654C8 - AVCAM_BASE : 0x64566320 - AVCAM_BASE])
        for rec_off in range(0, len(data_tbl_blob), 8):
            _tid, width, pad, src_ptr = struct.unpack_from("<HBBI", data_tbl_blob, rec_off)
            if width in (1, 2, 4) and pad == 0 and src_ptr == 0:
                struct.pack_into("<I", data_tbl_blob, rec_off + 4, scratch + 0x500)
        data_tbl_patch = bytes(data_tbl_blob)

        for mode, fill in ((0, 0x00), (0, 0xFF), (1, 0x01), (2, 0x00)):
            mu.mem_write(scratch, b"\x00" * 0x4000)
            run_fn(
                0x63BB4610,
                (mode, scratch + 0x1000, scratch + 0x100, 0),
                extra=(
                    (ptr_r7_a + 3, bytes([fill]) * 0x1E),
                    (0x645654C8, data_tbl_patch),
                    (0x643F75C8 + 0x7C, struct.pack("<I", 0x80000)),
                ),
                count=2_000_000,
            )
        cfg_bb = _cfg_thumb(img, (0x63BB4610,), 0x63BB4610, 0x63BB5934)
        self.assertEqual(sorted(hex(x) for x in (cfg_bb - executed)), [])

        # ------------------------------------------------------------------
        # 3. CamCore0 bank 0x638492ac (0xf3000000 & 0xf3010000, all 108 routines in 0x638492ac..0x6384b00c)
        #    plus CamCore +0x3xxx, +0x10xxx, +0x14xxx leaf banks on both 0xf3000000 and 0xf3100000
        # ------------------------------------------------------------------
        # Populate singleton pointer holders [0x642fdba8] and [0x642fe098] with scratch buffers
        run_fn(
            0x638492AC,
            extra=(
                (0x642FDBA8, struct.pack("<I", scratch + 0x20000)),
                (0x642FE098, struct.pack("<I", scratch + 0x21000)),
            ),
        )
        for sub_va in (0x638493E4, 0x6384944C):
            run_fn(sub_va, (scratch + 0x100, 0, 0, 0), reset_uipc=False)
        ptrs_849 = sorted(
            {
                struct.unpack_from("<I", img, off)[0] & ~1
                for off in range(0, len(img) - 3, 4)
                if (struct.unpack_from("<I", img, off)[0] & 1)
                and 0x638492AC <= (struct.unpack_from("<I", img, off)[0] & ~1) < 0x6384B00C
            }
        )
        self.assertEqual(len(ptrs_849), 105)
        for p_va in ptrs_849:
            run_fn(p_va, (scratch + 0x200, 0, 0, 0), reset_uipc=False)

        # Replay CamCore +0x3xxx, +0x10xxx, +0x14xxx leaf writers/readers across CamCore0 and CamCore1
        for cam_base in (0xF3000000, 0xF3100000):
            for leaf_va, arg1, arg2, arg3 in (
                (0x63CC80EC, 0x12, 0x34, 0),      # +0x3180 (CAM-HEAD)
                (0x63CC95F0, 0x56, 0x78, 0),      # +0x3c00 (CAM-HEAD CHO)
                (0x63CC992E, 0x9A, 0, 0),         # +0x3380 (CAM-HEAD ZDL)
                (0x63CC13E0, 1, 0, 0),            # +0x1001c (CamCore)
                (0x63CCDD10, 0x400, 0, 0),        # +0x10a38 (CamCore CC WB R)
                (0x63CC09C0, 0, 0, 0),            # +0x14300 (NR_STL)
                (0x63CC99A8, 0x1234, 0, 0),       # +0x14100 (NR_STL)
                (0x63CCD802, 0x3FF, 0, 0),        # +0x14204[10:0] (NR_STL)
                (0x63CCE592, 0x7FF, 0, 0),        # +0x14800.. (NR_STL)
            ):
                run_fn(leaf_va, (cam_base, arg1, arg2, arg3), reset_uipc=False)

        # ------------------------------------------------------------------
        # 4. S2C Tag CC (0x63bece48..0x63becf1a) & Tag ASTRA (0x638aa590, 0x6392cfe4)
        # ------------------------------------------------------------------
        # CC: 0x63bece48 (r0 = cam_mgr, r1 = unused, r2 = cfg_r6)
        # Resolve CC singleton GOT slot (ldr r4, [pc, #0xc4] at 0x63bece54 -> 0x63becf1c; ldr r3, [pc, #0xa8] at 0x63bece76 -> 0x63becf20)
        got_cc = (0x63BECE5A + struct.unpack_from("<I", img, 0x63BECF1C - AVCAM_BASE)[0] + struct.unpack_from("<I", img, 0x63BECF20 - AVCAM_BASE)[0]) & 0xFFFFFFFF
        ptr_cc_sing = struct.unpack_from("<I", img, got_cc - AVCAM_BASE)[0]
        mgr_cc = scratch + 0x4000
        cfg_cc = scratch + 0x6000
        for b7c8, sub_mmio, b_cfg4, b_sing10 in (
            (0, 0, 0, 0),
            (1, 0xF3000000, 1, 0),
            (0, 0xF3000000, 1, 1),
            (1, 0xF3100000, 1, 1),
        ):
            mu.mem_write(mgr_cc, b"\x00" * 0x1000)
            mu.mem_write(0xF3010000, b"\x00" * 0x1000)
            mu.mem_write(0xF3110000, b"\x00" * 0x1000)
            sub_off = 0x75C + (2 if b7c8 else 0) * 0x14
            holder_a = mgr_cc + 0x900
            holder_b = mgr_cc + 0x920
            extra_cc = (
                (mgr_cc + 0x7C8, bytes([b7c8])),
                (mgr_cc + sub_off + 4, struct.pack("<I", sub_mmio)),
                (mgr_cc + sub_off + 0x0C, struct.pack("<I", holder_a if b_sing10 else 0)),
                (mgr_cc + sub_off + 0x10, struct.pack("<I", holder_b if b_sing10 else 0)),
                (holder_a + 4, struct.pack("<I", 0xF3000000)),
                (holder_b + 4, struct.pack("<I", 0xF3100000)),
                (cfg_cc + 4, bytes([b_cfg4])),
                (ptr_cc_sing + 0x10, bytes([b_sing10])),
                (ptr_cc_sing + 0xBE, struct.pack("<7H", 0x100, 0x200, 0x210, 0x180, 0x3FF, 0x3FE, 0x3FD)),
            )
            _, qs = run_fn(0x63BECE48, (mgr_cc, 0, cfg_cc, 0), extra=extra_cc)
            if sub_mmio and b_cfg4 and b_sing10:
                self.assertIn(0x8F013A, qs)
                exp_mmio = 0xF3110000 if b7c8 else 0xF3010000
                self.assertEqual(struct.unpack("<I", mu.mem_read(exp_mmio + 0x1C, 4))[0], 1)
                self.assertEqual(
                    struct.unpack("<8I", mu.mem_read(exp_mmio + 0xA38, 32)),
                    (0x100, 0x200, 0x210, 0x180, 0, 0x3FF, 0x3FE, 0x3FD),
                )
        cfg_cc_ins = _cfg_thumb(img, (0x63BECE48,), 0x63BECE48, 0x63BECF1C)
        self.assertEqual(sorted(hex(x) for x in (cfg_cc_ins - executed)), [])

        # ASTRA: 0x638aa590..0x638aa5b4 and 0x6392cfe4..0x6392d012
        ctx_astra = scratch + 0x8000
        for gate in (0x00, 0x01, 0x03, 0x05, 0x07):
            mu.mem_write(ctx_astra + 0x580, struct.pack("<I", 0xDEAD))
            _, qs = run_fn(0x638AA590, (ctx_astra, 0, 0, 0), extra=((0x643335CE, bytes([gate])),))
            if gate & 1:
                self.assertIn(0x8F013A, qs)
                self.assertEqual(struct.unpack("<I", mu.mem_read(ctx_astra + 0x580, 4))[0], (gate >> 1) & 3)
            else:
                self.assertEqual(struct.unpack("<I", mu.mem_read(ctx_astra + 0x580, 4))[0], 0xDEAD)
        for gate, old_63e in ((0x00, 0), (0x10, 0)):
            mu.mem_write(ctx_astra + 0x63E, bytes([old_63e]))
            _, qs = run_fn(0x6392CFE4, (ctx_astra, 1, 0, 0), stop=0x6392D012, extra=((0x643335CE, bytes([gate])),))
            if gate & 0x10:
                self.assertIn(0x8F013A, qs)
                self.assertEqual(mu.mem_read(ctx_astra + 0x63E, 1)[0], 1)
            else:
                self.assertEqual(mu.mem_read(ctx_astra + 0x63E, 1)[0], 0)
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x638AA590,), 0x638AA590, 0x638AA5B6) - executed)), [])
        self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (0x6392CFE4,), 0x6392CFE4, 0x6392D012) - executed)), [])

        # ------------------------------------------------------------------
        # 5. 9 [TRK]/[FACE]/[Staple] async UIPC senders (normal alloc + OOM error-log branch)
        # ------------------------------------------------------------------
        # 0x637658c0..0x63765934 return int (0 ok, 1 OOM); 0x63769d5c..0x63769dc4 are void
        # (r0 holds 0x63763f6c bool 1 on ok, logger scratch on OOM); 0x63774388..0x63774470 return int (0 ok, 3 OOM)
        async_senders = (
            (0x637658C0, 0x637658F4, 0, 1),
            (0x63765934, 0x63765968, 0, 1),
            (0x63769D5C, 0x63769D8C, 1, None),
            (0x63769D90, 0x63769DC0, 1, None),
            (0x63769DC4, 0x63769DF6, 1, None),
            (0x63774388, 0x637743F2, 0, 3),
            (0x637743F8, 0x6377442E, 0, 3),
            (0x63774434, 0x6377446A, 0, 3),
            (0x63774470, 0x637744A6, 0, 3),
        )
        # Snapshot a genuine pool-exhausted osal_uipc.ko state by draining the 3-byte and 0x1DC-byte slab pools
        mu.mem_write(layout[".bss"], uipc_bss_snap)
        mu.mem_write(region, uipc_reg_snap)
        for sz in (3, 0x1DC):
            for _ in range(16384):
                mu.reg_write(UC_ARM_REG_R0, 0x000B047E)
                mu.reg_write(UC_ARM_REG_R1, scratch + 0xB000)
                mu.reg_write(UC_ARM_REG_R2, sz)
                mu.reg_write(UC_ARM_REG_R3, 0)
                mu.reg_write(UC_ARM_REG_SP, threads + 0x8F00)
                mu.reg_write(UC_ARM_REG_LR, ret_base)
                mu.emu_start(fn_map["osal_valloc_msg_wait"], ret_base, count=50_000)
                if mu.reg_read(UC_ARM_REG_R0) != 0:
                    break
            self.assertNotEqual(mu.reg_read(UC_ARM_REG_R0), 0)
        uipc_oom_bss = bytes(mu.mem_read(layout[".bss"], 0x3000))
        uipc_oom_reg = bytes(mu.mem_read(region, 0x100000))

        for fn_va, end_va, ok_ret, err_ret in async_senders:
            # Normal allocation + enqueue on 0x000b047e
            r0_ok, qs_ok = run_fn(fn_va, (scratch + 0xA000, 1, 2, scratch + 0xA300))
            self.assertEqual(r0_ok, ok_ret)
            self.assertIn(0x000B047E, qs_ok)
            # Genuine exhausted-pool state -> osal_valloc_msg_wait returns UIPC OOM error -> error-log branch!
            r0_err, qs_err = run_fn(
                fn_va,
                (scratch + 0xA000, 1, 2, scratch + 0xA300),
                extra=(
                    (layout[".bss"], uipc_oom_bss),
                    (region, uipc_oom_reg),
                    (0x644939CE, b"\x06"),
                    (0x641DD018, struct.pack("<I", 0x200)),
                ),
            )
            self.assertNotIn(0x000B047E, qs_err)
            if err_ret is not None:
                self.assertEqual(r0_err, err_ret)
            self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (fn_va,), fn_va, end_va) - executed)), [])

        # ------------------------------------------------------------------
        # 6. 5 [TRK]/[STAPLE] sync UIPC senders (0x6376ad48, 0x6376bdb0, 0x63772fb4, 0x63773b80, 0x6377480c)
        # ------------------------------------------------------------------
        # Peer sync handler on Linux queue 0x00910040 invoked by osal_uipc.ko __default_cb(r0=sp+0x10, r1=user_data):
        # str r1, [r0, #4]; movs r0, #0; bx lr  (41 60 00 20 70 47) -> writes user_data into [sp+0x14]
        mu.mem_write(sync_cb_va, bytes.fromhex("416000207047"))

        sync_senders = (
            (0x6376AD48, 0x6376AD9A, 0x20),
            (0x6376BDB0, 0x6376BE02, 0x23),
            (0x63772FB4, 0x63773006, 0x22),
            (0x63773B80, 0x63773BD2, 0x21),
            (0x6377480C, 0x6377485E, 0x24),
        )
        for fn_va, end_va, flag_off in sync_senders:
            # Resolve GOT pointer [r3, r2] and sync queue ID (0x00910040 at fn_va + 0x54)
            w0_s, w1_s = struct.unpack_from("<2I", img, fn_va + 0x58 - AVCAM_BASE)
            got_s = ((fn_va + 4 + 4) + w0_s + w1_s) & 0xFFFFFFFF
            obj_s = struct.unpack_from("<I", img, got_s - AVCAM_BASE)[0]
            q_id = struct.unpack_from("<I", img, fn_va + 0x54 - AVCAM_BASE)[0]
            self.assertEqual(q_id, 0x00910040)

            # Path A: [obj_s + flag_off] == 0 -> immediate return
            run_fn(fn_va, extra=((obj_s + flag_off, b"\x00"),))
            # Path B: [obj_s + flag_off] == 1, unregistered queue -> osal_snd_sync_direct != 0 -> logs via 0x63763eb4
            run_fn(fn_va, extra=((obj_s + flag_off, b"\x01"), (0x641DD018, struct.pack("<I", 0x200))))
            # Path C: register sync callback on 0x00910040 via osal_reg_sync_msg_queue_cb(q_id, &handle, cb, peer_status)
            for peer_status in (0, 5):
                mu.mem_write(layout[".bss"], uipc_bss_snap)
                mu.mem_write(region, uipc_reg_snap)
                mu.mem_write(0x64180000, img_rw_snap)
                mu.reg_write(UC_ARM_REG_R0, q_id)
                mu.reg_write(UC_ARM_REG_R1, scratch + 0xC000)
                mu.reg_write(UC_ARM_REG_R2, sync_cb_va | 1)
                mu.reg_write(UC_ARM_REG_R3, peer_status)
                mu.reg_write(UC_ARM_REG_SP, threads + 0x8F00)
                mu.reg_write(UC_ARM_REG_LR, ret_base)
                mu.emu_start(fn_map["osal_reg_sync_msg_queue_cb"], ret_base, count=50_000)
                self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0)
                run_fn(
                    fn_va,
                    extra=((obj_s + flag_off, b"\x01"), (0x641DD018, struct.pack("<I", 0x200))),
                    reset_uipc=False,
                )
            self.assertEqual(sorted(hex(x) for x in (_cfg_thumb(img, (fn_va,), fn_va, end_va) - executed)), [])


if __name__ == "__main__":
    unittest.main()
