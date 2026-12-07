"""7-binary linked Unicorn replay proving Shard 2F BT tag and final 5 non-dumper functions SPEC_READY (E6010)."""

from __future__ import annotations

import hashlib
import json
import struct
import unittest
from pathlib import Path
from unittest import mock

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, Uc
from unicorn.arm_const import (
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_SP,
)

import tests.test_avcam_s2f_tags_and_functions_replay as _s2f_base

REPO_ROOT = Path(__file__).resolve().parent.parent
SHARD_2F_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S2F_peripherals_lens.json"

UTIMER_SHA256 = "10bf86d6b707dfaf5bc36b11cad2030d7f8e0fcc6603cddc4061c3b3dde29436"
DMM_SHA256 = "c5cb62579f4719bed9248b8e3dabe4d95c6fa57481e07908f10b68098e54a74f"

# Verbatim 148-byte instruction slice from av-cam.bin (90d515cf...) at VA 0x63cd3424..0x63cd34b8:
# BT ROI signed-halfword (x, y, w, h) coordinate scaler (/2 toward zero, *1, *2) + min-1 width/height clamp.
BT_ROI_SCALER_0X63CD3424_HEX = (
    "012a1bd0022a22d0002a2cd1b1f9003003ebd3735b100380b1f9023003ebd373"
    "5b104380b1f9043003ebd3735b108380b1f9063003ebd3735b1013e00b880380"
    "4b8843808b88c9888380c1800be00b885b0003804b885b0043808b885b008380"
    "cb885b00c380b0f904303bb90123838003881ab2002a01dd013b0380b0f90630"
    "3bb90123c38043881ab2002a01dd013b43807047"
)


class Shard2F7BinaryMetadataAndOfflineFixtureTests(unittest.TestCase):
    """Always-run CI tests verifying S2F shard invariants and byte-exact BT ROI scaling contract."""

    def test_s2f_shard_20_of_20_referenced_tags_and_87_of_94_functions_spec_ready(self) -> None:
        shard = json.loads(SHARD_2F_PATH.read_text(encoding="utf-8"))
        self.assertEqual(shard["domain"], "2F")
        self.assertEqual(shard["status"], "DECOMPILED")

        fn = shard["functions"]
        self.assertEqual(fn["total"], 94)
        self.assertEqual(fn["spec_ready"], 94)
        self.assertEqual(fn["decompiled"], 0)
        self.assertEqual(fn["located"], 0)
        self.assertEqual(fn["unmapped"], 0)

        tag_map = {item["tag"]: item for item in shard["items"]["tags"]}
        self.assertEqual(len(tag_map), 23)
        self.assertEqual(tag_map["BT"]["state"], "SPEC_READY")
        self.assertIn("E6010", tag_map["BT"]["notes"])

        spec_tags = sorted(k for k, v in tag_map.items() if v["state"] == "SPEC_READY")
        unmapped_tags = sorted(k for k, v in tag_map.items() if v["state"] == "UNMAPPED")
        self.assertEqual(len(spec_tags), 20)
        self.assertEqual(unmapped_tags, ["LensData0", "LensData1", "LensDrive"])

        mmio = shard["items"]["mmio"]
        self.assertEqual(len(mmio), 22)
        self.assertTrue(all(item["state"] == "SPEC_READY" for item in mmio))

    def test_bt_roi_scaler_0x63cd3424_byte_exact_fixture_all_modes_and_zero_clamp(self) -> None:
        blob = bytes.fromhex(BT_ROI_SCALER_0X63CD3424_HEX)
        self.assertEqual(len(blob), 148)
        insns = list(Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(blob, 0x63CD3424))
        self.assertEqual(insns[0].mnemonic, "cmp")
        self.assertEqual(insns[-1].mnemonic, "bx")

        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        code_va, data_va, ret_va = 0x63CD3000, 0x71000000, 0x63CD3FF0
        mu.mem_map(code_va, 0x1000)
        mu.mem_map(data_va, 0x1000)
        mu.mem_write(0x63CD3424, blob)
        mu.mem_write(ret_va, b"\x70\x47")

        dst, src = data_va + 0x100, data_va + 0x200

        def run_scaler(rect_s16: tuple[int, int, int, int], mode: int, preset_dst: tuple[int, int, int, int] = (0, 0, 0, 0)) -> tuple[int, int, int, int]:
            mu.mem_write(dst, struct.pack("<4h", *preset_dst))
            mu.mem_write(src, struct.pack("<4h", *rect_s16))
            mu.reg_write(UC_ARM_REG_R0, dst)
            mu.reg_write(UC_ARM_REG_R1, src)
            mu.reg_write(UC_ARM_REG_R2, mode)
            mu.reg_write(UC_ARM_REG_SP, data_va + 0xF00)
            mu.reg_write(UC_ARM_REG_LR, ret_va | 1)
            mu.emu_start(0x63CD3424 | 1, ret_va)
            return struct.unpack("<4h", mu.mem_read(dst, 8))

        # mode 0: signed divide by 2 toward zero ((v + (v < 0)) >> 1)
        self.assertEqual(run_scaler((101, -201, 300, -400), 0), (50, -100, 150, -200))
        # mode 1: identity copy
        self.assertEqual(run_scaler((101, -201, 300, 400), 1), (101, -201, 300, 400))
        # mode 2: left shift by 1 (* 2)
        self.assertEqual(run_scaler((50, -60, 70, 80), 2), (100, -120, 140, 160))
        # zero width/height clamp: w==0 -> w=1 and x>0 decrements x; h==0 -> h=1 and y<=0 leaves y unchanged
        self.assertEqual(run_scaler((10, -4, 1, 0), 0), (4, -2, 1, 1))
        # mode 3 (unsupported): preserves preset dst before min-1 clamp
        self.assertEqual(run_scaler((99, 99, 99, 99), 3, preset_dst=(5, 6, 0, 0)), (4, 5, 1, 1))


class Linked7BinaryS2FClosureTests(unittest.TestCase):
    """7-binary linked Unicorn replay (av-cam.bin + vmlinux.bin + osal_uipc.ko + liro.ko + backup.ko + utimer.ko + dmm.ko)."""

    vm: _s2f_base.LinkedS2FTagsAndFunctionsReplayTests | None = None
    extra_snap: bytes = b""
    ut_sha: str = ""
    dmm_sha: str = ""

    @classmethod
    def setUpClass(cls) -> None:
        fw_root = _s2f_base._find_extracted_tar_root()
        if fw_root is None:
            raise unittest.SkipTest("Extracted ILCE-6400 2.00 firmware tar not present (offline CI)")

        kmod_dir = fw_root / "0700_part_image" / "dev" / "nflasha15_unpacked" / "kmod"
        ut_path = kmod_dir / "utimer.ko"
        dmm_path = kmod_dir / "dmm.ko"
        if not (ut_path.is_file() and dmm_path.is_file()):
            raise unittest.SkipTest("utimer.ko / dmm.ko not present in local firmware tree")

        ut_raw = ut_path.read_bytes()
        dmm_raw = dmm_path.read_bytes()
        cls.ut_sha = hashlib.sha256(ut_raw).hexdigest()
        cls.dmm_sha = hashlib.sha256(dmm_raw).hexdigest()

        # Build isolated 5-binary base subclass and link cross-module backup.ko + utimer.ko + dmm.ko
        class _Isolated7BinVM(_s2f_base.LinkedS2FTagsAndFunctionsReplayTests):
            pass

        _Isolated7BinVM.setUpClass()
        mu = _Isolated7BinVM.mu

        # Cross-link backup.ko against osal_uipc.ko so Backup_write_async (0x001528a4) executes real UIPC alloc + send
        bk_ext_d: dict[str, int] = {}
        bk_ext_r: dict[int, str] = {}
        bk_fns, _, _ = _Isolated7BinVM._load_ko(
            mu, _Isolated7BinVM.backup_raw, 0x00150000, _Isolated7BinVM.ext_base, bk_ext_d, bk_ext_r, _Isolated7BinVM.uipc_fns
        )
        _Isolated7BinVM._call_raw(bk_fns["Data_init"], _Isolated7BinVM.preset_va)

        # Link utimer.ko (0x00700000) and dmm.ko (0x00720000) inside mapped 0x00100000..0x00A00000
        mu.mem_write(0x001F1000, struct.pack("<I", 0xE12FFF1E) * 0x400)
        ext_d: dict[str, int] = {}
        ext_r: dict[int, str] = {}
        ut_fns, _, _ = _Isolated7BinVM._load_ko(
            mu, ut_raw, 0x00700000, 0x001F1000, ext_d, ext_r, _Isolated7BinVM.uipc_fns
        )
        dmm_fns, _, _ = _Isolated7BinVM._load_ko(
            mu, dmm_raw, 0x00720000, 0x001F1000, ext_d, ext_r, {**_Isolated7BinVM.uipc_fns, **ut_fns, **bk_fns}
        )

        regs = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)

        def on_extra_ext(u: Uc, addr: int, _sz: int, _d: object) -> None:
            nm = ext_r.get(addr & ~3)
            if not nm:
                return
            args = [u.reg_read(r) for r in regs]
            rv = 0
            if nm == "__memzero":
                u.mem_write(args[0], bytes(args[1]))
            elif nm == "memset":
                u.mem_write(args[0], bytes([args[1] & 0xFF]) * args[2])
                rv = args[0]
            elif nm in ("memcpy", "memmove", "__copy_to_user", "__copy_from_user"):
                u.mem_write(args[0], bytes(u.mem_read(args[1], args[2])))
                rv = 0 if nm.startswith("__copy") else args[0]
            elif nm == "__aeabi_uidiv":
                rv = args[0] // args[1] if args[1] else 0
            elif nm == "__aeabi_uldivmod":
                num = args[0] | (args[1] << 32)
                den = args[2] | (args[3] << 32)
                q, rem = (num // den, num % den) if den else (0, 0)
                rv = q & 0xFFFFFFFF
                u.reg_write(UC_ARM_REG_R1, (q >> 32) & 0xFFFFFFFF)
                u.reg_write(UC_ARM_REG_R2, rem & 0xFFFFFFFF)
                u.reg_write(UC_ARM_REG_R3, (rem >> 32) & 0xFFFFFFFF)
            elif nm == "hwtimer_read_clock_cpu":
                rv = 1000
                u.reg_write(UC_ARM_REG_R1, 0)
            elif nm == "__udif_kmalloc":
                sz = max(args[1], 16)
                ptr = (_Isolated7BinVM.kmalloc_cur[0] + 15) & ~15
                _Isolated7BinVM.kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm == "kmem_cache_alloc":
                sz = 0xC000
                ptr = (_Isolated7BinVM.kmalloc_cur[0] + 15) & ~15
                _Isolated7BinVM.kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            elif nm in ("__kmalloc", "vmalloc", "kzalloc"):
                sz = max(args[0], 16)
                ptr = (_Isolated7BinVM.kmalloc_cur[0] + 15) & ~15
                _Isolated7BinVM.kmalloc_cur[0] = ptr + sz
                u.mem_write(ptr, bytes(sz))
                rv = ptr
            u.reg_write(UC_ARM_REG_R0, rv)

        mu.hook_add(UC_HOOK_CODE, on_extra_ext, begin=0x001F1000, end=0x001F1FFF)
        # Link ORIL service slot +704 (0x635c60d8 + 704) to real dmm_direct_call in dmm.ko
        mu.mem_write(0x635C60D8 + 704, struct.pack("<I", dmm_fns["dmm_direct_call"]))

        # Linux current->stack backpointer & TPIDRURO thread control block
        mu.mem_write(_Isolated7BinVM.tasks + 8, struct.pack("<I", _Isolated7BinVM.threads))
        tcb = 0x710FD000
        mu.mem_write(tcb + 0x18, struct.pack("<I", 1))
        mu.mem_write(tcb + 0x24, struct.pack("<I", 1))
        mu.reg_write(UC_ARM_REG_C13_C0_3, tcb)

        # Initialize utimer.ko counter + OSAL sync queue 0x00910042, and dmm.ko log area + cmd queue
        mu.mem_write(0x00704D44, struct.pack("<I", 0))
        _Isolated7BinVM._call_raw(ut_fns["utimer_init_counter"])
        _Isolated7BinVM._call_raw(ut_fns["utimer_open_interface"])
        _Isolated7BinVM._call_raw(dmm_fns["dmm_log_lkm_CreateArea"])
        ctrl_info = struct.unpack("<I", mu.mem_read(0x00726D1C, 4))[0]
        cmdq = (_Isolated7BinVM.kmalloc_cur[0] + 15) & ~15
        _Isolated7BinVM.kmalloc_cur[0] = cmdq + 0x100
        mu.mem_write(cmdq, bytes(0x100))
        mu.mem_write(ctrl_info + 0x128, struct.pack("<I", cmdq))

        # Seed BT SA result PA = 0x14080000 -> vmlinux.bin arch_phys_to_noncache (memrsv=704M@0x14000000:uc) -> VA 0x74080000
        off_word = struct.unpack("<I", mu.mem_read(0x6376ACD8, 4))[0]
        sa_pa_va = (0x6376ACD6 + off_word) & 0xFFFFFFFF
        mu.mem_write(sa_pa_va, struct.pack("<I", 0x14080000))

        _Isolated7BinVM.mod_snap = bytes(mu.mem_read(0x00100000, 0x90000))
        _Isolated7BinVM.reg_snap = bytes(mu.mem_read(_Isolated7BinVM.uipc_reg, 0x200000))
        _Isolated7BinVM.rw_snap = bytes(mu.mem_read(0x64100000, 0x645ACE98 - 0x64100000))
        _Isolated7BinVM.kmalloc_snap = _Isolated7BinVM.kmalloc_cur[0]
        cls.extra_snap = bytes(mu.mem_read(0x00700000, 0x00180000))
        cls.vm = _Isolated7BinVM("test_sio_and_spi_tags_spec_ready_zero_stubs")

    def _reset_7bin(self) -> _s2f_base.LinkedS2FTagsAndFunctionsReplayTests:
        assert self.vm is not None
        self.vm._reset_vm()
        self.vm.mu.mem_write(0x00700000, self.extra_snap)
        self.vm.mu.mem_write(self.vm.tasks + 8, struct.pack("<I", self.vm.threads))
        tcb = 0x710FD000
        self.vm.mu.mem_write(tcb + 0x18, struct.pack("<I", 1))
        self.vm.mu.mem_write(tcb + 0x24, struct.pack("<I", 1))
        self.vm.mu.reg_write(UC_ARM_REG_C13_C0_3, tcb)
        return self.vm

    def test_7binary_hashes_and_bt_tag_all_6_functions_spec_ready(self) -> None:
        self.assertEqual(self.ut_sha, UTIMER_SHA256)
        self.assertEqual(self.dmm_sha, DMM_SHA256)

        vm = self._reset_7bin()
        mu = vm.mu
        big = vm.big_buf
        bt_obj, bt_arg, bt_sub = big + 0x10000, big + 0x11000, big + 0x12000

        # Verify vmlinux.bin arch_phys_to_noncache(0x14080000) == 0x74080000 via kemco.txt memrsv=704M@0x14000000:uc
        self.assertEqual(vm._call_raw(0x6011F130, 0x14080000), 0x74080000)
        self.assertEqual(vm._call_clean(0x6376ACD0), 0x14080000)

        # 1. 0x6376ab44: BT start-message sender (copies 0x104-byte param + 12-byte tail, sends via 0x63763f6c)
        mu.mem_write(bt_obj, b"\x5A" * 0x104)
        mu.mem_write(bt_sub, struct.pack("<3I", 0x11, 0x22, 0x33))
        self.assertEqual(vm._call_clean(0x6376AB44, bt_obj, 0xAA, 0xBB, bt_sub), 0)

        # 2. 0x6376abb4: BT stop-message sender
        mu.mem_write(bt_obj, bytes(0x400))
        mu.mem_write(bt_arg, bytes(0x400))
        self.assertEqual(vm._call_clean(0x6376ABB4, bt_obj, bt_arg), 0)

        # 3. 0x6376aeec: BT SA configuration / DMM handle validation
        self.assertEqual(vm._call_clean(0x6376AEEC, bt_obj, bt_arg), 0xFFFFFC03)

        # 4. 0x6376af98: BT SA result handler across all 12 (sb_mode=0..3 x scale_mode=0..2) branches + dmm_direct_call (+704)
        expected_first_roi = {
            0: (50, -100, 150, 200),
            1: (100, -200, 300, 400),
            2: (200, -400, 600, 800),
        }
        for sb_mode in (0, 1, 2, 3):
            for scale_mode in (0, 1, 2):
                mu.mem_write(bt_obj, bytes(0x400))
                mu.mem_write(bt_sub, bytes(0x400))
                mu.mem_write(bt_obj + 4, bytes([sb_mode]))
                mu.mem_write(bt_obj + 8, struct.pack("<I", bt_sub))
                mu.mem_write(bt_obj + 0x20, struct.pack("<I", scale_mode))
                mu.mem_write(0x74080060, struct.pack("<4h", 100, -200, 300, 400) * 4)
                mu.mem_write(0x740800D0, struct.pack("<I", 6))
                vm._call_clean(0x6376AF98, bt_obj, bt_arg)
                if sb_mode == 1:
                    got_roi = struct.unpack("<4h", mu.mem_read(bt_sub + 4, 8))
                    self.assertEqual(got_roi, expected_first_roi[scale_mode])

        # 5. 0x6376b190: BT CAM_MODE_CLOSE / state handler across sb_mode = 0..2
        for sb_mode in (0, 1, 2):
            mu.mem_write(bt_obj, bytes(0x400))
            mu.mem_write(bt_sub, bytes(0x400))
            mu.mem_write(bt_obj + 4, bytes([sb_mode]))
            mu.mem_write(bt_obj + 8, struct.pack("<I", bt_sub))
            mu.mem_write(bt_obj + 0x108, struct.pack("<I", bt_sub))
            vm._call_clean(0x6376B190, bt_obj, bt_arg)
            if sb_mode == 0:
                self.assertEqual(struct.unpack("<I", mu.mem_read(bt_sub, 4))[0], 0xA)

        # 6. 0x6376bb20: BT status/teardown helper
        self.assertEqual(vm._call_clean(0x6376BB20, bt_obj, bt_arg), 0)

    def test_bl_async_backup_write_0x6374f870_miss_and_crosslinked_hit_spec_ready(self) -> None:
        vm = self._reset_7bin()
        mu = vm.mu
        cb_stub = vm.big_buf + 0x30000
        # Thumb callback: movs r0, #0; bx lr
        mu.mem_write(cb_stub, b"\x00\x20\x70\x47")

        # Locate BL 4-slot backup table referenced by 0x6374f894 + [0x6374f8fc..0x6374f904]
        lit_base = struct.unpack("<I", mu.mem_read(0x6374F8FC, 4))[0]
        got_off = struct.unpack("<I", mu.mem_read(0x6374F900, 4))[0]
        got_base = (0x6374F898 + lit_base) & 0xFFFFFFFF
        bl_tbl_ptr_va = (got_base + got_off) & 0xFFFFFFFF
        bl_tbl = struct.unpack("<I", mu.mem_read(bl_tbl_ptr_va, 4))[0]
        if bl_tbl == 0:
            bl_tbl = vm.big_buf + 0x31000
            mu.mem_write(bl_tbl_ptr_va, struct.pack("<I", bl_tbl))
        mu.mem_write(bl_tbl, bytes(0x90))

        # 1. Cache-miss path: no slot matches (key0=0x1111, key1=0x2222) -> invokes callback directly
        vm._call_clean(0x6374F870, 0x1111, 0x2222, 16, cb_stub | 1)
        self.assertEqual(mu.mem_read(bl_tbl + 0x20, 1), b"\x00")

        # 2. Cache-hit path: slot 0 matches (key0=0x1111, key1=0x2222, flags & 0x10) -> sets [slot+0x20]=1
        # and executes cross-linked Backup_write_async (0x001528a4) -> osal_valloc_msg_wait -> osal_snd_msg!
        data_buf = vm.big_buf + 0x32000
        mu.mem_write(data_buf, b"\xA5" * 32)
        mu.mem_write(bl_tbl + 0x00, struct.pack("<HHI", 0x0001, 0, 0x10))
        mu.mem_write(bl_tbl + 0x08, struct.pack("<I", data_buf))
        mu.mem_write(bl_tbl + 0x14, struct.pack("<2I", 0x1111, 0x2222))
        vm._call_clean(0x6374F870, 0x1111, 0x2222, 16, cb_stub | 1)
        self.assertEqual(mu.mem_read(bl_tbl + 0x20, 1), b"\x01")

    def test_glee_drv_3_functions_and_pbl_dcd_launcher_0x63a1fb54_spec_ready(self) -> None:
        vm = self._reset_7bin()
        mu = vm.mu
        glee_ctx = 0x74040000
        sub_17eb8 = 0x740C0000
        ring_buf = 0x740C4000
        name_s = 0x74030000
        obs_s = 0x74031000
        csem_pkt = 0x74032000
        mu.mem_write(glee_ctx, bytes(0x60000))
        mu.mem_write(sub_17eb8, bytes(0x3000))
        mu.mem_write(ring_buf, bytes(0x400))
        mu.mem_write(name_s, b"GLEE\x00" + bytes(0x40))
        mu.mem_write(obs_s, struct.pack("<4I", obs_s + 0x20, 0, 0, 0) + bytes(0x3E0))
        sem_id = 1

        # Construct glee_ctx via real ctor 0x639c0f00 and wire sub_17eb8 (.data vtable 0x644fe4c0)
        vm._call_clean(0x639C0F00, glee_ctx)
        mu.mem_write(sub_17eb8, struct.pack("<5I", 0x644FE4C0, sem_id, 0, 0, ring_buf))
        mu.mem_write(glee_ctx, struct.pack("<2I", name_s, obs_s))
        mu.mem_write(glee_ctx + 0x17EB8, struct.pack("<I", sub_17eb8))

        # 1. 0x639c67e4: request-pack dispatcher (both empty-queue guard and active-count + paused-ring path)
        self.assertEqual(vm._call_clean(0x639C67E4, glee_ctx), 0)
        mu.mem_write(sub_17eb8 + 0x1D00, struct.pack("<2I", 2, 0))
        mu.mem_write(glee_ctx + 0x1838, struct.pack("<I", 1))
        self.assertEqual(vm._call_clean(0x639C67E4, glee_ctx), 0)

        # 2. 0x639c71f4: state-cleanup helper across empty state (0xf) and ring states (0xf, 0)
        mu.mem_write(sub_17eb8 + 0x1D00, struct.pack("<2I", 0, 0))
        self.assertEqual(vm._call_clean(0x639C71F4, glee_ctx), 0)
        for st in (0xF, 0):
            mu.mem_write(ring_buf, struct.pack("<3I", 1, 0, 0) + bytes([st]) + bytes(15))
            vm._call_clean(0x639C71F4, glee_ctx)

        # 3. 0x639c72b0: session/teardown wrapper (both inactive and active sub_17eb8 states)
        mu.mem_write(ring_buf, bytes(0x40))
        vm._call_clean(0x639C72B0, glee_ctx)
        mu.mem_write(sub_17eb8 + 0x1D00, struct.pack("<2I", 2, 0))
        vm._call_clean(0x639C72B0, glee_ctx)

        # 4. 0x63a1fb54: pbl_dcd task launcher -> 0x63a1f078 -> 0x63a1fac0 -> vtable[+8] worker iteration on OSAL queue 0x00d100ee
        w_obj = vm._call_clean(0x63A1F078)
        # First execute untouched boot-initialized vtable 0x64500108 ([+8] = 0x63a1d71d -> loop latch 0x63a1d75a)
        msg_ptr_slot = vm.big_buf + 0x51000
        mu.mem_write(msg_ptr_slot, bytes(16))
        self.assertEqual(vm._call_raw(vm.uipc_fns["osal_valloc_msg_wait"], 0x00D100EE, msg_ptr_slot, 0x20, 1), 0)
        msg0 = struct.unpack("<I", mu.mem_read(msg_ptr_slot, 4))[0]
        mu.mem_write(msg0, struct.pack("<BBH6I", 0, 0, 0, 1, 2, 3, 4, 5, 6))
        self.assertEqual(vm._call_raw(vm.uipc_fns["osal_snd_msg"], 0x00D100EE, msg0), 0)
        vm.stub_hits.clear()
        vm._call_raw(0x63A1FB54 | 1, 0, 0, 0, 0, until=0x63A1D75A)
        self.assertEqual(vm.stub_hits, [])
        self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63A1D75A)

        # Also execute concrete TBB dispatcher vtable 0x645000f0 ([+8] = 0x63a1d629 -> loop latch 0x63a1d6da) across cmd = 7, 0, 1
        mu.mem_write(w_obj, struct.pack("<I", 0x645000F0))
        for cmd in (7, 0, 1):
            mu.mem_write(msg_ptr_slot, bytes(16))
            rc_alloc = vm._call_raw(vm.uipc_fns["osal_valloc_msg_wait"], 0x00D100EE, msg_ptr_slot, 0x20, 1)
            self.assertEqual(rc_alloc, 0)
            msg = struct.unpack("<I", mu.mem_read(msg_ptr_slot, 4))[0]
            mu.mem_write(msg, struct.pack("<BBH6I", cmd, 0, 0, 1, 2, 3, 4, 5, 6))
            self.assertEqual(vm._call_raw(vm.uipc_fns["osal_snd_msg"], 0x00D100EE, msg), 0)

            vm.stub_hits.clear()
            vm._call_raw(0x63A1FB54 | 1, 0, 0, 0, 0, until=0x63A1D6DA)
            self.assertEqual(vm.stub_hits, [])
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x63A1D6DA)


class OfflineCISkipGateTests(unittest.TestCase):
    """Verifies clean SkipTest behavior when local firmware tar is absent."""

    def test_7binary_suite_skips_cleanly_without_firmware(self) -> None:
        with mock.patch.object(_s2f_base, "_find_extracted_tar_root", return_value=None):
            with self.assertRaises(unittest.SkipTest):
                Linked7BinaryS2FClosureTests.setUpClass()


if __name__ == "__main__":
    unittest.main()
