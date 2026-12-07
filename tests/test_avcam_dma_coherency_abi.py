"""Tests for the S1A ``dma-coherency`` ABI contract closure (E3000).

Tracked-file and clean-room synthetic checks run unconditionally in CI without
proprietary binaries. Full original-image Unicorn replays run automatically when
the local extracted ILCE-6400 2.00 updater images are present and skip cleanly
otherwise.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.research import avcam_dashboard as dashboard  # noqa: E402

try:
    from capstone import CS_ARCH_ARM, CS_MODE_ARM, Cs
    from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_ARM, UC_MODE_THUMB, Uc, UcError
    from unicorn.arm_const import (
        UC_ARM_REG_CPSR,
        UC_ARM_REG_LR,
        UC_ARM_REG_PC,
        UC_ARM_REG_R0,
        UC_ARM_REG_R1,
        UC_ARM_REG_R2,
        UC_ARM_REG_R3,
        UC_ARM_REG_R4,
        UC_ARM_REG_R12,
        UC_ARM_REG_SP,
    )
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover
    HAVE_UNICORN = False

AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LIRO_SHA256 = "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7"
VMLINUX_SHA256 = "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707"
KEMCO_SHA256 = "5f9573148e6dc71d9ddf8f64de1311e6241a411eaba110288ae83f5cc02d50ca"


def _find_extracted_tar_root() -> Path | None:
    """Locate an existing local unpacked ILCE-6400 2.00 ``firmware.tar_unpacked`` root."""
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
        if (cand / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").is_file() and (
            cand / "0800_appli/setting/kemco.txt"
        ).is_file():
            return cand
    return None


class TrackedDmaCoherencyContractTests(unittest.TestCase):
    """Offline CI checks using only tracked files and synthetic clean-room code."""

    def test_s1a_abi_metric_is_100_percent_and_cites_e3000(self) -> None:
        map_dir = ROOT / "docs" / "avcam-map"
        shards = dashboard.load_shards(map_dir)
        dashboard.validate(shards, dashboard.load_denominators(map_dir))
        computed = dashboard.compute(shards)
        self.assertEqual(computed["metrics"]["abi"]["score"], 1.0)

        s1a = json.loads((map_dir / "shards" / "S1A_oril_boot_rtos.json").read_text(encoding="utf-8"))
        dma_items = [item for item in s1a["items"]["abi"] if item["id"] == "dma-coherency"]
        self.assertEqual(len(dma_items), 1)
        self.assertEqual(dma_items[0]["state"], "SPEC_READY")
        for eid in ("E1907", "E1917", "E1965", "E2291", "E3000"):
            self.assertIn(eid, dma_items[0]["notes"])

    def test_tracked_live_cmdline_and_live_mmio_records_match_e3000(self) -> None:
        hw_dump = (ROOT / "research" / "reports" / "a6400_hw_dump.txt").read_text(encoding="utf-8")
        tokens = hw_dump.split()
        self.assertIn("adrs_conv.debug=1", tokens)
        self.assertIn("adrs_conv.null=Y", tokens)
        self.assertIn("cache_l2x0.wait=3", tokens)
        self.assertFalse(any(t.startswith(("mt_uc=", "l2off", "cache_l2x0.prio=")) for t in tokens))
        memrsv = [t.split("=", 1)[1] for t in tokens if t.startswith("memrsv=")]
        self.assertEqual(
            memrsv,
            [
                "1M@0",
                "0x8000@0xF00000",
                "0x1A5E000@0x02E68000",
                "0xA6EB000@0x09915000",
                "704M@0x14000000:uc",
                "14M@0x80000000:uc",
                "242M@0x80e00000:uc",
            ],
        )

        msc_rows = {
            row["page"]: row
            for line in (ROOT / "docs" / "avcam-map" / "live-mmio-msc.jsonl").read_text(encoding="utf-8").splitlines()
            if line.strip()
            for row in (json.loads(line),)
        }
        self.assertEqual(msc_rows["0xf0102000"]["nonzero_words"], {})
        self.assertEqual(msc_rows["0xf0103000"]["nonzero_words"], {})
        self.assertEqual(msc_rows["0xf30a1000"]["nonzero_words"], {})
        self.assertTrue(msc_rows["0xf8002000"]["sigbus"])

        diff_rows = {
            row["page"]: row
            for line in (ROOT / "docs" / "avcam-map" / "live-mmio-msc-vs-liveview.jsonl")
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
            for row in (json.loads(line),)
        }
        self.assertEqual(diff_rows["0xf0102000"]["changed_count"], 0)
        self.assertEqual(diff_rows["0xf0103000"]["changed_count"], 0)
        self.assertEqual(
            diff_rows["0xf30a1000"]["changes"],
            {
                "0x21c": {"liveview": "0x00000b0b", "msc": "0x00000000"},
                "0x29c": {"liveview": "0x00007b0b", "msc": "0x00000000"},
            },
        )

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_synthetic_null_guard_and_fill_dest_selector_in_unicorn(self) -> None:
        """Clean-room Thumb fixture checking null-PA short-circuit and dest==3 fill address."""
        # Clean-room synthetic Thumb routine (no firmware bytes):
        #   cbnz r0, +2; bx lr; cmp r1, #3; bne +4; movs r0, #0xff; lsls r0, r0, #24; bx lr; mov r0, r2; bx lr
        code = bytes.fromhex("08b97047032902d1ff200006704710467047")
        u = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        u.mem_map(0x10000, 0x1000)
        u.mem_map(0x20000, 0x1000)
        u.mem_write(0x10000, code)
        for pa, dest, alt, expected in (
            (0, 3, 0x14200000, 0),
            (1, 3, 0x14200000, 0xFF000000),
            (1, 0, 0x14200000, 0x14200000),
        ):
            u.reg_write(UC_ARM_REG_R0, pa)
            u.reg_write(UC_ARM_REG_R1, dest)
            u.reg_write(UC_ARM_REG_R2, alt)
            u.reg_write(UC_ARM_REG_LR, 0x20001)
            u.emu_start(0x10001, 0x20000, count=20)
            self.assertEqual(u.reg_read(UC_ARM_REG_R0), expected)


class OriginalFirmwareDmaCoherencyReplayTests(unittest.TestCase):
    """End-to-end Unicorn replay on local extracted ILCE-6400 2.00 binaries."""

    @classmethod
    def setUpClass(cls) -> None:
        if not HAVE_UNICORN:
            raise unittest.SkipTest("unicorn/capstone not installed")
        tar_root = _find_extracted_tar_root()
        if tar_root is None:
            raise unittest.SkipTest("local extracted ILCE-6400 2.00 firmware images not present")
        cls.img = (tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").read_bytes()
        cls.ko = (tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko").read_bytes()
        cls.ker = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()
        cls.kemco = (tar_root / "0800_appli/setting/kemco.txt").read_bytes()
        assert hashlib.sha256(cls.img).hexdigest() == AVCAM_SHA256
        assert hashlib.sha256(cls.ko).hexdigest() == LIRO_SHA256
        assert hashlib.sha256(cls.ker).hexdigest() == VMLINUX_SHA256
        assert hashlib.sha256(cls.kemco).hexdigest() == KEMCO_SHA256

    def _build_linked_harness(self):
        base, kb, liro_base = 0x635C6000, 0x60108000, 0x5F000000
        stub_base, sp_init, sentinel, pl310 = 0x20000000, 0x10003F00, 0x0F000000, 0xF8002000
        apc, nonc, va2p, ctype = 0x6011F07C, 0x6011F130, 0x6011F410, 0x6011EF9C
        cpu_cache, outer_cache = 0x604C92A4, 0x604C92D0
        printk, udelay, backtrace = 0x603C44B8, 0x60257EFC, 0x60256B78

        sh_off = struct.unpack_from("<I", self.ko, 0x20)[0]
        n_sh, shstr = struct.unpack_from("<HH", self.ko, 0x30)
        secs = [struct.unpack_from("<10I", self.ko, sh_off + 40 * i) for i in range(n_sh)]
        sec_name = lambda s: self.ko[secs[shstr][4] + s[0] :].split(b"\0", 1)[0]
        text_sec = [s for s in secs if sec_name(s) == b".text"][0]
        liro_text = bytearray(self.ko[text_sec[4] : text_sec[4] + text_sec[5]])
        for off, typ, tgt in (
            (0x9B8, 28, apc),
            (0xA14, 28, apc),
            (0x9F8, 2, cpu_cache),
            (0xA54, 2, cpu_cache),
            (0x9FC, 2, outer_cache),
            (0xA58, 2, outer_cache),
        ):
            w = struct.unpack_from("<I", liro_text, off)[0]
            relocated = (
                (w & 0xFF000000) | (((tgt - liro_base - off - 8) >> 2) & 0xFFFFFF)
                if typ == 28
                else tgt + w
            )
            struct.pack_into("<I", liro_text, off, relocated)

        slots = {
            0x2D8: liro_base + 0xA00,
            0x2DC: liro_base + 0x9A4,
            0x2E0: nonc,
            0x2E4: apc,
            0x2E8: va2p,
            0x30C: ctype,
        }
        arm_dec = {
            ins.address: ins
            for ins in Cs(CS_ARCH_ARM, CS_MODE_ARM).disasm(
                self.ker[0x60119C80 - kb : 0x60119F70 - kb], 0x60119C80
            )
        }
        cp15_ops = {"c7, c10, #1": "DCCMVAC", "c7, c14, #1": "DCCIMVAC", "c7, c6, #1": "DCIMVAC"}

        u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        events: list[tuple[str, object]] = []
        mmio_writes: list[tuple[str, str]] = []
        backup_vals: dict[int, int] = {}
        dev_regs: dict[int, int] = {}

        u.mem_map(0x60000000, 0x600000)
        u.mem_write(kb, self.ker)
        u.mem_map(base, 0x64700000 - base)
        u.mem_write(base, self.img)
        u.mem_map(liro_base, 0x10000)
        u.mem_write(liro_base, bytes(liro_text))
        u.mem_map(0x64800000, 0x10000)
        u.mem_map(0x80200000, 0x10000)
        for addr in (stub_base, sentinel, 0x10000000):
            u.mem_map(addr, 0x10000)
        for i in range(0x100):
            u.mem_write(stub_base + 4 * i, b"\x00\x20\x70\x47")
            u.mem_write(0x635C60D8 + 4 * i, struct.pack("<I", slots.get(4 * i, stub_base + 4 * i + 1)))

        def on_stub(uc, addr, _size, _data):
            if (addr - stub_base) % 4 != 0:
                return
            slot = 4 * ((addr - stub_base) // 4)
            r0 = uc.reg_read(UC_ARM_REG_R0)
            r1 = uc.reg_read(UC_ARM_REG_R1)
            if slot == 0x64:
                uc.mem_write(r1 + 4, struct.pack("<I", 0))
            elif slot == 0x128:
                uc.mem_write(r0, struct.pack("<I", 7))
            elif slot == 0x274 and r0 in backup_vals:
                uc.mem_write(r1, struct.pack("<I", backup_vals[r0]))

        u.hook_add(UC_HOOK_CODE, on_stub, begin=stub_base, end=stub_base + 0x400)

        def on_kstub(uc, addr, _size, _data):
            if addr == printk:
                msg = bytes(uc.mem_read(uc.reg_read(UC_ARM_REG_R0), 24)).split(b"\0", 1)[0].decode("ascii")
                events.append(("printk", msg))
            elif addr == backtrace:
                events.append(("backtrace", None))
            elif addr == udelay:
                events.append(("udelay", uc.reg_read(UC_ARM_REG_R0)))
            uc.reg_write(UC_ARM_REG_R0, 0)
            uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))

        for kaddr in (printk, udelay, backtrace):
            u.hook_add(UC_HOOK_CODE, on_kstub, begin=kaddr, end=kaddr)

        def on_cp15(uc, addr, _size, _data):
            ins = arm_dec.get(addr)
            if ins is None:
                return
            if ins.mnemonic == "mrc":
                uc.reg_write(UC_ARM_REG_R3, 0x80038003)
                uc.reg_write(UC_ARM_REG_PC, addr + 4)
            elif ins.mnemonic.startswith("mcr"):
                z_flag = (uc.reg_read(UC_ARM_REG_CPSR) >> 30) & 1
                if ins.mnemonic == "mcr" or z_flag == 0:
                    reg_map = {"r0": UC_ARM_REG_R0, "r1": UC_ARM_REG_R1, "ip": UC_ARM_REG_R12}
                    reg_val = uc.reg_read(reg_map[ins.op_str.split(", ")[2]])
                    key = ", ".join(ins.op_str.split(", ")[3:])
                    events.append((cp15_ops.get(key, ins.op_str), hex(reg_val)))

        u.hook_add(UC_HOOK_CODE, on_cp15, begin=0x60119C80, end=0x60119F70)

        pl310_regs = {0x0: 0x410000C8, 0x104: 0x00060000}
        u.mmio_map(
            pl310,
            0x1000,
            lambda _uc, off, _sz, _d: 0 if off in (0x77C, 0x7BC, 0x7FC) else pl310_regs.get(off, 0),
            None,
            lambda _uc, off, _sz, val, _d: (pl310_regs.__setitem__(off, val), events.append((f"PL310+{off:#x}", hex(val)))),
            None,
        )

        for page in (
            0xF0102000,
            0xF0103000,
            0xF3040000,
            0xF30A1000,
            0xF3400000,
            0xF2006000,
            0xF2007000,
            0xF2405000,
            0xF2800000,
            0xF2801000,
            0xF2802000,
            0xF2900000,
            0xF2A00000,
            0xF2A10000,
            0xF2A20000,
            0xF2A30000,
            0xF3031000,
        ):
            def make_reader(p: int):
                def _read(_uc, off, _sz, _d):
                    val = dev_regs.get(p + off, 0)
                    if p in (0xF0102000, 0xF0103000) and off >= 0x100 and (off & 0x1F) == 0x10 and (val & 1):
                        dev_regs[p + off] = val & ~1
                    return val
                return _read

            def make_writer(p: int):
                return lambda _uc, off, _sz, val, _d: (
                    dev_regs.__setitem__(p + off, val),
                    mmio_writes.append((hex(p + off), hex(val))),
                )

            u.mmio_map(page, 0x1000, make_reader(page), None, make_writer(page), None)

        def call(fn: int, *args: int, thumb: bool = False):
            for reg, val in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3), args):
                u.reg_write(reg, val)
            u.reg_write(UC_ARM_REG_SP, sp_init)
            u.reg_write(UC_ARM_REG_LR, sentinel | (1 if thumb else 0))
            try:
                u.emu_start(fn | (1 if thumb else 0), sentinel, count=2_000_000)
                err = None
            except UcError as exc:
                err = str(exc)
            return u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_PC), err

        kemco_tokens = [
            tok
            for ln in self.kemco.decode("ascii").splitlines()
            if ln and not ln.startswith(("kemco", "*"))
            for tok in ln.split()
        ]
        memrsv_tokens = [tok.split("=", 1)[1] for tok in kemco_tokens if tok.startswith("memrsv=")]
        u.mem_write(0x604F81A0, struct.pack("<I", 1))
        u.mem_write(0x604F81A4, struct.pack("<I", 1))
        u.mem_write(0x604F7838, struct.pack("<I", 3))
        u.reg_write(UC_ARM_REG_R4, 0x603C7AE8)
        u.reg_write(UC_ARM_REG_SP, sp_init)
        u.emu_start(0x60491A58, 0x60491AA4)
        call(0x60494FC0, pl310, 0x2400000, 0xF0000)
        for idx, spec in enumerate(memrsv_tokens):
            u.mem_write(0x10008000 + 64 * idx, spec.encode("ascii") + b"\0")
            call(0x60492D54, 0x10008000 + 64 * idx)
        events.clear()
        mmio_writes.clear()
        return u, call, events, mmio_writes, backup_vals

    def test_kemco_cmdline_aif_fill_ports_and_all_five_client_modules(self) -> None:
        u, call, events, mmio, backup = self._build_linked_harness()

        # 1. kemco.txt parameters: adrs_conv.null=Y (silent PA 0 return) and adrs_conv.debug=1 (backtrace, no VA 0 fault).
        _, _, err = call(0x635DD7FC, 0, 0xF0, thumb=True)
        self.assertIsNone(err)
        self.assertEqual(events, [])
        _, _, err = call(0x635DD7FC, 0x20200000, 0x40, thumb=True)
        self.assertIsNone(err)
        self.assertEqual(events, [("printk", "<3>ERROR:%s:pa=0x%08lx\n"), ("backtrace", None)])
        events.clear()

        # 2. AIF IIB port driver on rows 41 (0xF30A1200) and 42 (0xF30A1280, dest=3 constant-fill mode + 0xF2802000 gen 1).
        call(0x639B1134, thumb=True)
        cfg = 0x10005000
        mmio.clear()
        u.mem_write(cfg, struct.pack("<BBBBBBHI3I", 1, 1, 0, 1, 0, 0, 0, 0x14200000, 0x1000, 0xAABBCCDD, 0))
        self.assertEqual(call(0x639B1198, 41, cfg, thumb=True)[0], 0)
        self.assertIn(("0xf30a1220", "0x14200000"), mmio)
        self.assertIn(("0xf30a1224", "0x1000"), mmio)
        self.assertEqual(call(0x639B13BC, 41, thumb=True)[0], 0)

        self.assertEqual(call(0x639B1570, 1, thumb=True)[0], 1)
        mmio.clear()
        u.mem_write(cfg, struct.pack("<BBBBBBHI3I", 0, 0, 0, 0, 1, 3, 0, 0x0403A000, 0x00497A00, 0x00000000, 0))
        self.assertEqual(call(0x639B1198, 42, cfg, thumb=True)[0], 0)
        self.assertIn(("0xf30a12a0", "0xff000000"), mmio)
        self.assertIn(("0xf30a12a4", "0x497a00"), mmio)
        self.assertIn(("0xf30a1280", "0x10800"), mmio)
        self.assertEqual(call(0x639B13BC, 42, thumb=True)[0], 0)
        self.assertIn(("0xf30a1284", "0x40000000"), mmio)
        self.assertIn(("0xf30a1288", "0x80000000"), mmio)
        self.assertEqual(events, [])

        # 3. RcFill.cpp static descriptor 0x63e2e914 (0xF30A0000, pbl_dmac channel 11) + 0x63d6e8d6 + set_sc_start.
        rc_obj = 0x10005200
        call(0x63A10AE0, rc_obj, 0x63E2E914, thumb=True)
        self.assertEqual(struct.unpack("<I", u.mem_read(rc_obj + 0x18, 4))[0], 0xF30A1000)
        self.assertEqual(struct.unpack("<I", u.mem_read(rc_obj + 0x50, 4))[0], 11)
        call(0x63D6E856, rc_obj, thumb=True)
        p_cfg2, p_cfg3 = 0x10005400, 0x10005440
        u.mem_write(p_cfg2, struct.pack("<5I", 0x11, 0x14200000, 0x2000, 0x80, 0x40))
        u.mem_write(p_cfg3, struct.pack("<6I", 1, 2, 3, 4, 5, 6))
        mmio.clear()
        call(0x63D6E8D6, rc_obj, 0, p_cfg2, p_cfg3, thumb=True)
        call(0x63D6E8D6, rc_obj, 1, p_cfg2, p_cfg3, thumb=True)
        self.assertIn(("0xf30a1200", "0x11"), mmio)
        self.assertIn(("0xf30a1280", "0x11"), mmio)
        sg_node = 0x10005500
        u.mem_write(sg_node, struct.pack("<4I", 0x14300000, 0xF30A4000, 0, 0x80000010))
        mmio.clear()
        r0, _, err = call(0x63A10BD4, rc_obj, sg_node, thumb=True)
        self.assertEqual((r0, err, events), (0, None, []))
        self.assertIn(("0xf0103160", "0x14300000"), mmio)
        self.assertIn(("0xf0103164", "0xf30a4000"), mmio)

        # 4. Sio UART2/3 peripheral FIFO DMA (0xF2006008, channel 0 on 0xF0102000).
        mmio.clear()
        u_desc = 0x10005600
        u.mem_write(u_desc, struct.pack("<2I", 0x0439F800, 0x0439FA00))
        self.assertEqual(call(0x63A5D730, 0, 2, thumb=True)[0], 0)
        self.assertEqual(call(0x63A5D4FC, 0, 0, thumb=True)[0], 0)
        self.assertEqual(call(0x63A5D40C, 0, 0, u_desc, 0x40, thumb=True)[0], 0)
        self.assertEqual(call(0x63A5D81C, 0, 2, thumb=True)[0], 0)
        self.assertIn(("0xf0102100", "0x439f800"), mmio)
        self.assertIn(("0xf0102104", "0xf2006008"), mmio)
        self.assertEqual(events, [])

        # 5. sfmc_dec_audio_spdif_pin.cpp 0x636505dc 3-segment split -> ch 6 copy on :uc DMM PAs.
        u.mem_write(0x64386FAC, struct.pack("<I", 1))  # initialized C++ guard for 0x639d3d68 singleton
        singleton, _, err = call(0x639D3D68, thumb=True)
        self.assertIsNone(err)
        call(0x63D5AD80, singleton, 1, thumb=True)  # original logger suppression byte singleton+0x1908 = 1 (E0776)
        mmio.clear()
        events.clear()
        seg_dst, seg_src = 0x10005700, 0x10005720
        sfmc_ctx, sfmc_inner, sfmc_cfg = 0x10005740, 0x10005760, 0x10005780
        u.mem_write(sfmc_cfg, b"\x00" * 0x80)
        u.mem_write(sfmc_inner, struct.pack("<4I", sfmc_cfg, 0, 0, 0))
        u.mem_write(sfmc_ctx, struct.pack("<4I", sfmc_inner, 0, 0, 0))
        u.mem_write(seg_dst, struct.pack("<4I", 0x20201000, 0x80, 0x20202000, 0x80))
        u.mem_write(seg_src, struct.pack("<4I", 0x14201000, 0x40, 0x14202000, 0xC0))
        self.assertIsNone(call(0x636505DC, sfmc_ctx, seg_dst, seg_src, thumb=True)[2])
        self.assertEqual(sum(1 for a, _v in mmio if a == "0xf01021c0"), 3)
        self.assertEqual(events, [])

        # 6. SIO ch 0/1 buffer helpers (0x63d0cb9e clear + 0x63d0cbd0 flush) and ch 0 RX start (0x63829278).
        backup[0xFA0112] = 0x04800000
        backup[0xFA00AB] = 0x100
        self.assertEqual(call(0x63D0CB9E, 0x04800000, 0x100, thumb=True)[0], 0x64800000)
        call(0x63D0CBD0, 0x04800000, 0x100, thumb=True)
        self.assertIn(("DCCMVAC", "0x64800000"), events)
        self.assertIn(("PL310+0x7b0", "0x4800000"), events)
        events.clear()
        mmio.clear()
        u.mem_write(0x645329A0, struct.pack("<I", 0xF2405120))
        call(0x63829278, 0x04800200, thumb=True)
        self.assertIn(("0xf0102100", "0xf2405120"), mmio)
        self.assertIn(("0xf0102104", "0x4800200"), mmio)
        self.assertEqual(events, [])

        # 7. [Setter] ch 7 chain 0x6375f04c under live adrs_conv.null=Y: silent flush(0, 0xf0) then VA 0x4 fault.
        s_base = 0x10006000
        u.mem_write(0x64496C2E + 7, b"\x01")
        u.mem_write(s_base + 0x100, struct.pack("<I", 7))
        u.mem_write(s_base + 0x200, struct.pack("<4I", s_base + 0x240, 0, 0, 0))
        u.mem_write(s_base + 0x240, struct.pack("<3I", 0x05000000, 0x0D000000, 0x100))
        _, fault_pc, _ = call(0x6375F04C, s_base + 0x100, s_base + 0x200, 1, thumb=True)
        self.assertEqual(fault_pc, 0x63A5ACD6)
        self.assertEqual(events, [])


if __name__ == "__main__":
    unittest.main()
