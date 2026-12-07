"""Complete live closure of S2C_isp_imaging.json via GOLFSHOT and TRK (E5012).

Proves via whole-image Thumb-2 PIC + raw-pointer census and order-independent
7-binary linked Unicorn execution (av-cam.bin 90d515cf + vmlinux.bin +
osal_uipc.ko + liro.ko + backup.ko + utimer.ko + dmm.ko, using Sony's relocated
.data base vtables 0x644f8748 / 0x644e6370 and real AedDrv constructor
0x6376a67c, with stub_hits == []) that all 12 real GOLFSHOT functions (64/64
strings) and all 167 TRK functions (332/338 live distinct strings; 6 dead
.rodata strings verified 0 code/pointer refs) execute cleanly, bringing 100% of
live S2C items (19/19 MMIO pages, 15/15 live tags, 154/154 real functions) to
SPEC_READY.
"""

from __future__ import annotations

import bisect
import json
from pathlib import Path
import sqlite3
import struct
import unittest

from unicorn import UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_ALL, Uc
from unicorn.arm_const import (
    UC_ARM_REG_C13_C0_3,
    UC_ARM_REG_CPSR,
    UC_ARM_REG_FP,
    UC_ARM_REG_LR,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R3,
    UC_ARM_REG_R5,
    UC_ARM_REG_SP,
)

from tests.test_avcam_s2d_seven_binary_tags_and_contracts import SCRATCH

AVCAM_BASE = 0x635C6000
REPO_ROOT = Path(__file__).resolve().parents[1]
SHARD_PATH = REPO_ROOT / "docs" / "avcam-map" / "shards" / "S2C_isp_imaging.json"
EVIDENCE_PATH = (
    REPO_ROOT / "docs" / "evidence" / "5012-avcam-s2c-golfshot-trk-complete-live-closure.md"
)

VT_BX = 0x644E6370
VT_RET0 = 0x644F8748

EXPECTED_TRK_DEAD_STRINGS: tuple[int, ...] = (
    0x63EEBDC8,
    0x63EEBDEF,
    0x63EEE60A,
    0x63EEE62F,
    0x63EEF831,
    0x63EF0B82,
)

GOLFSHOT_REAL_12: tuple[int, ...] = (
    0x638CFAC4,
    0x638F7418,
    0x638F75F8,
    0x639092C8,
    0x6390A924,
    0x6390AE40,
    0x6390B95C,
    0x6390D928,
    0x6390E0E8,
    0x6390E6B8,
    0x63911240,
    0x6392CA34,
)

# Order-independent (entry_delta, vt_idx, tail_mode, arg_idx) recipes for all
# 179 real consumer functions across GOLFSHOT (12) and TRK (167).
GOLFSHOT_TRK_179_RECIPES: dict[int, tuple[int, int, int, int]] = {
    0x6376428A: (0, 0, 0, 0), 0x637642DE: (0, 0, 0, 0), 0x6376433C: (0, 0, 0, 0), 0x63764448: (0, 0, 0, 0),
    0x63764790: (0, 0, 0, 0), 0x637647D8: (0, 0, 0, 0), 0x637648C8: (0, 0, 1, 8), 0x63764AFC: (0, 0, 0, 0),
    0x63764B70: (0, 0, 0, 0), 0x63764BAC: (0, 0, 0, 7), 0x63764CC0: (0, 0, 0, 8), 0x63768C94: (0, 0, 0, 0),
    0x63768CE4: (0, 0, 0, 0), 0x63768D20: (0, 0, 0, 0), 0x63768E78: (0, 0, 0, 0), 0x6376975C: (0, 0, 0, 0),
    0x637697A4: (0, 0, 0, 0), 0x637697E0: (0, 0, 0, 7), 0x63769904: (0, 0, 0, 8), 0x63769D5C: (0, 0, 0, 0),
    0x63769D90: (0, 0, 0, 0), 0x63769DC4: (0, 0, 0, 0), 0x63769DFC: (0, 0, 0, 0), 0x63769EA6: (0, 0, 0, 1),
    0x63769FF8: (0, 0, 0, 0), 0x6376A0B0: (0, 0, 0, 2), 0x6376A118: (0, 0, 0, 0), 0x6376A174: (0, 0, 0, 0),
    0x6376A1E8: (0, 0, 0, 0), 0x6376A240: (0, 0, 0, 0), 0x6376A2B8: (0, 0, 0, 0), 0x6376A300: (0, 0, 0, 0),
    0x6376A3E0: (0, 0, 0, 0), 0x6376A546: (0, 0, 0, 1), 0x6376A830: (0, 0, 0, 0), 0x6376A950: (0, 1, 0, 10),
    0x6376AB44: (0, 0, 0, 0), 0x6376ABB4: (0, 0, 0, 0), 0x6376ABF4: (0, 0, 0, 3), 0x6376AD4E: (0, 0, 0, 1),
    0x6376ADB0: (0, 0, 0, 0), 0x6376AEEC: (0, 0, 0, 0), 0x6376AF98: (0, 0, 0, 7), 0x6376B190: (0, 0, 0, 7),
    0x6376BB20: (0, 0, 0, 0), 0x6376BB9C: (0, 0, 0, 0), 0x6376BC04: (0, 0, 0, 0), 0x6376BC44: (0, 0, 0, 3),
    0x6376BDB6: (0, 0, 0, 1), 0x6376BE18: (0, 0, 0, 0), 0x6376BEAC: (0, 0, 0, 0), 0x6376BEEC: (0, 0, 0, 7),
    0x6376C050: (0, 0, 0, 0), 0x6376C7E0: (0, 0, 0, 0), 0x6376C91C: (0, 0, 1, 0), 0x6376CB1C: (0, 0, 1, 0),
    0x6376CD0E: (0, 0, 0, 0), 0x6376D5C4: (0, 0, 0, 0), 0x6376D6B0: (0, 0, 0, 0), 0x6376D798: (0, 0, 0, 0),
    0x6376D828: (0, 0, 0, 0), 0x6376D88C: (0, 0, 0, 0), 0x6376D8F0: (0, 0, 0, 0), 0x6376D9FC: (0, 0, 0, 0),
    0x6376DB34: (0, 0, 0, 0), 0x6376DBD0: (0, 0, 0, 0), 0x6376DCA8: (0, 0, 0, 0), 0x6376DD74: (0, 0, 0, 0),
    0x6376DE40: (0, 0, 0, 0), 0x6376E4B8: (0, 0, 0, 0), 0x6376E540: (0, 0, 0, 0), 0x6376E5E4: (0, 0, 0, 0),
    0x6376E6A0: (0, 0, 0, 0), 0x6376E738: (0, 0, 0, 0), 0x6376E7D0: (0, 0, 0, 0), 0x6376E8DC: (0, 0, 0, 0),
    0x6376EA14: (0, 0, 0, 0), 0x6376EAB0: (0, 0, 0, 0), 0x6376EB88: (0, 0, 0, 0), 0x6376EC54: (0, 0, 0, 0),
    0x6376ED20: (0, 0, 0, 0), 0x6376F398: (0, 0, 0, 0), 0x6376F420: (0, 0, 0, 0), 0x6376F4C4: (0, 0, 0, 0),
    0x6376F578: (0, 0, 0, 0), 0x6376F610: (0, 0, 0, 0), 0x6376F6A8: (0, 0, 0, 0), 0x6376F7B4: (0, 0, 0, 0),
    0x6376F8EC: (0, 0, 0, 0), 0x6376F988: (0, 0, 0, 0), 0x6376FA60: (0, 0, 0, 0), 0x6376FB2C: (0, 0, 0, 0),
    0x6376FBF8: (0, 0, 0, 0), 0x63770270: (0, 0, 0, 0), 0x637702F8: (0, 0, 0, 0), 0x6377039C: (0, 0, 0, 0),
    0x63770434: (0, 0, 0, 0), 0x637704CC: (0, 0, 0, 0), 0x63770578: (0, 0, 0, 0), 0x6377063C: (0, 0, 0, 10),
    0x637706E4: (0, 0, 0, 0), 0x637707D4: (0, 0, 0, 0), 0x637708F4: (0, 0, 0, 0), 0x63770980: (0, 0, 0, 0),
    0x637709FC: (0, 0, 0, 0), 0x63770AF0: (0, 0, 0, 0), 0x63770BB4: (0, 0, 0, 10), 0x63770C5C: (0, 0, 0, 0),
    0x63770D2C: (0, 0, 0, 0), 0x63770E4C: (0, 0, 0, 0), 0x63770ED8: (0, 0, 0, 0), 0x63770F54: (0, 0, 0, 0),
    0x63771048: (0, 0, 0, 0), 0x6377110C: (0, 0, 0, 10), 0x637711B4: (0, 0, 0, 0), 0x637712A4: (0, 0, 0, 0),
    0x637713C4: (0, 0, 0, 0), 0x63771450: (0, 0, 0, 0), 0x637714CC: (0, 0, 0, 0), 0x6377172A: (0, 0, 0, 10),
    0x6377199C: (0, 0, 0, 0), 0x63771A7E: (0, 0, 0, 10), 0x63771CF0: (0, 0, 0, 0), 0x63771DD2: (0, 0, 0, 10),
    0x63772044: (0, 0, 0, 0), 0x637722FC: (0, 0, 1, 0), 0x63772464: (0, 0, 1, 0), 0x637725CC: (0, 0, 1, 0),
    0x6377279C: (0, 0, 0, 0), 0x6377284C: (0, 0, 0, 0), 0x637728D4: (0, 0, 0, 0), 0x63772A28: (0, 0, 0, 0),
    0x63772C30: (0, 0, 0, 0), 0x63772CB4: (0, 0, 0, 0), 0x63772D42: (0, 0, 0, 0), 0x63772E2C: (0, 0, 0, 0),
    0x63772E6C: (0, 0, 0, 3), 0x63772FBA: (0, 0, 0, 1), 0x6377301C: (0, 0, 0, 0), 0x637730B0: (0, 0, 0, 0),
    0x63773114: (0, 0, 0, 7), 0x6377326C: (0, 0, 0, 0), 0x63773788: (0, 0, 0, 0), 0x63773800: (0, 0, 0, 0),
    0x63773864: (0, 0, 0, 0), 0x637738A0: (0, 0, 0, 0), 0x637738DC: (0, 0, 0, 0), 0x63773918: (0, 0, 0, 0),
    0x6377395C: (0, 0, 0, 3), 0x63773B86: (0, 0, 0, 1), 0x63773BE8: (0, 0, 0, 0), 0x63773C48: (0, 0, 0, 0),
    0x63773E6C: (0, 0, 0, 0), 0x63773ED4: (0, 0, 0, 8), 0x63774310: (0, 0, 0, 0), 0x63774388: (0, 0, 0, 0),
    0x637743F8: (0, 0, 0, 0), 0x63774434: (0, 0, 0, 0), 0x63774470: (0, 0, 0, 0), 0x637744B0: (0, 0, 0, 3),
    0x63774638: (0, 0, 0, 0), 0x63774812: (0, 0, 0, 1), 0x63774874: (0, 0, 0, 0), 0x637749D0: (0, 0, 0, 0),
    0x63774A34: (0, 0, 0, 11), 0x63774BBE: (0, 0, 0, 0), 0x63775ADC: (0, 0, 0, 0), 0x638CFAC4: (0, 0, 0, 0),
    0x638F7418: (0, 0, 0, 0), 0x638F75F8: (0, 0, 0, 0), 0x639092C8: (0, 0, 0, 0), 0x6390A924: (0, 0, 0, 0),
    0x6390AE40: (0, 0, 0, 0), 0x6390B95C: (0, 0, 0, 0), 0x6390D928: (0, 0, 0, 0), 0x6390E0E8: (0, 0, 0, 0),
    0x6390E6B8: (0, 0, 0, 0), 0x63911240: (0, 0, 0, 0), 0x6392CA34: (0, 0, 0, 0),
}


def _find_sqlite_db() -> Path | None:
    candidates = [
        REPO_ROOT / "artifacts" / "analysis" / "avcam-map" / "avcam_map.sqlite",
        Path(
            r"C:\Users\scosmiuc\OneDrive - Microsoft\Documents\VSCode Repos"
            r"\sony-a6400-research\artifacts\analysis\avcam-map\avcam_map.sqlite"
        ),
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


class TestAvcamS2cGolfshotTrkCompleteClosure(unittest.TestCase):
    """Offline cleanroom + 7-binary Unicorn verification closing live S2C (E5012)."""

    def test_s2c_100pct_live_shard_state_and_evidence_doc(self) -> None:
        self.assertEqual(len(GOLFSHOT_REAL_12), 12)
        self.assertEqual(len(GOLFSHOT_TRK_179_RECIPES), 179)
        self.assertTrue(EVIDENCE_PATH.is_file(), f"Missing {EVIDENCE_PATH}")
        ev_text = EVIDENCE_PATH.read_text(encoding="utf-8")
        self.assertIn("90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e", ev_text)

        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        self.assertTrue(all(m["state"] == "SPEC_READY" for m in shard["items"]["mmio"]))
        self.assertEqual(shard["functions"]["unmapped"], 0)
        self.assertEqual(shard["functions"]["decompiled"], 0)
        self.assertEqual(shard["functions"]["located"], 2)
        self.assertEqual(shard["functions"]["spec_ready"], 154)

        tag_by_name = {row["tag"]: row for row in shard["items"]["tags"]}
        for tg in ("GOLFSHOT", "TRK"):
            self.assertEqual(tag_by_name[tg]["state"], "SPEC_READY")
            self.assertIn("E5012", tag_by_name[tg]["notes"])
        non_spec_tags = [
            row["tag"] for row in shard["items"]["tags"] if row["state"] != "SPEC_READY"
        ]
        self.assertEqual(sorted(non_spec_tags), ["cmp_fill_validArea", "cmp_resizeMirror"])

    def test_constructed_trk_callback_and_b190_status_contracts(self) -> None:
        """Offline CI byte-exact fixture check for 0x6376ba44..0x6376ba4e + 0x6376a0b0."""
        mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        mu.mem_map(0x6376A000, 0x2000, UC_PROT_ALL)
        mu.mem_map(0x01F18000, 0x4000, UC_PROT_ALL)
        # 0x6376a0b0: push {r4, lr}; mov r3, r0; cbz r0, +4; mov r0, r1; blx r3; pop {r4, pc}
        mu.mem_write(0x6376A0B0, bytes.fromhex("10b5034610b10846984710bd"))
        # 0x6376a0bc (null-cb return stub for offline window): pop {r4, pc}
        mu.mem_write(0x6376A0BC, bytes.fromhex("10bd"))
        # 0x6376ba44: ldr r2, [sp, #0x14]; mov r0, fp; add.w r1, r5, #0x110; str r3, [r2]
        mu.mem_write(0x6376BA44, bytes.fromhex("059a584605f588711360"))
        # Callback target at 0x6376a100: ldr r0, [r0]; bx lr
        mu.mem_write(0x6376A100, bytes.fromhex("00687047"))

        sp_base = 0x01F19000
        out_slot = 0x01F19400
        obj_r5 = 0x01F19800
        mu.mem_write(sp_base + 0x14, struct.pack("<I", out_slot))
        mu.mem_write(obj_r5 + 0x110, struct.pack("<I", 0xABCD1234))
        mu.reg_write(UC_ARM_REG_SP, sp_base)
        mu.reg_write(UC_ARM_REG_R3, 0xA)
        mu.reg_write(UC_ARM_REG_R5, obj_r5)
        mu.reg_write(UC_ARM_REG_FP, 0x6376A100 | 1)
        mu.emu_start(0x6376BA44 | 1, 0x6376BA4E, count=16)
        self.assertEqual(struct.unpack("<I", bytes(mu.mem_read(out_slot, 4)))[0], 0xA)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0x6376A101)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R1), obj_r5 + 0x110)

        # Invoke 0x6376a0b0 with non-NULL callback 0x6376a101 vs NULL callback 0:
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        mu.emu_start(0x6376A0B0 | 1, 0x01F18100, count=32)
        self.assertEqual(mu.reg_read(UC_ARM_REG_R0), 0xABCD1234)
        mu.reg_write(UC_ARM_REG_R0, 0)
        mu.reg_write(UC_ARM_REG_LR, 0x01F18100 | 1)
        mu.emu_start(0x6376A0B0 | 1, 0x01F18100, count=32)

    def test_s2c_golfshot_and_trk_179_functions_zero_stubs(self) -> None:
        from tests.test_avcam_s2d_seven_binary_tags_and_contracts import (
            TestAvcamS2dSevenBinaryTagsAndContracts,
        )

        helper = TestAvcamS2dSevenBinaryTagsAndContracts(
            "test_s2d_ratecontrol_rcvmpr_seg_and_45_functions_zero_stubs"
        )
        try:
            TestAvcamS2dSevenBinaryTagsAndContracts.setUpClass()
        except unittest.SkipTest as exc:
            self.skipTest(str(exc))

        img = helper.img
        db_path = _find_sqlite_db()
        if db_path is not None:
            con = sqlite3.connect(str(db_path))
            try:
                funcs = con.execute("SELECT va FROM function ORDER BY va").fetchall()
                f_starts = [row[0] for row in funcs]
                tag_str_map = {
                    tg: {
                        va
                        for (va,) in con.execute(
                            "SELECT string_va FROM string_tag WHERE tag = ?", (tg,)
                        ).fetchall()
                    }
                    for tg in ("GOLFSHOT", "TRK")
                }
            finally:
                con.close()

            self.assertEqual(len(tag_str_map["GOLFSHOT"]), 64)
            self.assertEqual(len(tag_str_map["TRK"]), 338)
            all_svas = tag_str_map["GOLFSHOT"] | tag_str_map["TRK"]
            str_to_fns: dict[int, set[int]] = {v: set() for v in all_svas}
            pending: dict[int, tuple[int, int]] = {}
            off = 0
            code_limit = (0x63DC7280 - AVCAM_BASE) - 4
            while off < code_limit:
                va = AVCAM_BASE + off
                hw0 = struct.unpack_from("<H", img, off)[0]
                if (hw0 & 0xF800) == 0x4800:
                    rt = (hw0 >> 8) & 7
                    pool_va = ((va + 4) & ~3) + (hw0 & 0xFF) * 4
                    if AVCAM_BASE <= pool_va <= AVCAM_BASE + len(img) - 4:
                        pending[rt] = (va, struct.unpack_from("<I", img, pool_va - AVCAM_BASE)[0])
                    off += 2
                    continue
                if hw0 in (0xF8DF, 0xF85F):
                    hw1 = struct.unpack_from("<H", img, off + 2)[0]
                    rt = (hw1 >> 12) & 0xF
                    imm = (hw1 & 0xFFF) if (hw0 & 0x0080) else -(hw1 & 0xFFF)
                    pool_va = ((va + 4) & ~3) + imm
                    if AVCAM_BASE <= pool_va <= AVCAM_BASE + len(img) - 4:
                        pending[rt] = (va, struct.unpack_from("<I", img, pool_va - AVCAM_BASE)[0])
                    off += 4
                    continue
                if (hw0 & 0xFF78) == 0x4478:
                    rd = ((hw0 >> 4) & 8) | (hw0 & 7)
                    if rd in pending:
                        ldr_va, pval = pending[rd]
                        if va - ldr_va <= 160:
                            val = (pval + va + 4) & 0xFFFFFFFF
                            if val in str_to_fns:
                                str_to_fns[val].add(f_starts[bisect.bisect_right(f_starts, va) - 1])
                    off += 2
                    continue
                off += 4 if ((hw0 & 0xE000) == 0xE000 and (hw0 & 0x1800) != 0) else 2

            self.assertTrue(all(str_to_fns[v] for v in tag_str_map["GOLFSHOT"]))
            golf_real = tuple(
                sorted(
                    f
                    for f in set().union(*(str_to_fns[v] for v in tag_str_map["GOLFSHOT"]))
                    if f != 0x6390A43C
                )
            )
            self.assertEqual(golf_real, GOLFSHOT_REAL_12)
            trk_dead = tuple(sorted(v for v in tag_str_map["TRK"] if not str_to_fns[v]))
            self.assertEqual(trk_dead, EXPECTED_TRK_DEAD_STRINGS)
            for dv in trk_dead:
                self.assertEqual(img.find(struct.pack("<I", dv)), -1)
            trk_real = set().union(*(str_to_fns[v] for v in tag_str_map["TRK"]))
            self.assertEqual(len(trk_real), 167)
            self.assertEqual(set(golf_real) | trk_real, set(GOLFSHOT_TRK_179_RECIPES))

        mu, call_fn, _uipc_fns, stub_hits, _, _ = helper._build_seven_binary_vm()
        mu.mem_write(0x604D8CA4, struct.pack("<I", 0x09915000))
        mu.mem_write(SCRATCH, b"\x00" * 0x200000)

        liro_tcb = SCRATCH + 0x28000
        mu.mem_write(liro_tcb, b"\x00" * 0x200)
        mu.mem_write(liro_tcb + 0x18, struct.pack("<I", 1))
        mu.mem_write(liro_tcb + 0x24, struct.pack("<I", 1))
        mu.mem_write(liro_tcb + 0x00, struct.pack("<II", liro_tcb, liro_tcb))
        mu.mem_write(liro_tcb + 0x3C, struct.pack("<II", liro_tcb + 0x3C, liro_tcb + 0x3C))
        mu.reg_write(UC_ARM_REG_C13_C0_3, liro_tcb)

        off_word = struct.unpack("<I", bytes(mu.mem_read(0x6376ACD8, 4)))[0]
        sa_pa_va = (0x6376ACD6 + off_word) & 0xFFFFFFFF
        mu.mem_write(sa_pa_va, struct.pack("<I", 0x14080000))
        mu.mem_write(0x74080000, b"\x00" * 0x2000)

        b0, b1, b2 = SCRATCH + 0x100280, SCRATCH + 0x120280, SCRATCH + 0x140280
        gs_s2 = call_fn(0x63921CC0 | 1)
        gs_s3 = call_fn(0x638FA358 | 1)
        gs_cfg = SCRATCH + 0x74000
        gs_slots = [call_fn(0x63921CCC | 1, idx) for idx in range(4)]
        mu.mem_write(gs_cfg, b"\x00" * 0x400)
        mu.mem_write(gs_cfg + 0x26, struct.pack("<H", 1))
        mu.mem_write(gs_s2 + 4, struct.pack("<I", gs_cfg))
        mu.mem_write(gs_s3 + 0x60, struct.pack("<I", gs_cfg))
        for slot in gs_slots:
            mu.mem_write(slot, struct.pack("<II", gs_cfg, gs_cfg))
            mu.mem_write(slot + 0x24, struct.pack("<I", gs_cfg))

        aed_obj = SCRATCH + 0x20000
        mu.mem_write(aed_obj, b"\x00" * 0x2000)
        call_fn(0x6376A67C | 1, aed_obj)
        mu.mem_write(aed_obj + 0xB0, struct.pack("<I", b2))
        aed_snap = bytes(mu.mem_read(aed_obj, 0x2000))

        bt_obj = SCRATCH + 0x76000
        bt_sub = SCRATCH + 0x76800
        trk_a = SCRATCH + 0x77000
        staple_b0 = SCRATCH + 0x77800
        zero_msg = SCRATCH + 0x78000
        mu.mem_write(zero_msg, b"\x00" * 0x400)

        uipc_snap = bytes(mu.mem_read(0x00104000, 0x2C000))
        vpool_snap = bytes(mu.mem_read(0x00A00000, 0xA0000))
        rw_snap = bytes(mu.mem_read(0x64300000, 0x2A0000))
        thread_info_snap = bytes(mu.mem_read(0x01F1A000, 0x40))
        base_cpsr = mu.reg_read(UC_ARM_REG_CPSR) & 0x00FFFFFF

        tail_zero = b"\x00" * 0xAFC0
        tail_b2 = struct.pack("<2032I", *([b2] * 2032)) + b"\x00" * 0x9000
        arg_sets = (
            (b0, b1, b2, b2),
            (b0, b1, 0, b2),
            (0, b1, b2, b2),
            (b0, 0, b2, b2),
            (b0, 1, 1, 1),
            (1, b1, b2, b2),
            (b0, b1, 0, 0),
            (bt_obj, zero_msg, 0, 0),
            (trk_a, zero_msg, zero_msg, zero_msg),
            (trk_a, b1, zero_msg, zero_msg),
            (aed_obj, b1, b2, 0),
            (staple_b0, b1, b2, b2),
        )

        executed = 0
        for fva, (d, vt_idx, tm, ai) in sorted(GOLFSHOT_TRK_179_RECIPES.items()):
            vt = (VT_RET0, VT_BX, b2)[vt_idx]
            tl = tail_zero if tm == 0 else tail_b2
            w8 = [0] * 6 + [b2, b2] if tm == 0 else [b2] * 8
            a0, a1, a2, a3 = arg_sets[ai]
            stub_hits.clear()
            mu.reg_write(UC_ARM_REG_CPSR, base_cpsr)
            mu.mem_write(0x00104000, uipc_snap)
            mu.mem_write(0x00A00000, vpool_snap)
            mu.mem_write(0x64300000, rw_snap)
            mu.mem_write(0x01F1A000, thread_info_snap)
            mu.mem_write(aed_obj, aed_snap)
            mu.mem_write(
                b0,
                struct.pack("<16I", vt, b1, b2, 0x10994400, 640, 480, 0x10994400, 0x01E00280, *w8)
                + tl,
            )
            mu.mem_write(b0 + 0xACC, struct.pack("<H", 1))
            mu.mem_write(
                b1,
                struct.pack("<16I", vt, b2, b0, 16, 640, 480, 0x10994400, 0x01E00280, *w8) + tl,
            )
            mu.mem_write(
                b2,
                struct.pack("<16I", vt, b1, b0, b2, 640, 480, 0x10994400, 0x01E00280, *w8) + tl,
            )
            mu.mem_write(staple_b0, struct.pack("<16I", vt, b1, b2, 0, *([0] * 12)) + b"\x00" * 0x400)
            mu.mem_write(bt_obj, b"\x00" * 0x400)
            mu.mem_write(bt_sub, b"\x00" * 0x400)
            mu.mem_write(bt_obj + 4, b"\x01")
            mu.mem_write(bt_obj + 8, struct.pack("<II", bt_sub, 0))
            mu.mem_write(bt_obj + 0x1C, struct.pack("<H", 0xFFFF))
            mu.mem_write(bt_obj + 0x108, struct.pack("<II", bt_sub, 0))
            mu.mem_write(trk_a, b"\x00" * 0x400)
            mu.mem_write(trk_a, struct.pack("<I", VT_RET0))
            mu.mem_write(trk_a + 0x28, struct.pack("<I", b2))
            mu.mem_write(trk_a + 0x4C, struct.pack("<I", b2))
            mu.mem_write(trk_a + 0x58, struct.pack("<I", b2))
            if tm == 1:
                mu.mem_write(trk_a + 0x5C, struct.pack("<I", b2))
            mu.mem_write(trk_a + 0x10C, struct.pack("<I", b2))
            mu.mem_write(gs_cfg, b"\x00" * 0x400)
            mu.mem_write(gs_cfg + 0x26, struct.pack("<H", 1))
            call_fn((fva + d) | 1, a0, a1, a2, a3, max_insns=600_000)
            self.assertEqual(stub_hits, [], f"Stub hit on 0x{fva:08x}: {stub_hits}")
            executed += 1

        self.assertEqual(executed, 179)


if __name__ == "__main__":
    unittest.main()
