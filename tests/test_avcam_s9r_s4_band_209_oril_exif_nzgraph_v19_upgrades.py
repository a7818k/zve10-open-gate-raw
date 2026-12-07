"""Verification tests for E6028: Shard 9R Slot-4 VA-band v19 209/209 ORIL closure, EXIF 0x6442ec6b IFD streams & NZ object graph upgrades."""
from __future__ import annotations

import glob
import hashlib
import io
import json
import os
from pathlib import Path
import struct
import unittest

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
from elftools.elf import elffile
from unicorn import UC_HOOK_CODE

REPO_ROOT = Path(__file__).resolve().parents[1]
LEDGER_PATH = REPO_ROOT / "docs/avcam-map/s4-band-upgrades-14.jsonl"
SHARD_PATH = REPO_ROOT / "docs/avcam-map/shards/S9R_residue.json"
AVCAM_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LEDGER_SHA256 = "0111d79e62bbc95e39012e4a17cc191a964246ee3490ee6659eb4bc1261396fa"
KBASE = 0x60108000


def _find_tar_and_sqlite() -> tuple[Path | None, Path | None]:
    env_bin = os.environ.get("AVCAM_BIN")
    if env_bin is not None:
        p = Path(env_bin)
        if not p.is_file():
            return None, None
    roots = [REPO_ROOT]
    main_repo = Path(r"C:\Users\scosmiuc\OneDrive - Microsoft\Documents\VSCode Repos\sony-a6400-research")
    if main_repo.exists() and main_repo not in roots:
        roots.append(main_repo)
    tar_root: Path | None = None
    db_path: Path | None = None
    for r in roots:
        cand_tar = r / "firmware/extracted_a6400/firmware.tar_unpacked"
        if tar_root is None and (cand_tar / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin").is_file():
            tar_root = cand_tar
        cand_db = r / "artifacts/analysis/avcam-map/avcam_map.sqlite"
        if db_path is None and cand_db.is_file():
            db_path = cand_db
    return tar_root, db_path


def _parse_vmlinux_ksyms(ker: bytes) -> dict[str, int]:
    ksym: dict[str, int] = {}
    for off in range(0, len(ker) - 8, 4):
        v_va, n_va = struct.unpack_from("<2I", ker, off)
        if KBASE <= v_va < KBASE + len(ker) and KBASE + 0x200000 <= n_va < KBASE + len(ker) - 4:
            n_off = n_va - KBASE
            end = ker.find(b"\x00", n_off, n_off + 64)
            if end > n_off + 2:
                s = ker[n_off:end]
                if all(48 <= c <= 122 or c == 95 for c in s) and not (48 <= s[0] <= 57):
                    ksym[s.decode("ascii")] = v_va
    return ksym


class AvcamS9RS4Band209OrilExifNzGraphV19Tests(unittest.TestCase):
    """Offline structural + live 209/209 ORIL + EXIF IFD Unicorn verification for E6028 (s4-band-upgrades-14.jsonl)."""

    def test_ledger_structure_band_disjointness_and_shard_sync(self) -> None:
        self.assertTrue(LEDGER_PATH.is_file(), f"Missing {LEDGER_PATH}")
        raw = LEDGER_PATH.read_bytes()
        self.assertEqual(hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest(), LEDGER_SHA256)
        rows = [json.loads(line) for line in raw.decode("utf-8").splitlines() if line.strip()]
        self.assertEqual(len(rows), 25)
        self.assertEqual(sum(r["body_insns"] for r in rows), 1645)
        self.assertEqual(sum(r["cond_branches"] for r in rows), 86)

        prior_sr: set[int] = set()
        for p in sorted(glob.glob(str(REPO_ROOT / "docs/avcam-map/*.jsonl"))):
            if Path(p).resolve() == LEDGER_PATH.resolve():
                continue
            if any(x in Path(p).name for x in ("tag-contracts", "camera-build", "live-mmio", "site-ledger")):
                continue
            for ln in Path(p).read_text(encoding="utf-8").splitlines():
                if not ln.strip():
                    continue
                o = json.loads(ln)
                if "va" in o and isinstance(o["va"], str) and o.get("shard", "9R") == "9R":
                    st = o.get("state") or ("SPEC_READY" if ("leaf_spec" in o.get("roles", []) or o.get("status") == "proven") else "DECOMPILED")
                    if st == "SPEC_READY":
                        prior_sr.add(int(o["va"], 16))

        prev_va = -1
        for r in rows:
            va = int(r["va"], 16)
            self.assertGreater(va, prev_va)
            prev_va = va
            self.assertGreaterEqual(va, 0x63AA0000)
            self.assertLess(va, 0x63C40000)
            self.assertNotIn(va, prior_sr)
            self.assertEqual(r["from_state"], "DECOMPILED")
            self.assertEqual(r["state"], "SPEC_READY")
            self.assertEqual(r["visited_insns"], r["body_insns"])
            self.assertGreaterEqual(len(r["clean_profiles"]), 2)

        shard = json.loads(SHARD_PATH.read_text(encoding="utf-8"))
        fn = shard["functions"]
        self.assertEqual(fn["unmapped"] + fn["located"] + fn["decompiled"] + fn["spec_ready"], fn["total"])
        self.assertTrue(any("E6028" in n for n in shard["notes"]))

    def test_live_209_oril_closure_and_exif_0x63aeaa5a_contract(self) -> None:
        tar_root, db_path = _find_tar_and_sqlite()
        if tar_root is None or db_path is None:
            self.skipTest("Local ILCE-6400 firmware.tar_unpacked or avcam_map.sqlite not present")

        avcam_bin = tar_root / "0700_part_image/dev/nflasha3_unpacked/av-cam.bin"
        img = avcam_bin.read_bytes()
        self.assertEqual(hashlib.sha256(img).hexdigest(), AVCAM_SHA256)

        from tests import test_avcam_s2d_seven_binary_tags_and_contracts as s2d
        from tools.research import avcam_leaf_specs as leaf_specs
        from tools.research import avcam_linked_v2_specs as lv2

        s2d.TestAvcamS2dSevenBinaryTagsAndContracts.setUpClass()
        mname = next(m for m in dir(s2d.TestAvcamS2dSevenBinaryTagsAndContracts) if m.startswith("test_"))
        tc = s2d.TestAvcamS2dSevenBinaryTagsAndContracts(mname)
        mu, call_fn, uipc_fns, stub_hits, *_ = tc._build_seven_binary_vm()

        # 1. Link osal_utm.ko, dmac.ko, dma330.ko, and vmlinux.bin __ksymtab -> prove 0 / 209 unresolved liro.ko ORIL relocations!
        ker = (tar_root / "0700_part_image/dev/nflasha3_unpacked/vmlinux.bin").read_bytes()
        ksym = _parse_vmlinux_ksyms(ker)
        kmod_n15 = tar_root / "0700_part_image/dev/nflasha15_unpacked/kmod"
        kmod_initrd = tar_root / "0700_part_image/dev/nflasha3_unpacked/initrd.img_unpacked/kmod"
        ext_d: dict[str, int] = {}
        ext_r: dict[int, str] = {}
        known_k = {**ksym, **uipc_fns}
        utm_fns, _, _ = lv2.LinkedHarnessV2._load_ko(mu, (kmod_n15 / "osal_utm.ko").read_bytes(), 0x01300000, 0x013E0000, ext_d, ext_r, known_k)
        known_k.update(utm_fns)
        dmac_fns, _, _ = lv2.LinkedHarnessV2._load_ko(mu, (kmod_initrd / "dmac.ko").read_bytes(), 0x01400000, 0x014E0000, ext_d, ext_r, known_k)
        known_k.update(dmac_fns)
        dma330_fns, _, _ = lv2.LinkedHarnessV2._load_ko(mu, (kmod_n15 / "dma330.ko").read_bytes(), 0x01440000, 0x014E4000, ext_d, ext_r, known_k)
        known_k.update(dma330_fns)
        for stub_ext in (0x013E0000, 0x014E0000, 0x014E4000):
            mu.mem_write(stub_ext, struct.pack("<2I", 0xE3A00000, 0xE12FFF1E) * 0x400)
        if "k_utm_init" in utm_fns:
            call_fn(utm_fns["k_utm_init"])

        liro_elf = elffile.ELFFile(io.BytesIO((kmod_n15 / "liro.ko").read_bytes()))
        lsym = liro_elf.get_section_by_name(".symtab")
        svc_stub = 0x01F40000
        for rel in liro_elf.get_section_by_name(".rel.init.data").iter_relocations():
            slot = rel["r_offset"]
            if slot >= 209 * 4:
                continue
            cur_val = struct.unpack("<I", bytes(mu.mem_read(0x635C60D8 + slot, 4)))[0]
            if svc_stub <= (cur_val & ~1) < svc_stub + 0x400:
                sym_nm = lsym.get_symbol(rel["r_info_sym"]).name
                if sym_nm in known_k:
                    mu.mem_write(0x635C60D8 + slot, struct.pack("<I", known_k[sym_nm]))

        unresolved = [
            rel["r_offset"] for rel in liro_elf.get_section_by_name(".rel.init.data").iter_relocations()
            if rel["r_offset"] < 209 * 4 and svc_stub <= (struct.unpack("<I", bytes(mu.mem_read(0x635C60D8 + rel["r_offset"], 4)))[0] & ~1) < svc_stub + 0x400
        ]
        self.assertEqual(unresolved, [])

        # Execute OSAL thread wrapper caller 0x63ac5dc4 across zero-filled and populated structs with stub_hits == []
        p0 = 0x20104000
        mu.mem_write(p0, b"\x00" * 0x200)
        stub_hits.clear()
        self.assertEqual(call_fn(0x63AC5DC4 | 1, p0, p0 + 0x80, 0, 0), 0)
        self.assertEqual(stub_hits, [])
        mu.mem_write(p0, struct.pack("<I", 0x20020000) * 64)
        mu.mem_write(0x20020000, struct.pack("<I", 0x20060000) * 64)
        stub_hits.clear()
        self.assertIn(call_fn(0x63AC5DC4 | 1, p0, p0 + 0x80, 0, 0), (0, 0xFFFFFC01))
        self.assertEqual(stub_hits, [])

        # 2. Verify EXIF/MakerNote tag writer 0x63aeaa5a (ent=0x63aeaa54, 24 insns, 2 branches) across [0x6442ec6b] == 0 vs 6!
        index = leaf_specs.Index(db_path)
        sz_e, _, _ = index.rows[0x63AEAA5A]
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        md.detail = True
        cfg_e = lv2.decode_local_cfg_v2(img, md, 0x63AEAA54, 0x63AEAA5A + sz_e, max_insns=128)
        self.assertIsNotNone(cfg_e)
        lpcs_e, req_e, *_ = cfg_e
        self.assertEqual(len(lpcs_e), 24)

        exif_holder, exif_ctx, ifd2 = 0x20938000, 0x20940000, 0x20960000
        mu.mem_write(exif_holder, struct.pack("<I", exif_ctx) * 32)
        mu.mem_write(exif_ctx, struct.pack("<I", ifd2) * 0x400)
        ifd2_buf = bytearray(0x800)
        struct.pack_into("<H", ifd2_buf, 0, 1)
        struct.pack_into("<HHII", ifd2_buf, 2, 0x7890, 7, 16, 0x0200)
        mu.mem_write(ifd2, bytes(ifd2_buf))

        tp_e: list[int] = []
        vis_e: set[int] = set()
        edg_e: set[tuple[int, int]] = set()
        hk_e = mu.hook_add(UC_HOOK_CODE, lambda _u, a, _s, _d: tp_e.append(a) if a in lpcs_e else None, begin=0x63AEAA54, end=0x63AEAA5A + sz_e + 4)
        try:
            for mode_b, exp_rv in ((0, 0xFFFFFFFC), (6, 0xFFFFFFFF)):
                mu.mem_write(0x6442EC6B, bytes([mode_b]))
                tp_e.clear()
                stub_hits.clear()
                rv_e = call_fn(0x63AEAA54 | 1, exif_holder, exif_ctx, 0, exif_holder)
                self.assertEqual(rv_e, exp_rv)
                self.assertEqual(stub_hits, [])
                vis_e.update(tp_e)
                edg_e.update(zip(tp_e, tp_e[1:]))
        finally:
            mu.hook_del(hk_e)
        self.assertEqual(vis_e, lpcs_e)
        self.assertTrue(all(e in edg_e for e in req_e))


if __name__ == "__main__":
    unittest.main()
