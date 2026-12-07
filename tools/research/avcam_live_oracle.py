#!/usr/bin/env python3
"""Policy-enforced Live MSC Oracle for ILCE-6400 ``av-cam.bin`` research.

Bridges the physical ILCE-6400 in MSC mode (running build ``dd8f8d0c...``) and
the GitHub static mass-research map (build ``90d515cf...``):

* ``plan``: Translates map-build ``ORIL_RAM`` targets to camera-build addresses via
  :mod:`tools.research.avcam_xbuild` (fail-closed), checks every physical page
  against :mod:`tools.devmem_policy` (``catching=True``), and writes a
  deterministic read plan JSON.
* ``run``: Pushes ``ro_page`` v2 to ``/tmp_bt/ro_page``, checks ``/proc/uptime``
  before and after execution, runs only ``ALLOWED`` reads (plus explicitly
  ``--allow-go`` pages), cleans up ``/tmp_bt/ro_page``, verifies ``ping``,
  and stores raw receipts under ``artifacts/tests/``.
* ``export``: Extracts aligned Thumb code pointers from ``ORIL_RAM`` receipts,
  reverse-translates them to map-build ``90d515cf...`` via ``avcam_xbuild``,
  cross-checks against ``avcam_map.sqlite``, and writes Git-tracked outputs
  (``live-bss-pointers.tsv`` and ``live-mmio-msc.jsonl``) under
  ``docs/avcam-map/``.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
from typing import Any

from tools import devmem_policy
from tools.research import avcam_xbuild

ROOT = Path(__file__).resolve().parents[2]
ORIL_BASE = 0x635C6000
ORIL_PA_OFFSET = 0x60000000
CODE_END_MAP = 0x63DD6000
MAX_RO_PAGE_LEN = 256
SAFE_XBUILD_METHODS = frozenset({
    "function-exact",
    "function-aligned",
    "data-anchor",
    "data-bracketed",
    "camera-direct",
})


@dataclass(frozen=True)
class ReadOp:
    """Single bounded ``ro_page`` v2 read operation."""

    label: str
    domain: str
    kind: str          # "oril" | "wbimem" | "mmio" | "sram"
    page_pa: int
    offset: int
    length: int
    policy_level: str
    policy_reason: str
    va_map: int | None = None
    va_cam: int | None = None
    xbuild_method: str = ""


def _parse_int(val: int | str) -> int:
    return val if isinstance(val, int) else int(val, 0)


def _translate_oril_target(
    entry: dict[str, Any],
    translator: avcam_xbuild.Translator | None,
) -> tuple[int | None, int | None, str, str]:
    """Resolve an ORIL target to ``(va_map, va_cam, method, note)`` fail-closed."""
    if "va_cam" in entry and entry["va_cam"] is not None:
        va_cam = _parse_int(entry["va_cam"])
        va_map = _parse_int(entry["va_map"]) if entry.get("va_map") is not None else None
        return va_map, va_cam, "camera-direct", "explicit camera-build VA"

    va_map = _parse_int(entry["va_map"])
    if translator is None:
        return va_map, None, "no-translator", "avcam_xbuild translator unavailable"
    res = translator.translate(va_map)
    if res.new is None or res.method not in SAFE_XBUILD_METHODS:
        return va_map, None, res.method, f"rejected xbuild method: {res.method}"
    return va_map, res.new, res.method, res.detail


def build_plan(
    manifest: dict[str, Any],
    translator: avcam_xbuild.Translator | None = None,
    allow_go: set[int] | None = None,
) -> dict[str, Any]:
    """Build a policy-checked read plan from a target manifest."""
    go_set = allow_go or set()
    accepted: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    for entry in manifest.get("oril_targets", []):
        label = entry["label"]
        domain = entry.get("domain", "unknown")
        length = int(entry.get("length", MAX_RO_PAGE_LEN))
        if not 1 <= length <= MAX_RO_PAGE_LEN:
            skipped.append({"label": label, "reason": f"invalid length {length}"})
            continue
        va_map, va_cam, method, detail = _translate_oril_target(entry, translator)
        if va_cam is None:
            skipped.append({"label": label, "va_map": hex(va_map) if va_map else None, "reason": detail})
            continue
        pa = (va_cam & ~1) - ORIL_PA_OFFSET
        page_pa = pa & ~0xFFF
        offset = pa & 0xFFF
        if offset + length > 0x1000:
            length = 0x1000 - offset
        verdict = devmem_policy.classify(page_pa, catching=True)
        permitted = verdict.level == "ALLOWED" or (verdict.level == "GO" and page_pa in go_set)
        rec = {
            "label": label,
            "domain": domain,
            "kind": "oril",
            "page_pa": f"0x{page_pa:08x}",
            "offset": f"0x{offset:03x}",
            "length": length,
            "policy_level": verdict.level,
            "policy_reason": verdict.reason,
            "va_map": f"0x{va_map:08x}" if va_map is not None else None,
            "va_cam": f"0x{va_cam:08x}",
            "xbuild_method": method,
        }
        (accepted if permitted else skipped).append(rec)

    for entry in manifest.get("phys_targets", []):
        label = entry["label"]
        domain = entry.get("domain", "unknown")
        kind = entry.get("kind", "mmio")
        page_pa = _parse_int(entry["page_pa"])
        verdict = devmem_policy.classify(page_pa, catching=True)
        permitted = verdict.level == "ALLOWED" or (verdict.level == "GO" and page_pa in go_set)
        offsets = [_parse_int(o) for o in entry.get("offsets", [0x0])]
        length = int(entry.get("length", MAX_RO_PAGE_LEN))
        for off in offsets:
            if off < 0 or off + length > 0x1000 or not 1 <= length <= MAX_RO_PAGE_LEN:
                skipped.append({"label": label, "page_pa": f"0x{page_pa:08x}", "reason": f"bad offset/len {off:#x}/{length}"})
                continue
            rec = {
                "label": label,
                "domain": domain,
                "kind": kind,
                "page_pa": f"0x{page_pa:08x}",
                "offset": f"0x{off:03x}",
                "length": length,
                "policy_level": verdict.level,
                "policy_reason": verdict.reason,
                "va_map": None,
                "va_cam": None,
                "xbuild_method": "",
            }
            (accepted if permitted else skipped).append(rec)

    return {
        "schema_version": 1,
        "accepted_count": len(accepted),
        "skipped_count": len(skipped),
        "accepted": accepted,
        "skipped": skipped,
    }


def _run_dbg(args: list[str], dbg_prefix: list[str] | None = None) -> str:
    """Invoke ``tools.camera_debugger`` and return stdout (raises on non-zero exit)."""
    proc = subprocess.run(
        [sys.executable, "-m", "tools.camera_debugger", *(dbg_prefix or []), *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _parse_uptime(raw: str) -> float:
    return float(raw.strip().splitlines()[-1].split()[0])


def run_plan(
    plan: dict[str, Any],
    out_dir: Path,
    ro_page_bin: Path,
    allow_go: set[int] | None = None,
    dbg_prefix: list[str] | None = None,
) -> dict[str, Any]:
    """Execute a policy-checked plan on the connected camera via ``ro_page`` v2."""
    if not ro_page_bin.is_file():
        raise FileNotFoundError(f"ro_page binary not found: {ro_page_bin}")
    go_set = allow_go or set()
    out_dir.mkdir(parents=True, exist_ok=True)

    ping_before = _run_dbg(["ping"], dbg_prefix)
    uptime_before = _parse_uptime(_run_dbg(["read", "/proc/uptime"], dbg_prefix))
    tmp_before = _run_dbg(["exec", "ls -1 /tmp_bt"], dbg_prefix)

    ro_hash = hashlib.sha256(ro_page_bin.read_bytes()).hexdigest()
    _run_dbg(["push", str(ro_page_bin), "/tmp_bt/ro_page"], dbg_prefix)
    _run_dbg(["exec", "chmod 700 /tmp_bt/ro_page"], dbg_prefix)

    results: list[dict[str, Any]] = []
    try:
        for op in plan.get("accepted", []):
            page_pa = int(op["page_pa"], 16)
            verdict = devmem_policy.classify(page_pa, catching=True)
            if verdict.level == "FORBIDDEN" or (verdict.level == "GO" and page_pa not in go_set):
                raise PermissionError(f"Policy blocked 0x{page_pa:08x}: {verdict.level} ({verdict.reason})")
            cmd = f"/tmp_bt/ro_page {op['page_pa']} {op['offset']} {int(op['length'])}"
            proc = subprocess.run(
                [sys.executable, "-m", "tools.camera_debugger", *(dbg_prefix or []), "exec", cmd],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
            )
            if proc.returncode == 3:
                results.append({**op, "hex": "", "sigbus": True})
                continue
            if proc.returncode != 0:
                raise subprocess.CalledProcessError(proc.returncode, proc.args, output=proc.stdout, stderr=proc.stderr)
            hex_out = proc.stdout.strip().splitlines()[-1].strip()
            results.append({**op, "hex": hex_out})
    finally:
        _run_dbg(["exec", "rm -f /tmp_bt/ro_page"], dbg_prefix)

    tmp_after = _run_dbg(["exec", "ls -1 /tmp_bt"], dbg_prefix)
    uptime_after = _parse_uptime(_run_dbg(["read", "/proc/uptime"], dbg_prefix))
    ping_after = _run_dbg(["ping"], dbg_prefix)
    if uptime_after <= uptime_before:
        raise RuntimeError(f"Camera uptime did not advance: {uptime_before} -> {uptime_after}")

    receipt = {
        "schema_version": 1,
        "ro_page_sha256": ro_hash,
        "ping_before": ping_before,
        "ping_after": ping_after,
        "uptime_before": uptime_before,
        "uptime_after": uptime_after,
        "tmp_bt_clean": tmp_before == tmp_after,
        "read_count": len(results),
        "reads": results,
    }
    (out_dir / "oracle_receipt.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    return receipt


def extract_bss_pointers(
    receipt: dict[str, Any],
    rev_translator: avcam_xbuild.Translator | None,
    known_funcs: set[int],
    evidence_id: str,
) -> list[dict[str, Any]]:
    """Extract aligned Thumb code pointers from ``oril`` reads and reverse-translate."""
    rows: list[dict[str, Any]] = []
    seen: set[tuple[int, int]] = set()
    for read in receipt.get("reads", []):
        if read.get("kind") != "oril":
            continue
        raw = bytes.fromhex(read["hex"])
        base_va_cam = int(read["page_pa"], 16) + ORIL_PA_OFFSET + int(read["offset"], 16)
        base_va_map = int(read["va_map"], 16) if read.get("va_map") else None
        for idx in range(0, len(raw) - 3, 4):
            word = struct.unpack_from("<I", raw, idx)[0]
            if (word & 1) == 0:
                continue
            target_cam = word & ~1
            if not (ORIL_BASE <= target_cam < 0x63E20000):
                continue
            slot_va_cam = base_va_cam + idx
            if (slot_va_cam, word) in seen:
                continue
            seen.add((slot_va_cam, word))

            target_map = None
            method = "no-translator"
            in_index = False
            if rev_translator is not None:
                tr = rev_translator.translate(word)
                method = tr.method
                if tr.new is not None and tr.method in SAFE_XBUILD_METHODS:
                    target_map = tr.new & ~1
                    in_index = target_map in known_funcs
            rows.append({
                "label": read["label"],
                "domain_hint": read["domain"],
                "slot_va_map": f"0x{base_va_map + idx:08x}" if base_va_map is not None else "-",
                "slot_va_cam": f"0x{slot_va_cam:08x}",
                "slot_offset": f"+0x{idx:03x}",
                "target_va_cam": f"0x{word:08x}",
                "target_va_map": f"0x{target_map:08x}" if target_map is not None else "-",
                "xbuild_method": method,
                "indexed_func": "yes" if in_index else "no",
                "evidence_id": evidence_id,
            })
    return rows


def extract_mmio_records(receipt: dict[str, Any], evidence_id: str) -> list[dict[str, Any]]:
    """Summarize non-zero 32-bit words from ``mmio`` and ``sram`` reads."""
    by_page: dict[str, dict[str, Any]] = {}
    for read in receipt.get("reads", []):
        if read.get("kind") not in {"mmio", "sram"}:
            continue
        page = read["page_pa"]
        rec = by_page.setdefault(page, {
            "page": page,
            "domain": read["domain"],
            "label": read["label"],
            "mode": "msc",
            "policy_level": read["policy_level"],
            "nonzero_words": {},
            "windows_read": [],
            "evidence_id": evidence_id,
        })
        off_base = int(read["offset"], 16)
        if read.get("sigbus"):
            rec["sigbus"] = True
            rec["windows_read"].append(f"0x{off_base:03x}+SIGBUS")
            continue
        raw = bytes.fromhex(read["hex"])
        rec["windows_read"].append(f"0x{off_base:03x}+0x{len(raw):x}")
        for idx in range(0, len(raw) - 3, 4):
            val = struct.unpack_from("<I", raw, idx)[0]
            if val != 0:
                rec["nonzero_words"][f"0x{off_base + idx:03x}"] = f"0x{val:08x}"
    return [by_page[k] for k in sorted(by_page)]


def export_artifacts(
    receipt_path: Path,
    out_docs_dir: Path,
    db_path: Path,
    evidence_id: str,
    use_xbuild: bool = True,
) -> tuple[Path, Path]:
    """Write ``live-bss-pointers.tsv`` and ``live-mmio-msc.jsonl`` from a receipt."""
    receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
    rev_tr = avcam_xbuild.load_translator(reverse=True) if use_xbuild else None

    known_funcs: set[int] = set()
    if db_path.is_file():
        conn = sqlite3.connect(str(db_path))
        known_funcs = {r[0] for r in conn.execute("SELECT va FROM function").fetchall()}
        conn.close()

    ptr_rows = extract_bss_pointers(receipt, rev_tr, known_funcs, evidence_id)
    mmio_rows = extract_mmio_records(receipt, evidence_id)

    out_docs_dir.mkdir(parents=True, exist_ok=True)
    tsv_path = out_docs_dir / "live-bss-pointers.tsv"
    cols = [
        "label", "domain_hint", "slot_va_map", "slot_va_cam", "slot_offset",
        "target_va_cam", "target_va_map", "xbuild_method", "indexed_func", "evidence_id",
    ]
    lines = ["\t".join(cols)]
    for row in ptr_rows:
        lines.append("\t".join(str(row[c]) for c in cols))
    tsv_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    jsonl_path = out_docs_dir / "live-mmio-msc.jsonl"
    jsonl_lines = [json.dumps(r, sort_keys=True) for r in mmio_rows]
    jsonl_path.write_text("\n".join(jsonl_lines) + ("\n" if jsonl_lines else ""), encoding="utf-8")
    return tsv_path, jsonl_path


def _parse_go_arg(values: list[str]) -> set[int]:
    return {int(v, 0) for v in values}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ILCE-6400 Live MSC Oracle for av-cam.bin research.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_plan = sub.add_parser("plan", help="Translate targets and verify devmem_policy.")
    p_plan.add_argument("--manifest", type=Path, required=True)
    p_plan.add_argument("--out", type=Path, required=True)
    p_plan.add_argument("--allow-go", nargs="*", default=[])

    p_run = sub.add_parser("run", help="Execute a planned read batch on the connected camera.")
    p_run.add_argument("--plan", type=Path, required=True)
    p_run.add_argument("--out", type=Path, required=True)
    p_run.add_argument("--ro-page", type=Path, default=ROOT / "artifacts/tests/ro-page-check/ro_page")
    p_run.add_argument("--allow-go", nargs="*", default=[])
    p_run.add_argument("--transport", default=None)
    p_run.add_argument("--host", default=None)

    p_exp = sub.add_parser("export", help="Export live-bss-pointers.tsv and live-mmio-msc.jsonl.")
    p_exp.add_argument("--receipt", type=Path, required=True)
    p_exp.add_argument("--out-docs", type=Path, default=ROOT / "docs/avcam-map")
    p_exp.add_argument("--db", type=Path, default=avcam_xbuild.OLD_DB)
    p_exp.add_argument("--evidence-id", required=True)

    args = parser.parse_args(argv)
    if args.cmd == "plan":
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        translator = avcam_xbuild.load_translator()
        plan = build_plan(manifest, translator=translator, allow_go=_parse_go_arg(args.allow_go))
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
        print(f"Planned {plan['accepted_count']} reads ({plan['skipped_count']} skipped) -> {args.out}")
        return 0

    if args.cmd == "run":
        plan = json.loads(args.plan.read_text(encoding="utf-8"))
        dbg_prefix: list[str] = []
        if args.transport:
            dbg_prefix += ["--transport", args.transport]
        if args.host:
            dbg_prefix += ["--host", args.host]
        receipt = run_plan(plan, args.out, args.ro_page, allow_go=_parse_go_arg(args.allow_go), dbg_prefix=dbg_prefix)
        print(f"Completed {receipt['read_count']} reads; uptime {receipt['uptime_before']} -> {receipt['uptime_after']}")
        return 0

    if args.cmd == "export":
        tsv_path, jsonl_path = export_artifacts(args.receipt, args.out_docs, args.db, args.evidence_id)
        print(f"Exported {tsv_path} and {jsonl_path}")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
