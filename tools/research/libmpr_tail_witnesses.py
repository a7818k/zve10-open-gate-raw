"""E2753: tail-branch entry witnesses for the unwitnessed internal rows of libmpr.so.

E2751 graded the internal (``.ARM.exidx``-only) rows of libmpr.so that have an entry
witness: a direct ``BL`` from Thumb-known code (E2745) or an ``R_ARM_RELATIVE`` Thumb
pointer. 12,188 rows had neither and were left ``UNMAPPED``.

This tool adds one witness kind and changes nothing else:

* ``tail <site>``: a Thumb ``B`` / ``B.W`` (conditional or not) whose exact target is
  the row start, reached by the E2749 recursive-descent decode (``decode_row``) of a
  Thumb-known row. A Thumb ``B`` never changes the instruction set, so the target is
  Thumb code, and an ``.ARM.exidx`` start is an exact function start.
* ``call <site>``: a Thumb ``BL`` with the row start as its exact target, decoded the
  same way from a row that was itself admitted here (or from a Thumb-known row whose
  ``BL`` E2745's walker did not record). ``BLX #imm`` (a switch to A32) is never a
  witness.

The closure runs level by level until no new row is found. The witness of a row is
its lowest site at the first level that reaches it. Every chosen site is decoded
again on its own and must be ``b`` / ``bl`` with the row as its immediate target.

Rows admitted here are graded by E2751's tiers, unchanged (``examine_internal``). Their
witness is not a ``BL`` from a row E2745 knows to be Thumb, so the SPEC_READY tier is not
attempted: a row is DECOMPILED or stays ``UNMAPPED``, exactly as E2751's pointer
witnesses. The rows cited in repository text and the bodies already recorded are
excluded as in E2751.

Commands: ``closure`` (witness statistics), ``scan``, ``ledger``, ``apply``, ``verify``.
"""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
import re
from pathlib import Path

try:  # imported as tools.research.libmpr_tail_witnesses
    from tools.research import elf_leaf_specs as specs
    from tools.research import elf_linked_specs as linked
    from tools.research import thumb_leaf_contract as leaf
except ImportError:  # imported with tools/research on sys.path
    import elf_leaf_specs as specs  # type: ignore
    import elf_linked_specs as linked  # type: ignore
    import thumb_leaf_contract as leaf  # type: ignore

EVIDENCE = "E2753"
LIBRARY = "libmpr"          #: default; libObj.so is E2754
EVIDENCE_BY_LIBRARY = {"libmpr": "E2753", "libobj": "E2754"}
LEDGER = specs.TAIL_WITNESS_LEDGER
#: E2751's ten columns, then the shard, the closure level and the calling row.
COLUMNS = linked.INTERNAL_COLUMNS + ("shard", "level", "caller")
KINDS = ("tail", "call")


# --------------------------------------------------------------------------
# The witness closure.
# --------------------------------------------------------------------------

def site_instruction(image, site: int) -> tuple[str, int | None]:
    """``(name, immediate target)`` of the one Thumb instruction at ``site``."""
    from capstone import arm as cs_arm
    md = linked._thumb_md()
    ins = next(md.disasm(image.read(site, 4), site), None)
    if ins is None:
        return "", None
    target = next((op.imm & 0xFFFFFFFF for op in ins.operands if op.type == cs_arm.ARM_OP_IMM),
                  None)
    return ins.insn_name(), target


def check_site(image, kind: str, site: int, target: int) -> None:
    """Fail closed unless ``site`` is ``b`` (``tail``) or ``bl`` (``call``) to ``target``."""
    name, imm = site_instruction(image, site)
    want = "b" if kind == "tail" else "bl"
    if name != want or imm != target:
        raise SystemExit(f"{site:#010x}: {name} {imm} is not a {want} to {target:#010x}")


_WORKER: dict = {}


def _init(tree: str, database: str, library: str = LIBRARY) -> None:
    image = linked.LinkedImage(Path(tree), linked.TARGETS[library])
    _WORKER["image"] = image
    _WORKER["index"] = specs.RowIndex(specs.LIBRARIES[library], image.target.data,
                                      Path(database))


def _transfers(va: int) -> tuple[int, dict, dict, str | None]:
    """``(va, tail transfers, BL calls, reject reason)`` from the E2749 decode of a row."""
    image, index = _WORKER["image"], _WORKER["index"]
    try:
        decoded = linked.decode_row(image, va, va + index.extent(va))
    except leaf.Reject as reject:
        return va, {}, {}, reject.reason
    calls = {site: target for site, target in decoded["calls"].items()
             if site_instruction(image, site)[0] == "bl"}
    return va, dict(decoded["tails"]), calls, None


def witness_closure(tree: Path, database: Path, jobs: int,
                    library: str = LIBRARY) -> tuple[dict, dict]:
    """``(witnesses, stats)``: ``va -> (kind, site, caller, level)`` for unwitnessed rows."""
    lib = specs.LIBRARIES[library]
    image = linked.LinkedImage(tree, linked.TARGETS[library])
    if image.target.sha256 != lib.image_sha256:
        raise SystemExit("target image is not the mapped library")
    index = specs.RowIndex(lib, image.target.data, database)
    bl, pointers, _loads, _failures = linked._witness_maps(lib, image, index, database, jobs)
    internal = {va for va in index.starts if index.internal(va)}
    exports = {va for va, entry in index.entries.items() if entry.thumb and entry.size > 0}
    known = set(bl) | set(pointers) | exports
    unwitnessed = internal - set(bl) - set(pointers)
    found: dict[int, tuple[str, int, int, int]] = {}
    stats = {"internal_rows": len(internal), "bl_witnessed": len(bl),
             "pointer_witnessed": len(set(pointers) - set(bl)),
             "unwitnessed_before": len(unwitnessed), "thumb_known_level_0": len(known),
             "levels": [], "decode_rejects": Counter()}
    frontier = sorted(known)
    level = 0
    with ProcessPoolExecutor(max_workers=jobs, initializer=_init,
                             initargs=(str(tree), str(database), library)) as pool:
        while frontier:
            level += 1
            best: dict[int, tuple[int, int, str]] = {}
            for va, tails, calls, reason in pool.map(_transfers, frontier, chunksize=64):
                if reason:
                    stats["decode_rejects"][reason] += 1
                    continue
                for kind, transfers in (("tail", tails), ("call", calls)):
                    for site, target in transfers.items():
                        if target in unwitnessed and target not in found:
                            candidate = (site, va, kind)
                            if target not in best or candidate < best[target]:
                                best[target] = candidate
            for target, (site, caller, kind) in sorted(best.items()):
                check_site(image, kind, site, target)
                found[target] = (kind, site, caller, level)
            stats["levels"].append({"level": level, "callers": len(frontier),
                                    "new": dict(sorted(Counter(k for _s, _c, k in
                                                               best.values()).items()))})
            frontier = sorted(best)
    stats["decode_rejects"] = dict(stats["decode_rejects"].most_common())
    stats["witnessed"] = dict(sorted(Counter(v[0] for v in found.values()).items()))
    stats["witnessed_total"] = len(found)
    return found, stats


def witness_text(entry: tuple[str, int, int, int]) -> str:
    return f"{entry[0]} {entry[1]:#010x}"


#: Files of a map directory written by tools (E2741 providers, E2742 tag sites, E2744
#: orphans, E2746 ABI tables, E2752 process scope, E8518 PLT slots, the dashboards) or
#: by the function-row ledgers (E2743, E2745, E2749, E2751, E2753). E2751's cited set
#: leaves the whole map directory out; these stay out here as well.
GENERATED_MAP_FILES = {
    "abi-tables.json", "denominators.json", "import-providers.json", "orphan-imports.json",
    "tag-xrefs.jsonl", "plt-slot-providers.jsonl", "process-scope-providers.jsonl",
    "libmpr_progress.json", "libobj_progress.json", "leaf-functions.jsonl",
    "internal-leaf-functions.jsonl", "dag-functions.jsonl", "linked-functions.jsonl",
    "linked-internal-index.json", "linked-internal-spec-ready.jsonl",
    specs.TAIL_WITNESS_LEDGER,
}
_ADDRESS = re.compile(r"(?<![0-9A-Za-z])0x([0-9A-Fa-f]{1,8})(?![0-9A-Za-z])")


def hand_ledger_cited(root: Path, revision: str, map_dir: str, low: int,
                      high: int) -> tuple[list[str], list[int]]:
    """``(files, addresses)``: ``.text`` addresses in the hand-written ledgers of a map directory.

    Every tracked ``*.json`` / ``*.jsonl`` directly in ``map_dir`` at ``revision`` that is
    not a generated file (``GENERATED_MAP_FILES``, ``linked-internal-*``) is a ledger a
    record wrote by hand to grade its items. A row whose range holds one of its addresses
    is treated as cited.
    """
    import subprocess
    git = ["git", "-C", str(root)]
    names = subprocess.run([*git, "ls-tree", "--name-only", f"{revision}:{map_dir}"],
                           capture_output=True, check=True, text=True).stdout.split()
    files = sorted(name for name in names if name.endswith((".json", ".jsonl"))
                   and name not in GENERATED_MAP_FILES and not name.startswith("linked-internal-"))
    found: set[int] = set()
    for name in files:
        text = subprocess.run([*git, "show", f"{revision}:{map_dir}/{name}"],
                              capture_output=True, check=True).stdout.decode("utf-8", "replace")
        found |= {value for value in (int(m.group(1), 16) for m in _ADDRESS.finditer(text))
                  if low <= value < high}
    return files, sorted(found)


# --------------------------------------------------------------------------
# Scan, ledger, apply, verify.
# --------------------------------------------------------------------------

def e2751_taken(image, index, map_dir: Path) -> set[int]:
    """Halfwords of the rows E2751 graded (bounded by their index rows)."""
    taken: set[int] = set()
    if not (Path(map_dir) / linked.INTERNAL_INDEX).is_file():
        return taken
    _index, lines = linked.read_internal_ledger(map_dir)
    for line in lines:
        va = int(line[0], 16)
        taken |= set(range(va, va + index.extent(va), 2))
    return taken


def run(tree: Path, database: Path, map_dir: Path, base_rev: str, jobs: int,
        root: Path, library: str = LIBRARY) -> tuple[list[dict], dict]:
    found, stats = witness_closure(tree, database, jobs, library)
    lib = specs.LIBRARIES[library]
    image = linked.LinkedImage(tree, linked.TARGETS[library])
    index = specs.RowIndex(lib, image.target.data, database)
    cited = linked.internal_cited(root, base_rev, index.text_low, index.text_high)
    map_rel = Path(lib.map_dir).as_posix()
    hand_files, hand = hand_ledger_cited(root, base_rev, map_rel, index.text_low,
                                         index.text_high)
    addresses = sorted(set(cited["addresses"]) | set(hand))
    cited["hand_ledgers"] = {"files": len(hand_files), "addresses": len(hand),
                             "new_addresses": len(addresses) - len(cited["addresses"])}
    pointers = {va: witness_text(entry) for va, entry in found.items()}
    vas = sorted(found)
    initargs = (library, str(tree), str(database), {}, pointers, addresses)
    with ProcessPoolExecutor(max_workers=jobs, initializer=linked._internal_init,
                             initargs=initargs) as pool:
        rows = list(pool.map(linked._internal_worker, vas, chunksize=8))
    taken = linked.internal_taken(lib, image, map_dir) | e2751_taken(image, index, map_dir)
    linked.settle_internal(rows, taken)
    for row in rows:
        kind, _site, caller, level = found[int(row["va"], 16)]
        row["level"], row["caller"] = level, f"{caller:#010x}"
        if row["state"] == linked.STATE_SPEC:
            raise SystemExit(f"{row['va']}: SPEC_READY without a direct-BL witness")
    cited = dict(cited)
    cited["addresses"] = len(cited["addresses"])
    meta = {"stats": stats, "cited": cited, "linked_set_sha256": image.set_sha256,
            "run_linked_set_sha256": linked.LinkedImage(
                tree, linked.TARGETS[library], target_base=linked.RUN_BASE).set_sha256}
    return rows, meta


def ledger_line(row: dict) -> list:
    return linked.internal_line(row) + [row["shard"], row["level"], row["caller"]]


def check_lines(lines: list[list]) -> Counter:
    """Structural rules of the ledger (no firmware needed); returns rows per shard."""
    shards: Counter = Counter()
    last = -1
    for line in lines:
        if len(line) != len(COLUMNS):
            raise ValueError(f"{line[:1]}: expected {len(COLUMNS)} columns")
        va, state, witness = line[0], line[1], line[2]
        shard, level, caller = line[10], line[11], line[12]
        address = int(va, 16)
        if address & 1 or address <= last:
            raise ValueError(f"{va}: addresses must be even, unique and ascending")
        last = address
        kind, _, site = witness.partition(" ")
        if kind not in KINDS or not site.startswith("0x"):
            raise ValueError(f"{va}: witness must be tail or call with a site")
        if state != "D":
            raise ValueError(f"{va}: only DECOMPILED rows are graded on these witnesses")
        if not isinstance(level, int) or level < 1 or not str(caller).startswith("0x"):
            raise ValueError(f"{va}: malformed level or caller")
        if not str(shard):
            raise ValueError(f"{va}: no shard")
        linked.check_internal_lines([[*line[:2], "ptr " + site, *line[3:10]]])
        shards[shard] += 1
    return shards


def dump(lines: list[list]) -> str:
    return "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in lines)


def read_ledger(map_dir: Path) -> list[list]:
    raw = (Path(map_dir) / LEDGER).read_bytes()
    return [json.loads(text) for text in raw.decode("utf-8").splitlines() if text.strip()]


def apply(map_dir: Path, database: Path) -> dict[str, dict]:
    """Count the graded rows out of ``unmapped`` into ``decompiled``. Idempotent.

    Before: ``unmapped == unnamed - E2745 rows - E2751 rows``; after: that minus the
    rows of this ledger. Any other value is refused.
    """
    table = specs.function_rows(database)
    unnamed = Counter(domain for name, domain in table.values() if name is None)
    e2745 = Counter(record["shard"] for record in specs.internal_rows_of(map_dir))
    e2751 = specs.linked_internal_rows(map_dir)
    lines = read_ledger(map_dir)
    graded = check_lines(lines)
    for line in lines:
        name, domain = table.get(int(line[0], 16), ("?", None))
        if name is not None or domain != line[10]:
            raise SystemExit(f"{line[0]}: not an unnamed function row of {line[10]}")
    report: dict[str, dict] = {}
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        raw = path.read_text(encoding="utf-8")
        shard = json.loads(raw)
        domain = shard["domain"]
        if domain not in graded:
            continue
        block = shard["functions"]
        before = unnamed[domain] - e2745[domain] - e2751[domain]
        after = before - graded[domain]
        if block["unmapped"] == after:
            report[domain] = {"decompiled": 0}
            continue
        if block["unmapped"] != before:
            raise SystemExit(f"{domain}: {block['unmapped']} unmapped rows, expected {before} "
                             f"(before) or {after} (after)")
        block["unmapped"] -= graded[domain]
        block["decompiled"] += graded[domain]
        path.write_text(json.dumps(shard, indent=2) + "\n", encoding="utf-8", newline="\n")
        report[domain] = {"decompiled": graded[domain]}
    return report


def check_shards(map_dir: Path, database: Path) -> None:
    table = specs.function_rows(database)
    unnamed = Counter(domain for name, domain in table.values() if name is None)
    e2745 = Counter(record["shard"] for record in specs.internal_rows_of(map_dir))
    e2751 = specs.linked_internal_rows(map_dir)
    graded = specs.tail_witness_rows(map_dir)
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        domain = shard["domain"]
        if graded[domain]:
            want = unnamed[domain] - e2745[domain] - e2751[domain] - graded[domain]
            if shard["functions"]["unmapped"] != want:
                raise SystemExit(f"{domain}: unmapped {shard['functions']['unmapped']}, "
                                 f"expected {want}")


def summary(rows: list[dict], meta: dict) -> dict:
    out = linked.summarize_internal(rows)
    out["by_kind_state"] = {f"{kind} {state}": count for (kind, state), count in sorted(Counter(
        (row["witness"].split()[0], row["state"]) for row in rows).items())}
    out["decompiled_by_level"] = {str(k): v for k, v in sorted(Counter(
        row["level"] for row in rows if row["state"] == linked.STATE_DECOMPILED).items())}
    return {"closure": meta["stats"], "grading": out, "cited": meta["cited"],
            "linked_set_sha256": meta["linked_set_sha256"],
            "run_linked_set_sha256": meta["run_linked_set_sha256"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--library", choices=sorted(EVIDENCE_BY_LIBRARY), default=LIBRARY)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("closure", "scan", "verify"):
        p = sub.add_parser(name)
        p.add_argument("tree", type=Path)
        p.add_argument("--db", type=Path, required=True)
        p.add_argument("--jobs", type=int, default=4)
        p.add_argument("--map", type=Path)
        if name != "closure":
            p.add_argument("--base-rev", required=(name == "scan"))
            p.add_argument("--root", type=Path, default=Path("."))
        if name == "scan":
            p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("ledger")
    p.add_argument("scan", type=Path)
    p.add_argument("--map", type=Path)
    p = sub.add_parser("apply")
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--map", type=Path)
    args = parser.parse_args(argv)
    library = args.library
    map_dir = Path(args.map or specs.LIBRARIES[library].map_dir)

    if args.command == "closure":
        found, stats = witness_closure(args.tree, args.db, args.jobs, library)
        print(json.dumps(stats, indent=1))
        return 0
    if args.command == "scan":
        rows, meta = run(args.tree, args.db, map_dir, args.base_rev, args.jobs, args.root,
                         library)
        payload = {"evidence": EVIDENCE_BY_LIBRARY[library], "library": library, "base_revision": args.base_rev,
                   "summary": summary(rows, meta),
                   "lines": [ledger_line(row) for row in rows
                             if row["state"] == linked.STATE_DECOMPILED],
                   "rows": [{key: row[key] for key in ("va", "state", "reason", "witness",
                                                       "level", "caller") if key in row}
                            for row in rows]}
        args.out.mkdir(parents=True, exist_ok=True)
        path = args.out / f"{library}_tail_witness_scan.json"
        path.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8",
                        newline="\n")
        print(f"{len(rows)} rows: {payload['summary']['grading']['by_state']} -> {path}")
        return 0
    if args.command == "ledger":
        payload = json.loads(Path(args.scan).read_text(encoding="utf-8"))
        lines = payload["lines"]
        check_lines(lines)
        text = dump(lines)
        (map_dir / LEDGER).write_text(text, encoding="utf-8", newline="\n")
        print(f"wrote {len(lines)} lines to {map_dir / LEDGER} "
              f"(sha256 {hashlib.sha256(text.encode()).hexdigest()})")
        return 0
    if args.command == "apply":
        for domain, entry in sorted(apply(map_dir, args.db).items()):
            print(f"{domain}: {json.dumps(entry)}")
        return 0
    lines = read_ledger(map_dir)
    check_lines(lines)
    specs.tail_witness_rows(map_dir)          # hash check
    base_rev = args.base_rev
    if base_rev is None:
        raise SystemExit("verify needs --base-rev (the scan's base revision, in E2753)")
    rows, _meta = run(args.tree, args.db, map_dir, base_rev, args.jobs, args.root, library)
    fresh = [ledger_line(row) for row in rows if row["state"] == linked.STATE_DECOMPILED]
    if fresh != lines:
        recorded = {line[0]: line for line in lines}
        for line in fresh:
            if recorded.get(line[0]) != line:
                raise SystemExit(f"{line[0]}: ledger line differs: {recorded.get(line[0])} "
                                 f"!= {line}")
        raise SystemExit("the ledger holds rows the re-run does not grade")
    check_shards(map_dir, args.db)
    print(f"verified {len(lines)} tail-witness ledger lines (all DECOMPILED)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
