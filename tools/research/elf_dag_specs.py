#!/usr/bin/env python3
"""Prove complete local contracts of Thumb-2 call-DAG functions of libmpr.so and libObj.so.

``thumb_dag_contract`` (E7001) extends the E1966 leaf derivation across bounded,
acyclic direct ``BL`` chains and cross-row ``B`` branches, and replays the entry
and every reachable callee instruction in Unicorn with no synthesized callee
return. This tool runs that engine, unchanged, over an ELF32 shared object
through the ``elf_leaf_specs`` adapter (segments at load base 0, dynamic
relocations), bottom-up and level by level (E2745):

* **Level 0** is the set of proven leaves: the exported leaves of
  ``leaf-functions.jsonl`` (E2743) and the internal leaves of
  ``internal-leaf-functions.jsonl`` (E2745).
* **Level n** admits a function row whose every ``BL`` callee is the entry of a
  function of a lower level, and whose every executed instruction outside its
  own row lies inside the row of such a function (a tail branch into a proven
  function). The engine still decodes, derives and replays every callee
  instruction; the level rule only orders the work and keeps each composed
  contract on top of contracts that are already recorded.
* Calls through the PLT (imports) leave ``.text``: the engine rejects them
  (``BLX #imm`` is an ``indirect-call``, a ``BL`` into ``.plt`` is
  ``target-outside-code``); they are counted as ``plt-call``.

Admission, as for the leaves: an exported row needs a Thumb ``st_value``, a
symbol size and every export item ``LOCATED``; an internal row needs a confirmed
direct ``BL`` witness from a Thumb-known caller (``elf_leaf_specs.thumb_closure``)
and no address of its row cited in the repository at ``--cited-rev``. Both
need the two shared-object rules (``load-base-dependent``, relocated code or
literal) over every executed instruction, a contract line of at most 480
characters without a raw carry term, and a body (inside its own row) that
shares no halfword with another recorded body.

Commands::

    python -m tools.research.elf_dag_specs scan   <libmpr|libobj> <image.so> --db <sqlite> --out <dir>
    python -m tools.research.elf_dag_specs ledger <libmpr|libobj> <dir>/<lib>_dag_scan.json
    python -m tools.research.elf_dag_specs apply  <libmpr|libobj> --db <sqlite>
    python -m tools.research.elf_dag_specs verify <libmpr|libobj> <image.so> --db <sqlite>
"""
from __future__ import annotations

import argparse
import bisect
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import json
from pathlib import Path

try:  # imported as tools.research.elf_dag_specs
    from tools.research import elf_leaf_specs as specs
    from tools.research import libmpr_image as img
    from tools.research import thumb_dag_contract as dag
    from tools.research import thumb_leaf_contract as leaf
    from tools.research import thumb_leaf_replay as replay
except ImportError:  # imported with tools/research on sys.path
    import elf_leaf_specs as specs  # type: ignore
    import libmpr_image as img  # type: ignore
    import thumb_dag_contract as dag  # type: ignore
    import thumb_leaf_contract as leaf  # type: ignore
    import thumb_leaf_replay as replay  # type: ignore

EVIDENCE = specs.INTERNAL_EVIDENCE
STATE = specs.STATE
LEDGER = specs.DAG_LEDGER
RANDOM_CASES = specs.RANDOM_CASES
MAX_CONTRACT = specs.MAX_CONTRACT
LIMITS = dag.DagLimits()
#: Reasons that depend on the proven set; such a row is examined again at the next level.
RETRY = ("callee-not-proven", "branch-target-not-proven")
METHOD = ("recursive-descent call-DAG decode from the entry, symbolic execution of every path "
          "across transitive BL/B callees, Unicorn replay of the original bytes on path, "
          "boundary, alias and random inputs with zero synthesized returns")


class Proven:
    """Entries and rows of the functions already proven (``{entry: row size}``)."""

    def __init__(self, extents: dict[int, int]) -> None:
        self.extents = dict(extents)
        self.starts = sorted(self.extents)

    def __contains__(self, va: int) -> bool:
        return va in self.extents

    def covers(self, address: int) -> bool:
        position = bisect.bisect_right(self.starts, address) - 1
        return position >= 0 and address < self.starts[position] + self.extents[self.starts[position]]

    def keys(self) -> set[int]:
        return set(self.extents)


def leaf_extents(map_dir: Path) -> dict[int, int]:
    """Level 0: ``{entry: row size}`` of the E2743 and E2745 leaf ledgers."""
    extents: dict[int, int] = {}
    for name in ("leaf-functions.jsonl", specs.INTERNAL_LEDGER):
        path = Path(map_dir) / name
        if path.is_file():
            for record in specs.read_ledger(path):
                extents[int(record["va"], 16)] = record["index_size"]
    return extents


def export_items(map_dir: Path) -> dict[str, tuple[str, str, list]]:
    """``symbol -> (shard, state, evidence)`` from the tracked export items."""
    items: dict[str, tuple[str, str, list]] = {}
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        for item in shard["exports"]:
            items[item["symbol"]] = (shard["domain"], item["state"], item["evidence"])
    return items


def states_before(map_dir: Path) -> dict[str, tuple[str, str]]:
    """The export states as they were before E2745 (its own items read as ``LOCATED``)."""
    return {name: (shard, "LOCATED" if evidence == [EVIDENCE] and state == STATE else state)
            for name, (shard, state, evidence) in export_items(map_dir).items()}


class Context:
    """Everything one examination reads: image, rows, witnesses, cited set, states."""

    def __init__(self, library: specs.Library, data: bytes, database: Path, witnesses: dict,
                 cited: list[int], states: dict[str, tuple[str, str]]) -> None:
        self.image = specs.ElfImage(data)
        self.index = specs.RowIndex(library, data, database)
        plt = img.parse_sections(data).get(".plt")
        self.plt = (plt.addr, plt.addr + plt.size) if plt else (0, 0)
        self.witnesses = witnesses
        self.cited = cited
        self.states = states

    def in_plt(self, address: int) -> bool:
        return self.plt[0] <= address < self.plt[1]

    def plt_reason(self, reject: leaf.Reject) -> str:
        """``plt-call`` when the engine stopped at a call into ``.plt``."""
        try:
            if reject.reason == "target-outside-code" and self.in_plt(int(reject.detail, 16)):
                return "plt-call"
            if reject.reason == "indirect-call":
                site = int(reject.detail, 16)
                insn = leaf._decode_block(_MD, self.image, site, site + 4)[0]
                if insn.insn_name() == "blx" and insn.operands[0].type == _IMM:
                    target = insn.operands[0].imm & ~3
                    if self.in_plt(target):
                        return "plt-call"
        except (ValueError, leaf.Reject, IndexError):
            pass
        return reject.reason


try:
    from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
    from capstone.arm import ARM_OP_IMM as _IMM
    _MD = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    _MD.detail = True
except ImportError:  # pragma: no cover
    _MD = None
    _IMM = None


def examine(ctx: Context, proven: Proven, va: int) -> dict:
    """Classify one function row for the call-DAG ledger."""
    index = ctx.index
    size = index.extent(va)
    entry = index.entries.get(va)
    row = {"va": f"{va:#010x}", "shard": index.domain(va), "index_size": size,
           "origins": ["dynsym-export"] if entry else ["arm-exidx"]}
    if entry:
        row["symbols"] = list(entry.symbols)
        row["export_states"] = [ctx.states.get(name, ("?", "MISSING"))[1] for name in entry.symbols]
    try:
        if entry is not None:
            if not entry.thumb or entry.size <= 0:
                raise leaf.Reject("not-thumb-or-no-size")
            witness = {"kind": "dynsym-export", "st_value": f"{va | 1:#010x}",
                       "symbols": list(entry.symbols)}
        else:
            witness = ctx.witnesses.get(va)
            if witness is None:
                raise leaf.Reject("no-direct-call-witness")
            if specs.range_cited(ctx.cited, va, va + size):
                raise leaf.Reject("already-cited")
        seg = ctx.image.segment(va, 2)
        if seg is None or not seg.flags & specs.PF_X:
            raise leaf.Reject("not-in-executable-segment")
        found = dag.derive_dag(ctx.image, va, va + size, index.text_low, index.text_high, LIMITS)
        contract = found.contract
        if not found.crosses_row:
            raise leaf.Reject("pure-leaf")
        for callee in found.callees:
            if callee not in proven:
                raise leaf.Reject("callee-not-proven", f"{callee:#x}")
        for pc in contract.body.insns:
            if not va <= pc < va + size and not proven.covers(pc):
                raise leaf.Reject("branch-target-not-proven", f"{pc:#x}")
        specs.check_load_base(ctx.image, contract.body.insns.values(), contract.literals)
        proof = replay.prove(ctx.image, va, va + size, seed=va, random_cases=RANDOM_CASES,
                             limits=LIMITS, contract=contract)
        if len(proof.text) > MAX_CONTRACT:
            raise leaf.Reject("proven-but-contract-longer-than-480")
        if any(term in proof.text for term in specs.RAW_FLAG_TERMS):
            raise leaf.Reject("proven-but-raw-carry-term")
        if entry is not None:
            owners = {ctx.states.get(name, ("?", "?"))[0] for name in entry.symbols}
            if owners != {row["shard"]} or any(s != "LOCATED" for s in row["export_states"]):
                raise leaf.Reject("proven-but-export-not-located")
    except leaf.Reject as reject:
        row.update(status="rejected", reason=ctx.plt_reason(reject), detail=reject.detail)
        return row
    body = contract.body
    row.update(
        status="proven",
        segment=seg.label,
        callees=[f"{callee:#010x}" for callee in found.callees],
        max_call_depth=found.max_call_depth_used,
        body_instruction_count=len(body.insns),
        own_instruction_count=sum(1 for pc in body.insns if va <= pc < va + size),
        return_sites=[f"{site:#010x}" for site in body.returns],
        body_sha256=proof.receipt["body_sha256"],
        literal_words=len(contract.literals),
        literal_sha256=proof.receipt["literal_sha256"],
        entry_witness=witness,
        shape=proof.shape,
        paths=len(contract.paths),
        stack_bytes=contract.stack_bytes,
        contract=proof.text,
        receipt=proof.receipt,
        receipt_sha256=proof.receipt_sha256,
        own_halfwords=sorted({half for pc, insn in body.insns.items() if va <= pc < va + size
                              for half in range(insn.address, insn.end, 2)}),
    )
    return row


_WORKER: dict = {}


def _init(name: str, image_path: str, database: str, witnesses: dict, cited: list[int],
          states: dict, extents: dict[int, int]) -> None:
    library = specs.LIBRARIES[name]
    data = specs.load_image(library, Path(image_path))
    _WORKER["ctx"] = Context(library, data, Path(database), witnesses, cited, states)
    _WORKER["proven"] = Proven(extents)


def _examine_worker(va: int) -> dict:
    return examine(_WORKER["ctx"], _WORKER["proven"], va)


def _targets_worker(va: int) -> tuple[int, list[int]]:
    ctx = _WORKER["ctx"]
    sites = leaf.direct_call_sites(ctx.image, va, va + ctx.index.extent(va))
    return va, sorted(set(sites.values()))


def run_levels(library: specs.Library, image_path: Path, database: Path, map_dir: Path,
               witnesses: dict, cited: list[int], states: dict, jobs: int,
               candidates: list[int], log=print) -> tuple[list[dict], list[dict], dict]:
    """Iterate the levels; returns (admitted rows with their level, level stats, last rows)."""
    extents = leaf_extents(map_dir)
    data = specs.load_image(library, image_path)
    image = specs.ElfImage(data)
    taken = specs.ledger_halfwords(image, specs.read_ledger(map_dir / "leaf-functions.jsonl"))
    internal_path = map_dir / specs.INTERNAL_LEDGER
    if internal_path.is_file():
        taken |= specs.ledger_halfwords(image, specs.read_ledger(internal_path))
    initargs = (library.name, str(image_path), str(database), witnesses, cited, states, extents)
    with ProcessPoolExecutor(max_workers=jobs, initializer=_init, initargs=initargs) as pool:
        targets = dict(pool.map(_targets_worker, candidates, chunksize=64))
    last: dict[int, dict] = {}
    admitted: list[dict] = []
    stats: list[dict] = []
    level = 0
    while True:
        level += 1
        proven_keys = set(extents)
        todo = [va for va in candidates if va not in extents
                and set(targets[va]) <= proven_keys
                and (va not in last or last[va].get("reason") in RETRY)]
        if not todo:
            break
        initargs = (library.name, str(image_path), str(database), witnesses, cited, states,
                    extents)
        with ProcessPoolExecutor(max_workers=jobs, initializer=_init, initargs=initargs) as pool:
            rows = list(pool.map(_examine_worker, todo, chunksize=16))
        # One function row, one body: a new body may not share a halfword with a
        # recorded body or with another new one.
        owner: dict[int, list[int]] = defaultdict(list)
        for position, row in enumerate(rows):
            if row["status"] == "proven":
                for half in row["own_halfwords"]:
                    owner[half].append(position)
        shared = {position for half, owners in owner.items()
                  if len(owners) > 1 or half in taken for position in owners}
        for position in shared:
            row = rows[position]
            rows[position] = {key: row[key] for key in ("va", "shard", "index_size", "origins")}
            rows[position].update(status="rejected", reason="proven-but-body-overlaps-another-row",
                                  detail="")
        new = []
        for row in rows:
            last[int(row["va"], 16)] = row
            if row["status"] == "proven":
                row["level"] = level
                new.append(row)
                taken.update(row["own_halfwords"])
        reasons = Counter(row.get("reason", "admitted") for row in rows)
        entry = {"level": level, "examined": len(rows),
                 "admitted_exported": sum(1 for row in new if row["origins"] == ["dynsym-export"]),
                 "admitted_internal": sum(1 for row in new if row["origins"] == ["arm-exidx"]),
                 "outcomes": dict(sorted(reasons.items(), key=lambda item: (-item[1], item[0])))}
        stats.append(entry)
        log(json.dumps(entry))
        if not new:
            break
        for row in new:
            extents[int(row["va"], 16)] = row["index_size"]
        admitted += new
    return admitted, stats, {"targets": targets, "last": last, "proven": extents}


def scan(library: specs.Library, image_path: Path, database: Path, out_dir: Path, map_dir: Path,
         root: Path, cited_rev: str, jobs: int) -> dict:
    data = specs.load_image(library, image_path)
    index = specs.RowIndex(library, data, database)
    witnesses, thumb_stats = specs.closure_with_pool(library, image_path, database, jobs)
    commit, files, cited = specs.repository_cited(root, cited_rev, index.text_low, index.text_high)
    states = specs.map_states(map_dir)
    extents = leaf_extents(map_dir)
    candidates = [va for va in index.starts if va not in extents and (
        (va in index.entries and index.entries[va].thumb and index.entries[va].size > 0)
        or (index.internal(va) and va in witnesses))]
    admitted, stats, extra = run_levels(library, image_path, database, map_dir, witnesses,
                                        cited, states, jobs, candidates)
    # A row never examined has a BL target that never entered the proven set.
    never = sum(1 for va in candidates if va not in extra["last"])
    final = Counter()
    for va in candidates:
        row = extra["last"].get(va)
        if row is not None:
            final[row.get("reason", "admitted")] += 1
    for row in admitted:
        row.pop("own_halfwords", None)
    payload = {
        "schema_version": 1,
        "library": library.name,
        "image_sha256": library.image_sha256,
        "function_rows": len(index.rows),
        "level0_leaves": len(extents),
        "candidates": len(candidates),
        "candidates_exported": sum(1 for va in candidates if va in index.entries),
        "candidates_internal": sum(1 for va in candidates if va not in index.entries),
        "thumb_known_rows": thumb_stats,
        "cited_revision": commit,
        "cited_text_files": files,
        "cited_code_addresses": len(cited),
        "random_cases": RANDOM_CASES,
        "max_contract": MAX_CONTRACT,
        "limits": vars(LIMITS),
        "levels": stats,
        "never_examined_bl_target_not_proven": never,
        "final_outcomes": dict(sorted(final.items(), key=lambda item: (-item[1], item[0]))),
        "rows": sorted(admitted, key=lambda row: int(row["va"], 16)),
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{library.name}_dag_scan.json"
    path.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    payload["path"] = str(path)
    return payload


def ledger_record(row: dict) -> dict:
    receipt = row["receipt"]
    proof = (f"{METHOD}; {row['paths']} path(s), all replayed; inputs: "
             + ", ".join(f"{count} {label}" for label, count in receipt["cases"].items())
             + f"; {receipt['accesses_compared']} memory accesses and every register compared; "
             f"receipt sha256 {row['receipt_sha256']}")
    return {
        "va": row["va"],
        "roles": {"dag": [EVIDENCE]},
        "level": row["level"],
        "shard": row["shard"],
        "index_size": row["index_size"],
        "region": row["segment"],
        "origins": row["origins"],
        "callees": row["callees"],
        "max_call_depth": row["max_call_depth"],
        "body_instruction_count": row["body_instruction_count"],
        "own_instruction_count": row["own_instruction_count"],
        "return_sites": row["return_sites"],
        "body_sha256": row["body_sha256"],
        "literal_sha256": row["literal_sha256"],
        "entry_witness": row["entry_witness"],
        "shape": row["shape"],
        "paths": row["paths"],
        "stack_bytes": row["stack_bytes"],
        "contract": row["contract"],
        "proof": [proof],
        "receipt_sha256": row["receipt_sha256"],
        "state": STATE,
    }


def check_ledger(records: list[dict], level0: dict[int, int]) -> Counter:
    """Structural rules that need no firmware; returns the per-shard count."""
    by_shard: Counter = Counter()
    last = -1
    level_of = {va: 0 for va in level0}
    for record in records:
        level_of[int(record["va"], 16)] = record["level"]
    for record in records:
        va = int(record["va"], 16)
        if va & 1 or va <= last:
            raise ValueError(f"{record['va']}: addresses must be even, unique and ascending")
        last = va
        if va in level0:
            raise ValueError(f"{record['va']} is already a recorded leaf")
        if record["state"] != STATE or record["roles"] != {"dag": [EVIDENCE]}:
            raise ValueError(f"{record['va']}: unexpected state or role")
        if record["receipt_sha256"] not in record["proof"][0]:
            raise ValueError(f"{record['va']}: the proof does not name its receipt")
        if not record["contract"].isascii() or not record["return_sites"]:
            raise ValueError(f"{record['va']}: malformed contract or return sites")
        if len(record["contract"]) > MAX_CONTRACT or any(
                term in record["contract"] for term in specs.RAW_FLAG_TERMS):
            raise ValueError(f"{record['va']}: contract outside the admission rules")
        if record["level"] < 1 or any(level_of.get(int(callee, 16), record["level"])
                                      >= record["level"] for callee in record["callees"]):
            raise ValueError(f"{record['va']}: a callee is not of a lower level")
        kind = record["entry_witness"]["kind"]
        if (record["origins"], kind) not in ((["dynsym-export"], "dynsym-export"),
                                             (["arm-exidx"], "direct-bl")):
            raise ValueError(f"{record['va']}: malformed origin or entry witness")
        by_shard[record["shard"]] += 1
    return by_shard


def apply_exports(records: list[dict], map_dir: Path, database: Path) -> dict[str, dict]:
    """Move the exported DAG rows' items ``LOCATED -> SPEC_READY`` and their function rows.

    A function row moves ``located -> spec_ready`` only where the shard's
    ``located`` count equals its number of addresses whose items are all
    ``LOCATED`` (then the located rows are known row by row). Idempotent.
    """
    by_address = {record["va"]: record for record in records
                  if record["origins"] == ["dynsym-export"]}
    table = specs.function_rows(database)
    report: dict[str, dict] = {}
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        domain = shard["domain"]
        states_at: dict[str, set] = defaultdict(set)
        for item in shard["exports"]:
            states_at[item["vaddr"]].add(item["state"])
        all_located = sum(1 for states in states_at.values() if states == {"LOCATED"})
        settled = shard["functions"]["located"] == all_located
        moved_items, moved_addresses = 0, set()
        for item in shard["exports"]:
            record = by_address.get(item["vaddr"])
            if record is None or item["symbol"] not in record["entry_witness"]["symbols"]:
                continue
            if record["shard"] != domain:
                raise SystemExit(f"{item['symbol']}: ledger shard {record['shard']} != {domain}")
            if item["state"] == STATE and item["evidence"] == [EVIDENCE]:
                continue
            if item["state"] != "LOCATED":
                raise SystemExit(f"{item['symbol']} is {item['state']}, not LOCATED")
            item["state"] = STATE
            item["evidence"] = [EVIDENCE]
            moved_items += 1
            moved_addresses.add(item["vaddr"])
        entry = {"exports": moved_items, "function_rows": 0, "function_rows_left": 0}
        if moved_addresses:
            if not settled:
                entry["function_rows_left"] = len(moved_addresses)
                entry["why"] = "located/decompiled split of the function rows is not known row by row"
            else:
                for vaddr in sorted(moved_addresses):
                    name, row_domain = table.get(int(vaddr, 16), (None, None))
                    symbols = by_address[vaddr]["entry_witness"]["symbols"]
                    if row_domain != domain or name != symbols[0]:
                        raise SystemExit(f"{vaddr}: function row {name!r} in {row_domain} does "
                                         f"not match the export {symbols[0]!r} in {domain}")
                block = shard["functions"]
                block["located"] -= len(moved_addresses)
                block["spec_ready"] += len(moved_addresses)
                entry["function_rows"] = len(moved_addresses)
            path.write_text(json.dumps(shard, indent=2) + "\n", encoding="utf-8")
        report[domain] = entry
    return report


def verify(library: specs.Library, image_path: Path, map_dir: Path, database: Path,
           jobs: int) -> Counter:
    """Re-derive and replay every DAG row level by level; check entries and shards."""
    data = specs.load_image(library, image_path)
    image = specs.ElfImage(data)
    index = specs.RowIndex(library, data, database)
    records = specs.read_ledger(map_dir / LEDGER)
    level0 = leaf_extents(map_dir)
    by_shard = check_ledger(records, level0)
    witnesses, _stats = specs.closure_with_pool(library, image_path, database, jobs)
    states = states_before(map_dir)
    items = export_items(map_dir)
    for record in records:
        va = int(record["va"], 16)
        if record["origins"] == ["dynsym-export"]:
            if va not in index.entries:
                raise SystemExit(f"{record['va']} is not an exported address")
            for name in index.entries[va].symbols:
                shard, state, evidence = items.get(name, ("?", "MISSING", []))
                if shard != record["shard"] or state != STATE or evidence != [EVIDENCE]:
                    raise SystemExit(f"{name}: shard {shard} state {state} {evidence} in the map")
        elif not index.internal(va):
            raise SystemExit(f"{record['va']} is not an internal function row")
    taken = specs.ledger_halfwords(image, specs.read_ledger(map_dir / "leaf-functions.jsonl"))
    internal_path = map_dir / specs.INTERNAL_LEDGER
    if internal_path.is_file():
        taken |= specs.ledger_halfwords(image, specs.read_ledger(internal_path))
    extents = dict(level0)
    by_level: dict[int, list[dict]] = defaultdict(list)
    for record in records:
        by_level[record["level"]].append(record)
    for level in sorted(by_level):
        batch = by_level[level]
        initargs = (library.name, str(image_path), str(database), witnesses, [], states, extents)
        with ProcessPoolExecutor(max_workers=jobs, initializer=_init, initargs=initargs) as pool:
            rows = list(pool.map(_examine_worker, [int(r["va"], 16) for r in batch], chunksize=8))
        for row, record in zip(rows, batch):
            if row["status"] != "proven":
                raise SystemExit(f"{record['va']}: {row.get('reason')} {row.get('detail')}")
            if taken.intersection(row["own_halfwords"]):
                raise SystemExit(f"{record['va']}: body overlaps another recorded body")
            taken.update(row["own_halfwords"])
            row["level"] = level
            fresh = ledger_record(row)
            if fresh != record:
                keys = sorted(key for key in fresh if fresh[key] != record.get(key))
                raise SystemExit(f"{record['va']}: ledger differs in {', '.join(keys)}")
        for record in batch:
            extents[int(record["va"], 16)] = record["index_size"]
    table = specs.function_rows(database)
    for record in records:
        name, domain = table.get(int(record["va"], 16), ("?", None))
        expected = record["entry_witness"]["symbols"][0] if record["origins"] == [
            "dynsym-export"] else None
        if domain != record["shard"] or name != expected:
            raise SystemExit(f"{record['va']}: no matching function row")
    specs.check_internal_shards(map_dir, database)
    return by_shard


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    scan_parser = sub.add_parser("scan", help="iterate the call-DAG levels over every row")
    scan_parser.add_argument("library", choices=sorted(specs.LIBRARIES))
    scan_parser.add_argument("image", type=Path)
    scan_parser.add_argument("--db", type=Path, required=True)
    scan_parser.add_argument("--out", type=Path, required=True)
    scan_parser.add_argument("--map", type=Path)
    scan_parser.add_argument("--root", type=Path, default=Path("."))
    scan_parser.add_argument("--cited-rev", default="HEAD")
    scan_parser.add_argument("--jobs", type=int, default=4)
    ledger_parser = sub.add_parser("ledger", help="write the DAG ledger from a scan")
    ledger_parser.add_argument("library", choices=sorted(specs.LIBRARIES))
    ledger_parser.add_argument("scan", type=Path)
    ledger_parser.add_argument("--map", type=Path)
    apply_parser = sub.add_parser("apply", help="grade the DAG and internal leaf rows in the shards")
    apply_parser.add_argument("library", choices=sorted(specs.LIBRARIES))
    apply_parser.add_argument("--db", type=Path, required=True)
    apply_parser.add_argument("--map", type=Path)
    verify_parser = sub.add_parser("verify", help="re-prove every DAG ledger row from the image")
    verify_parser.add_argument("library", choices=sorted(specs.LIBRARIES))
    verify_parser.add_argument("image", type=Path)
    verify_parser.add_argument("--db", type=Path, required=True)
    verify_parser.add_argument("--map", type=Path)
    verify_parser.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args(argv)
    library = specs.LIBRARIES[args.library]
    map_dir = args.map or library.map_dir

    if args.command == "scan":
        payload = scan(library, args.image, args.db, args.out, map_dir, args.root,
                       args.cited_rev, args.jobs)
        print(f"{len(payload['rows'])} call-DAG rows admitted over {len(payload['levels'])} "
              f"level(s) -> {payload['path']}")
        return 0
    if args.command == "ledger":
        payload = json.loads(Path(args.scan).read_text(encoding="utf-8"))
        records = [ledger_record(row) for row in payload["rows"]]
        by_shard = check_ledger(records, leaf_extents(map_dir))
        specs.write_ledger(map_dir / LEDGER, records)
        print(f"wrote {len(records)} records to {map_dir / LEDGER}: {dict(sorted(by_shard.items()))}")
        return 0
    if args.command == "apply":
        records = specs.read_ledger(map_dir / LEDGER)
        check_ledger(records, leaf_extents(map_dir))
        report = apply_exports(records, map_dir, args.db)
        for domain, entry in sorted(report.items()):
            if entry["exports"] or entry["function_rows_left"]:
                print(f"{domain}: {json.dumps(entry, sort_keys=True)}")
        for domain, entry in sorted(specs.apply_internal(map_dir, args.db).items()):
            print(f"{domain}: {json.dumps(entry, sort_keys=True)}")
        return 0
    by_shard = verify(library, args.image, map_dir, args.db, args.jobs)
    print(f"verified {sum(by_shard.values())} call-DAG rows: {dict(sorted(by_shard.items()))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
