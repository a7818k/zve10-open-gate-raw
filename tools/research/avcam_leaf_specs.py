#!/usr/bin/env python3
"""Prove and record complete local contracts of small ``av-cam.bin`` leaf functions.

``thumb_leaf_contract`` derives the contract of one Thumb-2 leaf and
``thumb_leaf_replay`` replays it against the original bytes. This tool applies
both to the Phase 0 function table and keeps a per-address ledger,
``docs/avcam-map/leaf-functions.jsonl``, next to the existing
``setting-functions.jsonl`` (E0779).

A function is admitted only when all of the following hold:

* its entry is an exact row of the index and is the target of at least one
  ``BL`` that recursive descent from the calling row reaches (the prologue
  scan alone does not show that a ``PUSH`` is a function entry);
* no address inside its indexed range is written in any text file of the
  chosen commit (``--cited-rev``), so a function that already carries a grade
  is never counted twice;
* ``thumb_leaf_replay.prove`` returns: every enumerated path and every
  decoded instruction was replayed, with no difference.

Commands::

    python -m tools.research.avcam_leaf_specs scan   <av-cam.bin> <db> --out <dir> \\
        --cited-rev <commit>
    python -m tools.research.avcam_leaf_specs select <dir>/leaf_scan.json --count 200 \\
        [--exclude <va> ...] --ledger docs/avcam-map/leaf-functions.jsonl
    python -m tools.research.avcam_leaf_specs verify <av-cam.bin> <db> \\
        docs/avcam-map/leaf-functions.jsonl
    python -m tools.research.avcam_leaf_specs counts docs/avcam-map/leaf-functions.jsonl

``scan`` writes only under ``--out`` (git-ignored). ``select`` writes the
ledger. ``verify`` re-derives and replays every ledger row from the image.
``counts`` prints the per-shard function-count delta the ledger stands for.
"""
from __future__ import annotations

import argparse
import bisect
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import subprocess

try:  # imported as tools.research.avcam_leaf_specs
    from tools.research import avcam_shards as shards
    from tools.research import thumb_leaf_contract as leaf
    from tools.research import thumb_leaf_replay as replay
except ImportError:  # imported with tools/research on sys.path
    import avcam_shards as shards  # type: ignore
    import thumb_leaf_contract as leaf  # type: ignore
    import thumb_leaf_replay as replay  # type: ignore

BASE = 0x635C6000
IMAGE_SHA256 = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
IMAGE_SIZE = 16_674_456
FUNCTION_COUNT = 58_144
EVIDENCE = "E1966"
LEDGER = Path("docs/avcam-map/leaf-functions.jsonl")
PRIOR_LEDGER = Path("docs/avcam-map/setting-functions.jsonl")
RANDOM_CASES = 64
STATE = "SPEC_READY"
#: Contracts that still spell a carry or overflow bit out are proven, but they
#: read poorly (multi-word compares); the pilot ledger leaves them out.
RAW_FLAG_TERMS = ("cadd(", "vadd(", "_carry(")
METHOD = ("recursive-descent decode from the entry, symbolic execution of every path, "
          "Unicorn replay of the original bytes on path, boundary, alias and random inputs")

_HEX = re.compile(r"(?<![0-9A-Za-z])(?:0x)?([0-9A-Fa-f]{8})(?![0-9A-Za-z])")
_DEC = re.compile(r"(?<![0-9A-Za-z.])(1[67][0-9]{8})(?![0-9A-Za-z.])")
_TEXT_SUFFIXES = {".md", ".json", ".jsonl", ".toml", ".tsv", ".txt", ".py", ".csv", ".yml"}


def load_image(path: Path) -> bytes:
    data = Path(path).read_bytes()
    if len(data) != IMAGE_SIZE or hashlib.sha256(data).hexdigest() != IMAGE_SHA256:
        raise SystemExit(f"{path} is not the indexed av-cam.bin ({IMAGE_SHA256[:12]}...)")
    return data


class Index:
    """The Phase 0 facts this tool reads: rows, direct call edges, shard owners."""

    def __init__(self, database: Path) -> None:
        connection = sqlite3.connect(f"file:{Path(database).resolve()}?mode=ro", uri=True)
        try:
            signals = shards._signals(connection)
            if signals["meta"].get("image_sha256") != IMAGE_SHA256:
                raise SystemExit("the index was built from another image")
            self.rows = {va: (size, region, origins) for va, size, region, origins in
                         connection.execute("SELECT va, size, region, origins FROM function")}
            if len(self.rows) != FUNCTION_COUNT:
                raise SystemExit(f"the index has {len(self.rows)} functions, "
                                 f"expected {FUNCTION_COUNT}")
            self.callers: dict[int, list[tuple[int, int]]] = {}
            for site, caller, callee, kind in connection.execute(
                    "SELECT site_va, caller_va, callee_va, kind FROM call_edge "
                    "ORDER BY site_va"):
                if kind == "bl":
                    self.callers.setdefault(callee, []).append((site, caller))
            self.code = [(start, end) for start, end in connection.execute(
                "SELECT start_va, end_va FROM region WHERE kind = 'code'")]
        finally:
            connection.close()
        self.owners = shards._propagate(shards._own_domains(signals), signals)

    def shard(self, va: int) -> str:
        return self.owners.get(va, "9R")

    def in_code(self, address: int) -> bool:
        return any(start <= address < end for start, end in self.code)


def cited_addresses(texts, low: int, high: int) -> list[int]:
    """Sorted code addresses written as 8 hex digits or as decimal in ``texts``."""
    found: set[int] = set()
    for text in texts:
        for match in _HEX.finditer(text):
            value = int(match.group(1), 16)
            if low <= value < high:
                found.add(value)
        for match in _DEC.finditer(text):
            value = int(match.group(1))
            if low <= value < high:
                found.add(value)
    return sorted(found)


def tracked_texts(root: Path, revision: str) -> list[str]:
    """Every text file of one commit, read from the object store.

    Reading a commit instead of the working tree keeps the exclusion set fixed:
    the scan that selected a pilot can be repeated after the pilot's own ledger
    and evidence record, which cite the selected addresses, have been added.
    """
    git = ["git", "-C", str(root)]
    listing = subprocess.run([*git, "ls-tree", "-r", "-z", "--name-only", revision],
                             capture_output=True, check=True).stdout.split(b"\0")
    names = [raw.decode("utf-8") for raw in listing
             if raw and Path(raw.decode("utf-8")).suffix.lower() in _TEXT_SUFFIXES]
    request = "".join(f"{revision}:{name}\n" for name in names).encode("utf-8")
    stream = subprocess.run([*git, "cat-file", "--batch"], input=request,
                            capture_output=True, check=True).stdout
    texts, position = [], 0
    for name in names:
        end = stream.index(b"\n", position)
        header = stream[position:end].split()
        if len(header) != 3 or header[1] != b"blob":
            raise SystemExit(f"cannot read {name} at {revision}")
        size = int(header[2])
        texts.append(stream[end + 1:end + 1 + size].decode("utf-8", errors="replace"))
        position = end + 1 + size + 1
    return texts


def _range_cited(cited: list[int], start: int, end: int) -> bool:
    position = bisect.bisect_left(cited, start)
    return position < len(cited) and cited[position] < end


def entry_witness(image: leaf.CodeImage, index: Index, va: int) -> dict | None:
    """The lowest ``BL`` site that recursive descent from its own row confirms."""
    edges = index.callers.get(va, [])
    cache: dict[int, dict[int, int]] = {}
    for site, caller in edges:
        if caller not in index.rows:
            continue
        if caller not in cache:
            cache[caller] = leaf.direct_call_sites(image, caller, caller + index.rows[caller][0])
        if cache[caller].get(site) == va:
            return {"site": f"{site:#010x}", "caller": f"{caller:#010x}",
                    "indexed_bl_sites": len(edges),
                    "indexed_callers": len({caller for _site, caller in edges})}
    return None


def examine(image: leaf.CodeImage, index: Index, cited: list[int], va: int) -> dict:
    """Classify one index row: rejected with a reason, or proven with its record."""
    size, region, origins = index.rows[va]
    row = {"va": f"{va:#010x}", "shard": index.shard(va), "index_size": size,
           "region": region, "origins": origins.split(",")}
    try:
        if region != "code":
            raise leaf.Reject("not-in-code-region")
        contract = leaf.derive(image, va, va + size)
        body = contract.body
        for address, _size in contract.literals:
            if not index.in_code(address):
                raise leaf.Reject("literal-outside-code", f"{address:#x}")
        proof = replay.prove(image, va, va + size, seed=va, random_cases=RANDOM_CASES,
                           contract=contract)
        # Admission comes after the proof so a scan also counts what the method
        # can prove but this ledger must not take.
        if _range_cited(cited, va, va + size):
            raise leaf.Reject("proven-but-already-cited")
        witness = entry_witness(image, index, va)
        if witness is None:
            raise leaf.Reject("proven-but-no-direct-call-witness")
    except leaf.Reject as reject:
        row.update(status="rejected", reason=reject.reason, detail=reject.detail)
        return row
    callers = {caller for _site, caller in index.callers.get(va, [])}
    row.update(
        status="proven",
        body_instruction_count=len(body.insns),
        body_bytes=sum(insn.size for insn in body.insns.values()),
        return_sites=[f"{site:#010x}" for site in body.returns],
        body_sha256=proof.receipt["body_sha256"],
        literal_words=len(contract.literals),
        literal_sha256=proof.receipt["literal_sha256"],
        entry_witness=witness,
        caller_shards=sorted({index.shard(caller) for caller in callers}),
        shape=proof.shape,
        paths=len(contract.paths),
        stack_bytes=contract.stack_bytes,
        contract=proof.text,
        receipt=proof.receipt,
        receipt_sha256=proof.receipt_sha256,
    )
    return row


_WORKER: dict = {}


def _worker_init(image_path: str, database: str, cited: list[int]) -> None:
    _WORKER["image"] = leaf.CodeImage(load_image(Path(image_path)), BASE)
    _WORKER["index"] = Index(Path(database))
    _WORKER["cited"] = cited


def _worker(va: int) -> dict:
    return examine(_WORKER["image"], _WORKER["index"], _WORKER["cited"], va)


def scan(image_path: Path, database: Path, out_dir: Path, root: Path, cited_rev: str,
         also_cited: list[Path], jobs: int, only: list[int] | None = None) -> dict:
    index = Index(database)
    low = min(start for start, _end in index.code)
    high = max(end for _start, end in index.code)
    revision = subprocess.run(["git", "-C", str(root), "rev-parse", cited_rev],
                              capture_output=True, check=True, text=True).stdout.strip()
    texts = tracked_texts(root, revision)
    texts += [Path(path).read_text(encoding="utf-8", errors="replace") for path in also_cited]
    cited = cited_addresses(texts, low, high)
    targets = sorted(only if only is not None else index.rows)
    with ProcessPoolExecutor(max_workers=jobs, initializer=_worker_init,
                             initargs=(str(image_path), str(database), cited)) as pool:
        rows = list(pool.map(_worker, targets, chunksize=64))
    reasons = Counter(row.get("reason", row["status"]) for row in rows)
    payload = {
        "schema_version": 1,
        "image_sha256": IMAGE_SHA256,
        "function_rows": len(index.rows),
        "examined": len(rows),
        "cited_revision": revision,
        "cited_text_files": len(texts) - len(also_cited),
        "cited_code_addresses": len(cited),
        "also_cited_sources": [Path(path).name for path in also_cited],
        "random_cases": RANDOM_CASES,
        "limits": vars(leaf.Limits()),
        "summary": dict(sorted(reasons.items(), key=lambda item: (-item[1], item[0]))),
        "rows": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "leaf_scan.json"
    path.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    payload["path"] = str(path)
    return payload


def ledger_record(row: dict) -> dict:
    """One ledger line: the fields of ``setting-functions.jsonl`` plus the contract."""
    receipt = row["receipt"]
    cases = receipt["cases"]
    proof = (f"{METHOD}; {row['paths']} path(s), all replayed; inputs: "
             + ", ".join(f"{count} {label}" for label, count in cases.items())
             + f"; {receipt['accesses_compared']} memory accesses and every register compared; "
             f"receipt sha256 {row['receipt_sha256']}")
    return {
        "va": row["va"],
        "roles": {"leaf": [EVIDENCE]},
        "shard": row["shard"],
        "index_size": row["index_size"],
        "region": row["region"],
        "origins": row["origins"],
        "body_instruction_count": row["body_instruction_count"],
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


def select(scan_path: Path, count: int, max_contract: int,
           exclude: frozenset[int] = frozenset()) -> list[dict]:
    """A deterministic sample spread over shards, shapes, caller shards and addresses.

    Proven rows are grouped by ``(shard, shape, caller shards)``; groups are visited in
    round-robin order, and inside a group rows are taken in the order of a hash
    of the address, which spreads the sample over the code region without
    favouring any neighbourhood. Rows whose contract line is longer than
    ``max_contract`` or contains a raw carry or overflow term are left out, and
    so is every address in ``exclude`` (for example a function that an open
    pull request already describes).
    """
    payload = json.loads(Path(scan_path).read_text(encoding="utf-8"))
    proven = [row for row in payload["rows"]
              if row["status"] == "proven" and len(row["contract"]) <= max_contract
              and int(row["va"], 16) not in exclude
              and not any(term in row["contract"] for term in RAW_FLAG_TERMS)]
    groups: dict[tuple, list[dict]] = {}
    for row in proven:
        groups.setdefault((row["shard"], row["shape"], tuple(row["caller_shards"])),
                          []).append(row)
    for rows in groups.values():
        rows.sort(key=lambda row: hashlib.sha256(row["va"].encode()).hexdigest())
    chosen: list[dict] = []
    order = sorted(groups)
    while len(chosen) < count and any(groups.values()):
        for key in order:
            if groups[key] and len(chosen) < count:
                chosen.append(groups[key].pop(0))
    chosen.sort(key=lambda row: int(row["va"], 16))
    return [ledger_record(row) for row in chosen]


def read_ledger(path: Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()]


def write_ledger(path: Path, records: list[dict]) -> None:
    path.write_text("".join(json.dumps(record, separators=(",", ":")) + "\n"
                            for record in records), encoding="utf-8")


def check_ledger(records: list[dict], prior: list[dict] | None = None) -> Counter:
    """Structural rules that need no firmware; returns the per-shard count."""
    by_shard: Counter = Counter()
    last = -1
    prior_addresses = {int(item["va"], 16) for item in prior or []}
    for record in records:
        va = int(record["va"], 16)
        if va & 1 or va <= last:
            raise ValueError(f"{record['va']}: addresses must be even, unique and ascending")
        last = va
        if va in prior_addresses:
            raise ValueError(f"{record['va']} is already in {PRIOR_LEDGER.name}")
        if record["state"] != STATE or record["roles"] != {"leaf": [EVIDENCE]}:
            raise ValueError(f"{record['va']}: unexpected state or role")
        if record["receipt_sha256"] not in record["proof"][0]:
            raise ValueError(f"{record['va']}: the proof does not name its receipt")
        if not record["contract"].isascii() or not record["return_sites"]:
            raise ValueError(f"{record['va']}: malformed contract or return sites")
        by_shard[record["shard"]] += 1
    return by_shard


def verify(image_path: Path, database: Path, ledger_path: Path, prior_path: Path | None) -> Counter:
    """Re-derive and replay every ledger row; any difference is an error."""
    image = leaf.CodeImage(load_image(image_path), BASE)
    index = Index(database)
    records = read_ledger(ledger_path)
    prior = read_ledger(prior_path) if prior_path and prior_path.is_file() else []
    by_shard = check_ledger(records, prior)
    occupied: set[int] = set()
    for record in records:
        va = int(record["va"], 16)
        if va not in index.rows:
            raise SystemExit(f"{record['va']} is not an index row")
        row = examine(image, index, [], va)
        if row["status"] != "proven":
            raise SystemExit(f"{record['va']}: {row.get('reason')} {row.get('detail')}")
        fresh = ledger_record(row)
        if fresh != record:
            keys = sorted(key for key in fresh if fresh[key] != record.get(key))
            raise SystemExit(f"{record['va']}: ledger differs in {', '.join(keys)}")
        body = leaf.decode_body(image, va, va + index.rows[va][0])
        for insn in body.insns.values():
            for address in range(insn.address, insn.end, 2):
                if address in occupied:
                    raise SystemExit(f"{record['va']}: body overlaps another ledger row")
                occupied.add(address)
    return by_shard


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    scan_parser = sub.add_parser("scan", help="examine index rows and prove the leaves")
    scan_parser.add_argument("image", type=Path)
    scan_parser.add_argument("database", type=Path)
    scan_parser.add_argument("--out", type=Path, required=True)
    scan_parser.add_argument("--root", type=Path, default=Path("."))
    scan_parser.add_argument("--cited-rev", default="HEAD",
                             help="commit whose text files define the already-cited addresses")
    scan_parser.add_argument("--also-cited", type=Path, nargs="*", default=[],
                             help="extra text (for example open pull-request diffs) whose "
                                  "addresses are excluded as well")
    scan_parser.add_argument("--jobs", type=int, default=4)
    scan_parser.add_argument("--only", type=lambda text: int(text, 0), nargs="*")
    select_parser = sub.add_parser("select", help="write the pilot ledger from a scan")
    select_parser.add_argument("scan", type=Path)
    select_parser.add_argument("--count", type=int, default=200)
    select_parser.add_argument("--max-contract", type=int, default=700,
                               help="skip rows whose contract line is longer than this")
    select_parser.add_argument("--exclude", type=lambda text: int(text, 0), nargs="*",
                               default=[], help="addresses to leave out of the ledger")
    select_parser.add_argument("--ledger", type=Path, default=LEDGER)
    verify_parser = sub.add_parser("verify", help="re-prove every ledger row from the image")
    verify_parser.add_argument("image", type=Path)
    verify_parser.add_argument("database", type=Path)
    verify_parser.add_argument("ledger", type=Path)
    verify_parser.add_argument("--prior", type=Path, default=PRIOR_LEDGER)
    counts_parser = sub.add_parser("counts", help="print the per-shard function-count delta")
    counts_parser.add_argument("ledger", type=Path)
    args = parser.parse_args(argv)

    if args.command == "scan":
        payload = scan(args.image, args.database, args.out, args.root, args.cited_rev,
                       args.also_cited, args.jobs, args.only)
        print(f"examined {payload['examined']} rows -> {payload['path']}")
        for reason, count in payload["summary"].items():
            print(f"  {count:6d}  {reason}")
        return 0
    if args.command == "select":
        records = select(args.scan, args.count, args.max_contract, frozenset(args.exclude))
        check_ledger(records)
        write_ledger(args.ledger, records)
        print(f"wrote {len(records)} records to {args.ledger}")
        return 0
    if args.command == "verify":
        by_shard = verify(args.image, args.database, args.ledger, args.prior)
        print(f"verified {sum(by_shard.values())} ledger rows: {dict(sorted(by_shard.items()))}")
        return 0
    by_shard = check_ledger(read_ledger(args.ledger))
    for shard, count in sorted(by_shard.items()):
        print(f"{shard}: spec_ready +{count}, unmapped -{count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
