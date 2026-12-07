#!/usr/bin/env python3
"""Prove complete local contracts of exported Thumb-2 leaf functions of an ELF32 ARM shared object.

This is a thin adapter: ``thumb_leaf_contract`` derives the contract of one
Thumb-2 leaf and ``thumb_leaf_replay`` replays it against the original bytes,
exactly as ``avcam_leaf_specs`` does for ``av-cam.bin`` (E1966). What changes is
where the bytes and the entries come from:

* **Image.** Every ``PT_LOAD`` segment is mapped at its link-time ``p_vaddr``
  (load base 0); only the file-backed part (``p_filesz``) can be read, so a
  read of ``.bss`` or of a gap between segments is a rejection.
* **Entries.** The exported ``STT_FUNC`` symbols of ``.dynsym``, read with the
  maps' own parser (``libmpr_image.parse_dynsym``) and deduplicated by name as
  the maps' indexers do. ``st_value`` must have bit 0 set (Thumb); the entry is
  ``st_value & ~1`` and the decode bound is ``st_size``. The export itself is
  the entry witness, so no call site is needed.

Two rules are added because a shared object is relocated when it is loaded and
the contract is stated at load base 0:

* ``load-base-dependent``: the body reads PC as a value (``adr`` or a register
  operand ``pc``) other than through a PC-relative literal load; such a value
  differs at every load base.
* ``relocated-code`` / ``relocated-literal``: a dynamic relocation (``DT_REL``,
  ``DT_RELA`` or ``DT_JMPREL`` table, read through ``PT_DYNAMIC``) writes into
  a decoded instruction or a literal word. Both libraries carry ``DT_TEXTREL``,
  so a literal word in the code segment can be rewritten by the loader.
  A literal must also lie in a non-writable segment.

Admission after the proof, as in ``avcam_leaf_specs select``: the contract line
is at most 480 characters and carries no raw carry or overflow term; and every
export item at the address is ``LOCATED`` in the map's shards (an item in any
other state is never changed).

Commands::

    python -m tools.research.elf_leaf_specs scan   <libmpr|libobj> <image.so> --out <dir>
    python -m tools.research.elf_leaf_specs ledger <libmpr|libobj> <dir>/leaf_scan.json
    python -m tools.research.elf_leaf_specs apply  <libmpr|libobj> [--db <indexer sqlite>]
    python -m tools.research.elf_leaf_specs verify <libmpr|libobj> <image.so> [--db <sqlite>]

``scan`` writes only under ``--out``. ``ledger`` writes
``docs/<lib>-map/leaf-functions.jsonl``. ``apply`` moves the ledger's export
items ``LOCATED -> SPEC_READY`` and, with ``--db``, the matching function rows
of the shard totals. ``verify`` re-derives and replays every ledger row.

Internal functions (E2745): the entries can also be the ``.ARM.exidx`` function
rows of the map's index that are not exported. Such a row is bounded by the
next row and is admitted only with a confirmed direct ``BL`` entry witness
reached by recursive descent from a calling row known to be Thumb code
(``thumb_closure``), and only when no address of its row is cited in the
repository at ``--cited-rev``. The proof and admission rules are the ones
above::

    python -m tools.research.elf_leaf_specs scan-internal   <lib> <image.so> --db <sqlite> --out <dir>
    python -m tools.research.elf_leaf_specs ledger-internal <lib> <dir>/<lib>_internal_leaf_scan.json
    python -m tools.research.elf_leaf_specs apply-internal  <lib> --db <sqlite>
    python -m tools.research.elf_leaf_specs verify-internal <lib> <image.so> --db <sqlite>

``ledger-internal`` writes ``docs/<lib>-map/internal-leaf-functions.jsonl``.
``apply-internal`` moves every E2745 internal row (internal leaves and the
internal rows of ``dag-functions.jsonl``) ``unmapped -> spec_ready``.
"""
from __future__ import annotations

import argparse
import bisect
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import struct
import subprocess

try:  # imported as tools.research.elf_leaf_specs
    from tools.research import libmpr_image as img
    from tools.research import thumb_leaf_contract as leaf
    from tools.research import thumb_leaf_replay as replay
except ImportError:  # imported with tools/research on sys.path
    import libmpr_image as img  # type: ignore
    import thumb_leaf_contract as leaf  # type: ignore
    import thumb_leaf_replay as replay  # type: ignore

EVIDENCE = "E2743"
STATE = "SPEC_READY"
RANDOM_CASES = 64
MAX_CONTRACT = 480
#: Same exclusion as ``avcam_leaf_specs.RAW_FLAG_TERMS``.
RAW_FLAG_TERMS = ("cadd(", "vadd(", "_carry(")
METHOD = ("recursive-descent decode from the exported entry, symbolic execution of every path, "
          "Unicorn replay of the original bytes on path, boundary, alias and random inputs")

PT_LOAD = 1
PT_DYNAMIC = 2
PF_X, PF_W = 1, 2
DT_NULL, DT_PLTRELSZ, DT_RELA, DT_RELASZ, DT_RELAENT = 0, 2, 7, 8, 9
DT_REL, DT_RELSZ, DT_RELENT, DT_PLTREL, DT_TEXTREL, DT_JMPREL, DT_FLAGS = 17, 18, 19, 20, 22, 23, 30
DF_TEXTREL = 4
R_ARM_RELATIVE = 23


@dataclass(frozen=True)
class Library:
    name: str
    image_sha256: str
    map_dir: Path
    database: str

    @property
    def ledger(self) -> Path:
        return self.map_dir / "leaf-functions.jsonl"


LIBRARIES = {
    "libmpr": Library("libmpr", "40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12",
                      Path("docs/libmpr-map"), "libmpr_map.sqlite"),
    "libobj": Library("libobj", "60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1",
                      Path("docs/libobj-map"), "libobj_map.sqlite"),
}


# --------------------------------------------------------------------------
# ELF image: PT_LOAD segments at their link-time addresses, dynamic relocations.
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Segment:
    index: int
    vaddr: int
    filesz: int
    memsz: int
    flags: int
    data: bytes

    @property
    def label(self) -> str:
        perms = ("r" if self.flags & 4 else "-") + ("w" if self.flags & PF_W else "-") + \
            ("x" if self.flags & PF_X else "-")
        return f"PT_LOAD[{self.index}] {perms}"


class ElfImage(leaf.CodeImage):
    """The file-backed bytes of every ``PT_LOAD`` segment at load base 0.

    Only ``read`` is used by the contract engine and the replay, so this
    subclass replaces the single flat buffer of ``CodeImage`` with segments.
    """

    def __init__(self, data: bytes) -> None:
        if data[:4] != img.ELF_MAGIC or data[4] != 1 or data[5] != 1:
            raise ValueError("not an ELF32 little-endian file")
        if struct.unpack_from("<H", data, 18)[0] != 40:
            raise ValueError("not an ARM ELF file")
        phoff, = struct.unpack_from("<I", data, 28)
        phentsize, phnum = struct.unpack_from("<HH", data, 42)
        self.segments: list[Segment] = []
        self.dynamic: tuple[int, int] | None = None
        loads = 0
        for number in range(phnum):
            p_type, p_offset, p_vaddr, _paddr, p_filesz, p_memsz, p_flags, _align = \
                struct.unpack_from("<8I", data, phoff + number * phentsize)
            if p_type == PT_LOAD:
                if p_offset + p_filesz > len(data):
                    raise ValueError(f"PT_LOAD[{loads}] extends past the file")
                self.segments.append(Segment(loads, p_vaddr, p_filesz, p_memsz, p_flags,
                                             data[p_offset:p_offset + p_filesz]))
                loads += 1
            elif p_type == PT_DYNAMIC:
                self.dynamic = (p_vaddr, p_filesz)
        if not self.segments:
            raise ValueError("no PT_LOAD segment")
        self.data = b""
        self.base = 0
        self.end = max(seg.vaddr + seg.memsz for seg in self.segments)
        self.text_relocations = False
        self.relocations = self._relocation_targets()

    def segment(self, address: int, size: int = 1) -> Segment | None:
        """The segment whose file-backed bytes hold ``[address, address + size)``."""
        for seg in self.segments:
            if seg.vaddr <= address and address + size <= seg.vaddr + seg.filesz:
                return seg
        return None

    def read(self, address: int, size: int) -> bytes:
        seg = self.segment(address, size)
        if seg is None:
            raise leaf.Reject("outside-image", f"{address:#x}+{size}")
        offset = address - seg.vaddr
        return seg.data[offset:offset + size]

    def _word(self, address: int) -> int:
        return struct.unpack("<I", self.read(address, 4))[0]

    def _relocation_targets(self) -> frozenset[int]:
        """Every byte address a dynamic relocation writes (4 bytes per entry)."""
        if self.dynamic is None:
            return frozenset()
        tags: dict[int, int] = {}
        vaddr, size = self.dynamic
        for offset in range(0, size - 7, 8):
            tag, value = struct.unpack("<II", self.read(vaddr + offset, 8))
            if tag == DT_NULL:
                break
            tags.setdefault(tag, value)
        self.text_relocations = DT_TEXTREL in tags or bool(tags.get(DT_FLAGS, 0) & DF_TEXTREL)
        tables = []
        if DT_REL in tags:
            tables.append((tags[DT_REL], tags.get(DT_RELSZ, 0), tags.get(DT_RELENT, 8)))
        if DT_RELA in tags:
            tables.append((tags[DT_RELA], tags.get(DT_RELASZ, 0), tags.get(DT_RELAENT, 12)))
        if DT_JMPREL in tags:
            entry = 12 if tags.get(DT_PLTREL) == DT_RELA else 8
            tables.append((tags[DT_JMPREL], tags.get(DT_PLTRELSZ, 0), entry))
        targets: set[int] = set()
        #: ``R_ARM_RELATIVE`` places of ``DT_REL`` (addend in place), for E2745.
        self.relative_places: list[int] = []
        for start, length, entry in tables:
            if entry <= 0 or length % entry:
                raise ValueError(f"malformed relocation table at {start:#x}")
            for position in range(start, start + length, entry):
                place = self._word(position)
                targets.update(range(place, place + 4))
                if entry == 8 and start == tags.get(DT_REL) and \
                        self._word(position + 4) & 0xFF == R_ARM_RELATIVE:
                    self.relative_places.append(place)
        return frozenset(targets)

    def thumb_pointers(self) -> dict[int, int]:
        """``{code address: place}`` for every ``R_ARM_RELATIVE`` word whose value has bit 0 set.

        With ``DT_REL`` the addend is the word in place; the loader adds the
        load base to it, so the word is an address. Bit 0 set is the ARM
        interworking mark of a Thumb code address. The lowest place is kept.
        """
        pointers: dict[int, int] = {}
        for place in sorted(self.relative_places):
            if self.segment(place, 4) is None:
                continue
            value = self._word(place)
            if value & 1:
                pointers.setdefault(value & ~1, place)
        return pointers

    def relocated(self, address: int, size: int) -> bool:
        return any(address + index in self.relocations for index in range(size))


@dataclass(frozen=True)
class Entry:
    va: int
    size: int
    thumb: bool
    symbols: tuple[str, ...]


def exported_entries(data: bytes) -> list[Entry]:
    """One entry per distinct exported address, symbols in ``.dynsym`` order.

    Exports are read and deduplicated by name exactly as the maps' indexers do.
    """
    sections = img.parse_sections(data)
    exports, _imports = img.parse_dynsym(data, sections)
    seen: set[str] = set()
    by_address: dict[int, list] = {}
    for sym in exports:
        if sym.name in seen:
            continue
        seen.add(sym.name)
        by_address.setdefault(sym.value & ~1, []).append(sym)
    entries = []
    for va, syms in sorted(by_address.items()):
        sizes = {sym.size for sym in syms}
        entries.append(Entry(va, sizes.pop() if len(sizes) == 1 else -1,
                             all(sym.value & 1 for sym in syms),
                             tuple(sym.name for sym in syms)))
    return entries


def map_states(map_dir: Path) -> dict[str, tuple[str, str]]:
    """``symbol -> (shard, state)`` from the tracked export items."""
    states: dict[str, tuple[str, str]] = {}
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        for item in shard["exports"]:
            states[item["symbol"]] = (shard["domain"], item["state"])
    return states


# --------------------------------------------------------------------------
# Examination of one exported address.
# --------------------------------------------------------------------------

def _reads_pc_value(insn: leaf.Insn) -> bool:
    if insn.name == "adr":
        return True
    if leaf._is_return(insn):
        return False
    return any(op[0] == "reg" and op[1] == "pc" for op in insn.ops)


def check_load_base(image: ElfImage, insns, literals) -> None:
    """The two shared-object rules: no PC value, no relocated instruction or literal."""
    for insn in insns:
        if _reads_pc_value(insn):
            raise leaf.Reject("load-base-dependent", f"{insn.address:#x} {insn.text}")
        if image.relocated(insn.address, insn.size):
            raise leaf.Reject("relocated-code", f"{insn.address:#x}")
    for address, size in literals:
        home = image.segment(address, size)
        if home is None or home.flags & PF_W:
            raise leaf.Reject("literal-outside-read-only-segment", f"{address:#x}")
        if image.relocated(address, size):
            raise leaf.Reject("relocated-literal", f"{address:#x}")


def prove_leaf(image: ElfImage, va: int, end: int):
    """Derive, check and replay the leaf at ``va`` bounded by ``end``; raises ``Reject``."""
    seg = image.segment(va, 2)
    if seg is None or not seg.flags & PF_X:
        raise leaf.Reject("not-in-executable-segment")
    contract = leaf.derive(image, va, end)
    check_load_base(image, contract.body.insns.values(), contract.literals)
    proof = replay.prove(image, va, end, seed=va, random_cases=RANDOM_CASES, contract=contract)
    return seg, contract, proof


def examine(image: ElfImage, entry: Entry, states: dict[str, tuple[str, str]]) -> dict:
    """Classify one exported address: rejected with a reason, or proven with its record."""
    va = entry.va
    owners = sorted({states.get(name, ("?", "?"))[0] for name in entry.symbols})
    row = {"va": f"{va:#010x}", "symbols": list(entry.symbols), "symbol_size": entry.size,
           "shard": owners[0] if len(owners) == 1 else ",".join(owners),
           "export_states": [states.get(name, ("?", "MISSING"))[1] for name in entry.symbols]}
    try:
        if not entry.thumb:
            raise leaf.Reject("not-thumb")
        if entry.size == -1:
            raise leaf.Reject("symbol-sizes-differ")
        if entry.size == 0:
            raise leaf.Reject("no-symbol-size")
        seg, contract, proof = prove_leaf(image, va, va + entry.size)
        body = contract.body
        # Admission comes after the proof so a scan also counts what the method
        # can prove but the ledger must not take.
        if len(proof.text) > MAX_CONTRACT:
            raise leaf.Reject("proven-but-contract-longer-than-480")
        if any(term in proof.text for term in RAW_FLAG_TERMS):
            raise leaf.Reject("proven-but-raw-carry-term")
        if len(owners) != 1 or any(state != "LOCATED" for state in row["export_states"]):
            raise leaf.Reject("proven-but-export-not-located")
    except leaf.Reject as reject:
        row.update(status="rejected", reason=reject.reason, detail=reject.detail)
        return row
    row.update(
        status="proven",
        segment=seg.label,
        body_instruction_count=len(body.insns),
        return_sites=[f"{site:#010x}" for site in body.returns],
        body_sha256=proof.receipt["body_sha256"],
        literal_words=len(contract.literals),
        literal_sha256=proof.receipt["literal_sha256"],
        shape=proof.shape,
        paths=len(contract.paths),
        stack_bytes=contract.stack_bytes,
        contract=proof.text,
        receipt=proof.receipt,
        receipt_sha256=proof.receipt_sha256,
    )
    return row


def load_image(library: Library, path: Path) -> bytes:
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != library.image_sha256:
        raise SystemExit(f"{path} is not the mapped {library.name}.so "
                         f"({library.image_sha256[:12]}...)")
    return data


_WORKER: dict = {}


def _worker_init(name: str, image_path: str, map_dir: str) -> None:
    library = LIBRARIES[name]
    _WORKER["image"] = ElfImage(load_image(library, Path(image_path)))
    _WORKER["states"] = map_states(Path(map_dir))


def _worker(entry: Entry) -> dict:
    return examine(_WORKER["image"], entry, _WORKER["states"])


def scan(library: Library, image_path: Path, out_dir: Path, map_dir: Path, jobs: int) -> dict:
    data = load_image(library, image_path)
    image = ElfImage(data)
    entries = exported_entries(data)
    with ProcessPoolExecutor(max_workers=jobs, initializer=_worker_init,
                             initargs=(library.name, str(image_path), str(map_dir))) as pool:
        rows = list(pool.map(_worker, entries, chunksize=32))
    rows = mark_overlaps(image, rows)
    reasons = Counter(row.get("reason", row["status"]) for row in rows)
    payload = {
        "schema_version": 1,
        "library": library.name,
        "image_sha256": library.image_sha256,
        "load_segments": [{"label": seg.label, "vaddr": f"{seg.vaddr:#010x}",
                           "filesz": seg.filesz, "memsz": seg.memsz} for seg in image.segments],
        "text_relocations": image.text_relocations,
        "relocated_bytes": len(image.relocations),
        "export_symbols": sum(len(entry.symbols) for entry in entries),
        "examined": len(rows),
        "random_cases": RANDOM_CASES,
        "max_contract": MAX_CONTRACT,
        "limits": vars(leaf.Limits()),
        "summary": dict(sorted(reasons.items(), key=lambda item: (-item[1], item[0]))),
        "rows": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{library.name}_leaf_scan.json"
    path.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    payload["path"] = str(path)
    return payload


def mark_overlaps(image: ElfImage, rows: list[dict]) -> list[dict]:
    """Reject every proven row whose decoded body shares a halfword with another one.

    As in ``avcam_leaf_specs verify``: one function row, one body.
    """
    owner: dict[int, list[int]] = {}
    for position, row in enumerate(rows):
        if row["status"] != "proven":
            continue
        va = int(row["va"], 16)
        body = leaf.decode_body(image, va, va + row["symbol_size"])
        for insn in body.insns.values():
            for address in range(insn.address, insn.end, 2):
                owner.setdefault(address, []).append(position)
    shared = {position for owners in owner.values() if len(owners) > 1 for position in owners}
    for position in sorted(shared):
        row = rows[position]
        keep = {key: row[key] for key in ("va", "symbols", "symbol_size", "shard",
                                          "export_states")}
        rows[position] = {**keep, "status": "rejected",
                          "reason": "proven-but-body-overlaps-another-export", "detail": ""}
    return rows


# --------------------------------------------------------------------------
# Ledger.
# --------------------------------------------------------------------------

def ledger_record(row: dict) -> dict:
    """One ledger line with the fields of ``docs/avcam-map/leaf-functions.jsonl``.

    ``index_size`` is the symbol size, ``region`` the load segment, ``origins``
    the source of the entry and ``entry_witness`` the export itself.
    """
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
        "index_size": row["symbol_size"],
        "region": row["segment"],
        "origins": ["dynsym-export"],
        "body_instruction_count": row["body_instruction_count"],
        "return_sites": row["return_sites"],
        "body_sha256": row["body_sha256"],
        "literal_sha256": row["literal_sha256"],
        "entry_witness": {"kind": "dynsym-export", "st_value": f"{int(row['va'], 16) | 1:#010x}",
                          "symbols": row["symbols"]},
        "shape": row["shape"],
        "paths": row["paths"],
        "stack_bytes": row["stack_bytes"],
        "contract": row["contract"],
        "proof": [proof],
        "receipt_sha256": row["receipt_sha256"],
        "state": STATE,
    }


def ledger_from_scan(scan_path: Path) -> list[dict]:
    payload = json.loads(Path(scan_path).read_text(encoding="utf-8"))
    return [ledger_record(row) for row in payload["rows"] if row["status"] == "proven"]


def read_ledger(path: Path) -> list[dict]:
    return [json.loads(line) for line in Path(path).read_text(encoding="utf-8").splitlines()
            if line.strip()]


def write_ledger(path: Path, records: list[dict]) -> None:
    Path(path).write_text("".join(json.dumps(record, separators=(",", ":")) + "\n"
                                  for record in records), encoding="utf-8")


def check_ledger(records: list[dict]) -> Counter:
    """Structural rules that need no firmware; returns the per-shard count."""
    by_shard: Counter = Counter()
    last = -1
    for record in records:
        va = int(record["va"], 16)
        if va & 1 or va <= last:
            raise ValueError(f"{record['va']}: addresses must be even, unique and ascending")
        last = va
        if record["state"] != STATE or record["roles"] != {"leaf": [EVIDENCE]}:
            raise ValueError(f"{record['va']}: unexpected state or role")
        if record["receipt_sha256"] not in record["proof"][0]:
            raise ValueError(f"{record['va']}: the proof does not name its receipt")
        if not record["contract"].isascii() or not record["return_sites"]:
            raise ValueError(f"{record['va']}: malformed contract or return sites")
        if len(record["contract"]) > MAX_CONTRACT or any(
                term in record["contract"] for term in RAW_FLAG_TERMS):
            raise ValueError(f"{record['va']}: contract outside the admission rules")
        witness = record["entry_witness"]
        if witness["kind"] != "dynsym-export" or int(witness["st_value"], 16) != va | 1 \
                or not witness["symbols"]:
            raise ValueError(f"{record['va']}: malformed entry witness")
        by_shard[record["shard"]] += 1
    return by_shard


# --------------------------------------------------------------------------
# Shard updates.
# --------------------------------------------------------------------------

def function_rows(database: Path) -> dict[int, tuple[str | None, str]]:
    connection = sqlite3.connect(f"file:{Path(database).resolve()}?mode=ro", uri=True)
    try:
        return {va: (name, domain) for va, name, domain in
                connection.execute("SELECT vaddr, name, domain FROM functions")}
    finally:
        connection.close()


def function_block_settled(shard: dict) -> bool:
    """Whether the ``located`` rows of this shard's function totals are known row by row.

    The indexer counts one function row per ``.ARM.exidx`` or exported address;
    a row is named when an export sits on it. The located/decompiled split of
    the totals is kept as counts only. It is known row by row when no row is
    decompiled, or when the decompiled count equals the number of addresses
    whose export items are not all ``LOCATED``.
    """
    block = shard["functions"]
    if block["decompiled"] == 0:
        return True
    others = {item["vaddr"] for item in shard["exports"] if item["state"] != "LOCATED"}
    return block["decompiled"] == len(others)


def apply(library: Library, records: list[dict], map_dir: Path,
          database: Path | None) -> dict[str, dict]:
    """Move the ledger's export items and, if their rows are settled, the function totals.

    Returns, per shard, the number of export items and function rows moved and
    the function rows left as they were (with the reason). Idempotent.
    """
    by_address = {record["va"]: record for record in records}
    rows = function_rows(database) if database else None
    report: dict[str, dict] = {}
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        domain = shard["domain"]
        settled = function_block_settled(shard)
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
            if rows is None:
                entry["function_rows_left"] = len(moved_addresses)
                entry["why"] = "no indexer output given"
            elif not settled:
                entry["function_rows_left"] = len(moved_addresses)
                entry["why"] = "located/decompiled split of the function rows is not known row by row"
            else:
                for vaddr in sorted(moved_addresses):
                    name, row_domain = rows.get(int(vaddr, 16), (None, None))
                    symbols = by_address[vaddr]["entry_witness"]["symbols"]
                    if row_domain != domain or name != symbols[0]:
                        raise SystemExit(f"{vaddr}: function row {name!r} in {row_domain} does "
                                         f"not match the export {symbols[0]!r} in {domain}")
                block = shard["functions"]
                count = len(moved_addresses)
                if block["located"] < count:
                    raise SystemExit(f"{domain}: fewer located function rows than proven")
                block["located"] -= count
                block["spec_ready"] += count
                entry["function_rows"] = count
            path.write_text(json.dumps(shard, indent=2) + "\n", encoding="utf-8")
        report[domain] = entry
    return report


def verify(library: Library, image_path: Path, map_dir: Path, database: Path | None) -> Counter:
    """Re-derive and replay every ledger row; any difference is an error."""
    data = load_image(library, image_path)
    image = ElfImage(data)
    entries = {entry.va: entry for entry in exported_entries(data)}
    records = read_ledger(map_dir / "leaf-functions.jsonl")
    by_shard = check_ledger(records)
    states = map_states(map_dir)
    # The ledger was taken while its exports were LOCATED; replay that view.
    before = {name: (shard, "LOCATED" if state == STATE else state)
              for name, (shard, state) in states.items()}
    rows = []
    for record in records:
        va = int(record["va"], 16)
        if va not in entries:
            raise SystemExit(f"{record['va']} is not an exported address")
        for name in entries[va].symbols:
            shard, state = states.get(name, ("?", "MISSING"))
            if shard != record["shard"] or state != STATE:
                raise SystemExit(f"{name}: shard {shard} state {state} in the map")
        row = examine(image, entries[va], before)
        if row["status"] != "proven":
            raise SystemExit(f"{record['va']}: {row.get('reason')} {row.get('detail')}")
        rows.append(row)
    for row, record in zip(mark_overlaps(image, rows), records):
        if row["status"] != "proven":
            raise SystemExit(f"{record['va']}: {row['reason']}")
        fresh = ledger_record(row)
        if fresh != record:
            keys = sorted(key for key in fresh if fresh[key] != record.get(key))
            raise SystemExit(f"{record['va']}: ledger differs in {', '.join(keys)}")
    if database is not None:
        function_table = function_rows(database)
        for record in records:
            name, domain = function_table.get(int(record["va"], 16), (None, None))
            if domain != record["shard"] or name != record["entry_witness"]["symbols"][0]:
                raise SystemExit(f"{record['va']}: no matching function row")
    return by_shard


# --------------------------------------------------------------------------
# Internal functions (E2745): .ARM.exidx rows of the index that are not exported.
# --------------------------------------------------------------------------

INTERNAL_EVIDENCE = "E2745"
INTERNAL_LEDGER = "internal-leaf-functions.jsonl"
DAG_LEDGER = "dag-functions.jsonl"
#: Index of the E2751 linked internal-row ledger (``elf_linked_specs``); its graded rows
#: are counted out of ``unmapped`` after the E2745 rows.
LINKED_INTERNAL_INDEX = "linked-internal-index.json"
#: SHA-256 of each tracked E2751 index, by its ``library`` field. ``apply_internal`` reads
#: the E2751 row counts only from an index with this hash.
LINKED_INTERNAL_INDEX_SHA256 = {
    "libmpr": "3b6ab2c5f513f105ffcd6646d1127c12d66de515aa6da67fcc0eee896842b12b",
    "libobj": "b1586ba25f0139b490090a76697100fef0493affbae7e215d9b78c2ce0120549",
}
#: Ledger of the E2753 tail-branch witness rows (``libmpr_tail_witnesses``); its rows are
#: counted out of ``unmapped`` after the E2751 rows.
TAIL_WITNESS_LEDGER = "linked-internal-tail.jsonl"
#: SHA-256 (LF line ends) of each tracked E2753 ledger, by library.
TAIL_WITNESS_SHA256 = {
    "libmpr": "74953cab22b15d2f7f025578039c6be1fff632a545a39d80edd8cf8843ec4c60",
    "libobj": "1cc0ad94d2a8e888de6e5a84491337a9b9b08f2f9814413cacc855d5c649268c",
}
#: Short on purpose: it is repeated on every ledger line (tracked files stay under 2 MiB).
INTERNAL_METHOD = "E1966 leaf method from the row entry, Unicorn replay of the original bytes"
#: Code addresses written in repository text: ``0x`` and 1-8 hex digits, a bare
#: 8-digit hex token, or a 7- or 8-digit decimal. Broader than the av-cam rule,
#: so the exclusion can only grow.
_CITED_HEX = re.compile(r"(?<![0-9A-Za-z])0[xX]([0-9A-Fa-f]{1,8})(?![0-9A-Za-z])")
_CITED_HEX8 = re.compile(r"(?<![0-9A-Za-z])([0-9A-Fa-f]{8})(?![0-9A-Za-z])")
_CITED_DEC = re.compile(r"(?<![0-9A-Za-z.])([0-9]{7,8})(?![0-9A-Za-z.])")


def text_bounds(data: bytes) -> tuple[int, int]:
    text = img.parse_sections(data)[".text"]
    return text.addr, text.addr + text.size


class RowIndex:
    """The function rows of the map's index (``functions`` table) and their decode bounds.

    An exported row is bounded by its symbol size, as in E2743. A row that is
    only an ``.ARM.exidx`` start is bounded by the next row (or the end of
    ``.text``): ``.ARM.exidx`` starts are exact function starts, so no function
    body runs past the next one.
    """

    def __init__(self, library: Library, data: bytes, database: Path) -> None:
        connection = sqlite3.connect(f"file:{Path(database).resolve()}?mode=ro", uri=True)
        try:
            meta = dict(connection.execute("SELECT key, value FROM meta"))
            self.rows = {va: (name, domain) for va, name, domain in
                         connection.execute("SELECT vaddr, name, domain FROM functions")}
        finally:
            connection.close()
        if meta.get("image_sha256") != library.image_sha256:
            raise SystemExit(f"{database} was not built from the mapped {library.name}.so")
        self.entries = {entry.va: entry for entry in exported_entries(data)}
        self.text_low, self.text_high = text_bounds(data)
        self.starts = sorted(self.rows)

    def internal(self, va: int) -> bool:
        return va in self.rows and self.rows[va][0] is None

    def extent(self, va: int) -> int:
        if va in self.entries:
            return self.entries[va].size
        position = bisect.bisect_right(self.starts, va)
        end = self.starts[position] if position < len(self.starts) else self.text_high
        return min(end, self.text_high) - va

    def domain(self, va: int) -> str:
        return self.rows[va][1]


def _call_sites(image: ElfImage, index: RowIndex, caller: int) -> dict[int, int]:
    return leaf.direct_call_sites(image, caller, caller + index.extent(caller))


def thumb_closure(image: ElfImage, index: RowIndex, pool=None) -> tuple[dict[int, dict], dict]:
    """``BL`` entry witnesses of internal rows, from callers known to be Thumb code.

    A calling row is decoded as Thumb, so it must be known to be Thumb code:

    * level 0: an exported row with a Thumb ``st_value`` and a symbol size, or
      an internal row whose address with bit 0 set is the in-place value of an
      ``R_ARM_RELATIVE`` relocation (``ElfImage.thumb_pointers``);
    * level ``k + 1``: an internal row that is the exact target of a ``BL``
      reached by recursive descent (``thumb_leaf_contract.direct_call_sites``,
      the E1966 walk) from a row of level ``k``. A Thumb ``BL`` stays in Thumb
      state, so its target is Thumb code; ``BLX #imm`` switches to A32 and is
      never a witness.

    The witness of an internal row is the lowest such confirmed ``BL`` site over
    all Thumb-known callers; rows with no ``BL`` site get no witness (a pointer
    alone does not admit a row).
    """
    level: dict[int, int] = {}
    evidence: dict[int, dict] = {}
    for va, entry in sorted(index.entries.items()):
        if entry.thumb and entry.size > 0 and va in index.rows:
            level[va] = 0
            evidence[va] = {"kind": "dynsym-export"}
    for va, place in sorted(image.thumb_pointers().items()):
        if index.internal(va) and va not in level:
            level[va] = 0
            evidence[va] = {"kind": "relative-thumb-pointer", "place": f"{place:#010x}"}
    best: dict[int, tuple[int, int]] = {}
    frontier = sorted(level)
    depth = 0
    while frontier:
        depth += 1
        if pool is None:
            results = [_call_sites(image, index, caller) for caller in frontier]
        else:
            results = list(pool.map(_closure_worker, frontier, chunksize=64))
        found = []
        for caller, sites in zip(frontier, results):
            for site, target in sites.items():
                if not index.internal(target):
                    continue
                if target not in best or site < best[target][0]:
                    best[target] = (site, caller)
                if target not in level:
                    level[target] = depth
                    evidence[target] = {"kind": "direct-bl"}
                    found.append(target)
        frontier = sorted(found)
    witnesses: dict[int, dict] = {}
    for target, (site, caller) in sorted(best.items()):
        witnesses[target] = {"kind": "direct-bl", "site": f"{site:#010x}",
                             "caller": f"{caller:#010x}",
                             "caller_thumb": evidence[caller]["kind"],
                             "caller_level": level[caller]}
    stats = {f"{kind} level {depth_}": count for (kind, depth_), count in sorted(Counter(
        (evidence[va]["kind"], level[va]) for va in level).items())}
    return witnesses, stats


def cited_code_addresses(texts, low: int, high: int) -> list[int]:
    found: set[int] = set()
    for text in texts:
        for pattern, base in ((_CITED_HEX, 16), (_CITED_HEX8, 16), (_CITED_DEC, 10)):
            for match in pattern.finditer(text):
                value = int(match.group(1), base)
                if low <= value < high:
                    found.add(value)
    return sorted(found)


def range_cited(cited: list[int], start: int, end: int) -> bool:
    position = bisect.bisect_left(cited, start)
    return position < len(cited) and cited[position] < end


def repository_cited(root: Path, revision: str, low: int, high: int) -> tuple[str, int, list[int]]:
    """``(commit, text files, cited addresses)`` of every tracked text file at ``revision``."""
    try:
        from tools.research import avcam_leaf_specs as avcam
    except ImportError:  # pragma: no cover
        import avcam_leaf_specs as avcam  # type: ignore
    commit = subprocess.run(["git", "-C", str(root), "rev-parse", revision],
                            capture_output=True, check=True, text=True).stdout.strip()
    texts = avcam.tracked_texts(root, commit)
    return commit, len(texts), cited_code_addresses(texts, low, high)


def examine_internal(image: ElfImage, index: RowIndex, witnesses: dict[int, dict],
                     cited: list[int], va: int) -> dict:
    """Classify one internal row: rejected with a reason, or proven with its record."""
    size = index.extent(va)
    row = {"va": f"{va:#010x}", "shard": index.domain(va), "index_size": size}
    try:
        if not index.internal(va):
            raise leaf.Reject("exported-row")
        seg, contract, proof = prove_leaf(image, va, va + size)
        body = contract.body
        witness = witnesses.get(va)
        if witness is None:
            raise leaf.Reject("proven-but-no-direct-call-witness")
        if range_cited(cited, va, va + size):
            raise leaf.Reject("proven-but-already-cited")
        if len(proof.text) > MAX_CONTRACT:
            raise leaf.Reject("proven-but-contract-longer-than-480")
        if any(term in proof.text for term in RAW_FLAG_TERMS):
            raise leaf.Reject("proven-but-raw-carry-term")
    except leaf.Reject as reject:
        row.update(status="rejected", reason=reject.reason, detail=reject.detail)
        return row
    row.update(
        status="proven",
        segment=seg.label,
        body_instruction_count=len(body.insns),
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
    )
    return row


def body_halfwords(image: ElfImage, va: int, size: int) -> set[int]:
    body = leaf.decode_body(image, va, va + size)
    return {address for insn in body.insns.values() for address in range(insn.address, insn.end, 2)}


def mark_internal_overlaps(image: ElfImage, rows: list[dict], taken: set[int]) -> list[dict]:
    """Reject every proven internal row whose body shares a halfword with another
    proven body or with ``taken`` (the bodies already in a ledger)."""
    owner: dict[int, list[int]] = {}
    for position, row in enumerate(rows):
        if row["status"] == "proven":
            for address in body_halfwords(image, int(row["va"], 16), row["index_size"]):
                owner.setdefault(address, []).append(position)
    shared = {position for address, owners in owner.items()
              if len(owners) > 1 or address in taken for position in owners}
    for position in sorted(shared):
        row = rows[position]
        rows[position] = {"va": row["va"], "shard": row["shard"], "index_size": row["index_size"],
                          "status": "rejected", "reason": "proven-but-body-overlaps-another-row",
                          "detail": ""}
    return rows


def ledger_halfwords(image: ElfImage, records: list[dict]) -> set[int]:
    taken: set[int] = set()
    for record in records:
        taken |= body_halfwords(image, int(record["va"], 16), record["index_size"])
    return taken


def internal_ledger_record(row: dict) -> dict:
    """One line of ``internal-leaf-functions.jsonl``: the E2743 fields, internal entry."""
    receipt = row["receipt"]
    proof = (f"{INTERNAL_METHOD}; {row['paths']} path(s), all replayed; inputs: "
             + ", ".join(f"{count} {label}" for label, count in receipt["cases"].items())
             + f"; {receipt['accesses_compared']} memory accesses and every register compared; "
             f"receipt sha256 {row['receipt_sha256']}")
    return {
        "va": row["va"],
        "roles": {"leaf": [INTERNAL_EVIDENCE]},
        "shard": row["shard"],
        "index_size": row["index_size"],
        "region": row["segment"],
        "origins": ["arm-exidx"],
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


def check_internal_ledger(records: list[dict]) -> Counter:
    """Structural rules that need no firmware; returns the per-shard count."""
    by_shard: Counter = Counter()
    last = -1
    for record in records:
        va = int(record["va"], 16)
        if va & 1 or va <= last:
            raise ValueError(f"{record['va']}: addresses must be even, unique and ascending")
        last = va
        if record["state"] != STATE or record["roles"] != {"leaf": [INTERNAL_EVIDENCE]} \
                or record["origins"] != ["arm-exidx"]:
            raise ValueError(f"{record['va']}: unexpected state, role or origin")
        if record["receipt_sha256"] not in record["proof"][0]:
            raise ValueError(f"{record['va']}: the proof does not name its receipt")
        if not record["contract"].isascii() or not record["return_sites"]:
            raise ValueError(f"{record['va']}: malformed contract or return sites")
        if len(record["contract"]) > MAX_CONTRACT or any(
                term in record["contract"] for term in RAW_FLAG_TERMS):
            raise ValueError(f"{record['va']}: contract outside the admission rules")
        witness = record["entry_witness"]
        if witness.get("kind") != "direct-bl" or witness.get("caller_thumb") not in (
                "dynsym-export", "relative-thumb-pointer", "direct-bl"):
            raise ValueError(f"{record['va']}: malformed entry witness")
        by_shard[record["shard"]] += 1
    return by_shard


def internal_rows_of(map_dir: Path) -> list[dict]:
    """Every internal row graded by E2745: the internal leaves and the internal DAG rows."""
    rows = []
    for name in (INTERNAL_LEDGER, DAG_LEDGER):
        path = Path(map_dir) / name
        if path.is_file():
            rows += [record for record in read_ledger(path)
                     if record["origins"] == ["arm-exidx"]]
    return rows


def linked_internal_rows(map_dir: Path, pins: dict[str, str] | None = None) -> Counter:
    """Rows per shard that E2751 counts out of ``unmapped`` (from ``LINKED_INTERNAL_INDEX``).

    Empty when the map has no E2751 index. The index must hash to the pinned
    SHA-256 of its library (``LINKED_INTERNAL_INDEX_SHA256``, or ``pins``); any
    other index is refused before it is used.
    """
    later: Counter = Counter()
    index_path = Path(map_dir) / LINKED_INTERNAL_INDEX
    if not index_path.is_file():
        return later
    raw = index_path.read_bytes()
    library = json.loads(raw.decode("utf-8")).get("library")
    expected = (LINKED_INTERNAL_INDEX_SHA256 if pins is None else pins).get(library)
    # LF-normalised, so a checkout with CRLF line ends (Windows autocrlf) verifies too.
    digest = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
    if digest != expected:
        raise SystemExit(f"{index_path}: SHA-256 {digest} is not the pinned E2751 index of "
                         f"{library!r} ({expected})")
    for part in json.loads(raw.decode("utf-8"))["parts"]:
        later[part["shard"]] += part["rows"]
    return later


def tail_witness_rows(map_dir: Path, pins: dict[str, str] | None = None) -> Counter:
    """Rows per shard that E2753 counts out of ``unmapped`` (from ``TAIL_WITNESS_LEDGER``).

    Empty when the map has no E2753 ledger. The ledger must hash (LF line ends) to a
    pinned SHA-256 (``TAIL_WITNESS_SHA256``, or ``pins``); any other file is refused.
    The shard is the eleventh column of each line.
    """
    rows: Counter = Counter()
    path = Path(map_dir) / TAIL_WITNESS_LEDGER
    if not path.is_file():
        return rows
    raw = path.read_bytes()
    digest = hashlib.sha256(raw.replace(b"\r\n", b"\n")).hexdigest()
    if digest not in set((TAIL_WITNESS_SHA256 if pins is None else pins).values()):
        raise SystemExit(f"{path}: SHA-256 {digest} is not a pinned E2753 ledger")
    for text in raw.decode("utf-8").splitlines():
        if text.strip():
            rows[json.loads(text)[10]] += 1
    return rows


def apply_internal(map_dir: Path, database: Path,
                   linked_pins: dict[str, str] | None = None,
                   tail_pins: dict[str, str] | None = None) -> dict[str, dict]:
    """Move the function rows of every E2745 internal row ``unmapped -> spec_ready``.

    The unnamed rows of a shard are exactly its ``unmapped`` ones (checked when
    E2745 was written). After this step a shard with ``n`` E2745 internal rows
    has ``unmapped == unnamed - n``: a shard between that value and ``unnamed``
    is moved to it, and a shard already there is left alone. Below it, the only
    accepted value is the one after E2751 (``unnamed - n - E2751 rows``, read
    from the hash-checked ``LINKED_INTERNAL_INDEX``), also left alone; every
    other value is refused. Idempotent.
    """
    table = function_rows(database)
    unnamed = Counter(domain for name, domain in table.values() if name is None)
    counts: Counter = Counter()
    for record in internal_rows_of(map_dir):
        name, domain = table.get(int(record["va"], 16), ("?", None))
        if name is not None or domain != record["shard"]:
            raise SystemExit(f"{record['va']}: not an unnamed function row of {record['shard']}")
        counts[domain] += 1
    later = linked_internal_rows(map_dir, linked_pins)
    tail = tail_witness_rows(map_dir, tail_pins)
    report: dict[str, dict] = {}
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        domain = shard["domain"]
        if not counts[domain]:
            continue
        block = shard["functions"]
        target = unnamed[domain] - counts[domain]
        after_e2751 = target - later[domain]
        if later[domain] and block["unmapped"] == after_e2751:
            moved = 0
        elif later[domain] and tail[domain] and block["unmapped"] == after_e2751 - tail[domain]:
            moved = 0           # after E2753 as well
        elif target <= block["unmapped"] <= unnamed[domain]:
            moved = block["unmapped"] - target
        else:
            accepted = f"between {target} and {unnamed[domain]}"
            if later[domain]:
                accepted += f", or {after_e2751} (after E2751)"
            raise SystemExit(f"{domain}: {block['unmapped']} unmapped rows, expected {accepted}")
        if moved:
            block["unmapped"] -= moved
            block["spec_ready"] += moved
            path.write_text(json.dumps(shard, indent=2) + "\n", encoding="utf-8")
        report[domain] = {"internal_rows": counts[domain], "function_rows_moved": moved}
    return report


def check_internal_shards(map_dir: Path, database: Path) -> Counter:
    """Every E2745 internal row is an unnamed row of its shard and is counted out of ``unmapped``."""
    table = function_rows(database)
    unnamed = Counter(domain for name, domain in table.values() if name is None)
    counts: Counter = Counter()
    for record in internal_rows_of(map_dir):
        name, domain = table.get(int(record["va"], 16), ("?", None))
        if name is not None or domain != record["shard"]:
            raise SystemExit(f"{record['va']}: not an unnamed function row of {record['shard']}")
        counts[domain] += 1
    for path in sorted((Path(map_dir) / "shards").glob("*.json")):
        shard = json.loads(path.read_text(encoding="utf-8"))
        block = shard["functions"]
        if counts[shard["domain"]] and \
                block["unmapped"] > unnamed[shard["domain"]] - counts[shard["domain"]]:
            raise SystemExit(f"{shard['domain']}: the E2745 internal rows are not counted out "
                             f"of unmapped ({block['unmapped']})")
    return counts


_INTERNAL: dict = {}


def _internal_init(name: str, image_path: str, database: str, witnesses, cited) -> None:
    library = LIBRARIES[name]
    data = load_image(library, Path(image_path))
    _INTERNAL["image"] = ElfImage(data)
    _INTERNAL["index"] = RowIndex(library, data, Path(database))
    _INTERNAL["witnesses"] = witnesses
    _INTERNAL["cited"] = cited


def _closure_worker(caller: int) -> dict[int, int]:
    return _call_sites(_INTERNAL["image"], _INTERNAL["index"], caller)


def _internal_worker(va: int) -> dict:
    return examine_internal(_INTERNAL["image"], _INTERNAL["index"], _INTERNAL["witnesses"],
                            _INTERNAL["cited"], va)


def closure_with_pool(library: Library, image_path: Path, database: Path,
                      jobs: int) -> tuple[dict[int, dict], dict]:
    data = load_image(library, image_path)
    with ProcessPoolExecutor(max_workers=jobs, initializer=_internal_init,
                             initargs=(library.name, str(image_path), str(database),
                                       None, None)) as pool:
        return thumb_closure(ElfImage(data), RowIndex(library, data, database), pool)


def scan_internal(library: Library, image_path: Path, database: Path, out_dir: Path,
                  map_dir: Path, root: Path, cited_rev: str, jobs: int) -> dict:
    data = load_image(library, image_path)
    image = ElfImage(data)
    index = RowIndex(library, data, database)
    witnesses, thumb_stats = closure_with_pool(library, image_path, database, jobs)
    commit, files, cited = repository_cited(root, cited_rev, index.text_low, index.text_high)
    targets = [va for va in index.starts if index.internal(va)]
    with ProcessPoolExecutor(max_workers=jobs, initializer=_internal_init,
                             initargs=(library.name, str(image_path), str(database),
                                       witnesses, cited)) as pool:
        rows = list(pool.map(_internal_worker, targets, chunksize=64))
    rows = mark_internal_overlaps(image, rows,
                                  ledger_halfwords(image, read_ledger(map_dir / "leaf-functions.jsonl")))
    reasons = Counter(row.get("reason", row["status"]) for row in rows)
    payload = {
        "schema_version": 1,
        "library": library.name,
        "image_sha256": library.image_sha256,
        "function_rows": len(index.rows),
        "internal_rows": len(targets),
        "thumb_known_rows": thumb_stats,
        "internal_rows_with_witness": sum(1 for va in targets if va in witnesses),
        "cited_revision": commit,
        "cited_text_files": files,
        "cited_code_addresses": len(cited),
        "examined": len(rows),
        "random_cases": RANDOM_CASES,
        "max_contract": MAX_CONTRACT,
        "limits": vars(leaf.Limits()),
        "summary": dict(sorted(reasons.items(), key=lambda item: (-item[1], item[0]))),
        "rows": rows,
    }
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{library.name}_internal_leaf_scan.json"
    path.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    payload["path"] = str(path)
    return payload


def verify_internal(library: Library, image_path: Path, map_dir: Path, database: Path,
                    jobs: int) -> Counter:
    """Re-derive and replay every internal leaf row, its witness and its shard count."""
    data = load_image(library, image_path)
    image = ElfImage(data)
    index = RowIndex(library, data, database)
    records = read_ledger(map_dir / INTERNAL_LEDGER)
    by_shard = check_internal_ledger(records)
    witnesses, _stats = closure_with_pool(library, image_path, database, jobs)
    for record in records:
        if not index.internal(int(record["va"], 16)):
            raise SystemExit(f"{record['va']} is not an internal function row")
    vas = [int(record["va"], 16) for record in records]
    with ProcessPoolExecutor(max_workers=jobs, initializer=_internal_init,
                             initargs=(library.name, str(image_path), str(database),
                                       witnesses, [])) as pool:
        rows = list(pool.map(_internal_worker, vas, chunksize=16))
    rows = mark_internal_overlaps(image, rows,
                                  ledger_halfwords(image, read_ledger(map_dir / "leaf-functions.jsonl")))
    for row, record in zip(rows, records):
        if row["status"] != "proven":
            raise SystemExit(f"{record['va']}: {row.get('reason')} {row.get('detail')}")
        fresh = internal_ledger_record(row)
        if fresh != record:
            keys = sorted(key for key in fresh if fresh[key] != record.get(key))
            raise SystemExit(f"{record['va']}: ledger differs in {', '.join(keys)}")
    check_internal_shards(map_dir, database)
    return by_shard


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    scan_parser = sub.add_parser("scan", help="examine every exported address")
    scan_parser.add_argument("library", choices=sorted(LIBRARIES))
    scan_parser.add_argument("image", type=Path)
    scan_parser.add_argument("--out", type=Path, required=True)
    scan_parser.add_argument("--map", type=Path)
    scan_parser.add_argument("--jobs", type=int, default=4)
    ledger_parser = sub.add_parser("ledger", help="write the ledger from a scan")
    ledger_parser.add_argument("library", choices=sorted(LIBRARIES))
    ledger_parser.add_argument("scan", type=Path)
    ledger_parser.add_argument("--map", type=Path)
    apply_parser = sub.add_parser("apply", help="move the ledger's items in the shards")
    apply_parser.add_argument("library", choices=sorted(LIBRARIES))
    apply_parser.add_argument("--map", type=Path)
    apply_parser.add_argument("--db", type=Path)
    verify_parser = sub.add_parser("verify", help="re-prove every ledger row from the image")
    verify_parser.add_argument("library", choices=sorted(LIBRARIES))
    verify_parser.add_argument("image", type=Path)
    verify_parser.add_argument("--map", type=Path)
    verify_parser.add_argument("--db", type=Path)
    iscan = sub.add_parser("scan-internal", help="examine every internal (.ARM.exidx-only) row")
    iscan.add_argument("library", choices=sorted(LIBRARIES))
    iscan.add_argument("image", type=Path)
    iscan.add_argument("--db", type=Path, required=True)
    iscan.add_argument("--out", type=Path, required=True)
    iscan.add_argument("--map", type=Path)
    iscan.add_argument("--root", type=Path, default=Path("."))
    iscan.add_argument("--cited-rev", default="HEAD",
                       help="commit whose text files define the already-cited addresses")
    iscan.add_argument("--jobs", type=int, default=4)
    iledger = sub.add_parser("ledger-internal", help="write the internal leaf ledger from a scan")
    iledger.add_argument("library", choices=sorted(LIBRARIES))
    iledger.add_argument("scan", type=Path)
    iledger.add_argument("--map", type=Path)
    iapply = sub.add_parser("apply-internal", help="move the internal rows in the shard totals")
    iapply.add_argument("library", choices=sorted(LIBRARIES))
    iapply.add_argument("--db", type=Path, required=True)
    iapply.add_argument("--map", type=Path)
    iverify = sub.add_parser("verify-internal", help="re-prove every internal leaf row")
    iverify.add_argument("library", choices=sorted(LIBRARIES))
    iverify.add_argument("image", type=Path)
    iverify.add_argument("--db", type=Path, required=True)
    iverify.add_argument("--map", type=Path)
    iverify.add_argument("--jobs", type=int, default=4)
    args = parser.parse_args(argv)
    library = LIBRARIES[args.library]
    map_dir = args.map or library.map_dir

    if args.command == "scan-internal":
        payload = scan_internal(library, args.image, args.db, args.out, map_dir, args.root,
                                args.cited_rev, args.jobs)
        print(f"examined {payload['examined']} internal rows "
              f"({payload['internal_rows_with_witness']} with a BL witness) -> {payload['path']}")
        for reason, count in payload["summary"].items():
            print(f"  {count:6d}  {reason}")
        return 0
    if args.command == "ledger-internal":
        payload = json.loads(Path(args.scan).read_text(encoding="utf-8"))
        records = [internal_ledger_record(row) for row in payload["rows"]
                   if row["status"] == "proven"]
        by_shard = check_internal_ledger(records)
        write_ledger(map_dir / INTERNAL_LEDGER, records)
        print(f"wrote {len(records)} records to {map_dir / INTERNAL_LEDGER}: "
              f"{dict(sorted(by_shard.items()))}")
        return 0
    if args.command == "apply-internal":
        check_internal_ledger(read_ledger(map_dir / INTERNAL_LEDGER))
        for domain, entry in sorted(apply_internal(map_dir, args.db).items()):
            print(f"{domain}: {json.dumps(entry, sort_keys=True)}")
        return 0
    if args.command == "verify-internal":
        by_shard = verify_internal(library, args.image, map_dir, args.db, args.jobs)
        print(f"verified {sum(by_shard.values())} internal leaf rows: "
              f"{dict(sorted(by_shard.items()))}")
        return 0
    if args.command == "scan":
        payload = scan(library, args.image, args.out, map_dir, args.jobs)
        print(f"examined {payload['examined']} exported addresses -> {payload['path']}")
        for reason, count in payload["summary"].items():
            print(f"  {count:6d}  {reason}")
        return 0
    if args.command == "ledger":
        records = ledger_from_scan(args.scan)
        by_shard = check_ledger(records)
        write_ledger(map_dir / "leaf-functions.jsonl", records)
        print(f"wrote {len(records)} records to {map_dir / 'leaf-functions.jsonl'}: "
              f"{dict(sorted(by_shard.items()))}")
        return 0
    if args.command == "apply":
        records = read_ledger(map_dir / "leaf-functions.jsonl")
        check_ledger(records)
        report = apply(library, records, map_dir, args.db)
        for domain, entry in sorted(report.items()):
            if entry["exports"] or entry["function_rows_left"]:
                print(f"{domain}: {json.dumps(entry, sort_keys=True)}")
        return 0
    by_shard = verify(library, args.image, map_dir, args.db)
    print(f"verified {sum(by_shard.values())} ledger rows: {dict(sorted(by_shard.items()))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
