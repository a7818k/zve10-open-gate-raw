# E2418 — Omitted S9R prerequisite credits

Nineteen E7043 keys have a booked DECOMPILED → SPEC_READY upgrade and an omitted UNMAPPED → DECOMPILED prerequisite. Restore the prerequisite vector `(−19, 0, +19, 0)` in UNMAPPED, LOCATED, DECOMPILED, SPEC_READY order. All 19 keyed grades remain SPEC_READY. On the published `2ed054042736695f1dce2ded0bd6491611523475` counters, the isolated correction changes `(1268, 391, 12491, 42632)` to `(1249, 391, 12510, 42632)`. The 56,782-row inventory is preserved.

## Authored and booked changes

E7043 authored `(−78, 0, −108, +186)` at `76aa9853f08b00867669012d65ee1dfcf7694018`. Its three originated ledgers reached first-parent upstream at batch 25, `c461ff74`. The counters there move by E6021's independently authored `(−147, 0, −103, +250)`. The checker reconstructs each of the 23 first-parent snapshots between batch 22 and December 2 upstream from the actual authored component vectors and checks their Git ancestry. E7043 is absent from those components. The checker reconciles each later upgrade cohort against the authored and merged ledger blobs and the booked first-parent delta.

| Later booked work | First-parent snapshot | Verified prerequisites |
| --- | --- | ---: |
| E3108, E3109, E3110, E5015 | `eb5b02ff`, batch 28 | 14 |
| E3113, E5019 | `5aafdd87`, batch 30 | 5 |

The 19 surviving keys have a single later booked grade row each and no matching prior grade row or later reclassification. E1932's earlier mentions credit MMIO items. The E3110 references document the same booked upgrade. The follow-on checks 24 first-parent S9R note snapshots and removed lines from the evidence, maps, archives and function ledgers from the initial S9R shard commit onward. No competing or removed address-level credit appears. Historical aggregate-only manual attributions without a recoverable address remain outside this check.

## Stock identity and hold

Both fixed-index and stock-byte receipts agree for the 20 examined keys. For `0x63a53d98`, the E7043 digest hashes the ordered bytes of 128 statically decoded instructions, and the E5015 test verifies the raw 412-byte indexed extent. Both definitions reproduce at the same fixed and native entry. The 19 accepted keys and aliases do not overlap the E2413–E2417 changes.

Keep `0x639a2bbe` held. E7043's native entry `0x639a2ba2` and E5018's native entry `0x639a2bbc` both match their recorded stock witnesses, but attach different code starts to the same 40-byte indexed row. The prerequisite is ambiguous without evidence establishing that the two entries own one gradeable body.

## Reproduction

Run from the root with the E2415 and E2417 receipts, their pinned Git objects, Python and Capstone 5.0.7. Supply the two independent stock ORIL extractions with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` and the corrected 58,144-row SQLite index with SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The checker reads SQLite immutably and authenticates byte identities through bounded static decoding. It does not execute firmware.

Save the Python fence as `verify_e2418.py`. Generate the two prerequisite receipts using the checkers in [E2415](2415-avcam-restored-function-ledger-credits.md) and [E2417](2417-avcam-restored-ledger-body-identities.md).

```sh
python -B verify_e2418.py "$IMAGE_A" "$INDEX" e2415.json e2417.json > a.json
python -B verify_e2418.py "$IMAGE_B" "$INDEX" e2415.json e2417.json > b.json
cmp a.json b.json
```

The two receipts have SHA-256 `8bbf087d0259045519067fec4da2a5c3fe9e51e53074b9d0b44a87527dee3c47`. Each includes the exact 20-key roster, raw or ordered-byte identity, source and later ledger lines, booked snapshot counters and per-key disposition.

## Executable verifier

```python
"""Verify the omitted E7043 prerequisites of booked S9R grades."""
import argparse
import ast
from hashlib import sha256
import json
import re
from pathlib import Path
import sqlite3
import subprocess
from types import SimpleNamespace

import capstone
from capstone import arm

TARGET = "2ed054042736695f1dce2ded0bd6491611523475"
LEDGER_HISTORY_START = "364e48adf1f915f63c54885d5befad25aba613b8"
BOOKING_BASE = "4c855a4330ab3b86da7a35988d92831e57c91373"
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
PRIOR_SHA = "390ae1180f7a527ee717fe6d201d3c472cb1be1195a4288c8901465fd67d447e"
BASE = 0x635C6000
SPECIAL = "0x63bcd84c"
SHARD = "docs/avcam-map/shards/S9R_residue.json"
E7043 = "76aa9853f08b00867669012d65ee1dfcf7694018"
MERGE25 = "c461ff74"
CREDIT_PATH = "docs/avcam-map/linked-v9-decompiled-functions-1.jsonl"
MUTUALLY_EXCLUDED_KEY = "0x639a2bbe"
E2417_SHA = "2b2c9e6aaa1f8d047c2fe694bf8f50fd2761172586cc7251f661dafddd3e6b4a"
BOOKED = {
    "s1-band-upgrades-2.jsonl": ("E3108", "c038ea83"),
    "s1-band-upgrades-3.jsonl": ("E3109", "dde504c2"),
    "s1-band-upgrades-4.jsonl": ("E3110", "8d7c6c33"),
    "s1-band-upgrades-7.jsonl": ("E3113", "ed693d37"),
    "s3-band-upgrades-2.jsonl": ("E5015", "e5f549f6"),
    "s3-band-upgrades-5.jsonl": ("E5018", "3b93cdfd"),
    "s3-band-upgrades-6.jsonl": ("E5019", "c497fcae"),
}
STATES = ("unmapped", "located", "decompiled", "spec_ready")

def git(*args):
    return subprocess.check_output(("git", *args))

def blob(ref, path):
    return git("show", f"{ref}:{path}")

def digest(raw):
    return sha256(raw).hexdigest()

def code_extent(image, start, size):
    offset = start - BASE
    assert 0 <= offset < offset + size <= len(image)
    return image[offset:offset + size]

def load_decoder():
    # Load only the pinned static decoder function, without importing replay code.
    path = "tools/research/avcam_linked_v2_specs.py"
    source = ast.parse(blob(TARGET, path))
    function = next(node for node in source.body if isinstance(node, ast.FunctionDef)
                    and node.name == "decode_local_cfg_v2")
    module = ast.Module(body=[function], type_ignores=[])
    scope = {"BASE": BASE, "Cs": capstone.Cs, "cs_arm": arm,
             "leaf": SimpleNamespace(AL=arm.ARM_CC_AL)}
    exec(compile(module, path, "exec"), scope)
    return scope[function.name]

def assembled_bytes(static_decoder, md, img, entry, end):
    graph = static_decoder(img, md, entry, end, max_insns=4096)
    assert graph is not None
    local_pcs = sorted(graph[0])
    blocks = [bytes(next(md.disasm(code_extent(img, pc, 4), pc)).bytes) for pc in local_pcs]
    assert all(pc + len(block) <= end for pc, block in zip(local_pcs, blocks))
    return len(local_pcs), b"".join(blocks)

def check_removed_credits(keys):
    terms = {int(key, 16) for key in keys}
    terms.update(key | 1 for key in tuple(terms))
    address = re.compile(rb"(?<![0-9a-f])[0-9a-f]{8}(?![0-9a-f])", re.I)
    common = ("log", "--first-parent", "--diff-merges=first-parent", "--format=", "-p",
              "-U0", f"{LEDGER_HISTORY_START}..{TARGET}", "--")
    prose = git(*common, "docs/evidence", "docs/map/sources", "docs/archives",
                ":(exclude)docs/evidence/README.md")
    for line in prose.splitlines():
        if line.startswith(b"-") and not line.startswith(b"---"):
            assert not any(int(match[0], 16) in terms for match in address.finditer(line))
    ledgers = git(*common, "docs/avcam-map/*functions*.jsonl",
                  "docs/avcam-map/*upgrades*.jsonl", "docs/avcam-map/*located*.jsonl")
    for line in ledgers.splitlines():
        if line.startswith(b"-{"):
            row = json.loads(line[1:])
            assert all(int(row.get(field) or "0", 16) not in terms
                       for field in ("va", "entry_va", "native_entry"))
    return {"first_parent_from": LEDGER_HISTORY_START, "through": TARGET,
            "removed_prose_or_ledger_matches": 0}

def vector(ref):
    data = json.loads(blob(ref, SHARD))["functions"]
    values = tuple(data[state] for state in STATES)
    assert sum(values) == data["total"] == 56782
    return values

def delta(new, old):
    return tuple(a - b for a, b in zip(new, old))

def entire_blob(source, merge, path):
    authored = blob(source, path)
    assert authored == blob(merge, path) == blob(TARGET, path)
    return authored

def check_trajectory(previous):
    first_parent = git("rev-list", "--first-parent", "--reverse",
                       f"{BOOKING_BASE}..{TARGET}").decode().splitlines()
    assert first_parent == [row["ref"] for row in previous["first_parent"]]
    author_to_snapshot = {}
    last = BOOKING_BASE
    for sequence in previous["first_parent"]:
        ref = sequence["ref"]
        before, after = vector(last), vector(ref)
        booked = sequence["booked_components"]
        measured = delta(after, before)
        assert tuple(sequence["counts"]) == after
        assert tuple(sequence["delta"]) == measured
        components = [0] * len(STATES)
        for evidence, declared in booked.items():
            source = previous["booked_authored_refs"][evidence]
            assert delta(vector(source), vector(f"{source}^1")) == tuple(declared)
            subprocess.check_call(("git", "merge-base", "--is-ancestor", source, ref))
            assert evidence not in author_to_snapshot
            author_to_snapshot[evidence] = {"ref": ref, "source": source, "pre_counts": before,
                                            "post_counts": after, "component": declared}
            components = [a + b for a, b in zip(components, declared)]
        assert tuple(components) == measured
        assert "E7043" not in booked
        last = ref
    assert delta(vector(E7043), vector(E7043 + "^1")) == (-78, 0, -108, 186)
    assert author_to_snapshot["E6021"]["ref"].startswith(MERGE25)
    return author_to_snapshot

def witness_digest(row, image, md, decoder, raw_definition):
    key, entry = int(row["va"], 16), int(row.get("entry_va", row["va"]), 16)
    size = row["index_size"]
    if raw_definition:
        selected = code_extent(image, key, size)
        count = None
    else:
        count, selected = assembled_bytes(decoder, md, image, entry, key + size)
        assert count == row["body_insns"]
    checksum = digest(selected)
    assert checksum == row["body_sha256"]
    return {"start": f"0x{entry:08x}", "length": len(selected), "static_instruction_count": count,
            "definition": ("raw indexed extent" if raw_definition else "ordered static instruction bytes"),
            "sha256": checksum}

def audit_citations(item, later_evidence, later_file, alias_hold):
    result = []
    for path, number in item["manual_candidates"]:
        source_lines = blob(TARGET, path).decode().splitlines()
        line = source_lines[number - 1]
        if path == "docs/evidence/1932-avcam-9r-mmio-pages.md":
            assert "10 rows updated" in source_lines[73] and "items.mmio" in source_lines[73]
            characterization = "E1932 changes only MMIO items"
        elif path == later_file and later_evidence == "E3110":
            assert number in (29, 30)
            characterization = "mention in the already booked later E3110 evidence"
        else:
            assert alias_hold and path.endswith("5018-avcam-9r-s3-band-v21-10bin-vpool-fptr-upgrades.md")
            characterization = "mention in the later E5018 evidence for the held alias"
        result.append({"path": path, "line": number, "line_sha256": digest(line.encode()),
                       "accounting": characterization})
    return result

def check_note_snapshots(keys):
    timeline = [BOOKING_BASE, *git("rev-list", "--first-parent", "--reverse",
                                 f"{BOOKING_BASE}..{TARGET}").decode().splitlines()]
    result = []
    for ref in timeline:
        snapshot = json.loads(blob(ref, SHARD))
        for note in snapshot["notes"]:
            if not isinstance(note, str):
                continue
            found = {key for key in keys if key.lower() in note.lower() or
                     f"0x{int(key,16)|1:08x}" in note.lower()}
            if found:
                assert found == {"0x635dd94c"}
                assert note.startswith("E3110 and docs/avcam-map/s1-band-upgrades-4.jsonl")
                result.append({"ref": ref, "keys": sorted(found), "evidence": "E3110"})
    return {"snapshot_count": len(timeline), "booked_citation_hits": result}

def check_recorded_alias(row, image, md):
    key, entry = int(row["va"], 16), int(row.get("entry_va", row["va"]), 16)
    if entry == key:
        return
    witness = row["entry_witness"]
    if "site" in witness:
        va = int(witness["site"], 16)
        ins = next(md.disasm(code_extent(image, va, 4), va))
        assert ins.insn_name() in {"b", "bl", "blx"}
        assert (ins.operands[0].imm & ~1) == entry
    elif "slot" in witness:
        va = int(witness["slot"], 16)
        assert int.from_bytes(code_extent(image, va, 4), "little") & ~1 == entry
    else:
        raise AssertionError((row["va"], witness))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("index", type=Path)
    parser.add_argument("e2415_receipt", type=Path)
    parser.add_argument("e2417_receipt", type=Path)
    args = parser.parse_args()
    assert capstone.__version__ == "5.0.7"
    image = args.image.read_bytes()
    assert len(image) == 16_674_456 and digest(image) == IMAGE_SHA
    assert digest(args.index.read_bytes()) == INDEX_SHA
    e2415 = args.e2415_receipt.read_bytes()
    e2417 = args.e2417_receipt.read_bytes()
    assert digest(e2415) == PRIOR_SHA and digest(e2417) == E2417_SHA
    previous, followup = json.loads(e2415), json.loads(e2417)
    bookings = check_trajectory(previous)
    decoder = load_decoder()
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    md.detail = True
    candidates = [item for item in previous["cohort"].values()
                  if item["decision"] == "later_ledger_overlap"]
    assert len(candidates) == 20
    original = entire_blob(E7043, MERGE25, CREDIT_PATH).splitlines()
    result = []
    examined = set()
    uri = args.index.resolve().as_uri() + "?mode=ro&immutable=1"
    with sqlite3.connect(uri, uri=True) as db:
        assert db.execute("SELECT COUNT(*) FROM function").fetchone() == (58144,)
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (IMAGE_SHA,)
        for item in candidates:
            exact = item["row"]
            assert item["evidence"] == "E7043" and not item["prior_rows"] and not item["reclassification"]
            assert len(item["later_rows"]) == 1
            upgrade = item["later_rows"][0]
            key = exact["key"]
            assert key == upgrade["key"] and exact["index_size"] == upgrade["index_size"]
            row = json.loads(original[exact["line"] - 1])
            later_path = upgrade["path"]
            evidence, authored = BOOKED[Path(later_path).name]
            booking = bookings[evidence]
            assert booking["source"].startswith(authored)
            upgraded_rows = [json.loads(line) for line in entire_blob(authored, booking["ref"], later_path).splitlines()]
            later = upgraded_rows[upgrade["line"] - 1]
            assert all(rec.get("state") == "SPEC_READY" or rec.get("decode_mode") == "SPEC_READY"
                       for rec in upgraded_rows)
            assert all(rec.get("from_state", "DECOMPILED") == "DECOMPILED" for rec in upgraded_rows)
            if evidence == "E5015":
                assert len(upgraded_rows) == 87 and booking["component"] == [-7, 94, -175, 88]
                test = blob(TARGET, "tests/test_avcam_s9r_s3_band_v15_exif_ifd_upgrades.py").decode()
                assert 'raw = h.img[v - BASE : v - BASE + rec["index_size"]]' in test
                assert 'hashlib.sha256(raw).hexdigest(), rec["body_sha256"]' in test
            else:
                assert booking["component"] == [0, 0, -len(upgraded_rows), len(upgraded_rows)]
            assert row["va"] == later["va"] == key and row["from_state"] == "UNMAPPED"
            assert row["state"] == "DECOMPILED" and later.get("state", later.get("decode_mode")) == "SPEC_READY"
            assert row["shard"] == later.get("shard", "9R") == "9R"
            assert db.execute("SELECT size, region, origins FROM function WHERE va=?", (int(key,16),)).fetchall() == [
                (row["index_size"], "code", "prologue")]
            old_entry, new_entry = row.get("entry_va", key), later.get("entry_va", key)
            alias_hold = old_entry != new_entry
            assert alias_hold == (key == MUTUALLY_EXCLUDED_KEY)
            examined.update((key, old_entry, new_entry, *item["resolved_aliases"]))
            if not alias_hold and old_entry != key:
                assert db.execute("SELECT va FROM function WHERE va>=? AND va<?",
                                  (int(old_entry,16), int(key,16))).fetchall() == []
            check_recorded_alias(row, image, md)
            check_recorded_alias(later, image, md)
            before_bytes = witness_digest(row, image, md, decoder, row["decode_mode"] == "DECOMPILED_SWITCH_CFG")
            after_bytes = witness_digest(later, image, md, decoder,
                                         evidence == "E5015" or row["decode_mode"] == "DECOMPILED_SWITCH_CFG")
            if evidence != "E5015":
                assert before_bytes["sha256"] == after_bytes["sha256"]
            else:
                assert before_bytes["sha256"] != after_bytes["sha256"]
                assert before_bytes["static_instruction_count"] == later["body_insns"] == 128
            later_file = "docs/evidence/3110-avcam-9r-s1-band-v16-10bin-vmlinux-dmac-and-wide-vtables.md"
            citations = audit_citations(item, evidence, later_file, alias_hold)
            result.append({"key": key, "indexed_bytes": row["index_size"], "source": exact,
                           "upgrade": upgrade, "source_identity": before_bytes, "upgrade_identity": after_bytes,
                           "booking": booking, "manual_references": citations,
                           "latest_key_grade": "SPEC_READY",
                           "decision": "hold alias disagreement" if alias_hold else "restore prerequisite only",
                           "counter_delta": [0,0,0,0] if alias_hold else [-1,0,1,0]})
    removed = check_removed_credits(examined)
    notes = check_note_snapshots(examined)
    prior_accepted = {key for item in previous["cohort"].values() if item["decision"] == "restore"
                      for key in (item["row"]["key"], *item["resolved_aliases"])}
    photographic = {address for key, aliases in previous["photo_topic_roster"].items()
                    for address in (key, *aliases)}
    photographic.update(("0x63d0e454", "0x638bcb38"))
    e2417_keys = {address for item in followup["results"] for address in (item["key"], item["entry"])}
    assert not examined.intersection(prior_accepted | photographic | e2417_keys)
    movement = [sum(row["counter_delta"][index] for row in result) for index in range(len(STATES))]
    assert movement == [-19,0,19,0]
    print(json.dumps({"target": TARGET, "stock_sha256": IMAGE_SHA, "index_sha256": INDEX_SHA,
                      "prior_audit_sha256": PRIOR_SHA, "identity_audit_sha256": E2417_SHA,
                      "aggregate_before": vector(TARGET), "counter_delta": movement,
                      "aggregate_after": [a + b for a, b in zip(vector(TARGET), movement)],
                      "disjoint_key_or_alias_overlap": [], "removed_credit_audit": removed,
                      "shard_note_audit": notes,
                      "roster": result}, indent=2))

if __name__ == "__main__":
    main()
```
