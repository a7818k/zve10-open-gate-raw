# E2417 — Stock identity of held S9R ledger rows

The stock identity audit resolves 29 E2415 holds at upstream `2ed054042736695f1dce2ded0bd6491611523475`. It authenticates 28 E7043 UNMAPPED → DECOMPILED rows and the E6019 DECOMPILED → SPEC_READY row at `0x63bcd84c`. The two independent ILCE-6400 v2.00 extractions give identical results. The fixed inventory and the admitted domain of each original grade remain unchanged.

| Disjoint cohort | Verified rows | UNMAPPED | LOCATED | DECOMPILED | SPEC_READY |
| --- | ---: | ---: | ---: | ---: | ---: |
| E7043 `linked-v9-decompiled-functions-1.jsonl` | 28 | −28 | 0 | +28 | 0 |
| E6019 `s4-band-upgrades-8.jsonl` | 1 | 0 | 0 | −1 | +1 |
| Total | 29 | −28 | 0 | +27 | +1 |

The receipt lists all 29 fixed keys and native entries, index sizes, exact ledger lines and matching digests. The authored blobs at `76aa9853f08b00867669012d65ee1dfcf7694018` and `e9f503187d11af2259f1f72203b4edfcfc921e7c` are byte-identical to their respective merged blobs and current upstream. E2415 identifies the omitted contributions in the first-parent aggregates. This follow-on adds none of the 199 E2415 restoration rows, accepted photographic topic rows, or the E2412/E2416 keys.

## Identity and prior credit

The 28 E7043 records use `DECOMPILED_SWITCH_CFG`. The E7043 generator hashes the raw indexed span for this mode, even when the original entry precedes the indexed start. The check confirms the raw SHA-256 and linear static instruction count for each row, each exact size and code/prologue membership in the corrected 58,144-row SQLite index, and the absence of a separate index row at or between a documented native alias and its fixed key. It checks direct target or pointer metadata against the stock bytes where the row declares such a witness. Two address-taken rows use their indexed start and require no alias adjustment.

At `0x63bcd84c`, E6012 records the SHA-256 of the entire 94-byte indexed extent, `e601aecf4921e548d3aecda97f8578ec7b1e809302f89eb2fe8b7d668e4fd1e6`. E6019 records `af9bfcb55948b01a34025363b7a41e065de4c7c006b93fa4d2308865797b5026`, the SHA-256 of 70 bytes formed by sorting the 27 statically decoded instruction addresses and concatenating those instruction bytes. Each stock extraction reproduces both hashes at the same fixed and native entry. The 24-byte difference is attributable to the byte selection in the two digest definitions.

The E2415 receipt records zero competing address-level manual citations or subsequent grade rows for this exact cohort. The follow-on also checks all 24 first-parent S9R note snapshots from batch 22 through current upstream, plus removed credit lines in the first-parent function ledgers, evidence, archives and map sources from initial S9R shard commit `364e48adf1f915f63c54885d5befad25aba613b8`. It finds no matching removed line. Aggregate-only manual credits without an address-level attribution remain outside the check.

## Reproduction

Run from the root with Capstone 5.0.7 and the pinned Git objects. Supply two independent stock ORIL extractions with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, the corrected SQLite index with SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`, and the previously generated E2415 Git-only receipt with SHA-256 `390ae1180f7a527ee717fe6d201d3c472cb1be1195a4288c8901465fd67d447e`. The separate checker reads the index in immutable read-only mode and loads only the static decoder function from the pinned implementation. It performs no firmware execution.

Save the Python fence as `verify_e2417.py`. Generate `receipt.json` with the first verifier in [E2415](2415-avcam-restored-function-ledger-credits.md).

```sh
python -B verify_e2417.py "$IMAGE_A" "$IMAGE_B" "$INDEX" receipt.json > e2417.json
```

The resulting receipt has SHA-256 `2b2c9e6aaa1f8d047c2fe694bf8f50fd2761172586cc7251f661dafddd3e6b4a`.

```python
"""Authenticate previously held S9R ledger identities without firmware execution."""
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
SOURCES = {
    "E7043": ("76aa9853f08b00867669012d65ee1dfcf7694018", "c461ff74"),
    "E6019": ("e9f503187d11af2259f1f72203b4edfcfc921e7c", "47d760e0"),
}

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

def assembled_bytes(static_decoder, md, img, key, size):
    graph = static_decoder(img, md, key, key + size, max_insns=2800)
    assert graph is not None
    local_pcs = sorted(graph[0])
    blocks = [bytes(next(md.disasm(code_extent(img, pc, 4), pc)).bytes) for pc in local_pcs]
    assert all(pc + len(block) <= key + size for pc, block in zip(local_pcs, blocks))
    return len(local_pcs), b"".join(blocks)

def check_witness(md, img, entry, witness):
    if "site" in witness and witness.get("kind") != "indirect-address-taken":
        site = int(witness["site"], 16)
        ins = next(md.disasm(code_extent(img, site, 4), site))
        assert ins.insn_name() in {"b", "bl", "blx"}
        assert (ins.operands[0].imm & ~1) == entry
        return "recorded direct entry target"
    if "slot" in witness:
        slot = int(witness["slot"], 16)
        assert (int.from_bytes(code_extent(img, slot, 4), "little") & ~1) == entry
        return "recorded pointer value"
    # No separate native alias is claimed for the two address-taken rows.
    return "indexed start, no separate alias"

def check_shard_notes(keys):
    timeline = [BOOKING_BASE, *git("rev-list", "--first-parent", "--reverse",
                                 f"{BOOKING_BASE}..{TARGET}").decode().splitlines()]
    assert len(timeline) == 24
    for ref in timeline:
        shard = json.loads(blob(ref, SHARD))
        function_mentions = " ".join(
            value for value in shard["notes"] if isinstance(value, str)
        ).lower()
        breaks = [key for key in keys if key.lower() in function_mentions or
                  f"0x{int(key,16)|1:08x}" in function_mentions]
        assert not breaks, (ref, breaks)
    return timeline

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

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image_a", type=Path)
    parser.add_argument("image_b", type=Path)
    parser.add_argument("index", type=Path)
    parser.add_argument("e2415_receipt", type=Path)
    args = parser.parse_args()
    assert capstone.__version__ == "5.0.7"
    assert args.image_a.resolve() != args.image_b.resolve()
    images = [path.read_bytes() for path in (args.image_a, args.image_b)]
    assert all(len(img) == 16_674_456 and digest(img) == IMAGE_SHA for img in images)
    assert digest(args.index.read_bytes()) == INDEX_SHA
    prior_raw = args.e2415_receipt.read_bytes()
    assert digest(prior_raw) == PRIOR_SHA
    previous = json.loads(prior_raw)
    cohort = [item for item in previous["cohort"].values()
              if item["decision"] in {"single_source_hold", "identity_disagreement"}]
    assert len(cohort) == 29
    decoder = load_decoder()
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    md.detail = True
    result = []
    examined_keys = set()
    uri = args.index.resolve().as_uri() + "?mode=ro&immutable=1"
    with sqlite3.connect(uri, uri=True) as db:
        assert db.execute("SELECT COUNT(*) FROM function").fetchone() == (58144,)
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (IMAGE_SHA,)
        for item in cohort:
            expected = item["row"]
            evidence = item["evidence"]
            authored, merged = SOURCES[evidence]
            source = blob(authored, expected["path"])
            assert source == blob(merged, expected["path"]) == blob(TARGET, expected["path"])
            subprocess.check_call(("git", "merge-base", "--is-ancestor", authored, TARGET))
            row = json.loads(source.splitlines()[expected["line"] - 1])
            key = int(row["va"], 16)
            size = row["index_size"]
            entry = int(row.get("entry_va", row["va"]), 16)
            examined_keys.update((f"0x{key:08x}", f"0x{entry:08x}"))
            assert row["va"] == expected["key"] and row["body_sha256"] == expected["body_sha256"]
            assert row["shard"] == "9R"
            assert db.execute("SELECT size, region, origins FROM function WHERE va=?", (key,)).fetchall() == [
                (size, "code", "prologue")]
            if entry != key:
                assert db.execute("SELECT va FROM function WHERE va>=? AND va<?", (entry, key)).fetchall() == []
                assert row["entry_witness"]["prologue_offset"] == key - entry
            assert not item["manual_candidates"] and not item["later_rows"] and not item["reclassification"]
            runs = []
            for img in images:
                raw = code_extent(img, key, size)
                details = {"indexed_sha256": digest(raw)}
                if row["va"] == SPECIAL:
                    assert evidence == "E6019" and len(item["prior_rows"]) == 1
                    assert not row.get("entry_va") and row["entry_witness"]["kind"] == "push-prologue"
                    assert next(md.disasm(raw, key)).insn_name() == "push"
                    old = item["prior_rows"][0]
                    original = json.loads(blob(TARGET, old["path"]).splitlines()[old["line"] - 1])
                    assert original["va"] == row["va"] and original["index_size"] == size
                    assert details["indexed_sha256"] == original["body_sha256"]
                    count, ordered = assembled_bytes(decoder, md, img, key, size)
                    assert count == row["body_insns"] == 27 and digest(ordered) == row["body_sha256"]
                    details.update(ordered_cfg_sha256=digest(ordered), ordered_cfg_bytes=len(ordered),
                                   ordered_cfg_instructions=count)
                else:
                    assert evidence == "E7043" and not item["prior_rows"]
                    assert row["decode_mode"] == "DECOMPILED_SWITCH_CFG"
                    assert row["from_state"] == "UNMAPPED" and row["state"] == "DECOMPILED"
                    assert details["indexed_sha256"] == row["body_sha256"]
                    assert sum(1 for _ in md.disasm(raw, key)) == row["body_insns"]
                    details["entry_identity"] = check_witness(md, img, entry, row["entry_witness"])
                runs.append(details)
            assert runs[0] == runs[1]
            result.append({"evidence": evidence, "key": row["va"], "entry": f"0x{entry:08x}",
                           "index_size": size, "path": expected["path"], "line": expected["line"],
                           "source": authored, "verified": runs})
    timeline = check_shard_notes(examined_keys)
    removed = check_removed_credits(examined_keys)
    prior_accepted = {key for item in previous["cohort"].values() if item["decision"] == "restore"
                      for key in (item["row"]["key"], *item["resolved_aliases"])}
    photographic = {address for key, aliases in previous["photo_topic_roster"].items()
                    for address in (key, *aliases)}
    photographic.update(("0x63d0e454", "0x638bcb38"))
    assert not examined_keys.intersection(prior_accepted | photographic)
    print(json.dumps({"target": TARGET, "stock_sha256": IMAGE_SHA, "index_sha256": INDEX_SHA,
                      "prior_audit_sha256": PRIOR_SHA, "shard_note_snapshots": timeline,
                      "removed_credit_audit": removed, "disjoint_key_or_alias_overlap": [],
                      "results": result, "delta_by_cohort": {
                          "E7043": [-28, 0, 28, 0], "E6019": [0, 0, -1, 1]},
                      "combined_delta": [-28, 0, 27, 1]}, indent=2))

if __name__ == "__main__":
    main()
```
