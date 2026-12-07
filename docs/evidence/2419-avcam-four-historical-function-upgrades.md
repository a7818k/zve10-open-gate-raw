# E2419 — Four E6019 upgrades with report provenance

The four E6019 prose holds from E2415 are separate from the 37 E6019 rows restored by E2415 and the one restored by E2417. Each has one booked DECOMPILED row from E7036 and one authored SPEC_READY upgrade from E6019. The historical passages below describe tags, callers, or static analysis. Their publishing commits booked no additional function credit.

| Exact S9R key | Earlier passage and its booking | E7036 D line | E6019 S line | Indexed / hashed instruction bytes |
| --- | --- | ---: | ---: | ---: |
| `0x63b17850` | E0764 line 133 identifies the caller of the PMV log owner at `0x637697a4`. Commit `7a3b5f01` advances four shard-2A tags to LOCATED. It leaves S9R untouched. | 690 | 10 | 72 / 64 |
| `0x63b1f614` | E0505 lines 14, 31, 83 and 85 identify the original `SetGammaTable` analysis and the diagnostic string. The progress archive repeats this static work. Commits `77062650`, `585ee176`, `016b3de5` and `16e16516` add or preserve that text without editing S9R. | 691 | 11 | 100 / 86 |
| `0x63b2282c` | E2163 line 220 is the indexed owner in the four-string DRT membership fixture. E2163 grades DRT DECOMPILED and explicitly records no function credit. Commit `9064df4f` leaves all four S9R function counts unchanged. | 693 | 13 | 122 / 106 |
| `0x63c15e04` | E2722 line 64 cites the register caller's tail branch at `0x63c15e1e` to `0x6363a504`. The latter entry is part of the bounded tag replay. Commit `c4b60cff` updates tag grades and leaves all four S9R function counts unchanged. | 753 | 37 | 30 / 30 |

The DECOMPILED source is `linked-v5-decompiled-functions-1.jsonl` at authored commit `9cab417d`. The upgrade is `s4-band-upgrades-8.jsonl` at `e9f50318`. Both files retain the same per-key rows at receiving commit `a362fc80`. The two independent stock image extractions reproduce each recorded digest by concatenating, in address order, the instructions selected by the pinned static decoder. The corrected index confirms each exact code/prologue row and native entry. The 30-byte row's selected digest also equals the raw-span digest. The test only reads and hashes image bytes.

E6019's merge at `feec43ba` retained its first parent's counts. The batch-24 movement of 509 is E7042's. E2415 accounts for later counter movements through `2ed05404`, and the four keys here have no second exact function credit or native alias in the receiving ledgers. The supplementary scan found no removed ledger or evidence line for those addresses or Thumb pointer representations from the initial S9R shard to the upstream pin.

Restoring the four remaining recorded E6019 movements adds **`(0, 0, -4, +4)`** in UNMAPPED, LOCATED, DECOMPILED, SPEC_READY order. Applying only this correction to `a362fc80`, `(1217, 388, 12320, 42857)` becomes `(1217, 388, 12316, 42861)`. E6019's cumulative restoration then equals its 42 authored movements.

## Reproduce

Save the Python fence as `verify.py` in a temporary directory named by `PACKET` and run it from the repository root with Capstone 5.0.7 and the pinned Git objects. Supply two independent ILCE-6400 v2.00 extractions, each 16,674,456 ORIL bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, and the corrected SQLite index with SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" "$IMAGE_B" "$INDEX" > "$PACKET/receipt.json"
python -B "$PACKET/verify.py" "$IMAGE_B" "$IMAGE_A" "$INDEX" > "$PACKET/receipt-repeat.json"
cmp "$PACKET/receipt.json" "$PACKET/receipt-repeat.json"
```

Receipt SHA-256 `af77afc658a55f72db89df6d658bb4bd6566bc826117162bbcafdf22494ad83e`.

## Executable verifier

```python
"""Verify the four E6019 prose holds using pinned Git and read-only body hashes."""
import ast
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
from types import SimpleNamespace

import capstone
from capstone import arm

UPSTREAM, RECEIVER = "2ed05404", "a362fc80"
PRE24, BEFORE881, MERGE881, BATCH24 = "43389d96", "8577ce74", "feec43ba", "47d760e0"
AUTHOR, PREVIOUS = "e9f50318", "9cab417d"
SHARD = "docs/avcam-map/shards/S9R_residue.json"
COHORT = "docs/avcam-map/s4-band-upgrades-8.jsonl"
SOURCE = "docs/avcam-map/linked-v5-decompiled-functions-1.jsonl"
IMAGE_HASH = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_HASH = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
BASE = 0x635c6000
FIELDS = ("unmapped", "located", "decompiled", "spec_ready")
CASES = {
    "0x63b17850": (72, 10, 690, "0764", 133, "7a3b5f01", "its only indexed caller"),
    "0x63b1f614": (100, 11, 691, "0505", 85, "77062650", "SetGammaTable"),
    "0x63b2282c": (122, 13, 693, "2163", 220, "9064df4f", "OWNERS="),
    "0x63c15e04": (30, 37, 753, "2722", 64, "c4b60cff", "Callers found by"),
}


def git(*args):
    return subprocess.check_output(("git", *args))


def show(ref, path):
    return git("show", f"{ref}:{path}")


def counts(ref):
    result = json.loads(show(ref, SHARD))["functions"]
    return tuple(result[field] for field in FIELDS)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def row(ref, file, line):
    return json.loads(show(ref, file).splitlines()[line - 1])


def decoder_from_git():
    path = "tools/research/avcam_linked_v2_specs.py"
    source = ast.parse(show(UPSTREAM, path))
    function = next(node for node in source.body if isinstance(node, ast.FunctionDef)
                    and node.name == "decode_local_cfg_v2")
    scope = {"BASE": BASE, "Cs": capstone.Cs, "cs_arm": arm,
             "leaf": SimpleNamespace(AL=arm.ARM_CC_AL)}
    exec(compile(ast.Module(body=[function], type_ignores=[]), path, "exec"), scope)
    return scope[function.name]


def authenticate(images, index_address, size, expected_raw_or_cfg, body_insns):
    decode = decoder_from_git()
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    md.detail = True
    reports = []
    end = index_address + size
    for image in images:
        raw = sha(image[index_address-BASE:end-BASE])
        graph = decode(image, md, index_address, end, max_insns=2800)
        assert graph is not None
        pcs = sorted(graph[0])
        code = b"".join(next(md.disasm(image[pc-BASE:end-BASE], pc)).bytes for pc in pcs)
        ordered = sha(code)
        assert expected_raw_or_cfg in (raw, ordered), (hex(index_address), expected_raw_or_cfg, raw, ordered)
        if expected_raw_or_cfg == ordered:
            assert len(pcs) == body_insns
        reports.append({"raw_sha256": raw, "ordered_instruction_sha256": ordered,
                        "ordered_instructions": len(pcs), "ordered_bytes": len(code)})
    assert reports[0] == reports[1]
    return reports[0]


def main(image_a, image_b, index_file):
    images = [Path(name).read_bytes() for name in (image_a, image_b)]
    assert Path(image_a).resolve() != Path(image_b).resolve()
    assert all(len(image) == 16674456 and sha(image) == IMAGE_HASH for image in images)
    index = Path(index_file).resolve()
    assert sha(index.read_bytes()) == INDEX_HASH
    evidence = git("ls-tree", "-r", "--name-only", UPSTREAM, "docs/evidence").decode().splitlines()
    assert all(show(AUTHOR, COHORT) == show(ref, COHORT) for ref in (MERGE881, BATCH24, UPSTREAM, RECEIVER))
    assert tuple(after-before for before, after in zip(counts(PRE24), counts(AUTHOR))) == (0, 0, -42, 42)
    assert counts(BEFORE881) == counts(MERGE881) == counts(BATCH24)
    assert tuple(after-before for before, after in zip(counts(PRE24), counts(BATCH24))) == (0, 0, -509, 509)
    assert "restoring 199 disjoint function upgrades" in show(RECEIVER, "docs/map/qemu-a6400.md").decode()
    expected_deltas = ((0,0,-509,509),(-147,0,-103,250),(-181,244,-1320,1257),
                       (-10,0,-723,733),(-6,6,-775,775),(0,0,-51,51))
    observed = []
    for ref in git("rev-list","--reverse","--first-parent",f"{PRE24}..{UPSTREAM}").decode().splitlines():
        delta = tuple(after-before for before, after in zip(counts(ref+"^1"), counts(ref)))
        if any(delta):
            observed.append(delta)
    assert tuple(observed) == expected_deltas

    # Include odd Thumb-pointer representations when checking deleted rows or prose.
    keys = [int(key, 0) for key in CASES]
    all_forms = {f"{value:x}" for key in keys for value in (key, key | 1)}
    mentions = re.compile(rb"(?<![0-9a-f])(?:" + b"|".join(item.encode() for item in sorted(all_forms))
                          + rb")(?![0-9a-f])", re.I)
    historical = git("log", "--first-parent", "--diff-merges=first-parent", "--format=", "-p", "-U0",
                     "364e48ad..2ed05404", "--", "docs/evidence", "docs/archives", "docs/map/sources",
                     "docs/avcam-map/*functions*.jsonl", "docs/avcam-map/*upgrades*.jsonl",
                     "docs/avcam-map/*located*.jsonl", ":(exclude)docs/evidence/README.md")
    assert not [line for line in historical.splitlines()
                if line.startswith(b"-") and not line.startswith(b"---") and mentions.search(line)]
    for ref in git("rev-list", "--first-parent", f"4c855a43..{UPSTREAM}").decode().splitlines():
        notes = json.loads(show(ref, SHARD))["notes"]
        assert not any(mentions.search(str(note).encode()) for note in notes), ref

    receipt = {}
    pattern = "(0x|FUN_)(" + "|".join(key[2:] for key in CASES) + ")"
    prose = git("grep", "-inE", pattern, RECEIVER, "--", "docs/evidence", "docs/archives", "docs/map/sources")
    for key, (size, up_line, old_line, ev_id, ev_line, author, witness) in CASES.items():
        path, = [name for name in evidence if f"/{ev_id}-" in name]
        text = show(UPSTREAM, path).decode()
        context = text.splitlines()[ev_line - 1]
        assert witness in context and key[2:] in context
        assert key[2:] in show(author, path).decode()
        changed = git("diff-tree", "--no-commit-id", "--name-only", "-r", author).decode().splitlines()
        assert path in changed
        if SHARD in changed:
            assert counts(author) == counts(author+"^1")
        if ev_id == "0764":
            assert "4 of 25 shard-2A tags promoted" in text
        elif ev_id == "0505":
            assert "Strictly read-only static analysis" in text
            for update in ("585ee176", "016b3de5", "16e16516"):
                assert not git("diff", "--name-only", update+"^1", update, "--", SHARD)
        elif ev_id == "2163":
            assert "No new function credit is claimed." in text
        else:
            assert "Replay: original code runs from each entry to the callee boundary" in text
            assert "Callers found by the whole-image BL/B.W scan" in context
        old, fresh = row(PREVIOUS, SOURCE, old_line), row(AUTHOR, COHORT, up_line)
        assert old == row(PRE24, SOURCE, old_line) == row(RECEIVER, SOURCE, old_line)
        assert fresh == row(RECEIVER, COHORT, up_line)
        assert old["va"] == fresh["va"] == key
        assert "entry_va" not in old and "entry_va" not in fresh
        assert (old["state"], fresh["from_state"], fresh["state"]) == ("DECOMPILED", "DECOMPILED", "SPEC_READY")
        assert old["index_size"] == fresh["index_size"] == size
        address = int(key, 0)
        with sqlite3.connect(index.as_uri() + "?mode=ro", uri=True) as db:
            assert db.execute("select * from function where va<? and va+size>?",
                              (address + size, address)).fetchall() == [(address, size, "code", "prologue")]
        body = old["body_sha256"]
        assert body == fresh["body_sha256"]
        authentication = authenticate(images, address, size, body, fresh["body_insns"])
        # Match an exact credit key or native entry, rather than ordinary caller/callee references.
        key_pattern = '("(va|entry_va|start_va|index_va|func_va|native_entry)"[[:space:]]*:[[:space:]]*)("0x0*' + key[2:] + '"|' + str(address) + '[,}])'
        ledger_hits = git("grep", "-inE", key_pattern, RECEIVER, "--", "docs/avcam-map/*.jsonl").decode().splitlines()
        hits = sorted((line.split(":", 3)[1], int(line.split(":", 3)[2])) for line in ledger_hits)
        assert hits == [(SOURCE, old_line), (COHORT, up_line)], hits
        known_docs = {path, "docs/evidence/README.md", "docs/archives/readme-latest-progress-2026-11-15.md"}
        assert all(line.decode().split(":", 3)[1] in known_docs
                   for line in prose.splitlines() if key[2:] in line.decode().lower())
        receipt[key] = {"size": size, "body_sha256": body, "authenticated": authentication, "prior_line": old_line, "upgrade_line": up_line,
                        "prose_evidence": path, "prose_line": ev_line, "prose_author": author,
                        "source_commit": PREVIOUS, "authored_grade": "SPEC_READY", "booked_before": "DECOMPILED"}
    before = counts(RECEIVER)
    net = (0,0,-4,4)
    print(json.dumps({"receiver": RECEIVER, "upstream": UPSTREAM, "image_sha256": IMAGE_HASH,
                      "index_sha256": INDEX_HASH, "roster": receipt, "before": before, "delta": net,
                      "after": [x+y for x,y in zip(before,net)]}, indent=2))


if __name__ == "__main__":
    main(*sys.argv[1:])
```
