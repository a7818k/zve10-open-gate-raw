# E2626 — Reconcile 34 repeated S9R function promotions

Batch 23 credited 36 existing `DECOMPILED` functions when E6012 established their `SPEC_READY` grade. Later batches credited the same transition again for 34 of those fixed keys. Removing the second booking adds 34 to the aggregate `DECOMPILED` count and subtracts 34 from `SPEC_READY`. Each of the 34 individual keys retains its earned `SPEC_READY` grade.

## Original and repeated bookings

The E6012 upgrade ledger gives a fixed address, native entry and indexed size for each row. Its historical format omits the grade fields and body digest. The author recorded two files. The 235 fresh entries account for 226 new `DECOMPILED` and nine new `SPEC_READY` bookings. Subtracting these from the authored movement of `(−235, 0, +190, +45)` leaves exactly 36 `DECOMPILED → SPEC_READY` transitions. The verifier locates one earlier `DECOMPILED` ledger row of matching size for each key. Those rows are present before the integration and survive batch 23. [E6012](6012-avcam-9r-s4-band-unmapped-sweep-and-upgrades.md)

The first integration at `a77cb590` carries the exact E6012 vector. The eight counter-bearing movements on the integration branch sum to the actual batch-23 first-parent movement at `5fcef14f`. The two columns below identify where each later author introduced the repeated transitions and where those transitions entered the upstream aggregate.

| Later ledger | Authored commit | First booked merge | Distinct repeats |
| --- | --- | --- | ---: |
| E6021 functions-3 | `0a6200f1` | `c461ff74` | 4 |
| E6022 functions-4 | `4a0736d3` | `eb5b02ff` | 23 |
| E6023 upgrades-9 | `7e3d1264` | `eb5b02ff` | 3 |
| E6024 upgrades-10 | `80f315c6` | `eb5b02ff` | 2 |
| E6026 upgrades-12 | `1b024051` | `98d0fdf1` | 2 |

Every later row explicitly records the transition. Summing **all** entries in each later file reproduces its author's entire counter change. The original and later rows agree on fixed key and indexed size. This establishes identity for the dashboard inventory. The receipt gives both source lines, the earlier grade and the two commit references per repeated key. E6012's other two keys, `0x63c029b8` and `0x63c2367c`, occur once in the audited promotions.

## Carry into main

The verifier reconciles all 23 first-parent intervals from batch 23 through `2ed05404`. The batch-31 repair at `9795c928` restores 23 separate E6029 promotions. The E6019 and E7043 restoration rosters, the E6011 selector roster and its eight additional keys, and the 21 early manual keys reconciled in E2462 are disjoint from this cohort. E2460 and E2462 each retain their separate corrections. [E2460](2460-avcam-reconcile-376-duplicated-settings-promotions.md) · [E2462](2462-avcam-pre-batch-function-counter-reconciliation.md)

Batch 37 took the exact S9R shard blob from photographic PR #1131. From `2ed05404` to `3f861ca7`, the 74 newly included notes account for the entire four-grade movement. The check separates earlier aggregate corrections from individual address-based promotions. It also reproduces the three subsequent topic commits through `e0b95f51` and checks their fixed keys for overlap. Both revisions therefore need the same single correction.

| Pre-correction revision | UNMAPPED | LOCATED | DECOMPILED before → after | SPEC_READY before → after |
| --- | ---: | ---: | ---: | ---: |
| Main `3f861ca7` | 1,144 | 386 | 12,711 → 12,745 | 42,541 → 42,507 |
| Topic `e0b95f51` | 1,136 | 387 | 12,707 → 12,741 | 42,552 → 42,518 |

Shard 9R contains 56,782 function candidates. Across the fixed inventory of 58,144 functions the score changes by `−34 × (1 − 0.6) × 30 / 58,144 = −0.007017061090` percentage points. Apply this correction once when combining branches.

## Reproduction

Use Python 3.10 or later in a full Git clone containing the historical objects. The main result requires only the history reachable from `3f861ca7`. The second invocation also requires the topic commit `e0b95f51`. Run from either checkout with a temporary directory in `PACKET`. Save the verifier below as `$PACKET/reconcile2626.py`. The command extracts its shared helper from the pinned, tracked E2460 evidence file. The verifier checks the helper's SHA-256, rejects disabled assertions, and reads all evidence from the named Git trees.

```sh
set -eu
git show 3f861ca7:docs/evidence/2460-avcam-reconcile-376-duplicated-settings-promotions.md |
    awk '/^## audit2460.py$/ { header=1; next }
         header && /^```python$/ { printing=1; next }
         printing && /^```$/ { exit }
         printing { print }' > "$PACKET/audit2460.py"
python3 -B "$PACKET/reconcile2626.py" 3f861ca7 > "$PACKET/main.json"
python3 -B "$PACKET/reconcile2626.py" e0b95f51 > "$PACKET/topic.json"
```

| Revision | Receipt SHA-256 |
| --- | --- |
| `3f861ca7` | `3e13009483ca47ec22b449c0382e4a4096aca914a4e1fd0df2ea2879ce745efe` |
| `e0b95f51` | `168e748d27c12d76a1fccc63b292286df78b7a0c06af378bc6ec9cde09c2d6b0` |

## reconcile2626.py

```python
"""Reconcile the implicit E6012 upgrades at either reviewed pre-correction pin."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re

import audit2460 as history


MAIN = "3f861ca7dd9e269a45c7a616f0c1197beb9af318"
TOPIC = "e0b95f5100dbab708b6705abf77a32a341137e31"
ORIGINAL = history.AUTHORED_REFS["E6012"]
MERGE = "a77cb590c47a8971ffde1ee573045ea8aa9ae91b"
LATER = (
    ("E6021", "functions-3", "c461ff74", 4),
    ("E6022", "functions-4", "eb5b02ff", 23),
    ("E6023", "upgrades-9", "eb5b02ff", 3),
    ("E6024", "upgrades-10", "eb5b02ff", 2),
    ("E6026", "upgrades-12", "98d0fdf1", 2),
)
# Non-addressed aggregate notes between batch 36 and batch 37. E2413
# summarizes the addressed photographic rebase notes already in this interval.
AGGREGATES = {
    2413: (0, 0, 0, 0), 2415: (0, 0, -199, 199), 2417: (-28, 0, 27, 1),
    2418: (-19, 0, 19, 0), 2419: (0, 0, -4, 4), 2421: (-29, 0, 5, 24),
    2460: (0, 0, 376, -376), 2462: (6, 0, 10, -16),
}
ADDRESS = re.compile(r"0x[0-9a-f]{8}", re.I)
MOVE = re.compile(r"\b(UNMAPPED|LOCATED|DECOMPILED) (?:->|to) (LOCATED|DECOMPILED|SPEC_READY)\b")


def objects(ref, suffix):
    return history.decode_rows(ref, history.ROOT + "s4-band-" + suffix + ".jsonl")


def note_movement(before, after, protected_keys, aggregate_notes):
    old = json.loads(history.blob(before, history.SHARD))["notes"]
    new = json.loads(history.blob(after, history.SHARD))["notes"]
    assert set(old) <= set(new)
    added = [note for note in new if note not in old]
    combined = []
    used = set()
    for note in added:
        number = int(re.match(r"^E(\d+)", note)[1])
        if number in aggregate_notes:
            assert number not in used
            used.add(number)
            combined.append(aggregate_notes[number])
            continue
        vector = Counter()
        changes = list(MOVE.finditer(note))
        assert changes, note
        for match in changes:
            sentence = note[note.rfind(".", 0, match.start()) + 1:match.start()]
            fixed_keys = ADDRESS.findall(re.sub(r"\([^)]*\)", "", sentence))
            assert fixed_keys and protected_keys.isdisjoint(map(history.normal, fixed_keys)), note
            vector[match[1]] -= len(fixed_keys)
            vector[match[2]] += len(fixed_keys)
        combined.append(tuple(vector[grade] for grade in history.STATES))
    assert used == aggregate_notes.keys()
    total = history.add(*combined)
    assert total == history.sub(history.counts(after), history.counts(before))
    return {"from": before, "to": after, "notes": len(added), "delta": total}


def document(ref, evidence):
    path, = [
        path for path in history.git("ls-tree", "-r", "--name-only", ref, "docs/evidence").splitlines()
        if path.startswith("docs/evidence/" + str(evidence) + "-")
    ]
    return history.blob(ref, path)


def verify(target):
    assert target in {MAIN, TOPIC}
    helper_digest = hashlib.sha256(Path(history.__file__).read_bytes()).hexdigest()
    assert helper_digest == "9541cd931fc952cd9214dac1e29c08a4353c8f91e6126548fc19d22608031bd3"
    source = objects(ORIGINAL, "upgrades-1")
    original = {history.normal(row["va"]): (i, row) for i, row in enumerate(source, 1)}
    assert len(source) == len(original) == 36
    assert all("state" not in row and "from_state" not in row for row in source)
    fresh = objects(ORIGINAL, "functions-1")
    assert len(fresh) == len({row["va"] for row in fresh}) == 235
    assert Counter(row["state"] for row in fresh) == {"DECOMPILED": 226, "SPEC_READY": 9}
    assert set(original).isdisjoint(history.normal(row["va"]) for row in fresh)
    assert history.delta(ORIGINAL) == history.add((-235, 0, 226, 9), (0, 0, -36, 36))
    assert history.delta(MERGE) == history.delta(ORIGINAL)
    history.ancestor(ORIGINAL, MERGE)
    path = history.ROOT + "s4-band-upgrades-1.jsonl"
    for ref in (MERGE, history.BATCH23, MAIN, target):
        assert history.blob(ref, path) == history.blob(ORIGINAL, path)

    # Check the earlier DECOMPILED prerequisite for each upgrade, including its
    # position in the receiving side before the first integration.
    prior = {}
    files = history.git("ls-tree", "-r", "--name-only", ORIGINAL + "^1", history.ROOT).splitlines()
    for filename in files:
        if not re.search(r"(?:functions|upgrades)(?:-\d+)?\.jsonl$", filename):
            continue
        rows = history.decode_rows(ORIGINAL + "^1", filename)
        for line, row in enumerate(rows, 1):
            key = history.normal(row["va"])
            if key not in original:
                continue
            assert key not in prior and row["state"] == "DECOMPILED" and row["shard"] == "9R"
            assert row["index_size"] == original[key][1]["index_size"]
            for ref in (MERGE + "^1", history.BATCH23, target):
                assert history.decode_rows(ref, filename)[line - 1] == row
            prior[key] = {"ledger": filename, "line": line}
    assert prior.keys() == original.keys()

    intervals = history.git("rev-list", "--first-parent", "--reverse", history.BASE + ".." + history.MAIN).splitlines()
    assert len(intervals) == 23
    for commit in intervals:
        terms = history.BOOKED.get(commit[:8], {})
        for name, vector in terms.items():
            history.ancestor(history.AUTHORED_REFS[name], commit)
            assert history.delta(history.AUTHORED_REFS[name]) == vector
        assert history.delta(commit) == history.add(*terms.values())
    assert history.BOOKED[history.BATCH23[:8]]["E6012"] == history.delta(ORIGINAL)
    integration = history.git("rev-list", "--reverse", "--first-parent",
                              history.BASE + ".." + history.BATCH23 + "^2").splitlines()
    actual = [history.delta(commit) for commit in integration if any(history.delta(commit))]
    assert MERGE in integration and len(actual) == 8
    assert Counter(actual) == Counter(history.BOOKED[history.BATCH23[:8]].values())
    assert history.add(*actual) == history.delta(history.BATCH23)
    repair = "9795c928f89e6c7f9a9324b1f55852daf1d81c07"
    assert history.delta(repair) == history.delta(history.AUTHORED_REFS["E6029"]) == (0, 0, -23, 23)
    history.ancestor(repair, history.MAIN)

    claimed = {}
    for number, suffix, merge, expected in LATER:
        authored = history.AUTHORED_REFS[number]
        filename = history.ROOT + "s4-band-" + suffix + ".jsonl"
        rows = history.decode_rows(authored, filename)
        assert history.movement(rows) == history.delta(authored) == history.BOOKED[merge][number]
        assert all(history.blob(authored, filename) == history.blob(ref, filename)
                   for ref in (merge, history.MAIN, MAIN, target))
        hits = 0
        for line, row in enumerate(rows, 1):
            key = history.normal(row["va"])
            if key not in original:
                continue
            assert row["from_state"] == "DECOMPILED" and row["state"] == "SPEC_READY"
            first_line, first = original[key]
            assert key not in claimed and row["shard"] == "9R" and row["index_size"] == first["index_size"]
            claimed[key] = {"prior": prior[key], "original_line": first_line, "native_entry": first["entry_va"],
                            "size": row["index_size"], "evidence": number, "second_line": line,
                            "ledger": filename, "authored": authored, "merge": history.git("rev-parse", merge).strip()}
            hits += 1
        assert hits == expected
    assert len(claimed) == 34 and original.keys() - claimed.keys() == {0x63c029b8, 0x63c2367c}

    protected = set(original)
    for row in source:
        protected.update(history.aliases(row))
    exclusions = set(history.E2458)
    for ref, _, paths, _ in history.TOPICS.values():
        for filename in paths:
            for row in history.decode_rows(ref, history.ROOT + filename):
                exclusions.update(history.aliases(row))
    original_test = history.blob(history.E6011, "tests/test_avcam_s9r_s4_band_setting_and_depthmap.py")
    extra_text = original_test.split("NON_LEDGER_8_FUNCTIONS = (", 1)[1].split(")", 1)[0]
    extra_keys = set(map(history.normal, ADDRESS.findall(extra_text)))
    assert len(extra_keys) == 8
    exclusions.update(extra_keys)
    for row in history.decode_rows(history.E6011, history.SETTINGS):
        exclusions.update(history.aliases(row))
    reconciliation, = [line for line in document(target, 2462).splitlines() if line.startswith("The six keys are")]
    manual = set(map(history.normal, ADDRESS.findall(reconciliation)))
    assert len(manual) == 21 and history.E2458 <= manual
    exclusions.update(manual)
    for row in objects(history.AUTHORED_REFS["E6029"], "upgrades-15"):
        exclusions.update(history.aliases(row))
    assert protected.isdisjoint(exclusions)
    assert history.blob(MAIN, history.SHARD) == history.blob("4ba760fe", history.SHARD)
    final = [note_movement(history.MAIN, MAIN, protected, AGGREGATES)]
    if target != MAIN:
        history.ancestor(MAIN, target)
        for ref in history.git("rev-list", "--reverse", "--first-parent", MAIN + ".." + target).splitlines():
            final.append(note_movement(ref + "^1", ref, protected, {}))
    correction = (0, 0, len(claimed), -len(claimed))
    return {"target": target, "booked_intervals": len(intervals), "post_batch_36": final,
            "original": ORIGINAL, "batch_31_repair": repair,
            "duplicates": {hex(key): claimed[key] for key in sorted(claimed)}, "delta": correction,
            "recorded": history.counts(target), "corrected": history.add(history.counts(target), correction)}


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision", help="Reviewed pre-correction revision 3f861ca7 or e0b95f51")
    args = parser.parse_args()
    print(json.dumps(verify(history.git("rev-parse", args.revision + "^{commit}").strip()), indent=2))
```
