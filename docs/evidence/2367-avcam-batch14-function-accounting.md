# E2367 — Reconciliation of batch 14 function credits

The #717 merge at `fa7efbe8` omits the S9R function vectors from #700, #705, #709, #713, and #715. Their evidence survives. The counter correction is **(-64, +3, +1, +60)** in UNMAPPED, LOCATED, DECOMPILED, SPEC_READY order.

| Source | Authored contribution | Integrated contribution |
| --- | --- | --- |
| #699 / E7004, indexed start 0x639d35ee | (-1, 0, 0, +1) | (-1, 0, 0, +1) |
| #703, #708, #711, #712, #714 | (-4751, 0, 0, +4751) | (-4751, 0, 0, +4751) |
| #700 / E2348–E2350 | (-2, +1, 0, +1) | (0, 0, 0, 0) |
| #705 / E2351–E2354 | (-5, 0, 0, +5) | (0, 0, 0, 0) |
| #709 / E2355–E2358 | (-6, +1, 0, +5) | (0, 0, 0, 0) |
| #713 / E2359–E2361 | (-6, +1, +1, +4) | (0, 0, 0, 0) |
| #715 / E2362 | (-45, 0, 0, +45) | (0, 0, 0, 0) |

Every other batch-14 topic and the final rebuild have zero S9R function delta. The integrated sum moves `db7386ce` from (53923, 138, 481, 2240) to (49171, 138, 481, 6992). The five new ledgers contain 950, 1000, 1000, 1000, and 801 distinct SPEC_READY starts. Earlier ledgers survive unchanged. The corrected index verifies sizes and canonical S9R ownership. An exact hexadecimal address scan of the earlier evidence and map sources, with or without the 0x prefix, found no mentions of the new ledger starts.

The new ledgers have zero exact overlap with the 19 batch-14 manual starts, the 45 E2362 restoration starts, the wider E2362 roster, or the separately credited E7002 and E7004 starts. The E2362 vector is relative to the already partially integrated base and preserves the existing LOCATED and DECOMPILED totals. The 45 starts come from the final SPEC_READY entries in E2362's historical roster after excluding the two starts already carried in the base ledgers. Tag transitions remain outside the function vector.

The four pending starts from E2364 and E2365 also have zero overlap with the new ledgers. They are 0x63d90270, 0x63d90366, 0x6369df5c, and 0x63d5a92c.

## Proposal

Set the S9R function counters to **49107 / 141 / 482 / 7052**. The denominator remains 56,782. The dashboard moves from **59.59776260% to 59.62941677%** with this counter-only proposal. The proposal excludes pending E2364–E2365 credit.

The 45 restored addresses also match the full receipt emitted by the verifier in [E2362](2362-avcam-batch13-function-accounting.md). The audit compares the 19 recent function starts to the original grade changes recorded across E2348–E2361. E2363–E2366 form a separate research change on this branch. The four function entries from those records are checked for overlap and excluded from this correction.

## Reproduction

Save the Python block as `check.py`. From a clone containing the merged batch-14 history and its photographic follow-up at `cfa57b08`, set `INDEX` to the corrected ILCE-6400 v2.00 SQLite index produced by `python -m tools.research.avcam_indexer build "$IMAGE" --out "$INDEX_DIR"`. The stock image SHA-256 is `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. This check reads Git objects and the published index metadata. The two independent executions produced identical receipts.

```sh
PYTHONPATH=. python -B check.py "$INDEX" > receipt.json
```

Receipt SHA-256 is `3afbf014b5fd21711121b7161b61d1b14e24788235019d7c4bd6eb8a321f78a5`.

```python
"""Reconcile frozen batch-14 S9R accounting from Git and the corrected index."""
from collections import Counter
from functools import cache
import io
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tarfile

from tools.research import avcam_dashboard, avcam_shards

BASE, HEAD = "db7386ce", "fa7efbe8"
MAP = "docs/avcam-map"
SHARD = f"{MAP}/shards/S9R_residue.json"
STATES = ("UNMAPPED", "LOCATED", "DECOMPILED", "SPEC_READY")
MANUAL = """
700 2348 63db8530 S
700 2348 63db5ca2 L
705 2351 63bb872c S
705 2352 63bb8900 S
705 2353 63bb8c64 S
705 2354 63dbb666 S
705 2354 63dbb676 S
709 2355 63bb862c S
709 2356 63977c6c S
709 2357 63ba62e4 L
709 2357 63dbb684 S
709 2358 63ae5b50 S
709 2358 63ae5bc8 S
713 2359 63bb8a9c S
713 2360 63977d44 S
713 2361 63ae5c10 D
713 2361 63ae5d24 L
713 2361 63ae5ba0 S
713 2361 63d902c6 S
pending 2364 63d90270 S
pending 2364 63d90366 D
pending 2365 6369df5c D
pending 2365 63d5a92c D
699 7004 639d35ee S
"""

@cache
def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()

def show(ref, path):
    return git("show", f"{ref}:{path}")

def vec(ref):
    counts = json.loads(show(ref, SHARD))["functions"]
    return [counts[state.lower()] for state in STATES]

def delta(before, after):
    return [y-x for x,y in zip(vec(before),vec(after))]

def evidence(ref, eid):
    names = git("ls-tree", "--name-only", f"{ref}:docs/evidence").splitlines()
    name, = (name for name in names if name.startswith(f"{eid}-"))
    return show(ref, f"docs/evidence/{name}")

def ledgers(ref):
    result = {}
    for path in git("ls-tree", "--name-only", f"{ref}:{MAP}").splitlines():
        if not path.endswith(".jsonl") or "-functions" not in path:
            continue
        for line in show(ref, f"{MAP}/{path}").splitlines():
            row = json.loads(line)
            va = int(str(row["va"]), 0)
            assert va not in result, (path, hex(va))
            result[va] = (path, row)
    return result

def vector(rows):
    counts = Counter()
    for old, new in rows:
        counts[old] -= 1
        counts[new] += 1
    return [counts[state] for state in STATES]

old, merged = ledgers(BASE), ledgers(HEAD)
assert all(merged[va] == row for va, row in old.items())
new = {va: pair for va, pair in merged.items() if va not in old}
assert len(new) == 4751
prior = {}
for pr, eid, va, size, before, after in re.findall(
        r"^(\d+) (\d+) (0x[0-9a-f]+) (\d+) (\w+) (\w+)$", evidence(HEAD, 2362), re.M):
    prior[int(va, 16)] = (eid, int(size), before, after)
batch13 = {va: row for va, row in prior.items() if row[3] == "SPEC_READY" and va not in old}
assert len(batch13) == 45
roster = {}
for line in MANUAL.strip().splitlines():
    pr, eid, address, grade = line.split()
    va = int(address, 16)
    assert va not in roster
    ref = "cfa57b0815ed1da8b46c63f649a629b74d29fd1f" if pr == "pending" else HEAD
    assert hex(va) in evidence(ref, eid).lower()
    roster[va] = (pr, eid, next(state for state in STATES if state.startswith(grade)))

with sqlite3.connect(Path(sys.argv[1]).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
    sig = avcam_shards._signals(db)
    assert len(sig["functions"]) == 58144
    assert sig["meta"]["image_sha256"] == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
    owners = avcam_shards._propagate(avcam_shards._own_domains(sig), sig)
    sizes = dict(db.execute("SELECT va,size FROM function"))
for va in new.keys() | roster.keys() | prior.keys():
    assert va in sizes and owners.get(va, "9R") == "9R", hex(va)
for va, (name, row) in new.items():
    assert row["shard"] == "9R" and row["state"] == "SPEC_READY"
    assert row["index_size"] == sizes[va]
for va, (_, size, _, _) in prior.items():
    assert size == sizes[va]
assert not (roster.keys() & old.keys() or roster.keys() & prior.keys())

dag_prs = dict(zip((703,708,711,712,714), range(3,8)))
steps = {}
for commit in git("rev-list", "--first-parent", "--reverse", f"{BASE}..{HEAD}^2").splitlines():
    parents = git("show", "-s", "--format=%P", commit).split()
    title = git("show", "-s", "--format=%s", commit)
    integrated = delta(parents[0],commit)
    if len(parents) == 1:
        assert integrated == [0]*4
        continue
    pr = int(re.search(r"#(\d+)",title)[1])
    topic = parents[1]
    owned = [("UNMAPPED", grade) for p, _, grade in roster.values() if p == str(pr)]
    if pr in dag_prs:
        name = f"dag-functions-{dag_prs[pr]}.jsonl"
        rows = [va for va, (path, _) in new.items() if path == name]
        assert show(topic, f"{MAP}/{name}") == show(HEAD, f"{MAP}/{name}")
        owned = [("UNMAPPED","SPEC_READY")]*len(rows)
    if pr == 715:
        owned = [("UNMAPPED","SPEC_READY")]*len(batch13)
    authored = delta(topic+"^1", topic) if pr == 700 else delta(git("merge-base", *parents), topic)
    if pr == 700:
        # The topic head merges the base. Its first parent is the authored commit.
        authored = delta(topic+"^1^1", topic+"^1")
    expected = vector(owned)
    assert authored == expected, (pr, authored, expected)
    assert integrated == (expected if pr in dag_prs or pr == 699 else [0]*4), pr
    steps[pr] = dict(merge=commit, topic=topic, authored=authored, integrated=integrated)
assert vec(HEAD) == vec(HEAD+"^2")
assert [sum(step["integrated"][i] for step in steps.values()) for i in range(4)] == delta(BASE, HEAD)
assert 0x639d35ee not in new

# Surface historical mentions for independent review of possible prior credit.
old_mentions = {}
archive = subprocess.check_output(["git", "archive", BASE, "docs/evidence", "docs/map/sources"])
with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
    for item in bundle:
        if not item.isfile() or not item.name.endswith((".md", ".toml")):
            continue
        body = bundle.extractfile(item).read().decode(errors="replace").lower()
        hits = {int(match, 16) for match in re.findall(r"(?<![0-9a-z])(?:0x)?[0-9a-f]{8}(?![0-9a-z])", body)}
        if hits & new.keys():
            old_mentions[item.name] = sorted(hex(va) for va in hits & new.keys())
assert not old_mentions, old_mentions
assert not (new.keys() & prior.keys())
assert not (new.keys() & roster.keys())
assert 0x63a77fa2 not in new

adjustments = [("UNMAPPED", "SPEC_READY") for va in batch13 if va not in new]
adjustments += [("UNMAPPED", grade) for va,(pr,_,grade) in roster.items()
                if pr not in {"pending", "699"} and va not in new]
correction = vector(adjustments)
proposal = [x+y for x,y in zip(vec(HEAD),correction)]
shards = {}
for name in git("ls-tree", "--name-only", f"{HEAD}:{MAP}/shards").splitlines():
    shard = json.loads(show(HEAD, f"{MAP}/shards/{name}"))
    shards[shard["domain"]] = shard
score = avcam_dashboard.compute(shards)["overall"] * 100
shards["9R"]["functions"].update(zip((state.lower() for state in STATES),proposal))
proposed_score = avcam_dashboard.compute(shards)["overall"] * 100
print(json.dumps(dict(states=STATES, base=vec(BASE), merged=vec(HEAD), steps=steps,
    old_mentions=old_mentions, ledger_counts=Counter(name for name,_ in new.values()), correction=correction,
    proposal=proposal, score=score, proposed_score=proposed_score,
    prior_roster={hex(va): [*row,new.get(va,(None,))[0], va in batch13]
                  for va,row in sorted(prior.items())},
    roster={hex(va): [*row,sizes[va],new.get(va,(None,))[0]]
            for va,row in sorted(roster.items())}), indent=2))
```
