# E2458 — Trace six historical S9R function counter overlaps

Six fixed S9R keys received an early manual booking and a later batch-23 booking. The initial merge and the later twenty-three snapshots can be reconciled to their authored changes. Several intervening integrations used stale totals. The available trace leaves open whether every early booking reached batch 23. This record changes **zero counters**.

If all six early counts survived, the aggregate adjustment would be **(+6, 0, −5, −1)** in UNMAPPED, LOCATED, DECOMPILED, SPEC_READY order. Applying that vector alone at upstream pin `2ed05404` would change (1268, 391, 12491, 42632) to (1274, 391, 12486, 42631). The six keys retain their individually verified grades.

## Exact keys

| Fixed key | Booked before batch 23 | Authored treatment in batch 23 | Correct contribution at batch 23 | Highest grade on upstream | Highest grade on topic |
| --- | --- | --- | --- | --- | --- |
| `0x63ad04dc` | E1788 SPEC_READY | E7036 UNMAPPED → SPEC_READY | Retain SPEC_READY | SPEC_READY | SPEC_READY |
| `0x63ba8d24` | E1788 DECOMPILED | E7036 UNMAPPED → DECOMPILED | Retain DECOMPILED | DECOMPILED | SPEC_READY via E2407 |
| `0x63bd99c8` | E1789 DECOMPILED | E6011 restoration UNMAPPED → SPEC_READY | DECOMPILED → SPEC_READY | SPEC_READY | SPEC_READY |
| `0x63bd9a64` | E1789 DECOMPILED | E6011 restoration UNMAPPED → SPEC_READY | DECOMPILED → SPEC_READY | SPEC_READY | SPEC_READY |
| `0x638e6180` | E1790 DECOMPILED | E7036 UNMAPPED → DECOMPILED | Retain DECOMPILED | SPEC_READY via E7042 | SPEC_READY |
| `0x638e6278` | E1790 DECOMPILED | E7036 UNMAPPED → SPEC_READY | DECOMPILED → SPEC_READY | SPEC_READY | SPEC_READY |

The earlier manual bookings are `d9237c24`, `4e7480b1` and `14a1d5e8`. Their integration at `0c8a89cf` changed the first-parent counts by (−7, +1, +5, +1). This consists of the three two-entry bookings and a separate (−1, +1, 0, 0) display locate at `96bc4b99`. All three bookings are ancestors of batch-22 upstream `4c855a43`. Their original counter changes account for one SPEC_READY and five DECOMPILED entries. Batch 23 booked the six later contributions as `(−6, 0, +2, +4)`. Applying the correct prior grades yields `(0, 0, −3, +3)` for the six incoming contributions. Both accounts include the three real promotions. The difference between those vectors is the conditional adjustment above. E7042's later exact-key promotion of `0x638e6180` retains the same body digest as its DECOMPILED row and was booked in batch 24. E2407's independent topic promotion of `0x63ba8d24` also stands.

## Integration trace

The original E6011 counters were omitted by the batch-21 rebuild. E7036's authors added them back to their own three ledger vectors. The verifier derives the three ledgers' grade movements from each row, checks the original E6011 vector, and confirms that their sum equals E7036's actual authored counter change. It then verifies from Git parents that batch 23 took the complete E7036 vector with its seven peers.

For every first-parent commit after batch 23 through immutable upstream `2ed054042736695f1dce2ded0bd6491611523475`, the verifier remeasures each E2415 component from its authored Git parents, checks whether that source commit is in the receiving commit's history, and checks its sum against the receiving counters. The 23-commit trace includes the original batch-23 merge, the later E7042 promotion and all subsequent merges through batch 36. Every interval matches exactly. The evidence supports a surviving duplicate in the published counters. An intermediate integration merge with a temporary counter mismatch does not establish a separate surviving correction.

The optional topic check pins `805948176fb0a4e7128b9cf371d33c3e980874c8`. It verifies the topic's function-counter steps, the two restoration allocations and their separation from the six keys. The 287 historical restorations are already in the topic, with net vector `(−76, 0, −152, +228)`. Applying the conditional six-key adjustment alone would move that pinned topic from `(1152, 386, 12341, 42903)` to `(1158, 386, 12336, 42902)`.

## Scope

The audit compares each structured function key at its highest explicit grade, with the two E2421 native-entry holds excluded from their disputed E7043 rows. Function shard totals also contain manually credited keys, superseding grades and historical adjustments whose complete per-key mapping is unavailable. The raw per-shard differences do not by themselves establish further missing or duplicate credit. In particular, the pre-batch-23 snapshots between `0c8a89cf` and `4c855a43` need an authored accounting trace wherever a merge replaced its first-parent totals. Ancestry and a nondecreasing aggregate cannot establish survival of a particular booking. The hypothetical counts emitted by the verifier support a later reconciliation.

[E2462](2462-avcam-pre-batch-function-counter-reconciliation.md) reconciles the intervening 73 first-parent snapshots and books the resulting adjustment.

## Reproduction

Save the accompanying program as `reconcile2458.py` in a temporary directory designated by `PACKET`. Use assertion-enabled Python 3.10 or later and run from a Git clone containing the pinned upstream and authored source objects. The optional topic command requires the pinned topic object as well. The replay uses Git objects and Python's standard library.

```sh
python3 -B "$PACKET/reconcile2458.py" > "$PACKET/2458-main.json"
python3 -B "$PACKET/reconcile2458.py" --topic > "$PACKET/2458-topic.json"
shasum -a 256 "$PACKET"/2458-*.json
```

The upstream receipt has SHA-256 `509b03999ac2c9bd5c0a3c2995c980ca99b1ff440ba5211c49b09d5ffd21203f`. The optional topic receipt has SHA-256 `0c981ad0d5fd0f3cba92e5bbcd62fe5fa33ffac8fc666b9d3483a2f3c66424f3`.

## reconcile2458.py

```python
"""Reconcile the six E2410 duplicate counter contributions using pinned Git objects."""
from functools import lru_cache
import argparse
import json
from subprocess import check_output
import re

BASE = "4c855a4330ab3b86da7a35988d92831e57c91373"
UPSTREAM = "2ed054042736695f1dce2ded0bd6491611523475"
TOPIC = "805948176fb0a4e7128b9cf371d33c3e980874c8"
SHARD = "docs/avcam-map/shards/S9R_residue.json"
STATES = ("UNMAPPED", "LOCATED", "DECOMPILED", "SPEC_READY")
U, L, D, S = range(4)
ZERO = (0, 0, 0, 0)
KEYS = (
    ("0x63ad04dc", S, S, "E1788", "E7036"),
    ("0x63ba8d24", D, D, "E1788", "E7036"),
    ("0x63bd99c8", D, S, "E1789", "E6011"),
    ("0x63bd9a64", D, S, "E1789", "E6011"),
    ("0x638e6180", D, D, "E1790", "E7036"),
    ("0x638e6278", D, S, "E1790", "E7036"),
)
MANUAL = {
    "E1788": ("d9237c24", (-2, 0, 1, 1)),
    "E1789": ("4e7480b1", (-2, 0, 2, 0)),
    "E1790": ("14a1d5e8", (-2, 0, 2, 0)),
}
# Topic-only counter allocations are distinct from the mainline correction.
TOPIC_STEPS = (
    ("2ed05404", "a362fc80", (-51, -3, -171, 225)),
    ("a362fc80", "c8e3fd4b", (-48, 0, 20, 28)),
    ("c8e3fd4b", "078f8280", (-5, 0, -1, 6)),
    ("078f8280", "b466cc5d", (-2, 0, 0, 2)),
    ("b466cc5d", "1c83d8e0", (-4, 0, -1, 5)),
    ("1c83d8e0", "6cb74478", (-1, 0, 0, 1)),
    ("6cb74478", "d39fa953", (0, 0, -1, 1)),
    ("d39fa953", "65ef8e79", (-2, 0, 1, 1)),
    ("65ef8e79", TOPIC, (-3, -2, 3, 2)),
)


# Published merge allocation from E2415. Each component is remeasured from its Git parents.
COMPONENTS = {'5fcef14f': {'E6012': (-235, 0, 190, 45),
              'E7036': (-1601, 0, -171, 1772),
              'E6013': (0, 0, -237, 237),
              'E7038': (-271, 0, 115, 156),
              'E7039': (-587, 0, 378, 209),
              'E6014': (-24, 0, -100, 124),
              'E7040': (0, 0, -1550, 1550),
              'E6015': (0, 0, -116, 116)},
 '43389d96': {'E6016': (0, 0, -220, 220), 'E6017': (0, 0, -89, 89), 'E6018': (0, 0, -58, 58)},
 '47d760e0': {'E7042': (0, 0, -509, 509)},
 'c461ff74': {'E6021': (-147, 0, -103, 250)},
 'eb5b02ff': {'E6022': (-13, 0, -149, 162),
              'E6023': (0, 0, -203, 203),
              'E3107': (-161, 150, 0, 11),
              'E6024': (0, 0, -40, 40),
              'E5015': (-7, 94, -175, 88),
              'E3108': (0, 0, -225, 225),
              'E5016': (0, 0, -162, 162),
              'E3109': (0, 0, -62, 62),
              'E6025': (0, 0, -38, 38),
              'E3110': (0, 0, -66, 66),
              'E5017': (0, 0, -57, 57),
              'E3111': (0, 0, -143, 143)},
 '98d0fdf1': {'E7047': (-10, 0, -457, 467),
              'E6026': (0, 0, -131, 131),
              'E5018': (0, 0, -47, 47),
              'E3112': (0, 0, -50, 50),
              'E6027': (0, 0, -38, 38)},
 '5aafdd87': {'E6028': (0, 0, -25, 25),
              'E5019': (0, 0, -52, 52),
              'E3113': (0, 0, -271, 271),
              'E7049': (-6, 6, -427, 427)},
 '0c505925': {'E5020': (0, 0, -28, 28), 'E6029': (0, 0, -23, 23)}}
AUTHORED = {'E3107': 'b0f81fd40a89e16746a11d798d8fb8162bd450c3',
 'E3108': 'c038ea83b92a1eb740fdc6a53855a263409321fc',
 'E3109': 'dde504c2e80aa743d24351764e50d55ec2c8f980',
 'E3110': '8d7c6c33913aa936b94c6881613e4019e3b7d233',
 'E3111': '606d1cf4b2b7572c9740c482bb4b13c0660942b4',
 'E3112': '26fbd503eaf1262f00af104c2ea2bd56e95aa4eb',
 'E3113': 'ed693d3788606ee4470fd5ccb3d9ec195529d3a1',
 'E5015': 'e5f549f615d8c7e2e085693b4cc8e0654689b4f5',
 'E5016': 'ec4195bf2e4479077a7ce2deceb1bce145537f0d',
 'E5017': '32f1c13641c3efc1b5fe72dfd0aa838569ba71f0',
 'E5018': '3b93cdfd549bfb811b4229974929102bfe577fec',
 'E5019': 'c497fcaeb6509825e0ef78665916c0e75217236d',
 'E5020': 'cfe088d46edbb65c5fe6ecce7c4e842257a6ec66',
 'E6012': '7ad203df98e1805754306daf1213616e69576398',
 'E6013': '95701f2bbeef89c0ee9840a3943fdffaccf71008',
 'E6014': 'b7248d2fecdea4460c7b136c1166be40846a2c12',
 'E6015': '2140150d993fefa63dc060d7b900c901828acf88',
 'E6016': '5c4a6986c360441ab1f0d1cf8a5afad8bec346e8',
 'E6017': '2501f4f72457c7289cd065383fa8c30b0980b74f',
 'E6018': '0278ec08a53d3eba19620601737c947ae186c9cc',
 'E6021': '0a6200f1c016f39f85625c29d23a6f828efa6633',
 'E6022': '4a0736d32edba699b776215e2bdd9de13362c161',
 'E6023': '7e3d12645d3eca2179ac2c076646a6c6c1c8b177',
 'E6024': '80f315c6e97bcec53c09b90e70d2b03098e86fbe',
 'E6025': '5500c55b58f535173fff3e257ae041881e575a41',
 'E6026': '1b024051225d2ceee71bbb4d0b75f63e49e271d7',
 'E6027': '2eed8a89a206b2699d7c10d42277ab0258177bd5',
 'E6028': 'e8225835d89c0e6a532fc58e65a5c8ae6c2db190',
 'E6029': 'dcf55dd23ce5cd102bda4a1e85fe4612fdd4c6e2',
 'E7036': '9cab417dc58f923388e87d62687f8f3c8ff0ec91',
 'E7038': '5d2b750d423c0d6b082896defb4a3d083c5d2cef',
 'E7039': '6ae969114537d8ccd9506f7c1b1ae8ca7da32cfa',
 'E7040': 'f7e7fb393f8096d560ce7bec324c31811a40a9d8',
 'E7042': 'ae308a8690876ad5da028e92168367695f304035',
 'E7047': '5437272fccd4fd89ed6cb2f045fc0a08ee820271',
 'E7049': '6097217fa83c7c97b79152c8503d8d923e86a53c'}


def git(*args):
    return check_output(("git", *args), text=True)


def add(*vectors):
    return tuple(map(sum, zip(ZERO, *vectors)))


def sub(left, right):
    return tuple(a-b for a,b in zip(left,right,strict=True))


@lru_cache(maxsize=None)
def counts(revision):
    f = json.loads(git("show", f"{revision}:{SHARD}"))["functions"]
    values = tuple(f[name.lower()] for name in STATES)
    assert sum(values) == f["total"] == 56782
    return values


def delta(revision):
    return sub(counts(revision), counts(f"{revision}^1"))


def transition(before, after):
    return tuple(int(i==after)-int(i==before) for i in range(len(STATES)))


def evidence(revision, number):
    paths = git("ls-tree", "-r", "--name-only", revision, "docs/evidence").splitlines()
    path, = (p for p in paths if p.startswith(f"docs/evidence/{number[1:]}-"))
    return git("show", f"{revision}:{path}")


def ledger_entry(revision, name, key):
    rows = git("show", f"{revision}:docs/avcam-map/{name}").splitlines()
    matches = []
    for line, value in enumerate(rows,1):
        row = json.loads(value)
        if row.get("va") == key:
            matches.append(dict(file=name,line=line,state=row["state"],
                                from_state=row.get("from_state"),
                                body_sha256=row.get("body_sha256")))
    return matches


def main(include_topic):
    trajectory = []
    previous = BASE
    for commit in git("rev-list","--first-parent","--reverse",f"{BASE}..{UPSTREAM}").splitlines():
        tags = COMPONENTS.get(commit[:8],{})
        actual = sub(counts(commit), counts(previous))
        assert actual == delta(commit) == add(*tags.values()), (commit,actual)
        for tag, expected in tags.items():
            ref = AUTHORED[tag]
            assert delta(ref) == expected
            git("merge-base","--is-ancestor",ref,commit)
        trajectory.append(dict(commit=commit,actual=actual,components=tags))
        previous = commit
    assert len(trajectory)==23 and previous==UPSTREAM
    assert trajectory[0]["commit"].startswith("5fcef14f")
    e7036_rows = ZERO
    for name, old, new, count in (
        ("linked-v5-functions-1.jsonl", U, S, 655),
        ("linked-v5-decompiled-functions-1.jsonl", U, D, 938),
        ("linked-v5-upgrades-1.jsonl", D, S, 730),
    ):
        blob = git("show", f"{AUTHORED['E7036']}:docs/avcam-map/{name}")
        records = [json.loads(line) for line in blob.splitlines()]
        assert len(records) == len({row["va"] for row in records}) == count
        assert all(row["shard"] == "9R" and row["from_state"] == STATES[old]
                   and row["state"] == STATES[new] for row in records)
        e7036_rows = add(e7036_rows, *(transition(old,new) for _ in records))
    assert delta("65393601") == (-8,0,-379,387)
    assert trajectory[0]["components"]["E7036"] == add(e7036_rows, delta("65393601"))
    git("merge-base","--is-ancestor","65393601",BASE)
    assert sub(counts(BASE),counts("022d9652")) == (-6809,0,6809,0)
    for name,(ref, movement) in MANUAL.items():
        assert delta(ref) == movement
        git("merge-base","--is-ancestor",ref,BASE)
        for key,_,_,early,_ in KEYS:
            if early==name:
                assert key.lower() in evidence(BASE,name).lower()
    assert all(key in evidence("65393601","E6011") for key,_,_,_,later in KEYS if later=="E6011")
    rows = []
    for key,earlier,incoming,first_evidence,second_evidence in KEYS:
        if second_evidence == "E7036":
            name = "linked-v5-functions-1.jsonl" if incoming==S else "linked-v5-decompiled-functions-1.jsonl"
            item, = ledger_entry(AUTHORED["E7036"],name,key)
            assert item["state"]==STATES[incoming] and item["from_state"]=="UNMAPPED"
            assert ledger_entry(UPSTREAM,name,key)==[item]
        else:
            item = None
        highest = max(earlier,incoming)
        followup = ledger_entry(UPSTREAM,"linked-v8-upgrades-1.jsonl",key)
        if key == "0x638e6180":
            assert len(followup)==1 and followup[0]["state"]=="SPEC_READY"
            assert followup[0]["from_state"] == "DECOMPILED"
            assert followup[0]["body_sha256"] == item["body_sha256"]
            highest = S
        else:
            assert not followup
        topic_grade = highest
        if key=="0x63ba8d24" and include_topic:
            assert re.search(r"E2407: 0x63ba8d24 DECOMPILED -> SPEC_READY",git("show",f"{TOPIC}:{SHARD}"))
            topic_grade = S
        rows.append(dict(key=key,original_grade=STATES[earlier],original_evidence=first_evidence,
                         incoming_grade=STATES[incoming],incoming_evidence=second_evidence,
                         upstream_grade=STATES[highest],topic_grade=STATES[topic_grade] if include_topic else None,
                         ledger=item,followup=followup,
                         booked=transition(U,incoming),correct=transition(earlier,max(earlier,incoming))))

    booked = add(*(row["booked"] for row in rows))
    correct = add(*(row["correct"] for row in rows))
    correction = sub(correct,booked)
    assert booked==(-6,0,2,4) and correct==(0,0,-3,3) and correction==(6,0,-5,-1)
    result = dict(states=STATES,upstream=UPSTREAM,upstream_recorded=counts(UPSTREAM),
                  upstream_if_early_bookings_survived=add(counts(UPSTREAM),correction),conditional_delta=correction,
                  booked_six=booked,correct_six=correct,trajectory=trajectory,keys=rows)

    if include_topic:
        restoration_keys = {key for key, *_ in KEYS}
        for filename in ("s4-band-upgrades-8.jsonl","linked-v9-upgrades-1.jsonl",
                         "linked-v9-functions-1.jsonl","linked-v9-decompiled-functions-1.jsonl"):
            ledger = git("show",f"{TOPIC}:docs/avcam-map/{filename}")
            assert not restoration_keys.intersection(json.loads(s)["va"] for s in ledger.splitlines())
        topic_steps = []
        for before,after,expected in TOPIC_STEPS:
            assert sub(counts(after),counts(before))==expected
            topic_steps.append(dict(before=before,after=after,delta=expected))
        restorations = add((0,0,-199,199),(-28,0,27,1),(-19,0,19,0),
                           (0,0,-4,4),(-29,0,5,24))
        assert restorations==(-76,0,-152,228)
        assert TOPIC_STEPS[0][2] == add((0,0,-199,199),(-28,0,27,1),(-23,-3,1,25))
        assert TOPIC_STEPS[1][2] == add((-19,0,19,0),(0,0,-4,4),(-29,0,5,24))
        assert add(counts(UPSTREAM),*(step["delta"] for step in topic_steps))==counts(TOPIC)
        result["topic"] = dict(commit=TOPIC,recorded=counts(TOPIC),if_early_bookings_survived=add(counts(TOPIC),correction),
                                restoration_vector=restorations,trajectory=topic_steps)
    print(json.dumps(result,indent=2,sort_keys=True))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--topic",action="store_true",help="verify the pinned photographic topic extension")
    main(parser.parse_args().topic)
```
