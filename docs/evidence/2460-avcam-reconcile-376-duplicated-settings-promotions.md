# E2460 — Duplicate S9R photographic setting-selector transitions

The Git history through main `2ed05404` and photographic topic `80594817` preserves **376 duplicate DECOMPILED → SPEC_READY movements** for exactly identified S9R setting-selector rows. The counter-only correction is **(0, 0, +376, −376)** in UNMAPPED, LOCATED, DECOMPILED, SPEC_READY order. All affected keys retain SPEC_READY. This cohort is disjoint from E2458 and the exact E6019/E7043 restoration rosters.

## Original booking and repetition

The original E6011 selector roster at `65393601` consists of every S9R `setting-functions.jsonl` row in the half-open address interval `[0x63aa0000, 0x63c40000)`, plus eight separately named non-ledger starts. The 379 selected file rows each have a setting checker or handler role and a DECOMPILED grade. The original E6011 changes the aggregate by `(−8, 0, −379, +387)`. The first #829 merge and its successor carry an invalid one-byte shard, and batch 21 recovers the prior aggregate without E6011. Batch 22 adds only 6,809 UNMAPPED → DECOMPILED rows.

At authored `9cab417d`, the total E7036 vector is `(−1601, 0, −171, +1772)`. The exact per-row sum of its three v5 files is `(−1593, 0, +208, +1385)`. Their difference is the entire original E6011 vector. First-parent merge `5fcef14f` books the exact sum of all eight batch-23 authored vectors, including that E7036 restoration. Thus this complete selector cohort is booked in the aggregate there.

The following later ledgers include these same E6011 rows as DECOMPILED → SPEC_READY again. Every later transition counted here has an exact matching fixed key, indexed size and body SHA-256 in the original S9R setting row. The original selector role is recorded in the per-key receipt. Counts are disjoint by fixed keys and recorded aliases.

| Later evidence | Authored pin | First booked merge | Repeated rows |
| --- | --- | --- | ---: |
| E6021 | `0a6200f1` | `c461ff74` | 197 |
| E6022 | `4a0736d3` | `eb5b02ff` | 35 |
| E6023 | `7e3d1264` | `eb5b02ff` | 135 |
| E6025 | `5500c55b` | `eb5b02ff` | 7 |
| E6026 | `1b024051` | `98d0fdf1` | 2 |
| **Total** | | | **376** |

The audited files are unchanged at their authored pins, the first booking merges and main. The separate topic comparison also found those files unchanged. The sum of **every row** of each listed later file equals its full authored function vector. E2415's first-parent component partition verifies each authored contribution and accounts for all 23 snapshots from the batch-23 introduction to main, including zero-change snapshots. The topic relative to main adds the E2413/E2414/E2416 photographic reconciliation and the established E2415/E2417/E2418/E2419/E2421 restorations, plus later photographic transitions. None of the E6019/E7043 authored restoration keys intersects these 376, and no separate counter adjustment for this cohort appears in the main or topic reconciliation.

## Scope of the correction

This correction removes one repeated transition per key in the 376-row set. E2458's six addresses, including the two E6011 non-ledger crop checkers, are disjoint. The same exact selected rows remain SPEC_READY. Against uncorrected `80594817`, the S9R vector becomes `(1152,386,12717,42527)`. Against uncorrected `2ed05404` it becomes `(1268,391,12867,42256)`. The class denominator and rubric make the independent overall deduction **0.077600440286 percentage points**.

The broader screening also found 15 manual DECOMPILED → SPEC_READY entries in E1924 and E1928 within this cohort. E1924's six are booked at `0e71269c`. E1928's nine appear in `df6185b3`, whose first-parent vector includes its exact authored contribution. The earlier first-parent interval has unresolved accounting, including batch-2 and batch-3 rebuilds. The older repair records account for specific omitted later contributions. They do not prove survival of every earlier grade through the whole interval. The 15 remain outside this correction. Other screen hits include known E2362 duplicates, collateral citations and three explicitly excluded E1966 leaves. Aggregate differences alone supply no further proposed keys.

[E2462](2462-avcam-pre-batch-function-counter-reconciliation.md) traces the 15 earlier manual bookings through the pre-batch-23 integrations and records their separate adjustment.

## Reproduction

Run from the repository root with the pinned upstream Git objects and assertions enabled. Save the accompanying verifier as `audit2460.py` and run `python3 -B audit2460.py > audit.json`. It reads only upstream Git objects and needs neither the photographic topic nor a workspace index or firmware. The output supplies every key, body digest, original role, later row number and booked vector. Both runs produced SHA-256 `a0df70caca8ade0052ffb90be658c31273050bc5d348e6c941e54e384cf06f55`.

## audit2460.py

```python
"""Audit duplicate counters for the exact E6011 setting-selector cohort."""
from collections import Counter, defaultdict
from fractions import Fraction
from functools import lru_cache
import json
import re
import subprocess

BASE="4c855a4330ab3b86da7a35988d92831e57c91373"
MAIN="2ed054042736695f1dce2ded0bd6491611523475"
RESTORE="9cab417dc58f923388e87d62687f8f3c8ff0ec91"
E6011="65393601b8b65aea2d7322c34a2b4cab23c48044"
BATCH23="5fcef14f0c441312f91a66c4a91d5572081e1b00"
ROOT="docs/avcam-map/"
SHARD=ROOT+"shards/S9R_residue.json"
SETTINGS=ROOT+"setting-functions.jsonl"
FIELDS=("unmapped","located","decompiled","spec_ready")
STATES=tuple(name.upper() for name in FIELDS)
OVERLAPS={
    "E6021":("0a6200f1c016f39f85625c29d23a6f828efa6633","c461ff74","s4-band-functions-3.jsonl",197),
    "E6022":("4a0736d32edba699b776215e2bdd9de13362c161","eb5b02ff","s4-band-functions-4.jsonl",35),
    "E6023":("7e3d12645d3eca2179ac2c076646a6c6c1c8b177","eb5b02ff","s4-band-upgrades-9.jsonl",135),
    "E6025":("5500c55b58f535173fff3e257ae041881e575a41","eb5b02ff","s4-band-upgrades-11.jsonl",7),
    "E6026":("1b024051225d2ceee71bbb4d0b75f63e49e271d7","98d0fdf1","s4-band-upgrades-12.jsonl",2),
}
E2458={0x63ad04dc,0x63ba8d24,0x63bd99c8,0x63bd9a64,0x638e6180,0x638e6278}

# First-parent components recovered in E2415. The pins are upstream objects.
TOPICS = {'E6019': ('e9f503187d11af2259f1f72203b4edfcfc921e7c',
           '47d760e0',
           ('s4-band-upgrades-8.jsonl',),
           (0, 0, -42, 42)),
 'E7043': ('76aa9853f08b00867669012d65ee1dfcf7694018',
           'c461ff74',
           ('linked-v9-upgrades-1.jsonl',
            'linked-v9-functions-1.jsonl',
            'linked-v9-decompiled-functions-1.jsonl'),
           (-78, 0, -108, 186))}

BOOKED = {'5fcef14f': {'E6012': (-235, 0, 190, 45),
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

AUTHORED_REFS = {'E3107': 'b0f81fd40a89e16746a11d798d8fb8162bd450c3',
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
    return subprocess.check_output(("git",*args),text=True)


@lru_cache(maxsize=None)
def blob(ref,path):
    return git("show",f"{ref}:{path}")


@lru_cache(maxsize=None)
def counts(ref):
    data=json.loads(blob(ref,SHARD))["functions"]
    result=tuple(data[k] for k in FIELDS)
    assert sum(result)==data["total"]==56782
    return result


def sub(a,b):
    return tuple(x-y for x,y in zip(a,b,strict=True))


def add(*terms):
    return tuple(sum(values) for values in zip((0,0,0,0),*terms,strict=True))


def delta(ref):
    return sub(counts(ref),counts(ref+"^1"))


def ancestor(first,second):
    subprocess.run(("git","merge-base","--is-ancestor",first,second),check=True)


def decode_rows(ref,path):
    return [json.loads(line) for line in blob(ref,path).splitlines() if line.strip()]


def movement(rows):
    counter=Counter()
    for row in rows:
        mode=row.get("state") or row["decode_mode"]
        state="DECOMPILED" if mode.startswith("DECOMPILED") else mode
        counter[state]+=1
        counter[row["from_state"]]-=1
    return tuple(counter[k] for k in STATES)


def normal(raw):
    return int(raw,16)&~1


def aliases(row):
    fields=("va","entry_va","native_entry","true_entry","index_va","aligned_va","function_va")
    values=[row[k] for k in fields if k in row]
    witness=row.get("entry_witness") or {}
    if witness.get("split_pre_prologue_body"):
        values.append(witness["split_pre_prologue_body"])
    for values_by_role in row.get("raw_pointers",{}).values():
        values.extend(values_by_role.values())
    return {normal(s) for s in values if isinstance(s,str) and re.fullmatch(r"0x[0-9a-f]{8}",s,re.I)}


def main():
    if not __debug__:
        raise SystemExit("Run with assertions enabled")
    history=[]
    for commit in git("rev-list","--first-parent","--reverse",f"{BASE}..{MAIN}").splitlines():
        terms=BOOKED.get(commit[:8],{})
        for name,value in terms.items():
            assert delta(AUTHORED_REFS[name])==tuple(value)
            ancestor(AUTHORED_REFS[name],commit)
        assert delta(commit)==add(*terms.values())
        history.append(dict(commit=commit,delta=delta(commit),components=terms))
    assert len(history)==23 and len(BOOKED)==sum(bool(h["components"]) for h in history)
    assert history[0]["commit"]==BATCH23
    assert delta(E6011)==(-8,0,-379,387)
    assert blob("88b1b7ad",SHARD)==blob("12067d4a",SHARD)=="\n"
    assert counts("022d9652")==counts("01923619")==counts("402f30bc")
    assert sub(counts(BASE),counts("402f30bc"))==(-6809,0,6809,0)
    assert delta(RESTORE)==(-1601,0,-171,1772)
    assert git("rev-parse",RESTORE+"^1").strip()==BASE
    v5=[row for path in ("linked-v5-functions-1.jsonl","linked-v5-upgrades-1.jsonl",
                        "linked-v5-decompiled-functions-1.jsonl") for row in decode_rows(RESTORE,ROOT+path)]
    assert len(v5)==2323 and sub(delta(RESTORE),movement(v5))==delta(E6011)

    test=blob(E6011,"tests/test_avcam_s9r_s4_band_setting_and_depthmap.py")
    extra_text=test.split("NON_LEDGER_8_FUNCTIONS = (",1)[1].split(")",1)[0]
    extras={int(k,16) for k in re.findall(r"0x[0-9a-f]+",extra_text,re.I)}
    assert len(extras)==8 and {0x63bd99c8,0x63bd9a64}<=extras
    assert 'self.assertEqual(len(band_rows), 379)' in test
    select=lambda row:row["shard"]=="9R" and 0x63aa0000<=normal(row["va"])<0x63c40000
    pool={normal(row["va"]):row for row in decode_rows(E6011,SETTINGS) if select(row)}
    assert len(pool)==379 and set(pool).isdisjoint(extras) and set(pool).isdisjoint(E2458)
    assert all(row["state"]=="DECOMPILED" and row["roles"] and row["body_sha256"] for row in pool.values())

    neighbors=defaultdict(set)
    ledger_paths=git("ls-tree","-r","--name-only",MAIN,ROOT.rstrip("/")).splitlines()
    for path in ledger_paths:
        if not re.search(r"(?:functions|upgrades|located)(?:-\d+)?\.jsonl$",path):
            continue
        for row in decode_rows(MAIN,path):
            if row.get("shard")!="9R":
                continue
            family=aliases(row)
            for address in family:
                neighbors[address].update(family)

    def connected(addresses):
        seen=set(addresses)
        pending=list(addresses)
        while pending:
            fresh=neighbors[pending.pop()]-seen
            pending.extend(fresh)
            seen.update(fresh)
        return seen

    cross=set()
    for origin,merge,paths,_ in TOPICS.values():
        ancestor(origin,merge)
        for filename in paths:
            path=ROOT+filename
            assert blob(origin,path)==blob(merge,path)==blob(MAIN,path)
            for row in decode_rows(origin,path):
                cross.update(aliases(row))
    cross=connected(cross|E2458)
    hits={}
    alias_union=set()
    for tag,(origin,merge,filename,size) in OVERLAPS.items():
        path=ROOT+filename
        assert origin==AUTHORED_REFS[tag]
        assert BOOKED[merge][tag]==delta(origin)
        rows=decode_rows(origin,path)
        assert movement(rows)==delta(origin)
        assert blob(origin,path)==blob(merge,path)==blob(MAIN,path)
        matched=[]
        for line,row in enumerate(rows,1):
            key=normal(row["va"])
            if key not in pool:
                continue
            prior=pool[key]
            assert row["shard"]==prior["shard"]=="9R"
            assert row["from_state"]=="DECOMPILED" and row["state"]=="SPEC_READY"
            assert row["body_sha256"]==prior["body_sha256"] and row["index_size"]==prior["index_size"]
            family=connected(aliases(row)|aliases(prior))
            assert family.isdisjoint(alias_union|cross)
            alias_union.update(family)
            matched.append(dict(key=hex(key),line=line,roles=prior["roles"],aliases=sorted(map(hex,family)),
                                index_size=row["index_size"],digest=row["body_sha256"]))
        assert len(matched)==size
        hits[tag]=dict(origin=origin,merge=git("rev-parse",merge).strip(),ledger=path,rows=matched)
    assert sum(len(v["rows"]) for v in hits.values())==376

    correction=(0,0,376,-376)
    print(json.dumps(dict(main=MAIN,e6011=E6011,
                          restore=RESTORE,history=history,duplicate_cohorts=hits,
                          correction=correction,main_counts=counts(MAIN),
                          corrected_main=add(counts(MAIN),correction),
                          percentage_points=str(-Fraction(30*376,58144)*Fraction(2,5))),indent=2))


if __name__=="__main__":
    main()
```
