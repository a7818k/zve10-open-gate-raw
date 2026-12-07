# E2362 — Reconcile S9R function credit after batch 13

Integration #698 merged as `db7386ce`, with first parent `edd7be1f` and second parent `e5276894`. Its tree is identical to the second parent's tree. All relevant evidence documents and the four authored function ledgers survive. The final restoration commit `e5276894` set S9R SPEC_READY to 2,240 from the #693 topic instead of composing the two contributions. The task is the same kind of aggregate reconciliation recorded in [E2155](2155-avcam-s9r-accounting-reconciliation.md). It requires no new firmware measurement or maturity judgment.

## Independent branch contributions

The first-parent walk from `edd7be1f` to `4a45aae8`, immediately before the restoration, gives the following attributable deltas. Every nonzero merge below matches its original topic's S9R vector. The exact 61 evidence transitions identify 60 distinct corrected-index rows. The CAP row advances twice and contributes only its net transition. E1851 supplies the starting LOCATED grades of the two coring rows, E2276 supplies five starting optical DECOMPILED grades, and E2283 supplies the prior history DECOMPILED grade.

| PR | UNMAPPED | LOCATED | DECOMPILED | SPEC_READY |
| --- | ---: | ---: | ---: | ---: |
| #666 | −3 | 0 | 0 | +3 |
| #671 | −5 | 0 | −1 | +6 |
| #674 | −10 | +2 | +1 | +7 |
| #677 | −6 | 0 | −4 | +10 |
| #679 | −5 | −1 | +2 | +4 |
| #684 | −6 | +1 | 0 | +5 |
| #686 | −3 | 0 | 0 | +3 |
| #688 | −7 | +2 | 0 | +5 |
| #694 | −4 | +1 | 0 | +3 |
| #696 | −3 | +1 | +1 | +1 |
| **Total** | **−52** | **+6** | **−1** | **+47** |

The other topic chain starts from the same `edd7be1f` baseline. #672 contributes 119 newly listed S9R leaf rows, #681 contributes 300 DAG rows, #689 contributes one separately documented S9R row, and #693 contributes 900 more DAG rows. These credit assertions are already included in the #693 topic's value of 2,240 (920 + 119 + 300 + 1 + 900). The corresponding merge commits did not increment the first-parent S9R vector. Their ledger and evidence contributions survive in the final tree.

The four authored ledgers have 573 leaf, 392 setting, 300 first DAG, and 900 second DAG records. Their union yields 1,319 new exact ledger addresses relative to `edd7be1f`. Old ledger rows are unchanged. All 1,319 new records claim SPEC_READY, match their corrected index sizes, and have canonical S9R ownership. The additional #689 row is `0x63a77fa2` from E7002. E1932 mentions this start in its evidence for three item-level pages, and its explicit shard edits changed only those page items. The #689 topic's own diff verifies that E7002 added one function credit. Its row is not present in any authored ledger.

Two exact starts occur both in the topic ledger additions and in the first-parent list. The DAG1 ledger and E2333 report `0x63cedd7c` (18 bytes). The new leaf rows and E2335 report `0x63bed4b4` (60 bytes). Both manual transitions are UNMAPPED → SPEC_READY, so each supplies one credit overall. Comparison of the other rows against all four ledgers, the earlier evidence mentions, and the corrected ownership rules yields no further duplicate or cross-shard subtraction. The verifier records the 45 independently contributing SPEC_READY addresses and their E-IDs in `affected_rows` and `manual_rows`.

## Corrected aggregate

Combine the vectors by adding the independent first-parent transitions to the #693 contribution union. Equivalently, start at `4a45aae8` and add 1,318 distinct SPEC_READY contributions after removing the two overlaps. Both routes give the same result.

| S9R state | Old main `edd7be1f` | Before restore `4a45aae8` | Merged `db7386ce` | Reconciled |
| --- | ---: | ---: | ---: | ---: |
| UNMAPPED | 55,248 | 55,196 | 53,923 | 53,878 |
| LOCATED | 132 | 138 | 138 | 138 |
| DECOMPILED | 482 | 481 | 481 | 481 |
| SPEC_READY | 920 | 967 | 2,240 | 2,285 |
| Total | 56,782 | 56,782 | 56,782 | 56,782 |

Change only the S9R function counters `unmapped −45` and `spec_ready +45`. All other shard items, counters, exact function grades, ledgers, evidence records and denominators are preserved. The stock dashboard computes 53.36995360964223% before and 53.393171826483176% after. The exact gain is `30 × 45 / 58,144` percentage points, approximately 0.02321821684.

## Reproduction

Save the accompanying Python block as `check.py`. Run it from the repository root with Python assertions enabled, the Git objects above available, and `INDEX` pointing to the corrected SQLite index for the 16,674,456-byte ILCE-6400 v2.00 ORIL. Its image SHA-256 is `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The audit reads Git and SQLite metadata only. It checks the immutable merge topology and tree identities, exact public evidence, branch vectors, ledger contents and index ownership, then recomputes the dashboard.

```sh
PYTHONPATH=. python -B ./check.py "$INDEX" > receipt.json
```

The receipt SHA-256 is `85220a42be2e6cc7cf2a6ee506f6b54b1fd1499cae8891902596e779784107eb`.

### check.py

```python
"""Reconcile S9R counters at the two-parent integration using evidence metadata."""
import argparse
import io
import json
import re
import tarfile
from functools import cache
from hashlib import sha256
from pathlib import Path
import sqlite3
import subprocess

from tools.research import avcam_dashboard as dashboard
from tools.research import avcam_shards

BASE, MERGED = "edd7be1f", "db7386ce"
RESTORE, PRE = "e5276894", "4a45aae8"
MAP = "docs/avcam-map"
SHARD = f"{MAP}/shards/S9R_residue.json"
KEYS = ("unmapped", "located", "decompiled", "spec_ready")
LEDGERS = ("leaf-functions", "setting-functions", "dag-functions-1", "dag-functions-2")
# Exact transitions recorded by the independently checked topic publications.
# Columns are PR, E-ID, VA, corrected index size, prior grade, resulting grade.
ROSTER = """
666 2311 0x63ceb198 30 UNMAPPED SPEC_READY
666 2311 0x63cebd2a 22 UNMAPPED SPEC_READY
666 2312 0x63aedabc 500 UNMAPPED SPEC_READY
671 2314 0x637d6900 168 UNMAPPED SPEC_READY
671 2314 0x637d69a8 210 UNMAPPED SPEC_READY
671 2314 0x63ceb1f8 102 UNMAPPED SPEC_READY
671 2315 0x63d9075e 244 UNMAPPED SPEC_READY
671 2315 0x63d90852 166 DECOMPILED SPEC_READY
671 2317 0x63ba88b8 752 UNMAPPED SPEC_READY
674 2318 0x63dba69e 86 UNMAPPED LOCATED
674 2318 0x63ba9b08 216 UNMAPPED LOCATED
674 2319 0x63cd27ca 84 UNMAPPED SPEC_READY
674 2319 0x63767ec8 80 UNMAPPED DECOMPILED
674 2321 0x63cecc6e 54 UNMAPPED SPEC_READY
674 2321 0x63ce0724 30 UNMAPPED SPEC_READY
674 2321 0x63ce0756 20 UNMAPPED SPEC_READY
674 2321 0x63ce0710 20 UNMAPPED SPEC_READY
674 2321 0x63ce0742 20 UNMAPPED SPEC_READY
674 2321 0x63ce06ee 34 UNMAPPED SPEC_READY
677 2322 0x63cbe632 44 UNMAPPED SPEC_READY
677 2323 0x63cd28de 70 UNMAPPED LOCATED
677 2324 0x6399da5c 692 LOCATED DECOMPILED
677 2325 0x63cecb68 34 DECOMPILED SPEC_READY
677 2325 0x63cecb8a 36 DECOMPILED SPEC_READY
677 2325 0x63cecfe4 160 DECOMPILED SPEC_READY
677 2325 0x63ce69ea 34 DECOMPILED SPEC_READY
677 2325 0x63cecfbe 38 DECOMPILED SPEC_READY
677 2325 0x63ce6996 84 UNMAPPED SPEC_READY
677 2325 0x63cecf6a 84 UNMAPPED SPEC_READY
677 2325 0x63ce402c 20 UNMAPPED SPEC_READY
677 2325 0x63ce4040 44 UNMAPPED SPEC_READY
679 2326 0x6399ded8 2004 LOCATED DECOMPILED
679 2327 0x63c70814 298 UNMAPPED SPEC_READY
679 2328 0x63bc88ec 236 UNMAPPED SPEC_READY
679 2329 0x637e0c44 708 UNMAPPED DECOMPILED
679 2329 0x63ce2750 262 UNMAPPED SPEC_READY
679 2329 0x63ce05b4 38 UNMAPPED SPEC_READY
684 2330 0x63bc89d8 1020 UNMAPPED SPEC_READY
684 2332 0x63c6f9d2 180 UNMAPPED LOCATED
684 2333 0x637e0920 112 UNMAPPED SPEC_READY
684 2333 0x637e0880 160 UNMAPPED SPEC_READY
684 2333 0x63cedd7c 18 UNMAPPED SPEC_READY
684 2333 0x637e1a78 36 UNMAPPED DECOMPILED
684 2334 0x6399ded8 2004 DECOMPILED SPEC_READY
686 2335 0x63bed4b4 60 UNMAPPED SPEC_READY
686 2335 0x63bed47c 56 UNMAPPED SPEC_READY
686 2335 0x63bed4f0 84 UNMAPPED SPEC_READY
688 2336 0x63db9788 60 UNMAPPED SPEC_READY
688 2336 0x63db97c4 36 UNMAPPED SPEC_READY
688 2336 0x63b87794 148 UNMAPPED SPEC_READY
688 2337 0x63bc657c 88 UNMAPPED SPEC_READY
688 2338 0x63bedac8 572 UNMAPPED LOCATED
688 2338 0x63bee01c 1624 UNMAPPED LOCATED
688 2339 0x6397534c 128 UNMAPPED SPEC_READY
694 2340 0x63c3d57a 68 UNMAPPED SPEC_READY
694 2341 0x6397c444 354 UNMAPPED SPEC_READY
694 2342 0x63c3b7ec 60 UNMAPPED SPEC_READY
694 2343 0x638df004 226 UNMAPPED LOCATED
696 2344 0x63685386 364 UNMAPPED LOCATED
696 2345 0x63d43ffc 304 UNMAPPED SPEC_READY
696 2346 0x638df0e6 318 UNMAPPED DECOMPILED
"""
E7002 = "0x63a77fa2"


@cache
def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def object_at(ref,path):
    return git("show",f"{ref}:{path}")


def vec(ref):
    state=json.loads(object_at(ref,SHARD))["functions"]
    return tuple(state[key] for key in KEYS)


def delta(before,after):
    return tuple(y-x for x,y in zip(before,after))


def add(a,b):
    return tuple(x+y for x,y in zip(a,b))


def rows(ref,name):
    path=f"{MAP}/{name}.jsonl"
    if not git("ls-tree","--name-only",ref,path).strip():
        return {}
    answer={}
    for line in object_at(ref,path).splitlines():
        row=json.loads(line)
        va=hex(int(str(row["va"]),0))
        assert va not in answer
        answer[va]=row
    return answer


def evidence(ref,eid):
    files=git("ls-tree","-r","--name-only",ref,"docs/evidence").splitlines()
    path,=(p for p in files if Path(p).name.startswith(f"{eid}-"))
    return path,object_at(ref,path)


def main(index):
    assert git("rev-parse",f"{MERGED}^1").strip()==git("rev-parse",BASE).strip()
    assert git("rev-parse",f"{MERGED}^2").strip()==git("rev-parse",RESTORE).strip()
    assert git("rev-parse",f"{MERGED}^{{tree}}")==git("rev-parse",f"{RESTORE}^{{tree}}")
    assert git("rev-parse",f"{RESTORE}^").strip()==git("rev-parse",PRE).strip()
    before={name:rows(BASE,name) for name in LEDGERS}
    current={name:rows(MERGED,name) for name in LEDGERS}
    new={}
    counts={}
    for name in LEDGERS:
        assert all(current[name].get(va)==row for va,row in before[name].items()),name
        new[name]=set(current[name])-set(before[name])
        counts[name]=len(new[name])
        for va in new[name]:
            assert current[name][va]["shard"]=="9R" and current[name][va]["state"]=="SPEC_READY"
    old_addresses=set().union(*(set(x) for x in before.values()))
    added_addresses=set().union(*new.values())
    assert len(added_addresses)==sum(counts.values())
    assert not (old_addresses & added_addresses)
    assert E7002 not in added_addresses|old_addresses
    p7002,body7002=evidence(MERGED,7002)
    assert "| `0x63a77fa2` | Function | `UNMAPPED -> SPEC_READY` |" in body7002
    ledgers_delta=len(added_addresses)+1

    manual={}
    transitions=[]
    branches={}
    running=[0]*4
    for line in reversed(git("log","--first-parent","--format=%H|%P|%s",f"{BASE}..{RESTORE}").splitlines()):
        commit,parents,title=line.split("|",2)
        parents=parents.split()
        observed=delta(vec(parents[0]),vec(commit))
        if len(parents)==1:
            branches[commit[:8]]={"title":title,"integrated_delta":observed}
            continue
        pr=int(title.split("#",1)[1].split()[0])
        fork=git("merge-base",*parents).strip()
        topic=delta(vec(fork),vec(parents[1]))
        branch_rows={}
        for line in ROSTER.splitlines():
            these=line.split()
            if not these or int(these[0])!=pr:
                continue
            _,eid,va,size,previous,state=these
            assert va not in branch_rows
            branch_rows[va]=("9R",int(eid),int(size),previous,state)
            path,text=evidence(parents[1],int(eid))
            assert object_at(MERGED,path)==text,(path,"evidence changed")
        expected=[0]*4
        for va,(domain,eid,size,prior,state) in branch_rows.items():
            assert domain=="9R" and (va not in manual or manual[va]["to"]==prior),(pr,va,manual.get(va),prior)
            path,text=evidence(MERGED,eid)
            assert va in text.lower()
            manual[va]={"pr":pr,"evidence":eid,"source":path,"size":size,"from":prior,"to":state}
            transitions.append(dict(va=va,**manual[va]))
            expected[KEYS.index(prior.lower())]-=1
            expected[KEYS.index(state.lower())]+=1
        assert tuple(expected)==observed,(pr,expected,observed)
        if branch_rows:
            assert topic==observed,(pr,topic,observed)
        running=[x+y for x,y in zip(running,expected)]
        branches[pr]={"merge":commit,"topic":parents[1],"topic_delta":topic,"integrated_delta":observed,
                      "exact_evidence_rows":len(branch_rows)}
    source_commit = {672:"83b14e80", 681:"b58a6934", 689:"42ce4ab9", 693:"0e0df193"}
    for pr,ref in source_commit.items():
        assert git("rev-parse",ref).strip()==branches[pr]["topic"]
        assert branches[pr]["integrated_delta"]==(0,0,0,0)
    for name,ref in (("leaf-functions","83b14e80"),("dag-functions-1","b58a6934"),
                     ("dag-functions-2","0e0df193")):
        assert current[name]==rows(ref,name)
    assert branches[689]["topic_delta"]==(-1,0,0,1)
    assert delta(vec("42ce4ab9^"),vec("42ce4ab9"))==(-1,0,0,1)
    assert object_at("42ce4ab9",p7002)==body7002
    assert vec("0e0df193")[3]==vec(BASE)[3]+ledgers_delta==vec(MERGED)[3]

    # An address mention does not establish prior credit. Search the frozen public
    # evidence and map sources, and verify the boundary for the one old mention.
    new_proofs=added_addresses|{E7002}
    mentions={}
    archive=subprocess.check_output(["git","archive",BASE,"docs/evidence","docs/map/sources"])
    with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
        for item in bundle:
            if not item.isfile() or not item.name.endswith((".md",".toml")):
                continue
            body=bundle.extractfile(item).read().decode(errors="replace").lower()
            hits=set(re.findall(r"(?<![0-9a-f])0x[0-9a-f]{8}(?![0-9a-f])",body))&new_proofs
            if hits:
                mentions[item.name]=sorted(hits)
    old_note="docs/evidence/1932-avcam-9r-mmio-pages.md"
    assert mentions=={old_note:[E7002]},mentions
    assert "No other fields changed." in object_at(BASE,old_note).split("### Shard edits",1)[1]
    old_grade_evidence = {
        1851: ("LOCATED", ("0x6399da5c","0x6399ded8")),
        2276: ("DECOMPILED", ("0x63cecb68","0x63cecb8a","0x63cecfe4","0x63ce69ea","0x63cecfbe")),
        2283: ("DECOMPILED", ("0x63d90852",)),
    }
    old_nonzero = {row["va"]:row["from"] for row in reversed(transitions)}
    for eid,(grade,vas) in old_grade_evidence.items():
        evidence_path,old = evidence(BASE,eid)
        assert grade in old.split("## Reproduction",1)[0]
        assert all(va in old and old_nonzero[va]==grade for va in vas)
        assert object_at(MERGED,evidence_path)==old
    assert {va for va,grade in old_nonzero.items() if grade!="UNMAPPED"} == {
        va for _,vas in old_grade_evidence.values() for va in vas}
    assert not set(manual)&(old_addresses|{E7002})
    overlap = {va: [name for name in LEDGERS if va in new[name]]
               for va in set(manual)&added_addresses}
    assert overlap=={"0x63cedd7c":["dag-functions-1"], "0x63bed4b4":["leaf-functions"]}
    assert all(manual[va]["from"]=="UNMAPPED" and manual[va]["to"]=="SPEC_READY" for va in overlap)

    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert len(sig["functions"])==58144
        assert sig["meta"]["image_sha256"]=="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        def verify(va,size):
            assert owners.get(int(va,16),"9R")=="9R"
            actual,=db.execute("SELECT size FROM function WHERE va=?",(int(va,16),)).fetchall()
            assert actual==(size,),(va,size,actual)
        for va,item in manual.items():
            verify(va,item["size"])
        for name in LEDGERS:
            for va in new[name]:
                verify(va,current[name][va]["index_size"])
        exact,=db.execute("SELECT size FROM function WHERE va=?",(int(E7002,16),)).fetchall()
        verify(E7002,exact[0])

    assert tuple(running)==delta(vec(BASE),vec(PRE))
    assert (counts["leaf-functions"],counts["dag-functions-1"],counts["dag-functions-2"])==(119,300,900)
    contribution = ledgers_delta-len(overlap)
    want=add(vec(PRE),(-contribution,0,0,contribution))
    ids=[key for key,row in manual.items() if row["to"]=="SPEC_READY" and key not in overlap]
    gap=delta(vec(MERGED),want)
    assert gap==(-len(ids),0,0,len(ids)) and len(ids)==45
    shards={}
    for path in git("ls-tree","-r","--name-only",MERGED,f"{MAP}/shards").splitlines():
        shard=json.loads(object_at(MERGED,path))
        shards[shard["domain"]]=shard
    actual=dashboard.compute(shards)["overall"]*100
    for key,value in zip(KEYS,want):
        shards["9R"]["functions"][key]=value
    corrected=dashboard.compute(shards)["overall"]*100
    result=dict(base=vec(BASE),pre_restore=vec(PRE),wide_ledger_chain=ledgers_delta, common_to_new_ledgers_and_manual=overlap,
                exact_ledger_new_counts=counts,restore_only=delta(vec(PRE),vec(RESTORE)),
                committed=vec(MERGED),expected=want,rotation_gap=gap,score_before=actual,
                score_expected=corrected,score_delta=corrected-actual,old_ledger_mentions=mentions,
                branch_checks=branches,manual_rows=manual,manual_transitions=transitions,affected_rows=sorted(ids),
                ledger_digests={name:sha256(object_at(MERGED,f"{MAP}/{name}.jsonl").encode()).hexdigest()
                                for name in LEDGERS},separate_7002_row=E7002,separate_7002_source=p7002)
    print(json.dumps(result,indent=2))


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index",type=Path)
    main(parser.parse_args().index)
```
