# E2155 · Reconcile verified photographic function counts after batch merge

Upstream #564 merged the previously verified photographic evidence into main at `3e23890e`. The evidence files survived byte for byte. The S9R aggregate counters in the merge retained only the five early panorama entries. At `608584ab`, the batch incorporated the earlier `8b737455` head of integration PR #462. The first parent's counters did not increase to reflect that contribution. The batch merge of #554, at `d7ce1bcb`, likewise omitted its S9R transitions. The final generated map rebuild carried those counters forward.

The five S9R credits already counted on trunk are E2026's original row coordinator in #444, both E2031 default initializers in #448, and both E2032 range compactors in #449. The first-parent merge history independently preserves the E2034 S2B promotion and E2078 S2C promotion. The peer #465 merge, `e774e3e9`, separately added three DECOMPILED S2E functions. This correction preserves those peer counters.

## Exact accounting

The accompanying roster lists all 92 newly credited S9R starts relative to `ffd8e757`. It also records the later transitions of three of those starts, two promotions of existing S9R starts, and the two preserved other-shard promotions. Each record identifies the exact virtual address, corrected index size, shard, originating E-ID, previous grade, resulting grade and whether the transition survived on trunk.

| S9R counter | `ffd8e757` | Trunk `3e23890e` | Reconciled |
|---|---:|---:|---:|
| UNMAPPED | 55,579 | 55,574 | 55,487 |
| LOCATED | 107 | 107 | 112 |
| DECOMPILED | 431 | 431 | 442 |
| SPEC_READY | 665 | 670 | 741 |
| Fixed denominator | 56,782 | 56,782 | 56,782 |

Restore only S9R. The function counters on every other shard already include the applicable contributor or peer evidence. The S9R repair changes no function membership, denominator, command or page rows. The official dashboard computes 42.9881580636% before and 43.0288415391% after, a gain of 0.0406834755 percentage points.

## Restore two earlier panorama notes

The E2149 merge `e6c5fe19` retained the newer DECOMPILED grades and text on `PanoramaSweepStart` and `PanoramaSweepEnd`, but omitted the earlier E2056 paragraph in each note. Restore those paragraphs between the original shared prefix and the intact E2149 suffix. The reconstructed values match the earlier audited contributor integration at `9c9d6aac` exactly. The E2056 evidence file and its map entries already survive. These two note-only restorations add zero dashboard credit.

## Reproduction

Run from the repository root with the corrected first-party SQLite index for the 16,674,456-byte ILCE-6400 v2.00 ORIL, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Put `verify.py`, `roster.json` and `notes.json` in the same directory. Supply the pinned Git objects. The verifier opens SQLite read-only and reads Git objects. It checks the exact index membership and deterministic shard attribution, confirms that the unchanged leaf and settings ledgers contain none of these starts, matches each evidence file against the originating historical blob, and checks every source first-parent function counter transition. It independently checks the actual merge credits, preserves peer counters, reconstructs the two notes and computes the dashboard change. Native behavior and replay instructions remain in the original evidence records.

```sh
git fetch https://github.com/ivica00/bionz-x-research.git refs/pull/462/head
PYTHONPATH=. python -B "$PACKET/verify.py" "$AVCAM_INDEX"
```

### verify.py

```python
"""Reconcile the fixed av-cam function counters using immutable Git evidence."""
from collections import Counter, defaultdict
from functools import cache
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

from tools.research import avcam_dashboard as dashboard, avcam_shards

HERE=Path(__file__).resolve().parent
BASE='ffd8e7576b45e139a587e91a6095d0f40732bf17'
MAIN='3e23890ee797a117196e91d87df95b70cdf3b0a7'
OWNED='9c9d6aac909e7cb54ebeb73fbf31172be3e05291'
MERGE_ROOT='b71addf4b42fb2ee30ef01a1fe1f696f9e68f971'
FIELDS=('unmapped','located','decompiled','spec_ready')
SHARDS='docs/avcam-map/shards'
IMAGE='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'



@cache
def git(*args):
    return subprocess.check_output(['git',*args])


@cache
def blob(ref,path):
    return git('show',f'{ref}:{path}')


@cache
def payload(ref,path):
    return json.loads(blob(ref,path))


def functions(ref,path):
    return payload(ref,path)['functions']


def delta(a,b):
    assert a.keys()==b.keys()
    assert all(a[k]==b[k] for k in a if k not in FIELDS)
    return Counter({k:b[k]-a[k] for k in FIELDS})


def check_note(rep,notes):
    merge=notes['overwriting_merge']
    assert git('merge-base','--is-ancestor',merge,MAIN)==b''
    path=notes['shard']
    def tags(ref):
        return {row['tag']:row for row in payload(ref,path)['items']['tags']}
    prior=tags(merge+'^1')
    actual=tags(MAIN)
    known=tags(OWNED)
    hash_note=lambda s:sha256(s.encode()).hexdigest()
    for key,note in notes['rows'].items():
        old=actual[key]['notes']
        inserted=note['inserted_e2056_text']
        assert inserted in prior[key]['notes'] and inserted not in old
        assert actual[key]['state']==known[key]['state']==note['state']
        assert hash_note(old)==note['trunk_note_sha256']
        proposed=note['proposed_note']
        assert proposed.replace(inserted+' ','',1)==old
        assert proposed==known[key]['notes']
        assert hash_note(proposed)==note['restored_note_sha256']
        rep['note_repairs'][key]=note['restored_note_sha256']


def main(index):
    rows=json.loads((HERE/'roster.json').read_text())
    notes=json.loads((HERE/'notes.json').read_text())
    fn_paths=git('ls-tree','-r','--name-only',BASE,SHARDS).decode().splitlines()
    shard_paths={payload(BASE,path)['domain']:path for path in fn_paths}
    assert len(shard_paths)==10
    assert git('show','-s','--format=%P',MAIN).decode().split()[0]==MERGE_ROOT
    assert blob(MAIN,'docs/avcam-map/denominators.json')==blob(BASE,'docs/avcam-map/denominators.json')
    credits=set()
    for path in ('docs/avcam-map/setting-functions.jsonl','docs/avcam-map/leaf-functions.jsonl'):
        assert blob(BASE,path)==blob(OWNED,path)==blob(MAIN,path)
        credits.update(int(json.loads(row)['va'],0) for row in blob(BASE,path).splitlines())
    origins={}
    owned_history=git('rev-list','--reverse','--first-parent',f'{BASE}..{OWNED}').decode().splitlines()
    for commit in owned_history:
        for path in git('diff','--diff-filter=A','--name-only',commit+'^1',commit,'--','docs/evidence').decode().splitlines():
            match=re.fullmatch(r'docs/evidence/(\d{4})-avcam-.*\.md',path)
            if match:
                eid=int(match[1])
                assert eid not in origins
                origins[eid]=(commit,path)
    changes=defaultdict(Counter)
    current_by_va={}
    retained=defaultdict(Counter)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        signals=avcam_shards._signals(db)
        assert len(signals['functions'])==58144 and signals['meta']['image_sha256']==IMAGE
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for row in rows:
            va=int(row['va'],16)
            eid=row['eid']
            commit,path=origins[eid]
            assert blob(MAIN,path)==blob(OWNED,path)==blob(commit,path)
            assert f'{va:x}'.encode() in blob(MAIN,path).lower()
            shard=row['shard']
            assert owners.get(va,'9R')==shard
            assert db.execute('SELECT size FROM function WHERE va=?',(va,)).fetchall()==[(row['index_size'],)]
            assert va not in credits
            previous,end=row['previous'].lower(),row['state'].lower()
            assert FIELDS.index(previous)<FIELDS.index(end)
            if va in current_by_va:
                assert current_by_va[va]==previous
            current_by_va[va]=end
            changes[commit,shard][previous]-=1
            changes[commit,shard][end]+=1
            if row['survives']:
                retained[shard][previous]-=1
                retained[shard][end]+=1
    for commit in owned_history:
        paths=set(git('diff','--name-only',commit+'^1',commit,'--',SHARDS).decode().splitlines())
        for shard,path in shard_paths.items():
            expected_change=changes[commit,shard]
            found=delta(functions(commit+'^1',path),functions(commit,path)) if path in paths else {}
            assert Counter(found)==expected_change,(commit,shard,found,expected_change)
    summary={}
    merges=git('rev-list','--first-parent','--reverse',f'{MERGE_ROOT}..{MAIN}^2').decode().splitlines()
    observed={}
    for commit in merges:
        paths=set(git('diff','--name-only',commit+'^1',commit,'--',SHARDS).decode().splitlines())
        for shard,path in shard_paths.items():
            if path not in paths:
                continue
            d=delta(functions(commit+'^1',path),functions(commit,path))
            if any(d.values()):
                observed[(commit[:8],shard)]=dict(d)
    expected={
        ('e15f2a26','9R'):(-1,0,0,1),('be8b0d59','9R'):(-2,0,0,2),
        ('04713114','9R'):(-2,0,0,2),('be974e85','2B'):(-1,0,1,0),
        ('608584ab','2C'):(-1,1,0,0),('e774e3e9','2E'):(-3,0,3,0),
    }
    assert observed=={key:dict(zip(FIELDS,val,strict=True)) for key,val in expected.items()},observed
    report=dict(base=BASE,trunk=MAIN,verified_integration=OWNED,shards=summary,note_repairs={})
    current={s:payload(MAIN,p) for s,p in shard_paths.items()}
    before=dashboard.compute(current)['overall']*100
    for shard,path in shard_paths.items():
        base,main,owned=[functions(ref,path) for ref in (BASE,MAIN,OWNED)]
        peer=Counter(dict(zip(FIELDS,(-3,0,3,0),strict=True))) if shard=='2E' else Counter()
        assert delta(base,main)=={k:retained[shard][k]+peer[k] for k in FIELDS}
        desired={k:owned[k]+peer[k] for k in FIELDS}
        assert sum(desired.values())==main['total']
        summary[shard]={'total':main['total'],'before':{k:main[k] for k in FIELDS},'after':desired,
                        'peer_delta':dict(peer)}
        current[shard]={**current[shard],'functions':{**main,**desired}}
    assert len({r['va'] for r in rows if r['shard']=='9R' and r['previous']=='UNMAPPED'})==92
    assert len({r['va'] for r in rows if r['shard']=='9R' and r['survives']})==5
    check_note(report,notes)
    report.update(score_percent_before=before,score_percent_after=dashboard.compute(current)['overall']*100,
                  contributor_transitions=len(rows),distinct_contributor_entries=len(current_by_va))
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(sys.argv[1])
```

### roster.json

```json
[
  {
    "shard": "9R",
    "eid": 2026,
    "va": "0x63d2a318",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 140,
    "survives": true
  },
  {
    "shard": "9R",
    "eid": 2031,
    "va": "0x63d29b40",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 24,
    "survives": true
  },
  {
    "shard": "9R",
    "eid": 2031,
    "va": "0x63d29b58",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 46,
    "survives": true
  },
  {
    "shard": "9R",
    "eid": 2032,
    "va": "0x63d28322",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 74,
    "survives": true
  },
  {
    "shard": "9R",
    "eid": 2032,
    "va": "0x63d2836c",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 74,
    "survives": true
  },
  {
    "shard": "2B",
    "eid": 2034,
    "va": "0x63b34304",
    "previous": "UNMAPPED",
    "state": "DECOMPILED",
    "index_size": 172,
    "survives": true
  },
  {
    "shard": "9R",
    "eid": 2037,
    "va": "0x63d283b6",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 56,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2037,
    "va": "0x63d289ae",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 150,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2042,
    "va": "0x63d2879a",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 48,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2042,
    "va": "0x63d287ca",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 74,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2042,
    "va": "0x63d28a44",
    "previous": "UNMAPPED",
    "state": "DECOMPILED",
    "index_size": 76,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2044,
    "va": "0x63d28814",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 410,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2048,
    "va": "0x63d28a44",
    "previous": "DECOMPILED",
    "state": "SPEC_READY",
    "index_size": 76,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2054,
    "va": "0x63d28a90",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 150,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2062,
    "va": "0x63d28b26",
    "previous": "UNMAPPED",
    "state": "LOCATED",
    "index_size": 1136,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2065,
    "va": "0x63ae5e84",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 164,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2065,
    "va": "0x63d91d9e",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 56,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2065,
    "va": "0x63d91fb6",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 70,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2069,
    "va": "0x63d28b26",
    "previous": "LOCATED",
    "state": "DECOMPILED",
    "index_size": 1136,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2069,
    "va": "0x63d28f96",
    "previous": "UNMAPPED",
    "state": "DECOMPILED",
    "index_size": 144,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2073,
    "va": "0x63d419a8",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 26,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2073,
    "va": "0x63d45ed8",
    "previous": "UNMAPPED",
    "state": "LOCATED",
    "index_size": 42,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2076,
    "va": "0x63b082d0",
    "previous": "UNMAPPED",
    "state": "LOCATED",
    "index_size": 1288,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2076,
    "va": "0x63d9ec4a",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 20,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2077,
    "va": "0x63d9ee36",
    "previous": "UNMAPPED",
    "state": "LOCATED",
    "index_size": 200,
    "survives": false
  },
  {
    "shard": "2C",
    "eid": 2078,
    "va": "0x63b087d8",
    "previous": "UNMAPPED",
    "state": "LOCATED",
    "index_size": 1124,
    "survives": true
  },
  {
    "shard": "9R",
    "eid": 2079,
    "va": "0x6397feec",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 88,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2082,
    "va": "0x63b076bc",
    "previous": "UNMAPPED",
    "state": "LOCATED",
    "index_size": 424,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2082,
    "va": "0x63b07864",
    "previous": "UNMAPPED",
    "state": "LOCATED",
    "index_size": 436,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2086,
    "va": "0x63b0ce00",
    "previous": "UNMAPPED",
    "state": "DECOMPILED",
    "index_size": 204,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2086,
    "va": "0x63da5ac0",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 104,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2086,
    "va": "0x63dac2c4",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 74,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2088,
    "va": "0x63cd7ba4",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 82,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2092,
    "va": "0x63da2a26",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 66,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2092,
    "va": "0x63da5a3c",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 46,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2092,
    "va": "0x63dac30e",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 52,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2094,
    "va": "0x63db5366",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 240,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2094,
    "va": "0x63db5472",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 104,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2094,
    "va": "0x63dba66e",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 48,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2098,
    "va": "0x63da2802",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 66,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2098,
    "va": "0x63da29e4",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 66,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2098,
    "va": "0x63da3064",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 162,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2101,
    "va": "0x63da2a68",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 92,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2101,
    "va": "0x63da2f2e",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 126,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2101,
    "va": "0x63da2fac",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 116,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2104,
    "va": "0x63b47c58",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 88,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2106,
    "va": "0x63da3106",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 366,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2107,
    "va": "0x63984c78",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 136,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2107,
    "va": "0x63d44a56",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 144,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2108,
    "va": "0x63db5456",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 28,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2112,
    "va": "0x639835c8",
    "previous": "LOCATED",
    "state": "SPEC_READY",
    "index_size": 444,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2114,
    "va": "0x63ad5660",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 552,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2114,
    "va": "0x63ad58bc",
    "previous": "UNMAPPED",
    "state": "DECOMPILED",
    "index_size": 188,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2115,
    "va": "0x63984d00",
    "previous": "UNMAPPED",
    "state": "DECOMPILED",
    "index_size": 2308,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2115,
    "va": "0x6398b7d8",
    "previous": "LOCATED",
    "state": "DECOMPILED",
    "index_size": 786,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2118,
    "va": "0x63ae8fd8",
    "previous": "UNMAPPED",
    "state": "LOCATED",
    "index_size": 776,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2120,
    "va": "0x63ad58bc",
    "previous": "DECOMPILED",
    "state": "SPEC_READY",
    "index_size": 188,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2123,
    "va": "0x63b48114",
    "previous": "UNMAPPED",
    "state": "DECOMPILED",
    "index_size": 532,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2124,
    "va": "0x63ce5a8e",
    "previous": "UNMAPPED",
    "state": "LOCATED",
    "index_size": 640,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2125,
    "va": "0x63b47cb0",
    "previous": "UNMAPPED",
    "state": "DECOMPILED",
    "index_size": 1124,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2126,
    "va": "0x63cfd90a",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 48,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2126,
    "va": "0x63cfdcb8",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 14,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2126,
    "va": "0x63d121a6",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 26,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2129,
    "va": "0x63b4cf3c",
    "previous": "UNMAPPED",
    "state": "DECOMPILED",
    "index_size": 172,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2129,
    "va": "0x63bbf848",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 92,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2129,
    "va": "0x63bbf8a4",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 196,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2130,
    "va": "0x63cfd220",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 130,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2130,
    "va": "0x63cfd2b6",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 178,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2130,
    "va": "0x63cfd368",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 202,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2131,
    "va": "0x63d8db4c",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 148,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2131,
    "va": "0x63d8dcd6",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 28,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2131,
    "va": "0x63d92a42",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 30,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2132,
    "va": "0x63cfd2a2",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 20,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2132,
    "va": "0x63cfd6a2",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 124,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2132,
    "va": "0x63cfe812",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 78,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2132,
    "va": "0x63cfeb60",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 62,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2133,
    "va": "0x63bbf7f4",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 84,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2136,
    "va": "0x63806414",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 56,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2136,
    "va": "0x6380644c",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 44,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2136,
    "va": "0x63806478",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 140,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2138,
    "va": "0x63cd6820",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 24,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2138,
    "va": "0x63cd7ca4",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 20,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2139,
    "va": "0x63d8def2",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 68,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2139,
    "va": "0x63d8df36",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 80,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2139,
    "va": "0x63d8df86",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 96,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2140,
    "va": "0x63cff0dc",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 180,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2141,
    "va": "0x63d8dcf2",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 218,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2141,
    "va": "0x63d8ddea",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 118,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2141,
    "va": "0x63d8dfe6",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 40,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2142,
    "va": "0x6380b5c8",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 80,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2142,
    "va": "0x63cfe4ee",
    "previous": "UNMAPPED",
    "state": "DECOMPILED",
    "index_size": 622,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2145,
    "va": "0x63d8dbe0",
    "previous": "UNMAPPED",
    "state": "DECOMPILED",
    "index_size": 226,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2145,
    "va": "0x63d8e61c",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 30,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2145,
    "va": "0x63d8e650",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 16,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2147,
    "va": "0x63d8e660",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 74,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2147,
    "va": "0x63d8e6e8",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 152,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2147,
    "va": "0x63d8e780",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 152,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2148,
    "va": "0x6380b714",
    "previous": "UNMAPPED",
    "state": "DECOMPILED",
    "index_size": 356,
    "survives": false
  },
  {
    "shard": "9R",
    "eid": 2148,
    "va": "0x6380b878",
    "previous": "UNMAPPED",
    "state": "SPEC_READY",
    "index_size": 188,
    "survives": false
  }
]
```

### notes.json

```json
{
  "shard": "docs/avcam-map/shards/S9R_residue.json",
  "rows": {
    "PanoramaSweepStart": {
      "state": "DECOMPILED",
      "base_note_sha256": "588ed87ef20d0f3c29d0207be36afe028b2e022a2ff2f29c1a1fd3aea42dc9b8",
      "pr462_note_sha256": "1a2f2d743e9baa5e0db6741c7cef6478961aa55b53cedfe173eb27b62251d9a9",
      "trunk_note_sha256": "c89ec9901e9fd7c7c40c65e783fcd699da574d33203f41b0fc4f8dce3ea2ee60",
      "restored_note_sha256": "804b9960d866bda7cffadd798a67bf97733cfab4597d0b15ab47c3338e99f952",
      "historical_integration_note_sha256": "804b9960d866bda7cffadd798a67bf97733cfab4597d0b15ab47c3338e99f952",
      "inserted_e2056_text": "E2056 verifies five native admission report paths from 0x638babc0. They pass the early Err format 0x63f088da, status 1, source 0x63f08903 and exact lines 0x8e, 0x96, 0x84, 0xa5 and 0x9e to three original logger calls. Admitted controls reach 0x638bac8e before reporting. The other three indexed formats remain outside this replay. (E2056)",
      "proposed_note": "Original entry 0x638BABC0 follows caller BL 0x635CD65A. Word +0x08 and byte +0x0C in {2,3} reach logger BL 0x638BAC6A with format 0x63F088DA, status 1, source 0x63F08903, line 0x84. A byte value of 1 at +0x0C takes a distinct continuation. Actual rendering and full stage behavior remain open. (E0782) E2056 verifies five native admission report paths from 0x638babc0. They pass the early Err format 0x63f088da, status 1, source 0x63f08903 and exact lines 0x8e, 0x96, 0x84, 0xa5 and 0x9e to three original logger calls. Admitted controls reach 0x638bac8e before reporting. The other three indexed formats remain outside this replay. (E2056) All four stock format strings now produce verified native text. The entry gate distinguishes exactly subtypes 2 and 3 in modes 1 through 3. A separate original stage chooses one of four record words and reports a missing selected word or a subtype above 3. Open and close return statuses are independently staged. (E2149)"
    },
    "PanoramaSweepEnd": {
      "state": "DECOMPILED",
      "base_note_sha256": "1159f2037481b094c6ecac2efce9f3ba39f3e037f7e09aa4d71387538da7501a",
      "pr462_note_sha256": "9c364b4068d6b2ace1cea645ef037a5672dae47047e2525f717d9408ee468ba2",
      "trunk_note_sha256": "7ea1b378a08a92589ad884b1754bee4b522c457b0db4f25891a8ca64eb772654",
      "restored_note_sha256": "b694d3d4e84ed4d30fbe6c98ac96d865e930205bce539ee0effe4068be050221",
      "historical_integration_note_sha256": "b694d3d4e84ed4d30fbe6c98ac96d865e930205bce539ee0effe4068be050221",
      "inserted_e2056_text": "E2056 verifies five native admission report paths from 0x638bae10. They pass the early Err format 0x63f0899e, status 1, source 0x63f08903 and exact lines 0x301, 0x309, 0x2f7, 0x318 and 0x311 to three original logger calls. Admitted controls reach 0x638baf04 before reporting. The other indexed format remains outside this replay. (E2056)",
      "proposed_note": "Original entry 0x638BAE10 follows caller BL 0x63D34678. Its signed compare against 4 on word +0x20 distinguishes 5 from 4. The former reaches logger BL 0x638BAEFC with format 0x63F0899E, status 1, source 0x63F08903, line 0x2F0. Actual rendering and full stage behavior remain open. (E0782) E2056 verifies five native admission report paths from 0x638bae10. They pass the early Err format 0x63f0899e, status 1, source 0x63f08903 and exact lines 0x301, 0x309, 0x2f7, 0x318 and 0x311 to three original logger calls. Admitted controls reach 0x638baf04 before reporting. The other indexed format remains outside this replay. (E2056) The stock entry gate distinguishes subtype and dimensions across the full tested byte domain. The later end format substitutes the nonzero record word at +0x2c only for incoming status 7. Both canonical formats now produce verified native text. (E2149)"
    }
  },
  "overwriting_merge": "e6c5fe195eefd57ee58fc93885d4dbc61598eb34",
  "hash_definition": "SHA-256 of UTF-8 note value without added newline"
}
```
