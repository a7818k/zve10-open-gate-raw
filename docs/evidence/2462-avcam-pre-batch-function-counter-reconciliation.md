# E2462 — Resolve the early carry of 21 duplicate function bookings

The six early E2458 bookings and the 15 early E1924/E1928 bookings survive the counter rebuilds before batch 23. The later E2458 and E2460 integration checks establish the repeated bookings. This record removes the remaining **21 duplicate contributions** to the S9R aggregate. All affected keys retain their highest evidenced grades.

The combined correction in UNMAPPED, LOCATED, DECOMPILED, SPEC_READY order is **(+6, 0, +10, −16)**.

| Cohort | Exact affected keys | Counter correction |
| --- | ---: | --- |
| E2458 historical overlaps | 6 | `(+6, 0, −5, −1)` |
| E1924 and E1928 manual setting promotions | 15 | `(0, 0, +15, −15)` |

The six keys are `0x63ad04dc`, `0x63ba8d24`, `0x63bd99c8`, `0x63bd9a64`, `0x638e6180` and `0x638e6278`. E2458 lists their individual before and after grades. The other cohort comprises E1924's `0x63bdacd4`, `0x63bdad34`, `0x63bdad58`, `0x63bdad88`, `0x63bdae44` and `0x63bdae74` and E1928's `0x63bdac98`, `0x63bdacac`, `0x63bdacc0`, `0x63bdacf8`, `0x63bdad0c`, `0x63bdad20`, `0x63bdae1c`, `0x63bdae30` and `0x63bdaf8c`. Each of these 15 keys has one original manual DECOMPILED → SPEC_READY contribution, one E6011 contribution restored in E7036, and one E6021 contribution. E2460 already removed one repeated contribution per key in its 376-row ledger overlap. This record removes the other repeat on these 15 keys. The six E2458 keys are disjoint from E2460's 376 and from the 15. The verifier checks that both cohorts are disjoint from the authored E6019 and E7043 restoration rosters.

At the pinned topic `231c0c759aa8b08ea0f4200c9cef66332e6412bf`, which includes E2460, the additional correction moves `(1152,386,12710,42534)` to `(1158,386,12720,42518)`. The 56,782-row inventory stays fixed.

## Early booking and carry

The S9R increment from the three E2458 manual source commits matches the inner `725486f0` vector `(−6,0,+5,+1)`; outer `0c8a89cf` also includes the independent display locate at `96bc4b99`. E1924's final merge `0e71269c` books the exact six promotions. E1928's final merge `df6185b3` books nine promotions alongside `d8d1ef25`'s unrelated `(−6,+2,0,+4)`.

The verifier compares all 73 first-parent intervals from `0c8a89cf` to `4c855a43`. Ordinary intervals match the sum of unique authored changes. The special cases below use the original incoming snapshots or explicit components of their rebuilds.

| Receiving interval | Independently checked source |
| --- | --- |
| `69ab31f1`, `7652d806` | Each published vector equals its unique authored changes after removing four integration-only re-sums. Those re-sums were measured against temporary in-branch merge states. |
| `c7764973`, `d991bdf7`, `3a16cc48` | The published changes match `8fd02d2a`, `9e787781` and `671637ad` respectively. The intermediate offset commits restore the immediately preceding shard vector. |
| `75134c4a` | The aggregate carries `3d5e08ac`; the alternate `d31e07af` counters do not enter this snapshot. Receiving branch `16464a7b` adds exactly the former vector to its outer first-parent baseline. The latter source's distinct signed-color and encoder-quality records give no earlier historical-counter reversal. |
| `c409af88`, `16ac8933` | #296 carries `2e4bb32e`'s FC score credit and omits the eight separate `0a1f950e` advances. #302 copies `54d5d58f`'s EXIF restore from the immediately preceding base, keeping the six historical bookings while dropping that one intervening FC score increment. |
| `fe217790` and the later #310 reconciliation | `b5edd193`, `937dd182` and `5a4dabd8` carry the exact same recovered counts. They restore the eight advances and one FC score credit above. The published `fe217790` change plus `6e87ba33` then equals both recovered changes and the unrelated `831fc8e9` and `d3988a19` contributions. The FC score receives no additional credit here. |
| `d556df25`, `21ac1d48` | Batch 1 books `9ba41908`. Batch 2 instead copies the leaf branch `f219679a`, whose parent `6cb5338c` has the exact E1924/E1928 receiving counters from `df6185b3`. The replacement loses the newer batch-1 vector, leaving both early manual cohorts in the copied baseline. |
| `e888e0ba` | Original Git evidence verifies `8052ad13`'s exact disjoint 30-key recovery from `9ba41908`, `8b03de67`, `c72e3140` and `9b6779c2` relative to the batch-2 baseline. The verifier checks the 30-key roster drawn from E1934–E1951 against both cohorts and the E1966 leaves. Its 30 distinct keys are disjoint from all three. The other nonzero inner change is `9bec39bb`. |
| `dbc5b7e5` | The batch-4 rebuild's `6e5efdd8` net contribution and four photography sources exactly explain the published vector. The whole authored `cc093fa6` vector would overcount it. |
| `3e23890e` | The receiving base and older branch base `2c4094fa` have equal function counters. The only published additions are the five advances at `e15f2a26`, `be8b0d59` and `04713114`. E2155 restores the specific omitted later photographic entries in `6ec10831`. |
| `b0716cbf`, `34fad715` | The former carries one copy of each two repeated commits for block sizing and color coefficient initialization. The latter carries one of the two authored copies of E2273. |
| `db7386ce`, `fa7efbe8`, `645714f4` | E2362 traces the four batch-13 separate-chain contributions at `83b14e80`, `b58a6934`, `42ce4ab9` and `0e0df193` to the identical pre-integration base at `83b14e80^1`. Their total is `(−1320,0,0,+1320)`. The temporary `4a45aae8` vector adds `(−52,+6,−1,+47)` to the same base. The final `e5276894` restore takes SPEC_READY from the separate chain, retains LOCATED and DECOMPILED from the temporary vector and recomputes UNMAPPED. That gives the mixed published movement `(−1325,+6,−1,+1320)`. The batch-14 vector consists of `c932e687` and 4,751 new DAG rows. The batch-15 published vector consists of the increments at `5a14e21c`, `60ca6c9e` and `899988ca`. The first includes the exact E2367 repair and the independent `cfa57b08` contribution. |
| `402f30bc`, `4c855a43` | Batch 21 carries E7034's `4980ddde` contribution but omits E6011. Batch 22 carries only `803e946d`'s 6,809 UNMAPPED → DECOMPILED rows. |

After batch 22, E7036 reintroduces the E6011 vector. The verifier independently checks the E2458 allocation of the 23 first-parent snapshots through `2ed05404`, including E6021's intact aggregate contribution. It checks the fixed key, body digest, original and repeated grade direction, and indexed size for all 15 overlap rows. It uses no firmware and proposes no change to function grades, commands, tags or the denominator.

## Reproduction

Save the accompanying verifier as `reconcile2462.py` in a temporary directory designated by `PACKET`. From a clone containing the pinned upstream and authored Git objects and the E2458 publication at topic `231c0c75`, run with Python 3.10 or later and assertions enabled. The verifier reads E2458's authored allocations as literal data and independently checks their counter changes.

```sh
python3 -B "$PACKET/reconcile2462.py" > "$PACKET/2462.json"
shasum -a 256 "$PACKET/2462.json"
```

The receipt has SHA-256 `277daad2fa8c88eb339bda28d02221c181f873ae7298a80629145f447c6849b6`.

## reconcile2462.py

```python
"""Audit survival of the older E2410, E1924 and E1928 counter contributions."""
from ast import Assign, Name, literal_eval, parse
from functools import lru_cache
import json
import re
from subprocess import check_output

EARLY = "0c8a89cfa03c7ec09d20a2fa77b3e02720504fb0"
BASE = "4c855a4330ab3b86da7a35988d92831e57c91373"
UPSTREAM = "2ed054042736695f1dce2ded0bd6491611523475"
TOPIC = "231c0c759aa8b08ea0f4200c9cef66332e6412bf"
SHARD = "docs/avcam-map/shards/S9R_residue.json"
ZERO = (0,0,0,0)
E2458 = {"0x63ad04dc","0x63ba8d24","0x63bd99c8","0x63bd9a64","0x638e6180","0x638e6278"}

BATCH3 = {('9ba41908', 'E1935'): [('0x636b3948', 'S'), ('0x63c686f0', 'D'), ('0x63c6fc3e', 'S')],
 ('8b03de67', 'E1941'): [('0x6375f464', 'D'), ('0x63cd07e4', 'S'), ('0x63cd0866', 'S')],
 ('c72e3140', 'E1945'): [('0x6375f740', 'S'), ('0x63cd0dce', 'S')],
 ('8b03de67', 'E1940'): [('0x6386437c', 'L')],
 ('8b03de67', 'E1939'): [('0x638ba094', 'L'), ('0x638ba1fc', 'L')],
 ('9ba41908', 'E1937'): [('0x638babc0', 'L'), ('0x638bae10', 'L')],
 ('9b6779c2', 'E1951'): [('0x639835c8', 'L')],
 ('c72e3140', 'E1946'): [('0x6398b7d8', 'L')],
 ('9ba41908', 'E1936'): [('0x63ae7604', 'L')],
 ('9b6779c2', 'E1949'): [('0x63b9be24', 'S'), ('0x63b9bed8', 'D')],
 ('9b6779c2', 'E1950'): [('0x63cbb6b0', 'L'), ('0x63cbe60c', 'S'), ('0x63cbebfa', 'L')],
 ('8b03de67', 'E1938'): [('0x63db508e', 'S'), ('0x63db5234', 'S'), ('0x63db5354', 'S')],
 ('9ba41908', 'E1934'): [('0x63db51aa', 'S'),
                         ('0x63db51d4', 'S'),
                         ('0x63db51fa', 'S'),
                         ('0x63db524a', 'S')],
 ('c72e3140', 'E1944'): [('0x63db5a1c', 'S'), ('0x63db832e', 'S')]}

# Integration-only re-sums and cloned commits. Their unique authored counterparts
# are included in the ordinary sum. The entries are scoped to one receiving merge.
EXCLUDE = {
    "69ab31f1": {"8d75aa6e","c2576343","e405d054","bfee7b3b"},
    "c7764973": {"4268109a"},
    "d991bdf7": {"3d709322"},
    "75134c4a": {"d31e07af"},
    "7652d806": {"6ea3694c","a8e7f9dd","98af4adf","9383a888"},
    "3a16cc48": {"9ef238ea","d4c6c3c7"},
    "c409af88": {"e2a12cb0","0a1f950e"},
    "d556df25": {"c72e3140","8b03de67"},
    "dbc5b7e5": {"cc093fa6"},
    "b0716cbf": {"41430b23","42feee12"},
    "34fad715": {"21634f98"},
    "402f30bc": {"65393601"},
    "4c855a43": {"38ce45d1","b04e4f9a"},
}
# Transfers and replacements use statements verified explicitly below.
OVERRIDES = {
    "16ac8933": (-1,-3,4,0),
    "fe217790": (-17,-3,4,16),
    "21ac1d48": (-189,-3,-1,193),
    "e888e0ba": (-34,10,3,21),
    "3e23890e": (-5,0,0,5),
    "db7386ce": (-1325,6,-1,1320),
    "fa7efbe8": (-4752,0,0,4752),
    "645714f4": (-4798,3,6,4789),
}


def git(*args):
    return check_output(("git",*args),text=True)


def add(*vectors):
    return tuple(map(sum,zip(ZERO,*vectors)))


def sub(left,right):
    return tuple(a-b for a,b in zip(left,right,strict=True))


@lru_cache(maxsize=None)
def counts(revision):
    row=json.loads(git("show",f"{revision}:{SHARD}"))["functions"]
    values=tuple(row[k] for k in ("unmapped","located","decompiled","spec_ready"))
    if not sum(values)==row["total"]==56782:
        raise ValueError(f"Intermediate noncanonical vector at {revision}")
    return values


def delta(ref):
    return sub(counts(ref),counts(f"{ref}^1"))


def parents(ref):
    return git("show","-s","--format=%P",ref).split()


def unpacked_outer(revision, authored):
    assert delta(revision)==add(*(delta(ref) for ref in authored))


def document(revision, evidence_id):
    prefix=f"docs/evidence/{evidence_id}-"
    file,=(name for name in git("ls-tree","-r","--name-only",revision,"docs/evidence").splitlines()
           if name.startswith(prefix))
    return git("show",f"{revision}:{file}")


def post23():
    # Read the published allocation as literals and independently remeasure each source.
    evidence=document(TOPIC,"2458")
    fence,=re.findall(r"^```python\n(.*?)^```",evidence,re.M|re.S)
    tables={}
    for node in parse(fence).body:
        if isinstance(node,Assign) and len(node.targets)==1 and isinstance(node.targets[0],Name):
            name=node.targets[0].id
            if name in ("COMPONENTS","AUTHORED"):
                tables[name]=literal_eval(node.value)
    result=[]
    for commit in git("rev-list","--first-parent","--reverse",f"{BASE}..{UPSTREAM}").splitlines():
        terms=tables["COMPONENTS"].get(commit[:8],{})
        for name,value in terms.items():
            source=tables["AUTHORED"][name]
            assert delta(source)==value
            git("merge-base","--is-ancestor",source,commit)
        assert delta(commit)==add(*terms.values())
        result.append(dict(commit=commit,delta=delta(commit),components=terms))
    assert len(result)==23
    return result


def checked_keys():
    keys={}
    for number,count in (("1924",6),("1928",9)):
        rows=document(UPSTREAM,number).splitlines()
        keys[number]={key for row in rows if row.startswith("|")
                      for key in re.findall(r"0x[0-9a-f]{8}",row.split("|")[1])}
        assert len(keys[number])==count
    manual=keys["1924"]|keys["1928"]
    assert len(manual)==15 and manual.isdisjoint(E2458)
    def ledger(revision,name):
        return {row["va"]:row for row in map(json.loads,
                    git("show",f"{revision}:docs/avcam-map/{name}").splitlines())}

    earlier=ledger("65393601","setting-functions.jsonl")
    repeated=ledger("0a6200f1","s4-band-functions-3.jsonl")
    for key in manual:
        a,b=earlier[key],repeated[key]
        assert a["shard"]==b["shard"]=="9R"
        assert a["state"]==b["from_state"]=="DECOMPILED" and b["state"]=="SPEC_READY"
        assert a["index_size"]==b["index_size"] and a["body_sha256"]==b["body_sha256"]
        assert b.get("entry_va",key)==key
    all_settings={key for key,row in earlier.items() if row["shard"]=="9R"
                  and 0x63aa0000<=int(key,16)<0x63c40000}
    assert len(all_settings)==379 and E2458.isdisjoint(all_settings)
    old=set()
    additions={}
    for (source,eid), rows in BATCH3.items():
        doc=document(source,eid[1:]).lower()
        for key,grade in rows:
            assert key not in old and key in doc
            old.add(key)
            move=tuple(-1 if i==0 else int(i=="ULDS".index(grade)) for i in range(4))
            additions[source]=add(additions.get(source,ZERO),move)
    assert len(old)==30 and old.isdisjoint(manual|E2458)
    leaves=ledger("f219679a","leaf-functions.jsonl")
    assert old.isdisjoint(leaves)
    for source,vector in additions.items():
        assert delta(source)==vector, (source,vector)
    assert add(*additions.values())==delta("8052ad13")

    for name in ("s4-band-upgrades-8.jsonl","linked-v9-upgrades-1.jsonl",
                 "linked-v9-functions-1.jsonl","linked-v9-decompiled-functions-1.jsonl"):
        assert not (manual|E2458).intersection(ledger(UPSTREAM,name))

    return dict(E2458=sorted(E2458), E1924=sorted(keys["1924"]), E1928=sorted(keys["1928"]),
                batch3_disjoint=sorted(old))


def main():
    early=EARLY
    unpacked_outer("725486f0",("d9237c24","4e7480b1","14a1d5e8"))
    unpacked_outer(early,("725486f0","96bc4b99"))
    assert delta("0e71269c")==delta("2c3da834")== (0,0,-6,6)
    assert delta("0dfc908d")== (0,0,-9,9)
    unpacked_outer("df6185b3",("d8d1ef25","0dfc908d"))
    assert counts("6cb5338c")==counts("df6185b3")

    # #302 copies the old EXIF snapshot, dropping only the new E1872 move.
    assert counts("16ac8933")==counts("54d5d58f")
    assert counts("54d5d58f^1")==counts("3a16cc48")
    assert counts("16ac8933^1")==counts("c409af88")
    assert delta("c409af88")==delta("2e4bb32e")== (0,-1,0,1)
    assert delta("16ac8933")==sub(delta("54d5d58f"),delta("2e4bb32e"))

    # Two #310 rebuilds together carry exactly four unrelated source changes.
    assert counts("937dd182")==counts("b5edd193")==counts("5a4dabd8")
    assert counts("b5edd193^1")==counts("54d5d58f")==counts("5a4dabd8^1")
    unpacked_outer("b5edd193",("2e4bb32e","0a1f950e"))
    assert add(delta("fe217790"),delta("6e87ba33"))==add(
        *(delta(ref) for ref in ("2e4bb32e","0a1f950e","831fc8e9","d3988a19")))

    # Batch 2 took the exact leaf branch baseline from before batch 1.
    assert counts("21ac1d48")==counts("f219679a")
    assert counts("f219679a^1")==counts("6cb5338c")==counts("df6185b3")
    assert delta("21ac1d48")==sub(delta("f219679a"),delta("d556df25"))

    # Batch 3 restores exactly the 30 E1949-era photographic movements (E1934–E1951).
    assert counts("8052ad13")==counts("b83e940d")
    assert counts("8052ad13^1")==counts("21ac1d48")
    unpacked_outer("8052ad13",("9ba41908","8b03de67","c72e3140","9b6779c2"))
    unpacked_outer("e888e0ba",("8052ad13","9bec39bb"))

    assert counts("3e23890e^1")==counts("2c4094fa")
    unpacked_outer("3e23890e",("e15f2a26","be8b0d59","04713114"))
    assert delta("6ec10831")==(-87,5,11,71)  # E2155 scoped restoration.

    # Batch 13's separate #693 stack starts from the exact published base.
    assert counts("83b14e80^1")==counts("db7386ce^1")
    batch13_base=counts("db7386ce^1")
    assert counts("4a45aae8")==add(batch13_base,(-52,6,-1,47))
    stack=("83b14e80","b58a6934","42ce4ab9","0e0df193")
    assert add(*(delta(ref) for ref in stack))==(-1320,0,0,1320)
    assert counts("0e0df193")==add(batch13_base,(-1320,0,0,1320))
    assert counts("db7386ce")==counts("e5276894")
    # E2362 shows the restore adopts the separate stack's S, retains interim L/D,
    # and recomputes U to keep the 56,782-item denominator.
    u,l,d,_=counts("4a45aae8")
    s=counts("0e0df193")[3]
    assert counts("db7386ce")==(56782-l-d-s,l,d,s)
    unpacked_outer("fa7efbe8",("c932e687","ce16eb17","77dde130","4f0df7c3","8a0914af","9168a151"))
    assert delta("5af7c019")==(-64,3,1,60)  # E2367 includes E2362's batch 13 repair.
    assert delta("5a14e21c")==add(delta("5af7c019"),delta("cfa57b08"))
    unpacked_outer("645714f4",("5a14e21c","60ca6c9e","899988ca"))

    # Compare every original published interval after the six first appeared.
    intervals = []
    used=set()
    for ref in git("rev-list","--first-parent","--reverse",f"{early}..{BASE}").splitlines():
        key=ref[:8]
        selected=[]
        excluded=[]
        for source in git("rev-list","--no-merges",f"{ref}^1..{ref}","--full-history","--",SHARD).splitlines():
            if source[:8] in EXCLUDE.get(key,set()):
                excluded.append(source[:8])
                continue
            try:
                movement=delta(source)
            except ValueError:
                assert key in OVERRIDES or key in ("69ab31f1","402f30bc"), (key,source)
                continue
            if movement!=ZERO:
                selected.append((source[:8],movement))
        assert set(excluded)==EXCLUDE.get(key,set()), (key,excluded,EXCLUDE.get(key,set()))
        expected=OVERRIDES.get(key,add(*(v for _,v in selected)))
        assert delta(ref)==expected, (key,delta(ref),expected,selected)
        if key in EXCLUDE or key in OVERRIDES:
            used.add(key)
            intervals.append(dict(ref=ref,delta=expected,authored=selected,excluded=excluded))
    assert used==set(EXCLUDE)|set(OVERRIDES)
    assert len(git("rev-list","--first-parent",f"{early}..{BASE}").splitlines())==73

    # Later convergence is covered by the verified E2458 and E2460 allocations.
    assert counts(UPSTREAM)==(1268,391,12491,42632)
    assert counts(TOPIC)==(1152,386,12710,42534)
    correction=(6,0,10,-16)
    keys=checked_keys()
    later=post23()
    print(json.dumps(dict(pre23_interval_count=73, nontrivial_intervals=intervals,
                          main=UPSTREAM, main_recorded=counts(UPSTREAM),
                          e2458=(6,0,-5,-1), e2460_manual=(0,0,15,-15),
                          additional=correction, topic=TOPIC, exact_keys=keys,
                          post23_intervals=later,
                          topic_recorded=counts(TOPIC),
                          topic_proposed=add(counts(TOPIC),correction)),indent=2,sort_keys=True))


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    main()
```
