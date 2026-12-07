# E2071 — Panorama scored-window winner selection

This supplement covers the original S9R paired traversal at `0x63d28b26` through its original wrapper `0x63d28f96`. It uses the same stock ILCE-6400 v2.00 ORIL identity and indexed calls as the wide-span fallback proof. E2069 retains both DECOMPILED grades. This supplement adds evidence with zero grade delta.

For each fitting interval, the original writes the sum of its two contribution arrays and the maximum mask byte to separate scratch arrays. The ascending scan at `0x63d28d24–0x63d28d84` admits a candidate when this maximum is less than the forwarded threshold minus one. Within the verified nonnegative, nonsaturating fixtures, the distance is the absolute difference between the candidate start plus half the span, rounded down, and the midpoint. The fixture origins are zero, so the midpoint is the stride minus one divided by two, rounded down.

When at least one candidate's score is at or below the unsigned cutoff, the original chooses the nearest of those candidates and publishes **zero** to the final score table. The winning scratch score can be nonzero. The `0x63d28d98` path sets the final accumulator to zero and bypasses the recomputation loop. When no admissible score meets the cutoff, the routine minimizes the window sum, using midpoint distance for equal sums, and recomputes the chosen interval's score. In either case the first ascending start wins a full rank tie. The ordered endpoint writes, mask increments, final scores and workspace copies also match the independent model.

The 80 complete wrapper returns comprise 72 two-row cases with one scored pair each and eight four-row cases with three scored pairs each. They use stride eight, spans 1–3, zero bias, a mask threshold of 16 and score cutoffs of 0, 6, 15 or 100. Both directions complete. Private aligned records contain a constant contribution segment and one point segment per row. The native replay checks 160 traversal returns and 96 finalized pairs, with 87 unique winners, seven full ties and 49 at-or-below-cutoff choices. It verifies 9,636 ordered writes, includes a nonzero winning scratch score followed by a zero final score, and checks full record canaries and restored registers. These fixtures establish the scored-window behavior for their admitted domain. Signed overflow and saturation, nonzero accepted rounded origins, and a wider variety of mask-based candidate rejection remain outside the supplement.

## Reproduction

Run with Unicorn 2.1.4 and the same two stock extractions. For membership, use Capstone 5.0.7 and the corrected image-matched index. Trailing references are optional. Pass an E2069/E2070 integration revision to check the grades used for this supplement.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64
```

Receipt SHA-256 `2f84ef4df59929ddf55e105880e48fa89861ea35e8418cab3fbf08242ea3aea8`.

### verify.py

```python
"""Replay the original panorama wrapper on bounded private records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, ENTRY, PAIR, ARRAY = 0x635c6000, 0x63d28f96, 0x63d28b26, 0x63d28a90
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
STACK, OBJ, META, HEAD, SEG, ACC, NEXT, TABLE, DESC, ROWS, FLAGS, MASK, SUM, MAX, FINAL, RET = (
    0x1d000000+i*4096 for i in range(16))
SP = STACK+0x800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((ENTRY,0x63d29026),(PAIR,ENTRY),(ARRAY,PAIR),(0x63d289ae,0x63d28a44),
        (0x63d2872e,0x63d2873a),(0x63d2873e,0x63d28742),(0x63d27d48,0x63d27d52),
        (0x63d27856,0x63d2785e),(0x63d27876,0x63d27880),(0x63d27942,0x63d27946),
        (0x63d2879a,0x63d287ca),(0x63d28804,0x63d28814))
WRITABLE = (OBJ, ROWS, ACC, NEXT, TABLE, MASK, SUM, MAX, FINAL)


def case(image, coordinates, start, stride, span, bias, present, weights, cutoff, limit=0, peaks=()):
    count = len(coordinates)
    pages = {p: bytearray(b"\xa5"*4096) for p in
             (OBJ,META,HEAD,SEG,ACC,NEXT,TABLE,DESC,ROWS,FLAGS,MASK,SUM,MAX,FINAL)}
    pack_into("<11I", pages[OBJ], 4, META if present&1 else 0, DESC if present&2 else 0,
              FLAGS, 0x11223344, FINAL, MASK, SUM, ACC, NEXT, MAX, TABLE)
    pack_into("<H", pages[META], 6, count)
    pack_into("<H", pages[META], 10, stride)
    pack_into("<III", pages[META], 0x30, count, count, HEAD)
    pack_into("<I", pages[DESC], 12, ROWS)
    pack_into("<H", pages[FLAGS], 2, span)
    pack_into("<H", pages[FLAGS], 6, bias)
    endpoints = [(i%2, stride-1-i%2) for i in range(count)]
    for i, (value, (lo, hi)) in enumerate(zip(coordinates, endpoints)):
        pack_into("<fHH", pages[ROWS], 12*i+4, value, lo, hi)
        pack_into("<III", pages[HEAD], 16*i+4, 1+bool(peaks), 0, SEG+0x20*i)
        pack_into("<5H", pages[SEG], 0x20*i, 0, 0, weights[i], stride-1, 1)
        if peaks:
            x, height=peaks[i]
            pack_into("<5H", pages[SEG], 0x20*i+10, 0, x, height, x, 1)

    allowed = {(OBJ+off,4) for off in range(4,0x30,4)}
    allowed.update(((META+6,2),(META+10,2),(META+0x30,4),(META+0x34,4),(META+0x38,4),
                    (DESC+12,4),(FLAGS+2,2),(FLAGS+6,2)))
    for i in range(count):
        allowed.update((ROWS+12*i+o,n) for o,n in ((4,4),(8,2),(10,2)))
        allowed.update((HEAD+16*i+o,4) for o in (4,12))
        allowed.update((SEG+32*i+o,2) for o in range(0,20 if peaks else 10,2))
    allowed.update((p+4*i,4) for p in (ACC,NEXT,SUM) for i in range(stride))
    allowed.update((p+i,1) for p in (MASK,MAX) for i in range(stride))

    expected, visits, pair_returns, winners = [], [], [], []
    contribution = [[weight]*stride for weight in weights]
    for i,(x,height) in enumerate(peaks):
        contribution[i][x]+=height
    if present==3:
        rounded = [int(x+0.5 if x>=0 else x-0.5) for x in coordinates]
        origin = min(0,*rounded)
        extent = max(stride-1,*(v+stride-1 for v in rounded))-origin+1
        expected.append((OBJ+0x10,4,extent))
        if not origin:
            assert all(value==0 for value in rounded)
            mask=[0]*extent
            expected.extend((MASK+i,1,0) for i in range(extent))
            def accumulator(index, buf):
                visits.append((ARRAY,OBJ,index,buf))
                expected.extend((buf+4*i,4,0) for i in range(stride))
                expected.extend((buf+4*i,4,weights[index]) for i in range(stride))
                if peaks:
                    x,_=peaks[index]
                    expected.append((buf+4*x,4,contribution[index][x]))
                expected.extend((TABLE+4*(1+stride*index+i),4,v)
                                for i,v in enumerate(contribution[index]))

            def update_mask(left, right, delta):
                for x in range(left,right+1):
                    mask[x]=(mask[x]+delta)&255
                    expected.append((MASK+x,1,mask[x]))

            for stop,ret_site in ((count-1,0x63d28fde),(0,0x63d29018)):
                visits.append((PAIR,OBJ,start,stop,limit,cutoff))
                accumulator(start,ACC)
                pair_returns.append((ret_site, int(start==stop or limit>0)))
                step=1 if start<stop else -1
                for index in range(start,stop,step):
                    neighbor=index+step
                    accumulator(neighbor,NEXT)
                    lo,hi=sorted((index,neighbor))
                    lower=max(endpoints[lo][0]+bias,endpoints[hi][0])
                    upper=min(endpoints[lo][1],endpoints[hi][1]-bias)
                    combined=[a+b for a,b in zip(contribution[index],contribution[neighbor])]
                    candidates=[]
                    for j,x in enumerate(range(lower,upper-span+1)):
                        score=sum(combined[x:x+span])
                        occupancy=max(mask[x:x+span])
                        expected.extend(((SUM+4*j,4,score),(MAX+j,1,occupancy)))
                        if occupancy<limit-1:
                            midpoint=(stride-1)//2
                            candidates.append((x,score,abs(x+span//2-midpoint)))
                    if not limit:
                        break
                    under=[]
                    if candidates:
                        under=[v for v in candidates if v[1]<=cutoff]
                        if under:
                            rank=lambda v: v[2]
                            pool=under
                        else:
                            rank=lambda v: (v[1],v[2])
                            pool=candidates
                        winner=min(pool,key=rank)
                        ties=sum(rank(v)==rank(winner) for v in pool)
                        lower=winner[0]
                        upper=lower+span-1
                        winners.append((index,neighbor,lower,upper,len(candidates),ties,bool(under),winner[1]))
                    else:
                        assert lower<=upper and upper-lower<span and all(mask[x]<limit-1 for x in range(lower,upper+1))
                    if step>0:
                        endpoints[index]=(endpoints[index][0],upper)
                        endpoints[neighbor]=(lower,endpoints[neighbor][1])
                        expected.extend(((ROWS+12*index+10,2,upper),(ROWS+12*neighbor+8,2,lower)))
                    else:
                        endpoints[index]=(lower,endpoints[index][1])
                        endpoints[neighbor]=(endpoints[neighbor][0],upper)
                        expected.extend(((ROWS+12*index+8,2,lower),(ROWS+12*neighbor+10,2,upper)))
                    expected.append((FINAL+4*lo,4,0 if under else sum(combined[lower:upper+1])))
                    update_mask(*endpoints[index],1)
                    if neighbor==stop:
                        update_mask(*endpoints[neighbor],1)
                    expected.extend((ACC+4*i,4,v) for i,v in enumerate(contribution[neighbor]))
                if stop==count-1 and start and start!=stop:
                    left,right=endpoints[start]
                    update_mask(left,right,-1)
    result=int(present==3 and origin==0)

    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    mapped=set()
    for lo,hi in CODE:
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page not in mapped:
                vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
                vm.mem_write(page,image[page-BASE:page-BASE+4096])
                mapped.add(page)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*4096)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for p,data in pages.items():
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p in WRITABLE else 0))
        vm.mem_write(p,bytes(data))
    for i,r in enumerate(REG):
        vm.reg_write(r,(OBJ,start,limit,cutoff)[i] if i<4 else 0x92410000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_D8,0x11223344ab78cdef)
    actual,stores,returns=[],[],[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in (ARRAY,PAIR):
            values=tuple(vm.reg_read(r) for r in REG[:3 if pc==ARRAY else 4])
            if pc==PAIR:
                values+=unpack("<I",vm.mem_read(vm.reg_read(arm.UC_ARM_REG_SP),4))
            actual.append((pc,*values))
        if pc in (0x63d28fde,0x63d29018):
            returns.append((pc,vm.reg_read(REG[0])))
    def memory(_,kind,a,n,v,__):
        if SP-224<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            stores.append((a,n,v&((1<<(8*n))-1)))
            assert len(stores)<=len(expected) and stores[-1]==expected[len(stores)-1],(stores[-1],expected[len(stores)-1:][:1])
        else:
            assert (a,n) in allowed,(hex(a),n)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,RET,count=6000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(REG[0])==result
    assert [vm.reg_read(r) for r in REG[4:12]]==[0x92410000+i for i in range(4,12)]
    assert vm.reg_read(arm.UC_ARM_REG_D8)==0x11223344ab78cdef
    assert actual==visits and stores==expected and returns==pair_returns,(actual,visits,returns,pair_returns)
    for a,n,v in stores:
        pages[a&~4095][a&4095:(a&4095)+n]=v.to_bytes(n,"little")
    assert all(vm.mem_read(p,4096)==v for p,v in pages.items())
    assert all(vm.mem_read(a,32)==b"\xa5"*32 for a in (SP,STACK))
    return [coordinates,start,stride,span,bias,present,weights,cutoff,result,limit,peaks,winners,stores,actual,returns]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    rows=[case(image,(0.0,0.0),start,8,span,0,3,(2,3),cutoff,16,peaks)
          for start,span,cutoff,peaks in product((0,1),(1,2,3),(0,6,15,100),
                                                 (((3,7),(3,5)),((2,1),(4,2)),((0,0),(0,0))))]
    rows.extend(case(image,(0.0,0.0,0.0,0.0),start,8,span,0,3,(2,3,7,11),cutoff,16,
                     ((3,7),(3,5),(4,8),(2,6)))
                for start,span,cutoff in product((0,3),(1,2),(0,100)))
    witnesses=[w for row in rows for w in row[-4]]
    assert {w[0] for w in witnesses}=={0,1,2,3}
    assert any(w[5]>1 for w in witnesses) and any(w[5]==1 for w in witnesses)
    assert {w[6] for w in witnesses}=={False,True}
    assert any(w[6] and w[7]>0 for w in witnesses)
    return {"image_sha256":SHA,"complete_returns":len(rows),
            "successful_wrappers":sum(row[8] for row in rows),
            "pair_returns":sum(len(row[-1]) for row in rows),
            "winner_ties":sum(w[5]>1 for w in witnesses),
            "unique_winners":sum(w[5]==1 for w in witnesses),
            "at_or_below_cutoff_winners":sum(w[6] for w in witnesses),
            "pair_successes":sum(value for row in rows for _,value in row[-1]),
            "adjacent_pairs":sum(edge[0]==ARRAY and edge[3]==NEXT for row in rows for edge in row[-2]),
            "final_scores_written":sum(FINAL<=address<FINAL+4096 for row in rows for address,_,_ in row[-3]),
            "ordered_writes":sum(len(row[-3]) for row in rows),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check indexed panorama entries, original BLs and prior grade provenance."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
BASE, ENTRY, PAIR = 0x635c6000, 0x63d28f96, 0x63d28b26
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"

OWNERS = {
    ENTRY: (144, ((0x63d2916c,0x63d29026),)),
    PAIR: (1136, ((0x63d28fda,ENTRY),(0x63d29014,ENTRY))),
}
PRIOR = {
    "2037-avcam-panorama-vertical-extent-and-four-word-records.md": "Extent helper's indexed wrapper caller",
    "2054-avcam-panorama-contribution-accumulator.md": "Accumulator's indexed pair caller",
    "2062-avcam-panorama-paired-contribution-coordinates.md": "Pair LOCATED and wrapper caller only",
    "2069-avcam-panorama-row-pair-mask-computation.md": "Both entries DECOMPILED",
}


def check(image, index, refs):
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,(size,incoming) in OWNERS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,parent,"bl") for site,parent in incoming]
            for site,_ in incoming:
                i,=cs.disasm(image[site-BASE:site-BASE+4],site)
                assert (i.mnemonic,i.op_str)==("bl",f"#{va:#x}")
    grades={}
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in OWNERS
        matches=subprocess.run(["git","grep","-inE","63d28f96|63d28b26",ref,"--","docs"],
                               text=True,capture_output=True)
        assert matches.returncode in (0,1),matches.stderr
        mentions = {}
        for match in matches.stdout.splitlines():
            _, path, _, line = match.split(":", 3)
            file = Path(path).name
            if path.startswith("docs/evidence/") and file in PRIOR:
                mentions[file[:4]] = PRIOR[file]
            elif path.startswith("docs/evidence/2071-"):
                assert path.endswith(".md")
                mentions["2071"] = "Scored-window supplement without grade change"
            else:
                allowed_links = ("[E2069](../evidence/2069-avcam-panorama-row-pair-mask-computation.md)",
                                 "[E2071](../evidence/2071-")
                assert path in {"docs/map/imaging-pipeline.md", "docs/map/qemu-a6400.md"}, (ref, path)
                assert line.startswith("| ") and any(link in line for link in allowed_links), (ref, line)
        wrapper = "DECOMPILED" if "2069" in mentions else "UNMAPPED"
        pair = "DECOMPILED" if "2069" in mentions else "LOCATED" if "2062" in mentions else "UNMAPPED"
        grades[ref] = {"mentions": mentions, "wrapper": wrapper, "pair": pair}
    return {"image_sha256":SHA,"domain":"9R","denominator":58144,
            "rows":{hex(va):size for va,(size,_) in OWNERS.items()},"baseline_grades":grades}


if __name__=="__main__":
    print(json.dumps(check(Path(sys.argv[1]).read_bytes(),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
