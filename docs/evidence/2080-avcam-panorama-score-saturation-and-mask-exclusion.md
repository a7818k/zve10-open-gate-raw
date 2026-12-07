# E2080 — Panorama positive origins, occupancy and score limits

This supplemental replay uses the stock ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. It reuses the E2069 exact S9R wrapper `0x63d28f96` (144 bytes) and traversal `0x63d28b26` (1,136 bytes). Membership checks the wrapper's incoming BL from `0x63d2916c` and both traversal BLs from `0x63d28fda` and `0x63d29014`. E2071 supplies the previous zero-origin scored-window proof.

The wrapper admits positive rounded row origins when the minimum of those origins and zero is zero. It clears the expanded mask, whose length in these fixtures is stride plus the largest rounded origin. The two contribution reads at `0x63d28c90` and `0x63d28c94` use each row's own origin-relative index for the same absolute mask coordinate. Tests include 0.5 and 1.5 rounding ties, unequal row origins in both directions, and a four-row record with origins 0.5, 1.5, 2.5 and 0. A threshold of 2 rejects candidates whose maximum mask byte is at least 1. The native replay checks exclusion with nonzero masks left by earlier pairs. It also checks return zero when the directional scan cannot find an eligible interval, while the enclosing wrapper still returns 1.

The scratch score at `0x63d28cd2` and finalized score at `0x63d28ea0` or `0x63d28ec4` are 32-bit stores. The ordinary score cases preserve both 65,535 and 65,536. Large contributions from genuine unsigned 16-bit segment fields cross the signed-word limit. In the measured nonnegative domain, the original limits a running sum to 2,147,483,647 at `0x63d28ca6–0x63d28cb0` and `0x63d28e6e–0x63d28e74`. For example, two row contributions of 960,000,000 give one in-range step of 1,920,000,000 and saturate on a second step. The independent oracle adds origin-adjusted values and bounds the result at signed word maximum. It checks both scratch and finalized score stores.

The 156 wrapper runs all return 1 and include 312 traversal returns, of which 264 return 1. The replay checks 180 adjacent-pair preparations, 132 finalized scores, 168 scratch and 16 final stores of signed-word maximum, and 12 fitting windows excluded by a nonzero mask under a positive threshold. It verifies 25,959 ordered writes and full private data-page canaries. The prepared fixtures use stride 12, bias zero, spans 1–3, finite nonnegative coordinates, aligned disjoint records and one constant nonnegative contribution segment per row. Score cutoff is zero. The result covers the demonstrated guards and both directions. Signed and wrapping input profiles, full caller preconditions, and combinations with the earlier cutoff/tie cases remain outside this proof. Both functions retain the E2069 DECOMPILED grades on `c11afe60`. This supplement changes no shard totals.

## Reproduction

Save both scripts under `PACKET`. Run with Unicorn 2.1.4 and Capstone 5.0.7 from the repository root. Trailing membership refs are optional.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 c11afe60
```

Both extractions produce receipt SHA-256 `b33bb8b4df9e242a1355654703a39dcc30ff56b178873e777ae920910c7f5c94`.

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


def case(image, coordinates, start, stride, span, bias, present, weights, cutoff, limit=0, peaks=(), multiplier=1):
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
    positions=[int(value+0.5) for value in coordinates]
    endpoints = [(offset+i%2, offset+stride-1-i%2) for i,offset in enumerate(positions)]
    capacity = max(positions)+stride
    for i, (value, (lo, hi)) in enumerate(zip(coordinates, endpoints)):
        pack_into("<fHH", pages[ROWS], 12*i+4, value, lo, hi)
        pack_into("<III", pages[HEAD], 16*i+4, 1+bool(peaks), 0, SEG+0x20*i)
        pack_into("<5H", pages[SEG], 0x20*i, 0, 0, weights[i], stride-1, multiplier)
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
    allowed.update((p+i,1) for p in (MASK,MAX) for i in range(capacity))

    expected, visits, pair_returns, winners = [], [], [], []
    blocked=[]
    contribution = [[weight*multiplier]*stride for weight in weights]
    for i,(x,height) in enumerate(peaks):
        contribution[i][x]+=height
    if present==3:
        rounded = [int(x+0.5 if x>=0 else x-0.5) for x in coordinates]
        origin = min(0,*rounded)
        extent = max(stride-1,*(v+stride-1 for v in rounded))-origin+1
        expected.append((OBJ+0x10,4,extent))
        if not origin:
            mask=[0]*extent
            expected.extend((MASK+i,1,0) for i in range(extent))
            def accumulator(index, buf):
                visits.append((ARRAY,OBJ,index,buf))
                expected.extend((buf+4*i,4,0) for i in range(stride))
                expected.extend((buf+4*i,4,weights[index]*multiplier) for i in range(stride))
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
                succeeded=True
                step=1 if start<stop else -1
                for index in range(start,stop,step):
                    neighbor=index+step
                    accumulator(neighbor,NEXT)
                    lo,hi=sorted((index,neighbor))
                    lower=max(endpoints[lo][0]+bias,endpoints[hi][0])
                    upper=min(endpoints[lo][1],endpoints[hi][1]-bias)
                    def score_of(left,right):
                        return min(0x7fffffff,sum(contribution[index][x-positions[index]]+
                                                  contribution[neighbor][x-positions[neighbor]]
                                                  for x in range(left,right+1)))
                    candidates=[]
                    for j,x in enumerate(range(lower,upper-span+1)):
                        score=score_of(x,x+span-1)
                        occupancy=max(mask[x:x+span])
                        expected.extend(((SUM+4*j,4,score),(MAX+j,1,occupancy)))
                        if occupancy>=limit-1:
                            blocked.append((index,neighbor,x,occupancy,limit))
                        else:
                            midpoint=(positions[index]+positions[neighbor]+stride-1)//2
                            candidates.append((x,score,abs(x+span//2-midpoint)))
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
                        coordinates_to_scan=list(range(lower,upper+1))
                        if step<0:
                            coordinates_to_scan.reverse()
                        first_run=[]
                        for x in coordinates_to_scan:
                            if mask[x]<limit-1:
                                first_run.append(x)
                            elif first_run:
                                break
                        if not first_run:
                            succeeded=False
                            break
                        lower,upper=min(first_run),max(first_run)
                    if step>0:
                        endpoints[index]=(endpoints[index][0],upper)
                        endpoints[neighbor]=(lower,endpoints[neighbor][1])
                        expected.extend(((ROWS+12*index+10,2,upper),(ROWS+12*neighbor+8,2,lower)))
                    else:
                        endpoints[index]=(lower,endpoints[index][1])
                        endpoints[neighbor]=(endpoints[neighbor][0],upper)
                        expected.extend(((ROWS+12*index+8,2,lower),(ROWS+12*neighbor+10,2,upper)))
                    expected.append((FINAL+4*lo,4,0 if under else score_of(lower,upper)))
                    update_mask(*endpoints[index],1)
                    if neighbor==stop:
                        update_mask(*endpoints[neighbor],1)
                    expected.extend((ACC+4*i,4,v) for i,v in enumerate(contribution[neighbor]))
                pair_returns.append((ret_site,int(succeeded)))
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
    return [coordinates,start,stride,span,bias,present,weights,cutoff,result,limit,peaks,multiplier,blocked,winners,stores,actual,returns]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    rows=[case(image,coords,start,12,span,0,3,weights,cutoff,limit,(),scale)
          for coords,start,span,limit,(weights,cutoff,scale) in product(
              ((0.5,1.5),(1.75,0.0)), (0,1), (1,2,3), (1,2,16),
              (((2,3),0,1),((30000,35535),0,1),((30000,35536),0,1),
               ((60000,60000),0,16000)))]
    rows.extend(case(image,(0.5,1.5,2.5,0.0),start,12,2,0,3,(2,3,7,11),0,limit)
                for start,limit in product(range(4),(2,3,16)))
    witnesses=[w for row in rows for w in row[-4]]
    assert any(w[7]==0x7fffffff for w in witnesses)
    assert {0xffff,0x10000} <= {w[7] for w in witnesses}
    occupancy_blocks=[b for row in rows for b in row[-5] if b[3]>0 and b[4]>1]
    assert occupancy_blocks
    assert any(not result for row in rows for _,result in row[-1])
    return {"image_sha256":SHA,"complete_returns":len(rows),
            "successful_wrappers":sum(row[8] for row in rows),
            "pair_returns":sum(len(row[-1]) for row in rows),
            "scratch_clamps":sum(v==0x7fffffff for row in rows for a,n,v in row[-3]
                                 if n==4 and SUM<=a<SUM+4096),
            "final_clamps":sum(v==0x7fffffff for row in rows for a,n,v in row[-3]
                               if n==4 and FINAL<=a<FINAL+4096),
            "nonzero_mask_window_blocks":len(occupancy_blocks),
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
