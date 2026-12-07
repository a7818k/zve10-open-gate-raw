# E2069 — Panorama mask wrapper and wide-span row fallback

The stock ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index assigns the 144-byte wrapper `0x63d28f96` and the 1,136-byte paired traversal `0x63d28b26` to S9R. The original wrapper has an incoming BL at `0x63d2916c` in `0x63d29026` and calls the traversal at `0x63d28fda` and `0x63d29014`. E2037 established the separate rounded-extent helper, E2054 established accumulation, and E2062 located the traversal from the equal-index return and an unequal-index stop before candidate processing.

The wrapper returns 0 when metadata or the descriptor is absent. With both present, it calls the original extent helper and stores the extent at object +0x10. The helper rounds binary32 row origins to the nearest integer with ties away from zero, takes the minimum of the rounded origins and zero, and computes the extent from that minimum to the largest inclusive origin plus stride minus one, also including origin zero. If the minimum is nonzero, the wrapper returns 0 after the extent write. With zero origin, it clears exactly the extent in bytes at object +0x18. It passes the starting row to the traversal twice, first toward metadata count minus one, then toward zero. The wrapper forwards its r2 as the traversal's r3 and the wrapper's r3 as its fifth argument on the stack. Between the two calls, a strictly interior start causes byte decrements modulo 256 over the starting row's **current** inclusive endpoint interval. The wrapper returns 1 whether its children return success or failure.

For the new successful unequal-index fixtures, the declared span exceeds every bias-adjusted overlap. The scored-window loop has no candidates and the fallback scan accepts the whole inclusive overlap because each of its mask bytes is less than the forwarded r3 minus one. Each direction updates the corresponding endpoint halfwords of the two adjacent records, stores the sum of the two signed contribution arrays over the selected interval at object +0x14 indexed by the lower row number, increments the current row's inclusive mask interval and also increments the neighbor's interval when it reaches the destination. Each completed pair copies the neighbor workspace into the current workspace. Later pairs use the updated row records and mask. The complete-return replay checks the original native stores against those rules in both directions, including sweeps across three pairs in one child call. Separate r3=0 fixtures reject unequal-index traversals after their first pair and verify the ordered per-window sum and maximum mask byte where windows fit. These cases also distinguish a wrapper that incorrectly propagates a child's failure.

The prepared private records have 1, 2, or 4 rows at stride 4 or 8, aligned separate buffers, integer spans 1, 3 or 9, bias 0 or 1, and one constant nonnegative contribution per row. Accepted origins round to zero. Negative-origin trials include the -0.5 tie, other negative fractional values and differing positive endpoints in the extent calculation. Wide-span completion uses forwarded r3 of 16 or 257. Rejection uses r3 of zero. The claims cover those prepared records, exact calls and returns, saved registers and stack, original non-stack writes and whole data-page canaries. The general scored-window winner selection, nonconstant contribution segments in the traversal, nonzero rounded coordinates on accepted inputs, and the range or intended meaning of values from the external caller remain outside this proof.

The 204 wrapper runs include 188 successful wrapper returns, 376 original traversal returns, 240 adjacent pair preparations and 48 finalized pair scores. The oracle matches 14,202 ordered writes. The two rows each qualify for DECOMPILED on the stated scope. The wrapper was UNMAPPED and the traversal was LOCATED on `bccdfd28`. On merged `14eada64`, neither row has credit. No prior child or tag changes.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched index. The optional aggregate revision enables the E2062 overlap check.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 bccdfd28
```

Both stock extractions produce receipt SHA-256 `0749be33a2b147c8dccfd277b02c24f0f8f4218ec11fa7967a00f262ed90985a`.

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


def case(image, coordinates, start, stride, span, bias, present, weights, cutoff, limit=0):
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
        pack_into("<III", pages[HEAD], 16*i+4, 1, 0, SEG+0x10*i)
        pack_into("<5H", pages[SEG], 0x10*i, 0, 0, weights[i], stride-1, 1)

    allowed = {(OBJ+off,4) for off in range(4,0x30,4)}
    allowed.update(((META+6,2),(META+10,2),(META+0x30,4),(META+0x34,4),(META+0x38,4),
                    (DESC+12,4),(FLAGS+2,2),(FLAGS+6,2)))
    for i in range(count):
        allowed.update((ROWS+12*i+o,n) for o,n in ((4,4),(8,2),(10,2)))
        allowed.update((HEAD+16*i+o,4) for o in (4,12))
        allowed.update((SEG+16*i+o,2) for o in (0,2,4,6,8))
    allowed.update((p+4*i,4) for p in (ACC,NEXT,SUM) for i in range(stride))
    allowed.update((p+i,1) for p in (MASK,MAX) for i in range(stride))

    expected, visits, pair_returns = [], [], []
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
                expected.extend((TABLE+4*(1+stride*index+i),4,weights[index]) for i in range(stride))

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
                    for j,x in enumerate(range(lower,upper-span+1)):
                        expected.extend(((SUM+4*j,4,span*(weights[index]+weights[neighbor])),
                                         (MAX+j,1,max(mask[x:x+span]))))
                    if not limit:
                        break
                    assert lower<=upper and upper-lower<span and all(mask[x]<limit-1 for x in range(lower,upper+1))
                    if step>0:
                        endpoints[index]=(endpoints[index][0],upper)
                        endpoints[neighbor]=(lower,endpoints[neighbor][1])
                        expected.extend(((ROWS+12*index+10,2,upper),(ROWS+12*neighbor+8,2,lower)))
                    else:
                        endpoints[index]=(lower,endpoints[index][1])
                        endpoints[neighbor]=(endpoints[neighbor][0],upper)
                        expected.extend(((ROWS+12*index+8,2,lower),(ROWS+12*neighbor+10,2,upper)))
                    expected.append((FINAL+4*lo,4,(upper-lower+1)*(weights[index]+weights[neighbor])))
                    update_mask(*endpoints[index],1)
                    if neighbor==stop:
                        update_mask(*endpoints[neighbor],1)
                    expected.extend((ACC+4*i,4,weights[neighbor]) for i in range(stride))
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
    return [coordinates,start,stride,span,bias,present,weights,cutoff,result,limit,stores,actual,returns]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    rows=[case(image,(-0.25,0.0,0.125,0.25)[:n],start,stride,span,bias,3,
               (0,3,5,13)[:n],cutoff)
          for n in (1,2,4) for start in range(n)
          for stride,span,bias,cutoff in product((4,8),(1,3,9),(0,1),(0,573))]
    rows.extend(case(image,(-0.25,0.0,0.125,0.25)[:n],start,stride,9,bias,3,
                     (0,3,5,13)[:n],573,257)
                for n,stride,bias in product((2,4),(4,8),(0,1)) for start in range(n)
                if stride==8 or bias==0)
    rows.extend(case(image,(0.0,0.25,-0.25,0.125),start,8,9,1,3,(2,7,13,23),5,16)
                for start in (0,3))
    rows.extend(case(image,coords,0,stride,1,0,present,(1,2,3,4),17)
                for coords,stride,present in product(((-0.5,1.5,-3.25,5.25),(-0.75,0,9.5,2)),
                                                      (4,8),(0,1,2,3)))
    return {"image_sha256":SHA,"complete_returns":len(rows),
            "successful_wrappers":sum(row[8] for row in rows),
            "pair_returns":sum(len(row[-1]) for row in rows),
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
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, PAIR, SHA, stock

OWNERS = {
    ENTRY: (144, ((0x63d2916c,0x63d29026),)),
    PAIR: (1136, ((0x63d28fda,ENTRY),(0x63d29014,ENTRY))),
}
ALLOWED = {"2037", "2054", "2062"}


def check(image, index, refs):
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
        matches=subprocess.run(["git","grep","-ilE","63d28f96|63d28b26",ref,"--","docs"],
                               text=True,capture_output=True)
        assert matches.returncode in (0,1),matches.stderr
        mentions={Path(line.split(":",1)[1]).name.split("-",1)[0] for line in matches.stdout.splitlines()}
        assert mentions<=ALLOWED,(ref,mentions)
        grades[ref]={"mentions":sorted(mentions),"wrapper":"UNMAPPED",
                     "pair":"LOCATED" if "2062" in mentions else "UNMAPPED"}
    return {"image_sha256":SHA,"domain":"9R","denominator":58144,
            "rows":{hex(va):size for va,(size,_) in OWNERS.items()},"baseline_grades":grades}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
