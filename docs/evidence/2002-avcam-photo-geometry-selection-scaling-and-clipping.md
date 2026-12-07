# E2002 — Photo geometry selection, scaling and clipping

The stock ILCE-6400 v2.00 ORIL image contains 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected SQLite index places these three exact Thumb entries in S9R. The original `0x63805dfc` caller also prepares the focal metadata examined in E1990. A sibling photo path uses the same pair getter and then clips its coordinates. This packet credits three distinct functions.

| Entry | Indexed bytes | Selected original incoming BL | Grade |
| --- | ---: | --- | --- |
| `0x638065fc` | 46 | `0x6380609a` in `0x63805dfc`, `0x6380a684` in `0x6380a670` | SPEC_READY |
| `0x63806698` | 88 | `0x63806182` in `0x63805dfc` | SPEC_READY |
| `0x63cfdb80` | 38 | `0x6380a6a8` in `0x6380a670` | SPEC_READY |

Membership confirms all 12 indexed incoming BL sites and four original PC-relative data addresses. E1999 only names `0x63cfdb80` as the exclusive end of an unrelated neighboring thunk. None of the three entries appears in the #405 or merged #412 leaf roster. The open documentation changes through #421 contain no competing grade.

## Pair selection

Incoming r0 is an unsigned index and r1 points to two writable words. Original code loads the count at `0x6429fb9c`, replaces any index at or beyond the count with count−1, and invokes the native row loader. That helper clamps its own unsigned input to a maximum of 18 and reads the two words from the original table location `0x6429fadc + 8 × index`. The caller copies both words in order and returns the first word in r0. In the stated count domain 1–19 the final index is `min(input, count−1)`. The verifier populates all 19 rows with distinct private word pairs. The original literals supply their addresses. Count zero and original producer population remain outside the contract.

## Reference scaling

The scaler calls the same table reader with incoming r0 and a local scratch pair. The native words at `0x6429fb84` and `0x6429fb88` are treated as signed width and height. A nonpositive width skips the height read and both output stores. With positive width and nonpositive height, both output words also remain untouched. Both inactive paths leave the first source word in r0.

With positive dimensions, the output through incoming r1 receives the two signed scaled coordinates. For the first, take the signed quotient of `x × 640 × 16` by width, then shift the quotient right by four arithmetically. For the second, use `y × 480 × 16` and height. Native signed division truncates toward zero before the arithmetic shift. The second scaled result remains in r0. The verification domain keeps both signed products representable as 32-bit words. The private dimension fixtures include the reference dimensions, unequal positive divisors, and both dimension gates. Negative source coordinates exercise the distinction between division truncation and the later shift.

## Signed pair clipping

Incoming r0 addresses two writable signed words, r1 and r2 give the lower bounds, r3 gives the first upper bound, and incoming SP+0 holds the second upper bound. The original first conditionally raises each coordinate to its signed lower bound and then conditionally lowers each to its signed upper bound. Equal values cause no store. Writes follow first lower, second lower, first upper, second upper order when applicable. r0 returns the original pointer. The fixture domain uses ordered lower and upper bounds, including equality and signed endpoint values.

These contracts use aligned, disjoint private records and a private stack. The original instructions run to incoming LR, with expected nonliteral reads, exact ordered stores, full output canaries, r0 and preserved registers checked. The experiment verifies recorded geometry and leaves image delivery, field units and the complete parent outside scope.

## Reproduction

Place the accompanying scripts together under `PACKET`. Run from the repository root with Python, Unicorn 2.1.4 and Capstone 5.0.7. Supply two local original extractions and the corrected SQLite index. Membership defaults to merged main and the #419 parent. Optional Git revisions after the index allow the same check against other peers.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Each extraction produces 331 complete native returns, consisting of 63 selection, 168 scaling and 100 clipping returns. Both receipts match SHA-256 `ef18febe642a3ed2da0c7f7f817fef2f5ce27fb0d0d7a026684f0d21fe14d245`.

### verify.py

```python
"""Replay three original photographic geometry record operations."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
GET, SCALE, CLIP=0x638065fc,0x63806698,0x63cfdb80
TABLE, COUNT, WIDTH, HEIGHT=0x6429fadc,0x6429fb9c,0x6429fb84,0x6429fb88
OUT,STACK,RET=(0x1c000000+i*4096 for i in range(3))
SP=STACK+0x800
R=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
ROWS=((GET,0x63806622),(0x638064dc,0x638064f8))
CODE={GET:ROWS,SCALE:(*ROWS,(SCALE,0x638066e8),(0x63cfc802,0x63cfc80a),(0x635d9da0,0x635da022)),
      CLIP:((CLIP,0x63cfdba6),)}
POOL=(0x63806624,0x638064f8,0x638066e8,0x638066ec)
MASK=0xffffffff


def stock(path):
    b=Path(path).read_bytes()
    assert __debug__ and len(b)==16_674_456 and sha256(b).hexdigest()==SHA
    return b


def sdiv(a,b):
    return abs(a)//b if a>=0 else -(abs(a)//b)


def replay(image,entry,args,fixture,buffer,upper,reads,writes,result):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    text={p for a,b in CODE[entry] for p in range(a&~4095,(b+4095)&~4095,4096)}
    data={p&~4095 for p,_ in fixture}
    for p in sorted(text|data):
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in text else 0))
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,perms in ((OUT,u.UC_PROT_READ|u.UC_PROT_WRITE),(STACK,u.UC_PROT_READ|u.UC_PROT_WRITE),
                    (RET,u.UC_PROT_READ|u.UC_PROT_EXEC)):
        vm.mem_map(p,4096,perms)
    for p,b in fixture:
        vm.mem_write(p,b)
    vm.mem_write(OUT,b"\xcd"*4096)
    vm.mem_write(OUT+8,pack("<II",*(x&MASK for x in buffer)))
    vm.mem_write(SP,pack("<I",upper&MASK))
    for i,r in enumerate(R):
        vm.reg_write(r,args[i]&MASK if i<len(args) else 0x91230000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    seen_reads,seen_writes=[],[]

    def code(_,pc,n,__):
        assert any(a<=pc<pc+n<=b for a,b in CODE[entry]),hex(pc)

    def memory(_,kind,a,n,v,__):
        if SP-48<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            if a in POOL and n==4:
                return
            assert (a,n) in reads,(hex(a),n)
            seen_reads.append((a,n))
        else:
            assert n==4 and a in (OUT+8,OUT+12),(hex(a),n)
            seen_writes.append((a,v&MASK))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=850)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in R[4:12]]==[0x91230000+i for i in range(4,12)]
    assert vm.reg_read(R[0])==result&MASK and seen_reads==reads
    assert seen_writes==[(a,v&MASK) for a,v in writes],seen_writes
    out=bytearray(b"\xcd"*4096)
    out[8:16]=pack("<II",*(x&MASK for x in buffer))
    for a,v in writes:
        out[a-OUT:a-OUT+4]=pack("<I",v&MASK)
    assert vm.mem_read(OUT,4096)==out
    return [entry,args,result,seen_writes]


def table_case(image,entry,index,count,size,pattern):
    pairs=[(pattern+13*i,pattern+17*i+9) for i in range(19)]
    x,y=pairs[min(index,count-1)]
    ix=min(index,count-1)
    loc=TABLE+8*ix
    width,height=size
    setup=[(TABLE,b"".join(pack("<ii",a,b) for a,b in pairs)),(COUNT,pack("<I",count)),
           (WIDTH,pack("<i",width)),(HEIGHT,pack("<i",height))]
    reads=[(COUNT,4),(loc,4),(loc+4,4)]
    writes=[(OUT+8,x),(OUT+12,y)]
    result=x
    if entry==SCALE:
        reads.append((WIDTH,4))
        if width>0:
            reads.append((HEIGHT,4))
        if width>0 and height>0:
            x=sdiv(x*640*16,width)>>4
            y=sdiv(y*480*16,height)>>4
            writes=[(OUT+8,x),(OUT+12,y)]
            result=y
        else:
            writes=[]
    return replay(image,entry,[index,OUT+8],setup,(0x1415,0x5a5aa55a),0,reads,writes,result)


def clip_case(image,initial,lo,hi):
    a,b=initial
    x,y=lo
    r,s=hi
    assert x<=r and y<=s
    lower=(max(x,a),max(y,b))
    clipped=(min(lower[0],r),min(lower[1],s))
    writes=[]
    for baseline,new in ((initial,lower),(lower,clipped)):
        writes.extend((OUT+8+4*i,end) for i,(begin,end) in enumerate(zip(baseline,new)) if begin!=end)
    reads=[(OUT+8,4),(SP,4),(OUT+12,4),(OUT+8,4),(OUT+12,4)]
    return replay(image,CLIP,[OUT+8,x,y,r],[],initial,s,reads,writes,OUT+8)


def main(image):
    rows=[]
    for ix,ct,pattern in product((0,1,2,17,18,19,0xffffffff),(1,4,19),(0,13,-307)):
        rows.append(table_case(image,GET,ix,ct,(640,480),pattern))
    for ix,count,size,pattern in product((0,3,18,0xffffffff),(1,19),
                                          ((640,480),(1920,1080),(113,79),(0,480),(640,0),(-1,480),(1,-1)),
                                          (0,83,-307)):
        rows.append(table_case(image,SCALE,ix,count,size,pattern))
    for lo,hi in (((0,0),(639,479)),((-117,-31),(721,227)),((-0x80000000,-9),(0x7fffffff,722)),((4,5),(4,5))):
        for a,b in product((lo[0]-1 if lo[0]>-0x80000000 else lo[0],lo[0],(lo[0]+hi[0])//2,hi[0],
                            hi[0]+1 if hi[0]<0x7fffffff else hi[0]),
                           (lo[1]-1,lo[1],(lo[1]+hi[1])//2,hi[1],hi[1]+1)):
            rows.append(clip_case(image,(a,b),lo,hi))
    tally={hex(e):sum(row[0]==e for row in rows) for e in CODE}
    print(json.dumps({"image_sha256":SHA,"returns":tally,"total":len(rows),
                      "outcome_sha256":sha256(json.dumps(rows).encode()).hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Check exact photographic geometry entries and original callers."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,SHA,GET,SCALE,CLIP,TABLE,COUNT,WIDTH,HEIGHT,stock

ROWS={GET:46,SCALE:88,CLIP:38}
CALLERS={GET:((0x6380609a,0x63805dfc),(0x638066a8,0x63806698),(0x6380703c,0x63807000),
              (0x6380a684,0x6380a670),(0x63cfd466,0x63cfd432),(0x63cfd8aa,0x63cfd846),
              (0x63cfda62,0x63cfda3a)),
         SCALE:((0x63806182,0x63805dfc),(0x6380b828,0x6380b714),
                (0x6380b8f8,0x6380b878),(0x63cfecea,0x63cfecbc)),
         CLIP:((0x6380a6a8,0x6380a670),)}
PIC=((0x63806600,0x63806606,COUNT),(0x638064dc,0x638064e6,TABLE),
     (0x638066ac,0x638066ae,WIDTH),(0x638066b6,0x638066b8,HEIGHT))


def main(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(pc):
        return next(d.disasm(image[pc-BASE:pc-BASE+4],pc))

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,n in ROWS.items():
            assert owners.get(va,"9R")=="9R" and insn(va).mnemonic=="push"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (n,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,owner,"bl") for site,owner in CALLERS[va]]
            for site,_ in CALLERS[va]:
                i=insn(site)
                assert (i.mnemonic,i.op_str)==("bl",f"#{va:#x}")
    for load,add,target in PIC:
        i,j=insn(load),insn(add)
        register,operand=i.op_str.split(", ",1)
        assert i.mnemonic=="ldr" and operand.startswith("[pc, #")
        assert (j.mnemonic,j.op_str)==("add",register+", pc")
        literal=((load+4)&~3)+int(operand.split("#")[1][:-1],0)
        assert (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff==target

    for ref in refs:
        lines=subprocess.check_output(["git","show",ref+":docs/avcam-map/leaf-functions.jsonl"],text=True)
        assert not (ROWS.keys() & {int(json.loads(s)["va"],16) for s in lines.splitlines()})
        hits=subprocess.run(["git","grep","-inE","638065fc|63806698|63cfdb80",ref,"--","docs"],
                            capture_output=True,text=True)
        assert hits.returncode in (0,1),(ref,hits.stderr)
        for line in hits.stdout.splitlines():
            assert line.startswith(ref+":docs/evidence/1999-avcam-lens-calibration-halfwords-and-record-selector.md:")
            assert "(0x63cfdb7c,0x63cfdb80)" in line
    print(json.dumps({"image_sha256":SHA,"domain":"9R","denominator":58144,
                      "rows":{hex(va):n for va,n in ROWS.items()},"incoming_bl_sites":sum(map(len,CALLERS.values())),
                      "checked_refs":refs},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["dbc5b7e5","0ff7464a"])
```
