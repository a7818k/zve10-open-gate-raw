# E2136 — Photographic center-table scaling, translation and edges

Three exact S9R entries are direct callees of the original rectangle continuation `0x638066f0`. E2130's photograph record caller `0x638069b0` composes rectangles at `0x63806a30` and `0x63806a48`, then can invoke that continuation at `0x63806adc` after the E2132 changed-record test. These checks credit the three local numerical operations. Their two larger callers and original inner helpers keep their current state.

| Original entry | Exact indexed span | Incoming BL | Native calls per extraction |
| --- | ---: | --- | ---: |
| `0x63806414` | 56 | `0x638067c8`, `0x638068b6` | 486 |
| `0x6380644c` | 44 | `0x638068da` | 81 |
| `0x63806478` | 140 | `0x6380692a` | 189 |

The original PC-relative addresses bind all three operators to the same center table at `0x6429fadc`. The edge operator writes a separate contiguous table at `0x6429f9ac`. The two spans together contain 456 zero bytes in the packaged image. The verifier supplies distinct private center rows and destination canaries at those addresses, preserving the stock address computations. The live population and downstream use of the tables remain outside the replay.

All three cap the supplied unsigned count to 19 before processing. For count zero, neither table has any data access. The operators use aligned records, a private stack and separate reference storage when called with a source pair. No physical units are inferred.

## Signed scaling and translation

The scaling operator takes a two-word reference pair in r0, count in r1 and the independent axis percentages in r2 and r3. For each axis let x be the stored word, a the corresponding reference and s the percentage. The output is the low word of `a + trunc(s32((x − a) × s + 50) / 100)`. Arithmetic before the signed division takes the low word. In particular, the bias is always +50, and the division truncates toward zero. The observed write order is first axis then second, and the routine returns the last written second-axis word. With count zero it returns the input reference pointer.

The translation operator adds the corresponding full-word reference deltas to both stored axes, modulo 2³², in the same first-axis then second-axis order. It returns the address of the last visited pair or the input delta pointer for count zero.

## Four edges per center

With count in r0 and signed extents w and h in r1 and r2, the output words in memory order are `x − trunc(w/2)`, `y − trunc(h/2)`, `x + w − trunc(w/2)` and `y + h − trunc(h/2)`, all reduced to their low 32 bits. The original writes offsets +8, +0, +4 and +12 in that order. It returns the capped count. The independent oracle exercises zero, odd and even extents, signed shifts on negative extents and edge wrap. A signed negative extent here is an arithmetic fixture.

The verifier checks every original non-stack read and write, output widths, ordering, read-only references, canaries, restored SP and callee-saved registers. It executes only admitted original instruction ranges. Both stock extractions returned identically for 756 complete calls. The three proposals are **UNMAPPED → SPEC_READY** on both checked histories.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7 from the repository root. Save the two Python fences in `PACKET`. Supply two independent stock ILCE-6400 v2.00 ORIL extractions and the corrected image-matched SQLite index. Membership defaults to merged `ffd8e757`. The optional integration revision `6d743e06` passed the checks on both extractions.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

Matching receipts have SHA-256 `557b2f05f70879f874101da070521e8cbb1a49149903facfe81fa91c9f307ebc`.

### verify.py

```python
"""Replay three original geometry table operations on private prepared records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SCALE, SHIFT, EDGES=0x63806414,0x6380644c,0x63806478
SIZES={SCALE:56,SHIFT:44,EDGES:140}
CENTERS,OUTPUT=0x6429fadc,0x6429f9ac
PAGE=CENTERS&~4095
A,STACK,RET=(0x1d000000+4096*i for i in range(3))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK=0xffffffff
CODE={SCALE:((SCALE,0x63806448),(0x63cfd192,0x63cfd1c6),(0x635d9da0,0x635da022)),
      SHIFT:((SHIFT,0x63806472),(0x63cfd1c6,0x63cfd1d8)),
      EDGES:((EDGES,0x638064d2),)}
LITERALS={SCALE:(0x63806448,),SHIFT:(0x63806474,),EDGES:(0x638064d4,0x638064d8)}


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def s32(word):
    return ((word+0x80000000)&MASK)-0x80000000


def quotient(a,b):
    return (-1 if a<0 else 1)*(abs(a)//b)


def model(entry,count,reference,axes,points):
    count=min(count,19)
    writes=[]
    reads=[]
    result=count if entry==EDGES else A
    if entry==EDGES:
        reads.extend((a,4) for a in LITERALS[entry])
    for i,(x,y) in enumerate(points[:count]):
        at=CENTERS+8*i
        if entry==SCALE:
            reads.extend((a,4) for a in (*LITERALS[entry],A,at,A+4,at+4))
            rx,ry=reference
            sx,sy=axes
            newx=rx+quotient(s32((x-rx)*sx+50),100)
            newy=ry+quotient(s32((y-ry)*sy+50),100)
            writes.extend(((at,4,newx&MASK),(at+4,4,newy&MASK)))
            result=newy&MASK
        elif entry==SHIFT:
            reads.extend((a,4) for a in (*LITERALS[entry],at,A,at+4,A+4))
            writes.extend(((at,4,(x+reference[0])&MASK),(at+4,4,(y+reference[1])&MASK)))
            result=at
        else:
            reads.extend(((at,4),(at+4,4)))
            hx,hy=(quotient(v,2) for v in axes)
            dest=OUTPUT+16*i
            writes.extend(((dest+8,4,(x+axes[0]-hx)&MASK),(dest,4,(x-hx)&MASK),
                           (dest+4,4,(y-hy)&MASK),(dest+12,4,(y+axes[1]-hy)&MASK)))
    return result,reads,writes


def replay(image,entry,count,reference,axes,points):
    expected,loads,stores=model(entry,count,reference,axes,points)
    table=bytearray(b"\xa7"*4096)
    for i,point in enumerate(points):
        pack_into("<2I",table,CENTERS-PAGE+8*i,*(v&MASK for v in point))
    ref=bytearray(b"\x9e"*4096)
    pack_into("<2I",ref,0,*(v&MASK for v in reference))
    uc=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    original=(*CODE[entry],*((a,a+4) for a in LITERALS[entry]))
    pages={a for lo,hi in original for a in range(lo&~4095,(hi+4095)&~4095,4096)}
    for a in sorted(pages):
        uc.mem_map(a,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        uc.mem_write(a,image[a-BASE:a-BASE+4096])
    for a,buf,perm in ((PAGE,table,3),(A,ref,1),(STACK,b"\xc9"*4096,3),(RET,bytes(4096),5)):
        uc.mem_map(a,4096,perm)
        uc.mem_write(a,bytes(buf))
    args=(count,*axes) if entry==EDGES else (A,count,*axes)
    for i,r in enumerate(REG):
        uc.reg_write(r,(args[i] if i<len(args) else 0x713a0000+i)&MASK)
    uc.reg_write(arm.UC_ARM_REG_SP,SP)
    uc.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,writes=[],[]

    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE[entry]),(hex(entry),hex(pc))

    def memory(_,kind,a,n,v,__):
        if SP-128<=a<a+n<=SP:
            return
        seen,wanted,value=(reads,loads,(a,n)) if kind==u.UC_MEM_READ else (writes,stores,(a,n,v&MASK))
        seen.append(value)
        assert seen[-1:]==wanted[len(seen)-1:len(seen)], (hex(entry),value,wanted[len(seen)-1:len(seen)])

    uc.hook_add(u.UC_HOOK_CODE,code)
    uc.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    uc.emu_start(entry|1,RET,count=12000)
    assert uc.reg_read(arm.UC_ARM_REG_PC)==RET and uc.reg_read(arm.UC_ARM_REG_SP)==SP
    assert uc.reg_read(REG[0])==expected and reads==loads and writes==stores
    assert [uc.reg_read(r) for r in REG[4:12]]==[0x713a0000+i for i in range(4,12)]
    for a,w,v in stores:
        table[a-PAGE:a-PAGE+w]=v.to_bytes(w,"little")
    assert uc.mem_read(PAGE,4096)==table and uc.mem_read(A,4096)==ref
    assert uc.mem_read(STACK,0x800-128)==b"\xc9"*(0x800-128)
    assert uc.mem_read(SP,32)==b"\xc9"*32
    return [hex(entry),count,reference,axes,points,expected,reads,writes]


def verify(image):
    assert image[OUTPUT-BASE:CENTERS-BASE+19*8]==bytes(19*24)
    regular=tuple((21+i*8,301-i*5) for i in range(19))
    signed=tuple((i*3-29,13-i*9) for i in range(19))
    extremes=tuple(((0x7fffffff-i if i&1 else -0x80000000+i), (i*32777-149238)) for i in range(19))
    counts=(0,1,2,7,18,19,20,300,0xffffffff)
    grid=(regular,signed,extremes)
    rows=[replay(image,SCALE,n,ref,weights,points) for n,points,ref,weights in product(
        counts,grid,((0,0),(73,97),(-77,81)),((0,0),(100,100),(50,75),(101,-25),(-1,-1),(0x7fffffff,0x80000000)))]
    rows.extend(replay(image,SHIFT,n,delta,(0,0),points) for n,points,delta in product(
        counts,grid,((0,0),(32,-15),(-0x80000000,0x7fffffff))))
    rows.extend(replay(image,EDGES,n,(0,0),size,points) for n,points,size in product(
        counts,grid,((0,0),(1,2),(10,11),(19,3),(-1,-2),(-11,13),(-0x80000000,0x7fffffff))))
    return {"image_sha256":SHA,"returns":{hex(e):sum(r[0]==hex(e) for r in rows) for e in SIZES},
            "transcript_sha256":sha256(json.dumps(rows,separators=(",",":")).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify original geometry call provenance and exact S9R index membership."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, EDGES, SCALE, SHA, SHIFT, SIZES, stock

CALLER=0x638066f0
INCOMING={SCALE:(0x638067c8,0x638068b6),SHIFT:(0x638068da,),EDGES:(0x6380692a,)}


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def instruction(at):
        decoded,=cs.disasm(image[at-BASE:at-BASE+4],at,count=1)
        return decoded.mnemonic,decoded.op_str

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,sites in INCOMING.items():
            assert domains.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[
                (SIZES[entry],"code","prologue")]
            actual=db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (entry,)).fetchall()
            assert actual==[(site,CALLER,"bl") for site in sites]
            for site in sites:
                assert instruction(site)==("bl",f"#{entry:#x}")
    for site,target in ((0x63806adc,CALLER),(0x63806a30,0x63cfd368),(0x63806a48,0x63cfd368),
                        (0x6380643c,0x63cfd192),(0x63806468,0x63cfd1c6)):
        assert instruction(site)==("bl",f"#{target:#x}")
    assert instruction(0x638068a8)==("add","r0, sp, #0x10")
    assert instruction(0x63806928)==("ldr","r0, [r6]")
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in SIZES
        found=subprocess.run(["git","grep","-ilE","|".join(f"{va:x}" for va in SIZES),
                              ref,"--","docs"],text=True,capture_output=True)
        assert found.returncode==1,(ref,found.stdout,found.stderr)
        names=subprocess.check_output(["git","ls-tree","-r","--name-only",ref,"docs/evidence"],text=True)
        assert not any(name.startswith("docs/evidence/2136-") for name in names.splitlines())
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "entries":{hex(va):size for va,size in SIZES.items()},
            "previous_grades":{r:dict.fromkeys(map(hex,SIZES),"UNMAPPED") for r in refs}}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["ffd8e757"]),indent=2))
```
