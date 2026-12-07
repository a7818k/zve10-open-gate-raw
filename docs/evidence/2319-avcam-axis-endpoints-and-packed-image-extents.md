# E2319 — Axis endpoints and packed image extents

| Stock Thumb entry | Corrected indexed bytes | Original photographic evidence | S9R grade |
|---|---:|---|---|
| `0x63cd27ca` | 84 | E2269's finalizer at `0x63cd281e` calls it twice, at BLs `0x63cd2834` and `0x63cd283a`. E0624 checks two early extent examples. | UNMAPPED → SPEC_READY |
| `0x63767ec8` | 80 | E0776's local FOPD geometry. The two indexed BLs are `0x63768076` and `0x6376877a`. | UNMAPPED → DECOMPILED |

## Axis endpoints

A private record in r0 supplies unsigned destination extent at +2,
a full mode word at +8, phase and span words at +0xc/+0x10, a Q10
gain word at +0x14, a halfword origin at +0x18 and a count byte
at +0x1e. For positive extent d of at least two, positive count c
and gain g, form these expressions.

```text
a = g * (ceil(d / 2) * c - 1) + phase
b = g * (floor(d / 2) * c - 1) + span
factor = 2 if mode == 0 else 4
first = origin     + factor * floor((a + 1023) / 1024)
other = origin + 1 + factor * floor((b + 1023) / 1024)
second = unsigned_max(first, other)
```

The stated domain keeps the products and biased sums in unsigned
32-bit range. The original stores the low 16 bits of the first
endpoint to +0x1a and of the second to +0x1c, in that order.
The original max helper receives both full-width endpoints and
leaves the full-width selection in r0.
In particular, the STRH at `0x63cd2812` does not narrow r1, so
BL `0x63cd2816` compares the original r1 against the other
full-width endpoint. This corrects the narrowed-first wording
in E2269. Earlier in-range results remain valid.

There are 2,592 complete returns per extraction. The fixtures
include both dimension parities, both mode outcomes, noncanonical
nonzero mode, nonzero phases/spans, both max choices and 440 full-width
maxima above 65535. Wide endpoint cases are direct private numeric
controls. In 38 cases, narrowing the first input before max would
change the second stored halfword.

## Packed extent

For positive width W in the low halfword of r0, positive height H
in the high halfword, and scale r1 equal to two or four, the routine
computes `s = floor(W / scale) - 1`. Fixtures keep W at least the
scale. The six stores to r2 use offsets +2, +0, +4, +6, +8 and +0xa
and values `H + (s <= 15), s, 0, 0, s, H-1`. The original returns
zero. The 150 cases test quotients around the inclusive threshold
with separate heights and width bits discarded by both scale shifts.
The other selector route has a reporting dependency. It and its
continuation are outside this replay. E0776 already credited the
canonical tag. Its source commit did not change the S9R function
counts. No tags change here.

Both entries run through their original returns on both stock
extractions. The verifier checks original access widths, exact write
order, register and stack restoration, and all unrelated private
bytes. It executes no image I/O or operational provider. Membership
pins 58,144 corrected rows and audits `edd7be1f`, `965247b3` and the
prior source-count changes. E2269's three credits are its separately
listed owning entries. The unindexed maximum helper gets no credit.

## Reproduction

Use unoptimized Python, Unicorn 2.1.4 and Capstone 5.0.7 from the
repository root. Both independently extracted ILCE-6400 v2.00
ORIL inputs are 16,674,456 bytes at base `0x635c6000` with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Both receipt files have SHA-256
`35de76908906045844c2591bb3d0f74ec1af74aa34ea97df1f6c7a70f576352f`.

### verify.py

```python
"""Check original two-endpoint and packed image extent arithmetic."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
AXIS,MAXIMUM,PACKED=0x63cd27ca,0x63cd27c2,0x63767ec8
MASK=0xffffffff
CODE=((MAXIMUM,0x63cd281e),(PACKED,0x63767ee6),(0x63767ef4,0x63767f14))
DATA,STACK,RET=(0x23190000+0x1000*i for i in range(3))
SP=STACK+2048
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image

def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for p in {a&~4095 for a,b in CODE}:
        vm.mem_map(p,4096,5)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (DATA,STACK):
        vm.mem_map(p,4096,3)
    calls=[];writes=[];reads=[]
    def step(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc==MAXIMUM:
            calls.append(tuple(cpu.reg_read(r) for r in R[:2]))
    def access(cpu,kind,p,n,v,_):
        if SP-64<=p<p+n<=SP:
            return
        assert DATA<=p<p+n<=DATA+0x28,(hex(p),n)
        if kind==u.UC_MEM_WRITE:
            assert n==2
            writes.append((p-DATA,v&65535))
        else:
            reads.append((p-DATA,n))
    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    digest=sha256()
    counts=dict(axis=0,packed=0,first_max=0,second_max=0,narrowed=0,max_before_narrowing=0,threshold_add=0)

    def run(entry,args,record,expected,out,read_order,edge):
        vm.mem_write(DATA,bytes(record))
        vm.mem_write(STACK,b"\xa5"*4096)
        seeds=args+[0x23910000+i for i in range(len(args),13)]
        for r,v in zip(R,seeds,strict=True): vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        calls.clear();writes.clear();reads.clear()
        vm.emu_start(entry|1,RET,count=150)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in R[4:12]]==seeds[4:12]
        assert vm.reg_read(R[0])==out and calls==edge
        assert writes==expected and reads==read_order,(writes,expected,reads,read_order)
        for off,v in expected:pack_into("<H",record,off,v)
        assert vm.mem_read(DATA,4096)==record
        assert vm.mem_read(STACK,2048-64)==b"\xa5"*(2048-64)
        assert vm.mem_read(SP,2048)==b"\xa5"*2048
        digest.update(repr((entry,args,expected,out,calls,reads)).encode())

    for extent,mode,count,gain,(phase,span),origin in product(
            (2,3,63,64,1332,4000),(0,1,0x100),(1,3,16,32),
            (1024,1321,8192),((0,0),(1,1024),(1024,1),(1023,2049)),(0,19,40000)):
        record=bytearray([0xa9])*4096
        pack_into("<H",record,2,extent)
        pack_into("<4I",record,8,mode,phase,span,gain)
        pack_into("<H",record,0x18,origin)
        record[0x1e]=count
        a=gain*((extent+1)//2*count-1)+phase
        b=gain*(extent//2*count-1)+span
        assert max(a,b)+1023<=MASK
        factor=4 if mode else 2
        first=origin+factor*((a+1023)//1024)
        second=origin+1+factor*((b+1023)//1024)
        out=max(first,second)
        run(AXIS,[DATA],record,[(0x1a,first&65535),(0x1c,out&65535)],out,
            [(0x14,4),(2,2),(0xc,4),(0x10,4),(0x1e,1),(8,4),(0x18,2)],[(second,first)])
        counts["axis"]+=1
        counts["first_max"]+=first>second
        counts["second_max"]+=second>first
        counts["narrowed"]+=out>65535
        counts["max_before_narrowing"]+=(out&65535)!=(max(first&65535,second)&65535)

    for width,height,rate in product((4,15,16,31,32,33,63,64,65,67,68,69,640,1920,6000),
                                     (1,7,240,1080,4000),(2,4)):
        record=bytearray([0xa9])*4096
        reduced=width//rate-1
        assert reduced>=0
        high=height+int(reduced<=15)
        expected=[(2,high),(0,reduced),(4,0),(6,0),(8,reduced),(10,height-1)]
        run(PACKED,[height<<16|width,rate,DATA],record,expected,0,[],[])
        counts["packed"]+=1
        counts["threshold_add"]+=reduced<=15
    assert all(counts.values())
    return dict(image=SHA,counts=counts,trace_sha256=digest.hexdigest())

if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Audit exact stock geometry entries, native callers and prior grades."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,AXIS,MAXIMUM,PACKED,SHA,stock

REFS=("edd7be1f","965247b3")
ROWS={AXIS:84,PACKED:80}
INCOMING={AXIS:((0x63cd2834,0x63cd281e),(0x63cd283a,0x63cd281e)),
          PACKED:((0x63768076,0x63767f18),(0x6376877a,0x63768740))}
SHARD="docs/avcam-map/shards/S9R_residue.json"

def git(*args):
    return subprocess.check_output(("git",*args),text=True)

def history(ref):
    return json.loads(git("show",f"{ref}:{SHARD}"))["functions"]

def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=d.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    for entry,edges in INCOMING.items():
        for site,_ in edges:
            assert op(site)==("bl",f"#{entry:#x}")
    assert op(0x63cd2812)==("strh","r1, [r4, #0x1a]")
    assert op(0x63cd2816)==("bl",f"#{MAXIMUM:#x}")
    assert op(0x63cd281a)==("strh","r0, [r4, #0x1c]")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        s=avcam_shards._signals(db)
        assert s["meta"]["image_sha256"]==SHA and len(s["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(s),s)
        for entry,extent in ROWS.items():
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchone()==(extent,"code","prologue")
            assert db.execute("select site_va,caller_va from call_edge where callee_va=? and kind='bl' order by site_va",(entry,)).fetchall()==list(INCOMING[entry])
        assert db.execute("select 1 from function where va=?",(MAXIMUM,)).fetchone() is None
    assert history("4a95340a")==history("4a95340a^")
    before,after=history("3f8cf6f9^"),history("3f8cf6f9")
    assert [after[g]-before[g] for g in ("unmapped","located","decompiled","spec_ready")]==[-3,0,0,3]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in
                       git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines())
        for entry,expected in ((AXIS,{"0624","2269","READ"}),(PACKED,{"0776","S9R_"})):
            run=subprocess.run(("git","grep","-il",f"{entry:x}",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"),
                               capture_output=True,text=True)
            assert run.returncode==0 and not run.stderr
            assert {Path(line.split(":",1)[1]).name[:4] for line in run.stdout.splitlines()}==expected
    return dict(image=SHA,rows={hex(a):n for a,n in ROWS.items()},incoming=4,refs=list(refs))

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
