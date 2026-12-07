# E2221 — All normal YC calibration table selectors

The original YC calibration reader `0x63983914` has one 2,866-byte
S9R entry. The corrected index identifies 32 direct BLs from the
E2220 coefficient interpolator at `0x6398970c`. E2220 exercised
eight signed-byte dispatch entries and assigned the reader
LOCATED on `c3649228`. The merged `ed4af0c6` precedes that credit.
This study verifies all 58 in-range dispatch entries from the
original prologue through their native returns. The interpolator
retains its earlier grade.

## Selector and coordinate contract

The routine receives a readable aligned grid in r0, selector in
r1, and the first two coordinates in r2 and r3. It reads the last
two coordinates as unsigned bytes at incoming SP and SP+4.
Let the four coordinates be (i,j,k,m), and let the three
unsigned extents from grid offsets +1,+2,+3 be (A,B,C).
The general index is `(((i × A + j) × B + k) × C + m)`.
Columns 30–35 instead use `(i × A + j) × C + m`, omitting k
and never reading B. All admitted coordinates select existing
cells in their declared private bank.

The stock table at `0x6398392e` identifies the 58 distinct case
starts. These choose an array pointer from the grid and then a
word pointer at the stated bank index in that array.

| Selectors | Grid pointer | Bank index | Cell type and dimensions |
| --- | --- | --- | --- |
| 0–7 | +0xc | selector | u16, four axes, gated replacement |
| 8–11 | +0xc | selector | s8, four axes |
| 12–27 | +0xc | selector | u16, four axes |
| 28–29 | +0x10 | selector−27 | s16, four axes |
| 30–31 | +0x10 | selector−27 | s16, three axes |
| 32–35 | +0x10 | selector−16 | s16, three axes |
| 36–37 | +0xc | selector−4 | s16, four axes |
| 38–41 | +0xc | selector−4 | s8, four axes |
| 42–57 | +0xc | selector−4 | u16, four axes |

A present bank contributes one signed or unsigned load of the
stated width. A null selected word supplies zero before dimension
or cell reads. For selectors 0–7 only, bit 5 of byte `+0x13a`
at the stock-resolved control record `0x6441d848` replaces
either result with the unsigned halfword at
`0x64335c58 + 0x276 + 2×selector`. With an existing bank, the
original still reads the bank cell before replacing the result.
Other selectors never read the override byte. Both records'
addresses come from original pointer slots. The replay uses
private values in the addressed records. The return in r0 uses
full-word sign extension for signed fields and zero extension
for unsigned fields. The call restores SP and r4–r11 and leaves
all non-stack records unchanged.

Each stock extraction reproduced 11,136 native returns, with
5,568 present-bank reads, 5,568 absent banks, 768 overrides,
1,152 reduced-axis cases and 1,240 negative results. Six
coordinate patterns per shape distinguish all strides and the
omitted dimension. Both alternate gate patterns and values above
the signed halfword threshold distinguish raw flags and widths.

For selectors outside 0–57, the original unsigned range check
branches at `0x63983926` to `0x63984366`, which calls the reporter
at `0x6398436c`. That branch is authenticated statically and never
executed in the replay. It lies outside the numerical contract,
as do live bank construction and physical optical effects.
The one exact reader advances from LOCATED to SPEC_READY for
the complete normal selector domain.

## Reproduction

Use Unicorn 2.1.4, Capstone distribution 5.0.9 (module 5.0.7)
and the corrected 58,144-row SQLite index. Both independent
ILCE-6400 v2.00 stock extractions have 16,674,456 bytes at base
`0x635c6000` and SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Save both scripts together and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The matching receipt SHA-256 is
`153b2eb727a6ca0eacb3a262bbdc71e694312d316e1e58742f5b9d6a1a80d2b4`.
Membership defaults to `ed4af0c6` and `c3649228`.

### verify.py

```python
"""Verify all 58 normal selector branches of the original YC grid reader."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,TABLE,CASES=0x63983914,0x6398392e,0x639839a2
OVERRIDE,CAL=0x6441d848,0x64335c58
GRID,PTR1,PTR2,DATA,STACK,RET=(0x26000000+4096*i for i in range(6))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def layout(s):
    if 28<=s<=35:
        bank=(s-27) if s<=31 else (s-16)
        return 0x10,bank,2,True,s>=30
    bank=s if s<28 else s-4
    byte=s in (*range(8,12),*range(38,42))
    return 0xc,bank,1 if byte else 2,byte or s in (36,37),False


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for p in (0x63983000,0x63984000,0x645ac000,0x645a9000):
        vm.mem_map(p,4096,5 if p<0x64000000 else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (GRID,PTR1,PTR2,DATA,CAL&~4095,OVERRIDE&~4095):
        vm.mem_map(p,4096,1)
    vm.mem_map(STACK,4096,3)
    vm.mem_map(RET,4096,4)
    calls,reads=[],[]

    def step(cpu,pc,n,_):
        calls.append(pc)
        if pc==RET:
            cpu.emu_stop()
        else:
            assert ((ENTRY<=pc and pc+n<=TABLE)
                    or (CASES<=pc<0x63984334 and pc+n<=0x63984334)
                    or (0x63984340<=pc and pc+n<=0x63984366)
                    or (0x63984374<=pc and pc+n<=0x6398443c)),hex(pc)

    def access(cpu,kind,address,size,value,_):
        if kind==u.UC_MEM_WRITE:
            assert SP-24<=address<address+size<=SP
        elif STACK<=address<STACK+4096:
            assert SP-24<=address<address+size<=SP+8
            if address>=SP:
                reads.append((address,size))
        else:
            assert kind==u.UC_MEM_READ
            reads.append((address,size))

    vm.hook_add(u.UC_HOOK_CODE,step)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    counts=Counter()
    digest=sha256()
    targets=unpack_from("<58H",image,TABLE-BASE)
    assert len(set(targets))==58
    for s,(d1,d2,d3),corner,null,gate,pattern in product(
        range(58),((2,3,4),(4,2,3)),(0,1,2,3,4,5),
        (False,True),(0,0x10,0x20,0xa0),(0,1)):
        field,bank,width,signed,flat=layout(s)
        outer=PTR1 if field==0xc else PTR2
        last=(2,d1,d2,d3)
        corners=((0,0,0,0),tuple(t-1 for t in last),(1,0,0,0),
                 (0,d1-1,0,0),(0,0,d2-1,0),(0,0,0,d3-1))
        i,j,k,m=corners[corner]
        n=((i*d1+j)*d3+m) if flat else (((i*d1+j)*d2+k)*d3+m)
        grid=bytearray(b"\x85"*4096)
        grid[1:4]=bytes((d1,d2,d3))
        pack_into("<2I",grid,0xc,PTR1,PTR2)
        vm.mem_write(GRID,bytes(grid))
        pointers=bytearray(4096)
        pack_into("<I",pointers,bank*4,0 if null else DATA)
        for p in (PTR1,PTR2):
            vm.mem_write(p,bytes(pointers) if p==outer else bytes(4096))
        raw=bytearray(b"\x74"*4096)
        for q in range(2*d1*d2*d3):
            value=((q+137*pattern+9*s)*117+128)&((1<<(8*width))-1)
            raw[width*q:width*(q+1)]=value.to_bytes(width,"little")
        vm.mem_write(DATA,bytes(raw))
        vm.mem_write(OVERRIDE+0x13a,bytes((gate,)))
        words=tuple(0x8011+0x101*z+pattern for z in range(8))
        vm.mem_write(CAL+0x276,pack("<8H",*words))
        vm.mem_write(STACK,b"\x51"*4096)
        vm.mem_write(SP,pack("<2I",0xf535a600|k,0x8300c100|m))
        vals=[GRID,s,i,j]+[0x52378000+r for r in range(4,13)]
        for r,v in zip(REG,vals):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        calls.clear()
        reads.clear()
        vm.emu_start(ENTRY|1,0,count=160)
        assert calls[-1]==RET and TABLE+targets[s]*2 in calls
        override=s<8 and bool(gate&0x20)
        expected=words[s] if override else 0 if null else int.from_bytes(
            raw[width*n:width*(n+1)],"little",signed=signed)
        obs=vm.reg_read(REG[0])
        assert obs==expected&0xffffffff,(s,corner,d1,d2,d3,null,gate,hex(obs),expected)
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in REG[4:12]]==vals[4:12]
        assert [r for r in reads if DATA<=r[0]<DATA+4096]==([] if null else [(DATA+n*width,width)])
        assert [r for r in reads if PTR1<=r[0]<DATA]==[(outer+4*bank,4)]
        assert [r for r in reads if GRID<=r[0]<GRID+4096 and r[1]==4]==[(GRID+field,4)]
        dims=() if null else (1,3) if flat else (1,2,3)
        actual_dims=sorted(r for r in reads if GRID<=r[0]<GRID+4096 and r[1]==1)
        assert actual_dims==[(GRID+axis,1) for axis in dims]
        assert [r for r in reads if CAL<=r[0]<CAL+4096]==(
            [(CAL+0x276+2*s,2)] if override else [])
        assert [r for r in reads if OVERRIDE<=r[0]<OVERRIDE+4096]==(
            [(OVERRIDE+0x13a,1)] if s<8 else [])
        assert [r for r in reads if SP<=r[0]<SP+8]==[(SP,1),(SP+4,1)]
        assert vm.mem_read(DATA,4096)==raw and vm.mem_read(GRID,4096)==grid
        counts["returns"]+=1
        counts["absent_bank"]+=null
        counts["overrides"]+=override
        counts["coefficient_reads"]+=not null
        counts["reduced_axes"]+=flat
        counts["negative_results"]+=expected<0
        digest.update(repr((s,last,corner,null,gate,pattern,obs,reads)).encode())
    return dict(image=SHA,**counts,selectors=len(targets),transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Authenticate YC selector table, caller and upgrade provenance."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CAL,CASES,ENTRY,OVERRIDE,SHA,TABLE,layout,stock

OWNER=0x6398970c
OLD="docs/evidence/2220-avcam-four-channel-calibration-coefficient-interpolation.md"
REFS=("ed4af0c6","c3649228")


def verify(path,index,refs):
    image=stock(path)
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=d.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    assert op(0x63983926)==("bhi.w","#0x63984366")
    assert op(0x6398392a)==("tbh","[pc, r1, lsl #1]")
    assert op(0x6398436c)==("bl","#0x6393ff0c")
    tabs=unpack_from("<58H",image,TABLE-BASE)
    assert len(set(tabs))==58
    for selector,delta in enumerate(tabs):
        dst=TABLE+delta*2
        off,bank,*_=layout(selector)
        assert CASES<=dst<0x63984366
        assert op(dst)==("ldr",f"r1, [r0, #{off:#x}]")
        m,o=op(dst+2)
        assert m in ("ldr","ldr.w")
        assert o==("r1, [r1]" if bank==0 else f"r1, [r1, #{bank*4 if bank<3 else hex(bank*4)}]")
    word=lambda a:unpack_from("<I",image,a-BASE)[0]
    pic=0x63983922+word(0x63984334)
    assert pic+word(0x63984338)==0x645acd50 and word(0x645acd50)==OVERRIDE
    assert pic+word(0x6398433c)==0x645a99a8 and word(0x645a99a8)==CAL
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        dom=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert dom.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (2866,"code","prologue")]
        calls=db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                         (ENTRY,)).fetchall()
        assert len(calls)==32
        assert all(o==OWNER and k=="bl" and op(p)==("bl",f"#{ENTRY:#x}") for p,o,k in calls)
    prior={}
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            data=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(r["va"]),0)!=ENTRY for r in map(json.loads,data.splitlines()))
        hit=subprocess.run(["git","grep","-il","63983914",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"],
                           capture_output=True,text=True)
        assert hit.returncode in (0,1) and not hit.stderr
        if hit.stdout:
            assert hit.stdout.splitlines()==[f"{ref}:{OLD}"]
            old=subprocess.check_output(["git","show",f"{ref}:{OLD}"],text=True)
            assert "| `0x63983914` | 2866 | LOCATED |" in old
            prior[ref]="LOCATED"
        else:
            prior[ref]="UNMAPPED"
    assert prior.get("ed4af0c6","UNMAPPED")=="UNMAPPED"
    assert prior.get("c3649228","LOCATED")=="LOCATED"
    print(json.dumps(dict(image=SHA,entry=hex(ENTRY),prior=prior,shard="S9R",size=2866,
                          direct_calls=len(calls),selectors=len(tabs))))


if __name__=="__main__":
    verify(sys.argv[1],sys.argv[2],sys.argv[3:] or REFS)
```
