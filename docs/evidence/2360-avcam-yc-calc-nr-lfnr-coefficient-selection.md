# E2360 — YC CalcNrLfnr coefficient selection

The packaged ILCE-6400 v2.00 image contains one 312-byte S9R
index row at `0x63977d44`. The original diagnostic literal at
`0x63f25160` names the calculation `YC: CalcNrLfnr`.
Two stock BL sites call the exact entry at `0x63977fda` and
`0x63978bde`. The first belongs to the CAMNRSTL photographic
owner from [E2339](2339-avcam-yc-gain-scaling-and-narrowed-coefficient-publication.md).
This record adds one `UNMAPPED → SPEC_READY` grade for the
seven table-supported numerical modes. E2339 and
[E2356](2356-avcam-yc-two-bank-coefficient-curve-builder.md)
mention the entry as a caller or boundary without assigning its row
credit.

## Mode selection

Incoming r0 is the destination record and r1 is the control
record. The original subtracts one from the full u32 mode at
control +0x44, compares the result against six as unsigned
and takes the diagnostic branch if greater. The seven
stock table bytes dispatch as follows.

| Mode | Original target | Local behavior |
| --- | --- | --- |
| 1, 2 | `0x63977d6e` | Select the four-knot tables and publish both banks. |
| 3, 4, 5 | `0x63977e26` | Run the E2356 six-knot builder. |
| 6 | `0x63977e48` | Run the six-knot builder and rescale both signed correction halfwords. |
| 7 | `0x63977e30` | Run the six-knot builder and rescale the two halfwords only if the calibration byte at +0x14b2 is zero. |

With rescaling, the original E2339 pair helper multiplies each
signed halfword by the same unsigned calibration byte at +0x14a6,
divides by 16 with truncation toward zero, clamps to [−2047, 2047],
and rewrites +0x12 followed by +0x14. The function returns the
destination pointer in r0 on this route. Other table modes return
the second category, as measured at the native epilogue.

For the four-knot path, stock slot `0x645a6b04` points to
`0x64338b70`. Four unsigned halfword knots begin at root +0xb08.
The caller's independent key is the halfword at control +0x5e.
For bank i in 0,1 and selector s from byte +0x5c, the original
reads the following rows at offsets from that root.

| Row | Source | Destination |
| --- | --- | --- |
| Base, four u16 | 8 × (0x560 + 5i + s) | +2i |
| Correction, four s16 | 8 × (0x56a + 5i + s) | +0x12 + 2i |
| Three coefficient arrays, four u16 each | 8 × (0x5d6 + 15i + 5j + s), j = 0,1,2 | +6 + 6i + 2j |
| Category source, four u8 | 4 × (0xba0 + 5i + s) | +4 + i |

The bracket computation is E1840's original endpoint or
interior selection. The three interpolation forms use the same
integer oracle as E2356: take the endpoint for an endpoint bracket,
otherwise multiply the signed ordinate difference by the position
above the lower coordinate, add half the positive span with the
ordinate difference's sign, retain the low signed word, divide with
truncation toward zero, and add the lower ordinate. Narrow to the
row width. Interpolated category byte ranges 0–47, 48–79,
80–111 and 112–255 map to 2, 1, 3 and 0. For each bank the
stock stores the base, correction, three coefficients, then category.
The six-knot branch runs E2356 unchanged, including its full-word
optional correction gate at control +0x4c. The replay varies that
word independently of the mode-7 byte gate.

## Native boundaries and fixtures

Tests use aligned disjoint private buffers and monotonic four- or
six-knot axes. The four-knot selector takes 0–3. The six-knot
selectors take 0–1 and 0–2 as in E2356. The replay supplies the
coefficient values and calibration bytes through the original
stock-resolved slots. Their production, hardware, and later
calls by the enclosing application are outside the proof.

Direct calls end at the restored LR. The joined run starts at
`0x63977fd4`, where original instructions form destination
r4+0x158 and pass the original window's r5 as the control
pointer. It executes the real BL and stops at `0x63977fde`.
In separate mode 0 and mode 8 controls the original routine
reaches the reporter BL at `0x63977e62`, with the exact
format pointer and corresponding mode byte. Neither control
dispatches an indexed mode or writes the destination. The
reporter does not execute, and these cases establish no report
output or return.

Both extractions give 2,184 direct numerical returns, 2,184
original caller windows and two diagnostic stops per pass.
The traced pass verifies every ordered store, branch target,
child argument, exact return, saved registers, stack and
unmodified source bytes. The second pass repeats the same corpus
without memory callbacks. Neither pass changes CPSR. The
numerical corpus covers all seven modes, ascending, descending,
repeated and constant knots, 936 in-place rescale paths, as well
as disabled, enabled and independent gate controls.

## Reproduction

Use Python with assertions, Unicorn 2.1.4, Capstone 5.0.7, and
the corrected 58,144-row index from the repository root.
Both packaged ILCE-6400 v2.00 extractions are 16,674,456 bytes
at base `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Membership checks both DAG ledgers and both leaf/setting ledgers
on `db7386ce` and `c40a5ba5`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Twin receipt SHA-256
`ef170f118f1953618ceeedfbd44b261a9cfc1216fff261793b650af2c27cf1d1`.

### verify.py

```python
"""Verify the original numeric YC coefficient router through all seven table entries."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
from struct import pack, pack_into, unpack
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY,START,JOIN=0x63977d44,0x63977fd4,0x63977fde
DIAG,FMT=0x63977e62,0x63f25160
CURVE,ADJUST,ALT=0x63977c6c,0x639754d4,0x64338b70
BRANCHES=(0x63977d6e,0x63977d6e,0x63977e26,0x63977e26,0x63977e26,0x63977e48,0x63977e30)
KNOTS,COEFF=0x6442e968,0x64336658
INIT,BRACKET,H,S,B,C=0x63d40d10,0x63d40d20,0x63948988,0x639497a4,0x639488e8,0x63d43fc6
RANGES=((ENTRY,0x63977e5c),(0x63977e66,0x63977e6c),(CURVE,0x63977d38),(ADJUST,0x63975532),(START,JOIN),(INIT,0x63d40daa),
        (H,0x63948a12),(0x63948a1e,0x63948a24),
        (S,0x6394982e),(0x6394983a,0x63949842),
        (B,0x6394896e),(0x6394897a,0x63948980),(C,0x63d43fe0),
        (0x635d9da0,0x635da022))
STACK,DATA,STOP=0x20000000,0x20100000,0x20200000
SP=STACK+0x700
IN,OUT=DATA+0x100,DATA+0x200
REGS=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))

def stock(path):
    raw=Path(path).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    return raw

def s32(n):
    return ((n+0x80000000)&0xffffffff)-0x80000000

def bracket(knots,key):
    asc=knots[0]<=knots[-1]
    idx=sum(k<=key if asc else k>key for k in knots)
    if idx in (0,len(knots)):
        return idx,0,0,0
    lo,hi=(idx-1,idx) if asc else (idx,idx-1)
    return idx,1 if asc else 2,key-knots[lo],knots[hi]-knots[lo]

def interp(values,where):
    i,mode,n,d=where
    if mode==0:
        return values[0 if i==0 else -1]
    lo,hi=(i-1,i) if mode==1 else (i,i-1)
    delta=values[hi]-values[lo]
    total=s32(n*delta+(d//2 if delta>=0 else -(d//2)))
    q=abs(total)//d
    return values[lo]+(q if total>=0 else -q)

def category(value):
    return 2 if value<=47 else 1 if value<=79 else 3 if value<=111 else 0

def run(raw):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for a,b in RANGES for p in range(a&~4095,(b+4095)&~4095,4096)}
    for p in pages|{0x645aa000,0x645a8000,0x645a6000}:
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in pages else 0))
        vm.mem_write(p,raw[p-BASE:p-BASE+4096])
    for p in (STACK,DATA,KNOTS&~4095,COEFF&~4095,(COEFF&~4095)+4096,
              *range(ALT&~4095,(ALT+0x4000)&~4095,4096)):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    writes=[]
    calls=[]
    switch=[]
    joined=False
    diagnostic=False
    def code(cpu,pc,size,_):
        if diagnostic and pc==DIAG:
            cpu.emu_stop()
            return
        assert diagnostic and 0x63977e5c<=pc<DIAG or any(a<=pc and pc+size<=b for a,b in RANGES if joined or a!=START),hex(pc)
        if pc in BRANCHES:
            switch.append(pc)
        if pc in (ENTRY,CURVE,ADJUST,BRACKET,H,S,B,C):
            n={ENTRY:2,CURVE:2,ADJUST:2,BRACKET:3,H:2,S:2,B:2,C:1}[pc]
            args=tuple(cpu.reg_read(r) for r in REGS[:n])
            if pc in (BRACKET,H,S,B):
                assert SP-176<=args[0]<SP
                args=args[1:]
            calls.append((pc,args))
    def write(cpu,access,a,n,v,_):
        if SP-176<=a and a+n<=SP:
            return
        assert OUT<=a<a+n<=OUT+22,(hex(a),n)
        writes.append((a-OUT,n,v&((1<<(8*n))-1)))
    vm.hook_add(u.UC_HOOK_CODE,code)
    axes=((0,1,30,31,1000,65535),(65535,1000,31,30,1,0),
          (4,4,100,100,131,6000),(6000,131,100,100,4,4),(100,)*6)
    scenarios=[]
    for axis in axes:
        keys={0,65535,*axis,*((a+b)//2 for a,b in zip(axis,axis[1:]))}
        for params in product(sorted(keys),range(1,8),(0,3),(0,255),(0,0x100)):
            scenarios.append((axis,*params))
    summaries=[]
    for trace in (True,False):
        random=Random(137)
        hook=vm.hook_add(u.UC_HOOK_MEM_WRITE,write) if trace else None
        counts=Counter()
        digest=sha256()
        for knots,key,mode,gate,gain,enable in scenarios:
            alt_knots=knots[:4]
            alternate=mode in (1,2)
            loc=bracket(alt_knots if alternate else knots,key)
            ctrl=bytearray(b"\xcc"*0x70)
            selector=(key+mode)&3
            bank=(key+mode)%3
            pack_into("<II",ctrl,0x44,mode,0)
            pack_into("<I",ctrl,0x4c,enable)
            pack_into("<B",ctrl,0x5c,selector if alternate else selector&1)
            pack_into("<H",ctrl,0x5e,key)
            pack_into("<I",ctrl,0x68,bank)
            base_addr=ALT if alternate else COEFF
            block=bytearray(b"\x7c"*(0x3100 if alternate else 0x1600))
            if alternate:
                pack_into("<4H",block,0xb08,*alt_knots)
            else:
                block[0x14a6]=gain
                block[0x14b2]=gate
            want=[]
            expected_calls=[(ENTRY,(OUT,IN))]
            if not alternate:
                expected_calls.append((CURVE,(OUT,IN)))
            expected_calls.append((BRACKET,((ALT+0xb08) if alternate else KNOTS,key)))
            final=0
            signed_pair=[]
            for lane in range(2):
                def table(addr,fmt,values,callee):
                    pack_into("<"+str(len(values))+fmt,block,addr,*values)
                    expected_calls.append((callee,(base_addr+addr,)))
                    return interp(values,loc)
                length=4 if alternate else 6
                def halves():
                    return tuple(random.randrange(65536) for _ in range(length))
                if alternate:
                    base_off=8*(0x560+5*lane+selector)
                    adj_off=base_off+80
                    family_off=8*(0x5d6+15*lane+selector)
                    class_off=4*(0xba0+5*lane+selector)
                else:
                    base_off=0xcc+12*lane
                    adj_off=0x400+72*lane+36*(selector&1)+12*bank
                    family_off=0x760+36*lane
                    class_off=0xe4+6*lane
                want.append((2*lane,2,table(base_off,"H",halves(),H)&65535))
                adj=256
                if alternate or enable:
                    adj=table(adj_off,"h",tuple(x-32768 for x in halves()),S)
                want.append((0x12+2*lane,2,adj&65535))
                signed_pair.append(((adj+32768)&65535)-32768)
                for j in range(3):
                    val=table(family_off+(40 if alternate else 12)*j,"H",halves(),H)
                    want.append((6+6*lane+2*j,2,val&65535))
                byte_values=tuple(random.randrange(256) for _ in range(length))
                cls_input=table(class_off,"B",byte_values,B)&255
                expected_calls.append((C,(cls_input,)))
                final=category(cls_input)
                want.append((4+lane,1,final))
            adjust=mode==6 or (mode==7 and gate==0)
            if adjust:
                expected_calls.append((ADJUST,(OUT,OUT+0x12)))
                for lane,value in enumerate(signed_pair):
                    prod=value*gain
                    corrected=(abs(prod)//16)*(-1 if prod<0 else 1)
                    corrected=max(-2047,min(2047,corrected))
                    want.append((0x12+2*lane,2,corrected&65535))
                final=OUT
            for joined in (False,True):
                record=bytearray(b"\xb6"*40)
                vm.mem_write(OUT-8,bytes(record))
                vm.mem_write(SP-208,b"\x5a"*272)
                vm.mem_write(IN,bytes(ctrl))
                vm.mem_write(KNOTS,pack("<6H",*knots))
                vm.mem_write(base_addr,bytes(block))
                regs=list(range(0x71000100,0x7100010d))
                regs[:2]=[OUT,IN]
                regs[4:6]=[OUT-0x158,IN]
                for r,v in zip(REGS,regs):
                    vm.reg_write(r,v)
                vm.reg_write(arm.UC_ARM_REG_SP,SP)
                vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
                calls.clear()
                writes.clear()
                switch.clear()
                stop=JOIN if joined else STOP
                vm.emu_start((START if joined else ENTRY)|1,stop,count=3000)
                assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
                assert vm.reg_read(REGS[0])==final
                assert calls==expected_calls,(calls,expected_calls)
                assert switch==[BRANCHES[mode-1]]
                if trace:
                    assert writes==want,(writes,want)
                for off,n,value in want:
                    record[8+off:8+off+n]=value.to_bytes(n,"little")
                assert vm.mem_read(OUT-8,40)==record
                assert vm.mem_read(IN,len(ctrl))==ctrl and vm.mem_read(base_addr,len(block))==block
                assert vm.mem_read(KNOTS,12)==pack("<6H",*knots)
                assert vm.mem_read(SP-208,32)==b"\x5a"*32 and vm.mem_read(SP,64)==b"\x5a"*64
                assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
                assert tuple(vm.reg_read(r) for r in REGS[4:12])==tuple(regs[4:12])
                digest.update(record)
                counts["joined" if joined else "direct"]+=1
                counts[f"bracket_{loc[1]}"]+=1
                counts[f"mode_{mode}"]+=1
                counts["scaled_pair"]+=adjust
        diagnostic=True
        joined=False
        for mode in (0,8):
            vm.mem_write(IN+0x44,pack("<I",mode))
            vm.mem_write(OUT-8,b"\xb6"*40)
            vm.mem_write(SP-208,b"\x5a"*272)
            vm.reg_write(REGS[0],OUT)
            vm.reg_write(REGS[1],IN)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
            switch.clear()
            writes.clear()
            calls.clear()
            vm.emu_start(ENTRY|1,0,count=256)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==DIAG
            assert tuple(vm.reg_read(r) for r in REGS[:2])==(FMT,mode)
            assert not switch and calls==[(ENTRY,(OUT,IN))] and not writes
            assert vm.mem_read(OUT-8,40)==b"\xb6"*40
            counts["diagnostic_stops"]+=1
        diagnostic=False
        if trace:
            vm.hook_del(hook)
        summaries.append((dict(counts),digest.hexdigest()))
    assert summaries[0]==summaries[1]
    return dict(image=SHA,counts_per_pass=summaries[0][0],result_sha256=summaries[0][1],passes=2)

if __name__=="__main__":
    assert __debug__
    print(json.dumps(run(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Authenticate the original two-table YC router, caller and denominator entry."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,SHA,ENTRY,START,ALT,COEFF,INIT,BRACKET,H,S,B,C,CURVE,ADJUST,BRANCHES,DIAG,FMT,stock

REFS=("db7386ce","c40a5ba5")
FIRST="docs/evidence/2339-avcam-yc-gain-scaling-and-narrowed-coefficient-publication.md"
CHILD="docs/evidence/2356-avcam-yc-two-bank-coefficient-curve-builder.md"
INCOMING=((0x63977fda,0x63977e7c,"bl"),(0x63978bde,0x63978008,"bl"))
OUTGOING=tuple((pc,t,"bl") for pc,t in ((0x63977d52,INIT),(0x63977d82,BRACKET),(0x63977da2,H),
    (0x63977dc4,S),(0x63977dec,H),(0x63977e12,B),(0x63977e16,C),(0x63977e2a,CURVE),
    (0x63977e34,CURVE),(0x63977e4c,CURVE),(0x63977e56,ADJUST),(0x63977e62,0x6393ff0c)))
LEDGER_NAMES=("dag-functions-1","dag-functions-2","leaf-functions","setting-functions")

def check(raw,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(a):
        i,=d.disasm(raw[a-BASE:a-BASE+4],a,1)
        return i.mnemonic,i.op_str
    def word(a):
        return unpack_from("<I",raw,a-BASE)[0]
    for a,_,_ in INCOMING:
        assert op(a)==("bl",f"#{ENTRY:#x}")
    for a,t,_ in OUTGOING:
        assert op(a)==("bl",f"#{t:#x}")
    assert op(START)==("add.w","r0, r4, #0x158") and op(START+4)==("mov","r1, r5")
    assert op(0x63977d56)==("ldr","r1, [r4, #0x44]")
    assert op(0x63977d5a)==("subs","r3, r1, #1")
    assert op(0x63977d5e)==("cmp","r3, #6")
    assert op(0x63977d60)==("bhi","#0x63977e5c")
    assert op(DIAG)==("bl","#0x6393ff0c")
    assert 0x63977e64+word(0x63977e78)==FMT
    assert raw[FMT-BASE:].startswith(b"YC: CalcNrLfnr: ApiIdx = 0x%x\0")
    assert op(0x63977d62)==("tbb","[pc, r3]")
    pool=0x63977d66
    assert tuple(pool+2*x for x in raw[pool-BASE:pool-BASE+7])==BRANCHES
    assert op(0x63977e40)==("ldrb.w","r3, [r3, #0x32]")
    assert op(0x63977e44)==("cbnz","r3, #0x63977e66")
    assert op(0x63977e52)==("add.w","r1, r5, #0x12")
    pic=0x63977d60+word(0x63977e6c)
    assert pic==0x645a21e4
    assert word(pic+word(0x63977e70))==ALT and word(pic+word(0x63977e74))==COEFF
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(sig),sig).get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[(312,"code","prologue")]
        assert tuple(db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(ENTRY,)))==INCOMING
        assert tuple(db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",(ENTRY,)))==OUTGOING
        assert db.execute("select 1 from function where va=?",(ADJUST,)).fetchone() is None
    for ref in refs:
        def source(path):
            return subprocess.check_output(("git","show",f"{ref}:{path}"),text=True)
        for name in LEDGER_NAMES:
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY
                       for line in source(f"docs/avcam-map/{name}.jsonl").splitlines())
        hit=subprocess.run(("git","grep","-il","63977d44",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"),
                           capture_output=True,text=True)
        assert hit.returncode==0 and not hit.stderr
        paths={line.removeprefix(ref+":") for line in hit.stdout.splitlines()}
        assert paths in ({FIRST},{FIRST,CHILD})
        assert "(0x63977e56,0x63977d44,PAIR)" in source(FIRST)
        if CHILD in paths:
            assert "row at `0x63977c6c`. Three original BL sites in `0x63977d44`" in source(CHILD)
    return dict(image=SHA,shard="S9R",va=hex(ENTRY),index_size=312,
                callers=[hex(a) for a,_,_ in INCOMING],refs=list(refs))

if __name__=="__main__":
    assert __debug__
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
