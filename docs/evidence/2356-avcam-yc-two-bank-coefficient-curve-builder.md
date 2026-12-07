# E2356 — YC two-bank coefficient curve builder

The stock ILCE-6400 v2.00 image contains one exact 216-byte S9R
row at `0x63977c6c`. Three original BL sites in `0x63977d44`
target it at `0x63977e2a`, `0x63977e34` and `0x63977e4c`.
The caller itself receives an original BL at `0x63977fda` from
the `YC: CAMNRSTL::job_YC_CalcParam` owner established by
[E2339](2339-avcam-yc-gain-scaling-and-narrowed-coefficient-publication.md).
This record adds one `UNMAPPED → SPEC_READY` grade for the local
two-bank builder.

The original routine receives a writable destination in r0 and a
control record in r1. It reads a u16 query at control +0x5e and
passes it to E1840's original bracket helper. Slot `0x645aa924`
resolves the six u16 knots at `0x6442e968`. The original
coefficient slot `0x645a8eb8` resolves `0x64336658`.
The harness preserves both stock slot words and supplies prepared
private numerical arrays behind them.

## Arithmetic and publication

The axis is monotonic. The original bracket starts in ascending mode
if the first knot is at most the last, counts knots at most the query
for ascending axes, and counts knots strictly above it for descending
axes. Index zero selects the first value and index six selects the last.
For an interior bracket use `lo` and `hi` in increasing coordinate
order, including for descending axes. The corresponding value rows
share the same bracket. With `d = knot_hi - knot_lo`,
`n = query - knot_lo`, and `v = value_hi - value_lo`, compute

```text
bias = floor(d/2) if v >= 0 else -floor(d/2)
word = signed32(n * v + bias)
interpolated = value_lo + trunc_toward_zero(word / d)
```

The original multiply-add keeps the low word. The unsigned and
signed halfword interpolators narrow the result to 16 bits and the
byte interpolator narrows to 8 bits. The signed correction table
sign-extends each value when loading it. The modular discriminator
uses a span from 1 to 65,534 and a query of 65,533. Endpoints 0 and
65,535 give the original unsigned halfword 65,532 instead of the
unbounded interpolation's 65,534. Repeated knots do not yield a
zero divisor for selected interior brackets.

For bank `i = 0` then `1`, these are the writes in original order.
Offsets in the table are relative to the stock-resolved coefficient
root and the caller's destination, respectively.

| Quantity | Source table | Destination | Width |
| --- | --- | --- | --- |
| Base | +0xcc + 12×i | +2×i | u16 |
| Optional correction | +0x400 + 72×i + 36×s + 12×j | +0x12 + 2×i | low halfword of signed interpolation |
| Three coefficients | +0x760 + 36×i + 12×k, k=0,1,2 | +6 + 6×i + 2×k | u16 each |
| Category | +0xe4 + 6×i | +4 + i | u8 |

If the word at control +0x4c is zero the correction is the literal
256 and its source table is not used. Otherwise `s` is the u8 at
control +0x5c and `j` is the word at +0x68. This contract admits
`s = 0,1` and `j = 0,1,2` on initialized private records.
The original classifies the interpolated byte as 2 for 0–47,
1 for 48–79, 3 for 80–111, and 0 for 112–255.
The returned r0 holds the second category.

## Replay boundaries

The exact-entry replay returns to a dedicated LR sentinel. The
original caller-window replay starts before the two register moves
at `0x63977e26`, runs the original BL and stops at `0x63977e2e`.
The other two original sites are verified statically. Mode
selection and the producer of the staged numerical tables
remain outside the experiment. Only this exact entry receives credit.

Each stock extraction completes 544 direct returns and 544 original
caller windows in each of two passes. The trace checks the twelve
ordered typed stores, exact table and helper call operands, result,
preserved registers, stack and unchanged input fields. The second
pass exercises the same case set without memory callbacks.
Neither pass changes CPSR. Cases include ascending, descending,
constant and repeated knots, all category thresholds and the known
table selection modes exercised by the private fixtures.

## Reproduction

Use Python with assertions, Unicorn 2.1.4, Capstone 5.0.7 and
the corrected 58,144-row index from the repository root.
Both official ILCE-6400 v2.00 extracts are 16,674,456 bytes at
base `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Membership defaults to `db7386ce` and `ae9df95c`. Both DAG ledgers
and the leaf and setting ledgers are checked at those revisions.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Twin receipt SHA-256
`1637741efa9444a89f33de084930c79e51be2ab02f6280217cfb5fe4d050af8b`.

### verify.py

```python
"""Verify the original YC two-bank coefficient curve builder."""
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
ENTRY,START,JOIN=0x63977c6c,0x63977e26,0x63977e2e
KNOTS,COEFF=0x6442e968,0x64336658
INIT,BRACKET,H,S,B,C=0x63d40d10,0x63d40d20,0x63948988,0x639497a4,0x639488e8,0x63d43fc6
RANGES=((ENTRY,0x63977d38),(START,JOIN),(INIT,0x63d40daa),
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
    if idx in (0,6):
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
    for p in pages|{0x645aa000,0x645a8000}:
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in pages else 0))
        vm.mem_write(p,raw[p-BASE:p-BASE+4096])
    for p in (STACK,DATA,KNOTS&~4095,COEFF&~4095,(COEFF&~4095)+4096):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    writes=[]
    calls=[]
    joined=False
    def code(cpu,pc,size,_):
        assert any(a<=pc and pc+size<=b for a,b in RANGES if joined or a!=START),hex(pc)
        if pc in (ENTRY,BRACKET,H,S,B,C):
            n={ENTRY:2,BRACKET:3,H:2,S:2,B:2,C:1}[pc]
            args=tuple(cpu.reg_read(r) for r in REGS[:n])
            if pc in (BRACKET,H,S,B):
                assert SP-128<=args[0]<SP
                args=args[1:]
            calls.append((pc,args))
    def write(cpu,access,a,n,v,_):
        if SP-128<=a and a+n<=SP:
            return
        assert OUT<=a<a+n<=OUT+22,(hex(a),n)
        writes.append((a-OUT,n,v&((1<<(8*n))-1)))
    vm.hook_add(u.UC_HOOK_CODE,code)
    rng=Random(2356)
    scenarios=[]
    axes=((0,1,30,31,1000,65535),(65535,1000,31,30,1,0),
          (4,4,100,100,131,6000),(6000,131,100,100,4,4),(100,)*6)
    for axis in axes:
        keys={0,65535,*axis,*((a+b)//2 for a,b in zip(axis,axis[1:]))}
        for params in product(sorted(keys),(0,0x100),(0,1),(0,1,2)):
            scenarios.append((axis,*params,None))
    for threshold in (0,46,47,48,78,79,80,110,111,112,255):
        scenarios.append((axes[0],1000,1,1,2,threshold))
    # The second interval has a positive low-word product with a set sign bit.
    wrap_axis=(0,1,65534,65535,65535,65535)
    wrap_values=(24,0,65535,11,23,10)
    assert interp(wrap_values,bracket(wrap_axis,65533))&65535==65532
    scenarios.append((wrap_axis,65533,0x80000000,0,0,"wrap"))
    for _ in range(64):
        axis=tuple(sorted(rng.sample(range(65536),6),reverse=bool(rng.getrandbits(1))))
        scenarios.append((axis,rng.randrange(65536),1,rng.randrange(2),rng.randrange(3),None))
    summaries=[]
    for trace in (True,False):
        random=Random(137)
        hook=vm.hook_add(u.UC_HOOK_MEM_WRITE,write) if trace else None
        counts=Counter()
        digest=sha256()
        for knots,key,enable,select,bank,special in scenarios:
            loc=bracket(knots,key)
            ctrl=bytearray(b"\xcc"*0x70)
            pack_into("<I",ctrl,0x4c,enable)
            pack_into("<B",ctrl,0x5c,select)
            pack_into("<H",ctrl,0x5e,key)
            pack_into("<I",ctrl,0x68,bank)
            block=bytearray(b"\x7c"*0x800)
            want=[]
            expected_calls=[(ENTRY,(OUT,IN)),(BRACKET,(KNOTS,key))]
            final=0
            for lane in range(2):
                def table(addr,fmt,values,callee):
                    pack_into("<6"+fmt,block,addr,*values)
                    expected_calls.append((callee,(COEFF+addr,)))
                    return interp(values,loc)
                def halves():
                    return tuple(random.randrange(65536) for _ in range(6))
                base=table(0xcc+12*lane,"H",wrap_values if special=="wrap" else halves(),H)
                want.append((2*lane,2,base&65535))
                adj=256
                if enable:
                    signed=tuple(x-32768 for x in halves())
                    adj=table(0x400+72*lane+36*select+12*bank,"h",signed,S)
                want.append((0x12+2*lane,2,adj&65535))
                for j in range(3):
                    val=table(0x760+36*lane+12*j,"H",halves(),H)
                    want.append((6+6*lane+2*j,2,val&65535))
                byte_values=tuple(random.randrange(256) for _ in range(6)) if special in (None,"wrap") else (special,)*6
                cls_input=table(0xe4+6*lane,"B",byte_values,B)&255
                expected_calls.append((C,(cls_input,)))
                final=category(cls_input)
                want.append((4+lane,1,final))
                counts[f"class_{final}"]+=1
            for joined in (False,True):
                record=bytearray(b"\xb6"*40)
                vm.mem_write(OUT-8,bytes(record))
                vm.mem_write(SP-160,b"\x5a"*224)
                vm.mem_write(IN,bytes(ctrl))
                vm.mem_write(KNOTS,pack("<6H",*knots))
                vm.mem_write(COEFF,bytes(block))
                regs=list(range(0x71000100,0x7100010d))
                regs[:2]=[OUT,IN]
                regs[4:6]=[IN,OUT]
                for r,v in zip(REGS,regs):
                    vm.reg_write(r,v)
                vm.reg_write(arm.UC_ARM_REG_SP,SP)
                vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
                calls.clear()
                writes.clear()
                stop=JOIN if joined else STOP
                vm.emu_start((START if joined else ENTRY)|1,stop,count=3000)
                assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
                assert vm.reg_read(REGS[0])==final
                assert calls==expected_calls,(calls,expected_calls)
                if trace:
                    assert writes==want,(writes,want)
                for off,n,value in want:
                    record[8+off:8+off+n]=value.to_bytes(n,"little")
                assert vm.mem_read(OUT-8,40)==record
                assert vm.mem_read(IN,len(ctrl))==ctrl and vm.mem_read(COEFF,len(block))==block
                assert vm.mem_read(KNOTS,12)==pack("<6H",*knots)
                assert vm.mem_read(SP-160,32)==b"\x5a"*32 and vm.mem_read(SP,64)==b"\x5a"*64
                assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
                assert tuple(vm.reg_read(r) for r in REGS[4:12])==tuple(regs[4:12])
                digest.update(record)
                counts["joined" if joined else "direct"]+=1
                counts[f"bracket_{loc[1]}"]+=1
                counts["adjusted" if enable else "unity"]+=1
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
"""Check exact original YC caller paths and absence of previous row credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,SHA,ENTRY,START,KNOTS,COEFF,INIT,BRACKET,H,S,B,C,stock

REFS=("db7386ce","ae9df95c")
CALLER=0x63977d44
INCOMING=tuple((a,CALLER,"bl") for a in (0x63977e2a,0x63977e34,0x63977e4c))
OUTGOING=((0x63977c7e,INIT,"bl"),(0x63977c90,BRACKET,"bl"),
          (0x63977ca6,H,"bl"),(0x63977cd8,S,"bl"),(0x63977d06,H,"bl"),
          (0x63977d20,B,"bl"),(0x63977d24,C,"bl"))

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
    assert op(0x63977fda)==("bl",f"#{CALLER:#x}")
    assert op(START)==("mov","r0, r5") and op(START+2)==("mov","r1, r4")
    assert op(0x63977c84)==("add","r4, pc")
    pic=0x63977c88+word(0x63977d38)
    assert pic==0x645a21e4
    for pool,slot,target in ((0x63977d3c,0x645aa924,KNOTS),(0x63977d40,0x645a8eb8,COEFF)):
        assert pic+word(pool)==slot and word(slot)==target
    assert op(0x63977f82)==("ldr","r0, [pc, #0x80]") and op(0x63977f84)==("add","r0, pc")
    label=0x63977f88+word(0x63978004)
    assert raw[label-BASE:].startswith(b"YC: CAMNRSTL::job_YC_CalcParam:")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        assert avcam_shards._propagate(avcam_shards._own_domains(sig),sig).get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[(216,"code","prologue")]
        assert tuple(db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(ENTRY,)))==INCOMING
        assert tuple(db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",(ENTRY,)))==OUTGOING
        assert db.execute("select caller_va,callee_va from call_edge where site_va=?",(0x63977fda,)).fetchall()==[(0x63977e7c,CALLER)]
        for address in (INIT,H,S,B,C):
            assert db.execute("select 1 from function where va=?",(address,)).fetchone() is None
    ledger_names=("dag-functions-1.jsonl","dag-functions-2.jsonl","leaf-functions.jsonl","setting-functions.jsonl")
    for ref in refs:
        for file in ledger_names:
            data=subprocess.check_output(("git","show",f"{ref}:docs/avcam-map/{file}"),text=True)
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in data.splitlines())
        hit=subprocess.run(("git","grep","-in","63977c6c",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"),
                           capture_output=True,text=True)
        assert hit.returncode==1 and not hit.stdout and not hit.stderr
    return dict(image=SHA,shard="S9R",va=hex(ENTRY),index_size=216,
                callers=[hex(a) for a,_,_ in INCOMING],refs=list(refs))

if __name__=="__main__":
    assert __debug__
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
