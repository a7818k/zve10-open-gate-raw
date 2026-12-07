# E2176 — EC capture spread, retained-state recurrence and two-knot interpolation

The original EC capture owner `0x63b914e4` from E2094 and E2168 calls the 188-byte S9R entry `0x63ba5a28` at BL `0x63b95958`. That operator calls the independently indexed 210-byte retained-state recurrence at `0x63dbb774` and 74-byte interpolation at `0x63dbb692`. The membership check pins each exact entry and every incoming BL. The three local mathematical contracts qualify for UNMAPPED → SPEC_READY on the numerical domains below.

## Original capture record

The parent reads nine unsigned words in order from record +0x328 through +0x348. It initializes the running minimum to all ones and maximum to zero, then writes each new strict extremum to +0x34c or +0x350. It stores the extrema spread at +0x354 as a halfword. In the admitted parent domain the unsigned difference fits a halfword, including 65,535. The original PC-relative slot `0x645a2758` points to the gate byte at `0x6441f348`. The packaged value is zero. The fixtures preserve the stock address and supply zero, one, and 255 in private memory.

- Zero gate passes the spread and state address +0x360 to the original recurrence with both shifts equal to five. It stores the recurrence result's low halfword at +0x356.
- Nonzero gate reads the previous halfword p at +0x356 and derives thresholds `floor(2 × p / 5)` and `floor(4 × p / 5)`. It stores these thresholds at +0x364 and +0x366. The original child interpolates the spread across that interval between ordinates zero and 256. The parent stores the interpolated halfword at +0x358, updates the distinct state at +0x35c through the original recurrence with both shifts equal to four, then overwrites +0x358 with the final result's low halfword.

Both original routes return the recurrence word in r0. The fixtures cover increasing and decreasing input order, ties, zero spread, threshold interiors and the full admitted spread endpoint. The provenance of the runtime gate and calibration input remains outside the replay.

## Original retained-state recurrence

Let x be the input sample, z the signed retained state, and t and s the two shift arguments. On the tested domain, t and s range from one to seven and all intermediate signed values are representable. Let h = 2^(s−1). The comparison is strict. When `z > x × 2^s + h`, let `q = floor((z+h)/2^s)`. Otherwise, let `q = floor((z−h)/2^s)`.

For k = t−s, calculate the next state z′ as follows.

| Shift difference | Updated state |
| --- | --- |
| k = 0 | `z + x − q` |
| k > 0 | `floor((z × 2^k + x + 2^(k−1) − q)/2^k)` |
| k < 0 | `(floor(z/2^(−k)) + x − q) × 2^(−k)` |

The stock routine stores z′ as a word through r1 and returns `floor(z′/2^s)`. The floors reproduce signed arithmetic right shifts. The replay covers every admitted shift pair and independently varies positive, zero and negative state and sample values.

## Original interpolation

For unsigned key x and ascending keys lo < hi, the original child returns a when x ≤ lo and b when x ≥ hi. For a strict interior key it returns `a + floor((x−lo) × (b−a)/(hi−lo))`. The parent supplies a=0 and b=256. The standalone fixtures also vary nondecreasing a and b in the unsigned halfword domain with representable products. The replay checks the original unsigned divider operands and that the clamp routes perform no divider call. Reversed keys, descending ordinates and shifts outside the declared domain remain outside the grade.

Each stock extraction completed 4,020 traced native returns, comprising 1,152 parent, 2,744 recurrence and 124 interpolation cases. The ordered record stores and full private record contents match a separate oracle. The traced runner clears only the stale Thumb ITSTATE cached by Unicorn memory callbacks, as documented in E0657. The verifier independently reruns all 4,020 fixtures without memory hooks or CPSR changes and checks the complete record, original return, result and divider operands again. No call beyond the original numerical children is entered.

## Reproduction

Use Python with Unicorn 2.1.4, Capstone 5.0.7 and the corrected SQLite index. The ILCE-6400 v2.00 ORIL is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both scripts together and run from the repository root with assertions enabled. Membership defaults to `75337506` and `fc8fa8cc`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The twin receipt SHA-256 is `03d2fab30015877f171009752e910653850d3eb5ed0e62fb4ea5be09d994715d`. The fixture and outcome transcript hashes to `82cb0ab461aeb83ec428d9aad1fc1d7992e872fc3101e294bb5e0f9717139908`.

### verify.py

```python
"""Replay the original EC spread reduction and its two numerical children."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
PARENT,UPDATE,INTERP=0x63ba5a28,0x63dbb774,0x63dbb692
GATE,SLOT=0x6441f348,0x645a2758
DIV,WRAPPER=0x635d9b28,0x63dbb684
STACK,RECORD,RETURN=(0x1c000000+4096*i for i in range(3))
SP=STACK+0x800
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE={PARENT:((PARENT,0x63ba5adc),(UPDATE,0x63dbb800),(WRAPPER,0x63dbb6bc),(DIV,0x635d9d7a)),
      UPDATE:((UPDATE,0x63dbb800),),INTERP:((WRAPPER,0x63dbb6bc),(DIV,0x635d9d7a))}
LITERALS=(0x63ba5adc,0x63ba5ae0,SLOT)
MASK=(1<<32)-1


def stock(path):
    data=Path(path).read_bytes()
    assert __debug__ and len(data)==16_674_456 and sha256(data).hexdigest()==SHA
    assert unpack_from("<I",data,SLOT-BASE)==(GATE,)
    return data


def step(x,state,t,s):
    assert 1<=t<=7 and 1<=s<=7
    half=1<<(s-1)
    correction=(state+(half if state>x*(1<<s)+half else -half))//(1<<s)
    k=t-s
    if k==0:
        next_state=state+x-correction
    elif k>0:
        next_state=(state*(1<<k)+x+(1<<(k-1))-correction)//(1<<k)
    else:
        next_state=(state//(1<<-k)+x-correction)*(1<<-k)
    return next_state,next_state//(1<<s)


def interp(x,lo,hi,a,b):
    assert lo<hi and a<=b
    return a if x<=lo else b if x>=hi else a+(x-lo)*(b-a)//(hi-lo)


def model(entry,fixture):
    if entry==UPDATE:
        x,z,t,s=fixture
        value,result=step(x,z,t,s)
        return result,[(RECORD,4,value&MASK)],[]
    if entry==INTERP:
        x,lo,hi,a,b=fixture
        calls=[(DIV,(x-lo)*(b-a),hi-lo)] if lo<x<hi else []
        return interp(*fixture),[],calls
    words,gate,prior,state_zero,state_one=fixture
    low,high=MASK,0
    stores=[(RECORD+0x34c,4,MASK),(RECORD+0x350,4,0)]
    for value in words:
        if value<low:
            low=value
            stores.append((RECORD+0x34c,4,low))
        if value>high:
            high=value
            stores.append((RECORD+0x350,4,high))
    spread=(high-low)&65535
    stores.append((RECORD+0x354,2,spread))
    if gate:
        lo,hi=2*prior//5,4*prior//5
        value=interp(spread,lo,hi,0,256)
        next_state,result=step(value,state_one,4,4)
        stores.extend(((RECORD+0x364,2,lo),(RECORD+0x366,2,hi),(RECORD+0x358,2,value),
                       (RECORD+0x35c,4,next_state&MASK),(RECORD+0x358,2,result&65535)))
        calls=[(DIV,2*prior,5),(DIV,4*prior,5)]
        if lo<spread<hi:
            calls.append((DIV,spread*256-lo*256,hi-lo))
    else:
        next_state,result=step(spread,state_zero,5,5)
        stores.extend(((RECORD+0x360,4,next_state&MASK),(RECORD+0x356,2,result&65535)))
        calls=[]
    return result,stores,calls


def replay(image,entry,fixture,trace=True):
    expected,wanted,calls=model(entry,fixture)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=CODE[entry]
    executable={p for lo,hi in ranges for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}
    pages=executable|({SLOT&~4095} if entry==PARENT else set())
    for page in sorted(pages):
        perms=u.UC_PROT_READ|(u.UC_PROT_EXEC if page in executable else 0)
        vm.mem_map(page,4096,perms)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\x71"*4096)
    vm.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    source=bytearray(b"\x83"*4096)
    if entry!=INTERP:
        vm.mem_map(RECORD,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    if entry==PARENT:
        words,gate,prior,z0,z1=fixture
        vm.mem_map(GATE&~4095,4096,u.UC_PROT_READ)
        vm.mem_write(GATE,bytes((gate,)))
        source[0x328:0x34c]=pack("<9I",*words)
        source[0x356:0x358]=pack("<H",prior)
        source[0x35c:0x364]=pack("<ii",z1,z0)
        args=(RECORD,)
    elif entry==UPDATE:
        x,z,t,s=fixture
        source[:4]=pack("<i",z)
        args=(x,RECORD,t,s)
    else:
        x,lo,hi,a,b=fixture
        vm.mem_write(SP,pack("<I",b))
        args=(x,lo,hi,a)
    if entry!=INTERP:
        vm.mem_write(RECORD,bytes(source))
    seeded=(*args,*[0x52ac0000+i for i in range(len(args),13)])
    for reg,v in zip(REG,seeded):
        vm.reg_write(reg,v&MASK)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    edges,writes=[],[]

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in ranges),hex(pc)
        if pc==DIV:
            edges.append((pc,*(cpu.reg_read(reg) for reg in REG[:2])))

    def mem(cpu,kind,addr,n,value,_):
        # E0657: clear only stale Thumb ITSTATE materialized by data hooks.
        cpsr=cpu.reg_read(arm.UC_ARM_REG_CPSR)
        if cpsr&0x0600fc00:
            cpu.reg_write(arm.UC_ARM_REG_CPSR,cpsr&~0x0600fc00)
        if SP-112<=addr<addr+n<=SP+4:
            return
        if kind==u.UC_MEM_WRITE:
            assert (addr,n) in [(a,w) for a,w,_ in wanted],hex(addr)
            writes.append((addr,n,value&((1<<(8*n))-1)))
        else:
            assert kind==u.UC_MEM_READ
            assert entry==PARENT and (RECORD+0x328<=addr<addr+n<=RECORD+0x368 or
                                      addr in LITERALS or addr==GATE) or entry==UPDATE and (addr,n)==(RECORD,4),hex(addr)

    vm.hook_add(u.UC_HOOK_CODE,code)
    if trace:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    vm.emu_start(entry|1,RETURN,count=1200)
    got=vm.reg_read(REG[0])
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and got==(expected&MASK),(hex(entry),fixture,got,expected)
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(vm.reg_read(reg) for reg in REG[4:12])==seeded[4:12]
    assert edges==calls,(hex(entry),fixture,edges,calls)
    if trace:
        assert writes==wanted,(hex(entry),fixture,writes,wanted)
    assert vm.mem_read(SP-144,32)==vm.mem_read(SP+4,32)==b"\x71"*32
    if entry!=INTERP:
        for addr,width,value in wanted:
            off=addr-RECORD
            source[off:off+width]=value.to_bytes(width,"little")
        assert vm.mem_read(RECORD,4096)==source
    return got,writes,edges


def main(image):
    corpora={
        PARENT:((tuple(base+span*j//8 for j in order),gate,prior,z0,z1)
                for base,span,order,gate,prior,z0,z1 in product(
                    (0,1024),(0,5,11,50,70,100,255,65535),
                    (range(9),tuple(reversed(range(9)))),
                    (0,1,255),(20,100),(0,16400),(-39,0,2048))),
        UPDATE:product((-500,-1,0,1,17,128,4096),(-32768,-259,-1,0,15,16,256,32767),range(1,8),range(1,8)),
        INTERP:((x,l,r,a,b) for (l,r),(a,b) in product(((0,1),(8,16),(30,70),(200,355),(4096,8096)),
                            ((0,256),(17,31),(255,255),(1000,4000)))
                 for x in sorted({0,l,l+1,(l+r)//2,r-1,r,r+1})),
    }
    digest=sha256()
    counts={}
    for entry,fixtures in corpora.items():
        count=0
        for fixture in fixtures:
            result=replay(image,entry,fixture)
            clean=replay(image,entry,fixture,trace=False)
            assert clean[0]==result[0] and clean[2]==result[2]
            digest.update(json.dumps((entry,fixture,result),separators=(",",":")).encode())
            count+=1
        counts[hex(entry)]=count
    print(json.dumps({"image_sha256":SHA,"traced_returns":sum(counts.values()),"untraced_returns":sum(counts.values()),"entries":counts,
                      "transcript_sha256":digest.hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Check exact S9R prologue membership and the original EC call chain."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, GATE, INTERP, PARENT, SHA, SLOT, UPDATE, stock

OWNER=0x63b914e4
ROWS={
    PARENT:(188,((0x63b95958,OWNER),)),
    UPDATE:(210,((0x63ba54c6,0x63ba5278),(0x63ba5618,0x63ba5278),(0x63ba5738,0x63ba5278),
                 (0x63ba5a8c,PARENT),(0x63ba5ad2,PARENT),(0x63ba6c74,0x63ba6418),(0x63ba7c86,0x63ba6418))),
    INTERP:(74,((0x63ba5ac2,PARENT),)),
}


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str

    for va,(_,calls) in ROWS.items():
        for site,_ in calls:
            assert op(site)==("bl",f"#{va:#x}")
    for pc,want in {
        0x63b9454c:("bl","#0x63db5366"), 0x63b93da2:("bl","#0x63db54fe"),
        0x63ba5a2e:("ldr","r3, [pc, #0xac]"),0x63ba5a42:("add","r3, pc"),
        0x63ba5a70:("ldr","r2, [pc, #0x6c]"),0x63ba5a7c:("ldr","r3, [r3, r2]"),
        0x63ba5a7e:("ldrb","r3, [r3]"),0x63ba5a80:("cbnz","r3, #0x63ba5a96"),
        0x63ba5a8a:("mov","r3, r2"),0x63ba5acc:("mov","r3, r2"),
        0x63dbb6ac:("bl","#0x63dbb684"),
    }.items():
        assert op(pc)==want,(hex(pc),op(pc),want)
    table_displacement=unpack_from("<I",image,0x63ba5adc-BASE)[0]
    slot_displacement=unpack_from("<I",image,0x63ba5ae0-BASE)[0]
    assert (0x63ba5a46+table_displacement+slot_displacement)&0xffffffff==SLOT
    assert unpack_from("<I",image,SLOT-BASE)==(GATE,) and image[GATE-BASE]==0

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,calls) in ROWS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(a,b,"bl") for a,b in calls]

    pattern="(^|[^0-9a-f])(0x)?("+"|".join(f"{va:x}" for va in ROWS)+")([^0-9a-f]|$)"
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            data=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,data.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in ROWS
        found=subprocess.run(["git","grep","-ilE",pattern,ref,"--","docs/evidence","docs/map/sources",
                              "docs/avcam-map/shards"],text=True,capture_output=True)
        assert found.returncode==1 and not found.stdout and not found.stderr,(ref,found)
    return {"image_sha256":SHA,"domain":"9R","ec_capture_owner":hex(OWNER),
            "gate_slot":hex(SLOT),"gate_byte":hex(GATE),"packaged_gate":0,
            "rows":{hex(va):[size,[[hex(a),hex(b)] for a,b in calls]] for va,(size,calls) in ROWS.items()},
            "prior_grades":dict.fromkeys(refs,"UNMAPPED")}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["75337506","fc8fa8cc"]),indent=2))
```
