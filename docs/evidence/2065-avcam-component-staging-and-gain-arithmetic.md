# E2065 — Component-record transfers and fixed-point gain

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Exact S9R entry | Indexed bytes | Original incoming calls |
| --- | ---: | --- |
| `0x63d91fb6` | 70 | `0x63ae84ce` in `0x63ae84a8`, `0x63ae853e` in `0x63ae850a` |
| `0x63d91d9e` | 56 | `0x63ae5ee8` in `0x63ae5e84`, `0x63ae5f64` in `0x63ae5f28` |
| `0x63ae5e84` | 164 | `0x63ae84c6` in `0x63ae84a8` |

Stock table slots `0x64560a8c` and `0x64560a90` contain Thumb pointers to `0x63d8f5f6` and `0x63d8f5a2`. Their original BL sites `0x63d8f60a` and `0x63d8f5b2` both invoke `0x63ae84a8`, the common caller of the transfer and staging routines. These exact edges establish the original table-call context. The wrappers and their immediate common caller have no indexed stock source-name cross-reference. No named CC or YC owner, display meaning, or downstream pixel effect is established. The separately documented E2004 matrix contract does not label this caller. The common caller and its alternate branches receive no grade here.

## Halfword fan-out at 0x63d91fb6

r0 points to a record whose first word addresses a source record. r1 points to a record with destination pointers A, B and D at +0x10, +0x14 and +0x24. The first unsigned value comes from source +0x114. The routine writes it to A+6 and A+8, then stores that value shifted left 16 into the four consecutive words of B. It writes the original halfword at B+0x10. Next it takes the unsigned value at source +0x122, stores it at A+0xa and writes that second value shifted left 16 to the four words of D. The original shared word-store helper executes eight times. The final r0 is the D pointer. The 64 cases include value equality, independent values, zero, top-bit values and 65535.

## Scalar gain at 0x63d91d9e

With r0 in the unsigned halfword domain and r1 pointing to the source record, read its unsigned factor byte at +0x17d. Native return is `(r0 × factor + 128) // 256`. The original multiply, rounded unsigned division and upper limiter execute on every case. This input domain yields at most 65279, so the limiter at 65535 cannot bind. The 2,816 cases cross every factor byte with eleven input levels, including unsigned extrema and values that expose the half-up boundary. No non-stack write occurs.

## Gated record staging at 0x63ae5e84

r0 supplies the same first-word source pointer. r1 points to a record with separate destinations F and D at +0x20 and +0x24. First write sixteen consecutive halfwords of source +0x114 from D+0x3c through +0x5a. Two packaged pointer slots `0x645a3cb4` and `0x645a5c48` resolve to records `0x643349b8` and `0x64338060`. The replay stages the tested bytes inside private copies.

The first record's byte 0 supplies bit 0. The second record supplies bit 6 of byte +1 and bit 3 of byte +5. The enable value is one when bit 3 is set and the pair of other bits are not both set. The +1 byte is read only when bit 0 is set. The +5 byte is skipped when the pair are both set. Store enable to F+0, run the original scalar helper using the second record's u16 at +0x236 and source +0x17d, then store the computed halfword at D+0x60. Store enable to F+1. Enabled execution puts the second record's +0x232 halfword and the computed gain at D+0x5c/+0x5e. Otherwise both destinations receive zero. Finally copy source byte +0x153 to D+0x62 and return the scalar gain in r0. The 32 cases cross all eight bit combinations with independent numerical records.

All admitted records and writable outputs are aligned, disjoint and private, with sufficient storage for the listed fields. The verifier checks the original instructions and exact ordered reads and stores, verifies the supplied record bytes after execution, and checks native r0, SP and r4–r11. The three complete local numerical contracts support SPEC_READY. Shared helper rows and the alternate parent receive no additional credit.

## Reproduction

Place both scripts under `PACKET` and run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index.

```sh
python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out "$INDEX_DIR"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$INDEX_DIR/avcam_map.sqlite"
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
```

Both stock extractions reproduced 2,912 native returns, 4,256 ordered non-stack reads and 1,472 ordered stores. The twin receipt SHA-256 is `78226627867236b33a6ca98eb8a13a90536023219d3193aaea3a84ffe076fe70`. Membership uses public merged baseline `14eada64` by default and also passed with `6796f96d`. The three exact addresses had no previous credit at those revisions.

### verify.py

```python
"""Replay three stock color component routines on private records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FAN,GAIN,STAGE=0x63d91fb6,0x63d91d9e,0x63ae5e84
CFG0,CFG1=0x643349b8,0x64338060
GOT0,GOT1=0x645a3cb4,0x645a5c48
SRC,VAL,OUT,A,B,FLAGS,D,STACK,RET=(0x1f500000+i*4096 for i in range(9))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
GAIN_CODE=((GAIN,0x63d91dbc),(0x63d90262,0x63d90270),(0x63d8e614,0x63d8e61c),
           (0x635d9b28,0x635d9b3e),(0x635d9d64,0x635d9d7a))
RANGES={FAN:((FAN,0x63d91ffc),(0x63d9084a,0x63d90852)),GAIN:GAIN_CODE,
        STAGE:((STAGE,0x63ae5f1a),(0x63d8dcce,0x63d8dcd6),*GAIN_CODE)}


def stock(path):
    blob=Path(path).read_bytes()
    assert __debug__ and len(blob)==16_674_456 and sha256(blob).hexdigest()==SHA
    return blob


def oracle(gain,factor):
    return (gain*factor+128)//256


def run(image,entry,args,fixtures,reads,writes,result):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code={a&~4095 for a,_ in RANGES[entry]}
    extra={p&~4095 for p in (CFG0,CFG1,GOT0,GOT1)} if entry==STAGE else set()
    for p in sorted(code|extra):
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in code else 0))
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in fixtures:
        if p&~4095 not in extra:
            vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if p in (A,B,FLAGS,D) else 0))
    for p,data in fixtures.items():
        vm.mem_write(p,data)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,args[i] if i<len(args) else 0x66110000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    observed_reads,observed_writes=[],[]

    def code_hook(cpu,pc,n,_):
        assert any(a<=pc<pc+n<=b for a,b in RANGES[entry]),hex(pc)

    def memory(cpu,kind,a,n,value,_):
        if SP-96<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            observed_reads.append((a,n))
        else:
            observed_writes.append((a,n,value&((1<<(n*8))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code_hook)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=1000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in REG[4:]]==[0x66110000+i for i in range(4,12)]
    assert vm.reg_read(REG[0])==result
    assert observed_reads==reads,(observed_reads,reads)
    assert observed_writes==writes,(observed_writes,writes)
    for p,data in fixtures.items():
        expected=bytearray(data)
        for a,n,v in writes:
            if p<=a<a+n<=p+len(data):
                expected[a-p:a-p+n]=v.to_bytes(n,"little")
        assert vm.mem_read(p,len(data))==expected
    return [entry,args,result,reads,writes]


def values(level,alternate,factor,byte):
    raw=bytearray(b"\xa7"*0x190)
    for offset,n,v in ((0x114,2,level),(0x122,2,alternate),(0x17d,1,factor),(0x153,1,byte)):
        raw[offset:offset+n]=v.to_bytes(n,"little")
    return bytes(raw)


def records(level,alternate,factor,byte):
    dst=bytearray(b"\xa7"*0x30)
    for offset,ptr in ((0x10,A),(0x14,B),(0x20,FLAGS),(0x24,D)):
        pack_into("<I",dst,offset,ptr)
    return {SRC:pack("<I",VAL),VAL:values(level,alternate,factor,byte),OUT:bytes(dst),
            A:b"\xcd"*0x80,B:b"\xd9"*0x80,FLAGS:b"\xce"*0x80,D:b"\xd7"*0x80}


def fan(image,level,alternate):
    reads=[(SRC,4),(VAL+0x114,2),(OUT+0x10,4),*[(OUT+0x14,4)]*5,
           (SRC,4),(VAL+0x122,2),(OUT+0x10,4),*[(OUT+0x24,4)]*4]
    writes=[(A+6,2,level),(A+8,2,level),*((B+4*i,4,level<<16) for i in range(4)),
            (B+0x10,2,level),(A+0xa,2,alternate),*((D+4*i,4,alternate<<16) for i in range(4))]
    return [level,alternate,*run(image,FAN,[SRC,OUT],records(level,alternate,0,0),reads,writes,D)]


def gain(image,level,factor):
    return [level,factor,*run(image,GAIN,[level,VAL],{VAL:values(0,0,factor,0)},[(VAL+0x17d,1)],[],oracle(level,factor))]


def stage(image,level,factor,raw_gain,fallback,bit0,bit6,bit3,byte):
    fixtures=records(level,0,factor,byte)
    cfg=bytearray(b"\xa7"*0x240)
    cfg[1]=0x23|(bit6<<6)
    cfg[5]=0x52|(bit3<<3)
    pack_into("<HH",cfg,0x232,fallback,0xa216)
    pack_into("<H",cfg,0x236,raw_gain)
    fixtures[CFG0]=bytes([0x92|bit0])
    fixtures[CFG1]=bytes(cfg)
    on=int(bool(bit3 and not (bit0 and bit6)))
    g=oracle(raw_gain,factor)
    reads=[(SRC,4),(OUT+0x24,4),(OUT+0x20,4),(VAL+0x153,1),(VAL+0x114,2),
           (0x63ae5f1c,4),(0x63ae5f20,4),(GOT0,4),(CFG0,1),(0x63ae5f24,4),(GOT1,4)]
    if bit0:
        reads.append((CFG1+1,1))
    if not (bit0 and bit6):
        reads.append((CFG1+5,1))
    reads.extend(((CFG1+0x236,2),(VAL+0x17d,1)))
    if on:
        reads.extend(((CFG1+0x232,2),(D+0x60,2)))
    writes=[*((D+0x3c+2*i,2,level) for i in range(16)),(FLAGS,1,on),(D+0x60,2,g),
            (FLAGS+1,1,on),(D+0x5c,2,fallback if on else 0),(D+0x5e,2,g if on else 0),(D+0x62,1,byte)]
    return [level,factor,raw_gain,fallback,bit0,bit6,bit3,byte,*run(image,STAGE,[SRC,OUT],fixtures,reads,writes,g)]


def verify(image):
    assert unpack_from("<I",image,GOT0-BASE)==(CFG0,)
    assert unpack_from("<I",image,GOT1-BASE)==(CFG1,)
    f=[fan(image,x,y) for x,y in product((0,1,127,128,255,256,32768,65535),repeat=2)]
    g=[gain(image,x,y) for x,y in product((0,1,2,127,128,129,255,256,257,32768,65535),range(256))]
    s=[stage(image,level,factor,raw,fallback,b0,b6,b3,byte)
       for (b0,b6,b3),(level,factor,raw,fallback,byte) in product(product((0,1),repeat=3),
           ((0,0,65535,0,0),(1,127,1,19,1),(32768,128,1,65535,128),(65535,255,65535,35679,255)))]
    rows=f+g+s
    return {"image_sha256":SHA,"fanout_returns":len(f),"gain_returns":len(g),"staging_returns":len(s),
            "reads":sum(len(r[-2]) for r in rows),"stores":sum(len(r[-1]) for r in rows),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check exact S9R color-component rows and direct source edges."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CFG0, CFG1, FAN, GAIN, GOT0, GOT1, SHA, STAGE, stock

ENTRIES={
    FAN:(70,((0x63ae84ce,0x63ae84a8),(0x63ae853e,0x63ae850a))),
    GAIN:(56,((0x63ae5ee8,STAGE),(0x63ae5f64,0x63ae5f28))),
    STAGE:(164,((0x63ae84c6,0x63ae84a8),)),
}
OUTGOING=((0x63d91fd2,0x63d9084a),(0x63d91ff2,0x63d9084a),(0x63d91daa,0x63d90262),
          (0x63d91db4,0x63d8e614),(0x63d9026a,0x635d9b28),(0x63ae5eb2,0x63d8dcce),
          (0x63ae5ec2,0x63d8dcce),(0x63ae5ece,0x63d8dcce))


def verify(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        op=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return op.mnemonic,op.op_str
    def word(va):
        return unpack_from("<I",image,va-BASE)[0]
    assert word(0x64560a8c)==0x63d8f5f7 and word(0x64560a90)==0x63d8f5a3
    anchor=(word(0x63ae5f1c)+0x63ae5ea2)&0xffffffff
    assert insn(0x63ae5e9e)==("add","r5, pc")
    assert (anchor+word(0x63ae5f20))&0xffffffff==GOT0 and word(GOT0)==CFG0
    assert (anchor+word(0x63ae5f24))&0xffffffff==GOT1 and word(GOT1)==CFG1
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for entry,(size,edges) in ENTRIES.items():
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[
                (size,"code","prologue")]
            assert tuple(db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? AND kind='bl' ORDER BY site_va",
                                    (entry,)))==edges
            for site,_ in edges:
                assert insn(site)==("bl",f"#{entry:#x}")
        for site,target in (*OUTGOING,(0x63d8f5b2,0x63ae84a8),(0x63d8f60a,0x63ae84a8)):
            assert insn(site)==("bl",f"#{target:#x}")
    for ref in refs:
        for entry in ENTRIES:
            result=subprocess.run(["git","grep","-il",f"{entry:x}",ref,"--","docs"],capture_output=True,text=True)
            assert result.returncode==1,result.stdout
    return {"image_sha256":SHA,"shard":"9R","entries":[hex(a) for a in ENTRIES],"refs":refs}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
