# E2251 — MovieContrastAF five-case numerical direction selection

Three original `Camera::LC::MovieContrastAF` class tables identify the exact Thumb methods. Each table carries a distinct `CDirMode_wob_…_t` RTTI name and an original first method slot. The corrected 58,144-row index assigns each start to S9R, with no incoming direct BL. All 17 indexed direct calls in each method resolve to three original observation getters. The replay directly enters the table-authenticated method with stable prepared records.

| Suffix | Entry | Indexed bytes | Stock slot | Measurement / sign word offsets |
| --- | --- | ---: | --- | --- |
| `fh` | `0x637d5e2c` | 220 | `0x644fb950` | +0x04 / +0x68 |
| `fa` | `0x637d5f08` | 244 | `0x644fb830` | +0xd4 / +0x138 |
| `fl` | `0x637d5ffc` | 268 | `0x644fb8d0` | +0x1a4 / +0x208 |

The original getters yield observation bases A, B and C at `0x641f6074`, `0x641f630c` and `0x641f65a4`. Treat both words in each observation as signed 32-bit values. Define T(v) as signed arithmetic right shift by 2 of the low 32 bits of 5×v. Define crossing from u to v as (u≤0 and v>0) or (u≥0 and v<0). The native method chooses the first matching case:

| Code | Condition | Selected observation |
| --- | --- | --- |
| 1 | Measurement A < T(measurement B) | A |
| 2 | Sign word crosses from A to B | B |
| 3 | Measurement B < T(measurement C) | B |
| 4 | Sign word crosses from B to C | C |
| 5 | No earlier case matched | A |

Both comparisons are signed and strict. A sign word of zero is distinct from either polarity. The method writes zero and then the chosen code as two ordered halfword writes at +0x230 of the state record selected by the original slot at `0x645abdcc`. It returns 0 for a positive selected sign word or 1 for a negative selected sign word. A selected zero returns the incoming r1 word unchanged. For example, a value of 429,496,730 wraps 5×v into a negative signed word before the shift, giving T(v) = −536,870,912.

The independent oracle crosses both threshold edges with the full five-value sign matrix and two fallback words. It checks actual measurement read order, the final sign source, both exact stores, preserved observation and state canaries, stack bounds and restored callee-saved registers. The verified result describes local software words and selection only. The original production of the measurement records and any physical focus behavior remain outside this replay. All three previously UNMAPPED exact methods qualify for SPEC_READY for the stable-record local contract, without additional credit for shared getters or earlier direction methods.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected stock SQLite index. Both separately extracted ILCE-6400 v2.00 ORIL files have 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Membership defaults to merged `95a044f7`. Both images also pass with explicit refs `95a044f7 db04b76f` after the index.

Each stock extraction reproduces 61,500 native returns, 20,500 per method. The five code counts per method are 3,500, 8,160, 3,380, 3,024 and 2,436 in order, with 6,252 total zero-sign fallbacks. Matching receipt SHA-256 is `eefb605a53988a7c40f31319cd16bf044fd2558abc34cacad67cd0a5db9631f8`.

### verify.py

```python
"""Verify the three typed MovieContrastAF numerical direction methods."""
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
METHODS=((0x637d5e2c,220,0x644fb950,0x645317f8,"fh",4,0x68,0x637d5efe),
         (0x637d5f08,244,0x644fb830,0x645317ec,"fa",0xd4,0x138,0x637d5ff4),
         (0x637d5ffc,268,0x644fb8d0,0x645317e0,"fl",0x1a4,0x208,0x637d60e8))
GETTERS=(0x637da7fc,0x637da808,0x637da818)
OBS=(0x641f6074,0x641f630c,0x641f65a4)
SLOT,STATE=0x645abdcc,0x640c4b88
STORE=STATE+0x230
PRIVATE,STACK,END=0x21b00000,0x21b01000,0x21b02000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
M=0xffffffff
CODE=tuple((m[0],m[-1]) for m in METHODS)+tuple(
    zip(GETTERS,(0x637da802,0x637da812,0x637da822)))


def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def word(image,va):
    return unpack_from("<I",image,va-BASE)[0]


def threshold(value):
    product=5*value&M
    signed=product-2**32 if product&2**31 else product
    return signed//4


def crossing(old,new):
    return new>0 and old<=0 or new<0 and old>=0


def oracle(magnitudes,signs,fallback):
    a,b,c=magnitudes
    if a<threshold(b):
        stage,lane=1,0
    elif crossing(signs[0],signs[1]):
        stage,lane=2,1
    elif b<threshold(c):
        stage,lane=3,1
    elif crossing(signs[1],signs[2]):
        stage,lane=4,2
    else:
        stage,lane=5,0
    s=signs[lane]
    return stage,lane,fallback if s==0 else int(s<0)


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    rx={p for lo,hi in CODE for p in range(lo&~4095,((hi-1)&~4095)+4096,4096)}
    for page in rx|{a&~4095 for a in (*OBS,SLOT,STATE,*(m[2] for m in METHODS))}:
        mode=u.UC_PROT_READ|(u.UC_PROT_EXEC if page in rx else 0)
        if page==STATE&~4095:
            mode|=u.UC_PROT_WRITE
        vm.mem_map(page,4096,mode)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(PRIVATE,4096,u.UC_PROT_READ)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    reads,writes=[],[]

    def execute(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)

    def touch(cpu,kind,va,size,value,_):
        if SP-24<=va<va+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert va==STORE and size==2
            writes.append(value&65535)
        elif OBS[0]<=va<OBS[-1]+0x298:
            reads.append((va,size))

    vm.hook_add(u.UC_HOOK_CODE,execute)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,touch)
    assert word(image,SLOT)==STATE
    base=OBS[0]&~4095
    state_base=STATE&~4095
    state=bytearray((i*11+0x35)&255 for i in range(4096))
    stack=bytes([0x9e])*4096
    measurements={(0,0,0),(1,0,0),(-1,0,0),(0,1,0),(0,-1,0)}
    for b in (-2**31,-2**30,-858993460,-858993459,-9,-1,0,1,3,9,429496729,429496730,2**30,2**31-1):
        t=threshold(b)
        for delta in (-1,0,1):
            measurements.add((t+delta,b,0))
            measurements.add((threshold(t+delta)+1,t+delta,b))
    observation_template=bytes((i*29+0x67)&255 for i in range(4096))
    counts=Counter()
    digest=sha256()
    for row in METHODS:
        entry,_,table,_,_,mo,so,_=row
        assert word(image,table)==entry|1
        vm.mem_write(PRIVATE,pack("<I",table))
        admitted_reads={(x+offset,4) for x in OBS for offset in (mo,so)}
        own=Counter()
        for magnitudes,signs,fallback in product(sorted(measurements),
                product((-2147483648,-1,0,1,2147483647),repeat=3),(0,0x12345678)):
            obs=bytearray(observation_template)
            for i,address in enumerate(OBS):
                pack_into("<i",obs,address+mo-base,magnitudes[i])
                pack_into("<i",obs,address+so-base,signs[i])
            vm.mem_write(base,bytes(obs))
            vm.mem_write(state_base,bytes(state))
            vm.mem_write(STACK,stack)
            vm.reg_write(R[0],PRIVATE)
            vm.reg_write(R[1],fallback)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,END|1)
            for i,r in enumerate(R[4:12],4):
                vm.reg_write(r,0x73650000+i)
            reads.clear()
            writes.clear()
            vm.emu_start(entry|1,END,count=220)
            stage,lane,result=oracle(magnitudes,signs,fallback)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert vm.reg_read(R[0])==result and writes==[0,stage],(row,magnitudes,signs,result,writes)
            assert reads[:3]==[(OBS[i]+mo,4) for i in (1,2,0)]
            assert reads[-1]==(OBS[lane]+so,4)
            assert set(reads)<=admitted_reads
            assert [vm.reg_read(r) for r in R[4:12]]==[0x73650000+i for i in range(4,12)]
            assert vm.mem_read(base,4096)==obs
            expected=bytearray(state)
            pack_into("<H",expected,STORE-state_base,stage)
            assert vm.mem_read(state_base,4096)==expected
            assert vm.mem_read(STACK,0x800-24)==stack[:0x800-24]
            assert vm.mem_read(SP,0x800)==stack[0x800:]
            own[str(stage)]+=1
            counts["fallback_returns"]+=signs[lane]==0
            digest.update(pack("<I6i3I",entry,*magnitudes,*signs,fallback,stage,result))
        assert set(own)==set("12345")
        counts[hex(entry)]=dict(sorted(own.items()))
    return dict(image_sha256=SHA,cases=3*len(measurements)*125*2,
                stages=dict(counts),transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Authenticate typed _t methods, fixed getter records and corrected S9R entries."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,GETTERS,METHODS,OBS,SHA,SLOT,STATE,stock,word


def check(image,index,refs):
    assert word(image,SLOT)==STATE
    for origin,pool,offset,target in zip(
            (0x637da802,0x637da80e,0x637da81e),(0x637da804,0x637da814,0x637da824),
            (0,0x298,0x530),OBS):
        assert (origin+word(image,pool)+offset)&0xffffffff==target
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert len(sig["functions"])==58144 and sig["meta"]["image_sha256"]==SHA
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size,table,typeinfo,suffix,measurement,slope,end in METHODS:
            assert (word(image,table-8),word(image,table-4),word(image,table))==(0,typeinfo,va|1)
            name=word(image,typeinfo+4)
            expected=f"N6Camera2LC15MovieContrastAF17CDirMode_wob_{suffix}_tE\0".encode("ascii")
            assert image[name-BASE:name-BASE+len(expected)]==expected
            assert (va+0x0c+word(image,end+(2 if suffix=="fh" else 0))+
                    word(image,end+(6 if suffix=="fh" else 4)))&0xffffffff==SLOT
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select site_va from call_edge where callee_va=?",(va,)).fetchall()==[]
            edges=db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",
                             (va,)).fetchall()
            assert len(edges)==17 and {target for _,target,_ in edges}==set(GETTERS)
            for site,target,kind in edges:
                ins,=dc.disasm(image[site-BASE:site-BASE+4],site,1)
                assert (ins.mnemonic,ins.op_str,kind)==("bl",f"#{target:#x}","bl")
            body=tuple(dc.disasm(image[va-BASE:end-BASE],va))
            for address in (measurement,slope):
                text=f"[r0, #{address:#x}]" if address>9 else f"[r0, #{address}]"
                assert any(op.mnemonic.startswith("ldr") and text in op.op_str for op in body)
            assert sum(op.mnemonic=="strh.w" and "#0x230" in op.op_str for op in body)==3
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            text=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            exact={row[0] for row in METHODS}
            assert all(int(str(json.loads(line)["va"]),0) not in exact for line in text.splitlines())
        pattern="|".join(f"{m[0]:x}" for m in METHODS)
        hit=subprocess.run(["git","grep","-ilE",pattern,ref,"--","docs/evidence",
                            "docs/map/sources","docs/avcam-map"],capture_output=True)
        assert hit.returncode==1 and not hit.stdout and not hit.stderr
    print(json.dumps(dict(image=SHA,shard="S9R",entries=[hex(m[0]) for m in METHODS],refs=refs)))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("95a044f7",))
```
