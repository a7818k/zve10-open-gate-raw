# E2210 — Original MovieContrastAF comparator flags

The packaged C++ class table at `0x644fbb40` contains the odd Thumb address `0x637d8f29`. Its original RTTI at `0x645318ac` names `Camera::LC::MovieContrastAF::CComparatorS`. The corrected index gives this method one exact 236-byte S9R row. It has no indexed direct BL. The verifier directly enters the original table-resolved address with an aligned private receiver and observation record. It does not infer a dynamic caller. The neighboring counterpart at `0x63ceb414` lacks an exact index start and receives no credit.

The original first writes byte +0x28e for the unsigned comparison `word(+0x50) > word(+0x4c)`. It reads that saved byte and writes +0x28f with its logical OR with `word(+0x120) > word(+0x11c)`. The second pair is skipped when +0x28e is already one. It next compares the unsigned low word of `word(+0x1f4) − word(+0x1fc)` with `word(+0x1f0) >> 2`.

When that difference is at or below the quarter threshold, it writes +0x290 and takes its native return. Above the quarter threshold, an original slot selects the private gate record. The same local return applies when the byte at gate +0x5e and halfword at +0x60 are both nonzero. Otherwise the original calls `0x63cebd7c` with 20. The helper reads three flag/halfword threshold pairs through the stock pure getter. It tests them in original order, bypasses any disabled pair and returns one on the first enabled threshold greater than 20. A true helper result returns through the same third-flag path. In all these complete returns the third flag is the logical OR of +0x28f and `word(+0x1f4) > word(+0x1ec)`. The last two word reads are skipped when +0x28f is already one.

All three helper priority positions execute natively. If the original helper returns zero, the verifier stops at `0x637d8f86` before the next call. At that point the first two flags are written and +0x290 retains its incoming value. The remainder of that route is not part of this evidence. Ordinary equal comparisons, below/above thresholds, a computed unsigned wrapping difference, gate states and exact byte-store order are checked. Stock pointer slots resolve to private emulated records. Threshold and observation inputs are prepared; no source beyond the named local software chain or physical autofocus effect is inferred.

The result supports UNMAPPED → LOCATED for the exact parent only. The indexed threshold helper and getter receive no grade here.

## Reproduction

Use Python with assertions enabled, Capstone, Unicorn and the corrected 58,144-row SQLite index. Both ILCE-6400 v2.00 stock extracts have 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the scripts together and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Both extractions reproduce 1,188 complete original returns and 162 bounded call stops. The verifier checks exact ordered reads and writes, frame size, native return registers where applicable, and the complete observation page and stack canaries. The receipt SHA-256 is `afd29f86e6835caa6b89077be07adbd8c15eb05f9c7e9a4a8645edc50a66d69e`. Membership defaults to merged `75337506`. Both extractions also pass with explicit `75337506 50418a46` after the index.

### verify.py

```python
"""Check original MovieContrastAF comparator S on private contrast records."""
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
ENTRY,HELPER,GETTER,OPEN=0x637d8f28,0x63cebd7c,0x637da7fc,0x637d8f86
TABLE,SLOT,GATE,THRESHOLDS=0x644fbb40,0x645ab5c0,0x640c4a20,0x641f6074
SELF,OBS,STACK,RETURN=range(0x19000000,0x19400000,0x100000)
SP=STACK+0x800
CODE=((ENTRY,OPEN),(0x637d8fa2,0x637d8fc0),(HELPER,0x63cebdda),(GETTER,GETTER+6))
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
FLAGS=(0x28e,0x28f,0x290)


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code={lo&~4095 for lo,_ in CODE}
    data={TABLE&~4095,SLOT&~4095,GATE&~4095,THRESHOLDS&~4095}
    for page in code|data:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in code else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for addr,perms in ((SELF,1),(OBS,3),(STACK,3)):
        vm.mem_map(addr,4096,perms)
    method=unpack_from("<I",image,TABLE-BASE)[0]
    assert method==ENTRY|1
    vm.mem_write(SELF,pack("<I",TABLE))
    calls,reads,writes=[],[],[]
    def instr(cpu,pc,size,_):
        if pc==OPEN:
            cpu.emu_stop()
            return
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc==HELPER:
            calls.append(cpu.reg_read(R[0]))
    def memory(cpu,kind,addr,size,value,_):
        if SP-24<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert addr-OBS in FLAGS and size==1
            writes.append((addr-OBS,value))
            return
        assert kind==u.UC_MEM_READ
        reads.append((addr,size))
    vm.hook_add(u.UC_HOOK_CODE,instr)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    seed=tuple(0xe0130000+i for i in range(13))
    digest=sha256()
    counts=Counter()
    for (a,b),(sa,sb),values,(gate_enable,gate_value),threshold_modes in product(
            ((24,25),(25,25),(26,25)),((124,125),(125,125),(126,125)),
            ((100,125,100,100),(100,125,101,124),(100,125,99,125),(100,99,100,100),
             (0x80000000,0x80000001,20,0x80000001)),
            ((0,0),(0,4),(1,0),(1,4),(255,0xffff)),
            ((0,0,0),(1,0,0),(2,1,0),(2,2,1),(2,2,2),(1,1,1))):
        prev,cur,sub,floor=values
        info=bytearray(b"\x86"*4096)
        for off,val in ((0x50,a),(0x4c,b),(0x120,sa),(0x11c,sb),
                        (0x1f0,prev),(0x1f4,cur),(0x1fc,sub),(0x1ec,floor)):
            pack_into("<I",info,off,val)
        first=int(a>b)
        second=int(first or sa>sb)
        ordered=[(0x28e,first),(0x28f,second)]
        gate=bytearray(vm.mem_read(GATE&~4095,4096))
        gate[GATE%4096+0x5e]=gate_enable
        pack_into("<H",gate,GATE%4096+0x60,gate_value)
        vm.mem_write(GATE&~4095,bytes(gate))
        threshold=bytearray(vm.mem_read(THRESHOLDS&~4095,4096))
        decision=[]
        for field,mode in zip((0x7a,0x14a,0x21a),threshold_modes,strict=True):
            threshold[THRESHOLDS%4096+field+4]=int(mode!=0)
            pack_into("<H",threshold,THRESHOLDS%4096+field,21 if mode==1 else 20)
            decision.append(mode==1)
        vm.mem_write(THRESHOLDS&~4095,bytes(threshold))
        delta=(cur-sub)&0xffffffff
        expected_calls=[]
        target,end=SELF,RETURN
        route="base"
        read=[(OBS+0x50,4),(OBS+0x4c,4),(0x637d8fc0,4),(OBS+0x28e,1)]
        if not first:
            read.extend(((OBS+0x120,4),(OBS+0x11c,4)))
        read.extend(((OBS+0x1f4,4),(OBS+0x1fc,4),(OBS+0x1f0,4)))
        if delta>prev//4:
            read.extend(((0x637d8fc4,4),(SLOT,4),(GATE+0x5e,1)))
            if gate_enable:
                read.append((GATE+0x60,2))
            if gate_enable and gate_value:
                route="gated"
            else:
                expected_calls=[20]
                for field,mode in zip((0x7a,0x14a,0x21a),threshold_modes,strict=True):
                    read.extend(((0x637da804,4),(THRESHOLDS+field+4,1)))
                    if mode:
                        read.extend(((0x637da804,4),(THRESHOLDS+field,2)))
                    if mode==1:
                        break
                if any(decision):
                    target=1
                    route=f"helper_{decision.index(True)+1}"
                else:
                    target,end=0,OPEN
                    route="open"
        if end==RETURN:
            read.append((OBS+0x28f,1))
            if not second:
                read.extend(((OBS+0x1f4,4),(OBS+0x1ec,4)))
            ordered.append((0x290,int(second or cur>floor)))
        vm.mem_write(OBS,bytes(info))
        vm.mem_write(STACK,b"\x63"*4096)
        for reg,val in zip(R,seed,strict=True):
            vm.reg_write(reg,val)
        vm.reg_write(R[0],SELF)
        vm.reg_write(R[1],OBS)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        calls.clear(); reads.clear(); writes.clear()
        vm.emu_start(method,RETURN,count=400)
        assert (vm.reg_read(arm.UC_ARM_REG_PC),vm.reg_read(R[0]))==(end,target)
        assert calls==expected_calls and reads==read and writes==ordered,(route,reads,read,writes,ordered)
        for off,val in ordered:
            info[off]=val
        assert bytes(vm.mem_read(OBS,4096))==info
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-(16 if end==OPEN else 0)
        if end==RETURN:
            assert tuple(vm.reg_read(reg) for reg in R[4:12])==seed[4:12]
        assert bytes(vm.mem_read(STACK,0x7e8))==b"\x63"*0x7e8
        assert bytes(vm.mem_read(SP,0x800))==b"\x63"*0x800
        counts[route]+=1
        digest.update(repr((a,b,sa,sb,values,gate_enable,gate_value,threshold_modes,reads,writes,end,target)).encode())
    assert set(counts)=={"base","gated","helper_1","helper_2","helper_3","open"},counts
    return dict(image_sha256=SHA,cases=dict(counts),digest=digest.hexdigest())


if __name__=="__main__":
    assert __debug__
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True,indent=2))
```

### membership.py

```python
"""Authenticate the original named comparator table, flags and exact index owner."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,ENTRY,GATE,GETTER,HELPER,OPEN,SHA,SLOT,TABLE,THRESHOLDS,stock


def main(path,index,*refs):
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str
    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]
    header,ti,name=TABLE-8,0x645318ac,0x63efb21f
    assert (word(header),word(header+4),word(TABLE),word(ti+4))==(0,ti,ENTRY|1,name)
    text=b"N6Camera2LC15MovieContrastAF12CComparatorSE\0"
    assert image[name-BASE:name-BASE+len(text)]==text
    assert 0x637d8f38+word(0x637d8fc0)+word(0x637d8fc4)==SLOT and word(SLOT)==GATE
    assert GETTER+6+word(0x637da804)==THRESHOLDS
    for va,want in {
        0x637d8f3e:("strb.w","r3, [r5, #0x28e]"),
        0x637d8f5a:("strb.w","r3, [r5, #0x28f]"),
        0x637d8f68:("cmp.w","r3, r2, lsr #2"),
        0x637d8f72:("ldrb.w","r2, [r3, #0x5e]"),
        0x637d8f78:("ldrh.w","r3, [r3, #0x60]"),
        0x637d8f80:("bl",f"#{HELPER:#x}"),
        0x637d8fb0:("strb.w","r3, [r5, #0x290]"),
        HELPER+4:("bl",f"#{GETTER:#x}"),
        OPEN:("bl","#0x637da874"),
    }.items():
        assert op(va)==want,(hex(va),op(va),want)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (236,"code","prologue")]
        assert db.execute("SELECT va FROM function WHERE va=?",(0x63ceb414,)).fetchall()==[]
        assert db.execute("SELECT site_va FROM call_edge WHERE callee_va=?",(ENTRY,)).fetchall()==[]
        assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(0x637d8f80,)).fetchall()==[
            (ENTRY,HELPER,"bl")]
    refs=refs or ("75337506",)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0)!=ENTRY for row in map(json.loads,raw.splitlines()))
        hit=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence","docs/avcam-map/shards",
                            "docs/map/sources"],capture_output=True,text=True)
        assert hit.returncode==1 and not hit.stderr and not hit.stdout
    print(json.dumps(dict(image=SHA,shard="S9R",entry=hex(ENTRY),size=236,table=hex(TABLE),refs=refs)))


if __name__=="__main__":
    assert __debug__
    main(*sys.argv[1:])
```
