# E2213 — Complete local MovieContrastAF comparator

E2210 locates the original 236-byte S9R method `0x637d8f28` through the packaged `Camera::LC::MovieContrastAF::CComparatorS` table at `0x644fbb40`. Its replay stopped at `0x637d8f86` after the original three-threshold helper returned zero. This study closes the remaining local branch through original native returns. It enters the named table-resolved method directly on prepared private records.

The existing local arithmetic first stores flags +0x28e and +0x28f from the two unsigned comparisons and their short circuit. It computes the unsigned low word of `word(+0x1f4) − word(+0x1fc)` and compares it with `word(+0x1f0) >> 2`. At or below the threshold, it takes the final comparison. Above the threshold, the original gate and three threshold decisions from E2210 can also select the same final comparison. On those paths the third flag is the logical OR of +0x28f and `word(+0x1f4) > word(+0x1ec)`. The two latter word reads occur only if +0x28f is zero.

With the three-threshold helper returning zero, the original code at `0x637d8f86` calls `0x637da874`. The PC-relative getter returns the stock-record address `0x641f6028`. The stock helper at `0x63ceaa6c` adds 0x32 and tail-branches to `0x63cebe64`, which reads the unsigned halfword and returns one for any nonzero value. Both helpers execute unchanged. A nonzero halfword selects the final comparison immediately, leaving one in r0. A zero halfword causes a separate signed byte read at +0xc8 of the original record referenced by slot `0x645a56c8` (stock base `0x64429c48`). A negative value selects the final comparison and retains zero in r0. A nonnegative value skips that comparison and clears +0x290 directly, also returning with zero in r0. The earlier base and gated returns preserve the incoming receiver in r0. A true threshold-helper result returns with r0 equal to one. These are register observations, without a claimed high-level return type.

The new fixtures distinguish halfword values 0, 1, 0x100, 0x8000 and 0xffff, signed byte values 0, 1, 127, 128 and 255, and both result values from the final comparison. The replay checks exact ordered reads, the real child arguments, all three ordered flag stores, full observation page, stack canaries and original return with SP and callee-saved registers restored. The state values are privately prepared at original addresses. The probe does not infer their live producers or physical autofocus response.

The complete local dataflow supports LOCATED → SPEC_READY for `0x637d8f28` on `55d188ae`. Upstream `f7c96706` predates E2210 and has no prior grade for this row. Apply this as an incremental transition with E2210 present. No child or neighboring comparator receives additional credit.

## Reproduction

Run Python from the repository root with assertions enabled, using Capstone, Unicorn and the corrected 58,144-row SQLite index. Both independently extracted ILCE-6400 2.00 ORIL images are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both scripts under `PACKET`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Each extraction reproduces 33,750 original returns, including 3,240 nonzero-state, 324 signed-negative and 486 direct-clear returns from the newly completed continuation. The matching receipt SHA-256 is `40bc38c8a798a733baa700c5429efc3527a359ea7af78f5ed4c1ccc5c689efe4`. Membership defaults to merged `f7c96706`. Both extractions pass with explicit refs `f7c96706 55d188ae` after the index path.

### verify.py

```python
"""Close the original contrast comparator local state and full return paths."""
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
ENTRY,HELPER,GETTER=0x637d8f28,0x63cebd7c,0x637da7fc
STATE_GET,READ,BOOL=0x637da874,0x63ceaa6c,0x63cebe64
STATE,SIGNED_SLOT,SIGNED_RECORD=0x641f6028,0x645a56c8,0x64429c48
TABLE,SLOT,GATE,THRESHOLDS=0x644fbb40,0x645ab5c0,0x640c4a20,0x641f6074
SELF,OBS,STACK,RETURN=range(0x19000000,0x19400000,0x100000)
SP=STACK+0x800
CODE=((ENTRY,0x637d8fc0),(HELPER,0x63cebdda),(GETTER,GETTER+6),
      (STATE_GET,STATE_GET+6),(READ,READ+6),(BOOL,BOOL+10))
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
FLAGS=(0x28e,0x28f,0x290)


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code={lo&~4095 for lo,_ in CODE}
    data={va&~4095 for va in (TABLE,SLOT,GATE,THRESHOLDS,STATE,SIGNED_SLOT,SIGNED_RECORD)}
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
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (HELPER,STATE_GET,READ,BOOL):
            calls.append((pc,cpu.reg_read(R[0])))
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
    for (a,b),(sa,sb),values,(gate_enable,gate_value),threshold_modes,(state,status) in product(
            ((24,25),(25,25),(26,25)),((124,125),(125,125),(126,125)),
            ((100,125,100,100),(100,125,101,124),(100,125,99,125),(100,99,100,100),
             (0x80000000,0x80000001,20,0x80000001)),
            ((0,0),(0,4),(1,0),(1,4),(255,0xffff)),
            ((0,0,0),(1,0,0),(2,1,0),(2,2,1),(2,2,2),(1,1,1)),
            product((0,1,0x100,0x8000,0xffff),(0,1,0x7f,0x80,0xff))):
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
        vm.mem_write(STATE+0x32,pack("<H",state))
        vm.mem_write(SIGNED_RECORD+0xc8,bytes((status,)))
        delta=(cur-sub)&0xffffffff
        expected_calls=[]
        target=SELF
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
                expected_calls=[(HELPER,20)]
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
                    expected_calls.extend(((STATE_GET,0),(READ,STATE),(BOOL,STATE+0x32)))
                    read.extend(((STATE_GET+8,4),(STATE+0x32,2)))
                    target=int(state!=0)
                    if state:
                        route="contrast_nonzero"
                    else:
                        read.extend(((0x637d8fc8,4),(SIGNED_SLOT,4),(SIGNED_RECORD+0xc8,1)))
                        route="signed_negative" if status&0x80 else "direct_clear"
        if route=="direct_clear":
            ordered.append((0x290,0))
        else:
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
        assert (vm.reg_read(arm.UC_ARM_REG_PC),vm.reg_read(R[0]))==(RETURN,target)
        assert calls==expected_calls and reads==read and writes==ordered,(route,reads,read,writes,ordered)
        for off,val in ordered:
            info[off]=val
        assert bytes(vm.mem_read(OBS,4096))==info
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(reg) for reg in R[4:12])==seed[4:12]
        assert bytes(vm.mem_read(STACK,0x7e8))==b"\x63"*0x7e8
        assert bytes(vm.mem_read(SP,0x800))==b"\x63"*0x800
        counts[route]+=1
        digest.update(repr((a,b,sa,sb,values,gate_enable,gate_value,threshold_modes,state,status,reads,writes,target)).encode())
    assert set(counts)=={"base","gated","helper_1","helper_2","helper_3","contrast_nonzero","signed_negative","direct_clear"},counts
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
from verify import (BASE,BOOL,ENTRY,GATE,GETTER,HELPER,READ,SHA,SIGNED_RECORD,
                    SIGNED_SLOT,SLOT,STATE,STATE_GET,TABLE,THRESHOLDS,stock)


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
    assert STATE_GET+6+word(STATE_GET+8)==STATE
    assert 0x637d8f38+word(0x637d8fc0)+word(0x637d8fc8)==SIGNED_SLOT
    assert word(SIGNED_SLOT)==SIGNED_RECORD
    for va,want in {
        0x637d8f3e:("strb.w","r3, [r5, #0x28e]"),
        0x637d8f5a:("strb.w","r3, [r5, #0x28f]"),
        0x637d8f68:("cmp.w","r3, r2, lsr #2"),
        0x637d8f72:("ldrb.w","r2, [r3, #0x5e]"),
        0x637d8f78:("ldrh.w","r3, [r3, #0x60]"),
        0x637d8f80:("bl",f"#{HELPER:#x}"),
        0x637d8fb0:("strb.w","r3, [r5, #0x290]"),
        HELPER+4:("bl",f"#{GETTER:#x}"),
        0x637d8f86:("bl",f"#{STATE_GET:#x}"),
        0x637d8f8a:("bl",f"#{READ:#x}"),
        READ:("adds","r0, #0x32"),
        READ+2:("b.w",f"#{BOOL:#x}"),
        BOOL:("ldrh","r0, [r0]"),
        BOOL+6:("movs","r0, #1"),
        0x637d8f8e:("cbnz","r0, #0x637d8fb6"),
        0x637d8f94:("ldrsb.w","r3, [r3, #0xc8]"),
        0x637d8f9a:("blt","#0x637d8fb6"),
        0x637d8f9c:("strb.w","r0, [r5, #0x290]"),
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
    refs=refs or ("f7c96706",)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0)!=ENTRY for row in map(json.loads,raw.splitlines()))
        hit=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence","docs/avcam-map/shards",
                            "docs/map/sources"],capture_output=True,text=True)
        prior="docs/evidence/2210-avcam-contrast-autofocus-level-comparators.md"
        integrated=subprocess.run(["git","merge-base","--is-ancestor","55d188ae",ref]).returncode==0
        assert not hit.stderr and hit.returncode==int(not integrated)
        assert hit.stdout.splitlines()==([f"{ref}:{prior}"] if integrated else [])
        if integrated:
            text=subprocess.check_output(["git","show",f"{ref}:{prior}"],text=True)
            assert "UNMAPPED → LOCATED" in text and f"`{ENTRY|1:#x}`" in text
    print(json.dumps(dict(image=SHA,shard="S9R",entry=hex(ENTRY),size=236,table=hex(TABLE),refs=refs)))


if __name__=="__main__":
    assert __debug__
    main(*sys.argv[1:])
```
