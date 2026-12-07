# E2262 — YC ISO conditions and local result preparation

E1811 covers the earlier nonzero override report slice. This packet checks stock numerical dataflow from the actual original caller. BL `0x638dca86` targets `0x639a1708`, where a byte load from input +0x50 precedes the indexed push at `0x639a170c`. The byte reaches the caller's local frame at +4. The earlier ISO condition helper likewise begins at `0x6397529c`, before its indexed prologue. Neither true address has an exact corrected function row. The original `0x639a1744` BL does reach the exact 70-byte S9R helper `0x63d43b58`, which is the sole row proposed here.

For the modeled profile argument 3, `0x63d43b58` reads the input ISO u16, mode and local fields. For original mode 9 and +0x28 in {1,2,4,5}, it substitutes the second u16 at +2. The class value delivered to the original threshold tail is two for input modes 6 and 17, and otherwise the input word +0x14 in these admitted cases. The verifier checks those actual tail arguments. When input byte +0x34 is zero, the tested class zero returns zero and the admitted classes 1–3 return one exactly when the chosen u16 is at or below the threshold at `0x643373d2`. With input byte +0x34 nonzero, the limited caller fixtures use a private state byte of 2 at `0x643372eb`, which takes a quiet zero path. Other destinations of that branch and untested mode combinations remain outside this function grade. The full native returns for the admitted paths support DECOMPILED.

A separate replay enters the genuine parent and runs its real condition helpers through their original returns. The packaged byte at `0x64337a8c` is zero. With its high nibble staged to two, the first helper returns zero and the parent prepares (r5,r4) = (0,7). With its high nibble staged to one, it continues to the exact helper above. A false result prepares (0x10,0). A subsequent false result from `0x6396ccac` prepares (0x20,1). Otherwise the second helper `0x6397529c` selects (0xa0,1) or (0xa4,1). Those are observed preparation registers, before `0x639a177e`. The parent zeros its frame +0x1c, presents its address and the prepared record word as arguments, and stops at that next call. It does not execute later selection, publication, logging or an outgoing dependency.

For the last two Boolean helpers, their separate override bytes are +0x24 and +0x1e of the original observation record. Nonzero selects true only for exact value two. With zero override, nonzero input +0x14 and the mode-specific input checks can reach the original unsigned ISO threshold helper `0x6396cc8c`, whose comparison accepts equality at the u16 at `0x6442e9ee`. In the second helper, exact byte 1 at the separate gate's +0xf0 suppresses this zero-override path. The documented ordinary fixtures hold the original reporter gate clear and vary both overrides, supported input mode, ISO and gate separately. The two threshold words are zero in both original images. The replay includes six controls using those packaged values, and broader private thresholds 200 and 100 so that their distinct roles and equality are observable.

Both independent extractions reproduce 840 direct exact-helper returns and 4,050 caller preparation stops. The latter include 2,016 zero, 342 0x10, 720 0x20, 563 0xa0 and 409 0xa4 selections. All original local helper returns, instruction boundaries and written stack bytes are bounded to the measured route. NLAP and AFNR retain their grades. No helper without an exact index row or adjacent prologue receives credit.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-row SQLite index. Both original ILCE-6400 v2.00 ORIL images contain 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Membership defaults to merged `4ce715f6`. Explicit refs `4ce715f6 245d3dad` also pass on both copies. Matching receipt SHA-256 is `7039c488b9dd481eb1319e9c302614962bf05a20ec104c63c6abd5adf35a9690`.

### verify.py

```python
"""Replay the stock YC ISO selection through the first later call boundary."""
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
PARENT,HELPER,STOP=0x639a1708,0x63d43b58,0x639a177e
OBS,MODE,GATE,THRESHOLD=0x6433bc70,0x64336658,0x6441d248,0x6442e968
DATA,STACK,END=0x22600000,0x22601000,0x22602000
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((PARENT,STOP),(HELPER,0x63d43b9e),(0x63d43d74,0x63d43d7a),
      (0x63979be0,0x63979c0c),(0x63979c14,0x63979c20),
      (0x6397c264,0x6397c27c),(0x6397c2a2,0x6397c2be),(0x6397c2d0,0x6397c2d6),
      (0x63d4394a,0x63d4397e),(0x63d43988,0x63d4399e),(0x6397573c,0x6397576c),
      (0x6396cc8c,0x6396cca2),(0x6396ccac,0x6396ccea),(0x6396cd08,0x6396cd3a),
      (0x6396cd4a,0x6396cd50),(0x6397529c,0x639752d2),(0x639752f0,0x63975322),
      (0x63975334,0x63975338))
SLOTS=(0x645a751c,0x645a8eb8,0x645a8420,0x645a483c,0x645aa924)


def stock(path):
    assert __debug__
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def iso_route(mode,a,b,cmp,g0,g1):
    if mode==0:
        return not g0 and not g1
    if mode==1:
        return cmp==4
    if mode==9:
        return b==7
    if mode in (8,10,20):
        return a==0
    return mode in (2,3,23,24,27,28)


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    rx={lo&~4095 for lo,_ in CODE}
    state_addresses=(*SLOTS,OBS+0x24,MODE+0x1434,MODE+0xd7a,MODE+0xc93,GATE+0xf0,THRESHOLD+0x86)
    for page in rx|{a&~4095 for a in state_addresses}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in rx else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,permissions in ((DATA,u.UC_PROT_READ),(STACK,u.UC_PROT_READ|u.UC_PROT_WRITE),
                             (END,u.UC_PROT_EXEC)):
        vm.mem_map(page,4096,permissions)
    stops=set()
    calls=[]

    def code(cpu,pc,n,_):
        if pc in stops:
            cpu.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in (0x63d43d74,HELPER,0x6397c264,0x6396ccac,0x6397529c,0x6396cc8c):
            calls.append((pc,*[cpu.reg_read(r) for r in R[:4]]))

    def write(cpu,kind,addr,size,value,_):
        assert SP-144<=addr<addr+size<=SP

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    canary=bytes([0xc3])*4096
    counts=Counter()
    digest=sha256()

    def one(iso,mode,enable,comp_offset,other,profile,inputs,overrides,gate,entry,thresholds=(200,100)):
        low,aspect,selector,g0,g1=inputs
        preliminary,iso_limit=thresholds
        before=bytearray(bytes([0x91])*4096)
        for off,w in ((8,low),(0x10,mode),(0x14,profile),(0x28,aspect),(0x30,selector),
                      (0x38,DATA+0x100),(0x3c,comp_offset),(0x40,0x11223344),
                      (0x44,0x55667788),(0x4c,0xc001d00d),(0x108,0x7890abcd)):
            pack_into("<I",before,off,w)
        for off,w in ((0,iso),(2,other),(0x52,200)):
            pack_into("<H",before,off,w)
        for off,w in ((0x34,g0),(0x35,g1),(0x48,137),(0x50,201)):
            before[off]=w
        vm.mem_write(DATA,bytes(before))
        vm.mem_write(OBS+0x11,b"\0")
        vm.mem_write(OBS+0x1e,bytes([overrides[1]]))
        vm.mem_write(OBS+0x24,bytes([overrides[0]]))
        vm.mem_write(GATE+0xf0,bytes([gate]))
        vm.mem_write(THRESHOLD+0x86,pack("<H",iso_limit))
        vm.mem_write(MODE+0xd7a,pack("<H",preliminary))
        vm.mem_write(MODE+0x1434,bytes([enable<<4]))
        vm.mem_write(MODE+0xc93,b"\2")
        vm.mem_write(STACK,canary)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        for i,r in enumerate(R):
            vm.reg_write(r,0x91d00000+i)
        vm.reg_write(R[0],DATA)
        vm.reg_write(R[1],3)
        calls.clear()
        stops.clear()
        stops.add(STOP if entry==PARENT else END)
        vm.emu_start(entry|1,0,count=500)
        assert vm.reg_read(arm.UC_ARM_REG_PC) in stops
        assert vm.mem_read(DATA,4096)==before
        assert vm.mem_read(STACK,0x770)==canary[:0x770] and vm.mem_read(SP,0x800)==canary[0x800:]
        first_value=other if mode==9 and aspect in (1,2,4,5) else iso
        rank=2 if mode in (6,17) else profile
        first=int(not g0 and rank!=0 and first_value<=preliminary)
        if entry==HELPER:
            assert vm.reg_read(R[0])==first and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert [vm.reg_read(r) for r in R[4:12]]==[0x91d00000+i for i in range(4,12)]
            assert calls[-1]==(0x6397c264,first_value,rank,g0,0x7890abcd)
            counts["helper_returns"]+=1
            digest.update(pack("<9I",iso,mode,comp_offset,other,profile,aspect,preliminary,first,first_value))
            return

        path=[0x63d43d74]
        value,status=0,7
        if enable==1:
            path += [HELPER,0x6397c264]
            value,status=0x10,0
            if first:
                path += [0x6396ccac]
                value,status=0x20,1
                base=iso_route(mode,low,aspect,selector,g0,g1)
                test0=overrides[0]==0 and profile!=0 and base
                if test0:
                    path.append(0x6396cc8c)
                group=overrides[0]==2 if overrides[0] else profile!=0 and base and iso<=iso_limit
                if group:
                    path.append(0x6397529c)
                    if overrides[1]==0 and gate!=1 and profile!=0 and base:
                        path.append(0x6396cc8c)
                    test=overrides[1]==2 if overrides[1] else gate!=1 and profile!=0 and base and iso<=iso_limit
                    value=0xa4 if test else 0xa0
        assert [row[0] for row in calls]==path,(mode,inputs,overrides,path,calls)
        assert all(row[1]==iso for row in calls if row[0]==0x6396cc8c)
        assert vm.reg_read(R[4])==status and vm.reg_read(R[5])==value
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-48
        assert (vm.reg_read(R[0]),vm.reg_read(R[1]))==(SP-48+0x1c,0x7890abcd)
        assert vm.mem_read(SP-48+0x1c,4)==bytes(4)
        assert vm.mem_read(SP-48+4,1)==bytes([201])
        counts[f"prep_{value:02x}"]+=1
        digest.update(pack("<15I",iso,mode,enable,*overrides,value,status,preliminary,iso_limit,gate,*inputs))

    for iso,mode,sub,aspect,profile in product((0,99,100,101,199,200,201),
            (0,6,9,17,23),(0,2),(0,1,3,5),(0,1,3)):
        one(iso,mode,1,sub,150,profile,(0,aspect,4,0,0),(0,0),0,HELPER)
    for iso,mode,enable,overrides,gate in product((0,99,100,101,200,201),tuple(x for x in range(30) if x not in (8,20)),
                    (1,2),((0,0),(0,2),(2,0),(2,1),(2,2),(1,0)),(0,1)):
        one(iso,mode,enable,0,170,3,(0,7,4,0,0),overrides,gate,PARENT)
    for fields in ((0,7,4,0,1),(0,7,3,0,0),(0,6,4,0,0),(0,7,4,1,0)):
        for mode in (0,1,9):
            one(100,mode,1,0,170,3,fields,(2,0),0,PARENT)
    for iso,override in product((0,1),((0,0),(2,0),(2,2))):
        one(iso,2,1,0,170,3,(0,7,4,0,0),override,0,PARENT,thresholds=(0,0))
        counts["stock_zero_threshold_controls"]+=1
    return dict(image_sha256=SHA,observations=dict(sorted(counts.items())),
                transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check exact YC caller instruction, local selector ownership and prior grades."""
from pathlib import Path
import json
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,GATE,HELPER,MODE,OBS,PARENT,SHA,STOP,THRESHOLD,stock


def check(image,index,refs):
    def word(va):
        return unpack_from("<I",image,va-BASE)[0]
    dc=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(va):
        insn,=dc.disasm(image[va-BASE:va-BASE+4],va,1)
        return insn.mnemonic,insn.op_str

    assert op(PARENT)==("ldrb.w","r2, [r0, #0x50]")
    assert op(PARENT+4)==("push","{r4, r5, r6, lr}")
    assert op(0x639a1714)==("strb.w","r2, [sp, #4]")
    edges=((0x638dca86,0x638dc990,PARENT),(0x639a173a,PARENT+4,0x63d43d74),
           (0x639a1744,PARENT+4,HELPER),(0x639a174c,PARENT+4,0x6396ccac),
           (0x639a1754,PARENT+4,0x6397529c),(STOP,PARENT+4,0x63d41a00),
           (0x63975312,0x639752a2,0x6396cc8c))
    for pc,_,callee in edges:
        assert op(pc)==("bl",f"#{callee:#x}")
    assert op(0x63d43b9a)==("b.w","#0x6397c264")
    assert op(0x6396cc94)==("ldrh.w","r3, [r3, #0x86]")
    assert op(0x6397c2b0)==("ldrh.w","r4, [r3, #0xd7a]")
    for add,lit,off,slot,pointer in (
            (0x63979bea,0x63979c20,0x63979c24,0x645a8eb8,MODE),
            (0x639752a4,0x63975338,0x6397533c,0x645a8420,OBS),
            (0x639752a4,0x63975338,0x63975340,0x645a483c,GATE),
            (0x6396cc94,0x6396cca4,0x6396cca8,0x645aa924,THRESHOLD)):
        assert (add+word(lit)+word(off))&0xffffffff==slot and word(slot)==pointer
    for address in (THRESHOLD+0x86,MODE+0xd7a):
        assert unpack_from("<H",image,address-BASE)==(0,)

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domains.get(HELPER,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(HELPER,)).fetchall()==[
            (70,"code","prologue")]
        for va in (PARENT,0x6397529c,0x6396ccac,0x6396cc8c):
            assert not db.execute("select va from function where va=?",(va,)).fetchall()
        for site,caller,target in edges:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                              (site,)).fetchall()==[(caller,target,"bl")]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            data=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(row)["va"]),0)!=HELPER for row in data.splitlines())
        hits=subprocess.run(["git","grep","-il",f"{HELPER:x}",ref,"--","docs/evidence",
                             "docs/map/sources","docs/avcam-map"],capture_output=True,text=True)
        assert hits.returncode==1 and not hits.stdout and not hits.stderr
    print(json.dumps(dict(image=SHA,entry=hex(HELPER),size=70,shard="S9R",true_parent=hex(PARENT),refs=refs)))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("4ce715f6",))
```
