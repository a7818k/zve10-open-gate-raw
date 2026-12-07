# E2197 — Per-strip heights and fractional positions

The stock strip loop at `0x63c6debe` calls the E1894 sizing routine and then calls the per-strip updater at `0x635c7d68` with index zero. E1894 identifies the loop as a caller and credits the sizing routine. The corrected S9R index has separate 50-byte and 448-byte entries for the loop and the updater. A decoded tail branch at `0x63c6df2e` targets the loop when either of two preceding size comparisons exceeds 8,188. That branch is absent from the index's direct-call list.

## Local updater

The updater accepts an object, a read-only source record, and a strip index. Object +0x138 holds the current binary32 position, +0x13c the binary32 strip distance, +0x140 the nominal integer step, +0x142 the strip count, and +0x144 the integer progress. The fixtures use finite positive scales, ordered extents and nonnegative integer positions, distances and extents that fit in halfwords.

- **First strip.** Index zero takes priority, including when the count is one. The updater writes the truncated distance at +0x5e and its fractional part multiplied by 4,096 and truncated at +0x102. Both +0x4e and +0x56 receive the integer distance plus the incoming inset at +0x5a plus four. Halfwords +0xca, +0xd2 and +0xda receive the nominal step.
- **Later strips.** The updater advances word +0x48 by the product of the stride at +0x4c, the byte at +0x148, and the low halfword of the integer position minus four. Word +0xc4 advances by the low halfword of integer progress times the stride at +0xc8 and the byte at +0x149. Halfwords +0x52 and +0x5a become zero and four. The initial value written at +0xfe is the truncated 12-bit fraction of the current position. A nonfinal strip sets both +0x4e and +0x56 to the truncated distance plus eight.
- **Last strip with a nonzero index.** The remaining integer extent is source halfword +0xde minus the low halfword of the previous progress. The three extent fields receive this remainder. Dividing by the binary32 scale at object +0x134 gives a new strip distance. If the binary32 sum of position and distance exceeds source height +0x5a, the updater writes a second distance equal to height minus position. It exports the final integer and fractional parts to +0x5e and +0x102. If the two 12-bit fractions sum to more than 4,096, +0xfe becomes 4,096 minus the final distance fraction. Equality preserves its first value. The two extended heights use truncation of the promoted binary32 distance plus the stock binary64 constant 0.999, followed by adding four. A fixture with a positive fraction smaller than 0.001 distinguishes that operation from taking the ceiling.

Every route advances the binary32 position by the final distance and the full 32-bit progress word by the nominal step. An additional width check staged progress words 0x20 and 0x10020 with identical geometry. The +0xc4 update and remaining extent agreed, while the final progress words differed by 0x10000. The return register retains the object pointer. The updater earns SPEC_READY for this local contract. The combined replay starts at the loop entry and includes the original sizing and first-strip update. It stops immediately before the call at `0x63c6ded8`. The loop earns LOCATED. Later loop iterations and a complete return from the enclosing loop are outside this evidence.

## Reproduction

Both local stock ILCE-6400 v2.00 extractions have size 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the scripts under `PACKET`. Run them from the repository root with assertions enabled, Unicorn 2.1.4, the Capstone 5.0.9 distribution, and the corrected 58,144-row SQLite index.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 75337506 9dc48fa2
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 75337506 9dc48fa2
```

Each stock extraction reproduces 320 first-strip, 160 intermediate and 244 final-strip returns, plus 32 handoffs from the enclosing loop. The verifier checks the complete object and source pages, normal return registers, child arguments, and ordered writes to the two fields that can be overwritten (+0xfe and +0x13c). The memory callback applies the E0657 Unicorn ITSTATE correction. A second replay runs without memory callbacks and checks the same pages, arguments and stops. The matching receipt SHA-256 is `d6e7066d78ddf7bf5cad3f612ec8ac45866a76cf94e08b6729fd401f3bf6ae8e`.

### verify.py

```python
"""Check original photographic strip planning and its per-strip coordinate updates."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, SHA = 0x635c6000, "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LOOP, SHAPE, SIZER, HANDOFF = 0x63c6debe, 0x635c7d68, 0x636c68b8, 0x63c6ded8
SLOT = 0x645a68ac
CODE = ((LOOP,0x63c6deee),(SHAPE,0x635c7f0c),(SIZER,0x636c6942),(0x63c66d4c,0x63c66d5c),
        (0x636b4704,0x636b4712),(0x636b471c,0x636b472a),(0x635d9da0,0x635da022))
OBJ, SOURCE, STACK, RETURN = (0x27000000+i*4096 for i in range(4))
SP = STACK+0x800
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data) == 16_674_456 and sha256(data).hexdigest() == SHA
    return data


def f32(value):
    return unpack_from("<f",pack("<f",value))[0]


def model(buf, src, idx):
    def get(fmt,off):
        return unpack_from("<"+fmt,buf,off)[0]
    def put(fmt,off,value):
        pack_into("<"+fmt,buf,off,value)
    def triple(value):
        for offset in (0xca,0xd2,0xda):
            put("H",offset,value)
    pos, distance = get("f",0x138), get("f",0x13c)
    nominal, count, done = get("H",0x140), get("H",0x142), get("I",0x144)
    cap, carry, near_integer = None, None, False
    watched=[]
    if idx == 0:
        rows = int(distance)
        extended = rows+get("H",0x5a)+4
        put("H",0x5e,rows)
        put("H",0x102,int((distance-rows)*4096))
        triple(nominal)
    else:
        position_rows = int(pos) & 0xffff
        assert position_rows == int(pos)
        progress_rows = done & 0xffff
        phase = int((pos-position_rows)*4096)
        for off,delta in ((0x48,(position_rows-4)*get("H",0x4c)*get("B",0x148)),
                          (0xc4,progress_rows*get("H",0xc8)*get("B",0x149))):
            put("I",off,get("I",off)+delta)
        put("H",0x52,0)
        put("H",0x5a,4)
        put("H",0xfe,phase)
        watched.append((0xfe,2,phase))
        if idx == count-1:
            left = unpack_from("<H",src,0xde)[0]-progress_rows
            triple(left)
            unbounded = f32(left/get("f",0x134))
            height = unpack_from("<H",src,0x5a)[0]
            watched.append((0x13c,4,int.from_bytes(pack("<f",unbounded),"little")))
            cap = f32(pos+unbounded)>height
            distance = f32(height-pos) if cap else unbounded
            put("f",0x13c,distance)
            if cap:
                watched.append((0x13c,4,int.from_bytes(pack("<f",distance),"little")))
            rows = int(distance)
            put("H",0x5e,rows)
            other = int((distance-rows)*4096)
            put("H",0x102,other)
            carry = (phase+other>4096)-(phase+other<4096)
            if carry>0:
                put("H",0xfe,4096-other)
                watched.append((0xfe,2,4096-other))
            # This last op promotes the binary32 distance and adds a binary64 literal.
            extended = int(distance+0.999)+4
            near_integer = 0 < distance-rows < 0.001
        else:
            extended = int(distance)+8
    for off in (0x4e,0x56):
        put("H",off,extended)
    put("f",0x138,f32(pos+distance))
    put("I",0x144,done+nominal)
    return cap,carry,near_integer,watched


def init(case,profile):
    pos,distance,scale,nominal,count,done,height,remaining=case
    obj=bytearray((19*i+profile*31+7)%256 for i in range(4096))
    src=bytearray([0x79])*4096
    for off,value in ((0x48,0x30000+profile*256),(0xc4,0x60000+profile*172),(0x144,done)):
        pack_into("<I",obj,off,value)
    for off,value in ((0x4c,24+profile),(0xc8,29+profile*2),(0x5a,3+2*profile),(0x140,nominal),(0x142,count)):
        pack_into("<H",obj,off,value)
    obj[0x148:0x14a]=bytes((1+profile,2-profile))
    for off,value in ((0x134,scale),(0x138,pos),(0x13c,distance)):
        pack_into("<f",obj,off,value)
    pack_into("<H",src,0xde,(done&0xffff)+remaining)
    pack_into("<H",src,0x5a,height)
    return obj,src


def replay(image,audit):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {pg for lo,hi in CODE for pg in range(lo&~4095,((hi-1)&~4095)+1,4096)}
    for pg in pages | {SLOT&~4095}:
        vm.mem_map(pg,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if pg in pages else 0))
        vm.mem_write(pg,image[pg-BASE:pg-BASE+4096])
    for pg in (OBJ,STACK,SOURCE):
        vm.mem_map(pg,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if pg!=SOURCE else 0))
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    calls,stores=[],[]
    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (SIZER,SHAPE):
            calls.append((pc,cpu.reg_read(REG[0]),cpu.reg_read(REG[1]),cpu.reg_read(REG[2])))
    vm.hook_add(u.UC_HOOK_CODE,code)
    def watch(cpu,access,address,width,value,_):
        # E0657 measures stale Thumb ITSTATE during Unicorn memory callbacks.
        flags=cpu.reg_read(arm.UC_ARM_REG_CPSR)
        if flags&0x0600fc00:
            cpu.reg_write(arm.UC_ARM_REG_CPSR,flags&~0x0600fc00)
        if address-OBJ in (0xfe,0x13c):
            stores.append((address-OBJ,width,value))
    if audit:
        vm.hook_add(u.UC_HOOK_MEM_WRITE,watch,begin=OBJ,end=OBJ+4095)
    digest=sha256()
    counts={"first":0,"middle":0,"last":0,"parent_handoffs":0}
    caps, carries, biased = set(),set(),0
    saved = tuple(0x5530a900+i for i in range(8))
    def execute(entry,idx,before,expected,src,end,expected_stores):
        vm.mem_write(OBJ,bytes(before))
        vm.mem_write(SOURCE,bytes(src))
        for reg,v in zip(REG[4:12],saved):
            vm.reg_write(reg,v)
        for reg,v in zip(REG[:3],(OBJ,SOURCE,idx)):
            vm.reg_write(reg,v)
        vm.reg_write(arm.UC_ARM_REG_D8,0x3fe303f0a4400158)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        calls.clear()
        stores.clear()
        vm.emu_start(entry|1,end,count=1200)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==end
        assert bytes(vm.mem_read(OBJ,4096))==expected,(hex(entry),idx)
        assert bytes(vm.mem_read(SOURCE,4096))==src
        assert not audit or stores==expected_stores,(idx,stores,expected_stores)
        assert vm.reg_read(arm.UC_ARM_REG_D8)==0x3fe303f0a4400158
        if end==RETURN:
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(REG[0])==OBJ
            assert tuple(vm.reg_read(r) for r in REG[4:12])==saved
            assert calls==[(SHAPE,OBJ,SOURCE,idx)]
        else:
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-16 and vm.reg_read(REG[0])==OBJ
            assert calls==[(SIZER,OBJ,SOURCE,idx),(SHAPE,OBJ,SOURCE,0)]
        digest.update(repr((entry,idx,end,calls)).encode())
        digest.update(expected)

    for count,profile,phase,clamp,rate in product((1,2,3,7),(0,1),(0,.25,.5,.75),
                                                 (False,True),(.75,1,1.25,1.5,2)):
        for idx in sorted({0,count-1,max(0,count-2)}):
            route="first" if idx==0 else "last" if idx==count-1 else "middle"
            nominal=17+11*profile
            pos=0 if idx==0 else 12.0*idx+phase
            height=int(pos)+(3 if clamp else 74)
            case=(pos,16.25+phase,rate,nominal,count,idx*nominal,height,9+profile)
            before,src=init(case,profile)
            expected=before[:]
            cap,carry,near,watched=model(expected,src,idx)
            execute(SHAPE,idx,before,expected,src,RETURN,watched)
            counts[route]+=1
            if cap is not None:
                caps.add(cap)
                carries.add(carry)
            biased+=int(near)
    # A fraction smaller than 0.001 distinguishes the literal bias from mathematical ceiling.
    for scale in (f32(9/5.0005),f32(9/5.002)):
        before,src=init((12.25,16.5,scale,16,3,32,60,9),0)
        expected=before[:]
        _,_,near,watched=model(expected,src,2)
        execute(SHAPE,2,before,expected,src,RETURN,watched)
        counts["last"]+=1
        biased+=int(near)
    # Hold all geometry fixed while varying the upper half of the progress word.
    pair=[]
    for done in (0x20,0x10020):
        before,src=init((12.25,16.5,1.5,16,3,done,60,9),0)
        expected=before[:]
        _,_,_,watched=model(expected,src,2)
        execute(SHAPE,2,before,expected,src,RETURN,watched)
        pair.append((unpack_from("<I",expected,0xc4)[0],unpack_from("<H",expected,0xda)[0],
                     unpack_from("<I",expected,0x144)[0]))
        counts["last"]+=1
    assert pair[0][:2]==pair[1][:2] and pair[1][2]-pair[0][2]==0x10000
    for extent,numer,denom,profile in product((8187,8188,8189,16377),(9281,17199),(9163,18193),(0,1)):
        before,src=init((0,16,1,16,3,0,denom,numer),profile)
        for off,v in ((0x4e,extent),(0xda,numer),(0x5e,denom)):
            pack_into("<H",before,off,v)
        scale=f32(numer/denom)
        step=8188 if extent<=8188 else int(f32(8180*scale))
        expected=before[:]
        count=(numer+step-1)//step
        pack_into("<fffHHI",expected,0x134,scale,0,f32(step/scale),step,count,0)
        model(expected,src,0)
        execute(LOOP,0,before,expected,src,HANDOFF,[(0x13c,4,int.from_bytes(pack("<f",f32(step/scale)),"little"))])
        counts["parent_handoffs"]+=1
    assert caps=={True,False} and carries=={-1,0,1} and biased
    return dict(stock=SHA,counts=counts,below_bias_boundary=biased,transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    image=stock(sys.argv[1])
    result=replay(image,True)
    assert replay(image,False)==result
    print(json.dumps(result,sort_keys=True,indent=2))
```

### membership.py

```python
"""Pin the original strip-sizing caller, updater and fixed-index history."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, LOOP, SHAPE, SIZER, HANDOFF, SHA, stock

PREVIOUS = "docs/evidence/1894-avcam-rotated-pair-and-strip-geometry.md"


def verify(file,index,refs):
    image=stock(file)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(va):
        insn,=decoder.disasm(image[va-BASE:va-BASE+4],va,count=1)
        return insn.mnemonic,insn.op_str
    assert unpack_from("<d",image,0x635c7f10-BASE)[0]==0.999
    assert unpack_from("<f",image,0x635c7f18-BASE)[0]==4096.0
    for pc,expect in {
        0x63c6df12:("ldrh.w","r2, [r4, #0x4e]"),
        0x63c6df16:("movw","r3, #0x1ffc"),
        0x63c6df1c:("bhi","#0x63c6df26"),
        0x63c6df24:("bls","#0x63c6df32"),
        0x63c6df2e:("b.w",f"#{LOOP:#x}"),
        0x63c6dec6:("bl",f"#{SIZER:#x}"),
        0x63c6ded2:("bl",f"#{SHAPE:#x}"),
        HANDOFF:("bl","#0x63c6ddc4"),
        0x63c6dee2:("ldrh.w","r3, [r5, #0x142]"),
        0x635c7dda:("uxth","r4, r4"),
        0x635c7dfa:("ldrh.w","r3, [r0, #0x144]"),
        0x635c7ef8:("ldr.w","r2, [r0, #0x144]"),
        0x635c7ec2:("itt","gt"),
        0x635c7eaa:("vcvt.f64.f32","d7, s14"),
    }.items():
        assert op(pc)==expect,(hex(pc),op(pc))
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size,edges in ((LOOP,50,[]),(SHAPE,448,[(0x63c6ded2,LOOP,"bl")])):
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[(size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(va,)).fetchall()==edges
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            contents=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(r["va"]),0) not in (LOOP,SHAPE) for r in map(json.loads,contents.splitlines()))
        for va,wanted in ((LOOP,{PREVIOUS}),(SHAPE,set())):
            expr=f"(^|[^0-9a-f])(0x)?{va:x}([^0-9a-f]|$)"
            proc=subprocess.run(["git","grep","-ilE",expr,ref,"--","docs/evidence","docs/avcam-map/shards",
                                 "docs/map/sources"],text=True,capture_output=True)
            assert proc.returncode==int(not wanted) and not proc.stderr
            assert {line.split(":",1)[1] for line in proc.stdout.splitlines()}==wanted
    print(json.dumps(dict(image=SHA,caller=hex(LOOP),updater=hex(SHAPE),refs=refs)))


if __name__=="__main__":
    verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["75337506","9dc48fa2"])
```
