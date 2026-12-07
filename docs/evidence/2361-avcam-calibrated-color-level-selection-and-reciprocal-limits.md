# E2361 — Calibrated color-level selection and reciprocal limits

E2118, E2131 and E2358 identify the photographic color path. This replay starts at two separate numerical entries or at their original calls. All inputs come from private records and the identity-matched ILCE-6400 2.00 image. No function is replaced during execution.

| S9R entry | Observed scope | Grade |
| --- | --- | --- |
| `0x63ae5c10`, 276 indexed bytes | Requested scalar, gate bytes, segment selection, two interpolation modes and the scalar handed to the converter | DECOMPILED |
| `0x63ae5d24`, 352 bytes | One complete fixed-value return and the packed input at the separate lookup on the other selected paths | LOCATED |
| `0x63ae5ba0`, 40 bytes | Full unsigned-word reciprocal helper through its return | SPEC_READY |
| `0x63d902c6`, 28 bytes | Full two-input signed 64-bit maximum through its return | SPEC_READY |

## Scalar selection

The first entry obtains the original two record pointers from the packaged slots at `0x645a3cb4` and `0x645a5c48`. When the first record's bit zero or the second record's byte +3 bit four is clear, it passes the incoming request to the converter. Otherwise it clips byte +31 to [3,20] to select the number of available points. It scans the halfword keys at +0x4a0 until a key is strictly less than the request or it reaches the last index. Equal keys advance the scan. The value table begins at +0x70. Index zero takes its preceding key and value from +0x4c8/+0x4ca. Other indices use the previous table entries. The verifier compares the real interpolation operands and distinguishes endpoint, equality and repeated-key cases.

With bit zero of byte +6 clear, the firmware interpolates in signed 32-bit arithmetic, truncating division toward zero, then clips to [1,65535]. If the two key endpoints are equal, the current endpoint's value is used. With the bit set, the routine first transforms the request, both keys and both values into reciprocals. The scale is `K = 2048000000`. For a nonzero halfword v, the transformation is `floor((K + floor(v/2))/v)`. Zero produces K. The original interpolator uses a signed 64-bit product and signed division on these operands. It adds the quotient to the current transformed value, takes the signed maximum with zero and passes the low word to the reciprocal helper. The helper limits its unsigned input to K, applies the same rounded division convention and limits the returned result to [1,65535].

Both paths stop at the first instruction of `0x63d90366`. The output compared here is the scalar in r0 at the call, before it becomes a packed color result. The joined path begins at `0x63aea172` and executes the stock request-byte load and call at `0x63aea174`. This experiment uses nonincreasing private halfword key tables and byte-valued requests. It verifies the original branches, helper calls, reads and scalar outputs; it gives no reference calibration for a physical camera.

## Fixed packed-input branch

The second entry uses the same two gate records. With both gates enabled and bit one at +6 set, it tail-calls the stock constant-return entry `0x63d90314`, which returns 3200. The original caller window starts at `0x63ae8726`, packs the two prepared halfwords, calls the function, clamps the result to [1500,50000] and writes 3200 at destination +0x208. It updates the adjacent caller fields and stops at the original epilogue. Direct entry runs verify native return, SP and saved registers. When the two gates or the fixed-mode condition reject this route, execution stops at the first instruction of `0x63ad6624` with the unmodified packed input in r0. No result is supplied for that dependency. Its downstream alternatives receive no credit.

Per extraction there are 448 direct and 475 caller-input scalar handoffs, 72 completed fixed-result cases and 198 separate lookup handoffs. Twelve direct reciprocal returns cover zero, one, the clipping boundaries and high unsigned words. Eighty-one exact native maximum returns vary both signs, high-word transitions, low-word carry and equality. The original scalar caller also exercises both helpers. The 276-byte entry has one earlier textual occurrence in E2358 as the exclusive end of a literal-pool read range. It had no earlier function grade.

## Reproduction

Save both Python fences in `PACKET`. Run with Python assertions, Unicorn 2.1.4, Capstone 5.0.7 and the index rebuilt at `db7386ce`. The two private extractions each have 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The identical receipt files have SHA-256 `585843051eb6dee8a6f6ff205ba30d0c3aa546b19597e74d70bc32dd8d606851`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" db7386ce c40a5ba5
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" db7386ce c40a5ba5
```

### verify.py

```python
"""Check original color calibration selection, reciprocals and bounded numerical outputs."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as a

BASE,SHA=0x635c6000,"90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FORWARD,INVERSE,RECIP,MAXIMUM=0x63ae5c10,0x63ae5d24,0x63ae5ba0,0x63d902c6
FCALL,ICALL=0x63aea172,0x63ae8726
PACKER,PACKED_LOOKUP,ISTOP=0x63d90366,0x63ad6624,0x63ae8750
GATE,CFG=0x643349b8,0x64338060
GATE_SLOT,CFG_SLOT=0x645a3cb4,0x645a5c48
K=2048000000
STACK,ARG,RETURN=(0x17610000+4096*i for i in range(3))
SP=STACK+0x900
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
M32,M64=(1<<32)-1,(1<<64)-1
RANGES=((FORWARD,0x63ae5d18),(INVERSE,0x63ae5e76),(FCALL,FCALL+6),(ICALL,ISTOP),
        (0x63ae5b94,0x63ae5b9c),(RECIP,0x63ae5bc2),(0x63d90262,0x63d902c6),
        (MAXIMUM,0x63d902e2),(0x63d8dcce,0x63d8dcd6),(0x63d8df78,0x63d8df86),
        (0x63d91d42,0x63d91d60),(0x63d90314,0x63d9031a),(0x63d8d77a,0x63d8d788),
        (0x63d8e614,0x63d8e61c),(0x63d8e18c,0x63d8e19a),(0x63d115f8,0x63d11606),
        (0x635d9b28,0x635d9d7a),(0x635d9d84,0x635da022),(0x63ac40c8,0x63ac40fe),
        (0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510))


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    for slot,expected in ((GATE_SLOT,GATE),(CFG_SLOT,CFG),(0x63ae5b9c,K),(0x63ae5bc4,K)):
        assert unpack_from("<I",raw,slot-BASE)==(expected,)
    return raw


def signed(value,bits):
    return (value+2**(bits-1))%2**bits-2**(bits-1)


def ratio(x):
    return (K+x//2)//x if x else K


def output_level(x):
    return max(1,min(65535,ratio(min(x,K))))


def interpolate(key,x1,x0,y1,y0,bits):
    if x1==x0:
        return y1
    p=signed((key-x1)*(y0-y1),bits)
    d=x0-x1
    q=abs(p)//abs(d)
    return signed(y1+(-q if (d<0)!=(p<0) else q),bits)


class Check:
    def __init__(self,raw):
        vm=self.vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        pages={p for lo,hi in RANGES for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}
        extra={x&~4095 for x in (CFG,CFG+0x4cb,GATE,GATE_SLOT,CFG_SLOT,PACKER,PACKED_LOOKUP)}
        for p in pages|extra:
            vm.mem_map(p,4096,5 if p in pages|{PACKER&~4095,PACKED_LOOKUP&~4095} else 1)
            vm.mem_write(p,raw[p-BASE:p-BASE+4096])
        for p,perm in ((STACK,3),(ARG,3),(RETURN,5)):
            vm.mem_map(p,4096,perm)
        vm.hook_add(u.UC_HOOK_CODE,self.pc)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.mem)
        self.counts=Counter()
        self.digest=sha256()

    def pc(self,vm,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in RANGES),hex(pc)
        if pc in (FORWARD,INVERSE,RECIP,MAXIMUM,0x63d90270,0x63d91d42):
            self.edges.append(pc)
        if pc==0x63d91d42:
            self.operands.append(tuple(vm.reg_read(r) for r in REG[:4])+(unpack_from("<I",vm.mem_read(vm.reg_read(a.UC_ARM_REG_SP),4))[0],))
        if pc==0x63d90270:
            lohi=unpack_from("<6I",vm.mem_read(vm.reg_read(a.UC_ARM_REG_SP),24))
            words=tuple(vm.reg_read(r) for r in REG[:4])+lohi
            self.operands.append(tuple(words[i]|(words[i+1]<<32) for i in range(0,10,2)))

    def mem(self,vm,kind,address,size,value,_):
        if SP-512<=address<address+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert ARG<=address<address+size<=ARG+0x400
            self.stores.append((address-ARG,size,value&((1<<(size*8))-1)))
        else:
            ranges=((CFG,CFG+0x500),(GATE,GATE+1),(GATE_SLOT,GATE_SLOT+4),(CFG_SLOT,CFG_SLOT+4),
                    (0x63ae5d18,0x63ae5d24),(0x63ae5e78,0x63ae5e84),(0x63ae5bc4,0x63ae5bc8),
                    (0x63ae5b9c,0x63ae5ba0),(ARG,ARG+0x400))
            assert any(lo<=address<address+size<=hi for lo,hi in ranges),hex(address)
            if CFG<=address<CFG+0x500 or address==GATE:
                self.inputs.append((address,size))

    def start(self):
        self.edges,self.stores,self.operands,self.inputs=[],[],[],[]
        vm=self.vm
        vm.mem_write(STACK,b"\xa5"*4096)
        vm.mem_write(ARG,b"\xcc"*4096)
        self.saved=[0x35900000+i for i in range(8)]
        for reg,v in zip(REG[4:12],self.saved,strict=True):
            vm.reg_write(reg,v)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,RETURN|1)

    def execute(self,entry,stop,key):
        vm=self.vm
        vm.emu_start(entry|1,stop,count=4000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==stop
        if stop==RETURN:
            assert vm.reg_read(a.UC_ARM_REG_SP)==SP and [vm.reg_read(r) for r in REG[4:12]]==self.saved
        assert vm.mem_read(SP-520,8)==bytes([165])*8 and vm.mem_read(SP,8)==bytes([165])*8
        result=vm.reg_read(REG[0])
        self.counts[key]+=1
        self.digest.update(json.dumps([key,self.edges,self.operands,self.stores,self.inputs,result]).encode()+b"\n")
        return result

    def direct(self):
        vm=self.vm
        for x in (0,1,2,3,31250,31251,65535,K-1,K,K+1,2**31,M32):
            self.start()
            vm.reg_write(REG[0],x)
            assert self.execute(RECIP,RETURN,"reciprocal")==output_level(x) and not self.stores
        for left,right in product((-2**63,-2**63+1,-2**32,-1,0,1,2**32-1,2**32,2**63-1),repeat=2):
            self.start()
            for i,n in enumerate((left&M32,(left>>32)&M32,right&M32,(right>>32)&M32)):
                vm.reg_write(REG[i],n)
            low=self.execute(MAXIMUM,RETURN,"signed_max")
            assert (low|(vm.reg_read(REG[1])<<32))==max(left,right)&M64 and not self.stores

    def forward(self,request,count,method,profile,gate,enabled,caller=False):
        self.start()
        vm=self.vm
        raw=bytearray(0x500)
        raw[3],raw[6],raw[31]=enabled,method,count
        xs=[220-i*10 for i in range(20)]; before=240
        ys=[195+i*2153 for i in range(20)]; previous=65
        if profile==1:
            ys=list(reversed(ys)); previous=65500
        if profile==2:
            xs[2]=xs[3]; previous=0
            ys[1]=0
        if profile==3:
            xs[:3]=[230,220,210];before=230;ys[:3]=[90,60,30];previous=90
        for i,v in enumerate(xs): raw[0x4a0+i*2:0x4a2+i*2]=pack("<H",v)
        for i,v in enumerate(ys): raw[0x70+i*2:0x72+i*2]=pack("<H",v)
        raw[0x4c8:0x4cc]=pack("<HH",before,previous)
        vm.mem_write(CFG,bytes(raw))
        vm.mem_write(GATE,bytes([gate]))
        if caller:
            vm.mem_write(ARG+3,bytes([request]))
            vm.reg_write(REG[7],ARG)
        else:
            vm.reg_write(REG[0],request)
        actual=self.execute(FCALL if caller else FORWARD,PACKER,"forward_caller" if caller else "forward")
        expect=request
        if gate&1 and enabled&16:
            length=min(20,max(3,count))
            idx=0
            while idx<length-1 and xs[idx]>=request:
                idx+=1
            x1,x0=xs[idx],xs[idx-1] if idx else before
            y1,y0=ys[idx],ys[idx-1] if idx else previous
            vals=(request,x1,x0,y1,y0)
            if method&1:
                args=tuple(map(ratio,vals))
                val=interpolate(*args,64)
                expect=output_level(max(0,val)&M32)
                assert self.edges[-3:]==[0x63d90270,MAXIMUM,RECIP]
            else:
                args=vals
                expect=max(1,min(65535,interpolate(*args,32)))
            assert self.operands==[args] and (CFG+0x4a0+idx*2,2) in self.inputs
        else:
            assert self.operands==[] and self.edges==[FORWARD]
        assert actual==expect and not self.stores
        assert vm.mem_read(CFG,len(raw))==raw and vm.reg_read(a.UC_ARM_REG_SP)==SP-56

    def inverse(self,gate,enabled,mode,packed,caller):
        self.start()
        vm=self.vm
        vm.mem_write(GATE,bytes([gate]))
        vm.mem_write(CFG+3,bytes([enabled]));vm.mem_write(CFG+6,bytes([mode]))
        if caller:
            for i,v in ((0,packed>>16),(4,ARG),(5,0x5a),(6,packed&65535)):
                vm.reg_write(REG[i],v)
        else:
            vm.reg_write(REG[0],packed)
        fixed=bool((gate&1) and (enabled&16) and (mode&2))
        stop=(ISTOP if caller else RETURN) if fixed else PACKED_LOOKUP
        value=self.execute(ICALL if caller else INVERSE,stop,"inverse_fixed" if fixed else "inverse_handoff")
        if fixed:
            assert value==3200
            assert self.stores==([(0x204,4,90),(0x202,1,205),(0x208,2,3200)] if caller else [])
        else:
            assert value==packed and not self.stores
        assert self.edges==[INVERSE]


def main(path):
    rec=Check(stock(path))
    rec.direct()
    for q,n,m,p in product((0,1,39,40,41,90,190,199,200,209,210,220,221,230,240,255),
                           (0,3,4,12,19,20,255),(0,1),range(4)):
        rec.forward(q,n,m,p,1,16,(q+m+n)%2==0)
    for q,g,e in product((0,215,255),(0,1,254),(0,16,239)):
        rec.forward(q,3,0,0,g,e,True)
    for g,e,m,v,caller in product((0,1,255),(0,16,255),(0,1,2,3,255),
                                  (0,0x12345678,0xffff0001),(False,True)):
        rec.inverse(g,e,m,v,caller)
    print(json.dumps({"image":SHA,"cases":rec.counts,"trace":rec.digest.hexdigest()},sort_keys=True))


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions")
    main(sys.argv[1])
```

### membership.py

```python
"""Authenticate four photographic S9R entries and check prior function credit."""
from pathlib import Path
from struct import unpack_from
import json
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,SHA,CFG,CFG_SLOT,GATE,GATE_SLOT,FORWARD,INVERSE,RECIP,MAXIMUM,stock

REFS=("db7386ce","c40a5ba5")
PREVIOUS="docs/evidence/2358-avcam-paired-color-calibration-curves-and-round-trip.md"
ROWS={
    FORWARD:(276,((0x63aea174,0x63ae9e98),(0x63af0850,0x63af083a),(0x63af8efc,0x63af8d6c))),
    INVERSE:(352,((0x63ae872c,0x63ae86a2),(0x63aea20e,0x63ae9e98),(0x63aea292,0x63ae9e98),(0x63aeb6ba,0x63aeb5b8))),
    RECIP:(40,((0x63ae5ce0,FORWARD),(0x63af98a8,0x63af9814))),
    MAXIMUM:(28,((0x63ad6258,0x63ad61c0),(0x63ae5cdc,FORWARD),(0x63ae5dfc,INVERSE))),
}


def main(path,index,refs):
    raw=stock(path)
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i,=cs.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return i.mnemonic,i.op_str
    def word(pc):
        return unpack_from("<I",raw,pc-BASE)[0]
    for pc,pool,outer,inner in ((0x63ae5c1e,0x63ae5d18,0x63ae5d1c,0x63ae5d20),(0x63ae5d32,0x63ae5e78,0x63ae5e7c,0x63ae5e80)):
        pic=(pc+4+word(pool))&0xffffffff
        assert pic==0x645a21e4 and (pic+word(outer),pic+word(inner))==(GATE_SLOT,CFG_SLOT)
        assert (word(GATE_SLOT),word(CFG_SLOT))==(GATE,CFG)
    assert op(0x63ae5d66)==("b.w","#0x63d90314")
    assert op(0x63ae5ce8)==("bl","#0x63d90366")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(length,edges) in ROWS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[(length,"code","prologue")]
            actual=db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(va,))
            assert list(actual)==[(pc,owner,"bl") for pc,owner in edges]
            assert all(op(site)==("bl",f"#{va:#x}") for site,_ in edges)
    commits=[]
    for ref in refs:
        commit=subprocess.check_output(["git","rev-parse",ref],text=True).strip()
        for name in ("leaf-functions","setting-functions","dag-functions-1","dag-functions-2"):
            lines=subprocess.check_output(["git","show",f"{commit}:docs/avcam-map/{name}.jsonl"],text=True).splitlines()
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in lines)
        has_prior=subprocess.run(["git","cat-file","-e",f"{commit}:{PREVIOUS}"],capture_output=True).returncode==0
        for va in ROWS:
            result=subprocess.run(["git","grep","-inE",f"{va:x}|{va:d}",commit,"--","docs/evidence","docs/avcam-map","docs/map/sources"],text=True,capture_output=True)
            if va==FORWARD and has_prior:
                hit,=result.stdout.splitlines()
                assert result.returncode==0 and hit.startswith(f"{commit}:{PREVIOUS}:") and "(0x63ae5c0c,0x63ae5c10)" in hit
            else:
                assert result.returncode==1 and not result.stdout and not result.stderr
        commits.append(commit)
    print(json.dumps({"image":SHA,"entries":[hex(v) for v in ROWS],"refs":commits},sort_keys=True))


if __name__=="__main__":
    main(sys.argv[1],sys.argv[2],sys.argv[3:] or REFS)
```
