# E2358 — Paired color calibration curves and round trip

Two original S9R functions translate between signed color coordinates and unsigned calibration levels. They share a stock table of nineteen signed halfword coordinates from −32768 through 32767 at `0x63e696e6`. E2118 and E2131 identify the color pipeline containing the original caller at `0x63ae9e98`. Its call at `0x63aea046` reaches `0x63ae86a0`, two bytes before the indexed caller prologue. The replay begins at the real call destination and executes its initial parameter load. Neither caller receives a new grade.

| Entry | Admitted inputs | Observed result |
| --- | --- | --- |
| `0x63ae5b50` (80 indexed bytes) | A sign-extended halfword coordinate and 19 unsigned halfword levels | Interpolated unsigned halfword, zero-extended in r0 |
| `0x63ae5bc8` (72 indexed bytes) | An unsigned halfword level and 19 nonincreasing unsigned halfword levels | Signed coordinate, sign-extended in r0 |

The forward function selects the first interior coordinate strictly greater than the key and uses the last interval when none is greater. Increasing, decreasing, repeated and nonmonotonic output levels are valid in the forward tests. The inverse first clamps the requested level to the range between the curve's last and first levels. It selects the first interior level strictly less than that clamped value, again defaulting to the last interval. An exact tie can skip a run of equal levels. The tests include both repeated interior levels and a constant curve.

For lower and upper endpoints `(x0,y0)` and `(x1,y1)`, both functions start at the upper endpoint's result, `y1`. If the two input coordinates are equal, they return that result. Otherwise they add `trunc_toward_zero((key − x1) × (y0 − y1) / (x0 − x1))`. The verifier checks all five actual operands at the original interpolation helper. It executes the original signed divider and checks the final wrapping and extension performed by the wrapper.

## Paired caller

The original caller resolves the calibration record through the packaged pointer slot at `0x645a5c48`. The two 38-byte curves occupy offsets +0x180 and +0x1a6 in that record. Both curve arrays in the packaged image contain zeroes. The experiments use that constant case and other explicitly supplied private curves. They do not establish the calibration levels on a live camera.

The caller tests the word composed of the two input halfwords. When nonzero, it runs both inverse lookups and stores both signed coordinates. The alternate path with selector one updates two bytes and returns through the native epilogue. The other tested selector values also copy both coordinates to a second destination, run both forward lookups, and combine the results as low and high halfwords. The probe stops at `0x63ae872c`, before the next calculation. If both input levels are zero, the caller takes coordinates directly from its parameter record and bypasses both inverse calls. The replay checks ordered stores and the separate zero/nonzero choice when only one halfword is nonzero.

A private descending curve with levels `65535 − 3401i` illustrates the intermediate rounding. For a requested second level of 6000, the original inverse stores coordinate 30966 and the forward calculation yields 5999. Both values are read from the actual caller state.

Per extraction the replay verified 365 direct forward returns, 134 direct inverse returns, 40 complete caller returns and 80 caller paths through the packed result. Direct tests check the values immediately on both sides of the stock knots and the supplied level boundaries. The two exact lookup entries advance from UNMAPPED to SPEC_READY for the admitted domains. The earlier producer of calibration levels and the downstream interpretation of the packed pair remain open.

## Reproduction

Save both Python fences in `PACKET`. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the ILCE-6400 v2.00 index rebuilt at `db7386ce`. Both independent ORIL extractions have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, size 16,674,456 bytes, and base `0x635c6000`. The identical receipt files have SHA-256 `d66b48d249ed556316a5204aee75aa79dda26d10bd962607ee1ce4887a31019d`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" db7386ce ae9df95c
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" db7386ce ae9df95c
```

### verify.py

```python
"""Replay the two color calibration curves and their joined stock caller."""
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack, unpack_from
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FORWARD,INVERSE,PARENT=0x63ae5b50,0x63ae5bc8,0x63ae86a0
KNOTS,CURVES,SLOT=0x63e696e6,0x64338060,0x645a5c48
KEYS=(-32768,-29127,-25486,-21845,-18204,-14564,-10923,-7282,-3641,0,
      3641,7282,10922,14563,18204,21845,25485,29126,32767)
LERP,CLAMP,DIV=0x63d9072c,0x63d115f8,0x635d9da0
NEXT=0x63ae872c
CODE=((FORWARD,0x63ae5b8a),(INVERSE,0x63ae5c0a),(PARENT,NEXT),(0x63ae8754,0x63ae8794),
      (LERP,0x63d9074a),(CLAMP,0x63d11606),(DIV,0x635da022))
STACK,DATA,OUT,RETURN=(0x17580000+4096*i for i in range(4))
SP=STACK+0x800
OBJ,PARAM,STATE,DESC,LINK=[DATA+x for x in (0,0x80,0x300,0x580,0x700)]
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
MASK=2**32-1


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16674456 and sha256(raw).hexdigest()==SHA
    assert unpack_from("<19h",raw,KNOTS-BASE)==KEYS and unpack_from("<I",raw,SLOT-BASE)==(CURVES,)
    assert raw[CURVES+0x180-BASE:CURVES+0x1cc-BASE]==bytes(76)
    return raw


def evaluate(inverse, key, values):
    if inverse:
        assert all(a>=b for a,b in zip(values,values[1:]))
        key=min(values[0],max(values[-1],key))
        hi=min(18,bisect_right([-x for x in values],-key))
        coords,levels=values,KEYS
    else:
        hi=min(18,bisect_right(KEYS,key))
        coords,levels=KEYS,values
    assert 1<=hi<=18
    x0,x1,y0,y1=coords[hi-1],coords[hi],levels[hi-1],levels[hi]
    if x0==x1:
        result=y1
    else:
        numerator,span=(key-x1)*(y0-y1),x0-x1
        offset=abs(numerator)//abs(span)
        result=y1+(-offset if (numerator<0)!=(span<0) else offset)
    return result,(key,x1,x0,y1,y0)


class Replay:
    def __init__(self,raw):
        vm=self.vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        pages={page for a,b in CODE for page in range(a&~4095,((b-1)&~4095)+1,4096)}
        for page in pages|{KNOTS&~4095,CURVES&~4095,SLOT&~4095}:
            vm.mem_map(page,4096,5 if page in pages else 1)
            vm.mem_write(page,raw[page-BASE:page-BASE+4096])
        for page,perm in ((STACK,3),(DATA,1),(OUT,3),(RETURN,5)):
            vm.mem_map(page,4096,perm)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.memory)
        self.example=None
        self.cases=Counter()
        self.digest=sha256()

    def code(self,vm,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (FORWARD,INVERSE):
            self.entries.append((pc,vm.reg_read(REG[0]),vm.reg_read(REG[1])))
        if pc==LERP:
            args=[vm.reg_read(r) for r in REG[:4]]
            args+=unpack_from("<I",vm.mem_read(vm.reg_read(arm.UC_ARM_REG_SP),4))
            self.args.append(tuple(args))

    def memory(self,vm,kind,address,size,value,_):
        if SP-128<=address<address+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert OUT<=address<address+size<=OUT+4096
            self.writes.append((address-OUT,size,value&((1<<(size*8))-1)))
        else:
            assert (DATA<=address<address+size<=DATA+4096 or OUT<=address<address+size<=OUT+4096 or
                    any(lo<=address<address+size<=hi for lo,hi in (
                        (0x63ae5b8c,0x63ae5b94),(0x63ae5c0c,0x63ae5c10),
                        (0x63ae8794,0x63ae879c),(SLOT,SLOT+4),(KNOTS,KNOTS+38),
                        (CURVES+0x180,CURVES+0x1cc)))),hex(address)

    def reset(self):
        self.entries,self.args,self.writes=[],[],[]
        self.saved=[0x23710000+i for i in range(8)]
        self.vm.mem_write(STACK,b"\xa5"*4096)
        self.vm.mem_write(OUT,b"\xcc"*4096)
        for reg,value in zip(REG[4:12],self.saved,strict=True):
            self.vm.reg_write(reg,value)
        self.vm.reg_write(arm.UC_ARM_REG_SP,SP)
        self.vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)

    def finish(self,start,stop,ops,stores):
        vm=self.vm
        vm.emu_start(start|1,stop,count=3000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
        assert self.entries==[(entry,key&MASK,curve) for entry,key,curve,vals in ops]
        expected=[evaluate(entry==INVERSE,key,vals) for entry,key,curve,vals in ops]
        assert self.args==[tuple(n&MASK for n in arguments) for result,arguments in expected]
        assert self.writes==stores,(self.writes,stores)
        if stop==RETURN:
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and [vm.reg_read(r) for r in REG[4:12]]==self.saved
        assert vm.mem_read(SP-140,12)==bytes([165])*12 and vm.mem_read(SP,12)==bytes([165])*12
        self.digest.update(json.dumps([start,stop,self.entries,self.args,stores,vm.reg_read(REG[0])]).encode()+b"\n")
        self.cases[f"{start:#x}/{stop:#x}"]+=1
        return vm.reg_read(REG[0])

    def direct(self,entry,key,vals,offset):
        self.reset()
        curve=CURVES+offset
        self.vm.mem_write(curve,pack("<19H",*vals))
        self.vm.reg_write(REG[0],key&MASK)
        self.vm.reg_write(REG[1],curve)
        output=self.finish(entry,RETURN,[(entry,key,curve,vals)],[])
        assert output==evaluate(entry==INVERSE,key,vals)[0]&MASK

    def joined(self,mode,xy,codes,curves):
        self.reset()
        vm=self.vm
        def write(address,fmt,*values):
            vm.mem_write(address,pack("<"+fmt,*values))
        write(OBJ,"I",PARAM)
        write(OBJ+12,"I",STATE)
        write(PARAM+0x1a6,"B",mode)
        write(PARAM+0xa8,"2h",*xy)
        write(STATE+0x154,"2H",*codes)
        write(STATE+0x151,"B",0x7a)
        write(DESC+0x34,"I",LINK)
        write(DESC+0x18,"I",OUT+0x800)
        write(LINK+0x14,"2I",OUT,OUT+0x400)
        bases=(CURVES+0x180,CURVES+0x1a6)
        for base,curve in zip(bases,curves,strict=True):
            write(base,"19H",*curve)
        for r,v in enumerate((OBJ,DESC)):
            vm.reg_write(REG[r],v)
        operations=[]
        correction=any(codes)
        if correction:
            coord=[]
            for key,base,curve in zip(codes,bases,curves,strict=True):
                operations.append((INVERSE,key,base,curve))
                coord.append(evaluate(True,key,curve)[0])
        else:
            coord=list(xy)
        if mode==1:
            stores=[(0x412,2,coord[0]&65535),(0x414,2,coord[1]&65535),(0x411,1,0x7a),(0x410,1,0xcd)]
            self.finish(PARENT,RETURN,operations,stores)
        else:
            stores=[(0x20a,2,coord[0]&65535),(0x20c,2,coord[1]&65535)]
            if correction:
                stores += [(0x800,2,coord[0]&65535),(0x802,2,coord[1]&65535)]
            outputs=[]
            for key,base,curve in zip(coord,bases,curves,strict=True):
                operations.append((FORWARD,key,base,curve))
                outputs.append(evaluate(False,key,curve)[0])
            packed=self.finish(PARENT,NEXT,operations,stores)
            assert packed==(outputs[0]|(outputs[1]<<16))
            if correction and codes==(0,6000) and curves[1]==[65535-3401*i for i in range(19)]:
                actual_coord,=unpack_from("<h",vm.mem_read(OUT+0x20c,2))
                self.example=(codes[1],actual_coord,packed>>16)
                assert self.example==(6000,30966,5999)
        assert vm.mem_read(OUT+0x807,4)==bytes([204])*4


def main(path):
    replay=Replay(stock(path))
    curves=([0]*19, [65535-3401*i for i in range(19)], [49990-4220*(i//2) for i in range(19)],
            [65535]+[40123]*8+[2048]*8+[0,0])
    for curve in (*curves,[(i*13517+111)&65535 for i in range(19)]):
        for key in sorted({max(-32768,min(32767,k+delta)) for k in KEYS for delta in (-1,0,1,377)}):
            replay.direct(FORWARD,key,curve,0x180)
    for curve in curves:
        for key in sorted({0,65535,*[max(0,min(65535,k+delta)) for k in curve for delta in (-1,0,1,171)]}):
            replay.direct(INVERSE,key,curve,0x1a6)
    for mode,xy,codes,i in product((0,1,2),((-32768,32767),(152,-3641)),((0,0),(0,6000),(65222,0),(40123,2048),(1,65535)),range(4)):
        replay.joined(mode,xy,codes,(curves[i],curves[(i+1)%4]))
    assert replay.example==(6000,30966,5999)
    print(json.dumps({"image":SHA,"cases":replay.cases,"round_trip_example":replay.example,
                      "transcript":replay.digest.hexdigest()},sort_keys=True))


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions")
    main(sys.argv[1])
```

### membership.py

```python
"""Authenticate the stock calibration curve entries, lookup table and color caller."""
from pathlib import Path
from struct import unpack_from
import json
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CLAMP, CURVES, FORWARD, INVERSE, KNOTS, LERP, PARENT, SHA, SLOT, stock

REFS=("db7386ce","ae9df95c")
ROWS={
    FORWARD:(80,((0x63ae8710,0x63ae86a2),(0x63ae8722,0x63ae86a2),(0x63aea15e,0x63ae9e98),
        (0x63aea16c,0x63ae9e98),(0x63aea1ec,0x63ae9e98),(0x63aea1fc,0x63ae9e98),
        (0x63af90a8,0x63af8d6c),(0x63af90b8,0x63af8d6c),(0x63af9450,0x63af93c8),(0x63af9464,0x63af93c8))),
    INVERSE:(72,((0x63ae86e4,0x63ae86a2),(0x63ae86f4,0x63ae86a2),
        (0x63ae8774,0x63ae86a2),(0x63ae8782,0x63ae86a2))),
}


def main(path,index,refs):
    raw=stock(path)
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(a):
        i,=cs.disasm(raw[a-BASE:a-BASE+4],a,1)
        return i.mnemonic,i.op_str
    def relative(site,pool):
        return (site+4+unpack_from("<i",raw,pool-BASE)[0])&0xffffffff
    assert all(relative(site,pool)==KNOTS for site,pool in (
        (0x63ae5b58,0x63ae5b8c),(0x63ae5b6e,0x63ae5b90),(0x63ae5bf6,0x63ae5c0c)))
    pic=relative(0x63ae86b0,0x63ae8794)
    assert pic==0x645a21e4 and pic+unpack_from("<I",raw,0x63ae8798-BASE)[0]==SLOT
    assert unpack_from("<I",raw,SLOT-BASE)[0]==CURVES
    assert op(PARENT)==("ldr","r2, [r0]")
    for pc,target in ((0x63aea046,PARENT),(0x63ae5bd2,CLAMP),(0x63ae5b82,LERP),(0x63ae5c02,LERP)):
        assert op(pc)==("bl",f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert db.execute("select site_va,caller_va from call_edge where callee_va=?",(PARENT,)).fetchall()==[(0x63aea046,0x63ae9e98)]
        for va,(length,edges) in ROWS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[(length,"code","prologue")]
            found=db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(va,))
            assert list(found)==[(pc,owner,"bl") for pc,owner in edges]
            assert all(op(pc)==("bl",f"#{va:#x}") for pc,owner in edges)
    pinned=[]
    for ref in refs:
        commit=subprocess.check_output(["git","rev-parse",ref],text=True).strip()
        for name in ("leaf-functions","setting-functions","dag-functions-1","dag-functions-2"):
            rows=subprocess.check_output(["git","show",f"{commit}:docs/avcam-map/{name}.jsonl"],text=True).splitlines()
            assert all(int(str(json.loads(row)["va"]),0) not in ROWS for row in rows)
        for va in ROWS:
            result=subprocess.run(["git","grep","-ilE",f"{va:x}|{va:d}",commit,"--","docs/avcam-map","docs/map/sources","docs/evidence"],capture_output=True)
            assert result.returncode==1 and not result.stdout and not result.stderr
        pinned.append(commit)
    print(json.dumps({"image":SHA,"entries":{hex(k):v[0] for k,v in ROWS.items()},"checked":pinned},sort_keys=True))


if __name__=="__main__":
    main(sys.argv[1],sys.argv[2],sys.argv[3:] or REFS)
```
