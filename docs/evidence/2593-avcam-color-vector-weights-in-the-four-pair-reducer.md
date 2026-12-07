# E2593 — Q8 color weights in the four-pair reducer

Two [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) S9R functions reproduce their original numerical returns inside separately bounded photographic reducer continuations. The stock preset-5 tail at 0x63d94bf2 enters 0x63aec288. That caller uses the same four coefficient pair producers as [E2587](2587-avcam-color-lane-coefficient-and-signed-calibration-interpolation.md), in order 0, 1, 3, 2, then calls the reducer at 0x63aec352. The reducer reaches allocation at 0x63d90622 before the paths verified here. The replay starts each continuation with aligned private typed records and numerical vectors. Allocation and release are outside the executed windows. No guest call is replaced.

| Fixed key | Native entry | Index bytes | Native instructions | Branch outcomes | Prior on both pins |
| --- | --- | ---: | ---: | ---: | --- |
| 0x63d90394 | 0x63d90394 | 134 | 60/60 | 12/12 | E7020 DECOMPILED |
| 0x63d90446 | 0x63d90444 | 88 | 35/35 ordinary | 4/4 | E7020 DECOMPILED |

The 88-byte immutable row extends beyond the ordinary return of its native entry. The separate exception-cleanup continuation is outside the tested numerical contract. Both exact rows support scoped SPEC_READY. Neither enclosing preset-5 owner gets a grade change. The already mature coefficient-vector wrappers also receive no credit.

## Numerical continuations

The original 0x63d90540–0x63d90594 suffix calls into its vector preparation and then invokes 0x63d90394 at 0x63d90554. The latter uses the unsigned high halfword of a packed axis and four unsigned threshold halfwords. It produces three independent Q8 weights that sum to 256. Invalid or equal knot pairs and lower inputs select the first vector. The first interval interpolates between the first and intermediate vectors, the middle interval selects the intermediate vector, and the final interval interpolates to the second vector. A strict high-end cutoff selects the second vector. The oracle checks every threshold at equality and both adjacent values.

The original 0x63d90666–0x63d90686 suffix constructs a native three-word descriptor and calls pair blend at 0x63d90682. Its nested BL at 0x63d904a6 reaches the original 0x63d90444. The ramp transforms its unsigned high-halfword axis, independently reads the unsigned low-halfword origin, and evaluates the positive transformed difference against its two unsigned knots. Descending and equal knots or an axis transform at or below the origin yield zero. Otherwise, the difference is clamped between the two knots and converted to Q8 by unsigned truncating division. The two stock calibration gates are independently crossed, so the corpus covers the ordinary fallback and the enabled three-entry table transform.

The first suffix exercises both values 3 and 4 admitted by the original preset-five selector clamp. Value 3 copies its fourth input vector. Value 4 reaches the pair ramp before the three-way blend. The second suffix uses the independently predicted intermediate vector from the first. The unsigned packed axis, low-halfword origin, near-unity coefficient pairs, and thresholds are explicit typed fixtures. The result is a composition of stock arithmetic windows, and does not establish a continuous allocator-to-free execution or acquisition of those coefficient values in a running camera.

## Replay

Each stock extract passes 3,456 cases, each replayed with code and store observers and in a separate VM without hooks. Every case verifies both suffix continuations, the three weight halfwords, the complete intermediate and final two-lane outputs, the unchanged inputs, and the destination and stack guards. Both receipts have SHA-256 1106189e58446f8f34ecd5812aafa2301ba01ef88b5979cf4879ba7de30a73be.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_vector_reducer; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_vector_reducer.py` | `1106189e58446f8f34ecd5812aafa2301ba01ef88b5979cf4879ba7de30a73be` |

## color_vector_reducer.py

```python
"""Replay allocation-free suffixes of the stock four-pair photographic reducer."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack,pack_into,unpack_from
import json
import sqlite3
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256,verify_index

BASE=0x635c6000
OUTER=0x63d90540
OUTER_END=0x63d90594
FINAL=0x63d90666
FINAL_END=0x63d90686
WEIGHTS=0x63d90394
RAMP=0x63d90444
GATE,CONFIG=0x643349b8,0x64338060
SLOTS={0x645a3cb4:GATE,0x645a5c48:CONFIG}
STACK,OBJECT,TABLE,VECTORS,TEMP,OUT=range(0x28200000,0x28206000,4096)
SP=STACK+0x800
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
FENCES=((OUTER,OUTER_END),(FINAL,FINAL_END),(WEIGHTS,0x63d9041a),(0x63d9041a,0x63d9042c),
        (0x63d9043e,0x63d90494),(0x63d9049e,0x63d90520),(0x63d9052a,0x63d9052e),
        (0x63d115f8,0x63d11606),(0x635d9b28,0x635d9e8c),
        (0x63ad5c10,0x63ad5c40),(0x63ad5c58,0x63ad5cd6),(0x63d90206,0x63d9020c),
        (0x63ad5a04,0x63ad5a8e),(0x63d90114,0x63d90122),(0x63d8e18c,0x63d8e19a))
ROWS={WEIGHTS:(WEIGHTS,134,0x63d9041a),0x63d90446:(RAMP,88,0x63d90494)}

def weights(axis,knots):
    a0,a1,b0,b1=knots
    if a1<=a0 or b1<=b0 or axis<=a0:
        return (256,0,0)
    if axis<=a1:
        mix=256*(axis-a0)//(a1-a0)
        return (256-mix,0,mix)
    if axis<=b0:
        return (0,0,256)
    if axis<=b1:
        mix=256*(axis-b0)//(b1-b0)
        return (0,mix,256-mix)
    return (0,256,0)

def transform(axis,table_enabled):
    if table_enabled:
        knots=(24576,16384,8192)
        ordinates=(10500,16000,22000)
        slopes=(1024,768,512)
        for k,y,m in zip(knots,ordinates,slopes):
            if axis>k:
                return max(1,y-((axis-k)*m+1024)//2048)
        return ordinates[-1]+((knots[-1]-axis)*slopes[-1]+1024)//2048
    if axis>0x6428:
        return 0x2d08-(axis-0x6428+2)//4
    if axis>0x5028:
        return 0x3500-(102*(axis-0x5028)+128)//256
    if axis>0x4000:
        return 0x4000-(174*(axis-0x4000)+128)//256
    return 0x4000+(293*(0x4000-axis)+128)//256

def ramp(axis,origin,knots,table_enabled):
    lo,hi=knots
    value=transform(axis,table_enabled)
    if hi<=lo or value<=origin:
        return 0
    return 256*(min(hi,max(lo,value-origin))-lo)//(hi-lo)

def blend(vectors,coefficients):
    return tuple(sum(value*weight for value,weight in zip(lane,coefficients))>>8
                 for lane in zip(*vectors))

class Replay:
    def __init__(self,image,traced):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        self.traced=traced
        executable={p for lo,hi in FENCES for p in range(lo&-4096,(hi+4095)&-4096,4096)}
        for p in executable|{x&-4096 for x in (*SLOTS,*SLOTS.values())}:
            vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in executable else 0))
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        vm.mem_map(STACK,0x6000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        self.pcs=set()
        self.edges=set()
        if traced:
            vm.hook_add(u.UC_HOOK_CODE,self.observe)
            vm.hook_add(u.UC_HOOK_MEM_WRITE,self.observe_write)
    def observe(self,vm,pc,size,data):
        assert any(lo<=pc and pc+size<=hi for lo,hi in FENCES),hex(pc)
        self.pcs.add(pc)
        if self.previous is not None:
            self.edges.add((self.previous,pc))
        self.previous=pc
        if pc in (WEIGHTS,RAMP,0x63d9048e,0x63d90492):
            self.events.append((pc,vm.reg_read(REG[0])))
    def observe_write(self,vm,access,addr,size,value,data):
        assert SP-0x300<=addr<addr+size<=SP+0x40 or TEMP<=addr<addr+size<=TEMP+8 or OUT<=addr<addr+size<=OUT+8,(hex(addr),size)
    def word(self,addr):
        return unpack_from("<I",self.vm.mem_read(addr,4))[0]
    def run(self,entry,stop,registers):
        vm=self.vm
        self.events=[]
        self.previous=None
        vm.mem_write(STACK,b"\xb8"*4096)
        for i,reg in enumerate(REG):
            vm.reg_write(reg,registers.get(i,0x51000000+i))
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        try:
            vm.emu_start(entry|1,stop,count=5000)
        except u.UcError as error:
            raise RuntimeError(hex(vm.reg_read(a.UC_ARM_REG_PC))) from error
        assert vm.reg_read(a.UC_ARM_REG_PC)==stop
        assert vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert bytes(vm.mem_read(STACK,SP-0x300-STACK))==b"\xb8"*(SP-0x300-STACK)
    def case(self,axis,origin,thresholds,k0,k1,gate_state,selection,salt):
        vm=self.vm
        table_enabled=gate_state==3
        packed=axis<<16|origin
        vm.mem_write(GATE,bytes((gate_state&1,)))
        vm.mem_write(GATE+0x630,bytes(4))
        cfg=bytearray(0x100)
        cfg[0]=gate_state>>1
        cfg[0x1f]=3
        pack_into("<3H",cfg,0x48,24576,16384,8192)
        pack_into("<3H",cfg,0x20,10500,16000,22000)
        pack_into("<3H",cfg,0x98,1024,768,512)
        vm.mem_write(CONFIG,bytes(cfg))
        values=tuple((4096+101*i+salt,3967-53*i+salt*3) for i in range(4))
        vectors=b"".join(pack("<2i",*v) for v in values)
        vm.mem_write(VECTORS,vectors+b"\xac"*32)
        coefficient=bytearray(b"\x76"*0x40)
        pack_into("<4I",coefficient,0,*(VECTORS+8*i for i in range(4)))
        coefficient[0x10]=2
        pack_into("<4H",coefficient,0x1a,*thresholds)
        pack_into("<4H",coefficient,0x22,*k0,*k1)
        pack_into("<I",coefficient,0x2c,selection)
        vm.mem_write(TABLE,bytes(coefficient))
        obj=pack("<3I",OBJECT+0x40,TABLE,packed)
        vm.mem_write(OBJECT,obj)
        vm.mem_write(OBJECT+0x40,pack("<I",OBJECT+0x44))
        vm.mem_write(TEMP,b"\xa1"*64)
        vm.mem_write(OUT,b"\xa2"*64)
        wc=weights(axis,thresholds)
        pair_ratio=ramp(axis,origin,k1,table_enabled)
        tmp=values[3] if selection==3 else blend(values[2:],(256-pair_ratio,pair_ratio))
        expected=blend((*values[:2],tmp),wc)
        self.run(OUTER,OUTER_END,{4:TEMP,5:OBJECT,6:OUT})
        assert bytes(vm.mem_read(TEMP,64))==pack("<2i",*tmp)+b"\xa1"*56
        assert bytes(vm.mem_read(OUT,64))==pack("<2i",*expected)+b"\xa2"*56
        assert unpack_from("<3H",vm.mem_read(SP+2,6))==(wc[2],wc[1],wc[0])
        if self.traced:
            assert [v for pc,v in self.events if pc==0x63d90492] == ([] if selection==3 else [pair_ratio])
            assert sum(pc==WEIGHTS for pc,_ in self.events)==1
        tail_ratio=ramp(axis,origin,k0,table_enabled)
        final=blend((values[0],expected),(256-tail_ratio,tail_ratio))
        vm.mem_write(TEMP,pack("<2i",*expected)+b"\xa1"*56)
        vm.mem_write(OUT,b"\xa2"*64)
        self.run(FINAL,FINAL_END,{4:OBJECT,5:VECTORS,6:TEMP,7:packed,8:OUT})
        assert bytes(vm.mem_read(OUT,64))==pack("<2i",*final)+b"\xa2"*56
        if self.traced:
            assert [v for pc,v in self.events if pc==0x63d90492] == [tail_ratio]
        assert bytes(vm.mem_read(TEMP,64))==pack("<2i",*expected)+b"\xa1"*56
        assert bytes(vm.mem_read(VECTORS,64))==vectors+b"\xac"*32
        assert bytes(vm.mem_read(TABLE,64))==coefficient and bytes(vm.mem_read(OBJECT,12))==obj
        return (wc,tmp,expected,final,pair_ratio,tail_ratio)

def validate_inputs(image_path,index_path):
    image=Path(image_path).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    for slot,address in SLOTS.items():
        assert unpack_from("<I",image,slot-BASE)==(address,)
    index=Path(index_path).resolve()
    identity=verify_index(index)
    with sqlite3.connect(index.as_uri()+"?mode=ro",uri=True) as db:
        for key,(entry,size,end) in ROWS.items():
            assert db.execute("select va,size,region,origins from function where va between ? and ?",(entry,key|1)).fetchall()==[(key,size,"code","prologue")]
        assert db.execute("select site_va,caller_va from call_edge where callee_va=?",(WEIGHTS,)).fetchall()==[(0x63d90554,0x63d90530)]
        assert db.execute("select site_va,caller_va from call_edge where callee_va=?",(RAMP,)).fetchall()==[(0x63d904a6,0x63d9049e)]
        for target,edges in ((0x63d904d2,((0x63d90544,0x63d90530),)),
                             (0x63d9052e,((0x63d9065c,0x63d905fc),)),
                             (0x63d905fc,((0x63ad36e6,0x63ad3628),(0x63aec352,0x63aec288)))):
            assert tuple(db.execute("select site_va,caller_va from call_edge where callee_va=? order by site_va",(target,)))==edges
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    tail,=md.disasm(image[0x63d94bf2-BASE:0x63d94bf6-BASE],0x63d94bf2)
    assert (tail.mnemonic,tail.op_str)==("b.w","#0x63aec288")
    return image,identity

def main():
    image,identity=validate_inputs(*sys.argv[1:])
    a0,a1,b0,b1=10000,16000,21000,28000
    axes=tuple(sorted({0x4000,0x5028,0x6428,30000,*[x+d for x in (a0,a1,b0,b1) for d in (-1,0,1)]}))
    points=((a0,a1,b0,b1),(a0,a0,b0,b1),(a0,a1,b0,b0))
    tests=product(axes,(2500,12000,22000),points,((0,16000),(100,100),(8000,20000)),range(4),(3,4))
    observed,control=Replay(image,True),Replay(image,False)
    digest=sha256()
    cases=0
    for axis,origin,knots,kr,gate_state,selection in tests:
        args=(axis,origin,knots,kr,kr[::-1] if kr[0]!=kr[1] else (0,20000),gate_state,selection,cases%17)
        got=observed.case(*args)
        assert control.case(*args)==got
        digest.update(repr((args,got)).encode())
        cases+=1
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    coverage={}
    branch_coverage={}
    for key,(entry,size,end) in ROWS.items():
        expected={i.address for i in md.disasm(image[entry-BASE:end-BASE],entry)}
        missing=expected-observed.pcs
        assert not missing, list(map(hex,sorted(missing)))
        coverage[hex(key)]=len(expected)
        branches=[i for i in md.disasm(image[entry-BASE:end-BASE],entry)
                  if i.mnemonic.removesuffix(".w") in ("bls","bhi","bhs")]
        required={(i.address,dest) for i in branches
                  for dest in (i.address+i.size,int(i.op_str.removeprefix("#"),16))}
        assert required<=observed.edges
        branch_coverage[hex(key)]=len(required)
    print(json.dumps({"image":IMAGE_SHA256,"index":identity,"cases_each_profile":cases,
                      "native_starts":coverage,"explicit_branch_edges":branch_coverage,"digest":digest.hexdigest()},sort_keys=True,indent=2))

if __name__=="__main__":
    main()
```
