# E1875 — YC coefficient banks and lens-shading gain

The packaged ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at
0x635c6000, SHA-256
90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e.
The two exact prologue rows belong to S9R in the corrected
58,144-function denominator.

| Entry | Indexed bytes | Exact caller evidence | Complete cases |
| --- | ---: | --- | ---: |
| 0x63d41126 | 106 | BL 0x6394de3c in 0x6394d8b8, with the YC focus/zoom/iris source literal | 48 |
| 0x63983538 | 144 | BL 0x63985ee8 in 0x63985de8, with the YC SHD lens-mount gain source literal | 231 |

## Two signed coefficient banks

r0 points to aligned input and r1 to a separate aligned 84-byte
output. The original caps the unsigned count at input +0x49 to 16.
The two input rows contain s16 entries at +0x00 and +0x20. For
each live entry v it writes low15(floor((v+64)/128)). This uses a
signed arithmetic shift after adding the positive bias. Exact half
ties round toward positive infinity, and negative encoded results
are masked to 15 bits. The two output rows each have 21 u16 entries
at +0x00 and +0x2a. The original writes each pair in first-row,
second-row order, then zero-fills pairs through index 20. On return,
r0 is input plus 2*(capped count+1). This residual register is a
local observation, with no public return meaning inferred.

All 48 cases check 42 ordered output writes and surrounding canaries.
Counts 0, 1, 2, 8, 15, 16, 17 and 255 test both sides of the cap.
The signed rows exercise extrema, half ties and neighboring values
in both halves. The nearby 0x63d41178 clearing leaf is a distinct
native entry without an exact index row and receives no credit.

## Lens-shading gain parameter

r0 points to a staged record. If the byte at +0xcc equals 16, the
two signed halfwords a and b come from +0xb4 and +0xc2. Otherwise
they come from +0xae and +0xb8. The admitted values have a≤16384.
With d=16384−b, the ratio t is zero for d≤0. Otherwise it is the
low u16 of the native unsigned quotient 16*(16384−a)/d.

The original pointer slot 0x645a99a8 selects calibration record
0x64335c58. The verifier places nominal fixture bytes l,h,z at
+0x2b3,+0x2b4,+0x2b5 and admits l≤h. Let zc=min(9,max(5,z)).
The return is 9 if l=h or t<l, zc if t≥h and l<h, and
zc+floor((9−zc)*(h−t)/(h−l)) otherwise. The nonnegative
interpolation numerator makes the original signed divide agree
with floor. The helper has no non-stack writes.

The 231 exact native returns distinguish both field layouts, zero
and negative first divisors, ratio narrowing, endpoint equality,
equal thresholds, both gain clamps, and all outputs 5 through 9.
The verifier checks original divider operands and native return.
Calibration production, other threshold ordering, field units and
physical shading effects are outside this bounded numerical domain.

## Reproduction and accounting

Both rows support SPEC_READY for the local contracts above. The
same YC caller context is reused without credit to the signed or
unsigned shared divider, the original caller, an unindexed leaf,
or an earlier E1873 operator. No overlap was found in the tracked
evidence on main 7652d80, #278 at 6ea3694, the available prior refs,
or the 123 checked ledger and proposal paths.

Run python verify.py "$ORIL_IMAGE" with Unicorn 2.1.4. At the repository
root use Capstone 5.0.7 and run
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" [prior-ledger ...].
The membership check pins the original image and corrected index
metadata and independently resolves both original BLs and caller
references. Both 279-case receipts match SHA-256
43fba2d992a64dc5a4819724a4e3411cbbbfe328fb75d44b1db64ad4320fbcc7.

### verify.py

```python
"""Replay YC signed bank conversion and lens-shading gain selection."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=(),stack_bytes=None,caller_stack_word=False):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if caller_stack_word and kind==u.UC_MEM_READ and (addr,n)==(SP,4):
            return
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


from itertools import product
from struct import pack_into

BANK = 0x63d41126
GAIN = 0x63983538
CAL_SLOT, CAL = 0x645a99a8,0x64335c58
UDIV, SDIV = 0x635d9b28,0x635d9da0
DIV = (UDIV,0x635da034)


def bank_cases():
    traces=[]
    for count,i in product((0,1,2,8,15,16,17,255),range(6)):
        source=bytearray(b"\xa5"*0x4a)
        source[0x49]=count
        left=tuple(((-257,-193,-192,-191,-65,-64,-63,0,63,64,65,191,192,193,32767,-32768)
                    [(j+i)%16]) for j in range(16))
        right=tuple(-value if value!=-32768 else 32767 for value in left[::-1])
        pack_into("<16h",source,0,*left)
        pack_into("<16h",source,32,*right)
        expected=b"\xa5"*88
        expected=bytearray(expected)
        writes=[]
        capped=min(count,16)
        for j in range(21):
            for row,values in enumerate((left,right)):
                output=((values[j]+64)//128)&0x7fff if j<capped else 0
                offset=2*j+42*row
                pack_into("<H",expected,offset,output)
                writes.append((DEST+offset,2,output))
        ret,actual,_,pcs,(memory,),_=replay(BANK,{0:A,1:DEST},((BANK,0x63d41178),),
            readonly=((A,A+len(source)),),scratch=((DEST,DEST+len(expected)),),
            staged=((A,source),(DEST,b"\xa5"*len(expected))),limit=550,stack_bytes=12)
        assert actual==writes and memory==expected
        assert ret==A+2*(capped+1) and pcs[-1]==0x63d41176
        traces.append((count,i,ret-A,sha256(memory).hexdigest()))
    return traces


def shading_cases():
    traces=[]
    assert unpack_from("<I",orig(CAL_SLOT,4))[0]==CAL
    for mode,(offset_a,offset_b),(lower,upper,level) in product((0,16,17),
        ((0,0),(4096,0),(10240,0),(0,16384),(0,18000),(-4096,0),
         (4096,-16384),(12800,0),(15872,0),(0,16383),(-7000,15160)),
        ((0,20,4),(8,16,7),(12,19,8),(16,16,6),(17,22,13),(5,27,9),(12,21,5))):
        left=(offset_a,offset_b) if mode==16 else (8000,128)
        right=(offset_a,offset_b) if mode!=16 else (8000,128)
        record=bytearray(0xcd)
        for offset,value in ((0xb4,left[0]),(0xc2,left[1]),(0xae,right[0]),(0xb8,right[1])):
            pack_into("<h",record,offset,value)
        record[0xcc]=mode
        div=16384-offset_b
        numerator=(16384-offset_a)*16
        ratio=(numerator//div)&0xffff if div>0 else 0
        bound=min(9,max(5,level))
        if upper==lower or ratio<lower:
            expected=9
        elif ratio>=upper:
            expected=bound
        else:
            expected=bound+(9-bound)*(upper-ratio)//(upper-lower)
        ret,writes,calls,pcs,_,_=replay(GAIN,{0:A},((GAIN,0x639835be),DIV),
           readonly=((A,A+len(record)),(CAL+0x2b3,CAL+0x2b6)),
           original=((CAL_SLOT,CAL_SLOT+4),(0x639835c0,0x639835c8)),
           staged=((A,record),(CAL+0x2b3,bytes((lower,upper,level)))),
           calls=(UDIV,SDIV),stack_bytes=96,limit=440)
        assert not writes and ret==expected and pcs[-1] in (0x639835b4,0x639835b8,0x639835bc)
        wanted=[(UDIV,numerator,div)] if div>0 else []
        if lower<upper and lower<=ratio<upper:
            wanted.append((SDIV,(9-bound)*(upper-ratio),upper-lower))
        assert [(pc,args[0],args[1]) for pc,args in calls]==wanted
        traces.append((mode,offset_a,offset_b,lower,upper,level,ratio,ret))
    return traces


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"coefficient_banks":bank_cases(),
                      "shading_gain":shading_cases()},separators=(",",":")))
```

### membership.py

```python
"""Check exact arithmetic membership, stock calibration edges, source context and overlap."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS={0x63d41126:106,0x63983538:144}
BL=((0x6394de3c,0x6394d8b8,0x63d41126),(0x63985ee8,0x63985de8,0x63983538))
SOURCES=((0x6394d8b8,0x63f1fd43,b"YC: focus_ratio"),
         (0x63985de8,0x63f2639b,b"YC: SHD::job_LensMountSHD_GainCalc:"))


def verify(image,index,prior):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    with shards._connect(index) as db:
        data=shards._signals(db)
        owner=shards._propagate(shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        for address,size in ROWS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(address,)).fetchall()==[
                (size,"code","prologue")]
            assert owner.get(address,"9R")=="9R"
        for site,caller,target in BL:
            assert insn(site)==("bl",f"#{target:#x}")
            assert db.execute("SELECT 1 FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=? AND kind='bl'",
                              (site,caller,target)).fetchone()
        for caller,va,label in SOURCES:
            assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",(caller,va)).fetchone()
            assert image[va-BASE:va-BASE+len(label)]==label
    matcher=re.compile(r"(?<!\w)(?:"+"|".join(s for va in ROWS for s in (hex(va),str(va)))+r")(?!\w)",re.I)
    for path in prior:
        assert not matcher.search(path.read_text()), f"possible address overlap in {path}"
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,
            "indexed_rows":{hex(va):size for va,size in ROWS.items()},
            "direct_bl":[hex(site) for site,_,_ in BL],"overlap_inputs":len(prior)}


if __name__=="__main__":
    image,index,*prior=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,prior),indent=2))
```
