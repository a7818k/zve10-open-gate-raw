# E1956 — YC coefficient surface and capture adapter arguments

Stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Both native starts have unique S9R rows in the corrected 58,144-function index.

| Entry | Indexed bytes | Direct stock edges | Result |
| --- | ---: | --- | --- |
| `0x6397fd3c` | 432 | Incoming BLs `0x6398057c`, `0x63980cb0`; three calls to E1873's signed interpolator | SPEC_READY for the prepared numeric domain |
| `0x63d45eac` | 44 | Incoming BLs `0x639a0a50`, `0x639a0b64`, `0x639a0c04`; outgoing BL `0x63d45ed0` to `0x6394d8b8` | LOCATED for original argument preparation |

E1873 records the first routine as the caller of the already-credited interpolator. The second routine connects the named stock `YC: api_YC_CaptureAfterDev` caller to E1875's `YC: focus_ratio` coefficient routine. No prior grade is transferred to a caller or callee.

**Credit correction.** E1873 held the signed interpolator at `0x63d419a8`. Its first SPEC_READY credit is recorded in [E2073](2073-avcam-yc-signed-interpolation-and-capture-adapter.md), which reconciles the historical counts and verifies the YC caller.

## Coefficient surface

The original pointer slot `0x645a57f8` selects a prepared calibration record. Its 15 byte ordinates at +0x3c are laid out as five groups of three. The first-axis knots are five u8 fields at +0x50, and the second-axis knots are three s16 fields at +0x56. The request contains s16 coordinates at +0/+2 and byte indices `i,j` at +4/+5. This contract admits increasing knots, indices `0..4` and `0..2`, and in-interval coordinates wherever the adjacent knots are used.

At `(i,j)=(4,2)` the original takes the last ordinate. At other points with `j=2` it interpolates on the first axis alone, and with `i=4` it interpolates on the second axis alone. Other cells perform two rounded first-axis interpolations and then a rounded second-axis interpolation. The independent oracle rounds the signed change to nearest with half ties away from zero at each interpolation. The replay checks the original helper arguments as well as the final byte.

The stock pointer slot `0x645a8420` selects the second prepared record. If its +0x16 byte has bit 6 set or its +0x1f byte equals 0x11, the original copies the **unscaled** coefficient and the request bytes +6 through +9 to the private result record. The result base is the original pointer read through slot `0x645a6094` plus 0x2c80. The five exact output offsets are +0x58, then +0x4d through +0x50. Otherwise the result record is untouched.

The calibration byte at +0x55 selects the return scaling. Selectors 1 and 2 take the denominator/numerator bytes at request offsets (+6,+7) or (+8,+9), respectively. A nonzero denominator D produces `floor((coefficient × numerator + floor(D/2)) / D)`, narrowed to u8. Unselected modes and a zero denominator preserve the original coefficient. The native return restores SP and r4–r11. All three original pointer values are loaded from the image. The referenced records are private fixtures, and their calibration producers and downstream photographic effects are outside the contract.

## Capture argument preparation

Before entering the coefficient consumer at the exclusive stop `0x63d45ed0`, the original adapter assembles argument registers from the second input record. r0 and r2 are its zero-extended bytes at +0x10/+0x11. r1 and r3 are its zero-extended halfwords at +0x0e/+0x02. The first two outgoing stack words are the zero-extended first-record halfwords +0x28c/+0x288, followed by the incoming r2 and r3 words. The consumer and remaining caller behavior are outside this proof.

## Reproduction

Run from the repository root with the pinned main commit in local Git history. Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected first-party index with xrefs. Set `PACKET` to the directory containing both scripts. The replay verifies exact endpoints, read/write ranges, and the result record and nearby sentinels. Two independently extracted stock images gave matching receipts across 1,080 full surface returns, 2,160 native interpolator invocations and 81 adapter stops. Receipt SHA-256 is `bad3e7c049bbef528cd0979d2c7321c5b8673035dfbb3d84d44154c611a15014`. The membership check verifies nine exact BLs, both source labels and prior credit against pinned main `21ac1d48`, which includes the E1873 caller citation and the peer leaf ledger. Additional local address-ledger files can be passed after the index. PR heads #389, #390 and #391 were separately checked during preparation and are optional for reproduction.

Save the Python blocks below as `verify.py` and `membership.py` in `PACKET`. To build a fresh stock index, run `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/round24-index` and set `AVCAM_INDEX` to the resulting `avcam_map.sqlite`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Replay a stock YC coefficient surface and a capture argument adapter."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SURFACE, ADAPTER, STOP = 0x6397fd3c, 0x63d45eac, 0x63d45ed0
CAL, MODE, RESULT = 0x644226c8, 0x6433bc70, 0x6435f8b8
POINTERS = {0x645a57f8:CAL, 0x645a8420:MODE, 0x645a6094:RESULT-0x2c80}
STACK, SRC, AUX, RET = (0x10000000+i*4096 for i in range(4))
SP = STACK+0x800
REGS = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def read_image(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data)==SIZE and sha256(data).hexdigest()==SHA
    return data


def replay(image, entry, stop, code, data, fixtures, registers, read_ranges, write_ranges):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    def pages(ranges):
        return {p for a,b in ranges for p in range(a&~4095,(b+4095)&~4095,4096)}
    code_pages = pages(code)
    for p in code_pages | pages(data) | {RET}:
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in code_pages or p==RET else 0))
        if p != RET:
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for a in (STACK,SRC,AUX,CAL,MODE,RESULT):
        p = a&~4095
        access = u.UC_PROT_READ|(u.UC_PROT_WRITE if a in (STACK,RESULT) else 0)
        vm.mem_map(p,4096,access)
        vm.mem_write(p,b"\xa5"*4096)
    for a,b in fixtures:
        vm.mem_write(a,b)
    seeded = [registers.get(i,0x56780000+i) for i in range(13)]
    for reg,value in zip(REGS,seeded):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    calls,writes,reads = [],[],[]
    def pcs(machine,address,size,_):
        assert any(a<=address<address+size<=b for a,b in code),hex(address)
        if address==0x63d419a8:
            args = [vm.reg_read(r) for r in REGS[:4]]
            y1, = unpack("<h",vm.mem_read(vm.reg_read(arm.UC_ARM_REG_SP),2))
            calls.append(tuple(args+[y1]))
    def accesses(machine,kind,address,size,value,_):
        ranges = read_ranges+data if kind==u.UC_MEM_READ else write_ranges
        assert any(a<=address<address+size<=b for a,b in ranges),(hex(address),size)
        if not SP-0x100<=address<SP:
            (reads if kind==u.UC_MEM_READ else writes).append((address,size))
    vm.hook_add(u.UC_HOOK_CODE,pcs)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,accesses)
    vm.emu_start(entry|1,stop,count=1500)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
    if stop==RET:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in REGS[4:12]]==seeded[4:12]
    return vm,calls,reads,writes


def interpolate(key,a,b,y0,y1):
    if a==b:
        return y0
    n = (key-a)*(y1-y0)
    q = (abs(n)+(b-a)//2)//(b-a)
    return y0+(-q if n<0 else q)


def surface(image):
    for slot,value in POINTERS.items():
        assert unpack("<I",image[slot-BASE:slot-BASE+4])==(value,)
    output = sha256()
    calls_total = 0
    total = 0
    code=((SURFACE,0x6397fedc),(0x63d41986,0x63d419c2),(0x635d9b28,0x635da034))
    data=((0x6397fedc,0x6397feec),)+tuple((a,a+4) for a in POINTERS)
    for i,j,position,gate,scale,zero_divisor in product(range(5),range(3),range(3),range(3),range(4),range(2)):
        cal = bytearray(b"\0"*0x5c)
        x = (1,9,17,25,33)
        y = (4,12,20)
        values = [((t*29+17*(position+1)) ^ (t*3))&255 for t in range(15)]
        cal[0x3c:0x4b] = bytes(values)
        cal[0x50:0x5a] = bytes(x)+bytes([scale])+pack("<hh",*y[:2])
        cal[0x5a:0x5c] = pack("<h",y[2])
        xq,yq=x[i]+(4*position if i<4 else 0),y[j]+(4*position if j<2 else 0)
        d1,d2=(0,0) if zero_divisor else (5,7)
        request=pack("<hhBBBBBB",xq,yq,i,j,d1,11,d2,4)
        args=[]
        def interp(*parameters):
            args.append(parameters)
            return interpolate(*parameters)
        if (i,j)==(4,2):
            base=values[14]
        elif j==2:
            base=interp(xq,x[i],x[i+1],values[3*i+2],values[3*i+5])
        elif i==4:
            base=interp(yq,y[j],y[j+1],values[12+j],values[13+j])
        else:
            low=interp(xq,x[i],x[i+1],values[3*i+j],values[3*i+j+3])
            high=interp(xq,x[i],x[i+1],values[3*i+j+1],values[3*i+j+4])
            base=interp(yq,y[j],y[j+1],low,high)
        mode=bytearray(0x20)
        if gate==1:
            mode[0x16]=0x40
        elif gate==2:
            mode[0x1f]=0x11
        divisor,numerator={1:(d1,11),2:(d2,4)}.get(scale,(0,0))
        expected=((base*numerator+divisor//2)//divisor)&255 if divisor else base
        vm,calls,reads,writes=replay(image,SURFACE,RET,code,data,
             [(SRC,request),(CAL,bytes(cal)),(MODE,bytes(mode))],{0:SRC},
             ((SRC,SRC+10),(CAL+0x3c,CAL+0x5c),(MODE+0x16,MODE+0x17),(MODE+0x1f,MODE+0x20),
              (SP-0x100,SP)),((SP-0x100,SP),(RESULT+0x4d,RESULT+0x51),(RESULT+0x58,RESULT+0x59)))
        assert calls==args
        assert vm.reg_read(REGS[0])==expected
        assert writes==([(RESULT+0x58,1)]+[(RESULT+off,1) for off in range(0x4d,0x51)] if gate else [])
        record=bytearray(b"\xa5"*0x60)
        if gate:
            record[0x58]=base
            record[0x4d:0x51]=request[6:10]
        assert bytes(vm.mem_read(RESULT,len(record)))==record
        calls_total += len(calls)
        total += 1
        output.update(bytes([expected])+record)
    return {"native_returns":total,"interpolator_calls":calls_total,"outcome_sha256":output.hexdigest()}


def adapter(image):
    result=sha256()
    values=(0,1,127,128,255,256,0x7fff,0x8000,0xffff)
    for j in range(81):
        h=[values[(j*t+t*t)%len(values)] for t in (1,2,4,5)]
        b=[(j*t)&255 for t in (29,241)]
        a,o=bytearray(0x28e),bytearray(0x12)
        for index,item in zip((0x288,0x28c),h[:2]):
            a[index:index+2]=pack("<H",item)
        for index,item in zip((2,0xe),h[2:]):
            o[index:index+2]=pack("<H",item)
        o[0x10:]=bytes(b)
        x,y=0xfedcab00+j,0x10203000-j
        vm,calls,reads,writes=replay(image,ADAPTER,STOP,((ADAPTER,STOP),),(),
            [(SRC,bytes(a)),(AUX,bytes(o))],{0:SRC,1:AUX,2:x,3:y},
            ((SRC+0x288,SRC+0x28e),(AUX,AUX+0x12)),((SP-40,SP),))
        assert reads==[(SRC+0x28c,2),(AUX+0x10,1),(AUX+0x11,1),(AUX+0xe,2),(AUX+2,2),(SRC+0x288,2)]
        assert not calls and not writes
        regs=(b[0],h[3],b[1],h[2])
        assert tuple(vm.reg_read(r) for r in REGS[:4])==regs
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-40
        stack=pack("<4I",h[1],h[0],x,y)
        assert bytes(vm.mem_read(SP-40,16))==stack
        result.update(pack("<4I",*regs)+stack)
    return {"call_boundary_stops":81,"argument_sha256":result.hexdigest()}


if __name__=="__main__":
    image=read_image(sys.argv[1])
    print(json.dumps({"image_sha256":SHA,"surface":surface(image),"adapter":adapter(image)},indent=2))
```

### membership.py

```python
"""Verify exact S9R owners and stock imaging caller edges."""
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, SURFACE, ADAPTER, read_image

ROWS={SURFACE:432,ADAPTER:44}
EDGES=(
    (0x6398057c,0x6398047a,SURFACE),
    (0x63980cb0,0x639809f8,SURFACE),
    (0x6397fe12,SURFACE,0x63d419a8),
    (0x6397fe54,SURFACE,0x63d419a8),
    (0x6397fe72,SURFACE,0x63d419a8),
    (0x639a0a50,0x639a0a20,ADAPTER),
    (0x639a0b64,0x639a0b34,ADAPTER),
    (0x639a0c04,0x639a0bd4,ADAPTER),
    (0x63d45ed0,ADAPTER,0x6394d8b8),
)
LABELS={
    (0x639a0bd4,0x63f2a719):b"YC: api_YC_CaptureAfterDev",
    (0x6394d8b8,0x63f1fd43):b"YC: focus_ratio",
}
BASELINE="21ac1d48ad4e272deff008008519baac4bfffb00"
CONTEXT="docs/evidence/1873-avcam-yc-rounding-and-yknee-recurrence.md"


def main():
    image=read_image(sys.argv[1])
    db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
    signals=avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58_144
    owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
    for va,size in ROWS.items():
        assert owners.get(va,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
            (size,"code","prologue")]
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,caller,target in EDGES:
        assert db.execute("select kind from call_edge where site_va=? and caller_va=? and callee_va=?",
                          (site,caller,target)).fetchall()==[("bl",)]
        ins,=d.disasm(image[site-BASE:site-BASE+4],site)
        assert (ins.mnemonic,int(ins.op_str[1:],0))==("bl",target)
    for (caller,address),label in LABELS.items():
        assert db.execute("select 1 from string_ref where string_va=? and function_va=?",
                          (address,caller)).fetchall()==[(1,)]
        assert image[address-BASE:].split(b"\0",1)[0].startswith(label)

    pattern="|".join(fr"(?<![0-9a-f])(?:0x)?{va:08x}(?![0-9a-f])|(?<![0-9]){va}(?![0-9])"
                     for va in ROWS)
    candidates="|".join(item for va in ROWS for item in (f"{va:08x}",str(va)))
    result=subprocess.run(["git","grep","-i","-n","-E",candidates,BASELINE,"--",
                           "docs/avcam-map","docs/evidence"],capture_output=True,text=True)
    assert result.returncode==0,result.stderr
    only,=[line for line in result.stdout.splitlines()
           if re.search(pattern,line.split(":",3)[3],re.I)]
    assert only.startswith(f"{BASELINE}:{CONTEXT}:")
    assert "(0x6397fe12,0x6397fd3c,0x63d419a8)" in only,only
    for name in sys.argv[3:]:
        assert re.search(pattern,Path(name).read_text(),re.I) is None,name
    print(json.dumps({"image_sha256":SHA,"denominator":58144,"shard":"9R",
      "rows":{hex(va):size for va,size in ROWS.items()},
      "verified_bl_edges":[[hex(v) for v in edge] for edge in EDGES],
      "prior_context":CONTEXT,"baseline_ref":BASELINE,"optional_ledgers":len(sys.argv)-3},indent=2))


if __name__=="__main__":
    main()
```
