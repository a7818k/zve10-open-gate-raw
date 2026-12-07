# E1789 — APS-C and frame-size crop selection

The original ILCE-6400 2.00 av-cam.bin is 16,674,456 bytes,
SHA-256 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e.
The image base is 0x635c6000. The original-code runs use Python 3.15.2 and
Unicorn 2.1.4. Capstone 5.0.7 identifies the original instruction bounds.
Save the Python block below as `reproduce.py` and supply the pinned image.

```sh
python reproduce.py --image /path/to/av-cam.bin --out /tmp/crop-checks.json
```

This runs 240 cases at the original crop computation entry and 1,440 at
each raw checker. It maps original code windows, original PC-relative
literals, read-only request and settings fixtures, and a private stack.
The dependent object pointer at 0x6434ca5c is constructed. Its word +0xfc
is varied through 0, 1 and 0x100. Unmapped fetch at 0x10002000 establishes
an original return. Unmapped fetch at 0x6393ff0c is a boundary before the
common logger. No platform, queue, RPC, MMIO or service code runs.

## Local crop computation

The helper at 0x63dc42f0 receives capture mode, APS-C selection and frame-size
selection in r0, r1 and r2. It returns the following value in r0:

| Capture mode | Condition | Returned crop value |
| --- | --- | ---: |
| 0x1f | Dependent object word +0xfc is zero | 1 |
| 0x1f | Dependent object word +0xfc is nonzero | 2 |
| 0x20 | Any tested APS-C, frame-size or object value | 2 |
| Other | APS-C selection is 1 and frame-size selection is 1 | 1 |
| Other | APS-C selection is 2 | 1 |
| Other | Remaining APS-C and frame-size combinations | 0 |

Only capture mode 0x1f reads the dependent object. Values with bit 8 set
distinguish full-width selector and gate tests from low-byte equivalents.
The complete checker computes the crop value from saved state. It does
not replace either command's setter or apply a crop to image data.

## Checker-local behavior

| Command | Real Thumb checker | Primary compare PC | Current word | Primary format | Function name pointer |
| --- | --- | --- | --- | --- | --- |
| 0x40d2 APS-C mode | 0x63bd99c9 | 0x63bd99f8 | 0x64407e28 | 0x63f816ba | 0x63f861e6 |
| 0x40d4 Imager frame size | 0x63bd9a65 | 0x63bd9a94 | 0x64407e2c | 0x63f8172c | 0x63f864b9 |

Both callbacks use marker 1 to enter settings checks. Markers 0, 2 and
255 return without settings reads. Each compares a full current word
against message byte +8, or against zero when the dependent object word
is nonzero. A primary mismatch reaches its own formatter first, with
r2=current and r3=effective request. At equality the callback computes
the derived crop selector and compares it with byte 0x64407e30 at PCs
0x63bd9a1c and 0x63bd9ab8 respectively. The crop mismatch path calls the
same helper a second time and reaches 0x6393ff0c with format 0x63f816f2,
its own checker-name pointer, the cached byte and the recomputed value.

Each 1,440-case callback run yields 860 returns, 480 primary mismatch
boundaries and 100 derived-value mismatch boundaries. The fixture
records every original PC and tracked read, plus PC and r0–r3 at each
stop. The setters remain LOCATED. Their known prefix reaches the original
update helper at 0x63d403e0, which was not executed here.

AF Area with Comparison still reaches the 0x63bdfce0 service boundary.
Movie Format still reaches the 0x63d3aaca validation boundary before its
later effects. Focus Hold still reaches 0x638ea4cc on the release branch.
This evidence gives no additional command maturity to those rows.

## Dashboard attribution
The entries `0x63bd99c8` and `0x63bd9a64` match the raw Thumb checker pointers and the indexed 156-byte candidates. Both belong to shard 9R at `DECOMPILED` maturity. The helper enters at `0x63dc42f0`, two bytes before an indexed prologue. It receives no function credit. Three diagnostic tags gain `DECOMPILED` maturity. Their associated command records retain their previous states.

## Complete replay

```python
"""Offline original crop selector and two checker paths, independent of service callers."""
import argparse
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from

import unicorn as u
from unicorn import arm_const as a

SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, TABLE = 0x635c6000, 0x645773c8
HELPER, GETTER, CTXGETTER, LOGGER = 0x63dc42f0, 0x63921cc0, 0x63be0c7c, 0x6393ff0c
MSG, STACK, RET, OBJECT = 0x10000000, 0x10001000, 0x10002000, 0x10003000
CTX, HEAD = 0x64407c40, 0x6434ca54
CROP, APS, FRAME, MODE = CTX+0x1f0, CTX+0x1e8, CTX+0x1ec, CTX+0x90
REGS = (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)
ROWS = {
    0x40d2: (0x63be0e9d, 0, 0x63bd99c9, APS, "CheckSetAPSCMode", "e_apsc_mode", 0x63bd9a4a, 0x63bd9a64),
    0x40d4: (0x63be0e01, 0, 0x63bd9a65, FRAME, "CheckSetImagerFrameSize", "e_set_img_frame_size", 0x63bd9ae6, 0x63bd9b00),
}

def run(image, entry, end, literals, registers, given):
    cpu = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code = ((entry,end),(HELPER,HELPER+0x36),(GETTER,GETTER+6),(CTXGETTER,CTXGETTER+6))
    rom = (*code,(GETTER+8,GETTER+12),(CTXGETTER+8,CTXGETTER+12),literals)
    pages = {}
    def map_range(start,stop,perms,original=False):
        for page in range(start&~4095,(stop+4095)&~4095,4096):
            if page in pages:
                assert pages[page]==perms
                continue
            pages[page]=perms
            cpu.mem_map(page,4096,perms)
            if original:
                cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    for start,end in rom:
        map_range(start,end,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    fixture_ranges=((HEAD+8,HEAD+12),(OBJECT+0xfc,OBJECT+0x100),
                    (MSG+8,MSG+9),(MODE,MODE+4),(APS,APS+4),(FRAME,FRAME+4),(CROP,CROP+1))
    for lo,hi in fixture_ranges:
        map_range(lo,hi,u.UC_PROT_READ)
    map_range(STACK,STACK+4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    cpu.mem_write(HEAD+8,pack("<I",OBJECT))
    for addr, width, value in given:
        cpu.mem_write(addr,value.to_bytes(width,"little"))
    for reg,value in (*zip(REGS,registers),(a.UC_ARM_REG_SP,STACK+0x800),(a.UC_ARM_REG_LR,RET|1)):
        cpu.reg_write(reg,value)
    event={"reads":[],"pcs":[]}
    def inst(machine,pc,size,_):
        assert any(lo<=pc and pc+size<=hi for lo,hi in code),hex(pc)
        event["pcs"].append(pc)
    def mem(machine,kind,addr,width,value,_):
        if STACK<=addr and addr+width<=STACK+4096:
            return
        assert kind==u.UC_MEM_READ
        assert any(lo<=addr and addr+width<=hi for lo,hi in (*rom,*fixture_ranges)),hex(addr)
        if any(lo<=addr and addr+width<=hi for lo,hi in fixture_ranges):
            event["reads"].append([addr,width])
    cpu.hook_add(u.UC_HOOK_CODE,inst)
    cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    try:
        cpu.emu_start(entry|1,0,count=120)
    except u.UcError as e:
        assert e.errno==u.UC_ERR_FETCH_UNMAPPED,str(e)
    else:
        raise AssertionError("Expected unmapped return or logger boundary")
    event["stop"]=cpu.reg_read(a.UC_ARM_REG_PC)
    event["regs"]=[cpu.reg_read(reg) for reg in REGS]
    assert event["stop"] in (RET,LOGGER)
    return event

def selector(mode, aps, frame, gate):
    if mode==0x1f:
        return 2 if gate else 1
    if mode==0x20:
        return 2
    return int(frame==1) if aps==1 else int(aps==2)

def ptr(image,fmt):
    pattern=fmt.encode()+b"\0"
    at=image.index(pattern)
    assert image.find(pattern,at+1)==-1
    return BASE+at

def verify(image):
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    assert unpack_from("<I",image,GETTER+8-BASE)[0]+GETTER+6==HEAD
    assert unpack_from("<I",image,CTXGETTER+8-BASE)[0]+CTXGETTER+6==CTX
    rows={row[0]:row for i in range(285) if (row:=unpack_from("<IIII",image,TABLE-BASE+i*16))}
    assert len(rows)==285
    helper=[]
    states=list(product((0,0x1e,0x1f,0x20,0x21),(0,1,2,0x101),(0,1,2,0x101),(0,1,0x100)))
    for mode,aps,frame,gate in states:
        result=run(image,HELPER,HELPER+0x36,(HELPER,HELPER+0x36),
                   (mode,aps,frame,0),[(OBJECT+0xfc,4,gate)])
        need=[[HEAD+8,4],[OBJECT+0xfc,4]] if mode==0x1f else []
        assert result["stop"]==RET and result["regs"][0]==selector(mode,aps,frame,gate)
        assert result["reads"]==need
        helper.append({"fixture":[mode,aps,frame,gate],**result})
    checkers={}
    for cid,(handler,flag,checker,own,name,tag,end,literal_end) in ROWS.items():
        assert rows[cid]==(cid,handler,flag,checker)
        nameptr=ptr(image,name)
        directfmt=ptr(image,f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d")
        cropfmt=ptr(image,"FW: LiroSeq ParamCheckErr@%s[cap_crop_type] cur:%d req:%d")
        receipt=[]
        for mode,aps,frame,gate in states:
            expected=selector(mode,aps,frame,gate)
            old=aps if own==APS else frame
            for marker,request,cached in ((0,0xff,0xff),(2,0xff,0xff),(255,0xff,0xff),
                   (1,old&255,expected),(1,old&255,(expected+1)&255),(1,(old^1)&255,expected)):
                r=run(image,checker&~1,end,(end,literal_end),(MSG,marker,0,0),
                      [(MODE,4,mode),(APS,4,aps),(FRAME,4,frame),(CROP,1,cached),
                       (OBJECT+0xfc,4,gate),(MSG+8,1,request)])
                if marker!=1:
                    assert r["stop"]==RET and not r["reads"]
                elif old!=(effective:=0 if gate else request):
                    assert r["stop"]==LOGGER and r["regs"]==[directfmt,nameptr,old,effective]
                    assert HELPER not in r["pcs"]
                elif cached!=expected:
                    assert r["stop"]==LOGGER and r["regs"]==[cropfmt,nameptr,cached,expected]
                    assert r["pcs"].count(HELPER)==2
                else:
                    assert r["stop"]==RET and r["pcs"].count(HELPER)==1
                receipt.append({"fixture":[mode,aps,frame,gate,marker,request,cached],**r})
        checkers[hex(cid)]=receipt
    return dict(source_sha256=SHA,command_updates={},helper=helper,checkers=checkers)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image",type=Path,required=True)
    parser.add_argument("--out",type=Path,required=True)
    args=parser.parse_args()
    result=verify(args.image.read_bytes())
    args.out.write_text(json.dumps(result,separators=(",",":"))+"\n")
    print(len(result["helper"]),"helper cases and",
          sum(len(x) for x in result["checkers"].values()),"checker cases")

if __name__=="__main__":
    main()
```
