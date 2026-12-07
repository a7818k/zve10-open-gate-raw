# E1892 — Subject counts, square regions and color ranges

The stock ILCE-6400 v2.00 ORIL image has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, size 16,674,456 bytes and base `0x635c6000`. The three S9R tags below occur in stock photographic subject-record reports. Their `LOCATED` grades cover specific original operands and decisions. E1813 covers tracking frame width classes. The new EDTSA windows start after that width decision and exercise independent box and color checks.

| Tag | Original behavior in the tested window | Distinct formats tested |
| --- | --- | ---: |
| DETSA | At `0x63764914` the original copies the subject-count byte at record +24 to stack +28 and sets r5 to 8. Starting at `0x637649c0`, a count from 0 through 8 bypasses the report. A count from 9 through 255 is forwarded to the report unchanged. A separate post-call window writes 8 into the stack byte. | 1 of 9 |
| ATTR | The byte count at record +4 passes the local count test only for 1 through 8. A separate window at `0x63766994` selects the region report when an earlier result equals 17. The tested producer for that value remains outside the window. | 2 of 10 |
| EDTSA | Starting at `0x63764ed0`, a face box must fit both dimensions and have equal extents to reach the next check. The report receives x and y in registers and both extents on the stack. At `0x63764f18` the subsequent checks admit angles 0–2, node values 3–14 and nonzero hue, saturation and value ranges. The first failing field supplies its matching format. | 6 of 19 |

The 1,366 windows include all 256 subject-count bytes, three distinct frame shapes, equal and unequal box extents, exact boundaries and ordered color-field comparisons. They stop at the original report call or the original continuation. The verifier checks all nine NUL-terminated strings, call targets, outgoing operands and ordered writes. The earlier DETSA dependency, reporter bodies, image pixels and the remainder of the subject-processing routines are outside this evidence.

## Reproduction

Save the following block as `verify.py` and run it with Python, Unicorn 2.1.4 and Capstone 5.0.7.

```sh
python verify.py path/to/av-cam.bin > receipt.json
```

The first fixture omitted a read-only literal pool and stopped on an unmapped read. The verifier now maps that page from the same image. Two independent extractions then reproduced SHA-256 `99b10d0a148ee8704ce7bd8a87b104ca896084ea060a8852a3c37ea90f32dfd2`.

### verify.py

```python
"""Replay ordinary face-count and subject-region decisions in isolated stock CPU windows."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_EXEC
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_PC, UC_ARM_REG_SP,
)

BASE = 0x635C6000
SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
SP, RECORD = 0x10000800, 0x10001000
R0, R1, R2, R3, R4, R5 = (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5)
LOG = 0x63763EB4
LABELS = {
    0x63EEBF87: '[TRK]: [DETSA] PARAM ERR !! face_num : %d',
    0x63EEC978: '[FACE]: [ATTR] Face Num Error',
    0x63EEC9B0: '[FACE]: [ATTR] Face Region Error',
    0x63EEC204: '[TRK]: [EDTSA] face : [%d, %d, %d, %d]',
    0x63EEC22B: '[TRK]: [EDTSA] angle : %d',
    0x63EEC245: '[TRK]: [EDTSA] node : %d',
    0x63EEC25E: '[TRK]: [EDTSA] hue_range : %d',
    0x63EEC27C: '[TRK]: [EDTSA] saturation_range : %d',
    0x63EEC2A1: '[TRK]: [EDTSA] value_range : %d',
}


def verify(image):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    for address,label in LABELS.items():
        expected=label.encode('ascii')+b'\0'
        assert image[address-BASE:address-BASE+len(expected)]==expected
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for page in (0x63764000,0x63766000):
        uc.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
        uc.mem_write(page,image[page-BASE:page-BASE+4096])
    uc.mem_map(0x63765000,4096,UC_PROT_READ)
    uc.mem_write(0x63765000,image[0x63765000-BASE:0x63766000-BASE])
    uc.mem_map(SP-0x800,8192)
    original=uc.context_save()
    stores=[]
    uc.hook_add(UC_HOOK_MEM_WRITE,lambda _,kind,a,s,v,user: stores.append((a,s,v)))
    result=[]
    def run(start,stop,regs,data=(),args=(),writes=(),target=None):
        uc.context_restore(original)
        uc.reg_write(UC_ARM_REG_SP,SP)
        for r,v in regs.items(): uc.reg_write(r,v)
        for a,size,value in data: uc.mem_write(a,value.to_bytes(size,'little'))
        stores.clear()
        uc.emu_start(start|1,stop,count=60)
        assert uc.reg_read(UC_ARM_REG_PC)==stop,(hex(start),hex(stop))
        actual=tuple(uc.reg_read(r) for r in (R0,R1,R2,R3)[:len(args)])
        assert actual==args and stores==list(writes),(hex(start),actual,stores)
        if target:
            ins=next(cs.disasm(image[stop-BASE:stop-BASE+4],stop))
            assert ins.mnemonic=='bl' and int(ins.op_str.lstrip('#'),0)==target
        result.append((hex(start),hex(stop),actual,list(stores)))
    for count in range(256):
        run(0x63764914,0x63764922,{R4:RECORD},[(RECORD+24,1,count),(RECORD+4,4,17)],
            writes=[(SP+0x1c,1,count)],target=0x63c01d7c)
        assert uc.reg_read(R5)==8
        run(0x637649c0,0x637649ce if count>8 else 0x637649d6,{R5:8},
            [(SP+0x1c,1,count)],(3,0x63eebf87,count) if count>8 else (),
            target=LOG if count>8 else None)
        if count>8:
            run(0x637649d2,0x637649d6,{R5:8},writes=[(SP+0x1c,1,8)])
        in_range=1<=count<=8
        run(0x63766962,0x63766974 if in_range else 0x6376695c,{R3:count},
            args=() if in_range else (2,0x63eec978,count),target=None if in_range else LOG)
    for value in (0,1,16,17,18,255):
        run(0x63766994,0x6376695c if value==17 else 0x637669a2,{R0:value},
            args=(2,0x63eec9b0,17) if value==17 else (),target=LOG if value==17 else None)
    for count in (0,1,7,8,9,16):
        in_range=1<=count<=8
        run(0x6376694c,0x63766974 if in_range else 0x6376695c,{R4:RECORD,R0:0},
            [(RECORD+4,1,count)],() if in_range else (2,0x63eec978,count),
            target=None if in_range else LOG)
    for frame_width,frame_height in ((16,12),(12,16),(16,16)):
        for x,y,w,h in product((0,3,12),(0,4,12),(4,8,16),(4,8,16)):
            setup=[(SP+0x10,2,frame_width),(SP+0x14,2,x),(SP+0x16,2,y),(SP+0x18,2,w),(SP+0x1a,2,h)]
            accepted=x+w<=frame_width and y+h<=frame_height and w==h
            run(0x63764ed0,0x63764f18 if accepted else 0x63764f12,{R3:frame_height},setup,
                () if accepted else (3,0x63eec204,x,y),
                [] if accepted else [(SP,4,w),(SP+4,4,h)],None if accepted else LOG)
    for angle,node,hue,sat,value in product((0,2,3),(2,3,14,15),(0,1),(0,127),(0,255)):
        fields=((0x1c,angle),(0x1d,node),(0x24,hue),(0x25,sat),(0x26,value))
        choices=((angle>2,0x63eec22b,angle),(not 3<=node<=14,0x63eec245,node),
                 (hue==0,0x63eec25e,hue),(sat==0,0x63eec27c,sat),(value==0,0x63eec2a1,value))
        report=next(((a,v) for selected,a,v in choices if selected),None)
        run(0x63764f18,0x63764f66 if report else 0x63765010,{},
            [(SP+off,1,v) for off,v in fields],(3,*report) if report else (),target=LOG if report else None)
    return {'sha256':SHA,'windows':len(result),'observations':result}


if __name__=='__main__':
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```
