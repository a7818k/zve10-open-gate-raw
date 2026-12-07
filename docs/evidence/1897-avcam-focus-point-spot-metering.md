# E1897 — Focus-point linked spot metering

The packaged ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Seven original calls target the 152-byte S9R candidate at `0x63badb68`. Its own two diagnostics name the computation and distinguish the AF area input from the spot-metering point input.

| Incoming fields | Original result or stopping point |
| --- | --- |
| Gate byte is zero | Returns zero, including when the two other inputs are outside the tested normal enumeration. |
| Gate is nonzero and spot-metering point is zero | Returns zero. |
| Gate is nonzero, point is one and AF area is 0 through 12 | Returns one for indices 3, 4 and 12. Returns zero for 0–2 and 5–11. |
| Gate is nonzero, point is one and AF area is above 12 | Stops before the original call at `0x63badb9a`, with the AF-area format `0x63f7a25a`. |
| Gate is nonzero and point is outside 0 and 1 | Stops before the original call at `0x63badbb8`, with the spot-metering-point format `0x63f7a29e`. |

Two original caller windows in the exposure code establish the inputs. The call at `0x63badfda` uses a word at record +0x210, a word at +0x278 and an unsigned byte at +0x274. The call at `0x63bae008` uses a constant point value of one with the same AF-area and gate fields. The grade is DECOMPILED for the function and LOCATED for the two verified formats out of thirteen in the EC tag. External diagnostic callees and behavior after those calls remain open. The replay assigns no physical AF-area names to the numerical indices.

## Reproduction

Save the Python blocks below as `verify.py` and `membership.py` together. Run the membership check from the project root against the corrected stock index. The numerical replay uses Unicorn 2.1.4 and Capstone 5.0.7.

```sh
python path/to/verify.py "$ORIL_IMAGE" > receipt.json
PYTHONPATH=. python path/to/membership.py "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The 144 complete returns preserve the stack pointer and r4. The 96 diagnostic-path runs stop at the actual call instruction. A further 48 windows check the original callers' three operands. Two extractions of the updater reproduced receipt SHA-256 `ec114c5990c962a4734520b789252b72a120947dc77c4ed444122ca4af2d0e6c`.

### verify.py

```python
"""Check the stock focus-point/spot-meter decision and its two prepared-record callers."""
from hashlib import sha256
from itertools import product
from pathlib import Path
import json
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_EXEC
from unicorn.arm_const import (
    UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_R0, UC_ARM_REG_R1,
    UC_ARM_REG_R2, UC_ARM_REG_R4, UC_ARM_REG_R6,
)

SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
BASE, ENTRY = 0x635c6000, 0x63badb68
STOP, SP, RECORD = 0x10000000, 0x10001800, 0x10002000
R0, R1, R2 = UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2
AF_FORMAT, POINT_FORMAT = 0x63f7a25a, 0x63f7a29e


def verify(image):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    for addr,field in ((AF_FORMAT,'AfArea'),(POINT_FORMAT,'aeSpotMeteringPoint')):
        label=f'EC: [EC] job_EC_CalcFocusPointLinkSpotMeterEnable : unknown {field}.'.encode()+b'\0'
        assert image[addr-BASE:addr-BASE+len(label)]==label
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    uc=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    for page in (0x63bad000,0x63bae000):
        uc.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
        uc.mem_write(page,image[page-BASE:page-BASE+4096])
    uc.mem_map(STOP,4096,UC_PROT_READ|UC_PROT_EXEC)
    uc.mem_map(STOP+4096,8192)
    original=uc.context_save()
    writes=[]
    uc.hook_add(UC_HOOK_MEM_WRITE,lambda _,kind,a,size,value,user: writes.append([a,size,value]))
    def start():
        uc.context_restore(original)
        uc.reg_write(UC_ARM_REG_SP,SP)
        uc.reg_write(UC_ARM_REG_LR,STOP|1)
        uc.reg_write(UC_ARM_REG_R4,0x13579bdf)
        writes.clear()
    def call_at(pc,target):
        ins=next(cs.disasm(image[pc-BASE:pc-BASE+4],pc))
        assert ins.mnemonic=='bl' and int(ins.op_str.lstrip('#'),0)==target
    returned=[]
    partial=[]
    for point,area,flag in product((0,1,2,255),(0,1,2,3,4,5,6,7,8,9,10,11,12,13,255),(0,1,128,255)):
        start()
        for r,v in ((R0,point),(R1,area),(R2,flag)):uc.reg_write(r,v)
        if flag and point not in (0,1):
            boundary,expected=0x63badbb8,POINT_FORMAT
        elif flag and point==1 and area>12:
            boundary,expected=0x63badb9a,AF_FORMAT
        else:
            boundary=STOP
            expected=int(bool(flag) and point==1 and area in (3,4,12))
        uc.emu_start(ENTRY|1,boundary,count=40)
        assert uc.reg_read(UC_ARM_REG_PC)==boundary and uc.reg_read(R0)==expected
        assert writes==[[SP-8,4,0x13579bdf],[SP-4,4,STOP|1]]
        if boundary==STOP:
            assert uc.reg_read(UC_ARM_REG_SP)==SP and uc.reg_read(UC_ARM_REG_R4)==0x13579bdf
            returned.append([point,area,flag,expected])
        else:
            call_at(boundary,0x6393ff0c)
            partial.append([point,area,flag,hex(boundary),hex(expected)])
    calls=[]
    for point,area,flag in product((0,1),(0,3,4,12),(0,1,0x80)):
        for begin,edge,fixed_point in ((0x63badfca,0x63badfda,False),(0x63badffe,0x63bae008,True)):
            start()
            uc.reg_write(UC_ARM_REG_R6,RECORD)
            for offset,size,value in ((0x210,4,point),(0x278,4,area),(0x274,1,flag),(0x20c,4,0x12345678)):
                uc.mem_write(RECORD+offset,value.to_bytes(size,'little'))
            uc.emu_start(begin|1,edge,count=10)
            args=[uc.reg_read(r) for r in (R0,R1,R2)]
            assert uc.reg_read(UC_ARM_REG_PC)==edge and not writes
            assert args==[1 if fixed_point else point,area,flag]
            call_at(edge,ENTRY)
            calls.append([hex(edge),args])
    return {'sha256':SHA,'complete_returns':returned,'report_stops':partial,'caller_stops':calls}


if __name__=='__main__':
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check index ownership, the two format strings and every direct caller of the decision."""
from pathlib import Path
import sys
from tools.research import avcam_shards
from verify import ENTRY, SHA, BASE, AF_FORMAT, POINT_FORMAT
from hashlib import sha256
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

image=Path(sys.argv[1]).read_bytes()
assert __debug__ and sha256(image).hexdigest()==SHA
with avcam_shards._connect(Path(sys.argv[2])) as db:
    signals=avcam_shards._signals(db)
    assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
    owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
    assert owners.get(ENTRY,'9R')=='9R'
    assert list(db.execute("select size,region,origins from function where va=?",(ENTRY,)))==[(152,'code','prologue')]
    sites={v for v, in db.execute("select site_va from call_edge where callee_va=? and kind='bl'",(ENTRY,))}
    assert sites=={0x63ba39c6,0x63badfda,0x63bae008,0x63bae3be,0x63bae3ea,0x63baefc8,0x63baeff8}
    formats={v for v, in db.execute("select distinct string_va from string_tag where tag='EC'")}
    assert len(formats)==13 and {AF_FORMAT,POINT_FORMAT}<=formats
cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for site in sites:
    ins=next(cs.disasm(image[site-BASE:site-BASE+4],site))
    assert ins.mnemonic=='bl' and int(ins.op_str.lstrip('#'),0)==ENTRY
print('S9R entry, seven original callers and two of thirteen EC formats verified')
```
