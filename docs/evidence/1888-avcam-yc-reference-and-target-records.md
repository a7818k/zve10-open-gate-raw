# E1888 — YC reference, target and count fields

This record covers the offline ILCE-6400 v2.00 ORIL image, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E1796 previously mapped size reports and identified the reference/target bookkeeping as a separate question. Three additional S9R tags qualify as LOCATED. The original routines below operate on fixture records for bank 0 or 1.

| Tag | Original instruction evidence | Tested formats |
| --- | --- | ---: |
| APL_REF | Starting at `0x637529f8`, the routine selects a 64-byte bank, clears its current index and three validity bytes at +4, +24 and +44, and selects a table-number byte. Source indices 0, 14 and 21 yield 2, 3 and 1 from the stock table. The all-ones selector assigns zero. Report bit 0 gates the core label. Separate windows check the current index, three numbered flags, and the table-number operand before its tail branch. | 4 of 7 |
| APL_TAR | Starting at `0x63752cb8`, the routine clears the two low bits of the first byte in an 84-byte bank, preserves the upper six, and zeroes four validity bytes at +4, +24, +44 and +64. Report bit 1 gates the core label. The current-index report reads the low two bits. A separate loop reports four numbered flag bytes at stride 20. | 3 of 5 |
| APL_ESR | The window at `0x637528bc` tests bit 7 of the report gate. It prepares the bank and a 12-byte stride before the first report. Two following windows independently load the current-index byte at +8 and the reference-count byte at +0. Asymmetric fixture values distinguish the two. | 3 of 11 |

The verifier runs 250 original instruction windows and compares ten complete format strings. It checks the resulting call arguments and ordered non-stack stores. Report-only windows vary record bytes independently to identify their source and width. In the initialization path the original clears the index and flag fields first. Each selected call is a stopping point. Logger execution, other formats, field producers outside these windows and live camera values remain open.

## Reproduction

Save the Python block below as `verify.py` and run it with Unicorn 2.1.4 and Capstone 5.0.7.

```sh
python verify.py path/to/av-cam.bin > receipt.json
```

Two separate extractions of the stock updater produced byte-identical receipts with SHA-256 `43d4fbe7576194afaf06eb26ce9fd63628abcab88e1b8ca3dda09b50b8a8e7f8`.

### verify.py

```python
"""Replay the numerical record fields of three YC reports in bounded original windows."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_MEM_WRITE, UC_PROT_READ, UC_PROT_EXEC
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_PC, UC_ARM_REG_SP,
)

BASE = 0x635C6000
SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
REF, TAR, ESR = 0x641D51A8, 0x641D5304, 0x641D52D8
GATE, TABLE, NUMBER = 0x644124EE, 0x63EE8E1F, 0x6445DFB8
SP = 0x10001000
R0,R1,R2,R3,R4,R5,R6,R7 = (UC_ARM_REG_R0,UC_ARM_REG_R1,UC_ARM_REG_R2,UC_ARM_REG_R3,
                            UC_ARM_REG_R4,UC_ARM_REG_R5,UC_ARM_REG_R6,UC_ARM_REG_R7)
LOGGER = 0x6393FF0C
FORMATS = {
    0x63EE841D: ('APL_REF','REFINFO__CORE'), 0x63EE8441: ('APL_REF','CURRENT_INDEX'),
    0x63EE8465: ('APL_REF','VALID_FLAG_%x'), 0x63EE8489: ('APL_REF','TABLE_NUMBER'),
    0x63EE8546: ('APL_TAR','TARINFO__CORE'), 0x63EE856A: ('APL_TAR','CURRENT_INDEX'),
    0x63EE858E: ('APL_TAR','VALID_FLAG_%x'), 0x63EE8345: ('APL_ESR','ESRMINFO_CORE'),
    0x63EE8369: ('APL_ESR','CURRENT_INDEX'), 0x63EE838D: ('APL_ESR','REFFRENCE_NUM'),
}


def verify(image):
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    for address,(tag,label) in FORMATS.items():
        expected=f'YC: [{tag}] {label} = 0x%x '.encode('ascii')+b'\0'
        assert image[address-BASE:address-BASE+len(expected)]==expected, hex(address)
    machine=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for page in (0x63752000,0x63ee8000):
        machine.mem_map(page,4096,UC_PROT_READ|UC_PROT_EXEC)
        machine.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (0x641d5000,0x64412000,0x6445d000,SP-4096):
        machine.mem_map(page,4096)
    initial=machine.context_save()
    writes=[]
    def on_write(uc,kind,address,size,value,user):
        if not SP-24<=address<SP:
            writes.append((address,size,value))
    machine.hook_add(UC_HOOK_MEM_WRITE,on_write)
    receipts=[]
    def run(start,stop,regs,values=(),args=(),stores=(),report=False):
        machine.context_restore(initial)
        machine.reg_write(UC_ARM_REG_SP,SP)
        for reg,value in regs.items(): machine.reg_write(reg,value)
        for address,value in values: machine.mem_write(address,bytes([value]))
        writes.clear()
        machine.emu_start(start|1,stop,count=48)
        assert machine.reg_read(UC_ARM_REG_PC)==stop,(hex(start),hex(stop))
        actual=tuple(machine.reg_read(r) for r in (R0,R1,R2)[:len(args)])
        assert actual==args and list(stores)==writes,(hex(start),actual,writes)
        if report:
            ins=next(decoder.disasm(image[stop-BASE:stop-BASE+4],stop))
            assert ins.mnemonic=='bl' and int(ins.op_str.lstrip('#'),0)==LOGGER
        receipts.append([hex(start),hex(stop),list(actual),list(writes)])
    for bank in (0,1):
        ref=REF+64*bank
        for index,flag in product((0,14,21,0xffffffff),(0,1,2,0xff)):
            number=0 if index==0xffffffff else image[TABLE-BASE+index]
            values=[(ref+offset,0xa5) for offset in (0,4,24,44)]
            values.extend(((GATE+1,flag),(NUMBER+bank,0xff)))
            stores=[(ref+offset,1,0) for offset in (0,4,24,44)]+[(NUMBER+bank,1,number)]
            enabled=bool(flag&1)
            run(0x637529f8,0x63752a42 if enabled else 0x63752a8c,
                {R0:index,R1:bank},values,(0x63ee841d,bank) if enabled else (),stores,enabled)
            assert number=={0:2,14:3,21:1,0xffffffff:0}[index]
            assert machine.mem_read(NUMBER+bank,1)==bytes([number])
            assert machine.reg_read(R4)==bank
            run(0x63752a7a,0x63752a84,{R4:bank},args=(0x63ee8489,number))
        for byte in (0,3,0x80,0xff):
            run(0x63752a46,0x63752a56,{R4:bank},[(ref,byte)],(0x63ee8441,byte),report=True)
            for which,(begin,end) in enumerate(((0x63752a5a,0x63752a60),(0x63752a64,0x63752a6a),
                                                 (0x63752a6e,0x63752a76))):
                run(begin,end,{R5:0x63ee8465,R6:ref},[(ref+4+20*which,byte)],
                    (0x63ee8465,which,byte),report=True)

        tar=TAR+84*bank
        for before,flag in product((0,3,0x83,0xfc),(0,1,2,0xff)):
            record=[(tar,before)]+[(tar+x,0xa5) for x in (4,24,44,64)]
            stores=[(tar,1,before&0xfc)]+[(tar+x,1,0) for x in (4,24,44,64)]
            enabled=bool(flag&2)
            run(0x63752cb8,0x63752cf6 if enabled else 0x63752d2a,
                {R0:bank},record+[(GATE+1,flag)],(0x63ee8546,bank) if enabled else (),stores,enabled)
            assert machine.reg_read(R7)==84*bank and machine.reg_read(R4)==TAR
            assert machine.reg_read(R5)==0 and machine.reg_read(R6)==bank
            run(0x63752cfa,0x63752d06,{R4:TAR,R7:84*bank,R5:0},[(tar,before)],
                (0x63ee856a,before&3),report=True)
        for which,byte in enumerate((0,0x80,0x55,0xff)):
            run(0x63752d0a,0x63752d22,{R4:which,R5:20*which,R6:bank},
                [(tar+4+20*which,byte)],(0x63ee858e,which,byte),report=True)
            loop_stop=0x63752d0a if which<3 else 0x63752d2a
            run(0x63752d26,loop_stop,{R4:which+1})
        for flag in (0,1,0x7f,0x80,0xff):
            enabled=bool(flag&0x80)
            run(0x637528bc,0x637528da if enabled else 0x63752920,
                {R4:bank},[(GATE,flag)],(0x63ee8345,bank) if enabled else (),report=enabled)
            if enabled:
                assert machine.reg_read(R5)==ESR and machine.reg_read(R7)==12*bank
        for index,count in product((0,3,0x80,0xff),(0,1,0x81,0xff)):
            rec=ESR+12*bank
            run(0x637528de,0x637528e6,{R5:ESR,R7:12*bank},[(rec+8,index),(rec,count)],
                (0x63ee8369,index),report=True)
            run(0x637528ea,0x637528f0,{R5:ESR,R7:12*bank},[(rec+8,index),(rec,count)],
                (0x63ee838d,count),report=True)
    for pc,mnemonic in [(0x63752a84,'pop.w'),(0x63752a88,'b.w')]:
        ins=next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        assert ins.mnemonic==mnemonic
        if mnemonic=='b.w': assert int(ins.op_str.lstrip('#'),0)==LOGGER
    return {'image_sha256':SHA,'cases':len(receipts),'formats':len(FORMATS),'windows':receipts}


if __name__=='__main__':
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```
