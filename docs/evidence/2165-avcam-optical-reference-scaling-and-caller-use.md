# E2165 — Focal-record scaling and two halfword publications

The E1990 and E2126 photographic geometry caller at `0x63805dfc` loads an unsigned halfword from its source record at +0x1b4 immediately before both calls to `0x63cfdbd0`. Calls at `0x63805ff6` and `0x63806008` are the only indexed BLs to this 88-byte Thumb prologue entry. Each original continuation performs unsigned division by its live r6 value and stores the resulting halfword at destination +0x510 or +0x300, respectively.

The arithmetic replay starts inside `0x63cfdbd0` at `0x63cfdbe2`, after the original provider call. It stages the already-returned halfword at stack +0x76, the focal operand in r4, and a prepared saved r4 and LR for the original epilogue. The independent positive-domain oracle computes `d = source // 10` and `q = (433 × focal + d // 2) // d`. The original executes unsigned division for the first quotient, signed division for the second and a halfword extraction at return. The admitted fixtures keep the denominator positive and the output representable as u16. The verifier authenticates exact division operands, the original halfword and epilogue reads, exact r0 and the restored SP and saved r4.

Two separate replays start at the original caller continuations with the measured q supplied as r0. They independently check the stock division and exact halfword store against `q // scale`, preserve neighboring bytes and stop at the next instruction. The arithmetic and caller windows are separate prepared starts. Neither provider dispatch nor a whole containing caller executes. Native observations support UNMAPPED → LOCATED for the exact 88-byte entry. The provider's meaning, incoming runtime domains and other local paths remain open.

## Reproduction

Run from the repository root. Save both scripts together in `PACKET`. Use Unicorn, Capstone and the corrected 58,144-function index with original call edges. The required ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each independent extraction returned from 264 post-provider arithmetic fixtures and reached 528 separate caller-store stops. Receipt SHA-256 is `98cbe6c29a0c5ffea4e4c6d3e55d0d6ff15262d2a0c5d5f2b24ebd2d4f628596`. Membership defaults to merged `cec10191`. The local check also ran both extractions with explicit refs `cec10191 016e3213` after the index argument.

### verify.py

```python
"""Run the post-provider focal scaling arithmetic and original stores."""
import hashlib
import json
from pathlib import Path
import struct
import sys

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, WINDOW = 0x63cfdbd0, 0x63cfdbe2
UDIV, SDIV = 0x635d9b28, 0x635d9da0
STOP, STACK, DEST = 0x100000, 0x200000, 0x300000
SP = STACK+0x800


def stock(path):
    image = Path(path).read_bytes()
    assert len(image) == 16674456 and hashlib.sha256(image).hexdigest() == SHA
    return image


def run(image, entry, stop, ranges, regs, scratch, reads, writes, calls):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in sorted({pc & ~4095 for lo,hi in ranges for pc in range(lo,hi)}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for page in (STACK,DEST):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for address,data in scratch:
        vm.mem_write(address,data)
    for register,value in regs:
        vm.reg_write(register,value)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    observed_reads, observed_writes, observed_calls, stops = [],[],[],[]

    def code(machine, pc, width, unused):
        if pc == stop:
            stops.append(pc)
            machine.emu_stop()
        else:
            assert any(lo<=pc<pc+width<=hi for lo,hi in ranges),hex(pc)
            if pc in (UDIV,SDIV):
                observed_calls.append((pc,machine.reg_read(a.UC_ARM_REG_R0),
                                       machine.reg_read(a.UC_ARM_REG_R1)))

    def memory(machine, access, address, width, value, unused):
        pc = machine.reg_read(a.UC_ARM_REG_PC)
        if access == u.UC_MEM_READ:
            observed_reads.append((pc,address,width))
            assert observed_reads == reads[:len(observed_reads)]
        else:
            observed_writes.append((pc,address,width,value))
            assert observed_writes == writes[:len(observed_writes)]

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,0,count=2000)
    assert stops == [stop]
    assert observed_reads == reads and observed_writes == writes and observed_calls == calls
    return vm


def check(image, focal, source, scale):
    denominator = source//10
    numerator = 433*focal + denominator//2
    result = numerator//denominator
    assert 0<denominator and 0<=result<=0xffff
    vm = run(image,WINDOW,STOP,((WINDOW,0x63cfdbf0),(0x63cfdbf0,0x63cfdc02),
                                (0x63cfdc04,0x63cfdc08),(UDIV,0x635da022)),
             [(a.UC_ARM_REG_R4,focal)],
             [(SP+0x76,struct.pack('<H',source)),(SP+0x88,struct.pack('<II',0x51627384,STOP|1))],
             [(0x63cfdbe4,SP+0x76,2),(0x63cfdc06,SP+0x88,4),(0x63cfdc06,SP+0x8c,4)],[],
             [(UDIV,source,10),(SDIV,numerator,denominator)])
    assert vm.reg_read(a.UC_ARM_REG_R0)==result
    assert vm.reg_read(a.UC_ARM_REG_R4)==0x51627384 and vm.reg_read(a.UC_ARM_REG_SP)==SP+0x90
    stored = result//scale
    for start,pc,offset in ((0x63805ffa,0x63806000,0x510),(0x6380600c,0x63806012,0x300)):
        data = b'\xa5'*32
        address = DEST+offset
        vm = run(image,start,pc+4,((start,pc+8),(UDIV,0x635d9da0)),
                 [(a.UC_ARM_REG_R0,result),(a.UC_ARM_REG_R6,scale),(a.UC_ARM_REG_R4,DEST)],
                 [(address-16,data)],[],[(pc,address,2,stored)],[(UDIV,result,scale)])
        assert bytes(vm.mem_read(address-16,32)) == data[:16]+struct.pack('<H',stored)+data[18:]
        assert vm.reg_read(a.UC_ARM_REG_R0)==stored and vm.reg_read(a.UC_ARM_REG_SP)==SP
    return result,stored


def main(path):
    image = stock(path)
    cases = [(f,s,k) for f in (1,17,23,35,50,85,135,200)
             for s in (50,59,60,61,69,70,419,420,1023,10000,65535)
             for k in (1,3,9)]
    results = [check(image,*case) for case in cases]
    print(json.dumps(dict(sha256=SHA,entry=hex(ENTRY),window=hex(WINDOW),
                          arithmetic_returns=len(cases),store_windows=2*len(cases),results=results),
                     sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Check stock photographic callers and the S9R function denominator."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,ENTRY,SHA,stock

CALLER = 0x63805dfc
SITES = (0x63805ff6,0x63806008)


def main(path,index,*refs):
    image = stock(path)
    dis = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert owners.get(ENTRY,'9R')=='9R'
        assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(ENTRY,)).fetchall()==[
            (88,'code','prologue')]
        assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                          (ENTRY,)).fetchall()==[(site,CALLER,'bl') for site in SITES]
    points={site:('bl',f'#{ENTRY:#x}') for site in SITES}
    points.update({0x63805ff2:('ldrh.w','r0, [r5, #0x1b4]'),
                   0x63806004:('ldrh.w','r0, [r5, #0x1b4]'),
                   0x63806000:('strh.w','r0, [r4, #0x510]'),
                   0x63806012:('strh.w','r0, [r4, #0x300]'),
                   0x63cfdbde:('bl','#0x6378d4fc'),
                   0x63cfdbe4:('ldrh.w','r0, [sp, #0x76]'),
                   0x63cfdbf2:('movw','r0, #0x1b1'),
                   0x63cfdbf6:('mla','r0, r0, r4, r3')})
    for pc,want in points.items():
        insn=next(dis.disasm(image[pc-BASE:pc-BASE+4],pc))
        assert (insn.mnemonic,insn.op_str)==want
    refs=refs or ('cec10191',)
    for ref in refs:
        result=subprocess.run(['git','grep','-in',f'{ENTRY:x}',ref,'--','docs','research'],
                              capture_output=True,text=True)
        assert result.returncode==1 and not result.stdout,(ref,result.stdout,result.stderr)
    print(json.dumps(dict(entry=hex(ENTRY),indexed_size=88,shard='S9R',incoming=2,refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
