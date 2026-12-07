# E2202 — Rectangle unit remainder and downward alignment

Two exact Thumb entries in the E2192 still-image rectangle family split a coordinate into its aligned multiple and residual offset. Both are independent rows in the corrected S9R index. Earlier records cite them as supported arithmetic, callers' dependencies or code boundaries, with no separate function credit.

| Entry | Indexed bytes | Original incoming calls | Proposed grade |
|---|---:|---|---|
| `0x63c66e0a` | 14 | Five, including E2192's Resize method at `0x636c7f72` | UNMAPPED → SPEC_READY |
| `0x63c6fcee` | 18 | Six, including E2192's two methods at `0x636c7f40` and `0x636c8190`, and CopyRotate at `0x63c707da` | UNMAPPED → SPEC_READY |

Both receive coordinate x in r1 and positive unit d in r2. Incoming r0 can point to a private arithmetic temporary. Both overwrite it before entering the original unsigned arithmetic, and the verifier admits no access to that temporary. For the scoped domain x is a nonnegative u16 value and d is a positive u16 value.

- The remainder entry forwards x and d to the stock unsigned divmod helper at `0x635d9d84`. It places the low halfword of the returned remainder in r0. The native result is `x mod d`.
- The downward alignment entry forwards x and d to the stock unsigned divider at `0x635d9b28`. It multiplies the quotient by the saved d and extracts the low halfword into r0. The native result is `floor(x/d) × d`.

The complete-return verifier checks exact original call arguments and links, actual quotient and remainder registers, final r0, restored SP and r4–r11, and stack-only accesses. The independent integer oracle also verifies that the two results sum to x and that the aligned result is a multiple of d. The fixtures exhaust residues for eleven units at three quotient bases and include zero coordinates, exact multiples, non-power-of-two units and numerical values at the u16 upper edge. The contract is bounded to the stated coordinate and unit widths and positive units. No nested divider or caller receives extra credit.

## Reproduction

Use Python, Unicorn, Capstone and the corrected 58,144-function index. Save both scripts under `PACKET` and run from the repository root. Both independent stock ILCE-6400 2.00 ORIL images must be 16,674,456 bytes at base `0x635c6000` and have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each extraction produces 1,882 native returns over 941 paired inputs. Matching receipt SHA-256 is `6c946c86022d6f471a2c31f53bd03b84d3a68f401a3c358e00bfb948317a1980`. Membership authenticates all eleven indexed incoming BLs, three nested arithmetic edges and exact S9R ownership. It defaults to merged `75337506`. Both images passed with explicit refs `75337506 2b3d922a`. The remaining prior mentions are E1871, E1885, E1890 and E2192 for the remainder helper, and E1874, E1935, E2188 and E2192 for the alignment helper.

### verify.py

```python
"""Run the original unsigned rectangle-unit alignment and remainder helpers."""
import hashlib
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
REM,DOWN,DIVREM,DIV=0x63c66e0a,0x63c6fcee,0x635d9d84,0x635d9b28
STOP,STACK,PRIVATE=0x100000,0x200000,0x300000
SP=STACK+0x800
REGS=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(13)]
END={REM:0x63c66e18,DOWN:0x63c6fd00}


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def replay(image,entry,value,unit,private):
    assert 0<=value<=0xffff and 0<unit<=0xffff
    q,residue=divmod(value,unit)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=((entry,END[entry]),(DIV,0x635d9d7a))
    if entry==REM:
        ranges+=((DIVREM,0x635d9d9e),)
    for page in {va&~4095 for lo,hi in ranges for va in range(lo,hi)}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(PRIVATE,4096,u.UC_PROT_READ)
    vm.mem_write(PRIVATE,b'\xa5'*4096)
    for i,v in enumerate((private,value,unit)):
        vm.reg_write(REGS[i],v)
    saved=[0xd31b0000+i for i in range(8)]
    for r,v in zip(REGS[4:12],saved):
        vm.reg_write(r,v)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
    calls,stops=[],[]

    def code(m,pc,n,unused):
        if pc==STOP:
            stops.append(pc)
            m.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in ranges),hex(pc)
        if pc in (DIVREM,DIV):
            calls.append((pc,m.reg_read(REGS[0]),m.reg_read(REGS[1]),
                          m.reg_read(a.UC_ARM_REG_LR)))
        if pc==0x63c66e14:
            assert m.reg_read(REGS[0])==q and m.reg_read(REGS[1])==residue
        if pc==0x63c6fcfa:
            assert m.reg_read(REGS[0])==q and m.reg_read(REGS[4])==unit

    def memory(m,access,address,n,value,unused):
        assert SP-48<=address<address+n<=SP,(hex(address),n)

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,0,count=1000)
    expected=residue if entry==REM else value-residue
    expected_calls=([(DIVREM,value,unit,0x63c66e15),(DIV,value,unit,0x635d9d91)]
                    if entry==REM else [(DIV,value,unit,0x63c6fcfb)])
    assert calls==expected_calls and stops==[STOP]
    assert vm.reg_read(REGS[0])==expected and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(reg) for reg in REGS[4:12]]==saved
    return expected


def main(path):
    image=stock(path)
    values=set()
    for d in (1,2,3,4,7,8,16,24,31,64,127):
        for q in (0,1,17):
            values.update((q*d+r,d) for r in range(d))
    for d in (1,2,3,8,16,64,255,256,257,8191,8192,32767,32768,65534,65535):
        for n in (0,1,2,65534,65535,d-1,d,d+1):
            if n<=65535:
                values.add((n,d))
    out=[]
    for n,d in sorted(values):
        base=PRIVATE+4*((n+d)&15)
        rem=replay(image,REM,n,d,base)
        down=replay(image,DOWN,n,d,base+4)
        assert down+rem==n and 0<=rem<d and down%d==0
        out.append((n,d,rem,down))
    print(json.dumps(dict(sha256=SHA,operand_pairs=len(out),native_returns=2*len(out),outputs=out),
                     sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Authenticate resize helper entries, original BL sites and prior citations."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,DIV,DIVREM,DOWN,REM,SHA,stock

CALLS={
    REM:((0x636c7f72,0x636c7ddc),(0x63c66e60,0x63c66e18),(0x63c66e74,0x63c66e18),
         (0x63c70db2,0x63c70c34),(0x63c70dc6,0x63c70c34)),
    DOWN:((0x636c7f40,0x636c7ddc),(0x636c8190,0x636c7fec),(0x63c6fe04,0x63c6fd00),
          (0x63c6fe7c,0x63c6fd00),(0x63c7049a,0x63c70444),(0x63c707da,0x63c70794)),
}
SIZES={REM:14,DOWN:18}
REFERENCES={REM:{1871,1885,1890,2192},DOWN:{1874,1935,2188,2192}}


def main(path,index,*refs):
    image=stock(path)
    thumb=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn=next(thumb.disasm(image[pc-BASE:pc-BASE+4],pc))
        return insn.mnemonic,insn.op_str

    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,sites in CALLS.items():
            assert owners.get(entry,'9R')=='9R' and op(entry)[0]=='push'
            assert db.execute('SELECT size,region,origins FROM function where va=?',(entry,)).fetchall()==[
                (SIZES[entry],'code','prologue')]
            assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                              (entry,)).fetchall()==[(pc,caller,'bl') for pc,caller in sites]
            assert all(op(pc)==('bl',f'#{entry:#x}') for pc,_ in sites)
    for pc,target in ((0x63c66e10,DIVREM),(0x63c6fcf6,DIV),(0x635d9d8c,DIV)):
        assert op(pc)==('bl',f'#{target:#x}')
    assert op(0x63c66e14)==('uxth','r0, r1')
    assert op(0x63c6fcfa)==('muls','r0, r4, r0')
    assert op(0x63c6fcfc)==('uxth','r0, r0')
    refs=refs or ('75337506',)
    cited={}
    for ref in refs:
        cited[ref]={}
        for entry in CALLS:
            result=subprocess.run(['git','grep','-il',f'{entry:x}',ref,'--','docs/avcam-map','docs/evidence'],
                                  capture_output=True,text=True)
            assert result.returncode==0 and not result.stderr
            paths=[s.split(':',1)[1] for s in result.stdout.splitlines()]
            assert all(p.startswith('docs/evidence/') for p in paths)
            eids={int(Path(p).name.split('-')[0]) for p in paths}
            assert eids and eids<=REFERENCES[entry]
            cited[ref][hex(entry)]=sorted(eids)
    print(json.dumps(dict(sha256=SHA,shard='S9R',entries={hex(k):v for k,v in SIZES.items()},
                          incoming_bl=sum(map(len,CALLS.values())),prior_refs=cited)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
