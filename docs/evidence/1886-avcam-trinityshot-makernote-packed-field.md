# E1886 — TrinityShot MakerNote packed field

The packaged ILCE-6400 v2.00 ORIL has 16,674,456 bytes, base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The exact S9R Thumb entry `0x638aaa08` has one 228-byte prologue row in the denominator. The original caller `0x638aadf0` calls it at `0x638aaf32`. Its native string reference at `0x63f1933b` names `WriteExifMakerNoteData_Public_TrinityShot` and has no canonical bracket-tag association. Main `c409af8`, integration `98af4ad`, the current local topic, local origin research refs and prior proposal ledgers had no exact-entry overlap.

The probe starts at `0x638aaa3a` after the original metadata destination lookup succeeds. r3 addresses six writable bytes, r4 addresses the source record, and the u32 at [r5+0x58] is one. The native source fields for the admitted path are:

| Source | Interpretation in this window |
| --- | --- |
| r4+0x1f8 | u32 ordinal |
| r4+0x6678 | u32 object pointer. Its target +0x6e74 holds the packed word. |
| r4+0x6ac8 | u32 contribution. Bits 10 through 19 become bits 22 through 31. |
| r4+0x79b through +0x79e | Four u8 contributions. The low 5, 5, 6 and 6 bits occupy word positions 17, 12, 6 and 0 respectively. |
| r4+0x671c | u32 whose low byte becomes output byte 5. |

With ordinal zero, the original combines the five independent bit ranges and stores the resulting word at the pointed-to field. The mask literal is at `0x638aaad8`. With ordinal 1, 2 or 3, it preserves and consumes the existing packed word. It emits the packed word as four little-endian bytes, followed by ordinal+1 and the last source byte. In the actual store trace, byte 4 is written before byte 3. The verifier stops at `0x638aaad6` before the next instruction and verifies the exact stores. It checks all 32 individual bits of the word source, all eight bits of each byte source, and three composite fixtures at each of the four ordinals. Across 268 bounded cases it verifies 67 word builds and 201 reuses. There are no host replacements for executed instructions.

The proposed grade is LOCATED for the containing entry. The admission covers the local serialization after a successful lookup and selected mode. Earlier object setup, other modes, later metadata handling and the photographic meaning of individual packed values remain open.


Run from the checkout with Python and Unicorn 2.1.4. Membership also uses Capstone 5.0.7 and a corrected identity-matched project SQLite index with xrefs. Save the two Python blocks below as `verify.py` and `membership.py` in the same directory and set `PACKET` to that directory.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The twin receipts have SHA-256 `a0c3dc57c81e4efbf06e809a3e0a4e419c064d374f035d61f36250ee8b0ec3db`.

### verify.py

```python
"""Replay the native six-byte TrinityShot MakerNote preparation."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack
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
           stop=RET,calls=(),stack_bytes=None,stack_pointer=SP,fence=None,stack_delta=0,trace_memory=True,read_trace=None):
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
    vm.reg_write(arm.UC_ARM_REG_SP,stack_pointer)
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
        if kind==u.UC_MEM_READ:
            if read_trace is not None:
                read_trace.append((vm.reg_read(arm.UC_ARM_REG_PC),addr,n))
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
    if trace_memory:
        vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        if fence is not None:
            vm.emu_start(entry|1,fence,count=limit)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==fence
        vm.emu_start((fence or entry)|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop], (hex(entry),regs,hex(vm.reg_read(arm.UC_ARM_REG_PC)),len(pcs),[hex(i) for i in pcs[-10:]])
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==stack_pointer+stack_delta
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


ENTRY,STOP=0x638aaa3a,0x638aaad6
POOL=0x638aaad8
CODE=((ENTRY,0x638aaaca),(STOP,STOP+2))

def oracle(bit_source, fields):
    top=(bit_source>>10)&1023
    a,b,c,d=fields
    return (top<<22)|((a%32)<<17)|((b%32)<<12)|((c%64)<<6)|(d%64)

def main():
    assert unpack('<I',orig(POOL,4))==(0xffc00,)
    cases=[]
    fixtures=[(0,(0,0,0,0)), (0x12345678,(2,17,27,39)), (0xffffffff,(255,255,255,255))]
    fixtures.extend((1<<bit,(0,0,0,0)) for bit in range(32))
    for i in range(4):
        for bit in range(8):
            fields=[0]*4
            fields[i]=1<<bit
            fixtures.append((0,tuple(fields)))
    for bit_source,fields in fixtures:
        for ordinal in (0,1,2,3):
            # Capture object and serialized output are separate fixture records.
            phase=0x40+ordinal
            cache=0x88776655
            chosen=oracle(bit_source,fields) if ordinal==0 else cache
            expected=pack('<I2B',chosen,ordinal+1,phase)
            inputs=((A+0x58,pack('<I',1)),(B+0x1f8,pack('<I',ordinal)),
                    (B+0x6678,pack('<I',DEST-0x6e74)),
                    (B+0x6ac8,pack('<I',bit_source)),(B+0x79b,bytes(fields)),
                    (B+0x671c,pack('<I',phase)))
            reads=[]
            _,writes,_,pcs,out,_=replay(ENTRY,{0:0,2:0,3:B+0x500,4:B,5:A},CODE,
                readonly=tuple((addr,addr+len(v)) for addr,v in inputs),
                scratch=((DEST,DEST+4),(B+0x500,B+0x506)),
                original=((POOL,POOL+4),),
                staged=(*inputs,(DEST,pack('<I',cache)),(B+0x500,b'\xa5'*6)),
                limit=80,stop=STOP,stack_bytes=0,read_trace=reads)
            assert out==[pack('<I',chosen),expected]
            ordered=[(B+0x500+offset,1,expected[offset]) for offset in (0,1,2,4,3,5)]
            assert writes==([(DEST,4,chosen)] if ordinal==0 else [])+ordered
            assert (0x638aaa58,POOL,4) in reads if ordinal==0 else all(r[1]!=POOL for r in reads)
            cases.append([bit_source,fields,ordinal,chosen,expected.hex(),len(pcs)])
    print(json.dumps({'sha256':SHA,'cases':cases},indent=2))

if __name__=='__main__':
    main()
```

### membership.py

```python
"""Check original metadata anchor and exact index ownership."""
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import orig, SHA

db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
signals=avcam_shards._signals(db)
assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
assert db.execute("select size,region,origins from function where va=?",(0x638aaa08,)).fetchall()==[(228,'code','prologue')]
assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(0x638aaa08,)).fetchall()==[(0x638aaf32,0x638aadf0,'bl')]
op,=Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(orig(0x638aaf32,4),0x638aaf32)
assert (op.mnemonic,op.op_str)==('bl','#0x638aaa08')
assert db.execute('select 1 from string_ref where function_va=? and string_va=?',(0x638aaa08,0x63f1933b)).fetchone()
assert db.execute('select tag from string_tag where string_va=?',(0x63f1933b,)).fetchall()==[]
print(json.dumps({'entry':'0x638aaa08','caller':'0x638aadf0','call_site':'0x638aaf32',
                  'domain':owners.get(0x638aaa08,'9R'),'size':228},indent=2))
```
