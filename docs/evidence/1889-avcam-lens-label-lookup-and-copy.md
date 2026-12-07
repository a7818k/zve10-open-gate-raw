# E1889 — Native lookup and copy of the T4.5 lens label

The packaged ILCE-6400 v2.00 ORIL maps at `0x635c6000`, has 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The canonical S9R tag `T4.5` has one indexed string, at `0x63f0140c`, with an original absolute pointer at `0x64539340`. Main `16ac893`, #278 integration and the audited local topic still list it as UNMAPPED. The exact-address and tag searches found no earlier evidence in the inspected local origin research refs.

The original label routine has an exact 136-byte prologue at `0x63855e6c`. The replay starts at the table iteration at `0x63855e8c`, once r6 already carries the lookup key and r4 the output record pointer. The original resolves the PC-relative table at `0x64538efc` and compares u32 keys at the start of 16-byte rows. Upon a match it loads the label pointer at +4. For key `0x14`, row 68 supplies the `T4.5` string. Original BL `0x63855eb8` invokes the native string-copy helper at `0x63d122fe`, including its ARM byte-length loop, with bounds receiver+0x20 through receiver+0x60. The native copy writes each label byte and the terminating zero, then the replay stops at `0x63855ebc`. With a null row pointer the original prepares a pointer to the matched row's +8 payload and takes the separate formatter call at `0x63855ed6`, where replay stops before the call.

The 18 cases check nine keys at two unrelated receiver addresses. Eight cases exercise the actual native label copy and ten take the null-label branch. The verifier compares table word reads, observed call operands, exact byte stores, untouched trailing bytes, and terminal PCs. The observations verify the stock presentation label. The lookup key's upstream origin, numeric specification fields, alternate formatter and complete parent function are outside the admission. No photographic exposure arithmetic follows from the bracketed part of the label. This supports LOCATED for 1 of 1 canonical tag strings. No other rows receive credit. The neighboring lens strings lack a separate canonical tag in this group.

Use Python and Unicorn 2.1.4. For membership, use Capstone 5.0.7 and a corrected identity-matched SQLite project index with xrefs. Save the two Python blocks below as `verify.py` and `membership.py`, then set `PACKET` to their directory.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 16ac893 HEAD
```

The twin receipts have SHA-256 `d799fd6094889f5f6adc51d32cfa3439c2417bfbdcd50cbf00ab249034bb589e`.

### verify.py

```python
"""Verify native photographic lens-label selection and copying."""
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


ENTRY=0x63855e8c
TABLE=0x64538efc
POOL=0x63855ee8
CODE=((ENTRY,0x63855ec0),(0x63855ecc,0x63855eda),
      (0x63d122fe,0x63d12326),(0x63ab9e9c,0x63ab9eb4))

def main():
    assert 0x63855e96+unpack('<I',orig(POOL,4))[0]==TABLE
    rows=[unpack('<4I',orig(TABLE+16*i,16)) for i in range(98)]
    assert rows[68][:2]==(0x14,0x63f0140c) and TABLE+16*68+4==0x64539340
    cases=[]
    for lens_id in (0x0a05,0x0a19,0x0a24,9,12,0x14,0x17,13,0x0a66):
        match,=tuple((i,row) for i,row in enumerate(rows) if row[0]==lens_id)
        index,(_,ptr,_,_)=match
        for out_base in (A,B):
            stop=0x63855ebc if ptr else 0x63855ed6
            if ptr:
                label=orig(ptr,64).split(b'\0',1)[0]
                assert label and len(label)<63
                string=label+b'\0'
            else:
                string=b''
            scratch=((out_base+0x20,out_base+0x60),(SP-16,SP))
            args={4:out_base,6:lens_id}
            reads=[]
            _,writes,observed,pcs,out,reg=replay(ENTRY,args,CODE,
                original=((TABLE,TABLE+16*98),(POOL,POOL+12))+(((ptr,ptr+len(string)),) if ptr else ()),
                scratch=scratch,staged=((out_base+0x20,b'\xa5'*64),),
                limit=2000,stop=stop,stack_bytes=0,calls=(0x63855eb8,0x63d122fe,0x63ab9e9c),read_trace=reads)
            assert [addr for _,addr,n in reads if TABLE<=addr<TABLE+16*98 and n==4]==[
                *(TABLE+16*i for i in range(index+1)),TABLE+16*index+4]
            if ptr:
                assert observed[0][1][:3]==(out_base+0x20,out_base+0x60,ptr)
                assert [pc for pc,_ in observed]==[0x63855eb8,0x63d122fe,0x63ab9e9c]
                assert out[0]==string+b'\xa5'*(64-len(string))
                assert [w for w in writes if out_base+0x20<=w[0]<out_base+0x60]==[
                    (out_base+0x20+i,1,v) for i,v in enumerate(string)]
                assert reg[0]==out_base+0x20+len(string)-1
            else:
                assert not writes and not observed and reg[:2]==(out_base,TABLE+16*index+8)
            cases.append(dict(lens_key=lens_id,index=index,label_va=hex(ptr) if ptr else None,
                              stored_bytes=len(string),stop=hex(stop),instructions=len(pcs)))
    print(json.dumps(dict(image_sha256=SHA,cases=cases),indent=2))

if __name__=='__main__':
    main()
```

### membership.py

```python
"""Check the exact lens-label tag and stock table consumer."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import TABLE, orig, SHA

db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
assert dict(db.execute('select key,value from meta'))['image_sha256']==SHA
assert db.execute('select string_va from string_tag where tag=?',('T4.5',)).fetchall()==[(0x63f0140c,)]
assert db.execute('select location_va from string_pointer where string_va=?',(0x63f0140c,)).fetchall()==[(0x64539340,)]
assert db.execute('select size,origins from function where va=?',(0x63855e6c,)).fetchall()==[(136,'prologue')]
assert orig(0x63f0140c,22).split(b'\0',1)[0].endswith(b'[T4.5] STF')
op,=Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(orig(0x63855eb8,4),0x63855eb8)
assert (op.mnemonic,op.op_str)==('bl','#0x63d122fe')
states={}
for ref in sys.argv[3:]:
    raw=subprocess.check_output(['git','show',f'{ref}:docs/avcam-map/shards/S9R_residue.json'])
    row,=[r for r in json.loads(raw)['items']['tags'] if r['tag']=='T4.5']
    assert row['strings']==1
    states[ref]=row['state']
print(json.dumps(dict(table=hex(TABLE),tag='T4.5',indexed=1,location='0x64539340',states=states),indent=2))
```
