# E1879 — Coordinate and priority reports in image-region scaling

The reference is the 16,674,456-byte ILCE-6400 v2.00 ORIL at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E1824 already credits the containing original function `0x63b02334` for a separate numerical slice. This evidence proposes tag credit only.

## Center sums

Original Thumb `0x63b0234a..0x63b02378` reads u16 fields at r7+8/+10 and an independently staged pointer's +4/+6. The low halfword of the first sum is tested for bit 15. On a set bit it skips the second test. Otherwise the low halfword of the second sum is tested for bit 15. A set bit in either test reaches the original report call at `0x63b02378`. Its argument registers hold source line `0x127`, source-path address `0x63f6f270` and format address `0x63f6f28b`. The no-report continuation is `0x63b02386`. No numeric coordinates are passed to the format. Eight fixtures distinguish the 32767/32768 threshold for both coordinates, sum wrap to zero and a positive wrapped sum. Three hit the report boundary and five the continuation.

## Region priority

Original Thumb `0x63b024dc..0x63b02518` loads the record index from sp+0x60, stores its incoming r0 at sp+0x70 and copies 25 bytes from sp+0x5c into the destination record at r4+0x50+28×index. The final store of the copy is one byte. It reads the local unsigned byte at sp+0x6e. A zero byte selects report call `0x63b02518`, with registers holding source line `0x152`, the same source-path address and format `0x63f6f2b8`. A nonzero byte selects call `0x63b02506`, with the input receiver in r0 and the stack-record pointer in r1. The original writes that priority byte earlier at `0x63b024b8` from the return of `0x63d9925a`, after loading the inputs for intervening native calls. The trace stages the priority byte and the separate word at sp+0x70. Their upstream computation is outside this replay. Sixteen fixtures mix four in-range record indices with bytes 0, 1, 2 and 255. Four hit the report and twelve take the nonzero continuation. Byte 255 distinguishes the raw nonzero test and makes no claim about the earlier helper's actual return domain.

Both reports go to `0x63b1d2ec`. Each replay stops before its selected call or before the no-report continuation. Reporter behavior and earlier region selection remain open. This locates 2 of 3 canonical `AED` formats and both `calcScalingRegion` formats. It does not cover the AED search-results format at `0x63f6f3e3`. Both rows are proposed as LOCATED.

Run with Python, Unicorn 2.1.4 and, for membership, Capstone 5.0.7 and the corrected index with xrefs.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The 24-case twin receipts have SHA-256 `327199d9e18708a4cd65370292893f1f76bd26a0872297d7ac812a214140de55`.

### verify.py

```python
"""Replay original numerical report-preparation windows in calcScalingRegion."""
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


CENTER=((0x63b0234a,0x63b0237c),(0x63b02386,0x63b02388))
PRIORITY=((0x63b024dc,0x63b0250a),(0x63b0250c,0x63b0251c))

def main():
    receipts=[]
    sp=SP-0x80
    for x1,x2,y1,y2 in ((319,1,239,1),(8192,24575,100,200),
                          (8192,24576,100,200),(100,200,8192,24576),
                          (100,200,8192,24575),(65535,1,99,1),
                          (65534,1,99,1),(65535,2,65535,2)):
        x=(x1+x2)&0xffff
        y=(y1+y2)&0xffff
        stop=0x63b02378 if (x|y)&0x8000 else 0x63b02386
        fixtures=((A+8,pack('<2H',x1,y1)),(B+4,pack('<2H',x2,y2)))
        _,writes,_,pcs,_,regs=replay(0x63b0234a,{3:B,7:A},CENTER,
            readonly=tuple((addr,addr+len(buf)) for addr,buf in fixtures),
            original=((0x63b02564,0x63b02570),),staged=fixtures,
            stop=stop,stack_pointer=sp,stack_bytes=0,limit=32)
        assert regs[9]==x and not writes
        if not (x&0x8000):
            assert regs[6]==y
        if stop==0x63b02378:
            assert regs[:3]==(0x127,0x63f6f270,0x63f6f28b),tuple(map(hex,regs[:3]))
        receipts.append(dict(path='center',operands=[x1,x2,y1,y2],
                             words=[x,y],stop=hex(stop),instructions=len(pcs)))
    for index in (0,1,17,399):
        for priority in (0,1,2,255):
            stop=0x63b02518 if priority==0 else 0x63b02506
            record=bytearray(range(28))
            record[4:8]=pack('<I',index)
            record[18]=priority
            word=0x87654321
            dest=A+0x50+28*index
            _,writes,_,pcs,out,regs=replay(0x63b024dc,{0:word,4:A,5:B},PRIORITY,
                readonly=((sp+0x5c,sp+0x5c+28),),scratch=((sp+0x70,sp+0x74),(dest,dest+25)),
                original=((0x63b02574,0x63b02584),),
                staged=((sp+0x5c,record),(dest,b'\xa5'*25)),stop=stop,
                stack_pointer=sp,stack_bytes=0,limit=48)
            record[20:24]=pack('<I',word)
            assert out==[pack('<I',word),record[:25]]
            assert writes==[(sp+0x70,4,word)]+[(dest+i,4,int.from_bytes(record[i:i+4],'little'))
                for i in range(0,24,4)]+[(dest+24,1,record[24])]
            if priority==0:
                assert regs[:3]==(0x152,0x63f6f270,0x63f6f2b8),tuple(map(hex,regs[:3]))
            else:
                assert regs[:2]==(B,sp+0x5c)
            receipts.append(dict(path='priority',index=index,priority=priority,
                                 output=out[1].hex(),stop=hex(stop),instructions=len(pcs)))
    print(json.dumps(dict(image_sha256=SHA,cases=receipts),indent=2))

if __name__=='__main__':
    main()
```

### membership.py

```python
"""Check full canonical tag membership and the two original call anchors."""
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import orig, SHA

db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
assert dict(db.execute("select key,value from meta"))["image_sha256"]==SHA
addresses={"AED":[0x63f6f28b,0x63f6f2b8,0x63f6f3e3],
           "calcScalingRegion":[0x63f6f28b,0x63f6f2b8]}
for tag,members in addresses.items():
    assert db.execute('select string_va from string_tag where tag=? order by string_va',(tag,)).fetchall()==[(va,) for va in members]
assert db.execute('select size,origins from function where va=?',(0x63b02334,)).fetchall()==[(588,'prologue')]
d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for add,site in ((0x63b02376,0x63b02378),(0x63b02516,0x63b02518)):
    opc,call=d.disasm(orig(add,6),add)
    assert (opc.mnemonic,opc.op_str)==('add','r2, pc')
    assert call.address==site and (call.mnemonic,call.op_str)==('bl','#0x63b1d2ec')
for address,prefix in ((0x63f6f270,b'AED/'),
                       (0x63f6f28b,b'[AED][calcScalingRegion]'),
                       (0x63f6f2b8,b'[AED][calcScalingRegion]')):
    value=orig(address,64).split(b'\0',1)[0]
    if not value.startswith(prefix):
        assert address==0x63f6f270
        assert value.endswith(b'.cpp')
print(json.dumps({t:[hex(va) for va in vs] for t,vs in addresses.items()},indent=2))
```
