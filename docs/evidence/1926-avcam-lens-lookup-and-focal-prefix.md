# E1926 — Lens lookup and focal-length label prefixes

The packaged ILCE-6400 v2.00 ORIL has 16,674,456 bytes, base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index assigns the exact 136-byte entry `0x63855e6c` and 740-byte entry `0x63855b74` to S9R. The original branch at `0x63d12326` targets the first entry. Its BL at `0x63855ed6` targets the second. E1889 credits the stock label tag and observes the first entry's earlier interior copy window. E1922 in #350 credits the separate numeric leaf `0x63d12296`. Neither credits the two entries proposed here.

## Stock lookup and tail routes

The native replay enters `0x63855e6c` with an optional output record at r0, a private eight-byte presentation payload at r1, and a key at r2. With a zero-filled payload the original uses the stock table. A key below 4096 is compared directly. At or above 4096 the original invokes its unsigned divide helper with divisor ten and narrows the quotient to u16 before comparing. The tested high keys use ordinary stock IDs scaled by ten with remainder 0, 5 or 9. The two threshold fixtures distinguish 4095 and 4096. Inputs with quotients outside the u16 range are outside the numerical fixture domain.

The original searches 98 fixed 16-byte records from `0x64538efc`. A matched nonzero label pointer causes a native label copy when a destination is supplied. Then the original passes the selected record's +8 payload and the optional receiver to the numeric successor at `0x63855ee2`. The complete measured route returns the successor's status. With a receiver, the original output is the eight fraction words followed by the label and its NUL at +0x20. A null receiver produces no output stores. The independent oracle uses stock label bytes and decimal-digit interpretation of the selected row.

A matching row with a null label supplies its +8 payload at the alternate formatter boundary `0x63855ed6`. A missing table key supplies the stock default payload at `0x6448b301`. Two cases with supplied nonzero stock payloads reach the same formatter boundary with the caller's payload. These routes stop before the formatter. The replay checks their argument registers, stack delta and absence of output stores. In total, 222 cases exercise the wrapper, with 24 full returns and 198 formatter stops.

## Formatter prefixes

The bounded original window `0x63855b9c..0x63855be6` reads a byte already belonging to the presentation payload. The low two bits select one of four stock strings. Bit 6 chooses the empty string or the additional stock prefix at `0x63f01355`. The original copies each selected string through its actual native caller at `0x63855bca` or `0x63855be2`. The first return points at the terminator, which becomes the start of the second copy. The 256 byte fixtures distinguish every possible input and check both exact string pointers, store order and unchanged bytes after the final NUL. The next original instruction at `0x63855be6` starts the focal-length formatting path outside the replay.

The two exact containing entries each support LOCATED. E1889's `T4.5` row, the shared native copy and decimal helpers, and E1922's numeric successor receive no added credit. Main `a81ea8bd`, #350 `94ec3316`, the #351 integration patch and the earlier exact proposal ledgers were checked for overlap.

Use Python with Unicorn 2.1.4. Membership uses Capstone 5.0.7 and the corrected project image index with xrefs. Save the two Python blocks in one directory, set `PACKET` to its path, and run the membership check from the checkout.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" a81ea8bd 94ec3316
```

The 478-case twin receipts have SHA-256 `7484c1134bfc86d6e5538f56fb65d4a840d0c446205f24382ca3fab9a49abb1b`.

### verify.py

```python
"""Replay original lens selection, numeric handoff, and presentation prefixes."""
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


TABLE,POOL=0x64538efc,0x63855ee8
WRAPPER,FALLBACK,DECODER=0x63855e6c,0x63855ed6,0x63d12296
FORMATTER,PREFIX_STOP=0x63855b74,0x63855be6
COPY=((0x63d122fe,0x63d12326),(0x63ab9e9c,0x63ab9eb4))
DECIMAL=((0x63d1223a,0x63d12278),(0x63d12278,0x63d12296),(DECODER,0x63d122fe))
WRAP_CODE=((WRAPPER,0x63855ee6),(0x63d121ea,0x63d12224),
           (0x635d9b28,0x635d9d7a),*COPY,*DECIMAL)

def dec(data):
    digits=[digit for byte in data for digit in divmod(byte,16)]
    return int(''.join(map(str,digits))) if all(digit<10 for digit in digits) else 0

def fractions(record):
    low=dec(record[1:3])*10
    high=dec(record[3:5])*10 or low
    f_low=dec(record[5:6])
    f_high=dec(record[6:7]) or f_low
    return (low,10,high,10,f_low,10,f_high,10),int(bool(low and f_low))

def lookup_cases():
    rows=[unpack('<4I',orig(TABLE+16*i,16)) for i in range(98)]
    stock={row[0]:(i,row[1]) for i,row in reversed(tuple(enumerate(rows)))}
    assert 0x63855e96+unpack('<I',orig(POOL,4))[0]==TABLE
    assert 0x63855ec4+unpack('<I',orig(POOL+8,4))[0]==TABLE
    default=0x63855eae+unpack('<I',orig(POOL+4,4))[0]
    assert default==0x6448b301
    assert stock[0x14]==(68,0x63f0140c)
    empty=bytes(8)
    given=orig(TABLE+16*68+8,8)
    fixtures=[(key,empty) for key in stock]
    fixtures.extend((key*10+digit,empty) for key in (0xa05,0xa19,0xa24) for digit in (0,5,9))
    fixtures.extend(((0xfff,empty),(0x1000,empty),(0x14,given),(0xa05,given)))
    records=[]
    for key,supplied in fixtures:
        normalized=key if key<4096 else key//10
        match=stock.get(normalized) if supplied==empty else None
        row_pointer=TABLE+16*match[0]+8 if match else default
        ptr=match[1] if match else 0
        if supplied!=empty:
            row_pointer=DEST
        label=orig(ptr,64).split(b'\0',1)[0]+b'\0' if ptr else b''
        for dest in (A,0):
            original=((POOL,POOL+12),(TABLE,TABLE+16*98))
            if ptr:
                original+=((ptr,ptr+len(label)),)
            stop=RET if ptr else FALLBACK
            sp=SP-0x80
            scratch=((A,A+0x60),(sp-96,sp)) if dest else ((sp-96,sp),)
            stage=((DEST,supplied),(A,b'\xa5'*0x60)) if dest else ((DEST,supplied),)
            got,writes,calls,pcs,out,regs=replay(WRAPPER,{0:dest,1:DEST,2:key},WRAP_CODE,
                readonly=((DEST,DEST+8),),scratch=scratch,original=original,staged=stage,
                stop=stop,stack_pointer=sp,stack_bytes=0,stack_delta=0 if ptr else -16,
                limit=2200,calls=(0x63855e86,0x63855ee2,DECODER))
            external=[item for item in writes if not sp-96<=item[0]<sp]
            if ptr:
                fields,status=fractions(orig(row_pointer,8))
                assert got==status and calls[-1][1][:2]==(dest,row_pointer)
                assert pcs[-1] in (0x63d122f4,0x63d122fa)
                if dest:
                    assert out[0]==pack('<8I',*fields)+label+b'\xa5'*(0x40-len(label))
                    assert external==[(A+0x20+i,1,b) for i,b in enumerate(label)]+[
                        (A+i*4,4,v) for i,v in enumerate(fields)]
                else:
                    assert not external
            else:
                fields=None
                assert regs[:2]==(dest,row_pointer)
                assert not external
            assert any(site==0x63855e86 for site,_ in calls)==(key>=4096 and supplied==empty)
            records.append(dict(key=key,supplied=bool(any(supplied)),normalized=normalized if supplied==empty else None,
                                stock_row=match[0] if match else None,phase='return' if ptr else 'formatter',
                                destination=bool(dest),fields=fields,instructions=len(pcs)))
    return records


def prefix_cases():
    first=(0x63ed8aa6,0x63f0134d,0x63f01351,0x63f01352)
    second=(0x63ed8aa6,0x63f01355)
    cases=[]
    for flags in range(256):
        names=(first[flags&3],second[(flags>>6)&1])
        texts=tuple(orig(va,8).split(b'\0',1)[0] for va in names)
        destination=A+0x20
        sp=SP-0x80
        _,writes,calls,pcs,out,regs=replay(0x63855b9c,{3:destination,4:DEST,5:A},
            ((0x63855b9c,PREFIX_STOP+2),*COPY),readonly=((DEST,DEST+1),),
            scratch=((destination,A+0x60),(sp-64,sp)),original=((0x63855dd0,0x63855de8),
                *((va,va+len(text)+1) for va,text in zip(names,texts))),
            staged=((DEST,bytes((flags,))),(destination,b'\xa5'*64)),
            limit=160,stop=PREFIX_STOP,stack_pointer=sp,stack_bytes=0,calls=(0x63855bca,0x63855be2))
        assert [args[:3] for _,args in calls]==[(destination,A+0x60,names[0]),
                                                (destination+len(texts[0]),A+0x60,names[1])]
        joined=b''.join(texts)
        assert out[0]==joined+b'\0'+b'\xa5'*(63-len(joined))
        external=[w for w in writes if destination<=w[0]<A+0x60]
        assert external==[(start+i,1,b) for start,text in ((destination,texts[0]),
                            (destination+len(texts[0]),texts[1])) for i,b in enumerate(text+b'\0')]
        assert regs[0]==destination+len(joined)
        cases.append(dict(flags=flags,formats=list(map(hex,names)),prefix_bytes=len(joined),instructions=len(pcs)))
    return cases

if __name__=='__main__':
    print(json.dumps(dict(image_sha256=SHA,lookup=lookup_cases(),prefix=prefix_cases()),indent=2))
```

### membership.py

```python
"""Verify exact indexed lens entries and their direct original references."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import orig, SHA

db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
signals=avcam_shards._signals(db)
assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58_144
owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
rows={0x63855e6c:136,0x63855b74:740}
for va,size in rows.items():
    assert owners.get(va,'9R')=='9R'
    assert db.execute('select size,region,origins from function where va=?',(va,)).fetchall()==[(size,'code','prologue')]
checks=((0x63d12326,'b.w',0x63855e6c),(0x63855ed6,'bl',0x63855b74),
        (0x63855ee2,'b.w',0x63d12296),(0x63855eb8,'bl',0x63d122fe))
d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for pc,mnemonic,target in checks:
    op,=d.disasm(orig(pc,4),pc)
    assert (op.mnemonic,op.op_str)==(mnemonic,f'#{target:#x}')
for ref in sys.argv[3:]:
    setting=subprocess.check_output(['git','show',f'{ref}:docs/avcam-map/setting-functions.jsonl'],text=True)
    assert all(f'{va:x}' not in setting.lower() for va in rows),ref
print(json.dumps(dict(entries={hex(va):size for va,size in rows.items()},shard='9R',
                      sites=[hex(pc) for pc,_,_ in checks],ledger_refs=sys.argv[3:]),indent=2))
```
