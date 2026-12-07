# E1940 — Aperture presentation from ratios and packed decimal fields

The packaged ILCE-6400 v2.00 ORIL has 16,674,456 bytes, base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index assigns the exact 264-byte Thumb entry `0x6386437c` to S9R. Original callers reach it at BL `0x63864d98` and `0x638665da`. Its original call at `0x63864430` reaches lens lookup `0x63d12326`, which tails into the E1926 wrapper. The relevant numeric result fields were characterized in E1922.

The ratio slice begins at `0x63864434`, after that lookup. It takes four little-endian words from sp+0x10 through sp+0x1c. If the first numerator and denominator are nonzero, the original divides 100 times the numerator by the denominator with truncation and stores its low halfword at r4+0x30. If either is zero, the first output is zero and the second takes that same value. With a nonzero first pair, an absent second numerator or denominator uses the first result for r4+0x32. Otherwise the second output is computed by the same multiplication and division. The admitted range keeps the product in u32 and the quotient in u16. Replay stops at `0x63864460`, before a later call that can alter the fields.

Each stock table row is first run through the native leaf `0x63d12296`. Its two aperture fractions are checked against a separate decimal oracle, then staged at their original stack offsets. The aperture consumer replay checks both original divider arguments and exact halfword writes. The 105 cases include all 98 stock rows and seven staged numerical cases covering missing pairs, first-value fallback and integer division with remainder. The separate runs do not execute the full lookup path in the parent.

The alternate slice enters at `0x6386438a` after earlier selection. It resolves the original PC-relative base `0x6448bb0f` and reads bytes +0x15 and, if the first byte is nonzero, +0x16. On the admitted decimal-byte domain, the first decoded value multiplied by ten goes to r4+0x30. A nonzero second byte is converted in the same way. A zero second byte reuses the first result. A zero first byte zeros both outputs. The 400 native fixtures cross first decimal 0–99 with second decimal 0, 1, 28 and 99. The verifier checks both stores and unchanged neighbors and stops at the original epilogue at `0x63864472`. The two original source bytes are fixture data at the resolved address. This branch admits decimal bytes only.

The two original interior windows support LOCATED for the containing entry. No extra count is assigned to the already-covered E1922 decoder, the lens lookup, other callees, or `T4.5`. The numeric outputs extend the known lens presentation pipeline, with earlier selection, later consumers and user-visible rendering outside the evidence. No other reviewed stock tag in this group has a newly verified producer and report. Main `df6185b3`, pending #370/#371 and prior exact proposal ledgers contain no earlier credit for this entry.

Use Python and Unicorn 2.1.4. Membership requires Capstone 5.0.7 and the identity-matched SQLite index with xrefs. Set `PACKET` to this directory.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The 98 decoder returns and 505 aperture windows in each independently extracted image give matching receipts at SHA-256 `afbc08e5f3848cb8b93ae38932cd6541094baa8fccaf7029da6ef12edeb02488`.

### verify.py

```python
"""Replay stock focal-lookup aperture rounding and the alternate packed-decimal route."""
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


STOP=0x63864460
DECIMAL_ENTRY,DECIMAL_STOP=0x6386438a,0x63864472
TABLE=0x64538efc
SOURCE=0x6448bb0f
POOL=0x63864478
DIV=(0x635d9b28,0x635d9d7a)
DECODER=((0x63d1223a,0x63d12278),(0x63d12278,0x63d12296),(0x63d12296,0x63d122fe))

def aperture(record):
    return tuple(int(f'{x:02x}') if x>>4<=9 and x&15<=9 else 0 for x in record[5:7])

def main():
    native=[]
    for i in range(98):
        row=TABLE+16*i
        record=orig(row+8,8)
        sp=SP-0x80
        _,_,_,_,out,_=replay(0x63d12296,{0:B,1:row+8},DECODER,
            original=((row+9,row+15),),scratch=((B,B+32),(sp-64,sp)),
            staged=((B,b'\xa5'*32),),stop=RET,stack_pointer=sp,stack_bytes=0,limit=128)
        pair=unpack('<4I',out[0][16:])
        first,last=aperture(record)
        assert pair==(first,10,last or first,10)
        native.append((i,pair))

    ratio=[]
    synthetic=((0,10,8,10),(8,0,9,10),(8,3,0,2),(8,3,3,0),
               (7,3,11,7),(80,10,82,10),(99,10,99,10))
    for i,(num,den,num2,den2) in [*native,*((None,v) for v in synthetic)]:
        sp=SP-0x80
        first=num*100//den if num and den else 0
        second=num2*100//den2 if num and den and num2 and den2 else first
        dividers=([(num*100,den)] if num and den else [])+(
            [(num2*100,den2)] if num and den and num2 and den2 else [])
        _,writes,calls,_,out,_=replay(0x63864434,{4:A},
            ((0x63864434,STOP+4),DIV),readonly=((sp+0x10,sp+0x20),),
            scratch=((A+0x2e,A+0x36),),staged=((sp+0x10,pack('<4I',num,den,num2,den2)),
                (A+0x2e,b'\xa5'*8)),limit=500,stop=STOP,
            stack_pointer=sp,stack_bytes=0,calls=(0x63864440,0x63864452))
        assert [args[:2] for _,args in calls]==dividers
        assert out[0]==b'\xa5\xa5'+pack('<2H',first,second)+b'\xa5\xa5'
        assert writes==[(A+0x30,2,first),(A+0x32,2,second)]
        ratio.append(dict(row=i,ratios=[num,den,num2,den2],output=[first,second]))

    assert (unpack('<I',orig(POOL,4))[0]+0x63864390)&0xffffffff==SOURCE
    packed=[]
    for first in range(100):
        for last in (0,1,28,99):
            fixture=bytes(int(str(x),16) for x in (first,last))
            expected=(first*10,((last or first)*10 if first else 0))
            _,writes,_,_,out,_=replay(DECIMAL_ENTRY,{4:A},
                ((DECIMAL_ENTRY,0x638643bc),(0x63864468,DECIMAL_STOP+2)),
                readonly=((SOURCE+0x15,SOURCE+0x17),),original=((POOL,POOL+4),),
                scratch=((A+0x2e,A+0x36),),staged=((SOURCE+0x15,fixture),
                    (A+0x2e,b'\xa5'*8)),limit=40,stop=DECIMAL_STOP,stack_bytes=0)
            assert out[0]==b'\xa5\xa5'+pack('<2H',*expected)+b'\xa5\xa5'
            assert writes==[(A+0x30,2,expected[0]),(A+0x32,2,expected[1])]
            packed.append(dict(decimal=[first,last],output=expected))
    print(json.dumps(dict(image_sha256=SHA,stock_decoder_returns=len(native),
                          ratio=ratio,packed=packed),indent=2))

if __name__=='__main__':
    main()
```

### membership.py

```python
"""Verify the exact stock aperture-presentation entry and its native caller edges."""
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import orig,SHA

db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
signals=avcam_shards._signals(db)
assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
entry=0x6386437c
assert owners.get(entry,'9R')=='9R'
assert db.execute('select size,region,origins from function where va=?',(entry,)).fetchall()==[(264,'code','prologue')]
direct={0x63864d98:0x63864cf0,0x638665da:0x63866210}
assert set(db.execute('select site_va,caller_va from call_edge where callee_va=?',(entry,)))==set(direct.items())
check={**{site:entry for site in direct},0x63864430:0x63d12326,
       0x63864440:0x635d9b28,0x63864452:0x635d9b28}
decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for site,target in check.items():
    op,=decoder.disasm(orig(site,4),site)
    assert (op.mnemonic,op.op_str)==('bl',f'#{target:#x}')
print(json.dumps(dict(entry=hex(entry),shard='9R',size=264,caller_edges=list(map(hex,direct)),
                      stock_id=SHA),indent=2))
```
