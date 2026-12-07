# E1922 — Focal-length and aperture fractions in the stock lens table

The packaged ILCE-6400 v2.00 ORIL maps at `0x635c6000`, has 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The original lens lookup routine `0x63855e6c` tail branches at `0x63855ee2` to exact 104-byte Thumb entry `0x63d12296`. The corrected index assigns this entry to S9R. The numeric input starts at row+8 as shown at `0x63855ec6` and `0x63855ecc`. E1889 covers the earlier label copy.

## Local ABI

The call takes its source at r1. Only bytes +1 through +6 must be readable. The destination at r0 can be zero. A nonzero destination must be word-aligned, have 32 writable bytes and be disjoint from the input and the private stack. The replay uses naturally aligned source records and an eight-byte-aligned work stack. The function preserves the source and saved registers.

Each byte encodes two decimal digits, high nibble first. The first and second fields each combine two bytes into four decimal digits, most significant byte first. The third and fourth fields each use one byte. A value with any nondecimal nibble becomes zero for that field. The first and second decoded values are multiplied by ten. If the second or fourth numerator is zero after decoding, it reuses the first or third numerator respectively. Each result pairs its numerator with denominator ten.

| Source bytes | Numerator | Destination pair |
| --- | --- | --- |
| +1 and +2 | first decimal value × 10 | +0 and +4 |
| +3 and +4 | second decimal value × 10, or first numerator if zero | +8 and +12 |
| +5 | third decimal value | +16 and +20 |
| +6 | fourth decimal value, or third numerator if zero | +24 and +28 |

The native stores write the eight u32 words in ascending address order. With r0=0 the native path reads the same six bytes and writes no output. Both destination choices return one exactly when the first and third numerators are nonzero, irrespective of the second and fourth values. The first two numerators are in 0–99,990 and the last two in 0–99. This bound follows from decimal digit ranges and the original multiply-by-ten instructions.

## Evidence

The stock run preserves all 98 original nonnull cases and adds a null-destination call for each of the same rows. Row 68, associated with the `T4.5` label, supplies 1350/10, 1350/10, 28/10 and 28/10. The bracketed T-stop stays a label component. The numerical ABI does not infer an exposure model or the UI rendering.

Separate staged inputs vary each of the six bytes through all 256 values with asymmetric neighboring fields. Twelve additional combinations exercise all zeros, all nines, selective zeros, invalid digits in several fields, valid fallback controls and the two unread outer bytes. The verifier checks both destination choices for every input. This is exhaustive for single-byte variation and includes joint discriminators. The original helpers establish compositions of decimal digits, zero fallback and the final predicate. The claim concerns this local numerical domain.

The verifier checks all six read addresses and their original PCs, exact output stores and untouched neighbors, SP and callee-saved register restoration and normal native return. The earlier lens selection and the rest of the presentation pipeline remain outside the replay. The result supports SPEC_READY for this local contract. No additional tag or decoder-helper rows receive credit.

Use Python and Unicorn 2.1.4. Membership also needs Capstone 5.0.7 and the corrected matching SQLite project index. Save both Python blocks in the same directory and set `PACKET` to its path. Run membership from the checkout.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The 3,292-case twin receipts have SHA-256 `70bac952f55111edf60100103102cf6002eb719e4f0ea892c311cb2917d9ec19`. There are 196 stock calls and 3,096 staged calls, with equal counts for null and nonnull destinations. The new receipt's 98 nonnull stock cases match the earlier stock-only receipt, including the observed instruction counts.

### verify.py

```python
"""Verify the original lens numeric presentation record on 98 stock rows."""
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


ENTRY,TABLE=0x63d12296,0x64538efc
CODE=((0x63d1223a,0x63d12276+2),(0x63d12278,0x63d12294+2),(ENTRY,0x63d122fe))

def decimal(data):
    digits=[digit for byte in data for digit in divmod(byte,16)]
    if any(digit>9 for digit in digits):
        return 0
    return int(''.join(str(digit) for digit in digits))

def oracle(record):
    first=10*decimal(record[1:3])
    second=10*decimal(record[3:5]) or first
    low=decimal(record[5:6])
    high=decimal(record[6:7]) or low
    return (first,10,second,10,low,10,high,10),int(bool(first and low))


def test(source,record,destination,stock=False):
    fields,expected_status=oracle(record)
    sp=SP-0x80
    out_base=destination
    saved={i:0x11223300+i for i in range(4,12)}
    source_range=((source+1,source+7),)
    scratch=((sp-64,sp),)
    staged=[] if stock else [(source,record)]
    if destination:
        scratch=((out_base,out_base+40),*scratch)
        staged.append((out_base,b"\xa5"*40))
    reads=[]
    got,writes,_,pcs,out,regs=replay(ENTRY,{0:out_base+4 if destination else 0,1:source,**saved},CODE,
        original=source_range if stock else (),
        readonly=() if stock else source_range,scratch=scratch,staged=staged,
        stop=RET,stack_pointer=sp,stack_bytes=0,limit=128,read_trace=reads)
    assert got==expected_status
    assert all(regs[i]==value for i,value in saved.items())
    assert [(pc,addr,n) for pc,addr,n in reads if source<=addr<source+8]==[
        (pc,source+off,1) for pc,off in (
            (0x63d1229e,1),(0x63d122a0,2),(0x63d122a8,4),(0x63d122ae,3),
            (0x63d122b8,5),(0x63d122c8,6))]
    assert pcs[-1] in (0x63d122f4,0x63d122fa)
    nonstack=[entry for entry in writes if not sp-64<=entry[0]<sp]
    if destination:
        assert out[0]==b"\xa5"*4+pack("<8I",*fields)+b"\xa5"*4
        assert nonstack==[(out_base+4+4*i,4,v) for i,v in enumerate(fields)]
    else:
        assert not nonstack
        assert not any(0x63d122d6<=pc<=0x63d122e8 for pc in pcs)
    return dict(values=list(fields),status=got,nonnull=bool(destination),instructions=len(pcs))


def main():
    stock_cases=[]
    staged_cases=[]
    for i in range(98):
        row=TABLE+i*16
        key,label=unpack("<2I",orig(row,8))
        record=orig(row+8,8)
        for dest in (A if i%2==0 else B,0):
            stock_cases.append(dict(row=i,key=key,label=hex(label) if label else None,
                                    **test(row+8,record,dest,stock=True)))

    # Each of six observed byte positions independently exercises all 256
    # possible packed byte values against asymmetric, nonzero neighboring fields.
    baseline=bytes.fromhex("ab013502002845cd")
    synthetic=[]
    for offset in range(1,7):
        for value in range(256):
            record=bytearray(baseline)
            record[offset]=value
            synthetic.append((f"byte{offset}",bytes(record)))
    # Multi-field discriminators for zero fallback, invalid decimal, and extrema.
    combined=(
        "ab000000000000cd", "ab999999999999cd", "ab000199990100cd",
        "ab999900009900cd", "ab000001350028cd", "ab800109000199cd",
        "ab090099990940cd", "ab090a99992845cd", "ab0135a100289fcd",
        "ab013502009f45cd", "0001350200284500", "ff013502002845ff",
    )
    synthetic.extend(("combined",bytes.fromhex(text)) for text in combined)
    for i,(group,record) in enumerate(synthetic):
        for dest in (A if i%2==0 else B,0):
            staged_cases.append(dict(group=group,record=record.hex(),
                                     **test(DEST,record,dest)))
    print(json.dumps(dict(image_sha256=SHA,stock=stock_cases,staged=staged_cases),indent=2))

if __name__=="__main__":
    main()
```

### membership.py

```python
"""Verify the exact numeric-presentation routine and its native tail branch."""
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import orig, SHA, ENTRY, TABLE

db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
signals=avcam_shards._signals(db)
assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58_144
owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
domain=owners.get(ENTRY,'9R')
assert domain=='9R'
assert db.execute('select size,region,origins from function where va=?',(ENTRY,)).fetchall()==[(104,'code','prologue')]
op,=Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(orig(0x63855ee2,4),0x63855ee2)
assert (op.mnemonic,op.op_str)==('b.w','#0x63d12296')
assert db.execute('select string_va from string_tag where tag=?',('T4.5',)).fetchall()==[(0x63f0140c,)]
assert TABLE+68*16+4==0x64539340
print(json.dumps(dict(entry=hex(ENTRY),size=104,shard=domain,
    direct_tail='0x63855ee2',caller='0x63855e6c',indexed_tag='T4.5'),indent=2))
```
