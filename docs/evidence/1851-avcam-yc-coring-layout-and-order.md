# E1851 — YC coring output layouts and ordered limits

Three S9R candidate rows in the packaged ILCE-6400 v2.00 image contribute LOCATED. The image contains 16,674,456 bytes, with base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Original PC-relative diagnostic loads recover the names ModulateCoringSYNC, ModulateCoringCAP and CalcCoring. The CalcCoring calls at `0x6399e6e8` and `0x6399e716` link its two paths directly to the first two rows.

| Index row | Native replay window (exclusive stop) | Observed operation |
| --- | --- | --- |
| `0x6399da5c` | `0x6399dc92…0x6399dcfa` | SYNC sums four staged partial values for each of two output halfwords and copies six band-indexed table fields. |
| `0x6399ded8` | `0x6399e60a…0x6399e674` | CAP sums four partial values for the first halfword and two for the second. It loads the same six table fields and writes the outputs in a different order. |
| `0x6399e6ac` | `0x6399e726…0x6399e766` | CalcCoring clamps each of two unsigned halfword triples to an ordered range bounded by 511. |

In both layouts the band is the unsigned byte at record offset 0xa4. Table halfwords at offsets `0x890 + 2*band`, `0x810 + 2*band`, `0x8ae + 2*band` and `0x82e + 2*band` go to output offsets 10, 2, 12 and 4 respectively. Table bytes at `0x11e0 + band` and `0x11d0 + band` go to 14 and 6. Both sums store the low 16 bits at output offsets 0 and 8. The four-way sum at offset 0 uses the incoming r0, r7, r12 and stack +0xc on the SYNC window, and r0 and stack +0xc/+0x10/+0x14 on the CAP window. The sum at offset 8 uses r11, r3, r8 and r10 on SYNC, and r11 plus r10 on CAP.

For each triple at output offsets 0 and 8, let the three input halfwords be `a,b,c`. The final window computes `z=min(c,511)`, `y=min(b,z)`, and `x=min(a,y)`. It conditionally writes only the values that exceed the respective bound, in z, y, x order. All other bytes, including the interleaved single-byte fields, survive unchanged.

The replay uses Unicorn 2.1.4. Forty-eight layout cases exercise six staged band indices, independently distinguishable table cells, unsigned wraparound, the ordered stores and canary bytes. Eighty-one pairs of triples exercise both sides of the cap, equality, cascading changes and independent results in one record. Each run stops immediately after the stated window. The fixtures supply partial sums and individual table cells. Earlier modulation calculations, the table contents fitted to a real camera, reachable band indices and frame effects remain open. The coverage applies only to these interior windows of the three indexed rows.

Run the following commands with Python, Unicorn 2.1.4 and Capstone 5.0.7. The membership verifier checks original PC-relative address formation, two direct calls and the deterministic owner of each indexed row. Optional trailing paths check older ledgers for address overlap.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl
```

The matching replay receipts have SHA-256 `04a3a433f86d27ca61ed3651bc0b3bd0057926da11239667ceb2a89d265f54fa`.

### verify.py

```python
"""Replay two native coring output layouts and their shared final clamp."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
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
           stop=RET,calls=(),stack_bytes=None,caller_stack_word=False):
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
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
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
        if caller_stack_word and kind==u.UC_MEM_READ and (addr,n)==(SP,4):
            return
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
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
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)

TABLE=0x20000000
RC=0x20003000


def outputs(capture,band,values):
    # Each table cell has a different value so swapping output fields is detectable.
    table=[]
    ranges=[]
    fields=((0x890+2*band,2,10),(0x810+2*band,2,2),(0x8ae+2*band,2,12),
            (0x82e+2*band,2,4),(0x11e0+band,1,14),(0x11d0+band,1,6))
    for i,(offset,size,dest) in enumerate(fields):
        value=(0x84+37*i+13*band+(0xa400 if size==2 else 0))%2**(8*size)
        table.append((dest,size,value))
        ranges.append((TABLE+offset,value.to_bytes(size,'little')))
    a,b,c,d,e,f,g,h=values
    if capture:
        regs={0:a,4:TABLE,5:DEST,6:RC,10:e,11:f}
        stack=[(SP+12,pack('<3I',b,c,d))]
        first,second=a+b+c+d,e+f
        entry,stop=0x6399e60a,0x6399e674
        order=[10,2,12,4,14,8,0,6]
    else:
        regs={0:a,3:g,4:TABLE,5:RC,6:DEST,7:b,8:h,10:e,11:f,12:c}
        stack=[(SP+12,pack('<I',d))]
        first,second=a+b+c+d,f+g+h+e
        entry,stop=0x6399dc92,0x6399dcfa
        order=[8,0,10,2,12,4,14,6]
    inputs=[*ranges,*stack,(RC+0xa4,bytes([band]))]
    initial=b'\xa5'*20
    _,writes,_,_,(result,),_=replay(entry,regs,((entry,stop),),
        readonly=tuple((p,p+len(v)) for p,v in inputs),scratch=((DEST-2,DEST+18),),
        staged=[*inputs,(DEST-2,initial)],stop=stop,stack_bytes=0)
    fields_by_offset={offset:(size,val) for offset,size,val in table}
    fields_by_offset.update({0:(2,first&65535),8:(2,second&65535)})
    expected=bytearray(initial)
    ordered=[]
    for offset in order:
        size,val=fields_by_offset[offset]
        expected[2+offset:2+offset+size]=val.to_bytes(size,'little')
        ordered.append((DEST+offset,size,val))
    assert writes==ordered and result==expected
    return result.hex()


def clamp(left,right):
    data=bytearray(b'\xb7'*20)
    expected=bytearray(data)
    writes=[]
    for start,triple in [(0,left),(8,right)]:
        pack_into('<3H',data,2+start,*triple)
        old=list(triple)
        bound=511
        for i in (2,1,0):
            if old[i]>bound:
                writes.append((DEST+start+2*i,2,bound))
                old[i]=bound
            bound=old[i]
        pack_into('<3H',expected,2+start,*old)
    _,actual,_,_,(result,),_=replay(0x6399e726,{4:DEST},((0x6399e726,0x6399e766),),
        scratch=((DEST-2,DEST+18),),staged=((DEST-2,data),),stop=0x6399e766,stack_bytes=0)
    assert result==expected and actual==writes,(left,right,result.hex(),expected.hex(),actual,writes)
    return result.hex()


from struct import pack_into
cases=[(0,0,0,0,0,0,0,0),(1,2,4,8,16,32,64,128),
       (65535,1,2,3,65535,65534,65533,65532),
       (0xffffffff,3,0xdeadbeef,0xabc,0x80000001,0xffffffff,0xc357,0xab48)]
out=[(mode,band,i,outputs(mode,band,nums)) for mode in (False,True)
     for band in (0,1,3,7,15,255) for i,nums in enumerate(cases)]
triples=[(0,0,0),(1,2,3),(3,2,1),(511,511,511),(512,511,512),
         (65535,65534,65533),(99,42,300),(700,800,901),(17,19,1)]
clamps=[(i,j,clamp(a,b)) for i,a in enumerate(triples) for j,b in enumerate(triples)]
print(json.dumps({'image_sha256':SHA,'layout_cases':out,'clamp_cases':clamps},indent=2))
```

### membership.py

```python
"""Confirm exact coring rows, native branch targets and PC-relative diagnostic literals."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

if not __debug__:
    raise RuntimeError("Run with assertions enabled")
data=Path(sys.argv[1]).read_bytes()
base=0x635c6000
identity='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
assert len(data)==16_674_456 and sha256(data).hexdigest()==identity
db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
signals=avcam_shards._signals(db)
assert signals['meta']['image_sha256']==identity and len(signals['functions'])==58_144
owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
starts={0x6399da5c:692,0x6399ded8:2004,0x6399e6ac:200}
asm=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def instruction(address):
    return next(asm.disasm(data[address-base:address-base+4],address))
for va,size in starts.items():
    assert owners.get(va,'9R')=='9R'
    assert db.execute('select size, region, origins from function where va=?',(va,)).fetchone()==(size,'code','prologue')
edges={0x6399e6e8:0x6399da5c,0x6399e716:0x6399ded8}
for site,target in edges.items():
    ins=instruction(site)
    assert (ins.mnemonic,ins.op_str)==('bl',f'#{target:#x}')
    assert db.execute('select callee_va,kind from call_edge where site_va=?',(site,)).fetchone()==(target,'bl')
refs=((0x6399dc78,0x6399dc7c,0x63f2a30e,'ModulateCoringSYNC'),
      (0x6399e676,0x6399e67a,0x63f2a353,'ModulateCoringCAP'),
      (0x6399e71c,0x6399e720,0x63f2a378,'CalcCoring'))
for load,add,source,name in refs:
    ins=instruction(load)
    assert ins.mnemonic=='ldr' and ins.op_str.startswith('r0, [pc, #')
    offset=int(ins.op_str.split('#')[1].rstrip(']'),0)
    literal=((load+4)&~3)+offset
    assert instruction(add).op_str=='r0, pc'
    assert (unpack_from('<I',data,literal-base)[0]+add+4)&0xffffffff==source
    label=('YC: '+name+': ApiIdx = 0x%x').encode()+bytes(1)
    assert data[source-base:source-base+len(label)]==label
for path in sys.argv[3:]:
    text=Path(path).read_bytes().lower()
    assert all(f'{va:08x}'.encode() not in text and str(va).encode() not in text for va in starts),path
print(json.dumps({'denominator':58144,'rows':{hex(k):v for k,v in starts.items()},
                  'calls_verified':len(edges),'source_xrefs':len(refs),'input_ledgers':len(sys.argv)-3},indent=2))
```
