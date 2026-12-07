# E1856 — FC EXIF face-record score layouts

The four original layouts write two halfwords, three flag bytes, two fixed halfwords and a four-byte score into the same output record. Each assembles the four score bytes into the unsigned value passed to the diagnostic `POWER SCORE 0x%x`. All four resolve the original source name `FC/Alg/fc_alg_exif_face_data.cpp`. The source is the 16,674,456-byte ILCE-6400 v2.00 image at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| S9R function | Original caller BL | Window start | Input halfwords | Input score bytes | Stop before report BL |
| --- | --- | --- | --- | --- | --- |
| `0x63b08d10` | `0x63b092a8` | `0x63b08d76` | +8, +10 | +44 to +47 | `0x63b08e38` |
| `0x63b08e54` | `0x63b09238` | `0x63b08eba` | +10, +12 | +24 to +27 | `0x63b08f74` |
| `0x63b08f90` | `0x63b09388` | `0x63b08ff6` | +8, +10 | +28 to +31 | `0x63b090b0` |
| `0x63b090cc` | `0x63b09318` | `0x63b09132` | +8, +10 | +32 to +35 | `0x63b091f4` |

Offsets in the table are decimal. In each layout the first source halfword goes to output +0x1c and the second to +0x1a, both little-endian. The original stores 0x21 at +0x5c and 0x25 at +0x32 as little-endian halfwords. It updates the bytes at +0x20, +0x21 and +0x4c to `(old & 0x85) | 0xd2`, `(old & 0xc0) | 0x0b` and `old | 1` respectively. The four input score bytes go in order to output +0x48 through +0x4b. The report preparation then reloads those output bytes and assembles a little-endian word.

The replay starts inside each function with distinct input and output records, a staged local stack and the earlier-established zero in r7. The full routine would load the destination pointer from offset +4 of its original input record. Here r4 supplies that destination and r6 supplies the input-record base. It exercises every value of each starting flag byte across 256 fixtures per layout. Some staged flag values need not arise from the earlier initialization. The verifier checks all 15 output stores in order, every output byte, the four original halfword calls and the outgoing format, score and source arguments. Across 1,024 bounded runs it checks 15,360 output byte stores. Each case stops before the original report call. Earlier initialization, score production and eventual EXIF export remain open. The four indexed callers receive LOCATED credit for these windows.

Run with Unicorn 2.1.4 and Capstone 5.0.7. The membership check confirms the four original calls into the credited routines, two PC-relative strings per function and the S9R index rows.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl
```

The matching replay receipts have SHA-256 `f481ba91f471b4acdcfad872f4e62f997bdc989d3568367d0ad920338c5441f9`.

### verify.py

```python
"""Replay four FC EXIF face-record layouts up to the original score diagnostic."""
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

from struct import pack_into
ROWS = (
    (0x63b08d10,324,0x63b08d76,0x63b08e38,8,0x2c),
    (0x63b08e54,316,0x63b08eba,0x63b08f74,10,0x18),
    (0x63b08f90,316,0x63b08ff6,0x63b090b0,8,0x1c),
    (0x63b090cc,324,0x63b09132,0x63b091f4,8,0x20),
)
LEAVES=((0x63b08c3c,0x63b08c6a),(0x63b08c74,0x63b08ca2),(0x63b08cac,0x63b08cda))
FORMAT,SOURCE=0x63f700de,0x63f70074

def check(row,case):
    owner,size,start,stop,pair,score=row
    # Populate every input byte, including the alternative layouts' offsets.
    src=bytes(((31+47*i+13*case)&255 for i in range(0x34)))
    initial=bytearray(((17+i*7+case)&255 for i in range(0x66)))
    dest=DEST+4
    for i,n in enumerate((0x20,0x21,0x4c)):
        initial[4+n]=(case * (1,73,133)[i])&255
    f0,f1,f2=(initial[4+i] for i in (0x20,0x21,0x4c))
    lo,hi=unpack_from('<HH',src,pair)
    expected=initial.copy()
    pack_into('<HH',expected,4+0x1a,hi,lo)
    expected[4+0x20]=(f0&0x85)|0xd2
    expected[4+0x21]=(f1&0xc0)|0x0b
    expected[4+0x4c]=f2|1
    expected[4+0x48:4+0x4c]=src[score:score+4]
    pack_into('<H',expected,4+0x5c,0x21)
    pack_into('<H',expected,4+0x32,0x25)
    value=unpack_from('<I',src,score)[0]
    regs={4:dest,5:SP+14,6:A,7:0,8:dest+0x1a}
    args=((A,src),(DEST,initial),(SP,b'\xcc'*8),(SP+14,b'\xfe\xca'))
    _,writes,observed,_,(result,stack,slot),registers=replay(
        start,regs,((start,stop),*LEAVES),
        readonly=((A+pair,A+pair+4),(A+score,A+score+4)),
        scratch=((DEST,DEST+len(initial)),(SP,SP+8),(SP+14,SP+16)),
        staged=args,original=((stop+4,owner+size),),limit=200,stop=stop,
        calls=tuple(lo for lo,hi in LEAVES),stack_bytes=8)
    assert result==expected and registers[:4]==(1,11,0x225,SOURCE)
    assert stack==pack('<2I',FORMAT,value) and slot==pack('<H',0x25)
    assert [(pc,rs[0],rs[1]) for pc,rs in observed]==[
        (0x63b08cac,SP+14,dest+0x1a),(0x63b08c3c,SP+14,dest+0x1a),
        (0x63b08c74,SP+14,dest+0x5c),(0x63b08c74,SP+14,dest+0x32)]
    order=[0x1c,0x1d,0x1a,0x1b,0x20,0x21,0x5c,0x5d,0x4c,
           0x48,0x49,0x4a,0x4b,0x32,0x33]
    assert [(a,n,v) for a,n,v in writes if DEST<=a<DEST+len(initial)]==[
        (dest+i,1,expected[4+i]) for i in order]
    return [hex(owner),case,lo,hi,value,sha256(result).hexdigest()]

def main():
    assert orig(FORMAT,17)==b'POWER SCORE 0x%x\0'
    label=b'FC/Alg/fc_alg_exif_face_data.cpp\0'
    assert orig(SOURCE,len(label))==label
    cases=[check(row,seed) for row in ROWS for seed in range(256)]
    print(json.dumps({'image_sha256':SHA,'cases':len(cases),'stores':15*len(cases),
                      'per_case_sha256':sha256(json.dumps(cases).encode()).hexdigest()}))
if __name__=='__main__':
    main()
```

### membership.py

```python
"""Check the four EXIF row layouts, original callers and diagnostic strings."""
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
starts={0x63b08d10:324,0x63b08e54:316,0x63b08f90:316,0x63b090cc:324}
asm=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def instruction(address):
    return next(asm.disasm(data[address-base:address-base+4],address))
for va,size in starts.items():
    assert owners.get(va,'9R')=='9R'
    assert db.execute('select size, region, origins from function where va=?',(va,)).fetchone()==(size,'code','prologue')
edges={0x63b092a8:0x63b08d10,0x63b09238:0x63b08e54,
       0x63b09388:0x63b08f90,0x63b09318:0x63b090cc}
for site,target in edges.items():
    ins=instruction(site)
    assert (ins.mnemonic,ins.op_str)==('bl',f'#{target:#x}')
    assert db.execute('select callee_va,kind from call_edge where site_va=?',(site,)).fetchone()==(target,'bl')
source=0x63f70074
fmt=0x63f700de
assert data[source-base:source-base+33]==b'FC/Alg/fc_alg_exif_face_data.cpp\0'
assert data[fmt-base:fmt-base+17]==b'POWER SCORE 0x%x\0'
refs=((0x63b08e08,0x63b08e0e,fmt),(0x63b08e30,0x63b08e36,source),
      (0x63b08f44,0x63b08f4a,fmt),(0x63b08f6c,0x63b08f72,source),
      (0x63b09080,0x63b09086,fmt),(0x63b090a8,0x63b090ae,source),
      (0x63b091c4,0x63b091ca,fmt),(0x63b091ec,0x63b091f2,source))
for load,add,address in refs:
    ins=instruction(load)
    assert ins.mnemonic=='ldr' and ins.op_str.startswith('r3, [pc, #')
    offset=int(ins.op_str.split('#')[1].rstrip(']'),0)
    literal=((load+4)&~3)+offset
    assert instruction(add).op_str=='r3, pc'
    assert (unpack_from('<I',data,literal-base)[0]+add+4)&0xffffffff==address
    if address==source:
        report=instruction(add+2)
        assert (report.mnemonic,report.op_str)==('bl','#0x63dac866')
for path in sys.argv[3:]:
    text=Path(path).read_bytes().lower()
    assert all(f'{va:08x}'.encode() not in text and str(va).encode() not in text for va in starts),path
print(json.dumps({'denominator':58144,'rows':{hex(k):v for k,v in starts.items()},
                  'calls_verified':len(edges),'source_xrefs':len(refs),'input_ledgers':len(sys.argv)-3},indent=2))
```
