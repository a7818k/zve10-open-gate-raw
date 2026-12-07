# E1936 — Six-channel color adjustment and output ordering

The reference is the packaged ILCE-6400 v2.00 ORIL at `0x635c6000`, 16,674,456 bytes with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index assigns the exact 3,748-byte Thumb entry `0x63ae7604` to S9R. Original caller `0x63ace244` reaches it at BL `0x63ace308`. It passes the r3 argument in sl at the call, and the callee loads the effective source record into r5 from [r7] at `0x63ae76b2`. The replay uses a private record at the interior boundary.

From `0x63ae79b2` the original reads six pairs of bytes. For index i from zero to five, it adds the raw byte at [r5+0x650+i] to the raw byte at [r5+0x1ac+i] and stores the sum modulo 256 at [r4+offset]. The ordered offsets are `0x31, 0x33, 0x35, 0x34, 0x36, 0x32`. The observed operation wraps without saturation. It does not determine the photographic signed interpretation of the source bytes. The original then writes one at r4+0x30 if any resulting byte is nonzero, or zero if all six are zero. The aligned reads at +0x30 and, conditionally, +0x34 combine the byte tests. The former excludes its old flag and the neighbor at +0x37 is masked out of the latter. Execution stops at `0x63ae7a26` after the flag store.

The oracle verifies 3,075 bounded original windows. Each of six positions takes all 256 adjustment bytes against zero baselines and a separate fixed asymmetric baseline vector. Three joint fixtures distinguish all-channel cancellation to zero, multi-channel wrap and mixed high-bit data. Fixtures seed the old flag with nonzero data and vary the +0x37 neighbor between zero and 255. The verifier compares exact load widths and order, each output store and the final flag, checks the preserved neighbor, and confirms the stop.

All six canonical `ColorDepth` tags remain DECOMPILED. E0773 identifies their signed comparisons against a global setting record. The separate local writer in E0774 and #353 confirms writes at offsets +0x650 through +0x655 from its original fixed base `0x64407c40`. The new arithmetic consumes the same offsets from a caller-supplied record. A separate observed metadata writer `0x638a9f80` also copies those offsets into its own output, but its r5 comes from a different input pointer. These parallels do not establish how the saved setting bytes reach the numerical record. No ColorDepth tag upgrade is proposed.

The bounded arithmetic supports LOCATED for `0x63ae7604`. The previous base, local topic and pending photographic changes were checked for exact-entry overlap. No other sibling or arithmetic helper is credited.

Use Python and Unicorn 2.1.4. Membership adds Capstone 5.0.7 and the corrected identity-matched index with xrefs. Set `PACKET` to this directory and supply both stock extractions.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" upstream/main HEAD
```

Twin receipts have SHA-256 `b17762afe5e600aa9abd79495e41a110ecaa8c9b849c803b99c4de988e1473b2`.

### verify.py

```python
"""Verify original six-channel color adjustment and active-flag arithmetic."""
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


ENTRY,STOP=0x63ae79b2,0x63ae7a26
CHANNEL_POSITIONS=(0x31,0x33,0x35,0x34,0x36,0x32)

def main():
    cases=[]
    alternate=(17,51,85,127,170,255)
    staged=[]
    for basis in ((0,)*6,alternate):
        for channel in range(6):
            for value in range(256):
                adjustments=bytearray(6)
                adjustments[channel]=value
                staged.append((basis,adjustments,channel,value))
    cancel=tuple((-v)%256 for v in alternate)
    staged += [(alternate,bytes(cancel),None,0),
               (alternate,bytes([255]*6),None,1),
               (alternate,bytes([127,128,255,1,0,254]),None,2)]
    for basis,adjustments,channel,value in staged:
        # The two neighboring bytes are outside the flag reduction.
        outside=(255,255) if value&1 else (127,0)
        packed=bytes([outside[0],0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,outside[1]])
        expected=bytearray(packed)
        outputs=tuple((a+b)%256 for a,b in zip(adjustments,basis))
        for pos,y in zip(CHANNEL_POSITIONS,outputs):
            expected[pos-0x30]=y
        expected[0]=int(any(outputs))
        seen=[]
        _,writes,_,pcs,out,_=replay(ENTRY,{4:A,5:B},((ENTRY,STOP+2),),
            readonly=((B+0x650,B+0x656),(B+0x1ac,B+0x1b2)),scratch=((A+0x30,A+0x38),),
            staged=((B+0x650,adjustments),(B+0x1ac,bytes(basis)),(A+0x30,packed)),
            stop=STOP,stack_bytes=0,limit=60,read_trace=seen)
        assert out[0]==expected
        assert writes==[(A+pos,1,y) for pos,y in zip(CHANNEL_POSITIONS,outputs)]+[(A+0x30,1,expected[0])]
        data_reads=[(addr,size) for _,addr,size in seen]
        bases=[item for i in range(6) for item in ((B+0x650+i,1),(B+0x1ac+i,1))]
        assert data_reads==bases+[(A+0x30,4)]+([] if outputs[0] or outputs[1] else [(A+0x34,4)])
        cases.append(dict(channel=channel,adjust=value,biased=bool(any(basis)),active=expected[0],
                          output=list(outputs),instructions=len(pcs)))
    print(json.dumps(dict(image_sha256=SHA,windows=cases),indent=2))

if __name__=='__main__':
    main()
```

### membership.py

```python
"""Verify exact original entry, direct caller and six canonical tag rows."""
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
assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
parent,site=0x63ae7604,0x63ace308
assert owners.get(parent,'9R')=='9R'
assert db.execute('select size,region,origins from function where va=?',(parent,)).fetchall()==[(3748,'code','prologue')]
assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',(site,)).fetchall()==[(0x63ace244,parent,'bl')]
op,=Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(orig(site,4),site)
assert (op.mnemonic,op.op_str)==('bl','#0x63ae7604')
tags={f'ColorDepth{c}':va for c,va in zip(
    ('Red','Green','Blue','Cyan','Magenta','Yellow'),
    (0x63f81e5e,0x63f81e98,0x63f81ed4,0x63f81f0f,0x63f81f4a,0x63f81f88))}
grades={}
for ref in sys.argv[3:]:
    raw=subprocess.check_output(['git','show',f'{ref}:docs/avcam-map/shards/S9R_residue.json'])
    rows={r['tag']:r for r in json.loads(raw)['items']['tags']}
    ledger=subprocess.check_output(['git','show',f'{ref}:docs/avcam-map/setting-functions.jsonl'])
    assert b'63ae7604' not in ledger.lower()
    for tag,va in tags.items():
        assert db.execute('select string_va from string_tag where tag=?',(tag,)).fetchall()==[(va,)]
        assert rows[tag]['strings']==1 and rows[tag]['state']=='DECOMPILED'
    grades[ref]={tag:rows[tag]['state'] for tag in tags}
print(json.dumps(dict(entry=hex(parent),size=3748,caller=hex(site),shard='9R',grades=grades),indent=2))
```
