# E1951 — Sampling two original YC shading grids

The packaged ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index owns exact Thumb entry `0x639835c8` as a 444-byte S9R prologue. The original named YC shading parent `0x6398b7d8` calls it at BL `0x6398ba88`. E1875 identifies the separate gain helper and mentions `0x639835c8` as an exclusive range endpoint. The prior four-bank replay stops earlier in the parent, before calling this routine.

The original starts with an aligned numeric record at r0. With a nonzero byte at +0xda, it uses the byte at +0xcc to select a stock sampling grid. Exact equality to 16 selects index table `0x63f2c09d`, weight table `0x63f2c0e9` and cap 15. Other tested values select `0x63f2c0bd`, `0x63f2c073` and cap 10. Each of the two native ARM copies moves 32 bytes. The verifier checks the Thumb-to-ARM call operands, the original ordered aligned word reads for each stock source, and both resulting stack arrays.

Let q and w be the corresponding original table bytes. For q below the cap, the original reads adjacent signed halfwords x and y from record +0xa4+2×q and +0xa6+2×q. The sampled value is `floor(((256−w)×x + w×y + 128)/256)`. Exact half ties round toward positive infinity. When q reaches the cap, the sample uses the halfword at the cap without interpolation. Each result is the low halfword of 16,384 minus that sample. The native body writes 32 ordered halfwords to its local stack record. The replay stops at `0x6398366c` before the next calibration step.

When +0xda is zero, the original takes a separate short path. It clears record byte +0xcd and stores word 2 at +0xd0 if byte +0xc4 is nonzero, or zero otherwise. The original then returns. The four short-route fixtures vary +0xc4 independently. The 108 active fixtures cover six mode bytes, three nonzero enable bytes, increasing and decreasing coefficients, alternating signs, repeated values and the signed halfword extrema. They verify 3,456 ordered sample halfword stores and unchanged bytes outside the admitted writes. Both routes operate on private fixtures.

This supports LOCATED for the exact containing function. The earlier record production, continuation after active sampling, and optical interpretation remain open. Main `6cb5338c`, photographic and related pending diffs #374–377, #381 and #383, and earlier proposal ledgers have no independent function credit for this address. No tag changes are proposed. The inspected small non-S9R rows were already mapped, lacked a stock producer witness for the nominal format, or named diagnostics outside the local numerical scope.

Use Python, Unicorn 2.1.4 and, for membership, Capstone 5.0.7 with the identity-matched SQLite project index. Set `PACKET` to this directory.

Save the two Python blocks below as `verify.py` and `membership.py` in the directory named by `PACKET`. To build a fresh index, run `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/round21-index` from the repository root. Set `AVCAM_INDEX` to the resulting `avcam_map.sqlite`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The 112-case twins have SHA-256 `5429f6597d3b762b21016cf6b47490ab0648a1ede7ed7aaa8018d6278fa42687`.

### verify.py

```python
"""Replay native YC shading coefficient sampling from two stock grids."""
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


ENTRY,STOP=0x639835c8,0x6398366c
MEMCPY=0x63ab8098
CODE=((ENTRY,STOP+2),(0x63983742,0x6398375c),(MEMCPY,0x63ab82d8))
POOL=0x6398375c
TABLES={16:(0x63f2c09d,0x63f2c0e9,15),0:(0x63f2c0bd,0x63f2c073,10)}

def main():
    u32=lambda address:unpack('<I',orig(address,4))[0]
    for pos,add,target in ((POOL+4,0x639835ee,TABLES[16][0]),(POOL+8,0x639835fa,TABLES[16][1]),
                           (POOL+12,0x6398360a,TABLES[0][0]),(POOL+16,0x63983616,TABLES[0][1])):
        assert (u32(pos)+add)&0xffffffff==target
    grids=[]
    source_records=(
        (0,)*16,
        tuple(i*1500-10000 for i in range(16)),
        tuple(10000-i*1500 for i in range(16)),
        tuple((-1)**i*(i*1000+511) for i in range(16)),
        tuple(32767 if i&1 else -32768 for i in range(16)),
        tuple(73 if i%3==0 else -21 for i in range(16)),
    )
    for mode in (0,10,15,16,17,255):
        for enable in (1,2,255):
            for coeff in source_records:
                idx,frac,cap=TABLES[16 if mode==16 else 0]
                indices,weights=orig(idx,32),orig(frac,32)
                expected=[]
                for i,q in enumerate(indices):
                    if q>=cap:
                        result=coeff[cap]
                    else:
                        w=weights[i]
                        result=((256-w)*coeff[q]+w*coeff[q+1]+128)//256
                    expected.append((16384-result)&65535)
                sp=SP-0x100
                frame=sp-0x98
                readonly=((A+0xa4,A+0xc4),(A+0xcc,A+0xcd),(A+0xda,A+0xdb))
                staged=((A+0xa4,pack('<16h',*coeff)),(A+0xcc,bytes((mode,))),
                        (A+0xda,bytes((enable,))),(frame,b'\xa5'*128))
                table_runs=tuple((p&~3,(p+35)&~3) for p in (idx,frac))
                reads=[]
                _,writes,obs,pcs,out,_=replay(ENTRY,{0:A},CODE,readonly=readonly,
                    scratch=((frame,frame+128),(frame+128,sp),(frame-32,frame)),
                    original=((POOL,POOL+20),*table_runs),staged=staged,
                    stop=STOP,stack_pointer=sp,stack_bytes=0,stack_delta=-0x98,
                    limit=1400,calls=(MEMCPY,),read_trace=reads)
                assert [args[:3] for _,args in obs]==[(frame+0x60,idx,32),(frame+0x40,frac,32)]
                actual_reads=[(a,n) for _,a,n in reads if any(lo<=a<hi for lo,hi in table_runs)]
                assert actual_reads==[(a,4) for lo,hi in table_runs for a in range(lo,hi,4)]
                assert out[0]==pack('<32H',*expected)+weights+indices
                assert [w for w in writes if frame<=w[0]<frame+64]==[
                    (frame+2*i,2,v) for i,v in enumerate(expected)]
                grids.append(dict(mode=mode,enable=enable,coefficients=list(coeff),
                                  output=expected,instructions=len(pcs)))
    bypass=[]
    for marker in (0,1,2,255):
        sp=SP-0x100
        _,writes,_,pcs,out,_=replay(ENTRY,{0:A},CODE,
            readonly=((A+0xc4,A+0xc5),(A+0xda,A+0xdb)),
            scratch=((A+0xcc,A+0xd4),(sp-0x98,sp)),
            original=((POOL,POOL+20),),
            staged=((A+0xc4,bytes((marker,))),(A+0xda,b'\0'),(A+0xcc,b'\xa5'*8)),
            stop=RET,stack_pointer=sp,stack_bytes=0,limit=32)
        expected=b'\xa5\0\xa5\xa5'+pack('<I',2 if marker else 0)
        assert out[0]==expected
        assert [w for w in writes if A<=w[0]<A+4096]==[(A+0xcd,1,0),(A+0xd0,4,2 if marker else 0)]
        assert pcs[-1]==0x6398375a
        bypass.append(dict(marker=marker,fields=expected.hex(),instructions=len(pcs)))
    print(json.dumps(dict(image_sha256=SHA,grids=grids,bypass=bypass),indent=2))

if __name__=='__main__':
    main()
```

### membership.py

```python
"""Confirm exact YC prologue and original sampled-grid call edges."""
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import orig,SHA,ENTRY

db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
signals=avcam_shards._signals(db)
assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
assert owners.get(ENTRY,'9R')=='9R'
assert db.execute('select size,region,origins from function where va=?',(ENTRY,)).fetchall()==[(444,'code','prologue')]
assert db.execute('select site_va,caller_va from call_edge where callee_va=?',(ENTRY,)).fetchall()==[(0x6398ba88,0x6398b7d8)]
d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for pc,mnemonic,dest in ((0x6398ba88,'bl',ENTRY),(0x639835ec,'blx',0x63ab8098),
                           (0x639835f8,'blx',0x63ab8098),(0x63983608,'blx',0x63ab8098),
                           (0x63983614,'blx',0x63ab8098)):
    op,=d.disasm(orig(pc,4),pc)
    assert (op.mnemonic,op.op_str)==(mnemonic,f'#{dest:#x}')
print(json.dumps(dict(entry=hex(ENTRY),caller='0x6398b7d8',call='0x6398ba88',
                      size=444,shard='9R',image_sha256=SHA),indent=2))
```
