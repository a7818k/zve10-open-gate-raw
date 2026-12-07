# E1946 — Four YC lens-shading curves and their optional remapping

The packaged ILCE-6400 v2.00 ORIL maps at `0x635c6000`, has 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index assigns the exact 786-byte Thumb entry `0x6398b7d8` to S9R. Original calls at `0x6398cc16` and `0x6398d396` reach it. The two indexed source strings at `0x63f26b58` and `0x63f26bb0` independently name the YC lens-shading gain path. Neither string has a canonical bracket-tag key.

## Four independent curves

The original window starts at `0x6398b944`. A zero byte at r5+0x122 bypasses the four banks and preserves the output. Otherwise the original reads one u16 key at r5+0x126, reused by all four banks. It brackets that key against two u16 knots per bank at r4+0x410 plus a stride of four bytes. Each bank has 32 output bytes. Sample (i) of bank (b) uses its own byte pair at r4+0x310+2×(32×b+i). The original writes these values consecutively at r6+0x104 through +0x183. Within the admitted two-knot domain, endpoint selection and interpolation are verified for ascending, descending and repeated knots. Between unequal knots the signed change from the low-key ordinate is rounded to the nearest integer, with halves of the change rounded away from zero.

## Optional in-place remap

The word at r5+0xf0 must equal one for the original to call `0x639834e4` on each bank. Its PC-relative table slot is `0x645a99a8`, which resolves to record `0x64335c58`. The fixtures stage the scale byte at record offset +0x424. Values 31 or above preserve the interpolated bank. For scale s from zero through 30, the original visits each destination index i from 31 down to zero. It obtains q and r by dividing s×i by 31, with remainder r. It then writes `bank[q] + trunc((bank[q+1] − bank[q]) × r / 31)`. The reference implementation updates a separate expected bank in the same descending order. A zero scale repeats the first sample. The tests include zero and nonzero fractional positions, positive and negative interpolation differences, and scale 30/31 boundary cases.

The 150 native windows check the exact stop at `0x6398ba28`, the expected bracket pointers, keys and ordinate pointers, all 24,960 ordered output stores and unchanged adjacent bytes. The verifier branches through original CPU implementations of the bracket, interpolation and remap helpers. The inputs are distinct fixture records with stock pointers loaded from the image wherever stated. Earlier calibration generation, later route decisions and physical or rendered shading remain outside the measured window.

This supports LOCATED for the containing entry. E1840's exact bracket and E1875's different gain helper retain their prior attribution. The remap helper has no exact index start and receives no separate credit. Main `df6185b3`, #371, #374 and the earlier exact proposals have no independent credit for this entry. No tag grades change.

Run from the checkout using Python, Unicorn 2.1.4 and, for membership, Capstone 5.0.7 plus the corrected image SQLite index. Set `PACKET` to this directory.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The two stock extractions give byte-identical receipts at SHA-256 `be181bf93238915c9c51debdb1ef9229d0e25e142e296d2c78ca09f7b6d4d416`.

### verify.py

```python
"""Replay four stock YC lens-shading interpolation channels and native remapping."""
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


ENTRY,STOP=0x6398b944,0x6398ba28
INIT,BRACKET,INTERP,REMAP=0x63d40d10,0x63d40d20,0x639488e8,0x639834e4
DIV=(0x635d9da0,0x635da034)
CODE=((ENTRY,STOP+2),(INIT,0x63d40d20),(BRACKET,0x63d40daa),
      (INTERP,0x6394896e),(0x6394897a,0x63948980),(REMAP,0x63983530),DIV)
POOL=0x63983530

def trunc_ratio(n,d):
    return abs(n)//d if n>=0 else -(abs(n)//d)

def mix(knots,ordinates,key):
    (lo,first),(hi,last)=sorted(zip(knots,ordinates),key=lambda item:item[0])
    if lo==hi:
        return first if key<lo else last
    if key<=lo:
        return first
    if key>=hi:
        return last
    n=(last-first)*(key-lo)
    q,r=divmod(abs(n),hi-lo)
    return first+(1 if n>=0 else -1)*(q+(2*r>=hi-lo))

def main():
    u32=lambda address:unpack('<I',orig(address,4))[0]
    slot=(0x639834ec+u32(POOL)+u32(POOL+4))&0xffffffff
    scale_addr=u32(slot)+0x424
    assert scale_addr==0x6433607c,hex(scale_addr)
    knots=((8,16),(16,8),(14,14),(4,260))
    table=bytes((19+i*37+i//64*3)%256 for i in range(256))
    cases=[]
    for key in (0,4,5,8,9,12,13,14,15,16,17,259,260,261,65535):
        for enabled,mode,scale in ((0,1,15),(1,0,15),(1,2,15),(1,1,0),
                                   (1,1,1),(1,1,15),(1,1,30),(1,1,31),(1,1,32),(1,1,255)):
            sp=SP-0x100
            staged=((A+0x122,bytes((enabled,))),(A+0x126,pack('<H',key)),(A+0xf0,pack('<I',mode)),
                    (B+0x310,table),(B+0x410,pack('<8H',*(v for pair in knots for v in pair))),
                    (scale_addr,bytes((scale,))),(DEST+0x100,b'\xa5'*136))
            _,writes,obs,pcs,out,_=replay(ENTRY,{4:B,5:A,6:DEST},CODE,
                readonly=tuple((a,a+len(buf)) for a,buf in staged[:-1]),
                scratch=((DEST+0x100,DEST+0x188),(sp,sp+20),(sp-128,sp)),
                original=((POOL,POOL+8),(slot,slot+4)),
                staged=staged,limit=24000,stop=STOP,stack_pointer=sp,stack_bytes=0,
                calls=(BRACKET,INTERP,REMAP))
            expected=[]
            output=bytearray(128)
            observed_expected=[]
            if enabled:
                for channel in range(4):
                    observed_expected.append((BRACKET,(sp,B+0x410+4*channel,key)))
                    for i in range(32):
                        a=channel*32+i
                        observed_expected.append((INTERP,(sp,B+0x310+2*a)))
                        output[a]=mix(knots[channel],table[2*a:2*a+2],key)
                        expected.append((DEST+0x104+a,1,output[a]))
                if mode==1:
                    for channel in range(4):
                        base=channel*32
                        observed_expected.append((REMAP,(DEST+0x104+base,)))
                        if scale<=30:
                            for i in range(31,-1,-1):
                                q,r=divmod(scale*i,31)
                                first,last=output[base+q:base+q+2]
                                new=first+trunc_ratio((last-first)*r,31)
                                output[base+i]=new
                                expected.append((DEST+0x104+base+i,1,new))
            assert [(pc,args[:len(vals)]) for (pc,args),(loc,vals) in zip(obs,observed_expected)]==observed_expected
            assert len(obs)==len(observed_expected)
            assert [w for w in writes if DEST<=w[0]<DEST+4096]==expected
            assert out[0]==b'\xa5'*4+(bytes(output) if enabled else b'\xa5'*128)+b'\xa5'*4
            cases.append(dict(key=key,enabled=enabled,mode=mode,scale=scale,writes=len(expected),
                              output=sha256(out[0]).hexdigest(),instructions=len(pcs)))
    print(json.dumps(dict(image_sha256=SHA,cases=cases),indent=2))

if __name__=='__main__':
    main()
```

### membership.py

```python
"""Verify the exact four-channel YC function, calls and source anchors."""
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
entry=0x6398b7d8
assert owners.get(entry,'9R')=='9R'
assert db.execute('select size,region,origins from function where va=?',(entry,)).fetchall()==[(786,'code','prologue')]
assert db.execute('select 1 from function where va=?',(0x639834e4,)).fetchall()==[]
edges=((0x6398cc16,0x6398cbe4,entry),(0x6398d396,0x6398d2bc,entry),
       (0x6398b95e,entry,0x63d40d20),(0x6398b96e,entry,0x639488e8),
       (0x6398ba0c,entry,0x639834e4))
d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for site,caller,target in edges:
    op,=d.disasm(orig(site,4),site)
    assert (op.mnemonic,op.op_str)==('bl',f'#{target:#x}')
    assert db.execute('select caller_va,callee_va from call_edge where site_va=?',(site,)).fetchall()==[(caller,target)]
labels={0x63f26b58:b'YC: SHD::CalcLensShdGainAdj',0x63f26bb0:b'YC: SHD::CalcLensShdGain'}
for va,prefix in labels.items():
    assert orig(va,len(prefix))==prefix
    assert db.execute('select function_va from string_ref where string_va=?',(va,)).fetchall()==[(entry,)]
    assert db.execute('select tag from string_tag where string_va=?',(va,)).fetchall()==[]
print(json.dumps(dict(entry=hex(entry),size=786,shard='9R',labels=list(map(hex,labels)),
                      callsites=[hex(s) for s,_,_ in edges]),indent=2))
```
