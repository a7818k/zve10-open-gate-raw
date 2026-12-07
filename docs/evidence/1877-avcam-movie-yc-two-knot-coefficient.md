# E1877 — Movie YC two-knot coefficient and output fields

The verifier operates on the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes mapped at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Original movie YC caller `0x6397137c` reaches exact S9R Thumb entry `0x6395c414` at BL `0x6397149c`. The containing function has a unique 1,884-byte prologue row. E0609 and E1840 cite it as context. E1840 credits the separate bracket and E1870 examines two different calibrated byte-output entries. The three original Wbgain format strings referenced by this parent have no canonical bracket-tag rows. Their exact operands and relation to this coefficient are outside the claim.

The replay enters at `0x6395c436` with the two-node bracket record initialized and r9 pointing at three staged u16 values. The original reads the lookup key from +0, and loads knots at +2 and +4. It stages fixed ordinates 0 and 128 on the stack. For the observed original selector values 3 and 4, the two native calls at `0x6395c490` and `0x6395c498` use the expected stack ranges. The original stores word zero at sp+0x44, then the zero-extended interpolated byte as a halfword at sp+0x42. The fixture selector is at the original table location `0x6433bc88`, resolved through the original pointer slot `0x645a8420`.

For unequal knots, pair each raw knot with its original ordinate and sort by knot value. The scalar oracle selects the endpoint outside the interval. Inside, it adds the signed ordinate difference multiplied by the distance from the lower knot and divided by the knot span, rounded to nearest with halfway magnitude rounded up. For equal knots the result is 0 below the knot or 128 at and above it. The 178 fixtures cover both selectors, ascending and descending order, equal knots, near-upper-u16 knots, exact endpoints, interior fractions and half steps in each direction. The replay checks operand preparation, exact output store order, the bounded stack and the original continuation at `0x6395c4b8`. Earlier initialization and later output consumption remain open. The claimed maturity is LOCATED for the original containing function. This test establishes no conversion from stored still-camera white-balance settings or subsequent photographic rendering.

## Reproduction

Use Unicorn 2.1.4, Capstone 5.0.7 and the corrected index for the stock image. Save the two Python blocks below as `verify.py` and `membership.py`.

```sh
python verify.py "$ORIL_IMAGE" > first.json
python verify.py "$ORIL_IMAGE" > second.json
cmp first.json second.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Both receipts have SHA-256 `e74bba7856e875b3179dbe85f103507395f8f0d20e0c0a12da39912f19be7fb2`. The exact-address comparison covered prior proposals, the tracked setting ledger and evidence on the checked Git refs. E0609 and E1840 cite this function as caller context. The new LOCATED grade covers only the measured interior window.

### verify.py

```python
"""Replay the original local YC coefficient output from two staged knots."""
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


ENTRY,STOP=0x6395c436,0x6395c4b8
GOT=0x645a8420
BRACKET,INTERP,DIV=0x63d40d20,0x639488e8,0x635d9da0
CODE=((ENTRY,0x6395c47a),(0x6395c488,0x6395c4a6),(STOP,STOP+2),(BRACKET,0x63d40daa),(INTERP,0x6394896e),
      (0x6394897a,0x63948980),(DIV,0x635da034))

def scalar(knots,values,key):
    (a,x),(b,y)=sorted(zip(knots,values))
    if a==b:
        return x if key<a else y
    if key<=a:
        return x
    if key>=b:
        return y
    numerator=abs(y-x)*(key-a)
    q,r=divmod(numerator,b-a)
    return x+(1 if y>=x else -1)*(q+(2*r>=b-a))

def main():
    cases=[]
    values,meta=(0,128),0
    pool=0x6395c918
    assert 0x6395c456+sum(unpack('<2I',orig(pool,8)))==GOT
    assert unpack('<I',orig(GOT,4))==(0x6433bc70,)
    for knots in ((4,12),(12,4),(101,106),(106,101),(8,14),(14,8),
                  (4,4),(65530,65534),(65534,65530),(1024,1280),(1280,1024)):
        low,high=sorted(knots)
        keys=range(low-1,high+2) if high-low<32 else (low-1,low,low+1,low+2,low+3,high-1,high,high+1)
        for key in keys:
            for selector in (3,4):
                sp=SP-0x100
                initial=bytes((2,))+b'\xa5'*19
                coefficient=scalar(knots,values,key)
                _,writes,calls,pcs,out,_=replay(ENTRY,{9:B},CODE,
                    readonly=((B,B+6),(0x6433bc88,0x6433bc89)),
                    original=((pool,pool+8),(GOT,GOT+4)),
                    scratch=((sp+0x42,sp+0x48),(sp+0xbc,sp+0xd6),(sp-0x100,sp)),
                    staged=((B,pack('<3H',key,*knots)),(0x6433bc88,bytes((selector,))),
                            (sp+0x42,b'\xa5'*6),(sp+0xbc,initial+b'\xa5'*6)),stop=STOP,
                    calls=(BRACKET,INTERP,DIV),limit=256,stack_pointer=sp,stack_bytes=0)
                assert [pc for pc,_ in calls][:2]==[BRACKET,INTERP]
                assert calls[0][1][:3]==(sp+0xbc,sp+0xd0,key) and calls[1][1][:2]==(sp+0xbc,sp+0xd4)
                assert out[0]==pack('<HI',coefficient,meta)
                assert [w for w in writes if sp+0xd0<=w[0]<sp+0xd6]==[
                    (sp+0xd2,2,knots[1]),(sp+0xd4,1,0),(sp+0xd5,1,128),(sp+0xd0,2,knots[0])]
                assert [w for w in writes if sp+0x42<=w[0]<sp+0x48]==[
                    (sp+0x44,4,meta),(sp+0x42,2,coefficient)]
                cases.append([knots,selector,key,coefficient,len(pcs)])
    print(json.dumps({'sha256':SHA,'cases':cases},indent=2))

if __name__=='__main__':
    main()
```

### membership.py

```python
"""Verify the exact YC containing entry and its original arithmetic edges."""
import json
from pathlib import Path
import sqlite3
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import DATA, BASE, SHA

if not __debug__:
    raise RuntimeError("Run with assertions enabled")
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
signals = avcam_shards._signals(db)
assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
rows = {0x6395c414:1884}
all_calls = {0x6397149c:(0x6397137c,0x6395c414),0x6395c490:(0x6395c414,0x63d40d20),0x6395c498:(0x6395c414,0x639488e8)}
for va,size in rows.items():
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[(size,"code","prologue")]
    assert owners.get(va,"9R")=="9R"
assert 0x639488e8 not in signals["functions"]
d = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for site,(caller,target) in all_calls.items():
    (insn,) = d.disasm(DATA[site-BASE:site-BASE+4],site)
    assert (insn.mnemonic,insn.op_str)==("bl",f"#{target:#x}")
    assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchall()==[(caller,target,"bl")]
for address in (0x63f22889,0x63f228bb,0x63f228ed):
    text, = db.execute("SELECT text FROM string WHERE va=?",(address,)).fetchone()
    assert "DCV::job_YC_CalcParam: Wbgain" in text
    assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",(0x6395c414,address)).fetchone()
    assert db.execute("select tag from string_tag where string_va=?",(address,)).fetchall()==[]
print(json.dumps({"denominator":58144,"shard":"9R","entries":{hex(va):size for va,size in rows.items()},
                  "call_sites":[hex(site) for site in all_calls]},indent=2))
```
