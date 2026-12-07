# E1898 — Stock exponent lookup and two exposure-factor encodings

The stock ILCE-6400 v2.00 packaged ORIL has 16,674,456 bytes at
0x635c6000 and SHA-256
90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e.
Each proposed entry exactly matches a corrected S9R prologue row.

| Entry | Indexed bytes | Original photographic use | Native cases |
| --- | ---: | --- | ---: |
| 0x63940224 | 96 | CaptureRaw → 0x63b4cfe8 at 0x63b82538 → exponent at 0x63b4d010 | 526 |
| 0x63dbb348 | 26 | Named ExtInfo path at 0x63ba1016 | 83 |
| 0x63dbb362 | 40 | Named ExtInfo at 0x63ba04a8 → 0x63b9c040 → pair conversion at 0x63b9c0e8 | 128 |

## Stock exponent and rounded factor

The original table slot 0x645a3144 resolves 0x64590384. For input
code x in the admitted signed range −4096 through 65535, x≥4096
returns 0xffffffff. Otherwise write abs(x)=256*k+f. Let n be
65536 plus the original u16 at table+4*f. For x≥0, 0x63940224
returns n shifted left by k. For x<0 the result is `max(1, floor(2^31 / floor(n/2)) >> k)`.
The shift precedes the minimum-value clamp. The oracle
uses exact integer division. The native negative branch receives
those operands, so the order of the inner floor and the shift is
observable. The direct cases cover every table cell on each sign,
zero, positions around whole-code boundaries and the upper
sentinel. #329's E1893 previously executed only the positive
fractional lookup as a dependency of a different graded owner.

0x63dbb348 subtracts 4096 from its numerical input a, calls
that same original exponent and returns
max(1,low32(exponent(a−4096)+32768)>>16).
The admitted input is u16 0 through 8191. The replay verifies
the exact original exponent input and every native result in its
sample. It includes both signs, unity, and the top admitted input.

## Two-field stock factor encoding

0x63dbb362 accepts numeric code a and disjoint aligned output
pointers to one u16 and one u32. For this local contract
2700≤a≤5000. For a≤4096, set t=3*a−8192. The original table
index is floor((t+128)/256) for t<127, or floor((t−127)/256)
otherwise. Read an unsigned halfword v from original table
0x63e6a8d8 at that index. The output pair is (v/10,1) when v is
divisible by 10 and (v,10) otherwise.

For a>4096 use index floor((3*a−12032−127)/256). Read original
unsigned word v from 0x63e3c150 at that index. The output pair is
(1,v/10) when v is divisible by 10 and (10,v) otherwise. The
native wrapper publishes the halfword and then the word and
leaves floor(v/10) in r0. Output field meanings and caller
use of residual r0 remain open. The original arithmetic
implementation 0x63b4d0a8 is unindexed and receives no separate
credit. A neighboring indexed prologue also has a different
true start and was excluded.

## Reproduction and accounting

The 737 complete native returns prove both original table routes
with divisible and nondivisible selections, exact division
operands, caller-visible output widths, unchanged surrounding
bytes, restored stack pointer and callee-saved registers. The
stock table reads are directly verified under a pinned image and
bounded private input/output. Local numerical codes and
calibration tables are the limit of the claims.

Run python verify.py "$ORIL_IMAGE" with Unicorn 2.1.4. From the
repository root use Capstone 5.0.7 and run
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" [prior-ledger ...].
The corrected 58,144-row index is checked against its image metadata.
Membership checks seven direct original edges and named CaptureRaw
and ExtInfo context. Merged main `fe217790` and the #313 and #329 topic trees
contain no separate credit for these entries. The 139 prior ledger
inputs likewise show no overlap. Proposed grades are SPEC_READY
for the three bounded contracts above. Both native receipts match
SHA-256 e2b9e684a9940c3b3f4d71e4884a75c921e01f37cd8b1dc02b6c04c511f7d99e.

### verify.py

```python
"""Replay original EC exposure table operators and their outputs."""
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
           stop=RET,calls=(),stack_bytes=None,caller_stack_word=False,table_reads=None):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed_reads=[]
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
        if table_reads is not None and kind == u.UC_MEM_READ and any(
                lo <= addr < hi for lo,hi in ((TABLE,TABLE+1024),(LD_TABLE,LD_TABLE+32),(HD_TABLE,HD_TABLE+48))):
            observed_reads.append((addr,n))
        if caller_stack_word and kind==u.UC_MEM_READ and (addr,n)==(SP,2):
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
    if table_reads is not None:
        assert observed_reads==table_reads
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


from itertools import chain

EXPO, ROUND, PAIR = 0x63940224,0x63dbb348,0x63dbb362
TABLE_SLOT, TABLE=0x645a3144,0x64590384
LD_TABLE, HD_TABLE=0x63e6a8d8,0x63e3c150
EXPO_ROM=((0x6394027c,0x63940284),(TABLE_SLOT,TABLE_SLOT+4),(TABLE,TABLE+1024))
EXPO_CODE=((EXPO,0x6394027a),(0x63d3cd4e,0x63d3cd56),(0x635d9b28,0x635da034))
SAVED={r:0x561fa000+r for r in range(4,12)}
U32=0xffffffff


def exponent(code):
    if code>=4096:
        return U32
    k,f=divmod(abs(code),256)
    n=65536+unpack_from("<H",orig(TABLE+4*f,2))[0]
    if code>=0:
        return n<<k
    return max(1,((1<<31)//(n//2))>>k)


def exponent_cases():
    assert unpack_from("<I",orig(TABLE_SLOT,4))[0]==TABLE
    ret=[]
    codes=sorted(set(chain(range(-256,257),(-4096,-4095,-2048,-257,257,2047,2048,
                                           2049,4094,4095,4096,4097,65535))))
    for x in codes:
        actual,writes,calls,_,_,regs=replay(EXPO,{**SAVED,0:x},EXPO_CODE,original=EXPO_ROM,
            calls=(0x635d9b28,),stack_bytes=96,limit=500,
            table_reads=[] if x>=4096 else [(TABLE+4*(abs(x)%256),2)])
        assert actual==exponent(x) and not writes and regs[4:12]==tuple(SAVED.values())
        n=65536+unpack_from("<H",orig(TABLE+4*(abs(x)%256),2))[0]
        assert [a[:2] for _,a in calls]==([(1<<31,n//2)] if x<0 else [])
        ret.append((x,actual))
    return ret


def rounded_cases():
    out=[]
    for a in sorted(set(chain(range(3840,4352,7),(0,255,2048,4095,4096,4097,6144,8190,8191)))):
        expected=max(1,((exponent(a-4096)+0x8000)&U32)>>16)
        actual,writes,calls,pcs,_,regs=replay(ROUND,{**SAVED,0:a},
            ((ROUND,0x63dbb35e),*EXPO_CODE),original=EXPO_ROM,calls=(EXPO,),
            stack_bytes=112,limit=520,table_reads=[(TABLE+4*(abs(a-4096)%256),2)])
        assert actual==expected and not writes and pcs[-1]==0x63dbb35c
        assert regs[4:12]==tuple(SAVED.values()) and [r[0] for _,r in calls]==[(a-4096)&U32]
        out.append((a,actual))
    return out


def pair_cases():
    out=[]
    codes=sorted(set(chain(range(2700,5001,19),(2700,2731,2732,4095,4096,4097,4999,5000))))
    for value in codes:
        if value<=4096:
            num=3*value-8192
            index=((num+128) if num<127 else (num-127))//256
            assert 0<=index<16
            word=unpack_from("<H",orig(LD_TABLE+2*index,2))[0]
            short,wide=(word//10,1) if word%10==0 else (word,10)
        else:
            index=(3*value-12032-127)//256
            assert 0<=index<12
            word=unpack_from("<I",orig(HD_TABLE+4*index,4))[0]
            short,wide=(1,word//10) if word%10==0 else (10,word)
        initial=b"\xa5"*12
        value_ret,writes,calls,pcs,(mem,),regs=replay(PAIR,{**SAVED,0:value,1:DEST,2:DEST+4},
            ((PAIR,0x63dbb386),(0x63b4d0a8,0x63b4d120),(0x635d9b28,0x635da034)),
            original=((0x63b4d120,0x63b4d128),(LD_TABLE,LD_TABLE+32),(HD_TABLE,HD_TABLE+48)),
            scratch=((DEST,DEST+12),),staged=((DEST,initial),),
            calls=(0x635d9d84,0x635d9b28),stack_bytes=112,limit=480,
            table_reads=[(LD_TABLE+2*index,2)] if value<=4096 else [(HD_TABLE+4*index,4)])
        assert value_ret==word//10
        assert pcs[-1]==0x63dbb384 and regs[4:12]==tuple(SAVED.values())
        assert writes==[(DEST,2,short),(DEST+4,4,wide)]
        assert mem==pack("<H",short)+b"\xa5"*2+pack("<I",wide)+b"\xa5"*4
        assert calls[0][0]==0x635d9d84 and calls[0][1][:2]==(word,10)
        out.append((value,index,word,short,wide))
    return out


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"exponent":exponent_cases(),
                      "rounded":rounded_cases(),"pairs":pair_cases()},separators=(",",":")))
```

### membership.py

```python
"""Check exact arithmetic membership, stock calibration edges, source context and overlap."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS={0x63940224:96,0x63dbb348:26,0x63dbb362:40}
BL=((0x63b82538,0x63b81f98,0x63b4cfe8),(0x63b4d010,0x63b4cfe8,0x63940224),
    (0x63ba1016,0x63b9dc38,0x63dbb348),(0x63dbb34e,0x63dbb348,0x63940224),
    (0x63ba04a8,0x63b9dc38,0x63b9c040),(0x63b9c0e8,0x63b9c040,0x63dbb362),
    (0x63dbb376,0x63dbb362,0x63b4d0a8))
SOURCES=((0x63b81f98,0x63f79c03,b"EC_CaptureRaw_DSLRGP.cpp"),
         (0x63b9dc38,0x63f7a026,b"ExtInfo/EC_SetExtInfo.cpp"))


def verify(image,index,prior):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    with shards._connect(index) as db:
        data=shards._signals(db)
        owner=shards._propagate(shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        for address,size in ROWS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(address,)).fetchall()==[
                (size,"code","prologue")]
            assert owner.get(address,"9R")=="9R"
        for addr in (0x63b4d0a8,0x63dbb386):
            assert not db.execute("SELECT 1 FROM function WHERE va=?",(addr,)).fetchone()
        for site,caller,target in BL:
            assert insn(site)==("bl",f"#{target:#x}")
            assert db.execute("SELECT 1 FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=? AND kind='bl'",
                              (site,caller,target)).fetchone()
        for caller,va,label in SOURCES:
            assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",(caller,va)).fetchone()
            assert image[va-BASE:va-BASE+len(label)]==label
    matcher=re.compile(r"(?<!\w)(?:"+"|".join(s for va in ROWS for s in (hex(va),str(va)))+r")(?!\w)",re.I)
    for path in prior:
        assert not matcher.search(path.read_text()), f"possible address overlap in {path}"
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,
            "indexed_rows":{hex(va):size for va,size in ROWS.items()},
            "direct_bl":[hex(site) for site,_,_ in BL],"overlap_inputs":len(prior)}


if __name__=="__main__":
    image,index,*prior=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,prior),indent=2))
```
