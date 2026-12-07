# E1893 — Stock capture photometry lookup operators

The packaged ILCE-6400 v2.00 ORIL image is 16,674,456 bytes at
0x635c6000 with stock image SHA-256
90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e.

| Exact S9R entry | Indexed bytes | Original photographic caller | Native returns |
| --- | ---: | --- | ---: |
| 0x63db50c2 | 38 | EC_CaptureDev.cpp at 0x63b7c67e and the EC gamma path at 0x63baa308 | 538 |
| 0x63b4d088 | 36 | EC_CaptureRaw_DSLRGP.cpp at 0x63b7e5e4 | 538 |
| 0x63b4cfe8 | 84 | EC_CaptureRaw_DSLRGP.cpp at 0x63b82538 | 674 |

The operations below use original image tables and stage only the
corresponding 0/1 selector byte at the original address behind
pointer slot 0x645a4798. The live producer of that byte, physical
units and camera exposure decisions remain outside the replay.

## Logarithmic difference and biased reference

The original unindexed log lookup at 0x63b4cfa0 first substitutes 1
for incoming u32 zero. Let k be floor(log2(u)), calculated by the
independent integer oracle from the resulting u32 value u. It
normalizes u to set bit 31 and selects bits 30 through 23 as index i.
The selector at 0x6441ca68+0 chooses the 256-byte original ROM table
at 0x63f7ab7b (zero) or 0x63f7aa5e (one). The integer code L(u) is
256*k plus the indexed byte. Both tables are sampled at every index.

0x63db50c2 takes u32 a,b in r0/r1 and returns L(a)−L(b) as a 32-bit
word. 0x63b4d088 takes u32 a in r0 and returns the low unsigned
halfword of 0x1900+L(500000)−L(a). The fixed reference 500000 is read
from the original literal at 0x63b4d0a4. The fixtures distinguish
values around powers of two, zero substitution, both table selections,
upper u32 values, and both signs of the difference.

## Exponent-table gain conversion

For this scoped path, r0 is a u16 numerical code a above 0xc00.
The selector at 0x6441ca68+1 controls the reference b and scale s.
Zero chooses b=4096 and s=256000000 from the original code and literal.
One uses the incoming u16 reference in r1 and u32 scale in r2.
Let t=b−a and admit representable s16 differences. The index is
t mod 256 and the shift is 16−floor(t/256). The original lookup
0x63940224 loads a low halfword from the four-byte table entry at
0x64590384+4*index and adds 65536. The outer multiplies it by s and
logically shifts the 64-bit product right, returning the low word.
The tested shifts span 8 through 36 and results fit u32. There are
fixtures on both sides of shift 32 and every table index is exercised.
The earlier return for codes at or below 0xc00 is outside the
admitted gain contract.

## Reproduction and accounting

The verifier checks every full native return, both helper arguments,
restored SP and preserved callee-saved registers. No non-stack writes
are admitted. All three rows support SPEC_READY in the stated domains.
No separate grade is assigned to lookup or shift dependencies.
0x63b4cfa0 is unindexed. The nearby indexed prologues 0x63b4d03c and
0x63b4d064 are interior to native entries 0x63b4d038 and 0x63b4d060,
which are unindexed. E1887 covers separate interpolation routines.

Run python verify.py "$ORIL_IMAGE" with Unicorn 2.1.4. From the
repository root, use Capstone 5.0.7 and run
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" [prior-ledger ...].
The index must have matching image metadata and xrefs. It checks four
stock direct branches, named caller strings and exact S9R ownership.
No overlap found in 135 prior ledger inputs or the selected main
16ac893, #310 ec597782 and #313 0a510b32 snapshots. Both 1,750-case
receipts match SHA-256 c158c2f68f3fddff876db8a3b1a7f4491bd653dcf8170fa424895ef530fc7f13.

### verify.py

```python
"""Replay original EC photometry lookup arithmetic."""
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
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


from itertools import product

DELTA, BIAS, EXP = 0x63db50c2,0x63b4d088,0x63b4cfe8
LOG, SAMPLE, SHIFT = 0x63b4cfa0,0x63940224,0x63ac30a8
MODE_SLOT, MODE = 0x645a4798,0x6441ca68
TABLE_SLOT, TABLE = 0x645a3144,0x64590384
LOG_TABLES=(0x63f7ab7b,0x63f7aa5e)
LOG_ROM=((0x63b4cfd8,0x63b4cfe8),(MODE_SLOT,MODE_SLOT+4),
         *((va,va+256) for va in LOG_TABLES))
EXP_ROM=((0x63b4d02c,0x63b4d038),(0x6394027c,0x63940284),
         (MODE_SLOT,MODE_SLOT+4),(TABLE_SLOT,TABLE_SLOT+4),(TABLE,TABLE+1024))
SAVED={i:0x6be23000+i for i in range(4,12)}
U32=0xffffffff


def original_log(x, mode):
    u=x or 1
    order=u.bit_length()-1
    index=((u<<(31-order))>>23)&255
    return 256*order+orig(LOG_TABLES[mode]+index,1)[0]


def log_transforms():
    cases=[]
    pairs=((0,1),(0,0),(1,0),(1,4096),(4096,1),(4095,4096),(4097,4096),
           (1<<31,1),(U32,0),(0,U32),(32768,32769),(510,260),(500000,500001))
    pairs += tuple(((256+i)<<8,4096) for i in range(256))
    assert {((a>>(a.bit_length()-9))&255) for a,_ in pairs[-256:]}==set(range(256))
    for entry,mode,(a,b) in product((DELTA,BIAS),(0,1),pairs):
        if entry==DELTA:
            expected=original_log(a,mode)-original_log(b,mode)
            call_args=(a,b)
            end=0x63db50d6
        else:
            expected=(0x1900+original_log(500000,mode)-original_log(a,mode))&65535
            call_args=(500000,a)
            end=0x63b4d0a4
        staged=((MODE,bytes([mode])),)
        extra=((0x63b4d0a4,0x63b4d0a8),) if entry==BIAS else ()
        ret,writes,calls,pcs,_,regs=replay(entry,{**SAVED,0:a,1:b},((entry,end),(LOG,0x63b4cfd8)),
            readonly=((MODE,MODE+1),),original=(*LOG_ROM,*extra),staged=staged,calls=(LOG,),limit=540,
            stack_bytes=16)
        assert pcs[-1]==end-2 and ret==expected&U32 and not writes
        assert regs[4:12]==tuple(SAVED.values()) and tuple(r[0] for _,r in calls)==call_args
        cases.append((hex(entry),mode,a,b,ret))
    return cases


def gain_transforms():
    assert unpack_from("<I",orig(MODE_SLOT,4))[0]==MODE
    assert unpack_from("<I",orig(TABLE_SLOT,4))[0]==TABLE
    out=[]
    main_cases = product((0,1),(3073,3584,4095,4096,4097,4351,4352,6144,8192),
                         (3073,4096,5137),(256,65536,900000))
    all_cells = ((mode,4096+i,4096,65536) for mode,i in product((0,1),range(256)))
    from itertools import chain
    for mode,a,b,supplied_scale in chain(main_cases,all_cells):
        target=(b if mode else 4096)-a
        shift=16-(target//256)
        assert 0<=shift<=63
        index=target&255
        factor=65536+unpack_from("<H",orig(TABLE+4*index,2))[0]
        scale=supplied_scale if mode else 256_000_000
        expected=(factor*scale)>>shift
        assert expected<=U32
        ret,writes,seen,pcs,_,regs=replay(EXP,{**SAVED,0:a,1:b,2:supplied_scale},
            ((EXP,0x63b4d024),(SAMPLE,0x6394024a),(SHIFT,0x63ac30c0)),
            readonly=((MODE+1,MODE+2),),original=EXP_ROM,staged=((MODE+1,bytes([mode])),),
            calls=(SAMPLE,SHIFT),limit=180,stack_bytes=24)
        assert ret==expected and not writes and pcs[-1]==0x63b4d022
        assert regs[4:12]==tuple(SAVED.values())
        assert len(seen)==2 and seen[0][0]==SAMPLE and seen[0][1][0]==index
        assert seen[1][0]==SHIFT and seen[1][1][:3]==(
            (factor*scale)&U32,(factor*scale)>>32,shift)
        out.append((mode,a,b,supplied_scale,index,shift,ret))
    return out


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"log_cases":log_transforms(),"gain_cases":gain_transforms()},
                     separators=(",",":")))
```

### membership.py

```python
"""Check exact arithmetic membership, stock photometry edges, source context and overlap."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS={0x63db50c2:38,0x63b4d088:36,0x63b4cfe8:84}
BL=((0x63baa308,0x63baa2f0,0x63db50c2),(0x63b7c67e,0x63b7c29c,0x63db50c2),
    (0x63b7e5e4,0x63b7e5a4,0x63b4d088),(0x63b82538,0x63b81f98,0x63b4cfe8))
SOURCES=((0x63b7c29c,0x63f79adf,b"EC_CaptureDev.cpp"),
         (0x63b7e5a4,0x63f79c03,b"EC_CaptureRaw_DSLRGP.cpp"),
         (0x63b81f98,0x63f79c03,b"EC_CaptureRaw_DSLRGP.cpp"))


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
        for addr in (0x63b4cfa0,0x63b4d038,0x63b4d060):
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
