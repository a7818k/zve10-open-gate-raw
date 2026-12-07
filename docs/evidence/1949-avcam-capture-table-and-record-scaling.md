# E1949 — Capture value lookup and Q8 exposure record scaling

The stock ILCE-6400 v2.00 ORIL input is 16,674,456 bytes at
0x635c6000, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Both exact original prologues belong to S9R in the corrected 58,144-row
index. Both named callers reference ExtInfo/EC_SetExtInfo.cpp.

## Capture value lookup at 0x63b9be24

The index span is 56 bytes. At 0x63ba1108 the original owner reads a
byte from r4+0xe44 and then calls the lookup at 0x63ba110c.
The bounded local input has byte a in r0, u16 b in r1, and the
original 0/1 table selector backed by the staged byte at 0x6441ca68.
E1893 separately identifies the stock EC logarithm tables. For
positive a the logarithm code is 256 times the integer bit order plus
the corresponding fractional table byte. For zero, the leaf uses a=1.
The original takes the logarithm difference L(a)−L(1), adds b and
retains its low halfword c. The independent oracle predicts the stock
table index `clamp(trunc((0x4400+126−3*c)/256), 0, 47)`.
The result in r0 is the addressed u32 from the 48-word table
at 0x63e3c8b4.

The replay checks the original two call operands and exact final
table load. Its 1,856 complete returns cover every final table cell,
both stock logarithm tables, zero substitution and the two clamped
ends. This supports SPEC_READY for the stated local lookup domain.
No new grade is attributed to the already graded logarithm difference
or to unindexed leaves.

## Q8 arithmetic at 0x63b9bed8

The index span is 176 bytes. The original source owner calls
0x63b9bf88 at 0x63ba1f94, and that routine tail-branches to this
entry at 0x63b9bfd8. The replay starts at the tail target with its
private readable record. The admitted branch has a nonzero divisor
d at byte +0x2d and unsigned halfwords `last >= first` at +0x58
and +0x5a respectively.

Define `Q(s,x)=(low32(s*x) >> 8)` with a logical shift, where s is
the u32 scale at +4. The initial term is Q(s,origin) with the u32
origin at +0x54. If first is zero, the routine returns that term.
Otherwise it returns the low word of
`Q(s,origin) + Q(s,floor(base/d)) + (first−1)*Q(s,floor(step/d))`,
where base and step are u16 at +0x6a and +0x6c. Both quotients run
through the original signed divider using positive operands. The
320 native returns vary the divisor and all terms, including
nonintegral division, zero terms and low-word product wrap.
The zero-divisor calibration branch and alternate ordering routes
remain open, so the proposal is DECOMPILED.

Neither replay writes outside the private stack. Both verify native
return, restored SP and preserved r4–r11. The physical units and
downstream exposure policy remain open.

## Reproduction

Use Python and Unicorn 2.1.4. The membership script uses Capstone
5.0.7 and the corrected first-party index with string xrefs. Run it
from the repository root and optionally pass prior address-bearing
ledgers for overlap checks.

Save the two Python blocks below as `verify.py` and `membership.py` in the directory named by `PACKET`. To build a fresh index, run `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/round21-index` from the repository root. Set `AVCAM_INDEX` to the resulting `avcam_map.sqlite`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > replay.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > replay-repeat.json
cmp replay.json replay-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The twin receipts contain 2,176 returns and have SHA-256
`3f202ff5af536b43d229c63590a0ffbfe9b0694d9e399643b42809e38caa384b`.
The two stock addresses have no prior credit on main 6cb5338c,
in topic heads for #371, #374, #376, #381 and #383, or in 139
prior proposals. This packet changes no tag grades.

### verify.py

```python
"""Replay original EC exposure table and Q8 arithmetic."""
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
           stop=RET,calls=(),stack_bytes=None,table_reads=None):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    selected=[]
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
        if kind==u.UC_MEM_READ and TABLE_OUT<=addr<TABLE_OUT+192:
            selected.append((addr,n))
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
        assert selected==table_reads
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


from itertools import product

DELTA = 0x63db50c2
LOG = 0x63b4cfa0
MODE_SLOT, MODE = 0x645a4798,0x6441ca68
LOG_TABLES=(0x63f7ab7b,0x63f7aa5e)
LOG_ROM=((0x63b4cfd8,0x63b4cfe8),(MODE_SLOT,MODE_SLOT+4),
         *((va,va+256) for va in LOG_TABLES))
LOOKUP, TABLE_OUT = 0x63b9be24,0x63e3c8b4
BLEND, DIV = 0x63b9bed8,0x635d9da0
SAVED = {i:0x6be23000+i for i in range(4,12)}
U32 = 0xffffffff
INDEX = 0x63db581a


def log_value(value, mode):
    value = value or 1
    order = value.bit_length()-1
    index = ((value << (31-order)) >> 23) & 255
    return 256*order + orig(LOG_TABLES[mode]+index,1)[0]


def lookup(a,b,mode):
    code = (log_value(a,mode)-log_value(1,mode)+b) & 65535
    numerator = 0x4400+126-3*code
    index = min(47,max(0,abs(numerator)//256 * (-1 if numerator<0 else 1)))
    offset = TABLE_OUT+4*index
    expected, = unpack_from("<I",orig(offset,4))
    result,writes,calls,_,_,regs = replay(
        LOOKUP,{0:a,1:b,**SAVED},
        ((LOOKUP,0x63b9be4c),(DELTA,0x63db50e8),(LOG,0x63b4cfd8),(INDEX,0x63db583e)),
        readonly=((MODE,MODE+1),),
        original=(*LOG_ROM,(0x63b9be4c,0x63b9be50),(TABLE_OUT,TABLE_OUT+192)),
        staged=((MODE,bytes([mode])),),limit=500,stack_bytes=24,calls=(DELTA,INDEX),
        table_reads=[(offset,4)])
    assert [(pc,args[:2] if pc==DELTA else args[:1]) for pc,args in calls]==[
        (DELTA,(a,1)),(INDEX,(code,))]
    assert result==expected and not writes
    assert all(regs[i]==value for i,value in SAVED.items())
    return [a,b,mode,index,result]


def blend(divisor,first,last,base,step,scale,origin):
    record=bytearray(112)
    for offset,fmt,value in ((4,"I",scale),(0x2d,"B",divisor),(0x54,"I",origin),
                              (0x58,"H",last),(0x5a,"H",first),
                              (0x6a,"H",base),(0x6c,"H",step)):
        data=pack("<"+fmt,value)
        record[offset:offset+len(data)]=data
    scaled_origin=(scale*origin&U32)>>8
    expected=scaled_origin
    if first:
        expected = (expected+((scale*(base//divisor)&U32)>>8)
                    +(first-1)*((scale*(step//divisor)&U32)>>8))&U32
    result,writes,calls,_,_,regs = replay(
        BLEND,{0:A,**SAVED},((BLEND,0x63b9bf78),(DIV,0x635da022)),
        readonly=((A,A+112),),staged=((A,record),),limit=420,stack_bytes=32,calls=(DIV,))
    assert [args[:2] for _,args in calls]==([(base,divisor),(step,divisor)] if first else [])
    assert result==expected and not writes
    assert all(regs[i]==value for i,value in SAVED.items())
    return [divisor,first,last,base,step,scale,origin,result]


table = [lookup(a,b,m) for a,b,m in product((0,1,2,31,127,128,255),range(0,65536,521),(0,1))]
for mode in (0,1):
    # Select a reachable code near the middle of each interior cell.
    table.extend(lookup(1,(0x4400+126-256*i-128)//3,mode) for i in range(1,47))
assert {row[3] for row in table}==set(range(48))
q8 = [blend(d,first,last,b,t,s,o)
      for d,(first,last),(b,t),(s,o) in product((1,2,3,255),((0,0),(0,5),(1,1),(4,9),(65535,65535)),
          ((0,0),(7,3),(11,19),(65535,65535)),((0,17),(257,319),(65535,U32),(U32,U32)))]
print(json.dumps({"image_sha256":SHA,"native_returns":len(table)+len(q8),"table":table,"q8":q8},
                 separators=(",",":")))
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
ROWS={0x63b9be24:56,0x63b9bed8:176}
BL=((0x63ba110c,0x63b9dc38,0x63b9be24),(0x63ba1f94,0x63ba1afc,0x63b9bf88))
SOURCES=tuple((owner,0x63f7a026,b"ExtInfo/EC_SetExtInfo.cpp\0")
              for owner in (0x63b9dc38,0x63ba1afc))
TAIL=(0x63b9bfd8,0x63b9bed8)


def verify(image,index,prior):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    assert insn(TAIL[0]) == ("b.w",f"#{TAIL[1]:#x}")
    with shards._connect(index) as db:
        data=shards._signals(db)
        owner=shards._propagate(shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        for address,size in ROWS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(address,)).fetchall()==[
                (size,"code","prologue")]
            assert owner.get(address,"9R")=="9R"
        for addr in (0x63db581a,):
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
            "direct_bl":[hex(site) for site,_,_ in BL],"tail_site":hex(TAIL[0]),"overlap_inputs":len(prior)}


if __name__=="__main__":
    image,index,*prior=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,prior),indent=2))
```
