# E1890 — Dual-axis rectangle alignment

The stock ILCE-6400 v2.00 packaged ORIL has base 0x635c6000,
length 16,674,456 and SHA-256
90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e.
The exact S9R prologue at 0x63c6ee80 is 104 indexed bytes. The
two original calls at 0x63c6ef0e and 0x63c6ef1a reach it from
0x63c6eee8. The converter creates the same original ModuleMath
temporary as E1871. The stock constructor's table slot resolves
the RTTI string 10ModuleMath. The local conversion differs from
E1871's single-axis four-aligned extents.

Register r1 points to a 24-byte source record and r2 to a
separate 24-byte destination. The original copies the word
at source +0 and the halfwords at +4/+6 to the same offsets.
Let x=source.u16[+8]+source.u16[+0x10] and
y=source.u16[+0x0a]+source.u16[+0x12]. The original rounds both
origins down to multiples of four and writes them at output
+8/+0x0a. It adds residual x mod 4 to the source width at
+0x14 and y mod 4 to the source height at +0x16. Each adjusted
extent is rounded upward to a multiple of 16 via the original
alignment leaf. Width is stored at output +0x0c/+0x14 and
height at +0x0e/+0x16. The two halfwords at +0x10/+0x12 are zero.
This numerical contract uses positive extents, aligned disjoint
buffers and results fitting u16.

All 48 cases check both original alignment call operands, every
destination byte, canaries, exact order of the eleven output stores
and the native return with SP and callee-saved registers restored.
The examples cover all sixteen cross-combinations of origin residues
and both aligned and unaligned extent sums. At native return r0
retains the address of the temporary at entry SP−28. This is an
observed residual register with no caller semantic assigned.

## PROXYPin disposition

The case remains LOCATED. E1869's four loads from 0x64359a08
at offsets +0x98/+0x9a/+0x8c/+0x8e correspond to member
offsets +0x20/+0x22/+0x14/+0x16 with a 0x78 base displacement,
consistent with two 0x3c-stride record steps. The adjacent selector-1
report has the same pattern with one stride. The bounded fixed-base
reference audit did not identify the numerical writer of those
members or the original origin of selector 2. The ModuleMath
converter has no proven data-flow connection to that exact report
and is credited independently. No tag grade or wider producer claim
is proposed.

## Reproduce

Run python verify.py "$ORIL_IMAGE" with Unicorn 2.1.4. From the
repository root, run with Capstone 5.0.7 and the corrected index:
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" [prior-ledger ...].
Index metadata and the image identify the pinned stock input, five
original calls, and deterministic S9R placement. No duplicate
credit was found across main 16ac893, the #299/#306/#307 topic
trees or 131 prior local ledger inputs. Only 0x63c6ee80 is proposed,
as SPEC_READY for the stated local conversion domain. The two
receipts matched SHA-256
3ec156b634b08f05bdefcc0561215e9e9865c095148e8944f06c6a8fbb73dc25.

### verify.py

```python
"""Replay the stock dual-axis ModuleMath rectangle converter."""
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


from itertools import product
from struct import pack_into

ENTRY = 0x63c6ee80
ELEM_ALIGN, ELEM_REM, UP = 0x63c66c38,0x63c66e0a,0x63c665a4
ORIGINAL = ((0x636b4714,0x636b471c),(0x636b472c,0x636b4734),(0x645a68ac,0x645a68b0))
HELPERS = ((0x636b4704,0x636b4712),(0x636b471c,0x636b472a),(UP,0x63c665b8),
           (0x635d9b28,0x635da034))
SAVED = {r:0x59990000+0x101*r for r in range(4,12)}


def up(n, unit):
    return (n+unit-1)//unit*unit


def check(entry,end,last,args,readonly,scratch,staged,expected,calls,code):
    value,writes,observed,pcs,(out,),regs = replay(
        entry,{**SAVED,**args},((entry,end),*HELPERS,*code),
        readonly=readonly,scratch=(scratch,),original=ORIGINAL,staged=staged,
        calls=(ELEM_REM,UP),stack_bytes=160,limit=1400)
    assert value==SP-28 and pcs[-1]==last and regs[4:12]==tuple(SAVED.values()), (hex(value),hex(pcs[-1]),regs[4:12])
    assert out==expected
    assert [(site,r[1],r[2]) for site,r in observed]==calls
    return [(offset-scratch[0],width,value) for offset,width,value in writes]


def cases():
    rows=[]
    for rx,ry,(x,y,w,h) in product(range(4),range(4),(
        (20,300,1080,1920),(63800,64000,15,16),(2,7,101,93))):
        sx,sy=4+rx,12+ry
        token=0x91fac634
        source=pack("<I10H",token,323,255,x,y,0xa413,0xfb06,sx,sy,w,h)
        ox,oy=x+sx,y+sy
        ax,ay=ox&~3,oy&~3
        ww,hh=up(w+ox%4,16),up(h+oy%4,16)
        geometry=(323,255,ax,ay,ww,hh,0,0,ww,hh)
        initial=b"\xa5"*32
        expected=pack("<I10H",token,*geometry)+initial[24:]
        observed=check(ENTRY,0x63c6eee8,0x63c6eee6,{0:A,1:B,2:DEST},
          ((B,B+0xc),(B+0x10,B+0x18)),(DEST,DEST+len(initial)),
          ((B,source),(DEST,initial)),expected,[(UP,w+ox%4,16),(UP,h+oy%4,16)],())
        assert observed==[(0,4,token)]+[(o,2,geometry[(o-4)//2])
                                       for o in (4,10,6,8,12,20,16,18,14,22)]
        rows.append({"input":[x,y,sx,sy,w,h],"output":list(geometry),"writes":observed})
    return rows


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"entry":hex(ENTRY),"cases":cases()},separators=(",",":")))
```

### membership.py

```python
"""Verify the exact ModuleMath rows, native class identity, and native branch targets."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sqlite3
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
image = Path(sys.argv[1]).read_bytes()
assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
signals = avcam_shards._signals(db)
assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
entries = {0x63c6ee80:104}
calls = {0x63c6ef0e:(0x63c6eee8,0x63c6ee80),0x63c6ef1a:(0x63c6eee8,0x63c6ee80),
         0x63c6ee88:(0x63c6ee80,0x636b471c),0x63c6eebe:(0x63c6ee80,0x63c665a4),
         0x63c6eed0:(0x63c6ee80,0x63c665a4)}
dis = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for va,size in entries.items():
    assert owners.get(va,"9R")=="9R"
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[(size,"code","prologue")]
for site,(caller,va) in calls.items():
    insn, = dis.disasm(image[site-BASE:site-BASE+4],site)
    assert (insn.mnemonic,insn.op_str)==("bl",f"#{va:#x}")
    assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchall()==[(caller,va,"bl")]
def word(va):
    return unpack_from("<I",image,va-BASE)[0]
assert (0x636b4724+word(0x636b472c)+word(0x636b4730))&0xffffffff == 0x645a68ac
table = word(0x645a68ac)
assert table==0x644e9eb0 and word(table)==0
typeinfo = word(table+4)
assert typeinfo == 0x6451f964
name = word(typeinfo+4)
assert name==0x63ecd553 and image[name-BASE:].split(bytes(1),1)[0]==b"10ModuleMath"
for path in sys.argv[3:]:
    raw = Path(path).read_text().lower()
    assert all(f"{va:08x}" not in raw and str(va) not in raw for va in entries),path
print(json.dumps({"denominator":58144,"shard":"9R","rows":{hex(v):n for v,n in entries.items()},
                  "calls":{hex(p):[hex(c),hex(v)] for p,(c,v) in calls.items()},"checked_ledgers":len(sys.argv[3:])},indent=2))
```
