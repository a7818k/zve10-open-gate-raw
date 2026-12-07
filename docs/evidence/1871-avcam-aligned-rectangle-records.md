# E1871 — Aligned rectangle origins and extents

The input is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Both candidates are exact prologue rows in S9R in the 58,144-function corrected index.

| Exact entry | Indexed bytes | Original direct caller and BL | Native returns |
| --- | ---: | --- | ---: |
| `0x63c66e18` | 174 | `0x636b2702` at `0x636b2726` | 21 |
| `0x63c6d87a` | 96 | `0x63c6d8da` at `0x63c6d8f6` | 7 |

Both call the original temporary constructor `0x636b471c`, also called by E1839's exact scene-image formatter `0x63c665b8`. Its image slot `0x645a68ac` points to table `0x644e9eb0`. Original RTTI references `10ModuleMath` at `0x63ecd553`. The same temporary and original alignment leaf are reused, but the two outer data records and calculations differ from E1839. This identifies the local math class. It leaves the product name and downstream consumer of each output field open.

## Align a rectangle and preserve the original

`0x63c66e18` takes an aligned writable record in r0 and a disjoint aligned input record in r1. Read unsigned halfwords x, y, w and h from input +8, +0xa, +0xc and +0xe. The destination's u32 at +0xcc selects vertical alignment 16 when equal to one, otherwise eight. Horizontal alignment is always 16.

The original copies the four input values to output +0xb4 through +0xba. At +0xbc/+0xbe, it writes `x-x%16` and `y-y%ay`, where ay is the vertical alignment. At +0xc0/+0xc2 it writes the two ceiling-aligned extents, computed by rounding `w+x%16` to the next multiple of 16 and `h+y%ay` to the next multiple of ay. A value already aligned retains its value. The replay verifies both native remainder helper operands and both ceiling-alignment calls, the eight ordered halfword stores, unchanged neighboring fields and zero return.

## Form a four-aligned rectangle record

`0x63c6d87a` takes a readable aligned source in r1 and a disjoint writable 24-byte record in r2. Incoming r0 carries a caller context. In the bound path the original does not dereference it. The first three fields copy the u32 at source +0 and the u16 at +4/+6. The original adds source +8 to +0x10 for the horizontal origin, then rounds it down to a multiple of four. It adds source +0xa to +0x12 for the vertical origin without alignment. Let p be the horizontal origin remainder before rounding. It rounds source +0x14 plus p up to a multiple of four and retains source +0x16 as the height.

The output words at +8/+0xa hold the resulting origins. The dimensions occupy +0xc/+0xe and are duplicated at +0x14/+0x16. Two halfwords at +0x10/+0x12 are zero. The replay checks all eleven writes in original order and verifies zero return.

Both native paths use positive dimensions with intermediate and output geometry fitting in u16. The fixtures distinguish alignment residue 0–3, alternate vertical alignment, even and odd geometry and origins near the largest u16 range. They restore SP and r4–r11. The original alignment leaf `0x63c665a4` and the remainder helper remain supporting calls without additional credit. Both exact parents support SPEC_READY for the documented local formulas. No pixel resampling, hardware or live camera output is asserted.

## Reproduction

Use Python and Unicorn 2.1.4. Membership uses Capstone 5.0.7 and a corrected, hash-matched SQLite index with xrefs. Pass optional ledger paths after the database.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

The twins match SHA-256 `c4de429ffd195fe3f6fdc905594f0d492aa8147b295fd31e8b6c4efe90f2c0c4`. Neither exact entry is cited in the evidence or mapping ledgers on upstream main `eba703e` or #278's tip `a8e7f9d` at the time of the check. Membership also checked 80 tracked and pending ledger inputs.

### verify.py

```python
"""Replay complete original ModuleMath rectangle conversions."""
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

ALIGN_RECT, FORMAT_RECT = 0x63c66e18,0x63c6d87a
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
    assert value==0 and pcs[-1]==last and regs[4:12]==tuple(SAVED.values())
    assert out==expected
    assert [(site,r[1],r[2]) for site,r in observed]==calls
    return [(offset-scratch[0],width,value) for offset,width,value in writes]


def aligned():
    cases=[]
    rects=((0,0,320,240),(15,7,321,241),(16,8,639,479),(17,9,640,480),
           (193,255,1920,1080),(6023,4009,4097,3073),(65520,65408,1,1))
    for mode,(x,y,w,h) in product((0,1,2),rects):
        ay=16 if mode==1 else 8
        ex,ey=x%16,y%ay
        geometry=(x,y,w,h,x-ex,y-ey,up(w+ex,16),up(h+ey,ay))
        original=bytearray(b"\xa5"*0xdc)
        pack_into("<I",original,0xcc,mode)
        expected=original.copy()
        pack_into("<8H",expected,0xb4,*geometry)
        observed=check(ALIGN_RECT,0x63c66ebc,0x63c66eb8,{0:DEST,1:B},((B+8,B+16),),(DEST,DEST+len(original)),
          ((B+8,pack("<4H",x,y,w,h)),(DEST,original)),expected,
          [(ELEM_REM,x,16),(ELEM_REM,y,ay),(UP,w+ex,16),(UP,h+ey,ay)],
          ((ELEM_ALIGN,0x63c66c4c),(ELEM_REM,0x63c66e18)))
        assert observed==[(0xb4+2*i,2,v) for i,v in enumerate(geometry)]
        cases.append([mode,[x,y,w,h],list(geometry)])
    return cases


def formatted():
    cases=[]
    for ox,oy,sx,sy,w,h in ((0,0,0,0,640,480),(13,21,4,7,639,481),(14,22,4,7,640,480),
                             (15,23,4,7,641,479),(16,24,4,7,642,478),(21,11,301,101,4032,3024),
                             (65001,65003,17,19,41,51)):
        token=0x91fac634
        source=(323,255,ox,oy,4321,8765,sx,sy,w,h)
        x0,y0=ox+sx,oy+sy
        left=x0&~3
        width=up(w+x0%4,4)
        geometry=(323,255,left,y0,width,h,0,0,width,h)
        initial=b"\xa5"*32
        expected=pack("<I10H",token,*geometry)+initial[24:]
        observed=check(FORMAT_RECT,0x63c6d8da,0x63c6d8d8,{0:A,1:B,2:DEST},
          ((B,B+0xc),(B+0x10,B+0x18)),(DEST,DEST+len(initial)),
          ((B,pack("<I10H",token,*source)),(DEST,initial)),expected,
          [(UP,w+x0%4,4),(UP,h,1)],())
        assert observed==[(0,4,token)]+[(o,2,geometry[(o-4)//2]) for o in (4,6,8,10,12,16,18,20,14,22)]
        cases.append([[ox,oy,sx,sy,w,h],list(geometry)])
    return cases


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"aligned":aligned(),"formatted":formatted()}))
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
entries = {0x63c66e18:174,0x63c6d87a:96}
calls = {0x636b2726:(0x636b2702,0x63c66e18),0x63c6d8f6:(0x63c6d8da,0x63c6d87a),
         0x63c66e22:(0x63c66e18,0x636b471c),0x63c6d882:(0x63c6d87a,0x636b471c),
         0x63c665d0:(0x63c665b8,0x636b471c)}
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
