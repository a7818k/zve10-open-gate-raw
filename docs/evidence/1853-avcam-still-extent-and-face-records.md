# E1853 — Still extent selection and FACE record packing

The source is the original ILCE-6400 v2.00 packaged ORIL image, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The Still entry is distinct from the crop helpers in E1817 and the view-angle table selector in E1802. The FACE entry is separate from the geometry generation and overlap logic in earlier FACE packets.

| Exact Thumb entry | Indexed size | Original caller evidence | Proposed state |
|---|---:|---|---|
| `0x638df920` | 660 | Eight verified Still call sites, including `0x638c272e`, `0x638c6782` and `0x638d3532` | 9R LOCATED for ten selected local geometry routes |
| `0x63cd5b34` | 238 | `0x63766ebe` in the original FACE monitoring routine | 9R LOCATED for local working-record packing |

## Still extent selection

Original callers pass the local operation selector in r0, a context pointer in r1 and an aligned writable geometry record in r2. The tested paths do not read the context. The native Thumb dispatch reads its original halfword branch table at `0x638df932`. The baseline width and height are the halfwords at record +0 and +2. The requested pair comes from +0x0c/+0x0e. The default output slots are u16 +0x34/+0x36. The following rules keep the numerical selectors as native labels.

| Selector | Observed rule |
|---:|---|
| 2 | Copy baseline width. Round baseline height up to a multiple of 16. |
| 3 | Copy baseline pair, then replace each field when its requested value is greater. |
| 4, 18 | Apply selector 3's updates, then enforce a minimum width of requested width plus 80 or 64 respectively. Equality preserves the already written width without another store. |
| 5 | With u16 values at +6/+0x0a, compute the difference between signed baseline height and their sum. If the difference is 0–7, write their sum plus 8 back to +2. |
| 11 | Round u16 values at +4/+6 up to multiples of 64. |
| 12 | Copy both requested values. |
| 14 | Copy requested width only. |
| 15, 16 | Add 80 or 64 respectively to requested width, round it up to a multiple of 16, and round baseline height up to a multiple of 8. |

The modeled positive fixture sizes and all widened sums fit their stated field widths. Selector 5 fixtures use nonnegative differences, including the 7/8 transition. The replay checks 100 normal returns, 200 ordered halfword stores and untouched surrounding bytes. All rounding enters the original short alignment helper at `0x63d3258e` when called. The result r0 is the final aligned height on selector 2, 11, 15 or 16. On the other tested paths r0 retains the original selector. Caller use of these residual registers remains open. Other switch routes remain outside the grade.

### Thumb instrumentation cross-check

An initial unsegmented Unicorn 2.1.4 replay with memory hooks skipped the original load at `0x638dfa04` on a selector-4 equality fixture after consecutive IT blocks. The final traced runs for selectors 3, 4 and 18 stop at `0x638dfa00`, after those IT blocks, and resume at that address in the same CPU context. The verifier neither edits original instructions nor changes register state at the fence. All 30 fenced cases also execute without the fence and without memory hooks. In that independent pass the full PC trace, final record and r0 return match the fenced trace. Native code and writable data remain on bounded pages in both passes. Selector 17 was withheld after an instrumented run failed to restore the expected execution boundary.

## FACE working-record packing

The replay starts at exact `0x63cd5b34` and stops at `0x63cd5bec` before the next call. The original processes an aligned source header in r0, 0x50-byte records at r1, a count in r2, a byte value in the low bits of r3, and a separate local destination pointer at incoming SP+4. The native prologue loads but does not consume the pointer at incoming SP+0 before the stop. The normal tested counts are 0, 1, 2, 5, 8 and 24. The original cap is 24, and values above that cap are outside the exercised fixture domain.

The first five source words copy unchanged to destination +0 through +0x10. Byte +0x14 is copied, while destination byte +0x15 and halfword +0x16 are cleared. Four source halfwords at +0x16 through +0x1c go to destination +0x18 through +0x1e. Packed geometry begins at destination +0x20, with 24 bytes per source record. The original loads nine halfwords from source-record offsets `+0,+4,+8,+0x10,+0x14,+0x18,+0x1c,+0x30,+0x34` and writes them consecutively at packed offsets +0 through +0x10. Four full source words at +0x38/+0x3c/+0x44/+0x48 contribute their low bytes to packed +0x12 through +0x15. The source byte at +0x4c goes to packed +0x16, followed by a zero byte. Finally the low r3 byte goes to destination +0x261, +0x262 is cleared as a halfword and the admitted count is written at +0x260.

The 54 runs verify 360 packed records, 6,210 ordered stores and every neighboring destination byte. Source word high bits are populated and distinguish narrowing from full-width copy. Counts, flags and opaque fields are synthetic ordinary record values. The post-pack call and later consumption remain outside the replay. No external service executes.

## Repeat

Use Unicorn 2.1.4 and the pinned image. Membership also uses Capstone 5.0.7 and the identity-matched SQLite index enriched with first-party string xrefs. Both scripts hash the image, and all traced paths enforce code ranges, data access ranges and exact expected stops. Membership proves ten decoded BL edges and both exact rows in the 58,144-function index. It screened 104 local ledger and proposal files without overlap.

```sh
python replay.py "$ORIL_IMAGE" > repeat-1.json
python replay.py "$ORIL_IMAGE" > repeat-2.json
cmp repeat-1.json repeat-2.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/*.jsonl
```

Both receipts have SHA-256 `ba2b1f0f7b1acce23e9862ffe91b6a6f4f0ca171b1e1b46396db8f5856d60f58`.

### replay.py

```python
"""Replay native still extent rules and local FACE geometry packing."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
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
           stop=RET,calls=(),stack_bytes=None,stack_pointer=SP,fence=None,stack_delta=0,trace_memory=True):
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
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert stack_pointer-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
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


STILL, PACK = 0x638df920, 0x63cd5b34
ALIGN = (0x63d3258e,0x63d3259a)
POLICY = ((STILL,0x638df932),(0x638df9d8,0x638dfa52),
          (0x638dfa7c,0x638dfa9a),(0x638dfb34,0x638dfb4e),(0x638dfb92,0x638dfb96),ALIGN)


def rounded_up(value, quantum):
    return ((value+quantum-1)//quantum)*quantum


def extent_oracle(mode,g):
    w,h,x0,y0,x1,y1,req_w,req_h,old_w,old_h=g
    ret=mode
    stores=[]
    if mode in (3,4,18):
        stores=[(0x34,w),(0x36,h)]
    if mode in (3,4,18):
        if req_w>w:
            stores.append((0x34,req_w))
        if req_h>h:
            stores.append((0x36,req_h))
        if mode in (4,18):
            width=next((val for off,val in reversed(stores) if off==0x34),old_w)
            minimum=req_w+(80 if mode==4 else 64)
            if width<minimum:
                stores.append((0x34,minimum))
    if mode==5 and 0<=h-y0-y1<=7:
        stores.append((2,y0+y1+8))
    if mode==12:
        stores=[(0x34,req_w),(0x36,req_h)]
    if mode==14:
        stores=[(0x34,req_w)]
    if mode==2:
        ret=rounded_up(h,16)
        stores=[(0x34,w),(0x36,ret)]
    if mode==11:
        ret=rounded_up(y0,64)
        stores=[(0x34,rounded_up(x0,64)),(0x36,ret)]
    if mode in (15,16):
        ret=rounded_up(h,8)
        stores=[(0x34,rounded_up(req_w+(80 if mode==15 else 64),16)),(0x36,ret)]
    return stores,ret


def still_cases():
    modes=(2,3,4,5,11,12,14,15,16,18)
    totals={"returns":0,"writes":0,"mode_counts":{},"tight_height":0,"width_replacements":0,"unsegmented_crosschecks":0}
    cases=(
       (640,480,67,140,141,336,560,416,601,399),
       (640,480,65,140,64,333,561,481,800,900),
       (640,481,64,140,65,333,576,513,640,480),
       (1280,719,720,180,513,531,1200,768,2048,49),
       (1920,1080,673,3,52,199,1777,1024,1650,1060),
       (1440,816,720,180,512,628,1360,816,633,376),
       (1440,816,720,180,512,627,1361,817,2360,332),
       (1640,912,11,333,205,576,1639,911,1644,991),
       (1280,720,64,12,514,708,1216,720,1050,780),
       (640,400,63,114,101,277,650,410,630,405),
    )
    for mode,geometry in product(modes,cases):
        assert all(0<n<0x7f00 for n in geometry)
        writes,expected_ret=extent_oracle(mode,geometry)
        data=bytearray(b"\xa5"*0x40)
        data[:16]=pack("<8H",*geometry[:8])
        data[0x34:0x38]=pack("<2H",*geometry[8:])
        expected=data[:]
        for off,val in writes:
            expected[off:off+2]=pack("<H",val)
        ret,stores,calls,pcs,(output,),_=replay(
            STILL,{0:mode,1:B,2:A},POLICY,original=((0x638df932,0x638df958),),
            scratch=((A,A+len(data)),),staged=((A,data),),limit=200,stack_bytes=40,
            fence={3:0x638dfa00,4:0x638dfa00,18:0x638dfa00}.get(mode))
        assert ret==expected_ret and output==expected,(mode,geometry,ret,expected_ret)
        assert stores==[(A+off,2,val) for off,val in writes], (mode,geometry,stores,writes)
        if mode in (3,4,18):
            check_ret,_,_,check_pcs,(check_output,),_=replay(
                STILL,{0:mode,1:B,2:A},POLICY,original=((0x638df932,0x638df958),),
                scratch=((A,A+len(data)),),staged=((A,data),),limit=200,stack_bytes=40,trace_memory=False)
            assert (check_ret,check_output,check_pcs)==(ret,output,pcs)
            totals["unsegmented_crosschecks"]+=1
        totals["returns"]+=1
        totals["writes"]+=len(stores)
        totals["mode_counts"][str(mode)]=totals["mode_counts"].get(str(mode),0)+1
        totals["tight_height"]+=mode==5 and bool(stores)
        totals["width_replacements"]+=mode in (4,18) and 0x638dfa34 in pcs
    return totals


def packet_oracle(head,rows,count,flag):
    stores=[(4*i,4,value) for i,value in enumerate(head[0])]
    stores.extend(((0x15,1,0),(0x16,2,0),(0x14,1,head[1])))
    stores.extend((0x18+2*i,2,value) for i,value in enumerate(head[2]))
    for i,row in enumerate(rows[:count]):
        base=0x20+24*i
        stores.extend((base+2*k,2,value&65535) for k,value in enumerate(row[:9]))
        stores.extend((base+0x12+k,1,value&255) for k,value in enumerate(row[9:]))
        stores.append((base+0x17,1,0))
    stores.extend(((0x261,1,flag&255),(0x262,2,0),(0x260,1,count)))
    return stores


def packing_cases():
    totals={"stops":0,"records":0,"writes":0}
    half_offsets=(0,4,8,16,20,24,28,48,52)
    byte_offsets=(56,60,68,72,76)
    for seed,count,flag in product((0,2,17),(0,1,2,5,8,24),(0,1,0x50000b)):
        head=([0x81020304+seed+4119*i for i in range(5)],seed+3,[103+seed+3301*i for i in range(4)])
        source=bytearray(b"\x3c"*0x20)
        source[:20]=pack("<5I",*head[0])
        source[0x14]=head[1]
        source[0x16:0x1e]=pack("<4H",*head[2])
        rows=[]
        table=bytearray(b"\xcc"*max(80*count,80))
        for i in range(count):
            row=[((0x43000000+seed+23*i+109*k)&0xffffffff) for k in range(14)]
            row[-1]&=255
            rows.append(row)
            for off,val in zip((*half_offsets,*byte_offsets),row):
                size=1 if off==76 else 4
                table[80*i+off:80*i+off+size]=val.to_bytes(size,"little")
        expected=bytearray(b"\xa5"*0x268)
        wanted=packet_oracle(head,rows,count,flag)
        for off,n,val in wanted:
            expected[off:off+n]=val.to_bytes(n,"little")
        sp=SP-16
        _,stores,_,_,(out,),_=replay(
            PACK,{0:A,1:B,2:count,3:flag},((PACK,0x63cd5bee),),
            readonly=((A,A+len(source)),(B,B+len(table))),scratch=((DEST,DEST+len(expected)),),
            staged=((A,source),(B,table),(DEST,b"\xa5"*len(expected)),(sp,pack("<II",0,DEST))),
            stack_pointer=sp,stack_bytes=32,limit=1800,stop=0x63cd5bec,stack_delta=-24)
        assert out==expected and stores==[(DEST+off,n,val) for off,n,val in wanted]
        totals["stops"]+=1
        totals["records"]+=count
        totals["writes"]+=len(stores)
    return totals


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"still":still_cases(),"local_packing":packing_cases()},indent=2))
```

### membership.py

```python
"""Verify true entries, direct calls, and deterministic function shard."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
if not __debug__:
    raise RuntimeError("Run without -O so membership assertions remain enabled")
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True)
data = avcam_shards._signals(db)
assert data["meta"]["image_sha256"] == IMAGE_SHA and len(data["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(data), data)

entries = {0x638df920: 660, 0x63cd5b34: 238}
calls = {
    0x638c272e: 0x638df920, 0x638c66ba: 0x638df920,
    0x638c66c8: 0x638df920, 0x638c6782: 0x638df920,
    0x638c6798: 0x638df920, 0x638c7af0: 0x638df920,
    0x638d3532: 0x638df920, 0x63d33040: 0x638df920,
    0x63766ebe: 0x63cd5b34, 0x638dfa8e: 0x63d3258e,
}
disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for site, target in calls.items():
    (insn,) = disasm.disasm(image[site - BASE:site - BASE + 4], site)
    assert (insn.mnemonic, insn.op_str) == ("bl", f"#{target:#x}")
    assert db.execute("SELECT callee_va, kind FROM call_edge WHERE site_va=?",
                      (site,)).fetchone() == (target, "bl")
for va, size in entries.items():
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",
                      (va,)).fetchone() == (size, "code", "prologue")
    assert owners.get(va, "9R") == "9R"

for ledger in sys.argv[3:]:
    content = Path(ledger).read_bytes().lower()
    assert all(f"{va:08x}".encode() not in content and str(va).encode() not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```
