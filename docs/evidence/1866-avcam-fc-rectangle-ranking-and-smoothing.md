# E1866 — FC rectangle construction, history ranking and smoothing

The pinned ILCE-6400 v2.00 packaged ORIL image is 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Original indexed references to `FC/Alg/fc_alg_frc.cpp` at `0x63f7016c` and `FC/Alg/fc_alg_smoothing.cpp` at `0x63f706ba` establish the local source families. The replay verifies the following exact prologue rows in 9R.

| Original outer entry | Index bytes | Direct inbound BL | Original window | Proposed state |
|---|---:|---|---|---|
| `0x63b0964c` | 684 | `0x63da03aa` | `0x63b0967e–0x63b096d2` | LOCATED |
| `0x63b09aa4` | 1,504 | `0x63b22d0e` | `0x63b09ed4–0x63b09f38` | LOCATED |
| `0x63b0c238` | 1,588 | `0x63b22cc0` | `0x63b0c2ee–0x63b0c414` | LOCATED |

All windows start with explicit aligned, disjoint record and stack fixtures. None executes an earlier credited EXIF, attribute or normalization path. Only the enclosing exact entries receive credit.

## Original rectangle record preparation

At `0x63b0967e` the source context pointer is staged in r4, with r5 pointing to its +0x3000 subrecord. The original rectangle constructor initializes a local record at current SP+0x60, loading its type pointer from the original image. The next four loads read u16 values at context +0x3072/+0x3074/+0x3076/+0x3078 and store them in that initial rectangle at SP+0x64 through SP+0x6a. The original constructs a second local record at SP+0x38, with a nested rectangle at +0x10, and copies the four halfwords unchanged into the nested rectangle's +4/+6/+8/+10. Its two header bytes at current SP+0x3c/+0x3d take context +0x3081 and +0x3080 in that order. Its halfword at SP+0x3e, byte at SP+0x40 and word at SP+0x44 remain zero. The two constructor table pointers and the base-type pointer used in this route come from the pinned original slots at `0x645a4370`, `0x645a7c78` and `0x645a7dac`, each adjusted by eight by the original code.

At the stop the original passes the source context and the new descriptor address in r0 and r1. Twenty native cases check all 600 ordered writes, both rectangle copies, high halfword bits, the reversed header byte order and preserved scratch neighbors. The next original call is outside the replay.

## Signed circular history ranking

The original mean loop at `0x63b09ed4` uses a staged 16-element array of s16 samples, a current index word at +0x20 and population word at +0x24. The population also arrives in r10 from the preceding size step. The original accessor reads newest to oldest using index `(head-i) mod 16` for i from zero to population minus one. The mean is signed division of the sum by population, truncated toward zero. The empty route loads the original signed sentinel −32,768. The fixtures keep head in 0–15, population in 0–16 and arithmetic representable as s32.

A candidate with byte +0x22 equal to 1 follows the designated-index branch. When byte +0x23 matches the current index, the original sets r7 to that candidate pointer and stores the mean's low halfword zero-extended to a word at current SP+0x18. A designated candidate with a different index leaves those outputs unchanged. Other candidates compete against the previous best, interpreted as s16 from r8. A strictly greater mean updates r6 and the narrowed low halfword in r8. Equality leaves the old best and pointer intact. The 576 probes verify 50 best updates, 192 designated updates, 48 retained ties, 144 empty cases and 144 histories that cross the array boundary. They check the original divider operands. Record enumeration after the arithmetic is outside the replay.

## Smoothing comparison bands

The window at `0x63b0c2ee` compares three nonnegative quantities using Q8 integer bounds. In the native entry state, r9 and r8 hold staged doubled-center x and y values. Their prior equivalents are staged as words at current SP+0x10/+0x14. Previous width and height are u16 at r6+8 and r6+10. Current width is u16 at r0+8. The coefficient for both center axes is u8 from r5+0xda. The width coefficient is u8 at r5+0xdb. The three signed direction bytes at r4+0x48/+0x49/+0x4a belong to x, y and width respectively.

For each comparison, let the baseline be the prior value multiplied by 256. The tolerance is previous width times the center coefficient for x, previous height times that coefficient for y, and current width times the width coefficient for the width comparison. A direction byte of zero uses both tolerances. A positive byte permits only the lower tolerance. A negative byte permits only the upper tolerance. The current value multiplied by 256 is tested against these closed bounds. The verification domain requires all bounds to fit u32 without wrap. The result is 0 inside, otherwise 1 for a numerically greater current value or 2 for smaller. The original replaces bits 4–5 of current SP+0x44 with width's result first, bits 0–1 with x and bits 2–3 with y. Bits 6–7 remain unchanged.

The 144 cases check all three ordered byte stores. They include signed directions, zero tolerance and 20 admitted x comparisons exactly on a limit. At the next call boundary, r0 contains staged r4+0x34 and r1 points to the assembled byte. Later smoothing state and output remain outside the contract.

## Reproduction

Use Python, Unicorn 2.1.4 and the pinned original image. Membership additionally uses Capstone 5.0.7 and the original-data index enriched with first-party string references. Both scripts verify the complete source image digest. Replay uses bounded executable ranges, read and write spans, instruction limits and exact guest stops. Membership verifies eight decoded BLs, the source cross-references and exact shard attribution within 58,144 rows. The overlap pass screened 119 prior ledger and proposal paths.

```sh
python replay.py "$ORIL_IMAGE" > repeat-1.json
python replay.py "$ORIL_IMAGE" > repeat-2.json
cmp repeat-1.json repeat-2.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/*.jsonl
```

Both receipts account for 740 native interior stops and match SHA-256 `ca1923ed531426ed01640ac0a7fd86dd1603ca4609264cbf936841d057fcdb54`. No whole-function, producer, or physical image-processing pipeline claim follows from these observations.

### replay.py

```python
"""Replay local FC geometry preparation, signed-history ranking and smoothing bands."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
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


U32=0xffffffff
SDIV=(0x635d9da0,0x635da034)
UDIV=(0x635d9b28,0x635d9da0)
CTOR1,CTOR2,RECT=0x63b0520c,0x63b05224,0x63763b78
WORD_COPY=0x63cd3bae


def u32(address):
    return unpack_from("<I",DATA,address-BASE)[0]


def records():
    total={"stops":0,"position_halfwords":0,"scratch_stores":0}
    original=((0x63763b90,0x63763b98),(0x63b0521c,0x63b05224),(0x63b0525c,0x63b05264),
              (0x645a4370,0x645a4374),(0x645a7c78,0x645a7c7c),(0x645a7dac,0x645a7db0))
    affine=(u32(0x645a7dac)+8,u32(0x645a7c78)+8,u32(0x645a4370)+8)
    code=((0x63b0967e,0x63b096d6),(RECT,0x63763b90),(CTOR1,0x63b0521a),
          (CTOR2,0x63b05250),(0x63d9c3de,0x63d9c3e4),(WORD_COPY,0x63cd3bc0))
    for rectangle,(f0,f1) in product(
        ((0,0,640,480),(7,124,513,728),(2,29,31,571),(128,643,219,767),(32769,448,205,129)),
        ((0,0),(1,2),(22,100),(101,22))):
        sp=SP-0x100
        temp=bytearray(b"\xa5"*0x34)
        writes=[(0x60,4,affine[2]),*((0x64+2*i,2,0) for i in range(4)),
                *((0x64+2*i,2,val) for i,val in enumerate(rectangle)),
                (0x38,4,affine[0]),(0x38,4,affine[1]),(0x3c,1,0),(0x3d,1,0),(0x3e,2,0),
                (0x40,1,0),(0x44,4,0),(0x48,4,affine[2]),*((0x4c+2*i,2,0) for i in range(4)),
                *((0x4c+2*i,2,val) for i,val in enumerate(rectangle)),
                (0x3c,1,f1),(0x3d,1,f0),(0x3e,2,0),(0x40,1,0),(0x44,4,0)]
        expected=temp[:]
        for offset,size,value in writes:
            expected[offset-0x38:offset-0x38+size]=value.to_bytes(size,"little")
        code_regs={4:A,5:A+0x3000}
        _,actual,_,_,(out,),regs=replay(0x63b0967e,code_regs,code,original=original,
          readonly=((A+0x3072,A+0x307a),(A+0x3080,A+0x3082)),scratch=((sp+0x38,sp+0x6c),),
          staged=((A+0x3072,pack("<4H",*rectangle)),(A+0x3080,bytes((f0,f1))),(sp+0x38,temp)),
          limit=300,stop=0x63b096d2,stack_pointer=sp,stack_bytes=48)
        assert regs[:2]==(A,sp+0x38)
        assert out==expected and actual==[(sp+off,n,val) for off,n,val in writes], (out.hex(),expected.hex(),actual)
        total["stops"]+=1
        total["position_halfwords"]+=8
        total["scratch_stores"]+=len(actual)
    return total


def history_rank():
    total={"stops":0,"best_updates":0,"pinned_updates":0,"equal_unchanged":0,"empty":0,"wrapped_histories":0}
    samples=((-24,60,95,-69,799,-90,30,3,6,-28,77,-83,-92,41,123,-7),
             (-2,-1,-8,-11,-19,-29,58,-39,49,0,-37,-26,-80,-60,-13,-21))
    for table,head,count,mark,index,prior in product(samples,(0,5,15),(0,1,3,16),
            ((0,2),(1,2),(1,5)),(2,5),(-100,0,100,None)):
        values=[table[(head-i)%16] for i in range(count)]
        sum_=sum(values)
        average=(abs(sum_)//count)*(-1 if sum_<0 else 1) if count else -32768
        best=average if prior is None else prior
        pinned=mark[0]==1 and mark[1]==index
        generic=mark[0]!=1 and average>best
        sp=SP-0x80
        args=bytearray(b"\xa5"*0x20)
        pack_into("<I",args,0x18,123)
        pack_into("<I",args,0x1c,B)
        _,writes,calls,_,(out,),regs=replay(0x63b09ed4,{4:A,5:index,6:DEST,7:0,8:best&65535,10:count},
           ((0x63b09ed4,0x63b09f3c),(0x63da026a,0x63da0282),SDIV,UDIV),
           original=((0x63b09fd8,0x63b09fdc),),readonly=((A+0x22,A+0x24),(B,B+0x28)),
           scratch=((sp+0x18,sp+0x1c),),staged=((A+0x22,bytes(mark)),(B,pack("<16hII",*table,head,count)),(sp,args)),
           limit=2400,stop=0x63b09f38,stack_pointer=sp,stack_bytes=80,calls=(SDIV[0],))
        assert regs[0]==(average&(65535 if pinned else U32))
        assert regs[6]==(A if generic else DEST) and regs[7]==(A if pinned else 0)
        assert regs[8]==((average if generic else best)&65535)
        assert out==pack("<I",average&65535 if pinned else 123)
        assert writes==([(sp+0x18,4,average&65535)] if pinned else [])
        assert [a[:2] for _,a in calls]==([(sum_&U32,count)] if count else [])
        total["stops"]+=1
        total["best_updates"]+=generic
        total["pinned_updates"]+=pinned
        total["equal_unchanged"]+=mark[0]!=1 and best==average
        total["empty"]+=count==0
        total["wrapped_histories"]+=head+1<count
    return total


def smooth_code(current,previous,width,percent,trend):
    tolerance=width*percent
    low=previous*256-(tolerance if trend>=0 else 0)
    high=previous*256+(tolerance if trend<=0 else 0)
    assert 0<=low<=high<=U32
    return 0 if low<=current*256<=high else 1 if current>previous else 2


def smooth():
    total={"stops":0,"x_band":0,"y_band":0,"width_band":0,"signed_modes":0,"x_band_edge":0}
    code=((0x63b0c2ee,0x63b0c418),(0x63b0c840,0x63b0c846))
    for (x,y),(px,py),(width,height),(current_w,percent_x,percent_w),(mx,my,mw) in product(
        ((850,730),(930,740),(890,690),(944,751),(880,720),(920,720)),
        ((900,720),(920,752)),((160,131),),
        ((149,48,32),(180,65,0),(160,16,65),(160,32,32)),((-2,0,1),(0,0,0),(1,-1,-2))):
        ax=smooth_code(x,px,width,percent_x,mx)
        ay=smooth_code(y,py,height,percent_x,my)
        aw=smooth_code(current_w,width,current_w,percent_w,mw)
        sp=SP-0x80
        stack=bytearray(b"\xa5"*0x48)
        pack_into("<II",stack,0x10,px,py)
        packed=(stack[0x44]&0xc0) | aw<<4 | ax | ay<<2
        _,writes,_,_,(out,),regs=replay(0x63b0c2ee,{0:A,4:B,5:DEST,6:A+0x50,8:y,9:x},code,
            readonly=((A+8,A+10),(A+0x58,A+0x5c),(B+0x48,B+0x4b),(DEST+0xda,DEST+0xdc)),
            scratch=((sp+0x44,sp+0x45),),
            staged=((A+8,pack("<H",current_w)),(A+0x58,pack("<2H",width,height)),
                    (B+0x48,pack("<3b",mx,my,mw)),(DEST+0xda,bytes((percent_x,percent_w))),(sp,stack)),
            limit=220,stop=0x63b0c414,stack_pointer=sp,stack_bytes=0)
        assert out==bytes([packed]) and regs[:2]==(B+0x34,sp+0x44), (x,y,px,py,width,ax,ay,aw,out,packed)
        assert writes==[(sp+0x44,1,stack[0x44]&0xcf | aw<<4),
                        (sp+0x44,1,stack[0x44]&0xcc | aw<<4 | ax),
                        (sp+0x44,1,packed)]
        total["stops"]+=1
        total["x_band"]+=not ax
        total["x_band_edge"]+=not ax and (abs(x-px)*256==width*percent_x or mx!=0 and x==px)
        total["y_band"]+=not ay
        total["width_band"]+=not aw
        total["signed_modes"]+=any(v<0 for v in (mx,my,mw))
    return total


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"rect_records":records(),"history_rank":history_rank(),
                      "smoothing_bands":smooth()},indent=2))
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

entries = {0x63b0964c: 684, 0x63b09aa4: 1504, 0x63b0c238: 1588}
calls = {
    0x63da03aa: 0x63b0964c, 0x63b22d0e: 0x63b09aa4, 0x63b22cc0: 0x63b0c238,
    0x63b09680: 0x63763b78, 0x63b096a6: 0x63b05224, 0x63b096ae: 0x63d9c3de,
    0x63b09ee6: 0x63da026a, 0x63b09f0a: 0x635d9da0,
}
for address, source, refs in (
    (0x63f7016c,b"FC/Alg/fc_alg_frc.cpp",[(0x63b095b8,0x63b095d0),(0x63b0964c,0x63b09664),
                                        (0x63b099cc,0x63b09a34),(0x63b09aa4,0x63b09ad8)]),
    (0x63f706ba,b"FC/Alg/fc_alg_smoothing.cpp",[(0x63b0c238,0x63b0c258)]),
):
    assert image[address-BASE:address-BASE+len(source)+1] == source+b"\0"
    assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=? ORDER BY function_va",
                     (address,)).fetchall() == refs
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
