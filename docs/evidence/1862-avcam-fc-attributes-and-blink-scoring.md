# E1862 — FC face-attribute thresholds, record layouts and blink scoring

The pinned ILCE-6400 v2.00 packaged ORIL image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Direct original calls and source-string xrefs identify four exact 9R prologues. The EXIF layouts and earlier normalization packets use different code and are excluded.

| Exact Thumb entry | Indexed size | Original caller BL | Verified window | Proposed state |
|---|---:|---|---|---|
| `0x63b05fcc` | 392 | `0x63b22d08` | `0x63b0609e–0x63b06112` | LOCATED |
| `0x63b064b4` | 880 | `0x63b24748` | `0x63b06734–0x63b0679a` | LOCATED |
| `0x63b06824` | 916 | `0x63b23066` | `0x63b06aaa–0x63b06b18` | LOCATED |
| `0x63b07128` | 460 | `0x63daa688` | three separate numerical windows below | LOCATED |

The original attribute source string `FC/Alg/fc_alg_attribute.cpp` at `0x63f6f90f` has one indexed reference per attribute owner. The original `FC/Alg/fc_alg_blink.cpp` string at `0x63f6fb21` has an indexed reference in the blink owner. The replay enters staged interior states and checks exact boundaries. None of these stages establishes a whole owner ABI or consumer behavior.

## Attribute threshold

The window reads s16 baseline thresholds from offsets +0xde/+0xe0 of the parameter record. The existing result byte at destination +0x1b0 selects signed adjustments.

| Previous byte | X adjustment | Y adjustment |
|---:|---:|---:|
| 0 | 0 | 0 |
| 1 | s16 +0xe2 | s16 +0xe6 |
| 2 | s16 +0xe2 | s16 +0xe8 |
| 3 | s16 +0xe4 | s16 +0xe8 |

The two adjusted thresholds are multiplied by the staged positive count in r5. For signed values and products fitting s32, the original writes 3 if staged r8 is below the X threshold. Otherwise it writes 2 if staged r7 is below the Y threshold, or 1. Equality does not take a below-threshold branch. The destination is obtained from the staged pointer slot returned by the preceding helper. The 160 runs check one byte store each, the three outcomes, adjustment order and eight equality cases. Zero-count and later continuation are outside the replay.

## Two attribute layouts

Both windows use a staged source pointer in r7, with r4 and r6 initially carrying the same aligned destination pointer. The input field offsets differ by owner.

| Source field | First layout | Second layout |
|---|---:|---:|
| Gate byte | +0x84 | +0x9a |
| Count byte | +0xa5c | +0x30b4 |
| Tag halfword | +0xa5a | +0x30b2 |
| First variable u32 | +0xa60 | +0x30b8 |
| Attribute byte | +0x8b | +0x9b |
| First of eight fixed u32s | +0x8c | +0x9c |

The original writes the gate byte to +0x106. With a zero gate it writes zero to +0x11f without using the source count. With a nonzero gate it writes the count to +0x11f. A zero count clears +0x106. For positive admitted counts it copies the count's words to +0x124 onward and then stores the source tag at +0x120. In all cases it copies the attribute byte to +0x107 and eight fixed words to +0x144 onward. The original sets the next four-byte copy arguments to destination +0x164, staged r10 and length four. Each run stops before that copy call. Across 48 cases per layout, the oracle yields 984 word publications and 1,344 ordered stores of all widths. Variable counts 0, 1, 3 and 8 fit the staged output. No maximum producer count is inferred.

## Blink arithmetic and original report operands

- **Classification** runs from `0x63b07168` to `0x63b071b4` in the original type-2 record branch. It forms the truncation-toward-zero average of signed eye values at record +0x30/+0x32. It increments the blink counter when that average exceeds the signed parameter at +0 and signed record +0x40 is less than parameter +2. Otherwise it increments the other counter. Both counters use byte narrowing. The 160 staged cases include negative odd averages and strict equality, with 40 blink increments. The outgoing report uses original format `score:%04x -> blink, unblink = %d, %d` at `0x63f6fb39`.
- **Per-picture score** runs from `0x63b071be` to `0x63b07220`, independently staging the same average and the pointer returned by the preceding record selector. The unweighted term is `64*max(0,threshold-average) + param_u8[4]*max(0,record_s16[0x40]-param_s16[6]) + param_u8[5]*record_s16[0x42]`. The original multiplies by a table word from `0x63e3b7fc` and arithmetically shifts right by six. The verified indices 0–7 read stock weights 3, 2, 2, 1, 1, 1, 1, 1. The arithmetic shift rounds toward negative infinity. The 160 probes check the accumulated score in r6, the selected weight and the original report operands for `cur_pic_score[%d] = %d` at `0x63f6fb5f`, including 40 negative scores.
- **Aggregate score** runs from `0x63b0724a` to `0x63b072b8`. A staged positive weight and signed accumulated score produce a signed quotient with truncation toward zero. Below the u16 lower limit the byte result is zero. Above the upper limit it is 255. Between them, including endpoints, the code returns to the report boundary with `floor(255*(quotient-low)/(high-low))`. Limits satisfy low < high. Separately the category is 2 when any blink was counted, otherwise 1 when any other record was counted, or 0. The 189 cases check category and byte registers, original divide operands and the staged report `total_pic_score = %d` at `0x63f6fb8f`. Equal limits, empty aggregate paths and later output publication are outside the replay.

All scores and products fit their stated original widths. Each blink window verifies the native source/format pointers and outgoing register and stack operands at its original reporter BL, then stops before calling it. The independent slices do not emulate list iteration, attribute producers, diagnostic execution, or the enclosing function return.

## Reproduction

Use Unicorn 2.1.4 for replay and Capstone 5.0.7 for membership. Supply the pinned extracted image and the matching 58,144-row index enriched with first-party string xrefs. Both scripts test the original image hash. Replay bounds executed instructions and explicit reads and writes. Membership verifies nine direct BL edges and deterministic 9R attribution. The overlap check screened 114 local proposal and ledger paths without finding prior credit for these entries.

```sh
python replay.py "$ORIL_IMAGE" > repeat-1.json
python replay.py "$ORIL_IMAGE" > repeat-2.json
cmp repeat-1.json repeat-2.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/*.jsonl
```

The two receipts contain identical counts for 765 interior stops and match SHA-256 `dc124f64d40e386d2d8f942facc33b484321b78c4b6eaa6a52a0fbfa901e58f9`.

### replay.py

```python
"""Verify normal FACE attribute serialization and blink arithmetic windows."""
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
SOURCE=0x63f6fb21
SCORE_TABLE=0x63e3b7fc


def trunc_div(n,d):
    return (abs(n)//d)*(-1 if n<0 else 1)


def attribute_category():
    totals={"stops":0,"category_counts":{},"equality":0}
    for initial,count,(base_x,base_y),(dx1,dx3,dy1,dy2),(obs_x,obs_y) in product(
            (0,1,2,3),(1,3),((-4,12),(8,-5)),((3,-8,12,-9),(0,0,0,0)),
            ((-28,-40),(0,0),(12,4),(-12,36),(100,100))):
        ax={1:dx1,2:dx1,3:dx3}.get(initial,0)
        ay={1:dy1,2:dy2,3:dy2}.get(initial,0)
        x,y=count*(base_x+ax),count*(base_y+ay)
        expected=3 if obs_x<x else 2 if obs_y<y else 1
        data=bytearray(b"\xa5"*0x1b4)
        data[0x1b0]=initial
        final=data[:]
        final[0x1b0]=expected
        _,writes,_,_,(out,),_=replay(0x63b0609e,{0:B,4:A,5:count,7:obs_y,8:obs_x},
          ((0x63b0609e,0x63b060fa),(0x63b06112,0x63b06116)),
          readonly=((A+0xde,A+0xea),(B,B+4)),scratch=((DEST,DEST+len(data)),),
          staged=((A+0xde,pack("<6h",base_x,base_y,dx1,dx3,dy1,dy2)),(B,pack("<I",DEST)),(DEST,data)),
          stop=0x63b06112,limit=140,stack_bytes=0)
        assert out==final and writes==[(DEST+0x1b0,1,expected)]
        totals["stops"]+=1
        key=str(expected)
        totals["category_counts"][key]=totals["category_counts"].get(key,0)+1
        totals["equality"]+=obs_x==x or (obs_x>x and obs_y==y)
    return totals


def serialization():
    layouts=(
        (0x63b06734,0x63b0679a,0x84,0xa5c,0xa5a,0xa60,0x8b,0x8c),
        (0x63b06aaa,0x63b06b18,0x9a,0x30b4,0x30b2,0x30b8,0x9b,0x9c))
    totals={"stops":0,"words":0,"ordered_stores":0,"clear_flag":0}
    for (start,stop,gate_off,count_off,tag_off,table_off,attr_off,fixed_off),gate,count,seed in product(
            layouts,(0,1,127,128),(0,1,3,8),(1,19,254)):
        small=bytearray(b"\xb9"*0xc0)
        small[gate_off]=gate
        small[attr_off]=seed
        fixed=tuple(0x81020917+31*i+512*seed for i in range(8))
        small[fixed_off:fixed_off+32]=pack("<8I",*fixed)
        table=tuple(0xf2230506+325*i+19*seed for i in range(8))
        tag=0x9521+seed
        large=bytearray(b"\xd2"*0x28)
        pack_into("<H",large,0,tag)
        large[count_off-tag_off]=count
        pack_into("<8I",large,table_off-tag_off,*table)
        initial=bytearray(b"\xa5"*0x170)
        writes=[(0x106,1,gate),(0x11f,1,count if gate else 0)]
        if gate and count:
            writes += [(0x124+4*i,4,table[i]) for i in range(count)]
            writes.append((0x120,2,tag))
        if gate and not count:
            writes.append((0x106,1,0))
        writes.append((0x107,1,seed))
        writes += [(0x144+4*i,4,value) for i,value in enumerate(fixed)]
        expected=initial[:]
        for off,n,val in writes:
            expected[off:off+n]=val.to_bytes(n,"little")
        _,logged,_,_,(out,),regs=replay(start,{4:DEST,6:DEST,7:A,10:B},((start,stop+4),),
            readonly=((A+gate_off,A+gate_off+1),(A+attr_off,A+attr_off+1),(A+fixed_off,A+fixed_off+32),
                      (A+tag_off,A+tag_off+2),(A+count_off,A+count_off+1),(A+table_off,A+table_off+32)),
            scratch=((DEST,DEST+len(initial)),),
            staged=((A,small),(A+tag_off,large),(DEST,initial)),stop=stop,limit=250,stack_bytes=0)
        assert out==expected and logged==[(DEST+off,n,val) for off,n,val in writes]
        assert regs[:3]==(DEST+0x164,B,4)
        totals["stops"]+=1
        totals["words"]+=8+(count if gate else 0)
        totals["ordered_stores"]+=len(writes)
        totals["clear_flag"]+=bool(gate and not count)
    return totals


def blink_score():
    totals={"classification":0,"score":0,"blink":0,"weights":{},"negative_score":0}
    literal=((0x63b072d0,0x63b072ec),(SCORE_TABLE,SCORE_TABLE+32))
    weights=unpack_from("<8I",DATA,SCORE_TABLE-BASE)
    assert weights==(3,2,2,1,1,1,1,1)
    for (eyes,status,extra),(threshold,status_th,weight4,weight5,status_floor),index in product(
        (((7,12),10,11),((-7,-12),-12,-11),((11,12),-14,7),((0,0),0,0),((23,42),28,-18)),
        ((10,10,23,31,5),(9,21,15,9,-15),(-9,-11,0,6,-14),(-10,-10,20,45,0)),
        range(8)):
        average=trunc_div(sum(eyes),2)
        blink=average>threshold and status<status_th
        face=bytearray(b"\xa5"*0x44)
        pack_into("<2h",face,0x30,*eyes)
        pack_into("<2h",face,0x40,status,extra)
        params=pack("<hhBBh",threshold,status_th,weight4,weight5,status_floor)
        sp=SP-0x40
        gots=pack("<I",A)
        _,written,_,_,(args,),regs=replay(0x63b07168,{3:A,4:2,5:B,8:3},((0x63b07168,0x63b071b8),),
            original=literal,readonly=((A+0x30,A+0x34),(A+0x40,A+0x42),(B,B+4)),
            scratch=((sp,sp+16),),staged=((A,face),(B,params),(sp,b"\xa5"*16)),
            limit=130,stop=0x63b071b4,stack_pointer=sp,stack_bytes=0)
        assert unpack_from("<4I",args)==(0x63f6fb39,average&U32,3+blink,2+int(not blink))
        assert regs[:4]==(1,10,0x2a,SOURCE)
        totals["classification"]+=1
        totals["blink"]+=blink
        point=64*max(0,threshold-average)+weight4*max(0,status-status_floor)+extra*weight5
        score=(point*weights[index])//64
        _,written,_,_,(args,),regs=replay(0x63b071be,{0:DEST,5:B,6:91,7:index,9:average,11:4},
            ((0x63b071be,0x63b07224),),original=literal,
            readonly=((DEST,DEST+4),(A+0x40,A+0x44),(B,B+8)),scratch=((sp,sp+0x18),),
            staged=((DEST,gots),(A,face),(B,params),(sp,b"\xa5"*0x18)),limit=130,
            stop=0x63b07220,stack_pointer=sp,stack_bytes=0)
        assert unpack_from("<3I",args)==(0x63f6fb5f,index,score&U32)
        assert unpack_from("<I",args,0x14)==(weights[index],) and regs[6]==(91+score)&U32 and regs[11]==5
        assert regs[:4]==(1,10,0x55,SOURCE)
        totals["score"]+=1
        totals["negative_score"]+=score<0
        key=str(weights[index])
        totals["weights"][key]=totals["weights"].get(key,0)+1
    return totals


def blink_total():
    totals={"stops":0,"low":0,"high":0,"scaled":0,"categories":{}}
    for total,weight,(low,high),(blink,other) in product(
            (-12,0,50,63,73,150,302),(1,2,3),((10,30),(25,75),(1,2)),((0,0),(0,2),(3,1))):
        normalized=trunc_div(total,weight)
        out=0 if normalized<low else 255 if normalized>high else 255*(normalized-low)//(high-low)
        category=2 if blink else int(other!=0)
        sp=SP-0x60
        initial=bytearray(b"\xa5"*0x1c)
        initial[0x18:0x1c]=pack("<I",weight)
        _,_,calls,_,(args,),regs=replay(0x63b0724a,{4:other,5:A,6:total,8:blink,11:1},
            ((0x63b0724a,0x63b07288),(0x63b072a0,0x63b072bc),SDIV,UDIV),
            original=((0x63b072e4,0x63b072f4),),readonly=((A+8,A+12),),scratch=((sp,sp+0x1c),),
            staged=((sp,initial),(A+8,pack("<2H",low,high))),limit=530,stop=0x63b072b8,
            stack_pointer=sp,stack_bytes=48,calls=(SDIV[0],))
        assert regs[:4]==(1,10,0x7b,SOURCE) and regs[4]==category and regs[6]==out
        assert unpack_from("<2I",args)==(0x63f6fb8f,out)
        assert calls[0][1][:2]==(total&U32,weight)
        if low<=normalized<=high: assert calls[1][1][:2]==(255*(normalized-low),high-low)
        assert len(calls)==(2 if low<=normalized<=high else 1)
        totals["stops"]+=1
        totals["low"]+=normalized<low
        totals["high"]+=normalized>high
        totals["scaled"]+=low<=normalized<=high
        key=str(category)
        totals["categories"][key]=totals["categories"].get(key,0)+1
    return totals


if __name__=="__main__":
    for address,text in ((SOURCE,b"FC/Alg/fc_alg_blink.cpp"),
                         (0x63f6fb39,b"score:%04x -> blink, unblink = %d, %d"),
                         (0x63f6fb5f,b"cur_pic_score[%d] = %d"),
                         (0x63f6fb8f,b"total_pic_score = %d")):
        assert orig(address,len(text)+1)==text+b"\0"
    print(json.dumps({"image_sha256":SHA,"attribute_category":attribute_category(),
                      "attribute_records":serialization(),"blink":blink_score(),
                      "blink_total":blink_total()},indent=2))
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

entries = {0x63b05fcc: 392, 0x63b064b4: 880, 0x63b06824: 916, 0x63b07128: 460}
calls = {
    0x63b22d08: 0x63b05fcc, 0x63b24748: 0x63b064b4,
    0x63b23066: 0x63b06824, 0x63daa688: 0x63b07128,
    0x63b071b4: 0x63dac866, 0x63b07220: 0x63dac866,
    0x63b072b8: 0x63dac866, 0x63b07264: 0x635d9da0,
    0x63b07280: 0x635d9da0,
}
for address, source, refs in (
    (0x63f6f90f,b"FC/Alg/fc_alg_attribute.cpp",[(0x63b05fcc,0x63b06084),(0x63b064b4,0x63b064e0),(0x63b06824,0x63b06850)]),
    (0x63f6fb21,b"FC/Alg/fc_alg_blink.cpp",[(0x63b07128,0x63b071b0)]),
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
