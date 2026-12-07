# E1838 — Luminance histogram normalization and rebinning

The [E0599 histogram attribution](0599-av-cam-debayer-psf-and-imx284-readout.md) resolves to original Thumb arithmetic in the packaged ILCE-6400 v2.00 ORIL image. The image is 16,674,456 bytes, based at `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The original source label `YDET/EC_YDET.cpp` at `0x63f7a9a2` resolves through the PC-relative instructions at `0x63bc62e4/0x63bc62e8`. This source label does not name a standalone normalization function. The exact index identifies the enclosing start `0x63bc6200`, which [E0561](0561-qemu-a6400-module3-waits-on-ydet-statistics.md) previously observed for a distinct counter behavior. An original direct call at `0x63b8cd98` reaches the enclosing start. The 40-to-32 arithmetic enters at `0x63bc6266` within this function and has no exact denominator row.

| Original exact entry | Indexed size | Proposed maturity |
|---|---:|---|
| `0x63bc6200` | 892 | 9R LOCATED for the identified internal histogram arithmetic only |
| `0x63bc5bd8` | 204 | 9R SPEC_READY for local rebinning with original schedule 0 or 1 |

Both entries are exact prologue rows in the pinned 58,144-row denominator. The membership check verifies four original BL edges and the source-string xref. The local overlap check found neither entry in 89 existing maturity ledger and proposal paths. The packet adds no separate credit for the interior arithmetic, the divider or the unused sibling `0x63bc5fcc`.

## Staged normalization through 32 u8 bins

The replay starts at the first instruction that sums the 40 already-populated u32 words at current `sp+0x24` and stages the mode word at current `sp+0xc8`. Let `raw` be those 40 words and `total32` their sum modulo 2³². The native arithmetic divides `2^31` by `max(1,total32)`. It repeatedly shifts that quotient right until it fits u16, leaving factor `f`. If it discarded `n` bits, each scaled word is the low 32 bits of `raw[i]*f` shifted logically right by `max(0,15-n)`. A zero sum takes the original divisor-one branch.

| Mode | Destination of 40 scaled words | Table and total used for u8 output |
|---:|---|---|
| 0 | object +0 | Existing object +0x1ec table and +0x2cc total |
| 1 | object +0x1ec | Newly scaled table and its u32 sum, stored at +0x2cc |
| 2 | object +0x148 | Existing object +0x1ec table and +0x2cc total |

The routine caps the selected total at 65,535 and writes it back to +0x2cc. Let `d=max(1,floor(41*capped_total/256))`. For each of the **first 32** selected table words it divides the low u32 of `word<<8` by d, retains the low u16 of that quotient, caps it at 255 and writes the bytes at object +0x290 through +0x2af. Cells 32–39 participate in the sum in mode 1 but have no direct byte slot. Existing table and total values are fixtures for modes 0 and 2. This resolves the earlier broad “40 into 32” phrasing, which by itself did not describe table selection or the divisor.

The 145 cases check 5,800 scaled-word stores and 4,640 byte stores along with totals, both divider operand sequences, write order and untouched bytes. Sixteen cases cap the total, 23 use byte-stage divisor one and 1,063 byte results equal 255. One mode-0 case stages a saved total of 12 independently of the existing bank, whose first two cells are 256 and 257. The first quotient is 65,536. Retaining its low u16 yields byte zero where a direct clamp would yield 255. The second quotient narrows to 256 and clamps to 255. The fixture isolates the instruction order without establishing that the original producer creates those bank and total values together. Every case stops at `0x63bc638a` before the next caller work. The replay does not run the original function prologue, earlier source population or later continuation. It supports no whole-function specification for `0x63bc6200`.

## Callable table-directed rebinning

The original normal branch at `0x63bc6396–0x63bc63a8` passes only literal schedule 0 or 1 to `0x63bc5bd8`. The helper takes a writable aligned record pointer in r0 and schedule in r1. It reads 40 u32 counts at object +0, clears 40 output words at +0xa4, and accumulates each input i into slot `(i-routing_byte[i]) mod 256`. Both original schedules route every input within slots 0–39. Routing data begins at `0x63f7b5e5`, with 40 bytes per mode. For the first 32 output cells the original optionally fills positions according to the corresponding 40-byte schedule at `0x63f7b635`. Flagged interior positions receive `floor(((left+right) mod 2^32)/2)` from their immediate neighbors. Both original schedules have clear endpoint flags. Flags are processed in ascending slot order. In the original two tables only slots 8, 12, 15, 18, 21, 23, 25 and 27 are filled for mode 0, and only 9, 13, 16, 19, 21, 23, 25, 27 and 29 for mode 1. The resulting first 32 cells are summed modulo 2³² into word +0x2bc. Tail slots 32–39 remain present in the output array. r0 returns the object pointer and SP is restored.

The 88 whole-function native calls include one nonzero input in each of the 40 positions for each schedule, plus zero, constant, ramp and varying-count fixtures. They replay the original immutable schedule reads and verify all 8,140 ordered writes, including the zeroing, accumulation, smoothing and intermediate sum publications. The fixtures use ordinary nonnegative counts. The wrapped word operations follow the original instruction widths, with wrap-producing inputs outside the exercised fixtures.

## Reproduction

Run the standalone replay with Unicorn 2.1.4. The membership script also uses Capstone 5.0.7 and the identity-matched SQLite index enriched with `tools.research.avcam_xrefs`. Run membership from the repository root and pass prior exact-address ledgers as trailing arguments. Both scripts hash the image. The bounded replay admits only exact code windows, private stack, named scratch spans and original schedule/literal data. It fails on an unexpected stop, guest access or return.

```sh
python replay.py "$ORIL_IMAGE" > repeat-1.json
python replay.py "$ORIL_IMAGE" > repeat-2.json
cmp repeat-1.json repeat-2.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/*.jsonl
```

The repeat digest is `d2902da0fb6bee9da56339b693a59b1948fe32450f24477216fd1bf4b50d78cd`. These are CPU arithmetic observations on supplied counts. They do not establish physical luminance evaluation or later use of the bins.

### replay.py

```python
"""Replay the original YDET histogram arithmetic and local table rebin."""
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
           stop=RET,calls=(),stack_bytes=None,stack_pointer=SP):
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
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==stack_pointer
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


SLICE = 0x63bc6266
SLICE_END = 0x63bc638a
REBIN = 0x63bc5bd8
REBIN_END = 0x63bc5c92
UDIV = (0x635d9b28,0x635d9da0)
ROUTE_TABLE = 0x63f7b5e5
SMOOTH_TABLE = 0x63f7b635
SUM = 0x2cc
SCALE_TABLE = 0x1ec
OUT = 0x290
U32 = 0xffffffff


def scaled_table(raw):
    # Index of the highest bit supplies a portable equivalent for the shift loop.
    total = sum(raw) & U32
    quotient = (1<<31)//(total or 1)
    discarded = max(0, quotient.bit_length()-16)
    factor = quotient >> discarded
    shift = max(0,15-discarded)
    return tuple(((cell*factor)&U32)>>shift for cell in raw)


def byte_bins(table, total):
    stored_total = min(total,65535)
    divisor = max(1, (41*stored_total)//256)
    return tuple(min(255, ((((cell<<8)&U32)//divisor)&65535)) for cell in table[:32]), divisor, stored_total


def normal_cases():
    counts = {"calls":0,"scaled_words":0,"byte_bins":0,"mode_1":0,"divisor_one":0,
              "sum_capped":0,"byte_saturated":0,"narrowing_discriminators":0}
    stack = SP-0x140
    fixtures = (
        (0,)*40, (1,)*40, tuple(range(40)),
        tuple(17*i+3 if i%3 else 201 for i in range(40)),
        (0,)*32+(2000,)*8,
        (777,)+(0,)*39, (0,)*39+(369,),(8648,)*40,
    )
    prefills = (
        ((0,)*40,0), (tuple(range(40)),14), (tuple(range(40)),13),
        ((17,)*40,680),(tuple(i*255 for i in range(40)),70000),
        ((0,1,254,255,256,257,4096,65535)+(0,)*32,256),
    )
    cases = list(product(fixtures,prefills,range(3)))
    # Mode 0 reads this independently staged bank and total for byte conversion.
    # A divisor of one makes 256 << 8 narrow from 65536 to zero before clamping.
    cases.append((fixtures[1], ((256,257)+(0,)*38,12), 0))
    for raw,(old,prior),mode in cases:
        scaled = scaled_table(raw)
        table = scaled if mode == 1 else old
        total = sum(scaled)&U32 if mode == 1 else prior
        bins,divisor,stored_total = byte_bins(table,total)
        target = (0,SCALE_TABLE,0x148)[mode]
        pristine = bytearray(b"\xa5"*0x2d4)
        pristine[SCALE_TABLE:SCALE_TABLE+160] = pack("<40I",*old)
        pristine[SUM:SUM+4] = pack("<I",prior)
        expected = pristine[:]
        expected[target:target+160] = pack("<40I",*scaled)
        expected[OUT:OUT+32] = bytes(bins)
        expected[SUM:SUM+4] = pack("<I",stored_total)
        ranges = ((SLICE,SLICE_END+2),UDIV)
        ret,writes,calls,_,(out,),_ = replay(
            SLICE,{4:A},ranges,scratch=((A,A+len(pristine)),),
            staged=((A,pristine),(stack+0x24,pack("<40I",*raw)),(stack+0xc8,pack("<I",mode))),
            calls=(UDIV[0],),limit=9000,stack_bytes=192,stack_pointer=stack,stop=SLICE_END)
        assert out == expected and len(calls) == 33
        assert calls[0][1][:2] == (1<<31,(sum(raw)&U32) or 1)
        assert [args[:2] for _,args in calls[1:]] == [((cell<<8)&U32,divisor) for cell in table[:32]]
        wanted = []
        if mode == 1:
            wanted.append((A+SUM,4,0))
        running = 0
        for i,value in enumerate(scaled):
            wanted.append((A+target+4*i,4,value))
            if mode == 1:
                running = (running+value)&U32
                wanted.append((A+SUM,4,running))
        wanted += [(A+SUM,4,stored_total)]
        wanted += [(A+OUT+i,1,value) for i,value in enumerate(bins)]
        assert writes == wanted
        counts["calls"] += 1
        counts["scaled_words"] += len(scaled)
        counts["byte_bins"] += len(bins)
        counts["mode_1"] += mode == 1
        counts["divisor_one"] += divisor == 1
        counts["sum_capped"] += total>65535
        counts["byte_saturated"] += bins.count(255)
        direct_clamp = tuple(min(255, ((cell<<8)&U32)//divisor) for cell in table[:32])
        counts["narrowing_discriminators"] += sum(a != b for a,b in zip(bins,direct_clamp))
    assert counts["narrowing_discriminators"] == 1
    return counts


def rebin_oracle(counts, mode):
    offsets = orig(ROUTE_TABLE+40*mode,40)
    flags = orig(SMOOTH_TABLE+40*mode,40)
    dst = [0]*40
    writes = [(A+0xa4+4*i,4,0) for i in range(40)]
    routes = [(i-offset)&255 for i,offset in enumerate(offsets)]
    for slot,value in zip(routes,counts):
        assert 0 <= slot < 40
        dst[slot] = (dst[slot]+value)&U32
        writes.append((A+0xa4+4*slot,4,dst[slot]))
    running = 0
    for i,flag in enumerate(flags[:32]):
        if flag == 1:
            if i == 0:
                dst[i] = dst[1]
            elif i == 31:
                dst[i] = dst[30]
            else:
                dst[i] = ((dst[i-1]+dst[i+1])&U32)//2
            writes.append((A+0xa4+4*i,4,dst[i]))
        running = (running+dst[i])&U32
        if i in (0,30,31):
            writes.append((A+0x2bc,4,running))
    writes.insert(80,(A+0x2bc,4,0))
    return tuple(dst),running,writes


def rebin_cases():
    totals = {"calls":0,"output_words":0,"sums":0,"impulses":0,"ordered_stores":0}
    impulses = tuple(tuple(400 if i == j else 0 for i in range(40)) for j in range(40))
    fixtures = ((0,)*40,(1,)*40,tuple(range(40)),tuple(13*i+1 if i%3 else 260 for i in range(40)))
    for i,counts in enumerate((*impulses,*fixtures)):
        for mode in (0,1):
            expected,total,writes = rebin_oracle(counts,mode)
            pristine = pack("<40I",*counts)+b"\xa5"*(0x2c4-160)
            ret,stores,_,_,(out,),_ = replay(
                REBIN,{0:A,1:mode},((REBIN,REBIN_END),),
                original=((0x63bc5c94,0x63bc5ca4),(ROUTE_TABLE,SMOOTH_TABLE+80)),
                scratch=((A,A+len(pristine)),),staged=((A,pristine),),limit=2000,stack_bytes=32)
            assert ret==A and out[:0xa4]==pristine[:0xa4]
            assert out[0xa4:0x144]==pack("<40I",*expected)
            assert out[0x144:0x2bc]==pristine[0x144:0x2bc]
            assert out[0x2bc:0x2c4]==pack("<I",total)+b"\xa5"*4
            assert stores == writes
            totals["ordered_stores"] += len(stores)
            totals["calls"]+=1
            totals["output_words"]+=len(expected)
            totals["sums"]+=1
            totals["impulses"]+=i<40
    return totals


if __name__ == "__main__":
    print(json.dumps({"image_sha256":SHA,"normalization":normal_cases(),"rebin":rebin_cases()},indent=2))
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

entries = {0x63bc6200: 892, 0x63bc5bd8: 204}
calls = {
    0x63b8cd98: 0x63bc6200,
    0x63bc6284: 0x635d9b28,
    0x63bc636c: 0x635d9b28,
    0x63bc63a8: 0x63bc5bd8,
}
assert db.execute("SELECT va FROM function WHERE va=?", (0x63bc6266,)).fetchone() is None
source = b"YDET/EC_YDET.cpp"
assert image[0x63f7a9a2-BASE:0x63f7a9a2-BASE+len(source)+1] == source + b"\0"
assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",
                  (0x63f7a9a2,)).fetchall() == [(0x63bc6200, 0x63bc62e8)]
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
