# E1837 — Q8 color gain and coefficient rounding

The original source is the 16,674,456-byte ILCE-6400 v2.00 packaged ORIL `av-cam.bin`, based at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The CC color route adjacent to the [E1828 gain producer](1828-avcam-color-gain-and-coefficient-banks.md) contains a separate gain composition and application pair. The original sibling caller at `0x63ae97d8` rounds two signed fine-adjustment halfwords before combining them with signed byte values from the same record. The four exact prologue rows are in shard 9R in the 58,144-row index.

| Exact Thumb entry | Row size | Verified original call sites | Proposed state |
|---|---:|---|---|
| 0x63d92ece | 80 | 0x63aea484, 0x63aea596 | SPEC_READY |
| 0x63d92f1e | 102 | 0x63aea48a, 0x63aea59c | SPEC_READY |
| 0x63d90262 | 14 | 0x63d92ef6, 0x63d92f32, 0x63d92f42, 0x63d92f52 | SPEC_READY |
| 0x63d92a60 | 60 | 0x63ae97e6, 0x63ae97f8 | SPEC_READY |

## Gain composition and application

The normal CC caller calls the composition routine and then calls the application routine with the same output context. Each original BL is verified in both the image and index. The driver invokes both helpers directly on staged aligned, disjoint records. The second helper's input gain is staged through the same field written by the first.

- **Composition** at `0x63d92ece` reads u16 Q8 factors at r0+0x148/+0x14a. It replaces zeros with Q8 unity, 256, for the calculation only. The unsigned product is rounded to nearest after division by 256 and capped at 65,535. It stores the result as a halfword at offset +4 of the pointer found at r1+0x2c, then returns the same result in r0. If the byte at r0+3 is nonzero, the routine also loads the bank pointer from r1+0xc and stores the result followed by the two original unmodified factors at offsets +0x300/+0x302/+0x304 in that order. All u16 products plus the rounding bias of 128 fit u32. The 33 calls exercise flags 0, 1 and 128, zero-factor defaults on both axes, half rounding, and the u16 cap. They check 99 ordered halfword stores, including 22 bank-write cases.
- **Application** at `0x63d92f1e` reads the u16 gain from `*(r0+0x2c)+4`. The coefficient record pointer comes from two levels of indirection through `r0+0x34`. The routine reads all three u16 coefficients at +0x64/+0x66/+0x68 before writing any result. For each coefficient it computes `min(4095, floor((coefficient*gain + 128)/256))`. It updates the three original slots in order and leaves the third result in r0. The gain here is used as supplied, including zero. The 48 calls include unity and half scale, zero, caps at exactly 4095 and just above it, and additional pre-clamp u16 values. They verify 144 ordered stores with 42 results whose unbounded rounded values exceed 4095. The packet does not assign physical channel names or calibration meaning to the three slots.

## Rounded quotients

The helpers have no non-stack writes and both return the complete original numerator when the divisor is zero. The ordinary nonzero-divisor formula is verified on a prebias-safe domain.

- **Unsigned** `0x63d90262` takes u32 numerator and divisor in r0/r1. Original instructions add `divisor//2` before unsigned division. For `numerator + divisor//2 <= UINT32_MAX`, this rounds to nearest with half ties upward. The 95 fixtures include odd divisors, exact halves and neighbors, high unsigned bits and the upper no-wrap endpoint.
- **Signed with halfword result** `0x63d92a60` takes s32 numerator and divisor in r0/r1. With a nonzero divisor and `abs(numerator) + abs(divisor)//2 <= INT32_MAX`, it rounds to nearest with half ties away from zero, then sign-extends the low 16 bits of the quotient to r0. The zero-divisor branch skips that narrowing. The 252 calls include 15 numerically changed results from narrowing and 21 zero-divisor returns. This behavior is distinct from the full-width signed quotient in [E1834](1834-avcam-signed-color-rounding-and-matrix-composition.md).

The independent oracle rounds through the remainder and quotient, which distinguishes threshold ties independently of the native prebias implementation. The two object update contracts assume ordinary aligned, disjoint input/output regions and a bounded private stack. The read/write policy checks exact admitted spans and verifies ordered output stores and untouched neighboring bytes. Native return requires the Thumb LR sentinel and restored SP. No device path, physical image response or extrapolation outside the stated bounds is included.

## Reproduction

Use Python and Unicorn 2.1.4. The membership verifier also uses Capstone 5.0.7 and an identity-matched index built and enriched by the first-party indexer and xref tools. Both scripts hash the supplied image. Run membership from the repository root and supply current ledger and proposal paths as additional arguments.

```sh
python replay.py "$ORIL_IMAGE" > repeat-1.json
python replay.py "$ORIL_IMAGE" > repeat-2.json
cmp repeat-1.json repeat-2.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/*.jsonl
```

Each replay records 428 native returns and 243 observed object stores. The repeated receipts match at SHA-256 `65203317eb5a65a0e959a2049cf6f347a8712fbd45e63569b50b8540c21fe408`. Membership checks 13 original BLs and exact attribution. The local overlap check includes the earlier ledgers and available color and FACE packets.

### replay.py

```python
"""Replay original Q8 color gain and rounded coefficient helpers."""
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
           stop=RET,calls=(),stack_bytes=None):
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


UROUND, SROUND, GAIN, APPLY = 0x63d90262, 0x63d92a60, 0x63d92ece, 0x63d92f1e
UDIV = (0x635d9b28, 0x635d9da0)
SDIV = (0x635d9da0, 0x635da034)
ROUNDER = (UROUND, 0x63d90270)
MINIMUM = (0x63d92ec6, 0x63d92ece)
TAPS = DEST + 4096
STATE = TAPS + 4096
BANK = STATE + 4096


def rounded_unsigned(value, divisor):
    if not divisor:
        return value
    assert value + divisor//2 <= 0xffffffff
    quotient, remainder = divmod(value, divisor)
    return quotient + (2*remainder >= divisor)


def rounded_signed(numerator, divisor):
    if not divisor:
        return numerator
    assert abs(numerator) + abs(divisor)//2 <= 0x7fffffff
    quotient, remainder = divmod(abs(numerator), abs(divisor))
    magnitude = quotient + (2*remainder >= abs(divisor))
    return -magnitude if (numerator < 0) != (divisor < 0) else magnitude


def rounding_cases():
    counts = {"unsigned": 0, "signed": 0, "signed_narrowed": 0, "signed_zero_divisor": 0}
    for divisor in (0, 1, 2, 3, 10, 255, 256, 4095, 65535, 0x80000000, 0xffffffff):
        half = divisor//2
        values = sorted({0,1,127,128,255,256,half,max(0,half-1),half+1,0xffffffff-half})
        for value in values:
            result, stores, calls, _, _, _ = replay(
                UROUND, {0:value,1:divisor}, (ROUNDER,UDIV), limit=600, stack_bytes=96,
                calls=(UDIV[0],))
            assert result == rounded_unsigned(value,divisor) and not stores and len(calls) == bool(divisor)
            counts["unsigned"] += 1
    for divisor in (0,-256,-10,-3,-2,-1,1,2,3,10,255,256):
        for value in (-65537,-32769,-32768,-257,-255,-15,-5,-1,0,1,4,5,15,127,128,255,257,32767,32768,65535,65537):
            result, stores, calls, _, _, _ = replay(
                SROUND, {0:value,1:divisor}, ((SROUND,0x63d92a94),SDIV,UDIV),
                limit=600, stack_bytes=96, calls=(SDIV[0],))
            quotient = rounded_signed(value,divisor)
            expected = ((quotient+32768) % 65536) - 32768 if divisor else quotient
            assert result == expected % (2**32) and not stores and len(calls) == bool(divisor)
            counts["signed"] += 1
            counts["signed_zero_divisor"] += not divisor
            counts["signed_narrowed"] += bool(divisor) and quotient != expected
    return counts


def combined_gain(left, right):
    return min(65535, rounded_unsigned((left or 256)*(right or 256),256))


def gain_cases():
    counts = {"calls":0,"unity_inputs":0,"saturated":0,"optional_bank":0,"halfword_stores":0}
    for (left, right), flag in product(
            ((0,0),(0,384),(384,0),(128,257),(127,255),(256,256),(512,768),
             (4095,4095),(4096,4096),(32768,512),(65535,65535)),(0,1,128)):
        want = combined_gain(left,right)
        output_writes = [(DEST+4,2,want)]
        bank_data = b"\xa5"*8
        if flag:
            output_writes += [(BANK+off,2,value) for off,value in
                              ((0x300,want),(0x302,left),(0x304,right))]
            bank_data = pack("<3H",want,left,right)+b"\xa5"*2
        ret, stores, calls, _, (data, bank), _ = replay(
            GAIN, {0:A,1:B}, ((GAIN,APPLY),ROUNDER,UDIV,MINIMUM),
            readonly=((A+3,A+4),(A+0x148,A+0x14c),(B+0xc,B+0x10),(B+0x2c,B+0x30)),
            scratch=((DEST,DEST+8),(BANK+0x300,BANK+0x308)),
            staged=((A+3,bytes([flag])),(A+0x148,pack("<2H",left,right)),
                    (B+0xc,pack("<I",BANK)),(B+0x2c,pack("<I",DEST)),
                    (DEST,b"\xa5"*8),(BANK+0x300,b"\xa5"*8)),
            calls=(UROUND,MINIMUM[0]),limit=600,stack_bytes=128)
        assert ret == want and stores == output_writes
        assert data == b"\xa5"*4 + pack("<H",want) + b"\xa5"*2 and bank == bank_data
        assert calls[0][1][:2] == ((left or 256)*(right or 256),256)
        assert calls[1][1][:2] == (65535,rounded_unsigned((left or 256)*(right or 256),256))
        counts["calls"] += 1
        counts["unity_inputs"] += not left or not right
        counts["saturated"] += want == 65535
        counts["optional_bank"] += bool(flag)
        counts["halfword_stores"] += len(stores)
    return counts


def apply_cases():
    counts = {"calls":0,"saturated":0,"halfword_stores":0}
    for taps, gain in product(
            ((0,1,4095),(256,257,513),(1023,2047,4095),(4096,32768,65535),(1,3,5),(4094,4095,4096)),
            (0,1,128,255,256,257,4096,65535)):
        expected = tuple(min(4095,rounded_unsigned(tap*gain,256)) for tap in taps)
        ret, stores, calls, _, (data,), _ = replay(
            APPLY, {0:A}, ((APPLY,0x63d92f84),ROUNDER,UDIV,MINIMUM),
            readonly=((A+0x2c,A+0x38),(STATE,STATE+4),(DEST+4,DEST+6)),
            scratch=((TAPS+0x64,TAPS+0x6c),),
            staged=((A+0x2c,pack("<III",DEST,0,STATE)),(STATE,pack("<I",TAPS)),
                    (DEST+4,pack("<H",gain)),(TAPS+0x64,pack("<3H",*taps)+b"\xa5"*2)),
            calls=(UROUND,MINIMUM[0]),limit=1300,stack_bytes=128)
        assert ret == expected[-1] and data == pack("<3H",*expected)+b"\xa5"*2
        assert stores == [(TAPS+0x64+2*i,2,value) for i,value in enumerate(expected)]
        assert [(pc,args[:2]) for pc,args in calls] == (
            [(UROUND,(tap*gain,256)) for tap in taps] +
            [(MINIMUM[0],(4095,rounded_unsigned(tap*gain,256))) for tap in taps])
        counts["calls"] += 1
        counts["saturated"] += sum(rounded_unsigned(tap*gain,256)>4095 for tap in taps)
        counts["halfword_stores"] += len(stores)
    return counts


if __name__ == "__main__":
    print(json.dumps({"image_sha256":SHA,"rounding":rounding_cases(),
                      "gain":gain_cases(),"apply":apply_cases()},indent=2))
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

entries = {0x63d90262: 14, 0x63d92a60: 60, 0x63d92ece: 80, 0x63d92f1e: 102}
calls = {
    0x63aea484: 0x63d92ece, 0x63aea596: 0x63d92ece,
    0x63aea48a: 0x63d92f1e, 0x63aea59c: 0x63d92f1e,
    0x63ae97e6: 0x63d92a60, 0x63ae97f8: 0x63d92a60,
    0x63d92ef6: 0x63d90262, 0x63d92f32: 0x63d90262,
    0x63d92f42: 0x63d90262, 0x63d92f52: 0x63d90262,
    0x63d9026a: 0x635d9b28, 0x63d92a7e: 0x635d9da0,
    0x63d92a8c: 0x635d9da0,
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
