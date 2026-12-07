# E1834 — Signed coefficient rounding and Q10 matrix composition

Three exact 9R prologue rows in the ILCE-6400 v2.00 packaged ORIL image have local numerical contracts. [E1828](1828-avcam-color-gain-and-coefficient-banks.md) establishes the adjacent color-gain producer. [E1805](1805-avcam-cc-matrix-composition-and-gains.md) describes the separate s16-by-s32 composition and row and column gain operations. Here the original processing routes use the following siblings.

| Exact Thumb entry | Indexed byte size | Original color call sites | Proposed state |
|---|---:|---|---|
| `0x63d91508` | 48 | `0x63aea6a8`, `0x63aeb4b6` | SPEC_READY |
| `0x63d90aa4` | 102 | `0x63aea6ea`, `0x63aea70a` | SPEC_READY |
| `0x63d9279c` | 100 | `0x63ae8b7e`, `0x63ae8dce` | SPEC_READY |

At `0x63aea6a8`, the caller multiplies a signed halfword by a previously computed level-to-gain factor and divides by 256 through the s32 helper. At `0x63aea6ea`, the caller instead squares the gain and forms a signed wide product with a halfword, then divides by 65,536 via the s64 helper. The replay enters the helper starts directly and does not stage the surrounding color state.

The s32 helper takes signed numerator and denominator in r0 and r1. The s64 helper takes the signed 64-bit numerator in r0/r1 and divisor in r2/r3, low word first. Its result occupies r0/r1, low word first. The s32 result occupies r0. Sign-dependent addition or subtraction of the signed divisor's truncated half precedes native truncation-toward-zero division. Both round to nearest with ties away from zero. The contract covers signed operands with `abs(numerator) + abs(divisor)//2 <= signed_max` at their respective widths. An original zero-divisor branch returns the whole numerator unchanged and never calls the underlying divider. This is an observed fallback. Tests cover both signs, uneven divisors, precision beyond a single register for s64, equal and opposite signs, and results both sides of exact halves. Neither helper writes outside its bounded private stack.

The s16 Q10 routine takes two aligned, disjoint, row-major signed-halfword matrices of nine coefficients each at r0 and r1. The disjoint writable output at r2 is an aligned row-major array of nine signed words. In positional notation it computes `output[row,col] = (sum(r1[row,k] * r0[k,col], k=0..2) + 512)//1024`, where division rounds downward through arithmetic right shift. Ties round toward positive infinity on this path. The independent oracle bounds input coefficients within ±16,384 so every accumulator and bias fits signed 32 bits and the original s32 clamp leaves every shifted result unchanged. The replay observes nine original calls to the clamp and one original 36-byte copy, asserts each word store and eight untouched following bytes, and verifies r0 returns the output pointer. Noncommuting matrices, signed coefficients, identity, permutation, zero, and explicit tie cases discriminate the formula. The original two inputs are s16 arrays, unlike the s32 working matrix in E1805. Wrap outside this packet's coefficient bounds and aliasing remain outside the contract.

## Reproduction

Run from the repository root with Python, Capstone 5.0.7 and Unicorn 2.1.4. Supply the original extracted 16,674,456-byte `av-cam.bin` at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, and an SQLite index built with `tools.research.avcam_indexer` and enriched with `tools.research.avcam_xrefs`. Both scripts hash the entire image. The membership verifier validates the original BL instructions and indexed edges, exact starts, and deterministic 9R assignment within 58,144 rows. Supply prior and pending ledger paths after the database to repeat the overlap checks.

```sh
python replay.py "$ORIL_IMAGE" > repeat-1.json
python replay.py "$ORIL_IMAGE" > repeat-2.json
cmp repeat-1.json repeat-2.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/*.jsonl
```

The CPU policy maps only explicit original code ranges as executable. It permits data access only inside declared fixture spans, original admitted windows and the private stack. Each invocation requires the native LR sentinel and restored SP. A fault, a code or data access outside policy, or reaching the instruction cap fails verification. Each run completes 399 returns, comprising 133 s32, 185 s64 and 81 composition cases. The arithmetic matrix branch yields 729 exact stores, including 36 positive and 16 negative half-ties. Photographic calibration, physical processing and runtime configuration are outside the replay.

### replay.py

```python
"""Replay native signed rounding and Q10 color-matrix composition."""
from hashlib import sha256
from itertools import product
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


ROUND32 = 0x63d91508
ROUND64 = 0x63d90aa4
MATRIX = 0x63d9279c
DIV32 = (0x635d9b28, 0x635da034)
DIV64 = ((0x63ac40c8, 0x63ac40fe), (0x63ac412c, 0x63ac415e), (0x63ac4194, 0x63ac4510))
CLAMP = (0x63d8d77a, 0x63d8d788)
COPY = (0x63d92094, 0x63d920cc)


def rounded_division(numerator, divisor, bits):
    minimum, maximum = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
    assert minimum <= numerator <= maximum and minimum <= divisor <= maximum
    assert abs(numerator) + abs(divisor) // 2 <= maximum
    if not divisor:
        return numerator
    quotient, remainder = divmod(abs(numerator), abs(divisor))
    magnitude = quotient + (2 * remainder >= abs(divisor))
    return -magnitude if (numerator < 0) != (divisor < 0) else magnitude


def divide_cases(bits):
    entry = ROUND32 if bits == 32 else ROUND64
    end = 0x63d91538 if bits == 32 else 0x63d90b0a
    routes = (DIV32,) if bits == 32 else (*DIV64, DIV32)
    divisor_values = (0, 1, -1, 2, -2, 3, -3, 255, -255, 256, -256, 65536, -65536)
    if bits == 64:
        divisor_values += (2**32+16, -(2**32+16), 2**40-1, -(2**40-1))
    totals = {"calls": 0, "half_ties": 0, "opposite_signs": 0, "zero_divisor": 0}
    for divisor in divisor_values:
        half = abs(divisor)//2
        positive = {0, 1, max(0,half-1), half, half+1, abs(divisor)*5+half, 2**(bits-2)+647}
        for numerator in sorted(positive | {-value for value in positive}):
            want = rounded_division(numerator, divisor, bits) % (2**bits)
            lo, hi = numerator & 0xffffffff, (numerator >> 32) & 0xffffffff
            args = {0: lo, 1: divisor} if bits == 32 else {0: lo, 1: hi, 2: divisor, 3: divisor >> 32}
            ret, stores, nested, _, _, regs = replay(
                entry, args, ((entry, end), *routes), limit=3000, stack_bytes=192,
                calls=(0x635d9da0 if bits == 32 else DIV64[0][0],))
            observed = ret if bits == 32 else ret | (regs[1] << 32)
            assert observed == want and not stores and len(nested) == bool(divisor), (bits,numerator,divisor,observed,want)
            totals["calls"] += 1
            totals["half_ties"] += bool(divisor) and 2 * (abs(numerator) % abs(divisor)) == abs(divisor)
            totals["opposite_signs"] += bool(numerator and divisor and ((numerator < 0) != (divisor < 0)))
            totals["zero_divisor"] += divisor == 0
    return totals


def matrix_product(left, right):
    assert len(left) == len(right) == 9
    assert all(-16384 <= coefficient <= 16384 for coefficient in (*left, *right))
    return tuple((sum(left[3*row+k] * right[3*k+col] for k in range(3)) + 512)//1024
                 for row, col in product(range(3), repeat=2))


def matrix_cases():
    fixtures = (
        (0,)*9, (1024,0,0,0,1024,0,0,0,1024), (0,1024,0,0,0,1024,1024,0,0),
        (1713,-515,-174,-175,1350,-151,78,-317,1263),
        (1250,-42,32,115,956,-63,-8,13,926), (1,-1,3,-3,5,-5,7,-7,9),
        (512,0,0,0,-512,0,0,0,512), (511,0,0,0,-513,0,0,0,513),
        (2048,-1536,256,1040,0,-768,77,317,-610))
    totals = {"calls": 0, "coefficients": 0, "positive_half_ties": 0, "negative_half_ties": 0}
    for left,right in product(fixtures, repeat=2):
        expected = matrix_product(left, right)
        for row, col in product(range(3), repeat=2):
            dot = sum(left[3*row+k]*right[3*k+col] for k in range(3))
            if dot % 1024 == 512:
                totals["positive_half_ties"] += dot > 0
                totals["negative_half_ties"] += dot < 0
        ret, stores, nested, _, (output,), _ = replay(
            MATRIX, {0:A,1:B,2:DEST}, ((MATRIX,0x63d92800),CLAMP,COPY),
            readonly=((A,A+18),(B,B+18)),scratch=((DEST,DEST+44),),
            staged=((A,pack("<9h",*right)),(B,pack("<9h",*left)),(DEST,b"\xa5"*44)),
            limit=400, stack_bytes=128, calls=(CLAMP[0],COPY[0]))
        assert ret == DEST and output == pack("<9i",*expected) + b"\xa5"*8
        assert stores == [(DEST+4*i,4,value&0xffffffff) for i,value in enumerate(expected)]
        assert [pc for pc,_ in nested] == [CLAMP[0]]*9+[COPY[0]]
        totals["calls"] += 1
        totals["coefficients"] += len(stores)
    return totals


if __name__ == "__main__":
    print(json.dumps({"image_sha256":SHA,"round_s32":divide_cases(32),
                      "round_s64":divide_cases(64),"matrix":matrix_cases()},indent=2))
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

entries = {0x63d91508: 48, 0x63d90aa4: 102, 0x63d9279c: 100}
calls = {
    0x63aea6a8: 0x63d91508, 0x63aeb4b6: 0x63d91508,
    0x63aea6ea: 0x63d90aa4, 0x63aea70a: 0x63d90aa4,
    0x63ae8b7e: 0x63d9279c, 0x63ae8dce: 0x63d9279c,
    0x63d91526: 0x635d9da0, 0x63d91532: 0x635d9da0, 0x63d90afc: 0x63ac40c8,
    0x63d927d4: 0x63d8d77a, 0x63d927f6: 0x63d92094,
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
