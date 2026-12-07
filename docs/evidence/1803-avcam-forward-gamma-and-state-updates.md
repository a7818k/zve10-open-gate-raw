# E1803 — Forward EC gamma resampling and fixed-point updates

[E0505](0505-av-cam-cc-3dlut-and-ec-gamma-pipeline.md) describes the forward EC arithmetic in a retained camera image. This replay verifies the distinct exact entries and call sites in the ILCE-6400 v2.00 packaged image. The packaged ORIL image has base `0x635c6000`, length 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. [E1788](1788-avcam-color-lut-and-gamma-inverse.md) covers the separate inverse path, while [E1791](1791-avcam-ec-gamma-work-tables.md) covers the preset and work-table preparation.

| Exact Thumb entry | Indexed row | Deterministic shard | Proposed state |
| --- | --- | --- | --- |
| `0x63dbbb88` | 86 bytes, code, prologue | 9R | SPEC_READY for the stated forward table domain |
| `0x63dbbc16` | 36 bytes, code, prologue | 9R | SPEC_READY for the stated signed fixed-point domain |
| `0x63dbbc3a` | 116 bytes, code, prologue | 9R | SPEC_READY for the stated unsigned fixed-point domain |

The original gamma builder supplies mode from work+0x646 and calls `0x63dbbb88` at `0x63ba924c`. The signed update is directly called from `0x63baa374` and `0x63baa656`. The unsigned update is directly called at `0x63baa06a`, `0x63baa102`, `0x63baa560`, `0x63baa9a4` and `0x63baaab0`. For example, the caller at `0x63baa06a` can pass 3 for both shifts. The membership verifier checks those sites and the forward helper's call to the interpolation routine. The latter enters at `0x63dbbb5c`, which is absent from the exact function denominator and receives no separate credit. Heuristic indexed sizes and native instruction boundaries are distinct. The three proposed addresses had no overlap across thirteen prior ledgers and evidence inputs.

## Forward resampler

Register r0 points to a u16 mode. Register r1 points to 96 writable u32 output slots. Register r2 points to 96 four-byte input slots. Only the low u16 in each slot supplies the position. Register r3 points to 129 nondecreasing u16 curve knots. The mode and knot buffers must be halfword-aligned, and the position and output buffers must be word-aligned. All four buffers are disjoint and separate from the routine's private stack. The caller must bound the position to 0–8191. The helper performs no index clamp and always loads both knot `k` and knot `k+1`, even when the fractional position is zero. With 129 knots, position 8191 reads the last pair (127 and 128). For an admissible position `p`, write `p = 64k + f` with `0 <= f < 64`. The independent oracle computes

```
v = (curve[k] * (64 - f) + curve[k+1] * f + 32) // 64
```

The original calls `0x63dbbb5c` at `0x63dbbbae` for each interpolated value. Only a full u16 mode value equal to 1 writes `v` directly. All other u16 values use the quantized branch, which first writes `v // 64`, and they write the same word again with one added when bit 5 of `v` is set and `v // 64 <= 1022`. This gives `min(1023, (v+32)//64)` over the stated u16 output value domain. The register r0 at return holds the final interpolated value before output quantization.

Twenty runs cross four curves and five modes. Curves include an ordinary ramp, a nonlinear curve with a top plateau, a maximum constant curve and densely repeated knots. The sample fixtures cover 96 positions per run, including knot boundaries, rounding edges and position 8191. Nonzero high halfwords in the position array distinguish the load width. Modes `0x100` and `0x101` distinguish halfword comparison from low-byte comparison. All 1,920 words, all 332 conditional rewrites, all 3,840 ordered knot reads and the untouched following word match. The replay runs the original interpolation and integer division without substitutes.

## Fixed-point state updates

Both use the full 32-bit current sample in r0, the state pointer in r1 and shifts d=r2 and s=r3. The signed domain interprets the sample as s32 and the unsigned domain as u32. Use a halfword-aligned signed state or word-aligned unsigned state, disjoint from the routine’s private stack. The contract covers both shifts independently from 0 through 8. Higher exponents are outside the verified contract. The recurrence uses

```
weighted_word = (current * 2**s + previous * (2**d - 1)) mod 2**32
```

The signed helper reads the previous value as a signed 16-bit halfword, treats the weighted word as signed 32-bit, arithmetically shifts it right by d, and stores its low halfword. It then sign-extends that stored halfword and arithmetically shifts right by s for the signed r0 return. Both arithmetic shifts round toward negative infinity for negative nonmultiples, so an arithmetic right shift of −3 by 1 yields −2. The unsigned helper reads a u32 previous value and shifts the weighted word logically right by d. It stores that entire u32 and returns the low 16 bits of the stored word after logical right shift by s. In both helpers, d=0 removes previous-state contribution. The signed and unsigned stores have different widths, and the unsigned return narrows after the final shift.

The 9,477 signed and 7,290 unsigned samples cover all 81 shift pairs. Each run checks one exact store, the return and the neighboring bytes. Input fixtures include signed 32-bit extrema and adjacent words, unsigned 32-bit extrema, negative signed state, wrap of the weighted word, and signed results that distinguish arithmetic shifts from truncation toward zero. There are 2,718 signed and 3,022 unsigned cases where the weighted mathematical integer differs from its interpreted 32-bit word, and 4,664 signed cases with a negative nonmultiple at one or both arithmetic shifts. This establishes the local recurrence and table math. The experiment does not derive the native sample source, every caller's shift selection, or physical output.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7 from the repository root with both companion scripts available. Replay needs only the supplied image and Unicorn. Keep Python assertions enabled.

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
python replay.py "$image" > receipt.json
python -m tools.research.avcam_indexer build "$image" --out artifacts/analysis/ec-forward-index
PYTHONPATH=. python membership.py "$image" artifacts/analysis/ec-forward-index/avcam_map.sqlite docs/avcam-map/setting-functions.jsonl
```

All start in Thumb state and return to a dedicated LR sentinel. The resampler permits up to 18,000 instructions per run, and each fixed-point update permits 128. Code, original data, fixtures and native destination writes are limited to declared ranges. No original page is guest-writable. The harness permits guest stack accesses only within 128 bytes below entry SP for resampling and 12 bytes below SP for either fixed-point update. The stack, mode, positions, knots and output do not alias. The verifier rejects optimized Python. Repeated final runs produced byte-identical receipts, SHA-256 `8a57843bc9b35be5f50c0f68dbbe8bbf8f06d3bf40adaeb36029e11e79209a69`.

### replay.py

```python
"""Replay native EC gamma resampling and fixed-point numerical updates."""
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
RET,STACK,A,B,DEST,MODE=(0x10000000+i*4096 for i in range(6))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=(),stack_bytes=None,expected_knot_reads=None):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]
    knot_reads=[]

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
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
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
        if STACK<=addr<addr+n<=STACK+4096:
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            if expected_knot_reads is not None and B<=addr<B+258:
                knot_reads.append((addr,n))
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
    if expected_knot_reads is not None:
        assert knot_reads==expected_knot_reads
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch]


RESAMPLE = 0x63dbbb88
SIGNED = 0x63dbbc16
UNSIGNED = 0x63dbbc3a


def s32(value):
    return (value + 2**31) % 2**32 - 2**31


def s16(value):
    return (value + 2**15) % 2**16 - 2**15


def points():
    # Ninety-six codes with low-bit edges around several knot boundaries.
    return [min(8191, knot*64 + fraction) for knot, fraction in
            product((0,1,2,7,11,16,20,38,49,61,72,91,105,119,126,127),
                    (0,1,15,31,32,63))]


def resampling():
    curves = ([511*i for i in range(129)],
              [min(65535,i*i*5) for i in range(129)],
              [65535]*129,
              [2048+i//5 for i in range(129)])
    outputs = 0
    extra_writes = 0
    knot_reads = 0
    for mode, curve in product((0,1,2,0x100,0x101), curves):
        positions = points()
        expected_reads = []
        raw = []
        expected = []
        for code in positions:
            assert 0 <= code <= 8191
            knot, fraction = divmod(code,64)
            expected_reads.extend(((B+2*knot,2),(B+2*(knot+1),2)))
            v = (curve[knot]*(64-fraction)+curve[knot+1]*fraction+32)//64
            raw.append(v)
            expected.append(v if mode==1 else min(1023,(v+32)//64))
        expected_writes = []
        for i,v in enumerate(raw):
            coarse = v if mode==1 else v//64
            expected_writes.append((DEST+4*i,4,coarse))
            if coarse!=expected[i]:
                expected_writes.append((DEST+4*i,4,expected[i]))
                extra_writes += 1
        value,w,calls,_,(out,)=replay(
            RESAMPLE,{0:MODE,1:DEST,2:A,3:B},
            ((0x63dbbb5c,0x63dbbbde),(0x635d9b28,0x635da034)),
            readonly=((A,A+384),(B,B+258),(MODE,MODE+2)),scratch=((DEST,DEST+388),),
            staged=((MODE,pack("<H",mode)),(A,pack("<96I",*(0xa5790000|n for n in positions))),
                    (B,pack("<129H",*curve)),(DEST,b"\xa5"*388)),
            limit=18000,calls=(0x63dbbb5c,),stack_bytes=128,
            expected_knot_reads=expected_reads)
        assert out==pack("<96I",*expected)+b"\xa5"*4
        assert w==expected_writes and len(calls)==96
        assert value==raw[-1]
        outputs += len(positions)
        knot_reads += len(expected_reads)
    return {"calls":20,"output_words":outputs,"rounding_stores":extra_writes,"ordered_knot_reads":knot_reads}


def updates(entry):
    signed = entry == SIGNED
    samples = (-2**31,-2**31+1,-32769,-132,-19,-1,0,1,19,132,32768,2**31-2,2**31-1) if signed else (
        0,1,7,31,716,2047,65535,2**31,2**32-2,2**32-1)
    states = (-32768,-31212,-2017,-17,-1,0,1,2027,32767) if signed else (
        0,1,7,31,716,2047,65535,0x7fffffed,2**32-1)
    size = 2 if signed else 4
    fmt = "<H" if signed else "<I"
    code_end = 0x63dbbc3a if signed else 0x63dbbc58
    checked = 0
    wrap = 0
    negative_floor = 0
    for current, initial, decay, scale in product(samples,states,range(9),range(9)):
        # Recurrence in mathematical precision, then explicit machine-width narrowing.
        weighted = (current * (2**scale) + initial*(2**decay-1))
        word = s32(weighted) if signed else weighted % 2**32
        wrap += word != weighted
        divided = word // 2**decay
        next_value = s16(divided) if signed else divided
        negative_floor += (word < 0 and word % 2**decay != 0) or (
            next_value < 0 and next_value % 2**scale != 0)
        returned = (next_value // 2**scale) % (2**32 if signed else 2**16)
        raw_value = next_value % (2**(8*size))
        r0,w,_,_,(out,)=replay(
            entry,{0:current,1:DEST,2:decay,3:scale},((entry,code_end),),
            scratch=((DEST,DEST+8),),
            staged=((DEST,pack(fmt,initial % (2**(8*size)))+b"\xa5"*(8-size)),),stack_bytes=12)
        assert r0==returned and w==[(DEST,size,raw_value)]
        assert out==pack(fmt,raw_value)+b"\xa5"*(8-size)
        checked += 1
    assert wrap > 0 and (negative_floor > 0) == signed
    return {"cases":checked,"weighted_word_wrap":wrap,"negative_floor_cases":negative_floor}


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"resampling":resampling(),
                      "signed_updates":updates(SIGNED),"unsigned_updates":updates(UNSIGNED)},indent=2))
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

entries = {0x63dbbb88: 86, 0x63dbbc16: 36, 0x63dbbc3a: 116}
calls = {
    0x63ba924c: 0x63dbbb88, 0x63dbbbae: 0x63dbbb5c,
    0x63baa374: 0x63dbbc16, 0x63baa656: 0x63dbbc16,
    0x63baa06a: 0x63dbbc3a, 0x63baa102: 0x63dbbc3a, 0x63baa560: 0x63dbbc3a,
    0x63baa9a4: 0x63dbbc3a, 0x63baaab0: 0x63dbbc3a,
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
assert db.execute("SELECT va FROM function WHERE va=0x63dbbb5c").fetchone() is None
for ledger in sys.argv[3:]:
    content = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in content and str(va) not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```
