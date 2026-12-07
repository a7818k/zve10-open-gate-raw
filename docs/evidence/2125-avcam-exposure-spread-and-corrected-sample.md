# E2125 — Photographic coefficient spread and corrected sample

The corrected index assigns one 1,124-byte S9R prologue to `0x63b47cb0`. E2123's coefficient classifier at `0x63b48114` calls it directly at `0x63b48174` when the outer selector is `0x14`, `0x24`, `0x34` or `0x44`. The callee itself loads a separate unsigned halfword selector from input-record +0x690. This replay enters the original callee directly, sets its selector to 1 and observes the original return. The four call sites from this callee to E2104's correction routine are independently checked. Neither the E2123 caller nor any child receives new credit.

For selection 1, the original uses row 0 at `0x643d2f84`. The selected row is zero in the stock file. The fixture stages its words and the referenced numerical fields at the original addresses while keeping all pointer slots and instructions unchanged. Source word offsets +0x10, +0x1c and +0x28 supply the three levels. The code computes their stock fixed-point log values, adds the two-reference log difference and subtracts the log of row word +4. It subtracts the smallest of those signed results from the largest, shifts the word right arithmetically by eight, and compares the signed low halfword to the signed limit at input +0x698. Exceeding the limit writes status 1. Passing, including equality, writes status 0.

The code also reduces the sum of the three source levels modulo 2³², divides it by three as an unsigned word, and applies the same log and reference adjustment to that average. It stores the adjusted value shifted right by eight as a halfword at destination +0x70. The original E2104 child takes the signed sample behind pointer slot `0x64562d1c` and the full adjusted logarithm. Its negative-difference and unity branches write status 6 and preserve the sample. In the admitted positive-gain cases its correction changes the signed sample according to the independent fixed-point and quotient oracle. The parent writes the corrected halfword at destination +0x62, copies the original sample to +0x60 and publishes +0x68 only on successful return 1. Threshold rejection or child fallback returns 255. Four reference words, four halfwords, and one final word are also transferred from the numerical record. The replay checks their exact offsets and write order.

The two stock extractions agree on 648 complete native calls each, including 216 above-limit comparisons, 216 returns of 1 and 432 returns of 255. Fixtures cover equal and one-unit-sided thresholds, zero levels, unsigned sum wrap, sufficient and rejected spread, negative child difference, unity and two non-unity gain differences. The replay compares intermediate original helper arguments, actual table read addresses, all non-stack writes and private-page canaries with a separate numerical model. It checks the native epilogue, stack pointer and callee-saved registers. The selected row and reference fields are prepared numerical data. Their live producers, physical units and the other selector paths are outside this record. The single proposal is **UNMAPPED → DECOMPILED** on both tested baselines.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7 from the repository root. Save the Python fences in `PACKET`. Supply two independent extractions of the stock ILCE-6400 v2.00 ORIL file and its corrected SQLite index. Both scripts check the image identity. Membership defaults to merged `ffd8e757`. The optional integration revision `8e932fc4` passed the same checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_REEXTRACTED_IMAGE" "$AVCAM_INDEX"
```

The matching receipts have SHA-256 `198235f09c762fbf13213839ce9c7fb0020bf9d2a61ba06f8d91872bc80e7bf9`.

### verify.py

```python
"""Replay one original photographic coefficient reduction and fallback path."""
from hashlib import sha256
from itertools import product
import json
from math import log2
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, ENTRY = 0x635c6000, 0x63b47cb0
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CODE = ((ENTRY, 0x63b47d7a), (0x63b47d7e, 0x63b47e1e),
        (0x63b47f40, 0x63b47f46), (0x63b480c8, 0x63b480d0),
        (0x63b47c58, 0x63b47ca0), (0x63b4d4c0,0x63b4d4e2), (0x63db5472,0x63db54a4),
        (0x63db490a,0x63db491a), (0x635d9da0,0x635da022), (0x63b4d460, 0x63b4d492), (0x635d9b28, 0x635d9d7a))
SLOTS = {0x645aa31c: 0x64331b10, 0x64562d18: 0x64332504, 0x64562d1c: 0x64331b6c}
REF, OUT, INPUT = SLOTS.values()
ROWS, TABLE, EXP = 0x643d2f84, 0x63e6a074, 0x63e69c38
ARITY = {0x63b4d460:1, 0x635d9b28:2, 0x63b47c58:3, 0x63b4d4c0:1,
         0x63db5472:3, 0x63db490a:2, 0x635d9da0:2}
OBJ, STACK, RET = 0x1d000000, 0x1d001000, 0x1d002000
SP = STACK + 0x800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
MASK = (1 << 32) - 1


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    return image


def signed(word, bits):
    sign = 1 << (bits - 1)
    return ((word + sign) % (2 * sign)) - sign


def log_model(word):
    exponent = max(0, word.bit_length() - 1)
    if not word:
        return 0, 0
    fraction = word * 1024 // (1 << exponent) - 1024
    cell = (fraction + 1) // 2
    if cell == 512:
        return (exponent + 1) << 16, cell
    return (exponent << 16) + round(65536 * log2(1 + cell / 512)), cell


def case(image, levels, refs, limit, sample, preserved):
    obj = bytearray(b"\xa5" * 4096)
    pack_into("<H", obj, 0x690, 1)
    pack_into("<h", obj, 0x698, limit)
    rows = bytearray(b"\x67" * 4096)
    pack_into("<12I", rows, ROWS & 4095, 0, levels[0], 0, 0, levels[1], 0,
              0, levels[2], 0, 0, levels[3], 0)
    ref = bytearray(b"\x76" * 4096)
    r_off = REF & 4095
    pack_into("<4I4HI", ref, r_off+0x40, *refs, *preserved)
    pack_into("<h", ref, INPUT & 4095, sample)
    out = bytearray(b"\x92" * 4096)
    total = sum(levels[1:]) & MASK
    log_operands = [levels[0], refs[2], refs[3], *levels[1:], total//3]
    logs = [log_model(word)[0] for word in log_operands]
    common = logs[1]-logs[2]-logs[0]
    deltas = [signed(common+value,32) for value in logs[3:6]]
    spread = signed(signed(max(deltas)-min(deltas),32) >> 8,16)
    average = signed(common+logs[6],32)
    difference = signed(refs[0]-average,32)
    status = int(spread>limit)
    factor_cell = None
    child_status = None
    corrected = sample
    child_calls = []
    if difference < 0:
        child_status = 6
    else:
        factor_cell = (difference >> 7) & 511
        fraction = round(65536 * (2**(factor_cell / 512) - 1))
        exponent = difference >> 16
        assert 0 <= exponent <= 3
        factor = (65536+fraction) << exponent
        child_calls = [(0x63b4d4c0,difference),(0x63db5472,refs[1],factor,16)]
        if factor == 65536:
            child_status = 6
        else:
            integral, frac = divmod(factor,65536)
            coefficient = signed(refs[1],32)
            scaled = integral * coefficient + sum(coefficient//(1 << (16-i))
                                                  for i in range(16) if (frac>>i)&1)
            numerator = signed(0x0f4600f0-1000*scaled,32)
            divisor = factor-65536
            quotient = (-1 if numerator<0 else 1)*(abs(numerator)//divisor)
            corrected = signed(sample-quotient,16)
            child_calls += [(0x63db490a,numerator&MASK,divisor),(0x635d9da0,numerator&MASK,divisor)]
    result = 255 if status or child_status is not None else 1
    calls = [(0x63b4d460,word) for word in log_operands[:-1]]
    calls += [(0x635d9b28,total,3),(0x63b4d460,total//3),
              (0x63b47c58,sample & MASK,average & MASK,OBJ+0x6a4), *child_calls]
    def out_at(offset,width,value):
        return OUT+offset,width,value % (1 << (width*8))
    writes = [(OBJ+0x6a4,2,status),out_at(0x70,2,average>>8)]
    if child_status is not None:
        writes.append((OBJ+0x6a4,2,child_status))
    writes += [out_at(0x80+4*i,4,word) for i,word in enumerate(refs)]
    writes.append(out_at(0x62,2,corrected))
    if result == 1:
        writes.append(out_at(0x68,2,corrected))
    writes += [out_at(0x92,2,preserved[1]),out_at(0x60,2,sample),
               out_at(0x90,2,preserved[0]),out_at(0x96,2,preserved[3]),
               out_at(0x94,2,preserved[2]),out_at(0x98,4,preserved[4])]
    original = (*CODE,(0x63b47d7a,0x63b47d7e),(0x63b480d4,0x63b480f0),
                (0x63b47ca0,0x63b47cb0),(0x63b4d494,0x63b4d49c),(0x63b4d4e4,0x63b4d4e8),
                (EXP,EXP+1024),
                *((a,a+4) for a in SLOTS),(TABLE,TABLE+1024))
    private = tuple((a,a+n) for a,n in (
        (OBJ+0x690,2),(OBJ+0x698,2),(OBJ+0x6a4,2),(REF+0x40,28),
        (INPUT,2),(ROWS,48)))
    uc = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {p for a,b in original for p in range(a & ~4095, (b+4095) & ~4095,4096)}
    for p in sorted(pages):
        uc.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        uc.mem_write(p,image[p-BASE:p-BASE+4096])
    records = ((OBJ,obj,3),(ROWS,rows,1),(REF,ref,1),(OUT,out,3))
    for a, data, perm in (*records, (STACK,b"\xcd"*4096,3),(RET,bytes(4096),5)):
        p = a & ~4095
        uc.mem_map(p,len(data),perm)
        uc.mem_write(p,bytes(data))
    for i, r in enumerate(REG):
        uc.reg_write(r, (OBJ,0)[i] if i < 2 else 0xb9270000+i)
    uc.reg_write(arm.UC_ARM_REG_SP,SP)
    uc.reg_write(arm.UC_ARM_REG_LR,RET|1)
    seen, reads, entered = [], [], []

    def code(_, pc, size, __):
        assert any(a <= pc < pc+size <= b for a,b in CODE), hex(pc)
        if pc in ARITY:
            entered.append((pc,*(uc.reg_read(r) for r in REG[:ARITY[pc]])))

    def access(_, kind, a, n, v, __):
        if SP-160 <= a < a+n <= SP:
            return
        if kind==u.UC_MEM_WRITE:
            seen.append((a,n,v & ((1 << (8*n))-1)))
            assert seen[-1:] == writes[len(seen)-1:len(seen)], (levels,limit,seen[-1:],writes)
        else:
            assert any(lo <= a < a+n <= hi for lo,hi in (*original,*private)), (hex(a),n)
            reads.append((a,n))

    uc.hook_add(u.UC_HOOK_CODE,code)
    uc.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    uc.emu_start(ENTRY|1,RET,count=3000)
    assert uc.reg_read(arm.UC_ARM_REG_PC)==RET and uc.reg_read(arm.UC_ARM_REG_SP)==SP
    assert uc.reg_read(REG[0])==result and seen==writes and entered==calls
    assert [uc.reg_read(r) for r in REG[4:12]] == [0xb9270000+i for i in range(4,12)]
    assert [(a,n) for a,n in reads if TABLE<=a<TABLE+1024] == [
        (TABLE+2*i,2) for _,i in map(log_model,log_operands) if i<512]
    assert [(a,n) for a,n in reads if EXP<=a<EXP+1024] == ([] if factor_cell is None else [(EXP+2*factor_cell,2)])
    for a,n,v in writes:
        data,offset = (obj,a-OBJ) if a>=OBJ and a<OBJ+4096 else (out,a-(OUT&~4095))
        data[offset:offset+n]=v.to_bytes(n,"little")
    for a,data,_ in records:
        assert uc.mem_read(a&~4095,len(data))==data
    assert uc.mem_read(STACK,0x800-160)==b"\xcd"*(0x800-160)
    assert uc.mem_read(SP,0x800)==b"\xcd"*0x800
    return [levels,refs,limit,sample,result,reads,writes,entered]


def verify(image):
    for addr,target in SLOTS.items():
        assert unpack_from("<I",image,addr-BASE)==(target,)
    assert unpack_from("<512H",image,TABLE-BASE)==tuple(round(65536*log2(1+i/512)) for i in range(512))
    assert image[ROWS-BASE:ROWS-BASE+48] == bytes(48)
    rows = ((100,100,200,300),(0,0,0,0),(1023,8191,2,4),(4,0xffffffff,8,1029),
            (990,200,200,200),(990,200,201,202))
    inputs = []
    for levels,(a,b),sample,displacement,gain_delta in product(rows,((1,1),(320,12),(0,4095)),
                                                      (-128,0,1027),(-1,0,1),(-183,0,0x2801,0x10000)):
        logs = [log_model(w)[0] for w in (levels[0],a,b,*levels[1:],(sum(levels[1:])&MASK)//3)]
        common = logs[1]-logs[2]-logs[0]
        ds = [signed(common+v,32) for v in logs[3:6]]
        spread = signed((max(ds)-min(ds))>>8,16)
        refs = ((common+logs[6]+gain_delta) & MASK, 0x00011384, a, b)
        inputs.append(case(image,levels,refs,spread+displacement,sample,
                           (0x92fd,0xce83,0x1852,0x9375,0x273167fd)))
    return {"image_sha256":SHA,"entry":hex(ENTRY),"native_returns":len(inputs),
            "spread_rejections":sum(r[6][0][2]==1 for r in inputs),
            "returns_by_value":{v:sum(r[4]==v for r in inputs) for v in (1,255)},
            "transcript_sha256":sha256(json.dumps(inputs,separators=(",",":")).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify stock provenance and exact S9R membership without changing Git state."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, SHA, stock

INCOMING = ((0x63b48174,0x63b48114),)


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def instruction(address,mnemonic,operands):
        item,=cs.disasm(image[address-BASE:address-BASE+4],address,count=1)
        assert (item.mnemonic,item.op_str)==(mnemonic,operands)

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (1124,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                          (ENTRY,)).fetchall()==[(site,parent,"bl") for site,parent in INCOMING]
    for site,_ in INCOMING:
        instruction(site,"bl",f"#{ENTRY:#x}")
    for address,mnemonic,operands in (
        (0x63b47cb6,"ldrh.w","r7, [r0, #0x690]"),
        *((site,"bl","#0x63b47c58") for site in (0x63b47db6,0x63b47e78,0x63b47e9e,0x63b47f16)),
    ):
        instruction(address,mnemonic,operands)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va)!=ENTRY
        found=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs"],
                             text=True,capture_output=True)
        assert found.returncode in (0,1),(ref,found.stderr)
        mentions = {line.split(":",1)[1] for line in found.stdout.splitlines()}
        allowed = ("2104-avcam-table-driven-photographic-coefficient-correction.md",
                   "2123-avcam-photographic-coefficient-difference-classification.md")
        assert mentions <= {f"docs/evidence/{name}" for name in allowed}, (ref,mentions)
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "entry":hex(ENTRY),"index_size":1124,"previous_grades":dict.fromkeys(refs,"UNMAPPED")}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["ffd8e757"]),indent=2))
```
