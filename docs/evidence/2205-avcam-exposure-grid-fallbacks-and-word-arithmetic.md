# E2205 — Exposure grid fallbacks and word arithmetic

The stock ILCE-6400 v2.00 EC capture and grid callers reach four S9R numerical routines. Earlier evidence gave each a DECOMPILED grade for positive denominators or positive total weight. The new replay covers their original fallback branches and distinguishes the signedness of intermediate words. It promotes these same four entries to SPEC_READY for their local arithmetic. The inputs are prepared numbers and two private arrays. Physical exposure values and the distribution of live calibration inputs remain open. [Capture and quotient evidence](2168-avcam-capture-coefficient-scaling-and-ordered-interpolation.md) and [weighted-grid evidence](2172-avcam-ec-grid-decoding-and-weighted-exposure-coefficients.md)

| Original entry | Indexed bytes | Local calculation | Native test cases |
| --- | ---: | --- | ---: |
| `0x63db54fe` | 22 | Biased byte quotient | 468 |
| `0x63dbaaba` | 62 | Unsigned capture quotient | 169 |
| `0x63dbfbb6` | 70 | Mean of 63 exposure cells | 201 |
| `0x63dbfb8a` | 44 | Weighted exposure blend | 588 |

The byte quotient returns zero immediately when the divisor d is zero. Otherwise its bias is the **logical** right shift of the divisor word by one. It adds this to the low word of x times scale, then passes the sum and d to the original signed divider. Its result is the low byte of the quotient truncated toward zero for representable signed quotients. The observed return instructions differ between zero and nonzero divisors. The unsigned capture quotient instead preserves the original numerator when d is zero and otherwise returns the unsigned quotient. These two entries receive separate credit. The similar unsigned wrapper used by the mean already has a grade in E1944.

The mean always reads the 63 cell words and their 63 weight bytes in alternating order. The numerator is the low word of the dot product and the denominator is the sum of weights. A positive total gives unsigned division. All-zero weights make both inputs to the finishing helper zero. It returns zero without calling the divider. Each cell was also tested as the only nonzero-weight position.

The blend's zero-denominator branch returns its input pair a, b still in r0, r1. For d greater than zero, let w be the smaller of the supplied unsigned weight and d. The subtraction d−w is sign-extended before its multiplication by a, while w and b enter the other multiply as unsigned. The native wide divider therefore receives the low 64 bits of `s32(d−w)*a + w*b`. It divides that unsigned numerator by d and returns both quotient words. With a=1, b=17, w=0 and d=2³¹, the stock result is 8,589,934,591. This direct width check distinguishes the actual arithmetic from extending both weights as unsigned. The stock caller's use of such large weights is unverified.

## Reproduction

Run the two scripts below from the repository root, with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 distribution. Both original ILCE-6400 v2.00 extractions must contain the 16,674,456-byte packaged image at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Membership checks the corrected 58,144-entry index, eight original call sites and previous grades.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 75337506 2b3d922a
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 75337506 2b3d922a
```

Each extraction reproduced 1,426 complete native returns. These include 36 zero divisors in the byte quotient, 13 in the unsigned quotient, 3 all-zero weight arrays and 30 zero denominators in the blend. Forty-eight blend cases exercised a remaining weight with its sign bit set. Every test checked the return, callee-saved registers, stack restoration and native divider arguments. Repeating the same cases without memory callbacks gave identical results. Both receipt files have SHA-256 `5d1c41bfe6f136dfae74677f8248a1982933b2863c02228d5df8a75735a576e3`.

### verify.py

```python
"""Replay four stock EC calculations with private numeric records."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BYTE, RATIO, MEAN, BLEND = 0x63db54fe, 0x63dbaaba, 0x63dbfbb6, 0x63dbfb8a
SDIV, UDIV, WIDE, FINISH = 0x635d9da0, 0x635d9b28, 0x63ac4100, 0x63db832e
MASK = (1 << 32) - 1
STACK, CELLS, WEIGHTS, RETURN = [0x20000000 + 4096 * i for i in range(4)]
SP = STACK + 2048
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = {
    BYTE: ((BYTE,0x63db5514),(SDIV,0x635da034)),
    RATIO: ((RATIO,0x63dbaaca),(UDIV,0x635d9da0)),
    MEAN: ((MEAN,0x63dbfbfc),(FINISH,0x63db833e),(UDIV,0x635d9da0)),
    BLEND: ((BLEND,0x63dbfbb6),(WIDE,0x63ac412c),(0x63ac4160,0x63ac4194),
            (0x63ac4510,0x63ac45cc),(0x63ac45f6,0x63ac4686),
            (0x63ac478e,0x63ac4816),(0x63ac4822,0x63ac4834),(UDIV,0x635d9da0)),
}


def signed(word):
    return (word & 0x7fffffff) - (word & 0x80000000)


def oracle(entry, case):
    if entry == BYTE:
        x, d, scale = case
        if not d:
            return (0,), [], 0x63db5512
        dividend = (x * scale + (d >> 1)) & MASK
        n, denom = signed(dividend), signed(d)
        q = abs(n) // abs(denom)
        if (n < 0) != (denom < 0):
            q = -q
        return (q & 255,), [(SDIV, (dividend,d))], 0x63db550e
    if entry == RATIO:
        x, d = case
        return (x // d if d else x,), ([(UDIV,(x,d))] if d else []), 0x63dbaac8
    if entry == MEAN:
        values, weights = case
        n = sum(x * w for x,w in zip(values,weights,strict=True)) & MASK
        d = sum(weights)
        children = [(FINISH,(n,d))]
        if d:
            children.append((UDIV,(n,d)))
        return (n // d if d else n,), children, 0x63db833c
    a, b, w, d = case
    if d == 0:
        return (a,b), [], 0x63dbfbb4
    w = min(w,d)
    n = (signed(d-w) * a + w * b) % (1 << 64)
    quotient = n // d
    return (quotient & MASK, quotient >> 32), [(WIDE,(n & MASK,n >> 32,d,0))], 0x63dbfbb4


def samples(entry):
    words = (0,1,2,31,255,32768,65535,0x40000001,0x7fffffff,0x80000000,0x80000001,MASK-1,MASK)
    if entry == BYTE:
        yield from product((0,1,127,255,32767,65535),words,(0,1,255,65535,0x40000001,MASK))
    elif entry == RATIO:
        yield from product(words,repeat=2)
    elif entry == MEAN:
        values = [tuple((3*i + 17) & MASK for i in range(63)), (MASK,)*63,
                  tuple((i*0xff102031) & MASK for i in range(63))]
        for cells in values:
            for weights in [(0,)*63,(1,)*63,(255,)*63,tuple(i%8 for i in range(63))]:
                yield cells, weights
            for k in range(63):
                yield cells, tuple(251 if i==k else 0 for i in range(63))
    else:
        pairs = ((0,0),(1,17),(4095,1),(65535,65534),(0x80000001,0xfffffffe),(MASK,MASK))
        for (a,b),d in product(pairs,words):
            for w in sorted({0,1, d//2, max(0,d-1),d,min(MASK,d+1),0x7fffffff,0x80000000,MASK}):
                yield a,b,w,d


def stock(file):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    image = Path(file).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    return image


def study(image, entry, trace_memory):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges = CODE[entry]
    for page in sorted({p for lo,hi in ranges for p in range(lo & ~4095,hi,4096)}):
        vm.mem_map(page,4096,u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ | u.UC_PROT_WRITE)
    if entry==MEAN:
        for page in (CELLS,WEIGHTS):
            vm.mem_map(page,4096,u.UC_PROT_READ)
    children, reads, last = [], [], []
    endpoints = {BYTE:{SDIV:2},RATIO:{UDIV:2},MEAN:{FINISH:2,UDIV:2},BLEND:{WIDE:4}}[entry]

    def instruction(cpu,pc,size,_):
        assert any(lo<=pc and pc+size<=hi for lo,hi in ranges),(hex(entry),hex(pc))
        last[:] = [pc]
        if pc in endpoints:
            children.append((pc,tuple(cpu.reg_read(reg) for reg in REG[:endpoints[pc]])))

    def memory(cpu,kind,address,size,value,_):
        if SP-160<=address and address+size<=SP:
            return
        assert entry==MEAN and kind==u.UC_MEM_READ,(hex(address),kind)
        reads.append((address,size))

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    if trace_memory:
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE,memory)
    counts = Counter()
    digest = sha256()
    for case in samples(entry):
        expected, edges, end = oracle(entry,case)
        if entry==MEAN:
            vals, weights = case
            vm.mem_write(CELLS,pack("<63I",*vals))
            vm.mem_write(WEIGHTS,bytes(weights))
            args = (CELLS,WEIGHTS)
            counts["zero_weight_sum"] += not any(weights)
        else:
            args = case
            d = case[3] if entry==BLEND else case[1]
            counts["zero_denominator"] += not d
            if entry==BLEND:
                counts["signed_remaining_weight"] += d-min(case[2],d) >= 1 << 31
            if entry==BYTE:
                counts["signed_negative_divisor"] += signed(d)<0
        seeded = [*args,*[0x59cd0000+i for i in range(len(args),13)]]
        for reg,value in zip(REG,seeded,strict=True):
            vm.reg_write(reg,value)
        vm.mem_write(SP-192,b'\x71'*224)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        children.clear()
        reads.clear()
        last.clear()
        vm.emu_start(entry|1,RETURN,count=5000)
        got = tuple(vm.reg_read(reg) for reg in REG[:len(expected)])
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and last==[end]
        assert got==expected and children==edges,(hex(entry),case,got,expected,children,edges)
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and [vm.reg_read(r) for r in REG[4:12]]==seeded[4:12]
        assert vm.mem_read(SP-192,32)==vm.mem_read(SP,32)==b'\x71'*32
        if trace_memory and entry==MEAN:
            assert reads==[item for i in range(63) for item in ((CELLS+4*i,4),(WEIGHTS+i,1))]
        counts["returns"] += 1
        digest.update(json.dumps((case,got,children),separators=(",",":")).encode())
    return dict(counts),digest.hexdigest()


if __name__=="__main__":
    image = stock(sys.argv[1])
    receipts = {}
    for entry in CODE:
        result = study(image,entry,True)
        assert result==study(image,entry,False)
        receipts[hex(entry)] = result
    print(json.dumps({"image_sha256":SHA,"entries":receipts},indent=2))
```

### membership.py

```python
"""Attribute the four EC calculations to their original callers and prior grades."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, BYTE, RATIO, MEAN, BLEND, SDIV, WIDE, SHA, stock

EC = 0x63b914e4
GRID = 0x63bc7cf4
SCALE_DOC = "docs/evidence/2168-avcam-capture-coefficient-scaling-and-ordered-interpolation.md"
GRID_DOC = "docs/evidence/2172-avcam-ec-grid-decoding-and-weighted-exposure-coefficients.md"
CALLER_DOC = "docs/evidence/2176-avcam-exposure-grid-spread-and-retained-state-updates.md"
ROWS = {
    BYTE:(22,EC,(0x63b93da2,),SCALE_DOC), RATIO:(62,EC,(0x63b932ca,),SCALE_DOC),
    MEAN:(70,GRID,(0x63bc7d8e,0x63bc7dbe),GRID_DOC),
    BLEND:(44,GRID,(0x63bc7dea,0x63bc7f5c,0x63bc7faa,0x63bc8052),GRID_DOC),
}


def check(file,index,refs):
    image = stock(file)
    decoder = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        item, = decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return item.mnemonic,item.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig = avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,owner,sites,_) in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (va,)).fetchall()==[(site,owner,"bl") for site in sites]
            assert all(op(site)==("bl",f"#{va:#x}") for site in sites)
    assert op(0x63db5500)==("cbz","r1, #0x63db5510") and op(0x63db5508)==("bl",f"#{SDIV:#x}")
    assert op(0x63dbaabe)==("cbz","r1, #0x63dbaac6")
    assert op(0x63dbfb8c)==("cbz","r3, #0x63dbfbb4")
    assert op(0x63dbfb96)==("asrs","r7, r4, #0x1f") and op(0x63dbfbb0)==("bl",f"#{WIDE:#x}")
    assert op(0x63dbfbf8)==("b.w","#0x63db832e")
    def git(*args):
        return subprocess.check_output(["git",*args],text=True)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(row)["va"]),0) not in ROWS for row in rows)
        files=set(git("ls-tree","-r","--name-only",ref,"docs/evidence").splitlines())
        for va,(_,_,_,doc) in ROWS.items():
            expected={doc} if doc in files else set()
            if va==BYTE and CALLER_DOC in files:
                expected.add(CALLER_DOC)
            proc=subprocess.run(["git","grep","-ilE",f"(^|[^0-9a-f])(0x)?{va:x}([^0-9a-f]|$)",ref,"--",
                                 "docs/evidence","docs/avcam-map/shards","docs/map/sources"],
                                capture_output=True,text=True)
            assert proc.returncode in (0,1) and not proc.stderr
            assert {l.split(":",1)[1] for l in proc.stdout.splitlines()}==expected
            if doc in files:
                assert any(line.startswith(f"| `{va:#x}` |") and "DECOMPILED" in line
                           for line in git("show",f"{ref}:{doc}").splitlines())
    print("Confirmed four S9R rows, eight original BL sites and their prior evidence.")


if __name__=="__main__":
    check(sys.argv[1],sys.argv[2],sys.argv[3:])
```
