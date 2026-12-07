# E2616 — Signed 64-bit integer conversion to binary64

The signed 64-bit entry at 0x63ac3408 returns its input converted to binary64 in r0:r1, low word first. The result rounds to nearest with ties to even. Zero returns positive zero. The only indexed caller loads a signed word pair from its input record at 0x635d17ba. A zero pair branches to 0x635d17f6. A nonzero pair reaches BL 0x635d17c4 and returns to 0x635d17c8. The replay starts with a prepared record and stops before the downstream floating-point calculation. The caller's upstream producer and its photographic role remain unidentified.

## Numerical contract

The native nonzero path saves the sign, takes the unsigned magnitude across both words and enters the normalizer at 0x63ac31e6. An input of −2^63 yields magnitude 2^63. Inputs with 55–57, 58–60, 61–63 and 64 magnitude bits first shift right by 3, 6, 9 and 10 respectively. The low word shifted into ip retains the discarded fraction, and r4 accounts for the shift. Smaller magnitudes enter with a zero fraction. The shared suffix normalizes to 53 bits. At 0x63ac320c the fraction above one half supplies carry. An exact half obtains carry from the retained low bit at 0x63ac3212. The additions at 0x63ac3216 and 0x63ac321a propagate rounding into the encoded exponent if the significand overflows. Every nonzero signed result has an unbiased exponent from 0 through 63, so the normal return suffices. The unsigned control also exercises rounding to 2^64.

The independent oracle uses the absolute integer's bit length, divides by a power of two, compares twice the remainder to that divisor, and packs the sign, adjusted exponent and fraction. On each stock extract, 3,530 inputs ran at the signed entry, the neighboring unsigned entry and the original signed caller window, with a matching hook-free run for each. The observed paths cover all 28 signed instruction starts from 0x63ac3408 through the final branch at 0x63ac3460 and 54 shared suffix starts. The prepared caller's advancing record pointer, the preserved registers, SP, input word pair, stack guards and continuation were checked. The contract covers returned bits.

## Grade ownership

[E6012](6012-avcam-9r-s4-band-unmapped-sweep-and-upgrades.md) records [0x63ac3410, 0x63ac3464) as DECOMPILED. The native signed zero-test prefix [0x63ac3408, 0x63ac3410) occupies the end of the already credited unsigned row starting at 0x63ac3400. The unsigned entry at 0x63ac33f8 starts in its preceding fixed row and branches to 0x63ac341e. The shared normalizer at 0x63ac31e6 lies inside the existing [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) addition row 0x63ac3100. [E2615](2615-avcam-binary64-addition-subtraction-and-stock-rounding.md) covers the separate add/sub result. The three pinned trees 3f861ca7, 72a561c6 and d55b916f assign one existing DECOMPILED key to the signed converter. Its 84-byte index span includes the alignment NOP at 0x63ac3462. Only 0x63ac3410 advances to SPEC_READY.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in int64_conversion; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `int64_conversion.py` | `ca8313256ade3b9c56cc75fe54bb0d5764274787b21d1c47eda08c804ea4f462` |

## int64_conversion.py

```python
"""Check the returned binary64 encoding of the stock 64-bit integer conversions."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from random import Random
import json
import sqlite3
import struct
import sys
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
SIGNED, UNSIGNED = 0x63ac3408, 0x63ac33f8
CALL, ZERO_NEXT, RETURN = 0x635d17ba, 0x635d17f6, 0x635d17c8
STACK, RECORD, STOP = 0x15000000, 0x16000000, 0x17000000
SP = STACK + 2048
MASK = (1 << 64) - 1
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def binary64(n):
    if n == 0:
        return 0
    m = abs(n)
    exponent = m.bit_length() - 1
    shift = exponent - 52
    if shift > 0:
        significand, remainder = divmod(m, 1 << shift)
        twice = 2 * remainder
        if twice > 1 << shift or twice == 1 << shift and significand % 2:
            significand += 1
        if significand == 1 << 53:
            significand >>= 1
            exponent += 1
    else:
        significand = m << -shift
    return (int(n < 0) << 63) | ((exponent + 1023) << 52) | (significand - (1 << 52))


def values():
    words = {0, 1, MASK, 1 << 63, (1 << 63)-1}
    for power in range(64):
        for off in (-2,-1,0,1,2):
            v = (1 << power) + off
            if 0 <= v <= MASK:
                words.update((v, (-v) & MASK))
    for power in range(53,64):
        step = 1 << (power-52)
        for k in (0,1,2,3,7,0x76543,(1 << 52)-2,(1 << 52)-1):
            for r in (0,1,step//2-1,step//2,step//2+1,step-1):
                v = (1 << power) + k*step + r
                if v <= MASK:
                    words.update((v, (-v) & MASK))
    rng = Random(2616)
    words.update(rng.getrandbits(64) for _ in range(2048))
    return sorted(words)


def run(image, start, observed, words):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in (SIGNED & ~4095, CALL & ~4095):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RECORD,4096,u.UC_PROT_READ)
    vm.mem_write(STACK,b"\x96"*4096)
    edges = Counter()
    saved = [0x26160000+i for i in range(13)]
    if start == CALL:
        saved[5] = RECORD + 80
    def trace(cpu, pc, size, unused):
        nonlocal prev
        assert (0x63ac31e6 <= pc < 0x63ac3290 or UNSIGNED <= pc < 0x63ac3462 or
                CALL <= pc < RETURN), hex(pc)
        edges[prev,pc] += 1
        prev=pc
        if pc == SIGNED and start == CALL:
            assert cpu.reg_read(REG[0]) | (cpu.reg_read(REG[1]) << 32) == word
            assert cpu.reg_read(arm.UC_ARM_REG_LR) == RETURN | 1
    if observed:
        vm.hook_add(u.UC_HOOK_CODE, trace)
    digest=sha256()
    for word in words:
        fixture=struct.pack("<Q",word)
        vm.mem_write(RECORD+88,fixture)
        prev=0
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x30)
        for reg, val in zip(REG,saved):
            vm.reg_write(reg,val)
        if start != CALL:
            vm.reg_write(REG[0],word & 0xffffffff)
            vm.reg_write(REG[1],word >> 32)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
        end = (RETURN if word else ZERO_NEXT) if start == CALL else STOP
        vm.emu_start(start|1,end,count=100)
        sign = start != UNSIGNED and word >= (1 << 63)
        expect=binary64(word-(1 << 64) if sign else word)
        out=vm.reg_read(REG[0]) | (vm.reg_read(REG[1]) << 32)
        assert (out,vm.reg_read(arm.UC_ARM_REG_PC),vm.reg_read(arm.UC_ARM_REG_SP)) == (expect,end,SP), (hex(word),hex(out),hex(expect))
        for i in range(4,12):
            assert vm.reg_read(REG[i]) == saved[i]+(8 if i==5 and start==CALL else 0)
        assert vm.mem_read(RECORD+88,8) == fixture
        digest.update(struct.pack("<QQ",word,out))
    assert vm.mem_read(STACK,2048-12)==b"\x96"*(2048-12) and vm.mem_read(SP,2048)==b"\x96"*2048
    return digest.hexdigest(),edges


def main(image_path,index_path):
    image=Path(image_path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index_path)
    with sqlite3.connect(Path(index_path).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for key,size in ((0x63ac3400,16),(0x63ac3410,84)):
            assert db.execute("select va,size,region,origins from function where va=?",(key,)).fetchall()==[(key,size,"code","prologue")]
        assert db.execute("select caller_va,site_va from call_edge where callee_va=?",(SIGNED,)).fetchall()==[(0x635d14f8,0x635d17c4)]
    words=values()
    results={}
    for entry in (SIGNED,UNSIGNED,CALL):
        digest,edges=run(image,entry,True,words)
        control,_=run(image,entry,False,words)
        assert digest==control
        pcs={b for a,b in edges}
        if entry != UNSIGNED:
            assert {0x63ac3408,0x63ac3410,0x63ac3418,0x63ac341a,0x63ac3438,0x63ac3440,0x63ac3460} <= pcs
        results[hex(entry)]={"cases":len(words),"output_sha256":digest,"visited":sorted(hex(pc) for pc in pcs)}
    print(json.dumps({"image":IMAGE_SHA256,"index":logical,"unicorn":u.__version__,"results":results},sort_keys=True,indent=2))


if __name__=="__main__":
    main(*sys.argv[1:])
```
