# E1938 — Signed exposure rounding, target adjustment and reference offset

The input is the packaged ILCE-6400 v2.00 ORIL image, 16,674,456 bytes
at 0x635c6000, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected 58,144-entry index has three exact S9R prologues.

| Original routine | Index bytes | Original caller evidence | Full returns |
| --- | ---: | --- | ---: |
| 0x63db508e | 52 | ExtInfo/EC_SetExtInfo.cpp owner 0x63ba1afc, BL 0x63ba39d2. The call passes (639,2). | 1,295 |
| 0x63db5354 | 18 | EC capture owner 0x63b914e4 (CapRawDSLR diagnostic), BL 0x63b93c78. The caller passes a shifted u16 field, a prior word and shift 3, then stores the return back to the word. | 800 |
| 0x63db5234 | 22 | EC SRP diagnostic owner 0x63bbd08c calls 0x63bbf848 and 0x63bbf8a4. The latter narrows its incoming code to u16 before calling 0x63db5234, then stores the returned low halfword. | 1,792 |

## Local numerical contracts

0x63db508e takes signed words a and b in r0 and r1. The admitted
magnitude of each is at most 65,535. If b is zero, the original returns
a unchanged. Otherwise it returns the nearest integer to a/b with
half ties rounded away from zero. More explicitly, the magnitude
is `(abs(a) + floor(abs(b)/2)) // abs(b)` and the sign is negative
exactly when the operands have opposite signs. It passes the signed
biased numerator and positive divisor to the stock signed divider.

0x63db5354 takes signed words a and b in r0/r1 with magnitude at most
65,535, and an unsigned shift s in r2 from 0 through 15. It returns
`b + nearest((a-b) / (2**s))`, using the previous native entry for
rounding. These bounds keep all intermediate values representable in
signed words. Shift zero returns a. The original caller's production
of the target and prior value remains outside the replay.

0x63db5234 admits an unsigned halfword a in r0 and a stable reference
byte from the aligned word at 0x64563b2c. The intervening getter
0x63b4d2c8 loads that full word and takes its low byte. For ref = 255,
the original reads it again and uses that byte directly. Otherwise it
clamps ref to [1,50]. Call the resulting value c. The function returns
the low unsigned halfword of `a + 4096 - trunc(256*(59-c)/3)`, where
division truncates toward zero. The configured byte's producer and the
physical units of input and output remain open.

## Reproduction and accounting

The verifier executes original code through native returns. It checks
the exact reference reads, signed divider operands, return words,
restored SP and preserved r4–r11. It admits no non-stack writes.
Fixtures exercise both signs, exact and inexact quotients, ties, zero
divisors, every scoped power-of-two shift and every reference byte.

Use Python and Unicorn 2.1.4. Membership uses Capstone 5.0.7 and the
corrected first-party index with string xrefs. Run membership from the
repository root. It accepts optional prior address-bearing ledgers.

```sh
python verify.py "$ORIL_IMAGE" > replay.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" [prior-ledger ...]
```

Two byte-identical receipts cover 3,887 native returns, SHA-256
`72ad33a951fbbb071693d7f0fa61f5f0b6ce5023f0124b0e531a7b421387d9d1`.
Main df6185b3 and pending #371 head 9ba41908 contain only two incidental
address mentions. E1887 names 0x63db5354 as the exclusive end of an older
interpolation routine. E1934 uses 0x63db5234 as the exclusive end of the
preceding helper interval. Neither classifies these entries. All three
support UNMAPPED → SPEC_READY for their local domains. No source tag,
parent routine or shared divider changes grade.

### verify.py

```python
"""Replay three stock EC exposure numeric operators."""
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
ROUND, MIX, CODE_UP = 0x63db508e, 0x63db5354, 0x63db5234
REF = 0x64563b2c
DIV = 0x635d9da0
RET, STACK = 0x10000000, 0x10001000
SP = STACK + 0x800
REGS = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE = ((ROUND,0x63db50c2),(MIX,0x63db5366),(0x63db520c,0x63db524a),
        (0x63b4d2c8,0x63b4d2d2),(DIV,0x635da022))
STOCK = ((0x63b4d2d4,0x63b4d2d8),)
U32 = (1 << 32) - 1


def oracle(entry, a, b, shift):
    if entry == CODE_UP:
        ref = b
        selected = ref if ref == 255 else min(max(ref,1),50)
        numerator = (59-selected)*256
        quotient = abs(numerator)//3 * (-1 if numerator < 0 else 1)
        return (a+4096-quotient)&65535, [(numerator&U32,3)]
    if entry == ROUND and not b:
        return a & U32, []
    numerator = a-b if entry == MIX else a
    divisor = 1 << shift if entry == MIX else b
    sign = -1 if (numerator < 0) != (divisor < 0) else 1
    magnitude = abs(numerator)+abs(divisor)//2
    result = sign * (magnitude//abs(divisor))
    if entry == MIX:
        result += b
    return result & U32, [(sign*magnitude&U32,abs(divisor))]


def replay(image, entry, a, b, shift):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {}

    def source(va,n):
        return image[va-BASE:va-BASE+n]

    for lo,hi in (*CODE,*STOCK,(REF,REF+4)):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            native = any(l < page+4096 and h > page for l,h in (*CODE,*STOCK))
            perm = u.UC_PROT_READ | (u.UC_PROT_EXEC if any(l < page+4096 and h > page for l,h in CODE) else 0)
            if page not in pages:
                vm.mem_map(page,4096,perm)
                pages[page] = perm
                if native:
                    vm.mem_write(page,source(page,4096))
            assert pages[page] == perm

    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    if entry == CODE_UP:
        vm.mem_write(REF,pack("<I",0x5a913100 | b))
    preserved = tuple(0xce180400+i for i in range(8))
    for register,value in zip(REGS[4:12],preserved):
        vm.reg_write(register,value)
    for register,value in zip(REGS,(a,b,shift)):
        vm.reg_write(register,value&U32)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,divides,stops,faults = [],[],[],[]

    def instruction(machine,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc == DIV:
            divides.append(tuple(machine.reg_read(r) for r in REGS[:2]))

    def memory(machine,kind,address,size,value,_):
        if SP-32<=address<address+size<=SP:
            return
        assert kind == u.UC_MEM_READ,hex(address)
        assert ((address,size) == (REF,4) or
                any(lo<=address<address+size<=hi for lo,hi in STOCK)),hex(address)
        if address == REF:
            reads.append((address,size))

    def invalid(machine,kind,address,size,value,_):
        if kind == u.UC_MEM_FETCH_UNMAPPED and address == RET:
            stops.append(address)
        else:
            faults.append((kind,hex(address)))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=400)
    except u.UcError as error:
        assert error.errno == u.UC_ERR_FETCH_UNMAPPED,error

    expected,expected_divides = oracle(entry,a,b,shift)
    result = vm.reg_read(REGS[0])
    assert stops == [RET] and not faults
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
    assert tuple(vm.reg_read(r) for r in REGS[4:12]) == preserved
    assert result == expected,(hex(entry),a,b,shift,result,expected)
    assert divides == expected_divides
    assert reads == ([(REF,4)]*(1+(b==255)) if entry==CODE_UP else [])
    return [a,b,shift,result,divides]


def main():
    if not __debug__:
        raise RuntimeError("Run without -O")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    cases = {
        ROUND: product((*range(-17,18),-65535,65535),range(-17,18),(0,)),
        MIX: product((-65535,-17,-9,-1,0,1,4,9,17,65535),(-65535,-1,0,1,65535),range(16)),
        CODE_UP: product((0,1,255,4095,4096,65534,65535),range(256),(0,)),
    }
    receipt = {hex(entry):[replay(image,entry,*case) for case in args] for entry,args in cases.items()}
    print(json.dumps({"image_sha256":SHA,"native_returns":sum(map(len,receipt.values())),
                      "cases":receipt},separators=(",",":")))


if __name__ == "__main__":
    main()
```

### membership.py

```python
"""Check exact arithmetic membership, stock calibration edges, source context and overlap."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS={0x63db508e:52,0x63db5354:18,0x63db5234:22}
BL=((0x63ba39d2,0x63ba1afc,0x63db508e),(0x63b93c78,0x63b914e4,0x63db5354),
    (0x63db535e,0x63db5354,0x63db508e),(0x63bbd228,0x63bbd08c,0x63bbf848),
    (0x63bbd4c4,0x63bbd08c,0x63bbf8a4),
    (0x63bbf852,0x63bbf848,0x63db5234),(0x63bbf94e,0x63bbf8a4,0x63db5234))
SOURCES=((0x63ba1afc,0x63f7a026,b"ExtInfo/EC_SetExtInfo.cpp\0"),
         (0x63b914e4,0x63f79c32,b"EC: CapRawDSLR::ECShare is NULL![%d]"),
         (0x63bbd08c,0x63f7a737,b"EC: SRP InfoRam : NULL"))


def verify(image,index,prior):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    with shards._connect(index) as db:
        data=shards._signals(db)
        owner=shards._propagate(shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        for address,size in ROWS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(address,)).fetchall()==[
                (size,"code","prologue")]
            assert owner.get(address,"9R")=="9R"
        for addr in (0x63b4d2c8,0x63db520c):
            assert not db.execute("SELECT 1 FROM function WHERE va=?",(addr,)).fetchone()
        for site,caller,target in BL:
            assert insn(site)==("bl",f"#{target:#x}")
            assert db.execute("SELECT 1 FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=? AND kind='bl'",
                              (site,caller,target)).fetchone()
        for caller,va,label in SOURCES:
            assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",(caller,va)).fetchone()
            assert image[va-BASE:va-BASE+len(label)]==label
    matcher=re.compile(r"(?<!\w)(?:"+"|".join(s for va in ROWS for s in (hex(va),str(va)))+r")(?!\w)",re.I)
    for path in prior:
        assert not matcher.search(path.read_text()), f"possible address overlap in {path}"
    return {"image_sha256":SHA,"shard":"9R","denominator":58144,
            "indexed_rows":{hex(va):size for va,size in ROWS.items()},
            "direct_bl":[hex(site) for site,_,_ in BL],"overlap_inputs":len(prior)}


if __name__=="__main__":
    image,index,*prior=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,prior),indent=2))
```
