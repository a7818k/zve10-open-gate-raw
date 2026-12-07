# E1944 — Signed and unsigned exposure metadata division

The input is the packaged ILCE-6400 v2.00 ORIL image, 16,674,456
bytes at 0x635c6000, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected 58,144-entry index places both exact prologues in S9R.

| Original entry | Indexed bytes | Thumb call in 0x63b9dc38 | Full returns |
| --- | ---: | --- | ---: |
| 0x63db5a1c | 22 | 0x63b9e9c6 | 818 |
| 0x63db832e | 18 | 0x63b9f170 | 546 |

The enclosing caller references ExtInfo/EC_SetExtInfo.cpp at
0x63f7a026. The first call takes a multiplied numerator and the
caller adds a separate term to the returned word before halfword
narrowing. The second takes a multiplied numerator and a halfword
divisor read from r4+0x6e0. The caller multiplies the returned word
by a separate factor. The caller's dataflow establishes arithmetic
use in original exposure metadata. The source of these factors
and their physical units remain open.

Both wrappers take a numerator in r0 and denominator in r1. A zero
denominator returns the original numerator unchanged and bypasses
the divider. With a nonzero denominator, 0x63db5a1c executes the
stock signed divider and truncates toward zero. Its domain is signed
32-bit operands with a representable signed quotient. 0x63db832e
executes the stock unsigned divider and floors the quotient. Its
domain is unsigned 32-bit words. The return word is in r0, with
restored SP, preserved r4–r11, and no memory writes outside the
private stack.

The 1,364 bounded cases exercise both signs, exact and inexact
quotients, zero divisors, greater divisors, signed extreme numerators,
and unsigned values up to 0xffffffff. The verifier checks exact
divider arguments, the branch that bypasses division, callee state,
and the native endpoint. E1852 previously exercised 0x63db832e as
a dependency of its separately graded histogram score. In those
zero-span cases the numerator was also zero. This packet proves the
wrapper on its own, including nonzero numerators with a zero span.
The signed nearest-rounding wrapper from round19 uses a separate
entry and a bias absent here.

Use Python and Unicorn 2.1.4. Membership needs Capstone 5.0.7 and
the corrected first-party index with string xrefs. Run membership
from the repository root. It accepts optional prior evidence and
proposal files that contain addresses.

```sh
python verify.py "$ORIL_IMAGE" > replay.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" [prior-ledger ...]
```

The repeat receipts agree byte-for-byte, SHA-256
`31d56d8fc72ad8062b0a7eef559d3b1f1d397e9a10f61be4fe86289db265bf2b`.
Main df6185b3 and pending heads #371 (9ba41908) and #374 (8b03de67)
show no prior exact function credit for these wrappers. The local
contracts support two UNMAPPED → SPEC_READY transitions. No settings
tag receives a grade. The reviewed aperture/exposure tag evidence
still lacked a complete original writer-to-checker numerical contract.

### verify.py

```python
"""Replay two stock EC exposure quotient operators."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SIGNED, UNSIGNED = 0x63db5a1c, 0x63db832e
SDIV, UDIV = 0x635d9da0, 0x635d9b28
RET, STACK = 0x10000000, 0x10001000
SP = STACK + 0x800
REGS = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE = ((SIGNED,0x63db5a2c),(UNSIGNED,0x63db833e),
        (UDIV,0x635d9d7a),(SDIV,0x635da022))
U32 = (1 << 32) - 1


def oracle(entry, a, b):
    if not b:
        return a & U32, []
    quotient = abs(a)//abs(b)
    if (a < 0) != (b < 0):
        quotient = -quotient
    return quotient & U32, [(SDIV if entry==SIGNED else UDIV, a&U32, b&U32)]


def replay(image, entry, a, b):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({address & ~4095 for lo,hi in CODE for address in (lo,hi-1)}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    preserved = tuple(0xce180400+i for i in range(8))
    for register,value in zip(REGS[4:12],preserved):
        vm.reg_write(register,value)
    for register,value in zip(REGS,(a,b)):
        vm.reg_write(register,value&U32)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    divides,stops,faults = [],[],[]

    def instruction(machine,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (SDIV,UDIV):
            divides.append((pc,*(machine.reg_read(r) for r in REGS[:2])))

    def memory(machine,kind,address,size,value,_):
        assert SP-8 <= address < address+size <= SP, (kind,hex(address),size)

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

    expected,expected_divides = oracle(entry,a,b)
    result = vm.reg_read(REGS[0])
    assert stops == [RET] and not faults
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
    assert tuple(vm.reg_read(r) for r in REGS[4:12]) == preserved
    assert result == expected,(hex(entry),a,b,result,expected)
    assert divides == expected_divides
    return [a,b,result,divides]


def main():
    if not __debug__:
        raise RuntimeError("Run without -O")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    cases = {
        SIGNED: product((*range(-17,18),-65535,65535,-2**31,2**31-1),
                        (-65535,*range(-9,10),65535)),
        UNSIGNED: product((*range(34),65535,65536,2**31,U32-1,U32),
                          (0,1,2,3,4,5,7,8,9,127,65535,65536,U32-1,U32)),
    }
    cases[SIGNED] = ((a,b) for a,b in cases[SIGNED] if (a,b)!=(-2**31,-1))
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
ROWS={0x63db5a1c:22,0x63db832e:18}
BL=((0x63b9e9c6,0x63b9dc38,0x63db5a1c),(0x63b9f170,0x63b9dc38,0x63db832e))
SOURCES=((0x63b9dc38,0x63f7a026,b"ExtInfo/EC_SetExtInfo.cpp\0"),)
OPERANDS = {
    0x63b9e9c2: ("mul", "r0, r0, ip"),
    0x63b9e9d0: ("add", "r0, lr"),
    0x63b9e9d2: ("uxth", "r0, r0"),
    0x63b9f16a: ("ldrh.w", "r1, [r4, #0x6e0]"),
    0x63b9f17a: ("muls", "r0, r2, r0"),
}


def verify(image,index,prior):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str
    for address,expected in OPERANDS.items():
        assert insn(address)==expected
    with shards._connect(index) as db:
        data=shards._signals(db)
        owner=shards._propagate(shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        for address,size in ROWS.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(address,)).fetchall()==[
                (size,"code","prologue")]
            assert owner.get(address,"9R")=="9R"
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
