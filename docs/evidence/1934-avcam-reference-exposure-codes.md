# E1934 — Four reference-based exposure conversions

The input is the ILCE-6400 v2.00 ORIL image, 16,674,456 bytes at
0x635c6000, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

The corrected 58,144-entry index places the four proposed entries in S9R.
Both named original callers, 0x63ba1afc and 0x63b9dc38, refer to
`ExtInfo/EC_SetExtInfo.cpp` at 0x63f7a026. The common input `ref` is the
low byte of the aligned word at 0x64563b2c. Original getter 0x63b4d2c8
loads the word and selects its low byte. The harness stages the word with
nonzero upper bytes and confirms the native load's address and width.
All additions, narrowing, clamping and division run in original code.

In the formulas, `u8` and `u16` retain the low 8 and 16 bits,
respectively. `trunc` discards the fractional part toward zero.

| Exact entry | Indexed bytes | Original caller site | Verified contract |
| --- | ---: | --- | --- |
| 0x63db51aa | 42 | 0x63db51d6 within 0x63db51d4 | For byte input a, let b = u8(75 − ref). If a = 255 return b. Otherwise return u8(clamp(a,25,74) + 64 − b). |
| 0x63db51d4 | 38 | 0x63ba1c64 | Run the preceding original byte operation, let its result be t, and return u16(trunc(256 × (t − 16) / 3)). |
| 0x63db51fa | 20 | 0x63ba0566 | For a byte input a, return u8(ref + a − 11). |
| 0x63db524a | 36 | 0x63ba1ffa, 0x63ba3b74, 0x63b9e7d8 | For halfword input a, let b = ref if ref = 255 and clamp(ref,1,50) otherwise. Let z = u16(a − 4096 + trunc(256 × (59 − b) / 3)). If z’s low byte is 255, return u16(z + 1). Otherwise return z. |

For 0x63db51d4 the original caller loads a byte at 0x63ba1c60 and
compares the returned code to a halfword at 0x63ba1c70. For 0x63db51fa
the preceding call produces the byte passed to it, and 0x63ba0572 uses
its return as a word-table index. For 0x63db524a, 0x63ba1ff6 loads a
halfword immediately before the named caller’s direct call. The
operator rereads the reference only on the 255 route, and the admitted
reference is stable throughout one call. Index sizes are classifier
spans. The verifier separately bounds executed instructions and
original literals.

The related comparison entry 0x63b4d2d8 runs in 343 additional fixtures.
It returns u16(a + trunc(256 × (ref − calibration) / 3)) for the admitted
halfword input and staged calibration byte, reached via the stock pointer
slot 0x645a2554. Membership places this entry in S1C, where a prior note
identified a literal word after the native return. This packet proposes
no S1C transition and makes no claim on that note.

The four proposed rows have 8,704 complete returns. Fixtures cover every
byte input for the three byte-input routines and every reference byte
for the halfword-input routine. They include signed division with a
remainder, unsigned narrowing, thresholds, the ref = 255 reroute and
carry through low byte 255. Each run checks exact configuration reads,
divider operands when present, r0, restored SP and preserved r4–r11.
No non-stack writes are admitted. The source of the configured
reference, physical units and downstream exposure policy remain open.
The shared reference getter, signed divider, and the extent of any
caller beyond the local observations receive no independent grade.

## Reproduction and attribution

Use Python and Unicorn 2.1.4. Membership needs Capstone 5.0.7 and the
corrected first-party index with string xrefs. Run membership from the
repository root. It accepts optional earlier address-bearing evidence
or proposal files for overlap checking.

```sh
python verify.py "$ORIL_IMAGE" > replay.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" [prior-ledger ...]
```

The four exact S9R addresses are absent from the tracked documentation
on main 0e71269c, pending heads 45c58462 and 4ee5d8c6, and earlier
writer head 95fb6490. These are numerical consumers with complete
local returns. The E0779 and pending scalar/record writers remain
separate entries.

Membership passed against 125 earlier proposal files. Both replay
receipts cover 9,047 native returns, including the S1C comparison
cases, and have SHA-256
`48ce931329732b3e6d005ed2f7814af3999685700600055fb30318b276bb0826`.
The four local contracts support UNMAPPED → SPEC_READY.

### verify.py

```python
"""Replay five original EC exposure-code operators."""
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
A, B, C, D = 0x63db51d4, 0x63db51fa, 0x63db524a, 0x63b4d2d8
REF, SLOT, CAL = 0x64563b2c, 0x645a2554, 0x64334358
CORE, DIV = 0x63db51aa, 0x635d9da0
RET, STACK = 0x10000000, 0x10001000
SP = STACK + 0x800
REGS = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE = ((0x63db519a,0x63db51e2),(B,0x63db5234),(C,0x63db526c),
        (0x63b4d2c8,0x63b4d2d2),(D,0x63b4d2fc),(DIV,0x635da022))
STOCK = ((0x63b4d2d4,0x63b4d2d8),(0x63b4d2fc,0x63b4d304),(SLOT,SLOT+4))


def oracle(entry, code, ref, cal):
    if entry in (A, CORE):
        base = (75-ref) & 255
        value = base if code == 255 else (min(max(code,25),74) + 64-base) & 255
        if entry == CORE:
            return value, None
        numerator = (value-16)*256
    elif entry == B:
        return (ref+code-11)&255, None
    elif entry == C:
        value = ref if ref == 255 else min(max(ref,1),50)
        numerator = (59-value)*256
    else:
        numerator = (ref-cal)*256
    quotient = (abs(numerator)//3) * (-1 if numerator < 0 else 1)
    if entry == A:
        result = quotient & 65535
    elif entry == C:
        result = (code - 4096 + quotient) & 65535
        result = (result + (result & 255 == 255)) & 65535
    else:
        result = (code + quotient) & 65535
    return result, numerator


def replay(image, entry, code, ref, cal):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {}

    def source(va,n):
        return image[va-BASE:va-BASE+n]

    for lo,hi in (*CODE,*STOCK,(REF,REF+4),(CAL,CAL+1)):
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
    vm.mem_write(REF,pack("<I",0x5a913100 | ref))
    vm.mem_write(CAL,bytes([cal]))
    preserved = tuple(0xce180400+i for i in range(8))
    for register,value in zip(REGS[4:12],preserved):
        vm.reg_write(register,value)
    vm.reg_write(REGS[0],code)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,divides,stops,faults = [],[],[],[]

    def instruction(machine,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc == DIV:
            divides.append(tuple(machine.reg_read(r) for r in REGS[:2]))

    def memory(machine,kind,address,size,value,_):
        if SP-16<=address<address+size<=SP:
            return
        assert kind == u.UC_MEM_READ,hex(address)
        assert ((address,size) in ((REF,4),(CAL,1)) or
                any(lo<=address<address+size<=hi for lo,hi in STOCK)),hex(address)
        if address in (REF,CAL):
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

    expected,numerator = oracle(entry,code,ref,cal)
    result = vm.reg_read(REGS[0])
    assert stops == [RET] and not faults
    assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
    assert tuple(vm.reg_read(r) for r in REGS[4:12]) == preserved
    assert result == expected,(hex(entry),code,ref,cal,result,expected)
    assert divides == ([] if numerator is None else [(numerator & 0xffffffff,3)])
    extra = [(CAL,1)] if entry == D else [(REF,4)] if entry == C and ref == 255 else []
    assert reads == [(REF,4)] + extra
    return [code,ref,cal,result,numerator]


def main():
    if not __debug__:
        raise RuntimeError("Run without -O")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    assert image[SLOT-BASE:SLOT-BASE+4] == pack("<I",CAL-0x460)
    cases = {
        A: product(range(256), (0,15,25,74,75,76,128,254,255), (0,)),
        CORE: product(range(256), (0,15,25,74,75,76,128,254,255), (0,)),
        B: product(range(256), (0,1,11,127,255), (0,)),
        C: product((0,1,254,255,256,4094,4095,4096,4097,65534,65535), range(256), (0,)),
        D: product((0,1,255,256,4096,65534,65535), (0,1,49,50,128,254,255), (0,1,49,50,128,254,255)),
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
ROWS={0x63db51d4:38,0x63db51fa:20,0x63db524a:36,0x63db51aa:42}
BL=((0x63db51d6,0x63db51d4,0x63db51aa),(0x63ba1c64,0x63ba1afc,0x63db51d4),(0x63ba0566,0x63b9dc38,0x63db51fa),
    (0x63ba1ffa,0x63ba1afc,0x63db524a),(0x63ba3b74,0x63ba1afc,0x63db524a),
    (0x63b9e7d8,0x63b9dc38,0x63db524a),(0x63b9e7cc,0x63b9dc38,0x63b4d2d8),
    (0x63b9e7dc,0x63b9dc38,0x63b4d2d8))
SOURCES=tuple((owner,0x63f7a026,b"ExtInfo/EC_SetExtInfo.cpp\0")
              for owner in (0x63b9dc38,0x63ba1afc))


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
        assert owner.get(0x63b4d2d8) == "1C"
        for addr in (0x63b4d2c8,0x63db519a,0x63db520c):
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
