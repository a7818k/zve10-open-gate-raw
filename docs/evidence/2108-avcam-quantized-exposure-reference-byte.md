# E2108 — Exposure reference code to byte conversion

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index assigns the 28-byte prologue at `0x63db5456` to S9R. The sole direct original caller, `0x63bbf968`, loads an unsigned halfword from r8+6 at `0x63bbfa40`, calls at `0x63bbfa44`, and stores the returned word into its private stack field at SP+0x30. E1934 establishes the original shared exposure-reference correction child `0x63db524a`. E2094 cites the new entry only as the exclusive indexed end of its preceding blend function. The parent function and shared child receive no credit here.

For incoming unsigned halfword input A, the original child reads the reference by loading the full word at `0x64563b2c` and retaining its lowest byte r. This is a stock-linked numerical record. Its packaged word is `0x0000000b`. The experimental reference word is stable within each call. When r is 255 the original rereads the same word and retains 255. Otherwise it uses r clamped to 1 through 50. Write c for that calibration value.

The child forms `raw = (A − 4096 + trunc_toward_zero(256 × (59 − c) / 3)) mod 65536`. For raw values with low byte `0xff` the child returns `(raw+1) mod 65536`. It returns raw otherwise. Let z be this original unsigned halfword return. The wrapper returns `(176 − floor((z+16)/32)) mod 256`, zero-extended to a word. Rounding is nearest with half ties toward the larger quotient before subtraction. The conditional adjustment after the native add requires a negative result. The child returns 0 through 65535, so that adjustment is unreachable for this local contract. There is no lookup table in this entry or its executed child path. The arithmetic is limited here to the caller-confirmed u16 input and stable reference record. The physical interpretation of the encoded result and the source of a runtime reference remain open.

The replay enters the exact prologue, executes the original child, reference getter and signed division instructions and returns at `0x63db5470` to the incoming sentinel. It checks the child input and return, signed divide operands, every non-stack read and its width, absence of non-stack guest writes, restored SP and r4–r11, and private record and stack sentinels. The native reference reads are one literal/read pair, or two pairs on the 255 route. The upper bits of the staged word vary across fixture families.

Both extractions reproduce 33,316 complete native returns. They include every reference byte and every output byte, six cases with the packaged word, and before/on/after probes for each quantizer threshold under five representative references. The corpus records 675 low-`0xff` remaps, including halfword wrap to zero. Separate arithmetic helpers at `0x63db5444`, `0x63db544e` and `0x63db5570` have no exact corrected index rows. E1938 already grades the distinct `0x63db5234` reference conversion. The new evidence supports one SPEC_READY entry.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Save the two Python blocks as `verify.py` and `membership.py` together in `PACKET` and run from the repository root. Build the corrected stock index with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/exposure-reference-r49-index`. Membership defaults to merged `14eada64`. Append `14eada64 13128e48` to also verify the pinned integration baseline where available.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Twin receipt SHA-256 is `7779e4da1de6ffdf8666ba228786d9769ec0e67a567287f596cf5a95d06584ba`.

### verify.py

```python
"""Verify the original exposure reference byte conversion on private records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, CHILD, PREP, GET, DIV = 0x63db5456, 0x63db524a, 0x63db520c, 0x63b4d2c8, 0x635d9da0
REF, POOL = 0x64563b2c, 0x63b4d2d4
STACK, RET = 0x1e000000, 0x1e001000
SP = STACK+0x800
REG = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE = ((ENTRY,0x63db5472),(CHILD,0x63db526c),(PREP,0x63db5234),
        (GET,0x63b4d2d2),(DIV,0x635da022))


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def correction(reference):
    calibration = reference if reference == 255 else min(max(reference,1),50)
    n = (59-calibration)*256
    quotient = abs(n)//3 * (-1 if n<0 else 1)
    return n, quotient-4096


def oracle(value, reference):
    numerator, offset = correction(reference)
    raw = (value+offset)&65535
    code = (raw+1)&65535 if raw%256==255 else raw
    rounded = code//32 + int(code%32>=16)
    return numerator, raw, code, (176-rounded)&255


class Replay:
    def __init__(self, image):
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        code_pages={p for start,end in CODE for p in range(start&-4096,(end+4095)&-4096,4096)}
        for page in sorted(code_pages|{REF&-4096}):
            vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if page in code_pages else 0))
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.memory)

    def code(self, vm, pc, size, _):
        assert any(start<=pc<pc+size<=end for start,end in CODE),hex(pc)
        if pc in (CHILD,0x63db545c):
            self.child.append((pc,vm.reg_read(REG[0])))
        elif pc==DIV:
            self.divides.append((vm.reg_read(REG[0]),vm.reg_read(REG[1])))
        elif pc==0x63db5462:
            raise AssertionError("Conditional negative adjustment executed")
        elif pc==0x63db5470:
            self.epilogues+=1

    def memory(self, vm, access, address, width, value, _):
        if STACK<=address<address+width<=SP:
            return
        assert access==u.UC_MEM_READ
        self.reads.append((address,width))

    def check(self, value, word):
        reference=word&255
        numerator,raw,code,expected=oracle(value,reference)
        vm=self.vm
        record=pack("<I",word)
        vm.mem_write(REF,record)
        vm.mem_write(STACK,b"\x6b"*4096)
        for i,reg in enumerate(REG):
            vm.reg_write(reg,value if i==0 else 0xca550000+i)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        self.child,self.divides,self.reads,self.epilogues=[],[],[],0
        vm.emu_start(ENTRY|1,RET,count=400)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and self.epilogues==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(REG[0])==expected
        assert all(vm.reg_read(REG[i])==0xca550000+i for i in range(4,12))
        assert self.child==[(CHILD,value),(0x63db545c,code)]
        assert self.divides==[(numerator&0xffffffff,3)]
        assert self.reads==[(POOL,4),(REF,4)]*(2 if reference==255 else 1)
        assert vm.mem_read(REF,4)==record
        assert vm.mem_read(STACK,64)==b"\x6b"*64
        assert vm.mem_read(SP,4096-(SP-STACK))==b"\x6b"*(4096-(SP-STACK))
        return (value,word,raw,code,expected)


def vectors(stock_word):
    for reference,value in product(range(256),(0,1,15,16,17,4095,4096,32767,32768,65535)):
        yield value,(0xa5417c00|reference)
    for reference in (0,1,50,51,255):
        _,offset=correction(reference)
        for bucket,delta in product(range(2048),(-1,0,1)):
            yield ((32*bucket+16+delta-offset)&65535),(0x51d63a00|reference)
        for raw in (0,254,255,256,65534,65535):
            yield ((raw-offset)&65535),(0xc23f1800|reference)
    for value in (0,1,4095,4096,32768,65535):
        yield value,stock_word


def verify(image):
    assert (unpack_from("<I",image,POOL-BASE)[0]+GET+6)&0xffffffff==REF
    stock_word=unpack_from("<I",image,REF-BASE)[0]
    replay=Replay(image)
    rows=[replay.check(value,word) for value,word in vectors(stock_word)]
    assert len({row[4] for row in rows})==256
    return {"image_sha256":SHA,"native_returns":len(rows),"stock_reference_word":hex(stock_word),
            "reference_byte_values":len({row[1]&255 for row in rows}),
            "output_byte_values":len({row[4] for row in rows}),
            "remapped_low_ff":sum(row[2]%256==255 for row in rows),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Authenticate the exact S9R entry, caller, reference load and prior credit."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tools.research import avcam_shards
from verify import BASE, CHILD, ENTRY, GET, POOL, SHA, stock

CALLER, SITE = 0x63bbf968, 0x63bbfa44


def verify(image_path,index_path,refs):
    data=stock(image_path)
    index=Path(index_path).resolve().as_uri()
    with sqlite3.connect(index+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",
                          (ENTRY,)).fetchall()==[(28,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",
                          (ENTRY,)).fetchall()==[(SITE,CALLER,"bl")]
        # The local siblings seen at this caller are absent from the exact denominator.
        for sibling in (0x63db5444,0x63db544e,0x63db5570):
            assert not db.execute("SELECT va FROM function WHERE va=?",(sibling,)).fetchall()
    thumb=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(va):
        i=next(thumb.disasm(data[va-BASE:va-BASE+4],va))
        return (i.mnemonic,i.op_str)
    for address,op in (
        (SITE-4,("ldrh.w","r0, [r8, #6]")),(SITE,("bl",f"#{ENTRY:#x}")),
        (0x63bbfa4e,("str","r0, [sp, #0x30]")),(ENTRY+2,("bl",f"#{CHILD:#x}")),
        (0x63db545c,("adds.w","r3, r0, #0x10")),
        (0x63db5460,("it","mi")),(0x63db546a,("asrs","r3, r3, #5")),
        (0x63db546e,("uxtb","r0, r0")),(0x63db5470,("pop","{r3, pc}")),
        (GET,("ldr","r0, [pc, #8]")),(GET+2,("add","r0, pc")),
        (GET+4,("ldr","r0, [r0]")),(GET+6,("uxtb","r0, r0")),
    ):
        assert insn(address)==op,(hex(address),insn(address),op)
    for ref in refs:
        p=subprocess.run(("git","grep","-inF",f"{ENTRY:#x}",ref,"--","docs"),
                         capture_output=True,text=True)
        assert p.returncode in (0,1),p.stderr
        for line in p.stdout.splitlines():
            assert "2094-avcam-" in line and "before indexed end" in line,line
        child_record=subprocess.check_output(
            ("git","show",f"{ref}:docs/evidence/1934-avcam-reference-exposure-codes.md"),text=True)
        assert "| 0x63db524a | 36 |" in child_record
    return {"entry":hex(ENTRY),"index_size":28,"domain":"9R","incoming":[hex(SITE)],
            "prior_refs":refs}


if __name__=="__main__":
    print(json.dumps(verify(sys.argv[1],sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
