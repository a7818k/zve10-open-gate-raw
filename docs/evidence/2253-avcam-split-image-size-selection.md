# E2253 — Still-image divisor selection by minimum dimensions

Four original still-image classes share the exact 138-byte S9R method at 0x636b2214. The fifth virtual slot at +0x10 of each authenticated class address point contains the original Thumb pointer. The class records are the same Copy, CopyRotate, Resize, and ResizeRotate records used by E1874 and E2192. The corrected index contains no direct incoming BL for this method. The study enters the stock table-resolved method directly.

| Original class | Table address point | Fifth slot |
| --- | --- | --- |
| ModuleSplitDecodeCopy | 0x644ea1e0 | 0x644ea1f0 |
| ModuleSplitDecodeCopyRotate | 0x644ea218 | 0x644ea228 |
| ModuleSplitDecodeResize | 0x644ea280 | 0x644ea290 |
| ModuleSplitDecodeResizeRotate | 0x644ea2b0 | 0x644ea2c0 |

The original PC-relative accesses load slot 0x645a9ac0 and its stock table pointer 0x6451f80c. The four 8-byte rows hold a word result ID and a halfword divisor. IDs 0, 1, 2, 3 pair with divisors 1, 2, 4, 8 respectively. The method receives the active row count at receiver +0xf0, source dimensions as two unsigned halfwords through r3, and minimum dimensions as two unsigned halfwords through the stack argument. It returns zero immediately if r1 is zero. Otherwise it searches from index count minus one down to index 1. Index 0 is the implicit zero fallback and does not execute either divide.

For each attempted row, the stock unsigned divide at 0x635d9b28 truncates the first source dimension divided by the row's divisor. If that first quotient meets its minimum, the routine divides the second dimension by the same divisor and checks the second minimum. Otherwise it goes directly to the next row. The first passing row wins. Modes 1 and 3 reverse the order of the minima. For 640×320 with minima 40×80 and a count of four, mode 0 returns ID 2 because the second dimension fails at divisor 8. Mode 1 returns ID 3 because both quotients meet the swapped minima, including equality.

The verifier checks each selector on prepared aligned records with row count 1 through 4 and original table contents. Fixtures include the disabled path, both orientation rules, default nonzero mode values, exact boundaries, zero dimensions, and halfword maximums. Both images reproduce 72,600 complete returns each, comprising 24,200 disabled returns, 36,490 enabled fallbacks, and 5,410, 4,040, and 2,460 successful results for IDs 1, 2, and 3 respectively. An independent oracle checks exact read order and divide operands, return r0, restored SP and callee-saved registers, and every byte of the two private fixture pages except the expected stack saves. The original divide executes unchanged.

This supports UNMAPPED → SPEC_READY for the one indexed method. The table contains only four proven rows and the enabled contract assumes the caller supplies an active row count in 1 through 4. The initialization and live choice of that count, the live choice of class, and subsequent image processing remain outside scope.

## Reproduction

Run from the repository root with Python assertions enabled, Capstone and Unicorn, and the corrected 58,144-function SQLite index. Both independently extracted ILCE-6400 v2.00 stock ORIL images are 16,674,456 bytes at base 0x635c6000, SHA-256 90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e. Save both scripts under PACKET and use AVCAM_INDEX for the index path.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 95a044f7 db04b76f
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 95a044f7 db04b76f
```

Twin receipt SHA-256 is ef14b2b48570f56c1f35327bffca2f8ad02110fb08d375ea2c1a23f1814d0803.

### verify.py

```python
"""Check the stock still-image ratio selection against the packaged divisor table."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, ENTRY, DIV = 0x635c6000, 0x636b2214, 0x635d9b28
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SLOT, TABLE = 0x645a9ac0, 0x6451f80c
ROWS = ((0,1),(1,2),(2,4),(3,8))
CODE = ((ENTRY,ENTRY+124),(DIV,0x635d9d7a))
DATA, STACK, RET = 0x1a900000,0x1aa00000,0x1ab00000
SP = STACK+0x800
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    assert tuple(unpack_from("<IH",image,TABLE-BASE+8*k) for k in range(4))==ROWS
    return image


def verify(image):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    text={lo&~4095 for lo,_ in CODE}
    for page in sorted(text|{TABLE&~4095,SLOT&~4095}):
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in text else 0))
    for lo,hi in CODE:
        vm.mem_write(lo,image[lo-BASE:hi-BASE])
    for lo,hi in ((ENTRY+124,ENTRY+138),(TABLE,TABLE+32),(SLOT,SLOT+4)):
        vm.mem_write(lo,image[lo-BASE:hi-BASE])
    vm.mem_map(DATA,4096,u.UC_PROT_READ)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    reads,calls,writes=[],[],[]

    def instruction(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==DIV:
            calls.append(tuple(cpu.reg_read(r) for r in R[:2]))

    def memory(cpu,kind,addr,n,value,_):
        if kind==u.UC_MEM_WRITE:
            assert n==4 and SP-40<=addr<SP
            writes.append((addr,value&0xffffffff))
        elif not SP-40<=addr<SP:
            reads.append((addr,n))

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    sentinel=bytes((i*31+51)%256 for i in range(4096))
    seed=[0xebb44940+i for i in range(13)]
    counts=Counter()
    digest=sha256()
    dimensions=(0,1,7,8,9,15,16,17,320,640,65535)
    minimums=((0,0),(1,2),(2,1),(3,9),(7,8),(8,7),(9,9),(40,80),(81,40),(65535,65535))
    for enabled,count,mode,(w,h),(mw,mh) in product(
            (0,1,255),range(1,5),(0,1,2,3,0xffffffff),
            product(dimensions,repeat=2),minimums):
        raw=bytearray(sentinel)
        pack_into("<I",raw,0xf0,count)
        pack_into("<2H",raw,0x180,w,h)
        pack_into("<2H",raw,0x200,mw,mh)
        vm.mem_write(DATA,bytes(raw))
        stack=bytearray(sentinel)
        pack_into("<I",stack,0x800,DATA+0x200)
        vm.mem_write(STACK,bytes(stack))
        regs=(DATA,enabled,mode,DATA+0x180,*seed[4:])
        for r,v in zip(R,regs,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        for log in (reads,calls,writes):
            log.clear()
        vm.emu_start(ENTRY|1,RET,count=500)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in R[4:12]]==seed[4:12]
        expected=0
        divisions=[]
        result="disabled" if not enabled else "fallback"
        expected_reads=[(0x636b2290,4),(SP,4)]
        if enabled:
            expected_reads.extend(((0x636b2294,4),(DATA+0xf0,4),(SLOT,4)))
            sw,sh=(mh,mw) if mode in (1,3) else (mw,mh)
            for k in range(count-1,0,-1):
                row,divisor=ROWS[k]
                expected_reads.extend(((TABLE+8*k+4,2),(DATA+0x180,2)))
                divisions.append((w,divisor))
                expected_reads.extend(((DATA+0x202,2),(DATA+0x200,2),(DATA+0x182,2)))
                if w//divisor<sw:
                    continue
                divisions.append((h,divisor))
                if h//divisor>=sh:
                    expected_reads.append((TABLE+8*k,4))
                    expected=row
                    result=f"row{row}"
                    break
        assert vm.reg_read(R[0])==expected
        assert calls==divisions and reads==expected_reads,(calls,divisions,reads,expected_reads)
        saved=(*regs[3:12],RET|1)
        pack_into("<10I",stack,0x800-40,*saved)
        assert writes==[(SP-40+4*i,v) for i,v in enumerate(saved)]
        assert vm.mem_read(STACK,4096)==stack and vm.mem_read(DATA,4096)==raw
        counts[result]+=1
        digest.update(repr((enabled,count,mode,w,h,mw,mh,expected,calls)).encode())
    print(json.dumps(dict(image=SHA,returns=sum(counts.values()),outcomes=counts,
                          trace_sha256=digest.hexdigest()),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    verify(stock(sys.argv[1]))
```

### membership.py

```python
"""Verify the four named still-image method slots and exact S9R ownership."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,DIV,ENTRY,SHA,SLOT,TABLE,stock

CLASSES=((0x644ea1e0,0x6451fb04,"21ModuleSplitDecodeCopy"),
         (0x644ea218,0x6451fb10,"27ModuleSplitDecodeCopyRotate"),
         (0x644ea280,0x6451fb28,"23ModuleSplitDecodeResize"),
         (0x644ea2b0,0x6451fb34,"29ModuleSplitDecodeResizeRotate"))


def check(path,index,*refs):
    rom=stock(path)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def word(a):
        return unpack_from("<I",rom,a-BASE)[0]

    def op(a):
        insn,=md.disasm(rom[a-BASE:a-BASE+4],a,count=1)
        return insn.mnemonic,insn.op_str

    for table,ti,name in CLASSES:
        assert (word(table-8),word(table-4),word(table+16))==(0,ti,ENTRY|1)
        s=word(ti+4)-BASE
        assert rom[s:s+len(name)+1]==name.encode()+b"\0"
    assert (word(0x636b2290)+0x636b2226+word(0x636b2294))&0xffffffff==SLOT
    assert word(SLOT)==TABLE
    assert op(0x636b2242)==op(0x636b2268)==("bl",f"#{DIV:#x}")
    assert op(0x636b222a)==("ldr.w","r2, [r0, #0xf0]")
    assert op(0x636b2272)==("ldr.w","r0, [fp, r6, lsl #3]")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (138,"code","prologue")]
        assert not db.execute("SELECT 1 FROM call_edge WHERE callee_va=?",(ENTRY,)).fetchall()
    refs=refs or ("95a044f7",)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0)!=ENTRY for row in map(json.loads,raw.splitlines()))
        hit=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence",
                            "docs/map/sources","docs/avcam-map/shards"],capture_output=True)
        assert hit.returncode==1 and not hit.stdout and not hit.stderr
    print(json.dumps(dict(image=SHA,shard="S9R",entry=hex(ENTRY),index_size=138,
                          typed_slots=len(CLASSES),refs=refs),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    check(*sys.argv[1:])
```
