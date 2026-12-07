# E2186 — Still-image split strip step alignment

The original ModuleSplitDecodeCopy entry `0x63c702b4` uses `0x63c702a4` when the prepared image extent exceeds 8,188 and the mode word is one. The original call at `0x63c702f4` supplies 8,188 and 64 in r1 and r2. The caller takes the low halfword of the return as its split step and supplies it to a separate count stage. E1891 replayed this route inside the existing parent and credited the parent only. The corrected index assigns a single 16-byte S9R entry to the alignment helper. Neither baseline's named function ledgers contains it.

The original helper ignores incoming r0, copies r1 and r2 into the stock divider's argument registers, and multiplies its quotient by the original divisor. For the admitted image domain, r1 is a nonnegative halfword-sized extent and r2 is in 1–65,535. The result in r0 is `floor(extent / unit) * unit`. The split-copy caller's constants produce 8,128. The stock divider includes signed arithmetic branches outside these nonnegative inputs. The verifier checks actual native divider call operands and returns, restored SP and r4–r11, and private stack canaries. The surrounding parent stages, subsequent split traversal and pixel output are outside this contract. The complete local result supports UNMAPPED → SPEC_READY for this one exact entry.

## Reproduction

Run from the repository root with assertions enabled, using Unicorn, Capstone and the corrected 58,144-row index. Save both scripts together under `PACKET`. Both stock inputs contain 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Both extractions reproduce 864 complete returns. The receipt SHA-256 is `2d552b74d2e57ace42133f619d06b0dc15ed890939c33192308f92dd450dd7a1`. Membership defaults to `75337506` and `da108d66`. Explicit refs can be supplied after the index path.

### verify.py

```python
"""Replay the original still-image strip step alignment on unsigned operands."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE, UC_HOOK_CODE
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, DIV = 0x63c702a4, 0x635d9da0
RETURN, STACK = 0x19000000, 0x19001000
SP = STACK + 0x800
CODE = ((ENTRY, ENTRY+16), (DIV, 0x635da022))
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(12)]


def read_stock(path):
    image = Path(path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    return image


def verify(image):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for lo, hi in CODE:
        start = lo & ~4095
        end = (hi + 4095) & ~4095
        cpu.mem_map(start,end-start,UC_PROT_READ | UC_PROT_EXEC)
        cpu.mem_write(lo,image[lo-BASE:hi-BASE])
    cpu.mem_map(STACK,4096,UC_PROT_READ | UC_PROT_WRITE)
    calls = []

    def code(vm, pc, size, _):
        assert any(lo <= pc < pc+size <= hi for lo,hi in CODE), hex(pc)
        if pc == DIV:
            calls.append(tuple(vm.reg_read(r) for r in R[:2]))

    cpu.hook_add(UC_HOOK_CODE,code)
    seed = tuple(0xd5a00000+i for i in range(12))
    digest = sha256()
    extents = (0,1,31,32,63,64,65,127,128,129,8119,8127,8128,8129,8187,8188,8189,
               16375,16376,16377,32767,32768,65534,65535)
    units = (1,2,3,4,7,15,16,31,32,63,64,65,128,255,1024,8128,8188,65535)
    count = 0
    for incoming, extent, unit in product((0,0x87654321),extents,units):
        calls.clear()
        cpu.mem_write(STACK,b"\x8e"*4096)
        for reg, value in zip(R,seed,strict=True):
            cpu.reg_write(reg,value)
        for reg,value in zip(R[:3],(incoming,extent,unit),strict=True):
            cpu.reg_write(reg,value)
        cpu.reg_write(arm.UC_ARM_REG_SP,SP)
        cpu.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        cpu.emu_start(ENTRY|1,RETURN,count=400)
        result = cpu.reg_read(R[0])
        assert result == extent // unit * unit
        assert calls == [(extent,unit)]
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == RETURN
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == SP
        assert tuple(cpu.reg_read(r) for r in R[4:]) == seed[4:]
        assert bytes(cpu.mem_read(STACK,0x7f8)) == b"\x8e"*(0x7f8)
        assert bytes(cpu.mem_read(SP,0x800)) == b"\x8e"*0x800
        digest.update(json.dumps((incoming,extent,unit,result,calls)).encode())
        count += 1
    return {"image_sha256":SHA,"returns":count,"strip_8188_unit_64":8128,"results_sha256":digest.hexdigest()}


if __name__ == "__main__":
    assert __debug__
    print(json.dumps(verify(read_stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Pin the original photographic strip alignment caller and exact index entry."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, DIV, ENTRY, SHA, read_stock

OWNER, CALL = 0x63c702b4, 0x63c702f4
E1891 = "docs/evidence/1891-avcam-split-picture-strip-counts.md"


def main(path, index, *refs):
    image = read_stock(path)
    dec = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(va):
        insn, = dec.disasm(image[va-BASE:va-BASE+4],va,count=1)
        return insn.mnemonic, insn.op_str

    for pc, expected in {
        0x63c702da: ("movw","r1, #0x1ffc"),
        0x63c702de: ("ldrh.w","r7, [r4, #0x3d8]"),
        0x63c702e4: ("bls","#0x63c7030e"),
        0x63c702ea: ("ldr","r3, [r3, #0x64]"),
        0x63c702ec: ("cmp","r3, #1"),
        0x63c702ee: ("bne","#0x63c702fc"),
        0x63c702f2: ("movs","r2, #0x40"),
        CALL: ("bl",f"#{ENTRY:#x}"),
        0x63c702f8: ("uxth","r5, r0"),
        0x63c70302: ("mov","r2, r5"),
        0x63c70304: ("bl","#0x63c66d4c"),
        0x63c702ac: ("bl",f"#{DIV:#x}"),
        0x63c702b0: ("muls","r0, r4, r0"),
        0x63c702b2: ("pop","{r4, pc}"),
    }.items():
        assert op(pc) == expected, (hex(pc),op(pc))

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (16,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",(ENTRY,)).fetchall()==[
            (CALL,OWNER,"bl")]
    refs=refs or ("75337506","da108d66")
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(json.loads(line)["va"],16)!=ENTRY for line in raw.splitlines())
        grep=subprocess.check_output(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence",
                                      "docs/map/sources","docs/avcam-map/shards"],text=True).splitlines()
        assert grep==[f"{ref}:{E1891}"],(ref,grep)
        prior=subprocess.check_output(["git","show",f"{ref}:{E1891}"],text=True)
        assert "0x63c702b4" in prior and "code.append((0x63C702A4,0x63C702B4))" in prior
    print(json.dumps({"entry":hex(ENTRY),"bytes":16,"caller":hex(OWNER),"incoming_bl":hex(CALL),
                      "shard":"S9R","refs":refs},sort_keys=True))


if __name__ == "__main__":
    assert __debug__
    main(*sys.argv[1:])
```
