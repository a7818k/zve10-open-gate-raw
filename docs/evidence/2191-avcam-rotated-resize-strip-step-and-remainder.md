# E2191 — Rotated resize strip step and remainder selection

The packaged `ModuleSplitDecodeResizeRotate` table at `0x644ea2a8` binds slot `0x644ea2cc` to the 302-byte method at `0x636c81dc`. Its single original call at `0x636c8282` reaches the 16-byte helper at `0x63c70e1c`. The corrected stock index places both in S9R. The helper is distinct from E2186's split-copy aligner and calls the stock unsigned divider.

The parent copies 24 bytes from the rectangle at source +0x44 to object +0x114 and +0xfc. Its input link supplies the source pointer at +4. It stores padding and input height as halfwords at object +0x3b2 and +0x3b4. Padding is 21 when the object mode word at +0xcc equals one, and 13 for the other tested modes. The method subtracts twice the padding from the height, multiplies by the binary32 scale at +0x388, truncates the positive result to an unsigned integer, and saves this first candidate at +0x378.

The source mode at +0x64 selects an alignment unit of 64 when it equals one and 2 on the other tested routes. The helper receives the candidate in r1 and the unit in r2. It computes the unsigned quotient, multiplies by the unit and returns the rounded-down step. At the original calls, the parent then divides the copied extent from rectangle +0x14 by the aligned step and tests the remainder.

- A remainder of 0 through 15 reduces the aligned step by two and sends it back through the unit selection and alignment. In 64-unit mode this can reduce the next aligned step by 64.
- A remainder greater than 15 accepts the step. The parent stores the copied extent and the rectangle halfword at +0x10 as words at object +0x134 and +0x138. It divides the accepted step by the original scale in binary32, writes the result at +0x37c, and returns zero.

The complete parent replays use positive scales and dimensions whose candidates terminate within the documented numeric path. The fixtures exercise one, two, three and five alignment attempts. They include remainders of exactly 15 and 16. The proof does not extend to the small-candidate diagnostic in 64-unit mode or to unverified source preparation. The parent earns a first DECOMPILED grade. Direct helper tests cover zero through 65,535 as sampled extents with positive units, in addition to the exact operands seen in the parent. The unsigned divide and multiply give the helper a SPEC_READY local contract for nonnegative halfword extents and positive halfword units. Neither the stock divider nor the caller's temporary stack helpers receive credit.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with assertions enabled, using Unicorn 2.1.4, the Capstone 5.0.9 distribution and the corrected 58,144-entry index. Both independent ILCE-6400 v2.00 extractions have size 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 75337506 a3016969
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 75337506 a3016969
```

Each stock extraction produced 1,193 complete parent returns, 2,287 nested alignment attempts and 156 direct helper returns. The verifier checks original quotient and remainder operands, every write to the candidate word, the entire resulting object page, stack restoration and callee-saved registers. A second run omits memory callbacks and independently checks the same final memory and return behavior. The twin receipts have SHA-256 `091dcb274e7dac6563cc3f3104996385302b1004004a96481fa234077955cfcc`.

### verify.py

```python
"""Reproduce positive rotated-resize strip geometry on private image records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
METHOD, ALIGN, QUOTIENT, REMAINDER = 0x636c81dc, 0x63c70e1c, 0x635d9b28, 0x635d9d84
UNIT, INIT, FINISH, SLOT = 0x63c66c38, 0x636b471c, 0x636b4704, 0x645a68ac
CODE = ((METHOD,0x636c8270),(0x636c827a,0x636c82c6),(0x636c82ca,0x636c82da),
        (ALIGN,ALIGN+16),(QUOTIENT,0x635d9d7a),(REMAINDER,0x635d9d9e),
        (UNIT,UNIT+20),(INIT,INIT+14),(FINISH,FINISH+14))
OBJ, LINK, SOURCE, STACK, STOP = (0x23000000 + 4096*i for i in range(5))
SP = STACK + 0x800
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    return image


def f32(value):
    return unpack("<f", pack("<f",value))[0]


def oracle(height, scale, unit_mode, alignment_mode, extent):
    pad = 21 if unit_mode == 1 else 13
    unit = 64 if alignment_mode == 1 else 2
    raw = int(f32((height-2*pad)*f32(scale)))
    attempts = []
    candidate = raw
    for _ in range(8):
        aligned = candidate // unit * unit
        if aligned < 1 or (unit == 64 and candidate < 64):
            return None
        remainder = extent % aligned
        attempts.append((candidate,unit,aligned,extent,remainder))
        if remainder > 15:
            return pad, raw, attempts, f32(aligned/f32(scale))
        candidate = aligned-2
    return None


def fixtures():
    for h,s,mode,align in product((88,197,513,769),(0.75,1.1,1.5,2.125),(0,1,2),(0,1,2)):
        raw = int(f32((h-2*(21 if mode == 1 else 13))*f32(s)))
        unit = 64 if align == 1 else 2
        base_step = raw // unit * unit
        for extra in (0,1,14,15,16,17,31,65,151):
            extent = 2*base_step + extra
            expected = oracle(h,s,mode,align,extent)
            if expected is not None:
                yield (h,s,mode,align,extent), expected


def replay(image,audit):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {page for lo,hi in CODE for page in range(lo & ~4095, ((hi-1) & ~4095)+1,4096)}
    for page in pages | {SLOT & ~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if page in pages else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (LINK,SOURCE,OBJ,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_WRITE if page in (OBJ,STACK) else 0))
    vm.mem_write(LINK+4,pack("<I",SOURCE))
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    calls, step_stores = [], []
    def code(cpu,pc,size,_):
        assert any(lo <= pc < pc+size <= hi for lo,hi in CODE),hex(pc)
        if pc == ALIGN:
            calls.append(("align",cpu.reg_read(REG[1]),cpu.reg_read(REG[2])))
        if pc == REMAINDER:
            calls.append(("remainder",cpu.reg_read(REG[0]),cpu.reg_read(REG[1])))
        if pc == QUOTIENT:
            calls.append(("quotient",cpu.reg_read(REG[0]),cpu.reg_read(REG[1])))
    def writes(cpu,access,va,size,value,_):
        if va == OBJ+0x378:
            assert size == 4
            step_stores.append(value)
    vm.hook_add(u.UC_HOOK_CODE,code)
    if audit:
        vm.hook_add(u.UC_HOOK_MEM_WRITE,writes,begin=OBJ,end=OBJ+4095)
    saved = [0x690ac008+i for i in range(8)]
    saved_double = 0x40345eded15ba411

    def run(entry,args,limit):
        calls.clear()
        step_stores.clear()
        for reg,val in zip(REG[:len(args)],args):
            vm.reg_write(reg,val)
        for reg,val in zip(REG[4:12],saved):
            vm.reg_write(reg,val)
        vm.reg_write(arm.UC_ARM_REG_D8,saved_double)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.emu_start(entry|1,STOP,count=limit)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == STOP and vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert [vm.reg_read(r) for r in REG[4:12]] == saved
        assert vm.reg_read(arm.UC_ARM_REG_D8) == saved_double
        return vm.reg_read(REG[0])

    digest = sha256()
    parent, direct, attempt_count = 0, 0, 0
    remainders = set()
    iterations = {}
    for case,model in fixtures():
        height,scale,mode,alignment,extent = case
        pad,raw,attempts,destination_scale = model
        width = (extent*3+107) % 65000 + 1
        src = bytearray((i*17+height+mode) & 255 for i in range(24))
        pack_into("<H",src,16,width)
        pack_into("<H",src,20,extent)
        vm.mem_write(SOURCE+0x44,bytes(src))
        vm.mem_write(SOURCE+0x64,pack("<I",alignment))
        before = bytearray([0xa5])*4096
        pack_into("<I",before,0xcc,mode)
        pack_into("<H",before,0x8a,height)
        pack_into("<f",before,0x388,scale)
        vm.mem_write(OBJ,bytes(before))
        expected = before
        expected[0xfc:0x114] = src
        expected[0x114:0x12c] = src
        pack_into("<HH",expected,0x3b2,pad,height)
        aligned = attempts[-1][2]
        pack_into("<If",expected,0x378,aligned,destination_scale)
        pack_into("<II",expected,0x134,extent,width)
        want_calls, want_stores = [], [raw]
        for candidate,unit,step,original,rem in attempts:
            want_calls.extend((("align",candidate,unit),("quotient",candidate,unit),
                               ("remainder",original,step),("quotient",original,step)))
            want_stores.append(step)
            if rem <= 15:
                want_stores.append(step-2)
            remainders.add(rem)
        assert run(METHOD,(OBJ,LINK),6000) == 0,case
        assert calls == want_calls and bytes(vm.mem_read(OBJ,4096)) == expected,case
        assert not audit or step_stores == want_stores,case
        digest.update(repr((case,calls,want_stores)).encode())
        digest.update(expected)
        parent += 1
        attempt_count += len(attempts)
        iterations[len(attempts)] = iterations.get(len(attempts),0)+1
    for extent,unit in product((0,1,2,15,16,63,64,65,481,8128,8188,32768,65535),
                               (1,2,3,8,15,16,63,64,65,512,8188,65535)):
        value = run(ALIGN,(OBJ,extent,unit),400)
        assert value == extent//unit*unit and calls == [("align",extent,unit),("quotient",extent,unit)]
        assert not step_stores
        digest.update(repr((extent,unit,value)).encode())
        direct += 1
    assert {0,1,14,15,16,17} <= remainders and max(iterations) >= 3
    return dict(stock=SHA,parent_returns=parent,align_returns=direct,alignment_attempts=attempt_count,
                attempts_per_parent=iterations,transcript_sha256=digest.hexdigest())


if __name__ == "__main__":
    image = stock(sys.argv[1])
    observed = replay(image,True)
    assert replay(image,False) == observed
    print(json.dumps(observed,indent=2,sort_keys=True))
```

### membership.py

```python
"""Check the named rotated resize table and its distinct unsigned aligner."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ALIGN, BASE, METHOD, QUOTIENT, REMAINDER, SHA, SLOT, stock

REFS = ("75337506", "a3016969")


def verify(path, index, refs):
    image = stock(path)
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    def word(va):
        return unpack_from("<I",image,va-BASE)[0]
    def op(va):
        insn, = decoder.disasm(image[va-BASE:va-BASE+4],va,count=1)
        return insn.mnemonic, insn.op_str

    header, typeinfo, name = 0x644ea2a8, 0x6451fb34, 0x63ece278
    assert (word(header),word(header+4),word(typeinfo+4),word(header+0x24)) == (0,typeinfo,name,METHOD|1)
    label = b"29ModuleSplitDecodeResizeRotate\0"
    assert image[name-BASE:name-BASE+len(label)] == label
    assert op(0x636c8282) == ("bl",f"#{ALIGN:#x}") and op(0x63c70e24) == ("bl",f"#{QUOTIENT:#x}")
    assert op(0x636c8296) == ("bl",f"#{REMAINDER:#x}") and op(0x635d9d8c) == ("bl",f"#{QUOTIENT:#x}")
    assert op(0x636c829a) == ("cmp","r1, #0xf") and op(0x636c829c) == ("bhi","#0x636c82a6")
    for pc,literal in ((0x636b4720,0x636b472c),(0x636b4708,0x636b4714)):
        assert op(pc) == ("add","r3, pc")
        assert (pc+4+word(literal)+word(literal+4)) & 0xffffffff == SLOT
    assert word(SLOT) == 0x644e9eb0

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        mapped = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size,callers in ((METHOD,302,[]),(ALIGN,16,[(0x636c8282,METHOD,"bl")])):
            assert mapped.get(va,"9R") == "9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall() == [(size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(va,)).fetchall() == callers
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            data = subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0) not in (METHOD,ALIGN) for row in map(json.loads,data.splitlines()))
        pattern = "(^|[^0-9a-f])(0x)?(636c81dc|63c70e1c)([^0-9a-f]|$)"
        hits = subprocess.run(["git","grep","-ilE",pattern,ref,"--","docs/evidence","docs/map/sources",
                               "docs/avcam-map/shards"],capture_output=True,text=True)
        assert hits.returncode == 1 and not hits.stdout and not hits.stderr
    print(json.dumps(dict(image=SHA,slot=hex(header+0x24),parent=hex(METHOD),align=hex(ALIGN),refs=refs)))


if __name__ == "__main__":
    verify(sys.argv[1],sys.argv[2],sys.argv[3:] or REFS)
```
