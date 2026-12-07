# E2282 — Still-image MakerNote format decision

E2156 left the single S9R `NotifyStillInfo` format at LOCATED. This evidence checks the complete local decision in its 568-byte stock owner, `0x638d10dc`. It verifies the ordinary preparation handoff, the no-output bypass and the format operand at the report boundary.

The original loads the 32-bit format word from r4+0x3c at `0x638d11d6`. The next three instructions bypass when `u32(format − 1) > 1`. For every 32-bit word, the only values that avoid that bypass are 1 and 2. For these two values, code adds 0x6600 to r4 and loads the word at offset 0x2c from that base, or r4+0x662c. An unsigned format outside 1 and 2 goes directly to `0x638d11f8` without reading this second field or resolving the format string.

With format 1 or 2 and a nonzero second word, the original reaches `0x638d11ea` with r0 equal to the incoming r5 and r1 equal to the record pointer from r4. A zero second word instead reaches `0x638d11f4` with r0 pointing to the original format at `0x63f0c8e9` and r1 retaining the loaded format word for the single `%d`. Both stop addresses are the unexecuted BL instructions. The bypass is also checked at its original destination before the next instruction. All three cases preserve the private record, SP, LR and r4–r12. The verifier checks r0–r3 against the corresponding branch, exact ordered reads and the absence of writes.

Replay begins immediately after the earlier BL at `0x638d11d2` to `0x63ce57b8`. It stages r4, r5 and the private record. It does not supply an earlier call result. The format is loaded by original code from that record and never supplied directly in r1. The record's earlier production, the numeric names for format values 1 and 2, the subsequent calls and the formatted or rendered message remain unverified. Each stock extraction checks 72 cases, including 60 bypasses, 8 data-present handoffs and 4 report-operand handoffs.

The proposal advances only the one canonical tag from LOCATED to DECOMPILED for its local report predicate and operand. The original owner, ordinary preparation target and report target receive no function credit. Membership confirms the exact stock format, original PC-relative reference and both branch edges. The tag remains singleton and LOCATED at both frozen baselines and the locally checked peer heads through #636.

## Reproduction

Save both scripts under PACKET. Run with Python assertions, Capstone, Unicorn and the corrected 58,144-row index. Both stock ILCE-6400 v2.00 ORIL extractions contain 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Matching receipt SHA-256 is `44d2d34fa057900b2b7bef1241ea1f3bfe28d8c05f9e0e012e1eab0ccc192650`.

### verify.py

```python
"""Replay the original local still-format decision, stopping before each callee."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
START, PREPARE, REPORT, SKIP = 0x638d11d6, 0x638d11ea, 0x638d11f4, 0x638d11f8
FMT = 0x63f0c8e9
TEXT = b"FW: ERROR!:[NotifyStillInfo] <p_public_makernote_raw=0,stl_file_format=%d>"
REC, OTHER, STACK = 0x23c00000, 0x23d00000, 0x23e00000
SP = STACK+0x800
REGS = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    assert image[FMT-BASE:FMT-BASE+len(TEXT)+1]==TEXT+b"\0"
    return image


def verify(image):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    page = START & ~4095
    vm.mem_map(page,4096,u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for ptr, size in ((REC,0x7000),(OTHER,4096),(STACK,4096)):
        vm.mem_map(ptr,size,u.UC_PROT_READ | u.UC_PROT_WRITE)
    stops = {PREPARE:"present", REPORT:"report", SKIP:"bypass"}
    reads, route = [], []
    digest = sha256()

    def code(cpu,pc,size,_):
        assert START<=pc<pc+size<=SKIP+4, hex(pc)
        if pc in stops:
            route.append(stops[pc])
            cpu.emu_stop()

    def memory(cpu,kind,addr,size,value,_):
        assert kind==u.UC_MEM_READ, hex(addr)
        reads.append((addr,size))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    count = Counter()
    for raw_format, ptr, salt in product(
            (*range(8),0x7fffffff,0x80000000,0xfffffffe,0xffffffff),
            (0,OTHER,OTHER+0x40), (0x31,0x79)):
        record = bytearray([salt])*0x7000
        pack_into("<I",record,0x3c,raw_format)
        pack_into("<I",record,0x662c,ptr)
        stack = bytes([salt^255])*4096
        vm.mem_write(REC,bytes(record))
        vm.mem_write(STACK,stack)
        regs = [0x31102000+i for i in range(13)]
        regs[4:6] = [REC,OTHER+0x80]
        for reg, value in zip(REGS,regs):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,0x231001)
        reads.clear()
        route.clear()
        vm.emu_start(START|1,SKIP+4,count=25)
        expect = PREPARE if raw_format in (1,2) and ptr else REPORT if raw_format in (1,2) else SKIP
        assert route==[stops[expect]] and vm.reg_read(arm.UC_ARM_REG_PC)==expect
        want_reads = [(REC+0x3c,4)]
        if raw_format in (1,2):
            want_reads += [(REC+0x662c,4)]
        if expect==REPORT:
            want_reads += [(0x638d1310,4)]
        assert reads==want_reads
        args = [vm.reg_read(reg) for reg in REGS[:4]]
        assert args == ({
            PREPARE:[OTHER+0x80, REC, regs[2], ptr],
            REPORT:[FMT, raw_format, regs[2], 0],
            SKIP:[regs[0], raw_format, regs[2], (raw_format-1)&0xffffffff],
        }[expect])
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and vm.reg_read(arm.UC_ARM_REG_LR)==0x231001
        assert [vm.reg_read(reg) for reg in REGS[4:]]==regs[4:]
        assert vm.mem_read(REC,0x7000)==record and vm.mem_read(STACK,4096)==stack
        count[route[0]] += 1
        digest.update(repr((raw_format,ptr,salt,expect,reads,args)).encode())
    return dict(image=SHA, cases=dict(count), format=TEXT.decode("ascii"), trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Authenticate the sole still-info format and its original local decision."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, FMT, PREPARE, REPORT, SHA, SKIP, START, TEXT, stock

TAG = "NotifyStillInfo"
OWNER = 0x638d10dc
SHARD = "docs/avcam-map/shards/S9R_residue.json"


def check(image,index,refs):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(pc):
        insn, = decoder.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic, insn.op_str

    for pc, want in {
        START:("ldr","r1, [r4, #0x3c]"),0x638d11d8:("subs","r3, r1, #1"),
        0x638d11da:("cmp","r3, #1"),0x638d11dc:("bhi",f"#{SKIP:#x}"),
        0x638d11e2:("ldr","r3, [r3, #0x2c]"),0x638d11e4:("cbz","r3, #0x638d11f0"),
        0x638d11f0:("ldr","r0, [pc, #0x11c]"),0x638d11f2:("add","r0, pc"),
        PREPARE:("bl","#0x638aaf6c"),REPORT:("bl","#0x6393ff0c"),SKIP:("add.w","r5, r4, #0x6600"),
    }.items():
        assert op(pc)==want, (hex(pc),op(pc),want)
    assert (unpack_from("<I",image,0x638d1310-BASE)[0]+0x638d11f6)&0xffffffff==FMT
    assert image.count(TEXT+b"\0")==1
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchall()==[(SHA,)]
        assert db.execute("select string_va from string_tag where tag=?", (TAG,)).fetchall()==[(FMT,)]
        assert db.execute("select text from string where va=?", (FMT,)).fetchall()==[(TEXT.decode("ascii"),)]
        assert db.execute("select size,region,origins from function where va=?", (OWNER,)).fetchall()==[
            (568,"code","prologue")]
        for site,target in ((PREPARE,0x638aaf6c),(REPORT,0x6393ff0c)):
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchall()==[
                (OWNER,target,"bl")]
    for ref in refs:
        shard = json.loads(subprocess.check_output(["git","show",f"{ref}:{SHARD}"]))
        row, = [r for r in shard["items"]["tags"] if r["tag"]==TAG]
        assert shard["domain"]=="9R" and (row["strings"],row["state"])==(1,"LOCATED")
    print(json.dumps(dict(image=SHA,tag=TAG,format=hex(FMT),owner=hex(OWNER),refs=refs),sort_keys=True))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ("b0716cbf","469bb949"))
```
