# E1973 — CompFace initialization and no-body report sites

The stock ILCE-6400 v2.00 ORIL image contains 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E1801 and E1923 verify the local stabilization and expiry report windows. The corrected first-party index contains exactly four formats under the S9R tag `CompFace`. The replay below adds native report-preparation witnesses for the other two. It retains LOCATED.

| Format address | Exact text | Original exclusive report stop | Source line |
| --- | --- | --- | --- |
| `0x63f6f860` | `[CompFace] init` | `0x63b04e48` | `0x63` |
| `0x63f6f870` | `[CompFace] Human body is not detected!!` | `0x63b04eec` | `0xf1` |
| `0x63f6f8ce` | `[CompFace] Expired` | `0x63b05062` (E1923) | `0xd0` |
| `0x63f6f8e1` | `[CompFace] Stabilization mode (%d th time/%d)` | `0x63b0507e` (E1801) | `0xd5` |

The init replay enters at `0x63b04e34`, the Thumb pointer stored in the image at `0x64502348`. The original loads the format and source pointers by PC-relative calculations. It saves r0, r1, r4 and LR, places the format at the live SP, and reaches the report call with r0=1, r1=15, r2=0x63 and r3 pointing to `FC/Alg/complemental_person/complemental_person_impl.cpp`. The index labels the push at `0x63b04e38` as the call owner. This replay begins two instructions before that push. No downstream callback or live constructor dispatch was executed.

The no-body replay enters at `0x63b04ec8`, reached by the direct call at `0x63b05034` in E1801's enclosing method. The original runs `0x63d9c08c` and its native tail unmodified. The helper reads the words at +0x18 and +8 from the record supplied in the third parameter and returns 1 for equality, 0 otherwise. This is a local record predicate. How the record is populated and whether its words encode a range remain open.

When the words match, the original reaches its report call with r0=1, r1=15, r2=0xf1, the same source pointer in r3 and the format at live SP. When the words differ, the original takes the zero branch at `0x63b04ed8` and the replay stops at `0x63b04ef2`, before the next path's first instruction. The 25 prepared record cases vary all four bytes of the compared words across five equal and 20 unequal cases, including apparently equal low bytes with unequal full words. The verifier checks exact reads, saved stack writes, report fields and exclusive endpoints. Neither report executes.

Together with E1801 and E1923, this identifies a native report preparation for each of the four indexed formats. The upstream record producer, init callbacks and complete face-state transitions remain outside the evidence. These format witnesses add no function or maturity credit.

## Reproduction

Place the two accompanying Python files together and set `PACKET` to their directory. Run from the repository root with Python, Unicorn 2.1.4 and Capstone 5.0.7. Use independently extracted local stock images and the corrected SQLite index. Optional Git revisions after the index check the exact prior tag row and newly verified addresses against peer documentation.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 21ac1d48
```

The twin receipts match SHA-256 `0983c5a3fc3441dfaca6ad83b01da3f886233ba341446a327332c617b5abe105`.

### verify.py

```python
"""Replay the two remaining exact stock CompFace report preparations."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INIT, EMPTY = 0x63b04e34, 0x63b04ec8
INIT_STOP, EMPTY_STOP, BODY_STOP = 0x63b04e48, 0x63b04eec, 0x63b04ef2
HELPER, EQUAL = 0x63d9c08c, 0x63d9c07e
REPORTER, SOURCE = 0x63dac866, 0x63f6f828
FORMATS = {
    0x63f6f860:"[CompFace] init",
    0x63f6f870:"[CompFace] Human body is not detected!!",
    0x63f6f8ce:"[CompFace] Expired",
    0x63f6f8e1:"[CompFace] Stabilization mode (%d th time/%d)",
}
SRC = "FC/Alg/complemental_person/complemental_person_impl.cpp"
STACK, OBJ, RECORD, RET = (0x15000000+0x1000*i for i in range(4))
SP = STACK+0x800
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]


def image_text(image,address):
    return image[address-BASE:address-BASE+128].split(b"\x00",1)[0].decode("ascii")


def stock(path):
    image=Path(path).read_bytes()
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert image_text(image,SOURCE)==SRC
    assert all(image_text(image,a)==text for a,text in FORMATS.items())
    return image


def replay(image, init, left, right, offset):
    entry=INIT if init else EMPTY
    end=INIT_STOP if init else EMPTY_STOP if left==right else BODY_STOP
    code=((INIT,INIT_STOP),) if init else ((EMPTY,BODY_STOP),(EQUAL,HELPER+12))
    literals=(0x63b04e64,0x63b04e68) if init else (0x63b0500c,0x63b05010)
    record=RECORD+offset
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({a&~4095 for a,_ in code}|{a&~4095 for a in literals}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(STACK,b"\xa5"*4096)
    vm.mem_map(OBJ,4096,u.UC_PROT_READ)
    vm.mem_map(RECORD,4096,u.UC_PROT_READ)
    vm.mem_write(record+8,pack("<I",left))
    vm.mem_write(record+0x18,pack("<I",right))
    for i,reg in enumerate(REG):
        vm.reg_write(reg,(OBJ,OBJ+0x40,record)[i] if i<3 else 0x76540000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,writes,trace=[],[],[]

    def instruction(_vm,pc,size,_):
        assert any(a<=pc<pc+size<=z for a,z in code),hex(pc)
        trace.append(pc)

    def access(_vm,kind,address,size,value,_):
        assert size==4,(hex(address),size)
        if kind==u.UC_MEM_READ:
            assert address in (*literals,record+8,record+0x18),hex(address)
            reads.append(address)
        else:
            assert SP-144<=address<SP
            writes.append(address)

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(entry|1,end,count=64)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==end
    live_sp=SP-(16 if init else 144)
    assert vm.reg_read(arm.UC_ARM_REG_SP)==live_sp
    assert vm.reg_read(REG[4])==(OBJ if init else 0 if left==right else OBJ+0x40)
    reporting=end!=BODY_STOP
    assert reads==([] if init else [record+0x18,record+8])+(list(literals) if reporting else [])
    expected_saves=list(range(SP-(16 if init else 20), SP, 4))
    assert writes==expected_saves+([live_sp] if reporting else [])
    if reporting:
        fmt=0x63f6f860 if init else 0x63f6f870
        assert [vm.reg_read(r) for r in REG[:4]]==[1,15,0x63 if init else 0xf1,SOURCE]
        assert unpack("<I",vm.mem_read(live_sp,4))==(fmt,)
    else:
        assert vm.reg_read(REG[0])==0
        assert vm.mem_read(live_sp,4)==b"\xa5"*4
    assert (HELPER in trace)==(not init) and (EQUAL in trace)==(not init)
    return [init,left,right,offset,end,reads,writes]


def main(image):
    cases=[replay(image,True,0,0,0)]
    values=(0,1,0x00010001,0x80000000,0xffffffff)
    for i,(left,right) in enumerate(product(values,repeat=2)):
        cases.append(replay(image,False,left,right,4*i))
    print(json.dumps({"image_sha256":SHA,"init_stops":1,"no_body_report_stops":5,
                      "unequal_nonreport_stops":20,
                      "trace_summary_sha256":sha256(json.dumps(cases).encode()).hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Check all exact CompFace formats, the newly measured native edges and prior grade."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import (BASE, SHA, FORMATS, SOURCE, INIT, INIT_STOP, EMPTY, EMPTY_STOP,
                    BODY_STOP, HELPER, EQUAL, REPORTER, stock)

SHARD = "docs/avcam-map/shards/S9R_residue.json"
CALLS = ((INIT_STOP,0x63b04e38,REPORTER),(EMPTY_STOP,EMPTY,REPORTER),
         (0x63b04ed4,EMPTY,HELPER),(0x63b05034,0x63b0501c,EMPTY),
         (0x63b05062,0x63b0501c,REPORTER),(0x63b0507e,0x63b0501c,REPORTER))


def check(image,database,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(pc):
        return next(d.disasm(image[pc-BASE:pc-BASE+4],pc))

    uri=Path(database).resolve().as_uri()+"?mode=ro"
    with sqlite3.connect(uri,uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        assert db.execute("SELECT string_va FROM string_tag WHERE tag='CompFace' ORDER BY string_va").fetchall()==[
            (address,) for address in FORMATS]
        for va,text in FORMATS.items():
            assert db.execute("SELECT text FROM string WHERE va=?",(va,)).fetchall()==[(text,)]
        for site,owner,target in CALLS:
            assert db.execute("SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",
                              (site,owner,target)).fetchall()==[("bl",)]
            i=insn(site)
            assert (i.mnemonic,int(i.op_str[1:],0))==("bl",target)

    for site,literal,add,target in ((INIT,0x63b04e64,0x63b04e3a,0x63f6f860),
        (0x63b04e40,0x63b04e68,0x63b04e46,SOURCE),
        (0x63b04eda,0x63b0500c,0x63b04ee2,0x63f6f870),
        (0x63b04ee6,0x63b05010,0x63b04eea,SOURCE),
        (0x63b05052,0x63b0515c,0x63b05058,0x63f6f8ce)):
        i=insn(site)
        assert i.mnemonic=="ldr" and i.op_str.startswith("r3, [pc, #")
        assert ((site+4)&~3)+int(i.op_str.split("#")[1][:-1],0)==literal
        assert insn(add).op_str=="r3, pc"
        assert (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff==target
    for pc,mnemonic,operand in ((0x63b04ed8,"cbz",f"r0, #{BODY_STOP:#x}"),
                                (0x63d9c094,"b.w",f"#{EQUAL:#x}")):
        i=insn(pc)
        assert (i.mnemonic,i.op_str)==(mnemonic,operand)
    assert unpack_from("<I",image,0x64502348-BASE)==(INIT|1,)
    for ref in refs:
        blob=subprocess.check_output(["git","show",f"{ref}:{SHARD}"],text=True)
        row,=(r for r in json.loads(blob)["items"]["tags"] if r["tag"]=="CompFace")
        assert (row["strings"],row["state"])==(4,"LOCATED")
        hits=subprocess.run(["git","grep","-il","-E","63b04e34|63b04ec8|63f6f860|63f6f870",ref,"--","docs"],
                            text=True,capture_output=True)
        assert hits.returncode==1 and not hits.stdout,(ref,hits.stdout,hits.stderr)
    print(json.dumps({"image_sha256":SHA,"tag":"CompFace","shard":"9R",
                      "formats":[hex(a) for a in FORMATS],"checked_refs":refs,
                      "native_calls":[[hex(x) for x in call] for call in CALLS]},indent=2))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["21ac1d48"])
```
