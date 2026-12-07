# E1989 — Recording and proxy report geometry

The packaged ILCE-6400 v2.00 ORIL image at `0x635c6000` contains 16,674,456 bytes and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index and main `e888e0ba` assign one format each to `RECPin` in S2A and `PROXYPin` in S9R. E1913 located the recording format. E1869 and E1923 measured original report operands and gates from a prepared row. This packet supplies the missing native local writer for both rows.

The producer window starts at `0x6392a7b2` inside `0x6392a6c4`. Prepared registers provide the descriptor at r4 and row index at r5. At `0x6392a7c0`, original PC-relative code resolves the base `0x64359a08`. The next instruction computes `base + 60 × index`. Original halfword loads and stores populate the four fields below, alongside the other local fields. The verifier checks all 17 memory stores in order and the exact source and literal reads. It runs the native divider with a prepared positive divisor of 1,024 and verifies the neighboring halfword quotient 400. The exclusive stop is `0x6392a82a`.

| Descriptor offset | Row offset | Report operand |
| --- | --- | --- |
| +0x2c | +0x20 | `vx` in r1 |
| +0x2e | +0x22 | `vy` in r2 |
| +0x20 | +0x14 | `rx` in r3 |
| +0x22 | +0x16 | `ry` as a u32 word at live SP |

The following replay starts separately at `0x6392bb84` inside the report owner `0x6392add4`, using the same VM and the exact bytes the first window wrote. Original selector and signed context predicates precede the reads. A negative signed context byte at +3 with selector 1 chooses the recording row and format at `0x63f18b0a`. With selector 2, it chooses the proxy row and format at `0x63f18b33`. Both formats use the identical field widths and operand order. The original report call at `0x6392bbd4` is the exclusive stop. Selector or sign rejection stops at `0x6392bc02`; there are no row reads or argument writes on those tested paths.

The two original windows are independently entered. The driver carries only the prepared selector and native row bytes forward between them. Each of the 96 cases checks row canaries, the source and destination spans, the original read and write sequence, and the final report arguments or bypass. The corpus produces 12 recording reports, 12 proxy reports, and 72 bypasses. It uses all selectors 0 through 3 and signed-byte controls 0, 127, −128 and −1 with independently chosen four-field geometries.

The evidence supports DECOMPILED for the recording and proxy report tags in their respective shards. The proof covers descriptor-to-row production and row-to-report consumption. It leaves the higher-level descriptor producer, selector lifetime, units behind the field labels, reporter body and image delivery outside the contract. No function score changes.

## Reproduction

Use Python with Unicorn 2.1.4 and Capstone 5.0.7. Place `verify.py` and `membership.py` together under `PACKET`. Use two separate local stock extractions. Supply the corrected first-party SQLite index for this image. Run membership from the repository root. Optional further Git refs verify exact baseline grades and absence of prior native writer evidence. The local membership run checked main and #405, #407 and #408.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" e888e0ba
```

The twin receipts match SHA-256 `6e39334679e2441e150f0d1e9bf39ed3052ad2a9381d15eb3a57db613a1b0603`.

### verify.py

```python
"""Replay original recording/proxy geometry production and report operands."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
PRODUCER, PRODUCER_END=0x6392a7b2,0x6392a82a
CONSUMER, REPORT, BYPASS=0x6392bb84,0x6392bbd4,0x6392bc02
ROW_BASE=0x64359a08
SRC,STACK,CONTEXT=0x17000000,0x17001000,0x17002000
SP=STACK+0x800
FORMATS={1:(0x63f18b0a,"RECPin"),2:(0x63f18b33,"PROXYPin")}
REGS=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE=((PRODUCER,PRODUCER_END),(0x635d9b28,0x635da022),(CONSUMER,REPORT),(0x63d3d98e,0x63d3d99a))
LITERALS=(0x6392acd0,0x6392bed4,0x6392bed8,0x6392bedc,0x6392bee0)


def stock(path):
    b=Path(path).read_bytes()
    assert __debug__ and len(b)==16_674_456 and sha256(b).hexdigest()==SHA
    for va,label in FORMATS.values():
        expected=f"FW: [{label}] vx[%d] vy[%d] rx[%d] ry[%d]".encode()+b"\0"
        assert b[va-BASE:va-BASE+len(expected)]==expected
    return b


def replay(image,selector,signed_gate,values):
    source=bytearray(b"\x71"*0x108)
    for off,v in zip((0x2c,0x2e,0x20,0x22),values):
        pack_into("<H",source,off,v)
    pack_into("<I",source,0x104,1024)
    c=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={a&~4095 for a,_ in CODE}|{a&~4095 for a in LITERALS}
    for p in sorted(pages):
        c.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        c.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,perms in ((SRC,u.UC_PROT_READ),(CONTEXT,u.UC_PROT_READ),
                    (STACK,u.UC_PROT_READ|u.UC_PROT_WRITE),(ROW_BASE&~4095,u.UC_PROT_READ|u.UC_PROT_WRITE)):
        c.mem_map(p,4096,perms)
    c.mem_write(SRC,bytes(source))
    c.mem_write(CONTEXT+3,bytes([signed_gate]))
    prior=bytearray(b"\xa6"*0xf0)
    c.mem_write(ROW_BASE,bytes(prior))
    c.mem_write(SP,b"\xc6"*8)
    c.reg_write(REGS[4],SRC)
    c.reg_write(REGS[5],selector)
    c.reg_write(arm.UC_ARM_REG_SP,SP)
    writes,reads=[],[]
    phase=0
    row=ROW_BASE+0x3c*selector

    def code(_,pc,size,__):
        assert any(lo<=pc<pc+size<=hi for lo,hi in (CODE[:2] if phase==0 else CODE[2:])),hex(pc)

    def access(_,kind,address,size,value,__):
        if SP-128<=address<address+size<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert address in LITERALS and size==4 or (phase==0 and SRC<=address<address+size<=SRC+len(source)) or (
                phase==1 and (address==CONTEXT+3 and size==1 or row<=address<address+size<=row+0x3c)),(hex(address),size)
            reads.append((address,size))
        else:
            assert (phase==0 and row<=address<address+size<=row+0x3c) or (
                phase==1 and address==SP and size==4),(hex(address),size)
            writes.append((address,size,value&((1<<(8*size))-1)))

    c.hook_add(u.UC_HOOK_CODE,code)
    c.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    c.emu_start(PRODUCER|1,PRODUCER_END,count=400)
    assert c.reg_read(arm.UC_ARM_REG_PC)==PRODUCER_END and c.reg_read(arm.UC_ARM_REG_SP)==SP
    src_word=lambda n: int.from_bytes(source[n:n+2],"little")
    expected_writes=[
        (0x10,1,source[0x1e]),(0x13,1,0),(0x11,1,source[0x1f]),(0x18,2,src_word(0x24)),
        (0x1a,2,src_word(0x26)),(0x14,2,values[2]),(0x16,2,values[3]),(0x38,2,400),
        (0x1e,2,src_word(0x2a)),(0x1c,2,src_word(0x28)),(0x20,2,values[0]),
        (0x24,2,src_word(0x30)),(0x22,2,values[1]),(0x26,2,src_word(0x32)),
        (0x2a,2,src_word(0x36)),(0x2c,1,0),(0x2d,1,0),
    ]
    assert writes==[(row+off,n,v) for off,n,v in expected_writes],writes
    for off,n,v in expected_writes:
        start=row-ROW_BASE+off
        prior[start:start+n]=v.to_bytes(n,"little")
    assert c.mem_read(ROW_BASE,len(prior))==prior
    desc_reads=((0x1e,1),(0x1f,1),(0x24,2),(0x26,2),(0x104,4),(0x20,2),(0x2a,2),
                (0x22,2),(0x2c,2),(0x28,2),(0x30,2),(0x2e,2),(0x32,2),(0x36,2),(0x34,2))
    assert reads==[(0x6392acd0,4),*((SRC+off,n) for off,n in desc_reads)],reads
    reads.clear()
    writes.clear()
    phase=1
    c.reg_write(REGS[5],selector)
    c.reg_write(REGS[9],CONTEXT)
    report=selector in FORMATS and signed_gate>=128
    stop=REPORT if report else BYPASS
    c.emu_start(CONSUMER|1,stop,count=80)
    assert c.reg_read(arm.UC_ARM_REG_PC)==stop and c.reg_read(arm.UC_ARM_REG_SP)==SP
    expected_reads=[(CONTEXT+3,1)] if selector in FORMATS else []
    if report:
        assert [c.reg_read(r) for r in REGS[:4]]==[FORMATS[selector][0],*values[:3]]
        assert writes==[(SP,4,values[3])]
        first,second=LITERALS[1:3] if selector==1 else LITERALS[3:]
        expected_reads.extend([(first,4),*((row+off,2) for off in (0x20,0x22,0x14,0x16)),(second,4)])
    else:
        assert writes==[] and c.mem_read(SP,8)==b"\xc6"*8
    assert reads==expected_reads and c.mem_read(ROW_BASE,len(prior))==prior
    return [selector,signed_gate,values,hex(stop)]


def main(image):
    values=((16,24,640,480),(34,61,1280,720),(81,29,1920,1080),
            (61,123,2880,1440),(91,44,3840,2160),(777,387,5472,3080))
    outcomes=[replay(image,row,gate,v) for row,gate,v in product(range(4),(0,127,128,255),values)]
    print(json.dumps({"image_sha256":SHA,"cases":len(outcomes),"record_reports":12,"proxy_reports":12,"bypass":72,
      "outcome_sha256":sha256(json.dumps(outcomes).encode()).hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Verify exact format membership and stock address flow for two geometry tags."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, FORMATS, PRODUCER, REPORT, ROW_BASE, SHA, stock

SHARDS={1:"S2A_mode_sequencer",2:"S9R_residue"}
CALLS=((0x6392a7ea,0x6392a6c4,0x635d9b28),(0x6392bb86,0x6392add4,0x63d3d98e),
       (REPORT,0x6392add4,0x6393ff0c),(0x638f922a,0x638f8fb0,0x6392add4))
PIC=((PRODUCER,0x6392acd0,0x6392a7c0,ROW_BASE),
     (0x6392bb9a,0x6392bed4,0x6392bb9c,ROW_BASE),(0x6392bbb0,0x6392bed8,0x6392bbb2,FORMATS[1][0]),
     (0x6392bbba,0x6392bedc,0x6392bbbc,ROW_BASE),(0x6392bbd0,0x6392bee0,0x6392bbd2,FORMATS[2][0]))


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(pc):
        return next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        assert db.execute("SELECT count(DISTINCT tag) FROM string_tag").fetchone()==(748,)
        for address,tag in FORMATS.values():
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(address,)]
        for site,owner,target in CALLS:
            assert db.execute("SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",
                              (site,owner,target)).fetchall()==[("bl",)]
            i=insn(site)
            assert (i.mnemonic,int(i.op_str[1:],0))==("bl",target)
    for load,literal,add,target in PIC:
        i=insn(load)
        register,operand=i.op_str.split(", ",1)
        assert i.mnemonic in ("ldr","ldr.w") and operand.startswith("[pc, #")
        assert ((load+4)&~3)+int(operand.split("#")[1][:-1],0)==literal
        j=insn(add)
        assert (j.mnemonic,j.op_str)==("add",register+", pc")
        assert (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff==target
    assert (insn(0x6392a7c2).mnemonic,insn(0x6392a7c2).op_str)==("mla","r6, sl, r5, r6")
    for ref in refs:
        for selector,(_,tag) in FORMATS.items():
            name=SHARDS[selector]
            d=json.loads(subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/shards/{name}.json"],text=True))
            row,=(item for item in d["items"]["tags"] if item["tag"]==tag)
            assert (row["strings"],row["state"])==(1,"LOCATED"),(ref,tag)
        matches=subprocess.run(["git","grep","-il","-E","6392a7b2|6392a7c0|6392a80c",ref,"--","docs/evidence"],
                               text=True,capture_output=True)
        assert matches.returncode==1 and not matches.stdout,(ref,matches.stdout,matches.stderr)
    print(json.dumps({"image_sha256":SHA,"tag_denominator":748,
                      "rows":[[tag,SHARDS[i],hex(va)] for i,(va,tag) in FORMATS.items()],
                      "prior":"LOCATED","indexed_calls":len(CALLS),"pic_bases":len(PIC),"refs":refs},
                     indent=2))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["e888e0ba"])
```
