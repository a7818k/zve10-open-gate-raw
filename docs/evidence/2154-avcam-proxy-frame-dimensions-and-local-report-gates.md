# E2154 — Proxy-frame geometry text and adjacent report gate

The single canonical S9R `PROXYPin` format at `0x63f18b33` renders four unsigned halfwords as decimal integers. E1869 and E1923 identified the report operands and gates. E1989 ran the original descriptor-to-row writer, then read the same bytes in the original report window up to the call. This study extends those windows to the preceding report gate and the complete locally formatted string.

The first window enters at `0x6392a7b2` and stops at `0x6392a82a`. The original code writes the selected 60-byte row at `0x64359a08 + 60 × selector` from a private geometry descriptor. The native divider also writes an independently checked side value of 400 with prepared divisor 1,024. The replay checks all 17 stores, ordered source reads, and adjacent canaries. The four report fields follow this mapping.

| Descriptor offset | Row offset | Format field |
| --- | --- | --- |
| +0x2c | +0x20 | `vx` |
| +0x2e | +0x22 | `vy` |
| +0x20 | +0x14 | `rx` |
| +0x22 | +0x16 | `ry` |

The second window enters separately at `0x6392bb5c` in `0x6392add4`, using the same VM and native row bytes. The first instruction reads private context `+0x44` as an unsigned byte. When bit 0 is clear, the native branch at `0x6392bb64` skips the prior report at `0x6392bb80`. A set bit reaches the earlier report's preparation entry `0x6392bb66`, where replay stops before any preparation. The original subsequent selector predicate admits 1 and 2 among tested selectors 0–3. The native signed byte at context `+3` must be negative. Selector 2 uses the proxy format and selector 1 supplies the separate `RECPin` control format. Selectors and descriptor/context records are prepared; their upstream producers remain open.

For admitted cases the stock call at `0x6392bbd4` passes the canonical format and the first three operands in r0–r3, the last operand on stack, and the return link to `0x6392bbd8`. The original formatter reports length at `0x6393ff30`. The verifier compares all 129 bytes including the terminating zero and pad, then stops before the first handoff instruction at `0x6393f794` and checks its selector, buffer pointer and length. For example, four native operands 16, 24, 640 and 480 yield `FW: [PROXYPin] vx[16] vy[24] rx[640] ry[480]`. The fixture changes each field independently and includes high halfwords across the signed boundary. A gate or selector rejection bypasses the geometry report and stops at `0x6392bc02` without row reads or argument writes.

Each extraction completed 1,168 bounded runs. The corpus covers every context `+3` byte for each selector 0–3 with context `+0x44` bit 0 clear. It also varies bit 0, a neighboring bit, and the four geometry fields. The outcomes were 152 complete proxy strings, 152 recording controls, 792 bypasses and 72 prior-report boundaries. No writer, formatter or report continuation was substituted.

The local report begins after an earlier call at `0x6392bb58`, and the positive geometry path would continue to a further report at `0x6392bbfe` after handoff. Those boundaries remain outside this study. The S9R row remains DECOMPILED, with a narrower distinction between text formation and whole-owner behavior. `RECPin` supplies a control with no grade or note change. No image delivery or physical field meaning is inferred.

## Reproduction

Use Python, Unicorn 2.1.4 and Capstone 5.0.7. The ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Use the corrected SQLite index described by E1989, SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`. Put both scripts in one directory and run from the repository root with assertions enabled.

```sh
python -B "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python -B "$PACKET/verify.py" "$SECOND_ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The stock twin receipts match SHA-256 `5d25d6c688e238b9a0473056b61af8a9defffba7adafab5587d5cac6c394d660`. The fixture and outcome transcript hashes to `0c6fea6b9b8950933745cd713f29871c6bbc0611137d4b1710afcb7aac416157`.

### verify.py

```python
"""Replay original proxy geometry production and local formatted report."""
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
CONSUMER, REPORT, BYPASS=0x6392bb5c,0x6392bbd4,0x6392bc02
PREVIOUS, CONTINUATION=0x6392bb66,0x6392bbd8
LOGGER, FORMATTED, HANDOFF=0x6393ff0c,0x6393ff30,0x6393f794
LOCALE, INIT=0x643aa2c0,0x6455e6d4
FORMAT_CODE=(0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,
             0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
FORMAT_DATA=(0x63f18000,0x63e39000,0x63e3a000)
STATE_PAGES=(LOCALE&~4095,INIT&~4095)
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


def replay(image,selector,signed_gate,values,previous=0):
    source=bytearray(b"\x71"*0x108)
    for off,v in zip((0x2c,0x2e,0x20,0x22),values):
        pack_into("<H",source,off,v)
    pack_into("<I",source,0x104,1024)
    c=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={a&~4095 for a,_ in CODE}|{a&~4095 for a in LITERALS}|set(FORMAT_CODE+FORMAT_DATA+STATE_PAGES)
    for p in sorted(pages):
        permissions=u.UC_PROT_READ
        if p in FORMAT_CODE or any(a&~4095==p for a,_ in CODE):
            permissions|=u.UC_PROT_EXEC
        if p in STATE_PAGES:
            permissions|=u.UC_PROT_WRITE
        c.mem_map(p,4096,permissions)
        c.mem_write(p,image[p-BASE:p-BASE+4096])
    for p,perms in ((SRC,u.UC_PROT_READ),(CONTEXT,u.UC_PROT_READ),
                    (STACK,u.UC_PROT_READ|u.UC_PROT_WRITE),(ROW_BASE&~4095,u.UC_PROT_READ|u.UC_PROT_WRITE)):
        c.mem_map(p,4096,perms)
    c.mem_write(SRC,bytes(source))
    c.mem_write(CONTEXT+3,bytes([signed_gate]))
    c.mem_write(CONTEXT+0x44,bytes([previous]))
    c.mem_write(STACK,b"\xa5"*4096)
    prior=bytearray(b"\xa6"*0xf0)
    c.mem_write(ROW_BASE,bytes(prior))
    c.mem_write(SP,b"\xc6"*8)
    c.reg_write(REGS[4],SRC)
    c.reg_write(REGS[5],selector)
    c.reg_write(arm.UC_ARM_REG_SP,SP)
    writes,reads=[],[]
    phase=0
    row=ROW_BASE+0x3c*selector

    rendered={}
    expected_text=(f"FW: [{FORMATS[selector][1]}] vx[{values[0]}] vy[{values[1]}] rx[{values[2]}] ry[{values[3]}]".encode()
                   if selector in FORMATS else None)

    def code(vm,pc,size,__):
        nonlocal phase
        if phase==2:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==pc
            assert pc==REPORT or pc&~4095 in FORMAT_CODE,hex(pc)
            if pc==LOGGER:
                assert not rendered and vm.reg_read(arm.UC_ARM_REG_SP)==SP
                assert vm.reg_read(arm.UC_ARM_REG_LR)==(CONTINUATION|1)
                assert [vm.reg_read(r) for r in REGS[:4]]==[FORMATS[selector][0],*values[:3]]
                assert int.from_bytes(vm.mem_read(SP,4),"little")==values[3]
                rendered["format"]=hex(FORMATS[selector][0])
            elif pc==FORMATTED:
                assert list(rendered)==["format"]
                addr=vm.reg_read(arm.UC_ARM_REG_SP)
                length=vm.reg_read(REGS[0])
                text=bytes(vm.mem_read(addr,129))
                assert length==len(expected_text) and text==expected_text.ljust(129,b"\x00"),(length,text)
                rendered.update(length=length,text=text.hex())
            elif pc==HANDOFF:
                assert list(rendered)==["format","length","text"]
                addr=vm.reg_read(arm.UC_ARM_REG_SP)
                assert [vm.reg_read(r) for r in REGS[:3]]==[1,addr,rendered["length"]]
                assert bytes(vm.mem_read(addr,129)).hex()==rendered["text"]
                rendered["stop"]=hex(pc)
                vm.emu_stop()
            return
        assert any(lo<=pc<pc+size<=hi for lo,hi in (CODE[:2] if phase==0 else CODE[2:])),hex(pc)

    def access(_,kind,address,size,value,__):
        if phase==2:
            if kind==u.UC_MEM_WRITE:
                assert any(lo<=address<address+size<=hi for lo,hi in
                           ((STACK+0x20,SP),(LOCALE,LOCALE+54),(INIT,INIT+8))),hex(address)
            else:
                assert STACK+0x20<=address<address+size<=SP+8 or any(
                    p<=address<address+size<=p+4096 for p in (*FORMAT_CODE,*FORMAT_DATA,*STATE_PAGES)),hex(address)
            return
        if SP-128<=address<address+size<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert address in LITERALS and size==4 or (phase==0 and SRC<=address<address+size<=SRC+len(source)) or (
                phase==1 and (address in (CONTEXT+3,CONTEXT+0x44) and size==1 or row<=address<address+size<=row+0x3c)),(hex(address),size)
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
    report=not previous&1 and selector in FORMATS and signed_gate>=128
    stop=PREVIOUS if previous&1 else REPORT if report else BYPASS
    c.emu_start(CONSUMER|1,stop,count=80)
    assert c.reg_read(arm.UC_ARM_REG_PC)==stop and c.reg_read(arm.UC_ARM_REG_SP)==SP
    expected_reads=[(CONTEXT+0x44,1)]
    if not previous&1 and selector in FORMATS:
        expected_reads.append((CONTEXT+3,1))
    if report:
        assert [c.reg_read(r) for r in REGS[:4]]==[FORMATS[selector][0],*values[:3]]
        assert writes==[(SP,4,values[3])]
        first,second=LITERALS[1:3] if selector==1 else LITERALS[3:]
        expected_reads.extend([(first,4),*((row+off,2) for off in (0x20,0x22,0x14,0x16)),(second,4)])
    else:
        assert writes==[] and c.mem_read(SP,8)==b"\xc6"*8
    assert reads==expected_reads and c.mem_read(ROW_BASE,len(prior))==prior
    if report:
        phase=2
        c.emu_start(REPORT|1,0,count=48000)
        assert c.reg_read(arm.UC_ARM_REG_PC)==HANDOFF and rendered["stop"]==hex(HANDOFF)
        assert c.mem_read(STACK,32)==b"\xa5"*32 and c.mem_read(SP+4,4)==b"\xc6"*4
        assert c.mem_read(ROW_BASE,len(prior))==prior
    return selector,signed_gate,values,previous,hex(stop),rendered


def main(image):
    geometries=((16,24,640,480),(17,24,640,480),(16,25,640,480),
                (16,24,641,480),(16,24,640,481),(0x8000,0xffff,3840,2160))
    corpus=[(s,g,geometries[0],0) for s,g in product(range(4),range(256))]
    corpus.extend((s,g,v,p) for s,g,v,p in product((1,2),(127,128,255),geometries,(0,1,2,255)))
    counts={}
    digest=sha256()
    for selector,gate,geometry,previous in corpus:
        result=replay(image,selector,gate,geometry,previous)
        route=("prior-report-boundary" if previous&1 else "bypass" if not result[-1]
               else FORMATS[selector][1])
        counts[route]=counts.get(route,0)+1
        digest.update(json.dumps(result,separators=(",",":")).encode())
    print(json.dumps({"image_sha256":SHA,"cases":len(corpus),"routes":counts,
                      "transcript_sha256":digest.hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Verify the canonical proxy format and bounded original report sites."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CONSUMER, FORMATS, LOGGER, REPORT, ROW_BASE, SHA, stock

OWNER=0x6392add4
CALLS=((0x6392a7ea,0x6392a6c4,0x635d9b28),(0x6392bb58,OWNER,0x63d4040c),
       (0x6392bb80,OWNER,LOGGER),(0x6392bb86,OWNER,0x63d3d98e),(REPORT,OWNER,LOGGER),
       (0x6392bbfe,OWNER,LOGGER))
PICS=((0x6392a7b2,0x6392acd0,0x6392a7c0,ROW_BASE),
      (0x6392bb9a,0x6392bed4,0x6392bb9c,ROW_BASE),
      (0x6392bbb0,0x6392bed8,0x6392bbb2,FORMATS[1][0]),
      (0x6392bbba,0x6392bedc,0x6392bbbc,ROW_BASE),
      (0x6392bbd0,0x6392bee0,0x6392bbd2,FORMATS[2][0]))


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def insn(pc):
        return next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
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
    for load,literal,add,target in PICS:
        i=insn(load)
        register,operand=i.op_str.split(", ",1)
        assert i.mnemonic in ("ldr","ldr.w") and operand.startswith("[pc, #")
        assert ((load+4)&~3)+int(operand.split("#")[1][:-1],0)==literal
        j=insn(add)
        assert (j.mnemonic,j.op_str)==("add",register+", pc")
        assert (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff==target
    for address,mnemonic,operands in ((CONSUMER,"ldrb.w","r3, [sb, #0x44]"),
                                      (0x6392bb60,"tst.w","r3, #1"),
                                      (0x6392bb64,"beq","#0x6392bb84"),
                                      (0x6392bb8e,"ldrsb.w","r3, [sb, #3]")):
        i=insn(address)
        assert (i.mnemonic,i.op_str)==(mnemonic,operands),(address,i.mnemonic,i.op_str)
    for ref in refs:
        path="docs/avcam-map/shards/S9R_residue.json"
        d=json.loads(subprocess.check_output(["git","show",f"{ref}:{path}"],text=True))
        row,=(item for item in d["items"]["tags"] if item["tag"]=="PROXYPin")
        assert (row["strings"],row["state"])==(1,"DECOMPILED") and "E1989" in row["notes"],(ref,row)
        novel=subprocess.run(["git","grep","-il","-E","6392bb5c|6392bb80|6392bbfe",ref,"--","docs/evidence"],
                             text=True,capture_output=True)
        assert novel.returncode==1 and not novel.stdout and not novel.stderr,(ref,novel)
    return {"image_sha256":SHA,"tag_denominator":748,"format":"0x63f18b33",
            "owner":hex(OWNER),"indexed_calls":len(CALLS),"pic_bases":len(PICS),
            "prior_grades":dict.fromkeys(refs,"DECOMPILED")}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["ffd8e757","9c9d6aac"]),indent=2))
```
