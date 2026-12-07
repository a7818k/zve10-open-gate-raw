# E2127 — Original APS-C and frame-size diagnostic text

E1789 identifies the two original framing checkers, their typed comparisons and the shared crop selector. That replay ends at logger entry. The present replay verifies both sources of the shared `cap_crop_type` diagnostic through complete native formatting. It also verifies each earlier primary format and all covered quiet paths. The three S9R tags retain DECOMPILED on `ffd8e757` and `8e932fc4`.

| Owner | Exact entry | Primary report site and tag | Derived report site |
| --- | --- | --- | --- |
| `CheckSetAPSCMode` | `0x63bd99c8` | `0x63bd9a04`, `e_apsc_mode` | `0x63bd9a44` |
| `CheckSetImagerFrameSize` | `0x63bd9a64` | `0x63bd9aa0`, `e_set_img_frame_size` | `0x63bd9ae0` |

The primary compares the full saved word at `0x64407e28` or `0x64407e2c` against unsigned request byte +8. A nonzero word at +0xfc of the prepared local object forces the effective request to zero. Exact marker 1 enables the checks, while the three alternate markers return without reading the records. Primary mismatch takes priority and does not read the crop cache. It reports the saved word as signed decimal and the effective request as nonnegative decimal. The original link register points to the corresponding crop calculation continuation.

When the primary agrees, the original helper at `0x63dc42f0` derives a value from the capture-mode word, the two framing words and, in capture mode 0x1f, the prepared object. Mode 0x1f yields 1 if the object word is zero and 2 otherwise. Mode 0x20 yields 2. For other modes the value is 1 when APS-C is 2 or when APS-C and frame-size both equal 1, and 0 otherwise. The checker reads one unsigned byte at `0x64407e30`. Equality returns with restored SP. Mismatch reads the cached byte and recomputes the selector a second time before tail-branching to the formatter with the original caller LR.

The two derived sites resolve the same sole `cap_crop_type` format at `0x63f816f2` and their own source labels. The corrected generic xref table misses both sites. Membership resolves both from original PC-relative instructions. Native formatting produces, for example, `FW: LiroSeq ParamCheckErr@CheckSetAPSCMode[cap_crop_type] cur:255 req:2`. The verifier checks the raw inputs, complete 129-byte buffer, character count and handoff arguments at `0x6393f794`. That consumer does not execute. It also checks the number and width of cached-value reads and distinguishes primary-only and simultaneous staged mismatches.

Both source images reproduce 4,200 trials each. Each checker has 1,040 quiet native returns, 920 primary formatted reports and 140 derived formatted reports. Tests independently vary the framing words, capture mode, object gate and report marker. A staged wide negative saved word distinguishes signed display from the unsigned request and crop byte. Twin receipt SHA-256 is `3aa82b3891cb9ed493b6bd4876fb2c0a3783c4600a204194eb47766d9708d6ce`.

The replay uses prepared local saved fields and establishes the first report only. On a simultaneous mismatch the primary report continuation remains open after its consumer. The authentic cached-value producer remains beyond the framing-writer boundaries documented by E1789 and E1904. [E2363](2363-avcam-local-crop-cache-production-and-stable-snapshots.md) supersedes that producer conclusion through native execution of three writer suffixes and two checker entries. The helper enters two bytes before the indexed row and receives no function credit. No grade changes are proposed.

## Reproduction

Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. The two independent ILCE-6400 v2.00 ORIL extractions each contain 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Run from the repository root.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python membership.py "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite"
python membership.py "$IMAGE_B" "$INDEX_DIR/avcam_map.sqlite"
python verify.py "$IMAGE_A" > receipt.json
python verify.py "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

### verify.py

```python
"""Offline original crop selector and two checker paths, independent of service callers."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from

import unicorn as u
from unicorn import arm_const as a

SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, TABLE = 0x635c6000, 0x645773c8
HELPER, GETTER, CTXGETTER, LOGGER = 0x63dc42f0, 0x63921cc0, 0x63be0c7c, 0x6393ff0c
MSG, STACK, RET, OBJECT = 0x10000000, 0x10001000, 0x10002000, 0x10003000
CTX, HEAD = 0x64407c40, 0x6434ca54
CROP, APS, FRAME, MODE = CTX+0x1f0, CTX+0x1e8, CTX+0x1ec, CTX+0x90
FORMATTER_PAGES = (0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,
                   0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,
                   0x63ac2000,0x63ac4000,0x635d9000)
READ_PAGES = (0x63e39000,0x63e3a000,0x63ed8000,0x63f81000,0x63f86000)
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CONSUMER, FORMATTED = 0x6393f794, 0x6393ff30
REGS = (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)
ROWS = {
    0x40d2: (0x63be0e9d, 0, 0x63bd99c9, APS, "CheckSetAPSCMode", "e_apsc_mode", 0x63bd9a4a, 0x63bd9a64),
    0x40d4: (0x63be0e01, 0, 0x63bd9a65, FRAME, "CheckSetImagerFrameSize", "e_set_img_frame_size", 0x63bd9ae6, 0x63bd9b00),
}

def run(image, entry, end, literals, registers, given):
    cpu = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code = ((entry,end),(HELPER,HELPER+0x36),(GETTER,GETTER+6),(CTXGETTER,CTXGETTER+6))
    rom = (*code,(GETTER+8,GETTER+12),(CTXGETTER+8,CTXGETTER+12),literals)
    pages = {}
    def map_range(start,stop,perms,original=False):
        for page in range(start&~4095,(stop+4095)&~4095,4096):
            if page in pages:
                assert pages[page]==perms
                continue
            pages[page]=perms
            cpu.mem_map(page,4096,perms)
            if original:
                cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    for start,end in rom:
        map_range(start,end,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    fixture_ranges=((HEAD+8,HEAD+12),(OBJECT+0xfc,OBJECT+0x100),
                    (MSG+8,MSG+9),(MODE,MODE+4),(APS,APS+4),(FRAME,FRAME+4),(CROP,CROP+1))
    for page in FORMATTER_PAGES:
        map_range(page,page+4096,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for page in READ_PAGES:
        map_range(page,page+4096,u.UC_PROT_READ,True)
    for addr in (LOCALE,INIT):
        map_range(addr,addr+8,u.UC_PROT_READ|u.UC_PROT_WRITE,True)
    for lo,hi in fixture_ranges:
        map_range(lo,hi,u.UC_PROT_READ)
    map_range(STACK,STACK+4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    cpu.mem_write(HEAD+8,pack("<I",OBJECT))
    for addr, width, value in given:
        cpu.mem_write(addr,value.to_bytes(width,"little"))
    for reg,value in (*zip(REGS,registers),(a.UC_ARM_REG_SP,STACK+0x800),(a.UC_ARM_REG_LR,RET|1)):
        cpu.reg_write(reg,value)
    event={"reads":[],"pcs":[]}
    fmt = {}
    def rendered(address):
        return bytes(cpu.mem_read(address,129))
    def inst(machine,pc,size,_):
        if pc==LOGGER:
            assert not fmt
            fmt["arguments"]=[cpu.reg_read(reg) for reg in REGS]
            fmt["lr"]=cpu.reg_read(a.UC_ARM_REG_LR)
        if pc==FORMATTED:
            fmt["length"]=cpu.reg_read(REGS[0])
            fmt["buffer"]=cpu.reg_read(a.UC_ARM_REG_SP)
            fmt["raw"]=rendered(fmt["buffer"])
        if pc==CONSUMER:
            assert [cpu.reg_read(reg) for reg in REGS[:3]] == [1,fmt["buffer"],fmt["length"]]
            assert rendered(fmt["buffer"])==fmt["raw"]
            machine.emu_stop()
            return
        if not fmt:
            assert any(lo<=pc and pc+size<=hi for lo,hi in code),hex(pc)
            event["pcs"].append(pc)
        else:
            assert pc&~4095 in FORMATTER_PAGES,hex(pc)
    def mem(machine,kind,addr,width,value,_):
        if STACK<=addr and addr+width<=STACK+4096:
            return
        if fmt:
            if kind==u.UC_MEM_READ and addr&~4095 in (*READ_PAGES,*FORMATTER_PAGES,
                                                        LOCALE&~4095,INIT&~4095):
                return
            if kind==u.UC_MEM_WRITE and any(lo<=addr and addr+width<=hi for lo,hi in
                                            ((LOCALE,LOCALE+54),(INIT,INIT+8))):
                return
        assert kind==u.UC_MEM_READ
        assert any(lo<=addr and addr+width<=hi for lo,hi in (*rom,*fixture_ranges)),hex(addr)
        if any(lo<=addr and addr+width<=hi for lo,hi in fixture_ranges):
            event["reads"].append([addr,width])
    cpu.hook_add(u.UC_HOOK_CODE,inst)
    cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,mem)
    try:
        cpu.emu_start(entry|1,0,count=48000)
    except u.UcError as e:
        assert e.errno==u.UC_ERR_FETCH_UNMAPPED,str(e)
    else:
        assert cpu.reg_read(a.UC_ARM_REG_PC)==CONSUMER
    event["stop"]=cpu.reg_read(a.UC_ARM_REG_PC)
    event["regs"]=[cpu.reg_read(reg) for reg in REGS]
    if fmt:
        assert event["stop"]==CONSUMER
        event.update(stop=LOGGER,regs=fmt["arguments"],lr=fmt["lr"],
                     raw=fmt["raw"],length=fmt["length"])
    else:
        assert event["stop"]==RET and cpu.reg_read(a.UC_ARM_REG_SP)==STACK+0x800
    return event

def selector(mode, aps, frame, gate):
    if mode==0x1f:
        return 2 if gate else 1
    if mode==0x20:
        return 2
    return int(frame==1) if aps==1 else int(aps==2)

def ptr(image,fmt):
    pattern=fmt.encode()+b"\0"
    at=image.index(pattern)
    assert image.find(pattern,at+1)==-1
    return BASE+at

def signed(word):
    return word-0x100000000 if word&0x80000000 else word


def verify(image):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    assert unpack_from("<I",image,GETTER+8-BASE)[0]+GETTER+6==HEAD
    assert unpack_from("<I",image,CTXGETTER+8-BASE)[0]+CTXGETTER+6==CTX
    states=product((0,0x1f,0x20,0x1000001f),(0,1,2,0x101,0x800000ff),
                   (0,1,2,0x101,0x800000ff),(0,1,0x100))
    states=list(states)
    counts={}
    digest=sha256()
    cropfmt=ptr(image,"FW: LiroSeq ParamCheckErr@%s[cap_crop_type] cur:%d req:%d")
    for cid,(_,_,checker,own,name,tag,end,literal_end) in ROWS.items():
        nameptr=ptr(image,name)
        primaryfmt=ptr(image,f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d")
        count={"quiet":0,"primary":0,"derived":0}
        for mode,aps,frame,gate in states:
            expected=selector(mode,aps,frame,gate)
            old=aps if own==APS else frame
            for marker,request,cached in (
                (0,0xff,0xff),(2,0xff,0xff),(0x101,0xff,0xff),
                (1,old&255,expected),(1,old&255,255),
                (1,(old^1)&255,expected),(1,(old^1)&255,255)):
                r=run(image,checker&~1,end,(end,literal_end),(MSG,marker,0,0),
                      [(MODE,4,mode),(APS,4,aps),(FRAME,4,frame),(CROP,1,cached),
                       (OBJECT+0xfc,4,gate),(MSG+8,1,request)])
                if marker!=1:
                    assert r["stop"]==RET and not r["reads"]
                    count["quiet"]+=1
                    continue
                effective=0 if gate else request
                if old != effective:
                    label,fmt,lhs,rhs=tag,primaryfmt,old,effective
                    assert HELPER not in r["pcs"] and [CROP,1] not in r["reads"]
                    assert r["lr"]==(0x63bd9a09 if own==APS else 0x63bd9aa5)
                    count["primary"]+=1
                elif cached != expected:
                    label,fmt,lhs,rhs="cap_crop_type",cropfmt,cached,expected
                    assert r["pcs"].count(HELPER)==2
                    assert r["reads"].count([CROP,1])==2
                    assert r["lr"]==RET|1
                    count["derived"]+=1
                else:
                    assert r["stop"]==RET and r["pcs"].count(HELPER)==1
                    assert r["reads"].count([CROP,1])==1
                    count["quiet"]+=1
                    continue
                assert r["stop"]==LOGGER and r["regs"]==[fmt,nameptr,lhs,rhs]
                text=f"FW: LiroSeq ParamCheckErr@{name}[{label}] cur:{signed(lhs)} req:{signed(rhs)}".encode()
                assert r["length"]==len(text) and r["raw"]==text.ljust(129,b"\0")
                digest.update(text+b"\0")
        counts[hex(cid)]=count
    return {"image_sha256":SHA,"cases":sum(sum(c.values()) for c in counts.values()),
            "counts":counts,"reports_sha256":digest.hexdigest()}


if __name__=="__main__":
    import sys
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Verify the exact stock framing-report sites and both baseline grades."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

from verify import BASE, HELPER, LOGGER, ROWS, SHA, ptr


def check(image, index, refs):
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    decoder=Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(address):
        insn=next(decoder.disasm(image[address-BASE:address-BASE+4],address))
        return insn.mnemonic,insn.op_str

    def pic(load, add, register):
        mnemonic,operands=op(load)
        assert mnemonic=="ldr" and operands.startswith(f"{register}, [pc, #")
        assert op(add)==("add",f"{register}, pc")
        literal=((load+4)&~3)+int(operands.split("#")[1][:-1],0)
        return (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff

    expected={tag:("DECOMPILED",1) for tag in
              ("cap_crop_type","e_apsc_mode","e_set_img_frame_size")}
    sites={}
    assert ptr(image,"FW: LiroSeq ParamCheckErr@%s[cap_crop_type] cur:%d req:%d")==0x63f816f2
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        assert not db.execute("select size from function where va=?",(HELPER,)).fetchall()
        assert db.execute("select size from function where va=?",(HELPER+2,)).fetchall()==[(52,)]
        for (cid,(_,_,checker,_,name,tag,_,_)),primary in zip(ROWS.items(),(0x63bd99f8,0x63bd9a94)):
            entry=checker&~1
            assert db.execute("select size from function where va=?",(entry,)).fetchall()==[(156,)]
            derived=primary+0x24
            assert op(primary)==("cmp","r2, r3")
            assert op(primary+12)==("bl",f"#{LOGGER:#x}")
            primary_fmt=ptr(image,f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d")
            assert pic(primary+4,primary+8,"r0")==primary_fmt
            assert pic(primary+6,primary+10,"r1")==ptr(image,name)
            assert op(derived-8)==("ldrb.w","r5, [r4, #0x1f0]")
            assert op(derived-4)==("bl",f"#{HELPER:#x}")
            assert op(derived)==("cmp","r5, r0")
            assert op(derived+0x14)==("bl",f"#{HELPER:#x}")
            assert pic(derived+0x18,derived+0x1c,"r1")==ptr(image,name)
            assert pic(derived+0x20,derived+0x22,"r0")==0x63f816f2
            assert op(derived+0x28)==("b.w",f"#{LOGGER:#x}")
            assert db.execute("select string_va from string_tag where tag=?",(tag,)).fetchall()==[(primary_fmt,)]
            sites[hex(cid)]=[hex(primary+12),hex(derived+0x28)]
        assert db.execute("select string_va from string_tag where tag='cap_crop_type'").fetchall()==[(0x63f816f2,)]
        assert not db.execute("select function_va from string_ref where string_va=0x63f816f2").fetchall()
    for ref in refs:
        rows=json.loads(subprocess.check_output(
            ["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))["items"]["tags"]
        assert {r["tag"]:(r["state"],r["strings"]) for r in rows if r["tag"] in expected}==expected
    return {"prior_revisions":refs,"held_tags":expected,"original_report_sites":sites}


if __name__=="__main__":
    print(json.dumps(check(Path(sys.argv[1]).read_bytes(),sys.argv[2],
                           sys.argv[3:] or ["ffd8e757","8e932fc4"]),indent=2))
```
