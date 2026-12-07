# E2162 — Color-grid size and class presets

Two original S9R routines select local color-grid presets from the same saved byte. The indexed color-grid caller at `0x63ac716e` calls both. It also uses the color-record getter at `0x63d8d396` associated with E2141. At `0x63ac71cc` the caller invokes the 58-byte size selector `0x63d91f40`. It stores the returned low halfword at SP+0x50 and the high halfword at SP+0x52. At `0x63ac7736` it invokes the 28-byte class selector `0x63ae6098`. The native caller subtracts one, narrows to a byte, and lets classes one and two index two numerical byte tables. The private observations below end at the two selector returns.

Both original routines call `0x63b37edc` once. That helper reads unsigned byte `0x6449a9da`, maps value 3 to zero, stores an unsigned byte to `0x6449a9d0`, then reads the byte back for the selector. All other tested values pass through. The helper's two PC-relative destination arms resolve to the same stock address. The verifier pins those resolutions and checks the original branch-specific reads and single ordered byte write. It seeds the working slot independently of the raw selector and checks the rest of the private page remains unchanged.

| Raw saved selector | Native normalized byte | Width × height | Class |
| ---: | ---: | ---: | ---: |
| 0 | 0 | 320 × 240 | 0 |
| 1 | 1 | 352 × 240 | 1 |
| 2 | 2 | 384 × 208 | 2 |
| 3 | 0 | 320 × 240 | 0 |
| 4 | 4 | 320 × 240 | 0 |
| 5 | 5 | 384 × 208 | 2 |
| 6 | 6 | 384 × 208 | 2 |

For size, the exact result word is `width | (height << 16)`. A normalized zero reaches the 320 × 240 preset without a jump-table read. Nonzero normalized values in the tested domain index the original six-byte branch table at `0x63d91f50` with `normalized − 1`. Its third encoded slot is skipped because raw 3 normalizes to zero. For class, the original seven-byte table at `0x63f6a527` contains `0,1,2,0,0,2,2`. Raw 3 reads index zero. Raw 4 instead reads index four and produces the same numerical class. Static unsigned bounds also select the default dimensions or zero class above the respective native table ranges. Out-of-range values were outside the replay domain.

The native size epilogue loads entry r0–r2 into exit r1–r3. The class epilogue preserves r1 and r3, with normalized byte in r2. Each replay checks those register effects, r0, restored SP, untouched r4–r11, exact jump-table or lookup reads, and stack canaries. Three initial values of the working byte and all seven normal selector values give 21 native returns for each routine per image. The corpus establishes the complete local contract on this domain and supports UNMAPPED → SPEC_READY for the two exact S9R rows. The shared helper has no exact corrected-index row. The caller's later processing, physical selector meanings and external camera behavior are outside the proof.

## Reproduction

Use Python with Unicorn 2.1.4, Capstone 5.0.7, the corrected index and two independent stock extractions. Both ILCE-6400 v2.00 ORIL images have 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Use the corrected image-matched index, observed SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`. Default membership audits `cec10191` and `016e3213` for prior credit. Save both scripts together and run from the repository root with assertions enabled.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The 42-run twin receipts match SHA-256 `4dc8159e5f03396fab7033c28840f383a2bea3426c8db5ca1d923ae0242477ad`. The fixture and observation transcript hashes to `0f14337f464160ec02be80d43781a69ece88d3d5778e68bfaebcaad6cdf1e755`.

### verify.py

```python
"""Verify two stock color-grid selectors through their original returns."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SIZE, CLASS, NORMALIZE=0x63d91f40,0x63ae6098,0x63b37edc
RAW, LOCAL=0x6449a9da,0x6449a9d0
JUMPS, TABLE=0x63d91f50,0x63f6a527
CODE={SIZE:((SIZE,0x63d91f50),(0x63d91f56,0x63d91f72)),
      CLASS:((CLASS,0x63ae60aa),)}
HELPER=(NORMALIZE,0x63b37efc)
STACK, RETURN=0x1c000000,0x1c001000
SP=STACK+0x800
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
SIZES=((320,240),(352,240),(384,208),(320,240),(320,240),(384,208),(384,208))
CLASSES=(0,1,2,0,0,2,2)


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def replay(image,entry,raw,initial):
    assert 0<=raw<=6 and 0<=initial<=255
    normalized=0 if raw==3 else raw
    width,height=SIZES[normalized]
    expected=width|(height<<16) if entry==SIZE else CLASSES[normalized]
    cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    ranges=(*CODE[entry],HELPER)
    execute={lo&~4095 for lo,_ in ranges}
    readonly={TABLE&~4095} if entry==CLASS else set()
    for page in sorted(execute|readonly):
        perms=u.UC_PROT_READ|u.UC_PROT_EXEC if page in execute else u.UC_PROT_READ
        cpu.mem_map(page,4096,perms)
        cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    page=RAW&~4095
    cpu.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    original=bytearray(b"\xb7"*4096)
    original[RAW-page]=raw
    original[LOCAL-page]=initial
    cpu.mem_write(page,bytes(original))
    cpu.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    cpu.mem_write(STACK,b"\xa6"*4096)
    cpu.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    args=tuple(0x31ab0000+i for i in range(13))
    for reg,value in zip(REG,args,strict=True):
        cpu.reg_write(reg,value)
    cpu.reg_write(arm.UC_ARM_REG_SP,SP)
    cpu.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    access,pcs=[],[]
    stack_frame=16 if entry==SIZE else 8
    literal=0x63b37f00 if raw==3 else 0x63b37f04
    expected_reads=[(0x63b37efc,4),(RAW,1),(literal,4)]
    expected_reads.extend(((0x63b37f08,4),(LOCAL,1)))
    expected_data=[("read",a,n) for a,n in expected_reads]
    expected_data.insert(3,("write",LOCAL,1,normalized))
    if entry==SIZE and normalized:
        expected_data.append(("read",JUMPS+normalized-1,1))
    if entry==CLASS:
        expected_data.extend((("read",0x63ae60b0,4),("read",TABLE+normalized,1)))

    def instruction(vm,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in ranges),hex(pc)
        pcs.append(pc)

    def memory(_,kind,addr,n,value,__):
        if SP-stack_frame<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert (addr,n)==(LOCAL,1),hex(addr)
            access.append(("write",addr,n,value&255))
        else:
            assert kind==u.UC_MEM_READ
            access.append(("read",addr,n))

    cpu.hook_add(u.UC_HOOK_CODE,instruction)
    cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    cpu.emu_start(entry|1,RETURN,count=50)
    got=cpu.reg_read(REG[0])
    assert cpu.reg_read(arm.UC_ARM_REG_PC)==RETURN and got==expected,(entry,raw,got,expected)
    assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(cpu.reg_read(reg) for reg in REG[4:12])==args[4:12]
    assert access==expected_data,(entry,raw,access,expected_data)
    assert pcs[-1]==(0x63d91f70 if entry==SIZE else 0x63ae60a8) and pcs.count(NORMALIZE)==1
    if entry==SIZE:
        selected=0x63d91f66 if width==352 else 0x63d91f5e if width==384 else 0x63d91f56
        assert selected in pcs
        assert tuple(cpu.reg_read(reg) for reg in REG[1:4])==args[:3]
    else:
        assert tuple(cpu.reg_read(reg) for reg in REG[1:4])==(args[1],normalized,args[3])
    original[LOCAL-page]=normalized
    assert cpu.mem_read(page,4096)==original
    assert cpu.mem_read(STACK,SP-stack_frame-STACK)==b"\xa6"*(SP-stack_frame-STACK)
    assert cpu.mem_read(SP,32)==b"\xa6"*32
    return got,access,pcs


def main(image):
    assert image[JUMPS-BASE:JUMPS-BASE+6]==bytes((11,7,3,3,7,7))
    assert image[TABLE-BASE:TABLE-BASE+7]==bytes(CLASSES)
    cases=product((SIZE,CLASS),range(7),(0,0x55,0xff))
    counts={}
    result={}
    digest=sha256()
    for entry,raw,initial in cases:
        found=replay(image,entry,raw,initial)
        key=hex(entry)
        result.setdefault(key,{})[raw]=found[0]
        counts[key]=counts.get(key,0)+1
        digest.update(json.dumps((entry,raw,initial,found),separators=(",",":")).encode())
    print(json.dumps({"image_sha256":SHA,"original_returns":counts,"results":result,
                      "transcript_sha256":digest.hexdigest()},indent=2))


if __name__=="__main__":
    main(stock(sys.argv[1]))
```

### membership.py

```python
"""Verify pinned S9R entries, original color-grid call sites and private-byte references."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CLASS, LOCAL, NORMALIZE, RAW, SHA, SIZE, TABLE, stock

OWNER=0x63ac716e
CANDIDATES={SIZE:(58,0x63ac71cc,11),CLASS:(28,0x63ac7736,6)}
PICS=((0x63b37edc,0x63b37efc,0x63b37ede,RAW),
      (0x63b37ee6,0x63b37f00,0x63b37eea,LOCAL),
      (0x63b37eee,0x63b37f04,0x63b37ef0,LOCAL),
      (0x63b37ef4,0x63b37f08,0x63b37ef6,LOCAL),
      (0x63ae60a2,0x63ae60b0,0x63ae60a4,TABLE))


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(site):
        i,=cs.disasm(image[site-BASE:site-BASE+4],site,count=1)
        return i.mnemonic,i.op_str

    for source,literal,pc,expected in PICS:
        load,operand=op(source)
        assert load=="ldr"
        reg,_,offset=operand.partition(", [pc, #")
        assert ((source+4)&~3)+int(offset[:-1],0)==literal
        assert op(pc)==("add",f"{reg}, pc")
        assert (unpack_from("<I",image,literal-BASE)[0]+pc+4)&0xffffffff==expected
    for site,check_op in {
        0x63d91f42:("bl",f"#{NORMALIZE:#x}"),0x63ae609a:("bl",f"#{NORMALIZE:#x}"),
        0x63ac71c6:("bl","#0x63d8d396"),
        0x63ac71d2:("strh.w","r0, [sp, #0x50]"),
        0x63ac71d6:("ubfx","r0, r0, #0x10, #0x10"),
        0x63ac71da:("strh.w","r0, [sp, #0x52]"),
        0x63ac773e:("cmp","r0, #1"),
        0x63ac7748:("ldrb.w","r8, [r3, r0]"),
        0x63ac7752:("ldrb.w","sb, [r3, r0]"),
        0x63ae60a0:("bhi","#0x63ae60aa"),
        0x63d91f4a:("bhi","#0x63d91f56"),
    }.items():
        assert op(site)==check_op,(hex(site),op(site))

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert db.execute("SELECT size FROM function WHERE va=?",(OWNER,)).fetchall()==[(4114,)]
        assert not db.execute("SELECT va FROM function WHERE va=?",(NORMALIZE,)).fetchall()
        for va,(size,site,count) in CANDIDATES.items():
            assert domains.get(va,"9R")=="9R"
            assert op(site)==("bl",f"#{va:#x}")
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            calls=db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",(va,)).fetchall()
            assert len(calls)==count and all(kind=="bl" for _,_,kind in calls)
            assert (site,OWNER,"bl") in calls

    pattern="(^|[^0-9a-f])(0x)?(63d91f40|63ae6098)([^0-9a-f]|$)"
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            lines=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,lines.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in CANDIDATES
        found=subprocess.run(["git","grep","-ilE",pattern,ref,"--","docs/evidence","docs/map/sources",
                              "docs/avcam-map/shards"],text=True,capture_output=True)
        assert found.returncode==1 and not found.stdout and not found.stderr,(ref,found)
    return {"image_sha256":SHA,"shard":"9R","common_caller":hex(OWNER),
            "entries":[[hex(addr),size,hex(site),count] for addr,(size,site,count) in CANDIDATES.items()],
            "local_pic_loads":len(PICS),"prior_grades":dict.fromkeys(refs,"UNMAPPED")}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["cec10191","016e3213"]),indent=2))
```
