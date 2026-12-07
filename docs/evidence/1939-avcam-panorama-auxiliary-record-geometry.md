# E1939 — Two panorama geometry records before composition

The original ILCE-6400 v2.00 packaged ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Membership uses the corrected 58,144-row SQLite index, SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`.

E0782 and E1878 establish diagnostic formats and their operands. #371's E1937 adds sweep-entry admissions and a later end-size computation. The verified geometry below enriches original function coverage. It leaves the production of the report statuses outside scope, so no panorama tag grade changes.

| Exact S9R owner | Indexed bytes | Original incoming edge from sweep end `0x638bae10` | Proposed grade |
| --- | ---: | --- | --- |
| `0x638ba094` | 360 | BL `0x638bafae`, tested modes other than four in the original caller | LOCATED |
| `0x638ba1fc` | 360 | BL `0x638baf8e`, mode four in the original caller | LOCATED |

## Native entry preparation

Both methods allocate a private 0xb0-byte stack frame. The tested selector in incoming r2 produces two independent frame words at +0x84/+0x88. Values 0, 1, 2 and 3 map to (0,0), (0,1), (1,1) and (1,0), respectively. These are local numerical values, with no inferred camera-mode names.

For `0x638ba094`, two optional prepared-record arguments are at incoming SP+4/+8. The second record supplies u16 values at +0x10a298/+0x10a29a and a u8 at +0x10a29c. For `0x638ba1fc`, the two arguments are at incoming SP+0/+4 and the second record offsets are +0x3fc78/+0x3fc7a/+0x3fc7c. Both methods append the two halfwords from the first record at +0/+2. The resulting five halfwords are stored at frame +0x8c through +0x94, with the byte widened to a halfword. Native r8 and r12 point to frame +0x8c and +0x18 when the pair is present. When both arguments are zero, both registers are zero and the five-halfword span is untouched. The two prepared-record pages are private fixtures. Mixed-presence paths are outside the admitted domain.

The prefix replay starts at each exact function entry and stops at `0x638ba10c` or `0x638ba27e`. It checks all five source load widths and offsets and each ordered local store, including selector metadata. The stock literals determine the respective offset placements and are never replaced.

## Separate local geometry and call-operand preparation

The next verified slices begin at `0x638ba190` and `0x638ba2fe` with separately staged live registers and a private frame. They do not execute the intervening instructions between the entry prefix and these slices.

Both slices form seven halfwords at frame +0x74 through +0x80:

| Frame offset | Original value |
| --- | --- |
| +0x74 | Difference between two u8 values at r0+1 and r0+0 |
| +0x76/+0x78 | Zero-extended source halfwords at r1+0x22/+0x24 |
| +0x7a/+0x7c | Zero-extended source halfwords at r1+0xa/+0xc |
| +0x7e | Sum of the unsigned halfwords at r1+0x16 and r1+0x1e |
| +0x80 | Sum of the unsigned halfwords at r1+0x18 and r1+0x20 |

The tested coordinate additions and differences fit in u16. Both windows place frame +0x74 in r3, forward their prepared argument values, and write frame +0x58 as the fifth outgoing stack word. The first loads the r2 value from its incoming stacked argument. The second carries a live value in r2. The verifier checks the exact argument frame and stops at BL `0x638ba1d6` or BL `0x638ba342` before the callees. It measures the stack results and does not claim full helper returns or downstream composition.

## Reproduction

Run Python with Unicorn 2.1.4 and Capstone 5.0.7. Run membership from the repository root with the corrected index and optional exact ledger paths after the database.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

The two 40-case receipts match SHA-256 `41fe94f00c4ab5bb2c8fff2f313ed2509162c177988e401af0302e3bff9cbaed`. They cover 32 entry prefixes and eight independent geometry slices. Neither owner is credited in main `df6185b` or #371 `9ba4190`. Their common sweep-end caller is credited separately in E1937 in PR #371.

### verify.py

```python
"""Replay two original panorama geometry-record preparation paths."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635C6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
REGULAR,LARGE=0x638BA094,0x638BA1FC
D=0x14000100
A,B,C,STACK=0x10000100,0x11000100,0x12000100,0x13000000
SP=STACK+0x800
REGS=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
IMAGE=Path(sys.argv[1]).read_bytes()


def replay(entry,code,stops,regs,fixtures,original=(),incoming=(),stack_floor=0x100,stack_ceiling=0x44):
    machine=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages=set()
    reads,writes,seen=[],[],[]
    for lo,hi in (*code,*original,*((pc,pc+2) for pc in stops)):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                continue
            pages.add(page)
            machine.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
            machine.mem_write(page,IMAGE[page-BASE:page-BASE+4096])
    machine.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    machine.mem_write(SP-0x100,b"\xa3"*0x200)
    for offset,raw in incoming:
        machine.mem_write(SP+offset,raw)
    readonly=[]
    writable=[]
    for addr,raw,may_write in fixtures:
        machine.mem_map(addr&~4095,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if may_write else 0))
        machine.mem_write(addr,bytes(raw))
        readonly.append((addr,addr+len(raw)))
        if may_write:
            writable.append((addr,addr+len(raw)))

    def instruction(machine,pc,n,_):
        if pc in stops:
            seen.append(pc)
            machine.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),hex(pc)

    def memory(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_READ:
            spans=(*readonly,*original,(SP-stack_floor,SP+stack_ceiling))
            assert any(lo<=addr<addr+n<=hi for lo,hi in spans),(hex(addr),n)
            reads.append((addr,n))
        else:
            spans=(*writable,(SP-stack_floor,SP+stack_ceiling))
            assert any(lo<=addr<addr+n<=hi for lo,hi in spans),(hex(addr),n)
            writes.append((addr,n,value & ((1 << (8*n))-1)))

    for r,val in regs.items():
        machine.reg_write(REGS[r],val)
    machine.reg_write(arm.UC_ARM_REG_SP,SP)
    machine.reg_write(arm.UC_ARM_REG_LR,0x13570001)
    machine.hook_add(u.UC_HOOK_CODE,instruction)
    machine.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    machine.emu_start(entry|1,0,count=400)
    assert len(seen)==1 and machine.reg_read(arm.UC_ARM_REG_PC)==seen[0]
    return (seen[0],machine.reg_read(arm.UC_ARM_REG_SP),tuple(machine.reg_read(r) for r in REGS),
            reads,writes,[bytes(machine.mem_read(a,len(raw))) for a,raw,_ in fixtures],
            bytes(machine.mem_read(SP-0x100,0x200)))


FLAGS=((0,0),(0,1),(1,1),(1,0))


def prefix_cases():
    collected=[]
    for entry,end,literals,base_offset,in_offset in (
            (REGULAR,0x638BA10C,(0x638BA1E8,0x638BA1F8),0x10A298,4),
            (LARGE,0x638BA27E,(0x638BA354,0x638BA368),0x3FC78,0)):
        for mode in range(4):
            for i,aux in enumerate((None,(1920,1080,2,640,480),(641,479,3,512,321),(10480,4096,0,1600,900))):
                stock=((literals[0],literals[1]),)
                extra=()
                if aux is None:
                    incoming=((in_offset,pack("<2I",0,0)),)
                else:
                    w,h,k,uw,uh=aux
                    extra=((B,pack("<2H",uw,uh),False),(D+base_offset,pack("<2HB",w,h,k),False))
                    incoming=((in_offset,pack("<2I",B,D)),)
                stop,frame,regs,reads,writes,outputs,stack=replay(entry,((entry,end),),
                    (end,),{2:mode},extra,stock,incoming,stack_floor=0xB0)
                assert stop==end and frame==SP-0xB0 and outputs==[q[1] for q in extra]
                read_record=[(a,n) for a,n in reads if a in (B,B+2,D+base_offset,D+base_offset+2,D+base_offset+4)]
                actual=[(a-frame,n,v) for a,n,v in writes if frame<=a<frame+0x98]
                optional=[]
                if aux is not None:
                    assert read_record==[(D+base_offset,2),(D+base_offset+2,2),(D+base_offset+4,1),(B,2),(B+2,2)]
                    optional=[(0x8C+2*j,2,v) for j,v in enumerate(aux)]
                    assert unpack_from("<5H",stack,0x50+0x8C)==aux
                    assert regs[8]==frame+0x8C and regs[12]==frame+0x18
                else:
                    assert read_record==[] and stack[0xDC:0xE6]==b"\xa3"*10
                    assert regs[8]==regs[12]==0
                assert actual==optional+[(0x84,4,FLAGS[mode][0]),(0x88,4,FLAGS[mode][1])]
                assert unpack_from("<2I",stack,0x50+0x84)==FLAGS[mode]
                collected.append([hex(entry),mode,i,aux,*FLAGS[mode]])
    return collected


def geometry_cases():
    result=[]
    for entry,start,end in ((REGULAR,0x638BA190,0x638BA1D6),(LARGE,0x638BA2FE,0x638BA342)):
        for i,(pair,fields) in enumerate((((1,2),(160,120,8,12,16,20,111,222)),
                ((3,3),(640,480,0,0,31,27,444,333)),((2,16),(1920,1080,513,239,17,81,97,127)),
                ((15,32),(10480,4096,160,80,31,15,811,700)))):
            x=bytearray(b"\x9b"*0x30)
            for offset,v in zip((0xA,0xC,0x16,0x18,0x1E,0x20,0x22,0x24),fields):
                pack_into("<H",x,offset,v)
            header=bytes(pair)
            regs={0:A,1:B,2:C,7:0,8:0,12:0}
            incoming=((0xB0,pack("<I",C)),) if entry==REGULAR else ()
            stop,frame,out_regs,reads,writes,outputs,stack=replay(start,((start,end),),(end,),regs,
                ((A,header,False),(B,x,False)),incoming=incoming,stack_floor=0,stack_ceiling=0xB4)
            assert stop==end and frame==SP and outputs==[header,x]
            w,h,x1,y1,x2,y2,t1,t2=fields
            expected=(pair[1]-pair[0],t1,t2,w,h,x1+x2,y1+y2)
            assert unpack_from("<7H",stack,0x100+0x74)==expected
            assert unpack_from("<5I",stack,0x100)==(0,0,0,0,SP+0x58)
            assert out_regs[:4]==(A,B,C,SP+0x74)
            assert sorted((p-SP,n,v) for p,n,v in writes)==sorted([
                (0x74+2*j,2,v) for j,v in enumerate(expected)
            ]+[(0,4,0),(4,4,0),(8,4,0),(12,4,0),(0x10,4,SP+0x58)])
            expected_reads=[(A,1),(A+1,1)]+[(B+p,2) for p in (0xA,0xC,0x16,0x18,0x1E,0x20,0x22,0x24)]
            if entry==REGULAR:
                expected_reads.append((SP+0xB0,4))
            assert sorted(reads)==sorted(expected_reads)
            result.append([hex(entry),i,*expected,hex(stop)])
    return result


if __name__=="__main__":
    assert __debug__ and len(IMAGE)==16_674_456 and sha256(IMAGE).hexdigest()==SHA
    print(json.dumps({"image_sha256":SHA,"prefix":prefix_cases(),"geometry":geometry_cases()},indent=2))
```

### membership.py

```python
"""Check indexed ownership and original class/call provenance."""
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE = 0x635C6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS = ((0x638BA094,360),(0x638BA1FC,360))
CALLS = ((0x638BAFAE,0x638BAE10,0x638BA094),(0x638BAF8E,0x638BAE10,0x638BA1FC),
         (0x638BA1D6,0x638BA094,0x638BBF00),(0x638BA342,0x638BA1FC,0x638BC220))


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    database = Path(sys.argv[2]).resolve()
    db = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)
    signals = avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
    owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)

    for entry, size in ROWS:
        assert owners.get(entry, "9R") == "9R"
        assert db.execute("SELECT size, region, origins FROM function WHERE va=?", (entry,)).fetchall() == [
            (size, "code", "prologue")
        ]
    disassembler = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for site, caller, target in CALLS:
        assert db.execute("SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",
                          (site, caller, target)).fetchall() == [("bl",)]
        insn, = disassembler.disasm(image[site - BASE:site - BASE + 4], site)
        assert insn.mnemonic == "bl" and int(insn.op_str[1:], 0) == target
    for name in sys.argv[3:]:
        ledger = Path(name).read_text().lower()
        assert all(f"{entry:08x}" not in ledger and str(entry) not in ledger for entry, _ in ROWS), name
    print(json.dumps({"denominator": 58144, "image_sha256": SHA, "index_sha256": sha256(database.read_bytes()).hexdigest(),
                      "shard": "9R", "rows": [[hex(va), size] for va, size in ROWS],
                      "calls": [[hex(site), hex(caller), hex(target)] for site, caller,target in CALLS],
                      "checked_ledgers": len(sys.argv) - 3}, indent=2))


if __name__ == "__main__":
    main()
```
