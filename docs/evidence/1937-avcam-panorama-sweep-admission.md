# E1937 — Panorama sweep mode and dimension checks

The packaged ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-row SQLite index has SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`.

| Exact S9R entry | Indexed bytes | Original incoming BL | Scope |
| --- | ---: | --- | --- |
| `0x638babc0` | 592 | `0x635cd65a` | Sweep-start geometry admission |
| `0x638bae10` | 884 | `0x63d34678` | Sweep-end admission, descriptor preparation and a separate local area calculation |

E0782 verifies selected reporter routes and provides the prior tag grades. This proof credits the two exact function owners for their bounded ordinary geometry behavior and leaves the existing tags untouched.

## Shared local admission rules

The sweep-start descriptor supplies a u32 mode, u8 subtype and u16 width/height at +8, +0xc, +0xe/+0x10. The sweep-end equivalents are at +0x20, +0x24, +0x26/+0x28. Both original entry paths have the following behavior on the tested prepared subtypes 0 through 3. An admitted case reaches the next local stage at `0x638bac8e` or `0x638baf04`, respectively. The alternative paths stop before any report.

| Mode | Condition for reaching the next local stage |
| --- | --- |
| 0 | Dimensions differ from 1920×1080. |
| 1 | Dimensions differ from 1920×1080, or that pair has subtype 0 or 1. |
| 2, 3 | Dimensions are exactly 1920×1080 and subtype is 0 or 1. The subtype test precedes the dimension loads. |
| 4 | Dimensions are exactly 10480×4096 and subtype is 2 or 3. The original performs an unsigned byte greater-than-one test. |

Each owner has 100 independent entry runs. The fixtures distinguish both exact tuples, one-axis neighboring dimensions, and all four subtype bytes for each mode. Forty inputs per owner reach the next local stage. The verifier checks every descriptor read address and width in order and verifies descriptor bytes remain unchanged up to this stop. The observed conditions describe the local program gate and do not establish supported camera modes.

## Sweep-end local record preparation

Six admitted entry runs continue to `0x638baf66` before the following stage. The input word at +0 names the staged two-byte header and the input word at +0x18 names a separate writable receiver. Header byte 1 is zero-extended to receiver word +4, then header byte 0 is stored to receiver byte +8. Input words +0x3c through +0x50 are copied to frame +0x1c through +0x30.

The frame flag at +0x34 is zero for mode 0 with both optional words at input +8/+0x10 zero, and one when both words are nonzero. In mode 4 the tested paired nonzero references produce flag one. Modes 1 through 3 clear both input words and the flag. The private references are data in these windows and are not dereferenced. Mixed-presence routes are outside the fixtures.

## Separate native end-size calculation

A later window starts at `0x638bafd0` with the candidate width in r3 and the pointer for the prepared intermediate record in r5. The preceding external stages do not execute. Modes 0–3 compute the second dimension as the integer truncation of candidate width times input width divided by input height. Mode 4 takes its second dimension directly from intermediate record +0x12. Admitted dimensions and products fit the positive signed arithmetic and halfword storage. The original pair helper rounds each dimension upward to a multiple of 64 and publishes the pair at frame +0x10/+0x12 and as a packed word at +0x38.

For modes 0–3 an optional nonzero area limit at input +0x38 is compared with the product of those rounded dimensions. The original accepts equality and zero limit, and branches when the nonzero limit is smaller. Mode 4 bypasses this comparison. The six cases distinguish the generated aspect height from the direct halfword and verify five ordered frame stores, both halfword values and the exact final boundary. All later processing stays outside scope.

The native checks support LOCATED for both original entries. The full sweep operations and downstream contracts remain open. No original reporter, external stage, device or hardware model executes.

## Reproduction

Use Python, Unicorn 2.1.4 and Capstone 5.0.7. Run membership from the repo root with the corrected index. Optional exact ledgers may follow the database.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl
```

The two 212-case receipts match SHA-256 `ce11601387bbc041bfc672eca2551af47f804d1017831de84f01c732ea236995`. The current main `df6185b` keeps both E0782 tag citations and has no overlapping dedicated function-ledger entries.

### verify.py

```python
"""Replay normal panorama geometry windows and their original arithmetic leaves."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635C6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
START,END=0x638BABC0,0x638BAE10
A,B,C,STACK=0x10000100,0x11000100,0x12000100,0x13000000
SP=STACK+0x800
REGS=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
IMAGE=Path(sys.argv[1]).read_bytes()


def replay(entry,code,stops,regs,fixtures,original=(),stack_floor=0x100):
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
    machine.mem_write(SP-0x100,b"\xa3"*0x180)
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
            spans=(*readonly,*original,(SP-stack_floor,SP+0x44))
            assert any(lo<=addr<addr+n<=hi for lo,hi in spans),(hex(addr),n)
            reads.append((addr,n))
        else:
            spans=(*writable,(SP-stack_floor,SP+0x44))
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
            bytes(machine.mem_read(SP-0x60,0xA8)))


def descriptor(mode,kind,width,height,end):
    x=bytearray(b"\x77"*0x60)
    mo,ki,wh=(0x20,0x24,0x26) if end else (8,0xC,0xE)
    pack_into("<I",x,mo,mode)
    x[ki]=kind
    pack_into("<2H",x,wh,width,height)
    if end:
        pack_into("<I",x,0,B)
        pack_into("<I",x,0x18,C)
    return x


def admitted(mode,kind,width,height):
    standard=(width,height)==(1920,1080)
    if mode==0:
        return not standard
    if mode==1:
        return not (standard and kind in (2,3))
    if mode in (2,3):
        return standard and kind in (0,1)
    return (width,height)==(10480,4096) and kind in (2,3)


def admission():
    report=[]
    for entry,end in ((START,False),(END,True)):
        admit=0x638BAF04 if end else 0x638BAC8E
        no0,no1,no2=(0x638BAE7A,0x638BAEAC,0x638BAEFC) if end else (0x638BAC0E,0x638BAC3C,0x638BAC6A)
        for mode in range(5):
            for kind in range(4):
                for width,height in ((1920,1080),(1918,1080),(1920,1082),(10480,4096),(10480,4080)):
                    x=descriptor(mode,kind,width,height,end)
                    literals=((0x638BB140,0x638BB184),) if end else ((0x638BADA0,0x638BADD4),)
                    got,frame,regs,reads,writes,(actual,),_=replay(entry,((entry,admit),),
                        (admit,no0,no1,no2),{0:A},((A,x,False),),literals,
                        stack_floor=88 if end else 16)
                    expected=admit if admitted(mode,kind,width,height) else (no0,no1,no2,no2,no2)[mode]
                    assert got==expected and actual==x
                    assert frame==SP-(88 if end else 16)
                    assert all(addr<SP for addr,_,_ in writes)
                    expected_reads=[(A+0x20,4),(A+0x18,4),(A,4)] if end else [(A+8,4)]
                    ko,wo,ho=(0x24,0x26,0x28) if end else (0xC,0xE,0x10)
                    if mode in (2,3):
                        expected_reads.append((A+ko,1))
                    if mode==4:
                        expected_reads.append((A+wo,2))
                    if mode not in (2,3) or kind<2:
                        expected_reads.append((A+wo,2))
                        reference_width=10480 if mode==4 else 1920
                        reference_height=4096 if mode==4 else 1080
                        if width==reference_width:
                            expected_reads.append((A+ho,2))
                            if height==reference_height and mode in (1,4):
                                expected_reads.append((A+ko,1))
                    assert [(a,n) for a,n in reads if A<=a<A+len(x)]==expected_reads,(hex(entry),mode,kind,width,height,reads,expected_reads)
                    report.append([hex(entry),mode,kind,width,height,hex(got)])
    return report


def end_records():
    result=[]
    for mode,kind,width,height,filled in ((0,0,1600,900,False),(0,3,1600,900,True),(1,2,1600,900,True),
                                          (2,0,1920,1080,True),(3,1,1920,1080,True),(4,3,10480,4096,True)):
        x=descriptor(mode,kind,width,height,True)
        refs=(B+0x20,C+0x20) if filled else (0,0)
        for i,v in enumerate(refs):
            pack_into("<I",x,(8,0x10)[i],v)
        args=tuple(0x31800000+mode*9+i*727 for i in range(6))
        pack_into("<6I",x,0x3C,*args)
        head=bytes((0x28+mode,0x18+kind))+bytes(30)
        out=bytearray(b"\x38"*0x30)
        got,frame,regs,reads,writes,(actual,head_after,out_after),stack=replay(END,
            ((END,0x638BAF66),),(0x638BAF66,),{0:A},((A,x,True),(B,head,False),(C,out,True)),
            ((0x638BB140,0x638BB184),),stack_floor=88)
        assert got==0x638BAF66 and frame==SP-88
        assert head_after==head
        expect=out[:]
        pack_into("<I",expect,4,head[1])
        expect[8]=head[0]
        assert out_after==expect
        expected_x=x[:]
        if mode in (1,2,3):
            for offset in (8,0x10):
                pack_into("<I",expected_x,offset,0)
        assert actual==expected_x
        work=frame-(SP-0x60)
        assert unpack_from("<6I",stack,work+0x1C)==args
        assert stack[work+0x34]==int((mode==0 and filled) or mode==4)
        assert [(a,n,v) for a,n,v in writes if C<=a<C+len(out)]==[(C+4,4,head[1]),(C+8,1,head[0])]
        assert [(a,n) for a,n in reads if B<=a<B+len(head)]==[(B+1,1),(B,1)]
        result.append([mode,kind,width,height,filled,*args,stack[work+0x34]])
    return result


def end_geometry():
    result=[]
    for mode,cw,ch,width,height,cap_offset in ((0,383,299,1600,900,None),(0,383,299,1600,900,0),(1,641,469,1600,900,1),
            (2,256,305,1920,1080,-1),(3,513,405,1920,1080,0),(4,501,377,10480,4096,-1)):
        x=descriptor(mode,2 if mode==4 else 0,width,height,True)
        ch_used=ch if mode==4 else cw*width//height
        aligned_w,aligned_h=((v+63)//64*64 for v in (cw,ch_used))
        minimum=aligned_w*aligned_h
        cap=0 if cap_offset is None else minimum+cap_offset
        pack_into("<I",x,0x38,cap)
        buf=bytearray(0x20)
        pack_into("<H",buf,0x12,ch)
        got,frame,regs,reads,writes,(after,rec),stack=replay(0x638BAFD0,
            ((0x638BAFD0,0x638BB02E),(0x63D2AA06,0x63D2AA2C),(0x63D2AF9E,0x63D2AFB0),
             (0x635D9B28,0x635DA022)),(0x638BB02E,0x638BB102),{3:cw,4:A,5:B},
            ((A,x,False),(B,buf,False)),stack_floor=0x30)
        assert frame==SP and (after,rec)==(x,buf)
        assert got==(0x638BB02E if mode==4 or cap==0 or cap>=minimum else 0x638BB102)
        assert unpack_from("<2H",stack,0x60+0x3C)==(cw,ch_used)
        assert unpack_from("<2H",stack,0x60+0x10)==(aligned_w,aligned_h)
        assert unpack_from("<2H",stack,0x60+0x38)==(aligned_w,aligned_h)
        assert [(a,n,v) for a,n,v in writes if a>=SP]==[
            (SP+0x3C,2,cw),(SP+0x3E,2,ch_used),(SP+0x10,2,aligned_w),
            (SP+0x12,2,aligned_h),(SP+0x38,4,aligned_w|(aligned_h<<16))],(mode,writes)
        expected_reads=[(A+0x20,4),(B+0x12,2)] if mode==4 else [
            (A+0x20,4),(A+0x28,2),(A+0x26,2),(A+0x38,4)]
        assert [(a,n) for a,n in reads if A<=a<A+len(x) or B<=a<B+len(buf)]==expected_reads
        result.append([mode,cw,ch,width,height,cap,aligned_w,aligned_h,hex(got)])
    return result


if __name__=="__main__":
    assert __debug__ and len(IMAGE)==16_674_456 and sha256(IMAGE).hexdigest()==SHA
    print(json.dumps({"image_sha256":SHA,"admission":admission(),"end_record":end_records(),
                      "end_geometry":end_geometry()},indent=2))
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
ROWS = ((0x638BABC0,592),(0x638BAE10,884))
CALLS = ((0x635CD65A,0x635CD450,0x638BABC0),(0x63D34678,0x63D3453C,0x638BAE10))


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
        ledger = Path(name).read_text()
        if name.endswith("S9R_residue.json"):
            shard=json.loads(ledger)
            for row in shard["items"]["tags"]:
                if row["tag"] in ("PanoramaSweepStart","PanoramaSweepEnd"):
                    # E0782's two existing tag notes name the entries without claiming function rows.
                    assert row["state"]=="LOCATED"
                    row["notes"]=""
            ledger=json.dumps(shard)
        ledger=ledger.lower()
        assert all(f"{entry:08x}" not in ledger and str(entry) not in ledger for entry, _ in ROWS), name
    print(json.dumps({"denominator": 58144, "image_sha256": SHA, "index_sha256": sha256(database.read_bytes()).hexdigest(),
                      "shard": "9R", "rows": [[hex(va), size] for va, size in ROWS],
                      "calls": [[hex(site), hex(caller), hex(target)] for site, caller,target in CALLS],
                      "checked_ledgers": len(sys.argv) - 3}, indent=2))


if __name__ == "__main__":
    main()
```
