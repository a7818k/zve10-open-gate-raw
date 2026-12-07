# E1894 — Rotated rectangle pairs and strip scale geometry

These checks use the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected SQLite index has 58,144 rows and SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`.

| Exact S9R entry | Index extent | Provenance | Cases | Proposed state |
| --- | ---: | --- | ---: | --- |
| `0x636c68b8` | 150 bytes | Original BL at `0x63c6dec6` in `0x63c6debe`. That caller uses object +0x142 as the subsequent loop count. | 28 returns | SPEC_READY |
| `0x63c6eb00` | 330 bytes | Original BL at `0x636c6a0e` in `ModuleResizeRotateNoMem` table slot `0x644ea080`; second BL at `0x636c6ffa` in `0x636c6fd0`. | 8 returns | SPEC_READY |
| `0x63c6eee8` | 188 bytes | Original BLs at `0x63c6ef0e` and `0x63c6ef1a` to E1890's dual-axis converter. | 12 bounded stops | LOCATED |

The index extent identifies the denominator owner. Admitted operands are prepared, aligned RAM records with fitting unsigned fields and separate output ranges. Each replay checks full outputs, all non-workspace data-byte access multiplicities, and the exact return or exclusive stop. Both returning methods restore SP, r4–r11 and d8. The emulator executes only the allowlisted original CPU instructions and table reads.

## Resize strip sizing

The three unsigned source halfwords at object +0x4e, +0xda and +0x5e provide the threshold extent, ratio numerator N and denominator D, respectively. With positive N and D, the original computes binary32 scale S = N/D at +0x134. For an extent at or below 8,188 the step is 8,188. Above that threshold the step is the truncation of binary32 `8180.0 * S`, admitted when it fits a positive u16. The original writes the step and `ceil(N / step)` as halfwords at +0x140/+0x142, and the binary32 result of step/S at +0x13c. Words at +0x138/+0x144 clear to zero. FPSCR is zero and VFP is enabled. Operand cases distinguish both sides of the threshold, subunit scales, and a ratio near one. The observed residual r0 points to the private temporary at incoming SP−28.

## Prepare two rotated rectangle records

Input r1 points to a 24-byte rectangle record. Define X = u16(+8) + u16(+0x10), Y = u16(+0xa) + u16(+0x12), width W = u16(+0x14), and height H = u16(+0x16). Compute A = floor(X/16) × 16, B = floor(Y/16) × 16, w = ceil((X+W)/16) × 16 − A and h = ceil((Y+H)/16) × 16 − B. Sums and aligned results must fit u16 and W/H are positive. Let RX = X mod 16 and RY = Y mod 16. If RY is odd and B is positive, the original decreases B by one and increases RY by one, leaving h as originally computed. These fixtures cover both even and odd RY while keeping the relocated origin representable.

- The r3 record copies input +0 through +7, then stores A, B, w, h, zero, zero, w, h as eight consecutive halfwords.
- The r2 record preserves +0 through +3, then stores h, w, zero, zero, h, w, RY, w−W−RX, H, W as ten consecutive halfwords.
- The pointer at incoming SP addresses a writable flag byte. It becomes one if the pair (w,h) differs from (W,H) or zero if both extents match. The native return is zero.

The ordinary contract covers even RY and odd RY with B greater than zero. The separate branch at odd RY and B = 0 is outside the replay.

## Assemble the two source-specific records

The original parent at `0x63c6eee8` zeroes two 24-byte locals and converts the subrecords at +0x44 of the two distinct pointers in r1+0 and r1+4. The E1890 converter aligns each origin down to a multiple of four and rounds the extent plus its dropped low bits up to a multiple of sixteen. At exclusive stop `0x63c6ef26`, original argument registers r2 and r3 hold the first and second local addresses at frame +0x28 and +0x10, while r0/r1 forward the original arguments. The replay executes both original conversions and independently checks both complete records and their ordering. It stops at the next original BL before executing it. Earlier E1890 credits only `0x63c6ee80` and cites the parent as direct-call provenance. This replay adds the parent preparation and boundary without additional credit for the delegate.

## Reproduction

Use Python, Unicorn 2.1.4 and Capstone 5.0.7. Run membership from the repository root with the corrected image-matched index and optional prior ledger files.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

Both receipts match SHA-256 `b0fd520a39f2143549f4c21b0e77112a267212324529f4bad3085158ab2c71bc`. The three exact entries have no assigned credit in main `1245082`, integrated #310 `ec59778`, or #313 `2c37075`. The #313 caller provenance noted above remains intact.

### verify.py

```python
"""Replay original photographic rotation geometry and image-strip numerics."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST,OUT,FLAG=(0x10000000+i*4096 for i in range(7))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=1200,
           end=RET,stack_bytes=0,stack_arg=False):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
    pages={}
    writes=[]
    reads=[]
    pcs=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    map_range(RET, RET + 4, u.UC_PROT_READ | u.UC_PROT_EXEC)
    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)

    def memory(machine,kind,addr,n,value,_):
        if stack_arg and kind==u.UC_MEM_READ and (addr,n)==(SP,4):
            reads.append((addr,n))
            return
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            reads.append((addr,n))
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.reg_write(arm.UC_ARM_REG_D8, 0xC21DAD451C79AC3B)
    vm.emu_start(entry|1,end,count=limit)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==end
    sp=vm.reg_read(arm.UC_ARM_REG_SP)
    if end==RET:
        assert sp==SP and vm.reg_read(arm.UC_ARM_REG_D8)==0xC21DAD451C79AC3B
    return (tuple(vm.reg_read(reg) for reg in REGS), sp, writes, reads, pcs,
            [bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch],
            bytes(vm.mem_read(SP-stack_bytes,stack_bytes)))


from collections import Counter
from struct import pack_into

SIZE, RECT, DUAL = 0x636C68B8, 0x63C6EB00, 0x63C6EEE8
SAVED = {r:0x79603040+r for r in range(4,12)}
MATH = ((0x636B471C,0x636B472A),(0x636B4704,0x636B4712),(0x635D9DA0,0x635DA022))
TABLES = ((0x636B472C,0x636B4734),(0x636B4714,0x636B471C),(0x645A68AC,0x645A68B0))
MATH_READS = [(TABLES[0][0],8),(TABLES[1][0],8),(TABLES[2][0],4),(TABLES[2][0],4)]


def coverage(items):
    return Counter(a for lo,n in items for a in range(lo,lo+n))


def ceil(x, factor):
    return ((x+factor-1)//factor)*factor


def f32(x):
    return unpack_from("<f",pack("<f",x))[0]


def verify_sizing():
    result=[]
    for extent in (1,640,8187,8188,8189,16377,65535):
        for num,den in ((480,640),(640,480),(8191,8192),(126,19)):
            src=bytearray((27*i+9)&255 for i in range(0x150))
            for off,v in ((0x4E,extent),(0x5E,den),(0xDA,num)):
                pack_into("<H",src,off,v)
            expected=src[:]
            scale=f32(num/den)
            step=8188 if extent<=8188 else int(f32(f32(8180)*scale))
            assert 0<step<=65535
            count=ceil(num,step)//step
            pack_into("<ff",expected,0x134,scale,0)
            pack_into("<fHHI",expected,0x13C,f32(step/scale),step,count,0)
            regs,sp,writes,reads,pcs,(actual,),_=replay(SIZE,{**SAVED,0:DEST},
                ((SIZE,0x636C6942),(0x63C66D4C,0x63C66D5C),*MATH),original=(*TABLES,(0x636C6944,0x636C6948)),
                scratch=((DEST,DEST+len(src)),),staged=((DEST,src),),stack_bytes=40)
            expect_reads=[(DEST+off,2) for off in (0x4E,0x5E,0xDA,0x140)]+MATH_READS
            if extent>8188:
                expect_reads.append((0x636C6944,4))
            assert coverage(reads)==coverage(expect_reads)
            assert coverage((a,n) for a,n,_ in writes)==coverage([(DEST+0x134,20)])
            assert regs[0]==SP-28 and regs[4:12]==tuple(SAVED.values()) and pcs[-1]==0x636C6940
            assert actual==expected,(extent,num,den,actual[0x134:0x149].hex(),expected[0x134:0x149].hex())
            result.append([extent,num,den,step,count,len(pcs),sha256(actual).hexdigest()])
    return result


def geometry_record(x,y,base_x,base_y,w,h):
    return pack("<I10H",0x378ADB29,0x0801,0x41B8,x,y,0xCA00,0x78EA,base_x,base_y,w,h)


def verify_rectangle():
    result=[]
    for x,y,bx,by,w,h in ((16,16,0,0,640,480),(17,17,8,16,641,481),(17,16,31,19,97,39),
                         (256,512,45,62,1287,721),(900,130,1501,58,1920,1080),(4090,2093,181,7,7,11),
                         (0,0,0,0,1,1),(65000,64000,9,2,15,13)):
        src=geometry_record(x,y,bx,by,w,h)
        px,py=x+bx,y+by
        ax,ay=px-px%16,py-py%16
        wx,hy=ceil(px+w,16)-ax,ceil(py+h,16)-ay
        rx,ry=px%16,py%16
        if ry%2:
            assert ay>0
            ay,ry=ay-1,ry+1
        out1,out2=bytearray(b"\x9b"*32),bytearray(b"\x63"*32)
        flag=b"\xc7"*8
        expected1,expected2=out1[:],out2[:]
        for off,v in ((4,hy),(6,wx),(8,0),(10,0),(12,hy),(14,wx),(16,ry),(18,wx-w-rx),(20,h),(22,w)):
            pack_into("<H",expected1,off,v)
        expected2[:8]=src[:8]
        pack_into("<8H",expected2,8,ax,ay,wx,hy,0,0,wx,hy)
        changed=int((wx,hy)!=(w,h))
        regs,sp,writes,reads,pcs,(actual1,actual2,flag_after),_=replay(RECT,{**SAVED,0:0,1:A,2:DEST,3:OUT},
            ((RECT,0x63C6EBB2),(0x63C6EBEA,0x63C6EC40),(0x63C665A4,0x63C665B8),*MATH),
            original=TABLES,readonly=((A,A+len(src)),),
            scratch=((DEST,DEST+len(out1)),(OUT,OUT+len(out2)),(FLAG,FLAG+len(flag))),
            staged=((A,src),(DEST,out1),(OUT,out2),(FLAG,flag),(SP,pack("<I",FLAG))),
            stack_bytes=80,stack_arg=True)
        expected_reads=MATH_READS+[(A,4),(SP,4)]+[(A+off,2) for off in
            (4,6,8,10,0x10,0x12,0x14,8,0x10,10,0x12,0x16)]+[(A+0x14,4)]
        expected_reads += [(OUT+off,n) for off,n in ((12,4),(12,2),(20,2),(18,2),(14,2),(16,2))]
        expected_stores=[(DEST+4,20),(OUT,24),(OUT+16,8),(FLAG,1)]
        if py%2:
            expected_stores.extend(((OUT+10,2),(OUT+18,2)))
        # The second record's origin remainders and original dimensions are subsequently overwritten.
        assert coverage(reads)==coverage(expected_reads)
        assert coverage((a,n) for a,n,_ in writes)==coverage(expected_stores)
        assert (actual1,actual2,flag_after)==(expected1,expected2,bytes([changed])+flag[1:])
        assert regs[0]==0 and regs[4:12]==tuple(SAVED.values()) and pcs[-1]==0x63C6EC3C
        result.append([x,y,bx,by,w,h,wx,hy,changed,len(pcs),sha256(actual1+actual2+flag_after).hexdigest()])
    return result


def dual_model(data):
    x,y,bx,by,w,h=(unpack_from("<H",data,k)[0] for k in (8,10,16,18,20,22))
    x,y=x+bx,y+by
    w,h=ceil(w+x%4,16),ceil(h+y%4,16)
    return data[:8]+pack("<8H",x//4*4,y//4*4,w,h,0,0,w,h)


def verify_dual():
    result=[]
    for i in range(12):
        first=geometry_record(21+i,78,10,3+i,640+i,480+i)
        second=geometry_record(111+i,51,8,123+i,512+i,400-i)
        regs,sp,writes,reads,pcs,unused,stack=replay(DUAL,{0:DEST,1:A},
            ((DUAL,0x63C6EF26),(0x63C6EE80,DUAL),(0x63C665A4,0x63C665B8),(0x63AB877C,0x63AB88A0),*MATH),
            original=TABLES,readonly=((A,A+8),(B+0x44,B+0x5C),(OUT+0x44,OUT+0x5C)),
            staged=((A,pack("<II",B,OUT)),(B+0x44,first),(OUT+0x44,second)),stack_bytes=152,end=0x63C6EF26)
        model1,model2=dual_model(first),dual_model(second)
        assert sp==SP-88 and regs[:4]==(DEST,A,sp+0x28,sp+0x10)
        frame=stack[152-88:]
        assert frame[0x28:0x40]==model1 and frame[0x10:0x28]==model2
        assert not writes and not unused
        expect=[(A,8),*MATH_READS,*MATH_READS]
        expect += [(a+off,n) for a in (B+0x44,OUT+0x44) for off,n in
                   ((0,4),(4,2),(6,2),(8,2),(10,2),(16,2),(18,2),(20,2),(22,2))]
        assert coverage(reads)==coverage(expect)
        result.append([i,len(pcs),sha256(model1+model2).hexdigest()])
    return result


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"strips":verify_sizing(),"rectangles":verify_rectangle(),
                      "dual_records":verify_dual()},indent=2))
```

### membership.py

```python
"""Check indexed ownership and original class/call provenance."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE = 0x635C6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS = ((0x636C68B8, 150), (0x63C6EB00, 330), (0x63C6EEE8, 188))
SLOTS = ((0x644EA070, 0x644EA080, 0x636C69C8, b"23ModuleResizeRotateNoMem"),)
CALLS = (
    (0x63C6DEC6, 0x63C6DEBE, 0x636C68B8),
    (0x636C6A0E, 0x636C69C8, 0x63C6EB00),
    (0x636C6FFA, 0x636C6FD0, 0x63C6EB00),
    (0x63C6EF0E, 0x63C6EEE8, 0x63C6EE80),
    (0x63C6EF1A, 0x63C6EEE8, 0x63C6EE80),
    (0x63C6EF26, 0x63C6EEE8, 0x63C6E654),
)


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    database = Path(sys.argv[2]).resolve()
    db = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)
    signals = avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
    owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)

    def word(address):
        return unpack_from("<I", image, address - BASE)[0]

    for entry, size in ROWS:
        assert owners.get(entry, "9R") == "9R"
        assert db.execute("SELECT size, region, origins FROM function WHERE va=?", (entry,)).fetchall() == [
            (size, "code", "prologue")
        ]
    for header, slot, target, name in SLOTS:
        assert word(header) == 0 and word(slot) == target | 1
        name_offset = word(word(header + 4) + 4) - BASE
        assert image[name_offset:].split(b"\0", 1)[0] == name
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
                      "slots": [[hex(header), hex(slot), hex(target), name.decode()] for header, slot, target, name in SLOTS],
                      "calls": [[hex(site), hex(caller), hex(target)] for site, caller,target in CALLS],
                      "checked_ledgers": len(sys.argv) - 3}, indent=2))


if __name__ == "__main__":
    main()
```
