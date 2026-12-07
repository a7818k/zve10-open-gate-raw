# E1945 — Paired image crop windows and output records

The two local stock extractions of ILCE-6400 v2.00 each provide a 16,674,456-byte ORIL at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-row index used here has SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`.

| Exact S9R entry | Indexed bytes | Original caller provenance | Cases | Proposed grade |
| --- | ---: | --- | ---: | --- |
| `0x6375f740` | 194 | BLs at `0x6376076a`, `0x63760790`, `0x63761f7a`, `0x63cd0e7a` and `0x63cd0ea0` | 88 returns | SPEC_READY |
| `0x63cd0dce` | 290 | BL at `0x63cbb75c` in `0x63cbb6b0`; native calls into E1941's two known builders | 60 returns | SPEC_READY |

E1941 uses the second entry only as one of the two original callers shared by its documented scale and dimension builders. This work exercises the caller through both new crop-window invocations and all of its own output stores. E1883's cross-build ledger cites the first entry in translation detail for a different interior location. It provides provenance without an existing grade for this exact owner.

## Crop-window helper

Incoming r0–r3 are nonnegative offset A, positive width W, positive step D and positive Q14 bias B. The next two stacked words are positive Q14 multiplier M and positive pixel limit L. Four separate aligned output pointers follow at incoming SP+8 through +0x14.

For the admitted domain define `start = floor(A/D)*M+B` and `end = floor((A+W−1)/D)*M+B`. Inputs and products fit positive word arithmetic. Let `p = floor(start/16384)` and `q = min(ceil(end/16384), L−1)`, with `p ≤ q`. The original writes these four u32 outputs in order:

1. `(−A) mod D`, using the nonnegative residue.
2. `p`, the first pixel.
3. `start mod 16384`, the subpixel phase.
4. `q−p+1`, the inclusive length.

The 88 fixtures distinguish exact step matches, nonzero complement, exact and fractional Q14 endpoints, and eleven reductions of the upper bound at L. The helper executes its normal return value one. Entry conditions that would reach separate diagnostic branches lie outside the admitted contract.

## Paired crop-record construction

At `0x63cd0dce`, r0 supplies two extent words, r1 supplies two offset words, and the input record in r2 supplies four u16 fields +0x24/+0x26/+0x28/+0x2a. The first pair gives two crop-window length inputs. The second pair gives the two divisors for converting the extent and offset words with unsigned Q12 ratios. Each divided offset is then rounded down to even.

The original scale call at `0x63cd0e50` passes the two divided extents in second-axis/first-axis order, offset zero and spans 2 and 50. Its four outputs supply scales and centered biases for the two window calls. The first window receives the even first offset, the first crop length, step 50, the y centered bias, scale y, and a limit of nine. The second receives the even second offset, the second crop length, step two, the x centered bias, scale x, and a limit of seven. Both window calls run unmodified.

The parent publishes five words to the record in r3. Here `x/y` are the two native fixed-point scales and subscripts 1 and 2 identify the two crop windows:

| Offset | Word |
| --- | --- |
| +0x50 | `(length2 << 16) + length1` |
| +0x58 | `(50 << 16) + complement1` |
| +0x5c | `phase1` |
| +0x60 | `(y << 16) + existing low halfword` |
| +0x64 | `(x << 16) + phase2` |

Original word writes retain their low 32 bits. Incoming SP+4 addresses four consecutive u32 outputs: `first_pixel1, first_pixel2, length1, length2`. Incoming SP+0 addresses the 32-byte E1941 dimension output. The original builder receives mode zero, variant one and the two computed lengths, which select its 21×2 dimensions. The verifier models and verifies all eight output words independently. The parent returns one after all three output records are written. The prepared geometry and oracle delimit the local numerical contract. Subsequent photographic processing remains outside scope.

## Reproduction

Use Python, Unicorn 2.1.4 and Capstone 5.0.7. All calls use disjoint aligned RAM records and a private aligned stack. The verifier checks exact image-record read/write byte coverage, endpoint, restored SP and r4–r11, and preserved surrounding bytes. Its original code allowlist admits only the local numerical paths and stock division. No reporter or external stage executes.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

The 148-call receipts from the two separately extracted images match SHA-256 `1a2ac3b39cc0fa6986c5b2e2c679185f68d316dbbc016529fc88c78b46c7d624`. Main `df6185b3`, #371 `9ba4190` and #374 `8b03de6` have no prior function grade for either of these owners. The E1941 helper entries retain their existing grades.

### verify.py

```python
"""Replay two original photographic crop functions through their native returns."""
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
           stack_bytes=0,stack_args=(),calls=()):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    reads=[]
    pcs=[]
    observed=[]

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
    if stack_args:
        vm.mem_write(SP,pack(f"<{len(stack_args)}I",*stack_args))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if SP<=addr<addr+n<=SP+4*len(stack_args):
            assert kind==u.UC_MEM_READ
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
    vm.emu_start(entry|1,RET,count=limit)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return (tuple(vm.reg_read(reg) for reg in REGS), writes, reads, pcs, observed,
            [bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch])
from collections import Counter
from struct import pack_into

TRIM, PARENT, SCALE, BUILD = 0x6375F740,0x63CD0DCE,0x6375F464,0x63CD0866
C=0x10007000
X=0x10008000
SAVED={r:0x55118032+8*r for r in range(4,12)}
DIV=(0x635D9B28,0x635DA022)
TRIM_CODE=((TRIM,0x6375F7B0),(0x6375F7BE,0x6375F7E6),(0x6375F7F2,0x6375F7F6))
OTHER=((0x63CD07C6,0x63CD07DA),(0x63CD07E4,0x63CD08FC),
       (0x63CD0922,0x63CD0948),(SCALE,0x6375F474),(0x6375F482,0x6375F4F0))
MASK=(1<<32)-1


def trim_model(offset,width,step,bias,mult,limit):
    # Integer oracle for the admitted nonnegative Q14 routes.
    q, rem=divmod(offset,step)
    start=q*mult+bias
    end=((offset+width-1)//step)*mult+bias
    assert 0<start<=end<1<<31
    start_px=start//16384
    end_px=min((end+16383)//16384,limit-1)
    assert 0<=start_px<=end_px
    return ((-rem)%step,start_px,start%16384,end_px-start_px+1)


def checks(result,last,returned=1):
    regs,writes,reads,pcs,calls,actual=result
    assert regs[0]==returned and regs[4:12]==tuple(SAVED.values()) and pcs[-1]==last
    return writes,reads,pcs,calls,actual


def byte_runs(items):
    return Counter(x for addr,size in items for x in range(addr,addr+size))


def trims():
    result=[]
    for off,width,step in ((0,1,2),(1,2,2),(8,15,2),(7,14,2),(49,99,50),(50,76,50),
                           (123,251,50),(51,53,50),(257,95,7),(17,200,2),(0,128,2)):
        for bias,mult in ((1,16383),(8192,16384),(16384,27310),(24575,13091)):
            for limit in (64,99):
                expected=trim_model(off,width,step,bias,mult,limit)
                buf=bytearray(b"\x95"*0x30)
                destinations=tuple(DEST+i for i in (4,12,20,28))
                for p,val in zip(destinations,expected):pack_into("<I",buf,p-DEST,val)
                writes,reads,pcs,_,(actual,)=checks(replay(TRIM,{**SAVED,0:off,1:width,2:step,3:bias},
                    (*TRIM_CODE,DIV),scratch=((DEST,DEST+len(buf)),),staged=((DEST,b"\x95"*len(buf)),),
                    stack_bytes=72,stack_args=(mult,limit,*destinations),limit=300),0x6375F7F2)
                assert actual==buf and not reads
                assert writes==[(p,4,v) for p,v in zip(destinations,expected)]
                result.append([off,width,step,bias,mult,limit,*expected,len(pcs)])
    return result


def fixed(w,h):
    # Independent E1941 oracle in the admitted nonnegative domain.
    x=0x18000*2//(w-1)
    y=0x20000*50//(h-1)
    cx=(x>>1)+((0x18000-(w-1)*x//2)>>1)
    cy=(y>>1)+((0x20000-(h-1)*y//50)>>1)
    return x,cx,y,cy


def output_record(l1,l2):
    # The parent always passes mode 0 and variant 1. E1941 gives 21×2.
    col, rows=21*l1-1,2*l2
    extent=(col<<16)+rows-1
    phase_x=(21*l1-3)%(21*l1)
    return ((col<<16)+rows+2,0,extent,0,extent,(phase_x<<16)+rows+2,1,0)


def parent_cases():
    result=[]
    for spanx,spany in ((512,512),(640,800),(1024,512),(480,640)):
        for w,h,offx,offy in ((24,24,0,0),(48,44,1,1),(100,48,3,4),(39,30,7,1),(61,52,2,3)):
            for copyx,copyy in ((12,10),(32,16),(64,22)):
                qa,qb=w*4096//spanx,h*4096//spany
                ra,rb=(offx*4096//spanx)&~1,(offy*4096//spany)&~1
                x,cx,y,cy=fixed(qb,qa)
                first=trim_model(ra,copyx,50,cy,y,9)
                second=trim_model(rb,copyy,2,cx,x,7)
                m1,b1,f1,l1=first
                m2,b2,f2,l2=second
                prior=bytearray((13*i+0x37)&255 for i in range(0x78))
                expected=prior[:]
                low=unpack_from("<H",prior,0x60)[0]
                for p,v in ((0x58,(50<<16)+m1),(0x5C,f1),(0x60,((y<<16)+low)&MASK),
                            (0x64,((x<<16)+f2)&MASK),(0x50,(l2<<16)+l1)):
                    pack_into("<I",expected,p,v)
                out2=pack("<4I",b1,b2,l1,l2)
                out3=pack("<8I",*output_record(l1,l2))
                source=bytearray(b"\x9d"*0x40)
                pack_into("<4H",source,0x24,copyx,copyy,spanx,spany)
                writes,reads,pcs,calls,actual=checks(replay(PARENT,{**SAVED,0:A,1:B,2:C,3:DEST},
                    ((PARENT,0x63CD0EF0),*TRIM_CODE,*OTHER,DIV),
                    readonly=((A,A+8),(B,B+8),(C,C+len(source))),
                    scratch=((DEST,DEST+len(prior)),(OUT,OUT+0x18),(FLAG,FLAG+0x28)),
                    staged=((A,pack("<2I",w,h)),(B,pack("<2I",offx,offy)),(C,source),(DEST,prior),
                            (OUT,b"\x62"*0x18),(FLAG,b"\x54"*0x28)),
                    stack_bytes=260,stack_args=(FLAG,OUT),limit=2000,calls=(SCALE,TRIM,BUILD)),0x63CD0EEC)
                assert actual==[expected,out2+b"\x62"*8,out3+b"\x54"*8],(spanx,spany,w,h,offx,offy,copyx,copyy)
                assert byte_runs((p,n) for p,n,_ in writes)==byte_runs([
                    *((DEST+p,4) for p in (0x58,0x5C,0x60,0x64,0x50)),(OUT,16),(FLAG,32)])
                assert byte_runs(reads)==byte_runs([(A,8),(B,8),(C+0x24,8),(DEST+0x60,2)])
                assert calls==[(SCALE,(qb,qa,0,2)),(TRIM,(ra,copyx,50,cy)),(TRIM,(rb,copyy,2,cx)),(BUILD,(0,1,l1,l2))]
                result.append([spanx,spany,w,h,offx,offy,copyx,copyy,*first,*second,len(pcs),
                               sha256(bytes(expected)+out2+out3).hexdigest()])
    return result


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"trim":trims(),"parent":parent_cases()},indent=2))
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
ROWS = ((0x6375F740,194),(0x63CD0DCE,290))
CALLS = ((0x63CBB75C,0x63CBB6B0,0x63CD0DCE),
         (0x6376076A,0x637605F4,0x6375F740),(0x63760790,0x637605F4,0x6375F740),
         (0x63761F7A,0x63761E38,0x6375F740),(0x63CD0E7A,0x63CD0DCE,0x6375F740),
         (0x63CD0EA0,0x63CD0DCE,0x6375F740),(0x63CD0E50,0x63CD0DCE,0x6375F464),
         (0x63CD0EE4,0x63CD0DCE,0x63CD0866))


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
