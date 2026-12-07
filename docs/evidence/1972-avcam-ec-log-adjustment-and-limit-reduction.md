# E1972 — EC log adjustment and five-limit reduction

Stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-entry index assigns both exact prologues to S9R.

| Entry | Indexed bytes | Original lineage | Result |
| --- | ---: | --- | --- |
| `0x63baa2f0` | 196 | Incoming tail at `0x63baa3c2` in a wrapper called at `0x63baae38` and `0x63baaefc`. Calls E1893's log difference and E1803's signed state update. | 640 returns, SPEC_READY for the prepared domain |
| `0x63baa3dc` | 488 | Incoming BL `0x63baa5cc` from E1887's EC gamma caller. Uses E1887's interpolation helpers and E1803's unsigned state update. | 4,320 returns, SPEC_READY for the prepared domain |

Original pointer slots `0x645a676c`, `0x645a229c` and `0x645ac434` select the calibration, mode-byte and output records. The replay uses private aligned RAM for the caller records, calibration and state. Both functions return to incoming LR with SP and r4–r11 restored. The numerical contracts cover the stated normal local record domains. The producers of runtime calibration values and later tone rendering remain unverified.

## Log adjustment

The r0 record supplies s16 bias at +0, u8 multiplier at +2 and u16 extent at +8. The original forms `p = low16(multiplier × floor(extent/2))` and calls the already-mapped native log routine to compute `q = L(p) − L(4096)`. L is the stock table-based integer log described in E1893. A separate original pointer slot selects two alternative tables. Both table domains run unmodified. The local correction is zero if p is zero or q is nonnegative. For negative q it is `clamp(s16(max(-128,q)+bias), -128, 0)`. The s16 conversion can wrap before the final clamp.

If the mode byte equals 4, return the zero-extended correction and preserve the signed state and its initialization byte. Otherwise a zero initialization byte selects shift zero. A nonzero byte selects the calibration byte at +0xa8, default seven when that byte is zero. For the admitted shifts, the E1803 update combines current correction and previous s16 state using the recurrence below. This route writes its state then initialization byte one. Both routes next store the returned value's low halfword at input +0x10 and report p and 4096 in two halfwords at output+0x65a/+0x65c. The filtered route returns the sign-extended value.

## Five limits

Let A and B be the two caller records. The model uses A-relative region +0x1680 and a shared calibration record C. The first three limits each interpolate from a configured ordinate to 255, with endpoint clamping and division truncated toward zero.

| Limit | Position | C knot offsets | Low ordinate |
| --- | --- | --- | --- |
| 1 | u16 A+0x1684 | u16 +0x1ac/+0x1ae | u8 +0x1ab |
| 2 | u8 A+0x168c | u8 +0x1b1/+0x1b2 | u8 +0x1b0 |
| 3 | u16 B+0x12 | u8 +0x1b4/+0x1b5 | u8 +0x1b3 |

Limit 4 uses the score at B+0x0c. Form the low halfword of the product of A+0x1680 and A+0x1682 (both u16). Each of three knot positions is this product multiplied by a calibration byte and divided by 100, with floor rounding and u16 narrowing. The three bytes are C+0x1b7, +0x1b8 and +0x1bf below, at and above the middle knot. The three associated ordinates are C+0x1b6, 255 and C+0x1b6. A score equal to the middle knot uses the lower interval.

Limit 5 uses the signed low halfword of B+0x16 minus B+0x14. The thresholds are s16 C+0x1ba/+0x1bc. Its lower ordinate is the second limit multiplied by C+0x1b9 and divided by 128 with floor rounding. Its upper ordinate is 255. Below, between and above these thresholds the original respectively selects, interpolates and selects as in the independent model.

The initial result is the minimum of the five limits and 255. Mode 4 returns that value directly. Other modes use the unsigned state at `0x643f5040` and its initialization byte. A zero initialization byte selects shift zero. Otherwise the shift is calibration C+0xa9, default three when zero. The unsigned state and initialization byte one are written before the outputs. Both routes write the signed gap's low halfword at output+0x668, the result byte at +0x66b, and the five low-byte limits in order at +0x66c through +0x670, interleaved with the gap/result stores as checked by the verifier.

For a selected shift d, both state formulas use `weighted = (current × 2^d + previous × (2^d−1)) mod 2^32`. The signed route shifts the signed word arithmetically by d, stores its low s16 and shifts that signed s16 arithmetically by d for the return. The unsigned route shifts logically by d, stores its u32 and returns the low u16 after a further logical shift by d. The verifier covers prepared increasing knots, small positive areas, nonnegative byte-valued limit outputs and state shifts 0–7 in the exercised paths. Each of the five limits uniquely wins in some fixture. The fixtures distinguish exact thresholds, interior truncation, both sides of the score pivot, first updates and retained-state updates.

## Reproduction

Run from the repository root with pinned main `21ac1d48` in history. Use Python, Unicorn 2.1.4, Capstone 5.0.7 and the corrected first-party SQLite index. Set `PACKET` to the directory containing both scripts. Membership verifies 11 original BL edges, the original tail branch, both exact S9R entries, and earlier address mentions. Pass additional local ledger paths after the index if desired. The reviewed pending photographic heads only repeated E1887/E1893's caller citations. No nested dependency gains new credit.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The two independently extracted stock images produced identical receipts for 4,960 native returns. Receipt SHA-256 is `a8655e10622b43f94d4db7c6db3ec660053bb6261523b15b90e4ea02dc57afcc`. The verifier checks ordered non-stack writes, observed child entries, output readback and original native returns.

### verify.py

```python
"""Native replay for two local EC gamma adjustment functions."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
DELTA, CURVE=0x63baa2f0,0x63baa3dc
CFG, MODE, OUT, LOGMODE=0x64425ca8,0x6449aa42,0x6416e348,0x6441ca68
PTRS={0x645a676c:CFG,0x645a229c:MODE,0x645ac434:OUT,0x645a4798:LOGMODE}
FLAG1, STATE1, FLAG2, STATE2=0x6449e1b9,0x6444071e,0x6449e75b,0x643f5040
TABLES=(0x63f7ab7b,0x63f7aa5e)
RET, STACK, A, B=(0x10000000+i*4096 for i in range(4))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK32=0xffffffff


def stock(path):
    image=Path(path).read_bytes()
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def native(image,entry,code,literals,regs,fixtures,reads,writes):
    ram=(STACK,A,A+4096,B,CFG,MODE,OUT,LOGMODE,FLAG1,STATE1,FLAG2,STATE2)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    def pages(ranges):
        return {p for lo,hi in ranges for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    text=pages(code)
    for p in text|pages(literals)|{RET}:
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in text|{RET} else 0))
        if p!=RET:
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in sorted({a&~4095 for a in ram}):
        allow=u.UC_PROT_READ|(u.UC_PROT_WRITE if any(lo&~4095==p for lo,_ in writes) or p==STACK else 0)
        vm.mem_map(p,4096,allow)
        vm.mem_write(p,b"\xa5"*4096)
    for a,v in fixtures:
        vm.mem_write(a,v)
    values=[regs.get(i,0xcafe0000+i) for i in range(13)]
    for reg,value in zip(REG,values):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    observed=[]
    children=[]
    def instruction(machine,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),hex(pc)
        if pc in (0x63db50c2,0x63db5310,0x63db533a,0x63dbbc16,0x63dbbc3a):
            children.append(pc)
    def memory(machine,kind,a,n,value,_):
        if SP-0x100<=a<a+n<=SP:
            return
        ranges=reads+literals if kind==u.UC_MEM_READ else writes
        assert any(lo<=a<a+n<=hi for lo,hi in ranges),(hex(a),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        if kind==u.UC_MEM_WRITE:
            observed.append((a,n,value&((1<<(8*n))-1)))
    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=2000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in REG[4:12]]==values[4:12]
    for a,n,v in observed:
        assert bytes(vm.mem_read(a,n))==v.to_bytes(n,"little")
    return vm.reg_read(REG[0]),observed,children


def s16(n):
    return ((n+32768)&65535)-32768


def trunc(n,d):
    return (abs(n)//d)*(-1 if n<0 else 1)


def clamped(x,lo,hi,y0,y1):
    if x<=lo:
        return y0
    if x>=hi:
        return y1
    return y0+trunc((x-lo)*(y1-y0),hi-lo)


def log_code(image,u,selector):
    u=max(1,u)
    k=u.bit_length()-1
    i=((u<<(31-k))>>23)&255
    return 256*k+image[TABLES[selector]-BASE+i]


def delta(image):
    receipts=[]
    literals=((0x63baa394,0x63baa3b4),(0x63b4cfd8,0x63b4cfe8),
              *((a,a+4) for a in PTRS),*((a,a+256) for a in TABLES))
    code=((DELTA,0x63baa394),(0x63db50c2,0x63db50e8),(0x63b4cfa0,0x63b4cfd8),
          (0x63dbbc16,0x63dbbc3a))
    for (gain,extent),bias,logmode,mode,phase,shift in product(
            ((0,20),(9,0),(1,8193),(2,4096),(1,7801),(1,7000),(1,5000),(255,65535)),
            (-32768,-200,0,150,32767),(0,1),(0,4),(0,1),(0,3)):
        p=(gain*(extent//2))&65535
        q=log_code(image,p,logmode)-log_code(image,4096,logmode)
        current=0 if not p or q>=0 else min(0,max(-128,s16(max(-128,q)+bias)))
        expected=[]
        calls=[0x63db50c2]
        old=-77
        if mode!=4:
            d=(shift or 7) if phase else 0
            state=s16(((current<<d)+old*((1<<d)-1))>>d)
            current=state>>d
            expected += [(STATE1,2,state&65535),(FLAG1,1,1)]
            calls.append(0x63dbbc16)
        expected += [(A+0x10,2,current&65535),(OUT+0x65a,2,p),(OUT+0x65c,2,4096)]
        a=bytearray(12)
        pack_into("<h",a,0,bias)
        a[2]=gain
        pack_into("<H",a,8,extent)
        ret,stores,children=native(image,DELTA,code,literals,{0:A},
            [(A,bytes(a)),(CFG+0xa8,bytes([shift])),(MODE,bytes([mode])),
             (LOGMODE,bytes([logmode])),(FLAG1,bytes([phase])),(STATE1,pack("<h",old))],
            ((A,A+12),(CFG+0xa8,CFG+0xa9),(MODE,MODE+1),(LOGMODE,LOGMODE+1),
             (FLAG1,FLAG1+1),(STATE1,STATE1+2)),
            ((STATE1,STATE1+2),(FLAG1,FLAG1+1),(A+0x10,A+0x12),(OUT+0x65a,OUT+0x65e)))
        assert stores==expected and children==calls and ret==(current&(65535 if mode==4 else MASK32)),(p,q,mode,phase,expected,stores,ret,current)
        receipts.append((p,q,bias,logmode,mode,phase,shift,current,stores))
    return receipts


def curve(image):
    receipts=[]
    literals=((0x63baa5a4,0x63baa5c4),*((a,a+4) for a in PTRS))
    code=((CURVE,0x63baa5a2),(0x63db5302,0x63db5354),(0x635d9b28,0x635da034),
          (0x63dbbc3a,0x63dbbc58))
    winners=set()
    for v,area,score,gap,profile,mode,phase,shift in product(
            (0,20,40),(75,100,150),(30,70,90),(-12,0,5,10,14),range(4),(0,4),(0,1),(0,2)):
        # Five independent limits can disagree, forcing the original minimum selection.
        levels=((40,110,170,50,128),(5,220,14,202,40),(85,50,50,40,60),(150,3,130,180,180))[profile]
        c=bytearray(0x1c0)
        c[0xa9]=shift
        c[0x1ab]=levels[0]
        pack_into("<HH",c,0x1ac,10,30)
        c[0x1b0:0x1b9]=bytes([levels[1],10,30,levels[2],10,30,levels[3],40,80])
        c[0x1b9]=levels[4]
        pack_into("<hh",c,0x1ba,-2,10)
        c[0x1be:]=bytes([80,120])
        a=bytearray(0x168d)
        pack_into("<HHH",a,0x1680,area,1,v)
        a[0x168c]=((v+profile*7)%42)
        b=bytearray(0x18)
        pack_into("<H",b,0xc,score)
        pack_into("<3H",b,0x12,40-v,60,60+gap)
        f1=clamped(v,10,30,levels[0],255)
        f2=clamped(a[0x168c],10,30,levels[1],255)
        f3=clamped(40-v,10,30,levels[2],255)
        pivot=area*80//100
        f4=(clamped(score,area*40//100,pivot,levels[3],255) if score<=pivot else
            clamped(score,pivot,area*120//100,255,levels[3]))
        reduced=(levels[4]*f2)//128
        f5=255 if gap>=10 else clamped(gap,-2,10,reduced,255)
        limits=(f1,f2,f3,f4,f5)
        current=min(255,*limits)
        if limits.count(current)==1:
            winners.add(limits.index(current))
        expected=[]
        calls=[0x63db5310]*4+([0x63db533a] if -2<gap<10 else [])
        if mode!=4:
            d=(shift or 3) if phase else 0
            state=((current<<d)+333*((1<<d)-1))>>d
            current=(state>>d)&65535
            expected += [(STATE2,4,state),(FLAG2,1,1)]
            calls.append(0x63dbbc3a)
        expected += [(OUT+p,n,data&((1<<(8*n))-1)) for p,n,data in (
            (0x66c,1,f1),(0x668,2,gap),(0x66b,1,current),(0x66e,1,f3),
            (0x66d,1,f2),(0x66f,1,f4),(0x670,1,f5))]
        ret,stores,children=native(image,CURVE,code,literals,{0:A,1:B},
            [(A,bytes(a)),(B,bytes(b)),(CFG,bytes(c)),(MODE,bytes([mode])),
             (FLAG2,bytes([phase])),(STATE2,pack("<I",333))],
            ((A+0x1680,A+0x168d),(B,B+0x18),(CFG,CFG+0x1c0),(MODE,MODE+1),
             (FLAG2,FLAG2+1),(STATE2,STATE2+4)),
            ((STATE2,STATE2+4),(FLAG2,FLAG2+1),(OUT+0x668,OUT+0x671)))
        assert stores==expected and children==calls and ret==current,(stores,expected,ret,current)
        receipts.append((v,area,score,gap,profile,mode,phase,shift,current,stores))
    assert winners==set(range(5)),winners
    return receipts


if __name__=="__main__":
    image=stock(sys.argv[1])
    assert all(unpack_from("<I",image,a-BASE)==(v,) for a,v in PTRS.items())
    records={}
    for fn in (delta,curve):
        outcome=fn(image)
        records[fn.__name__]={"returns":len(outcome),"outcome_sha256":sha256(
            json.dumps(outcome,separators=(",",":")).encode()).hexdigest()}
    print(json.dumps({"image_sha256":SHA,"cases":records},indent=2))
```

### membership.py

```python
"""Verify two stock EC gamma entries, call witnesses and prior credit."""
import json
from pathlib import Path
import re
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, CURVE, DELTA, PTRS, stock

BASELINE="21ac1d48ad4e272deff008008519baac4bfffb00"
ROWS={DELTA:196,CURVE:488}
BL=(
    (0x63baae38,0x63baada6,0x63baa3b4),(0x63baaefc,0x63baae74,0x63baa3b4),
    (0x63baa308,DELTA,0x63db50c2),(0x63baa374,DELTA,0x63dbbc16),
    (0x63baa5cc,0x63baa5c4,CURVE),
    *((a,CURVE,0x63db5310) for a in (0x63baa402,0x63baa41a,0x63baa438,0x63baa4b4)),
    (0x63baa4fc,CURVE,0x63db533a),(0x63baa560,CURVE,0x63dbbc3a),
)
TAIL=0x63baa3c2
CONTEXT={"docs/evidence/1887-avcam-gamma-table-interpolation-helpers.md":CURVE,
         "docs/evidence/1893-avcam-capture-logarithm-and-exponent-tables.md":DELTA}


def main():
    path,index,*ledgers=sys.argv[1:]
    image=stock(path)
    db=sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True)
    signals=avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58_144
    owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
    for addr,size in ROWS.items():
        assert owners.get(addr,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(addr,)).fetchall()==[
            (size,"code","prologue")]
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,caller,target in BL:
        assert db.execute("select kind from call_edge where site_va=? and caller_va=? and callee_va=?",
                          (site,caller,target)).fetchall()==[("bl",)]
        ins,=d.disasm(image[site-BASE:site-BASE+4],site)
        assert (ins.mnemonic,int(ins.op_str[1:],0))==("bl",target)
    ins,=d.disasm(image[TAIL-BASE:TAIL-BASE+4],TAIL)
    assert (ins.mnemonic,int(ins.op_str[1:],0))==("b.w",DELTA)
    assert all(unpack_from("<I",image,a-BASE)==(v,) for a,v in PTRS.items())

    terms="|".join(item for va in ROWS for item in (f"{va:08x}",str(va)))
    exact=re.compile("|".join(fr"(?<![0-9a-f])(?:0x)?{va:08x}(?![0-9a-f])|(?<![0-9]){va}(?![0-9])"
                              for va in ROWS),re.I)
    previous=subprocess.run(["git","grep","-inE",terms,BASELINE,"--","docs/evidence","docs/avcam-map"],
                            capture_output=True,text=True,check=True)
    observed={}
    for line in previous.stdout.splitlines():
        _,filename,_,content=line.split(":",3)
        if not exact.search(content):
            continue
        assert filename in CONTEXT,line
        assert f"{CONTEXT[filename]:08x}" in content.lower(),line
        observed[filename]=observed.get(filename,0)+1
    assert observed=={name:count for name,count in zip(CONTEXT,(4,1))},observed
    for ledger in ledgers:
        assert not exact.search(Path(ledger).read_text()),ledger
    print(json.dumps(dict(image_sha256=SHA,denominator=58144,shard="9R",
      rows={hex(a):s for a,s in ROWS.items()},baseline=BASELINE,prior_context=observed,
      verified_bl_edges=[[hex(x) for x in edge] for edge in BL],verified_tail=hex(TAIL),
      original_slots={hex(a):hex(v) for a,v in PTRS.items()},optional_ledgers=len(ledgers)),indent=2))


if __name__=="__main__":
    main()
```
