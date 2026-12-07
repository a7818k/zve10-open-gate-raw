# E1948 — Metering region selection and search counts

The packaged ILCE-6400 v2.00 ORIL has 16,674,456 bytes, base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index attributes all three exact entries to S9R. E1824 credits the first function for a narrower scaling slice. E1879 verified the first two report windows with a separately staged priority byte. This replay executes the internal numerical helpers and observes their actual return values.

| Exact entry | Indexed size | Original direct BL sites | Proposed function grade |
| --- | ---: | --- | --- |
| `0x63b02334` | 588 bytes | `0x63d99f38`, `0x63d9a038`, `0x63d9a136` | LOCATED → DECOMPILED |
| `0x63b03a2c` | 64 bytes | `0x63d98b94` | UNMAPPED → LOCATED |
| `0x63d989b8` | 62 bytes | `0x63b023b0`, `0x63d98a5e`, `0x63d9923c`, `0x63d99cdc`, `0x63d9af2c` | UNMAPPED → SPEC_READY |

## Region arithmetic and boundaries

Original `0x63b02334` adds the coordinate offsets, narrows to the low halfwords and tests their sign bits. A set bit selects the first report. For the admitted nonnegative resulting coordinates, the original bypasses further assembly when the index is 400 or greater, or the binary32 scale is zero. Those cases stop before the fallback at `0x63d9964e` and leave the result unchanged.

On the tested active path, the original multiplies the u16 span by the binary32 scale, truncates and retains the low halfword. It forms the binary32 comparison value by multiplying that result by `2^level` and dividing by 640. It selects the first row whose threshold is at least that value, or the last row if the comparisons continue through the table. Each row has a 12-byte stride. The original reads the row threshold as a 32-bit value, then the selected row's u16 extent and u32 level. The verifier checks the actual read sequence and selected fields.

The table address `0x643b6c10` and its reference come from the original image. All 480 bytes at that address in the packaged image are zero. One replay retains those bytes. The other relevant fixtures privately stage monotonic thresholds and independently selected extent and level data at that address. The 40-row coverage is evidence about the original search with those fixtures. The production calibration, live thresholds and optical meaning of their units remain open.

The selected level scales both coordinates by the binary32 ratio of input to selected powers of two. The original truncates the results and clears bit zero of the resulting x coordinate. The selected extent supplies both extent fields in these fixtures. The tested path fixes the angle to zero before calling the original priority helper. On this path, with frame dimensions divided by the selected power of two, the tested predicate requires width from 30 to 640 and height from 21 to 480, x below width−1 and y below height, even width and x, and an extent divisible by eight from 64 to 120. The replay checks the actual native priority return against this predicate. This establishes priority only on that parent path with angle zero. The separately varied angle in the constructor fixtures verifies serialization of its low halfword.

The original scales both constructed coordinates back by the selected power of two, keeps their low halfwords and stores the low word of the summed squared differences to private reference coordinates 17 and −9. It copies 25 bytes into its indexed bank record at `context+0x50+28×index` and preserves the final three bytes. A nonzero priority then copies the defined fields into the caller's output and returns its address normally. Zero priority leaves that output unchanged and reaches the second report after the bank copy. The replay checks native priority, ordered stores and both output records. The three fallback fixtures and two region report routes stop at their original entry boundaries. All executed helpers are unstubbed.

## Exact report membership

| Canonical format | Original BL site | Original argument registers r0–r2 |
| --- | --- | --- |
| `0x63f6f28b` | `0x63b02378` | `0x127`, `0x63f6f270`, `0x63f6f28b` |
| `0x63f6f2b8` | `0x63b02518` | `0x152`, `0x63f6f270`, `0x63f6f2b8` |
| `0x63f6f3e3` | `0x63b03a40` | `0xbe`, `0x63f6f3c6`, `0x63f6f3e3` |

All three BLs target `0x63b1d2ec`. Replay stops at that original target before executing the reporter body. The first two formats constitute the two indexed `calcScalingRegion` formats. All three are the complete indexed `AED` membership. For the third format, original `0x63b03a2c` inspects the first unsigned byte of the supplied search record. Zero reaches the report. All 255 nonzero values reach `0x63b03a50`, the continuation boundary. These cases make no output writes. The tested gates and argument preparation support LOCATED-to-DECOMPILED for both tags. The reporter and continuation bodies remain outside scope.

## Local record constructor

The original leaf `0x63d989b8` takes a writable output pointer in r0, two words in r1/r2, a coordinate in r3, and seven words on the caller's stack. It writes u32 level and index at offsets 0 and 4. It narrows the coordinate, the next coordinate, both extents and the angle to halfwords at +8 through +16. It writes the low priority byte at +18, the full distance word at +20 and the low final byte at +24. Other output bytes are preserved. The native return is the original output pointer. The verifier varies all input words, checks the exact store order and return state and compares the full record and trailing canary. The local serializer contract supports SPEC_READY for aligned private memory. It does not assign meaning to arbitrary input combinations.

## Reproduction

The 734 cases include 162 native region returns, 55 priority report stops, two center report stops, three fallback stops, 255 search continuations, one search report stop and 256 native constructor returns. Both receipts match. The receipt SHA-256 is `e043c17a77ce08b686760837fdfe720518b67f3a2a2691f15949e685dc0e0f5c`. The ordered-case digest within the receipt is `e7bf01b3c6830c7838ed1d4119ae03b3e50f707c9fae79ef2e8e73762b42d508`.

Use Python and Unicorn 2.1.4. Membership also needs Capstone 5.0.7 and the corrected, identity-matched SQLite index with xrefs. Save the two Python blocks below as `verify.py` and `membership.py` in the directory named by `PACKET`. From the checkout root, build a fresh index with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/round21-index`. Set `AVCAM_INDEX` to the resulting `avcam_map.sqlite`, then run the following in Bash or Zsh.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" <(git show 6cb5338c:docs/avcam-map/shards/S9R_residue.json)
```

### verify.py

```python
"""Replay photographic metering-region assembly and its three original report sites."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack, pack_into, unpack
import json
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16_674_456
SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
REGION, SEARCH, BUILD = 0x63b02334,0x63b03a2c,0x63d989b8
REPORT, FALLBACK, NEXT = 0x63b1d2ec,0x63d9964e,0x63b03a50
TABLE, SLOT = 0x643b6c10,0x645a2380
STACK,OUT,CTX,SRC,OFFSET,RET = (0x11000000+i*0x10000 for i in range(6))
SP=STACK+0xc00
R=[getattr(arm,f'UC_ARM_REG_R{i}') for i in range(12)]
CODE=((REGION,0x63b02562),(SEARCH,0x63b03a50),(BUILD,0x63d989f4),
      (0x63d98038,0x63d98146),(0x63d98f0e,0x63d98f18),(0x63d98f56,0x63d98f6e),
      (0x63d9925a,0x63d9932c),(0x63d99d06,0x63d99d2e),(0x63763ca8,0x63763cbe),
      (0x63763c20,0x63763c2e),(0x635d9b28,0x635d9d7a),(0x635d9d84,0x635d9d9e))
LITERALS=((0x63b02564,0x63b02580),(0x63b03a64,0x63b03a6c),(0x63763cc0,0x63763cc8),
          (0x63763c30,0x63763c38),(SLOT,SLOT+4),(0x63d9808c,0x63d98092),
          (0x63d980ac,0x63d980b2),(TABLE,TABLE+480))
REGIONS=((STACK,4096),(OUT,4096),(CTX,0x4000),(SRC,4096),(OFFSET,4096))
MONITOR=(0x63b02378,0x63b02422,0x63b02448,0x63b024b8,0x63b02506,0x63b02518,0x63b03a40)
U32=0xffffffff


def f32(v):
    return unpack('<f',pack('<f',v))[0]


def execute(image, entry, regs, args, initial, end):
    vm=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_THUMB)
    pages={addr for lo,hi in (*CODE,*LITERALS) for addr in range(lo&~4095,(hi+4095)&~4095,4096)}
    for addr in sorted(pages):
        vm.mem_map(addr,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
        vm.mem_write(addr,image[addr-BASE:addr-BASE+4096])
    for addr,n in REGIONS:
        vm.mem_map(addr,n,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    for addr,value in initial:
        vm.mem_write(addr,bytes(value))
    vm.mem_write(SP,pack('<'+'I'*len(args),*args))
    saved=tuple(0x18800400+i for i in range(8))
    for r,v in zip(R,(*regs,*saved)):
        vm.reg_write(r,v)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_D8,0x400c000041200000)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    writes=[];seen=[];table_reads=[]
    def code(cpu,pc,size,unused):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        if pc in MONITOR:
            seen.append((pc,tuple(cpu.reg_read(x) for x in R[:4])))
    def mem(cpu,kind,addr,size,value,unused):
        if kind==uc.UC_MEM_READ and TABLE<=addr<TABLE+480:
            table_reads.append((addr-TABLE,size))
        if any(a<=addr<addr+size<=b for a,b in LITERALS):
            assert kind==uc.UC_MEM_READ
            return
        assert any(a<=addr<addr+size<=a+n for a,n in REGIONS),hex(addr)
        if kind==uc.UC_MEM_WRITE and not STACK<=addr<STACK+4096:
            assert OUT<=addr<OUT+48 or CTX+0x50<=addr<CTX+0x50+28*400
            writes.append((addr,size,value & ((1<<(8*size))-1)))
    vm.hook_add(uc.UC_HOOK_CODE,code)
    vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,mem)
    vm.emu_start(entry|1,end,count=5500)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==end,(hex(entry),hex(end),hex(vm.reg_read(arm.UC_ARM_REG_PC)))
    if end==RET:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and tuple(vm.reg_read(r) for r in R[4:])==saved
        assert vm.reg_read(arm.UC_ARM_REG_D8)==0x400c000041200000
    return vm,writes,seen,table_reads


def words(level,index,x,y,w,h,angle,priority,distance,last,padding):
    buf=bytearray([padding]*28)
    pack_into('<IIHHHHHB',buf,0,level,index,x,y,w,h,angle,priority)
    pack_into('<IB',buf,20,distance,last)
    return buf


def priority(w,h,x,y,extent):
    # The original constructor sets the angle to zero on this parent path.
    return int(30<=w<=640 and 21<=h<=480 and x<w-1 and y<h
               and w%2==0 and x%2==0 and 64<=extent<=120 and extent%8==0)


def normal(image,*,x=20,y=12,dx=0,dy=0,span=640,scale=1.0,level=0,index=2,
           frame=(640,480),table_kind='graded',fixed_extent=80):
    cx=(x+dx)&65535;cy=(y+dy)&65535
    result=bytes([0xc7]*28)
    local=bytearray(16)
    pack_into('<I',local,0,level);pack_into('<HHH',local,8,x,y,span)
    offsets=pack('<IHH',0,dx,dy)
    rows=[(float(i+1),i%5,64+8*(i%8)) for i in range(40)]
    if table_kind=='stock':rows=[(0.,0,0)]*40
    if table_kind=='fixed':rows=[(i+1.,0,fixed_extent) for i in range(40)]
    table=b''.join(pack('<fIHH',t,l,e,0) for t,l,e in rows)
    bank=CTX+0x50+28*index
    initial=[(SRC,local),(OFFSET,offsets),(OUT,result),(CTX+0x3258,pack('<hh',17,-9)),
             (CTX+0x32dc,pack('<HH',*frame))]
    if index<400:initial.append((bank,bytes([0xa3]*28)))
    if table_kind=='stock':
        assert image[TABLE-BASE:TABLE-BASE+480]==table
    else:initial.append((TABLE,table))
    fields=None
    if cx&0x8000 or cy&0x8000:
        end,which=REPORT,'center-report'
    elif index>=400 or scale==0:
        end,which=FALLBACK,'fallback'
    else:
        sized=int(f32(span*f32(scale)))&65535
        v=f32(f32((1<<level)*sized)/640.)
        row=next((i for i,(threshold,_,_) in enumerate(rows) if threshold>=v),39)
        _,chosen,extent=rows[row]
        ratio=f32((1<<level)/(1<<chosen))
        px=(int(f32(cx*ratio))&65535)&~1
        py=int(f32(cy*ratio))&65535
        good=priority(frame[0]//(1<<chosen),frame[1]//(1<<chosen),px,py,extent)
        dist=(((px<<chosen)&65535)-17)**2+(((py<<chosen)&65535)+9)**2
        fields=(chosen,index,px,py,extent,extent,0,good,dist&U32,0)
        end,which=(RET,'returned') if good else (REPORT,'priority-report')
    vm,writes,seen,reads=execute(image,REGION,(OUT,CTX,index,SRC),
             (OFFSET,unpack('<I',pack('<f',scale))[0]),initial,end)
    if fields is None:
        assert not writes and not reads and vm.mem_read(OUT,28)==result
        if which=='center-report':
            assert seen[-1][1][:3]==(0x127,0x63f6f270,0x63f6f28b)
        else:
            assert tuple(vm.reg_read(r) for r in R[:3])==(OUT,CTX,index)
        return which,None,None
    assert reads==[(12*i,4) for i in range(row+1)]+[(12*row+8,2),(12*row+4,4)]
    assert [(pc,v[0]) for pc,v in seen if pc==0x63b024b8]==[(0x63b024b8,good)]
    expected=words(*fields,0)
    assert vm.mem_read(bank,28)==expected[:25]+bytes([0xa3]*3),(fields,bytes(vm.mem_read(bank,28)).hex(),expected.hex())
    assert [(a-bank,n) for a,n,_ in writes if bank<=a<bank+28]==[(i,4) for i in range(0,24,4)]+[(24,1)]
    if good:
        assert vm.mem_read(OUT,28)==words(*fields,0xc7) and vm.reg_read(R[0])==OUT
        assert [(a-OUT,n) for a,n,_ in writes if OUT<=a<OUT+28]==[(0,4),(4,4),(8,2),(10,2),(12,2),(14,2),(16,2),(18,1),(20,4),(24,1)]
    else:
        assert vm.mem_read(OUT,28)==result and seen[-1][1][:3]==(0x152,0x63f6f270,0x63f6f2b8)
    assert len(writes)==7+(10 if good else 0)
    return which,row,fields


def constructor(image,seed):
    # All ten input words vary, including ignored high bits of narrow fields.
    values=[]
    word=seed+0x816a9321
    for _ in range(10):
        word=(1664525*word+1013904223)&U32
        values.append(word)
    lv,idx,x,y,w,h,angle,priority_byte,distance,last=values
    args=(y,w,h,angle,priority_byte,distance,last)
    span=words(lv,idx,x&65535,y&65535,w&65535,h&65535,angle&65535,
               priority_byte&255,distance,last&255,0xb5)
    vm,writes,_,reads=execute(image,BUILD,(OUT,lv,idx,x),args,[(OUT,bytes([0xb5])*32)],RET)
    assert vm.reg_read(R[0])==OUT and vm.mem_read(OUT,32)==span+bytes([0xb5])*4
    assert [(a-OUT,size) for a,size,_ in writes]==[
        (8,2),(16,2),(0,4),(4,4),(10,2),(12,2),(14,2),(18,1),(20,4),(24,1)]
    assert not reads
    return 'constructor-return',None,sha256(span).hexdigest()


def run(image):
    cases=[]
    for j in range(40):
        for d in (-1,0,1):
            cases.append(normal(image,span=(j+1)*640+d,index=399 if j%2 else 0))
    for w in (29,30,31,32,639,640,641):
        for h in (20,21,22,479,480,481):
            cases.append(normal(image,frame=(w,h),table_kind='fixed'))
    for w in (63,64,65,72,112,119,120,121):
        for x,y in ((0,0),(1,10),(638,479),(639,480)):
            cases.append(normal(image,x=x,y=y,fixed_extent=w,table_kind='fixed'))
    for level in range(5):
        for scale in (0.5,0.7,1.,1.5):
            cases.append(normal(image,level=level,scale=scale,x=24,dx=3,y=30,dy=1))
    for x,dx,y,dy in ((0x7fff,1,8,0),(1,0,0xfff0,5),(0xffff,3,16,2),(10,2,0xffff,3)):
        cases.append(normal(image,x=x,dx=dx,y=y,dy=dy))
    for opts in ({'scale':0.},{'index':400},{'index':401},{'table_kind':'stock'}):
        cases.append(normal(image,**opts))
    for count in range(256):
        vm,writes,seen,_=execute(image,SEARCH,(SRC,OFFSET,0,0),(),[(SRC,bytes([count]))],NEXT if count else REPORT)
        assert not writes
        assert ([x[1][:3] for x in seen]==[(0xbe,0x63f6f3c6,0x63f6f3e3)] if count==0 else not seen)
        cases.append(('search-continue' if count else 'search-report',None,count))
    cases.extend(constructor(image,seed) for seed in range(256))
    assert {r for _,r,_ in cases if r is not None}==set(range(40))
    return {'image_sha256':SHA,'cases':len(cases),'outcomes':dict(sorted(Counter(k for k,_,_ in cases).items())),
            'threshold_rows':sorted({r for _,r,_ in cases if r is not None}),
            'order_sha256':sha256(json.dumps(cases,separators=(',',':')).encode()).hexdigest()}


if __name__=='__main__':
    image=Path(sys.argv[1]).read_bytes()
    assert __debug__ and len(image)==SIZE and sha256(image).hexdigest()==SHA
    print(json.dumps(run(image),indent=2))
```

### membership.py

```python
"""Verify stock metering functions, direct calls and exact report-tag membership."""
from hashlib import sha256
import json
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE, SIZE = 0x635c6000, 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
REGION, SEARCH, BUILD = 0x63b02334, 0x63b03a2c, 0x63d989b8
REPORT = 0x63b1d2ec
ROWS = {REGION:588, SEARCH:64, BUILD:62}
CALLERS = {
    REGION:((0x63d99f38,0x63d99ed2),(0x63d9a038,0x63d99f9c),(0x63d9a136,0x63d9a0b4)),
    SEARCH:((0x63d98b94,0x63d98b54),),
    BUILD:((0x63b023b0,REGION),(0x63d98a5e,0x63d989f6),(0x63d9923c,0x63d991ba),
           (0x63d99cdc,0x63d99c52),(0x63d9af2c,0x63d9af08)),
}
REPORTS = ((0x63b02378,REGION,0x63f6f28b,0x63f6f270,0x127),
           (0x63b02518,REGION,0x63f6f2b8,0x63f6f270,0x152),
           (0x63b03a40,SEARCH,0x63f6f3e3,0x63f6f3c6,0xbe))
FORMATS = {
    0x63f6f28b: "[AED][calcScalingRegion] cx < 0 or cy < 0 !!",
    0x63f6f2b8: "[AED][calcScalingRegion] invalid priority (=0)",
    0x63f6f3e3: "[AED] Not Match Search Result Num!",
}
SOURCES = {0x63f6f270:"FC/aed/region_provider.cpp", 0x63f6f3c6:"FC/aed/search_controller.cpp"}
TAGS = {"AED":tuple(FORMATS), "calcScalingRegion":tuple(FORMATS)[:2]}


def verify(image, index, ledger):
    assert __debug__ and len(image) == SIZE and sha256(image).hexdigest() == SHA
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def check_call(site, target):
        instruction, = decoder.disasm(image[site-BASE:site-BASE+4], site)
        assert (instruction.mnemonic,instruction.op_str) == ("bl", f"#{target:#x}")

    for address,text in {**FORMATS, **SOURCES}.items():
        expected = text.encode("ascii") + bytes(1)
        assert image[address-BASE:address-BASE+len(expected)] == expected

    with avcam_shards._connect(index) as db:
        signals = avcam_shards._signals(db)
        domains = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        for target,size in ROWS.items():
            assert domains.get(target,"9R") == "9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (target,)).fetchall() == [
                (size,"code","prologue")
            ]
            assert db.execute(
                "SELECT site_va,caller_va FROM call_edge WHERE callee_va=? AND kind='bl' ORDER BY site_va",
                (target,),
            ).fetchall() == list(CALLERS[target])
            for site,_ in CALLERS[target]:
                check_call(site,target)
        for site,caller,_,_,_ in REPORTS:
            check_call(site,REPORT)
            assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchall() == [
                (caller,REPORT,"bl")
            ]
        for tag,addresses in TAGS.items():
            assert db.execute("SELECT string_va FROM string_tag WHERE tag=? ORDER BY string_va",(tag,)).fetchall() == [
                (address,) for address in addresses
            ]

    shard = json.loads(ledger.read_text())
    assert shard["domain"] == "9R" and shard["image"]["sha256"] == SHA
    for tag,addresses in TAGS.items():
        row, = [item for item in shard["items"]["tags"] if item["tag"] == tag]
        assert (row["state"],row["strings"]) == ("LOCATED",len(addresses))
    return {
        "image_sha256":SHA, "index_functions":58144, "shard":"9R",
        "indexed_rows":{hex(address):size for address,size in ROWS.items()},
        "direct_bl_sites":[hex(site) for entries in CALLERS.values() for site,_ in entries],
        "report_bl_sites":[hex(site) for site,_,_,_,_ in REPORTS],
        "canonical_formats":{tag:[hex(address) for address in addresses] for tag,addresses in TAGS.items()},
    }


if __name__ == "__main__":
    image,index,ledger = map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,ledger),indent=2))
```
