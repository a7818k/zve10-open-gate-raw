# E2146 — Native AED region and search report text

E1948 verified the original metering-region arithmetic and three report operands through entry to the stock reporter. The same independently gated paths now execute the original formatter and source-name lookup through their first handoff. Both S9R tags are DECOMPILED on `ffd8e757` and `8b737455`. All three canonical format sites support SPEC_READY for their bounded local report contracts.

| Format address | Stock report BL | Original line | Exact text |
| --- | --- | --- | --- |
| `0x63f6f28b` | `0x63b02378` | `0x127` | `[AED][calcScalingRegion] cx < 0 or cy < 0 !!` |
| `0x63f6f2b8` | `0x63b02518` | `0x152` | `[AED][calcScalingRegion] invalid priority (=0)` |
| `0x63f6f3e3` | `0x63b03a40` | `0xbe` | `[AED] Not Match Search Result Num!` |

The original region handler starts at `0x63b02334`. The first report occurs when bit 15 is set in either narrowed center sum and precedes region construction. In the other path, prepared thresholds and frame coordinates allow the original to select a region, assemble its output and use its original priority calculation. Zero priority reaches the second report after the 25-byte bank record change. Accepted fixtures produce a native return with the original output pointer. The verifier checks row selection, exact typed fields, selected write order and untouched bytes. The two report sites are alternative first outputs from the same original entry. The prepared threshold records select all 40 rows, including a separate fixture with packaged zero values. A zero scale or out-of-range bank index instead reaches the earlier E1948 fallback boundary, which remains outside execution.

The third report follows original entry `0x63b03a2c` with a zero count byte. Each nonzero count reaches the original exclusive continuation at `0x63b03a50`. The two region formats use stock source `FC/aed/region_provider.cpp`. The search format uses `FC/aed/search_controller.cpp`. Membership confirms exact PC-relative format and source operands, original line arguments, all three BL owners, raw tag occurrences and canonical index membership. The two region formats are also the complete `calcScalingRegion` tag. No extra format or function is credited.

All three native routes enter `0x63b1d2ec` with exact original reporter arguments and return address. At `0x63b1d312`, the verifier checks the formatter's byte count, exact ASCII and terminating NUL in the 256-byte local buffer. Both source names are absent from the original 100-pointer table at `0x64561cf8`. Each report executes all 100 original comparison calls in table order and reaches the first handoff at `0x63d404a4` with `(3, 5, 0xffff0000 | line)` in R0–R2 and the same text. The handoff routine never executes. Both the initial formatting result and its value after source lookup are checked.

Each stock extraction reproduces 478 cases: two center reports, 55 priority reports, one search-count report, 162 native region returns, 255 nonzero search continuations and three fallback stops. Formatting evidence covers all 58 report cases. It does not establish downstream reporting, live calibration or unrelated owner branches.

## Reproduction

Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. The independent ILCE-6400 v2.00 stock ORIL files each contain 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Place the two scripts together and run from the repository root. The identical receipt SHA-256 is `ef4cb383c7eff06ed645970248e518de54f7b76ef800862bda5edddd70ead7cc`.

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
"""Replay photographic metering-region assembly and its three original report sites."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack, pack_into, unpack, unpack_from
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
SP=STACK+0xe00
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
FORMAT_RETURN, COMPARE_CALL, HANDOFF = 0x63b1d312,0x63b1d31e,0x63d404a4
NAMES=0x64561cf8
REPORTS={
    0x127:(0x63f6f270,0x63f6f28b,0x63b02378,b"[AED][calcScalingRegion] cx < 0 or cy < 0 !!"),
    0x152:(0x63f6f270,0x63f6f2b8,0x63b02518,b"[AED][calcScalingRegion] invalid priority (=0)"),
    0xbe:(0x63f6f3c6,0x63f6f3e3,0x63b03a40,b"[AED] Not Match Search Result Num!"),
}
REPORT_CODE=(0x63b1d000,0x63d40000,0x63ab7000,0x63ab8000,0x63ab9000,0x63aba000,
             0x63abb000,0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac1000,
             0x63ac2000,0x63ac3000,0x63ac4000,0x635d8000,0x635d9000)
REPORT_DATA=(0x63dd2000,0x63e39000,0x63e3a000,0x63ed8000,0x63f6f000,0x63f70000,
             0x63f71000,0x63f72000,0x64561000,0x643a9000,0x64166000,0x643aa000,0x6455e000)
MUTABLE=((0x64166578,0x64166ebc),(0x643aa2c0,0x643aa2f6),
         (0x6455e6d4,0x6455e6dc),(0x6455e73c,0x6455e740))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==SIZE and sha256(image).hexdigest()==SHA
    return image


def stock_string(image,va):
    start=va-BASE
    assert 0<=start<len(image)
    return image[start:image.index(0,start)]



def f32(v):
    return unpack('<f',pack('<f',v))[0]


def execute(image, entry, regs, args, initial, end):
    vm=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_THUMB)
    pages={addr for lo,hi in (*CODE,*LITERALS) for addr in range(lo&~4095,(hi+4095)&~4095,4096)}
    extra=(*REPORT_CODE,*REPORT_DATA) if end==REPORT else ()
    for addr in sorted(pages | set(extra)):
        perms=uc.UC_PROT_READ
        if addr in pages or addr in REPORT_CODE: perms|=uc.UC_PROT_EXEC
        if any(addr==(lo&~4095) for lo,_ in MUTABLE): perms|=uc.UC_PROT_WRITE
        vm.mem_map(addr,4096,perms)
        vm.mem_write(addr,image[addr-BASE:addr-BASE+4096])
    for addr,n in REGIONS:
        vm.mem_map(addr,n,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    for addr,value in initial:
        vm.mem_write(addr,bytes(value))
    vm.mem_write(STACK,b'\xa5'*32)
    vm.mem_write(SP,pack('<'+'I'*len(args),*args))
    saved=tuple(0x18800400+i for i in range(8))
    for r,v in zip(R,(*regs,*saved)):
        vm.reg_write(r,v)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_D8,0x400c000041200000)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    writes,seen,table_reads=[],[],[]
    formatted={}
    comparisons=[]
    names=unpack_from("<100I",image,NAMES-BASE) if end==REPORT else ()

    def code(cpu,pc,size,unused):
        if pc==REPORT:
            assert end==REPORT and not formatted
            line,source,fmt=(cpu.reg_read(r) for r in R[:3])
            src,want,site,text=REPORTS[line]
            assert (source,fmt)==(src,want)
            assert cpu.reg_read(arm.UC_ARM_REG_LR)==(site+4)|1
            assert stock_string(image,fmt)==text
            assert all(stock_string(image,source)!=stock_string(image,p) for p in names)
            formatted.update(line=line,source=source,text=text,
                             incoming_sp=cpu.reg_read(arm.UC_ARM_REG_SP))
        elif pc==FORMAT_RETURN:
            assert formatted and "length" not in formatted and not comparisons
            sp=cpu.reg_read(arm.UC_ARM_REG_SP)
            assert sp==formatted["incoming_sp"]-0x138
            formatted["length"]=cpu.reg_read(R[0])
            formatted["value"]=bytes(cpu.mem_read(sp+4,256))
            assert formatted["length"]==len(formatted["text"])
            assert formatted["value"].split(b"\0",1)[0]==formatted["text"]
        elif pc==COMPARE_CALL:
            assert "length" in formatted and len(comparisons)<100
            got=(cpu.reg_read(R[0]),cpu.reg_read(R[1]))
            assert got==(formatted["source"],names[len(comparisons)])
            comparisons.append(got[1])
        elif pc==HANDOFF:
            assert "length" in formatted and comparisons==list(names)
            assert tuple(cpu.reg_read(r) for r in R[:3])==(3,5,0xffff0000|formatted["line"])
            live=cpu.reg_read(arm.UC_ARM_REG_SP)
            assert bytes(cpu.mem_read(live+4,formatted["length"]+1))==formatted["text"]+b"\0"
            cpu.emu_stop()
            return
        elif not formatted:
            assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        else:
            assert pc&~4095 in REPORT_CODE,hex(pc)
        if pc in MONITOR:
            seen.append((pc,tuple(cpu.reg_read(x) for x in R[:4])))

    def mem(cpu,kind,addr,size,value,unused):
        if formatted:
            if STACK<=addr<addr+size<=SP+8:
                return
            if kind==uc.UC_MEM_WRITE:
                assert any(a<=addr<addr+size<=b for a,b in MUTABLE),hex(addr)
            else:
                assert addr&~4095 in (*REPORT_CODE,*REPORT_DATA),hex(addr)
            return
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
    vm.emu_start(entry|1,0 if end==REPORT else end,count=90000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==(HANDOFF if end==REPORT else end)
    if end==REPORT:
        assert len(comparisons)==100 and vm.mem_read(STACK,32)==b"\xa5"*32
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

    assert {r for _,r,_ in cases if r is not None}==set(range(40))
    return {'image_sha256':SHA,'cases':len(cases),'outcomes':dict(sorted(Counter(k for k,_,_ in cases).items())),
            'rendered':{hex(fmt):{"text":text.decode(),"length":len(text),"line":line,
                                  "source_index":65535,"source_comparisons":100}
                        for line,(_,fmt,_,text) in REPORTS.items()},
            'threshold_rows':sorted({r for _,r,_ in cases if r is not None}),
            'order_sha256':sha256(json.dumps(cases,separators=(',',':')).encode()).hexdigest()}


if __name__=='__main__':
    print(json.dumps(run(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Confirm all stock AED formats, report sources and baseline memberships."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, NAMES, REGION, REPORT, REPORTS, SEARCH, SHA, stock, stock_string

TAGS={"AED":(0x63f6f28b,0x63f6f2b8,0x63f6f3e3),
      "calcScalingRegion":(0x63f6f28b,0x63f6f2b8)}
SOURCES={0x63f6f270:b"FC/aed/region_provider.cpp",0x63f6f3c6:b"FC/aed/search_controller.cpp"}


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(address):
        i,=decoder.disasm(image[address-BASE:address-BASE+4],address,count=1)
        return i.mnemonic,i.op_str

    def pic(load,add,reg):
        mnemonic,operands=op(load)
        assert mnemonic in ("ldr","ldr.w") and operands.startswith(f"{reg}, [pc, #")
        assert op(add)==("add",f"{reg}, pc")
        literal=((load+4)&~3)+int(operands.split("#")[1][:-1],0)
        return (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff

    assert pic(0x63b1d306,0x63b1d312,"r8")==NAMES
    names=unpack_from("<100I",image,NAMES-BASE)
    assert all(stock_string(image,p) not in SOURCES.values() for p in names)
    evidence={}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        for line,(source,fmt,call,text) in REPORTS.items():
            owner=SEARCH if line==0xbe else REGION
            assert op(call)==("bl",f"#{REPORT:#x}")
            assert op(call-(8 if line==0xbe else 10))[1]==f"r0, #{line:#x}"
            assert pic(call-(10 if line==0xbe else 12),call-4,"r1")==source
            assert pic(call-6,call-2,"r2")==fmt
            assert stock_string(image,fmt)==text and stock_string(image,source)==SOURCES[source]
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                              (call,)).fetchall()==[(owner,REPORT,"bl")]
            evidence[hex(fmt)]={"line":line,"owner":hex(owner),"call":hex(call)}
        for tag,formats in TAGS.items():
            assert image.count(f"[{tag}]".encode())==len(formats)
            assert db.execute("select string_va from string_tag where tag=? order by string_va",
                              (tag,)).fetchall()==[(fmt,) for fmt in formats]
    for ref in refs:
        shard=json.loads(subprocess.check_output(
            ["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        assert {row["tag"]:(row["state"],row["strings"]) for row in shard["items"]["tags"]
                if row["tag"] in TAGS}=={tag:("DECOMPILED",len(v)) for tag,v in TAGS.items()}
    return {"image_sha256":SHA,"original_sites":evidence,"prior_revisions":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["ffd8e757","8b737455"]),indent=2))
```
