# E2371 — Lens curve endpoint order and interpolation

- **Date:** 2026-11-30

The stock lens routine at `0x63831254` calculates a halfword from a table of unsigned 32-bit keys and a separate grid of 16-bit samples. The two original callers issue direct calls at `0x63d0e412` and `0x63d0e44e`. The replay exercises the indexed entry and both caller windows. At the caller windows, the preceding calculation's key and mode have already been staged. The origin of a lens's calibration data remains open.

| Mode | Ordinary calculation |
| --- | --- |
| 0 | Search the keys for the sample interval. Interpolate the two halfword samples using the distances to the endpoints. Inputs outside the covered range select the respective endpoint mode. |
| 1 | Use the first pair. If its keys increase, extrapolate from the first sample. Equal keys select that first sample. Decreasing keys produce the `OVERINF` report. |
| 2 | Use the last pair. If its keys increase, extrapolate from the last sample. Equal keys select that last sample. Decreasing keys produce the `OVERMOD` report. |

The first calculation uses unsigned word products and unsigned division, then retains the low halfword. With more than one sample row, the low 16 bits of `phase >> 7` select the row and the low seven phase bits weight neighboring rows. Row 128 uses the terminal row alone. In the tested range, a row above 128 returns zero. The single-row configuration bypasses this second interpolation. The active path requires the first enable field to equal one and object byte +0x2768 to be nonzero. Curve fixtures use modes 0–2 and at least two keys. Only the separate bracket-search helper is tested with one key.

Both report paths load their two words from the selected key pair. The unsigned comparison triggers when the later key is less than the earlier one. The logger prints those same words as signed decimal values, later key first. The verifier executes the stock formatter, checks the exact NUL-terminated output and its length, and stops at the original text consumer entry `0x6393f794`. It verifies the distinct logger calls at `0x63831382` and `0x638313c0`. Continuation after the text consumer and delivery to a physical device remain open.

| S9R item | Previous | Verified grade |
| --- | --- | --- |
| `OVERINF` (one indexed string) | LOCATED | DECOMPILED |
| `OVERMOD` (one indexed string) | LOCATED | DECOMPILED |
| `0x63831254`, 504 bytes | UNMAPPED | DECOMPILED |
| `0x63d0e3b2`, 50 bytes | UNMAPPED | DECOMPILED |

The bracket search compares unsigned keys and returns an index into a nonempty table. On strictly increasing keys, an exact interior hit returns that key's index. A query equal to the last key returns the preceding interval index for tables with at least two entries. A query greater than the last key returns its index. The verifier checks direct returns against an independent insertion-point oracle on strictly increasing tables, also exercising values on either side of the 32-bit sign boundary. Duplicate keys use a native-shaped bracket model. The evidence is limited to nonempty tables and records the reachable search within the original lens calculation.

Each extraction produced 149 numeric returns and six formatted reports at each of three entry points, plus 506 direct search returns. The 971 cases cover equal and reversed key pairs, extrapolation, phase boundaries and preserved registers at direct numeric returns. The input table, grid and object are private numerical fixtures. No native callee is replaced.

The two earlier commits `3aafd48f` and `9f4e3432` located the tag strings. Both preserved the S9R function counters. The current nine function ledgers contain neither exact start at `fa7efbe8` or `5af7c019`.

## Reproduction

Use Python assertions and Unicorn 2.1.4, with Capstone 5.0.7 (5.0.9 distribution). Both independently extracted copies are the same ILCE-6400 v2.00 build. Each stock ORIL is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the Python fence as `verify.py` in a separate `PACKET` directory. Set `IMAGE_A` and `IMAGE_B` to the stock files and run from the repository root. Use an empty writable `INDEX_DIR` and the corrected indexer from the tracked checkout. Its function table must contain 58,144 entries.

```sh
PYTHONPATH=. python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite" > receipt.json
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" "$INDEX_DIR/avcam_map.sqlite" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

The identical receipts have SHA-256 `bfcebe17a9a5619a19d2fe54b34b4433392b1ac69a23a49495a8b64b450fc68a`.

### verify.py

```python
"""Reproduce optical curve arithmetic and its two endpoint-order reports."""
from bisect import bisect_right
import hashlib
import itertools
import json
from pathlib import Path
import sqlite3
import struct
import sys

import unicorn as u
from unicorn import arm_const as a
from tools.research import avcam_shards

BASE, SHA = 0x635c6000, "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CURVE, SEARCH, LOG = 0x63831254, 0x63d0e3b2, 0x6393ff0c
TEXT, OUTPUT = 0x6393ff30, 0x6393f794
FMT = {1: (0x63efc321,"OVERINF"), 2: (0x63efc34c,"OVERMOD")}
CALL = {0x63d0e408: 0x63d0e416, 0x63d0e448: 0x63d0e452}
REG = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(13))
OBJ, CONF, KEYS, TABLE, STACK, DONE = (0x16000000+0x10000*i for i in range(6))
SP = STACK+0xc00
M = 0xffffffff
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
FMT_PAGES = (0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,
             0x63abc000,0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
ROM = (0x63e39000,0x63e3a000,0x63ed8000,0x63efc000)
CODE = ((CURVE,0x63831442),(SEARCH,0x63d0e3e4),(0x635d9b28,0x635d9d7a),*CALL.items())

def bracket(keys, x):
    low, high = 0, len(keys)-1
    while high-low > 1:
        mid = (high+low)//2
        if keys[mid] == x:
            return mid
        if keys[mid] > x:
            high = mid
        else:
            low = mid
    return high if keys[high] < x else low

def cell(row, col):
    return (0x7d11*col+0x170b*row+101)&65535

def expected(keys, x, mode, phase, single, gate):
    if not gate:
        return 0, None
    r = (phase >> 7) & 65535
    if single:
        r = 0
    elif r > 128:
        return 0, None
    s = r if single or r==128 else r+1
    if mode==0:
        i=bracket(keys,x)
        if i==len(keys)-1:
            mode=2
        elif keys[i]>x:
            mode=1
    if mode in (1,2):
        i=0 if mode==1 else len(keys)-2
    lo,hi=keys[i:i+2]
    if mode and hi < lo:
        return None,(mode,hi,lo)
    def sample(row):
        a0,b=cell(row,i),cell(row,i+1)
        if lo==hi:
            return b if mode==2 else a0
        if mode==0:
            numerator=((hi-x)*a0+(x-lo)*b)&M
            value=numerator//((hi-lo)&M)
        else:
            distance=(lo-x) if mode==1 else (x-hi)
            offset=((distance*(b-a0))&M)//(hi-lo)
            value=a0-offset if mode==1 else b+offset
        return value&65535
    first=sample(r)
    if r==s:
        return first,None
    frac=phase&127
    return ((first*(128-frac)+sample(s)*frac)>>7)&65535,None

def signed(x):
    return x if x < 0x80000000 else x-0x100000000

def replay(image,start,keys,x,mode,phase,single,gate):
    cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    mapped=set()
    def page(address, flags, stock=False):
        address &= ~4095
        if address in mapped:
            return
        mapped.add(address)
        cpu.mem_map(address,4096,flags)
        if stock:
            cpu.mem_write(address,image[address-BASE:address-BASE+4096])
    rx=u.UC_PROT_READ|u.UC_PROT_EXEC
    rw=u.UC_PROT_READ|u.UC_PROT_WRITE
    for lo,hi in CODE:
        for p in range(lo&~4095,((hi-1)&~4095)+4096,4096):
            page(p,rx,True)
    for p in FMT_PAGES:page(p,rx,True)
    for p in ROM:page(p,u.UC_PROT_READ,True)
    for p in (LOCALE,INIT):page(p,rw,True)
    for p in (OBJ,OBJ+0x2768,CONF,KEYS,TABLE):page(p,u.UC_PROT_READ)
    page(STACK,rw)
    page(DONE,rx)
    cpu.mem_write(OBJ,struct.pack("<I",int(gate)))
    cpu.mem_write(OBJ+0x2768,b"\x01")
    for offset,value in ((12,CONF),(24,KEYS),(28,TABLE)):
        cpu.mem_write(OBJ+offset,struct.pack("<I",value))
    cpu.mem_write(CONF+4,struct.pack("<I",1 if single else 129))
    cpu.mem_write(KEYS,struct.pack("<"+"I"*(len(keys)+1),len(keys),*keys))
    cells=[cell(row,col) for row in range(129) for col in range(len(keys))]
    cpu.mem_write(TABLE,struct.pack("<"+"H"*len(cells),*cells))
    regs=[0x62340000+i for i in range(13)]
    regs[:4]=[OBJ,x,mode,phase]
    if start in CALL:
        cpu.mem_write(SP,struct.pack("<II",x,mode))
        if start==0x63d0e408:
            regs[5],regs[6]=OBJ,phase
        else:
            regs[4],regs[5]=phase,SP
    elif start==SEARCH:
        regs[:3]=[KEYS+4,len(keys),x]
    for reg,val in zip(REG,regs):cpu.reg_write(reg,val)
    cpu.reg_write(a.UC_ARM_REG_SP,SP)
    cpu.reg_write(a.UC_ARM_REG_LR,DONE|1)
    if start==SEARCH:
        value,report=bracket(keys,x),None
        if all(left < right for left,right in zip(keys,keys[1:])):
            expected_index = max(0, bisect_right(keys,x)-1)
            if x==keys[-1]:
                expected_index = max(0,len(keys)-2)
            assert value==expected_index
    else:
        value,report=expected(keys,x,mode,phase,single,gate)
    stop=OUTPUT if report else CALL.get(start,DONE)
    seen=[]
    args=None
    txt=None
    after_log=False
    key_reads=[]
    def insn(vm,pc,size,_):
        nonlocal args,txt,after_log
        if pc==CURVE:
            assert [vm.reg_read(reg) for reg in REG[:4]]==[OBJ,x,mode,phase]
        if pc==LOG:
            assert report and not after_log
            after_log=True
            m,hi,lo=report
            args=[vm.reg_read(reg) for reg in REG[:3]]
            assert args==[FMT[m][0],hi,lo]
            assert vm.reg_read(a.UC_ARM_REG_LR)==(0x63831387 if m==1 else 0x638313c5)
        if pc==TEXT:
            addr=vm.reg_read(a.UC_ARM_REG_SP)
            count=vm.reg_read(REG[0])
            txt=bytes(vm.mem_read(addr,count+1))
            assert txt==(f"LC: Lens: [{FMT[report[0]][1]}]CamcurveDataError {signed(report[1])} {signed(report[2])}".encode()+b"\0")
        if pc==stop:
            if report:
                assert after_log and txt is not None and vm.reg_read(REG[0])==1
                assert vm.reg_read(REG[2])==len(txt)-1
                assert bytes(vm.mem_read(vm.reg_read(REG[1]),len(txt)))==txt
            vm.emu_stop()
            return
        if after_log:assert (pc&~4095) in FMT_PAGES
        else:assert any(lo<=pc and pc+size<=hi for lo,hi in CODE),hex(pc)
        seen.append(pc)
    def memory(vm,kind,addr,width,v,_):
        if STACK<=addr and addr+width<=STACK+4096:return
        if kind==u.UC_MEM_WRITE:
            assert after_log and any(lo<=addr and addr+width<=hi for lo,hi in ((LOCALE,LOCALE+54),(INIT,INIT+8)))
            return
        if after_log and (addr&~4095) in (*FMT_PAGES,*ROM,LOCALE&~4095,INIT&~4095):return
        if KEYS <= addr < KEYS + 4*(1+len(keys)):
            assert width==4 and (addr-KEYS)%4==0
            key_reads.append(addr)
            return
        assert (addr,width) in [(OBJ,4),(OBJ+0x2768,1),(OBJ+12,4),(OBJ+24,4),(OBJ+28,4),(CONF+4,4)] or (
            TABLE<=addr and addr+width<=TABLE+2*len(cells) and width==2) or (0x63831444<=addr<0x6383144c and width==4),(hex(addr),width)
    cpu.hook_add(u.UC_HOOK_CODE,insn)
    cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    cpu.emu_start(start|1,0,count=40000)
    assert cpu.reg_read(a.UC_ARM_REG_PC)==stop
    if report:
        i=0 if report[0]==1 else len(keys)-2
        assert key_reads[-2:]==[KEYS+4*(i+1),KEYS+4*(i+2)]
    else:
        assert cpu.reg_read(REG[0])==value and cpu.reg_read(a.UC_ARM_REG_SP)==SP
        if start in (CURVE,SEARCH):
            assert [cpu.reg_read(reg) for reg in REG[4:12]]==regs[4:12]
    return (hex(stop),value,txt.decode() if txt else None)

def main():
    assert __debug__
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size in ((CURVE,504),(SEARCH,50)):
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region from function where va=?",(va,)).fetchall()==[(size,"code")]
        for m,(va,name) in FMT.items():
            msg=f"LC: Lens: [{name}]CamcurveDataError %d %d"
            assert db.execute("select va from string where text=?",(msg,)).fetchall()==[(va,)]
            assert image[va-BASE:va-BASE+len(msg)+1]==msg.encode()+b"\0"
    digest=hashlib.sha256()
    counts={}
    def check(start,keys,x,mode,phase,single=False,gate=True):
        stop,val,txt=replay(image,start,keys,x,mode,phase,single,gate)
        counts[(hex(start),stop)]=counts.get((hex(start),stop),0)+1
        digest.update(json.dumps((start,keys,x,mode,phase,single,gate,stop,val,txt)).encode()+b"\n")
    for start in (CURVE,*CALL):
        for x,mode,phase in itertools.product((0,9,10,20,27,40,42,M),(0,1,2),(0,127,128,16383,16384,16512)):
            check(start,(10,20,30,40),x,mode,phase)
        for pair in ((10,10),(30,10),(M,0x80000001),(0x80000001,0x7fffffff),(0,M)):
            for mode in (1,2):
                check(start,pair,27,mode,21,True)
        check(start,(5,12),17,0,129,False,False)
    for length in range(1,12):
        keys=tuple(range(10,10+length*3,3))
        for x in (*range(6,47),M):
            check(SEARCH,keys,x,0,0)
    for keys in ((2,5,5,9),(7,7,7,7),(0,1,0x7fffffff,0x80000000,M),(8,13,21)):
        for x in (*keys,0,4,6,14,0x7ffffffe,0x80000001,M):
            check(SEARCH,keys,x,0,0)
    print(json.dumps({"image_sha256":SHA,"case_digest":digest.hexdigest(),
        "paths":{a+" -> "+b:n for (a,b),n in sorted(counts.items())}},indent=2,sort_keys=True))
if __name__=="__main__":
    main()
```
