# E2112 — YC shading-grid level selection and routed record writes

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index assigns exact 444-byte entry `0x639835c8` to S9R. The original BL at `0x6398ba88` belongs to E1946's named YC lens-shading caller `0x6398b7d8`. E1951 established the inactive return and the active sampling prefix ending at `0x6398366c`. This proof continues that owner through its original return across both active paths. Prior-credit checks retain its existing LOCATED state on `14eada64` and `13128e48` before applying the proposed upgrade.

The active flag is byte +0xda in the parameter object. When it is zero, the function clears +0xcd and writes status 2 to +0xd0 for a nonzero byte at +0xc4, or status 0 otherwise. Active inputs select E1951's stock index and weight buffers. Mode 16 at +0xcc selects the cap-15 grid. Other modes select the cap-10 grid. The original forms 32 halfwords from the signed coefficient sequence at +0xa4. For stock index q below the cap and weight w, the sampled coefficient is `floor(((256−w) × a + w × b + 128)/256)` using adjacent coefficients. At or above the cap, it uses the capped coefficient. Each staged halfword is the low halfword of 16,384 minus the sampled value.

After staging the samples, the original reads byte +0x2b2 of the record selected by packaged slot `0x645a99a8`. Exact value one calls E1875's original gain routine. Other values select gain nine. For the admitted E1875 gain domain, the original calculates the sample column as `clamp(floor((31 × gain + 5)/10),16,31)`. It scans the stock 32-column threshold table at `0x63e6315a` for that column. Starting at level 13 and descending to 1, it compares the selected sample to the unsigned threshold at row level minus one. It continues downward while the sample is at least that threshold. On the first smaller sample, it uses that level and reads the next row's threshold. For a positive gap, it subtracts one level when the low halfword of the quotient `16 × (sample − next_threshold) / gap`, truncated toward zero, exceeds eight. Completing the scan gives level zero. It writes status 1 at +0xd0 and the level byte at +0xcd.

The last active gate reads +0x1f of the record at packaged slot `0x645a8420`. Gate 5 and selector 1 through 16 write the same level byte to an additional private output record at slot `0x645a6094`. Selector 1 writes +0x850. Selectors 3, 4, 10 and 11 write +0x10c8. Selector 16 writes +0x414. The other in-range selectors write +0xc8c. Other gates or out-of-range selectors leave that record untouched. The verifier supplies private records at the addresses encoded in all three stock slots and checks the original table reads and native writes. Those records are fixtures for the local function contract.

The 693 complete returns include 690 active cases, all 14 levels, all five sample columns reachable from gains 5 through 9, 1,418 non-stack writes and 32 routed writes. The replay checks the 32 sampled halfword stores in every active case, the selected threshold reads, exact output stores, return PC, preserved registers and full output-page canaries. It uses aligned disjoint private records, ordered E1875 gain thresholds and the E1875 bounded numerator domain. The evidence supports LOCATED→SPEC_READY for this owner. It adds no grades for the original caller, previously credited gain leaf or E2107 lookup owners. The live producers and physical meaning of the output levels remain open.

## Reproduction

Save both scripts under `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. Trailing refs add grade and overlap checks.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 13128e48
```

Both stock extractions produce receipt SHA-256 `d4e78074f8f60f77f7264b03777903ae56e4b3bc88301bfa63dae279c7b05d00`.

### verify.py

```python
"""Replay the full YC shading-grid sampler and stock level selection."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, ENTRY, GAIN = 0x635c6000, 0x639835c8, 0x63983538
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OBJ, STACK, RET = (0x1d000000+4096*i for i in range(3))
SP, FRAME = STACK+0x800, STACK+0x800-152
CAL, MODE, OUT = 0x64335c58, 0x6433bc70, 0x6435cc38
SLOTS = {0x645a99a8:CAL, 0x645a8420:MODE, 0x645a6094:OUT}
RAMP=0x63e6315a
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
GRIDS={16:(0x63f2c09d,0x63f2c0e9,15),0:(0x63f2c0bd,0x63f2c073,10)}
CODE=((ENTRY,0x63983708),(0x63983718,0x6398375c),(GAIN,0x639835be),
      (0x63ab8098,0x63ab82d8),(0x635d9b28,0x635da022))
ARM_COPY=0x63ab8098


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def gain_oracle(coeff,mode,low,high,end):
    a,b=(coeff[8],coeff[15]) if mode==16 else (coeff[5],coeff[10])
    assert a<=16384
    raw=(16*(16384-a)//(16384-b))&0xffff if b<16384 else 0
    end=min(9,max(5,end))
    if high==low or raw<low:
        return 9
    if raw>=high:
        return end
    return end+(9-end)*(high-raw)//(high-low)


def div0(n,d):
    return (abs(n)//d)*(-1 if n<0 else 1)


def case(image,mode,enable,marker,coeff,gate,thresholds,route,selector):
    raw=bytearray(b"\xa5"*4096)
    pack_into("<I",raw,0,selector)
    pack_into("<16h",raw,0xa4,*coeff)
    raw[0xcc],raw[0xda],raw[0xc4]=mode,enable,marker
    cal=bytearray(b"\xa5"*0x300)
    cal[0x2b2]=gate
    cal[0x2b3:0x2b6]=bytes(thresholds)
    result,samples,column=None,[],None
    ramp_reads=[]
    if not enable:
        result=0
        expected=[(OBJ+0xcd,1,0),(OBJ+0xd0,4,2 if marker else 0)]
    else:
        index,weight,max_q=GRIDS[16 if mode==16 else 0]
        for q,w in zip(image[index-BASE:index-BASE+32],image[weight-BASE:weight-BASE+32]):
            sample=coeff[max_q] if q>=max_q else ((256-w)*coeff[q]+w*coeff[q+1]+128)//256
            samples.append((16384-sample)&65535)
        gain=gain_oracle(coeff,mode,*thresholds) if gate==1 else 9
        column=min(31,max(16,(31*gain+5)//10))
        value=samples[column]
        result=0
        for level in range(13,0,-1):
            offset=2*(32*(level-1)+column)
            ramp_reads.append((RAMP+offset,2))
            upper=unpack_from("<H",image,RAMP-BASE+offset)[0]
            if value>=upper:
                continue
            offset+=64
            ramp_reads.append((RAMP+offset,2))
            lower=unpack_from("<H",image,RAMP-BASE+offset)[0]
            result=level
            if upper>lower and div0(16*(value-lower),upper-lower)&0xffff>8:
                result-=1
            break
        expected=[(OBJ+0xd0,4,1),(OBJ+0xcd,1,result)]
        if route==5 and 1<=selector<=16:
            offset=0x850 if selector==1 else 0x414 if selector==16 else (
                0x10c8 if selector in (3,4,10,11) else 0xc8c)
            expected.append((OUT+offset,1,result))

    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    stock_spans=(*CODE,(0x639835c0,0x639835c8),(0x6398375c,0x63983784),
                 (0x63983708,0x63983718),(RAMP,RAMP+896),
                 *((a,a+4) for a in SLOTS),
                 *((p&~3,(p+35)&~3) for i,w,_ in GRIDS.values() for p in (i,w)))
    stock_pages={p for lo,hi in stock_spans for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    for page in stock_pages:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for p,n,perm in ((OBJ,4096,3),(STACK,4096,3),(RET,4096,5),
                     (CAL&~4095,4096,1),(MODE&~4095,4096,1),(OUT&~4095,8192,3)):
        vm.mem_map(p,n,perm)
        vm.mem_write(p,b"\xa5"*n)
    vm.mem_write(OBJ,bytes(raw))
    vm.mem_write(CAL,bytes(cal))
    vm.mem_write(MODE+0x1f,bytes([route]))
    for i,reg in enumerate(REG):
        vm.reg_write(reg,OBJ if i==0 else 0x77880000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    seen,seen_samples,seen_ramp,copies,gain_calls=[],[],[],[],[]
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc==GAIN:
            gain_calls.append(vm.reg_read(REG[0]))
        if pc==ARM_COPY:
            copies.append(tuple(vm.reg_read(reg) for reg in REG[:3]))
    allowed_private={(OBJ+0xda,1),(OBJ+0xc4,1),(OBJ+0xcc,1),(OBJ,4),
                     (MODE+0x1f,1),*((CAL+i,1) for i in range(0x2b2,0x2b6)),
                     *((OBJ+i,2) for i in range(0xa4,0xc4,2))}
    def memory(_,kind,a,n,v,__):
        if SP-256<=a<a+n<=SP:
            if kind==u.UC_MEM_WRITE and FRAME<=a<FRAME+64:
                seen_samples.append((a,n,v&0xffff))
            return
        if kind==u.UC_MEM_WRITE:
            seen.append((a,n,v&((1<<(8*n))-1)))
            assert seen==expected[:len(seen)],(mode,route,selector,seen,expected)
        else:
            assert (a,n) in allowed_private or any(lo<=a<a+n<=hi for lo,hi in stock_spans),(hex(a),n)
            if RAMP<=a<RAMP+896:
                seen_ramp.append((a,n))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,RET,count=2700)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(reg) for reg in REG[4:12]]==[0x77880000+i for i in range(4,12)]
    assert seen==expected and seen_ramp==ramp_reads
    assert seen_samples==[(FRAME+2*i,2,v) for i,v in enumerate(samples)]
    assert copies==([(FRAME+0x60,index,32),(FRAME+0x40,weight,32)] if enable else [])
    assert gain_calls==([OBJ] if enable and gate==1 else [])
    out=bytearray(b"\xa5"*8192)
    for a,n,v in expected:
        page,base=(raw,OBJ) if a<OBJ+4096 else (out,OUT&~4095)
        page[a-base:a-base+n]=v.to_bytes(n,"little")
    assert vm.mem_read(OBJ,4096)==raw and vm.mem_read(OUT&~4095,8192)==out
    assert vm.mem_read(SP,32)==b"\xa5"*32 and vm.mem_read(STACK,32)==b"\xa5"*32
    return [mode,enable,marker,coeff,gate,thresholds,route,selector,result,column,seen,seen_ramp]


def verify(image):
    for slot,pointer in SLOTS.items():
        assert unpack_from("<I",image,slot-BASE)==(pointer,)
    profiles=[(v,)*16 for v in (-32768,-100,0,100,1590,2600,4100,5700,7300,9300,11000,12500,14500,16384)]
    profiles.extend((tuple(1037*i-8033 for i in range(16)),tuple(8000-971*i for i in range(16))))
    rows=[case(image,mode,1,0,coeff,gate,th,0,0) for mode,coeff,gate,th in product(
        (0,16,255),profiles,(0,1,2),((0,0,0),(3,35,2),(0,42,7),(4,200,255)))]
    rows.extend(case(image,mode,255,0,profiles[8],1,(3,35,5),route,sel)
                for mode,route,sel in product((0,16),(0,5,6),(0,*range(1,17),17,0xffffffff)))
    rows.extend(case(image,0,0,marker,profiles[0],1,(0,0,0),5,1) for marker in (0,1,255))
    return {"image_sha256":SHA,"complete_returns":len(rows),"active_returns":sum(bool(r[1]) for r in rows),
            "output_writes":sum(len(r[-2]) for r in rows),
            "routed_writes":sum(len(r[-2])==3 for r in rows),
            "observed_levels":sorted({r[8] for r in rows if r[1]}),
            "sample_columns":sorted({r[9] for r in rows if r[1]}),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check the exact shading owner and the earlier bounded LOCATED proof."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, GAIN, SHA, stock

PRIOR="docs/evidence/1951-avcam-yc-shading-grid-samples.md"
GAIN_NOTE="docs/evidence/1875-avcam-yc-coefficient-banks-and-shading-gain.md"


def check(image,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def branch(site,target):
        i,=cs.disasm(image[site-BASE:site-BASE+4],site)
        assert (i.mnemonic,i.op_str)==("bl",f"#{target:#x}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert domains.get(ENTRY,"9R")=="9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[
            (444,"code","prologue")]
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",(ENTRY,)).fetchall()==[
            (0x6398ba88,0x6398b7d8,"bl")]
    branch(0x6398ba88,ENTRY)
    branch(0x6398367a,GAIN)
    for ref in refs:
        note=subprocess.check_output(["git","show",f"{ref}:{PRIOR}"],text=True)
        assert "supports LOCATED for the exact containing function" in note and "0x6398366c" in note
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va)!=ENTRY
        found=subprocess.run(["git","grep","-in","639835c8",ref,"--","docs"],text=True,capture_output=True)
        assert found.returncode==0,found.stderr
        for match in found.stdout.splitlines():
            _,path,_,line=match.split(":",3)
            if path==PRIOR:
                continue
            if path==GAIN_NOTE:
                assert "(0x639835c0,0x639835c8)" in line
            else:
                assert path in ("docs/map/imaging-pipeline.md","docs/map/qemu-a6400.md")
                assert "1951-avcam-yc-shading-grid-samples.md" in line
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,"entry":hex(ENTRY),
            "size":444,"incoming_sites":["0x6398ba88"],"prior_grade":"LOCATED","refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
