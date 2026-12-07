# E2300 — YC shading-center arithmetic in two record layouts

Two exact S9R 396-byte functions consume the E2226 calibration interpolator at `0x6398970c`. Their arithmetic is the same on the tested routes, but they read the two ratio pairs from different record fields and widths.

| Exact entry | Indexed original incoming call sites | Numerator and denominator fields, in axis order |
| --- | --- | --- |
| `0x63989ce4` | `0x63989efe`, `0x6398a02e` | Four u8 fields at +0xde/+0xdd and +0xe0/+0xdf |
| `0x6398bdac` | `0x6398bfc8`, `0x6398c142` | Four u16 fields at +0x48/+0x4a and +0x4c/+0x4e |

The corrected spans end at 0x63989e70 and 0x6398bf38 respectively. The last native POP instructions in those bodies start at 0x63989e5a and 0x6398bf22. Both functions take two aligned writable word pointers and an aligned private input record. Input +0x70 selects mode 0, 1 or 2. Mode 0 stores two zeros without reading the ratio fields. Modes 1 and 2 short-circuit to the same result if either denominator is zero. The read sequence starts with the first denominator and stops before the second when the first is zero.

With positive denominators, both call the original local gate at `0x63987b90` with mask `0x10`. The gate enables the original E2226 selectors 36 and 37 if calibration +0x268 bit 4 is set and input +0x64 is neither 2 nor 3. Otherwise both use the signed halfwords at calibration +0x22a and +0x22c. Original stock slots `0x645a99a8` and `0x645acd50` point to calibration `0x64335c58` and override `0x6441d848`. The fixture populates private values at these addresses and preserves the original pointer words.

For each axis the code multiplies its signed center by the numerator field and divides by the positive denominator toward zero. After those two divides, both results are replaced with unsigned halfwords at override +6 and +8 when override byte +4 has bit 3 set and input +0x7c equals 1. The original multiplies each selected value by that axis's signed halfword scale and divides the signed low product word by 1,024 toward zero. Negative products receive a bias of 1,023 before the arithmetic shift, including products whose magnitude falls below 1,024. The fixtures use representable signed products and check both signs. Mode 1 takes scales from input +0x11c and +0x11a, and mode 2 from +0x11e and +0x120. It stores the first output followed by the second. With aliased outputs the second store determines the final value. The active route leaves that second output in r0, while the clear routes preserve the incoming first output pointer in r0.

The verifier stages a 2×1×2×2 private grid with distinct signed banks, exercises both E2226 interpolation rounding branches and either depth setting, and independently models the resulting centers before applying the parent transforms. Each stock extraction reproduces 1,748 full returns per entry. Across both entries there are 96 interpolated cases, 520 default-center cases, 200 overrides, 1,152 mode-zero cases and 1,728 zero-denominator cases. Overrides are a subset of the active interpolation/default cases. The 40 targeted boundary returns cross both entries, both active modes and disjoint or aliased outputs. Eight returns per product verify that −1 and −1,023 scale to zero, while −1,024 and −1,025 scale to −1. The other eight targeted cases load raw override halfwords 0x8001 and 0xffff and, with unity scales, write the positive words 32,769 and 65,535. Exact child and divider operands, exact source ratio reads, output stores, the full private output page and stack guards are checked. A second run passes without memory observers. Physical calibration provenance, runtime consumers and selectors beyond 0–2 remain open. The report route is outside the run.

The named ledgers and evidence at `b0716cbf` and `baf529da` contain no prior credit or cited exact entries. A separate membership run also checked the current local integration at `8dfdac7e`. Both exact S9R rows advance from UNMAPPED to DECOMPILED for the measured record widths, scales, selection and arithmetic. The gate and E2226 retain their prior treatment.

## Reproduction

Run from the repository root, using Python assertions, Capstone, Unicorn and the corrected 58,144-row index. The verifier accepts the 16,674,456-byte stock ILCE-6400 2.00 ORIL image at `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > first.json
python -B "$PACKET/verify.py" "$IMAGE_B" > second.json
cmp first.json second.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" b0716cbf baf529da
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" b0716cbf baf529da
```

Matching receipt SHA-256 is `5660d6c3d1cc9d2ef673b70b03bde076fdbd8f0554981c3ffb8dcb4bd044dcdd`.

### verify.py

```python
"""Replay both stock image-shading center calculations on private grid records."""
from collections import Counter
from hashlib import sha256
from itertools import chain, product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRIES=(0x63989ce4,0x6398bdac)
MIX,CELL,TRUNC,ROUND=0x6398970c,0x63983914,0x63d44aa4,0x63d44ab6
GATE,DIV=0x63987b90,0x635d9da0
CAL,OVERRIDE=0x64335c58,0x6441d848
SRC,GRID,MAP,X,Y,OUT,STACK,RET=(0x25100000+4096*i for i in range(8))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((ENTRIES[0],0x63989e5e),(ENTRIES[1],0x6398bf26),(GATE,0x63987c18),
      (MIX,0x63989ba2),(CELL,0x6398392e),(0x639839a2,0x63984334),
      (0x63984340,0x63984366),(0x63984374,0x6398443c),(TRUNC,0x63d44ae2),
      (0x635d9b28,0x635da022))
FORBIDDEN={0x63989e4a,0x6398bf12,0x63987bfc,0x63987c00}


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def signed(word):
    return (word+0x80000000)%2**32-0x80000000


def trunc(n,d):
    return (abs(n)//d)*(-1 if n<0 else 1)


def verify(image,observe):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code={p for a,b in CODE for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    for p in sorted(code|{0x645a9000,0x645ac000}):
        vm.mem_map(p,4096,5 if p in code else 1)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (SRC,GRID,MAP,X,Y,CAL&~4095,OVERRIDE&~4095):
        vm.mem_map(p,4096,u.UC_PROT_READ)
    for p in (OUT,STACK):
        vm.mem_map(p,4096,3)
    calls,writes,reads=[],[],[]
    digest=sha256()
    counts=Counter()

    def code_hook(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE) and pc not in FORBIDDEN, hex(pc)
        if pc in (GATE,MIX,DIV):
            calls.append((pc,*[cpu.reg_read(r) for r in REG[:2]]))

    def access(cpu,kind,p,n,v,_):
        if SP-400<=p<p+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert p in (OUT+16,OUT+24) and n==4
            writes.append((p,v&0xffffffff))
        elif p in {SRC+off for off in (0xdd,0xde,0xdf,0xe0,0x48,0x4a,0x4c,0x4e)}:
            reads.append((p-SRC,n))

    vm.hook_add(u.UC_HOOK_CODE,code_hook)
    if observe:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)

    ordinary = product(ENTRIES,(0,1,2),range(2),range(4),range(3),(1,2,3),
                       range(2),range(2),range(2),(None,))
    edges = ((entry,mode,1,3,2 if edge=="high" else 0,1,0,0,alias,edge)
             for entry,mode,alias,edge in product(ENTRIES,(1,2),range(2),(1,1023,1024,1025,"high")))
    for entry,mode,variant,denoms,override,blocked,depth,rounding,alias,edge in chain(ordinary,edges):
        wide=entry==ENTRIES[1]
        a,b=(402,311) if wide else (42,31)
        nx,ny=(177,219) if wide else (17,21)
        if not denoms&1:
            a=0
        if not denoms&2:
            b=0
        fallback=(-307,223) if variant else (421,-305)
        grid=bytearray(4096)
        grid[:4]=bytes((2,1,2,2))
        pack_into("<II",grid,0xc,MAP,0)
        pointers=bytearray(4096)
        pack_into("<II",pointers,32*4,X,Y)
        banks=((-651,-257,-809,-419,869,517,419,241),
               (913,579,411,83,-191,-419,-219,-573))
        sx=(129,-177,233,-419) if variant else (411,577,-131,-919)
        override_values = (529,307)
        if edge is not None:
            a,b,nx,ny = 1,1,1,1
            fallback = (-1,-1)
            scale = 1024 if edge=="high" else edge
            sx = (scale,)*4
            if edge=="high":
                override_values = (0x8001,0xffff)
        frac=(139,0,103,167)
        src=bytearray([0x57])*4096
        for i,t in enumerate(frac):
            src[0x8e+4*i]=0
            pack_into("<H",src,0x90+4*i,t)
        src[0x10c]=depth
        pack_into("<I",src,0x130,GRID)
        pack_into("<I",src,0x70,mode)
        pack_into("<I",src,0x64,blocked)
        pack_into("<I",src,0x7c,1 if override!=1 else 0)
        pack_into("<4h",src,0x11a,*sx)
        if wide:
            pack_into("<4H",src,0x48,nx,a,ny,b)
        else:
            src[0xdd:0xe1]=bytes((a,nx,b,ny))
        output=bytearray([0xa7])*4096
        p,q=OUT+16,OUT+(16 if alias else 24)
        for p0,data in ((SRC,src),(GRID,grid),(MAP,pointers),(OUT,output),(STACK,b"\x59"*4096)):
            vm.mem_write(p0,bytes(data))
        for p0,bank in zip((X,Y),banks,strict=True):
            page=bytearray([0xa3])*4096
            pack_into("<8h",page,0,*bank)
            vm.mem_write(p0,bytes(page))
        config=bytearray(4096)
        cfg_start=CAL&4095
        config[cfg_start+0x268]=0 if variant else 0x10
        config[cfg_start+0x26a]=rounding
        pack_into("<2h",config,cfg_start+0x22a,*fallback)
        vm.mem_write(CAL&~4095,bytes(config))
        vm.mem_write(OVERRIDE+4,pack("<BB2H",8 if override else 0,0,*override_values))

        def blend(u0,v,t):
            n=(v-u0)*t
            return u0+(-1 if n<0 else 1)*((abs(n)+128*rounding)//256)

        def grid_mix(bank):
            def at(z):
                return blend(*(blend(bank[z*2+w],bank[4+z*2+w],frac[0]) for w in (0,1)),frac[3])
            return blend(at(0),at(1),frac[2]) if depth else at(0)

        expected=[]
        value=(0,0)
        if mode and denoms==3:
            expected=[(GATE,SRC,0x10)]
            mix_active = blocked==1 and not variant
            if mix_active:
                expected.extend(((MIX,SRC,36),(MIX,SRC,37)))
                centers=tuple(grid_mix(bank) for bank in banks)
            else:
                centers=fallback
            numerators=(signed(centers[0]*nx),signed(centers[1]*ny))
            expected.extend((DIV,n&0xffffffff,d) for n,d in zip(numerators,(a,b),strict=True))
            xx,yy=(trunc(numerators[0],a),trunc(numerators[1],b))
            if override==2:
                xx,yy=override_values
            fx,fy=(sx[1],sx[0]) if mode==1 else (sx[2],sx[3])
            products=(signed(xx*fx),signed(yy*fy))
            value=tuple(trunc(n,1024) for n in products)
            if edge=="high":
                assert value==(32769,65535)
            elif edge is not None:
                assert products==(-edge,-edge)
                assert value==((0,0) if edge<1024 else (-1,-1))
            counts["interpolation" if mix_active else "defaults"]+=1
            counts["override"]+=override==2
        else:
            counts["mode-zero" if mode==0 else "zero-denominator"]+=1
        regs=[p,q,SRC]+[0x11330000+i for i in range(3,13)]
        for reg,n in zip(REG,regs,strict=True):
            vm.reg_write(reg,n)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        calls.clear()
        writes.clear()
        reads.clear()
        vm.emu_start(entry|1,RET,count=4300)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in REG[4:12]]==regs[4:12]
        assert vm.reg_read(REG[0])==((value[1]&0xffffffff) if mode and denoms==3 else p)
        assert calls==expected,(hex(entry),calls,expected)
        stores=[(addr,n&0xffffffff) for addr,n in zip((p,q),value,strict=True)]
        for addr,n in stores:
            pack_into("<I",output,addr-OUT,n)
        if observe:
            assert writes==stores,(writes,stores)
            if mode:
                fields=(0x4a,0x4e,0x48,0x4a,0x4e,0x4c) if wide else (0xdd,0xdf,0xde,0xdd,0xdf,0xe0)
                reach = 1 if not a else 2 if not b else 6
                assert reads==[(off,2 if wide else 1) for off in fields[:reach]]
            else:
                assert not reads
        assert vm.mem_read(OUT,4096)==output and vm.mem_read(SRC,4096)==src
        assert vm.mem_read(STACK,0x670)==b"\x59"*0x670 and vm.mem_read(SP,0x800)==b"\x59"*0x800
        if edge=="high":
            counts["high-bit-override"]+=1
        elif edge is not None:
            counts[f"negative-product-{edge}"]+=1
        counts[hex(entry)]+=1
        digest.update(repr((entry,mode,variant,denoms,override,blocked,depth,rounding,alias,edge,calls,stores)).encode())
    for label in ("high-bit-override",*(f"negative-product-{n}" for n in (1,1023,1024,1025))):
        assert counts[label]==8
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    image=stock(sys.argv[1])
    result=verify(image,True)
    assert result==verify(image,False)
    print(json.dumps(result,sort_keys=True))
```

### membership.py

```python
"""Verify the two exact shading rows and stock arithmetic edges."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CAL, ENTRIES, MIX, OVERRIDE, SHA, stock

INCOMING = (((0x63989efe,0x63989e70),(0x6398a02e,0x63989f8c)),
            ((0x6398bfc8,0x6398bf38),(0x6398c142,0x6398c09c)))
CALLS = ((0x63989d3a,0x63989d44,0x63989dd0,0x63989dda),
         (0x6398be02,0x6398be0c,0x6398be98,0x6398bea2))
REFS = ("b0716cbf","baf529da")


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]

    for (add,pool) in ((0x63989cf4,0x63989e60),(0x6398bdbc,0x6398bf28)):
        base=(add+4+word(pool))&0xffffffff
        slots=(base+word(pool+4),base+word(pool+8))
        assert base==0x645a21e4 and slots==(0x645a99a8,0x645acd50)
        assert tuple(word(s) for s in slots)==(CAL,OVERRIDE)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert len(signals["functions"])==58144 and signals["meta"]["image_sha256"]==SHA
        for va,edges,sites in zip(ENTRIES,INCOMING,CALLS,strict=True):
            assert domains.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (396,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (va,)).fetchall()==[(pc,outer,"bl") for pc,outer in edges]
            for pc,_ in edges:
                assert op(pc)==("bl",f"#{va:#x}")
            assert db.execute("select site_va,kind from call_edge where caller_va=? and callee_va=? order by site_va",
                              (va,MIX)).fetchall()==[(pc,"bl") for pc in sites]
            for pc in sites:
                assert op(pc)==("bl",f"#{MIX:#x}")
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0) not in ENTRIES for line in raw.splitlines())
        hits=subprocess.run(["git","grep","-ilE","63989ce4|6398bdac",ref,"--","docs/evidence",
                             "docs/map/sources","docs/avcam-map"],text=True,capture_output=True)
        assert hits.returncode==1 and not hits.stdout and not hits.stderr
    print(json.dumps(dict(image=SHA,entries={hex(va):396 for va in ENTRIES},refs=refs),sort_keys=True))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS)
```
