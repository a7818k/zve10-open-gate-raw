# E2304 — CamHead and Leo shading-center coordinate publication

Two stock two-output consumers call the E2300 shading-center computations. Local stock labels identify `CamHead::CalcCenterBase` and `Leo::CalcCenterBase`. Each entry has four original incoming BLs from a single caller. Their ordinary column pairs are (0,4), (1,5), (2,6) and (3,7). At entry r0 and r1 are aligned writable halfword pointers, r2/r3 hold the column pair, and the first stack word points to the private source record.

| Original S9R entry | Indexed bytes | Existing E2300 child | Coordinate upper bound |
| --- | ---: | --- | ---: |
| `0x63989e70` | 284 | `0x63989ce4` | 8,191 |
| `0x6398c09c` | 260 | `0x6398bdac` | 16,383 |

The parent gate calls `0x63987b90` with mask 1. The fixtures vary calibration +0x268 bit 0 and stage the accepted context. When the gate is off, CamHead uses source words +0x1c/+0x20 and Leo uses +0x50/+0x5c. When the gate is on, the parent executes both original E2226 column interpolations. With both denominators positive it subtracts the corresponding calibration anchor, multiplies by the numerator, divides toward zero and adds the same source base word. The anchors are unsigned halfwords at calibration +0x23c/+0x23e for CamHead and +0x238/+0x23a for Leo. The ratio operands use the original byte or halfword layout identified in E2300. If either denominator is zero, CamHead replaces both base values with 8,191. Leo instead retains both original raw interpolants.

The original E2300 child produces two signed deltas, and the parent adds them to the corresponding base. For source bytes +0xe1 and +0xe2 both nonzero, CamHead subtracts the resulting coordinates from source words +0x14 and +0x18 respectively. Both-zero flags preserve the unmirrored coordinates. Leo keeps its coordinates unmirrored with either admitted equal flag pair. Both parents cap the outputs at their own upper bound and floor a negative second coordinate to zero. The fixtures require a nonnegative first coordinate after the applicable mirror. First-coordinate negative paths and mismatched flip flags can reach reporters and are outside replay. The separate four-output Leo routine `0x6398bf38` receives no credit.

The verifier uses the packaged calibration pointer words with private calibration and grid data at their selected addresses. It independently models parent and child interpolation, ratio arithmetic, signed deltas, flag choice and final coordinate storage. Each stock extraction reproduces 1,536 true returns per owner. Across both owners, 384 cases apply parent ratios, 1,152 take original zero-denominator routes and 1,536 use fixed bases. The corpus includes 456 upper first-coordinate caps, 360 upper second-coordinate caps and 864 second-coordinate floors. The verifier checks actual E2226 selector and divider operands, original source read widths, ordered output stores, complete output contents, saved registers, SP and stack guards. A second run without memory observers reproduces the same outputs and transcript.

Both rows advance from UNMAPPED to DECOMPILED for these local numerical contracts. The merged baseline `b0716cbf` has neither exact mention. At `cd7733cc`, E2300 cites both as callers and additionally uses the CamHead value as the prior child's exclusive span end. Neither mention gives them prior credit. This evidence leaves prior child grades, original producer provenance and downstream optical effects open.

## Reproduction

Save both scripts under PACKET. Run with Python assertions, Unicorn, Capstone and the corrected 58,144-row SQLite index. Both independent ILCE-6400 2.00 stock ORIL files contain 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Pass the merged revision explicitly for a checkout without the optional integration ref.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" b0716cbf
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" b0716cbf
```

Matching receipt SHA-256 is `c830bb1fb37ea9fcc3cfc47457a10490d9959d469eb39744c0923daa965b5819`.

### verify.py

```python
"""Replay both stock two-output shading-center consumers on private grid records."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRIES=(0x63989e70,0x6398c09c)
CENTER=(0x63989ce4,0x6398bdac)
MIX,CELL,TRUNC,ROUND=0x6398970c,0x63983914,0x63d44aa4,0x63d44ab6
GATE,DIV=0x63987b90,0x635d9da0
CAL,OVERRIDE=0x64335c58,0x6441d848
SRC,GRID,MAP,X,Y,A,B,OUT,STACK,RET=(0x25100000+4096*i for i in range(10))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((ENTRIES[0],0x63989f78),(ENTRIES[1],0x6398c18a),
      (CENTER[0],0x63989e5e),(CENTER[1],0x6398bf26),(GATE,0x63987c18),
      (MIX,0x63989ba2),(CELL,0x6398392e),(0x639839a2,0x63984334),
      (0x63984340,0x63984366),(0x63984374,0x6398443c),(TRUNC,0x63d44ae2),
      (0x635d9b28,0x635da022))
FORBIDDEN={0x63989f2e,0x63989f4a,0x6398c138,0x6398c15e,0x63989e4a,0x6398bf12,0x63987bfc,0x63987c00}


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
    for p in (SRC,GRID,MAP,X,Y,A,B,CAL&~4095,OVERRIDE&~4095):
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
            assert p in (OUT+16,OUT+24) and n==2
            writes.append((p,v&0xffff))
        elif p in {SRC+off for off in (0xdd,0xde,0xdf,0xe0,0x48,0x4a,0x4c,0x4e)}:
            reads.append((p-SRC,n))

    vm.hook_add(u.UC_HOOK_CODE,code_hook)
    if observe:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)

    for entry,mode,denoms,bank_flags,mirror,root_case,pair in product(
            ENTRIES,(0,1,2),range(4),range(4),(False,True),range(4),range(4)):
        live_parent=bool(bank_flags&1)
        live_child=bool(bank_flags&2)
        rounding=pair&1
        depth=pair>>1
        blocked=1
        override=int(root_case==2)*2
        wide=entry==ENTRIES[1]
        a,b=(402,311) if wide else (42,31)
        nx,ny=(177,219) if wide else (17,21)
        if not denoms&1:
            a=0
        if not denoms&2:
            b=0
        fallback=(-307,223)
        grid=bytearray(4096)
        grid[:4]=bytes((2,1,2,2))
        pack_into("<II",grid,0xc,MAP,0)
        pointers=bytearray(4096)
        pack_into("<I",pointers,4*pair,A)
        pack_into("<I",pointers,4*(pair+4),B)
        pack_into("<II",pointers,32*4,X,Y)
        banks=((-651,-257,-809,-419,869,517,419,241),
               (913,579,411,83,-191,-419,-219,-573),
               (900,770,1150,1450,1660,990,450,640),
               (881,722,734,900,577,678,971,315))
        sx=(129,-177,233,-419)
        override_values = (529,307)
        cid=(1<<14)-1 if wide else (1<<13)-1
        bx,by=((3400,5555),(cid+50,-700),(cid,50),(3100,cid+3000))[root_case]
        anchor=(521,990)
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
        pack_into("<2i",src,0x14,cid+400,7500 if root_case==0 else 6000)
        pack_into("<2i",src,0x1c,bx,by)
        pack_into("<i",src,0x50,bx)
        pack_into("<i",src,0x5c,by)
        src[0xe1:0xe3]=bytes([int(mirror)])*2
        if wide:
            pack_into("<4H",src,0x48,nx,a,ny,b)
        else:
            src[0xdd:0xe1]=bytes((a,nx,b,ny))
        output=bytearray([0xa7])*4096
        p,q=OUT+16,OUT+24
        for p0,data in ((SRC,src),(GRID,grid),(MAP,pointers),(OUT,output),(STACK,b"\x59"*4096)):
            vm.mem_write(p0,bytes(data))
        for p0,bank in zip((X,Y,A,B),banks,strict=True):
            page=bytearray([0xa3])*4096
            pack_into("<8h",page,0,*bank)
            vm.mem_write(p0,bytes(page))
        config=bytearray(4096)
        cfg_start=CAL&4095
        config[cfg_start+0x268]=(1 if live_parent else 0)|(0x10 if live_child else 0)
        pack_into("<2H",config,cfg_start+(0x238 if wide else 0x23c),*anchor)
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

        expected=[(GATE,SRC,1)]
        if live_parent:
            expected.extend(((MIX,SRC,pair),(MIX,SRC,pair+4)))
            x,y=(grid_mix(bank) for bank in banks[2:])
            if denoms==3:
                nx0,ny0=signed((x-anchor[0])*nx),signed((y-anchor[1])*ny)
                expected.extend(((DIV,nx0&0xffffffff,a),(DIV,ny0&0xffffffff,b)))
                x,y=bx+trunc(nx0,a),by+trunc(ny0,b)
                counts["scaled_parent"]+=1
            elif not wide:
                x=y=cid
            counts["zero_parent" if denoms!=3 else "active_parent"]+=1
        else:
            x,y=bx,by
            counts["fallback_parent"]+=1
        value=(0,0)
        if mode and denoms==3:
            expected.append((GATE,SRC,0x10))
            if live_child:
                expected.extend(((MIX,SRC,36),(MIX,SRC,37)))
                centers=tuple(grid_mix(bank) for bank in banks[:2])
            else:
                centers=fallback
            nums=(signed(centers[0]*nx),signed(centers[1]*ny))
            expected.extend((DIV,n&0xffffffff,d) for n,d in zip(nums,(a,b),strict=True))
            xx,yy=trunc(nums[0],a),trunc(nums[1],b)
            if override==2:
                xx,yy=override_values
            fx,fy=(sx[1],sx[0]) if mode==1 else (sx[2],sx[3])
            value=(trunc(signed(xx*fx),1024),trunc(signed(yy*fy),1024))
        x,y=signed(x+value[0]),signed(y+value[1])
        if mirror and not wide:
            x,y=cid+400-x,(7500 if root_case==0 else 6000)-y
        assert x>=0, "negative first output would reach a reporter"
        counts["upper_x"]+=x>cid
        counts["lower_y"]+=y<0
        counts["upper_y"]+=y>cid
        value=(min(cid,x),max(0,min(cid,y)))
        regs=[p,q,pair,pair+4]+[0x11330000+i for i in range(4,13)]
        vm.mem_write(SP,pack("<I",SRC))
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
        assert calls==expected,(hex(entry),calls,expected)
        stores=[(addr,n&0xffff) for addr,n in zip((p,q),value,strict=True)]
        for addr,n in stores:
            pack_into("<H",output,addr-OUT,n)
        if observe:
            assert writes==stores,(writes,stores)
            if live_parent or mode:
                assert reads and all(width==(2 if wide else 1) for _,width in reads)
            else:
                assert not reads
        assert vm.mem_read(OUT,4096)==output and vm.mem_read(SRC,4096)==src
        assert vm.mem_read(STACK,0x670)==b"\x59"*0x670
        assert vm.mem_read(SP,0x800)==pack("<I",SRC)+b"\x59"*0x7fc
        counts[hex(entry)]+=1
        digest.update(repr((entry,mode,denoms,bank_flags,mirror,root_case,pair,calls,stores)).encode())
    assert all(counts[k]>0 for k in ("upper_x","lower_y","upper_y","scaled_parent","zero_parent","fallback_parent"))
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    image=stock(sys.argv[1])
    result=verify(image,True)
    assert result==verify(image,False)
    print(json.dumps(result,sort_keys=True))
```

### membership.py

```python
"""Authenticate the two center consumers, stock selectors and prior mentions."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CAL,CENTER,ENTRIES,MIX,SHA,stock

REFS=("b0716cbf","cd7733cc")
ROWS=dict(zip(ENTRIES,(284,260),strict=True))
OLD="docs/evidence/2300-avcam-yc-shading-center-record-layouts.md"
OWNERS=(0x6398b17c,0x6398c1a0)
SITES=((0x6398b192,0x6398b1a2,0x6398b1b2,0x6398b1c2),
       (0x6398c236,0x6398c248,0x6398c25a,0x6398c26c))
CHILD=(0x63989efe,0x6398c142)
INTERP=((0x63989e90,0x63989e9a),(0x6398c0be,0x6398c0c8))


def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn,=d.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]

    for index_no,(entry,sites,child,interp) in enumerate(zip(ENTRIES,SITES,CHILD,INTERP,strict=True)):
        assert op(child)==("bl",f"#{CENTER[index_no]:#x}")
        for pc in interp:
            assert op(pc)==("bl",f"#{MIX:#x}")
        for i,pc in enumerate(sites):
            assert op(pc)==("bl",f"#{entry:#x}")
            assert op(pc-4)==("movs",f"r3, #{i+4}")
            if i or index_no:
                assert op(pc-6)==(("mov","r2, r7") if not i else ("movs",f"r2, #{i}"))
            else:
                assert op(0x6398b184)==("ldrb","r2, [r1, #4]")
                assert op(0x6398b18c)==("cbnz","r2, #0x6398b1c8")
    for add,pool,format_address,owner in (
            (0x63989f24,0x63989f80,0x63f26760,"CamHead"),
            (0x6398c12e,0x6398c194,0x63f26c08,"Leo")):
        assert op(add)==("add","r0, pc") and word(pool)+add+4==format_address
        label=f"YC: SHD::{owner}::CalcCenterBase:".encode()
        assert image[format_address-BASE:format_address-BASE+len(label)]==label
    for add,pool in ((0x63989e82,0x63989f78),(0x6398c0b0,0x6398c18c)):
        slot=(add+4+word(pool)+word(pool+4))&0xffffffff
        assert slot==0x645a99a8 and word(slot)==CAL
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for entry,size,outer,sites in zip(ENTRIES,ROWS.values(),OWNERS,SITES,strict=True):
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (entry,)).fetchall()==[(pc,outer,"bl") for pc in sites]
        for pc,owner in zip(CHILD,ENTRIES,strict=True):
            assert db.execute("select caller_va from call_edge where site_va=?",(pc,)).fetchall()==[(owner,)]
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            lines=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True).splitlines()
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in lines)
        result=subprocess.run(["git","grep","-ilE","63989e70|6398c09c",ref,"--",
                               "docs/evidence","docs/avcam-map","docs/map/sources"],text=True,capture_output=True)
        assert result.returncode in (0,1) and not result.stderr
        assert set(result.stdout.splitlines())<={f"{ref}:{OLD}"}
        if result.stdout:
            prior=subprocess.check_output(["git","show",f"{ref}:{OLD}"],text=True)
            assert "spans end at 0x63989e70" in prior
            assert "(0x63989efe,0x63989e70)" in prior and "(0x6398c142,0x6398c09c)" in prior
            assert {hex(va) for va in ENTRIES}.isdisjoint(
                line.split('"')[1] for line in prior.splitlines() if '"va"' in line)
    print(json.dumps(dict(image=SHA,entries={hex(k):v for k,v in ROWS.items()},refs=refs),sort_keys=True))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS)
```
