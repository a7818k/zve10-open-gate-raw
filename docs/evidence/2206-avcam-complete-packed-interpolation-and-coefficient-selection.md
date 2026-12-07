# E2206 — Complete packed interpolation and alternate coefficient selection

E2166 gave two exact 112-byte S9R functions initial DECOMPILED credit. Its scalar fixtures used positive, signed-safe spans and its coordinator's alternate route stopped before the provider ran. This replay checks both complete original contracts. The scoped numerical operands are private records and u16 packed coordinates.

## Scalar at 0x63aecef4

The scalar takes the coordinate in r0 and packs endpoint halfwords in r1 (x0, x1) and r2 (y0, y1). Let d = x1−x0. Equal x endpoints return zero without reading the rounding slot or calling a divider. This differs from the separate E2200 entry `0x63aece90`.

For nonzero d, let n be the signed low word of `(x−x0) × (y1−y0)`, and h be d divided by two with truncation toward zero. When rounding bit 2 is clear, add h to n. When it is set, add h if n and d have the same nonzero sign and subtract h otherwise. The divider receives the signed low word after the adjustment and the original signed d. The scalar adds y0 in word arithmetic and clamps the signed result to 0–65,535. The new native cases exercise reversed and equal endpoints, extrapolation, product and bias wrap, signed division and saturation. Equal spans make no rounding-state read, as the memory-observed replay verifies.

## Coordinator at 0x63aed118

The low coordinate occupies the low halfword of r0. The link's +4 word supplies the numerical record address. Unless bit 0 of the first slot-backed byte and bit 1 of the second are both set, the original invokes the scalar for the two 8-byte interval records beginning at +0x88 and +0x90 and returns the original packed lane order.

When both bits are set, the original calls `0x63aeca2c` with the same packed coordinates and link. It reads byte +1 of the record pointed to by link +0. A zero byte calls the original alternate provider `0x63aec9d4`, where the interval records start at +0x98 and the slope records at +0xf0. A nonzero byte uses +0xb0 and +0xc0 instead. The low two bits of byte +4 of the second slot-backed record select the same operations for either layout.

| Low two bits | Original numerical operator |
| ---: | --- |
| 0 or 2 | `0x63d94c68`, interval interpolation for both lanes |
| 1 | `0x63d94cf2`, two independent Q13 slopes |
| 3 | `0x63d94d2c`, hybrid Q13 slope or interval interpolation for each lane |

For Q13 each slope record holds an unsigned center and base followed by two unsigned gain words. The low lane uses the first gain only when x is strictly above its center. The high lane uses the first only when x is strictly below its center. Otherwise the slope-only operator uses the second gain, and the hybrid instead uses the interval. The stock slope rounds the widened signed product of displacement and gain to nearest, ties away from zero, after division by 8,192. It adds the base and clamps to 1–65,535.

The verifier sweeps the full selector byte in both record layouts and each gate and linked byte independently. It compares the exact original entry and operand sequence for both packed lanes, including the real alternate providers. Each fixture checks genuine return, preserved stack and registers, private input pages and stack canaries. The memory-observed run uses the E0657 ITSTATE correction. Each fixture repeats without memory callbacks using an instruction hook for call and boundary checks. No live parameter producer, device or pixel effect is inferred.

The two separate S9R rows advance from DECOMPILED to SPEC_READY on both `75337506` and `50418a46`. These upgrades apply only to the two E2166 entries. None of the selector or arithmetic dependencies receives additional credit.

## Reproduction

Use Python with assertions enabled, Unicorn, Capstone and the corrected 58,144-row SQLite index. Both independent ILCE-6400 v2.00 ORIL images must have 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both scripts under `PACKET` and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Each extraction and replay variant checks 20,736 scalar and 1,664 coordinator native returns, including 3,456 equal spans and 1,152 coordinator alternate-provider returns. Both receipts have SHA-256 `6293e561d2474b4ce9350353b6cc014c373776f473e38edf7494d1617a6ab6e0`. Membership authenticates 8 scalar and 23 coordinator incoming BLs, checks both original slot relocations and defaults to merged `75337506`. Both extractions also pass with explicit `75337506 50418a46` following the index.

### verify.py

```python
"""Complete the original packed color interpolation and dispatch contracts."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SCALAR,PARENT=0x63aecef4,0x63aed118
ALT,ALT_ZERO=0x63aeca2c,0x63aec9d4
LINE,SLOPES,HYBRID=0x63d94c68,0x63d94cf2,0x63d94d2c
BIT,ROUND,Q13,DIV32=0x63d8dcce,0x63d91508,0x63d94cb8,0x635d9da0
SLOT1,SLOT2=0x645a3cb4,0x645a5c48
STACK,STOP,LINK,DATA,PARAM,FIRST,SECOND=range(0x18000000,0x18700000,0x100000)
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK=(1<<32)-1
CODE=((SCALAR,0x63aecf5a),(PARENT,0x63aed17c),(ALT_ZERO,0x63aeca24),(ALT,0x63aeca88),
      (LINE,0x63d94ca4),(Q13,0x63d94d92),(BIT,BIT+8),(ROUND,ROUND+48),
      (0x63d90aa4,0x63d90b0a),(0x63d9023a,0x63d90262),(0x635d9b28,0x635da022),
      (0x63ac40c8,0x63ac40fe),(0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510))
LITERALS={0x63aecf5c,0x63aecf60,0x63aed17c,0x63aed180,0x63aed184,
          0x63aeca24,0x63aeca28,0x63aeca88,0x63aeca8c,SLOT1,SLOT2}


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def signed(value):
    return (value+(1<<31))%(1<<32)-(1<<31)


def truncate(n,d):
    return (abs(n)//abs(d))*(-1 if (n<0)!=(d<0) else 1)


def join(lo,hi):
    return lo|(hi<<16)


def interval(x,row,mode):
    x0,x1,y0,y1=row
    d=x1-x0
    if d==0:
        return 0,[],(False,False)
    product_=(x-x0)*(y1-y0)
    n=signed(product_)
    half=truncate(d,2)
    bias=half if not mode or n!=0 and (n>0)==(d>0) else -half
    adjusted=signed(n+bias)
    assert (adjusted,d)!=(-(1<<31),-1)
    output=signed(y0+truncate(adjusted,d))
    leaves=[(BIT,(mode<<2,2))]
    if mode:
        leaves.append((ROUND,(n&MASK,d&MASK)))
    leaves.append((DIV32,(adjusted&MASK,d&MASK)))
    return min(65535,max(0,output)),leaves,(n!=product_,adjusted!=n+bias)


def lanes(xs,default,rows,gains,flags):
    first,second,mode,parameter,selector=flags
    alt=bool(first&1 and second&2)
    branch=selector&3
    pack_x=join(*xs)
    route=[]
    if alt:
        route.append((ALT,(pack_x,LINK)))
        if parameter==0:
            route.append((ALT_ZERO,(pack_x,LINK)))
        off,coeff=(0xb0,0xc0) if parameter else (0x98,0xf0)
        pc=(LINE,SLOPES,LINE,HYBRID)[branch]
        argv=(pack_x,DATA+(coeff if branch==1 else off))
        route.append((pc,argv+(DATA+coeff,) if branch==3 else argv))
    ys=[]
    for lane,x in enumerate(xs):
        center,base,yes,no=gains[lane]
        strict=x>center if lane==0 else x<center
        if alt and (branch==1 or branch==3 and strict):
            gain=yes if strict else no
            n=(x-center)*gain
            y=min(65535,max(1,base+truncate(n+(4096 if n>=0 else -4096),8192)))
            route.append((Q13,(x,center,base,gain)))
        else:
            row=rows[lane] if alt else default[lane]
            y,_,_=interval(x,row,mode)
            route.append((SCALAR,(x,join(*row[:2]),join(*row[2:]))))
        ys.append(y)
    return join(*ys),route


def replay(image,audit):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for lo,hi in CODE for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}
    for page in pages | {SLOT1&~4095,SLOT2&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in pages else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (LINK,DATA,PARAM,FIRST,SECOND):
        vm.mem_map(page,4096,u.UC_PROT_READ)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(SLOT1,pack("<I",FIRST))
    vm.mem_write(SLOT2,pack("<I",SECOND))
    vm.mem_write(LINK,pack("<II",PARAM,DATA))
    scalar_points={BIT:2,ROUND:2,DIV32:2}
    parent_points={ALT:2,ALT_ZERO:2,LINE:2,SLOPES:2,HYBRID:3,SCALAR:3,Q13:4}
    calls,reads=[],[]
    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in points:
            calls.append((pc,tuple(vm.reg_read(r) for r in R[:points[pc]])))
    def memory(cpu,kind,address,size,value,_):
        cpsr=cpu.reg_read(arm.UC_ARM_REG_CPSR)
        if cpsr&0x0600fc00:
            cpu.reg_write(arm.UC_ARM_REG_CPSR,cpsr&~0x0600fc00)
        if SP-256<=address<address+size<=SP:
            return
        assert kind==u.UC_MEM_READ
        assert (size==4 and address in LITERALS or any(lo<=address<address+size<=hi
               for lo,hi in ((LINK,LINK+8),(DATA+0x88,DATA+0x108),(PARAM+1,PARAM+2),
                             (FIRST,FIRST+4),(SECOND,SECOND+5)))),hex(address)
        reads.append((address,size))
    vm.hook_add(u.UC_HOOK_CODE,code)
    if audit:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    seed=tuple(0x73280000+i for i in range(13))
    stack=b"\x99"*4096
    digest=sha256()
    counts=Counter()

    def run(args,expected,expected_calls):
        for reg,value in zip(R,seed,strict=True):
            vm.reg_write(reg,value)
        for reg,value in zip(R,args):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
        vm.mem_write(STACK,stack)
        calls.clear()
        reads.clear()
        vm.emu_start(entry|1,STOP,count=2200)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==expected and calls==expected_calls,(args,calls,expected_calls)
        assert tuple(vm.reg_read(r) for r in R[4:12])==seed[4:12]
        assert bytes(vm.mem_read(STACK,0x700))==stack[:0x700]
        assert bytes(vm.mem_read(SP,0x800))==stack[0x800:]
        digest.update(repr((entry,args,expected,calls)).encode())

    entry,points=SCALAR,scalar_points
    values=(0,1,2,32767,32768,32769,65534,65535)
    scalar_rows=list(product((0,1,32768,32769,65534,65535),repeat=4))
    for row,x,mode in product(scalar_rows,values,(0,1)):
        vm.mem_write(FIRST+3,bytes((mode<<2,)))
        want,edges,wrap=interval(x,row,mode)
        run((x,join(*row[:2]),join(*row[2:])),want,edges)
        counts["scalar"]+=1
        counts["equal"]+=row[0]==row[1]
        counts["reverse"]+=row[0]>row[1]
        counts["product_wrap"]+=wrap[0]
        counts["bias_wrap"]+=wrap[1]
        if audit:
            expected_reads=[(0x63aecf5c,4)]
            if row[0]!=row[1]:
                expected_reads.extend(((0x63aecf60,4),(SLOT1,4),(FIRST+3,1)))
            assert reads==expected_reads,(row,reads)

    entry,points=PARENT,parent_points
    default=((99,102,100,200),(395,402,65000,1))
    bank_zero=((101,101,123,456),(399,407,10,900))
    bank_nonzero=((32769,0,65534,0),(407,395,4321,125))
    gains_zero=((100,600,8192,0xffffffff),(400,800,0xffffffff,4096))
    gains_nonzero=((100,1200,16384,0xff000000),(400,1800,0xffffffff,12288))
    prepared={0x88:b"".join(pack("<4H",*r) for r in default),
              0x98:b"".join(pack("<4H",*r) for r in bank_zero),
              0xb0:b"".join(pack("<4H",*r) for r in bank_nonzero),
              0xc0:b"".join(pack("<HHII",*r) for r in gains_nonzero),
              0xf0:b"".join(pack("<HHII",*r) for r in gains_zero)}
    for off,data in prepared.items():
        vm.mem_write(DATA+off,data)

    def pair(xs,flags):
        first,second,mode,param,sel=flags
        vm.mem_write(FIRST,bytes((first,0,0,mode<<2)))
        vm.mem_write(SECOND,bytes((second,0,0,0,sel)))
        vm.mem_write(PARAM+1,bytes((param,)))
        bank,gains=(bank_nonzero,gains_nonzero) if param else (bank_zero,gains_zero)
        want,route=lanes(xs,default,bank,gains,flags)
        run((join(*xs),LINK),want,route)
        assert all(bytes(vm.mem_read(DATA+off,len(data)))==data for off,data in prepared.items())
        digest.update(repr(flags).encode())
        counts["coordinator"]+=1
        key=f"alt_{int(bool(param))}_{sel&3}" if first&1 and second&2 else "baseline"
        counts[key]+=1

    for xs,(first,second),mode,param,sel in product(
        ((0,65535),(100,400),(99,401),(101,399),(101,401),(99,399),(32769,400),(65535,0)),
        ((0,2),(1,0),(1,2)),(0,1),(0,7),range(4)):
        pair(xs,(first,second,mode,param,sel))
    for param in (0,255):
        for sel in range(256):
            pair((101,399),(0xfd,0xfe,1,param,sel))
    for value in range(256):
        pair((99,401),(value,0xfe,0,1,3))
        pair((101,399),(0xfd,value,1,0,3))
        pair((101,401),(1,2,0,value,3))
    assert all(counts[key] for key in ("equal","reverse","product_wrap","bias_wrap","baseline",
                                      *(f"alt_{p}_{s}" for p,s in product(range(2),range(4)))))
    return dict(image_sha256=SHA,counts=dict(counts),transcript_sha256=digest.hexdigest())


if __name__=="__main__":
    assert __debug__
    image=stock(sys.argv[1])
    observed=replay(image,True)
    assert replay(image,False)==observed
    print(json.dumps(observed,sort_keys=True,indent=2))
```

### membership.py

```python
"""Authenticate interpolation entries, original callers and staged-slot identities."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ALT,ALT_ZERO,BASE,BIT,DIV32,HYBRID,LINE,PARENT,ROUND,SCALAR,SHA,SLOPES,SLOT1,SLOT2,stock

SITES={
    PARENT: (
        (0x63ac69e0,0x63ac699e),(0x63acb9be,0x63acb784),(0x63acc392,0x63acc22c),
        (0x63acc6f8,0x63acc580),(0x63ad6e1a,0x63ad6d2c),(0x63ad6e58,0x63ad6d2c),
        (0x63ad6e96,0x63ad6d2c),(0x63adb76e,0x63ad7760),(0x63adb7de,0x63ad7760),
        (0x63adb84e,0x63ad7760),(0x63adbdfe,0x63ad7760),(0x63adbe6e,0x63ad7760),
        (0x63adbede,0x63ad7760),(0x63adc77c,0x63adc21c),(0x63ae2bc4,0x63ae2b24),
        (0x63ae2bde,0x63ae2b24),(0x63ae2dd2,0x63ae2b24),(0x63ae2efa,0x63ae2b24),
        (0x63ae305a,0x63ae2b24),(0x63ae32aa,0x63ae2b24),(0x63af6616,0x63af6538),
        (0x63af69ce,0x63af68e4),(0x63af908a,0x63af8d6c)),
    SCALAR: (
        (0x63aed0da,0x63aed084),(0x63aed0fa,0x63aed084),(0x63aed15c,PARENT),
        (0x63aed16c,PARENT),(0x63d94c80,0x63d94c68),(0x63d94c98,0x63d94c68),
        (0x63d94d58,0x63d94d2c),(0x63d94d86,0x63d94d2c)),
}


def main(path,index,*refs):
    image=stock(path)
    dis=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn=next(dis.disasm(image[pc-BASE:pc-BASE+4],pc))
        return insn.mnemonic,insn.op_str

    def word(pc):
        return unpack_from('<I',image,pc-BASE)[0]

    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for entry,sites in SITES.items():
            assert owners.get(entry,'9R')=='9R'
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(entry,)).fetchall()==[
                (112,'code','prologue')]
            assert db.execute(
                'SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                (entry,)).fetchall()==[(site,caller,'bl') for site,caller in sites]
            assert all(op(site)==('bl',f'#{entry:#x}') for site,_ in sites)
    private=((0x63aed12a,BIT),(0x63aed13a,BIT),(0x63aed146,ALT),
             (0x63aecf20,BIT),(0x63aecf2e,ROUND),(0x63aecf3e,DIV32),
             (0x63aeca3c,ALT_ZERO),(0x63aeca06,HYBRID),(0x63aeca12,LINE),(0x63aeca1e,SLOPES),
             (0x63aeca6a,HYBRID),(0x63aeca76,LINE),(0x63aeca82,SLOPES))
    assert all(op(site)==('bl',f'#{target:#x}') for site,target in private)
    fields={0x63aed11c:('ldr','r5, [pc, #0x5c]'),
            0x63aed120:('ldr','r3, [pc, #0x5c]'),
            0x63aed124:('add','r5, pc'),
            0x63aed134:('ldr','r3, [pc, #0x4c]'),
            0x63aecf02:('add','r3, pc'),
            0x63aecf14:('ldr','r2, [pc, #0x48]'),
            0x63aecf1e:('ldrb','r0, [r3, #3]'),
            0x63aecf12:('beq','#0x63aecf52'),
            0x63aecf52:('mov','r0, r4'),
            ALT:('ldr','r2, [r1]'),
            0x63aeca36:('ldrb','r2, [r2, #1]'),
            0x63aeca3a:('cbnz','r2, #0x63aeca42'),
            0x63aec9e4:('ldrb','r6, [r3, #4]'),
            0x63aeca48:('ldrb','r6, [r3, #4]'),
            0x63aeca04:('adds','r2, #0xf0'),
            0x63aeca68:('adds','r2, #0xc0')}
    assert all(op(pc)==value for pc,value in fields.items())
    base=word(0x63aed17c)+0x63aed128
    assert base==word(0x63aecf5c)+0x63aecf06
    assert base+word(0x63aed180)==base+word(0x63aecf60)==SLOT1
    assert base+word(0x63aed184)==SLOT2
    assert word(0x63aeca24)+0x63aec9dc+word(0x63aeca28)==SLOT2
    assert word(0x63aeca88)+0x63aeca3c+word(0x63aeca8c)==SLOT2
    refs=refs or ("75337506",)
    prior="docs/evidence/2166-avcam-packed-color-coefficient-interpolation-and-rounding.md"
    extra={
        SCALAR:{
            "docs/evidence/2174-avcam-paired-linear-and-fixed-point-color-coefficients.md",
            "docs/evidence/2175-avcam-hybrid-two-lane-color-coefficient-selection.md",
            "docs/evidence/2185-avcam-color-reference-normalization-and-packed-coefficient-selection.md",
        },
        PARENT:{"docs/evidence/2185-avcam-color-reference-normalization-and-packed-coefficient-selection.md"},
    }
    for ref in refs:
        published=subprocess.check_output(["git","show",f"{ref}:{prior}"],text=True)
        assert "Both move from UNMAPPED to DECOMPILED." in published
        integrated=subprocess.run(["git","merge-base","--is-ancestor","50418a46",ref]).returncode==0
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(row["va"]),0) not in SITES for row in map(json.loads,raw.splitlines()))
        for entry in SITES:
            found=subprocess.check_output(["git","grep","-il",f"{entry:x}",ref,"--","docs/evidence",
                                           "docs/avcam-map/shards","docs/map/sources"],text=True)
            expected={prior}|(extra[entry] if integrated else set())
            assert {line.split(":",1)[1] for line in found.splitlines()}==expected
    print(json.dumps(dict(image=SHA,shard='S9R',entries={hex(k):len(v) for k,v in SITES.items()},
                          stock_slots=[hex(SLOT1),hex(SLOT2)],refs=refs),sort_keys=True))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
