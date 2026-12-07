# E2203 — Packed color coefficient word arithmetic

E2198 placed the 116-byte S9R parent `0x63aed010` at DECOMPILED. Its native runs verified positive coordinates and signed-safe Q8 calculations. Two original incoming BLs at `0x635da3ac` and `0x635da5c6` in `0x635da2e2` call this exact entry and write its output to offset +4 of their respective output record. This packet verifies the remaining Q8 word-width cases through native returns. It takes no credit for the unindexed Q8 child at `0x63d94f4c`, the alternate provider at `0x63aec90c`, or the previously credited Q13 routines.

The packed coordinates are u16 values, low lane first. For a nonzero signed Q8 gain m, the original forms the low word of `(x − origin) × m`, adds 128 modulo 2³² and shifts the resulting signed word right by eight. It adds the nonnegative halfword base and clamps the signed result to 0–65,535. A zero gain returns zero directly. Multiply truncation and bias-induced sign change are independently exercised. For example, with baseline low origin 100, coordinate 101 and gain 2,147,483,647, the multiplication fits a signed word. The bias crosses its signed boundary and the output clamps to zero. With the same origin and gain but coordinate 102, the product truncates to −2, the biased word becomes 126, and the original returns the base 33,100.

The original baseline route applies when bit 0 of the first gate or bit 1 of the second gate is clear. Otherwise the alternate provider examines the low two selector bits. Selectors 0 and 2 use two alternate Q8 records. Selector 1 uses the original packed Q13 operator. Selector 3 independently selects Q13 for low x strictly above its center or high x strictly below its center, and alternate Q8 otherwise. Equality selects Q8 on both hybrid lanes. The Q13 model uses a widened signed displacement times an unsigned multiplier, nearest rounding with ties away from zero and clamping to 1–65,535. All routes return both packed lanes. The verifier sweeps all 256 values of each gate byte independently and all 256 selector-byte encodings while holding the enabling bits set. Exact child arguments and route order are checked in every fixture.

Both stock extractions reproduce 1,056 complete parent returns per observer variant. The corpus includes product truncation and bias wrap in the baseline, both alternate Q8 routes and the Q8 side of the hybrid. The private fixtures exercise encoded machine arithmetic. They do not imply that a live coefficient producer emits any extreme value. Both variants check result, restored stack and saved registers, native call order and unchanged prepared inputs. One observes a bounded memory footprint using the E0657 ITSTATE correction. The other omits the memory callbacks and retains an instruction hook to check the original boundaries and child arguments.

The complete local contract supports DECOMPILED → SPEC_READY for the one exact entry on `2b3d922a`. Merged `75337506` predates E2198, so apply this as an incremental upgrade where E2198 is already present.

## Reproduction

Use Python with assertions enabled, Unicorn, Capstone and the corrected 58,144-row SQLite index. Both independently extracted ILCE-6400 v2.00 images are 16,674,456 bytes at base `0x635c6000` and have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the scripts under `PACKET` and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

The matching receipt digest is `5ba64dcb2cc9b39f7fe1f4f42f37b2decc24a6d7a48526101c6a198f7c2ee92f`. Membership defaults to `75337506` and `2b3d922a`. Explicit trailing refs may replace the defaults.

### verify.py

```python
"""Replay the packed color provider across signed-word Q8 boundaries."""
import hashlib
import json
from pathlib import Path
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
ENTRY,ALT,Q8,Q13,PAIR=0x63aed010,0x63aec90c,0x63d94f4c,0x63d94cb8,0x63d94cf2
SLOT1,SLOT2=0x645a3cb4,0x645a5c48
STOP,STACK,LINK,RECORD,F1,F2=range(0x100000,0x700000,0x100000)
SP=STACK+0x800
R=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(13)]
MASK=0xffffffff
CODE=((ENTRY,0x63aed078),(ALT,0x63aec9ca),(Q8,0x63d94f72),(Q13,0x63d94d2c),
      (0x63d8dcce,0x63d8dcd6),(0x63d90aa4,0x63d90b0a),(0x63d9023a,0x63d90262),
      (0x635d9b28,0x635da022),(0x63ac40c8,0x63ac40fe),(0x63ac412c,0x63ac415e),
      (0x63ac4194,0x63ac4510))
LITERALS={0x63aed078,0x63aed07c,0x63aed080,0x63aec9cc,0x63aec9d0}


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def word_signed(value):
    return (value+(1<<31))%(1<<32)-(1<<31)


def oracle(xs,baseline,alternate,q8_gains,slopes,first,second,mode):
    alt=bool((first&1) and (second&2))
    paired=alt and mode&3==1
    hybrid=alt and mode&3==3
    paths=[(ALT,(xs[0]|xs[1]<<16,LINK))] if alt else []
    if paired:
        paths.append((PAIR,(xs[0]|xs[1]<<16,RECORD+0xc0)))
    lanes=[]
    wraps=[]
    for lane,x in enumerate(xs):
        center,y,m1,m2=slopes[lane]
        strict=x>center if lane==0 else x<center
        if paired or hybrid and strict:
            m=m1 if strict else m2
            n=(x-center)*m
            delta=((abs(n)+4096)//8192)*(-1 if n<0 else 1)
            paths.append((Q13,(x,center,y,m)))
            lanes.append(max(1,min(65535,y+delta)))
        else:
            x0,y0=(alternate if alt else baseline)[lane]
            m=q8_gains[lane]
            raw=(x-x0)*m
            mul=word_signed(raw)
            value=word_signed(mul+128)
            wraps.append((lane,raw!=mul,mul+128!=value,y0+(value//256)))
            paths.append((Q8,(x,RECORD+(0xb0 if alt else 0x88)+8*lane,m&MASK)))
            lanes.append(max(0,min(65535,y0+(value//256))) if m else 0)
    return lanes[0]|lanes[1]<<16,paths,wraps


def replay(image,xs,baseline,alternate,q8_gains,slopes,flags,audit):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p&~4095 for lo,hi in CODE for p in range(lo,hi)}
    for page in pages|{SLOT1&~4095,SLOT2&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in pages else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for page in (STACK,LINK,RECORD,F1,F2):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    first,second,mode=flags

    def q8_parameters(rows):
        return b''.join(pack('<4H',x,0x5a5a,y,0xa5a5) for x,y in rows)

    meta={LINK+4:pack('<I',RECORD),SLOT1:pack('<I',F1),SLOT2:pack('<I',F2),
          F1:bytes((first,)),F2:bytes((second,0,0,0,mode)),
          RECORD+0x88:q8_parameters(baseline),RECORD+0xb0:q8_parameters(alternate),
          RECORD+0xa8:pack('<2i',*q8_gains),
          RECORD+0xc0:b''.join(pack('<HHII',*s) for s in slopes)}
    for address,data in meta.items():
        vm.mem_write(address,data)
    vm.reg_write(R[0],xs[0]|xs[1]<<16)
    vm.reg_write(R[1],LINK)
    for i,r in enumerate(R[4:12]):
        vm.reg_write(r,0x72360000+i)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
    stops,paths=[],[]
    signatures={ALT:2,PAIR:2,Q8:3,Q13:4}

    def code(m,pc,n,unused):
        if pc==STOP:
            stops.append(pc)
            m.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in signatures:
            paths.append((pc,tuple(m.reg_read(r) for r in R[:signatures[pc]])))

    def memory(m,access,address,n,value,unused):
        # E0657: clear only materialized stale ITSTATE in Unicorn callbacks.
        cpsr=m.reg_read(a.UC_ARM_REG_CPSR)
        if cpsr&0x0600fc00:
            m.reg_write(a.UC_ARM_REG_CPSR,cpsr&~0x0600fc00)
        if SP-256<=address<address+n<=SP:
            return
        assert access==u.UC_MEM_READ
        assert (address in LITERALS and n==4) or any(
            p<=address<address+n<=p+len(data) for p,data in meta.items()),hex(address)

    vm.hook_add(u.UC_HOOK_CODE,code)
    if audit:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,0,count=2400)
    expected,expected_paths,wraps=oracle(xs,baseline,alternate,q8_gains,slopes,first,second,mode)
    assert stops==[STOP] and paths==expected_paths,(paths,expected_paths)
    assert vm.reg_read(R[0])==expected and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in R[4:12]]==[0x72360000+i for i in range(8)]
    for address,data in meta.items():
        assert bytes(vm.mem_read(address,len(data)))==data
    return expected,paths,wraps


def main(path):
    from collections import Counter
    from itertools import product
    image=stock(path)
    baseline=((100,33100),(400,32000))
    alternate=((101,33200),(399,32100))
    slopes=((100,35100,8192,0xffffffff),(400,37500,0xffffffff,8192))
    digest=hashlib.sha256()
    counts=Counter()

    def check(xs,gains,flags):
        args=image,xs,baseline,alternate,gains,slopes,flags
        seen=replay(*args,True)
        assert replay(*args,False)==seen
        first,second,mode=flags
        route=mode&3 if first&1 and second&2 else "baseline"
        counts[f"route_{route}"]+=1
        _,_,wraps=seen
        for _,mul,bias,value in wraps:
            counts[f"mul_wrap_{route}"]+=mul
            counts[f"bias_wrap_{route}"]+=bias
            counts["clamp_low"]+=value<0
            counts["clamp_high"]+=value>65535
        digest.update(repr((xs,gains,flags,seen)).encode())

    extreme_gains=((0,0),(-384,384),(-2147483648,-2147483648),
                   (2147483647,2147483647),(-2147483647,2147483646),(65536,-65536))
    for (x,y),gains,flags in product(
            ((0,65535),(99,401),(100,400),(101,399),(102,398),(99,400),(101,400),(65535,0)),
            extreme_gains,
            ((0,2,3),(1,0,3),(1,2,0),(1,2,1),(1,2,2),(1,2,3))):
        check((x,y),gains,flags)
    for mode in range(256):
        check((102,401),(2147483647,2147483647),(0xfd,0xfe,mode))
    for byte in range(256):
        check((102,401),(-2147483648,2147483647),(byte,0xfe,3))
        check((99,398),(2147483647,-2147483648),(0xfd,byte,3))
    required=("baseline",0,2,3)
    assert all(counts[f"mul_wrap_{route}"] and counts[f"bias_wrap_{route}"] for route in required),counts
    assert counts["clamp_low"] and counts["clamp_high"]
    print(json.dumps(dict(image_sha256=SHA,native_returns=sum(
        count for label,count in counts.items() if label.startswith("route_")),
        coverage=dict(counts),transcript_sha256=digest.hexdigest()),sort_keys=True,indent=2))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Check the exact indexed packed color entry, stock call sites and original flag slots."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ALT,BASE,ENTRY,PAIR,Q8,Q13,SHA,SLOT1,SLOT2,stock

INCOMING=((0x635da3ac,0x635da2e2),(0x635da5c6,0x635da2e2))
OUT=((0x63aed03e,ALT),(0x63aed056,Q8),(0x63aed068,Q8),(0x63aec94a,Q13),
     (0x63aec958,Q8),(0x63aec970,Q13),(0x63aec980,Q8),(0x63aec9a0,Q8),
     (0x63aec9b0,Q8),(0x63aec9c2,PAIR))


PRIOR = "docs/evidence/2198-avcam-packed-color-coefficient-provider-selection.md"


def main(path,index,*refs):
    image=stock(path)
    dis=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i=next(dis.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str

    def word(pc):
        return unpack_from('<I',image,pc-BASE)[0]

    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert owners.get(ENTRY,'9R')=='9R'
        assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(ENTRY,)).fetchall()==[
            (116,'code','prologue')]
        assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                          (ENTRY,)).fetchall()==[(pc,caller,'bl') for pc,caller in INCOMING]
    assert all(op(pc)==('bl',f'#{target:#x}')
               for pc,target in tuple((pc,ENTRY) for pc,_ in INCOMING)+OUT)
    assert op(0x635da3b4)==op(0x635da5ca)==('str.w','r0, [fp, #4]')
    assert op(0x63aed01c)==('add','r5, pc') and op(0x63aec910)==('add','r3, pc')
    base=0x63aed020+word(0x63aed078)
    assert base+word(0x63aed07c)==SLOT1
    assert base+word(0x63aed080)==0x63aec914+word(0x63aec9cc)+word(0x63aec9d0)==SLOT2
    for pc,want in {
        Q8:("ldrh","r3, [r1]"),
        0x63d94f4e:("cbz","r2, #0x63d94f6a"),
        0x63d94f50:("ldrh","r1, [r1, #4]"),
        0x63d94f54:("muls","r2, r0, r2"),
        0x63d94f56:("adds","r2, #0x80"),
        0x63d94f58:("adds.w","r2, r1, r2, asr #8"),
    }.items():
        assert op(pc)==want,(hex(pc),op(pc),want)
    refs=refs or ("75337506","2b3d922a")
    for ref in refs:
        previously_graded=subprocess.run(["git","merge-base","--is-ancestor","2b3d922a",ref]).returncode==0
        for ledger in ("leaf-functions","setting-functions"):
            raw=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert all(int(str(r["va"]),0)!=ENTRY for r in map(json.loads,raw.splitlines()))
        hit=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/avcam-map","docs/evidence",
                            "docs/map/sources"],capture_output=True,text=True)
        assert not hit.stderr
        if previously_graded:
            assert hit.returncode==0 and hit.stdout.splitlines()==[f"{ref}:{PRIOR}"]
            note=subprocess.check_output(["git","show",f"{ref}:{PRIOR}"],text=True)
            assert f"`{ENTRY:#x}`" in note and "UNMAPPED → DECOMPILED for the exact parent only." in note
        else:
            assert hit.returncode==1 and not hit.stdout
    print(json.dumps(dict(sha256=SHA,shard='S9R',entry=hex(ENTRY),size=116,
                          direct_bl=len(INCOMING),additional_bl=len(OUT),refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
