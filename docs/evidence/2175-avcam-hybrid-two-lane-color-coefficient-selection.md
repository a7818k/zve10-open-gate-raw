# E2175 — Packed slope selection and hybrid coefficient interpolation

E2166 stops at the start of an alternate color provider, `0x63aeca2c`. Its standard table paths contain actual original calls to both operators below. The stock caller at `0x63aeca06` passes interval and slope records at enclosing record +0x98 and +0xf0, and `0x63aeca6a` uses +0xb0 and +0xc0. The corresponding slope-only calls at `0x63aeca1e` and `0x63aeca82` pass the same respective slope records. Membership authenticates these BLs, one more incoming slope-only BL at `0x63aec9c2`, and eight selected child and source edges. Earlier references to the exact addresses concern an unrelated lexical note on a code-byte word or identify the E2166 child's caller. The two operators have separate S9R index rows.

| Exact entry | Indexed size | Verified role | Proposed maturity |
|---|---:|---|---|
| `0x63d94cf2` | 58 | Two independently selected Q13 slopes | UNMAPPED → SPEC_READY |
| `0x63d94d2c` | 104 | Per-lane choice of a Q13 slope or ordered-span interpolation | UNMAPPED → DECOMPILED |

Both take two u16 coordinates packed in r0, lower halfword first. The slope record contains two 12-byte lanes. Each lane has a u16 center, a u16 base and unsigned u32 slopes at +4 and +8. The slope-only operator uses r1 for this record. It selects +4 for the low lane when its coordinate is strictly greater than its center and for the high lane when its coordinate is strictly less than its center. Each lane otherwise selects +8, including equality.

For selected slope m and coordinate x, the original forms the signed 64-bit product `n = (x − center) × m`. It divides n by 8,192 with nearest rounding and ties away from zero, adds the base and clamps to 1–65,535. The verifier checks both actual return words from the original E1834 divider `0x63d90aa4` before the base is added. For example, x=393, center=400 and slope=12,288 give n=−86,016, a quotient of −11 and returned high word 0xffffffff. The fixtures include slopes with bit 31 set and distinguish unsigned from signed slope interpretation. The results for the two lanes are packed back in their original order. The scalar formula is independently studied in E2174, with no additional scalar credit here.

The hybrid operator uses r2 for the slope record and r1 for two adjacent 8-byte interval records. Each interval has u16 endpoints x0, x1, y0 and y1. The same strict predicates select the +4 slope. When the strict predicate is false, including equality, the original instead calls the E2166 interval helper with independently packed x and y endpoint pairs for that lane. For positive span d=x1−x0 and n=(x−x0)×(y1−y0), the verifier checks the E2166 modes using an independent calculation. The clear mode adds floor(d/2) before truncating division. The set mode applies that bias with the sign of n and rounds ties away from zero. Both add y0 and clamp to 0–65,535. The corpus uses contained interval coordinates and signed-word-safe products. Other span domains and full alternate-provider dispatch are outside this packet.

Each replay checks original child entry arguments, both Q13 quotient words, selected record reads, exact packed return and restored SP and r4–r11. The read/write audit uses the E0657 correction for Unicorn's stale callback ITSTATE. Every fixture repeats without memory callbacks and independently produces the same original register trace and packed result. Writes during the audited run are confined to private stack.

## Reproduction

Save both scripts together in `PACKET` and run from the repository root using Python, Capstone, Unicorn and the corrected 58,144-entry SQLite index. Both original ILCE-6400 2.00 extractions must contain a 16,674,456-byte ORIL image at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each image yields 294 audited native returns per operator plus the same 588 executions without memory callbacks. Matching receipt SHA-256 is `fd311569c75737ee980f7e39c6b6b32c4aaf64630d4e4bc61128b2a3744e7ee0`. Membership defaults to merged `32238b37`. Local membership passed on both stock images with explicit refs `32238b37 16de20fb` after the index argument.

### verify.py

```python
"""Verify packed color lane selection and native signed rounding on ordinary spans."""
import hashlib
import json
from pathlib import Path
from struct import pack
import sys
import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
DUAL,HYBRID=0x63d94cf2,0x63d94d2c
SLOPE,SPAN=0x63d94cb8,0x63aecef4
Q64,Q32,CLAMP=0x63d90aa4,0x63d91508,0x63d9023a
SLOT=0x645a3cb4
STOP,STACK,CURVES,SLOPES,FLAG=range(0x100000,0x600000,0x100000)
SP=STACK+0x800
CODE=((SLOPE,0x63d94d92),(Q64,0x63d90b0a),(CLAMP,0x63d90262),
      (0x63ac40c8,0x63ac40fe),(0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510),
      (SPAN,0x63aecf52),(0x63aecf56,0x63aecf5a),(0x63d8dcce,0x63d8dcd6),
      (Q32,0x63d91538),(0x635d9b28,0x635da022))
MASK=(1<<64)-1
SAVED=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(4,12)]
ARGS=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(4)]


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def join(lo,hi):
    assert 0<=lo<65536 and 0<=hi<65536
    return lo | hi<<16


def trunc(n,d):
    assert d>0
    return (abs(n)//d)*(-1 if n<0 else 1)


def slope(x,center,base,m):
    n=(x-center)*m
    assert abs(n)+4096<(1<<63)
    quotient=trunc(n+(-4096 if n<0 else 4096),8192)
    value=min(65535,max(1,base+quotient))
    return value, (SLOPE,(x,center,base,m)), (
        Q64,(n&0xffffffff,(n&MASK)>>32,8192,0)), (
        0x63d94cd6,(quotient&0xffffffff,(quotient&MASK)>>32))


def span(x,endpoints,mode):
    x0,x1,y0,y1=endpoints
    d=x1-x0
    n=(x-x0)*(y1-y0)
    assert x0<=x<=x1 and d>0 and abs(n)+d//2<=0x7fffffff
    q=trunc(n+(-1 if mode and n<0 else 1)*(d//2),d)
    return max(0,min(65535,y0+q)), (SPAN,(x,join(x0,x1),join(y0,y1)))


def replay(image,entry,xs,slopes,curves,mode,audit=True):
    image_pages={pc&~4095 for lo,hi in CODE for pc in range(lo,hi)}
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in image_pages|{SLOT&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in image_pages else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for page in (STACK,CURVES,SLOPES,FLAG):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(SLOT,pack('<I',FLAG))
    vm.mem_write(FLAG+3,bytes([mode<<2]))
    vm.mem_write(CURVES,b''.join(pack('<4H',*c) for c in curves))
    vm.mem_write(SLOPES,b''.join(pack('<HHII',*s) for s in slopes))
    argv=[join(*xs), SLOPES if entry==DUAL else CURVES,SLOPES,0]
    for reg,value in zip(ARGS,argv):
        vm.reg_write(reg,value)
    for i,reg in enumerate(SAVED):
        vm.reg_write(reg,0x72d80000+i)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
    actual,record_reads,stops=[],[],[]
    points={SLOPE:4,SPAN:3,Q64:4,0x63d94cd6:2}

    def code(m,pc,n,unused):
        if pc==STOP:
            stops.append(pc)
            m.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in points:
            actual.append((pc,tuple(m.reg_read(r) for r in ARGS[:points[pc]])))

    def memory(m,access,address,n,value,unused):
        # E0657: memory callbacks expose stale copies of the running TB ITSTATE.
        cpsr=m.reg_read(a.UC_ARM_REG_CPSR)
        if cpsr & 0x0600fc00:
            m.reg_write(a.UC_ARM_REG_CPSR,cpsr & ~0x0600fc00)
        if SP-256<=address<address+n<=SP:
            return
        assert access==u.UC_MEM_READ
        if SLOPES<=address<address+n<=SLOPES+24 or CURVES<=address<address+n<=CURVES+16:
            record_reads.append((address,n))
        else:
            assert (address,n) in {(SLOT,4),(FLAG+3,1),(0x63aecf5c,4),(0x63aecf60,4)},hex(address)

    vm.hook_add(u.UC_HOOK_CODE,code)
    if audit:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,0,count=2000)
    assert stops==[STOP] and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(reg) for reg in SAVED]==[0x72d80000+i for i in range(len(SAVED))]
    expected,route,reads,out=[],[],[],[]
    for lane,(x,(center,base,one,other),limits) in enumerate(zip(xs,slopes,curves)):
        strict=x>center if lane==0 else x<center
        at=SLOPES+12*lane
        reads.append((at,2))
        if entry==HYBRID and not strict:
            value,*events=span(x,limits,mode)
            at_curve=CURVES+8*lane
            offsets=(2,6,0,4)
            reads.extend((at_curve+off,2) for off in offsets)
            route.append('span')
        else:
            value,*events=slope(x,center,base,one if strict else other)
            reads.extend(((at+2,2),(at+(4 if strict else 8),4)))
            route.append('slope')
        out.append(value)
        expected.extend(events)
    if audit:
        assert record_reads==reads,(record_reads,reads)
    want=join(*out)
    assert vm.reg_read(a.UC_ARM_REG_R0)==want and actual==expected,(actual,expected)
    return route,want


def main(path):
    image=stock(path)
    fixtures=(
        (((100,300,4096,12288),(400,250,12288,4096)),((92,108,280,320),(392,408,270,230))),
        (((100,1,8192,0xffffffff),(400,65535,8192,0x80000000)),
         ((92,108,0,10),(392,408,65400,65535))),
        (((100,65534,0x80000000,8193),(400,2,0xffffffff,8191)),
         ((92,108,65535,65400),(392,408,10,0))),
    )
    results={}
    for entry in (DUAL,HYBRID):
        rows=[]
        for slopes,curves in fixtures:
            for dl in (-7,-3,-1,0,1,3,7):
                for dh in (-7,-3,-1,0,1,3,7):
                    for mode in (0,1):
                        args=(image,entry,(100+dl,400+dh),slopes,curves,mode)
                        result=replay(*args)
                        assert replay(*args,audit=False)==result
                        rows.append(result)
        results[hex(entry)]=rows
    print(json.dumps(dict(sha256=SHA,returns={k:len(v) for k,v in results.items()},results=results),
                     sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Check exact S9R entries and native edges from the E2166 color provider."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,DUAL,HYBRID,Q64,SHA,SLOPE,SPAN,stock

INCOMING={DUAL:((0x63aec9c2,0x63aec912),(0x63aeca1e,0x63aec9da),(0x63aeca82,0x63aeca2e)),
          HYBRID:((0x63aeca06,0x63aec9da),(0x63aeca6a,0x63aeca2e))}
SIZES={DUAL:58,HYBRID:104}
INTERNAL=((0x63d94d08,SLOPE),(0x63d94d20,SLOPE),(0x63d94d42,SLOPE),
          (0x63d94d58,SPAN),(0x63d94d6e,SLOPE),(0x63d94d86,SPAN),
          (0x63d94cd2,Q64),(0x63aed146,0x63aeca2c))


def main(path,index,*refs):
    image=stock(path)
    dis=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn=next(dis.disasm(image[pc-BASE:pc-BASE+4],pc))
        return insn.mnemonic,insn.op_str

    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for target,sites in INCOMING.items():
            assert owners.get(target,'9R')=='9R' and op(target)[0]=='push'
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(target,)).fetchall()==[
                (SIZES[target],'code','prologue')]
            assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                              (target,)).fetchall()==[(pc,caller,'bl') for pc,caller in sites]
            assert all(op(pc)==('bl',f'#{target:#x}') for pc,_ in sites)
    assert all(op(pc)==('bl',f'#{target:#x}') for pc,target in INTERNAL)
    records={0x63aec9fe:('add.w','r1, r2, #0x98'),0x63aeca04:('adds','r2, #0xf0'),
             0x63aeca1a:('add.w','r1, r2, #0xf0'),0x63aeca62:('add.w','r1, r2, #0xb0'),
             0x63aeca68:('adds','r2, #0xc0'),0x63aeca7e:('add.w','r1, r2, #0xc0')}
    assert all(op(pc)==expected for pc,expected in records.items())
    refs=refs or ('32238b37',)
    for ref in refs:
        for va in INCOMING:
            grep=subprocess.run(['git','grep','-in',f'{va:x}',ref,'--','docs/avcam-map','docs/evidence'],
                                capture_output=True,text=True)
            assert grep.returncode in (0,1) and not grep.stderr
            for line in grep.stdout.splitlines():
                if va==DUAL:
                    assert '/S9R_residue.json:' in line and '0x63aeca1e (to 0x63d94cf2)' in line
                else:
                    assert '/2166-' in line and '(0x63d94d58,0x63d94d2c)' in line
    print(json.dumps(dict(sha256=SHA,shard='S9R',entries={hex(x):SIZES[x] for x in INCOMING},
                          direct_bl=sum(map(len,INCOMING.values())),internal_bl=len(INTERNAL),
                          refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
