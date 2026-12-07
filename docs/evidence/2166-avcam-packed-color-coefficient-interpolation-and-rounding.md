# E2166 — Packed color-coefficient interpolation and rounding

The E2141 color caller `0x63ac699e` invokes the 112-byte S9R coordinator `0x63aed118` at original BL `0x63ac69e0`. The coordinator invokes the independent 112-byte scalar entry `0x63aecef4` at `0x63aed15c` and `0x63aed16c`. The corrected SQLite index records 23 direct incoming calls to the coordinator and eight to the scalar entry. Both move from UNMAPPED to DECOMPILED. E1834 owns the signed rounding helper and receives no new credit.

## Scalar entry

The scalar entry receives a coordinate x in r0. The low and high unsigned halfwords of r1 are x0 and x1. Those of r2 are y0 and y1. The original computes a signed output delta, even though the endpoints are unsigned. The admitted domain uses u16 x, a positive span `s = x1 − x0`, and a signed-word-safe product and bias. Let `n = (x − x0) × (y1 − y0)` and `h = s // 2`.

- Clear bit 2 of the byte at private record +3 selects truncation toward zero of `(n+h)/s`.
- Set bit 2 selects the E1834 signed rounding helper. It truncates `(n+h)/s` for positive n and `(n−h)/s` for nonpositive n. The zero-product case returns zero delta. This mode rounds to nearest with ties away from zero.
- The original adds the delta to y0 and saturates to the inclusive u16 interval 0–65,535.

Falling slopes distinguish the two modes. For x=201 and endpoints (200,204,300,294), clear returns 299 and set returns 298. The corpus also covers increasing and flat slopes, odd and even spans, endpoints, interior coordinates, unsigned y endpoints through 65,535 and a few bounded numerical extrapolations that exercise both saturation limits. The contract covers no claims about those coordinates being selected by the full application. Nonpositive spans and unsafe product or bias ranges are outside the replay.

## Coordinator

The parent unpacks r0 into low and high u16 coordinates. For its two interpolation calls, the original loads the respective two endpoint words at offsets +0x88 and +0x90 through the pointer at r1+4. It returns the resulting u16 values in the same low/high lane positions. The verifier compares exact child arguments and exact native signed-divider inputs against independent scalar calculations for both lanes. For each complete return it checks restored SP and r4–r11. Execution is allowlisted and guest writes are confined to the private stack.

The packaged PC-relative loads identify the two original pointer slots. Replay gives those slots private fixture pointers. The scalar's +3 rounding byte belongs to the first slot-backed record. When bit 0 at that record's +0 and bit 1 at the second slot-backed record's +0 are both set, the coordinator transfers to `0x63aeca2c` at original BL `0x63aed146`. Four fixtures confirm the original target, r0/r1 and link address and stop before the provider executes. No alternate-provider return or later color processing is claimed.

## Reproduction

Save the two scripts together in `PACKET` and run from the repository root using Python, Capstone, Unicorn and the corrected image-matched SQLite index. Both independent ILCE-6400 v2.00 extractions must contain a 16,674,456-byte ORIL image at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each input produces 112 scalar and 672 coordinator full returns plus four alternate-provider entry stops. The matching receipts have SHA-256 `59c1ab9a2d7495fc41ed348f558208e65cd404b8a32ec924f631f0ad0369c4bd`. Membership defaults to merged `cec10191`. Both extractions also passed local membership with explicit refs `cec10191 f0ff25db` after the index argument.

### verify.py

```python
"""Run the stock paired color interpolation and both child rounding modes."""
import hashlib
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
PARENT, CHILD, ALT=0x63aed118,0x63aecef4,0x63aeca2c
BITS, ROUND, DIV=0x63d8dcce,0x63d91508,0x635d9da0
SLOT1,SLOT2=0x645a3cb4,0x645a5c48
STOP,STACK,PRIVATE,FLAGS1,FLAGS2=range(0x100000,0x600000,0x100000)
SP=STACK+0x800
SAVED=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(4,12)]
CHILD_CODE=((CHILD,0x63aecf52),(0x63aecf56,0x63aecf5a),(BITS,BITS+8),
            (ROUND,0x63d91538),(DIV,0x635da022))
PARENT_CODE=CHILD_CODE+((PARENT,0x63aed17c),)


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def pair(lo,hi):
    assert 0<=lo<=65535 and 0<=hi<=65535
    return lo | hi<<16


def trunc(n,d):
    return (abs(n)//d)*(-1 if n<0 else 1)


def interpolate(x,endpoints,mode):
    x0,x1,y0,y1=endpoints
    span=x1-x0
    product=(x-x0)*(y1-y0)
    assert 0<=x<=65535 and span>0 and abs(product)+span//2<=0x7fffffff
    if mode:
        delta=trunc(product+(-1 if product<0 else 1)*(span//2),span)
    else:
        delta=trunc(product+span//2,span)
    return max(0,min(65535,y0+delta))


def run(image,entry,args,mode,stop=STOP):
    ranges=PARENT_CODE if entry==PARENT else CHILD_CODE
    literals={0x63aecf5c,0x63aecf60}
    if entry==PARENT:
        literals.update((0x63aed17c,0x63aed180,0x63aed184))
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_pages={pc & ~4095 for lo,hi in ranges for pc in range(lo,hi)}
    data_pages={slot & ~4095 for slot in (SLOT1,SLOT2)}
    assert not code_pages & data_pages
    for page in code_pages|data_pages:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in code_pages else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for page in (STACK,PRIVATE,FLAGS1,FLAGS2):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(SLOT1,pack('<I',FLAGS1))
    vm.mem_write(SLOT2,pack('<I',FLAGS2))
    vm.mem_write(FLAGS1+3,bytes([mode<<2]))
    reads_allowed={(SLOT1,4),(FLAGS1+3,1)}|{(p,4) for p in literals}
    if entry==PARENT:
        first,second,ends=args[1:]
        vm.mem_write(FLAGS1,bytes([first]))
        vm.mem_write(FLAGS2,bytes([second]))
        vm.mem_write(PRIVATE+4,pack('<I',PRIVATE+0x100))
        vm.mem_write(PRIVATE+0x188,pack('<8H',*ends[0],*ends[1]))
        reads_allowed|={(FLAGS1,1),(FLAGS2,1),(SLOT2,4),(PRIVATE+4,4)}
        reads_allowed|={(PRIVATE+0x188+4*i,4) for i in range(4)}
        args=(args[0],PRIVATE)
    for i,value in enumerate(args):
        vm.reg_write(getattr(a,f'UC_ARM_REG_R{i}'),value)
    for i,reg in enumerate(SAVED):
        vm.reg_write(reg,0x76520000+i)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
    seen=[]
    stops=[]

    def code(machine, pc, width, unused):
        if pc==stop:
            stops.append(pc)
            machine.emu_stop()
            return
        assert any(lo<=pc<pc+width<=hi for lo,hi in ranges),hex(pc)
        if pc in (CHILD, ROUND, DIV) and not (pc==entry):
            seen.append((pc,tuple(machine.reg_read(getattr(a,f'UC_ARM_REG_R{i}'))
                                  for i in range(3 if pc==CHILD else 2))))

    def memory(machine,access,address,width,value,unused):
        stack=SP-128<=address<=address+width<=SP
        if access==u.UC_MEM_WRITE:
            assert stack
        else:
            assert stack or (address,width) in reads_allowed,(hex(address),width)

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,0,count=1800)
    assert stops==[stop]
    if stop==STOP:
        assert vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(reg) for reg in SAVED]==[0x76520000+i for i in range(len(SAVED))]
    else:
        assert vm.reg_read(a.UC_ARM_REG_R1)==PRIVATE
        assert vm.reg_read(a.UC_ARM_REG_LR)==0x63aed14b
    return vm.reg_read(a.UC_ARM_REG_R0),seen


def trace(x,ends,mode):
    x0,x1,y0,y1=ends
    span=x1-x0
    n=(x-x0)*(y1-y0)
    biased=n+(-1 if mode and n<=0 else 1)*(span//2)
    return ([(ROUND,(n&0xffffffff,span))] if mode else [])+[(DIV,(biased&0xffffffff,span))]


def main(path):
    image=stock(path)
    curves=((100,104,300,306),(200,204,300,294),(1000,1007,32768,32743),
            (50,63,65535,65515),(300,304,0,5),(300,304,5,0),
            (100,104,65532,65535),(100,104,50,50))
    samples=[(x,c) for c in curves for x in range(c[0],c[1]+1)]
    samples += [(297,curves[4]),(307,curves[5]),(107,curves[6]),(46,curves[3])]
    children=[]
    for x,ends in samples:
        for mode in (0,1):
            actual,seen=run(image,CHILD,(x,pair(*ends[:2]),pair(*ends[2:])),mode)
            assert actual==interpolate(x,ends,mode) and seen==trace(x,ends,mode)
            children.append(actual)
    assert interpolate(201,curves[1],0)==299 and interpolate(201,curves[1],1)==298
    assert interpolate(297,curves[4],1)==0 and interpolate(107,curves[6],1)==65535
    assert any(children[i]!=children[i+1] for i in range(0,len(children),2))
    parents=[]
    for i,(x,left) in enumerate(samples):
        y,right=samples[-1-i]
        for first,second in ((0,0),(0,2),(1,0),(1,1),(2,3),(0x80,0xff)):
            for mode in (0,1):
                want=pair(interpolate(x,left,mode),interpolate(y,right,mode))
                actual,seen=run(image,PARENT,(pair(x,y),first,second,(left,right)),mode)
                expected=[]
                for position,ends in ((x,left),(y,right)):
                    expected.append((CHILD,(position,pair(*ends[:2]),pair(*ends[2:]))))
                    expected.extend(trace(position,ends,mode))
                assert actual==want and seen==expected
                parents.append(actual)
    handoffs=[]
    for first,second in ((1,2),(3,3),(0x81,0x82),(0xff,0xff)):
        query=pair(101,202)
        actual,seen=run(image,PARENT,(query,first,second,curves[:2]),0,stop=ALT)
        assert actual==query and seen==[]
        handoffs.append(actual)
    print(json.dumps(dict(sha256=SHA,child_returns=len(children),parent_returns=len(parents),
                          alternate_stops=len(handoffs),children=children,parents=parents,handoffs=handoffs),
                     sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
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
from verify import ALT,BASE,BITS,CHILD,DIV,PARENT,ROUND,SHA,SLOT1,SLOT2,stock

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
    CHILD: (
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
    private=((0x63aed12a,BITS),(0x63aed13a,BITS),(0x63aed146,ALT),
             (0x63aecf20,BITS),(0x63aecf2e,ROUND),(0x63aecf3e,DIV))
    assert all(op(site)==('bl',f'#{target:#x}') for site,target in private)
    fields={0x63aed11c:('ldr','r5, [pc, #0x5c]'),
            0x63aed120:('ldr','r3, [pc, #0x5c]'),
            0x63aed124:('add','r5, pc'),
            0x63aed134:('ldr','r3, [pc, #0x4c]'),
            0x63aecf02:('add','r3, pc'),
            0x63aecf14:('ldr','r2, [pc, #0x48]'),
            0x63aecf1e:('ldrb','r0, [r3, #3]')}
    assert all(op(pc)==value for pc,value in fields.items())
    base=word(0x63aed17c)+0x63aed128
    assert base==word(0x63aecf5c)+0x63aecf06
    assert base+word(0x63aed180)==base+word(0x63aecf60)==SLOT1
    assert base+word(0x63aed184)==SLOT2
    refs=refs or ('cec10191',)
    for ref in refs:
        for entry in SITES:
            found=subprocess.run(['git','grep','-in',f'{entry:x}',ref,'--','docs','research'],
                                 text=True,capture_output=True)
            assert found.returncode==1 and not found.stdout,(ref,found.stdout,found.stderr)
    print(json.dumps(dict(image=SHA,shard='S9R',entries={hex(k):len(v) for k,v in SITES.items()},
                          stock_slots=[hex(SLOT1),hex(SLOT2)],refs=refs),sort_keys=True))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
