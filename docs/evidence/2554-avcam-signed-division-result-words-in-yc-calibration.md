# E2554 — Signed quotient and remainder return words in two YC calibration curves

The stock signed wide division entry at `0x63ac40c8` receives the two's-complement numerator in r0/r1 and divisor in r2/r3, low word first. For a nonzero divisor `D` and representable quotient, the result is `Q = trunc(N/D)` and `R = N − Q*D`, with division toward zero. At the original return, r0/r1 hold the quotient and r2/r3 hold the remainder, low word first. A nonzero remainder has the numerator's sign and magnitude less than the divisor's magnitude. The admitted domain includes signed minimum operands, both divisor signs, and positive and negative quotients and remainders. Zero divisors and the unrepresentable result for `(-2^63, -1)` are outside scope.

The high divisor word is tested at `0x63ac40c8`. A nonzero high word jumps to the signed scratch setup even when the low word is zero. With a zero high word, the low-word test at `0x63ac40ca` takes the same setup for a nonzero low word. In this domain the finite adapter path is nine or ten instruction starts, depending on the divisor words. Both paths allocate eight bytes at entry SP−8 and pass that pointer through r12. The indexed PUSH at `0x63ac40ec` stores the pointer at SP−16 and the incoming link word at SP−12. The BL at `0x63ac40f0` calls the original signed quotient and stored-remainder wrapper at `0x63ac412c`. The latter computes the quotient through original firmware at `0x63ac4194` and stores the remainder through the saved pointer. At `0x63ac40f4`, the quotient is already in r0/r1 and the two remainder words are in scratch. The adapter restores LR, discards the pointer/link words, pops the remainder into r2/r3 and branches through the restored LR with the incoming SP.

Each extraction executes 9,282 direct comparisons. There are 2,505 cases with only the low divisor word nonzero, 1,949 with only the high word nonzero, and 4,828 with both words nonzero. The observed executions check the exact two selector traces, the scratch pointer, the pushed pointer and LR words, both ordered remainder stores, SP, r4–r11 and memory guards. The controls use separate Unicorn instances with neither code nor memory hooks. They independently check the derived return values and retained scratch bytes. The arithmetic dependencies execute their original instructions without supplying guest results in host code.

## Original YC callers

| YC reader native entry | Fixed caller key | Original BL | Quotient consumer |
| --- | --- | --- | --- |
| `0x63976044` | `0x63976046` | `0x639760ba` | `0x639760be` and `0x639760c0` add both quotient words to the unsigned-ordinate anchor |
| `0x6397724c` | `0x6397724e` | `0x639772c2` | `0x639772c6` and `0x639772c8` add both quotient words to the signed-ordinate anchor |

Both stock readers take a prepared two-entry descriptor and ordinate table, vary selectors 1 and 2, and use positive spans and in-bracket distances. The reader chooses the anchor and opposite endpoint, forms the signed difference, multiplies by the distance and adds or subtracts half the span according to the difference sign. It divides that signed numerator by the span. The call observers check the native four operand words and all four result words. The stock additions produce the independently modeled anchor plus quotient as a two-word accumulator. The reader returns its low word. All 360 runs per caller check the actual caller return and the retained adapter scratch area. The corpus at each site produces 78 positive, 78 negative and 204 zero quotients. The inputs distinguish exact from nonzero remainders, bias direction, signed and unsigned ordinate interpretation, and the low-word consumer.

The two callers establish the original photographic use of the low-only positive divisor route. The high-only and two-word paths are established by direct entry. The local proof begins at the genuine reader entry with already prepared descriptors and ends at each caller's native return. Descriptor production, complete photographic execution and physical calibration provenance remain open.

## Fixed-row accounting

The corrected index has one 46-byte prologue-origin code row at `0x63ac40ec`. Its incoming public entry `0x63ac40c8` has 120 indexed call edges and no separate function row. The 46-byte extent is an index approximation. It contains the 18-byte signed tail at `0x63ac40ec..0x63ac40fd`, a two-byte alignment NOP at `0x63ac40fe`, and the 26-byte prefix of the distinct unsigned adapter at `0x63ac4100..0x63ac4119`. The signed adapter returns before the NOP. The unsigned entry reserves its own remainder scratch at `0x63ac4116` and reaches the separately indexed tail at `0x63ac411a`. The two executable setup paths are distinct, even though the unsigned prefix shares the signed key's approximate indexed extent.

Exact keyed ledger, evidence, manual counter and native entry searches at upstream `3f861ca7` and topic `5163c7d8` include the corresponding odd Thumb and decimal forms. [E2503](2503-avcam-signed-quotient-and-remainder-for-color-dot-products.md) identifies the setup but books only the 52-byte signed stored-remainder wrapper at `0x63ac412c`. [E2504](2504-avcam-white-balance-division-adapter-return-words.md) identifies both index extents but advances only the [E6012](6012-avcam-9r-s4-band-unmapped-sweep-and-upgrades.md) unsigned tail at `0x63ac411a`. Other color evidence references the signed adapter as an arithmetic dependency. Neither pin books a grade for the signed adapter key or its native entry. The one proposed change is `0x63ac40ec` from UNMAPPED to SPEC_READY. The native alias, unsigned prefix and tail, stored-remainder wrapper, quotient body and YC callers receive no additional credit.

| S9R baseline | Unmapped | Located | Decompiled | Spec ready |
| --- | ---: | ---: | ---: | ---: |
| `3f861ca7` before this packet | 1,144 | 386 | 12,711 | 42,541 |
| `5163c7d8` before this packet | 1,134 | 385 | 12,685 | 42,578 |
| Proposed delta | −1 | 0 | 0 | +1 |

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in signed_return_words; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `signed_return_words.py` | `2c72760b26f3a33a9fc5bce5bbb30fd13a808f17e88bd517643e4d584199b577` |

## signed_return_words.py

```python
"""Verify the stock signed 64-bit quotient and remainder return adapter."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sqlite3
from struct import pack,unpack
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ENTRY, SETUP, KEY, CALL, RESUME, LEAVE = (
    0x63ac40c8,0x63ac40e8,0x63ac40ec,0x63ac40f0,0x63ac40f4,0x63ac40fc)
UNSIGNED, UNSIGNED_KEY, CHILD, QUOT = 0x63ac4100,0x63ac411a,0x63ac412c,0x63ac4194
STACK,DATA,STOP = 0x21100000,0x21103000,0x21105000
SP, DESC, ORDS = STACK+2048,DATA+0x100,DATA+0x200
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK,LOW,HIGH = 2**32-1,-2**63,2**63-1
ADAPTER = ((ENTRY,ENTRY+4),(SETUP,LEAVE+2))
CHILDREN = ((CHILD,0x63ac415e),(QUOT,0x63ac4510),(0x635d9b28,0x635d9da0))
# Native YC reader, index key, adapter call, first diagnostic instruction, ordinary tail.
PHOTOS = ((0x63976044,0x63976046,0x639760ba,0x639760fa,0x63976106,0x63976110),
          (0x6397724c,0x6397724e,0x639772c2,0x63977302,0x6397730e,0x63977318))
POISON = b'\x9c'*4096


def limbs(value):
    return value&MASK,(value>>32)&MASK


def oracle(n,d):
    assert LOW<=n<=HIGH and LOW<=d<=HIGH and d and (n,d)!=(LOW,-1)
    q=abs(n)//abs(d)
    if (n<0)!=(d<0):
        q=-q
    r=n-q*d
    assert LOW<=q<=HIGH and abs(r)<abs(d)
    assert not r or (r<0)==(n<0)
    return q,r


def inputs():
    rng=Random(2554)
    ds={1,3,7,2**31+1,MASK,2**32,2**32+1,LOW,HIGH}
    ds.update(max(1,min(HIGH,2**bit+step)) for bit,step in product(range(63),(-1,0,1)))
    ds.update(-d for d in tuple(ds) if d!=LOW)
    values=set()
    for d in sorted(ds):
        a=abs(d)
        nset={LOW,LOW+1,HIGH,HIGH-1,0,a,a-1,a+1,(HIGH//a)*a,(HIGH//a)*a-1}
        nset.update((-n for n in tuple(nset)))
        nset.update(rng.randrange(LOW,HIGH+1) for _ in range(3))
        values.update((n,d) for n in nset if LOW<=n<=HIGH and (n,d)!=(LOW,-1))
    for label in ('low-only','high-only','both'):
        for i in range(768):
            low=0 if label=='high-only' else rng.randrange(1,2**32)
            high=0 if label=='low-only' else rng.randrange(1,2**32)
            d=(high<<32)|low
            if high&2**31:
                d-=2**64
            n=rng.randrange(LOW,HIGH+1)
            if (n,d)!=(LOW,-1):
                values.add((n,d))
    return sorted(values)


class Replay:
    def __init__(self,image,observe,photo=None):
        self.vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        self.photo,self.observe=photo,observe
        caller=()
        if photo:
            entry,_,_,report,post,end=photo
            caller=((entry,entry+20),(entry+22,report),(post,end))
        self.ranges=ADAPTER+CHILDREN+caller
        pages={pc&~4095 for lo,hi in self.ranges for pc in range(lo,hi,2)}
        for p in pages:
            self.vm.mem_map(p,4096,5)
            self.vm.mem_write(p,image[p-BASE:p-BASE+4096])
        self.vm.mem_map(STACK,4096,3)
        self.vm.mem_map(DATA,4096,1)
        if observe:
            self.vm.hook_add(u.UC_HOOK_CODE,self.step)
            self.vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.access)

    def gpr(self):
        return tuple(self.vm.reg_read(reg) for reg in R[:4])

    def step(self,vm,pc,width,_):
        assert any(lo<=pc<pc+width<=hi for lo,hi in self.ranges),hex(pc)
        sp=vm.reg_read(arm.UC_ARM_REG_SP)
        lr=vm.reg_read(arm.UC_ARM_REG_LR)
        if any(lo<=pc<hi for lo,hi in ADAPTER):
            self.adapter.append(pc)
        if pc==ENTRY:
            assert self.gpr()==self.operands
            assert (sp,lr)==(self.outer_sp,self.outer_lr)
        elif pc==KEY:
            assert sp==self.outer_sp-8 and vm.reg_read(R[12])==sp
        elif pc in (CALL,CHILD):
            assert sp==self.outer_sp-16 and self.gpr()==self.operands
            assert vm.mem_read(sp,8)==pack('<II',self.outer_sp-8,self.outer_lr)
            assert lr==(RESUME|1 if pc==CHILD else self.outer_lr)
        elif pc==RESUME:
            assert sp==self.outer_sp-16 and self.gpr()[:2]==self.result[:2]
            assert vm.mem_read(sp+8,8)==pack('<II',*self.result[2:])
        elif pc==LEAVE:
            assert (sp,lr)==(self.outer_sp,self.outer_lr)
            assert self.gpr()==self.result
        elif self.photo and pc==self.photo[2]+4:
            assert sp==self.outer_sp and self.gpr()==self.result
            assert tuple(vm.reg_read(R[i]) for i in (4,5))==limbs(self.anchor)
        elif self.photo and pc==self.photo[2]+10:
            assert tuple(vm.reg_read(R[i]) for i in (4,5))==limbs(self.anchor+self.q)

    def access(self,vm,kind,address,width,value,_):
        pc=vm.reg_read(arm.UC_ARM_REG_PC)
        if STACK<=address<STACK+4096:
            assert SP-256<=address<address+width<=SP,(hex(pc),hex(address))
        else:
            assert kind==u.UC_MEM_READ and DATA<=address<address+width<=DATA+4096
        if kind==u.UC_MEM_WRITE and pc in (KEY,0x63ac4156):
            self.transcript.append((pc,address,width,value & ((1<<(8*width))-1)))

    def run(self,n,d,config=None):
        q,r=oracle(n,d)
        self.q=q
        self.operands=(*limbs(n),*limbs(d))
        self.result=(*limbs(q),*limbs(r))
        self.adapter,self.transcript=[],[]
        regs=[0x82294100+i for i in range(13)]
        data=bytearray(b'\x6b'*4096)
        start=ENTRY
        self.outer_sp,self.outer_lr=SP,STOP|1
        if self.photo:
            start=self.photo[0]
            self.outer_lr=(self.photo[2]+4)|1
            self.outer_sp=SP-32
            anchor,other,selector,distance=config
            self.anchor=anchor
            regs[:2]=[DESC,ORDS]
            values=(anchor,other) if selector==1 else (other,anchor)
            data[0x100:0x114]=pack('<4IB3x',2,selector,distance,d,1)
            data[0x200:0x208]=pack('<II',*(value&MASK for value in values))
        else:
            regs[:4]=self.operands
        vm=self.vm
        vm.mem_write(DATA,bytes(data))
        vm.mem_write(STACK,POISON)
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        for reg,value in zip(R,regs,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
        vm.emu_start(start|1,STOP,count=1000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(reg) for reg in R[4:12]]==regs[4:12]
        assert vm.mem_read(STACK,SP-STACK-256)==POISON[:SP-STACK-256]
        assert vm.mem_read(SP,2048)==POISON[2048:]
        assert vm.mem_read(DATA,4096)==data
        scratch=self.outer_sp-8
        retained=pack('<4I',scratch,self.outer_lr,*self.result[2:])
        assert vm.mem_read(scratch-8,16)==retained
        actual=self.gpr()
        if self.photo:
            assert actual[0]==(self.anchor+q)&MASK
        else:
            assert actual==self.result
        if self.observe:
            low=[] if self.operands[3] else [ENTRY+2]
            assert self.adapter==[ENTRY,*low,SETUP,SETUP+2,KEY,CALL,RESUME,
                                  0x63ac40f8,0x63ac40fa,LEAVE],self.adapter
            assert self.transcript==[(KEY,scratch-8,4,scratch),(KEY,scratch-4,4,self.outer_lr),
                                     (0x63ac4156,scratch,4,self.result[2]),
                                     (0x63ac4156,scratch+4,4,self.result[3])],self.transcript
        return actual,retained


def photos(site):
    bounds=(-(2**31),2**31-1) if site==PHOTOS[1] else (0,MASK)
    low,high=bounds
    deltas=((low,high),(high,low),(low,low),(high,high),(0,1),(1,0),
            (31,60),(60,31),(104,109),(109,104))
    for selector,span,(anchor,other) in product((1,2),(1,2,3,13,257,32769,65535),deltas):
        for distance in sorted({0,span//2,span-1}):
            difference=other-anchor
            bias=span//2 if difference>=0 else -(span//2)
            n=difference*distance+bias
            yield n,span,(anchor,other,selector,distance)


def audit(image,index):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        instruction,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return instruction.mnemonic,instruction.op_str
    expected={
        ENTRY:('cbnz','r3, #0x63ac40e8'),ENTRY+2:('cbnz','r2, #0x63ac40e8'),
        SETUP:('sub','sp, #8'),SETUP+2:('mov','ip, sp'),
        KEY:('push.w','{ip, lr}'),CALL:('bl','#0x63ac412c'),
        RESUME:('ldr.w','lr, [sp, #4]'),0x63ac40f8:('add','sp, #8'),
        0x63ac40fa:('pop','{r2, r3}'),LEAVE:('bx','lr'),
        UNSIGNED:('cbnz','r3, #0x63ac4116'),UNSIGNED_KEY:('push.w','{ip, lr}'),
        0x63ac4156:('strd','r4, r5, [r3]'),
    }
    for pc,want in expected.items():
        assert op(pc)==want,(hex(pc),op(pc),want)
    uri=Path(index).resolve().as_uri()+'?mode=ro'
    with sqlite3.connect(uri,uri=True) as db:
        records=db.execute('select va,size,region,origins from function where va>=? and va<=? order by va',
                           (ENTRY,CHILD)).fetchall()
        assert records==[(KEY,46,'code','prologue'),(UNSIGNED_KEY,18,'code','prologue'),
                         (CHILD,52,'code','prologue')]
        for pc,target in ((CALL,CHILD),):
            assert db.execute('select callee_va,kind from call_edge where site_va=?',(pc,)).fetchall()==[(target,'bl')]
        for native,row,site,*_ in PHOTOS:
            assert op(site)==('bl',f'#{ENTRY:#x}')
            assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',(site,)).fetchall()==[(row,ENTRY,'bl')]
        n,=db.execute('select count(*) from call_edge where callee_va=?',(ENTRY,)).fetchone()
        assert db.execute('select count(*) from call_edge where callee_va=?',(KEY,)).fetchone()==(0,)
    assert KEY+46==UNSIGNED_KEY and UNSIGNED_KEY+18==CHILD
    return logical,n


def main(image_path,index_path):
    image=Path(image_path).read_bytes()
    logical,edges=audit(image,index_path)
    reports={}
    for site in (None,*PHOTOS):
        observed,plain=Replay(image,True,site),Replay(image,False,site)
        digest,counts=sha256(),Counter()
        vectors=photos(site) if site else ((n,d,None) for n,d in inputs())
        for n,d,config in vectors:
            actual=observed.run(n,d,config)
            assert actual==plain.run(n,d,config)
            q,r=oracle(n,d)
            low,high=limbs(d)
            counts['high_only' if not low else ('both' if high else 'low_only')]+=1
            counts[f'quotient_{"negative" if q<0 else "positive" if q else "zero"}']+=1
            counts[f'remainder_{"negative" if r<0 else "positive" if r else "zero"}']+=1
            counts['returns']+=1
            digest.update(repr((n,d,config,actual)).encode())
        reports[hex(site[2]) if site else 'direct']=dict(counts=counts,sha256=digest.hexdigest())
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,indexed_entry_call_edges=edges,
                          profiles=reports),indent=2,sort_keys=True))


if __name__=='__main__':
    main(*sys.argv[1:])
```
