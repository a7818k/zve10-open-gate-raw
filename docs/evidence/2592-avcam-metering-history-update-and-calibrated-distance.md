# E2592 — Metering history updates and calibrated point distance

Three exact photographic S9R keys support scoped **SPEC_READY** grades. Two implement the native ten-slot metering history update and typed record transfer. The third computes a calibrated distance between the first two points of an original metering result.

## History ring and typed copy

The stock `Camera::FC::aed::ResultCalculator` address point at `0x645021f8` resolves the native entry `0x63b02ee4`. Its prefix loads the history root from the prepared caller object and executes the original BL at `0x63b02eec` to the [E2255](2255-avcam-metering-history-record-projections.md) append wrapper `0x63d9a8bc`. The wrapper calls the native ring updater at `0x63d9a8c6`. The updater calls the typed copy through BL `0x63d9a8a8`. The verifier checks the two new owners at their actual return PCs, `0x63d9a8ac` and `0x63d9a8ca`, then stops after the outer wrapper naturally returns at `0x63b02ef0`. The other indexed nonrecursive updater call at `0x63d9ad64` is confirmed by disassembly and index attribution. [E2212](2212-avcam-aed-result-calculator-metering-history.md) · [E2255](2255-avcam-metering-history-record-projections.md)

For a ring with head 0–9 and count 0–10, the updater writes `(head+1) mod 10`, calls the typed copier for that 76-byte slot, and saturates the new count at 10. The typed copy writes the raw marker and the payload ranges `[4,24)`, `[28,36)`, `[40,44)` and `[48,76)`. The three nested `PositionBase<unsigned short>` table words remain attached to their destination objects. Their two halfword coordinates use distinct staged values. The native copier returns the selected slot pointer. Only the original outer wrapper clears the source marker, after both new owners return. The observer separately checks that the source marker is still intact at the copier return and that both cursor words are visible at the updater return. The independent oracle compares the complete 4 KiB history page in both profiles. [E2409](2409-avcam-makernote-ordering-and-metering-history.md) · [E2429](2429-avcam-metering-history-point-initialization.md)

## Calibrated point distance

The stock `Camera::FC::aed::ResultConverter` caller window starts at `0x63b033a6` with a prepared long metering record at caller SP+0x68. The BL at `0x63b033aa` enters `0x63d9ab92`. The original continuation copies the result to r8 before the verifier stops at `0x63b033b0`. The supplied receiver has its original Config pointer at +4, obtained from [E2588](2588-avcam-metering-resolver-construction-and-rectangle-override.md)’s genuine constructor sequence. Its slots +0x128, +0x134 and +0x138 resolve the stock getters for scale, lower limit and upper limit respectively. These getters read the private staged fields of the stock calibration record at `0x6443a01e`. [E2219](2219-avcam-aed-result-converter-square-region-clipping.md) · [E2588](2588-avcam-metering-resolver-construction-and-rectangle-override.md)

For the two finite binary32 points at record +0x28/+0x2c and +0x34/+0x38, subtract the coordinate pairs in binary32, separately round each square and their sum, and truncate the nonnegative sum to u32 in the admitted representable domain. The unmodified integer routine returns the floor square root of that integer. The unsigned scale halfword at calibration +0x84 supplies `factor/10000` in binary32 for values 1–10000. Zero or a value above 10000 selects stock binary32 0.4. The original multiplies the integer distance by that factor in binary32, truncates and narrows to a halfword. The calibration bytes at +0x8a/+0x8b specify the limits, with defaults 10 and 80 for zero respectively. For ordered limits the original returns the unclipped halfword when it lies inside the interval and otherwise returns the corresponding bound. The oracle checks the original integer root argument and result, returned scale bits, unclipped halfword, actual virtual getter sequence, and final caller-visible value. Earlier midpoint and centroid grades remain separate. [E2223](2223-avcam-aed-three-point-centroid-and-position-construction.md) · [E2229](2229-avcam-aed-midpoint-and-squared-distance.md)

Per stock extraction, 880 observed history windows cross all legal head/count pairs, four raw markers and two patterned typed fixtures. Another 420 original distance windows cover fractional coordinates, exact square examples, scale defaults and endpoints, and strict and equality cases at both clamp limits. Separate hook-free machines agree on all 1,300 windows. The observed paths visit all 7, 17 and 38 executable starts of the proposed owners. Checks include exact ordered history writes, child argument and return state, preserved registers, SP, complete input contents and guards. The staged finite data describe bounded photographic records. The remainder of either enclosing caller and physical acquisition remain outside these windows.

## Exact credit

| Fixed key | Native entry | Bytes | Main and topic prior | Proposal |
| --- | --- | ---: | --- | --- |
| `0x63d9a87e` | `0x63d9a87a` | 20 | UNMAPPED | SPEC_READY |
| `0x63d9a892` | `0x63d9a88e` | 42 | UNMAPPED | SPEC_READY |
| `0x63d9ab92` | `0x63d9ab92` | 100 | [E7034](7034-avcam-linked-scale-engine-v4-and-spec-ready.md) DECOMPILED | SPEC_READY |

The exact fixed/native keys, odd and decimal aliases, and indexed and decoded-body digests were checked at main `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and topic `d9072fd9ea9ad2d53f77c053e7ba5cd771a2b5c5`. [E2212](2212-avcam-aed-result-calculator-metering-history.md) observed the underlying history leaves while grading the enclosing method. E2255 grades the separate append wrapper. [E2409](2409-avcam-makernote-ordering-and-metering-history.md) grades the deeper typed payload assignment. The distance owner has one identical E7034 booking on both pins. The underlying integer square root, Config slots, and all prior helpers keep their existing grades. The numerical delta is −2 UNMAPPED, −1 DECOMPILED and +3 SPEC_READY. No tag movement is proposed. [E7034](7034-avcam-linked-scale-engine-v4-and-spec-ready.md)

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). Save `metering_resolver.py` from [E2588](2588-avcam-metering-resolver-construction-and-rectangle-override.md) in the same directory. From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in metering_history_distance; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `metering_history_distance.py` | `e2bf479b77e01be7659270e05a5eb850555bb1d458f5919cd98f115e15b62175` |

## metering_history_distance.py

```python
"""Verify the metering ring update, typed copy, and calibrated distance."""
from collections import Counter
from hashlib import sha256
from itertools import product
from math import isqrt
import json
from pathlib import Path
import sqlite3
from struct import pack,pack_into,unpack_from
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256,verify_index
import metering_resolver as m

COPY, UPDATE, DISTANCE = 0x63d9a87a,0x63d9a88e,0x63d9ab92
ASSIGN,RING_OWNER=0x63d982d4,0x63d9a8bc
RING=(0x63b02ee4,0x63b02ef0)
SCORE=(0x63b033a6,0x63b033b0)
HISTORY,SELF=m.RET+0x10000,m.ACTOR+0x100
SETTINGS=0x6443a01e
VTABLE=0x645021f8
POINT_U16,POINT_F32=0x644fa590,0x644fa560
SLOTS={0x128:0x63b011bc,0x134:0x63b01120,0x138:0x63b010e8}
ROWS=((COPY,0x63d9a87e,20,0x63d9a88e),(UPDATE,0x63d9a892,42,0x63d9a8bc),
      (DISTANCE,DISTANCE,100,0x63d9abf6))
CODE={
    "ring":(RING,(COPY,0x63d9a8d0),(0x63d98254,0x63d982e0)),
    "distance":(SCORE,(DISTANCE,0x63d9abf6),(0x63d98776,0x63d987a2),
                (0x63da8eac,0x63da8ed2),(0x63d9898e,0x63d989b0),
                (0x63b011bc,0x63b011e0),(0x63b01120,0x63b0114a),(0x63b010e8,0x63b01112))
}
PRESERVED=(*m.REG[4:12],a.UC_ARM_REG_SP)
RANGES=((0,1),(4,24),(28,36),(40,44),(48,76))
FIELD_STORES=tuple((offset,4) for offset in range(4,24,4))+(
    (28,2),(30,2),(32,4),(40,2),(42,2),(48,2),(50,2),
    *((offset,4) for offset in range(52,76,4))
)
GEOMETRY=((0.,0.,0.,0.),(0.,0.,9.,0.),(0.,0.,10.,0.),(0.,0.,11.,0.),
          (2.125,-3.75,22.3,-13.1),(-80.25,1.5,0.,0.),
          (112.5,33.75,0.,0.),(1000.,500.,0.,0.),(2222.,0.,-3333.,-5000.),
          (0.25,0.5,-0.5,0.25),(6.,8.,0.,0.),(-36.,-48.,0.,0.))


def word(image,address):
    return unpack_from("<I",image,address-m.BASE)[0]


def distance_model(points,raw_factor,lower,upper):
    x,y,x1,y1=map(m.f32,points)
    dx,dy=m.f32(x-x1),m.f32(y-y1)
    square=int(m.f32(m.f32(dx*dx)+m.f32(dy*dy)))
    assert 0<=square<=0xffffffff
    root=isqrt(square)
    factor=m.f32(raw_factor/10000) if 0<raw_factor<=10000 else m.f32(0.4)
    adjusted=int(m.f32(root*factor))&65535
    lo,hi=lower or 10,upper or 80
    assert lo<=hi
    return max(lo,min(hi,adjusted)),(square,root,adjusted,lo,hi)


class Machine(m.Machine):
    def __init__(self,image,observe):
        super().__init__(image,False)
        self.observed=observe
        c=self.c
        c.mem_map(HISTORY,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        for group in CODE.values():
            for lo,hi in group:
                for page in range(lo&-4096,(hi+4095)&-4096,4096):
                    c.mem_protect(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        self.visited={entry:set() for entry,_,_,_ in ROWS}
        if observe:
            c.hook_add(u.UC_HOOK_CODE,self.trace)
            c.hook_add(u.UC_HOOK_MEM_WRITE,self.store)

    def trace(self,c,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE[self.phase]),(self.phase,hex(pc))
        for entry,key,n,end in ROWS:
            if entry<=pc<end:
                self.visited[entry].add(pc)
        if pc in (COPY,UPDATE,DISTANCE,RING_OWNER,ASSIGN,0x63da8eac,*SLOTS.values()):
            self.calls.append((pc,*(c.reg_read(r) for r in m.REG[:2])))
        if pc in (COPY,UPDATE,DISTANCE):
            self.context[pc]=tuple(c.reg_read(r) for r in PRESERVED)
        continuation={0x63d9a8ac:COPY,0x63d9a8ca:UPDATE,0x63b033ae:DISTANCE}.get(pc)
        if continuation is not None:
            assert self.context.pop(continuation)==tuple(c.reg_read(r) for r in PRESERVED)
            self.returns.append((continuation,c.reg_read(m.REG[0])))
        if pc==0x63d9a8ac:
            assert c.mem_read(HISTORY+self.row,76)==self.after[self.row:self.row+76]
            assert c.mem_read(HISTORY+4,1)==self.before[4:5]
        if pc==0x63d9a8ca:
            assert c.mem_read(HISTORY+0x348,8)==self.after[0x348:0x350]
        if pc==0x63d9ab9c:
            self.root=c.reg_read(m.REG[0])
        if pc in (0x63d9aba8,0x63d9abca,0x63d9abcc,0x63d9abe2):
            self.calibrated[pc]=c.reg_read(m.REG[5 if pc==0x63d9abcc else 0])

    def store(self,c,access,address,size,value,_):
        if m.SP-0x200<=address<address+size<=m.SP:
            return
        assert self.phase=="ring" and HISTORY<=address<address+size<=HISTORY+0x350
        self.writes.append((address-HISTORY,size,value&((1<<(8*size))-1)))

    def begin(self,phase,registers,stack):
        c=self.c
        self.phase=phase
        self.calls,self.returns,self.writes,self.context=[],[],[],{}
        self.root=None
        self.calibrated={}
        c.mem_write(m.STACK,bytes(stack))
        c.reg_write(a.UC_ARM_REG_CPSR,0x33)
        c.reg_write(a.UC_ARM_REG_FPSCR,0)
        for i,r in enumerate(m.REG):
            c.reg_write(r,registers.get(i,0x25920000+i))

    def ring(self,head,count,marker,salt):
        c=self.c
        before=bytearray((i*131+i//11+salt)&255 for i in range(4096))
        before[4]=marker
        # The source contains a normal typed metering record with its three stock points.
        for i,point in enumerate((0x14,0x20,0x28)):
            pack_into("<I2H",before,8+point,POINT_U16,321+salt+31*i,480+salt+17*i)
            for slot in range(10):
                pack_into("<I",before,0x50+76*slot+4+point,POINT_U16)
        pack_into("<II",before,0x348,head,count)
        next_head=(head+1)%10
        row=0x50+76*next_head
        expected=before.copy()
        for lo,hi in RANGES:
            expected[row+lo:row+hi]=before[4+lo:4+hi]
        expected[4]=0
        pack_into("<II",expected,0x348,next_head,min(count+1,10))
        self.row,self.before,self.after=row,before,expected
        context=pack("<4I",VTABLE,0,0,HISTORY)
        c.mem_write(SELF,context)
        c.mem_write(HISTORY,bytes(before))
        self.begin("ring",{0:SELF},b"\x54"*4096)
        self.run(*RING)
        assert c.reg_read(a.UC_ARM_REG_SP)==m.SP-0x90
        assert c.reg_read(m.REG[0])==HISTORY+row and c.reg_read(m.REG[4])==SELF
        assert c.mem_read(HISTORY,4096)==expected and c.mem_read(SELF,len(context))==context
        assert c.mem_read(m.STACK,128)==b"\x54"*128 and c.mem_read(m.SP,128)==b"\x54"*128
        if self.observed:
            assert [(pc,r0) for pc,r0,r1 in self.calls]==[
                (RING_OWNER,HISTORY),(UPDATE,HISTORY+0x50),(COPY,HISTORY+row),(ASSIGN,HISTORY+row+4)]
            assert self.calls[1][2]==self.calls[2][2]==HISTORY+4 and self.calls[3][2]==HISTORY+8
            assert self.returns==[(COPY,HISTORY+row),(UPDATE,HISTORY+row)] and not self.context
            writes=[(0x348,4,next_head),(row,1,marker)]
            writes.extend((row+offset,width,int.from_bytes(before[4+offset:4+offset+width],"little"))
                          for offset,width in FIELD_STORES)
            writes.extend(((0x34c,4,min(count+1,10)),(4,1,0)))
            assert self.writes==writes,(self.writes,writes)
        return sha256(expected).hexdigest()

    def distance(self,points,factor,lo,hi):
        c=self.c
        expected,details=distance_model(points,factor,lo,hi)
        record=bytearray(b"\x54"*4096)
        at=m.SP-m.STACK+0x68
        pack_into("<I2f",record,at+0x24,POINT_F32,*points[:2])
        pack_into("<I2f",record,at+0x30,POINT_F32,*points[2:])
        pack_into("<I2f",record,at+0x3c,POINT_F32,640.,480.)
        ctx=pack("<4I",0,m.CONFIG,0,0)
        c.mem_write(SELF,ctx)
        config_before=bytes(c.mem_read(m.CONFIG,0xc8))
        settings=bytearray(c.mem_read(SETTINGS,0x90))
        pack_into("<H",settings,0x84,factor)
        settings[0x8a:0x8c]=bytes((lo,hi))
        c.mem_write(SETTINGS,bytes(settings))
        self.begin("distance",{5:SELF},record)
        self.run(*SCORE)
        assert c.reg_read(a.UC_ARM_REG_SP)==m.SP
        assert c.reg_read(m.REG[0])==c.reg_read(m.REG[8])==expected
        assert tuple(c.reg_read(r) for r in m.REG[4:8])==(0x25920004,SELF,0x25920006,0x25920007)
        assert tuple(c.reg_read(r) for r in m.REG[9:12])==tuple(0x25920000+i for i in range(9,12))
        assert c.mem_read(m.STACK,4096)[:0x600]==record[:0x600]
        assert c.mem_read(m.SP,4096-(m.SP-m.STACK))==record[m.SP-m.STACK:]
        assert c.mem_read(SETTINGS,len(settings))==settings and c.mem_read(SELF,len(ctx))==ctx
        assert c.mem_read(m.CONFIG,len(config_before))==config_before
        if self.observed:
            square,root,adjusted,lower,upper=details
            assert self.calls[0]==(DISTANCE,SELF,m.SP+0x68)
            assert self.calls[1][0:2]==(0x63da8eac,square)
            selectors=[SLOTS[k] for k in (0x128,0x134)]
            selectors.extend([SLOTS[0x134]] if adjusted<lower else
                             [SLOTS[0x138]]*(2 if adjusted>upper else 1))
            assert [(pc,r0) for pc,r0,r1 in self.calls[2:]]==[(pc,m.CONFIG) for pc in selectors]
            factor_bits=unpack_from("<I",pack("<f",factor/10000 if 0<factor<=10000 else 0.4))[0]
            boundaries={0x63d9aba8:factor_bits,0x63d9abca:lower,0x63d9abcc:adjusted}
            if adjusted>=lower:
                boundaries[0x63d9abe2]=upper
            assert self.calibrated==boundaries
            assert self.root==root and self.returns==[(DISTANCE,expected)] and not self.context
            assert not self.writes
        return expected,details


def audit(image,index):
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    rows={}
    edges={COPY:((0x63d9a8a8,0x63d9a892),),
           UPDATE:((0x63d9a8c6,RING_OWNER),(0x63d9ad64,0x63d9ad46)),
           DISTANCE:((0x63b033aa,0x63b03350),)}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for entry,key,size,end in ROWS:
            assert db.execute("select va,size,region,origins from function where va between ? and ?",(entry,key|1)).fetchall()==[(key,size,"code","prologue")]
            assert db.execute("select site_va,caller_va from call_edge where callee_va=? order by site_va",(entry,)).fetchall()==list(edges[entry])
            for site,owner in edges[entry]:
                op,=md.disasm(image[site-m.BASE:site-m.BASE+4],site)
                assert (op.mnemonic,op.op_str)==("bl",f"#{entry:#x}")
            body=image[entry-m.BASE:end-m.BASE]
            blob=image[key-m.BASE:key-m.BASE+size]
            assert image.count(blob)==image.count(body)==1
            rows[hex(key)]={"entry":hex(entry),"index_size":size,
                            "row_sha256":sha256(blob).hexdigest(),"body_sha256":sha256(body).hexdigest()}
    assert word(image,VTABLE)==RING[0]|1
    assert word(image,0x645a2aec)+8==POINT_U16
    assert word(image,0x645a4ab0)+8==POINT_F32
    assert {off:word(image,m.CTABLE+off) for off in SLOTS}=={off:pc|1 for off,pc in SLOTS.items()}
    for load,pc,displacement in ((0x63b011e8,0x63b011d2,0x63b011ec),
                                  (0x63b0114c,0x63b01132,0x63b01150),
                                  (0x63b01118,0x63b010fe,0x63b0111c)):
        got=(word(image,load)+pc)&0xffffffff
        assert word(image,got+word(image,displacement))==SETTINGS
    return rows


def verify(image,index):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    rows=audit(image,index)
    observed,control=(Machine(image,flag) for flag in (True,False))
    digest=sha256()
    counts=Counter()
    for fixture in product(range(10),range(11),(0,1,128,255),(0,177)):
        out=observed.ring(*fixture)
        assert control.ring(*fixture)==out
        digest.update(repr((fixture,out)).encode()+b"\n")
        counts.update(ring_windows=1,typed_copy_returns=1,ring_updater_returns=1,hook_free_windows=1)
    for points,factor,(lo,hi) in product(GEOMETRY,(0,1,3333,4000,10000,10001,65535),
                                        ((0,0),(1,255),(10,80),(80,80),(0,200))):
        fixture=(points,factor,lo,hi)
        out=observed.distance(*fixture)
        assert control.distance(*fixture)==out
        digest.update(repr((fixture,out)).encode()+b"\n")
        _,(_,_,v,lower,upper)=out
        counts.update(distance_windows=1,hook_free_windows=1,below_minimum=int(v<lower),
                      above_maximum=int(v>upper),equal_minimum=int(v==lower),equal_maximum=int(v==upper))
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for entry,key,n,end in ROWS:
        expected={i.address for i in md.disasm(image[entry-m.BASE:end-m.BASE],entry)}
        assert observed.visited[entry]==expected,sorted(map(hex,expected-observed.visited[entry]))
        rows[hex(key)]["ordinary_starts"]=len(expected)
    return dict(image=IMAGE_SHA256,index=logical,rows=rows,counts=dict(counts),case_sha256=digest.hexdigest())


if __name__=="__main__":
    image_path,index_path=sys.argv[1:]
    print(json.dumps(verify(Path(image_path).read_bytes(),index_path),indent=2,sort_keys=True))
```
