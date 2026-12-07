# E2558 — Chroma noise-reduction calibration through the full stock return

## Candidate ranking

| Rank | [E2557](2557-avcam-chroma-noise-reduction-coefficient-producers.md) owner | Remaining ordinary numerical work |
| --- | --- | --- |
| 1 | `0x63977320`, 1,072 indexed bytes | The smallest owner has one continuous numerical body, two bracket descriptors and no indexed logger edge. After the E2557 signed-word store, it publishes additional typed coefficients, computes a ratio or direct coefficient, optionally applies the known CNR square-root scaling, and copies a fixed tail before returning. |
| 2 | `0x63977750`, 1,308 indexed bytes | Its seven-way mode dispatch includes the first owner as a nested call and contains separate bank selection, CNR calibration and scaling paths. Establishing the nested owner simplifies its remaining return proof. |
| 3 | `0x6397aef8`, 2,260 indexed bytes | It has 67 indexed calls and two larger bank paths. E2557 verifies the first publication in both paths. Their later dependencies and independent stores require additional modeling before a complete return claim. |

Only the first owner was executed for this packet. [E2557](2557-avcam-chroma-noise-reduction-coefficient-producers.md) established its early signed-word publication. This replay continues through the remaining numerical instructions to the original POP at `0x6397773a` and the enclosing BL's continuation at `0x63977c0c`. Both emulation profiles execute the original enclosing argument moves and the BL at `0x63977c08` in one continuous run.

## Numerical return

The owner initializes two descriptors and uses the same unsigned request halfword at +0x5e as the key for both. The four-knot axis comes from the calibration bank at `0x64336658+0xd10` through stock pointer `0x645a8eb8`. The eleven-knot axis comes from `0x64332340+0x3a` through stock pointer `0x645aa864`. The independent binary-search oracle checks the two complete retained descriptors. The prepared monotonic axes include both directions, repeated knots and an all-equal four-knot axis. The typed model checks every byte, halfword, unsigned word and signed word store. The byte and halfword rules model the signed low-word multiply-add and destination narrowing from [E2514](2514-avcam-yc-byte-and-halfword-calibration-interpolators.md). The word rules retain the wider biased product from [E2552](2552-avcam-yc-signed-curves-and-wide-calibration-interpolation.md) and [E2555](2555-avcam-yc-signed-word-calibration-interpolation-and-publication.md).

After the early signed result, the owner publishes another byte and two halfwords derived from the four-knot descriptor. It uses the eleven-knot descriptor for a word factor, seven halfword interpolation results and three byte results, with some halfwords copied to two lanes. A separate four-knot bucket scan selects two calibration bytes in the last two passes of the local loop. The scan chooses its direction from the first two knot values. When the first is smaller, it uses the first knot greater than the key and caps the index at three. Otherwise it chooses the first knot at most the key and uses index zero when none qualifies. The verifier checks the bucket on leading repeated knots and both orderings. The word at request +0x64 selects staged calibration bands 0–3. The four 22-byte lanes beginning at +0xa20 exactly fill the space up to +0xa78. A second 22-byte family begins at +0xa78. Four 11-byte lanes beginning at +0xf96 end at +0xfc2, and the four 22-byte lanes beginning there end at +0x101a. The bank fixtures cover band 3 with distinct generated data and compare the complete output records. Other band encodings and runtime selection of the band word remain open.

The next three halfword interpolations publish values `P`, `Q` and `R` at first destination +6, +8 and +0xc. Calibration byte +0x10be controls the coefficient at first destination +0xa. Gate 1 publishes the interpolated fourth value `T` directly. Gate values above 1 publish zero. Gate 0 passes the four values to the stock ratio helper at `0x63d43f3a`. The helper returns zero if `P ≥ Q` or `R ≥ T`. Otherwise it publishes

```text
min(2047, floor((4*(T-R) + floor((Q-P)/2)) / (Q-P)))
```

The neighboring calibration byte +0x10bc controls the square-root child. A nonzero byte clears second destination +0x18 and +0x1e. A zero byte executes the original call at `0x63977638`. It passes the staged unsigned request halfwords from +0xc and +0xe on the stack, the just-published factor word and halfword in r2 and r3, and the two real destination pointers in r0 and r1. The oracle checks the binary32-to-binary64 scaling and final caps documented in [E2341](2341-avcam-yc-cnr-square-root-coefficient-scaling.md). Both scale destinations exercise clipped and unclipped cases.

The unsigned request halfwords at +0x60 and +0x62 select the last conditional coefficient. A strictly greater +0x60 publishes calibration byte +0xcba at first destination +0x22. Equality or a smaller halfword publishes zero. The same fixed tail then copies bank fields, inserts zeros and returns. Its ordered store widths, both entire destination regions and return scratch are checked against the oracle. The return preserves the original SP, r4–r11 and VFP d8/d9.

## Verification and supported scope

Each extraction reproduces 6,048 observed and 6,048 hook-free complete returns, including 1,008 on band 3. The observed paths visit all 348 native owner instruction starts and both outcomes of all ten explicit conditional branches. They check 465,696 ordered output stores. The gate-zero ratio cases give 1,344 zeros, 336 interior results and 336 capped results. The observed calls check all four ratio arguments, including 336 cases with P = Q and 336 with R = T where P < Q. The final unsigned comparison produces 2,016 cases each below, equal to and above its second operand. The square-root child runs 3,024 times and bypasses 3,024 times, with 1,008 capped results per lane among its calls. The hook-free controls use a fresh emulator with no callbacks. Both profiles check output canaries, untouched private request and calibration memory, retained descriptors, stack guards and the enclosing continuation.

The direct numerical contract uses staged disjoint caller records, valid monotonic unsigned four- and eleven-knot axes, typed calibration tables and a band word from zero through three. The production firmware's runtime calibration bytes, meanings of their physical units, and selection of the group word by the complete upstream caller remain open. The fixture supplies the ordinary finite radicands already established by [E2341](2341-avcam-yc-cnr-square-root-coefficient-scaling.md) and reaches the ordinary child return. Neither square-root fallback branch is entered. Only one of the three indexed incoming owner BL sites is executed. All three are interfaces to the same fixed owner.

The only proposed grade change is the complete scoped numerical owner at `0x63977320`. Upstream `3f861ca7` does not book it. E2557 at topic `f0b2433d` grants its current DECOMPILED grade, taking the S9R aggregate to 1,127 UNMAPPED, 385 LOCATED, 12,675 DECOMPILED and 42,595 SPEC_READY. This result supports DECOMPILED → SPEC_READY on that topic for the documented staged ordinary contract. It provides no further credit for the children, the other two E2557 owners or the enclosing caller.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in cnr_coefficient_return; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `cnr_coefficient_return.py` | `765ec730f7d0b6166f2b8cdc13a298d27937d8c9c62a44f61be4ffa26c37c863` |

## cnr_coefficient_return.py

```python
"""Verify the complete ordinary YC CNR owner using the original enclosing BL."""
from bisect import bisect_left,bisect_right
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from math import sqrt
from pathlib import Path
import sqlite3
from struct import pack,pack_into,unpack
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256,verify_index

BASE=0x635c6000
INIT,BRACKET,U8,U16,U32,S32=0x63d40d10,0x63d40d20,0x639488e8,0x63948988,0x63976044,0x6397724c
OWNER,END,OUTER,START,SITE,STOP=0x63977320,0x63977742,0x63977750,0x63977c02,0x63977c08,0x63977c0c
RATIO,SQRT=0x63d43f3a,0x6397c444
BANK,KNOT=0x64336658,0x64332340
STACK,DEST,REQ=0x21100000,0x21103000,0x21105000
SP,SIDE,OUT,INPUT=STACK+2048,DEST+0x100,DEST+0x160,REQ+0x100
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MARKER=b'\xd2'*4096
HELPERS=((INIT,0x63d40daa),(U8,0x639488fa),(0x639488fc,0x6394896e),
 (0x6394897a,0x63948980),(U16,0x6394899a),(0x6394899c,0x63948a12),(0x63948a1e,0x63948a24),
 (U32,0x63976058),(0x6397605a,0x639760fa),(0x63976106,0x63976110),
 (S32,0x63977260),(0x63977262,0x63977302),(0x6397730e,0x63977318),
 (0x635d9b28,0x635da034),(0x63ac40c8,0x63ac40cc),(0x63ac40e8,0x63ac40fe),
 (0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510),(RATIO,0x63d43f68),
 (SQRT,0x6397c4c2),(0x6397c4ce,0x6397c510),(0x6397c51c,0x6397c572))


def bracket(axis,key):
    ascending=axis[0]<=axis[-1]
    index=bisect_right(axis,key) if ascending else bisect_left([-k for k in axis],-key)
    if index in (0,len(axis)):
        return 0,index,1,1
    lo,hi=sorted(axis[index-1:index+1])
    return (1 if ascending else 2),index,key-lo,hi-lo


def predict(values,selection,width):
    mode,index,distance,span=selection
    if mode==0:
        value=values[-1 if index else 0]
    else:
        a,b=values[index-1:index+1]
        if mode==2:
            a,b=b,a
        delta=b-a
        numerator=delta*distance+(span//2 if delta>=0 else -(span//2))
        if width<4:
            numerator=(numerator+2**31)%2**32-2**31
        value=a+((-1 if numerator<0 else 1)*(abs(numerator)//span))
    return value%2**(8*width)


def f32(n):
    return unpack('<f',pack('<f',n))[0]


def scale(g,x,y,a,b):
    radicand_0=f32(f32(f32(112896+f32(8*g*x))+f32(9*y))/(786432+8192*g))
    radicand_1=f32(f32(f32(0.107666)+f32(f32(x*x)*2**-20))
                  + f32(f32(y*y)*f32(3.352760913344355e-08)))
    return min(131071,int(f32(sqrt(radicand_0)*f32(a)))),min(4095,int(f32(sqrt(radicand_1)*f32(b))))


def model(bank,axis,knots,key,band,corner,other,x,y):
    # Table rows are read from the final prepared bank so overlapping fields retain native precedence.
    db4=bracket(axis,key)
    db11=bracket(knots,key)
    events=[]
    calls=[]

    def publish(addr,width,n):
        events.append((addr,width,n))

    def curve(offset,width,places,table=4,signed=False):
        function=S32 if signed else {1:U8,2:U16,4:U32}[width]
        desc=db4 if table==4 else db11
        calls.append((function,BANK+offset))
        values=[int.from_bytes(bank[offset+i*width:offset+(i+1)*width],'little',signed=signed)
                for i in range(table)]
        n=predict(values,desc,width)
        for dest,off in places:
            publish(dest+off,width,n)
        return n

    def copy(dst,do,src,width):
        publish(dst+do,width,int.from_bytes(bank[src:src+width],'little'))

    for off,dst in zip((0xef6,0xefa,0xefe,0xf02,0xf06,0xf0a),(2,0,5,4,3,0x32),strict=True):
        curve(off,1,((SIDE,dst),))
    curve(0xf10,4,((OUT,0),),signed=True)
    curve(0xf20,1,((OUT,4),))
    curve(0xf24,2,((OUT,0xa),))
    curve(0xf2c,2,((OUT,8),))
    a=curve(0xf34,4,((SIDE,0x10),),11)
    b=curve(0xf6a,2,((SIDE,0x16),),11)
    for off,width,places in (
      (0xa20+22*band,2,((SIDE,0x1c),(SIDE,0x18))),
      (0xa78+22*band,2,((SIDE,0x1e),(SIDE,0x1a))),
      (0xf80,2,((SIDE,0x24),)),(0xf96+11*band,1,((SIDE,0x33),)),
      (0xfc2+22*band,2,((OUT,0x10),(OUT,0xe))),
      (0x101a,1,((OUT,0x15),)),(0x1025,1,((OUT,0x14),)),
      (0x1030,2,((OUT,0x1c),)),(0x1046,2,((OUT,0x20),))):
        curve(off,width,places,11)
    if axis[0]<axis[1]:
        bucket=min(3,next((i for i,k in enumerate(axis) if k>key),3))
    else:
        bucket=next((i for i,k in enumerate(axis) if k<=key),0)
    for i in range(2):
        for off,dst in zip((0x105c,0x1064,0x107c,0x1084),(0x26,0x28,0x2e,0x30),strict=True):
            curve(off+16*i,2,((OUT,dst+4*i),))
        curve(0x109c+8*i,2,((OUT,0x38+2*i),))
        copy(OUT,0x36+i,0x10ac+bucket+4*i,1)
    p,q,r=[curve(off,2,((SIDE,dst),)) for off,dst in ((0x10c0,6),(0x10c8,8),(0x10d0,0xc))]
    gate=bank[0x10be]
    if gate<=1:
        t=curve(0x10d8,2,())
        gain=t if gate==1 else (min(2047,(4*(t-r)+(q-p)//2)//(q-p)) if p<q and r<t else 0)
    else:
        gain=0
    publish(SIDE+0xa,2,gain)
    r0=r if gate>1 else gain
    if bank[0x10bc]:
        u,v=0,0
        sqrt_args=None
    else:
        u,v=scale(bank[0x10bd],x,y,a,b)
        sqrt_args=(OUT+0x18,OUT+0x1e,a,b,x,y)
        r0=OUT+0x18
    publish(OUT+0x18,4,u)
    publish(OUT+0x1e,2,v)
    publish(SIDE+0x22,1,bank[0xcba] if corner>other else 0)
    copy(SIDE,0x34,0x10e0,2)
    copy(SIDE,0x36,0x10e2,2)
    for i in range(5):
        copy(SIDE,0x38+i,0x10e4+i,1)
    for off,width in ((0x27,1),(0x28,1),(0x2a,2),(0x2c,2)):
        publish(SIDE+off,width,0)
    for dst,do,src,width in (
      (SIDE,1,0xcb4,1),(SIDE,0xf,0xcb6,1),(SIDE,0xe,0xcb7,1),(SIDE,0x14,0xcb8,2),
      (SIDE,0x20,0xcbc,2),(SIDE,0x26,0xcbb,1),(SIDE,0x30,0xcbe,1),(SIDE,0x2f,0xcbf,1),
      (SIDE,0x2e,0xcc0,1),(SIDE,0x31,0xcc1,1),(SIDE,0x3f,0xcc2,1),(SIDE,0x3e,0xcc3,1),
      (SIDE,0x3d,0xcc4,1),(OUT,6,0xcc5,1),(OUT,5,0xcc6,1),(OUT,0xc,0xcc7,1),
      (OUT,0x16,0xcc8,1),(OUT,0x13,0xcc9,1),(OUT,0x12,0xcca,1),(OUT,0x22,0xccc,2),
      (OUT,0x25,0xcce,1),(OUT,0x24,0xccf,1),(OUT,0x3c,0x143b,1)):
        copy(dst,do,src,width)
    return events,calls,sqrt_args,r0,(db4,db11)


def execute(image,observe):
    ranges=((START,STOP),(OWNER,END))+HELPERS
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={pc&~4095 for lo,hi in ranges for pc in range(lo,hi,2)}
    for page in pages|{0x645a8000,0x645aa000}:
        vm.mem_map(page,4096,5 if page in pages else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,prot in ((STACK,3),(DEST,3),(REQ,1),(BANK&~4095,1),((BANK&~4095)+4096,1),(KNOT&~4095,1)):
        vm.mem_map(page,4096,prot)
    events,calls,sqrt_calls=[],[],[]
    visited,edges=set(),set()
    previous=None
    counts,digest=Counter(),sha256()
    if observe:
        def code(cpu,pc,width,_):
            nonlocal previous
            assert any(a<=pc<pc+width<=b for a,b in ranges),hex(pc)
            if OWNER<=pc<END:
                visited.add(pc)
                if previous is not None:
                    edges.add((previous,pc))
                previous=pc
            else:
                previous=None
            if pc==OWNER:
                assert tuple(cpu.reg_read(r) for r in R[:3])==(SIDE,OUT,INPUT)
                assert cpu.reg_read(arm.UC_ARM_REG_LR)==SITE+5
            if pc in (U8,U16,U32,S32):
                calls.append((pc,cpu.reg_read(R[1])))
            if pc==RATIO:
                assert tuple(cpu.reg_read(r) for r in R[:4])==ratio_values
            if pc==SQRT:
                s=cpu.reg_read(arm.UC_ARM_REG_SP)
                sqrt_calls.append(tuple(cpu.reg_read(r) for r in R[:4])+unpack('<II',cpu.mem_read(s,8)))

        def write(_,kind,addr,width,value,__):
            if SP-256<=addr<addr+width<=SP:
                return
            assert DEST<=addr<addr+width<=DEST+4096
            events.append((addr,width,value%(2**(8*width))))
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)

    axes=((0,11,190,65535),(65535,190,11,0),(0,195,195,65535),(65535,195,195,0),
          (17,17,100,65535),(128,128,128,128),(40,60,90,120))
    knot_axes=((0,3,5,11,17,35,90,123,800,4120,65535), (65535,4120,800,123,90,35,17,11,5,3,0))
    ratio_rows=((150,110,10,65530),(100,101,10,65530),(100,1100,10,160),
                (100,100,10,160),(100,120,160,160),(100,120,170,160))
    corners=((127,256),(32768,32768),(65535,65534))
    for axis,key,gate,square,mode,(corner,other) in product(
            axes,(0,1,17,90,128,195,4200,65535),(0,1,9),(0,1),range(6),corners):
        knots=knot_axes[mode%2]
        xy=((123,456),(65535,65535),(500,300))[mode%3]
        band=mode%4
        ratio_values=ratio_rows[mode]
        bank=bytearray((i*(17 if mode else 27)+13*(i>>8))%256 for i in range(0x1450))
        pack_into('<4H',bank,0xd10,*axis)
        pack_into('<4i',bank,0xf10,-2**31,2**31-1,-121,17)
        pack_into('<11I',bank,0xf34,*((700,)*11 if mode%3==0 else
                                     ((2**32-1,)*11 if mode%3==1 else range(1000,2100,100))))
        pack_into('<11H',bank,0xf6a,*((217,)*11 if mode%3==0 else
                                     ((65535,)*11 if mode%3==1 else range(500,1600,100))))
        for offset,value in zip((0x10c0,0x10c8,0x10d0,0x10d8),ratio_values,strict=True):
            pack_into('<4H',bank,offset,*((value,)*4))
        bank[0x10bc:0x10bf]=bytes((square,177 if mode else 0,gate))
        expected,trace,called,result,descriptors=model(bank,axis,knots,key,band,corner,other,*xy)
        knot_record=pack('<11H',*knots)
        source=bytearray(b'\x11'*4096)
        pack_into('<HH',source,0x100+0xc,*xy)
        pack_into('<3H',source,0x100+0x5e,key,corner,other)
        pack_into('<I',source,0x100+0x64,band)
        out=bytearray(b'\xc3'*4096)
        for address,contents in ((STACK,MARKER),(DEST,out),(REQ,source),(BANK,bank),(KNOT+0x3a,knot_record)):
            vm.mem_write(address,bytes(contents))
        regs=[0x71861400+n for n in range(13)]
        regs[4],regs[6],regs[7]=SIDE,INPUT,OUT
        for reg,value in zip(R,regs,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,0x21500001)
        vm.reg_write(arm.UC_ARM_REG_D8,0x4749454e40454143)
        vm.reg_write(arm.UC_ARM_REG_D9,0x555044ffd21614af)
        for series in (events,calls,sqrt_calls):
            series.clear()
        previous=None
        vm.emu_start(START|1,STOP,count=16000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(reg) for reg in R[4:12]]==regs[4:12]
        assert vm.reg_read(arm.UC_ARM_REG_D8)==0x4749454e40454143
        assert vm.reg_read(arm.UC_ARM_REG_D9)==0x555044ffd21614af
        assert vm.reg_read(R[0])==result,(axis,key,gate,square,mode,vm.reg_read(R[0]),result)
        for address,width,value in expected:
            out[address-DEST:address-DEST+width]=value.to_bytes(width,'little')
        assert vm.mem_read(DEST,4096)==out
        assert vm.mem_read(REQ,4096)==source and vm.mem_read(BANK,len(bank))==bank
        assert vm.mem_read(KNOT+0x3a,len(knot_record))==knot_record
        assert vm.mem_read(STACK,SP-STACK-256)==MARKER[:SP-STACK-256]
        assert vm.mem_read(SP,2048)==MARKER[2048:]
        for count,offset,ds in zip((4,11),(0x10,0x24),descriptors,strict=True):
            m,i,d,s=ds
            expected_desc=bytes((count,))+b'\xd2'*3+pack('<IIIB',m,d,s,i)+b'\xd2'*3
            assert vm.mem_read(SP-96+offset,20)==expected_desc
        if observe:
            assert events==expected,(axis,key,gate,square,mode,events,expected)
            assert calls==trace,(calls,trace)
            assert sqrt_calls==([called] if called else [])
        counts['native_returns']+=1
        counts[f'band_{band}']+=1
        counts[f'corner_{"above" if corner>other else "below" if corner<other else "equal"}']+=1
        counts['ordered_stores']+=len(expected)
        counts['sqrt_returns']+=called is not None
        if called:
            scales=next((v for a,w,v in expected if a==OUT+0x18),None),next(
                (v for a,w,v in expected if a==OUT+0x1e),None)
            for lane,(value,cap) in enumerate(zip(scales,(131071,4095),strict=True)):
                counts[f'sqrt_lane_{lane}_at_cap']+=value==cap
        if gate==0:
            ratio=next(v for a,w,v in expected if a==SIDE+0xa)
            counts[f'ratio_{"zero" if ratio==0 else "at_cap" if ratio==2047 else "interior"}']+=1
            if ratio_values[0]==ratio_values[1]:
                counts['ratio_first_pair_equal']+=1
            if ratio_values[2]==ratio_values[3]:
                counts['ratio_second_pair_equal']+=1
        counts[f'lane_gate_{gate}']+=1
        digest.update(repr((axis,key,gate,square,mode,corner,other,bytes(out),result)).encode())
    return dict(counts=counts,sha256=digest.hexdigest()),visited,edges


def setup(image,index):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    word=lambda a: unpack('<I',image[a-BASE:a-BASE+4])[0]
    got=0x63977340+word(0x63977744)
    assert got==0x645a21e4
    for literal,slot,target in ((0x63977748,0x645a8eb8,BANK),(0x6397774c,0x645aa864,KNOT)):
        assert got+word(literal)==slot and word(slot)==target
    uri=Path(index).resolve().as_uri()+'?mode=ro'
    with sqlite3.connect(uri,uri=True) as db:
        assert db.execute('select va,size,region,origins from function where va=?',
                          (OWNER,)).fetchall()==[(OWNER,1072,'code','prologue')]
        for pc,owner,target in ((SITE,OUTER,OWNER),(0x63977354,OWNER,BRACKET),
                                (0x639773f4,OWNER,BRACKET),(0x639775fc,OWNER,RATIO),
                                (0x63977638,OWNER,SQRT)):
            assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',
                              (pc,)).fetchall()==[(owner,target,'bl')]
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    operations=tuple(decoder.disasm(image[OWNER-BASE:END-BASE],OWNER))
    assert sum(op.size for op in operations)==END-OWNER
    return logical,operations


def main(image_path,index_path):
    image=Path(image_path).read_bytes()
    logical,ordinary=setup(image,index_path)
    observed,visits,edges=execute(image,True)
    control,no_visits,no_edges=execute(image,False)
    assert observed==control and not no_visits and not no_edges
    assert {op.address for op in ordinary}==visits
    conditions=[]
    for op in ordinary:
        if op.mnemonic in {'bhs','bhi','bne','cbz','bls'}:
            options=(int(op.op_str.split('#')[-1],16),op.address+op.size)
            assert all((op.address,dest) in edges for dest in options),hex(op.address)
            conditions.append(hex(op.address))
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,observed=observed,hook_free=control,
                          body_starts=len(ordinary),visited_starts=len(visits),
                          two_way_conditional_branches=conditions),indent=2,sort_keys=True))


if __name__=='__main__':
    main(*sys.argv[1:])
```
