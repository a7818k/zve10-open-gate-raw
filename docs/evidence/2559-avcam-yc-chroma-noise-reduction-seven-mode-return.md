# E2559 — Chroma noise-reduction coefficients through the return in seven modes

The stock YC CalcCnr owner at `0x63977750` has one 1,308-byte corrected-index prologue row. [E1988](1988-avcam-chroma-gain-and-capture-interpolation.md) identifies it from its own original API-index report format. [E2557](2557-avcam-chroma-noise-reduction-coefficient-producers.md) established its early signed-word publication for modes 1 and 2. This replay enters the enclosing numerical caller at `0x63977fb8`, executes the original BL at `0x63977fc2`, and reaches the enclosing continuation at `0x63977fc6` after the owner's native POP. Both profiles execute the entire window continuously.

The owner reads the full request word at +0x44, subtracts one and accepts unsigned adjusted values 0–6. The seven-entry Thumb branch table implements the ordinary modes below. The branch at `0x63977770` takes the diagnostic path for all other request words, including sign-bit-set values. The test corpus stays within the seven ordinary values.

| Mode | Native branch destination | Numerical tail |
| --- | --- | --- |
| 1–2 | `0x63977786` | Read the indexed local bank, produce all coefficient families, apply the local gates and return. |
| 3–5 | `0x63977c02` | Call the [E2558](2558-avcam-chroma-noise-reduction-coefficient-production-to-native-return.md) numerical owner at `0x63977320` and return its records. |
| 6 | `0x63977c28` | Call the same owner, then always rescale six halfwords. |
| 7 | `0x63977c0e` | Call the same owner and rescale six halfwords only when the alternate bank byte +0x14b2 is zero. |

## Local bank in modes 1 and 2

The original PIC loads resolve slot `0x645a6b04` to calibration bank `0x64338b70`. The branch initializes a four-knot descriptor, uses unsigned knots at bank +0xaf0, and obtains the lookup key as a halfword at request +0x5e. The unsigned group selector at request +0x5c is a byte. The verifier stages group values 0–4 and preserves adjacent nonzero request bytes, exercising the loaded width. Five allocated bands fit the tight indexed families. For example, five 16-byte word rows from +0x1f50 end at +0x1fa0, and five 16-byte signed-word rows from +0x20a0 end at +0x20f0. Five eight-byte halfword rows from +0x2000 end at +0x2028. The proposed scope admits these five bands and the corresponding staged rows.

The independent bracket oracle handles both monotonic orders, repeated knots, all-equal knots, endpoints, and interior intervals. The original owner publishes byte, unsigned halfword, unsigned word and signed word results. The verifier predicts every coefficient, ordered store width and both complete destination records. The leading sequence from [E2557](2557-avcam-chroma-noise-reduction-coefficient-producers.md) remains intact. The continuing sequence also uses signed-halfword rows for the direct curve gate and computes preserved and copied coefficients in a fixed output tail.

The owner iterates twice over two threshold halfwords at bank +0xad2 and +0xad4. For each, the second destination byte at +0x36 or +0x37 becomes one when the unsigned request key is strictly above that halfword and becomes zero otherwise. The corpus includes equality at both thresholds. Each iteration then publishes two halfwords. Bank byte +0xf81 selects their computation. Zero enters the stock [E2345](2345-avcam-yc-cnr-zero-knot-calibration-curve.md) helper. It inserts the selected zero knot and a zero ordinate before the first qualifying knot under the original directional rule, or duplicates the last pair if no insertion slot qualifies. It evaluates the signed halfword curve and publishes the magnitude. Gate 1 evaluates the corresponding four-ordinate signed curve directly and stores its low halfword. Higher gate values publish zero. The verifier stages signed extrema and confirms the four zero-curve calls with their exact knot, ordinate, zero and key arguments whenever that path is enabled.

Bank byte +0x16bc selects a direct interpolation, zero or the rounded ratio at first destination +0xa. Gate zero returns zero if either pair satisfies `P ≥ Q` or `R ≥ T`. Otherwise the result is `min(2047, floor((4*(T-R)+floor((Q-P)/2))/(Q-P)))`. Gate 1 uses the fourth interpolated value. Values above one clear the lane. The corpus includes both equality guards and interior and capped ratios. Bank byte +0x16ba selects the square-root path. A nonzero byte clears the two designated outputs. A zero byte calls the original [E2341](2341-avcam-yc-cnr-square-root-coefficient-scaling.md) child with an unsigned word scale, an unsigned halfword scale, and the request halfwords at +0xc and +0xe. Its model uses the original width-specific floating-point rounding and caps.

## Nested bank in modes 3 through 7

The three outer-to-nested BLs at `0x63977c08`, `0x63977c14` and `0x63977c2e` reach the same [E2558](2558-avcam-chroma-noise-reduction-coefficient-production-to-native-return.md) owner. The verifier reuses its independent numerical model for the same staged bank, two axis records and four allocated bands. It separately predicts the complete result before any optional scale step. The alternate bank is at `0x64336658` through the unchanged stock pointer `0x645a8eb8`. Mode 7 reads its byte +0x14b2 after the nested return. The replay verifies zero, one and 255 in that byte, including preservation on both nonzero values.

The original gain helper at `0x639753cc` executes at BL `0x63977c46` when selected. The input/output lanes overlap as documented by [E1988](1988-avcam-chroma-gain-and-capture-interpolation.md). The oracle applies `min(1023, floor(old_halfword*bank_a_byte_0x14a2/16))` to the four halfwords at first destination +0x1c, +0x18, +0x1e and +0x1a and the two at second destination +0x10 and +0xe. It compares all six stores in the original order after composing the nested owner's stores. Input band values 0–3 match the nested E2558 domain.

## Verification and scope

Each extraction reproduces 1,800 observed and 1,800 hook-free full returns. Modes 1 and 2 each contribute 300. Modes 3 through 7 each contribute 240. The observed executions check 140,520 ordered stores, all 412 ordinary owner instruction starts and all 19 admitted explicit conditional outcomes. The sole unexecuted conditional outcome of the ten checked branches is the invalid-mode edge at `0x63977770`. The two profiles verify the resumed caller PC, restored SP, preserved r4–r11 and VFP d8/d9, exact r0 scratch value, both guarded destinations, original stack canaries and unchanged prepared inputs. The observer further checks the incoming LR and arguments, typed call sequence, original nested LR, zero-curve arguments and actual gain call.

The numerical claim covers the seven ordinary mode words, the five local or four nested bands, valid staged monotonic unsigned axes, correctly sized typed calibration tables and disjoint records. It covers the numerical outputs through the enclosing continuation, including the native local and nested register contracts. The other indexed forward caller at BL `0x63978bcc` was not executed. Runtime calibration generation, physical response and the unsupported-mode diagnostic remain outside this evidence.

## Fixed-row accounting

The corrected index gives `0x63977750` one 1,308-byte prologue-origin code row, with the original caller edges targeting that exact entry. At upstream `3f861ca7` the exact row is UNMAPPED. Earlier evidence describes this owner to identify separate numerical callees and gives credit to those callees. [E2557](2557-avcam-chroma-noise-reduction-coefficient-producers.md) books this owner as DECOMPILED on topic `a9f0909a`. E2558 promotes its distinct nested owner at `0x63977320`. Exact fixed-key, odd Thumb, decimal and manual counter searches find no other grade movement for `0x63977750`. This record books DECOMPILED → SPEC_READY for the staged ordinary owner contract. The nested owner, individual numerical helpers and enclosing callers receive zero additional credit.

| Pinned S9R baseline | Unmapped | Located | Decompiled | Spec ready |
| --- | ---: | ---: | ---: | ---: |
| `3f861ca7` | 1,144 | 386 | 12,711 | 42,541 |
| `a9f0909a` | 1,127 | 385 | 12,674 | 42,596 |
| Topic delta | 0 | 0 | −1 | +1 |

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in cnr_seven_modes; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `cnr_seven_modes.py` | `e4c123f063a167a6e42e6ee1ff0e7a2bd9deeab6c194174c7c462d117cb368cc` |

## cnr_seven_modes.py

```python
"""Verify seven stock CalcCnr mode entries through the original numerical return."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack,pack_into,unpack
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256,verify_index
from nested_oracle import INIT,BRACKET,U8,U16,U32,S32,SIDE,OUT,bracket,predict,scale,model

BASE=0x635c6000
OWNER,END,OUTER,START,SITE,STOP=0x63977750,0x63977c5c,0x63977e7c,0x63977fb8,0x63977fc2,0x63977fc6
NESTED,RATIO,SQRT,GAIN,ZERO,S16=0x63977320,0x63d43f3a,0x6397c444,0x639753cc,0x63d43ffc,0x639497a4
BANK_A,BANK_B,KNOT=0x64336658,0x64338b70,0x64332340
STACK,DEST,REQ=0x21100000,0x21103000,0x21105000
SP,INPUT=STACK+2048,REQ+0x100
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MARKER=b'\xd2'*4096
HELPERS=((INIT,0x63d40daa),(U8,0x639488fa),(0x639488fc,0x6394896e),
 (0x6394897a,0x63948980),(U16,0x6394899a),(0x6394899c,0x63948a12),(0x63948a1e,0x63948a24),
 (U32,0x63976058),(0x6397605a,0x639760fa),(0x63976106,0x63976110),
 (S32,0x63977260),(0x63977262,0x63977302),(0x6397730e,0x63977318),
 (0x635d9b28,0x635da034),(0x63ac40c8,0x63ac40cc),(0x63ac40e8,0x63ac40fe),
 (0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510),(RATIO,0x63d43f68),
 (SQRT,0x6397c4c2),(0x6397c4ce,0x6397c510),(0x6397c51c,0x6397c572),
 (ZERO,0x63d44124),(S16,0x639497b6),(0x639497b8,0x6394982e),(0x6394983a,0x63949842),
 (GAIN,0x63975474),(NESTED,0x63977742))
ORDINARY=((OWNER,0x63977778),(0x63977786,0x63977c4c),(0x63977c56,END))


def read(bank,off,width):
    return int.from_bytes(bank[off:off+width],'little')


def lane_values(bank,off,width,signed=False):
    return tuple(int.from_bytes(bank[off+i*width:off+(i+1)*width],'little',signed=signed) for i in range(4))


def zero_curve(axis,values,zero,key):
    if axis[0]<axis[1]:
        idx=next((i for i,k in enumerate(axis) if k>zero),4)
    else:
        idx=next((i for i,k in enumerate(axis) if k<zero),4)
    xs=axis[:idx]+((zero,)+axis[idx:] if idx<4 else axis[-1:])
    ys=values[:idx]+((0,)+values[idx:] if idx<4 else values[-1:])
    sign=(predict(ys,bracket(xs,key),2)+32768)%65536-32768
    return abs(sign)


def first_modes(bank,bank_a,axis,key,band,xy):
    descriptor=bracket(axis,key)
    stores=[]
    seen=[]
    def publish(dst,off,w,v):
        stores.append((dst+off,w,v))

    def copy(dst,off,src,w=1):
        publish(dst,off,w,read(bank,src,w))

    def curve(src,w,positions,signed=False):
        seen.append((S32 if signed and w==4 else S16 if signed else {1:U8,2:U16,4:U32}[w],BANK_B+src))
        v=predict(lane_values(bank,src,w,signed),descriptor,w)
        for dst,off in positions:
            publish(dst,off,w,v)
        return v

    for offset,loc in zip((0x1ef0,0x1f10,0x1f30),(5,4,3),strict=True):
        curve(offset+4*band,1,((SIDE,loc),))
    a=curve(0x1f50+16*band,4,((SIDE,0x10),))
    b=curve(0x1fa0+8*band,2,((SIDE,0x16),))
    for off,dests in ((0x1fd0,(0x14,)),(0x2000,(0x1c,0x18)),(0x2028,(0x1e,0x1a)),
                      (0x2050,(0x34,)),(0x2078,(0x36,))):
        curve(off+8*band,2,tuple((SIDE,d) for d in dests))
    curve(0x20a0+16*band,4,((OUT,0),),signed=True)
    curve(0x20f0+4*band,1,((OUT,4),))
    for off,dests in ((0x2110,(0xa,)),(0x2140,(8,)),(0x2170,(0x10,0xe)),(0x21a0,(0x1c,))):
        curve(off+8*band,2,tuple((OUT,d) for d in dests))
    zgate=bank[0xf81]
    expected_zero=[]
    for i in range(2):
        curve(0x21d0+8*band+80*i,2,((OUT,0x26+4*i),))
        curve(0x21f8+8*band+80*i,2,((OUT,0x28+4*i),))
        curve(0x2310+8*band+40*i,2,((OUT,0x38+2*i),))
        zero=read(bank,0xad2+2*i,2)
        publish(OUT,0x36+i,1,int(key>zero))
        for j in range(2):
            row=0x2270+8*band+80*i+40*j
            if zgate==0:
                v=zero_curve(axis,lane_values(bank,row,2,True),zero,key)
                expected_zero.append((zero,BANK_B+0xaf0,BANK_B+row,key))
            elif zgate==1:
                v=curve(row,2,(),signed=True)
            else:
                v=0
            publish(OUT,0x2e+4*i+2*j,2,v)
    p,q,r=[curve(off+8*band,2,((SIDE,dst),)) for off,dst in
           ((0x2de0,6),(0x2e08,8),(0x2e30,0xc))]
    gate=bank[0x16bc]
    if gate<=1:
        t=curve(0x2e58+8*band,2,())
        gain=t if gate==1 else (min(2047,(4*(t-r)+(q-p)//2)//(q-p)) if p<q and r<t else 0)
    else:
        gain=0
    publish(SIDE,0xa,2,gain)
    if bank[0x16ba]:
        u,v=0,0
        terminal=gain
    else:
        u,v=scale(bank_a[0x10bd],*xy,a,b)
        terminal=OUT+0x18
    publish(OUT,0x18,4,u)
    publish(OUT,0x1e,2,v)
    for i in range(4):
        copy(SIDE,0x38+i,0xf73+i)
    publish(SIDE,0x24,2,255)
    copy(SIDE,0x3c,0xf77)
    for off,w,n in ((0x2a,2,0),(0x27,1,0),(0x2c,2,0),(0x28,1,0),(0x22,1,0),(0x20,2,0),(0x26,1,0)):
        publish(SIDE,off,w,n)
    for off,w,n in ((0x22,2,0),(0x20,2,255),(0x24,1,0)):
        publish(OUT,off,w,n)
    for dst,off,src in (
      (SIDE,2,0xa78),(SIDE,1,0xa79),(SIDE,0,0xa7a),(SIDE,0xf,0x2360+band),(SIDE,0xe,0x2370+band),
      (SIDE,0x30,0xa7b),(SIDE,0x2f,0xa7c),(SIDE,0x2e,0xa7d),(SIDE,0x33,0x2380+band),
      (SIDE,0x32,0xa7e),(SIDE,0x31,0xa7f),(SIDE,0x3f,0xa80),(SIDE,0x3e,0xa81),(SIDE,0x3d,0xa82),
      (OUT,6,0x2390+band),(OUT,5,0xa83),(OUT,0xc,0xa84),(OUT,0x16,0xa85),(OUT,0x15,0xa86),
      (OUT,0x14,0xa87),(OUT,0x13,0x23a0+band),(OUT,0x12,0x23b0+band),(OUT,0x25,0xa88),(OUT,0x3c,0x185b)):
        copy(dst,off,src)
    return stores,seen,expected_zero,terminal


def nested_modes(bank,axis,knots,key,band,corner,other,xy,mode):
    stores,seen,_,terminal,_=model(bank,axis,knots,key,band,corner,other,*xy)
    if mode==6 or (mode==7 and bank[0x14b2]==0):
        latest={}
        for address,width,value in stores:
            latest.update((address+i,(value>>(8*i))&255) for i in range(width))
        for address in (SIDE+0x1c,SIDE+0x18,SIDE+0x1e,SIDE+0x1a,OUT+0x10,OUT+0xe):
            value=latest[address]|latest[address+1]<<8
            stores.append((address,2,min(1023,value*bank[0x14a2]//16)))
        terminal=SIDE+4
    return stores,seen,[],terminal


def cases():
    axes=((0,11,190,65535),(65535,195,195,0),(128,128,128,128),(40,60,90,120))
    keys=(0,128,195,30000,65535)
    for mode,band,axis,key,zgate in product((1,2),range(5),axes,keys,(0,1,7)):
        k=(mode+band+key)%3
        yield mode,band,axis,key,zgate,k,int((band+key)%2),0
    for mode,band,axis,key,state in product(range(3,8),range(4),axes,keys,(0,1,255)):
        yield mode,band,axis,key,0,(band+key)%3,(band+key)%2,state


def execute(image,observe):
    ranges=((START,STOP),)+ORDINARY+HELPERS
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={pc&~4095 for lo,hi in ranges for pc in range(lo,hi,2)}
    for page in pages|{0x645a6000,0x645a8000,0x645aa000}:
        vm.mem_map(page,4096,5 if page in pages else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,prot in ((STACK,3),(DEST,3),(REQ,1),(KNOT&~4095,1)):
        vm.mem_map(page,4096,prot)
    for addr,length in ((BANK_A,0x14b4),(BANK_B,0x2e80)):
        for page in range(addr&~4095,(addr+length+4095)&~4095,4096):
            vm.mem_map(page,4096,1)
    events,typed,zero_calls,nested_calls,gain_calls=[],[],[],[],[]
    seen,edges=set(),set()
    last=None
    if observe:
        def code(cpu,pc,width,_):
            nonlocal last
            assert any(a<=pc<pc+width<=b for a,b in ranges),hex(pc)
            if any(lo<=pc<hi for lo,hi in ORDINARY):
                seen.add(pc)
                if last is not None:
                    edges.add((last,pc))
                last=pc
            else:
                last=None
            if pc==OWNER:
                assert tuple(cpu.reg_read(r) for r in R[:3])==(SIDE,OUT,INPUT)
                assert cpu.reg_read(arm.UC_ARM_REG_LR)==SITE+5
            if pc in (U8,U16,U32,S32,S16) and not (pc==S16 and cpu.reg_read(arm.UC_ARM_REG_LR)==0x63d44119):
                typed.append((pc,cpu.reg_read(R[1])))
            if pc==NESTED:
                nested_calls.append(cpu.reg_read(arm.UC_ARM_REG_LR))
            if pc==GAIN:
                gain_calls.append(tuple(cpu.reg_read(r) for r in R[:4]))
            if pc==ZERO:
                zero_calls.append(tuple(cpu.reg_read(r) for r in R[:4]))

        def write(_,kind,addr,width,value,__):
            if SP-512<=addr<addr+width<=SP:
                return
            assert DEST<=addr<addr+width<=DEST+4096
            events.append((addr,width,value%(2**(8*width))))
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)

    digest,counts=sha256(),Counter()
    for mode,band,axis,key,zgate,rgate,sgate,state in cases():
        bank_a=bytearray((31*i+11*(i>>8)+17*state)%256 for i in range(0x14b4))
        bank_b=bytearray((17*i+9*(i>>8)+7*state)%256 for i in range(0x2e80))
        x,y=((3,7),(65535,65535),(730,890))[(band+key)%3]
        corner,other=(123,789) if key%2 else (789,123)
        bank_a[0x14b2]=state
        bank_a[0x14a2]=(16,255,1)[key%3]
        bank_a[0x10bc],bank_a[0x10bd],bank_a[0x10be]=sgate,band*31,rgate
        pack_into('<4H',bank_a,0xd10,*axis)
        pack_into('<4i',bank_a,0xf10,-2**31,2**31-1,-77,490)
        knots=(0,3,5,11,17,35,90,123,800,4120,65535)
        if state:
            knots=knots[::-1]
        kbytes=pack('<11H',*knots)
        pack_into('<4H',bank_b,0xaf0,*axis)
        pack_into('<4i',bank_b,0x20a0+16*band,-2**31,2**31-1,-77,490)
        pack_into('<4I',bank_b,0x1f50+16*band,100,2**32-1,200,600)
        pack_into('<4H',bank_b,0x1fa0+8*band,25,65535,69,250)
        bank_b[0xf81],bank_b[0x16bc],bank_b[0x16ba]=zgate,rgate,sgate
        pack_into('<2H',bank_b,0xad2,128,30000)
        for i,j in product(range(2),repeat=2):
            pack_into('<4h',bank_b,0x2270+8*band+80*i+40*j,-32768,32767,13+17*i,-89-21*j)
        ratio_rows=((10,101,150,300),(10,10,10,65535),(10,11,0,65535),
                    (10,101,150,150),(11,10,150,300),(10,101,151,150))
        ratio=ratio_rows[(axis[0]+band+mode+key)%len(ratio_rows)]
        for off,value in zip((0x2de0,0x2e08,0x2e30,0x2e58),ratio,strict=True):
            pack_into('<4H',bank_b,off+8*band,*((value,)*4))
        request=bytearray(b'\x11'*4096)
        pack_into('<HH',request,0x100+0xc,x,y)
        pack_into('<I',request,0x100+0x44,mode)
        request[0x100+0x5c]=band
        pack_into('<3H',request,0x100+0x5e,key,corner,other)
        pack_into('<I',request,0x100+0x64,band)
        if mode<=2:
            expected,calls,zargs,result=first_modes(bank_b,bank_a,axis,key,band,(x,y))
        else:
            expected,calls,zargs,result=nested_modes(bank_a,axis,knots,key,band,corner,other,(x,y),mode)
        desired_lr=(0x63977c0d if mode in (3,4,5) else 0x63977c33 if mode==6 else 0x63977c19)
        out=bytearray(b'\x93'*4096)
        for address,contents in ((STACK,MARKER),(DEST,out),(REQ,request),(BANK_A,bank_a),
                                 (BANK_B,bank_b),(KNOT+0x3a,kbytes)):
            vm.mem_write(address,bytes(contents))
        regs=[0x71861400+n for n in range(13)]
        regs[4],regs[5]=SIDE-0x7c,INPUT
        for reg,value in zip(R,regs,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
        vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,0x21500001)
        vm.reg_write(arm.UC_ARM_REG_D8,0x4749454e40454143)
        vm.reg_write(arm.UC_ARM_REG_D9,0x555044ffd21614af)
        for seq in (events,typed,zero_calls,nested_calls,gain_calls):
            seq.clear()
        last=None
        vm.emu_start(START|1,STOP,count=21000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP, (
            mode,band,axis,key,zgate,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        assert [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
        assert vm.reg_read(arm.UC_ARM_REG_D8)==0x4749454e40454143
        assert vm.reg_read(arm.UC_ARM_REG_D9)==0x555044ffd21614af
        assert vm.reg_read(R[0])==result,(mode,band,axis,key,zgate,vm.reg_read(R[0]),result)
        for addr,width,val in expected:
            out[addr-DEST:addr-DEST+width]=val.to_bytes(width,'little')
        actual=vm.mem_read(DEST,4096)
        assert actual==out,(mode,band,axis,key,zgate,[(hex(DEST+i),a,b) for i,(a,b) in enumerate(zip(actual,out)) if a!=b][:30])
        assert vm.mem_read(REQ,4096)==request and vm.mem_read(KNOT+0x3a,len(kbytes))==kbytes
        assert vm.mem_read(BANK_A,len(bank_a))==bank_a and vm.mem_read(BANK_B,len(bank_b))==bank_b
        assert vm.mem_read(STACK,SP-STACK-512)==MARKER[:SP-STACK-512]
        assert vm.mem_read(SP,2048)==MARKER[2048:]
        if observe:
            assert events==expected,(mode,band,axis,key,zgate,events,expected)
            assert typed==calls,(mode,band,axis,key,zgate,typed,calls)
            assert zero_calls==zargs
            assert nested_calls==([desired_lr] if mode>2 else [])
            assert gain_calls==([(SIDE,OUT,SIDE+0x1c,SIDE+0x18)] if mode==6 or (mode==7 and state==0) else [])
        counts[f'mode_{mode}']+=1
        counts['native_returns']+=1
        counts['ordered_stores']+=len(expected)
        counts[f'band_{"first" if mode<=2 else "nested"}_{band}']+=1
        if mode<=2:
            counts[f'zero_gate_{zgate}']+=1
            counts[f'ratio_gate_{rgate}']+=1
            counts[f'sqrt_gate_{sgate}']+=1
            counts['zero_insertion_calls']+=len(zargs)
            counts[f'threshold_equal_{int(key in (128,30000))}']+=1
            if rgate==0:
                value=next(v for a,w,v in expected if a==SIDE+0xa)
                counts[f'ratio_{"zero" if value==0 else "at_cap" if value==2047 else "interior"}']+=1
                if ratio[0]==ratio[1]:
                    counts['ratio_first_pair_equal']+=1
                if ratio[2]==ratio[3]:
                    counts['ratio_second_pair_equal']+=1
        if mode>=6:
            counts[f'gain_{"applied" if mode==6 or state==0 else "bypassed"}']+=1
        digest.update(repr((mode,band,axis,key,zgate,rgate,sgate,state,bytes(out),result)).encode())
    return dict(counts=counts,sha256=digest.hexdigest()),seen,edges


def setup(image,index):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    word=lambda a: unpack('<I',image[a-BASE:a-BASE+4])[0]
    got=0x6397776e+word(0x63977c5c)
    assert got==0x645a21e4
    for literal,slot,target in ((0x63977c60,0x645a6b04,BANK_B),(0x63977c64,0x645a8eb8,BANK_A)):
        assert got+word(literal)==slot and word(slot)==target
    jump=unpack('<7H',image[0x63977778-BASE:0x63977786-BASE])
    assert tuple(0x63977778+2*i for i in jump)==(
        0x63977786,0x63977786,0x63977c02,0x63977c02,0x63977c02,0x63977c28,0x63977c0e)
    uri=Path(index).resolve().as_uri()+'?mode=ro'
    with sqlite3.connect(uri,uri=True) as db:
        assert db.execute('select va,size,region,origins from function where va=?',
                          (OWNER,)).fetchall()==[(OWNER,1308,'code','prologue')]
        for pc,owner,target in ((SITE,OUTER,OWNER),(0x6397779e,OWNER,BRACKET),
                                (0x63977952,OWNER,ZERO),(0x63977974,OWNER,S16),
                                (0x63977a8a,OWNER,RATIO),(0x63977ad0,OWNER,SQRT),
                                (0x63977c08,OWNER,NESTED),(0x63977c14,OWNER,NESTED),
                                (0x63977c2e,OWNER,NESTED),(0x63977c46,OWNER,GAIN)):
            assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=?',
                              (pc,)).fetchall()==[(owner,target,'bl')]
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    instructions=[]
    for lo,hi in ORDINARY:
        decoded=tuple(decoder.disasm(image[lo-BASE:hi-BASE],lo))
        assert sum(op.size for op in decoded)==hi-lo
        instructions.extend(decoded)
    return logical,instructions


def main(image_path,index_path):
    image=Path(image_path).read_bytes()
    logical,ordinary=setup(image,index_path)
    observed,visits,edges=execute(image,True)
    control,no_visits,no_edges=execute(image,False)
    assert observed==control and not no_visits and not no_edges
    assert {op.address for op in ordinary}==visits
    branches={}
    for op in ordinary:
        if op.mnemonic in {'bhi.w','bne','beq','cbz','cbnz'}:
            options=(int(op.op_str.split('#')[-1],16),op.address+op.size)
            actual=[to for to in options if (op.address,to) in edges]
            assert actual==([options[1]] if op.address==0x63977770 else list(options)),hex(op.address)
            branches[hex(op.address)]=list(map(hex,actual))
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,observed=observed,hook_free=control,
                          body_starts=len(ordinary),visited_starts=len(visits),
                          branches=branches),indent=2,sort_keys=True))


if __name__=='__main__':
    main(*sys.argv[1:])
```

## nested_oracle.py

```python
"""E2558 numerical oracle for the nested owner, using E2559 caller addresses."""
from bisect import bisect_left,bisect_right
from math import sqrt
from struct import pack,unpack
INIT,BRACKET,U8,U16,U32,S32=0x63d40d10,0x63d40d20,0x639488e8,0x63948988,0x63976044,0x6397724c
BANK=0x64336658
SIDE,OUT=0x21103100,0x21103140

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
```
