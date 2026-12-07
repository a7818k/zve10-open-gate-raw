# E2550 — Signed autofocus frame containment, scale, placement and square sizing

Four exact S9R rows in the stock ILCE-6400 v2.00 `Camera::FC::FrameBase<short>` class qualify for SPEC_READY on the verified numerical contracts. The original RTTI is `N6Camera2FC9FrameBaseIsEE`. The stock pointer at `0x645a72e8` resolves the class table at `0x644fa4e0`. The two non-prologue starts execute their original instruction prefixes.

| Fixed key | Index bytes | Native entry | Verified original witness | Cases per extract and mode | Grade transition |
| --- | ---: | --- | --- | ---: | --- |
| `0x63cd183a` | 48 | `0x63cd1832` | Table +0x0c and BL `0x63d9ecde` in `0x63d9ecc2` | 3,636 | UNMAPPED → SPEC_READY |
| `0x63cd1906` | 124 | `0x63cd1906` | Table +0x20 | 980 | DECOMPILED → SPEC_READY |
| `0x63cd1b98` | 172 | `0x63cd1b98` | Table +0x2c | 288 | DECOMPILED → SPEC_READY |
| `0x63cd1cf6` | 50 | `0x63cd1cf2` | Table +0x30 | 686 | UNMAPPED → SPEC_READY |

## Frame and point contracts

The frame has a stock vptr followed by s16 origins at +4 and +6 and u16 extents at +8 and +0x0a. Point and percentage records use signed halfwords at +4 and +6. The four methods use aligned and disjoint fixture records.

- `0x63cd183a` returns one when the supplied signed point is inside both closed intervals `[x,x+w]` and `[y,y+h]`. The limits use widened arithmetic. A zero extent permits an exact-coordinate hit. There are no frame or point writes. The direct class-slot replay covers signed origins and far limits above 32767. The original caller window at `0x63d9ecc8..0x63d9ece2` executes stock constructor `0x63763be0` to build its zero-origin frame, passes that frame and the prepared point to the BL, and returns to the real continuation. The two routes give 450 and 242 hits, respectively. The caller's later decisions remain beyond the stop.
- `0x63cd1906` multiplies each u16 extent by its s16 percentage, divides by 100 toward zero in original signed divider code, and stores the quotient modulo 65536. The original class slot +0x18 produces the former center as `signed16(origin + floor(extent/2))`. The output origin is `max(0, former_center − floor(new_extent/2))`. The stock method writes width and height followed by x and y. Mixed signed percentages, zero, extreme scaling, signed center wrap, and extent narrowing are covered. The new origin and extent fields are the numerical outputs. r0 holds the original stack temporary address on return.
- `0x63cd1b98` moves the existing frame around the supplied s16 point with positive canvas bounds. For each axis, start with `start = center − floor(extent/2)`. Set the first origin to `max(0,start)` and the extent to the low halfword of `extent + min(0,start)`. If `signed16(origin)+extent > bound`, replace the origin with the low halfword of `bound−extent`. Retest the widened sum with the reloaded signed origin. If it still exceeds the bound, replace the extent with the low halfword of `bound−unsigned_origin`. This yields the original near-edge shortening and far-edge translation for ordinary overlapping canvas fixtures. Crafted edge vectors exercise the subsequent extent writes and reveal raw wrap behavior for fully out-of-canvas points or oversized extents. They establish the stored representation independently of a camera producer. The private pointer left in r0 depends on the y-axis near-edge selection.
- `0x63cd1cf6` squares the frame with side `max(min(width,height), low16(request))`. Both sides store as u16. An already-square frame with a strictly smaller request returns before either store. Equal requests follow the storing route. The origins and type word remain intact. The verifier covers zero, odd, high-bit and full-width dimensions, including halfword requests with high register bits set. The residual r0 is the frame pointer on the bypass or the pointer selected by the native min/max helpers on a storing route.

## Execution and observer control

Each stock extraction produces 5,590 complete returns per mode. Both mode digests and both extraction receipts match. The code observer confirms every one of the 153 local native body instruction sites and the ordered operands of each executed frame halfword store. Both profiles verify the numerical results, r0 and the real stop PC, SP and r4–r11, the full data page, and canaries outside the used stack area. The longest path takes 344 instructions against a 384-instruction bound. Only stock code and original nested callees execute. A fresh VM per row and route runs the control with zero hooks.

A Unicorn 2.1.4 observer check found that installing even an empty memory-write hook changes the placement output on one negative-extreme vector. The initial local oracle disagreed with that profile. A fresh four-way control shows that code-only and zero-hook profiles both produce final frame-field bytes `7f822a0101802d00`. The memory-only and combined profiles both instead produce `00002a0180022d00`. The admitted observer records the address and low halfword of the stock register operands at each executed store PC through a code hook. The final complete memory checks establish the effects. The isolated observer receipt is included separately and does not contribute to any grade.

## Exact identity and prior credit

The [E2450](2450-avcam-makernote-parent-field-windows.md) logical index check and original image digests bind the fixed 58,144-row inventory. The audited candidate bodies and index spans are uniquely located in the original image, with exact prologue placement, S9R attribution and stock slot words. Three rows rely on the packaged class slots as entry witnesses. The containment row also has its original indexed direct BL. The original image starts two methods 8 and 4 bytes before their fixed prologues, respectively. The fixed intervals at scaling and square sizing extend into material after the verified return.

The even/odd aliases, decimal equivalents and row/body hashes were searched at `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and `5163c7d866ef36ed87cefd73ac6186f68d0644e5`. They carry no owning structured grades. [E1831](1831-avcam-signed-frame-membership-sizing-and-placement.md) explicitly grades the scale and placement rows DECOMPILED. It explicitly excludes the signed containment support leaf and lists the square entry as a native vtable pointer only. A structured reference to the signed containment entry belongs to a separate caller. [E1826](1826-avcam-frame-containment-distance-and-placement.md) uses the signed placement address as an exclusive bound for a different routine. The original constructor and helper calls exercised here remain separate grade identities.

The numerical records and caller fields are fixtures. The live frame producer, camera selection policy and physical operation remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in signed_frame frame_observer; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `signed_frame.py` | `3199d2ba894efd0255904cb643173f4bdab5c14a07a7cd5e0ad8cbf400b831a0` |
| `frame_observer.py` | `f8e342e6361fa36a03e6dcc17c5be4c5335f73fafeac57af1a4775686ff34e4d` |

## signed_frame.py

```python
"""Verify stock signed-frame construction, membership, scaling and sizing."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index
from tools.research import avcam_shards as shards

BASE = 0x635c6000
DATA = 0x11000000
STACK = 0x12000000
SP = STACK+0x800
RET = 0x13000000
FRAME = DATA+0x100
AUX = DATA+0x200
OUT = DATA+0x300
VT = 0x644fa4e0
SLOT = 0x645a72e8
REG = [getattr(a,f"UC_ARM_REG_R{i}") for i in range(13)]
INSIDE = 0x63cd183a
SCALE = 0x63cd1906
PLACE = 0x63cd1b98
SQUARE = 0x63cd1cf6
ROWS = {
    INSIDE: (0x63cd1832, 48, 0x63cd186a, 0x0c),
    SCALE: (0x63cd1906, 124, 0x63cd1978, 0x20),
    PLACE: (0x63cd1b98, 172, 0x63cd1c44, 0x2c),
    SQUARE: (0x63cd1cf2, 50, 0x63cd1d24, 0x30),
}
DEPS = {
    INSIDE: (),
    SCALE: ((0x635d9da0,0x635da022),(0x63763c8c,0x63763ca0),
            (0x63763c20,0x63763c2e),(0x63cd1890,0x63cd18a6)),
    PLACE: ((0x63cd1b8c,0x63cd1b98),),
    SQUARE: ((0x63cd1ce6,0x63cd1cf2),(0x63cd1adc,0x63cd1ae8)),
}
# Candidate-body halfword stores only. Code tracing sees executed IT instructions.
STORE_INSTRUCTIONS = {
    0x63cd1922:(0,4,8), 0x63cd192c:(0,4,10), 0x63cd195c:(3,4,4),
    0x63cd1970:(3,4,6), 0x63cd1bdc:(3,4,4), 0x63cd1bf0:(8,4,8),
    0x63cd1bfc:(7,4,10), 0x63cd1c02:(1,4,6), 0x63cd1c0c:(3,4,4),
    0x63cd1c1c:(1,4,6), 0x63cd1c2e:(5,4,8), 0x63cd1c3c:(6,4,10),
    0x63cd1d1e:(3,4,8), 0x63cd1d20:(3,4,10),
}
CALLER_START, CALL, CALLER_STOP, CALLER_OWNER = 0x63d9ecc8, 0x63d9ecde, 0x63d9ece2, 0x63d9ecc2
AXES = ((0,0),(0,1),(-7,13),(-32768,65535),(32760,16),(32767,1),(-32768,32768))
SCALES = (-32768,-101,-100,-1,0,1,25,100,201,32767)
PLACE_AXES = ((320,45,640),(-1,15,640),(639,31,640),(0,0,640),(700,80,640),
              (-32768,1,640),(32767,65535,640),(0,65535,640),(8,31,10),
              (32760,21,32767),(-32768,0,1),(0,65535,1))
SQUARE_EXTENTS = (0,1,3,640,32767,32768,65535)


def stock(image,address,size):
    assert BASE<=address and address+size<=BASE+len(image)
    return image[address-BASE:address-BASE+size]


def signed16(x):
    return ((x+32768)&65535)-32768


def trunc(value,divisor):
    return value//divisor if value>=0 else -((-value)//divisor)


def coordinates(origin,extent):
    return sorted({v for v in (origin-1,origin,origin+extent//2,origin+extent,origin+extent+1,32767,-32768)
                   if -32768<=v<=32767})


def cases(key,caller):
    if key==INSIDE:
        axes = [(0,n) for n in (0,1,640,32768,65535)] if caller else AXES
        for (x,w),(y,h) in product(axes,repeat=2):
            for px,py in product(coordinates(x,w),coordinates(y,h)):
                yield (x,y,w,h),(px,py)
    elif key==SCALE:
        for i,j in product(range(len(AXES)),repeat=2):
            x,w = AXES[i]
            y,h = AXES[j]
            for sx,sy in zip(SCALES,SCALES[::-1]):
                yield (x,y,w,h),(sx,sy)
    elif key==PLACE:
        for (cx,w,bw),(cy,h,bh) in product(PLACE_AXES,repeat=2):
            yield (-27,37,w,h),(cx,cy,bw,bh)
    else:
        for w,h,target in product(SQUARE_EXTENTS,repeat=3):
            yield (-32768,32767,w,h),(target,)


def place_axis(center,extent,bound):
    start = center-extent//2
    new_origin = max(0,start)
    new_extent = (extent+min(0,start))&65535
    shifted = signed16(new_origin)+new_extent>bound
    if shifted:
        new_origin = (bound-new_extent)&65535
    clipped = signed16(new_origin)+new_extent>bound
    if clipped:
        new_extent = (bound-new_origin)&65535
    return new_origin,new_extent,start<0,shifted,clipped


def fixture(key,caller,row,seed):
    frame,inputs=row
    x,y,w,h=frame
    registers = [0x70190100+i for i in range(13)]
    data = bytearray([seed])*4096
    stack = bytearray([seed^255])*4096
    pack_into("<IhhHH",data,FRAME-DATA,VT,*frame)
    expected_data = data.copy()
    stores = []
    r4_after=registers[4:12]
    r0_expected = None
    if key==INSIDE:
        px,py=inputs
        pack_into("<Ihh",data,AUX-DATA,0x11112222,px,py)
        expected_data=data.copy()
        registers[:2]=[FRAME,AUX]
        if caller:
            registers[:3]=[AUX,OUT,h]
            pack_into("<H",data,OUT-DATA,w)
            expected_data=data.copy()
            r4_after[1:3]=[AUX,OUT]
        r0_expected = int(x<=px<=x+w and y<=py<=y+h)
    elif key==SCALE:
        sx,sy=inputs
        pack_into("<Ihh",data,AUX-DATA,0x1234,sx,sy)
        pack_into("<I",data,OUT-DATA,VT)
        expected_data=data.copy()
        registers[:3]=[FRAME,AUX,OUT]
        nw,nh=(trunc(v*s,100)&65535 for v,s in zip((w,h),(sx,sy)))
        nx,ny=(max(0,signed16(origin+extent//2)-size//2)
               for origin,extent,size in zip((x,y),(w,h),(nw,nh)))
        stores=[(OUT+8,nw),(OUT+10,nh),(OUT+4,nx),(OUT+6,ny)]
        r0_expected=SP-24
    elif key==PLACE:
        cx,cy,bw,bh=inputs
        pack_into("<Ihh",data,AUX-DATA,0x1234,cx,cy)
        expected_data=data.copy()
        registers[:4]=[FRAME,AUX,bw,bh]
        nx,nw,xneg,xshift,xclip=place_axis(cx,w,bw)
        ny,nh,yneg,yshift,yclip=place_axis(cy,h,bh)
        stores=[(FRAME+4,max(0,cx-w//2))]
        if xneg:
            stores.append((FRAME+8,(w+cx-w//2)&65535))
        if yneg:
            stores.append((FRAME+10,(h+cy-h//2)&65535))
        stores.append((FRAME+6,max(0,cy-h//2)))
        for take,address,value in ((xshift,FRAME+4,nx),(yshift,FRAME+6,ny),
                                   (xclip,FRAME+8,nw),(yclip,FRAME+10,nh)):
            if take:
                stores.append((address,value))
        r0_expected=SP-64+(8 if yneg else 16)
    else:
        target,=inputs
        registers[:2]=[FRAME,0xa5110000|target]
        side=max(min(w,h),target)
        if w==h and target<w:
            r0_expected=FRAME
        else:
            stores=[(FRAME+8,side),(FRAME+10,side)]
            r0_expected=SP-10 if target>min(w,h) else FRAME+(8 if w<=h else 10)
    for address,value in stores:
        pack_into("<H",expected_data,address-DATA,value)
    return registers,r4_after,data,stack,expected_data,r0_expected,stores


def replay(image,key,caller,observe):
    entry,_,end,slot=ROWS[key]
    spans=[(entry,end),*DEPS[key]]
    start,stop=entry,RET
    if caller:
        start,stop=CALLER_START,CALLER_STOP
        spans.extend(((start,stop),(0x63763be0,0x63763bfe)))
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    im_size=(len(image)+4095)&~4095
    vm.mem_map(BASE,im_size,u.UC_PROT_READ)
    vm.mem_write(BASE,image)
    for page in {p for lo,hi in spans for p in range(lo&~4095,(hi+4095)&~4095,4096)}:
        vm.mem_protect(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for p in (DATA,STACK):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    assert unpack_from("<I",vm.mem_read(VT+slot,4))[0]==entry|1
    trace,writes=[],[]
    if observe:
        def code(vm,pc,width,_):
            assert any(lo<=pc and pc+width<=hi for lo,hi in spans),hex(pc)
            trace.append(pc)
            if pc in STORE_INSTRUCTIONS:
                val_reg,base_reg,offset=STORE_INSTRUCTIONS[pc]
                writes.append((vm.reg_read(REG[base_reg])+offset,vm.reg_read(REG[val_reg])&65535))
        vm.hook_add(u.UC_HOOK_CODE,code)
    digest=sha256()
    histogram=Counter()
    visited=set()
    longest=0
    for row,seed in product(cases(key,caller),(0x16,0xe3)):
        trace.clear()
        writes.clear()
        regs,saved,data,stack,expected,r0,stores=fixture(key,caller,row,seed)
        vm.mem_write(DATA,bytes(data))
        vm.mem_write(STACK,bytes(stack))
        vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,RET|1)
        for reg,value in zip(REG,regs):
            vm.reg_write(reg,value)
        vm.emu_start(start|1,stop,count=384)
        assert vm.reg_read(a.UC_ARM_REG_PC)==stop and vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert vm.reg_read(REG[0])==r0,(hex(key),caller,row,hex(vm.reg_read(REG[0])),hex(r0))
        assert [vm.reg_read(reg) for reg in REG[4:12]]==saved,(hex(key),caller,row)
        got=vm.mem_read(DATA,4096)
        assert got==expected,(hex(key),caller,row,writes,stores,[(hex(i),b,c) for i,(b,c) in enumerate(zip(got,expected)) if b!=c])
        assert vm.mem_read(STACK,0x780)==stack[:0x780]
        after=0x820 if caller else 0x800
        assert vm.mem_read(STACK+after,4096-after)==stack[after:]
        if caller:
            assert vm.mem_read(SP+0x10,12)==pack_frame(row[0])
            assert vm.reg_read(a.UC_ARM_REG_LR)==CALLER_STOP|1
        if observe:
            assert trace.count(entry)==1
            assert writes==stores,(hex(key),row,writes,stores)
            visited.update(trace)
            longest=max(longest,len(trace))
        digest.update(got)
        digest.update(r0.to_bytes(4,"little"))
        histogram[str(r0) if key==INSIDE else str(len(stores))]+=1
    return {"cases":sum(histogram.values()),"histogram":dict(histogram),"digest":digest.hexdigest(),
            "observed_max":longest,"observed_pcs":list(map(hex,sorted(visited)))}


def pack_frame(frame):
    expected = bytearray(12)
    pack_into("<IhhHH",expected,0,VT,*frame)
    return expected


def audit(image,index):
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    rows={}
    with shards._connect(Path(index)) as connection:
        signals=shards._signals(connection)
    domains=shards._propagate(shards._own_domains(signals),signals)
    word=lambda addr:unpack_from("<I",stock(image,addr,4))[0]
    assert word(SLOT)+8==VT and word(VT-8)==0
    name=b"N6Camera2FC9FrameBaseIsEE\0"
    assert stock(image,word(word(VT-4)+4),len(name))==name
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for key,(entry,size,end,slot) in ROWS.items():
            assert word(VT+slot)==entry|1
            assert db.execute("select * from function where va between ? and ?",(entry,key|1)).fetchall()==[(key,size,"code","prologue")]
            assert domains.get(key,"9R")=="9R"
            inbound=db.execute("select site_va,caller_va,callee_va,kind from call_edge where callee_va between ? and ? order by 1",(entry,key|1)).fetchall()
            assert all(target==entry and kind=="bl" for _,_,target,kind in inbound)
            if key==INSIDE:
                assert (CALL,CALLER_OWNER,entry,"bl") in inbound
                bl,=md.disasm(stock(image,CALL,4),CALL)
                assert (bl.mnemonic,bl.op_str)==("bl",f"#{entry:#x}")
            row=stock(image,key,size)
            body=stock(image,entry,end-entry)
            assert image.count(row)==image.count(body)==1
            rows[hex(key)]={"entry":hex(entry),"index_size":size,"shard":"9R","slot":hex(VT+slot),
                            "row_sha256":sha256(row).hexdigest(),"body_sha256":sha256(body).hexdigest(),
                            "inbound":[[hex(site),hex(owner)] for site,owner,_,_ in inbound],
                            "body_pcs":[hex(i.address) for i in md.disasm(body,entry)]}
    return rows


def main(image_arg,index):
    image=Path(image_arg).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    rows=audit(image,index)
    report={"image":IMAGE_SHA256,"index":logical,"rows":rows,"windows":{}}
    for key in ROWS:
        covered=set()
        for caller in ((False,True) if key==INSIDE else (False,)):
            obs,ctl=(replay(image,key,caller,hooks) for hooks in (True,False))
            assert all(obs[field]==ctl[field] for field in ("cases","histogram","digest"))
            covered.update(obs["observed_pcs"])
            report["windows"][f"{key:#x}-{'caller' if caller else 'class'}"]={"observed":obs,"hook_free":ctl}
        row=rows[hex(key)]
        row["unvisited_pcs"]=sorted(set(row["body_pcs"])-covered)
        assert not row["unvisited_pcs"], (hex(key),row["unvisited_pcs"])
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions for the replay checks")
    main(*sys.argv[1:])
```

## frame_observer.py

```python
"""Reproduce the Unicorn memory-hook side effect on stock signed placement."""
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as a
import signed_frame as v

image = Path(sys.argv[1]).read_bytes()
assert v.sha256(image).hexdigest() == v.IMAGE_SHA256
fixture = ((-27,37,1,45),(-32768,320,640,640))
regs,_,data,stack,*_ = v.fixture(v.PLACE,False,fixture,0x16)
results = {}
for code, memory in ((False,False),(True,False),(False,True),(True,True)):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    text = 0x63cd1000
    for page,contents in ((text,v.stock(image,text,4096)),(v.DATA,data),
                          (v.STACK,stack),(v.RET,bytes(4096))):
        vm.mem_map(page,4096)
        vm.mem_write(page,bytes(contents))
    vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
    vm.reg_write(a.UC_ARM_REG_SP,v.SP)
    vm.reg_write(a.UC_ARM_REG_LR,v.RET|1)
    for reg,value in zip(v.REG,regs):
        vm.reg_write(reg,value)
    if code:
        vm.hook_add(u.UC_HOOK_CODE,lambda *_:None)
    if memory:
        vm.hook_add(u.UC_HOOK_MEM_WRITE,lambda *_:None)
    vm.emu_start(v.PLACE|1,v.RET,count=384)
    assert vm.reg_read(a.UC_ARM_REG_PC)==v.RET
    values = bytes(vm.mem_read(v.FRAME+4,8)).hex()
    assert values == ("00002a0180022d00" if memory else "7f822a0101802d00")
    results[f"code={code},memory_write={memory}"]=values
print(json.dumps({"unicorn":u.__version__,"fixture":fixture,"output_frame_fields":results},indent=2))
```
