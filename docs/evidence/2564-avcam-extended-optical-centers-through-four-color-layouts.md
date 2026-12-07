# E2564 — Three- and four-output shading coordinates through the original writers

The two exact [E2306](2306-avcam-yc-shading-center-three-and-four-output-paths.md) S9R owners support **DECOMPILED → SPEC_READY** for the measured normal, nonreporting local optical-coordinate contracts. Both take their inputs from their genuine [E2305](2305-avcam-yc-shading-center-bank-layouts.md) writers and return through the original call sites. The verifier checks the actual nested corrections, all local output stores and the writer's consumption of the results.

| Fixed key | Index bytes | Native writer | Original BL sites | Pre-consumption checkpoint | Nonreporting instruction coverage |
| --- | ---: | --- | --- | --- | --- |
| `0x63989f8c` | 594 | `0x6398b17c` | `0x6398b1d4`, `0x6398b1ea`, `0x6398b200`, `0x6398b216` | `0x6398b21a` | 106/106 |
| `0x6398bf38` | 356 | `0x6398c1a0` | `0x6398c1cc`, `0x6398c1ea`, `0x6398c208`, `0x6398c226` | `0x6398c22a` | 109/109 |

## Original coordinate calculation

Source +4 nonzero selects the CamHead three-output path. Source +5 nonzero selects the Leo four-output path. The four ordinary color calls use column selector pairs `i, i+4` with `i=0…3`. CamHead puts the three output pointers in r0–r2, the first selector in r3 and the second selector and source pointer on the stack. Leo puts all four output pointers in r0–r3 and both selectors and the source pointer on the stack. The verifier checks all the original argument locations and BL links.

Both owners run the original parent gate with mask 1. Its ordinary active route requires calibration bit 0, source word +0x64 neither 2 nor 3, and source context +0x7c one of 0, 1, 2, 4 and 5. Context 3 disables the parent interpolation. The fallback route also occurs when calibration bit 0 is clear or +0x64 blocks it. For each axis on the active path, the projection is:

```text
projection = trunc(signed32((interpolant − unsigned_anchor) × numerator) / denominator)
```

CamHead uses two byte ratios at +0xde/+0xdd and +0xe0/+0xdf, with calibration anchors at +0x23c/+0x23e. Leo uses halfword ratios at +0x48/+0x4a and +0x4c/+0x4e, with anchors at +0x238/+0x23a. The original interpolates both columns before testing the denominators. A zero denominator on either axis skips both divides and makes all three provisional coordinates equal to the respective cap, 8,191 for CamHead and 16,383 for Leo.

CamHead's fallback horizontals are source word +0x2c and `source[+0x40] − source[+0x2c]`. The active positive-denominator path adds the same horizontal projection to both. Its vertical starts at source +0x30 and gains the vertical projection on the active positive-denominator path. Leo's fallback horizontals are independent source words +0x54 and +0x58. Its active positive-denominator path uses `source[+0x50] + horizontal_projection` for both. The vertical starts at +0x5c and gains the vertical projection on that active route.

The original [E2300](2300-avcam-yc-shading-center-record-layouts.md) child returns two signed corrections. Mode zero and either zero denominator clear both corrections. Otherwise its gate with mask 0x10 selects the original signed interpolation of columns 36 and 37 or the signed calibration defaults. It divides the respective signed low-product word by each denominator toward zero. Control +4 bit 3 and exact source context 1 can substitute the unsigned halfwords at control +6/+8. The next signed scaling uses source +0x11c/+0x11a in mode 1 or +0x11e/+0x120 in mode 2, narrowing the product to its signed low word before division toward zero by 1,024. The horizontal correction is added to both horizontal coordinates and the vertical correction to the vertical coordinate. The observer checks actual correction words at the caller's native continuation. E2564 leaves the nested helper grades unchanged.

## Extended output and diagnostics

Both-zero or both-nonzero orientation flags are admitted. Neither extended owner mirrors the result, including when both flags are nonzero and unequal as byte values. CamHead accepts the normal path when the unpacked right endpoint is at least the origin by unsigned comparison and the corrected second horizontal is nonnegative. It clips negative first-horizontal and vertical results to zero, caps all coordinates at 8,191 and writes first horizontal, second horizontal, then vertical. The first-horizontal zero floor is an ordinary branch in this variant.

Leo's nonnegative first horizontal must fit its ordinary guard and is capped at 16,383. Its vertical clips to 0…16,383. The second horizontal also clips to that range, with an additional excess result. If the second horizontal is negative, the excess is `floor((-second)/4)`. It stays zero for −1 through −3 and reaches 4,095 at −16,380 through −16,383. The next negative unit, −16,384, has excess 4,096 and reaches the diagnostic path. A nonnegative second horizontal writes excess zero. The stock store order is first horizontal, vertical, second horizontal, then excess.

The CamHead writer uses offsets `2i, 8+2i, 0x10+2i`. The Leo writer uses `0x18+2i, 0x20+2i, 0x28+2i` and sends excess for color 1 to +0x32. Colors 0, 2 and 3 share the original scratch halfword, observed at entry SP−26. After all four calls, Leo clears +0x30 and +0x34 and preserves +0x32. The original writer's raw bit-3 override with context 1 replaces only the first two banks. The oracle checks the whole destination page at the real consumption checkpoint and at return, and checks the retained scratch halfword. This distinguishes both the ordered output stores and the bank replacement.

The stock grid, calibration and source numerics are private fixtures. The corpus uses both interpolation rounding modes, both depth routes, unequal signed correction samples, present and absent banks, and raw replacement of coordinate-column samples. Native raw bit-5 replacement can also replace a null coordinate bank's zero sample. Both high-width and zero ratios are tested independently of the fallback, zero-denominator and active branches. The fixture instruction checks establish the original divider operand sequence before applying the independent projection and correction oracle.

E2306's report-boundary evidence identifies the cases outside the accepted contract. Exactly one asserted orientation flag reaches a reporter. CamHead's inverted raw endpoint or negative corrected second horizontal enters the geometry-report sequence. Leo's negative first horizontal or excess above 4,095 enters its report branches. Unsupported active gate contexts and correction modes outside 0–2 can report in the stock callees. The verifier leaves these reporting continuations unexecuted and audits their body addresses separately. It rejects 48 generated CamHead geometries and 36 generated Leo geometries at the oracle domain check before execution. E2306's diagnostic repairs, alternate pointer aliasing, calibrated sensor provenance and physical optical effects are outside the verified contract.

## Coverage and identities

Per extraction and profile, the packet reproduces **1,282 CamHead and 1,438 Leo writer returns**, or 10,880 target returns. The respective corpora include 224 and 284 active parent ratio cases, 108 active zero-denominator cases each, and 718 and 883 nonzero child corrections. CamHead hits the ordinary negative first-horizontal floor in 123 lanes. Leo hits subquarter negative excess in 744 lanes and excess exactly 4,095 in 1,160 lanes. All ordinary instruction sites are reached. The excluded diagnostic blocks contain 43 CamHead and 18 Leo instruction sites.

The continuous code-observed run checks all ordered target stores and the exact native argument and correction sequence. A fresh VM performs an uninterrupted run with zero hooks. An additional fresh zero-hook VM runs to the consumption checkpoint, checks both intermediate output and Leo's scratch, then resumes the original writer through return. Every profile verifies the final destination and private input pages, SP and r4–r11, stack canaries and exact return. Their digests agree. The longest observed writer takes 14,355 instructions against the 18,000-instruction bound. Both independent stock extracts yield identical receipts.

The [E2450](2450-avcam-makernote-parent-field-windows.md) corrected index binds both fixed S9R prologues and the four original direct BLs into each. The native body lengths are 394 bytes for CamHead and 330 bytes for Leo. Each native span and full fixed extent occurs once in the stock image. The exact pin audit searches even/odd aliases, decimal equivalents and row/body hashes at `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and `ce54bbd2759861c8ee67e2d3f8e63e2b9913700d`, including structured ledgers, prose and archived manuals, then walks their histories. E2306 supplies the manual DECOMPILED grades. E2300 cites the owners in child-witness lists. [E2304](2304-avcam-camhead-and-leo-shading-center-publication.md) uses the CamHead address as an exclusive range end. E2305 and [E2562](2562-avcam-optical-shading-center-signed-product-width.md) identify the calls while crediting separate writers or child ratios. Neither target has a structured owning ledger row.

The first geometry oracle selected the wrong bank for the final vertical projection. The original divider arguments and the output before consumer replacement identified column i+4. The revised oracle independently computes the vertical result from that column.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in extended_centers; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `extended_centers.py` | `4fd8562153cb7a6df502c77a50c67cb64a134c6ca19854ab712035431b2eb9c6` |

## extended_centers.py

```python
"""Verify the stock CamHead and Leo extended shading coordinates in their callers."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack,pack_into
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256,verify_index
from tools.research import avcam_shards as shards

BASE=0x635c6000
CAL,OVERRIDE=0x64335c58,0x6441d848
SRC,GRID,MAP,BANK,OUT,STACK,RET=(0x22400000+4096*i for i in range(7))
SP=STACK+0x800
GATE,MIX,DIV=0x63987b90,0x6398970c,0x635d9da0
CAM,LEO=0x63989f8c,0x6398bf38
# Fixed size, native end, writer and writer end, consumption checkpoint, and clamp.
ROWS={CAM:(594,0x6398a116,0x6398b17c,0x6398b264,0x6398b21a,8191),
      LEO:(356,0x6398c082,0x6398c1a0,0x6398c2c0,0x6398c22a,16383)}
SITES={CAM:(0x6398b1d4,0x6398b1ea,0x6398b200,0x6398b216),
       LEO:(0x6398c1cc,0x6398c1ea,0x6398c208,0x6398c226)}
CHILD={CAM:(0x63989ce4,0x63989e5e,0x6398a02e),
       LEO:(0x6398bdac,0x6398bf26,0x6398bfc8)}
NORMAL_DEPS=((0x63987b90,0x63987bb6),(0x63987bc6,0x63987bde),
             (0x63987c04,0x63987c18),(0x6398970c,0x63989ba2),
             (0x63983914,0x6398392e),(0x639839a2,0x63984334),
             (0x63984340,0x63984366),(0x63984374,0x6398443c),
             (0x63d44aa4,0x63d44ae2),(0x635d9b28,0x635da022))
DIAGNOSTIC={CAM:((0x6398a048,0x6398a04e),(0x6398a050,0x6398a058),(0x6398a066,0x6398a0c4)),
            LEO:((0x6398bfe2,0x6398bfe8),(0x6398bfea,0x6398bff2),(0x6398c002,0x6398c012),
                 (0x6398c064,0x6398c072))}
STORE_REGS={
    0x6398a106:(8,6),0x6398a10a:(9,5),0x6398a10e:(4,3),
    0x6398bffa:(3,5),0x6398c012:(7,5),0x6398c01c:(3,10),0x6398c028:(2,10),
    0x6398c02e:(4,10),0x6398c03a:(3,11),0x6398c050:(3,11),0x6398c072:(9,11),
    0x6398c05e:(1,8),0x6398c078:(2,8),
}
FORBIDDEN={0x6393ff0c,0x63989e4a,0x6398bf12,0x63987bfc,0x63987c00}
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
RAW=(31,8173,5261,2049,137,721,3333,500)
FRAC=((0,0,0,0),(139,0,103,167),(256,0,128,64),(128,0,256,256))


def stock(image,address,size):
    assert BASE<=address and address+size<=BASE+len(image)
    return image[address-BASE:address-BASE+size]


def signed(x):
    return ((x+2**31)&0xffffffff)-2**31


def trunc(value,divisor):
    return (-1 if value<0 else 1)*(abs(value)//divisor)


def banks():
    # The eight coordinate columns are unsigned. The two correction columns are signed.
    return [[(400+67*col+(-1)**col*(103*i+((i*i+17)%133)))&65535 for i in range(8)]
            for col in range(8)]+[[-651,-257,-809,-419,869,517,419,241],
                                  [913,579,411,83,-191,-419,-219,-573]]


def interpolate(values,frac,rounded,depth):
    def blend(lo,hi,t):
        delta=(hi-lo)*t
        return lo+(-1 if delta<0 else 1)*((abs(delta)+128*rounded)//256)
    def plane(z):
        a,b=(blend(values[2*z+y],values[4+2*z+y],frac[0]) for y in (0,1))
        return blend(a,b,frac[3])
    return blend(plane(0),plane(1),frac[2]) if depth else plane(0)


def cases(key):
    # The four profiles cross zero, nominal and directed field-width ratios.
    ratios = ((17,42,21,31),(0,1,1,1),(255,255,1,255),(254,1,255,1))
    if key==LEO:
        ratios += ((256,257,32768,32767),(65535,65535,65535,65535),
                   (65535,1,1,65535))
    for mode,enable,denoms,flags,position in product((0,1,2),(0,1,16,17),range(4),
                                                     ((0,0),(1,1),(255,2)),range(4)):
        n,d,m,e=ratios[(mode*7+enable+denoms+position)%len(ratios)]
        center=position%6
        block=(1 if (mode+position)%3 else (2 if denoms&1 else 3))
        # Gate context is varied separately below for clean native enable/disable discrimination.
        yield mode,enable,(n,d if denoms&1 else 0,m,e if denoms&2 else 0),flags,position,center,block,0,0,0
    for context,block,enable,flags,profile in product(range(6),(0,1,2,3),(1,16,17),
                                                       ((0,0),(7,255)),range(2)):
        yield 1+profile,enable,ratios[profile],flags,profile+1,context,block,8,0x28,profile
    for scale_profile,ratio,enable,flags,position in product(range(3),ratios,(0,17),((0,0),(2,9)),range(4)):
        yield 2,enable,ratio,flags,position,1,1,8 if scale_profile==2 else 0,0,scale_profile

    for context,(enable,block),flags in product((6,255,0xffffffff),((16,1),(17,2),(17,3)),
                                                ((0,0),(255,2))):
        yield 1,enable,ratios[0],flags,1,context,block,8,0x28,0
    for control,context,flags in product((8,32),(1,3,4,5),((0,0),(255,2))):
        yield 2,17,ratios[0],flags,3,context,1,0,control,1
    for mode,flags,position in product((0,1,2),((0,0),(255,2)),range(4)):
        for edge in (-16383,-16380,-4,-3,-1,0,1,16383,16384,-16384):
            yield mode,0,ratios[0],flags,position,1,1,8,8,2,edge


def fixture(key,case):
    mode,enable,ratio,flags,profile,context,block,child_override,raw_override,variant,*directed=case
    nx,dx,ny,dy=ratio
    wide=key==LEO
    limit=ROWS[key][-1]
    bank_values=banks()
    if variant:
        bank_values[profile%8]=[0]*8
        bank_values[8+profile%2]=[0]*8
    frac=FRAC[profile]
    rounded=bool(profile&1)
    depth=bool(profile&2)
    scales=((129,-177,233,-419),(1024,-1024,-2048,1024),(-32768,32767,-1025,1023))[variant]
    override_values=(529,307) if variant<2 else (32769,65535)
    anchors=(521,990) if not variant else (65535,32768)
    fallback=(-307,223)
    source=bytearray(4096)
    source[5 if wide else 4]=(1,2,128,255)[profile]
    for i,f in enumerate(frac):
        pack_into("<H",source,0x90+4*i,f)
    source[0x10c]=255*depth
    source[0xe1:0xe3]=bytes(flags)
    for off,value in ((0x130,GRID),(0x64,block),(0x70,mode),(0x7c,context)):
        pack_into("<I",source,off,value)
    pack_into("<4h",source,0x11a,*scales)
    if wide:
        pack_into("<4H",source,0x48,*ratio)
    else:
        source[0xdd:0xe1]=bytes((dx,nx,dy,ny))
    grid=bytearray(4096)
    grid[:4]=bytes((2,1,2,2))
    pack_into("<I",grid,0xc,MAP)
    addresses=bytearray(4096)
    bank=bytearray(4096)
    for i,values in enumerate(bank_values):
        if variant and i in (profile%8,8+profile%2):
            continue
        pack_into("<I",addresses,(i if i<8 else i+24)*4,BANK+16*i)
        pack_into("<8H",bank,16*i,*(value&65535 for value in values))
    # A missing bank supplies a zero sample, which the raw override can replace.
    assert context<=5 or not(enable&1) or block in (2,3)
    parent_live=bool(enable&1 and block not in (2,3) and context!=3)
    child_live=bool(enable&16 and block not in (2,3))
    bank_mix=[interpolate(values,frac,rounded,depth) for values in bank_values]
    if raw_override&32:
        bank_mix[:8]=RAW
    child=(0,0)
    child_events=[]
    if mode and dx and dy:
        child_events.append((GATE,SRC,16))
        if child_live:
            child_events.extend(((MIX,SRC,36),(MIX,SRC,37)))
        centers=bank_mix[-2:] if child_live else fallback
        products=(signed(centers[0]*nx),signed(centers[1]*ny))
        child_events.extend(((DIV,products[0]&0xffffffff,dx),(DIV,products[1]&0xffffffff,dy)))
        ratios=(trunc(products[0],dx),trunc(products[1],dy))
        if child_override&8 and context==1:
            ratios=override_values
        sx,sy=(scales[1],scales[0]) if mode==1 else (scales[2],scales[3])
        child=tuple(trunc(signed(v*s),1024) for v,s in zip(ratios,(sx,sy)))
    cap=ROWS[key][-1]
    h_proj=[0]*4
    v_proj=[0]*4
    if parent_live and dx and dy:
        h_proj=[trunc(signed((bank_mix[i]-anchors[0])*nx),dx) for i in range(4)]
        v_proj=[trunc(signed((bank_mix[i+4]-anchors[1])*ny),dy) for i in range(4)]
    horizontal=[v+child[0] for v in h_proj]
    vertical=[v+child[1] for v in v_proj]
    first_target=(-1,0,cap,cap+1)[profile]
    second_target=(0,cap-1,cap,cap+1)[profile]
    y_target=(-1,0,cap,cap+1)[profile]
    x_base=max(0,first_target-min(horizontal)) if not wide else max(0,max(0,first_target)-min(horizontal))
    if not wide:
        span=max(0,second_target-min(horizontal))
        if directed:
            span=max(0,directed[0]-child[0])
        x_end=x_base+span
        pack_into("<I",source,0x40,x_end)
        pack_into("<I",source,0x2c,x_base)
        pack_into("<I",source,0x30,(y_target-min(vertical))&0xffffffff)
        second_base=span
    else:
        second_base=((directed[0] if directed else (-1,-4,-16383,cap+1)[profile])-child[0])
        pack_into("<4I",source,0x50,x_base,x_base,second_base&0xffffffff,(y_target-min(vertical))&0xffffffff)
    offset=0x18 if wide else 0
    before=bytearray([0xa3^(profile*17)])*4096
    events=[]
    triples=[]
    scratch=None
    stores=[]
    for i in range(4):
        events.append((GATE,SRC,1))
        if parent_live:
            events.extend(((MIX,SRC,i),(MIX,SRC,i+4)))
            if dx and dy:
                events.extend(((DIV,signed((bank_mix[i]-anchors[0])*nx)&0xffffffff,dx),
                               (DIV,signed((bank_mix[i+4]-anchors[1])*ny)&0xffffffff,dy)))
        events.extend(child_events)
        if parent_live and not (dx and dy):
            first=second=cap
            y=cap
        else:
            first=x_base+h_proj[i]
            second=first if wide and parent_live else second_base+h_proj[i]
            y=y_target-min(vertical)+v_proj[i]
        first,second,y=(signed(first+child[0]),signed(second+child[0]),signed(y+child[1]))
        if (wide and (first<0 or second<-16383)) or (not wide and second<0):
            return None
        triples.append((first,second,y))
        distances=tuple(min(cap,max(0,v)) for v in (first,second,y))
        first_off,second_off,y_off=offset+2*i,offset+8+2*i,offset+16+2*i
        for off,value in zip((first_off,second_off,y_off),distances):
            pack_into("<H",before,off,value)
        if wide:
            excess=max(0,-second)//4
            if i==1:
                pack_into("<H",before,0x32,excess)
            else:
                scratch=excess
            store_excess=OUT+0x32 if i==1 else SP-26
            stores.extend(((OUT+first_off,distances[0]),(OUT+y_off,distances[2]),
                           (OUT+second_off,distances[1]),(store_excess,excess)))
        else:
            stores.extend((OUT+off,value) for off,value in zip((first_off,second_off,y_off),distances))
    after=before.copy()
    if wide:
        pack_into("<H",after,0x30,0)
        pack_into("<H",after,0x34,0)
    if raw_override&8 and context==1:
        pack_into("<8H",after,offset,*RAW)
    initial=bytes([0xa3^(profile*17)])*4096
    cfg=bytearray(4096)
    off=CAL&4095
    cfg[off+0x268]=enable
    cfg[off+0x26a]=1 if rounded else 255
    pack_into("<2H",cfg,off+(0x238 if wide else 0x23c),*anchors)
    pack_into("<2h",cfg,off+0x22a,*fallback)
    pack_into("<8H",cfg,off+0x276,*RAW)
    control=bytearray(4096)
    off=OVERRIDE&4095
    control[off+0x13a]=raw_override
    pack_into("<Bx2H",control,off+4,child_override,*override_values)
    pages={SRC:source,GRID:grid,MAP:addresses,BANK:bank,OUT:initial,
           STACK:bytes([0x59])*4096,CAL&~4095:cfg,OVERRIDE&~4095:control}
    return pages,before,after,events,triples,parent_live,child,stores,scratch


def replay(image,key,profile):
    observe=profile=="code"
    split=profile=="checkpoint"
    _,end,caller,caller_end,checkpoint,_=ROWS[key]
    child,child_end,child_call=CHILD[key]
    spans=[(caller,caller_end),(key,end),(child,child_end),*NORMAL_DEPS]
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code={p for lo,hi in spans for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    literal_pages={0x645a9000,0x645ac000}
    for page in code | literal_pages:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in code else 0))
        vm.mem_write(page,stock(image,page,min(4096,BASE+len(image)-page)))
    for page in (SRC,GRID,MAP,BANK,CAL&~4095,OVERRIDE&~4095):
        vm.mem_map(page,4096,u.UC_PROT_READ)
    for page in (OUT,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    visited,trace=set(),[]
    calls,events,corrections,checkpoints,stores=[],[],[],[],[]
    if observe:
        def code_hook(vm,pc,width,_):
            assert any(lo<=pc and pc+width<=hi for lo,hi in spans),hex(pc)
            assert pc not in FORBIDDEN and not any(lo<=pc<hi for lo,hi in DIAGNOSTIC[key]),hex(pc)
            trace.append(pc)
            if pc==key:
                sp=vm.reg_read(a.UC_ARM_REG_SP)
                tail=tuple(int.from_bytes(vm.mem_read(sp+4*i,4),"little") for i in range(3 if key==LEO else 2))
                calls.append((vm.reg_read(a.UC_ARM_REG_LR),
                              *(vm.reg_read(reg) for reg in REG[:4]),*tail))
            elif pc in (GATE,MIX,DIV):
                events.append((pc,*(vm.reg_read(reg) for reg in REG[:2])))
            elif pc==child_call+4:
                sp=vm.reg_read(a.UC_ARM_REG_SP)
                corrections.append((int.from_bytes(vm.mem_read(sp+12,4),"little",signed=True),
                                    int.from_bytes(vm.mem_read(sp+8,4),"little",signed=True)))
            elif pc==checkpoint:
                checkpoints.append((bytes(vm.mem_read(OUT,4096)), int.from_bytes(vm.mem_read(SP-26,2),"little") if key==LEO else None))
            elif pc in STORE_REGS:
                value,destination=STORE_REGS[pc]
                stores.append((vm.reg_read(REG[destination]),vm.reg_read(REG[value])&65535))
        vm.hook_add(u.UC_HOOK_CODE,code_hook)
    digest=sha256()
    counts=Counter()
    longest=0
    offset=0 if key==CAM else 0x18
    expected_calls=[]
    for i,site in enumerate(SITES[key]):
        destinations=(OUT+offset+2*i,OUT+offset+8+2*i,OUT+offset+16+2*i)
        args=(*destinations, i, i+4, SRC) if key==CAM else (
            *destinations,OUT+0x32 if i==1 else SP-26,i,i+4,SRC)
        expected_calls.append((site+5,*args))
    for case in cases(key):
        data=fixture(key,case)
        if data is None:
            counts["excluded_diagnostic_case"]+=1
            continue
        pages,before,after,model_events,triples,parent_live,child_values,expected_stores,scratch=data
        counts["cases"]+=1
        counts["context_three_parent_bypass"]+=case[5]==3 and case[1]&1!=0 and case[6] not in (2,3)
        counts["high_context_dormant"]+=case[5]>5
        counts["blocked_parent_enable"]+=case[6] in (2,3) and case[1]&1!=0
        counts["wide_ratio_above_255"]+=key==LEO and max(case[2])>255
        counts["negative_child_axis"]+=sum(v<0 for v in child_values)
        counts["zero_x_denominator_active"]+=parent_live and case[2][1]==0
        counts["zero_y_only_denominator_active"]+=parent_live and case[2][1]!=0 and case[2][3]==0
        counts["active_parent" if parent_live else "fixed_parent"]+=1
        if parent_live:
            counts["scaled_parent" if case[2][1] and case[2][3] else "zero_denominator_parent"]+=1
        if child_values!=(0,0):
            counts["nonzero_child"]+=1
        if case[8]&8 and case[5]==1:
            counts["caller_raw_replacement"]+=1
        if case[8]&32 and parent_live:
            counts["grid_raw_replacement"]+=1
        counts["paired_flags_nonzero"]+=bool(case[3][0])
        cap=ROWS[key][-1]
        for x,s,y in triples:
            for label,condition in (("x_negative",x<0),("x_zero",x==0),("x_equal_cap",x==cap),("x_above_cap",x>cap),
                                    ("second_negative",s<0),("second_zero",s==0),
                                    ("second_equal_cap",s==cap),("second_above_cap",s>cap),
                                    ("subquarter_negative",-3<=s<0),("max_excess",-16383<=s<=-16380),
                                    ("y_negative",y<0),("y_minus_one",y==-1),("y_zero",y==0),("y_equal_cap",y==cap),
                                    ("y_above_cap",y>cap)):
                counts[label]+=condition
        for page,contents in pages.items():
            vm.mem_write(page,bytes(contents))
        pcs=(trace,calls,events,corrections,checkpoints,stores)
        for group in pcs:
            group.clear()
        regs=[OUT,SRC]+[0x74cf2000+i for i in range(2,13)]
        vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,RET|1)
        for reg,value in zip(REG,regs):
            vm.reg_write(reg,value)
        if observe:
            vm.emu_start(caller|1,RET,count=18000)
            assert events==model_events,(hex(key),case,events,model_events)
            assert calls==expected_calls
            assert corrections==[child_values]*4,(hex(key),case,corrections,child_values)
            assert stores==expected_stores,(hex(key),case,stores,expected_stores)
            assert checkpoints==[(before,scratch)]
            longest=max(longest,len(trace))
            visited.update(trace)
        elif split:
            vm.ctl_flush_tb()
            vm.emu_start(caller|1,checkpoint,count=18000)
            assert vm.reg_read(a.UC_ARM_REG_PC)==checkpoint
            assert vm.mem_read(OUT,4096)==before
            if key==LEO:
                assert int.from_bytes(vm.mem_read(SP-26,2),"little")==scratch
            vm.emu_start(checkpoint|1,RET,count=300)
        else:
            vm.emu_start(caller|1,RET,count=18000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==RET and vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(reg) for reg in REG[4:12]]==regs[4:12]
        assert vm.mem_read(OUT,4096)==after
        for page in (SRC,GRID,MAP,BANK,CAL&~4095,OVERRIDE&~4095):
            assert vm.mem_read(page,4096)==pages[page]
        assert vm.mem_read(STACK,0x600)==pages[STACK][:0x600]
        assert vm.mem_read(SP,0x800)==pages[STACK][0x800:]
        if key==LEO:
            assert int.from_bytes(vm.mem_read(SP-26,2),"little")==scratch
            digest.update(scratch.to_bytes(2,"little"))
        digest.update(before)
        digest.update(after)
    return {"counts":dict(counts),"digest":digest.hexdigest(),"observed_max":longest,
            "observed_pcs":list(map(hex,sorted(visited)))}


def audit(image,index):
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    rows={}
    with shards._connect(Path(index)) as connection:
        signals=shards._signals(connection)
    domains=shards._propagate(shards._own_domains(signals),signals)
    assert stock(image,0x645a99a8,4)==pack("<I",CAL)
    assert stock(image,0x645acd50,4)==pack("<I",OVERRIDE)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for key,(size,end,caller,_,checkpoint,_) in ROWS.items():
            assert db.execute("select * from function where va between ? and ?",(key,key|1)).fetchall()==[(key,size,"code","prologue")]
            assert domains.get(key,"9R")=="9R"
            inbound=db.execute("select * from call_edge where callee_va in (?,?) order by 1",(key,key|1)).fetchall()
            assert inbound==[(site,caller,key,"bl") for site in SITES[key]]
            for site in SITES[key]:
                bl,=md.disasm(stock(image,site,4),site)
                assert (bl.mnemonic,bl.op_str)==("bl",f"#{key:#x}")
            row=stock(image,key,size)
            body=stock(image,key,end-key)
            assert image.count(row)==image.count(body)==1
            body_pcs=[i.address for i in md.disasm(body,key)]
            diag=[pc for pc in body_pcs if any(lo<=pc<hi for lo,hi in DIAGNOSTIC[key])]
            rows[hex(key)]={"entry":hex(key),"index_size":size,"shard":"9R","caller":hex(caller),
                            "sites":[hex(site) for site in SITES[key]],"checkpoint":hex(checkpoint),
                            "row_sha256":sha256(row).hexdigest(),"body_sha256":sha256(body).hexdigest(),
                            "normal_pcs":list(map(hex,[pc for pc in body_pcs if pc not in diag])),
                            "diagnostic_pcs":list(map(hex,diag))}
    return rows


def main(image_arg,index):
    image=Path(image_arg).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    rows=audit(image,index)
    report={"image":IMAGE_SHA256,"index":logical,"rows":rows,"windows":{}}
    for key in ROWS:
        obs,ctl,checkpoint=(replay(image,key,profile) for profile in ("code","full","checkpoint"))
        assert all(obs[field]==ctl[field]==checkpoint[field] for field in ("counts","digest"))
        row=rows[hex(key)]
        row["unvisited_normal_pcs"]=sorted(set(row["normal_pcs"])-set(obs["observed_pcs"]))
        assert not row["unvisited_normal_pcs"], row["unvisited_normal_pcs"]
        report["windows"][hex(key)]={"observed":obs,"hook_free":ctl,"hook_free_checkpoint":checkpoint}
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions for the replay checks")
    main(*sys.argv[1:])
```
