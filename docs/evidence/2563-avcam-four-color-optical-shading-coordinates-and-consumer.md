# E2563 — Optical shading coordinates through the original four-color writers

Both [E2304](2304-avcam-camhead-and-leo-shading-center-publication.md) S9R owners support **DECOMPILED → SPEC_READY** for their local nonreporting optical-coordinate contracts. E2304 verified local numerical returns. This packet enters the complete original [E2305](2305-avcam-yc-shading-center-bank-layouts.md) writers, executes all four original calls into each target, checks the native corrections and all intermediate destination halfwords, and follows the original downstream publication logic through the genuine writer return. Every nonreporting instruction in each target body is exercised.

| Fixed key | Indexed size | Original writer | Original BL sites | Native consumer checkpoint | Nonreporting instruction sites |
| --- | ---: | --- | --- | --- | ---: |
| `0x63989e70` | 284 B | `0x6398b17c` | `0x6398b192`, `0x6398b1a2`, `0x6398b1b2`, `0x6398b1c2` | `0x6398b21a` | 87/87 |
| `0x6398c09c` | 260 B | `0x6398c1a0` | `0x6398c236`, `0x6398c248`, `0x6398c25a`, `0x6398c26c` | `0x6398c270` | 79/79 |

## Coordinate and correction contract

The caller selects the two-output layout with source +4 zero for CamHead or source +5 zero for Leo. For each color `i = 0…3`, the first two arguments are aligned destination halfword pointers. r2 and r3 hold selectors `i, i+4`, and the first stack argument is the source pointer. The CamHead result lanes are destination +`2i` and +`8+2i`. Leo uses +`0x18+2i` and +`0x20+2i`. The native caller supplies these values and return links in every fixture.

The parent first calls the stock gate with mask 1. This route is enabled when calibration bit 0 is set, source word +0x64 is neither 2 nor 3, and source context +0x7c is one of 0, 1, 2, 4 or 5. Context 3 disables it. With the gate off, the source base words are +0x1c/+0x20 for CamHead and +0x50/+0x5c for Leo. With the gate on, the parent runs the original [E2226](2226-avcam-complete-calibration-grid-interpolation.md) interpolator on both columns and applies the following calculation to each axis.

```text
coordinate = base + trunc(signed32((interpolant − unsigned_anchor) × numerator) / denominator)
```

CamHead uses two byte ratios at +0xde/+0xdd and +0xe0/+0xdf and u16 calibration anchors at +0x23c/+0x23e. Leo uses two halfword ratios at +0x48/+0x4a and +0x4c/+0x4e and anchors at +0x238/+0x23a. A zero denominator on either axis bypasses both parent divides. CamHead then uses 8,191 for both provisional coordinates. Leo uses the two raw interpolants. The fixture varies the zero denominator on each axis independently, including a zero first denominator that short-circuits the second test. Leo's directed corpus includes 438 cases with at least one ratio field above 255. Zero and full-width numerators and signed-wrapped low products are checked by actual divider operands.

The original correction helper runs in both owners. Source mode zero clears the two deltas, and either zero denominator also clears them in modes 1 and 2. Otherwise the child calls the native gate with mask 0x10. With that gate enabled it interpolates the original signed columns 36 and 37. Otherwise it reads the signed calibration defaults. It computes the two native ratios and, when control +4 bit 3 and exact source context 1 are set, selects the overriding unsigned halfwords from control +6/+8. The signed scale pairs are source +0x11c/+0x11a in mode 1 and +0x11e/+0x120 in mode 2. Each final delta is `trunc(signed32(selected_ratio × signed_scale) / 1024)`. The observer checks the two actual word results at the owner's original post-BL instruction, including negative corrections and high-bit child overrides. E2563 assigns no new grade to that child.

The owner adds the corrections using low-word arithmetic. CamHead with both flag bytes +0xe1/+0xe2 nonzero subtracts the resulting coordinates from source words +0x14/+0x18. Both-zero flags leave them unchanged. Leo leaves the coordinates unmirrored for either admitted flag pair. The nonzero flags can have different byte values, including 255 and 2. Each owner caps both axes at 8,191 or 16,383 respectively and floors a negative second axis to zero. First-axis values of exactly zero and exact equality to the upper bound remain on the ordinary path. The fixture tests the limits and their immediate neighbors before the final two stock halfword stores.

## Original publication and dependent geometry

The source and both calibration records are fixtures reached through original verified pointer words. The stock grid uses two cells on axes 0, 2 and 3 and one on axis 1, exercising lower-only and two-plane interpolation, nontrivial Q8 fractions, and exact-one rounded versus other-byte truncating selection. The coordinate columns are unsigned and the correction columns signed. Missing coordinate and correction banks are exercised. Control +0x13a bit 5 can replace a coordinate-column sample with its raw calibration halfword even when that bank is absent. This is separate from the writer's bit 3 override, which uses exact source context 1 and replaces the eight already-written bank halfwords. The Leo writer first clears +0x30 and +0x32 and preserves its other neighboring lanes in the measured two-output path.

The oracle computes and compares complete destination images before and after the writer's real consumption checkpoint. Its calibrated center, ratio, correction, mirrored/unmirrored limits and raw output expectations are independent integer calculations. The code observer checks the four original calls and stack argument, the exact gate/interpolator/divider operand sequence, and the actual correction words. The final replay makes no substitutions.

## Replay coverage and scope

Each extract reproduces **1,090 CamHead writer returns** and **1,222 Leo writer returns** per profile, for 9,248 target returns per extract and profile. The CamHead and Leo corpora include respectively 224 and 284 active parent ratio cases, 108 active zero-denominator cases each, and 606 and 739 nonzero child corrections. Each owner exercises 50 caller raw replacements and 18 dormant out-of-range contexts whose parent gate is disabled or blocked before context dispatch. First-axis equality to the upper limit occurs in 1,303 CamHead and 1,196 Leo lanes. Second-axis value −1, exact zero, equality and overflow all occur for both owners. Twelve generated Leo cases whose modeled first axis is negative are excluded before entering the guest.

The code-only profile runs continuously through the writer. Two separate fresh VMs use zero hooks. One runs continuously, and the other reruns the same fixtures through the original consumer boundary to check the intermediate page and finish the writer. All profiles check the exact final PC, SP and r4–r11, source and calibration pages, and stack guards. Their payload digests agree. The longest observed writer path is 14,290 instructions against an 18,000-instruction bound. Both stock extracts yield matching receipts.

For the admitted local contract, all remaining owner-body instructions belong to diagnostic continuations. The CamHead and Leo excluded diagnostic instruction sets contain 12 and 11 sites, respectively. A negative first coordinate can enter the original report on either owner. CamHead also reports mismatched flip flags. The shared dependencies have diagnostic paths for an unsupported mode or for an active parent gate with context beyond 5. Wider valid grid shapes, arbitrary physical calibration values and their upstream producers are outside this fixture corpus. [E2221](2221-avcam-calibration-grid-selector-table.md)/E2226 supply the existing dependent grid contracts. There are no unidentified numerical branches in the two measured nonreporting owner bodies. Producer-supplied values, the other writer layouts and their extra lanes, report behavior, and live optical effects remain open.

## Fixed identities and prior grades

The [E2450](2450-avcam-makernote-parent-field-windows.md) corrected index has one exact S9R prologue per row, four original BLs per owner and the expected 58,144-row inventory. The 264-byte CamHead and 238-byte Leo native spans end at the last return before trailing material. Each native span and full fixed index span occurs once in the stock bytes. The exact pin audit searches even/odd aliases, decimal equivalents and row/body hashes at `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and `a9f0909a8a9556898a0c55148f256aa432d49d99` and walks both histories. E2304 supplies the manual DECOMPILED grades. [E2300](2300-avcam-yc-shading-center-record-layouts.md) and E2305 cite the rows as caller/child witnesses and grade other exact entries. [E2306](2306-avcam-yc-shading-center-three-and-four-output-paths.md)'s hit is an exclusion check against a previous body span. The two targets have no separate grade owners in the structured ledgers. The writers, ratio helpers, interpolator, and three-/four-output owners receive no grade change here.

During development the harness rejected a read beyond the final partial image page. A shared emulator for the uninterrupted and checkpointed profiles also produced an invalid instruction fetch. The final profiles load only the available bytes and use separate emulators with fresh translation caches. An original divider operand established that the raw grid override still applies with an absent coordinate bank, correcting the initial oracle.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in four_color_centers; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `four_color_centers.py` | `438902f10d3b825ba6ecde2cfdbb8cf83c7b5df9a14466bdd3751a3963c3658a` |

## four_color_centers.py

```python
"""Verify the stock CamHead and Leo two-lane shading coordinates in their callers."""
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
CAM,LEO=0x63989e70,0x6398c09c
# Fixed size, native end, caller, caller native end, pre-consumption checkpoint, axis limit.
ROWS={CAM:(284,0x63989f78,0x6398b17c,0x6398b264,0x6398b21a,8191),
      LEO:(260,0x6398c18a,0x6398c1a0,0x6398c2c0,0x6398c270,16383)}
SITES={CAM:(0x6398b192,0x6398b1a2,0x6398b1b2,0x6398b1c2),
       LEO:(0x6398c236,0x6398c248,0x6398c25a,0x6398c26c)}
CHILD={CAM:(0x63989ce4,0x63989e5e,0x63989efe),
       LEO:(0x6398bdac,0x6398bf26,0x6398c142)}
NORMAL_DEPS=((0x63987b90,0x63987bb6),(0x63987bc6,0x63987bde),
             (0x63987c04,0x63987c18),(0x6398970c,0x63989ba2),
             (0x63983914,0x6398392e),(0x639839a2,0x63984334),
             (0x63984340,0x63984366),(0x63984374,0x6398443c),
             (0x63d44aa4,0x63d44ae2),(0x635d9b28,0x635da022))
DIAGNOSTIC={CAM:((0x63989f22,0x63989f28),(0x63989f2a,0x63989f32),(0x63989f40,0x63989f50)),
            LEO:((0x6398c12c,0x6398c132),(0x6398c134,0x6398c13c),(0x6398c15a,0x6398c166))}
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

def fixture(key,case):
    mode,enable,ratio,flags,profile,context,block,child_override,raw_override,variant=case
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
    extras=[]
    for i in range(4):
        if not parent_live:
            extras.append((0,0))
        elif dx and dy:
            extras.append((trunc(signed((bank_mix[i]-anchors[0])*nx),dx),
                           trunc(signed((bank_mix[i+4]-anchors[1])*ny),dy)))
        else:
            extras.append((bank_mix[i],bank_mix[i+4]) if wide else (limit,limit))
    use_base=not parent_live or (dx and dy)
    mirror=bool(flags[0] and not wide)
    # Anchor one native lane exactly against a directed bound, guarding all four first-axis lanes.
    mins=[min(v[i] for v in extras)+child[i] for i in range(2)]
    requested_x=(0,limit-1,limit,limit+1)[profile]
    requested_y=(-1,0,limit,limit+1)[profile]
    if use_base:
        base=(max(0,requested_x-mins[0]),requested_y-mins[1]) if not mirror else (1000,1200-mins[1])
    else:
        base=(3400,2000)
    pre=[tuple(signed((base[j] if use_base else 0)+ext[j]+child[j]) for j in range(2))
         for ext in extras]
    mirrors=(max(0,max(v[0] for v in pre)+requested_x),max(0,max(v[1] for v in pre)+requested_y))
    pack_into("<II",source,0x14,*mirrors)
    for off,value in zip((0x50,0x5c) if wide else (0x1c,0x20),base):
        pack_into("<I",source,off,value&0xffffffff)
    before=bytearray([0xa3^(profile*17)])*4096
    expected=list()
    events=[]
    pairs=[]
    for i in range(4):
        events.append((GATE,SRC,1))
        if parent_live:
            events.extend(((MIX,SRC,i),(MIX,SRC,i+4)))
            if dx and dy:
                events.extend(((DIV,signed((bank_mix[i]-anchors[0])*nx)&0xffffffff,dx),
                               (DIV,signed((bank_mix[i+4]-anchors[1])*ny)&0xffffffff,dy)))
        events.extend(child_events)
        x,y=pre[i] if not mirror else tuple(signed(p-v) for p,v in zip(mirrors,pre[i]))
        if x<0:
            return None
        pairs.append((x,y))
        expected.extend((min(limit,x),min(limit,max(0,y))))
    offset=0x18 if wide else 0
    for i in range(4):
        pack_into("<H",before,offset+i*2,expected[2*i])
        pack_into("<H",before,offset+8+i*2,expected[2*i+1])
    after=before.copy()
    if wide:
        pack_into("<2H",after,0x30,0,0)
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
    return pages,before,after,events,pairs,parent_live,child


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
    calls,events,corrections,checkpoints=[],[],[],[]
    if observe:
        def code_hook(vm,pc,width,_):
            assert any(lo<=pc and pc+width<=hi for lo,hi in spans),hex(pc)
            assert pc not in FORBIDDEN and not any(lo<=pc<hi for lo,hi in DIAGNOSTIC[key]),hex(pc)
            trace.append(pc)
            if pc==key:
                sp=vm.reg_read(a.UC_ARM_REG_SP)
                calls.append((vm.reg_read(a.UC_ARM_REG_LR),
                              *(vm.reg_read(reg) for reg in REG[:4]),
                              int.from_bytes(vm.mem_read(sp,4),"little")))
            elif pc in (GATE,MIX,DIV):
                events.append((pc,*(vm.reg_read(reg) for reg in REG[:2])))
            elif pc==child_call+4:
                sp=vm.reg_read(a.UC_ARM_REG_SP)
                corrections.append((int.from_bytes(vm.mem_read(sp+4,4),"little",signed=True),
                                    int.from_bytes(vm.mem_read(sp,4),"little",signed=True)))
            elif pc==checkpoint:
                checkpoints.append(bytes(vm.mem_read(OUT,4096)))
        vm.hook_add(u.UC_HOOK_CODE,code_hook)
    digest=sha256()
    counts=Counter()
    longest=0
    offset=0 if key==CAM else 0x18
    expected_calls=[(site+5,OUT+offset+2*i,OUT+offset+8+2*i,i,i+4,SRC)
                    for i,site in enumerate(SITES[key])]
    for case in cases(key):
        data=fixture(key,case)
        if data is None:
            counts["excluded_first_axis_negative"]+=1
            continue
        pages,before,after,model_events,pairs,parent_live,child_values=data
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
        for x,y in pairs:
            for label,condition in (("x_zero",x==0),("x_equal_cap",x==cap),("x_above_cap",x>cap),
                                    ("y_negative",y<0),("y_minus_one",y==-1),("y_zero",y==0),("y_equal_cap",y==cap),
                                    ("y_above_cap",y>cap)):
                counts[label]+=condition
        for page,contents in pages.items():
            vm.mem_write(page,bytes(contents))
        pcs=(trace,calls,events,corrections,checkpoints)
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
            assert checkpoints==[before]
            assert calls==expected_calls
            assert corrections==[child_values]*4,(hex(key),case,corrections,child_values)
            assert events==model_events,(hex(key),case,events,model_events)
            longest=max(longest,len(trace))
            visited.update(trace)
        elif split:
            vm.ctl_flush_tb()
            vm.emu_start(caller|1,checkpoint,count=18000)
            assert vm.reg_read(a.UC_ARM_REG_PC)==checkpoint
            assert vm.mem_read(OUT,4096)==before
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
