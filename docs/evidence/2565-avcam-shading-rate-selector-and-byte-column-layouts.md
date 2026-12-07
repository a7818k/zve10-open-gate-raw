# E2565 — Shading rate byte-column selection and complete four-caller publication

The stock byte-column child at `0x63989bac` and the stock pair-bank writer at native `0x6398b270` have distinct corrected-index rows. The writer's fixed row starts at `0x6398b272`, after the two-byte native instruction that loads the entire mode word from source +0 into r3. Four original enclosing BLs target the two-byte-earlier entry. The replay starts at their original argument-setting instructions and reaches each post-BL continuation. Direct child cases separately establish the numerical classes whose independent selector values are broader than the parent-generated diagonal pairs.

| Fixed key | Native entry | Indexed bytes | Verified original callers |
| --- | --- | ---: | --- |
| `0x63989bac` | `0x63989bac` | 312 | All 22 distinct stock BL sites in the pair-bank writer |
| `0x6398b272` | `0x6398b270` | 586 | `0x6398c982`, `0x6398cc7e`, `0x6398d70c`, `0x6398d82a` |

The verifier checks both packed calibration pointer slots and the exact code/prologue row identities in the corrected index. The index has no separate row at native `0x6398b270`.

## Byte-column arithmetic

At child entry r0 and r1 are the two disjoint halfword destinations, r2/r3 are column selectors, and the incoming stack word points to the source record. The original gate receives that record and mask 4. With bit 2 of calibration +0x268 clear, or request +0x64 equal to 2 or 3, it selects fallback. When the gate reaches context selection, request +0x7c values 0, 1, 2, 4 and 5 enable the grid path. Value 3 selects fallback. The fixture also exercises a high context on dormant gate paths, where the enable and request field prevent interpreting that value. Interpolated calls use valid private grids and finite integer calibration cells.

For the active grid path, calibration byte +0x271 selects the column contract.

| +0x271 | Child selectors admitted | Result |
| --- | --- | --- |
| Zero | Any first selector 12–19 and any second selector 20–27 | Interpolate both and apply the gain, ratio and cap rules. |
| Zero | Any first selector 42–49 and any second selector 50–57 | Publish the two raw interpolated low halfwords, with no gain, ratio or cap. |
| Nonzero | Both selectors in the [E2226](2226-avcam-complete-calibration-grid-interpolation.md) domain 0–57 | Interpolate both through their own typed columns and apply gain, ratios and caps. |

The corpus covers the full 8-by-8 combinations for each checked class and exercises all 58 bypass selectors in both argument positions. It stages both full-depth and single-slice reads, both blend policies, absent columns and signed or unsigned cell values. The independent [E2226](2226-avcam-complete-calibration-grid-interpolation.md) oracle interpolates axis 0, then axis 3, then axis 1, and optionally blends the two slices on axis 2. A calibration byte +0x26a of one adds an absolute Q8 half-tie bias before restoring the sign. Other tested values truncate. The typed samples come from the E2226 column layout, including the reduced depth index of the flat columns.

A disabled grid path selects two unsigned calibration halfwords at +0x234 and +0x236. For the shared scaled path, a nonzero calibration byte +0x1d5 and exact request word +0xf0 equal to one apply `floor((15*x mod 2^32)/10)` to each value. The next step uses byte numerators at request +0xdd and +0xdf and byte denominators at +0xde and +0xe0. Both denominators must be nonzero before either operation applies. Each enabled ratio divides the low unsigned word of the product by its denominator. The two lanes cap the unsigned working values at 255 and 2,047. The directed fallback cases distinguish equality at each cap from the next-higher input, and include a nonzero calibration gate with a request word whose low halfword is one and whose full value differs.

## Parent lane order and final replacement

The parent tests exact mode word 3 from source +0. That mode uses high pairs `42+i,50+i` for lanes `i=0…7` and bypasses the two layout-flag reads. In other mode words, both zero flags at source +0xe1/+0xe2 select straight lanes for `12+i,20+i`. Both nonzero flags rotate the destination to `(i+4) mod 8`, regardless of their individual byte values. The corpus uses both nonzero bytes with different values, high mode with mismatched flags, and a non-high mode ending in the same low halfword 3. Mismatched flags in a non-high mode select the stock diagnostic and are outside the numerical replay.

After the final child returns, the native writer optionally overwrites both lanes in physical order. It reads bit 3 of override byte +0x13b and requires exact request context word +0x7c equal to one. The sixteen actual override halfwords come from calibration +0x286 through +0x2a4. Post-return memory guards confirm the final records and earlier observed stores preserve the distinction between the numerical result and its later replacement.

The four outer windows use the stock argument instructions at `0x6398c97e`, `0x6398cc7a`, `0x6398d708` and `0x6398d826`. The first places the source and destination in the staged caller frame. The other three use the original SP-relative source and an independent destination in r7. All four nested returns run through the native parent prefix and its POP. Full outer prologues and processing after the return continuation remain outside scope.

## Evidence and bounds

Each extraction gives 2,934 observed and 2,934 hook-free native returns, comprising 374 direct children and 640 parent returns at each of the four original outer call sites. The observed executions verify 20,854 child calls and 43,756 ordered halfword stores. Every ordinary instruction start executes, 96 in the child and 198 in the parent. Of the 34 possible outcomes of 17 explicit conditional branches, 28 are reachable within the admitted numerical contracts and all are observed. The six residual outcomes lead to mismatched-flag or invalid-column diagnostics.

The observed runs check the exact original outer and inner link registers, source and destination pointers, gate and interpolation arguments, divider operands and ordered halfword stores. Both profiles compare the complete guarded output, retained source and calibration pages, native r0 scratch, SP and r4–r11. The control VMs have no hooks. The admitted contract consists of the staged source, bounded column classes, valid grid dimensions and contexts and matched non-high flags. It leaves unsupported selector and flag diagnostics, full runtime calibration production and physical image response open.

## Fixed-row accounting

[E2299](2299-avcam-yc-shading-pair-ratios-and-clamps.md) books the byte writer as DECOMPILED in `cd7733cc`. The six-row aggregate in that commit moves by −6 UNMAPPED, +4 DECOMPILED and +2 SPEC_READY. [E2303](2303-avcam-yc-shading-rate-bank-order.md) books the separate pair-bank parent as DECOMPILED in `d63d1cb3`. Its seven-row aggregate moves by −7 UNMAPPED, +5 DECOMPILED and +2 SPEC_READY. Both credits appear in the evidence history of upstream `3f861ca7` and topic `ce54bbd2`. Exact fixed-key, native alias, odd Thumb, decimal and manual-counter searches found no later grade for either row. The halfword child at `0x6398bbd4` and its [E2302](2302-avcam-yc-shading-eight-pair-writer.md) eight-pair parent retain their independent grades. The earlier interpolator, native alias and enclosing callers receive zero new credit.

| Fixed key | Upstream prior | Topic prior | Proposed |
| --- | --- | --- | --- |
| `0x63989bac` | [E2299](2299-avcam-yc-shading-pair-ratios-and-clamps.md) DECOMPILED | E2299 DECOMPILED | SPEC_READY |
| `0x6398b272` | [E2303](2303-avcam-yc-shading-rate-bank-order.md) DECOMPILED | E2303 DECOMPILED | SPEC_READY |

The upstream S9R baseline is 1,144 UNMAPPED, 386 LOCATED, 12,711 DECOMPILED and 42,541 SPEC_READY. The topic baseline is 1,127, 385, 12,666 and 42,604 respectively. The proposed change is −2 DECOMPILED and +2 SPEC_READY on either baseline.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in shading_lanes; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `shading_lanes.py` | `1148b74605765579e2627a9809d15036a21095360beea244e0561e9c054e4dcb` |

## shading_lanes.py

```python
"""Verify the byte-column shading writer and four original parent call windows."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into,unpack_from
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256,verify_index

BASE=0x635c6000
PARENT,KEY,PAIR,GATE,MIX,DIV=0x6398b270,0x6398b272,0x63989bac,0x63987b90,0x6398970c,0x635d9b28
CAL,OVERRIDE=0x64335c58,0x6441d848
OUT,SRC,GRID,MAP1,MAP2,BANK,STACK,STOP=(0x22600000+4096*i for i in range(8))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK=2**32-1
PARENT_BODY=((PARENT,0x6398b396),(0x6398b39c,0x6398b39e),(0x6398b3a8,0x6398b4a8))
PAIR_BODY=((PAIR,0x63989bfc),(0x63989c08,0x63989c28),(0x63989c42,0x63989cce))
DEPS=((GATE,0x63987bb6),(0x63987bc6,0x63987bde),(0x63987c04,0x63987c18),
      (MIX,0x63989ba2),(0x63983914,0x6398392e),(0x639839a2,0x63984334),
      (0x63984340,0x63984366),(0x63984374,0x6398443c),(0x63d44aa4,0x63d44ae2),(DIV,0x635d9d7a))
OUTER=((0x6398c938,0x6398c97e,0x6398c982,8,True),
       (0x6398cbe4,0x6398cc7a,0x6398cc7e,0x18c,False),
       (0x6398d2bc,0x6398d708,0x6398d70c,0x194,False),
       (0x6398d2bc,0x6398d826,0x6398d82a,0x194,False))
SITES={
    "high":(0x6398b28a,0x6398b29a,0x6398b2aa,0x6398b2ba,0x6398b2cc,0x6398b2de,0x6398b2f0,0x6398b42a),
    "rotated":(0x6398b322,0x6398b334,0x6398b346,0x6398b358,0x6398b368,0x6398b378,0x6398b388,0x6398b42a),
    "straight":(0x6398b3b2,0x6398b3c2,0x6398b3d2,0x6398b3e2,0x6398b3f4,0x6398b406,0x6398b418,0x6398b42a)}
RAW=tuple((0x8020+331*i)%65536 for i in range(16))
PAD=b'\xd2'*4096


def layout(col):
    if 28<=col<=35:
        return MAP2,col-27 if col<=31 else col-16,2,True,col>=30
    byte=8<=col<=11 or 38<=col<=41
    return MAP1,col if col<28 else col-4,1 if byte else 2,byte or col in (36,37),False


def interpolate(values,frac,rounded,depth,flat):
    def blend(lo,hi,t):
        slope=(hi-lo)*t
        return lo+(-1 if slope<0 else 1)*((abs(slope)+(128 if rounded else 0))//256)

    def at(x,y,z,w):
        return values[4*x+2*y+w] if flat else values[8*x+4*y+2*z+w]

    def plane(z):
        along_x={(y,w):blend(at(0,y,z,w),at(1,y,z,w),frac[0]) for y,w in product(range(2),repeat=2)}
        along_w=[blend(along_x[y,0],along_x[y,1],frac[3]) for y in range(2)]
        return blend(*along_w,frac[1])

    return blend(plane(0),plane(1),frac[2]) if depth else plane(0)


def fixture(colset,config,src,mode,flag_a,flag_b):
    enabled,request_kind,context,bypass,cal_gain,gain_word,ratios,frac,rounded,depth,raw_gate,pattern=config
    source,grid,bank,table_1,table_2,cal,override=(bytearray(4096) for _ in range(7))
    maps={MAP1:table_1,MAP2:table_2}
    grid[:4]=b'\x02'*4
    pack_into('<II',grid,0xc,MAP1,MAP2)
    for off,value in ((0,mode),(0x64,request_kind),(0x7c,context),(0xf0,gain_word),(0x130,GRID)):
        pack_into('<I',source,off,value)
    for i,t in enumerate(frac):
        pack_into('<H',source,0x90+4*i,t)
    source[0x10c]=depth
    source[0xe1:0xe3]=bytes((flag_a,flag_b))
    source[0xdd:0xe1]=bytes(ratios)
    ci=CAL&4095
    cal[ci+0x268],cal[ci+0x26a],cal[ci+0x271],cal[ci+0x1d5]=enabled,rounded,bypass,cal_gain
    fallback={0:(241,1137),3:(255,2047),4:(256,2048)}.get(pattern,(65535,65535))
    pack_into('<HH',cal,ci+0x234,*fallback)
    pack_into('<16H',cal,ci+0x286,*RAW)
    override[(OVERRIDE&4095)+0x13b]=raw_gate
    vals={}
    for col in sorted(set(colset)):
        address,slot,width,signed,flat=layout(col)
        start=64*col
        absent = (pattern==2 and col%3==0)
        if not absent:
            pack_into('<I',maps[address],4*slot,BANK+start)
        samples=[]
        for i in range(16):
            if pattern==0:
                value=(40+41*col+47*i+3*i*i)%2**(8*width)
            else:
                value=(2**(8*width)-1-(97*i+13*col))%2**(8*width)
            bank[start+i*width:start+(i+1)*width]=value.to_bytes(width,'little')
            samples.append(0 if absent else (value-2**(8*width) if signed and value>=2**(8*width-1) else value))
        vals[col]=interpolate(samples,frac,rounded==1,bool(depth),flat)&MASK
    def prediction(first,second):
        live=bool(enabled&4 and request_kind not in (2,3) and context!=3)
        deps=[(GATE,src,4)]
        residual=0
        if live:
            a,b=vals[first],vals[second]
            residual=b
            deps.extend(((MIX,src,first),(MIX,src,second)))
        else:
            a,b=unpack_from('<HH',cal,ci+0x234)
        if live and not bypass and first>=42:
            return (a&65535,b&65535),residual,deps
        if cal_gain and gain_word==1:
            deps.extend(((DIV,15*a&MASK,10),(DIV,15*b&MASK,10)))
            a,b=(15*a&MASK)//10,(15*b&MASK)//10
            residual=b
        nx,dx,ny,dy=ratios
        if dx and dy:
            deps.extend(((DIV,a*nx&MASK,dx),(DIV,b*ny&MASK,dy)))
            a,b=(a*nx&MASK)//dx,(b*ny&MASK)//dy
            residual=b
        return (min(a,255),min(b,2047)),residual,deps
    pages={GRID:grid,MAP1:table_1,MAP2:table_2,BANK:bank,CAL&~4095:cal,OVERRIDE&~4095:override}
    return source,pages,prediction


def configs():
    fractions=((17,91,161,209),(256,0,128,64),(0,128,255,1))
    ratios=((0,1,0,1),(255,1,255,1),(255,0,128,7),(131,255,255,0),(17,23,255,254))
    gate_settings=((0,1,0),(4,1,0),(4,1,1),(4,1,2),(4,1,3),(4,1,4),(4,1,5),(4,2,0),
                   (4,3,5),(4,0,2),(4,0xffffffff,4),(0,1,0xffffffff),(4,2,0xffffffff))
    for k,(enabled,kind,context) in enumerate(gate_settings):
        for v in range(6):
            yield (enabled,kind,context,(0,1,255)[v%3],(0,255,3)[(v+k)%3],
                   (1,0,0x10001,1)[v%4],ratios[(v+k)%5],fractions[(v+k)%3],
                   (0,1,2)[v%3],(0,128)[(v+k)%2],(0,8,255)[(v+k)%3],(v+k)%3)


def cases(route):
    caps=tuple((0,1,1,0,255,0x10001,(255,0,255,0),(0,0,0,0),0,0,0,k) for k in (3,4))
    cs=tuple(configs())+caps
    if route is None:
        for i,(base1,base2) in enumerate(((12,20),(42,50))):
            for x,y in product(range(8),repeat=2):
                direct=(4,1,1,0,0,1,(255,1,255,1),(17,91,161,209),1,1,0,0)
                yield (base1+x,base2+y),direct,0,0,0
                yield (base1+x,base2+y),cs[(x*8+y+i*17)%len(cs)],0,0,0
        for col,side in product(range(58),range(2)):
            pair=(col,57-col) if side else (57-col,col)
            bypass=(4,1,5,255,1,1,(255,1,255,1),(17,91,161,209),1,255,0,1+side)
            yield pair,bypass,0,0,0
        for config in caps:
            yield (12,20),config,0,0,0
        return
    for c,(mode,a,b) in product(cs,((1,0,0),(0,0,0),(0x10003,128,1),(2,255,128),
                                      (3,0,0),(3,0,255),(3,255,0),(0xffffffff,0,0))):
        start=42 if mode==3 else 12
        yield tuple(range(start,start+16)),c,mode,a,b


def replay(image,route,observe):
    if route is None:
        start,site,stop,src,dst=PAIR,None,STOP,SRC,OUT+0x100
        scope=PAIR_BODY+DEPS
    else:
        _,start,site,src_off,inside=route
        stop=site+4
        src=SP+src_off
        dst=SP+0x140 if inside else OUT+0x100
        scope=((start,stop),)+PARENT_BODY+PAIR_BODY+DEPS
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={pc&~4095 for lo,hi in scope for pc in range(lo,hi,2)}
    for page in pages|{0x645a9000,0x645ac000}:
        vm.mem_map(page,4096,5 if page in pages else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,prot in ((STACK,3),(OUT,3),(SRC,1),(GRID,1),(MAP1,1),(MAP2,1),(BANK,1),
                      (CAL&~4095,1),(OVERRIDE&~4095,1)):
        vm.mem_map(page,4096,prot)
    calls,child,stores=[],[],[]
    seen,edges=set(),set()
    previous=None
    if observe:
        def code(cpu,pc,width,_):
            nonlocal previous
            assert any(a<=pc<pc+width<=b for a,b in scope),hex(pc)
            seen.add(pc)
            if any(lo<=pc<hi for lo,hi in PARENT_BODY+PAIR_BODY):
                if previous is not None:
                    edges.add((previous,pc))
                previous=pc
            else:
                previous=None
            if pc==PARENT:
                assert tuple(cpu.reg_read(r) for r in R[:2])==(dst,src)
                assert cpu.reg_read(arm.UC_ARM_REG_LR)==site+5
            if pc==PAIR:
                args=tuple(cpu.reg_read(r) for r in R[:4])
                sp=cpu.reg_read(arm.UC_ARM_REG_SP)
                source,=unpack_from('<I',cpu.mem_read(sp,4))
                child.append((*args,source,cpu.reg_read(arm.UC_ARM_REG_LR)))
            if pc in (GATE,MIX,DIV):
                calls.append((pc,*(cpu.reg_read(r) for r in R[:2])))

        def write(_,kind,address,width,value,__):
            if SP-512<=address<address+width<=SP:
                return
            assert width==2 and (address in permitted), (hex(address),width)
            stores.append((address,value&65535))
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)

    digest,counts=sha256(),Counter()
    for colset,c,mode,flag_a,flag_b in cases(route):
        source,pages,predict=fixture(colset,c,src,mode,flag_a,flag_b)
        stack=bytearray(PAD)
        output=bytearray(b'\x96'*4096)
        regs=[0x41812400+i for i in range(13)]
        lr=STOP|1
        if route is None:
            regs[:4]=[dst,dst+16,*colset]
            pack_into('<I',stack,0x800,src)
        else:
            regs[7]=dst
            stack[src-STACK:src-STACK+0x134]=source[:0x134]
        for address,contents in ((STACK,stack),(OUT,output),(SRC,source),*pages.items()):
            vm.mem_write(address,bytes(contents))
        expected_child,expected_dep,expected_writes=[],[],[]
        if route is None:
            pairs=[(*colset,0,lr)]
        else:
            branch="high" if mode==3 else "rotated" if flag_a else "straight"
            b=42 if branch=="high" else 12
            pairs=[(b+i,b+8+i,(i+4)%8 if branch=="rotated" else i,child_site+5)
                   for i,child_site in enumerate(SITES[branch])]
            counts[f'route_{branch}']+=1
        for p,q,lane,link in pairs:
            (v0,v1),result,operands=predict(p,q)
            lo=dst+2*lane
            expected_child.append((lo,lo+16,p,q,src,link))
            expected_dep.extend(operands)
            expected_writes.extend(((lo,v0),(lo+16,v1)))
        if route is not None and c[10]&8 and c[2]==1:
            expected_writes.extend((dst+2*i,val) for i,val in enumerate(RAW))
            counts['raw_overwrites']+=1
        permitted={address for address,_ in expected_writes}
        for address,value in expected_writes:
            data,page=(stack,STACK) if STACK<=address<STACK+4096 else (output,OUT)
            pack_into('<H',data,address-page,value)
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        for reg,value in zip(R,regs,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,lr)
        for seq in (calls,child,stores):
            seq.clear()
        previous=None
        vm.emu_start(start|1,stop,count=30000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(reg) for reg in R[4:12]]==regs[4:12]
        assert vm.reg_read(R[0])==result,(route,colset,c,hex(vm.reg_read(R[0])),hex(result))
        assert vm.mem_read(OUT,4096)==output,(route,colset,c)
        assert vm.mem_read(STACK,SP-STACK-512)==stack[:SP-STACK-512]
        assert vm.mem_read(SP,2048)==stack[2048:],(route,colset,c)
        assert vm.mem_read(SRC,4096)==source
        assert all(vm.mem_read(address,4096)==data for address,data in pages.items())
        if observe:
            assert child==expected_child,(route,colset,c,child,expected_child)
            assert calls==expected_dep,(route,colset,c,calls,expected_dep)
            assert stores==expected_writes,(route,colset,c,stores,expected_writes)
        counts['native_returns']+=1
        counts['ordered_stores']+=len(expected_writes)
        counts['pair_calls']+=len(expected_child)
        digest.update(repr((colset,c,mode,flag_a,flag_b,expected_writes,result)).encode())
    return dict(counts=counts,sha256=digest.hexdigest()),seen,edges


def setup(image,index):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    word=lambda a: unpack_from('<I',image,a-BASE)[0]
    assert word(0x645a99a8)==CAL and word(0x645acd50)==OVERRIDE
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    uri=Path(index).resolve().as_uri()+'?mode=ro'
    with sqlite3.connect(uri,uri=True) as db:
        assert db.execute('select va,size,region,origins from function where va in (?,?,?) order by va',
                          (PARENT,KEY,PAIR)).fetchall()==[(PAIR,312,'code','prologue'),(KEY,586,'code','prologue')]
        for va,edges in ((PAIR,[(KEY,s,'bl') for s in sorted({s for seq in SITES.values() for s in seq})]),
                         (PARENT,[(owner,s,'bl') for owner,_,s,*_ in OUTER])):
            assert db.execute('select caller_va,site_va,kind from call_edge where callee_va=? order by site_va',
                              (va,)).fetchall()==edges
            for _,site,_ in edges:
                op,=d.disasm(image[site-BASE:site-BASE+4],site)
                assert (op.mnemonic,op.op_str)==('bl',f'#{va:#x}')
        assert not db.execute('select 1 from call_edge where callee_va=?',(KEY,)).fetchall()
    prefix,=d.disasm(image[PARENT-BASE:KEY-BASE],PARENT)
    assert (prefix.mnemonic,prefix.op_str)==('ldr','r3, [r1]')
    all_starts=[]
    for body in (PAIR_BODY,PARENT_BODY):
        starts={}
        for lo,hi in body:
            decoded=tuple(d.disasm(image[lo-BASE:hi-BASE],lo))
            assert sum(i.size for i in decoded)==hi-lo
            starts.update((i.address,i) for i in decoded)
        all_starts.append(starts)
    return logical,all_starts


def main(image_arg,index):
    image=Path(image_arg).read_bytes()
    logical,(pair_ops,parent_ops)=setup(image,index)
    pair_starts,parent_starts=set(pair_ops),set(parent_ops)
    windows={}
    pair_covered,parent_covered,branches=set(),set(),set()
    for route in (None,*OUTER):
        observed,visited,edges=replay(image,route,True)
        control,no_visits,no_edges=replay(image,route,False)
        assert observed==control and not no_visits and not no_edges
        branches.update(edges)
        pair_covered.update(visited&pair_starts)
        parent_covered.update(visited&parent_starts)
        windows[hex(route[2]) if route else 'direct']=dict(observed,hook_free_returns=control['counts']['native_returns'],
                                 parent_starts=len(visited&parent_starts),pair_starts=len(visited&pair_starts))
    assert pair_covered==pair_starts and parent_covered==parent_starts, (
        [hex(a) for a in sorted(pair_starts-pair_covered)],[hex(a) for a in sorted(parent_starts-parent_covered)])
    diagnostics={0x63989bda:1,0x63989be6:1,0x63989bfa:0,0x63989c26:0,0x6398b312:1,0x6398b39c:0}
    outcomes={}
    for pc,op in (pair_ops|parent_ops).items():
        if op.mnemonic in {'beq','bne','blt','ble','bhi','bls','cbz','cbnz'}:
            options=(int(op.op_str.split('#')[-1],16),pc+op.size)
            actual=[dest for dest in options if (pc,dest) in branches]
            want=[options[diagnostics[pc]]] if pc in diagnostics else list(options)
            assert actual==want,(hex(pc),op.mnemonic,[hex(a) for a in actual],want)
            outcomes[hex(pc)]=list(map(hex,actual))
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,windows=windows,ordinary_branches=outcomes,coverage={
        hex(PAIR):len(pair_covered),hex(KEY):len(parent_covered)}),indent=2,sort_keys=True))


if __name__=='__main__':
    main(*sys.argv[1:])
```
