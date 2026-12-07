# E2569 — Calibrated shading gain curves through both optical callers

The stock ILCE-6400 v2.00 row `0x6398b7d8` retains **DECOMPILED**. Both genuine photographic call sites now reproduce complete normal returns through the previously unverified mode-zero and mode-one four-knot gain branches. The fixture corpus also includes the two-knot gain branch, the optional curve publication and remap, and both unity and active precomputed coefficient-bank publication on the measured selector-four route.

| Fixed key | Index bytes | Caller key | Replay window start → BL → original resume |
| --- | ---: | --- | --- |
| `0x6398b7d8` | 786 | `0x6398cbe4` | `0x6398cc08 → 0x6398cc16 → 0x6398cc1a` |
| `0x6398b7d8` | 786 | `0x6398d2bc` | `0x6398d392 → 0x6398d396 → 0x6398d39a` |

The first caller takes source from SP+0x18c and destination from SP+8. Its actual argument preparation includes storing the caller's r3 to its earlier object field and setting r5 from a packaged literal and r6 to object +0x0c. The second caller sets source to SP+0x194 and destination to SP+0x10. Both return to the original continuations with the verified caller stack intact. The preceding state producers are outside these windows.

## Gain factor and publication

The numeric parameters are fixture values reached through the actual packaged slots. Slot `0x645a99a8` resolves calibration `0x64335c58`. Slot `0x645aa864` resolves `0x64332340`, whose separate halfword lanes provide the two four-knot tables. The ordinary gain policies verified here are:

| Mode and gate | Four raw gain bytes | Factor input and choice |
| --- | --- | --- |
| Mode 0, calibration +0x1fb other than 1 | +0x1cb, +0x1cd, +0x1cf, +0x1d1 | Factor 255 |
| Mode 0, +0x1fb and +0x1ff both 1 | Same as mode 0 | Source u16 +0x9e against knots `low16(source[+0xa0] + calibration[+0x204])` and calibration u16 +0x202, with stock halfword ordinates 0 and 255 |
| Mode 0, +0x1fb equals 1, +0x1ff other than 1 | Same as mode 0 | Source u16 +0x9e against four halfword knots at `0x64332340+0x88` and four calibration bytes at +0x1eb |
| Mode 1, calibration +0x1fc other than 1 | +0x1cc, +0x1ce, +0x1d0, +0x1d2 | Factor 255 |
| Mode 1, +0x1fc equals 1 | Same as mode 1 | Source u16 +0xa2 against four halfword knots at `0x64332340+0x32` and four calibration bytes at +0x1ef |

The table clamps below and above its physical knot interval. Within an interval the native interpolation rounds the signed linear increment to nearest, with a half tie rounded away from zero relative to the lower-key endpoint. The fixture crosses both stored knot directions, keys on and around all four knots, and mixed positive and negative ordinate slopes. The two-knot fixture independently tests a wrapped first-knot halfword. Mode-zero subtype two uses the ordinary per-color fallback when calibration +0x1d5 is not exactly one. This packet verifies the fallback with +0x1d5 zero and distinct +0x1e1 values.

The four published bytes at destination +0x100 through +0x103 are `floor(factor × raw_gain / 255)`. The code observer checks all four original divider operands and the original table dispatcher inputs. The independent oracle compares the complete output page. It also checks the staged coefficient curves at the actual pre-bank decision instruction `0x6398ba28`: source +0x122 controls four 32-byte curves from calibration ordinates at +0x310 and their separate knots at +0x410. Source +0xf0 exactly one enables the native descending remap, which uses `q,r = divmod(scale × index,31)` and signed interpolation truncated toward zero. At scale 31 the curve is preserved.

The fixture uses source selector +0x64 equal to four and calibration +0x1d5 zero. On this normal branch the original child `0x63984d00` fills four 32-entry banks. Source +0x123 zero produces 4,096 in every lane. The verified active precomputed path uses coefficient byte +0x13d negative and outputs each precomputed halfword capped at 16,383. Both stock Q12 helper selections execute with the coefficient multiplied by unity. The full caller replay preserves the input source, coefficient and calibration pages and validates the actual resume PC, SP and r4–r11. The residual r0 matches the former private clearing address on the unity route and the final capped halfword on the active route.

## Profile, scope and ownership

Per extraction and profile, both sites reproduce **1,740 returns each**, or 3,480 total. Each site covers 340 mode-zero four-knot, 340 mode-one four-knot, 340 mode-zero two-knot, 680 plain and 40 subtype-two fallback cases. They include 696 active precomputed bank returns, 1,392 curve-enabled returns and 696 in-place remaps per site. The independent data model predicts 31,680 capped precomputed halfwords per site. The maximum measured path is 20,533 instructions against a 25,000-instruction bound.

A continuous code-only profile records the original operands, entry and post-gain memory. A fresh zero-hook VM runs each whole caller window without interruption. Another zero-hook VM stops only at the genuine pre-bank boundary, checks the intermediate page and resumes to the real caller continuation. Both extracts and all three profiles produce matching payload digests. The replay observes 191 of the 239 decoded native owner instruction sites. The index span includes trailing material. The internal TBB table is counted as data.

The subtype-two uniform four-channel override with both calibration controls asserted, the other parent bank families, and the post-bank level-selection continuation remain open. On the measured selector-four path, the positive-generator bank modes outside the precomputed fixture also remain open. These are legitimate ordinary numerical cases that keep the fixed owner DECOMPILED. Diagnostic selectors and their repair continuations remain outside the experiment.

The two exact [E2305](2305-avcam-yc-shading-center-bank-layouts.md) writers `0x6398b17c` and `0x6398c1a0` already hold SPEC_READY at both pins. Their common E2305 blob `28823d4fb5fc90f9437d23d7a18ef7210f4a31f7` explicitly covers the layout, overwrite and retained auxiliary contracts. They receive no replay or credit in this packet.

The corrected [E2450](2450-avcam-makernote-parent-field-windows.md) index identifies `0x6398b7d8` as one exact 786-byte S9R prologue, with exactly the two native incoming BLs. Its measured native instruction span ends at `0x6398ba92`. The indexed extent and native span each occur once in the stock bytes. The exact pin audit searches even/odd aliases, decimal equivalents and row/body hashes at `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and `ce54bbd2759861c8ee67e2d3f8e63e2b9913700d`. [E1946](1946-avcam-yc-shading-curve-interpolation.md) records LOCATED, [E2115](2115-avcam-yc-shading-gains-and-unity-banks.md) records LOCATED → DECOMPILED, and [E2155](2155-avcam-s9r-accounting-reconciliation.md) and [E2462](2462-avcam-pre-batch-function-counter-reconciliation.md) reconcile those manual credits. Structured hits cite it as a different owning row's callee. The new evidence leaves both the target's existing grade and the separately documented coefficient-bank grades intact.

The initial replay omitted a stock caller literal page. Including that read-only page allowed the original caller to execute. The initial mode-one oracle also omitted the three-byte adjustment of the ordinate pointer. Checking the native divider arguments established calibration +0x1ef as the base of that four-knot table.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in shading_gain_knots; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `shading_gain_knots.py` | `15661579317afa24b68b674d6406c72ba842fde437f29b9fa07e2b3cd403f37b` |

## shading_gain_knots.py

```python
"""Verify original lens-shading gain and selected bank routes from both stock calls."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack,pack_into,unpack_from
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256,verify_index
from tools.research import avcam_shards as shards

BASE=0x635c6000
CAL=0x64335c58
COEFF=0x6441d848
KNOTS=0x64332340
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
STACK=0x22000000
PRIVATE=STACK+0x1000
SP=STACK+0x700
ENTRY=0x6398b7d8
SIZE=786
END=0x6398ba92
BANK=0x63984d00
DIV=0x635d9da0
BRACKET=0x63d40d20
GAIN_TABLE=0x63e63156
CURVE=0x639488e8
MODE0_TABLE=KNOTS+0x88
MODE1_TABLE=KNOTS+0x32
CHECK=0x6398ba28
WINDOWS=((0x6398cc08,0x6398cc16,0x6398cc1a,0x6398cbe4,0x18c,8),
         (0x6398d392,0x6398d396,0x6398d39a,0x6398d2bc,0x194,0x10))
CODE=((ENTRY,END),(0x63d40d10,0x63d40daa),(CURVE,0x6394896e),
      (0x6394897a,0x63948980),(0x63948988,0x63948a24),(0x639834e4,0x63983530),
      (0x635d9b28,0x635da022),(BANK,0x63984d6a),(0x63984e64,0x63985030),
      (0x63985b2e,0x63985b34),(0x63ab877c,0x63ab8800),(0x63d44cd6,0x63d44d02))
FORBIDDEN={0x6393ff0c,0x6398b832,0x6398b8fe,0x6398ba6a}
GAINS=((0,4,63,255),(255,201,7,1))
ASC=(100,351,601,800)
DESC=ASC[::-1]


def stock(image,address,size):
    assert BASE<=address and address+size<=BASE+len(image)
    return image[address-BASE:address-BASE+size]


def trunc(v,d):
    return (-1 if v<0 else 1)*(abs(v)//d)


def interpolate(knots,ordinates,key):
    # The increasing-key bracket is independent of the stored direction.
    points=sorted(zip(knots,ordinates))
    if len(points)==2 and points[0][0]==points[1][0]:
        return ordinates[int(key>=knots[0])]
    if key<=points[0][0]:
        return points[0][1]
    if key>=points[-1][0]:
        return points[-1][1]
    for (x0,y0),(x1,y1) in zip(points,points[1:]):
        if x0<=key<x1:
            change=(key-x0)*(y1-y0)
            q,r=divmod(abs(change),x1-x0)
            return y0+(-1 if change<0 else 1)*(q+int(2*r>=x1-x0))
    raise AssertionError(key)


def cases():
    modes=((0,"plain"),(1,"plain"),(0,"two"),(0,"four"),(1,"four"))
    keys=(0,99,100,101,224,225,349,350,351,352,599,600,601,799,800,801,65535)
    for (mode,route),key,direction,profile,salt in product(modes,keys,(0,1),range(5),(0,1)):
        yield mode,route,key,direction,profile,salt
    # Mode-zero subtype two tests both ordinary per-color fallback predicates.
    for override,subflag,profile,salt in product((0,1),(0,2),range(5),(0,1)):
        yield 0,"subtype",351,override,profile,2*salt+subflag


def data(image,site,case):
    mode,route,key,direction,profile,salt=case
    _,_,stop,_,src_off,dst_off=site
    source=bytearray([0x69])*0x134
    stack=bytearray([0x54])*4096
    cfg=bytearray(stock(image,CAL&~4095,8192))
    knots_data=bytearray(stock(image,KNOTS&~4095,4096))
    coeff=bytearray(stock(image,COEFF&~4095,4096))
    c,k,cx=(CAL&4095,KNOTS&4095,COEFF&4095)
    knot4=DESC if direction else ASC
    if mode==1:
        knot4=ASC if direction else DESC
    for offset,values in ((0x88,knot4 if mode==0 else ASC),(0x32,knot4 if mode==1 else DESC)):
        pack_into("<4H",knots_data,k+offset,*values)
    gains=GAINS[salt&1]
    for j in range(4):
        cfg[c+0x1cb+2*j]=GAINS[salt&1][j]
        cfg[c+0x1cc+2*j]=GAINS[(salt&1)^1][j]
    if mode:
        gains=GAINS[(salt&1)^1]
    ord4=(0,250,81,255) if salt&1==0 else (255,7,213,0)
    for offset in (0x1eb,0x1ef):
        cfg[c+offset:c+offset+4]=bytes((11,9,7,5))
    base_ord=0x1ef if mode else 0x1eb
    cfg[c+base_ord:c+base_ord+4]=bytes(ord4)
    cfg[c+0x1fb]=int(mode==0 and route in ("two","four"))
    cfg[c+0x1fc]=int(mode==1 and route=="four")
    cfg[c+0x1ff]=int(route=="two")
    cfg[c+0x1d5]=0
    cfg[c+0x1e1]=direction if route=="subtype" else 0
    cfg[c+0x1e4]=253
    # Source +0xa0 and calibration +0x204 deliberately overflow on one profile.
    pack_into("<HH",cfg,c+0x202,600,200 if not direction else 65500)
    first_part=65436 if not direction else 136
    two_knots=((first_part+int.from_bytes(cfg[c+0x204:c+0x206],"little"))&65535,600)
    key8=(8,12,14,16,260)[profile]
    curve_on=profile!=0
    remap=(0,0,1,1,1)[profile]
    remap_scale=(0,31,15,0,31)[profile]
    active_bank=profile in (1,3)
    for off,value in ((0x64,4),(0x7c,2 if route=="subtype" else 0),(0x80,mode),(0xf0,remap)):
        pack_into("<I",source,off,value)
    source[0x122]=int(curve_on)
    source[0x123]=0x80*int(active_bank)
    pack_into("<3H",source,0x9e,key,first_part,key)
    pack_into("<H",source,0x126,key8)
    cfg[c+0x424]=remap_scale
    cfg[c+0x26a]=1 if salt&1 else 0
    curves_knots=((8,16),(16,8),(14,14),(4,260))
    pack_into("<8H",cfg,c+0x410,*(v for pair in curves_knots for v in pair))
    ordinates=bytes((salt*71+i*37+(i//64)*3)%256 for i in range(256))
    cfg[c+0x310:c+0x410]=ordinates
    coeff[cx+0x13d]=0x80
    bank_grid=(0,1,2047,4095,4096,4097,8191,16383,16384,32768,65535)
    bank_grid=tuple(bank_grid[(i+salt*3)%len(bank_grid)] for i in range(128))
    pack_into("<128H",coeff,cx+0x10,*bank_grid)
    gain=(interpolate(two_knots,(0,255),key) if route=="two" else
          interpolate(knot4,ord4,key) if route=="four" else 255)
    source_base,dest_base=SP+src_off,SP+dst_off
    pack_into(f"<{len(source)}s",stack,source_base-STACK,bytes(source))
    stage=stack.copy()
    gain_values=tuple(gain*v//255 for v in gains)
    stage[dest_base-STACK+0x100:dest_base-STACK+0x104]=bytes(gain_values)
    if curve_on:
        curve=bytearray(interpolate(curves_knots[i//32],ordinates[2*i:2*i+2],key8) for i in range(128))
        if remap==1 and remap_scale<31:
            for start in range(0,128,32):
                for i in range(31,-1,-1):
                    q,r=divmod(i*remap_scale,31)
                    lo,hi=curve[start+q:start+q+2]
                    curve[start+i]=lo+trunc((hi-lo)*r,31)
        stage[dest_base-STACK+0x104:dest_base-STACK+0x184]=curve
    expected=stage.copy()
    bank_result=tuple(min(16383,t) for t in bank_grid) if active_bank else (4096,)*128
    pack_into("<128H",expected,dest_base-STACK,*bank_result)
    regs=[0xda200000+i for i in range(13)]
    regs[4]=PRIVATE+0x300
    saved=regs[4:12]
    if site==WINDOWS[0]:
        saved[1]=unpack_from("<I",stock(image,0x6398d184,4))[0]
        saved[2]=regs[4]+0xc
    return (stack,stage,expected,cfg,knots_data,coeff,regs,saved,gain_values,gain,gains,active_bank,
            bank_result,source_base,dest_base,stop|1)


def replay(image,site,profile):
    start,call,stop,_,_,_=site
    observe=profile=="code"
    spans=((start,stop),*CODE)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code={p for lo,hi in spans for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    literal={0x6398d000,0x645a9000,0x645aa000,0x645ac000,0x63e63000,CAL&~4095,
             (CAL&~4095)+4096,COEFF&~4095,KNOTS&~4095}
    for page in code | literal:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in code else 0))
        vm.mem_write(page,stock(image,page,min(4096,BASE+len(image)-page)))
    for page in (STACK,PRIVATE):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    seen=set()
    trace,entry_args,divider,checkpoint,bank_call,brackets=[],[],[],[],[],[]
    if observe:
        def code_hook(vm,pc,width,_):
            assert any(lo<=pc and pc+width<=hi for lo,hi in spans),hex(pc)
            assert pc not in FORBIDDEN,hex(pc)
            trace.append(pc)
            if pc==ENTRY:
                entry_args.append((vm.reg_read(REG[0]),vm.reg_read(REG[1]),vm.reg_read(a.UC_ARM_REG_LR)))
            elif pc==DIV and vm.reg_read(a.UC_ARM_REG_LR)&~1 in (0x6398b916,0x6398b924,0x6398b932,0x6398b940):
                divider.append((vm.reg_read(REG[0]),vm.reg_read(REG[1])))
            elif pc==CHECK:
                checkpoint.append(bytes(vm.mem_read(SP,0x900)))
            elif pc==BANK:
                bank_call.append((vm.reg_read(REG[0]),vm.reg_read(REG[1]),vm.reg_read(a.UC_ARM_REG_LR)))
            elif pc==BRACKET:
                brackets.append((vm.reg_read(REG[1]),vm.reg_read(REG[2])))
        def fault(vm,kind,address,size,value,_):
            print(f"Unmapped access kind {kind} address {address:#x} PC {vm.reg_read(a.UC_ARM_REG_PC):#x}",file=sys.stderr)
            return False
        vm.hook_add(u.UC_HOOK_CODE,code_hook)
        vm.hook_add(u.UC_HOOK_MEM_INVALID,fault)
    digest=sha256()
    counts=Counter()
    longest=0
    for case in cases():
        stack,stage,expected,cfg,knots_data,coeff,regs,saved,gain_values,gain,gains,active_bank,            bank_result,source,dest,link=data(image,site,case)
        mode,route,key,direction,profile_id,salt=case
        for addr,value in ((STACK,stack),(CAL&~4095,cfg),(KNOTS&~4095,knots_data),(COEFF&~4095,coeff),
                           (PRIVATE,bytes([0xa3])*4096)):
            vm.mem_write(addr,bytes(value))
        for group in (trace,entry_args,divider,checkpoint,bank_call,brackets):
            group.clear()
        vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,0x13000001)
        for reg,value in zip(REG,regs):
            vm.reg_write(reg,value)
        if profile=="checkpoint":
            vm.ctl_flush_tb()
            vm.emu_start(start|1,CHECK,count=25000)
            assert vm.reg_read(a.UC_ARM_REG_PC)==CHECK
            assert vm.mem_read(SP,0x900)==stage[SP-STACK:]
            vm.emu_start(CHECK|1,stop,count=20000)
        else:
            vm.emu_start(start|1,stop,count=25000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==stop and vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(reg) for reg in REG[4:12]]==saved
        want_r0=bank_result[-1] if active_bank else SP-64-376+0x48
        assert vm.reg_read(REG[0])==want_r0,(case,hex(vm.reg_read(REG[0])),hex(want_r0))
        produced=vm.mem_read(SP,0x900)
        assert produced==expected[SP-STACK:],(case,[(hex(i),b,c) for i,(b,c) in
                        enumerate(zip(produced,expected[SP-STACK:])) if b!=c][:30])
        assert vm.mem_read(STACK,SP-STACK-0x300)==stack[:SP-STACK-0x300]
        if site==WINDOWS[0]:
            expected_priv=bytearray([0xa3])*4096
            pack_into("<I",expected_priv,0x300,regs[3])
            assert vm.mem_read(PRIVATE,4096)==expected_priv
        else:
            assert vm.mem_read(PRIVATE,4096)==bytes([0xa3])*4096
        for addr,value in ((CAL&~4095,cfg),(KNOTS&~4095,knots_data),(COEFF&~4095,coeff)):
            assert vm.mem_read(addr,len(value))==value
        if observe:
            assert checkpoint==[stage[SP-STACK:]], (case, "gain/curve checkpoint")
            assert entry_args==[(source,dest,link)]
            assert bank_call==[(source,dest,0x6398ba7d)]
            assert divider==[(gain*v,255) for v in gains],(case,divider,gain,gains)
            if route in ("two","four"):
                addr=(SP-64+0x14 if route=="two" else MODE1_TABLE if mode else MODE0_TABLE)
                assert brackets[0]==(addr,key)
            assert len(brackets)==(route in ("two","four"))+4*(profile_id!=0)
            longest=max(longest,len(trace))
            seen.update(trace)
        counts["cases"]+=1
        counts[f"mode_{mode}_{route}"]+=1
        counts["active_precomputed_bank" if active_bank else "unity_bank"]+=1
        counts["curve_enabled"]+=profile_id!=0
        counts["curve_remapped"]+=profile_id in (2,3)
        counts["bank_clipped_halfwords"]+=sum(x==16383 for x in bank_result)
        counts["gain_zero"]+=gain==0
        counts["gain_unity"]+=gain==255
        digest.update(stage[SP-STACK:])
        digest.update(produced)
    return {"counts":dict(counts),"digest":digest.hexdigest(),"observed_max":longest,
            "observed_pcs":list(map(hex,sorted(seen)))}


def audit(image,index):
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    assert stock(image,0x645a99a8,4)==pack("<I",CAL)
    assert stock(image,0x645aa864,4)==pack("<I",KNOTS)
    assert stock(image,GAIN_TABLE,4)==pack("<HH",0,255)
    with shards._connect(Path(index)) as c:
        signals=shards._signals(c)
    domains=shards._propagate(shards._own_domains(signals),signals)
    assert domains.get(ENTRY,"9R")=="9R"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select * from function where va in (?,?)",(ENTRY,ENTRY|1)).fetchall()==[(ENTRY,SIZE,"code","prologue")]
        assert db.execute("select * from call_edge where callee_va in (?,?) order by 1",(ENTRY,ENTRY|1)).fetchall()==[
            (site,owner,ENTRY,"bl") for _,site,_,owner,_,_ in WINDOWS]
        for _,site,_,_,_,_ in WINDOWS:
            bl,=md.disasm(stock(image,site,4),site)
            assert (bl.mnemonic,bl.op_str)==("bl",f"#{ENTRY:#x}")
    row=stock(image,ENTRY,SIZE)
    body=stock(image,ENTRY,END-ENTRY)
    assert image.count(row)==image.count(body)==1
    # The TBB table is inline data and has no owning instruction sites.
    pcs=[i.address for lo,hi in ((ENTRY,0x6398ba32),(0x6398ba38,END))
         for i in md.disasm(stock(image,lo,hi-lo),lo)]
    return {"entry":hex(ENTRY),"index_size":SIZE,"shard":"9R","row_sha256":sha256(row).hexdigest(),
            "body_sha256":sha256(body).hexdigest(),"body_pcs":list(map(hex,pcs))}


def main(image_arg,index):
    image=Path(image_arg).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    row=audit(image,index)
    report={"image":IMAGE_SHA256,"index":logical,"rows":{hex(ENTRY):row},"windows":{}}
    covered=set()
    for site in WINDOWS:
        obs,ctl,checkpoint=(replay(image,site,p) for p in ("code","full","checkpoint"))
        assert all(obs[field]==ctl[field]==checkpoint[field] for field in ("counts","digest"))
        report["windows"][hex(site[1])]={"observed":obs,"hook_free":ctl,"hook_free_checkpoint":checkpoint}
        covered.update(obs["observed_pcs"])
    row["unvisited_pcs"]=sorted(set(row["body_pcs"])-covered)
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions for the replay checks")
    main(*sys.argv[1:])
```
