# E2572 — Selector-three lens-shading banks from five steering values

The sole candidate is S9R fixed row `0x63986946` (770 bytes), reached at its native entry `0x63986940` by BL `0x6398ba56` from `CalcLensShdGainAdj` (`0x6398b7d8`). The six-byte prefix is original code and is executed. The native body ends at `0x63986c22` exclusive. Both spans occur once in the stock bytes. The two pins, `3f861ca7` and `71a533c0`, book DECOMPILED for precisely this row through [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md). The evidence supports SPEC_READY for the local numerical row. Its parent, lower-level callees, and [E2112](2112-avcam-yc-shading-grid-level-selection.md)'s existing post-bank level owner receive no credit.

## Local calculation

See `selector_three.py` for fixture offsets, operand assertions and the independent integer oracle. Input arguments are a source record and a separate writable destination. Source bytes `+0xd4…+0xd8` supply signed steering. When stock flag `0x64493a1a` equals 1, the five packaged addresses identified by the original literal slots supply steering instead. The override conversion leaves 128 positive and subtracts 256 only above 128. Local source conversion treats 128 as −128. Calibration byte `+0x1ea` sets weight capped at 16. The first three steering terms multiply by 16 minus weight and the last two by weight. Each product saturates individually to [−256, 256]. Name those terms `x0,x1,y0,x2,y2` in input order.

The four resulting horizontal/vertical pairs are `(x0+x2,y0+y2)`, `(x2,y2)`, `(x2,y2)`, and `(x1+x2,y0+y2)`. Horizontal sign chooses a 32-entry unsigned halfword primary row from calibration offsets 0 or 0x40. The sign pair chooses a 32-entry unsigned byte vertical row from offsets 0x80, 0xa0, 0xc0 or 0xe0, with 0x40 for negative horizontal and 0x20 for negative vertical. Zero takes the nonnegative side. Let H and V be the corresponding absolute coordinates. Every raw cell is computed as

```text
factor = 64 + arithmetic_shift_right(V * (vertical - 64), 8)
raw = low16(4096 + arithmetic_shift_right(signed32((primary - 4096) * H * factor), 14))
```

Native mix calls write raw banks 0, 1 and 3. The native 64-byte copy from bank 1 to bank 2 takes place between the second and third mix calls. If source byte `+0x122` is nonzero, every cell in all four banks is replaced by `min(16383, (raw * curveByte) >> 7)`, using the corresponding unsigned byte of the destination curve bank at `+0x104`. The original scaler call order is cell index outermost and bank index innermost. The observer compares ordered mix and scaler operands and ordered halfword store values and addresses at the original mix and scale instructions. Final raw duplication is also tested with modulation disabled. Parent activity at destination `+0x100…+0x183` is checked separately against its staged gains and curve bytes. The selector-3 routine reaches the real return at `0x6398ba5a`.

## Original callers and boundary

The two original caller windows begin at `0x6398cc08` and `0x6398d392`; their BLs at `0x6398cc16` and `0x6398d396` reach the original parent and the native windows resume at `0x6398cc1a` and `0x6398d39a`. Execution starts with bounded fixture inputs in the callers' stack frame. Parent mode and gain take the common fixed-gain branch and selector 3. The two-point curve input is set to an exact endpoint for transparent independent prediction. The calibration level gate is driven through bypass and the original BL `0x6398ba88`. On the latter, E2112 owner `0x639835c8` is exercised with inactive states 0/2 and active state 1 on each grid family. The level oracle uses the stock grids and threshold ramp and predicts the two source outputs. Its external routed write is held inactive at the original mode byte. Producing the input records, calibrating an actual lens, other parent gain/curve behaviors, and the post-level external routed output lie outside the fixture. The local selector-3 calculation consumes the exposed signed steering, unsigned calibration table cells and optional curve cells regardless of their producer.

Two independent source extracts each supply hash-checked original code. A code-only observer checks native PCs, original arguments, caller links, local bank stores and the pre-level snapshot. The full control runs in fresh Unicorn state with zero hooks, reaches the same caller resume and checks stack, preserved registers, result patches and canaries. A second zero-hook control stops at the child return using the emulator's end address, checks the pre-level snapshot, then resumes to the caller stop. No service returns, handler substitutions, device accesses or firmware writes are involved.

## Results

Each caller window runs 3,360 cases per extract and profile. Each set includes 1,120 override-source cases, 840 capped-weight cases and 1,680 modulated cases with 53,780 clipped cells. It includes 672 skipped level calls, 1,344 inactive and 1,344 active calls. The maxima are 7,698 and 7,695 observed instructions in the two windows. The code profiles reached all 264 instructions of the fixed owner's native body, including both signed saturation directions, zero/nonnegative and negative quadrants, weight saturation, curve bypass and application. The two hook-free profiles match the observed numerical digests separately at each caller site.

The indexed row SHA-256 is `51deaa0fb6b99d36b3c3b22d1442327e8dcb1ea519af29247388c5966c96f189`. The native body SHA-256 is `49167586eaed8cded3f4f3ec250d7d96963999ff9ef04c351bb5820ab56000c4`. Exact alias and hash searches at both pins find the E7020 owning record plus an [E7001](7001-avcam-call-dag-function-contracts-batch-1.md) reference to this owner as a caller. No exact manual booking appears at either pin.

The first development check incorrectly expected the post-bank level call to consume r1 as an argument and the first scaler-operand check walked bank first. The final model validates the live level input in r0 and follows the original cell-first order when comparing scaler operands. The raw and scaled output arrays are compared independently of that call order.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in selector_three; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `selector_three.py` | `931a4b84d246278c09dc67bc5c5a7d31d0e3364fe320a9992909965992e3aa4e` |

## selector_three.py

```python
"""Verify the stock selector-3 lens shading banks and their post-bank level handoff."""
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
LEVEL_MODE=0x6433bc70
FLAG=0x64493a1a
OVERS=(0x64493a09,0x64493a14,0x644939fe,0x644939fb,0x64493a05)
SLOTS={0x645a99a8:CAL,0x645a8420:LEVEL_MODE,0x645a6b70:FLAG,
       0x645a894c:OVERS[0],0x645ac9a0:OVERS[1],0x645ac75c:OVERS[2],
       0x645a3bf4:OVERS[3],0x645a3320:OVERS[4]}
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
STACK=0x22000000
PRIVATE=STACK+0x1000
SP=STACK+0x700
ENTRY,KEY,END,SIZE=0x63986940,0x63986946,0x63986c22,770
PARENT=0x6398b7d8
BANK_CALL,BANK_STOP,LEVEL_CALL,LEVEL=0x6398ba56,0x6398ba5a,0x6398ba88,0x639835c8
MIX,MODULATE=0x63d44a28,0x63d44cc2
SCALE_STORES={0x63986be6:0,0x63986bf4:0x40,0x63986c06:0x80,0x63986c12:0xc0}
WINDOWS=((0x6398cc08,0x6398cc16,0x6398cc1a,0x6398cbe4,0x18c,8),
         (0x6398d392,0x6398d396,0x6398d39a,0x6398d2bc,0x194,0x10))
CODE=((ENTRY,END),(PARENT,0x6398ba92),(0x63d40d10,0x63d40daa),
      (0x639488e8,0x6394896e),(0x6394897a,0x63948980),(0x63d44a28,0x63d44a56),
      (0x63d44cc2,0x63d44cd6),(0x635d9b28,0x635da022),(0x63ab8098,0x63ab82d8),
      (0x639835c8,0x63983708),(0x63983708,0x6398375c))
FORBIDDEN={0x6393ff0c,0x6398b832,0x6398b8fe,0x6398ba6a}
POINTS=((0,0,0,0,0),(127,120,99,126,126),(129,136,157,130,130),
        (16,240,128,240,16),(240,16,128,16,240),(3,254,15,250,242),
        (200,127,16,63,240))
LEVEL_CASES=((0,0,0,0),(1,0,0,0),(1,0,255,0),(1,1,1,0),(1,1,1,16))
GRIDS={16:(0x63f2c09d,0x63f2c0e9,15),0:(0x63f2c0bd,0x63f2c073,10)}
RAMP=0x63e6315a


def stock(image,address,size):
    assert BASE<=address and address+size<=BASE+len(image)
    return image[address-BASE:address-BASE+size]


def signed(x,n):
    half=1<<(n-1)
    return ((x+half)&((half<<1)-1))-half


def trunc(value,divisor):
    return (-1 if value<0 else 1)*(abs(value)//divisor)


def level_oracle(image,mode,coeff):
    positions,weights,cap=GRIDS[mode]
    samples=[]
    for q,w in zip(stock(image,positions,32),stock(image,weights,32)):
        v=coeff[cap] if q>=cap else ((256-w)*coeff[q]+w*coeff[q+1]+128)//256
        samples.append((16384-v)&65535)
    column=(31*9+5)//10
    sample=samples[column]
    for level in range(13,0,-1):
        offset=2*(32*(level-1)+column)
        high,=unpack_from("<H",stock(image,RAMP+offset,2))
        if sample>=high:
            continue
        low,=unpack_from("<H",stock(image,RAMP+offset+64,2))
        return level-int(high>low and (trunc(16*(sample-low),high-low)&65535)>8)
    return 0


def cases():
    yield from product(POINTS,(0,1,7,8,15,16,17,255),(0,1,2),(0,1),
                       LEVEL_CASES,(0,1))


def fixture(image,site,row):
    values,weight,flags,curves,level_case,salt=row
    level_gate,level_active,level_mark,level_mode=level_case
    _,_,stop,_,src_off,dst_off=site
    source,dest=SP+src_off,SP+dst_off
    src=bytearray([0x69])*0x134
    stack=bytearray([0x54])*4096
    cfg=bytearray(stock(image,CAL&~4095,8192))
    control=bytearray(stock(image,FLAG&~4095,4096))
    c=CAL&4095
    cfg[c+0x1d5]=level_gate
    cfg[c+0x1fb]=0
    cfg[c+0x1ea]=weight
    cfg[c+0x2b2]=0
    curve_bytes=bytes((salt*71+37*i+(i//64)*3)%256 for i in range(128))
    cfg[c+0x310:c+0x410]=bytes(x for y in curve_bytes for x in (y,(y+23)&255))
    pack_into("<8H",cfg,c+0x410,*((300,600)*4))
    coefficients=tuple((salt*6200+3219*i+weight*197)%22000-4000 for i in range(16))
    pack_into("<16h",src,0xa4,*coefficients)
    for off,value in ((0x64,3),(0x7c,0),(0x80,0),(0xf0,0)):
        pack_into("<I",src,off,value)
    for off,value in ((0xcc,level_mode),(0xc4,level_mark),(0xda,level_active),(0x122,curves)):
        src[off]=value
    pack_into("<H",src,0x126,0)
    src[0xd4:0xd9]=bytes(values if flags!=1 else tuple((value+73)&255 for value in values))
    control[FLAG&4095]=flags
    for i,addr in enumerate(OVERS):
        control[addr&4095]=values[i] if flags==1 else (values[i]+77)&255
    for i,gain in enumerate((255,17,151,3)):
        cfg[c+0x1cb+2*i]=gain
    # Distinct signed displacement gains and unsigned primary bank coefficients.
    for quadrant in range(4):
        for i in range(32):
            coef=(0,4095,4096,4097,16383,65535,32768,36107)
            if quadrant<2:
                pack_into("<H",cfg,c+quadrant*64+2*i,coef[(i+3*quadrant+salt)%len(coef)])
            for j in (0x80,):
                cfg[c+j+quadrant*32+i]=(i*73+quadrant*19+salt*13)&255
    w=min(weight,16)
    shifts=[max(-256,min(256,(v if v<=128 else v-256)*k if flags==1 else signed(v,8)*k))
            for v,k in zip(values,(16-w,16-w,16-w,w,w))]
    x0,x1,y0,x2,y2=shifts
    controls=((x0+x2,y0+y2),(x2,y2),(x2,y2),(x1+x2,y0+y2))
    outputs=[]
    raw_outputs=[]
    scale_args=[]
    for channel,(h,v) in enumerate(controls):
        hb=0x40 if h<0 else 0
        vb=(0xc0 if h<0 else 0x80)+(0x20 if v<0 else 0)
        for i in range(32):
            primary,=unpack_from("<H",cfg,c+hb+2*i)
            vertical=cfg[c+vb+i]
            weight_factor=64+((abs(v)*(vertical-64))>>8)
            result=(4096+(signed((primary-4096)*abs(h)*weight_factor,32)>>14))&65535
            raw_outputs.append(result)
            if curves:
                curve=curve_bytes[32*channel+i]
                scale_args.append((result,curve))
                result=min(16383,(result*curve)>>7)
            outputs.append(result)
    stack[source-STACK:source-STACK+len(src)]=src
    before=stack.copy()
    pack_into("<128H",before,dest-STACK,*outputs)
    before[dest-STACK+0x100:dest-STACK+0x104]=bytes((255,17,151,3))
    if curves:
        before[dest-STACK+0x104:dest-STACK+0x184]=curve_bytes
    after=before.copy()
    level_value=None
    if level_gate:
        level_value=level_oracle(image,level_mode,coefficients) if level_active else 0
        after[source-STACK+0xcd]=level_value
        pack_into("<I",after,source-STACK+0xd0,1 if level_active else 2 if level_mark else 0)
    regs=[0xda200000+i for i in range(13)]
    regs[4]=PRIVATE+0x300
    saved=regs[4:12]
    if site==WINDOWS[0]:
        saved[1]=unpack_from("<I",stock(image,0x6398d184,4))[0]
        saved[2]=regs[4]+0xc
    return (stack,before,after,cfg,control,regs,saved,outputs,raw_outputs,controls,scale_args,source,dest,level_value,stop|1)


def replay(image,site,profile):
    start,root_call,stop,_,_,_=site
    observe=profile=="code"
    spans=((start,stop),*CODE)
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code={p for lo,hi in spans for p in range(lo&~4095,(hi+4095)&~4095,4096)}
    literal={0x6398d000,0x63e63000,0x63e64000,0x63f2c000,CAL&~4095,
             (CAL&~4095)+4096,FLAG&~4095,LEVEL_MODE&~4095,*(slot&~4095 for slot in SLOTS)}
    for page in code | literal:
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in code else 0))
        vm.mem_write(page,stock(image,page,min(4096,BASE+len(image)-page)))
    for page in (STACK,PRIVATE):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(LEVEL_MODE+0x1f,b"\0")
    seen=set()
    trace,root_args,entry_args,mixes,levels,checkpoint,modulates=[],[],[],[],[],[],[]
    stores=[]
    if observe:
        def code_hook(vm,pc,width,_):
            assert any(lo<=pc and pc+width<=hi for lo,hi in spans) and pc not in FORBIDDEN,hex(pc)
            trace.append(pc)
            if pc in (PARENT,ENTRY,LEVEL):
                args=tuple(vm.reg_read(register) for register in REG[:2])
                lr=vm.reg_read(a.UC_ARM_REG_LR)
                (root_args if pc==PARENT else entry_args if pc==ENTRY else levels).append((*args,lr))
            elif pc==MIX:
                sp=vm.reg_read(a.UC_ARM_REG_SP)
                args=tuple(vm.reg_read(register) for register in REG[:4])
                mixes.append((*args,int.from_bytes(vm.mem_read(sp,4),"little")))
            elif pc==MODULATE:
                modulates.append((vm.reg_read(REG[0]),vm.reg_read(REG[1])))
            elif pc==0x63d44a4c:
                stores.append((vm.reg_read(REG[4])+vm.reg_read(REG[5]),vm.reg_read(REG[6])&65535))
            elif pc in SCALE_STORES:
                stores.append((vm.reg_read(REG[4])+SCALE_STORES[pc],vm.reg_read(REG[0])&65535))
            elif pc==0x63986b66:
                assert vm.reg_read(REG[2])==64
            elif pc==BANK_STOP:
                checkpoint.append(bytes(vm.mem_read(SP,0x900)))
        vm.hook_add(u.UC_HOOK_CODE,code_hook)
    digest=sha256()
    counts=Counter()
    longest=0
    for row in cases():
        stack,before,after,cfg,control,regs,saved,outputs,raw_outputs,controls,scale_args,source,dest,level_value,link=fixture(image,site,row)
        level_gate,level_active,_,_=row[4]
        for addr,value in ((STACK,stack),(CAL&~4095,cfg),(FLAG&~4095,control),(PRIVATE,bytes([0xa3])*4096)):
            vm.mem_write(addr,bytes(value))
        for group in (trace,root_args,entry_args,mixes,levels,checkpoint,modulates,stores):
            group.clear()
        vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,0x13000001)
        for reg,value in zip(REG,regs):
            vm.reg_write(reg,value)
        if profile=="checkpoint":
            vm.ctl_flush_tb()
            vm.emu_start(start|1,BANK_STOP,count=18000)
            assert vm.reg_read(a.UC_ARM_REG_PC)==BANK_STOP
            assert vm.mem_read(SP,0x900)==before[SP-STACK:]
            vm.emu_start(BANK_STOP|1,stop,count=6000)
        else:
            vm.emu_start(start|1,stop,count=18000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==stop and vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(reg) for reg in REG[4:12]]==saved
        result=vm.mem_read(SP,0x900)
        assert result==after[SP-STACK:],(hex(root_call),row,[(hex(i),b,c) for i,(b,c) in
                        enumerate(zip(result,after[SP-STACK:])) if b!=c][:30])
        assert vm.mem_read(STACK,SP-STACK-0x300)==stack[:SP-STACK-0x300]
        p=bytearray([0xa3])*4096
        if site==WINDOWS[0]:
            pack_into("<I",p,0x300,regs[3])
        assert vm.mem_read(PRIVATE,4096)==p
        assert vm.mem_read(CAL&~4095,len(cfg))==cfg
        assert vm.mem_read(FLAG&~4095,len(control))==control
        if observe:
            mix_args=[]
            for channel in (0,1,3):
                h,v=controls[channel]
                hb=0x40 if h<0 else 0
                vb=(0xc0 if h<0 else 0x80)+(0x20 if v<0 else 0)
                mix_args.append((abs(v),CAL+vb,abs(h),CAL+hb,dest+channel*64))
            assert root_args==[(source,dest,link)]
            assert entry_args==[(source,dest,BANK_STOP|1)]
            assert mixes==mix_args,(row,mixes,mix_args)
            expected_scales=[scale_args[32*channel+i] for i in range(32) for channel in range(4)] if row[3] else []
            expected_stores=[(dest+64*c+2*i,raw_outputs[32*c+i])
                             for c in (0,1,3) for i in range(32)]
            if row[3]:
                expected_stores.extend((dest+64*c+2*i,outputs[32*c+i]) for i in range(32) for c in range(4))
            assert stores==expected_stores,(row,stores[:3],expected_stores[:3])
            assert modulates==expected_scales,(row,modulates[:3],expected_scales[:3])
            assert [(a,c) for a,b,c in levels]==([] if not level_gate else [(source,(LEVEL_CALL+4)|1)])
            assert checkpoint==[before[SP-STACK:]]
            longest=max(longest,len(trace))
            seen.update(trace)
        counts["cases"]+=1
        counts["stock_override_controls"]+=row[2]==1
        counts["modulated"]+=row[3]!=0
        counts["weight_clamped"]+=row[1]>16
        counts["level_active"]+=bool(level_gate and level_active)
        counts["level_inactive"]+=bool(level_gate and not level_active)
        counts["level_skipped"]+=not level_gate
        if level_value is not None:
            counts[f"level_{level_value}"]+=1
        counts["bank_clipped_samples"]+=sum(x==16383 for x in outputs) if row[3] else 0
        digest.update(before[SP-STACK:])
        digest.update(result)
    return {"counts":dict(counts),"digest":digest.hexdigest(),"observed_max":longest,
            "observed_pcs":list(map(hex,sorted(seen)))}


def audit(image,index):
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for slot,address in SLOTS.items():
        assert stock(image,slot,4)==pack("<I",address)
    with shards._connect(Path(index)) as c:
        signals=shards._signals(c)
    domains=shards._propagate(shards._own_domains(signals),signals)
    assert domains.get(KEY,"9R")=="9R"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select * from function where va between ? and ?",(ENTRY,KEY|1)).fetchall()==[(KEY,SIZE,"code","prologue")]
        assert db.execute("select * from call_edge where callee_va between ? and ? order by 1",(ENTRY,KEY|1)).fetchall()==[
            (BANK_CALL,PARENT,ENTRY,"bl")]
        for site,target in ((BANK_CALL,ENTRY),(LEVEL_CALL,LEVEL),*((r[1],PARENT) for r in WINDOWS)):
            bl,=md.disasm(stock(image,site,4),site)
            assert (bl.mnemonic,bl.op_str)==("bl",f"#{target:#x}")
    row=stock(image,KEY,SIZE)
    body=stock(image,ENTRY,END-ENTRY)
    assert image.count(row)==image.count(body)==1
    pcs=[i.address for i in md.disasm(body,ENTRY)]
    return {"entry":hex(ENTRY),"index_size":SIZE,"shard":"9R","row_sha256":sha256(row).hexdigest(),
            "body_sha256":sha256(body).hexdigest(),"body_pcs":list(map(hex,pcs))}


def main(image_arg,index):
    image=Path(image_arg).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    row=audit(image,index)
    report={"image":IMAGE_SHA256,"index":logical,"rows":{hex(KEY):row},"windows":{}}
    covered=set()
    for site in WINDOWS:
        obs,ctl,checkpoint=(replay(image,site,p) for p in ("code","full","checkpoint"))
        assert all(obs[field]==ctl[field]==checkpoint[field] for field in ("counts","digest"))
        report["windows"][hex(site[1])]={"observed":obs,"hook_free":ctl,"hook_free_checkpoint":checkpoint}
        covered.update(obs["observed_pcs"])
    row["unvisited_pcs"]=sorted(set(row["body_pcs"])-covered)
    assert not row["unvisited_pcs"], row["unvisited_pcs"]
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__=="__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions for the replay checks")
    main(*sys.argv[1:])
```
