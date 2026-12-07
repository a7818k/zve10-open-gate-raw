# E2571 — Selector-two lens-shading curves, recursive update and gain application

The original YC lens-shading gain parent at `0x6398b7d8` completes its selector-two route through both original caller continuations. The branch publishes four 32-halfword banks, including its recursive subtype-two formula and optional per-channel gain application. The numerical replay runs neither diagnostics nor external producers.

| Original outer caller | Initial window, original BL, continuation |
| --- | --- |
| `0x6398cbe4` | `0x6398cc08` → `0x6398cc16` → `0x6398cc1a` |
| `0x6398d2bc` | `0x6398d392` → `0x6398d396` → `0x6398d39a` |

Both windows feed the standard staged parent gain and optional curve records from [E2569](2569-avcam-shading-gain-curves-through-both-optical-callers.md). The original TBB at `0x6398ba2e` selects `0x6398ba48` for word selector 2, then calls the native bank entry at `0x63986744` via BL `0x6398ba4c`. The bank returns to `0x6398ba50` with its input SP and nonvolatile registers, and the parent then restores the caller's frame. Full prior parent setup and later caller work are outside the replay.

## Coefficient contract

The native child resolves three stock pointer slots at `0x645a6b70`, `0x645a99a8` and `0x645aa584`. They point to the source-mode byte, calibration record and alternate strength byte respectively. The default strength is signed request byte +0xd9. When the source-mode byte equals 2, the stock alternate treats raw values 129 through 255 as negative, while raw 128 is positive. Both routes clamp strength to ±16. A negative value selects the +0x140 32-halfword curve; zero or a positive value selects +0x100. This yields opposite clamp signs for raw 0x80 on the default and alternate routes.

For ordinary request subtype 0, 1, 3, 4 or 5, use the baseline halfwords at calibration +0x180. Each output before per-channel scaling is the low halfword of

```text
baseline + floor((selected_curve - baseline) * abs(clamped_strength) / 16)
```

All four banks initially receive this result. Subtype 2 instead copies baseline element zero, uses the preceding published value, and computes each later point using a bounded-slope pivot. For baseline elements `before` and `after`, the drop is the low halfword of the logical right shift of the low word of `(before - after) * rate + 128` by 8. The pivot is `max(floor_value, previous_output - drop)`. The same signed interpolation is applied against that pivot. The calibration floor at +0x1be is also the last baseline halfword. This is measured storage aliasing between the prepared fields. The fixtures vary both monotonic and nonmonotonic baseline rows, widths, rates, signs and clamp limits. Initial subtype-two stores occur in bank order 3, 1, 2, 0; later stores use bank order 0, 1, 2, 3.

When request +0x122 is nonzero, the stock child runs a second pass in bank order 1, 2, 0, 3, using the existing parent curve byte for each bank and index. The original numerical leaf returns `min(16383, floor(provisional_halfword * curve_byte / 128))`. The observer checks actual leaf arguments and all ordered bank stores. It bounds every guest store to the banks, the known adjacent gain and curve output window, the local stack frame, or the staging caller’s single four-byte field at private object offset +0x300. Both replay profiles compare the complete staging private object, coefficient, calibration and knot pages to expected final contents. They also check the source mode and override bytes, the full parent output/request slice, original return, SP, preserved registers and the lower stack guard. Local stack scratch within its permitted window has no value-by-value final assertion.

## Scope and next boundaries

The corrected index has one fixed child key at `0x6398674a` (508 indexed bytes). The first six native bytes lie before the indexed prologue. The replay verifies the native incoming BL and packaged slot identities. A separate historical audit found the sole DECOMPILED booking in `linked-decompiled-functions-1.jsonl:987` on both `3f861ca7` and `71a533c0`. All 154 ordinary child instruction starts execute through each genuine parent caller. The distinct out-of-domain subtype diagnostic return remains outside the admitted subtype words 0–5. The evidence supports a scoped **DECOMPILED → SPEC_READY** change for the child alone. The parent stays DECOMPILED.

Each stock extraction produced 1,728 traced returns and 1,728 independent hook-free controls at each of the two outer call sites. Each site contributed 288 recursive subtype-two cases, 864 alternate-strength cases, 1,152 post-scale cases and 368,640 ordered bank stores. The inactive strength source contains the selected byte XOR 0xa5 in each fixture. This makes source selection observable independently of the two conversions of 0x80.

The initial replay omitted a stock caller literal page. The two final extractions map that page and check the resulting parent returns.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). Also save the shared `shading_gain_knots.py` program from [E2569](2569-avcam-shading-gain-curves-through-both-optical-callers.md) in `PACKET`. From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in selector_two; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `selector_two.py` | `abbda1b1a4601e9fb3f06932f9524db0d7c24f35ce4931ae2e82fd194236501c` |

## selector_two.py

```python
"""Verify the original selector-two YC shading coefficient bank and parent return."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3,sys
from struct import pack_into,unpack_from

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a

from index_identity import IMAGE_SHA256,verify_index
import shading_gain_knots as p

CHILD,KEY,END=0x63986744,0x6398674a,0x6398692c
MODE,OVERRIDE=0x64493a1a,0x644939fc
SCALE=0x63d44cc2
CODE=p.CODE[:7]+((CHILD,0x6398689a),(0x639868d6,END),(SCALE,0x63d44cd6))
MASK=0xffffffff

def model(baseline,curve,strength,subtype,floor,rate):
    weight=min(16,abs(strength))
    if subtype!=2:
        return [(base+(value-base)*weight//16)&65535 for base,value in zip(baseline,curve,strict=True)]
    y=baseline[0]
    out=[y]
    for before,after,value in zip(baseline,baseline[1:],curve[1:],strict=False):
        drop=((((before-after)*rate+128)&MASK)>>8)&65535
        pivot=max(floor,y-drop)
        y=(pivot+(value-pivot)*weight//16)&65535
        out.append(y)
    return out

def replay(image,window,traced):
    begin,site,stop,parent,src_off,dst_off=window
    ranges=((begin,stop),)+CODE
    cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={pc&-4096 for lo,hi in ranges for pc in range(lo,hi,2)}
    literals={0x6398d000,0x645a6000,0x645a9000,0x645aa000,0x645ac000,0x63e63000,
              p.CAL&-4096,(p.CAL&-4096)+4096,p.COEFF&-4096,p.KNOTS&-4096,MODE&-4096}
    for page in pages|literals:
        cpu.mem_map(page,4096,5 if page in pages else 1)
        cpu.mem_write(page,p.stock(image,page,min(4096,p.BASE+len(image)-page)))
    for page in (p.STACK,p.PRIVATE):
        cpu.mem_map(page,4096,3)
    calls,scales,stores=[],[],[]
    present=set()
    child_state=[]
    counts=Counter()
    digest=sha256()
    if traced:
        def code(vm,pc,width,_):
            if not any(lo<=pc<pc+width<=hi for lo,hi in ranges) or pc in p.FORBIDDEN:
                raise RuntimeError(f"Outside the qualified numerical paths at {pc:#x}")
            if CHILD<=pc<END:
                present.add(pc)
            if pc==CHILD:
                child_state.append((vm.reg_read(a.UC_ARM_REG_SP),tuple(vm.reg_read(r) for r in p.REG[4:12])))
            elif pc==0x6398ba50:
                assert child_state==[(vm.reg_read(a.UC_ARM_REG_SP),tuple(vm.reg_read(r) for r in p.REG[4:12]))]
            if pc in (p.ENTRY,CHILD,SCALE):
                pair=tuple(vm.reg_read(r) for r in p.REG[:2])
                if pc==SCALE:
                    scales.append(pair)
                else:
                    calls.append((pc,*pair,vm.reg_read(a.UC_ARM_REG_LR)))
        def write(vm,kind,addr,size,val,_):
            if dst<=addr<addr+size<=dst+0x100:
                stores.append((addr-dst,size,val&65535))
                return
            assert (p.SP-0x300<=addr<addr+size<=p.SP or
                    dst+0x100<=addr<addr+size<=dst+0x184 or
                    window==p.WINDOWS[0] and addr==p.PRIVATE+0x300 and size==4), (hex(addr),size)
        cpu.hook_add(u.UC_HOOK_CODE,code)
        cpu.hook_add(u.UC_HOOK_MEM_WRITE,write)
    for mode,subtype,strength_raw,override_mode,profile,row_case in product((0,1),(0,1,2,3,4,5),
                  (0,1,15,16,17,0x7f,0x80,0x81,0xef,0xf0,0xf1,0xff),(0,2),(0,1,2),range(2)):
        case=(mode,"plain",14,0,profile,row_case)
        raw,early,_,cfg,knots,coeff,regs,saved,_,_,_,_,_,src,dst,link=p.data(image,window,case)
        inactive_raw = strength_raw ^ 0xa5
        override_raw = strength_raw if override_mode else inactive_raw
        request_raw = inactive_raw if override_mode else strength_raw
        for data in (raw,early):
            offset=src-p.STACK
            pack_into("<I",data,offset+0x64,2)
            pack_into("<I",data,offset+0x7c,subtype)
            data[offset+0xd9]=request_raw
        strength=strength_raw-(256 if (strength_raw>128 if override_mode else strength_raw>=128) else 0)
        baseline=tuple(32000-900*i if row_case==0 else (i*7001+6000)%65536 for i in range(32))
        grid_pos=tuple((600+i*11777)%65536 for i in range(32))
        grid_neg=tuple((65535-i*1781)%65536 for i in range(32))
        floor,rate=(4000,387) if row_case==0 else (256,65535)
        c=p.CAL&4095
        for off,values in ((0x100,grid_pos),(0x140,grid_neg),(0x180,baseline)):
            pack_into("<32H",cfg,c+off,*values)
        pack_into("<H",cfg,c+0x1be,floor)
        pack_into("<H",cfg,c+0x1c0,rate)
        baseline=(*baseline[:-1],floor)
        base_values=model(baseline,grid_neg if strength<0 else grid_pos,strength,subtype,floor,rate)
        expected=early.copy()
        expected_stores=[]
        expected_calls=[]
        if subtype==2:
            expected_stores.extend((bank*64,2,base_values[0]) for bank in (3,1,2,0))
            expected_stores.extend((bank*64+i*2,2,x) for i,x in enumerate(base_values[1:],1) for bank in range(4))
        else:
            expected_stores.extend((bank*64+i*2,2,x) for i,x in enumerate(base_values) for bank in range(4))
        for i,x in enumerate(base_values):
            for bank in range(4):
                pack_into("<H",expected,dst-p.STACK+64*bank+2*i,x)
        if profile:
            for i,x in enumerate(base_values):
                for bank in (1,2,0,3):
                    weight=early[dst-p.STACK+0x104+32*bank+i]
                    y=min(16383,x*weight//128)
                    expected_calls.append((x,weight))
                    expected_stores.append((64*bank+2*i,2,y))
                    pack_into("<H",expected,dst-p.STACK+64*bank+2*i,y)
        for addr,value in ((p.STACK,raw),(p.PRIVATE,bytes([0xa3])*4096),(p.CAL&-4096,cfg),
                           (p.KNOTS&-4096,knots),(p.COEFF&-4096,coeff),(MODE,bytes((override_mode,))),
                           (OVERRIDE,bytes((override_raw,)))):
            cpu.mem_write(addr,bytes(value))
        for reg,value in zip(p.REG,regs,strict=True):
            cpu.reg_write(reg,value)
        cpu.reg_write(a.UC_ARM_REG_CPSR,0x33)
        cpu.reg_write(a.UC_ARM_REG_SP,p.SP)
        cpu.reg_write(a.UC_ARM_REG_LR,0x13000001)
        calls.clear(); scales.clear(); stores.clear(); child_state.clear()
        cpu.emu_start(begin|1,stop,count=26000)
        assert cpu.reg_read(a.UC_ARM_REG_PC)==stop and cpu.reg_read(a.UC_ARM_REG_SP)==p.SP
        assert [cpu.reg_read(reg) for reg in p.REG[4:12]]==saved
        actual=bytes(cpu.mem_read(p.SP,0x900))
        if actual!=expected[p.SP-p.STACK:]:
            mismatch=[(hex(i),a,b) for i,(a,b) in enumerate(zip(actual,expected[p.SP-p.STACK:])) if a!=b][:16]
            raise RuntimeError(f"{mode,subtype,strength_raw,override_mode,profile,row_case}: {mismatch}")
        assert bytes(cpu.mem_read(p.STACK,0x440))==raw[:0x440]
        private=bytearray([0xa3])*4096
        if window==p.WINDOWS[0]:
            pack_into("<I",private,0x300,regs[3])
        assert bytes(cpu.mem_read(p.PRIVATE,4096))==private
        assert bytes(cpu.mem_read(p.COEFF&-4096,len(coeff)))==coeff
        assert bytes(cpu.mem_read(MODE,1))==bytes((override_mode,))
        assert bytes(cpu.mem_read(OVERRIDE,1))==bytes((override_raw,))
        assert bytes(cpu.mem_read(p.CAL&-4096,len(cfg)))==cfg
        assert bytes(cpu.mem_read(p.KNOTS&-4096,len(knots)))==knots
        if traced:
            assert calls==[(p.ENTRY,src,dst,link),(CHILD,src,dst,0x6398ba51)]
            assert scales==expected_calls
            assert stores==expected_stores,(stores[:6],expected_stores[:6])
        counts["returns"]+=1
        counts["ordered_bank_stores"]+=len(expected_stores)
        counts["curve_scaled"]+=bool(profile)
        counts["subtype2"]+=subtype==2
        counts["override_byte"]+=bool(override_mode)
        digest.update(actual)
    return {"counts":counts,"digest":digest.hexdigest()},sorted(present)

def main():
    image=Path(sys.argv[1]).read_bytes()
    assert sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(sys.argv[2])
    db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
    assert db.execute("select size,region from function where va=?",(p.ENTRY,)).fetchall()==[(786,"code")]
    assert db.execute("select va,size from function where va in (?,?)",(CHILD,KEY)).fetchall()==[(KEY,508)]
    assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=0x6398ba4c").fetchall()==[(p.ENTRY,CHILD,"bl")]
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def check_bl(site,target):
        op=next(md.disasm(p.stock(image,site,4),site))
        assert op.mnemonic=="bl" and op.op_str==f"#{target:#x}"
    check_bl(0x6398ba4c,CHILD)
    assert p.stock(image,0x6398ba32,5)==bytes((30,3,11,16,30))
    for slot,datum in ((0x645a6b70,MODE),(0x645a99a8,p.CAL),(0x645aa584,OVERRIDE)):
        assert unpack_from("<I",image,slot-p.BASE)[0]==datum
    expected={i.address for lo,hi in ((CHILD,0x6398689a),(0x639868d6,END))
              for i in md.disasm(p.stock(image,lo,hi-lo),lo)}
    rows={}
    for window in p.WINDOWS:
        _,site,_,owner,*_=window
        assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchall()==[(owner,p.ENTRY,"bl")]
        check_bl(site,p.ENTRY)
        traced,pcs=replay(image,window,True)
        control,empty=replay(image,window,False)
        assert traced==control and not empty
        assert set(pcs)==expected,(sorted(hex(x) for x in expected-set(pcs)),len(expected))
        rows[hex(site)]={"traced":traced,"hook_free":control,"bank_starts":[hex(pc) for pc in pcs]}
    print(json.dumps({"image":IMAGE_SHA256,"logical_index":logical,"selector":2,"child_fixed":hex(KEY),"native":hex(CHILD),"runs":rows},indent=2))
if __name__=="__main__":
    main()
```
