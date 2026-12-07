# E2654 — YC shading descriptor widths and coordinator return values

The three original calls at `0x6398cc2c`, `0x6398d6da` and `0x6398d7f8` pass an output object and a request embedded in the caller's own stack frame to `0x6398b5a0`. The two asynchronous call sites have selected their routes at the start of this replay. The synchronous site uses source and output offsets +0x18c and +0x2c4. Both asynchronous sites use +0x194 and +0x374.

The subtype byte at request +4 selects the geometry. Zero selects the unsigned width and height at +0x1c and +0x20. A nonzero byte selects the first endpoint at +0x2c, the second at +0x40, and the height at +0x30. The admissible unsigned order is first endpoint ≤ second endpoint ≤ the word at +0x24. The stock code shifts the first width and the endpoint difference independently right by two. With endpoint differences of 0, 1, 2 and 3, the second width is zero. Large positive word values distinguish the logical right shift from signed or halfword arithmetic. Two additional geometries cross the high bit at each endpoint comparison in turn. Both pass the stock unsigned comparisons. Both descriptors point to the same five-word workspace.

Four ratio bytes equal to one select the writer. With other ratios, the coordinator clears the outer lanes when calibration byte +0x201 equals one. Values zero and two select the writer in those fixtures. The writer shapes, rescales and packs lane 0 followed by lane 3. Five halfwords comprise each lane of the single-width layout and eight comprise each lane of the dual-width layout. Both layouts clear the middle lanes after the last packer returns. Before dispatch the coordinator writes the scale to object +0x6a, clears four state halfwords and writes the shift to +0x68. The clear route returns the address of the shift byte.

Across 1,848 returns per extraction and profile, 1,320 execute the writer and 528 execute the clear path. The second width is zero on 360 writer returns. The observing profile checks the original call sites, every packer argument and descriptor, and 222 of the 231 native parent instruction starts. The nine remaining starts belong to two invalid-geometry diagnostics. Both profiles check the calculated return word, caller frame, metadata, saved registers and SP. Calibration, caller registers and request records are staged.

A separate 432-case matrix starts at the synchronous caller, runs through the parent and compares the complete caller frame and both calibration bank pages against independent expectations. It crosses both subtypes, all four packed-override and coefficient-override combinations, selectors 0 through 17 and gate bytes 4, 5 and 6. The 128 routed publications use the four layouts and their exact gate of 5. On the single-width route the parent returns the signed clipped bias of lane 3. On the dual-width route the final packer selects its return as specified by [E2651](2651-avcam-yc-shading-dual-width-arithmetic-and-native-return.md). A routed bank copy can return an unsigned output halfword. Without a routed copy, packed replacement selects an unsigned calibration halfword and the computed path returns the signed clipped second constant. The middle-lane clear preserves that word. This matrix uses widths 493 and 4001 in the two layouts, with a second endpoint of 4003 for the dual layout.

[E2635](2635-avcam-yc-shading-coefficient-producer-to-bank-publication.md) first booked this parent. [E2643](2643-avcam-yc-shading-coordinator-native-writer-and-clear-returns.md) establishes the scale, shape and clear paths. [E2649](2649-avcam-yc-shading-dual-width-unequal-positive-caller-returns.md) and [E2650](2650-avcam-yc-shading-dual-width-override-and-bank-publication.md) establish the two-width calls, replacement and conditional bank copies. E2651 specifies the ordinary dual-width packer. Advance the existing 568-byte parent from DECOMPILED to SPEC_READY for the ordinary numerical coordinator with staged calibration, valid records, positive first width and height, and an admitted second width of zero or greater. Capture-time calibration acquisition, diagnostic continuations and physical image effects remain open.

## Reproduction

Save `shape.py` from [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) in the same directory. Save `shading_packer.py` from [E2641](2641-avcam-yc-shading-packer-clipping-and-bank-publication.md) in the same directory. Save `shading_dual_lane.py` from [E2649](2649-avcam-yc-shading-dual-width-unequal-positive-caller-returns.md) in the same directory. Save `shading_dual_copy.py` from [E2650](2650-avcam-yc-shading-dual-width-override-and-bank-publication.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in shading_call_records shading_published_result; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `shading_call_records.py` | `be8b019fc349ef69068befa6580e83a0b1fcf122154fdab4b1c9622ace0d688b` |
| `shading_published_result.py` | `2916374c948fd8a9995819ff5a7a00083e27721020fe2c23643f48de643a7a32` |

## shading_call_records.py

```python
"""Reproduce the two shading layouts in the stock callers' own frames."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import verify_index
from shape import BASE, CAL, OVERRIDE, CODE, GRID, MAP1, MAP2, BANK, RO, R, stock, bank_index, trunc
from shading_packer import evaluate as single_coefficients, LIMITS
from shading_dual_lane import evaluate as dual_coefficients

STACK, CALL_SP, META = 0x22300000, 0x22301000, 0x22303000
GATE = 0x6433bc8f
BANK_BASE = 0x6435cc38
PARENT, COMPANION = 0x6398b5a0, 0x6398c468
SINGLE_PACK, DUAL_PACK = 0x6398abf4, 0x6398a4b0
MODE_HELPER, MODE_ENABLE, MODE_BYTE = 0x63957f88, 0x6433c571, 0x6433bc88
ASYNC_START = 0x6398d39a
COEFF = ((113, -201, 307, -415, -53), (-701, 503, -389, 277, 129))
# Source offset and output offset in each stock caller's frame.
CALLS = ((0x6398cc28, 0x6398cc30, 0x18c, 0x2c4),
         (0x6398d6c0, 0x6398d6de, 0x194, 0x374),
         (0x6398d7b8, 0x6398d7fc, 0x194, 0x374))
PAIRED = (0x6398cc1a, 0x6398cc38, 0x18c, 0x2c4)
SPANS = (*CODE, (PARENT,0x6398b6e0),(0x6398b6f4,0x6398b7c2),
         (COMPANION,0x6398c57e),(0x6398c2cc,0x6398c450),
         (0x63983784,0x639838fc),(SINGLE_PACK,0x6398b0a8),
         (DUAL_PACK,0x6398abde),(0x6398a430,0x6398a4a4),
         (0x6398b4bc,0x6398b58c),(0x63d44df4,0x63d44e08),(0x6398a418,0x6398a428),
         (PAIRED[0],PAIRED[1]), (ASYNC_START,0x6398d3b2),
         (MODE_HELPER,0x63957fb4),(0x63957fbc,0x63957fc4),(CALLS[1][0],CALLS[1][1]),(CALLS[2][0],CALLS[2][1]))

def machine(image):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {p:5 for start,end in SPANS for p in range(start & -4096,end,4096)}
    for addr in (0x645a6000,0x645a8000,0x645a9000,MODE_ENABLE,0x645aa000,0x63e63000,0x64332340,
                 CAL, OVERRIDE, GATE, BANK_BASE, BANK_BASE+4095, *(p for p,_ in RO)):
        pages[addr & -4096] = 1
    for page,perm in pages.items():
        vm.mem_map(page,4096,perm)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,8192,3)
    vm.mem_map(META,4096,3)
    for page in (GRID,MAP1,MAP2,BANK):
        vm.mem_map(page,4096,1)
    vm.mem_write(GRID, bytes((1,1,1,1))+bytes(8)+pack('<2I',MAP1,MAP2))
    for j,key in enumerate((29,28,31,30,33,32,35,34)):
        vm.mem_write(MAP2+4*bank_index(key),pack('<I',BANK+2*j))
    vm.mem_write(CAL+0x1fd,bytes(2))
    vm.mem_write(CAL+0x26a,bytes(1))
    vm.mem_write(OVERRIDE+0x140,b'\x01')
    for lane,coeff in zip((0,3),COEFF,strict=True):
        vm.mem_write(OVERRIDE+0x110+10*lane,pack('<5h',*coeff))
    return vm


def fixtures():
    unity=(1,1,1,1)
    routes=[(unity,1), (unity,2)]
    for i in range(4):
        varied=list(unity)
        varied[i]=2
        routes.extend((tuple(varied),clear) for clear in (0,1,2))
    # width, second endpoint minus width, boundary slack, height
    geometry=((24,0,0,32),(25,1,1,31),(26,2,0,33),(27,3,1,45),
              (29,11,0,257),(519,207,1,333),(6000,3000,0,4000),
              (0x10005,0x1000b,0,0x10003),(0x80000005,7,0,513),
              (24,4,0x80000000,33),(0x7ffffffc,4,0,513))
    for subtype, (ratio,clear), dimensions in product((0,1,2,255),routes,geometry):
        yield subtype, ratio, clear, dimensions


def lane_words(lane, ratio, scale, shift):
    a,b,c,d,e=COEFF[lane==3]
    a,b,c,d=[trunc(k*scale,255) for k in (a,b,c,d)]
    x,xd,y,yd=ratio
    return tuple(trunc(k,1<<shift) for k in (
        trunc(a*x*x,xd*xd),trunc(b*x,xd),trunc(c*y*y,yd*yd),trunc(d*y,yd),e))


def single_result(coeff,width,height):
    return [max(-m,min(m-1,v)) for v,m in zip(single_coefficients(coeff,width,height),LIMITS,strict=True)]


def windows(outer):
    if not outer:
        for start,stop,src,out in CALLS:
            yield start,stop,src,out,None
        return
    yield (*PAIRED,None)
    # Compare both sides of the stock mode and caller-presence decisions.
    # A missing primary output or alternate state can skip the measured handoff.
    for enabled,mode in ((0,1),(4,2),(1,3),(1,1),(1,2),(1,4),(1,5)):
        positive = enabled == 1 and mode in (1,2,4,5)
        for primary,alternate in product((0,1), repeat=2):
            if positive and primary and alternate:
                stop = 0x6398d7d0  # Before preparation of a separate writer.
            elif positive:
                stop = 0x6398d7fc if primary else 0x6398d8b4
            elif alternate:
                stop = 0x6398d3b2
            else:
                stop = 0x6398d6de if primary else 0x6398d796
            yield ASYNC_START,stop,0x194,0x374,(enabled,mode,primary,alternate,positive)


def replay(image, trace, outer):
    vm=machine(image)
    expected_entries=[]
    actual_entries=[]
    starts=set()
    if trace:
        def observe(cpu,pc,size,_):
            if not any(a<=pc and pc+size<=b for a,b in SPANS):
                raise ValueError(f'Outside numerical window at {pc:#x}')
            if PARENT<=pc<0x6398b7c2:
                starts.add(pc)
            if pc == MODE_HELPER:
                actual_entries.append((pc, cpu.reg_read(arm.UC_ARM_REG_LR) & ~1))
            if pc == ASYNC_START+4:
                actual_entries.append((pc,cpu.reg_read(R[0])))
            if pc in (PARENT, COMPANION):
                actual_entries.append((pc, cpu.reg_read(R[0]), cpu.reg_read(R[1]),cpu.reg_read(arm.UC_ARM_REG_LR) & ~1))
            if pc in (SINGLE_PACK, DUAL_PACK):
                regs=[cpu.reg_read(reg) for reg in R[:4]]
                desc=unpack('<3I',cpu.mem_read(regs[2],12))
                if pc==DUAL_PACK:
                    desc2=unpack('<3I',cpu.mem_read(regs[3],12))
                    lane=unpack('<I',cpu.mem_read(cpu.reg_read(arm.UC_ARM_REG_SP),4))[0]
                    actual_entries.append((pc,regs[0],regs[1],lane,desc,desc2))
                else:
                    actual_entries.append((pc,regs[0],regs[1],regs[3],desc))
        vm.hook_add(u.UC_HOOK_CODE,observe)
    digest=sha256()
    counts=Counter()
    for start,stop,source_pos,output_pos,selection in windows(outer):
        pair = start == PAIRED[0]
        companion = pair or stop == 0x6398d3b2
        primary = pair or stop in {site[1] for site in CALLS}
        if selection:
            enabled,mode,has_primary,has_alternate,positive = selection
            vm.mem_write(MODE_ENABLE,bytes([enabled]))
            vm.mem_write(MODE_BYTE,bytes([mode]))
        src,out=CALL_SP+source_pos,CALL_SP+output_pos
        for seq,(subtype,ratio,clear,(width,diff,slack,height)) in enumerate(fixtures()):
            # For the mode-decision matrix, six geometry/clear combinations per
            # route suffice. The original three call windows use all 616.
            if selection and seq not in (0,15,31,135,150,253):
                continue
            scale=(113,255)[seq%2]
            shift=(0,3)[(seq//2)%2]
            disabled_gate=(0,4,6,0x85)[seq%4]
            vm.mem_write(CAL+0x1c7,bytes((scale,shift)))
            vm.mem_write(CAL+0x201,bytes([clear]))
            vm.mem_write(GATE,bytes([disabled_gate]))
            # Make the single and dual descriptor sources independently identifiable.
            single_w=width + 4
            single_h=height + 5
            companion_w,companion_h=301,247
            companion_ratio=(2,3,3,2)
            prepared=bytearray(b'\x96'*4096)
            source=bytearray(0x134)
            pack_into('<I',source,0,1)
            source[4]=subtype
            source[5:8]=bytes((0x12,0x34,0x56))
            source[8:12]=bytes((1,1,1,1))
            pack_into('<3I',source,0x1c,single_w,single_h,width+diff+slack)
            pack_into('<2I',source,0x2c,width,height)
            pack_into('<I',source,0x40,width+diff)
            # The companion reads denominator then numerator for each axis.
            x,xd,y,yd=companion_ratio
            pack_into('<4HI',source,0x48,xd,x,yd,y,companion_w)
            pack_into('<I',source,0x5c,companion_h)
            source[0xdc]=0xb7
            source[0xdd:0xe1]=bytes(ratio)
            source[0xe1:0xe4]=b'\xe1\xe2\xe3'
            pack_into('<I',source,0x130,GRID)
            pack_into('<2I',source,0x68,0x29103579,0x173b46cf)
            prepared[source_pos:source_pos+len(source)]=source
            vm.mem_write(CALL_SP,bytes(prepared))
            vm.mem_write(STACK,b'\xa7'*4096)
            metadata=bytearray(b'\x84'*4096)
            vm.mem_write(META,bytes(metadata))
            saved=[META,0x70,1,0,0x91,0x92,0x93,0x94]
            if selection:
                saved[2:4]=[has_primary,has_alternate]
            for reg,value in zip(R[4:12],saved,strict=True):
                vm.reg_write(reg,value)
            vm.reg_write(arm.UC_ARM_REG_SP,CALL_SP)
            actual_entries.clear()
            expected_entries.clear()
            bypass=ratio!=(1,1,1,1) and clear==1
            if selection:
                expected_entries.extend(((MODE_HELPER,ASYNC_START+4),(ASYNC_START+4,int(positive))))
            if companion:
                expected_entries.append((COMPANION,out,src,0x6398cc28 if pair else stop))
                cbuf=CALL_SP-56
                for lane in (0,3):
                    if not bypass:
                        coeff=lane_words(lane,companion_ratio,scale,shift)
                        values=single_result(coeff,companion_w//4,companion_h)
                        expected_entries.append((SINGLE_PACK,out+0x40,src,lane,(cbuf,companion_w//4,companion_h)))
                    else:
                        values=[0]*5
                    pack_into('<5h',prepared,output_pos+0x40+10*lane,*values)
                prepared[output_pos+0x4a:output_pos+0x5e]=bytes(20)
                if pair:
                    metadata[4:12]=source[0x68:0x70]
            if primary:
                expected_entries.append((PARENT,out,src,0x6398cc30 if pair else stop))
                buffer=CALL_SP-88+12
                for lane in (0,3):
                    if subtype:
                        dims=(buffer,width//4,height)
                        dims2=(buffer,diff//4,height)
                        if bypass:
                            values=(0,)*8
                        else:
                            coeff=lane_words(lane,ratio,scale,shift)
                            values=dual_coefficients(coeff,dims[1],dims2[1],height)[1]
                            expected_entries.append((DUAL_PACK,out,src,lane,dims,dims2))
                    else:
                        dims=(buffer,single_w//4,single_h)
                        if bypass:
                            values=(0,)*5
                        else:
                            coeff=lane_words(lane,ratio,scale,shift)
                            values=single_result(coeff,dims[1],single_h)
                            expected_entries.append((SINGLE_PACK,out,src,lane,dims))
                    pack_into('<'+'h'*len(values),prepared,output_pos+2*lane*len(values),*values)
                group_size=16 if subtype else 10
                prepared[output_pos+group_size:output_pos+3*group_size]=bytes(2*group_size)
            if primary or companion:
                prepared[output_pos+0x68]=shift
                pack_into('<5H',prepared,output_pos+0x6a,scale,0,0,0,0)
            vm.emu_start(start|1,stop,count=20000)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==CALL_SP
            if pair:
                # The stock caller adjusts r5 by the architectural PC at 0x6398cc20.
                saved[1]=(saved[1]+0x6398cc24)&0xffffffff
            assert [vm.reg_read(reg) for reg in R[4:12]]==saved
            assert vm.mem_read(CALL_SP,4096)==prepared,(hex(start),seq,'frame')
            assert vm.mem_read(META,4096)==metadata
            assert vm.mem_read(STACK,2048)==b'\xa7'*2048
            if trace:
                assert actual_entries==expected_entries,(actual_entries,expected_entries)
            counts['windows']+=1
            if selection:
                counts[f'selector_{int(positive)}_to_{stop:08x}']+=1
            if primary or companion:
                counts['clear' if bypass else 'writer']+=1
            if primary and not bypass and subtype and diff//4==0:
                counts['second_width_zero_writes']+=1
            if pair:
                expected_r0=META+0x13
            elif primary or companion:
                if bypass:
                    expected_r0=out+0x68
                elif primary and subtype:
                    expected_r0=values[5]
                else:
                    expected_r0=values[0]
            else:
                expected_r0=int(positive)
            assert vm.reg_read(R[0])==expected_r0 & 0xffffffff, (hex(stop),seq,expected_r0,vm.reg_read(R[0]))
            digest.update(prepared+metadata[:12]+pack('<I',expected_r0 & 0xffffffff))
    return dict(counts,digest=digest.hexdigest()),starts


def main():
    if not __debug__:
        raise RuntimeError('Enable Python assertions')
    if u.__version__!='2.1.4':
        raise RuntimeError('Use Unicorn 2.1.4')
    image=stock(sys.argv[1])
    index=Path(sys.argv[2]).resolve()
    identity=verify_index(index)
    expected=[(0x6398cbe4,0x6398cc2c),(0x6398d2bc,0x6398d6da),(0x6398d2bc,0x6398d7f8)]
    with sqlite3.connect(index.as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute("select caller_va,site_va from call_edge where callee_va=? and kind='bl' order by site_va",(PARENT,)).fetchall()==expected
    result, starts=replay(image,True,False)
    clean,_=replay(image,False,False)
    assert result==clean
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    native={i.address for i in decoder.disasm(image[PARENT-BASE:0x6398b7c2-BASE],PARENT)}
    excluded={pc for pc in native if 0x6398b6e0<=pc<0x6398b6f4}
    assert len(native)==231 and len(excluded)==9 and starts==native-excluded
    print(json.dumps(dict(image=sha256(image).hexdigest(),index=identity,unicorn=u.__version__,profiles=result,
                          ordinary_starts=len(starts),calls=[hex(s) for _,s in expected]),indent=2))


if __name__=='__main__':
    main()
```

## shading_published_result.py

```python
"""Check the returned word and final calibration bank from an original shading BL."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

from shading_call_records import (
    BANK_BASE, CAL, CALLS, CALL_SP, COEFF, GATE, GRID, OVERRIDE, R, STACK,
    arm, machine, single_result, stock, u, verify_index,
)
from shading_dual_copy import GROUP_B, REPLACE_SOURCE, ROUTES
from shading_dual_lane import evaluate as dual_result
from shading_packer import BANKS, evaluate as single_raw


def layout_key(selector):
    if selector in (1,16):
        return selector
    return 3 if selector in GROUP_B else 2


def model(subtype, selector, gate, flags, words, output, frame, banks):
    group = layout_key(selector)
    active = gate == 5 and 1 <= selector <= 16
    count = 8 if subtype else 5
    fields = [0x9696] * (4*count)
    def bank(offset,fmt,*values):
        addr = BANK_BASE+offset
        pack_into(fmt,banks[addr & -4096],addr % 4096,*values)
    for lane in (0,3):
        coeff = COEFF[int(lane==3)] if flags & 1 else (0,)*5
        if active and lane == 0:
            bank(ROUTES[group][0],'<5i',*coeff)
        if subtype:
            raw,clipped = dual_result(coeff,1000,0,3000)
            _,flag_offset,data,geo = ROUTES[group]
            final_index = 5
            width,height = 1000,3000
        else:
            width,height = 123,307
            raw=single_raw(coeff,width,height)
            clipped=single_result(coeff,width,height)
            data,geo,flag_offset=BANKS[{1:0,3:1,16:2,2:3}[group]]
            final_index = 0
        fields[lane*count:(lane+1)*count]=[value & 65535 for value in clipped]
        if flags & 2:
            mapping = REPLACE_SOURCE if subtype else (4,1,0,3,2)
            fields=[words[5*i+position] for i in range(4) for position in mapping]
        if active:
            bank(flag_offset,'<I',int(raw[final_index]!=clipped[final_index]))
            bank(data,'<'+'H'*len(fields),*fields)
            bank(geo,'<2I',width,height)
        returned = clipped[final_index] & 0xffffffff
        if subtype and active:
            returned=fields[26 if group==1 else 28 if group==3 else 31]
        elif subtype and flags & 2:
            returned=words[15]
    fields[count:3*count]=[0]*(2*count)
    pack_into('<'+'H'*len(fields),frame,output,*fields)
    frame[output+0x68]=0
    pack_into('<5H',frame,output+0x6a,255,0,0,0,0)
    return returned


def replay(image, trace):
    vm=machine(image)
    bank_pages=(BANK_BASE & -4096,(BANK_BASE & -4096)+4096)
    for page in bank_pages:
        vm.mem_protect(page,4096,3)
    start,stop,source,output=CALLS[0]
    words = [0x8123+37*i for i in range(20)]
    for lane,coeff in zip((0,3),COEFF,strict=True):
        words[5*lane:5*lane+5] = [v&65535 for v in coeff]
    vm.mem_write(OVERRIDE+0x110,pack('<20H',*words))
    vm.mem_write(CAL+0x1c7,bytes((255,0)))
    if trace:
        callers=[]
        def record(cpu,pc,size,user):
            if pc in (0x6398b5a0,0x6398abf4,0x6398a4b0):
                callers.append((pc,cpu.reg_read(arm.UC_ARM_REG_LR)-5))
        vm.hook_add(u.UC_HOOK_CODE,record)
    digest=sha256()
    cases=Counter()
    for subtype,selector,gate,flags in product((0,1),range(18),(4,5,6),range(4)):
        frame=bytearray(b'\x96'*4096)
        request=bytearray(0x134)
        pack_into('<I',request,0,selector)
        request[4]=subtype
        pack_into('<3I',request,0x1c,493,307,4003)
        pack_into('<2I',request,0x2c,4001,3000)
        pack_into('<I',request,0x40,4003)
        request[0xdd:0xe1]=bytes([1]*4)
        pack_into('<I',request,0x130,GRID)
        frame[source:source+len(request)]=request
        vm.mem_write(CALL_SP,bytes(frame))
        vm.mem_write(STACK,b'\xa7'*4096)
        vm.mem_write(GATE,bytes([gate]))
        vm.mem_write(OVERRIDE+0x140,bytes([flags]))
        banks={page:bytearray(b'\xab'*4096) for page in bank_pages}
        for page,contents in banks.items():
            vm.mem_write(page,bytes(contents))
        expected=model(subtype,selector,gate,flags,words,output,frame,banks)
        saved=tuple(0xc0010020+i for i in range(8))
        for reg,value in zip(R[4:12],saved,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_SP,CALL_SP)
        if trace:
            callers.clear()
        vm.emu_start(start|1,stop,count=20000)
        args=(subtype,selector,gate,flags)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==CALL_SP
        assert tuple(vm.reg_read(reg) for reg in R[4:12])==saved
        assert vm.reg_read(R[0])==expected,(args,vm.reg_read(R[0]),expected)
        assert vm.mem_read(CALL_SP,4096)==frame,args
        for page,data in banks.items():
            assert vm.mem_read(page,4096)==data,(args,hex(page))
        if trace:
            pack_sites=((0x6398a4b0,0x6398b76e),(0x6398a4b0,0x6398b796)) if subtype else (
                        (0x6398abf4,0x6398b620),(0x6398abf4,0x6398b69e))
            assert callers==[(0x6398b5a0,0x6398cc2c),*pack_sites]
        digest.update(pack('<I',expected)+frame)
        for data in banks.values():
            digest.update(data)
        cases['returns']+=1
        if gate==5 and 1<=selector<=16:
            cases['published']+=1
    return dict(cases,digest=digest.hexdigest())


if __name__=='__main__':
    if not __debug__ or u.__version__!='2.1.4':
        raise RuntimeError('Use Unicorn 2.1.4 with Python assertions enabled')
    image=stock(sys.argv[1])
    identity=verify_index(Path(sys.argv[2]).resolve())
    result=replay(image,True)
    assert result==replay(image,False)
    print(json.dumps(dict(image=sha256(image).hexdigest(),index=identity,unicorn=u.__version__,profiles=result),indent=2))
```
