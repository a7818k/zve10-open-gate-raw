# E8587 — From list lines to a scroll thumb

On a 100-pixel horizontal widget with leading and trailing margins of 3 and 7 pixels, 50 total lines, 2 visible lines and a 15-pixel minimum thumb, top line 3 produces a 15-pixel thumb starting at pixel 7. The last legal top line, 48, moves it to pixel 78. Its far edge then sits exactly 7 pixels inside the widget. The same calculation uses height for a vertical widget.

Five O1C exports advance from LOCATED. The size setter reaches SPEC_READY for resizing a scroll widget with three bar images and one button on an unparented, nonvisible fixture. Four methods reach DECOMPILED for their local geometry and dispatch behavior. E2749's linked ledger recorded earlier partial attempts on all five, including VFP, indirect-call and TLS boundaries. These receipts use the selected ELF alone. [Per-export receipts](../libobj-map/O1C-scrollbar-lines.jsonl) · [Earlier linked replay](2749-libmpr-libobj-linked-export-replay.md)

All five dynamic symbols are Thumb entries. The SQLite export sizes and ELF symbol sizes agree. Each method takes the scroll object in r0. The unsigned-short arguments below arrive in integer registers. The size setter takes two single-precision bit patterns in r1 and r2. The observed outputs are object writes, geometry arguments and event preparation. These paths do not establish a scalar API return contract for the geometry setters.

| Export | ELF VA, size | Arguments after r0 | Grade |
| --- | --- | --- | --- |
| setLineNumInfo | 0x003cc500, 74 B | total lines r1, lines per division r2 | DECOMPILED |
| setDivideNum | 0x003cc58c, 102 B | division count r1 | DECOMPILED |
| setSize | 0x003cc626, 68 B | width and height in r1 and r2 | SPEC_READY |
| updateBarScroll | 0x003cce4a, 690 B | total r1, visible r2, first line r3, notification option at entry SP | DECOMPILED |
| setBarTopPos | 0x003cd488, 44 B | division index r1 | DECOMPILED |

## Line counts and discrete positions

At 0x003cc50c and 0x003cc510, setLineNumInfo writes two halfwords at object+0x17c and +0x180. For a nonzero divisor the quotient at 0x003cc51a and remainder at 0x003cc52a yield a ceiling division. The call at 0x003cc544 passes that result in r1 through vtable slot +0x110. The stock constructor obtains its table at 0x003cca02–0x003cca06. The address point is 0x0133ae58 and the slot resolves to setDivideNum. A zero divisor skips the first division but still reaches the remainder helper. The entry replay for (0, 0) reaches the undefined raise PLT at 0x000feae8 with r0 equal to 8. Signal delivery is open.

setDivideNum stores the count at +0x182. With a nonzero count it subtracts halfword margins +0xd36 and +0xd38 from the first child bar's track length, divides using signed integer division at 0x003cc5b2 and takes the low 16 bits. With count zero the preliminary step is zero. At 0x003cc5ce–0x003cc5de it raises the step to at least the two end caps plus one, using halfword arithmetic. The step at +0x184 and two true flags are forwarded to GEN_BarImage::setLengthTop at the tail transfer 0x003cc5ee. The track is at child+0x28e and the caps at child+0x284/+0x286. The first child begins at object+0x190.

setBarTopPos initializes two output halfwords on the stack and calls 0x003cd3b8. Count zero or an index at or beyond the count leaves the initialized position at zero. For an interior valid index with enough space, the helper interpolates in double precision between the two available end positions at 0x003cd3fa–0x003cd424. It truncates to an unsigned pixel coordinate at 0x003cd456. The last division is placed exactly at track minus trailing margin minus step, including the sole division when count is one. At 0x003cd4a8 the setter passes the start coordinate and the stored step to the first child. The verifier checks 40 combinations.

## Continuous scroll geometry and notifications

updateBarScroll clamps visible lines and first line at 0x003cce58–0x003cce80. If visible lines reach the total, it uses the total and resets the first line to zero. Otherwise the largest first line is total minus visible. The axis selector is a word at child+0x27c. Direction zero chooses vtable slot +0x24 and direction one chooses +0x28. The stock getters return width and height from object+0x88/+0x8c. The VFP conversion at 0x003ccea0 or 0x003cced4 truncates the dimension before margin subtraction.

For the tested nonnegative usable lengths, let U be the integer axis length minus both margins, V the clamped visible count, T the total and F the clamped first line. The first thumb length is floor(U × V / T), and the first offset is floor(U × F / T). For T equal to zero both provisional values are zero. When the provisional length L is below the sum C of the two end caps, 0x003ccf42–0x003ccfb2 sets the length to C. For nonzero T it computes the offset as floor((U + L − C) × F / T). If F + V equals T, 0x003ccfb6–0x003ccff0 sets the offset exactly to U minus the final length. At 0x003cd000 the first bar receives its leading margin plus the final offset and the final length. The 108 original entry probes exercise both axes, zero total and the end-cap and last-page branches.

Secondary image updates at 0x003cd020 and 0x003cd038 are gated by object+0x18c and the corresponding bytes +0xd44/+0xd45. The stack option gates the virtual notification call at 0x003cd05e through slot +0x114. The separate full-range notification check at 0x003cd072 compares the thumb length against the child track minus margins. Bytes +0xd34 and +0xd35 hold initialization and previous full-range state. Eight independent continuations cover both flag values and both current states. Two repeated states restored SP and returned. The other six set the remembered state and reached the 20-byte allocation at 0x003cd0a4. Allocation, event delivery and rendered pixels remain open.

## Resizing all five components

The size setter calls the widget size method on the owner and on object+0x190, +0x430 and +0x6d0 at 0x003cc632, 0x003cc63e, 0x003cc64a and 0x003cc656. The tail transfer at 0x003cc666 applies the same two floats to the button at +0x970. The original widget implementation records the old outer-minus-inner dimensions and applies the same differences to the new outer dimensions at 0x005eda54–0x005eda9c.

Sixteen bounded replays returned from the original call chain with SP restored and zero stubbed calls. Every case checked the new inner width and height at each receiver's +0x88/+0x8c, and the outer pair at +0x108/+0x10c. The fixtures vary both the requested size and the difference between outer and inner sizes independently by receiver. An identical request produces no receiver writes. The fixture uses the stock nested-group vtable from the constructor at 0x005f088a–0x005f0892. It binds only three named same-ELF definitions through their original PLT instructions. It contains no scene children, visible regions or providers.

## Reproduction and limits

Upstream commit `2ed054042736695f1dce2ded0bd6491611523475`, measured 2026-12-02 with CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. Both hash checks passed. The fresh index reported 10 ABI items, 1,853 exports, 1,548 tags, 60,213 function entries and 1,919 imports. Indexing produced no tracked map changes.

An initial Thumb-to-ARM PLT stop recorded the ARM veneer and an advanced architectural PC. The bounded tail check now stops at the caller's transfer instruction before changing mode. An initial changed-size fixture also lacked the two nested group vtables per receiver and reached a null dispatch from 0x007ae9a6. The verified resize uses both constructor-derived vtables. No speculative function credit follows from these exports. Event continuations and geometry boundaries contribute no full export returns.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/scrollbar-lines.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(json.loads(s)["vaddr"] for s in open("docs/libobj-map/O1C-scrollbar-lines.jsonl")))' > "$OUT/addresses"
while read -r va; do python -m tools.research.knowledge_map query "$va"; done < "$OUT/addresses"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8587-libobj-scrollbar-lines.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O1C-scrollbar-lines.jsonl
```

```python
import json
import os
import sqlite3
import struct
from collections import Counter
from itertools import product
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, Image, REGS, RET_TRAP, STACK, STACK_SIZE
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC, UC_ARM_REG_PC, UC_ARM_REG_SP

image=Image(Path(os.environ["LIBOBJ"]))
db=sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri()+"?mode=ro",uri=True)
line,divide,size,update,top = 0x3cc500,0x3cc58c,0x3cc626,0x3cce4a,0x3cd488
exports={}
for pc,n,method in ((line,74,"setLineNumInfo"),(divide,102,"setDivideNum"),(size,68,"setSize"),
                    (update,690,"updateBarScroll"),(top,44,"setBarTopPos")):
    sym,length,domain=db.execute("select symbol,size,domain from exports where vaddr=?",(pc,)).fetchone()
    assert length==n and domain=="O1C" and "GEN_BarScroll" in sym and method in sym
    assert image.byname[sym][:2]==(pc|1,n)
    exports[pc]=(sym,length)
emu=Emu(image)
emu.uc.mem_protect(0,image.mapped()[0],UC_PROT_READ|UC_PROT_EXEC)
emu.uc.reg_write(UC_ARM_REG_C1_C0_2,0xf00000)
emu.uc.reg_write(UC_ARM_REG_FPEXC,1<<30)
emu.max_insns=1800
obj=emu.alloc(0xd60,"scroll bar")
bar=obj+0x190
vt=emu.r32(0x3cc9fc+4+image.word(0x3ccb30)+image.word(0x3ccb34))+8
assert vt==0x133ae58
assert [emu.r32(vt+i) for i in (0x24,0x28,0x110,0x114)]==[0x5ed4b9,0x5ed4c7,divide|1,0x3cd4fb]
emu.w32(obj,vt)
sp=STACK+STACK_SIZE-0x1000
pristine=emu.uc.context_save()
counts=Counter()

def half(addr,value):
    emu.uc.mem_write(addr,struct.pack("<H",value))
def u16(addr):
    return int.from_bytes(emu.uc.mem_read(addr,2),"little")
def word(bits):
    return struct.unpack("<I",struct.pack("<f",bits))[0]
def start(pc,regs,at,stack=()):
    emu.uc.context_restore(pristine)
    emu.stops={at:"declared boundary"}
    result=emu.call(pc,regs,stack)
    assert result[:2] in (("logger",at),("plt",at)),(hex(pc),result)
    assert emu.uc.reg_read(UC_ARM_REG_PC)==at and emu.count<emu.max_insns,(result,hex(emu.uc.reg_read(UC_ARM_REG_PC)),[hex(a) for a in emu.trace[-6:]])
    counts[pc]+=1
    return emu._regs()
def fragment(pc,end):
    emu.stops={}
    emu.stop,emu.count,emu.trace,emu.writes=None,0,[],[]
    emu.uc.emu_start(pc|1,end,count=emu.max_insns)
    assert emu.uc.reg_read(UC_ARM_REG_PC)==end and emu.count<emu.max_insns
    assert emu.stop is None or emu.stop[:2]==("plt",end) or (end==RET_TRAP and emu.stop==("return",))
    return emu._regs()

for total,visible in product((0,1,7,30,31,255,65535),(1,3,7,10,255,65535)):
    regs=start(line,[obj,total,visible],divide)
    assert regs[:2]==[obj,(total+visible-1)//visible]
    assert (u16(obj+0x17c),u16(obj+0x180))==(total,visible)
    assert 0x3cc544 in emu.trace
# The remainder helper is still called when visible is zero. Stop at its zero-divisor branch.
for total in (0,7):
    regs=start(line,[obj,total,0],0xe38c5a)
    assert regs[:2]==[total,0] and u16(obj+0x17c)==total and u16(obj+0x180)==0
    assert 0x3cc544 not in emu.trace

for track,n,margin,caps in product((41,100,170),(0,1,2,9,38),((0,0),(3,7)),((0,0),(5,8))):
    a,b=margin
    c,d=caps
    for addr,val in ((bar+0x28e,track),(obj+0xd36,a),(obj+0xd38,b),(bar+0x284,c),(bar+0x286,d)):
        half(addr,val)
    step=max((track-a-b)//n if n else 0,c+d+1)
    regs=start(divide,[obj,n],0x3cc5ee)
    assert "setLengthTop" in image.plt[0x102e90]["name"]
    assert regs[:4]==[bar,step,1,1] and u16(obj+0x182)==n and u16(obj+0x184)==step

for width,height in ((64.5,100.25),(319.75,240.5)):
    bits=(word(width),word(height))
    regs=start(size,[obj,*bits],0x3cc632)
    assert "6Widget7setSize" in image.plt[0xfe4b4]["name"] and regs[:3]==[obj,*bits]
    context=emu.uc.context_save()
    for after,offset,target in ((0x3cc636,0x190,0x3cc63e),(0x3cc642,0x430,0x3cc64a),
                                (0x3cc64e,0x6d0,0x3cc656),(0x3cc65a,0x970,0x3cc666)):
        emu.uc.context_restore(context)
        regs=fragment(after,target)
        assert regs[:3]==[obj+offset,*bits]
    assert "GEN_Button7setSize" in image.plt[0xff83c]["name"] and emu.uc.reg_read(UC_ARM_REG_SP)==sp

for direction,total,vis,first,caps in product((0,1),(0,4,50),(0,2,8),(0,3,48),((0,0),(7,8))):
    extent=(100,150)[direction]
    a,b=3,7
    usable=extent-a-b
    emu.w32(obj+0x88,word(100.75))
    emu.w32(obj+0x8c,word(150.25))
    emu.w32(bar+0x27c,direction)
    for addr,val in ((obj+0xd36,a),(obj+0xd38,b),(bar+0x284,caps[0]),(bar+0x286,caps[1]),(bar+0x28e,extent)):
        half(addr,val)
    shown=min(vis,total)
    top_line=min(first,total-shown)
    length=usable*shown//total if total else 0
    pos=usable*top_line//total if total else 0
    if length<sum(caps):
        pos=(usable+length-sum(caps))*top_line//total if total else 0
        length=sum(caps)
    if top_line+shown==total:
        pos=usable-length
    regs=start(update,[obj,total,vis,first],0x3fbf06,[0])
    assert regs[:3]==[bar,a+pos,length],(direction,total,vis,first,caps,regs[:3])
    assert regs[8:10]==[length,pos]
    assert ((0x5f0416,0x5f041e)[direction] in emu.trace)==bool(total or top_line+shown==total)

for n,index,step in product((0,1,2,5),(0,1,2,4,5),(12,17)):
    track,lead,trail=100,3,7
    for addr,val in ((obj+0x182,n),(obj+0x184,step),(obj+0xd36,lead),(obj+0xd38,trail),(bar+0x28e,track)):
        half(addr,val)
    pos=0
    if index<n:
        if index+1>=n:
            pos=track-trail-step
        else:
            pos=int(lead+(track-lead-trail-step)*index/(n-1))
    regs=start(top,[obj,index],0x3fbf06)
    assert regs[:3]==[bar,pos,step],(n,index,step,regs[:3])

# The original notification continuation compares thumb length with available length.
event_returns = 0
event_allocations = 0
half(bar+0x28e,100)
half(obj+0xd36,3)
half(obj+0xd38,7)
for length,initialized,previous in product((30,90),(0,1),(0,1)):
    emu.uc.context_restore(pristine)
    emu.stops={0x3cd0a4:"allocation boundary"}
    emu.uc.mem_write(obj+0xd34,bytes((initialized,previous)))
    emu.writes,emu.trace,emu.stop,emu.count=[],[],None,0
    # Establish the saved-register/stack frame with the original prologue.
    emu.stops={0x3fbf06:"first geometry call"}
    assert emu.call(update,[obj,10,3,2],[0])[:2]==("logger",0x3fbf06)
    emu.uc.reg_write(REGS[8],length)
    expected=int(length==90)
    end=RET_TRAP if initialized and previous==expected else 0x3cd0a4
    regs=fragment(0x3cd060,end)
    if end==RET_TRAP:
        event_returns+=1
        assert emu.uc.reg_read(UC_ARM_REG_SP)==sp
    else:
        event_allocations+=1
        assert regs[0]==20 and emu.uc.mem_read(obj+0xd34,2)==bytes((1,expected))

# Bind only the three exported definitions actually used by the resize.
symbols = ("_ZN2ux6wgtsys6Widget7setSizeEff", "_ZN10GEN_Button7setSizeEff",
           "_ZNK2ux6gfxeng7Element9isVisibleEv")
thunks,bindings=set(),{}
for addr,meta in image.plt.items():
    if meta["name"] in symbols:
        bindings[meta["got"]]=image.byname[meta["name"]][0]
        arm=meta.get("arm_stub",addr)
        thunks.update((addr,arm,arm+4,arm+8))
assert len(bindings)==3
class ResizeReplay(Emu):
    def _code(self,uc,addr,n,ctx):
        if addr in thunks:
            self.trace.append(addr)
            self.count+=1
        else:
            super()._code(uc,addr,n,ctx)

full=ResizeReplay(image)
for got,definition in bindings.items():
    full.w32(got,definition)
full.uc.mem_protect(0,image.mapped()[0],UC_PROT_READ|UC_PROT_EXEC)
full.uc.reg_write(UC_ARM_REG_C1_C0_2,0xf00000)
full.uc.reg_write(UC_ARM_REG_FPEXC,1<<30)
initial=full.uc.context_save()
full.max_insns=13000
owner=full.alloc(0xd60,"five resize receivers")
group_vt=full.r32(0x5f088a+4+image.word(0x5f08c8)+image.word(0x5f08cc))+8
assert group_vt==0x134a3d0
offsets=(0,0x190,0x430,0x6d0,0x970)
resize_returns=0
for old,requested,extra in product(((64.5,31.25),(150.,110.)),((64.5,31.25),(150.,110.),(320.,240.),(64.5,240.)),(0,1)):
    full.uc.context_restore(initial)
    full.uc.mem_write(owner,bytes(0xd60))
    for k,off in enumerate(offsets):
        v=owner+off
        for group in (0x30,0xb0):
            full.w32(v+group,group_vt)
        for j in range(2):
            full.w32(v+0x88+4*j,word(old[j]))
            full.w32(v+0x108+4*j,word(old[j]+extra*(k+1)))
    assert full.call(size,[owner,word(requested[0]),word(requested[1])])==("return",)
    assert full.sp_out==sp and full.count<full.max_insns
    assert full.trace.count(0x5edaa0)==5 and full.trace.count(0x3f8620)==1
    assert all(pc in full.trace for pc in (0x3cc632,0x3cc63e,0x3cc64a,0x3cc656,0x3cc666))
    for k,off in enumerate(offsets):
        for j in range(2):
            assert full.r32(owner+off+0x88+4*j)==word(requested[j])
            assert full.r32(owner+off+0x108+4*j)==word(requested[j]+extra*(k+1))
    if requested==old:
        assert not [a for _,a,_,_ in full.writes if owner<=a<owner+0xd60]
    resize_returns+=1
# The zero-divisor input reaches an undefined signal provider with r0 equal to 8.
emu.uc.context_restore(pristine)
emu.stops={}
s=emu.call(line,[obj,0,0])
assert s[:3]==("plt",0xfeae8,"raise") and s[3][0]==8

for pc,at in ((line,"slot +0x110 or zero-divisor branch"),(divide,"GEN_BarImage::setLengthTop"),
              (size,"four widget calls and button tail"),(update,"first bar geometry call"),(top,"bar geometry call")):
    symbol,n=exports[pc]
    row=dict(symbol=symbol,vaddr=f"0x{pc:08x}",size=n,mode="Thumb",
             state="SPEC_READY" if pc==size else "DECOMPILED",evidence=["E8587"],
             boundary_entry_runs=counts[pc],boundary=at,full_returns=resize_returns if pc==size else 0,
             stubbed_calls=0)
    if pc==update:
        row.update(event_boundary_returns=event_returns,event_allocations_reached=event_allocations)
    if pc==line:
        row.update(zero_divisor_plt="raise",signal_argument=8)
    print(json.dumps(row,separators=(",",":")))
```
