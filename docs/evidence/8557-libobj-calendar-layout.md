# E8557 — Calendar cells, dates and content selection

The stock ILCE-6400 v2.00 calendar uses positive dates for the displayed month and negative dates for adjoining months. For a February with 29 days, four leading cells and a 31-day January, cell 0 represents January 28 as −28, cell 3 represents January 31 as −31, cell 4 represents February 1 as 1, and cell 33 represents March 1 as −1. Pressing Enter on an adjoining-month cell returns without requesting playback. A valid in-month content ID reaches the parameter-list allocation for the configured event.

The six selected O1C exports completed 2,206 original returns across the fixtures below. Three further Enter calls reached a named allocation boundary. Five exports reach SPEC_READY. The Enter handler reaches DECOMPILED because successful event delivery depends on allocation and dispatch. [Per-export results, exact symbol sizes and bounds](../libobj-map/O1C-calendar-layout.jsonl)

## Date and content

All entry points use Thumb code and a zero load base. The calendar constructor installs its primary address point, 0x0133bad0, at 0x003e0ff8 and constructs a GEN_GridList at calendar+0x160 at 0x003e0ffa. Its constructor installs address point 0x0133c908 at 0x003ea62c. The verifier derives both tables from their constructor loads and resolves the inherited slots in the selected ELF.

| Export | ABI and behavior |
| --- | --- |
| getIndexFmCntID, 0x003e094c | r0 is the calendar. r1 and r2 are the two words of the content ID. The word at +0x734 points to eight-byte ID pairs. The word at +0x738 is the unsigned count. At 0x003e096e and 0x003e097a it compares both words. The first matching index is added to the leading-cell byte at +0x73e at 0x003e098e..0x003e0992. A null array, an empty range or a miss returns the leading count minus one. For four leading cells a miss therefore returns 3. |
| calcDayOfWeek, 0x003e0a40 | r1 is a signed integer. The original signed division helper at 0x00e38f14 supplies the remainder modulo 7 in r1. The unsigned check at 0x003e0a4c selects a seven-word identity table for remainders 0–6. A negative remainder returns 0. The return is an integer in r0. |
| calcDateFromItemID, 0x003e0a7c | r0 is the calendar and r1 is the byte-sized cell ID. Slot +0x188 calls 0x003e0a6e, which subtracts the leading-cell byte and sign-extends the low byte. Let d be that signed result, M the byte at +0x73c and P the byte at +0x73d. The return is d+1 for 0 ≤ d < M, −P−1−d for d < 0, and M−1−d otherwise. The result is sign-extended from a byte at 0x003e0aaa. |
| onHighlightEnterKey, 0x003e0b22 | r1 is an unsigned item number. 0x003e0b28 takes its low byte. Slot +0x150 obtains the date. If the high bit of the low byte of date−1 is set, the handler uses ID (0,0). Otherwise slot +0x128 calls getContentID with date−1, returning the pair into stack storage. Slot +0x130 rejects pairs with either word zero or 0xffffffff. Nine returns verified these outcomes. For three accepted pairs the actual words survived in r6 and r5 up to operator new(20) at 0x003e0b72, including item 260 aliasing cell 4. |

The date calculation returned through original code for all 42 displayed cells, each of the seven possible leading counts and seven current/previous month-length pairs. The weekday helper and date calculation are separate. The stock setStartDate function builds a day-one, midnight input for date_time_get_days_of_month at 0x003e0d52. On a zero status it stores the returned length at +0x73c and maps the returned weekday through slot +0x148 at 0x003e0d68 into +0x73e. The concrete slot uses a separate seven-byte identity table at 0x003e0a34. January selects December of the previous year at 0x003e0d80..0x003e0d86. The second successful provider call stores its length at +0x73d. Two real entry runs stopped at the first undefined date-provider call with the seven date/time input bytes verified. Month lengths and weekday in the calendar fixtures are supplied inputs.

After the Enter allocation, the static continuation constructs ParamList(0) and allocates 0x60 bytes for a PrmCntInfoList. At 0x003e0b90 it adds the two-word content ID to that list. At 0x003e0b9a it adds the list to the ParamList under key 4. The tail call at 0x003e0bb0 supplies the event word from calendar+0x74c and the ParamList to AppWidgetBase::pushEvent. There was no synthesized allocator reply, posted event or observed playback.

## Calendar grid coordinates

setItemStepLine at 0x003e0e60 takes the calendar in r0 and unsigned 16-bit step and line counts in r1 and r2. Slots +0x24 and +0x28 read binary32 dimensions through the widget's +0x30 member, ultimately at calendar+0x88 and +0x8c. After those reads, either count being zero returns with no calendar writes. Otherwise the routine converts each dimension to an unsigned integer, keeps its low halfword, performs integer division by the corresponding count, and converts the quotient back to float. The halfword reductions at 0x003e0ea0 and 0x003e0eb6 precede division. Fixtures included fractional dimensions, a quotient of zero and positive dimensions above 65,535.

At 0x003e0ed0 the firmware calls GEN_GridList::setItemGap. The call passes the vertical gap in r1 and horizontal gap in r2. The stores at 0x003e8e2a and 0x003e8e2e write horizontal at grid+0x324 and vertical at grid+0x328. At 0x003e0ed8 and 0x003e0eea the step and line setters store counts at grid+0x318 and grid+0x31c, each invoking the real grid slot +0x148. The fixture has the grid request flag at +0x314 clear. Both callbacks return via 0x003eb306. The enabled request path remains outside this setup contract.

calcCoordinate at 0x003e0c9c takes a hidden Vector2 result pointer in r0, the calendar in r1 and the unsigned cell number in r2. With a nonzero step count, calls at 0x003e0cc2 and 0x003e0cd2 calculate the column as the remainder and the row as the quotient. A zero count selects zero for both. The routine converts each to binary32 before multiplying by its gap. The stores at 0x003e0cf6 and 0x003e0d10 write x and y to result+0 and result+4. It returns the result pointer. In the 360 × 240 fixture with seven steps and six lines, the gaps were 51 and 40, and cell 41 yielded (306, 200). The test also reads the configured grid immediately after each successful setup.

E2749 left the stock day-of-week and content-index methods at DECOMPILED and the four other selected exports at LOCATED. The earlier linked profiles stopped on indirect calls or VFP in the latter paths. These replays use the real two vtables, real in-image grid methods, enabled VFP and constructed calendar storage. This change credits only the six named exports. [Earlier linked export evidence](2749-libmpr-libobj-linked-export-replay.md)

## Reproduction

2026-12-02. Upstream commit `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2, Capstone 5.0.7, pyelftools 0.33, Unicorn 2.1.4 and SQLite 3.54.1. Both hashes matched. The fresh index reported 10 ABI items, 1,853 exports, 1,548 tags, 60,213 functions and 1,919 imports. The tracked-map status was empty after indexing.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/calendar-layout.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
for k in GEN_Calendar calcDayOfWeek calcDateFromItemID calcCoordinate getIndexFmCntID setItemStepLine onHighlightEnterKey setStartDate E2749; do
  python -m tools.research.knowledge_map query "$k"
done
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8557-libobj-calendar-layout.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O1C-calendar-layout.jsonl
```

All six rows reproduced. The verifier checks the normal return, restored SP, promised result registers and all writes outside the stack. It enables VFP with FPSCR zero and resolves seven jump slots only to their definitions in this ELF. The 1,800-instruction budget, faults and unsupported PLT destinations are stopping conditions. The date provider, successful event dispatch, rendering, and active thumbnail requests are the next boundaries.

```python
import json
import os
import sqlite3
import struct
from collections import Counter
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, Image, REGS, STACK, STACK_SIZE
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC, UC_ARM_REG_FPSCR, UC_ARM_REG_PC

ig=Image(Path(os.environ["LIBOBJ"]))
db=sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri()+"?mode=ro",uri=True)
index,weekday,date,enter,position,setup=0x3e094c,0x3e0a40,0x3e0a7c,0x3e0b22,0x3e0c9c,0x3e0e60
names={index:("getIndexFmCntID",80),weekday:("calcDayOfWeek",36),date:("calcDateFromItemID",50),
       enter:("onHighlightEnterKey",170),position:("calcCoordinate",124),setup:("setItemStepLine",152)}
rows={}
for pc,(name,size) in names.items():
    symbol,extent,domain=db.execute("select symbol,size,domain from exports where vaddr=?",(pc,)).fetchone()
    assert name in symbol and "GEN_Calendar" in symbol and (extent,domain)==(size,"O1C"), (name,extent)
    assert ig.byname[symbol][:2]==(pc|1,size)
    rows[pc]=dict(item=symbol,entry=f"0x{pc:08x}",size=size,grade="DECOMPILED" if pc==enter else "SPEC_READY")

targets={0x1020f0:0x63ebc8,0x10182c:0x3e8442,0x102b90:0x3e8e1c,0x10249c:0x3e8d10,
         0x102610:0x3e8e26,0x103c10:0x3e844c,0x1035c0:0x3e8430}
permitted=set()
for plt,target in targets.items():
    entry=ig.plt[plt]
    assert ig.byname[entry["name"]][0]==target|1
    arm=entry.get("arm_stub",plt)
    permitted.update((plt,arm,arm+4,arm+8))
class CalendarReplay(Emu):
    def _code(self,uc,addr,size,context):
        if addr in permitted:
            self.count+=1
            self.trace.append(addr)
        else:
            super()._code(uc,addr,size,context)
e=CalendarReplay(ig)
e.max_insns=1800
for plt,target in targets.items():
    e.w32(ig.plt[plt]["got"],target|1)
e.uc.mem_protect(0,ig.mapped()[0],UC_PROT_READ|UC_PROT_EXEC)
e.uc.reg_write(UC_ARM_REG_C1_C0_2,0xf00000)
e.uc.reg_write(UC_ARM_REG_FPEXC,1<<30)
def ctor_table(base,pool1,pool2):
    return e.r32((base+ig.word(pool1)+ig.word(pool2))&0xffffffff)+8
cal_vt=ctor_table(0x3e0ff0,0x3e10b4,0x3e10b8)
grid_vt=ctor_table(0x3ea626,0x3ea818,0x3ea81c)
assert (cal_vt,grid_vt)==(0x133bad0,0x133c908)
assert [e.r32(cal_vt+k) for k in (0x24,0x28,0x128,0x130,0x148,0x150,0x188)]==[
    0x5ed4b9,0x5ed4c7,0x3e099d,0x3e09d1,0x3e0a29,0x3e0a7d,0x3e0a6f]
assert e.r32(grid_vt+0x148)==0x3eb28d
assert list(ig.read(0x3e0a36+ig.word(0x3e0a3c),7))==list(range(7))
assert struct.unpack("<7I",ig.read(0x3e0a56+ig.word(0x3e0a60),28))==tuple(range(7))
cal=e.alloc(0x760,"calendar")
grid=cal+0x160
ids=e.alloc(32*8,"content")
out=e.alloc(8,"point")
e.w32(cal,cal_vt)
e.w32(grid,grid_vt)
returns=Counter()
boundaries=Counter()
def call(pc,args,value=None,writes=(),via=(),stop=None):
    e.uc.reg_write(UC_ARM_REG_FPSCR,0)
    result=e.call(pc,args)
    if stop is None:
        assert result==("return",) and e.sp_out==STACK+STACK_SIZE-0x1000,(hex(pc),result)
        returns[pc]+=1
    else:
        assert result[0]=="plt" and e.uc.reg_read(UC_ARM_REG_PC)==stop,(hex(pc),result)
        boundaries[pc]+=1
    if value is not None:
        assert e.r0==value&0xffffffff,(hex(pc),args,hex(e.r0),value)
    effects=[(a,w,v) for _,a,w,v in e.writes if not STACK<=a<STACK+STACK_SIZE]
    assert effects==list(writes),(hex(pc),effects,writes)
    for a,width,v in writes:
        assert int.from_bytes(e.uc.mem_read(a,width),"little")==v
    assert all(p in e.trace for p in via)
def bits(v):
    return struct.unpack("<I",struct.pack("<f",v))[0]
def f32(v):
    return struct.unpack("<f",struct.pack("<f",v))[0]
for signed in list(range(-20,22))+[-0x80000000,0x7fffffff]:
    call(weekday,[cal,signed],signed%7 if signed>=0 else 0)
for days,previous in ((28,31),(29,31),(30,31),(31,28),(31,29),(31,30),(31,31)):
    for lead in range(7):
        e.w8(cal+0x73c,[days,previous,lead])
        for cell in range(42):
            d=cell-lead
            want=-previous-1-d if d<0 else days-1-d if d>=days else d+1
            call(date,[cal,cell],want,via=[0x3e0a6e])
pairs=[(0x20000001,7),(0x20000001,8),(3,7),(0x20000001,7)]
for i,pair in enumerate(pairs):
    e.w32(ids+i*8,pair[0])
    e.w32(ids+i*8+4,pair[1])
for ptr,count in ((0,4),(ids,0),(ids,4)):
    e.w32(cal+0x734,ptr)
    e.w32(cal+0x738,count)
    for lead in (0,4,6):
        e.w8(cal+0x73e,[lead])
        for key in (*pairs[:3],(0x40000001,7),(3,8)):
            found=pairs.index(key) if ptr and count and key in pairs else -1
            call(index,[cal,*key],lead+found)
def coord(steps,gapx,gapy,cell):
    ix=cell%steps if steps else 0
    iy=cell//steps if steps else 0
    x,y=bits(f32(ix)*gapx),bits(f32(iy)*gapy)
    call(position,[out,cal,cell],out,[(out,4,x),(out+4,4,y)],via=[0x63ebc8,0x3e8442,0x3e8e1c,0x3e8d10])
for steps in (0,1,7,9):
    e.w32(grid+0x318,steps)
    e.w32(grid+0x324,bits(1.5))
    e.w32(grid+0x328,bits(2.25))
    for cell in (0,1,6,7,8,41,0x1000001,0xffffffff):
        coord(steps,1.5,2.25,cell)
for width,height,steps,lines in ((360.,240.,7,6),(123.875,94.5,5,4),(65538.,65543.,2,3),
                                 (1.,1.,7,6),(320.,240.,0,6),(320.,240.,7,0)):
    e.w32(cal+0x88,bits(width))
    e.w32(cal+0x8c,bits(height))
    if not steps or not lines:
        call(setup,[cal,steps,lines],via=[0x5ed4b8,0x5ed4c6])
        continue
    gx=(int(width)&0xffff)//steps
    gy=(int(height)&0xffff)//lines
    call(setup,[cal,steps,lines],writes=[
        (grid+0x324,4,bits(gx)),(grid+0x328,4,bits(gy)),(grid+0x318,4,steps),(grid+0x31c,4,lines)],
        via=[0x5ed4b8,0x5ed4c6,0x3eb28c])
    assert e.trace.count(0x3eb28c)==2
    for cell in (1,steps,steps*lines-1):
        coord(steps,float(gx),float(gy),cell)

e.w8(cal+0x73c,[29,31,4])
e.w32(cal+0x734,ids)
e.w32(cal+0x738,29)
for cell in (0,3,33,41):
    call(enter,[cal,cell],0,via=[date,0x3e09d0])
    assert 0x3e099c not in e.trace
for key in ((0,1),(1,0),(0xffffffff,1),(1,0xffffffff),(0,0)):
    e.w32(ids,key[0])
    e.w32(ids+4,key[1])
    call(enter,[cal,4],0,via=[date,0x3e099c,0x3e09d0])
for i,cell in ((0,4),(28,32),(0,260)):
    e.w32(ids+8*i,0x100+i)
    e.w32(ids+8*i+4,0x200+i)
    call(enter,[cal,cell],20,via=[date,0x3e099c,0x3e09d0],stop=0xfd974)
    assert (e.uc.reg_read(REGS[6]),e.uc.reg_read(REGS[5]))==(0x100+i,0x200+i)
# Independently verify how the previous-month and weekday fields are sourced.
assert ig.plt[0xfd370]["name"]=="date_time_get_days_of_month"
for year,month in ((2024,2),(2025,1)):
    assert e.call(0x3e0d28,[cal,year,month])[0]=="plt"
    assert e.uc.reg_read(UC_ARM_REG_PC)==0xfd370
    date_ptr=e.uc.reg_read(REGS[0])
    assert bytes(e.uc.mem_read(date_ptr,7))==struct.pack("<HBBBBB",year,month,1,0,0,0)
    assert all(STACK<=a<STACK+STACK_SIZE for _,a,_,_ in e.writes)
for pc in sorted(rows):
    print(json.dumps({**rows[pc],"returns":returns[pc],"allocation_stops":boundaries[pc],"stubbed_calls":0},
                     separators=(",",":")))
```
