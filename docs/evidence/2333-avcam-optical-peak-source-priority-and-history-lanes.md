# E2333 — Optical peak-source priority and history lane selection

Before the mode-zero optical fit can estimate a position, it chooses a source whose middle sample is at least as large as its neighbors. The original calls at `0x637e0cfc` and `0x637e0d10` link this selection to the same fit owner that E2329 verified on prepared triples. This record follows the ordinary source selection from its original entries and checks what reaches the next fit stage.

## Preferred source and fallback order

The chooser first tests the requested ordinal against the global history. With an admitted ordinal, it reads a 12-pair stock table and tries the preferred source for a matching preference word. The table maps preferences 18, 17, 14 and 13 to source 1, preference 16 to 2, preference 15 to 6, preference 12 to 10, preference 10 to 11, preferences 8, 2 and 1 to 3, and preference 6 to 12. A missing or rejected preference starts the fallback search. The original fallback table is `1, 6, 2, 3, 7, 10, 11, 12`. The loop explicitly skips 7. A rejected preferred source can therefore be tested again at its normal place in the fallback order. The chooser returns the first accepted source, or zero on exhaustion.

Each extraction reproduced 3,840 chooser returns. The corpus includes a winner at each of the seven fallback positions, complete exhaustion and an inadmissible global history. In 433 cases the preference changed the winning source. In 1,066 cases the fallback retried a rejected preference. The verifier checks every attempted source in order.

## Candidate test

For a candidate, the original ARM copy first places the packaged halfwords `0, 1, 2` in a local three-sample array. The routine checks ordinals `n−1`, `n` and `n+1` against that source's own history. Each admitted ordinal replaces the corresponding default with the low halfword of a selected four-byte sample. This explains why a missing neighbor can change which source is accepted. The fixture gives the unused high halfword a distinct value and verifies every admitted sample address, access width and original modulo operation.

The middle value must be at least both endpoints. Ties can qualify. With a zero control byte, the routine next checks the source's veto flag. A nonzero control byte bypasses that check for every tested source except 1. On success the routine returns the source number. Direct runs cover sources 1–12, 17 and 18 with bounded lanes and ordinary ordinals. The direct corpus includes 896 cases with no available sample, 448 with one, 896 with two and 1,344 with three. In 151 accepted cases all samples were present and the center tied an endpoint. Source production, calibration and diagnostic selectors remain open.

## Ordinals, row lookup and the caller

The 18-byte wrapper follows the stock singleton and passes the ordinal unchanged to E2329's signed inclusive history predicate. A second routine returns zero for a rejected ordinal. For admitted nonnegative ordinals it returns the base of a nine-byte row indexed by the ordinal modulo 90. The replay exercises both sides of the 89/90 and 179/180 boundaries. In 360 separate runs, the original caller reads a byte from the selected row using lane 0–8 and stores it at its own stack offset +0x142. The populated nine-byte rows are private scalar fixtures at the original table address. Admitted negative ordinals were excluded from the row lookup.

| Entry | Indexed bytes | New grade | Verified behavior |
| --- | ---: | --- | --- |
| `0x637e0920` | 112 | SPEC_READY | Choose from the packaged preference and fallback orders |
| `0x637e0880` | 160 | SPEC_READY | Evaluate an ordinary three-sample candidate and its veto |
| `0x63cedd7c` | 18 | SPEC_READY | Return the shared signed ordinal predicate for the packaged history |
| `0x637e1a78` | 36 | DECOMPILED | Resolve a nine-byte row for an admitted nonnegative ordinal |

All four starts previously held UNMAPPED grades. The optical fit keeps its E2329 grade. The only earlier exact mention of the candidate start marks the boundary of an unrelated literal interpretation.

For the mode-zero caller, 470 runs stop immediately before `0x637e0d1e`, after verifying the selected source history, lane, record and four register operands plus the stack argument. Another 18 calls return reason 4 on exhausted selection, and 24 return reason 6 when the global history rejects the ordinal. The later position estimator remains outside this handoff. All completed calls verify the native result, ordered candidate and sample accesses, stack restoration and preservation of the callee-saved integer registers. The verifier restricts guest writes to bounded stack or explicitly checked caller output fields. No live lens state enters the experiment.

## Reproduction

Save the two Python fences under `PACKET` and run from the repository root with Python assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function index. Both stock ILCE-6400 v2.00 extractions contain the 16,674,456-byte ORIL image at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 0dd5d52b
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 0dd5d52b
```

Both receipts have SHA-256 `975862fe028fbe0bc4780c8572b3009bcae99be179ed45d1bf1b36bf7a96f037`.

### verify.py

```python
"""Replay the lens fit's optical-history source preference and three-sample test."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CHOOSE, PEAK, WRAP, LANE_ROW = 0x637e0920, 0x637e0880, 0x63cedd7c, 0x637e1a78
FIT, HANDOFF = 0x637e0c44, 0x637e0d1e
ADMIT, WORD, MOD, VETO, COPY = 0x63ce2750, 0x63ce0724, 0x63ce3c28, 0x63ceca80, 0x63ab8098
CONTEXT, SLOT, ROWS = 0x641fd778, 0x64531b00, 0x6448733e
PREFS, FALLBACK, SEED = 0x63e14cc0, 0x63e14ca0, 0x63e494a4
PREFERRED = {18:1,17:1,16:2,15:6,14:1,13:1,12:10,10:11,8:3,6:12,2:3,1:3}
PRIORITY = (1,6,2,3,10,11,12)
# Offset and lane stride of each ordinary measured sample history.
HIST = {1:(0x188,360),2:(0x1b0,360),3:(0x200,360),4:(0x1d8,360),5:(0x228,360),
        6:(0x250,360),7:(0x278,360),8:(0x2a0,360),9:(0x2c8,360),10:(0xe30,120),
        11:(0xe58,120),12:(0xe80,120),17:(0x12e0,0),18:(0x1308,0)}
FLAG = {1:2,2:3,3:4,6:11,7:12,10:8,11:9,12:10}
PAGE, INNER, VALUES, STACK, STOP = (0x25210000+i*4096 for i in (0,1,2,3,5))
OWNER, SOURCE, OUTPUT, SETTINGS = (PAGE+i for i in (64,256,512,768))
SP = STACK+2048
R = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
WINDOW, WINDOW_END = 0x637e1644, 0x637e1656
CODE = ((WINDOW,WINDOW_END),(PEAK,0x637e091c),(CHOOSE,0x637e0986),(LANE_ROW,0x637e1a96),(WRAP,0x63cedd8e),
        (FIT,0x637e0c98),(0x637e0cf4,HANDOFF+4),(0x637e0d70,0x637e0d8c),
        (0x637e0ed8,0x637e0efa),(0x637e4824,0x637e482c),(0x63cecbd4,0x63cecbd8),
        (0x63cecac0,0x63cecac8),(0x63ce2746,0x63ce277a),(0x63ce05aa,0x63ce05ca),
        (0x63ce91a4,0x63ce91a8),(WORD,0x63ce0738),(0x63ce0706,WORD),(0x63ce06d8,0x63ce06ee),
        (MOD,0x63ce3c3a),(0x635d9b28,0x635d9d7a),(0x635d9d84,0x635d9d9e),
        (0x635da034,0x635da04e),(0x635d9da6,0x635da022),(COPY,0x63ab8150),
        (0x63ce2c74,0x63ce2c82),(0x63ce2ca6,0x63ce2d2e),
        (0x63ce279a,0x63ce283e),(0x63ce2c66,0x63ce2c74),(VETO,0x63ceca8a),(0x63ceca96,0x63cecac0))

def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    def words(at,n):
        return unpack_from(f"<{n}I",image,at-BASE)
    pairs=words(PREFS,24)
    assert list(zip(pairs[::2],pairs[1::2]))==list(PREFERRED.items())
    assert words(FALLBACK,8)==(1,6,2,3,7,10,11,12)
    assert unpack_from("<3H",image,SEED-BASE)==(0,1,2)
    assert words(SLOT,1)==(CONTEXT,) and words(0x645a7868,1)==(MOD|1,)
    assert (0x637e1a90+words(0x637e1a98,1)[0])&0xffffffff==ROWS
    return image

def word(n):
    return pack("<I",n&0xffffffff)

def hist_address(kind,lane):
    offset,stride=HIST[kind]
    return CONTEXT+offset+stride*lane

class Replay:
    def __init__(self,image):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        code_pages={p for lo,hi in CODE for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}
        tables={p&~4095 for p in (SLOT,PREFS,FALLBACK,SEED)}
        for p in code_pages|tables:
            vm.mem_map(p,4096,5 if p in code_pages else 1)
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        for p in (PAGE,INNER,VALUES,STACK):
            vm.mem_map(p,4096,3)
        vm.mem_map(ROWS&~4095,4096,1)
        self.context_base=CONTEXT&~4095
        vm.mem_map(self.context_base,12288,3)
        self.counts=Counter()
        self.trace=sha256()
        self.events=[]
        self.writes=[]
        vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
        vm.hook_add(u.UC_HOOK_BLOCK,self.block)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.read)

    def block(self,vm,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),(hex(pc),size)
        if pc==PEAK:
            self.events.append(("candidate",vm.reg_read(R[3]),vm.reg_read(R[2])))
        elif pc==ADMIT:
            self.events.append(("ordinal",vm.reg_read(R[0]),vm.reg_read(R[1])))
        elif pc==WORD:
            self.events.append(("sample",vm.reg_read(R[0]),vm.reg_read(R[1])))
        elif pc==VETO:
            self.events.append(("veto",vm.reg_read(R[0]),vm.reg_read(R[1])))
        elif pc==COPY:
            assert not vm.reg_read(arm.UC_ARM_REG_CPSR)&32
            assert vm.reg_read(R[1])==SEED and vm.reg_read(R[2])==6
        elif pc==MOD:
            self.events.append(("mod",vm.reg_read(R[0]),vm.reg_read(R[1])))

    def write(self,vm,kind,at,size,value,_):
        if self.window and (at,size) in ((SP+0x13c,4),(SP+0x142,1)):
            self.writes.append((at,size,value&((1<<(8*size))-1)))
            return
        if SP-336<=at<at+size<=SP:
            return
        assert self.outer and PAGE<=at<at+size<=PAGE+4096,(hex(at),size)
        self.writes.append((at,size,value&((1<<(8*size))-1)))

    def read(self,vm,kind,at,size,value,_):
        if ROWS<=at<at+size<=ROWS+810:
            self.events.append(("lane_byte",at,size))
        if VALUES<=at<at+size<=VALUES+4096:
            self.events.append(("halfword",at,size))
        if SETTINGS+0x244<=at<at+size<=SETTINGS+0x244+13*9:
            self.events.append(("flag_byte",at,size))

    def call(self,entry,args,extra,expected,events,ops=(),handoff=None):
        vm=self.vm
        self.outer=entry==FIT
        self.window=False
        before=bytes(vm.mem_read(PAGE,4096))
        vm.mem_write(STACK,bytes([0xcc])*4096)
        vm.mem_write(SP,word(extra))
        saved=[0x54100000+i for i in range(13)]
        for reg,value in zip(R,saved):
            vm.reg_write(reg,value)
        for reg,value in zip(R,args):
            vm.reg_write(reg,value&0xffffffff)
        vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        self.events.clear()
        self.writes.clear()
        until=HANDOFF if handoff is not None else STOP
        vm.emu_start(entry|1,until,count=15000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==until,(hex(entry),hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        if handoff is None:
            assert vm.reg_read(R[0])==expected,(hex(entry),vm.reg_read(R[0]),expected)
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and [vm.reg_read(r) for r in R[4:12]]==saved[4:12]
        else:
            assert [vm.reg_read(r) for r in R[:4]]==list(handoff)
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-128 and bytes(vm.mem_read(SP-128,4))==word(OUTPUT)
        assert self.events==events,(hex(entry),self.events[:16],events[:16],len(self.events),len(events))
        assert self.writes==list(ops),(self.writes,ops)
        after=bytearray(before)
        for at,size,v in ops:
            after[at-PAGE:at-PAGE+size]=v.to_bytes(size,"little")
        assert vm.mem_read(PAGE,4096)==after
        assert bytes(vm.mem_read(SP-400,48))==bytes([0xcc])*48
        assert bytes(vm.mem_read(SP,36))==word(extra)+bytes([0xcc])*32
        self.counts[hex(entry) if handoff is None else "outer_handoff"]+=1
        self.trace.update(pack("<4I",entry,expected,len(events),len(ops)))
        self.trace.update(repr(events).encode())
        vm.mem_write(PAGE,before)

    def lane_window(self,ordinal,lane,table):
        vm=self.vm
        self.outer=False
        self.window=True
        self.events.clear()
        self.writes.clear()
        vm.mem_write(STACK,bytes([0xcc])*4096)
        vm.mem_write(SP+0x24,word(SOURCE))
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        preceding=0x72533200+lane
        vm.mem_write(SOURCE,word(preceding))
        vm.reg_write(R[0],SOURCE)
        vm.reg_write(R[4],lane)
        vm.reg_write(R[9],ordinal)
        vm.emu_start(WINDOW|1,WINDOW_END,count=400)
        at=9*(ordinal%90)+lane
        assert vm.reg_read(arm.UC_ARM_REG_PC)==WINDOW_END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==ROWS+at-lane and vm.reg_read(R[3])==table[at]
        assert self.events==[("ordinal",CONTEXT,ordinal),("lane_byte",ROWS+at,1)]
        assert self.writes==[(SP+0x13c,4,preceding),(SP+0x142,1,table[at])]
        assert bytes(vm.mem_read(SP+0x140,6))==bytes([0xcc,0xcc,table[at],0xcc,0xcc,0xcc])
        self.counts["caller_lane_reads"]+=1
        self.trace.update(pack("<4I",WINDOW,ordinal,lane,table[at]))

def verify(image):
    runner=Replay(image)
    vm=runner.vm
    stats=Counter()
    modes=list(HIST)
    def fixture(lane,ordinal,gate,history,signals,flagged,bypass,layout):
        ctx=bytearray([0x5d])*12288
        inner=bytearray([0xab])*4096
        values=bytearray([0xdd])*4096
        page=bytearray([0xad])*4096
        def cword(at,offset,v):
            pack_into("<I",ctx,at-runner.context_base+offset,v&0xffffffff)
        for off,v in zip((8,16,20),gate):
            cword(CONTEXT,off,v)
        pack_into("<3I",page,OUTPUT-PAGE,555,ordinal,0)
        pack_into("<I",page,OUTPUT-PAGE+16,123)
        page[SOURCE-PAGE]=bypass
        pack_into("<I",page,SOURCE-PAGE+16,SETTINGS)
        flagbase=SETTINGS+0x244+13*lane
        for k,off in FLAG.items():
            page[flagbase-PAGE+off]=0x81 if k in flagged else 0
        for k in modes:
            outer=hist_address(k,lane)
            h=INNER+k*104+layout*8
            backing=VALUES+k*128+layout*16
            cap,lo,hi=history[k]
            bias=layout+3*k
            for off,v in ((8,cap),(12,bias),(16,lo),(20,hi),(32,h),(36,2)):
                cword(outer,off,v)
            for off,v in ((4,7),(12,9),(28,MOD|1),(32,backing)):
                pack_into("<I",inner,h-INNER+off,v)
            for shift,y in zip((-1,0,1),signals[k]):
                ix=((ordinal+shift+bias+2)&0xffffffff)%7
                pack_into("<I",values,backing-VALUES+4*ix,((0xe100+ix)<<16)|y)
        for at,data in ((runner.context_base,ctx),(INNER,inner),(VALUES,values),(PAGE,page)):
            vm.mem_write(at,bytes(data))
        return flagbase

    def admitted(gate,n):
        cap,lo,hi=gate
        return bool(cap and (hi+1-lo)&0xffffffff and lo<=n<=hi)

    for layout in (0,1):
        table=bytes((31*j+17*layout+5*(j//9))&255 for j in range(810))
        vm.mem_write(ROWS,table)
        for n in (-17,-1,0,1,88,89,90,91,179,180,901,10199):
            for gate in ((60,n,n),(60,n+1,n+3),(0,n,n),(60,5,4),(60,max(0,n-2),n+4)):
                for off,v in zip((8,16,20),gate):
                    vm.mem_write(CONTEXT+off,word(v))
                ok=admitted(gate,n)
                ev=[("ordinal",CONTEXT,n&0xffffffff)]
                runner.call(WRAP,(n,),0,int(ok),ev)
                if n>=0 or not ok:
                    runner.call(LANE_ROW,(n,),0,ROWS+9*(n%90) if ok else 0,ev)
                if ok and n>=0:
                    for lane in range(9):
                        runner.lane_window(n,lane,table)
        assert bytes(vm.mem_read(ROWS,len(table)))==table
        for trial in range(128):
            lane=(trial+layout)%9
            # The outermost optical fields overlap if different lanes are initialized together.
            ordinal=(7,18,33,94)[trial%4]
            gate=(0,ordinal,ordinal) if trial%16==15 else (60,ordinal-3,ordinal+3)
            history={}
            signals={}
            flagged=set()
            for k in modes:
                selector=(trial//4+k+layout)%6
                history[k]=((60,ordinal-1,ordinal+1),(60,ordinal,ordinal+1),(60,ordinal-1,ordinal),
                            (60,ordinal,ordinal),(0,ordinal-1,ordinal+1),(60,ordinal+1,ordinal))[selector]
                shape=(k*3+trial//2+layout)%7
                signals[k]=((0,10,19),(100,7,6),(4,300,20),(7,7,7),(65535,65535,0),
                            (0,0,0),(300,2,65535))[shape]
                if (k+trial)%4==0:
                    flagged.add(k)
            # Explicit winner at each priority rank, then exhaustion, a strict peak and ties.
            if trial<32:
                gate=(60,ordinal-2,ordinal+2)
                target=PRIORITY[trial%8] if trial%8<7 else 0
                history={k:(60,ordinal-1,ordinal+1) for k in modes}
                signals={k:((5,22,5) if k==target else (20,1,40)) for k in modes}
                flagged.clear()
            bypass=(0,1,213)[trial%3]
            flagbase=fixture(lane,ordinal,gate,history,signals,flagged,bypass,layout)
            def assess(k):
                outer=hist_address(k,lane)
                ev=[("candidate",k,lane)]
                measured=[0,1,2]
                for i,delta in enumerate((-1,0,1)):
                    sample=ordinal+delta
                    ev.append(("ordinal",outer,sample))
                    if admitted(history[k],sample):
                        biased=(sample+layout+3*k+2)&0xffffffff
                        ptr=VALUES+k*128+layout*16+4*(biased%7)
                        ev.extend((("sample",outer,sample),("mod",biased,7),("halfword",ptr,2)))
                        measured[i]=signals[k][i]
                accepted=measured[1]>=max(measured[0],measured[2])
                if accepted and (not bypass or k==1):
                    ev.append(("veto",flagbase,k))
                    if k in FLAG:
                        ev.append(("flag_byte",flagbase+FLAG[k],1))
                    accepted=k in FLAG and k not in flagged
                return k if accepted else 0,ev
            for k in modes:
                expected,events=assess(k)
                runner.call(PEAK,(OWNER,OUTPUT,lane,k),SOURCE,expected,events)
                actual_slots=sum(event[0]=="halfword" for event in events)
                stats[f"direct_slots_present_{actual_slots}"]+=1
                if actual_slots==3 and signals[k][1] in (signals[k][0],signals[k][2]):
                    stats["direct_tie_accepted"]+=int(bool(expected))
                stats["candidate_returned_kind"]+=int(expected!=0)
                stats["candidate_returned_zero"]+=int(expected==0)
            ordinary_winner=next((k for k in PRIORITY if assess(k)[0]),0)
            for pref in (*PREFERRED,0,7,0x102):
                vm.mem_write(OUTPUT+8,word(pref))
                events=[("ordinal",CONTEXT,ordinal)]
                expected=0
                if admitted(gate,ordinal):
                    for k in ((PREFERRED[pref],) if pref in PREFERRED else ())+PRIORITY:
                        expected,ev=assess(k)
                        events.extend(ev)
                        if expected:
                            break
                runner.call(CHOOSE,(OWNER,OUTPUT,lane,SOURCE),0,expected,events)
                stats["chosen_"+str(expected)]+=1
                if pref in PREFERRED and admitted(gate,ordinal):
                    stats["preference_changes_winner"]+=int(expected!=ordinary_winner)
                    stats["rejected_preference_retried"]+=int(
                        sum(e[0]=="candidate" and e[1]==PREFERRED[pref] for e in events)==2)
                if pref not in (0,18):
                    continue
                outer_events=[("ordinal",CONTEXT,ordinal)]
                ops=[(OWNER+12,4,0),(OWNER+16,1,1)]
                if admitted(gate,ordinal):
                    outer_events+=events
                if expected:
                    ops.append((OWNER+16,1,0))
                    handoff=(OWNER,SOURCE,hist_address(expected,lane),lane)
                    runner.call(FIT,(OWNER,0,SOURCE,lane),OUTPUT,expected,outer_events,ops,handoff)
                else:
                    reason=4 if admitted(gate,ordinal) else 6
                    ops.extend(((OWNER+12,4,0),(OUTPUT+104,4,0),(OUTPUT+16,4,123)))
                    runner.call(FIT,(OWNER,0,SOURCE,lane),OUTPUT,reason,outer_events,ops)
                    stats["outer_reason_"+str(reason)]+=1
    assert all(stats["chosen_"+str(k)] for k in (0,*PRIORITY))
    assert all(stats[key]>0 for key in ("preference_changes_winner","rejected_preference_retried",
                                        "direct_tie_accepted","direct_slots_present_0",
                                        "direct_slots_present_1","direct_slots_present_2","direct_slots_present_3"))
    return {"image":SHA,"unicorn":u.__version__,"entries":dict(sorted(runner.counts.items())),
            "cases":dict(sorted(stats.items())),"trace_sha256":runner.trace.hexdigest()}

if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Authenticate the optical source-selection family and prior exact credits."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,CHOOSE,PEAK,WRAP,LANE_ROW,FIT,HANDOFF,ADMIT,WORD,MOD,VETO,COPY
from verify import CONTEXT,SLOT,ROWS,PREFS,FALLBACK,SEED,PREFERRED,PRIORITY,SHA,stock

REFS=("edd7be1f","0dd5d52b")
SIZES={CHOOSE:112,PEAK:160,WRAP:18,LANE_ROW:36}
INCOMING={CHOOSE:((0x637e0cfc,FIT),),PEAK:((0x637e0952,CHOOSE),(0x637e0974,CHOOSE)),
          LANE_ROW:((0x6379f376,0x6379f0dc),(0x637e164a,0x637e153c),
                    (0x637e1724,0x637e153c),(0x637e172e,0x637e153c),(0x637e79fc,0x637e7398))}
EDGES={
    CHOOSE:((0x637e092e,WRAP,"bl"),(0x637e0952,PEAK,"bl"),(0x637e0974,PEAK,"bl")),
    PEAK:((0x637e0896,0x637e4824,"bl"),(0x637e089e,0x63ce2c74,"bl"),
          (0x637e08b4,COPY,"blx"),(0x637e08be,0x63ce91a4,"bl"),
          (0x637e08c8,WORD,"bl"),(0x637e090a,VETO,"bl")),
    WRAP:((0x63cedd80,0x637e4824,"bl"),),
    LANE_ROW:((0x637e1a7c,WRAP,"bl"),(0x637e1a86,0x635da034,"bl")),
}
SHARD="docs/avcam-map/shards/S9R_residue.json"

def git(*args):
    return subprocess.check_output(("git",*args),text=True)

def check(image,index,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn,=d.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str
    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]
    for load,reg,imm,add,pool,target in (
            (0x637e0938,"r3",0x4c,0x637e093c,0x637e0988,PREFS),
            (0x637e0962,"r3",0x28,0x637e0964,0x637e098c,FALLBACK),
            (0x637e08a2,"r1",0x78,0x637e08a8,0x637e091c,SEED),
            (0x637e1a8a,"r4",0xc,0x637e1a8c,0x637e1a98,ROWS),
            (0x637e4824,"r0",4,0x637e4826,0x637e482c,SLOT)):
        assert op(load)==("ldr",f"{reg}, [pc, #{imm if imm==4 else hex(imm)}]")
        assert op(add)==("add",f"{reg}, pc")
        assert ((load+4)&~3)+imm==pool
        assert (word(pool)+add+4)&0xffffffff==target
    assert word(SLOT)==CONTEXT and word(0x645a7868)==MOD|1
    pairs=unpack_from("<24I",image,PREFS-BASE)
    assert dict(zip(pairs[::2],pairs[1::2],strict=True))==PREFERRED
    fallback=unpack_from("<8I",image,FALLBACK-BASE)
    assert tuple(i for i in fallback if i!=7)==PRIORITY
    assert op(0x637e0968)==("cmp","r3, #7")
    assert unpack_from("<3H",image,SEED-BASE)==(0,1,2)
    assert op(0x63cedd8a)==("b.w","#0x63cecbd4")
    assert op(0x63cecbd4)==("b.w",f"#{ADMIT:#x}")
    assert op(HANDOFF)==("bl","#0x637e0990")
    assert op(0x637e0d10)==("bl","#0x63ce2c74")
    assert op(0x637e1650)==("ldrb","r3, [r0, r4]")
    assert op(0x637e1652)==("strb.w","r3, [sp, #0x142]")
    assert op(0x637e1a84)==("movs","r1, #0x5a")
    assert op(0x637e1a8e)==("add.w","r1, r1, r1, lsl #3")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        s=avcam_shards._signals(db)
        assert s["meta"]["image_sha256"]==SHA and len(s["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(s),s)
        for entry,extent in SIZES.items():
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchone()==(extent,"code","prologue")
            actual=db.execute("select site_va,callee_va,kind from call_edge where caller_va=? order by site_va",(entry,)).fetchall()
            assert actual==list(EDGES[entry])
            for site,target,kind in actual:
                assert op(site)==(kind,f"#{target:#x}")
        for entry,edges in INCOMING.items():
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(entry,)).fetchall()==[
                (site,owner,"bl") for site,owner in edges]
            for site,_ in edges:
                assert op(site)==("bl",f"#{entry:#x}")
        wrapper=db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",(WRAP,)).fetchall()
        assert len(wrapper)==82
        assert {(0x637e092e,CHOOSE,"bl"),(0x637e1a7c,LANE_ROW,"bl")}<=set(wrapper)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            assert all(int(str(json.loads(line)["va"]),0) not in SIZES for line in
                       git("show",f"{ref}:docs/avcam-map/{ledger}.jsonl").splitlines())
        for entry in SIZES:
            found=subprocess.run(("git","grep","-in",f"{entry:x}",ref,"--","docs/evidence","docs/avcam-map","docs/map/sources"),
                                 capture_output=True,text=True)
            assert not found.stderr
            if entry==PEAK:
                line,=found.stdout.splitlines()
                assert found.returncode==0 and f":{SHARD}:" in line and "Not an MMIO page:" in line
            else:
                assert found.returncode==1 and not found.stdout
    return dict(image=SHA,rows={hex(a):k for a,k in SIZES.items()},wrapper_incoming=len(wrapper),
                refs=list(refs),preferred=hex(PREFS),fallback=hex(FALLBACK),seed=hex(SEED))

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
