# E2331 — CAP coring source calibration branches

E2326 verifies ordinary mode five at the exact 2,004-byte S9R `ModulateCoringCAP` start `0x6399ded8`. This evidence separately enters CAP in modes three, four and six and repeats the same fixtures from the true `CalcCoring` start `0x6399e6a4`. The original call at `0x6399e716` reaches CAP and the enclosing function finishes the two ordered unsigned output clamps. The scalar override byte is prepared clear on the parent route. The caller's corrected index begins eight bytes after its true entry.

The three CAP modes share the same entrance. The full word at input +0x90 chooses the next numerical branch through a packaged 22-entry halfword table for values 7 through 28. Membership independently verifies each table entry. The replays cover the following three target families.

| Original target | Input +0x90 | Measured branch |
| --- | --- | --- |
| `0x6399e45e` | Outside 7–28, or 10, 14, 16, 17, 19, 21–26 | Four original brackets and eight halfword interpolations. The final two calls select ordinate zero from separately initialized bracket state. |
| `0x6399dfa4` | 7, 11, 12, 13 | Four brackets and eight interpolations. The final two calls consume the eleven-knot bracket. Input byte +0x62 selects one of two ordinate layouts for the middle two groups. |
| `0x6399e3de` | 28 | Three brackets and six interpolations. The group keyed by +0x72 is omitted, and the final two calls select ordinate zero. |

The first bracket always uses four halfword knots at +0x50 of the stock pointer-selected knot record and key +0x70 from the input. Its two ordinate rows are at +0x92 and +0x52 in the calibration record. The next bracket uses four knots at calibration +0x5a and key +0x76. The optional third bracket uses six knots at calibration +0x4d8 and key +0x72. The next table lists their ordinate rows. The pointers in the packaged image remain intact while the experiment supplies private monotonic knot and ordinate arrays at the referenced addresses.

| Branch | Second bracket ordinate pair | Third bracket ordinate pair |
| --- | --- | --- |
| Shared fallback | +0xa4, +0x70 | +0x520, +0x514 |
| Bank-switch branch, +0x62 nonzero | +0xa4, +0x70 | +0x520, +0x514 |
| Bank-switch branch, +0x62 zero | +0x4c0, +0x4b8 | +0x550, +0x544 |
| Selector 28 | +0xa4, +0x70 | Omitted |

The final bracket uses eleven halfword knots at knot-record +0x3a with input key +0x94. On the bank-switch branch, both final calls use that bracket with calibration ordinate rows +0x7c and +0x3c. On the fallback and selector 28, the same bracket still executes, but the two calls use a different four-knot descriptor that initialization leaves in its ordinate-zero state. Independently varied key values 0, 57 and 65,535 distinguish that behavior. The oracle verifies the actual descriptor pointer of each call as well as the final sums.

The two summed lanes feed the original E2288 adjustment call. The replay admits its identity path and fixed-add options 1, 4 and 5, with other adjustment fields zero. The lane sums narrow to halfwords before the adjustment, then the adjusted values narrow again at the two output stores. Six earlier calibration copies precede the final stores. When the original parent calls CAP, its two ordered clamps follow the original output writes. All private buffers are disjoint and aligned. The oracle verifies signed interpolation and divider arguments, issued call order, every output store, complete output and unchanged input pages, stack canaries, preserved registers and the genuine return.

The remaining selectors 8/20, 9, 15, 18 and 27 reach different original target families. Their numerical bodies are outside this proof. Selector 9 includes a signed subselector check at `0x6399e3ae`: values 0 through 7 reach local alternatives, while other values branch to `0x6399e67c`, before the adjustment. That branch stays outside the replay. The wider CAP and CalcCoring grades remain DECOMPILED. No function or tag credit is added.

Each stock extraction completes 80,640 genuine returns, split evenly between direct CAP and enclosing CalcCoring calls. The replay observes 319,680 bracket calls, 639,360 interpolation calls, 197,568 signed divider calls and 765,864 ordered stores. Membership identifies the exact same CAP row on both frozen references.


## Reproduction

Save both Python fences under `PACKET`. Run from the repository root with assertions enabled, Capstone, Unicorn 2.1.4 and the corrected 58,144-function SQLite index. Both independent ILCE-6400 2.00 ORIL extractions have 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 0dd5d52b
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 0dd5d52b
```

The matching receipts have SHA-256 `623732028c43de227cb759819d12cb8895001394f29be6d923fd57c72db001c9`.

### verify.py

```python
"""Replay stock CAP coring modes three, four and six on three local table paths."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INIT, BRACKET, INTERP, DIV = 0x63d40d10, 0x63d40d20, 0x63948988, 0x635d9da0
CAP, PARENT, ADJUST = 0x6399ded8, 0x6399e6a4, 0x6399dd10
CAL, KNOT = 0x64422748, 0x64332340
CAL_SLOT, KNOT_SLOT = 0x645a3298, 0x645aa864
OVERRIDE_SLOT, OVERRIDE = 0x645a771c, 0x6449131d
OUT, INPUT, STACK, END = (0x24700000+i*4096 for i in range(4))
SP = STACK+2048
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((PARENT,0x6399e71c),(0x6399e726,0x6399e768),(CAP,0x6399df20),
        (0x6399df28,0x6399df78),(0x6399dfa4,0x6399e072),(0x6399e3de,0x6399e45e),(0x6399e45e,0x6399e514),(0x6399e680,0x6399e686),
        (ADJUST,0x6399decc),(INIT,0x63d40daa),
        (INTERP,0x63948a24),(0x635d9b28,0x635da022))
MASK = 65535
FALLBACK_SELECTORS = (0,6,29,0x10007,10,14,16,17,19,21,22,23,24,25,26)
OTHER_BANK_SELECTORS = (7,11,12,13)
ROUTES = tuple((sel,0) for sel in FALLBACK_SELECTORS) + tuple(product(OTHER_BANK_SELECTORS,(0,1,255))) + ((28,0),)


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    for slot, expected in ((CAL_SLOT,CAL),(KNOT_SLOT,KNOT),(OVERRIDE_SLOT,OVERRIDE)):
        assert unpack_from("<I",data,slot-BASE)==(expected,)
    return data


def curve(knots, ordinates, key):
    pairs = sorted(zip(knots, ordinates, strict=True))
    if key < pairs[0][0]:
        return pairs[0][1], []
    if key >= pairs[-1][0]:
        return pairs[-1][1], []
    for (x0,y0),(x1,y1) in zip(pairs,pairs[1:]):
        if x0 <= key < x1:
            d = x1-x0
            n = (key-x0)*(y1-y0)
            n += d//2 if y1>=y0 else -(d//2)
            return (y0+(abs(n)//d if n>=0 else -(abs(n)//d)))&MASK, [(n&0xffffffff,d)]
    raise AssertionError(key)


def verify(data):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {p for lo,hi in CODE for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}
    for p in sorted(pages|{x&~4095 for x in (CAL_SLOT,KNOT_SLOT,OVERRIDE_SLOT)}):
        vm.mem_map(p,4096,5 if p in pages else 1)
        vm.mem_write(p,data[p-BASE:p-BASE+4096])
    for addr in (CAL,KNOT,OVERRIDE):
        vm.mem_map(addr&~4095,4096,1)
    vm.mem_write(OVERRIDE,b"\0")
    for p in (OUT,INPUT,STACK):
        vm.mem_map(p,4096,3 if p!=INPUT else 1)
    seen, divisions, stores, edges = [], [], [], []
    counts = Counter()
    digest = sha256()

    def call(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (CAP,ADJUST):
            edges.append(pc)
        if pc in (INIT,BRACKET,INTERP,DIV):
            args = tuple(cpu.reg_read(reg) for reg in R[:3 if pc==BRACKET else 2])
            (divisions if pc==DIV else seen).append(args if pc==DIV else (pc,args))

    def memory(cpu, kind, addr,size,value,_):
        if SP-512<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert OUT<=addr<addr+size<=OUT+16,hex(addr)
            stores.append((addr-OUT,size,value&((1<<(size*8))-1)))
        else:
            assert (CAL<=addr<addr+size<=CAL+0x600 or KNOT<=addr<addr+size<=KNOT+0x62
                    or INPUT<=addr<addr+size<=INPUT+0xa6 or OUT<=addr<addr+size<=OUT+16
                    or addr in (CAL_SLOT,KNOT_SLOT,OVERRIDE_SLOT,OVERRIDE)
                    or 0x6399e688<=addr<addr+size<=0x6399e694
                    or 0x6399e768<=addr<addr+size<=0x6399e774
                    or 0x6399decc<=addr<addr+size<=0x6399ded8
                    or 0x6399dd4e<=addr<addr+size<=0x6399dd57
                    or 0x6399df20<=addr<addr+size<=0x6399df28
                    or 0x6399df78<=addr<addr+size<=0x6399dfa4),hex(addr)

    vm.hook_add(u.UC_HOOK_CODE,call)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    for entry,mode,route,backwards,scale,adjust in product(
            (CAP,PARENT),(3,4,6),ROUTES,(False,True),(1,181),(0,1,4,5)):
        selector, lane_gate = route
        alternate = selector in OTHER_BANK_SELECTORS
        short = selector==28
        second = (0x4c0,0x4b8) if alternate and not lane_gate else (0xa4,0x70)
        third = (0x550,0x544) if alternate and not lane_gate else (0x520,0x514)
        rows = ((0x50,0x92,0x52,4,0x70),
                (0x5a,*second,4,0x76),
                (0x4d8,*third,6,0x72),
                (0x3a,0x7c,0x3c,11,0x94))
        cal = bytearray([0xa6])*4096
        knot_page = bytearray([0x8d])*4096
        baseoff = CAL&4095
        outputs = [(10,2,0xa0),(2,2,0x6c),(12,2,0xa2),(4,2,0x6e),(14,1,0xb1),(6,1,0xb0)]
        expected_tail=[]
        for i,(other,width,from_off) in enumerate(outputs):
            value=(41,530,623,505,62,203)[i] if scale==181 else (41,53,62,75,92,103)[i]
            pack_into("<H" if width==2 else "<B",cal,baseoff+from_off,value)
            expected_tail.append((other,width,value))
        series=[]
        for j,(ko,yo,zo,n,field) in enumerate(rows):
            knot = [11+j*4+i*(17+j*2) for i in range(n)]
            if backwards:
                knot.reverse()
            if j==3 and not alternate:
                y,z=(261*scale,),(322*scale,)
            else:
                y = [(88+3*j+9*i)*scale for i in range(n)]
                z = [(341-11*j-21*i)*scale for i in range(n)]
            target, anchor=(cal,CAL) if j in (1,2) else (knot_page,KNOT)
            pack_into("<"+"H"*n,target,(anchor&4095)+ko,*knot)
            for o,values in ((yo,y),(zo,z)):
                pack_into("<"+"H"*len(values),cal,baseoff+o,*values)
            series.append((knot,y,z))
        deltas={1:(0x43e,0x43c),4:(0x442,0x440),5:(0x446,0x444)}
        for o,value in zip(deltas.get(adjust,()),(701,211)):
            pack_into("<H",cal,baseoff+o,value)
        vm.mem_write(CAL&~4095,bytes(cal))
        vm.mem_write(KNOT&~4095,bytes(knot_page))
        for sample, key94 in product((-2,0,1,2,3,4,5,6,8,11),(0,57,65535)):
            source = bytearray(4096)
            for o,v in ((0x34,adjust),(0x88,mode),(0x90,selector)):
                pack_into("<I",source,o,v)
            source[0x62] = lane_gate
            frame = SP-(16 if entry==PARENT else 0)-176
            expected_calls = [(INIT,(frame+o,n)) for o,n in (
                (0x74,11),(0x60,4),(0x4c,4),(0x38,4),(0x24,6))]
            expected_div=[]
            bracket_calls, interpolation_calls = [], []
            low,high=0,0
            for j,((ko,yo,zo,n,field),(knot,y,z)) in enumerate(zip(rows,series,strict=True)):
                key=0 if sample<0 else sorted(knot)[min(sample,n-1)]+(3 if sample in (1,4,6,11) else 0)
                if j==3:
                    key=key94
                pack_into("<H",source,field,key)
                bracket=frame+(0x4c,0x38,0x24,0x74)[j]
                residual=frame+0x60 if j==3 and not alternate else bracket
                bank=CAL if j in (1,2) else KNOT
                bracket_calls.append((BRACKET,(bracket,bank+ko,key)))
                interpolation_calls.append(((INTERP,(residual,CAL+yo)),(INTERP,(residual,CAL+zo))))
                if j==3 and not alternate:
                    a,b=y[0],z[0]
                else:
                    a,da=curve(knot,y,key)
                    b,db=curve(knot,z,key)
                    if not (short and j==2):
                        expected_div.extend(da+db)
                if not (short and j==2):
                    high+=a
                    low+=b

            expected_calls += [bracket_calls[0], *interpolation_calls[0], bracket_calls[1]]
            if not short:
                expected_calls.append(bracket_calls[2])
            expected_calls += [*interpolation_calls[1]]
            if not short:
                expected_calls.extend(interpolation_calls[2])
            expected_calls += [bracket_calls[3], *interpolation_calls[3]]
            expected_calls += [(INIT,(frame-60,3)),(INIT,(frame-80,2)),(INIT,(frame-100,2))]
            expected_low=(low+(211 if adjust else 0))&MASK
            expected_r0=frame-100
            expected=[*expected_tail,(8,2,(high+(701 if adjust else 0))&MASK),(0,2,expected_low)]
            if entry==PARENT:
                fields = {o:v for o,_,v in expected}
                for origin in (0,8):
                    bound=511
                    for o in (origin+4,origin+2,origin):
                        value=fields[o]
                        if value>bound:
                            expected.append((o,2,bound))
                        else:
                            bound=value
            output = bytearray([0xd5])*4096
            vm.mem_write(OUT,bytes(output))
            vm.mem_write(INPUT,bytes(source))
            stack = bytes([0xb9])*4096
            vm.mem_write(STACK,stack)
            saved = [0x52421000+i for i in range(8)]
            for r,v in zip(R[4:12],saved):
                vm.reg_write(r,v)
            for r,v in ((R[0],OUT),(R[1],INPUT),(arm.UC_ARM_REG_SP,SP),(arm.UC_ARM_REG_LR,END|1)):
                vm.reg_write(r,v)
            stores.clear()
            seen.clear()
            divisions.clear()
            edges.clear()
            vm.emu_start(entry|1,END,count=3000)
            assert edges==[CAP,ADJUST],edges
            assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert vm.reg_read(R[0])==expected_r0 and [vm.reg_read(r) for r in R[4:12]]==saved, (hex(entry), mode, sample, vm.reg_read(R[0]), expected_r0)
            assert seen==expected_calls,(seen,expected_calls)
            assert divisions==expected_div,(divisions,expected_div)
            assert stores==expected,(stores,expected)
            for o,w,v in expected:
                pack_into("<H" if w==2 else "<B",output,o,v)
            assert vm.mem_read(OUT,4096)==output and vm.mem_read(INPUT,4096)==source
            assert vm.mem_read(CAL&~4095,4096)==cal and vm.mem_read(KNOT&~4095,4096)==knot_page
            assert vm.mem_read(STACK,1536)==stack[:1536] and vm.mem_read(SP,2048)==stack[2048:]
            counts[f"returns_{entry:x}_mode_{mode}"]+=1
            counts["brackets"]+=sum(pc==BRACKET for pc,_ in seen)
            counts["interpolators"]+=sum(pc==INTERP for pc,_ in seen)
            counts["stores"]+=len(stores)
            counts["divisions"]+=len(divisions)
            counts["narrowed"]+=int(high>MASK)+int(low>MASK)
            digest.update(repr((entry,selector,lane_gate,backwards,adjust,mode,sample,key94,scale,stores,seen,divisions)).encode())
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True,indent=2))
```

### membership.py

```python
"""Check CAP fallback identity without assigning another index credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ADJUST, BASE, BRACKET, CAP, FALLBACK_SELECTORS, INTERP, OTHER_BANK_SELECTORS, PARENT, SHA, stock

REFS = ("edd7be1f","0dd5d52b")
ORIGIN = "0dd5d52b"
PRIOR = "docs/evidence/2326-avcam-yc-cap-coring-and-output-clamps.md"
ANCHORS = ((0x6399e716,CAP),(0x6399e4b0,BRACKET),(0x6399e4ba,INTERP),
           (0x6399e4c6,INTERP),(0x6399e50e,ADJUST))


def git(*args):
    return subprocess.check_output(("git",*args),text=True)


def verify(image,index,refs):
    dc = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(addr):
        i, = dc.disasm(image[addr-BASE:addr-BASE+4],addr,count=1)
        return i.mnemonic,i.op_str
    for pc,dest in ANCHORS:
        assert op(pc)==("bl",f"#{dest:#x}")
    assert op(0x6399df70)==("bhi.w","#0x6399e45e")
    for mode in (3,4,6):
        assert 0x6399df20+2*unpack_from("<H",image,0x6399df20-BASE+2*(mode-3))[0]==0x6399df28
    table=0x6399df78
    target_sets = {
        0x6399dfa4: (7,11,12,13),
        0x6399e072: (15,),
        0x6399e15e: (8,20),
        0x6399e1a0: (18,),
        0x6399e2d8: (27,),
        0x6399e318: (9,),
        0x6399e3de: (28,),
        0x6399e45e: (10,14,16,17,19,21,22,23,24,25,26),
    }
    assert sorted(sel for ids in target_sets.values() for sel in ids)==list(range(7,29))
    assert target_sets[0x6399dfa4]==OTHER_BANK_SELECTORS
    assert target_sets[0x6399e45e]==tuple(sel for sel in FALLBACK_SELECTORS if 7<=sel<=28)
    for dest, selectors in target_sets.items():
        for selector in selectors:
            offset=unpack_from("<H",image,table-BASE+2*(selector-7))[0]
            assert table+2*offset==dest
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert len(sig["functions"])==58144 and sig["meta"]["image_sha256"]==SHA
        assert avcam_shards._propagate(avcam_shards._own_domains(sig),sig).get(CAP,"9R")=="9R"
        for address,size in ((CAP,2004),(PARENT+8,200),(ADJUST,456)):
            assert db.execute("select size,region,origins from function where va=?",(address,)).fetchone()==(size,"code","prologue")
        assert db.execute("select size from function where va=?",(PARENT,)).fetchone() is None
        for site,dest in ANCHORS:
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchone()==(
                (PARENT+8 if dest==CAP else CAP),dest,"bl")
    prior_bytes=git("show",f"{ORIGIN}:{PRIOR}")
    assert "Only CAP `0x6399ded8` advances from LOCATED to DECOMPILED." in prior_bytes
    commits=[]
    for ref in refs:
        revision=git("rev-parse",ref).strip()
        if revision==git("rev-parse","edd7be1f").strip():
            anchors=["1851-avcam-yc-coring-layout-and-order.md","2288-avcam-cap-coring-halfword-adjustment-and-interpolation.md"]
        else:
            git("merge-base","--is-ancestor",ORIGIN,revision)
            assert git("show",f"{revision}:{PRIOR}")==prior_bytes
            anchors=["1851-avcam-yc-coring-layout-and-order.md","2288-avcam-cap-coring-halfword-adjustment-and-interpolation.md",Path(PRIOR).name]
        hits=git("grep","-il","6399ded8",revision,"--","docs/evidence","docs/avcam-map","docs/map/sources")
        assert {Path(line.split(":",1)[1]).name for line in hits.splitlines()}==set(anchors)
        commits.append(revision)
    return dict(image=SHA,entry=hex(CAP),index_size=2004,unchanged_grade="DECOMPILED",refs=commits)


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
