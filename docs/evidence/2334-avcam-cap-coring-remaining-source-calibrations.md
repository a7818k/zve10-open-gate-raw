# E2334 — CAP coring remaining source calibrations

E2326 verified mode five of the 2,004-byte S9R `ModulateCoringCAP` routine at `0x6399ded8`. E2331 verified the shared fallback and three original destination families for primary modes three, four and six. This replay covers the remaining six secondary selectors for each of those modes. It executes CAP directly and then repeats the fixtures from the true `CalcCoring` entry `0x6399e6a4`, using the original CAP call and enclosing output clamps. The original scalar override byte is clear on the parent route.

All six selectors start with the same private knot and ordinate record layout. The first group brackets a four-knot row from the original knot record at +0x50 using input key +0x70. It reads two halfword ordinate rows at calibration +0x92 and +0x52. The second and third groups use between four and six knots at calibration +0x5a and +0x4d8, with input keys +0x76 and +0x72. The branch selects their two ordinate arrays independently.

| Source selector at +0x90 | Original target | Second group ordinate offsets | Third group ordinate offsets | Additional condition |
| --- | --- | --- | --- | --- |
| 8, 20 | `0x6399e15e` | +0x4d0, +0x4c8 | +0x568, +0x55c | Full word +0x68 selects final publication layout |
| 18 | `0x6399e1a0` | +0xa4, +0x70 | +0x520, +0x514 | Full word +0x50 must equal six to execute the final group and publish six additional fields. Then +0x68 selects the layout. |
| 27 | `0x6399e2d8` | +0x4b0, +0x4a8 | +0x538, +0x52c | Fixed final publication layout |
| 9 | `0x6399e318` | +0xa4, +0x70 | +0x520, +0x514 | Signed word +8 selects ordinary values 0 through 7 |
| 15 | `0x6399e072` | +0xa4, +0x70 | +0x520, +0x514 | Final group uses four knots and interpolates all six additional fields |

For selector 15 the final bracket reads four knots at knot-record +0x14, keyed by input halfword +0x94. The result drives all eight interpolations in this group. The two halfword outputs contributing to the lane sums are selected from calibration +0x236 and +0x21a. The next four halfword readings use +0x23e, +0x222, +0x246 and +0x22a. The two byte readings use +0x24e and +0x232. The six fields are stored in order at output +0xa, +2, +0xc, +4, +0xe and +6.

For selectors with a final layout switch, input +0x68 equal to zero uses the fixed publication fields at calibration +0xa0, +0x6c, +0xa2, +0x6e, +0xb1 and +0xb0. When +0x68 is nonzero, the six fields come from ordinate zero of rows at +0x2ce, +0x280, +0x2e4, +0x296, +0x2fa and +0x2ac. This layout executes an eleven-knot bracket at knot-record +0x1c. The outputs use a different initialized four-knot descriptor and therefore do not use that bracket's selected index. The lane contributions are the first halfwords at +0x2b8 and +0x26a. The fixed layout instead executes the eleven-knot bracket at knot-record +0x3a and selects the first halfwords of calibration +0x7c and +0x3c using the separately initialized descriptor. Selector 18 with +0x50 different from six skips that bracket, makes no final group contribution, and preserves the six existing fields in the direct CAP return.

The original CAP routine narrows the two sums and invokes the E2288 adjustment. The joined fixtures cover the identity and the fixed-add selectors 1, 4 and 5. Selector 9 with input +8 in 0–6 enables saturating subtraction after that adjustment. The original reduces each adjusted halfword by its calibration amount at +0x30a and +0x308 respectively, flooring at zero. Value seven bypasses the reduction. Other signed values reach an original diagnostic edge before adjustment. The executable allowlist excludes it. The enclosing CalcCoring optionally reduces either existing triple in +4, +2, +0 order, with an initial ceiling of 511. Source selector 18 can therefore preserve six fields in CAP itself while the enclosing clamp still consumes the halfwords already present there.

The independently implemented oracle covers signed nearest interpolation with ties away from zero on strictly monotonic private rows in both directions, indexed descriptor selection, independent key +0x94 values, the six publication fields, sums and 16-bit narrowing, and subtraction inputs above, equal to and below the limits. It verifies the original call and exact division operands, the order and widths of every output write, the observed return register, preserved registers, restored SP, guard bytes and unchanged input pages. Packaged pointer words stay intact. The stock input is confined to initialized, disjoint, aligned calibration and image parameter records and ordinary in-range subselectors. The original branches that report unsupported input, runtime calibration provenance and a photographed scene's response remain outside this proof.

E2326, E2331 and this replay cover the original normal numerical choices for CAP modes 3, 4, 5 and 6, including all 22 secondary jump-table values used by modes 3, 4 and 6 and the separate out-of-table numerical fallback. This record advances only the exact CAP owner from DECOMPILED to SPEC_READY for that local domain. CalcCoring, the smaller E2288 adjustment and the SYNC routine retain their existing grades.

Each extraction reproduces 50,400 complete native returns, half direct CAP calls and half enclosing CalcCoring calls. The receipts record 198,720 brackets, 466,560 interpolations, 118,560 divider calls and 469,251 ordered output stores. The subtraction first sees 40,320 operands above the limit, 2,160 at equality and 720 below. The caller scope excludes the scalar override route and untested combinations of CAP calibration with the adjustment subpaths already studied separately in E2288.


## Reproduction

Save the two Python fences under `PACKET`. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function SQLite index. Both independently extracted stock ILCE-6400 2.00 ORIL images have 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The default historical membership refs are `edd7be1f` and `0dd5d52b`. An additional trailing revision may verify the intervening E2331 evidence-only record.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 0dd5d52b
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 0dd5d52b
```

The identical receipt SHA-256 is `f320a9702255a3011b26fba735fbd488b92170d8cc81e93bf365af5c0cb16fde`.

### verify.py

```python
"""Replay stock remaining CAP coring source selectors on private numerical records."""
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
        (0x6399df28,0x6399df78),(0x6399e06e,0x6399e264),
        (0x6399e264,0x6399e3d8),(0x6399e49c,0x6399e514),(0x6399e680,0x6399e686),
        (ADJUST,0x6399decc),(INIT,0x63d40daa),
        (0x639488e8,0x6394896e),(0x6394897a,0x63948a24),(0x635d9b28,0x635da022))
MASK = 65535
BYTE_INTERP = 0x639488e8
ROUTES = ((8,0,0),(8,0,1),(20,0,0),(20,0,0x10000),(18,0,0),(18,6,0),(18,6,1),
          (27,0,0),(15,0,0),*((9,n,0) for n in range(8)))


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
        if pc in (INIT,BRACKET,INTERP,BYTE_INTERP,DIV):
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
            (CAP,PARENT),(3,4,6),ROUTES,(False,True),(0,1,181),(0,1,4,5)):
        selector, submode, bank_gate = route
        dynamic = selector==15
        extra_rows = dynamic or bool(bank_gate)
        skip_last = selector==18 and submode!=6
        gate = selector==9 and submode!=7
        if not scale and (selector,submode)!=(9,6):
            continue
        second,third = {
            8: ((0x4d0,0x4c8),(0x568,0x55c)),
            20: ((0x4d0,0x4c8),(0x568,0x55c)),
            27: ((0x4b0,0x4a8),(0x538,0x52c)),
        }.get(selector,((0xa4,0x70),(0x520,0x514)))
        final = (0x14,0x236,0x21a,4) if dynamic else (
            (0x1c,0x2b8,0x26a,11) if bank_gate else (0x3a,0x7c,0x3c,11))
        rows = ((0x50,0x92,0x52,4,0x70),
                (0x5a,*second,4,0x76),
                (0x4d8,*third,6,0x72),
                (*final,0x94))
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
            if j==3 and not dynamic:
                y,z=(261*scale,),(322*scale,)
            else:
                y = [(88+3*j+9*i)*scale for i in range(n)]
                z = [(341-11*j-21*i)*scale for i in range(n)]
            target, anchor=(cal,CAL) if j in (1,2) else (knot_page,KNOT)
            pack_into("<"+"H"*n,target,(anchor&4095)+ko,*knot)
            for o,values in ((yo,y),(zo,z)):
                pack_into("<"+"H"*len(values),cal,baseoff+o,*values)
            series.append((knot,y,z))
        additional = (0x23e,0x222,0x246,0x22a,0x24e,0x232) if dynamic else (
            0x2ce,0x280,0x2e4,0x296,0x2fa,0x2ac)
        extra_ordinates=[]
        if extra_rows:
            for j,(field,width,off) in enumerate(zip((10,2,12,4,14,6),(2,2,2,2,1,1),additional,strict=True)):
                values = tuple((35+j*17+i*(6 if j%2 else -5))*(scale if width==2 else 1) for i in range(4))
                if not dynamic:
                    values=values[:1]
                pack_into("<"+("H" if width==2 else "B")*len(values),cal,baseoff+off,*values)
                extra_ordinates.append((field,width,off,values))
        cut_low,cut_high=(37,48) if scale else (211,701)
        pack_into("<2H",cal,baseoff+0x308,cut_low,cut_high)
        deltas={1:(0x43e,0x43c),4:(0x442,0x440),5:(0x446,0x444)}
        for o,value in zip(deltas.get(adjust,()),(701,211)):
            pack_into("<H",cal,baseoff+o,value)
        vm.mem_write(CAL&~4095,bytes(cal))
        vm.mem_write(KNOT&~4095,bytes(knot_page))
        for sample, key94 in product((-2,0,1,2,3,4,5,6,8,11),(0,57,65535)):
            source = bytearray(4096)
            for o,v in ((0x34,adjust),(0x88,mode),(0x90,selector)):
                pack_into("<I",source,o,v)
            pack_into("<I",source,8 if selector==9 else 0x50,submode)
            pack_into("<I",source,0x68,bank_gate)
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
                bracket=frame+(0x4c,0x38,0x24,0x60 if dynamic else 0x74)[j]
                residual=frame+0x60 if j==3 else bracket
                bank=CAL if j in (1,2) else KNOT
                bracket_calls.append((BRACKET,(bracket,bank+ko,key)))
                interpolation_calls.append(((INTERP,(residual,CAL+yo)),(INTERP,(residual,CAL+zo))))
                if j==3 and not dynamic:
                    a,b=y[0],z[0]
                else:
                    a,da=curve(knot,y,key)
                    b,db=curve(knot,z,key)
                    expected_div.extend(da+db)
                if not (skip_last and j==3):
                    high+=a
                    low+=b

            expected_calls += [bracket_calls[0], *interpolation_calls[0], bracket_calls[1],
                               bracket_calls[2], *interpolation_calls[1], *interpolation_calls[2]]
            if not skip_last:
                expected_calls += [bracket_calls[3], *interpolation_calls[3]]
            trial_tail=[]
            if extra_rows:
                for field,width,off,values in extra_ordinates:
                    expected_calls.append((BYTE_INTERP if width==1 else INTERP,(frame+0x60,CAL+off)))
                    if dynamic:
                        value,divs=curve(series[-1][0],values,key94)
                        expected_div.extend(divs)
                    else:
                        value=values[0]
                    trial_tail.append((field,width,value))
            else:
                trial_tail=expected_tail
            expected_calls += [(INIT,(frame-60,3)),(INIT,(frame-80,2)),(INIT,(frame-100,2))]
            expected_low=(low+(211 if adjust else 0))&MASK
            expected_high=(high+(701 if adjust else 0))&MASK
            if gate:
                for value, cut in ((expected_low,cut_low),(expected_high,cut_high)):
                    counts["reduction_"+("below" if value<cut else "equal" if value==cut else "above")]+=1
                expected_low=max(0,expected_low-cut_low)
                expected_high=max(0,expected_high-cut_high)
            expected_r0=frame-100
            expected=[*([] if skip_last else trial_tail),(8,2,expected_high),(0,2,expected_low)]
            if entry==PARENT:
                fields = {o:0xd5d5 for o in (2,4,10,12)}
                fields.update({o:v for o,_,v in expected})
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
            counts["interpolators"]+=sum(pc in (INTERP,BYTE_INTERP) for pc,_ in seen)
            counts["stores"]+=len(stores)
            counts["divisions"]+=len(divisions)
            counts["narrowed"]+=int(high>MASK)+int(low>MASK)
            digest.update(repr((entry,selector,submode,bank_gate,backwards,adjust,mode,sample,key94,scale,stores,seen,divisions)).encode())
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True,indent=2))
```

### membership.py

```python
"""Prove the remaining CAP selectors and historical origins."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ADJUST, BASE, BRACKET, CAP, INTERP, PARENT, ROUTES, SHA, stock

REFS = ("edd7be1f","0dd5d52b")
ORIGIN = "0dd5d52b"
PRIOR = "docs/evidence/2326-avcam-yc-cap-coring-and-output-clamps.md"
CONTINUATION = "docs/evidence/2331-avcam-cap-coring-source-calibration-branches.md"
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
    assert {sel for sel,_,_ in ROUTES}=={8,9,15,18,20,27}
    assert op(0x6399e3c8)==("movs","r3, #1")
    assert op(0x6399e3dc)==("b","#0x6399e67c")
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
    origin_path="docs/avcam-map/shards/S9R_residue.json"
    before, after = (json.loads(git("show",f"{r}:{origin_path}"))["functions"] for r in (ORIGIN+"^",ORIGIN))
    assert tuple(after[k]-before[k] for k in ("unmapped","located","decompiled","spec_ready"))==(-5,-1,2,4)
    commits=[]
    for ref in refs:
        revision=git("rev-parse",ref).strip()
        if revision==git("rev-parse","edd7be1f").strip():
            anchors=["1851-avcam-yc-coring-layout-and-order.md","2288-avcam-cap-coring-halfword-adjustment-and-interpolation.md"]
        else:
            git("merge-base","--is-ancestor",ORIGIN,revision)
            assert git("show",f"{revision}:{PRIOR}")==prior_bytes
            anchors=["1851-avcam-yc-coring-layout-and-order.md","2288-avcam-cap-coring-halfword-adjustment-and-interpolation.md",Path(PRIOR).name]
        if revision not in {git("rev-parse",r).strip() for r in REFS}:
            source=git("show",f"{revision}:{CONTINUATION}")
            assert "No function or tag credit is added." in source and "80,640 genuine returns" in source
            anchors.append(Path(CONTINUATION).name)
        hits=git("grep","-il","6399ded8",revision,"--","docs/evidence","docs/avcam-map","docs/map/sources")
        assert {Path(line.split(":",1)[1]).name for line in hits.splitlines()}==set(anchors)
        commits.append(revision)
    return dict(image=SHA,entry=hex(CAP),index_size=2004,prior_grade="DECOMPILED",refs=commits)


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
