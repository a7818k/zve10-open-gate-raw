# E2324 — YC SYNC coring from calibration knots to output

E1851 located the 692-byte S9R `ModulateCoringSYNC` entry `0x6399da5c` and verified the output suffix with precomputed partial values. The original `CalcCoring` call at `0x6399e6e8` enters this exact start. E2296 stopped before the call. This replay enters the stock child directly with aligned, disjoint private output, input and calibration records and verifies the original return. Modes 1 and 2 at input +0x88 use the measured numerical path. The other branch is excluded from execution.

The original code initializes three four-knot brackets and one six-knot bracket. Each group shares a knot row between two independent halfword ordinate rows. The keys come from input halfwords +0x94, +0x70, +0x76 and +0x72 in that order. Input bytes +0xa4 and +0xa5 supply independent row indices. The first bracket maps +0xa4 through the packaged lookup at `0x63f2cc73` before selecting the knot row. The other two rows of that group use the raw band index. The third and fourth brackets use +0xa5. All calibration values come from the prepared record addressed by the unchanged stock pointer at `0x645a9af4`.

The second bracket selects one of these six layouts. All offsets are relative to the same calibration base.

| First matching condition | Knots | Ordinate A | Ordinate B |
| --- | ---: | ---: | ---: |
| Input word +4 equals 9 | 0x37a | 0x3e0 | 0x396 |
| Input byte +0x96 equals zero | 0x010 | 0x07c | 0x05c |
| Input word +4 equals 2 or 3 | 0xce4 | 0xcfc | 0xcf4 |
| Input word +0x24 equals 2 or 3 | 0xc16 | 0xc2e | 0xc26 |
| Input word +0x24 equals 4 or 5 | 0xe90 | 0xea8 | 0xea0 |
| Other tested selectors | 0xb48 | 0xb60 | 0xb58 |

The independent model orders monotonic knot pairs, clips keys outside the interval to the endpoint values and applies signed nearest interpolation with half-ties away from zero. Each lane sums four original interpolated halfwords. The native routine stores the low halfword of sum A at output +8, then the low halfword of sum B at +0. Six band-indexed copies follow at +0xa, +2, +0xc, +4, +0xe and +6 in that order. The first four copies are halfwords and the last two are bytes. The complete sum B remains in r0 at return, including when it exceeds the stored halfword width.

Each stock extraction gives 6,336 original returns, 25,344 bracket calls, 50,688 interpolation calls, 19,712 signed-divider calls and 6,336 narrowed lane sums. The fixtures distinguish all six middle-table routes, ascending and descending knots, both ends of the intervals, individual keys, bank indices and full-width return versus narrow output. The verifier checks the exact native arguments and signed divider operands, ordered output stores, whole record canaries, SP and callee-saved registers. Execution is confined to the original admitted numerical intervals.

The exact function advances from LOCATED to DECOMPILED. The measured contract uses private monotonic curves for band 0–3 and auxiliary index 0–1. The origin of camera calibration and the range of indices produced at runtime remain open. E1840's shared bracket and all other entries retain their earlier attribution.

## Reproduction

Save the two scripts together under `PACKET` and run from the repository root with assertions enabled, Capstone, Unicorn 2.1.4 and the corrected 58,144-function SQLite index. Both independently extracted stock ILCE-6400 2.00 ORIL files have 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Supply just the merged reference explicitly if the integration reference is unavailable.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f
```

The identical receipt SHA-256 is `8e1604b43ed6ce954a8d8334c5e1383d346fce747cf4acb0680b738d45b4fcb0`.

### verify.py

```python
"""Replay stock YC SYNC coring on initialized private calibration arrays."""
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
ENTRY, INIT, BRACKET, INTERP, DIV = 0x6399da5c, 0x63d40d10, 0x63d40d20, 0x63948988, 0x635d9da0
CAL, SLOT, BANDS = 0x644248a8, 0x645a9af4, 0x63f2cc73
OUT, INPUT, STACK, END = (0x24700000+i*4096 for i in range(4))
SP = STACK+2048
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((ENTRY,0x6399dc78),(0x6399dc92,0x6399dd00),(INIT,0x63d40daa),
        (INTERP,0x63948a24),(0x635d9b28,0x635da022))
MASK = 65535


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    assert data[BANDS-BASE:BANDS-BASE+4]==bytes((0,1,1,0))
    assert unpack_from("<I", data, SLOT-BASE)==(CAL,)
    assert data[0x6399db60-BASE:0x6399db64-BASE]==bytes((2,2,20,20))
    return data


def middle(mode, gate, group):
    if mode==9:
        return 0x37a,0x3e0,0x396
    if not gate:
        return 0x10,0x7c,0x5c
    if mode in (2,3):
        return 0xce4,0xcfc,0xcf4
    if group in (2,3):
        return 0xc16,0xc2e,0xc26
    if group in (4,5):
        return 0xe90,0xea8,0xea0
    return 0xb48,0xb60,0xb58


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
    for p in sorted(pages|{SLOT&~4095,BANDS&~4095}):
        vm.mem_map(p,4096,5 if p in pages else 1)
        vm.mem_write(p,data[p-BASE:p-BASE+4096])
    vm.mem_map(CAL&~4095,8192,1)
    for p in (OUT,INPUT,STACK):
        vm.mem_map(p,4096,3 if p!=INPUT else 1)
    seen, divisions, stores = [], [], []
    counts = Counter()
    digest = sha256()

    def call(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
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
            assert (CAL<=addr<addr+size<=CAL+0x1400 or INPUT<=addr<addr+size<=INPUT+0xa6
                    or addr==SLOT or BANDS<=addr<addr+size<=BANDS+4
                    or 0x6399dd00<=addr<addr+size<=0x6399dd10
                    or 0x6399db60<=addr<addr+size<=0x6399db64),hex(addr)

    vm.hook_add(u.UC_HOOK_CODE,call)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    routes = ((0,0,0),(2,0,0),(3,1,0),(9,0,0),(9,255,3),
              (0,1,2),(0,255,3),(0,1,4),(0,255,5),(4,1,6),(255,0,0))
    for band,aux,backwards,route,scale in product((0,1,2,3),(0,1),(False,True),routes,(1,181)):
        m,gate,g = route
        off = middle(*route)
        rows = ((8*(0x23e+(0,1,1,0)[band]),8*(0x25e+band),8*(0x24f+band),4,0x94),
                (*off,4,0x70),
                (8*(0xaa+aux),8*(0x10a+aux),8*(0xfa+aux),4,0x76),
                (0x5d0+12*aux,0x990+12*aux,0x8d0+12*aux,6,0x72))
        cal = bytearray([0xa6])*8192
        baseoff = CAL&4095
        outputs = [(10,2,0x890+2*band),(2,2,0x810+2*band),(12,2,0x8ae+2*band),
                   (4,2,0x82e+2*band),(14,1,0x11e0+band),(6,1,0x11d0+band)]
        expected_tail=[]
        for i,(other,width,from_off) in enumerate(outputs):
            value=41+i*23+band
            pack_into("<H" if width==2 else "<B",cal,baseoff+from_off,value)
            expected_tail.append((other,width,value))
        series=[]
        for j,(ko,yo,zo,n,field) in enumerate(rows):
            knot = [11+j*4+i*(17+j*2) for i in range(n)]
            if backwards:
                knot.reverse()
            y = [(88+3*j+9*i)*scale for i in range(n)]
            z = [(341-11*j-21*i)*scale for i in range(n)]
            for o,values in ((ko,knot),(yo,y),(zo,z)):
                pack_into("<"+"H"*n,cal,baseoff+o,*values)
            series.append((knot,y,z))
        vm.mem_write(CAL&~4095,bytes(cal))
        for mode,sample in product((1,2),(-2,0,1,2,3,4,5,6,8)):
            source = bytearray([0xb4])*4096
            for o,v in ((4,m),(0x24,g),(0x88,mode)):
                pack_into("<I",source,o,v)
            for o,v in ((0x96,gate),(0xa4,band),(0xa5,aux)):
                source[o]=v
            expected_calls = [(INIT,(SP-136+o,n)) for o,n in ((0x4c,4),(0x38,4),(0x24,4),(0x10,6))]
            expected_div = []
            low, high = 0,0
            for j,((ko,yo,zo,n,field),(knot,y,z)) in enumerate(zip(rows,series,strict=True)):
                key = 0 if sample<0 else sorted(knot)[min(sample,n-1)]+(3 if sample in (1,4,6) else 0)
                pack_into("<H",source,field,key)
                sp = SP-136+(0x4c,0x38,0x24,0x10)[j]
                expected_calls.extend(((BRACKET,(sp,CAL+ko,key)),(INTERP,(sp,CAL+yo)),(INTERP,(sp,CAL+zo))))
                a, da = curve(knot,y,key)
                b, db = curve(knot,z,key)
                high+=a
                low+=b
                expected_div.extend(da+db)
            expected = [(8,2,high&MASK),(0,2,low&MASK),*expected_tail]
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
            vm.emu_start(ENTRY|1,END,count=3000)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert vm.reg_read(R[0])==low and [vm.reg_read(r) for r in R[4:12]]==saved
            assert seen==expected_calls,(seen,expected_calls)
            assert divisions==expected_div,(divisions,expected_div)
            assert stores==expected,(stores,expected)
            for o,w,v in expected:
                pack_into("<H" if w==2 else "<B",output,o,v)
            assert vm.mem_read(OUT,4096)==output and vm.mem_read(INPUT,4096)==source
            assert vm.mem_read(CAL&~4095,8192)==cal
            assert vm.mem_read(STACK,1536)==stack[:1536] and vm.mem_read(SP,2048)==stack[2048:]
            counts["returns"]+=1
            counts["brackets"]+=4
            counts["interpolators"]+=8
            counts["divisions"]+=len(divisions)
            counts["narrowed"]+=int(high>MASK)+int(low>MASK)
            counts[f"middle_{off[0]:x}"]+=1
            digest.update(repr((band,aux,backwards,route,mode,sample,scale,stores,seen,divisions)).encode())
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True,indent=2))
```

### membership.py

```python
"""Verify the original YC SYNC source, exact owner and prior evidence."""
from pathlib import Path
import json
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, BANDS, BRACKET, ENTRY, INTERP, SHA, SLOT, stock

REFS = ("edd7be1f", "be47574b")
SHARD = "docs/avcam-map/shards/S9R_residue.json"
ORIGIN = "600606cb"
OLD = "docs/evidence/1851-avcam-yc-coring-layout-and-order.md"
CORING = "docs/evidence/2296-avcam-calc-coring-scalar-route-and-bounded-triples.md"


def git(*args):
    return subprocess.check_output(("git", *args), text=True)


def check(image, index, refs):
    md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(addr):
        i, = md.disasm(image[addr-BASE:addr-BASE+4], addr, count=1)
        return i.mnemonic, i.op_str

    def word(addr):
        return unpack_from("<I", image, addr-BASE)[0]

    assert op(0x6399e6e8) == ("bl", f"#{ENTRY:#x}")
    assert op(0x6399da7c) == ("add","r4, pc")
    assert 0x6399da80+word(0x6399dd00)+word(0x6399dd04)==SLOT
    assert op(0x6399daa2) == ("add","r3, pc")
    assert 0x6399daa6+word(0x6399dd08)==BANDS
    assert op(0x6399da96) == ("bhi.w","#0x6399dc78")
    assert op(0x6399dcfc)[0] == "pop.w"
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        owner=avcam_shards._propagate(avcam_shards._own_domains(sig),sig).get(ENTRY,"9R")
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144 and owner=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[(692,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(ENTRY,)).fetchall()==[
            (0x6399e6e8,0x6399e6ac,"bl")]
        edges=db.execute("select site_va,callee_va from call_edge where caller_va=? order by site_va",(ENTRY,)).fetchall()
        assert sum(dst==BRACKET for _,dst in edges)==9
        assert sum(dst==INTERP for _,dst in edges)==13
        for site,dst in ((site,dst) for site,dst in edges if dst in (BRACKET,INTERP)):
            assert op(site)==("bl",f"#{dst:#x}")
    old=git("show",f"{ORIGIN}:{OLD}")
    assert "contribute LOCATED" in old and "`0x6399da5c`" in old
    before,after=(json.loads(git("show",f"{rev}:{SHARD}"))["functions"] for rev in (ORIGIN+"^",ORIGIN))
    assert tuple(after[k]-before[k] for k in ("unmapped","located","decompiled","spec_ready"))==(-6,5,0,1)
    commits=[]
    for ref in refs:
        rev=git("rev-parse",ref).strip()
        assert git("show",f"{rev}:{OLD}")==old
        assert "The replay stops before both alternative calls." in git("show",f"{rev}:{CORING}")
        assert git("grep","-il","6399da5c",rev,"--","docs/evidence","docs/avcam-map","docs/map/sources").splitlines()==[f"{rev}:{OLD}"]
        for ledger in ("leaf-functions","setting-functions"):
            values=git("show",f"{rev}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(row)["va"]),0)!=ENTRY for row in values)
        commits.append(rev)
    return dict(image=SHA,owner="S9R",entry=hex(ENTRY),size=692,prior_grade="LOCATED",refs=commits)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
