# E2326 — YC CAP coring and CalcCoring output clamps

E1851 located the exact 2,004-byte S9R `ModulateCoringCAP` entry `0x6399ded8` and replayed the tail with staged partials. E2288 separately verified its adjustment child on other CAP branches. This study enters the CAP owner with input word +0x88 equal to five. The original halfword jump table selects `0x6399e514` and the stock body returns at `0x6399e682`. The same CAP route is also reached continuously from the true `CalcCoring` start `0x6399e6a4`, which calls CAP at `0x6399e716`. The parent index begins eight bytes after its true entry.

The mode-five CAP route initializes five bracket records. Four are used on this route, with the keys at input halfwords +0x94, +0x70, +0x76 and +0x72 and knot counts 4, 4, 4 and 6. The first, third and fourth groups address the same arrays as the E2324 SYNC path, using the packaged band lookup for the first knot row and the original independent band bytes +0xa4 and +0xa5. The second group uses calibration offsets +0x10, +0x7c and +0x5c for the knots and two ordinate rows. The original calibration pointer stays unchanged. Each bracket drives two halfword interpolations with endpoint clipping and signed nearest rounding, with ties away from zero.

The sums from the first and second ordinate of each group are narrowed to unsigned halfwords and stored at output +8 and +0 respectively. CAP stores band fields at +0xa, +2, +0xc, +4 and +0xe first, then the two sums, then the byte at +6. Its observed r0 is the last interpolation from the second ordinate of the fourth group. Other CAP selectors take separate branches.

The continuous parent calls use the original route for input word +0x88 equal to one, two or five. For modes one and two the packed override byte is prepared clear, so the parent calls SYNC at `0x6399e6e8` and then the E1859 two-halfword adjustment at `0x6399e6f4`. The fixture exercises both its bypass and its three active monotonic calibration banks. For mode five the parent calls CAP and bypasses that adjustment. It clamps each output triple as unsigned halfwords, starting at +0 and then +8. In each triple it caps the third value at 511, the second at the resulting third and the first at the resulting second. It writes only fields that exceed those limits, in third-to-first order. The native r0 observations distinguish the adjustment's zero bypass, its untruncated second addition and CAP's final interpolation. No high-level return type is asserted.

Each original extraction gives 288 direct CAP returns and 4,320 complete CalcCoring returns, including 288 through CAP. It verifies 21,120 original bracket calls, 39,552 interpolation calls, 16,576 signed-divider calls, and 50,880 ordered output stores. The fixtures use valid private monotonic rows in both directions, keys before, on and between knots, band indices 0–3, auxiliary indices 0–1, near-limit or narrowing sums, and active or bypassed adjustments. The verifier checks the actual call edges, argument widths, ordered stores, output and read-only record pages, stack canaries, preserved registers and restored SP. Its instruction allowlist excludes the routes apart from these local numerical cases.

Only CAP `0x6399ded8` advances from LOCATED to DECOMPILED. The CalcCoring grade remains DECOMPILED because other ordinary CAP branches remain open. The remaining selectors, runtime calibration provenance and downstream image response are outside this proof.

## Reproduction

Save the two Python fences under `PACKET`. Run from the repository root with assertions enabled, Capstone, Unicorn 2.1.4 and the corrected 58,144-function SQLite index. Both independent stock ILCE-6400 2.00 ORIL extractions have 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Use just the merged reference explicitly if the integration reference is absent.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f
```

The identical receipt SHA-256 is `da9f47dcf9598ceee6aac6c74aaf665b9e99656513bf700c82f96e43e66c32bf`.

### verify.py

```python
"""Replay original CalcCoring SYNC and CAP mode-five numerical paths."""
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
CAP, PARENT, ADJUST = 0x6399ded8, 0x6399e6a4, 0x63998370
OVERRIDE_SLOT, OVERRIDE = 0x645a771c, 0x6449131d
CAP_BANDS = 0x6399e522+0x58e751
BYTE_INTERP, GATE = 0x639488e8, 0x63d419f2
CODE += ((CAP,0x6399df20),(0x6399e514,0x6399e676),(0x6399e680,0x6399e686),
         (PARENT,0x6399e71c),(0x6399e726,0x6399e768),(ADJUST,0x639983fc),
         (GATE,0x63d41a04),(BYTE_INTERP,0x6394896e),(0x6394897a,0x63948980))


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    assert data[BANDS-BASE:BANDS-BASE+4]==bytes((0,1,1,0))
    assert unpack_from("<I", data, SLOT-BASE)==(CAL,)
    assert data[0x6399db60-BASE:0x6399db64-BASE]==bytes((2,2,20,20))
    assert data[CAP_BANDS-BASE:CAP_BANDS-BASE+4] == data[BANDS-BASE:BANDS-BASE+4]
    assert unpack_from("<I",data,OVERRIDE_SLOT-BASE)==(OVERRIDE,)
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
    for p in sorted(pages|{SLOT&~4095,BANDS&~4095,CAP_BANDS&~4095,OVERRIDE_SLOT&~4095}):
        vm.mem_map(p,4096,5 if p in pages else 1)
        vm.mem_write(p,data[p-BASE:p-BASE+4096])
    vm.mem_map(CAL&~4095,8192,1)
    vm.mem_map(OVERRIDE&~4095,4096,1)
    vm.mem_write(OVERRIDE,b"\0")
    for p in (OUT,INPUT,STACK):
        vm.mem_map(p,4096,3 if p!=INPUT else 1)
    seen, divisions, stores, edges = [], [], [], []
    counts = Counter()
    digest = sha256()

    def call(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (ENTRY,CAP,ADJUST):
            edges.append(pc)
        if pc in (INIT,BRACKET,INTERP,DIV,BYTE_INTERP,GATE):
            args = tuple(cpu.reg_read(reg) for reg in R[:3 if pc==BRACKET else (1 if pc==GATE else 2)])
            (divisions if pc==DIV else seen).append(args if pc==DIV else (pc,args))

    def memory(cpu, kind, addr,size,value,_):
        if SP-512<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert OUT<=addr<addr+size<=OUT+16,hex(addr)
            stores.append((addr-OUT,size,value&((1<<(size*8))-1)))
        else:
            assert (CAL<=addr<addr+size<=CAL+0x1400 or INPUT<=addr<addr+size<=INPUT+0xa6
                    or OUT<=addr<addr+size<=OUT+16 or addr in (SLOT,OVERRIDE,OVERRIDE_SLOT) or BANDS<=addr<addr+size<=BANDS+4
                    or CAP_BANDS<=addr<addr+size<=CAP_BANDS+4
                    or 0x6399e688<=addr<addr+size<=0x6399e6a4
                    or 0x6399e768<=addr<addr+size<=0x6399e774
                    or 0x639983fc<=addr<addr+size<=0x63998404
                    or 0x6399df20<=addr<addr+size<=0x6399df28
                    or 0x6399dd00<=addr<addr+size<=0x6399dd10
                    or 0x6399db60<=addr<addr+size<=0x6399db64),hex(addr)

    vm.hook_add(u.UC_HOOK_CODE,call)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    routes = ((0,0,0),(2,0,0),(9,0,0),(11,0,0),(3,1,0),(0,1,4),(4,1,6))
    for (entry,mode),band,aux,backwards,route,scale in product(
            ((CAP,5),(PARENT,5),(PARENT,1),(PARENT,2)),(0,1,2,3),(0,1),(False,True),routes,(1,181)):
        cap = mode==5
        if cap and route!=(0,0,0):
            continue
        m,gate,g = route
        off = (0x10,0x7c,0x5c) if cap else middle(*route)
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
        bank = 0xce if m==9 else (0x146 if m in (11,12) else 0)
        ordinates = 0x980 if m==9 else (0x988 if m in (11,12) else 0x984)
        adjust_knots = (10,30,50,70)
        adjust_values = (3,140,20,250)
        pack_into("<4H",cal,baseoff+bank,*adjust_knots)
        pack_into("<4B",cal,baseoff+ordinates,*adjust_values)
        vm.mem_write(CAL&~4095,bytes(cal))
        for sample in (-2,0,1,2,3,4,5,6,8):
            source = bytearray([0xb4])*4096
            for o,v in ((4,m),(0x24,g),(0x88,mode)):
                pack_into("<I",source,o,v)
            for o,v in ((0x96,gate),(0xa4,band),(0xa5,aux)):
                source[o]=v
            active = not cap and sample%2==0
            source[0x78] = 32 if active else 4
            child_sp = SP-(16 if entry==PARENT else 0)
            frame = child_sp-(176 if cap else 136)
            work = (0x60,0x4c,0x38,0x24) if cap else (0x4c,0x38,0x24,0x10)
            init_rows = ((0x74,11),) if cap else ()
            init_rows += tuple(zip(work,(4,4,4,6),strict=True))
            expected_calls = [(INIT,(frame+o,n)) for o,n in init_rows]
            expected_div = []
            low, high = 0,0
            for j,((ko,yo,zo,n,field),(knot,y,z)) in enumerate(zip(rows,series,strict=True)):
                key = 0 if sample<0 else sorted(knot)[min(sample,n-1)]+(3 if sample in (1,4,6) else 0)
                pack_into("<H",source,field,key)
                sp = frame+work[j]
                expected_calls.extend(((BRACKET,(sp,CAL+ko,key)),(INTERP,(sp,CAL+yo)),(INTERP,(sp,CAL+zo))))
                a, da = curve(knot,y,key)
                b, db = curve(knot,z,key)
                high+=a
                low+=b
                expected_div.extend(da+db)
            expected = [(8,2,high&MASK),(0,2,low&MASK),*expected_tail]
            if cap:
                expected = [*expected_tail[:-1],(8,2,high&MASK),(0,2,low&MASK),expected_tail[-1]]
            expected_r0 = b if cap else low
            if entry==PARENT:
                if not cap:
                    expected_r0 = 0
                    adjust_sp = child_sp-48+4
                    key = unpack_from("<H",source,0x94)[0]
                    expected_calls += [(INIT,(adjust_sp,4)),(GATE,(32 if active else 4,))]
                    if active:
                        expected_calls += [(BRACKET,(adjust_sp,CAL+bank,key)),(BYTE_INTERP,(adjust_sp,CAL+ordinates))]
                        amount, dd = curve(adjust_knots,adjust_values,key)
                        expected_r0 = (low&MASK)+amount
                        expected_div += dd
                        expected += [(8,2,(high+amount)&MASK),(0,2,(low+amount)&MASK)]
                fields = {o:v for o,_,v in expected}
                for origin in (0,8):
                    bound = 511
                    for o in (origin+4,origin+2,origin):
                        value = fields[o]
                        if value > bound:
                            expected.append((o,2,bound))
                        else:
                            bound = value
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
            assert edges==([CAP] if cap else [ENTRY,ADJUST]),edges
            assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert vm.reg_read(R[0])==expected_r0 and [vm.reg_read(r) for r in R[4:12]]==saved, (hex(entry), mode, sample, vm.reg_read(R[0]), expected_r0)
            assert seen==expected_calls,(seen,expected_calls)
            assert divisions==expected_div,(divisions,expected_div)
            assert stores==expected,(stores,expected)
            for o,w,v in expected:
                pack_into("<H" if w==2 else "<B",output,o,v)
            assert vm.mem_read(OUT,4096)==output and vm.mem_read(INPUT,4096)==source
            assert vm.mem_read(CAL&~4095,8192)==cal
            assert vm.mem_read(STACK,1536)==stack[:1536] and vm.mem_read(SP,2048)==stack[2048:]
            counts[f"returns_{entry:x}_mode_{mode}"]+=1
            counts["brackets"]+=sum(pc==BRACKET for pc,_ in seen)
            counts["interpolators"]+=sum(pc in (INTERP,BYTE_INTERP) for pc,_ in seen)
            counts["stores"]+=len(stores)
            counts["divisions"]+=len(divisions)
            counts["narrowed"]+=int(high>MASK)+int(low>MASK)
            counts[f"middle_{off[0]:x}"]+=1
            digest.update(repr((entry,band,aux,backwards,route,mode,sample,scale,stores,seen,divisions)).encode())
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True,indent=2))
```

### membership.py

```python
"""Verify exact CAP coring ownership and the two numerical CalcCoring edges."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import ADJUST, BASE, CAP, CAP_BANDS, ENTRY, PARENT, SHA, stock

REFS = ("edd7be1f","16b3b364")
SHARD = "docs/avcam-map/shards/S9R_residue.json"
ORIGIN = "600606cb"
OLD = "docs/evidence/1851-avcam-yc-coring-layout-and-order.md"
PRIOR_CHILD = "docs/evidence/2288-avcam-cap-coring-halfword-adjustment-and-interpolation.md"
INDEXED_PARENT = PARENT+8
BL = ((0x6399e6e8,ENTRY),(0x6399e6f4,ADJUST),(0x6399e716,CAP))


def git(*args):
    return subprocess.check_output(("git",*args),text=True)


def check(image, index, refs):
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(addr):
        i, = md.disasm(image[addr-BASE:addr-BASE+4],addr,count=1)
        return i.mnemonic,i.op_str

    for addr,target in BL:
        assert op(addr)==("bl",f"#{target:#x}")
    assert op(PARENT)==("ldr.w","r2, [r1, #0x88]")
    assert op(0x6399df1c)==("tbh","[pc, r3, lsl #1]")
    assert 0x6399df20+2*unpack_from("<H",image,0x6399df24-BASE)[0]==0x6399e514
    assert op(0x6399e51e)==("add","r3, pc")
    assert 0x6399e522+unpack_from("<I",image,0x6399e698-BASE)[0]==CAP_BANDS
    assert op(0x6399e682)==("pop.w","{r4, r5, r6, r7, r8, sb, sl, fp, pc}")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert len(sig["functions"])==58144 and sig["meta"]["image_sha256"]==SHA
        assert avcam_shards._propagate(avcam_shards._own_domains(sig),sig).get(CAP,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(CAP,)).fetchall()==[(2004,"code","prologue")]
        assert db.execute("select size from function where va=?",(PARENT,)).fetchone() is None
        assert db.execute("select size from function where va=?",(INDEXED_PARENT,)).fetchall()==[(200,)]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(CAP,)).fetchall()==[
            (0x6399e716,INDEXED_PARENT,"bl")]
    old=git("show",f"{ORIGIN}:{OLD}")
    assert "contribute LOCATED" in old and "`0x6399ded8`" in old
    before,after=(json.loads(git("show",f"{rev}:{SHARD}"))["functions"] for rev in (ORIGIN+"^",ORIGIN))
    assert tuple(after[k]-before[k] for k in ("unmapped","located","decompiled","spec_ready"))==(-6,5,0,1)
    revisions=[]
    for ref in refs:
        rev=git("rev-parse",ref).strip()
        assert git("show",f"{rev}:{OLD}")==old
        assert "Original caller" in git("show",f"{rev}:{PRIOR_CHILD}") or "original YC `ModulateCoringCAP` owner" in git("show",f"{rev}:{PRIOR_CHILD}")
        hits=git("grep","-il","6399ded8",rev,"--","docs/evidence","docs/avcam-map","docs/map/sources")
        assert set(hits.splitlines())=={f"{rev}:{OLD}",f"{rev}:{PRIOR_CHILD}"}
        for ledger in ("leaf-functions","setting-functions"):
            values=git("show",f"{rev}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert all(int(str(json.loads(row)["va"]),0)!=CAP for row in values)
        revisions.append(rev)
    return dict(image=SHA,entry=hex(CAP),size=2004,owner="S9R",prior_grade="LOCATED",refs=revisions)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
