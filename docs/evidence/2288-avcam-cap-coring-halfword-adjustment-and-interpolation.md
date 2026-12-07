# E2288 — CAP coring halfword adjustment and interpolation

E1851 identifies the original YC `ModulateCoringCAP` owner at `0x6399ded8` and its local output layout. Its BL at `0x6399e50e` reaches exact S9R entry `0x6399dd10`, which occupies 456 indexed bytes and returns at `0x6399dec8`. The call passes output +8 and output +0 in r0 and r1, the selection record in r2, and two u16 partial values in r3 and entry SP+0. The caller sets entry SP+4 to zero. Direct fixtures also evaluate the child's optional final reduction when the low byte at SP+4 is nonzero. They do not establish a stock caller that enables it.

The original primary mode is the word at selection record +0x34. Values 1, 4 and 5 add fixed halfword pairs at calibration offsets (0x43e, 0x43c), (0x442, 0x440), and (0x446, 0x444) respectively, narrowing each result to 16 bits. Mode 9 replaces both partials with independent interpolation results. The remaining jump entries and out-of-range modes use the fallback tests below, in order.

| Fallback selection | Result before optional final reduction |
| --- | --- |
| +0x38 equals 9 or 12 | Subtract the halfwords at calibration +0x400 and +0x3fe, flooring each output at zero. |
| +0x38 equals 8 | Add two separately interpolated halfwords, narrowing both results. |
| +0x18 equals 4 or 9 | Clear the first partial when calibration +0x400 is nonzero. Subtract calibration +0x3fe from the second, flooring at zero. |
| +0x18 equals 2 | Add fixed halfwords at calibration +0x44a and +0x448, narrowing both results. |
| +0x28 is nonzero and +0x54 equals 1 | Add the same pair of interpolated halfwords as the +0x38 equals 8 path. |
| +0x28 is nonzero and +0x58 equals 5 | Use the same clear-and-subtract operation as the +0x18 equals 4 or 9 path. |
| Otherwise | Preserve both partial values. |

The original slot `0x645a3298` points to calibration address `0x64422748`. Mode 9 uses three knots from `0x64332340` through a second original slot, `0x645aa864`. Its two ordinate arrays start at calibration +0x174 and +0x16e. The interpolated-add branch uses two knots at +0x414 and +0x40c, with ordinates at +0x418 and +0x410 respectively. The key is the unsigned halfword at selection record +0x94. For strictly monotonic knots, the original brackets either order, clips beyond the interval to the appropriate endpoint and rounds the signed ordinate adjustment to nearest with half-ties away from zero. Native divider operands are checked. If the final gate is nonzero, the stock code subtracts the halfwords at calibration +0x30a and +0x308, flooring both outputs at zero. It writes the first output halfword followed by the second.

Each stock extraction reproduces 7,488 complete original calls and 1,512 actual signed divisions. The cases include both knot orders, endpoints, interior keys, half-ties, priority with concurrent eligible fields, 16-bit fixed-add wrap, and both states of the optional final reduction. Replay checks the ordered native bracket and ordinate calls, both exact output stores, the full private records, restored SP and preserved registers. A second replay without memory hooks reproduces the same outputs and call transcript. Tables are privately populated at their original stock addresses. Runtime table initialization, the photographic meaning of the mode encodings, degenerate knot layouts and wide arithmetic overflow outside the admitted curves remain open.

Only `0x6399dd10` advances from UNMAPPED to DECOMPILED. E1851 grades the parent independently. E2284 mentions this entry as outside its aperture-byte replay. The previously graded bracket at `0x63d40d20` keeps its earlier grade. The original curve initializer `0x63d40d10` and ordinate helper `0x63948988` have no separate exact index rows.

## Reproduction

Save both scripts in PACKET and use Python assertions, Unicorn, Capstone and the corrected 58,144-row SQLite index. Both stock ILCE-6400 v2.00 extracts contain the 16,674,456-byte ORIL image at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" b0716cbf c4b9d72e
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" b0716cbf c4b9d72e
```

Matching receipt SHA-256 is `dfe221ee8e66720c2cb934fffbcde2b652ae487864de1ca7deeb27655e089ef7`.

### verify.py

```python
"""Replay original CAP coring with independently modeled private curves."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, BRACKET, INTERP, DIV, INIT = 0x6399dd10,0x63d40d20,0x63948988,0x635d9da0,0x63d40d10
CAL, KNOT = 0x64422748, 0x64332340
SLOTS = (0x645a3298,0x645aa864)
OUT, INPUT, STACK, END = (0x24700000+i*4096 for i in range(4))
SP = STACK+0x800
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((ENTRY,0x6399decc),(INIT,0x63d40daa),(INTERP,0x63948a24),(0x635d9b28,0x635da022))
MASK = 0xffff


def stock(path):
    data = Path(path).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==SHA
    return data


def curve(knots,values,key):
    points = sorted(zip(knots,values,strict=True))
    if key < points[0][0]:
        return points[0][1], []
    if key >= points[-1][0]:
        return points[-1][1], []
    for (x0,y0),(x1,y1) in zip(points,points[1:]):
        if x0<=key<x1:
            span = x1-x0
            raw = (key-x0)*(y1-y0)
            biased = raw + (span//2 if y1>=y0 else -(span//2))
            adjusted = abs(biased)//span
            return (y0+(-adjusted if biased<0 else adjusted))&MASK, [(biased&0xffffffff,span)]
    raise AssertionError(key)


def replay(image, memory_observer):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_pages={page for lo,hi in CODE for page in range(lo&~4095,((hi-1)&~4095)+1,4096)}
    for page in sorted(code_pages|{s&~4095 for s in SLOTS}):
        vm.mem_map(page,4096,5 if page in code_pages else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for addr in (CAL,KNOT,INPUT,OUT,STACK):
        vm.mem_map(addr&~4095,4096,3 if addr in (OUT,STACK) else 1)
    writes, calls, args_seen = [], [], []
    digest = sha256()
    counts = Counter()

    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE) and pc!=0x63948a12, hex(pc)
        if pc in (INIT,BRACKET,INTERP,DIV):
            argc = 3 if pc==BRACKET else 2
            pair = tuple(cpu.reg_read(reg) for reg in R[:argc])
            (args_seen if pc==DIV else calls).append(pair if pc==DIV else (pc,pair))

    def memory(cpu,kind,addr,size,value,_):
        if SP-600<=addr<addr+size<=SP+8:
            return
        if kind==u.UC_MEM_WRITE:
            assert addr in (OUT+8,OUT+16) and size==2
            writes.append((addr,value&MASK))
        else:
            assert (CAL<=addr<addr+size<=CAL+0x450 or KNOT<=addr<addr+size<=KNOT+6
                    or INPUT<=addr<addr+size<=INPUT+0x98 or addr in SLOTS
                    or addr in (0x6399decc,0x6399ded0,0x6399ded4)
                    or 0x6399dd4e<=addr<addr+size<=0x6399dd57),hex(addr)

    vm.hook_add(u.UC_HOOK_CODE,code)
    if memory_observer:
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    modes = [(n,0,0,0,0,0) for n in range(1,10)]
    modes.extend((n,u,v,w,f,g) for n,u,v,w,f,g in
                 ((0,9,0,0,0,0),(10,12,0,0,0,0),(2,8,0,0,0,0),(6,0,4,0,0,0),
                  (7,0,9,0,0,0),(8,0,2,0,0,0),(0,0,0,1,1,0),(0,0,0,1,0,5),
                  (0,0,0,1,0,4),(0,0,0,0,1,5),(0xffffffff,0,0,0,0,0),
                   (1,8,4,1,1,5),(9,9,2,1,1,5),(0,9,2,1,1,5),(0,8,2,1,1,5),
                   (0,0,2,1,1,5),(0,0,9,1,1,5)))
    for ascending,big,zero_clear in product((False,True),repeat=3):
        cal = bytearray([0xa3])*4096
        prim = (10,44,101) if ascending else (101,44,10)
        kx = (18,60) if ascending else (60,18)
        ky = (22,66) if ascending else (66,22)
        px,py = (90,51,160),(201,760,141)
        vx,vy = (29,92),(180,55)
        values = {0x43e:23,0x43c:52,0x442:301,0x440:19,0x446:65529,0x444:7,
                  0x44a:183,0x448:117,0x400:33 if zero_clear else 0,0x3fe:44,0x30a:150,0x308:62}
        for off,val in values.items():
            pack_into("<H",cal,(CAL&4095)+off,val)
        for off,series in ((0x174,px),(0x16e,py),(0x414,kx),(0x418,vx),(0x40c,ky),(0x410,vy)):
            pack_into("<"+"H"*len(series),cal,(CAL&4095)+off,*series)
        knot = bytearray([0x39])*4096
        pack_into("<3H",knot,KNOT&4095,*prim)
        vm.mem_write(CAL&~4095,bytes(cal))
        vm.mem_write(KNOT&~4095,bytes(knot))
        for mode,key,gate in product(modes,(0,10,18,21,33,39,44,60,66,100,101,65535),(0,1,255)):
            a,b = (65519,65515) if big else (22,41)
            ix,iy,expected_div = a,b,[]
            main,m38,m18,m28,m54,m58 = mode
            ctx = bytearray([0x79])*4096
            for off,val in zip((0x34,0x38,0x18,0x28,0x54,0x58),mode,strict=True):
                pack_into("<I",ctx,off,val)
            pack_into("<H",ctx,0x94,key)
            path = "identity"
            observed_calls = [(INIT,(SP-60,3)),(INIT,(SP-80,2)),(INIT,(SP-100,2))]
            if main in (1,4,5):
                off = {1:0x43c,4:0x440,5:0x444}[main]
                ix,iy = (a+values[off+2])&MASK,(b+values[off])&MASK
                path = "fixed-add"
            elif main == 9:
                ix,dx = curve(prim,px,key)
                iy,dy = curve(prim,py,key)
                expected_div = dx+dy
                observed_calls += [(BRACKET,(SP-60,KNOT,key)),(INTERP,(SP-60,CAL+0x174)),
                                   (INTERP,(SP-60,CAL+0x16e))]
                path = "replace"
            elif m38 in (9,12):
                ix,iy = max(0,a-values[0x400]),max(0,b-values[0x3fe])
                path = "subtract"
            elif m38 == 8 or (m18 not in (2,4,9) and m28 and m54==1):
                x,dx = curve(kx,vx,key)
                y,dy = curve(ky,vy,key)
                ix,iy = (a+x)&MASK,(b+y)&MASK
                expected_div = dx+dy
                observed_calls += [(BRACKET,(SP-80,CAL+0x414,key)),(BRACKET,(SP-100,CAL+0x40c,key)),
                                   (INTERP,(SP-80,CAL+0x418)),(INTERP,(SP-100,CAL+0x410))]
                path = "interpolate-add"
            elif m18 in (4,9) or (m18!=2 and m28 and m58==5):
                ix,iy = (0 if values[0x400] else a),max(0,b-values[0x3fe])
                path = "clear-and-subtract"
            elif m18 == 2:
                ix,iy = (a+values[0x44a])&MASK,(b+values[0x448])&MASK
                path = "secondary-fixed-add"
            if gate:
                ix,iy = max(0,ix-values[0x30a]),max(0,iy-values[0x308])
            expected = bytearray([0xad])*4096
            pack_into("<H",expected,8,ix)
            pack_into("<H",expected,16,iy)
            vm.mem_write(OUT,b"\xad"*4096)
            vm.mem_write(INPUT,bytes(ctx))
            stack=bytearray([0x91])*4096
            pack_into("<II",stack,0x800,0x895a0000|b,0x8ada1100|gate)
            vm.mem_write(STACK,bytes(stack))
            regs = [OUT+8,OUT+16,INPUT,a]+[0x11442200+n for n in range(4,13)]
            for reg,val in zip(R,regs,strict=True):
                vm.reg_write(reg,val)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,END|1)
            writes.clear()
            calls.clear()
            args_seen.clear()
            vm.emu_start(ENTRY|1,END,count=400)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert [vm.reg_read(reg) for reg in R[4:12]]==regs[4:12]
            return_word = SP-100
            if path == "replace":
                return_word = curve(prim,py,key)[0]
            elif path == "interpolate-add":
                return_word = curve(ky,vy,key)[0]
            assert vm.reg_read(R[0])==return_word, (path, key, hex(vm.reg_read(R[0])), hex(return_word))
            assert vm.mem_read(OUT,4096)==expected,(mode,key,gate,ascending,big,zero_clear, path,ix,iy,writes)
            assert vm.mem_read(INPUT,4096)==ctx
            assert vm.mem_read(STACK,0x710)==stack[:0x710] and vm.mem_read(SP,0x800)==stack[0x800:]
            assert calls==observed_calls,(calls,observed_calls)
            assert args_seen==expected_div,(mode,key,ascending,path,args_seen,expected_div)
            if memory_observer:
                assert writes==[(OUT+8,ix),(OUT+16,iy)],writes
            counts[path]+=1
            counts["returns"]+=1
            counts["divides"]+=len(expected_div)
            digest.update(repr((ascending,big,zero_clear,mode,key,gate,ix,iy,calls,args_seen)).encode())
        assert vm.mem_read(CAL&~4095,4096)==cal and vm.mem_read(KNOT&~4095,4096)==knot
    return dict(image=SHA,observations=dict(counts),trace_sha256=digest.hexdigest())


if __name__=="__main__":
    image=stock(sys.argv[1])
    result=replay(image,True)
    assert replay(image,False)==result
    print(json.dumps(result,sort_keys=True))
```

### membership.py

```python
"""Verify CAP coring source, exact index row and original numeric dependencies."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, BRACKET, CAL, ENTRY, INIT, INTERP, KNOT, SHA, SLOTS, stock

OWNER, SITE = 0x6399ded8, 0x6399e50e
BASELINES = ("b0716cbf","c4b9d72e","f378be83")
CALLS = {0x6399dd2a:INIT,0x6399dd32:INIT,0x6399dd3c:INIT,0x6399dda2:BRACKET,
         0x6399ddb0:INTERP,0x6399ddbc:INTERP,0x6399de34:BRACKET,0x6399de44:BRACKET,
         0x6399de4e:INTERP,0x6399de5a:INTERP}


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn, = decoder.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    def word(pc):
        return unpack_from("<I",image,pc-BASE)[0]

    for pc,va in {SITE:ENTRY,**CALLS}.items():
        assert op(pc)==("bl",f"#{va:#x}")
    for pc,want in {
        0x6399e4fe:("uxth","r0, r0"),0x6399e500:("str","r0, [sp]"),
        0x6399e4fa:("movs","r3, #0"),0x6399e502:("str","r3, [sp, #4]"),
        0x6399e504:("add.w","r0, r5, #8"),0x6399e508:("mov","r1, r5"),
        0x6399e50a:("mov","r2, r6"),0x6399e50c:("uxth","r3, r7"),
        0x6399e67a:("add","r0, pc"),0x6399dd4a:("tbb","[pc, r3]"),
    }.items():
        assert op(pc)==want,(hex(pc),op(pc),want)
    assert 0x6399e67e+word(0x6399e6a0)&0xffffffff == 0x63f2a353
    label=b"YC: ModulateCoringCAP: ApiIdx = 0x%x\0"
    assert image[0x63f2a353-BASE:0x63f2a353-BASE+len(label)]==label
    indices=(0x6399dd58,0x6399ddc4,0x6399ddc4,0x6399dd6c,0x6399dd84,
             0x6399ddc4,0x6399ddc4,0x6399ddc4,0x6399dd98)
    assert tuple(0x6399dd4e+2*x for x in image[0x6399dd4e-BASE:0x6399dd57-BASE])==indices
    got=(0x6399dd46+word(0x6399decc))&0xffffffff
    assert got==0x645a21e4
    assert tuple(got+word(pc) for pc in (0x6399ded0,0x6399ded4))==SLOTS
    assert tuple(word(slot) for slot in SLOTS)==(CAL,KNOT)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        assert owners.get(ENTRY,"9R")=="9R"
        assert db.execute("select size,region,origins from function where va=?",(ENTRY,)).fetchall()==[
            (456,"code","prologue")]
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",(ENTRY,)).fetchall()==[
            (SITE,OWNER,"bl")]
        for pc,target in CALLS.items():
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(pc,)).fetchall()==[
                (ENTRY,target,"bl")]
        for va in (INIT,INTERP):
            assert not db.execute("select 1 from function where va=?",(va,)).fetchone()
    for ref in refs:
        for name in ("leaf-functions","setting-functions"):
            ledger=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{name}.jsonl"],text=True)
            assert all(int(str(json.loads(line)["va"]),0)!=ENTRY for line in ledger.splitlines())
        grep=subprocess.run(["git","grep","-il",f"{ENTRY:x}",ref,"--","docs/evidence",
                             "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
        permitted = "docs/evidence/2284-avcam-yc-aperture-byte-adjustment.md"
        allowed={f"{ref}:{permitted}"}
        assert grep.returncode in (0,1) and not grep.stderr
        assert set(grep.stdout.splitlines())<=allowed
        if grep.stdout:
            prior=subprocess.check_output(["git","show",f"{ref}:{permitted}"],text=True)
            assert "outside this replay" in next(line for line in prior.splitlines() if f"{ENTRY:x}" in line)
    print(json.dumps(dict(image=SHA,entry=hex(ENTRY),shard="S9R",index_size=456,
                         verified_call=hex(SITE),refs=refs),sort_keys=True))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or BASELINES)
```
