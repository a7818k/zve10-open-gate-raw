# E2543 — Lim28 capture threshold decision and publication

Both original call sites of the 384-byte S9R function at `0x639a3b38` accept a capture decision of 0, 1 or 2. At `0x639a340a`, the caller stores the entire result word at output +4. At `0x639a4572`, the caller writes a byte at +0x11 only for 0 or 1. A result of 2 preserves the previous byte. Both windows use staged source records, calibration and caller registers.

A low request nibble of 1 or 2 gives an immediate result of 0 or 1, respectively. Otherwise a nonzero configuration nibble selects 1 for 4 or 6 and 0 for the other nonzero values. With a zero configuration nibble the quick flag can select a Boolean calibration byte, and a separate enabled request flag can select 1. Modes 6, 7 and 8 compare the first measured halfword to the halfword threshold at calibration +0x18. Equality selects 1.

The remaining path selects four unsigned halfwords from the calibration table according to the original mode, submode and request flags. Write them as H, S, L and M and the two unsigned measurements as x and y. The resulting decision is

| First matching condition | Return |
| --- | ---: |
| x ≥ H or y ≤ L | 1 |
| x ≥ H − S or y ≤ L + M | 2 |
| Otherwise | 0 |

H − S and L + M are computed at word width. A negative lower threshold and an upper threshold greater than 65,535 have distinct effects on halfword inputs. The verifier combines zero, distinct and alternating full-width threshold sets with equality and adjacent measurements. For H=3, S=7, L=4, M=3, x=0 and y=8, the signed lower threshold yields 2. Narrowing it to a halfword would yield 0. The corpus also distinguishes a full-word selector from a narrowed selector. When the history flag is set or its alternative status byte equals 6, the threshold path writes the four halfwords in order, followed by the decision byte. The short paths that join the common exit can publish the decision byte alone. The two immediate overrides bypass both history operations.

Each stock extraction reproduces 14,469 native returns at each caller, with the same counts on a fresh hook-free VM. Each caller produces 1,206 zeroes, 7,848 ones and 5,415 twos. The observed paths visit all 153 executable instruction starts and both outcomes of 26 explicit conditional branches. The 13-byte jump table plus alignment, the trailing NOP and four literal words are outside the executable-body tally. The original callers have two different publication policies, resulting in 58,956 and 53,541 observed data stores outside the private save frame. Both observation modes compare the guarded history and caller output records with a host model, verify preservation of the staged request and calibration fields, and check the return ABI.

The sole fixed key has the DECOMPILED replay grade from [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md). The other ledger mentions belong to its two callers. The comparison against `0940e768` and `3f861ca7` found no later upgrade under either Thumb form. This promotes the local capture decision to SPEC_READY. Runtime production of its inputs, physical interpretation of the threshold units and behavior after the two caller continuations remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in limit_decision; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `limit_decision.py` | `a19cca09f6d76c4f61058b089e72d5a9e38368a47c7a53f98332f0b095caa782` |

## limit_decision.py

```python
"""Model the stock Lim28 capture decision and both immediate uses of its return."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE, ENTRY, END = 0x635c6000, 0x639a3b38, 0x639a3ca6
FLAGS, TABLE, HISTORY = 0x6433bc70, 0x64429648, 0x6435cc38 + 0x2f7a
REQ, OUT, SP = 0x12100100, 0x12100300, 0x12200800
REGS = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
ROUTES = ((0x639a33cc,0x639a3408,0x639a340a,0x639a3410),
          (0x639a4518,0x639a4570,0x639a4572,0x639a457e))
VALUES = (117,323,600,700,110,510,810,86,159,230,315,401,4096,128,60,
          1800,127,900,80,745,2200,370,700,99)


def choose_offsets(mode, submode, one, special):
    if mode == 5:
        return (12,14,26,28)
    if mode == 9:
        return (30,32,34,36)
    if mode in (4,12):
        return (4,8,26,28)
    if special:
        return (40,42,44,46)
    if submode in (2,3):
        primary = 38
    elif mode in (0,1,10,11) and one == 1:
        primary = 10
    elif mode in (0,1,10,11) and submode in (4,5):
        primary = 4
    else:
        primary = 6
    return (primary,8,26,28)


def decision(f, values):
    override, config, quick, quick_value, feature, flag, mode, sub, one, special, x, y, gate = f
    if override in (1,2):
        return override-1, []
    thresholds = None
    if config:
        value = int(config in (4,6))
    elif quick:
        value = int(bool(quick_value))
    elif feature == 1 and flag:
        value = 1
    elif mode in (6,7,8):
        value = int(x <= values[12])
    else:
        offsets = choose_offsets(mode,sub,one,special)
        thresholds = [values[o//2] for o in offsets]
        hi, span, low, margin = thresholds
        if x >= hi or y <= low:
            value = 1
        elif x >= hi-span or y <= low+margin:
            value = 2
        else:
            value = 0
    stores = []
    if gate:
        if thresholds is not None:
            stores += [(2*i,2,v) for i,v in enumerate(thresholds)]
        stores.append((8,1,value))
    return value, stores


def fixtures():
    regular = (0,0,0,0,0,0,0,0,0,0,0,0,0)
    for override, config, gate in product(range(16),range(16),(0,1,2)):
        f = list(regular)
        f[:2] = override,config
        f[-1] = gate
        yield VALUES, tuple(f)
    for q,qv,feat,flag,mode,x,gate in product((0,3),(0,0x91),(0,1,2),(0,8),
                                                (6,7,8),(4095,4096,4097),(0,1,2)):
        yield VALUES, (0,0,q,qv,feat,flag,mode,0,0,0,x,0,gate)
    # Negative H-S must stay signed even when y exceeds L+M.
    negative = list(VALUES)
    for offset, threshold in ((12,3),(14,7),(26,4),(28,3)):
        negative[offset//2] = threshold
    yield tuple(negative), (0,0,0,0,0,0,5,0,0,0,0,8,1)
    palettes = (VALUES, (0,)*24, tuple(65535 if i%2 else 1 for i in range(24)),
                tuple(1 if i%2 else 65535 for i in range(24)))
    for palette_i,values in enumerate(palettes):
        profiles = product((0,1,2,3,4,5,9,10,11,12,13,0x10000),(0,2,3,4,5),
                           (0,1,0x10001),(0,1)) if palette_i == 0 else (
                                (5,0,0,0),(9,2,1,1),(3,4,1,1),(10,4,0,0))
        for mode,sub,one,special in profiles:
            hi,span,low,margin = (values[o//2] for o in choose_offsets(mode,sub,one,special))
            xs = sorted({min(65535,max(0,k+v)) for k in (hi,hi-span) for v in (-1,0,1)})
            ys = sorted({min(65535,max(0,k+v)) for k in (low,low+margin) for v in (-1,0,1)})
            for i,(x,y) in enumerate(product(xs,ys)):
                yield values,(0,0,0,0,0,0,mode,sub,one,special,x,y,i%3)


def run(image, route, observe):
    owner,start,site,stop = route
    first = start == ROUTES[0][1]
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    page = lambda a:a & ~4095
    stock = {page(start), page(ENTRY), page(0x645a8420),page(0x645a39c8),page(0x645a6094)}
    for p in stock:
        vm.mem_map(p,4096,u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (FLAGS,TABLE,HISTORY,REQ,SP):
        vm.mem_map(page(p),4096,u.UC_PROT_READ | u.UC_PROT_WRITE)
    pcs,edges,events = set(),set(),[]
    prior = None
    if observe:
        def code(vm,pc,width,_):
            nonlocal prior
            assert start <= pc < stop or ENTRY <= pc < END
            if ENTRY <= pc < END:
                pcs.add(pc)
                if prior is not None:
                    edges.add((prior,pc))
                prior = pc
                if pc == ENTRY:
                    assert vm.reg_read(REGS[0]) == REQ and vm.reg_read(arm.UC_ARM_REG_LR) == site+5
        def write(vm,_,addr,size,val,__):
            if SP-20 <= addr and addr+size <= SP:
                return
            assert HISTORY <= addr < HISTORY+9 or OUT <= addr < OUT+32
            events.append((addr,size,val))
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    digest,counts = sha256(),Counter()
    n=writes=0
    regs=[0x3e100000+i for i in range(13)]
    regs[4],regs[5]=OUT,REQ
    prev_values = None
    for values,f in fixtures():
        override,cfg,quick,qv,feature,flag,mode,sub,one,special,x,y,gate = f
        if values != prev_values:
            table = pack('<24H',*values)
            vm.mem_write(TABLE,table)
            prev_values = values
        flags=bytearray(0x42)
        flags[0x30],flags[0xe]=cfg|0xa0,feature|0xc0
        flags[0x1c],flags[0x1f],flags[0x41]=int(gate==1),6 if gate==2 else 5,qv
        vm.mem_write(FLAGS,bytes(flags))
        request=bytearray(0x38)
        pack_into('<I',request,0,mode)
        pack_into('<IHH',request,8,one,x,y)
        pack_into('<I',request,0x1c,sub)
        request[0x20],request[0x21],request[0x2c],request[0x34]=special,flag,quick,override|0x80
        vm.mem_write(REQ,bytes(request))
        hist,out=bytearray([0xad])*17,bytearray([0xbe])*32
        vm.mem_write(HISTORY-4,bytes(hist))
        vm.mem_write(OUT,bytes(out))
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        for reg,initial in zip(REGS,regs):
            vm.reg_write(reg,initial)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        prior=None
        events.clear()
        expected,trace=decision(f,values)
        observed_writes=[(HISTORY+o,s,v) for o,s,v in trace]
        for offset,size,val in trace:
            hist[4+offset:4+offset+size]=val.to_bytes(size,'little')
        if first:
            pack_into('<I',out,4,expected)
            observed_writes.append((OUT+4,4,expected))
        elif expected < 2:
            out[0x11]=expected
            observed_writes.append((OUT+0x11,1,expected))
        vm.emu_start(start|1,stop,count=180)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(REGS[0])==expected and all(vm.reg_read(REGS[i])==regs[i] for i in range(4,12)), f
        assert vm.mem_read(HISTORY-4,len(hist))==hist and vm.mem_read(OUT,len(out))==out, f
        assert vm.mem_read(REQ,len(request)) == request and vm.mem_read(FLAGS,len(flags)) == flags
        assert vm.mem_read(TABLE,len(table)) == table
        if observe:
            assert events==observed_writes, (f,events,observed_writes)
            writes+=len(events)
        counts[expected]+=1
        digest.update(bytes((expected,))+hist+out)
        n+=1
    result=dict(cases=n,counts=dict(counts),sha256=digest.hexdigest())
    if observe:
        decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
        insns = {}
        for a,b in ((ENTRY,0x639a3bc0),(0x639a3bce,END)):
            insns.update((op.address,op) for op in decoder.disasm(image[a-BASE:b-BASE],a))
        assert set(insns)==pcs, [hex(pc) for pc in set(insns)-pcs]
        cond=[op for op in insns.values() if op.mnemonic in
              {'beq','bne','beq.w','bne.w','bhi','bls','bhs','bge','cbz','cbnz'}]
        for op in cond:
            target=int(op.op_str.split('#')[-1],16)
            assert all((op.address,dest) in edges for dest in (target,op.address+op.size)), hex(op.address)
        result.update(native_instruction_starts=len(pcs),conditional_outcomes=2*len(cond),ordered_stores=writes)
    return result


def main(image_path,index_path):
    image=Path(image_path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    for slot,datum in ((0x645a8420,FLAGS),(0x645a39c8,TABLE),(0x645a6094,HISTORY-0x2f7a)):
        assert image[slot-BASE:slot-BASE+4]==pack('<I',datum)
    receipt=dict(image=IMAGE_SHA256,index=verify_index(index_path),windows={})
    with sqlite3.connect(Path(index_path).resolve().as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select size from function where va=?',(ENTRY,)).fetchall()==[(384,)]
        assert db.execute('select caller_va,site_va from call_edge where callee_va=? order by site_va',(ENTRY,)).fetchall()==[(p,s) for p,_,s,_ in ROUTES]
    for route in ROUTES:
        obs=run(image,route,True)
        ctl=run(image,route,False)
        assert all(obs[k]==v for k,v in ctl.items())
        receipt['windows'][hex(route[2])]=dict(observed=obs,hook_free=ctl)
    print(json.dumps(receipt,sort_keys=True,indent=2))


if __name__=='__main__':
    main(*sys.argv[1:])
```
