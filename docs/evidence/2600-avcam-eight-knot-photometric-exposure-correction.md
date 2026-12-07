# E2600 — Eight-knot photometric exposure correction through both original callers

[E2471](2471-avcam-rounded-interpolation-in-three-photographic-callers.md) identified the surrounding photometric routine. Two distinct calls inside that routine enter the same exposure correction at `0x63b62104`. At the original decision, the 32-bit mode values 0 and 4 select the unsigned halfword measurement at record offset `+0x5e`. Other mode values select the halfword at `+0x60`. Both values are independently staged, and the fixture makes the unselected value the complement of the selected one. The verifier follows the original decision, argument preparation, call, every calculation in the child and the native return to the selected continuation. It checks the signed correction stored at `+0x234`.

### Reconstructing the curve

The eight unsigned calibration halfwords at `+0x24c` through `+0x25a` form an axis around 16,384. For the first four fields, subtract the value from 16,384 if it is at most 16,384, otherwise use zero. For the last four fields, add 16,384 under the same condition, otherwise use zero. The first seven breakpoints are the unsigned minima of adjacent transformed values. The last breakpoint is the eighth transformed value.

The six ordinate fields follow the axis. For the halfwords at `+0x25c`, `+0x25e` and `+0x260`, negate each modulo 65,536, then interpret the low halfword as signed. Call those three results `a, b, c`. Interpret the three halfwords at `+0x262`, `+0x264` and `+0x266` directly as signed values `p, q, r`. In axis order the eight ordinates are

```text
max(p,q,r), max(p,q), p, 0, 0, a, min(a,b), min(a,b,c)
```

The stock routine tests the breakpoints in order. It uses the first ordinate below the first breakpoint, and the last ordinate when the measurement meets or exceeds all eight. Within a selected interval, it adds the lower ordinate to the signed, truncation-toward-zero interpolation of the difference. At equality the routine advances to the following comparison. The first-matching-upper rule also defines the result for collapsed and disordered axes. Whenever a division executes, the lower breakpoint is at most the query and the upper is strictly greater. With breakpoints in 0–32,768 and signed halfword ordinates, the magnitude of the interior numerator is at most 65,535 × 32,767. The signed 32-bit product fits.

If the enable byte at `+0x5c` is zero, the child stores a single zero halfword. Otherwise it stores the calculated low halfword, then checks the calibration override. A nonzero override stores zero a second time. The packaged override is zero. Nonzero override states use a private copy. The instrumented run checks the value at each original output-store instruction. Both profiles compare the complete destination record, mode page, stack boundaries and preserved registers at the actual return.

### Coverage and grade

Each extraction reproduces 9,716 observed and 9,716 hook-free returns, including both original call sites, all nine result regions, all 217 executable instruction starts and both outcomes of all ten explicit conditional branches. Fixtures include unsigned-halfword input limits, signed ordinate limits including −32,768, equal and crossed breakpoints, the 16,384 transformation boundary, exact knots, adjacent queries and interior interpolation. The first harness mapped only the first code page of the original signed divider. The final replay includes its second code page and completes each admitted division natively.

The corrected index has one 616-byte row at `0x63b62104`. Its native code ends at `0x63b62364`, before two literal words. The [E7025](7025-avcam-linked-decompiled-contracts-batch-3.md) batch-3 ledger books this exact key as DECOMPILED under the [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) role. The [E6012](6012-avcam-9r-s4-band-unmapped-sweep-and-upgrades.md) reference belongs to its enclosing caller. The two pins, `3f861ca7` and `3a295297`, agree. Record one DECOMPILED to SPEC_READY transition for the local numerical contract. The measurements and calibration are staged. This evidence does not establish their live distribution or the rest of the enclosing photometric routine.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in exposure_curve; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `exposure_curve.py` | `80e66f75c4f95011f12c3b8e621e0d0fdffb5c9c74e8b3cce3828161eb544b48` |

## exposure_curve.py

```python
"""Verify the eight-knot exposure correction through both original photometric calls."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
CURVE, END, CHOOSE = 0x63b62104, 0x63b62364, 0x63b62598
CALLS = (0x63b625a8, 0x63b6262e)
LIMITS = 0x6433c070
DATA, MODE, STACK = 0x20000000, 0x21000000, 0x22000000
SP = STACK + 0x800
REG = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)]
STORES = {0x63b6211a:3, 0x63b6229a:11, 0x63b622f8:1, 0x63b62348:0, 0x63b6235a:2}
GRIDS = (
    (13000,9000,6000,2000,616,3616,7616,13616),
    (16384,16383,16382,0,0,1,16383,16384),
    (10000,10000,4096,4096,10000,10000,11000,11000),
    (100,16383,0,8500,11000,20,15555,3000),
    (0,)*8, (16384,)*8, (65535,)*8,
)
LEVELS = (
    (900,1800,4100,600,1900,5100), (60000,58000,62000,65535,65533,60000),
    (65535,32768,32767,32768,1,32767), (32769,1,0,32767,32768,65535),
    (0,)*6, (3000,500,700,4000,2000,1000), (240,240,240,41,41,41),
)

def signed_half(value):
    return ((value + 32768) & 65535) - 32768

def knots(grid):
    left = [16384-v if v <= 16384 else 0 for v in grid[:4]]
    right = [16384+v if v <= 16384 else 0 for v in grid[4:]]
    axis = left + right
    return tuple(min(a,b) for a,b in zip(axis,axis[1:])) + (axis[-1],)

def result(grid, levels, query):
    axis = knots(grid)
    a, b, c = (signed_half(-v) for v in levels[:3])
    p, q, r = (signed_half(v) for v in levels[3:])
    values = (max(p,q,r), max(p,q), p, 0, 0, a, min(a,b), min(a,b,c))
    for i, upper in enumerate(axis):
        if query >= upper:
            continue
        if i == 0:
            return values[0] & 65535, i
        lower = axis[i-1]
        assert lower <= query < upper
        num = (values[i] - values[i-1])*(query-lower)
        assert -(1<<31) <= num < (1<<31)
        delta = abs(num)//(upper-lower)
        return (values[i-1] + (-delta if num < 0 else delta)) & 65535, i
    return values[-1] & 65535, len(axis)

class Machine:
    def __init__(self, image, observed):
        self.cpu = c = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.observed = observed
        self.starts = set()
        self.stores = []
        self.calls = []
        self.branches = set()
        self.previous = None
        for address, exec_page in ((CURVE,True),(0x63d1161c,True),(0x63d8e24a,True),
                                   (0x635d9da0,True),(0x635da000,True),(0x645a7588,False),(LIMITS,False)):
            page = address & ~4095
            c.mem_map(page,4096,UC_PROT_READ | (UC_PROT_EXEC if exec_page else 0))
            c.mem_write(page,image[page-BASE:page-BASE+4096])
        assert int.from_bytes(c.mem_read(0x645a7588,4),'little') == LIMITS
        assert c.mem_read(LIMITS+0xf1,1) == bytes(1)
        for target in (DATA,MODE,STACK):
            c.mem_map(target,4096,UC_PROT_READ | UC_PROT_WRITE)
        if observed:
            c.hook_add(UC_HOOK_CODE,self.observe)

    def observe(self,c,pc,size,_):
        if CURVE <= pc < END:
            self.starts.add(pc)
        if self.previous is not None:
            self.branches.add((self.previous,pc))
        self.previous = pc if CURVE <= pc < END else None
        if pc == CURVE:
            self.calls.append((c.reg_read(REG[0]), c.reg_read(REG[1]), c.reg_read(arm.UC_ARM_REG_LR)&~1))
        if pc in STORES:
            assert c.reg_read(REG[4]) == DATA
            self.stores.append(c.reg_read(REG[STORES[pc]]) & 65535)

    def case(self,grid,levels,query,mode,enable,override):
        c = self.cpu
        rec = bytearray([0xa3])*4096
        config = bytearray([0x59])*4096
        pack_into('<I',config,0x2d8,mode)
        pack_into('<B',rec,0x5c,enable)
        first = mode in (0,4)
        readings = (query,65535-query) if first else (65535-query,query)
        pack_into('<HH',rec,0x5e,*readings)
        pack_into('<14H',rec,0x24c,*grid,*levels)
        raw,segment = result(grid,levels,query)
        final = raw if enable and not override else 0
        c.mem_write(DATA,bytes(rec))
        c.mem_write(MODE,bytes(config))
        c.mem_write(LIMITS+0xf1,bytes([override]))
        c.mem_write(STACK,b'\x92'*4096)
        saved = [DATA,0x879a0005,MODE,0x879a0007,0x879a0008,0x879a0009,0x879a000a,0x879a000b]
        for reg,value in zip(REG[4:12],saved,strict=True):
            c.reg_write(reg,value)
        c.reg_write(arm.UC_ARM_REG_SP,SP)
        self.calls.clear()
        self.stores.clear()
        self.previous = None
        stop = CALLS[0 if first else 1]+4
        try:
            c.emu_start(CHOOSE|1,stop,count=1200)
        except Exception as error:
            raise RuntimeError((hex(c.reg_read(arm.UC_ARM_REG_PC)),self.calls,grid,levels,query,mode)) from error
        assert c.reg_read(arm.UC_ARM_REG_PC)==stop and c.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [c.reg_read(reg) for reg in REG[4:12]] == saved
        if self.observed:
            assert self.calls == [(DATA,query,stop)]
            assert self.stores == ([0] if not enable else [raw,0] if override else [raw])
        pack_into('<H',rec,0x234,final)
        assert c.mem_read(DATA,4096)==rec and c.mem_read(MODE,4096)==config
        assert c.mem_read(STACK,SP-STACK-0x58) == b'\x92'*(SP-STACK-0x58)
        assert c.mem_read(SP,0x800) == b'\x92'*0x800
        return final,segment

def main():
    if not __debug__:
        raise ValueError('Run without -O')
    image = Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical = verify_index(sys.argv[2])
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size from function where va between ? and ?', (CURVE,CURVE+1)).fetchall() == [(CURVE,616)]
        assert db.execute('select site_va,caller_va from call_edge where callee_va=? order by site_va', (CURVE,)).fetchall() == [(site,0x63b6236c) for site in CALLS]
    decode = tuple(Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(image[CURVE-BASE:END-BASE],CURVE))
    ops = {ins.address for ins in decode}
    edges = {(ins.address,dest) for ins in decode if ins.mnemonic in ('bhs','cbnz','cbz')
             for dest in (int(ins.op_str.split('#')[-1],16), ins.address+ins.size)}
    grids = list(GRIDS)
    for i in range(8):
        grid = list(GRIDS[0])
        grid[i] = 16385
        grids.append(tuple(grid))
    machines = [Machine(image,True),Machine(image,False)]
    hits = Counter()
    digest = sha256()
    count = 0
    for gi, grid in enumerate(grids):
        axis = knots(grid)
        queries = {0,1,65534,65535,32768}
        for threshold in axis:
            queries.update(x for x in (threshold-1, threshold, threshold+1) if 0<=x<=65535)
        queries.update((a+b)//2 for a,b in zip(axis,axis[1:]))
        for li, levels in enumerate(LEVELS):
            for j, query in enumerate(sorted(queries)):
                for mode in (0,4,1,65536):
                    enable = 0 if (gi+li+j)%17==0 else (1 if li%2 else 255)
                    override = 0 if (li+j)%4 else 0x80
                    args = grid,levels,query,mode,enable,override
                    observed,control = (machine.case(*args) for machine in machines)
                    assert observed == control
                    final,segment = observed
                    if enable:
                        hits[segment] += 1
                    digest.update(pack('<IIHBBH',gi,li,query,enable,override,final)+pack('<I',mode))
                    count += 1
    assert set(hits)==set(range(9))
    assert machines[0].starts == ops, sorted(hex(pc) for pc in ops-machines[0].starts)
    assert edges <= machines[0].branches, edges-machines[0].branches
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,observed=count,hook_free=count,
                          original_calls=[hex(site) for site in CALLS],segments=dict(hits),
                          local_instructions=len(ops),conditional_outcomes=len(edges),
                          outputs_sha256=digest.hexdigest()),sort_keys=True))

if __name__ == '__main__':
    main()
```
