# E2471 — Rounded interpolation in three photographic callers

Five distinct indexed owners call the rounded interpolator at `0x63db833e`. This study reproduces the local numerical output of three owners on stock ILCE-6400 v2.00. Each replay starts inside a caller and executes its actual call and continuation with prepared photographic inputs.

| Fixed key | Original call | Cases per extract | Observable result |
| --- | --- | ---: | --- |
| `0x63b6236c` | `0x63b629da` | 60 | 12 distinct photometric Q8 adjustment results |
| `0x63ba4c04` | `0x63ba4f8e` | 90 | 30 distinct values stored in exposure record byte +0x11 |
| `0x63bc84d4` | `0x63bc8666` | 126 | 11 distinct YKNEE bytes before the final override |

The photometric window loads the u16 field at +0x5e and interpolates between 0 and 256 with knots 0x3700 and 0x3940. For the tested seeds from 0 to 4096 inclusive, the caller returns the low halfword of `4096 - (((4096 - seed) * weight) >> 8)` in r7 at the next comparison. E2407 covers the later signed threshold adjustment separately.

The E2168 capture owner calls `0x63ba50d0` at `0x63b95b3a`. Its call at `0x63ba51c2` enters the exposure record owner. In the admitted loop-body window, the latter loads the u16 query at record +0x0e and writes the original interpolated byte to the same record at +0x11. E2473 follows the enclosing traversal.

The E2391 YKNEE worker calls the third owner at `0x63bc870c` and `0x63bc874c`. The studied inner window adds a prepared ordinate and increment, narrows the sum to a byte and caps it at 15. It then narrows the scalar return to a byte. Execution stops before the override at `0x63bc866c`. E2472 verifies the full return separately.

Each case checks the actual scalar arguments and return address, the final register or record byte, resulting data page, SP and exact stop under a 400-instruction cap. The corpus uses positive spans and nondecreasing ordinates, including endpoints, neighbors and interior queries. The longest windows took 95, 94 and 78 instructions respectively.

## Accounting

The two other direct callers are the inverse-gamma owner `0x63ba8d24`, already promoted by E2407, and `0x63b7d0fc`, whose numerical call lacks confirmed ordinary photographic attribution. The E2403 true entry lies two bytes before its separate index key `0x63db8340`. The three caller windows yield zero independent promotions.

## Reproduction

Save the Python fence as `caller_windows.py` under a temporary directory named by `PACKET`. Place the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in the same directory. From the repository root, use assertion-enabled Python with Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The loader maps them at `0x635c6000`. The full corrected index has logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/caller_windows.py" "$IMAGE_A" "$INDEX" > "$PACKET/2471-a.json"
python -B "$PACKET/caller_windows.py" "$IMAGE_B" "$INDEX" > "$PACKET/2471-b.json"
cmp "$PACKET/2471-a.json" "$PACKET/2471-b.json"
```

The two JSON receipts have SHA-256 `2fe0348a452ff8de9588faff481dc058d10074f44f83987cd750da6424968114`.

## caller_windows.py

```python
"""Replay three bounded original caller windows sharing rounded interpolation."""
import unicorn
import hashlib
import itertools
import json
from pathlib import Path
import sqlite3
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ, UC_PROT_READ, UC_PROT_EXEC
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
DATA = 0x22000000
SP = 0x23000800
ENTRY = 0x63db833e
ROWS = (
    (0x63b6236c, 4384, 0x63b629c4, 0x63b629da, 0x63b629f0),
    (0x63ba4c04, 1228, 0x63ba4f84, 0x63ba4f8e, 0x63ba4f94),
    (0x63bc84d4, 452, 0x63bc8658, 0x63bc8666, 0x63bc866c),
)
REG = {name: getattr(a, 'UC_ARM_REG_' + name.upper()) for name in
       ('r0','r1','r2','r3','r4','r6','r7','r8','r9','r10','r11','sp')}

def oracle(x, lo, hi, low, high):
    if x <= lo:
        return low
    if x >= hi:
        return high
    span = hi - lo
    return low + ((x-lo)*(high-low) + span//2)//span

def cases(key):
    if key == ROWS[0][0]:
        for x, seed in itertools.product((0,0x36ff,0x3700,0x3701,0x3702,0x3820,0x393f,0x3940,0x3941,65535),
                                         (0,1,253,2048,4095,4096)):
            args = (x,0x3700,0x3940,0,256)
            expected = (4096 - ((4096-seed)*oracle(*args) >> 8)) & 65535
            yield args, {'r4':DATA,'r7':seed}, 0x5e, 'r7', expected, []
    elif key == ROWS[1][0]:
        for x, low, high in itertools.product((0,99,100,101,149,150,199,200,201,65535),
                                                (0,7,128), (129,187,255)):
            args = (x,100,200,low,high)
            expected = oracle(*args)
            yield args, {'r7':DATA,'r8':100,'r9':200,'r11':low,'r3':high}, 0xe, 'r0', expected, [(DATA+0x11,1,expected)]
    else:
        for x, low, increment in itertools.product((0,99,100,101,150,199,200,201,65535),
                                                     (0,4,8), (0,1,7,15,250)):
            args = (x,100,200,low,min(15,(low+increment)&255))
            if args[4] < low:
                continue
            yield args, {'r0':increment,'r1':100,'r2':200,'r3':low,'r6':x}, None, 'r0', oracle(*args), []

def run(raw, row, case):
    key, _, start, site, stop = row
    args, regs, field, out, expected, writes = case
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    code = ((start,stop),(ENTRY,0x63db8372),(0x635d9da0,0x635da034))
    pages = {p for lo,hi in code for p in range(lo & ~4095,hi,4096)}
    for page in sorted(pages):
        vm.mem_map(page,4096,UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(page,raw[page-BASE:page-BASE+4096])
    vm.mem_map(DATA,4096)
    vm.mem_map(SP & ~4095,4096)
    vm.mem_write(SP, b'\x5a'*32)
    if field is not None:
        vm.mem_write(DATA+field,struct.pack('<H',args[0]))
    initial = bytes(vm.mem_read(DATA,4096))
    for reg,val in {'sp':SP,**regs}.items():
        vm.reg_write(REG[reg],val)
    calls, seen, output = [], [], []
    def instruction(_,pc,size,user):
        assert any(lo <= pc and pc+size <= hi for lo,hi in code),(hex(pc),size)
        seen.append(pc)
        if pc == ENTRY:
            assert vm.reg_read(a.UC_ARM_REG_LR) == (site+5)
            calls.append(tuple(vm.reg_read(REG['r'+str(i)]) for i in range(4)) +
                         struct.unpack('<H',vm.mem_read(SP,2)))
    def memory(_,access,address,size,value,user):
        if address < DATA+4096:
            if access == UC_MEM_READ:
                assert field is not None and (address,size)==(DATA+field,2)
            else:
                output.append((address,size,value))
        else:
            assert SP-32 <= address and address+size <= SP+32,(hex(address),size)
    vm.hook_add(UC_HOOK_CODE,instruction)
    vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(start|1,stop,count=400)
    assert vm.reg_read(a.UC_ARM_REG_PC)==stop and vm.reg_read(REG['sp'])==SP
    assert calls==[args] and vm.reg_read(REG[out])==expected,(hex(key),args,expected,vm.reg_read(REG[out]))
    assert output==writes
    wanted=bytearray(initial)
    for address,size,value in writes:
        wanted[address-DATA:address-DATA+size]=value.to_bytes(size,'little')
    assert vm.mem_read(DATA,4096)==wanted
    return expected, len(seen)

def main(image,index):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    assert unicorn.__version__ == "2.1.4"
    raw=Path(image).read_bytes()
    assert len(raw)==16674456 and hashlib.sha256(raw).hexdigest()==IMAGE_SHA256
    identity=verify_index(index)
    result={}
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        for row in ROWS:
            key,size,start,site,stop=row
            assert db.execute('select size from function where va=?',(key,)).fetchall()==[(size,)]
            assert db.execute('select caller_va,callee_va from call_edge where site_va=?',(site,)).fetchall()==[(key,ENTRY)]
            assert db.execute('select count(*) from call_edge where callee_va=?',(key,)).fetchone()[0]>0
            receipts=[(case[0],run(raw,row,case)) for case in cases(key)]
            result[hex(key)]={'cases':len(receipts),'distinct_outputs':len({r[1][0] for r in receipts}),
                              'max_instructions':max(r[1][1] for r in receipts),
                              'case_digest':hashlib.sha256(json.dumps(receipts).encode()).hexdigest()}
    print(json.dumps({'index':identity,'rows':result},indent=2))

if __name__=='__main__':
    main(*sys.argv[1:])
```
