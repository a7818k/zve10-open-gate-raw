# E2527 — Rounded color calibration slopes at the three original call sites

The color-pair dispatcher in [E2525](2525-avcam-color-pair-threshold-width-and-calibrated-slopes.md) calls the same scalar routine twice when selecting the two calibrated slopes. The native entry is `0x63d906fc`. Its two unsigned comparisons and conditional subtractions precede the indexed prologue at `0x63d90714`. The 48-byte executable body ends at `0x63d9072c`. Its SHA-256, `91d3968ead82a3d2fbc31551769fca78337d7b194fbcf6588532336125660353`, agrees with the existing E7027 row, which has a 26-byte index span.

For two 32-bit unsigned ordinates and two 32-bit unsigned coordinates, let D and N be the low halfwords of the respective absolute coordinate and ordinate differences. The routine loads the low halfword S of its fifth argument from the caller's stack. For D positive it returns the low halfword of NS/D rounded to nearest, with half ties rounded upward. The independent model divides with remainder and compares twice the remainder to D. The stock code adds half of D to the product before division. With three halfword operands the biased numerator is at most 4,294,868,992, which fits a word. Return narrowing can still change the result. For example, rise 49,151, run 672 and scalar 8,192 produce 599,174 before narrowing and 9,350 at return.

The direct fixtures cross both operand orders, equal ordinates, full-width products, half ties, a zero scale, dirty upper halfwords in the stack argument, and nonzero upper words in the four register inputs. In particular, comparing full words before narrowing their difference differs from first narrowing both operands. All 17 native instruction starts executed. Both observer profiles checked the native return, result, caller's stack argument and callee-saved registers.

For the photographic tests the stock code receives a private calibration record. In the midrange the BL at `0x63ad6522` supplies the slope for one lane and the BL at `0x63ad6574` supplies the other. When the measured scalar is at or below the trim pivot and the ordinates strictly straddle 16,384, the first BL instead runs at `0x63ad6560`. The tests verify each five-argument call and return in order and the enclosing packed result. At equality with either calibration ordinate the low-region default bypasses these slope calls.

Each stock extraction passed **1,863 direct and 400 photographic runs in each profile**, one with observers and one without. The three source BLs resolve to the native entry in the corrected index. Only the existing S9R row advances from **DECOMPILED to SPEC_READY** for the positive-divisor numerical ABI. The original photographic callers use a scale of 8,192. The divider, tag and dispatcher receive no additional credit.

Save `color_thresholds.py` from E2525 alongside the verifier.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_slopes; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_slopes.py` | `b98dc6bbc56d3dfda9d7d228bc4bac6b2c262ae6adb3ed85a0c97367942de21d` |

## color_slopes.py

```python
"""Verify stock rounded color slopes and the paired calls from the color dispatcher."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sqlite3
from struct import pack, unpack
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from color_thresholds import BASE, CALL, CODE, DATA, MODE, OBJECT, POINTER_A, POINTER_B, R, SHA, STACK, STOP, contains, oracle
from index_identity import verify_index

ENTRY, INDEXED, END = 0x63d906fc, 0x63d90714, 0x63d9072c
DISPATCH = 0x63ad6480
MID, LOW, SHARED = 0x63ad6522, 0x63ad6560, 0x63ad6574
SP = STACK + 2048


def slope(arguments):
    y0, y1, x0, x1, scale = arguments
    rise = abs(y0-y1) & 65535
    run = abs(x0-x1) & 65535
    assert run > 0
    quotient, remainder = divmod(rise * (scale & 65535), run)
    return (quotient + (2*remainder >= run)) & 65535


def fixtures():
    for dy, dx, scale, swap_y, swap_x in product(
            (0,1,2,255,32768,65534,65535), (1,2,3,7,128,255,256,65535),
            (0,1,2,8192,32768,65535), (False,True), (False,True)):
        y = (65535,65535-dy)
        x = (65535,65535-dx)
        yield (*(y[::-1] if swap_y else y), *(x[::-1] if swap_x else x), scale)
    rng = Random(2527)
    for _ in range(512):
        y0,y1,x0,x1,scale = (rng.getrandbits(32) for _ in range(5))
        if (x0-x1) & 65535:
            yield y0,y1,x0,x1,scale
    # The native routine compares the entire input words before narrowing their differences.
    for y0,y1,x0,x1 in ((65536,1,65536,2),(1,65536,2,65536),
                        (0xffffffff,0x10002,0xffff0010,0x10001)):
        yield y0,y1,x0,x1,0xfeed2000
    for rise in (8190,8191,8192,8193):
        yield rise,0,2,0,1


def machine(image):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A9)
    code_pages = {page for lo,hi in CODE for page in range(lo & ~4095,(hi+4095)&~4095,4096)}
    for page in sorted(code_pages | {POINTER_A & ~4095,POINTER_B & ~4095}):
        vm.mem_map(page,4096,5 if page in code_pages else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,3)
    vm.mem_map(OBJECT,4096,1)
    vm.mem_map(MODE,4096,1)
    vm.mem_write(POINTER_A,pack('<I',OBJECT))
    vm.mem_write(POINTER_B,pack('<I',MODE))
    vm.reg_write(a.UC_ARM_REG_FPEXC,1<<30)
    return vm


def run(image, observed):
    vm = machine(image)
    digest = sha256()
    local, outgoing, returned, callers = set(), [], [], []
    saved = [0x10002000+i for i in range(4,12)]
    code_pages = {page for lo,hi in CODE for page in range(lo & ~4095,(hi+4095)&~4095,4096)}
    if observed:
        def code(engine, pc, width, _):
            assert contains(CODE,pc,width), hex(pc)
            if ENTRY <= pc < END:
                local.add(pc)
            if pc in (MID,LOW,SHARED):
                callers.append(pc)
            if pc == ENTRY:
                scale_word, = unpack('<I',engine.mem_read(engine.reg_read(a.UC_ARM_REG_SP),4))
                outgoing.append(tuple(engine.reg_read(R(i)) for i in range(4))+(scale_word,))
            if pc == END-2:
                returned.append(engine.reg_read(R(0)))
        def write(_, access, addr, width, value, __):
            assert SP-1024 <= addr < addr+width <= SP
        def read(_, access, addr, width, value, __):
            assert contains(DATA,addr,width) or SP<=addr<addr+width<=SP+4 or (addr&~4095) in code_pages
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
        vm.hook_add(u.UC_HOOK_MEM_READ,read)

    def invoke(start, args):
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
        for i,value in enumerate(saved,4):
            vm.reg_write(R(i),value)
        for i,value in enumerate(args):
            vm.reg_write(R(i),value)
        outgoing.clear()
        returned.clear()
        callers.clear()
        vm.emu_start(start|1,STOP,count=4096)
        assert vm.reg_read(a.UC_ARM_REG_PC)==STOP and vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(R(i)) for i in range(4,12)]==saved
        return vm.reg_read(R(0))

    direct, photos = 0, 0
    for args in fixtures():
        vm.mem_write(SP,pack('<I',args[4]))
        val = invoke(ENTRY,args[:4])
        assert val == slope(args) and vm.mem_read(SP,4) == pack('<I',args[4])
        if observed:
            assert outgoing == [args] and returned == [val] and not callers
        digest.update(pack('<6I',*args,val))
        direct += 1
    for trim,pair in product((-128,-1,0,1,127),((16385,16383),(65535,0),(16384,1),(20000,16384))):
        pivot = 3200+trim
        calibration = (trim,320,64,1,3200,*pair)
        vm.mem_write(OBJECT+0xc50,pack('<b',trim))
        vm.mem_write(OBJECT+0xc54,pack('<4H',*calibration[1:5]))
        vm.mem_write(OBJECT+0x630,pack('<2H',*pair))
        vm.mem_write(OBJECT+0xe,b'\x60')
        for scalar,start in product((0,pivot-1,pivot,pivot+1,4299,4300,4301,5800,5801,65535),(CALL,DISPATCH)):
            word = (0x84a10000|scalar) if start==CALL else scalar
            if scalar<=pivot and pair[0]>16384>pair[1]:
                intended = [(LOW,(pair[0],16384,pivot,2400,8192)),(SHARED,(16384,pair[1],pivot,2400,8192))]
            elif pivot<scalar<=4300:
                intended = [(MID,(16384,0x3500,4300,pivot,8192)),(SHARED,(0x5028,16384,4300,pivot,8192))]
            else:
                intended = []
            val = invoke(start,(word,))
            assert val == oracle(word,96,calibration)
            if observed:
                assert callers==[pc for pc,_ in intended]
                assert outgoing==[args for _,args in intended]
                assert returned==[slope(args) for _,args in intended]
            digest.update(pack('<5I',word,start,*pair,val))
            photos += 1
    return dict(direct=direct,photographic=photos,digest=digest.hexdigest(),
                local=sorted(hex(pc) for pc in local))


if __name__ == '__main__':
    assert __debug__ and u.__version__=='2.1.4'
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    identity=verify_index(sys.argv[2])
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select va,size from function where va in (?,?)',(ENTRY,INDEXED)).fetchall()==[(INDEXED,26)]
        assert all(db.execute('select callee_va,kind from call_edge where site_va=?',(pc,)).fetchall()==[(ENTRY,'bl')] for pc in (MID,LOW,SHARED))
    trace=run(image,True)
    control=run(image,False)
    assert trace['digest']==control['digest']
    native=image[ENTRY-BASE:END-BASE]
    decoded=[hex(i.address) for i in Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(native,ENTRY)]
    assert set(decoded)==set(trace['local'])
    print(json.dumps(dict(observed=trace,control=control,body_sha256=sha256(native).hexdigest(),index=identity),indent=2,sort_keys=True))
```
