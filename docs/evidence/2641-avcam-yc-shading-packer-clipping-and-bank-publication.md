# E2641 — YC shading coefficient packing, clipping and bank publication

The stock packer at `0x6398abf4` receives five signed words `(a,b,c,d,e)`, the descriptor dimensions `(w,h)`, the destination record and a group index 0–3. With S denoting signed low-word narrowing and T denoting signed division toward zero, it computes `x = S(a*w)` and `y = S(c*h)`. Its bias is `S(e - T(S(b*w),128) - T(S(d*h),128) + T(S(x*w),16384) + T(S(y*h),16384))`. The two slopes are `S(b - 2*T(x,128))` and `S(d - 2*T(y,128))`. The two square coefficients are a and c.

Within each five-halfword group the bias, horizontal slope, horizontal square term, vertical slope and vertical square term are clamped to signed widths 13, 12, 9, 12 and 9 bits. Store order is 2, 1, 4, 3, 0. Override bit 1 replaces all twenty output halfwords after those calculated stores. On a routed publication each clamp writes its flag before its output. The final flag describes the calculated bias and r0 returns that clamped bias, including when the published record holds raw replacement halfwords.

Gate byte 5 enables publication to one of four layouts. The following offsets are relative to the stock bank base `0x6435cc38`. The verifier checks the store order within each layout, both dimension words and the entire 20-halfword copy.

| Selector | Coefficient record | Dimensions | Clipping flag |
| --- | --- | --- | --- |
| 1 | +0x5ee | +0x730 | +0x668 |
| 3, 4, 10, 11 | +0xe66 | +0xfa8 | +0xee0 |
| 16 | +0x1b2 | +0x2f4 | +0x22c |
| Other values from 1 to 16 | +0xa2a | +0xb6c | +0xaa4 |

Per stock extraction and observation profile, 21,504 direct cases cover all four lanes, sixteen selectors, both sides of the clip boundaries, and all four combinations of override bits. Another 2,048 direct cases exercise word-sized dimensions above 65,535 and gate values 4, 5, 6 and 133. The combined 23,552 cases check the signed return. Observed execution covers all 415 ordinary packer instruction starts and 44 starts in its clamp. Hook-free execution checks the full object and bank independently of those observations. Earlier verifier drafts used incorrect bank-copy order, descriptor width and readback bounds. The published programs enforce the corrected byte ranges and exact write sequence.

A further 5,760 cases per extraction and profile run from five staged producer windows through the three incoming BLs in the [E2635](2635-avcam-yc-shading-coefficient-producer-to-bank-publication.md) parent. [E2640](2640-avcam-yc-four-knot-shading-scale-through-companion-return.md) checks the two original BLs from the companion parent across 579 native returns including one bypass. All five indexed calls are accounted for. The corrected index and audit of `3f861ca7`, `72a561c6` and `dc9b25c8` identify one 1,226-byte [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) DECOMPILED row. This record promotes it to SPEC_READY for the ordinary numerical contract with valid records. The separate clamp and parents keep their own bookings. Input calibration and dimensions were constructed. Runtime calibration provenance and downstream consumption remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in shading_packer packer_callers; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `shading_packer.py` | `5f99f524be6622e33f8d510be8ad05179c299a27daf52a81dfd714dab657e833` |
| `packer_callers.py` | `a7319646ebd1b6c5641513808be54493904307094f45280e63a6f501de18fe10` |

## shading_packer.py

```python
"""Verify the ordinary stock shading packer with independent integer expectations."""
from hashlib import sha256
from itertools import chain, product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ENTRY, CLIP = 0x6398abf4, 0x6398a430
BANK, GATE, OVERRIDE = 0x6435cc38, 0x6433bc8f, 0x6441d848
STACK, SRC, OUT, RET = (0x22100000 + 4096*i for i in range(4))
SP, DESC, COEFF = STACK+0x800, SRC+0x200, SRC+0x220
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
WIDE = (1, 3, 10, 11)
BANKS = ((0x5ee,0x730,0x668),(0xe66,0xfa8,0xee0),
         (0x1b2,0x2f4,0x22c),(0xa2a,0xb6c,0xaa4))
COPY = ((1,3,2,7,4,9,0,5,6,11,8,13,12,14,10,17,16,19,18,15),
        (2,4,1,0,3,6,7,8,9,12,5,14,11,13,10,17,16,19,18,15))
LIMITS = (4096,2048,256,2048,256)
ORDER = (2,1,4,3,0)
RAW = tuple(0x8000+257*i for i in range(20))
CANARY = tuple(0x9000+31*i for i in range(20))
INCOMING = {(0x6398b5a0,0x6398b620),(0x6398b5a0,0x6398b67a),
            (0x6398b5a0,0x6398b69e),(0x6398c468,0x6398c526),
            (0x6398c468,0x6398c54a)}
SITES = tuple(tuple(first+offset for offset in (0,12,24,36,48))
              for first in (0x6398acc4,0x6398ad00,0x6398ad3c,0x6398ad78))


def s32(x):
    return (x + 2**31) % 2**32 - 2**31


def divide(x, denominator):
    return (-1 if x < 0 else 1) * (abs(x)//denominator)


def evaluate(coeff, width, height):
    a,b,c,d,e = coeff
    x,y = s32(a*width),s32(c*height)
    return (s32(e-divide(s32(b*width),128)-divide(s32(d*height),128)
                +divide(s32(x*width),16384)+divide(s32(y*height),16384)),
            s32(b-2*divide(x,128)),a,s32(d-2*divide(y,128)),c)


def fixtures():
    for a,b,c,d,e in ((113,-201,307,-415,-53),(-701,503,-389,277,129),
                      (32767,-32768,-32768,32767,32767)):
        for w,h in ((1,1),(6,32),(1500,1000),(6000,4000)):
            yield (a,b,c,d,e),w,h
    # At dimensions 1, set one term's unclipped result exactly at each boundary.
    for index,limit in enumerate(LIMITS):
        for value in (-limit-1,-limit,-limit+1,limit-2,limit-1,limit):
            coeff = [0]*5
            coeff[(4,1,0,3,2)[index]] = value
            if index in (1,3):
                coeff[4] = divide(value,128)
            coeff = tuple(coeff)
            assert evaluate(coeff,1,1)[index] == value
            yield coeff,1,1


def predict(coeff,w,h,lane,selector,gate,override,out,initial,override_words):
    raw = evaluate(coeff,w,h)
    values = [max(-m,min(m-1,v)) for v,m in zip(raw,LIMITS,strict=True)]
    final = list(initial)
    final[5*lane:5*lane+5] = [v & 65535 for v in values]
    expected = []
    layout = 0 if selector == 1 else 1 if selector in (3,4,10,11) else 2 if selector == 16 else 3
    data,geometry,flag = BANKS[layout]
    for j in ORDER:
        if gate == 5:
            expected.append((BANK+flag,4,int(raw[j]!=values[j])))
        expected.append((out+10*lane+2*j,2,values[j]&65535))
    if override & 2:
        expected.extend((out+2*(5*i+j),2,override_words[5*i+k])
                        for i in range(4) for k,j in enumerate(ORDER))
        final = list(initial)
        for address,_,value in expected[-20:]:
            final[(address-out)//2] = value
    if gate == 5:
        indices = COPY[layout in (1,2)]
        expected.extend([(BANK+geometry,4,w),(BANK+data+2*indices[0],2,final[indices[0]]),
                         (BANK+geometry+4,4,h)])
        expected.extend((BANK+data+2*j,2,final[j]) for j in indices[1:])
    return raw,values,expected


def replay(image, trace):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    bp = BANK & -4096
    pages = {ENTRY & -4096:5,0x6398b000:5,CLIP & -4096:5,
             0x645ac000:1,0x645a8000:1,0x645a6000:1,
             GATE & -4096:1,OVERRIDE & -4096:1,bp:3,bp+4096:3}
    for page,perm in pages.items():
        vm.mem_map(page,4096,perm)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,perm in ((STACK,3),(SRC,1),(OUT,3),(RET,5)):
        vm.mem_map(page,4096,perm)
    vm.mem_write(OVERRIDE+0x110,pack('<20H',*RAW))
    starts,entries,writes = set(),[],[]

    def step(cpu,pc,size,_):
        assert (ENTRY <= pc < 0x6398b0a8 and not 0x6398adb0 <= pc < 0x6398adbc
                or CLIP <= pc < 0x6398a4a4),hex(pc)
        starts.add(pc)
        if pc == CLIP:
            entries.append(tuple(cpu.reg_read(reg) for reg in (*REG[:3],arm.UC_ARM_REG_LR)))

    def store(cpu,kind,addr,size,value,_):
        if not STACK <= addr < STACK+4096:
            writes.append((addr,size,value % (1 << (size*8))))

    if trace:
        vm.hook_add(u.UC_HOOK_CODE,step)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    digest = sha256()
    cases = 0
    regular = product(fixtures(), range(4), range(1,17), (0,5), range(4))
    wide_dimensions = (
        ((0x7fffffff,-0x80000000,0x40000001,-0x40000001,0x7fffffff),0x10001,0x20003),
        ((-1,-1,1,1,-1),0x7fffffff,0x10000),
    )
    wide = product(wide_dimensions, range(4), range(1,17), (4,5,6,0x85), range(4))
    for (coeff,w,h),lane,selector,gate,override in chain(regular, wide):
        raw,values,expected = predict(coeff,w,h,lane,selector,gate,override,OUT,CANARY,RAW)
        bank = bytearray(b'\xa5'*8192)
        out = bytearray(b'\x96'*4096)
        pack_into('<20H',out,0,*CANARY)
        vm.mem_write(OUT,bytes(out))
        for address,size,value in expected:
            target,offset = (out,address-OUT) if OUT <= address < OUT+4096 else (bank,address-bp)
            target[offset:offset+size] = value.to_bytes(size,'little')
        source = bytearray(4096)
        pack_into('<I',source,0,selector)
        pack_into('<3I',source,DESC-SRC,COEFF,w,h)
        pack_into('<5i',source,COEFF-SRC,*coeff)
        vm.mem_write(SRC,bytes(source))
        vm.mem_write(bp,b'\xa5'*8192)
        vm.mem_write(STACK,b'\x96'*4096)
        vm.mem_write(GATE,bytes([gate]))
        vm.mem_write(OVERRIDE+0x140,bytes([override]))
        saved = tuple(0x11220000+i for i in range(8))
        for reg,value in zip(REG[:12],(OUT,SRC,DESC,lane,*saved),strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        entries.clear()
        writes.clear()
        vm.emu_start(ENTRY|1,RET,count=1500)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
        assert vm.reg_read(REG[0]) == (values[0] & 0xffffffff)
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(r) for r in REG[4:12])==saved
        assert vm.mem_read(SRC,4096)==source
        assert vm.mem_read(STACK,SP-STACK-128)==b'\x96'*(SP-STACK-128)
        assert vm.mem_read(SP,2048)==b'\x96'*2048
        case = (coeff,w,h,lane,selector,gate,override)
        if trace:
            assert entries == [(SRC,raw[j]&0xffffffff,LIMITS[j].bit_length(),site+5)
                               for j,site in zip(ORDER,SITES[lane],strict=True)],(case,entries)
            assert writes==expected,(case,writes,expected)
        assert vm.mem_read(OUT,4096)==out,case
        assert vm.mem_read(bp,8192)==bank,case
        digest.update(repr((case,raw,values,expected)).encode('ascii'))
        cases += 1
    return cases,digest.hexdigest(),sorted(starts)


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    span = image[ENTRY-BASE:ENTRY-BASE+1226]
    span_hash = sha256(span).hexdigest()
    assert span_hash=='e80ca1c0b20b9a363a9d8cba48d867bf7298afae301597d4028038063c4f39da'
    index = Path(sys.argv[2]).resolve()
    identity = verify_index(index)
    with sqlite3.connect(index.as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select size from function where va=?',(ENTRY,)).fetchall()==[(1226,)]
        assert set(db.execute("select caller_va,site_va from call_edge where callee_va=? and kind='bl'",
                              (ENTRY,))) == INCOMING
        assert {site for (site,) in db.execute("select site_va from call_edge where caller_va=? and callee_va=? and kind='bl'",
                                              (ENTRY,CLIP))} == set(sum(SITES,()))
    observed = replay(image,True)
    clean = replay(image,False)
    assert observed[:2]==clean[:2]
    dec = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    spans = ((ENTRY,0x6398acbc),(0x6398acc0,0x6398adb0),(0x6398adbc,0x6398ae5c),
             (0x6398ae7c,0x6398b0a8),(CLIP,0x6398a46c),(0x6398a47c,0x6398a4a4))
    ordinary = {ins.address for lo,hi in spans for ins in dec.disasm(image[lo-BASE:hi-BASE],lo)}
    assert set(observed[2])==ordinary,(ordinary-set(observed[2]),set(observed[2])-ordinary)
    print(json.dumps(dict(cases_per_profile=clean[0],profiles=['observed','hook-free'],
                          span=span_hash,index=identity,image=IMAGE_SHA256,unicorn=u.__version__,
                          instruction_starts=len(ordinary),oracle_sha256=clean[1]),indent=2))


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError('Enable Python assertions')
    main()
```

## packer_callers.py

```python
"""Extend E2635 stock suffixes through the three original packer BLs."""
import json
from shading_packer import predict, RAW, CANARY, ENTRY, CLIP
from itertools import product
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm
from index_identity import verify_index
from shape import BASE, CODE, RO, SRC, GRID, MAP1, MAP2, BANK, STACK, SP, CAL
from shape import OVERRIDE, R, bank_index, stock, trunc

PARENT = 0x6398b5a0
RESCALE = 0x63983784
PUBLICATION = 0x6435cc38
GATE = 0x6433bc8f
OFFSETS = {1: 0x738, 16: 0x2fc, **dict.fromkeys((3,4,10,11),0xfb0),
           **dict.fromkeys((2,5,6,7,8,9,12,13,14,15),0xb74)}
WINDOWS = ((0x6398b5c6, 0x6398b608, 0x6398b614, 0, (1,1,1,1)),
           (0x6398b65a, 0x6398b662, 0x6398b66e, 0, (3,2,7,5)),
           (0x6398b65a, 0x6398b662, 0x6398b66e, 0, (0,2,7,5)),
           (0x6398b65a, 0x6398b662, 0x6398b66e, 0, (3,2,0,5)),
           (0x6398b67e, 0x6398b686, 0x6398b692, 3, (3,2,7,5)))


def replay(image, trace):
    ranges = (*CODE, (PARENT, PARENT+568), (RESCALE, 0x639838fc), (ENTRY,0x6398b0a8), (CLIP,0x6398a4a4))
    pages = {p: 5 for lo, hi in ranges for p in range(lo & -4096, hi, 4096)}
    bank_pages = {((PUBLICATION + off) & -4096) for off in OFFSETS.values()}
    pages.update({0x645a8000: 1, 0x645a6000: 1, 0x645ac000: 1})
    for p in (*bank_pages, GATE & -4096):
        pages[p] = 3
    for p in (CAL & -4096, OVERRIDE & -4096, *(lo for lo, _ in RO)):
        pages.setdefault(p, 1)
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for p, perm in pages.items():
        vm.mem_map(p, 4096, perm)
        vm.mem_write(p, image[p-BASE:p-BASE+4096])
    for p in (SRC, GRID, MAP1, MAP2, STACK, *(BANK+4096*i for i in range(4))):
        vm.mem_map(p, 4096, 3 if p == STACK else 1)
    context = STACK + 4096
    vm.mem_map(context, 4096, 3)
    local = SP + 12
    entries = []
    writes = []

    def step(cpu, pc, width, _):
        assert any(lo <= pc < pc+width <= hi for lo, hi in ranges), hex(pc)
        if pc in (0x6398a2bc, RESCALE, ENTRY):
            args = tuple(cpu.reg_read(reg) for reg in R[:4])
            payload = bytes(cpu.mem_read(local,20)) if pc in (RESCALE, ENTRY) else None
            entries.append((pc, args, payload))

    def store(cpu, kind, addr, width, value, _):
        if SP-512 <= addr < SP and addr+width <= SP:
            return
        writes.append((addr,width,value % (1 << (8*width))))

    if trace:
        vm.hook_add(u.UC_HOOK_MEM_INVALID, lambda cpu,k,a,n,v,d: print(hex(cpu.reg_read(arm.UC_ARM_REG_PC)),hex(a), file=sys.stderr) or False)
        vm.hook_add(u.UC_HOOK_CODE, step)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, store)
    result = []
    for window, selector, scale, shift, gate, mode, (width,height) in product(
            WINDOWS, OFFSETS, (0,113,255), (0,3), (0,5), ('grid','override'), ((24,32),(6000,4000),(24000,3000))):
        start, producer, consumer, color, ratio = window
        source = bytearray(4096)
        source[8] = source[10] = 7
        pack_into('<I', source, 0, selector)
        source[0xdd:0xe1] = bytes(ratio)
        pack_into('<I', source, 0x130, GRID)
        pack_into('<2I', source, 0x1c, width, height)
        vm.mem_write(SRC, bytes(source))
        vm.mem_write(GRID, bytes((1,1,1,1))+bytes(8)+pack('<2I',MAP1,MAP2))
        pointers = bytearray(4096)
        samples = [-317, 205, 91, -129]
        for j, key in enumerate((29,28,31,30) if color == 0 else (33,32,35,34)):
            addr = BANK + 4096*j
            vm.mem_write(addr, pack('<h', samples[j]))
            pack_into('<I', pointers, 4*bank_index(key), addr)
        vm.mem_write(MAP2, bytes(pointers))
        vm.mem_write(CAL+0x1d4, bytes([mode == 'clear']))
        vm.mem_write(CAL+0x26a, b'\0')
        override = [113,-201,307,-415,-53]
        vm.mem_write(OVERRIDE+0x110,pack('<20H',*RAW))
        vm.mem_write(OVERRIDE+0x140, bytes([3 if mode == 'override' else 0]))
        vm.mem_write(OVERRIDE+0x110+10*color, pack('<5h', *override))
        inputs = override if mode == 'override' else (
            [samples[0],0,samples[2],0,0] if mode == 'clear' else samples+[0])
        shaped = [trunc(x*scale,255) for x in inputs[:4]]+[inputs[4]]
        h, hd, v, vd = ratio
        resized = shaped.copy()
        local_writes = [(j,shaped[j]) for j in (3,2,1,4,0)]
        if h and v:
            for j,n,d in ((1,h,hd),(3,v,vd),(0,h*h,hd*hd),(2,v*v,vd*vd)):
                resized[j] = trunc(shaped[j]*n,d)
                local_writes.append((j,resized[j]))
        resized = [trunc(x,1<<shift) for x in resized]
        local_writes.extend((j,resized[j]) for j in (3,2,1,0,4))
        bank = {p: bytearray(b'\xa5'*4096) for p in bank_pages}
        for p,data in bank.items():
            vm.mem_write(p,bytes(data))
        vm.mem_write(GATE, bytes([gate]))
        expected_writes = [(local+4*j,4,x & 0xffffffff) for j,x in local_writes]
        publish = gate == 5 and color == 0
        if publish:
            addr = PUBLICATION + OFFSETS[selector]
            bank[addr & -4096][addr%4096:addr%4096+20] = pack('<5i',*resized)
            expected_writes.extend((addr+4*j,4,x & 0xffffffff) for j,x in enumerate(resized))
        vm.mem_write(STACK,b'\x96'*4096)
        vm.mem_write(context+0x68,pack('<BBH',shift,0,scale))
        prefix = start == 0x6398b5c6
        saved = (context, SRC, shift, scale, local, 0, 0, 0)
        initial = (context,SRC,0xcc,0xcc,0xcc,0,0xcc,0) if prefix else saved
        descriptor = pack('<3I',local,width//4,height) if prefix else b'\x96'*12
        if not prefix:
            descriptor = pack('<3I',local,width//4,height)
            vm.mem_write(SP+0x2c,descriptor)
        initial_out = bytearray(b'\x96'*4096)
        pack_into('<20H',initial_out,0,*CANARY)
        pack_into('<BBH',initial_out,0x68,shift,0,scale)
        vm.mem_write(context,bytes(initial_out))
        override_words = list(RAW)
        if mode == 'override':
            override_words[color*5:color*5+5] = [v & 65535 for v in override]
        _,_,packer = predict(resized,width//4,height,color,selector,gate,
                             3 if mode == 'override' else 0,context,CANARY,override_words)
        expected_writes.extend(packer)
        for address,size,value in packer:
            page = address & -4096
            target = initial_out if page == context else bank[page]
            offset = address-page
            target[offset:offset+size] = value.to_bytes(size,'little')
        if prefix:
            expected_writes[:0] = [(SP+0x2c,4,local),(SP+0x30,4,width//4),(SP+0x34,4,height)]
        for reg, value in zip(R[4:12],initial,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        entries.clear()
        writes.clear()
        # The color-3 setup takes the stock fall-through into the shared rescale site.
        pack_site = {0x6398b614:0x6398b620,0x6398b66e:0x6398b67a,0x6398b692:0x6398b69e}[consumer]
        vm.emu_start(start|1,pack_site+4,count=11000)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == pack_site+4
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        assert tuple(vm.reg_read(reg) for reg in R[4:12]) == saved, (window,tuple(vm.reg_read(reg) for reg in R[4:12]),saved)
        assert vm.mem_read(context,4096) == initial_out
        assert vm.mem_read(SP,2048) == b'\x96'*12+pack('<5i',*resized)+b'\x96'*12+descriptor+b'\x96'*1992
        assert vm.mem_read(STACK,1536) == b'\x96'*1536
        assert vm.mem_read(SRC,4096) == source
        for p,data in bank.items():
            assert vm.mem_read(p,4096) == data
        if trace:
            assert writes == expected_writes,(writes,expected_writes)
            assert entries == [
                (0x6398a2bc,(local,SRC,scale,color),None),
                (RESCALE,(local,SRC,shift,color),pack('<5i',*shaped)),
                (ENTRY,(context,SRC,SP+0x2c,color),pack('<5i',*resized))]
        result.append(dict(window=hex(start),selector=selector,scale=scale,shift=shift,
                           gate=gate,mode=mode,ratio=ratio,shaped=shaped,result=resized,
                           published=hex(PUBLICATION+OFFSETS[selector]) if publish else None))
    return result


if not __debug__:
    raise RuntimeError("Enable Python assertions")
image = stock(sys.argv[1])
index = Path(sys.argv[2]).resolve()
digest = verify_index(index)
with sqlite3.connect(index.as_uri()+'?mode=ro', uri=True) as db:
    for addr,size in ((PARENT,568),(0x6398c468,288)):
        assert db.execute('select size from function where va=?',(addr,)).fetchall() == [(size,)]
        assert image.count(image[addr-BASE:addr-BASE+size]) == 1
    for _,producer,consumer,_,_ in WINDOWS:
        for site,target in ((producer,0x6398a2bc),(consumer,RESCALE)):
            assert db.execute("select caller_va,callee_va from call_edge where site_va=? and kind='bl'",
                              (site,)).fetchall() == [(PARENT,target)]
traced = replay(image,True)
assert traced == replay(image,False)
print(json.dumps(dict(index=digest,cases=len(traced),records=traced),indent=2))
```

## shape.py

```python
"""Verify the stock ShapeQsrfShd calculation with original calibration interpolation."""
from hashlib import sha256
from pathlib import Path
from struct import pack

from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
HOST,MIX,CELL,DIV=0x6398a2bc,0x6398970c,0x63983914,0x635d9da0
CAL,OVERRIDE=0x64335c58,0x6441d848
SRC,GRID,MAP1,MAP2,BANK=(0x22400000+4096*i for i in range(5))
STACK,OUT,RET=(0x22500000+4096*i for i in range(3))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((HOST,0x6398a2d4),(0x6398a2d8,0x6398a324),(0x6398a32e,0x6398a35e),
      (0x6398a362,0x6398a3ba),(0x6398a3d0,0x6398a404),
      (MIX,0x63989ba2),(CELL,0x6398392e),(0x639839a2,0x63984334),
      (0x63984340,0x63984366),(0x63984374,0x6398443c),(0x63d44aa4,0x63d44ae2),
      (DIV,0x635da022))
RO=((0x645a9000,0x645aa000),(0x645ac000,0x645ad000))


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16_674_456 and sha256(raw).hexdigest()==SHA
    assert raw[0x6398a2d4-BASE:0x6398a2d8-BASE]==bytes((2,45,45,20))
    assert raw[0x6398a35e-BASE:0x6398a362-BASE]==bytes((2,13,24,35))
    for slot,pointer in ((0x645a99a8,CAL),(0x645acd50,OVERRIDE)):
        assert raw[slot-BASE:slot-BASE+4]==pack("<I",pointer)
    return raw


def trunc(n,d):
    return n//d if n>=0 else -((-n)//d)


def bank_index(selector):
    return selector-27 if selector<32 else selector-16
```
