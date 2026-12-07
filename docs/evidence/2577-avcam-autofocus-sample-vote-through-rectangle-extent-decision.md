# E2577 — Autofocus rectangle extent decision at five photographic callers

[E2208](2208-avcam-rectangle-extent-comparison-band.md) located the 148-byte S9R row `0x63da7504` and verified its final comparison with an extent supplied at a mid-function checkpoint. [E2561](2561-avcam-autofocus-sample-vote-and-selected-face-rectangle.md) graded the separate 703-slot voter. This replay follows the enclosing rectangle decision from all five original call sites, through the real extent calculation and back to each caller. The local contract uses readable, disjoint records, valid sample/point arrays and an ordinary provider with positive pitch, nonzero scale quotient and positive effective divisor when the distance input is positive. The camera’s acquisition of these records remains outside the experiment.

| Original caller | Argument setup | Original BL | Resume |
| --- | --- | --- | --- |
| `0x63b0d5e0` | `0x63b0d710` | `0x63b0d716` | `0x63b0d71a` |
| `0x63b0d5e0` | `0x63b0d952` | `0x63b0d958` | `0x63b0d95c` |
| `0x63d9ea2e` | `0x63d9eb50` | `0x63d9eb56` | `0x63d9eb5a` |
| `0x63da5b6c` | `0x63da5cfc` | `0x63da5d00` | `0x63da5d04` |
| `0x63da61f8` | `0x63da62e2` | `0x63da62e8` | `0x63da62ec` |

The native calibration getter copies three bytes into the subject. A stock copy helper also moves 28 bytes of the input record onto the private stack. An unavailable bank (word −1) or a zero route-enable byte returns one immediately. Otherwise the stock voter examines the rectangle. A vote of zero returns one, a vote of one returns zero, and a vote of two invokes the extent provider. The fixtures distinguish a point inside the score band, an out-of-band score, a point with an unqualified flag, and an empty set of valid samples. They include the last of the 703 native slots. The getter and voter execute normally on the packaged calibration, bank and route addresses with the specified staged data.

The provider uses the signed bank distance at +0x3764. A nonpositive distance gives zero. Otherwise it divides `low32(24 × scaleWord)` by the positive pitch halfword, then divides `low32(150 × measureHalfword × distance)` by 1,000 times that quotient narrowed to a word. The result is the base extent `s`. A zero result returns one. When `s` is positive the parent takes its tolerance byte `f` from the voter’s selected calibration, using 3 for a zero calibration byte. The margin is `floor(low32(s × f)/10)`. The function returns one if `low32(s − margin) < 2 × width < low32(s + margin)`, with unsigned comparisons and the rectangle width loaded as a halfword. Neither endpoint admits equality. Tolerances greater than ten can underflow the lower bound. Directed cases include zero, negative and positive distance, a default tolerance, zero and maximal widths, and low-word reduction in the upstream provider.

All 56 native owner instruction starts and both successors of each of six explicit conditional branches execute at every original caller. The two predicated final moves also produce both return values. The observed replay checks actual call arguments, calibration write order, returns, SP and preserved registers. An independent zero-hook VM compares the same final output pages, input pages, registers and stack guards. In each stock extraction, 126 cases per caller give 630 observed returns and 630 hook-free returns. The five callers produce the same result digest. The new transition is **LOCATED → SPEC_READY** for the E2208 owner. Its numerical dependencies have separate evidence and receive zero additional credit.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in af_extent; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `af_extent.py` | `f229c5db089c9c67e7b3b8f976031604f8b1cb95c19202e34e84957bbaeaefbf` |

## af_extent.py

```python
"""Reproduce the complete local autofocus rectangle decision at five stock callers."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack_into, unpack_from
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
OWNER, END, VOTE, EXTENT = 0x63da7504, 0x63da7590, 0x63da7424, 0x63b0e158
CONFIG, GET_CONFIG = 0x643b64d8, 0x63b1c224
BANK, ROUTE = 0x643c9d9c, 0x643c9274
SUBJECT, POINTS, RECT, STACK = 0x24000000, 0x24002000, 0x24003000, 0x24004000
SP = STACK + 0x600
FRAME_TABLE = 0x644fa520
MASK = (1 << 32) - 1
REG = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(13))
# Argument setup, BL, containing caller, subject live-in, record SP offset, rectangle SP offset.
WINDOWS = (
    (0x63b0d710,0x63b0d716,0x63b0d5e0,8,12,76),
    (0x63b0d952,0x63b0d958,0x63b0d5e0,5,12,76),
    (0x63d9eb50,0x63d9eb56,0x63d9ea2e,6,0,None),
    (0x63da5cfc,0x63da5d00,0x63da5b6c,0,8,72),
    (0x63da62e2,0x63da62e8,0x63da61f8,8,4,None),
)
DIV = 0x635d9b28
CODE = ((OWNER,END),(0x63da73ae,0x63da7504),(EXTENT,0x63b0e1b2),
        (0x63b18b44,0x63b18b60),(GET_CONFIG,0x63b1c240),
        (0x63d9b7a0,0x63d9b7bc),(DIV,0x635da034))
SITES = {r[1] for r in WINDOWS}
CORE = {
    # vote class, sample flags, score relative to the center.
    "inside": (0,0x10,0),
    "outside_band": (1,0x10,100),
    "unqualified": (1,0,0),
    "empty": (2,0x8000,0),
}


def cases():
    # Nominal positive provider: floor(24*100/24)=100, then floor(150*1000*80/100000)=120.
    base = (1000,100,24,80)
    for route in ("invalid_bank","disabled","inside","outside_band","unqualified"):
        for tolerance in (0,3,255):
            yield route,60,tolerance,*base
    for tolerance in (0,1,3,5,9,10,11,255):
        margin = 120*(tolerance or 3)//10
        doubled_edges = (120-margin,120+margin)
        widths = {0,1,60,65535}
        for edge in doubled_edges:
            widths.update((edge//2-1,edge//2,edge//2+1))
        for width in sorted(x for x in widths if 0 <= x <= 65535):
            yield "empty",width,tolerance,*base
    for measure,scale,pitch,distance in ((1000,100,24,0),(1000,100,24,-7),
                                         (0,100,24,80),(1001,99,23,103),
                                         (17,0x20000001,5,1),(65535,0x10000003,37,30001),
                                         (531,1234567,2300,140),(65535,524288,1,65536)):
        for width in (0,1,61,32768,65535):
            yield "empty",width,5,measure,scale,pitch,distance


def calc_extent(measure, scale, pitch, distance):
    if distance <= 0:
        return 0, []
    raw_scale = 24 * scale & MASK
    unit = raw_scale // pitch
    numerator = 150*measure*distance & MASK
    denominator = 1000*unit & MASK
    assert pitch > 0 and unit > 0 and denominator > 0
    return numerator // denominator, [(raw_scale,pitch), (numerator,denominator)]


class Replay:
    def __init__(self, image, window, traced):
        self.image, self.window, self.traced = image, window, traced
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        ranges = (*CODE,(window[0], window[1]+4))
        executable = {p for lo,hi in ranges for p in range(lo&-4096,(hi+4095)&-4096,4096)}
        ro = {p & -4096 for p in (CONFIG,0x645a5c6c,0x63b1c240,0x63b18b64,ROUTE)}
        ro.update(range(BANK&-4096,(BANK+0x3780+4095)&-4096,4096))
        for p in sorted(executable|ro):
            vm.mem_map(p,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if p in executable else 0))
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        vm.mem_map(SUBJECT,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(POINTS,8192,u.UC_PROT_READ)
        vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        self.coverage = set()
        self.edges = set()
        if traced:
            vm.hook_add(u.UC_HOOK_CODE,self.owner, begin=OWNER,end=END-1)
            for entry in (GET_CONFIG,0x63da73ae,0x63b18b44,0x63b18b5c,VOTE,EXTENT,DIV):
                vm.hook_add(u.UC_HOOK_CODE,self.observed_call,begin=entry,end=entry)
            vm.hook_add(u.UC_HOOK_MEM_WRITE,self.store)

    def owner(self, vm, pc, width, _):
        if self.previous is not None:
            self.edges.add((self.previous,pc))
        self.previous = pc
        self.coverage.add(pc)
        if pc == OWNER:
            assert tuple(vm.reg_read(r) for r in REG[:3]) == self.args
            assert vm.reg_read(a.UC_ARM_REG_LR) == self.window[1]+5

    def observed_call(self, vm, pc, width, _):
        n = {GET_CONFIG:1,0x63da73ae:3,0x63b18b44:0,0x63b18b5c:0,VOTE:4,EXTENT:3,DIV:2}[pc]
        self.calls.append((pc,*(vm.reg_read(r) for r in REG[:n])))

    def store(self,vm,kind,addr,size,value,_):
        if SP-256 <= addr < addr+size <= SP:
            return
        assert SUBJECT+0x1680 <= addr < addr+size <= SUBJECT+0x1686 and size == 1
        self.stores.append((addr-SUBJECT-0x1680,value & 255))

    def case(self, route,width,tolerance,measure,scale,pitch,distance):
        start,site,caller,subreg,record_offset,rect_offset = self.window
        vm = self.vm
        subj = bytearray([0xa3])*8192
        expected = subj.copy()
        point_page = bytearray([0xff])*4096
        bank = bytearray([0])*0x3780
        rect = bytearray([0x6a])*4096
        stack = bytearray([0xc3])*4096
        for i in range(703):
            pack_into('<H',bank,20*i+8,0x8000)
        if route in CORE:
            _,flag,score = CORE[route]
            pack_into('<H2xi',bank,20*702+8,flag,score)
        # Top left (0,0) belongs to even the zero-width rectangle.
        pack_into('<HH',point_page,702*4,0,0)
        pack_into('<i',bank,0x36f8,-1 if route=='invalid_bank' else 17)
        pack_into('<i',bank,0x36f0,0)
        pack_into('<Ii',bank,0x3760,2,distance)
        off = SP-STACK+record_offset
        pack_into('<H',stack,off+0x14,measure)
        pack_into('<I',stack,off+0x24,scale)
        pack_into('<H',stack,off+0x2c,pitch)
        rect_addr = RECT if rect_offset is None else SP+rect_offset
        pack_into('<I4H', rect if rect_offset is None else stack,
                  0 if rect_offset is None else SP-STACK+rect_offset,FRAME_TABLE,0,0,width,3)
        cfg = (tolerance,0,64)
        writes = list(enumerate(cfg))
        expected_calls = [(GET_CONFIG,SUBJECT+0x1680),(0x63da73ae,SUBJECT,SP+record_offset,SP-52),(0x63b18b44,)]
        value, path, size = 1, route, None
        if route != 'invalid_bank':
            expected_calls.append((0x63b18b5c,))
        if route in CORE:
            expected_calls.extend(((VOTE,SUBJECT,BANK,rect_addr,ROUTE),(GET_CONFIG,SUBJECT+0x1680)))
            writes.extend(enumerate(cfg))
            writes.extend(((3,3),(4,7),(5,64)))
            writes.extend((i+3,v) for i,v in enumerate(cfg) if v)
            vote = CORE[route][0]
            if vote < 2:
                value = int(vote == 0)
            else:
                expected_calls.append((EXTENT,SUBJECT,SP+record_offset,distance&MASK))
                size, divisions = calc_extent(measure,scale,pitch,distance)
                expected_calls.extend((DIV,x,y) for x,y in divisions)
                if size:
                    num = size*(tolerance or 3) & MASK
                    expected_calls.append((DIV,num,10))
                    margin = num//10
                    lo,hi = (size-margin)&MASK,(size+margin)&MASK
                    value = int(lo < 2*width < hi)
                    path = ('lo' if 2*width <= lo else 'hi' if 2*width >= hi else 'inside_interval')
                else:
                    path = 'zero_extent'
        for i,v in writes:
            expected[0x1680+i] = v
        raw_route = bytearray(self.image[ROUTE-BASE:ROUTE-BASE+24])
        pack_into('<I',raw_route,0,POINTS)
        raw_route[0x14] = 0 if route=='disabled' else 129
        for addr,buf in ((ROUTE,raw_route),(BANK,bank),(POINTS,point_page),(RECT,rect),
                         (STACK,stack),(SUBJECT,subj)):
            vm.mem_write(addr,bytes(buf))
        for config_offset,byte in zip((0x2c,0xc8,0xc9),cfg):
            vm.mem_write(CONFIG+config_offset,bytes([byte]))
        self.args = (SUBJECT,SP+record_offset,rect_addr)
        for i,r in enumerate(REG):
            vm.reg_write(r,0x537a0000+i)
        if rect_offset is None:
            vm.reg_write(REG[0],RECT)
        vm.reg_write(REG[subreg],SUBJECT)
        saved = tuple(vm.reg_read(r) for r in REG[4:12])
        self.previous,self.calls,self.stores=None,[],[]
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,0x53000001)
        vm.emu_start(start|1,site+4,count=60000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==site+4 and vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert vm.reg_read(REG[0])==value and tuple(vm.reg_read(r) for r in REG[4:12])==saved
        assert vm.mem_read(SP-52,28)==stack[off:off+28]
        assert vm.mem_read(SUBJECT,8192)==expected and vm.mem_read(POINTS,4096)==point_page
        assert vm.mem_read(BANK,len(bank))==bank and vm.mem_read(ROUTE,len(raw_route))==raw_route
        assert vm.mem_read(RECT,4096)==rect
        assert vm.mem_read(SP,STACK+4096-SP)==stack[SP-STACK:]
        assert vm.mem_read(STACK,SP-256-STACK)==stack[:SP-256-STACK]
        if self.traced:
            assert self.calls == expected_calls, (self.calls,expected_calls)
            assert self.stores == writes
        return path, value, size


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    assert unpack_from('<I',image,0x645a5c6c-BASE)==(CONFIG,)
    index = Path(sys.argv[2]).resolve()
    identity = verify_index(index)
    with sqlite3.connect(index.as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select va,size from function where va in (?,?)',(OWNER,OWNER+1)).fetchall()==[(OWNER,148)]
        assert set(db.execute('select site_va,caller_va from call_edge where callee_va=?',(OWNER,)))=={(r[1],r[2]) for r in WINDOWS}
    dis = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    ops = list(dis.disasm(image[OWNER-BASE:END-BASE],OWNER))
    pcs = {op.address for op in ops}
    branches = {op.address:{op.address+op.size,int(op.op_str.split('#')[-1],0)} for op in ops
                if op.mnemonic in ('beq','bne','cbz','cbnz','bhs','blo')}
    receipt = {}
    for window in WINDOWS:
        pairs = []
        for traced in (True,False):
            vm = Replay(image,window,traced)
            counts = Counter()
            h = sha256()
            for fixture in cases():
                path, value, size = vm.case(*fixture)
                counts[path]+=1
                h.update(json.dumps((fixture,value,size)).encode()+b'\n')
            if traced:
                assert vm.coverage == pcs
                assert all({(pc,target) for target in targets} <= vm.edges for pc,targets in branches.items())
            pairs.append({'counts':counts,'sha256':h.hexdigest()})
        assert pairs[0]==pairs[1]
        receipt[hex(window[1])] = pairs[0]
    print(json.dumps(dict(image=IMAGE_SHA256,index=identity,owner=hex(OWNER),native_starts=len(pcs),
                          conditional_edges=sum(map(len,branches.values())),callers=receipt),indent=2,sort_keys=True))


if __name__ == '__main__':
    main()
```
