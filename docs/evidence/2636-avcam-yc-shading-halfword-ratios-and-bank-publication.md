# E2636 — YC shading rescaling with halfword ratios

The stock helper at `0x6398c2cc` rescales five signed words in place, returns the fifth word and can publish all five to the selected bank. Both BLs in the companion shading parent at `0x6398c468` supply the same stack buffer, request and shift. The calls at `0x6398c51a` and `0x6398c53e` supply fourth arguments 0 and 3. The verifier starts at the final argument moves, follows the stock divisions and returns to the appropriate calling instruction's continuation.

The two preliminary checks use byte products from request offsets `+8, +0xdd` and `+0x0a, +0xdf`. In the ordinary domain their squares are at most `0x402010`, equivalent to products at most 2,050. The two ratios then come from **unsigned halfwords**. The horizontal denominator and numerator are at `+0x48` and `+0x4a`, and the vertical pair is at `+0x4c` and `+0x4e`. A zero denominator on either axis skips all four ratio stores. With positive denominators the linear terms multiply by the corresponding numerator and divide once. The square terms multiply by its square and divide twice by the same denominator. Each coefficient product retains its signed low word and each division truncates toward zero. [E2630](2630-avcam-yc-shading-rescaling-and-calibration-bank-publication.md) records the separate byte-ratio helper.

The ratio stores use indices 1, 3, 0, 2. The shift stage divides all five words by the signed word formed by shifting 1 left by the supplied shift, in index order 3, 2, 1, 0, 4. For shift 31, a fifth coefficient of `INT32_MIN` becomes 1 in the buffer and in the return register. A fixture with halfword ratios `514/257` and `512/1024` yields `[4000,-2002,249,-501,255]`. A separate signed low-word multiplication case yields `[0,-715827882,0,715827882,0]`.

Publication requires gate byte 5, fourth argument 0 and selector 1–16. It stores indices 0 through 4 at the four E2630 bank offsets. Each extraction passed 16,394 original call windows in each profile, including 4,099 bank publications. The observed runs checked division arguments, store order and 126 ordinary instruction starts. Eight starts belong to the two excluded range diagnostics. All runs checked the returned word, full bank pages, source and stack guards, SP and preserved registers. The 412-byte indexed extent includes an inline selector table and a literal tail starting at `0x6398c450`.

The same [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) DECOMPILED row occurs at `3f861ca7`, `72a561c6` and `dc9b25c8`. This record advances it to SPEC_READY for valid disjoint records, both preliminary checks passing and shifts 0–31. Inputs and runtime gate values were staged.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in halfword_rescaler; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `halfword_rescaler.py` | `e71a0872a69e21d16a751832bb4fcf00a1a73d7256bd642a73844692e14be564` |

## halfword_rescaler.py

```python
"""Verify the halfword-ratio shading rescaler at its two photographic call sites."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ENTRY, END = 0x6398c2cc, 0x6398c450
PARENT = 0x6398c468
SITES = {0x6398c51a: 0, 0x6398c53e: 3}
DIVIDER = 0x635d9da0
GATE, BANK = 0x6433bc8f, 0x6435cc38
STACK, SRC, CTX = 0x12000000, 0x12002000, 0x12004000
SP = STACK + 2048
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]
MASK = 0xffffffff
BANK_OFFSETS = dict.fromkeys(range(1, 17), 0xb74)
BANK_OFFSETS.update({1: 0x738, 3: 0xfb0, 4: 0xfb0, 10: 0xfb0,
                     11: 0xfb0, 16: 0x2fc})
RATIOS = ((7, 3, 5, 11), (0, 9, 5, 13), (7, 23, 0, 17),
          (0, 11, 0, 13), (3, 0, 11, 0), (1, 1, 1, 1),
          (257, 521, 263, 1031), (65535, 32768, 32769, 65535))
COEFFICIENTS = ((1000003,-37,90001,-81,-17829),
                (-1000003,37,-90001,81,17829))
DIRECTED = (
    (0x6398c51a, 1, 0, 5, (3,2,3,2),
     (1<<30,1<<30,-(1<<30),-(1<<30)-1,0)),
    (0x6398c51a, 16, 31, 5, (1,1,1,1), (3,-9,4,0,-(1<<31))),
    (0x6398c51a, 2, 0, 5, (257,514,1024,512), (1000,-1001,999,-1003,255)),
)


def signed_word(value):
    return ((value + (1 << 31)) & MASK) - (1 << 31)


def trunc(value, divisor):
    magnitude = abs(value) // abs(divisor)
    return -magnitude if (value < 0) != (divisor < 0) else magnitude


def expected(initial, ratios, shift):
    hd, h, vd, v = ratios
    words = list(initial)
    stores = []
    if hd and vd:
        for index, factor, denominator in ((1,h,hd),(3,v,vd),(0,h*h,hd*hd),(2,v*v,vd*vd)):
            words[index] = trunc(signed_word(initial[index]*factor), denominator)
            stores.append((index,words[index]))
    divisor = signed_word(1 << shift)
    for index in (3,2,1,0,4):
        words[index] = trunc(words[index], divisor)
        stores.append((index,words[index]))
    return words, stores


def fixtures():
    for call, selector, shift, ratios, gate in product(SITES, range(1,17), range(32), RATIOS, (0,5)):
        yield call, selector, shift, gate, ratios, COEFFICIENTS[(selector+shift)%2]
    yield from DIRECTED
    for selector, gate in ((0,5),(17,5),(65537,5),(MASK,5),(1,4),(1,6),(1,255)):
        yield 0x6398c51a, selector, 1, gate, (1,1,1,1), COEFFICIENTS[0]


def replay(image, observe):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A9)
    word = lambda addr: unpack_from("<I",image,addr-BASE)[0]
    table = 0x6398c2ec + word(0x6398c454)
    gate_slot, bank_slot = (table + word(addr) for addr in (0x6398c460,0x6398c464))
    assert word(gate_slot)+31 == GATE and word(bank_slot) == BANK
    assert word(END) == 0x402010
    code = [(ENTRY, END),(DIVIDER,0x635da034)]+[(s-8,s+4) for s in SITES]
    pages = {p:5 for lo,hi in code for p in range(lo & -4096, ((hi-1)&-4096)+1,4096)}
    bank_pages = sorted({(BANK+off)&-4096 for off in BANK_OFFSETS.values()})
    pages.update({gate_slot & -4096:1, bank_slot & -4096:1,GATE & -4096:1})
    pages.update(dict.fromkeys(bank_pages,3))
    for page, permission in pages.items():
        vm.mem_map(page,4096,permission)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(SRC,4096,1)
    vm.mem_map(STACK,4096,3)
    saved_stack = bytes([0x96])*4096
    fill = bytes([0xa5])*4096
    reached, events, writes = set(), [], []
    def visit(cpu, pc, width, _):
        assert any(lo <= pc and pc+width <= hi for lo,hi in code)
        if ENTRY <= pc < END:
            reached.add(pc)
        if pc == ENTRY:
            events.append(tuple(cpu.reg_read(reg) for reg in REG[:4]))
        if pc == DIVIDER:
            events.append(cpu.reg_read(REG[1]))
    def store(cpu,kind,addr,size,value,_):
        if not SP-256 <= addr <= SP-size:
            writes.append((addr,size,value & MASK))
    if observe:
        vm.hook_add(u.UC_HOOK_CODE,visit)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    counts, digest, width_examples = Counter(), sha256(), []
    for case in fixtures():
        call, selector, shift, gate, ratios, initial = case
        lane = SITES[call]
        words, order = expected(initial, ratios, shift)
        off = BANK_OFFSETS.get(selector) if lane==0 and gate==5 else None
        source = bytearray([0x43])*4096
        pack_into("<I",source,0,selector)
        source[8],source[10] = 25, 7
        source[0xdd:0xe1] = bytes((82,9,13,11))
        pack_into("<4H",source,0x48,*ratios)
        vm.mem_write(SRC,bytes(source))
        vm.mem_write(GATE,bytes([gate]))
        expected_pages = {page:bytearray(fill) for page in bank_pages}
        for page in bank_pages:
            vm.mem_write(page,fill)
        payload = pack("<5i",*words)
        if off is not None:
            addr = BANK+off
            expected_pages[addr & -4096][addr%4096:addr%4096+20] = payload
        vm.mem_write(STACK,saved_stack)
        vm.mem_write(SP,pack("<5i",*initial))
        saved = (CTX,SRC,0x66000006,CTX+0x40,shift,0x99000009,0xaa00000a,0xbb00000b)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        for reg, value in zip(REG[4:12],saved,strict=True):
            vm.reg_write(reg,value)
        events.clear()
        writes.clear()
        vm.emu_start((call-8)|1,call+4,count=5000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==call+4 and vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(reg) for reg in REG[4:12])==saved
        assert vm.reg_read(REG[0])==words[4]&MASK and vm.mem_read(SRC,4096)==source
        assert vm.mem_read(STACK,2048-256)==saved_stack[:2048-256]
        assert vm.mem_read(SP,2048)==payload+saved_stack[2068:]
        for page,data in expected_pages.items():
            assert vm.mem_read(page,4096)==data
        if observe:
            hd, _, vd, _ = ratios
            divisors = [hd,vd,hd,hd,vd,vd] if hd and vd else []
            assert events == [(SP,SRC,shift,lane)]+divisors+[1 << shift]*5
            stores = [(SP+4*i,4,val&MASK) for i,val in order]
            if off is not None:
                stores.extend((BANK+off+4*i,4,val&MASK) for i,val in enumerate(words))
            assert writes==stores
        digest.update(pack("<IIBB4H5i",call,selector,gate,shift,*ratios,*words))
        counts["cases"] += 1
        counts["publications"] += off is not None
        if case in DIRECTED:
            width_examples.append(words)
    assert width_examples==[[0,-715827882,0,715827882,0],[0,0,0,0,1],[4000,-2002,249,-501,255]]
    if observe:
        cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
        instructions = {i.address for lo, hi in ((ENTRY,0x6398c3d4),(0x6398c3e4,END))
                        for i in cs.disasm(image[lo-BASE:hi-BASE],lo)}
        excluded = {0x6398c2ec,0x6398c2ee,0x6398c2f0,0x6398c300,0x6398c302,
                    0x6398c304,0x6398c306,0x6398c30a}
        assert reached==instructions-excluded, sorted(map(hex,(instructions-excluded)^reached))
    return dict(counts,body_digest=digest.hexdigest(),width_examples=width_examples), len(reached)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    assert u.__version__=="2.1.4"
    index = Path(sys.argv[2]).resolve()
    logical = verify_index(index)
    with sqlite3.connect(index.as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("SELECT size FROM function WHERE va=?", (ENTRY,)).fetchall()==[(412,)]
        assert db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? AND kind='bl' ORDER BY site_va",
                          (ENTRY,)).fetchall()==[(s,PARENT) for s in SITES]
    traced, starts = replay(image,True)
    clean, no_hooks = replay(image,False)
    assert traced==clean and not no_hooks
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,unicorn=u.__version__,reached=starts,
                          traced=traced,hook_free=clean), indent=2))
```
