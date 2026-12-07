# E2666 — Calibration banks and weighted color coefficients in mode 3

On both stock photographic paths, the header producer selects mode 3 and the coefficient consumer returns to `0x63d8fed8` with eight published halfwords. Calibration and history records are populated before either caller executes. The conditional path enters at `0x63d8ed84` and the direct path at `0x63d8edd6`. The header producer stores the same mode in two records. The conditional path writes it at `0x63ad50a8` with vector selector 0, and the direct path writes it at `0x63ad4a9a` with vector selector 4. The comparisons with mode 9 are at `0x63ad4f0c` on the conditional route and `0x63ad48ea` on the direct route. Both run the [E2660](2660-avcam-color-coefficient-vectors-q8-blends-and-sample-corrections.md) calculator before taking the mode-3 arm of the consumer. [E2662](2662-avcam-color-coefficient-publication-and-three-valued-selector.md) supplies the original consumer and shared publication contract.

## Copy and calibration

With the history selector set to 3 and the staged eligibility fields satisfied, clearing the history halfword at +0x248 selects a 16-byte copy of the calculator result. Setting it to 1 selects the expanded vector builder. The latter path copies the second of its three vectors and calls `0x63ad3bb0` to read four signed calibration halfwords. The first flag byte selects the higher pair of banks when it equals 1. The second selector chooses the second bank of that pair when it is nonzero. The conditional caller exercised all four banks on the fresh-history route. The direct caller exercised the two rows with a zero second selector, including retained-history weighting.

| First flag | Second selector | Calibration offset | Four signed terms in read order |
| --- | --- | --- | --- |
| 0 | 0 | +0x1030 | −39, 22, 43, −17 |
| 0 | 1 | +0x1038 | 51, −30, −44, 26 |
| 1 | 0 | +0x1080 | 93, 71, 79, 41 |
| 1 | 1 | +0x1088 | 85, −77, −68, 52 |

Numbering lanes from zero and denoting the four terms by `a, b, d, e`, the consumer adds `a` to lane 4 and `d` to lane 1. It adds `trunc(b*w/256)` to lane 7 and `trunc(e*w/256)` to lane 3, with signed truncation toward zero and halfword narrowing after addition. The other four lanes retain the values from the expanded vector at this stage. At each of the four native load instructions, the code observer checks the effective address and the staged halfword. The write observer checks the eight ordered scratch stores. The replay compares the weight and the eight intermediate coefficients with the numerical model.

Fresh history uses weight 256. On the staged direct retained-history path, let `hi` and `lo` denote the unsigned halfwords at history offsets +0x2a2 and +0x2ea, and let `edge = (hi - 256 * parameter[0x422]) mod 65536`. If `hi <= lo` or `hi <= 0x6428`, the weight is 256. Otherwise the base weight is `floor(((0xa000-hi)*256+0x1dec)/0x3bd8)` up to and including `hi = 0xa000`, and zero above it. Let `start = max(lo, 0x4000)`. When `start >= edge` the weight is 256. For `start < edge`, let `span = edge - 0x4000`. The weight is the base plus `floor(((256-base)*(start-0x4000) + floor(span/2))/span)`. The verifier checks the native division operands and returned quotients.

At `hi = 0xa000` and parameter 16, the base is zero and the span is 20,480. Moving the low ordinate by 80 units adds one unit of weight. Cases immediately below, at and above three half-unit boundaries distinguish the rounding rule on both tested direct banks. Separately, with `hi = 0x8000` and the other inputs fixed, moving `lo` from `0x4000` to `0x7000` changes the weight from 137 to 256. Published lanes 3 and 7 change from (94, 191) to (93, 192). The other six published halfwords match. At weight 137, the staged terms −17 and +22 contribute −9 and +11 respectively. At low ordinate 0x5000 on this ramp, its second division rounds to 40 and the total weight is 177.

## Publication, coverage and grade

The direct route writes eight Q16 history values before publication. Both callers publish eight coefficients at output +0x36 and return the calculator's cross-weight complement. At the staged coordinate (20800, 12345) the direct calibration case publishes (−42, 96, −83, 87, 0, 197, 133, 201). The conditional calibration case publishes (−83, 51, −42, 15, 146, 38, 145, 195). Both return 242 and publish the Q8 summary (116, 8, 131).

Both stock extracts execute 81 mode-3 cases per observation profile, comprising 13 copy cases and 68 calibration cases. The program also reruns the 12 continuous E2662 cases. Two profiles run through the native consumer return continuously, one with instruction and write observers and one hook-free. A third checks original call and return states with hooks disabled. The longest observed mode-3 case used 38,497 of the 160,000 allowed instructions. Combined with E2662, the trace reaches 687 of the 1,083 decoded consumer instruction starts, including 109 starts unique to E2666. The replay verifies all 52 native instruction starts of the four-term table reader. A trial with the direct caller's second selector set reached a diagnostic outside the verified prefix. That path, live acquisition of calibration and history, and the dispatcher beyond the consumer return remain open.

The consumer at native `0x63ad2178` has the existing 3,106-byte [E6012](6012-avcam-9r-s4-band-unmapped-sweep-and-upgrades.md) DECOMPILED row at `0x63ad217a`. [E4002](4002-avcam-s1c-dmac-fill-mmio-and-leaf-contracts.md) explicitly covers reader `0x63ad3bb0` within the row at `0x63ad3b6e`. The historical S1C booking covers both the scaler and the table reader under that fixed key. The earlier tests exercised four reader selections. The alias and ledger audit at `ffed5d4a`, `72a561c6` and `3f861ca7` found the same booking. E2666 contributes zero grade transitions.

## Reproduction

Save `color_coefficient_publication.py` from [E2662](2662-avcam-color-coefficient-publication-and-three-valued-selector.md) in the same directory. Save `color_coefficient_vectors.py` from [E2660](2660-avcam-color-coefficient-vectors-q8-blends-and-sample-corrections.md) in the same directory. Save `coordinate_dispatch.py` from [E2658](2658-avcam-color-coordinate-selectors-three-and-four-and-color-correction-handoff.md) in the same directory. Save `color_strategy.py` from [E2657](2657-avcam-photographic-color-coordinate-strategies-through-limiter-and-publication.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_mode_three; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_mode_three.py` | `2e769f7ea4606a29bd123971e4bb3c1989056d1a52b323715823d45c10227174` |

## color_mode_three.py

```python
"""E2666: verify producer-selected mode 3 through the stock consumer return."""
import argparse
from collections import Counter
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u

import color_coefficient_publication as previous

p = previous.p
vectors = previous.prior
ENTRY, HANDOFF, RETURN = previous.ENTRY, previous.HANDOFF, previous.RETURN
HELPER, HELPER_RETURN = 0x63AD3BB0, 0x63AD2D2C
HELPER_END = 0x63AD3C22
BUILDER, BUILDER_RETURN = 0x63AD5474, 0x63AD2D14
PREDICATE, PREDICATE_RETURN = 0x63D95158, 0x63AD24D4
BANKS = {
    0x1030: (-39, 22, 43, -17),
    0x1038: (51, -30, -44, 26),
    0x1080: (93, 71, 79, 41),
    0x1088: (85, -77, -68, 52),
}
LOADS = {
    0x1030: (0x63AD3BF2, 0x63AD3BF6, 0x63AD3BFA, 0x63AD3BFE),
    0x1038: (0x63AD3C06, 0x63AD3C0A, 0x63AD3C0E, 0x63AD3C12),
    0x1080: (0x63AD3BC8, 0x63AD3BCC, 0x63AD3BD0, 0x63AD3BD4),
    0x1088: (0x63AD3BDC, 0x63AD3BE0, 0x63AD3BE4, 0x63AD3BE8),
}
HARD_STOPS = (RETURN, 0x63D8FEDC, *previous.FORBIDDEN)
SUFFIX = (
    (ENTRY, previous.PARENT_END), (0x63AD1EB4, 0x63AD1F02),
    (0x63D8D77A, 0x63D8D788), (0x63D8DCCE, 0x63D8DCD6),
    (0x63D909B2, 0x63D909C6), (0x63D8FA32, 0x63D8FA46),
    (0x63D8FB8E, 0x63D8FBB0), (0x635D9B28, 0x635DA022),
    (previous.SELECT, 0x63AD440E), (0x63AD08C8, 0x63AD0928),
    (PREDICATE, 0x63D9518A), (BUILDER, 0x63AD5506),
    (vectors.SEED_NATIVE, 0x63AD3B12), (HELPER, HELPER_END),
)


@dataclass(frozen=True)
class Case:
    source: str
    enable: bool
    alternate: int
    selector: int
    keep_history: bool
    high: int
    low: int
    separation: int = 16
    xy: tuple = (20800, 12345)
    fill: int = 0x59
    history_words: tuple = previous.HIST_WORDS

    @property
    def conditional(self):
        return self.source == "conditional"

    @property
    def row(self):
        base = 0x1080 if self.alternate == 1 else 0x1030
        return base + 8 * bool(self.selector)


def fixtures():
    for source, enable, bank, selector, fill in product(
            p.CALLERS, (False, True), (0, 1), (0, 1), (0x59, 0xA6)):
        if source == "direct" and selector:
            continue

        yield Case(source, enable, bank, selector, False, 0x8000, 0x5000, fill=fill)
    for high, low, separation in (
            (0x6427, 0x5000, 16), (0x6428, 0x5000, 16), (0x6429, 0x5000, 16),
            (0x8000, 0x3FFF, 16), (0x8000, 0x4000, 16), (0x8000, 0x4001, 16),
            (0x8000, 0x5000, 16), (0x8000, 0x6FFF, 16), (0x8000, 0x7000, 16),
            (0x8000, 0x7001, 16), (0x8000, 0x8000, 16),
            (0x9FFF, 0x5000, 16), (0xA000, 0x5000, 16), (0xA001, 0x5000, 16),
            (0xA001, 0x4000, 16), (0x8000, 0x5000, 0), (0x8000, 0x5000, 64)):
        for bank, fill in ((0, 0x59), (1, 0xA6)):
            yield Case("direct", True, bank, 0, True, high, low, separation,
                       (18311, 9999), fill)
    yield Case("direct", False, 0, 0, True, 0x8000, 0x5000)
    # Choose history centers whose Q16 windows straddle a half-integer.
    history = list(previous.HIST_WORDS)
    history[3] = 60*65536 + 31130
    history[7] = 125*65536 + 29491
    for low, fill in product((0x4000,0x7000),(0x59,0xA6)):
        yield Case("direct", True, 0, 0, True, 0x8000, low, xy=(18311,9999),
                   fill=fill, history_words=tuple(history))


    # At high = 0xa000 and separation = 16 the ramp spans 0x5000 units.
    # Eighty input units give one unit of weight. Center each triplet on a half tie.
    for lower, offset, bank in product((0, 127, 254), (39, 40, 41), (0, 1)):
        low = 0x4000 + 80 * lower + offset
        yield Case("direct", True, bank, 0, True, 0xa000, low, xy=(18311, 9999))


def stage(image, c):
    previous_case = previous.Case(c.source, c.xy, history=c.keep_history, fill=c.fill)
    vm, _, _, _, overlay = previous.stage(image, previous_case)
    for address, raw in (
            (p.FLAGS+0x17, bytes((5,))),
            (p.FLAGS+0x162, bytes((9,))),
            (p.FLAGS+0x166, bytes((0,))),
            (p.FLAGS+0x1E, bytes((1,))),
            (p.FLAGS+0x5A, bytes((0,))),
            (p.FLAGS+0x98, bytes((c.alternate,))),
            (p.FLAGS+0xCC, bytes((c.selector,))),
            (p.FLAGS+0xE4, pack("<I", 0)),
            (p.HIST+0x234, pack("<H", 0)),
            (p.HIST+0x248, pack("<H", c.enable)),
            (p.HIST+0x2A2, pack("<H", c.high)),
            (p.HIST+0x2EA, pack("<H", c.low)),
            (p.CC_STATE+4, pack("<8i", *c.history_words)),
            (p.CC_STATE+0x26, bytes((c.keep_history,)))):
        vm.mem_write(address, raw)
    calibration = vectors.CALIBRATIONS[int(c.conditional)]
    other = vectors.CALIBRATIONS[not c.conditional]
    for key, row in ((0, calibration if c.conditional else other),
                     (4, other if c.conditional else calibration)):
        overlay[vectors.VECTOR_ADDRESS+48*key] = pack(
            "<24h", *row.base, *row.b_delta, *row.c_delta)
    overlay[p.PARAM+0x422] = bytes((c.separation,))
    for offset, row in BANKS.items():
        overlay[p.CC_TUNING+offset] = pack("<4h", *row)
    for address, raw in overlay.items():
        assert all((addr & ~4095) not in p.CODE_PAGES
                   for addr in range(address, address+len(raw)))
        vm.mem_write(address, raw)
    return vm, previous_case, calibration, overlay


def predict(c, previous_case, cal):
    model = vectors.model(cal, c.xy, 1, False, False)
    coefficients = model["output"]
    expanded = tuple(tuple(previous.s16(a+s+d) for a, s, d in
                           zip(cal.base, cal.adjustment, delta))
                     for delta in ((0,)*8, cal.b_delta, cal.c_delta))
    sparse = None
    intermediate = None
    weight = None
    divisions = []
    early = list(coefficients)
    if c.enable:
        a, b, d, e = BANKS[c.row]
        sparse = (0, d, 0, e, a, 0, 0, b)
        early = list(expanded[1])
        early[1] = previous.s16(early[1]+d)
        early[4] = previous.s16(early[4]+a)
        intermediate = tuple(early)
        weight = 256
        if c.keep_history and c.high > max(c.low, 0x6428):
            low = max(c.low, 0x4000)
            end = (c.high - 256*c.separation) & 0xFFFF
            first_weight = 0
            if c.high <= 0xA000:
                num, den = (0xA000-c.high)*256+0x1DEC, 0x3BD8
                first_weight = num//den
                divisions.append((0x63AD251C, num, den, first_weight))
            if low < end:
                den = end-0x4000
                num = (256-first_weight)*(low-0x4000)+den//2
                t = num//den
                divisions.append((0x63AD2556, num, den, t))
                weight = first_weight+t
        for lane, delta in ((3, e), (7, b)):
            early[lane] = previous.s16(early[lane]+previous.trunc(delta*weight, 256))
    if c.keep_history:
        widths = (3*65536//60, 7*65536//60)
        history = tuple(previous.clip(v*65536,h-widths[i//4],h+widths[i//4])
                        for i,(v,h) in enumerate(zip(early,c.history_words)))
        stabilized = tuple((v+32768)//65536 for v in history)
        endpoint = previous.predict(replace(previous_case,history=False), stabilized)
        endpoint.update(early=tuple(early), history=history)
    else:
        endpoint = previous.predict(previous_case, early)
    return dict(model=model, expanded=expanded, sparse=sparse, intermediate=intermediate,
                weight=weight, early=tuple(early), divisions=divisions, endpoint=endpoint)


def replay(image, c, profile):
    vm, previous_case, cal, overlay = stage(image, c)
    expected = predict(c, previous_case, cal)
    model = expected["model"]
    endpoint = expected["endpoint"]
    expected_writes = previous.stores_expected(previous_case, model, endpoint)
    sp_entry = p.SP + 16*c.conditional - 16
    frame = sp_entry-0x128
    start = p.CALLERS[c.source][0]
    producer_store = 0x63AD50A8 if c.conditional else 0x63AD4A9A
    producer_arm = 0x63AD4EB4 if c.conditional else 0x63AD48E8
    selector = 0 if c.conditional else 4
    tracked, private_writes, helper_writes, loaded, divisions = [], [], [], [], []
    visited = set()
    states = {}
    saved = {}
    count = 0
    after_handoff = False

    def regs(lo, hi):
        return tuple(vm.reg_read(register) for register in p.R[lo:hi])

    def read(address, size):
        return bytes(vm.mem_read(address, size))

    def lanes(address=frame+0xE4):
        return unpack("<8h", read(address, 16))

    def word(address, size=1):
        return int.from_bytes(read(address, size), "little")

    def snapshot():
        return read(p.START,p.DATA_SIZE)

    def verify_entry():
        assert regs(0,2)==(p.ROOT,p.PARENT+0x58)
        assert vm.reg_read(p.LR)==RETURN|1 and vm.reg_read(p.SP_REG)==sp_entry
        assert read(p.CC_OUT+1, 3)==bytes((selector,3,255))
        assert word(p.CC_PUBLICATION+0x376)==3
        assert word(p.CC_OUT+0x6C)==int(not c.conditional)
        saved["owner"] = regs(4,12)

    def verify_handoff():
        assert vm.reg_read(p.SP_REG)==frame
        assert regs(0,1)==(model["factors"][-1],)
        assert regs(4,7)==(p.ROOT,p.PARENT+0x58,int(not c.keep_history))
        assert regs(10,12)==(p.PARAM,3)
        assert lanes()==model["output"]
        assert unpack("<5H",read(p.CC_OUT+0x46,10))==model["factors"]
        states["handoff"] = snapshot()

    def verify_builder():
        assert vm.reg_read(p.LR)==BUILDER_RETURN|1
        assert regs(0,3)==(frame+0x24,selector,p.ROOT)
        saved["builder"] = regs(4,12)

    def verify_builder_return():
        assert vm.reg_read(p.SP_REG)==frame and regs(4,12)==saved["builder"]
        for i, vector in enumerate(expected["expanded"]):
            assert lanes(frame+0x24+16*i)==vector

    def verify_helper():
        assert vm.reg_read(p.LR)==HELPER_RETURN|1
        assert regs(0,4)==(frame+0xB4,c.selector,p.ROOT,p.PARENT+0x58)
        saved["helper"] = regs(4,12)

    def verify_helper_return():
        assert vm.reg_read(p.SP_REG)==frame and regs(4,12)==saved["helper"]
        assert lanes(frame+0xB4)==expected["sparse"]
        assert regs(0,2)==(frame+0xB4,c.selector)

    def verify_weight():
        assert regs(7,8)==(expected["weight"],)
        assert lanes(frame+0xC4)==expected["intermediate"]

    def verify_at(address):
        if address==0x63AD25E2:
            assert lanes()==expected["early"], (lanes(), expected["early"])
        elif address==0x63AD26CC:
            assert lanes()==endpoint["stabilized"]
        else:
            assert lanes()==endpoint["lanes"]

    def verify_pop():
        assert vm.reg_read(p.SP_REG)==sp_entry-36
        assert unpack("<9I",read(sp_entry-36,36))==(*saved["owner"],RETURN|1)

    checks = {
        ENTRY:verify_entry, HANDOFF:verify_handoff,
        PREDICATE_RETURN:lambda: assert_value(regs(0,1)[0],c.enable),
        BUILDER:verify_builder, BUILDER_RETURN:verify_builder_return,
        HELPER:verify_helper, HELPER_RETURN:verify_helper_return, 0x63AD2566:verify_weight,
        **{pc:lambda pc=pc: verify_at(pc) for pc in (0x63AD25E2,0x63AD26CC,0x63AD2C6A)},
        0x63AD2D8C:verify_pop,
    }

    def observe_code(_, pc, width, __):
        nonlocal count, after_handoff
        count += 1
        assert pc not in (*previous.FORBIDDEN,0x63D8FEDC), hex(pc)
        after_handoff |= pc==HANDOFF
        if after_handoff:
            visited.add(pc)
            assert any(a<=pc<pc+width<=b for a,b in SUFFIX), hex(pc)
        if pc in checks and (after_handoff or pc==ENTRY):
            checks[pc]()
        relevant = (0x63AD4418,producer_arm,producer_store,ENTRY,HANDOFF,
                    0x63AD24A6,PREDICATE,PREDICATE_RETURN,0x63AD24DA,
                    BUILDER,BUILDER_RETURN,HELPER,HELPER_RETURN,0x63AD2566,
                    0x63AD25E2,0x63AD2D8C)
        if pc in relevant and (after_handoff or pc in (0x63AD4418,producer_arm,producer_store,ENTRY)):
            tracked.append(pc)
        if HELPER<=pc<HELPER_END:
            for offset, pcs in LOADS.items():
                if pc in pcs:
                    op = pcs.index(pc)*2
                    r3 = regs(3,4)[0]
                    addr = r3+{0x1030:0x30,0x1038:0x38,0x1080:0,0x1088:8}[offset]+op
                    loaded.append((addr,p.signed(word(addr,2),16)))
        if pc in (0x63AD251C,0x63AD2556):
            divisions.append((pc,*regs(0,2)))
        if pc in (0x63AD2520,0x63AD255A):
            divisions[-1] += regs(0,1)

    def observe_write(_, kind, addr, size, value, __):
        pc = vm.reg_read(p.PC)
        item = addr,size,value & ((1<<(8*size))-1)
        if addr == p.CC_OUT+2:
            assert pc==producer_store and item==(p.CC_OUT+2,1,3)
            states["producer_write"] = pc
        if not after_handoff:
            return
        if HELPER<=pc<HELPER_END:
            helper_writes.append(item)
        if not p.STACK+0xC0<=addr<addr+size<=sp_entry:
            private_writes.append(item)

    vm.ctl_exits_enabled(True)

    def advance(begin, end):
        vm.ctl_set_exits(sorted({end,*HARD_STOPS}))
        try:
            vm.emu_start(begin|1,end,count=p.MAX_INSNS)
        except u.UcError as error:
            raise RuntimeError(f"{profile} {begin:#x} to {end:#x}: PC={vm.reg_read(p.PC):#x}, SP={vm.reg_read(p.SP_REG):#x}, "
                               f"LR={vm.reg_read(p.LR):#x}, r0-r3={regs(0,4)}: {error}") from error
        assert vm.reg_read(p.PC)==end,(c,profile,hex(vm.reg_read(p.PC)),hex(end))

    if profile=="traced":
        vm.hook_add(u.UC_HOOK_CODE,observe_code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,observe_write)
    elif profile=="checkpoints":
        for pc in (ENTRY,HANDOFF,0x63AD25E2,0x63AD26CC,0x63AD2C6A,0x63AD2D8C):
            advance(start,pc)
            checks[pc]()
            start = pc
    advance(start,RETURN)

    assert regs(0,1)==(256-model["factors"][-1],)
    assert vm.reg_read(p.SP_REG)==sp_entry
    assert lanes()==endpoint["lanes"]
    assert word(p.CC_OUT+2)==word(p.CC_PUBLICATION+0x376)==3
    assert read(p.CC_OUT+0x36,16)==pack("<8h",*endpoint["lanes"])
    for address,size,value in expected_writes:
        assert word(address,size)==value
    for address, raw in overlay.items():
        assert read(address,len(raw))==raw
    for page in p.CODE_PAGES | {0x63AD0000}:
        assert read(page,4096)==image[page-p.BASE:page-p.BASE+4096]

    if profile!="bare":
        assert regs(4,12)==saved["owner"]
        post = bytearray(states["handoff"])
        for address,size,value in expected_writes:
            offset = address-p.START
            post[offset:offset+size] = value.to_bytes(size,"little")
        assert snapshot()==post
    if profile=="traced":
        assert states["producer_write"]==producer_store
        assert private_writes==expected_writes
        expected_route = [0x63AD4418,producer_arm,producer_store,ENTRY,HANDOFF,
                          0x63AD24A6,PREDICATE,PREDICATE_RETURN]
        expected_route += ([BUILDER,BUILDER_RETURN,HELPER,HELPER_RETURN,0x63AD2566]
                           if c.enable else [0x63AD24DA])
        assert tracked==expected_route+[0x63AD25E2,0x63AD2D8C], [hex(a) for a in tracked]
        assert divisions==expected["divisions"], (divisions,expected["divisions"])
        base = p.CC_TUNING+c.row
        assert loaded==([(base+2*i,value) for i,value in enumerate(BANKS[c.row])]
                        if c.enable else [])
        assert helper_writes==([(frame+0xB4+2*i,2,expected["sparse"][i]&0xFFFF)
                                for i in (4,7,1,3,5,6,0,2)] if c.enable else [])
    result = dict(expected=expected, stores=expected_writes, pc=RETURN,
                  registers=regs(0,13), sp=sp_entry, lr=vm.reg_read(p.LR),
                  stack_sha256=sha256(read(p.STACK,4096)).hexdigest(),
                  data_sha256=sha256(snapshot()).hexdigest())
    trace = dict(count=count, body_starts=sorted(visited), path=tracked,
                 helper_reads=loaded, helper_writes=helper_writes)
    return result,trace


def assert_value(actual, expected):
    assert actual==expected,(actual,expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image",type=Path)
    parser.add_argument("index",type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions must be enabled")
    image = args.image.read_bytes()
    logical, rows, supported = previous.identity(image,args.index)
    controls = []
    prior_starts = set()
    for c in previous.fixtures():
        if not c.staged:
            observed, (_, owner, *_) = previous.replay(image,c,"traced")
            for profile in ("bare","checkpoints"):
                assert observed==previous.replay(image,c,profile)[0]
            controls.append(dict(case=asdict(c),result=observed))
            prior_starts.update(owner)
    results, helper_pcs, owner_pcs, counts = [],set(),set(),Counter()
    for c in fixtures():
        try:
            observed, trace = replay(image,c,"traced")
            for profile in ("bare","checkpoints"):
                assert observed==replay(image,c,profile)[0],profile
        except (RuntimeError,AssertionError) as error:
            raise RuntimeError(f"Fixture: {c}") from error
        results.append(dict(case=asdict(c),result=observed,trace=trace))
        helper_pcs.update(a for a in trace["body_starts"] if HELPER<=a<HELPER_END)
        owner_pcs.update(a for a in trace["body_starts"] if ENTRY<=a<previous.PARENT_END)
        counts["helper" if c.enable else "copy"] += 1
        counts["native_weighting_input" if c.keep_history else "fresh"] += 1
        if c.enable:
            counts["table:"+hex(c.row)] += 1
    dis = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    decoded = {i.address for i in dis.disasm(image[HELPER-p.BASE:HELPER_END-p.BASE],HELPER)}
    assert helper_pcs==decoded
    assert owner_pcs<=supported[ENTRY]
    assert len(controls)==12
    assert any(r["result"]["expected"]["weight"] not in (None,0,256) for r in results)
    for fill in (0x59,0xA6):
        contrast = [r["result"]["expected"]["endpoint"]["lanes"] for r in results
                    if r["case"]["history_words"]!=previous.HIST_WORDS
                    and r["case"]["fill"]==fill]
        left,right = contrast
        assert [i for i,(a,b) in enumerate(zip(left,right)) if a!=b]==[3,7]
    print(json.dumps(dict(image_sha256=sha256(image).hexdigest(),
                          index_sha256=logical, prior_rows=rows, counts=counts,
                          max_instructions=max(r["trace"]["count"] for r in results),
                          helper_starts=sorted(helper_pcs), consumer_suffix_starts=sorted(owner_pcs),
                          prior_continuous_starts=sorted(prior_starts), previous_controls=controls,
                          results=results),sort_keys=True,indent=2))


if __name__=="__main__":
    main()
```
