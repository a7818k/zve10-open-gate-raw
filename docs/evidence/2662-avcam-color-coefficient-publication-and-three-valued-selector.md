# E2662 — Eight color coefficient outputs, Q16 history and the three-valued selector

The coefficient consumer begins at `0x63ad2178`. Both code paths from [E2660](2660-avcam-color-coefficient-vectors-q8-blends-and-sample-corrections.md) execute the original calculator BL at `0x63ad232e`, continue from `0x63ad2332`, and return from the consumer to `0x63d8fed8`. The latter address is inside the enclosing CC dispatcher. The dispatcher has a further child call at `0x63d8fedc`. E2662 establishes the consumer return for the tested paths. A complete dispatcher return and the other consumer modes remain open.

## Coefficient handoff and publication

With the staged coordinate (20800, 12345), scene 1 and distinct calibration rows, the model predicts the following signed halfwords. Both original paths return 242, the complement of the calculator's cross weight 14. They also store the three halfword summary weights (116, 8, 131).

| Caller | Eight calculator results at the handoff | Eight published halfwords at output +0x36 |
| --- | --- | --- |
| Conditional tail at `0x63d8edb0` | −28, −37, 15, −24, 120, 32, 82, 126 | −61, −4, −18, 9, 183, 49, 125, 192 |
| Direct BL at `0x63d8edec` | −26, 24, −41, 46, 42, 117, 66, 122 | −59, 57, −74, 79, 64, 178, 101, 186 |

The direct caller also writes eight signed Q16 history words. On this fixture their values equal the calculator lanes multiplied by 65,536. The conditional caller skips those stores. The three summary fields combine the nominal, regional and cross weights. With nominal weight N, regional weights A, C and B, and cross weight t, their numerators are (256−N)(256−t)+At, Ct, and N(256−t)+Bt. Each unsigned result is divided by 256 and rounded down.

Twelve cases per extraction and profile run continuously from the original argument windows with staged input records. Another 81 reach the same verified eight-lane handoff and then stage mode, history or calibration fields. These suffixes exercise signed Q6 gain in modes 1 and 2, additive preset rows in modes 4 and 5, history limiting around fractional Q16 centers, a second two-axis transform, and output clipping. The first four lanes clip to [−256,255] and the last four to [0,255]. The verifier independently checks the ordered history, output and summary stores and all eight final halfwords. Each case runs traced, hook-free and hook-free with checkpoints. A global memory-read observer perturbed the earlier prefix in the original experiment. The published verifier uses instruction and write observers together with separate hook-free controls.

## Three-valued selector

One 96-byte fixed row at `0x63ad43b8` owns the native instruction span [`0x63ad43b4`, `0x63ad440e`). Both indexed BLs call the four-byte preamble before the indexed PUSH. With valid populated records, the following ordered rules determine the returned word. History, flags and parameter fields below are unsigned bytes.

1. History scene at +0x14 equal to 25 returns 2.
2. With parameter +7 bit 0 clear, return 1 exactly when history mode at +3 equals 0.
3. With bit 0 set, mode 0 and flags category at +0x16 at most 1 return 1 immediately.
4. The remaining eligible cases have mode 1, or mode 0 with category 2 or 3. Other cases return 0. For an eligible case, return 1 if history +0x18 has bit 4 set with bits 5 and 6 clear, or if flags +0x30 equals 1 and parameter +7 bit 1 is set. Otherwise return 0.

The byte comparisons and masks partition every field value into the classes above. The first caller consumes the selector at `0x63ad2abc`; a zero result enables the secondary coefficient transform when its other gates admit it. A separate 28-case window begins at the original seven-byte builder's BL and stops immediately after it at `0x63ad58ee`. Each family visits all 39 local instruction starts. Supplemental windows at both original BLs cross the field classes, then sweep each of the six bytes through 0–255 with the other fields fixed. Each BL/profile combination covers 5,316 cases. The results are 3,129 zeros, 926 ones and 1,261 twos at each site. The windows check the returned class, preserved registers, SP, and the same result digest with and without observation. The builder's use of the result is documented in [E2120](2120-avcam-complete-seven-byte-color-coefficient-selection.md).

## Scope and accounting

The corrected index gives one 9R row to the selector. E2120 credited its enclosing builder. The selector's fixed key, native entry, both Thumb aliases and historical shard notes were checked at `a2927441`, `7af4ee35`, `3f861ca7` and `72a561c6`. The sole transition is UNMAPPED to SPEC_READY for the selector's return on valid records. The 3,106-byte coefficient-consumer row at `0x63ad217a` retains [E6012](6012-avcam-9r-s4-band-unmapped-sweep-and-upgrades.md) DECOMPILED. The parent runs visited 578 of 1,083 decoded starts outside the identified inline tables and padding. Mode 3 and several other local decisions remain open. The 190-byte scaler at `0x63ad3b6e` already has an explicit [E4002](4002-avcam-s1c-dmac-fill-mmio-and-leaf-contracts.md) booking in S1C. Its invocation and the E2660 calculator add no further credit. The stock code ran offline with constructed calibration and history. Live record production and effects on captured images remain open.

## Reproduction

Save `color_coefficient_vectors.py` from [E2660](2660-avcam-color-coefficient-vectors-q8-blends-and-sample-corrections.md) in the same directory. Save `coordinate_dispatch.py` from [E2658](2658-avcam-color-coordinate-selectors-three-and-four-and-color-correction-handoff.md) in the same directory. Save `color_strategy.py` from [E2657](2657-avcam-photographic-color-coordinate-strategies-through-limiter-and-publication.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_coefficient_publication; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_coefficient_publication.py` | `2e819ecf85588c241597f96a1b83cbe80d9ebb3ffc1aa1c1208b6c31b1fc8470` |

## color_coefficient_publication.py

```python
"""E2662: verify stock color coefficient consumption and native returns."""
import argparse
from collections import Counter
from dataclasses import dataclass, replace
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u

import coordinate_dispatch as p
import color_coefficient_vectors as prior
from index_identity import IMAGE_SHA256, verify_index

ENTRY, HANDOFF, RETURN = 0x63AD2178, 0x63AD2332, 0x63D8FED8
SELECT, SELECT_RETURN = 0x63AD43B4, 0x63AD2ABC
SCALE, SCALE_RETURN = 0x63AD3B6C, 0x63AD25CE
DIAG = p.START + 0x6E00
HIST_WORDS = tuple(x*65536 + d for x, d in zip(
    (-25, 27, -38, 42, 48, 119, 72, 131),
    (32768, -32768, 16001, -16001, -30101, 30101, 12345, -12345)))
Q6 = (-75, 43, 82, 105)
PRESETS = {4:(121, -91, 67, -33, -234, 93, -23, 440),
           5:(-293, 347, 29, -415, 177, -302, 81, -171)}
PARENT_END = 0x63AD2D90
FORBIDDEN = (0x63AD6A94, 0x63AD2D50, 0x63AD2E3C)
MODE_PC = {1: 0x63AD23BA, 2: 0x63AD242A, 4: 0x63AD25C2, 5: 0x63AD25C2,
           255: 0x63AD25E2}


@dataclass(frozen=True)
class Case:
    source: str
    xy: tuple
    mode: int = 255
    history: bool = False
    gates: int = 0
    history_mode: int = 0
    category: int = 0
    history_scene: int = 25
    encoding: int = 0
    force: int = 0
    additive_weight: int = 3
    q6: int = -73
    coarse: int = -3
    fine: int = 2
    strength: int = 0
    fill: int = 0x59

    @property
    def conditional(self):
        return self.source == "conditional"

    @property
    def staged(self):
        return self.strength != 0 or (self.mode, self.history, self.gates, self.history_mode,
                self.category, self.history_scene, self.encoding, self.force) != (
                    255, False, 0, 0, 0, 25, 0, 0)


def clip(x, lo, hi):
    return min(hi, max(lo, x))


def trunc(n, d):
    return (-1 if (n < 0) != (d < 0) else 1) * (abs(n)//abs(d))


def s16(n):
    return p.signed(n & 65535, 16)


def select_value(c):
    if c.history_scene == 25:
        return 2
    if not c.gates & 1:
        return int(c.history_mode == 0)
    if c.history_mode == 0 and c.category <= 1:
        return 1
    eligible = c.history_mode == 1 or (c.history_mode == 0 and c.category in (2, 3))
    encoded = bool(c.encoding & 0x10) and not c.encoding & 0x60 and c.encoding != 255
    forced = c.force == 1 and bool(c.gates & 2)
    return int(eligible and (encoded or forced))


def adjust_matrix(values):
    out = list(values)
    for i in (0, 2):
        a,b,u,v = (values[j] for j in (i,i+1,i+4,i+5))
        u_out = trunc(32256*u - 9*a*v + 16384, 32768)
        v_out = trunc(32512*v - 14*b*u + 16384, 32768)
        b_out = trunc(126*b*u - 2304*v, 128*u_out) if u_out else b
        a_out = trunc(127*a*v - 3584*u, 128*v_out) if v_out else a
        for j,value in zip((i,i+1,i+4,i+5), (a_out,b_out,u_out or u,v_out or v)):
            out[j] = s16(value)
    return out


def predict(c, coeffs):
    lanes = list(coeffs)
    q6 = [c.q6 or 64]*4 if c.mode == 1 else Q6
    if c.mode in (1, 2):
        for i,k in enumerate(q6,4):
            value = lanes[i]*k + 32
            lanes[i] = s16(trunc(value,64))
    additions = None
    if c.mode in (4, 5):
        weight = c.additive_weight if 1 <= c.additive_weight <= 7 else 8
        additions = tuple(n*weight//8 for n in PRESETS[c.mode])
        lanes = [s16(v+d) for v,d in zip(lanes,additions)]
    early = tuple(lanes)
    history = None
    if not c.conditional:
        q16 = [v*65536 for v in lanes]
        if c.history:
            widths = tuple((n<<16)//60 for n in (3,7))
            q16 = [clip(v,past-widths[i//4],past+widths[i//4])
                   for i,(v,past) in enumerate(zip(q16,HIST_WORDS))]
        history = tuple(q16)
        lanes = [s16((v+32768)//65536) for v in q16]
    stabilized = tuple(lanes)
    gain1 = 256+11*7+9*13
    gain2 = max(0,256-c.fine*17) if -3<=c.fine<=3 else 256
    gain3 = 2*71 if c.strength == 1 else 256
    scale = (gain1<<8)*256*gain2*gain3
    raw_scale = tuple((v*scale+(1<<39))>>40 for v in lanes[4:])
    for i,value in enumerate(raw_scale,4):
        lanes[i] = clip(value,0,255)
    for i in range(4):
        lanes[i] = s16(lanes[i] + c.coarse*11*(1 if i%2==0 else -1))
    shaped = tuple(lanes)
    selector = select_value(c)
    matrix = not c.conditional and c.history_mode==0 and selector==0
    if matrix:
        lanes = adjust_matrix(lanes)
    lanes = tuple(clip(v,0 if i>=4 else -256,255) for i,v in enumerate(lanes))
    return dict(early=early, history=history, stabilized=stabilized, raw_scale=raw_scale,
                shaped=shaped, selector=selector, matrix=matrix, lanes=lanes,
                additions=additions)


def stage(image, c):
    cal = prior.CALIBRATIONS[int(c.conditional)]
    original = replace(p.Case(), source=c.source, cc_coordinates=c.xy,
                       cc_adjustment=cal.adjustment,decoy_fill=c.fill)
    initial = prior.model(cal,c.xy,1,False,False)
    data,overlay = prior.stage(cal,original,1,1 if c.conditional else 5,False,False)
    for address,fmt,values in (
        (p.PARENT+0x60,"I",(DIAG,)),
        (p.CC_STATE+4,"8i",HIST_WORDS),
        (p.HIST+0x14,"B",(25,)),
        (p.FLAGS+0x29,"5B",(c.additive_weight,9,11,c.coarse&255,c.fine&255)),
        (p.FLAGS+0xB8,"B",(0,)),
        (p.FLAGS+0xC1,"B",(0,)),
    ):
        pack_into("<"+fmt,data,address-p.START,*values)
    for address,raw in (
        (p.PARAM+7,b"\0"),
        (p.PARAM+0x420,bytes((11,))),
        (p.PARAM+0x428,bytes((3,7))),
        (p.CC_TUNING+0x8C,bytes((13,17,0,0,71))),
        (p.CC_TUNING+0x481,b"\0"),
        (p.CC_TUNING+0x1010,pack("<hh",29,c.q6)),
        (p.CC_TUNING+0x1028,pack("<4h",*Q6)),
        (p.CC_TUNING+0x1040,pack("<8h",*PRESETS[4])),
        (p.CC_TUNING+0x1050,pack("<8h",*PRESETS[5])),
    ):
        overlay[address] = raw
    gain_slot = 0x6394022E+p.image_word(image,0x6394027C)+p.image_word(image,0x63940280)
    gain_table = p.image_word(image,gain_slot)
    pages = {gain_slot & ~4095,gain_table & ~4095,(p.CC_TUNING+0x1000)&~4095}
    vm,_ = prior.setup(image,original,data,overlay,pages)
    # The selector's numeric predicate occupies a neighboring RX page.
    page = 0x63AD0000
    vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(page,image[page-p.BASE:page-p.BASE+4096])
    vm.mem_write(p.FLAGS+0x44,b"\0")
    data[p.FLAGS+0x44-p.START] = 0
    return vm,initial,original,data,overlay


def stores_expected(c, initial, result):
    cross = initial["factors"][-1]
    nominal = initial["factors"][0]
    wa,wc,wb = initial["factors"][1:4]
    summary = (((256-nominal)*(256-cross)+wa*cross)//256,
               wc*cross//256,(nominal*(256-cross)+wb*cross)//256)
    history = [] if result["history"] is None else [
        (p.CC_STATE+4+4*i,4,val & p.MASK) for i,val in enumerate(result["history"])]
    diag = [(DIAG+0x7A,2,256)]
    output = [(p.CC_OUT+0x36+2*i,2,val & 65535) for i,val in enumerate(result["lanes"])]
    publication = [(p.CC_PUBLICATION+0x37C+2*i,2,val) for i,val in enumerate(summary)]
    return history+diag+output+publication


def replay(image, c, profile):
    vm,initial,original,data,overlay = stage(image,c)
    predicted = predict(c,initial["output"])
    expected = stores_expected(c,initial,predicted)
    frame_sp = p.SP + 16*c.conditional - 16 - 0x128
    output = frame_sp+0xE4
    begins = p.CALLERS[c.source][0]
    prefixes = []
    writes, history_reads, scaler_reads, scaler_stores = [], [], [], []
    scale_arguments = []
    path, owner, selector, scaler = set(),set(),set(),set()
    instr = 0
    after = False
    saved = {}
    read = lambda addr,n: bytes(vm.mem_read(addr,n))
    regs = lambda lo,hi: tuple(vm.reg_read(r) for r in p.R[lo:hi])
    sp = lambda: vm.reg_read(p.SP_REG)
    lr = lambda: vm.reg_read(p.LR)

    def lanes(address=output):
        return unpack("<8h",read(address,16))

    def capture_entry():
        assert regs(0,2)==(p.ROOT,p.PARENT+0x58)
        assert sp()==frame_sp+0x128 and lr()==RETURN|1
        saved["owner"] = regs(4,12)

    def handoff():
        assert sp()==frame_sp
        assert regs(0,1)==(initial["factors"][-1],)
        assert lanes()==initial["output"]
        assert regs(4,6)==(p.ROOT,p.PARENT+0x58)
        assert regs(6,7)==(1,) and regs(11,12)==(255,)

    def enter_scaler():
        assert regs(0,3)==(c.mode,frame_sp+0xD4,p.ROOT)
        assert lr()==SCALE_RETURN|1 and sp()==frame_sp
        saved["scaler"] = regs(4,12)

    def exit_scaler():
        assert regs(0,1)==(c.mode,) and sp()==frame_sp
        assert regs(4,12)==saved["scaler"]
        assert lanes(frame_sp+0xD4)==predicted["additions"]

    def enter_selector():
        assert regs(0,1)==(p.ROOT,) and lr()==SELECT_RETURN|1 and sp()==frame_sp
        saved["selector"] = regs(4,12)

    def exit_selector():
        assert regs(0,1)==(predicted["selector"],) and sp()==frame_sp, (c,regs(0,4),predicted["selector"])
        assert regs(4,12)==saved["selector"]

    checkpoints = {
        ENTRY:capture_entry, HANDOFF:handoff, SCALE:enter_scaler,
        SCALE_RETURN:exit_scaler, 0x63AD25E2:lambda: check_lanes("early"),
        0x63AD26CC:lambda: check_lanes("stabilized"),
        SELECT:enter_selector, SELECT_RETURN:exit_selector, 0x63AD2AB2:lambda: check_lanes("shaped"),
        0x63AD2C6A:lambda: check_lanes("lanes"),
    }

    def check_lanes(key):
        actual = lanes()
        assert actual==predicted[key], (c,key,actual,predicted[key])

    def on_code(_,pc,width,__):
        nonlocal instr,after
        instr += 1
        assert pc not in FORBIDDEN, (c,hex(pc),regs(0,4))
        if ENTRY<=pc<PARENT_END:
            owner.add(pc)
        if pc==HANDOFF:
            after = True
        if after:
            path.add(pc)
            assert any(a<=pc<pc+width<=b for a,b in (
                (ENTRY,PARENT_END),(0x63AD1EB4,0x63AD1F02),(0x63AD3B1C,0x63AD3B3C),
                (0x63AD3B44,0x63AD3B62),(SCALE,0x63AD3BA6),(SELECT,0x63AD440E),
                (0x63AD08C8,0x63AD0928),(0x63D8D77A,0x63D8D788),
                (0x63D8DCCE,0x63D8DCD6),(0x63D909B2,0x63D909C6),
                (0x63D8FA32,0x63D8FA46),(0x63D8FB8E,0x63D8FBB0),
                (0x635D9B28,0x635DA022),
            )), (c,hex(pc),regs(0,4))
        if SELECT<=pc<0x63AD440E:
            selector.add(pc)
        if SCALE<=pc<0x63AD3BA6:
            scaler.add(pc)
        if pc==0x63AD2634:
            history_reads.append((regs(4,5)[0],4))
        if pc==0x63AD3B94:
            scaler_reads.append((regs(5,6)[0],2))
        if pc in (0x63AD2812,0x63AD283A,0x63AD2862,0x63AD288E):
            scale_arguments.append(p.signed(regs(0,1)[0]))
        if pc in checkpoints and (pc!=HANDOFF or not c.staged):
            checkpoints[pc]()
        if pc in (p.CALLERS[c.source][4],0x63D8FED4,ENTRY,0x63AD232E,
                  0x63AD216A,HANDOFF,MODE_PC[c.mode],0x63AD2D8C):
            prefixes.append(pc)

    def on_mem(_,kind,addr,size,value,__):
        if not after:
            return
        pc = vm.reg_read(p.PC)
        item = (addr,size,value & ((1<<(8*size))-1))
        if pc==0x63AD3B9C:
            scaler_stores.append(item)
        if p.STACK+0xC0<=addr<addr+size<=frame_sp+0x128:
            return
        writes.append(item)

    def advance(start,end):
        try:
            vm.emu_start(start|1,end,count=p.MAX_INSNS)
        except u.UcError as error:
            raise RuntimeError(f"{c}: PC={vm.reg_read(p.PC):#x}, SP={sp():#x}, "
                               f"LR={lr():#x}, r0-r3={regs(0,4)}: {error}") from error
        assert vm.reg_read(p.PC)==end, (c,hex(vm.reg_read(p.PC)),hex(end))

    if profile=="traced":
        vm.hook_add(u.UC_HOOK_CODE,on_code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,on_mem)
    if c.staged or profile=="checkpoints":
        if profile=="checkpoints":
            advance(begins,ENTRY)
            capture_entry()
            begins = ENTRY
        advance(begins,HANDOFF)
        handoff()
        begins = HANDOFF
    if c.staged:
        for i, val in ((11,c.mode),(6,int(not c.history))):
            vm.reg_write(p.R[i],val)
        # Input records are placed before resuming the original branch.
        for addr,val in (
            (p.HIST+3,c.history_mode),(p.HIST+0x14,c.history_scene),(p.HIST+0x18,c.encoding),
            (p.FLAGS+0x16,c.category),(p.FLAGS+0x30,c.force),(p.FLAGS+0x44,c.strength),
            (p.PARAM+7,c.gates),
        ):
            vm.mem_write(addr,bytes((val,)))
            if p.START<=addr<p.STACK:
                data[addr-p.START] = val
            else:
                overlay[addr] = bytes((val,))
    if profile=="checkpoints":
        targets = ([SCALE,SCALE_RETURN] if predicted["additions"] is not None else [])
        targets += [0x63AD25E2,0x63AD26CC,0x63AD2AB2,SELECT,SELECT_RETURN,0x63AD2C6A]
        for pc in targets:
            advance(begins,pc)
            checkpoints[pc]()
            begins = pc
    advance(begins,RETURN)
    if profile!="bare":
        assert regs(4,12)==saved["owner"]
    assert sp()==frame_sp+0x128
    assert regs(0,1)==(256-initial["factors"][-1],)
    check_lanes("lanes")
    first, earlier_writes, _ = prior.expected_records(original,1,initial)
    final = read(p.START,p.DATA_SIZE)
    rank_lo,rank_hi = p.GRID+2-p.START,p.GRID+0x18E-p.START
    ranking = [unpack("<HBB",final[i:i+4]) for i in range(rank_lo,rank_hi,4)]
    assert {(row,col) for _,row,col in ranking}==set(product(range(9),range(11)))
    assert all(v==first["residuals"][row*11+col] for v,row,col in ranking)
    assert [v for v,_,_ in ranking]==sorted(first["residuals"],reverse=True)
    data[rank_lo:rank_hi] = final[rank_lo:rank_hi]
    for addr,size,value in earlier_writes+expected:
        data[addr-p.START:addr-p.START+size] = value.to_bytes(size,"little")
    assert bytes(data)==final, (c,[(hex(p.START+i),e,a) for i,(e,a) in enumerate(zip(data,final)) if a!=e][:20])
    assert all(read(addr,len(raw))==raw for addr,raw in overlay.items())
    if profile=="traced":
        assert writes==expected,(c,writes,expected)
        assert scale_arguments==[predicted["raw_scale"][i] for i in (1,0,3,2)]
        assert history_reads==([(p.CC_STATE+4+4*i,4) for i in range(8)] if c.history else [])
        assert scaler_reads==([(p.CC_TUNING+0x1000+16*c.mode+2*i,2) for i in range(8)]
                              if predicted["additions"] is not None else [])
        assert scaler_stores==([(frame_sp+0xD4+2*i,2,val & 65535)
                               for i,val in enumerate(predicted["additions"] or ())])
        assert prefixes==[p.CALLERS[c.source][4],0x63D8FED4,ENTRY,0x63AD232E,
                          0x63AD216A,HANDOFF,MODE_PC[c.mode],0x63AD2D8C], (c,prefixes)
    final_state = dict(r0=regs(0,1)[0], registers=regs(0,13),sp=sp(),lr=lr(),
                       stack_sha256=sha256(read(p.STACK,4096)).hexdigest(),
                       data_sha256=sha256(final).hexdigest())
    details = dict(first_coefficients=initial["output"],cross=initial["factors"][-1],
                   expected=predicted,stores=expected,return_state=final_state)
    return details,(instr,owner,selector,scaler,path)


def second_selector_caller(image, c, traced):
    """Run the original seven-byte builder's BL with an independently staged frame."""
    vm,*_ = stage(image,c)
    for addr,val in (
        (p.HIST+3,c.history_mode),(p.HIST+0x14,c.history_scene),(p.HIST+0x18,c.encoding),
        (p.FLAGS+0x16,c.category),(p.FLAGS+0x30,c.force),(p.PARAM+7,c.gates),
    ):
        vm.mem_write(addr,bytes((val,)))
    vm.reg_write(p.R[0],p.ROOT)
    saved = [vm.reg_read(reg) for reg in p.R[4:12]]
    data = bytes(vm.mem_read(p.START,p.DATA_SIZE))
    starts = set()

    def code(_,pc,width,__):
        assert (pc in (0x63AD58EA,0x63D8DCCE,0x63D8DCD0,0x63D8DCD4)
                or SELECT<=pc<pc+width<=0x63AD440E or 0x63AD08C8<=pc<pc+width<=0x63AD0928)
        if SELECT<=pc<0x63AD440E:
            starts.add(pc)

    def store(_,kind,addr,size,value,__):
        assert p.SP-64<=addr<addr+size<=p.SP

    if traced:
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    vm.emu_start(0x63AD58EB,0x63AD58EE,count=256)
    value = vm.reg_read(p.R[0])
    assert vm.reg_read(p.PC)==0x63AD58EE and vm.reg_read(p.SP_REG)==p.SP
    assert value==select_value(c)
    assert [vm.reg_read(reg) for reg in p.R[4:12]]==saved
    assert bytes(vm.mem_read(p.START,p.DATA_SIZE))==data
    return value,starts



def selector_inputs():
    # Scene, history mode, parameter gates, category, encoding, force flag.
    classes = product((24, 25, 26), (0, 1, 2), range(4), range(5),
                      (0, 16, 48, 80, 112, 144, 255), (0, 1, 2))
    yield from classes
    bases = (
        (24, 0, 1, 3, 0, 0),   # Scene 25 overrides the secondary transform.
        (24, 0, 1, 4, 16, 0),  # Only history mode 1 accepts this category.
        (24, 1, 1, 3, 0, 1),   # The two low parameter bits enable forced selection.
        (24, 0, 1, 2, 0, 0),   # Categories 0 and 1 return early.
        (24, 1, 1, 4, 0, 0),   # Bit 4 requires both bits 5 and 6 clear.
        (24, 1, 3, 3, 0, 0),   # Only force value 1 enables the override.
    )
    for field, base in enumerate(bases):
        for byte in range(256):
            yield base[:field] + (byte,) + base[field+1:]


def selector_profile(image, site, traced):
    base = Case("direct", (20800, 12345))
    vm, *_ = stage(image, base)
    slots = (p.HIST+0x14, p.HIST+3, p.PARAM+7, p.FLAGS+0x16, p.HIST+0x18, p.FLAGS+0x30)
    starts = set()
    counts = [0, 0, 0]
    digest = sha256()
    saved = [vm.reg_read(reg) for reg in p.R[4:12]]
    if traced:
        def code(_, pc, width, __):
            if SELECT <= pc < 0x63AD440E:
                starts.add(pc)
        def store(_, kind, addr, size, value, __):
            assert p.SP-64 <= addr < addr+size <= p.SP
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, store)
    for fields in selector_inputs():
        scene, mode, gates, category, encoding, force = fields
        case = replace(base, history_scene=scene, history_mode=mode, gates=gates,
                       category=category, encoding=encoding, force=force)
        for address, byte in zip(slots, fields):
            vm.mem_write(address, bytes((byte,)))
        vm.reg_write(p.R[0], p.ROOT)
        vm.emu_start(site | 1, site+4, count=256)
        value = vm.reg_read(p.R[0])
        assert vm.reg_read(p.PC) == site+4 and vm.reg_read(p.SP_REG) == p.SP
        assert [vm.reg_read(reg) for reg in p.R[4:12]] == saved
        assert value == select_value(case), (fields, site, value)
        counts[value] += 1
        digest.update(bytes((*fields, value)))
    return dict(counts=counts, digest=digest.hexdigest()), starts


def identity(image,index):
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical = verify_index(index)
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def blob(a,b):
        return image[a-p.BASE:b-p.BASE]
    rows = {}
    supported = {}
    bindings = (
        (ENTRY,ENTRY+2,3106,PARENT_END,((0x63D8FED4,0x63D8FEC6),)),
        (SCALE,SCALE+2,190,0x63AD3BA6,((0x63AD25CA,ENTRY+2),)),
        (SELECT,SELECT+4,96,0x63AD440E,((0x63AD2AB8,ENTRY+2),(0x63AD58EA,0x63AD58BC))),
        (0x63AD2E3C,0x63AD2E3E,1530,None,((0x63D8FEDC,0x63D8FEC6),)),
    )
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        for start,key,size,end,edges in bindings:
            assert db.execute("select va,size,region,origins from function where va between ? and ?",
                              (start,key)).fetchall()==[(key,size,"code","prologue")]
            found = db.execute("select site_va,caller_va from call_edge "
                               "where callee_va=? and kind='bl' order by site_va",(start,)).fetchall()
            assert tuple(found)==edges
            for site,_ in edges:
                op,=md.disasm(blob(site,site+4),site)
                assert (op.mnemonic,op.op_str)==("bl",f"#{start:#x}")
            rows[hex(key)] = dict(index_size=size,index_sha256=sha256(blob(key,key+size)).hexdigest(),
                                  native_entry=hex(start),
                                  incoming=[[hex(s),hex(a)] for s,a in edges])
            if end is None:
                continue
            spans = [(start,end)] if start!=ENTRY else [
                (start,0x63AD23B0),(0x63AD23BA,0x63AD2748),(0x63AD2760,0x63AD2772),
                (0x63AD277C,0x63AD29BA),(0x63AD29C4,end)]
            ops = [i for a,b in spans for i in md.disasm(blob(a,b),a)]
            assert sum(i.size for i in ops)==sum(b-a for a,b in spans)
            supported[start] = {i.address for i in ops}
            rows[hex(key)].update(native_end=hex(end),native_instruction_starts=len(ops),
                                  native_sha256=sha256(b"".join(i.bytes for i in ops)).hexdigest())
    assert tuple(0x63AD23B0+2*x for x in unpack("<5H",blob(0x63AD23B0,0x63AD23BA)))==(
        MODE_PC[1],MODE_PC[2],0x63AD24A6,MODE_PC[4],MODE_PC[5])
    return logical,rows,supported


def fixtures():
    for source,(xy,coarse,fine,strength) in product(p.CALLERS,(
            ((20800,12345),-3,2,0),((18311,9999),10,-2,0),((16000,16000),-21,0,1),
            ((13000,18765),24,3,0),((12713,20001),-33,-15,1),((11000,21987),5,1,1))):
        for fill in (0x59,0xA6):
            yield Case(source,xy,coarse=coarse,fine=fine,strength=strength,fill=fill)
    for source,mode in product(p.CALLERS,(1,2,4,5)):
        for weight in ((0,1,3,7,8,255) if mode in (4,5) else (0,1,3)):
            yield Case(source,(20800,12345),mode=mode,history=source=="direct",
                       additive_weight=weight,q6=(0,-73,91)[weight%3])
    for gate,mode,category,scene,encoding,force in (
            (0,0,0,0,0,0),(0,1,3,0,16,0),(0,2,3,0,16,0),(0,2,3,25,0,1),
            (1,0,1,0,0,0),(1,0,2,0,16,0),(1,0,3,0,0,0),
            (1,0,3,0,255,1),(3,0,2,0,255,1),(1,0,4,0,16,0),
            (1,1,1,0,16,0),(1,1,0,0,48,0),(1,2,0,0,16,0),
            (1,2,0,25,16,0)):
        for source in p.CALLERS:
            yield Case(source,(20800,12345),history_mode=mode,category=category,
                       gates=gate,history_scene=scene,encoding=encoding,force=force,
                       history=source=="direct")


    for mode,xy,coarse,fine,fix in (
            (255,(18311,9999),10,-2,False),(255,(13000,18765),24,3,True),
            (4,(20800,12345),-7,0,False),(5,(20800,12345),30,0,False),
            (5,(12713,20001),-15,-2,True)):
        yield Case("direct",xy,mode=mode,coarse=coarse,fine=fine,history=fix,
                   additive_weight=7,gates=1,category=3,history_scene=0)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image",type=Path)
    parser.add_argument("corrected_index",type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions must be enabled")
    image = args.image.read_bytes()
    logical,rows,supported = identity(image,args.corrected_index)
    results,counts = [],Counter()
    seen = {key:set() for key in supported}
    suffix = set()
    max_instr = 0
    for case in fixtures():
        result, (instr,owner,selector,scaler,path) = replay(image,case,"traced")
        for profile in ("bare","checkpoints"):
            control,_ = replay(image,case,profile)
            assert result==control,(case,profile)
        for key, starts in ((ENTRY,owner),(SELECT,selector),(SCALE,scaler)):
            assert starts<=supported[key]
            seen[key].update(starts)
        suffix.update(path)
        max_instr = max(max_instr,instr)
        counts["staged" if case.staged else "continuous"] += 1
        counts["selector:"+str(result["expected"]["selector"])] += 1
        counts["matrix"] += int(result["expected"]["matrix"])
        counts["history_clamp"] += int(case.history)
        counts["scaler"] += int(result["expected"]["additions"] is not None)
        results.append(dict(fixture=vars(case),**result))
    second_sites = set()
    second_results = []
    for case in fixtures():
        if case.source!="direct" or case.mode!=255:
            continue
        value,pcs = second_selector_caller(image,case,True)
        control,_ = second_selector_caller(image,case,False)
        assert value==control
        second_sites.update(pcs)
        second_results.append(dict(fixture=vars(case),r0=value))
    assert seen[SELECT]==second_sites==supported[SELECT]
    assert seen[SCALE]==supported[SCALE]
    assert {0x63AD2B42,0x63AD2B62}<=seen[ENTRY]
    scale_inputs = [n for row in results for n in row["expected"]["raw_scale"]]
    assert min(scale_inputs)<0 and max(scale_inputs)>255
    assert min(v for row in results for v in row["expected"]["shaped"][:4])<-256
    assert max(v for row in results for v in row["expected"]["shaped"][:4])>255
    receipt = dict(image_sha256=IMAGE_SHA256,index_sha256=logical,rows=rows,counts=counts,
                   profiles=("traced","bare","checkpoints"),max_instructions=max_instr,
                   covered={hex(k):[hex(a) for a in sorted(v)] for k,v in seen.items()},
                   suffix_starts=len(suffix),results=results,second_selector_bl=second_results)
    profiles = []
    for site in (0x63AD2AB8, 0x63AD58EA):
        observed, starts = selector_profile(image, site, True)
        bare, _ = selector_profile(image, site, False)
        assert observed == bare and starts == supported[SELECT]
        profiles.append(observed)
    assert profiles[0] == profiles[1]
    receipt["selector_field_classes_and_byte_sweeps"] = profiles[0]
    print(json.dumps(receipt,sort_keys=True,indent=2))


if __name__=="__main__":
    main()
```
