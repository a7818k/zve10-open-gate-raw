# E2660 — Eight-lane color coefficient blends and their two correction sources

[E2658](2658-avcam-color-coordinate-selectors-three-and-four-and-color-correction-handoff.md) traced two photographic color callers through their coordinate publication and into the color correction dispatcher at `0x63d8fec6`. Its two paths used the same eight correction values because all three selected factory vectors contained zeros. This replay follows both original caller paths continuously with distinct calibration vectors. The conditional path starts at `0x63d8ed84` and the direct path at `0x63d8edd6`. On scene 1 they select records 1 and 5, respectively. Scene 5 selects the packaged zero record 30. The stock calculator receives the selection, packed history coordinates, a 16-byte destination, the image root and a stacked context at the original call at `0x63ad232e`. The replay checks its returned cross factor in `r0`, all eight output halfwords, and the return to `0x63ad2332` inside the dispatcher's second child.

### Correction sources

The stock vector builder calls the reader at `0x63ad548a` with its local destination in `r0` and the image root in `r1`. When the byte at root `+0xec` equals 1, the reader takes the sample from root slot `+8`. It loads signed bytes at sample `+0x1a…+0x1d`, then unsigned bytes at `+0x1e…+0x21`, and returns the sample pointer in `r0`. Other flag values select the adjustment record through the stock global pointer. The signed bytes then come from `+0x34…+0x37`, the unsigned bytes from `+0x30…+0x33`, and `r0` retains the destination pointer. Both paths write eight halfwords in lane order and return at `0x63ad548e` with the stack pointer and saved registers restored. The fixtures distinguish flags 0, 1, 2 and 255 and exercise byte values at both signed and unsigned boundaries.

### Coefficient calculation

Each selected runtime record supplies an eight-lane base and two signed delta vectors. Let `A` be the corrected base, `B = A + first delta`, and `C = A + second delta`. The corrected vectors fit signed halfwords in this contract. The terminal controls include corrected lanes of −32768 and 32767. All three mix stages use integer products followed by an arithmetic shift right by eight. The final stage reloads the two intermediate vectors as signed halfwords.

1. For the staged thresholds, the nominal weight `a` uses `y` clamped to 8000–22000. Through 16000 it is `floor(256 × (y − 8000) / 8000)`. Above 16000 the firmware divides the unsigned low word of `256 × (y − reference)` by the unsigned low word of `peak − reference`, then takes the quotient's low halfword. The subtraction reference at tuning `+0x402` and the upper clamp at `+0x404` are separate halfwords, both set to 22000 here. The peak is 16000. The nominal weight is 256 at 16000, zero at 16001–21976, **one at 21977–21999**, and zero from 22000 upward. At 21977 the stock divide receives `0xffffe900 / 0xffffe890`. The first blend is `L = floor(((256 − a) × A + a × B) / 256)`.
2. The regional weights are ordered `(wA, wC, wB)`. The staged curve selects A through 10000, moves from A to C by 14000, holds C through 18000, then moves from C to B by 20000. The increasing weight on each ramp is the floored Q8 fraction. The enabled region override selects C. The second blend is `R = floor((wA × A + wC × C + wB × B) / 256)`.
3. The stock cross helper derives `t` from the horizontal distance to a piecewise reference curve at `y`. The verifier independently models its three slopes, rounding, direction and distance limits. For each of the eight lanes the calculator stores `floor(((256 − t) × L + t × R) / 256)` and returns `t`. Collapsing the three floors into one division changes 378 measured lane results per extraction.

At coordinates (20800, 12345) the muted configuration produces nominal weight 139, regional weights (106, 150, 0), cross factor 14 and the signed output (−26, 24, −41, 46, 42, 117, 66, 122). The packaged zero-vector control at the same coordinates yields (−3, 5, −7, 11, 0, 17, 19, 23). In the signed-halfword boundary fixture with configuration flag 2, the step from 21976 to 21977 changes lanes 1, 2, 4 and 7. Lane 1 drops from 32767 to 32766. The native intermediate and final stores distinguish both the unsigned division and the rounding of signed products.

### Coverage and grade ownership

Each extraction ran 828 cases in each of three profiles. One observes instructions and writes. The other two run without hooks, once continuously and once with stops at native checkpoints to verify arguments, stores, return registers and stack restoration. The 820 distinct-vector cases and eight zero-vector controls include both original caller paths. The 200 terminal cases exercise every ordinate from 21976 through 22000, through both callers and with all four correction flags. The earlier 628-case replay missed the interval where the upper quotient is one. The independent review and the new fixtures reproduce that interval on both stock extractions. Their image hashes and output receipts match byte for byte.

The calculator at `0x63ad1f10` has 618 indexed bytes and 606 native instruction bytes in `[0x63ad1f10, 0x63ad216e)`. The verifier observed 218 of 224 native instruction starts. The three omitted pairs normalize equal or reversed tuning intervals. The measurement uses the staged ordered thresholds, valid disjoint records and in-range corrected vectors. The reader's 212-byte index row starts at `0x63ad3a9a`, two bytes into its 122-byte native body at `[0x63ad3a98, 0x63ad3b12)`. Both branches together exercised all 45 native instructions. Each segment had a 160,000-instruction cap. The longest observed run took 37,333 instructions. The preceding fixed row at `0x63ad3a08` has its own native return at `0x63ad3a8e`. The reader's other two indexed incoming calls were checked statically.

At `3f861ca7`, `72a561c6`, `b815f002` and `fc1ee6f8`, the calculator has one [E7032](7032-avcam-linked-scale-engine-v3-decompiled-batch-2.md) DECOMPILED booking introduced by `af2d85ed`. The correction reader has no previous exact booking under either entry or Thumb alias. The two SPEC_READY transitions apply to these two keys. E2658's credit belongs to the coordinate strategy. The vector builder and cross helper already have separate grades. Calibration and sample contents are supplied fixtures. Runtime calibration acquisition, the enclosing dispatcher's return and physical color response remain open.

## Reproduction

Save `coordinate_dispatch.py` from [E2658](2658-avcam-color-coordinate-selectors-three-and-four-and-color-correction-handoff.md) in the same directory. Save `color_strategy.py` from [E2657](2657-avcam-photographic-color-coordinate-strategies-through-limiter-and-publication.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_coefficient_vectors; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_coefficient_vectors.py` | `0dbee994bfd860ec78c0a367769545e6805cca3ef1d20b8c172f66fa5bbb55ef` |

## color_coefficient_vectors.py

```python
"""Verify the ordinary stock color coefficient calculator."""
import argparse
from collections import Counter
from dataclasses import asdict, dataclass, replace
from hashlib import sha256
import sys
from itertools import product, takewhile
import json
from pathlib import Path
import sqlite3

import capstone
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from index_identity import IMAGE_SHA256, verify_index
from struct import pack, pack_into, unpack

import coordinate_dispatch as prev
import unicorn as u
from unicorn import arm_const as arm

KEY, STOP = 0x63AD1F10, 0x63AD2332
SEED_NATIVE, SEED_STOP = 0x63AD3A98, 0x63AD548E
VECTOR_ADDRESS = prev.CC_TUNING+0x900
STACK_ARGUMENT = prev.PARENT+0x58


@dataclass(frozen=True)
class Calibration:
    name: str
    base: tuple[int, ...]
    b_delta: tuple[int, ...]
    c_delta: tuple[int, ...]
    adjustment: tuple[int, ...]
    sample_bytes: tuple[int, ...] | None = None


CALIBRATIONS = (
    Calibration("muted", (-41, 28, -24, 13, 61, 93, 25, 117),
                (35, -13, -19, 47, -38, 19, 43, -30),
                (13, -37, 31, -22, 38, -57, 14, -34),
                (-3, 5, -7, 11, 0, 17, 19, 23)),
    Calibration("warm", (8, -49, 37, -31, 98, 31, 72, 131),
                (-47, 21, -54, 46, 26, -15, 23, -42),
                (17, -33, -29, 22, -46, 28, -19, 10),
                (-11, 3, 8, -16, 11, 9, 0, 17)),
)


BOUNDARY_CALIBRATION = Calibration(
    "endpoint-lanes", (-32640, 32640, -24, 13, 61, 93, 25, 117),
    (65, -127, -19, 47, -38, 19, 43, -30),
    (13, -37, 31, -22, 38, -57, 14, -34),
    (-128, 127, -1, 0, 0, 127, 128, 255),
    (-128, 127, 0, -1, 255, 128, 127, 0),
)


def stage(calibration, case, scene, selector, seed_flag, override):
    data, overlay = prev.stage(case)
    data[prev.FLAGS+0x28-prev.START] = scene
    data[prev.FLAGS+0xEC-prev.START] = int(seed_flag)
    data[prev.HIST+0x2D8-prev.START] = int(override)
    overlay[prev.PARAM+6] = bytes([0x80 if override else 0])
    if seed_flag == 1 or calibration is BOUNDARY_CALIBRATION:
        pack_into("<4b4B", data, prev.SAMPLES+0x1A-prev.START,
                  *seed_values(calibration, True))
    if selector < 30:
        overlay[VECTOR_ADDRESS+48*selector] = pack(
            "<24h", *calibration.base, *calibration.b_delta, *calibration.c_delta)
    return data, overlay


def setup(image, case, data, overlay, gain_pages):
    replay = prev.Replay(image, False, gain_pages | {
        VECTOR_ADDRESS & ~4095, (prev.CC_TUNING+0x190) & ~4095,
    })
    vm = replay.vm
    vm.mem_write(prev.START, bytes(data))
    stack = bytearray([case.decoy_fill ^ 0xFF])*4096
    outer = (0x4930A586, 0x4930A597, 0x4930A5A8, 0x14901001)
    pack_into("<4I",stack,0x800,*outer)
    vm.mem_write(prev.STACK,bytes(stack))
    for address, blob in overlay.items():
        assert all((p & ~4095) not in prev.CODE_PAGES
                   for p in (address, address+len(blob)-1))
        vm.mem_write(address, blob)
    saved = [0x8230A500+i for i in range(13)]
    saved[4:7] = prev.ROOT, prev.PARENT, prev.DESC
    for reg, value in zip(prev.R,saved,strict=True):
        vm.reg_write(reg,value)
    vm.reg_write(prev.LR,0x8AB6EB19)
    vm.reg_write(prev.SP_REG,prev.SP)
    vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
    return vm, stack


def seed_values(calibration, sample):
    if not sample:
        return calibration.adjustment
    if calibration.sample_bytes is not None:
        return calibration.sample_bytes
    return (-calibration.adjustment[0], -calibration.adjustment[1], -42, 27,
            129, 199, 31, 241)


def reference_x(y):
    if y <= 16384:
        return 16384+((16384-y)*293+128)//256
    if y <= 20520:
        return 16384-((y-16384)*174+128)//256
    return 13568-((y-20520)*102+128)//256


def cross_factor(x, y):
    center = reference_x(y)
    if x <= center:
        extent, distance = 2000, center-x
    else:
        extent = 1500
        distance = x-center if 10000 <= y <= 20000 else 100
    return 256*(min(extent,max(100,distance))-100)//(extent-100)


def nominal_factor(y):
    y = min(22000,max(8000,y))
    if y <= 16000:
        return (y-8000)*256//8000
    # The upper arm supplies two negative integers to an unsigned divider.
    return (((y-22000)*256) & prev.MASK) // ((16000-22000) & prev.MASK)


def coordinates_weights(y, override):
    if override or 14000 < y <= 18000:
        return (0,256,0)
    if y <= 10000:
        return (256,0,0)
    if y <= 14000:
        c = (y-10000)*256//4000
        return (256-c,c,0)
    if y <= 20000:
        b = (y-18000)*256//2000
        return (0,256-b,b)
    return (0,0,256)


def q8_numerators(vectors, weights):
    return tuple(sum(value*weight for value,weight in zip(lane,weights,strict=True))
                 for lane in zip(*vectors,strict=True))


def q8(numerators):
    return tuple(value//256 for value in numerators)


def model(calibration, xy, scene, sample, override):
    x,y = xy
    seed = seed_values(calibration,sample)
    if scene == 5:
        vectors = (seed,)*3
    else:
        a = tuple(s+d for s,d in zip(seed,calibration.base,strict=True))
        b = tuple(v+d for v,d in zip(a,calibration.b_delta,strict=True))
        c = tuple(v+d for v,d in zip(a,calibration.c_delta,strict=True))
        vectors = (a,b,c)
    nominal = nominal_factor(y)
    weights = coordinates_weights(y,override)
    cross = cross_factor(x,y)
    a,b,c = vectors
    longitudinal = q8_numerators((a,b),(256-nominal,nominal))
    regional = q8_numerators((a,c,b),weights)
    mixed = q8_numerators((q8(longitudinal),q8(regional)),(256-cross,cross))
    return dict(seed=seed, vectors=vectors, factors=(nominal,*weights,cross),
                longitudinal=longitudinal, regional=regional, mixed=mixed,
                output=q8(mixed))


def expected_records(case, scene, exp):
    # Reuse E2658's independent pre-CC oracle with its reference coordinates.
    # The bridge and selector depend on separate staged records.
    prior = prev.predict(replace(case, cc_coordinates=(20800,12345)))
    writes = list(takewhile(lambda w: w[0] != prev.CC_OUT,prior["writes"]))
    conditional = case.source == "conditional"
    if scene == 5:
        header = (26,30,255,255,case.lut_mode,255,0,int(conditional),2,0,
                  5 if conditional else 1)
        first_return = 1 if conditional else 255
    else:
        header = (1,1,255,255,case.lut_mode,0,0,1,0,0,5) if conditional else (
                  4,5,255,255,case.lut_mode,2,0,1,0,0,1)
        first_return = 1
    for offset in (0,1,2,3,4,5,6,8,9,10,7):
        writes.append((prev.CC_OUT+offset,1,header[offset]))
        if offset == 9:
            writes.append((prev.CC_OUT+0x6C,1,0))
    if not conditional and scene == 1:
        writes.extend(((prev.CC_STATE+0x24,1,5),(prev.CC_STATE+0x25,1,255)))
    pub = prev.CC_PUBLICATION
    writes.extend((pub+0x374+i,1,header[i]) for i in range(6))
    writes.extend(((pub+0x37B,1,header[6]),(pub+0x37A,1,header[8]),
                   (prev.CC_STATE+0x26,1,0)))
    a,w0,w1,w2,t = exp["factors"]
    writes.extend(((prev.CC_OUT+0x46,2,a),(pub+0x388,2,a)))
    for base in (prev.CC_OUT+0x48,pub+0x382):
        writes.extend((base+2*i,2,w) for i,w in enumerate((w0,w1,w2)))
    writes.extend(((prev.CC_OUT+0x4E,2,t),(pub+0x38A,2,t),
                   (pub+0x38C,2,case.cc_coordinates[1])))
    return prior, writes, first_return


def raw_words(values):
    return pack("<"+"h"*len(values), *values)


def numeric_values(vm, address, count):
    return unpack("<"+"h"*count,vm.mem_read(address,2*count))


def run(image, case, calibration, scene, seed_flag, override, gain_pages, profile):
    sample = seed_flag == 1
    selector = 30 if scene == 5 else (1 if case.source == "conditional" else 5)
    exp = model(calibration,case.cc_coordinates,scene,sample,override)
    prior,writes,first_return = expected_records(case,scene,exp)
    data,overlay = stage(calibration,case,scene,selector,seed_flag,override)
    vm,stack = setup(image,case,data,overlay,gain_pages)
    cc_sp = prev.SP+(16 if case.source == "conditional" else 0)
    entry_sp = cc_sp-16-0x128
    output = entry_sp+0xE4
    local_sp = entry_sp-0x88
    seed_sp = local_sp-40
    begin = prev.CALLERS[case.source][0]

    def regs(lo,hi):
        return tuple(vm.reg_read(r) for r in prev.R[lo:hi])

    def sp():
        return vm.reg_read(prev.SP_REG)

    def lr():
        return vm.reg_read(prev.LR)

    seed_return = prev.SAMPLES if sample else seed_sp
    seed_stores = []
    packed_stores = []
    memory = []
    events = []
    starts = set()
    seed_starts = set()
    insns = 0
    saved = {}

    def first_stage():
        assert regs(0,1)==(first_return,) and sp()==cc_sp-16

    def calculator_entry():
        assert regs(0,4)==(selector,prev.pair(case.cc_coordinates),output,prev.ROOT)
        assert sp()==entry_sp and lr()==STOP|1
        assert prev.word_at(vm.mem_read(sp(),4),0)==STACK_ARGUMENT
        saved["calculator"] = regs(4,12)

    def seed_entry():
        assert regs(0,2)==(seed_sp,prev.ROOT) and sp()==seed_sp and lr()==SEED_STOP|1
        saved["seed"] = regs(4,12)

    def seed_result():
        assert sp()==seed_sp and regs(4,12)==saved["seed"]
        assert regs(0,1)==(seed_return,)
        result = bytes(vm.mem_read(seed_sp,16))
        assert result==raw_words(exp["seed"])
        return dict(r0=hex(regs(0,1)[0]), sp=hex(sp()), stop=hex(SEED_STOP),
                    little_endian=result.hex())

    def vectors_ready():
        assert sp()==local_sp
        assert bytes(vm.mem_read(sp()+0x10,48))==raw_words(sum(exp["vectors"],()))

    def nominal_divide():
        y = min(22000,max(8000,case.cc_coordinates[1]))
        start,peak = (8000,16000) if y<=16000 else (22000,16000)
        assert regs(0,2)==(((y-start)*256)&prev.MASK,(peak-start)&prev.MASK)

    def blends_ready():
        assert sp()==local_sp and regs(0,1)==(prev.pair(case.cc_coordinates),)
        assert numeric_values(vm,sp()+0x40,8)==q8(exp["regional"])
        assert numeric_values(vm,sp()+0x50,8)==q8(exp["longitudinal"])

    def result():
        assert sp()==entry_sp and regs(0,1)==(exp["factors"][-1],)
        raw = bytes(vm.mem_read(output,16))
        assert raw==raw_words(exp["output"])
        return dict(pc=hex(vm.reg_read(prev.PC)),r0=regs(0,1)[0],sp=hex(sp()),
                    destination=hex(output),little_endian=raw.hex(),
                    lanes=numeric_values(vm,output,8))

    observable = {prev.CC_FIRST_RETURN:first_stage, KEY:calculator_entry,
                  SEED_NATIVE:seed_entry,SEED_STOP:seed_result,
                  0x63AD1F36:vectors_ready,0x63AD1F76:nominal_divide,
                  0x63AD1CD4:blends_ready}
    witnesses = (prev.CALLERS[case.source][4],prev.CC_KEY,0x63D8FED4,
                 0x63AD2178,0x63AD232E,0x63AD1F32,0x63AD5474,
                 0x63AD548A,0x63AD216A)
    last_seed = None

    def on_code(_vm,pc,_size,_):
        nonlocal insns,last_seed
        insns += 1
        if KEY <= pc < 0x63AD216E:
            starts.add(pc)
        if SEED_NATIVE <= pc < 0x63AD3B12:
            seed_starts.add(pc)
        if pc in observable:
            value = observable[pc]()
            if pc==SEED_STOP:
                last_seed = value
        if pc in observable or pc in witnesses:
            events.append(pc)
        assert pc != 0x63AD6A94, "Unexpected diagnostic branch"

    def on_write(_vm,_kind,address,size,value,_):
        pc = vm.reg_read(prev.PC)
        item = (address,size,value % (1<<(size*8)))
        if pc==0x63AD2150 or KEY <= pc < 0x63AD216E and output <= address < output+16:
            packed_stores.append((pc,*item))
        if SEED_NATIVE <= pc < 0x63AD3B12 and seed_sp <= address < seed_sp+16:
            seed_stores.append(item)
        if prev.SP-0x740 <= address < address+size <= cc_sp:
            return
        assert prev.START <= address < address+size <= prev.START+prev.DATA_SIZE, (
            hex(pc),hex(address),size)
        if not prev.GRID+2 <= address < address+size <= prev.GRID+0x18E:
            memory.append(item)

    def advance(start,end):
        try:
            vm.emu_start(start|1,end,count=prev.MAX_INSNS)
        except u.UcError as error:
            raise RuntimeError(f"{case}: PC={vm.reg_read(prev.PC):#x}, SP={sp():#x}, "
                               f"LR={lr():#x}, r0-r3={regs(0,4)}: {error}") from error
        assert vm.reg_read(prev.PC)==end, (case,hex(vm.reg_read(prev.PC)),hex(end))

    if profile=="observed":
        vm.hook_add(u.UC_HOOK_CODE,on_code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,on_write)
    elif profile=="checkpoints":
        for end,check in observable.items():
            advance(begin,end)
            value = check()
            if end==SEED_STOP:
                last_seed = value
            begin = end
    advance(begin,STOP)
    actual = result()
    if profile!="continuous":
        assert regs(4,12)==saved["calculator"]
    assert last_seed is None or last_seed["little_endian"]==raw_words(exp["seed"]).hex()
    assert vm.mem_read(prev.STACK,0xC0)==stack[:0xC0]
    assert vm.mem_read(cc_sp,0x1000-(cc_sp-prev.STACK))==stack[cc_sp-prev.STACK:]
    assert all(vm.mem_read(addr,len(blob))==blob for addr,blob in overlay.items())
    output_ram = bytes(vm.mem_read(prev.START,prev.DATA_SIZE))
    lo,hi = prev.GRID+2-prev.START,prev.GRID+0x18E-prev.START
    rank = [unpack("<HBB",output_ram[i:i+4]) for i in range(lo,hi,4)]
    assert len({(row,col) for _,row,col in rank})==99
    assert all(row<9 and col<11 and n==prior["residuals"][row*11+col]
               for n,row,col in rank)
    assert [n for n,_,_ in rank]==sorted(prior["residuals"],reverse=True)
    data[lo:hi] = output_ram[lo:hi]
    for addr,size,value in writes:
        data[addr-prev.START:addr-prev.START+size] = value.to_bytes(size,"little")
    assert output_ram==data, [(hex(prev.START+i),v,data[i]) for i,v in enumerate(output_ram)
                              if v!=data[i]][:24]
    if profile=="observed":
        expected_events = [prev.CALLERS[case.source][4],prev.CC_KEY,prev.CC_FIRST_RETURN,
                           0x63D8FED4,0x63AD2178,0x63AD232E,KEY,0x63AD1F32,0x63AD5474,
                           0x63AD548A,SEED_NATIVE,SEED_STOP,0x63AD1F36,0x63AD1F76,
                           0x63AD1CD4,0x63AD216A]
        assert events==expected_events, list(map(hex,events))
        assert memory==writes, [(a,b) for a,b in zip(memory,writes) if a!=b][:12]
        assert packed_stores==[(0x63AD2150,output+2*i,2,value & 65535)
                               for i,value in enumerate(exp["output"])]
        assert seed_stores==[(seed_sp+2*i,2,value & 65535)
                             for i,value in enumerate(exp["seed"])]
    actual.update(factors=tuple(prev.word_at(output_ram,prev.CC_OUT+o-prev.START,2)
                                for o in (0x46,0x48,0x4A,0x4C,0x4E)),
                  record_sha256=sha256(output_ram).hexdigest(),
                  first_return=first_return,selector=selector)
    return actual,last_seed,starts,seed_starts,insns


def identity(image,index):
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical = verify_index(index)
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def decode(start,end):
        return list(md.disasm(image[start-prev.BASE:end-prev.BASE],start))

    assert prev.image_word(image,0x645A6D1C)==prev.CC_TUNING
    assert prev.image_word(image,0x645A7124)==prev.CC_ADJUST
    for table in (VECTOR_ADDRESS+0x30,VECTOR_ADDRESS+5*0x30,prev.CC_FACTORY_VECTOR):
        assert image[table-prev.BASE:table-prev.BASE+0x30]==bytes(0x30)
    assert prev.BASE <= prev.CC_FACTORY_VECTOR < 0x64046000
    assert 0x64046000 <= VECTOR_ADDRESS < 0x644C6000
    assert [prev.image_word(image,a) for a in (0x64560A6C,0x64560A7C)]==[
        0x63D8EDB5,0x63D8ED63]
    assert [(i.mnemonic,i.op_str) for i in decode(0x635D9B32,0x635D9B38)]==[
        ("cmp","r0, r1"),("bls.w","#0x635d9d64")]
    assert [(i.mnemonic,i.op_str) for i in decode(0x63AD2150,0x63AD2152)]==[
        ("strh","r2, [r1, r3]")]
    rows = {}
    native = {}
    bindings = (
        (KEY,KEY,0x63AD216E,618,
         "b518b59d1a726cca3f7f731376ce02ffbc1671a5588f3ede1d00260a253041c6",
         "8155c136413bef180acf024914878c99482c178c9e0e1b0d59ff4ee3e9afb8ad",
         ((0x63AD232E,0x63AD217A),)),
        (0x63AD3A9A,SEED_NATIVE,0x63AD3B12,212,
         "752acf589ef2eaea5dd4c0844246c69ff45d342b93a5ccfcd31f5a91113c6bd3",
         "7d3dbf23b4a2a328b1c788fb1e42609158192ccf80424a18ed6f93bb448ad69a",
         ((0x63AD2A24,0x63AD217A),(0x63AD3C60,0x63AD3C2C),(0x63AD548A,0x63AD5474))),
    )
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        for key,start,end,extent,index_hash,body_hash,edges in bindings:
            assert db.execute("select va,size,region,origins from function where va in (?,?)",
                              (key,start)).fetchall()==[(key,extent,"code","prologue")]
            found = db.execute("select site_va,caller_va from call_edge "
                               "where callee_va=? and kind='bl' order by site_va",
                               (start,)).fetchall()
            assert tuple(found)==edges
            for site,_ in edges:
                op,=decode(site,site+4)
                assert op.mnemonic=="bl" and op.op_str==f"#{start:#x}"
            assert sha256(image[key-prev.BASE:key-prev.BASE+extent]).hexdigest()==index_hash
            assert sha256(image[start-prev.BASE:end-prev.BASE]).hexdigest()==body_hash
            ops = decode(start,end)
            assert ops[-1].address+ops[-1].size==end
            assert [i.address for i in ops if i.mnemonic.startswith("pop") and "pc" in i.op_str]==[
                0x63AD216A if key==KEY else 0x63AD3B10]
            native[key] = {i.address for i in ops}
            rows[hex(key)] = dict(index_size=extent,indexed_sha256=index_hash,
                                  native_entry=hex(start),native_end=hex(end),
                                  native_sha256=body_hash,
                                  incoming_bl=[(hex(a),hex(b)) for a,b in edges])
        for _,_,_,_,site in prev.CALLERS.values():
            op,=decode(site,site+4)
            assert op.mnemonic in ("bl","b.w") and op.op_str=="#0x63d8fec6"
        for site,target in ((0x63D8FED4,0x63AD2178),(0x63AD1F32,0x63AD5474),
                            (0x63AD212E,0x63AD1CD4),(0x63AD3AAC,0x63D8F2B2)):
            op,=decode(site,site+4)
            assert op.mnemonic=="bl" and op.op_str==f"#{target:#x}"
    return logical,rows,native


def fixtures():
    ys = (7900,8000,9000,10000,10001,12345,14000,14001,16000,16001,16384,
          16543,18000,18001,18765,20000,20001,20520,21001,22000,22001)
    offsets = (-2101,-1007,-112,0,113,819,1601)
    for i,(y,delta,source,calibration) in enumerate(
            product(ys,offsets,prev.CALLERS,CALIBRATIONS)):
        case=replace(prev.Case(), source=source,cc_coordinates=(reference_x(y)+delta,y),
                     cc_adjustment=calibration.adjustment,low=3+(i//4)%2,
                     decoy_fill=(0xA6,0x59)[i//8%2])
        yield case,calibration,1,bool((i+i//4)//2%2),False
    for source,calibration,fill,(scene,sample,override,xy) in product(
            prev.CALLERS,CALIBRATIONS,(0x59,0xA6),
            ((5,False,False,(20800,12345)),(1,False,True,(20800,12345)),
             (1,True,True,(20800,18765)),(1,True,False,(20800,12345)),
             (1,False,False,(20800,12345)))):
        yield (replace(prev.Case(),source=source,cc_coordinates=xy,
                       cc_adjustment=calibration.adjustment,decoy_fill=fill),
               calibration,scene,sample,override)


    for source, seed_flag, y in product(prev.CALLERS, (0, 1, 2, 255), range(21976, 22001)):
        case = replace(prev.Case(), source=source, cc_coordinates=(20800, y),
                       cc_adjustment=BOUNDARY_CALIBRATION.adjustment)
        yield case, BOUNDARY_CALIBRATION, 1, seed_flag, False


def canonical(receipt):
    return json.dumps(receipt,indent=2,sort_keys=True).encode("ascii")+b"\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image",type=Path)
    parser.add_argument("corrected_index",type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions must be enabled")
    image = args.image.read_bytes()
    logical,rows,native = identity(image,args.corrected_index)
    gain_slot = 0x6394022A+4+prev.image_word(image,0x6394027C)+prev.image_word(image,0x63940280)
    gain_table = prev.image_word(image,gain_slot)
    assert prev.BASE <= gain_table < prev.BASE+len(image)
    gain_pages = {gain_slot & ~4095,gain_table & ~4095}
    totals = Counter()
    coverage = {key:set() for key in native}
    max_observed = 0
    results = []
    controls = []
    checkpoints = []
    for case,calibration,scene,seed_flag,override in fixtures():
        sample = seed_flag == 1
        a = (image,case,calibration,scene,seed_flag,override,gain_pages)
        observed,seed,pcs,seed_pcs,insns = run(*a,"observed")
        control,_,_,_,_ = run(*a,"continuous")
        checkpoint,seed_again,_,_,_ = run(*a,"checkpoints")
        assert observed==control==checkpoint and seed==seed_again
        max_observed = max(max_observed,insns)
        coverage[KEY].update(pcs)
        coverage[0x63AD3A9A].update(seed_pcs)
        exp = model(calibration,case.cc_coordinates,scene,sample,override)
        if scene==1:
            assert len(set(exp["vectors"]))==3
            totals["distinct_vectors"]+=1
        if override:
            totals["region_override"]+=1
        totals["sample_seed" if sample else "configuration_seed"]+=1
        y = case.cc_coordinates[1]
        totals[f"cross_{observed['r0']}_cases"]+=1
        if y>16000:
            factor = int(21977 <= y <= 21999)
            assert observed["factors"][0] == factor
            totals[f"upper_unsigned_{factor}"] += 1
        if calibration is BOUNDARY_CALIBRATION:
            assert exp["vectors"][0][:2] == (-32768, 32767)
            assert exp["factors"][-1] == 0
            assert (tuple(observed["lanes"]) != exp["vectors"][0]) == bool(factor)
        for stage_name in ("longitudinal","regional","mixed"):
            for n in exp[stage_name]:
                if n%256:
                    sign = "negative" if n<0 else "positive"
                    totals[f"{stage_name}_{sign}_fractional_lanes"]+=1
                if n%256==128:
                    sign = "negative" if n<0 else "positive"
                    totals[f"{stage_name}_{sign}_tie_lanes"]+=1
        for i in range(8):
            t = exp["factors"][-1]
            fused = ((256-t)*exp["longitudinal"][i] + t*exp["regional"][i])//65536
            if fused != exp["output"][i]:
                totals["fused_blend_would_differ"] += 1
            if all(exp[name][i] % 256 == 0 for name in ("longitudinal","regional","mixed")):
                totals["exact_integer_lane_paths"]+=1
        inputs = dict(caller=case.source,coordinate=case.cc_coordinates,scene=scene,
                      calibration=calibration.name,sample_adjustment=sample,override=override,
                      strategy=case.low,guard_fill=case.decoy_fill)
        if calibration is BOUNDARY_CALIBRATION:
            inputs["seed_flag"] = seed_flag
        results.append(dict(input=inputs,calculator=observed,seed=seed))
        controls.append(dict(input=inputs,calculator=control))
        checkpoints.append(dict(input=inputs,calculator=checkpoint,seed=seed_again))
    assert len(results)==828 and totals["distinct_vectors"]==820
    assert totals["upper_unsigned_1"] == 184
    for name in ("longitudinal","regional","mixed"):
        for sign in ("positive","negative"):
            assert totals[f"{name}_{sign}_fractional_lanes"]>0
    assert totals["fused_blend_would_differ"]>0
    assert {0,256} <= {r["calculator"]["r0"] for r in results}
    assert coverage[0x63AD3A9A]==native[0x63AD3A9A]
    for key,pcs in coverage.items():
        assert pcs <= native[key]
        rows[hex(key)].update(executed=len(pcs),native_instructions=len(native[key]),
                             executed_addresses=sorted(map(hex,pcs)),
                             unexecuted_addresses=sorted(map(hex,native[key]-pcs)))
    receipt = dict(
        image_sha256=IMAGE_SHA256, index_sha256=logical, rows=rows,
        limits=prev.CC_LIMITS, cases_per_profile=len(results), observations=results,
        profile_sha256={
            "observed":sha256(canonical(results)).hexdigest(),
            "continuous_hook_free":sha256(canonical(controls)).hexdigest(),
            "checkpoint_hook_free":sha256(canonical(checkpoints)).hexdigest(),
        },
        totals=totals, maximum_observed_instructions=max_observed,
        instruction_cap_per_segment=prev.MAX_INSNS,
        calibration_profiles=[asdict(item) for item in (*CALIBRATIONS, BOUNDARY_CALIBRATION)],
        unicorn=u.__version__, capstone=capstone.__version__,
    )
    sys.stdout.buffer.write(canonical(receipt))


if __name__=="__main__":
    main()
```
