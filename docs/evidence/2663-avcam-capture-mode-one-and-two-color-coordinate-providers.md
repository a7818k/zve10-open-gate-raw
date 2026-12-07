# E2663 — Mode 1 and 2 color coordinates through the original selector return

Both original photographic call windows enter the bridge at `0x63d972b4` and call its selector at `0x63d972ba`. Mode 1 reaches `0x63af8f7a`; mode 2 reaches `0x63af8ffc`. The two windows start at `0x63d8ed9e` and `0x63d8edde` and execute their original BLs. At the selector return to `0x63d972be`, the code has placed the raw coordinates at color +0x54, the limited pair at +0x58, and the final packed pair at +0x4c and destination +0x1d4. The bridge's later calls and its full return for these inputs remain open.

## Coordinate calculation

1. With the byte at `0x6441d448 + 0x6f` clear, the two modes select separate
   halfword pairs from `0x6442fb48`. With it set to one, each executes the
   original BL to `0x63acaf00` and takes the two halfwords the helper wrote to
   the selector's stack. Mode 1 passes r1 = 1 at `0x63af8f90`. Mode 2
   passes r1 = 2 at `0x63af9014`. The helper tests r1 for nonzero, so both
   select the same adaptive subtable for a given still/movie and equal/unequal
   input state. For the staged calibration, it evaluates each source axis as
   base plus the signed, truncated quotient of delta times the difference
   between two calibration halfwords, divided by 50. The low halfword of
   each sum is delivered to the selector.
2. The selector loads separate signed correction halfwords from the selected
   mode and bank. The two calls into `0x63d8e874` implement the reciprocal
   adjustment from [E2010](2010-avcam-signed-color-coefficient-and-paired-ratios.md). For a u16 coordinate x and an s16 correction k,
   let d = 65536 + k. The return is the smaller of 65535 and
   floor((65536x + floor(d / 2)) / d). Zero k takes an identity path.
3. The selector passes the packed scaled pair to `0x63aed118` at
   `0x63af908a`. With either transform gate clear it makes two scalar calls
   to `0x63aecef4` at `0x63aed15c` and `0x63aed16c` using the curves at
   history +0x88 and +0x90. With parameter bit 0 and profile bit 1 set, the
   recorded ordinary linear case reaches `0x63aeca2c` and takes the still
   bank at history +0x98 or movie bank at +0xb0. The alternate bank's packed
   wrapper calls the same scalar at `0x63d94c80` and `0x63d94c98`.
   [E2206](2206-avcam-complete-packed-interpolation-and-coefficient-selection.md) establishes the independent scalar contract and the further
   slope-only and hybrid branches of the alternate bank. This packet only
   supplies the linear alternate-bank configuration.
4. The scalar uses signed low-word products and the stock signed divider.
   The normal rounding path adds half the signed input span, truncated
   toward zero. The symmetric path instead subtracts that half when the
   numerator is zero or its sign differs from the span's. The scalar adds
   the signed quotient to the first output ordinate and saturates its
   signed word result to u16. Equal knots return zero immediately. The
   model computes the pair ahead of replay and passes it into the unchanged
   [E2661](2661-avcam-photographic-coordinate-selection-limiting-and-gain-publication.md) first-publication oracle to predict the limit, adjustment and
   ordered stores.

| Fixture | Source pair | After reciprocal correction | Raw transform | Selector publication |
| --- | ---: | ---: | ---: | ---: |
| Mode 1, direct still | (6001, 20003) | (5991, 20253) | (6456, 11380) | (6456, 11380) |
| Mode 2, direct still | (6003, 20005) | (5993, 20255) | (6458, 11377) | (6458, 11377) |
| Both modes, adaptive still, equal gate and delta −75 | (10791, 18626) | (10773, 18859) | (11748, 12931) | (1188, 2450) |
| Mode 2 with limiter and first-coordinate adjustment | (9769, 16679) | (9753, 16887) | (10619, 15125) | (772, 2184) |
| Mode 1, linear alternate still bank | (9769, 16679) | (9753, 16887) | (14197, 25495) | (14197, 25495) |

The mode-2 limiter and adjustment case reaches the limited pair
(773, 2177) before publication. With affine input 501, knots (500, 502)
and ordinates (6001, 6000), the ordinary bias gives 6001 and symmetric
rounding gives 6000. The fixtures also exercise zero shift, ±s16 correction
extremes, reversed and zero spans, unsigned scale saturation, affine output
clamps, endpoints and signed-word product wrap.

## Ownership and replay

E2010 already credits the 40-byte reciprocal adjustment at `0x63d8e874`. [E2166](2166-avcam-packed-color-coefficient-interpolation-and-rounding.md) and E2206 document the two 112-byte functions at `0x63aed118` and `0x63aecef4`, including their SPEC_READY upgrades. The original caller paths visited all 13, 41 and 39 native instruction starts respectively across the fixture set. E2661 retains DECOMPILED for selector `0x63af8d6c`. E2663 changes zero grades. The booking audit checked exact keys, tagged and pre-prologue aliases, handwritten notes and their history on the upstream and topic revisions.

The separate instruction audit of modes 13–21 found a common numerical worker, the 816-byte DECOMPILED row at `0x63af6e9c`. Modes 20 and 21 load different byte pairs from the parameter record (+0xc00/+0xc01 and +0xc02/+0xc03), shift each byte left by eight, and call that same worker. These edges establish its identity. The runtime corpus below exercises modes 1 and 2.

Each stock extraction ran 77 fixtures at two original windows with two guard fills, giving 308 cases in each of three profiles. The profiles use continuous code/write observation, continuous hook-free execution and hook-free checkpoints. They agree on the private data arena, stack digest and final registers. The verifier compares intermediate pairs, affine operands, final packed coordinates and ordered publication to an independent integer model. An initial trial staged the alternate gate in bit 0; the stock test uses bit 1. The published fixtures use bit 1. Calibration, history and request records are constructed inputs. Their live production and the resulting physical image remain open.

## Reproduction

Save `coordinate_gain_bridge.py` from [E2661](2661-avcam-photographic-coordinate-selection-limiting-and-gain-publication.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_mode_coordinates; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_mode_coordinates.py` | `ba716781be31d7ca29fe7845aea778c7d456ee0af619c74ab422c2725fdc9a77` |

## color_mode_coordinates.py

```python
"""Verify stock mode 1/2 coordinate production in two original photographic windows."""
import argparse
from collections import Counter
from dataclasses import asdict, dataclass
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack

from coordinate_gain_bridge import (
    BASE, CALLERS, CODE, DATA, DEST, FLAGS, HIST, PARAM, PROFILE, ROOT, DESC, RAM,
    STACK, SP, REG, PC, LR, SPR, LIMIT, MASK, Case, args, assert_abi,
    capstone, u, arm, Cs, CS_ARCH_ARM, CS_MODE_THUMB, clip, image_identity,
    model, pair, read_word, stage, trunc, word,
)

CONTROL, SOURCE, CORR = 0x6441D448, 0x64332BE8, 0x6442FB48
SOURCE_ENTRY = 0x63ACAF00
RESCALE, TRANSFORM, AFFINE = 0x63D8E874, 0x63AED118, 0x63AECEF4
SELECTOR, SELECTOR_CALL, STOP = 0x63AF8D6C, 0x63D972BA, 0x63D972BE
BODY = {RESCALE: (40,0x63D8E89C), TRANSFORM: (112,0x63AED17C),
        AFFINE: (112,0x63AECF5A)}
BRANCHES = {1:0x63AF8F7A,2:0x63AF8FFC}
EDGES = {
    0x63AF8F90:SOURCE_ENTRY, 0x63AF9014:SOURCE_ENTRY,
    **{site: RESCALE for site in (0x63AF8FA2,0x63AF8FB4,0x63AF8FD0,0x63AF8FEA,
                                 0x63AF9026,0x63AF9038,0x63AF9054,0x63AF906E,0x63AF907E)},
    0x63AF908A:TRANSFORM, 0x63AED15C:AFFINE, 0x63AED16C:AFFINE,
    0x63D94C80:AFFINE, 0x63D94C98:AFFINE, 0x63AF916A:0x63AF8BCC,
    SELECTOR_CALL:SELECTOR, 0x63AED146:0x63AECA2C, 0x63AECA3C:0x63AEC9D4,
    0x63AECA76:0x63D94C68, 0x63AECA12:0x63D94C68,
    0x63AECF2E:0x63D91508, 0x63AECF3E:0x635D9DA0,
}
RX = CODE | {0x63ACA000,0x63ACB000,0x63D3C000}
RO = DATA | {address & ~4095 for address in (CONTROL,SOURCE,CORR,0x645A2F0C,0x645A9FBC,0x645A7124)}
# Constant and record inputs for the verified linear routes. Packed order is
# input low/high followed by output first/second, separately for the two axes.
DEFAULT_LINES = ((700,26000,600,28601),(30031,911,500,32901))
ALT_LINES = ((19000,511,27500,900),(420,30900,39000,14000))

SAVE = ROOT,0xA5C53507,DESC,0xAB554177,0x9CC8D965,0x87F2E620,0x37A2BAE1,0x192291C4


@dataclass(frozen=True)
class Fixture:
    label: str
    mode: int = 1
    movie: int = 0
    source: int = 0
    equal: bool = False
    delta: int = 17
    coord: tuple = (6001,20003)
    shift: tuple = (107,-809)
    lines: tuple = DEFAULT_LINES
    alternate: tuple = ALT_LINES
    transform_gate: tuple = (0,0)
    symmetric: bool = False
    frames: int = 0
    correction: tuple = (0,0)


def fixtures():
    for mode,movie,source,equal,delta in product((1,2),(0,1),(0,1),(False,True),(-75,17)):
        if not source and (equal or delta != 17):
            continue
        yield Fixture(f"source-{mode}-{movie}-{source}-{int(equal)}-{delta:+d}",
                      mode,movie,source,equal,delta,frames=2 if not movie and delta < 0 else 0)
    for mode,movie,gate,symmetric in product((1,2),(0,1),product((0,1),repeat=2),(0,1)):
        yield Fixture(f"gate-{mode}-{movie}-{gate[0]}{gate[1]}-{symmetric}",mode,movie,
                      source=(mode+movie)%2,transform_gate=gate,symmetric=bool(symmetric))
    for label,coords,shifts,lines in (
        ("zero-shifts",(0,65535),(0,0),((0,65535,0,65535),(0,65535,0,65535))),
        ("scale-saturation-negative-limit",(65535,65535),(-32768,-32768),DEFAULT_LINES),
        ("scale-positive-limit",(65535,49152),(32767,32767),DEFAULT_LINES),
        ("scale-double",(1,3),(-32768,-32768),DEFAULT_LINES),
        ("descending-span",(18000,18000),(0,0),((19000,700,400,13700),(30000,800,40000,15000))),
        ("affine-zero-span",(32000,32000),(0,0),((23001,23001,300,800),(8000,8000,3200,2700))),
        ("affine-clamps",(0,41531),(0,0),((400,1000,100,17000),(500,900,45000,47000))),
        ("affine-endpoints-left",(701,30031),(0,0),((701,1000,1020,4000),DEFAULT_LINES[1])),
        ("affine-endpoints-right",(1000,911),(0,0),((701,1000,1020,4000),DEFAULT_LINES[1])),
        ("affine-negative-half",(501,501),(0,0),((500,502,6001,6000),(500,502,6001,6000))),
        ("affine-positive-half",(501,501),(0,0),((500,502,6000,6001),(500,502,6000,6001))),
        ("zero-product",(700,30031),(0,0),DEFAULT_LINES),
    ):
        for symmetric in (False,True):
            yield Fixture(f"{label}-{int(symmetric)}",coord=coords,shift=shifts,
                          lines=lines,symmetric=symmetric)
    yield Fixture("e2661-limit-and-offset", mode=2, source=1, frames=3,correction=(34,-51))


def source_inputs(mode, movie, equal):
    i = 4*(mode-1)+2*movie+equal
    # The source records are separate from the direct pair and correction pack.
    base = (3677+1501*i,12893+991*i)
    low = (600+17*i,4000-23*i)
    high = (851+19*i,3451-17*i)
    return base,low,high


def signed_word(n):
    return ((n+(1<<31))&MASK)-(1<<31)


def expected(f, knots):
    base,lo,hi = source_inputs(2, f.movie, f.equal)
    source_sums = tuple(b+trunc(f.delta*(h-l),50) for b,l,h in zip(base,lo,hi,strict=True))
    seed = tuple(n & 65535 for n in source_sums) if f.source else tuple(x + 2*(f.mode-1) + f.movie for x in f.coord)
    scaled = tuple(clip((x*65536+(65536+k)//2)//(65536+k)) for x,k in zip(seed,f.shift,strict=True))
    alternate = f.transform_gate == (1,1)
    lines = f.alternate if alternate else f.lines
    steps = []
    for x,(a,b,c,d) in zip(scaled,lines,strict=True):
        span = b-a
        numerator = signed_word((x-a)*(d-c))
        half = trunc(span,2)
        if span:
            bias = -half if f.symmetric and (numerator == 0 or (numerator < 0) != (span < 0)) else half
            result = clip(signed_word(c+trunc(signed_word(numerator+bias),span)))
        else:
            result = 0
        steps.append((x,(a,b),(c,d),result))
    raw = tuple(step[-1] for step in steps)
    inherited_case = Case(label=f.label,mode=f.mode,movie=f.movie,selected=raw,
                          frames=f.frames,correction=f.correction,
                          x_line=(600,16000,100,60100),y_line=(900,18000,200,60200))
    parent = model(inherited_case,knots)
    stores = parent["stores"][:next(i for i,s in enumerate(parent["stores"]) if s[0]==DEST+0x1D4)+1]
    shift_site = {
        (1,0,1):0x63AF8FA2, (1,1,1):0x63AF8FB4,
        (1,0,0):0x63AF8FD0, (1,1,0):0x63AF8FEA,
        (2,0,1):0x63AF9026, (2,1,1):0x63AF9038,
        (2,0,0):0x63AF9054, (2,1,0):0x63AF906E,
    }[f.mode,f.movie,f.source]
    affine_sites = (0x63D94C80,0x63D94C98) if alternate else (0x63AED15C,0x63AED16C)
    call_results = {}
    if f.source:
        call_results[0x63AF8F90 if f.mode==1 else 0x63AF9014] = (*seed,source_sums[1]&MASK)
    call_results.update({shift_site:scaled[0], 0x63AF907E:scaled[1],0x63AF908A:pair(raw),
                         **{site:step[-1] for site,step in zip(affine_sites,steps,strict=True)},
                         0x63AF916A:pair(parent["child"]),SELECTOR_CALL:pair(parent["first"])})
    return dict(seed=seed,scaled=scaled,raw=raw,first=parent["first"],limited=parent["child"],
                stores=stores,affine_operands=steps,checkpoints=call_results), inherited_case


def inputs(f, inherited, fill):
    data,overlay = stage(inherited,fill)

    def put(address, fmt, *values):
        value = pack("<"+fmt,*values)
        if RAM <= address < STACK:
            offset = address-RAM
            data[offset:offset+len(value)] = value
        else:
            overlay[address] = value

    put(FLAGS+0x13A,"3H",2100,6210+f.delta,2100 if f.equal else 3200)
    put(SOURCE+0x50,"H",6210)
    put(CONTROL+0x6F,"B",f.source)
    # All four mode/bank records are distinct except when a directed test
    # requires the selected direct pair to hit a numerical boundary.
    for mode,movie,equal in product((1,2),(0,1),(False,True)):
        base,lo,hi = source_inputs(mode,movie,equal)
        offset = 8*(mode-1)+16*movie+2*equal
        put(SOURCE+0x30+offset,"H",base[0])
        put(SOURCE+0x34+offset,"H",base[1])
        for offset,n in zip((0,4,8,12), (lo[0],hi[0],lo[1],hi[1]),strict=True):
            put(CONTROL+0x70+16*((mode-1)*2+movie)+2*equal+offset,"H",n)
    for mode,movie in product((1,2),(0,1)):
        selected = (mode,movie)==(f.mode,f.movie)
        coords = tuple(x+2*(mode-1)+movie for x in f.coord) if selected else (9130+mode,21115+movie)
        put(CORR+4*(mode-1)+8*movie,"2H",*coords)
        put(CORR+0x120+4*(mode-1)+0x88*movie,"2h",*(f.shift if selected else (1712,-3133)))

    put(PARAM,"4B",f.transform_gate[0],0,0,4 if f.symmetric else 0)
    put(PROFILE,"B",f.transform_gate[1]<<1)
    put(PARAM+4,"B",0)
    for offset,lines in ((0x88,f.lines),(0xB0 if f.movie else 0x98,f.alternate)):
        put(HIST+offset,"8H",*(n for axis in lines for n in axis))
    return data,overlay


def replay(image,f,caller,fill,predicted,inherited,profile):
    start, call, _ = caller
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted(RX | RO):
        stock = image[page-BASE:page-BASE+4096]
        assert len(stock)==4096
        vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if page in RX else 0))
        vm.mem_write(page,stock)
    vm.mem_map(RAM,STACK-RAM,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    data,overlay = inputs(f,inherited,fill)
    vm.mem_write(RAM,bytes(data))
    for address,value in overlay.items():
        assert address&~4095 in RO-RX and (address+len(value)-1)&~4095 in RO-RX
        vm.mem_write(address,value)
    stack = bytes([fill^255])*4096
    vm.mem_write(STACK,stack)
    for reg,value in zip(REG[4:12],SAVE,strict=True):
        vm.reg_write(reg,value)
    vm.reg_write(SPR,SP)
    vm.reg_write(LR,0x14901001)
    vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
    vm.reg_write(arm.UC_ARM_REG_C1_C0_2,0xF<<20)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,1<<30)
    vm.reg_write(arm.UC_ARM_REG_FPSCR,0)

    writes,pcs,frames,observed = [],Counter(),{},[]
    checks = predicted["checkpoints"]
    sequence = [SELECTOR_CALL]
    for site in checks:
        if site == 0x63AF908A:
            sequence.append(site)
            for inner in checks:
                if EDGES[inner] == AFFINE:
                    sequence.extend((inner,inner+4))
            sequence.append(site+4)
        elif site != SELECTOR_CALL and EDGES[site] != AFFINE:
            sequence.extend((site,site+4))
    sequence.append(STOP)
    affine = {site:step for site,step in zip(
        (site for site in checks if EDGES[site]==AFFINE),predicted["affine_operands"],strict=True)}
    scales = dict(zip((site for site in checks if EDGES[site]==RESCALE),
                      zip(predicted["seed"],f.shift,strict=True),strict=True))

    def checkpoint(pc):
        observed.append(pc)
        if pc in checks:
            r0,r1,r2,_ = args(vm)
            frames[pc] = (vm.reg_read(SPR),tuple(vm.reg_read(reg) for reg in REG[4:12]),r0)
            target = EDGES[pc]
            if target == SOURCE_ENTRY:
                assert r1==f.mode and r2==ROOT
                assert r0==vm.reg_read(SPR)+0xC
            if target == TRANSFORM:
                assert (r0,r1)==(pair(predicted["scaled"]),ROOT)
            if target == RESCALE:
                x,k = scales[pc]
                assert (r0,r1)==(x,k&MASK)
            if target == AFFINE:
                x,in_pair,out_pair,_ = affine[pc]
                assert (r0,r1,r2)==(x,pair(in_pair),pair(out_pair))
            if target == SELECTOR:
                assert (r0,r1)==(ROOT,DESC)
        else:
            site = pc-4
            sp,saved,out_ptr = frames[site]
            assert_abi(vm,sp,saved)
            result = args(vm)[0]
            if EDGES[site] == SOURCE_ENTRY:
                result = (*unpack("<HH",vm.mem_read(out_ptr,4)),result)
            assert result==checks[site], (f.label,profile,hex(site),result,checks[site],args(vm))

    def observe(vm,pc,_size,_):
        pcs[pc] += 1
        if pc in sequence:
            checkpoint(pc)

    def store(vm,_kind,address,size,value,_):
        if STACK <= address < address+size <= SP:
            return
        assert RAM <= address < address+size <= STACK, (hex(vm.reg_read(PC)),hex(address))
        writes.append((address,size,value % (1<<(size*8))))

    if profile == "observed":
        vm.hook_add(u.UC_HOOK_CODE,observe)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    try:
        # In a split run, check the exact pre-/post-BL boundaries without
        # attaching hooks. Nested affine calls fall inside the transform BL.
        targets = sequence if profile == "checkpoint" else (STOP,)
        for end in targets:
            vm.emu_start(start|1,end,count=LIMIT)
            assert vm.reg_read(PC)==end, ("instruction limit",hex(end),hex(vm.reg_read(PC)),args(vm))
            if profile in ("checkpoint", "observed"):
                checkpoint(end)
            start = end
    except u.UcError as error:
        raise RuntimeError(f"{f.label}/{profile} at PC={vm.reg_read(PC):#x}, "
                           f"LR={vm.reg_read(LR):#x}, SP={vm.reg_read(SPR):#x}, "
                           f"args={tuple(map(hex,args(vm)))}: {error}") from error

    for address,size,value in predicted["stores"]:
        data[address-RAM:address-RAM+size] = value.to_bytes(size,"little")
    assert bytes(vm.mem_read(RAM,STACK-RAM))==data, (f.label,profile)
    assert overlay and all(vm.mem_read(a,len(v))==v for a,v in overlay.items())
    assert all(vm.mem_read(page,4096)==image[page-BASE:page-BASE+4096] for page in RX)
    assert vm.mem_read(SP,0x800)==stack[0x800:] and vm.mem_read(STACK,0x600)==stack[:0x600]
    if profile == "observed":
        assert observed==sequence, (f.label,observed,sequence)
        assert pcs[call]==1 and pcs[BRANCHES[f.mode]]==1
        assert writes == predicted["stores"], (f.label,writes,predicted["stores"])
    return dict(data_sha256=sha256(data).hexdigest(),
                stack_sha256=sha256(vm.mem_read(STACK,4096)).hexdigest(),
                final_registers=tuple(vm.reg_read(reg) for reg in (*REG,SPR,LR,PC))),pcs


def identity(image,index):
    logical,_,knots,_ = image_identity(image,index)
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def decode(start,end):
        return list(md.disasm(image[start-BASE:end-BASE],start))

    slots = {0x645A2F0C:SOURCE,0x645A9FBC:CONTROL,0x645A7124:CORR}
    assert all(word(image,slot)==value for slot,value in slots.items())
    for mode,target in BRANCHES.items():
        assert 0x63AF8DA0+2*word(image,0x63AF8DA0+2*mode,2)==target
    for site,target in EDGES.items() | {(caller[1],0x63D972B4) for caller in CALLERS}:
        i, = decode(site,site+4)
        assert (i.mnemonic,i.op_str)==("bl",f"#{target:#x}")
    rows,bodies = {},{}
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro",uri=True) as db:
        for key,(size,end) in BODY.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(key,)).fetchall()==[
                (size,"code","prologue")]
            edges = db.execute("SELECT site_va,caller_va,kind FROM call_edge "
                               "WHERE callee_va=? ORDER BY site_va",(key,)).fetchall()
            assert edges and set(EDGES) & {site for site,_,_ in edges}
            for site,_,kind in edges:
                i, = decode(site,site+4)
                assert (kind,i.mnemonic,i.op_str)==("bl","bl",f"#{key:#x}")
            code = decode(key,end)
            assert code[-1].address+code[-1].size==end
            bodies[key] = {i.address for i in code}
            rows[hex(key)] = dict(index_size=size,index_sha256=sha256(image[key-BASE:key-BASE+size]).hexdigest(),
                                  body_end=hex(end),body_sha256=sha256(image[key-BASE:end-BASE]).hexdigest(),
                                  incoming=[[hex(s),hex(o)] for s,o,_ in edges])
    scout = {
        13:(0x63AF8EA0,(0x63AF8EA4,0x63D969DE)),
        14:(0x63AF8EA0,(0x63AF8EA4,0x63D969DE)),
        15:(0x63AF8EA0,(0x63AF8EA4,0x63D969DE)),
        16:(0x63AF8E00,(0x63AF8E1A,0x63AF3D30),(0x63AF8E2A,0x63D962E4)),
        17:(0x63AF8EC6,(0x63AF8EC8,0x63AF6BF4)),
        18:(0x63AF8E30,),
        19:(0x63AF8F2E,),
        20:(0x63AF8EDC,(0x63AF8EE0,0x63AF7290),(0x63AF72B6,0x63AF6E9C)),
        21:(0x63AF8EE6,(0x63AF8EEA,0x63AF725C),(0x63AF7282,0x63AF6E9C)),
    }
    for mode,(target,*calls) in scout.items():
        assert 0x63AF8DA0+2*word(image,0x63AF8DA0+2*mode,2)==target
        for site,key in calls:
            i, = decode(site,site+4)
            assert (i.mnemonic,i.op_str)==("bl",f"#{key:#x}")
    for site,operand in ((0x63AF72A0,"r4, [r1, #0xc00]"),(0x63AF72A4,"r1, [r1, #0xc01]"),
                         (0x63AF726C,"r4, [r1, #0xc02]"),(0x63AF7270,"r1, [r1, #0xc03]")):
        i, = decode(site,site+4)
        assert (i.mnemonic,i.op_str)==("ldrb.w",operand)
    return logical,knots,rows,bodies,scout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image",type=Path)
    parser.add_argument("index",type=Path)
    parser.add_argument("--case",help="Run just one named fixture")
    options = parser.parse_args()
    if not __debug__:
        parser.error("Run with Python assertions enabled")
    assert u.__version__=="2.1.4" and capstone.__version__=="5.0.7"
    image = options.image.read_bytes()
    logical,knots,rows,bodies,scout = identity(image,options.index)
    cases = [f for f in fixtures() if options.case in (None,f.label)]
    assert cases
    coverage,receipts = Counter(),[]
    for f,caller,fill in product(cases,CALLERS,(0xA6,0x4B)):
        pred,inherited = expected(f,knots)
        states = []
        for profile in ("observed","hook-free","checkpoint"):
            state,pcs = replay(image,f,caller,fill,pred,inherited,profile)
            states.append(state)
            coverage.update(pcs)
            if profile == "observed":
                instructions = pcs.total()
        assert states[0]==states[1]==states[2],f.label
        receipts.append(dict(fixture=asdict(f),caller=[hex(a) for a in caller[:2]],stop=hex(STOP),
                             fill=fill,instructions=instructions,**pred,**states[0]))
    for key,body in bodies.items():
        covered = body & coverage.keys()
        rows[hex(key)].update(instruction_starts=len(body),visited_starts=len(covered),
                              unvisited=sorted(map(hex,body-covered)))
        if options.case is None:
            assert covered==body,rows[hex(key)]
    print(json.dumps(dict(image_sha256=sha256(image).hexdigest(),index_sha256=logical,
                          versions=dict(unicorn=u.__version__,capstone=capstone.__version__),
                          rows=rows,static_tbh_arm_targets={m:[hex(entry),[[hex(s),hex(k)] for s,k in calls]]
                                                           for m,(entry,*calls) in scout.items()},
                          fixtures=len(cases),runs_per_profile=len(receipts),profiles=3,
                          checks=receipts,pc_hits={hex(k):v for k,v in sorted(coverage.items())}),indent=1))


if __name__ == "__main__":
    main()
```
