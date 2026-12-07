# E2665 — Photographic color matrix selection and publication to two records

Both original photographic caller paths continue from [E2662](2662-avcam-color-coefficient-publication-and-three-valued-selector.md) into the matrix calculation at `0x63ad2e3c` via the BL at `0x63d8fedc`. The child reads a matrix selector from output byte +0 and an auxiliary selector from +0x0a. Fourteen paired controls replace the eight signed halfwords at +0x36 after verifying the preceding native calculation. With the calibration and selectors held fixed, the original and replacement inputs produce identical auxiliary writes and both copies of the nine matrix coefficients. The tested matrix paths read none of those eight halfwords. Six continuous cases preserve the caller-produced selectors and original coefficients throughout execution.

## Matrix sources

For direct selections 1, 4 and 5, the observed source is the calibration base plus `0x200 + 18*selector`. Selections 15 and 23 read from `0x1100 + 18*(selector-15)` relative to the same base. Each matrix contains nine signed halfwords. For selection 5, strengths 1, 3 and 7 blend the template at +0x248 with the selected row using weight `32*strength` and a Q8 rounding bias of 128. Strengths 0 and 8 retain the selected row. Selection 26 reads the stock identity matrix.

Selections 24 and 25 use three consecutive matrices A, B and C at calibration offsets +0x332 and +0x368 respectively. Both banks contain distinguishable coefficients. The five staged history halfwords at +0x5a through +0x62 are Q8 weights `w, wa, wc, wb, t`. The regional weights are nonnegative and sum to 256. The observed one-hot paths select A, B or C and skip the subsequent regional weight reads after a match.

Let `R(v) = sign(v) * floor((abs(v)+128)/256)` and let `clip` saturate to a signed halfword. For each matrix position, the neutral result is `N = clip(A + R(w*(B-A)))`. The mixed regional result is `P = clip(A + R(wb*(B-A) + wc*(C-A)))`. One-hot weights copy the corresponding regional matrix. The final blend is `clip(R((256-t)*N + t*P))`. The instruction and memory observations check the intermediate matrices against this calculation.

At weights (95, 78, 89, 89, 117), mode 24 produces (1094, −79, 16, 3, 1069, −37, −54, −88, 1175) in row-major order. With the staged conversion enabled, the child combines the three rows by column using signed Q16 coefficients. For each output row it compares the low halfword of the sum with 1024. It distributes the magnitude of the difference by division by three, assigns remainder bit 0 to the smallest entry and remainder bit 1, shifted down, to the middle entry. Ties rank the higher index first. This fixture publishes (781, 245, −1, −1, 1066, −40, −55, −43, 1122). The first row sums to 1025. A separate control verifies the optional identity replacement.

## Publication and return

| Stage | Observed result |
| --- | --- |
| Auxiliary calibration | Selectors 1 and 5 produce fixture pairs (73, 511) and (37, 773). The child stores a byte at output +0x6d and a halfword at +0x6e. |
| Matrix publication | Nine signed halfwords go to output +0x50 through +0x60. Stock code reads them back and copies them in order to the second record at +0xae through +0xbe. |
| Matrix return | The original POP returns to `0x63d8fee0` with the stack pointer and r4–r11 restored. |
| Next stock call | Six uninterrupted cases reach the LUT-reference resolver at `0x63ad0fc8` with selector 2 and LR equal to `0x63d8fee9`. Execution stops before its first instruction. |

Each stock extraction ran 90 cases in three profiles. The observed run records matrix reads and writes. The other two runs use no hooks, with one continuous through the child and one comparing states at original checkpoints. The six cases with native selectors (1, 5) and (4, 1) additionally reached the resolver with and without observation hooks. The 76 original case records reproduced exactly after the expansion. The longest observed child window used 1,597 instructions under a bound of 4,096. Initial model checks exposed incorrect expectations about the scene header, a scratch register and the auxiliary calibration offsets. The verifier checks the corrected expectations against the original operands.

The authenticated [E2450](2450-avcam-makernote-parent-field-windows.md) index places the 1,530-byte row at `0x63ad2e3e`, two bytes after its native entry. The tested matrix routes visit 390 of 502 executable instruction starts. Calibration and history are staged, the tuning byte at +0x480 has bit 0 clear, and live weight production, the other matrix routes, LUT resolution and the final dispatcher return remain open. The matrix child and the preceding consumer have [E6012](6012-avcam-9r-s4-band-unmapped-sweep-and-upgrades.md) DECOMPILED bookings. The dispatcher has its own DECOMPILED row. E2665 adds zero grade credit.

## Reproduction

Save `color_coefficient_publication.py` from [E2662](2662-avcam-color-coefficient-publication-and-three-valued-selector.md) in the same directory. Save `color_coefficient_vectors.py` from [E2660](2660-avcam-color-coefficient-vectors-q8-blends-and-sample-corrections.md) in the same directory. Save `coordinate_dispatch.py` from [E2658](2658-avcam-color-coordinate-selectors-three-and-four-and-color-correction-handoff.md) in the same directory. Save `color_strategy.py` from [E2657](2657-avcam-photographic-color-coordinate-strategies-through-limiter-and-publication.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_matrix_publication; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_matrix_publication.py` | `1d4a4ab36092476208f00cca223f72769fb906e9e974961d741dee9a8359c895` |

## color_matrix_publication.py

```python
"""E2665 offline color-matrix replay. Inputs are stock av-cam.bin and the corrected index."""

import argparse
from dataclasses import asdict, dataclass
from hashlib import sha256
from itertools import product
from importlib.metadata import version
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u

import coordinate_dispatch as p
import color_coefficient_publication as previous
from index_identity import IMAGE_SHA256, verify_index

HANDOFF, SITE, CHILD, RETURN = 0x63D8FED8, 0x63D8FEDC, 0x63AD2E3C, 0x63D8FEE0
LUT_BOUNDARY = 0x63AD0FC8
CONTEXT = p.PARENT + 0x58
GOT = 0x645A21E4
CONFIG = p.CC_CONFIGURATION
TABLE = p.CC_TUNING
DEFAULT_MATRIX = 0x63E696D4
MATRIX = p.CC_OUT + 0x50
IDENTITY_MATRIX = 0x63E69692
BLEND_TEMPLATE = (1097, -47, -19, 151, 965, -77, 30, -111, 1111)
COPY_LOADS = (0x63D8FF3A,0x63D8FF42,0x63D8FF46,0x63D8FF4C,0x63D8FF50,
              0x63D8FF54,0x63D8FF5C,0x63D8FF64,0x63D8FF68)
MIRROR = p.CC_PUBLICATION + 0xAE
FRAME = 0xA0
LIMIT = 4096
COPY = 0x63D8FF3A
AUX = 0x63AD4254
SELECT = 0x63AD5518
COEFF_DECOY = (-256, 91, -73, 255, 7, 231, 183, 3)


@dataclass(frozen=True)
class Case:
    source: str
    xy: tuple = (20800, 12345)
    mode: int = 26
    weights: tuple = (95, 78, 89, 89, 117)
    bank: int = 0
    conversion: bool = False
    identity: bool = False
    decoy: bool = False
    continuous: bool = False
    strength: int = 3

    @property
    def conditional(self):
        return self.source == "conditional"


def raw(image, address, count):
    return image[address-p.BASE:address-p.BASE+count]


def signed_round_q8(value):
    return (-1 if value < 0 else 1) * ((abs(value) + 128) // 256)


def clamp16(value):
    return min(32767, max(-32768, value))


def matrix_rows(bank):
    return (
        (1139, -165, 49, -106, 1181, -56, 27, -291, 1294),
        (977, 143, -79, 175, 904, -23, -213, 83, 1151),
        (1222, -321, 131, -57, 1104, -11, 63, 135, 867),
    ) if bank == 0 else (
        (1233, -155, -52, -188, 1309, -92, 0, 0, 1024),
        (881, 200, -58, 61, 1104, -71, -209, 98, 1159),
        (1024, 97, -199, -13, 922, 135, 418, -149, 829),
    )


def computed_matrix(case, source_rows):
    """Model the signed calibration math in units of one Q10 matrix lane."""
    a, b, c = source_rows
    neutral = None
    regional = None
    if case.mode in (24, 25):
        w, wa, wc, wb, mix = case.weights
        assert wa + wc + wb == 256 and 0 <= w <= 256 and 0 <= mix <= 256
        neutral = tuple(clamp16(x + signed_round_q8((y-x)*w)) for x,y in zip(a,b))
        if wa == 256:
            regional = a
        elif wb == 256:
            regional = b
        elif wc == 256:
            regional = c
        else:
            regional = tuple(clamp16(x + signed_round_q8(wb*(y-x)+wc*(z-x)))
                             for x,y,z in zip(a,b,c))
        matrix = tuple(clamp16(signed_round_q8(n*(256-mix)+r*mix))
                       for n,r in zip(neutral,regional))
    elif case.mode == 5:
        w = case.strength*32 if 1 <= case.strength <= 7 else 256
        matrix = tuple(((256-w)*x+w*y+128)//256 for x,y in zip(BLEND_TEMPLATE,a))
    else:
        matrix = a

    pre_conversion = matrix
    converted = None
    normalization = []
    if case.conversion:
        converted = tuple(
            (sum(k*v for k,v in zip(row,matrix[col::3]))+32768)//65536
            for row in ((46870, 18670, 3), (-4, 65539, 0), (-1, 2698, 62836))
            for col in range(3)
        )
        output = list(converted)
        for start in range(0,9,3):
            values = output[start:start+3]
            total = sum(values) & 0xFFFF
            if total == 1024:
                continue
            sign = 1 if total < 1024 else -1
            q, r = divmod(abs(1024-total),3)
            smallest, middle, _ = sorted(range(3),key=lambda j:(values[j],-j))
            output[start:start+3] = [previous.s16(x+sign*q) for x in values]
            output[start+smallest] = previous.s16(output[start+smallest]+sign*(r&1))
            output[start+middle] = previous.s16(output[start+middle]+sign*(r>>1))
            normalization.append((start,total,q,r,smallest,middle))
        matrix = tuple(output)
    if case.identity:
        matrix = (1024,0,0,0,1024,0,0,0,1024)
    return dict(neutral=neutral,regional=regional,pre_conversion=pre_conversion,converted=converted,
                normalization=normalization,matrix=matrix)


def patch_data(vm, address, fmt, *values):
    vm.mem_write(address,pack("<"+fmt,*values))


def cal_source(case):
    if case.mode in (24,25):
        return TABLE + (0x332 if case.mode == 24 else 0x368)
    if case.mode < 15:
        return TABLE+0x200+case.mode*18
    if case.mode < 24:
        return TABLE+0x1100+(case.mode-15)*18
    assert case.mode == 26
    return DEFAULT_MATRIX


def fixture(vm, image, case):
    start = cal_source(case)
    a,b,c = matrix_rows(case.bank)
    if case.mode == 26:
        a = unpack("<9h",raw(image,start,18))
        assert a == (1024,0,0,0,1024,0,0,0,1024)
    elif case.mode in (24,25):
        patch_data(vm,start,"27h",*a,*b,*c)
        other = TABLE+(0x368 if case.mode == 24 else 0x332)
        assert abs(start-other) == 54
        patch_data(vm,other,"27h",*(v for row in matrix_rows(1-case.bank) for v in row))
    else:
        patch_data(vm,start,"9h",*a)
    if not case.continuous:
        patch_data(vm,p.CC_OUT,"B",case.mode)
    if case.mode == 5:
        patch_data(vm,TABLE+0x248,"9h",*BLEND_TEMPLATE)
        patch_data(vm,p.FLAGS+0x29,"B",case.strength)
    if case.mode in (24,25):
        patch_data(vm,p.HIST+0x5A,"5H",*case.weights)
    if case.conversion:
        patch_data(vm,p.HIST+3,"B",2)
        patch_data(vm,p.FLAGS+0x2E,"B",1)
    if case.identity:
        assert unpack("<9h",raw(image,IDENTITY_MATRIX,18)) == (1024,0,0,0,1024,0,0,0,1024)
        patch_data(vm,p.FLAGS+0x19,"B",1)
    if case.decoy:
        patch_data(vm,p.CC_OUT+0x36,"8h",*COEFF_DECOY)
    aux_mode = 5 if case.conditional else 1
    aux_offsets = (0x1E0,0x1E4) if aux_mode == 5 else (0x1E2,0x1E8)
    aux_values = (37,773) if aux_mode == 5 else (73,511)
    for offset,fmt,value in zip(aux_offsets,("B","H"),aux_values):
        patch_data(vm,TABLE+offset,fmt,value)
    return (a,b,c), aux_mode, aux_offsets, aux_values


def install_inputs(vm, image, case):
    # Add read-only image pages for the selector and its calibration sources.
    for address in (GOT+0x4B38,DEFAULT_MATRIX,cal_source(case),p.CC_TUNING+0x248):
        page = address & ~4095
        if not any(lo<=page<=hi for lo,hi,_ in vm.mem_regions()):
            vm.mem_map(page,4096,u.UC_PROT_READ)
            vm.mem_write(page,raw(image,page,4096))
    # Clear the optional post-calibration feature's enable bit, while
    # surrounding bits remain populated. It has a separate input contract.
    patch_data(vm,TABLE+0x480,"B",0xA6)


def private_snapshot(vm):
    return bytes(vm.mem_read(p.START,p.DATA_SIZE)), bytes(vm.mem_read(p.STACK,4096))


def state(vm):
    return dict(pc=vm.reg_read(p.PC),sp=vm.reg_read(p.SP_REG),lr=vm.reg_read(p.LR),
                registers=tuple(vm.reg_read(reg) for reg in p.R))


def advance(vm, start, end, limit):
    try:
        vm.emu_start(start|1,end,count=limit)
    except u.UcError as error:
        raise RuntimeError(f"Native stop, expected {end:#x}, state={state(vm)}: {error}") from error
    assert vm.reg_read(p.PC) == end, (hex(start),hex(end),state(vm))


def build(image, case):
    seed = previous.Case(case.source,case.xy)
    assert not seed.staged
    vm,initial,caller,_,_ = previous.stage(image,seed)
    return vm,seed,initial,caller


def prefix(vm,case,baseline):
    advance(vm,p.CALLERS[case.source][0],HANDOFF,p.MAX_INSNS)
    saved = state(vm)
    data,stack = private_snapshot(vm)
    assert sha256(data).hexdigest() == baseline["return_state"]["data_sha256"]
    assert sha256(stack).hexdigest() == baseline["return_state"]["stack_sha256"]
    assert {k:v for k,v in saved.items() if k != "pc"} == {
        k:v for k,v in baseline["return_state"].items() if k in ("sp","lr","registers")
    }
    return unpack("<8h",bytes(vm.mem_read(p.CC_OUT+0x36,16)))


def verify_operands(case,reads,start,rows):
    def operand(pc,address,fmt,value):
        raw_value = pack("<"+fmt,value)
        return (pc,address,len(raw_value),raw_value.hex())

    def row_operands(row):
        return [operand(pc,start+18*row+2*i,"h",v)
                for i,(pc,v) in enumerate(zip(COPY_LOADS,rows[row]))]

    a,b,c = rows
    if case.mode in (24,25):
        w,wa,wc,wb,mix = case.weights
        weights = [operand(0x63AD2E7E,p.HIST+0x5A,"H",w),
                   operand(0x63AD2EE0,p.HIST+0x5C,"H",wa)]
        if wa != 256:
            weights.append(operand(0x63AD2EF2,p.HIST+0x60,"H",wb))
            if wb != 256:
                weights.append(operand(0x63AD2F08,p.HIST+0x5E,"H",wc))
        weights.append(operand(0x63AD2F90,p.HIST+0x62,"H",mix))
        assert [x for x in reads if p.HIST+0x5A<=x[1]<p.HIST+0x64] == weights
        expected = [read for i,(x,y) in enumerate(zip(a,b)) for read in (
            operand(0x63AD2E8A,start+2*i,"h",x), operand(0x63AD2E90,start+18+2*i,"h",y))]
        if 256 in (wa,wb,wc):
            expected.extend(row_operands((wa,wb,wc).index(256)))
        else:
            expected.extend(read for i,(x,y,z) in enumerate(zip(a,b,c)) for read in (
                operand(0x63AD2F28,start+2*i,"h",x),
                operand(0x63AD2F2C,start+36+2*i,"h",z),
                operand(0x63AD2F30,start+18+2*i,"h",y)))
        assert [x for x in reads if TABLE+0x332<=x[1]<TABLE+0x39E] == expected
    else:
        assert [x for x in reads if start<=x[1]<start+18] == row_operands(0)
    if case.mode == 5:
        assert operand(0x63AD55DE,p.FLAGS+0x29,"B",case.strength) in reads
        template = [operand(0x63D8FBDA,TABLE+0x248+2*i,"h",v)
                    for i,v in enumerate(BLEND_TEMPLATE)] if 1<=case.strength<=7 else []
        assert [x for x in reads if TABLE+0x248<=x[1]<TABLE+0x25A] == template


def replay(image, case, baseline, profile):
    vm,*_ = build(image,case)
    install_inputs(vm,image,case)
    if case.continuous:
        rows,aux_mode,aux_offsets,aux_values = fixture(vm,image,case)
    original_coefficients = prefix(vm,case,baseline)
    if not case.continuous:
        rows,aux_mode,aux_offsets,aux_values = fixture(vm,image,case)
    model = computed_matrix(case,rows)
    matrix = model["matrix"]
    before,_ = private_snapshot(vm)
    initial = state(vm)
    frame = initial["sp"]-FRAME
    writes = []
    matrix_writes = []
    observed_reads = []
    reads = []
    calls = []
    starts = set()
    instruction_count = 0
    cal_start = cal_source(case)
    allowed = (
        (HANDOFF,RETURN),(CHILD,0x63AD318C),(0x63AD319C,0x63AD342A),
        (SELECT,0x63AD5620),(AUX,0x63AD4262),(0x63AD426A,0x63AD42F6),
        (COPY,0x63D8FF6E),(0x63D8D77A,0x63D8D788),(0x63D8DCCE,0x63D8DCD6),
        (0x635D9B28,0x635DA062),(0x63D906C4,0x63D906D4),
        (0x63AD2D98,0x63AD2DB6),(0x63AB8098,0x63AB8280),
        (0x63D8FBB0,0x63D8FC10),
    )
    watch_calls = {
        CHILD, SELECT, AUX, 0x63AD33EE, 0x63AD3408, 0x63AD3416,
        0x63AD2EB6,0x63AD2F5E,0x63AD2FCE,0x63AD300A,
        0x63AD326E,0x63AD42DA,0x63AD42F4,0x63AD3426,
    }

    def code(_,pc,width,__):
        nonlocal instruction_count
        instruction_count += 1
        assert any(lo<=pc<pc+width<=hi for lo,hi in allowed), (case,state(vm))
        starts.add(pc)
        if pc in watch_calls:
            here = state(vm)
            calls.append((pc,here["registers"][:4],here["lr"],here["sp"]))
        if pc == CHILD:
            entry_check()
        if pc == 0x63AD2FF0:
            matrix_input_check()
        if pc == 0x63AD33EE:
            publication_check()

    def store(_,kind,address,size,value,__):
        pc = vm.reg_read(p.PC)
        access = (pc,address,size,value & ((1<<(8*size))-1))
        if frame+0x30<=address<frame+0x6A:
            matrix_writes.append(access)
        if not p.STACK<=address<address+size<=p.STACK+4096:
            writes.append(access)

    def read(_,kind,address,size,unused,__):
        pc = vm.reg_read(p.PC)
        access = (pc,address,size,bytes(vm.mem_read(address,size)).hex())
        observed_reads.append(access)
        if not p.STACK<=address<address+size<=p.STACK+4096:
            reads.append(access)

    def entry_check():
        at = state(vm)
        assert at["registers"][:2] == (p.ROOT,CONTEXT)
        assert at["sp"] == initial["sp"] and at["lr"] == RETURN|1
        assert bytes(vm.mem_read(p.CC_OUT,1)) == bytes((case.mode,))
        assert bytes(vm.mem_read(p.CC_OUT+0xA,1)) == bytes((aux_mode,))

    def matrix_input_check():
        assert unpack("<9h",bytes(vm.mem_read(frame+0x58,18))) == model["pre_conversion"]

    def publication_check():
        at = state(vm)
        assert at["registers"][:2] == (MATRIX,frame+0x58)
        assert at["sp"] == frame
        assert unpack("<9h",bytes(vm.mem_read(frame+0x58,18))) == matrix

    if profile == "observed":
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
        vm.hook_add(u.UC_HOOK_MEM_READ,read)
    start = HANDOFF
    if profile == "checkpoints":
        advance(vm,start,CHILD,LIMIT)
        entry_check()
        advance(vm,CHILD,0x63AD2FF0,LIMIT)
        matrix_input_check()
        advance(vm,0x63AD2FF0,0x63AD33EE,LIMIT)
        publication_check()
        start = 0x63AD33EE
    advance(vm,start,RETURN,LIMIT)
    final = state(vm)
    assert final["sp"] == initial["sp"] and final["lr"] == 0x63AD340D
    assert final["registers"][4:12] == initial["registers"][4:12]
    assert final["registers"][:2] == (6,3), (case,final)
    pc_stores = (0x63D8FF40,0x63D8FF44,0x63D8FF48,0x63D8FF4E,0x63D8FF52,
                 0x63D8FF56,0x63D8FF62,0x63D8FF66,0x63D8FF6A)
    writes_expected = [(0x63AD42B6 if aux_mode == 1 else 0x63AD42E6,
                        p.CC_OUT+0x6D,1,aux_values[0]),
                       (0x63AD42D6 if aux_mode == 1 else 0x63AD42F0,p.CC_OUT+0x6E,2,aux_values[1])]
    writes_expected.extend((pc,MATRIX+2*i,2,v&65535)
                           for i,(pc,v) in enumerate(zip(pc_stores,matrix)))
    writes_expected.extend((0x63AD341A,MIRROR+2*i,2,v&65535) for i,v in enumerate(matrix))
    expected = bytearray(before)
    for _,address,size,value in writes_expected:
        expected[address-p.START:address-p.START+size] = value.to_bytes(size,"little")
    data,stack = private_snapshot(vm)
    assert data == expected, (case, [(hex(p.START+i),a,b) for i,(a,b) in enumerate(zip(data,expected)) if a!=b],writes)
    if profile == "observed":
        assert writes == writes_expected, (case,writes,writes_expected)
        earlier_outputs = ((p.CC_OUT+0x36,p.CC_OUT+0x50),
                           (p.CC_PUBLICATION+0x37C,p.CC_PUBLICATION+0x38E),
                           (p.CC_STATE+4,p.CC_STATE+0x24))
        assert not any(a<hi and a+n>lo for _,a,n,_ in reads for lo,hi in earlier_outputs)
        assert (0x63AD327A,TABLE+0x480,1,"a6") in reads
        assert (0x63AD3266,p.FLAGS+0x19,1,"01" if case.identity else "00") in reads
        assert (0x63AD2FF2,p.HIST+3,1,"02" if case.conversion else
                "01" if case.conditional else "00") in reads
        if case.conversion:
            assert (0x63AD2FFC,p.FLAGS+0x2E,1,"01") in reads
        assert (CHILD,CONTEXT+0xC,4,pack("<I",p.CC_OUT).hex()) in reads
        assert (0x63AD2E44,p.CC_OUT,1,pack("<B",case.mode).hex()) in reads
        assert (0x63AD2E48,p.CC_OUT+0xA,1,pack("<B",aux_mode).hex()) in reads
        for offset,fmt,value in zip(aux_offsets,("B","H"),aux_values):
            witness = pack("<"+fmt,value).hex()
            assert any(a==TABLE+offset and val==witness for _,a,_,val in reads)
        verify_operands(case,reads,cal_start,rows)
        copies = [(a,v) for pc,a,n,v in reads if pc == 0x63AD3416 and n == 2]
        assert copies == [(MATRIX+2*i,pack("<h",v).hex()) for i,v in enumerate(matrix)]
        if model["neutral"] is not None:
            neutral = [v for pc,_,n,v in matrix_writes if pc==0x63AD2EBE and n==2]
            regional = [v for pc,a,n,v in matrix_writes
                        if (pc==0x63AD2F66 or pc in pc_stores and frame+0x44<=a<frame+0x56) and n==2]
            assert neutral == [v&65535 for v in model["neutral"]]
            assert regional[:9] == [v&65535 for v in model["regional"]], (case,regional,model)
        if model["converted"] is not None:
            converted = [v for pc,_,n,v in matrix_writes if 0x63AD3050<=pc<=0x63AD3130 and n==2]
            assert converted == [v&65535 for v in model["converted"]]
    result = dict(case=asdict(case),preceding_coefficients=original_coefficients,
                  source_rows=rows,calibration_address=cal_start,auxiliary_mode=aux_mode,
                  auxiliary_values=aux_values,model=model,ordered_stores=writes_expected,
                  final=final,data_sha256=sha256(data).hexdigest(),
                  stack_sha256=sha256(stack).hexdigest())
    trace = dict(calls=calls,reads=reads,stack_matrix_stores=matrix_writes,
                 reads_all_sha256=sha256(json.dumps(observed_reads).encode()).hexdigest(),
                 starts=sorted(starts),read_count=len(observed_reads),
                 instructions=instruction_count)
    return result,trace


def fixtures():
    for source in p.CALLERS:
        for xy in ((20800,12345),(18311,9999),(16000,16000)):
            yield Case(source,xy,mode=1 if source=="conditional" else 4,continuous=True)
        yield Case(source)
        for strength in (0,1,7,8):
            yield Case(source,mode=5,bank=1,strength=strength)
        for mode,bank in product((1,5,15,23,24,25),(0,1)):
            yield Case(source,mode=mode,bank=bank)
        for mode,weight in product((24,25),(
                (0,256,0,0,0),(256,0,0,256,256),(128,0,256,0,211),
                (127,1,1,254,128),(129,7,187,62,1))):
            yield Case(source,mode=mode,weights=weight)
        for mode,bank in product((1,24,25),(0,1)):
            yield Case(source,mode=mode,bank=bank,conversion=True)
        yield Case(source,mode=24,identity=True)
        for mode, bank, conversion in (
                (24, 0, False), (25, 1, False), (24, 1, True), (25, 0, True),
                (5, 1, False), (1, 0, False), (4, 0, False)):
            # Use the same staged input pair in the control and replaced-vector runs.
            if mode == 4:
                yield Case(source, mode=mode, bank=bank, conversion=conversion)
            yield Case(source, mode=mode, bank=bank, conversion=conversion, decoy=True)


def identity(image,index):
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    logical = verify_index(index)
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    op, = md.disasm(raw(image,SITE,4),SITE)
    assert (op.mnemonic,op.op_str) == ("bl",f"#{CHILD:#x}")
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        child, = db.execute("select va,size,region,origins from function where va between ? and ?",
                            (CHILD,CHILD+2))
        assert child == (CHILD+2,1530,"code","prologue")
        assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=?",
                          (CHILD,)).fetchall() == [(SITE,p.CC_KEY,"bl")]
    for address,target in ((0x63D8FEE4,LUT_BOUNDARY),(0x63D8FEEC,0x63AD136C),
                           (0x63D8FEF4,0x63D90122),(0x63D8FF00,0x63AD380C)):
        op, = md.disasm(raw(image,address,4),address)
        assert op.mnemonic in ("bl","b.w") and op.op_str == f"#{target:#x}"
    native_spans = ((CHILD,0x63AD318C),(0x63AD319C,0x63AD342A))
    child_starts = set()
    for lo,hi in native_spans:
        ops = list(md.disasm(raw(image,lo,hi-lo),lo))
        assert sum(op.size for op in ops) == hi-lo
        child_starts.update(op.address for op in ops)
    assert p.image_word(image,GOT+0x4B38) == TABLE
    assert p.image_word(image,GOT+0x2B24) == CONFIG
    return child_starts, dict(image_sha256=IMAGE_SHA256,
                capstone_distribution=version("capstone"),logical_index_sha256=logical,
                indexed_child=child,indexed_extent_sha256=sha256(raw(image,child[0],child[1])).hexdigest(),
                native_body_sha256=sha256(raw(image,CHILD,0x5EE)).hexdigest(),
                dispatch_sha256=sha256(raw(image,p.CC_KEY,62)).hexdigest(),
                capstone_binding=__import__("capstone").__version__,unicorn=u.__version__)


def continuous_control(image,case,result,observed):
    vm,*_ = build(image,case)
    install_inputs(vm,image,case)
    fixture(vm,image,case)
    path, writes = [], []
    expected_state = result["final"]
    began = False

    def trace(_,pc,width,__):
        nonlocal began
        if pc == HANDOFF:
            began = True
        if not began:
            return
        if pc in (HANDOFF,SITE,CHILD,0x63AD3426,RETURN,0x63D8FEE4):
            path.append(pc)
        if pc == RETURN:
            assert state(vm) == expected_state

    def store(_,kind,address,size,value,__):
        if began and not p.STACK<=address<address+size<=p.STACK+4096:
            writes.append((vm.reg_read(p.PC),address,size,value & ((1<<(8*size))-1)))

    if observed:
        vm.hook_add(u.UC_HOOK_CODE,trace)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    advance(vm,p.CALLERS[case.source][0],LUT_BOUNDARY,p.MAX_INSNS+LIMIT)
    data,stack = private_snapshot(vm)
    assert sha256(data).hexdigest() == result["data_sha256"]
    assert sha256(stack).hexdigest() == result["stack_sha256"]
    final = state(vm)
    assert final["sp"] == expected_state["sp"] and final["lr"] == 0x63D8FEE9
    assert final["registers"] == (p.ROOT,CONTEXT,*expected_state["registers"][2:])
    mode = bytes(vm.mem_read(p.CC_OUT+4,1))[0]
    assert mode == 2
    if observed:
        assert path == [HANDOFF,SITE,CHILD,0x63AD3426,RETURN,0x63D8FEE4]
        assert writes == result["ordered_stores"]
    return dict(boundary=final,lut_mode=mode,
                data_sha256=result["data_sha256"],stack_sha256=result["stack_sha256"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image",type=Path)
    parser.add_argument("corrected_index",type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("Python assertions must be enabled")
    image = args.image.read_bytes()
    child_starts,identities = identity(image,args.corrected_index)
    baselines = {}
    results = []
    for case in fixtures():
        seed = previous.Case(case.source,case.xy)
        if seed not in baselines:
            baselines[seed],_ = previous.replay(image,seed,"bare")
        result,trace = replay(image,case,baselines[seed],"observed")
        for profile in ("bare","checkpoints"):
            separate,_ = replay(image,case,baselines[seed],profile)
            assert separate == result, (case,profile)
        receipt = dict(result=result,observed=trace)
        if case.continuous:
            receipt["boundary"] = continuous_control(image,case,result,True)
            assert receipt["boundary"] == continuous_control(image,case,result,False)
        results.append(receipt)
    for sample in results:
        tested = sample["result"]
        if tested["case"]["decoy"]:
            control, = (r["result"] for r in results
                        if r["result"]["case"] == dict(tested["case"],decoy=False))
            assert control["model"] == tested["model"]
            assert control["ordered_stores"] == tested["ordered_stores"]
    coverage = {pc for sample in results for pc in sample["observed"]["starts"]
                if CHILD<=pc<0x63AD342A}
    assert coverage <= child_starts
    print(json.dumps(dict(identity=identities,cases=results,child_profiles=3,
                          case_count=len(results),continuous_case_count=sum("boundary" in r for r in results),
                          external_operations=0,
                          visited_child_starts=len(coverage),
                          decoded_child_starts=len(child_starts),
                          unvisited_child_starts=sorted(child_starts-coverage),
                          max_observed_instructions=max(r["observed"]["instructions"] for r in results)),
                     indent=2,sort_keys=True))


if __name__ == "__main__":
    main()
```
