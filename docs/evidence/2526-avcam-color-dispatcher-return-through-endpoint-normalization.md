# E2526 — Color dispatcher return through endpoint normalization

At the original photographic BL, the stock wrapper narrows the source word to an unsigned halfword. When the outer selector is clear and both inner selector bits are set, the dispatcher calls the two-lane reader and returns its packed coefficients. The next consumer selects a normalization slope. The wrapper supplies zero as the normalization delta, so its result preserves the corrected pair. The verifier independently checks the slope and bucket inside the normalizer even when they leave the final pair unchanged. The packaged pointer slots resolve to the original two object addresses. The fixtures stage the mode bytes and numerical tables at those addresses.

The reader checks the configured count and selects a segment in positive descending knots. [E2519](2519-avcam-color-table-length-and-paired-endpoint-corrections.md) establishes the raw and reciprocal coordinate calculations. Here the original caller runs through both ordered endpoint corrections and the enclosing normalization for each coordinate mode. On an exact threshold, the normalization scanner advances to the next bucket. Both the weighted slope and the rounded-average setting were exercised. Tests include count values below three and above twenty, exact knot ties, and endpoints of 1 and 65,535.

| Coordinate policy | Input | Raw pair | Ordered corrections at the endpoint | Wrapper return |
| --- | ---: | --- | --- | --- |
| Raw | 30,000 | −2,687 and 72,375 | Raise the first lane to its floor and recompute the second. Then cap the second and recompute the first. | `0xffff02dd` |
| Reciprocal | 30,000 | −573 and 66,573 | The two hot-end corrections return 465 and 65,535. | `0xffff01d1` |
| Raw | 400 | 66,500 and −900 | Cap the first lane and recompute the second. Then raise the second to its floor and recompute the first. | `0x0001ffb4` |
| Reciprocal | 400 | 71,000 and −4,800 | The two cold-end corrections return 65,460 and 1. | `0x0001ffb4` |

Both stock extracts passed **492 observed and 492 hook-free executions** through the caller's continuation. Every run checks the registers, native return, private stack restoration, unchanged calibration objects and final packed value. The observer also checks all interpolation arguments, the ordered corrections and the values passed at the original call sites. The longest observed run took 2,496 instructions. The initial matrix missed the reciprocal hot-end double correction. Adding the 30,000 input reproduced that sequence on both extraction paths.

## Dispatcher grade

Combined with [E2525](2525-avcam-color-pair-threshold-width-and-calibrated-slopes.md), the stock executions cover **139 of 139 instruction starts and both outcomes of all 12 explicit conditional branches** in the dispatcher. The 408-byte native body ends at `0x63ad6618`. The corrected index has one 428-byte row at `0x63ad6480`. The earlier E7022 batch booked a different eight-byte veneer at `0x63d9033e`. Its ledger cites the dispatcher as a callee. Searching the two pinned trees `827747cf` and `2ed05404` for the even and odd addresses and the fixed and native body hashes found no earlier grade for the dispatcher. The E2364 scalar and wrapper and E2519 table reader are distinct bookings.

The dispatcher advances once from **UNMAPPED to SPEC_READY** for the local numerical return on this wrapper's unsigned halfword inputs, with valid calibration records, positive fallback scale, and valid positive knots and table backing on the table path. The packing wrapper retains its prior grade. Runtime calibration provenance and measured optical effects remain open.

Before running the commands below, save `color_edges.py` from E2519 in the same `PACKET` directory and reproduce E2525 there. The branch census consumes both matching E2525 receipts and the live table-route trace.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_dispatch; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_dispatch.py` | `a94e22970047cad916c7fc43639924265a873e936ee2f2e4026d1e721481b466` |

## color_dispatch.py

```python
"""Replay the stock both-set color dispatcher through wrapper and normalization."""
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack, unpack, unpack_from
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a

from color_edges import EDGE_CALLS, KNOTS, R, clamp, contains, model
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
CALL, WRAPPER, STOP = 0x63ae5ce8, 0x63d90366, 0x63ae5cec
DISPATCHER, DISPATCHER_END = 0x63ad6480, 0x63ad6618
READER, READER_END, NORMALIZATION = 0x63ad5fb0, 0x63ad61aa, 0x63d9018a
STACK, SP = 0x12000000, 0x12000800
POINTER_A, POINTER_B = 0x645a3cb4, 0x645a5c48
OBJECT, MODE = 0x643349b8, 0x64338060
CODE = ((CALL, STOP), (WRAPPER, 0x63d90378), (0x635da098, 0x635da2c0),
        (0x63d90346, WRAPPER), (DISPATCHER, DISPATCHER_END), (0x63ad5db0, 0x63ad5e04),
        (0x63d8dcce, 0x63d8dcd6), (0x63d90206, 0x63d9020c), (0x63d90a3e, 0x63d90a64),
        (0x63d906fc, 0x63d9072c), (0x63d8e614, 0x63d8e61c), (0x63d8d77a, 0x63d8d788),
        (0x635d9b28, 0x635da034), (READER, READER_END), (0x63d115f8, 0x63d11606),
        (0x63d8df78, 0x63d8df86), (0x63d90234, 0x63d902c6), (0x63d90114, 0x63d90122),
        (NORMALIZATION, 0x63d901de), (0x63ad5a98, 0x63ad5b68), (0x63d906d4, 0x63d906fc),
        (0x63ac40c8, 0x63ac40fe), (0x63ac412c, 0x63ac415e), (0x63ac4194, 0x63ac4510))
DATA = ((0x635da318, 0x635da340), (DISPATCHER_END, 0x63ad6624),
        (0x63ad5e04, 0x63ad5e10), (POINTER_A, POINTER_A + 4), (POINTER_B, POINTER_B + 4),
        (OBJECT, OBJECT + 2), (MODE, MODE + 0x160), (SP - 1024, SP))
GPRS = tuple(0xface0000+i for i in range(1,12))
VFP = (a.UC_ARM_REG_D8, a.UC_ARM_REG_D9, a.UC_ARM_REG_D10)
VFP_VALUES = tuple(0x1234567887654321+i for i in range(3))
CHAIN = (WRAPPER,0x635da098,0x635da29c,0x63d90346,DISPATCHER,READER,0x63ad64b4,0x63ad65d8,
         0x63d9035a,0x635da2a6,0x63ad5db0,NORMALIZATION,0x63d9019e,0x63d90376)


def normalization(pair, bases, slopes, average):
    lane_a, lane_b = pair & 65535, pair >> 16
    thresholds = tuple(base + (lane_b*slope + 1024)//2048 for base,slope in zip(bases,slopes))
    assert tuple(sorted(set(thresholds))) == thresholds
    bucket = sum(lane_a >= threshold for threshold in thresholds)
    if bucket == 0:
        slope = slopes[0]
    elif bucket == len(slopes):
        slope = slopes[-1]
    elif average:
        slope = (slopes[bucket-1]+slopes[bucket]+1)//2
    else:
        left, right = thresholds[bucket-1:bucket+1]
        slope = ((right-lane_a)*slopes[bucket-1]+(lane_a-left)*slopes[bucket])//(right-left)
    return slope, min(bucket,len(slopes)-1), thresholds


def replay(image, word, aa, bb, reciprocal, average, knots, count, bases, slopes, observed):
    engine = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    engine.ctl_set_cpu_model(a.UC_CPU_ARM_CORTEX_A9)
    code_pages = {page for lo,hi in CODE for page in range(lo & ~4095,(hi+4095)&~4095,4096)}
    read_pages = {addr & ~4095 for addr in (POINTER_A,POINTER_B,OBJECT,MODE)}
    for page in sorted(code_pages | read_pages):
        engine.mem_map(page,4096,5 if page in code_pages else 1)
        engine.mem_write(page,image[page-BASE:page-BASE+4096])
    engine.mem_map(STACK,4096,3)
    engine.mem_write(OBJECT,bytes((1,0)))
    engine.mem_write(MODE,bytes((1,0,0,0,average<<7,0,0xa0|reciprocal)))
    engine.mem_write(MODE+0x1f,bytes((count,)))
    for offset, fmt, sequence in ((0x20,'H',aa),(0x48,'H',bb),(0x70,'H',knots),(0xe8,'H',slopes),(0x110,'I',bases)):
        engine.mem_write(MODE+offset,pack('<'+fmt*len(sequence),*sequence))
    fixtures = tuple((addr,engine.mem_read(addr,size)) for addr,size in ((OBJECT,2),(MODE,0x160),(POINTER_A,4),(POINTER_B,4)))
    engine.reg_write(a.UC_ARM_REG_FPEXC,1<<30)
    engine.reg_write(a.UC_ARM_REG_SP,SP)
    engine.reg_write(a.UC_ARM_REG_LR,STOP|1)
    engine.reg_write(R(0),word)
    for i,value in enumerate(GPRS,1):
        engine.reg_write(R(i),value)
    for register,value in zip(VFP,VFP_VALUES):
        engine.reg_write(register,value)

    expected = model(word&65535,aa,bb,reciprocal,knots,count)
    packed = expected['packed']
    slope,bucket,thresholds = normalization(packed,bases,slopes,average)
    path, calls, edge_calls, segments, reciprocals, observed_chain = [], [], [], [], [], []

    if observed:
        def code(vm,pc,width,_):
            assert contains(CODE,pc,width),hex(pc)
            path.append(pc)
            if pc in CHAIN:
                observed_chain.append(pc)
            if pc in (DISPATCHER, READER):
                assert vm.reg_read(R(0)) == word&65535
            if pc == 0x63ad6034:
                segments.append(vm.reg_read(R(5)))
            if pc == 0x63d90262:
                reciprocals.append(vm.reg_read(R(1)))
            if pc in EDGE_CALLS.values():
                edge_calls.append(pc)
            if pc == 0x63d90270:
                stack = vm.reg_read(a.UC_ARM_REG_SP)
                calls.append((*[vm.reg_read(R(i)) | vm.reg_read(R(i+1))<<32 for i in (0,2)],
                              *unpack('<3Q',vm.mem_read(stack,24))))
            if pc in (0x63ad64b4,0x63d9035a,NORMALIZATION):
                assert vm.reg_read(R(0)) == packed
            if pc == NORMALIZATION:
                assert vm.reg_read(R(1)) == 0
            if pc == 0x63d9019e:
                assert vm.reg_read(R(0)) == slope
                assert vm.mem_read(vm.reg_read(a.UC_ARM_REG_SP)+15,1)[0] == bucket

        def read(vm,access,addr,width,value,_):
            assert contains(DATA,addr,width) or (addr&~4095) in code_pages, (hex(vm.reg_read(a.UC_ARM_REG_PC)),hex(addr),width)

        def write(vm,access,addr,width,value,_):
            assert contains(((SP-1024,SP),),addr,width), (hex(vm.reg_read(a.UC_ARM_REG_PC)),hex(addr),width)

        engine.hook_add(u.UC_HOOK_CODE,code)
        engine.hook_add(u.UC_HOOK_MEM_READ,read)
        engine.hook_add(u.UC_HOOK_MEM_WRITE,write)

    engine.emu_start(CALL|1,STOP,count=4096)
    assert engine.reg_read(a.UC_ARM_REG_PC)==STOP and engine.reg_read(a.UC_ARM_REG_SP)==SP
    assert tuple(engine.reg_read(R(i)) for i in range(4,12))==GPRS[3:]
    assert tuple(engine.reg_read(R(i)) for i in range(1,4))==(word,word&65535,GPRS[1])
    assert tuple(engine.reg_read(register) for register in VFP)==VFP_VALUES
    assert all(engine.mem_read(addr,len(payload))==payload for addr,payload in fixtures)
    assert engine.reg_read(R(0))==packed, (hex(word),hex(engine.reg_read(R(0))),expected)
    if observed:
        assert tuple(observed_chain)==CHAIN,tuple(map(hex,observed_chain))
        assert segments==[expected['segment']]
        assert calls==expected['calls'], (calls,expected)
        assert edge_calls==[EDGE_CALLS[name] for name in expected['edges']]
        assert len(reciprocals)==3*reciprocal
    return expected, (slope,bucket,thresholds), path


EDGE_CASES = (
    ('hot_a_low',9600,(100,500,700,900),(2000,2400,2600,2800)),
    ('hot_b_high',9600,(1000,1500,2000,2500),(65000,64000,63000,62000)),
    ('cold_a_high',400,(56000,58000,62000,65000),(2000,2400,2800,3200)),
    ('cold_b_low',400,(2000,2500,3000,3500),(2400,1800,1200,400)),
    ('hot_both',9600,(1000,3000,4000,5000),(65000,63000,61000,59000)),
    ('cold_both',400,(56000,58000,62000,65000),(5000,4200,3000,400)),
)
REF_A, REF_B = (17500,12500,8500,6000),(6500,7300,7900,8400)
BASES, SLOPES = (5000,5600,9600,11400),(256,512,768,1024)


def cases():
    for name,value,aa,bb in (*EDGE_CASES,('reference',1600,REF_A,REF_B)):
        for probe in (value,value-1,value+1,800,1599,1600,1601,3199,3200,3201,6400,30000):
            for reciprocal,average in product((0,1),repeat=2):
                yield name,probe,aa,bb,reciprocal,average,KNOTS,4,BASES,SLOPES
    equality_a,equality_b = (1,200,300,65535),(65535,450,250,1)
    for probe,reciprocal,average in product((1,800,6400,65535),(0,1),(0,1)):
        yield 'endpoint_ties',probe,equality_a,equality_b,reciprocal,average,KNOTS,4,BASES,SLOPES
    for offset,reciprocal,average in product((-1,0,1),(0,1),(0,1)):
        middle = 8500-(7900*512+1024)//2048+offset
        yield 'slope_ties',1600,REF_A,REF_B,reciprocal,average,KNOTS,4,(5000,middle,9600,11400),SLOPES
    knots = tuple(50000-i*2300 for i in range(20))
    aa = tuple(3900+(i*811)%4919 for i in range(20))
    bb = tuple(16000-(i*743)%8111 for i in range(20))
    slopes = tuple(range(200,1000,40))
    bases = tuple(range(2500,12500,500))
    for count,probe,reciprocal,average in product((0,2,3,7,19,20,21,255),(1,1510,34000,65535),(0,1),(0,1)):
        yield 'count_clamps',probe,aa,bb,reciprocal,average,knots,count,bases[:max(3,min(20,count))],slopes[:max(3,min(20,count))]


def main():
    if not __debug__:
        raise RuntimeError('Assertions are required')
    assert u.__version__=='2.1.4'
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    assert unpack_from('<I',image,POINTER_A-BASE)==(OBJECT,)
    assert unpack_from('<I',image,POINTER_B-BASE)==(MODE,)
    index=Path(sys.argv[2])
    identity=verify_index(index)
    expected_edges=((CALL,WRAPPER),(0x63d90372,0x635da098),(0x635da2a2,0x63d90346),
                    (0x63d90356,DISPATCHER),(0x63ad64b0,READER),(0x635da2aa,0x63ad5db0),(0x63ad5ddc,NORMALIZATION))
    with sqlite3.connect(index.resolve().as_uri()+'?mode=ro', uri=True) as db:
        row=db.execute('select size,region,origins from function where va=?',(DISPATCHER,)).fetchall()
        assert row==[(428,'code','prologue')]
        for site,target in expected_edges:
            reply=db.execute('select callee_va,kind from call_edge where site_va=?',(site,)).fetchall()
            assert reply==[(target,'bl')],(hex(site),reply)

    digest=sha256()
    pcs, transitions = set(),set()
    examples = {}
    count = longest = 0
    for name,probe,*parameters in cases():
        word=0xbabe0000|probe
        expected, norm, trace = replay(image,word,*parameters,observed=True)
        control, control_norm, _ = replay(image,word,*parameters,observed=False)
        assert (expected,norm)==(control,control_norm)
        pcs.update(trace)
        transitions.update(zip(trace,trace[1:]))
        longest=max(longest,len(trace))
        key = ('reciprocal:' if parameters[2] else 'raw:') + '+'.join(expected['edges'])
        if expected['edges']:
            examples.setdefault(key,dict(input=probe,profile=name,raw=expected['raw'],
                                          corrected=expected['corrected'],final=hex(expected['packed']),slope=norm[0]))
        if name=='slope_ties':
            assert norm[1]==(2 if norm[2][1]<=8500 else 1)
        digest.update(repr((name,word,parameters,expected,norm)).encode())
        count+=1
    assert all(prefix+edge in examples for prefix in ('raw:','reciprocal:')
               for edge in ('hot_a_low','hot_b_high','cold_a_high','cold_b_low',
                            'hot_a_low+hot_b_high','cold_a_high+cold_b_low')),examples
    cs = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    reader = set(i.address for i in cs.disasm(image[READER-BASE:READER_END-BASE],READER))
    own_disassembly = list(cs.disasm(image[DISPATCHER-BASE:DISPATCHER_END-BASE],DISPATCHER))
    own = {i.address for i in own_disassembly}
    folder = Path(__file__).parent
    fallback_a = (folder / 'color_thresholds-a.json').read_bytes()
    assert fallback_a == (folder / 'color_thresholds-b.json').read_bytes()
    fallback = json.loads(fallback_a)
    assert fallback['index'] == identity and fallback['stock_sha256'] == IMAGE_SHA256
    fallback_edges = set(map(tuple, fallback['owner_transfers']))
    fallback_count = fallback['cases']
    assert fallback_count == 2560
    fallback_digest = sha256(fallback_a).hexdigest()
    union_edges = transitions | fallback_edges
    covered = {pc for edge in union_edges for pc in edge}
    assert len(own)==139 and own<=covered
    conditional = {'bne','blo','bge','beq','bgt','bhi','bls','bhs','bpl','bmi','ble','cbz','cbnz'}
    branches = {}
    for ins in own_disassembly:
        if ins.mnemonic.removesuffix('.w') in conditional:
            destinations = {int(ins.op_str.split('#')[-1],0),ins.address+ins.size}
            seen = {target for target in destinations if (ins.address,target) in union_edges}
            branches[hex(ins.address)] = dict(observed=[hex(pc) for pc in sorted(seen)],
                                             missing=[hex(pc) for pc in sorted(destinations-seen)])
    assert all(not branch['missing'] for branch in branches.values()),branches
    dispatcher_edges = [[hex(a),hex(b)] for a,b in sorted(transitions) if a in own and b in own]
    print(json.dumps(dict(cases=count,observed_runs=count,hook_free_runs=count,
                          max_instructions=longest,index=identity,row=row,stock_sha256=IMAGE_SHA256,
                          digest=digest.hexdigest(),reader_instructions=len(reader&pcs),
                          dispatcher_pcs=[hex(pc) for pc in sorted(own&pcs)],dispatcher_edges=dispatcher_edges,
                          corrections=examples,union_dispatcher_instructions=len(own&covered),
                          union_conditional_branches=branches,fallback_cases=fallback_count,
                          fallback_digest=fallback_digest),indent=2))


if __name__=='__main__':
    main()
```
