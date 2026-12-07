# E2539 — Scalar, SYNC and CAP-adjust YC coring coefficients

The original CalcCoring scalar call at `0x6399e70c` enters `0x63996f44`. The unique fixed index row starts six bytes later, at the prologue `0x63996f4a`. The preceding three Thumb instructions load and resolve the packaged pointer calculation. The eight stores build two identical triples of halfwords and repeat their tag byte. They leave the two padding bytes unchanged. The replay stops at caller continuation `0x6399e710` with the third, already narrowed halfword in r0. The destination contains unclamped triples. CalcCoring's later clamps are documented in [E2538](2538-avcam-yc-coring-clamp-publication-through-both-photographic-callers.md).

Let `g,t` be calibration bytes +0x19 and +0x1a and let `x,y` be source bytes +0x7e and +0x7d. The calibration constant and slope pairs are (+0x10,+0x11) and (+0x17,+0x18). With `s` equal to the second constant plus its slope times `y`, the native terms are the first constant plus its slope times `x`, `floor(1600*s / (1600+t*m))`, and `floor((1600+100*t)*s / (1600+t*m))` narrowed to 16 bits. The four stock table paths choose `m = 100,25,50,75`. All unsigned `g > 3` choose zero. The test corpus exhausts both byte axes, both extreme products and a nontrivial product. The formulas remain defined across the full byte-input domain. The common denominator is positive and the numerators fit 32 bits.

The original CalcCoring SYNC window at `0x6399e6e4` moves the prepared source and destination from r5 and r4, then calls `0x6399da5c` and returns to `0x6399e6ec`. Source modes 1 and 2 at +0x88 reach the numerical path because the unsigned word after subtracting one is at most one. All other modes take the diagnostic branch. The stock two-value band remap, all four band indices, both auxiliary indices, all six middle-table choices and the two separate four-term sums follow the layout established in [E2324](2324-avcam-yc-sync-coring-calibration-outputs.md). Each lane stores the low halfword even when its sum exceeds 65,535. The second full sum remains in r0. The other six stores publish four band-indexed halfwords and two band-indexed bytes. All 220 ordinary instruction starts execute through both direct entry and the original caller window.

The original ModulateCoringCAP adjustment window at `0x6399e4fa` narrows the prepared sum of r0 and r8, stores it at SP+0 and places zero at SP+4. It passes output+8, output+0, the source pointer and the low halfword of r7 in r0–r3. The BL at `0x6399e50e` enters `0x6399dd10` and the child returns to `0x6399e512`. The preparation uses nonzero upper words in the sum and r7. All priority routes from [E2288](2288-avcam-cap-coring-halfword-adjustment-and-interpolation.md) execute, including primary fixed add and interpolation replacement, fallback subtract, interpolation add, clear-and-subtract, secondary fixed add and identity. The two halfword writes are ordered as first lane, then second lane. The original caller's zero gate leaves the final subtraction disabled. Direct entry additionally varies the low byte of SP+4 with a nonzero high word and covers both sides of each lane's saturating subtraction. All 163 CAP-adjust instruction starts execute directly, with 145 reached through the original caller. The other 18 belong to the final reduction path at `0x6399de90..0x6399debc`.

Both curve-owning routines use an independent binary-search oracle. For a nondecreasing axis, equal keys advance past all tied knots. On a nonincreasing axis with distinct endpoints, equal keys stop at the first tie. An all-equal axis chooses the last ordinate for equality. The independent model takes the nearest signed adjustment with half-ties away from zero, interpreting the biased product as a signed 32-bit word and narrowing the resulting ordinate to u16. The fixtures include both monotonic orders, repeated knots, all-equal axes, endpoints, interior keys and wide signed CAP ordinate products. Arithmetic dependencies remain original code. No hook supplies memory values, a callee result or a substitute instruction. Each numerical fixture also runs in a separate emulator with neither code nor memory hooks registered. The observed profiles verify entry arguments and LR, the exact store widths and order and the actual divider arguments. Both profiles check destination canaries, native r0, unchanged inputs and calibration, continuation, SP and r4–r11. The CAP caller's two stack argument stores are included in the guarded state comparison.

Each extraction gives 87,658 observed returns and 87,658 hook-free controls. The receipt contains separate totals for the caller windows and direct entry.

| Routine | Caller cases | Direct cases | Ordinary starts covered |
| --- | ---: | ---: | ---: |
| Scalar | 7,605 | 7,605 | 57 |
| SYNC | 15,840 | 15,840 | 220 |
| CAP adjustment | 10,192 | 30,576 | 163 |

## Fixed-row accounting

The corrected index has one scalar code/prologue row (176 bytes) and no function record at its native alias. Its sole original caller edge targets the alias. [E2296](2296-avcam-calc-coring-scalar-route-and-bounded-triples.md) describes the arithmetic while granting its only grade to the CalcCoring parent at `0x6399e6ac`. E2538 upgrades that parent and grants no child credit. Searches of the fixed ledgers, exact address history and embedded manual credits at pinned upstream `3f861ca7` and topic `0940e768` show no grade for the scalar row at either revision.

E1851 granted the SYNC row LOCATED and E2324 advanced it to DECOMPILED in `16b3b364`, included via #677 (`134b1fb3`). [E2362](2362-avcam-batch13-function-accounting.md) explicitly lists that transition among the prior manual credits. CAP adjustment advanced from UNMAPPED to DECOMPILED in E2288 (`351f38f7`), whose S9R manual aggregate moved from 55,276 to 55,275 UNMAPPED and from 469 to 470 DECOMPILED. Later CAP parent evidence exercises this entry as a dependency and does not advance its grade. Both prior DECOMPILED grades apply at upstream and topic.

| Indexed S9R key | Size | Upstream | Topic | New grade |
| --- | ---: | --- | --- | --- |
| `0x63996f4a` | 176 | UNMAPPED | UNMAPPED | SPEC_READY |
| `0x6399da5c` | 692 | DECOMPILED | DECOMPILED | SPEC_READY |
| `0x6399dd10` | 456 | DECOMPILED | DECOMPILED | SPEC_READY |

The higher-level caller rows, scalar alias, shared arithmetic helpers and tags receive zero additional credit.

The admitted domain uses disjoint guarded output and prepared calibration records, ordinary SYNC modes 1 and 2, bands 0–3, auxiliary indices 0–1 and valid unsigned monotonic axes. It covers the numerical children through their native returns. Full photographic caller prologues, diagnostic logging behavior, camera calibration production and physical image response are outside this evidence.

Save the four support modules below next to the main verifier. The interpolation oracle models the unsigned halfword values and the signed divider arguments used by [E2514](2514-avcam-yc-byte-and-halfword-calibration-interpolators.md).

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in coring_triples; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `coring_triples.py` | `a99f76cd3327466c3e519177ff5086c558cfa7f701a51c5a7a50aa033f68d402` |

## coring_triples.py

```python
"""Verify three distinct fixed S9R coring function rows and their native returns."""
import json
from hashlib import sha256
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import cap
import scalar
import sync
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
TARGETS = (
    (scalar, 0x63996f4a, 176, 0x6399e6ac, 0x6399e70c, 57, 57),
    (sync, 0x6399da5c, 692, 0x6399e6ac, 0x6399e6e8, 220, 220),
    (cap, 0x6399dd10, 456, 0x6399ded8, 0x6399e50e, 163, 145),
)
CALL_SETUP = {
    0x6399e6e4: ("mov", "r0, r4"),
    0x6399e6e6: ("mov", "r1, r5"),
    0x6399e4fa: ("movs", "r3, #0"),
    0x6399e4fc: ("add", "r0, r8"),
    0x6399e4fe: ("uxth", "r0, r0"),
    0x6399e500: ("str", "r0, [sp]"),
    0x6399e502: ("str", "r3, [sp, #4]"),
    0x6399e504: ("add.w", "r0, r5, #8"),
    0x6399e508: ("mov", "r1, r5"),
    0x6399e50a: ("mov", "r2, r6"),
    0x6399e50c: ("uxth", "r3, r7"),
}
BOUNDARIES = {
    0x63996f7e: ("cmp", "r3, #3"),
    0x63996f80: ("bhi", "#0x63996fa8"),
    0x63996f82: ("tbb", "[pc, r3]"),
    0x6399da8a: ("ldr.w", "r1, [r5, #0x88]"),
    0x6399da8e: ("subs", "r3, r1, #1"),
    0x6399da90: ("cmp", "r3, #1"),
    0x6399da96: ("bhi.w", "#0x6399dc78"),
    0x6399dc76: ("b", "#0x6399dc92"),
    0x6399dc7e: ("bl", "#0x6393ff0c"),
    0x6399dd4a: ("tbb", "[pc, r3]"),
    0x6399de8e: ("beq", "#0x6399debe"),
}


def main(image, index):
    data = Path(image).read_bytes()
    assert __debug__ and len(data)==16674456 and sha256(data).hexdigest()==IMAGE_SHA256
    logical_digest = verify_index(index)
    decoder = Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def decode(lo,hi):
        return list(decoder.disasm(data[lo-BASE:hi-BASE],lo))

    def opname(pc):
        instruction = decode(pc,pc+4)[0]
        return instruction.mnemonic,instruction.op_str

    for pc,expected in (CALL_SETUP|BOUNDARIES).items():
        assert opname(pc)==expected, (hex(pc),opname(pc),expected)
    for address,value in [(scalar.SLOT,scalar.CAL),(sync.SLOT,sync.CAL),
                          *zip(cap.SLOTS,(cap.CAL,cap.KNOT))]:
        assert unpack_from("<I",data,address-BASE)==(value,)
    assert data[sync.BANDS-BASE:sync.BANDS-BASE+4]==bytes((0,1,1,0))
    assert data[0x6399db60-BASE:0x6399db64-BASE]==bytes((2,2,20,20))
    assert tuple(0x63996f86+2*x for x in data[0x63996f86-BASE:0x63996f8a-BASE]) == (
        0x63996f8a,0x63996f90,0x63996f96,0x63996f9c)
    assert tuple(0x6399dd4e+2*x for x in data[0x6399dd4e-BASE:0x6399dd57-BASE]) == (
        0x6399dd58,0x6399ddc4,0x6399ddc4,0x6399dd6c,0x6399dd84,
        0x6399ddc4,0x6399ddc4,0x6399ddc4,0x6399dd98)
    receipts = {}
    uri = Path(index).resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri,uri=True) as db:
        for module,key,size,parent,site,instructions,caller_instructions in TARGETS:
            entry = module.ENTRY
            assert db.execute("SELECT va,size,region,origins FROM function WHERE va IN (?,?)",
                              (key,entry)).fetchall()==[(key,size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va IN (?,?)",
                              (key,entry)).fetchall()==[(site,parent,"bl")]
            assert opname(site)==("bl",f"#{entry:#x}")
            assert module.CONTINUE==site+4
            ordinary = set()
            for lo,hi in module.CODE:
                if entry<=lo<key+size:
                    decoded = decode(lo,hi)
                    assert sum(i.size for i in decoded)==hi-lo
                    ordinary.update(i.address for i in decoded)
            assert len(ordinary)==instructions, (module.__name__,len(ordinary),instructions)
            receipts[module.__name__] = row = dict(key=f"{key:#x}",size=size,native_entry=f"{entry:#x}",
                                                   site=f"{site:#x}",parent=f"{parent:#x}")
            for profile in ("caller","direct"):
                observed, visits = module.verify(data, profile=="caller", True)
                control, no_visits = module.verify(data, profile=="caller", False)
                assert observed==control and not no_visits
                excluded = ordinary-visits
                expected_excluded = set()
                if module is cap and profile=="caller":
                    expected_excluded.update(i.address for i in decode(0x6399de90,0x6399debe))
                assert excluded==expected_excluded and visits<=ordinary, (
                    module.__name__,profile,[hex(pc) for pc in sorted(excluded)])
                assert len(visits)==(caller_instructions if profile=="caller" else instructions)
                observations = observed.get("counts", observed.get("observations"))
                row[profile] = dict(ordinary_instruction_starts=len(visits),
                                    observed_returns=observations["returns"],
                                    hook_free_returns=observations["returns"],
                                    **observed)
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical_digest,functions=receipts),
                     indent=2,sort_keys=True))


if __name__=="__main__":
    main(*sys.argv[1:])
```

## scalar.py

```python
"""Verify the original scalar YC coring child and its CalcCoring call."""
from collections import Counter
from hashlib import sha256
from itertools import chain,product

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
ENTRY, CALLER, CONTINUE = 0x63996f44, 0x6399e70c, 0x6399e710
DIV, SLOT, CAL = 0x635d9b28, 0x645a771c, 0x6449131d
OUT, INPUT, STACK, END = (0x24600000+i*4096 for i in range(4))
SP = STACK+2048
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((CALLER,CONTINUE),(ENTRY,0x63996f86),(0x63996f8a,0x63996fe6),(DIV,0x635d9d7a))


def verify(image, caller, observe):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {pc&~4095 for lo,hi in CODE for pc in range(lo,hi,2)}
    for page in sorted(pages|{SLOT&~4095}):
        vm.mem_map(page,4096,5 if page in pages else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page,prot in ((OUT,3),(INPUT,1),(STACK,3),(CAL&~4095,1)):
        vm.mem_map(page,4096,prot)
    visits, divs, writes = set(), [], []
    counts, digest = Counter(), sha256()

    def code(cpu,pc,width,_):
        assert any(lo<=pc<pc+width<=hi for lo,hi in CODE), hex(pc)
        if ENTRY<=pc<0x63996fe6:
            visits.add(pc)
        if pc==ENTRY:
            assert tuple(cpu.reg_read(r) for r in R[:2])==(OUT,INPUT)
            assert cpu.reg_read(arm.UC_ARM_REG_LR)==(stop|1)
        if pc==DIV:
            divs.append(tuple(cpu.reg_read(r) for r in R[:2]))

    def memory(_,kind,address,width,value,_opaque):
        if SP-200<=address<address+width<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert OUT<=address<address+width<=OUT+16
            writes.append((address-OUT,width,value))
        else:
            assert (INPUT<=address<address+width<=INPUT+0x7f
                    or CAL<=address<address+width<=CAL+0x1b
                    or address in (SLOT,0x63996fe8,0x63996fec)
                    or 0x63996f86<=address<address+width<=0x63996f8a), hex(address)

    if observe:
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)

    # Exhaust both byte axes, sampling the fallback tags through the full tuning
    # range and all 256 tags at tuning endpoints. Test zero and maximum
    # products as well as a nontrivial quotient.
    shapes = ((0,0,0,0,0,0),(255,255,255,255,255,255),(39,7,101,17,58,107))
    stop = CONTINUE if caller else END
    pairs = sorted(set(chain(product(range(5),range(256)),
                             product(range(256),(0,1,127,254,255)))))
    for (tag,tune),shape in product(pairs,shapes):
        a,b,c,d,x,y = shape
        calibration, source = bytearray(b"\x91"*4096), bytearray(b"\x7c"*4096)
        for offset,value in ((0x10,a),(0x11,b),(0x17,c),(0x18,d),(0x19,tag),(0x1a,tune)):
            calibration[(CAL&4095)+offset] = value
        source[0x7d],source[0x7e] = y,x
        output, stack = bytearray(b"\xad"*4096), bytes(b"\x81"*4096)
        for page,contents in ((CAL&~4095,calibration),(INPUT,source),(OUT,output),(STACK,stack)):
            vm.mem_write(page,bytes(contents))
        regs = [OUT,INPUT]+[0x7e570000+i for i in range(2,13)]
        for reg,value in zip(R,regs,strict=True):
            vm.reg_write(reg,value)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        divs.clear()
        writes.clear()
        vm.emu_start((CALLER if caller else ENTRY)|1,stop,count=500)
        factor = (100,25,50,75)[tag] if tag<4 else 0
        denominator = 1600+factor*tune
        a1 = a+b*x
        source_gain = c+d*y
        numerators = (1600*source_gain,(1600+100*tune)*source_gain)
        b1, raw_c = (n//denominator for n in numerators)
        c1 = raw_c%65536
        expected = ((6,1,tag),(0,2,a1),(2,2,b1),(14,1,tag),(8,2,a1),
                    (10,2,b1),(4,2,c1),(12,2,c1))
        if observe:
            assert writes==list(expected)
            assert divs==[(n,denominator) for n in numerators]
        for offset,width,value in expected:
            output[offset:offset+width] = value.to_bytes(width,"little")
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==c1 and [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
        assert vm.mem_read(OUT,4096)==output and vm.mem_read(INPUT,4096)==source
        assert vm.mem_read(CAL&~4095,4096)==calibration
        assert vm.mem_read(STACK,1848)==stack[:1848] and vm.mem_read(SP,2048)==stack[2048:]
        counts["returns"]+=1
        counts["ordered_stores"]+=len(expected)
        counts["divisions"]+=len(numerators)
        counts["third_narrowed"]+=raw_c>65535
        digest.update(repr((tag,tune,shape,bytes(vm.mem_read(OUT,16)),vm.reg_read(R[0]))).encode())
    return dict(counts=dict(counts),trace_sha256=digest.hexdigest()), visits
```

## sync.py

```python
"""Replay stock YC SYNC coring on initialized private calibration arrays."""
from collections import Counter
from hashlib import sha256
from itertools import product
from struct import pack_into, unpack_from

from curve import curve

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, INIT, BRACKET, INTERP, DIV = 0x6399da5c, 0x63d40d10, 0x63d40d20, 0x63948988, 0x635d9da0
CAL, SLOT, BANDS = 0x644248a8, 0x645a9af4, 0x63f2cc73
OUT, INPUT, STACK, END = (0x24700000+i*4096 for i in range(4))
SP = STACK+2048
CALLER, CONTINUE = 0x6399e6e4, 0x6399e6ec
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((CALLER,CONTINUE),(ENTRY,0x6399db60),(0x6399db64,0x6399dc78),(0x6399dc92,0x6399dd00),(INIT,0x63d40daa),
        (INTERP,0x63948a24),(0x635d9b28,0x635da022))
MASK = 65535


def middle(mode, gate, group):
    if mode==9:
        return 0x37a,0x3e0,0x396
    if not gate:
        return 0x10,0x7c,0x5c
    if mode in (2,3):
        return 0xce4,0xcfc,0xcf4
    if group in (2,3):
        return 0xc16,0xc2e,0xc26
    if group in (4,5):
        return 0xe90,0xea8,0xea0
    return 0xb48,0xb60,0xb58


def verify(data, caller, observe):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {p for lo,hi in CODE for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}
    for p in sorted(pages|{SLOT&~4095,BANDS&~4095}):
        vm.mem_map(p,4096,5 if p in pages else 1)
        vm.mem_write(p,data[p-BASE:p-BASE+4096])
    vm.mem_map(CAL&~4095,8192,1)
    for p in (OUT,INPUT,STACK):
        vm.mem_map(p,4096,3 if p!=INPUT else 1)
    seen, divisions, stores = [], [], []
    counts = Counter()
    visited = set()
    digest = sha256()

    def call(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if any(lo <= pc < hi for lo,hi in CODE[1:4]):
            visited.add(pc)
        if pc == ENTRY:
            assert tuple(cpu.reg_read(r) for r in R[:2]) == (OUT, INPUT)
            assert cpu.reg_read(arm.UC_ARM_REG_LR) == ((CONTINUE if caller else END) | 1)
        if pc in (INIT,BRACKET,INTERP,DIV):
            args = tuple(cpu.reg_read(reg) for reg in R[:3 if pc==BRACKET else 2])
            (divisions if pc==DIV else seen).append(args if pc==DIV else (pc,args))

    def memory(cpu, kind, addr,size,value,_):
        if SP-512<=addr<addr+size<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert OUT<=addr<addr+size<=OUT+16,hex(addr)
            stores.append((addr-OUT,size,value&((1<<(size*8))-1)))
        else:
            assert (CAL<=addr<addr+size<=CAL+0x1400 or INPUT<=addr<addr+size<=INPUT+0xa6
                    or addr==SLOT or BANDS<=addr<addr+size<=BANDS+4
                    or 0x6399dd00<=addr<addr+size<=0x6399dd10
                    or 0x6399db60<=addr<addr+size<=0x6399db64),hex(addr)

    if observe:
        vm.hook_add(u.UC_HOOK_CODE,call)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    routes = ((0,0,0),(2,0,0),(3,1,0),(9,0,0),(9,255,3),
              (0,1,2),(0,255,3),(0,1,4),(0,255,5),(4,1,6),(255,0,0))
    for band,aux,backwards,route,scale in product((0,1,2,3),(0,1),range(5),routes,(1,181)):
        m,gate,g = route
        off = middle(*route)
        rows = ((8*(0x23e+(0,1,1,0)[band]),8*(0x25e+band),8*(0x24f+band),4,0x94),
                (*off,4,0x70),
                (8*(0xaa+aux),8*(0x10a+aux),8*(0xfa+aux),4,0x76),
                (0x5d0+12*aux,0x990+12*aux,0x8d0+12*aux,6,0x72))
        cal = bytearray([0xa6])*8192
        baseoff = CAL&4095
        outputs = [(10,2,0x890+2*band),(2,2,0x810+2*band),(12,2,0x8ae+2*band),
                   (4,2,0x82e+2*band),(14,1,0x11e0+band),(6,1,0x11d0+band)]
        expected_tail=[]
        for i,(other,width,from_off) in enumerate(outputs):
            value=41+i*23+band
            pack_into("<H" if width==2 else "<B",cal,baseoff+from_off,value)
            expected_tail.append((other,width,value))
        series=[]
        for j,(ko,yo,zo,n,field) in enumerate(rows):
            knot = [11+j*4+i*(17+j*2) for i in range(n)]
            if backwards in (2,3):
                knot[2] = knot[1]
            if backwards in (1,3):
                knot.reverse()
            if backwards == 4:
                knot = [knot[1]]*n
            if scale == 181 and backwards in (0,1):
                knot = [i * (65535 // (n-1)) for i in range(n)]
                if backwards == 1:
                    knot.reverse()
            y = [(88+3*j+9*i)*scale for i in range(n)]
            z = [(341-11*j-21*i)*scale for i in range(n)]
            for o,values in ((ko,knot),(yo,y),(zo,z)):
                pack_into("<"+"H"*n,cal,baseoff+o,*values)
            series.append((knot,y,z))
        vm.mem_write(CAL&~4095,bytes(cal))
        for mode,sample in product((1,2),(-2,0,1,2,3,4,5,6,8)):
            source = bytearray([0xb4])*4096
            for o,v in ((4,m),(0x24,g),(0x88,mode)):
                pack_into("<I",source,o,v)
            for o,v in ((0x96,gate),(0xa4,band),(0xa5,aux)):
                source[o]=v
            expected_calls = [(INIT,(SP-136+o,n)) for o,n in ((0x4c,4),(0x38,4),(0x24,4),(0x10,6))]
            expected_div = []
            low, high = 0,0
            for j,((ko,yo,zo,n,field),(knot,y,z)) in enumerate(zip(rows,series,strict=True)):
                key = 0 if sample<0 else min(65535, sorted(knot)[min(sample,n-1)]+(3 if sample in (1,4,6) else 0))
                pack_into("<H",source,field,key)
                sp = SP-136+(0x4c,0x38,0x24,0x10)[j]
                expected_calls.extend(((BRACKET,(sp,CAL+ko,key)),(INTERP,(sp,CAL+yo)),(INTERP,(sp,CAL+zo))))
                a, da = curve(knot,y,key)
                b, db = curve(knot,z,key)
                high+=a
                low+=b
                expected_div.extend(da+db)
            expected = [(8,2,high&MASK),(0,2,low&MASK),*expected_tail]
            output = bytearray([0xd5])*4096
            vm.mem_write(OUT,bytes(output))
            vm.mem_write(INPUT,bytes(source))
            stack = bytes([0xb9])*4096
            vm.mem_write(STACK,stack)
            saved = [0x52421000+i for i in range(8)]
            if caller:
                saved[:2] = [OUT,INPUT]
            for r,v in zip(R[4:12],saved):
                vm.reg_write(r,v)
            for r,v in ((R[0],0x14721000 if caller else OUT),(R[1],0x25721000 if caller else INPUT),(arm.UC_ARM_REG_SP,SP),(arm.UC_ARM_REG_LR,END|1)):
                vm.reg_write(r,v)
            stores.clear()
            seen.clear()
            divisions.clear()
            stop = CONTINUE if caller else END
            vm.emu_start((CALLER if caller else ENTRY)|1,stop,count=3000)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert vm.reg_read(R[0])==low and [vm.reg_read(r) for r in R[4:12]]==saved
            if observe:
                assert seen==expected_calls,(seen,expected_calls)
                assert divisions==expected_div,(divisions,expected_div)
                assert stores==expected,(stores,expected)
            for o,w,v in expected:
                pack_into("<H" if w==2 else "<B",output,o,v)
            assert vm.mem_read(OUT,4096)==output and vm.mem_read(INPUT,4096)==source
            assert vm.mem_read(CAL&~4095,8192)==cal
            assert vm.mem_read(STACK,1536)==stack[:1536] and vm.mem_read(SP,2048)==stack[2048:]
            counts["returns"]+=1
            counts["brackets"]+=4
            counts["interpolators"]+=8
            counts["divisions"]+=len(expected_div)
            counts["narrowed"]+=int(high>MASK)+int(low>MASK)
            counts[f"middle_{off[0]:x}"]+=1
            digest.update(repr((band,aux,backwards,route,mode,sample,scale,bytes(vm.mem_read(OUT,16)),vm.reg_read(R[0]))).encode())
    return dict(image=SHA,counts=dict(counts),trace_sha256=digest.hexdigest()), visited
```

## cap.py

```python
"""Replay original CAP coring with independently modeled private curves."""
from collections import Counter
from hashlib import sha256
from itertools import product
from struct import pack_into

from curve import curve

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, BRACKET, INTERP, DIV, INIT = 0x6399dd10,0x63d40d20,0x63948988,0x635d9da0,0x63d40d10
CAL, KNOT = 0x64422748, 0x64332340
SLOTS = (0x645a3298,0x645aa864)
OUT, INPUT, STACK, END = (0x24700000+i*4096 for i in range(4))
SP = STACK+0x800
CALLER, CONTINUE = 0x6399e4fa, 0x6399e512
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((CALLER,CONTINUE),(ENTRY,0x6399dd4e),(0x6399dd58,0x6399decc),(INIT,0x63d40daa),(INTERP,0x63948a24),(0x635d9b28,0x635da022))
MASK = 0xffff


def verify(image, caller, observe):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_pages={page for lo,hi in CODE for page in range(lo&~4095,((hi-1)&~4095)+1,4096)}
    for page in sorted(code_pages|{s&~4095 for s in SLOTS}):
        vm.mem_map(page,4096,5 if page in code_pages else 1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for addr in (CAL,KNOT,INPUT,OUT,STACK):
        vm.mem_map(addr&~4095,4096,3 if addr in (OUT,STACK) else 1)
    writes, calls, args_seen = [], [], []
    digest = sha256()
    counts = Counter()
    visited = set()

    def code(cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE) and pc!=0x63948a12, hex(pc)
        if ENTRY<=pc<0x6399decc:
            visited.add(pc)
        if pc == ENTRY:
            assert tuple(cpu.reg_read(r) for r in R[:3]) == (OUT+8, OUT, INPUT)
            assert cpu.reg_read(arm.UC_ARM_REG_LR) == ((CONTINUE if caller else END) | 1)
        if pc in (INIT,BRACKET,INTERP,DIV):
            argc = 3 if pc==BRACKET else 2
            pair = tuple(cpu.reg_read(reg) for reg in R[:argc])
            (args_seen if pc==DIV else calls).append(pair if pc==DIV else (pc,pair))

    def memory(cpu,kind,addr,size,value,_):
        if SP-600<=addr<addr+size<=SP+8:
            return
        if kind==u.UC_MEM_WRITE:
            assert addr in (OUT+8,OUT) and size==2
            writes.append((addr,value&MASK))
        else:
            assert (CAL<=addr<addr+size<=CAL+0x450 or KNOT<=addr<addr+size<=KNOT+6
                    or INPUT<=addr<addr+size<=INPUT+0x98 or addr in SLOTS
                    or addr in (0x6399decc,0x6399ded0,0x6399ded4)
                    or 0x6399dd4e<=addr<addr+size<=0x6399dd57),hex(addr)

    if observe:
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    modes = [(n,0,0,0,0,0) for n in range(1,10)]
    modes.extend((n,u,v,w,f,g) for n,u,v,w,f,g in
                 ((0,9,0,0,0,0),(10,12,0,0,0,0),(2,8,0,0,0,0),(6,0,4,0,0,0),
                  (7,0,9,0,0,0),(8,0,2,0,0,0),(0,0,0,1,1,0),(0,0,0,1,0,5),
                  (0,0,0,1,0,4),(0,0,0,0,1,5),(0xffffffff,0,0,0,0,0),
                   (1,8,4,1,1,5),(9,9,2,1,1,5),(0,9,2,1,1,5),(0,8,2,1,1,5),
                   (0,0,2,1,1,5),(0,0,9,1,1,5)))
    for axis,big,zero_clear in product(range(7),(False,True),(False,True)):
        ascending = axis not in (0,4)
        cal = bytearray([0xa3])*4096
        prim = (10,44,101) if ascending else (101,44,10)
        kx = (18,60) if ascending else (60,18)
        ky = (22,66) if ascending else (66,22)
        px,py = (90,51,160),(201,760,141)
        vx,vy = (29,92),(180,55)
        if axis in (2,3,4):
            prim = (10,10,101) if axis == 2 else ((44,44,44) if axis == 3 else (101,44,44))
            kx,ky = (18,18),(22,22)
        if axis in (5,6):
            prim,kx,ky = (0,64000,65535),(0,65535),(0,65535)
            px,py,vx,vy = (0,65535,3),(65535,1,7),(0,65535),(65535,0)
            if axis == 6:
                prim,kx,ky = prim[::-1],kx[::-1],ky[::-1]
        values = {0x43e:23,0x43c:52,0x442:301,0x440:19,0x446:65529,0x444:7,
                  0x44a:183,0x448:117,0x400:33 if zero_clear else 0,0x3fe:44,0x30a:150,0x308:62}
        for off,val in values.items():
            pack_into("<H",cal,(CAL&4095)+off,val)
        for off,series in ((0x174,px),(0x16e,py),(0x414,kx),(0x418,vx),(0x40c,ky),(0x410,vy)):
            pack_into("<"+"H"*len(series),cal,(CAL&4095)+off,*series)
        knot = bytearray([0x39])*4096
        pack_into("<3H",knot,KNOT&4095,*prim)
        vm.mem_write(CAL&~4095,bytes(cal))
        vm.mem_write(KNOT&~4095,bytes(knot))
        for mode,key,gate in product(modes,(0,10,18,21,33,39,44,60,66,100,101,32768,64000,65535),((0,) if caller else (0,1,255))):
            a,b = (65519,65515) if big else (22,41)
            ix,iy,expected_div = a,b,[]
            main,m38,m18,m28,m54,m58 = mode
            ctx = bytearray([0x79])*4096
            for off,val in zip((0x34,0x38,0x18,0x28,0x54,0x58),mode,strict=True):
                pack_into("<I",ctx,off,val)
            pack_into("<H",ctx,0x94,key)
            path = "identity"
            observed_calls = [(INIT,(SP-60,3)),(INIT,(SP-80,2)),(INIT,(SP-100,2))]
            if main in (1,4,5):
                off = {1:0x43c,4:0x440,5:0x444}[main]
                ix,iy = (a+values[off+2])&MASK,(b+values[off])&MASK
                path = "fixed-add"
            elif main == 9:
                ix,dx = curve(prim,px,key)
                iy,dy = curve(prim,py,key)
                expected_div = dx+dy
                observed_calls += [(BRACKET,(SP-60,KNOT,key)),(INTERP,(SP-60,CAL+0x174)),
                                   (INTERP,(SP-60,CAL+0x16e))]
                path = "replace"
            elif m38 in (9,12):
                ix,iy = max(0,a-values[0x400]),max(0,b-values[0x3fe])
                path = "subtract"
            elif m38 == 8 or (m18 not in (2,4,9) and m28 and m54==1):
                x,dx = curve(kx,vx,key)
                y,dy = curve(ky,vy,key)
                ix,iy = (a+x)&MASK,(b+y)&MASK
                expected_div = dx+dy
                observed_calls += [(BRACKET,(SP-80,CAL+0x414,key)),(BRACKET,(SP-100,CAL+0x40c,key)),
                                   (INTERP,(SP-80,CAL+0x418)),(INTERP,(SP-100,CAL+0x410))]
                path = "interpolate-add"
            elif m18 in (4,9) or (m18!=2 and m28 and m58==5):
                ix,iy = (0 if values[0x400] else a),max(0,b-values[0x3fe])
                path = "clear-and-subtract"
            elif m18 == 2:
                ix,iy = (a+values[0x44a])&MASK,(b+values[0x448])&MASK
                path = "secondary-fixed-add"
            if gate:
                ix,iy = max(0,ix-values[0x30a]),max(0,iy-values[0x308])
            expected = bytearray([0xad])*4096
            pack_into("<H",expected,8,ix)
            pack_into("<H",expected,0,iy)
            vm.mem_write(OUT,b"\xad"*4096)
            vm.mem_write(INPUT,bytes(ctx))
            stack=bytearray([0x91])*4096
            pack_into("<II",stack,0x800,0x895a0000|b,0x8ada1100|gate)
            vm.mem_write(STACK,bytes(stack))
            regs = [OUT+8,OUT,INPUT,a]+[0x11442200+n for n in range(4,13)]
            if caller:
                regs[0] = 0x12670000 + b - 17
                regs[5:9] = [OUT,INPUT,0x52670000 | a,17]
                pack_into("<II",stack,0x800,b,0)
            for reg,val in zip(R,regs,strict=True):
                vm.reg_write(reg,val)
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,END|1)
            writes.clear()
            calls.clear()
            args_seen.clear()
            stop = CONTINUE if caller else END
            vm.emu_start((CALLER if caller else ENTRY)|1,stop,count=600)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert [vm.reg_read(reg) for reg in R[4:12]]==regs[4:12]
            return_word = SP-100
            if path == "replace":
                return_word = curve(prim,py,key)[0]
            elif path == "interpolate-add":
                return_word = curve(ky,vy,key)[0]
            assert vm.reg_read(R[0])==return_word, (path, key, hex(vm.reg_read(R[0])), hex(return_word))
            assert vm.mem_read(OUT,4096)==expected,(mode,key,gate,ascending,big,zero_clear, path,ix,iy,writes)
            assert vm.mem_read(INPUT,4096)==ctx
            assert vm.mem_read(STACK,0x710)==stack[:0x710] and vm.mem_read(SP,0x800)==stack[0x800:]
            if observe:
                assert calls==observed_calls,(calls,observed_calls)
                assert args_seen==expected_div,(mode,key,ascending,path,args_seen,expected_div)
                assert writes==[(OUT+8,ix),(OUT,iy)],writes
            counts[path]+=1
            counts["returns"]+=1
            counts["divides"]+=len(expected_div)
            digest.update(repr((axis,big,zero_clear,mode,key,gate,bytes(vm.mem_read(OUT,10)),vm.reg_read(R[0]))).encode())
        assert vm.mem_read(CAL&~4095,4096)==cal and vm.mem_read(KNOT&~4095,4096)==knot
    return dict(image=SHA,observations=dict(counts),trace_sha256=digest.hexdigest()), visited
```

## curve.py

```python
"""Model YC unsigned halfword interpolation against a monotonic unsigned axis."""
from bisect import bisect_left, bisect_right


def curve(knots, ords, key):
    """Return the u16 ordinate and original signed divider argument words."""
    ascending = knots[0] <= knots[-1]
    index = bisect_right(knots, key) if ascending else bisect_left(tuple(-x for x in knots), -key)
    if index == 0:
        return ords[0], []
    if index == len(knots):
        return ords[-1], []
    low, high = (index-1, index) if ascending else (index, index-1)
    span = knots[high] - knots[low]
    delta = ords[high] - ords[low]
    biased = (key-knots[low])*delta
    biased += (span//2) if delta >= 0 else -(span//2)
    raw = biased % 2**32
    signed = (raw+2**31)%2**32-2**31
    step = (abs(signed)//span)*(-1 if signed < 0 else 1)
    return (ords[low]+step)%65536, [(raw,span)]
```
