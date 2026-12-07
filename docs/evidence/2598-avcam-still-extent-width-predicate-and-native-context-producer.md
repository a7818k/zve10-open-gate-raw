# E2598 — Still-image width predicate from context production through extent selection

The original width-choice predicate is the 88-byte fixed S9R row `0x638aed1c`, whose first native instruction is at `0x638aed18`. Its four indexed incoming BLs link the predicate to the still-image extent routine and the routine that prepares its context. The paired replay verifies the complete ordinary local predicate, the context publication, and the original selector-0 geometry return. Propose **DECOMPILED → SPEC_READY** for the predicate alone. [E1899](1899-avcam-still-extent-selector-routes.md) · [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md)

## Predicate and geometry

For valid argument indices 0–5, the native predicate yields one exactly when context u32 +0x200 equals nine, the argument index is two or four, and the u32 at feature record +0x20 exceeds one. It otherwise yields zero. The stock slot `0x645a3998` provides feature record address `0x64330a94`. The two context input fields, the feature word, and the positive geometric dimensions are private staged data. Stock instructions, pointer slot and branch table are loaded from the hash-checked static image. No external provider is used in this replay.

The original context producer at `0x63d21512` reads argument index from context +0x6fd8, calls the predicate at `0x63d21522` and stores its result at context +0x6c44. The verifier then enters the extent routine at `0x638df920` with selector zero and carries that actual stored word unchanged into the call. A produced one selects alternate width from context +0x21c. A produced zero also permits the original internal tests if context +0x6fd8 is two, four or five. In that case the parent tests indices five, two and four at `0x638df982`, `0x638df990` and `0x638df99e`, with early exit on a true result. At the final site a true result is unreachable because reaching it requires the preceding index-two test to be false and the two indices have the same predicate. When every test fails or none is needed the parent selects the baseline width from record +0. The width is rounded up to 64 and stored at record +0x34. The original rounds baseline u16 height at record +2 up to 128, stores it at +0x36, and returns it in r0. The fixture widths and heights are positive and their aligned outputs fit u16.

Per extraction, 450 observed and 450 hook-free fixture pairs each execute the context producer and the complete native selector-zero return. In each build, the observed runs cover all 26 ordinary predicate instruction starts and 1,062 predicate returns through the four original BLs, with both predicate outcomes and exact ordered publication stores. Boundary cases include feature word zero, one, two, 0x10001 and 0xffffffff, and context +0x200 values immediately below and above nine and with matching low halfwords. Geometry crosses exact and adjacent rounding boundaries. Both profiles verify full private output and context bytes and SP/callee-saved registers. The hook-free runs independently check each result and complete post-state. The predicate diagnostic path and live mode reachability remain outside the scope.

## Residual selectors and ownership

The corrected index confirms that original selector 9 at `0x638dfaf4` and selector 13 at `0x638dfb60` both call the 226-byte size lookup `0x638df004`. That lookup branches to a separate size provider at `0x638df0a8`. [E2343](2343-avcam-still-extent-lookup-output-and-margin-rounding.md) already checks the original prefix through the provider boundary and the independent post-provider geometry with supplied pairs. An original association between its selected key and returned dimensions remains missing, so these two selectors retain their prior scope. There is no new credit for the 660-byte extent owner, the lookup, the context producer or the [E1810](1810-avcam-still-raw-size-pairs-and-alignment.md)/[E2595](2595-avcam-still-raw-reference-dimensions-in-five-callers.md) child. [E2343](2343-avcam-still-extent-lookup-output-and-margin-rounding.md) · [E2346](2346-avcam-still-image-extent-table-and-record-selection.md) · [E2595](2595-avcam-still-raw-reference-dimensions-in-five-callers.md)

At both `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and `3a295297b1e25db37cad5a5d1b67983db59e9ed8`, the structured ledger audit finds one exact predicate owner, the DECOMPILED row in `linked-decompiled-functions-1.jsonl` line 803. [E7023](7023-avcam-linked-decompiled-contracts-batch-1.md) booked the ledger batch in `d42c3e2ebbab353909d36a872890e7e7b9c60bcc`. The audit includes native and odd Thumb aliases, decimal keys, and raw and historic ledger digests. The distinct setter is already SPEC_READY in `linked-functions-1.jsonl` line 1230. [E1853](1853-avcam-still-extent-and-face-records.md) and [E1899](1899-avcam-still-extent-selector-routes.md) manually booked and upgraded the extent parent to DECOMPILED. E2343 separately booked the lookup LOCATED. The proposed S9R delta is D−1/S+1. [E1853](1853-avcam-still-extent-and-face-records.md) · [E1899](1899-avcam-still-extent-selector-routes.md) · [E2343](2343-avcam-still-extent-lookup-output-and-margin-rounding.md)

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in still_extent_predicate; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `still_extent_predicate.py` | `d4cd188726e0ce39506d94ccd87cd255d838705df19a4e67a49f673b45f11af1` |

## still_extent_predicate.py

```python
"""Verify the still extent width-choice predicate and the original selector-0 return."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE, ENTRY, KEY, END = 0x635c6000, 0x638aed18, 0x638aed1c, 0x638aed74
PARENT, SETTER, SETTER_KEY = 0x638df920, 0x63d21512, 0x63d21516
SLOT, GLOBAL = 0x645a3998, 0x64330a94
CTX, DEST, STACK, RET = 0x14000000, 0x14010000, 0x14020000, 0x14030000
SP = STACK + 0x800
REG = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
PRESERVED = (*REG[4:12],arm.UC_ARM_REG_SP)
GATE = ((ENTRY,0x638aed4c),(0x638aed5c,0x638aed64))
PRODUCER = ((SETTER,0x63d2152a),*GATE)
EXTENT = ((PARENT,0x638df932),(0x638df958,0x638df9b2),(0x638df9c6,0x638df9cc),
          (0x638df9e0,0x638df9e8),(0x638dfb84,0x638dfb96),
          (0x63cbb0ce,0x63cbb0da),(0x63d3258e,0x63d3259a),*GATE)
SITES = {0x638df982:(PARENT,5),0x638df990:(PARENT,2),
         0x638df99e:(PARENT,4),0x63d21522:(SETTER_KEY,None)}


def predicate(scene, selector, feature):
    return int(scene==9 and selector in (2,4) and feature>1)


def align(value, multiple):
    return ((value+multiple-1)//multiple)*multiple


def replay(image, scene, selector, feature, dimensions, observe):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    executable={lo&-4096 for lo,hi in (*PRODUCER,*EXTENT)}
    for page in sorted(executable | {SLOT&-4096, GLOBAL&-4096}):
        vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if page in executable else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_write(GLOBAL+0x20,pack("<I",feature))
    vm.mem_map(CTX,0x7000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(DEST,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(RET,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    width,height,alternate=dimensions
    ctx=bytearray(b"\xa5"*0x7000)
    out=bytearray(b"\xa5"*4096)
    for off,value in ((0x200,scene),(0x21c,alternate),(0x6fd8,selector)):
        pack_into("<I",ctx,off,value)
    pack_into("<2H",out,0,width,height)
    vm.mem_write(CTX,bytes(ctx))
    vm.mem_write(DEST,bytes(out))
    visited,calls,returns,writes,states=set(),[],[],[],[]
    phase=PRODUCER

    def trace(c,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in phase),(hex(pc),scene,selector,feature)
        if any(lo<=pc<hi for lo,hi in GATE):
            visited.add(pc)
        if pc==ENTRY:
            site=(c.reg_read(arm.UC_ARM_REG_LR)&-2)-4
            assert c.reg_read(REG[0])==CTX and site in SITES
            calls.append((site,c.reg_read(REG[1])))
            states.append(tuple(c.reg_read(r) for r in PRESERVED))
        if pc in (site+4 for site in SITES):
            assert states.pop()==tuple(c.reg_read(r) for r in PRESERVED)
            returns.append(c.reg_read(REG[0]))

    def store(c,access,address,size,value,_):
        if SP-0x40<=address<address+size<=SP:
            return
        writes.append((address,size,value&((1<<(8*size))-1)))

    def run(entry,args):
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        for i,reg in enumerate(REG):
            vm.reg_write(reg,args[i] if i<len(args) else 0x25980000+i)
        baseline=tuple(vm.reg_read(r) for r in PRESERVED)
        vm.emu_start(entry|1,RET,count=180)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
        assert tuple(vm.reg_read(r) for r in PRESERVED)==baseline
        return vm.reg_read(REG[0])

    if observe:
        vm.hook_add(u.UC_HOOK_CODE,trace)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    outer=predicate(scene,selector,feature)
    assert run(SETTER,(CTX,))==outer
    pack_into("<I",ctx,0x6c44,outer)
    assert vm.mem_read(CTX,0x7000)==ctx and vm.mem_read(DEST,4096)==out
    # Carry the actual produced field unchanged into the original extent entry.
    phase=EXTENT
    route=[] if outer or selector not in (2,4,5) else [5,2]
    if route and not predicate(scene,2,feature):
        route.append(4)
    selected=outer or any(predicate(scene,s,feature) for s in route)
    pair=(align(alternate if selected else width,64),align(height,128))
    assert run(PARENT,(0,CTX,DEST))==pair[1]
    pack_into("<2H",out,0x34,*pair)
    assert vm.mem_read(DEST,4096)==out and vm.mem_read(CTX,0x7000)==ctx
    assert vm.mem_read(GLOBAL+0x20,4)==pack("<I",feature)
    expect=[(0x63d21522,selector),*zip((0x638df982,0x638df990,0x638df99e),route)]
    if observe:
        assert calls==expect and returns==[predicate(scene,s,feature) for _,s in expect]
        assert writes==[(CTX+0x6c44,4,outer),(DEST+0x34,2,pair[0]),(DEST+0x36,2,pair[1])]
    return visited,pair,[(hex(site),s,predicate(scene,s,feature)) for site,s in expect]


def main():
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    assert image[SLOT-BASE:SLOT-BASE+4]==pack("<I",GLOBAL)
    identity=verify_index(sys.argv[2])
    model=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for key,size in ((KEY,88),(PARENT,660),(SETTER_KEY,20),(0x638df004,226)):
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(key,)).fetchone()==(size,"code","prologue")
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",(ENTRY,)).fetchall()==[(site,owner,"bl") for site,(owner,_) in SITES.items()]
        assert db.execute("SELECT site_va,callee_va,kind FROM call_edge WHERE site_va IN (0x638dfaf4,0x638dfb60,0x638df0a8) ORDER BY site_va").fetchall()==[(0x638df0a8,0x635dd5a8,"bl"),(0x638dfaf4,0x638df004,"bl"),(0x638dfb60,0x638df004,"bl")]
    for site in SITES:
        instruction,=model.disasm(image[site-BASE:site-BASE+4],site)
        assert (instruction.mnemonic,instruction.op_str)==("bl",f"#{ENTRY:#x}")
    visited,summary=set(),Counter()
    for scene,selector,feature,dimensions in product(
            (0,8,9,10,0x10009),range(6),(0,1,2,0x10001,0xffffffff),
            ((1920,1024,2112),(1921,1025,2113),(1983,1151,2047))):
        seen,pair,calls=replay(image,scene,selector,feature,dimensions,True)
        _,control,control_calls=replay(image,scene,selector,feature,dimensions,False)
        assert (pair,calls)==(control,control_calls)
        visited |= seen
        for site,s,result in calls:
            summary[f"{site}:r1={s}:r0={result}"]+=1
    assert visited=={i.address for lo,hi in GATE for i in model.disasm(image[lo-BASE:hi-BASE],lo)}
    print(json.dumps({"image_sha256":IMAGE_SHA256,"logical_index_sha256":identity,
        "row":{"va":hex(KEY),"entry":hex(ENTRY),"index_size":END-KEY,
               "row_sha256":sha256(image[KEY-BASE:END-BASE]).hexdigest(),
               "body_sha256":sha256(image[ENTRY-BASE:END-BASE]).hexdigest()},
        "ordinary_instruction_starts":len(visited),"fixture_pairs_per_mode":450,
        "native_gate_returns_per_mode":sum(summary.values()),"gate_calls":dict(summary),
        "producer_returns_per_mode":450,"selector_zero_returns_per_mode":450},
        indent=2,sort_keys=True))


if __name__=="__main__":
    main()
```
