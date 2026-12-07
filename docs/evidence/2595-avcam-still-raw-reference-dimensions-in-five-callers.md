# E2595 — Still RAW reference dimensions in five original callers

The exact fixed S9R Thumb row `0x638def74` (native `0x638def74`, 144 indexed bytes) returns two packed unsigned reference dimensions. Each of the five original direct callers unpacks and stores both dimensions. The replay starts at the caller's original argument instructions, runs both original stock copy calls inside the selector, observes its native return, and stops after the caller has published the pair. Propose **DECOMPILED → SPEC_READY** for this one row, for its ordinary still-image domain. [E1810](1810-avcam-still-raw-size-pairs-and-alignment.md) · [E1899](1899-avcam-still-extent-selector-routes.md) · [E2346](2346-avcam-still-image-extent-table-and-record-selection.md)

The caller supplies a selector byte in r1. Values 0 and 1 choose the first pair and 2 and 3 choose the second. The stock pointer slot `0x645a3998` holds `0x64330a94`. The selector reads the full u32 at that context's +0x30 and compares it with 1. The table base is `0x63e61992`. The numerical oracle uses the expected dimension pairs below and checks the stock bytes independently. Width occupies bits 0–15 of r0 and height bits 16–31. Replays compare both equality and inequality with high-bit and low-halfword lookalikes. The other caller operand in r0 plays no part in the ordinary result and was varied between 0 and 255.

| Context +0x30 | Selector 0 or 1 | Selector 2 or 3 |
| --- | --- | --- |
| Exactly one | 800 × 3056 | 3056 × 512 |
| Other u32 | 960 × 1080 | 1920 × 808 |

| Corrected index caller owner | Call instruction | Original caller publication |
| --- | --- | --- |
| `0x638d34f4` | `0x638d387c` | SP+0x30 and SP+0x32 |
| `0x638d54b8` | `0x638d55fe` | SP+8 and SP+0xa, then packed word at SP+0xb8 |
| `0x638d54b8` | `0x638d56fa` | Record +0x100 then +0xfe, height first |
| `0x638df0e6` | `0x638df19a` | Record +0x10 and +0x12 |
| `0x638df920` | `0x638dfb28` | Record +0x34 then +0x36 via original branch to `0x638df9e4` |

Per stock extraction, the observed run verifies 200 native child returns and completed caller windows, all 39 ordinary child instructions, both original eight-byte copy invocations, saved registers/SP at the child return, and the complete ordered caller stores. The hook-free repeat verifies 200 matching caller windows with identical bounds, expected caller oracles, original stock bytes, guarded destination pages and immutable caller source. Both modes also verify each expected local copy and the packed pair in the child's stack scratch. The context word and request/descriptor storage are privately staged. The original slot, lookup tables, code, and caller instruction sites are loaded from the hash-checked stock extraction. Selector bytes 0–3 define the admitted domain. The branch at `0x638def98` enters a separate diagnostic path for other selectors. Live mode reachability, caller behavior beyond these publication windows and the diagnostic path are outside this local specification.

## Prior credit

[E1810](1810-avcam-still-raw-size-pairs-and-alignment.md)'s exact-row table assigns this 144-byte row DECOMPILED and the distinct 32-byte `0x638def54` row SPEC_READY. Both pins contain its original manual booking `61cd13b5490bc71808c37959643d56f88b51011b`. That commit moves the S9R functions counters from U56363/L16/D399/S4 to U56361/L16/D400/S5. [E1899](1899-avcam-still-extent-selector-routes.md) grades its containing `0x638df920` function and explicitly attributes this nested selection to E1810. [E2346](2346-avcam-still-image-extent-table-and-record-selection.md) moves its separate `0x638df0e6` function and retains this child's existing grade. The pinned JSON and JSONL audit parses ownership, native/Thumb/decimal aliases and fixed-row/body digests. Both `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and `d9072fd9ea9ad2d53f77c053e7ba5cd771a2b5c5` have zero matching structured owner records and one direct-callee reference from distinct `0x638d54b8`. The proposed S9R delta is D−1/S+1. [E1810](1810-avcam-still-raw-size-pairs-and-alignment.md) · [E1899](1899-avcam-still-extent-selector-routes.md) · [E2346](2346-avcam-still-image-extent-table-and-record-selection.md)

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in still_reference_size; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `still_reference_size.py` | `64b8ff20e0bc531fe16de2119f3304617c5c3a3e8d04c1beb949fe3e019d3821` |

## still_reference_size.py

```python
"""Verify stock still-image reference size selection and its five callers."""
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

BASE, ENTRY, END = 0x635c6000, 0x638def74, 0x638df004
TABLE, SLOT, CONTEXT = 0x63e61992, 0x645a3998, 0x64330a94
COPY, COPY_END = 0x63ab8098, 0x63ab829c
CODE = ((ENTRY, 0x638def9e), (0x638defb2, 0x638defea))
STACK, SOURCE, DEST = 0x10000000, 0x10002000, 0x10004000
SP = STACK + 0x800
REG = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
PRESERVED = (*REG[4:12], arm.UC_ARM_REG_SP)
# Owner, BL, start, stop, additional suffix, width address, height address.
CALLERS = (
    (0x638d34f4, 0x638d387c, 0x638d3872, 0x638d388c, (), SP+0x30, SP+0x32),
    (0x638d54b8, 0x638d55fe, 0x638d55f2, 0x638d5620, (), SP+8, SP+10),
    (0x638d54b8, 0x638d56fa, 0x638d56f4, 0x638d5712, (), DEST+0xfe, DEST+0x100),
    (0x638df0e6, 0x638df19a, 0x638df192, 0x638df1a6, (), DEST+0x10, DEST+0x12),
    (0x638df920, 0x638dfb28, 0x638dfb20, 0x638df9e6, ((0x638df9e4,0x638df9e6),), DEST+0x34, DEST+0x36),
)
KINDS = (0, 1, 2, 0x10001, 0xffffffff)
PAIRS = ((960,1080), (1920,808), (800,3056), (3056,512))


def replay(image, caller, selector, kind, request, observe):
    owner, site, start, stop, suffix, width_at, height_at = caller
    caller_code = ((start,stop),) if not suffix else ((start,0x638dfb34), *suffix)
    code = (*CODE,(COPY,COPY_END),*caller_code)
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {address&-4096 for address in (END-4,TABLE,TABLE+16,SLOT,CONTEXT,CONTEXT+0x30)}
    executable = {page for lo,hi in code for page in range(lo&-4096,(hi+4095)&-4096,4096)}
    for page in sorted(pages | executable):
        vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if page in executable else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_write(CONTEXT+0x30,pack("<I",kind))
    before = {addr: bytearray((i*37+i//13+request)&255 for i in range(4096))
              for addr in (STACK,SOURCE,DEST)}
    src, dst = before[SOURCE], before[DEST]
    pack_into("<I",src,0x90,selector)
    pack_into("<I",src,0x1c,DEST)
    pack_into("<B",src,0x200,request)
    pack_into("<II",src,0x22c,2048,1024)
    pack_into("<H",dst,0xfa,1080)
    for address,data in before.items():
        vm.mem_map(address,4096,u.UC_PROT_READ | (u.UC_PROT_WRITE if address != SOURCE else 0))
        vm.mem_write(address,bytes(data))
    vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    for i,reg in enumerate(REG):
        vm.reg_write(reg,0x25950000+i)
    regs = {
        0x638d387c:{3:SOURCE,6:SOURCE},
        0x638d55fe:{0:request,4:SOURCE},
        0x638d56fa:{4:SOURCE,5:DEST,7:request},
        0x638df19a:{4:DEST,6:SOURCE},
        0x638dfb28:{4:DEST,5:SOURCE},
    }[site]
    for i,value in regs.items():
        vm.reg_write(REG[i],value)

    pair = PAIRS[2*(kind==1)+(selector//2)]
    packed = pair[0] | pair[1]<<16
    visited, calls, returns, writes, abi = set(), [], [], [], []
    def trace(c, pc, size, _):
        assert any(lo<=pc<pc+size<=hi for lo,hi in code), (hex(site),hex(pc))
        if ENTRY<=pc<END:
            visited.add(pc)
        if pc in (ENTRY,COPY):
            calls.append((pc,*(c.reg_read(r) for r in REG[:3])))
        if pc==ENTRY:
            abi.append(tuple(c.reg_read(r) for r in PRESERVED))
        if pc==site+4:
            assert abi.pop()==tuple(c.reg_read(r) for r in PRESERVED)
            returns.append(c.reg_read(REG[0]))

    def store(c, access, addr, size, value, _):
        if SP-0x80<=addr<addr+size<=SP:
            return
        writes.append((addr,size,value&((1<<(8*size))-1)))

    expect_writes = [(width_at,2,pair[0]),(height_at,2,pair[1])]
    if site==0x638d56fa:
        expect_writes.reverse()
    if site==0x638d55fe:
        expect_writes.append((SP+0xb8,4,packed))
    for address,size,value in expect_writes:
        page=address&-4096
        before[page][address-page:address-page+size]=value.to_bytes(size,"little")
    if observe:
        vm.hook_add(u.UC_HOOK_CODE,trace)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,store)
    try:
        vm.emu_start(start|1,stop,count=200)
    except u.UcError as error:
        raise AssertionError((hex(site),selector,kind,request,hex(vm.reg_read(arm.UC_ARM_REG_PC)),calls)) from error
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    if observe:
        assert len(calls)==3 and calls[0][:3]==(ENTRY,request,selector), calls
        assert calls[1:]==[(COPY,SP-28,TABLE,8),(COPY,SP-36,TABLE+8,8)], calls
        assert returns==[packed] and writes==expect_writes, (returns,writes,expect_writes)
    # Check immutable full source, caller outputs with guards, and original tables.
    for address,data in before.items():
        actual=vm.mem_read(address,4096)
        if address==STACK:
            assert actual[:0x780]==data[:0x780] and actual[0x800:]==data[0x800:]
            assert actual[0x7dc:0x7e4]==pack("<4H",*PAIRS[2],*PAIRS[3])
            assert actual[0x7e4:0x7ec]==pack("<4H",*PAIRS[0],*PAIRS[1])
            assert actual[0x7ec:0x7f0]==pack("<I",packed)
        else:
            assert actual==data, (hex(site),hex(address))
    assert vm.mem_read(CONTEXT+0x30,4)==pack("<I",kind)
    assert vm.mem_read(TABLE,16)==pack("<8H",*(v for pair in PAIRS for v in pair))
    return pair,visited


def main():
    if not __debug__:
        raise RuntimeError("Run without -O so assertions remain enabled")
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    assert image[SLOT-BASE:SLOT-BASE+4]==pack("<I",CONTEXT)
    assert image[TABLE-BASE:TABLE-BASE+16]==pack("<8H",*(v for pair in PAIRS for v in pair))
    identity=verify_index(sys.argv[2])
    model=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("SELECT COUNT(*) FROM function").fetchone()==(58144,)
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchone()==(144,"code","prologue")
        assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",(ENTRY,)).fetchall()==[(site,owner,"bl") for owner,site,*_ in CALLERS]
    for owner,site,*_ in CALLERS:
        instruction,=model.disasm(image[site-BASE:site-BASE+4],site)
        assert (instruction.mnemonic,instruction.op_str)==("bl",f"#{ENTRY:#x}")
    visited, results = set(), []
    for caller,selector,kind,request in product(CALLERS,range(4),KINDS,(0,255)):
        actual,seen=replay(image,caller,selector,kind,request,True)
        control,_=replay(image,caller,selector,kind,request,False)
        assert actual==control
        visited |= seen
        results.append((hex(caller[1]),selector,kind,request,actual))
    ordinary={insn.address for lo,hi in CODE for insn in model.disasm(image[lo-BASE:hi-BASE],lo)}
    assert visited==ordinary, ([hex(v) for v in sorted(ordinary-visited)],visited-ordinary)
    print(json.dumps({"image_sha256":IMAGE_SHA256,"logical_index_sha256":identity,
        "row":{"va":hex(ENTRY),"entry":hex(ENTRY),"index_size":END-ENTRY,
               "row_sha256":sha256(image[ENTRY-BASE:END-BASE]).hexdigest(),
               "body_sha256":sha256(image[ENTRY-BASE:0x638defea-BASE]).hexdigest()},
        "ordinary_instructions":len(ordinary),"native_return":hex(0x638defe8),
        "returns_per_mode":len(results),"caller_windows_per_mode":len(results),
        "callers":[[hex(v) for v in c[:4]] for c in CALLERS],
        "dimensions_by_fixture":results},indent=2,sort_keys=True))


if __name__=="__main__":
    main()
```
