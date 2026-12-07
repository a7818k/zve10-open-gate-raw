# E2544 — AF position copy and calibrated direction selection

At `0940e7683a738346dd3ce065a0c4a3bd8174d290`, two distinct stock ILCE-6400 v2.00 S9R rows complete their documented numerical contracts in four original AF caller windows. The point copy advances **UNMAPPED → SPEC_READY** and the directional classifier advances **DECOMPILED → SPEC_READY**.

| Fixed key | Indexed size | Native entry | Caller start → target BL → stop | Fixed caller key | Cases per mode per extract |
| --- | ---: | --- | --- | --- | ---: |
| `0x63b01c4a` | 60 B | `0x63b01c48` | `0x63da1812 → 0x63da1828 → 0x63da1834` | `0x63da1724` | 540 |
| `0x63b01c4a` | 60 B | `0x63b01c48` | `0x63da1960 → 0x63da197e → 0x63da198a` | `0x63da1902` | 540 |
| `0x63da113c` | 158 B | `0x63da113c` | `0x63b0b80c → 0x63b0b824 → 0x63b0b82a` | `0x63b0ac44` | 1,814 |
| `0x63da113c` | 158 B | `0x63da113c` | `0x63b0b852 → 0x63b0b86a → 0x63b0b870` | `0x63b0ac44` | 1,814 |

## Typed point copying

The native constructor uses PC-relative literals to read the stock pointer at `0x645a2aec`, adds eight to obtain the stock address point `0x644fa590`, and installs it at destination +0. The associated stock RTTI is `Camera::FC::PositionBase<unsigned short>`. It copies x and y as unsigned halfwords from source +4 and +6, writes no other destination bytes, and returns with the destination in r0 and y in r1. The source remains intact.

The caller windows run the native typed frame constructor as well as the point constructor, then return from the genuine inclusive containment call at `0x63da10d8`. The first uses the fixed frame at object +0x4e4 and the point at object +8 × (index + 10). The second uses a bank frame at object +0x2c8 + 12 × index and the point at object +8 × (index + 26) with the selected fixture indices. A width or height of zero retains exact-edge membership. Widened far edges can exceed the largest u16 point value. Each site has 108 inside and 432 outside results. The native parent could carry different frame and point indices in the second route. The selected fixtures exercise two matching ordinals.

## Calibrated direction selection

Both callers prepare the four u16 coordinates in order `x0, y0, x1, y1` from their stock stack-frame fields. Two caller-staged pointers supply a calibration record and a writable state object. With signed halfwords `cx` at calibration +0xcc and `cy` at +0xd0, the two adjusted deltas are:

```text
x = low16(4 × (x1 − x0) + 2 × trunc(cx / 256))
y = low16(4 × (y1 − y0) + 2 × trunc(cy / 256))
```

The two native stores are y at state +0x524, then x at +0x522. Their signed 16-bit classifications select the return code below. The caller publishes the returned word at SP+0x18 or SP+0x1c, depending on site.

| x sign | y < 0 | y = 0 | y > 0 |
| --- | ---: | ---: | ---: |
| x < 0 | 0 | 3 | 6 |
| x = 0 | 1 | 9 | 7 |
| x > 0 | 2 | 5 | 8 |

The numerical oracle checks all nine classifications, wrap across bit 15, deltas that narrow to zero, negative calibration truncation, and corrections around multiples of 256. The three unexecuted instructions are unreachable under the preceding native predicates. The `cbnz` edge from `0x63da1192` goes to the positive-y return, so its fallthrough reaches `0x63da11aa` only with x negative and y zero. The other syntactic predecessor at `0x63da11a0` is reached only after excluding y < 0 and y > 0, so its own `cbnz` never takes the edge to `0x63da11aa`. As a result, `0x63da11b6` cannot select nonzero y, and the x-nonnegative branch to `0x63da11d6/0x63da11d8` cannot run. All nine mathematical outcomes execute through original caller returns.

## Identities and boundaries

The point fixed row has 55 original inbound BLs to its pre-prologue entry. Its 24-byte normal instruction body is shared byte-for-byte with `0x63b0ac24` at fixed row `0x63b0ac26`. Their 60-byte and 30-byte fixed identities are distinct. The second body resolves different PC-relative data at `0x645a2380` and constructs `Camera::FC::PositionBase<short>` with stock address point `0x644fa578`. E7001 already credits the signed row, witnessed by its native BL at `0x63da1baa`. E2101 uses the unsigned point copy as support for its own square-sizing owners. Other structured references likewise name it as a support callee. The point row and native entry have no existing grade owner in the audited pins. The directional classifier has two indexed callers and an existing sole DECOMPILED owner in the Linked v5 ledger. The surrounding `0x63b0ac44` lower-grade owner remains separate.

Each stock extraction produces 4,708 full caller-window returns per mode. The observed paths check incoming r0/r1 or r0–r3 and LR, the unsigned point constructor's r0/r1 on its actual return, all caller-visible ordered stores, exact continuation, SP, saved registers, and complete private pages. The longest observed window is 60 instructions against a 128-instruction cap. The control installs zero hooks and uses a fresh VM per window. Both modes use original code and read-only stock literal pages with no substituted callees. Both extracts produce identical receipts.

The calibration and prepared point/rectangle producers remain outside the measured windows. The subsequent selection state machine and physical behavior remain open. No grade is attached to either containment leaf, the typed frame constructor, or the larger AF callers.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in af_position; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `af_position.py` | `374c4f1fe028f9094cd57f1d1f00ff5b970640db035478dbf4312bd5ea849c5f` |

## af_position.py

```python
"""Replay AF typed point construction and direction selection in native caller windows."""
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index
from tools.research import avcam_shards as shards

BASE = 0x635c6000
DATA = 0x11000000
CAL = DATA + 0x1000
STACK = 0x12000000
SP = STACK + 0x100
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]
POINT = 0x63b01c4a
DIR = 0x63da113c
ROWS = {POINT: (0x63b01c48, 60, 0x63b01c60),
        DIR: (0x63da113c, 158, 0x63da11da)}
FRAME_VT, POINT_VT = 0x644fa520, 0x644fa590
FRAME_SLOT, POINT_SLOT = 0x645a4370, 0x645a2aec
WINDOWS = {
    # start, candidate BL, stop, owner, fixed key
    "af-overlap-containment": (0x63da1812, 0x63da1828, 0x63da1834, 0x63da1724, POINT),
    "af-bank-containment": (0x63da1960, 0x63da197e, 0x63da198a, 0x63da1902, POINT),
    "af-direction-first": (0x63b0b80c, 0x63b0b824, 0x63b0b82a, 0x63b0ac44, DIR),
    "af-direction-second": (0x63b0b852, 0x63b0b86a, 0x63b0b870, 0x63b0ac44, DIR),
}
DIRECTION = ((0, 3, 6), (1, 9, 7), (2, 5, 8))
CANVASES = ((0, 0, 0, 0), (12, 20, 19, 13), (639, 479, 1, 1),
            (0, 0, 6000, 4000), (65531, 65530, 11, 12))
OFFSETS = (-32768, -257, -256, -255, -1, 0, 1, 255, 256, 257, 32767)
DELTAS = (-16384, -8192, -64, -1, 0, 1, 64, 8192, 16384)


def cases(key):
    if key == POINT:
        for x, y, w, h in CANVASES:
            xs = sorted({n for n in (0, x-1, x, x+w//2, x+w, x+w+1, 65535) if 0 <= n < 65536})
            ys = sorted({n for n in (0, y-1, y, y+h//2, y+h, y+h+1, 65535) if 0 <= n < 65536})
            for px, py, i in product(xs, ys, (0, 3)):
                yield (x, y, w, h), (px, py), i
    else:
        for cx, cy in zip(OFFSETS, reversed(OFFSETS)):
            for dx, dy in product(DELTAS, repeat=2):
                yield dx, dy, cx, cy
        # Boundary and exact equality cases with nonzero corrections.
        for cx, cy, dx, dy in product((-512, 512), repeat=4):
            yield dx//512, dy//512, cx, cy


def stock(image, address, count):
    assert BASE <= address and address + count <= BASE + len(image)
    return image[address-BASE:address-BASE+count]


def fixture(label, row, seed):
    _, bl, stop, _, key = WINDOWS[label]
    regs = [0x70190100+i for i in range(13)]
    pages = {DATA: bytearray([seed])*4096, STACK: bytearray([seed ^ 0xff])*4096}
    if key == POINT:
        frame, point, i = row
        x, y, w, h = frame
        px, py = point
        if label == "af-overlap-containment":
            regs[4], regs[10] = DATA, i
            frame_src, point_src = DATA+0x4e4, DATA+(i+0xa)*8
            frame_dst, point_dst = SP+4, SP+0x28
        else:
            regs[5], regs[6], regs[7] = i, DATA, i
            frame_src, point_src = DATA+0x2c8+12*i, DATA+(i+0x1a)*8
            frame_dst, point_dst = SP+0x104, SP+0x110
        pack_into("<I4H", pages[DATA], frame_src-DATA, FRAME_VT, *frame)
        pack_into("<I2H", pages[DATA], point_src-DATA, POINT_VT, *point)
        memory = {page: content.copy() for page, content in pages.items()}
        pack_into("<I4H", memory[STACK], frame_dst-STACK, FRAME_VT, *frame)
        pack_into("<I2H", memory[STACK], point_dst-STACK, POINT_VT, *point)
        pack_into("<II", memory[STACK], SP-STACK-8, regs[4], stop | 1)
        result = int(x <= px <= x+w and y <= py <= y+h)
        args = (point_dst, point_src)
        saved = regs[4:12]
        if label == "af-bank-containment":
            saved[4] = frame_src
        stores = [(frame_dst,4,FRAME_VT)] + [(frame_dst+4+2*i,2,v) for i,v in enumerate(frame)]
        stores += [(point_dst,4,POINT_VT)] + [(point_dst+4+2*i,2,v) for i,v in enumerate(point)]
    else:
        dx, dy, cx, cy = row
        pages[CAL] = bytearray([seed ^ 0x71])*4096
        regs[6] = DATA
        x, y = 20000, 30000
        shift = 0 if label == "af-direction-first" else -0x10
        args = (x, y, x+dx, y+dy)
        for offset, value in zip((0xae4,0xae6,0xadc,0xade), args):
            pack_into("<H", pages[STACK], SP-STACK+offset+shift, value)
        pack_into("<I", pages[STACK], SP-STACK+0x24, CAL)
        pack_into("<h", pages[CAL], 0xcc, cx)
        pack_into("<h", pages[CAL], 0xd0, cy)
        qx, qy = (value//256 if value >= 0 else -((-value)//256) for value in (cx,cy))
        xw, yw = ((4*delta+2*q)&0xffff for delta,q in ((dx,qx),(dy,qy)))
        sign_class = lambda value: 0 if value&0x8000 else (2 if value else 1)
        result = DIRECTION[sign_class(xw)][sign_class(yw)]
        published = SP + (0x18 if shift == 0 else 0x1c)
        memory = {page: content.copy() for page, content in pages.items()}
        pack_into("<II", memory[STACK], SP-STACK, CAL, DATA)
        pack_into("<IIIII", memory[STACK], SP-STACK-20, *regs[4:8], (bl+4)|1)
        pack_into("<I", memory[STACK], published-STACK, result)
        pack_into("<HH", memory[DATA], 0x522, xw, yw)
        stores = [(SP,4,CAL), (SP+4,4,DATA), (DATA+0x524,2,yw),
                  (DATA+0x522,2,xw), (published,4,result)]
        saved = regs[4:12]
    return regs, saved, pages, memory, args, result, stores


def replay(image, label, observe):
    start, call, stop, _, key = WINDOWS[label]
    entry, _, end = ROWS[key]
    spans = [(start, stop), (entry, end)]
    if key == POINT:
        spans += [(0x63b05890, 0x63b058b0), (0x63da10d8, 0x63da1108)]
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    code_pages = {page for lo,hi in spans for page in range(lo&~4095,(hi+4095)&~4095,4096)}
    literals = {slot&~4095 for slot in (FRAME_SLOT, POINT_SLOT)} if key == POINT else set()
    for page in code_pages | literals:
        vm.mem_map(page, 4096, u.UC_PROT_READ | (u.UC_PROT_EXEC if page in code_pages else 0))
        vm.mem_write(page, stock(image, page, 4096))
    for page in (STACK, DATA) if key == POINT else (STACK, DATA, CAL):
        vm.mem_map(page, 4096, u.UC_PROT_READ |
                   (u.UC_PROT_WRITE if page == STACK or (key == DIR and page == DATA) else 0))
    pcs, args_seen, point_return, writes = [], [], [], []
    if observe:
        def code(vm, pc, width, _):
            assert any(lo <= pc and pc+width <= hi for lo,hi in spans), hex(pc)
            pcs.append(pc)
            if pc == call+4 and key == POINT:
                point_return.append((vm.reg_read(REG[0]),vm.reg_read(REG[1])))
            if pc == entry:
                n = 2 if key == POINT else 4
                args_seen.append((tuple(vm.reg_read(register) for register in REG[:n]), vm.reg_read(a.UC_ARM_REG_LR)))

        def write(vm, _, addr, width, value, __):
            if not SP-20 <= addr < SP:
                writes.append((addr,width,value))
        vm.hook_add(u.UC_HOOK_CODE, code)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    digest = hashlib.sha256()
    histogram = Counter()
    longest, visited = 0, set()
    for row, seed in product(cases(key), (0xe3,0x16)):
        pcs.clear()
        args_seen.clear()
        point_return.clear()
        writes.clear()
        regs,saved,pages,memory,args,result,stores = fixture(label,row,seed)
        for page, content in pages.items():
            vm.mem_write(page,bytes(content))
        vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,0x13000001)
        for reg,value in zip(REG,regs):
            vm.reg_write(reg,value)
        vm.emu_start(start|1,stop,count=128)
        assert vm.reg_read(a.UC_ARM_REG_PC) == stop
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert vm.reg_read(a.UC_ARM_REG_LR) == ((stop if key == POINT else call+4)|1)
        assert vm.reg_read(REG[0]) == result, (label,row,result,vm.reg_read(REG[0]))
        assert [vm.reg_read(reg) for reg in REG[4:12]] == saved
        for page, expected in memory.items():
            measured = vm.mem_read(page,4096)
            assert measured == expected, (label,row,hex(page))
            digest.update(measured)
        if observe:
            if key == POINT:
                assert point_return == [(args[0], row[1][1])]
            assert writes == stores and args_seen == [(args,(call+4)|1)], (label,row,writes, stores,args_seen)
            longest = max(longest,len(pcs))
            visited.update(pcs)
        histogram[result] += 1
        digest.update(result.to_bytes(4,"little"))
    return {"count":sum(histogram.values()), "histogram":dict(histogram), "digest":digest.hexdigest(),
            "longest":longest,"pcs":list(map(hex,sorted(visited)))}


def audit(image, index):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    with shards._connect(Path(index)) as connection:
        signals = shards._signals(connection)
    domains = shards._propagate(shards._own_domains(signals), signals)
    rows = {}
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro", uri=True) as db:
        for key,(entry,size,end) in ROWS.items():
            assert db.execute("select * from function where va between ? and ?",(entry,key|1)).fetchall() == [
                (key,size,"code","prologue")]
            assert domains.get(key,"9R") == "9R"
            inbound = db.execute("select * from call_edge where callee_va between ? and ? order by 1",
                                 (entry,key|1)).fetchall()
            assert all(target == entry and kind == "bl" for _,_,target,kind in inbound)
            for _,site,_,owner,window_key in WINDOWS.values():
                if window_key == key:
                    assert (site,owner,entry,"bl") in inbound
                    bl, = decoder.disasm(stock(image,site,4),site)
                    assert (bl.mnemonic,bl.op_str) == ("bl",f"#{entry:#x}")
            row = stock(image,key,size)
            body = stock(image,entry,end-entry)
            assert image.count(row) == 1
            offsets = [entry, 0x63b0ac24] if key == POINT else [entry]
            assert image.count(body) == len(offsets)
            assert all(stock(image, address, len(body)) == body for address in offsets)
            rows[hex(key)] = {"entry":hex(entry),"size":size,"shard":"9R",
                              "index_sha256":hashlib.sha256(row).hexdigest(),
                              "body_sha256":hashlib.sha256(body).hexdigest(),
                              "identical_body_addresses":list(map(hex,offsets)),
                              "inbound":[[hex(site),hex(owner)] for site,owner,_,_ in inbound],
                              "native_body_pcs":[hex(i.address) for i in decoder.disasm(body,entry)]}
    return rows


def main(image_arg, index):
    image = Path(image_arg).read_bytes()
    assert len(image) == 16_674_456 and hashlib.sha256(image).hexdigest() == IMAGE_SHA256
    word = lambda address: unpack_from("<I",stock(image,address,4))[0]
    assert word(FRAME_SLOT)+8 == FRAME_VT and word(POINT_SLOT)+8 == POINT_VT
    assert word(0x645a2380)+8 == 0x644fa578
    for table, expected in ((POINT_VT, b"N6Camera2FC12PositionBaseItEE"),
                            (0x644fa578, b"N6Camera2FC12PositionBaseIsEE")):
        type_name = word(word(table-4)+4)
        assert stock(image,type_name,len(expected)+1) == expected + b"\0"
    report = {"image":IMAGE_SHA256, "index":verify_index(index),
              "rows":audit(image,index), "windows":{}}
    for label, (start,call,stop,owner,key) in WINDOWS.items():
        obs, control = replay(image,label,True), replay(image,label,False)
        assert all(obs[field] == control[field] for field in ("count","digest","histogram"))
        report["windows"][label] = {"start":hex(start),"call":hex(call),"stop":hex(stop),"owner":hex(owner),
                                   "key":hex(key),"observed":obs,"hook_free":control}
    for key, row in report["rows"].items():
        covered = {pc for run in report["windows"].values() if run["key"] == key for pc in run["observed"]["pcs"]}
        row["unvisited_body_pcs"] = [pc for pc in row["native_body_pcs"] if pc not in covered]
        assert row["unvisited_body_pcs"] == (["0x63da11b6","0x63da11d6","0x63da11d8"] if int(key,16) == DIR else [])
    print(json.dumps(report,indent=2,sort_keys=True))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Enable assertions for the replay checks")
    main(*sys.argv[1:])
```
