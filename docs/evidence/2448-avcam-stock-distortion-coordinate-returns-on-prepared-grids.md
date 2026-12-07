# E2448 — Stock distortion-coordinate returns on prepared grids

Each of two extractions of the same stock ILCE-6400 v2.00 ORIL image reproduced 128 returns from calls to the original direction wrappers `0x63d1ce76` (forward) and `0x63d1ce6a` (inverse). The stock Astra frame-distortion call at `0x63b07e28` reaches the forward wrapper. The CamCore diagnostic for an inverse distortion conversion follows the call to the inverse wrapper at `0x63902c26`. The two wrappers set the direction flag to zero and one, respectively, and call `0x6388e0c0`. The verified paths execute the range checks, the diagnostic coordinate writes, the normalization divisions at `0x638859c0` and the selected original mode adapter and grid kernel.

The fixtures give the wrappers two private, prepared signed 11 × 11 tables and a private descriptor specifying the table pointers, shifts and scale multipliers. There are 32 valid Q8 positions in a 640 × 480 image for each direction and descriptor mode, including fractional positions. The original code reads the packaged reset feature flag and writes to the original scratch diagnostic fields. Each case checks return status zero, restored stack and preserved registers, plus six ordered writes. Memory and executable spans are bounded. The code makes no substitutions for original callees.

The local dispatcher first maps each Q8 coordinate to a Q16 fraction by integer division of `coord << 8` by the image extent on these positive inputs. The first adapter reflects around 65,536. The second folds via `abs(2*n - 65536)` and restores the original half after kernel processing. The kernel `0x63d1ab2c` interpolates signed table entries with a Q13 fraction and arithmetic shifts, applies each scale/shift with a positive half bias, then adds or subtracts the result as selected by the direction flag. It computes the Y correction first. The X correction subsequently reads the modified Y coordinate while retaining the original X cell and fraction. The dispatcher returns the corrected coordinates to Q8 by multiplying by the axis extent and shifting right by eight. The two directions have their own measured operations. This corpus does not show that they are exact mathematical inverses.

Another 2,700 native calls exercise the kernel and its reflection and fold adapters directly, with two prepared tables per axis, both signs, and 15 coordinates per axis. The direct cases compare both ordered kernel stores, restored preserved registers, the return word and the final coordinates. The input pair lies in the normalized interval 0 through 65,536. A correction can shift the Y lookup outside that interval before the X update. For a table-axis cell outside the interval 0 through 7, the interpolator uses the same boundary index for both samples on that axis. In range, cell n spans indices n+1 and n+2.

An initial model used the upper row first and failed at the first zero-coordinate test (native X/Y -79/34 versus modeled -92/41). The final model uses the native row order. The first caller attempt stopped at the original adapter GOT read at 0x645aae60. The final replay permits that original word and its resolved flag byte at 0x64316993.

## Grade

No change. Both `d39fa953` and `2ed05404` already award SPEC_READY to the direction wrappers, the two mode adapters, the local dispatcher at `0x638859c0`, and the adjacent inverse center scaling helper at `0x6388e260`. They award DECOMPILED to the shared kernel (`0x63d1ab2c`, unique 244-byte code/prologue row). This replay exercises 91 kernel instruction addresses against the ledger's 93-instruction body. The omitted addresses, `0x63d1ab58` and `0x63d1ab5a`, are the negative-X initialization branch. Valid image positions and both stock mode adapters keep the initial normalized X nonnegative. Prepared grid inputs leave their ordinary camera producer open. The original runtime grid generator called from `0x6388e1b4` prepares the two coefficient arrays via `0x63885560`; the replay does not trace a packaged Sony lens correction file through that generator. E0649 identifies the packaged lens correction files at a filesystem boundary and does not establish that calibration dataflow. The 45 stock lens records in E2404, E2406, E2412 and E2414 support a separate optical scalar path. The current evidence supplies no identity match between those tables and these spatial warp grids.

The adjacent quadratic sampler `0x63d1b01a` has the same DECOMPILED row at both pins. Its only indexed caller, `0x63d1b2ce`, prepares the nine samples using a runtime coefficient table before the first call at `0x63d1b358`. No packaged row identity was established for that producer. Nearby signed interpolation helper `0x63d1a9fe` and `0x63d1b2ce` already carry SPEC_READY. No physical lens, installed camera state, sensor geometry or actual mapping accuracy was measured.

## Reproduce

Save the Python fence as `distortion.py` under `PACKET`. Use Python with assertions enabled and Unicorn 2.1.4 from the checkout root. The ILCE-6400 v2.00 image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Set `IMAGE_A` and `IMAGE_B` to the independently extracted images.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/distortion.py" "$IMAGE_A" "$INDEX" > "$PACKET/distortion-a.json"
python -B "$PACKET/distortion.py" "$IMAGE_B" "$INDEX" > "$PACKET/distortion-b.json"
cmp "$PACKET/distortion-a.json" "$PACKET/distortion-b.json"
```

The two receipts match byte for byte with SHA-256 `121b65b32be2cabc61ed46351eacc3abb035acf1d9a79c911f1f3a772206ef69`. The concatenated numerical outputs have SHA-256 `2815abe8d0fadb2d917cf1270c32fc192ee60a5535ec6b616619feef80a40625`.

## distortion.py

```python
"""Replay the stock optical warp kernel with prepared 11-by-11 grids."""
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import arm_const as arm

BASE = 0x635c6000
STOCK_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
INDEX_SHA = "14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd"
KERNEL, REFLECT, FOLD = 0x63d1ab2c, 0x63d1ac20, 0x63d1b064
SIZES = {KERNEL:244, REFLECT:52, FOLD:114}
SCRATCH, STACK, RET = 0x20000000, 0x21000000, 0x22000000
XGRID, YGRID, SCALE, SHIFT, POINT = [SCRATCH+n*0x100 for n in range(5)]
SP = STACK+0x800
REG = [getattr(arm, f"UC_ARM_REG_R{n}") for n in range(13)]


def indices(raw):
    cell, fraction = divmod(raw, 8192)
    if cell < 0:
        return 1, 1, fraction
    if cell > 7:
        return 9, 9, fraction
    return cell+1, cell+2, fraction


def interp(grid, x, y):
    x0, x1, fx = x
    y0, y1, fy = indices(y)
    def mix(first, second, weight):
        return first + ((second-first)*weight >> 13)
    return mix(mix(grid[y0][x0],grid[y1][x0],fy),
               mix(grid[y0][x1],grid[y1][x1],fy),fx)


def model(entry, sign, grid_x, grid_y, scale, shift, point):
    if entry == REFLECT:
        transformed = [65536-n for n in point]
    elif entry == FOLD:
        transformed = [abs(2*n-65536) for n in point]
    else:
        transformed = list(point)
    writes = []
    x = indices(transformed[0])
    for axis, grid in ((1, grid_y), (0,grid_x)):
        correction = interp(grid,x,transformed[1])
        correction = (scale[axis]*correction+(1 << (shift[axis]-1))) >> shift[axis]
        transformed[axis] += correction if sign == 0 else -correction
        writes.append((POINT+4*axis, transformed[axis] & 0xffffffff))
    result = tuple(transformed)
    if entry == REFLECT:
        result = tuple(65536-v for v in transformed)
    if entry == FOLD:
        result = tuple(((65536-v) if n < 32768 else (65536+v)) >> 1
                       for n,v in zip(point,transformed))
    return result, writes


def run(image, entry, sign, grid_x, grid_y, scale, shift, point, covered):
    vm = Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    ranges = [(pc,pc+SIZES[pc]) for pc in {entry,KERNEL}]
    code_page = KERNEL & -4096
    vm.mem_map(code_page,8192)
    vm.mem_write(code_page,image[code_page-BASE:code_page-BASE+8192])
    vm.mem_map(SCRATCH,4096)
    vm.mem_map(STACK,4096)
    vm.mem_map(RET,4096)
    records = [(XGRID,struct.pack("<121h",*(v for row in grid_x for v in row))),
               (YGRID,struct.pack("<121h",*(v for row in grid_y for v in row))),
               (SCALE,struct.pack("<2I",*scale)),(SHIFT,struct.pack("<2I",*shift)),
               (POINT,struct.pack("<2i",*point))]
    for addr,data in records:
        vm.mem_write(addr,data)
    vm.mem_write(SP,struct.pack("<2I",POINT,sign))
    values = (XGRID,YGRID,SCALE,SHIFT,*range(0xdead004,0xdead00d))
    for reg,value in zip(REG,values):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    returned = []
    stores = []
    owner = []
    def on_code(_,pc,size,__):
        owner[:] = [pc]
        if pc == RET:
            returned.append(pc)
            vm.emu_stop()
            return
        assert any(lo <= pc and pc+size <= hi for lo,hi in ranges),hex(pc)
        if KERNEL <= pc < KERNEL+SIZES[KERNEL]:
            covered.add(pc)
    def on_read(_,access,addr,size,value,__):
        allowed = [(a,a+len(data)) for a,data in records] + [(SP-160,SP+8)]
        assert any(lo<=addr and addr+size<=hi for lo,hi in allowed),hex(addr)
    def on_write(_,access,addr,size,value,__):
        assert SP-160<=addr and addr+size<=SP or addr in (POINT,POINT+4) and size==4,hex(addr)
        if addr in (POINT,POINT+4) and KERNEL<=owner[0]<KERNEL+SIZES[KERNEL]:
            stores.append((addr,value))
    vm.hook_add(UC_HOOK_CODE,on_code)
    vm.hook_add(UC_HOOK_MEM_READ,on_read)
    vm.hook_add(UC_HOOK_MEM_WRITE,on_write)
    vm.emu_start(entry|1,RET+2,count=256)
    assert returned == [RET]
    got = struct.unpack("<2i",vm.mem_read(POINT,8))
    expected, expected_stores = model(entry,sign,grid_x,grid_y,scale,shift,point)
    assert (got,stores)==(expected,expected_stores),(hex(entry),point,got,expected,stores,expected_stores)
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in REG[4:12]]==list(values[4:12])
    assert vm.reg_read(REG[0])==stores[-1][1]
    return got


def run_caller(image, sign, mode, gx, gy, point, covered):
    forward, inverse = 0x63d1ce76,0x63d1ce6a
    entry = inverse if sign else forward
    dispatch, adapter = 0x6388e0c0,0x638859c0
    divisor, diagnostic = 0x635d9da0,0x6388d2e4
    log = 0x643156a0
    desc, dimensions, xpos, ypos = [SCRATCH+n*0x100 for n in range(5,9)]
    w,h = 640,480
    book = bytearray(28)
    struct.pack_into("<2I",book,0,XGRID,YGRID)
    struct.pack_into("<4B",book,8,1,1,4,6)
    struct.pack_into("<2HI",book,20,21,48,mode)
    records = [(desc,book),(dimensions,struct.pack("<2H",w,h)),
               (xpos,struct.pack("<i",point[0])),(ypos,struct.pack("<i",point[1])),
               (XGRID,struct.pack("<121h",*(v for row in gx for v in row))),
               (YGRID,struct.pack("<121h",*(v for row in gy for v in row)))]
    code = [(entry,entry+12),(dispatch,dispatch+244),(adapter,adapter+180),
            (KERNEL,KERNEL+244),(REFLECT,REFLECT+52),(FOLD,FOLD+114),
            (diagnostic,diagnostic+6),(divisor,0x635da034)]
    read = [(addr,addr+len(data)) for addr,data in records] + [
        (SP-384,SP),(diagnostic+8,diagnostic+12),(adapter+172,adapter+180),
        (0x645aae60,0x645aae64),(0x64316993,0x64316994)]
    vm = Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    pages = set()
    for lo,hi in code+read+[(log,log+4096)]:
        for page in range(lo&-4096,(hi+4095)&-4096,4096):
            if page in pages:
                continue
            vm.mem_map(page,4096)
            pages.add(page)
            if BASE<=page and page+4096<=BASE+len(image):
                vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(RET,4096)
    for addr,data in records:
        vm.mem_write(addr,bytes(data))
    args = (desc,dimensions,xpos,ypos,*range(0xface004,0xface00d))
    for reg,value in zip(REG,args):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    events = []
    returns = []
    def on_code(_,pc,size,__):
        if pc==RET:
            returns.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc and pc+size<=hi for lo,hi in code),hex(pc)
        covered.add(pc)
    def on_read(_,access,addr,size,value,__):
        assert any(lo<=addr and addr+size<=hi for lo,hi in read),hex(addr)
    def on_write(_,access,addr,size,value,__):
        if SP-384<=addr and addr+size<=SP:
            return
        assert addr in (xpos,ypos) and size==4 or addr in (log+0x24,log+0x26,log+0x28,log+0x2a) and size==2,hex(addr)
        events.append((addr,value))
    vm.hook_add(UC_HOOK_CODE,on_code)
    vm.hook_add(UC_HOOK_MEM_READ,on_read)
    vm.hook_add(UC_HOOK_MEM_WRITE,on_write)
    from unicorn import UC_HOOK_MEM_INVALID
    vm.hook_add(UC_HOOK_MEM_INVALID, lambda _,a,p,n,v,d: print(hex(p), hex(vm.reg_read(arm.UC_ARM_REG_PC)),file=sys.stderr) or False)

    vm.emu_start(entry|1,RET+2,count=4096)
    assert returns==[RET] and vm.reg_read(REG[0])==0
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in REG[4:12]]==list(args[4:12])
    normal = tuple((coord<<8)//dim for coord,dim in zip(point,(w,h)))
    transformed,_ = model(REFLECT if mode==1 else FOLD,sign,gx,gy,(21,48),(12,14),normal)
    result = tuple((coord*dim)>>8 for coord,dim in zip(transformed,(w,h)))
    expected_writes = [(log+0x26,point[0]>>8),(log+0x24,point[1]>>8),
                       (xpos,result[0]),(ypos,result[1]),
                       (log+0x2a,result[0]>>8),(log+0x28,result[1]>>8)]
    assert events==expected_writes, (sign,mode,point,events,expected_writes)
    return result


def main():
    image = Path(sys.argv[1]).read_bytes()
    path = Path(sys.argv[2]).resolve()
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    assert len(image)==16674456 and sha256(image).hexdigest()==STOCK_SHA
    assert sha256(path.read_bytes()).hexdigest()==INDEX_SHA
    with sqlite3.connect(path.as_uri()+"?mode=ro",uri=True) as db:
        for entry,size in SIZES.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchone()==(size,"code","prologue")
        for a,b,c in [(0x63d1ac3c,REFLECT,KERNEL),(0x63d1b0ac,FOLD,KERNEL)]:
            assert db.execute("SELECT 1 FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",(a,b,c)).fetchone()
    keys = ('0x638859c0', '0x6388e260', '0x63d1ab2c', '0x63d1ac20', '0x63d1b064', '0x63d1ce6a', '0x63d1ce76')
    ledger_files = (
        'docs/avcam-map/dag-functions-3.jsonl',
        'docs/avcam-map/linked-decompiled-functions-1.jsonl',
        'docs/avcam-map/linked-decompiled-functions-3.jsonl',
        'docs/avcam-map/linked-functions-3.jsonl',
        'docs/avcam-map/linked-v2-functions-3.jsonl',
        'docs/avcam-map/linked-v4-upgrades-1.jsonl',
    )
    owners = []
    for name in ledger_files:
        for line in Path(name).read_text().splitlines():
            row = json.loads(line)
            if row["va"] in keys:
                owners.append((row["va"], row["state"], name))
    owners.sort()
    specs = {key for key, state, _ in owners if state == "SPEC_READY"}
    assert specs == set(keys) - {hex(KERNEL)}
    assert any(key == hex(KERNEL) and state == "DECOMPILED" for key, state, _ in owners)
    points = [0,1,8191,8192,8193,16384,24575,32767,32768,32769,40960,57343,57344,65535,65536]
    covered = set()
    digest = sha256()
    by_entry = {}
    for entry in SIZES:
        count = 0
        for sign in (0,1):
            for seed in range(2):
                gx = [[(seed+2)*x*y-13*y+3*x-51 for x in range(11)] for y in range(11)]
                gy = [[-x*y+11*y-(seed+4)*x+39 for x in range(11)] for y in range(11)]
                for x in points:
                    for y in points:
                        moved = run(image,entry,sign,gx,gy,(21,48),(4,6),(x,y),covered)
                        digest.update(struct.pack("<2i",*moved))
                        count += 1
        by_entry[hex(entry)] = count
    gx = [[3*x*y-13*y+3*x-51 for x in range(11)] for y in range(11)]
    gy = [[-x*y+11*y-5*x+39 for x in range(11)] for y in range(11)]

    caller_coverage = set()
    caller_points = [(x*256+fx,y*256+fy) for x in (4,127,320,635)
                     for y in (4,96,240,475) for fx,fy in ((0,0),(73,201))]
    for sign in (0,1):
        for mode in (1,2):
            for point in caller_points:
                moved = run_caller(image,sign,mode,gx,gy,point,caller_coverage)
                digest.update(struct.pack("<2i",*moved))
            by_entry[f"image-caller-{sign}-mode-{mode}"] = len(caller_points)
    print(json.dumps({"image_caller_pcs":sorted(map(hex,caller_coverage)),"image_sha256":STOCK_SHA,"index_sha256":INDEX_SHA,
                      "prior_ownership":owners,"returns":by_entry,"kernel_pcs":sorted(map(hex,covered)),
                      "outputs_sha256":digest.hexdigest()},indent=2,sort_keys=True))


if __name__ == "__main__":
    main()
```
