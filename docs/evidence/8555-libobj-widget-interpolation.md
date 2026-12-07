# E8555 — Widget interpolation, animation thresholds and icon offsets

On 2026-12-02, 32 original-code replays on the ILCE-6400 v2.00 updater ELF established five local O1C export contracts. The two balloon classes interpolate each axis independently and permit extrapolation. A large delta switches that axis directly to its endpoint. The icon offset setter marks the object dirty only when its coordinate comparison detects a change. The two GridList setters apply different rules to their floating-point input.

## Inputs and bounds

From upstream `2ed054042736695f1dce2ded0bd6491611523475`, using CPython 3.15.2, Capstone 5.0.7, pyelftools 0.33, Unicorn 2.1.4 and SQLite 3.54.1 (Python). The updater and prepared ELF both matched these pins. The SQLite index was built locally from that ELF and returned the five O1C symbols and sizes below. Addresses are ELF VAs. Each entry has STT_FUNC type and the Thumb bit set in its ELF symbol value.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
python -m tools.research.libobj_indexer build "$LIBOBJ" --out artifacts/analysis/libobj-widget-numerics/index
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
sqlite3 artifacts/analysis/libobj-widget-numerics/index/libobj_map.sqlite "SELECT printf('%08x',vaddr),size,symbol,domain FROM exports WHERE vaddr IN (0x3e87dc,0x3e8872,0x3e16e2,0x3c7d28,0x3d6cac) ORDER BY vaddr"
```

| Export | Start | Size | Contract |
| --- | --- | ---: | --- |
| GEN_GridList::setFitInterpRate(float) | 0x3e87dc | 28 | Takes the binary32 encoding in r1, moves it into s14 at entry, and loads the binary32 literal 0x3e4ccccd (approximately 0.2) from 0x3e87f4. At 0x3e87e6 it multiplies in single precision and stores the result word at this+0x364 at 0x3e87ec. Returns at 0x3e87f0. |
| GEN_GridList::setStopAnimOffset(float) | 0x3e8872 | 24 | Compares the r1 float with zero at 0x3e8878. The 0x3e8884 conditional store writes this+0x3a8 for nonnegative ordered values, preserving the sign of negative zero. Negative numbers and unordered comparisons leave the word untouched. Returns at 0x3e8888. |
| GEN_Icon::setPosOffset(float,float) | 0x3e16e2 | 56 | r1/r2 carry X/Y. Compares this+0x1f8 with X at 0x3e16ec. On equality, also compares this+0x1fc with Y at 0x3e1700. If both compare equal, return at 0x3e1718. Otherwise write both words at 0x3e170c and 0x3e1710, then byte 1 at this+0x205 at 0x3e1714. A changed coordinate also rewrites its partner. |
| GEN_IconBalloon::calcAnimePos(Vector2,Vector2,unsigned char,unsigned char) | 0x3c7d28 | 192 | Emits a pair of binary32 values as described below. Last executable instruction at 0x3c7dde. |
| GEN_Balloon::calcAnimePos(Vector2,Vector2,unsigned char,unsigned char) | 0x3d6cac | 192 | Same complete symbol body, including both literals. Independently entered and replayed at its own address. Last executable instruction at 0x3d6d62. |

For the first three setters r0 is the object. No semantic return value is inferred. In the balloon entries r0 is the destination buffer, r1/r2 carry the start coordinates, r3 carries the target X, and the incoming stack carries target Y at SP+0, progress at SP+4 and total at SP+8. The two counters are loaded as unsigned bytes. No object fields are read.

Offsets in this paragraph are relative to either balloon entry. Equal counters or total zero select the endpoint (+0x2a/+0x30 branches). Otherwise progress zero writes the start pair (+0x34/+0x38). On the remaining path each coordinate uses the single-precision difference (X +0x3e, Y +0x70). The conversion to signed integer truncates toward zero. The guard adds 0x007fffff to that integer and compares the word unsigned with 0x00fffffe (X +0x50/+0x52, Y +0x82/+0x84). Inside the interval, the original code multiplies the float delta by progress, divides by total and adds the start coordinate (X +0x60/+0x68/+0x6c, Y +0x92/+0x9a/+0x9e). Outside the interval it keeps that axis's endpoint. The final pair goes to [r0] and [r0+4] at +0xa2/+0xa6. The bounded cases cover ordinary finite coordinates, the 8,388,607 boundary, positive and negative 8,388,608 deltas, and progress greater than total. Display timing, FPSCR trap-enabled operation and the full non-finite balloon input space remain open.

## Replay

Run the following from the project root after the identity checks. The image loader verifies the ELF hash. Each case seeds its declared inputs, enables VFP with FPSCR zero and checks return, restored SP, every non-stack write and the resulting field bytes. No imports, host-provided function results or camera services participate.

```sh
python - <<'PY'
from pathlib import Path
import struct
from unicorn.arm_const import UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC, UC_ARM_REG_FPSCR
from tools.research.libobj_abi_replay import Emu, Image, STACK, STACK_SIZE

def bits(value):
    return int.from_bytes(struct.pack('<f', value), 'little')

def scalar(word):
    return struct.unpack('<f', word.to_bytes(4, 'little'))[0]

image = Image(Path('firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so'))
emu = Emu(image)
emu.max_insns = 80
emu.uc.reg_write(UC_ARM_REG_C1_C0_2, 0xf00000)
emu.uc.reg_write(UC_ARM_REG_FPEXC, 1 << 30)
obj = emu.alloc(0x3ac, 'object or result')
cases = 0

def check(va, args, stack_args, expected, final):
    global cases
    emu.uc.reg_write(UC_ARM_REG_FPSCR, 0)
    assert emu.call(va, [obj,*args], stack_args) == ('return',)
    assert emu.sp_out == STACK + STACK_SIZE - 0x1000 and emu.count <= 80
    writes = [(a-obj,n,v) for _,a,n,v in emu.writes if not STACK <= a < STACK+STACK_SIZE]
    assert writes == expected, (hex(va),writes,expected)
    for off,width,data in final:
        assert int.from_bytes(emu.uc.mem_read(obj+off,width),'little') == data
    cases += 1
    print(hex(va), args, stack_args, writes, emu.count)

for value in (0., -0., 1., -1., 5., 7.5):
    out = bits(value * scalar(image.word(0x3e87f4)))
    store = [(0x364,4,out)]
    check(0x3e87dc, [bits(value)], [], store, store)
for value,accepted in ((0.,True),(-0.,True),(-1.,False),(9.,True),(float('nan'),False)):
    emu.w32(obj+0x3a8, bits(99.))
    store = [(0x3a8,4,bits(value))]
    check(0x3e8872,[bits(value)],[],store if accepted else [],store if accepted else [(0x3a8,4,bits(99.))])
for x,y,changed in ((0.,0.,False),(1.,0.,True),(0.,-1.,True),(-0.,0.,False),(float('nan'),1.,True)):
    for offset in (0x1f8,0x1fc,0x205):
        emu.w32(obj+offset,0)
    store = [(0x1f8,4,bits(x)),(0x1fc,4,bits(y)),(0x205,1,1)]
    check(0x3e16e2,[bits(x),bits(y)],[],store if changed else [],store if changed else [(0x1f8,4,0),(0x1fc,4,0),(0x205,1,0)])
for va in (0x3c7d28,0x3d6cac):
    for sx,sy,ex,ey,n,d,wantx,wanty in (
        (2,3,6,9,0,2,2,3),(2,3,6,9,2,2,6,9),(2,3,6,9,0,0,6,9),
        (2,3,6,9,1,2,4,6),(2,3,6,9,3,2,8,12),(0,0,2**23,4,1,2,2**23,2),
        (0,0,4,-2**23,1,2,2,-2**23),(0,0,2**23-1,4,1,2,(2**23-1)/2,2),
    ):
        store=[(0,4,bits(wantx)),(4,4,bits(wanty))]
        check(va,[bits(sx),bits(sy),bits(ex)],[bits(ey),n,d],store,store)
print('cases',cases)
PY
```

The six scale cases, five nonnegative-store cases, five coordinate-pair cases and eight cases per balloon all returned under the 80-instruction bound. [E2749](2749-libmpr-libobj-linked-export-replay.md) credited the earlier linked runs as DECOMPILED. The previous symbolic pass stopped at VFP instructions. Its addresses and historical receipts are preserved in the [linked-export ledger](../libobj-map/linked-functions.jsonl). This evidence advances only these five exports to SPEC_READY.
