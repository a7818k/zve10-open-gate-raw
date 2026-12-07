# E8545 — GEN_GridList layout and scrolling on ILCE-6400 v2.00

2026-12-02. Ten O1C exports advance from LOCATED to SPEC_READY for the concrete base-class paths below. The observations concern object state and return values in original instructions. The fixtures do not instantiate an application, lay out a screen or observe a camera.

## Identity and reproduction

The clean upstream base was `2ed054042736695f1dce2ded0bd6491611523475`. This macOS run used CPython 3.15.2, Capstone 5.0.7, pyelftools 0.33, Unicorn 2.1.4, Python SQLite 3.54.1 and shasum 6.02. The prepared ELF was present.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
python -m tools.research.libobj_indexer build "$LIBOBJ" --out artifacts/analysis/libobj-map
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
sqlite3 artifacts/analysis/libobj-map/libobj_map.sqlite "SELECT printf('%08x',vaddr),size,symbol,domain FROM exports WHERE vaddr IN (0x3e8430,0x3e844c,0x3e8802,0x3e8e6c,0x3e9418) ORDER BY vaddr"
```

Both hashes matched. The fresh index returned 1,853 exports, 60,213 function entries, 1,919 imports, 1,548 tags and 10 ABI items. Git status for the tracked map was empty. To inspect the normalized bounds against the ELF, run the following in the same shell.

```sh
python - <<'PY'
import os, sqlite3
from pathlib import Path
from tools.research.libobj_abi_replay import Image
image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect("file:artifacts/analysis/libobj-map/libobj_map.sqlite?mode=ro", uri=True)
for va in (0x3e8430, 0x3e844c, 0x3e8802, 0x3e8e6c, 0x3e9418):
    name, size, shard = db.execute("SELECT symbol,size,domain FROM exports WHERE vaddr=?", (va,)).fetchone()
    assert image.byname[name] == (va | 1, size, "STT_FUNC") and shard == "O1C"
    body = list(image.md.disasm(image.read(va, size), va))
    assert body[-1].address + body[-1].size == va + size
    print(name, [(hex(i.address), i.mnemonic, i.op_str) for i in body])
PY
```

## Contracts

All addresses are ELF virtual addresses at load base zero. The first five exports are Thumb functions. On entry r0 points to the GridList. Each object offset below is in bytes. Integer arithmetic and transfers use 32-bit words unless noted. Setter return types are absent from the mangling. No independent return value is established for them.

| Export and half-open bounds | Original behavior |
| --- | --- |
| `setScrollAreaLineNum(unsigned)` [0x3e8430, 0x3e8442) | Stores r1 at +0x31c (0x3e8436), loads virtual slot +0x148 at 0x3e843a and calls it at 0x3e843e with this in r0. Returns at 0x3e8440. Even a repeated value dispatches. |
| `setScrollAreaStepNum(unsigned)` [0x3e844c, 0x3e845e) | Stores r1 at +0x318 (0x3e8452), loads the same slot at 0x3e8456 and calls at 0x3e845a, returning at 0x3e845c. Both setters store the entire input word without clamping. |
| `getItemNoFromLineNo(int)` [0x3e8802, 0x3e8824) | Saves the signed line argument from r1 at 0x3e880a. Calls slot +0x114 at 0x3e8810, reloads the vptr at 0x3e8812, and calls +0x128 at 0x3e881c with this restored. At 0x3e881e it adds the first result to the input line, then multiplies by the second result at 0x3e8820. The low 32 bits return in r0 at 0x3e8822. The stock slot targets read first line (+0x194 at 0x3e8420) and step (+0x318 at 0x3e8446). No bounds check in this export. |
| `setOrientation(OrientationType)` [0x3e8e6c, 0x3e8e86) | Loads +0x330 at entry, compares the full word with r1 at 0x3e8e72 and branches to the return at 0x3e8e84 on equality. On change, 0x3e8e7a stores r1 at +0x330 and 0x3e8e82 calls slot +0x148. No enum range check here. |
| `getScrollAreaPixelOffset()` [0x3e9418, 0x3e9428) | Forms r1 = this+0x1d8 at 0x3e941a, restores LR, and tail-branches at 0x3e9424 to 0x3e91c8. Returns a binary32 bit pattern in r0 via 0x3e921c. |

For the first four exports, E8521's GridList vptr is 0x0133c908. The relocations at 0x0133ca1c, 0x0133ca30 and 0x0133ca50 bind slots +0x114, +0x128 and +0x148 to Thumb entries 0x3e841d, 0x3e8443 and 0x3eb28d. The last is `restartItemRequest()`. It reads the **byte** at +0x314 at 0x3eb28c and branches directly to its return when zero. For a nonzero byte the next instruction at 0x3eb29a reads +0x1d4 and may dispatch request work. The bounded setter contract ends before that active path. Subclass overrides may have different effects.

For the pixel getter, the helper reads +0x330 and makes an unsigned comparison against 3 at 0x3e91d0. Its table at 0x3e91d8 selects the following cases. Within 0–3 the receiver for virtual slot +0x1c is the embedded WidgetNode itself.

| Orientation word | Slot call | Component read | Sign and result |
| ---: | --- | --- | --- |
| 0 | 0x3e91e2 | +4 at 0x3e91e4 | negate Y at 0x3e9204 |
| 1 | 0x3e91f0 | +4 at 0x3e91f2 | Y |
| 2 | 0x3e91fe | +0 at 0x3e9200 | negate X at 0x3e9204 |
| 3 | 0x3e9210 | +0 at 0x3e9212 | X |
| above 3 | none | literal 0x3e9224 at 0x3e9218 | +0.0 |

GridList constructs its node through the WidgetNode constructor PLT at 0x3ea6ac. In the bound constructor (0x5e9e94), 0x5e9ea8–0x5e9eac load the table via GOT word 0x013700a4 and install its address point (+8). Slot +0x1c at the resulting 0x0133a768 binds to `Widget::getLocalPos` (0x5ed4e2). It adds +0x30 at 0x5ed4e4 and tail-calls the Element getter through the Thumb/ARM PLT at 0x0ff074. Its defined same-image target adds +0x1c at 0x601712. Thus the base node supplies the two words at GridList+0x224 and +0x228. Screen-axis names for the enum and any later scroll producer remain open.

## Bounded original-code replay

The example uses the repository's hash-checking E2748 loader. Heap objects are constructed fixtures. All executable instructions come from the ELF. Only the single identified PLT transfer is admitted, with its GOT slot eagerly bound to the exact defined symbol. All other PLT stops remain active. Each case checks return to the LR sentinel, restored SP, the complete sequence of non-stack writes, and the relevant output or dispatch. The bound is 64 instructions per invocation.

```sh
python - <<'PY'
import os
from pathlib import Path
from unicorn.arm_const import UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC
from tools.research.libobj_abi_replay import Emu, Image, STACK, STACK_SIZE

class GridReplay(Emu):
    def _code(self, uc, addr, size, data):
        if addr in (0xff074, 0xff078, 0xff07c, 0xff080):
            self.trace.append(addr)
            self.count += 1
            if self.count > self.max_insns:
                raise RuntimeError("PLT instruction budget exceeded")
        else:
            super()._code(uc, addr, size, data)

image = Image(Path(os.environ["LIBOBJ"]))
emu = GridReplay(image)
emu.max_insns = 64
obj = emu.alloc(0x3ac, "GridList")
emu.w32(obj, 0x133c908)
node_table = emu.r32(0x13700a4) + 8
assert node_table == 0x133a768 and emu.r32(node_table + 0x1c) == 0x5ed4e3
emu.w32(obj + 0x1d8, node_table)
slot = image.plt[0xff074]
target, size, kind = image.byname[slot["name"]]
assert (slot["got"], target, size, kind) == (0x136aef8, 0x601711, 8, "STT_FUNC")
emu.w32(slot["got"], target)
emu.uc.reg_write(UC_ARM_REG_C1_C0_2, 0xf00000)
emu.uc.reg_write(UC_ARM_REG_FPEXC, 0x40000000)

def check(va, arg, result, writes, pcs):
    assert emu.call(va, [obj, arg]) == ("return",)
    assert emu.sp_out == STACK + STACK_SIZE - 0x1000 and emu.r0 == result
    assert emu.count <= 64
    observed = [(a - obj, n, v) for _, a, n, v in emu.writes
                if not STACK <= a < STACK + STACK_SIZE]
    assert observed == writes and all(pc in emu.trace for pc in pcs)
    for off, width, value in writes:
        assert emu.r32(obj + off) == value
    print(hex(va), hex(arg & 0xffffffff), hex(result), emu.count)

for va, off in ((0x3e8430, 0x31c), (0x3e844c, 0x318)):
    for word in (0, 7, 7, 0xffffffff):
        check(va, word, obj, [(off, 4, word)], [0x3eb28c, 0x3eb306])
for first, line, step, expected in ((5,-2,7,21), (0,-1,3,0xfffffffd),
                                    (0xffffffff,2,7,7), (0,9,0,0)):
    emu.w32(obj + 0x194, first)
    emu.w32(obj + 0x318, step)
    check(0x3e8802, line, expected, [], [0x3e8420, 0x3e8446, 0x3e8822])
check(0x3e8e6c, 3, obj, [(0x330, 4, 3)], [0x3eb28c, 0x3eb306])
check(0x3e8e6c, 3, obj, [], [0x3e8e84])
assert 0x3e8e82 not in emu.trace
emu.w32(obj + 0x224, 0x40200000)  # X = +2.5
emu.w32(obj + 0x228, 0xc0e00000)  # Y = -7.0
for orientation, expected in ((0,0x40e00000), (1,0xc0e00000), (2,0xc0200000),
                              (3,0x40200000), (4,0), (0xffffffff,0)):
    emu.w32(obj + 0x330, orientation)
    path = [0x5ed4e2, 0xff080, 0x601712] if orientation < 4 else [0x3e9218]
    check(0x3e9418, 0, expected, [], path)
PY
```

All 20 cases returned. The line and step setters took 14 instructions each, item lookup 23, and the changed and equal orientation paths 17 and 6. Pixel orientations 0–3 took 34, 32, 33 and 32 instructions respectively. Both default cases took 13.

The earlier [linked-export replay](2749-libmpr-libobj-linked-export-replay.md) recorded faults and indirect calls for the setters and item lookup, one returning orientation case, and a VFP boundary at 0x3e9218 for the pixel getter. Its [historical receipts](../libobj-map/linked-functions.jsonl) remain intact. This run exercises concrete base-class vtables and enables VFP for ordinary single-precision reads and negation. No call is stubbed. Active item requests, subtype dispatch and pixel placement in a rendered frame still need their own evidence. The [constructor study](8521-libobj-o1c-gen-lifecycle.md) documents object provenance.

## Adjacent separator and mode exports

The same image and constructed GridList also exercise the five adjacent exports below. All five are odd-valued Thumb STT_FUNC entries. Each interval is half-open. All virtual dispatch here uses the stock GridList address point at 0x0133c908.

| Export and bounds | ABI and behavior |
| --- | --- |
| `setSrparatorLineNo(bool,unsigned)` [0x3e882e, 0x3e884e) | The ELF spells the name “Srparator”. r0 is this, r1 the flag and r2 the line. Slot +0x138 is called at 0x3e883e. If the unsigned line is at least the returned count (0x3e8842), return. Otherwise 0x3e8844 loads the word pointer at +0x38c. If non-null, 0x3e884a writes one byte at pointer+line. No setter return value is inferred. |
| `isSeparatorLine(unsigned)` [0x3e884e, 0x3e8872) | r1 is the line. Call the same slot at 0x3e885c. Out of range returns zero at 0x3e886a. A null +0x38c returns zero via 0x3e8868. Otherwise 0x3e886e returns the zero-extended byte in r0. |
| `setSelectMode(SelectMode)` [0x3e8e90, 0x3e8eaa) | Compare the word at +0x32c with r1 at 0x3e8e96. Return on equality via 0x3e8e9a. On change store the word at 0x3e8e9e, call +0x148 at 0x3e8ea6 and return at 0x3e8ea8. |
| `setScrollLastPageMode(ScrollLastPageMode)` [0x3e8eb4, 0x3e8ece) | Same operation on the word at +0x33c. Compare at 0x3e8eba, branch on equality at 0x3e8ebe, write at 0x3e8ec2, dispatch at 0x3e8eca and return at 0x3e8ecc. |
| `setLoop(bool)` [0x3e8ed8, 0x3e8ef2) | Load an unsigned byte at +0x1d4, compare with r1 at 0x3e8ede and return on equality via 0x3e8ee2. On change write the low byte at 0x3e8ee6, dispatch at 0x3e8eee and return at 0x3e8ef0. Tested bool arguments are 0 and 1. |

The three mode setters use the same restart slot and inactive path as the orientation setter. The separator methods instead call the Thumb pointer 0x3e8469 at 0x0133ca40. The helper loads step (+0x318 at 0x3e8468) and item count (+0x320 at 0x3e8472). Either zero gives zero lines. Otherwise it subtracts one from count, calls the arithmetic helper at 0xe38a08 from 0x3e847a and increments the result at 0x3e847e. The tested results agree with rounding item count up to a whole number of lines. The pointer at +0x38c and its storage are supplied by the fixture. The allocation and lifetime of that storage remain open.

```sh
python - <<'PY'
import os, sqlite3
from pathlib import Path
from tools.research.libobj_abi_replay import Emu, Image, STACK, STACK_SIZE
image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect("file:artifacts/analysis/libobj-map/libobj_map.sqlite?mode=ro", uri=True)
m = Emu(image)
m.max_insns = 256
o = m.alloc(0x3ac, "GridList")
flags = m.alloc(4, "separator bytes")
m.w32(o, 0x133c908)
assert m.r32(0x133ca40) == 0x3e8469
for va in (0x3e882e, 0x3e884e, 0x3e8e90, 0x3e8eb4, 0x3e8ed8):
    name, size, shard = db.execute("SELECT symbol,size,domain FROM exports WHERE vaddr=?", (va,)).fetchone()
    assert image.byname[name] == (va | 1, size, "STT_FUNC") and shard == "O1C"
    body = list(image.md.disasm(image.read(va, size), va))
    assert body[-1].address + body[-1].size == va + size
    print(name, [(hex(i.address), i.mnemonic, i.op_str) for i in body])

def run(va, args, writes):
    assert m.call(va, [o, *args]) == ("return",)
    assert m.sp_out == STACK + STACK_SIZE - 0x1000 and m.count <= 256
    assert [(a,n,v) for _,a,n,v in m.writes if not STACK <= a < STACK+STACK_SIZE] == writes
    print(hex(va), args, hex(m.r0), m.count)
    return m.r0

for va, offset, width in ((0x3e8e90,0x32c,4), (0x3e8eb4,0x33c,4), (0x3e8ed8,0x1d4,1)):
    for word, changed in ((0,False), (1,True), (1,False), (0,True)):
        run(va, [word], [(o+offset,width,word)] if changed else [])
        assert int.from_bytes(m.uc.mem_read(o+offset,width), "little") == word
        assert (0x3eb28c in m.trace) == changed

for items, step, line, present, valid in (
    (9,4,2,True,True), (9,4,3,True,False), (9,4,0xffffffff,True,False),
    (9,4,0,False,False), (9,0,0,True,False), (0,4,0,True,False),
    (8,4,2,True,False), (10,3,3,True,True)):
    m.w32(o+0x320, items)
    m.w32(o+0x318, step)
    m.w32(o+0x38c, flags if present else 0)
    m.w32(flags, 0)
    run(0x3e882e, [1,line], [(flags+line,1,1)] if valid else [])
    assert m.r32(flags) == ((1 << (8*line)) if valid else 0)
    assert run(0x3e884e, [line], []) == int(valid)
    assert 0x3e8468 in m.trace
PY
```

All 28 additional cases returned with zero stubbed calls. The earlier linked receipts stopped at the separator slot in both methods and only reached returns on one of four generic inputs for each mode setter. The ten export promotions in E8545 count only toward the exported API metric.
