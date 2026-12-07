# E8567 — Grid item lookup and position

A visible GridList item returns the sum of its local position and the position of the grid's child container. A missing item returns a fallback vector derived from the grid gaps, orientation and visible line count. The first matching item wins. If that node is suppressed, a later node with the same ID does not replace it.

Three O1C exports advance to SPEC_READY for the tested stock paths. getItemPos advances from LOCATED. calcItemIndex and getListItem advance from DECOMPILED. All 3,802 calls returned through original code with zero stubbed calls. [Per-export receipts](../libobj-map/O1C-grid-child-layout.jsonl)

## Selecting the child

getListItem takes the grid in r0 and the requested ID in r1. At 0x003eb1ce it addresses the list at grid+0x350. The first node pointer is the word at that offset. Each node has a next pointer at +0, a widget pointer at +8 and a 32-bit state at +16. The lookup skips nodes whose widget pointer is null. It gets a nonnull widget's ID through vtable slot +0xb8 at 0x003eb1e4. In the concrete GEN_Label fixture that method reads the word at widget+0x150, at 0x003fe826.

After the ID matches, 0x003eb1ea reads the single byte at grid+0x369. If it is nonzero and the node's state equals exactly 2, the method returns null at 0x003eb208. The other matching cases return the widget at 0x003eb1f6. All 256 byte values were crossed with five node states. A four-node fixture included an empty node and two widgets with the same ID. Suppressing the first matching node returned null. Replacing its widget pointer with null allowed the later duplicate to be found.

## Computing a position

The exported getItemPos uses a hidden result pointer in r0, the grid in r1 and the requested ID in r2. It returns the result pointer in r0. The output holds two binary32 components. At 0x003eab9e and 0x003eaba2 it multiplies the line gap and step gap by −2. The helper called at 0x003eabba transforms that pair using the orientation at grid+0x330 and writes the result before the item search. This first vector survives when the list is empty, the item is missing, or the first match is suppressed.

Let S be the step gap at grid+0x324, L the line gap at +0x328, and N a positive visible line count at +0x31c. For the measured finite inputs, R is (N − 1) × L + 2L. Each component is computed by the original VFP instructions.

| Orientation | Fallback (X, Y) | Example for S=7.5, L=12.25, N=3 |
| ---: | --- | --- |
| 0 | (−2S, −2L) | (−15, −24.5) |
| 1 | (−2S, R) | (−15, 49) |
| 2 | (−2L, −2S) | (−24.5, −15) |
| 3 | (R, −2S) | (49, −15) |
| Other | (+0, +0) | (0, 0) |

The orientation dispatch at 0x003e94a4 selected each of the four cases. For orientations 1 and 3, the helper subtracts one from N, converts the unsigned result to float, and combines it with the original negative line component. The default path at 0x003e94f4 zeroes both components. The numerical examples cover finite gaps and positive line counts.

A visible match reaches the embedded widget at grid+0x1d8 (0x003eabe8). The firmware gets its local position and calls the matched widget's slot +0x1c for the child's local position. At 0x003eac02 it adds the two vectors into the output. The original widget getter resolves its coordinate pair at widget+0x4c. In the final duplicate-item fixture, the parent (100.25, −44.5) and child (5, −6.5) produced (105.25, −51). The verifier compared the two initial fallback writes and the two replacement writes on the main test matrix. Physical placement and derived widget overrides remain open.

## Normalizing a logical index

calcItemIndex takes the grid in r0 and the signed logical index in r1. It reads the count at grid+0x320 (0x003ea84e). Zero returns the incoming index unchanged. For positive counts the returned value is the nonnegative remainder. The negative path at 0x003ea85c takes the absolute value, divides one less than that magnitude by the count and adds a multiple of the count before the final remainder at 0x003ea874. With count 7 the inputs −8, −1, 0 and 7 returned 6, 6, 0 and 0. Eight counts were tested with 99 indices each, including both signed endpoints.

## Reproduction

Measured on 2026-12-02 from upstream commit `2ed054042736695f1dce2ded0bd6491611523475` and the E8545 GridList branch. CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. Both input SHA-256 values matched. Building the fresh ignored SQLite index left the tracked map clean. E8545 establishes the gap and orientation fields used here. E2748 identifies the concrete GridList and Label class tables. [GridList scroll evidence](8545-libobj-gridlist-scroll.md) · [Stock class hierarchy](2748-libobj-defroot-boot-and-menu-data-abi.md)

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/grid-child-layout.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(json.loads(s)["symbol"] for s in open("docs/libobj-map/O1C-grid-child-layout.jsonl")))' > "$OUT/symbols"
while read -r sym; do python -m tools.research.knowledge_map query "$sym"; done < "$OUT/symbols"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8567-libobj-grid-child-layout.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O1C-grid-child-layout.jsonl
```

All three rows reproduced. The verifier checks Thumb entry and symbol size, binds six PLT calls only to the same ELF's original definitions, enables VFP and starts each call with a restored CPU context. The longest return took 229 original instructions. A search for a concrete class named ListItem did not identify a usable receiver. The fixture instead uses the original GEN_Label address point, verifies its ID and position slots, and limits the claim to that implementation. The fixture does not instantiate a rendering pipeline.

```python
import json
import os
import sqlite3
import struct
from collections import Counter
from pathlib import Path

from tools.research.libobj_abi_replay import Emu, Image, STACK, STACK_SIZE
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
calc, position, item = 0x3ea84a, 0x3eab72, 0x3eb1c8
entries = {}
for pc, size, method in ((calc,52,"calcItemIndex"), (position,178,"getItemPos"), (item,68,"getListItem")):
    symbol, length, shard = db.execute("select symbol,size,domain from exports where vaddr=?", (pc,)).fetchone()
    assert length == size and shard == "O1C" and method in symbol and "GEN_GridList" in symbol
    assert image.byname[symbol][:2] == (pc|1,size)
    entries[pc] = (symbol,size)

thunks = set()
bindings = {}
for address, name in ((0x102b90,"14getItemGapStep"),(0x10249c,"14getItemGapLine"),(0x102a78,"Vector2C1"),
                      (0xfe940,"Widget11getLocalPos"),(0xff074,"Element11getLocalPos"),(0xfdae8,"Vector2pl")):
    entry = image.plt[address]
    assert name in entry["name"]
    bindings[entry["got"]] = image.byname[entry["name"]][0]
    arm = entry.get("arm_stub",address)
    thunks.update((address,arm,arm+4,arm+8))
class GridReplay(Emu):
    def _code(self,uc,addr,width,ctx):
        if addr in thunks:
            self.trace.append(addr)
            self.count += 1
        else:
            super()._code(uc,addr,width,ctx)

emu = GridReplay(image)
for got, address in bindings.items():
    emu.w32(got,address)
emu.uc.mem_protect(0,image.mapped()[0],UC_PROT_READ|UC_PROT_EXEC)
emu.uc.reg_write(UC_ARM_REG_C1_C0_2,0xf00000)
emu.uc.reg_write(UC_ARM_REG_FPEXC,1<<30)
pristine = emu.uc.context_save()
emu.max_insns = 1400
grid = emu.alloc(0x400,"grid")
output = emu.alloc(8,"Vector2 result")
nodes = [emu.alloc(20,"item node") for _ in range(4)]
widgets = [emu.alloc(0x180,"label widget") for _ in range(3)]
emu.w32(grid,0x133c908)
label_vtable = 0x133ab38
assert (emu.r32(label_vtable+0xb8),emu.r32(label_vtable+0x1c)) == (0x3fe823,0x5ed4e3)
emu.uc.mem_write(grid+0x1d8+0x4c,struct.pack("<ff",100.25,-44.5))
for n,p in enumerate(widgets):
    emu.w32(p,label_vtable)
    emu.w32(p+0x150, (40,41,40)[n])
    emu.uc.mem_write(p+0x4c,struct.pack("<ff",2.5*n,-3.25*n))
for n,node in enumerate(nodes):
    emu.w32(node,nodes[n+1] if n<3 else 0)
    emu.w32(node+8,0 if n==0 else widgets[n-1])
    emu.w32(node+16,2 if n==1 else 0)
counts = Counter()
longest = Counter()

def run(pc,args):
    emu.uc.context_restore(pristine)
    result = emu.call(pc,args)
    assert result == ("return",) and emu.sp_out == STACK+STACK_SIZE-0x1000, (hex(pc),result)
    assert emu.count < emu.max_insns
    counts[pc] += 1
    longest[pc] = max(longest[pc],emu.count)
    return [(addr,width,value) for _,addr,width,value in emu.writes if not STACK<=addr<STACK+STACK_SIZE]

for count in (0,1,2,3,7,32,255,1000):
    emu.w32(grid+0x320,count)
    for logical in (*range(-48,49),-2147483648,2147483647):
        assert not run(calc,[grid,logical])
        assert emu.r0 == ((logical%count if count else logical)&0xffffffff), (count,logical,emu.r0)

def fword(x):
    return int.from_bytes(struct.pack("<f",x),"little")

for step,line in ((7.5,12.25),(0.5,2.0)):
    emu.w32(grid+0x324,fword(step))
    emu.w32(grid+0x328,fword(line))
    for lines in (1,3,6):
        emu.w32(grid+0x31c,lines)
        for orientation in (0,1,2,3,4,0xffffffff):
            emu.w32(grid+0x330,orientation)
            x,y = -2*step,-2*line
            fallback = ((x,y),(x,(lines-1)*line-y),(y,x),((lines-1)*line-y,x))
            initial = fallback[orientation] if orientation<4 else (0.0,0.0)
            for head in (0,nodes[0]):
                emu.w32(grid+0x350,head)
                for flag in (0,1,0x80):
                    emu.w8(grid+0x369,[flag])
                    for identifier in (39,40,41,42):
                        match = 0
                        if head and identifier == 41:
                            match = widgets[1]
                        elif head and identifier == 40 and not flag:
                            match = widgets[0]
                        assert not run(item,[grid,identifier]) and emu.r0==match
                        final = initial
                        if match:
                            i = widgets.index(match)
                            final = (100.25 + 2.5*i, -44.5 - 3.25*i)
                        emu.uc.mem_write(output,b"\xa5"*8)
                        writes = run(position,[output,grid,identifier])
                        expected = [(output,4,fword(initial[0])),(output+4,4,fword(initial[1]))]
                        if match:
                            expected.extend(((output,4,fword(final[0])),(output+4,4,fword(final[1]))))
                        assert emu.r0==output and writes==expected,(step,line,lines,orientation,identifier,writes,expected)
                        assert bytes(emu.uc.mem_read(output,8))==struct.pack("<ff",*final)
                        assert (0x63ebe2 in emu.trace)==bool(match)

# The first matching node ends the search. Only state 2 is suppressed.
emu.w32(grid+0x350,nodes[0])
emu.w32(grid+0x330,0)
for flag in range(256):
    emu.w8(grid+0x369,[flag])
    for state in (0,1,2,3,0xffffffff):
        emu.w32(nodes[1]+16,state)
        expected = 0 if flag and state==2 else widgets[0]
        assert not run(item,[grid,40]) and emu.r0==expected
# Expose the later duplicate by taking the first widget out of this node.
emu.w32(nodes[1]+8,0)
assert not run(item,[grid,40]) and emu.r0==widgets[2]
run(position,[output,grid,40])
assert emu.r0==output and bytes(emu.uc.mem_read(output,8))==struct.pack("<ff",105.25,-51.0)

for pc,(symbol,size) in entries.items():
    print(json.dumps(dict(symbol=symbol,entry=hex(pc),size=size,state="SPEC_READY",evidence=["E8567"],
                          returns=counts[pc],maximum_instructions=longest[pc],stubbed_calls=0),
                     separators=(",",":")))
```
