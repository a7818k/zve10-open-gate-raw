# E2613 — Packed color strategy record across all calibration selector bytes

The original Thumb TBB at 0x63af6424 indexes the packaged eight-byte table at 0x63af6428 with the low nibble of the calibration byte at offset 0x9c0. Stock PC-relative literals populate the result's +4 slot as follows.

| Selector | ADD site | Installed Thumb pointer | Native entry | Fixed key | Limiter BL |
| --- | --- | --- | --- | --- | --- |
| 2 | 0x63af6452 | 0x63d9641f | 0x63d9641e | 0x63d96420 | 0x63d96444 |
| 5 | 0x63af6476 | 0x63d963e5 | 0x63d963e4 | 0x63d963e4 | 0x63d96404 |
| 6 | 0x63af6482 | 0x63d963e5 | 0x63d963e4 | 0x63d963e4 | 0x63d96404 |
| 7 | 0x63af648e | 0x63d96399 | 0x63d96398 | 0x63d9639a | 0x63d963c0 |

At 0x63d9631e the caller constructs this dispatch record on its stack. It loads the +4 slot at 0x63d96322, calls it at 0x63d96328, and publishes the returned word at 0x63d9632c/30/34. The original producers at 0x63d8ed9a and 0x63d8edda call that dispatcher and later both tail-call or call the mapped CC dispatcher at 0x63d8fec6. This is shared record-level photographic context. The packaged selector does not identify which value an ordinary live initial configuration supplies.

All three wrappers reach 0x63af6830 before their limiter BL, directly or via 0x63d963c6. The shared producer calls 0x63af6714 at 0x63af6874. [E2502](2502-avcam-color-mixing-interpolation-and-quadratic-thresholds.md) independently verifies the two packed color halfword mixtures there, from the original calls at 0x63af674c/5a through the pack at 0x63af681e. The 0x63d96398 route also uses the exact same scalar mixture at 0x63d961bc. The two early LDR instructions at 0x63d96398 and 0x63d9641e explain why the indexed starts alone miss the dispatch association.

## Complete selector byte

The high nibble selects the +8 slot independently. High values 0, 1 and 2 install 0x63d96295, 0x63d962af and 0x63af66ed respectively. The byte at +0xc is set for low rows 2, 5, 6 and 7. The program below specifies all eight low rows. The packaged selector byte is zero. Other values in the replay are explicit calibration overlays.

The four original BLs at 0x63d962be, 0x63d962fc, 0x63d9631e and 0x63d96374 construct the record on their caller's own stack. Those callers next read offsets +0xc, +8, +4 and +0, respectively. The last caller also stores 100 to the preceding input record. All 256 selector bytes were tested at all four calls with two distinct record fills. Each extraction and profile gives 192 strategy-record returns to caller checkpoints, 1,024 low-nibble rejection stops at 0x63af64a6 and 832 high-nibble stops at 0x63af64d2. The stop PCs precede diagnostic BLs, with argument 0xb1 or 0xcd. The trace checks the exact order and width of all record writes. The hook-free machine checks the complete record and stack guards. In the three pointer-consuming windows, the replay stops at the original call instruction after checking the selected fixed strategy and argument registers.

The S9R row at 0x63af6408 spans 304 indexed bytes with the native instructions ending at 0x63af64da. The eight-byte inline jump table and the trailing literals are data. The ordinary returns visit 85 instruction starts, and the rejected layouts visit eight additional starts. The two remaining instruction starts are the diagnostic calls. [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) previously graded this row DECOMPILED at 3f861ca7 and 72a561c6. This record upgrades it to SPEC_READY for the 24 supported strategy-record layouts. The diagnostic returns, live calibration state and execution of the selected strategies are outside this contract. The three limiter wrappers and E2502's separate scalar blend retain their existing grades.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_dispatch_table; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_dispatch_table.py` | `78c4cc7e732265e607b13c15dbdcc8c75778da9df66e7cc18f92a34fe442c905` |

## color_dispatch_table.py

```python
"""Decode the color record and replay the four genuine numerical strategy selection calls."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE, ENTRY, END = 0x635c6000,0x63af6408,0x63af64da
PARAM,SLOT = 0x643349b8,0x645a3cb4
STACK,DATA = 0x15000000,0x15001000
SP = STACK+0x800
# Start, original BL, first stop after consuming the selected field, record offset.
WINDOWS=((0x63d962bc,0x63d962be,0x63d962c6,12),(0x63d962fa,0x63d962fc,0x63d96306,8),
         (0x63d9631c,0x63d9631e,0x63d96328,4),(0x63d9636c,0x63d96374,0x63d9637e,0))
BAD_LO,BAD_HI=0x63af64a6,0x63af64d2
LOW=((0x63af63f1,0x63d9628f),(0x63d96467,0x63d9644b),(0x63d96467,0x63d9641f),
     (0x63d96467,0x63d9640d),(0x63af63f1,0x63d9640d),(0x63d96467,0x63d963e5),
     (0x63af63f1,0x63d963e5),(0x63d96467,0x63d96399))
HIGH=(0x63d96295,0x63d962af,0x63af66ed)
REG=[getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]


def predict(byte):
    low,high=byte%16,byte//16
    first,second=LOW[low] if low<8 else LOW[0]
    writes=[(12,1,0),(0,4,first),(4,4,second)]
    if low in (2,5,6,7):
        writes.append((12,1,1))
    if low>=8:
        return writes,BAD_LO
    if high>=3:
        return writes,BAD_HI
    return writes+[(8,4,HIGH[high])],None


class Replay:
    def __init__(self,img,trace):
        self.trace=trace
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        self.pcs=set()
        self.ordinary=set()
        for addr,perm in ((ENTRY,5),(WINDOWS[0][0],5),(SLOT,1),(PARAM+0x9c0,1)):
            page=addr&~4095
            vm.mem_map(page,4096,perm)
            vm.mem_write(page,img[page-BASE:page-BASE+4096])
        vm.mem_map(STACK,8192,3)
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        vm.ctl_exits_enabled(True)
        vm.ctl_set_exits([BAD_LO,BAD_HI]+[end for _,_,end,_ in WINDOWS])
        if trace:
            vm.hook_add(u.UC_HOOK_CODE,self.observe,begin=ENTRY,end=END-1)
            vm.hook_add(u.UC_HOOK_MEM_WRITE,self.store)

    def store(self,vm,kind,addr,size,value,_):
        if SP<=addr<SP+16:
            self.writes.append((addr-SP,size,value))
        else:
            assert SP-16<=addr<addr+size<=SP or (self.offset==0 and (addr,size,value)==(DATA+0x10d,1,100))
    def observe(self,vm,pc,sz,_):
        self.pcs.add(pc)
        self.local.add(pc)
        if pc==ENTRY:
            self.calls+=1
            assert vm.reg_read(REG[0])==SP and vm.reg_read(arm.UC_ARM_REG_LR)==(self.site+5)

    def run(self,byte,window,fill):
        start,self.site,success,self.offset=window
        vm=self.vm
        stack=bytearray([fill]*4096)
        fixture=bytearray([0xd7]*4096)
        pack_into('<I',fixture,0x24,DATA+0x100)
        vm.mem_write(STACK,bytes(stack))
        vm.mem_write(DATA,bytes(fixture))
        vm.mem_write(PARAM+0x9c0,bytes([byte]))
        saved=[0xb3000000+i for i in range(13)]
        saved[4:6]=[DATA,DATA+0x200]
        for r,v in zip(REG,saved,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        self.calls,self.writes,self.local=0,[],set()
        vm.emu_start(start|1,success,count=160)
        writes,diagnostic=predict(byte)
        pc=vm.reg_read(arm.UC_ARM_REG_PC)
        assert pc==(diagnostic or success)
        for offset,size,value in writes:
            stack[0x800+offset:0x800+offset+size]=value.to_bytes(size,'little')
        if self.offset==0:
            fixture[0x10d]=100
        assert vm.mem_read(SP,0x800)==stack[0x800:] and vm.mem_read(STACK,0x7f0)==stack[:0x7f0]
        assert vm.mem_read(DATA,4096)==fixture
        if diagnostic:
            assert vm.reg_read(REG[0])==(0xb1 if diagnostic==BAD_LO else 0xcd)
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-16
        else:
            selected=int.from_bytes(stack[0x800+self.offset:0x800+self.offset+(1 if self.offset==12 else 4)],'little')
            assert vm.reg_read(REG[0 if self.offset==12 else 3])==selected
            if self.offset!=12:
                assert (vm.reg_read(REG[0]),vm.reg_read(REG[1]))==(saved[5],saved[4])
            if self.trace:
                self.ordinary.update(self.local)
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and [vm.reg_read(r) for r in REG[4:12]]==saved[4:12]
        if self.trace:
            assert self.calls==1 and self.writes==writes
        return pc,stack[0x800:0x810].hex()


def main():
    image,index=map(Path,sys.argv[1:])
    img=image.read_bytes()
    assert len(img)==16674456 and sha256(img).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    assert img[SLOT-BASE:SLOT-BASE+4]==pack('<I',PARAM) and img[PARAM+0x9c0-BASE]==0
    with sqlite3.connect(index.resolve().as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select size from function where va=?',(ENTRY,)).fetchall()==[(304,)]
        assert db.execute('select site_va from call_edge where callee_va=? order by site_va',(ENTRY,)).fetchall()==[(site,) for _,site,_,_ in WINDOWS]
        assert db.execute('select site_va from call_edge where callee_va=? order by site_va',(0x63af6ce8,)).fetchall()==[(0x63d963c0,),(0x63d96404,),(0x63d96444,)]
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for window in WINDOWS:
        site=window[1]
        ins,=md.disasm(img[site-BASE:site-BASE+4],site)
        assert (ins.mnemonic,ins.op_str)==('bl','#0x63af6408')
    obs,ctl=Replay(img,True),Replay(img,False)
    digest=sha256()
    stops=Counter()
    for byte in range(256):
        for window in WINDOWS:
            for fill in (0x5a,0xa5):
                result=obs.run(byte,window,fill)
                assert ctl.run(byte,window,fill)==result
                stops[hex(result[0])]+=1
                digest.update(repr((byte,window,fill,result)).encode())
    native = {i.address for lo,hi in ((ENTRY,0x63af6428),(0x63af6430,END))
              for i in md.disasm(img[lo-BASE:hi-BASE],lo)}
    assert native-obs.pcs == {BAD_LO,BAD_HI}
    assert len(obs.ordinary)==85 and len(obs.pcs)==93 and len(native)==95
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,cases=sum(stops.values()),stops=stops,
                          original_selector_byte=0,native_starts=len(native),ordinary_starts=len(obs.ordinary),visited=len(obs.pcs),output_sha256=digest.hexdigest()),indent=2))
if __name__=='__main__':
    main()
```
