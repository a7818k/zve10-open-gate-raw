# E1899 — Still-image extents across seventeen selectors

E1853 established ten normal geometry routes at exact entry `0x638df920`. This report tests those routes again and verifies complete returns for seven additional selectors. The original table at `0x638df932` has nineteen entries. The corrected 58,144-row index assigns this 660-byte prologue to S9R. Membership checks original Still callers at `0x638c272e`, `0x638c6782`, and `0x638d3532`.

The source is the 16,674,456-byte ILCE-6400 v2.00 packaged ORIL at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index used here has SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`.

## Additional ordinary geometry routes

R0 is the selector, r1 is an aligned prepared context, and r2 is the aligned writable geometry record. Width W and height H are u16 fields at record +0/+2. Requested width and height are at +0xc/+0xe. The ordinary output pair is at +0x34/+0x36. The formulas use positive input geometry and representable outputs. Context and records are separately staged in RAM.

| Selector | Original numerical result |
| --- | --- |
| 0 | With context word +0x6c44 equal to one, round context u32 +0x21c upward to 64 pixels for output width. With +0x6c44 zero and context word +0x6fd8 in the tested local set 0, 1, 3, 6, round W upward to 64 instead. Both return H rounded upward to 128 and store it at +0x36. |
| 1 | When bits 8 or 9 of W+127 are set, round W upward to 64. Otherwise the low-halfword result is `((W+895) & 0xfc00) + 128`. Store and return that width, and copy H unchanged. Widths 128 and 129 distinguish the branch. |
| 6, 7 | Copy the context u16 at +0x6afa to output width. If signed baseline width minus the widened sum of the u16 fields at record +4 and +8 is less than 64 or 80, respectively, replace the width with that sum plus the corresponding margin. Height is untouched. Residual r0 holds the margin if no replacement occurred or the replacement value otherwise. |
| 8 | Context u32 +0x34 values 0, 1, 2 and 3 select stock pairs (960,540), (960,720), (960,640), (960,960), respectively. The original table starts at `0x63e6186a`. Residual r0 keeps the selector. |
| 10 | The original pair helper uses context byte +0x90 values 0 or 1 for the first pair and 2 or 3 for the second. The original pointer slot `0x645a3998` names the separate context record. When its u32 +0x30 is one, the pairs are (800,3056) and (3056,512). Otherwise they are (960,1080) and (1920,808). It stores both halfwords and returns the selected height. The native helper was already documented in E1810. |
| 17 | Write requested width or height only when greater than its baseline field. Then ensure the current output width is at least requested width plus 64. When the requested width did not exceed baseline, this minimum applies to the preexisting output width. With equal requested and baseline height, the preexisting output height survives. Residual r0 keeps the selector. |

All 320 calls reach the original return and restore SP and r4–r11. The replay checks the complete output record, including untouched fields, on all calls. It measures 529 ordered halfword stores in 280 calls. Modes 3, 4, 17 and 18 run without memory hooks because Unicorn's Thumb IT instrumentation can perturb their execution. These 40 cases use the same original code bounds, read-only pages for context and stock data, and exact full-record comparison. They establish final state and return values, with the instruction disassembly supplying store order for those routes.

Selectors 9 and 13 call an unresolved downstream size provider via `0x638df004`. They are outside replay. Selector 0's context-dependent secondary call route is also outside replay, as are unsupported and diagnostic paths. The newly contracted local routes justify upgrading this existing row from LOCATED to DECOMPILED. No other function or tag changes grade.

## Reproduction

Use Python, Unicorn 2.1.4 and Capstone 5.0.7. The membership check uses the project shard rules and an image-matched SQLite index enriched with xrefs.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl
```

Both receipts have SHA-256 `2963afa660154623ae72a5d53226c38bf118b57cdeac41553f7764cf40de914a`. E1853 on upstream `fe217790` already credits this exact entry as LOCATED.

### verify.py

```python
"""Replay complete local still-image extent routes."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stack_bytes=0,trace_memory=True):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    pcs=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    map_range(RET, RET+4, u.UC_PROT_READ|u.UC_PROT_EXEC)
    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)

    def memory(machine,kind,addr,n,value,_):
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    if trace_memory:
        vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.emu_start(entry|1,RET,count=limit)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return (vm.reg_read(REGS[0]),writes,pcs,
            [bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch],
            tuple(vm.reg_read(reg) for reg in REGS))


def rounded_up(value, quantum):
    return ((value+quantum-1)//quantum)*quantum


def extent_oracle(mode,g):
    w,h,x0,y0,x1,y1,req_w,req_h,old_w,old_h=g
    ret=mode
    stores=[]
    if mode in (3,4,18):
        stores=[(0x34,w),(0x36,h)]
    if mode in (3,4,18):
        if req_w>w:
            stores.append((0x34,req_w))
        if req_h>h:
            stores.append((0x36,req_h))
        if mode in (4,18):
            width=next((val for off,val in reversed(stores) if off==0x34),old_w)
            minimum=req_w+(80 if mode==4 else 64)
            if width<minimum:
                stores.append((0x34,minimum))
    if mode==5 and 0<=h-y0-y1<=7:
        stores.append((2,y0+y1+8))
    if mode==12:
        stores=[(0x34,req_w),(0x36,req_h)]
    if mode==14:
        stores=[(0x34,req_w)]
    if mode==2:
        ret=rounded_up(h,16)
        stores=[(0x34,w),(0x36,ret)]
    if mode==11:
        ret=rounded_up(y0,64)
        stores=[(0x34,rounded_up(x0,64)),(0x36,ret)]
    if mode in (15,16):
        ret=rounded_up(h,8)
        stores=[(0x34,rounded_up(req_w+(80 if mode==15 else 64),16)),(0x36,ret)]
    return stores,ret


from collections import Counter
from struct import pack_into, unpack_from

STILL = 0x638DF920
MODES = tuple(sel for sel in range(19) if sel not in (9,13))
CTX = 0x14000000
GOT, GLOBAL = 0x645A3998, 0x64330A94
PAIR_8 = ((960,540),(960,720),(960,640),(960,960))
PAIR_10 = ((960,1080),(1920,808),(800,3056),(3056,512))
SAVED = {r:0x8714CA19+7*r for r in range(4,12)}
CODE = ((STILL,0x638DF932),(0x638DF958,0x638DF97E),(0x638DF9A8,0x638DF9B2),
        (0x638DF9C6,0x638DFAA4),(0x638DFAA8,0x638DFAB0),(0x638DFAC0,0x638DFADA),
        (0x638DFB1C,0x638DFB4E),(0x638DFB6E,0x638DFB72),(0x638DFB84,0x638DFB96),
        (0x63D3258E,0x63D3259A),(0x63D36698,0x63D366C0),(0x63CBB0CE,0x63CBB0DA),
        (0x638DEF74,0x638DEF9E),(0x638DEFB2,0x638DEFEA),(0x63AB8098,0x63AB829C))
STOCK = ((0x638DF932,0x638DF958),(0x638DFAA4,0x638DFAA8),(0x638DFBA8,0x638DFBAC),
         (0x63E6186A,0x63E6187A),(0x638DEF9E,0x638DEFA2),(0x638DEFEC,0x638DF004),
         (0x63E61990,0x63E619A8),(GOT,GOT+4))


def expected(selector,g,k,f,outer,field):
    w,h,x0,y0,x1,y1,req_w,req_h,old_w,old_h=g
    if selector==0:
        height=rounded_up(h,128)
        width=rounded_up(field if outer==1 else w,64)
        return [(0x34,width),(0x36,height)],height
    if selector==1:
        width=rounded_up(w,64) if (w+127)&0x300 else ((w+895)&0xfc00)+128
        return [(0x34,width),(0x36,h)],width
    if selector in (6,7):
        margin=64 if selector==6 else 80
        minimum=x0+x1+margin
        writes=[(0x34,field)]
        if w < minimum:
            writes.append((0x34,minimum))
        return writes,minimum if w < minimum else margin
    if selector in (8,10):
        if selector==8:
            return [(0x34,PAIR_8[k][0]),(0x36,PAIR_8[k][1])],selector
        pair=PAIR_10[(2 if f==1 else 0)+int(k>=2)]
        return [(0x34,pair[0]),(0x36,pair[1])],pair[1]
    if selector==17:
        writes=[]
        if req_w>w:
            writes.append((0x34,req_w))
        if req_h>h:
            writes.append((0x36,req_h))
        if (req_w if req_w>w else old_w)<req_w+64:
            writes.append((0x34,req_w+64))
        return writes,selector
    return extent_oracle(selector,g)


def cases():
    results={}
    # Original metadata pointers are checked from the packaged image. The context words are staged.
    assert unpack_from("<I",DATA,GOT-BASE)[0]==GLOBAL
    assert unpack_from("<8H",DATA,0x63E6186A-BASE)==sum(PAIR_8,())
    assert unpack_from("<8H",DATA,0x63E61992-BASE)==sum(PAIR_10,())
    records=tuple((w,h,x0,140,x1,y1,req_w,req_h,old_w,401)
        for (w,h,x0,x1,y1,req_w,req_h,old_w) in (
            (128,400,63,1,260,64,401,128),(129,481,63,1,333,63,480,127),
            (143,480,64,0,333,144,481,900),(144,480,64,0,339,144,480,208),
            (896,520,335,560,380,900,519,640),(897,519,335,561,376,899,521,964),
            (960,480,335,561,336,891,420,955),(960,480,335,561,333,891,420,954),
            (976,1024,335,577,877,910,1080,974),(2048,1080,1024,960,932,1920,1080,1999)))
    for mode in MODES:
        group=[]
        for i,g in enumerate(records):
            settings=(product(range(4),(0,1,0x101)) if mode==10 else
                      ((k,0) for k in range(4)) if mode==8 else
                      ((0,outer) for outer in (0,1)) if mode==0 else ((0,0),))
            for k,f in settings:
                field=(704,961,1500)[i%3]
                data=bytearray(b"\xa5"*0x48)
                pack_into("<8H",data,0,*g[:8])
                pack_into("<2H",data,0x34,*g[8:])
                expected_stores,val=expected(mode,g,k,f,f,field)
                exp=data[:]
                for off,value in expected_stores:
                    pack_into("<H",exp,off,value)
                data_ranges=((CTX+0x34,CTX+0x38),(CTX+0x90,CTX+0x91),(CTX+0x200,CTX+0x201),
                    (CTX+0x21C,CTX+0x220),(CTX+0x6AFA,CTX+0x6AFC),(CTX+0x6C44,CTX+0x6C48),
                    (CTX+0x6FD8,CTX+0x6FDC),(GLOBAL+0x30,GLOBAL+0x34))
                staged=((DEST,data),(CTX+0x34,pack("<I",k)),(CTX+0x90,pack("<B",k)),(CTX+0x200,b"\x79"),
                    (CTX+0x21C,pack("<I",field)),(CTX+0x6AFA,pack("<H",field)),
                    (CTX+0x6C44,pack("<I",f)),(CTX+0x6FD8,pack("<I",(0,1,3,6)[i%4])),
                    (GLOBAL+0x30,pack("<I",f)))
                args=(STILL,{**SAVED,0:mode,1:CTX,2:DEST},CODE)
                kwargs=dict(readonly=data_ranges,scratch=((DEST,DEST+len(data)),),original=STOCK,
                            staged=staged,stack_bytes=96,limit=240)
                trace_memory=mode not in (3,4,17,18)
                result,stores,trace,(out,),regs=replay(*args,**kwargs,trace_memory=trace_memory)
                assert result==val and out==exp and regs[4:12]==tuple(SAVED.values()),(mode,i,result,val)
                assert trace[-1]==0x638DFB94
                if trace_memory:
                    assert stores==[(DEST+off,2,v) for off,v in expected_stores],(mode,i,stores,expected_stores)
                group.append([i,k,f,val,len(stores) if trace_memory else None,len(trace),sha256(out).hexdigest()])
        results[str(mode)]=group
    return results


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"exclusive_modes_with_prepared_dependencies":[9,13],
                      "returns_by_mode":cases()},indent=2))
```

### membership.py

```python
"""Check the original E1853 row, its callers and the selector branch table."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE = 0x635C6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY = 0x638DF920
TABLE = 0x638DF932
TARGETS = (0x638DF958, 0x638DF9CC, 0x638DF9D8, 0x638DF9E8, 0x638DF9E8, 0x638DFA38, 0x638DFA52,
           0x638DFA52, 0x638DFA9A, 0x638DFADA, 0x638DFB20, 0x638DFB34, 0x638DFB44, 0x638DFB4E,
           0x638DFA32, 0x638DFA7C, 0x638DFA7C, 0x638DFA12, 0x638DF9E8)
CALLS = ((0x638C272E, 0x638C2544), (0x638C6782, 0x638C6700), (0x638D3532, 0x638D34F4))


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    database = Path(sys.argv[2]).resolve()
    db = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)
    signals = avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
    owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
    assert owners.get(ENTRY, "9R") == "9R"
    assert db.execute("SELECT size, region, origins FROM function WHERE va=?", (ENTRY,)).fetchall() == [
        (660, "code", "prologue")
    ]
    disassembler = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    branch, = disassembler.disasm(image[TABLE-BASE-4:TABLE-BASE], TABLE-4)
    assert branch.mnemonic == "tbh"
    assert tuple(TABLE + 2*i for i in unpack_from("<19H", image, TABLE-BASE)) == TARGETS
    for site, caller in CALLS:
        assert db.execute("SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",
                          (site, caller, ENTRY)).fetchall() == [("bl",)]
        call, = disassembler.disasm(image[site-BASE:site-BASE+4], site)
        assert call.mnemonic == "bl" and int(call.op_str[1:], 0) == ENTRY
    for path in sys.argv[3:]:
        text = Path(path).read_text().lower()
        assert f"{ENTRY:08x}" not in text and str(ENTRY) not in text, path
    print(json.dumps({"image_sha256":SHA,"index_sha256":sha256(database.read_bytes()).hexdigest(),
                      "row":[hex(ENTRY),660,"9R"],"native_selector_destinations":[hex(a) for a in TARGETS],
                      "call_sites":[hex(site) for site,_ in CALLS],"ledger_count":len(sys.argv)-3},indent=2))


if __name__ == "__main__":
    main()
```
