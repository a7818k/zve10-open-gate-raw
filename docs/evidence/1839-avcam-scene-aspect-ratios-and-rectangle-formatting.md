# E1839 — Scene aspect ratios and rectangle formatting

The input is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

Two exact S9R prologue rows implement local image geometry. Original `0x636bcf4c` references source `ModuleOnePassScnBase.cpp` at `0x63eca793` and calls the aspect selector at BL `0x636bd01c`. The rectangle formatter calls that same selector at BL `0x63c665e4`. The formatter is also called by `0x63c61bc4` at BL `0x63c61c1c` after a structure is assembled. These call edges ground the local scene-image aspect and rectangle operations. The final product consumer and menu aspect labels remain open.

| Entry | Index size | Proposal |
| --- | ---: | --- |
| `0x63c66550` | 86 | SPEC_READY for selectors 0–5 and distinct output pointers |
| `0x63c665b8` | 300 | SPEC_READY for the positive image dimensions and aspect pairs defined below |

The selector reads r1 and writes two u16 outputs through r3 and the pointer at incoming SP+0. It first writes zero to both, then uses original jump-table bytes at `0x63c66562` for selectors 0–5. The first five return aspect pairs 4:3, 3:2, 16:9, 1:1 and 15:9. Selector 5 copies the two unsigned halfwords at r2+0/+2. The fixture checks the four stores in order, untouched bytes and the observed r0 value, the second output pointer.

The formatter reads a u32 selector and four u16 fields at r1+0, +4, +6, +8 and +10. The last four are width, height and two custom aspect values. It writes ten u16 words at r2+4 through +22 and returns zero. The output is equivalent to two size words followed by two four-word rectangles, each ordered x/y/w/h. The first rectangle always covers the full input size. For sizes other than 160 × 120, both rectangles cover the full input. With exactly 160 × 120, the second rectangle is computed as follows, for the five fixed ratios and the tested custom positive pairs 7:5, 5:7, 11:10 and 7:2:

1. Compute provisional w = floor(120a/b) and h = floor(160b/a). If w exceeds 160, recompute w = floor(ah/b).
2. Compute p = floor((161-w)/2), x = p rounded down to even and active width W = (w+p) rounded up to even, minus x.
3. If h exceeds 120, recompute h = floor(Wb/a). When W equals 160, the second rectangle is (0, floor((121-h)/2), 160, h). Otherwise it is (x, 0, W, 120).

The arithmetic uses local integer division and alignment, with no invocation of a device or external service. The replay verifies exact output words, exactly one halfword store per output offset and untouched bytes. The ordinary domain uses valid aligned nonoverlapping records and a private stack. It excludes unmodeled selectors, zero dimensions and extreme custom aspect pairs. This evidence establishes geometry without assigning a display surface, file format or orientation mode. The native alignment helper at `0x63c665a4` executes but has no exact denominator row. Its interior prologue at `0x63c665a6` receives no credit.

Run the included `verify.py` using Unicorn 2.1.4 and the packaged image. The membership verifier additionally uses Capstone 5.0.7 and a corrected repository SQLite index that includes xrefs.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

Two runs each completed 24 selector and 96 rectangle cases. Both receipts have SHA-256 `13a07dfb317539255ae5b60c9a0ce54f766d61fb1ed76d6c82149384a8211630`. The 58,144-row membership receipt confirms both exact starts and all three listed calls. The overlap pass searched the tracked S9R shard and setting-function ledger plus 46 existing packet proposals.

### verify.py

```python
"""Execute the original scene aspect and rectangle helpers."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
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
           stop=RET,calls=(),stack_bytes=None,caller_stack_word=False):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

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
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if caller_stack_word and kind==u.UC_MEM_READ and (addr,n)==(SP,4):
            return
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


SELECT = 0x63c66550
FORMAT = 0x63c665b8
PAIRS = ((4,3),(3,2),(16,9),(1,1),(15,9))
HELPERS = ((0x636b4704,0x636b4712),(0x636b471c,0x636b472a),
           (0x63c665a4,0x63c665b8),(0x635d9b28,0x635da034))
LITERALS = ((0x636b4714,0x636b471c),(0x636b472c,0x636b4734),(0x645a68ac,0x645a68b0))


def main():
    selection, geometry = [], []
    assert orig(0x63c66562,6) == bytes((3,7,11,16,20,25))
    for mode in range(6):
        for custom in ((7,5),(5,7),(11,10),(7,2)):
            ratio = PAIRS[mode] if mode < len(PAIRS) else custom
            r, writes, _, _, (out,), _ = replay(
                SELECT, {0:0,1:mode,2:B,3:DEST+2},
                ((SELECT,0x63c665a4),),readonly=((B,B+4),),scratch=((DEST,DEST+8),),
                staged=((B,pack("<2H",*custom)),(SP,pack("<I",DEST+4)),(DEST,b"\xa5"*8)),
                stack_bytes=12,caller_stack_word=True)
            a,b = ratio
            assert r==DEST+4 and out==b"\xa5"*2+pack("<2H",a,b)+b"\xa5"*2
            assert writes==[(DEST+2,2,0),(DEST+4,2,0),(DEST+2,2,a),(DEST+4,2,b)]
            selection.append([mode,*custom,*ratio])
            for width,height in ((160,120),(160,121),(161,120),(6000,4000)):
                if (width,height)!=(160,120):
                    expected=(width,height,0,0,width,height,0,0,width,height)
                else:
                    w,h=120*a//b,160*b//a
                    if w>160:
                        w=a*h//b
                    pad=(161-w)//2
                    x=pad&~1
                    active_w=((w+pad+1)//2)*2-x
                    if h>120:
                        h=active_w*b//a
                    if active_w==160:
                        expected=(160,120,0,0,160,120,0,(121-h)//2,160,h)
                    else:
                        expected=(160,120,0,0,160,120,x,0,active_w,120)
                r, writes, _, _, (out,), _ = replay(
                    FORMAT,{0:0,1:B,2:DEST},
                    ((FORMAT,0x63c666da),(SELECT,0x63c665a4),*HELPERS),
                    readonly=((B,B+12),),scratch=((DEST,DEST+28),),original=LITERALS,
                    staged=((B,pack("<I4H",mode,width,height,*custom)),(DEST,b"\xa5"*28)),
                    stack_bytes=128,limit=2000)
                assert r==0 and out==b"\xa5"*4+pack("<10H",*expected)+b"\xa5"*4, (mode,custom,width,height,out,expected)
                assert sorted(writes)==[(DEST+4+i*2,2,v) for i,v in enumerate(expected)]
                geometry.append([mode,*custom,width,height,*expected])
    print(json.dumps({"image_sha256":SHA,"selection":selection,"geometry":geometry}))


if __name__ == "__main__":
    main()
```

### membership.py

```python
"""Verify fixed geometry entries, original BLs, and S9R membership."""
import json
from pathlib import Path
import sqlite3
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import DATA, BASE, SHA

if not __debug__:
    raise RuntimeError("Run with assertions enabled")
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
signals = avcam_shards._signals(db)
assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
rows = {0x63c66550:86,0x63c665b8:300}
all_calls = {0x636bd01c:(0x636bcf4c,0x63c66550),0x63c665e4:(0x63c665b8,0x63c66550),
             0x63c61c1c:(0x63c61bc4,0x63c665b8)}
for va,size in rows.items():
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[(size,"code","prologue")]
    assert owners.get(va,"9R")=="9R"
assert 0x63c665a4 not in signals["functions"]
d = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for site,(caller,target) in all_calls.items():
    (insn,) = d.disasm(DATA[site-BASE:site-BASE+4],site)
    assert (insn.mnemonic,insn.op_str)==("bl",f"#{target:#x}")
    assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(site,)).fetchall()==[(caller,target,"bl")]
assert ("ModuleOnePassScnBase.cpp",) in db.execute(
    "SELECT text FROM string_ref JOIN string ON va=string_va WHERE function_va=?",(0x636bcf4c,)).fetchall()
for ledger in sys.argv[3:]:
    raw = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in raw and str(va) not in raw for va in rows),ledger
print(json.dumps({"denominator":58144,"shard":"9R","entries":{hex(va):size for va,size in rows.items()},
                  "call_sites":[hex(site) for site in all_calls],"overlap_files":len(sys.argv[3:])},indent=2))
```
