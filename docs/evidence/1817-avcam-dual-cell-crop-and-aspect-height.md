# E1817 — Still-image crop cells and aspect height

[E0600](0600-av-cam-still-raw-develop-and-imx284-reg-writers.md) identifies the Still RAW sizing path. [E1810](https://github.com/ivica00/bionz-x-research/pull/223) and [E1814](https://github.com/ivica00/bionz-x-research/pull/226) verify a size-table accessor, an aspect-alignment window and the single-cell descriptor builder. This follow-up measures separate original functions in the ILCE-6400 v2.00 packaged ORIL image, loaded at `0x635c6000`, size 16,674,456 and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Exact Thumb entry | Indexed size | Shard | Proposal |
| --- | ---: | --- | --- |
| `0x638df8dc` | 68 | 9R | SPEC_READY for the admitted dual-cell descriptor |
| `0x638dfbb4` | 208 | 9R | SPEC_READY for the admitted height arithmetic |
| `0x638df3e0` | 164 | 9R | DECOMPILED for a populated secondary size table |

The membership verifier checks 14 original BLs and all three exact prologue rows in the pinned 58,144-function index. There is no overlap across 39 prior proposal and function ledger inputs. Shared E1810 and E1814 helpers receive no new credit. The alignment and offset leaves at `0x63d36710`, `0x63d3258e` and `0x63d36616` have no exact denominator rows.

## Dual-cell crop descriptor

The original wrapper `0x638df8dc` receives a writable, word-aligned 12-byte descriptor in r0, table row in r1, target column in r2 and mode 0 or 4 in r3. Its first size lookup at `0x638df8fe` uses the same row and fixed column 1 for the source. The second lookup at `0x638df908` uses the caller's target column. It forwards two distinct private-stack pair pointers and the mode to the E1814 builder at `0x638df914`. The stored halfwords are source width and height, target width and height, then two zeros. Mode 4 rounds the source width up to a multiple of 64 within u16. The native return is one.

The E1810 source spans 11 rows by 6 columns, giving 66 possible row-and-column selections before crossing both mode values.

| Classification | Unique row/column selections | Unique numeric source/target pairs | Native replay cases across both modes |
| --- | ---: | ---: | ---: |
| Contained and positive on both axes | 44 | 41 | 88 |
| Positive source with zero-by-zero target placeholder | 16 | 11 | 32 |
| Target exceeds source on at least one axis | 6 | 6 | 0 |

Of the 44 ordinary selections, 30 have unequal numerical source and target sizes, which yields 60 mode cases. The SPEC_READY contract covers the 88 positive, contained cases and their input domain. Zero-target results are separately observed placeholder descriptors and sit outside this contract. The six oversized selections would give 12 mode cases, all excluded. Every replayed case checks both native lookup operands, the descriptor builder call, exact destination writes, neighboring bytes and restored return. An initial fixture tested a false two-row interpretation. The unexpected diagnostic literal read failed closed. Raw operand tracing established the shared row and distinct columns.

## Aspect height

The original `0x638dfbb4` receives a writable halfword-aligned output object in r0, a word-aligned source pair `(w,h)` in r1, a halfword-aligned reference pair `(rw,rh)` in r2 and mode 0, 2, 8 or 10 in r3. Use disjoint writable output and input regions. The local verified domain uses positive u16 sizes, nonzero divisors, selected products no larger than INT32_MAX, and first and optional second quotients and aligned results that fit u16. The final height is contained by `h`. The denominator and product constraints matter because the original divides a signed low product word and narrows the quotient before alignment.

With mode bit 3 clear, the helper takes `q = floor(w*rh/rw)` and uses the resulting height after eight-pixel alignment. With bit 3 set, the first width is the original table cell 3,1's first halfword, 640. In either route the original rounds `q` upward to a multiple of eight when bit 2 of `q` is set and downward otherwise. The first native rounding decision therefore separates residues 0–3 from 4–7. For mode bit 3 set, the helper rescales the aligned intermediate `m` to `floor(w*m/640)`, rounding upward once more if that integer is odd. Mode bit 1 selects the vertical offset `floor((h-final_height)/2)`. The default offset is zero. The original stores the offset first at +6 and the final height second at +2, both as u16, leaves all other bytes intact and returns one.

The normal Still RAW calls at `0x638d6c0a` and `0x638d6e8c` target this exact routine. The replay runs all native arithmetic, division and alignment leaves. The 120 cases cover every first quotient residue, with 50 upward and 70 downward first-stage paths. Two cases require the second-stage odd correction. The receipt covers local outputs before subsequent still-image handling.

## Secondary size selector

The original at `0x638df3e0` receives an output pair pointer in r0, selector 0–3 in r1 and column 0–2 in r2. Its jump table maps selectors to rows 1, 4, 3 and 0, respectively. Each of the five row groups has three eight-byte cells. A cell begins at `0x6453f5b4 + 8*(3*row+column)`. On the normal path the selected u16 fields at +4 and +6 are nonzero. The routine copies them in order to r0 and r0+2 and returns one. The original direct call sites include `0x638d5d70` and `0x638e4816`.

The packaged size fields are initially zero. The three synthetic table fixtures retain the original record prefix and seed the size fields with distinct nonzero halfwords. The 36 cases independently validate row translation, cell selection, store width and order, return and neighboring bytes. The source of populated runtime values and the diagnostic branches remain outside the contract.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. The first script requires only the matching local firmware file and Unicorn. The membership script also uses the repository index tools.

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
python replay.py "$image" > receipt.json
python -m tools.research.avcam_indexer build "$image" --out artifacts/analysis/still-height-index
PYTHONPATH=. python membership.py "$image" artifacts/analysis/still-height-index/avcam_map.sqlite docs/avcam-map/setting-functions.jsonl
```

Original Thumb and ARM ranges, read windows and private/output writes are allowlisted. All cases must reach the designated LR sentinel with SP restored within 300 instructions for the dual-cell wrapper, 2,400 for height and 128 for secondary lookup. No original service, diagnostic or device calls are serviced. Two repeat runs produce identical receipts with SHA-256 `94250bf2c8cb9b39f37f7ccc9442416ddee77b28e08d74cebadc2adf3064911e`.

### replay.py

```python
"""Replay original still-image geometry lookup and height arithmetic."""
from hashlib import sha256
from itertools import chain, product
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
           stop=RET,calls=(),stack_bytes=None,read_check=None):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    observed_reads=[]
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
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            if read_check is not None and read_check[0]<=addr<read_check[1]:
                observed_reads.append((vm.reg_read(arm.UC_ARM_REG_PC),addr,n))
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
    if read_check is not None:
        assert observed_reads==read_check[2], observed_reads
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


LOOKUP=0x638def54
BUILD=0x638df704
DUAL=0x638df8dc
HEIGHT=0x638dfbb4
SIZE=0x638df3e0
IMAGE_TABLE=0x63e6188a
SIZE_TABLE=0x6453f5b4
COPY=(0x63ab8098,0x63ab829c)
CROP_CODE=((BUILD,0x638df778),(0x63d36616,0x63d36628),(0x63d3258e,0x63d3259a))
LOOKUP_CODE=((LOOKUP,0x638def6e),COPY)
LITERALS=((0x638def70,0x638def74),(0x63e61888,0x63e61994))


def cell(row,col):
    return unpack_from("<HH",DATA,IMAGE_TABLE-BASE+4*(6*row+col))


def dual():
    classes=("positive_contained","zero_target_placeholder","oversized")
    seen={name:{"selections":set(),"geometry_pairs":set(),"unequal_selections":set(),
                "replay_cases":0,"excluded_mode_cases":0} for name in classes}
    for mode,row,col in product((0,4),range(11),range(6)):
        source=cell(row,1)
        target=cell(row,col)
        assert all(source)
        if any(x>y for x,y in zip(target,source)):
            category="oversized"
        elif target==(0,0):
            category="zero_target_placeholder"
        else:
            assert all(target)
            category="positive_contained"
        count=seen[category]
        count["selections"].add((row,col))
        count["geometry_pairs"].add((source,target))
        if source!=target:
            count["unequal_selections"].add((row,col))
        if category=="oversized":
            count["excluded_mode_cases"]+=1
            continue
        width=(source[0]+63)//64*64 if mode==4 else source[0]
        expected=pack("<6H",width,source[1],*target,0,0)
        ret,w,calls,_,(out,),_=replay(DUAL,{0:DEST,1:row,2:col,3:mode},
            ((DUAL,0x638df91a),*LOOKUP_CODE,*CROP_CODE),original=LITERALS,
            scratch=((DEST,DEST+16),),staged=((DEST,b"\xa5"*16),),
            calls=(LOOKUP,BUILD),limit=300,stack_bytes=128)
        assert ret==1 and out==expected+b"\xa5"*4
        assert [a for a,_ in calls]==[LOOKUP,LOOKUP,BUILD]
        assert calls[0][1][1:3]==(row,1) and calls[1][1][1:3]==(row,col)
        expect_w=[(DEST,4,source[0]+65536*source[1]),(DEST+4,4,target[0]+65536*target[1]),
                  (DEST+8,2,0),(DEST+10,2,0)]
        if mode==4:
            expect_w.append((DEST,2,width))
        assert w==expect_w
        assert calls[2][1][0]==DEST and calls[2][1][3]==mode
        assert calls[2][1][1]==calls[0][1][0] and calls[2][1][2]==calls[1][1][0]
        count["replay_cases"]+=1
    summary={name:{key:len(value) if isinstance(value,set) else value
                   for key,value in counters.items()} for name,counters in seen.items()}
    assert [summary[n]["selections"] for n in classes]==[44,16,6]
    assert [summary[n]["replay_cases"] for n in classes]==[88,32,0]
    assert summary["oversized"]["excluded_mode_cases"]==12
    return {"rows":11,"columns":6,**summary}


def height():
    records=(
        (1920,1080,960,540),(1920,1080,1024,411),(1921,1083,1000,531),
        (1281,960,1280,579),(321,385,318,327),(3840,2160,3904,1075),
    )+tuple((1920,1200,1920,801+i) for i in range(24))
    counts={"cases":0,"up8":0,"down8":0,"odd_second":0,"first_residues":[0]*8}
    constant=cell(3,1)[0]
    assert constant==640
    for mode,(width,full_height,refw,refh) in product((0,2,8,10),records):
        scaled_width=constant if mode&8 else width
        assert refw>0 and 0<scaled_width*refh<=0x7fffffff
        q=scaled_width*refh//refw
        assert 0<q<65528
        mid=(q+7)//8*8 if q&4 else q//8*8
        final=mid
        if mode&8:
            assert 0<width*mid<=0x7fffffff
            intermediate=width*mid//constant
            assert 0<=intermediate<65535
            final=(intermediate+1)//2*2
            counts["odd_second"]+=intermediate%2
        expected_offset=(full_height-final)//2 if mode&2 else 0
        assert 0<=final<=full_height
        payload=b"\xa5"*12
        expected=payload[:2]+pack("<H",final)+payload[4:6]+pack("<H",expected_offset)+payload[8:]
        ret,w,_,_,(actual,),_=replay(HEIGHT,{0:DEST,1:A,2:A+4,3:mode},
            ((HEIGHT,0x638dfc80),*LOOKUP_CODE,(0x63d36710,0x63d36722),(0x635d9b28,0x635da034),
             (0x63d3258e,0x63d3259a),(0x63d346ae,0x63d346b6),(0x63d36616,0x63d36628)),
            original=LITERALS,readonly=((A,A+8),),scratch=((DEST,DEST+12),),
            staged=((A,pack("<4H",width,full_height,refw,refh)),(DEST,payload)),
            limit=2400,stack_bytes=128)
        assert ret==1 and actual==expected
        assert w==[(DEST+6,2,expected_offset),(DEST+2,2,final)]
        counts["cases"]+=1
        counts["up8" if q&4 else "down8"]+=1
        counts["first_residues"][q%8]+=1
    assert all(counts["first_residues"])
    return counts


def secondary_table():
    writable_rows=(1,4,3,0)
    for selector,col,seed in product(range(4),range(3),(0x293,0x321,0x492)):
        rows=tuple((seed+73*i,seed+0x700-31*i) for i in range(15))
        fixture=bytearray(DATA[SIZE_TABLE-BASE:SIZE_TABLE-BASE+120])
        for i,pair in enumerate(rows):
            fixture[8*i+4:8*i+8]=pack("<HH",*pair)
        exp=rows[3*writable_rows[selector]+col]
        ret,w,_,_,(out,),_=replay(SIZE,{0:DEST,1:selector,2:col},((SIZE,0x638df464),),
            original=((0x638df474,0x638df478),(0x638df480,0x638df484)),
            readonly=((SIZE_TABLE,SIZE_TABLE+120),),scratch=((DEST,DEST+8),),
            staged=((SIZE_TABLE,fixture),(DEST,b"\xa5"*8)),limit=128,stack_bytes=32)
        assert ret==1 and out==pack("<HH",*exp)+b"\xa5"*4
        assert w==[(DEST,2,exp[0]),(DEST+2,2,exp[1])]
    return 36


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"dual_table":dual(),"height":height(),
                      "secondary_table":secondary_table()},indent=2))
```

### membership.py

```python
"""Verify true entries, direct calls, and deterministic function shard."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
if not __debug__:
    raise RuntimeError("Run without -O so membership assertions remain enabled")
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True)
data = avcam_shards._signals(db)
assert data["meta"]["image_sha256"] == IMAGE_SHA and len(data["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(data), data)

entries = {0x638df3e0: 164, 0x638df8dc: 68, 0x638dfbb4: 208}
calls = {
    0x638d5d70: 0x638df3e0, 0x638e4816: 0x638df3e0, 0x63d3e010: 0x638df3e0,
    0x63d366d8: 0x638df8dc, 0x63d366e4: 0x638df8dc,
    0x63d366f0: 0x638df8dc, 0x63d366fc: 0x638df8dc,
    0x638df8fe: 0x638def54, 0x638df908: 0x638def54, 0x638df914: 0x638df704,
    0x638d6c0a: 0x638dfbb4, 0x638d6e8c: 0x638dfbb4,
    0x638dfc00: 0x63d36710, 0x638dfc3c: 0x63d36710,
}
disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for site, target in calls.items():
    (insn,) = disasm.disasm(image[site - BASE:site - BASE + 4], site)
    assert (insn.mnemonic, insn.op_str) == ("bl", f"#{target:#x}")
    assert db.execute("SELECT callee_va, kind FROM call_edge WHERE site_va=?",
                      (site,)).fetchone() == (target, "bl")
for va, size in entries.items():
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",
                      (va,)).fetchone() == (size, "code", "prologue")
    assert owners.get(va, "9R") == "9R"
assert all(va not in data["functions"] for va in (0x63d3258e, 0x63d36616, 0x63d36710))
for ledger in sys.argv[3:]:
    content = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in content and str(va) not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```
