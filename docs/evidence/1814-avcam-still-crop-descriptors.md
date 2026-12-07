# E1814 — Still-image crop descriptors and mode selection

[E0600](0600-av-cam-still-raw-develop-and-imx284-reg-writers.md) supplies the Still RAW sizing lead. [E1810](https://github.com/ivica00/bionz-x-research/pull/223) verifies the underlying size table and a separate aspect-alignment operation. This packet measures three distinct original descriptor paths in the 16,674,456-byte ILCE-6400 v2.00 packaged ORIL image at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Exact Thumb entry | SQLite size | Owner | Proposed maturity |
| --- | ---: | --- | --- |
| `0x638df704` | 130 | 9R | SPEC_READY for admitted local crop numerics |
| `0x638df7a8` | 52 | 9R | SPEC_READY for the verified table-backed descriptor ABI |
| `0x638df7dc` | 256 | 9R | SPEC_READY for local descriptor routing |

All three entries are original prologues in the 58,144-row index. The membership verifier checks eleven exact native BL instructions and the original `B.W` at `0x638df8ca`. The three addresses had no overlap with 36 existing proposal and function ledger inputs. The lesser helpers at `0x63d36616` and `0x63d3258e` lack exact indexed starts and receive no credit. The already mapped E1810 table accessor receives no additional credit.

## Crop descriptor

The original caller BL at `0x638d4c4a` reaches `0x638df704`. Register r0 points to a writable 12-byte descriptor, r1 to the source size pair `(w,h)` and r2 to the requested pair `(rw,rh)`. Each pair is two little-endian u16 values. The two pair pointers may refer to the same four bytes, as on the table-backed route. Use word-aligned buffers with the descriptor disjoint from the inputs and stack. The verified mode in r3 is 0, 1, 4 or 5, both requested dimensions fit within the source pair, and the rounded width fits u16. When bit 2 asks for 64-pixel rounding, the maximum original width is 65,472, the largest multiple of 64 representable as u16. Any higher width would round to 65,536 and narrow to zero. The full r3 acceptance check clears bits 0 and 2 and requires all remaining bits to be zero. The vertical branch tests bits 0 and 1, so on the admitted modes it depends on bit 0. The resulting six halfwords are:

```
w' = ((w + 63) // 64) * 64 if bit 2 is set, else w
y  = (h - rh) // 2 if bit 0 is set, else 0
(w', h, rw, rh, 0, y)
```

The original copies the two pairs, initializes both offset halfwords, and conditionally overwrites the vertical offset and width in that order. The 24 accepted cases check exact store widths, order, values, a return of 1 and adjacent untouched bytes. Cases include one-line differences, odd/even differences, exactly equal dimensions, and a representable width near the u16 ceiling. Unsupported mode bits or a target larger than the source reach diagnostics outside the verified local domain.

## Table-backed descriptor

At `0x638df7a8`, r0 is the output descriptor, r1/r2 select a cell in the E1810 verified table and r3 is 0 or 4. The original calls `0x638def54` at `0x638df7c4` to obtain the four-byte table cell into its private stack, then passes the same pair pointer in r1 and r2 to `0x638df704` at `0x638df7d0`. The 132 cases cross both modes with all 66 cells, check the original helper operands and return, and compare all twelve output bytes plus the untouched following word. The table includes empty entries, which are verified as original descriptor placeholders. A resulting zero size carries no valid-capture implication.

## Three-output descriptor routing

The original Still RAW caller at `0x638d687e` and the other image caller at `0x638c4186` reach `0x638df7dc`. The mode byte is in r0. Register r1 points to a 12-byte baseline record and r2 to the 112-byte alternate record extent. Register r3 supplies output A, stack argument 5 supplies output B and stack argument 6 supplies output C. Use disjoint word-aligned buffers, with A and B each holding 12 bytes and C holding 16. The original uses individual TSTs on low-byte bits 1, 3, 5, 6 and 7, in that priority order. Bits 0, 2 and 4 do not affect this local route. The admitted fixtures vary all 256 low-byte values. The original first copies the 12-byte baseline to A and B, copies baseline bytes +0x04..+0x07 to C, and writes six zero halfwords at C+0x04..+0x0e. The original copy call PCs are `0x638df806`, `0x638df810` and `0x638df81c`. The zero stores are `0x638df826` through `0x638df830`. Those 13 stores account for the initial 40 bytes on every route, before any optional rewrite. The table below gives the final spans after the first applicable route. Using it alone as a write trace would omit the original baseline stores. All offsets in the table refer to the alternate record unless a baseline source is named. Each shorter prefix for output C has zeros after the prefix to make 16 bytes.

| Selected bit in order | Output A, 12 bytes | Output B, 12 bytes | Output C prefix |
| --- | --- | --- | --- |
| 1 | Baseline | +0x00 | Four bytes from baseline +0x04 |
| 3 | +0x00 | +0x40 | Four bytes from +0x04 |
| 5 | +0x00 | +0x0c | Four bytes from +0x04 |
| 6 | +0x64 | +0x0c | Four bytes from +0x68 |
| 7 | +0x18 | Native table-backed descriptor, row 9 column 2 mode 4 | Eight bytes from +0x1c |
| No listed bit set | Baseline | Baseline | Four bytes from baseline +0x04 |

The table-backed path is an original tail branch at `0x638df8ca`. The linked size pair is `(168,112)` and the resulting B descriptor is `(192,112,168,112,0,0)`. The raw r0 on return is output B for the first four selected-bit routes, 1 for the table-backed route, and output C by default. These are observed register values. Caller use of the return value is outside this replay.

The test crosses 256 mode bytes with two independent source-record fixtures for 512 runs. This tests route precedence even when several selector bits are set. It checks all three final output spans, surrounding bytes, original tail operands and raw return. It also checks every baseline store and every later rewrite in exact order with value and width. Across the 512 runs the initial sequence contributes 6,656 stores and 20,480 written bytes. Optional routes contribute another 2,496 stores and 9,888 written bytes, counting bytes rewritten by the original. No numeric meaning is assigned to every field copied from the alternate record. Missing output objects and their diagnostics are outside the admitted buffer domain.

## Reproduction

The behavioral replay is standalone with Unicorn 2.1.4 and the matching supplied image. The membership script also uses Capstone 5.0.7 and the repository index tools.

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
python replay.py "$image" > receipt.json
python -m tools.research.avcam_indexer build "$image" --out artifacts/analysis/crop-record-index
PYTHONPATH=. python membership.py "$image" artifacts/analysis/crop-record-index/avcam_map.sqlite docs/avcam-map/setting-functions.jsonl
```

The harness starts in Thumb state, permits only the declared original Thumb/ARM execution, and checks allowed reads, writes and the restored SP at the LR sentinel. It limits each invocation to 160, 240 or 450 instructions respectively. The two caller stack arguments remain read-only by hook even though the private stack occupies the same synthetic page. The initial fixture setup stopped on the shared page's incompatible permissions. The corrected fixture declares the stack page writable and separately enforces exact access to caller stack arguments. No original service calls are substituted. Repeated receipts are byte-identical with SHA-256 `e8e7f9c6f2e5e9423990e673d00ceedc3d6c94015988fef3428a04c312ac9a1d`.

### replay.py

```python
"""Replay original still-image crop descriptor builders."""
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


BUILD=0x638df704
TABLE_BUILD=0x638df7a8
SELECT=0x638df7dc
TABLE_LEAF=0x638def54
TABLE=0x63e6188a
CROP_CODE=((BUILD,0x638df778),(0x63ab8098,0x63ab829c),(0x63d36616,0x63d36628),
           (0x63d3258e,0x63d3259a))
TABLE_CODE=((TABLE_BUILD,0x638df7d6),(TABLE_LEAF,0x638def6e))
TABLE_LITERALS=((0x638def70,0x638def74),(TABLE-2,0x63e61994))


def crop_words(source,target,mode):
    width,height=source
    requested_width,requested_height=target
    assert requested_width<=width and requested_height<=height
    x=0
    y=(height-requested_height)//2 if mode&1 else 0
    aligned=((width+63)//64)*64 if mode&4 else width
    assert not (mode&4) or width<=65472
    assert aligned<=65535
    return (aligned,height,requested_width,requested_height,x,y)


def simple():
    count=0
    for mode,(source,target) in product((0,1,4,5), (
            ((6000,4000),(3840,2160)),((1921,1081),(1920,1080)),
            ((1920,1080),(1920,1080)),((3014,1701),(3000,1676)),
            ((64,65),(1,1)),((65472,128),(65471,128)))):
        expected=crop_words(source,target,mode)
        ret,w,_,_,(out,),_=replay(BUILD,{0:DEST,1:A,2:A+4,3:mode},CROP_CODE,
            readonly=((A,A+8),),scratch=((DEST,DEST+16),),
            staged=((A,pack("<4H",*source,*target)),(DEST,b"\xa5"*16)),
            limit=160,stack_bytes=64)
        assert ret==1 and out==pack("<6H",*expected)+b"\xa5"*4
        want=[(DEST,4,source[0]+65536*source[1]),(DEST+4,4,target[0]+65536*target[1]),
              (DEST+8,2,0),(DEST+10,2,0)]
        if mode&1:
            want.append((DEST+10,2,expected[-1]))
        if mode&4:
            want.append((DEST,2,expected[0]))
        assert w==want
        count+=1
    return count


def cell(row,col):
    assert 0<=row<=10 and 0<=col<=5
    return unpack_from("<2H",DATA,TABLE-BASE+4*(6*row+col))


def table_cases():
    checks=0
    for mode,row,col in product((0,4),range(11),range(6)):
        pair=cell(row,col)
        ret,_,calls,_,(out,),_=replay(TABLE_BUILD,{0:DEST,1:row,2:col,3:mode},
            (*TABLE_CODE,*CROP_CODE),original=TABLE_LITERALS,
            scratch=((DEST,DEST+16),),staged=((DEST,b"\xa5"*16),),
            calls=(TABLE_LEAF,BUILD),limit=240,stack_bytes=96)
        assert ret==1 and out==pack("<6H",*crop_words(pair,pair,mode))+b"\xa5"*4
        assert [pc for pc,_ in calls]==[TABLE_LEAF,BUILD]
        assert calls[0][1][1:3]==(row,col)
        assert calls[1][1][0]==DEST and calls[1][1][1]==calls[1][1][2]
        checks+=1
    return checks


OUT_A,OUT_B,OUT_C = DEST,DEST+0x40,DEST+0x80


def copied(destination,data):
    return [(destination+offset,4,unpack_from("<I",data,offset)[0])
            for offset in range(0,len(data),4)]


def routes():
    coverage={f"0x{x:02x}":0 for x in (0,2,8,32,64,128)}
    tail_pair=cell(9,2)
    totals={"baseline_stores":0,"baseline_bytes":0,"rewrite_stores":0,"rewrite_bytes":0}
    for mode,seed in product(range(256),(0x35,0x93)):
        base=bytes((n*17+seed)%256 for n in range(12))
        alt=bytes((n*19+seed*3)%256 for n in range(0x70))
        active=next((bit for bit in (2,8,32,64,128) if mode&bit),0)
        a,b,c=base,base,base[4:8]+bytes(12)
        if active==2:
            b=alt[:12]
        elif active==8:
            a,b,c=alt[:12],alt[0x40:0x4c],alt[4:8]+bytes(12)
        elif active==32:
            a,b,c=alt[:12],alt[0xc:0x18],alt[4:8]+bytes(12)
        elif active==64:
            a,b,c=alt[0x64:0x70],alt[0xc:0x18],alt[0x68:0x6c]+bytes(12)
        elif active==128:
            a,c=alt[0x18:0x24],alt[0x1c:0x24]+bytes(8)
            b=pack("<6H",*crop_words(tail_pair,tail_pair,4))
        returned,w,calls,_,actual,_=replay(SELECT,{0:mode,1:A,2:B,3:OUT_A},
            ((SELECT,0x638df8d2),*TABLE_CODE,*CROP_CODE),original=TABLE_LITERALS,
            readonly=((A,A+12),(B,B+len(alt)),(SP,SP+8)),
            scratch=((OUT_A,OUT_A+16),(OUT_B,OUT_B+16),(OUT_C,OUT_C+20)),
            staged=((A,base),(B,alt),(SP,pack("<II",OUT_B,OUT_C)),
                    (OUT_A,b"\xa5"*16),(OUT_B,b"\xa5"*16),(OUT_C,b"\xa5"*20)),
            calls=(TABLE_BUILD,),limit=450,stack_bytes=128)
        assert returned==(1 if active==128 else OUT_B if active else OUT_C)
        assert actual==[part+b"\xa5"*4 for part in (a,b,c)]
        baseline=(copied(OUT_A,base)+copied(OUT_B,base)+copied(OUT_C,base[4:8])+
                  [(OUT_C+offset,2,0) for offset in range(4,16,2)])
        changes=[]
        if active==2:
            changes=copied(OUT_B,b)
        elif active in (8,32,64):
            changes=copied(OUT_A,a)+copied(OUT_C,c[:4])+copied(OUT_B,b)
        elif active==128:
            raw=pack("<2H",*tail_pair)
            changes=copied(OUT_A,a)+copied(OUT_C,c[:8])+copied(OUT_B,raw*2)+[
                (OUT_B+8,2,0),(OUT_B+10,2,0),(OUT_B,2,192)]
        assert w==baseline+changes
        totals["baseline_stores"]+=len(baseline)
        totals["baseline_bytes"]+=sum(n for _,n,_ in baseline)
        totals["rewrite_stores"]+=len(changes)
        totals["rewrite_bytes"]+=sum(n for _,n,_ in changes)
        assert len(calls)==int(active==128)
        if calls:
            assert calls[0][1]==(OUT_B,9,2,4)
        coverage[f"0x{active:02x}"]+=1
    return {"mode_cases":coverage,**totals}


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"direct":simple(),"table_routes":table_cases(),
                      "selection_routes":routes()},indent=2))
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

entries = {0x638df704: 130, 0x638df7a8: 52, 0x638df7dc: 256}
calls = {
    0x638d4c4a: 0x638df704, 0x638df7d0: 0x638df704, 0x638df914: 0x638df704,
    0x638cfbb2: 0x638df7a8, 0x638d3230: 0x638df7a8, 0x638d6bda: 0x638df7a8,
    0x638df7c4: 0x638def54, 0x638c4186: 0x638df7dc, 0x638d687e: 0x638df7dc,
    0x638df760: 0x63d36616, 0x638df76e: 0x63d3258e,
}
disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for site, target in calls.items():
    (insn,) = disasm.disasm(image[site - BASE:site - BASE + 4], site)
    assert (insn.mnemonic, insn.op_str) == ("bl", f"#{target:#x}")
    assert db.execute("SELECT callee_va, kind FROM call_edge WHERE site_va=?",
                      (site,)).fetchone() == (target, "bl")
tail = 0x638df8ca
(insn,) = disasm.disasm(image[tail - BASE:tail - BASE + 4], tail)
assert (insn.mnemonic, insn.op_str) == ("b.w", "#0x638df7a8")
for va, size in entries.items():
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",
                      (va,)).fetchone() == (size, "code", "prologue")
    assert owners.get(va, "9R") == "9R"
assert all(va not in data["functions"] for va in (0x63d3258e, 0x63d36616))
for ledger in sys.argv[3:]:
    content = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in content and str(va) not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "verified_tail_branch": {"0x638df8ca": "0x638df7a8"},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```
