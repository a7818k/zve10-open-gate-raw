# E1810 — Still RAW size pairs and aspect alignment

[E0600](0600-av-cam-still-raw-develop-and-imx284-reg-writers.md) identifies the Still RAW sizing path. This packet isolates the numerical operations before any allocation or publication. The original ILCE-6400 v2.00 packaged ORIL image is 16,674,456 bytes, load base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Exact Thumb entry | Indexed row | Shard | Proposal |
| --- | --- | --- | --- |
| `0x638def54` | 32 bytes, code, prologue | 9R | SPEC_READY for the bounded table accessor |
| `0x638def74` | 144 bytes, code, prologue | 9R | DECOMPILED for normally supplied selectors |

The membership verifier authenticates thirteen original call instructions and the two exact index rows in the pinned 58,144-function index. The exact entries are absent from 32 prior proposal and ledger inputs. E0600's existing reference to `0x638def74` is the lead for the new behavior replay. The alignment window and its three unindexed helper entries receive no denominator credit.

## Size table

In the verified span, r0 addresses a four-byte-aligned writable four-byte destination, r1 selects one of eleven rows and r2 selects one of six columns. The original address is `0x63e6188a + 4*(6*r1+r2)`. The original calls the ARM copy leaf and returns 1. The result is two consecutive little-endian u16 values. As a check on row/column ordering, row zero begins with `1920,1080`, `1440,1080`, `1616,1080`, `1088,1080`, `0,0`, `1920,720`. The 66 cases cover the contiguous table span up to `0x63e61992` and check the exact ordered output bytes and adjacent untouched bytes. The original ARM copy makes two aligned u32 source reads at cell−2 and cell+2, at PCs `0x63ab8184` and `0x63ab8250`, respectively. All 132 reads match the expected PC, effective address and width. The exact readable source span is `[0x63e61888, 0x63e61994)`, including two adjoining bytes at each edge of the logical table. The caller must supply an in-domain table index. The accessor performs no index validation and the replay does not assign product labels to every cell.

The original Still RAW caller at `0x638d4c3a` passes row 8, column zero. The verifier also checks the native call sites at `0x638cfb42` and `0x638df7c4`.

## Reference pair selection

The original at `0x638def74` uses r1 values 0 and 1 for the first pair and 2 and 3 for the second pair. The context pointer comes from GOT slot `0x645a3998`. The full u32 word at context +0x30 determines which of two original eight-byte tables is used.

| Context word | r1 = 0 or 1 | r1 = 2 or 3 |
| --- | --- | --- |
| Equal to 1 | `800,3056` | `3056,512` |
| Other tested context values | `960,1080` | `1920,808` |

Output is returned in r0 as the first value in the low halfword and second value in the high halfword. Sixteen normal calls cross all supported selectors with context values 0, 1, 2 and 257. The last value confirms that full-word equality governs selection even when the low byte is one. Both original stack copies execute through the ARM copy leaf. There are no non-stack writes. Unsupported selectors lead to an original diagnostic call outside this replay.

## Original caller's eight-pixel alignment

The bounded slice starts immediately after the original reference-pair call at `0x638d55fe`, at the first unpack instruction `0x638d5602`. It receives the packed reference pair in r0, target width in r6, target height in r5 and the caller mode at object +0x90. The replay supplies these live inputs and stops at `0x638d566e`, before the following geometry call at `0x638d567a`.

For mode 0 or 1 it retains target height and sets the width from `floor(reference_width * target_height / reference_height)`. For mode 2 or 3 it retains target width and sets height from `floor(reference_height * target_width / reference_width)`. These formulas apply to positive u16 dimensions with a nonzero denominator, selected product at most INT32_MAX, and a quotient and rounded result each at most UINT16_MAX. The original MUL retains its low word and feeds signed division. The quotient is narrowed to u16 before the bit test, and the upward alignment helper narrows to u16 again. Within the stated domain the derived coordinate rounds up to a multiple of eight if that integer has bit 1 set. Otherwise it rounds down. This yields up for residues 2, 3, 6 and 7 modulo eight, and down for 0, 1, 4 and 5. The native code uses the measured rounding leaves rather than a nearest-multiple formula. Results are checked in r7 and r8 along with the halfword-pair copy at SP+8 and packed word at SP+0xb8.

There are 220 in-domain native cases, covering both axes and all eight quotient residues. The traces select the upward path 114 times and the downward path 106 times. The derived value changes in 204 cases. Four synthetic in-domain boundary fixtures exercise selected products up to 2,147,395,600 and rounded outputs up to 65,528.

Two additional synthetic witnesses sit outside the positive-formula domain and beyond supported camera size claims. In mode 0 a reference of 65,535 × 60,000 with target height 40,000 produces width 37,640. The signed low product word is −1,673,567,296 and the signed quotient narrows to 37,644 before downward alignment. Unbounded positive arithmetic would give width 43,696. With a reference of 65,535 × 1 and target height 1, quotient 65,535 selects upward alignment and the u16 result wraps to zero. These examples confirm the bounds of the local formula. The subsequent geometry call and delivered output remain open.

## Reproduction

Use Unicorn 2.1.4, Capstone 5.0.7 and Python with assertions enabled. The standalone behavior replay requires only the supplied image and Unicorn. From repository root with the companion files available:

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
python replay.py "$image" > receipt.json
python -m tools.research.avcam_indexer build "$image" --out artifacts/analysis/raw-size-index
PYTHONPATH=. python membership.py "$image" artifacts/analysis/raw-size-index/avcam_map.sqlite docs/avcam-map/setting-functions.jsonl
```

The verifier starts original routines in Thumb state, permits the original ARM copy and native division code, and enforces declared executable, readable and writable ranges. Each accessor returns through a dedicated LR sentinel. Only the bounded caller slice exits at an interior stop. No service, diagnostic, device, allocation, or publication routine is serviced. An early scalar check compared a single-element Python unpack tuple to the native integer. The final verifier compares the unpacked integer. Two repeat receipts match byte-for-byte, SHA-256 `9baf58376e106ffd9a36bf064e30e754b365fd34b08fa19265d1531c2218e8eb`.

### replay.py

```python
"""Replay original Stage_Raw size tables and aspect-alignment window."""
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
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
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
                lo<=addr<addr+n<=hi for lo,hi in scratch):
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


LOOKUP = 0x638def54
SWITCH = 0x638def74
TABLE = 0x63e6188a
SECOND = 0x63e61992
GOT = 0x645a3998
CONTEXT = 0x64330a94
COPY = (0x63ab8098,0x63ab829c)
SIZE_WORDS = 66


def table_lookup():
    raw = unpack_from("<132H",DATA,TABLE-BASE)
    assert raw[:12] == (1920,1080,1440,1080,1616,1080,1088,1080,0,0,1920,720)
    assert TABLE+4*SIZE_WORDS==SECOND
    read_start,read_end=TABLE-2,SECOND+2
    for row,col in product(range(11),range(6)):
        j = row*6+col
        expected = pack("<2H",*raw[2*j:2*j+2])
        cell=TABLE+4*j
        reads=[(0x63ab8184,cell-2,4),(0x63ab8250,cell+2,4)]
        result,w,_,_,(out,),_=replay(LOOKUP,{0:DEST,1:row,2:col},
            ((LOOKUP,0x638def6e),COPY),original=((0x638def70,0x638def74),
            (read_start,read_end)),scratch=((DEST,DEST+8),),
            staged=((DEST,b"\xa5"*8),),stack_bytes=24,read_check=(read_start,read_end,reads))
        assert result==1 and out==expected+b"\xa5"*4
        assert b"".join(value.to_bytes(size,"little") for _,size,value in w)==expected
        assert [address for address,n,_ in w]==[DEST+sum(q[1] for q in w[:k]) for k in range(len(w))]
    return {"cells":SIZE_WORDS,"source_reads":2*SIZE_WORDS,"source_read_pcs":[hex(0x63ab8184),hex(0x63ab8250)],
            "readable_window":[hex(read_start),hex(read_end)]}


def alternate_format():
    cases=[]
    expected_pairs=((960,1080),(1920,808),(800,3056),(3056,512))
    assert unpack_from("<8H",DATA,SECOND-BASE)==tuple(v for pair in expected_pairs for v in pair)
    for selector,kind in product(range(4),(0,1,2,0x101)):
        index=(2 if kind==1 else 0)+int(selector>=2)
        expected=unpack_from("<I",pack("<2H",*expected_pairs[index]))[0]
        value,w,_,_,_,_=replay(SWITCH,{0:0,1:selector},
            ((SWITCH,0x638defea),COPY),original=((0x638defec,0x638df004),
            (SECOND&~3,(SECOND+19)&~3),(GOT,GOT+4)),
            readonly=((CONTEXT+0x30,CONTEXT+0x34),),
            staged=((CONTEXT+0x30,pack("<I",kind)),),limit=160,stack_bytes=64)
        assert value==expected and not w
        cases.append({"selector":selector,"kind":kind,"words":list(unpack_from("<2H",pack("<I",value)))})
    return cases


def run_alignment(mode,horizontal,vertical,width,height):
    pair=pack("<HH",horizontal,vertical)
    _,w,_,_,(slot,published),registers=replay(0x638d5602,{0:horizontal|(vertical<<16),4:A,5:height,6:width},
        ((0x638d5602,0x638d566e),(0x635d9b28,0x635da034),(0x63d3258e,0x63d3259a),
         (0x63d346ae,0x63d346b6)),readonly=((A+0x90,A+0x94),),
        scratch=((SP+8,SP+12),(SP+0xb8,SP+0xbc)),
        staged=((A+0x90,pack("<I",mode)),),limit=2000,stack_bytes=96,stop=0x638d566e)
    assert slot==published==pair
    assert w==[(SP+8,2,horizontal),(SP+10,2,vertical),(SP+0xb8,4,horizontal|(vertical<<16))]
    return registers[7:9]


def align_window():
    states = {"cases":0,"rounded_up":0,"rounded_down":0,"changed":0,"residue_counts":[0]*8}
    baseline=product((0,1,2,3),(1000,1600,2700),(1000,1600,3100),(1441,1917,3014),(807,1013))
    boundary=((0,46340,46340,1917,46340),(2,46340,46340,46340,1013),
              (1,32766,32766,1917,65533),(3,32766,32766,65533,1013))
    states["maximum_product"]=0
    states["maximum_rounded_output"]=0
    for mode,horizontal,vertical,width,height in chain(baseline,boundary):
        assert all(0<dimension<=0xffff for dimension in (horizontal,vertical,width,height))
        numerator,denominator=(horizontal*height,vertical) if mode<=1 else (vertical*width,horizontal)
        # The original MUL retains the low word, then the division interprets it as signed.
        assert 0<numerator<=0x7fffffff and denominator!=0
        quotient=numerator//denominator
        assert quotient<=0xffff
        expected=((quotient+7)//8)*8 if quotient&2 else (quotient//8)*8
        assert 0<=expected<=0xffff
        states["maximum_product"]=max(states["maximum_product"],numerator)
        states["maximum_rounded_output"]=max(states["maximum_rounded_output"],expected)
        final=(expected,height) if mode<=1 else (width,expected)
        assert run_alignment(mode,horizontal,vertical,width,height)==final
        states["cases"]+=1
        states["rounded_up" if quotient&2 else "rounded_down"]+=1
        states["changed"]+=expected!=quotient
        states["residue_counts"][quotient%8]+=1
    assert all(states["residue_counts"])
    return states


def synthetic_alignment_witnesses():
    witnesses=[]
    for horizontal,vertical,height,expected in ((65535,60000,40000,37640),(65535,1,1,0)):
        numerator=horizontal*height
        signed_low=(numerator+2**31)%2**32-2**31
        signed_quotient=(-1 if signed_low<0 else 1)*(abs(signed_low)//vertical)
        narrowed=signed_quotient%65536
        final=((narrowed+7)//8*8 if narrowed&2 else narrowed//8*8)%65536
        assert final==expected
        assert run_alignment(0,horizontal,vertical,1917,height)==(expected,height)
        witnesses.append({"reference":[horizontal,vertical],"height":height,
                          "signed_low":signed_low,"narrowed_quotient":narrowed,"output":expected})
    return witnesses


if __name__=="__main__":
    assert unpack_from("<I",DATA,GOT-BASE)[0]==CONTEXT
    print(json.dumps({"image_sha256":SHA,"size_table":table_lookup(),
                      "format_cases":alternate_format(),"aspect_alignment":align_window(),
                      "synthetic_alignment_witnesses":synthetic_alignment_witnesses()},indent=2))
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

entries = {0x638def54: 32, 0x638def74: 144}
calls = {
    0x638cfb42: 0x638def54, 0x638d4c3a: 0x638def54, 0x638df7c4: 0x638def54,
    0x638d387c: 0x638def74, 0x638d55fe: 0x638def74, 0x638d56fa: 0x638def74,
    0x638df19a: 0x638def74, 0x638dfb28: 0x638def74,
    0x638d5638: 0x63d3258e, 0x638d5640: 0x63d346ae, 0x638d565e: 0x63d3258e,
    0x638d5666: 0x63d346ae, 0x638d567a: 0x63d3579e,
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
assert all(va not in data["functions"] for va in (0x63d3258e, 0x63d346ae, 0x63d3579e))
for ledger in sys.argv[3:]:
    content = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in content and str(va) not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```
