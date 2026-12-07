# E1790 — Main YCbCr frame and JPEG request selectors

[E0602](0602-av-cam-stage-encode-jpeg-main-yc.md) follows the Main YC frame and JPEG request in the ILCE-6400 v2.00 ORIL image. This bounded replay uses the same 16,674,456-byte image at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Thumb entry | Original caller | Replay result |
| --- | --- | --- |
| `0x638e6180` | `0x638c9934` | Valid u32 inputs 0, 1, 2, 3, 5 map to 2, 0, 1, 3, 4. The caller writes the JPEG request format byte at +0x21. Input 4 and values above 5 reach the original fatal reporting boundary. |
| `0x638e61f4` | `0x638c9888` | Valid u32 inputs 0, 1, 2 map to 2, 1, 0. The caller uses the result for the JPEG request mode byte at +0x20 on this route. Other inputs reach the fatal reporting boundary. |
| `0x638e6278` | `0x638c9786` | Channel inputs 0 and 2 map to 1 and 4. The caller stores the result as a u32 at worker SP+0x5c. Other inputs reach the fatal reporting boundary. |

Across the leaves, all ten valid selectors return through LR. Twenty samples on the diagnostic paths stop at `0x6393ff0c`, with original format address `0x63ef984d`, file string address `0x63f1198a` (CaptureUtilitySDF.cpp), and respective source lines 718, 778 and 909. Replay stops before the fatal reporter executes. These are exact local codes. Their product-level names and the downstream physical format or quality remain open.

## JPEG worker message fields

Run `0x638c9716` through the native channel selector and stop at `0x638c978a` before the worker writes its return to message storage. Seed r4 with the 35-byte input request address, r5 with zero, r0 with the already obtained reference halfword and r9 with the already resolved channel 0 or 2. The worker copies the YC ID, descriptor, halfword hint, two plane-address words, one extra request word, four uint16 geometry fields and three byte flags.

| Input request field | Worker stack field |
| --- | --- |
| u16 +0x00 | +0x28 |
| u32 +0x04 | +0x30 |
| u16 +0x08 | +0x34 |
| u32 +0x0c | +0x38 |
| u32 +0x10 and u32 +0x14 | +0x48 and +0x44 |
| sum of +0x10, +0x14 and 0x1000 | +0x40 |
| four u16 at +0x18..+0x1e | +0x4c..+0x52 |
| three u8 at +0x20..+0x22 | +0x55..+0x57 |

Six fixtures cross both admitted channels with three distinct geometry and flag combinations. The replay checks all 21 exact ordered stores and all untouched bytes in the staged message window.

## YC registrar geometry

Run `0x638e649a` to `0x638e6568` inside `0x638e645c`, with the original local stack layout staged. The window starts after plane mapping and ends before the first descriptor call. The original copies twelve halfwords into +0x178..+0x18e from the input stack fields `+0x284, +0x286, +0x288, +0x28a, +0x290, +0x292, +0x28c, +0x28e, +0x298, +0x29a, +0x294, +0x296`, in that order. The selector at +0x29c maps 0, 1, 2, 3, 5 to bytes 2, 0, 1, 3, 6 at +0x192. Selector 4 calls the fatal reporter and larger selectors follow the same branch. This corrects E0602's abbreviated format mapping. The trace verifies ordered writes and untouched stack bytes for ten geometry cases, with four further diagnostic boundary samples. Plane mapping, allocation and descriptor registration beyond the stop remain open. No encoded data is read.

## Index and reproduction

Only two entries are proposed as DECOMPILED. The index has the exact 64-byte prologue row `0x638e6180` and the exact 48-byte prologue row `0x638e6278`, both deterministically assigned to 9R. The exact mode converter entry `0x638e61f4` has no row. Its indexed next instruction at `0x638e61f6` is an interior push and earns no credit. The worker and registrar have indexed sizes of 404 and 656 bytes in 9R, respectively. Their partial replays earn no function credit. The proposed entries also passed an overlap check against seven existing ledgers, including the color math and display geometry additions.

With the scripts from this bundle and Unicorn 2.1.4 / Capstone 5.0.7, run from the checkout root:

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
python replay.py "$image" > receipt.json
python -m tools.research.avcam_indexer build "$image" --out artifacts/analysis/main-yc-index
PYTHONPATH=. python membership.py "$image" artifacts/analysis/main-yc-index/avcam_map.sqlite docs/avcam-map/setting-functions.jsonl
```

The native harness checks allowlisted code, explicit fixture memory, instruction limits and exact stop PCs. No imported function is stubbed. Repeated final runs produced receipt SHA-256 `d4c52bec54d1b075da832014cf7925c5e1b513cfdb47360353068e2ccab6defe`. Early harness runs corrected permission compatibility for a read-only literal in an executable page, converted input buffers to bytes for Unicorn and corrected the worker fixture to seed r9 for SB.


Save these blocks as `replay.py` and `membership.py` for the commands above.

### replay.py

```python
"""Bounded native Main YCbCr JPEG request-field replay."""

from hashlib import sha256
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
DATA = Path(sys.argv[1]).read_bytes()
assert len(DATA) == 16_674_456 and sha256(DATA).hexdigest() == SHA
RET, STACK, A, B, DEST = (0x10000000 + i*4096 for i in range(5))
SP = STACK + 0x800
REGS = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=()):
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
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if STACK<=addr<addr+n<=STACK+4096:
            if kind == u.UC_MEM_WRITE and SP <= addr < addr+n <= SP+0x2ac:
                writes.append((addr,n,value&((1<<(n*8))-1)))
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
            observed.append((addr,tuple(vm.reg_read(reg) for reg in REGS[:4])))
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
    return (vm.reg_read(REGS[0]), writes, observed, pcs,
            bytes(vm.mem_read(SP,0x2ac)))


FORMAT = 0x638e6180
QUALITY_ROUTE = 0x638e61f4
CHANNEL_MODE = 0x638e6278
FATAL_REPORT = 0x6393ff0c
FUNCTIONS = {
    FORMAT: (0x638e61c0, {0: 2, 1: 0, 2: 1, 3: 3, 5: 4}, 0x2ce),
    QUALITY_ROUTE: (0x638e6228, {0: 2, 1: 1, 2: 0}, 0x30a),
    CHANNEL_MODE: (0x638e62a8, {0: 1, 2: 4}, 0x38d),
}


def selectors():
    results = {}
    for va, (end, table, lineno) in FUNCTIONS.items():
        for arg, expected in table.items():
            r0,w,_,_,_ = replay(va,{0:arg},((va,end),))
            assert r0==expected and not w
        rejected=[x for x in range(8) if x not in table]+[0x80000000,0xffffffff]
        for arg in rejected:
            _,w,events,pcs,_ = replay(va,{0:arg},((va,end),),stop=FATAL_REPORT)
            # Read the R2 marker through its original instruction, independently of a logger.
            movw={FORMAT:0x638e61a2,QUALITY_ROUTE:0x638e620c,CHANNEL_MODE:0x638e6288}[va]
            assert movw in pcs and not w
            assert events[-1][1][:3] == (0x63ef984d,0x63f1198a,lineno)
        results[hex(va)]={"valid_returns":table,"report_stops":len(rejected),"report_line":lineno}
    return results


def worker_fields():
    mapped = []
    stop = 0x638c978a
    for mode in (0, 2):
        for dims, flags in (((6000,4000,5920,3968),(3,4,0)),
                            ((1920,1080,960,540),(0,1,0x5a)),
                            ((17,31,35,47),(2,3,0xa5))):
            request = bytearray(35)
            pack_into("<HHIHHIIIHHHHBBB",request,0,0x9e17,0x6778,0x124689ac,
                      0x79ab,0xbeef,0x00002700,0x01c0a000,0x01d09000,*dims,*flags)
            _,w,calls,_,result = replay(0x638c9716,{0:0x55c2,4:A,5:0,9:mode},
                ((0x638c9716,0x638c978e),(CHANNEL_MODE,0x638e62a8)),
                readonly=((A,A+35),), staged=((A,request),(SP,b"\xa5"*256)),
                original=((0x638c97f8,0x638c97fc),),
                calls=(CHANNEL_MODE,),stop=stop,limit=100)
            source=unpack_from("<HHIHHIIIHHHHBBB",request)
            yc_ref,_,yc_desc,hint,_,aux,plane_offset,plane_start,*_=source
            scalar=[(0x20,"B",0),(0x24,"I",unpack_from("<I",DATA,0x638c97f8-BASE)[0]),
                    (0x54,"B",0),(0x2c,"I",0),(0x28,"H",yc_ref),(0x44,"I",plane_start),
                    (0x30,"I",yc_desc),(0x34,"H",hint),(0x38,"I",aux),(0x48,"I",plane_offset),
                    (0x40,"I",plane_start+plane_offset+4096),
                    (0x4c,"H",dims[0]),(0x4e,"H",dims[1]),(0x1e,"H",0x55c2),
                    (0x50,"H",dims[2]),(0x52,"H",dims[3]),
                    (0x55,"B",flags[0]),(0x56,"B",flags[1]),(0x57,"B",flags[2]),
                    (0x58,"B",0),(0x59,"B",0)]
            expected = bytearray(b"\xa5"*256)
            for off,fmt,val in scalar:
                pack_into("<"+fmt,expected,off,val)
            assert result[:256]==expected
            assert w==[(SP+off,len(pack("<"+fmt,val)),val) for off,fmt,val in scalar]
            assert len(calls)==2 and calls[0][1][0]==mode and calls[1][1][0]=={0:1,2:4}[mode]
            mapped.append({"dims":dims,"flags":flags,"selector":mode,"writes":len(w)})
    return mapped


def registrar_fields():
    geometry_in = (0x284,0x286,0x288,0x28a,0x290,0x292,0x28c,0x28e,
                   0x298,0x29a,0x294,0x296)
    format_map={0:2,1:0,2:1,3:3,5:6}
    cases=0
    for mode, expected in format_map.items():
        for values in ((6000,4000,6016,4000,3000,2000,3024,2000,11,12,13,14),
                       (17,31,36,47,51,62,73,84,95,106,117,128)):
            frame=bytearray(b"\xa5"*0x2ac)
            for pos,value in zip(geometry_in,values):
                pack_into("<H",frame,pos,value)
            pack_into("<I",frame,0x280,0x9715f134)
            pack_into("<I",frame,0x29c,mode)
            _,w,_,_,after=replay(0x638e649a,{4:0xa171,5:0x195a0000,8:0x7b},
                ((0x638e649a,0x638e656c),),staged=((SP,frame),),stop=0x638e6568)
            expected_frame=bytearray(frame)
            fields=[(0x164,"B",1),(0x168,"I",0x195a0000),(0x170,"I",0x9715f134),
                    *((0x178+2*i,"H",v) for i,v in enumerate(values)),
                    (0x16c,"H",0xa171),(0x190,"B",0),(0x191,"B",0),(0x192,"B",expected),
                    (0x194,"B",1),(0x195,"B",1),(0x193,"B",0x7b),(0x196,"B",2),
                    (0x197,"B",0),(0x198,"H",0)]
            for off,fmt,val in fields:
                pack_into("<"+fmt,expected_frame,off,val)
            assert after==expected_frame and len(w)==len(fields)
            assert w==[(SP+off,len(pack("<"+fmt,val)),val) for off,fmt,val in fields]
            cases+=1
    for invalid in (4,6,0x80000000,0xffffffff):
        frame=bytearray(0x2ac)
        pack_into("<I",frame,0x29c,invalid)
        _,w,events,_,_=replay(0x638e649a,{},((0x638e649a,0x638e656c),),
            original=((0x638e66dc,0x638e66e4),),staged=((SP,frame),),stop=FATAL_REPORT)
        assert len(w)==18 and events[-1][1][2]==0x4e
    return {"format_map":format_map,"geometry_cases":cases,"report_stops":4}


if __name__ == "__main__":
    print(json.dumps({"image_sha256":SHA,"selectors":selectors(),"worker_fields":worker_fields(),"registrar_fields":registrar_fields()},indent=2))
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
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True)
data = avcam_shards._signals(db)
assert data["meta"]["image_sha256"] == IMAGE_SHA and len(data["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(data), data)

entries = {0x638e6180: 64, 0x638e6278: 48, 0x638c9688: 404, 0x638e645c: 656}
calls = {
    0x638c9934: 0x638e6180, 0x638c9786: 0x638e6278,
    0x638c9888: 0x638e61f4, 0x638c9948: 0x638c9688, 0x638e6792: 0x638e645c,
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
assert 0x638e61f4 not in data["functions"] and 0x638e61f6 in data["functions"]
assert db.execute("SELECT size FROM function WHERE va=0x638e61f6").fetchone() == (56,)
for ledger in sys.argv[3:]:
    content = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in content and str(va) not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```
