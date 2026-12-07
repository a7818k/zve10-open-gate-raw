# E1868 — FC EXIF zero-face records and their 296-byte trailer

The stock ILCE-6400 v2.00 image is 16,674,456 bytes at 0x635c6000.
Its SHA-256 is
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Four exact S9R outers pair the earlier 94-byte EXIF layouts with two
newly attributed face trailer writers.

| Outer (112 indexed bytes) | Prior prefix | Trailer call | Trailer writer |
| --- | --- | --- | --- |
| 0x63b09210 | 0x63b08e54 | 0x63b0924a | 0x63d9ef0a |
| 0x63b09280 | 0x63b08d10 | 0x63b092ba | 0x63d9ef0a |
| 0x63b092f0 | 0x63b090cc | 0x63b0932a | 0x63d9f3e8 |
| 0x63b09360 | 0x63b08f90 | 0x63b0939a | 0x63d9f3e8 |

The wrapper takes an aligned private context in r0 and the input
record in r1. Input +4 points to the disjoint destination. The
original calls the corresponding prefix with that input record.
It then passes context, output base, two positive input halfwords,
and an additional input-record pointer to the trailer. The verifier
checks all five call arguments and the later report's format,
source, line and destination argument.

The context provides fixed positive u16 dimensions 640 and 480 at
+0x10/+0x12. The respective original trailer reads a 32-bit list count
from context +0x224 or +0xb0 and observes zero. Each original clears
296 bytes starting at output +94 and writes the zero little-endian
count halfword at output +0x30, inside the 94-byte prefix. No face entry is accessed. The guard allows
only the live context fields and no element data. The writer also
reads the opaque list-start word at +0x21c or +0xa8, which remains
undereferenced. The complete outer restores its original callee-saved
registers and stack on return and leaves 390 in r0.

There are 48 original whole-wrapper calls, 12 per wrapper, with
six valid calendar dates and two ordinary positive input pairs per
date. Every call verifies all 390 output bytes and surrounding
canaries. The native trailer makes 79 observed destination stores
covering exactly the 296-byte trailer and two-byte count. The prefix
uses the original calendar formatter and the same explicitly staged
formatter workspace and report masks as the preceding EXIF audit.
The trace covers report preparation and original masked return,
without executing further report processing. Output fields outside
the zero-face mode, calibration producers and physical capture are
outside the contract.

Propose DECOMPILED for the four wrappers in this nominal zero-face
mode and LOCATED for the two 1186- and 1180-byte trailer writers.
Each writer's zero-entry return is established; the rest of its
larger body has no grade. The four prior prefix owners and date
helper retain existing grades and no tag credit is proposed.

Run from the repository root with Unicorn 2.1.4 and Capstone 5.0.7.

```sh
python verify.py "$ORIL_IMAGE"
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" [prior-ledger ...]
```

The verifier is self-contained. The membership script uses the corrected
58,144-row index with xrefs. It verifies exact ownership, eight inbound
edges and additional prefix/report calls. The two receipts matched
SHA-256 `731a501a0ecb84b48eddee3b3970b9e3823b84e7f128a047688d986bbbc659ed`.

### verify.py

```python
"""Replay four original EXIF wrappers with an empty face list."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CAL = 0x63b08ce4
TABLE = (0x63f0138c,0x63eb26e9)
MASK_SLOT,MASK_BASE = 0x645a5c6c,0x643b64d8
MASK_WORDS = (0x800,0x52000)
LOCALE_BSS,LOCALE_DATA = 0x643aa000,0x6455e000
RET,STACK,SOURCE,DEST = 0x10000000,0x10001000,0x10003000,0x10004000
CTX = 0x10005000
SP = STACK+0xe00
PAGE = 4096
LAYOUTS = (
    (0x63b08d10,0x0c,0x08,0x2c,0x63b08d72,0x63b08e38,0x63b08e3e,0x225),
    (0x63b08e54,0x0e,0x0a,0x18,0x63b08eb6,0x63b08f74,0x63b08f7a,0x225),
    (0x63b08f90,0x0c,0x08,0x1c,0x63b08ff2,0x63b090b0,0x63b090b6,0x225),
    (0x63b090cc,0x0c,0x08,0x20,0x63b0912e,0x63b091f4,0x63b091fa,0x225),
)
OUTERS = (
    (0x63b09280,0x63b092a6,0x63b092a8,0x63b092ba,0x63b092d4,0x63b092dc,0x63d9ef0a,0x21c,0x28),
    (0x63b09210,0x63b09236,0x63b09238,0x63b0924a,0x63b09264,0x63b0926c,0x63d9ef0a,0x21c,0x1c),
    (0x63b09360,0x63b09386,0x63b09388,0x63b0939a,0x63b093b4,0x63b093bc,0x63d9f3e8,0xa8,0x18),
    (0x63b092f0,0x63b09316,0x63b09318,0x63b0932a,0x63b09344,0x63b0934c,0x63d9f3e8,0xa8,0x1c),
)
TRAILER_CODE = (
    (0x63ab8800,0x63ab8804),(0x63ab8858,0x63ab8878),
    (0x63d9ef0a,0x63d9ef80),(0x63d9f374,0x63d9f37e),(0x63d9f3a0,0x63d9f3ba),
    (0x63d9cd64,0x63d9cd68),(0x63d9cd7a,0x63d9cd8e),(0x63d9eeec,0x63d9eef0),
    (0x63d9f3e8,0x63d9f45c),(0x63d9f850,0x63d9f85a),(0x63d9f87c,0x63d9f882),
)
DATES = ((2000,1,1,0,0,0),(2024,2,29,11,42,58),(1999,12,31,23,59,59),
         (2096,2,29,9,8,7),(2011,10,4,20,3,1),(2026,11,29,12,34,56))
REGS = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))

CODE = (
    (0x635d9b28,0x635d9b2c), (0x635d9b2e,0x635d9b5a), (0x635d9cd0,0x635d9cdc),
    (0x635d9ce0,0x635d9d0c), (0x635d9d10,0x635d9d6c), (0x635d9d84,0x635d9d9e),
    (0x63ab780c,0x63ab784c), (0x63ab7850,0x63ab7852), (0x63ab78f2,0x63ab796c),
    (0x63ab8098,0x63ab80bc), (0x63ab8108,0x63ab8178), (0x63ab8180,0x63ab81e0),
    (0x63ab81f8,0x63ab8200), (0x63ab877c,0x63ab8800), (0x63ab8804,0x63ab8858),
    (0x63ab9ecc,0x63ab9f60), (0x63abb638,0x63abb644), (0x63abb650,0x63abb65c),
    (0x63abb8ec,0x63abb8f6), (0x63abb8fc,0x63abb938), (0x63abb944,0x63abba46),
    (0x63abbafc,0x63abbb10), (0x63abbb44,0x63abbb54), (0x63abbb66,0x63abbb7c),
    (0x63abbb82,0x63abbb90), (0x63abbb94,0x63abbb96), (0x63abbc08,0x63abbc0e),
    (0x63abbc1a,0x63abbc30), (0x63abbc88,0x63abbc9a), (0x63abbc9c,0x63abbca6),
    (0x63abbeb0,0x63abbebe), (0x63abbeca,0x63abbeec), (0x63abbf0e,0x63abbf30),
    (0x63abc082,0x63abc0ce), (0x63abc0f6,0x63abc11c), (0x63abc150,0x63abc16a),
    (0x63abc438,0x63abc44a), (0x63abc4ec,0x63abc500), (0x63abc554,0x63abc570),
    (0x63abc6c0,0x63abc6fa), (0x63abc7e6,0x63abc812), (0x63abc85e,0x63abc87e),
    (0x63abcab6,0x63abcac6), (0x63abcdc0,0x63abce3c), (0x63abdc22,0x63abdc2c),
    (0x63abdc92,0x63abdca8), (0x63abfdb0,0x63abfeb4), (0x63ac2778,0x63ac2794),
    (0x63ac4100,0x63ac4104), (0x63ac4116,0x63ac412c), (0x63ac4160,0x63ac4192),
    (0x63ac4510,0x63ac4570), (0x63ac4580,0x63ac45a6), (0x63ac45b4,0x63ac45cc),
    (0x63b08c3c,0x63b08c42), (0x63b08c5e,0x63b08c6a), (0x63b08c74,0x63b08c7a),
    (0x63b08c96,0x63b08ca2), (0x63b08cac,0x63b08cb2), (0x63b08cce,0x63b08cda),
    (0x63b08ce4,0x63b08d0c), (0x63b08d10,0x63b08e42), (0x63b08e54,0x63b08f7e),
    (0x63b08f90,0x63b090ba), (0x63b090cc,0x63b091fe), (0x63b1bdc4,0x63b1bde8),
    (0x63dac866,0x63dac87a), (0x63dac88a,0x63dac88e),
)
IMAGE_READS = (
    (0x63abba66,0x63abba68), (0x63abba6a,0x63abba6c), (0x63abba6e,0x63abba70),
    (0x63abbace,0x63abbad0), (0x63abcc40,0x63abcc44), (0x63b08d0c,0x63b08d10),
    (0x63b08e44,0x63b08e54), (0x63b08f80,0x63b08f90), (0x63b090bc,0x63b090cc),
    (0x63b09200,0x63b09210), (0x63b1bde8,0x63b1bdf0), (0x63e39d38,0x63e39d39),
    (0x63e3adb0,0x63e3adda), (0x63e3addc,0x63e3ade8), (0x63eb26e8,0x63eb26fc),
    (0x63f0138c,0x63f0138e), (0x63f700c0,0x63f700de), (0x643aa2c0,0x643aa2c4),
    (0x643b65b8,0x643b65c0), (0x6455e6d4,0x6455e6dc), (0x6455e734,0x6455e738),
    (0x6455e740,0x6455e748), (0x645a5c6c,0x645a5c70),
)

def execute(image, date, layout, outer, fields, score):
    entry,start,prefix_call,trailer_call,outer_log,return_pc,writer,list_offset,extra_offset = outer
    prefix,date_offset,half_offset,score_offset,calendar_call,log_call,_,line = layout
    code_ranges = (*CODE,*TRAILER_CODE,(entry,entry+10),(start,return_pc+2))
    image_reads = (*IMAGE_READS,(entry+0x68,entry+0x70))
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    def orig(address,n):
        return image[address-BASE:address-BASE+n]
    code_pages = {page for lo,hi in code_ranges for page in range(lo&-PAGE,(hi+PAGE-1)&-PAGE,PAGE)}
    image_pages = {page for lo,hi in image_reads for page in range(lo&-PAGE,(hi+PAGE-1)&-PAGE,PAGE)}
    for page in code_pages | image_pages:
        perm = u.UC_PROT_READ
        if page in code_pages:
            perm |= u.UC_PROT_EXEC
        if page in (LOCALE_DATA,LOCALE_BSS):
            perm |= u.UC_PROT_WRITE
        vm.mem_map(page,PAGE,perm)
        if page not in (LOCALE_BSS,MASK_BASE&-PAGE):
            vm.mem_write(page,orig(page,PAGE))
    vm.mem_write(MASK_BASE+0xe0,pack("<2I",*MASK_WORDS))
    vm.mem_map(STACK,PAGE,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(SOURCE,PAGE,u.UC_PROT_READ)
    vm.mem_map(DEST,PAGE,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(DEST,b"\xa5"*PAGE)
    date_bytes = pack("<H5B",*date)
    year,month,day,hour,minute,second = date
    stamp = f"{year:04d}:{month:02d}:{day:02d} {hour:02d}:{minute:02d}:{second:02d}".encode()+bytes(1)
    vm.mem_map(CTX,PAGE,u.UC_PROT_READ)
    vm.mem_write(CTX+0x10,pack("<2H",640,480))
    vm.mem_write(CTX+list_offset,pack("<I4xI",0x6ecb1910,0))
    record = bytearray(b"\x39"*64)
    pack_into("<I",record,4,DEST+4)
    pack_into("<2H",record,half_offset,*fields)
    record[date_offset:date_offset+7] = date_bytes
    pack_into("<I",record,score_offset,score)
    vm.mem_write(SOURCE,bytes(record))
    args = (CTX,SOURCE)
    expected = bytearray(94)
    expected[:2] = orig(TABLE[0],2)
    pack_into("<2H",expected,2,94,0x102)
    expected[6:26] = stamp
    pack_into("<2H",expected,0x1a,*reversed(fields))
    expected[0x20:0x22] = bytes((0xd2,0x0b))
    pack_into("<H",expected,0x32,0x25)
    expected[0x34:0x44] = orig(TABLE[1],16)
    pack_into("<I",expected,0x48,score)
    expected[0x4c]=1
    pack_into("<H",expected,0x5c,0x21)
    expected,ret,result_size = bytes(expected)+bytes(296),390,390
    for r,v in zip(REGS,args):
        vm.reg_write(r,v)
    saved = tuple(0x6c480000+i*0x10101 for i in range(4,12))
    for r,v in zip(REGS[4:12],saved):
        vm.reg_write(r,v)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    pcs, calls = [], []
    source_reads = ((SOURCE+4,SOURCE+8),(SOURCE+half_offset,SOURCE+half_offset+4),
                    (SOURCE+date_offset,SOURCE+date_offset+7),(SOURCE+score_offset,SOURCE+score_offset+4),
                    (CTX+0x10,CTX+0x14),(CTX+list_offset,CTX+list_offset+4),
                    (CTX+list_offset+8,CTX+list_offset+12))
    output_reads = ((DEST+4+0x20,DEST+4+0x22),(DEST+4+0x48,DEST+4+0x4d))
    allowed_reads = (*image_reads,*source_reads,*output_reads)
    trailer_writes = []
    call_stack = {}
    in_trailer = False
    allowed_writes = ((DEST+4,DEST+4+result_size),(LOCALE_BSS+0x2c0,LOCALE_BSS+0x2f6),
                      (LOCALE_DATA+0x6d4,LOCALE_DATA+0x6dc))
    stack_floor = SP
    def code(cpu,pc,n,_):
        nonlocal in_trailer
        assert any(lo<=pc<pc+n<=hi for lo,hi in code_ranges),hex(pc)
        if pc == writer:
            in_trailer = True
        elif pc == trailer_call+4:
            in_trailer = False
        pcs.append((pc,n))
        if pc in (prefix,CAL,writer,trailer_call+4,0x63dac866,0x63b1bdc4,return_pc):
            calls.append((pc,tuple(cpu.reg_read(r) for r in REGS[:4]),
                          cpu.reg_read(arm.UC_ARM_REG_LR),cpu.reg_read(arm.UC_ARM_REG_SP)))
        if pc in (writer,0x63dac866):
            lr = cpu.reg_read(arm.UC_ARM_REG_LR)
            sp = cpu.reg_read(arm.UC_ARM_REG_SP)
            call_stack[lr] = unpack_from("<2I", cpu.mem_read(sp,8))
        if pc==0x63dac88a:
            assert cpu.reg_read(arm.UC_ARM_REG_R0)==MASK_WORDS[1]>>11
    def memory(cpu,kind,address,n,value,_):
        nonlocal stack_floor
        if STACK<=address<address+n<=STACK+PAGE:
            assert SP-0x800<=address<address+n<=SP
            stack_floor=min(stack_floor,address)
            return
        if kind == u.UC_MEM_WRITE and DEST <= address < DEST+PAGE and in_trailer:
            trailer_writes.append((address-DEST-4,n,value))
        allowed = allowed_reads if kind==u.UC_MEM_READ else allowed_writes
        assert any(lo<=address<address+n<=hi for lo,hi in allowed),(hex(entry),hex(address),n)
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=20000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    assert pcs[-1][0]==return_pc
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and tuple(vm.reg_read(r) for r in REGS[4:12])==saved
    assert vm.reg_read(arm.UC_ARM_REG_R0)==ret
    page=vm.mem_read(DEST,PAGE)
    assert page==b"\xa5"*4+expected+b"\xa5"*(PAGE-4-result_size)
    prefix_obs,cal,logger,mask,trailer,resume,complete,final_mask,epilogue = calls
    assert prefix_obs[0]==prefix and prefix_obs[1][0]==SOURCE and prefix_obs[2]==prefix_call+5
    assert cal[0]==CAL and cal[1][:3]==(DEST+10,SOURCE+date_offset,20) and cal[2]==calendar_call+5
    assert logger[:3]==(0x63dac866,(1,11,line,0x63f70074),log_call+5)
    assert mask[0]==0x63b1bdc4 and mask[1][0]==1 and mask[2]==0x63dac873
    assert call_stack[logger[2]]==(0x63f700de,score)
    assert trailer[:3]==(writer,(CTX,DEST+4,*fields),trailer_call+5)
    assert call_stack[trailer[2]][0]==SOURCE+extra_offset
    assert resume[0]==trailer_call+4 and resume[1][0]==0x6ecb1910
    assert complete[:3]==(0x63dac866,(1,11,0x38b,0x63f70074),outer_log+5)
    assert call_stack[complete[2]]==(0x63f70101,DEST+4)
    assert final_mask[0]==0x63b1bdc4 and final_mask[1][0]==1
    assert any(pc==return_pc for pc,_ in pcs)
    written_bytes = [byte for off,n,value in trailer_writes for byte in range(off,off+n)]
    assert all(value==0 for _,_,value in trailer_writes)
    assert sorted(written_bytes)==[0x30,0x31]+list(range(94,390))
    assert vm.reg_read(arm.UC_ARM_REG_LR)==0x63dac873
    assert SP-stack_floor==1852
    locale = pack("<10I",0x63e39d78,*([0x63e387b4]*9))+b"\xff"*14
    bss_page = bytes(0x2c0)+locale+bytes(PAGE-0x2f6)
    expected_locale = orig(LOCALE_DATA,0x6d4)+bytes(8)+orig(LOCALE_DATA+0x6dc,PAGE-0x6dc)
    assert vm.mem_read(LOCALE_BSS,PAGE)==bss_page and vm.mem_read(LOCALE_DATA,PAGE)==expected_locale
    return {"entry":hex(entry),"date":date,"fields":fields,
            "score":score,"output_size":result_size,
            "record_sha256":sha256(page[4:4+result_size]).hexdigest(),"return":ret,"trailer":hex(writer),"trailer_write_count":len(trailer_writes),
            "max_stack_access":SP-stack_floor,
            "locale_bss_sha256":sha256(locale).hexdigest()}


def main():
    if not __debug__:
        raise RuntimeError("Run without -O so replay assertions remain enabled")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==DIGEST
    assert unpack_from("<I",image,MASK_SLOT-BASE)[0]==MASK_BASE
    assert sha256(image[0x63f700c0-BASE:0x63f700c0-BASE+30]).hexdigest()=="9ef7b4338270120a834abc6440f5844a6829eae1bfa3ce66beef12ad66b5ae56"
    rows = []
    for layout,outer in zip(LAYOUTS,OUTERS):
        for i,date in enumerate(DATES):
            for fields,score in (((640+i*16,480+i*8),0xf13458a0+i),((1920+i*16,1080+i*8),i)):
                rows.append(execute(image,date,layout,outer,fields,score))
    print(json.dumps({"image_sha256":DIGEST,"report_masks":MASK_WORDS,"cases":rows},indent=2))


if __name__=="__main__":
    main()
```

### membership.py

```python
"""Verify exact EXIF wrapper and trailer membership and caller edges."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards
from verify import BASE, DIGEST, LAYOUTS, OUTERS

SIZES = {0x63b09210:112,0x63b09280:112,0x63b092f0:112,0x63b09360:112,
         0x63d9ef0a:1186,0x63d9f3e8:1180}
CALLERS = {0x63b09210:(0x63b1a1f6,0x63b1a1e2),0x63b09280:(0x63daa67c,0x63daa670),
           0x63b092f0:(0x63daa634,0x63daa628),0x63b09360:(0x63dabc44,0x63dabc3c)}


def verify(image, index, ledgers):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image)==16_674_456 and sha256(image).hexdigest()==DIGEST
    cs = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    edges = {}
    for layout, outer in zip(LAYOUTS,OUTERS):
        entry,_,prefix_call,trailer_call,report_call,_,writer,_,_ = outer
        outer_call,outer_caller = CALLERS[entry]
        for site,caller,target in (
            (outer_call,outer_caller,entry),(prefix_call,entry,layout[0]),
            (trailer_call,entry,writer),(report_call,entry,0x63dac866),
        ):
            insn = next(cs.disasm(image[site-BASE:site-BASE+4],site))
            assert (insn.mnemonic,insn.op_str)==("bl",f"#{target:#x}")
            edges[site]=(caller,target)
    with shards._connect(index) as db:
        for addr,size in SIZES.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(addr,)).fetchall()==[
                (size,"code","prologue")]
            actual = set(db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",(addr,)))
            assert actual == {(site,caller,"bl") for site,(caller,target) in edges.items() if target==addr}
        data = shards._signals(db)
        owners = shards._propagate(shards._own_domains(data),data)
    assert data["meta"]["image_sha256"] == DIGEST and len(data["functions"]) == 58144
    assert all(owners.get(addr,"9R")=="9R" for addr in SIZES)
    options = "|".join(token for addr in SIZES for token in (f"{addr:#x}",str(addr)))
    pattern = re.compile(rf"(?<!\w)(?:{options})(?!\w)",re.I)
    for ledger in ledgers:
        assert not pattern.search(ledger.read_text()), f"possible duplicate in {ledger}"
    return {"image_sha256":DIGEST,"shard":"9R","denominator":58144,
            "rows":{hex(addr):size for addr,size in SIZES.items()},
            "direct_calls":{hex(site):[hex(caller),hex(target)] for site,(caller,target) in edges.items()},
            "prior_ledger_inputs":len(ledgers)}


if __name__ == "__main__":
    image,index,*ledgers=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,ledgers),indent=2))
```
