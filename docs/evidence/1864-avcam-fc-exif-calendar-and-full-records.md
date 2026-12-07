# E1864 — FC EXIF calendar and complete face records

The source is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes based at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The exact S9R entries below are distinct in the 58,144-function index. E1856 covers interior face-record score windows in the four parents. This replay follows their ordinary original paths from entry through final return, with reporting disabled by the stated mask fixture. It also calls the complete calendar formatter independently.

| Entry | Indexed bytes | Input date | First input halfword | Input score word | Proposed grade |
| --- | ---: | --- | --- | --- | --- |
| `0x63b08ce4` | 44 | r1+0 | — | — | SPEC_READY |
| `0x63b08d10` | 324 | +0x0c | +0x08 | +0x2c | DECOMPILED |
| `0x63b08e54` | 316 | +0x0e | +0x0a | +0x18 | DECOMPILED |
| `0x63b08f90` | 316 | +0x0c | +0x08 | +0x1c | DECOMPILED |
| `0x63b090cc` | 324 | +0x0c | +0x08 | +0x20 | DECOMPILED |

## Calendar

Incoming r0 addresses a writable 20-byte output span, r1 addresses a separate naturally aligned date record of seven bytes, and r2 is exactly 20. The date record has a little-endian u16 year followed by u8 month, day, hour, minute and second. Use ordinary valid Gregorian dates with a four-digit year, normal clock fields and the packaged locale defaults. The helper passes original format `%04d:%02d:%02d %02d:%02d:%02d` at `0x63f700c0` to the original formatter at BL `0x63b08d04`. The native path writes 19 ASCII characters followed by one NUL and returns 19. It performs no calendar validity check in this path. Six date fixtures include leap days, zero fields and asymmetric numbers. The replay calls the original formatter and its original integer and locale helpers without replacing any guest function.

The native formatting path initializes 54 bytes of private locale BSS starting at `0x643aa2c0` and clears the two packaged words starting at `0x6455e6d4`. Each VM starts with zeroed locale BSS and the original packaged bytes for the initialized locale page. The verifier checks both complete final pages, including unchanged bytes outside the expected side effects. Output and locale mutations occur only in private emulator memory. Alternate locale state, capacity and formatting are outside the contract.

## Face-record layouts

Each parent takes an aligned input record in r0 and loads a nonnull destination pointer at input +4. It clears 94 bytes, calls the calendar formatter at output +6 with capacity 20 and writes the fields below. The second source halfword immediately follows the offset in the first table.

| Output offset | Original representation |
| --- | --- |
| +0/+1 | Two bytes copied from original image `0x63f0138c` |
| +2, +4 | Little-endian halfwords 94 and 0x0102 |
| +6 through +0x19 | The 20-byte calendar field including NUL |
| +0x1a, +0x1c | Second source halfword, then first, each little-endian |
| +0x20, +0x21 | Bytes 0xd2 and 0x0b after the original masks act on cleared storage |
| +0x32 | Little-endian halfword 0x25 |
| +0x34 through +0x43 | Sixteen bytes copied from original image `0x63eb26e9` |
| +0x48 through +0x4b | The four source score bytes in order |
| +0x4c | Byte 1 |
| +0x5c | Little-endian halfword 0x21 |

All unspecified bytes in the 94-byte record stay zero. The verifier compares complete readback, including the original copied fields, and guards every adjacent destination-page byte. It tests twelve cases per layout across the six dates and two distinct score and halfword patterns.

The original score reporter `0x63dac866` receives category 1, level 11, source line 549, the original source pointer, and the fixed format and score on the stack. The replay deliberately stages mask words 0x800 and 0x52000 at +0xe0/+0xe4 of original BSS object `0x643b64d8`, resolved through image pointer slot `0x645a5c6c`. The original mask accessor takes category 1 and selects the second word. Shifting that word by level 11 gives 0xa4 with its low bit clear, so the original reporter bypasses its formatting branch. The resulting r0 value of 0xa4 is an observation for this disabled-report fixture. The enabled report and live mask provenance remain open.

All 54 runs reach the unmapped incoming LR sentinel with restored SP and r4–r11. Final LR is 0x63b08d09 for the calendar leaf and 0x63dac873 for each layout, residual internal link values after the final POP-to-PC. The replay admits only the fixed original code and data ranges, expected BSS and initialized locale writes, private records and at most 2,048 stack bytes below the incoming SP. Observed maximum stack accesses are 1,780 bytes for the standalone formatter and 1,828 for the layouts. The reporter's disabled branch runs original instructions. No reporting service, external I/O or physical camera runs.

## Reproduction

Use Python and Unicorn 2.1.4. The membership script additionally uses Capstone 5.0.7 and the corrected SQLite index with xrefs. The replay checks the original bytes locally and records output hashes without including the fixed original byte strings in the receipt.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl
```

The two receipts match SHA-256 `834a7cd1ac63a7daa2825cab0be870d9137d6fae2981d330fbe592e3e0365208`. The formatter supports SPEC_READY for the scoped fixed-capacity ordinary contract. The four parents support upgrades from LOCATED to DECOMPILED based on full native returns and full record checks under the disabled-report assumption.

### verify.py

```python
"""Replay the complete fixed-format EXIF calendar and four record layouts."""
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
SP = STACK+0xe00
PAGE = 4096
LAYOUTS = (
    (0x63b08d10,0x0c,0x08,0x2c,0x63b08d72,0x63b08e38,0x63b08e3e,0x225),
    (0x63b08e54,0x0e,0x0a,0x18,0x63b08eb6,0x63b08f74,0x63b08f7a,0x225),
    (0x63b08f90,0x0c,0x08,0x1c,0x63b08ff2,0x63b090b0,0x63b090b6,0x225),
    (0x63b090cc,0x0c,0x08,0x20,0x63b0912e,0x63b091f4,0x63b091fa,0x225),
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

def execute(image, date, layout, fields, score):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    def orig(address,n):
        return image[address-BASE:address-BASE+n]
    code_pages = {page for lo,hi in CODE for page in range(lo&-PAGE,(hi+PAGE-1)&-PAGE,PAGE)}
    image_pages = {page for lo,hi in IMAGE_READS for page in range(lo&-PAGE,(hi+PAGE-1)&-PAGE,PAGE)}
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
    if layout is None:
        entry,return_pc,result_size = CAL,0x63b08d0a,20
        vm.mem_write(SOURCE,date_bytes)
        args = (DEST+4,SOURCE,20)
        expected,ret = stamp,19
    else:
        entry,date_offset,half_offset,score_offset,calendar_call,log_call,return_pc,line = layout
        record = bytearray(b"\x39"*64)
        pack_into("<I",record,4,DEST+4)
        pack_into("<2H",record,half_offset,*fields)
        record[date_offset:date_offset+7] = date_bytes
        pack_into("<I",record,score_offset,score)
        vm.mem_write(SOURCE,bytes(record))
        args = (SOURCE,)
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
        expected,ret,result_size = bytes(expected),MASK_WORDS[1]>>11,94
    for r,v in zip(REGS,args):
        vm.reg_write(r,v)
    saved = tuple(0x6c480000+i*0x10101 for i in range(4,12))
    for r,v in zip(REGS[4:12],saved):
        vm.reg_write(r,v)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    pcs, calls = [], []
    if layout is None:
        source_reads = ((SOURCE,SOURCE+7),)
        output_reads = ()
    else:
        source_reads = ((SOURCE+4,SOURCE+8),(SOURCE+half_offset,SOURCE+half_offset+4),
                        (SOURCE+date_offset,SOURCE+date_offset+7),
                        (SOURCE+score_offset,SOURCE+score_offset+4))
        output_reads = ((DEST+4+0x20,DEST+4+0x22),(DEST+4+0x48,DEST+4+0x4d))
    allowed_reads = (*IMAGE_READS,*source_reads,*output_reads)
    allowed_writes = ((DEST+4,DEST+4+result_size),(LOCALE_BSS+0x2c0,LOCALE_BSS+0x2f6),
                      (LOCALE_DATA+0x6d4,LOCALE_DATA+0x6dc))
    stack_floor = SP
    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        pcs.append((pc,n))
        if pc in (CAL,0x63dac866,0x63b1bdc4,return_pc):
            calls.append((pc,tuple(cpu.reg_read(r) for r in REGS[:4]),
                          cpu.reg_read(arm.UC_ARM_REG_LR),cpu.reg_read(arm.UC_ARM_REG_SP)))
        if pc==0x63dac88a:
            assert cpu.reg_read(arm.UC_ARM_REG_R0)==MASK_WORDS[1]>>11
    def memory(cpu,kind,address,n,value,_):
        nonlocal stack_floor
        if STACK<=address<address+n<=STACK+PAGE:
            assert SP-0x800<=address<address+n<=SP
            stack_floor=min(stack_floor,address)
            return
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
    if layout is not None:
        cal,logger,mask,epilogue = calls
        assert cal[0]==CAL and cal[1][:3]==(DEST+10,SOURCE+date_offset,20) and cal[2]==calendar_call+5
        assert logger[:3]==(0x63dac866,(1,11,line,0x63f70074),log_call+5)
        assert mask[0]==0x63b1bdc4 and mask[1][0]==1 and mask[2]==0x63dac873
        assert unpack_from("<2I",vm.mem_read(logger[3],8))==(0x63f700de,score)
    cc = (0x63b08d09 if layout is None else 0x63dac873)
    assert vm.reg_read(arm.UC_ARM_REG_LR)==cc
    assert SP-stack_floor==(1780 if layout is None else 1828)
    locale = pack("<10I",0x63e39d78,*([0x63e387b4]*9))+b"\xff"*14
    bss_page = bytes(0x2c0)+locale+bytes(PAGE-0x2f6)
    expected_locale = orig(LOCALE_DATA,0x6d4)+bytes(8)+orig(LOCALE_DATA+0x6dc,PAGE-0x6dc)
    assert vm.mem_read(LOCALE_BSS,PAGE)==bss_page and vm.mem_read(LOCALE_DATA,PAGE)==expected_locale
    return {"entry":hex(entry),"date":date,"fields":fields if layout else None,
            "score":score if layout else None,"output_size":result_size,
            "record_sha256":sha256(page[4:4+result_size]).hexdigest(),"return":ret,"lr":hex(cc),
            "max_stack_access":SP-stack_floor,
            "locale_bss_sha256":sha256(locale).hexdigest()}


def main():
    if not __debug__:
        raise RuntimeError("Run without -O so replay assertions remain enabled")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==DIGEST
    assert unpack_from("<I",image,MASK_SLOT-BASE)[0]==MASK_BASE
    assert sha256(image[0x63f700c0-BASE:0x63f700c0-BASE+30]).hexdigest()=="9ef7b4338270120a834abc6440f5844a6829eae1bfa3ce66beef12ad66b5ae56"
    rows = [execute(image,date,None,(),0) for date in DATES]
    for layout in LAYOUTS:
        for i,date in enumerate(DATES):
            for fields,score in (((17+i,0x90fe-i),0xf13458a0+i),((0xfe00+i,0x1234+i),i)):
                rows.append(execute(image,date,layout,fields,score))
    print(json.dumps({"image_sha256":DIGEST,"report_masks":MASK_WORDS,"cases":rows},indent=2))


if __name__=="__main__":
    main()
```

### membership.py

```python
"""Verify stock EXIF helper and layout attribution against the corrected index."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
DATE = 0x63b08ce4
FORMATTER = 0x63ab9ecc
# layout entry, indexed size, date call, date offset, outer call, outer entry
LAYOUTS = (
    (0x63b08d10, 324, 0x63b08d72, 0x0c, 0x63b092a8, 0x63b09280),
    (0x63b08e54, 316, 0x63b08eb6, 0x0e, 0x63b09238, 0x63b09210),
    (0x63b08f90, 316, 0x63b08ff2, 0x0c, 0x63b09388, 0x63b09360),
    (0x63b090cc, 324, 0x63b0912e, 0x0c, 0x63b09318, 0x63b092f0),
)


def verify(image, index, ledgers):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def decode(lo, hi):
        return [(i.mnemonic, i.op_str) for i in cs.disasm(image[lo-BASE:hi-BASE],lo)]

    assert decode(0x63b08d00, 0x63b08d0c) == [
        ("ldr", "r2, [pc, #8]"), ("add", "r2, pc"), ("bl", f"#{FORMATTER:#x}"),
        ("add", "sp, #0x18"), ("pop", "{r4, pc}")]
    fmt = (0x63b08d06 + unpack_from("<I", image, 0x63b08d0c-BASE)[0]) & 0xffffffff
    assert fmt == 0x63f700c0
    assert sha256(image[fmt-BASE:fmt-BASE+30]).hexdigest()=="9ef7b4338270120a834abc6440f5844a6829eae1bfa3ce66beef12ad66b5ae56"

    expected_rows = {DATE: 44, **{entry:size for entry,size,*_ in LAYOUTS}}
    inbound = {DATE: {(call,entry,"bl") for entry,_,call,*_ in LAYOUTS}}
    result = []
    for entry,size,call,offset,outer_call,outer in LAYOUTS:
        inbound[entry] = {(outer_call,outer,"bl")}
        assert decode(entry+6,entry+8) == [("ldr","r4, [r0, #4]")]
        assert decode(entry+14,entry+16) == [("mov","r6, r0")]
        assert decode(call-8,call+4) == [
            ("movs","r2, #0x14"), ("adds","r0, r4, #6"),
            ("add.w",f"r1, r6, #{offset:#x}"), ("bl",f"#{DATE:#x}")]
        assert decode(outer_call,outer_call+4) == [("bl",f"#{entry:#x}")]
        result.append({"entry":hex(entry),"indexed_bytes":size,"prior":"E1856 LOCATED",
                       "caller":hex(outer),"caller_bl":hex(outer_call),"date_bl":hex(call),
                       "date_source_offset":hex(offset),"date_output_offset":"0x6","capacity":20})

    with shards._connect(index) as db:
        for addr, size in expected_rows.items():
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (addr,)).fetchall() == [
                (size,"code","prologue")]
            indexed = db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?", (addr,))
            assert set(indexed) == inbound[addr]
        signals = shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA
        owners = shards._propagate(shards._own_domains(signals), signals)
    assert len(signals["functions"]) == 58144
    assert all(owners.get(addr,"9R") == "9R" for addr in expected_rows)
    pattern = re.compile(rf"(?<![\w])(?:{DATE:#x}|{DATE})(?![\w])", re.I)
    for ledger in ledgers:
        assert not pattern.search(ledger.read_text()), f"possible prior date entry in {ledger}"
    return {"image_sha256":SHA,"denominator":58144,
            "date":{"entry":hex(DATE),"indexed_bytes":44,"shard":"9R","format":hex(fmt)},
            "prior_layout_owners":result,"overlap_inputs_checked":len(ledgers)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path)
    parser.add_argument("paths", nargs="+", type=Path, metavar="PATH")
    args = parser.parse_args()
    if args.image is None and len(args.paths)<2:
        parser.error("pass IMAGE DB [prior ledgers ...] or --image IMAGE DB [prior ledgers ...]")
    image_path, *inputs = [args.image,*args.paths] if args.image else args.paths
    index, *ledgers = inputs
    print(json.dumps(verify(image_path.read_bytes(), index, ledgers),indent=2))
```
