# E2451 — Exact EXIF wrappers reach populated geometry dispatch

All four stock ILCE-6400 v2.00 EXIF wrappers build their complete 94-byte prefix and enter the populated trailer writer. The replay observes the writer's initial clear and count, then stops before the first face item's vptr read. The concrete item type and its vtable remain unresolved. The populated destination bytes in the receipts are intermediate states.

| Wrapper | Prefix | Prefix flag ORR | Trailer call | Trailer | Replay stop | Original virtual call |
| --- | --- | --- | --- | --- | --- | --- |
| `0x63b09210` | `0x63b08e54` | `0x63b08ee6` | `0x63b0924a` | `0x63d9ef0a` | `0x63d9efb4` | `0x63d9efb8` |
| `0x63b09280` | `0x63b08d10` | `0x63b08da2` | `0x63b092ba` | `0x63d9ef0a` | `0x63d9efb4` | `0x63d9efb8` |
| `0x63b092f0` | `0x63b090cc` | `0x63b0915e` | `0x63b0932a` | `0x63d9f3e8` | `0x63d9f490` | `0x63d9f494` |
| `0x63b09360` | `0x63b08f90` | `0x63b09022` | `0x63b0939a` | `0x63d9f3e8` | `0x63d9f490` | `0x63d9f494` |

## Native observations

Each extraction produced 64 bounded populated runs and 16 native zero-face controls. Each wrapper contributed 16 populated stops and four controls. Populated runs cross one and two type-two entries, two nonoverlapping physical node layouts, and four positive source and target dimension pairs. Both rectangles in each prepared payload are positive and in frame. The private payloads supply the E2273 coordinate fields, group, marker, score and angle. The working state uses disjoint read-only inputs, an original locale formatter workspace and the E1868 report masks.

The wrapper passes the original record to its corresponding prefix and enters the writer with the context in r0, destination in r1, dimension halfwords in r2 and r3, and a fifth argument pointing into its input record. The original calendar path and prefix's masked reporter execute. All 94 bytes match the E1868 oracle before the trailer runs. The writer emits 79 stores covering exactly 296 zero trailer bytes and the little-endian count at +0x30, preserving the rest of the prefix and all destination canaries.

Every prefix ORs 0xd2 into the flags at destination +0x20, setting bit 1. When the writer recognizes a non-sentinel cursor, that flag takes the geometry branch before the later type-byte tests. At the replay stop, r0 contains the first payload pointer, loaded from its current list node at +8. The next stock instructions load the item's vptr, load slot +0x18, and issue BLX. The replay stops before the vptr load. This is a declared observation boundary rather than an observed firmware stall.

E2271 and E2273 use direct writer fixtures with bit 1 clear. E2449 verifies populated coordinates, scores and other fields under the same flag constraint, and identifies the original four-halfword copy at `0x63b05890` that consumes the virtual result. Exact populated wrapper returns remain open pending the concrete vtable and geometry producer.

All zero-face controls return through the original wrapper epilogue with r0 equal to 390, callee-saved registers and SP preserved, and final masked reporting. The verifier checks all 390 destination bytes in these controls.

## Grade

This evidence adds zero credits. Each of the four 112-byte S9R wrappers retains its existing DECOMPILED grade.

## Reproduction

Save the accompanying verifier as `replay2451.py` in a temporary directory designated by `PACKET`. Use assertion-enabled Python and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to two independently extracted ILCE-6400 v2.00 stock ORIL files. Each is 16,674,456 bytes, loaded at `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The verifier checks the original flag and dispatch instructions, bounds code and data access, and limits each case to 20,000 instructions. It records destination bytes, call arguments, ordered trailer writes and instruction trace digests.

```sh
python -B "$PACKET/replay2451.py" "$IMAGE_A" > "$PACKET/receipt-2451-a.json"
python -B "$PACKET/replay2451.py" "$IMAGE_B" > "$PACKET/receipt-2451-b.json"
cmp "$PACKET/receipt-2451-a.json" "$PACKET/receipt-2451-b.json"
shasum -a 256 "$PACKET/receipt-2451-a.json"
```

The two byte-identical receipts have SHA-256 `a5ae9c8998d689cbc0a4892f7c9ea811972ea8bda38576c9e4230d957fe28cbb`.

## replay2451.py

```python
"""Replay the four stock EXIF wrappers through their verified boundaries.

The empty control, prefix oracle, and formatter fences derive from E1868.
"""
from collections import Counter
from hashlib import sha256
from itertools import product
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

NODES, ITEMS = 0x10006000, 0x10007000
DISPATCH = {0x63d9ef0a: (0x63d9ef96, 0x63d9efb4, 0x63d9efb8),
            0x63d9f3e8: (0x63d9f472, 0x63d9f490, 0x63d9f494)}
BOXES = {
    0x63d9ef0a: ((0x24,0x26,0x2a,0x2c), (0x34,0x36,0x3a,0x3c), (0x38,0x3e), 0x4d),
    0x63d9f3e8: ((0x22,0x24,0x28,0x2a), (0x32,0x34,0x38,0x3a), (0x36,0x3c), 0x4b),
}
TRAILER_CODE += ((0x63d9ef80,0x63d9efb6),(0x63d9f45c,0x63d9f492),
                 (0x63d9cd8e,0x63d9cd9c),(0x63d9eef0,0x63d9eefe),
                 (0x63d9cd74,0x63d9cd7a),(0x63d9f3ba,0x63d9f3dc))
# The payload is a valid sampled type-two record through its known layout.
# Its vptr remains opaque, because neither producer nor vtable is established.
# Stop at the first load from the item, before attempting vtable lookup.


def execute(image, date, layout, outer, fields, score, shape, count, reverse):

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
    vm.mem_write(CTX+0x10,pack("<2H",*shape))
    head = CTX+list_offset
    nodes = [NODES+i for i in ((0x200,0x80) if reverse else (0x80,0x200))[:count]]
    records = []
    if count:
        for page in (NODES,ITEMS):
            vm.mem_map(page,PAGE,u.UC_PROT_READ)
        vm.mem_write(head,pack("<3I",nodes[0],nodes[-1],count))
        for i,node in enumerate(nodes):
            item = ITEMS+i*0x80
            vm.mem_write(node,pack("<3I",nodes[i+1] if i+1<count else head,
                                   nodes[i-1] if i else head,item))
            raw = bytearray(0x50)
            a,b,extent,kind = BOXES[writer]
            raw[kind] = 2
            raw[4] = i+1
            raw[kind-1] = i+1
            pack_into("<h",raw,kind-13,300+33*i)
            pack_into("<h",raw,kind-3,12)
            rects = []
            for j,offsets in enumerate((a,b)):
                x,y = shape[0]//3+7*i+5*j,shape[1]//3+7*i+5*j
                w,h = 17+i+j,23+i+j
                coords = (x,y,x+w,y+h)
                assert 0<x<x+w<=shape[0] and 0<y<y+h<=shape[1]
                for offset,value in zip(offsets,coords,strict=True):
                    pack_into("<H",raw,offset,value)
                rects.append(coords)
            pack_into("<H",raw,extent[0],w)
            pack_into("<H",raw,extent[1],h)
            vm.mem_write(item,bytes(raw))
            records.append(dict(address=hex(item),rects=rects,raw=raw.hex()))
    else:
        vm.mem_write(head,pack("<I4xI",0x6ecb1910,0))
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
    prefix_expected = bytes(expected)
    pack_into("<H",expected,0x30,count)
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
    allowed_reads = (*image_reads,*source_reads,*output_reads,
                     *((node+8,node+12) for node in nodes))
    dispatch_gate,stop_pc,call_pc = DISPATCH[writer]
    result = {}
    prefix_bytes = None
    trailer_writes = []
    call_stack = {}
    in_trailer = False
    allowed_writes = ((DEST+4,DEST+4+result_size),(LOCALE_BSS+0x2c0,LOCALE_BSS+0x2f6),
                      (LOCALE_DATA+0x6d4,LOCALE_DATA+0x6dc))
    stack_floor = SP
    def code(cpu,pc,n,_):
        nonlocal in_trailer,prefix_bytes
        assert any(lo<=pc<pc+n<=hi for lo,hi in code_ranges),hex(pc)
        if pc == writer:
            prefix_bytes = bytes(cpu.mem_read(DEST+4,94))
            assert prefix_bytes == prefix_expected
        if pc == stop_pc:
            assert count
            pointer = cpu.reg_read(REGS[0])
            assert pointer == ITEMS
            result.update(stop_pc=hex(pc),virtual_call_pc=hex(call_pc),
                          payload_pointer_slot=hex(nodes[0]+8),
                          first_payload=hex(pointer),
                          stop_reason="Concrete face-item vtable and slot +0x18 lack provenance")
            cpu.emu_stop()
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
    if count:
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop_pc
        assert result["first_payload"]==hex(ITEMS)
        assert Counter(pc for pc,_ in pcs)[dispatch_gate] == 1
        assert pcs[-1][0] == stop_pc
        assert [oc[0] for oc in calls] == [prefix,CAL,0x63dac866,0x63b1bdc4,writer]
    else:
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    page = vm.mem_read(DEST,PAGE)
    assert page==b"\xa5"*4+expected+b"\xa5"*(PAGE-4-result_size)
    prefix_obs,cal,logger,mask,trailer,*tail = calls
    assert prefix_obs[0]==prefix and prefix_obs[1][0]==SOURCE and prefix_obs[2]==prefix_call+5
    assert cal[0]==CAL and cal[1][:3]==(DEST+10,SOURCE+date_offset,20) and cal[2]==calendar_call+5
    assert logger[:3]==(0x63dac866,(1,11,line,0x63f70074),log_call+5)
    assert mask[0]==0x63b1bdc4 and mask[1][0]==1 and mask[2]==0x63dac873
    assert call_stack[logger[2]]==(0x63f700de,score)
    assert trailer[:3]==(writer,(CTX,DEST+4,*fields),trailer_call+5)
    assert call_stack[trailer[2]][0]==SOURCE+extra_offset
    if not count:
        assert pcs[-1][0]==return_pc
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and tuple(vm.reg_read(r) for r in REGS[4:12])==saved
        assert vm.reg_read(arm.UC_ARM_REG_R0)==ret
        resume,complete,final_mask,epilogue = tail
        assert resume[0]==trailer_call+4 and resume[1][0]==0x6ecb1910
        assert complete[:3]==(0x63dac866,(1,11,0x38b,0x63f70074),outer_log+5)
        assert call_stack[complete[2]]==(0x63f70101,DEST+4)
        assert final_mask[0]==0x63b1bdc4 and final_mask[1][0]==1
        assert vm.reg_read(arm.UC_ARM_REG_LR)==0x63dac873
        result.update(return_pc=hex(RET),return_r0=ret,return_sp=hex(SP))
    written_bytes = [byte for off,n,value in trailer_writes for byte in range(off,off+n)]
    assert sorted(written_bytes)==[0x30,0x31]+list(range(94,390))
    assert len(trailer_writes)==79
    expected_writes = bytearray(b"\xa5"*390)
    for off,n,value in trailer_writes:
        expected_writes[off:off+n]=value.to_bytes(n,"little")
    assert expected_writes[0x30:0x32] == pack("<H",count)
    assert expected_writes[94:]==bytes(296)
    assert SP-stack_floor==1852
    locale = pack("<10I",0x63e39d78,*([0x63e387b4]*9))+b"\xff"*14
    bss_page = bytes(0x2c0)+locale+bytes(PAGE-0x2f6)
    expected_locale = orig(LOCALE_DATA,0x6d4)+bytes(8)+orig(LOCALE_DATA+0x6dc,PAGE-0x6dc)
    assert vm.mem_read(LOCALE_BSS,PAGE)==bss_page and vm.mem_read(LOCALE_DATA,PAGE)==expected_locale
    return dict(result,entry=hex(entry),prefix=hex(prefix),trailer=hex(writer),
                date=date,source_dimensions=shape,target_dimensions=fields,
                score=score,count=count,node_order=list(map(hex,nodes)),records=records,
                prefix_before_trailer=prefix_bytes.hex(),destination=expected.hex(),
                native_calls=calls,trailer_writes=trailer_writes,stack_floor=hex(stack_floor),
                instruction_count=len(pcs),
                instruction_sha256=sha256(b"".join(pack("<IB",*op) for op in pcs)).hexdigest())


def main():
    if not __debug__:
        raise RuntimeError("Run without -O so replay assertions remain enabled")
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python replay2451.py IMAGE")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==DIGEST
    assert unpack_from("<I",image,MASK_SLOT-BASE)[0]==MASK_BASE
    assert sha256(image[0x63f700c0-BASE:0x63f700c0-BASE+30]).hexdigest()=="9ef7b4338270120a834abc6440f5844a6829eae1bfa3ce66beef12ad66b5ae56"
    for prefix,*_ in LAYOUTS:
        start = prefix+0x92-BASE
        assert image[start:start+8].hex()=="43f0d20384f82030"  # ORR #0xd2, STRB output+0x20
    for gate,stop,call in DISPATCH.values():
        assert image[gate-BASE:gate-BASE+12].hex()=="94f8203003f00203dbb2002b"
        assert image[stop-BASE:call+2-BASE].hex()=="03689b699847"  # load vptr, slot, BLX
    rows = []
    geom = (((320,240),(320,240)),((641,481),(480,360)),
            ((4096,2160),(640,480)),((1023,769),(320,240)))
    for layout,outer in zip(LAYOUTS,OUTERS,strict=True):
        for i,(shape,fields) in enumerate(geom):
            for count,reverse in ((0,False),*product((1,2),(False,True))):
                rows.append(execute(image,DATES[i],layout,outer,fields,0xf13458a0+i,
                                    shape,count,reverse))
    print(json.dumps({"image_sha256":DIGEST,"report_masks":MASK_WORDS,"cases":rows},indent=2))


if __name__=="__main__":
    main()
```
