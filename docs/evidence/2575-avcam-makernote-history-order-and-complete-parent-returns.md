# E2575 — MakerNote history ordering and both initialized parent returns

Stock MakerNote parents at fixed keys 0x63b093d0 (228 bytes) and 0x63b094b4 (260 bytes) each return to their original caller on valid non-null records. On each independently extracted ILCE-6400 v2.00 image, 832 traced returns and 832 hook-free returns match all 552 bytes of their separate destinations. The traced profile checks 485,888 destination stores, their bounds, original selection and publication arguments, SP, and r4–r11. The restored hook-free profile compares the same destination, input record, subject, guarded pages, and neighboring output canaries. Maximum traced execution was 3,441 instructions.

## Native setup and first remaining boundary

The feature query at 0x63763aa0 uses the packaged object at 0x641dcff0. The object starts zero in the updater image. The stock constructor at 0x63763a38 completes and installs the outer table pointer 0x644fa3f0 and first embedded pointer 0x644fa420. The traced parents both call the genuine query with index zero. Dispatch reaches 0x63cd172a with the packaged object in r0. The first embedded implementation 0x63cd178c returns 1, causing the original feature-on field publisher to run. The test does not supply a replacement feature return.

The publisher getter 0x63b06cdc starts from its packaged zero guard and calls the genuine constructor 0x63b06c94 on singleton 0x643b7398. Its own store sets guard 0x643b73dc to 1. This setup replay stops at the first instruction of cleanup registration 0x63ab27c4 with the native object argument and guard checked. No cleanup registration code is executed. The regular caller replay starts in a separate frame with those initialized object pages and naturally uses the getter's guard-set path. These are explicit local preconditions for the verified metadata path. Construction of other runtime photographic data, cold-start registration ownership, null destination diagnostics, and out-of-domain history counts remain open.

## Ordinary numerical publication

- The caller windows start at 0x63daa69c and 0x63daa638 and execute BL at 0x63daa6b0 and 0x63daa644. The parents feed their own record-resident field blocks at +0x34 and +0x28 to the numeric publisher at 0x63d9d9be. It copies scalar bytes and packed flags into destination +0x13c through +0x172, preserving the unselected flag bits. [E2454](2454-avcam-contiguous-makernote-record-assembly.md)'s independent prefix oracle covers the preceding output and [E2178](2178-avcam-complete-fc-makernote-field-serialization.md) supplies the mature short/long table serializer model.
- The initialized parents share the tail at 0x63b00868, which projects the selected 0x244-byte history bank into output fields. The selector byte is 0x64499b65. The neighboring 0x64499b66 is the stock getter's object address. The verifier crosses both banks and all 16 combinations of the two independent 0–3 counts in each bank.
- Each short history entry is 28 bytes. The independent model orders by the unsigned key at +4, including values above the signed limit. The five source modes 0–4 scale the first four halfwords by 1, 2, 4, 8, or 16 for target mode zero. The low halfwords, plus a fifth unchanged halfword, form each 10-byte output at +0x1b6.
- Each long history entry is 84 bytes. It sorts by the unsigned word at +0 and packs ten halfwords starting at output +0x1d4. The oracle truncates fractional floats, scales one field by 1000 and follows the original unsigned/signed assignments. It checks signed negative and wrapped low-halfword outcomes. The final leaf at 0x63b002d4 writes the bank's two unsigned float conversions and four bytes at +0x210 through +0x217. Both original callers receive 0x244 in r0.
- The native bank layout independently fixes both capacities at three. The short slots occupy +0x94 through +0xe7 before their count byte at +0xe8. The long slots occupy +0xec through +0x1e7 before their count byte at +0x1e8. The long publisher constructs three separate 84-byte local records.
- Both arrays use distinct per-position payloads even when their keys match. For every count pair and bank, each family independently sees all thirteen weak key orderings, with rotated short/long combinations that include cross-source ties. The oracle predicts the exact payload byte order. Two equal keys preserve order. Three equal keys emit input positions 2, 0, 1 using zero-based indices. Mixed three-record ties follow the first-pivot partition. Short and long entries use separate output ranges and a shared key creates no interaction between the two arrays.

The fixed index keys `0x63b093d0` and `0x63b094b4` match the two E2454 manual DECOMPILED bookings in both upstream `3f861ca7` and topic `1bc4978c`. The automatic ledgers supply no duplicate owner. Each now reaches its own original caller with the full native 552-byte destination and the expected residual return word 0x244. Both advance to SPEC_READY for initialized non-null photographic records, the specified typed field domain, and zero through three records of each history type. The 832 observed returns and 832 hook-free controls per extraction include 416 observed returns for each parent. The observer checks store bounds and the independent model checks final bytes. The sampling procedure that provides these records and process cleanup registration remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in makernote_history; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `makernote_history.py` | `25b659de88e0c7a28d0f97d2db463f57cf5afc2e52657c8329f109122832c7ee` |

## makernote_history.py

```python
"""Reproduce the two stock MakerNote parents through their numerical table copies."""
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
from index_identity import verify_index, INDEX_SHA256
import struct
import sys
import unicorn as u
FEATURE_OBJECT, PUBLISHER_OBJECT, GUARD, ACTIVE_BANK, BANK_BASE = 0x641dcff0, 0x643b7398, 0x643b73dc, 0x64499b65, 0x643b66f4
from unicorn import arm_const as arm
from numeric import oracle, SHORT, LONG, TABLE, TABLE_BYTES, SHA, BASE

FORM = (
    (0x63daa69c, 0x63daa6b0, 0x63b093d0, 0x30, 0x224),
    (0x63daa638, 0x63daa644, 0x63b094b4, 0x24, 0xb0),
)
DATA, SUBJECT, OUTPUT, OTHER, STACK = range(0x21100000, 0x21105000, 4096)
SP = STACK + 0x800
REG = [getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]
CLEAR, MASK, REPORT = 0x63ab877c, 0x63b1bdc4, 0x63dac866
STOP = 0x63763aa0
GETTERS = (0x63b408ec, 0x63b40984, 0x63b409d4)
BANK = 0x643d1c90
SPANS = ((CLEAR,0x63ab8858), (MASK,0x63b1bde8), (REPORT,0x63dac88e),
         (0x63d9fa2e,0x63d9fb64), (0x63d9f882,0x63d9fa2e),
         (0x63d9fb64,0x63d9fc7c), (0x63d9fc7c,0x63d9fdf8),
         (SHORT,0x63da0208), (0x63b1ace4,0x63b1acf2),
         (0x63da0208,0x63da023c), (0x63d9cd64,0x63d9cd68), (0x63d9f3a6,0x63d9f3aa),
         (GETTERS[0],0x63b40904), (GETTERS[1],0x63b409a0), (GETTERS[2],0x63b409f0))


def packed(block):
    output = bytearray(0x228)
    output[0] = 0x17
    output[1:13] = block[:12]
    output[13] = (block[12]&1)|((block[13]&1)<<1)|((block[14]&3)<<2)
    output[14] = sum((block[15+i]&1)<<i for i in range(8))
    output[15] = sum((block[23+i]&1)<<i for i in range(5))
    output[16:22] = block[28:34]
    output[22] = block[36]
    output[23] = ((block[37]&1)<<4)|(block[38]&1)|((block[42]&1)<<1)|((block[43]&3)<<2)
    output[24:26] = block[40:42]
    output[0xcd:0xd2] = bytes(block[i] for i in (0x2e,0x30,0x31,0x32,0x33))
    output[0xbe:0xcc] = bytes(block[i] for i in
                               (0x34,0x35,0x36,0x37,0x38,0x3a,0x3b,0x3c,0x3e,0x3f,0x40,0x42,0x43,0x44))
    return output


KEY_LEVELS = (1, 0x80000000, 0xfffffffe)
# The thirteen weak orderings of three records, with a representative for each.
KEY_PATTERNS = (
    (0,0,0), (0,0,1), (0,1,0), (1,0,0), (1,1,0), (1,0,1), (0,1,1),
    (0,1,2), (0,2,1), (1,0,2), (1,2,0), (2,0,1), (2,1,0),
)


def ordered_payloads(rows):
    """Model the first-pivot order within the two native three-record arrays."""
    rows=list(rows)
    if len(rows)<2:
        return [payload for _,payload in rows]
    pivot=rows[0][0]
    left,right=0,len(rows)
    while left<right:
        left+=1
        while left<right and left<len(rows) and rows[left][0]<pivot:
            left+=1
        while left<right:
            right-=1
            if rows[right][0]<=pivot:
                break
        if left<right:
            rows[left],rows[right]=rows[right],rows[left]
    pivot_slot=left-1
    rows[0],rows[pivot_slot]=rows[pivot_slot],rows[0]
    for lo,hi in ((0,pivot_slot),(right,len(rows))):
        if hi-lo==2 and rows[lo][0]>=rows[lo+1][0]:
            rows[lo],rows[lo+1]=rows[lo+1],rows[lo]
    return [payload for _,payload in rows]


def history(bank, short_count, long_count, phase, short_keys, long_keys):
    bank[0xe8], bank[0x1e8] = short_count, long_count
    short, long = [], []
    for i,(short_key,long_key) in enumerate(zip(short_keys,long_keys)):
        record=0x94 + i*0x1c
        mode=(phase+i)%5
        factor=1<<mode
        values=tuple((phase*1237 + i*317 + j*199)&65535 for j in range(5))
        struct.pack_into('<II5H',bank,record,mode,short_key,*values)
        if i<short_count:
            short.append((short_key,(*(value*factor&65535 for value in values[:4]),values[4])))
        record=0xec + i*0x54
        struct.pack_into('<I',bank,record,long_key)
        offsets=(0x28,0x2c,0x34,0x38,0x40,0x44,4,0x48,0x50,0x4c)
        values=tuple(phase*424 + i*97 + j*23 + 0.75 for j in range(6))
        values+=((phase+i*3+1)/8,-phase-i-0.75,phase+i+0.25,-32768-i-0.5)
        for offset,value in zip(offsets,values): struct.pack_into('<f',bank,record+offset,value)
        if i<long_count:
            long.append((long_key,(*values[:6],values[6]*1000,*values[7:])))
    return ordered_payloads(short),ordered_payloads(long)


def pack_published(previous, fields, bank, float_values, short, long):
    result = bytearray(previous)
    result[0x13c] = (result[0x13c] & 0xe0) | (fields[0x46] & 31)
    result[0x13d:0x13f] = fields[0x48:0x4a]
    result[0x13f] = (result[0x13f] & 0x70) | (fields[0x4a] & 0x8f)
    result[0x140:0x163] = fields[0x4c:0x6f]
    result[0x163:0x173] = fields[0x70:0x79] + fields[0x7a:0x7d] + fields[0x7e:0x82]
    result[0x183] = bank[0x18]
    result[0x184] = sum((bank[offset] & mask) << shift for offset,mask,shift in
                        ((0x64,1,0),(0x65,1,1),(0x68,3,2),(0x7c,15,4)))
    result[0x185] = (result[0x185] & ~7) | (bank[0x78]&3) | ((bank[0x6c]&1)<<2)
    result[0x186:0x1b6] = (bank[0x44:0x54] + bank[0x38:0x3c] + bank[0x54:0x64]
                           + bank[0x40:0x44] + bank[0x70:0x78])
    for i,values in enumerate(short):
        struct.pack_into("<5H",result,0x1b6+i*10,*values)
    for i,values in enumerate(long):
        struct.pack_into("<10H",result,0x1d4+i*20,*(int(value)&0xffff for value in values))
    struct.pack_into("<HH",result,0x210,*(max(0,int(value))&0xffff for value in float_values))
    result[0x214:0x218] = bank[0x210:0x214]
    return result


def verify(image, index):
    if not __debug__:
        raise RuntimeError('Run with Python assertions enabled')
    raw = image.read_bytes()
    assert u.__version__=='2.1.4' and len(raw)==16674456 and hashlib.sha256(raw).hexdigest()==SHA
    index_digest = verify_index(index)
    with sqlite3.connect(index.resolve().as_uri()+'?mode=ro',uri=True) as db:
        for (_,site,parent,_,_),size in zip(FORM,(228,260)):
            assert db.execute('select size,region,origins from function where va=?',(parent,)).fetchone()==(size,'code','prologue')
            assert db.execute('select site_va from call_edge where callee_va=?',(parent,)).fetchall()==[(site,)]
    def word(address):
        return struct.unpack_from('<I',raw,address-BASE)[0]
    table = raw[TABLE-BASE:TABLE-BASE+TABLE_BYTES]
    mask_slot = (0x63b1bdce+word(0x63b1bde8)+word(0x63b1bdec)) & 0xffffffff
    mask_base = word(mask_slot)
    assert (mask_slot,mask_base)==(0x645a5c6c,0x643b64d8)
    assert (word(mask_base+0xe0),word(mask_base+0xe4))==(0,0)
    assert word(0x645a8f0c)==0x643d2b44 and word(0x643d2b44)==0
    assert raw[BANK-BASE:BANK-BASE+0x450]==bytes(0x450)
    reports=[]
    for form,phase,tie_case in product(FORM,range(32),range(len(KEY_PATTERNS))):
        caller, site, parent, pointer, offset = form
        record = bytearray(0x100)
        fields = bytearray((phase*13 + i*(phase+29))%256 for i in range(0x82))
        fields[0x00:0x46] = bytes((phase+i*(phase+1))%32 for i in range(0x46))
        record[pointer+4:pointer+4+len(fields)] = fields
        # The two layouts put their output reference and logical fields at different offsets.
        struct.pack_into('<I',record,pointer,OUTPUT)
        subject=bytearray(0x450)
        value=(0x2300+phase*157)*65536+0x1234+phase*251
        struct.pack_into('<I',subject,offset,value)
        supplied=bytes((2+phase,127-phase)) if pointer==0x30 else bytes(2)
        vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        vm.mem_map(BASE,(len(raw)+4095)&~4095,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(BASE,raw)
        vm.mem_map(DATA,0x5000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_protect(0x641dc000,0x1000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_protect(0x643b7000,0x1000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.reg_write(arm.UC_ARM_REG_C1_C0_2,0xf00000)
        vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
        vm.mem_protect(0x641dd000,0x1000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        assert not any(vm.mem_read(FEATURE_OBJECT,0x28))
        assert not any(vm.mem_read(GUARD,4))
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(REG[0],FEATURE_OBJECT)
        vm.reg_write(arm.UC_ARM_REG_LR,0x21104601)
        vm.emu_start(0x63763a39,0x21104600,count=2000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==0x21104600
        assert bytes(vm.mem_read(FEATURE_OBJECT,8))==struct.pack('<II',0x644fa3f0,0x644fa420)
        vm.emu_start(0x63b06cdd,0x63ab27c4,count=2000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==0x63ab27c4
        assert vm.reg_read(REG[0])==PUBLISHER_OBJECT,hex(vm.reg_read(REG[0]))
        assert bytes(vm.mem_read(GUARD,4))==struct.pack('<I',1)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)

        vm.mem_write(DATA,bytes(record))
        vm.mem_write(SUBJECT,bytes(subject))
        vm.mem_write(OUTPUT,b'\xa7'*0x228+b'guard')
        vm.mem_write(OTHER,b'\x96'*0x228)
        vm.mem_write(SP+12,supplied)
        bank = bytearray(0x244)
        bank[:0x80] = bytes((phase*61+i*29)&255 for i in range(0x80))
        floats = ((-1 if phase%3==0 else 1)*(phase+0.75), phase*4273 + 211.5)
        struct.pack_into("<ff",bank,0x1f0,*floats)
        bank[0x210:0x214] = bytes((phase,0xff-phase,0xc3,0x31))
        bank_index = phase % 2
        short_count, long_count = (phase//2)%4, (phase//8)%4
        short_keys = tuple(KEY_LEVELS[i] for i in KEY_PATTERNS[tie_case])
        long_pattern = (tie_case+phase//2)%len(KEY_PATTERNS)
        long_keys = tuple(KEY_LEVELS[i] for i in KEY_PATTERNS[long_pattern])
        short_history, long_history = history(bank,short_count,long_count,phase,short_keys,long_keys)
        bank_address = BANK_BASE + bank_index * len(bank)
        vm.mem_protect(ACTIVE_BANK & ~0xfff,0x1000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_protect(BANK_BASE & ~0xfff,0x1000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_write(ACTIVE_BANK,bytes((bank_index,)))
        vm.mem_write(bank_address,bytes(bank))
        guarded_pages = (0x641dc000,0x641dd000,0x643b6000,0x643b7000,0x64499000)
        global_before = [bytes(vm.mem_read(page,0x1000)) for page in guarded_pages]
        for i,reg in enumerate(REG):
            vm.reg_write(reg,0x31410000+i)
        vm.reg_write(REG[4],DATA)
        vm.reg_write(REG[5],SUBJECT if pointer==0x30 else 0)
        vm.reg_write(REG[6],SUBJECT)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        initial_cpu = vm.context_save()
        initial_private = bytes(vm.mem_read(DATA, 0x5000))
        fields[0x2c:0x2e] = supplied
        expect=packed(fields)
        expect[0x7e:0x82]=supplied+struct.pack('<H',value&65535)
        expect,_,_=oracle(SHORT,table,expect)
        expect,_,_=oracle(LONG,table,expect)
        expect=pack_published(expect,fields,bank,floats,short_history,long_history)
        record[pointer+0x30:pointer+0x32]=supplied
        pcs=[]
        entries={}
        writes=[]
        def instruction(cpu,pc,width,_):
            pcs.append(pc)
            if pc in (STOP, 0x63cd172a, 0x63cd178c, parent+0xb6, 0x63d9d9be,
                      0x63b00868,0x63b002d4):
                entries[pc]=[cpu.reg_read(reg) for reg in REG[:3]]
        def store(cpu,kind,addr,size,value,_):
            assert (SP-0x600<=addr<addr+size<=SP or OUTPUT<=addr<addr+size<=OUTPUT+0x228 or
                    (size==1 and addr in (DATA+pointer+0x30,DATA+pointer+0x31))), (hex(cpu.reg_read(arm.UC_ARM_REG_PC)),hex(addr),size)
            if OUTPUT<=addr<OUTPUT+0x228: writes.append([addr-OUTPUT,size,value])
        hooks=[vm.hook_add(u.UC_HOOK_CODE,instruction),vm.hook_add(u.UC_HOOK_MEM_WRITE,store)]
        upper_registers=[vm.reg_read(reg) for reg in REG[4:12]]
        for traced in (True,False):
            vm.emu_start(caller|1,site+4,count=12000)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==site+4
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
            assert vm.reg_read(REG[0])==0x244
            assert [vm.reg_read(reg) for reg in REG[4:12]]==upper_registers
            actual=bytes(vm.mem_read(OUTPUT,0x228))
            assert actual==expect, [(hex(i),a,b) for i,(a,b) in enumerate(zip(actual,expect)) if a!=b]
            assert bytes(vm.mem_read(DATA,len(record)))==record and bytes(vm.mem_read(SUBJECT,len(subject)))==subject
            assert bytes(vm.mem_read(OUTPUT+0x228,5))==b"guard" and bytes(vm.mem_read(OTHER,0x228))==b"\x96"*0x228
            assert [bytes(vm.mem_read(page,0x1000)) for page in guarded_pages]==global_before
            if traced:
                assert entries[STOP][0]==0
                assert entries[0x63cd172a][:2]==[FEATURE_OBJECT,0]
                assert entries[parent+0xb6][0]==1
                assert entries[0x63d9d9be][1:3]==[OUTPUT,DATA+pointer+4]
                assert entries[0x63b00868][:2]==[0x64499b66,OUTPUT]
                assert 0x63cd178c in entries and 0x63b002d4 in entries
                for hook in hooks: vm.hook_del(hook)
                vm.mem_write(DATA, initial_private)
                vm.context_restore(initial_cpu)
        reports.append([hex(parent),phase,bank_index,short_count,long_count,len(pcs),len(writes),hashlib.sha256(actual).hexdigest(),
                        hashlib.sha256(b''.join(struct.pack('<I',pc) for pc in pcs)).hexdigest(),tie_case,long_pattern])
    return {'native_setup_boundary': '0x63ab27c4', 'image_sha256':SHA,'index_logical_sha256':index_digest,
            'by_parent':dict(Counter(row[0] for row in reports)),'final':'original caller continuations','hook_free_controls':len(reports),'max_instructions':max(row[5] for row in reports),'runs':reports}

if __name__=='__main__':
    print(json.dumps(verify(*map(Path,sys.argv[1:])),indent=2))
```

## numeric.py

```python
"""Verify both local MakerNote serializers from their first instruction to return."""


BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
SHORT,LONG,LOOKUP=0x63d9fdf8,0x63d9ff38,0x63b1ace4
TABLE,LITERAL=0x6416ddb8,0x63b1acf8
SIZE=0x184
SHORT_ARRAYS=((0x52,0xd2),(0x53,0xda),(0x36,0x173),(0x37,0x17b))
LONG_ARRAYS=tuple(zip((0x60,0x52,0x62,0x63,0x64,0x65,0x69,0x6a),range(0xe3,0x123,8),strict=True))
LOOKUPS={SHORT:(0x35,*(i for i,_ in SHORT_ARRAYS)),LONG:(*(i for i,_ in LONG_ARRAYS),0x6b,0x6c,0x58,0x59,0x5a)}
TABLE_BYTES=129*8

def oracle(entry,table,initial):
    dest=bytearray(initial)
    writes=[]
    reads=[]
    def read(slot,offset,width=1):
        pos=slot*8+offset
        reads.append((TABLE+pos,width))
        return int.from_bytes(table[pos:pos+width],'little')
    def put(offset,value):
        dest[offset]=value&255
        writes.append((offset,dest[offset]))
    def field(offset,start,width,value):
        mask=((1<<width)-1)<<start
        put(offset,(dest[offset]&~mask)|((value<<start)&mask))
    def four(slot,at):
        for k in range(4):
            value=read(slot,k*2,2)
            put(at+k*2,value)
            put(at+k*2+1,value>>8)
    if entry==SHORT:
        for target_bit,(offset,source_bit) in enumerate(((0,4),(0,0),(1,4),(1,0),(2,4),(2,0),(3,0))):
            field(0xe2,target_bit,1,read(0x35,offset)>>source_bit)
        for slot,at in SHORT_ARRAYS:
            four(slot,at)
    else:
        for slot,at in LONG_ARRAYS:
            four(slot,at)
        for bit,idx in enumerate((0,1,2,7)):
            field(0x123,bit,1,read(0x6b,idx))
        for i in range(4):
            put(0x124+i,read(0x6b,3+i))
        for i in range(5):
            put(0x128+i,read(0x6c,i))
        for bit,i in ((4,5),(5,6)):
            field(0x123,bit,1,read(0x6c,i))
        field(0x12d,0,1,read(0x58,0,4))
        field(0x12d,1,1,read(0x58,2,2))
        field(0x12d,2,3,read(0x58,4,4))
        h=read(0x58,6,2)
        put(0x138,h)
        put(0x139,h>>8)
        four(0x59,0x12e)
        put(0x136,read(0x5a,0,4))
        put(0x137,read(0x5a,2,2))
        h=read(0x5a,4,2)
        put(0x13a,h)
        put(0x13b,h>>8)
    return bytes(dest),writes,reads
```
