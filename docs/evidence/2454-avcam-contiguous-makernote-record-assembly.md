# E2454 — Continuous assembly of two MakerNote records under packaged reset state

Two original photographic caller suffixes execute their own BL instructions and select their distinct MakerNote parents. On the ordinary non-null path, each parent clears its destination and assembles a complete 552-byte buffer. The uninterrupted run reaches the first instruction of a later feature query. Sixteen prepared records per parent match the host field oracle across every destination byte. This supports **LOCATED → DECOMPILED** for each parent.

| Parent and indexed extent | Original BL | Parent inputs and output |
| --- | --- | --- |
| `0x63b093d0`, 228 bytes | `0x63daa6b0` | Read the destination pointer at record +0x30. The caller copies two preparation bytes to its record. The parent emits them at +0x7e and +0x7f and takes the low halfword of a 32-bit load at source +0x224. |
| `0x63b094b4`, 260 bytes | `0x63daa644` | Read the destination pointer at record +0x24. The caller clears the two preparation bytes and the parent emits zeros at +0x7e and +0x7f. The low halfword comes from a 32-bit load at source +0xb0. |

## Packaged inputs and observed output

[E2450](2450-avcam-makernote-parent-field-windows.md) stopped at a data read in the diagnostic mask lookup. The packaged pointer at `0x645a5c6c` resolves to `0x643b64d8`. Both subsequent mask words read from +0xe0 and +0xe4 are zero. The stock code selects its path using those bytes. The packaged readout selector is zero as well. Three native getters supply the beginning of a zero-filled 0x450-byte readout bank and its +0x3a0 and +0x3f4 subrecords. This establishes bank selection and resulting bytes under the packaged reset state. Other bank contents and acquisition of the records on a running camera remain open.

Each fixture supplies a caller frame with separate input and output storage. The original code clears the destination, packs fields from the prepared record, and serializes the two individually verified numerical table groups. The oracle constructs the expected output separately using the documented byte and bit fields and the two E2178 table layouts. The comparison includes padding, a trailing guard, the source record and the caller's two allowed input-record updates. The scalar is little-endian. The uninterrupted test compares final bytes. The ordered per-field traces in E2450 belong to its separate windows.

## Boundary and attribution

Both paths stop at the feature query entry `0x63763aa0` with r0 equal to zero, SP 0x28 below the caller frame and LR at the parent's return site. A second run from the same initial CPU and private memory, with all observation hooks removed, reaches the same boundary and reproduces the destination. Each extraction executes 32 observed runs and 32 hook-free controls. The longest observed run takes 1,053 instructions. The predicate, later conditional publication and either parent return remain unverified.

[E1847](1847-avcam-fc-makernote-byte-packing.md) records both exact parents at LOCATED. Its 20 standalone word-writer returns and 60 caller-window stops are distinct from the serializer returns in [E2178](2178-avcam-complete-fc-makernote-field-serialization.md). The latter already credits the short and long children, which made 673 and 1,697 returns per extraction. The histories at `2ed05404` and `65ef8e79` carry the earlier attribution. E2454 books only the two parent upgrades.

## Reproduction

Save the Python fence as `replay2454.py` and the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in a temporary directory named by `PACKET`. Save the first Python fence from [E2178](2178-avcam-complete-fc-makernote-field-serialization.md) in the same directory as `numeric.py`. That file supplies the two numerical field-layout oracles. Run from the repository root with assertions enabled and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to separate extractions of the stock ILCE-6400 v2.00 ORIL image, each 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/replay2454.py" "$IMAGE_A" "$INDEX" > "$PACKET/2454-a.json"
python -B "$PACKET/replay2454.py" "$IMAGE_B" "$INDEX" > "$PACKET/2454-b.json"
cmp "$PACKET/2454-a.json" "$PACKET/2454-b.json"
shasum -a 256 "$PACKET/2454-a.json"
```

The corrected index has 58,144 candidate rows. Its logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. The verifier checks the schema and every row, normalizing the source path stored in `meta.image_path`. Both output receipts have SHA-256 `74632656bb61b9d5fce23ef8871b3174e635bb220e836add089972691fbc6cbe`.

## replay2454.py

```python
"""Reproduce the two stock MakerNote parents through their numerical table copies."""
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys
import unicorn as u
from unicorn import arm_const as arm
from numeric import oracle, SHORT, LONG, TABLE, TABLE_BYTES, SHA, BASE

from index_identity import verify_index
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
    for form,phase in product(FORM,range(16)):
        caller, site, parent, pointer, offset = form
        record = bytearray(0x100)
        fields = bytearray((phase + i*(phase+1))%32 for i in range(0x48))
        record[pointer+4:pointer+4+len(fields)] = fields
        # The two layouts put their output reference and logical fields at different offsets.
        struct.pack_into('<I',record,pointer,OUTPUT)
        subject=bytearray(0x450)
        value=(0x2300+phase*157)*65536+0x1234+phase*251
        struct.pack_into('<I',subject,offset,value)
        supplied=bytes((2+phase,31-phase)) if pointer==0x30 else bytes(2)
        vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        vm.mem_map(BASE,(len(raw)+4095)&~4095,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(BASE,raw)
        vm.mem_map(DATA,0x5000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_write(DATA,bytes(record))
        vm.mem_write(SUBJECT,bytes(subject))
        vm.mem_write(OUTPUT,b'\xa7'*0x228+b'guard')
        vm.mem_write(OTHER,b'\x96'*0x228)
        vm.mem_write(SP+12,supplied)
        for i,reg in enumerate(REG):
            vm.reg_write(reg,0x31410000+i)
        vm.reg_write(REG[4],DATA)
        vm.reg_write(REG[5],SUBJECT if pointer==0x30 else 0)
        vm.reg_write(REG[6],SUBJECT)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        allowed=SPANS+((caller,site+4),(parent,parent+0xb8))
        literals={parent+0xdc,parent+0xe0,0x63b1bde8,0x63b1bdec,0x63b1acf8,
                  *[a+k for a in (0x63b40904,0x63b409a0,0x63b409f0) for k in (0,4,8)],
                  mask_slot,mask_base+0xe0,mask_base+0xe4,0x645a8f0c,0x643d2b44}
        mask_reads=[]
        args=[]
        pcs=[]
        def instruction(cpu,pc,width,_):
            assert any(lo<=pc<pc+width<=hi for lo,hi in allowed),hex(pc)
            pcs.append(pc)
            if pc in (parent,0x63d9fa2e,0x63d9f882,0x63d9fb64,0x63d9fc7c,0x63d9fd8a,SHORT,LONG):
                args.append([pc,cpu.reg_read(REG[0]),cpu.reg_read(REG[1])])
        def memory(cpu,op,addr,width,val,_):
            if op==u.UC_MEM_WRITE:
                assert (SP-0x200<=addr<addr+width<=SP or OUTPUT<=addr<addr+width<=OUTPUT+0x228 or
                        (width==1 and addr in (DATA+pointer+0x30,DATA+pointer+0x31))), (hex(cpu.reg_read(arm.UC_ARM_REG_PC)),hex(addr),width)
            else:
                assert ((width==4 and addr in literals) or TABLE<=addr<addr+width<=TABLE+TABLE_BYTES or
                        BANK<=addr<addr+width<=BANK+0x450 or DATA<=addr<addr+width<=DATA+0x100 or
                        SUBJECT<=addr<addr+width<=SUBJECT+0x450 or OUTPUT<=addr<addr+width<=OUTPUT+0x228 or
                        SP-0x200<=addr<addr+width<=SP+16), (hex(cpu.reg_read(arm.UC_ARM_REG_PC)),hex(addr),width)
                if addr in (mask_slot,mask_base+0xe0,mask_base+0xe4):
                    mask_reads.append(addr)
        initial_cpu = vm.context_save()
        initial_private = bytes(vm.mem_read(DATA, 0x5000))
        code_hook = vm.hook_add(u.UC_HOOK_CODE,instruction)
        memory_hook = vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
        vm.emu_start(caller|1,STOP,count=3000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(REG[0])==0
        assert vm.reg_read(arm.UC_ARM_REG_LR)==(parent+0xb6)|1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-0x28
        assert mask_reads==[mask_slot,mask_base+0xe0,mask_base+0xe4]
        assert args[:6]==[[parent,SUBJECT,DATA],[0x63d9fa2e,OUTPUT,DATA+pointer+4],
                          [0x63d9f882,OUTPUT,BANK],[0x63d9fb64,OUTPUT,BANK+0x3a0],
                          [0x63d9fc7c,OUTPUT,BANK+0x3f4],[0x63d9fd8a,OUTPUT,DATA+pointer+4]]
        assert [x[:2] for x in args[6:]]==[[SHORT,OUTPUT],[LONG,OUTPUT]]
        fields[0x2c:0x2e] = supplied
        expect=packed(fields)
        expect[0x7e:0x82]=supplied+struct.pack('<H',value&65535)
        expect,_,_=oracle(SHORT,table,expect)
        expect,_,_=oracle(LONG,table,expect)
        actual=bytes(vm.mem_read(OUTPUT,0x228))
        assert actual==expect, [(hex(i),a,b) for i,(a,b) in enumerate(zip(actual,expect)) if a!=b]
        record[pointer+0x30:pointer+0x32]=supplied
        assert bytes(vm.mem_read(DATA,len(record)))==record and bytes(vm.mem_read(SUBJECT,len(subject)))==subject
        assert bytes(vm.mem_read(OUTPUT+0x228,5))==b'guard' and bytes(vm.mem_read(OTHER,0x228))==b'\x96'*0x228
        vm.hook_del(code_hook)
        vm.hook_del(memory_hook)
        vm.mem_write(DATA, initial_private)
        vm.context_restore(initial_cpu)
        vm.emu_start(caller|1, STOP, count=3000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(REG[0])==0
        assert vm.reg_read(arm.UC_ARM_REG_LR)==(parent+0xb6)|1 and vm.reg_read(arm.UC_ARM_REG_SP)==SP-0x28
        assert bytes(vm.mem_read(OUTPUT,0x228+5))==bytes(expect)+b'guard'
        assert bytes(vm.mem_read(DATA,len(record)))==record and bytes(vm.mem_read(SUBJECT,len(subject)))==subject
        reports.append([hex(parent),phase,len(pcs),hashlib.sha256(actual).hexdigest(),
                        hashlib.sha256(b''.join(struct.pack('<I',pc) for pc in pcs)).hexdigest()])
    return {'image_sha256':SHA,'index_logical_sha256':index_digest,'observed_mask':list(map(hex,mask_reads)),
            'by_parent':dict(Counter(row[0] for row in reports)),'stop':hex(STOP),'hook_free_controls':len(reports),'max_instructions':max(row[2] for row in reports),'runs':reports}

if __name__=='__main__':
    print(json.dumps(verify(*map(Path,sys.argv[1:])),indent=2))
```
