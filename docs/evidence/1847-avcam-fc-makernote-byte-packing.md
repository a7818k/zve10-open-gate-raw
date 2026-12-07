# E1847 — FC MakerNote field and flag packing

The input is the ILCE-6400 v2.00 packaged ORIL image at `0x635c6000`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Two original callers resolve the source string `FC/Alg/fc_alg_exif_makernote.cpp` at `0x63f7010f` and the MakerNote address/size diagnostic at `0x63f70147`. This attribution identifies the family of output fields. Their photographic names and units remain unknown.

| Exact entry | Indexed bytes | Verified behavior | Proposed grade |
| --- | ---: | --- | --- |
| `0x63da0208` | 26 | Complete word-to-two-byte writer for one source layout | SPEC_READY |
| `0x63da0222` | 104 | Complete word-to-two-byte writer for a different source layout | SPEC_READY |
| `0x63b093d0` | 228 | Four-byte assembly in the first caller | LOCATED |
| `0x63b094b4` | 260 | Four-byte assembly in the second caller | LOCATED |
| `0x63d9fdf8` | 320 | Seven individual bit updates in one MakerNote flag byte | LOCATED |
| `0x63d9ff38` | 720 | Three consecutive groups of four unsigned halfwords written as individual bytes | LOCATED |

**Complete writers.** Each takes a writable destination record in r0 and an aligned, disjoint source record in r1. The first reads one word at source+0x224 via the original getter at `0x63d9cd64`. The second reads source+0xb0 via its own getter at `0x63d9f3a6`. Both zero-extend the low halfword and issue individual byte stores to destination+0x80 and +0x81, least significant byte first. Upper source bits are discarded. Each restores SP and returns through its original saved LR. The high output byte is left in r0. That register observation does not establish a high-level return type. Both executed bodies occupy 26 bytes. For the second writer, the index assigns 104 bytes to the entry.

**Caller assembly.** The independent nominal windows are `0x63b0943c` through the stop at `0x63b09454`, and `0x63b09520` through the stop at `0x63b09538`. Incoming r4 points to the output, r5 to the byte source and r6 to the word source. The first caller reads two raw bytes at r5+0x60/+0x61; the second reads r5+0x54/+0x55. Both copy them to +0x7e/+0x7f and execute their complete writer for +0x80/+0x81. The 20 standalone returns and 60 caller stops cover high-halfword changes, byte-order discriminators, and independent changes to the two raw bytes. All 280 ordered byte stores match the oracle.

**Flag byte.** The window starting at `0x63d9fe02` receives a staged four-byte source in r0 and the destination in r4. In ascending order of destination bits 0–6 at +0xe2, it selects source byte/bit pairs (0,4), (0,0), (1,4), (1,0), (2,4), (2,0), and (3,0). After each selection it writes the updated byte. Destination bit 7 retains its initial value. The 144 runs include all 32 independent source-bit impulses and four initial destination bytes. All 1,008 successive writes are checked. Execution stops at `0x63d9fe60`, before the next source lookup.

**Halfword arrays.** Three independently entered windows start at `0x63d9ff42`, `0x63d9ff78`, and `0x63d9ffae` and stop at `0x63d9ff74`, `0x63d9ffaa`, and `0x63d9ffe0` respectively. Each reads four aligned unsigned halfwords through r0, emits the low byte then the high byte, and advances by two output bytes per value. The three destination ranges begin at +0xe3, +0xeb, and +0xf3 relative to r4. Across 57 fixtures, all 456 writes and the untouched neighboring bytes match. Earlier source lookups, later fields and file output are outside the replay.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. Supply the identified firmware and the corrected SQLite index built with the project indexer and xref tools. The membership check reproduces six exact 9R prologues, eight original calls and two PC-relative source references. A local search of 960 existing evidence, ledger and proposal files found none of the six exact entries.

```sh
python verify.py "$ORIL_IMAGE" > first.json
python verify.py "$ORIL_IMAGE" > second.json
cmp first.json second.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/*.jsonl
```

Both receipts match SHA-256 `0c53a2d084fbc9c7440c1a59859e770e6a1f4457be525e33856307d809dcfc50`. The checks use separate synthetic input records and read-only input spans and observe the original writes into the declared output record.

### verify.py

```python
"""Verify ordinary FC MakerNote byte packing in the original image."""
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

from itertools import product
from struct import pack_into

VARIANTS = (
    (0x63da0208, 0x63da0222, 0x63d9cd64, 0x224, 0x63b0943c, 0x63b09454, 0x60),
    (0x63da0222, 0x63da023c, 0x63d9f3a6, 0x0b0, 0x63b09520, 0x63b09538, 0x54),
)
WORDS = (0, 1, 0xff, 0x100, 0x1234, 0x80fe, 0xff00, 0xffff, 0xbeef1234, 0xffff0000)
INITIAL = bytes((0xa5,))*0x110

def word_fields():
    totals={'helper_returns':0,'caller_stops':0,'helper_stores':0,'caller_stores':0}
    for entry,end,getter,offset,start,stop,byte_source in VARIANTS:
        for value in WORDS:
            source=bytearray(b'\x3c'*0x228)
            pack_into('<I',source,offset,value)
            low_value=value&65535
            encoded=low_value.to_bytes(2,'little')
            expected=bytearray(INITIAL)
            expected[0x80:0x82]=encoded
            routes=((entry,end),(getter,getter+4))
            ret,writes,calls,_,(out,),_=replay(entry,{0:A,1:B},routes,
                readonly=((B+offset,B+offset+4),),scratch=((A,A+len(INITIAL)),),
                staged=((A,INITIAL),(B,source)),calls=(getter,),stack_bytes=8)
            assert ret==encoded[1] and out==expected
            assert writes==[(A+0x80+i,1,v) for i,v in enumerate(encoded)]
            assert len(calls)==1 and calls[0][1][0]==B+offset-8
            totals['helper_returns']+=1
            totals['helper_stores']+=len(writes)
            for raw in ((0x12,0x34),(0xfe,0x80),(0,0xff)):
                previous=bytearray(b'\x5a'*0x62)
                previous[byte_source:byte_source+2]=bytes(raw)
                expected[0x7e:0x80]=bytes(raw)
                _,writes,calls,_,(out,),_=replay(start,{4:A,5:DEST,6:B},((start,stop+4),*routes),
                    readonly=((B+offset,B+offset+4),(DEST+byte_source,DEST+byte_source+2)),
                    scratch=((A,A+len(INITIAL)),),staged=((A,INITIAL),(B,source),(DEST,previous)),
                    calls=(entry,getter),stop=stop,stack_bytes=8)
                assert out==expected and [p for p,_ in calls]==[entry,getter]
                assert calls[0][1][:2]==(A,B)
                assert writes==[(A+0x7e+i,1,v) for i,v in enumerate(bytes(raw)+encoded)]
                totals['caller_stops']+=1
                totals['caller_stores']+=len(writes)
    return totals

def flag_byte():
    # Each pair denotes a source-byte index and the bit that supplies a destination bit.
    bits=((0,4),(0,0),(1,4),(1,0),(2,4),(2,0),(3,0))
    inputs=[1<<i for i in range(32)]+[0,0xffffffff,0x193dbd86,0xe5a6c257]
    count=0
    for packed,initial in product(inputs,(0,0x7f,0x80,0xff)):
        source=packed.to_bytes(4,'little')
        record=bytearray(INITIAL)
        record[0xe2]=initial
        expected=initial
        stores=[]
        for position,(byte,bit) in enumerate(bits):
            expected=(expected&~(1<<position))|(((source[byte]>>bit)&1)<<position)
            stores.append((A+0xe2,1,expected))
        _,writes,_,_,(out,),_=replay(0x63d9fe02,{0:B,4:A},((0x63d9fe02,0x63d9fe64),),
            readonly=((B,B+4),),scratch=((A,A+len(record)),),staged=((A,record),(B,source)),
            stop=0x63d9fe60,stack_bytes=0)
        record[0xe2]=expected
        assert out==record and writes==stores
        count+=1
    return {'cases':count,'ordered_stores':7*count}

def halfword_arrays():
    windows=((0x63d9ff42,0x63d9ff74,0xe3),(0x63d9ff78,0x63d9ffaa,0xeb),
             (0x63d9ffae,0x63d9ffe0,0xf3))
    probes=[(0,0,0,0),(0x1234,0x5678,0x9abc,0xdef0),(0xff00,0x1ff,0x8001,0x00ff)]
    probes += [tuple((1<<bit) if j==i else 0 for j in range(4)) for i in range(4) for bit in (0,7,8,15)]
    count=0
    for (start,stop,offset),values in product(windows,probes):
        source=pack('<4H',*values)
        expected=bytearray(INITIAL)
        expected[offset:offset+8]=source
        _,writes,_,_,(out,),_=replay(start,{0:B,4:A},((start,stop+4),),
            readonly=((B,B+8),),scratch=((A,A+len(INITIAL)),),
            staged=((A,INITIAL),(B,source)),stop=stop,stack_bytes=0)
        assert out==expected and writes==[(A+offset+i,1,b) for i,b in enumerate(source)]
        count+=1
    return {'cases':count,'ordered_stores':8*count}

if __name__=='__main__':
    print(json.dumps({'image_sha256':SHA,'fields':word_fields(),'flags':flag_byte(),'arrays':halfword_arrays()},indent=2))
```

### membership.py

```python
"""Confirm the exact MakerNote rows, original calls and source xrefs."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

if not __debug__:
    raise RuntimeError("Run with assertions enabled")
data=Path(sys.argv[1]).read_bytes()
base=0x635c6000
identity='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
assert len(data)==16_674_456 and sha256(data).hexdigest()==identity
db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
signals=avcam_shards._signals(db)
assert signals['meta']['image_sha256']==identity and len(signals['functions'])==58_144
owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
starts={0x63b093d0:228,0x63b094b4:260,0x63da0208:26,0x63da0222:104,0x63d9fdf8:320,0x63d9ff38:720}
asm=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def instruction(address):
    return next(asm.disasm(data[address-base:address-base+4],address))
for va,size in starts.items():
    assert owners.get(va,'9R')=='9R'
    assert db.execute('select size, region, origins from function where va=?',(va,)).fetchone()==(size,'code','prologue')
edges={0x63b09450:0x63da0208,0x63b09534:0x63da0222,
       0x63da0210:0x63d9cd64,0x63da022a:0x63d9f3a6,
       0x63b09476:0x63d9fdf8,0x63b0955a:0x63d9fdf8,
       0x63b0947c:0x63d9ff38,0x63b09560:0x63d9ff38}
for site,target in edges.items():
    ins=instruction(site)
    assert (ins.mnemonic,ins.op_str)==('bl',f'#{target:#x}')
    assert db.execute('select callee_va,kind from call_edge where site_va=?',(site,)).fetchone()==(target,'bl')
source=0x63f7010f
label=b'FC/Alg/fc_alg_exif_makernote.cpp\0'
assert data[source-base:source-base+len(label)]==label
refs=((0x63b093d0,0x63b093dc,0x63b093e4),(0x63b094b4,0x63b094c0,0x63b094c8))
for entry,load,add in refs:
    ins=instruction(load)
    assert ins.mnemonic=='ldr' and ins.op_str.startswith('r1, [pc, #')
    offset=int(ins.op_str.split('#')[1].rstrip(']'),0)
    literal=((load+4)&~3)+offset
    assert instruction(add).op_str=='r1, pc'
    assert (unpack_from('<I',data,literal-base)[0]+add+4)&0xffffffff==source
    assert db.execute('select site_va from string_ref where function_va=? and string_va=?',(entry,source)).fetchone()==(add,)
for path in sys.argv[3:]:
    text=Path(path).read_bytes().lower()
    assert all(f'{va:08x}'.encode() not in text and str(va).encode() not in text for va in starts),path
print(json.dumps({'denominator':58144,'rows':{hex(k):v for k,v in starts.items()},
                  'calls_verified':len(edges),'source_xrefs':len(refs),'input_ledgers':len(sys.argv)-3},indent=2))
```
