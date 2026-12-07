# E2005 — Saved color-depth settings in two imaging snapshots

The packaged ILCE-6400 v2.00 flat ORIL image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0773 identifies the signed diagnostic comparisons for red, green, blue, cyan, magenta and yellow. E0774 establishes the original local setter. E1936 measures the six wrapped sums in a prepared color record. This replay follows the intervening copies and the record pointer that the consumer actually loads.

| Stock instruction window | Observed result |
| --- | --- |
| Setter at `0x63bdad58` | Stores all six input bytes in order at `0x64407c40+0x650..655` and returns 1. |
| Getter call at `0x639220b4`, copy at `0x639220c4` | The original getter returns the same saved-record base. The original ARM copy transfers 2,376 bytes to `0x64350f04`. |
| Snapshot call at `0x639295ce` | Its first native copy transfers the same 2,376 bytes into `0x64354fe4`. Four-byte canaries on both sides of each measured interval survive. |
| Constructor call at `0x639295d6` | The original descriptor constructor writes that second snapshot address into the first word at `0x6434cc3c`. E2006 specifies the complete 188-byte constructor output. |
| Color callback preparation at `0x6392969c` | On the copy path, `0x63ace5b0` transfers the 188-byte descriptor to `0x643b4b0c`. The pointer passed to the callback constructor is `0x63ace525`. A separate control takes the bypass and preserves the destination bytes. |
| Callback at `0x63ace524`, consumer call at `0x63ace308` | The callback reloads `0x643b4b0c`; the intermediate caller preserves that address and supplies it in r3. The consumer moves it to r7 and reads its first word into r5 at `0x63ae76b2`. |
| Continuous consumer window `0x63ae76b2..0x63ae7a26` | Original code and its local helpers run under prepared neighboring-record conditions. From the second snapshot it reads a setting byte at +0x650+i and a base byte at +0x1ac+i. It stores their sum modulo 256 and sets the active flag at +0x30 if any output is nonzero. |

| Input channel | Red | Green | Blue | Cyan | Magenta | Yellow |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Output byte offset | +0x31 | +0x33 | +0x35 | +0x34 | +0x36 | +0x32 |

The replay varies the six settings independently, includes all-zero and six-channel cancellation controls, and repeats each case with a second original setter call after the first snapshot. The later setter changes all six saved bytes. Both copies and all six output bytes still match the first snapshot. Each extraction produced 76 color cases and one descriptor-bypass control.

The producer windows share emulated RAM across documented stops. The first 2,376-byte transfer in the larger snapshot helper and the post-call construction use separate windows. Callback invocation is staged at the recovered Thumb pointer. The consumer runs in a second VM using the exact source bytes read from the producer VM at the recovered address. Its first descriptor word and source occupy their stock addresses, and its other pointers and gates are explicit fixtures. Runtime scheduling, other rendering modes and visible pixel effects remain open. At the E2005 snapshot, the six color-depth tags were DECOMPILED. E2005 added the downstream snapshot offsets to those rows. The subsequent [E2007 formatter replay](2007-avcam-signed-color-depth-diagnostic-text.md) established SPEC_READY for their six local diagnostic formats. The enclosing color consumer has its own existing function grade.

## Reproduction

Save the two scripts below together. Use Python with Unicorn 2.1.4. Point the image variables to the two independent extractions of the official updater.

```sh
python verify.py "$ORIL_IMAGE" > first.json
python verify.py "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp first.json repeat.json
```

The byte-identical receipts have SHA-256 `e5df241ed8ca640ef64197745c8be490fea7bc4b8f1665729ec27350f0fa3706`.

### consumer.py

```python
"""Run the original continuous CC preparation window on local records."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SOURCE, SOURCE_SIZE = 0x64354fe4, 0x864
DESCRIPTOR = 0x643b4b0c
START, STOP = 0x63ae76b2, 0x63ae7a26
FLAG = 0x645a20c4
CODE = ((START,STOP),(0x63d8dcce,0x63d8dcd6),
        (0x63d91dd4,0x63d91e52),(0x63ace37c,0x63ace39c))
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
PRIVATE = 0x12000000
STACK, TARGET, FRAME, CONTEXT, META, EDGES, PIC = (
    PRIVATE+i*4096 for i in range(7)
)
GATES, GATE3, MODE, MODE_ROOT = (META+i*0x100 for i in range(4))
V54, V1C = META+0x400, META+0x600
V114, V120, V12C, VC8 = (EDGES+i*0x300 for i in range(4))
SP = STACK+2048



def source_fixture(image: bytes) -> bytes:
    """Return the stock color record bytes, including every source read in the window."""
    start = SOURCE-BASE
    return image[start:start+SOURCE_SIZE]


def replay(image: bytes, source: bytes | None = None) -> dict:
    """Use a stock-sized source or a prepared replacement and return the local receipt.

    The neighbor fixture admits original first/second local gate passes and
    the bit-6-off route. Additional image-source values may change the
    original branch outcomes. Unexpected execution or accesses fail closed.
    """
    assert __debug__
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    if source is None:
        source = source_fixture(image)
    assert len(source)==SOURCE_SIZE
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    constants = ((0x63ae7734,0x63ae7738),(0x63ae8248,0x63ae824c),
                 (0x63ae8250,0x63ae825c),(0x63ace39c,0x63ace3a4))
    const_tables = []
    for pool, pc, size in ((0x63ae8250,0x63ae794e,22),(0x63ae8254,0x63ae7960,2)):
        dest = (unpack_from("<I",image,pool-BASE)[0]+pc) & 0xffffffff
        if BASE <= dest < BASE+len(image)-size:
            const_tables.append((dest,dest+size))
    stock = (*CODE,*constants,*const_tables,(SOURCE,SOURCE+SOURCE_SIZE),
             (DESCRIPTOR,DESCRIPTOR+0x58),(FLAG,FLAG+1))
    for page in sorted({p for lo,hi in stock for p in range(lo&~4095,(hi+4095)&~4095,4096)}):
        perms = 3 if page == FLAG&~4095 else 5 if any(lo<page+4096 and hi>page for lo,hi in CODE) else 1
        vm.mem_map(page,4096,perms)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in range(PRIVATE,PIC+0x4000,4096):
        vm.mem_map(page,4096,3)
    def word(addr,value):
        vm.mem_write(addr,pack("<I",value))
    vm.mem_write(SOURCE,source)
    vm.mem_write(DESCRIPTOR,bytes(0x58))
    vm.mem_write(GATES,b"\x01\0\0")
    vm.mem_write(GATE3,b"\x08")
    vm.mem_write(MODE,b"\0")
    vm.mem_write(V1C+3,b"\x02")
    vm.mem_write(V54+0xd2,b"\x19")
    for addr,value in (
        (DESCRIPTOR,SOURCE),(DESCRIPTOR+0x54,V54),(DESCRIPTOR+0x1c,V1C),
        (FRAME,TARGET),(TARGET+0xc8,VC8),(CONTEXT+0x114,V114),
        (CONTEXT+0x120,V120),(CONTEXT+0x12c,V12C),(MODE_ROOT+4,MODE),
        (SP+0x18,PIC),(SP+0x1c,GATES),(SP+0x28,MODE_ROOT),
        (PIC+0x3a64,GATE3),
    ):
        word(addr,value)
    for i,value in ((1,0),(2,GATES),(4,TARGET),(6,FRAME),(7,DESCRIPTOR),(8,CONTEXT)):
        vm.reg_write(R[i],value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,0)
    writes, calls, record_reads, selected_pc = [], [], [], []
    landmarks = (START,0x63ae76de,0x63ae7838,0x63ae7852,0x63ae79b2,
                 0x63ae7a10,0x63ae7a18,0x63ae7a20,0x63ae7a22)
    ranges = ((TARGET,TARGET+0xcc),(DESCRIPTOR,DESCRIPTOR+0x58),(FRAME,FRAME+4),
              (CONTEXT+0x114,CONTEXT+0x130),(GATES,GATES+3),(GATE3,GATE3+1),
              (MODE,MODE+1),(MODE_ROOT+4,MODE_ROOT+8),(V54+0xd2,V54+0xd3),
              (V1C+3,V1C+4),(V114+0x279,V114+0x27a),
              (V120+0x18,V120+0x24),(V12C+0x37,V12C+0x3a),
              (VC8+0x24,VC8+0x26),(PIC+0x3a64,PIC+0x3a68),(SP,SP+0x30))

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in landmarks:
            selected_pc.append(pc)
        if pc in (0x63d8dcce,0x63d91dd4,0x63ace37c):
            calls.append(pc)

    def access(cpu,kind,addr,n,value,_):
        if SP-12<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*ranges,*stock)), (hex(addr),n)
            if SOURCE<=addr<addr+n<=SOURCE+SOURCE_SIZE:
                record_reads.append([addr-SOURCE,n])
        else:
            writable = ((TARGET,TARGET+0xc8),(V114+0x279,V114+0x27a),
                        (V120+0x18,V120+0x24),(V12C+0x37,V12C+0x3a),
                        (VC8+0x24,VC8+0x26),(FLAG,FLAG+1),(SP+0x20,SP+0x30))
            assert any(lo<=addr<addr+n<=hi for lo,hi in writable),(hex(addr),n)
            writes.append([addr,n,value & ((1<<(8*n))-1)])

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(START|1,STOP,count=1000)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert vm.reg_read(R[7])==DESCRIPTOR
    assert unpack_from("<I",vm.mem_read(DESCRIPTOR,4))[0]==SOURCE
    assert vm.reg_read(R[5])==SOURCE
    assert calls==[0x63d8dcce,0x63d8dcce,0x63d91dd4,0x63d8dcce,0x63ace37c]
    result = bytes(vm.mem_read(TARGET,0xc8))
    half = source[6:8]
    assert result[0x14:0x16]==half==bytes(vm.mem_read(VC8+0x24,2))
    sums = {destination:(source[0x650+i]+source[0x1ac+i])&255
            for i,destination in enumerate((0x31,0x33,0x35,0x34,0x36,0x32))}
    assert all(result[k]==v for k,v in sums.items())
    assert result[0x30]==int(any(sums.values()))
    assert record_reads[-12:]==[[off+i,1] for i in range(6) for off in (0x650,0x1ac)]
    return {"stop":hex(STOP),"source_va":hex(SOURCE),"descriptor_va":hex(DESCRIPTOR),"target":result.hex(),
            "lanes":[result[offset] for offset in sums],"lane_flag":result[0x30],
            "selected_pc":[hex(pc) for pc in selected_pc],"record_reads":record_reads,
            "writes":writes,"post_flag":bytes(vm.mem_read(FLAG,1))[0]}


if __name__=="__main__":
    print(json.dumps(replay(Path(sys.argv[1]).read_bytes()),indent=2))
```

### verify.py

```python
"""Follow six saved photographic settings into two native snapshots and their consumer."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm
from consumer import replay, SOURCE_SIZE, SHA, BASE

SAVED, FIRST, SECOND = 0x64407c40, 0x64350f04, 0x64354fe4
DESC, QUEUED = 0x6434cc3c, 0x643b4b0c
REQUEST, STACK, STOP = 0x11000000, 0x11001000, 0x11003000
SP = STACK+0xc00
REG = [getattr(arm,"UC_ARM_REG_R"+str(i)) for i in range(13)]
COPY = (0x63ab8098,0x63ab8128+0x28)
LENGTH=0x948
LANES=(0x31,0x33,0x35,0x34,0x36,0x32)
FORMATS=(0x63f81e5e,0x63f81e98,0x63f81ed4,0x63f81f0f,0x63f81f4a,0x63f81f88)
NAMES=("Red","Green","Blue","Cyan","Magenta","Yellow")
CODE=((0x63bdad58,0x63bdad84),(0x639220a0,0x639220c8),(0x63be0710,0x63be0716),
      (0x639295b8,0x639295da),(0x63d3d7be,0x63d3d7ce),(0x63d3cfa0,0x63d3d164),
      (0x63929692,0x639296a0),(0x63ace56c,0x63ace5ba),(0x63ace524,0x63ace546),
      (0x63ace244,0x63ace252),(0x63ace2f8,0x63ace30c),(0x63ae7604,0x63ae761e),
      (0x63ae76b2,0x63ae76b4),COPY)
def pages(a,n):
    return set(range(a&~4095, (a+n+4095)&~4095,4096))

def case(image,adjust,basis,late,alternate=False):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_pages={p for a,b in CODE for p in pages(a,b-a)}|{0x63929000,0x63922000,0x63ae8000}
    for p in code_pages:
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    regions=((SAVED-4,LENGTH+8),(FIRST-4,LENGTH+8),(SECOND-4,0x4010),
             (DESC-4,0xc4),(QUEUED-4,0xdc),(0x644997d9,1),(REQUEST,4096),(STACK,4096))
    for p in {p for a,n in regions for p in pages(a,n)}:
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    def mem(a,n): return bytes(vm.mem_read(a,n))
    def word(a): return unpack("<I",mem(a,4))[0]
    def reg(n): return vm.reg_read(REG[n])
    seen=[]
    writes=[]
    def execute(_,pc,size,__):
        assert any(a<=pc<pc+size<=b for a,b in CODE),hex(pc)
        seen.append(pc)
    def access(_,kind,a,n,v,__):
        allowed=any(lo<=a<a+n<=lo+size for lo,size in regions)
        if kind==u.UC_MEM_WRITE:
            assert allowed,(hex(a),n)
            writes.append((a,n))
        else:
            assert allowed or a&~4095 in code_pages,(hex(a),n)
    vm.hook_add(u.UC_HOOK_CODE,execute)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    def run(pc,stop,regs=None,reset=False):
        if reset:
            vm.reg_write(arm.UC_ARM_REG_SP,SP)
            vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
        for k,v in (regs or {}).items(): vm.reg_write(REG[k],v)
        seen.clear();writes.clear()
        vm.emu_start(pc|1,stop,count=5000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop,(hex(pc),hex(stop))
    def setter(values):
        vm.mem_write(REQUEST+8,bytes(values))
        run(0x63bdad58,STOP,{0:REQUEST},reset=True)
        assert writes==[(SAVED+0x650+i,1) for i in range(6)] and reg(0)==1
    for dest in (SAVED,FIRST,SECOND):
        vm.mem_write(dest-4,b"LEFT")
        vm.mem_write(dest+LENGTH,b"END!")
    vm.mem_write(FIRST,b"\x6b"*LENGTH);vm.mem_write(SECOND,b"\x7c"*LENGTH)
    vm.mem_write(SAVED+0x1ac,bytes(basis));setter(adjust)
    original=mem(SAVED,LENGTH)
    run(0x639220a0,0x639220c8,reset=True)
    assert 0x63be0710 in seen and COPY[0] in seen and mem(FIRST,LENGTH)==original
    if late: setter([v^255 for v in adjust])
    run(0x639295b8,0x63d3d7ce,reset=True)
    assert COPY[0] in seen and reg(9)==SECOND and reg(7)==DESC and mem(SECOND,LENGTH)==original
    for a in (SAVED,FIRST,SECOND): assert mem(a-4,4)==b"LEFT" and mem(a+LENGTH,4)==b"END!"

    # The remaining spans of the larger snapshot routine and scheduling are not executed.
    # Restore the caller's stack at its post-call boundary; leave the two snapshots in place.
    run(0x639295d2,0x639295da,reset=True)
    assert 0x63d3cfb0 in seen and word(DESC)==SECOND
    vm.mem_write(QUEUED,bytes([0x68])*0xbc)
    if alternate:
        vm.mem_write(word(DESC+8)+0xa3,b'\x01')
        vm.mem_write(word(DESC+4)+0xc,pack('<I',1))
    run(0x63929692,0x63ace5a4 if alternate else 0x63ace5ba,reset=True)
    if alternate:
        assert COPY[0] not in seen and mem(QUEUED,0xbc)==bytes([0x68])*0xbc
        return {"bypass":True}
    assert COPY[0] in seen and mem(QUEUED,0xbc)==mem(DESC,0xbc) and word(QUEUED)==SECOND
    callback=reg(1)
    assert callback==0x63ace525
    run(callback&~1,0x63ace252,reset=True)
    assert 0x63ace542 in seen and reg(10)==QUEUED
    run(0x63ace2f8,0x63ae761e)
    assert 0x63ace308 in seen and reg(7)==QUEUED
    run(0x63ae76b2,0x63ae76b4)
    assert reg(5)==SECOND
    source=mem(reg(5),SOURCE_SIZE)
    result=replay(image,source)
    expected=[(a+b)&255 for a,b in zip(adjust,basis)]
    observed=bytes.fromhex(result["target"])
    assert [observed[i] for i in LANES]==expected and observed[0x30]==int(any(expected))
    return {"lanes":expected,"active":observed[0x30],"late":late}

def verify(image):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==SHA
    for name,va in zip(NAMES,FORMATS):
        ref=f"FW: LiroSeq ParamCheckErr@%s[ColorDepth{name}] cur:%d req:%d".encode()+b"\0"
        assert image[va-BASE:va-BASE+len(ref)]==ref
    vectors=[([0]*6,[0]*6),([1,12,25,31,242,255],[255,244,231,225,14,1])]
    for i in range(6):
        for v in (0,1,127,128,254,255):
            x=[0]*6;x[i]=v
            vectors.append((x,[23,78,101,147,201,254]))
    outputs=[case(image,x,y,late) for x,y in vectors for late in (False,True)]
    assert case(image,*vectors[-1],False,alternate=True)=={"bypass":True}
    return {"image_sha256":SHA,"color_cases":len(outputs),"bypass_controls":1,
            "native_stage_lengths":[LENGTH,LENGTH,0xbc],
            "output_sha256":sha256(json.dumps(outputs,sort_keys=True).encode()).hexdigest()}

if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```
