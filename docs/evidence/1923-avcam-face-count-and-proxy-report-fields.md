# E1923 — Face-count, expiry and proxy-image reports

The input is the packaged ILCE-6400 v2.00 ORIL at base `0x635c6000`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Membership uses the image-matched SQLite index, SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`. All boundaries below are exclusive. No reporter executes.

| Existing S9R tag | Verified formats after this study | Original boundaries and result |
| --- | ---: | --- |
| `DRT` | 3/4 | Target-face format `0x63f73b11`, stop `0x63b2338c`, and human-body count format `0x63f73ba0`, stop `0x63b238f8`. |
| `CompFace` | 2/4 | Expiry format `0x63f6f8ce`, stop `0x63b05062`. A separate native pre-callback window verifies the expiry gate. |
| `PROXYPin` | 1/1 | Replays the original selector gate and signed context byte before the unchanged E1869 format and stop at `0x6392bbd4`. |

The DRT target-face slice starts at `0x63b23374`. Static instructions just before it obtain the first three halfwords through separate calls to the original +0x18 slot and leave the fourth returned record pointer in r0. The replay stages those three values and the fourth record separately, reads the last halfword at +0xa and checks the four report words and source line `0x207`. The earlier selected face and slot implementation remain outside the replay.

The DRT count slice starts at `0x63b238de` after the caller has prepared a local record. It executes the original arithmetic helper `0x63dae226` all the way to return, before preparing line `0x24c`. On the admitted bounded records it returns the arithmetic-shifted differences `(word(+0x10)−word(+8)) >> 5` and `(word(+0x18)−word(+0x1c)) >> 5` added to `16 × (((word(+0x24)−word(+0x14)) >> 2)−1)`. Values used in these differences are opaque staged word values. The helper performs no accesses through them. The six cases check all original reads, native count and exact argument word. The earlier collector and detector are outside the proof. E1801 previously verified the separate target-frame format.

For CompFace, the original at `0x63b0503c` increments byte +0x15 and compares it unsigned with limit byte +0x14. Six ordinary cases distinguish equality from expiry. Greater-than reaches the original indirect call at `0x63b05050` and the replay stops before it. The separate post-callback report preparation at `0x63b05052` supplies the exact Expired text and source line `0xd0` with no numeric substitution. The callback outcome is outside the evidence. E1801 covers the existing stabilization report.

For PROXYPin, the pure predicate called at `0x6392bb86` accepts only selectors 1 and 2 among the tested 0–3. A signed load from the prepared context at +3 then enables the report only when that byte is negative. Selector 1 reaches the recording path. Selector 2 reaches the proxy path, whose four u16 operands and exact format are checked again. The fixtures distinguish 0x7f from 0x80 and both selector paths. Higher-level context and image-field producers remain unresolved. E1869 covers the original local report window.

All three rows retain LOCATED. The changes extend the verified normal source, predicate and operand notes, with zero dashboard delta.

## Reproduction

Use Python, Unicorn 2.1.4 and Capstone 5.0.7 in the repository checkout. The code, stock literal and fixture access ranges are bounded. Both 33-run receipts match SHA-256 `c473afe46df172c2d842c4a875191a405206fa65fd9fdefcd00a4c68e23883eb`.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/shards/S9R_residue.json
```

### verify.py

```python
"""Replay exact ordinary camera report preparation and selector gates."""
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
RET,STACK,A,B,DEST,OUT,FLAG=(0x10000000+i*4096 for i in range(7))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=1200,
           end=RET,stack_bytes=0):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    reads=[]
    pcs=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    map_range(RET, RET + 4, u.UC_PROT_READ | u.UC_PROT_EXEC)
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
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)

    def memory(machine,kind,addr,n,value,_):
        if SP<=addr<addr+n<=SP+32:
            assert (addr,n) in [(SP+i,4) for i in range(0,32,4)]
            if kind==u.UC_MEM_READ: reads.append((addr,n))
            else: writes.append((addr,n,value))
            return
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            reads.append((addr,n))
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    code_hook=vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    ends = end if isinstance(end,tuple) else (end,)
    stops = []
    def boundary(machine,pc,n,_):
        if pc in ends:
            stops.append(pc)
            vm.emu_stop()

    for address in ends:
        map_range(address,address+2,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    vm.hook_del(code_hook)
    def checked_instruction(machine,pc,n,data):
        if pc in ends:
            boundary(machine,pc,n,data)
        else:
            instruction(machine,pc,n,data)
    vm.hook_add(u.UC_HOOK_CODE,checked_instruction)
    def unexpected(machine,kind,address,n,value,data):
        raise AssertionError((hex(entry),hex(machine.reg_read(arm.UC_ARM_REG_PC)),hex(address),n,kind))
    vm.hook_add(u.UC_HOOK_MEM_INVALID,unexpected)
    vm.emu_start(entry|1,0,count=limit)
    assert len(stops)==1 and vm.reg_read(arm.UC_ARM_REG_PC)==stops[0]
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return (tuple(vm.reg_read(reg) for reg in REGS), stops[0], writes, reads, pcs,
            [bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch],
            bytes(vm.mem_read(SP,32)))
from struct import pack_into


def u32(addr):
    return unpack_from("<I",DATA,addr-BASE)[0]


def boxed_text(addr):
    return DATA[addr-BASE:].split(b"\0",1)[0].decode()


def proxy():
    start=0x6392BB84
    hit,skip,record_control=0x6392BBD4,0x6392BC02,0x6392BB9A
    ptr=0x6392BBC0+u32(0x6392BEDC)
    fmt=0x6392BBD6+u32(0x6392BEE0)
    assert boxed_text(fmt)=="FW: [PROXYPin] vx[%d] vy[%d] rx[%d] ry[%d]"
    out=[]
    for sel in range(4):
        for byte in (0,0x7F,0x80,0xFF):
            coords=(640+sel,480+byte,640,0x8001)
            source=bytearray(0x9C)
            for off,val in zip((0x98,0x9A,0x8C,0x8E),coords):
                pack_into("<H",source,off,val)
            reg,stop,writes,reads,trace,_,stack=replay(start,{5:sel,9:A},
                ((start,0x6392BB9A),(0x6392BBB6,hit),(0x63D3D98E,0x63D3D99A)),
                original=((0x6392BEDC,0x6392BEE4),),readonly=((A+3,A+4),(ptr,ptr+len(source))),
                staged=((A+3,bytes([byte])),(ptr,source)),end=(hit,skip,record_control))
            chosen=skip if sel not in (1,2) or byte<128 else hit if sel==2 else record_control
            assert stop==chosen
            expected_reads=[(A+3,1)] if sel in (1,2) else []
            if stop==hit:
                assert reg[:4]==(fmt,*coords[:3])
                assert writes==[(SP,4,coords[-1])]
                assert unpack_from("<I",stack)[0]==coords[-1]
                expected_reads += [(0x6392BEDC,4)]+[(ptr+i,2) for i in (0x98,0x9A,0x8C,0x8E)]+[(0x6392BEE0,4)]
            else:
                assert writes==[]
            assert reads==expected_reads,(sel,byte,reads,expected_reads,trace)
            out.append([sel,byte,hex(stop)])
    return out


def face_expiry():
    result=[]
    for counter,limit in ((2,4),(3,4),(4,4),(8,14),(14,14),(41,41)):
        before=bytearray(b"\xa5"*32)
        pack_into("<I",before,0,B)
        before[0x14:0x16]=bytes([limit,counter])
        regs,stop,writes,reads,_,(after,),_=replay(0x63B0503C,{4:A},
            ((0x63B0503C,0x63B05050),),readonly=((B+8,B+12),),
            scratch=((A,A+len(before)),),staged=((A,before),(B+8,pack("<I",0x17171701))),
            end=(0x63B05050,0x63B0506A))
        next_byte=counter+1
        expected_stop=0x63B05050 if next_byte>limit else 0x63B0506A
        assert stop==expected_stop and after[0x15]==next_byte
        assert after[:0x15]==before[:0x15] and after[0x16:]==before[0x16:]
        assert writes==[(A+0x15,1,next_byte)]
        assert reads[:2]==[(A+0x15,1),(A+0x14,1)]
        assert reads[2:]==([(A,4),(B+8,4)] if next_byte>limit else [])
        result.append([counter,limit,next_byte,hex(stop)])
    # Start after the original callback, with no assumed callback result used by the report.
    regs,stop,writes,reads,_,_,stack=replay(0x63B05052,{},
        ((0x63B05052,0x63B05062),),original=((0x63B0515C,0x63B05164),),end=0x63B05062)
    fmt,=unpack_from("<I",stack)
    assert boxed_text(fmt)=="[CompFace] Expired"
    assert regs[:3]==(1,15,0xD0) and writes==[(SP,4,fmt)]
    assert reads==[(0x63B0515C,4),(0x63B05160,4)]
    return {"gates":result,"format":hex(fmt),"source":hex(regs[3]),"line":regs[2]}


def face_report():
    result=[]
    for x,y,w,h in ((0,0,1,1),(37,118,640,480),(148,84,320,192),(3,156,632,66)):
        start,stop=0x63B23374,0x63B2338C
        regs,_,writes,reads,_,_,stack=replay(start,{0:A,7:x,8:y,9:w},((start,stop),),
            readonly=((A+0xA,A+0xC),),staged=((A+0xA,pack("<H",h)),),
            original=((0x63B23548,0x63B23550),),end=stop)
        fmt,*coords=unpack_from("<5I",stack)
        assert boxed_text(fmt)=="[DRT] target face %d/%d/%d/%d."
        assert tuple(coords)==(x,y,w,h) and regs[:3]==(0,0,0x207)
        assert reads==[(0x63B23548,4),(A+0xA,2),(0x63B2354C,4)]
        assert writes==[(SP+i*4,4,v) for i,v in enumerate((fmt,*coords))]
        result.append([*coords,hex(fmt),hex(regs[3])])
    return result


def candidate_count():
    result=[]
    for first,second,blocks in ((0,0,1),(1,0,1),(4,1,1),(8,-2,1),(1,0,2),(4,3,2)):
        source=bytearray(0x28)
        pack_into("<I",source,8,0x2000)
        pack_into("<II",source,16,0x2000+first*32,0x3000)
        pack_into("<II",source,24,0x4000+second*32,0x4000)
        pack_into("<I",source,36,0x3000+blocks*4)
        start,stop=0x63B238DE,0x63B238F8
        regs,_,writes,reads,_,_,stack=replay(start,{5:A},
            ((start,stop),(0x63DAE226,0x63DAE232),(0x63DAE1FA,0x63DAE226),
             (0x63D9C144,0x63D9C14A),(0x63D9BD26,0x63D9BD3E),(0x635D9B28,0x635D9DA0)),
            readonly=((A,A+len(source)),),staged=((A,source),),
            original=((0x63B2390C,0x63B23914),),end=stop,stack_bytes=32)
        fmt,count=unpack_from("<2I",stack)
        assert boxed_text(fmt)=="[DRT] HumanBody Detect num = %d."
        assert count==first+second+16*(blocks-1) and regs[:3]==(0,0,0x24C)
        assert reads==[(A+off,4) for off in (16,8,24,28,36,20)]+[(0x63B2390C,4),(0x63B23910,4)]
        assert writes==[(SP,4,fmt),(SP+4,4,count)]
        result.append([first,second,blocks,count,hex(fmt),hex(regs[3])])
    return result


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"PROXYPin":proxy(),"CompFace":face_expiry(),"DRT_face":face_report(),"DRT_count":candidate_count()},indent=2))
```

### membership.py

```python
"""Check the three canonical S9R rows and four newly replayed report edges."""
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

BASE = 0x635C6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SPECS = (
    ("DRT",4,0x63F73B11,0x63B2338C,0x63DAC866),
    ("DRT",4,0x63F73BA0,0x63B238F8,0x63DAC866),
    ("CompFace",4,0x63F6F8CE,0x63B05062,0x63DAC866),
    ("PROXYPin",1,0x63F18B33,0x6392BBD4,0x6393FF0C),
)


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    path = Path(sys.argv[2]).resolve()
    db = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
    assert dict(db.execute("SELECT key,value FROM meta"))["image_sha256"] == SHA
    shard = json.loads(Path(sys.argv[3]).read_text())
    assert shard["domain"] == "9R" and shard["image"]["sha256"] == SHA
    disassembler = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    observed = []
    for tag, count, fmt, site, target in SPECS:
        row, = [row for row in shard["items"]["tags"] if row["tag"] == tag]
        assert row["state"] == "LOCATED" and row["strings"] == count
        formats = {i[0] for i in db.execute("SELECT string_va FROM string_tag WHERE tag=?", (tag,))}
        assert len(formats) == count and fmt in formats
        call, = disassembler.disasm(image[site-BASE:site-BASE+4], site)
        assert call.mnemonic == "bl" and int(call.op_str[1:], 0) == target
        observed.append([tag,count,hex(fmt),hex(site)])
    print(json.dumps({"index_sha256":sha256(path.read_bytes()).hexdigest(),"tag_rows":observed},indent=2))


if __name__ == "__main__":
    main()
```
