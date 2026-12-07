# E2394 — Photographic frame and position coordinate constructors

The stock ILCE-6400 2.00 image has three independently indexed S9R constructors used by ordinary photographic subject geometry. E2250 uses the unsigned rectangle constructor in its eye-selection area calculation. E1826 and E1832 use the unsigned point type around frame comparisons. E1948 uses the signed point constructor in its still-photo metering geometry path. Those records credit their own numerical consumers and leave these three constructor rows open.

| Fixed index key | Indexed bytes | Original entry | Stock RTTI | One original BL |
| --- | ---: | --- | --- | --- |
| `0x63763b98` | 72 | `0x63763b98` | `Camera::FC::FrameBase<unsigned short>` | `0x63d9c802` |
| `0x63763c6e` | 60 | `0x63763c6c` | `Camera::FC::PositionBase<unsigned short>` | `0x63da5772` |
| `0x63763caa` | 60 | `0x63763ca8` | `Camera::FC::PositionBase<short>` | `0x63d99d7e` |

The two position routines execute a PC-relative LDR before their indexed prologue. Each true entry has eight incoming direct BLs, none targeting the indexed prologue independently. The true starts have no separate index rows. Each constructor counts once. The signed rectangle sibling `0x63763be0` already has a SPEC_READY row in `linked-v3-functions-4.jsonl` and receives no credit.

## Numerical record contract

All three routines take an aligned private output record in r0. The low halfwords of r1 and r2 become x and y at record +4 and +6. The rectangle additionally stores the low halfword of r3 as width at +8 and the original incoming stack halfword as height at +10. The signed-position and unsigned-position routines carry distinct class tags. Both store the low 16 bits exactly, including sign-boundary and wide-word inputs. This is bit serialization; signed comparisons in the consumers are separate.

The original instruction order writes x, y and the class vptr at +0. For the rectangle it then writes width and height. The vptr comes from an original stock GOT slot and equals the table header plus eight. The verifier checks the three resolved pointers and all three stock RTTI strings, and independently expects vptr values `0x644fa520`, `0x644fa590` and `0x644fa578` in table order. It compares the exact destination bytes and preserves the surrounding private fixture. The ordinary destination pointer remains in r0 on native return. The records and observed widths are local contracts. Upstream parameter derivation, later point interpretation, camera behavior and image outcomes remain outside this evidence.

## Reproduction

Save the fenced verifier as `verify.py`. Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function SQLite index. Both independent stock ILCE-6400 2.00 extractions are 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
ORIL_PATH=firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
IMAGE_A="firmware/extracted_ILCE6400V200/$ORIL_PATH"
IMAGE_B="firmware/recheck-goal20-ILCE6400V200/$ORIL_PATH"
INDEX=artifacts/analysis/goal60-r144-index/current/avcam_map.sqlite
VERIFIER=/path/to/saved/verify.py
RECEIPTS=$(mktemp -d)

PYTHONPATH=. python3 -B "$VERIFIER" "$INDEX" "$IMAGE_A" > "$RECEIPTS/image-a.json"
PYTHONPATH=. python3 -B "$VERIFIER" "$INDEX" "$IMAGE_B" > "$RECEIPTS/image-b.json"
cmp "$RECEIPTS/image-a.json" "$RECEIPTS/image-b.json"
```

Per extraction the rectangle completes 384 original returns with 1,920 typed stores. The separate position rows complete 288 returns and 864 stores each. The verifier covers all 14 rectangle instructions and all 11 instructions in each point constructor. It checks all 24 BL encodings, exact ordered literal, stack-argument and GOT reads, typed writes and untouched bytes, restored SP and r4–r11, and the original return sentinel. Runs are capped at 32 instructions and use original code only. The byte-identical JSON receipts have SHA-256 `a7b75def5728f45f2f2a5aaecf6ce73b528b59690fdf0f168fd2e0df1de5f08e`, with rolling case/result digest `eec3b779909cde283928836e220bae058470c6e15744b442511cd1aa7dcb9115`.

## Grade and overlap

No exact constructor key or pre-prologue alias has its own grade row on upstream main `4c855a4330ab3b86da7a35988d92831e57c91373` or the local baseline `8bf2003f9c4797125703a1af920a383d1a83b594`. Prior manual citations use the constructors as ungraded support or code-range boundaries. The open-patch audit through #855 found the true entry `0x63763c6c` in #853 as a direct callee of the separately graded caller `0x63da575a`. That citation provides constructor support only. The audit found no competing grade for any of the three constructor keys or their true entries.

This record supports three S9R `UNMAPPED → SPEC_READY` transitions, one for each fixed key in the table. The function inventory and tag grades stay fixed.

## Executable verifier

```python
"""Verify three stock photographic rectangle/point constructors."""
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as a

BASE,SIZE = 0x635C6000,16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
# Index key, actual entry, exclusive end, index size, code literal reads,
# stock pointer slot, vtable header and RTTI type name.
CASES = (
    (0x63763B98,0x63763B98,0x63763BB6,72,(0x63763BB8,0x63763BBC),
     0x645A4370,0x644FA518,b"N6Camera2FC9FrameBaseItEE"),
    (0x63763C6E,0x63763C6C,0x63763C82,60,(0x63763C84,0x63763C88),
     0x645A2AEC,0x644FA588,b"N6Camera2FC12PositionBaseItEE"),
    (0x63763CAA,0x63763CA8,0x63763CBE,60,(0x63763CC0,0x63763CC4),
     0x645A2380,0x644FA570,b"N6Camera2FC12PositionBaseIsEE"),
)
DATA,SP,STOP = 0x23100000,0x23101800,0x24000000
RR=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(12))
SAVED=tuple(0x42420000+i for i in range(8))
WORDS=(0,1,2,0x7fff,0x8000,0xfffe,0xffff,0x10000,0x10001,
       0x80000000,0x80008000,0xffffffff)


def oracle(rectangle, words, table):
    values=[n&0xffff for n in words]
    writes=[(4,2,values[0]),(6,2,values[1]),(0,4,table+8)]
    if rectangle:
        writes += [(8,2,values[2]),(10,2,values[3])]
    return writes


def check(path, incoming):
    image=path.read_bytes()
    assert len(image)==SIZE and hashlib.sha256(image).hexdigest()==SHA
    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_THUMB)
    def word(addr):
        return struct.unpack_from("<I",image,addr-BASE)[0]
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page,perm in ((0x63763000,u.UC_PROT_READ|u.UC_PROT_EXEC),
                      (0x645A2000,u.UC_PROT_READ),(0x645A4000,u.UC_PROT_READ)):
        vm.mem_map(page,4096,perm)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_map(DATA,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    pristine=vm.context_save()
    digest=hashlib.sha256()
    results={}

    for key,start,end,index_size,literal,slot,table,type_name in CASES:
        rectangle=key==0x63763B98
        pc_for_got = start+12 if rectangle else start+8
        assert (pc_for_got+word(literal[0])+word(literal[1]))&0xffffffff==slot
        assert word(slot)==table and word(table)==0
        typeinfo=word(table+4)
        name=word(typeinfo+4)
        assert image[name-BASE:name-BASE+len(type_name)+1]==type_name+b"\x00"
        insns=list(md.disasm(image[start-BASE:end-BASE],start))
        assert insns[-1].address+insns[-1].size==end
        expected_pcs=[i.address for i in insns]
        assert len(expected_pcs)==(14 if rectangle else 11)
        assert rectangle or expected_pcs[:2]==[start,key]
        for site,_ in incoming[key]:
            i,=md.disasm(image[site-BASE:site-BASE+4],site)
            assert i.mnemonic=="bl" and int(i.op_str[1:],16)==start
        traces,reads,writes=[],[],[]
        destination=DATA
        frame_size=20 if rectangle else 12
        def code(_vm,pc,_size,_data):
            assert pc in expected_pcs,hex(pc)
            traces.append(pc)
        def read(_vm,_access,addr,size,_value,_data):
            if SP-frame_size<=addr<addr+size<=SP:
                return
            reads.append((addr,size))
        def write(_vm,_access,addr,size,value,_data):
            if SP-frame_size<=addr<addr+size<=SP:
                return
            assert destination<=addr<addr+size<=destination+(12 if rectangle else 8)
            writes.append((addr-destination,size,value&((1<<(size*8))-1)))
        handles=[vm.hook_add(kind,hook) for kind,hook in (
            (u.UC_HOOK_CODE,code),(u.UC_HOOK_MEM_READ,read),(u.UC_HOOK_MEM_WRITE,write))]
        vectors=list(product(WORDS,WORDS))
        if rectangle:
            vectors=[(words[0],words[1],words[0]^0x80001234,words[1]^0x7fff4321) for words in vectors]
            vectors+=[tuple(n if i==axis else (17,29,101,203)[i] for i in range(4))
                      for n,axis in product(WORDS,range(4))]
        counter=Counter()
        try:
            for words,offset in product(vectors,(0x100,0x304)):
                destination=DATA+offset
                vm.context_restore(pristine)
                before=bytearray(b"\xA5"*4096)
                vm.mem_write(DATA,bytes(before))
                vm.mem_write(SP-32,b"\xe4"*64)
                for reg,value in zip(RR[4:],SAVED):
                    vm.reg_write(reg,value)
                vm.reg_write(RR[0],destination)
                for reg,value in zip(RR[1:4],words):
                    vm.reg_write(reg,value)
                vm.reg_write(a.UC_ARM_REG_SP,SP)
                vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
                if rectangle:
                    vm.mem_write(SP,struct.pack("<I",words[3]))
                canary=bytes(vm.mem_read(SP-32,64))
                for seq in (traces,reads,writes):
                    seq.clear()
                vm.emu_start(start|1,STOP,count=32)
                assert vm.reg_read(a.UC_ARM_REG_PC)==STOP and vm.reg_read(a.UC_ARM_REG_SP)==SP
                assert vm.reg_read(RR[0])==destination
                assert tuple(vm.reg_read(reg) for reg in RR[4:])==SAVED
                assert bytes(vm.mem_read(SP-32,32-frame_size))==canary[:32-frame_size]
                assert bytes(vm.mem_read(SP,32))==canary[32:]
                expected_reads=[(addr,4) for addr in literal]
                if rectangle:
                    expected_reads.append((SP,2))
                expected_reads.append((slot,4))
                assert reads==expected_reads,(reads,expected_reads)
                expected=oracle(rectangle,words,table)
                assert traces==expected_pcs and writes==expected
                for off,size,val in expected:
                    before[offset+off:offset+off+size]=val.to_bytes(size,"little")
                assert bytes(vm.mem_read(DATA,4096))==before
                digest.update(repr((key,words,offset,writes)).encode())
                counter["returns"]+=1
                counter["writes"]+=len(writes)
        finally:
            for handle in handles:
                vm.hook_del(handle)
        results[hex(key)]=dict(counter,entry=hex(start),instructions=len(expected_pcs),
                               indexed_bl_sites=len(incoming[key]))
    return dict(image_sha256=SHA,capstone=capstone.__version__,unicorn=u.__version__,
                original_functions=results,replay_sha256=digest.hexdigest())


def main():
    index,path=map(Path,sys.argv[1:])
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        incoming={}
        for key,start,end,index_size,*_ in CASES:
            assert db.execute("select size,region,origins from function where va=?",(key,)).fetchone()==(
                index_size,"code","prologue")
            if key!=start:
                assert not db.execute("select 1 from function where va=?",(start,)).fetchall()
            incoming[key]=db.execute(
                "select site_va,caller_va from call_edge where callee_va=? order by site_va",(start,)).fetchall()
            assert len(incoming[key])==8
        assert (0x63D9C802,0x63D9C7EE) in incoming[0x63763B98]
        assert (0x63DA5772,0x63DA575A) in incoming[0x63763C6E]
        assert (0x63D99D7E,0x63D99D2E) in incoming[0x63763CAA]
    print(json.dumps(check(path,incoming),indent=2))


if __name__=="__main__":
    main()
```
