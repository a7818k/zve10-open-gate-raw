# E2028 — Spot-coordinate storage and diagnostic records

This record covers the ILCE-6400 v2.00 stock ORIL extracted from two copies of the updater output, each 16,674,456 bytes at VA `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0771 identifies the six comparisons and their format pointers. E1777 records the two touch-setting entries. E1902 establishes the focus-assisted meter writer's coordinate copy and counter. The added evidence connects successive original writers to all three original readers and reproduces the final decimal text for each field, through its first consumer.

| Setting | Writer / checker | Saved X / Y | Sole format for X / Y |
| --- | --- | --- | --- |
| Focus-assisted spot meter, `0x4053` | `0x63bdffb4` / `0x63bd7a50` | `0x64408060` / `0x64408062` | `0x63f7eaa8` / `0x63f7eae7` |
| Touch spot meter, `0x4064` | `0x63bde814` / `0x63bd7dfc` | `0x64407e40` / `0x64407e42` | `0x63f7ef19` / `0x63f7ef53` |
| Touch spot focus, `0x4065` | `0x63bde68c` / `0x63bd7e5c` | `0x644080e8` / `0x644080ea` | `0x63f7e2cb` / `0x63f7e2fd` |

The packaged gate at `0x6433351a` has bit 0 clear. In that configuration the two touch writers return 1 with their original stack restored. The focus-assisted meter trial stops at its first subsequent call instruction, `0x63be0020`, with r0 still pointing to the request and SP 16 bytes below entry. Before that call it has written X to its own and the touch-focus slot, then Y to both slots. A subsequent touch-focus setting changes only the touch-focus coordinate pair. The touch-meter setting uses independent coordinates. Each writer also changes other record fields. The verifier checks every store in order, increments including byte wraparound, and the full 8 KiB private state region. The hook truncates byte stores to their instruction width and the check reads back the resulting memory.

Each checker receives a separate private request and stack while retaining the state produced by the preceding writer. With marker word 1, it reads the saved unsigned X halfword and compares it with the little-endian request halfword at +8. On equality it compares Y with request +10. The original formatter prints the first difference in unsigned numeric range 0–65535 with the stock checker's name and label. The X path calls the logger and the Y path tail-branches. The trial checks all 129 buffer bytes including NUL and padding, the formatter length, and the pointer, length and selector at the first consumer, `0x6393f794`. Equal pairs and other marker words return the context pointer `0x64407c40` with restored SP. The fixture stops before the first consumer instruction. Delivery, coordinate units, screen transformations and physical focus movement remain open.

The run samples 519 values per changed halfword. It covers each byte lane independently, adjacent and complementary requests, all four X/Y mismatch masks and six alternate marker words. All nine ordered pairs of writers are exercised, with all three readers tested after each first and second write. The 108 cross-writer checks are included in 6,420 checker calls per extraction. There were 6,267 first-consumer stops and 153 quiet returns. Both output files had SHA-256 `a2d2ea07995511a550493b3d2b17d6fe2f1c9db212bcfa2f2c9e6a5083b619b4`. Only the six named one-format S9R diagnostics receive new credit.

## Reproduction

Save the two scripts under PACKET. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and the corrected image-matched SQLite index. The pinned pre-study revision supplies the original tag grades.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp receipt.json repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" d6f385ec
```

### verify.py

```python
"""Replay linked spot-coordinate settings on the identity-checked stock image."""
from struct import pack, unpack_from
from hashlib import sha256
import json
from pathlib import Path
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CONTEXT = 0x64407c40
LOW = 0x64407000
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
CODE = (0x63bdf000, 0x63bde000, 0x63bd7000, 0x63be0000, 0x6393f000, 0x63ab7000,
        0x63ab8000, 0x63ab9000, 0x63abb000, 0x63abc000, 0x63abd000,
        0x63abe000, 0x63abf000, 0x63ac2000, 0x63ac4000, 0x635d9000)
DATA = (0x63e39000, 0x63e3a000, 0x63ed8000, 0x63f7e000, 0x63f85000,
        0x643aa000, 0x6455e000, 0x64407000, 0x64408000, 0x645a6000, 0x64333000)
STACK, INPUT, END = 0x13000000, 0x13002000, 0x13003000
SP = STACK + 0x1f00
REGS = (arm.UC_ARM_REG_R0, arm.UC_ARM_REG_R1, arm.UC_ARM_REG_R2, arm.UC_ARM_REG_R3)


# Entry points, stored X/Y offset, checker name, two format pointers and tags.
FIELDS = (
    (0x63bdffb4,0x63bd7a50,0x420,"CheckSetSpotMeterFocus",0x63f85fb5,
     (0x63f7eaa8,0x63f7eae7),("us_SpotMeterFocusX","us_SpotMeterFocusY")),
    (0x63bde814,0x63bd7dfc,0x200,"CheckSetTouchSpotMeter",0x63f85cf4,
     (0x63f7ef19,0x63f7ef53),("us_SpotMeterX","us_SpotMeterY")),
    (0x63bde68c,0x63bd7e5c,0x4a8,"CheckSetTouchSpotFocus",0x63f85615,
     (0x63f7e2cb,0x63f7e2fd),("spotX","spotY")),
)
COUNTERS = (0x418,0x208,0x209)
FOCUS_STOP = 0x63be0020


class Replay:
    def __init__(self, image):
        assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
        self.image = image
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for page in CODE + DATA:
            perms = u.UC_PROT_READ
            if page in CODE:
                perms |= u.UC_PROT_EXEC
            if page in (LOCALE & ~4095, INIT & ~4095, LOW, LOW+4096):
                perms |= u.UC_PROT_WRITE
            vm.mem_map(page, 4096, perms)
            vm.mem_write(page, self.original(page, 4096))
        vm.mem_map(STACK, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(INPUT, 4096, u.UC_PROT_READ)
        vm.mem_map(END, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ, self.read, begin=LOW, end=LOW+8191)
        for addr in (LOGGER, FORMATTED, CONSUMER):
            vm.hook_add(u.UC_HOOK_CODE, self.stop, begin=addr, end=addr)
        assert int.from_bytes(self.original(0x645a6be0, 4), "little") == 0x643334e8
        assert self.original(0x6433351a, 1)[0] & 1 == 0
        for _, _, _, label, label_va, formats, tags in FIELDS:
            assert self.original(label_va,len(label)+1)==label.encode()+b"\0"
            for tag,address in zip(tags,formats):
                raw=f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d".encode()+b"\0"
                assert self.original(address,len(raw))==raw

    def original(self, address, length):
        return self.image[address-BASE:address-BASE+length]

    def write(self, vm, kind, addr, size, value, _):
        if LOW <= addr < addr+size <= LOW+8192:
            self.stores.append((addr, size, value & ((1 << (8*size))-1)))
        else:
            assert any(a <= addr < addr+size <= b for a, b in (
                (STACK, SP), (LOCALE, LOCALE+54), (INIT, INIT+8)))

    def read(self, vm, kind, addr, size, value, _):
        if self.checking:
            self.reads.append((addr, size))

    def stop(self, vm, pc, size, _):
        if pc == LOGGER:
            self.calls.append(tuple(vm.reg_read(r) for r in REGS))
        elif pc == FORMATTED:
            self.length = vm.reg_read(REGS[0])
            self.buffer = vm.reg_read(arm.UC_ARM_REG_SP)
            self.text = bytes(vm.mem_read(self.buffer, 129))
        else:
            assert pc == CONSUMER and vm.reg_read(arm.UC_ARM_REG_SP) == self.buffer
            assert tuple(vm.reg_read(r) for r in REGS[:3]) == (1, self.buffer, min(128, self.length))
            assert vm.mem_read(self.buffer, 129) == self.text
            vm.emu_stop()

    def reset(self, counter):
        self.record = bytearray(self.original(LOW,8192))
        self.checking = False
        self.stores, self.reads, self.calls = [], [], []
        for i, field in enumerate(FIELDS):
            self.put(CONTEXT+field[2],4,0x3491de80+0x10307*i)
        for offset in COUNTERS:
            self.put(CONTEXT+offset,1,counter)
        self.vm.mem_write(LOW,bytes(self.record))

    def put(self, addr, size, value):
        self.record[addr-LOW:addr-LOW+size] = value.to_bytes(size,"little")

    def old_pair(self, kind):
        return unpack_from("<HH",self.record,CONTEXT+FIELDS[kind][2]-LOW)

    def prepare(self, x, y, word):
        vm=self.vm
        vm.mem_write(INPUT,pack("<IIHH",0x129f30c6,word,x,y))
        vm.mem_write(STACK,b"\xa5"*8192)
        vm.reg_write(REGS[0],INPUT)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        self.stores, self.reads, self.calls = [], [], []
        self.text = self.length = self.buffer = None

    def write_pair(self, kind, x, y, word):
        self.prepare(x,y,word)
        self.checking=False
        vm=self.vm
        counter=self.record[CONTEXT+COUNTERS[kind]-LOW]
        next_counter=(counter+1)&255
        if kind==0:
            writes=((0x41c,4,word),(0x4a4,4,3),(0x420,2,x),(0x4a8,2,x),
                    (0x422,2,y),(0x4aa,2,y),(0x418,1,next_counter))
        elif kind==1:
            writes=((0x200,2,x),(0x202,2,y),(0x208,1,next_counter),(0x204,4,word))
        else:
            writes=((0x4a4,4,3),(0x41c,4,word),(0x4a8,2,x),(0x20a,1,1),
                    (0x484,4,0),(0x4aa,2,y),(0x209,1,next_counter))
        stop=FOCUS_STOP if kind==0 else END
        vm.emu_start(FIELDS[kind][0]|1,stop,count=100)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and not self.calls
        assert vm.reg_read(arm.UC_ARM_REG_SP)==(SP-16 if kind==0 else SP)
        assert vm.reg_read(REGS[0])==(INPUT if kind==0 else 1)
        expected=[(CONTEXT+offset,size,value) for offset,size,value in writes]
        assert self.stores==expected, (kind,x,y,counter,self.stores,expected)
        for store in expected:
            self.put(*store)
        assert vm.mem_read(LOW,8192)==self.record

    def check_pair(self, kind, x, y, marker):
        self.prepare(x,y,0xd2348751)
        vm=self.vm
        for addr,size in ((LOCALE,54),(INIT,8)):
            vm.mem_write(addr,self.original(addr,size))
        _,entry,offset,name,label,formats,tags=FIELDS[kind]
        self.checking=True
        vm.reg_write(REGS[1],marker)
        vm.emu_start(entry|1,END,count=48000)
        assert vm.mem_read(LOW,8192)==self.record and not self.stores
        assert all(vm.mem_read(addr,32)==b"\xa5"*32 for addr in (STACK,SP))
        old=self.old_pair(kind)
        requested=(x,y)
        different=next((i for i in range(2) if old[i]!=requested[i]),None)
        n=0 if marker!=1 else 1 if different==0 else 2
        assert self.reads==[(CONTEXT+offset+2*i,2) for i in range(n)]
        if marker!=1 or different is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(REGS[0])==CONTEXT
            assert vm.reg_read(arm.UC_ARM_REG_SP)==SP and not self.calls and self.text is None
            return ""
        i=different
        expected=f"FW: LiroSeq ParamCheckErr@{name}[{tags[i]}] cur:{old[i]} req:{requested[i]}"
        assert self.calls==[(formats[i],label,old[i],requested[i])]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==CONSUMER and self.length==len(expected)
        assert self.text==expected.encode().ljust(129,b"\0")
        return expected


def verify(image):
    replay=Replay(image)
    records=[]
    counters=set()
    samples=sorted(set(range(256))|{x<<8 for x in range(256)}|
                   {257,999,1000,9999,10000,32767,32768,65534,65535})
    for kind in range(3):
        for j in range(2):
            for v in samples:
                old=[0x1357,0x2468]
                old[j]=v
                replay.reset(v&255)
                counters.add(v&255)
                replay.write_pair(kind,*old,word=0x45670000+v)
                new=old.copy()
                for n in (v^65535,(v+1)&65535):
                    new[j]=n
                    records.append(replay.check_pair(kind,*new,marker=1))
        for mask in range(4):
            old=(0xffff,0x0100)
            new=[v^65535 if mask&(1<<j) else v for j,v in enumerate(old)]
            replay.reset(255)
            replay.write_pair(kind,*old,word=0x01234567)
            for marker in (1,0,2,255,0x101,0x10001,0xffffffff):
                records.append(replay.check_pair(kind,*new,marker))
    # Compare every destination before and after two consecutive original writers.
    # Distinct pairs make overwritten, mirrored and untouched slots distinguishable.
    sequence_calls=0
    for first in range(3):
        for second in range(3):
            replay.reset(254)
            for index,writer in enumerate((first,second)):
                pair=((0xa101,0xb202),(0xc303,0xd404))[index]
                replay.write_pair(writer,*pair,word=0xf4720580+index)
                for reader in range(3):
                    for request in (pair,replay.old_pair(reader)):
                        records.append(replay.check_pair(reader,*request,marker=1))
                        sequence_calls+=1
    assert counters==set(range(256))
    return {"image_sha256":SHA,"sampled_halfwords":len(samples),"two_writer_checker_calls":sequence_calls,
            "cases":len(records),"formatted":sum(map(bool,records)),"quiet_returns":records.count(""),
            "result_sha256":sha256(json.dumps(records).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Check six canonical spot-coordinate tags and original writer/checker dataflow."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CONSUMER, CONTEXT, FIELDS, FOCUS_STOP, LOGGER, SHA

SHARD = "docs/avcam-map/shards/S9R_residue.json"
COMMANDS = (0x4053,0x4064,0x4065)
GETTER = 0x63be0c7c
WRITERS = (
    (0x63bdffb8,0x63bdffbe,"r0",((0x63bdffe6,"r1",0x420),(0x63bdffee,"r1",0x4a8),
                                  (0x63bdfffa,"r2",0x422),(0x63bdfffe,"r2",0x4aa))),
    (0x63bde816,0x63bde81c,"r5",((0x63bde824,"r1",0x200),(0x63bde836,"r2",0x202))),
    (0x63bde690,0x63bde694,"r5",((0x63bde6bc,"r1",0x4a8),(0x63bde6dc,"r2",0x4aa))),
)


def check(image,index,refs):
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def instruction(a):
        i=next(cs.disasm(image[a-BASE:a-BASE+4],a))
        return i.mnemonic,i.op_str

    def pic(load,add,reg):
        op,args=instruction(load)
        assert op=="ldr" and args.startswith(f"{reg}, [pc, #")
        assert instruction(add)==("add",f"{reg}, pc")
        offset=int(args.split("#")[1][:-1],0)
        return (unpack_from("<I",image,((load+4)&~3)+offset-BASE)[0]+add+4)&0xffffffff

    formats={}
    read_order={}
    writer_fields={}
    assert pic(GETTER,GETTER+2,"r0")==CONTEXT
    assert instruction(GETTER+4)==("bx","lr")
    assert instruction(0x6393ff46)==("bl",f"#{CONSUMER:#x}")
    assert instruction(FOCUS_STOP)==("bl","#0x63dc41e0")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone()==(58144,)
        for command,field,writer in zip(COMMANDS,FIELDS,WRITERS):
            entry,checker,offset,label,label_va,pointers,tags=field
            assert db.execute("SELECT handler,checker FROM command WHERE command_id=?",(command,)).fetchall()==[
                (entry|1,checker|1)]
            assert instruction(checker+6)==("bl",f"#{GETTER:#x}")
            assert instruction(checker+10)==("cmp","r6, #1")
            assert instruction(checker+14)==("bne",f"#{checker+0x4c:#x}")
            assert image[label_va-BASE:label_va-BASE+len(label)+1]==label.encode()+b"\0"
            for lane,(tag,va) in enumerate(zip(tags,pointers)):
                # X then Y. Both requests are assembled high-byte first in the instruction stream.
                start=checker+0x10+0x1c*lane
                high,low=(9,8) if lane==0 else (0xb,0xa)
                assert instruction(start)==("ldrb",f"r1, [r4, #{str(high) if lane==0 else hex(high)}]")
                assert instruction(start+2)==("ldrb",f"r3, [r4, #{str(low) if lane==0 else hex(low)}]")
                assert instruction(start+4)==("ldrh.w",f"r2, [{'r0' if lane==0 else 'r5'}, #{offset+2*lane:#x}]")
                assert instruction(start+8)==("orr.w","r3, r3, r1, lsl #8")
                assert instruction(start+12)==("cmp","r2, r3")
                assert instruction(start+14)==("beq",f"#{checker+(0x2c if lane==0 else 0x4c):#x}")
                assert pic(start+16,start+20,"r0")==va
                assert pic(start+18,start+22,"r1")==label_va
                assert instruction(start+(24 if lane==0 else 28))==("bl" if lane==0 else "b.w",f"#{LOGGER:#x}")
                raw=f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d"
                assert db.execute("SELECT string_va FROM string_tag WHERE tag=?",(tag,)).fetchall()==[(va,)]
                assert db.execute("SELECT text FROM string WHERE va=?",(va,)).fetchall()==[(raw,)]
                assert db.execute("SELECT function_va,site_va FROM string_ref WHERE string_va=?",(va,)).fetchall()==[
                    (checker,start+20)]
                assert image[va-BASE:va-BASE+len(raw)+1]==raw.encode()+b"\0"
                formats[tag]=hex(va)
            read_order[hex(checker)]=[hex(CONTEXT+offset),hex(CONTEXT+offset+2)]
            load,add,base_register,stores=writer
            assert pic(load,add,base_register)==CONTEXT
            for site,source,delta in stores:
                assert instruction(site)==("strh.w",f"{source}, [{base_register}, #{delta:#x}]")
            writer_fields[hex(entry)]=[hex(CONTEXT+delta) for _,_,delta in stores]

    assert len(formats)==6 and len(set(formats.values()))==6
    # The first writer mirrors each lane with the same live source register into the
    # later touch-focus pair. Touch metering uses a separate pair.
    focus_mirror, meter, touch_focus = tuple(writer_fields.values())
    assert focus_mirror[1::2]==touch_focus
    assert set(meter).isdisjoint((*focus_mirror,*touch_focus))
    for ref in refs:
        shard=json.loads(subprocess.check_output(["git","show",f"{ref}:{SHARD}"]))
        relevant=[r for r in shard["items"]["tags"] if r["tag"] in formats]
        assert len(relevant)==6
        assert {r["tag"]:(r["state"],r["strings"]) for r in relevant}=={
            tag:("DECOMPILED",1) for tag in formats}
    return {"image_sha256":SHA,"shard":"9R","index_functions":58144,"refs":refs,"formats":formats,
            "checker_unsigned_halfword_reads":read_order,"writer_halfword_stores":writer_fields}


if __name__=="__main__":
    print(json.dumps(check(Path(sys.argv[1]).read_bytes(),sys.argv[2],sys.argv[3:] or ["d6f385ec"]),indent=2))
```
