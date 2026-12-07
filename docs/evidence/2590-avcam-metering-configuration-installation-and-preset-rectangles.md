# E2590 — Metering configuration installation and three preset rectangles

[E2588](2588-avcam-metering-resolver-construction-and-rectangle-override.md) established the original concrete configuration object and its relationship to the stock metering resolver. This record measures two distinct table methods. One installs the supplied parameter block. The other constructs a separate preset rectangle using a selector byte. The experiment also uses the installed descriptor in the metering resolver. The preset selector has its own source.

## Installation and consumption

The verifier invokes the original configuration table slot `+8` with an aligned, disjoint, readable 184-byte source. At `0x63d9889e` the method passes the original copy routine the destination `Config+8`, the source and length `0xb8`. It returns the destination pointer. The verifier compares the entire destination, the type pointer and neighboring bytes, the full source page, register preservation and stack restoration. In one fixture every destination byte starts as the complement of the corresponding source byte. The guest only consumes the restored valid block. This distinguishes a missing store at any byte in the hook-free replay. During observed execution the verifier also checks the ordered byte contents of the copy.

Within the source block, the descriptor at offset `0x7c` lands at `Config+0x84`. Without replacing that descriptor, the verifier calls the original metering resolver and checks its complete numerical output using the independent E2588 model. The two method invocations share the initialized guest and installed data. The installer entry is reached by invoking its constructed object's table slot. The original higher-level caller that supplied the installed block is still unknown.

## Preset rectangle

An original caller at `0x63d9ae90` loads its configuration pointer from a prepared receiver. Its call at `0x63d9aea4` invokes concrete slot `+0x5c`. The implementation at `0x63d989f4` reads an unsigned selector byte through concrete slot `+0x58`, then calls the native rectangle builder. The result is checked in the caller's stack record at its genuine continuation `0x63d9aea6`. The following table gives output field values for all three selector classes.

| Selector byte | Output mode | Center | Extent |
| --- | ---: | --- | --- |
| 1 | 1 | 160, 120 | 64 × 64 |
| 2 | 1 | 160, 120 | 120 × 120 |
| Other | 2 | 80, 60 | 88 × 88 |

All 28 bytes including padding, all ten ordered field stores, the actual slot returns, the builder arguments and the stack-result address are checked. The trials use selector values 0, 1, 2, 3, 128 and 255. The caller's later work falls beyond the observed continuation.

## Coverage and ownership

There are 918 scenarios on each extraction, repeated on a separate hook-free guest. Each scenario exercises the installation, preset and resolver. Both stock extracts reproduce identical receipts. Independent input coordinates, three dimension pairs, the nine grid positions, ordinary and high-word-only override values, and all three preset classes distinguish the installed block's effect from the independently staged preset byte. The observations include all five local instruction starts of the 12-byte installer and all 57 starts of the preset builder.

At main `3f861ca7` and prior topic `ccc22625`, the fixed keys `0x63d9889e` and `0x63d989f6` have no prior function booking. [E1948](1948-avcam-metering-region-selection.md) cited the call to the previously graded rectangle builder. The installer is 12 native bytes in its 84-byte index row. The 118-byte preset index row begins two bytes after its true entry. Count the two fixed keys once each as SPEC_READY on the stated aligned records. The remaining bytes of the installer's index span include neighboring methods with separate behavior. Calibration acquisition and live camera use are outside the measured paths.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). Also save `metering_resolver.py` from [E2588](2588-avcam-metering-resolver-construction-and-rectangle-override.md) in `PACKET`. From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in metering_configuration; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `metering_configuration.py` | `4e2edb3e8c8bb13f7f411a1d0d81449929921cce1877a2a835976f6a786feba4` |

## metering_configuration.py

```python
"""Verify constructed Config installation and the stock preset rectangle caller."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack_from
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256,verify_index
import metering_resolver as m

INSTALL, PRESET, SELECT, BUILD = 0x63d9889e,0x63d989f4,0x63b00e50,0x63d989b8
CALLER, CALL, RESUME = 0x63d9ae90,0x63d9aea4,0x63d9aea6
SELECTOR, SELECT_SLOT = 0x6443a020,0x645a53b0
COPY = 0x63ab8098
SOURCE, WRAPPER = m.RET+0x10000,m.ACTOR+0x300
OBJECT_SIZE,COPY_SIZE=0xc8,0xb8
RESULT = m.SP-0x34
PRESERVED = (*m.REG[4:12],a.UC_ARM_REG_SP)
ROWS=((INSTALL,INSTALL,84,0x63d988aa),(PRESET,0x63d989f6,118,0x63d98a68))
CODES={
    "install":((INSTALL,0x63d988aa),(COPY,0x63ab82e0)),
    "preset":((CALLER,RESUME),(PRESET,0x63d98a68),(SELECT,0x63b00e5c),(BUILD,0x63d989f4)),
    "resolver":(*m.SPANS,(m.GET,0x63d98936),(0x63d9af36,0x63d9af84),
                (BUILD,0x63d989f4),(0x63d98038,0x63d98080),
                (0x63d9af08,0x63d9af36),(0x63d9aee2,0x63d9af08),(0x63b03e60,0x63b03e94)),
}


def word(data,address):
    return unpack_from("<I",data,address-m.BASE)[0]


def preset_model(selector,initial):
    mode,x,y,width,height = (1,160,120,64,64) if selector==1 else (
        (1,160,120,120,120) if selector==2 else (2,80,60,88,88))
    expected=bytearray(initial)
    pack_into("<II5HB",expected,0,mode,0,x,y,width,height,0,0)
    pack_into("<IB",expected,20,0,1)
    writes=((8,2,x),(16,2,0),(0,4,mode),(4,4,0),(10,2,y),(12,2,width),
            (14,2,height),(18,1,0),(20,4,0),(24,1,1))
    return bytes(expected), (mode,x,y,width,height),writes


def payload(initial,mode,submode,selector,center):
    block=bytearray(initial[8:8+COPY_SIZE])
    pack_into("<IHHIH",block,0x7c,mode,*center,submode,selector)
    # A separate typed halfword and word distinguish the full buffer from the descriptor.
    pack_into("<H",block,4,center[0])
    pack_into("<I",block,0x58,0x100+mode)
    return bytes(block)


class Machine(m.Machine):
    def __init__(self,image,observe):
        super().__init__(image,False)
        self.observed=observe
        c=self.c
        c.mem_map(SOURCE,4096,u.UC_PROT_READ)
        c.mem_protect(m.DIM,4096,u.UC_PROT_READ)
        self.config=bytes(c.mem_read(m.CONFIG,OBJECT_SIZE))
        assert unpack_from("<I",self.config)[0]==m.CTABLE
        assert self.word(m.CTABLE+8)==INSTALL|1 and self.word(m.CTABLE+0x5c)==PRESET|1
        assert self.word(m.CTABLE+0x58)==SELECT|1
        for ranges in CODES.values():
            for lo,hi in ranges:
                for page in range(lo&-4096,(hi+4095)&-4096,4096):
                    c.mem_protect(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        self.visited={entry:set() for entry,_,_,_ in ROWS}
        if observe:
            c.hook_add(u.UC_HOOK_CODE,self.trace)
            c.hook_add(u.UC_HOOK_MEM_WRITE,self.store)

    def trace(self,c,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODES[self.phase]),(self.phase,hex(pc))
        for entry,key,n,end in ROWS:
            if entry<=pc<end:
                self.visited[entry].add(pc)
        if pc in (INSTALL,PRESET,SELECT,BUILD,COPY,m.GET,CALL):
            argv=tuple(c.reg_read(r) for r in m.REG[:4])
            self.calls.append((pc,argv))
        if self.phase=="resolver":
            m.Machine.observe(self,c,pc,size,_)
        if pc==BUILD:
            self.stack_args=unpack_from("<7I",c.mem_read(c.reg_read(a.UC_ARM_REG_SP),28))

    def store(self,c,access,address,size,value,_):
        if self.phase=="preset" and RESULT<=address<address+size<=RESULT+28:
            self.writes.append((address-RESULT,size,value&((1<<(8*size))-1)))
            return
        if m.SP-512<=address<address+size<=m.SP:
            return
        if self.phase=="install":
            assert m.CONFIG+8<=address<address+size<=m.CONFIG+8+COPY_SIZE
            for i,byte in enumerate((value&((1<<(8*size))-1)).to_bytes(size,"little")):
                self.writes.append((address-m.CONFIG-8+i,byte))
            return
        assert self.phase=="resolver" and m.OUT+8<=address<address+size<=m.OUT+36

    def begin(self,phase,registers):
        c=self.c
        self.phase=phase
        self.calls,self.writes=[],[]
        self.stack_args=None
        c.mem_write(m.STACK,b"\x54"*4096)
        c.reg_write(a.UC_ARM_REG_CPSR,0x33)
        c.reg_write(a.UC_ARM_REG_FPSCR,0)
        for i,r in enumerate(m.REG):
            c.reg_write(r,registers.get(i,0x25900000+i))

    def check_saved(self,sp):
        assert self.c.reg_read(a.UC_ARM_REG_SP)==sp
        assert tuple(self.c.reg_read(r) for r in m.REG[4:12])==tuple(0x25900000+i for i in range(4,12))

    def install(self,block,location,distinguish_every_byte=False):
        c=self.c
        assert len(block)==COPY_SIZE and location%4==0
        source=bytearray(b"\x69"*4096)
        source[location:location+COPY_SIZE]=block
        c.mem_write(SOURCE,bytes(source))
        before=bytearray(c.mem_read(m.CONFIG-4,OBJECT_SIZE+8))
        if distinguish_every_byte:
            seeded=bytes(v^255 for v in block)
            c.mem_write(m.CONFIG+8,seeded)
            before[12:12+COPY_SIZE]=seeded
            assert c.mem_read(m.CONFIG-4,len(before))==before
            assert all(prior!=new for prior,new in zip(seeded,block,strict=True))
        destination=bytearray(before)
        destination[12:12+COPY_SIZE]=block
        self.begin("install",{0:m.CONFIG,1:SOURCE+location})
        c.mem_protect(m.CONFIG&-4096,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        self.run(self.word(self.word(m.CONFIG)+8),m.RET)
        c.mem_protect(m.CONFIG&-4096,8192,u.UC_PROT_READ)
        assert c.reg_read(m.REG[0])==m.CONFIG+8
        self.check_saved(m.SP)
        assert c.mem_read(m.CONFIG-4,len(destination))==destination
        assert c.mem_read(SOURCE,4096)==source
        assert c.mem_read(m.SP,64)==b"\x54"*64 and c.mem_read(m.STACK,64)==b"\x54"*64
        if self.observed:
            assert [(pc,args[:3]) for pc,args in self.calls]==[
                (INSTALL,(m.CONFIG,SOURCE+location,0x25900002)),
                (COPY,(m.CONFIG+8,SOURCE+location,COPY_SIZE))]
            assert self.writes==list(enumerate(block))
        return bytes(destination)

    def preset(self,selector,expected_config):
        c=self.c
        self.begin("preset",{0:WRAPPER,1:m.OUT+8,2:m.DIM})
        record=pack("<4I",0x54545454,m.CONFIG,0x65656565,0x76767676)
        c.mem_write(WRAPPER,record)
        c.mem_write(SELECTOR,bytes((selector,)))
        expected,details,writes=preset_model(selector,b"\x54"*28)
        self.run(CALLER,RESUME)
        assert c.reg_read(m.REG[0])==RESULT and c.reg_read(a.UC_ARM_REG_SP)==m.SP-0x40
        assert c.reg_read(m.REG[4])==WRAPPER
        assert c.mem_read(RESULT,28)==expected
        assert c.mem_read(RESULT+28,4)==b"\x54"*4
        assert c.mem_read(m.SP-20,20)==pack("<5I",*(0x25900000+i for i in range(4,8)),m.RET|1)
        assert c.mem_read(m.STACK,64)==b"\x54"*64
        assert c.mem_read(WRAPPER,16)==record and c.mem_read(SELECTOR,1)==bytes((selector,))
        assert c.mem_read(m.CONFIG-4,len(expected_config))==expected_config
        if self.observed:
            mode,x,y,width,height=details
            assert [(pc,args[:2]) for pc,args in self.calls]==[
                (CALL,(RESULT,m.CONFIG)),(PRESET,(RESULT,m.CONFIG)),
                (SELECT,(m.CONFIG,m.CONFIG)),(BUILD,(RESULT,mode))]
            assert self.calls[-1][1][2:]==(0,x)
            assert self.stack_args==(y,width,height,0,0,0,1)
            assert self.writes==list(writes)
        return expected

    def resolve(self,desc,dimensions,override,configuration):
        c=self.c
        self.begin("resolver",{0:m.OUT+8,1:m.RESOLVER,2:m.DIM,3:override})
        field=pack("<IHH",0xa5a5a5a5,*dimensions)
        c.mem_write(m.DIM,field)
        c.mem_write(m.OUT,b"\xbd"*4096)
        mode,x,y,submode,selector=desc
        expected=m.rectangle(mode,selector,submode,dimensions,(x,y),override)
        self.gets.clear()
        self.predicates.clear()
        self.run(self.method,m.RET)
        assert c.reg_read(m.REG[0])==m.OUT+8
        self.check_saved(m.SP)
        assert c.mem_read(m.OUT,4096)==b"\xbd"*8+expected+b"\xbd"*(4096-36)
        assert c.mem_read(m.DIM,len(field))==field
        assert c.mem_read(m.CONFIG-4,len(configuration))==configuration
        assert self.word(m.RESOLVER)==m.RTABLE and self.word(m.RESOLVER+4)==m.CONFIG
        if self.observed:
            gets=[0x63b03ece]
            if mode in (3,5):
                gets.append(0x63d9af48)
            if override:
                gets.append(0x63d9af90)
            assert self.gets==gets
            assert self.predicates==([int(mode in (1,3,5,12))] if override else [])
        return expected


def audit(image,index):
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    rows={}
    assert word(image,SELECT_SLOT)+2==SELECTOR
    assert (word(image,0x63b00e5c)+0x63b00e58+word(image,0x63b00e60))&0xffffffff==SELECT_SLOT
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for entry,key,size,end in ROWS:
            assert db.execute("select va,size,region,origins from function where va between ? and ?",(entry,key|1)).fetchall()==[(key,size,"code","prologue")]
            body=image[entry-m.BASE:end-m.BASE]
            blob=image[key-m.BASE:key-m.BASE+size]
            assert image.count(blob)==image.count(body)==1
            rows[hex(key)]={"entry":hex(entry),"index_size":size,
                            "row_sha256":sha256(blob).hexdigest(),"body_sha256":sha256(body).hexdigest()}
        assert db.execute("select va,size from function where va=?",(CALLER,)).fetchall()==[(CALLER,46)]
        assert db.execute("select site_va,caller_va from call_edge where callee_va=?",(CALLER,)).fetchall()==[(0x63b03a94,0x63b03a6c)]
        assert db.execute("select site_va from call_edge where callee_va in (?,?)",(INSTALL,PRESET)).fetchall()==[]
    ops=[(x.mnemonic,x.op_str) for x in md.disasm(image[0x63d9aea0-m.BASE:RESUME-m.BASE],0x63d9aea0)]
    assert ops==[("ldr","r3, [r1]"),("ldr","r3, [r3, #0x5c]"),("blx","r3")]
    return rows


def verify(image,index):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    rows=audit(image,index)
    observed,control=(Machine(image,flag) for flag in (True,False))
    assert observed.config==control.config
    modes=((0,0,0),(1,0,0),(3,0,0),(3,1,0),(5,2,0),(5,3,0),
           *((11,0,j) for j in range(9)),(12,0,0),(255,0,8))
    counts=Counter()
    digest=sha256()
    for i,((mode,sub,grid),dim,override,preset) in enumerate(product(
        modes,((640,480),(641,479),(3840,1080)),(0,1,0x10000),(0,1,2,3,128,255)
    )):
        center=((61*i+77)&65535,(47*i+83)&65535)
        install=payload(observed.config,mode,sub,grid,center)
        scenario=[]
        for vm in (observed,control):
            state=vm.install(install,4*(i%4),i==0)
            stage=vm.preset(preset,state)
            desc=(mode,*center,sub,grid)
            scenario.append((state,stage,vm.resolve(desc,dim,override,state)))
        assert scenario[0]==scenario[1]
        for output in scenario[0]:
            digest.update(output)
        counts.update(installer_returns=1,preset_returns=1,resolver_returns=1,hook_free_cases=1,
                      fully_discriminating_cases=int(i==0))
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for entry,key,n,end in ROWS:
        expected={i.address for i in md.disasm(image[entry-m.BASE:end-m.BASE],entry)}
        assert observed.visited[entry]==expected,sorted(map(hex,expected-observed.visited[entry]))
        rows[hex(key)]["ordinary_starts"]=len(expected)
    return dict(image=IMAGE_SHA256,index=logical,rows=rows,counts=dict(counts),case_sha256=digest.hexdigest())


if __name__=="__main__":
    image_path,index_path=sys.argv[1:]
    print(json.dumps(verify(Path(image_path).read_bytes(),index_path),indent=2,sort_keys=True))
```
