# E1885 — Still-image sample units, picture records and axis scales

The original ILCE-6400 v2.00 ORIL contains 16,674,456 bytes at `0x635c6000` and has SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index contains 58,144 rows. The SQLite file used here has SHA-256 `c441291adff17925a9efb63a2a77aa46f953e00dccfea8cd541ba124a2b193be`.

| S9R entry | Indexed bytes | Original provenance | Complete calls |
| --- | ---: | --- | ---: |
| `0x63c66d5c` | 174 | Calls at `0x636b289e` and `0x636b2a42` from `ModuleDecodeJpeg` and `ModuleDecodeJpegRss` methods, respectively. Original odd method pointers are in slots `0x644e9c70` and `0x644e9c90`. | 24 |
| `0x63c66f26` | 92 | `ModuleDecodeJpegSimple` slot `0x644e9cbc` | 12 |
| `0x63c709cc` | 132 | `ModuleSplitDecodeResize` slot `0x644ea2a4` | 15 |

The replays call the exact original entries on disjoint aligned RAM records and a private aligned stack. All return zero through their original epilogues and restore SP and r4–r11. Each fixture compares the full object and the byte coverage and multiplicity of every non-stack load and store. The stack is confined to per-method workspace bounds. Execution and original data paths are independently allowlisted. The local contracts support SPEC_READY in the stated positive-dimension domain.

## Convert rectangle extents into sampling units

`0x63c66d5c` reads unsigned object halfwords x, y, width, height, base x and base y at +0xb4 through +0xbe. The unit is the u16 at +0xc8. With a positive unit and coordinate differences x−base x and y−base y nonnegative, it computes the ceilings of width and height divided by the unit and writes them at +0x90/+0x92. It independently divides the coordinate differences with integer truncation and writes those quotients at +0x8c/+0x8e. It writes the sum of the extent ceiling and the corresponding coordinate quotient at +0x88/+0x8a. The fixture includes exact and nonexact divisions, unit one and non-power-of-two units. Outputs fit u16 in the admitted domain. The native ModuleMath temporary and native integer division execute in each case.

The method writes the address of the object's own +0x38 region at +4. From the input record in r1 it copies source words +4/+0x10/+0x18 to object +8/+0xc/+0x10, respectively. Of the source word at +0x1c, its low halfword and following byte go to +0x14/+0x16. It copies the source halfword at +0x24 to +0x18 and the five words from +0x28 through +0x38 to +0x1c through +0x2c.

## Copy the simple still-image picture record

`0x63c66f26` takes the source record address from r1+4. The original transfers 124 bytes from that record to object +0x38: 68 bytes via the native RAM copy, 24 inline rectangle bytes, and eight individual words. The link is read twice. The verifier uses source records with distinct bytes and confirms the exact destination span and full-object preservation elsewhere.

## Compute resize scales and return through the native record delegate

`0x63c709cc` takes the source record address from r1+4. It divides unsigned source halfwords +0x58/+0x5a by unsigned link halfwords +0xc/+0xe, respectively, and stores the binary32 quotients at object +0x388/+0x38c. Admitted dimensions are positive u16. FPSCR is zero and VFP is enabled. The fixtures distinguish the axes and binary32 rounding and exercise both ratios below and above one, including a zero truncated pixel count with a positive scale.

With the exact `ModuleSplitDecodeResize` table address point at object +0, the normal scale branch invokes slot +0x1c and returns zero after the native delegate `0x63c7093e`. The verifier allows this original target only and checks both of its forwarded arguments. For object u16 height at +0x8a greater than twice the pad (21 when word +0xcc equals one, 13 otherwise), the delegate copies the 24 source bytes, widens its two rectangle fields, writes pad and height, multiplies the unpadded height by the vertical scale in binary32, truncates it to a fitting u32 pixel count, and divides the resulting binary32 count by that scale. The fixture checks all of these writes and the complete return. E1874 already credits that delegate and uses `0x63c709cc` only as the end address of its code window. This record proposes the separate 132-byte parent entry for the first time. No claim extends to other table targets, nonpositive dimensions or execution of a decoder.

## Reproduction

Use Python, Unicorn 2.1.4 and Capstone 5.0.7. The membership script uses the project shard rules and accepts optional prior ledger paths after the database.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

The two 51-call receipts match SHA-256 `06a6dc0686b554db3800b4291d628c6c192b66dae37e3cc34158e5ae42682e3b`. Exact ledgers were checked against upstream `c409af8` and its successor `16ac893`, plus #297 `b5edd193` and #299 `a187e7c`. None credits these exact entries.

### verify.py

```python
"""Replay three original still-image rectangle setup routines."""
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
           calls=(),stack_bytes=0):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
    pages={}
    writes=[]
    reads=[]
    observed=[]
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
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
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

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.emu_start(entry|1,RET,count=limit)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
    assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,reads,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


from collections import Counter
from struct import pack_into

UNITS, SIMPLE, SCALE = 0x63C66D5C, 0x63C66F26, 0x63C709CC
SAVED = {r: 0x78534500 + r for r in range(4, 12)}
MATH = ((0x636B4704, 0x636B4712), (0x636B471C, 0x636B472A))
TABLE = ((0x636B4714, 0x636B471C), (0x636B472C, 0x636B4734), (0x645A68AC, 0x645A68B0))


def spans(offsets):
    return Counter(i for start, size in offsets for i in range(start, start + size))


def check(result, expected, reads, writes, last, returned=0):
    value, stores, loads, calls, pcs, (actual,), regs = result
    assert value == returned and pcs[-1] == last and regs[4:12] == tuple(SAVED.values())
    assert actual == expected
    assert spans(loads) == spans(reads), (hex(last), sorted(loads), sorted(reads))
    assert spans((p - DEST, n) for p, n, _ in stores) == spans(writes)
    return [len(loads), len(stores), len(pcs), sha256(actual).hexdigest()], calls


def unit_cases():
    out = []
    for scale in (1, 2, 3, 8, 16, 31):
        for x, y, w, h, bx, by in ((0, 0, 1, 1, 0, 0), (31, 25, 640, 481, 16, 8),
                                  (17, 32, 15, 16, 16, 32), (65000, 64000, 255, 257, 64000, 63000)):
            object_record = bytearray(b"\xa5" * 0x100)
            source = bytes((i * 31 + scale) & 255 for i in range(0x40))
            pack_into("<6H", object_record, 0xB4, x, y, w, h, bx, by)
            pack_into("<H", object_record, 0xC8, scale)
            expected = object_record[:]
            ceil_w, ceil_h = -(-w // scale), -(-h // scale)
            dx, dy = (x - bx) // scale, (y - by) // scale
            pack_into("<I", expected, 4, DEST + 0x38)
            pack_into("<6H", expected, 0x88, ceil_w + dx, ceil_h + dy, dx, dy, ceil_w, ceil_h)
            fields = ((4,8,4), (0x10,0xC,4), (0x18,0x10,4), (0x1C,0x14,3), (0x24,0x18,2),
                      *((p, p - 0xC, 4) for p in range(0x28, 0x3C, 4)))
            for src, dest, n in fields:
                expected[dest:dest+n] = source[src:src+n]
            result = replay(UNITS, {**SAVED, 0:DEST, 1:SRC_ALIAS},
                ((UNITS, 0x63C66E0A), (0x63C66D4C, UNITS), (0x635D9DA0, 0x635DA022), *MATH),
                readonly=((SRC_ALIAS, SRC_ALIAS+len(source)),), scratch=((DEST, DEST+len(expected)),),
                original=TABLE, staged=((SRC_ALIAS,source),(DEST,object_record)), limit=2200, stack_bytes=48)
            reads = [(DEST+p,2) for p in (0xB4,0xB6,0xB8,0xBA,0xBC,0xBE,0xC8)]
            reads += [(SRC_ALIAS+p, 4 if p == 0x1C else n) for p,_,n in fields]
            reads += [(p,hi-p) for p,hi in TABLE]
            reads.append((0x645A68AC,4))
            got,_ = check(result, expected, reads, [(4,4),(0x88,12)]+[(d,n) for _,d,n in fields], 0x63C66E06)
            out.append([scale,x,y,w,h,bx,by,*got])
    return out


SRC_ALIAS = A


def copy_cases():
    out = []
    for seed in range(12):
        source = bytes((i * 29 + seed * 41) & 255 for i in range(0x7C))
        obj = bytearray(b"\x9d" * 0x100)
        expected = obj[:]
        expected[0x38:0xB4] = source
        result = replay(SIMPLE, {**SAVED,0:DEST,1:B},
            ((SIMPLE,0x63C66F82),(0x63AB8098,0x63AB8200)),
            readonly=((A,A+len(source)),(B+4,B+8)), scratch=((DEST,DEST+len(obj)),),
            staged=((A,source),(B+4,pack("<I",A)),(DEST,obj)), stack_bytes=64,limit=500)
        got,_ = check(result,expected,[(A,len(source)),(B+4,4),(B+4,4)],[(0x38,len(source))],0x63C66F80)
        out.append([seed,*got])
    return out


def f32(x):
    return unpack_from("<f", pack("<f", x))[0]


def scale_cases():
    out = []
    for mode in (0,1,2):
        for source_w, source_h, dest_w, dest_h, height in (
                (740, 555, 640, 480, 420), (641, 479, 643, 481, 276),
                (1, 1, 65535, 65535, 99), (65535, 65534, 32767, 64511, 1024),
                (65535, 65534, 1, 1, 121)):
            src = bytearray((i * 9 + 7) & 255 for i in range(0x5C))
            pack_into("<2H",src,0x58,source_w,source_h)
            link = bytearray(16)
            pack_into("<I",link,4,A)
            pack_into("<2H",link,12,dest_w,dest_h)
            obj=bytearray(b"\x9d"*0x400)
            pack_into("<I",obj,0,0x644EA280)
            pack_into("<H",obj,0x8A,height)
            pack_into("<I",obj,0xCC,mode)
            expected=obj[:]
            sx,sy=f32(source_w/dest_w),f32(source_h/dest_h)
            pack_into("<2f",expected,0x388,sx,sy)
            pad=(16 if mode==1 else 8)+5
            pixels=int(f32(f32(height-2*pad)*sy))
            recovered=f32(f32(pixels)/sy)
            pack_into("<If",expected,0x378,pixels,recovered)
            pack_into("<2H",expected,0x3B2,pad,height)
            expected[0xFC:0x114]=expected[0x114:0x12C]=src[0x44:0x5C]
            pack_into("<2I",expected,0x134,source_h,unpack_from("<H",src,0x56)[0])
            result=replay(SCALE,{**SAVED,0:DEST,1:B},
                ((SCALE,0x63C70A22),(0x63C70A44,0x63C70A50),(0x63C7093E,SCALE),(0x63C66C38,0x63C66C4C)),
                readonly=((A+0x44,A+0x5C),(B+4,B+8),(B+12,B+16)),scratch=((DEST,DEST+len(obj)),),
                original=((0x644EA29C,0x644EA2A0),),
                staged=((A+0x44,src[0x44:]),(B+4,link[4:]),(DEST,obj)),
                stack_bytes=72,limit=300,calls=(0x63C7093E,))
            reads=[(B+4,4),(B+12,4),(A+0x58,4),(DEST,4),(0x644EA29C,4),
                   (B+4,4),(A+0x44,24),(DEST+0x114,24),(DEST+0x112,2),(DEST+0x10E,2),
                   (DEST+0xCC,4),(DEST+0x8A,2),(DEST+0x38C,4)]
            got,calls=check(result,expected,reads,[(0x388,8),(0xFC,48),(0x134,8),(0x378,8),(0x3B2,4)],0x63C70A4E)
            assert len(calls)==1 and calls[0][1][:2]==(DEST,B)
            out.append([mode,source_w,source_h,dest_w,dest_h,height,*got])
    return out


if __name__ == "__main__":
    print(json.dumps({"image_sha256":SHA,"units":unit_cases(),"copies":copy_cases(),"scales":scale_cases()},indent=2))
```

### membership.py

```python
"""Check indexed ownership and original class/call provenance."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE = 0x635C6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS = ((0x63C66D5C, 174), (0x63C66F26, 92), (0x63C709CC, 132))
SLOTS = (
    (0x644E9C60, 0x644E9C70, 0x636B2820, b"16ModuleDecodeJpeg"),
    (0x644E9C80, 0x644E9C90, 0x636B29B8, b"19ModuleDecodeJpegRss"),
    (0x644E9CA0, 0x644E9CBC, 0x63C66F26, b"22ModuleDecodeJpegSimple"),
    (0x644EA278, 0x644EA2A4, 0x63C709CC, b"23ModuleSplitDecodeResize"),
    (0x644EA278, 0x644EA29C, 0x63C7093E, b"23ModuleSplitDecodeResize"),
)
CALLS = ((0x636B289E, 0x636B2820), (0x636B2A42, 0x636B29B8))


def main():
    image = Path(sys.argv[1]).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    database = Path(sys.argv[2]).resolve()
    db = sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)
    signals = avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
    owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)

    def word(address):
        return unpack_from("<I", image, address - BASE)[0]

    for entry, size in ROWS:
        assert owners.get(entry, "9R") == "9R"
        assert db.execute("SELECT size, region, origins FROM function WHERE va=?", (entry,)).fetchall() == [
            (size, "code", "prologue")
        ]
    for header, slot, target, name in SLOTS:
        assert word(header) == 0 and word(slot) == target | 1
        name_offset = word(word(header + 4) + 4) - BASE
        assert image[name_offset:].split(b"\0", 1)[0] == name
    disassembler = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    for site, caller in CALLS:
        assert db.execute("SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",
                          (site, caller, ROWS[0][0])).fetchall() == [("bl",)]
        insn, = disassembler.disasm(image[site - BASE:site - BASE + 4], site)
        assert insn.mnemonic == "bl" and int(insn.op_str[1:], 0) == ROWS[0][0]
    for name in sys.argv[3:]:
        ledger = Path(name).read_text().lower()
        assert all(f"{entry:08x}" not in ledger and str(entry) not in ledger for entry, _ in ROWS), name
    print(json.dumps({"denominator": 58144, "image_sha256": SHA, "index_sha256": sha256(database.read_bytes()).hexdigest(),
                      "shard": "9R", "rows": [[hex(va), size] for va, size in ROWS],
                      "slots": [[hex(header), hex(slot), hex(target), name.decode()] for header, slot, target, name in SLOTS],
                      "calls": [[hex(site), hex(caller)] for site, caller in CALLS],
                      "checked_ledgers": len(sys.argv) - 3}, indent=2))


if __name__ == "__main__":
    main()
```
