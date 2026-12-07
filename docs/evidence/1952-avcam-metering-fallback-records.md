# E1952 — Metering fallback records and dimension scaling

The ILCE-6400 v2.00 ORIL image has base `0x635c6000`, size 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The four entries use ordinary numeric fields and disjoint, aligned private records. E1948 identified the metering-region fallback as an exclusive stop. Here the original fallback and each of the other three routines execute through their native return.

| Entry | Indexed bytes | Complete native returns | Local contract |
| --- | ---: | ---: | --- |
| `0x63d9964e` | 80 | 87 | Select and populate one of three fallback records |
| `0x63d9969e` | 52 | 348 | Append a fallback record to a caller-provided array |
| `0x63d9af08` | 46 | 64 | Initialize a 1280-by-960 record with the supplied center |
| `0x63d9aee2` | 38 | 331 | Scale a halfword dimension against a reference height of 480 |

## Fallback slot and append

At both direct calls from the E1948 region owner, the original fallback takes a destination pointer, a record context and an unsigned index. It computes the index modulo three with the stock unsigned divider. Let `s = 368 + (index % 3)`. The original copies the first 25 bytes from `context + 0x50` to `context + 0x50 + 28*s`, then writes `s` at offset 4 in the selected record. This first copy includes the byte at offset 19 and leaves offsets 25–27 untouched. A second original helper copies ten fields into the caller's destination, preserving its byte at offset 19 and its final three bytes. The routine returns the destination pointer. The 87 unsigned inputs include all three remainders and both sides of the signed-word boundary.

The append routine reads a byte count and an array base from offset 4 in its control record. It calls the same fallback using an original stack temporary and copies 25 bytes to `base + 28*count`. It then increments the count as a byte. At count 255 the replay supplies an allocated 256th record and observes the count return to zero. The temporary's byte at offset 19 keeps its previous stack value and the append bulk copy carries that byte into the array. The verifier varies the initial stack bytes and checks this explicitly. At return r0 contains the little-endian word at temporary offsets 16–19. The numerical meaning of that word to a caller is unspecified.

## Fixed frame and dimension scale

The fixed-frame initializer calls the E1948 ten-field constructor. It retains the low halfwords of the two incoming center coordinates, sets the extent to 1280 by 960 and sets the remaining defined fields to zero. The native code preserves padding and returns the output pointer. Its direct caller at `0x63b03edc` passes half the two original descriptor dimensions.

The dimension scaler reads an unsigned halfword at record offset 6. Its caller supplies another unsigned halfword as the scaling dimension. With round-to-nearest binary32 arithmetic, the original divides the supplied dimension by the stock literal `480.0`, multiplies the resulting binary32 value by the record halfword, truncates to an unsigned integer and returns the low halfword. All 331 cases leave the record untouched. In 22 cases the native result differs from doing the multiply and divide in exact integer arithmetic before truncation.

## Verification

The four local contracts support SPEC_READY for the declared input records. No claim about physical metering or dynamic calibration follows from these private inputs. Every case checks the original return address, restored stack and saved general registers. The write trace distinguishes bulk record copying from field-by-field copying. The two independently unpacked images produced identical receipts with SHA-256 `3c59304aef95ba48317181242aa7c12e4931c47a96d4fe567530a49fcbf3c344`.

Save the Python blocks as `verify.py` and `membership.py` under `PACKET`. Use Unicorn 2.1.4 and Capstone 5.0.7 from the repository root. A fresh index can be built with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/round23-index`. Set `AVCAM_INDEX` to the resulting `avcam_map.sqlite`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > repeat.json
cmp receipt.json repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Replay four original metering-record routines using aligned private arrays."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
import json
import random
import sys

import unicorn
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FALLBACK, APPEND = 0x63d9964e, 0x63d9969e
FRAME, SCALE = 0x63d9af08, 0x63d9aee2
DIV, DIVREM, COPY, BUILD, RATIO = 0x635d9b28, 0x635d9d84, 0x63d98056, 0x63d989b8, 0x63b03e60
LITERAL = 0x63b03e78
CODE = ((FALLBACK,APPEND),(APPEND,0x63d996d2),(FRAME,0x63d9af36),(SCALE,FRAME),
        (DIV,0x635d9d7a),(DIVREM,0x635d9d9e),(COPY,0x63d98080),
        (BUILD,0x63d989f4),(RATIO,0x63b03e76))
STACK, CTX, OUT_PAGE, CONTROL, ROWS, RET = (0x11000000+i*0x10000 for i in range(6))
PRIVATE = ((STACK,4096),(CTX,0x3000),(OUT_PAGE,4096),(CONTROL,4096),(ROWS,0x2000))
OUT = OUT_PAGE + 0x80
SP = STACK + 0xc00
REG = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
FIELDS = ((0,4),(4,4),(8,2),(10,2),(12,2),(14,2),(16,2),(18,1),(20,4),(24,1))
SAVED = tuple(0x93001040+i for i in range(8))
MASK = 0xffffffff

def binary32(value):
    return unpack("<f",pack("<f",value))[0]

def execute(image, entry, regs, initial, allowed_reads, stack_fill=0x6e):
    cpu = unicorn.Uc(unicorn.UC_ARCH_ARM,unicorn.UC_MODE_THUMB)
    for page in sorted({a&~4095 for low,high in CODE for a in range(low&~4095,high,4096)}):
        cpu.mem_map(page,4096,unicorn.UC_PROT_READ|unicorn.UC_PROT_EXEC)
        cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    for addr,size in PRIVATE:
        cpu.mem_map(addr,size,unicorn.UC_PROT_READ|unicorn.UC_PROT_WRITE)
    cpu.mem_write(STACK,bytes([stack_fill])*4096)
    for addr,value in initial:
        cpu.mem_write(addr,bytes(value))
    for reg,value in zip(REG,(*regs,*SAVED),strict=True):
        cpu.reg_write(reg,value)
    cpu.reg_write(arm.UC_ARM_REG_SP,SP)
    cpu.reg_write(arm.UC_ARM_REG_LR,RET|1)
    cpu.reg_write(arm.UC_ARM_REG_FPEXC,0x40000000)
    stores,edges = [], []
    def instruction(vm, pc, size, data):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),hex(pc)
        if pc in (FALLBACK,DIVREM,DIV,COPY,BUILD,RATIO):
            edges.append(pc)
    def access(vm, kind, address, size, value, data):
        if STACK<=address<address+size<=STACK+4096:
            return
        if kind==unicorn.UC_MEM_READ:
            assert any(lo<=address<address+size<=hi for lo,hi in allowed_reads),(hex(address),size)
        else:
            stores.append((address,size))
    cpu.hook_add(unicorn.UC_HOOK_CODE,instruction)
    cpu.hook_add(unicorn.UC_HOOK_MEM_READ|unicorn.UC_HOOK_MEM_WRITE,access)
    cpu.emu_start(entry|1,RET,count=600)
    assert cpu.reg_read(arm.UC_ARM_REG_PC)==RET and cpu.reg_read(arm.UC_ARM_REG_SP)==SP
    assert tuple(cpu.reg_read(r) for r in REG[4:])==SAVED
    return cpu,stores,edges

def bank_case(image, index, count, seed):
    source = random.Random(seed).randbytes(28)
    slot = 368+index%3
    target = CTX+0x50+28*slot
    origin = CTX+0x50
    copied = bytearray(source[:25]+b"\x95"*3)
    copied[4:8] = pack("<I",slot)
    out = bytearray(b"\xab"*28)
    for offset,size in FIELDS:
        out[offset:offset+size]=copied[offset:offset+size]
    initial=[(origin,source),(target-4,b"\x95"*36),(OUT-4,b"\xab"*36)]
    reads=[(origin,origin+28),(target,target+25)]
    if count is None:
        entry,regs=FALLBACK,(OUT,CTX,index,0)
    else:
        dest=ROWS+28*count
        initial.extend(((CONTROL,pack("<B3xI",count,ROWS)),(dest,b"\x3c"*28)))
        reads.append((CONTROL,CONTROL+8))
        entry,regs=APPEND,(CTX,CONTROL,index,0)
    stack_fill=(13*seed)&255
    cpu,stores,edges=execute(image,entry,regs,initial,reads,stack_fill)
    bulk=[(offset,4) for offset in range(0,24,4)]+[(24,1)]
    expected_stores=[(target+o,n) for o,n in bulk]+[(target+4,4)]
    assert bytes(cpu.mem_read(origin,28))==source
    assert bytes(cpu.mem_read(target-4,36))==b"\x95"*4+copied+b"\x95"*4
    assert edges==[FALLBACK,DIVREM,DIV,COPY]
    if count is None:
        assert cpu.reg_read(REG[0])==OUT
        assert bytes(cpu.mem_read(OUT-4,36))==b"\xab"*4+out+b"\xab"*4
        expected_stores.extend((OUT+o,n) for o,n in FIELDS)
    else:
        # The byte at offset 19 in the temporary record initially contains stack data.
        out[19]=stack_fill
        assert cpu.reg_read(REG[0])==int.from_bytes(out[16:20],"little")
        assert bytes(cpu.mem_read(dest,28))==out[:25]+b"\x3c"*3
        assert bytes(cpu.mem_read(CONTROL,8))==pack("<B3xI",(count+1)&255,ROWS)
        expected_stores.extend([(dest+o,n) for o,n in bulk]+[(CONTROL,1)])
    assert stores==expected_stores
    return (hex(entry),index,count,slot,bytes(copied).hex(),out[:25].hex())

def frame_case(image,x,y):
    cpu,stores,edges=execute(image,FRAME,(OUT,0x782134,x,y),[(OUT-4,b"\xab"*36)],[])
    out=bytearray(b"\xab"*28)
    out[:19]=pack("<IIHHHHHB",0,0,x&65535,y&65535,1280,960,0,0)
    out[20:25]=bytes(5)
    assert bytes(cpu.mem_read(OUT-4,36))==b"\xab"*4+out+b"\xab"*4
    order=(8,16,0,4,10,12,14,18,20,24)
    assert stores==[(OUT+i,dict(FIELDS)[i]) for i in order]
    assert cpu.reg_read(REG[0])==OUT and edges==[BUILD]
    return (hex(FRAME),x,y,out.hex())

def scale_case(image,source,dimension):
    record=pack("<HHHH",0x3412,0x9678,0xedab,source)
    result=int(binary32(source*binary32(dimension/480.0)))&65535
    cpu,stores,edges=execute(image,SCALE,(CONTROL,dimension,0,0),[(CONTROL,record)],
                             [(CONTROL+6,CONTROL+8),(LITERAL,LITERAL+4)])
    assert cpu.reg_read(REG[0])==result and not stores and edges==[RATIO]
    return (hex(SCALE),source,dimension,result)

def run(image):
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert unpack("<f",image[LITERAL-BASE:LITERAL-BASE+4])==(480.0,)
    rng=random.Random(2304)
    cases=[]
    indices=[0,1,2,3,366,367,368,369,399,400,401,65535,0x7fffffff,0x80000000,MASK]
    indices.extend(rng.getrandbits(32) for _ in range(72))
    for number,i in enumerate(indices):
        for count in (None,0,19,254,255):
            cases.append(bank_case(image,i,count,number+71))
    for x in (0,1,639,1280,65535,65536,0x12345678,MASK):
        for y in (0,1,479,960,65535,65536,0x87654321,MASK):
            cases.append(frame_case(image,x,y))
    scale_inputs=[(a,b) for a in (0,1,7,239,480,960,65534,65535)
                  for b in (0,1,239,479,480,481,960,65534,65535)]
    scale_inputs.extend((rng.randrange(65536),rng.randrange(65536)) for _ in range(256))
    scale_inputs.extend(((60000,23333),(65535,48000),(65520,52752)))
    for a,b in scale_inputs:
        cases.append(scale_case(image,a,b))
    differs=sum(row[3]!=(((row[1]*row[2])//480)&65535) for row in cases if row[0]==hex(SCALE))
    assert differs>0
    return {"image_sha256":SHA,"cases":len(cases),"complete_returns":dict(Counter(c[0] for c in cases)),
            "single_precision_differences_from_integer_ratio":differs,
            "order_sha256":sha256(json.dumps(cases,separators=(",",":")).encode()).hexdigest()}

if __name__=="__main__":
    print(json.dumps(run(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Verify stock S9R metering bank entries and their indexed calls."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
from struct import unpack
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ROWS = {0x63d9964e:80,0x63d9969e:52,0x63d9af08:46,0x63d9aee2:38}
INCOMING = (
    (0x63b0252a,0x63b02334,0x63d9964e),
    (0x63b02546,0x63b02334,0x63d9964e),
    (0x63d996b6,0x63d9969e,0x63d9964e),
    (0x63d99954,0x63d997aa,0x63d9969e),
    (0x63b03edc,0x63b03eb8,0x63d9af08),
    (0x63b03f40,0x63b03eb8,0x63d9af08),
    (0x63b03f82,0x63b03eb8,0x63d9af08),
    (0x63d9af58,0x63d9af36,0x63d9af08),
    (0x63b03f72,0x63b03eb8,0x63d9aee2),
    (0x63d9af4c,0x63d9af36,0x63d9aee2),
)
CHILDREN = (
    (0x63d9965e,0x63d9964e,0x635d9d84),
    (0x635d9d8c,0x635d9d88,0x635d9b28),  # Indexed nested prologue inside the divrem helper.
    (0x63d99694,0x63d9964e,0x63d98056),
    (0x63d9af2c,0x63d9af08,0x63d989b8),
    (0x63d9aee6,0x63d9aee2,0x63b03e60),
)
LITERAL = 0x63b03e78
LOAD = 0x63b03e64


def main():
    image_path,index_path,*ledgers = map(Path,sys.argv[1:])
    image = image_path.read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA

    def original(address,size):
        return image[address-BASE:address-BASE+size]

    db = sqlite3.connect(index_path.resolve().as_uri()+"?mode=ro",uri=True)
    signals = avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58_144
    owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
    for entry,size in ROWS.items():
        assert owners.get(entry,"9R") == "9R"
        assert db.execute("select size,region,origins from function where va=?",(entry,)).fetchall() == [
            (size,"code","prologue")]
        measured = set(db.execute(
            "select site_va,caller_va,callee_va from call_edge where callee_va=? and kind='bl'",(entry,)))
        assert measured == {edge for edge in INCOMING if edge[2] == entry}

    decoder = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for site,caller,target in INCOMING+CHILDREN:
        assert db.execute(
            "select kind from call_edge where site_va=? and caller_va=? and callee_va=?",
            (site,caller,target)).fetchall() == [("bl",)]
        ins, = decoder.disasm(original(site,4),site)
        assert (ins.mnemonic,int(ins.op_str[1:],0)) == ("bl",target)
    load, divide = [next(decoder.disasm(original(p,4),p)) for p in (LOAD,0x63b03e6c)]
    assert (load.mnemonic,load.op_str) == ("vldr","s15, [pc, #0x10]")
    assert ((LOAD+4)&~3)+0x10 == LITERAL
    assert (divide.mnemonic,divide.op_str) == ("vdiv.f32","s13, s14, s15")
    assert unpack("<f",original(LITERAL,4)) == (480.0,)

    pattern = re.compile("|".join(
        fr"(?<![0-9a-f])(?:0x)?{v:08x}(?![0-9a-f])|(?<![0-9]){v}(?![0-9])"
        for v in ROWS),re.I)
    for ledger in ledgers:
        assert not pattern.search(ledger.read_text()),ledger
    print(json.dumps({
        "image_sha256":SHA,"denominator":58144,"shard":"9R",
        "indexed_rows":{hex(va):size for va,size in ROWS.items()},
        "incoming_bl_edges":[[hex(v) for v in edge] for edge in INCOMING],
        "child_bl_edges":[[hex(v) for v in edge] for edge in CHILDREN],
        "scale":{"load":hex(LOAD),"literal":hex(LITERAL),"binary32":480.0},
        "checked_ledgers":len(ledgers),
    },indent=2))


if __name__ == "__main__":
    main()
```
