# E1993 — Lens record flags and table selectors

The ILCE-6400 v2.00 packaged ORIL image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index assigns these exact Thumb prologues to S9R. The original collector at `0x6380a8ec` issues the listed BLs and immediately writes their returned words into its output record.

Every getter calls the same original version accessor, which resolves the word at `0x642fe7dc` using the packaged pointer table. It reads photographic record data at `0x64414bc6` only when the signed version is greater than 1. The table gives the unsigned source byte, active result and inactive fallback. Destination offsets are relative to the collector's live r4 pointer.

| Entry | Bytes | Caller BL | Source offset | Active return | Fallback | Collector u32 offset |
| --- | ---: | --- | --- | --- | ---: | --- |
| `0x63839ad4` | 32 | `0x6380a8f6` | +0x02 | 1 for nonzero, otherwise 0 | 0 | +0x04 |
| `0x63839af4` | 32 | `0x6380a8fc` | +0x15 | 1 for values other than 1, otherwise 0 | 0 | +0x08 |
| `0x63839b14` | 32 | `0x6380a902` | +0x12 | 1 for nonzero, otherwise 0 | 0 | +0x0c |
| `0x63839c0c` | 32 | `0x6380a908` | +0x10 | 1 for nonzero, otherwise 0 | 1 | +0x10 |
| `0x63839c2c` | 36 | `0x6380a90e` | +0x28 | 1 for nonzero, otherwise 0 | 1 | +0x14 |
| `0x63839b34` | 48 | `0x6380a91a` | +0x00 | Map 1→1, 2→2, other→0 | 0 | +0x20 |
| `0x6383997c` | 32 | `0x6380a920` | +0x0b | 1 for nonzero, otherwise 0 | 0 | +0x24 |
| `0x63839a44` | 52 | `0x6380a92c` | +0x2c | Map 1→1, 2→2, other→0 | 0 | +0x2c |
| `0x63839a14` | 48 | `0x6380a938` | +0x2d | Map 0→0, 1→1, 2→2, other→3 | 0 | +0x30 |
| `0x63839ab0` | 36 | `0x6380a944` | +0x2b | 1 for nonzero, otherwise 0 | 0 | +0x38 |

The three lookup arrays are original u32 words at `0x63e18420`, `0x63e18418` and `0x63e1840c`, respectively. The verifier checks exact version, lens-record and applicable table reads. Version 2 covers all 256 source bytes. Five additional version words exercise the inactive branch, signed boundary and upper positive case. Each fixture runs independently from the exact getter prologue to incoming LR. A second run begins at the collector BL and stops after its native store. The checks cover the actual r0, preserved registers and stack, original store width and neighboring output bytes.

Propose SPEC_READY for these ten local numerical functions. The replay leaves the complete collector, the record producer and physical meanings of its fields outside the claim. No tag credit.

## Reproduction

Save the accompanying blocks as `verify.py` and `membership.py` in `PACKET`. Use Python, Unicorn 2.1.4 and Capstone 5.0.7 with assertions enabled. Run membership from the repository root with the corrected SQLite index. By default it checks the merged baseline and the preceding research commit. Optional additional Git revisions can follow the index. The original audit also checked the #405 leaf roster and each lens-related head through #411.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Each extraction yields 2,960 native getter returns plus 2,960 collector windows. Twin receipt SHA-256 `de5fbd553af4c499415eff63f1ecb67569f128e068c5a3dcac1411fa77649547`.

### verify.py

```python
"""Bounded stock lens-record getters and their stores in the metadata collector."""
from collections import Counter
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16674456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SOURCE, VERSION, GATE = 0x64414bc6, 0x642fe7dc, 0x63856a8c
OUT, SP, RETURN = 0x12000100, 0x12100e00, 0x12200000
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(12)]
TABLES = {0x63e1840c: (0,1,2), 0x63e18418: (1,2), 0x63e18420: (1,2)}
VERSION_CASES = (0,1,2,0x7fffffff,0x80000000,0xffffffff)

@dataclass(frozen=True)
class Field:
    entry: int
    size: int
    call: int
    destination: int
    width: int
    source: int
    operation: str
    fallback: int
    table: int = 0

FIELDS = (
    Field(0x63839ad4,32,0x6380a8f6,0x04,4,0x02,"nonzero",0),
    Field(0x63839af4,32,0x6380a8fc,0x08,4,0x15,"not_one",0),
    Field(0x63839b14,32,0x6380a902,0x0c,4,0x12,"nonzero",0),
    Field(0x63839c0c,32,0x6380a908,0x10,4,0x10,"nonzero",1),
    Field(0x63839c2c,36,0x6380a90e,0x14,4,0x28,"nonzero",1),
    Field(0x63839b34,48,0x6380a91a,0x20,4,0x00,"table_one",0,0x63e18420),
    Field(0x6383997c,32,0x6380a920,0x24,4,0x0b,"nonzero",0),
    Field(0x63839a44,52,0x6380a92c,0x2c,4,0x2c,"table_one",0,0x63e18418),
    Field(0x63839a14,48,0x6380a938,0x30,4,0x2d,"table_zero",0,0x63e1840c),
    Field(0x63839ab0,36,0x6380a944,0x38,4,0x2b,"nonzero",0),
)

def model(field,version,source):
    """Expected r0 and ordered reads of the private lens record and lookup tables."""
    active = 1 < version < 0x80000000
    offset = field.source
    value = source[offset]
    op = field.operation
    if not active:
        return (version if op=="pair_bytes" else field.fallback), []
    reads = [(SOURCE+offset,1)]
    if op == "nonzero":
        result = int(value != 0)
    elif op == "not_one":
        result = int(value != 1)
    elif op in ("table_one","table_zero"):
        index = value - int(op=="table_one")
        table = TABLES[field.table]
        if 0 <= index < len(table):
            reads.append((field.table+4*index,4))
            result = table[index]
        else:
            result = 3 if op=="table_zero" else 0
    elif op == "byte":
        result = value
    elif op == "half":
        reads = [(SOURCE+offset,2)]
        result = int.from_bytes(source[offset:offset+2],"little")
    elif op == "packed":
        reads.append((SOURCE+offset+1,2))
        result = (value<<16) | int.from_bytes(source[offset+1:offset+3],"little")
    elif op == "pair_bytes":
        reads.append((SOURCE+offset+1,1))
        result = version
    else:
        raise ValueError(op)
    return result, reads

def load_stock(path):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    image=Path(path).read_bytes()
    assert len(image)==SIZE and sha256(image).hexdigest()==SHA
    return image

class LensRecord:
    def __init__(self,image):
        self.cpu=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
        self.image=image
        self.decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
        self.windows={}
        for page in (0x63839000,0x63856000,0x6380a000,0x63ab8000):
            self.cpu.mem_map(page,4096,5)
            self.cpu.mem_write(page,image[page-BASE:page-BASE+4096])
        for page in (VERSION&~4095,SOURCE&~4095,0x645a2000,0x63e18000):
            self.cpu.mem_map(page,4096,1)
            self.cpu.mem_write(page,image[page-BASE:page-BASE+4096])
        for address,values in TABLES.items():
            assert unpack_from("<"+"I"*len(values),image,address-BASE)==values
        self.cpu.mem_map(OUT&~4095,4096,3)
        self.cpu.mem_map(SP&~4095,4096,3)
        self.cpu.hook_add(UC_HOOK_MEM_READ,self.read)
        self.cpu.hook_add(UC_HOOK_MEM_WRITE,self.write)

    def read(self,cpu,kind,addr,width,value,_):
        if SOURCE<=addr<SOURCE+64 or 0x63e1840c<=addr<0x63e18428:
            self.reads.append((addr,width))
        if addr==VERSION:
            self.versions.append(width)

    def write(self,cpu,kind,addr,width,value,_):
        if SP-80<=addr<addr+width<=SP:
            return
        assert OUT<=addr<addr+width<=OUT+160,(hex(addr),width)
        self.writes.append((addr-OUT,width,value&((1<<(8*width))-1)))

    def collector_window(self,field):
        if field in self.windows:
            return self.windows[field]
        start=field.call
        def instruction(address):
            return next(self.decoder.disasm(self.image[address-BASE:address-BASE+4],address))
        call=instruction(field.call)
        assert (call.mnemonic,call.op_str)==("bl",f"#{field.entry:#x}")
        if field.operation=="pair_bytes":
            start=field.call-4
            setup=instruction(start)
            assert (setup.mnemonic,setup.op_str)==("add.w",f"r0, r4, #{field.destination:#x}")
            stop=field.call+call.size
        else:
            store=instruction(field.call+call.size)
            assert store.mnemonic.split(".")[0]=={1:"strb",2:"strh",4:"str"}[field.width]
            assert store.op_str.startswith("r0, [r4, #")
            assert int(store.op_str.split("#")[1][:-1],0)==field.destination
            stop=store.address+store.size
        self.windows[field]=(start,stop)
        return start,stop

    def run(self,field,version,source,caller):
        cpu=self.cpu
        initial=bytes((17+19*i)%256 for i in range(176))
        cpu.mem_write(OUT-8,initial)
        cpu.mem_write(SOURCE,source)
        cpu.mem_write(VERSION,pack("<I",version))
        arg=OUT+field.destination if field.operation=="pair_bytes" else 0x12345678
        for i,reg in enumerate(R):
            cpu.reg_write(reg,(arg if i==0 else OUT if i==4 else 0x51000000+i))
        cpu.reg_write(arm.UC_ARM_REG_SP,SP)
        cpu.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
        self.reads,self.writes,self.versions=[],[],[]
        if caller:
            start,stop=self.collector_window(field)
            if field.operation=="pair_bytes":
                cpu.reg_write(R[0],0)
        else:
            start,stop=field.entry,RETURN
        cpu.emu_start(start|1,stop,count=600)
        assert cpu.reg_read(arm.UC_ARM_REG_PC)==stop
        assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [cpu.reg_read(r) for r in R[4:]]==[OUT,*[0x51000000+i for i in range(5,12)]]
        result,reads=model(field,version,source)
        assert self.reads==reads and self.versions==[4],(hex(field.entry),self.reads,reads)
        assert cpu.reg_read(R[0])==result,(hex(field.entry),version,result,cpu.reg_read(R[0]))
        expect=bytearray(initial)
        pos=8+field.destination
        if field.operation=="pair_bytes":
            block=bytearray(13)
            if 1<version<0x80000000:
                block[:2]=source[field.source:field.source+2]
            expect[pos:pos+13]=block
            covered={i for off,width,_ in self.writes for i in range(off,off+width)}
            assert covered==set(range(field.destination,field.destination+13))
        elif caller:
            expect[pos:pos+field.width]=result.to_bytes(4,"little")[:field.width]
            assert self.writes==[(field.destination,field.width,result)]
        else:
            assert not self.writes
        assert bytes(cpu.mem_read(OUT-8,len(initial)))==expect
        return [field.entry,version,caller,source[field.source:field.source+3].hex(),result,self.writes]

def reproduce(path,fields):
    vm=LensRecord(load_stock(path))
    digest=sha256()
    cases=Counter()
    for field in fields:
        for version in VERSION_CASES:
            for value in (range(256) if version==2 else (0,1,2,3,127,128,254,255)):
                raw=bytearray((7+29*i+3*value)%256 for i in range(64))
                raw[field.source]=value
                for caller in (False,True):
                    row=vm.run(field,version,bytes(raw),caller)
                    digest.update((json.dumps(row,separators=(",",":"))+"\n").encode())
                    cases["collector_windows" if caller else "function_returns"]+=1
        if field.operation in ("packed","half","pair_bytes"):
            length=3 if field.operation=="packed" else 2
            mask=(1<<(8*length))-1
            patterns={0,mask}
            for bit in range(8*length):
                patterns.update((1<<bit, mask^(1<<bit)))
            for pattern in sorted(patterns):
                raw=bytearray([0xa5]*64)
                raw[field.source:field.source+length]=pattern.to_bytes(length,"little")
                for caller in (False,True):
                    row=vm.run(field,2,bytes(raw),caller)
                    digest.update((json.dumps(row,separators=(",",":"))+"\n").encode())
                    cases["collector_windows" if caller else "function_returns"]+=1
    print(json.dumps({"image_sha256":SHA,"fields":len(fields),"cases":cases,
                      "case_sha256":digest.hexdigest()},sort_keys=True,indent=2))

if __name__=="__main__":
    reproduce(sys.argv[1],FIELDS)
```

### membership.py

```python
"""Check lens getter identity, native collector passage and exact prior credit."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

try:
    from lens_record import BASE, GATE, SHA, SOURCE, TABLES, VERSION, load_stock
except ModuleNotFoundError as error:
    if error.name!="lens_record":
        raise
    from verify import BASE, GATE, SHA, SOURCE, TABLES, VERSION, load_stock

COLLECTOR=0x6380a8ec
LEAVES="docs/avcam-map/leaf-functions.jsonl"
DEFAULT_REFS=("e888e0ba","db2a70ef")


def check(image,database,fields,refs):
    d=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def insn(pc):
        return next(d.disasm(image[pc-BASE:pc-BASE+4],pc))

    def word(va):
        return unpack_from("<I",image,va-BASE)[0]

    def pic(load,add):
        register,operand=load.op_str.split(", ",1)
        assert load.mnemonic in ("ldr","ldr.w") and operand.startswith("[pc, #")
        assert add.mnemonic=="add" and add.op_str==register+", pc"
        literal=((load.address+4)&~3)+int(operand.split("#")[1][:-1],0)
        return (word(literal)+add.address+4)&0xffffffff

    def calls(site,target,kind="bl"):
        i=insn(site)
        assert (i.mnemonic,int(i.op_str[1:],0))==(kind,target)

    def memory_operand(text,base):
        prefix=f"[{base}"
        assert text.startswith(prefix) and text.endswith("]")
        return int(text.split("#")[1][:-1],0) if "#" in text else 0

    va=pic(insn(0x63856a8c),insn(0x63856a90))
    assert word(va+word(0x63856a9c))==VERSION
    i=insn(0x63856a94)
    assert (i.mnemonic,i.op_str)==("ldr","r0, [r3]")
    for address,values in TABLES.items():
        assert unpack_from("<"+"I"*len(values),image,address-BASE)==values

    out=[]
    with sqlite3.connect(Path(database).resolve().as_uri()+"?mode=ro",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(COLLECTOR,)).fetchall()==[
            (614,"code","prologue")]
        for f in fields:
            assert owners.get(f.entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(f.entry,)).fetchall()==[
                (f.size,"code","prologue")]
            assert db.execute("SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",
                              (f.call,COLLECTOR,f.entry)).fetchall()==[("bl",)]
            calls(f.call,f.entry)
            pair=f.operation=="pair_bytes"
            if pair:
                i=insn(f.call-4)
                assert (i.mnemonic,i.op_str)==("add.w","r0, r4, #0x53")
                calls(f.entry+8,0x63ab877c,"blx")
            else:
                i=insn(f.call+4)
                op={1:"strb",2:"strh",4:"str"}[f.width]
                assert i.mnemonic.removesuffix(".w")==op
                src,dst=i.op_str.split(", ",1)
                assert src=="r0" and memory_operand(dst,"r4")==f.destination
            i=insn(f.entry)
            assert i.mnemonic=="push"
            gate=f.entry+(12 if pair else 2)
            calls(gate,GATE)
            i=insn(gate+4)
            assert (i.mnemonic,i.op_str)==("cmp","r0, #1")
            assert insn(gate+6).mnemonic=="ble"
            body=list(d.disasm(image[f.entry-BASE:f.entry-BASE+f.size],f.entry))
            references={}
            for j,load in enumerate(body[:-1]):
                add=body[j+1]
                if load.mnemonic in ("ldr","ldr.w") and "[pc, #" in load.op_str and add.mnemonic=="add" and add.op_str.endswith(", pc"):
                    references.setdefault(pic(load,add),j+2)
            assert SOURCE in references
            i=body[references[SOURCE]]
            assert i.mnemonic.removesuffix(".w")==("ldrh" if f.operation=="half" else "ldrb")
            assert memory_operand(i.op_str.split(", ",1)[1],"r3")==f.source
            if f.table:
                assert f.table in references
            out.append({"entry":hex(f.entry),"bytes":f.size,"call":hex(f.call),
                        "destination":hex(f.destination),"width":f.width,"source_offset":hex(f.source),
                        "operation":f.operation})
    for ref in refs:
        addresses={f.entry for f in fields}
        leaves=[json.loads(line) for line in subprocess.check_output(
            ["git","show",ref+":"+LEAVES],text=True).splitlines()]
        assert not addresses.intersection(int(x["va"],16) for x in leaves)
        hit=subprocess.run(["git","grep","-ilE","|".join(f"{a:08x}" for a in sorted(addresses)),
                            ref,"--","docs"],capture_output=True,text=True)
        assert hit.returncode==1 and not hit.stdout,(ref,hit.stdout,hit.stderr)
    print(json.dumps({"image_sha256":SHA,"index_functions":58144,"domain":"9R","collector":hex(COLLECTOR),
                      "checked_refs":list(refs),"rows":out},indent=2))


def main(fields,argv=None):
    args=sys.argv[1:] if argv is None else argv
    check(load_stock(args[0]),args[1],fields,args[2:] or DEFAULT_REFS)


if __name__=="__main__":
    from verify import FIELDS
    main(FIELDS)
```
