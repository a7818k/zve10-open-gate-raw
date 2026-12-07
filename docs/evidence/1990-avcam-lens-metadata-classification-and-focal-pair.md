# E1990 — Lens metadata getters, classification and rounded focal pair

The packaged ILCE-6400 v2.00 ORIL image has 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected 58,144-function index places these five exact Thumb prologues in S9R.

| Entry | Indexed bytes | Original incoming calls | Grade |
| --- | ---: | --- | --- |
| `0x6383999c` | 28 | `0x6380a99a`, `0x63860f78` | SPEC_READY |
| `0x63839b64` | 72 | `0x6380a9ae`, `0x63860f68` | SPEC_READY |
| `0x63860f10` | 158 | Seven indexed BLs, including `0x6386178a` and `0x63862064` | DECOMPILED |
| `0x63cfdcfc` | 18 | `0x63cfdd4c`, `0x63cfdd5a` | SPEC_READY |
| `0x63cfdd0e` | 118 | `0x63805fee` | DECOMPILED |

E1986 cites `0x63860f10` and `0x63cfdd0e` as callers of the separately graded publisher at `0x6383a210`. These are new exact function credits. None appears in #405's exact leaf roster. E1981, E1982 and E1986 supply the earlier lookup, naming and publication context. No tag grades change.

## Versioned getters

The original version getter resolves the word at `0x642fe7dc` through an image pointer entry. Both functions test whether the version is greater than 1 as a signed 32-bit word. For a passing version, the key getter returns the unsigned halfword at +0xe from the source record at `0x64414bc6`. Otherwise it returns 0xffff. The field getter uses the same source base. It copies exactly eight bytes from offsets +3 through +0xa to the separate writable output. The original loads +4 and +6 as halfwords and writes each in low-byte-first order. It returns the original version word. For a failing version, the original tail clears the eight output bytes and returns the output pointer. The verifier uses positive, zero and sign-bit-set version words and checks the full output and adjacent bytes.

## Local classification

The original reads the mode word at `0x6453964c`. In mode 1, the original first requires kind 4 or 5 and the same signed version gate. Kind comes from the word at version-record offset +0x10. A failing gate returns 3 before any provider lookup. After the gate, the image pointer table resolves the provider pointer slot at `0x642fe7b8`. With a readable provider, the low nibble of byte +0x4d chooses return 0 for nibble 1 or return 1 for nibble 2. Other nibble values return 2 if either of the bytes at +0x57 and +0x58 is nonzero, or 3 if both are zero.

Other modes invoke the two local getters and publish through `0x6383a210`. On the prepared usable publication, compare the full words at published record offsets +0 and +8. Return 2 when unequal and 3 when equal. The successful non-mode-1 corpus uses actual packaged table rows. The publisher and its shared dependencies execute original instructions with the documented private initial state. One supplementary non-table fixture did not complete nested native formatting in the harness. General formatting and provider state outside the verified fixture domain remain open.

## Rounded quotient and focal pair

The quotient helper takes unsigned words a and b in r0 and r1. It returns 0 for b=0. Otherwise it adds `b >> 1` to a modulo 2³², then takes the unsigned quotient by b. The replay checks the actual divide operands and native r0 for zero divisors, half-step boundaries, and low-word overflow.

The pair helper copies its separate eight-byte input to the native stack and calls the original publisher with the supplied key. On the prepared cache-miss and cache-hit cases, it reads the first four u32 words from the published record. These are two ordered numerator and denominator pairs. If either denominator is zero, it writes zero to both separate u16 destinations in their argument order. Otherwise it multiplies each numerator by ten modulo 2³², applies the quotient helper, and stores its low halfword. The tested native return restores the two copied input words into r0 and r1 and reads the two updated publication pointers into r2 and r3 from saved stack slots. These register values describe the local machine return. The indexed routine has a null-publication branch that bypasses the two stores. This replay covers the nonnull publication cases only.

The verifier calls each exact prologue and checks arrival at incoming LR, restored SP and the preserved registers for each admitted fixture. Payloads, records, and optional cache content are private fixtures. The stock table, original instructions and image pointer literals come from the pinned firmware.

## Reproduction

Use Python with Unicorn 2.1.4 and Capstone 5.0.7. Place these four scripts together in the directory named by `PACKET`.

- Save the `verify.py` block from E1981 as `lens_names.py`.
- Save the `verify.py` block from E1982 as `lens_publication.py`.
- Save this packet's two scripts as `verify.py` and `membership.py`.

Run from the repository root with the corrected first-party SQLite index and two original local extractions.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" e888e0ba ecae4f1e
```

The 3,051 top-level native returns comprise 462 key getter returns, 462 field getter returns, 1,743 classification returns, 202 focal pair returns and 182 quotient returns. The two original-image receipts match SHA-256 `d630f97e2fcf26e84d29897848ee4ca9529c97bd440b46f2fdf2ebdd51a0c54c`.

### verify.py

```python
"""Replay five stock photographic metadata routines on private lens fixtures."""
from collections import Counter
from hashlib import sha256
import json
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm
from lens_names import SHA, INIT, LOCALE, ORDER, OUT, PAYLOAD, R, RET, SCRATCH, SP, fraction_bytes, stock
from lens_publication import (AUX_CTX, CACHE, CACHE_KEY, CACHE_RAW, PROVIDER,
                              PROVIDER_SLOT, PUBLISH, Route, TYPE_ENABLE)

FIELDS, KEY, CLASSIFY = 0x63839b64, 0x6383999c, 0x63860f10
ROUND, PAIR, DIV = 0x63cfdcfc, 0x63cfdd0e, 0x635d9b28
SOURCE, VERSION = 0x64414bc6, 0x642fe7dc
MASK = 0xffffffff
ENTRIES = {FIELDS, KEY, CLASSIFY, ROUND, PAIR}

def rounded(a,b):
    return ((a + (b >> 1)) & MASK) // b if b else 0

class Metadata(Route):
    def __init__(self, image):
        super().__init__(image)
        for page, perms in ((0x63839000,5),(0x63856000,5),(0x63cfd000,5),(0x64414000,1)):
            self.cpu.mem_map(page,4096,perms)
            self.cpu.mem_write(page,self.original(page,4096))
        for addr in (DIV,ROUND,KEY,FIELDS,CLASSIFY,PAIR):
            self.cpu.hook_add(u.UC_HOOK_CODE,self.observe,begin=addr,end=addr)

    def observe(self,cpu,pc,size,_):
        self.calls.append((pc,cpu.reg_read(R[0]),cpu.reg_read(R[1])))

    def prepare(self, raw, key, version=2, mode=0, kind=4, nibble=0, second=0):
        cpu=self.cpu
        for va,size in ((LOCALE,54),(INIT,8),(SCRATCH,21)):
            cpu.mem_write(va,self.original(va,size))
        for va,data in ((SOURCE+3,raw),(SOURCE+14,pack("<H",key)),(PAYLOAD,raw),
                        (VERSION,pack("<I",version)),(VERSION+16,pack("<I",kind)),
                        (ORDER,pack("<I",mode)),(PROVIDER_SLOT,pack("<I",PROVIDER)),
                        (PROVIDER+0x4d,bytes([nibble])),(PROVIDER+0x57,pack("<H",second)),
                        (TYPE_ENABLE,bytes(1)),(AUX_CTX,bytes(4)),(0x642f3c04,pack("<I",18)),
                        (CACHE,bytes(96)),(CACHE_RAW,bytes(9)),(CACHE_KEY,bytes(2)),
                        (OUT-4,b"\xa5"*28)):
            cpu.mem_write(va,data)
        self.calls=[]
        self.path,self.public_writes,self.writes,self.entries,self.side=[],[],[],[],set()
        self.handoffs,self.named_copy=[],[]

    def call(self,entry,args):
        assert entry in ENTRIES
        saved=[0x64150000+i for i in range(8)]
        for reg,value in zip(R,[*args,*saved],strict=True):
            self.cpu.reg_write(reg,value)
        self.cpu.reg_write(arm.UC_ARM_REG_SP,SP)
        self.cpu.reg_write(arm.UC_ARM_REG_LR,RET|1)
        self.cpu.emu_start(entry|1,RET,count=60000)
        assert self.cpu.reg_read(arm.UC_ARM_REG_PC)==RET
        assert self.cpu.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [self.cpu.reg_read(reg) for reg in R[4:]]==saved
        return [self.cpu.reg_read(reg) for reg in R[:4]]

    def fields(self,version,key,raw):
        self.prepare(raw,key,version)
        value, *_ = self.call(KEY,(0,0,0,0))
        fresh = 1 < version < 0x80000000
        assert value==(key if fresh else 0xffff)
        assert not self.writes
        actual, *_ = self.call(FIELDS,(OUT,0,0,0))
        assert actual==(version if fresh else OUT),(version,hex(actual))
        result=raw if fresh else bytes(8)
        assert bytes(self.cpu.mem_read(OUT-4,28))==b"\xa5"*4+result+b"\xa5"*16
        return ["fields",version,key,raw.hex(),value,actual,result.hex()]

    def classify(self,mode,kind,version,flag,second,raw,key):
        self.prepare(raw,key,version,mode,kind,flag,second)
        value, *_ = self.call(CLASSIFY,(0,0,0,0))
        fresh=1<version<0x80000000
        if mode==1:
            expect=3 if kind not in (4,5) or not fresh else {1:0,2:1}.get(flag&15,2 if second else 3)
        else:
            payload=raw if fresh else bytes(8)
            k=key if fresh else 0xffff
            chosen=payload if any(payload) else self.rows.get(k if k<4096 else k//10,(0,0,bytes(8)))[2]
            f,_,g,*_=unpack("<8I",fraction_bytes(chosen)[0])
            expect=2 if f!=g else 3
        assert value==expect,(mode,kind,version,flag,second,key,raw.hex(),value,expect)
        assert sum(row[0]==PUBLISH for row in self.path)==int(mode!=1)
        assert [pc for pc,_,_ in self.calls if pc in (CLASSIFY,FIELDS,KEY)]==([CLASSIFY] if mode==1 else [CLASSIFY,FIELDS,KEY])
        return ["classification",mode,kind,version,flag,second,raw.hex(),key,value]

    def pair(self,raw,key,cached=None):
        self.prepare(raw,key)
        if cached is not None:
            self.cpu.mem_write(CACHE,pack("<4I",*cached))
            self.cpu.mem_write(CACHE_RAW,raw+b"\x01")
            self.cpu.mem_write(CACHE_KEY,pack("<H",key))
        regs=self.call(PAIR,(PAYLOAD,key,OUT+8,OUT+12))
        stock_row = self.rows.get(key if key<4096 else key//10,(0,0,bytes(8)))
        fractions = cached or unpack("<8I",fraction_bytes(raw if any(raw) else stock_row[2])[0])[:4]
        n,d,m,e=fractions
        x,y=(rounded((10*n)&MASK,d),rounded((10*m)&MASK,e)) if d and e else (0,0)
        result=bytearray(b"\xa5"*28)
        result[12:14]=pack("<H",x&65535)
        result[16:18]=pack("<H",y&65535)
        assert bytes(self.cpu.mem_read(OUT-4,28))==result
        assert [(off,n,v&65535) for off,n,v in self.writes] == [(8,2,x&65535),(12,2,y&65535)]
        assert regs==[*unpack("<II",raw),CACHE_RAW,CACHE],(raw.hex(),regs)
        observed=[(a,b) for pc,a,b in self.calls if pc==ROUND]
        assert observed==([((10*n)&MASK,d),((10*m)&MASK,e)] if d and e else [])
        assert sum(row[0]==PUBLISH for row in self.path)==1
        return ["focal pair",raw.hex(),key,fractions,x&65535,y&65535,regs]

    def division(self,a,b):
        self.prepare(bytes(8),20)
        value, *_=self.call(ROUND,(a,b,0,0))
        assert value==rounded(a,b) and not self.writes
        assert [(x,y) for pc,x,y in self.calls if pc==DIV]==([((a+(b>>1))&MASK,b)] if b else [])
        return ["rounded quotient",a,b,value]


def main(path):
    vm=Metadata(stock(path))
    data=[bytes(8),bytes.fromhex("0001350000280020"),bytes.fromhex("8218243570132201")]
    data+=list(dict.fromkeys(r[2] for r in vm.rows.values()))
    versions=(0,1,2,3,0x7fffffff,0x80000000,0xffffffff)
    records=[]
    for index,raw in enumerate(data):
        for v in versions:
            records.append(vm.fields(v,(257*index)&65535,raw))
    for key in sorted(vm.rows):
        for raw in (bytes(8),vm.rows[key][2]):
            records.append(vm.pair(raw,key))
            for mode in (0,2):
                records.append(vm.classify(mode,4,2,0,0,raw,key))
    for kind in (0,3,4,5,6,0xffffffff):
        for v in versions:
            for flag in range(16):
                for end in (0,0x1100):
                    records.append(vm.classify(1,kind,v,flag|0x90,end,data[1],20))
    for v in versions:
        records.append(vm.classify(0,4,v,1,0,vm.rows[20][2],20))
    for dims in ((0,0,3,1),(3,1,7,0),(0,3,1,4),(15,4,19,4),(65537,2,0x80000001,11),(MASK,MASK,0x1999999a,17)):
        records.append(vm.pair(data[1],20,dims))
    for a in (0,1,2,5,7,8,9,127,255,65535,0x7fffffff,0x80000000,0xfffffffc,MASK):
        for b in (0,1,2,3,4,5,7,10,16,255,65535,0x80000000,MASK):
            records.append(vm.division(a,b))
    tallies=Counter(r[0] for r in records)
    print(json.dumps({"image":SHA,"cases":tallies,
                      "native_entries":len(records)+tallies["fields"],
                      "case_sha256":sha256(json.dumps(records,separators=(",",":")).encode()).hexdigest()},
                     sort_keys=True,indent=2))


if __name__=="__main__":
    main(sys.argv[1])
```

### membership.py

```python
"""Verify the five original lens-metadata entries and their ledger provenance."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from lens_names import BASE, SHA, ORDER, stock
from lens_publication import PUBLISH, PROVIDER_SLOT
from verify import CLASSIFY, DIV, FIELDS, KEY, PAIR, ROUND, SOURCE, VERSION

SIZES={KEY:28,FIELDS:72,CLASSIFY:158,ROUND:18,PAIR:118}
INCOMING={
    KEY:((0x6380a99a,0x6380a8ec),(0x63860f78,CLASSIFY)),
    FIELDS:((0x6380a9ae,0x6380a8ec),(0x63860f68,CLASSIFY)),
    CLASSIFY:((0x637c0060,0x637bffea),(0x637c0066,0x637bffea),(0x6382b052,0x6382b050),
              (0x6386178a,0x63861788),(0x63862064,0x63861b88),(0x639359a6,0x63935988),
              (0x63d13476,0x63d13474)),
    ROUND:((0x63cfdd4c,PAIR),(0x63cfdd5a,PAIR)),
    PAIR:((0x63805fee,0x63805dfc),),
}
OUTGOING=((0x6383999e,KEY,0x63856a8c,"bl"),(0x63839b68,FIELDS,0x63856a8c,"bl"),
          (0x63860f22,CLASSIFY,0x63856c14,"bl"),(0x63860f2c,CLASSIFY,0x63856a8c,"bl"),
          (0x63860f82,CLASSIFY,PUBLISH,"bl"),(0x63cfdd04,ROUND,DIV,"bl"),
          (0x63cfdd24,PAIR,0x63ab8098,"blx"),(0x63cfdd32,PAIR,PUBLISH,"bl"))
LEAVES="docs/avcam-map/leaf-functions.jsonl"
E1986="docs/evidence/1986-avcam-lens-cache-reuse-and-replacement.md"


def check(image,database,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        i=next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str

    def word(va):
        return unpack_from("<I",image,va-BASE)[0]

    def pic(load,literal,add):
        mnemonic,operand=op(load)
        register,source=operand.split(", ",1)
        assert mnemonic=="ldr" and source.startswith("[pc, #")
        assert ((load+4)&~3)+int(source.split("#")[1][:-1],0)==literal
        assert op(add)==("add",register+", pc")
        return (word(literal)+add+4)&0xffffffff

    with sqlite3.connect(Path(database).resolve().as_uri()+"?mode=ro",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in SIZES.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert op(va)[0] in ("push","push.w")
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,owner,"bl") for site,owner in INCOMING[va]]
        edges=sorted({(site,owner,va,"bl") for va,x in INCOMING.items() for site,owner in x}|set(OUTGOING))
        for site,owner,target,kind in edges:
            assert db.execute("SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",
                              (site,owner,target)).fetchall()==[(kind,)]
            assert op(site)==(kind,f"#{target:#x}")

    assert pic(0x638399a6,0x638399b4,0x638399a8)==SOURCE
    assert pic(0x63839b7e,0x63839ba8,0x63839b80)==SOURCE
    assert op(0x638399aa)==("ldrh","r0, [r3, #0xe]")
    assert op(0x63839b82)==("ldrb","r2, [r3, #3]")
    assert op(0x638399a4)==("ble","#0x638399ae") and op(0x63839b6e)==("bgt","#0x63839b7e")
    assert op(0x63839b7a)==("b.w","#0x639c0008")
    version_got=pic(0x63856a8c,0x63856a98,0x63856a90)
    kind_got=pic(0x63856c14,0x63856c20,0x63856c18)
    assert word(version_got+word(0x63856a9c))==word(kind_got+word(0x63856c24))==VERSION
    assert op(0x63856a94)==("ldr","r0, [r3]")
    assert op(0x63856c1c)==("ldr","r0, [r3, #0x10]")
    assert pic(0x63860f14,0x63860fa0,0x63860f18)==ORDER
    provider_got=pic(0x63860f16,0x63860fa4,0x63860f1e)
    assert word(provider_got+word(0x63860fa8))==PROVIDER_SLOT
    assert op(0x63860f38)==("ldr","r3, [r3]")
    assert [op(pc) for pc in (0x63860f3a,0x63860f50,0x63860f54)]==[
        ("ldrb.w","r2, [r3, #0x4d]"),("ldrb.w","r2, [r3, #0x57]"),("ldrb.w","r3, [r3, #0x58]")]
    assert op(0x63cfdd38)==("cbz","r5, #0x63cfdd68")

    prior={}
    for ref in refs:
        leaf_rows=[json.loads(x) for x in subprocess.check_output(["git","show",f"{ref}:{LEAVES}"],text=True).splitlines()]
        assert not ({int(row["va"],16) for row in leaf_rows}&SIZES.keys())
        for va in SIZES:
            hit=subprocess.run(["git","grep","-in",f"{va:08x}",ref,"--","docs/evidence"],
                               text=True,capture_output=True)
            assert hit.returncode in (0,1),(ref,hit.stderr)
            for line in hit.stdout.splitlines():
                assert va in (CLASSIFY,PAIR) and line.startswith(f"{ref}:{E1986}:")
                assert "0x63860f82" in line or "0x63cfdd32" in line,line
            if hit.stdout:
                prior[f"{ref}/{va:#x}"]="E1986 publication caller"
    print(json.dumps({"image_sha256":SHA,"domain":"9R","rows":{hex(k):v for k,v in SIZES.items()},
                      "direct_edges":[[hex(s),hex(o),hex(t),k] for s,o,t,k in edges],
                      "checked_refs":refs,"prior_mentions":prior},indent=2))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["e888e0ba","cc093fa6","ecae4f1e"])
```
