# E1981 — Stock lens labels, generated names and returned aperture

E1926 stopped at the alternate formatter when the lookup had a supplied payload or lacked a named stock row. E1970 stopped at the same call in its aperture replay. The original formatted-output implementation can run with the packaged numeric locale used in E1864. With that dependency present, the formatter, lookup and presenter all return to their respective callers on the fixtures below.

| S9R entry | Native role | Previously credited | Complete returns in this replay |
| --- | --- | --- | ---: |
| `0x63855b74` | Generate the lens name from an eight-byte payload | LOCATED, E1926 | 452 |
| `0x63855e6c` | Choose a named row or generated name, then decode four fractions | LOCATED, E1926 | 314 |
| `0x6386437c` | Return two aperture fields for the prepared lens state | DECOMPILED, E1970 in #401 | 1,916 |

## Name selection

With an all-zero input and stock key 20, row 68 supplies the literal **135mm F2.8 [T4.5] STF**. Supplying the very same row’s eight-byte payload directly selects the formatter and yields **135mm F2.8 STF**. Both routes yield the same four fractions. The literal bracketed text belongs to the named table entry. An all-zero payload combined with a missing table key generates four hyphens. Of the 98 distinct stock keys, 12 have a nonnull label pointer.

For a nonzero payload, the original takes the mount prefix and optional PZ from byte 0. Packed decimal pairs at bytes 1–2 and 3–4 give the first focal value and optional second value, followed by mm. Invalid digits in a focal pair make that value zero. Bytes 5 and 6 provide aperture digits. Each invalid aperture nibble becomes zero independently. The low nibble supplies tenths when nonzero. A second nonzero aperture displays a range. Byte 7 supplies suffixes such as STF, Reflex, Macro, Fisheye, ZA, G, SSM and SAM. Other bits of byte 0 can append OSS, LE and the II/III/IV suffix. The oracle checks complete NUL-terminated names, the surrounding bytes and the two intermediate numeric strings. It varies all 256 values of each flag byte in a paired permutation and executes each stock payload with and without a destination.

The formatter returns the final word occupying the saved r0 stack slot. A null receiver returns zero. For a nonnull receiver, the result can be the original receiver, the second decoded focal value, the first aperture tenths digit, or the address at entry SP minus 40, depending on the last assignment to that slot. The fixture checks the assignments’ precedence. The lookup then uses the separate numeric decoder’s boolean return. The verifier checks each native handoff, including the original source and destination for the named copy. For the admitted unsigned 16-bit keys, values below 4096 compare directly. Higher values divide by ten and truncate before comparison.

## Aperture after formatting

At the presenter, stable class-5 state with signed revision greater than 3 selects the lookup. All qualifying calls write the returned ratio values and then clear the two output halfwords when the original checks that state again. This also holds on the generated-name route. All 1,548 E1970 fixtures now run through native return, including the 141 formerly stopped immediately before the formatter. The replay additionally checks the untouched destination bytes, the ordered halfword writes and the returned r0 value on the other presenter branches.

## Domain and reproduction

These SPEC_READY grades apply to the local calls with the packaged 98-row lens table, the packaged numeric locale, private eight-byte lens input, a disjoint aligned 96-byte output record or a null optional receiver, and stable prepared selector fields for the aperture presenter. The presenter requires a valid receiver. On the formatted paths the stock library initializes private locale storage, writes the two shared name buffers, and returns normally. The verifier resets these fields for each case and checks their expected final contents. Hardware state, concurrent use of the shared buffers and user-interface display remain unverified.

The ILCE-6400 v2.00 ORIL contains 16,674,456 bytes based at `0x635c6000`. Its SHA-256 is `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the two Python blocks below in the directory named by `PACKET`. From the repository root, use Unicorn 2.1.4 and Capstone 5.0.7. Set `ORIL_IMAGE` and `ORIL_REEXTRACTED_IMAGE` to two independent extractions. Build the matching SQLite index with `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/lens-names-index`. Set `AVCAM_INDEX` to the resulting `avcam_map.sqlite`. The membership check accepts previous Git revisions after the index. The merged baseline `e888e0ba` includes E1970.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" e888e0ba
```

Both receipts have SHA-256 `04549d99df9ed1a51031f0dc5a2c54c56eb099926b48e3578dd1fefeedf84817`.

### verify.py

```python
"""Verify native stock lens naming and the aperture fields returned to its caller."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE, SIZE = 0x635c6000, 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LABEL, LOOKUP, APERTURE = 0x63855b74, 0x63855e6c, 0x6386437c
COPY, DECODE, PRINT = 0x63d122fe, 0x63d12296, 0x63ab9ecc
TABLE, DEFAULT, SCRATCH = 0x64538efc, 0x6448b301, 0x6448b2ec
KIND, REV, FLAG, ORDER, RECORD = 0x642ff3b0, 0x642ff3b8, 0x6448bf3c, 0x6453964c, 0x6448bb0f
LOCALE, INIT = 0x643aa2c0, 0x6455e6d4
STACK, OUT, PAYLOAD, RET = 0x13000000, 0x13100020, 0x13200020, 0x13300000
SP = STACK+0xe00
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(12)]
PAGES = (0x635d9000,0x63855000,0x63860000,0x63864000,0x63ab7000,0x63ab8000,0x63ab9000,
         0x63abb000,0x63abc000,0x63abd000,0x63abf000,0x63ac2000,0x63ac4000,0x63d12000)
DATA = (0x63e39000,0x63e3a000,0x63ed8000,0x63f01000,0x63f03000,0x63f1d000,0x63f50000,
        0x642ff000,0x643aa000,0x6448b000,0x64539000,0x64538000,0x6455e000)
FORMATS = {0x63f502f9:b"----",0x63f0139b:b"%dmm",0x63f01398:b"%d-%dmm",0x63f1d91b:b"%d",
           0x63f013a0:b"%d.%d",0x63f013a6:b"F%s",0x63f013aa:b"F%s-%s"}
TABLE_LABEL = b"135mm F2.8 [T4.5] STF"

def stock(path):
    if not __debug__:
        raise RuntimeError("Run the verifier with assertions enabled")
    data=Path(path).read_bytes()
    assert len(data)==SIZE and sha256(data).hexdigest()==SHA
    return data

def decimal(raw):
    digits=[n for byte in raw for n in divmod(byte,16)]
    if any(n>9 for n in digits):
        return 0
    return int(''.join(map(str,digits)))

def name_parts(raw):
    flags,tail=raw[0],raw[7]
    prefixes=('','DT ','FE ','E ')
    first,second=decimal(raw[1:3]),decimal(raw[3:5])
    focal=f'{first}-{second}mm' if second else f'{first}mm'
    def aperture(b):
        integer,tenth=divmod(b,16)
        integer=integer if integer<=9 else 0
        tenth=tenth if tenth<=9 else 0
        return f'{integer}.{tenth}' if tenth else str(integer)
    f1,f2=aperture(raw[5]),aperture(raw[6])
    aperture_text='F'+f1+('-'+f2 if f2!='0' else '')
    text=prefixes[flags&3]+('PZ ' if flags&64 else '')+focal+' '+aperture_text
    text+={1:' STF',2:' Reflex',3:' Macro',4:' Fisheye'}.get(tail>>5,'')
    text+={1:' ZA',2:' G'}.get((tail>>2)&7,'')
    text+={1:' SSM',2:' SAM'}.get(tail&3,'')
    text+=(' OSS' if flags&128 else '')+(' LE' if flags&32 else '')
    return (text+('',' II',' III',' IV')[(flags>>3)&3]).encode('ascii'), focal.encode(), aperture_text.encode()

def display(raw):
    return name_parts(raw)[0] if any(raw) else b'----'

def fraction_bytes(raw):
    f=10*decimal(raw[1:3])
    g=10*decimal(raw[3:5]) or f
    a=decimal(raw[5:6]); b=decimal(raw[6:7]) or a
    return pack('<8I',f,10,g,10,a,10,b,10),int(bool(f and a))

class Replay:
    def __init__(self,data):
        self.data=data
        self.rows={}
        for i in range(98):
            addr=TABLE+i*16
            key,label=unpack_from('<II',data,addr-BASE)
            self.rows.setdefault(key,(i,label,self.original(addr+8,8)))
        assert len(self.rows)==98 and self.rows[20][0:2]==(68,0x63f0140c)
        assert self.cstring(self.rows[20][1])==TABLE_LABEL
        assert self.original(DEFAULT,8)==bytes(8)
        for addr,label in FORMATS.items():
            assert self.cstring(addr)==label
        cpu=self.cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for p in (*PAGES,*DATA):
            perms=u.UC_PROT_READ
            if p in PAGES: perms|=u.UC_PROT_EXEC
            if p in (LOCALE&~4095,INIT&~4095,SCRATCH&~4095): perms|=u.UC_PROT_WRITE
            cpu.mem_map(p,4096,perms)
            cpu.mem_write(p,self.original(p,4096))
        cpu.mem_map(STACK,4096,3); cpu.mem_map(OUT&~4095,4096,3); cpu.mem_map(PAYLOAD&~4095,4096,1)
        cpu.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        for addr in (LABEL,LOOKUP,DECODE,PRINT,COPY):
            cpu.hook_add(u.UC_HOOK_CODE,self.enter,begin=addr,end=addr)
        self.formats=set()

    def original(self,va,n):
        return self.data[va-BASE:va-BASE+n]

    def cstring(self,va):
        return self.original(va,64).split(bytes(1),1)[0]

    def write(self,cpu,kind,va,size,value,_):
        if SP-0xb00<=va<va+size<=SP:
            return
        if OUT<=va<va+size<=OUT+96:
            self.writes.append((va-OUT,size,value))
            return
        assert any(a<=va<va+size<=b for a,b in ((SCRATCH,SCRATCH+21),(LOCALE,LOCALE+54),(INIT,INIT+8))),hex(va)
        self.side.add(va)

    def enter(self,cpu,pc,size,_):
        if pc==COPY:
            if cpu.reg_read(arm.UC_ARM_REG_LR)==0x63855ebd:
                self.named_copy.append(tuple(cpu.reg_read(r) for r in R[:3]))
            return
        if pc in (LABEL,DECODE):
            self.handoffs.append((pc,cpu.reg_read(R[1])))
        if pc!=PRINT:
            self.entries.append(pc)
            return
        fmt=cpu.reg_read(R[2])
        assert fmt in FORMATS
        self.formats.add(fmt)

    def run(self,entry,key,raw,receiver=True,kind=5,rev=4,flag=0,order=3):
        cpu=self.cpu
        for va,n in ((LOCALE,54),(INIT,8),(SCRATCH,21)):
            cpu.mem_write(va,self.original(va,n))
        for va,data in ((KIND,pack('<I',kind)),(REV,pack('<I',rev)),(FLAG,bytes([flag])),
                        (ORDER,pack('<I',order)),(RECORD+0x10,raw),(RECORD+0x23,pack('<H',key))):
            cpu.mem_write(va,data)
        cpu.mem_write(OUT-8,b'\xa5'*112);cpu.mem_write(STACK,b'\x5a'*4096);cpu.mem_write(PAYLOAD,raw)
        saved=[0x52ab0000+n for n in range(8)]
        for r,v in zip(R,[OUT if receiver else 0,PAYLOAD,key,0,*saved],strict=True): cpu.reg_write(r,v)
        cpu.reg_write(arm.UC_ARM_REG_SP,SP);cpu.reg_write(arm.UC_ARM_REG_LR,RET|1)
        self.writes,self.entries,self.side,self.handoffs,self.named_copy=[],[],set(),[],[]
        cpu.emu_start(entry|1,RET,count=60000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC)==RET,(hex(entry),key,raw.hex())
        assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP and [cpu.reg_read(x) for x in R[4:]]==saved
        expected=bytearray(b'\xa5'*112)
        supplied=raw if entry!=APERTURE or order!=2 else bytes(raw[i] for i in (0,2,1,4,3,5,6,7))
        matched=None if any(supplied) else self.rows.get(key if key<4096 else key//10)
        chosen=supplied if any(supplied) else matched[2] if matched else bytes(8)
        via_named=bool(matched and matched[1])
        result,label=fraction_bytes(chosen),self.cstring(matched[1]) if via_named else display(chosen)
        if entry==LABEL:
            label=display(raw)
            assert self.entries==[LABEL]
            if receiver:
                expected[40:40+len(label)+1]=label+bytes(1)
            saved_r0=OUT if receiver else 0
            if receiver and any(raw):
                saved_r0=decimal(raw[3:5]) or saved_r0
                tenth=raw[5]&15
                if 0<tenth<=9:
                    saved_r0=tenth
                if (0<raw[6]>>4<=9) or (0<(raw[6]&15)<=9):
                    saved_r0=SP-48+8
            assert cpu.reg_read(R[0])==saved_r0,(raw.hex(),hex(cpu.reg_read(R[0])),hex(saved_r0))
        elif entry==LOOKUP:
            assert self.entries==[LOOKUP,*([] if via_named else [LABEL]),DECODE]
            if receiver:
                expected[8:40]=result[0]
                expected[40:40+len(label)+1]=label+bytes(1)
            assert cpu.reg_read(R[0])==result[1]
        else:
            assert entry==APERTURE and receiver
            signed=rev if rev<2**31 else rev-2**32
            direct=kind==4 and (signed>3 or bool(flag))
            table=kind==5 and signed>3
            def packed(b): return 100*(b>>4)+10*(b&15)
            a,b=(packed(raw[5]),packed(raw[6])) if direct else (0,0)
            final=(a,b or a) if a else (0,0)
            expected[56:60]=pack('<HH',*final)
            assert self.entries==([LOOKUP,*([] if via_named else [LABEL]),DECODE] if table else [])
            ordered=[]
            if table:
                f,g=decimal(chosen[5:6]),decimal(chosen[6:7])
                ordered=[(48,2,10*f),(50,2,10*(g or f) if f else 0)]
            ordered.extend(((48,2,final[0]),(50,2,final[1])))
            assert self.writes==ordered
            value=(1 if signed>3 else flag) if direct else int(table)
            if direct and raw[5]:
                value=10*(raw[6]&15) if raw[6] else 10
            assert cpu.reg_read(R[0])==value,(raw.hex(),kind,rev,flag,hex(cpu.reg_read(R[0])),value)
        internal_record=SP-0x78 if entry==APERTURE else OUT if receiver else 0
        raw_ptr=SP-0x78+0x60 if entry==APERTURE else PAYLOAD
        selected_ptr=raw_ptr if any(supplied) else TABLE+16*matched[0]+8 if matched else DEFAULT
        if entry==LABEL:
            assert self.handoffs==[(LABEL,PAYLOAD)] and not self.named_copy
        elif LOOKUP in self.entries:
            assert self.handoffs==([ (LABEL,selected_ptr) ] if not via_named else [])+[(DECODE,selected_ptr)]
            assert self.named_copy==([(internal_record+0x20,internal_record+0x60,matched[1])] if via_named and internal_record else [])
        else:
            assert not self.handoffs and not self.named_copy
        actual=bytes(cpu.mem_read(OUT-8,len(expected)))
        assert actual==expected,(hex(entry),key,raw.hex(),actual,expected)
        did_print=bool((entry==LABEL and receiver) or (entry==LOOKUP and receiver and not via_named) or
                       (entry==APERTURE and LABEL in self.entries))
        locale=self.original(LOCALE,54) if not did_print else pack('<10I',0x63e39d78,*([0x63e387b4]*9))+b'\xff'*14
        assert bytes(cpu.mem_read(LOCALE,54))==locale
        assert bytes(cpu.mem_read(INIT,8))==(bytes(8) if did_print else self.original(INIT,8))
        scratch=bytearray(self.original(SCRATCH,21))
        rendered=raw if entry==LABEL else chosen
        if did_print and any(rendered):
            _,focal,aperture_text=name_parts(rendered)
            assert len(aperture_text)<9 and len(focal)<12
            scratch[:len(aperture_text)+1]=aperture_text+b"\0"
            scratch[9:9+len(focal)+1]=focal+b"\0"
        assert bytes(cpu.mem_read(SCRATCH,21))==scratch
        if not did_print:
            assert not self.side
        return [hex(entry),key,raw.hex(),receiver,kind,rev,flag,order,actual[8:104].hex(),self.entries]

def main(path):
    runner=Replay(stock(path))
    receipts=[]
    def test(*args,**kwargs): receipts.append(runner.run(*args,**kwargs))
    for key,(_,pointer,payload) in runner.rows.items():
        for receiver in (True,False):
            test(LABEL,key,payload,receiver);test(LOOKUP,key,bytes(8),receiver)
        test(APERTURE,key,bytes(8));test(APERTURE,key,payload)
    for index in range(256):
        tail=bytes((index,0x01,0x35,0x03,0x42,0x28,0x45,(index*73)%256))
        test(LABEL,20,tail)
    for key in (20,0xfff,0x1000,0xffff,*[k*10+9 for k in runner.rows if 4096<=k*10+9<=65535]):
        for raw in (bytes(8),runner.rows[20][2]):
            test(LOOKUP,key,raw)
            test(APERTURE,key,raw)
    for raw in (b'\xfa\xaa\xff\xf1\x1d\xfc\x2a\xff',bytes(8),runner.rows[20][2]):
        for k in (0,4,5):
            for r in (3,4,0xffffffff):
                for flag in (0,1):
                    test(APERTURE,20,raw,True,k,r,flag,2)
    # Re-run E1970's complete published fixture matrix, including all 141 frontier cases.
    prior=[]
    from itertools import product
    for k,r,f in product((0,3,4,5,6,0xffffffff),(0,3,4,0x7fffffff,0x80000000,0xffffffff),(0,1,0xff)):
        prior.append((k,r,f,3,20,bytes(8)))
    for first,second in product(range(256),(0,1,0x28,0x99,0xfa)):
        prior.append((4,4,0,3,20,bytes((0,0,0,0,0,first,second,0))))
    old_keys=sorted(set(runner.rows)|{0xfff,0x1000,0xffff}|{k*10+9 for k in runner.rows if 4096<=k*10+9<=65535})
    prior.extend((5,4,0,3,k,bytes(8)) for k in old_keys)
    prior.extend((5,4,0,o,20,bytes(range(1,9))) for o in (0,2,3,0xffffffff))
    completed=Counter()
    for k,r,f,o,key,data in prior:
        test(APERTURE,key,data,True,k,r,f,o)
        completed['previous_formatter_stop' if LABEL in runner.entries else 'previous_return']+=1
    assert completed=={'previous_formatter_stop':141,'previous_return':1407}
    assert runner.formats==set(FORMATS)
    print(json.dumps(dict(image_sha256=SHA,returns=Counter(r[0] for r in receipts),
      outcome_sha256=sha256(json.dumps(receipts,separators=(',',':')).encode()).hexdigest(),
      previous_aperture_matrix=completed,stock_labels=sum(bool(p) for _,p,_ in runner.rows.values())),indent=2))

if __name__=="__main__":
    main(sys.argv[1])
```

### membership.py

```python
"""Check the three exact indexed lens presentation owners and original call chain."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import APERTURE, BASE, DECODE, DEFAULT, LABEL, LOOKUP, PRINT, SHA, TABLE, stock

ROWS={LABEL:740,LOOKUP:136,APERTURE:264}
CALLS=(
    (0x63855ed6,LOOKUP,LABEL),(0x63864d98,0x63864cf0,APERTURE),
    (0x638665da,0x63866210,APERTURE),(0x63864430,APERTURE,0x63d12326),
    (0x63864460,APERTURE,0x63864354),
    (0x63855b96,LABEL,PRINT),(0x63855c0e,LABEL,PRINT),(0x63855c20,LABEL,PRINT),
    (0x63855c70,LABEL,PRINT),(0x63855c84,LABEL,PRINT),(0x63855c94,LABEL,PRINT),
    (0x63855ca6,LABEL,PRINT),(0x63855cba,LABEL,PRINT),(0x63855cd0,LABEL,PRINT),
)
DIRECT_INCOMING={LABEL:CALLS[:1],LOOKUP:(),APERTURE:CALLS[1:3]}
PRIOR={
    "qemu-a6400.md",
    "1889-avcam-lens-label-lookup-and-copy.md",
    "1922-avcam-lens-focal-length-aperture-fractions.md",
    "1926-avcam-lens-lookup-and-focal-prefix.md",
    "1940-avcam-aperture-presentation-values.md",
    "1970-avcam-aperture-presentation-at-return.md",
    "1971-avcam-lens-presentation-gates-and-output-fields.md",
}


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def insn(pc):
        i=next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return i.mnemonic,i.op_str

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in ROWS.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,callee_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(*edge,"bl") for edge in DIRECT_INCOMING[va]]
        for site,owner,target in CALLS:
            assert db.execute("SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?",
                              (site,owner,target)).fetchall()==[("bl",)]
            assert insn(site)==("bl",f"#{target:#x}")

    for site,target in ((0x63d12326,LOOKUP),(0x63855ee2,DECODE)):
        assert insn(site)==("b.w",f"#{target:#x}")
    for site,target in ((0x63855b7e,0x63855dc8),(0x63855b8c,0x63855b9c),
                        (0x63855caa,0x63855cc0),(0x63855cac,0x63855cc0),(0x63864464,0x63864472)):
        op,args=insn(site)
        assert op in ("cbz","cbnz","beq.w") and args.endswith(f"#{target:#x}")
    registers="{r0, r1, r2, r3, r4, r5, r6, r7, r8, sb, sl, "
    assert insn(LABEL)==("push.w",registers+"lr}")
    assert insn(0x63855dc8)==("pop.w",registers+"pc}")
    for site,opcode,reg in ((0x63855c18,"str","r0"),(0x63855c80,"str.w","sl"),
                            (0x63855ca4,"str","r6"),(0x63855cc8,"str","r3")):
        assert insn(site)==(opcode,f"{reg}, [sp]")
    assert insn(0x63855cc2)==("add","r3, sp, #8")
    for literal,add,target in ((0x63855ee8,0x63855e92,TABLE),(0x63855eec,0x63855eaa,DEFAULT),
                               (0x63855ef0,0x63855ec0,TABLE)):
        assert (unpack_from("<I",image,literal-BASE)[0]+add+4)&0xffffffff==target

    previous={}
    for ref in refs:
        listed=subprocess.check_output(["git","grep","-il","-E","63855b74|63855e6c|6386437c",ref,"--","docs"],text=True)
        names={Path(line.split(":",1)[1]).name for line in listed.splitlines()}
        assert names<=PRIOR,(ref,names-PRIOR)
        assert {"1926-avcam-lens-lookup-and-focal-prefix.md","1940-avcam-aperture-presentation-values.md"}<=names
        previous[ref]=sorted(names)
    print(json.dumps({"image_sha256":SHA,"shard":"9R","function_rows":{hex(va):n for va,n in ROWS.items()},
                      "indexed_call_edges":len(CALLS),"wrapper_tail_count":2,"prior_evidence":previous},indent=2))


if __name__=="__main__":
    check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["21ac1d48","e4991726"])
```
