# E2143 — Native CompFace local report formatting

E1801, E1923 and E1973 identify the four canonical S9R `CompFace` formats. The corrected index lists four, but the stock image contains five exact bracketed occurrences. The fifth string has a trailing newline and lacks a canonical string row in the corrected index. Its original report instruction and complete local text are verified below. The denominator and the existing four-format tag membership remain fixed.

| Format | Address | Original report BL | Source line | Native start |
| --- | --- | --- | --- | --- |
| Initialization | `0x63f6f860` | `0x63b04e48` | `0x63` | `0x63b04e34` |
| Human body not detected | `0x63f6f870` | `0x63b04eec` | `0xf1` | `0x63b04ec8` |
| Expired | `0x63f6f8ce` | `0x63b05062` | `0xd0` | `0x63b05052` |
| Stabilization mode | `0x63f6f8e1` | `0x63b0507e` | `0xd5` | `0x63b0503c` |
| Too far away, with trailing newline | `0x63f6f898` | `0x63b04fe2` | `0x107` | `0x63b04fa0` |

All five original sites call `0x63dac866` with category 1, level 15 and the original source-file label. The stock category word at `0x643b65bc` is zero. It bypasses formatting. A privately prepared bit 15 in that same word enables the original call to the 256-byte formatter at `0x63abea24`. The test distinguishes the exact bit from neighbors and high-word controls. It checks the native return length, the full NUL-terminated text, untouched bytes through the end of the buffer, the report argument stack, and the return from the reporter to its exact original continuation. It stops before that continuation executes.

The no-body branch uses the original comparison of full words at +0x18 and +8 of the prepared record. Equality reports and inequality stops at `0x63b04ef2`. The stabilization window writes the low byte of old count +1 at +0x15, then compares the result unsigned with the byte limit at +0x14. Results at or below the limit print the new count and limit. Above-limit cases stop at `0x63b0504a`, before the original indirect call. The expiry window begins after that call. Its prepared state is independent of the above-limit fixture.

The fifth report starts after a separate original indirect predecessor. It reads eight unsigned temporary halfwords at live SP+0x70 through +0x76, then +0x64 through +0x6a, and places their zero-extended words in the same order after the stock format pointer. Those values are independent private fixtures. The verifier checks the exact reads and full rendered text, including its newline. Neither indirect predecessor is reached or supplied an artificial return.

Both stock extractions produce 8,015 cases, including 1,592 formatted reporter returns, 2,388 masked reporter returns and 4,035 bypass or pre-boundary stops. The stability sweep covers all 256 incoming count bytes and six limits. The no-body records vary upper and lower word bytes, and the fifth report independently varies the two groups of halfwords through unsigned endpoints. The identical receipt SHA-256 is `56887d953cbe8d0a5b9c46af38e6040298f63e329e684a7624f0f1db741a5b7d`.

These local routes support **LOCATED → DECOMPILED** for `CompFace`. Complete enabled face-state transitions and the producers feeding the expiry and fifth-format windows remain open. No function or additional format count is proposed.

## Reproduction

Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Both independently extracted ILCE-6400 v2.00 ORIL images contain 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save both scripts together and run from the repository root. The membership checker defaults to `ffd8e757` and `f7b2c06e`.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
python membership.py "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite"
python membership.py "$IMAGE_B" "$INDEX_DIR/avcam_map.sqlite"
python verify.py "$IMAGE_A" > receipt.json
python verify.py "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

### verify.py

```python
"""Reproduce the five original CompFace report formats and reporter return."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SOURCE, REPORTER, FORMAT_RETURN = 0x63f6f828,0x63dac866,0x63dac88a
MASK_SLOT, MASK_RECORD = 0x645a5c6c,0x643b64d8
LOCALE, FORMAT_INIT = (0x643aa2c0,54),(0x6455e6d4,8)
MASK = MASK_RECORD+0xe4
INIT, BODY, EXPIRED, STABILITY = 0x63b04e34,0x63b04ec8,0x63b05052,0x63b0503c
SITES = (
    (INIT,0x63b04e48,0x63f6f860,0x63,"[CompFace] init"),
    (BODY,0x63b04eec,0x63f6f870,0xf1,"[CompFace] Human body is not detected!!"),
    (EXPIRED,0x63b05062,0x63f6f8ce,0xd0,"[CompFace] Expired"),
    (STABILITY,0x63b0507e,0x63f6f8e1,0xd5,"[CompFace] Stabilization mode (%d th time/%d)"),
    (0x63b04fa0,0x63b04fe2,0x63f6f898,0x107,"[CompFace] Too far away!! %d/%d/%d/%d to %d/%d/%d/%d\n"),
)
COORDINATES=(0x70,0x72,0x74,0x76,0x64,0x66,0x68,0x6a)
STATIC_CODE = ((INIT,0x63b04e4c),(BODY,0x63b04ef0),(0x63b04fa0,0x63b04fe6),(0x63d9c07e,0x63d9c098),
               (STABILITY,0x63b05050),(EXPIRED,0x63b05066),(0x63b0506a,0x63b05082),
               (REPORTER,0x63dac88e),(0x63b1bdc4,0x63b1bde8))
FORMAT_PAGES = (0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,0x63abd000,
                0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000)
DATA_PAGES = (0x63f6f000,0x63e39000,0x63e3a000,0x63ed8000,0x645a5000,0x643b6000,
              0x643aa000,0x6455e000)
STACK, OBJ, RECORD = (0x15000000+i*4096 for i in range(3))
SP=STACK+0xd00
REG=tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert unpack_from("<I",image,MASK_SLOT-BASE)==(MASK_RECORD,)
    assert unpack_from("<II",image,MASK_RECORD+0xe0-BASE)==(0,0)
    return image


class Replay:
    def __init__(self,image):
        self.image=image
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        code=sorted({a&~4095 for a,_ in STATIC_CODE}|set(FORMAT_PAGES))
        for page in (*code,*DATA_PAGES):
            perms=u.UC_PROT_READ
            if page in code: perms|=u.UC_PROT_EXEC
            if page in (LOCALE[0]&~4095,FORMAT_INIT[0]&~4095):
                perms|=u.UC_PROT_WRITE
            vm.mem_map(page,4096,perms)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        vm.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(OBJ,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(RECORD,4096,u.UC_PROT_READ)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.memory)

    def code(self,vm,pc,n,_):
        if pc==self.stop:
            vm.emu_stop()
            return
        if pc==REPORTER:
            assert self.visit==[]
            self.report_sp=vm.reg_read(arm.UC_ARM_REG_SP)
            assert self.report_sp==SP-(16 if self.kind==0 else 144 if self.kind==1 else 0)
            assert tuple(vm.reg_read(r) for r in REG[:4])==(1,15,self.line,SOURCE)
            assert vm.reg_read(arm.UC_ARM_REG_LR)==(self.call+4)|1
            args=(self.fmt,*self.args)
            assert bytes(vm.mem_read(self.report_sp,4*len(args)))==pack("<"+"I"*len(args),*args)
            self.visit.append(pc)
        elif pc==FORMAT_RETURN and self.enabled:
            assert self.visit==[REPORTER]
            assert vm.reg_read(REG[0])==len(self.expected)
            sp=vm.reg_read(arm.UC_ARM_REG_SP)
            assert sp==self.report_sp-272
            raw=bytes(vm.mem_read(sp+4,256))
            assert raw[:len(self.expected)+1]==self.expected+b"\0"
            assert raw[len(self.expected)+1:]==b"\xa5"*(255-len(self.expected))
            self.visit.append(pc)
        assert any(lo<=pc<pc+n<=hi for lo,hi in STATIC_CODE) or (
            self.visit and self.enabled and pc&~4095 in FORMAT_PAGES),hex(pc)

    def memory(self,vm,kind,addr,n,value,_):
        if kind==u.UC_MEM_WRITE:
            if addr==OBJ+0x15:
                assert n==1
                self.writes.append((addr,n,value))
            else:
                assert any(lo<=addr<addr+n<=hi for lo,hi in
                           ((STACK,SP+(36 if self.kind==4 else 12)),*((a,a+s) for a,s in (LOCALE,FORMAT_INIT)))),hex(addr)
        elif self.kind==4 and not self.visit and SP<=addr<SP+0x80:
            assert n==2 and addr-SP in COORDINATES
            self.reads.append((addr,n))
        elif addr&~4095 in (OBJ,RECORD,MASK&~4095):
            self.reads.append((addr,n))
        else:
            assert addr&~4095 in (*DATA_PAGES,*FORMAT_PAGES,STACK,
                *(a&~4095 for a,_ in STATIC_CODE)),hex(addr)

    def run(self,kind,mask,first,second):
        self.kind=kind
        entry,self.call,self.fmt,self.line,text=SITES[kind]
        vm=self.vm
        self.writes,self.reads,self.visit=[],[],[]
        vm.mem_write(STACK,b"\xa5"*4096)
        vm.mem_write(OBJ,b"\x81"*4096)
        vm.mem_write(OBJ+0x14,bytes((second&255,first&255)))
        vm.mem_write(RECORD+8,pack("<I",first))
        vm.mem_write(RECORD+0x18,pack("<I",second))
        vm.mem_write(MASK,pack("<I",mask))
        for addr,n in (LOCALE,FORMAT_INIT):
            vm.mem_write(addr,self.image[addr-BASE:addr-BASE+n])
        for i,r in enumerate(REG):
            vm.reg_write(r,(OBJ,OBJ+0x40,RECORD)[i] if i<3 else 0x56310000+i)
        vm.reg_write(REG[4],OBJ)
        coordinates=()
        if kind==4:
            coordinates=tuple((first if i%2 else second)+13*i & 65535 for i in range(8))
            for off,val in zip(COORDINATES,coordinates,strict=True):
                vm.mem_write(SP+off,pack("<H",val))
            vm.reg_write(REG[0],0)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,0x15003001)
        update=(first+1)&255
        report=(kind in (0,2,4) or (kind==1 and first==second) or (kind==3 and update<=second))
        self.stop=self.call+4 if report else (0x63b04ef2 if kind==1 else 0x63b0504a)
        self.enabled=bool(mask & 0x8000)
        self.args=(update,second) if kind==3 and report else coordinates
        self.expected=(text%self.args).encode() if report else b""
        read_set={1:[(RECORD+0x18,4),(RECORD+8,4)],3:[(OBJ+0x15,1),(OBJ+0x14,1)],4:[(SP+off,2) for off in COORDINATES]}
        expect_reads=read_set.get(kind,[])+([(MASK_RECORD+0xe0,4),(MASK,4)] if report else [])
        vm.emu_start(entry|1,0,count=64000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==self.stop
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP-(16 if kind==0 else 144 if kind==1 else 0)
        assert self.reads==expect_reads,(kind,self.reads,expect_reads)
        assert self.writes==([(OBJ+0x15,1,update)] if kind==3 else [])
        assert self.visit==([REPORTER,FORMAT_RETURN] if report and self.enabled else [REPORTER] if report else [])
        assert vm.mem_read(STACK,32)==b"\xa5"*32 and vm.mem_read(SP+(36 if kind==4 else 12),32)==b"\xa5"*32
        label="formatted" if report and self.enabled else "masked_return" if report else "bounded_bypass"
        return label,self.stop,self.expected.decode() if label=="formatted" else ""


def verify(image):
    replay=Replay(image)
    masks=(0,0x4000,0x8000,0x80000001,0xffffffff)
    words=(0,1,0x100,0x10000,0x7fffffff,0x80000000,0xffffffff)
    cases=[(kind,mask,0,0) for kind,mask in product((0,2),masks)]
    cases.extend((1,mask,a,b) for mask,a,b in product(masks,words,words))
    cases.extend((3,mask,old,limit) for mask,old,limit in product(
        masks,range(256),(0,1,127,128,254,255)))
    cases.extend((4,mask,a,b) for mask,a,b in product(masks,(0,127,32768,65535),(0,256,8192,65535)))
    digest=sha256()
    counts={}
    for fixture in cases:
        result=replay.run(*fixture)
        kind=hex(SITES[fixture[0]][2])
        tally=counts.setdefault(kind,{})
        tally[result[0]]=tally.get(result[0],0)+1
        digest.update(json.dumps((fixture,result),separators=(",",":")).encode())
    return {"image_sha256":SHA,"cases":len(cases),"formats":counts,
            "transcript_sha256":digest.hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify the native CompFace report owners, masks and canonical grade."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, INIT, MASK_RECORD, MASK_SLOT, REPORTER, SHA, SITES, SOURCE, stock

OWNERS=(0x63b04e38,0x63b04ec8,0x63b0501c,0x63b0501c,0x63b04ec8)
POINTER_SITES=((0x63b04e34,0x63b04e3a,"r3"),(0x63b04eda,0x63b04ee2,"r3"),
               (0x63b05052,0x63b05058,"r3"),(0x63b0506a,0x63b05072,"r2"),(0x63b04fa0,0x63b04faa,"r3"))
SOURCES=((0x63b04e40,0x63b04e46),(0x63b04ee6,0x63b04eea),
         (0x63b0505c,0x63b05060),(0x63b05078,0x63b0507c),(0x63b04fde,0x63b04fe0))


def check(image,index,refs):
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(address):
        i,=decoder.disasm(image[address-BASE:address-BASE+4],address,count=1)
        return i.mnemonic,i.op_str

    def literal(site,reg):
        mnemonic,args=op(site)
        assert mnemonic=="ldr" and args.startswith(f"{reg}, [pc, #")
        address=((site+4)&~3)+int(args.split("#")[1][:-1],0)
        return unpack_from("<I",image,address-BASE)[0]

    def pic(load,add,reg):
        assert op(add)==("add",f"{reg}, pc")
        return (literal(load,reg)+add+4)&0xffffffff

    assert unpack_from("<I",image,0x64502348-BASE)==(INIT|1,)
    assert image[SOURCE-BASE:].split(b"\0",1)[0]==b"FC/Alg/complemental_person/complemental_person_impl.cpp"
    assert (pic(0x63b1bdc4,0x63b1bdca,"r3")+literal(0x63b1bdc8,"r2"))&0xffffffff==MASK_SLOT
    assert unpack_from("<I",image,MASK_SLOT-BASE)==(MASK_RECORD,)
    assert op(0x63dac86e)==("bl","#0x63b1bdc4")
    assert op(0x63dac872)==("lsrs","r0, r4")
    assert op(0x63dac874)==("tst.w","r0, #1")
    assert op(0x63dac878)==("beq","#0x63dac88a")
    assert op(0x63dac886)==("bl","#0x63abea24")
    assert op(0x63b05050)==("blx","r3")
    assert op(0x63b05048)==("bls","#0x63b0506a")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        assert db.execute("select string_va from string_tag where tag='CompFace' order by string_va").fetchall()==[
            (site[2],) for site in SITES[:4]]
        assert image.count(b"[CompFace]")==5
        for (_,call,fmt,_,text),owner,pointer,source in zip(SITES,OWNERS,POINTER_SITES,SOURCES,strict=True):
            assert db.execute("select kind from call_edge where site_va=? and caller_va=? and callee_va=?",
                              (call,owner,REPORTER)).fetchall()==[("bl",)]
            assert op(call)==("bl",f"#{REPORTER:#x}")
            assert pic(*pointer)==fmt and pic(*source,"r3")==SOURCE
            assert image[fmt-BASE:fmt-BASE+len(text)+1]==text.encode()+b"\0"
            indexed=db.execute("select text from string where va=?",(fmt,)).fetchall()
            assert indexed==([] if fmt==0x63f6f898 else [(text,)])
    for ref in refs:
        shard=json.loads(subprocess.check_output(
            ["git","show",f"{ref}:docs/avcam-map/shards/S9R_residue.json"]))
        row,=(row for row in shard["items"]["tags"] if row["tag"]=="CompFace")
        assert (row["state"],row["strings"])==("LOCATED",4)
    return {"image_sha256":SHA,"tag":"CompFace","prior_revisions":refs,
            "report_sites":[hex(site[1]) for site in SITES]}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["ffd8e757","f7b2c06e"]),indent=2))
```
