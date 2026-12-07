# E2311 — Movie autofocus sign fallback and observation sum

E2240 and E2242 established the stock `Camera::LC::MovieContrastAF` class tables and the observation selector. Two additional exact indexed S9R routines implement independent local numerical operations.

- **`0x63ceb198`, 30 indexed bytes.** Stock first slot `0x644fb850` resolves the Thumb method of `CDirMode_wob_kkd_l`. The original getter at `0x637d27dc` reads the word at `0x641f5be0`. If zero, the method returns the caller's unchanged r1 fallback word without repeating the getter. Otherwise it calls the getter again and returns zero for a positive signed second value or one for a nonpositive value. The fixture keeps the sampled word stable, so the second value on that route is nonzero. The stock RTTI record and slot identify the method. The index has no direct incoming call for this row.
- **`0x63cebd2a`, 22 indexed bytes.** Original BLs at `0x637d6910` and `0x637d69b8` reach this helper. The latter resides in the first method at `0x637d69a8` of the typed `CDirMode_yama_s` table at `0x644fb910`. That caller narrows the result to a halfword at `0x637d69c8`. The helper itself returns the full low 32 bits of the sum of words at offsets `+0x150` and `+0x220`. It independently calls the original observation getter at `0x637da828` before each word load. With a stable selector halfword at `0x640c4b70`, values 1 or 2 use base `0x641f6074`; all other values select the unchanged packaged pointer at `0x645318dc` to base `0x641f65a4`.

On each extraction, 35 direct sign-method returns cover zero, both signs, signed word endpoints, and independent full-width fallback values. The 384 direct sum returns cover both source records, selector values 0, 1, 2, 3, 256 and 65,535, contrasting unselected values, and independent word values with and without wrap. The replay verifies original return PC, restored SP and r4–r11, exact non-stack reads, scoped stack writes and surrounding stack canaries. The observation words and selector are private stable fixtures. The original getters, pointers and branch instructions execute unchanged. The replay calls each identified entry directly and does not enter its enclosing caller. The live measurement producer, changing samples within a call, caller scheduling and physical focus response remain outside scope.

The two rows advance from UNMAPPED to SPEC_READY for these local numerical contracts. No separate grade applies to the original getters, the enclosing `yama_s` method or earlier threshold and direction methods.

## Reproduction

Save both script fences together in `PACKET`. Use Python with assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function SQLite index. Run from the repository root. Both independent ILCE-6400 v2.00 stock extractions supply the same 16,674,456-byte ORIL image at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 34fad715
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 34fad715
```

The matching 202-byte receipts have SHA-256 `4db7f5b44d32860c944e4431dacfbc23927971194385adc1b1e1b33d0ea33b75`.

### verify.py

```python
"""Replay the stock MovieContrastAF sign choice and observation sum."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SIGN, SUM = 0x63ceb198, 0x63cebd2a
GET_SIGN, GET_OBS, SELECT = 0x637d27dc, 0x637da828, 0x637d8f04
WORD, MODE, MODE_SLOT = 0x641f5be0, 0x640c4b70, 0x645ab5c0
A, C, SLOT = 0x641f6074, 0x641f65a4, 0x645318dc
STACK, SP, END = 0x19500000, 0x19500900, 0x19600000
REGS = tuple(getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13))
MASK = 0xffffffff
CODE = {
    SIGN: ((SIGN,SIGN+28),(GET_SIGN,GET_SIGN+8)),
    SUM: ((SUM,SUM+22),(GET_OBS,GET_OBS+22),(SELECT,SELECT+26)),
}


def stock(path):
    assert __debug__
    raw = Path(path).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == SHA
    return raw


def word(raw, address):
    return unpack_from("<I",raw,address-BASE)[0]


def provenance(raw):
    assert 0x637d27e2+word(raw,0x637d27e4) == WORD
    assert 0x637da836+word(raw,0x637da840) == SLOT
    assert 0x637da83e+word(raw,0x637da844) == A
    assert word(raw,SLOT) == C
    got = (0x637d8f0c+word(raw,0x637d8f20)) & MASK
    assert (got+word(raw,0x637d8f24)) & MASK == MODE_SLOT
    assert word(raw,MODE_SLOT)+0x150 == MODE


def verify(raw):
    provenance(raw)
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {address&~4095 for address in
             (SIGN,SUM,GET_SIGN,GET_OBS,SELECT,WORD,MODE,MODE_SLOT,A,C,C+0x220,
              SLOT,SELECT+0x24)}
    for page in sorted(pages):
        vm.mem_map(page,4096,5)
        vm.mem_write(page,raw[page-BASE:page-BASE+4096])
    vm.mem_map(STACK,4096,3)
    reads, writes, calls = [], [], []
    target = SIGN
    floor = SP-8

    def code(cpu, pc, size, _):
        assert any(a<=pc<pc+size<=b for a,b in CODE[target]), hex(pc)
        if pc in (GET_SIGN, GET_OBS, SELECT):
            calls.append(pc)

    def memory(cpu, kind, address, width, value, _):
        if kind == u.UC_MEM_WRITE:
            assert floor<=address<address+width<=SP
            writes.append((address,width))
        elif not floor<=address<address+width<=SP:
            reads.append((address,width))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    digest = sha256()

    def run(expected, expected_reads, expected_calls, fallback):
        regs = [0x15001172+i*0x10203 for i in range(13)]
        regs[1] = fallback
        for reg,val in zip(REGS,regs):
            vm.reg_write(reg,val)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        vm.mem_write(STACK,b"\xa7"*4096)
        reads.clear()
        writes.clear()
        calls.clear()
        vm.emu_start(target|1,END,count=200)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==END
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in REGS[4:12]]==regs[4:12]
        assert vm.reg_read(REGS[0])==expected
        assert reads==expected_reads and calls==expected_calls
        assert [addr for addr,width in writes]==[SP-8,SP-4]+(
            [SP-16,SP-12]*2 if target==SUM else [])
        assert all(width==4 for _,width in writes)
        assert vm.mem_read(STACK,floor-STACK)==b"\xa7"*(floor-STACK)
        assert vm.mem_read(SP,STACK+4096-SP)==b"\xa7"*(STACK+4096-SP)
        digest.update(repr((target,expected,reads,writes,calls)).encode())

    signs = (-0x80000000,-65536,-1,0,1,65536,0x7fffffff)
    fallbacks = (0,1,3,0x80000000,0xffffffff)
    for measured,fallback in product(signs,fallbacks):
        vm.mem_write(WORD,pack("<i",measured))
        n = 2 if measured else 1
        run(int(measured<0) if measured else fallback,
            [(0x637d27e4,4),(WORD,4)]*n,[GET_SIGN]*n,fallback)
        assert vm.mem_read(WORD,4)==pack("<i",measured)

    target = SUM
    floor = SP-16
    values = (0,1,0xffff,0x10000,0x7fffffff,0x80000000,0xfffffffe,0xffffffff)
    modes = (0,1,2,3,0x100,0xffff)
    for mode,x,y in product(modes,values,values):
        mode_data = pack("<H",mode)
        vm.mem_write(MODE,mode_data)
        selected, other = (A,C) if mode in (1,2) else (C,A)
        observed = ((selected+0x150,x),(selected+0x220,y),
                    (other+0x150,x^0x21),(other+0x220,y^0x81))
        for address,value in observed:
            vm.mem_write(address,pack("<I",value))
        getter_reads = [(0x637d8f20,4),(0x637d8f24,4),(MODE_SLOT,4),(MODE,2)]
        getter_reads += [(0x637da844,4)] if selected==A else [(0x637da840,4),(SLOT,4)]
        run((x+y)&MASK,getter_reads+[(selected+0x150,4)]+getter_reads+[(selected+0x220,4)],
            [GET_OBS,SELECT]*2,0x88776655)
        assert vm.mem_read(MODE,2)==mode_data
        assert all(vm.mem_read(a,4)==pack("<I",v) for a,v in observed)
    return dict(image=SHA,sign_returns=len(signs)*len(fallbacks),
                sum_returns=len(modes)*len(values)**2,trace_sha256=digest.hexdigest())


if __name__ == "__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Validate two exact image-matched MovieContrastAF rows and their stock ancestry."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, SIGN, SUM, GET_OBS, GET_SIGN, provenance, stock, word

REFS = ("34fad715","6eab2264")
ROWS = {SIGN:30,SUM:22}
SLOTS = ((0x644fb850,SIGN,"18CDirMode_wob_kkd_l"),
         (0x644fb910,0x637d69a8,"15CDirMode_yama_s"))
SUM_CALLS = [(0x637d6910,0x637d6900,"bl"),(0x637d69b8,0x637d69a8,"bl")]


def git(*args):
    return subprocess.check_output(["git",*args],text=True)


def check(raw,index,refs):
    provenance(raw)
    decoder = Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn, = decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return insn.mnemonic,insn.op_str

    for slot,entry,suffix in SLOTS:
        assert word(raw,slot)==entry|1
        ptr = word(raw,word(raw,slot-4)+4)
        expected = f"N6Camera2LC15MovieContrastAF{suffix}E".encode()+bytes(1)
        assert raw[ptr-BASE:ptr-BASE+len(expected)]==expected
    for pc,_,kind in SUM_CALLS:
        assert op(pc)==(kind,f"#{SUM:#x}")
    for target,calls in ((GET_SIGN,(0x63ceb19c,0x63ceb1a2)),(GET_OBS,(0x63cebd2c,0x63cebd34))):
        assert all(op(site)==("bl",f"#{target:#x}") for site in calls)
    assert op(0x637d69c8)==("uxth","r7, r0")
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        domains = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in ROWS.items():
            assert domains.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            actual = db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                                (va,)).fetchall()
            assert actual==(SUM_CALLS if va==SUM else [])
    audited = []
    for ref in refs:
        sha = git("rev-parse",ref).strip()
        for kind in ("leaf-functions","setting-functions"):
            data = git("show",f"{sha}:docs/avcam-map/{kind}.jsonl")
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in data.splitlines())
        hits = subprocess.run(["git","grep","-inE","63ceb198|63cebd2a",sha,"--","docs/evidence",
                               "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
        assert hits.returncode==1 and not hits.stdout and not hits.stderr
        audited.append(sha)
    return dict(image=SHA,indexed_sizes={hex(k):v for k,v in ROWS.items()},
                direct_sum_sites=[hex(row[0]) for row in SUM_CALLS],refs=audited)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
