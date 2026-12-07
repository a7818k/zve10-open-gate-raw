# E2227 — Adjacent white-balance calibration record transfers

E2224 established the original seven-value white-balance transfer and its slot selector `0x63d4188a`. The original calibration caller at `0x63dc5a88` also uses that selector. Its local slice `[0x63dc5b14, 0x63dc5b4c)` loads request byte +0x4e. It calls the first routine only when that byte is 1 and its selected slot is present. The other two calls each require their own selected slot to be present. The argument instructions and original BLs tie all three transfers to the same source record and give distinct offsets. The second caller at `0x6395a5c4` independently has native BLs to all three.

| Exact S9R entry | Indexed bytes | BL in calibration caller | Numeric contract |
| --- | ---: | --- | --- |
| `0x63ccdd70` | 68 | `0x63dc5b28` | From source +0, widens five u16 values to five u32 words at destination +0x10a28, +0x10a2c, +0x10a30, +0x10a34 and +0x10a48. The last fills the exact gap preserved by the E2224 white-balance transfer. |
| `0x63cc43bc` | 104 | `0x63dc5b38` | From source +0xc, copies eight u32 values to the consecutive destination words +0x1118c…+0x111a8. |
| `0x63cc452e` | 226 | `0x63dc5b48` | From source +0x2c, widens one u16 into the word at destination +0x880. |

Each routine calls the unchanged original getter at `0x63cbe090`, which resolves its destination base from slot +4. The first two leave the last written word address in r0. The third leaves the destination base in r0. These are observed register values. The third indexed row begins at `0x63cc452e` and spans 226 bytes. Its actual wrapper occupies 18 bytes up to but excluding `0x63cc4540`: the 4-byte branch at `0x63cc453c` transfers to the original leaf `0x63cc4528`, which performs the one word store and returns at `0x63cc452c`. The following code beginning at `0x63cc4540` is outside this execution and contract.

Each extraction reproduces 72 independent direct returns and 768 full caller slices, with 936 child returns total across both kinds of runs. The parent cases stage the live source and three resolved slot registers, cover all eight slot-presence combinations and distinguish request values 0, 1, 2 and 255. They run each actual BL and its original child return when selected. The separate direct cases vary the same source words and call each child with its slot and source argument. The verifier checks exact ordered reads and writes, preserved input and slot pages, destination canaries, preserved registers and SP. The parent verification stops before the next conditional at `0x63dc5b4c`. This verifies the local field transfers on disjoint private records. Units, live data sources, physical backing and later caller operations are outside scope.

All three functions were UNMAPPED on both checked baselines and qualify for SPEC_READY. E2224 mentions `0x63ccdd70` as an exclusive code bound. It credits a different transfer. No caller or helper receives additional credit.

## Reproduction

Use Python with assertions enabled and the repository root as the working directory, Unicorn 2.1.4, Capstone 5.x, and the corrected 58,144-entry SQLite index. Both independent ILCE-6400 v2.00 stock ORIL extractions are 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the two scripts together under `PACKET`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX"
```

Membership defaults to `add90a8b`. Both images also pass with explicit refs `add90a8b 93cafe37` after the index path. Twin receipt SHA-256 is `461be2be5990ed65fede177e6d2d5a02ddefdd3b27b4534ed4eca3b9acdfe6b6`.

### verify.py

```python
"""Verify the original three calibration-record transfers and their caller slice."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OWNER, START, STOP, GETTER = 0x63dc5a88, 0x63dc5b14, 0x63dc5b4c, 0x63cbe090
ENTRIES = (0x63ccdd70, 0x63cc43bc, 0x63cc452e)
SIZES = (68, 104, 226)
CALLS = (0x63dc5b28, 0x63dc5b38, 0x63dc5b48)
AUX_CALLS = ((0x6395a6fc,), (0x6395a67e, 0x6395a70e), (0x6395a692, 0x6395a726))
FIELDS = ((0x10a28,0x10a2c,0x10a30,0x10a34,0x10a48), tuple(range(0x1118c,0x111ac,4)), (0x880,))
WIDTHS, SOURCE_OFFSETS = (2,4,2), (0,0xc,0x2c)
DESTS = (0x21100000,0x21200000,0x21300000)
TABLE, SOURCE, STACK, RET = (0x21400000,0x21500000,0x21600000,0x21700000)
SP = STACK+0x800
SLOTS = tuple(TABLE+n for n in (0x20,0x60,0xa0))
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((START,STOP),(GETTER,GETTER+4),(0x63ccdce0,0x63ccdd10),
        (0x63ccdd40,0x63ccdd4c),(0x63ccdd70,0x63ccddb4),(0x63cc435c,0x63cc4424),
        (0x63cc4528,0x63cc4540))


def stock(path):
    image = Path(path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == SHA
    return image


def verify(image):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({lo&~4095 for lo,_ in CODE}):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for lo,hi in CODE:
        vm.mem_write(lo,image[lo-BASE:hi-BASE])
    pages = tuple((base+fields[0])&~4095 for base,fields in zip(DESTS,FIELDS,strict=True))
    for page in (SOURCE,TABLE):
        vm.mem_map(page,4096,u.UC_PROT_READ)
    for page in (*pages,STACK):
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    access, entries, returns, tails = [], [], [], []
    resume = {pc+4:i for i,pc in enumerate(CALLS)}

    def code(cpu,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in ENTRIES:
            entries.append((pc,cpu.reg_read(R[0]),cpu.reg_read(R[1])))
        if pc in resume and entries and entries[-1][0]==ENTRIES[resume[pc]]:
            returns.append((pc,cpu.reg_read(R[0]),cpu.reg_read(arm.UC_ARM_REG_SP)))
        if pc==0x63cc4528:
            tails.append((pc,cpu.reg_read(R[0]),cpu.reg_read(R[1])))

    def memory(cpu,kind,a,n,value,_):
        if SP-16<=a<a+n<=SP:
            assert n==4 and not a%4
        else:
            access.append((kind,a,n,value if kind==u.UC_MEM_WRITE else 0))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    sentinel = bytes((i*37+91)%256 for i in range(4096))
    slot_page = bytearray(sentinel)
    for slot,base in zip(SLOTS,DESTS,strict=True):
        pack_into("<I",slot_page,slot-TABLE+4,base)
    vm.mem_write(TABLE,bytes(slot_page))
    seed = [0xedab2900+i for i in range(13)]
    counts = Counter()
    digest = sha256()
    for case, shift, (mask,gate,only) in product(
            range(8),(0,0x170,0x5a4),
            [(m,g,None) for m,g in product(range(8),(0,1,2,255))]
            + [(1<<i,1,i) for i in range(3)]):
        src = SOURCE+0x80+shift
        source_page = bytearray(sentinel)
        expected_pages = [bytearray(sentinel) for _ in pages]
        present = [bool(mask&(1<<i)) for i in range(3)]
        active = list(present)
        active[0] &= gate==1
        read,write = u.UC_MEM_READ,u.UC_MEM_WRITE
        expected = [] if only is not None else [(read,src+0x4e,1,0)]
        source_page[src-SOURCE+0x4e] = gate
        expected_entries, expected_returns, expected_tails = [], [], []
        result = None
        for i,(entry,fields,width,off,slot,base,page) in enumerate(
                zip(ENTRIES,FIELDS,WIDTHS,SOURCE_OFFSETS,SLOTS,DESTS,pages,strict=True)):
            cap = (1<<(8*width))-1
            ip = src+off
            for j,field in enumerate(fields):
                value = (0,cap,1,cap//2,cap//2+1,0x8001+j,
                         (0x915e27ab*(1+i+3*j))&cap,
                         (0x7f204080+0x10203*j)&cap)[(case+j+i)%8]
                pack_into("<H" if width==2 else "<I",source_page,ip-SOURCE+j*width,value)
                if active[i]:
                    expected.extend(((read,slot+4,4,0),(read,ip+j*width,width,0),
                                     (write,base+field,4,value)))
                    pack_into("<I",expected_pages[i],base+field-page,value)
            if active[i]:
                result = base if i==2 else base+fields[-1]
                expected_entries.append((entry,slot,ip))
                expected_returns.append((CALLS[i]+4,result,SP))
                if i==2:
                    expected_tails.append((0x63cc4528,base,value))
        regs = seed.copy()
        regs[5] = src
        for i,reg in enumerate((11,8,10)):
            regs[reg] = SLOTS[i] if present[i] else 0
        if only is not None:
            regs[0],regs[1] = SLOTS[only],src+SOURCE_OFFSETS[only]
        vm.mem_write(SOURCE,bytes(source_page))
        for page in pages:
            vm.mem_write(page,sentinel)
        vm.mem_write(STACK,sentinel)
        for r,v in zip(R,regs,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        for log in (access,entries,returns,tails):
            log.clear()
        end = RET if only is not None else STOP
        begin = ENTRIES[only] if only is not None else START
        vm.emu_start(begin|1,end,count=500)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==end
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        if result is not None:
            assert vm.reg_read(R[0])==result
        if only is None:
            if active[2]:
                returns.append((STOP,vm.reg_read(R[0]),vm.reg_read(arm.UC_ARM_REG_SP)))
            regs[4] = regs[0]
        assert [vm.reg_read(r) for r in R[4:12]]==regs[4:12]
        assert (entries,returns,tails)==(expected_entries,expected_returns if only is None else [],expected_tails)
        assert access==expected,(case,shift,mask,gate,only,access,expected)
        for page,want in zip(pages,expected_pages,strict=True):
            assert vm.mem_read(page,4096)==want
        assert vm.mem_read(SOURCE,4096)==source_page
        assert vm.mem_read(TABLE,4096)==slot_page
        stack = vm.mem_read(STACK,4096)
        assert stack[:0x7f0]==sentinel[:0x7f0] and stack[0x800:]==sentinel[0x800:]
        counts["direct_returns" if only is not None else "parent_windows"]+=1
        for i,enabled in enumerate(active):
            counts[f"child_{i+1}_returns"]+=int(enabled)
        digest.update(repr((case,shift,mask,gate,only,access,entries,returns,tails)).encode())
    print(json.dumps(dict(image=SHA,trace_sha256=digest.hexdigest(),**counts),sort_keys=True))


if __name__=="__main__":
    assert __debug__
    verify(stock(sys.argv[1]))
```

### membership.py

```python
"""Authenticate the exact S9R starts and original calibration arguments."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import AUX_CALLS, BASE, CALLS, ENTRIES, GETTER, OWNER, SHA, SIZES, START, STOP, stock


def check(path,index,*refs):
    image = stock(path)
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn, = md.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return insn.mnemonic,insn.op_str

    anchors = {
        START:("ldrb.w","r3, [r5, #0x4e]"),
        0x63dc5b18:("cmp","r3, #1"),
        0x63dc5b24:("mov","r0, fp"),
        0x63dc5b26:("mov","r1, r5"),
        0x63dc5b32:("mov","r0, r8"),
        0x63dc5b34:("add.w","r1, r5, #0xc"),
        0x63dc5b42:("mov","r0, sl"),
        0x63dc5b44:("add.w","r1, r5, #0x2c"),
        STOP:("cbz","r7, #0x63dc5b5a"),
        GETTER:("ldr","r0, [r0, #4]"),
        GETTER+2:("bx","lr"),
        0x63dc5a9e:("bl","#0x63d4188a"),
        0x63dc5ad6:("bl","#0x63d4188a"),
        0x63cc4536:("ldrh","r1, [r4]"),
        0x63cc453c:("b.w","#0x63cc4528"),
        0x63cc4528:("str.w","r1, [r0, #0x880]"),
        0x63cc452c:("bx","lr"),
        0x63cc4540:("add.w","r0, r0, #0x11800"),
    }
    for pc,want in anchors.items():
        assert op(pc)==want,(hex(pc),op(pc),want)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==SHA and len(signals["functions"])==58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for ea,size,site,aux in zip(ENTRIES,SIZES,CALLS,AUX_CALLS,strict=True):
            assert owners.get(ea,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ea,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (ea,)).fetchall()==[(pc,0x6395a5c4,"bl") for pc in aux]+[(site,OWNER,"bl")]
            assert all(op(pc)==("bl",f"#{ea:#x}") for pc in (*aux,site))
    refs = refs or ("add90a8b",)
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            raw = subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            assert not set(ENTRIES).intersection(int(str(r["va"]),0) for r in map(json.loads,raw.splitlines()))
        for ea in ENTRIES:
            hit = subprocess.run(["git","grep","-in",f"{ea:x}",ref,"--","docs/evidence",
                                  "docs/map/sources","docs/avcam-map/shards"],capture_output=True,text=True)
            assert not hit.stderr and hit.returncode in (0,1)
            if hit.returncode==0:
                assert ea==ENTRIES[0] and len(hit.stdout.splitlines())==1
                assert ":docs/evidence/2224-avcam-white-balance-coefficient-publication.md:" in hit.stdout
                assert "(0x63ccdd4c,0x63ccdd70)" in hit.stdout
    print(json.dumps(dict(image=SHA,shard="S9R",entries=[hex(a) for a in ENTRIES],
                          index_sizes=SIZES,refs=refs),sort_keys=True))


if __name__ == "__main__":
    assert __debug__
    check(*sys.argv[1:])
```
