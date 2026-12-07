# E1925 — Exposure-factor reference selection and lower clamp

The input is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at
0x635c6000, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

The corrected 58,144-entry index assigns the exact 40-byte prologue at
0x63dbb3c4 to S9R. In the original ExtInfo/EC_SetExtInfo.cpp owner
0x63ba1afc, instruction 0x63ba1f9c reads the input halfword at r6+0x174.
The call at 0x63ba1fa0 returns a word that the caller stores unmodified
at r5+0x704 and sl+0x4c4. Membership checks those original instructions,
the named source reference at 0x63f7a026 and all three direct call edges.
The second caller's source identity remains open.

## Local numeric contract

For a stable input code in the admitted unsigned range 0 to 0x4000,
define the intermediate for key `a` as follows.

- Let `d = 0x1000 - a`, `i = d mod 256`, and
  `q = 16 - floor(d / 256)`, using the mathematical floor for negative d.
- Read a little-endian halfword at 0x64590384 + 4*i and add 65,536.
  Multiply by the stock literal 1,000,000 in a full unsigned product.
- Shift the product logically right by q, which ranges from 0 to 64
  here. Keep the low unsigned word. A shift by 64 yields zero.

The routine evaluates this intermediate for the input first. It
evaluates it again with key 0x1353 and uses the second result exactly
when input is below 0xb00, byte 0x6449aaae differs from 1, and bit 3
of byte 0x64425daa is clear. Otherwise it uses the first result.
It returns the larger of 1 and the selected unsigned word in r0.

The image supplies the instructions, pointer slots, table and scale
literal. The two setting bytes are staged, then read through the
stock original pointer path. The 1,088 native returns cover every
exponent table cell, 30 alternate-key cases, the threshold on both
sides, preserved and discarded flag bits, shifts across 32 and
through 64, and lower-bound results. The verifier asserts the exact
table reads, original call order, full product and shift operands,
no non-stack writes, return value, restored SP and preserved r4–r11.
The live producers of the two setting bytes and physical units of
the halfword and returned factor remain open.

## Reproduction and credit

Use Python and Unicorn 2.1.4. Membership also needs Capstone 5.0.7
and the corrected first-party index with string xrefs. Run membership
from the project root. Optional prior ledgers are scanned for overlap.

```sh
python verify.py "$ORIL_IMAGE" > replay.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" [prior-ledger ...]
```

The two matching receipts have SHA-256
`dab5bcb3c96c6afcee3d63e0a50aa365693ab7c3b30cc7b4656adee70a2151ec`.
The exact address is absent from the tracked documentation on main
a81ea8bd, the pending #350 head 94ec3316, and 121 prior proposals.
This supports one UNMAPPED → SPEC_READY transition for the stated
local contract. The exponent dependency already has E1898 credit.
The other numeric leaves have no exact index rows and receive no
separate grade.

### verify.py

```python
"""Replay the original EC limited exposure gain with stock exponent data."""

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
           stop=RET,calls=(),stack_bytes=None,table_reads=None):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed_reads=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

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
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if table_reads is not None and kind == u.UC_MEM_READ and TABLE <= addr < TABLE+1024:
            observed_reads.append((addr,n))
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if table_reads is not None:
        assert observed_reads==table_reads
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


ENTRY, GAIN, TEST, SHIFT, EXPO = 0x63dbb3c4, 0x63b4d060, 0x63b4d3d0, 0x63ac30a8, 0x63940224
TABLE = 0x64590384
SELECTOR, FLAGS = 0x6449aaae, 0x64425daa
CODE = ((ENTRY, ENTRY+40), (GAIN, GAIN+34), (TEST, TEST+48),
        (SHIFT, SHIFT+24), (EXPO, EXPO+38))
STOCK = ((0x63b4d084,0x63b4d088), (0x63b4d400,0x63b4d40c),
         (0x6394027c,0x63940284), (0x64590384,0x64590784),
         (0x645a3144,0x645a3148), (0x645a565c,0x645a5660), (0x645a676c,0x645a6770))
PRESERVED = {i:0xa8000200+i for i in range(4,12)}
U32 = (1 << 32) - 1


def case(code, selector, flags):
    chosen = 0x1353 if code < 0xb00 and selector != 1 and not (flags & 8) else code
    keys = (code,) if chosen == code else (code, chosen)
    indexes = [(0x1000 - key) % 256 for key in keys]
    shifts = [16 - ((0x1000 - key) // 256) for key in keys]
    products = [(0x10000 + unpack_from('<H', orig(TABLE+i*4,2))[0]) * 1000000 for i in indexes]
    bounded = max(1, (products[-1] >> shifts[-1]) & U32)
    result,writes,observed,pcs,_,regs = replay(
        ENTRY,{0:code,**PRESERVED},CODE,
        readonly=((SELECTOR,SELECTOR+1),(FLAGS,FLAGS+1)), original=STOCK,
        staged=((SELECTOR,bytes([selector])),(FLAGS,bytes([flags]))),
        limit=160, calls=(GAIN, TEST, SHIFT, EXPO), stack_bytes=32,
        table_reads=[(TABLE+i*4,2) for i in indexes])
    expected = [(GAIN,code),(EXPO,indexes[0]),(SHIFT,products[0]&U32),(TEST,code)]
    if len(keys)>1:
        expected.extend(((GAIN,chosen),(EXPO,indexes[-1]),(SHIFT,products[-1]&U32)))
    assert [(pc,args[0]) for pc,args in observed] == expected
    assert [(args[1],args[2]) for pc,args in observed if pc == SHIFT] == [
        (product >> 32, shift) for product,shift in zip(products,shifts)]
    assert result == bounded and not writes
    assert all(regs[reg] == value for reg,value in PRESERVED.items())
    return [code,selector,flags,chosen,result,len(pcs)]


assert orig(0x63b4d084,4) == pack("<I",1000000)
cases = [case(0xd00+i,selector,flags)
         for i in range(256) for selector,flags in ((0,0),(1,0),(0,8))]
cases.extend(case(code, selector, flags)
             for code in (0,1,255,256,0xaff,0xb00,0xb01,0x1000,0x1001,0x1353,0x1fff,0x2000,0x2fff,0x3eff,0x3f00,0x4000)
             for selector in (0,1,2,255) for flags in (0,1,8,9,255))
print(json.dumps({"image_sha256":SHA,"entry":hex(ENTRY),"native_returns":len(cases),"cases":cases},separators=(",",":")))
```

### membership.py

```python
"""Check the exact S9R row, original caller, and optional prior evidence."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards as shards

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, SIZE = 0x63dbb3c4, 40
OWNER, SOURCE = 0x63ba1afc, 0x63f7a026
SITES = ((0x63b88830,0x63b87ea8), (0x63b88842,0x63b87ea8), (0x63ba1fa0, OWNER))
OPERANDS = {
    0x63ba1f9c: ("ldrh.w", "r0, [r6, #0x174]"),
    0x63ba1fb8: ("str.w", "r0, [r5, #0x704]"),
    0x63ba1fbc: ("str.w", "r0, [sl, #0x4c4]"),
}


def verify(image, index, prior):
    if not __debug__:
        raise RuntimeError("Run without -O")
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def instruction(va):
        insn = next(cs.disasm(image[va-BASE:va-BASE+4], va))
        return insn.mnemonic, insn.op_str

    label = b"ExtInfo/EC_SetExtInfo.cpp\0"
    assert image[SOURCE-BASE:SOURCE-BASE+len(label)] == label
    for va, expected in OPERANDS.items():
        assert instruction(va) == expected
    for site, _ in SITES:
        assert instruction(site) == ("bl", f"#{ENTRY:#x}")

    with shards._connect(index) as db:
        data = shards._signals(db)
        domains = shards._propagate(shards._own_domains(data), data)
        assert data["meta"]["image_sha256"] == SHA and len(data["functions"]) == 58144
        assert domains.get(ENTRY, "9R") == "9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?", (ENTRY,)).fetchall() == [
            (SIZE, "code", "prologue")
        ]
        for leaf in (0x63b4d060,0x63b4d3d0,0x63ac30a8):
            assert not db.execute("SELECT 1 FROM function WHERE va=?", (leaf,)).fetchone()
        assert db.execute(
            "SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va", (ENTRY,)
        ).fetchall() == [(site, owner, "bl") for site,owner in SITES]
        assert db.execute(
            "SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?", (OWNER, SOURCE)
        ).fetchone()

    matcher = re.compile(rf"(?<!\w)(?:{ENTRY:#x}|{ENTRY})(?!\w)", re.I)
    for path in prior:
        assert not matcher.search(path.read_text()), f"Potential overlap in {path}"
    return {
        "image_sha256": SHA, "total_index_rows": 58144, "shard": "9R",
        "entry": hex(ENTRY), "size": SIZE, "caller_with_source": hex(OWNER),
        "source": label[:-1].decode(), "call_sites": [hex(site) for site,_ in SITES],
        "prior_files_checked": len(prior),
    }


if __name__ == "__main__":
    image, index, *prior = map(Path, sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(), index, prior), indent=2))
```
