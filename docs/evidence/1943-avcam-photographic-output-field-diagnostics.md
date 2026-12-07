# E1943 — Three photographic output and focus-detection comparisons

These checks use the stock ILCE-6400 v2.00 ORIL, 16,674,456 bytes at
0x635c6000, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected index and the S9R ledger each list one canonical format
for each tag below. The verifier enters the two original comparison
routines directly with a private read-only settings record and a marker.
Both originals call 0x63be0c7c to obtain the saved-state base 0x64407c40.

| Tag | Native entry | Current word offset | Requested byte offset | Compare | Equal continuation | Report transfer | Original format |
| --- | --- | --- | --- | --- | --- | --- | --- |
| raw_external_output | 0x63bd9248 | 0x878 | 8 | 0x63bd925e | 0x63bd926e | 0x63bd926a | 0x63f80c04 |
| output_mode | 0x63bd9248 | 0x87c | 9 | 0x63bd9274 | 0x63bd9284 | 0x63bd9280 | 0x63f80c44 |
| set_focal_plane_phase_detection | 0x63bd9b68 | 0x578 | 8 | 0x63bd9b7c | 0x63bd9b90 | 0x63bd9b8c | 0x63f817e1 |

Marker 1 enables comparison. Markers 0 and 2 bypass all three target
comparisons in the respective fixtures. The original loads the complete
32-bit current word and zero-extends the requested byte. Equality tests
the complete resulting words. A difference in the upper 24 bits alone
therefore suffices, even with identical low bytes. The raw r2/r3 values
are checked before the logger. The format uses signed decimal conversion
for those raw words, and the requested operand remains in 0–255.

For each mismatch, the checker transfers to 0x6393ff0c with the exact
indexed format in r0, the original name pointer in r1, the saved word
in r2, and the zero-extended requested value in r3. The original names
are CheckSetRAWExternalOutput at 0x63f85bc2 for the first two formats
and CheckSetFocalPlanePhaseDetection at 0x63f858a7 for the third. The
first two transfers are calls. The phase-detection transfer is a tail
branch. Another comparison in the shared raw-settings checker stays
equal in these fixtures and is outside this packet.

The 63 original runs cover 42 disabled returns, six enabled equal
returns, and 15 isolated enabled mismatches stopping before the
logger. The fixtures distinguish word width, byte zero-extension,
the marker gate, equal continuation and exact report operands.
These are checker-local observations. The logger's body, how saved
values are populated, and camera behavior remain open. The result
supports three LOCATED → DECOMPILED transitions for these canonical
one-format tags.

Run with Python, Unicorn 2.1.4 and, for membership, Capstone 5.0.7
and the corrected index with string xrefs. Run membership from the repository root so it can load the pinned, pre-promotion shard from Git.

```sh
python verify.py "$ORIL_IMAGE" > replay.json
python verify.py "$ORIL_REEXTRACTED_IMAGE" > replay-repeat.json
cmp replay.json replay-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX"
```

The two replay receipts agree and have SHA-256
`d69dd3a28b98bdc0342136a8b24956eaae51b52b7886b9dc472bf4627caa2fd3`.
The three grades were LOCATED on baseline df6185b3 and pending heads
9ba41908 and 8b03de67.

### verify.py

```python
"""Replay three checker-local diagnostic comparisons on private saved state."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
RAW, PHASE, HELPER, LOG = 0x63bd9248,0x63bd9b68,0x63be0c7c,0x6393ff0c
CTX, REQUEST, STACK, RET = 0x64407c40,0x10001000,0x10002000,0x10003000
SP = STACK+2048
REG = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(4))
FIELDS = {
    "raw_external_output": (RAW,0x878,8,0x63bd925e,0x63bd926e,0x63bd926a,0x63f80c04,0x63f85bc2),
    "output_mode": (RAW,0x87c,9,0x63bd9274,0x63bd9284,0x63bd9280,0x63f80c44,0x63f85bc2),
    "set_focal_plane_phase_detection": (PHASE,0x578,8,0x63bd9b7c,0x63bd9b90,0x63bd9b8c,0x63f817e1,0x63f858a7),
}
CODE = {RAW:(RAW,0x63bd92b2), PHASE:(PHASE,0x63bd9b92)}
LITERALS = {RAW:(0x63bd92b4,0x63bd92c4), PHASE:(0x63bd9b94,0x63bd9b9c)}
NAMES = {RAW:b"CheckSetRAWExternalOutput", PHASE:b"CheckSetFocalPlanePhaseDetection"}


def run(image, field, gate, current, requested):
    entry,old_off,req_off,cmp,equal,report,fmt,name = field
    cpu = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for address in (entry,HELPER):
        page = address & ~4095
        cpu.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    cpu.mem_map(CTX&~4095,8192,u.UC_PROT_READ)
    cpu.mem_map(REQUEST,4096,u.UC_PROT_READ)
    cpu.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    cpu.mem_write(CTX+old_off,pack("<I",current))
    cpu.mem_write(REQUEST+req_off,bytes([requested]))
    for reg,value in ((REG[0],REQUEST),(REG[1],gate),(arm.UC_ARM_REG_SP,SP),(arm.UC_ARM_REG_LR,RET|1)):
        cpu.reg_write(reg,value)

    reads = ({(CTX+off,4) for off in (0x878,0x87c,0x880)} |
             {(REQUEST+off,1) for off in range(8,14)}) if entry == RAW else {
                  (CTX+0x578,4),(REQUEST+8,1)}
    seen,stops = [],[]

    def step(machine, pc, n, _):
        assert any(a <= pc < pc+n <= b for a,b in (CODE[entry],(HELPER,HELPER+6))),hex(pc)
        seen.append(pc)

    def memory(machine, kind, addr, n, value, _):
        if SP-16 <= addr < addr+n <= SP:
            return
        lo,hi = LITERALS[entry]
        assert kind == u.UC_MEM_READ
        assert (addr,n) in reads or (addr,n)==(0x63be0c84,4) or lo<=addr<addr+n<=hi

    def invalid(machine,kind,addr,n,value,_):
        assert kind==u.UC_MEM_FETCH_UNMAPPED and addr in (RET,LOG), (kind,hex(addr))
        stops.append(addr)
        return False

    cpu.hook_add(u.UC_HOOK_CODE,step)
    cpu.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    cpu.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        cpu.emu_start(entry|1,0,count=100)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED,error

    operands = tuple(cpu.reg_read(reg) for reg in REG)
    if gate!=1:
        assert stops==[RET] and cmp not in seen and report not in seen
    elif current==requested:
        assert stops==[RET] and cmp in seen and equal in seen and report not in seen
    else:
        assert stops==[LOG] and cmp in seen and report in seen and equal not in seen
        assert operands==(fmt,name,current,requested)
    if stops==[RET]:
        assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP
    return [gate,current,requested,*stops,list(operands),
            [hex(pc) for pc in seen if pc in (cmp,equal,report)]]


def main():
    assert __debug__
    image = Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cases = {}
    for tag,field in FIELDS.items():
        fmt,name = field[-2:]
        text = f"FW: LiroSeq ParamCheckErr@%s[{tag}] cur:%d req:%d".encode()+b"\0"
        assert image[fmt-BASE:fmt-BASE+len(text)]==text
        caller = NAMES[field[0]]+b"\0"
        assert image[name-BASE:name-BASE+len(caller)]==caller
        cases[tag] = [run(image,field,gate,old,new) for gate in (0,1,2)
                      for old,new in ((0,0),(254,254),(0,254),(254,0),(0x800000fe,254),(0xfffffffe,254),(254,255))]
    print(json.dumps({"image_sha256":SHA,"cases":cases},indent=2))


if __name__=="__main__":
    main()
```

### membership.py

```python
"""Verify exactly one indexed format per tag and its original owner."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, SHA, FIELDS, RAW, PHASE, HELPER, LOG

CALLS = {RAW:0x63bd924e, PHASE:0x63bd9b6e}
LOADS = {
    "raw_external_output": (0x63bd9258,"r2, [r0, #0x878]",0x63bd925c,"r3, [r4, #8]"),
    "output_mode": (0x63bd926e,"r2, [r5, #0x87c]",0x63bd9272,"r3, [r4, #9]"),
    "set_focal_plane_phase_detection": (0x63bd9b76,"r2, [r0, #0x578]",0x63bd9b7a,"r3, [r4, #8]"),
}


def main():
    assert __debug__
    image_path,index,*ledgers = map(Path,sys.argv[1:])
    image = image_path.read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    cs = Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def insn(va):
        i = next(cs.disasm(image[va-BASE:va-BASE+4],va))
        return i.mnemonic,i.op_str

    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        for tag,(entry,_,_,cmp,equal,report,fmt,_) in FIELDS.items():
            assert db.execute("select string_va from string_tag where tag=?",(tag,)).fetchall()==[(fmt,)]
            assert db.execute("select origins from function where va=?",(entry,)).fetchall()==[("command-checker,prologue",)]
            assert insn(CALLS[entry])==("bl",f"#{HELPER:#x}")
            a,aop,b,bop = LOADS[tag]
            assert insn(a)==("ldr.w",aop) and insn(b)==("ldrb",bop)
            assert insn(cmp)==("cmp","r2, r3") and insn(cmp+2)==("beq",f"#{equal:#x}")
            assert insn(report)==("bl" if entry==RAW else "b.w",f"#{LOG:#x}")

    baseline = 'df6185b364259e5473c51315fd71735096ee927d:docs/avcam-map/shards/S9R_residue.json'
    snapshots = [subprocess.check_output(['git','show',baseline])]
    snapshots.extend(path.read_bytes() for path in ledgers)
    for snapshot in snapshots:
        data = json.loads(snapshot)
        assert data["domain"]=="9R" and data["image"]["sha256"]==SHA
        for tag in FIELDS:
            row, = [item for item in data["items"]["tags"] if item["tag"]==tag]
            assert (row["strings"],row["state"])==(1,"LOCATED")
    print(json.dumps({"image_sha256":SHA,"verified_tags":list(FIELDS),"ledgers_checked":len(snapshots)},indent=2))


if __name__=="__main__":
    main()
```
