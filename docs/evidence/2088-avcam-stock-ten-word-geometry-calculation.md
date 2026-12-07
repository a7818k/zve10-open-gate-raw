# E2088 — Native image-window descriptor arithmetic

The cross-build name table attributes the original ILCE-6400
`0x63cd7ba4` to the same 82-byte body as the annotated ZV-E10
`DfeZpdCtl_compute_window` entry. The original ILCE-6400 code is the
authority for the results below. The stock index contains an exact
82-byte S9R prologue. The original direct call at `0x63cd7c2a`, in
`0x63cd7bf6`, establishes the entry. The caller and all descriptor
consumers stay outside this execution.

The leaf takes a private aligned object pointer and three scalar
arguments `a, b, c` in R0–R3. At entry SP it reads the four words
`d, e, f, out`. The upstream annotation attributes unsigned halfword
origins to `a, b, e, f` and signed halfword origins to `c, d`. The
replay admits those numerical domains with signed inputs extended
to words. The object, 40-byte output descriptor and stack are
disjoint. Let `p = 2(a*d+c)` and `n = a*b`. Every output retains its
low 32 bits. The first object store writes `p` at offset `+0x18`.

| Output offset | Expected word |
| --- | --- |
| `+0x00` | `p - 0x60000` |
| `+0x04` | `32` |
| `+0x08` | `2(n - 16)` |
| `+0x0c` | `1` |
| `+0x10` | `-2n` |
| `+0x14` | `floor(e/16) - 1` |
| `+0x18` | `2(a - n - e)` |
| `+0x1c` | `f - 1` |
| `+0x20, +0x24` | `0` |

The verifier compares independent integer arithmetic with the
original native execution. It checks the actual store order, including
the first object store and descriptor slots 1 and 3 preceding slots
0 and 2. It checks the four original stack reads, preserved surrounding
record bytes, restored SP and callee-saved registers, and the real
native return with R0=1. The vectors include the three documented
cross-build fixtures, signed extremes, descriptor extent boundaries,
and cases where an intermediate or final value wraps at 32 bits.
The contract covers the original private-record result. Target mode
values, register configuration and pixel delivery are outside scope.

Both independent ILCE-6400 v2.00 extractions are 16,674,456 bytes,
base `0x635c6000`, SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Each matching receipt records 9,602 native returns and 105,622
exact stores. Receipt SHA-256
`d9be2334c43844a3a731fe5fa0656d63eb371f58c557d9599fd3397381a0c45a`.
On `14eada64` and `49d459e9` the two cross-build annotation files
are the sole prior mentions and explicitly carry no grade. The
same check passes the adjacent `f3ca4799`, `a9cbcb5a` and
`74592171` topics. Only the exact entry is proposed for `SPEC_READY`.

From the repository root, use Capstone 5.0.7 and Unicorn 2.1.4.
Set `PACKET` to the scripts' directory, `IMAGE_A` and `IMAGE_B`
to the two local stock extractions and `INDEX_DIR` to a fresh output.

```sh
python -m tools.research.avcam_indexer build "$IMAGE_A" --out "$INDEX_DIR"
PYTHONPATH=. python "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite" 14eada64 49d459e9
python "$PACKET/verify.py" "$IMAGE_A" > "$PACKET/receipt.json"
python "$PACKET/verify.py" "$IMAGE_B" > "$PACKET/receipt-repeat.json"
cmp "$PACKET/receipt.json" "$PACKET/receipt-repeat.json"
shasum -a 256 "$PACKET/receipt.json"
```

### verify.py

```python
"""Replay only the stock ten-word geometry arithmetic leaf on private records."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE, ENTRY, END_PC = 0x635c6000, 0x63cd7ba4, 0x63cd7bf6
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OBJECT, OUTPUT, STACK, RETURN = 0x13000000, 0x13001000, 0x13002000, 0x13003000
SP = STACK+0x800
MASK = 0xffffffff
REGS = (a.UC_ARM_REG_R0,a.UC_ARM_REG_R1,a.UC_ARM_REG_R2,a.UC_ARM_REG_R3)
SAVED = (a.UC_ARM_REG_R4,a.UC_ARM_REG_R5,a.UC_ARM_REG_R6,a.UC_ARM_REG_R7,
         a.UC_ARM_REG_R8,a.UC_ARM_REG_R9,a.UC_ARM_REG_R10,a.UC_ARM_REG_R11)


def oracle(inputs):
    columns, lines, origin, slope, span, extent = inputs
    p = 2*(columns*slope+origin)
    n = columns*lines
    words = (p-0x60000, 32, 2*(n-16), 1, -2*n, span//16-1,
             2*(columns-n-span), extent-1, 0, 0)
    return p&MASK, tuple(word&MASK for word in words)


class Replay:
    def __init__(self, image):
        assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
        vm = self.vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        code = ENTRY & ~4095
        vm.mem_map(code,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.mem_write(code,image[code-BASE:code-BASE+4096])
        for page in (OBJECT,OUTPUT,STACK):
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_map(RETURN,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE,self.step)
        vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ,self.read)

    @staticmethod
    def step(vm,pc,size,_):
        assert ENTRY <= pc < pc+size <= END_PC, hex(pc)

    def write(self,vm,kind,address,size,value,_):
        if not SP-16 <= address < address+size <= SP:
            self.writes.append((address,size,value&MASK))

    def read(self,vm,kind,address,size,value,_):
        if not SP-16 <= address < address+size <= SP:
            self.reads.append((address,size))

    def run(self,inputs):
        vm = self.vm
        columns,lines,origin,slope,span,extent = inputs
        p,words = oracle(inputs)
        obj = OBJECT+0x40
        out = OUTPUT+0x80
        obj_pattern = bytes((i*19+71)&255 for i in range(64))
        out_pattern = bytes((i*13+5)&255 for i in range(56))
        vm.mem_write(obj,obj_pattern)
        vm.mem_write(out-8,out_pattern)
        vm.mem_write(SP-32,b"\xa5"*64)
        vm.mem_write(SP,pack("<iIII",slope,span,extent,out))
        for reg,value in zip(REGS,(obj,columns,lines,origin)):
            vm.reg_write(reg,value&MASK)
        preservation = tuple(0x539d1e00+i for i in range(8))
        for reg,value in zip(SAVED,preservation):
            vm.reg_write(reg,value)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,RETURN|1)
        self.reads,self.writes = [],[]
        vm.emu_start(ENTRY|1,RETURN,count=80)
        assert vm.reg_read(a.UC_ARM_REG_PC) == RETURN
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert tuple(vm.reg_read(reg) for reg in SAVED) == preservation
        assert vm.reg_read(a.UC_ARM_REG_R0) == 1
        assert self.reads == [(SP+i,4) for i in (0,12,4,8)]
        assert self.writes == [(obj+0x18,4,p)] + [
            (out+4*i,4,words[i]) for i in (1,3,0,2,4,5,6,7,8,9)
        ]
        assert vm.mem_read(obj,len(obj_pattern)) == obj_pattern[:24]+pack("<I",p)+obj_pattern[28:]
        assert vm.mem_read(out-8,len(out_pattern)) == out_pattern[:8]+pack("<10I",*words)+out_pattern[48:]
        assert vm.mem_read(SP,16) == pack("<iIII",slope,span,extent,out)
        return [inputs,p,words]


def verify(image):
    replay = Replay(image)
    inputs = set(product((0,48,1520,32768,65535),(0,1,17,65535),
                         (-32768,-7,0,32767),(-32768,-2,0,1,32767),
                         (0,15,16,63,1520,65535),(0,1,17,65535)))
    inputs.update(((1520,17,-1520,1,1520,17),(48,5,-7,-2,63,0),
                   (65535,65535,32767,-32768,0,65535)))
    values = [replay.run(case) for case in sorted(inputs)]
    return {"image_sha256":SHA,"returns":len(values),"writes":len(values)*11,
            "values_sha256":sha256(json.dumps(values).encode()).hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Tie the stock geometry leaf to its exact index and prior annotation."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, ENTRY, END_PC, SHA

ANNOTATION = "docs/avcam-map/zve10-function-names.tsv"
WORKINGS = "docs/avcam-map/zve10-function-workings.md"
CALLER, CALL = 0x63cd7bf6, 0x63cd7c2a


def audit(image, index, refs):
    assert __debug__ and len(image) == 16674456 and sha256(image).hexdigest() == SHA
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def insn(pc):
        o = next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return o.mnemonic,o.op_str

    assert insn(CALL) == ("bl",f"#{ENTRY:#x}")
    assert insn(ENTRY) == ("push","{r4, r5, r6, lr}")
    assert insn(END_PC-2) == ("pop","{r4, r5, r6, pc}")
    with avcam_shards._connect(index) as db:
        signals = avcam_shards._signals(db)
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        assert owners.get(ENTRY,"9R") == "9R"
        assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall() == [(82,"code","prologue")]
        assert db.execute("SELECT caller_va,site_va FROM call_edge WHERE callee_va=?",(ENTRY,)).fetchall() == [(CALLER,CALL)]
    for ref in refs:
        annotation = subprocess.check_output(["git","show",f"{ref}:{ANNOTATION}"],text=True)
        assert "0x63cd7ba4\tDfeZpdCtl_compute_window\t0x63d27158\t82\t96\texact" in annotation.splitlines()
        search = subprocess.run(["git","grep","-ni","63cd7ba4",ref,"--","docs/evidence","docs/avcam-map"],
                                capture_output=True,text=True)
        assert search.returncode == 0, search.stderr
        matches = {line.split(":",3)[1] for line in search.stdout.splitlines()}
        assert matches == {ANNOTATION,WORKINGS}, matches
    return {"entry":hex(ENTRY),"size":82,"shard":"9R","refs":refs,"caller_witness":hex(CALL)}


if __name__ == "__main__":
    print(json.dumps(audit(Path(sys.argv[1]).read_bytes(),sys.argv[2],sys.argv[3:] or
                           ["14eada64","49d459e9"]),indent=2))
```
