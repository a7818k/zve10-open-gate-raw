# E1848 — YDET shifted luminance and cumulative bins

The source is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The exact S9R function `0x63bc5fcc` has a unique 564-byte prologue row in the 58,144-function index. Original parent `0x63bc6200` references `YDET/EC_YDET.cpp` at `0x63f7a9a2` and calls this sibling at `0x63bc6392`. E1838's normalization replay of the parent stops at `0x63bc638a`, before this call. Its separate rebinning helper at `0x63bc5bd8` is outside this packet, as is E1844's exposure-metering coordinate routine.

The interior begins at `0x63bc5fec` after the two workspace-zeroing calls. Incoming r4 addresses 32 aligned u32 count words, r5 supplies a nonnegative shift, r6 holds the original PC-relative base displacement loaded at `0x63bc5fdc`, and SP addresses both zeroed 160-byte work arrays. Six input profiles sample the bounded range of 0–65,535 counts per bin. The bounded replay verifies the zero-shift copy and positive shifts through 2047. It does not interpret the shift as a physical exposure unit.

For shift zero, the original copies the 32 input words. For positive shift, let `q,f = divmod(shift,64)` with `q<=31`. The output's first bin combines input bins 0 through q with `floor(input[q+1]*f/64)` if q < 31. The original caps the initial sum and resulting first bin at the original u16 table value 65,535, read at `0x63e828f4` through GOT word `0x645a6290`. For the positive branch, output positions i >= 31−q with i > 0 are zero. For other positive positions, let `a=input[i+q]` and `b=input[i+q+1]`. The original writes `a - floor((a-b)*f/64)`, including signed-floor behavior on the difference term. It then creates the inclusive prefix sum of all 32 adjusted bins.

Readback verifies adjusted words at SP+0xa8 and cumulative words at SP+8, as well as the original SP+0 argument 6. The replay stops before the BL at `0x63bc6116`. At that boundary r0 points to the cumulative array, r1 and r3 are zero and r2 is 64. Later percentile selection, result publication and source generation remain outside the replay. Only LOCATED is proposed for the indexed `0x63bc5fcc` based on this interior.

## Reproduction

Run with Python and Unicorn 2.1.4. The membership check additionally uses Capstone 5.0.7 and the corrected repository SQLite index with xrefs. Pass optional ledger paths after the database for overlap checks.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

The two 90-case runs matched SHA-256 `37e20443c3659ee46349e7c684e99289a8363a5dad2d1b433f0f5cdecfb9da7c`. Scenarios cross increasing and decreasing profiles, flat and sparse values, clipping and the 63/64 and 1983/1984 transitions. The verifier uses read and instruction observations, final memory and a strict stop. It uses no write-hook instrumentation. The membership pass found no matching exact address in 50 tracked and scratch ledger inputs.

### verify.py

```python
"""Replay the original YDET histogram shift and cumulative table slice."""
from hashlib import sha256
from itertools import accumulate, product
import json
from pathlib import Path
from struct import pack, unpack, unpack_from
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
START, STOP = 0x63bc5fec, 0x63bc6116
LIT0, LIT1, GOT, CAP = 0x63bc61f4, 0x63bc61f8, 0x645a6290, 0x63e828f4
SOURCE, STACK, PAGE = 0x10001000, 0x10002000, 4096
SP = STACK+0x400


def oracle(bins, shift):
    if shift == 0:
        return list(bins)
    q, fraction = divmod(shift, 64)
    partial = bins[q+1]*fraction//64 if q < 31 else 0
    result = [min(65535, sum(bins[:q+1])+partial)]
    for i in range(1,32):
        if i >= 31-q:
            result.append(0)
        else:
            a,b = bins[i+q:i+q+2]
            result.append(a-((a-b)*fraction//64))
    return result


def replay(image, bins, shift):
    vm = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_THUMB)
    def original(address, n):
        return image[address-BASE:address-BASE+n]
    for page in {va & -PAGE for va in (START,STOP,GOT,CAP)}:
        perm = uc.UC_PROT_READ
        if page in (START & -PAGE,STOP & -PAGE):
            perm |= uc.UC_PROT_EXEC
        vm.mem_map(page,PAGE,perm)
        vm.mem_write(page,original(page,PAGE))
    vm.mem_map(SOURCE,PAGE,uc.UC_PROT_READ)
    vm.mem_write(SOURCE,pack("<32I",*bins))
    vm.mem_map(STACK,PAGE,uc.UC_PROT_READ|uc.UC_PROT_WRITE)
    initial = bytearray(b"\xa5"*PAGE)
    for offset in (8,0xa8):
        initial[0x400+offset:0x400+offset+160] = bytes(160)
    vm.mem_write(STACK,bytes(initial))
    delta, = unpack("<I",original(LIT0,4))
    for reg,value in ((arm.UC_ARM_REG_R4,SOURCE),(arm.UC_ARM_REG_R5,shift),
                      (arm.UC_ARM_REG_R6,delta),(arm.UC_ARM_REG_SP,SP)):
        vm.reg_write(reg,value)
    stops = []
    def exec_hook(cpu,pc,n,_):
        if pc == STOP:
            stops.append(pc)
            cpu.emu_stop()
        else:
            assert START <= pc < pc+n <= STOP,hex(pc)
    def read_hook(cpu,kind,address,n,value,_):
        assert (address,n) in ((LIT1,4),(GOT,4),(CAP,2)) or (
            n == 4 and address%4 == 0 and
            (SOURCE<=address<SOURCE+128 or SP+0xa8<=address<SP+0x128)),hex(address)
    vm.hook_add(uc.UC_HOOK_CODE,exec_hook)
    vm.hook_add(uc.UC_HOOK_MEM_READ,read_hook)
    vm.emu_start(START|1,0,count=10000)
    assert stops == [STOP]
    assert tuple(vm.reg_read(reg) for reg in (arm.UC_ARM_REG_R0,arm.UC_ARM_REG_R1,
        arm.UC_ARM_REG_R2,arm.UC_ARM_REG_R3,arm.UC_ARM_REG_SP)) == (SP+8,0,64,0,SP)
    adjusted = list(unpack("<32I",vm.mem_read(SP+0xa8,128)))
    prefix = list(unpack("<32I",vm.mem_read(SP+8,128)))
    expected = oracle(bins,shift)
    assert adjusted == expected and prefix == list(accumulate(expected)),(shift,adjusted,expected)
    for offset,value in ((0,pack("<I",6)),(8,pack("<32I",*prefix)),(0xa8,pack("<32I",*adjusted))):
        initial[0x400+offset:0x400+offset+len(value)] = value
    assert vm.mem_read(STACK,PAGE) == initial
    return adjusted,prefix


def main():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    assert unpack_from("<I",image,GOT-BASE)[0] == CAP and unpack_from("<H",image,CAP-BASE)[0] == 65535
    profiles = ([0]*32,[i*7 for i in range(32)],[1000-i*9 for i in range(32)],
                [i%3*103 for i in range(32)],[5000]*32,[65535,65534]+[0]*30)
    shifts = (0,1,31,32,63,64,65,127,1023,1024,1919,1920,1983,1984,2047)
    results = []
    for (index,bins),shift in product(enumerate(profiles),shifts):
        adjusted,prefix = replay(image,bins,shift)
        results.append([index,shift,adjusted,prefix])
    print(json.dumps({"image_sha256":SHA,"start":hex(START),"stop":hex(STOP),"cases":results}))


if __name__ == "__main__":
    main()
```

### membership.py

```python
"""Verify the exact YDET sibling row and original caller."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, ENTRY, CALL, PARENT = 0x635c6000, 0x63bc5fcc, 0x63bc6392, 0x63bc6200
image = Path(sys.argv[1]).read_bytes()
assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
signals = avcam_shards._signals(db)
assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
assert owners.get(ENTRY,"9R") == "9R"
assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[(564,"code","prologue")]
assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(CALL,)).fetchall()==[(PARENT,ENTRY,"bl")]
insn, = Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(image[CALL-BASE:CALL-BASE+4],CALL)
assert (insn.mnemonic,insn.op_str)==("bl",f"#{ENTRY:#x}")
assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=?",(PARENT,0x63f7a9a2)).fetchone()
for path in sys.argv[3:]:
    ledger = Path(path).read_text().lower()
    assert f"{ENTRY:08x}" not in ledger and str(ENTRY) not in ledger,path
print(json.dumps({"denominator":58144,"row":[hex(ENTRY),564,"9R"],"call":hex(CALL),
                  "checked_ledgers":len(sys.argv[3:])},indent=2))
```
