# E2373 — Rounded halfword quotient in color calibration

- **Date:** 2026-11-30

The stock calibration caller at `0x63ae9e98`, identified in [E2358](2358-avcam-paired-color-calibration-curves-and-round-trip.md), conditionally rounds a sample to a multiple of 100. At `0x63aea0de` it stores the initial halfword. When the selector byte at caller input +0x1a is zero, it calls `0x63d919d2` with divisor 100, multiplies the returned word by 100 and replaces the stored halfword. A nonzero selector skips the second write. The native caller window ends at `0x63aea0f8` after reloading the selected halfword. Both incoming sample and selector are fixtures.

The 16-byte helper returns the input numerator unchanged for divisor zero, bypassing the narrowing instruction and preserving all 32 bits. Otherwise it adds the unsigned divisor shifted right one to the numerator, wraps the sum to 32 bits and passes both resulting words to original signed division. Its return is the low 16 bits of the quotient, truncated toward zero. For example, at divisor 100 the caller maps 149 to 100 and 150 to 200. The store writes the low halfword of the product. At the upper end of the admitted unsigned-halfword input domain, 65535 produces quotient 655 and product 65500 without wrapping. The helper's logical half-divisor bias and wrapping addition do not implement a general signed nearest-integer rule.

The caller's direct BL, a 16-byte corrected S9R index entry, and comparison against the leaf, setting and seven DAG ledgers on `fa7efbe8` and `5af7c019` establish a new local function grade of UNMAPPED → SPEC_READY. The original divider's indirect transfer is why the earlier automatic call-DAG pass missed this helper. This replay executes that divider directly.

Each original extraction passed 75,617 helper returns, including all 65,536 unsigned halfword numerators at divisor 100, a directed 81-case edge matrix and 10,000 seeded full-width pairs. Another 57 caller windows checked the writes, entry operands, selected halfword and stack restoration. This evidence credits the one helper.

## Reproduction

Use Python assertions and Unicorn 2.1.4, with Capstone 5.0.7 (5.0.9 distribution). Both independently extracted copies are the same ILCE-6400 v2.00 build. Each stock ORIL is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the Python fence as `portable.py` in a separate `PACKET` directory. Set `IMAGE_A` and `IMAGE_B` to the stock files and run from the repository root.

```sh
PYTHONPATH=. python -B "$PACKET/portable.py" "$IMAGE_A" > receipt.json
PYTHONPATH=. python -B "$PACKET/portable.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json
```

The identical receipts have SHA-256 `289d5b1bb86365ded6952390a059d2b92d348f22d52dae4385af1448208dda55`.

### portable.py

```python
"""Replay the stock color caller's rounded halfword quotient helper."""
import json
import random
import sys
from hashlib import sha256
from itertools import product
from pathlib import Path
import unicorn as u
from unicorn import arm_const as arm
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

base, entry, div, site = 0x635c6000, 0x63d919d2, 0x635d9da0, 0x63aea0e8
raw = Path(sys.argv[1]).read_bytes()
image_hash = sha256(raw).hexdigest()
assert __debug__ and len(raw) == 16674456 and image_hash == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
call, = cs.disasm(raw[site-base:site-base+4], site)
assert (call.mnemonic, call.op_str) == ("bl", "#" + hex(entry))

vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
for addr in (entry, div, 0x635da000, site):
    page = addr & ~4095
    vm.mem_map(page, 4096, 5)
    vm.mem_write(page, raw[page-base:page-base+4096])
stack, stop = 0x17600800, 0x17601000
vm.mem_map(stack & ~4095, 4096, 3)
vm.mem_map(stop, 4096, 5)
record, context = 0x17610000,0x17620000
vm.mem_map(record,4096,u.UC_PROT_READ | u.UC_PROT_WRITE)
vm.mem_map(context,4096,u.UC_PROT_READ)
field_writes = []
entry_calls = []
caller_run = False
def code(vm, pc, size, _):
    if caller_run and pc == entry:
        entry_calls.append((vm.reg_read(arm.UC_ARM_REG_R0),vm.reg_read(arm.UC_ARM_REG_R1)))
    if caller_run and 0x63aea0de <= pc < pc+size <= 0x63aea0f8:
        return
    assert entry <= pc < pc+size <= entry+16 or div <= pc < pc+size <= 0x635da022, hex(pc)
def memory(vm, kind, address, size, value, _):
    if caller_run:
        if kind == u.UC_MEM_READ and (address,size) in ((context+0x1a,1),(record+0x200,2)):
            return
        if kind == u.UC_MEM_WRITE and (address,size)==(record+0x200,2):
            field_writes.append(value & 65535)
            return
    assert stack-64 <= address < address+size <= stack, hex(address)
vm.hook_add(u.UC_HOOK_CODE, code)
vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
def signed(n):
    return ((n + (1<<31)) % (1<<32)) - (1<<31)
rng = random.Random(entry)
values = (0, 1, 2, 3, 0xffff, 0x10000, 0x7fffffff, 0x80000000, 0xffffffff)
pairs = list(product(values, repeat=2))
pairs += [(rng.getrandbits(32), rng.getrandbits(32)) for _ in range(10000)]
pairs += [(a, 100) for a in range(65536)]

digest = sha256()
for a,b in pairs:
    vm.reg_write(arm.UC_ARM_REG_R0,a)
    vm.reg_write(arm.UC_ARM_REG_R1,b)
    vm.reg_write(arm.UC_ARM_REG_SP,stack)
    vm.reg_write(arm.UC_ARM_REG_LR,stop|1)
    vm.emu_start(entry|1,stop,count=512)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
    assert vm.reg_read(arm.UC_ARM_REG_SP)==stack
    if b:
        n,d = signed(a+(b>>1)), signed(b)
        quotient = abs(n)//abs(d)
        expected = (-quotient if (n<0)!=(d<0) else quotient)&0xffff
    else:
        expected = a
    actual = vm.reg_read(arm.UC_ARM_REG_R0)
    assert actual==expected,(hex(a),hex(b),actual,expected)
    digest.update(f"{a:08x} {b:08x} {actual:08x}\n".encode())
caller_run = True
caller_count = 0
for sample, mode in product((0, 1, 49, 50, 51, 99, 100, 101, 149, 150, 151, 1550, 17001, 49999, 50000, 65499, 65500, 65534, 65535), (0,1,255)):
    field_writes.clear()
    entry_calls.clear()
    vm.mem_write(context+0x1a, bytes([mode]))
    vm.reg_write(arm.UC_ARM_REG_R0,sample)
    vm.reg_write(arm.UC_ARM_REG_R7,context)
    vm.reg_write(arm.UC_ARM_REG_R8,record)
    vm.reg_write(arm.UC_ARM_REG_SP,stack)
    vm.emu_start(0x63aea0df,0x63aea0f8,count=512)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==0x63aea0f8 and vm.reg_read(arm.UC_ARM_REG_SP)==stack
    out=(100*((sample+50)//100))&65535 if mode==0 else sample
    assert entry_calls==([(sample,100)] if mode==0 else [])
    assert field_writes==([sample,out] if mode==0 else [sample])
    assert int.from_bytes(vm.mem_read(record+0x200,2),"little")==vm.reg_read(arm.UC_ARM_REG_R2)==out
    digest.update(f"{sample}:{mode}:{out}\n".encode())
    caller_count+=1
print(json.dumps(dict(entry=hex(entry),call=hex(site),image=image_hash,
                      returns=len(pairs),caller_windows=caller_count,result_sha256=digest.hexdigest()),indent=2))
```
