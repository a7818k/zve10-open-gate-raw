# E2416 — Parallel-stitch input geometry and native query handoff

The stock ILCE-6400 2.00 parallel-stitch caller passes a selected list row to the 2,376-byte indexed geometry routine at `0x638bcb38`. That routine reads two list halfwords, uses a native byte selector to read a pair of descriptor words, and builds the geometry portion of an 88-byte query. Each of two stock extractions reproduced 96 uninterrupted native paths from the original enclosing caller suffix to the query entry. E2270 executed a separate alignment window later in the same routine. E2347 measured the twelve tag-specific formatter paths.

## Original caller and prepared inputs

The replay begins at `0x638ba960`, after the enclosing branch has selected parallel stitch. It supplies the existing caller frame and preassembled private request, configuration, auxiliary, and list records. The request selector at offset `0x10` is 3. The four tested values at offset `0x14` are 1, 3, 6 and 8, all accepted by the earlier comparison sequence at `0x638ba884..0x638ba894`. Offset `0x15` supplies 2. Neither the earlier branch nor the upstream producers of all the fixture records are executed in this experiment.

- The original `0x638ba988` BL passes the request words, bytes and eight stack arguments to the tag owner at `0x638bd9d0`. The owner copies an incoming halfword into the packaged word beginning at `0x6441b956`. It reads the separately staged halfword at `0x6441b8d4` as a row number and compares it with the list count. Each of the three allowed row numbers selects the first halfword of a six-byte list record.
- At `0x638bda4a` the original selector helper `0x63d2b7c2` accepts this halfword within the supplied configuration bound. It writes the low byte of `row[0] + u8[config+8]` and returns zero. The owner takes its original zero branch and passes that byte as `r3` through the sole indexed BL at `0x638bda7c`. The callee receives `r0 = 2`, `r1 = 3`, `r2 = config` and the selected byte in `r3`. Its stack points to the same list and row number.
- The callee reads the selected row's two remaining halfwords. It uses the original ARM memset and builds a 24-byte descriptor at packaged state address `0x6432e5f8`. Let `I` be the native selector, `P` and `Q` the words at `config + 0x2c + 12I` and `+0x30 + 12I`, and `W,H` the halfwords at `config+0x1a/+0x1c`. The descriptor holds words `P,Q,Q,0`, then halfwords `W,H`, then word `1`. The two list geometry halfwords remain separate in `r7` and the callee frame at the call to `0x63d2af3a`.
- The original callees through `0x638bbb08` clear an 88-byte request and a separate 20-byte result. The request starts with a native copy of the input structure at `0x6432e730`, with three byte gaps left zero. At offsets `0x44..0x57` it adds words `P,Q,0,Q` followed by halfwords `W,H`. The original BL at `0x638bbb52` passes the request and zero-initialized result pointers to `0x63d2b860`, with the packaged third argument still zero. The verifier stops at that entry before it can consume the request.

## Result and attribution

The 96 cases per extraction cross four ordinary request values, three selected rows, two derived selectors, two positive size pairs (640 × 480 and 1440 × 960), and two nonnegative byte biases. The oracle compares every outgoing argument word at owner entry, five native handoff identities, the full 24-byte and 88-byte records, all 20 zeroed result bytes, and the exact seven ordered non-stack stores. It records all instruction addresses and data reads under explicit code and data allowances. The longest path contains 316 instructions against the 450-instruction budget. All executed callees use stock code. The descriptor addresses are metadata in this window and no pixel payload pages are mapped.

The sole proposed transition is **LOCATED → DECOMPILED** for the exact 2,376-byte S9R entry `0x638bcb38` on baseline `2ed054042736695f1dce2ded0bd6491611523475`. E2270 awarded LOCATED in integrated ancestor `59ad7fbac0bb7208baffcd2893712ad2ae72078f` for a later bounded window. The baseline's per-function JSONL ledgers contain no independent row with that exact address or entry. This study adds the initial descriptor's producer, its enclosing caller edge and the resulting native query handoff. The actual query consumption, remaining mode-dependent geometry, full return and image output are open. Keep `seq_panoramaParallelStitch` at DECOMPILED. The replay does not execute its later formatting or complete the surrounding stitch operation.

## Reproduction

Save the Python fence as `verify.py`. Use Python 3.15.2 with assertions enabled and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to independent stock ILCE-6400 2.00 extractions and `INDEX` to the corrected 58,144-row SQLite index.

```sh
python -B verify.py "$IMAGE_A" "$INDEX" > receipt-a.json
python -B verify.py "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

Both images are 16,674,456 bytes and have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The index SHA-256 is `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The matching receipts have SHA-256 `b817cb2dbba7879567b423c3ce2f87696454f6bdc81112a8429e93772d4011bf`.

## Executable verifier

```python
"""Verify stock parallel-stitch input geometry through the native query handoff."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack
import sys

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635C6000
IMAGE_SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
INDEX_SHA = '14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd'
START, OWNER, ENTRY, STOP = 0x638BA960, 0x638BD9D0, 0x638BCB38, 0x63D2B860
SEQ, ROW, CACHE, STATE = 0x6441B956, 0x6441B8D4, 0x6432E5E4, 0x6432E5F0
PREPARED = STATE + 8
SP, INPUT = 0x24000800, 0x22000000
REQUEST, CFG, LIST, RECORDS, AUX = [INPUT + offset for offset in (0, 0x200, 0x400, 0x600, 0x800)]
REGS = [a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3]
CODE = (
    (START, 0x638BA98C), (OWNER, 0x638BDA02), (0x638BDA0E, 0x638BDA50),
    (0x638BDA66, 0x638BDA80), (0x63D2B7C2, 0x63D2B7D4), (ENTRY, 0x638BCB90),
    (0x638BCBA8, 0x638BCBDA), (0x63AB877C, 0x63AB8858),
    (0x63D2AF3A, 0x63D2AF44), (0x638BBB9C, 0x638BBBAC), (0x638BBB08, 0x638BBB56),
    (0x63D2B306, 0x63D2B34E),
)
LITERALS = ((0x638BE3E4, 0x638BE3F0), (0x638BD454, 0x638BD460))


def page(address):
    return address & ~0xFFF


def run_case(raw, mode, row, obj, shape, bias):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    ranges = (*CODE, *LITERALS, (STOP, STOP + 2))
    for p in {p for lo, hi in ranges for p in range(page(lo), hi, 4096)}:
        vm.mem_map(p, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(p, raw[p - BASE:p - BASE + 4096])
    for p in (page(ROW), page(STATE), page(SP), INPUT):
        vm.mem_map(p, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        original = raw[p - BASE:p - BASE + 4096] if BASE <= p < BASE + len(raw) else b'\xa5' * 4096
        vm.mem_write(p, original)
    assert vm.mem_read(CACHE, 4) == bytes(4)
    assert vm.mem_read(STATE, 4) == bytes(4)
    vm.mem_write(ROW, pack('<H', row))
    vm.mem_write(PREPARED, b'\xa5' * 24)
    request = bytearray(0x9A)
    pack_into('<I', request, 0x10, 3)
    request[0x14] = mode
    request[0x15] = 2
    request[0x1A] = 1
    request[0x1C] = 1
    request[0x1E] = 0
    pack_into('<H', request, 0x98, 3)
    vm.mem_write(REQUEST, bytes(request))
    config = bytearray(b'\x5a' * 0xA0)
    pack_into('<IB', config, 4, 12, bias)
    pack_into('<2H', config, 0x1A, *shape)
    for i in range(5):
        # The handoff treats these words as metadata. Their payload pages are absent.
        pack_into('<2I', config, 0x2C + 12*i, 0x26000000 + i*0x10000, 0x27000000 + i*0x10000)
    vm.mem_write(CFG, bytes(config))
    vm.mem_write(LIST, pack('<H2xI', 3, RECORDS))
    entries = [(3, 1440, 960), (0, 1920, 1080), (1, 1280, 720)]
    entries[row] = (obj - bias, *entries[row][1:])
    vm.mem_write(RECORDS, b''.join(pack('<3H', *record) for record in entries))
    vm.mem_write(SP + 0x50, pack('<3I', CFG, AUX + 0x10, AUX + 0x20))
    for reg, value in ((a.UC_ARM_REG_SP, SP), (a.UC_ARM_REG_R5, REQUEST),
                       (a.UC_ARM_REG_R6, AUX), (a.UC_ARM_REG_R11, LIST)):
        vm.reg_write(reg, value)
    fps, preparation_sp = SP - 0xE0, SP - 0x240
    query_sp = preparation_sp - 16 - 40 - 136
    bases = unpack('<2I', config[0x2C + 12*obj:0x34 + 12*obj])
    template = pack('<4I2HI', bases[0], bases[1], bases[1], 0, *shape, 1)
    query = bytearray(0x58)
    query[:0x44] = vm.mem_read(STATE + 0x140, 0x44)
    query[1:4] = bytes(3)
    pack_into('<4I2H', query, 0x44, bases[0], bases[1], 0, bases[1], *shape)
    native_writes = [(SEQ, 2, 3)]
    native_writes.extend((PREPARED + i, 4, unpack('<I', template[i:i+4])[0]) for i in range(0, 24, 4))
    pcs, reads, writes, handoffs = [], [], [], []
    read_ranges = ((INPUT, INPUT + 0xA40), (SP - 0x400, SP + 0x5C), (CACHE, CACHE + 4), (STATE, STATE + 4),
                   (ROW, ROW + 2), (PREPARED, PREPARED + 24), (STATE + 0x140, STATE + 0x184), *LITERALS)

    def check_code(_vm, pc, width, _):
        args = tuple(vm.reg_read(register) for register in REGS)
        if pc == OWNER:
            assert args == (3, mode, 2, 1)
            assert vm.reg_read(a.UC_ARM_REG_LR) == 0x638BA98D
            assert vm.mem_read(SP, 32) == pack('<8I', 1, 0, CFG, AUX + 0x20, AUX, LIST, AUX + 0x10, 3)
            handoffs.append((pc, args))
        if pc == 0x63D2B7C2:
            assert args[:3] == (fps + 0xB7, obj - bias, CFG)
            handoffs.append((pc, args[:3]))
        if pc == ENTRY:
            assert args == (2, 3, CFG, obj), args
            assert vm.reg_read(a.UC_ARM_REG_LR) == 0x638BDA81
            assert vm.mem_read(fps, 12) == pack('<3I', RECORDS, row, 0)
            handoffs.append((pc, args))
        if pc == 0x63D2AF3A:
            assert args == (PREPARED, preparation_sp + 0x134, STATE + 0x130, 0)
            assert vm.reg_read(a.UC_ARM_REG_SP) == preparation_sp
            assert unpack('<H', vm.mem_read(preparation_sp + 0x1C, 2))[0] == entries[row][2]
            assert vm.reg_read(a.UC_ARM_REG_R7) == entries[row][1]
            assert vm.mem_read(PREPARED, 24) == template
            handoffs.append((pc, args))
        if pc == STOP:
            assert args[:3] == (query_sp + 4, query_sp + 0x5C, 0)
            assert vm.reg_read(a.UC_ARM_REG_LR) == 0x638BBB57
            assert vm.mem_read(query_sp + 4, 0x58) == query
            assert vm.mem_read(query_sp + 0x5C, 0x14) == bytes(0x14)
            handoffs.append((pc, args[:3]))
            vm.emu_stop()
            return
        assert any(lo <= pc and pc + width <= hi for lo, hi in CODE), hex(pc)
        pcs.append(pc)

    def memory(_vm, kind, addr, width, value, _):
        pc = vm.reg_read(a.UC_ARM_REG_PC)
        if kind == u.UC_MEM_READ:
            assert any(lo <= addr and addr + width <= hi for lo, hi in read_ranges), (hex(pc), hex(addr))
            reads.append((pc, addr, width))
        elif not (SP - 0x400 <= addr and addr + width <= SP + 0x20):
            assert addr == SEQ or PREPARED <= addr < addr + width <= PREPARED + 24, (hex(pc), hex(addr))
            writes.append((addr, width, value & ((1 << (width * 8)) - 1)))

    vm.hook_add(u.UC_HOOK_CODE, check_code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(START | 1, 0, count=450)
    assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
    assert [pc for pc, _ in handoffs] == [OWNER, 0x63D2B7C2, ENTRY, 0x63D2AF3A, STOP]
    assert writes == native_writes, (writes, native_writes)
    return dict(inputs=[mode, row, obj, shape, bias], instructions=pcs, reads=reads, writes=writes,
                handoffs=handoffs, template=template.hex(), query=query.hex())


def main(image, index):
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    assert u.__version__ == '2.1.4'
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA
    idx = Path(index).resolve()
    assert sha256(idx.read_bytes()).hexdigest() == INDEX_SHA
    with sqlite3.connect(idx.as_uri() + '?immutable=1&mode=ro', uri=True) as db:
        assert db.execute('select count(*) from function').fetchone() == (58144,)
        assert db.execute('select size,region from function where va=?', (ENTRY,)).fetchall() == [(2376, 'code')]
        for source, target in ((0x638BA69C, OWNER), (OWNER, ENTRY), (OWNER, 0x63D2B7C2)):
            assert db.execute('select distinct caller_va from call_edge where callee_va=?', (target,)).fetchall() == [(source,)]
        for site, source, target in ((0x638BA988, 0x638BA69C, OWNER), (0x638BDA7C, OWNER, ENTRY),
                                     (0x638BCBD6, ENTRY, 0x63D2AF3A), (0x638BBB52, 0x638BBB08, STOP)):
            assert db.execute('select caller_va,callee_va from call_edge where site_va=?', (site,)).fetchall() == [(source, target)]
    counts, digest, maximum = 0, sha256(), 0
    for args in product((1, 3, 6, 8), range(3), (2, 4), ((640, 480), (1440, 960)), (0, 1)):
        result = run_case(raw, *args)
        maximum = max(maximum, len(result['instructions']))
        counts += 1
        digest.update(json.dumps(result, separators=(',', ':')).encode())
    print(json.dumps(dict(image=IMAGE_SHA, index=INDEX_SHA, unicorn=u.__version__, cases=counts,
                          maximum_instructions=maximum, observations_sha256=digest.hexdigest()), indent=2))


if __name__ == '__main__':
    main(*sys.argv[1:])
```
