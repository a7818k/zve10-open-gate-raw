# E2428 — Panorama query normalization before allocation

The original stock parallel-stitch call sequence from E2416 now continues through numerical normalization of its 88-byte query. The original Thumb entry at `0x63d2b860` calls `0x63d2b7d8`, which returns zero after constructing a 92-byte local record from the query. The original owner then reaches `0x63d2b7f6`. The replay stops at that entry before it can allocate or invoke any external operation.

## Executed geometry path

The first five handoffs use the original E2416 caller, row selector, descriptor and query producer. The query producer at `0x638bbb08` makes the sole indexed BL to `0x63d2b860` at `0x638bbb52`. The generated tail of the query begins at +0x44 and contains four words `P,Q,0,Q` and two halfwords `W,H`. The output record of the outer query is initially 20 zero bytes.

- At `0x63d2b97e`, the native extent handler calls `0x63d2b966`. For the generated zero-offset ordinary query, its unsigned comparison accepts `word[+0x48] = word[+0x4c] + word[+0x50]` with zero return. The extent handler widens the two dimensions to words and exchanges the third and fourth input words. Its first 24 result bytes hold six words in order `P,Q,Q,0,W,H`.
- At `0x63d2b7ee`, the native header handler `0x63d2b8a0` accepts the prepared byte values 0, 1 or 8. It stores that byte as a halfword at packed offset +0x18, leaves the following two bytes untouched, then copies the 16 header words from source +4..+0x40 to their matching record offsets. The actual write order is the +4-mod-8 lanes followed by the +0-mod-8 lanes. The first header input is the packaged zero state. The distinguishable private fixture uses positive geometry-derived integers in those word locations. Their upstream camera meaning is outside the experiment.
- The verifier observes zero at the original normalization return consumed at `0x63d2b872`. The first 92 bytes match the independently assembled extent and header. Untouched stack bytes still hold the canary. The 20-byte result remains zero. At `0x63d2b7f6`, the outgoing argument points to the separate zero-initialized local slot at packed stack +0x8c.

## Result and attribution

Each stock extraction passes 192 uninterrupted cases. Ninety-six repeat the packaged header case and ninety-six use the private positive prefix. Across both groups the original producer crosses four admitted request values, three selected rows, two derived selectors, two positive size pairs (640 × 480 and 1440 × 960), and two nonnegative byte biases. The oracle checks every byte of the original request and normalized record, the exact 23 ordered normalization writes, seven ordered non-stack stores, native handoffs and untouched local bytes. It records all instruction addresses and data reads under explicit allowances. The longest path contains 403 instructions against a 500-instruction limit. No address carried solely as a pixel payload pointer is mapped or dereferenced.

This evidence establishes **UNMAPPED → DECOMPILED** for the exact 154-byte S9R key `0x63d2b860`, scoped to the ordinary numerical preparation and outgoing allocation boundary. The original BL targets the fixed key directly. The index extent runs beyond the owner's native epilogue at `0x63d2b89e` and includes adjacent code. The credited observation is the measured path from the fixed key. The upstream `2ed054042736695f1dce2ded0bd6491611523475` and topic `c8e3fd4b4935be097d2ffb7ea70b11501ce9f6e6` contain no exact fixed-key or native-entry grade for `0x63d2b860` or its Thumb form. E2260 stopped at the call or used separately staged result paths. E7016 names this callee while crediting the outer wrapper and tag. E7001 already credits the normalization dispatcher and extent handler. All those grades and the panorama tag grade remain outside the proposed transition. Allocation, result production, native owner return and final pixels remain open.

## Reproduction

Save the Python fence as `verify.py`. Run from the repository root with Python 3.15.2 with assertions enabled and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to independent stock ILCE-6400 2.00 extracts and `INDEX` to the corrected 58,144-row SQLite index.

The corrected index can be rebuilt from the stock image using `python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"`. Set `INDEX` to the resulting `avcam_map.sqlite`.

```sh
PYTHONPATH=. python -B verify.py "$IMAGE_A" "$INDEX" > receipt-a.json
PYTHONPATH=. python -B verify.py "$IMAGE_B" "$INDEX" > receipt-b.json
cmp receipt-a.json receipt-b.json
```

Both images are 16,674,456 bytes and have SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The index SHA-256 is `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. Both receipts have SHA-256 `1e617cae5bca833dcdab86bff23063df143e7b0b03f644cacf478fc3b8085770`.

## Executable verifier

```python
"""Replay stock parallel-stitch query preparation and numeric normalization."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack
import sys

from tools.research.avcam_leaf_specs import Index

import unicorn as u
from unicorn import arm_const as a

BASE = 0x635C6000
IMAGE_SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
INDEX_SHA = '14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd'
START, OWNER, ENTRY = 0x638BA960, 0x638BD9D0, 0x638BCB38
QUERY, STOP = 0x63D2B860, 0x63D2B7F6
CHECK, HEADER, EXTENT, CONTAINMENT = 0x63D2B7D8, 0x63D2B8A0, 0x63D2B978, 0x63D2B966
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
    (QUERY, 0x63D2B87C), (CHECK, 0x63D2B7F6), (HEADER, 0x63D2B8EC),
    (EXTENT, 0x63D2B99E), (CONTAINMENT, 0x63D2B978),
)
LITERALS = ((0x638BE3E4, 0x638BE3F0), (0x638BD454, 0x638BD460))


def page(address):
    return address & ~0xFFF


def run_case(raw, mode, row, obj, shape, bias, staged_prefix):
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
    if staged_prefix:
        # Distinguishable unsigned numeric metadata in the admitted header domain.
        # The packed prefix is a private fixture, independent of the installed stock value.
        words = tuple(shape[i % 2] + i for i in range(16))
        vm.mem_write(STATE + 0x140, pack('<B3x16I', 1 if shape[0] == 640 else 8, *words))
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
    packed_sp = query_sp - 0xA0
    packed_extent = pack('<6I', bases[0], bases[1], bases[1], 0, *shape)
    packed_header = pack('<H2x16I', query[0], *unpack('<16I', query[4:0x44]))
    stack_writes = []
    expected_packing = [(packed_sp + off, 4, unpack('<I', packed_extent[off:off+4])[0])
                        for off in (0, 4, 12, 8, 16, 20)]
    expected_packing.append((packed_sp + 0x18, 2, query[0]))
    expected_packing.extend(
        (packed_sp + 0x18 + off, 4, unpack('<I', query[off:off+4])[0])
        for off in (*range(4, 0x44, 8), *range(8, 0x44, 8))
    )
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
        if pc == QUERY:
            assert args[:3] == (query_sp + 4, query_sp + 0x5C, 0)
            assert vm.reg_read(a.UC_ARM_REG_LR) == 0x638BBB57
            assert vm.mem_read(query_sp + 4, 0x58) == query
            assert vm.mem_read(query_sp + 0x5C, 0x14) == bytes(0x14)
            handoffs.append((pc, args[:3]))
        if pc == CHECK:
            assert args[:2] == (query_sp + 4, packed_sp)
        if pc == EXTENT:
            assert args[:2] == (query_sp + 0x48, packed_sp)
        if pc == HEADER:
            assert args[:2] == (query_sp + 4, packed_sp + 0x18)
        if pc == 0x63D2B872:
            assert args[0] == 0
            assert vm.mem_read(packed_sp, 0x5C) == packed_extent + packed_header[:2] + b'\xa5\xa5' + packed_header[4:]
            assert vm.mem_read(packed_sp + 0x5C, 0x30) == b'\xa5' * 0x30
        if pc == STOP:
            snapshot = packed_extent + packed_header[:2] + b"\xa5\xa5" + packed_header[4:]
            assert vm.reg_read(a.UC_ARM_REG_SP) == packed_sp
            assert bytes(vm.mem_read(packed_sp, 0x5C)) == snapshot
            assert bytes(vm.mem_read(packed_sp + 0x5C, 0x30)) == b"\xa5" * 0x30
            assert vm.reg_read(a.UC_ARM_REG_LR) == 0x63D2B87D
            assert args[0] == packed_sp + 0x8C
            assert vm.mem_read(args[0], 4) == bytes(4)
            assert vm.mem_read(query_sp + 0x5C, 0x14) == bytes(0x14)
            handoffs.append((pc, args[:1]))
            vm.emu_stop()
            return
        assert any(lo <= pc and pc + width <= hi for lo, hi in CODE), hex(pc)
        pcs.append(pc)

    def memory(_vm, kind, addr, width, value, _):
        pc = vm.reg_read(a.UC_ARM_REG_PC)
        if kind == u.UC_MEM_READ:
            assert any(lo <= addr and addr + width <= hi for lo, hi in read_ranges), (hex(pc), hex(addr))
            reads.append((pc, addr, width))
        elif packed_sp <= addr < packed_sp + 0x5C:
            stack_writes.append((addr, width, value & ((1 << (width * 8)) - 1)))
        elif not (SP - 0x400 <= addr and addr + width <= SP + 0x20):
            assert addr == SEQ or PREPARED <= addr < addr + width <= PREPARED + 24, (hex(pc), hex(addr))
            writes.append((addr, width, value & ((1 << (width * 8)) - 1)))

    vm.hook_add(u.UC_HOOK_CODE, check_code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(START | 1, 0, count=500)
    assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
    assert [pc for pc, _ in handoffs] == [OWNER, 0x63D2B7C2, ENTRY, 0x63D2AF3A, QUERY, STOP]
    assert writes == native_writes, (writes, native_writes)
    assert stack_writes == expected_packing, (stack_writes, expected_packing)
    return dict(inputs=[mode, row, obj, shape, bias, staged_prefix], instructions=pcs, reads=reads, writes=writes,
                packing=stack_writes, handoffs=handoffs, template=template.hex(), query=query.hex())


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
        assert db.execute("select size,region,origins from function where va=?", (QUERY,)).fetchall() == [(154, "code", "prologue")]
        for source, target in ((0x638BA69C, OWNER), (OWNER, ENTRY), (OWNER, 0x63D2B7C2), (0x638BBB08, QUERY)):
            assert db.execute('select distinct caller_va from call_edge where callee_va=?', (target,)).fetchall() == [(source,)]
        for site, source, target in ((0x638BA988, 0x638BA69C, OWNER), (0x638BDA7C, OWNER, ENTRY),
                                     (0x638BCBD6, ENTRY, 0x63D2AF3A), (0x638BBB52, 0x638BBB08, QUERY), (0x63D2B86E, QUERY, CHECK),
                                     (0x63D2B878, QUERY, STOP)):
            assert db.execute('select caller_va,callee_va from call_edge where site_va=?', (site,)).fetchall() == [(source, target)]
    assert Index(idx).shard(QUERY) == "9R"
    counts, digest, maximum = 0, sha256(), 0
    for args in product((1, 3, 6, 8), range(3), (2, 4), ((640, 480), (1440, 960)), (0, 1), (False, True)):
        result = run_case(raw, *args)
        maximum = max(maximum, len(result['instructions']))
        counts += 1
        digest.update(json.dumps(result, separators=(',', ':')).encode())
    print(json.dumps(dict(image=IMAGE_SHA, index=INDEX_SHA, unicorn=u.__version__, cases=counts,
                          maximum_instructions=maximum, observations_sha256=digest.hexdigest()), indent=2))


if __name__ == '__main__':
    main(*sys.argv[1:])
```
