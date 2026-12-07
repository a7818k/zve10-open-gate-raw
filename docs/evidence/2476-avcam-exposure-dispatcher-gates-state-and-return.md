# E2476 — Exposure dispatcher gates, state and return

The photographic exposure dispatcher at `0x63ba50d0` earns **DECOMPILED → SPEC_READY** for its local decisions, state updates, call arguments and return. The corrected 326-byte index span contains 292 bytes of executable dispatcher code. The executable SHA-256 `e7d89d61d598de77567bb28a8d05dddeb6723316e7652a2e54d75c9173036f7d` matches the [E7027 row](../avcam-map/linked-v3-decompiled-functions-2.jsonl#L1039). The remaining bytes include literals and the start of the next routine. Both this verifier and [E2475](2475-avcam-type-3-exposure-records-to-published-average.md) start on the original caller BL at `0x63b95b3a`.

## Gates, skip, and local record initialization

- The dispatcher loads an unsigned byte from control `+0x08`. For 0–16 it
  loads one byte from the stock table at `0x63f7b2ad`, whose enabled indexes
  are 1 and 3–14. Values above 16 default to enabled.
- It compares the full u32 at control `+0x2d8` with 3. Exact equality triggers a
  u16 comparison at control `+0` with `0x0316`. A mismatch clears the selector
  decision.
- The stock word at `0x645a24b0` points to the byte at `0x6449aa6f`. The
  packaged byte is zero. Alternate values in the replay are fixtures.
  `0x80` forces rejection and `0x81` forces acceptance.
  Other values follow the selector decision. The branch from `0x63ba51d4`
  to `0x63ba51ea` would require a decision byte other than zero or one in the
  fixed stock table, because decision 1 already passed the preceding test.
- On rejection, the dispatcher checks the byte at output `+0`. Exact
  value 1 invokes the native ARM clear at `0x63ab877c` with
  `(output, 0, 0x1fc)`. For the aligned output fixture, this performs
  127 consecutive u32 stores. The dispatcher then stores byte zero at
  output `+0`. For any other initial byte the dispatcher stores only
  that one byte. This clear initializes the caller-owned output record.
- On acceptance, control byte `+0x0b` unequal to 1 takes the short return.
  It stores byte 1 at output `+0` and preserves all other output bytes.
  After the two ordinary-path child calls, the original branch at
  `0x63ba51d2` leads to this same mark-and-return epilogue.

## Accepted preparation

A word at output `+0x20` holds the state, bytes `+0x24/+0x25`
hold predicates, and a word at `+0x28` holds the accumulating count.
The current predicates are exact u32 type equality to 1 and the logical
OR of the source bytes `+0xabc/+0xabd`.

With current type 1, previous type predicate zero, and nonzero control
byte `+0x425`, the dispatcher stores state 1. State 1 advances to 2
if the previous pair predicate is zero and the current pair is present.
A nonzero state accumulates the control u32 at `+0xd28` in unsigned
32-bit arithmetic. State zero stores count zero. The result saturates
above 255. A result above 32 clears state. State 2 also clears when the
current pair is absent. A zero control byte at `+0x425` clears state
and count. The dispatcher stores both current predicates as bytes.

At the native producer entry `0x63ba4c04`, LR holds `0x63ba51c7` and SP is 48 bytes below its entry value. The verifier checks the following arguments.

| Location | Value |
| --- | --- |
| r0 | 1 |
| r1 | Control u8 at `+0x425`, zero-extended |
| r2 | Original source pointer |
| r3 | Output pointer plus `0x2c` |
| SP + 0 | Output pointer plus `0x14c` |
| SP + 4 | Control u32 at `+0x2b0` |
| SP + 8 | Zero |
| SP + 12 | Final state |
| SP + 16 | Control u32 at `+0xd28` |

## Replay and limits

Per extract, the 1,219 fixtures yield 76 reset returns, 186 mark-only
returns, 36 single-byte reject returns, and 921 calls checked at the native producer entry. The fixture matrix covers the whole selector table, out-of-range
selector values 17 and 255, gate equality and nearby values, identifier
neighbors and wide type collisions, phase and initial-byte equality,
zero and nonzero prior predicates, both individually populated source
bytes, arbitrary nonstandard state words, unsigned accumulation
wraparound, and the 32/33 and 255/256 boundaries. The checker validates
data-access widths against an allowlist, exact dispatcher writes against
an independent output model, reset store order and extent, adjacent
canaries, and SP and r4–r11 on native returns. The longest case ran 171
instructions under a cap of 600.

## Ordinary return and grade

The gate and state fixtures reached 117 distinct dispatcher instructions. E2475 executed the six remaining instructions in order on all 90 observed calls. It checks the aggregate arguments and output after the native producer returns, reaches the dispatcher's mark-and-return epilogue, and returns to `0x63b95b3e` with SP and r4–r11 restored. Its 90 hook-free repeats check the same complete buffers and restored registers. This verifier cross-checks the two receipts, including their input identities, and verifies the combined coverage of all 123 decoded dispatcher instructions.

The proof covers the dispatcher's local behavior with staged photographic input, aligned private output and the immutable stock selector table. The `0x80` and `0x81` override cases use explicit fixtures. The 921 preparation cases stop at the producer entry. Its internal branches and live input preparation are separate research questions. At `2ed05404` and the preceding topic head `83a3f708`, the only exact dispatcher grade is E7027 DECOMPILED. The image index has no separate odd-address key. This record moves that one dispatcher grade.

## Reproduction

First generate `chain-a.json` and `chain-b.json` with E2475. Save the Python fence as `dispatcher_outer.py` in the same `PACKET` directory as `index_identity.py`. Use the same images and corrected index, with assertions, Unicorn 2.1.4 and Capstone 5.0.7.

```sh
python -B "$PACKET/dispatcher_outer.py" "$IMAGE_A" "$INDEX" "$PACKET/chain-a.json" > "$PACKET/outer-a.json"
python -B "$PACKET/dispatcher_outer.py" "$IMAGE_B" "$INDEX" "$PACKET/chain-b.json" > "$PACKET/outer-b.json"
cmp "$PACKET/outer-a.json" "$PACKET/outer-b.json"
```

Both receipts have SHA-256 `08d2d6ca7938c23c20f1bcc87a88a7f9f0e0d616c4ba440c491a3c6437d036c3`.

## dispatcher_outer.py

```python
"""Constrained native dispatcher replay from the original caller BL."""
from collections import Counter
from dataclasses import asdict, dataclass
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
SITE, RETURN = 0x63b95b3a, 0x63b95b3e
ENTRY, LITERALS = 0x63ba50d0, 0x63ba51f4
PRODUCER, AGGREGATE = 0x63ba4c04, 0x63ba4ad8
CLEAR, CLEAR_END = 0x63ab877c, 0x63ab8894
TABLE, GOT, GATE = 0x63f7b2ad, 0x645a24b0, 0x6449aa6f
TABLE_BYTES = bytes.fromhex("0001000101010101010101010101010000")
SOURCE, CONTROL, OUT, SP = 0x22000000, 0x22100000, 0x22200080, 0x22300800
RECORD_BYTES, CAP = 0x1fc, 600
CODE = ((SITE, RETURN), (ENTRY, LITERALS), (CLEAR, CLEAR_END), (PRODUCER, PRODUCER+2))
SAVE = {f'r{i}': 0x12345600+i for i in range(4, 12)}


@dataclass(frozen=True)
class Case:
    tag: str
    selector: int = 1
    kind: int = 1
    identifier: int = 0x316
    gate: int = 0
    phase: int = 1
    init: int = 1
    prev_type1: int = 0
    prev_pair: int = 0
    state: int = 0
    count: int = 0
    pair: int = 0
    trigger: int = 1
    increment: int = 0
    auxiliary: int = 0xa153a2c9


def pack(buf, offset, width, value):
    buf[offset:offset+width] = value.to_bytes(width, 'little')


def model(case, initial):
    c = case
    out = bytearray(initial)
    stores = []

    def store(off, width, value):
        pack(out, off, width, value)
        stores.append((OUT+off, width, value))

    permitted = c.selector > 16 or c.selector in {1, *range(3, 15)}
    permitted = permitted and (c.kind != 3 or c.identifier == 0x316)
    if c.gate == 0x80 or (c.gate != 0x81 and not permitted):
        if c.init == 1:
            out[:RECORD_BYTES] = bytes(RECORD_BYTES)
        store(0, 1, 0)
        return 'clear' if c.init == 1 else 'reject', out, stores, None
    if c.phase != 1:
        store(0, 1, 1)
        return 'mark', out, stores, None

    state = c.state
    if c.kind == 1 and c.prev_type1 == 0 and c.trigger != 0:
        state = 1
        store(0x20, 4, state)
    if state == 1 and c.prev_pair == 0 and c.pair != 0:
        state = 2
        store(0x20, 4, state)
    count = (c.count + c.increment) & 0xffffffff if state else 0
    store(0x28, 4, count)
    if count > 255:
        count = 255
        store(0x28, 4, count)
    if count > 32:
        state = 0
        store(0x20, 4, state)
    if state == 2 and c.pair == 0:
        state = 0
        store(0x20, 4, state)
    if c.trigger == 0:
        state = 0
        store(0x20, 4, state)
        store(0x28, 4, 0)
    store(0x24, 1, int(c.kind == 1))
    store(0x25, 1, int(c.pair != 0))
    return ('producer', out, stores,
            (1, c.trigger, SOURCE, OUT+0x2c, OUT+0x14c, c.auxiliary, 0, state, c.increment))


def run(raw, case):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {address & ~4095 for address in (SITE, ENTRY, CLEAR, PRODUCER, TABLE, GOT, GATE)}
    for page in pages:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, raw[page-BASE:page-BASE+4096])
    vm.mem_write(GATE, bytes([case.gate]))
    for addr in (SOURCE, CONTROL):
        vm.mem_map(addr, 4096, u.UC_PROT_READ)
    for addr in (OUT & ~4095, SP & ~4095):
        vm.mem_map(addr, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    initial = bytearray([0x5a]*0x218)
    for off, width, value in ((0,1,case.init), (0x20,4,case.state), (0x24,1,case.prev_type1),
                              (0x25,1,case.prev_pair), (0x28,4,case.count)):
        pack(initial, off, width, value)
    vm.mem_write(OUT-8, bytes([0xa5])*8 + initial)
    cv = bytearray([0xa5]*4096)
    for off, width, value in ((0,2,case.identifier), (8,1,case.selector), (0xb,1,case.phase),
                              (0x2d8,4,case.kind), (0x425,1,case.trigger),
                              (0xd28,4,case.increment), (0x2b0,4,case.auxiliary)):
        pack(cv, off, width, value)
    vm.mem_write(CONTROL, bytes(cv))
    vm.mem_write(SOURCE+0xabc, case.pair.to_bytes(2, 'little'))

    def get(name):
        return vm.reg_read(getattr(arm, 'UC_ARM_REG_' + name.upper()))

    for name,val in (SAVE | dict(r0=SOURCE, r1=CONTROL, r2=OUT, sp=SP, lr=0xdead0001)).items():
        vm.reg_write(getattr(arm, 'UC_ARM_REG_' + name.upper()), val)

    outcome, expected, writes, abi = model(case, initial)
    stop = PRODUCER if outcome == 'producer' else RETURN
    seen, changes, clear_writes, reads, calls = [], [], [], [], []
    def instruction(_, pc, size, __):
        assert any(lo <= pc and pc+size <= hi for lo,hi in CODE), hex(pc)
        seen.append(pc)
        if pc == CLEAR:
            calls.append([pc, get('r0'), get('r1'), get('r2'), get('lr'), get('cpsr') & 0x20])

    def read(_, access, addr, size, value, __):
        if SP-48 <= addr and addr+size <= SP:
            assert size == 4
            return
        assert (addr, size) in {
            (CONTROL,2), (CONTROL+8,1), (CONTROL+0xb,1), (CONTROL+0x2d8,4),
            (CONTROL+0x425,1), (CONTROL+0xd28,4), (CONTROL+0x2b0,4),
            (SOURCE+0xabc,1), (SOURCE+0xabd,1), (OUT,1), (OUT+0x20,4),
            (OUT+0x24,1), (OUT+0x25,1), (OUT+0x28,4),
            (LITERALS,4), (LITERALS+4,4), (LITERALS+8,4), (GOT,4), (GATE,1),
            *((TABLE+idx,1) for idx in range(17)),
        }, (hex(get('pc')), hex(addr), size)
        reads.append((get('pc'), addr, size))

    def write(_, access, addr, size, value, __):
        if SP-48 <= addr and addr+size <= SP:
            assert size == 4
            return
        pc = get('pc')
        if CLEAR <= pc < CLEAR_END:
            assert OUT <= addr and addr+size <= OUT+RECORD_BYTES
            clear_writes.append((addr, size, value))
        else:
            assert OUT <= addr and addr+size <= OUT+0x2c, (hex(pc),hex(addr),size)
            changes.append((addr, size, value))

    vm.hook_add(u.UC_HOOK_CODE, instruction)
    vm.hook_add(u.UC_HOOK_MEM_READ, read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write)
    vm.emu_start(SITE | 1, stop, count=CAP)
    assert get('pc') == stop and get('cpsr') & 0x20
    assert vm.mem_read(OUT-8, len(expected)+8) == bytes([0xa5])*8 + expected
    assert changes == writes
    if outcome == 'clear':
        assert calls == [[CLEAR, OUT, 0, RECORD_BYTES, 0x63ba51e9, 0]]
        assert clear_writes == [(OUT+off, 4, 0) for off in range(0, RECORD_BYTES, 4)]
    else:
        assert not calls and not clear_writes
    if abi:
        assert get('sp') == SP-48 and get('lr') == 0x63ba51c7
        assert tuple(get(f'r{i}') for i in range(4)) + struct.unpack('<5I', vm.mem_read(get('sp'), 20)) == abi
    else:
        assert get('sp') == SP and all(get(k) == v for k,v in SAVE.items())

    def seen_read(address, width):
        return [pc for pc, addr, size in reads if (addr,size) == (address,width)]

    assert seen_read(TABLE+case.selector, 1) == ([0x63ba50e6] if case.selector <= 16 else [])
    assert seen_read(CONTROL+0x2d8, 4) == [0x63ba50ec]
    assert seen_read(CONTROL, 2) == ([0x63ba50f4] if case.kind == 3 else [])
    assert seen_read(GOT,4) == [0x63ba5102] and seen_read(GATE,1) == [0x63ba5104]
    assert bool(seen_read(CONTROL+0xb,1)) == (outcome in ('mark','producer'))
    assert bool(seen_read(CONTROL+0x2b0,4)) == bool(abi)
    assert bool(seen_read(SOURCE+0xabc,1)) == bool(abi)
    assert bool(seen_read(SOURCE+0xabd,1)) == bool(abi)
    return dict(case=asdict(case), outcome=outcome, stop=hex(stop), instructions=len(seen),
                abi=abi, changes=changes, clear_calls=calls,
                clear_writes=len(clear_writes), accesses=reads,
                trace=list(dict.fromkeys(hex(pc) for pc in seen)),
                trace_sha256=sha256(json.dumps(seen).encode()).hexdigest())


def cases():
    for selector, gate in product((*range(18), 255), (0, 0x7f, 0x80, 0x81, 0x82, 0xff)):
        yield Case('selector-gate', selector=selector, gate=gate, phase=0)
    for kind, identifier, selector, gate in product(
            (2, 3, 0x103, 0x10003, 0xffffffff), (0x16, 0x315, 0x316, 0x317, 0x416),
            (0, 1), (0, 0x81)):
        yield Case('kind-identifier', kind=kind, identifier=identifier, selector=selector, gate=gate, phase=2)
    for gate, selector, phase, init in product(
            (0, 0x80, 0x81), (0,1), (0,1,2,0xff), (0,1,2,0xff)):
        yield Case('phase-init', gate=gate, selector=selector, phase=phase, init=init)
    for kind, pre, trig, pair, old_pair, state in product(
            (0,1,2,3,0x101), (0,2), (0,1,0x80), (0,0x100,0x80), (0,2), (0,1,2,3,0x10002)):
        yield Case('transitions', kind=kind, prev_type1=pre, trigger=trig, pair=pair,
                   prev_pair=old_pair, state=state, increment=1)
    for count, inc in ((30,1),(31,1),(32,1),(254,1),(255,1),(0xffffffff,1),
                       (0xffffffff,2),(0x7fffffff,1),(0,0xffffffff)):
        yield Case('arithmetic', kind=3, state=2, pair=1, count=count, increment=inc)


def main(image, index, chain_receipt):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    assert u.__version__ == '2.1.4' and capstone.__version__ == '5.0.7'
    raw = Path(image).read_bytes()
    body = raw[ENTRY-BASE:LITERALS-BASE]
    body_hash = sha256(body).hexdigest()
    assert body_hash == 'e7d89d61d598de77567bb28a8d05dddeb6723316e7652a2e54d75c9173036f7d'
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    assert raw[TABLE-BASE:TABLE-BASE+17] == TABLE_BYTES
    assert raw[GATE-BASE] == 0
    assert struct.unpack_from('<I', raw, GOT-BASE) == (GATE,)
    identity = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size from function where va in (?,?)',
                          (ENTRY,ENTRY|1)).fetchall() == [(ENTRY,326)]
        for site, caller, callee in ((SITE,0x63b914e4,ENTRY), (0x63ba51c2,ENTRY,PRODUCER),
                                     (0x63ba51ce,ENTRY,AGGREGATE)):
            assert db.execute('select caller_va,callee_va from call_edge where site_va=?',
                              (site,)).fetchall() == [(caller,callee)]
    md = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    for pc, operation, target in ((SITE,'bl',ENTRY), (0x63ba51c2,'bl',PRODUCER),
                                  (0x63ba51ce,'bl',AGGREGATE), (0x63ba51e4,'blx',CLEAR)):
        insn, = md.disasm(raw[pc-BASE:pc-BASE+4], pc, count=1)
        assert (insn.mnemonic,insn.op_str) == (operation,f'#{target:#x}')
    results = [run(raw, case) for case in cases()]
    summary = Counter(row['outcome'] for row in results)
    covered = {address for row in results for address in row['trace']}
    missing = [hex(insn.address) for insn in md.disasm(body, ENTRY) if hex(insn.address) not in covered]
    assert missing == ['0x63ba51c6', '0x63ba51c8', '0x63ba51ca', '0x63ba51cc', '0x63ba51ce', '0x63ba51d2']
    chain_bytes = Path(chain_receipt).read_bytes()
    chain = json.loads(chain_bytes)
    assert (chain['image'], chain['index']) == (IMAGE_SHA256, identity)
    assert len(chain['cases']) == chain['hook_free_returns'] == 90
    assert all(row['stop'] == hex(RETURN) and row['post_producer_pcs'] == missing
               for row in chain['cases'])
    all_pcs = {hex(i.address) for i in md.disasm(body, ENTRY)}
    combined = covered | set(chain['cases'][0]['post_producer_pcs'])
    assert len(all_pcs) == 123 and all_pcs <= combined
    print(json.dumps(dict(image=IMAGE_SHA256, index=identity, table=TABLE_BYTES.hex(),
                          chain_sha256=sha256(chain_bytes).hexdigest(),
                          combined_dispatcher_instructions=len(all_pcs),
                          executable_sha256=body_hash, uncovered_dispatcher_pc=missing,
                          index_range_sha256=sha256(raw[ENTRY-BASE:ENTRY-BASE+326]).hexdigest(),
                          summary=summary, maximum=max(r['instructions'] for r in results),
                          cap=CAP, cases=results), separators=(',',':')))


if __name__ == '__main__':
    main(*sys.argv[1:])
```
