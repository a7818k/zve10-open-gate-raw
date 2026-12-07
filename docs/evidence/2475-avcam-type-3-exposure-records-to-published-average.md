# E2475 — Type-3 exposure records from source coordinates to the published average

The stock capture caller at `0x63b95b3a` enters the exposure dispatcher. With prepared source, control and output records, the dispatcher calls the original record writer and aggregate, publishes the result and returns to `0x63b95b3e`. Each extraction passed 90 observed calls and 90 repeats with all hooks removed. The replay starts before argument preparation for both children. It closes the field-provenance question in [E2473](2473-avcam-exposure-record-traversal-and-return.md).

## Fields produced and consumed

The source mask at `+0xabc` selects from eight type-3 source entries. On a unique matching key the writer refreshes the existing record. With an initially empty pool it selects the last free slot. Each destination occupies 36 bytes.

| Destination | Stock operation | Observed use |
| --- | --- | --- |
| Halfword `+0x0e` | Multiplies the differences of two pairs of unsigned byte coordinates and stores the low 16 bits. | A nonzero pair of calibration knots sends this area to the native rounded interpolator. |
| Byte `+0x11` | Stores the interpolation result, or 255 when either knot is zero. | The replay checks every publication across the eight-slot traversal. |
| Word `+0x14` | Copies the little-endian u32 at source offset `4 × source index`. A refresh stores at `0x63ba4d88` and an allocation at `0x63ba4e4e`. | At `0x63ba4af8` the aggregate reads the word of each surviving record with status byte 1. |
| Halfword `+0x1a` | Updates the record lifetime. A cleared record drops out before averaging. | The verifier compares the complete surviving pool at the return from the writer. |

The dispatcher supplies `r0=1` to the record writer. It places zero at stack offsets 4, 8 and 12 and a scale of one at offset 16 in these fixtures. With the packaged getter and control used here, the increment uses calibration bytes `+0x29/+0x46`, and the decrement uses `+0x2a/+0x47`. The configured products are 14 and 6. The upper cap is 16,384. A zero increment selects the cap, and a zero decrement clears the lifetime of an unrefreshed active record. The original code clears every expired record.

The aggregate receives the same record base, two distinct output pointers, and mode zero. With the packaged override byte at `0x6449ab5e` clear, it sums the surviving words in 64 bits, divides by their count, sets the status byte at output `+1` and stores the floor of the average at output `+4`. An empty set writes zero to both fields. The dispatcher then sets its own mark at output `+0` and returns. In one four-record case the exact sum was `0x3ef5ad631`, yielding `0xfbd6b58c` with remainder 1. Distinct initial record words, source words and lifetime values distinguish the three possible sources.

## Verification and limits

A host model computes the pool, flags, selected words, sum and final output from the input fixture before emulation. The observed paths check 720 ordered area and source-word stores, 540 interpolation-byte publications, 324 native scalar calls and 456 word loads per extraction. At the division entry the replay checks both halves of the sum and the count. Of 90 calls, 68 divided and 22 had an empty set. In 38 cases the sum exceeded 32 bits and in 60 the division had a remainder. Both the observed and hook-free executions compare all 12,288 fixture bytes and the restored stack pointer and callee-saved registers. The longest observed execution took 3,401 instructions under a cap of 6,000.

The control has selector 1, type zero, phase 1, trigger 1 and initial dispatcher state zero. The cases use masks zero, `0x55` and `0xff`, ordered coordinates, three initial lifetimes, and packaged, zero-knot, ordered, equal and reversed calibration endpoints. Values configured in private memory establish numerical behavior under those inputs. Physical measurement, runtime calibration provenance, other source classes, duplicate or exhausted slots, and additional record-lifetime modes remain open.

The corrected index has one 1,228-byte row at `0x63ba4c04` and one 144-byte row at `0x63ba4ad8`. The producer retains DECOMPILED. The aggregate already has SPEC_READY from [E6023's grade ledger](../avcam-map/s4-band-upgrades-9.jsonl#L29). E2475 adds zero grade movements. [E2476](2476-avcam-exposure-dispatcher-gates-state-and-return.md) accounts for the dispatcher separately.

## Reproduction

Save the Python fence as `exposure_chain.py` in a temporary directory named by `PACKET`. Place the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) alongside it. Run from the repository root with assertions and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to the two ILCE-6400 v2.00 stock extractions. Each image is 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, mapped at `0x635c6000`. The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. A preliminary attempt using a different index stopped at the identity check.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/exposure_chain.py" "$IMAGE_A" "$INDEX" > "$PACKET/chain-a.json"
python -B "$PACKET/exposure_chain.py" "$IMAGE_B" "$INDEX" > "$PACKET/chain-b.json"
cmp "$PACKET/chain-a.json" "$PACKET/chain-b.json"
```

Both receipts have SHA-256 `ae517bd6192b7d6313e004e5b0369af094f8d6be80b4692610e71722f8470a91`.

## exposure_chain.py

```python
"""Replay the photographic dispatcher, type-3 record writer and frame aggregate."""
from hashlib import sha256
from pathlib import Path
import itertools
import json
import sqlite3
import struct
import sys

from unicorn import __version__, Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
SITE = 0x63ba51c2
OWNER = 0x63ba4c04
OUTER = 0x63b95b3a
DISPATCH = 0x63ba50d0
MEAN = 0x63ba4ad8
STOP = OUTER + 4
CONFIG = 0x6442fd48
GOT = 0x645a450c
DATA = 0x22000000
RECORD = DATA + 0x100
ROOT = RECORD - 0x2c
FLAGS = ROOT + 0x14c
PARAM = DATA + 0x2000
INPUT = DATA + 0x1000
SP = DATA + 0x3800
CODE = ((OUTER, STOP), (DISPATCH, 0x63ba51d4), (0x63ba51ea, 0x63ba51f4),
        (MEAN, 0x63ba4b58), (0x63ac4100, 0x63ac412c), (0x63ac4160, 0x63ac4194),
        (0x63ac4510, 0x63ac45cc), (0x635d9b28, 0x635d9da0), (OWNER, 0x63ba50c6), (0x63db833e, 0x63db8372),
        (0x635d9da0, 0x635da034), (0x638a5b70, 0x638a5b78), (0x63d901de, 0x63d901e6), (0x63d8e614, 0x63d8e61c),
        (0x63ab877c, 0x63ab887c))

def reg(name):
    return getattr(arm, 'UC_ARM_REG_' + name.upper())

def expected(x, lo, hi, low):
    if not lo or not hi or x >= hi and x > lo:
        return 255
    if x <= lo:
        return low
    span = hi - lo
    return (2 * (low * (hi - x) + 255 * (x - lo)) + span) // (2 * span)

def source_word(slot, allocate):
    if allocate:
        return 0x1234 + slot * 0x31 + int(slot == 4)
    return (0xfedcba98 ^ (slot * 0x01020304)) + int(slot == 4)


def run(raw, mask, knots, allocate, tail, observed):
    fixture = knots is not None
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    pages = {p for first, last in CODE for p in range(first & ~4095, last, 4096)}
    stock_data = ((CONFIG, CONFIG + 0x48), (GOT, GOT+4), (0x6448f9a6, 0x6448f9a7),
                  (0x63ba4ca6, 0x63ba4cab), (0x63ba50c8, 0x63ba50d0),
                  (0x638a5b78, 0x638a5b7c), (0x63ba51f4, 0x63ba5200),
                  (0x645a24b0, 0x645a24b4), (0x6449aa6f, 0x6449aa70),
                  (0x63f7b2ae, 0x63f7b2af), (0x63ba4b58, 0x63ba4b60),
                  (0x645a485c, 0x645a4860), (0x6449ab5e, 0x6449ab5f))
    executable = pages.copy()
    pages.update(start & ~4095 for start, _ in stock_data)
    for page in pages:
        perms = UC_PROT_READ | (UC_PROT_EXEC if page in executable else 0)
        vm.mem_map(page, 4096, perms)
        vm.mem_write(page, raw[page-BASE:page-BASE+4096])
    assert struct.unpack('<I', vm.mem_read(GOT, 4))[0] == CONFIG
    if fixture:
        vm.mem_write(CONFIG + 0x24, struct.pack('<HHB', *knots))
        vm.mem_write(CONFIG + 0x2a, b'\x02')
        vm.mem_write(CONFIG + 0x47, b'\x03')
        vm.mem_write(CONFIG + 0x29, b'\x02')
        vm.mem_write(CONFIG + 0x46, b'\x07')
        vm.mem_write(CONFIG + 0x22, struct.pack('<H', 100))
    lo, hi, low = knots if fixture else (0, 0, 0)
    assert vm.mem_read(CONFIG + 0x24, 5) == struct.pack('<HHB', lo, hi, low)
    assert vm.mem_read(0x6449ab5e, 1) == bytes(1)
    vm.mem_map(DATA, 0x4000, UC_PROT_READ | UC_PROT_WRITE)
    initial = bytearray(0x3000)
    params = PARAM - DATA
    root = ROOT - DATA
    initial[params + 8] = 1
    initial[params + 0xb] = 1
    initial[params + 0x425] = 1
    struct.pack_into('<I', initial, params + 0xd28, 1)
    initial[root:root+8] = b'\xcc'*8
    loop_writes, visits, production, expected_calls = [], [], [], []
    source = INPUT - DATA
    struct.pack_into('<H', initial, source + 0xabc, mask)
    widths = ((10, 10), (5, 25), (9, 17), (25, 30),
              (200, 200), (230, 250), (255, 255), (1, 200))
    destinations = list(reversed(range(8))) if allocate else list(range(8))
    for i, (width, height) in enumerate(widths):
        key = 0x8190a000 + i
        word = source_word(i, allocate)
        struct.pack_into('<I', initial, source + 4*i, word)
        struct.pack_into('<I', initial, source + 0xa9c + 4*i, key)
        x, y = 255-width, 255-height
        for offset, value in zip((0xabe,0xac6,0xace,0xad6,0xade,0xae6,0xaee),
                                 (21+i,x,y,255,255,3,70+i)):
            initial[source+offset+i] = value
        off = RECORD-DATA + destinations[i]*0x24
        initial[off:off+0x24] = bytes([0x5a])*0x24
        initial[off:off+3] = bytes((0 if allocate else 1,1,1))
        initial[off+0x1e] = 0
        struct.pack_into('<I', initial, off+4, key ^ (0xff if allocate else 0))
        struct.pack_into('<H', initial, off+0xe, 500+i)
        struct.pack_into('<H', initial, off+0x1a, tail)
    wanted = initial.copy()
    wanted[root + 0x25] = int(bool(mask))
    for slot in range(8):
        off = RECORD-DATA+slot*0x24
        for field in (1,2,0x18):
            wanted[off+field] = 0
        wanted[FLAGS-DATA+slot] = 0 if allocate else 11
    for i, (width,height) in enumerate(widths):
        if not mask & (1<<i):
            continue
        slot = (7 - (mask & ((1<<i)-1)).bit_count()) if allocate else i
        off = RECORD-DATA+slot*0x24
        key = 0x8190a000+i
        word = source_word(i, allocate)
        area = width*height
        wanted[off:off+2] = b'\x01\x01'
        wanted[off+0x18] = 1
        wanted[off+8:off+13] = bytes((21+i,255-width,255-height,255,255))
        wanted[off+0x10] = 70+i
        wanted[off+0x12] = 0
        struct.pack_into('<H',wanted,off+0xe,area)
        struct.pack_into('<I',wanted,off+0x14,word)
        if allocate:
            struct.pack_into('<I',wanted,off+4,key)
            wanted[off+0x11] = 0
            wanted[off+0x1a:off+0x1e] = bytes(4)
            wanted[off+0x20:off+0x22] = bytes(2)
        small = area <= (100 if fixture else 0)
        wanted[FLAGS-DATA+slot] = (2 if small else 1) if allocate else (4 if small else 3)
        pc_word, pc_area = (0x63ba4e4e,0x63ba4e8a) if allocate else (0x63ba4d88,0x63ba4da2)
        production.extend([(pc_word,DATA+off+0x14,4,word),(pc_area,DATA+off+0xe,2,area)])
    for slot in range(8):
        off = RECORD-DATA+slot*0x24
        if wanted[off] != 1:
            continue
        query = struct.unpack_from('<H',wanted,off+0xe)[0]
        result = expected(query,lo,hi,low)
        wanted[off+0x11] = result
        loop_writes.append((DATA+off+0x11,1,result))
        if lo and hi:
            expected_calls.append((query,lo,hi,low,255))
        if wanted[off+1]:
            next_tail = min(0x4000,(0 if allocate else tail)+14) if fixture else 0x4000
        else:
            next_tail = max(0,tail-6) if fixture else 0
        struct.pack_into('<H',wanted,off+0x1a,next_tail)
        if not next_tail:
            wanted[off:off+0x24] = bytes(0x24)
            wanted[FLAGS-DATA+slot] = 12
    vm.mem_write(DATA, bytes(initial))
    registers = {'r0': INPUT, 'r1': PARAM, 'r2': ROOT, 'sp': SP}
    saved = {f'r{i}':0x12340000+i for i in range(4,12)}
    for name,value in (registers | saved).items():
        vm.reg_write(reg(name),value)
    seen, stores, calls, produced, area_reads, word_reads, published_reads = [], [], [], [], [], [], []
    live_slots = [slot for slot in range(8) if wanted[RECORD-DATA + slot*0x24] == 1]
    words = [struct.unpack_from('<I', wanted, RECORD-DATA + slot*0x24 + 0x14)[0]
             for slot in live_slots]
    total = sum(words)
    mean = total // len(words) if words else 0
    consumer_status, consumer_words, result_stores, division, handoffs = [], [], [], [], []
    def args():
        return tuple(vm.reg_read(reg(f'r{i}')) for i in range(4))
    def instruction(_, pc, size, __):
        assert any(lo <= pc and pc + size <= hi for lo,hi in CODE), hex(pc)
        seen.append(pc)
        if pc == OWNER:
            assert args() == (1, 1, INPUT, RECORD)
            assert vm.reg_read(reg('sp')) == SP-0x30
            assert struct.unpack('<5I', vm.mem_read(SP-0x30, 20)) == (FLAGS, 0, 0, 0, 1)
            handoffs.append(pc)
        if pc == SITE+4:
            assert vm.mem_read(DATA, len(wanted)) == wanted
            handoffs.append(pc)
        if pc == MEAN:
            assert args() == (RECORD, ROOT+1, ROOT+4, 0)
            handoffs.append(pc)
        if pc == 0x63ac4100:
            division.append(args())
        if pc == 0x63ba51d2:
            assert vm.mem_read(ROOT+1, 1) == bytes([bool(words)])
            assert struct.unpack('<I', vm.mem_read(ROOT+4, 4))[0] == mean
            handoffs.append(pc)
        if pc == 0x63ba4f6c:
            visits.append(vm.reg_read(reg('r7')))
        if pc == 0x63db833e:
            assert vm.reg_read(reg('lr')) == 0x63ba4f93
            calls.append(tuple(vm.reg_read(reg(f'r{i}')) for i in range(4)) +
                         struct.unpack('<I', vm.mem_read(vm.reg_read(reg('sp')), 4)))
    def write(_, access, address, size, value, __):
        pc = vm.reg_read(reg('pc'))
        if pc in (0x63ba4b50, 0x63ba4b52):
            result_stores.append((pc, address, size, value))
        assert ROOT <= address and address + size <= ROOT+0x2c or (
            RECORD <= address and address + size <= RECORD + 0x120) or (
            FLAGS <= address and address + size <= FLAGS + 8) or (
            SP-0x300 <= address and address + size <= SP), hex(address)
        if RECORD <= address < RECORD+0x120:
            field = (address-RECORD)%0x24
            if field in (0x0e,0x14) and OWNER <= pc < 0x63ba50c6:
                produced.append((pc,address,size,value))
            if field == 0x11 and pc in (0x63ba4f80,0x63ba4f92):
                stores.append((address,size,value))
    stop = STOP
    def read(_, access, address, size, value, __):
        ranges = stock_data + ((ROOT, ROOT+0x2c), (RECORD, RECORD+0x120),
                                (INPUT, INPUT+0xaf6), (SP-0x300, SP),
                                (PARAM, PARAM+0xd2c))
        assert any(lo <= address and address+size <= hi for lo,hi in ranges), hex(address)
        pc = vm.reg_read(reg('pc'))
        if pc == 0x63ba4af2:
            consumer_status.append((address,size))
        if pc == 0x63ba4af8:
            consumer_words.append((address,size))
        if RECORD <= address < RECORD+0x120:
            field = (address-RECORD)%0x24
            event = (vm.reg_read(reg('pc')),address,size)
            if field == 0xe:
                area_reads.append(event)
            if field == 0x14:
                word_reads.append(event)
            if field == 0x11:
                published_reads.append(event)
    if observed:
        vm.hook_add(UC_HOOK_CODE, instruction)
        vm.hook_add(UC_HOOK_MEM_WRITE, write)
        vm.hook_add(UC_HOOK_MEM_READ, read)
    try:
        vm.emu_start(OUTER | 1, stop, count=6000)
    except Exception as error:
        raise RuntimeError(hex(vm.reg_read(reg("pc"))), [hex(pc) for pc in seen[-8:]]) from error
    assert vm.reg_read(reg('pc')) == stop
    assert vm.reg_read(reg('sp')) == SP
    assert all(vm.reg_read(reg(k)) == v for k,v in saved.items())
    wanted[root] = 1
    wanted[root+1] = int(bool(words))
    struct.pack_into('<I', wanted, root+4, mean)
    assert vm.mem_read(DATA,len(wanted)) == wanted
    if not observed:
        return
    assert handoffs == [OWNER, SITE+4, MEAN, 0x63ba51d2]
    suffix = [pc for pc in seen if SITE+4 <= pc <= 0x63ba51d2]
    assert suffix == [0x63ba51c6, 0x63ba51c8, 0x63ba51ca, 0x63ba51cc, 0x63ba51ce, 0x63ba51d2]
    assert consumer_status == [(RECORD + slot*0x24, 1) for slot in range(8)]
    assert consumer_words == [(RECORD + slot*0x24 + 0x14, 4) for slot in live_slots]
    assert division == ([(total & 0xffffffff, total >> 32, len(words), 0)] if words else [])
    assert result_stores == [(0x63ba4b50, ROOT+1, 1, int(bool(words))),
                             (0x63ba4b52, ROOT+4, 4, mean)]
    assert visits == [RECORD+i*0x24 for i in range(8)]
    assert stores == loop_writes
    assert produced == production
    assert calls == expected_calls
    assert [(address,size) for pc,address,size in area_reads if pc == 0x63ba4f84] == [
        (address-3,2) for address,_,_ in loop_writes if lo and hi
    ]
    assert word_reads == [(0x63ba4af8,address,size) for address,size in consumer_words]
    assert not published_reads
    return dict(stop=hex(stop), configuration='fixture' if fixture else 'packaged',
                allocation=allocate, tail=tail, knots=[lo,hi,low], mask=mask, instructions=len(seen),
                production=produced, area_reads=area_reads, word_reads=word_reads,
                publication_reads=published_reads, aggregate_slots=live_slots, words=words,
                total=total, division=division, mean=mean, result_stores=result_stores,
                post_producer_pcs=[hex(pc) for pc in suffix],
                publications=stores, scalar_arguments=calls, path_sha256=sha256(json.dumps(seen).encode()).hexdigest())

def main(image, index):
    if not __debug__:
        raise RuntimeError("The verifier requires Python assertions")
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    identity = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select va,size from function where va in (?,?)',
                          (OWNER,OWNER|1)).fetchall() == [(OWNER,1228)]
        for address, width in ((DISPATCH,326), (MEAN,144)):
            assert db.execute('select va,size from function where va in (?,?)',
                              (address,address|1)).fetchall() == [(address,width)]
        for site, caller, callee in [(SITE,0x63ba50d0,OWNER),
                                    (OUTER,0x63b914e4,DISPATCH),
                                    (0x63ba51ce,DISPATCH,MEAN),
                                    (0x63ba4f8e,OWNER,0x63db833e)]:
            assert db.execute('select caller_va,callee_va from call_edge where site_va=?',
                              (site,)).fetchall() == [(caller,callee)]
    assert __version__ == '2.1.4'
    cases = []
    for allocate, mask, knots, tail in itertools.product(
        (False, True), (0, 0x55, 0xff),
        (None, (0,600,7), (100,600,7), (500,500,128), (600,100,128)), (3,300,16380)
    ):
        cases.append(run(raw, mask, knots, allocate, tail, observed=True))
        run(raw, mask, knots, allocate, tail, observed=False)
    assert any(case['total'] >> 32 for case in cases)
    assert any(case['words'] and case['total'] % len(case['words']) for case in cases)
    assert any(case['words'] and 0 < case['total'] < 2**32 for case in cases)
    assert any(not case['words'] for case in cases)
    print(json.dumps(dict(index=identity, image=IMAGE_SHA256,
                          hook_free_returns=len(cases), cases=cases), indent=2))

if __name__ == '__main__':
    main(*sys.argv[1:])
```
