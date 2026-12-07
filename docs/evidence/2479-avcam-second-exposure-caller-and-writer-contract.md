# E2479 — Second exposure caller and writer contract

The stock capture wrapper at `0x63db9676` supplies the exposure writer's second direct call at `0x63db96a8`. Both extraction paths yielded 540 native wrapper returns each. Together with [E2473](2473-avcam-exposure-record-traversal-and-return.md), [E2475](2475-avcam-type-3-exposure-records-to-published-average.md) and [E2478](2478-avcam-exposure-record-matching-flags-and-expiry.md), the paired replays support **DECOMPILED → SPEC_READY** for the writer's single-call numerical behavior.

## Capture arguments and result

The corrected index links the capture utility at `0x638e03ac` to `0x63b80e94`, which calls the wrapper at `0x63b8161e`. This call stages mode 1. The calls at `0x63b80912` and `0x63b80a4e` stage mode zero. These three sites establish static caller context. The 540 replays start at the wrapper prologue with prepared buffers.

At writer entry, the first argument is zero, the second is the Boolean value of the context byte at `+0x1a1`, the third points to context `+0x134c`, and the fourth is the incoming record pointer. The stack carries the lane-flag pointer, a selector word, the zero-extended byte from incoming SP+8, zero force and unit scale. After the writer returns, the wrapper restores its frame and tail-calls the stock aggregate with the record pool, validity pointer, output word pointer and context byte `+0xa36`.

The model independently forms the expected records, lifetimes and surviving source words. Aggregate mode 1 shifts each surviving word left by three in 32 bits before the 64-bit sum. The ordinary result with the override held clear is the unsigned floor mean, or zero for an empty set. The verifier checks the divider arguments, published result, input preservation, complete private memory, caller stack and restored registers through return. Each extract produced 2,544 area and word stores, 3,612 curve publications and 3,612 lifetime stores. The longest wrapper call took 3,396 instructions. An early smoke run stopped at the native division helper before its numerical code was admitted.

## Width and endpoint checks

A separate 36-case replay starts at the original first capture call, before dispatcher argument preparation, and returns after aggregation. Source coordinates enclose area 400. Thresholds of 399, 400 and 401 distinguish the unsigned halfword load at configuration `+0x22` from a low-byte comparison for both refresh and allocation. Measurements of 73, 74 and 75 distinguish equality at `+0x2d` from the different threshold at `+0x2c`. With feature bits 0 and 1 set and a matching small area, the observed refresh flag sequence at equality is 3, 4, 6, 10 after initialization.

The dispatcher passes its persistent state word as the force argument. In paired cases with force zero and `0x00010000`, a refresh first writes lifetime 114, an allocation first writes 14, and a separate surviving record first decreases to 394. The high bit alone then forces a second store of 16,384 on increase and zero on decrease. The verifier checks the original halfword threshold read, full-word force reads on both paths, ordered stores and native return. Four additional writer returns per extract exercise a zero product with selector 26 and a nonzero getter.

## Scope and credit

Both direct writer sites have a verified route through native return. Class admission, allocation and matching, threshold selection, area wrap, curve interpolation and the lifetime modes have independent numerical witnesses. The fallback that assigns flag 13 would require an alternate class outside the writer's admission set. The replay fixtures establish local behavior for the tested memory layout. Live coefficients, the physical source of the measurements and multi-frame lifecycle behavior remain open.

At upstream `2ed05404` and topic `712f3d3c`, the 1,228-byte writer has a single exact [E7020 DECOMPILED ledger row](../avcam-map/linked-decompiled-functions-3.jsonl#L1338). The corrected index contains no odd alias. The [E2476 dispatcher](2476-avcam-exposure-dispatcher-gates-state-and-return.md), E7027 wrapper and E6023 aggregate already have their own credits. The dashboard movement is one writer upgrade.

## Reproduction

Use the paired stock images, corrected index, `record_expectation.py`, `photographic_replay.py` and `index_identity.py` from [E2478](2478-avcam-exposure-record-matching-flags-and-expiry.md). Save [E2475's](2475-avcam-type-3-exposure-records-to-published-average.md) `exposure_chain.py` and the Python fence below in the same `PACKET` directory. Run from the repository root with assertions enabled and Unicorn 2.1.4.

```sh
for suite in second-site selector-26; do
    python -B "$PACKET/photographic_replay.py" "$suite" "$IMAGE_A" "$INDEX" > "$PACKET/$suite-a.json"
    python -B "$PACKET/photographic_replay.py" "$suite" "$IMAGE_B" "$INDEX" > "$PACKET/$suite-b.json"
    cmp "$PACKET/$suite-a.json" "$PACKET/$suite-b.json"
done
python -B "$PACKET/exposure_widths.py" "$IMAGE_A" "$INDEX" > "$PACKET/width-a.json"
python -B "$PACKET/exposure_widths.py" "$IMAGE_B" "$INDEX" > "$PACKET/width-b.json"
cmp "$PACKET/width-a.json" "$PACKET/width-b.json"
```

| Suite | Matching receipt SHA-256 |
| --- | --- |
| Second capture wrapper | `6b53fd3d30cbd801dd2bc855ab3a789237cf9bd1355fa1a5eba30c3d99227c89` |
| Selector 26 with zero product | `0e00be172cfe729288c8ff479e00138a49db724f362503c52140e14c5c70fcae` |
| Full-width area threshold and force | `91b6618e224dc0828f7abd1b4e71bc73e5b2689847a59aaff79166f38894e4e7` |

## exposure_widths.py

```python
"""Check exposure threshold and force widths from the original capture caller."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import struct
import sys

import unicorn
from unicorn import arm_const as arm

from exposure_chain import BASE, CODE, CONFIG, DATA, DISPATCH, FLAGS, INPUT
from exposure_chain import OUTER, OWNER, PARAM, RECORD, ROOT, SP, STOP
from index_identity import IMAGE_SHA256, verify_index


def run(image, allocate, threshold, measurement, force):
    vm = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB)
    read = unicorn.UC_PROT_READ
    code_pages = {page for start, end in CODE for page in range(start & ~4095, end, 4096)}
    data_pages = {CONFIG & ~4095, 0x6448f000, 0x6449a000, 0x645a2000, 0x645a4000, 0x63f7b000}
    for page in code_pages | data_pages:
        vm.mem_map(page, 4096, read | (unicorn.UC_PROT_EXEC if page in code_pages else 0))
        vm.mem_write(page, image[page-BASE:page-BASE+4096])
    vm.mem_map(DATA, 0x4000, read | unicorn.UC_PROT_WRITE)

    def store(address, value, size=1):
        vm.mem_write(address, value.to_bytes(size, 'little'))

    for off, value in ((0x20,3), (0x29,2), (0x2a,2), (0x2c,192), (0x2d,74),
                       (0x46,7), (0x47,3)):
        store(CONFIG+off, value)
    store(CONFIG+0x22, threshold, 2)
    assert vm.mem_read(CONFIG+0x24,4) == bytes(4)
    for off in (8, 0xb, 0x425):
        store(PARAM+off, 1)
    store(PARAM+0xd28, 1, 4)
    store(ROOT+0x20, force, 4)
    store(INPUT+0xabc, 1, 2)
    store(INPUT, 0x23456789, 4)
    store(INPUT+0xa9c, 123, 4)
    for off, value in ((0xace,0), (0xac6,0), (0xad6,20), (0xade,20),
                       (0xae6,3), (0xaee,measurement)):
        store(INPUT+off, value)

    slot = 7 if allocate else 0
    target = RECORD + slot*36
    other = RECORD + 36
    if not allocate:
        store(target, 1)
        store(target+4, 123, 4)
        store(target+0x1a, 100, 2)
        store(target+0x1e, 1)
    store(other, 1)
    store(other+4, 456, 4)
    store(other+0x1a, 400, 2)

    r = lambda name: getattr(arm, 'UC_ARM_REG_' + name.upper())
    saved = {f'r{i}':0xdeb000+i for i in range(4,12)}
    for reg, value in (saved | dict(r0=INPUT,r1=PARAM,r2=ROOT,sp=SP)).items():
        vm.reg_write(r(reg),value)
    writes, reads, visited = [], [], []
    def on_code(_, pc, size, __):
        assert any(lo <= pc and pc+size <= hi for lo,hi in CODE), hex(pc)
        if pc == OWNER:
            frame = vm.reg_read(r('sp'))
            assert frame == SP-0x30
            assert struct.unpack('<5I', vm.mem_read(frame,20)) == (FLAGS,0,0,force,1)
            assert vm.reg_read(r('r0')) == 1
        visited.append(pc)

    def on_read(_, access, address, size, value, __):
        if address in (CONFIG+0x22, SP-0x30+12):
            reads.append((vm.reg_read(r('pc')), address, size))

    def on_write(_, access, address, size, value, __):
        assert ((ROOT <= address and address+size <= FLAGS+8)
                or (SP-0x300 <= address and address+size <= SP)), hex(address)
        writes.append((vm.reg_read(r('pc')), address, size, value))

    vm.hook_add(unicorn.UC_HOOK_CODE, on_code)
    vm.hook_add(unicorn.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(unicorn.UC_HOOK_MEM_WRITE, on_write)
    vm.emu_start(OUTER|1, STOP, count=6000)
    assert vm.reg_read(r('pc')) == STOP and vm.reg_read(r('sp')) == SP
    assert all(vm.reg_read(r(k)) == v for k,v in saved.items())
    assert visited.count(OWNER) == visited.count(DISPATCH) == 1
    assert [v for v in reads if v[1]==CONFIG+0x22] == [(0x63ba4d46, CONFIG+0x22, 2)]
    force_loads = [pc for pc,addr,width in reads if addr==SP-0x30+12 and width==4]
    assert 0x63ba503a in force_loads and 0x63ba5080 in force_loads
    small = 400 <= threshold
    selected_flags = [0, 2 if small else 1] if allocate else [11,3]
    if not allocate:
        if small:
            selected_flags.extend((4,6))
        if measurement >= 74:
            selected_flags.append(10)
    assert [v for _,a,n,v in writes if a==FLAGS+slot and n==1] == selected_flags
    assert int.from_bytes(vm.mem_read(target+0xe,2), 'little') == 400
    assert vm.mem_read(target+0x12,1) == bytes([not allocate and (small or measurement >= 74)])
    for addr, ordinary, endpoint, pcs in (
        (target,14 if allocate else 114,16384,(0x63ba503c,0x63ba5044)),
        (other,394,0,(0x63ba507e,0x63ba5086)),
    ):
        expected = [(pcs[0],ordinary)]
        if force:
            expected.append((pcs[1],endpoint))
        assert [(pc,v) for pc,a,n,v in writes if pc in pcs and a==addr+0x1a and n==2] == expected
        assert int.from_bytes(vm.mem_read(addr+0x1a,2),'little') == expected[-1][1]
    return dict(allocate=allocate, threshold=threshold, measurement=measurement, force=force,
                flags=selected_flags, instructions=len(visited))


def main(image_path, index):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    assert unicorn.__version__ == '2.1.4'
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    identity = verify_index(index)
    cases = [run(image, *args) for args in product((False,True),(399,400,401),
                                                  (73,74,75),(0,0x10000))]
    print(json.dumps(dict(image=IMAGE_SHA256, index=identity, cases=cases), indent=2))


if __name__ == '__main__':
    main(*sys.argv[1:])
```
