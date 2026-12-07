# E2504 — Four return words from the white-balance division adapter

The two original division calls in [E2500](2500-avcam-weighted-white-balance-quotient-and-remainder.md) enter `0x63ac4100` and return four 32-bit words. The first two are the unsigned quotient, low word first. The next two are the remainder in the same order. For (100, 301) and (101, 300) with unit weights, the x and y numerators are 202 and 602. Each remainder is zero. With weights 1 and 2 on (110, 340) and (111, 339), the biased numerators are 333 and 1,019. The two returns contain (111, 0) and (339, 2), respectively.

## Stack and return behavior

For D > 0, the entry takes one of two paths. A nonzero high divisor word branches directly to `0x63ac4116`. A zero high word requires a nonzero low word at `0x63ac4102`. Both routes reserve eight bytes for the remainder. At the indexed PUSH `0x63ac411a`, SP and r12 point to this scratch. At BL `0x63ac411e`, the stack contains the pointer and the original link register. The callee writes the remainder into the scratch and returns the quotient in r0/r1. The adapter reloads its link, pops the two remainder words into r2/r3, and branches back with its incoming SP restored.

Each extraction exercises 354 direct entries (176 with a nonzero high divisor word and 178 using the low word) and both calls in 132 complete white-balance snapshots. The observed replay checks both native branch paths, the scratch pointer, the pushed link, the actual child entry and return, the two scratch words, all four return registers and the return address. The direct hook-free controls independently compare the four result registers to Python `divmod`. The snapshot controls compare the final packed coordinates and final registers with their observed partners. Both check r4–r11, stack and data sentinels. An unmapped page adjoins each side of the private stack page. Stack reads and writes in the observed positive path stay within the 256-byte allowed frame.

The 18-byte fixed S9R row at `0x63ac411a` retains the six-instruction extent recorded by [E6012](6012-avcam-9r-s4-band-unmapped-sweep-and-upgrades.md). The neighboring 46-byte row at `0x63ac40ec` ends at that key. Its distinct signed path returns earlier. Both `68f2794f` and `2ed05404` carry the explicit E6012 DECOMPILED grade for `0x63ac411a`. This record promotes that one fixed row to **SPEC_READY** for the public entry's positive-divisor path. The earlier preparation instructions and the photographic snapshot get no additional function credit.

## Reproduction

Use two separate extractions of the same stock ILCE-6400 v2.00 image, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Set `IMAGE_A` and `IMAGE_B` to those files. In a temporary directory named by `PACKET`, save the Python fence as `return_words.py` and the index verifier from [E2450](2450-avcam-makernote-parent-field-windows.md) as `index_identity.py`. Also save `wide_means.py` from [E2500](2500-avcam-weighted-white-balance-quotient-and-remainder.md) alongside the verifier. Run from the repository root with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. The corrected index's logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/return_words.py" "$IMAGE_A" "$INDEX" > "$PACKET/return_words-a.json"
python -B "$PACKET/return_words.py" "$IMAGE_B" "$INDEX" > "$PACKET/return_words-b.json"
cmp "$PACKET/return_words-a.json" "$PACKET/return_words-b.json"
```

Each extraction produced the same receipt, SHA-256 `f783b218139a59efbbf829c63437f71b29f2cbf5b9e9c5f2e28fa25312c9cc12`.

## return_words.py

```python
"""Verify the positive-divisor return adapter from its public entry and photographic calls."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
import json
import sqlite3
import sys

import unicorn as u
from unicorn import arm_const as arm
from wide_means import (BASE, BANK, DATA, DIVMOD, IMAGE_SHA256, REGS, SNAPSHOT,
                        SP, STACK, STOP, WRAPPER, Replay, limbs, photo_vectors,
                        scalar_vectors, verify_index)

ADAPTER, PUSH, BL = 0x63ac4116, 0x63ac411a, 0x63ac411e
RESUME, LEAVE = BL + 4, 0x63ac412a
PHOTO_CALLS = (0x63ad69f2, 0x63ad6a06)
POISON = b"\xcd" * 4096


class CheckedReplay(Replay):
    def __init__(self, image, observed):
        super().__init__(image, observed)
        self.observed = observed
        for guard in (STACK - 4096, STACK + 4096):
            assert all(end < guard or start >= guard + 4096
                       for start, end, _ in self.vm.mem_regions())
        if observed:
            self.vm.hook_add(u.UC_HOOK_MEM_READ, self.read_stack)

    def read_stack(self, vm, kind, address, width, value, _):
        if STACK <= address < STACK + 4096:
            assert SP - 256 <= address and address + width <= SP

    def observe(self, vm, pc, width, unused):
        super().observe(vm, pc, width, unused)
        sp = vm.reg_read(arm.UC_ARM_REG_SP)
        registers = lambda: tuple(vm.reg_read(reg) for reg in REGS[:4])
        if pc == WRAPPER:
            self.outer_sp = sp
            self.outer_lr = vm.reg_read(arm.UC_ARM_REG_LR)
            words = registers()
            numerator = words[0] | words[1] << 32
            divisor = words[2] | words[3] << 32
            q, r = divmod(numerator, divisor)
            self.expected = (*limbs(q), *limbs(r))
            self.branch = [WRAPPER]
            if self.entry == SNAPSHOT:
                assert self.outer_lr == (PHOTO_CALLS[len(self.finished)] + 4) | 1
        elif pc == WRAPPER + 2:
            self.branch.append(pc)
            assert vm.reg_read(REGS[3]) == 0 and vm.reg_read(REGS[2]) != 0
        elif pc == ADAPTER:
            assert sp == self.outer_sp
            assert self.branch == ([WRAPPER] if vm.reg_read(REGS[3]) else [WRAPPER, WRAPPER+2])
        elif pc == PUSH:
            assert sp == self.outer_sp - 8 and vm.reg_read(REGS[12]) == sp
        elif pc in (BL, DIVMOD):
            assert sp == self.outer_sp - 16
            assert unpack("<2I", vm.mem_read(sp, 8)) == (self.outer_sp - 8, self.outer_lr)
            if pc == DIVMOD:
                assert vm.reg_read(arm.UC_ARM_REG_LR) == RESUME | 1
        elif pc == RESUME:
            assert sp == self.outer_sp - 16
            assert registers()[:2] == self.expected[:2]
            assert unpack("<2I", vm.mem_read(sp + 8, 8)) == self.expected[2:]
        elif pc == LEAVE:
            assert sp == self.outer_sp and vm.reg_read(arm.UC_ARM_REG_LR) == self.outer_lr
            assert registers() == self.expected
            self.finished.append(self.expected)
        elif pc in (PHOTO_CALLS[0]+4, PHOTO_CALLS[1]+4):
            assert self.finished[-1] == registers()

    def checked(self, entry, args, samples=None):
        self.finished = []
        actual = self.run(entry, args, samples)
        assert self.vm.mem_read(STACK, SP-256-STACK) == POISON[:SP-256-STACK]
        assert self.vm.mem_read(SP+4, STACK+4096-SP-4) == POISON[:STACK+4096-SP-4]
        assert self.vm.mem_read(SP, 4) == pack("<I", DATA+32)
        assert self.vm.mem_read(DATA, 40) == pack("<2I",0,BANK) + bytes(24) + b"\xa5"*8
        if self.observed:
            count = 2 if samples else 1
            for pc in (ADAPTER, PUSH, BL, DIVMOD, RESUME, 0x63ac4126, 0x63ac4128, LEAVE):
                assert self.trace.count(pc) == count
        return actual, tuple(self.vm.reg_read(reg) for reg in REGS[:4])


def main(image_path, index):
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    logical_sha = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select size,region,origins from function where va=?',(PUSH,)).fetchall() == [(18,'code','prologue')]
        assert db.execute('select callee_va from call_edge where site_va=?',(BL,)).fetchall() == [(DIVMOD,)]
        for site in PHOTO_CALLS:
            assert db.execute('select callee_va from call_edge where site_va=?',(site,)).fetchall() == [(WRAPPER,)]
    cases = list(scalar_vectors())[::17] + [((1<<64)-1,(1<<63)+3),(1,(1<<32)),(2,3)]
    result = sha256()
    observed, control = CheckedReplay(image, True), CheckedReplay(image, False)
    paths = Counter()
    for n,d in cases:
        args = (*limbs(n),*limbs(d))
        q,r = divmod(n,d)
        checked = observed.checked(WRAPPER,args)
        assert checked == control.checked(WRAPPER,args) and checked[1] == (*limbs(q),*limbs(r))
        paths['high-nonzero' if d>>32 else 'low-only'] += 1
        result.update(pack("<4Q",n,d,q,r))
    photos = []
    for samples in photo_vectors():
        observed_result = observed.checked(SNAPSHOT,(DATA,),samples)
        assert observed_result == control.checked(SNAPSHOT,(DATA,),samples)
        weight = sum(w for _,_,w in samples)
        numerators = [sum(row[i]*row[2] for row in samples)+weight//2 for i in (0,1)]
        qr = [divmod(n,weight) for n in numerators]
        assert observed.calls == [(*limbs(n),*limbs(weight)) for n in numerators]
        assert observed.finished == [(*limbs(q),*limbs(r)) for q,r in qr]
        assert observed_result[1][0] == qr[0][0] | qr[1][0] << 16
        photos.append(qr)
    print(json.dumps(dict(image=IMAGE_SHA256, index=logical_sha, paths=paths, direct=len(cases),
                          scalar_sha256=result.hexdigest(), photographic=photos), indent=2))


if __name__ == '__main__':
    if not __debug__ or u.__version__ != '2.1.4':
        raise RuntimeError('Run with assertions enabled and Unicorn 2.1.4')
    main(*sys.argv[1:])
```
