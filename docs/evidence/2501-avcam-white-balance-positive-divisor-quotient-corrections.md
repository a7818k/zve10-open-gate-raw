# E2501 — Unsigned quotient corrections in weighted white balance

The stock unsigned quotient used by the white-balance snapshot has fixed key `0x63ac4510`. Its native body is 804 bytes, ending exclusively at `0x63ac4834`. The 840-byte fixed index row also spans 36 bytes after that boundary. The ABI returns the low and high words of `floor(N/D)` in r0/r1 for unsigned 64-bit N and positive unsigned 64-bit D. The photographic callers, argument origins and 132 complete snapshot returns are recorded in [E2500](2500-avcam-weighted-white-balance-quotient-and-remainder.md).

## Estimate correction

The routine divides normalized operands using base-65,536 digits. When a trial quotient digit is too large, the stock code reduces it. With B = 65,536, choose the normalized divisor V = (B/2)×B + B−2 and trial prefix P = (B−2)×(B/2). The trial digit B−2 leaves zero trial remainder. Its product with the low divisor digit still exceeds the trial remainder after one addition of V in the relevant digit comparison. Two decrements are needed.

The first five cases below exercise digit correction on the original code. The sixth uses D = 131,071. At `0x63ac4800` it adds `0xffff8000` to `0x00010000`. The carry takes the original branch from `0x63ac4802` to `0x63ac480c`. Both the quotient-only entry and the E2500 remainder wrapper reproduce all six results. The remainder column is measured through the wrapper.

| N | D | Quotient | Remainder | Witness PC |
| --- | --- | --- | --- | --- |
| `0x7fff00000000` | `0x8000fffe` | `0xfffc` | `0x5fff8` | `0x63ac45b2` |
| `0xfffe000000000000` | `0x10001fffc` | `0xfffc000b` | `0xffda002c` | `0x63ac46ec` |
| `0x7fffffff00000000` | `0x40007fff` | `0x1fffc000b` | `0x3ff6800b` | `0x63ac4822` |
| `0x80017ffd00000000` | `0x8000fffe` | `0x10000fffc` | `0x5fff8` | `0x63ac467c` |
| `0xfffe00000000` | `0x10001fffc` | `0xfffc` | `0xbfff0` | `0x63ac481a` |
| `0x9fff800000000` | `0x1ffff` | `0x4fffe7fff` | `0x7fff` | `0x63ac4802` |

## Positive-domain instruction reachability

- At 0x63ac45f6, r2 holds the low word of D and r3 is zero on this path. Positive D requires r2 nonzero, so 0x63ac45f8 through 0x63ac4600 are skipped.
- At 0x63ac47cc the product is the first trial digit times the low digit of the normalized 32-bit divisor. The normalization shift s is positive, the first trial prefix is below 2^s, and the high divisor digit is at least B/2. For s at most 15 the first trial digit is zero. For s at least 16 the low divisor digit is zero. Both give a zero product, so the unsigned comparison always branches to 0x63ac47d8. This skips 0x63ac47d0 through 0x63ac47d6 and the associated out-of-line block at 0x63ac4828 through 0x63ac4832.
- A second correction at 0x63ac4808 requires that the product of the second trial digit and the low divisor digit exceed the intermediate trial remainder plus the normalized divisor V, with no carry. For s at most 15 the first trial digit is zero, so the second trial prefix is below 2^(16+s) and its trial digit is below 2^(s+1). For s at most 14 its product with the low divisor digit is below B^2/2. For s equal to 15 the low divisor digit is at most B/2 and the trial digit is below B, also yielding a product below B^2/2. For s at least 16 the product is zero. Since V is at least B^2/2, the second correction and 0x63ac480a are excluded.
- For a 64-bit divisor with normalization shift s, let H be the normalized divisor high word. The provisional quotient is floor(floor((N << s)/2^32)/H), below 2^(s+1) because H is at least 2^31 and N is below 2^64. For s at most 15 the high quotient digit is zero. For s at least 16 the low 16-bit divisor digit is zero because of the shift. Their product in r8 at 0x63ac4752 is zero in both cases. The unsigned higher condition at 0x63ac4756 is therefore false.

The paired executions check 5,963 scalar pairs per extract against Python integer arithmetic. They reach 277 of 292 native instruction starts. Four excluded starts implement division by zero. The other eleven follow the bounds above. For the conditional branches listed in the receipt, three have a single possible successor, one is unreachable and the rest take both successors. Each reachable IT condition has both outcomes except the carry predicate proved false above. These results establish coverage of the local implementation and the sampled quotient values.

The fixed S9R row and Thumb alias were checked against the exact ledgers and manual evidence at `68f2794f` and `2ed05404`. Earlier white-balance ranges execute the dependency without assigning it a grade. This record moves the sole unsigned quotient key from **UNMAPPED to SPEC_READY** for D > 0. The white-balance caller and the remainder wrapper receive their existing credits.

## Reproduction

Use two separate extractions of the same stock ILCE-6400 v2.00 image, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Set `IMAGE_A` and `IMAGE_B` to those files. In a temporary directory named by `PACKET`, save the Python fence as `quotient_corrections.py` and the index verifier from [E2450](2450-avcam-makernote-parent-field-windows.md) as `index_identity.py`. Also save `wide_means.py` from [E2500](2500-avcam-weighted-white-balance-quotient-and-remainder.md) alongside the verifier. Run from the repository root with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. The corrected index's logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/quotient_corrections.py" "$IMAGE_A" "$INDEX" > "$PACKET/quotient_corrections-a.json"
python -B "$PACKET/quotient_corrections.py" "$IMAGE_B" "$INDEX" > "$PACKET/quotient_corrections-b.json"
cmp "$PACKET/quotient_corrections-a.json" "$PACKET/quotient_corrections-b.json"
```

Each extraction produced the same receipt, SHA-256 `519233b464ee3d1a3ffce0887c7ed604d138c77176ad1977e4cf7f14ed015477`.

## quotient_corrections.py

```python
"""Verify positive-divisor correction paths for the unsigned 64-bit quotient."""
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import json
import sys
import sqlite3

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from wide_means import (BASE, DIVMOD, IMAGE_SHA256, QUOTIENT, Replay, limbs,
                        scalar_vectors, verify_index)

END = 0x63ac4834
EXCLUDED = {0x63ac45f8, 0x63ac45fa, 0x63ac45fc, 0x63ac4600, 0x63ac4756,
            0x63ac47d0, 0x63ac47d2, 0x63ac47d6, 0x63ac4808, 0x63ac480a,
            0x63ac4828, 0x63ac482a, 0x63ac482c, 0x63ac4830, 0x63ac4832}
B = 1 << 16
V = (B//2)*B + B-2
PREFIX = (B-2)*(B//2)
WITNESSES = [(PREFIX*B,V,0x63ac45b2), (PREFIX<<33,V<<1,0x63ac46ec),
             (((V+PREFIX)<<32)>>1,V>>1,0x63ac4822),
             ((V<<32)+PREFIX*B,V,0x63ac467c), (PREFIX<<17,V<<1,0x63ac481a),
             ((2*(5*(B-1)+1))<<32,2*B-1,0x63ac4802)]


class Trace(Replay):
    def __init__(self, image, predicates):
        super().__init__(image, True)
        self.predicates = predicates
        self.outcomes = defaultdict(set)

    def observe(self, vm, pc, width, user):
        super().observe(vm,pc,width,user)
        if pc in self.predicates:
            flags = vm.reg_read(arm.UC_ARM_REG_CPSR)
            z, c = bool(flags & (1<<30)), bool(flags & (1<<29))
            cond = self.predicates[pc]
            outcome = {'hi':c and not z,'lo':not c,'ne':not z,'hs':c,'eq':z}[cond]
            self.outcomes[pc].add(outcome)


def main(image_path, index):
    image = Path(image_path).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    logical_sha = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select size,region,origins from function where va=?',(QUOTIENT,)).fetchall()==[(840,'code','prologue')]
    body=image[QUOTIENT-BASE:END-BASE]
    decoded = list(Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(body,QUOTIENT))
    sites = {i.address for i in decoded}
    assert len(decoded)==292 and sum(i.size for i in decoded)==len(body)==804
    predicates = {i.address:i.op_str for i in decoded if i.mnemonic.startswith('it')}
    branches = {i.address for i in decoded if i.mnemonic.split('.')[0] in
                ('bne','beq','bls','blo','bhi','bhs','cbnz','cbz')}
    seen=set()
    edges=defaultdict(set)
    observed, control = Trace(image,predicates), Replay(image,False)
    rows=[]
    vectors=[(n,d,None) for n,d in scalar_vectors()]+WITNESSES
    for n,d,witness in vectors:
        expected = divmod(n,d)
        args=(*limbs(n),*limbs(d))
        result=observed.run(QUOTIENT,args)
        assert result==control.run(QUOTIENT,args)
        assert result==(*limbs(expected[0]),0xa5a5a5a5a5a5a5a5)
        trace=observed.trace
        seen.update(pc for pc in trace if pc in sites)
        for pc,following in zip(trace,trace[1:]):
            if pc in branches:
                edges[pc].add(following)
        if witness is not None:
            assert witness in trace
            if witness == 0x63ac4802:
                assert trace[trace.index(witness) + 1] == 0x63ac480c
            result=observed.run(DIVMOD,args)
            assert witness in observed.trace and result==control.run(DIVMOD,args)
            assert result==(*limbs(expected[0]),expected[1])
            rows.append(dict(n=hex(n),d=hex(d),q=hex(expected[0]),r=hex(expected[1]),correction=hex(witness)))
    assert sites-seen == EXCLUDED
    fixed_branches = {0x63ac45f6, 0x63ac47ce, 0x63ac4806}
    assert {pc for pc in branches if len(edges[pc]) == 1} == fixed_branches
    assert {pc for pc in branches if not edges[pc]} == {0x63ac47d6}
    assert {pc for pc in predicates if len(observed.outcomes[pc]) != 2} == {0x63ac4754, 0x63ac482a}
    print(json.dumps(dict(image=IMAGE_SHA256, index=logical_sha, body_sha256=sha256(body).hexdigest(),
                          positive_starts=len(seen), cases=rows, scalar_pairs=len(vectors),
                          excluded=[hex(v) for v in sorted(EXCLUDED)],
                          successors={hex(pc):[hex(v) for v in sorted(edges[pc])] for pc in sorted(branches)},
                          it_conditions={hex(pc):sorted(observed.outcomes[pc]) for pc in sorted(predicates)}),
                     indent=2))


if __name__ == '__main__':
    if not __debug__ or u.__version__ != '2.1.4':
        raise RuntimeError('Run with assertions enabled and Unicorn 2.1.4')
    main(*sys.argv[1:])
```
