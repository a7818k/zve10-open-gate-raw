# E2482 — Optical calibration writer fields and selector readback

The stock mode writer and record-copy routine establish where the distortion child obtains its inputs. To test that relationship, the verifier executes two writer prefixes, then starts the child on the same emulated memory. Registers and SP are prepared separately at each entry. The destination mode and divisor bytes persist from the stock writers into the native consumer.

| Input | Stock operation | Readback |
| --- | --- | --- |
| Two bytes in the optical source object | The pointer slot at `0x645a965c` resolves to `0x6441b1b8`. The prefix at `0x6388fb8c` stores three words. The third, at `0x64315b98`, receives the low three bits of the first source byte. | The child reads this word at `0x638851ce`. Modes 4 and 5 select the coefficient getter. The other six modes take the ordinary table branch. |
| Caller record of 304 bytes | The copy at `0x638900aa` transfers the supplied record to `0x64316088`. | Its halfword at `+0xe8` becomes the divisor at `0x64316170`. The child copies all six bytes starting there and loads the first halfword. |

Each stock extraction passed 96 cases spanning all eight modes, six positive divisors and two distinct source patterns. All 304 destination bytes and the adjacent guards matched after each copy. In 24 mode‑4/5 cases the child also read the expected divisor into r9 and copied its four neighboring bytes into the prepared stack frame. The remaining 72 cases reached the ordinary branch before the getter. The test stops at that selection or load. [E2481](2481-avcam-optical-mode-selection-and-grid-publication.md) verifies grid publication separately.

This establishes the in-memory field relationship for supplied records. The on-disk fields start at zero in this image. The packaged lens files have no demonstrated correspondence to these two populated inputs. The first missing provenance evidence is the two-byte source object and its associated 304-byte record from the same identified physical lens and configuration. E7001 already credits the mode writer and E7017 the record writer. This evidence adds zero function credits.

## Reproduction

Run from the repository root with assertion-enabled Python and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Each has 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use a temporary directory named by `PACKET`. Save the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in `PACKET`. The corrected index logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Save the Python fence as `lens_record.py`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/lens_record.py" "$IMAGE_A" "$INDEX" > "$PACKET/record-a.json"
python -B "$PACKET/lens_record.py" "$IMAGE_B" "$INDEX" > "$PACKET/record-b.json"
cmp "$PACKET/record-a.json" "$PACKET/record-b.json"
```

The paired receipts have SHA-256 `f368935a3fa01b121d9fe352bc49c946084b0d27997a67d38989ade01485a954`.

## lens_record.py

```python
"""Follow two bounded optical writer prefixes into the native grid selector."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import struct
import sys

import unicorn as u
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
MODE_SRC, MODE_DST = 0x6441b1b8, 0x64315b90
CALIB = 0x64316088
STACK, SOURCE, CONTROL = 0x25000800, 0x25001000, 0x25001400
COPY = (0x63ab8098, 0x63ab8150)
SELECT = (0x638851b0, 0x638851da)
GETTER = (0x63890c20, 0x63890c30)
MODE = (0x6388fb8c, 0x6388fbb0)
LOAD = (0x6389009c, 0x638900ae)


def replay(raw, mode, divisor, pattern):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    paths = (MODE, LOAD, COPY, SELECT, (0x6388fc00,0x6388fc06), GETTER,
             (0x63885294,0x638852a2))
    insn_pages = {lo & ~4095 for lo,_ in paths}
    literal_pages = {MODE_SRC & ~4095, 0x645a9000, 0x645a5000}
    dst_pages = {MODE_DST & ~4095, CALIB & ~4095}
    for page in insn_pages | literal_pages | dst_pages:
        prot = u.UC_PROT_READ
        if page in insn_pages:
            prot |= u.UC_PROT_EXEC
        if page in dst_pages:
            prot |= u.UC_PROT_WRITE
        vm.mem_map(page, 4096, prot)
        vm.mem_write(page, raw[page-BASE:page-BASE+4096])
    vm.mem_map(STACK & ~4095, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
    first, second = (pattern & 0xf8) | mode, pattern ^ 0x6a
    payload = bytearray((pattern + i*37) & 255 for i in range(0x130))
    struct.pack_into('<H', payload, 0xe8, divisor)
    assert 1 <= divisor <= 65535
    assert vm.mem_read(MODE_SRC, 2) == bytes(2)
    assert vm.mem_read(CALIB+0xe8, 6) == bytes(6)
    vm.mem_write(MODE_SRC, bytes([first, second]))
    vm.mem_write(SOURCE, bytes(payload))
    vm.mem_write(CONTROL+3, b'\x01')
    vm.mem_write(0x6431679a, struct.pack('<H', 200))
    mode_before = bytes(vm.mem_read(MODE_DST-4, 20))
    record_before = bytes(vm.mem_read(CALIB-4, 0x138))
    allow = ()
    writes, reads, visited = [], [], []

    def step(_, pc, size, __):
        assert any(lo <= pc and pc+size <= hi for lo,hi in allow), hex(pc)
        visited.append(pc)

    def access(_, kind, addr, size, value, __):
        if STACK-0x110 <= addr and addr+size <= STACK:
            return
        if kind == u.UC_MEM_WRITE:
            assert (MODE_DST <= addr and addr+size <= MODE_DST+12 or
                    CALIB <= addr and addr+size <= CALIB+len(payload)), hex(addr)
            writes.append((addr,size))
            return
        if SOURCE <= addr and addr+size <= SOURCE+len(payload):
            return
        literals = {0x6388fbe4,0x6388fbe8,0x6388fbec,0x638900b8,0x63885510,
                    0x63885514,0x63890c30,0x6388fc08,0x645a965c,0x645a5de4}
        assert ((addr in literals and size == 4) or (addr,size) in {
            (MODE_SRC,1),(MODE_SRC+1,1),(MODE_DST+8,4),(CONTROL+3,1),
            (CALIB+0xe8,4),(CALIB+0xec,1),(CALIB+0xed,1),(0x6431679a,2)
        }), (hex(addr),size)
        reads.append((addr,size))

    vm.hook_add(u.UC_HOOK_CODE, step)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    def window(start, stop, ranges, arg):
        nonlocal allow
        allow = ranges
        vm.reg_write(arm.UC_ARM_REG_SP, STACK)
        vm.reg_write(arm.UC_ARM_REG_R0, arg)
        vm.emu_start(start|1, stop, count=1200)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == stop

    window(*MODE, (MODE,), 0)
    expected_mode = bytearray(mode_before)
    struct.pack_into('<III',expected_mode,4,second >> 7,(first >> 4) & 7,mode)
    assert bytes(vm.mem_read(MODE_DST-4,20)) == expected_mode
    assert writes == [(MODE_DST+off,4) for off in (0,4,8)]
    writes.clear()
    window(*LOAD, (LOAD,COPY), SOURCE)
    assert bytes(vm.mem_read(CALIB-4,0x138)) == record_before[:4] + payload + record_before[-4:]
    written = [a+i for a,n in writes for i in range(n)]
    assert written == list(range(CALIB, CALIB+len(payload)))
    writes.clear()
    high = mode in (4,5)
    stop = 0x638852a0 if high else SELECT[1]
    window(SELECT[0], stop, (SELECT,(0x6388fc00,0x6388fc06),GETTER,COPY,(0x63885294,stop)), CONTROL)
    assert (MODE_DST+8,4) in reads and not writes
    if high:
        assert vm.reg_read(arm.UC_ARM_REG_R9) == divisor
        assert bytes(vm.mem_read(STACK-0xb8+0x74,6)) == payload[0xe8:0xee]
    assert (GETTER[0] in visited) == high
    assert bytes(vm.mem_read(SOURCE,0x130)) == payload
    return dict(mode=mode,divisor=divisor,pattern=pattern,getter=high,
                instructions=len(visited),record_sha256=sha256(payload).hexdigest())


def main(image,index):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    assert u.__version__ == '2.1.4'
    identity = verify_index(index)
    rows = [replay(raw,*args) for args in product(range(8),(1,17,127,256,6250,65535),(0,0xa8))]
    print(json.dumps(dict(image=IMAGE_SHA256, index=identity, cases=rows), indent=2))


if __name__ == '__main__':
    main(*sys.argv[1:])
```
