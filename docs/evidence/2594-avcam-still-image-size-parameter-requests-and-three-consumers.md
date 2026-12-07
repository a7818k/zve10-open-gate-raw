# E2594 — Still-image size parameter requests and three consumers

The stock startup call at `0x638ee034` enters a 64-byte indexed routine at `0x638df484`. The routine walks five rows of three still-image size records. Every original record has a four-byte parameter ID and two zero-initialized halfwords. In each row the request order is columns 0, 1, 2. For zero-based row `r`, the respective IDs are `0x502d8+r`, `0x502ce+r` and `0x502d3+r`. The original call at `0x638df4a4` passes the ID and the address of the matching width-and-height pair. The pair begins at `0x6453f5b4 + 8*(3*r+column) + 4`.

The initialization replay starts at the original call and stops at entry to the dimension provider. Each subsequent window resumes immediately after the provider call with the original loop state. The checker verifies all 15 IDs, destination addresses, link values, both loop bounds, restored stack and preserved registers. The hook-free control changes all five ABI-volatile registers and the arithmetic flags before each resumption. It reproduces the same request sequence. Together the windows visit all 23 local instruction starts. The harness leaves the table read-only during guest execution. The parameter provider's return, its writes and the runtime dimension values remain open.

[E1817](1817-avcam-dual-cell-crop-and-aspect-height.md) identified the selector at `0x638df3e0`. It maps input selectors 0, 1, 2 and 3 to rows 1, 4, 3 and 0. The initialization routine also requests row 2. The selector has no admitted input for that row. The three original consumer windows below use populated private table copies. Expected dimensions come from an independent dictionary keyed by parameter ID, including values at both ends of the positive u16 range. Fifteen assignments rotate distinct asymmetric pairs across all 15 parameter IDs.

| Original call | Input and observed output |
| --- | --- |
| `0x638d5d70` | Loads the selector and column from two words in the prepared still-image record, then copies the selected halfwords into the last pair of a six-halfword geometry record. Execution stops before the next geometry call. |
| `0x638e4816` | Loads the selector and column from two other caller fields, then copies both dimensions to the prepared stack descriptor. Execution stops after the second halfword store. |
| `0x63d3e010` | Runs from the enclosing wrapper entry through its native return, including both halfword stores to the supplied destination. The result word is one. |

Both extraction paths reproduce all 540 consumer windows with observation enabled and all 540 in a separate hook-free machine. Each window checks the local pair, its final destination and the complete read-only size table. These are measurements of parameter routing and caller use on populated fixtures. Camera output dimensions were not measured.

The exact initialization key and its odd alias have no ledger or manual grade at `3f861ca7` or `d9072fd9`. E1817 uses the same address only as the exclusive end of a read window in the preceding function. Its receipt credits three other starts. Record one S9R transition from UNMAPPED to DECOMPILED for `0x638df484`. The dimension provider remains the boundary for the selector's E1817 grade. The three callers receive no credit here.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in size_pairs; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `size_pairs.py` | `2f0fabae59eb1deaef8985c808334d43f816d36d0c9ce4f351dfb3367f7f4235` |

## size_pairs.py

```python
"""Measure the stock still-image size requests and the three callers of the size selector."""
from hashlib import sha256
from pathlib import Path
from struct import pack, pack_into, unpack_from
import json
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC, UC_HOOK_CODE
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
TABLE = 0x6453f5b4
INIT, GETTER = 0x638df484, 0x638df3e0
REQUEST, RETURN_SITE = 0x635dd5a8, 0x638ee038
OBJECT, STACK, OUT, RETURN = 0x20000000, 0x21000000, 0x22000000, 0x23000000
SP = STACK + 0x400
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
RW = UC_PROT_READ | UC_PROT_WRITE
RX = UC_PROT_READ | UC_PROT_EXEC
ROWS = (1, 4, 3, 0)
KEY_BASE = (0x502d8, 0x502ce, 0x502d3)
SITES = (0x638d5d70, 0x638e4816, 0x63d3e010)
WINDOWS = ((0x638d5d64, 0x638d5da6), (0x638e4804, 0x638e4832), (0x63d3e00a, RETURN))

class Replay:
    def __init__(self, image, observed):
        self.cpu = cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        self.observed = observed
        self.entries = []
        self.visited = set()
        for address in (INIT, REQUEST, 0x638ee034, *(start for start, _ in WINDOWS), TABLE):
            page = address & ~4095
            cpu.mem_map(page, 4096, UC_PROT_READ if address == TABLE else RX)
            cpu.mem_write(page, image[page-BASE:page-BASE+4096])
        for address, size in ((OBJECT, 0x7000), (STACK, 4096), (OUT, 4096)):
            cpu.mem_map(address, size, RW)
        if observed:
            cpu.hook_add(UC_HOOK_CODE, self.observe)

    def observe(self, cpu, pc, size, _):
        if pc == GETTER:
            self.entries.append(tuple(cpu.reg_read(reg) for reg in REG[:3]))
        if INIT <= pc <= 0x638df4b8:
            self.visited.add(pc)

    def run(self, start, stop):
        self.cpu.emu_start(start | 1, stop, count=200)
        assert self.cpu.reg_read(arm.UC_ARM_REG_PC) == stop

    def request_schedule(self, raw):
        cpu = self.cpu
        cpu.mem_write(TABLE, raw)
        assert all(unpack_from('<IHH', raw, 8*(3*r+c)) ==
                   (KEY_BASE[c]+r, 0, 0) for r in range(5) for c in range(3))
        cpu.reg_write(arm.UC_ARM_REG_SP, SP)
        cpu.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        saved = (4, 5, 6)
        for reg in saved:
            cpu.reg_write(REG[reg], OBJECT + reg)
        self.run(0x638ee034, REQUEST)
        requests = []
        for i in range(15):
            key, dest = (cpu.reg_read(reg) for reg in REG[:2])
            row, column = divmod(i, 3)
            assert (key, dest) == (KEY_BASE[column]+row, TABLE+8*i+4)
            assert cpu.reg_read(arm.UC_ARM_REG_LR) == 0x638df4a9
            requests.append((key, dest))
            # Each later loop window starts at the caller continuation.
            # The external dimensions provider never executes in this replay.
            if not self.observed:
                for index in (0, 1, 2, 3, 12):
                    cpu.reg_write(REG[index], 0xf0f00000 + 16*i + index)
                flags = cpu.reg_read(arm.UC_ARM_REG_CPSR)
                cpu.reg_write(arm.UC_ARM_REG_CPSR, (flags & 0x0fffffff) | ((i % 16) << 28))
            self.run(0x638df4a8, REQUEST if i < 14 else RETURN_SITE)
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == SP
        assert [cpu.reg_read(REG[r]) for r in saved] == [OBJECT+r for r in saved]
        assert bytes(cpu.mem_read(TABLE, len(raw))) == raw
        return requests

    def case(self, raw, sizes, window, selector, column):
        cpu = self.cpu
        tab = bytearray(raw)
        for i in range(15):
            key, = unpack_from('<I', raw, 8*i)
            pack_into('<HH', tab, 8*i+4, *sizes[key])
        cpu.mem_write(TABLE, bytes(tab))
        expected = pack('<HH', *sizes[KEY_BASE[column]+ROWS[selector]])
        cpu.mem_write(STACK, bytes([0xcd])*4096)
        cpu.mem_write(OUT, bytes([0xda])*32)
        cpu.reg_write(arm.UC_ARM_REG_SP, SP)
        cpu.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        cpu.reg_write(REG[4], OBJECT)
        cpu.reg_write(REG[8], OBJECT+0x2000)
        cpu.reg_write(REG[9], 0)
        self.entries.clear()
        if window == 0:
            cpu.mem_write(OBJECT+0x34, pack('<I', selector))
            cpu.mem_write(OBJECT+0x778, pack('<I', column))
            cpu.mem_write(OBJECT+0x20fe, pack('<H', 6000))
            cpu.mem_write(OBJECT+0x6b00, pack('<H', 4000))
            local, target = SP+0x444, SP+0x430
        elif window == 1:
            cpu.mem_write(OBJECT+0xc, pack('<I', selector))
            cpu.mem_write(OBJECT+0x34, pack('<I', column))
            local, target = SP+0x15c, SP+0x7c
        else:
            for reg, value in zip(REG[:3], (OUT+8, selector, column)):
                cpu.reg_write(reg, value)
            local, target = SP-12, OUT+8
        self.run(*WINDOWS[window])
        if self.observed:
            assert self.entries == [(local, selector, column)]
        assert cpu.reg_read(arm.UC_ARM_REG_SP) == SP
        assert bytes(cpu.mem_read(local, 4)) == expected
        assert bytes(cpu.mem_read(target, 4)) == expected
        assert bytes(cpu.mem_read(TABLE, len(tab))) == bytes(tab)
        if window == 0:
            assert bytes(cpu.mem_read(SP+0x428, 12)) == pack('<4H', 6000, 4000, 0, 0)+expected
        elif window == 2:
            assert cpu.reg_read(REG[0]) == 1 and cpu.reg_read(REG[4]) == OBJECT
            assert bytes(cpu.mem_read(OUT, 32)) == bytes([0xda])*8+expected+bytes([0xda])*20
        return expected

def main():
    if not __debug__:
        raise ValueError('Run with assertions enabled')
    image = Path(sys.argv[1]).read_bytes()
    assert len(image) == 16674456 and sha256(image).hexdigest() == IMAGE_SHA256
    logical = verify_index(sys.argv[2])
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro', uri=True) as db:
        for key, size in ((INIT,64),(GETTER,164)):
            assert db.execute('SELECT va,size FROM function WHERE va BETWEEN ? AND ?', (key,key+1)).fetchall() == [(key,size)]
        assert tuple(r[0] for r in db.execute('SELECT site_va FROM call_edge WHERE callee_va=? ORDER BY site_va',(GETTER,))) == SITES
        assert db.execute('SELECT site_va FROM call_edge WHERE callee_va=?',(INIT,)).fetchall() == [(0x638ee034,)]
    raw = image[TABLE-BASE:TABLE-BASE+120]
    digests = []
    for observed in (True, False):
        replay = Replay(image, observed)
        schedule = replay.request_schedule(raw)
        digest = sha256()
        for trial in range(15):
            sizes = {key: (1+(15727*((key-0x502ce+trial)%15))%65535,
                           65535-(24929*((key-0x502ce+trial)%15))%65535) for key, _ in schedule}
            for selector in range(4):
                for column in range(3):
                    for window in range(3):
                        digest.update(replay.case(raw, sizes, window, selector, column))
        digests.append(digest.hexdigest())
        if observed:
            decoded = Cs(CS_ARCH_ARM, CS_MODE_THUMB).disasm(image[INIT-BASE:0x638df4ba-BASE], INIT)
            starts = sorted(replay.visited)
            assert starts == [instruction.address for instruction in decoded]
    assert digests[0] == digests[1]
    print(json.dumps(dict(image=IMAGE_SHA256, index=logical, requests=schedule,
                          initializer_starts=starts, consumer_windows_per_profile=540,
                          consumer_result_sha256=digests[0]),sort_keys=True))

if __name__ == '__main__':
    main()
```
