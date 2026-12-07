# E2659 — Stock panorama pitches, crop origins, and signed division

The original ILCE-6400 v2.00 instructions compute four step words and publish both Q12 crop origins in separately staged windows. The stock caller reaches an allocation service before computing the pitches. The origin suffix reaches a second allocation call after both stores. These boundaries leave the crop parent at `0x636c36dc` **DECOMPILED**. The separate signed quotient-and-remainder wrapper at `0x635da038` advances from **UNMAPPED to SPEC_READY** for its mathematical return values.

### Crop-enable producer and request consumer

The sentinel route selects zero at `0x636c2154`. On the calibration route, the original byte store at `0x63c7188a` takes the first byte of a prepared calibration record into context `+0x3a4`. The copy starts after lookup and ends before cleanup at `0x63c718aa`. The caller loads the byte at `0x636c214e`. Both routes store a word at context `+0x3c4` at `0x636c2156` and pass its address as the third argument at `0x636c217c`.

The callee reads the word at `0x636b48f4` and copies it into its local request. For nonzero values the original instructions at `0x636d1920..0x636d1926` OR bit 1 into the request word. The stock response and error stores at `0x636b49d2` and `0x636b49d8` use the independent fourth argument, context `+0x364`. The 80 staged cases cross the sentinel and calibration bytes 0, 1 and 2 with ten request selectors and two option-lane values. Each case stops at `0x63a05050` with LR `0x636d197b`, the computed request in `r0`, two separate stack result slots in `r1` and `r2`, and the `+0x364` canary intact.

### Native pitch arithmetic and origin stores

Eight runs start at the actual caller `0x636c63e4` and take its call at `0x636c63e8` into the 476-byte crop row. They cover four layouts and crop modes 0 and 1. After local initialization the caller reaches the stack allocation service at `0x635dd538` with `r0 = 0x56`, `r1 = 0xb4` and LR `0x63c7d785`. [E3103](3103-avcam-s1b-all-tags-100pct-spec-ready.md) identifies that service. The four context pitch words and both origins retain their initial canaries at this first stop.

1. **Producer return.** The numerical replay starts separately at `0x63c7d7ac` with private, non-aliasing scratch records. The BL at `0x63c7d7b2` packs the parameters. The BL at `0x63c7d7c2` reaches producer `0x636cce54` through the stock tail branch at `0x63c7d770`. For positive inputs, the six words at first parameter offsets `+0x08`, `+0x0c`, `+0x10`, `+0x14`, `+0x18` and `+0x1c` give the following output words in order. The stock shifts fit in unsigned 32-bit words for these fixtures.

   ```text
   floor(p08 / p10)
   floor(p0c / p14)
   floor(4096 * p10 / p18)
   floor(4096 * p14 / p1c)
   ```

   The four producer stores are at `0x636ccf0e`, `0x636ccf18`, `0x636ccf24` and `0x636ccf2e`. The producer pops into the real continuation `0x63c7d7c6` at `0x636ccf30`. The directed zero-hook checkpoint checks that the four words are present in producer scratch while the destination descriptor still contains its initial zero words. The publisher call at `0x63c7d7ce` copies the words into the descriptor before the stop at `0x63c7d7d2`, ahead of scratch release.
2. **Descriptor copy.** A separate window restages the saved return frame and runs from `0x63c6d208` to the real caller continuation at `0x636c3730`. It copies the descriptor words into context `+0x380`, `+0x384`, `+0x388` and `+0x38c`. The horizontal step `Sx` comes from the second word and the vertical step `Sy` from the fourth. All fixtures distinguish the second and third words. The directed cases confirm that both origin words retain their canaries at this return.
3. **Final origin stores.** The separately entered suffix at `0x636c37b8` uses the stock-copied steps and the staged crop-enable word. Let `Q = 4096`, `W = param[+0x04]`, `H = param[+0x14]`, `R = param[+0x1c]` and `O = param[+0x2c]`. Let `E` and `L` be the context halfwords at `+0x1be` and `+0x1ba`. These fixtures keep the residuals and extents within their native word ranges.

   ```text
   Y = floor(((H - 1) * Q - (R - 1) * Sy) / 2)
   X when disabled = O + floor(((W - 1 - 2*floor(O / Q))*Q - (H - 1)*Sx) / 2)
   X when enabled  = O + floor((E*Q - H*Sx) / 2) + trunc((E - H)*Q / (2*H)) + L*Q
   ```

   The original code stores Y at `0x636c37d6` into context `+0x394`, then stores X into `+0x390` at `0x636c37f6` or `0x636c3822`. The signed correction call at `0x636c3814` targets `0x635d9da0`. For `W=1921`, `H=240`, `R=160`, `E=181`, `L=0`, `O=4095`, `Sx=1023` and `Sy=6144`, the enabled path produces `X=251520`, `Y=1024` and a correction of `-503` after truncation toward zero. The BL at `0x636c382a` reaches the second allocation boundary at `0x635dd538` with `r0 = 0x56`, `r1 = 0xb4` and LR `0x63c7d885`. Both origins are present there.

The original numerical matrix has 432 cases per extraction and profile across four geometries, three crop-enable words, two left origins, three crop extents, three table index groups and two clamp modes. Mode 2 is a staged numerical path. Its earlier calibration route inside the crop owner remains outside the connected caller replay. The evidence covers native returns from the producer and descriptor-copy window. The full crop-parent return, stack-service behavior and pixel output remain open.

The 128 directed cases cross two original layouts, crop words 0 and 1, two clamp modes and offsets -2, -1, 0 and +1 around exact multiples of both unscaled divisors. The first quotient is 4093 or 4094. For the 400 and 240 divisors, the aligned four-way sample stages input remainder pairs `(398, 238)`, `(399, 239)`, `(0, 0)` and `(1, 1)`. Across that sample the second quotient changes from 1022 to 1023 at the exact multiple. Observed and uninterrupted zero-hook runs agree with the zero-hook producer-checkpoint runs. An independent rational arithmetic check agrees on all 432 original numerical cases and 128 directed cases per extraction.

### Aspect and stitch leads

| Indexed row | Stock observation | Endpoint |
| --- | --- | --- |
| `0x636a5d4c`, 1,638 bytes | The stock pointer at `0x644e9204` is `0x636a5d4d`. Two entry replays construct the local object. A separate 640-case window connects [E2513](2513-avcam-panorama-aspect-fit-edge-fields-and-crop-inputs.md)'s aspect-fit and edge-field stages through native side selection. Rotation class 6 maps selectors 0–3 to left, right, left, right. The other tested class maps them to left, right, right, left. The oracle applies binary32 rounding before even-pixel alignment and checks all 15 result words. | The entry replay stops at pool getter `0x636c8368`, LR `0x636a5d67`. The next call in the parent requests `0x230` bytes via `0x636c84e0`. The numerical window stops at `0x636a60c6`. |
| `0x638bcb38`, 2,376 bytes | The original selected-row caller enters via `0x638bda7c` and builds the 24-byte descriptor and 88-byte stitch query from [E2416](2416-avcam-parallel-stitch-geometry-query.md). The [E2428](2428-avcam-panorama-query-numeric-normalization.md)-derived helper follows the original query at `0x63d2b860` and checks the full 92-byte normalized record in each of 192 cases per profile. Its observed profile also checks seven non-stack stores and 23 ordered normalization writes. | `0x63d2b7f6`, LR `0x63d2b87d`, with `r0` pointing to the still-zero allocation result slot. Full stitch execution and query allocation remain open. |

### Signed division on word inputs

For signed 32-bit integers `n` and `d`, the native wrapper returns `q = trunc(n/d)` in `r0` and `n − q × d` in `r1`, provided the divisor is nonzero and the quotient fits a signed word. This excludes `INT32_MIN / -1`. The inputs include a valid return address and stack frame. The fixed key at `0x635da038` owns the 28-byte index interval ending at `0x635da054`. The eight-instruction body starts four bytes earlier at `0x635da034` and ends at `0x635da04e` exclusive. Its first comparison and branch lie in the preceding index interval. [E2639](2639-avcam-word-quotient-and-remainder-in-photographic-coordinate-calls.md)'s unsigned wrapper returns at a different address. The signed quotient core and the preceding index interval receive zero additional credit.

The wrapper saves the original operands and calls the signed core at `0x635d9da6`. Let `N = abs(n)` and `D = abs(d)` in unsigned magnitude representation. This preserves the magnitude of the minimum signed word as `0x80000000`. The core saves the sign from `n xor d`. Unit divisors return the signed input or its negation. For the other divisors, `N < D` yields zero and `N = D` yields signed one. A remaining power-of-two divisor uses a right shift and applies the saved sign.

For a remaining non-power-of-two divisor, `N > D ≥ 3`. The starting shift `k = bit_length(N) − bit_length(D)` ranges from 0 to 30. At bit `j`, the residual starts below twice `A = D << j`. The stock unsigned comparison appends one quotient bit and subtracts `A` exactly when the residual is at least `A`. This leaves the residual below `A`, which proves the bound for the next bit. The first shifted divisor fits in 32 bits because its bit length equals that of `N`. The only start at bit 30 is `N = 2^31, D = 3`, for which the comparison is lower. At the final bit the residual is below `D` and the accumulated prefix is `floor(N / D)`. Applying the saved sign gives truncation toward zero. The wrapper restores `n` and `d`, then subtracts the low word of `q × d` from `n`. The product lies between zero and `n` inclusively, so the resulting signed word is the exact remainder.

The separate verifier reproduced 8,485 direct signed pairs and eight staged panorama calls per extraction in each of two profiles. The scalar runs visited the 203 reachable instruction starts in the wrapper and quotient core, all 31 reachable starting shifts, and both comparison outcomes for bits 0–29. Each native return preserved SP and registers r4–r11. The eight photographic windows followed the pitch code through the wrapper, the calling aligner, and the original descriptor store. For width 641 the aligner receives quotient 43 and remainder 6 from 350 divided by 8. It subtracts the remainder and the producer stores 344 at descriptor +0x2c. The signed correction of −503 in the separate crop-origin case calls the signed quotient core directly at `0x636c3814`. Its arithmetic supplies separate caller evidence.

The pitch matrix observes the stock aligner calling the wrapper at `0x63c755a2` in 216 cases per extraction. The separate call at `0x63c755b2` is confirmed by decoding. The first 516 direct scalar cases used positive divisors. The independent all-sign proof and verifier extend those observations.

### Prior credit

| Fixed key | Audited prior grade and basis | Grade in this record |
| --- | --- | --- |
| `0x636c36dc` | `DECOMPILED`, [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) and [E2508](2508-avcam-panorama-cell-strength-sector-and-crop-origins.md) | Retain |
| `0x636a5d4c` | `DECOMPILED`, [E7043](7043-avcam-linked-scale-engine-v9-dual-pool-rtti.md) via the [E2417](2417-avcam-restored-ledger-body-identities.md) restored ledger | Retain |
| `0x638bcb38` | `DECOMPILED`, [E2270](2270-avcam-panorama-rectangle-floor-and-residual-alignment.md) and E2416 | Retain |
| `0x63d2b860` | `DECOMPILED`, E2428 | Retain |
| `0x635da038` | `UNMAPPED`, no exact ledger or S9R note for either fixed or native alias | Advance one row to `SPEC_READY` for the signed return-value contract |
| `0x636cce54`, `0x63c7559c`, `0x63c755f4`, `0x63c6d1fc`, `0x63c6d254`, `0x63d2b978` | `SPEC_READY`, exact structured ledger rows | Retain |
| `0x63c6d466` | `DECOMPILED`, [E7034](7034-avcam-linked-scale-engine-v4-and-spec-ready.md) | Retain |

The ownership helper checks exact fixed and native aliases, Thumb pointer forms, S9R notes and first-parent note history, and the [E2155](2155-avcam-s9r-accounting-reconciliation.md) restored roster. It reads four immutable Git trees (`9086346a`, `3f861ca7`, `72a561c6`, `7af4ee35`) and confirms all 91 tracked function ledgers byte for byte across them. It checks the E2417 ledger blob against the original E7043 commit `76aa9853f08b00867669012d65ee1dfcf7694018`. A further fixed-key audit found no intervening booking at `74f13b4c`. The helper retains the original positive-divisor proposal in its historical receipt. The wider scalar proof above supplies the final grade. Save the ownership helper along with the runtime fences. To repeat the audit with those trees available, run `python -B "$PACKET/panorama_crop_ownership.py" "$PINNED_GIT_REPO" "$INDEX"`. The expected receipt SHA-256 is `cbbf5c1abf178b9da1259a02ecea14f36558aced63bcff4c5f3730a2e20540d8`.

### Replay coverage and dependencies

The original observed and zero-hook profiles each reproduce 1,870 observations per stock extraction. Their 432 numerical crop cases take at most 1,318 observed instructions in total across the three numerical windows. The replay bounds each of these windows at 2,800 instructions and each parallel-stitch run at 500. The directed cases add 128 observations per extraction in each of their three profiles. Both service boundaries stop before the service executes. All executed instructions come from stock image pages. Inputs are staged in the offline replay.

The unedited source packet returns SHA-256 `9e04c8912ad8a484f61e7f03c346be0cfa55bbd8162c6f6c0d023690030ada38` for each input. The publication verifier preserves its complete original receipt payload and adds the `directed_pitches` field. The `panorama_crop_stitch.py` fence is the E2659 packet's E2428-derived helper, including its zero-hook counterpart. The only other imported helper is the byte-identical `index_identity.py` fence from [E2450](2450-avcam-makernote-parent-field-windows.md). The comparison uses the corrected index built from the `7af4ee35` tree. It was repeated with Python 3.15.2, Unicorn 2.1.4 and Capstone distribution 5.0.9 (binding version 5.0.7).

## Reproduction

Save `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in the same directory.

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in panorama_crop_windows panorama_signed_divrem; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `panorama_crop_windows.py` | `1798e42a218ee5085b4c5b43cf2d0a806b891b461cd1a28d40a4f0dbf3712479` |
| `panorama_signed_divrem.py` | `de8dabf3429f207c14aca3c438ad07bb3512890736ab33cd32092243dc0c1503` |

## panorama_crop_windows.py

```python
"""Measure stock ILCE-6400 panorama geometry and its service boundaries."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack
import sys
import sqlite3

import capstone
import unicorn as u
from unicorn import arm_const as a

from index_identity import IMAGE_SHA256, verify_index
from panorama_crop_stitch import run_case as stitch

BASE = 0x635C6000
SP = 0x11000800
DATA = 0x12000000
CTX, ARG, LAYOUT, PARAM, DESC1, DESC2, DESC3 = (
    DATA + off for off in (0x000, 0x800, 0xA00, 0xB00, 0xC00, 0xD00, 0xF00)
)
B0, B1, B2, B3, OPT = (DATA + off for off in (0x1100, 0x1200, 0x1300, 0x1500, 0x1600))
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]
ALLOC = 0x635DD538
DIV = (0x635D9B28, 0x635DA050)
CROP_CTORS = ((0x636C8D24, 0x636C8D8C),)
PITCH_CTORS = ((0x636D4E40, 0x636D4E4E), (0x636D4E58, 0x636D4E66),
               (0x636D4F30, 0x636D4F48), (0x636D4F50, 0x636D4F68),
               (0x636D4F90, 0x636D4FA8))
CROP_GOT = (0x645A943C, 0x645ABC60)
PITCH_GOT = (0x645A8994, 0x645ACAD0, 0x645AA138)
BOUND = 2800


def word(vm, address):
    return unpack("<I", vm.mem_read(address, 4))[0]


def words(vm, address, *values):
    vm.mem_write(address, pack(f"<{len(values)}I", *values))


def half(vm, address, value):
    vm.mem_write(address, pack("<H", value))


def ro_words(addresses):
    return [(addr, addr + 4) for addr in addresses]


def got(raw, pc, first, second):
    return pc + 4 + unpack("<I", raw[first-BASE:first-BASE+4])[0] + unpack("<I", raw[second-BASE:second-BASE+4])[0]


def pages(ranges):
    return {p for start, end in ranges for p in range(start & ~0xFFF, end, 4096)}


class Replay:
    def __init__(self, raw, observed, code, ro=()):
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        self.observed = observed
        self.trace = []
        self.writes = []
        self.reads = []
        self.code = code
        self.stock_end = BASE + len(raw)
        self.code_pages = pages(code)
        self.ro_pages = pages(ro)
        for page in self.code_pages | self.ro_pages:
            permissions = u.UC_PROT_READ | (u.UC_PROT_EXEC if page in self.code_pages else 0)
            vm.mem_map(page, 4096, permissions)
            block = raw[page-BASE:page-BASE+4096]
            assert block and (len(block) == 4096 or page not in self.code_pages), hex(page)
            vm.mem_write(page, block)
        vm.mem_map(SP & ~0xFFF, 4096, 3)
        vm.mem_map(DATA, 8192, 3)
        vm.mem_write(DATA, b"\xa5" * 8192)
        vm.mem_write(SP & ~0xFFF, b"\xa5" * 4096)
        vm.reg_write(a.UC_ARM_REG_C1_C0_2, 0xF00000)
        vm.reg_write(a.UC_ARM_REG_FPEXC, 1 << 30)
        vm.reg_write(a.UC_ARM_REG_FPSCR, 0)
        if observed:
            vm.hook_add(u.UC_HOOK_CODE, self.on_code)
            vm.hook_add(u.UC_HOOK_MEM_WRITE | u.UC_HOOK_MEM_READ, self.on_access)

    def on_code(self, vm, pc, width, _):
        assert any(lo <= pc and pc + width <= hi for lo, hi in self.code), hex(pc)
        self.trace.append(pc)

    def on_access(self, vm, kind, addr, size, value, _):
        pc = vm.reg_read(a.UC_ARM_REG_PC)
        if SP - 0x400 <= addr and addr + size <= SP + 0x200:
            return
        if DATA <= addr and addr + size <= DATA + 8192:
            if kind == u.UC_MEM_WRITE:
                self.writes.append((pc, addr, size, value & ((1 << (size * 8)) - 1)))
            else:
                self.reads.append((pc, addr, size))
            return
        assert kind == u.UC_MEM_READ and addr + size <= self.stock_end, (hex(pc), hex(addr))
        assert (addr & ~0xFFF) in self.code_pages | self.ro_pages, (hex(pc), hex(addr))

    def run(self, start, stop, registers, stack=SP, lr=0x10000001):
        self.trace.clear()
        self.writes.clear()
        self.reads.clear()
        for register in REG:
            self.vm.reg_write(register, 0)
        for reg, value in registers.items():
            self.vm.reg_write(REG[reg], value)
        self.vm.reg_write(a.UC_ARM_REG_SP, stack)
        self.vm.reg_write(a.UC_ARM_REG_LR, lr)
        try:
            self.vm.emu_start(start | 1, stop, count=BOUND)
        except u.UcError as error:
            pc = self.vm.reg_read(a.UC_ARM_REG_PC)
            raise RuntimeError(f"{start:#010x} -> {stop:#010x}: {error} at {pc:#010x}, args={self.args()}") from error
        assert self.vm.reg_read(a.UC_ARM_REG_PC) == stop, (hex(start), hex(self.vm.reg_read(a.UC_ARM_REG_PC)))
        return self.args()

    def args(self):
        return tuple(self.vm.reg_read(reg) for reg in REG[:4])


def init_graph(vm, shape):
    width, height, rows, span, samples, offset, horizontal_q12 = shape
    words(vm, ARG + 0x10, LAYOUT)
    words(vm, LAYOUT, PARAM, DESC1, DESC2, DESC3)
    words(vm, ARG, 4)
    x_numerator = height * horizontal_q12 + height // 3
    words(vm, PARAM, width, width, span * 4096 + 17, x_numerator, span, height, samples, rows)
    words(vm, PARAM + 0x2C, offset)


def crop_prefix(raw, observed, shape, mode):
    code = ((0x636C63E4, 0x636C63EC), (0x636C36DC, 0x636C36EC), (0x636C3728, 0x636C3730),
            (0x636C2370, 0x636C2386), (0x636C245A, 0x636C248E), (0x636C24CC, 0x636C24D8),
            (0x636B580C, 0x636B5828), (0x636B5884, 0x636B5888),
            (0x63C6D1FC, 0x63C6D208), (0x63C6A1D6, 0x63C6A1EE),
            (0x63C7D774, 0x63C7D784), *CROP_CTORS, *PITCH_CTORS)
    trial = Replay(raw, observed, code, ro_words((*CROP_GOT, *PITCH_GOT)))
    vm = trial.vm
    init_graph(vm, shape)
    words(vm, CTX + 0x3C4, mode)
    after = trial.run(0x636C63E4, ALLOC, {5: CTX, 6: ARG})
    assert after[:2] == (0x56, 0xB4)
    assert vm.reg_read(a.UC_ARM_REG_LR) == 0x63C7D785
    assert word(vm, PARAM + 0x60) == (mode == 0)
    assert bytes(vm.mem_read(CTX + 0x380, 24)) == b"\xa5" * 24
    result = {"pc": ALLOC, "lr": 0x63C7D785, "args": after, "pre_pitch_layout_word": word(vm, PARAM + 0x60)}
    return result, tuple(trial.trace)


def crop_enable(raw, observed, calibration_byte, request, option_lane):
    mode = calibration_byte if calibration_byte is not None else 0
    # The non-sentinel suffix accepts a staged calibration byte at its original load.
    code = ((0x636C20D8, 0x636C20F4), (0x636C214E, 0x636C2180),
            (0x636B48D8, 0x636B4912), (0x636D18B0, 0x636D18C8),
            (0x636D1070, 0x636D107E), (0x636D1A84, 0x636D1A9C), (0x636D19E0, 0x636D19F0),
            (0x636D1A0C, 0x636D1A16), (0x636D18D0, 0x636D1964), (0x636D1968, 0x636D197A),
            (0x63C71886, 0x63C718AA),
            (0x63C79D8A, 0x63C79D96), (0x63C154F4, 0x63C154FC), *CROP_CTORS)
    got_words = (*CROP_GOT, got(raw, 0x636D1074, 0x636D1080, 0x636D1084),
                 got(raw, 0x636D18BE, 0x636D18C8, 0x636D18CC),
                 got(raw, 0x636D1A92, 0x636D1A9C, 0x636D1AA0))
    trial = Replay(raw, observed, code, ro_words(got_words))
    vm = trial.vm
    words(vm, CTX + 0x364, 0xA5A5A5A5)
    words(vm, OPT, request)
    half(vm, ARG + 0x18, 0xFFFF)
    words(vm, DESC1, option_lane)
    copy_trace = ()
    if calibration_byte is None:
        start, registers, frame = 0x636C20D8, {0: CTX, 1: ARG, 2: OPT, 3: DESC1}, SP
    else:
        # This is the original local copy from a valid calibration record.
        payload = pack("<8I", mode, 11, 12, 13, 1, 15, 16, 17)
        vm.mem_write(DESC2, payload)
        trial.run(0x63C71886, 0x63C718AA, {0: DESC2, 4: CTX + 0x3A4, 6: SP + 0x80})
        expected_copy = bytearray(payload)
        for offset in (0, 16):
            expected_copy[offset + 1:offset + 4] = b"\xa5" * 3
        assert vm.mem_read(CTX + 0x3A4, 32) == expected_copy
        if observed:
            assert trial.writes[0] == (0x63C7188A, CTX + 0x3A4, 1, mode)
        copy_trace = tuple(trial.trace)
        start, registers, frame = 0x636C214E, {4: CTX, 6: DESC1, 7: OPT}, SP - 56
    args = trial.run(start, 0x63A05050, registers, frame)
    low = (1, 0x20, 0x40, 0x203, 0x220, 0x240, 3, 0x22, 0x42, 0x2001)[request]
    expected = low | (2 if mode else 0) | (option_lane << 16)
    assert args[0] == expected, (args, expected, request, mode, option_lane)
    assert word(vm, CTX + 0x3C4) == mode
    assert word(vm, CTX + 0x364) == 0xA5A5A5A5
    if observed:
        assert trial.writes == [(0x636C2156, CTX + 0x3C4, 4, mode)], trial.writes
        assert (0x636B48F4, CTX + 0x3C4, 4) in trial.reads
    assert vm.reg_read(a.UC_ARM_REG_LR) == 0x636D197B
    assert args[1] - args[2] == 4 and SP - 0x180 < args[2] < SP - 0x80
    return ({"pc": 0x63A05050, "lr": 0x636D197B, "args": args,
             "request_bits": expected, "enable": word(vm, CTX + 0x3C4)},
            copy_trace + tuple(trial.trace))


def trunc_div(numerator, divisor):
    return -(abs(numerator) // divisor) if numerator < 0 else numerator // divisor


def pitch_and_origin(raw, observed, shape, crop, left, extent, table_group, option,
                     pitch_numerators=None, checkpoint=False):
    width, height, rows, span, samples, offset, horizontal_q12 = shape
    code = ((0x63C7D7AC, 0x63C7D7D2), (0x63C7D70A, 0x63C7D748), (0x63C7D748, 0x63C7D774),
            (0x63C7C862, 0x63C7CFD2), (0x636CCE54, 0x636CCF32),
            (0x63C72CAA, 0x63C72CB8), (0x63C7559C, 0x63C755BA), (0x63C755F4, 0x63C75604),
            (0x63C6D208, 0x63C6D228), (0x636C37B8, 0x636C382E),
            (0x63C6D466, 0x63C6D472), (0x63C6A4C8, 0x63C6A4E0),
            (0x63C7D872, 0x63C7D884), *PITCH_CTORS, DIV)
    trial = Replay(raw, observed, code, [(0x63DDE5C0, 0x63DDE5D8), *ro_words(PITCH_GOT)])
    vm = trial.vm
    init_graph(vm, shape)
    if pitch_numerators is not None:
        words(vm, PARAM + 8, *pitch_numerators)
    # Private calibration inputs and four valid non-aliasing scratch records.
    for address, length in ((PARAM + 0x30, 0x7C), (DESC1, 0xC4), (DESC2, 0x114), (DESC3, 0x94)):
        vm.mem_write(address, bytes(length))
    words(vm, OPT, LAYOUT)
    words(vm, PARAM + 0x3C, table_group)
    words(vm, PARAM + 0x50, option)
    words(vm, PARAM + 0x64, crop)
    words(vm, PARAM + 0xA0, int(not crop))
    words(vm, CTX + 0x3C4, crop)
    half(vm, CTX + 0x1BA, left)
    half(vm, CTX + 0x1BE, extent)
    p08, p0c, p10, p14, p18, p1c = unpack("<6I", vm.mem_read(PARAM + 8, 24))
    q0, remainder0 = divmod(p08, p10)
    q1, remainder1 = divmod(p0c, p14)
    steps = (q0, q1, (p10 << 12) // p18, (p14 << 12) // p1c)
    if pitch_numerators is None:
        assert steps[:2] == (4096 + 17 // span, horizontal_q12)
    registers = {1: OPT, 2: B0, 3: B1, 4: B2, 5: B1, 6: B0, 7: SP + 0x80, 8: B3, 9: OPT}
    # Check the stock return before the publisher starts, with no hooks or register restaging.
    if checkpoint:
        assert not observed and pitch_numerators is not None
        trial.run(0x63C7D7AC, 0x63C7D7C6, registers)
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert unpack("<4I", vm.mem_read(B2, 16)) == steps
        assert vm.mem_read(DESC2, 16) == bytes(16)
        vm.emu_start(0x63C7D7C7, 0x63C7D7D2, count=BOUND)
        assert vm.reg_read(a.UC_ARM_REG_PC) == 0x63C7D7D2
    else:
        trial.run(0x63C7D7AC, 0x63C7D7D2, registers)
    words_read = unpack("<4I", vm.mem_read(DESC2, 16))
    assert words_read == steps == unpack("<4I", vm.mem_read(B2, 16)), (words_read, steps)
    if pitch_numerators is not None:
        assert unpack("<6I", vm.mem_read(B0 + 8, 24)) == (p08, p0c, p10, p14, p18, p1c)
        assert vm.mem_read(CTX + 0x380, 24) == b"\xa5" * 24
    rank = max(table_group.bit_length() - 3, 0)
    assert unpack("<2I", vm.mem_read(DESC1, 8)) == ((16, 32, 4, 16, 64, 4)[option * 3 + rank],) * 2
    maximum = 0x460 if not crop and option else 0x8C0
    expected_span = maximum if option else min(maximum, width * 5 // 8 - 50) // 8 * 8
    assert word(vm, B1 + 0x2C) == expected_span
    pitch_trace = tuple(trial.trace)
    pitch_writes = tuple(trial.writes)
    if observed:
        assert all(any(start <= addr < addr + width <= end for start, end in (
            (DESC1, DESC1 + 0xC4), (DESC2, DESC2 + 0x114),
            (B0, B0 + 0xB4), (B1, B1 + 0xD8), (B2, B2 + 0x150), (B3, B3 + 0x94),
        )) for _, addr, width, _ in pitch_writes)
        assert [pc for pc in pitch_trace if pc in (0x63C7D7B2, 0x63C7D7C2, 0x636CCF30, 0x63C7D7CE)] == [
            0x63C7D7B2, 0x63C7D7C2, 0x636CCF30, 0x63C7D7CE]
        assert (0x63C755A2 in pitch_trace and 0x635DA034 in pitch_trace) == (option == 0)
        assert [x for x in pitch_writes if x[1] in (B2 + 8, B2 + 12)][-2:] == [
            (0x636CCF24, B2 + 8, 4, steps[2]), (0x636CCF2E, B2 + 12, 4, steps[3])]
    # The stock packer publishes Q12 pitches at context words +0x384/+0x38c.
    words(vm, SP, 0, 0, 0, 0x636C3731)
    assert trial.run(0x63C6D208, 0x636C3730, {4: CTX, 5: ARG})[0] == 0
    assert unpack("<4I", vm.mem_read(CTX + 0x380, 16)) == steps
    if observed:
        assert [(a - CTX, size, value) for _, a, size, value in trial.writes] == [
            (0x380 + i * 4, 4, step) for i, step in enumerate(steps)]
    if pitch_numerators is not None:
        assert vm.mem_read(CTX + 0x390, 8) == b"\xa5" * 8
    copy_trace = tuple(trial.trace)
    sx, sy = steps[1], steps[3]
    y = ((height - 1) * 4096 - (rows - 1) * sy) // 2
    correction = 0
    if crop:
        residual = extent * 4096 - height * sx
        correction = trunc_div((extent - height) * 4096, 2 * height)
        x = residual // 2 + correction + left * 4096 + offset
    else:
        residual = (width - 1 - 2 * (offset // 4096)) * 4096 - (height - 1) * sx
        x = residual // 2 + offset
    assert min(y, residual, x) >= 0
    args = trial.run(0x636C37B8, ALLOC, {5: CTX, 6: ARG})
    assert args[:2] == (0x56, 0xB4)
    assert vm.reg_read(a.UC_ARM_REG_LR) == 0x63C7D885
    assert unpack("<2I", vm.mem_read(CTX + 0x390, 8)) == (x, y), (vm.mem_read(CTX + 0x390, 8).hex(), x, y)
    assert word(vm, CTX + 0x3C4) == crop
    if observed:
        assert trial.writes == [(0x636C37D6, CTX + 0x394, 4, y),
                                (0x636C3822 if crop else 0x636C37F6, CTX + 0x390, 4, x)]
    result = {"pc": ALLOC, "lr": 0x63C7D885, "args": args,
              "pitches": steps, "origin": (x, y), "clamp": expected_span,
              "enable": crop, "signed_correction": correction}
    if pitch_numerators is not None:
        result.update(pitch_operands=((p08, p10), (p0c, p14)),
                      unscaled_remainders=(remainder0, remainder1))
    return result, pitch_trace + copy_trace + tuple(trial.trace)


def signed_divrem(raw, observed, numerator, divisor):
    entry, stop = 0x635DA034, 0x10000000
    trial = Replay(raw, observed, (DIV,))
    result = trial.run(entry, stop, {0: numerator & 0xFFFFFFFF, 1: divisor})
    quotient = trunc_div(numerator, divisor)
    expected = (quotient & 0xFFFFFFFF, (numerator - quotient * divisor) & 0xFFFFFFFF)
    assert result[:2] == expected
    assert trial.vm.reg_read(a.UC_ARM_REG_SP) == SP
    if observed:
        assert trial.trace[:3] == [entry, entry + 2, 0x635DA038]
        assert trial.trace[-1] == 0x635DA04C and not trial.writes
    return {"pc": stop, "result": expected}, tuple(trial.trace)


def aspect_prefix(raw, observed, width, height):
    code = ((0x636A5D4C, 0x636A5D66), (0x636B1FD4, 0x636B1FE2))
    slot = 0x645A3A40
    trial = Replay(raw, observed, code, ro_words((slot,)))
    vm = trial.vm
    words(vm, CTX + 0x78, width, height)
    args = trial.run(0x636A5D4C, 0x636C8368, {0: CTX, 1: ARG})
    assert args[0] == SP - 0x30
    assert word(vm, args[0]) == word(vm, slot) + 8
    assert vm.reg_read(a.UC_ARM_REG_LR) == 0x636A5D67
    return {"pc": 0x636C8368, "lr": 0x636A5D67, "args": args}, tuple(trial.trace)


def binary32(value):
    return unpack("<f", pack("<f", value))[0]


def aspect(raw, observed, width, height, rows, requested, rotation, selector):
    trial = Replay(raw, observed, ((0x636A5F86, 0x636A60A4), (0x63C669E2, 0x63C669F2), DIV))
    vm = trial.vm
    words(vm, CTX + 0x78, width, height)
    words(vm, CTX + 0xE0, rotation, selector)
    half(vm, SP + 0x5C, rows)
    half(vm, SP + 0x5E, requested)
    half(vm, SP + 0x94, 31)
    half(vm, SP + 0x96, 47)
    ratio = binary32(binary32(height) / binary32(rows))
    fit = int(binary32(binary32(width) / ratio)) // 2 * 2
    trim = int(binary32(binary32(requested) * ratio)) // 2 * 2
    right = (False, True, False, True)[selector] if rotation == 6 else (False, True, True, False)[selector]
    edges = (0, 0 if right else trim - 52, width + 52 - trim) if trim < width else (0, 0, 0)
    fields = (fit, rows, fit << 12, rows << 12, width, height, 31, 47, 0, 0, 0, 0, *edges)
    trial.run(0x636A5F86, 0x636A60C6, {4: CTX, 6: DESC1})
    assert vm.mem_read(DESC1, 0x40) == pack("<15I", *(x & 0xFFFFFFFF for x in fields)) + b"\xa5" * 4
    if observed:
        fit_order = (0, 3, 1, 2, 4, 6, 5, 7, 8, 9, 10, 11)
        assert [addr for _, addr, _, _ in trial.writes] == [DESC1 + 4 * idx for idx in (*fit_order, 12, 13, 14)]
        assert (0x636A6010 if right else 0x636A6016) in trial.trace
    return {"pc": 0x636A60C6, "right": right, "fit": fit, "trim": trim, "edge": edges}, tuple(trial.trace)


def main(image, index):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    assert u.__version__ == "2.1.4" and capstone.__version__ == "5.0.7"
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    index_digest = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as db:
        sizes = {0x636C36DC: 476, 0x636A5D4C: 1638, 0x638BCB38: 2376,
                 0x63D2B860: 154, 0x635DA038: 28}
        for va, size in sizes.items():
            assert db.execute("SELECT size,region FROM function WHERE va=?", (va,)).fetchall() == [(size, "code")]
    cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    witnesses = ((0x636C63E8, 0x636C36DC), (0x638BDA7C, 0x638BCB38), (0x638BBB52, 0x63D2B860),
                 (0x63C7D770, 0x636CCE54), (0x63C755A2, 0x635DA034), (0x63C755B2, 0x635DA034))
    for site, callee in witnesses:
        insn, = list(cs.disasm(raw[site-BASE:site-BASE+4], site))
        assert insn.mnemonic in ("bl", "b.w") and int(insn.op_str[1:], 0) == callee
    aspect_slot = 0x644E9204 - BASE
    assert unpack("<I", raw[aspect_slot:aspect_slot+4])[0] == 0x636A5D4D
    dims = ((1921, 240, 160, 400, 800, 4095, 1023), (1280, 239, 120, 600, 1024, 4096, 2051),
            (3840, 1080, 720, 853, 1920, 4097, 3071), (641, 480, 240, 181, 640, 8191, 1161))
    counters, outputs, trace_digests = Counter(), {}, {}
    samples, lengths, proven_enable = {}, {}, {}

    def check(name, runner, cases):
        output = sha256()
        trace_digest = sha256()
        for case in cases:
            inspected = runner(raw, True, *case)
            plain = runner(raw, False, *case)
            inspected, trace = inspected
            plain, clean_trace = plain
            assert not clean_trace and trace
            lengths[name] = max(lengths.get(name, 0), len(trace))
            trace_digest.update(json.dumps(trace, separators=(",", ":")).encode())
            assert plain == inspected, (name, case, plain, inspected)
            counters[name] += 1
            sample = {"fixture": case, "result": plain}
            if name not in samples:
                samples[name] = sample
            if name == "pitch_and_origin" and plain["signed_correction"] == -503:
                samples.setdefault("crop_negative_correction", sample)
            if name == "enable":
                proven_enable[case[0]] = plain["enable"]
                if case[0] == 2:
                    samples.setdefault("crop_calibration_byte_2", sample)
            if name == "aspect" and plain["right"] and plain["edge"][2]:
                samples.setdefault("aspect_right", sample)
            output.update(json.dumps((case, plain), separators=(",", ":")).encode())
        outputs[name] = output.hexdigest()
        trace_digests[name] = trace_digest.hexdigest()

    check("crop_prefix", crop_prefix, product(dims, (0, 1)))
    check("enable", crop_enable, product((None, 0, 1, 2), range(10), (0, 1)))
    pitch_cases = []
    modes = tuple(proven_enable[byte] for byte in (None, 1, 2))
    for shape in dims:
        for mode, left, gap, group, option in product(modes, (0, 17), (-59, 0, 11), (4, 8, 16), (0, 1)):
            pitch_cases.append((shape, mode, left, shape[1] + gap, group, option))
    check("pitch_and_origin", pitch_and_origin, pitch_cases)
    signed_cases = sorted({(sign * (d * k + r), d)
                           for d, k, sign in product((1, 2, 3, 5, 7, 8, 16, 31, 160, 240, 4096, 32767),
                                                      (0, 1, 2, 7, 52, 639, 1920, 8191), (-1, 1))
                           for r in (0, 1, d - 1) if r < d})
    check("signed_divrem", signed_divrem, signed_cases)
    check("aspect_prefix", aspect_prefix, ((640, 480), (1440, 960)))
    check("aspect", aspect, product((639, 640, 641, 1281), (480, 720), (120, 240),
                                    (13, 26, 160, 161, 800), (5, 6), range(4)))
    check("stitch", stitch, product((1, 3, 6, 8), range(3), (2, 4), ((640, 480), (1440, 960)), (0, 1), (False, True)))
    directed = []
    for shape, enabled, option, delta0, delta1 in product(dims[:2], (0, 1), (0, 1), range(-2, 2), range(-2, 2)):
        _, height, _, span, _, _, horizontal_q12 = shape
        numerators = (4094 * span + delta0, horizontal_q12 * height + delta1)
        case = (shape, enabled, 0, height - 59, 4, option, numerators)
        inspected, trace = pitch_and_origin(raw, True, *case)
        plain, plain_trace = pitch_and_origin(raw, False, *case)
        checkpointed, checkpoint_trace = pitch_and_origin(raw, False, *case, checkpoint=True)
        assert trace and not plain_trace and not checkpoint_trace
        assert inspected == plain == checkpointed
        expected = (4094 - (delta0 < 0), horizontal_q12 - (delta1 < 0))
        expected_remainders = (delta0 % span, delta1 % height)
        assert checkpointed["pitches"][:2] == expected
        assert checkpointed["unscaled_remainders"] == expected_remainders
        directed.append({"case": case, "result": checkpointed})
    assert len(directed) == 128
    print(json.dumps({"image": IMAGE_SHA256, "index": index_digest, "unicorn": u.__version__,
                      "capstone": capstone.__version__, "budget": BOUND, "cases_per_profile": counters,
                      "matching_profiles": ["observed", "zero_hook"], "results_sha256": outputs,
                      "observed_pc_sha256": trace_digests, "maximum_observed_instructions": lengths, "samples": samples,
                      "directed_pitches": {"profiles": ["observed", "zero_hook", "zero_hook_producer_checkpoint"],
                                           "cases_per_profile": len(directed), "cases": directed},
                      "indexed_span_sha256": {hex(va): sha256(raw[va-BASE:va-BASE+size]).hexdigest()
                                              for va, size in sizes.items()}}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main(*sys.argv[1:])
```

## panorama_signed_divrem.py

```python
"""Verify the ILCE-6400 v2.00 signed divmod wrapper on ordinary inputs."""

from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import random
import sqlite3
from struct import pack, unpack
import sys

import capstone
import unicorn as u
from unicorn import arm_const as a

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635C6000
ENTRY, KEY, END = 0x635DA034, 0x635DA038, 0x635DA04E
CORE, BLOCK = 0x635D9DA6, 0x635D9DE8
PRODUCER, ALIGNER = 0x636CCE54, 0x63C7559C
GEOMETRY_START, GEOMETRY_END = 0x636CCECA, 0x636CCEE2
STACK, RECORD, STOP = 0x21000000, 0x21001000, 0x21002000
SP = STACK + 0x800
MASK, INT_MIN, INT_MAX = 0xFFFFFFFF, -(1 << 31), (1 << 31) - 1
PAGE = 0x1000
BUDGET = 256
REG = (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3,
       a.UC_ARM_REG_R4, a.UC_ARM_REG_R5, a.UC_ARM_REG_R6, a.UC_ARM_REG_R7,
       a.UC_ARM_REG_R8, a.UC_ARM_REG_R9, a.UC_ARM_REG_R10, a.UC_ARM_REG_R11,
       a.UC_ARM_REG_R12)
SAVED = tuple(0xB4600000 + i for i in range(8))


def signed_divmod(n, d):
    magnitude, remainder = divmod(abs(n), abs(d))
    quotient = -magnitude if (n < 0) != (d < 0) else magnitude
    return quotient, -remainder if n < 0 else remainder


def fixtures():
    magnitudes = set()
    for bit in range(32):
        power = 1 << bit
        for d in (1, 2, 3, 5, 7, power - 1, power, power + 1):
            if 1 <= d <= 1 << 31:
                multiple = (1 << 31) // d * d
                magnitudes.update((n, d) for n in
                                  (0, 1, power - 1, power, d - 1, d, d + 1,
                                   multiple - 1, multiple, multiple + 1, INT_MAX, 1 << 31)
                                  if 0 <= n <= 1 << 31)
        magnitudes.update((n, 3) for n in (3 * power - 1, 3 * power, 3 * power + 1)
                          if 0 <= n <= 1 << 31)
    pairs = {(sn * n, sd * d) for n, d in magnitudes for sn in (-1, 1) for sd in (-1, 1)
             if INT_MIN <= sn * n <= INT_MAX and INT_MIN <= sd * d <= INT_MAX}
    rng = random.Random(2659)
    for _ in range(4096):
        n = rng.randrange(INT_MIN, INT_MAX + 1)
        d = rng.randrange(INT_MIN, INT_MAX)
        pairs.add((n, d + (d >= 0)))
    pairs.remove((INT_MIN, -1))
    return sorted(pairs)


def instructions(raw, lo, hi):
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    code = tuple(decoder.disasm(raw[lo-BASE:hi-BASE], lo))
    assert code[0].address == lo and code[-1].address + code[-1].size == hi
    return code


def check_stock(raw, index):
    with sqlite3.connect(index.resolve().as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("SELECT va,size,region,origins FROM function WHERE va BETWEEN ? AND ?",
                          (ENTRY, END - 1)).fetchall() == [(KEY, 28, "code", "prologue")]
        previous = db.execute("SELECT va,size FROM function WHERE va < ? ORDER BY va DESC LIMIT 1",
                              (KEY,)).fetchone()
        assert previous == (0x635D9D88, 688) and sum(previous) == KEY
        assert db.execute("SELECT va,size FROM function WHERE va > ? ORDER BY va LIMIT 1",
                          (KEY,)).fetchone() == (0x635DA054, 74)
        assert not db.execute("SELECT 1 FROM call_edge WHERE callee_va = ?", (KEY,)).fetchall()
        counts = db.execute("SELECT count(*), count(DISTINCT caller_va) FROM call_edge "
                            "WHERE callee_va = ? AND kind = 'bl'", (ENTRY,)).fetchone()
        assert counts == (144, 111), counts
        for site, caller, target in ((0x635DA03C, KEY, CORE),
                                     (0x636CCEDC, PRODUCER, ALIGNER),
                                     (0x63C755A2, ALIGNER, ENTRY),
                                     (0x63C755B2, ALIGNER, ENTRY)):
            assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va = ?",
                              (site,)).fetchall() == [(caller, target, "bl")]
            insn, = instructions(raw, site, site + 4)
            assert insn.mnemonic == "bl" and int(insn.op_str[1:], 0) == target
    for bit in range(32):
        start = BLOCK + 16 * (31 - bit)
        ops = instructions(raw, start, start + 16)
        suffix = f", lsl #{bit}" if bit else ""
        assert [i.address - start for i in ops] == [0, 4, 6, 10, 12]
        assert [(i.mnemonic, i.op_str) for i in ops] == [
            ("cmp.w", "r3, r1" + suffix), ("nop", ""), ("adc.w", "r0, r0, r0"),
            ("it", "hs"), ("subhs.w", "r3, r3, r1" + suffix)]
    assert [(i.mnemonic, i.op_str) for i in instructions(raw, ENTRY, END)] == [
        ("cmp", "r1, #0"), ("beq", "#0x635da022"), ("push.w", "{r0, r1, lr}"),
        ("bl", "#0x635d9da6"), ("pop.w", "{r1, r2, lr}"), ("mul", "r3, r2, r0"),
        ("sub.w", "r1, r1, r3"), ("bx", "lr")]
    return counts


class Machine:
    def __init__(self, raw, observe):
        self.vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        windows = ((CORE, 0x635DA022), (ENTRY, END), (ALIGNER, 0x63C755BA),
                   (GEOMETRY_START, GEOMETRY_END))
        pages = {pc for lo, hi in windows for pc in range(lo & -PAGE, hi, PAGE)}
        for pc in sorted(pages):
            self.vm.mem_map(pc, PAGE, u.UC_PROT_READ | u.UC_PROT_EXEC)
            self.vm.mem_write(pc, raw[pc-BASE:pc-BASE+PAGE])
        self.vm.mem_map(STACK, 2 * PAGE, u.UC_PROT_READ | u.UC_PROT_WRITE)
        self.vm.mem_map(STOP, PAGE, u.UC_PROT_READ | u.UC_PROT_EXEC)
        self.observed = observe
        self.pcs = []
        self.visited = set()
        self.shift_entries = set()
        self.decisions = set()
        self.dispatch = []
        self.handoffs = []
        self.max_steps = {"scalar": 0, "geometry": 0}
        if observe:
            def on_code(vm, pc, width, _):
                assert any(lo <= pc and pc + width <= hi for lo, hi in windows), hex(pc)
                self.pcs.append(pc)
                if pc == 0x635D9DE0:
                    k = vm.reg_read(REG[1]).bit_length()
                    k = vm.reg_read(REG[3]).bit_length() - k
                    target = vm.reg_read(REG[2])
                    assert target == BLOCK + 16 * (31 - k) and 0 <= k <= 30
                    self.shift_entries.add(k)
                    self.dispatch.append(target)
                if BLOCK <= pc < BLOCK + 512 and (pc - BLOCK) % 16 == 0:
                    bit = 31 - (pc - BLOCK) // 16
                    n = vm.reg_read(REG[3])
                    aligned = vm.reg_read(REG[1]) << bit
                    assert 0 < aligned <= MASK and n < 2 * aligned
                    self.decisions.add((bit, n >= aligned))
                if pc in (ALIGNER, ENTRY, 0x63C755A6, 0x636CCEE0):
                    self.handoffs.append((pc, vm.reg_read(REG[0]), vm.reg_read(REG[1]),
                                          vm.reg_read(a.UC_ARM_REG_LR)))
            self.vm.hook_add(u.UC_HOOK_CODE, on_code)

    def run(self, start, stop, nzcv, regs):
        vm = self.vm
        self.pcs.clear()
        self.dispatch.clear()
        self.handoffs.clear()
        vm.reg_write(a.UC_ARM_REG_CPSR, (nzcv << 28) | 0x33)
        for reg, value in zip(REG, regs):
            vm.reg_write(reg, value & MASK)
        vm.reg_write(a.UC_ARM_REG_LR, STOP | 1)
        vm.reg_write(a.UC_ARM_REG_SP, SP)
        vm.mem_write(SP - 48, bytes([0xA5]) * 64)
        try:
            vm.emu_start(start | 1, stop, count=BUDGET)
        except u.UcError as error:
            pc = vm.reg_read(a.UC_ARM_REG_PC)
            raise RuntimeError(f"Execution from {start:#x} with {regs} failed at {pc:#x}: {error}") from error
        assert vm.reg_read(a.UC_ARM_REG_PC) == stop, (hex(start), regs, vm.reg_read(a.UC_ARM_REG_PC))
        assert vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert vm.reg_read(a.UC_ARM_REG_CPSR) & 0x20
        assert tuple(vm.reg_read(reg) for reg in REG[4:12]) == tuple(regs[4:12])
        floor = 12 if start == ENTRY else 28
        assert vm.mem_read(SP - 48, 48 - floor) == bytes([0xA5]) * (48 - floor)
        assert vm.mem_read(SP, 16) == bytes([0xA5]) * 16
        return vm.reg_read(REG[0]), vm.reg_read(REG[1])

    def scalar(self, n, d, nzcv):
        actual = self.run(ENTRY, STOP, nzcv, (n, d, 0x12345678, 0x87654321, *SAVED, 0xDEADC0DE))
        expected = signed_divmod(n, d)
        assert actual == tuple(word & MASK for word in expected), (n, d, nzcv, actual, expected)
        assert self.vm.reg_read(a.UC_ARM_REG_LR) == STOP | 1
        assert unpack("<3I", self.vm.mem_read(SP - 12, 12)) == (n & MASK, d & MASK, STOP | 1)
        if self.observed:
            assert self.pcs[:3] == [ENTRY, ENTRY + 2, KEY]
            assert self.pcs[-4:] == [0x635DA040, 0x635DA044, 0x635DA048, 0x635DA04C]
            assert sum(pc in (0x635D9FF0, 0x635D9FFA, 0x635DA00A, 0x635DA020)
                       for pc in self.pcs) == 1
            if self.dispatch:
                assert len(self.dispatch) == 1 and self.pcs[self.pcs.index(0x635D9DE0) + 1] == self.dispatch[0]
            self.visited.update(self.pcs)
            self.max_steps["scalar"] = max(self.max_steps["scalar"], len(self.pcs))
        return actual

    def geometry(self, width, maximum):
        self.vm.mem_write(RECORD, pack("<I", width))
        self.vm.mem_write(RECORD + 0x100, bytes([0xA5]) * 0x40)
        self.run(GEOMETRY_START, GEOMETRY_END, 0,
                 (0, 0, 0, maximum, RECORD + 0x100, RECORD, *SAVED[2:], 0))
        n = min(maximum, width * 5 // 8 - 50)
        q, r = signed_divmod(n, 8)
        aligned = n - r
        record = bytearray([0xA5] * 0x40)
        record[0x2C:0x30] = pack("<I", aligned)
        assert self.vm.mem_read(RECORD + 0x100, 0x40) == record
        assert self.vm.mem_read(RECORD, 4) == pack("<I", width)
        if self.observed:
            assert self.handoffs == [
                (ALIGNER, n, 8, 0x636CCEE1), (ENTRY, n, 8, 0x63C755A7),
                (0x63C755A6, q, r, 0x63C755A7), (0x636CCEE0, aligned, r, 0x63C755A7),
            ], self.handoffs
            assert 0x635DA04C in self.pcs and 0x63C755A8 in self.pcs
            self.max_steps["geometry"] = max(self.max_steps["geometry"], len(self.pcs))
        return width, maximum, n, q, r, aligned


def main(image_path, index_path):
    if not __debug__:
        raise RuntimeError("Enable assertions")
    raw = Path(image_path).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    assert (u.__version__, capstone.__version__) == ("2.1.4", "5.0.7")
    index = Path(index_path)
    logical = verify_index(index)
    call_counts = check_stock(raw, index)
    observed = Machine(raw, True)
    clean = Machine(raw, False)
    digest = sha256()
    signs = Counter()
    pairs = fixtures()
    for i, (n, d) in enumerate(pairs):
        assert d and INT_MIN <= signed_divmod(n, d)[0] <= INT_MAX
        nzcv = i % 16
        traced = observed.scalar(n, d, nzcv)
        plain = clean.scalar(n, d, nzcv)
        assert traced == plain
        signs[("negative" if n < 0 else "positive" if n else "zero")
              + "/" + ("negative" if d < 0 else "positive")] += 1
        digest.update(pack("<iiIII", n, d, nzcv, *plain))
    geometries = []
    for width in (641, 1280, 1921, 3840):
        for maximum in (0x460, 0x8C0):
            traced = observed.geometry(width, maximum)
            assert traced == clean.geometry(width, maximum)
            geometries.append(traced)
    assert observed.shift_entries == set(range(31))
    assert observed.decisions == ({(bit, outcome) for bit in range(30) for outcome in (False, True)}
                                  | {(30, False)})
    decode = (
        instructions(raw, CORE, 0x635D9DE2) + instructions(raw, BLOCK + 16, 0x635DA022)
        + instructions(raw, ENTRY, END)
    )
    reachable = {i.address for i in decode} - {BLOCK + 16 + 12}
    assert observed.visited == reachable, (sorted(map(hex, reachable - observed.visited)),
                                           sorted(map(hex, observed.visited - reachable)))
    spans = ((ENTRY, END), (KEY, KEY + 28), (CORE, 0x635DA022))
    print(json.dumps({
        "image_sha256": IMAGE_SHA256, "logical_index_sha256": logical,
        "unicorn": u.__version__, "capstone": capstone.__version__,
        "incoming_bl_sites_and_callers": call_counts,
        "span_sha256": {f"{lo:#x}-{hi:#x}": sha256(raw[lo-BASE:hi-BASE]).hexdigest()
                        for lo, hi in spans},
        "budget": BUDGET, "observed_max_steps": observed.max_steps,
        "profiles": ["observed", "zero_hook"], "scalar_returns_per_profile": len(pairs),
        "scalar_sign_counts": signs, "scalar_result_sha256": digest.hexdigest(),
        "native_return_sites": ["0x635da04c"],
        "scalar_observed_pcs": len(observed.visited),
        "scalar_static_exclusions": ["bit 31 block", "bit 30 conditional subtraction",
                                     "alignment", "zero-divisor path"],
        "dispatch_start_shifts": sorted(observed.shift_entries),
        "compare_outcomes": {k: sorted(flag for j, flag in observed.decisions if j == k)
                             for k in range(31)},
        "geometry_returns_per_profile": len(geometries),
        "geometry_columns": ["width", "clamp", "n", "q", "r", "aligned"],
        "geometry": geometries,
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main(*sys.argv[1:])
```

## panorama_crop_stitch.py

```python
"""E2428 stock parallel-stitch replay with an independent zero-hook profile."""
from struct import pack, pack_into, unpack


import unicorn as u
from unicorn import arm_const as a

BASE = 0x635C6000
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


def run_case(raw, observe, mode, row, obj, shape, bias, staged_prefix):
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

    if observe:
        vm.hook_add(u.UC_HOOK_CODE, check_code)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    vm.emu_start(START | 1, STOP, count=500)
    assert vm.reg_read(a.UC_ARM_REG_PC) == STOP
    check_code(vm, STOP, 2, None)
    if observe:
        assert [pc for pc, _ in handoffs] == [OWNER, 0x63D2B7C2, ENTRY, 0x63D2AF3A, QUERY, STOP]
        assert writes == native_writes, (writes, native_writes)
        assert stack_writes == expected_packing, (stack_writes, expected_packing)
    assert vm.mem_read(PREPARED, 24) == template
    assert vm.mem_read(SEQ, 2) == pack("<H", 3)
    assert vm.mem_read(query_sp + 4, 0x58) == query
    result = {"pc": STOP, "args": [vm.reg_read(reg) for reg in REGS],
              "lr": vm.reg_read(a.UC_ARM_REG_LR),
              "descriptor": template.hex(), "query": query.hex(),
              "normalized": bytes(vm.mem_read(packed_sp, 0x5C)).hex()}
    return result, tuple(pcs)
```

## panorama_crop_ownership.py

```python
"""Audit exact panorama and signed arithmetic function credit at four Git pins."""
from hashlib import sha256
import json
from pathlib import Path
import re
import sqlite3
import subprocess
import sys

from index_identity import verify_index

PINS = ("9086346a2ee6d27b90c68a0e7d6ffcd6b73f435b",
        "3f861ca7dd9e269a45c7a616f0c1197beb9af318",
        "72a561c6aebcd8c05982268c3474b8a68eee6d70",
        "7af4ee352c52cd13820822ec7f0dd460a9c34fd8")
ROOT = "docs/avcam-map/"
SHARD = ROOT + "shards/S9R_residue.json"
GRADE = ("UNMAPPED", "LOCATED", "DECOMPILED", "SPEC_READY")
ROWS = {
    0x636C36DC: (476, 0x636C36DC, "DECOMPILED", "E7020"),
    0x636A5D4C: (1638, 0x636A5D4C, "DECOMPILED", "E7043 via E2417"),
    0x638BCB38: (2376, 0x638BCB38, "DECOMPILED", "E2270 and E2416"),
    0x63D2B860: (154, 0x63D2B860, "DECOMPILED", "E2428"),
    0x635DA038: (28, 0x635DA034, "UNMAPPED", "No explicit fixed-key or native-entry booking"),
    0x636CCE54: (246, 0x636CCE54, "SPEC_READY", "E7027 and linked-v5 upgrade"),
    0x63C755F4: (26, 0x63C755F4, "SPEC_READY", "E7017"),
    0x63C7559C: (56, 0x63C7559C, "SPEC_READY", "E7020"),
    0x63C6D1FC: (44, 0x63C6D1FC, "SPEC_READY", "E7034 and linked-v11 upgrade"),
    0x63C6D254: (16, 0x63C6D254, "SPEC_READY", "E7034 and linked-v6 upgrade"),
    0x63C6D466: (40, 0x63C6D466, "DECOMPILED", "E7034"),
    0x63D2B978: (42, 0x63D2B978, "SPEC_READY", "E7001"),
}


def git(repo, *args):
    return subprocess.check_output(("git", "-C", repo, *args), text=True)


def maybe_address(value):
    if isinstance(value, int):
        return value & ~1
    if isinstance(value, str) and re.fullmatch(r"0x[0-9a-f]{8}", value, re.I):
        return int(value, 16) & ~1
    return None


def aliases(row):
    fields = ("va", "entry_va", "native_entry", "true_entry", "index_va", "aligned_va", "function_va", "fn_va")
    witnesses = row.get("entry_witness") or {}
    values = [row.get(field) for field in fields] + [witnesses.get("split_pre_prologue_body")]
    for role in (row.get("raw_pointers") or {}).values():
        values.extend(role.values())
    return {entry for v in values if (entry := maybe_address(v)) is not None}


def exact_note(note, addresses):
    tokens = {f"{entry:x}" for entry in addresses} | set(map(str, addresses))
    return any(re.search(rf"(?<![a-z0-9])(?:0x)?{value}(?![a-z0-9])", note, re.I) for value in tokens)


def read_credit(repo, pin, files, sets):
    ledger = {va: [] for va in ROWS}
    ledger_hashes = {}
    for path in files:
        blob = git(repo, "show", f"{pin}:{path}")
        ledger_hashes[path] = sha256(blob.encode()).hexdigest()
        for line, text in enumerate(blob.splitlines(), 1):
            row = json.loads(text)
            if not isinstance(row, dict):
                continue
            row_aliases = aliases(row)
            for key, candidates in sets.items():
                if row_aliases.isdisjoint(candidates):
                    continue
                state = row.get("state", row.get("decode_mode"))
                if path.endswith("s4-band-upgrades-1.jsonl"):
                    state = "SPEC_READY"
                if isinstance(state, str) and state.startswith("DECOMPILED"):
                    state = "DECOMPILED"
                ledger[key].append({"path": path, "line": line, "state": state,
                                    "key": row.get("va"), "index_size": row.get("index_size"),
                                    "aliases": sorted(map(hex, row_aliases)),
                                    "body_sha256": row.get("body_sha256"),
                                    "witness": row.get("entry_witness")})
    shard = json.loads(git(repo, "show", f"{pin}:{SHARD}"))
    notes = shard["notes"]
    credits = {}
    for va, (size, native, expected, basis) in ROWS.items():
        pointer_forms = {form for entry in sets[va] for form in (entry, entry | 1)}
        matches = [note for note in notes if exact_note(note, pointer_forms)]
        owners = [row for row in ledger[va] if maybe_address(row["key"]) == va and row["state"] in GRADE]
        for owner in owners:
            assert owner["index_size"] == size, owner
        if va in (0x638BCB38, 0x63D2B860):
            evidence = "E2416" if va == 0x638BCB38 else "E2428"
            assert any(n.startswith(evidence + ":") and "DECOMPILED" in n for n in matches), (evidence, matches)
            assert not owners
            grade = "DECOMPILED"
        else:
            grade = max((row["state"] for row in owners), default="UNMAPPED", key=GRADE.index)
        if va == 0x635DA038:
            assert not matches and not ledger[va], (pin, matches, ledger[va])
        assert grade == expected, (pin, hex(va), grade, expected)
        credits[hex(va)] = {"native": hex(native), "size": size, "grade": grade, "basis": basis,
                            "ledger_hits": ledger[va], "exact_s9r_notes": matches}
    return credits, ledger_hashes


def main(repo, index):
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    verify_index(index)
    namespace = {va: {n for x in (va, native) for n in (x, x | 1)}
                 for va, (_, native, _, _) in ROWS.items()}
    normalized = {va: {x & ~1 for x in keys} for va, keys in namespace.items()}
    path_filter = re.compile(r"(?:functions|upgrades|located)(?:-\d+)?\.jsonl$")
    identity = {}
    with sqlite3.connect(Path(index).resolve().as_uri() + "?mode=ro&immutable=1", uri=True) as db:
        for va, (size, native, _, _) in ROWS.items():
            assert db.execute("SELECT size,region FROM function WHERE va=?", (va,)).fetchall() == [(size, "code")]
            sources = db.execute("SELECT site_va,caller_va FROM call_edge WHERE callee_va=? AND kind='bl' ORDER BY site_va",
                                 (native,)).fetchall()
            identity[hex(va)] = {"incoming_bl_count": len(sources),
                                 "photographic_witnesses": [[hex(a), hex(b)] for a, b in sources
                                                            if b in ROWS or b in (0x636C5E8C, 0x638BD9D0, 0x638BBB08)]}
        assert not db.execute("SELECT 1 FROM function WHERE va=0x635da034").fetchall()
        pair = {(site, caller) for site, caller in db.execute(
            "SELECT site_va,caller_va FROM call_edge WHERE callee_va=0x635da034 AND kind='bl'")}
        assert {(0x63C755A2, 0x63C7559C), (0x63C755B2, 0x63C7559C)} <= pair

    ledger_hashes, grades = {}, {}
    for pin in PINS:
        assert git(repo, "rev-parse", pin).strip() == pin
        files = [path for path in git(repo, "ls-tree", "-r", "--name-only", pin, ROOT).splitlines()
                 if path_filter.search(path)]
        grades[pin], ledger_hashes[pin] = read_credit(repo, pin, files, normalized)
        # E2155 restores handwritten aggregate credit that need not have exact
        # active-note membership. Its pinned roster is part of this exclusion.
        evidence_files = git(repo, "ls-tree", "-r", "--name-only", pin, "docs/evidence").splitlines()
        path, = [name for name in evidence_files if "/2155-" in name]
        source = git(repo, "show", f"{pin}:{path}")
        roster = json.loads(source.split("### roster.json", 1)[1].split("```json\n", 1)[1].split("```", 1)[0])
        assert not any(maybe_address(entry["va"]) in normalized[0x635DA038] for entry in roster)
    assert all(ledger_hashes[pin] == ledger_hashes[PINS[0]] for pin in PINS)
    restored_path = ROOT + "linked-v9-decompiled-functions-1.jsonl"
    restored_origin = "76aa9853f08b00867669012d65ee1dfcf7694018"
    assert sha256(git(repo, "show", f"{restored_origin}:{restored_path}").encode()).hexdigest() == ledger_hashes[PINS[0]][restored_path]
    history_start = "364e48adf1f915f63c54885d5befad25aba613b8"
    signed = namespace[0x635DA038]
    forms = "|".join(f"{n:x}|{n:d}" for n in sorted(signed))
    pattern = rf"(^|[^[:alnum:]])(0x)?({forms})([^[:alnum:]]|$)"
    history_hits = {
        pin: git(repo, "log", "--first-parent", "--diff-merges=first-parent", "--format=%H",
                 "-i", "-G", pattern, f"{history_start}..{pin}", "--", SHARD).splitlines()
        for pin in PINS
    }
    assert not any(history_hits.values()), history_hits
    print(json.dumps({"pins": grades, "identity": identity,
                       "identical_function_ledgers": len(ledger_hashes[PINS[0]]),
                      "e2417_ledger_origin": restored_origin,
                      "signed_first_parent_note_hits": history_hits,
                      "bounded_proposal": {"key": "0x635da038", "native": "0x635da034",
                                           "from": "UNMAPPED", "to": "DECOMPILED"}}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main(*sys.argv[1:])
```
