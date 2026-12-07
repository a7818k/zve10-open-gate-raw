# E2667 — Photographic matrix row selection through three original call sites

The stock selector at `0x63ad5518` fills an 18-byte temporary matrix at `r0` with nine signed halfwords in row-major order. Register `r1` is the unsigned selector `m`. Register `r2` points to a root record, with flags at `F = *r2`. Stock GOT slot `0x645a6d1c` resolves calibration base `T = 0x6442d768`.

## Row selection and override order

| Condition | Initial source |
| --- | --- |
| `F[0xb8] = 0`, selectors 0–14 | Standard row at `T + 0x200 + 18*m` |
| `F[0xb8] = 0`, selectors 15–23 | Extended row at `T + 0x1100 + 18*(m-15)` |
| `F[0xb8] = 0`, selector 24 | First matrix (A) at `T + 0x332` |
| `F[0xb8] = 0`, selector 25 | First matrix (A) at `T + 0x368` |
| `F[0xb8] = 0`, selector 26 | Stock identity at `0x63e696d4`, with 1024 on the diagonal and zero elsewhere |
| `F[0xb8] != 0`, any admitted selector | Extended row `min(F[0xb8],9)-1`, using the native unsigned clamp |

After selecting the initial source, the routine replaces it only if all four tests pass, in this order.

1. `F[3]` is nonzero.
2. Bit 1 of the feature byte at `0x6433c171` is set.
3. The unsigned word at `F+0xe4` is nonzero.
4. `F[0x5a]` equals 2.

A word value of 1 selects `T+0x3d4`. Every other nonzero value selects `T+0x3e6`. The override takes priority over both the normal and alternate rows. The original copy helper at `0x63d8ff3a` uses zero-extending `LDRH` loads and copies all nine raw halfwords in order. A coefficient such as −56 passes through the copy register as 65480 and keeps its 16-bit representation in the destination.

The extended corpus changes one override input at a time through both primary call sites. With the feature byte at 0x82, a gate byte of 2 and a scene byte of 2, word 1 selects the first override, while 0x100, 0x101 and 0x80000000 select the second. Clearing feature bit 1, setting the word to zero or changing the scene byte to 3 restores the selected alternate row. Alternate bytes 127, 128 and 255 all select the ninth extended row. The original 500 fixture results reproduced exactly.

## Selector 5 blend and side byte

For selector 5 and strength `s = F[0x29]` in 1–7, the original helper at `0x63d8fbb0` forms weight `w = 32*s` and overwrites the temporary matrix. For each lane let `S` be the coefficient just copied, including any override, and let `B` be the coefficient in standard row four at `T+0x248`. The signed result is `floor(((256-w)*B + w*S + 128)/256)`. The blend uses sign-extending `LDRSH` loads and a 32-bit multiply-add with a single bias of 128. For two signed halfwords the biased numerator lies in [−8388480, 8388480]. The arithmetic right shift rounds exact half ties toward positive infinity.

In the first palette at the `0x63ad2fec` call site, selector 5 and strength 1 blend zero-based lane 1 from `B = -53` and `S = -56`. The result is `-53` at weight 32. Reversing the weights would give `-56`. At strength 4, the same lane has an exact midpoint of `-54.5` and returns `-54`. Rounding away from zero would give `-55`. The replay checks the original signed loads, halfword stores and temporary matrix at return in both examples.

The copy remains intact with an internal weight of 256 for selector-5 strength 0 or 8–255. The caller fixtures exercise 0, 8 and 255 on that arm. Other selectors retain the copy and set the internal weight to zero. With `F[3]` nonzero, the store at `0x63ad5618` publishes `min(w,255)` at byte `+0x86` of the record pointed to by `*(r2+0x1c)`. In that arm `r0` returns the stored byte. With `F[3]` zero, the byte stays intact and `r0` returns the destination address. The instruction trace verifies SP and r4–r11 across each selector call.

## Three original call sites

| Native caller and fixed index key | Selector BL and its return | Returns per extraction and profile |
| --- | --- | ---: |
| `0x63ad2e3c`, fixed key `0x63ad2e3e` | `0x63ad2fec` to `0x63ad2ff0` | 251 |
| `0x63aeb448`, fixed key `0x63aeb44e`, primary | `0x63aeb486` to `0x63aeb48a` | 267 |
| `0x63aeb448`, fixed key `0x63aeb44e`, class-based | `0x63aeb542` to `0x63aeb546` | 1,686 |

The first replay starts at the dispatcher argument moves at `0x63d8fed8`, takes the BL at `0x63d8fedc`, and ends at the original caller continuation `0x63d8fee0`. The caller reads the selector at byte zero of `*(context+0x0c)` and passes `SP+0x58`. The direct paths publish the matrix at output `+0x50` and copy it to a separate record at `+0xae`. In the four mode-24 and mode-25 fixtures this caller bypasses the selector. The staged history makes its separate interpolation choose matrix B, while the other caller picks A for the same modes under the ordinary straight selection. [E2665](2665-avcam-photographic-color-matrix-selection-and-dual-publication.md) verifies the wider interpolation and separate optional conversion. Here the optional conversion and identity replacement are inactive, and the window ends before the subsequent LUT-reference call.

The other replay starts at native entry `0x63aeb448` and runs through its return to the supplied caller address. Its primary mode is the byte at `+0x14` of `*(root+4)`. It obtains the subsequent modes from the stock class lookup and TBB map using the staged codebook. The 13-slot fixture gives selectors `0,1,2,3,3,26,7,8,9,10,0,11,26` in order. Both call sites use the same local `SP+4` buffer. The original publication loops multiply the selected signed lanes by a gain, divide by 256 with signed rounding, clamp to a signed halfword and store low then high byte. The primary destination starts at `+0xb0e` and the class destinations at `+0x6a4` of their respective records. The gain fixtures cover unity, an interior value and the upper clamp. The instruction trace and the hook-free checkpoint runs check each temporary matrix at selector return, before the caller applies gain and publishes it.

## Replay coverage and bounds

Per extract, 522 full caller fixtures yield 2,204 selector returns and 2,463 published matrices per profile. Fresh machines run with instruction and memory observation, without hooks from caller entry through return, and without hooks with snapshots at the stock return PCs. The observed runs check 19,836 zero-extended halfword copy operands, 19,836 ordered copy stores, 2,052 signed blend operands, 1,026 blend stores and 1,064 side-byte stores. The uninterrupted hook-free runs confirm the final caller state for all 522 fixtures. The per-return matrix and side-byte checks come from the trace and the hook-free checkpoints. The two stock extractions yield identical receipts. All 102 selector instruction starts and 25 of 26 explicit conditional outcomes execute. The only untested outcome is the taken unsigned guard at `0x63ad5528` for `m > 26`. Static disassembly puts its target at the common POP before any root-record read. The longest observed caller run uses 17,204 instructions under a 32,000-instruction bound per execution window.

The verifier uses the [E2450](2450-avcam-makernote-parent-field-windows.md) index identity check and authenticates each stock image before using its code, GOT pointers and identity matrix. It maps allowlisted stock pages and private records, stages two signed calibration palettes and compares each selected matrix with an independent oracle. The profiles use valid, disjoint records and six or thirteen class slots. Hook-free checkpoint runs flush Unicorn's translation cache before resuming at recurrent stop PCs. The continuous controls run uninterrupted. Live calibration, flags, codebook and history production, the meaning of the settings in the camera UI and physical output remain outside this offline evidence.

## Fixed-row accounting at the publication pin

At `a971506a` and `ffed5d4a`, the corrected E2450 index gives one 328-byte S9R code/prologue row at `0x63ad5518`. The selector's executable extent is `[0x63ad5518,0x63ad5620)`. Its POP starts at `0x63ad561c` and four literal words follow at `0x63ad5620..0x63ad562f`. The independently callable leaf at `0x63ad5630` shares the fixed index interval. Its BLs at `0x63ad56ae` and `0x63ad56e6` come from the next owner at `0x63ad5660`. The observed selector extent supplies no coverage for that leaf.

The index and the stock Thumb text scan agree on the three incoming selector BLs. The non-text scan finds zero aligned copies of the selector's bare or Thumb-tagged entry. The stock pointer at `0x64560ff4` names the second caller's native entry as `0x63aeb449`. The pin's 187 ledgers and exact alias audit give zero prior selector bookings. [E6012](6012-avcam-9r-s4-band-unmapped-sweep-and-upgrades.md) and [E6021](6021-avcam-9r-s4-band-v12-subobject-lanes-and-unmapped-closure.md) book the two enclosing fixed rows as DECOMPILED. E2665 references the selector as a callee and grants zero credit. A historical S1C page note treated a selector literal as an instruction after the POP and then read a word inside the following function. [E4000](4000-avcam-mmio-scanner-in-extent-deref-hardening.md) corrected that false MMIO attribution.

One fixed row advances from UNMAPPED to SPEC_READY for selectors 0 through 26, with valid disjoint records and populated calibration. The two matrix callers and the neighboring leaf receive zero additional credit.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in matrix_row_selector; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `matrix_row_selector.py` | `cc48a5d75d7bf4cae7ab962cee924fe4d018d1948ccbdf18e291a57d79a7e522` |

## matrix_row_selector.py

```python
#!/usr/bin/env python3
"""E2667 offline matrix-row replay. Inputs are stock av-cam.bin and the corrected index."""
from argparse import ArgumentParser
from dataclasses import asdict, dataclass
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack, unpack_from

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635C6000
IMAGE_SIZE = 16674456
SELECTOR, SELECTOR_END = 0x63AD5518, 0x63AD5620
TABLE, IDENTITY = 0x6442D768, 0x63E696D4
FEATURE, A_FEATURE, B_FEATURE, B_CODES = 0x6433C170, 0x643B6360, 0x643349B8, 0x6442EC68
GOT = {
    0x645A6D1C: TABLE, 0x645A4C00: FEATURE, 0x645A4D08: A_FEATURE,
    0x645A3CB4: B_FEATURE, 0x645A7EBC: B_CODES, 0x64560FF4: 0x63AEB449,
}

PAGE = 0x1000
STACK = 0x31000000
SP = STACK + PAGE
ROOT, FLAGS, HISTORY, STATUS = (0x30000000 + i * PAGE for i in range(4))
A_CONTEXT, A_OUTPUT, A_CELL, A_SHADOW, B_POINTERS = (ROOT + i * PAGE for i in range(4, 9))
B_OUTPUTS = tuple(ROOT + i * PAGE for i in range(9, 23))
PRIVATE = (ROOT, FLAGS, HISTORY, STATUS, A_CONTEXT, A_OUTPUT, A_CELL, A_SHADOW,
           B_POINTERS, *B_OUTPUTS)
A_START, A_STOP = 0x63D8FED8, 0x63D8FEE0
B_START, B_STOP = 0x63AEB448, 0x30020000
A_RETURN, B_FIRST, B_SECOND_BL, B_SECOND = 0x63AD2FF0, 0x63AEB48A, 0x63AEB542, 0x63AEB546
START = {"A": A_START, "B": B_START}
END = {"A": A_STOP, "B": B_STOP}
CODE_TOPS = (
    A_START, 0x63AD2E3C, 0x63AD3426, SELECTOR, B_START,
    0x635D9B28, 0x635D9DA0, 0x635DA034, 0x638A5D3C, 0x63AEA624,
    0x63AD4254, 0x63D1161C, 0x63D8D77A, 0x63D8DCCE, 0x63D8E18C,
    0x63D8FBB0, 0x63D8FF3A, 0x63D90114, 0x63D91508,
)
DATA_TOPS = (TABLE, TABLE + 0x1100, B_CODES, FEATURE, A_FEATURE, B_FEATURE, IDENTITY, *GOT)
COPY_READS = (0x63D8FF3A, 0x63D8FF42, 0x63D8FF46, 0x63D8FF4C, 0x63D8FF50,
              0x63D8FF54, 0x63D8FF5C, 0x63D8FF64, 0x63D8FF68)
COPY_STORES = (0x63D8FF40, 0x63D8FF44, 0x63D8FF48, 0x63D8FF4E, 0x63D8FF52,
               0x63D8FF56, 0x63D8FF62, 0x63D8FF66, 0x63D8FF6A)
BLEND_LOADS = (0x63D8FBD6, 0x63D8FBDA)
BLEND_STORE, STATUS_STORE = 0x63D8FBEE, 0x63AD5618
R = tuple(getattr(a, f"UC_ARM_REG_R{i}") for i in range(13))
FILL = b"\xA5" * PAGE
LIMIT = 32000
IDENTITY_VALUES = (1024, 0, 0, 0, 1024, 0, 0, 0, 1024)

# The native loop begins at slot zero and runs one output per configured slot.
CLASS_BYTE_OFFSETS = (0x70, 0x71, 0x76, 0x77, 0x78, 0x7B, 0x72,
                      0x73, 0x74, 0x75, 0x79, 0x7A, 0x7C)
CLASS_SELECTORS = (0, 1, 2, 3, 3, 26, 7, 8, 9, 10, 0, 11, 26)


@dataclass(frozen=True)
class Case:
    context: str
    mode: int
    palette: int
    alternate: int = 0
    active: int = 0
    feature: int = 0
    variant: int = 0
    scene: int = 2
    strength: int = 0
    secondary: bool = False
    gain_code: int | None = None


def image_bytes(image, va, size):
    offset = va - BASE
    assert 0 <= offset <= len(image) - size, (hex(va), size)
    return image[offset:offset+size]


def calibration(palette):
    """Two intentionally distinct, signed, approximately unity-gain color tables."""
    layout = (
        [(f"standard/{i:02}", 0x200 + 18*i) for i in range(15)]
        + [(f"extended/{i:02}", 0x1100 + 18*i) for i in range(9)]
        + [(f"mix-{mode}/{name}", start + 18*i)
           for mode, start in ((24, 0x332), (25, 0x368))
           for i, name in enumerate(("A", "B", "C"))]
        + [("override/one", 0x3D4), ("override/other", 0x3E6)]
    )
    rows = {}
    occupied = set()
    for i, (name, offset) in enumerate(layout):
        n = i + 37 * palette
        x, y = 41 + 3*n, 17 + 5*n
        v, w = 29 + 7*n, 14 + 2*n
        s, t = 13 + 4*n, 51 + n
        values = (1024+x+y, -x, -y, -v, 1024+v+w, -w, -s, -t, 1024+s+t)
        address = TABLE + offset
        span = set(range(address, address+18))
        assert not occupied & span
        assert all(sum(values[j:j+3]) == 1024 for j in (0, 3, 6))
        assert all(-32768 <= value <= 32767 for value in values)
        occupied.update(span)
        rows[name] = (address, values)
    assert len({row for _, row in rows.values()}) == len(rows)
    rows["stock/identity"] = (IDENTITY, IDENTITY_VALUES)
    return rows


def selection(case, mode, rows):
    if case.alternate:
        name = f"extended/{min(case.alternate, 9)-1:02}"
    elif mode < 15:
        name = f"standard/{mode:02}"
    elif mode < 24:
        name = f"extended/{mode-15:02}"
    elif mode in (24, 25):
        name = f"mix-{mode}/A"
    else:
        assert mode == 26
        name = "stock/identity"
    if case.active and case.feature & 2 and case.variant and case.scene == 2:
        name = "override/one" if case.variant == 1 else "override/other"

    address, raw = rows[name]
    weight = 0
    result = raw
    if mode == 5:
        weight = case.strength * 32 if 1 <= case.strength <= 7 else 256
        if weight < 256:
            template = rows["standard/04"][1]
            result = tuple(((256-weight)*x + weight*y + 128) // 256
                           for x, y in zip(template, raw))
    return {"mode": mode, "row": name, "source": address, "copied": raw,
            "matrix": result, "blend_weight": weight,
            "status": min(weight, 255) if case.active else None}


def caller_scale(matrix, gain):
    return tuple(max(-32768, min(32767, ((abs(value)*gain+128)//256) *
                                 (-1 if value < 0 else 1)))
                 for value in matrix)


def fixture(image, case, rows):
    """Install only allowlisted stock pages and valid disjoint callers' records."""
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    code_pages = {va & -PAGE for va in CODE_TOPS}
    data_pages = {va & -PAGE for va in DATA_TOPS}
    for page in sorted(code_pages | data_pages):
        perms = u.UC_PROT_READ | (u.UC_PROT_EXEC if page in code_pages else 0)
        vm.mem_map(page, PAGE, perms)
        vm.mem_write(page, image_bytes(image, page, PAGE))
    for page in (*PRIVATE, STACK):
        vm.mem_map(page, PAGE, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_write(page, FILL)

    def put(address, fmt, *values):
        vm.mem_write(address, pack("<" + fmt, *values))

    for name, (address, values) in rows.items():
        if name != "stock/identity":
            put(address, "9h", *values)
    put(FEATURE + 1, "B", case.feature)
    put(A_FEATURE + 0x3F, "B", 0)
    put(TABLE + 0x480, "B", 0)
    put(TABLE + 0x1E2, "B", 73)
    put(TABLE + 0x1E8, "H", 511)
    put(ROOT, "2I", FLAGS, HISTORY)
    put(ROOT + 0x1C, "I", STATUS)
    put(FLAGS + 3, "B", case.active)
    put(FLAGS + 0x19, "B", 0)
    put(FLAGS + 0x29, "B", case.strength)
    put(FLAGS + 0xB8, "B", case.alternate)
    put(FLAGS + 0xE4, "I", case.variant)
    put(FLAGS + 0x5A, "B", case.scene)

    saved = [0x11220000 + i*0x010101 for i in range(len(R))]
    if case.context == "A":
        saved[4:6] = [A_CONTEXT, ROOT]
        put(A_CONTEXT, "I", A_CELL)
        put(A_CONTEXT + 0x0C, "I", A_OUTPUT)
        put(A_CELL, "I", A_SHADOW)
        put(A_OUTPUT, "B", case.mode)
        put(A_OUTPUT + 0x0A, "B", 1)
        put(HISTORY + 3, "B", 0)
        # For caller modes 24/25 the native interpolation resolves to row B.
        put(HISTORY + 0x5A, "5H", 256, 0, 0, 256, 256)
    else:
        saved[:2] = [B_POINTERS, ROOT]
        put(B_POINTERS, "14I", *B_OUTPUTS)
        put(HISTORY + 0x14, "B", case.mode)
        put(HISTORY + 3, "B", 1 if case.gain_code is not None else 0)
        put(B_FEATURE + 0x13, "B", 8 if case.gain_code is not None else 0)
        put(FLAGS + 0x16A, "H", case.gain_code or 0)
        # Native caller recognizes 13 as a complete profile. The bytes are an
        # invertible slot-to-class list and select through the original TBB.
        put(B_CODES + 3, "B", 13 if case.secondary else 6)
        for class_no, offset in enumerate(CLASS_BYTE_OFFSETS):
            put(B_CODES + offset, "B", class_no)

    vm.reg_write(a.UC_ARM_REG_CPSR, 0x33)
    vm.reg_write(a.UC_ARM_REG_SP, SP)
    vm.reg_write(a.UC_ARM_REG_LR, B_STOP | 1)
    for reg, value in zip(R, saved):
        vm.reg_write(reg, value)
    return vm, saved, code_pages, data_pages


def read_matrix(vm, address):
    return unpack("<9h", vm.mem_read(address, 18))


def oracle(case, rows):
    if case.context == "A":
        dst = SP - 160 + 0x58
        if case.mode in (24, 25):
            matrix = rows[f"mix-{case.mode}/B"][1]
            return [], matrix, [(A_OUTPUT + 0x50, matrix), (A_SHADOW + 0xAE, matrix)], 256
        call = selection(case, case.mode, rows) | {"return": A_RETURN, "destination": dst}
        return [call], call["matrix"], [(A_OUTPUT+0x50, call["matrix"]),
                                        (A_SHADOW+0xAE, call["matrix"])], 256

    gain = (256 if case.gain_code is None else
            min(511, max(256, 0xFFF00 // (4095-case.gain_code))))
    modes = (case.mode, *CLASS_SELECTORS[:13 if case.secondary else 6])
    calls = [
        selection(case, mode, rows) | {
            "return": B_FIRST if i == 0 else B_SECOND, "destination": SP - 64 + 4,
        }
        for i, mode in enumerate(modes)
    ]
    outputs = [(B_OUTPUTS[i]+(0xB0E if i == 0 else 0x6A4), caller_scale(call["matrix"], gain))
               for i, call in enumerate(calls)]
    return calls, calls[0]["matrix"], outputs, gain


def run(image, case, rows, profile):
    vm, saved, code_pages, data_pages = fixture(image, case, rows)
    calls, primary, outputs, gain = oracle(case, rows)
    before = {page: bytes(vm.mem_read(page, PAGE)) for page in PRIVATE}
    stock = {page: sha256(vm.mem_read(page, PAGE)).digest() for page in code_pages | data_pages}
    expected = {page: bytearray(content) for page, content in before.items()}

    def expect(address, fmt, *values):
        page = address & -PAGE
        offset = address-page
        value = pack("<" + fmt, *values)
        expected[page][offset:offset+len(value)] = value

    for address, matrix in outputs:
        expect(address, "9h", *matrix)
    if case.context == "A":
        expect(A_OUTPUT + 0x6D, "B", 73)
        expect(A_OUTPUT + 0x6E, "H", 511)
    for call in calls:
        if call["status"] is not None:
            expect(STATUS + 0x86, "B", call["status"])

    visited = set()
    edges = set()
    checked = []
    calls_seen = []
    instructions = 0
    current = None
    prior_local = None

    def snapshot(call):
        matrix = read_matrix(vm, call["destination"])
        assert matrix == call["matrix"], (case, call, matrix)
        observed_status = vm.mem_read(STATUS+0x86, 1)[0]
        expected_status = 0xA5 if call["status"] is None else call["status"]
        assert observed_status == expected_status, (case, call, observed_status)
        observed_r0 = vm.reg_read(R[0])
        expected_r0 = call["destination"] if call["status"] is None else call["status"]
        assert observed_r0 == expected_r0, (case, call, observed_r0)
        checked.append(matrix)

    def trace(_, pc, width, __):
        nonlocal instructions, current, prior_local
        instructions += 1
        if SELECTOR <= pc < SELECTOR_END:
            visited.add(pc)
            if prior_local is not None:
                edges.add((prior_local, pc))
            prior_local = pc
        else:
            prior_local = None
        if pc == SELECTOR:
            call = calls[len(calls_seen)]
            args = tuple(vm.reg_read(register) for register in R[:3])
            assert args == (call["destination"], call["mode"], ROOT), (case, call, args)
            assert vm.reg_read(a.UC_ARM_REG_LR) == call["return"] | 1
            entry_saved = tuple(vm.reg_read(register) for register in R[4:12])
            current = {"call": call, "copy_reads": [], "copy_stores": [],
                       "blend_reads": [], "blend_stores": [], "status_stores": [],
                       "entry_sp": vm.reg_read(a.UC_ARM_REG_SP), "entry_saved": entry_saved}
            calls_seen.append(current)
        if current is not None and pc in (0x63D8FF40, 0x63D8FF44):
            lane = 0 if pc == 0x63D8FF40 else 1
            assert vm.reg_read(R[3 + lane]) == current["call"]["copied"][lane] & 0xFFFF
        if current is not None and pc in (0x63D8FBDA, 0x63D8FBDE, 0x63D8FBEA):
            call = current["call"]
            lane = len(current["blend_stores"])
            selected = call["copied"][lane]
            base = rows["standard/04"][1][lane]
            if pc == 0x63D8FBDA:
                assert vm.reg_read(R[9]) == selected & 0xFFFFFFFF
            elif pc == 0x63D8FBDE:
                assert vm.reg_read(R[10]) == base & 0xFFFFFFFF
            else:
                weight = call["blend_weight"]
                biased = selected * weight + base * (256 - weight) + 128
                assert vm.reg_read(R[9]) == biased & 0xFFFFFFFF
        if current is not None and pc == current["call"]["return"]:
            snapshot(current["call"])
            assert vm.reg_read(a.UC_ARM_REG_SP) == current["entry_sp"]
            assert tuple(vm.reg_read(register) for register in R[4:12]) == current["entry_saved"]
            current = None
        if pc == A_RETURN and case.context == "A":
            assert read_matrix(vm, SP - 160 + 0x58) == primary
        if pc == 0x63AEB48A and case.context == "B":
            assert vm.reg_read(R[7]) == gain, (case, vm.reg_read(R[7]), gain)

    def read(_, kind, address, width, value, __):
        if current is None:
            return
        pc = vm.reg_read(a.UC_ARM_REG_PC)
        if pc in COPY_READS or pc in BLEND_LOADS:
            lane = unpack("<h", vm.mem_read(address, width))[0]
            key = "copy_reads" if pc in COPY_READS else "blend_reads"
            current[key].append((pc, address, width, lane))

    def store(_, kind, address, width, value, __):
        if current is None:
            return
        pc = vm.reg_read(a.UC_ARM_REG_PC)
        if pc in COPY_STORES:
            current["copy_stores"].append((pc, address, width, value & 0xFFFF))
        elif pc == BLEND_STORE:
            current["blend_stores"].append((pc, address, width, value & 0xFFFF))
        elif pc == STATUS_STORE:
            current["status_stores"].append((pc, address, width, value & 0xFF))

    def advance(start, end):
        if profile == "checkpoints":
            # The same caller addresses recur with alternating stop PCs.
            vm.ctl_flush_tb()
        try:
            vm.emu_start(start | 1, end, count=LIMIT)
        except u.UcError as error:
            pc = vm.reg_read(a.UC_ARM_REG_PC)
            lr = vm.reg_read(a.UC_ARM_REG_LR)
            args = tuple(hex(vm.reg_read(register)) for register in R[:4])
            raise RuntimeError(f"{case} {profile} pc={pc:#x} lr={lr:#x} args={args}: {error}") from error
        assert vm.reg_read(a.UC_ARM_REG_PC) == end, (case, profile, hex(start), hex(end))

    if profile == "observed":
        vm.hook_add(u.UC_HOOK_CODE, trace)
        vm.hook_add(u.UC_HOOK_MEM_READ, read)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, store)
    if profile == "checkpoints":
        if case.context == "A":
            advance(A_START, A_RETURN)
            assert read_matrix(vm, SP - 160 + 0x58) == primary
            if calls:
                snapshot(calls[0])
            advance(A_RETURN, A_STOP)
        else:
            advance(B_START, B_FIRST)
            snapshot(calls[0])
            pc = B_FIRST
            for call in calls[1:]:
                advance(pc, B_SECOND_BL)
                advance(B_SECOND_BL, B_SECOND)
                snapshot(call)
                pc = B_SECOND
            advance(pc, B_STOP)
    else:
        advance(START[case.context], END[case.context])

    if profile == "observed":
        assert len(calls_seen) == len(calls) and current is None, (case, calls_seen)
        for audit in calls_seen:
            call = audit["call"]
            dst, src = call["destination"], call["source"]
            assert audit["copy_reads"] == [(pc, src+2*i, 2, x)
                                            for i, (pc, x) in enumerate(zip(COPY_READS, call["copied"]))]
            assert audit["copy_stores"] == [(pc, dst+2*i, 2, x & 0xFFFF)
                                             for i, (pc, x) in enumerate(zip(COPY_STORES, call["copied"]))]
            if 0 < call["blend_weight"] < 256:
                tpl_addr, template = rows["standard/04"]
                assert audit["blend_reads"] == [
                    operand for i, (raw, template_value) in enumerate(zip(call["copied"], template))
                    for operand in ((BLEND_LOADS[0], dst+2*i, 2, raw),
                                    (BLEND_LOADS[1], tpl_addr+2*i, 2, template_value))]
                assert audit["blend_stores"] == [(BLEND_STORE, dst+2*i, 2, x & 0xFFFF)
                                                   for i, x in enumerate(call["matrix"])]
            else:
                assert not audit["blend_reads"] and not audit["blend_stores"]
            want = [] if call["status"] is None else [(STATUS_STORE, STATUS+0x86, 1, call["status"])]
            assert audit["status_stores"] == want

    assert vm.reg_read(a.UC_ARM_REG_SP) == SP
    assert [vm.reg_read(register) for register in R[4:12]] == saved[4:12]
    assert all(sha256(vm.mem_read(page, PAGE)).digest() == digest for page, digest in stock.items())
    actual = {page: bytes(vm.mem_read(page, PAGE)) for page in PRIVATE}
    for page in PRIVATE:
        assert actual[page] == expected[page], (
            case, profile, hex(page),
            [(hex(i), x, y) for i, (x, y) in enumerate(zip(actual[page], expected[page])) if x != y][:30],
        )
    final = {
        "pc": vm.reg_read(a.UC_ARM_REG_PC), "sp": vm.reg_read(a.UC_ARM_REG_SP),
        "lr": vm.reg_read(a.UC_ARM_REG_LR), "cpsr": vm.reg_read(a.UC_ARM_REG_CPSR),
        "regs": [vm.reg_read(register) for register in R],
        "stack_sha256": sha256(vm.mem_read(STACK, PAGE)).hexdigest(),
        "private_sha256": sha256(b"".join(actual.values())).hexdigest(),
        "published": [(address, read_matrix(vm, address)) for address, _ in outputs],
        "status": vm.mem_read(STATUS+0x86, 1)[0],
    }
    return final, checked, visited, edges, instructions, calls_seen


def cases():
    for palette in (0, 1):
        for context in ("A", "B"):
            for mode in range(27):
                yield Case(context, mode, palette)
            for raw in range(1, 11):
                for mode in (0, 5, 23, 26):
                    yield Case(context, mode, palette, alternate=raw, strength=3)
            for active, feature, variant, scene in (
                (0, 2, 1, 2), (1, 1, 1, 2), (1, 2, 0, 2), (1, 2, 1, 1),
                (1, 2, 1, 2), (1, 2, 2, 2), (1, 6, 2, 2),
            ):
                for mode in (0, 5, 15, 26):
                    yield Case(context, mode, palette, alternate=8, active=active,
                               feature=feature, variant=variant, scene=scene, strength=4)
            for mode in (0, 4, 5):
                for strength in range(9):
                    yield Case(context, mode, palette, active=1, strength=strength)
        for mode, alternate, feature, variant, gain in (
            (14, 0, 0, 0, None), (15, 0, 0, 0, 0x0100), (24, 0, 0, 0, 0x0800),
            (25, 0, 2, 1, None), (26, 0, 2, 2, 0x0200), (5, 2, 0, 0, None),
        ):
            yield Case("B", mode, palette, alternate=alternate, active=1, feature=feature,
                       variant=variant, strength=6, secondary=True, gain_code=gain)


    # Change one field at a time around the override equality tests.
    # Values with a zero low byte distinguish the full word load.
    for context in ("A", "B"):
        for alternate in (127, 128, 255):
            yield Case(context, 5, 0, alternate=alternate, active=2, strength=255)
        for active, feature, variant, scene in (
                (0, 0x82, 0x100, 2), (2, 0x82, 0x100, 2),
                (2, 0x80, 0x100, 2), (2, 0x82, 0, 2),
                (2, 0x82, 1, 2), (2, 0x82, 0x101, 2),
                (2, 0x82, 0x100, 3), (255, 0x82, 0x80000000, 2)):
            yield Case(context, 5, 1, alternate=8, active=active, feature=feature,
                       variant=variant, scene=scene, strength=4)


def native_xrefs(image, disassembler):
    """Independently scan the measured Thumb text for BLs and data for its Thumb pointer."""
    text_end = 0x63DD6000
    direct = []
    for offset in range(0, text_end-BASE-2, 2):
        first, second = unpack_from("<HH", image, offset)
        if first & 0xF800 != 0xF000 or second & 0xD000 != 0xD000:
            continue
        sign = (first >> 10) & 1
        i1 = 1 ^ (((second >> 13) & 1) ^ sign)
        i2 = 1 ^ (((second >> 11) & 1) ^ sign)
        delta = ((sign << 24) | (i1 << 23) | (i2 << 22)
                 | ((first & 0x3FF) << 12) | ((second & 0x7FF) << 1))
        if sign:
            delta -= 1 << 25
        pc = BASE + offset
        if pc + 4 + delta == SELECTOR:
            insn, = disassembler.disasm(image[offset:offset+4], pc)
            assert insn.mnemonic == "bl" and int(insn.op_str[1:], 16) == SELECTOR
            direct.append(pc)
    assert direct == [0x63AD2FEC, 0x63AEB486, 0x63AEB542]
    pointer_sites = []
    for tagged in (SELECTOR, SELECTOR | 1):
        token = pack("<I", tagged)
        offset = image.find(token, text_end-BASE)
        while offset != -1:
            if offset % 4 == 0:
                pointer_sites.append((BASE+offset, tagged))
            offset = image.find(token, offset+1)
    assert not pointer_sites, pointer_sites
    return {"direct_thumb_bl": direct, "aligned_data_words_matching_entry": pointer_sites}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("index", type=Path)
    args = parser.parse_args()
    if not __debug__:
        parser.error("assertions must be enabled for the identity and replay checks")
    image = args.image.read_bytes()
    assert len(image) == IMAGE_SIZE and sha256(image).hexdigest() == IMAGE_SHA256
    assert unpack("<9h", image_bytes(image, IDENTITY, 18)) == IDENTITY_VALUES
    for slot, pointer in GOT.items():
        assert unpack_from("<I", image, slot-BASE)[0] == pointer
    index_sha = verify_index(args.index)
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    xrefs = native_xrefs(image, cs)
    decoded = list(cs.disasm(image_bytes(image, SELECTOR, SELECTOR_END-SELECTOR), SELECTOR))
    assert decoded[-1].address + decoded[-1].size == SELECTOR_END

    all_visited, all_edges = set(), set()
    results = []
    for case in dict.fromkeys(cases()):
        rows = calibration(case.palette)
        observed, matrices, visited, edges, count, trace = run(image, case, rows, "observed")
        control, _, _, _, _, _ = run(image, case, rows, "continuous")
        checkpoints, control_matrices, _, _, _, _ = run(image, case, rows, "checkpoints")
        assert observed == control == checkpoints and matrices == control_matrices, case
        all_visited.update(visited)
        all_edges.update(edges)
        results.append({"case": asdict(case), "final": observed, "selector_calls": trace,
                        "hook_free_checkpoint_matrices": control_matrices, "instructions": count})

    assert all_visited == {insn.address for insn in decoded}
    transfers = {}
    for insn in decoded:
        if ((insn.mnemonic.startswith("b") and insn.mnemonic not in {"b", "bl", "blx", "bx"})
                or insn.mnemonic in {"cbz", "cbnz"}):
            target = int(insn.op_str.split("#")[-1], 16)
            fallthrough = insn.address + insn.size
            transfers[hex(insn.address)] = {
                "taken": (insn.address, target) in all_edges,
                "fallthrough": (insn.address, fallthrough) in all_edges,
            }
    assert set(pc for pc, edges in transfers.items() if not all(edges.values())) == {"0x63ad5528"}
    print(json.dumps({
        "image_sha256": IMAGE_SHA256, "index_logical_sha256": index_sha,
        "image_base": BASE, "unicorn_version": u.__version__,
        "selector_instruction_starts": sorted(all_visited), "conditional_transfers": transfers,
        "native_cross_references": xrefs,
        "case_count": len(results), "selector_returns_per_profile":
            sum(len(item["selector_calls"]) for item in results),
        "max_observed_instructions": max(item["instructions"] for item in results),
        "limit": LIMIT, "results": results,
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
```
