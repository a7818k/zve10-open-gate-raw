# E2457 — Two YC capture-frame median kernels

Two fixed S9R rows already graded DECOMPILED implement the same numerical image operation at separate executable addresses. Their 352-byte native bodies are byte-identical. The original callers and indexed extents distinguish the entries.

| Fixed key | True Thumb entry | Indexed bytes | Verified stock BL | Other indexed BLs | Grade |
| --- | --- | ---: | --- | ---: | --- |
| `0x63d407bc` | `0x63d407b4` | 344 | `0x63944166` | 9 | DECOMPILED → SPEC_READY |
| `0x63d40b58` | `0x63d40b50` | 348 | `0x63946140` | 1 | DECOMPILED → SPEC_READY |

The first BL is in original owner `0x63943f60`. It passes `SP+0x9c` as the descriptor. In the same path the earlier BL at `0x63944140` invokes the frame setup routine whose stock text identifies `job_YC_DarkCorr_Set_DetectFrame_CPU`. The second BL is in owner `0x63945df4`, which references the stock YC capture raw size, detection frame and average color-lane formats. It passes `SP+0xb5c`. Both windows execute the original descriptor-pointer instructions and BL, and stop at the return instruction boundary in the original caller. The test prepares the descriptors before the measured call windows. The frame setup, earlier caller branches and live origin of grid samples remain open.

## Numerical contract

The writable in-place grid and separate writable scratch tile use unsigned little-endian halfwords. The descriptor holds the scratch and grid pointers at +0 and +4, grid row pitch in halfwords at +8, a reserved halfword at +0xa, and the rectangle's x, y, width and height at +0xc through +0x12. The local scope requires positive width and height, an allocated two-sample halo on each edge, and dimensions and pitch that keep all u16 and address arithmetic within the declared records.

The original first copies the padded `(width + 4) × (height + 4)` rectangle to tightly packed scratch in row-major order. It reads nine halfwords at horizontal and vertical offsets −2, 0 and +2 from each output position. Its fixed compare-and-swap passes place the median at scratch-stack lane four. It writes that median to the original grid in row-major order while reading the unchanged scratch snapshot. Thus an earlier output cannot affect a later neighborhood. Edge handling uses the supplied halo. The fixture never reaches a caller state with a missing halo, an aliased scratch tile or a malformed descriptor.

## Native returns

Each stock extraction produces 24 ordinary grid returns per key across three pitched rectangles, including a one-cell rectangle, and flat, increasing, decreasing and mixed positive samples. These include both direct and original-caller starts. Another 1,024 caller-backed returns per key cross all 512 binary neighborhoods with low/high levels 1/1,023 and 1/32,769. The latter set crosses the signed halfword boundary to verify unsigned comparison at the nine input positions. The independent oracle sorts the nine original halfwords and selects the fifth. Comparison network correctness on binary neighborhoods complements the mixed-grid fixtures.

Each key covers all 132 native instructions and both edges of all six conditional branches. The replay verifies ordered widths and values for 28,128 non-stack stores per key, plus final scratch and grid bytes, return register, preserved registers, SP and unchanged descriptor. Another 24 hook-free returns per key repeat the ordinary corpus and verify final memory and preserved state. The original routines call no helper. Each replay uses a 60,000-instruction cap. The longest observed run takes 13,838 instructions.

The first development attempt treated the last wide POP as a two-byte instruction and failed the static body check. The next stopped when the second caller's higher frame offset placed its descriptor on an unallocated stack page. The final replay maps both required private stack pages and checks the full wide POP.

## Accounting and reproduction

Both keys are DECOMPILED in the pinned `2ed05404` and `65ef8e79` ledgers. The shared body hash identifies one distinct numerical method. The different fixed keys, extents and stock caller sites establish two disjoint placements of that method. Applying only these two promotions to either pin adds **0.0004127683 dashboard percentage points** at a fixed 58,144-function denominator. The dashboard calculation gives 96.0041792330% at `2ed05404` and 96.0952204411% at `65ef8e79`.

The input is packaged ILCE-6400 v2.00 ORIL at `0x635c6000`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected index's logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`. Its historic file SHA-256 was `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The stable check normalizes only the `meta.image_path` value.

Run from the checkout root with assertions enabled, Capstone 5.0.7 and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to separately extracted stock images and `INDEX` to the corrected index, or rebuild it below. Save the Python verifier below as `$PACKET/replay2457.py` and save the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) next to it.

```sh
PACKET=$(mktemp -d)
# Save replay2457.py and the E2450 index_identity.py in "$PACKET".
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/replay2457.py" "$IMAGE_A" "$INDEX" > "$PACKET/2457-a.json"
python -B "$PACKET/replay2457.py" "$IMAGE_B" "$INDEX" > "$PACKET/2457-b.json"
cmp "$PACKET/2457-a.json" "$PACKET/2457-b.json"
shasum -a 256 "$PACKET/2457-a.json"
```

The two replay receipts have SHA-256 `e2b85883b13f98f91f87718b1a91052935012208305868f4b2376b0e2f0b317b`. The native executable body has SHA-256 `b1f969e9bc7a81e775ddb569bdf3ff12980b1191ca85d2c54f5aae0ddf44eacc`.

## replay2457.py

```python
"""Replay the two original YC grid median kernels."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import random
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as arm

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ROWS = ((0x63d407bc, 0x63d407b4, 344, 0x63943f60, 0x63944164, 0x63944166, 0x9c, 10),
        (0x63d40b58, 0x63d40b50, 348, 0x63945df4, 0x6394613a, 0x63946140, 0xb5c, 2))
BODY = 352
SP, SOURCE, SCRATCH, STOP = 0x21000800, 0x21002000, 0x21004000, 0x21006000
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def verify(image_file, index_file):
    if not __debug__:
        raise RuntimeError("Enable assertions")
    assert u.__version__ == "2.1.4" and capstone.__version__ == "5.0.7"
    raw = Path(image_file).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    logical = verify_index(index_file)
    def stock(address, n):
        assert BASE <= address and address+n <= BASE+len(raw)
        return raw[address-BASE:address-BASE+n]

    body_a, body_b = [stock(entry, BODY) for _, entry, *_ in ROWS]
    assert body_a == body_b
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
    output = {"index_logical_sha256": logical, "image_sha256": IMAGE_SHA256,
              "native_body_sha256": sha256(body_a).hexdigest(), "entries": {}}
    with sqlite3.connect(Path(index_file).resolve().as_uri() + "?mode=ro", uri=True) as db:
        tags = {key: set() for key in (0x63943c00, 0x63945df4)}
        for key, text in db.execute("select function_va,text from string_ref join string on va=string_va "
                                    "where function_va in (0x63943c00,0x63945df4)"):
            tags[key].add(text)
        assert "YC: Not supported!!:job_YC_DarkCorr_Set_DetectFrame_CPU L%d" in tags[0x63943c00]
        assert "YC: us_cap_raw_size_v=%x" in tags[0x63945df4]
        assert "YC: lga_ave_r_L[%x]=%x" in tags[0x63945df4]
        assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=0x63944140").fetchall() == [
            (0x63943f60, 0x63943c00, "bl")]
        for index_key, entry, indexed_size, owner, start, bl, desc_off, edges in ROWS:
            assert db.execute("select size,region,origins from function where va=?", (index_key,)).fetchall() == [
                (indexed_size, "code", "prologue")]
            calls = db.execute("select site_va,caller_va from call_edge where callee_va=? order by site_va", (entry,)).fetchall()
            assert len(calls) == edges and (bl, owner) in calls and {c for _,c in calls} == {owner}
            assert list(decoder.disasm(stock(bl, 4), bl))[0].op_str == f"#{entry:#x}"

            insns = list(decoder.disasm(stock(entry, BODY), entry))
            static = {ins.address for ins in insns}
            assert len(static) == 132 and insns[-1].mnemonic.startswith("pop") and "pc" in insns[-1].op_str
            assert not any(i.mnemonic in ("bl", "blx") for i in insns)
            alternate = {ins.address: {ins.address + ins.size, int(ins.op_str[1:], 16)}
                         for ins in insns if ins.mnemonic.split(".")[0] in {"blo", "bls", "bne", "blt", "bge"}}
            assert len(alternate) == 6
            edges = set()
            pcs = set()
            instructions = []
            writes = 0
            result_digest = sha256()
            callee_saved = {i: 0x13572400 + i for i in range(4, 12)}

            def run(source, descriptor, oracle, prepared, use_caller, observe):
                caller = (start, bl+4) if use_caller else (entry, STOP)
                desc = SP+desc_off
                vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
                pages = {a & ~4095 for a in (entry, entry+BODY-1, start, bl+3)}
                for page in pages:
                    vm.mem_map(page, 4096)
                    vm.mem_write(page, stock(page, 4096))
                    vm.mem_protect(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
                for page in (SP & ~4095, (SP & ~4095)+4096, SOURCE, SCRATCH):
                    vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
                vm.mem_write(desc, descriptor)
                vm.mem_write(SOURCE, source)
                vm.mem_write(SCRATCH, bytes([0xcd])*4096)
                for i, val in callee_saved.items():
                    vm.reg_write(REG[i], val)
                vm.reg_write(REG[0], desc if not use_caller else 0)
                vm.reg_write(arm.UC_ARM_REG_SP, SP)
                vm.reg_write(arm.UC_ARM_REG_LR, STOP | 1)
                vm.reg_write(arm.UC_ARM_REG_CPSR, 0x33)
                count = 0
                previous = None
                changes = []
                spans = ((entry, entry+BODY), (start, bl+4)) if use_caller else ((entry, entry+BODY),)
                def code(machine, pc, width, _):
                    nonlocal count, previous
                    if previous in alternate:
                        assert pc in alternate[previous]
                        edges.add((previous, pc))
                    previous = pc
                    count += 1
                    assert any(lo <= pc and pc+width <= hi for lo,hi in spans), hex(pc)
                    if pc in static:
                        pcs.add(pc)
                    if pc == entry:
                        assert machine.reg_read(REG[0]) == desc
                def access(machine, event, address, width, value, _):
                    assert width == 2 and address % 2 == 0
                    changes.append((address, value))
                if observe:
                    vm.hook_add(u.UC_HOOK_CODE, code)
                    vm.hook_add(u.UC_HOOK_MEM_WRITE, access, begin=SOURCE, end=SCRATCH+4095)
                vm.emu_start(caller[0] | 1, caller[1], count=60000)
                assert vm.reg_read(arm.UC_ARM_REG_PC) == caller[1]
                assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
                assert vm.reg_read(REG[0]) == desc
                assert all(vm.reg_read(REG[i]) == val for i, val in callee_saved.items())
                assert vm.mem_read(desc, len(descriptor)) == descriptor
                expected_scratch = struct.pack(f"<{len(prepared)}H", *prepared)
                assert vm.mem_read(SCRATCH,4096) == expected_scratch + bytes([0xcd])*(4096-len(expected_scratch))
                assert vm.mem_read(SOURCE,4096) == oracle + bytes(4096-len(oracle))
                return count, changes

            def check(values, x, y, w, h, from_caller, control):
                nonlocal writes
                stride = len(values[0])
                before = [v for row in values for v in row]
                padded = [values[j][i] for j in range(y-2,y+h+2) for i in range(x-2,x+w+2)]
                after = before.copy()
                expected = [(SCRATCH+2*k,v) for k,v in enumerate(padded)]
                for j,i in product(range(y,y+h),range(x,x+w)):
                    value = sorted(values[j+dy][i+dx] for dy,dx in product((-2,0,2),repeat=2))[4]
                    k = stride*j+i
                    after[k] = value
                    expected.append((SOURCE+2*k,value))
                data = struct.pack(f"<{len(before)}H", *before)
                oracle = struct.pack(f"<{len(after)}H", *after)
                request = struct.pack("<II6H", SCRATCH,SOURCE,stride,0,x,y,w,h)
                count, observed = run(data, request, oracle, padded, from_caller, True)
                assert observed == expected, (hex(entry), stride, w, h)
                if control:
                    run(data, request, oracle, padded, from_caller, False)
                writes += len(observed)
                instructions.append(count)
                result_digest.update(oracle)

            fixtures = 0
            for style, (stride, full_h, x, y, w, h), from_caller in product(
                    range(4), ((8, 8, 2, 2, 1, 1), (12, 12, 3, 5, 6, 4), (14, 11, 6, 4, 3, 3)), (False, True)):
                rng = random.Random(217 + style)
                values = [[1 + (0 if style == 0 else j*stride+i if style == 1 else
                                  1022-(j*stride+i) if style == 2 else rng.randrange(1023))
                           for i in range(stride)] for j in range(full_h)]
                check(values, x, y, w, h, from_caller, True)
                fixtures += 1
            binary = 0
            for high, bits in product((1023, 0x8001), range(512)):
                values = [[17]*8 for _ in range(8)]
                for lane, (j, i) in enumerate(product((0,2,4),repeat=2)):
                    values[j][i] = high if bits & (1 << lane) else 1
                check(values, 2, 2, 1, 1, True, False)
                binary += 1
            assert pcs == static and len(edges) == 12
            output["entries"][hex(index_key)] = {"entry":hex(entry),"image_grid_returns":fixtures,
                "binary_neighborhood_returns":binary, "conditional_branch_edges":len(edges),
                "hook_free_control_returns":fixtures,"body_pcs":len(pcs),"static_pcs":len(static),
                "maximum_instructions":max(instructions),"ordered_nonstack_stores":writes,
                "missing_pcs":[hex(pc) for pc in sorted(static-pcs)],"caller_bl_sites":[hex(a) for a,_ in calls],
                "output_sha256":result_digest.hexdigest(),"indexed_sha256":sha256(stock(index_key,indexed_size)).hexdigest()}
    return output


if __name__ == "__main__":
    print(json.dumps(verify(*sys.argv[1:]), indent=2, sort_keys=True))
```
