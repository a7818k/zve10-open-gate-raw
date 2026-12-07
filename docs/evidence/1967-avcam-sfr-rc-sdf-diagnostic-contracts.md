# E1967 - SFRa error helper, RC request-bit overlap logs, SDF message log and SFR not-ready check

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, no USB, no network. Input is the extracted ORIL image `nflasha3/av-cam.bin` at base 0x635c6000, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Four tags of shard `S2D_codecs_raw_aif` were LOCATED on main by E0787, E0788 and [E1914](1914-avcam-2c-2d-tags-and-mmio-audit.md). The SFRa and SFR_ERR_NOTREADY notes cited E1914 as "E1842", the id its file had before commit c4dd2bbf renamed it; this record updates that suffix in both notes. This record replays their code in Unicorn with bounded cases and grades each tag the way [E0776](0776-avcam-display-sample-and-raw-geometry.md) does: SPEC_READY when the complete observed surface of the tag's code is replayed, DECOMPILED when the paths are decompiled and only partly replayed.

Tools: Unicorn 2.1.4, capstone (through `tools.research.bl_disasm`), the Phase 0 SQLite index (function extents, `string_ref`, `call_edge`) as a lead only, and a whole-image scratch scanner. Every address below was re-decoded from the start of its function. Reproduce any listing with `python -m tools.research.bl_disasm dis <addr> <bytes> --file av-cam.bin --base 0x635c6000`.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| SFRa | Error helper 0x63a85488: zero-error return and nonzero tail call into the stub logger 0x63c154f4, through the stub's return | 5 | SPEC_READY |
| RCH | 0x638e4b84 (25 instructions, 0x638e4b84..0x638e4bb8): H overlap test, diagnostic arguments, OR and byte stores | 9 (shared with RCV) | SPEC_READY |
| RCV | The V half of 0x638e4b84, and the SDF message log 0x636cb64c with its RCV/EXEC selection, its message-name lookup 0x636cb38c (all 65,536 halfword ids) and the stub return | 9 shared + 21 | SPEC_READY |
| SFR_ERR_NOTREADY | Not-ready paths of 0x63a88758 and 0x63a84b64 through return 8; ready paths replayed up to the unread callees 0x63a7d8b4, 0x63a8865c and 0x63a8470c | 8 | DECOMPILED |

Total: 43 bounded cases (5 + 9 + 21 + 8). The receipt runs original code pages only, maps constructed private state for objects, a 4 KiB stack and a return sentinel, asserts that every fetch stays in the listed code windows and every read and write stays in the listed regions, and caps each run at 400 instructions (80 per lookup call).

## Reference census

Whole-image scan of the av-cam image, run over every byte offset (absolute words) and every halfword offset (code forms): (1) 32-bit data words equal to any of the six format strings below or to an entry address with the Thumb bit; (2) PIC pairs, i.e. an `add rd, pc` preceded within 32 bytes by `ldr rd, [pc, #imm]` or `ldr.w rd, [pc, #imm]` for the same rd, resolved to their target; (3) MOVW/MOVT pairs on the same register; (4) BL and B.W encodings targeting the entries. Results:

| Item | References found |
| --- | --- |
| "FW: [RC LOG][RCH]ProcessOverExecute: current_bit[0x%x] request_bit[0x%x]" 0x63f11673 | PIC pair 0x638e4b92/0x638e4b96 only |
| "FW: [RC LOG][RCV]ProcessOverExecute: ..." 0x63f116bc | PIC pair 0x638e4ba2/0x638e4ba6 only |
| "[SDF][RCV]  MSG ID: %s REQ ID: %d" 0x63ecb455 | PIC pair 0x636cb664/0x636cb666 only |
| "[SDF][EXEC] MSG ID: %s REQ ID: %d" 0x63ecb477 | PIC pair 0x636cb670/0x636cb672 only |
| "[SFRa] ERROR!! (err=0x%08x, file=%s, line=%d)" 0x63f616dd | PIC pair 0x63a85492/0x63a85496 only |
| "[SFRA][SFR_ERR_NOTREADY] updateSaResult: context.saInfo.handle == 0x%04x" 0x63f6152a | PIC pairs 0x63a84b74/0x63a84b76 and 0x63a88776/0x63a88778 |
| entry 0x63a85488 | 40 BL sites (Phase 0 `call_edge` also counts 40 sites in 15 functions) |
| entry 0x638e4b84 | BL 0x63d359dc in 0x63d35998 |
| entry 0x636cb64c | BL 0x636cb81c in Phase 0 function 0x636cb6e4 |
| entry 0x63a88758 | BL 0x63a8894a in 0x63a887d2 |
| entry 0x63a84b64 | BL 0x63a84d8a in Phase 0 function 0x63a84d14 |

A second pass checked the five entries again: a PIC scan for each Thumb entry pointer (every 4-aligned literal word W and every `add rd, pc` at B with B + 4 + W equal to the entry plus 1, confirmed by a 16-bit or 32-bit `ldr rd, [pc, #imm]` of the same rd within 4,100 bytes before B) and a scan of BL, BLX, B.W and B<cond>.W encodings at every halfword of the code region 0x635c6000..0x63dd6000. It found no PIC pair and only the BL sites in the table. None of the entries has a data-word pointer, a PIC ldr+add pc pair, a MOVW/MOVT pair or a B.W or B<cond>.W branch by these scans. Calls through computed registers are outside the method. Two entries differ from earlier notes. The SDF log function starts at 0x636cb64c (`ldr r3, [pc, #0x30]` before the push at 0x636cb64e that Phase 0 lists). The second updateSaResult copy starts at 0x63a84b64 (`ldrh.w r1, [r0, #0x200]` before the push at 0x63a84b68). E0788 called 0x63a84b68 uncalled, but BL 0x63a84d8a reaches 0x63a84b64.

## SFRa

0x63a85488(err, file, line): `push {r4, lr}`, moves r2 to r3, r1 to r4 and r0 to r1, then `cbz r0` at 0x63a85490 returns through `pop {r4, pc}` at 0x63a854a0 with r0 = 0. For a nonzero err, r0 = 0x63f616dd (literal 0x004dc243 at 0x63a854a4, `add r0, pc` at 0x63a85496), r2 = file, r4 and lr are restored by `pop.w {r4, lr}` at 0x63a85498, and `b.w 0x63c154f4` at 0x63a8549c tail-calls the stub with (format, err, file, line). The stub 0x63c154f4..0x63c154fa is `push {r0-r3}; movs r0, #0; add sp, #0x10; bx lr`, so the helper returns 0 in every case and the message is dropped in this build. The replay runs the helper and the original stub through return to the caller's LR. It checks r0 = 0, SP restored, callee-saved r4 preserved and the exact stub arguments for err 0 (two cases) and err 1, 0x80000001 and 0xffffffff (three cases). It needs no synthesized return. The file pointer 0x63f6046e ("ScalarInfraAsyncMain.cpp") and lines 0x66/0xf5 in the cases are values passed at the call sites 0x63a81d52 and 0x63a8207c, re-decoded here (file pointer from `ldr.w`/`add sb, pc` at 0x63a81d14/0x63a81d1a and from `ldr`/`add r1, pc` at 0x63a82074/0x63a82078; lines from `movs r2` at 0x63a81d50 and 0x63a82076). They are used here as plain inputs.

## RCH and RCV in ProcessOverExecute 0x638e4b84

0x638e4b84(h, v, state): `ldrb r1, [r2]`, `tst r0, r1` at 0x638e4b8e; when (h & state[0]) != 0 it calls the logger 0x6393ff0c with (RCH format, state[0], h) (BL 0x638e4b98). Then `ldrb r1, [r4, #1]`, `tst r5, r1` at 0x638e4b9e; when (v & state[1]) != 0 it calls the logger with (RCV format, state[1], v) (BL 0x638e4ba8). Finally it reloads both bytes and stores state[0] = state[0] | h and state[1] = state[1] | v at 0x638e4bb2 and 0x638e4bb6 (STRB, so only the low byte of each full-width argument is kept), and returns through `pop {r4, r5, r6, pc}` at 0x638e4bb8. It sets no return value of its own (r0 still holds h when no diagnostic is issued). The one caller found, 0x63d35998, passes h and v from the stack bytes sp+0x1f and sp+0x1e (`ldrb.w` at 0x63d359cc and 0x63d359d4) and state = r6 + 0x6fb6 (`add.w ip, r6, #0x6f00`; `add.w r2, ip, #0xb6` at 0x63d359d0). Before that it zeroes both bytes (`strb.w` at 0x63d359bc and 0x63d359c0) and passes their addresses (`add.w` at 0x63d359a4 and 0x63d359aa) to BL 0x63d376e4 at 0x63d359c4. Whether 0x63d376e4 writes them is not established.

The logger 0x6393ff0c is a real formatter (it calls 0x63ab877c and 0x63abea24), not the stub. The replay handles it two ways. (a) Boundary runs stop at its entry. They show that the first diagnostic is reached with the exact arguments while both state bytes are still unchanged (three cases: H only, V only, both). (b) Full runs model it as an AAPCS callee: at its entry the hook records r0-r2, sets r0-r3 and r12 to 0xa5a5a5a5 and returns to LR. The code after each BL then runs as original code through return. Six cases cover: no overlap (state 0x01,0x02 with request 0x04,0x08 gives 0x05,0x0a), full-width arguments (requests 0x12345601 and 0xabcdef00 on state 0,0 store 0x01 and 0x00), zero request, H only, V only, and both (two diagnostics in the order RCH then RCV). The SPEC_READY grades of RCH and RCV do not rest on this model. The code after each formatter call (0x638e4b9c after BL 0x638e4b98, 0x638e4bac after BL 0x638e4ba8) is the code that the no-overlap cases reach by `beq` at 0x638e4b90 and 0x638e4ba0 and replay without the model, the rule E0776 applies to the FOPD continuation.

## RCV in the SDF message log 0x636cb64c

0x636cb64c(unused, msg, code): `ldr r3, [pc, #0x30]` loads K = 0x0056000f from 0x636cb680, overwriting the fourth argument; r0 is overwritten by `ldrh r0, [r1, #2]` at 0x636cb654. If code == K (0x636cb650) or code == K + 4 = 0x00560013 (0x636cb658/0x636cb65a), the format is the RCV string (0x636cb664/0x636cb666), otherwise the EXEC string (0x636cb670/0x636cb672). Both branches call the name lookup 0x636cb38c(msg halfword +2) and pass its result as r1, load r2 = msg halfword +0xa at 0x636cb674 and tail-call the stub 0x63c154f4 (`b.w` at 0x636cb67a), so the function returns 0 and the message is dropped in this build. The one caller found passes msg = sp + 0x12c and code = r8 (0x636cb816..0x636cb81c).

The lookup 0x636cb38c is a compare tree that returns a PIC string pointer in r0. The replay runs it for every halfword id 0..0xffff in its own window 0x636cb38c..0x636cb64c. Each call returns to the sentinel, reads only that window and writes nothing. 38 ids have names: 0x1..0x9, 0x101..0x104, 0x201..0x211, 0x301..0x304, 0x401 and 0x500..0x502 (for example 0x1 MSG_ID_SDF_PAINT_IMAGE, 0x201 MSG_ID_SDF_SPLIT_ENCODE, 0x206 MSG_ID_SDF_THM_ENCODE). 37 of the names start with MSG_ID_SDF_. Id 0x303 gives "MSG_ID_DIST_RESIZE_APL" (0x63ecb394): `cmp r0, r3` with r3 = 0x303 at 0x636cb49c, `b` at 0x636cb4a2, and LDR/`add r0, pc` at 0x636cb57a/0x636cb57c. Every other id gives "Unknown Msg Id.". The receipt prints the list and a SHA-256 prefix of the id-to-name table. The function cases run the full function with the original lookup and the original stub, with no synthesized return. They cover five code values (K, K+4, K+1, K-4, 0) times four messages (ids 0x206, 0x201, 1 and the unknown 0xffff, with request ids 7, 0xffff, 0 and 0x1234). Each case checks the format selection, the name pointer, the request id, r0 = 0, SP and r4 and an unchanged message buffer (20 cases). The sweep is case 21.

## SFR_ERR_NOTREADY

0x63a88758(a, index): `bl 0x63a87f68` at 0x63a8875e gets the context. The getter tests bit 0 of the guard word 0x643a7900. If the bit is clear it calls 0x63d842c6 with the context address and sets the guard to 1. It returns the context 0x6414fba8 (PIC at 0x63a87f82/0x63a87f84). The function reads the halfword handle at ctx + 0x4c*index + 0x55c (`mla` at 0x63a88764, `ldrh.w` at 0x63a8876a). If it is 0xffff (`cmp` at 0x63a88772), it calls the stub with (format 0x63f6152a, 0xffff) (BL 0x63a8877a) and returns 8 (`movs r0, #8` at 0x63a8877e). Otherwise it checks the held result. If ctx+0x7bc != 0xffff it calls 0x63a7d8b4(ctx + 0x7b8, -1, -1) (BL 0x63a88794) and then stores 0xffff to ctx+0x7bc (0x63a8879c). It copies 0x4c bytes from ctx + 0x558 + 0x4c*index to ctx + 0x7b8 (BLX 0x63ab8098 at 0x63a887ae, an ARM copy routine), stores 0xffff to the source handle (0x63a887b8), calls 0x63a8865c(a, byte ctx+0x85a, 0) (BL 0x63a887c2) and returns 0 (0x63a887c6).

0x63a84b64(obj) is the same check on an object-relative layout. It reads the handle at obj+0x200. 0xffff calls the stub with the same format (PIC 0x63a84b74/0x63a84b76) and returns 8 (0x63a84b7c). Otherwise, if obj+0x24c != 0xffff, it calls 0x63a7d8b4(obj + 0x248, -1, -1) (BL 0x63a84b94). Unlike 0x63a88758, it does not store 0xffff to obj+0x24c afterwards. It copies 0x4c bytes from obj+0x1fc to obj+0x248 (BLX 0x63ab8098 at 0x63a84ba0), stores 0xffff to obj+0x200 (0x63a84baa), calls 0x63a8470c(obj, byte obj+0x3a2, 0) (BL 0x63a84bb4) and returns 0. In both copies the handle is the halfword at +4 of a 0x4c-byte entry.

Replayed (8 cases): the not-ready path of 0x63a88758 for index 0 and 3 and of 0x63a84b64, each through the original stub to return 8, with the context or object unchanged (3 cases). The getter's unguarded path stops at 0x63d842c6 with r0 = 0x6414fba8 (1 case). The ready paths stop at the first unread callee: 0x63a7d8b4 with (ctx + 0x7b8 or obj + 0x248, 0xffffffff, 0xffffffff) when a result is held (2 cases); on that path the same copy follows the return of 0x63a7d8b4 and is read statically. When none is held, the original ARM copy routine runs and the run stops at 0x63a8865c or 0x63a8470c. At that point the destination holds the copied entry, the source handle reads 0xffff and the arguments are (a or obj, the flag byte, 0) (2 cases). The final `movs r0, #0` after those calls, and the held-result store and the copy after 0x63a7d8b4, are read statically, not replayed, so the grade is DECOMPILED.

### Standalone verification

From the checkout root, supply the locally extracted ILCE-6400 2.00 image and a Python environment with Unicorn 2.1.4. The snippet loads only original code pages and constructed private state. The accepted stops are the return sentinel and the declared callee boundaries.

```sh
.venv/bin/python - firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from sys import argv
import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, STACK, SENTINEL, OBJ = 0x635c6000, 0x10000000, 0x10001000, 0x10010000
STUB = (0x63c154f4, 0x63c154fc)          # push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr
ARGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
CSTR = lambda a: data[a-BASE:data.index(b"\0", a-BASE)].decode()

def run(entry, args, code, rw, boundaries=(), aapcs=(), r4=0x4444):
    """Run original code windows only; rw = [(addr, bytes)] private writable state.
    boundaries: stop on fetch; aapcs: record args, clobber r0-r3/r12, return to LR."""
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in sorted({p for s, e in code for p in range(s & ~0xfff, e, 0x1000)}):
        vm.mem_map(page, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, data[page-BASE:page-BASE+0x1000])
    for a in aapcs:                       # placeholder page; never executed (hook returns to LR)
        vm.mem_map(a & ~0xfff, 0x1000, u.UC_PROT_EXEC)
    regions = [(STACK, STACK+0x1000)] + [(a, a+len(b)) for a, b in rw]
    vm.mem_map(STACK, 0x1000)
    for a, b in rw:
        for page in range(a & ~0xfff, (a+len(b)+0xfff) & ~0xfff, 0x1000):
            try:
                vm.mem_map(page, 0x1000)
            except u.UcError:
                pass
        vm.mem_write(a, b)
    for reg, val in zip(ARGS, args):
        vm.reg_write(reg, val)
    vm.reg_write(UC_ARM_REG_R4, r4)
    vm.reg_write(UC_ARM_REG_SP, STACK+0x800)
    vm.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
    calls, stops = [], []
    inside = lambda a, n, wins: any(s <= a and a+n <= e for s, e in wins)

    def code_hook(m, pc, n, _):
        if pc in aapcs:
            calls.append((pc,) + tuple(m.reg_read(r) for r in ARGS))
            for reg in ARGS + (UC_ARM_REG_R12,):
                m.reg_write(reg, 0xA5A5A5A5)
            m.reg_write(UC_ARM_REG_PC, m.reg_read(UC_ARM_REG_LR))
            return
        if pc in boundaries:              # callee entry on a mapped page: stop before it runs
            stops.append((pc,) + tuple(m.reg_read(r) for r in ARGS) + (m.reg_read(UC_ARM_REG_SP),
                                                                   m.reg_read(UC_ARM_REG_R4)))
            m.emu_stop()
            return
        assert inside(pc, n, code), hex(pc)
        if STUB[0] == pc:
            calls.append((pc,) + tuple(m.reg_read(r) for r in ARGS))

    def read_hook(m, acc, a, n, v, _):
        assert inside(a, n, code + regions), (hex(a), n)

    def write_hook(m, acc, a, n, v, _):
        assert inside(a, n, regions), (hex(a), n)

    def fetch_hook(m, kind, a, n, v, _):
        assert kind == u.UC_MEM_FETCH_UNMAPPED and (a == SENTINEL or a in boundaries), hex(a)
        stops.append((a,) + tuple(m.reg_read(r) for r in ARGS) + (m.reg_read(UC_ARM_REG_SP),
                                                              m.reg_read(UC_ARM_REG_R4)))
        return False

    vm.hook_add(u.UC_HOOK_CODE, code_hook)
    vm.hook_add(u.UC_HOOK_MEM_READ, read_hook)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write_hook)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, fetch_hook)
    try:
        vm.emu_start(entry | 1, 0, count=400)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED, err
    assert len(stops) == 1, stops
    return stops[0], calls, {a: bytes(vm.mem_read(a, len(b))) for a, b in rw}

cases = 0
# ---- SFRa: 0x63a85488(err, file, line) ----
code = [(0x63a85488, 0x63a854a8), STUB]
for err, file, line in ((0, 0x63f6046e, 0x66), (0, 0, 0)):
    stop, calls, _ = run(0x63a85488, (err, file, line), code, [])
    assert stop[:2] == (SENTINEL, 0) and stop[5:] == (STACK+0x800, 0x4444) and calls == []
    cases += 1
for err, file, line in ((1, 0x63f6046e, 0x66), (0x80000001, 0x63f6046e, 0xf5), (0xffffffff, 0, 0)):
    stop, calls, _ = run(0x63a85488, (err, file, line), code, [])
    assert calls == [(STUB[0], 0x63f616dd, err, file, line)]
    assert stop[:2] == (SENTINEL, 0) and stop[5:] == (STACK+0x800, 0x4444)
    cases += 1
print("SFRa: err==0 returns without the logger; err!=0 tail-calls 0x63c154f4(%r, err, file, line), r0=0"
      % CSTR(0x63f616dd))

# ---- RCH / RCV ProcessOverExecute 0x638e4b84(h, v, state) ----
code = [(0x638e4b84, 0x638e4bc4)]
LOG = 0x6393ff0c
S = OBJ + 0x6fb6
for h, v, cur, logged, final in (
        (0x04, 0x08, b"\x01\x02", [], b"\x05\x0a"),
        (0x12345601, 0xabcdef00, b"\x00\x00", [], b"\x01\x00"),
        (0x00, 0x00, b"\x81\x42", [], b"\x81\x42"),
        (0x01, 0x10, b"\x03\x00", [(LOG, 0x63f11673, 0x03, 0x01)], b"\x03\x10"),
        (0x02, 0x04, b"\x00\x0c", [(LOG, 0x63f116bc, 0x0c, 0x04)], b"\x02\x0c"),
        (0xff, 0x01, b"\x80\x81", [(LOG, 0x63f11673, 0x80, 0xff), (LOG, 0x63f116bc, 0x81, 0x01)],
         b"\xff\x81")):
    stop, calls, mem = run(0x638e4b84, (h, v, S), code, [(S, cur)], aapcs=(LOG,))
    assert stop[0] == SENTINEL and stop[5:] == (STACK+0x800, 0x4444)
    assert [c[:4] for c in calls] == logged and mem[S] == final, (calls, mem)
    cases += 1
    if logged:      # first diagnostic is reached before any store
        stop, _, mem = run(0x638e4b84, (h, v, S), code, [(S, cur)], boundaries=(LOG,))
        assert stop[:4] == logged[0] and mem[S] == cur
        cases += 1
print("RCH/RCV: %r / %r on overlap, then state[0]|=h, state[1]|=v (low bytes)"
      % (CSTR(0x63f11673), CSTR(0x63f116bc)))

# ---- RCV SDF message log 0x636cb64c(_, msg, code) ----
code = [(0x636cb38c, 0x636cb68c), STUB]
K = unpack_from("<I", data, 0x636cb680-BASE)[0]
seen = {}
for mcode in (K, K+4, K+1, K-4, 0):
    for mid, req in ((0x206, 7), (0x201, 0xffff), (1, 0), (0xffff, 0x1234)):
        msg = pack("<HHHHHH", 0xeeee, mid, 0xeeee, 0xeeee, 0xeeee, req)
        stop, calls, mem = run(0x636cb64c, (0x11111111, OBJ, mcode, 0x33333333), code, [(OBJ, msg)])
        assert stop[:2] == (SENTINEL, 0) and stop[5:] == (STACK+0x800, 0x4444) and mem[OBJ] == msg
        assert len(calls) == 1 and calls[0][0] == STUB[0] and calls[0][3] == req
        fmt = 0x63ecb455 if mcode in (K, K+4) else 0x63ecb477
        assert calls[0][1] == fmt
        seen[mid] = calls[0][2]
        cases += 1
names = {mid: CSTR(p) for mid, p in seen.items()}
print("RCV SDF: code in {%#x,%#x} -> %r, else %r; names %r"
      % (K, K+4, CSTR(0x63ecb455), CSTR(0x63ecb477), sorted(names.items())))
# exhaustive u16 sweep of the original name lookup 0x636cb38c (reads only its own window, no writes)
vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
vm.mem_map(0x636cb000, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
vm.mem_write(0x636cb000, data[0x636cb000-BASE:0x636cc000-BASE])
def lookup_read(m, acc, a, n, v, _):
    assert 0x636cb38c <= a and a+n <= 0x636cb64c, hex(a)
def lookup_write(m, acc, a, n, v, _):
    raise AssertionError(hex(a))
vm.hook_add(u.UC_HOOK_MEM_READ, lookup_read)
vm.hook_add(u.UC_HOOK_MEM_WRITE, lookup_write)
table = {}
for mid in range(0x10000):
    vm.reg_write(UC_ARM_REG_R0, mid)
    vm.reg_write(UC_ARM_REG_LR, 0x636cb000 | 1)
    vm.emu_start(0x636cb38c | 1, 0x636cb000, count=80)
    assert vm.reg_read(UC_ARM_REG_PC) == 0x636cb000
    table[mid] = CSTR(vm.reg_read(UC_ARM_REG_R0))
named = {mid: name for mid, name in table.items() if name != "Unknown Msg Id."}
assert all(table[mid] == names[mid] for mid in names)
cases += 1
print("RCV SDF names: %d named ids %s, all other u16 ids -> 'Unknown Msg Id.'; table sha256 %s"
      % (len(named), ",".join("%#x" % m for m in sorted(named)),
         sha256(repr(sorted(named.items())).encode()).hexdigest()[:16]))

# ---- SFR_ERR_NOTREADY ----
GUARD, CTX = 0x643a7900, 0x6414fba8
GET = [(0x63a87f68, 0x63a87f94)]
MEMCPY = [(0x63ab8098, 0x63ab8200)]
ENTRY = bytes(range(0x10, 0x10+0x4c))
def entry(handle):
    return ENTRY[:4] + pack("<H", handle) + ENTRY[6:]
def ctx(index, handle, held, flag=0x5a):
    b = bytearray(0x900)
    b[0x558+0x4c*index:0x558+0x4c*index+0x4c] = entry(handle)
    b[0x7b8:0x7b8+0x4c] = entry(held)
    b[0x85a] = flag
    return bytes(b)
code = [(0x63a88758, 0x63a887d0)] + GET + MEMCPY + [STUB]
for index in (0, 3):
    stop, calls, mem = run(0x63a88758, (0xabc, index), code,
                           [(GUARD, b"\1\0\0\0"), (CTX, ctx(index, 0xffff, 0x1234))])
    assert calls[0][:3] == (STUB[0], 0x63f6152a, 0xffff) and stop[:2] == (SENTINEL, 8)
    assert mem[CTX] == ctx(index, 0xffff, 0x1234)
    cases += 1
stop, calls, mem = run(0x63a88758, (0xabc, 0), code, [(GUARD, b"\0\0\0\0"), (CTX, ctx(0, 0xffff, 0))],
                       boundaries=(0x63d842c6,))
assert stop[:2] == (0x63d842c6, CTX) and calls == []
cases += 1
stop, calls, mem = run(0x63a88758, (0xabc, 2), code,
                       [(GUARD, b"\1\0\0\0"), (CTX, ctx(2, 0x0007, 0x0009))], boundaries=(0x63a7d8b4,))
assert stop[:4] == (0x63a7d8b4, CTX+0x7b8, 0xffffffff, 0xffffffff) and calls == []
cases += 1
stop, calls, mem = run(0x63a88758, (0xabc, 2), code,
                       [(GUARD, b"\1\0\0\0"), (CTX, ctx(2, 0x0007, 0xffff))], boundaries=(0x63a8865c,))
c = mem[CTX]
assert stop[:4] == (0x63a8865c, 0xabc, 0x5a, 0) and calls == []
assert c[0x7b8:0x7b8+0x4c] == entry(0x0007) and c[0x558+0x98+4:0x558+0x98+6] == b"\xff\xff"
cases += 1
code = [(0x63a84b64, 0x63a84bc0)] + MEMCPY + [STUB]
def obj(handle, held, flag=0x5a):
    b = bytearray(0x400)
    b[0x1fc:0x1fc+0x4c] = entry(handle)
    b[0x248:0x248+0x4c] = entry(held)
    b[0x3a2] = flag
    return bytes(b)
stop, calls, mem = run(0x63a84b64, (OBJ,), code, [(OBJ, obj(0xffff, 1))])
assert stop[:2] == (SENTINEL, 8) and calls[0][:3] == (STUB[0], 0x63f6152a, 0xffff) and mem[OBJ] == obj(0xffff, 1)
cases += 1
stop, calls, mem = run(0x63a84b64, (OBJ,), code, [(OBJ, obj(5, 6))], boundaries=(0x63a7d8b4,))
assert stop[:4] == (0x63a7d8b4, OBJ+0x248, 0xffffffff, 0xffffffff)
cases += 1
stop, calls, mem = run(0x63a84b64, (OBJ,), code, [(OBJ, obj(5, 0xffff))], boundaries=(0x63a8470c,))
b = mem[OBJ]
assert stop[:4] == (0x63a8470c, OBJ, 0x5a, 0) and b[0x248:0x248+0x4c] == entry(5) and b[0x200:0x202] == b"\xff\xff"
cases += 1
print("SFR_ERR_NOTREADY: handle 0xffff -> %r, return 8, no store; else 0x4c-byte move, source handle 0xffff"
      % CSTR(0x63f6152a))
print("cases", cases)
PYTHON
```

### Receipts

Two consecutive runs of the snippet (saved to a scratch file, same image) printed byte-identical stdout of six lines ending in `cases 43`, SHA-256 `5eb5b48d4051bdc218b0b5bc93a236fe04779f75fd073b63290167b89f278120` for both runs. The SDF name table line reports 38 named ids and table SHA-256 prefix `db5a12d7dee31bc7`.

## Assumptions

- Objects, the SFRA context 0x6414fba8, the guard word 0x643a7900 and the RC state bytes are constructed private memory, not original runtime contents. The replay fixes only the fields that the replayed code reads.
- In the RCH/RCV full runs, the formatter 0x6393ff0c is modeled as an AAPCS callee. It preserves r4-r11, SP and the state bytes and returns to LR, and its r0-r3 and r12 results are clobbered. The boundary runs show the state before that call without the model.
- 0x63c154f4 is executed as original code in every case that reaches it. Its behavior (drop the message, return 0) is specific to this build.
- The getter's constructor call 0x63d842c6 and the callees 0x63a7d8b4, 0x63a8865c and 0x63a8470c are declared boundaries and are not executed.

## Not established

- What the RC H and V request bits mean, what 0x63d376e4 does with the two byte addresses it receives and what the object at r6 in 0x63d35998 is.
- The meaning of the SDF codes 0x0056000f and 0x00560013 that select the RCV format, and what the caller 0x636cb6e4 passes in r8.
- The meaning of the err values that the 40 SFRa call sites pass.
- For SFR_ERR_NOTREADY: the layout of the 0x4c-byte saInfo entry beyond the handle at +4, what 0x63a7d8b4, 0x63a8865c and 0x63a8470c do, whether 8 is a named SFR error code, and why 0x63a84b64 leaves the held handle at obj+0x24c unchanged after 0x63a7d8b4 while 0x63a88758 sets ctx+0x7bc to 0xffff.
- Calls that reach these entries through computed registers were not searched.
- Camera-side effects. The formatted texts are not emitted in this build wherever the stub 0x63c154f4 is the sink, and the RC formatter's output path was not followed.
