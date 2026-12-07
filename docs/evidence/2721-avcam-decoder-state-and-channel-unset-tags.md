# E2721 - Decoder state trace and channel-unset tags replayed through the original logger

- **Date:** 2026-11-29

Input is the extracted ILCE-6400 2.00 ORIL image `av-cam.bin`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, Thumb-2 at base `0x635c6000`. The two tags were located in their S9R shard notes, which cite no evidence record id; a repository search of `docs/evidence/` and `docs/map/sources/` for `DECSTATE_I` and `AVC_DEC_TASK` found no earlier record. Disassembly is capstone (via `tools.research.bl_disasm`); execution is Unicorn 2.1.4 in private memory. Every address below can be re-decoded with `python -m tools.research.bl_disasm dis <addr> <bytes> --file av-cam.bin --base 0x635c6000`; the routines were decoded from their first instruction, and the replay's code hook confirms each cited instruction boundary.

The replay maps only explicit original code and data pages read-only, private constructed objects, a stack and a return sentinel. No logger return, callee return or callee result is synthesized. Every logger call runs the original logger `0x63d5ad58` into `0x639d3e04`, which takes its own early-return branch because the private byte at singleton+0x1908 is nonzero (`LDRB.W r1,[sb,#8]` at `0x639d3e12` with `sb = r0+0x1900` from `0x639d3e08`, `CMP`/`BNE` at `0x639d3e20`/`0x639d3e22` to the epilogue `0x639d3f24`). That is the singleton+0x1908 logger suppression branch that E0776 ran for its SPEC_READY `SFD_IN_A_SAMPLE` grade: the E0776 format method `0x636539ec` calls the same getter `0x639d3d68` (BL at `0x63653a28`) and the same logger `0x63d5ad58` (BL at `0x63653a60`). The byte is constructed state that selects the logger path. It is not a synthesized return. The singleton getter `0x639d3d68` runs its initialized path only: the private guard word `0x64386fac` holds 1, so `TST.W`/`BNE` at `0x639d3d74`/`0x639d3d78` skip the first-call path at `0x639d3d7a..0x639d3d92`, and it returns the object `0x6438569c` (literal `0x639d3db0` + `ADD r0,pc` at `0x639d3d98`).

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| DECSTATE_I | `NO_TRANS` routine `0x639bf1e4..0x639bf246`, `CHANGE_STATE` routine `0x639bf250..0x639bf2c0`, the two table helpers `0x639bf1b4`/`0x639bf1cc` and their stock tables | 6,300 | SPEC_READY |
| AVC_DEC_TASK | Routine `0x639dffac..0x639e0026` with its callees `0x63d620a2`, `0x639d39b8` and `0x63d62086` | 8 | DECOMPILED |

## DECSTATE_I

Both table helpers are three-instruction loads with no comparison (`0x639bf1b4..0x639bf1c0`, `0x639bf1cc..0x639bf1d8`): each forms a GOT address from a PC-relative base (`ADD r3,pc` at `0x639bf1b8`/`0x639bf1d0`) plus a literal offset, loads the table pointer, and returns `table[r1]` (`LDR.W r0,[r3,r1,lsl #2]` at `0x639bf1bc`/`0x639bf1d4`). The GOT word `0x645ab1e8` holds `0x645510fc` for `0x639bf1b4` and `0x645a9d7c` holds `0x64551138` for `0x639bf1cc`. In the image, the 15 words at `0x645510fc..0x64551134` point to the names `resource_video_dec_open_param_t, resource_video_dec_start_param_t, resource_video_dec_decode_augi_param_t, resource_video_dec_stop_param_t, resource_video_dec_close_param_t, resource_video_dec_set_picture_param_t, resource_video_dec_imola_create_ch_done_param_t, resource_video_dec_imola_remove_ch_done_param_t, resource_video_dec_reset_param_t, dec_sys_v, internal_stop_t, dec_imola_error_result, dec_start_fail, dec_parse_fail, INITIAL_EVENT` (indices 0..14), and the 20 words at `0x64551138..0x64551184` point to `NON_ACTIVE, CREATECH, IDLE, REMOVECH, STARTING, READY, PARSE, INTERNAL_STOP, INTERNAL_START, INTERNAL_CLOSE, INTERNAL_OPEN, DECODING, NORMAL_STOP, NORMAL_STOP_DONE, FORCE_STOP, RESET_REMOVECH, RESET_STOP, DEC_FATAL_ERROR, INITIAL_PSEUDO, ERROR` (indices 0..19); the word at `0x64551188` does not point to such a name. The replay indexes only within these ranges; the helpers themselves do not bound the index.

`NO_TRANS` (`0x639bf1e4`, arguments r0 = object, r1 = state index, r2 = event index): calls the getter (`0x639bf1f0`), then `0x63d557c2` with r0 = word [object] (`0x639bf1f6`/`0x639bf1f8`); that callee returns the word at [[r0]] (`LDR r3,[r0]`, `LDR r0,[r3]` at `0x63d557c2`/`0x63d557c4`). It looks up the event name with `0x639bf1b4(object, r2)` (`0x639bf202`) and the state name with `0x639bf1cc(object, r1)` (`0x639bf20c`), then calls the logger at `0x639bf236` with r0 = singleton, r1 = 0x68, r2 = 0, r3 = 1 and stack words 5, the sign-extended low byte of the `0x63d557c2` result (`SXTB.W` at `0x639bf214`), file string `0x63f4305f` "dec/imola_dec_state_i.cpp", 0x2e, format `0x63f43079` "[DECSTATE_I][NO_TRANS][%s]%s", event name, state name. After the logger returns it reloads r0 = word [object] (`0x639bf23a`), restores r4-r8 and LR (`0x639bf23e`) and tail-branches by `B.W` at `0x639bf242` to `0x639c4214`, a separate routine outside this tag; the replay stops at that address.

`CHANGE_STATE` (entry `0x639bf250`, the `CMP r1,#0x12` before the `PUSH.W` at `0x639bf252`; r1 = from-state index, r2 = to-state index, r3 = event index): when r1 equals 0x12 (`INITIAL_PSEUDO` in the state table), `BEQ` at `0x639bf260` goes straight to the epilogue `0x639bf2ba` with no call and no data read. Otherwise it calls the getter (`0x639bf262`) and `0x63d557c2` (`0x639bf26a`), looks up the event name with `0x639bf1b4(object, r3)` (`0x639bf274`) and the two state names with `0x639bf1cc` (`0x639bf27e` for r1, `0x639bf288` for r2), and calls the logger at `0x639bf2b6` with r1 = 0x68, r2 = 2, r3 = 1 and stack words 5, the sign-extended category byte (`0x639bf290`), `0x63f4305f`, 0x3d, format `0x63f43096` "[DECSTATE_I][CHANGE_STATE][%s]: %s -> %s", event name, from-state name, to-state name. The logger returns into the same epilogue `0x639bf2ba` that the r1 = 0x12 path reaches.

Cases: `NO_TRANS` 300 (all 20 state indices by all 15 event indices); `CHANGE_STATE` 5,700 logged (19 from-states other than 0x12, 20 to-states, 15 events) and 300 with r1 = 0x12; category words 0x05, 0x7f, 0x80, 0xff and 0x12345680 rotate across cases to check the byte sign extension. Every case checks the complete logger register and stack arguments listed above, zero guest writes outside the stack, restored SP and r4-r9, and the stop (tail target or return sentinel). The union of executed instructions tiles `0x639bf1e4..0x639bf246` (40 instructions), `0x639bf250..0x639bf2c0` (46), `0x639bf1b4..0x639bf1c2` (6) and `0x639bf1cc..0x639bf1da` (6) without gaps. Every path of both routines therefore runs as original code without a synthesized return, which is the SPEC_READY rule of E0776.

## AVC_DEC_TASK

Routine `0x639dffac` (r0 = object, held in r4): calls the getter (`0x639dffb4`) and the logger at `0x639dffd8` with r1 = 0x68, r2 = 2, r3 = 0 and stack words 0x13, the sign-extended low byte of word [r4+8] (`SXTB` at `0x639dffc2`), file string `0x63f4c799` "task_resource_dec_video.cpp", 0xfd, format `0x63f4c811` "[AVC_DEC_TASK]: call unset(channel_id=%d)", and the full word [r4+8]. It then calls `0x63d620a2` with r0 = [r4+4], r1 = [r4+8] (`0x639dffe0`); that callee returns r0+0x288 when r1 is zero and 0 otherwise (`CBNZ r1` at `0x63d620a2`, `ADD.W` at `0x63d620a4`, `MOVS r0,#0` at `0x63d620aa`). When the result is zero (`CBNZ r0` at `0x639dffe6` not taken) it calls `0x639d39b8` with r0 = 0, r1 = the file string and r2 = 0x101 (`0x639dffe8..0x639dffee`); with r0 zero, `0x639d39b8` (`CBNZ r0` at `0x639d39c2` not taken) calls the logger at `0x639d39ea` with r1 = 0x68, r2 = 0, r3 = 6 and stack words 0x12, 0xffffffff, `0x63f4918a` "lib_assert.cpp", 0x13, format `0x63f49199` "[MC_ASSERT]: %s, %d", the caller's file string and 0x101, then returns. Next `0x63d62086` is called with the `0x63d620a2` result (`0x639dfff4`) and stores zero at [r0+4] (`STR r3,[r0,#4]` at `0x63d62088`). Finally the routine calls the getter again (`0x639dfff8`) and the logger at `0x639e001e` with r1 = 0x68, r2 = 2, r3 = 0 and stack words 0x13, the signed byte at [r4+8] (`LDRSB.W` at `0x639e0002`), the file string, 0x104 and format `0x63f4c83b` "Instance unset", and returns (`POP` at `0x639e0024`).

Cases: channel word 0 with two object addresses runs to the return sentinel with exactly one guest write, zero to [r4+4]+0x28c, and the two logger calls above. Channel words 1, 0x7f, 0x80, 0xff, 0x100 and 0xffffffff take the `[MC_ASSERT]` call and then reach the store at `0x63d62088` with r0 = 0, that is, a store of zero to address `0x00000004`; the replay does not model that address and stops there. The code after that store (`0x63d6208a` and `0x639dfff8..0x639e0024`) is the same code the channel-zero cases run without synthesis, and the union of executed instructions tiles `0x639dffac..0x639e0026` (51 instructions). The grade stays DECOMPILED because whether the camera's memory map accepts a store to `0x00000004` (and so whether the nonzero-channel path continues) is not established; establishing that would raise the tag to SPEC_READY.

## Standalone verification

From the checkout root, supply the locally extracted image path and a Python with Unicorn 2.1.4. The program asserts the image size and hash, maps only the listed code and data pages, enforces the executable windows, and prints one summary per case group plus a digest of every case record.

```sh
python - path/to/av-cam.bin <<'PYTHON'
"""E2721: replay DECSTATE_I and AVC_DEC_TASK original code in private memory."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from sys import argv
import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
    UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
STACK, SENTINEL, OBJ = 0x10000000, 0x10010000, 0x20000000
SINGLETON, GUARD, QUIET = 0x6438569c, 0x64386fac, 0x6438569c + 0x1908
LOGGER, NO_TRANS_TAIL = 0x63d5ad58, 0x639c4214
CODE_PAGES = (0x639bf000, 0x639d3000, 0x639df000, 0x639e0000, 0x63d55000,
              0x63d5a000, 0x63d62000)
DATA_PAGES = (0x64551000, 0x645a9000, 0x645ab000)
# Executable windows; the singleton getter is limited to its initialised path and
# 0x639d3e04 to the branch taken when the byte at singleton+0x1908 is nonzero.
WINDOWS = [(0x639bf1b4, 0x639bf1c2), (0x639bf1cc, 0x639bf1da),
           (0x639bf1e4, 0x639bf246), (0x639bf250, 0x639bf2c0),
           (0x639d3d68, 0x639d3d7a), (0x639d3d96, 0x639d3d9c),
           (0x63d557c2, 0x63d557c8), (0x63d5ad58, 0x63d5ad80),
           (0x639d3e04, 0x639d3e24), (0x639d3f24, 0x639d3f2c),
           (0x639dffac, 0x639e0026), (0x63d620a2, 0x63d620ae),
           (0x63d62086, 0x63d6208c), (0x639d39b8, 0x639d39f2)]
SAVED = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
         UC_ARM_REG_R8, UC_ARM_REG_R9)


def word(addr):
    return unpack_from("<I", data, addr - BASE)[0]


def text(addr):
    off = addr - BASE
    return data[off:data.index(b"\0", off)].decode("ascii")


def sxtb(value):
    value &= 0xff
    return value - 0x100 if value & 0x80 else value


vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
for page in CODE_PAGES + DATA_PAGES:
    prot = u.UC_PROT_READ | (u.UC_PROT_EXEC if page in CODE_PAGES else 0)
    vm.mem_map(page, 0x1000, prot)
    vm.mem_write(page, data[page - BASE:page - BASE + 0x1000])
vm.mem_map(0x64386000, 0x1000, u.UC_PROT_READ)          # private singleton state
vm.mem_write(GUARD, pack("<I", 1))
vm.mem_write(QUIET, b"\x01")
vm.mem_map(STACK, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)
vm.mem_map(OBJ, 0x2000, u.UC_PROT_READ | u.UC_PROT_WRITE)

state = {}


def on_code(machine, pc, size, _):
    assert any(lo <= pc and pc + size <= hi for lo, hi in WINDOWS), hex(pc)
    state["pcs"].append(pc)
    state["cover"].add((pc, size))
    if pc == LOGGER:
        regs = [vm.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1,
                                         UC_ARM_REG_R2, UC_ARM_REG_R3)]
        sp = vm.reg_read(UC_ARM_REG_SP)
        state["logs"].append(tuple(regs) + unpack_from("<8I", vm.mem_read(sp, 32)))


def on_read(machine, access, addr, size, value, _):
    if STACK <= addr < STACK + 0x2000 or any(p <= addr < p + 0x1000 for p in CODE_PAGES):
        return
    assert addr in (GUARD, QUIET) or OBJ <= addr < OBJ + 0x2000 or any(
        p <= addr < p + 0x1000 for p in DATA_PAGES), hex(addr)
    state["reads"].add((addr, size))


def on_write(machine, access, addr, size, value, _):
    if not STACK <= addr < STACK + 0x2000:
        state["writes"].append((addr, size, value & 0xffffffff))


def on_invalid(machine, kind, addr, size, value, _):
    state["stop"] = (kind, addr, vm.reg_read(UC_ARM_REG_PC), value & 0xffffffff)
    return False


vm.hook_add(u.UC_HOOK_CODE, on_code)
vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
vm.hook_add(u.UC_HOOK_MEM_INVALID, on_invalid)
cover = {}


def run(tag, entry, regs, objects):
    vm.mem_write(OBJ, b"\0" * 0x2000)
    for addr, blob in objects:
        vm.mem_write(addr, blob)
    state.update(pcs=[], cover=set(), logs=[], reads=set(), writes=[], stop=None)
    for i, reg in enumerate((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)):
        vm.reg_write(reg, regs[i])
    for i, reg in enumerate(SAVED):
        vm.reg_write(reg, 0x5a5a0000 + i)
    vm.reg_write(UC_ARM_REG_SP, STACK + 0x1c00)
    vm.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
    try:
        vm.emu_start(entry | 1, 0, count=400)
    except u.UcError as err:
        assert err.errno in (u.UC_ERR_FETCH_UNMAPPED, u.UC_ERR_WRITE_UNMAPPED), err
    assert state["stop"] is not None, "instruction ceiling reached"
    cover.setdefault(tag, set()).update(state["cover"])
    saved_ok = all(vm.reg_read(r) == 0x5a5a0000 + i for i, r in enumerate(SAVED))
    return dict(state, r0=vm.reg_read(UC_ARM_REG_R0), lr=vm.reg_read(UC_ARM_REG_LR),
                sp=vm.reg_read(UC_ARM_REG_SP), saved_ok=saved_ok)


def covered(tag, lo, hi):
    spans = sorted(s for s in cover[tag] if lo <= s[0] < hi)
    at = lo
    for pc, size in spans:
        assert pc == at, (tag, hex(at), hex(pc))
        at = pc + size
    assert at == hi, (tag, hex(at))
    return len(spans)


EVENTS = [word(0x645510fc + 4 * i) for i in range(15)]
STATES = [word(0x64551138 + 4 * i) for i in range(20)]
assert word(0x645ab1e8) == 0x645510fc and word(0x645a9d7c) == 0x64551138
FETCH = u.UC_MEM_FETCH_UNMAPPED
CATS = (0x05, 0x7f, 0x80, 0xff, 0x12345680)
digest = sha256()


def chain(cat):
    # this -> A, [A] -> B, [B] = category word read by 0x63d557c2.
    return [(OBJ, pack("<I", OBJ + 0x100)), (OBJ + 0x100, pack("<I", OBJ + 0x200)),
            (OBJ + 0x200, pack("<I", cat))]


n = 0
for st in range(20):
    for ev in range(15):
        cat = CATS[n % len(CATS)]
        n += 1
        out = run("NO_TRANS", 0x639bf1e4, (OBJ, st, ev, 0x77777777), chain(cat))
        assert out["stop"][:2] == (FETCH, NO_TRANS_TAIL), out["stop"]
        assert out["r0"] == OBJ + 0x100 and out["lr"] == SENTINEL | 1
        assert out["sp"] == STACK + 0x1c00 and out["saved_ok"] and not out["writes"]
        log, = out["logs"]
        assert log[:11] == (SINGLETON, 0x68, 0, 1, 5, sxtb(cat) & 0xffffffff, 0x63f4305f,
                            0x2e, 0x63f43079, EVENTS[ev], STATES[st]), [hex(x) for x in log]
        digest.update(repr(("NO_TRANS", st, ev, cat, log[:11])).encode())
print(f"DECSTATE_I NO_TRANS: {n} cases logged [event]=table1[r2], state=table2[r1], "
      f"then tail branch to 0x{NO_TRANS_TAIL:08x} with r0=[this]")

n = quiet = 0
for frm in range(20):
    for to in range(20):
        for ev in range(15):
            cat = CATS[(n + quiet) % len(CATS)]
            out = run("CHANGE_STATE", 0x639bf250, (OBJ, frm, to, ev), chain(cat))
            assert out["stop"][:2] == (FETCH, SENTINEL), out["stop"]
            assert out["sp"] == STACK + 0x1c00 and out["saved_ok"]
            assert not out["writes"]
            if frm == 0x12:
                quiet += 1
                assert out["r0"] == OBJ and not out["logs"] and not out["reads"]
                assert out["pcs"] == [0x639bf250, 0x639bf252, 0x639bf256, 0x639bf258,
                                      0x639bf25a, 0x639bf25c, 0x639bf25e, 0x639bf260,
                                      0x639bf2ba, 0x639bf2bc]
                digest.update(repr(("CHANGE_STATE quiet", to, ev)).encode())
                continue
            n += 1
            log, = out["logs"]
            assert log[:12] == (SINGLETON, 0x68, 2, 1, 5, sxtb(cat) & 0xffffffff,
                                0x63f4305f, 0x3d, 0x63f43096, EVENTS[ev], STATES[frm],
                                STATES[to]), [hex(x) for x in log]
            digest.update(repr(("CHANGE_STATE", frm, to, ev, cat, log[:12])).encode())
print(f"DECSTATE_I CHANGE_STATE: {n} cases logged [event]: from -> to; "
      f"{quiet} cases with r1=0x12 returned without lookup or logger call")

n = 0
for chan, obj in ((0, OBJ + 0x1000), (0, OBJ + 0x1400), (1, OBJ + 0x1000),
                  (0x7f, OBJ + 0x1000), (0x80, OBJ + 0x1000), (0xff, OBJ + 0x1000),
                  (0x100, OBJ + 0x1000), (0xffffffff, OBJ + 0x1000)):
    n += 1
    out = run("AVC_DEC_TASK", 0x639dffac, (OBJ, 0, 0, 0),
              [(OBJ + 4, pack("<II", obj, chan)), (obj + 0x28c, pack("<I", 0xcccccccc))])
    first = (SINGLETON, 0x68, 2, 0, 0x13, sxtb(chan) & 0xffffffff, 0x63f4c799, 0xfd,
             0x63f4c811, chan)
    assert out["logs"][0][:10] == first, [hex(x) for x in out["logs"][0]]
    if chan == 0:
        assert out["stop"][:2] == (FETCH, SENTINEL) and out["saved_ok"]
        assert out["writes"] == [(obj + 0x28c, 4, 0)]
        assert len(out["logs"]) == 2 and out["logs"][1][:9] == (
            SINGLETON, 0x68, 2, 0, 0x13, sxtb(chan) & 0xffffffff, 0x63f4c799, 0x104,
            0x63f4c83b)
        result = "returned after storing 0 at [r4+4]+0x28c"
    else:
        assert out["stop"] == (u.UC_MEM_WRITE_UNMAPPED, 4, 0x63d62088, 0), out["stop"]
        # The write hook records the attempted store before the unmapped-write stop.
        assert out["writes"] == [(4, 4, 0)] and len(out["logs"]) == 2 and out["logs"][1][:11] == (
            SINGLETON, 0x68, 0, 6, 0x12, 0xffffffff, 0x63f4918a, 0x13, 0x63f49199,
            0x63f4c799, 0x101)
        result = "[MC_ASSERT] call, then stop at STR to 0x00000004 (pc 0x63d62088)"
    digest.update(repr(("AVC_DEC_TASK", chan, obj, out["logs"], out["writes"],
                        out["stop"])).encode())
    print(f"AVC_DEC_TASK channel_id=0x{chan:x}: {result}")

counts = (covered("NO_TRANS", 0x639bf1e4, 0x639bf246),
          covered("CHANGE_STATE", 0x639bf250, 0x639bf2c0),
          covered("NO_TRANS", 0x639bf1b4, 0x639bf1c2),
          covered("NO_TRANS", 0x639bf1cc, 0x639bf1da),
          covered("AVC_DEC_TASK", 0x639dffac, 0x639e0026))
print("instructions covered (0x639bf1e4, 0x639bf250, 0x639bf1b4, 0x639bf1cc, 0x639dffac):",
      counts)
print("event names:", ",".join(text(p) for p in EVENTS))
print("state names:", ",".join(text(p) for p in STATES))
print("case digest:", digest.hexdigest())
PYTHON
```

## Receipts

Two runs of the program above on the image named in the first paragraph (macOS, Python 3 with Unicorn 2.1.4) produced identical stdout with SHA-256 `7876ca9ad3f54dd52aaa1bc761d369a5dc268e026984d7dbf9073069570f3128`; the printed case digest is `72be78bd8c9147b588f811c03bf9429d5646202f161d21616674ea9c70a9dd37`. Expected stdout:

```text
DECSTATE_I NO_TRANS: 300 cases logged [event]=table1[r2], state=table2[r1], then tail branch to 0x639c4214 with r0=[this]
DECSTATE_I CHANGE_STATE: 5700 cases logged [event]: from -> to; 300 cases with r1=0x12 returned without lookup or logger call
AVC_DEC_TASK channel_id=0x0: returned after storing 0 at [r4+4]+0x28c
AVC_DEC_TASK channel_id=0x0: returned after storing 0 at [r4+4]+0x28c
AVC_DEC_TASK channel_id=0x1: [MC_ASSERT] call, then stop at STR to 0x00000004 (pc 0x63d62088)
AVC_DEC_TASK channel_id=0x7f: [MC_ASSERT] call, then stop at STR to 0x00000004 (pc 0x63d62088)
AVC_DEC_TASK channel_id=0x80: [MC_ASSERT] call, then stop at STR to 0x00000004 (pc 0x63d62088)
AVC_DEC_TASK channel_id=0xff: [MC_ASSERT] call, then stop at STR to 0x00000004 (pc 0x63d62088)
AVC_DEC_TASK channel_id=0x100: [MC_ASSERT] call, then stop at STR to 0x00000004 (pc 0x63d62088)
AVC_DEC_TASK channel_id=0xffffffff: [MC_ASSERT] call, then stop at STR to 0x00000004 (pc 0x63d62088)
instructions covered (0x639bf1e4, 0x639bf250, 0x639bf1b4, 0x639bf1cc, 0x639dffac): (40, 46, 6, 6, 51)
```

The two remaining lines print the event and state name lists given in the DECSTATE_I section, then the case digest.

## Assumptions

- The singleton object already exists (guard word 1), as in E0776; the getter's first-call path is not executed.
- The byte at singleton+0x1908 is nonzero, so the logger takes its early-return branch; this is constructed private state, not a synthesized return.
- The objects behind r0 (the three-level category chain for DECSTATE_I, the [r4+4]/[r4+8] words for AVC_DEC_TASK) are constructed private inputs.
- Unicorn behaviour stands in for ARMv7 only where it agrees: all stack and object bases are word aligned, and no unaligned LDM/STM or LDRD/STRD is involved.

## Not established

- The logger's enabled branch (byte at singleton+0x1908 zero) and the unit or buffer it writes to; the meaning of the logger arguments 0x68, 0x13, 0x12, 5 and the r2/r3 values.
- Whether address `0x00000004` is writable on the camera, and so the behaviour of AVC_DEC_TASK for a nonzero channel word after the store at `0x63d62088`.
- What `0x639c4214` does after the `NO_TRANS` report, what the object at r0 is in either tag, what the value read through `0x63d557c2` represents, and the callers. Phase 0 call edges and a whole-image scan of 32-bit BL/BLX/B.W/B<cond>.W encodings find exactly 14 BL sites for `0x639bf1e4` (`0x639bf6ca`, `0x639bf872`, ... `0x639c0c8a`, one in each of 14 routines from `0x639bf600` to `0x639c0bc0`) and one, BL `0x63d5339a` in `0x63d53394`, for `0x639bf250`; the shard note lists the data word `0x644ff188` for `0x639dffac`. None of the callers was replayed.
- Whether 0x2e and 0x3d (DECSTATE_I) and 0xfd, 0x104 and 0x13 (AVC_DEC_TASK and `[MC_ASSERT]`), each passed in the stack slot after a `.cpp` file string, are source line numbers.
- Whether the 15 event names and 20 state names are the complete enumerations used elsewhere; this record shows only the table words the two helpers index.
