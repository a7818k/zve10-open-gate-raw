# E2732: ENTRY/EXIT state trace wrappers and the MC_ASSERT check

- **ID:** E2732
- **Date:** 2026-11-29
- **Claim:** Bounded original Thumb replays cover the complete observed code of three LOCATED tags in shard 9R. ENTRY and EXIT are 36 straight-line trace wrappers, 18 per tag. MC_ASSERT is the two-branch check `0x639d39b8`. All of them call the typed logger `0x63d5ad58`, which runs as original code through its gate. 296 cases pass. ENTRY, EXIT and MC_ASSERT move from LOCATED to SPEC_READY.
- **Status:** verified offline (static disassembly and Unicorn replay; no camera, no QEMU)
- **Input:** extracted ILCE-6400 2.00 `av-cam.bin`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, flat ORIL image at base `0x635c6000`. The Phase 0 SQLite map (`function`, `call_edge`, `string_tag` tables) served as a lead for function bounds, callees and the tag string list.
- **Tools:** capstone Thumb disassembly; Unicorn 2.1.4 under Python 3.14.5.

## Provenance

No evidence record located these tags. Their LOCATED notes were written directly into the shard: ENTRY and EXIT by commit `df73f2ec` ("avcam-map: locate five 9R residue [TAG] subsystems via confirmed xrefs") and MC_ASSERT by commit `e2b38ea8` ("av-cam 9R: locate C, CrePIN, MC_ASSERT, TSKCORE, h"). A grep of `docs/evidence/` for `MC_ASSERT`, `0x63ea60da`, `0x63ea60e9` and `[EXIT]` finds no record. Each function below was re-decoded with capstone from its first instruction (a PUSH): the 36 wrappers listed in the replay, the check `0x639d39b8`, the getter `0x639d3d68`, the logger wrapper `0x63d5ad58` and the logger body `0x639d3e04`. Every PC-relative address is recomputed from the literal-pool word in the image. Reproduce any listing with `python -m tools.research.bl_disasm dis <addr> 16 --file av-cam.bin --base 0x635c6000`.

Reference scan. Phase 0 tags 21 strings with these three tags: 10 ENTRY, 10 EXIT and one MC_ASSERT. Phase 0 `string_ref` lists code references only for `0x63ea60e9` "[%s][ENTRY]: %s" (9), `0x63ea60da` "[%s][EXIT]: %s" (9) and `0x63f49199` "[MC_ASSERT]: %s, %d" (1). A whole-image scan for any address inside the 21 strings checked three forms. It read 32-bit words at every byte offset and found none. It took every 16-bit `ADD Rd,PC` and paired it with the nearest preceding 16-bit or 32-bit `LDR Rd,[PC,#imm]` within 64 halfwords; a capstone check then requires that no instruction in between writes Rd or branches. It searched MOVW/MOVT T3 pairs with the same Rd within 16 halfwords and found none. The PIC search gave 71 raw pairs. 34 failed the capstone check, and 37 remain, each resolving to a string start. Those are 18 ENTRY sites (the 9 known plus one for each of the nine class strings `0x63eb17ae`, `0x63eb1de5`, `0x63eb220e`, `0x63eb280b`, `0x63eb2d29`, `0x63eb3751`, `0x63eb38e8`, `0x63eb3a43`, `0x63eb5700`), 18 EXIT sites (likewise, class strings `0x63eb176e`, `0x63eb1da5`, `0x63eb21ce`, `0x63eb27cb`, `0x63eb2ce9`, `0x63eb3713`, `0x63eb38aa`, `0x63eb3a03`, `0x63eb56c0`) and the one MC_ASSERT site. The scan does not cover ADD.W forms, addresses computed from registers or ARM-mode code. So the surface below is complete for the references this scan finds, not proven complete.

The replay maps a private copy of the whole image, a private stack, a private object region and a return sentinel. Execution may only fetch from listed code windows: the wrapper body, its two leaf callees, the guard-set path of the getter, the logger wrapper, the logger gate and its suppressed return. Two addresses are listed stops, `0x639d3d7a` (getter construction path) and `0x639d3e42` (first instruction past the logger gate). Any write outside the stack fails the case, and no case writes outside the stack. Each case has a 2000-instruction ceiling and must stop exactly once. At the return sentinel SP and r4..r11 must equal their entry values. No callee return is synthesized and no callee result is constructed: every executed callee is original code. Constructed state is limited to the singleton guard word, the logger gate bytes and the private object chain read by the category getters. The constructed loads are word or byte accesses on aligned bases, and the replayed windows contain no LDM/STM or LDRD/STRD (see ENTRY and EXIT).

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| ENTRY | 18 straight-line wrappers: 9 with format `0x63ea60e9` "[%s][ENTRY]: %s" and 9 with a class format; each calls getter `0x639d3d68`, a category getter, a name leaf and logger `0x63d5ad58`, then returns | 144 | SPEC_READY |
| EXIT | 18 wrappers of the same shape: 9 with format `0x63ea60da` "[%s][EXIT]: %s" and 9 with a class format | 144 | SPEC_READY |
| MC_ASSERT | `0x639d39b8`: nonzero r0 returns with no call; zero r0 calls the getter and the logger with format `0x63f49199`, then returns through the same epilogue | 8 | SPEC_READY |

## Shared callees

Getter `0x639d3d68` (PUSH {r4-r6,lr}). LDR/ADD at `0x639d3d6a`/`0x639d3d6e` give r6 = `0x64386fac`; LDR r3,[r6] at `0x639d3d72`, TST.W #1 at `0x639d3d74` and BNE at `0x639d3d78` go to `0x639d3d96` when bit 0 is set. There LDR/ADD at `0x639d3d96`/`0x639d3d98` give r0 = `0x6438569c` and POP at `0x639d3d9a` returns it. With bit 0 clear, `0x639d3d7a`..`0x639d3d92` pass `0x6438569c` to BL `0x639d3ba4` at `0x639d3d80`, store 1 to `0x64386fac` at `0x639d3d86` and call BL `0x63ab27c4` at `0x639d3d92` before the same return. The image holds 0 at `0x64386fac`; the replay writes 1 as constructed state, and the clear case stops at `0x639d3d7a`. The code after `0x639d3d92` is the guard-set return path, which the other cases replay.

Logger wrapper `0x63d5ad58` (PUSH {r4-r6,lr}) copies its stacked arguments into a new frame, leaves r0..r3 unchanged and calls BL `0x639d3e04` at `0x63d5ad78`, then returns at `0x63d5ad7c`/`0x63d5ad7e`. Logger body `0x639d3e04` (PUSH.W {r4-fp,lr}, SUB.W sp,#0x244) has three gates, each branching to `0x639d3f24` (ADD.W sp,#0x244; POP.W at `0x639d3f28`). The first is LDRB [r0+0x1908] at `0x639d3e12` with BNE at `0x639d3e22` when nonzero. The second is the byte at r0 + 8*(r2+0x300) + 4 (`0x639d3e24`..`0x639d3e2c`), with BEQ at `0x639d3e30` when zero. The third is the byte at r0 + 8*(r2+0x30d) + 4 (`0x639d3e32`..`0x639d3e3c`), with BEQ at `0x639d3e40` when zero. Past the gates, `0x639d3e42` onward calls BLX `0x63ab877c` at `0x639d3e5a` and BL `0x639d3db4` at `0x639d3e72`. That path is not executed here. [E0776](0776-avcam-display-sample-and-raw-geometry.md) ran this logger the same way for SFD_IN_A_SAMPLE ("via the existing singleton guard and logger suppression branch at singleton+0x1908") and graded that tag SPEC_READY. The SFD methods `0x63653994` and `0x636539ec` call the same getter and logger (Phase 0 call edges at `0x636539b0`/`0x636539dc` and `0x63653a28`/`0x63653a60`).

## ENTRY and EXIT

Generic wrappers, for example EXIT `0x6363f174` (PUSH.W {r4-r8,lr}, SUB sp,#0x20). r5 = object, r8 = state index. BL `0x639d3d68` at `0x6363f17e` gives r6 = singleton. LDR r0,[r5] at `0x6363f188` and BL `0x63c19b9c` at `0x6363f18a` give the category r7. BL `0x6363f15c` at `0x6363f194` with (object, index) gives the state name in r0. The stacked arguments are written as follows: [sp] = 2 (`0x6363f198`/`0x6363f19a`); [sp+4] = SXTB of the category (`0x6363f19c`, `0x6363f1a2`); [sp+8] = `0x63ea60c1` "bgm/sfmc_bgm_input_i.cpp" (LDR/ADD `0x6363f19e`/`0x6363f1a6`); [sp+0xc] = 0x52 (`0x6363f1aa`/`0x6363f1ac`); [sp+0x10] = `0x63ea60da` (LDR/ADD `0x6363f1ae`/`0x6363f1b0`). [sp+0x14] is the word at the pointer held in `0x645a21e4`+0x602c (`0x6363f1b4`..`0x6363f1ba`). In the image that pointer is `0x6450eef0` and the word is `0x63ea61c5` "SFD_BGM_INPUT_SM ". [sp+0x18] = the name (`0x6363f1be`). With r1 = 0x57 (`0x6363f1a0`), r2 = 4 (`0x6363f1a4`), r3 = 1 (`0x6363f1bc`) and r0 = singleton (`0x6363f1c0`), BL `0x63d5ad58` at `0x6363f1c2` is followed by ADD sp / POP.W at `0x6363f1c6`/`0x6363f1c8`. The ENTRY twin `0x6363f1dc` is the same with r2 = 2 (`0x6363f202`), line 0x4e (`0x6363f20a`) and format `0x63ea60e9` (LDR/ADD `0x6363f20e`/`0x6363f214`), BL at `0x6363f228` and return at `0x6363f22c`/`0x6363f22e`. The nine generic pairs differ only in their callees, line numbers and file strings, as the replay output lists.

Class wrappers, for example EXIT `0x63677880` (PUSH {r4-r7,lr}, SUB sp,#0x1c): getter at `0x63677888`, LDR r0,[r4] at `0x6367788e` and category BL `0x63c3bc48` at `0x63677890`, name BL `0x636777a4` at `0x6367789a`. Then r3 = 1 (`0x636778a0`) and [sp] = 1 (`0x636778b0`); r1 = 0x57 (`0x636778a2`); [sp+8] = `0x63eb1707` "enc/sfmc_enc_input_audio_i.cpp" (`0x6367789e`/`0x636778a4`); [sp+0xc] = 0x47 (`0x636778a8`); [sp+0x10] = `0x63eb176e` "[INPUT A_I ][EXIT]: %s" (`0x636778ac`/`0x636778b2`); r2 = 3 (`0x636778b6`); [sp+4] = SXTB category (`0x636778ae`/`0x636778b8`); [sp+0x14] = name (`0x636778ba`). BL `0x63d5ad58` at `0x636778be` is followed by return at `0x636778c2`/`0x636778c4`. A capstone decode of each of the 36 bodies up to its POP finds no B, B<cond>, CBZ/CBNZ, IT or TBB/TBH, only the four BL calls. Across all replay windows the decode finds no LDM/STM and no LDRD/STRD.

Leaf callees. Each name leaf (for example `0x6363f15c`) is LDR r3 / LDR r2 / ADD r3,pc / LDR r3,[r3,r2] / LDR.W r0,[r3,r1,LSL #2] / BX lr. It returns word r1 of a table whose address it reads from the image: `0x6450e8d4` for `0x6363f15c`, whose words point to "BGM_IDLE", "BGM_WAIT_OPEN_COMP_AV" and so on. The leaf has no compare, so it does not bound r1. The replay uses indices 0..2. Seventeen of the eighteen category getters load r3 = [r0+off] with off = 0 (eleven getters), 4 (four), 0x29400 or 0x847b0 (one each), then r0 = [r3], and B.W to `0x63c15e4a`, which returns [r0+4]. The getter `0x63c1c5b0` returns 0 (MOVS r0,#0; BX lr). The wrappers then sign-extend the low byte.

Cases per wrapper (8). Four cases have the guard set and gate byte `0x64386fa4` = 1, with category words 0, 0x7f, 0x80 and 0x123456ff and indices 0, 1, 2, 0. Each returns to the sentinel after exactly one logger entry. At that entry r0 = `0x6438569c`, r1 = 0x57, [sp+4] = the sign-extended low byte (0 for the `0x63c1c5b0` users), [sp+0x10] = the tag format and the name slot = table word `index`. Three cases clear byte +0x1908 and set the r2-indexed enable bytes to (0,0), (1,0) and (1,1): the first two return to the sentinel through the gate, and the third stops at `0x639d3e42`. One case clears the guard and stops at `0x639d3d7a` before any logger entry.

Domain note: the file strings name `bgm/`, `dec/` and `enc/` sfmc sources and the class words name SFD state machines (for example "SFD_BGM_INPUT_SM "), so the wrappers serve those state machines; the tags stay in 9R and the owning shard is not established from code.

## MC_ASSERT

`0x639d39b8` (PUSH {r4-r6,lr}; SUB sp,#0x20). r5 = r1 and r6 = r2 (`0x639d39ba`, `0x639d39be`). CBNZ r0 at `0x639d39c2` goes to `0x639d39ee`. On zero, BL `0x639d3d68` at `0x639d39c4`, then: [sp] = 0x12 (`0x639d39c8`/`0x639d39ca`); [sp+4] = 0xffffffff (SUBS r3,#0x13 at `0x639d39cc`, STR at `0x639d39ce`); r1 = 0x68 (`0x639d39d0`); r2 = r4 = 0 (`0x639d39d4`); [sp+0x14] = r5 (`0x639d39d6`); [sp+8] = `0x63f4918a` "lib_assert.cpp" (LDR/ADD `0x639d39d2`/`0x639d39d8`, STR `0x639d39da`); [sp+0xc] = 0x13 (`0x639d39dc`/`0x639d39de`); [sp+0x18] = r6 (`0x639d39e2`); [sp+0x10] = `0x63f49199` (LDR/ADD `0x639d39e0`/`0x639d39e4`, STR `0x639d39e6`); r3 = 6 (`0x639d39e8`). BL `0x63d5ad58` at `0x639d39ea`. The epilogue ADD sp,#0x20 / POP at `0x639d39ee`/`0x639d39f0` is the CBNZ target, so the code after the logger is the code the nonzero path runs. Callers: Phase 0 `call_edge` lists 51 BL sites; a whole-image branch scan (32-bit BL, BLX, B.W and B<cond>.W encodings at every halfword of `0x635c6000..0x63dd6000`) finds those 51 BL and two B.W tail calls, at `0x639dfde2` (in `0x639dfd50`) and `0x639e0d80` (in `0x639e0ce8`), both decoded from their function starts.

Cases (8). r0 = 1, 0x80000000 and 0xffffffff return to the sentinel with no getter or logger entry. r0 = 0 with gate byte set returns after one logger entry with exactly (`0x6438569c`, 0x68, 0, 6) in r0..r3 and stacked words (0x12, 0xffffffff, `0x63f4918a`, 0x13, `0x63f49199`, r1, r2). Three gate cases (enable bytes for r2 = 0: (0,0), (1,0), (1,1)) return, return and stop at `0x639d3e42`. The guard-clear case stops at `0x639d3d7a`.

## Grades

All three tags are SPEC_READY. Every instruction of each wrapper and of `0x639d39b8` runs as original code to the return sentinel, including the code after the logger call, which runs after the original logger returns through its gate. The two stops lie inside callees: the getter's construction path and the logger's transport past its gate. In both, the tag's own code after the call is the same code the other cases replay, so no code of the tag runs only behind a synthesized return. This follows the convention [E0776](0776-avcam-display-sample-and-raw-geometry.md) used for SFD_IN_A_SAMPLE with the same logger and singleton guard. The gate byte and guard word are constructed state that only selects paths; they are not callee results.

## Standalone verification

From the checkout root, run the snippet with a Python that has Unicorn 2.1.4 and pass the path of the locally extracted `av-cam.bin`. It checks the image length and SHA-256 first, then runs all 296 cases. It prints one line per wrapper (36), one line for MC_ASSERT and a final count line.

```sh
python -I - /path/to/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from sys import argv
import unicorn as u
from unicorn import arm_const as a

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, STACK, OBJ, SENT = 0x635c6000, 0x10000000, 0x20000000, 0x30000000
W = lambda addr: unpack_from("<I", data, addr - BASE)[0]
def cstr(addr):
    return data[addr - BASE:data.index(b"\0", addr - BASE)].decode("ascii")

S, GUARD = 0x6438569C, 0x64386FAC       # singleton returned by 0x639d3d68, guard word
SUPP = S + 0x1908                       # byte tested at 0x639d3e12
CONSTRUCT, TRANSPORT = 0x639D3D7A, 0x639D3E42
SHARED = [(0x639D3D68, 0x639D3D7A), (0x639D3D96, 0x639D3D9C),   # getter, guard-set path
          (0x63D5AD58, 0x63D5AD80),                             # logger wrapper
          (0x639D3E04, 0x639D3E42), (0x639D3F24, 0x639D3F2C),   # gate and suppressed return
          (0x63C15E4A, 0x63C15E4E)]                             # shared tail of the u32 getters
CAT = {0x63C19B9C: (8, 0), 0x63C1C5B0: (4, None), 0x63C1F1DC: (8, 0), 0x63C1FD64: (8, 4),
       0x63C23114: (8, 0), 0x63C27B80: (8, 0), 0x63C2E518: (8, 0), 0x63C32BD8: (8, 0),
       0x63C33A20: (8, 4), 0x63C3BC48: (8, 0), 0x63C3D5B6: (8, 0), 0x63C3EA9A: (12, 0x29400),
       0x63C48D88: (8, 0), 0x63C49E3A: (16, 0x847B0), 0x63C4A632: (8, 0), 0x63C4AA90: (8, 0),
       0x63C501F8: (8, 4), 0x63C5735A: (8, 4)}
LEAF_CAT = [(0x6363F15C, 0x63C19B9C), (0x6364334C, 0x63C1C5B0), (0x636459B0, 0x63C1F1DC),
            (0x6364A0D8, 0x63C1FD64), (0x6364E12C, 0x63C23114), (0x63653CF0, 0x63C27B80),
            (0x6365DF9C, 0x63C2E518), (0x63666F68, 0x63C32BD8), (0x6366D410, 0x63C33A20)]
GEN_EXIT = [0x6363F174, 0x63643364, 0x636459C8, 0x6364A0F0, 0x6364E144, 0x63653D08, 0x6365DFB4, 0x63666F80, 0x6366D428]
GEN_ENTRY = [0x6363F1DC, 0x636433CC, 0x63645A30, 0x6364A158, 0x6364E1AC, 0x63653D70, 0x6365E01C, 0x63666FE8, 0x6366D490]
CLS = [(0x63677880, 0x636777A4, 0x63C3BC48, 0x63EB176E), (0x63677948, 0x636777A4, 0x63C3BC48, 0x63EB17AE),
       (0x6367948C, 0x636793B0, 0x63C3D5B6, 0x63EB1DA5), (0x63679554, 0x636793B0, 0x63C3D5B6, 0x63EB1DE5),
       (0x6367B58C, 0x6367B4B0, 0x63C3EA9A, 0x63EB21CE), (0x6367B654, 0x6367B4B0, 0x63C3EA9A, 0x63EB220E),
       (0x6367E3F4, 0x6367E318, 0x63C48D88, 0x63EB27CB), (0x6367E4BC, 0x6367E318, 0x63C48D88, 0x63EB280B),
       (0x63682F90, 0x63682EB4, 0x63C49E3A, 0x63EB2CE9), (0x63683058, 0x63682EB4, 0x63C49E3A, 0x63EB2D29),
       (0x63687140, 0x63687064, 0x63C4A632, 0x63EB3713), (0x63687204, 0x63687064, 0x63C4A632, 0x63EB3751),
       (0x63687940, 0x63687864, 0x63C4AA90, 0x63EB38AA), (0x63687A04, 0x63687864, 0x63C4AA90, 0x63EB38E8),
       (0x636882FC, 0x63688220, 0x63C501F8, 0x63EB3A03), (0x636883C4, 0x63688220, 0x63C501F8, 0x63EB3A43),
       (0x6368FF38, 0x6368FE5C, 0x63C5735A, 0x63EB56C0), (0x63690000, 0x6368FE5C, 0x63C5735A, 0x63EB5700)]
WRAPPERS = ([(e, l, c, 0x63EA60DA, 0x58) for e, (l, c) in zip(GEN_EXIT, LEAF_CAT)] +
            [(e, l, c, 0x63EA60E9, 0x56) for e, (l, c) in zip(GEN_ENTRY, LEAF_CAT)] +
            [(e, l, c, f, 0x46) for e, l, c, f in CLS])

vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
vm.mem_map(BASE, (len(data) + 0xFFF) & ~0xFFF)
vm.mem_write(BASE, data)
vm.mem_map(STACK, 0x10000)
vm.mem_map(OBJ, 0x100000)
st = {}

def on_code(m, pc, size, _):
    if pc in st["bounds"]:
        st["stops"].append((pc, m.reg_read(a.UC_ARM_REG_R0)))
        m.emu_stop()
        return
    assert any(lo <= pc and pc + size <= hi for lo, hi in st["win"]), hex(pc)
    if pc == 0x63D5AD58:
        sp = m.reg_read(a.UC_ARM_REG_SP)
        regs = [m.reg_read(r) for r in (a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2, a.UC_ARM_REG_R3)]
        st["logs"].append(tuple(regs) + unpack_from("<7I", m.mem_read(sp, 28)))

def on_write(m, kind, addr, size, value, _):
    assert STACK <= addr and addr + size <= STACK + 0x10000, hex(addr)

def on_bad(m, kind, addr, size, value, _):
    assert kind == u.UC_MEM_FETCH_UNMAPPED and addr == SENT, hex(addr)
    st["stops"].append((SENT, m.reg_read(a.UC_ARM_REG_R0)))
    return False

vm.hook_add(u.UC_HOOK_CODE, on_code)
vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
vm.hook_add(u.UC_HOOK_MEM_INVALID, on_bad)
CALLEE_SAVED = [getattr(a, "UC_ARM_REG_R%d" % i) for i in range(4, 12)]

def run(entry, win, args, guard, supp, e1=0, e2=0, en_r2=0):
    vm.mem_write(STACK, bytes(0x10000))
    vm.mem_write(GUARD, pack("<I", guard))
    vm.mem_write(SUPP, bytes([supp]))
    for r2 in (0, 2, 3, 4):   # enable bytes of every r2 used here; one pair is set per case
        vm.mem_write(S + 8 * (r2 + 0x300) + 4, bytes([e1 if r2 == en_r2 else 0]))
        vm.mem_write(S + 8 * (r2 + 0x30D) + 4, bytes([e2 if r2 == en_r2 else 0]))
    st.update(win=win + SHARED, bounds={CONSTRUCT, TRANSPORT}, stops=[], logs=[])
    for reg, val in zip((a.UC_ARM_REG_R0, a.UC_ARM_REG_R1, a.UC_ARM_REG_R2), args):
        vm.reg_write(reg, val)
    for i, reg in enumerate(CALLEE_SAVED):
        vm.reg_write(reg, 0x4A000000 + i)
    vm.reg_write(a.UC_ARM_REG_SP, STACK + 0x8000)
    vm.reg_write(a.UC_ARM_REG_LR, SENT | 1)
    try:
        vm.emu_start(entry | 1, 0, count=2000)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    assert len(st["stops"]) == 1, st["stops"]
    stop = st["stops"][0][0]
    if stop == SENT:
        assert vm.reg_read(a.UC_ARM_REG_SP) == STACK + 0x8000
        assert [vm.reg_read(r) for r in CALLEE_SAVED] == [0x4A000000 + i for i in range(8)]
    return stop, st["logs"]

total = 0
for entry, leaf, cat, fmt, length in WRAPPERS:
    clen, off = CAT[cat]
    win = [(entry, entry + length), (leaf, leaf + 0xE), (cat, cat + clen)]
    # leaf: ldr r3,[pc,#0xc]; ldr r2,[pc,#0x10]; add r3,pc; ldr r3,[r3,r2]; ldr.w r0,[r3,r1,lsl #2]; bx lr
    assert leaf % 4 == 0 and W(leaf) & 0xFFFF == 0x4B03 and W(leaf + 2) & 0xFFFF == 0x4A04
    table = W(W(leaf + 0x10) + leaf + 8 + W(leaf + 0x14))
    r2seen = set()
    for i, catword in enumerate((0x00000000, 0x0000007F, 0x00000080, 0x123456FF)):
        index = i % 3
        vm.mem_write(OBJ, pack("<I", OBJ + 0x1000))
        if off is not None:
            vm.mem_write(OBJ + 0x1000 + off, pack("<I", OBJ + 0x2000))
            vm.mem_write(OBJ + 0x2000, pack("<I", OBJ + 0x3000))
            vm.mem_write(OBJ + 0x3004, pack("<I", catword))
        stop, logs = run(entry, win, (OBJ, index), guard=1, supp=1)
        assert stop == SENT and len(logs) == 1
        r0, r1, r2, r3, s0, s1, s2, s3, s4, s5, s6 = logs[0]
        expcat = 0 if off is None else ((catword & 0xFF) ^ 0x80) - 0x80
        name = W(table + 4 * index)
        assert r0 == S and r1 == 0x57 and s1 == expcat & 0xFFFFFFFF
        if fmt in (0x63EA60DA, 0x63EA60E9):
            assert s4 == fmt and s6 == name
        else:
            assert s4 == fmt and s5 == name
        r2seen.add(r2)
        total += 1
    (r2,) = r2seen
    for e1, e2, want in ((0, 0, SENT), (1, 0, SENT), (1, 1, TRANSPORT)):
        stop, logs = run(entry, win, (OBJ, 0), guard=1, supp=0, e1=e1, e2=e2, en_r2=r2)
        assert stop == want and len(logs) == 1
        total += 1
    stop, logs = run(entry, win, (OBJ, 0), guard=0, supp=1)
    assert stop == CONSTRUCT and logs == []
    total += 1
    extra = " arg5=%#x:%s" % (s5, cstr(s5).strip()) if fmt in (0x63EA60DA, 0x63EA60E9) else ""
    print("%#x %-24s r2=%d r3=%d arg0=%d line=%#x file=%s table=%#x name0=%s%s" % (
        entry, cstr(fmt), r2, r3, s0, s3, cstr(s2), table, cstr(W(table)), extra))

ASSERT_WIN = [(0x639D39B8, 0x639D39F2)]
for cond in (1, 0x80000000, 0xFFFFFFFF):
    stop, logs = run(0x639D39B8, ASSERT_WIN, (cond, 0x11111111, 0x22222222), guard=1, supp=1)
    assert stop == SENT and logs == []
    total += 1
stop, logs = run(0x639D39B8, ASSERT_WIN, (0, 0x11111111, 0x22222222), guard=1, supp=1)
assert stop == SENT and logs == [(S, 0x68, 0, 6, 0x12, 0xFFFFFFFF, 0x63F4918A, 0x13, 0x63F49199, 0x11111111, 0x22222222)]
total += 1
for e1, e2, want in ((0, 0, SENT), (1, 0, SENT), (1, 1, TRANSPORT)):
    stop, logs = run(0x639D39B8, ASSERT_WIN, (0, 7, 9), guard=1, supp=0, e1=e1, e2=e2, en_r2=0)
    assert stop == want and len(logs) == 1
    total += 1
stop, logs = run(0x639D39B8, ASSERT_WIN, (0, 7, 9), guard=0, supp=1)
assert stop == CONSTRUCT and logs == []
total += 1
print("MC_ASSERT 0x639d39b8: nonzero returns without call; zero logs %s file=%s line=0x13" % (
    cstr(0x63F49199), cstr(0x63F4918A)))
print("cases", total)
PYTHON
```

## Receipts

Two consecutive runs of the snippet (saved as a file in a scratch directory outside the repository, SHA-256 `3e7f5254a18753339a075ab83b027b6e46753c49fd03d9502fff9c38e0082e92` for the snippet plus its trailing newline, run as `python -I replay.py <av-cam.bin>`) exited 0 and produced byte-identical stdout of 38 lines, SHA-256 `579f924e5b53b952a34f578118f0c59c065487cb0c8a05ada8f91cab00f9990e`, ending with `cases 296`. Negative controls: removing the window `0x63c15e4a`..`0x63c15e4e` fails at fetch `0x63c15e4a`; narrowing the write range to the top 16 bytes of the stack fails at write `0x10007fe8`; comparing the stacked category without the 32-bit mask fails the category assertion.

## Assumptions

- Unicorn executes these Thumb-2 instructions as ARMv7 does. The paths use only PUSH/POP on an 8-byte-aligned SP and word or byte loads and stores on aligned constructed bases.
- The image bytes at `0x6450eef0`, the name tables and the GOT words are the values present at run time. The replay reads them from the packaged image, and their run-time values are not established.

## Not established

What the run-time callers pass as object and state index. Which class name each generic wrapper reads at run time. The table lengths: the leaf does not bound r1. What `0x639d3ba4` and `0x63ab27c4` do on the construction path. The logger transport past `0x639d3e42`. What the stacked constants (2 or 1, 0x12, 0xffffffff) and r1/r3 (0x57 or 0x68, 1 or 6) mean to the logger. The meaning of the enable bytes at r0 + 8*(r2+0x300) + 4 and r0 + 8*(r2+0x30d) + 4. Who sets the gate byte `0x64386fa4` on the camera. Whether references exist in forms the scan above does not cover.
