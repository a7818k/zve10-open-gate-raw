# E1964 - ORIL entry(main) contract

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or network access. This record specifies S1A ABI item `vector-1`, header entry(main) at `0x635c6058`. It extends [E0765](0765-oril-header-loader-roles.md), which verified the entry and the first phase report only. The callers and their register state at this entry come from E1908 (liro.ko `tsk_entry_2nd` and the resume body `0x63c01d54`, open PR branch `avcam/abi-resume-handshake`), whose replay declared entry(main) a boundary. This record covers the other side of that boundary.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha3/av-cam.bin` (flat ORIL, VA `0x635c6000`) | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `nflasha15/kmod/liro.ko` (only for one slot name and one listing search) | 65,276 | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |

Tools: Python 3.14.5, Unicorn 2.1.4, and capstone through `tools.research.bl_disasm`. Apple LLVM 17 `objdump` was used for the liro.ko listing and relocations. Map-first: `knowledge_map query 0x635dc9f4` returns no entry, and the qemu-a6400 area cites E1907 and E0765 for the ORIL entries. The Phase 0 SQLite index was read for function rows, call edges and literal references. All instruction addresses below were decoded from the start of their function (`0x635c6058` ARM, `0x635dc9f4`, `0x635c60a8` ARM, `0x635dcbbc`, `0x63c01dd8`, `0x635dcd1c`, `0x635dc770`).

## 1. Static path

### Wrapper and body

The ARM wrapper executes `push {r4-r12, lr}` (`0x635c6058`), `blx 0x635dc9f4` (`0x635c605c`), `pop {r4-r12, lr}` (`0x635c6060`) and `bx lr` (`0x635c6064`).

The Thumb body `0x635dc9f4` (Phase 0 row: 148 bytes, literal pool included):

1. `push {r0, r1, r2, r4, r5, r6, r7, lr}` (`0x635dc9f4`), a 0x20-byte frame. The slots of r0 and r1 become two locals at SP and SP+4. The incoming r2 stays in the slot at SP+8.
2. r0 = 2 (`0x635dc9f6`), r1 = 0xc6 (`0x635dc9f8`), `bl 0x635dc770` (`0x635dc9fc`): the first phase report.
3. PIC address formation. r4 = literal `0x00fc57de` (from `0x635dca6c`, loaded at `0x635dc9fa`) + (`0x635dca02` + 4) by `add r4, pc` at `0x635dca02` = `0x645a21e4`, the GOT base (the same base the service thunks use, E1907). r3 = literal `0x008a6354` (from `0x635dca70`, loaded at `0x635dca00`) + (`0x635dca06` + 4) by `add r3, pc` at `0x635dca06` = `0x63e82d5e`. That address holds the five bytes `68 6f 67 65 00`, the NUL-terminated ASCII string `hoge`. r3 is stored into both locals (`0x635dca08` to SP+4, `0x635dca0a` to SP).
4. `blx 0x635c60a8` (`0x635dca0c`). This ARM helper loads r0 from the word at `0x635c68e4` (`0x635c60a8`), sets r1 = r0 + 0x100 (`0x635c60ac`) and returns with `bx lr` (`0x635c60b0`). The file word at `0x635c68e4` is 0.
5. First array. r7 = `[GOT+0xa534]` (literal at `0x635dca74`, loaded at `0x635dca10`, word load at `0x635dca12`) and r6 = `[GOT+0x1d6c]` (literal at `0x635dca78`, loaded at `0x635dca14`, word load at `0x635dca16`). r7 = (r7 - r6) >> 2 (`0x635dca18`, `0x635dca1a`), r5 = 0 (`0x635dca04`). The loop `0x635dca1e..0x635dca2e` loads the next word with `ldr r3, [r6], #4`, sets r0 = 1, r1 = SP+4, r2 = SP, calls `blx r3` (`0x635dca28`), increments r5 and repeats while r5 < r7 (unsigned `blo` at `0x635dca2e`; the first test is at `0x635dca2c` through the branch at `0x635dca1c`).
6. Second array, same shape. r7 = `[GOT+0x64b8]` (literal `0x635dca7c`, `0x635dca30`/`0x635dca34`), r6 = `[GOT+0x689c]` (literal `0x635dca80`, `0x635dca36`/`0x635dca38`), r5 = 0 (`0x635dca32`). The loop `0x635dca40..0x635dca50` calls `blx r3` at `0x635dca4a` with r0 = 1, r1 = SP+4, r2 = SP.
7. r3 = `[GOT+0x2774]` (literal `0x635dca84`, `0x635dca52`/`0x635dca56`), r2 = 0 (`0x635dca54`), `str r2, [r3]` (`0x635dca58`).
8. `bl 0x635dcbbc` (`0x635dca5a`), then `bl 0x63c01dd8` (`0x635dca5e`).
9. r0 = 0x12 (`0x635dca62`), r1 = 0xe5 (`0x635dca64`), `bl 0x635dc770` (`0x635dca66`): the second phase report.
10. `pop {r1, r2, r3, r4, r5, r6, r7, pc}` (`0x635dca6a`). r0 keeps the second report's status. r1 and r2 receive the two locals, r3 the incoming r2.

### GOT words and arrays (file values)

| GOT word | Role | Value |
| --- | --- | --- |
| `0x645ac718` (GOT+0xa534) | first array end | `0x63dca700` |
| `0x645a3f50` (GOT+0x1d6c) | first array start | `0x63dca700` |
| `0x645a869c` (GOT+0x64b8) | second array end | `0x63dcb0e0` |
| `0x645a8a80` (GOT+0x689c) | second array start | `0x63dca700` |
| `0x645a4958` (GOT+0x2774) | cleared word address | `0x635c60a4` |

The first array is empty in this image: its start and end are both `0x63dca700`. The second array covers `0x63dca700..0x63dcb0df`, 632 words. All 632 are odd (Thumb targets) and distinct. They range from `0x635de465` to `0x63cfc661`. The first entry is `0x635de465` and the last is `0x63bf96b9`. The SHA-256 of the comma-joined lowercase hex list of the 632 targets with bit 0 cleared (`0x635de464,...`) is `3488ec8774cc4b62ec379dc516785107eaab1cf48e719913406315cc83a06cb3`. The four words after the array are zero. The cleared word `0x635c60a4` is file offset 0xa4, between header leaf `func3` (`0x635c60a0`) and the helper `0x635c60a8`. Its file value is 0.

Inference, not established: the shape (an empty first array then a second array, each entry called with r0 = 1, r1 pointing at a slot that holds a pointer to `hoge`, r2 pointing at a second slot) matches a C runtime startup that runs pre-init and init arrays with argc = 1, argv and envp. Nothing here shows what the 632 functions do.

### Callees seen statically (declared boundaries in the replay)

- `0x635dcbbc` writes r1 (literal load at `0x635dcbbc`) and r0 (`ldr r0, [r1]` at `0x635dcbc6`) before reading either. Phase 0 has no function row at `0x635dcbbc`: its row `0x635dcafc` (194 bytes) ends at `0x635dcbbe`. The Phase 0 call edge from site `0x635dca5a` names `0x635dcbbc` as callee. E1906 (section 3) states that this routine registers the 94 IRQ records of `0x64504188` through def_inh (wrapper `0x635dd2d0`, service +0x158). This record does not replay it.
- `0x63c01dd8` is `push {r3, lr}`, r0 = 1 (`0x63c01dda`), `bl 0x635dcd1c` (`0x63c01ddc`), r0 = 0 (`0x63c01de0`), `pop {r3, pc}` (`0x63c01de2`). `0x635dcd1c` is a service thunk: it reads `[GOT+0x6914]` (the image base `0x635c6000`), header +0x14 and descriptor +0x34 (`0x635dcd1e..0x635dcd28`) and calls it with `blx r3` (`0x635dcd2a`). Descriptor +0x34 is service-table slot +0x10, and liro.ko `.rel.init.data` offset 0x10 is `R_ARM_ABS32 act_tsk`. This routine was not replayed either.

### Reference scans

A whole-image scan of `av-cam.bin` (script under Reproduction) used these methods: Thumb-2 BL/BLX/B.W at every halfword, ARM B/BL/BLX at every word, aligned data words equal to the target or target|1, Thumb MOVW/MOVT pairs within 8 halfwords, PIC pairs (a 16-bit LDR literal or LDR.W literal followed within 40 halfwords by `add rd, pc` on the same register), and PC-relative literal loads (Thumb 16-bit, Thumb LDR.W, ARM LDR) whose literal equals a listed value. Results:

| Value | References found |
| --- | --- |
| `0x635c6058` | header word `0x635c6010` (+0x10), literal `0x635c68e0` loaded by the entry(pre) wrapper at `0x635c6050` |
| `0x635dc9f4` | ARM BLX `0x635c605c` (wrapper), Thumb BL `0x63c01d60` (resume body) |
| `0x635c60a8` | Thumb BLX `0x635dca0c` only |
| `0x635dcbbc` | Thumb BL `0x635dca5a` only |
| `0x63c01dd8` | Thumb BL `0x635dca5e` only |
| `0x635c60a4` | data word `0x645a4958` (the GOT word) only |
| `0x63dca700` | data words `0x645a3f50`, `0x645a8a80`, `0x645ac718` (the three GOT words) only |
| `0x63dcb0e0` | data word `0x645a869c` only |
| `0x63e82d5e` | PIC pair `0x635dca00`/`0x635dca06` only |
| `0x635c68e4` | none as a data word, MOVW/MOVT pair or PIC result (the helper reads it through its own PC-relative literal load) |
| GOT offsets `0x2774`, `0xa534`, `0x1d6c`, `0x64b8`, `0x689c` | one PC-relative literal load each: `0x635dca52`, `0x635dca10`, `0x635dca14`, `0x635dca30`, `0x635dca36` |

The Phase 0 `literal_ref` table lists the value 0x2774 for function `0x635dc9f4` only. GOT accesses that form the offset another way (for example `add.w` of a partial offset followed by an immediate-offset load) were not scanned. So no other reader or writer of the GOT word `0x645a4958`, of the cleared word `0x635c60a4` or of the array bounds was found by these methods. That is not proof that none exists. In the liro.ko `objdump -d` listing, no load or store uses the immediate offset 0xa4 from a non-PC base register (two PC-relative literal loads use `#0xa4`, at `.init.text+0x7c` and `.exit.text+0x108`). Register-offset accesses were not examined.

## 2. Replay

`e1914_replay.py` (under Reproduction) maps the image at `0x635c6000` and runs original instructions from the wrapper (or the body) to a sentinel return address. It runs the wrapper, the body, the helper `0x635c60a8`, the shared logger `0x635dc770` and its service thunks. Fixtures:

- **Service table.** All 209 slots at `0x635c60d8` point to ARM `bx lr` stubs (liro.ko installs real functions there, E1908). A hook scripts each return using the six logger scenarios A-F of E1908 (primary path, send failure with fallback, first allocation failure, both allocations failing, sync-direct failure with and without its write). It overwrites r1-r3 and r12.
- **Callbacks.** Every target of either array, as the GOT words name them at run start, is a declared boundary. A code hook records r0-r2, SP, LR, the state and the words at r1, r1+4, r2, r2+4, r2+8. It then sets a scripted r0, overwrites r1-r3 and r12 and returns to LR.
- **Callees.** `0x635dcbbc` and `0x63c01dd8` are declared boundaries. The hook records the state and the word `0x635c60a4`, sets a scripted r0 and overwrites r1-r3 and r12, or r1-r12 in one variant.
- **Registers and stack.** Two seeded register files (`seed + 0x01010101*i` for r0-r12, seeds `0x11110000` and `0x7eed0000`), SP `0x7e001f00`, LR `0x7b000000` (ARM) or `0x7b000001` (Thumb).

Runs (156, all reached the sentinel with no fault and no unmapped access):

- 144 wrapper runs: all 36 pairs of logger scenarios (first report, second report) x two LR parities x two seeds.
- 4 body runs entered in Thumb state with a Thumb LR, as the resume body's BL does (pairs AA and DB, two seeds).
- 8 variants of the AA wrapper run: callbacks return `0xffffffff`; callbacks return `0x3000 + index`; callbacks write `0xa1000000|n` to `[r1]` and `0xa2000000|n` to `[r2]`; the callees return `0xdead0001`/`0xdead0002` and overwrite r1-r12; three fixture entries placed in the first array (GOT words `0x645a3f50`/`0x645ac718` set to a fixture array of three Thumb targets); the second array made empty (GOT word `0x645a869c` set to `0x63dca700`), once with the file word at `0x635c68e4` and once with `0x11110000` there; and the word `0x635c60a4` preset to `0x5a5a5a5a`.

### Observations

- **Order.** In every wrapper and body run the events were: first logger call with (2, 0xc6) and its services, the helper `0x635c60a8`, the 632 second-array callbacks in array order (target-sequence hash equal to the static hash above), the store of 0 to `0x635c60a4`, `0x635dcbbc`, `0x63c01dd8`, second logger call with (0x12, 0xe5) and its services, return. With three fixture entries in the first array, those three ran first, in array order, with LR `0x635dca2b`, followed by the same 632 second-array calls with LR `0x635dca4d`.
- **Callback arguments.** Every callback was entered in Thumb state with r0 = 1, r1 = SP+4, r2 = SP and LR `0x635dca4d` (second array). SP was 0x48 below the wrapper's entry SP, or 0x20 below the body's. At the first callback, `[r1]` = `[r2]` = `[r2+4]` = `0x63e82d5e` (`hoge`), and `[r1+4]` = `[r2+8]` = the incoming r2. Callback return values were never used by the next callback or by the loop: both return-value variants produced the same callback sequence, services, messages, memory writes and final registers as the baseline. The only visible effect of the return value is r0 at `0x635dcbbc` (next item). When callbacks overwrote `[r1]` and `[r2]`, the next callbacks still received the same r1 and r2 addresses and r0 = 1, and saw the overwritten words. The wrapper returned r1 = the last value written to `[r2]` (`0xa2000277`) and r2 = the last value written to `[r1]` (`0xa1000277`).
- **The helper.** `0x635c60a8` was entered in ARM state (LR `0x635dca11`) with r0 = the first report's status and r1 = 2. It returned r0 = `[0x635c68e4]` and r1 = r0 + 0x100. Neither reached any later call while the second array was non-empty. With both arrays empty, `0x635dcbbc` received r0 = 0 and r1 = 0x100 (file word), or r0 = `0x11110000` and r1 = `0x11110100` (fixture word).
- **The cleared word.** Preset to `0x5a5a5a5a`, the word `0x635c60a4` still held it at the first and last callback and was 0 at both callees and at return. The only write to it was the 4-byte store at `0x635dca58`.
- **Callee entry.** `0x635dcbbc` was entered in Thumb state with LR `0x635dca5f`, SP 0x48 below the wrapper entry SP, r0 = the last callback's r0, r1 = the last callback's r1, r2 = 0 and r3 = `0x635c60a4`. `0x63c01dd8` was entered in Thumb state with LR `0x635dca63`, the same SP, and r0-r3 as `0x635dcbbc` returned them. Neither callee's return value or r1-r12 changed anything that followed: with r0 = `0xdead0001`/`0xdead0002` and r1-r12 overwritten, the second report and the wrapper return were unchanged.
- **Phase records.** The logger wrote the 12-byte record at `0x64504130` twice (byte stores `0x635dc77a`, `0x635dc77e`, `0x635dc784`, `0x635dc786`, word stores `0x635dc780`, `0x635dc788`). The values were (1, 0, 2, 0, 0xc6, 0) and then (1, 0, 0x12, 0, 0xe5, 0). On the primary path the two messages to queue `0x8f013a` carried these records at message +0x18. Service sequences per report matched the E1908 scenario table.
- **Return.** The wrapper returned r0 = the second report's status: 0 for scenarios A, C, E and F, `0x55` (the `osal_free_msg` result) for B, and `0xfffffc16` (the second allocation's error) for D. r1 = r2 = `0x63e82d5e` and r3 = the incoming r2 when no callback writes its slots. r4-r12, SP and LR equalled their entry values in all 144 wrapper runs, and the final state followed LR bit 0. The body entered directly also restored r4-r11 and SP, returned the same r0-r3, and left LR holding the return address of the second report's last service-thunk call (`0x635dd3fb` or `0x635dd4db`). The resume body does not use LR or r0-r3 after this call (E1908).
- **Memory.** Writes outside the stack and the fixture message buffers: the phase record (twice) and the word `0x635c60a4`. Reads in the image: header +0x14 (`0x635c6014`), the five service slots `0x635c6288`, `0x635c628c`, `0x635c6290`, `0x635c62a4`, `0x635c62a8`, the helper word `0x635c68e4`, the logger literals `0x635dc75c`, `0x635dc76c`, `0x635dc804..0x635dc80c`, entry(main)'s pool `0x635dca6c..0x635dca84`, the thunk literals at `0x635dd3fc`, `0x635dd400`, `0x635dd418`, `0x635dd41c`, `0x635dd434`, `0x635dd438`, `0x635dd4c0`, `0x635dd4c4`, `0x635dd4dc`, `0x635dd4e0`, the 632 array words, the record `0x64504130..0x6450413b`, the five GOT words above and the GOT word `0x645a8af8`.
- **Stack.** Up to 0x98 bytes below the wrapper's entry SP (0x70 for pair DD). entry(main)'s own frames are 0x48 (wrapper 0x28 + body 0x20). Callback and callee use is not included.
- **Repeatability.** Within the 144 wrapper runs, callback count and sequence, callee entry SP/LR, the cleared word and the final record were identical. They differed only in the scripted services, the seeded registers passed through and the LR parity.

## 3. Contract

- **Entry.** Header +0x10, ARM state. liro.ko enters it with r0 = 0 and the resume body enters `0x635dc9f4` directly in Thumb state (E1908). No incoming register is read: r0 and r1 are written at `0x635dc9f6`/`0x635dc9f8` before any read, r3 at `0x635dca00`, and r2 is only saved and returned in r3.
- **Order and globals.** (1) phase report (2, 0xc6); (2) call the ARM helper `0x635c60a8`, whose result is discarded unless both arrays are empty; (3) call each word of the array `[GOT+0x1d6c]..[GOT+0xa534]` in order (empty in this image); (4) call each word of `[GOT+0x689c]..[GOT+0x64b8]` in order (632 Thumb targets at `0x63dca700`); (5) store 0 to the word named by `[GOT+0x2774]` (`0x635c60a4`); (6) `0x635dcbbc`; (7) `0x63c01dd8`; (8) phase report (0x12, 0xe5).
- **Callback convention.** r0 = 1, r1 = SP+4, r2 = SP, LR = `0x635dca2b` (first array) or `0x635dca4d` (second array), Thumb or ARM per target bit 0. Each array's bounds are read once before its loop and each entry is read just before its call. A callback must preserve r4-r7 (r4 is the GOT base used again at `0x635dca12..0x635dca56`, r5-r7 are the loop index, pointer and count), SP and the stack above SP. It may change `[SP]`, `[SP+4]` and `[SP+8]`, which come back only as the returned r1, r2 and r3. Return values are ignored except for the last one, which reaches `0x635dcbbc` in r0.
- **Return.** r0 = the second report's status. r1 = `[SP]` and r2 = `[SP+4]` (both `0x63e82d5e` unless a callback changed them), r3 = `[SP+8]` (the incoming r2 unless changed). The wrapper restores r4-r12 and LR and returns with `bx lr`, so the state follows LR bit 0. The body restores r4-r7 itself and relies on callees for r8-r11 (AAPCS). liro.ko ignores the result (E1908), and so does the resume body.
- **Memory.** Writes: the phase record at `0x64504130` (twice) and the word `0x635c60a4`, plus whatever the services, callbacks and callees write. Reads: as listed under Observations.
- **Stack.** 0x48 bytes for the two frames, up to 0x98 bytes with the logger, plus callback, callee and service use.

## Assumptions

- The GOT words, the 632 array words and the word at `0x635c68e4` hold their file values when entry(main) runs. liro.ko writes only `0x635c60d8..0x635c641b` before entry(main) on the paths E1908 replayed. entry(pre) zero-fills `0x6403a000..0x644d1a25` and writes its RW copy at `0x645acf00` and above, and suspend restores `0x644d3380..0x645a21e3` (E1907). None of these ranges contains the GOT words, the array or `0x635c68e4`. Whether other entry(pre) code (for example its shared table setup) writes them was not checked.
- Callbacks, `0x635dcbbc` and `0x63c01dd8` follow AAPCS: they preserve r4-r11 and SP and do not write the GOT words or the array entries not yet called. The boundary hooks are fixtures, not models of those functions.
- The service table holds fixture stubs, and the service returns were scripted only to select logger branches, as in E1908.
- The replay does not model CPU mode, interrupts, caches or other threads running during the callbacks.

## Failures and limits

- None of the 156 runs faulted or stopped early. No receipt was discarded.
- The 632 callbacks and the two callees were not executed. Their effects on memory, the services they call and whether they return at all are outside this record. In particular, if `0x63c01dd8`'s `act_tsk` call or any callback never returns, the second report and the return described here do not happen.

## Not established

- What the 632 second-array functions do, and whether the first array is non-empty in any other build.
- What `0x635dcbbc` and `0x63c01dd8` do beyond the static instructions quoted above (the IRQ registration is from E1906, the `act_tsk` slot name from liro.ko relocations).
- The purpose of the word `0x635c60a4` and of the helper `0x635c60a8` and its word `0x635c68e4`. No other reference to any of them was found by the scan methods listed. GOT offsets formed other ways and liro.ko register-offset accesses were not examined.
- The consumers of the phase record and of the report messages (as in E1908).
- Whether the image state when the resume body calls entry(main) matches the state at boot, and so whether the 632 callbacks behave the same on both paths.

## Next boundary

The second-array callbacks at `0x63dca700` (632 Thumb functions), `0x635dcbbc` (IRQ and object registration) and `0x63c01dd8` (`act_tsk(1)` through `0x635dcd1c`).

## Reproduction

Set `image` to the extracted `av-cam.bin`. The listings come from:

```sh
python -m tools.research.bl_disasm dis 0x635c6058 0x10 --arm --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dc9f4 0x94 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635c60a8 0xc --arm --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dcbbc 0x10 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x63c01dd8 0xc --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dcd1c 0x14 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dc770 0x92 --base 0x635c6000 --file "$image"
objdump -r -j .init.data "$module"    # liro.ko slot names; offset 0x10 is act_tsk
```

The replay and the scan read the image from a path the reader supplies and check its SHA-256. Two complete replay runs produced byte-identical receipts with SHA-256 `5cf501b13d1ca34893ed913460e86329652313b315d71535fdadeb1e72a9beec` (about 5 s each). The scan takes about a minute.

```sh
python -I e1914_replay.py "$image" > e1914-1.json
python -I e1914_replay.py "$image" > e1914-2.json
cmp e1914-1.json e1914-2.json
python -I e1914_scan.py "$image"
```

### e1914_replay.py

```python
"""E1964 replay: ORIL entry(main), ARM wrapper 0x635c6058 and Thumb body 0x635dc9f4.

Usage: python -I e1914_replay.py <av-cam.bin> > receipt.json

Original instructions only: av-cam.bin at 0x635c6000 (the wrapper, the body, the
ARM helper 0x635c60a8, the shared phase logger 0x635dc770 and its service thunks).
Declared boundaries (a code hook records the state, sets a scripted r0, overwrites
scratch registers and returns to LR): every callback-array target, 0x635dcbbc and
0x63c01dd8. Fixtures: the 209-slot service table at 0x635c60d8 (each slot points to an
ARM `bx lr` stub whose hook scripts the return, as in E1908), stack, register seeds,
and the named array/GOT overrides of the branch-coverage runs.
"""
import hashlib, json, struct, sys
from unicorn import (Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE,
                     UC_HOOK_MEM_READ, UC_HOOK_MEM_UNMAPPED)
from unicorn.arm_const import *

SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
IMG, IMG_END = 0x635C6000, 0x64700000
SENT, SVCSTUB, HEAP, FIXARR = 0x7B000000, 0x70000000, 0x72000000, 0x74000000
STK_LO, STACK_TOP = 0x7E000000, 0x7E001F00
WRAP, BODY, HELPER, LOGGER_FN = 0x635C6058, 0x635DC9F4, 0x635C60A8, 0x635DC770
CBS_CALLEE, START_CALLEE = 0x635DCBBC, 0x63C01DD8
GOT = 0x645A21E4
G_A1_END, G_A1_START, G_A2_END, G_A2_START, G_FLAG = (GOT + 0xA534, GOT + 0x1D6C, GOT + 0x64B8,
                                                      GOT + 0x689C, GOT + 0x2774)
PHASE = 0x64504130
REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4, UC_ARM_REG_R5,
        UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11,
        UC_ARM_REG_R12]
SVC_NAMES = {0x1b0: "osal_snd_msg", 0x1b4: "osal_snd_sync_msg", 0x1b8: "osal_snd_sync_direct",
             0x1cc: "osal_valloc_msg_wait", 0x1d0: "osal_free_msg"}
E = -0x3E9
LOGGER = {   # service returns for one logger call (same scenarios as E1908)
    "A": {"valloc": [0], "direct": 0, "osal_snd_msg": 0},
    "B": {"valloc": [0, 0], "direct": 0, "osal_snd_msg": E, "osal_snd_sync_msg": 0x77, "osal_free_msg": 0x55},
    "C": {"valloc": [E, 0], "direct": 0, "osal_snd_sync_msg": 0, "osal_free_msg": 0},
    "D": {"valloc": [E, E - 1], "direct": 0},
    "E": {"valloc": [0], "direct": E, "osal_snd_msg": 0},
    "F": {"valloc": [0], "direct": E, "direct_write": False, "osal_snd_msg": 0}}
EXPECT_R0 = {"A": 0, "B": 0x55, "C": 0, "D": (E - 1) & 0xFFFFFFFF, "E": 0, "F": 0}


def w32(b, a): return struct.unpack_from("<I", b, a - IMG)[0]


class Run:
    def __init__(self, img, s1, s2, cb_mode, callee_clobber=4, cb_ret=0, callee_ret=(0, 0), patch=None):
        uc = self.uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        uc.mem_map(IMG, IMG_END - IMG); uc.mem_write(IMG, img)
        for a in (SENT, SVCSTUB, FIXARR): uc.mem_map(a, 0x1000)
        uc.mem_map(HEAP, 0x10000)
        uc.mem_map(STK_LO, 0x2000); uc.mem_write(STK_LO, b"\x5a" * 0x2000)
        for i in range(209):                     # service table fixture (liro.ko installs it, E1908)
            uc.mem_write(IMG + 0xD8 + 4 * i, struct.pack("<I", SVCSTUB + 4 * i))
            uc.mem_write(SVCSTUB + 4 * i, struct.pack("<I", 0xE12FFF1E))
        for a, v in (patch or {}).items(): uc.mem_write(a, struct.pack("<I", v))
        self.scen = [LOGGER[s1], LOGGER[s2]]; self.logger_no = -1; self.valloc_k = 0
        self.cb_mode, self.cb_ret, self.callee_clobber, self.callee_ret = cb_mode, cb_ret, callee_clobber, callee_ret
        # callback targets = union of the arrays as the GOT words name them now (after patches)
        mem = lambda a: struct.unpack("<I", uc.mem_read(a, 4))[0]
        self.targets = set()
        for s, e in ((G_A1_START, G_A1_END), (G_A2_START, G_A2_END)):
            for a in range(mem(s), mem(e), 4): self.targets.add(mem(a) & ~1)
        assert not self.targets & {WRAP, BODY, HELPER, LOGGER_FN, CBS_CALLEE, START_CALLEE}
        assert all(not (LOGGER_FN <= t < LOGGER_FN + 0xA0) for t in self.targets)
        self.events, self.writes, self.reads, self.ncb = [], [], set(), 0
        self.minsp = STACK_TOP; self.stop = None
        uc.hook_add(UC_HOOK_CODE, self.code)
        uc.hook_add(UC_HOOK_MEM_WRITE, self.wr)
        uc.hook_add(UC_HOOK_MEM_READ, self.rd)
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self.unm)

    def regs(self): return [self.uc.reg_read(r) for r in REGS]
    def m32(self, a): return struct.unpack("<I", self.uc.mem_read(a, 4))[0]
    def st(self):
        uc = self.uc
        return {"r": [hex(x) for x in self.regs()], "sp_below_entry": hex(self.sp0 - uc.reg_read(UC_ARM_REG_SP)),
                "lr": hex(uc.reg_read(UC_ARM_REG_LR)), "thumb": bool(uc.reg_read(UC_ARM_REG_CPSR) & 0x20)}
    def ret_to_lr(self, r0, clobber, tag):
        uc = self.uc
        uc.reg_write(UC_ARM_REG_R0, r0 & 0xFFFFFFFF)
        for i, rr in enumerate(REGS[1:clobber]): uc.reg_write(rr, tag | (i + 1))
        if clobber <= 4: uc.reg_write(UC_ARM_REG_R12, tag | 0xC)          # AAPCS scratch
        uc.reg_write(UC_ARM_REG_PC, uc.reg_read(UC_ARM_REG_LR))           # bit 0 selects the state

    def code(self, uc, addr, size, _):
        sp = uc.reg_read(UC_ARM_REG_SP)
        if STK_LO <= sp <= STACK_TOP: self.minsp = min(self.minsp, sp)
        if addr == LOGGER_FN:
            self.logger_no += 1; self.valloc_k = 0
            r = self.regs(); self.events.append({"logger": [hex(r[0]), hex(r[1])], "lr": hex(uc.reg_read(UC_ARM_REG_LR))})
        elif addr == HELPER:
            self.events.append({"helper_0x635c60a8": self.st()})
        elif SVCSTUB <= addr < SVCSTUB + 0x1000:
            self.svc(addr - SVCSTUB)
        elif addr in self.targets:
            r = self.regs(); n = self.ncb; self.ncb += 1
            ev = {"cb": n, "pc": hex(addr), "r0": hex(r[0]), "r1": hex(r[1]), "r2": hex(r[2]),
                  "sp": hex(sp), "lr": hex(uc.reg_read(UC_ARM_REG_LR)),
                  "thumb": bool(uc.reg_read(UC_ARM_REG_CPSR) & 0x20),
                  "argv": [hex(self.m32(r[1])), hex(self.m32(r[1] + 4))],
                  "envp": [hex(self.m32(r[2])), hex(self.m32(r[2] + 4)), hex(self.m32(r[2] + 8))],
                  "flag": hex(self.m32(0x635C60A4))}
            self.events.append(ev)
            if self.cb_mode == "scribble":       # callback overwrites the two slots it was given
                uc.mem_write(r[1], struct.pack("<I", 0xA1000000 | n))
                uc.mem_write(r[2], struct.pack("<I", 0xA2000000 | n))
            self.ret_to_lr(self.cb_ret if not callable(self.cb_ret) else self.cb_ret(n), 4, 0xCB000000 | (n << 8))
        elif addr in (CBS_CALLEE, START_CALLEE):
            k = 0 if addr == CBS_CALLEE else 1
            self.events.append({"callee": hex(addr), "state": self.st(),
                                "flag_word_0x635c60a4": hex(self.m32(0x635C60A4))})
            self.ret_to_lr(self.callee_ret[k], self.callee_clobber, 0xCE000000 | (k << 16))
        elif addr in (SENT, SENT | 1):
            self.stop = "sentinel"; uc.emu_stop()

    def svc(self, off):
        uc = self.uc; scen = self.scen[self.logger_no]; name = SVC_NAMES.get(off, "slot+0x%x" % off)
        a0, a1 = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)
        ev = {"svc": name, "r0": hex(a0), "r1": hex(a1)}
        if name == "osal_valloc_msg_wait":
            k = self.valloc_k; self.valloc_k += 1; ret = scen["valloc"][k]
            ev["r2"] = hex(uc.reg_read(UC_ARM_REG_R2))
            if ret == 0:
                buf = HEAP + 0x1000 * self.logger_no + 0x100 + 0x100 * k
                uc.mem_write(buf - 4, b"\xaa" * 0x80); uc.mem_write(a1, struct.pack("<I", buf))
        elif name == "osal_snd_sync_direct":
            if scen.get("direct_write", True): uc.mem_write(a1 + 0x14, bytes(range(0x10, 0x1C)))
            ret = scen["direct"]
        elif name in ("osal_snd_msg", "osal_snd_sync_msg", "osal_free_msg"):
            ev["msg"] = bytes(uc.mem_read(a1 - 4, 0x30)).hex(); ret = scen[name]
        else:
            ev["unexpected"] = True; self.events.append(ev); uc.emu_stop(); return
        ev["ret"] = hex(ret & 0xFFFFFFFF); self.events.append(ev)
        uc.reg_write(UC_ARM_REG_R0, ret & 0xFFFFFFFF)
        for i, rr in enumerate((UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12)):
            uc.reg_write(rr, 0x5E0C0000 | (off << 4) | i)

    def wr(self, uc, acc, addr, size, val, _):
        if not (STK_LO <= addr < STACK_TOP + 0x100):
            self.writes.append((uc.reg_read(UC_ARM_REG_PC), addr, size, val & ((1 << (8 * size)) - 1)))
    def rd(self, uc, acc, addr, size, val, _):
        if IMG <= addr < IMG_END: self.reads.add(addr)
    def unm(self, uc, acc, addr, size, val, _):
        self.events.append({"unmapped": hex(addr), "pc": hex(uc.reg_read(UC_ARM_REG_PC))}); return False

    def go(self, start, thumb, seeds, lr):
        for r, v in seeds.items(): self.uc.reg_write(r, v)
        self.uc.reg_write(UC_ARM_REG_SP, STACK_TOP); self.uc.reg_write(UC_ARM_REG_LR, lr); self.sp0 = STACK_TOP
        try:
            self.uc.emu_start(start | (1 if thumb else 0), 0, count=400000)
        except Exception as ex:
            self.events.append({"fault": str(ex), "pc": hex(self.uc.reg_read(UC_ARM_REG_PC))})
        return self


def seeds_for(seed): return {rr: (seed + 0x1010101 * i) & 0xFFFFFFFF for i, rr in enumerate(REGS)}


def summarize(r, seeds, lr, entry):
    v = r.regs(); uc = r.uc
    ev = r.events
    cbs = [e for e in ev if "cb" in e]
    order = [("logger" if "logger" in e else "svc" if "svc" in e else "cb" if "cb" in e else
              "callee" if "callee" in e else "helper" if "helper_0x635c60a8" in e else "other") for e in ev]
    comp = []
    for o in order:
        if comp and comp[-1][0] == o: comp[-1][1] += 1
        else: comp.append([o, 1])
    out_w = [(hex(p), hex(a), s, hex(x)) for p, a, s, x in r.writes if not (HEAP <= a < HEAP + 0x10000)]
    first_sp = {e["sp"] for e in cbs}
    return {
        "entry": hex(entry), "lr_in": hex(lr), "stop": r.stop,
        "faults": [e for e in ev if "fault" in e or "unmapped" in e or e.get("unexpected")],
        "order": comp,
        "loggers": [e["logger"] for e in ev if "logger" in e],
        "logger_lrs": [e["lr"] for e in ev if "logger" in e],
        "services": [(e["svc"], e["r0"], e.get("ret")) for e in ev if "svc" in e],
        "messages": [e["msg"] for e in ev if "msg" in e],
        "helper": [e["helper_0x635c60a8"] for e in ev if "helper_0x635c60a8" in e],
        "callbacks": len(cbs),
        "callback_targets_sha256": hashlib.sha256(",".join(e["pc"] for e in cbs).encode()).hexdigest(),
        "callback_first_last": [cbs[0], cbs[-1]] if cbs else [],
        "callback_r0": sorted({e["r0"] for e in cbs}), "callback_r1_minus_sp": sorted({hex(int(e["r1"], 16) - int(e["sp"], 16)) for e in cbs}),
        "callback_r2_minus_sp": sorted({hex(int(e["r2"], 16) - int(e["sp"], 16)) for e in cbs}),
        "callback_sp_below_entry": sorted({hex(STACK_TOP - int(s, 16)) for s in first_sp}),
        "callback_lr": sorted({e["lr"] for e in cbs}), "callback_thumb": sorted({e["thumb"] for e in cbs}),
        "callees": [{"pc": e["callee"], **e["state"], "flag": e["flag_word_0x635c60a4"]} for e in ev if "callee" in e],
        "final": {"r": [hex(x) for x in v], "sp_ok": uc.reg_read(UC_ARM_REG_SP) == STACK_TOP,
                  "lr": hex(uc.reg_read(UC_ARM_REG_LR)), "thumb": bool(uc.reg_read(UC_ARM_REG_CPSR) & 0x20),
                  "r4_r12_unchanged": all(v[i] == seeds[REGS[i]] for i in range(4, 13)),
                  "r4_r11_unchanged": all(v[i] == seeds[REGS[i]] for i in range(4, 12))},
        "phase_record_final": bytes(uc.mem_read(PHASE, 12)).hex(),
        "flag_word_0x635c60a4": hex(r.m32(0x635C60A4)),
        "writes_outside_stack_and_heap": out_w,
        "image_reads": sorted(hex(a) for a in r.reads),
        "max_stack_below_entry": hex(STACK_TOP - r.minsp)}


def main():
    img = open(sys.argv[1], "rb").read()
    assert hashlib.sha256(img).hexdigest() == SHA
    a2s, a2e = w32(img, G_A2_START), w32(img, G_A2_END)
    arr = [w32(img, a) for a in range(a2s, a2e, 4)]
    static = {"got": {hex(a): hex(w32(img, a)) for a in (G_A1_END, G_A1_START, G_A2_END, G_A2_START, G_FLAG)},
              "array2_entries": len(arr), "array2_all_thumb": all(x & 1 for x in arr),
              "array2_targets_sha256": hashlib.sha256(",".join(hex(x & ~1) for x in arr).encode()).hexdigest(),
              "array2_distinct": len(set(arr)), "word_0x635c68e4": hex(w32(img, 0x635C68E4)),
              "argv_string": img[0x63E82D5E - IMG:0x63E82D5E - IMG + 5].hex()}
    res = {"input_sha256": SHA, "static": static, "runs": {}}
    # 1. all 36 logger-scenario pairs x two LR parities x two seeds, from the ARM wrapper
    for s1 in LOGGER:
        for s2 in LOGGER:
            for lr in (SENT, SENT | 1):
                for seed in (0x11110000, 0x7EED0000):
                    sd = seeds_for(seed)
                    r = Run(img, s1, s2, "plain").go(WRAP, False, sd, lr)
                    res["runs"]["wrap/%s%s/lr%d/%x" % (s1, s2, lr & 1, seed)] = summarize(r, sd, lr, WRAP)
    # 2. Thumb body entered by BL as resume does (Thumb LR), primary logger path
    for s1, s2 in (("A", "A"), ("D", "B")):
        for seed in (0x11110000, 0x7EED0000):
            sd = seeds_for(seed)
            r = Run(img, s1, s2, "plain").go(BODY, True, sd, SENT | 1)
            res["runs"]["body/%s%s/%x" % (s1, s2, seed)] = summarize(r, sd, SENT | 1, BODY)
    sd = seeds_for(0x11110000)
    # 3. stress variants on the primary path
    variants = {
        "cb_ret_ffffffff": dict(cb_ret=0xFFFFFFFF),
        "cb_ret_index": dict(cb_ret=lambda n: 0x3000 + n),
        "cb_scribble": dict(cb_mode="scribble"),
        "callee_ret_and_clobber_r1_r12": dict(callee_ret=(0xDEAD0001, 0xDEAD0002), callee_clobber=13),
        "array1_three_fixture_entries": dict(patch={
            G_A1_START: FIXARR, G_A1_END: FIXARR + 12,
            FIXARR: FIXARR + 0x101, FIXARR + 4: FIXARR + 0x201, FIXARR + 8: FIXARR + 0x301}),
        "both_arrays_empty_word_68e4_fixture": dict(patch={G_A2_END: a2s, 0x635C68E4: 0x11110000}),
        "both_arrays_empty": dict(patch={G_A2_END: a2s}),
        "flag_word_preset_5a5a5a5a": dict(patch={0x635C60A4: 0x5A5A5A5A}),
    }
    for name, kw in variants.items():
        mode = kw.pop("cb_mode", "plain")
        r = Run(img, "A", "A", mode, **kw).go(WRAP, False, sd, SENT)
        res["runs"]["var/" + name] = summarize(r, sd, SENT, WRAP)
        if name == "array1_three_fixture_entries": r_fix = r
    # 4. global checks
    chk = {}
    W = [k for k in res["runs"] if k.startswith("wrap/")]
    R = res["runs"]
    chk["all_stop_sentinel_no_fault"] = all(R[k]["stop"] == "sentinel" and not R[k]["faults"] for k in R)
    chk["wrap_r4_r12_sp_preserved"] = all(R[k]["final"]["r4_r12_unchanged"] and R[k]["final"]["sp_ok"] for k in W)
    chk["wrap_lr_preserved_and_state_follows_lr"] = all(
        R[k]["final"]["lr"] == R[k]["lr_in"] and R[k]["final"]["thumb"] == (int(R[k]["lr_in"], 16) & 1 == 1) for k in W)
    chk["wrap_r0_is_second_logger_status"] = all(int(R[k]["final"]["r"][0], 16) == EXPECT_R0[k.split("/")[1][1]] for k in W)
    chk["wrap_r1_r2_hoge_r3_incoming_r2"] = all(
        R[k]["final"]["r"][1] == "0x63e82d5e" and R[k]["final"]["r"][2] == "0x63e82d5e"
        and int(R[k]["final"]["r"][3], 16) == (int(k.split("/")[3], 16) + 2 * 0x1010101) & 0xFFFFFFFF for k in W)
    chk["callbacks_632_same_sequence_as_array2"] = all(
        R[k]["callbacks"] == 632 and R[k]["callback_targets_sha256"] == static["array2_targets_sha256"] for k in W)
    chk["callback_args"] = sorted({json.dumps([R[k]["callback_r0"], R[k]["callback_r1_minus_sp"], R[k]["callback_r2_minus_sp"],
                                               R[k]["callback_sp_below_entry"], R[k]["callback_lr"], R[k]["callback_thumb"]]) for k in W})
    chk["loggers"] = sorted({json.dumps(R[k]["loggers"]) for k in R})
    chk["order_shapes_wrap"] = sorted({json.dumps([o for o, _ in R[k]["order"]]) for k in W})
    chk["writes_outside_wrap"] = sorted({json.dumps(sorted({(w[1], w[2]) for w in R[k]["writes_outside_stack_and_heap"]})) for k in W})
    chk["image_reads_wrap_union"] = sorted(set().union(*[set(R[k]["image_reads"]) for k in W]), key=lambda x: int(x, 16))
    chk["max_stack_wrap"] = sorted({R[k]["max_stack_below_entry"] for k in W})
    chk["callees_wrap"] = sorted({json.dumps([(c["pc"], c["r"][0], c["r"][1], c["r"][2], c["r"][3], c["sp_below_entry"], c["lr"], c["thumb"], c["flag"]) for c in R[k]["callees"]]) for k in W})
    # callback, callee, flag and record behaviour is the same for every logger scenario, LR parity and seed
    def core(k): return json.dumps([R[k]["callbacks"], R[k]["callback_targets_sha256"],
                                    [(c["pc"], c["sp_below_entry"], c["lr"], c["flag"]) for c in R[k]["callees"]], R[k]["loggers"],
                                    R[k]["flag_word_0x635c60a4"], R[k]["phase_record_final"]])
    chk["core_identical_across_wrap_runs"] = len({core(k) for k in W}) == 1
    pcs = [e["pc"] for e in r_fix.events if "cb" in e]
    chk["array1_fixture_order"] = (pcs[:3] == ["0x74000100", "0x74000200", "0x74000300"] and
        hashlib.sha256(",".join(pcs[3:]).encode()).hexdigest() == static["array2_targets_sha256"] and
        sorted({e["lr"] for e in r_fix.events if "cb" in e and e["cb"] < 3}) == ["0x635dca2b"] and
        sorted({e["lr"] for e in r_fix.events if "cb" in e and e["cb"] >= 3}) == ["0x635dca4d"])
    f = R["var/flag_word_preset_5a5a5a5a"]
    chk["flag_preset"] = {"at_callbacks": sorted({c["flag"] for c in f["callback_first_last"]}),
                          "at_callees": [c["flag"] for c in f["callees"]], "final": f["flag_word_0x635c60a4"]}
    chk["write_pcs_wrap"] = sorted({json.dumps(sorted({(w[0], w[1]) for w in R[k]["writes_outside_stack_and_heap"]})) for k in W})
    res["checks"] = chk
    json.dump(res, sys.stdout, indent=1, sort_keys=True)


if __name__ == "__main__":
    main()
```

### e1914_scan.py

```python
"""Whole-image reference scan for E1964. Usage: python -I e1914_scan.py <av-cam.bin>
Methods: Thumb-2 BL/BLX/B.W at every halfword; ARM B/BL/BLX at every word; aligned
data words equal to target or target|1; Thumb MOVW/MOVT pairs within 8 halfwords;
PIC pairs (16-bit LDR literal or LDR.W literal, then ADD rd,pc within 40 halfwords);
PC-relative literal loads (Thumb 16-bit LDR, Thumb LDR.W, ARM LDR) whose literal word
equals a given GOT offset."""
import struct, sys, hashlib
BASE = 0x635C6000
b = open(sys.argv[1], "rb").read()
assert hashlib.sha256(b).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
n = len(b)
T = [0x635C6058, 0x635DC9F4, 0x635C60A8, 0x635C60A4, 0x635DCBBC, 0x63C01DD8, 0x63DCA700, 0x63DCB0E0,
     0x635C68E4, 0x63E82D5E]
GOTOFF = [0x2774, 0xA534, 0x1D6C, 0x64B8, 0x689C]
hits = {t: [] for t in T + GOTOFF}
want = set(T)
def sx(v, bits): return v - (1 << bits) if v & (1 << (bits - 1)) else v
def word(a):
    o = a - BASE
    return struct.unpack_from("<I", b, o)[0] if 0 <= o <= n - 4 else None
for o in range(0, n - 4, 2):
    h1, h2 = struct.unpack_from("<HH", b, o)
    if (h1 & 0xF800) != 0xF000: continue
    if (h2 & 0xC000) != 0xC000 and (h2 & 0xD000) != 0x9000: continue
    S = (h1 >> 10) & 1; imm10 = h1 & 0x3FF; J1 = (h2 >> 13) & 1; J2 = (h2 >> 11) & 1; imm11 = h2 & 0x7FF
    I1 = 1 - (J1 ^ S); I2 = 1 - (J2 ^ S)
    off = sx((S << 24) | (I1 << 23) | (I2 << 22) | (imm10 << 12) | (imm11 << 1), 25)
    kind = {0xD000: "bl", 0xC000: "blx", 0x9000: "b.w"}[h2 & 0xD000]
    tgt = BASE + o + 4 + off
    if kind == "blx": tgt &= ~3
    if tgt in want: hits[tgt].append(("thumb-" + kind, hex(BASE + o)))
for o in range(0, n - 4, 4):
    w, = struct.unpack_from("<I", b, o)
    for t in T:
        if w in (t, t | 1): hits[t].append(("word", hex(BASE + o)))
    if (w & 0x0E000000) == 0x0A000000:
        off = sx(w & 0xFFFFFF, 24) << 2
        if (w >> 28) == 0xF: off |= ((w >> 24) & 1) << 1; kind = "arm-blx"
        else: kind = "arm-bl" if w & 0x01000000 else "arm-b"
        tgt = BASE + o + 8 + off
        if tgt in want: hits[tgt].append((kind, hex(BASE + o)))
    if (w & 0x0F7F0000) == 0x051F0000 and (w >> 28) != 0xF:   # ARM LDR rd,[pc,#+-imm12]
        imm = w & 0xFFF
        lit = BASE + o + 8 + (imm if w & 0x00800000 else -imm)
        v = word(lit)
        if v in GOTOFF or v in want: hits[v].append(("arm-ldr-lit", hex(BASE + o), hex(lit)))
def t32imm16(h1, h2):
    return ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
hw = struct.unpack_from("<%dH" % (n // 2), b, 0)
movw = {}
for k in range(len(hw) - 1):
    h1, h2 = hw[k], hw[k + 1]
    if (h1 & 0xFBF0) == 0xF240 and not (h2 & 0x8000): movw[k] = ((h2 >> 8) & 0xF, t32imm16(h1, h2))
for k in range(len(hw) - 1):
    h1, h2 = hw[k], hw[k + 1]
    if (h1 & 0xFBF0) == 0xF2C0 and not (h2 & 0x8000):
        rd, hi = (h2 >> 8) & 0xF, t32imm16(h1, h2)
        for p in range(max(0, k - 8), k):
            if p in movw and movw[p][0] == rd:
                v = (hi << 16) | movw[p][1]
                for t in T:
                    if v in (t, t | 1): hits[t].append(("movw/movt", hex(BASE + 2 * p)))
# literal loads (Thumb) of GOT offsets and targets; PIC pairs
for k in range(len(hw) - 1):
    h = hw[k]; p = BASE + 2 * k; lit = None; rd = None
    if (h & 0xF800) == 0x4800: lit = ((p + 4) & ~3) + (h & 0xFF) * 4; rd = (h >> 8) & 7
    elif (h & 0xFF7F) == 0xF85F:
        h2 = hw[k + 1]; imm = h2 & 0xFFF; rd = h2 >> 12
        lit = ((p + 4) & ~3) + (imm if h & 0x80 else -imm)
    if lit is None: continue
    v = word(lit)
    if v is None: continue
    if v in GOTOFF or v in want: hits[v].append(("thumb-ldr-lit", hex(p), hex(lit)))
    for j in range(k + 1, min(k + 40, len(hw))):
        g = hw[j]
        if (g & 0xFF78) == 0x4478 and ((g & 7) | (((g >> 7) & 1) << 3)) == rd:
            r = (v + BASE + 2 * j + 4) & 0xFFFFFFFF
            for t in T:
                if r in (t, t | 1): hits[t].append(("pic", hex(p), hex(BASE + 2 * j)))
            break
for t in T + GOTOFF:
    print(hex(t), len(hits[t]), hits[t])
```
