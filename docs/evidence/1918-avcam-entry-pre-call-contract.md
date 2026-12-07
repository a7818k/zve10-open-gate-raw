# E1918 - ORIL entry(pre) call contract (header +0x0c, VA 0x635c6044)

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or network access. All addresses are av-cam virtual addresses unless a liro.ko section is named. This record specifies header entry `entry(pre)` (shard `S1A_oril_boot_rtos`, ABI item `vector-0`) from the loader's call to the return. It builds on [E0765](0765-oril-header-loader-roles.md), which stopped at the first logger call, and on [E1907](1907-avcam-work-dma-completion-and-suspend-contract.md), which replayed the same body for the work-DMA and fill contract. This record adds the register and memory contract, entry-state independence, the effect of every service result, and branch coverage of every function on the path.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha3/av-cam.bin` (flat ORIL, VA `0x635c6000`) | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `nflasha15/kmod/liro.ko` (caller and service names only) | - | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |

Tools: Python 3.14.5, Unicorn 2.1.4, capstone (through `tools.research.bl_disasm` and inside the replay), and macOS `objdump` for the module listing and relocations. Map-first queries: `E1907`, `E0765`, `E0644`, `E0642` (qemu-a6400 claims C13, C29, C30 and C203). `0x635c6044` and `vector-0` have no map entry.

## 1. Caller and entry state

liro.ko `tsk_entry` (`.init.text`, observed statically):

| Offset | Instruction | Effect |
| --- | --- | --- |
| +0x410..+0x424 | `ldr r6,[r4,#0x2c]` ... `bl memcpy` | copies 0x344 bytes of relocated `.init.data` to header+0x14 -> descriptor+0x24, the service table at `0x635c60d8` (E0765) |
| +0x434..+0x43c | `ldr r3,[r4,#0x2c]`; `mov r0,#0`; `ldr r3,[r3,#0xc]` | loads header +0x0c = `0x635c6044` |
| +0x440 | `blx r3` | calls entry(pre) in ARM state (bit 0 clear) with r0 = 0 |
| +0x444 | `ldr r0,[pc,#0xa0]` | overwrites r0 before `boot_time_add`, so this caller discards the returned value |

So the service table is filled before entry(pre) runs. E1907 records the loader's `cpu_cache+0x10` call on the image before `+0x440`.

References inside the image, found by `xref_scan.py` and `pic_scan.py` below over the whole file: Thumb-2 BL/BLX/B.W at every halfword, ARM B/BL/BLX at every word, aligned and unaligned data words equal to `0x635c6044`, `0x635c6045`, `0x635dc810` or `0x635dc811`, 1,104 MOVW/MOVT pairs and 99,174 Thumb `ldr rd,[pc,#imm]` + `add rd,pc` pairs. There are two hits: the header word at `0x635c600c` and the wrapper's own `blx` at `0x635c6048`. The Phase 0 index has no call edge to `0x635c6044` or `0x635dc810`. No other in-image reference was found by these methods.

## 2. Static path

```sh
python -m tools.research.bl_disasm dis 0x635c6044 0x14 --arm --file "$image" --base 0x635c6000
python -m tools.research.bl_disasm dis 0x635dc810 0x16c --file "$image" --base 0x635c6000
python -m tools.research.bl_disasm dis 0x635dcafc 0xa4 --file "$image" --base 0x635c6000
python -m tools.research.bl_disasm dis 0x635dc708 0x10 --file "$image" --base 0x635c6000
python -m tools.research.bl_disasm dis 0x63c01d7c 0x46 --file "$image" --base 0x635c6000
python -m tools.research.bl_disasm dis 0x635dc770 0x92 --file "$image" --base 0x635c6000
```

- Wrapper (ARM): `0x635c6044 push {r4-r12, lr}`, `0x635c6048 blx 0x635dc810`, `0x635c604c pop {r4-r12, lr}`, `0x635c6050 ldr r0,[pc,#0x888]` (literal `0x635c68e0` = `0x635c6058`, the entry(main) header value), `0x635c6054 bx lr`. Whatever the Thumb body returns is replaced by this literal.
- Body `0x635dc810` (Thumb, `push {r4-r8, lr}`). It loads the GOT base `0x645a21e4` into r4 (`0x635dc818`/`0x635dc822`) and uses these GOT words: +0x6bc4 = `0x6403a000` (fill base VA), +0x940 = `0x644d1a26` (fill end VA), +0x5758 = `0x644d3380` (copy source VA), +0x8054 = `0x645acf00` (copy destination VA), +0x34ac = `0x645a21e4` (copy end VA). Through the helpers it also uses +0x6914 (header pointer) and +0x6a00 (`0x6450413c`).
- Register programming: every device store of the body goes through `0x635dc708(reg, value)` (26 BL sites, `0x635dc824`..`0x635dc968`; the body contains no other store instruction apart from its `push`). It does `str r1,[r0]`, reads the register back and stores the read-back value at `0x6450413c`. Status reads go through `0x63c01d50` (`ldr r0,[r0]`).
- Address conversion: `0x63c01d7c(va, 0x12, 0)` is called at `0x635dc84a`, `0x635dc89c` and `0x635dc8a8`, each with r1 = 0x12 and r2 = 0 set by the preceding `movs`. For that pair it tail-calls the `arch_va_to_phys` thunk `0x635dd86c`, which loads descriptor +0x30c = service slot +0x2e8. The result is never compared (`0x635dc84e`, `0x635dc8a4`, `0x635dc8b6`).
- Fill size: `0x635dc85a..0x635dc85c` computes GOT+0x940 minus GOT+0x6bc4 from VAs: 0x497a26 bytes, not a multiple of 4.
- Copy condition and count: `0x635dc892 cmp r6, r7` / `beq 0x635dc94a` skips the whole work-DMA block when source VA equals destination VA. The word count is (GOT+0x34ac - source VA) >> 2 with `lsrs` (`0x635dc8b2..0x635dc8b4`), 0x33b99 words. Physical addresses come from one conversion per region and then advance by 0x4000 per chunk (`0x635dc8f6`, `0x635dc8fe`). A full chunk is 0x1000 words with control 0x1c491000 (`0x635dc8d8 cmp.w r6,#0x1000` / `blo`); the last chunk uses 0x1c491000 OR remainder.
- Polls: DMA status `0xF010201C` bit 6 (`0x635dc92a..0x635dc934`) after each chunk start, and fill status `0xF30A1284` bit 31 (`0x635dc94a..0x635dc952`, signed `blt`). Neither loop has a counter or timeout.
- Object creation `0x635dcafc` (`0x635dc96c`) calls CRE_TSK(id, record+4) for 137 records at `0x64506c58` (stride 0x9c), CRE_SEM for 50 at `0x64505cc8` (0x24), CRE_FLG for 36 at `0x645067d8` (0x20), CRE_MBF for 76 at `0x64504768` (0x48), and CRE_MPL twice (ID at `0x645063d0` and `0x64506454`, packets at +4 and +0x88). No return value is tested, and it returns constant 0 (`0x635dcb9c`).
- End: `0x635dc970..0x635dc978` sets (0x11, 0xb6), pops and branches with `b.w` to the logger `0x635dc770`. The logger and its helpers `0x635dc720`/`0x635dc764` are specified in [E1905](https://github.com/ivica00/bionz-x-research/pull/280) (PR #280, branch `avcam/lever-abi-a`) and E1907.

Service slots used on this path, named from liro.ko `.rel.init.data` (`objdump -r`): +0x000 CRE_TSK, +0x04c CRE_SEM, +0x068 CRE_FLG, +0x0a4 CRE_MBF, +0x0dc CRE_MPL, +0x1b0 osal_snd_msg, +0x1b4 osal_snd_sync_msg, +0x1b8 osal_snd_sync_direct, +0x1cc osal_valloc_msg_wait, +0x1d0 osal_free_msg, +0x2e8 arch_va_to_phys.

## 3. Replay

`e1912_replay.py` (below) maps the image at its VA, points all 209 service slots at ARM `bx lr` stubs and records each service call with its arguments. The three MMIO pages `0xF0102000`, `0xF30A1000` and `0xF3400000` are register files. Reads return the last value written, except for the two scripted status words. All other device addresses are unmapped, so an access there faults and fails the run. It enters ARM `0x635c6044` with a 64 KiB stack, a return sentinel in LR and a seeded register file, and runs each normal scenario four times: register seeds `0x10203040` and `0xa0b0c0d0` (r_i = seed + 0x01010101*i for r0-r12), each with LR even (ARM) and odd (Thumb). Two complete runs of the script gave byte-identical JSON receipts with SHA-256 `e4bb5d38a3f1d8f8146ecb2d5dffe73d24a7d7115be31a72996bd338a9f516ea` (about 5 s each).

| Scenario | Fixture change | MMIO stores / reads | Chunk starts, control words | Result |
| --- | --- | --- | --- | --- |
| A_busy | DMA busy for 2 reads after each start, fill busy for 3 reads | 227 / 387 | 52; 0x1c491000, 0x1c491b99; 0x33b99 words; src PA `0x044d3380..0x0459f380`, dst PA `0x045acf00..0x04678f00` | returned, r0 `0x635c6058` |
| E_idle | both status words 0 | 227 / 280 | 52 | returned |
| F_bits | DMA status 0xffffffbf, fill status 0x7fffffff | 227 / 280 | 52 | returned; each poll exits after 1 read |
| N_base | DMA busy 1 read per chunk, fill busy 1 read | 227 / 333 | 52 | returned |
| D_equal | GOT+0x8054 := `0x644d3380` (destination = source) | 14 / 16 | 0; no access to page `0xF0102000`; one arch_va_to_phys call; no (0xf1,0xae) log | returned |
| Z_zero | GOT+0x34ac := source (0 words) | 19 / 21 | 0; channel enable `+0x030`=1, `+0x008`/`+0x00c`=0x40, `+0x1c8`=0, then `+0x030`=0 | returned |
| S_small | GOT+0x34ac := source+0x40 | 23 / 27 | 1; 0x1c491010 | returned |
| X_exact | GOT+0x34ac := source+0x8000 | 27 / 33 | 2; 0x1c491000 only, no zero-length chunk | returned |
| P_pa0 | arch_va_to_phys returns 0 | 227 / 333 | 52; fill base `+0x12a0` = 0, src/dst PA 0..0xcc000 | returned; the zero PA is programmed |
| U_sp_minus4 | entry SP 4 bytes lower | as N_base | as N_base | receipt equal to N_base |
| K_crefail | every CRE_* returns 0xffffffd7 | as N_base | as N_base | receipt equal to N_base |
| L1_sndfail | osal_snd_msg 0xffffffe1, osal_free_msg 0x55 | as N_base | as N_base | each logger takes the fallback; returned, r0 `0x635c6058` |
| L2_vallocfail | osal_valloc_msg_wait 0xffffffe1 | as N_base | as N_base | 6 allocations, no message written; returned |
| L3_first_valloc_fail | first allocation of each logger fails | as N_base | as N_base | fallback message sent and freed; returned |
| L4_direct_fail | osal_snd_sync_direct 0xfffffc16, no reply | as N_base | as N_base | returned |
| B_dma_stall | DMA bit 6 never clears, 200,000-instruction cap | - | 1 | bounded stop at `0x635dc92c` after 33,264 status reads; fill status never read |
| C_fill_stall | fill bit 31 never clears, same cap | - | 52 | bounded stop at `0x635dc94a` after `0xF0102030`=0 and 32,749 fill reads; `0xF30A1200` never written |

MMIO reads are one read-back per store plus the status polls: in A, 227 + 156 DMA status + 4 fill status = 387. All four runs of each normal scenario produced identical receipts apart from the scratch registers listed below. B and C are stops at the instruction cap, not successes.

### Ordered effects (scenario A)

1. logger(1, 0x94). 2. `0xF3400260` = 0x15, `0xF3400060` = 0x15. 3. `0xF30A1280` = 0x20, `+0x128c` = 0, arch_va_to_phys(`0x6403a000`), `+0x12a0` = PA, `+0x12a4` = 0x497a26, `+0x12ac/+0x12b4/+0x12bc/+0x12c4` = 0, `+0x1280` = 0x21. 4. arch_va_to_phys(`0x644d3380`), arch_va_to_phys(`0x645acf00`). 5. `0xF0102030` = 1, `+0x008` = 0x40, `+0x00c` = 0x40, `+0x1c8` = 0, then 52 times {`+0x1c0` = src PA, `+0x1c4` = dst PA, `+0x1cc` = control, `+0x1d0` = 1, poll `+0x01c`}. 6. `0xF0102030` = 0. 7. logger(0xf1, 0xae). 8. Poll `0xF30A1284`. 9. `0xF30A1200` = 0x10, `0xF3400064` = 0x15, `0xF3400264` = 0x15. 10. CRE_TSK x137, CRE_SEM x50, CRE_FLG x36, CRE_MBF x76, CRE_MPL x2. 11. logger(0x11, 0xb6).

The first and last CRE arguments were (1, `0x64506c5c`) .. (0x10, `0x6450bf3c`) for tasks, (1, `0x64505ccc`) .. (0x32, `0x645063b0`) for semaphores, (0xb, `0x645067dc`) .. (0x28, `0x64506c3c`) for flags, (1, `0x6450476c`) .. (0x4f, `0x64505c84`) for MBFs, and (1, `0x645063d4`), (2, `0x64506458`) for MPLs. The full argument lists were equal in every scenario.

### Register contract

- Entry: ARM state. No incoming r0-r3 or r12 value affects behavior. The two seeds produced the same service calls, MMIO trace, memory effects and r0.
- Return: through the wrapper's `bx lr` to the sentinel, in ARM or Thumb state as LR bit 0 selects. r4-r12, SP and LR equal their entry values in all 60 runs. r0 = `0x635c6058` in all 60 runs, including every service-failure and zero-PA fixture.
- Scratch at return (observed, not outputs): r1 = 0x11, r3 = 0x6914, and r2 = a fixture message pointer, or 0xb6 when the allocations fail.
- Stack: at most 0x90 bytes below the entry SP (0x68 in L2). The SP-4 run gave the same receipt as N_base.

### Memory contract

- Reads outside the stack and literal pools: header +0x14 (`0x635c6014`, value `0x635c60b4`); the seven GOT words named above; service slots +0x0, +0x4c, +0x68, +0xa4, +0xdc, +0x1b0, +0x1b8, +0x1cc and +0x2e8 (+0x1b4 and +0x1d0 on the fallback path); 301 object-table ID words (137 + 50 + 36 + 76 + 2); the 12-byte phase record at `0x64504130` (read back by the logger's primary path); and the MMIO register files. D_equal does not read GOT+0x34ac.
- Writes outside the stack: the phase record `0x64504130..0x6450413b` (6 stores per logger call; final value bytes `01 00 11 00`, word 0xb6, word 0); the read-back word `0x6450413c` (one store per register store, 227 in A, final value 0x15); message buffers returned by osal_valloc_msg_wait; and the three MMIO pages. No other address was written in any run.
- No CPU read or write touched the fill target `0x6403a000..0x644d1a25` or the copy destination `0x645acf00..0x6467bd63` in any scenario.
- The phase record and the read-back word lie inside the copy source range, at source offsets 0x30db0 and 0x30dbc (chunk index 12 counted from 0, the 13th of 52). In A the CPU stored the read-back word 206 times between the first chunk start and the last DMA status read. logger(1, 0x94) writes the phase record before the first chunk; logger(0xf1, 0xae) writes it after `0xF0102030` = 0.

### Executed code and branch coverage

433 distinct instructions executed: the wrapper, the body, create, the logger, `0x635dc720`, `0x635dc764`, `0x635dc708`, `0x63c01d50`, the kind helper, the ARM memset `0x63ab877c`, and the service thunks. None of them is an MCR, MRC, MCRR, MRRC, DSB, DMB, ISB, CPS, WFI, WFE, SVC, SMC, MSR, MRS, SEV, PLD, LDREX or STREX instruction. Conditional branches (b<cc>, cbz, cbnz) reached across all runs:

| Function | Branch outcomes |
| --- | --- |
| body `0x635dc810` | both outcomes at `0x635dc894`, `0x635dc8dc`, `0x635dc934`, `0x635dc938`, `0x635dc952` |
| create `0x635dcafc` | both at `0x635dcb20`, `0x635dcb44`, `0x635dcb5c`, `0x635dcb80` |
| logger `0x635dc770` | both at `0x635dc790`, `0x635dc7c4`, `0x635dc7d2` |
| `0x635dc720` | both at `0x635dc746`; `0x635dc726` (`cbz` on the pointer) only falls through |
| kind helper `0x63c01d7c` | `0x63c01d7e` falls through, `0x63c01d82` and `0x63c01d98` taken |
| memset `0x63ab877c` | `0x63ab878c`, `0x63ab8794`, `0x63ab87a4`, `0x63ab8818` fall through, `0x63ab87b0` taken |

The single-outcome branches are fixed by constants on this path. The kind helper always receives (0x12, 0). The memset always receives size 0x20 (`0x635dc728`) and a word-aligned stack buffer. `0x635dc726` would need the message pointer plus 0x10 to be 0; E1907 executed `0x635dc720(NULL)` directly (result 0xfffffc00). Every data-dependent branch outcome on the path was reached.

## 4. Contract

A caller must enter `0x635c6044` in ARM state, with the liro.ko service table at `0x635c60d8` filled, at least 0x90 bytes of stack, and the image's initial data at the GOT words and object tables. r0-r3 are ignored. The call then:

1. Programs and starts the `0xF30A` fill of 0x497a26 bytes at arch_va_to_phys(`0x6403a000`), framed by the `0xF3400060/0x260` and `0xF3400064/0x264` = 0x15 stores.
2. If source VA `0x644d3380` differs from destination VA `0x645acf00`, it copies (end - source) / 4 words on work-DMA unit `0xF0102000` channel 6 in chunks of at most 0x1000 words, waiting for bit 6 of `+0x01c` to clear after each start. The PAs are linear from one arch_va_to_phys call per region and are not checked. It then disables the unit and logs (0xf1, 0xae).
3. Waits for bit 31 of `0xF30A1284` to clear, then writes `0xF30A1200` = 0x10.
4. Creates the 137 + 50 + 36 + 76 + 2 static kernel objects, ignoring every result.
5. Records phase reports (1, 0x94) and (0x11, 0xb6) through the logger. A failed message service only moves the logger to its fallback (L1-L4). The logger's return value is discarded: r0 is reloaded at `0x635dc820` and `0x635dc94a` after the first two calls, and the wrapper's `ldr r0` replaces the tail-call result.
6. Returns r0 = `0x635c6058` with r4-r12 and SP preserved.

In av-cam code the two status polls are the only loops without a count bound; the create loops and the chunk loop are counted. Neither poll has a timeout, so a status bit that never clears keeps the call in the poll (B, C). Whether the Linux services block, for example osal_valloc_msg_wait, is not established.

## Assumptions

- Each service slot is an ARM `bx lr` stub returning 0 unless a scenario says otherwise. osal_valloc_msg_wait stores a buffer pointer at `*r1` when it returns 0. osal_snd_sync_direct writes 8 reply bytes at request+0x18. arch_va_to_phys returns VA - 0x60000000, which matches the PAs QEMU recorded in E0640/E0642 but is not a verified Linux mapping.
- The MMIO fixture is a register file with scripted busy patterns. The data movement, engine timing and interrupts are not modelled, so the copied and filled bytes are not checked here; E1907 and E0644 cover them.
- GOT words and object tables hold the image's initial values, as on a first boot where nothing has run before entry(pre).

## Failures and corrections

- The first summary counted MMIO stores as "other" writes and classified header and service-slot reads as literal-pool reads. The region order was corrected; no count changed.
- The first stack-offset check compared U_sp_minus4 with S_small, which has a different copy size. An unmodified N_base scenario was added and U_sp_minus4 equals it.
- `pyelftools` is not installed in the replay environment; the module listing and relocations come from `objdump`.

## Not established

- Physical behavior and timing of the fill engine and the work DMA. The meaning of the `0xF3400000` page stores (modelled as a clock block in E0535), of `0xF30A1280` = 0x20 then 0x21, `+0x128c`, `+0x12ac..+0x12c4`, `0xF30A1200` = 0x10, and of the DMA `+0x008`, `+0x00c`, `+0x1c8` and upper control bits (see E1907).
- Whether the copy source and destination are physically contiguous over 0xcee64 bytes. The code assumes it, and no Linux mapping was verified.
- Cache coherency: whether the work DMA sees the CPU's stores to the phase record and the read-back word inside the source range. The backup bytes at those 16 addresses depend on it.
- What liro.ko does for CRE_* calls that fail, and the semantics of the message services and their queues.
- The wrapped word count when the end VA is below the source VA. This case was not replayed.
- Whether a caller other than liro.ko `tsk_entry` invokes header +0x0c, and the physical register and cache state at that call.

## Next boundary

entry(main) `0x635c6058` (vector-1): the two linked callback arrays run by `0x635dc9f4` and the contracts of their targets, starting from the objects created here.

## Reproduction

Set `image` to the extracted `av-cam.bin`. Run each script twice and compare:

```sh
python -I e1912_replay.py "$image" > r1.json; python -I e1912_replay.py "$image" > r2.json; cmp r1.json r2.json
python -I xref_scan.py "$image"; python -I pic_scan.py "$image"
objdump -dr --section=.init.text "$module"; objdump -r --section=.init.data "$module"
```

### e1912_replay.py

```python
"""E1918 replay: ORIL entry(pre) ARM 0x635c6044 (Thumb 0x635dc810), full contract.

Usage: python -I e1912_replay.py <av-cam.bin>   -> JSON receipt on stdout
Executes original instructions only. Service slots at 0x635c60d8 point to ARM
`bx lr` stubs; a code hook records arguments and applies the scenario's scripted
return before the stub's `bx lr`. Three MMIO pages are register files with
scripted status words; every other device address is unmapped (fault = failure).
"""
import hashlib, json, struct, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from capstone.arm import ARM_CC_AL, ARM_CC_INVALID
from unicorn import (Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ,
                     UC_HOOK_MEM_WRITE, UC_HOOK_MEM_UNMAPPED)
from unicorn.arm_const import *

IMG_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, END = 0x635C6000, 0x64700000
SVC = 0x635C60D8
STUB, SENT, HEAP, STACK_TOP = 0x70000000, 0x71000000, 0x72000000, 0x73010000
GOT = 0x645A21E4
FILL_BASE, FILL_LEN = 0x6403A000, 0x497A26
SRC, DST, NBYTES = 0x644D3380, 0x645ACF00, 0xCEE64
PHASE, READBACK = 0x64504130, 0x6450413C
PAGES = (0xF0102000, 0xF30A1000, 0xF3400000)
DMA_ST, FILL_ST, START = 0xF010201C, 0xF30A1284, 0xF01021D0
NAMES = {0x0: "CRE_TSK", 0x4C: "CRE_SEM", 0x68: "CRE_FLG", 0xA4: "CRE_MBF", 0xDC: "CRE_MPL",
         0x1B0: "osal_snd_msg", 0x1B4: "osal_snd_sync_msg", 0x1B8: "osal_snd_sync_direct",
         0x1CC: "osal_valloc_msg_wait", 0x1D0: "osal_free_msg", 0x2E8: "arch_va_to_phys"}
REGS = [UC_ARM_REG_R0 + i for i in range(13)]
CSA, CST = Cs(CS_ARCH_ARM, CS_MODE_ARM), Cs(CS_ARCH_ARM, CS_MODE_THUMB)
CSA.detail = CST.detail = True
FORBIDDEN = ("mcr", "mrc", "mcrr", "mrrc", "dsb", "dmb", "isb", "cps", "wfi", "wfe", "svc",
             "ldrex", "strex", "smc", "msr", "mrs", "sev", "pld")


def make_status(busy_after_start, fill_busy):
    def dma(n, st):
        st["since"] = st.get("since", 0) + 1
        if busy_after_start is None:
            return 0x40
        if busy_after_start == "F":
            return 0xFFFFFFBF
        return 0x40 if st["since"] <= busy_after_start else 0
    def fill(n, st):
        if fill_busy is None:
            return 0x80000000
        if fill_busy == "F":
            return 0x7FFFFFFF
        return 0x80000000 if n <= fill_busy else 0
    return {DMA_ST: dma, FILL_ST: fill}


def run(img, scen, seed, lr, limit=20_000_000):
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    uc.mem_map(BASE, END - BASE); uc.mem_write(BASE, img)
    for a in (STUB, SENT, HEAP): uc.mem_map(a, 0x10000)
    uc.mem_map(STACK_TOP - 0x10000, 0x10000); uc.mem_write(STACK_TOP - 0x10000, b"\x5a" * 0x10000)
    uc.mem_write(HEAP, b"\xaa" * 0x10000)
    for i in range(209):                       # stand-in for liro.ko's .init.data copy
        uc.mem_write(SVC + 4 * i, struct.pack("<I", STUB + 4 * i))
        uc.mem_write(STUB + 4 * i, struct.pack("<I", 0xE12FFF1E))
    for addr, val in scen.get("patch", {}).items():
        uc.mem_write(addr, struct.pack("<I", val))
    seeds = [(seed + 0x01010101 * i) & 0xFFFFFFFF for i in range(13)]
    for r, v in zip(REGS, seeds): uc.reg_write(r, v)
    sp0 = STACK_TOP - scen.get("sp_off", 0)
    uc.reg_write(UC_ARM_REG_SP, sp0); uc.reg_write(UC_ARM_REG_LR, lr)

    ev, writes, reads, faults = [], [], set(), []
    st = {"minsp": STACK_TOP, "valloc": 0, "prev": None, "insns": 0}
    executed, branches, forbidden = set(), {}, []
    rets = scen.get("ret", {})
    va2pa = scen.get("va2pa", lambda v: (v - 0x60000000) & 0xFFFFFFFF)
    cache = {}

    def code(u, addr, size, _):
        st["insns"] += 1
        sp = u.reg_read(UC_ARM_REG_SP); st["minsp"] = min(st["minsp"], sp)
        prev = st["prev"]; st["prev"] = None
        if prev is not None:
            baddr, target = prev
            key = branches.setdefault(baddr, set()); key.add("taken" if addr == target else "fall")
        if STUB <= addr < STUB + 0x1000:
            off = addr - STUB; name = NAMES.get(off, "slot+0x%x" % off)
            r = [u.reg_read(x) for x in REGS[:4]]
            ret = rets.get(name, 0)
            if isinstance(ret, list):
                k = sum(1 for e in ev if e[0] == "svc" and e[1] == name)
                ret = ret[k] if k < len(ret) else 0
            if name == "osal_valloc_msg_wait":
                buf = HEAP + 0x100 + 0x100 * (st["valloc"] % 0xF0); st["valloc"] += 1
                if ret == 0:
                    u.mem_write(r[1], struct.pack("<I", buf))
            elif name == "osal_snd_sync_direct" and scen.get("direct_write", True):
                u.mem_write(r[1] + 0x18, bytes(range(0x10, 0x18)))
            elif name == "arch_va_to_phys":
                ret = va2pa(r[0])
            ev.append(("svc", name, r[0], r[1], r[2] if name == "osal_valloc_msg_wait" else None, ret))
            u.reg_write(UC_ARM_REG_R0, ret & 0xFFFFFFFF)
            return
        if addr == 0x635DC770:
            ev.append(("logger", u.reg_read(UC_ARM_REG_R0), u.reg_read(UC_ARM_REG_R1)))
        if addr == 0x635DCAFC:
            ev.append(("create",))
        thumb = bool(u.reg_read(UC_ARM_REG_CPSR) & 0x20)
        k = (addr, thumb)
        if k not in cache:
            md = CST if thumb else CSA
            ins = next(md.disasm(bytes(u.mem_read(addr, 4)), addr), None)
            cache[k] = ins
        ins = cache[k]
        executed.add(k)
        if ins is None:
            return
        m = ins.mnemonic.split(".")[0]
        if any(m == f or (m.startswith(f) and f in ("cps", "ldrex", "strex")) for f in FORBIDDEN):
            forbidden.append((hex(addr), ins.mnemonic))
        cond = ins.cc not in (ARM_CC_AL, ARM_CC_INVALID)
        if (m in ("cbz", "cbnz")) or (cond and ins.group(1)):   # group 1 = jump
            tgt = ins.operands[-1].imm if ins.operands and ins.operands[-1].type == 2 else None
            if tgt is not None:
                st["prev"] = (addr, tgt)

    def memw(u, access, addr, size, value, _):
        if STACK_TOP - 0x10000 <= addr < STACK_TOP:
            return
        writes.append((addr, size, value & ((1 << (8 * size)) - 1), len(ev)))

    def memr(u, access, addr, size, value, _):
        if STACK_TOP - 0x10000 <= addr < STACK_TOP:
            return
        reads.add((addr, size))

    def unm(u, access, addr, size, value, _):
        faults.append((access, hex(addr), size, hex(u.reg_read(UC_ARM_REG_PC)))); return False

    regs, rcount = {}, {}
    status = scen.get("status", {})
    def rd(u, off, size, page):
        a = page + off; rcount[a] = rcount.get(a, 0) + 1
        v = status[a](rcount[a], regs) if a in status else regs.get(a, 0)
        ev.append(("R", a, v)); return v
    def wr(u, off, size, value, page):
        a = page + off; regs[a] = value; ev.append(("W", a, value))
        if a == START: regs["since"] = 0

    uc.hook_add(UC_HOOK_CODE, code)
    uc.hook_add(UC_HOOK_MEM_WRITE, memw)
    uc.hook_add(UC_HOOK_MEM_READ, memr)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, unm)
    for p in PAGES: uc.mmio_map(p, 0x1000, rd, p, wr, p)
    try:
        uc.emu_start(0x635C6044, lr & ~1, count=limit); err = None
    except UcError as e:
        err = str(e)
    pc = uc.reg_read(UC_ARM_REG_PC)
    out = {k: uc.reg_read(r) for k, r in zip(["r%d" % i for i in range(13)], REGS)}
    res = {"pc": pc, "err": err, "faults": faults, "returned": pc == (lr & ~1) and err is None,
           "r0": out["r0"], "seeds": seeds, "out": out, "sp": uc.reg_read(UC_ARM_REG_SP),
           "lr": uc.reg_read(UC_ARM_REG_LR), "thumb": bool(uc.reg_read(UC_ARM_REG_CPSR) & 0x20),
           "minsp": st["minsp"], "insns": st["insns"], "sp0": sp0}
    return res, ev, writes, reads, executed, branches, forbidden, uc


def summarize(name, res, ev, writes, reads, uc, lr):
    s = {"returned": res["returned"], "err": res["err"], "faults": res["faults"],
         "pc": hex(res["pc"]), "r0": hex(res["r0"]), "insns": res["insns"],
         "stack_depth": hex(res["sp0"] - res["minsp"])}
    s["callee_saved_ok"] = all(res["out"]["r%d" % i] == res["seeds"][i] for i in range(4, 13)) \
        and res["sp"] == res["sp0"] and res["lr"] == lr and res["thumb"] == bool(lr & 1)
    s["scratch_out"] = {k: hex(res["out"][k]) for k in ("r1", "r2", "r3")}
    mw = [(a, v) for e in ev if e[0] == "W" for a, v in [e[1:3]]]
    mr = [e[1] for e in ev if e[0] == "R"]
    s["mmio_writes"], s["mmio_reads"] = len(mw), len(mr)
    s["mmio_read_addrs"] = sorted({hex(a) for a in mr})
    s["mmio_write_addrs"] = sorted({hex(a) for a, v in mw})
    s["starts"] = sum(a == START for a, v in mw)
    s["ctl"] = sorted({hex(v) for a, v in mw if a == 0xF01021CC})
    srcs = [v for a, v in mw if a == 0xF01021C0]; dsts = [v for a, v in mw if a == 0xF01021C4]
    if srcs:
        s["src_pa"] = [hex(srcs[0]), hex(srcs[-1])]; s["dst_pa"] = [hex(dsts[0]), hex(dsts[-1])]
    words = 0
    for a, v in mw:
        if a == 0xF01021CC: words += 0x1000 if v == 0x1C491000 else (v & 0xFFF)
    s["words"] = hex(words)
    s["fill_regs"] = {hex(a): hex(v) for a, v in mw if 0xF30A1000 <= a < 0xF30A2000}
    s["dma_busy_reads"] = sum(1 for a in mr if a == DMA_ST)
    s["fill_status_reads"] = sum(1 for a in mr if a == FILL_ST)
    # ordered high-level sequence (collapse repeats)
    seq = []
    for e in ev:
        if e[0] == "svc":
            tag = e[1] if e[1].startswith("CRE") or e[1] == "arch_va_to_phys" else None
            if e[1] == "arch_va_to_phys": tag = "va2pa(%s)->%s" % (hex(e[2]), hex(e[5]))
            if tag is None: continue
        elif e[0] == "logger": tag = "logger(%s,%s)" % (hex(e[1]), hex(e[2]))
        elif e[0] == "create": tag = "create"
        elif e[0] == "W" and e[1] in (0xF30A1280, 0xF0102030, START, 0xF30A1200, 0xF3400060,
                                      0xF3400260, 0xF3400064, 0xF3400264):
            tag = "W %s=%s" % (hex(e[1]), hex(e[2]))
        elif e[0] == "R" and e[1] == FILL_ST: tag = "R fill-status"
        elif e[0] == "R" and e[1] == DMA_ST: tag = "R dma-status"
        else: continue
        if seq and seq[-1][0] == tag: seq[-1][1] += 1
        else: seq.append([tag, 1])
    flat = ["%s x%d" % (t, n) if n > 1 else t for t, n in seq]
    comp = []
    i = 0
    while i < len(flat):
        if flat[i].startswith("W 0xf01021d0") and i + 1 < len(flat) and flat[i + 1].startswith("R dma-status"):
            item = "chunk[start, " + flat[i + 1] + "]"; i += 2
        elif flat[i].startswith("W 0xf01021d0"):
            item = "chunk[start]"; i += 1
        else:
            item = flat[i]; i += 1
        if comp and comp[-1][0] == item: comp[-1][1] += 1
        else: comp.append([item, 1])
    s["sequence"] = ["%s *%d" % (t, n) if n > 1 else t for t, n in comp]
    svc = {}
    for e in ev:
        if e[0] == "svc": svc[e[1]] = svc.get(e[1], 0) + 1
    s["services"] = svc
    for nm in ("CRE_TSK", "CRE_SEM", "CRE_FLG", "CRE_MBF", "CRE_MPL"):
        calls = [e for e in ev if e[0] == "svc" and e[1] == nm]
        if calls:
            s[nm] = {"n": len(calls), "first": [hex(calls[0][2]), hex(calls[0][3])],
                     "last": [hex(calls[-1][2]), hex(calls[-1][3])],
                     "ids_sha": hashlib.sha256(b"".join(struct.pack("<II", c[2], c[3]) for c in calls)).hexdigest()[:16]}
    s["loggers"] = [(hex(e[1]), hex(e[2])) for e in ev if e[0] == "logger"]
    s["valloc"] = [(hex(e[2]), hex(e[4]), hex(e[5])) for e in ev if e[0] == "svc" and e[1] == "osal_valloc_msg_wait"]
    # memory writes outside the stack, by region
    reg = {}
    def region(a):
        if PHASE <= a < PHASE + 12: return "phase_record"
        if a == READBACK: return "readback_word"
        if HEAP <= a < HEAP + 0x10000: return "msg_buffers"
        if any(p <= a < p + 0x1000 for p in PAGES): return "mmio_regfile"
        if FILL_BASE <= a < FILL_BASE + FILL_LEN: return "FILL_TARGET"
        if DST <= a < DST + NBYTES: return "DMA_DEST"
        return "other:%x" % a
    for a, sz, v, i in writes: reg[region(a)] = reg.get(region(a), 0) + 1
    s["writes_by_region"] = reg
    # CPU writes inside the DMA source range between the first start and the last DMA-status poll
    idx = [i for i, e in enumerate(ev) if e[0] == "W" and e[1] == START]
    last = max([i for i, e in enumerate(ev) if e[0] == "R" and e[1] == DMA_ST], default=-1)
    if idx:
        inwin = [(a, sz) for a, sz, v, i in writes if idx[0] <= i <= last + 1 and SRC <= a < SRC + NBYTES]
        s["cpu_writes_in_src_during_copy"] = {hex(a): sum(1 for x in inwin if x[0] == a) for a, _ in set(inwin)}
    s["phase_record_after"] = bytes(uc.mem_read(PHASE, 12)).hex()
    s["readback_after"] = hex(struct.unpack("<I", uc.mem_read(READBACK, 4))[0])
    # reads outside stack by region
    rr = {}
    for a, sz in reads:
        if SVC <= a < SVC + 0x344: k = "svc_slot:%x" % (a - SVC)
        elif BASE <= a < SVC: k = "header:%x" % (a - BASE)
        elif a < 0x64046000: k = "code_literal_pools"
        elif GOT <= a < 0x645ACE98: k = "got:%x" % (a - GOT)
        elif PHASE <= a < PHASE + 12: k = "phase_record"
        elif HEAP <= a < HEAP + 0x10000: k = "msg_buffers"
        elif SVC <= a < SVC + 0x344: k = "svc_slot:%x" % (a - SVC)
        elif BASE <= a < SVC: k = "header:%x" % (a - BASE)
        elif SRC <= a < SRC + NBYTES: k = "object_tables"
        elif FILL_BASE <= a < FILL_BASE + FILL_LEN: k = "FILL_TARGET"
        elif DST <= a < DST + NBYTES: k = "DMA_DEST"
        elif any(p <= a < p + 0x1000 for p in PAGES): k = "mmio_regfile"
        else: k = "other:%x" % a
        if k.startswith(("got:", "svc_slot:", "header:")): rr[k] = 1
        else: rr[k] = rr.get(k, 0) + 1
    s["reads"] = dict(sorted(rr.items()))
    return s


SCEN = {
    "A_busy":   {"status": make_status(2, 3)},
    "E_idle":   {"status": make_status(0, 0)},
    "F_bits":   {"status": make_status("F", "F")},
    "D_equal":  {"status": make_status(1, 1), "patch": {GOT + 0x8054: SRC}},
    "Z_zero":   {"status": make_status(1, 1), "patch": {GOT + 0x34AC: SRC}},
    "S_small":  {"status": make_status(1, 1), "patch": {GOT + 0x34AC: SRC + 0x40}},
    "X_exact":  {"status": make_status(1, 1), "patch": {GOT + 0x34AC: SRC + 0x8000}},
    "P_pa0":    {"status": make_status(1, 1), "va2pa": lambda v: 0},
    "N_base":   {"status": make_status(1, 1)},
    "U_sp_minus4": {"status": make_status(1, 1), "sp_off": 4},
    "K_crefail": {"status": make_status(1, 1), "ret": {n: 0xFFFFFFD7 for n in
                  ("CRE_TSK", "CRE_SEM", "CRE_FLG", "CRE_MBF", "CRE_MPL")}},
    "L1_sndfail": {"status": make_status(1, 1), "ret": {"osal_snd_msg": 0xFFFFFFE1, "osal_free_msg": 0x55}},
    "L2_vallocfail": {"status": make_status(1, 1), "ret": {"osal_valloc_msg_wait": 0xFFFFFFE1}},
    "L3_first_valloc_fail": {"status": make_status(1, 1), "ret": {"osal_valloc_msg_wait": [0xFFFFFFE1, 0, 0xFFFFFFE1, 0, 0xFFFFFFE1, 0]}},
    "L4_direct_fail": {"status": make_status(1, 1), "ret": {"osal_snd_sync_direct": 0xFFFFFC16}, "direct_write": False},
}
STALL = {
    "B_dma_stall": {"status": make_status(None, 0)},
    "C_fill_stall": {"status": make_status(0, None)},
}


def main():
    img = open(sys.argv[1], "rb").read()
    assert hashlib.sha256(img).hexdigest() == IMG_SHA, "wrong input"
    out, cover, allexec, forb = {}, {}, set(), set()
    for name, sc in SCEN.items():
        runs = []
        for seed in (0x10203040, 0xA0B0C0D0):
            for lr in (SENT, SENT | 1):
                res, ev, w, r, ex, br, fb, uc = run(img, sc, seed, lr)
                s = summarize(name, res, ev, w, r, uc, lr)
                runs.append(s)
                allexec |= ex; forb |= set(fb)
                for a, o in br.items(): cover.setdefault(a, set()).update(o)
        base = {k: v for k, v in runs[0].items() if k not in ("scratch_out", "callee_saved_ok")}
        same = all({k: v for k, v in x.items() if k not in ("scratch_out", "callee_saved_ok")} == base for x in runs)
        out[name] = dict(base, all_4_runs_identical=same,
                         callee_saved_ok_all=all(x["callee_saved_ok"] for x in runs),
                         scratch_out=[x["scratch_out"] for x in runs])
    for name, sc in STALL.items():
        res, ev, w, r, ex, br, fb, uc = run(img, sc, 0x10203040, SENT, limit=200_000)
        s = summarize(name, res, ev, w, r, uc, SENT)
        out[name] = {k: s[k] for k in ("returned", "pc", "err", "faults", "starts", "dma_busy_reads",
                                       "fill_status_reads", "mmio_write_addrs", "sequence")}
        out[name]["pc_now"] = hex(res["pc"])
    def fn(a):
        for lo, hi, nm in ((0x635DC810, 0x635DC97C, "entry_pre_body"), (0x635DCAFC, 0x635DCBA0, "create"),
                           (0x635DC770, 0x635DC802, "logger"), (0x635DC720, 0x635DC764, "stamp"),
                           (0x635DC764, 0x635DC770, "tag"), (0x635DC708, 0x635DC718, "write_helper"),
                           (0x63C01D7C, 0x63C01DC2, "kind_helper"), (0x63AB877C, 0x63AB8900, "memset_arm")):
            if lo <= a < hi: return nm
        return "other:%x" % a
    cov = {}
    for a, o in sorted(cover.items()):
        cov.setdefault(fn(a), []).append([hex(a), sorted(o)])
    out["branch_coverage"] = cov
    out["forbidden_insns"] = sorted(forb)
    out["executed_insns"] = len(allexec)
    rng = {}
    for a, t in allexec:
        k = fn(a); k = "other" if k.startswith("other") else k
        rng.setdefault(k, set()).add(a)
    out["executed_ranges"] = {k: [hex(min(v)), hex(max(v)), len(v)] for k, v in sorted(rng.items())}
    out["executed_other"] = sorted(hex(a) for a, t in allexec if fn(a).startswith("other"))
    return out


if __name__ == "__main__":
    print(json.dumps(main(), indent=1, sort_keys=True))
```

### xref_scan.py

```python
"""Whole-image scan for references to entry(pre) 0x635c6044 / Thumb body 0x635dc810.
Usage: python -I xref_scan.py <av-cam.bin>
Scans: Thumb-2 BL/BLX/B.W at every halfword, ARM BL/BLX/B at every word, aligned and unaligned
data words equal to the targets (+/- Thumb bit), and MOVW/MOVT (Thumb T3/T1, ARM) pairs within 16 bytes."""
import struct, sys
d = open(sys.argv[1], "rb").read(); B = 0x635C6000
T = {0x635C6044, 0x635DC810}
WORDS = {0x635C6044, 0x635C6045, 0x635DC810, 0x635DC811}
hits = []
def s(v, bits): return v - (1 << bits) if v & (1 << (bits - 1)) else v
for off in range(0, len(d) - 3, 2):
    h1, h2 = struct.unpack_from("<HH", d, off)
    if (h1 & 0xF800) == 0xF000 and (h2 & 0xC000) in (0xC000, 0x8000):
        S = (h1 >> 10) & 1; J1 = (h2 >> 13) & 1; J2 = (h2 >> 11) & 1
        I1 = 1 - (J1 ^ S); I2 = 1 - (J2 ^ S)
        k = h2 & 0xD000
        if k in (0xD000, 0xC000, 0x9000):
            imm = (S << 24) | (I1 << 23) | (I2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
            pc = B + off + 4
            tgt = (pc + s(imm, 25)) & 0xFFFFFFFF
            if k == 0xC000: tgt &= ~3; tgt = ((pc & ~3) + s(imm, 25)) & 0xFFFFFFFF
            if tgt in T: hits.append(("thumb_" + {0xD000: "bl", 0xC000: "blx", 0x9000: "b.w"}[k], hex(B + off), hex(tgt)))
for off in range(0, len(d) - 3, 4):
    w = struct.unpack_from("<I", d, off)[0]
    if (w >> 25) & 7 == 5:
        imm = s(w & 0xFFFFFF, 24) << 2; pc = B + off + 8
        tgt = (pc + imm) & 0xFFFFFFFF
        if (w >> 28) == 0xF: tgt = (tgt + (((w >> 24) & 1) << 1)) & 0xFFFFFFFF
        if tgt in T: hits.append(("arm_b/bl/blx", hex(B + off), hex(tgt)))
for off in range(0, len(d) - 3):
    w = struct.unpack_from("<I", d, off)[0]
    if w in WORDS: hits.append(("data_word" + ("" if off % 4 == 0 else "_unaligned"), hex(B + off), hex(w)))
# MOVW/MOVT halves: low 0x6044/0x6045/0xc810/0xc811, high 0x635c/0x635d
def t_mov(h1, h2):
    imm = ((h1 & 0xF) << 12) | (((h1 >> 10) & 1) << 11) | (((h2 >> 12) & 7) << 8) | (h2 & 0xFF)
    return imm, (h2 >> 8) & 0xF
lows, highs = [], []
for off in range(0, len(d) - 3, 2):
    h1, h2 = struct.unpack_from("<HH", d, off)
    if (h1 & 0xFBF0) == 0xF240: imm, rd = t_mov(h1, h2); lows.append((off, rd, imm))
    if (h1 & 0xFBF0) == 0xF2C0: imm, rd = t_mov(h1, h2); highs.append((off, rd, imm))
for off in range(0, len(d) - 3, 4):
    w = struct.unpack_from("<I", d, off)[0]
    if (w & 0x0FF00000) == 0x03000000: lows.append((off, (w >> 12) & 0xF, ((w >> 4) & 0xF000) | (w & 0xFFF)))
    if (w & 0x0FF00000) == 0x03400000: highs.append((off, (w >> 12) & 0xF, ((w >> 4) & 0xF000) | (w & 0xFFF)))
hi_idx = {}
for off, rd, imm in highs: hi_idx.setdefault(rd, []).append((off, imm))
pairs = 0
for off, rd, imm in lows:
    for hoff, himm in hi_idx.get(rd, []):
        if 0 < hoff - off <= 16:
            pairs += 1
            if ((himm << 16) | imm) in WORDS: hits.append(("movw_movt", hex(B + off), hex((himm << 16) | imm)))
print("movw/movt pairs examined:", pairs)
for h in hits: print(*h)
print("hits:", len(hits))
```

### pic_scan.py

```python
"""PIC pair scan: Thumb `ldr rd,[pc,#imm]` followed within 32 bytes by `add rd, pc`; value = literal + add_addr + 4.
Usage: python -I pic_scan.py <av-cam.bin>"""
import struct, sys
d = open(sys.argv[1], "rb").read(); B = 0x635C6000
T = {0x635C6044, 0x635C6045, 0x635DC810, 0x635DC811}
n = 0; hits = []
for off in range(0, len(d) - 1, 2):
    h = struct.unpack_from("<H", d, off)[0]
    if (h & 0xFF78) == 0x4478:                      # add rd, pc (T2 encoding, rm = pc)
        rd = (h & 7) | ((h >> 4) & 8)
        for back in range(2, 34, 2):
            o = off - back
            if o < 0: break
            l = struct.unpack_from("<H", d, o)[0]
            if (l & 0xF800) == 0x4800 and ((l >> 8) & 7) == rd:   # ldr rd,[pc,#imm8*4]
                lit = ((B + o + 4) & ~3) + (l & 0xFF) * 4
                if B <= lit < B + len(d) - 3:
                    v = (struct.unpack_from("<I", d, lit - B)[0] + B + off + 4) & 0xFFFFFFFF
                    n += 1
                    if v in T: hits.append((hex(B + o), hex(B + off), hex(v)))
                break
print("ldr+add pc pairs resolved:", n); print("hits:", hits)
```
