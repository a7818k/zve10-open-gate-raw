# E1907 - av-cam work-DMA/fill completion, cache maintenance, and the suspend entry contract

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, no USB, no network. All addresses are av-cam virtual addresses unless an ELF section is named. Every execution below runs original instructions in Unicorn with constructed fixtures. Fixtures are listed under Assumptions.

| Input | SHA-256 |
| --- | --- |
| `nflasha3/av-cam.bin` (16,674,456 bytes, base `0x635c6000`) | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `nflasha15/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `nflasha3/vmlinux.bin` (only for the cache-function table) | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |

Tools: Python 3.14.5, Capstone 5.0.7, Unicorn 2.1.4. Scope: shard `S1A_oril_boot_rtos` ABI items `dma-coherency` and `vector-3`. The map-first queries were `dma-coherency`, `0xF0102000`, `0x635dca88`, `0x635c6068` and `suspend`. They lead to qemu-a6400 claims C12, C13 and C30 and to E0639, E0640, E0642, E0644, E0765 and E0766, which this record builds on.

## Service table names

Every av-cam call into Linux on these paths goes through a nine-instruction thunk (for example `0x635dd7fc..0x635dd80e`). The thunk reads `[GOT+0x6914]` (`0x635c6000`, the ORIL header), then header `+0x14` (descriptor `0x635c60b4`), then descriptor `+K`. In liro.ko `.init.text+0x410..0x424`, the loader passes descriptor `+0x24` as the memcpy destination. The source is the ABS32 literal at `+0x4b0`, which resolves to `.init.data+0`. So a thunk with offset K calls the `.init.data` slot `K-0x24`, and the slot's name comes from `.rel.init.data`. The thunks used here, with their slots:

| av-cam thunk | slot | liro.ko symbol | | av-cam thunk | slot | liro.ko symbol |
| --- | --- | --- | --- | --- | --- | --- |
| `0x635dcce4` | +0x000 | CRE_TSK | | `0x635dd084` | +0x0e8 | del_mpl |
| `0x635dcd00` | +0x00c | del_tsk | | `0x635dd0f4` | +0x108 | del_cyc |
| `0x635dcd8c` | +0x024 | ter_tsk | | `0x635dd180` | +0x124 | del_alm |
| `0x635dce6c` | +0x04c | CRE_SEM | | `0x635dd2d0` | +0x158 | def_inh |
| `0x635dce88` | +0x058 | del_sem | | `0x635dd3e8` / `0x635dd404` / `0x635dd420` | +0x1b0 / +0x1b4 / +0x1b8 | osal_snd_msg / osal_snd_sync_msg / osal_snd_sync_direct |
| `0x635dcef8` | +0x068 | CRE_FLG | | `0x635dd4ac` / `0x635dd4c8` | +0x1cc / +0x1d0 | osal_valloc_msg_wait / osal_free_msg |
| `0x635dcf14` | +0x074 | del_flg | | `0x635dd7e0` | +0x2d4 | malloc_reset |
| `0x635dcfdc` | +0x0a4 | CRE_MBF | | `0x635dd7fc` / `0x635dd818` | +0x2d8 / +0x2dc | cache_flush_range / cache_inv_range |
| `0x635dcff8` | +0x0b0 | del_mbf | | `0x635dd834` / `0x635dd850` / `0x635dd86c` | +0x2e0 / +0x2e4 / +0x2e8 | arch_phys_to_noncache / arch_phys_to_cache / arch_va_to_phys |
| `0x635dd068` | +0x0dc | CRE_MPL | | | | |

The address-kind helper `0x63c01d7c(addr, kind, sel)` has these static branches. Kind 0x12 with sel 0 or 1 tail-calls arch_va_to_phys. Kind 0x11 and kind 0x10 with sel 2 call arch_phys_to_cache, and with sel 3 call arch_phys_to_noncache. Kind 0x11 with sel 0, and kind 0x10 with sel 1, return addr unchanged. Every other combination returns 0. Only (0x12, 0) runs on the paths below.

## dma-coherency: entry(pre) fill and copy, executed end to end

Run: ARM `0x635c6044` with a return sentinel. The three MMIO pages `0xF0102000`, `0xF30A1000` and `0xF3400000` are mapped to a register-file fixture. Reads return the last value written, except for two scripted status words. Every other device address is unmapped, so any access to it would fault. Thumb `0x635dc810` does the following, and the trace matches E0640/E0642 access for access:

| Step | Original behaviour (observed in replay) |
| --- | --- |
| 1 | Logger (1,0x94). `0xF3400260` and `0xF3400060` = 0x15. |
| 2 | Fill engine: `0xF30A1280` = 0x20, `+0x128c` = 0, `+0x12a0` = arch_va_to_phys(`0x6403a000`) and `+0x12a4` = 0x497a26 (GOT `+0x940` minus GOT `+0x6bc4`, a VA difference). Then `+0x12ac/+0x12b4/+0x12bc/+0x12c4` = 0 and `+0x1280` = 0x21 (start). |
| 3 | When GOT `+0x5758` (0x644d3380) differs from GOT `+0x8054` (0x645acf00), each is converted with arch_va_to_phys. The word count is (GOT `+0x34ac` - GOT `+0x5758`) >> 2 = 0x33b99. |
| 4 | Work DMA: `0xF0102030` = 1, `+0x008` = 0x40, `+0x00c` = 0x40, `+0x1c8` = 0. For each chunk: `+0x1c0` = source PA, `+0x1c4` = destination PA, `+0x1cc` = 0x1c491000 for a full 0x1000-word chunk or 0x1c491000 OR remainder for the last one, then `+0x1d0` = 1. Then `+0x01c` is read until bit 6 is clear. PAs advance by 0x4000. |
| 5 | After the last chunk, `0xF0102030` = 0. Only then is `0xF30A1284` read until bit 31 is clear (signed `blt`). Then `0xF30A1200` = 0x10, `0xF3400064` and `0xF3400264` = 0x15, table creation `0x635dcafc`, and logger (0xf1,0xae) before the poll and (0x11,0xb6) at the end. The return value is r0 = `0x635c6058`. |

Every programming store goes through `0x635dc708`, which writes the value, reads the register back and stores the read-back at `0x6450413c` (GOT `+0x6a00`). Status reads go through `0x63c01d50`.

| Scenario | Result |
| --- | --- |
| A: DMA busy for 2 reads after each start, fill busy for 3 reads | Returned to sentinel, r0 `0x635c6058`. 52 starts, control words {0x1c491000, 0x1c491b99}, 0x33b99 words = 0xcee64 bytes. Source `0x044d3380..0x0459f380`, destination `0x045acf00..0x04678f00`. 156 busy reads and 4 fill-status reads. arch_va_to_phys was called with `0x6403a000`, `0x644d3380`, `0x645acf00`. |
| E: both status words always idle (QEMU-like) | Page `0xF0102000`: 213 stores and 265 reads. 478 accesses, equal to E0640's trace count. E0639's 213 work-DMA stores also match. |
| F: status 0xffffffbf (DMA) and 0x7fffffff (fill) | Both loops exit after one read. Only DMA bit 6 and fill bit 31 hold the loops. |
| B: DMA bit 6 never clears, 200,000-instruction cap | Stopped inside the poll at `0x635dc92c` after 33,264 reads on the first chunk. The engine stays enabled and the fill status is never read. This is a bounded stop, not success. There is no timeout path. |
| C: fill bit 31 never clears, same cap | Stopped at `0x635dc94a` after the DMA was disabled. `0xF30A1200` is never written. |
| D: GOT `+0x8054` patched equal to `+0x5758` | No access to page `0xF0102000`, one arch_va_to_phys call, and the fill is still polled. |
| Small (0x10 words) and exact (0x2000 words) end-word patches | One start with control 0x1c491010. Two starts with 0x1c491000 and no zero-length trailing chunk. |

Branch coverage across A, E, D and the two size patches reached both outcomes of all 5 conditional branches in `0x635dc810..0x635dc97c`. Two identical runs of A produced the same MMIO log and service-call list.

Runtime driver, from separate original replays. `0x63d79f0c` maps channels 0..7 to unit 0 and channels 8..15 to unit 1 (channel - 8). Any other value becomes unit 0, channel 6. `0x63a59e70(ch)` writes `1 << c`, where c is the in-unit channel from the mapper (ch for 0..7, ch-8 for 8..15, 6 otherwise; `lsls.w r2, r1, r2` at `0x63a59e8c`), to unit base `+0x08` and `+0x10`, then reads `+0x10` back and stores it at the word named by GOT `+0x2d34` (`0x63a59e94..0x63a59e9a`). `0x63a5a0f8(ch, out)` stores the low 12 bits of `unit_base + 0x10c + 0x20*c` (`lsls r2, r2, #5` at `0x63a5a110`). Replays for channels 0, 6, 7, 8, 14, 15, 16 and -1 hit `0xF0102xxx` for channels 0..7, `0xF0103xxx` for 8..15, and channel 6 for 16 and -1. So the boot routine's `+0x1c0..+0x1d0` block is channel 6 of unit 0, at `+0x100 + 0x20*c`. The 0x40 stride inferred in E0640 is corrected to 0x20 per channel, and a second unit at `0xF0103000` is computed, not stored as a literal.

### Cache maintenance

- The executed blocks of entry(pre) and suspend were disassembled. Neither path contains MCR, MRC, DSB, DMB, ISB, CPSID, CPSIE, WFI or SVC instructions, and neither calls cache_flush_range or cache_inv_range. av-cam issues no CPU cache maintenance around the fill, the work-DMA copy or the CPU restore.
- liro.ko `tsk_entry` reads the image in 0x1000-byte vfs_read calls. Only when the final call returns 0 does it call the function at `cpu_cache+0x10` with (image start, end of data read) at `.init.text+0x264..0x274`, before the entry(pre) call at `+0x440`. This was observed statically and not replayed. In vmlinux.bin, the only word sequence starting with v7_flush_icache_all and v7_flush_kern_cache_all is at file offset `0x3aca90`. Its `+0x10` is v7_coherent_kern_range and its `+0x1c` is v7_dma_map_area, which matches the Linux 3.0.27 `cpu_cache_fns` order (vermagic `3.0.27_nl-rt106+`). That `cpu_cache` holds this table at run time is inferred. No outer (PL310) maintenance call appears on this loader path.
- liro.ko `cache_flush_range(pa, size)` (`.text+0xa00`) and `cache_inv_range(pa, size)` (`+0x9a4`) were replayed with stubs for arch_phys_to_cache, cpu_cache and outer_cache. Both convert pa with arch_phys_to_cache and return early if the result is 0. Otherwise they call `cpu_cache+0x1c` (dma_map_area) with (va, size, 1) for flush or (va, size, 2) for inv. Then, if `outer_cache+4` (flush) or `outer_cache+0` (inv) is non-null, they call it with (pa, pa+size). In the upstream 3.0 struct, +0 and +4 are inv_range and clean_range, but those member names are not verified against this kernel. Direct BL/B.W callers in av-cam: 69 sites for the cache_flush_range thunk, 30 for the cache_inv_range thunk, 55 for the arch_va_to_phys thunk and 1,233 for the kind helper `0x63c01d7c`.

## vector-3: suspend, from caller to return

Caller (liro.ko, replayed). `liro_suspend` (`.text+0x360`) and `proc_suspend` (`+0x524`) call header `+0x18` with `blx r3` at `+0x3d0` and `+0x598`. The replays started after pm_get_state, with printk relocated to a return stub and r4 pointing at a scratch object whose `+0x2c` is the ORIL base. Each run stopped on reaching ARM `0x635c6068`, with r0 = 1 for state 4 and r0 = 0 for states 3 and 0. Before the call, both sites copy descriptor words `+0x00..+0x20` (9 words) into the module object. The av-cam body overwrites r0 and r1 before reading them, so the flag is not consumed.

Body: ARM `0x635c6068` pushes r4-r12 and lr, does `blx 0x635dca88`, pops, and returns with `bx lr`. The replay entered the ARM wrapper with seeded r4-r12, r0 = 0x11111111 and r1 = 0x22222222. Named stubs recorded every service call. The run returned to the sentinel in ARM state, with r4-r12 and SP preserved and r0 = 0. The 859 service calls happened in this order:

| # | Original call | Count, arguments |
| --- | --- | --- |
| 1 | logger (3,0xed) | osal_valloc_msg_wait, osal_snd_sync_direct, osal_snd_msg |
| 2 | teardown `0x635dcc18`: interleaved ter_tsk(id), del_tsk(id) | 137 task IDs 0x1..0xc9 from the table at `0x64506c58` (stride 0x9c) |
| 3 | del_sem / del_flg / del_mbf / del_mpl | 50 (`0x64505cc8`, stride 0x24) / 36 (`0x645067d8`, 0x20) / 76 (`0x64504768`, 0x48) / 2 (`0x645063d0`, `+0x84`) |
| 4 | del_cyc, del_alm, def_inh(id, 0) | 1 (`[0x64504140]`), 12 IDs 0x5..0x10 (`0x645064d8`, 0x40), 94 IDs 0x23..0xd8 (`0x64504188`, 0x10), r1 = 0 for every def_inh |
| 5 | malloc_reset | r0 = 0, the teardown's return value. The other registers are residue. |
| 6 | logger (0xb,0x150) | three service calls as in row 1 |
| 7 | ARM `0x63ab877c` (r0 `0x6403a000`, r1 0, r2 0x497a26) | all 4,815,398 bytes are zero afterwards and both guard bytes are kept |
| 8 | ARM `0x63ab8098` (dst `0x644d3380`, src `0x645acf00`, n 0xcee64) | destination equals source except the 12-byte phase record. The source is unchanged and the guard word at `0x645a21e4` is kept. |
| 9 | logger (0x1b,0x163) | three service calls |
| 10 | create `0x635dcafc`: CRE_TSK(id, entry+4) x137, CRE_SEM x50, CRE_FLG x36, CRE_MBF x76, CRE_MPL x2 | the same tables, read after step 8, with ID lists equal to steps 2-3 |
| 11 | tail-call logger (0x13,0xfc) | its r0 is the vector's return value |

The phase record at `0x64504130` lies inside the restore destination. After the run it reads (1,0,0x13,0,0xfc,0). That record, the object tables and the GOT word that follows the range are all addressed by the code on this path. With a 251-byte patterned backup, the CRE_TSK IDs equalled the pattern words at the table addresses, so creation reads the restored data. The cycle handler, the alarms and the interrupt handlers removed in step 4 are not recreated in suspend. Static decoding shows `0x635dcbbc`, called by the entry(main) body `0x635dc9f4` (which resume reaches per E0765), creating CRE_CYC, CRE_ALM and def_inh(id, entry+4).

Logger `0x635dc770(phase, arg)`, all branches executed:

- It writes the phase record: byte 1, byte 0, phase truncated to a byte, byte 0, word arg, word 0.
- Primary path: osal_valloc_msg_wait(0x8f013a, &m, 0x2c, 0). The message gets u16 2, u16 0xbf, word 0 and word 0xc. `0x635dc720(m+0x10)` calls osal_snd_sync_direct(0x910042, local) and copies the 8 bytes at local+0x18 into m+0x10 whatever that call returns. The 12-byte record goes to m+0x18. Word 0x8f013a is stored at m-4. osal_snd_msg(0x8f013a, m) returning 0 makes the logger return 0.
- Fallback, entered when the first valloc or snd_msg is non-zero: osal_valloc_msg_wait(0x8f0313, &m, 0x20, 0). If that fails, its value is returned. Otherwise the message gets u16 0xf, u16 0xbf, words 0 and 0, the same stamp, and 0x8f013a at m-4. Then come osal_snd_sync_msg(0x8f0313, m) and osal_free_msg(0x8f0313, m), and the free result is returned.
- Variants run: valloc fails (returned the free_msg fixture 0x55), snd fails (0x55, and the first message was not freed), both vallocs fail (returned 0xffffffe1), and sync_direct returns non-zero. `0x635dc720(NULL)` returns 0xfffffc00.

Coverage: across the image-data run, a patterned-backup run and the five logger fixtures, both outcomes of every conditional branch were reached in suspend body `0x635dca88` (0 branches), teardown (6), create (4), logger (3), stamp `0x635dc720` (2) and tag `0x635dc764` (0). No memory outside the image, stubs, stack and message buffers was touched, and no unmapped-access fault occurred. Two image-mode runs gave identical call lists and identical results.

## Reproduction

Set `image`, `module` and `kernel` to the three extracted inputs. The listing commands follow E0765/E0766:

```sh
python -m tools.research.bl_disasm dis 0x635c6068 0x10 --arm --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dca88 0x60 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dc810 0x16c --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dcc18 0xac --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x63c01d7c 0x46 --base 0x635c6000 --file "$image"
llvm-objdump -dr --section=.text --section=.init.text "$module"
llvm-objdump -r --section=.init.data "$module"
```

The replay below loads the image from the path the reader gives. It reproduces scenario A and the image-mode suspend run (`python -I e1907.py "$image"`, about 0.3 s). The other scenarios change only the status lambdas, one GOT word, or the stub return values, as listed above.

```python
import hashlib, struct, sys
from unicorn import Uc, UcError, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC

IMG = open(sys.argv[1], "rb").read()
assert hashlib.sha256(IMG).hexdigest().startswith("90d515cfec8b936f")
BASE, END, SVC, STUB, MSG, SP, SENT = 0x635C6000, 0x64700000, 0x635C60D8, 0x20000000, 0x30000000, 0x10000000, 0x0F000000
NAMES = {0x0: "CRE_TSK", 0xC: "del_tsk", 0x24: "ter_tsk", 0x1CC: "osal_valloc_msg_wait",
         0x2D4: "malloc_reset", 0x2E8: "arch_va_to_phys"}          # extend from the table above

def machine(status=None):
    u = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    u.mem_map(BASE, END - BASE); u.mem_write(BASE, IMG)
    for b in (STUB, MSG, SENT): u.mem_map(b, 0x10000)
    u.mem_map(SP - 0x10000, 0x20000)
    for i in range(209):                       # stand-in for the liro.ko .init.data copy
        u.mem_write(STUB + 4 * i, b"\x70\x47\x00\xbf")
        u.mem_write(SVC + 4 * i, struct.pack("<I", (STUB + 4 * i) | 1))
    calls, mmio = [], []
    def svc(uc, addr, size, _):
        name, ret = NAMES.get(addr - STUB, hex(addr - STUB)), 0
        r0, r1 = uc.reg_read(UC_ARM_REG_R0), uc.reg_read(UC_ARM_REG_R1)
        if name == "osal_valloc_msg_wait":     # fixture: zeroed message buffer
            p = MSG + 0x100 + 0x80 * len(calls) % 0x8000
            uc.mem_write(p - 4, bytes(0x80)); uc.mem_write(r1, struct.pack("<I", p))
        elif name == "arch_va_to_phys":        # fixture: VA - 0x60000000, as in E0640/E0642
            ret = (r0 - 0x60000000) & 0xFFFFFFFF
        calls.append((name, r0, r1)); uc.reg_write(UC_ARM_REG_R0, ret)
    u.hook_add(UC_HOOK_CODE, svc, begin=STUB, end=STUB + 4 * 209)
    if status is not None:                     # register file with scripted status words
        regs, reads = {}, {}
        def rd(uc, off, size, page):
            a = page + off; reads[a] = reads.get(a, 0) + 1
            v = status[a](reads[a], regs) if a in status else regs.get(a, 0)
            mmio.append(("R", a, v)); return v
        def wr(uc, off, size, value, page):
            a = page + off; regs[a] = value; mmio.append(("W", a, value))
            if a == 0xF01021D0: regs["since_start"] = 0
        for page in (0xF0102000, 0xF30A1000, 0xF3400000):
            u.mmio_map(page, 0x1000, rd, page, wr, page)
    return u, calls, mmio

def run(u, arm_entry, limit):
    u.reg_write(UC_ARM_REG_SP, SP); u.reg_write(UC_ARM_REG_LR, SENT)
    try: u.emu_start(arm_entry, SENT, count=limit); err = None
    except UcError as e: err = str(e)
    return hex(u.reg_read(UC_ARM_REG_PC)), err, hex(u.reg_read(UC_ARM_REG_R0))

def dma_busy(n, regs):
    regs["since_start"] = regs.get("since_start", 0) + 1
    return 0x40 if regs["since_start"] <= 2 else 0

u, calls, mmio = machine({0xF010201C: dma_busy, 0xF30A1284: lambda n, r: 0x80000000 if n <= 3 else 0})
print("entry(pre)", run(u, 0x635C6044, 20_000_000))   # ('0xf000000', None, '0x635c6058')
w = [(a, v) for op, a, v in mmio if op == "W"]
print(sum(a == 0xF01021D0 for a, v in w), sorted({hex(v) for a, v in w if a == 0xF01021CC}))

u, calls, _ = machine()
u.mem_write(0x6403A000, b"\xa5" * 0x497A26)
u.mem_write(0x645ACF00, IMG[0x644D3380 - BASE:0x645A21E4 - BASE])  # what entry(pre) saved
print("suspend", run(u, 0x635C6068, 50_000_000))      # ('0xf000000', None, '0x0')
print(bytes(u.mem_read(0x6403A000, 0x497A26)).count(0) == 0x497A26,
      sum(c[0] == "ter_tsk" for c in calls), sum(c[0] == "malloc_reset" for c in calls))
```

The scratch harness behind the tables adds a block hook that collects executed blocks. Those blocks are then disassembled to scan for coprocessor, barrier and SVC instructions and to compute branch coverage. The liro.ko slices were run with the relocations named above applied to stub addresses.

## Assumptions and fixtures

- Each service slot is a Thumb `bx lr` stub that returns 0 unless stated otherwise. osal_valloc_msg_wait returns a zeroed buffer. arch_va_to_phys returns VA - 0x60000000, which matches the PAs QEMU recorded in E0640 and E0642 but is not a verified Linux mapping. osal_snd_sync_direct writes a fixed reply at +0x14 and +0x18.
- The MMIO fixture is a register file. Busy patterns are scripted. Hardware timing, completion interrupts and the data movement itself are not modelled.
- In image mode, the backup region holds the image's own initial-data bytes. This assumes entry(pre) ran on unchanged data and the DMA completed, as E0640 and E0644 describe. Live object tables were not perturbed before teardown.
- Teardown and creation read IDs from memory. The ID ranges reported are the image's initial values.

## Failures and corrections

- The first logger-argument capture recorded osal_valloc_msg_wait's queue and pointer instead of the logger's (phase, arg). It was replaced by an entry hook on `0x635dc770`. No result depended on the first capture.
- Running the scratch helper `s2f/dis.py` from its own directory shadows the standard-library module `dis` and breaks Capstone. It needs `python -P`.
- An attempt to confirm the outer_cache member order from vmlinux.bin's l2x0 init code failed. The base guess did not match, and the literal hits landed in unrelated network code. That order therefore stays inferred.
- E0640's "further channels at a 0x40 stride" inference is corrected: the original driver uses 0x20 per channel from `+0x100`, and channel 6 is the boot channel.

## Not established

- What the Linux services do: task termination of running av-cam tasks, malloc_reset and def_inh with a null handler. The physical behaviour and timing of the fill engine, the work DMA and their interrupts. The `+0x008`, `+0x00c`, `+0x1c8` roles and the upper bits of `+0x1cc`.
- Whether the av-cam region is cacheable in Linux, and whether L1 or the outer PL310 holds dirty lines for the DMA source or fill target when entry(pre) runs. The paths shown perform only the loader's `coherent_kern_range` and no outer maintenance.
- The runtime 16-channel driver (`0x63a59e70..0x63a5acb4`, descriptor submit `0x63a5a9d8`): its descriptor format, completion signalling, and whether its callers clean or invalidate buffers. The 69 cache_flush_range and 30 cache_inv_range call sites are located but not attributed.
- Whether the backup at `0x645acf00` has other readers. The meaning of the caller's pm_get_state value 4.

## Next boundary

Replay the runtime work-DMA submit path `0x63a5a9d8` and one caller with a descriptor fixture to establish its completion and cache-maintenance contract. Resolve the kernel's `outer_cache` assignment, and the Linux mapping type of the av-cam window, from vmlinux.bin with a verified load base. Then decide the coherency of the entry(pre) DMA source from that mapping type.
