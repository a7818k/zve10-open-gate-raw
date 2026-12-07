# E1905 - ORIL exit entry and the av-cam time base

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or network access. This record completes two S1A ABI items: header entry `exit` (vector-5) and the `timer-tick` contract. It extends [E0765](0765-oril-header-loader-roles.md), which stopped the exit probe before service-table access, and [E0766](0766-oril-loader-command-record-and-time.md), which replayed liro.ko `get_tim` without the av-cam caller or the timeout paths.

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `av-cam.bin` (flat ORIL, VA `0x635c6000`) | 16,674,456 | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| `nflasha15/kmod/liro.ko` | - | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| `nflasha3/vmlinux.bin` (ARM, base `0x60108000`) | 4,085,888 | `12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707` |

Tools: Python 3.14.5, Unicorn 2.1.4, Capstone 5.0.9 through `tools.research.bl_disasm`, Apple LLVM 17 `objdump` for the module listing and relocations, and `tools.research.decode_kernel_kallsyms` for kernel symbol addresses (24,600 symbols). Both replays hash every input and execute only original instructions. Fixtures are named in each section.

## 1. Exit entry (header +0x20, VA 0x635c6088)

### Static path

The ARM wrapper at `0x635c6088` executes `push {r4-r12, lr}`, `blx 0x63c01d72`, `pop {r4-r12, lr}`, `bx lr`. The Thumb target sets r0=5 and r1=0x137 and branches with `b.w` to the shared phase logger at `0x635dc770`. The logger makes five indirect calls through the image's own service-call stubs. Each stub reads the GOT word at `0x645a8af8`, which holds the image base `0x635c6000`, then header +0x14 (`0x635c60b4`, the descriptor), then a descriptor slot. The descriptor slot offsets minus 0x24 give service-table offsets. liro.ko `.rel.init.data` names those offsets:

| Image stub | Descriptor slot | Service offset | liro.ko symbol |
| --- | --- | --- | --- |
| `0x635dd4ac` | +0x1f0 | +0x1cc | `osal_valloc_msg_wait` |
| `0x635dd420` | +0x1dc | +0x1b8 | `osal_snd_sync_direct` |
| `0x635dd3e8` | +0x1d4 | +0x1b0 | `osal_snd_msg` |
| `0x635dd404` | +0x1d8 | +0x1b4 | `osal_snd_sync_msg` |
| `0x635dd4c8` | +0x1f4 | +0x1d0 | `osal_free_msg` |

The image code also calls two internal helpers. `0x635dc720(p)` clears 8 bytes at p and zeroes a 0x20-byte stack request with ARM `0x63ab877c`. It stores 0x20 in the first request word, calls `osal_snd_sync_direct(0x910042, request)`, and copies request bytes +0x18..+0x1f to p. The copy is unconditional. The helper returns either the service status or request word +0x14. A null p returns 0xfffffc00 without a request. The logger never passes null and discards the value. `0x635dc764(msg)` stores the literal `0x008f013a` at msg-4.

### Contract established by replay

- **Entry state.** The caller must enter in ARM state. LR may have either parity because the wrapper returns through the original `bx lr`. No incoming r0-r3 value affects behavior. The Thumb code overwrites r0/r1. The logger's `push {r0, r1, r2, ...}` only reserves stack slots, so the incoming r2 reappears solely in r3 at return. Two different seeded register files produced byte-identical calls, memory effects and r0 in every scenario.
- **Memory read outside the stack.** Header +0x14, GOT word `0x645a8af8`, the five service slots `0x635c6288`, `0x635c628c`, `0x635c6290`, `0x635c62a4` and `0x635c62a8`, literal pools, the 12-byte record at `0x64504130`, and the fixture message buffers. No other address was read.
- **Phase record.** The first stores write `0x64504130`: +0 byte 1, +1 byte 0, +2 byte 5 (phase), +3 byte 0, +4 word 0x137, +8 word 0. These stores occur before any service call on every path, including when both allocations fail.
- **Primary report.** `osal_valloc_msg_wait(0x8f013a, &slot, 0x2c, 0)`. On status 0 the logger uses the pointer that the service stored in the slot. It then writes these message fields: +0 u16 2, +2 u16 0xbf, +4 word 0, +8 word 0xc, +0x10..+0x17 the eight request bytes from `0x910042`, and +0x18..+0x23 a copy of the 12-byte record. The tag word at msg-4 is `0x008f013a`. Bytes +0x0c..+0x0f and +0x24..+0x2b are not written. The logger then calls `osal_snd_msg(0x8f013a, msg)`. If that returns 0, exit returns r0=0. On this path the image does not free the message.
- **Fallback report.** This path runs when the first allocation or `osal_snd_msg` returns nonzero. It calls `osal_valloc_msg_wait(0x8f0313, &slot, 0x20, 0)`. If that status is nonzero, exit returns it. Otherwise the logger writes +0 u16 0xf, +2 u16 0xbf, +4 word 0, +8 word 0, the time bytes at +0x10..+0x17 and tag `0x008f013a` at msg-4. Bytes +0x0c..+0x0f and +0x18..+0x1f are not written. It calls `osal_snd_sync_msg(0x8f0313, msg)`, ignores its status, calls `osal_free_msg(0x8f0313, msg)` and returns that status. If `osal_snd_msg` failed, the image makes no free call for the first message.
- **Registers at return.** r4-r12, SP and LR are restored to their entry values. The CPU state follows LR bit 0. Observed scratch values were r1=5, r2=the last slot word, and r3=the incoming r2. These scratch values are not contract outputs. The maximum stack depth below the caller's SP is 0x78 bytes on paths with a message and 0x50 bytes when both allocations fail.
- **Service argument registers.** The `snd`, `free` and `sync_direct` calls use r0/r1 only. At those calls r2 holds the GOT offset 0x6914 and r3 holds the stub target. Neither is an argument formed by the caller.

| Scenario (service returns) | Ordered service calls | exit r0 |
| --- | --- | ---: |
| A: alloc 0, direct 0, send 0 | valloc(0x8f013a,0x2c), sync_direct(0x910042), snd_msg(0x8f013a) | 0 |
| B: alloc 0, send E, alloc 0, sync 0x77, free 0x55 | A's three calls, then valloc(0x8f0313,0x20), sync_direct, snd_sync_msg, free_msg | 0x55 |
| C: alloc E, alloc 0, sync 0, free 0 | valloc(0x8f013a), valloc(0x8f0313), sync_direct, snd_sync_msg, free_msg | 0 |
| D: alloc E, alloc E-1 | valloc(0x8f013a), valloc(0x8f0313) | E-1 (`0xfffffc16`) |
| E: direct returns E | same as A; message +0x10 still receives request bytes +0x18..+0x1f | 0 |
| F: direct returns E, writes nothing | same as A; message +0x10..+0x17 is zero from the request memset | 0 |

Each scenario ran with LR `0x71000000` (ARM) and `0x71000001` (Thumb) and two register seeds, giving 24 runs. All 24 returned to the sentinel through the original `bx lr` in the expected state. Two complete runs produced byte-identical receipts with SHA-256 `200f53031a8ccd13f1f99dc64f858bf30fb09c45a669ce6dea16f9a50275c096`. An earlier 20-run receipt without scenario F (`4f23a4c189086f4441de2432df3ef0ef05203b773ff29b00a5805601517fdd08`) is preserved in scratch. Its 20 common runs agree.

### Caller

liro.ko never calls header +0x20. The only access to the field is the `tsk_entry` printk argument load at `.init.text+0x37c`. Header +0x18 (suspend) is called from `liro_suspend`, `proc_suspend` and `liro_exit`, and +0x1c (resume) from `thread_resume`. No caller of exit and no BL edge to `0x63c01d72` or `0x635c6088` exist in the image index. The contract above therefore describes the callee for any ARM caller. Whether and when exit runs on the camera is not established.

## 2. Time base (timer-tick)

### Read path, end to end

The av-cam stub at `0x635dd0bc` follows the same GOT and header +0x14 route to descriptor +0x11c, which is service +0xf8 (`get_tim`). It passes r0 unchanged and returns liro.ko's r0. The Phase 0 index records three BL callers of that stub. liro.ko `get_tim` (`.text+0x761c`) calls `hwtimer_read_clock` and `__aeabi_uidiv(value, 1000)`, stores one word at r0 and returns 0. Kernel `hwtimer_read_clock` (`0x60124cb4`) takes the CPU number from thread_info+0x14, loads the word at `0x604be020 + 20*cpu` and returns that block's +0x0c register.

This replay links the module directly to kernel code. It places liro.ko `.text` at `0x5f000000` and resolves only the two `R_ARM_CALL` relocations at +0x762c and +0x7634 to the kallsyms addresses `0x60124cb4` and `0x60258800`. A first attempt placed the module at `0x7f000000`. That attempt failed because the BL offset to the kernel exceeded the 32 MiB range and fetched `0x80124cb4`. The receipt was discarded and was not treated as evidence. The loader-installed service slot was fixed to the module's `get_tim`, matching the `.rel.init.data` +0xf8 ABS32 entry. Each of the four CPU numbers had its own fixture timer page. Only the selected CPU's +0x0c word held the test counter. The other CPUs held `0xdeadbeef`.

| Counter C | get_tim output word |
| ---: | ---: |
| 0, 999 | 0 |
| 1000 | 1 |
| 0x7fffffff | 2147483 |
| 4294966999 | 4294966 |
| 4294967000, 0xfffffffe, 0xffffffff | 4294967 |
| 0 (after wrap) | 0 |

All 36 runs, nine counters on each of four CPUs, ran from the av-cam stub through liro.ko and the kernel and returned to the Thumb sentinel. Every run returned r0=0. The only write outside the stack was the 4-byte output word, and its 12 guard bytes stayed unchanged. The reported value therefore advances from 0 to 4294967 and then falls to 0 when the 32-bit counter wraps. The final value 4294967 covers only 296 counts, 4294967000 through 4294967295.

### Unit

The kernel defines the counter's software unit. Exported `hwtimer_usleep(us)` stores 2 at the address held in thread_info+0x0c, which is the first word of the current task. It then calls `hwtimer_schedule_timeout(us)`. That function returns a negative argument immediately. Otherwise it computes `deadline = hwtimer_read_clock() + us` modulo 2^32 before `hwtimer_init_timer`. After waking, it returns `deadline - now` when that signed difference exceeds 9 and 0 otherwise. Replay results:

| Window | Inputs | Result |
| --- | --- | --- |
| usleep to `bl hwtimer_init_timer` (`0x60125680`) | C=5, us=1 / 1000; C=`0xfffffc18`, us=1000; C=`0xffffffff`, us=`0x7fffffff` | deadline 6 / 0x3ed / 0 / `0x7ffffffe`; task word 2 |
| same | us=`0x80000000` | returns `0x80000000` to the caller, no timer |
| tail `0x601256a4..0x601256b0` | (deadline, now) = (1010,1000), (1009,1000), (1000,1005), (3,`0xfffffffe`), (100,`0xfffffff0`) | 10, 0, 0, 0, 0x74 |

liro.ko converts the time argument of its own uITRON timed services from milliseconds to these counts by multiplying by 1000 modulo 2^32. The nine timed waits pass `1000*tmo` to `hwtimer_schedule_timeout`: `twai_sem`, `tslp_tsk`, `dly_tsk`, `twai_flg`, `trcv_mbx`, `tsnd_mbf`, `trcv_mbf`, `tget_mpf` and `tget_mpl` at `.text` +0x1c50, +0x302c, +0x33d4, +0x3bec, +0x4358, +0x4ccc, +0x5070, +0x58a0 and +0x6578. For each site the original `mov #1000; mul` window ran with 1, 1000, 4294967, 4294968 and 0x7fffffff. Results were 1000, 1000000, 4294967000, 704 and 4294966296. `dly_tsk` first replaces 0 with 1 at +0x33a8 (0 -> 1, 1 -> 1, 7 -> 7). The cyclic handler at +0x6ae4 re-arms with `now + 1000*period`, where `now` is the CPU clock read before the user handler runs. Examples were `0x1000+1000*10 -> 0x3710` and `0xffffff00+1000 -> 0x2e8`. The cyclic start helper at +0x68dc uses the same formula when object flag bit 2 is clear. When the bit is set, it keeps the stored expiry. `sta_alm` at +0x7284 sets `now + 1000*almtim`, with examples `0x3000+2000 -> 0x37d0` and `0xfffffff0+4294968000 -> 0x2b0`. Kernel `hwtimer_read_clock_cpu(cpu)` returns block +0x0c for CPU 0-3, and CPU 4 reaches `__bug_noarg` (`0x60111e28`). liro.ko imports no jiffies, Linux timer, hrtimer or ktime symbol. Its uITRON timed services and clock read use only the hwtimer functions listed here. Two other timed services in its table do not. Slot +0x1a0 is `osal_wai_sem_tmo` itself (av-cam stub `0x635dd394`). Slot +0x1bc is liro's `liro_osal_rcv_msg_tmo` (`.text+0xa5c`, av-cam stub `0x635dd43c`), which passes its timeout unchanged to `osal_rcv_msg_tmo` (`mov r2, r4` at `.text+0xa78`, `bl` at `.text+0xa84`). In osal_uipc.ko (SHA-256 `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567`, E1909) both sleep in `schedule()` for -1 and otherwise in Linux `schedule_timeout((tmo+9)/10)` (`.text+0x3618..0x3624` and `.text+0x4bb4..0x4bc0`), that is, milliseconds rounded up to 10 ms jiffies: the kernel's `jiffies_to_msecs` (`0x6013956c`) returns 10*j and `msecs_to_jiffies` (`0x60139710`) returns (m+9)/10, so HZ = 100. The only other time-named import is `boot_time_add`. One of its callers is service +0x198 `profile`, which forwards r0 to it and does not return a clock reading.

The kernel's `hwtimer_sync_timers` (`0x60124cec`) writes 0x32 to +0 and 0x11 to +4 of each of the four blocks. After `cpsid i` it writes 0x1032 to +0 of blocks 0, 1, 2 and 3 in order. The replay recorded those 12 ordered stores. `hwtimer_resume` calls this function when its second argument is 3.

The timer replay recorded 106 windows. Two complete runs gave byte-identical receipts with SHA-256 `607bb85d0b4a323b67dd4332f5ffb34c429d0ff64814b7b5da29ba885569f9b9`.

### Contract

- **Source.** `get_tim` reads the hwtimer block of the CPU running the caller. Cyclic and alarm handlers read the block of the object's stored CPU number.
- **Unit.** The kernel's software unit is microseconds: `hwtimer_usleep` adds its argument directly to the counter. The RTOS interface unit is milliseconds: `get_tim` reports `floor(C/1000)`, and the uITRON timed services arm `1000*ms` hwtimer counts. The OSAL waits at slots +0x1a0 and +0x1bc also take milliseconds but sleep on the 10 ms Linux jiffies tick through osal_uipc.ko.
- **Range and wrap.** `get_tim` returns values from 0 through 4294967 and wraps to 0 together with the counter. Deadlines wrap modulo 2^32. A timeout or alarm above 4294967 ms aliases, for example 4294968 ms becomes 704 counts. Remaining time is a signed difference, and values of 9 or less read as 0.
- **Output.** The output word is the only write. The return status is always 0, and no error path exists.

## Assumptions

- The runtime values of the GOT word `0x645a8af8` and header +0x14 equal the file values. E0765 records the loader writing descriptor+0x24 onward, not these words.
- `osal_valloc_msg_wait` stores a valid buffer pointer in `*r1` whenever it returns 0. The image does not check it. If a status-0 return left the slot unwritten, the logger would write through the stale slot. That slot holds the pushed r1 value 0x137 on the first allocation.
- Service return values were scripted fixtures that select branches. Service behavior was not modeled, and no fixture was used to advance anything beyond the branch it selects.
- The microsecond unit is the kernel's software definition (`hwtimer_usleep`). It is not a measured oscillator rate. The same distinction applies in [E0042](0042-elapsed-timer-versus-calendar.md).

## Failures and limits

- `pyelftools` is not installed in the replay environment. The timer replay therefore parses the module's section and relocation tables directly.
- The first module placement at `0x7f000000` was out of BL range, as described above.

## Not established

- The semantics of the services, including blocking in `osal_valloc_msg_wait`, routing and consumers for queues `0x8f013a`, `0x8f0313` and `0x910042`, ownership of the first message after `osal_snd_msg` fails, and the meaning of the msg-4 tag word. These belong to the message-queue contract.
- The consumers of the phase record at `0x64504130`, and whether or when any loader calls exit.
- The physical hwtimer oscillator rate, the counter origin at boot, and the effect of the CTRL/+4 values. Cross-CPU counter alignment is also open. `hwtimer_sync_timers` restarts the blocks in one interrupts-off window, but its boot-time callers and the skew are open.
- The kernel behavior of `boot_time_add` behind service +0x198 `profile`.
- Per-service handling of `TMO_POL`/`TMO_FEVR`. For example, `twai_sem` branches to an untimed `schedule()` when tmo is -1. This belongs to task-abi. Expiry interrupt delivery through `hwtimer_mod_timer` is also open.

## Next boundary

The message-queue services behind `osal_valloc_msg_wait` and `osal_snd_msg` in liro.ko, with the responder for request `0x910042`, which [E0042](0042-elapsed-timer-versus-calendar.md) identifies as the utimer system-counter request.

## Reproduction

Set `image`, `module` and `kernel` to the three extracted inputs. The listings come from:

```sh
python -m tools.research.bl_disasm dis 0x635c6088 0x10 --arm --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dc720 0xe8 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x635dd0bc 0x14 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x60124cb4 0x38 --arm --base 0x60108000 --file "$kernel"
python -m tools.research.bl_disasm dis 0x60125640 0xb0 --arm --base 0x60108000 --file "$kernel"
objdump -dr "$module" ; objdump -r "$module"
python -m tools.research.decode_kernel_kallsyms --input "$kernel" --sha256 12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707 --output kallsyms.json
```

The two replays below read the inputs from paths that the reader supplies:

```sh
python -I exit_replay.py "$image" > exit-1.json;  python -I exit_replay.py "$image" > exit-2.json
python -I timer_replay.py "$image" "$module" "$kernel" > timer-1.json
python -I timer_replay.py "$image" "$module" "$kernel" > timer-2.json
cmp exit-1.json exit-2.json && cmp timer-1.json timer-2.json
```

### exit_replay.py

```python
"""E1905 replay: ORIL exit entry 0x635c6088 through every service-return branch.

Usage: python exit_replay.py <av-cam.bin>
Executes original ARM/Thumb instructions only. Service-table slots point to a
fixture page of ARM `bx lr` stubs; a code hook records arguments and applies the
scripted return of each scenario before the stub's own `bx lr` executes.
"""
import hashlib, json, struct, sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ, UC_HOOK_MEM_UNMAPPED
from unicorn.arm_const import *

IMG_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635C6000
ENTRY = 0x635C6088
SVC_TABLE = 0x635C60D8           # descriptor 0x635c60b4 + 0x24
STUB = 0x70000000                # fixture: one ARM `bx lr` per service slot
SENT = 0x71000000                # return sentinel page
HEAP = 0x72000000                # fixture message buffers
STACK_TOP = 0x73010000
NAMES = {0x1b0: "osal_snd_msg", 0x1b4: "osal_snd_sync_msg", 0x1b8: "osal_snd_sync_direct",
         0x1cc: "osal_valloc_msg_wait", 0x1d0: "osal_free_msg"}

def run(img, scen, lr, seed):
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    size = (len(img) + 0xFFF) & ~0xFFF
    uc.mem_map(BASE, size); uc.mem_write(BASE, img)
    for a in (STUB, SENT, HEAP): uc.mem_map(a, 0x1000)
    uc.mem_map(STACK_TOP - 0x10000, 0x10000)
    uc.mem_write(STACK_TOP - 0x10000, b"\x5a" * 0x10000)
    uc.mem_write(HEAP, b"\xaa" * 0x1000)
    for i in range(209):                       # every slot -> its own stub
        uc.mem_write(SVC_TABLE + 4 * i, struct.pack("<I", STUB + 4 * i))
        uc.mem_write(STUB + 4 * i, struct.pack("<I", 0xE12FFF1E))   # bx lr
    for i, r in enumerate((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R4,
                           UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9,
                           UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_R12)):
        uc.reg_write(r, seed + 0x01010101 * i)
    uc.reg_write(UC_ARM_REG_SP, STACK_TOP); uc.reg_write(UC_ARM_REG_LR, lr)
    calls, writes, reads, minsp = [], [], set(), [STACK_TOP]
    valloc_bufs = [HEAP + 0x100, HEAP + 0x400]
    it = {"valloc": 0}
    def code(uc, addr, sz, _):
        sp = uc.reg_read(UC_ARM_REG_SP); minsp[0] = min(minsp[0], sp)
        if STUB <= addr < STUB + 0x1000:
            off = addr - STUB; name = NAMES.get(off, "slot+0x%x" % off)
            r = [uc.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)]
            ent = {"svc": name, "slot": hex(off), "r0": hex(r[0]), "r1": hex(r[1]), "r2": hex(r[2]), "r3": hex(r[3]), "lr": hex(uc.reg_read(UC_ARM_REG_LR))}
            if name == "osal_valloc_msg_wait":
                k = it["valloc"]; it["valloc"] += 1
                ret = scen["valloc"][k]
                if ret == 0:
                    uc.mem_write(r[1], struct.pack("<I", valloc_bufs[k]))
            elif name == "osal_snd_sync_direct":
                ent["req"] = uc.mem_read(r[1], 0x20).hex()
                if scen.get("direct_write", True):
                    uc.mem_write(r[1] + 0x14, bytes(range(0x10, 0x1c)))   # fixture response bytes
                ret = scen["direct"]
            elif name in ("osal_snd_msg", "osal_snd_sync_msg", "osal_free_msg"):
                ent["msg"] = uc.mem_read(r[1] - 4, 0x30).hex()
                ret = scen[name]
            else:
                ent["unexpected"] = True; calls.append(ent); uc.emu_stop(); return
            ent["ret"] = hex(ret & 0xffffffff); calls.append(ent)
            uc.reg_write(UC_ARM_REG_R0, ret & 0xffffffff)
        elif SENT <= addr < SENT + 0x1000:
            uc.emu_stop()
    def wr(uc, acc, addr, sz, val, _):
        writes.append((uc.reg_read(UC_ARM_REG_PC), addr, sz, val & ((1 << (8 * sz)) - 1)))
    def rd(uc, acc, addr, sz, val, _):
        if not (STACK_TOP - 0x10000 <= addr < STACK_TOP): reads.add((addr, sz))
    def unm(uc, acc, addr, sz, val, _):
        print("UNMAPPED", hex(addr), hex(uc.reg_read(UC_ARM_REG_PC))); return False
    uc.hook_add(UC_HOOK_CODE, code); uc.hook_add(UC_HOOK_MEM_WRITE, wr)
    uc.hook_add(UC_HOOK_MEM_READ, rd); uc.hook_add(UC_HOOK_MEM_UNMAPPED, unm)
    uc.emu_start(ENTRY, 0, count=2000)
    pc = uc.reg_read(UC_ARM_REG_PC); cpsr = uc.reg_read(UC_ARM_REG_CPSR)
    regs = {n: uc.reg_read(getattr(__import__("unicorn.arm_const", fromlist=["x"]), "UC_ARM_REG_" + n.upper()))
            for n in ("r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "sp", "lr")}
    nonstack = [(hex(p), hex(a), s, hex(v)) for p, a, s, v in writes if not (STACK_TOP - 0x10000 <= a < STACK_TOP)]
    return {"stop_pc": hex(pc), "thumb": bool(cpsr & 0x20), "regs": {k: hex(v) for k, v in regs.items()},
            "regs_preserved_r4_r12_sp_lr": all(regs["r%d" % i] == seed + 0x01010101 * i for i in range(4, 13)) and regs["sp"] == STACK_TOP and regs["lr"] == lr,
            "calls": calls, "nonstack_writes": nonstack, "stack_depth": hex(STACK_TOP - minsp[0]),
            "nonstack_reads": sorted({hex(a) for a, s in reads if not (HEAP <= a < HEAP + 0x1000)})}

E = -0x3e9  # arbitrary nonzero fixture error code
SCEN = {
    "A_primary_ok":        {"valloc": [0], "direct": 0, "osal_snd_msg": 0},
    "B_send_fails":        {"valloc": [0, 0], "direct": 0, "osal_snd_msg": E, "osal_snd_sync_msg": 0x77, "osal_free_msg": 0x55},
    "C_valloc1_fails":     {"valloc": [E, 0], "direct": 0, "osal_snd_sync_msg": 0, "osal_free_msg": 0},
    "D_both_valloc_fail":  {"valloc": [E, E - 1], "direct": 0},
    "E_direct_fails":      {"valloc": [0], "direct": E, "osal_snd_msg": 0},
    "F_direct_fails_nowrite": {"valloc": [0], "direct": E, "direct_write": False, "osal_snd_msg": 0},
}

def main():
    img = open(sys.argv[1], "rb").read()
    assert hashlib.sha256(img).hexdigest() == IMG_SHA, "input identity mismatch"
    out = {}
    for name, sc in SCEN.items():
        for lr in (SENT, SENT + 1):
            for seed in (0x10000000, 0x2468ace0):
                out["%s lr=%s seed=%s" % (name, hex(lr), hex(seed))] = run(img, sc, lr, seed)
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
```

### timer_replay.py

```python
"""E1905 replay: av-cam get_tim stub -> liro.ko get_tim -> kernel hwtimer, plus
the kernel deadline arithmetic and every liro.ko ms->counter conversion window.

Usage: python timer_replay.py <av-cam.bin> <liro.ko> <vmlinux.bin>
Original instructions only. Fixtures: per-CPU hwtimer table entries, counter
words (scratch memory, no clock advancement), thread_info cpu/task words, the
loader-installed service slot +0xf8, and RTOS object words named per window.
"""
import hashlib, json, struct, sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_HOOK_MEM_UNMAPPED
from unicorn.arm_const import *

SHA = {"img": "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e",
       "mod": "72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7",
       "krn": "12eeec829407595e28265f7d0db3b88c56f63a9f0fdd725c9c53c66a49643707"}
IMG_BASE, KBASE, MOD_TEXT = 0x635C6000, 0x60108000, 0x5F000000  # module text inside BL range of the kernel
KSYM = {"hwtimer_read_clock": 0x60124CB4, "__aeabi_uidiv": 0x60258800,
        "hwtimer_read_clock_cpu": 0x601256EC}         # packaged kallsyms
HWT_TABLE = 0x604BE020                                  # 20-byte entry per CPU
TI = 0x7E000000                                         # thread_info (8 KiB aligned)
STACK_TOP = TI + 0x1F00
DEV = 0x7D000000                                        # fixture per-CPU timer pages
OBJ = 0x7C000000                                        # fixture RTOS objects / output words
SENT = 0x7B000000

def elf_text(mod):
    shoff, = struct.unpack_from("<I", mod, 0x20); shentsize, shnum, shstrndx = struct.unpack_from("<HHH", mod, 0x2E)
    secs = [struct.unpack_from("<IIIIIIIIII", mod, shoff + i * shentsize) for i in range(shnum)]
    stro = secs[shstrndx][4]
    name = lambda s: mod[stro + s[0]:mod.index(b"\0", stro + s[0])].decode()
    by = {name(s): (i, s) for i, s in enumerate(secs)}
    ti, t = by[".text"]; text = bytearray(mod[t[4]:t[4] + t[5]])
    _, rel = by[".rel.text"]; _, sym = by[".symtab"]; strs = secs[sym[6]][4]
    applied = []
    for o in range(rel[4], rel[4] + rel[5], 8):
        off, info = struct.unpack_from("<II", mod, o)
        if off not in (0x762C, 0x7634) or (info & 0xFF) != 28:      # R_ARM_CALL in get_tim only
            continue
        st_name, = struct.unpack_from("<I", mod, sym[4] + (info >> 8) * 16)
        sname = mod[strs + st_name:mod.index(b"\0", strs + st_name)].decode()
        P = MOD_TEXT + off; S = KSYM[sname]
        ins, = struct.unpack_from("<I", text, off)
        imm = ((S - 8 - P) >> 2) & 0xFFFFFF
        struct.pack_into("<I", text, off, (ins & 0xFF000000) | imm); applied.append((hex(off), sname, hex(S)))
    return bytes(text), applied

def machine(img, text, krn):
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    for base, blob in ((IMG_BASE, img), (KBASE, krn), (MOD_TEXT, text)):
        uc.mem_map(base, (len(blob) + 0xFFF) & ~0xFFF); uc.mem_write(base, blob)
    for a, n in ((TI, 0x2000), (DEV, 0x4000), (OBJ, 0x1000), (SENT, 0x1000)):
        uc.mem_map(a, n)
    for cpu in range(4):
        uc.mem_write(HWT_TABLE + 20 * cpu, struct.pack("<I", DEV + 0x1000 * cpu))
    uc.mem_write(IMG_BASE + 0xB4 + 0x24 + 0xF8, struct.pack("<I", MOD_TEXT + 0x761C))  # slot +0xf8
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, lambda uc, a, addr, s, v, _: print("UNMAPPED", hex(addr), hex(uc.reg_read(UC_ARM_REG_PC))) or False)
    return uc

def go(uc, start, stop, thumb, regs, limit=2000):
    for r, v in regs.items(): uc.reg_write(r, v)
    if UC_ARM_REG_SP not in regs: uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
    uc.emu_start(start | (1 if thumb else 0), stop, count=limit)
    return uc.reg_read(UC_ARM_REG_PC)

def main():
    img, mod, krn = (open(p, "rb").read() for p in sys.argv[1:4])
    for k, b in zip(("img", "mod", "krn"), (img, mod, krn)):
        assert hashlib.sha256(b).hexdigest() == SHA[k], k
    text, applied = elf_text(mod)
    out = {"relocations": applied, "get_tim_chain": [], "usleep": [], "remaining": [], "conversions": [], "read_clock_cpu": []}
    # 1. av-cam stub 0x635dd0bc -> service +0xf8 -> liro get_tim -> kernel read_clock + uidiv
    counters = [0, 999, 1000, 0x7FFFFFFF, 4294966999, 4294967000, 0xFFFFFFFE, 0xFFFFFFFF, 0]
    for cpu in range(4):
        for c in counters:
            uc = machine(img, text, krn)
            for k in range(4):
                uc.mem_write(DEV + 0x1000 * k + 0xC, struct.pack("<I", c if k == cpu else 0xDEADBEEF))
            uc.mem_write(TI + 0x14, struct.pack("<I", cpu))
            uc.mem_write(OBJ, b"\xcc" * 16)
            w = []
            uc.hook_add(UC_HOOK_MEM_WRITE, lambda uc, a, addr, s, v, _: w.append((addr, s)) if not (TI <= addr < TI + 0x2000) else None)
            pc = go(uc, 0x635DD0BC, SENT, True, {UC_ARM_REG_R0: OBJ, UC_ARM_REG_LR: SENT | 1})
            got, = struct.unpack("<I", uc.mem_read(OBJ, 4))
            out["get_tim_chain"].append({"cpu": cpu, "counter": c, "out": got, "expect": c // 1000, "r0": uc.reg_read(UC_ARM_REG_R0),
                                         "stop": hex(pc), "nonstack_writes": [(hex(a), s) for a, s in w],
                                         "guard_untouched": bytes(uc.mem_read(OBJ + 4, 12)) == b"\xcc" * 12})
    # 2. kernel hwtimer_usleep(us) -> hwtimer_schedule_timeout: stop at bl hwtimer_init_timer
    for c, us in ((5, 1), (5, 1000), (0xFFFFFC18, 1000), (0xFFFFFFFF, 0x7FFFFFFF), (5, 0x80000000)):
        uc = machine(img, text, krn)
        uc.mem_write(DEV + 0xC, struct.pack("<I", c)); uc.mem_write(TI + 0x14, struct.pack("<I", 0))
        uc.mem_write(TI + 0xC, struct.pack("<I", OBJ + 0x100)); uc.mem_write(OBJ + 0x100, b"\xcc" * 4)
        uc.reg_write(UC_ARM_REG_R0, us); uc.reg_write(UC_ARM_REG_LR, SENT); uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
        stops = {0x60125680, SENT}
        def hk(uc, addr, sz, _):
            if addr in stops: uc.emu_stop()
        uc.hook_add(UC_HOOK_CODE, hk)
        uc.emu_start(0x601256BC, 0, count=400)
        pc = uc.reg_read(UC_ARM_REG_PC)
        out["usleep"].append({"counter": hex(c), "us": hex(us), "stop": hex(pc), "deadline_r4": hex(uc.reg_read(UC_ARM_REG_R4)),
                              "expect": hex((c + us) & 0xFFFFFFFF), "r0": hex(uc.reg_read(UC_ARM_REG_R0)),
                              "task_state_word": struct.unpack("<I", uc.mem_read(OBJ + 0x100, 4))[0]})
    # 3. schedule_timeout tail 0x601256a4..0x601256b4: remaining = deadline - now, <= 9 -> 0
    for dl, now in ((1010, 1000), (1009, 1000), (1000, 1005), (3, 0xFFFFFFFE), (100, 0xFFFFFFF0)):
        uc = machine(img, text, krn)
        pc = go(uc, 0x601256A4, 0x601256B0, False, {UC_ARM_REG_R4: dl, UC_ARM_REG_R5: now})
        out["remaining"].append({"deadline": hex(dl), "now": hex(now), "r0": hex(uc.reg_read(UC_ARM_REG_R0)), "stop": hex(pc)})
    # 4. liro.ko ms -> counter windows (start, stop-before-bl, value register)
    tmo_sites = {"twai_sem": (0x1C50, 0x1C58, UC_ARM_REG_R6), "tslp_tsk": (0x302C, 0x303C, UC_ARM_REG_R5),
                 "dly_tsk": (0x33D4, 0x33E4, UC_ARM_REG_R5), "twai_flg": (0x3BEC, 0x3BF4, UC_ARM_REG_R8),
                 "trcv_mbx": (0x4358, 0x4360, UC_ARM_REG_R6), "tsnd_mbf": (0x4CCC, 0x4CD4, UC_ARM_REG_R7),
                 "trcv_mbf": (0x5070, 0x5078, UC_ARM_REG_R6), "tget_mpf": (0x58A0, 0x58A8, UC_ARM_REG_R6),
                 "tget_mpl": (0x6578, 0x6580, UC_ARM_REG_R6)}
    for name, (s, e, reg) in tmo_sites.items():
        for ms in (1, 1000, 4294967, 4294968, 0x7FFFFFFF):
            uc = machine(img, text, krn)
            regs = {UC_ARM_REG_R3: 0, UC_ARM_REG_R4: OBJ, UC_ARM_REG_R6: OBJ}
            regs[reg] = ms                                 # dly_tsk/tslp_tsk windows also bump [obj+0x38]
            pc = go(uc, MOD_TEXT + s, MOD_TEXT + e, False, regs)
            out["conversions"].append({"site": name, "ms": ms, "r0": uc.reg_read(UC_ARM_REG_R0), "expect": (1000 * ms) & 0xFFFFFFFF, "stop": hex(pc - MOD_TEXT)})
    for ms in (0, 1, 7):                                   # dly_tsk 0x33a8..0x33b4: zero becomes one
        uc = machine(img, text, krn)
        pc = go(uc, MOD_TEXT + 0x33A8, MOD_TEXT + 0x33B4, False, {UC_ARM_REG_R5: ms, UC_ARM_REG_R4: OBJ, UC_ARM_REG_R3: 0})
        out["conversions"].append({"site": "dly_tsk_zero", "ms": ms, "r5": uc.reg_read(UC_ARM_REG_R5), "stop": hex(pc - MOD_TEXT)})
    # cyclic re-arm 0x6ae4..0x6af8: [obj+0x24] = now + 1000*[obj+0x14]
    for now, per in ((0x1000, 10), (0xFFFFFF00, 1)):
        uc = machine(img, text, krn); uc.mem_write(OBJ + 0x14, struct.pack("<I", per))
        pc = go(uc, MOD_TEXT + 0x6AE4, MOD_TEXT + 0x6AF8, False, {UC_ARM_REG_R0: OBJ, UC_ARM_REG_R6: now})
        out["conversions"].append({"site": "cyc_hdr", "now": hex(now), "period": per, "r1": hex(uc.reg_read(UC_ARM_REG_R1)), "obj24": hex(struct.unpack("<I", uc.mem_read(OBJ + 0x24, 4))[0]), "r0": hex(uc.reg_read(UC_ARM_REG_R0)), "stop": hex(pc - MOD_TEXT)})
    # cyclic start helper 0x68dc..0x68fc: flags bit 2 clear -> recompute, set -> keep stored expiry
    for flags in (0, 4):
        uc = machine(img, text, krn)
        uc.mem_write(OBJ + 8, struct.pack("<I", flags)); uc.mem_write(OBJ + 0x14, struct.pack("<I", 50)); uc.mem_write(OBJ + 0x24, struct.pack("<I", 0x1234))
        pc = go(uc, MOD_TEXT + 0x68DC, MOD_TEXT + 0x68FC, False, {UC_ARM_REG_R0: 0x2000, UC_ARM_REG_R4: OBJ})
        out["conversions"].append({"site": "cyc_start_helper", "flags": flags, "now": "0x2000", "period": 50, "r1": hex(uc.reg_read(UC_ARM_REG_R1)), "stop": hex(pc - MOD_TEXT)})
    # sta_alm 0x7284..0x7298: [obj+0x1c] = now + 1000*almtim
    for now, alm in ((0x3000, 2), (0xFFFFFFF0, 4294968)):
        uc = machine(img, text, krn)
        uc.mem_write(STACK_TOP - 0x20, struct.pack("<I", OBJ))   # [fp-0x20] = alarm object
        pc = go(uc, MOD_TEXT + 0x7284, MOD_TEXT + 0x7298, False, {UC_ARM_REG_R0: now, UC_ARM_REG_R6: alm, UC_ARM_REG_R11: STACK_TOP})
        out["conversions"].append({"site": "sta_alm", "now": hex(now), "almtim": alm, "r1": hex(uc.reg_read(UC_ARM_REG_R1)), "obj1c": hex(struct.unpack("<I", uc.mem_read(OBJ + 0x1C, 4))[0]), "r0": hex(uc.reg_read(UC_ARM_REG_R0)), "stop": hex(pc - MOD_TEXT)})
    # 5. kernel hwtimer_read_clock_cpu(cpu): cpu 0..3 select entry, cpu 4 reaches __bug_noarg
    for cpu in range(5):
        uc = machine(img, text, krn)
        for k in range(4): uc.mem_write(DEV + 0x1000 * k + 0xC, struct.pack("<I", 0x1110 * (k + 1)))
        stops = {SENT, 0x60111E28}
        uc.hook_add(UC_HOOK_CODE, lambda uc, addr, sz, _: uc.emu_stop() if addr in stops else None)
        uc.reg_write(UC_ARM_REG_R0, cpu); uc.reg_write(UC_ARM_REG_LR, SENT); uc.reg_write(UC_ARM_REG_SP, STACK_TOP)
        uc.emu_start(0x601256EC, 0, count=100)
        out["read_clock_cpu"].append({"cpu": cpu, "stop": hex(uc.reg_read(UC_ARM_REG_PC)), "r0": hex(uc.reg_read(UC_ARM_REG_R0))})
    # 6. kernel hwtimer_sync_timers 0x60124cec..0x60124d4c: ordered stores to the four timer blocks
    uc = machine(img, text, krn); w = []
    uc.hook_add(UC_HOOK_MEM_WRITE, lambda uc, a, addr, s, v, _: w.append((hex(addr), hex(v))) if DEV <= addr < DEV + 0x4000 else None)
    pc = go(uc, 0x60124CEC, 0x60124D4C, False, {UC_ARM_REG_LR: SENT})
    out["sync_timers"] = {"stop": hex(pc), "stores": w}
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
```
