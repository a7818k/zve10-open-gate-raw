# E1900 - av-cam UIPC transport: osal_uipc queues, av-cam stubs and the msgpump request ring

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater for the shard S1A ABI item `uipc-ring` ("UIPC request/response ring: header, slot size, indices, ownership"). No camera, QEMU or USB run was made.

| Input | Path in the extracted updater | SHA-256 |
| --- | --- | --- |
| av-cam.bin (flat ORIL, VA `0x635c6000`, 16,674,456 bytes) | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| liro.ko | `0700_part_image/dev/nflasha15_unpacked/kmod/liro.ko` | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| osal_uipc.ko | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |

Tools: Capstone 5.0.7 static decoding, Unicorn 2.1.4 bounded replay, the Phase 0 SQLite map ([E0759](0759-avcam-phase0-index-shards-and-research-map.md)) for call edges and string references. Module offsets are section offsets in the relocatable `.ko` files.

## Short answer

av-cam.bin does not use a dedicated shared-memory request/response ring for UIPC. It calls the Linux `osal_uipc.ko` exports directly, in kernel context, through the liro.ko service table. Each UIPC queue is a priority-ordered singly linked list, and each message has a 12-byte in-band header in front of its payload. The queue has no producer/consumer indices: it keeps head, tail and count fields instead. Ownership passes by pointer, and the message has a reference count. There are two layers above that transport. A command task receives on queue `0x00030001`, and a CClient/CServer pair uses a request queue `0x00d100ee` and a response queue `0x00d100ef`. The ring with producer/consumer pointers examined here is the C++ template `msgpump::RingBufferQueue<RequestCmd<CmdBaseData>>`, which has four instances. This record gives its layout. Its link to UIPC is not established. av-cam has other ring buffers that this record did not examine, for example the RTTI type `Camera::ReleaseLock::CapIDReceiver::RingQueue<RelManager::msg_header,10>` (name `0x63f05276`, typeinfo `0x6453d67c`, vtable `0x644fc740`) and the source files named by the strings `dec/sfmc_dec_ring_buffer_with_pts.cpp` (`0x63eae0ff`), `still_csl_ring_buff.cpp` (`0x63f08e21`) and `JpegRingBuf.cpp` (`0x63f13f33`).

## 1. av-cam to osal_uipc.ko: the service-table stubs

[E0765](0765-oril-header-loader-roles.md) and [E0766](0766-oril-loader-command-record-and-time.md) established that liro.ko copies its 0x344-byte `.init.data` to the image at `0x635c60d8` (descriptor `0x635c60b4` + 0x24). The `.rel.init.data` R_ARM_ABS32 entries name every word. Offsets 0x19c..0x1e0 are the OSAL semaphore and message-queue services. +0x200/+0x204 hold `osal_get_stack`/`osal_free_stack`. osal_uipc.ko defines all of these functions in its `.text`. liro.ko leaves each one undefined, except +0x1bc, which is liro's own `liro_osal_rcv_msg_tmo` (liro `.text+0xa5c`). That wrapper calls `liro_disable_hook`, then `osal_rcv_msg_tmo(r0, r1, r2)`, then `liro_enable_hook`, and returns the result.

av-cam reaches each service through an 0x1c-byte Thumb stub. The stub forms GOT base `0x645a21e4`, loads slot `0x645a8af8` (which holds the header address `0x635c6000`), then loads header +0x14 (descriptor `0x635c60b4`), then loads descriptor + (0x24 + table offset), and finally does BLX. A stub that starts with `push {r3, lr}` uses r2 and r3 as scratch, so it forwards r0..r1. A stub that starts with `ldr r3` and `push {r4, lr}` forwards r0..r2. A stub with `push {r3, r4, r5, lr}` forwards r0..r3.

| Stub | Table offset | Service | Args forwarded | Phase 0 call edges / callers |
| --- | --- | --- | --- | --- |
| `0x635dd378` | +0x19c | osal_stat_sem | r0-r1 | 17 / 12 |
| `0x635dd394` | +0x1a0 | osal_wai_sem_tmo | r0-r1 | 203 / 140 |
| `0x635dd3b0` | +0x1a4 | osal_sig_sem | r0-r1 | 158 / 119 |
| `0x635dd3cc` | +0x1a8 | osal_stat_msgq | r0-r1 | 23 / 21 |
| `0x635dd3e8` | +0x1b0 | osal_snd_msg | r0-r1 | 325 / 317 |
| `0x635dd404` | +0x1b4 | osal_snd_sync_msg | r0-r1 | 327 / 286 |
| `0x635dd420` | +0x1b8 | osal_snd_sync_direct | r0-r1 | 399 / 245 |
| `0x635dd43c` | +0x1bc | liro_osal_rcv_msg_tmo | r0-r2 | 103 / 97 |
| `0x635dd458` | +0x1c0 | osal_reg_msg_queue_cb | r0-r3 | 45 / 36 |
| `0x635dd474` | +0x1c4 | osal_unreg_msg_queue_cb | r0-r1 | 146 / 88 |
| `0x635dd490` | +0x1c8 | osal_reg_sync_msg_queue_cb | r0-r3 | 74 / 32 |
| `0x635dd4ac` | +0x1cc | osal_valloc_msg_wait | r0-r3 | 578 / 455 |
| `0x635dd4c8` | +0x1d0 | osal_free_msg | r0-r1 | 617 / 524 |
| `0x635dd4e4` | +0x1d4 | osal_set_msg_pri | r0-r1 | 5 / 5 |
| `0x635dd500` | +0x1dc | osal_dynamic_id | r0-r2 | 66 / 42 |
| `0x635dd51c` | +0x1e0 | osal_msg_size | r0-r1 | 7 / 6 |
| `0x635dd538` | +0x200 | osal_get_stack | r0-r1 | 19 / 7 |
| `0x635dd554` | +0x204 | osal_free_stack | r0-r1 | 16 / 5 |

The image itself stores no absolute pointer to the table words, so a literal search finds nothing. The table is zero in the file and is filled when the module loads.

## 2. osal_uipc.ko queue and message layout

Every public queue entry except `osal_set_msgq_rt_mode` and `__osal_finish_sync_cb` rejects a queue ID with bit 15 set (0xfffffc00) ([E1909](1909-avcam-osal-uipc-queue-semantics.md)). Neither of those two is in av-cam's stub table. [E0328](0328-emulated-setconfig-objmsg-injection-and-osal-gap.md) records that such queues are process-local. A queue object is found by the low 16 bits of the ID at `.text+0x2330`. IDs 0..0x3f use a direct array in `.bss+0x1160`. Larger IDs walk a radix table on bits 14..9, 8..6, 5..3 and 2..0. Each operation takes `osal_lock` / `osal_unlock` on the queue object.

Queue object fields used by the paths below:

| Offset | Use |
| --- | --- |
| +0x04 u8 | flags. Bit 1 is set while the delivery routine `.text+0x2d10` runs, and `osal_rcv_msg_tmo` takes the wait path while it is set. Bit 3 selects the global pools. |
| +0x06 s16 | outstanding message count: incremented by allocation, decremented by the final free |
| +0x08 | list of callback/waiter records (record +0x00 next, +0x08 handler, +0x0c nesting count, +0x0d flags: bit 1 pending free, bit 2 one-shot) |
| +0x0c | head message header (NULL = empty) |
| +0x10 | tail message header (written on enqueue; dequeue updates only the head) |
| +0x18 | synchronous callback record, required by osal_snd_sync_msg |
| +0x1c | per-queue vpool, used when nonzero and flag bit 3 is clear |

Message header, 12 bytes. The caller holds the payload pointer, which is header + 0x0c:

| Offset | Field | Writer |
| --- | --- | --- |
| +0x00 u32 | next header in the queue list | enqueue |
| +0x04 u8 | block size in 32-byte units. 0 means a 32-byte fblock holding 0x14 payload bytes. | allocation |
| +0x05 u8 | bits 0..5 priority (allocation sets 1; `osal_set_msg_pri` accepts 0..4), bit 7 set during synchronous delivery | allocation, set_msg_pri, sync send |
| +0x06 u16 | reference count (allocation sets 1; `osal_free_msg` decrements atomically and frees at 0) | allocation, free |
| +0x08 u32 | 0xa5a5a5a5 at allocation. `__k_4u_snd_sync_direct` stores the user packet's 16-byte header word +0x0c here (`.text+0x9b0`), and `osal_snd_sync_direct` copies it to the duplicate message (`.text+0x39e4`). The av-cam receive loop passes it to its handlers (section 3). | see left |

Semantics replayed in Unicorn (section 5):

* **Allocation** (`osal_valloc_msg_wait(queue, &out, size, wait)`, internal `.text+0x295c`). Payload sizes up to 0x1000 are accepted. Block size = (size + 12) rounded up to 32. Without a per-queue pool, payloads up to 0x14 come from `alloc_fblock` (class 0) and larger ones from `vpool_alloc`. Results: class 2 for 0x15..0x34 bytes, class 0x81 (0x1020 bytes) for 0x1000. `osal_msg_size` returns class*32-12, or 0x14 for class 0.
* **Enqueue** (`osal_snd_msg(queue, payload)`, `.text+0x316c`). The header is inserted before the first queued message with a lower 6-bit priority value. Messages with equal priority stay FIFO, so with priorities 1, 1, 3, 2 the list becomes 3, 2, 1, 1. Then the delivery routine `.text+0x2d10` runs, unless flag bit 1 is already set.
* **Dequeue** (`osal_rcv_msg_tmo(queue, &out, timeout)`, `.text+0x34f0`). Timeout must be at most 1,800,000, or 0xffffffff. When the list is non-empty and flag bit 1 is clear, it stores head+0x0c into `*out`, advances the head and returns 0. With timeout 0 on an empty queue it returns 0xfffffc02.
* **Free** (`osal_free_msg(queue, payload)`, `.text+0x37e0`). Decrements the reference count. At zero it decrements queue +6 and calls `vpool_free(pool, header, class*32)`, or `free_fblock(header)` for class 0.
* **Synchronous send** (`osal_snd_sync_msg(queue, payload)` = `__osal_snd_sync_msg(queue, payload, 0, 0)`, `.text+0x3378`). Returns 0xfffffc04 when queue +0x18 is NULL. Otherwise it sets header +5 bit 7, calls record+8 with (header, record, queue) in the sender's own context, clears bit 7 and returns 0. No separate response slot exists: the handler runs against the caller-owned message.

Static only, not replayed. A blocking receive builds a 0x20-byte one-shot record on the stack: handler `__rcv_msg_cb` at +0x08, flag bit 2 at +0x0d, current task at +0x14, `out` at +0x18. It links that record into queue +0x08 and sleeps, either in `schedule` or in `schedule_timeout((timeout + 9) / 10)`. The delivery routine `.text+0x2d10` pops the head and calls each record's handler. `__rcv_msg_cb` writes header+0x0c to the waiter's `out` and wakes the task. A wake with no message returns 0xfffffc03, and an expired timeout returns 0xfffffc02.

## 3. av-cam users of the transport

**Command receive task.** `0x638eded0` loops on `rcv(0x00030001, &msg, -1)`, with the queue ID literal at `0x638edf5c`. It reads header word +8 (`[msg-4]`). When that word, masked with 0x0fffffff, equals 0x007a0029 or 0x007a0020, the loop calls `0x63d39fce` or `0x63d39fd0` instead of dispatching. Otherwise it calls `0x635dcec0(0x17, -1)`, then dispatches on message byte 0. Types 0 and 2 go to `0x638e9e14(msg, word8)`. Type 5 goes to the av_command_table dispatcher `0x63be0cd4(msg, word8)`, which reads the command ID from payload bytes 2..3. After that, type 0 also calls `0x638e9b50(id, word8)`. The loop then calls `0x635dcea4(0x17)`, and finally `free(0x00030001, msg)`. This agrees with the `0x00DC0000 -> 0x00030001` notation in [E0739](0739-a6400-10bit-raw-video-feasibility-and-external-raw-stub.md). Only the type-5 path was replayed.

**CClient/CServer.** The functions around `0x63a1ca70..0x63a1cdcc` carry the `Cm:Err*Uipc` diagnostics. Client side: allocate a 0x1c-byte request on `0x00d100ee` (valloc with wait = 1), send it with `osal_snd_msg`, and later free the response on `0x00d100ef`. Server side: `rcv(0x00d100ee, &req, -1)`, free the request on `0x00d100ee`, allocate a 0x28-byte response on `0x00d100ef` (wait = 1), and send it with `osal_snd_msg`. `0x63a1cc68` and `0x63a1cc94` query both queues with `osal_stat_msgq`. All of these are asynchronous sends on the linked-list queues. The client's response receive path (`Cm:ErrClRcvResponse`, `0x63a1cd2c`) has no UIPC call in its function body and is not traced. These methods have no direct call edges, so they are presumably reached through vtables.

## 4. msgpump::RingBufferQueue<RequestCmd<CmdBaseData>>

RTTI names this template in four namespaces. For the tcub instance, the methods are init `0x63c8cf3a`, push `0x63c8cec2`, pop `0x63c8ce88` and peek `0x63c8ce58`. The constructor is `0x636eb3f8(queue, store)`. A separate store object is used through accessors `0x63c8ce46` (ctor), `0x63c8ce50` (base), `0x63c8ce54` (ready), `0x63c8cf24` (init) and `0x63c8cef6` (link).

| Object | Offset | Field |
| --- | --- | --- |
| queue | +0x00 | vtable (tcub `0x644f0518`) |
| queue | +0x04 | store pointer |
| queue | +0x08 | write (producer) pointer: last slot written |
| queue | +0x0c | read (consumer) pointer: last slot read |
| store | +0x00 / +0x04 / +0x08 | slot base / slot count / ready byte |
| slot | +0x000..+0x11b | RequestCmd copy (0x11c bytes) |
| slot | +0x11c u8 | occupied: push sets 1, pop clears 0 |
| slot | +0x120 | next slot. Link makes slot[i] -> slot[i+1] and the last slot -> slot[0]. Stride 0x124. |

Init sets read = write = base, then links the slots and sets ready. Push returns 0 when the store is not ready, or when write->next == read (full). Otherwise it copies 0x11c bytes into write->next, sets the occupied byte, advances write and returns 1. Pop returns 0 when read == write (empty). Otherwise it copies read->next out, advances read, clears the occupied byte and returns the byte's previous value. Peek copies the same slot without advancing. One slot always stays unused, so n slots hold n-1 entries. None of the four methods contains a lock, exclusive-access or barrier instruction.

| Namespace | Static init | Slot array | Store | Queue | vtable | Payload / occupied / next |
| --- | --- | --- | --- | --- | --- | --- |
| tcub | `0x636eb424` | `0x641b3054`, 8 slots | `0x641b3048` | `0x641b3974` | `0x644f0510` | 0x11c / +0x11c / +0x120 |
| VDF | `0x637061e0` | `0x641bf09c`, 8 | `0x641bf83c` | `0x641bf848` | `0x644f3d10` | 0xec / +0xec / +0xf0 |
| VEF | `0x6373c98c` | `0x640b95c0`, 8 | `0x641cf988` | `0x641cf994` | `0x644f7df0` | 0x70 / +0x70 / +0x74 |
| NS_SCALAR_INFRA | `0x63a7f518` | `0x6414f228`, 8 | `0x643a634c` | `0x643a633c` | `0x645002a8` | 0x128 / +0x128 / +0x12c |

The tcub row was replayed. For the other rows, the payload, occupied and next offsets come from the static push bodies (`0x63c9a9a2`, `0x63cb2a38`, `0x63d82506`), and the slot count comes from each static initializer. In the Phase 0 call edges, no ring method set reaches a UIPC stub within three call levels. Only the static initializer references the tcub queue object, through GOT slot `0x645aad24`. The VEF and NS_SCALAR_INFRA `MsgAccessor` vtables (`0x644f84c8`, `0x64500d58`) reach `osal_valloc_msg_wait`, `osal_snd_msg` and `osal_free_msg` within three call levels, for example VEF method 33 `0x63cb66ba -> 0x63745d84 -> 0x63a93934`.

## 5. Replay and reproduction

`replay_e1900.py` (below) loads the three inputs from paths the reader supplies and checks each SHA-256. It runs four bounded harnesses:

1. **Stubs.** All 18 av-cam stubs run with a fixture service table that maps word s to sentinel `0x70000000 + s`. Each stub must reach its named slot, forward the expected registers unchanged, and set LR to the stub return.
2. **Receive loop.** `0x638eded0` runs once with a type-5 message whose header word +8 is 0x00dc0000. rcv, the lock pair, the dispatcher, the type 0/2 routines and free are hooked at entry. The run stops at free.
3. **tcub ring.** init/push/pop/peek run on fixture queue, store and 8-slot memory, covering full, empty, peek, the copy length and wrap-around.
4. **osal_uipc.ko queue.** `.text` runs as ARM at `0x100000`. In-module R_ARM_CALL sites are resolved to their symbol. `osal_lock`/`osal_unlock`/`printk`/pool calls are hooked at the call site and return fixtures. The queue lookup `.text+0x2330` returns a fixture queue. A blocking `schedule` or `schedule_timeout` call aborts the run.

Instruction caps are 40 (stubs), 200 (receive loop), 20,000 (ring) and 4,000 (module functions). With Unicorn 2.1.4 the run reports 58 PASS and 0 failures. Two independent runs produced identical output, SHA-256 `a9afb6a72b0f2bb3a9104a7a8182eccd1385b45b503994f9f0118f5258603695`. Early harness attempts failed for harness reasons, not firmware behaviour, and each was corrected. The arity check first assumed three forwarded registers for every stub. The size checks expected 0x14 instead of 0x34 for a 0x15-byte payload, which is a 0x40 block. An in-module R_ARM_CALL to `__osal_snd_sync_msg` was not yet resolved.

```sh
image=.../nflasha3_unpacked/av-cam.bin
kmod=.../nflasha15_unpacked/kmod
python replay_e1900.py "$image" "$kmod/liro.ko" "$kmod/osal_uipc.ko"
python -m tools.research.bl_disasm dis 0x635dd378 0x1f8 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x638eded0 0x90 --base 0x635c6000 --file "$image"
python -m tools.research.bl_disasm dis 0x63c8ce28 0x130 --base 0x635c6000 --file "$image"
```

### replay_e1900.py

Save this block as `replay_e1900.py` for the commands above.

```python
"""E1900 bounded replay: av-cam UIPC stubs, receive loop, osal_uipc.ko queue, msgpump ring.

usage: python replay_e1900.py AV_CAM_BIN LIRO_KO OSAL_UIPC_KO
"""
import hashlib, struct, sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                               UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC)

SHA = {'image': '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e',
       'liro': '72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7',
       'osal': '3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567'}
R = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
FAILS = []

def check(label, cond):
    print(('PASS ' if cond else 'FAIL ') + label)
    if not cond:
        FAILS.append(label)

def load(path, key):
    data = open(path, 'rb').read()
    if hashlib.sha256(data).hexdigest() != SHA[key]:
        raise SystemExit('%s: SHA-256 mismatch' % path)
    return data

class Elf:
    """Minimal ELF32 little-endian reader: sections, symbols, REL entries."""
    def __init__(self, data):
        self.d = data
        shoff, = struct.unpack_from('<I', data, 0x20)
        entsz, num, stridx = struct.unpack_from('<HHH', data, 0x2e)
        self.sh = [struct.unpack_from('<10I', data, shoff + i * entsz) for i in range(num)]
        base = self.sh[stridx][4]
        self.names = [self.cstr(base + h[0]) for h in self.sh]
    def cstr(self, off):
        return self.d[off:self.d.index(b'\0', off)].decode('latin-1')
    def data(self, name):
        h = self.sh[self.names.index(name)]
        return self.d[h[4]:h[4] + h[5]]
    def symbols(self):
        h = self.sh[self.names.index('.symtab')]
        strs = self.sh[h[6]][4]
        out = []
        for k in range(h[5] // 16):
            nm, val, _, _, _, shn = struct.unpack_from('<IIIBBH', self.d, h[4] + 16 * k)
            out.append((self.cstr(strs + nm), val, shn))
        return out
    def rels(self, name):
        h = self.sh[self.names.index(name)]
        syms = self.symbols()
        out = []
        for k in range(h[5] // 8):
            off, info = struct.unpack_from('<II', self.d, h[4] + 8 * k)
            out.append((off, info & 0xff, syms[info >> 8][0]))
        return out

def ret(mu, val=None):
    if val is not None:
        mu.reg_write(UC_ARM_REG_R0, val)
    mu.reg_write(UC_ARM_REG_PC, mu.reg_read(UC_ARM_REG_LR))

# ---------------------------------------------------------------- av-cam side
B, TABLE = 0x635c6000, 0x635c60d8
STUBS = [0x635dd378, 0x635dd394, 0x635dd3b0, 0x635dd3cc, 0x635dd3e8, 0x635dd404, 0x635dd420,
         0x635dd43c, 0x635dd458, 0x635dd474, 0x635dd490, 0x635dd4ac, 0x635dd4c8, 0x635dd4e4,
         0x635dd500, 0x635dd51c, 0x635dd538, 0x635dd554]
SLOT_OF = dict(zip(STUBS, [0x19c, 0x1a0, 0x1a4, 0x1a8, 0x1b0, 0x1b4, 0x1b8, 0x1bc, 0x1c0, 0x1c4,
                           0x1c8, 0x1cc, 0x1d0, 0x1d4, 0x1dc, 0x1e0, 0x200, 0x204]))
FIX = 0x70000000

def avcam_machine(image):
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(B, (len(image) + 0xfff) & ~0xfff)
    mu.mem_write(B, image)
    mu.mem_map(FIX, 0x40000)
    return mu

def avcam_stubs(image, liro):
    names = {off: nm for off, typ, nm in Elf(liro).rels('.rel.init.data') if typ == 2}
    for entry in STUBS:
        mu = avcam_machine(image)
        for s in range(0, 0x344, 4):                  # fixture table: slot s -> FIX + s
            mu.mem_write(TABLE + s, struct.pack('<I', FIX + s))
        hit = {}
        def hook(mu, addr, size, ud):
            hit['slot'] = addr - FIX
            hit['regs'] = [mu.reg_read(r) for r in R]
            hit['lr'] = mu.reg_read(UC_ARM_REG_LR)
            mu.emu_stop()
        mu.hook_add(UC_HOOK_CODE, hook, begin=FIX, end=FIX + 0x343)
        args = [0x11111111, 0x22222222, 0x33333333, 0x44444444]
        for r, v in zip(R, args):
            mu.reg_write(r, v)
        mu.reg_write(UC_ARM_REG_SP, FIX + 0x3f000)
        mu.reg_write(UC_ARM_REG_LR, (FIX + 0x3f800) | 1)
        mu.emu_start(entry | 1, FIX + 0x3f800, count=40)
        kept = 0
        while kept < 4 and hit.get('regs', [0] * 4)[kept] == args[kept]:
            kept += 1
        form = {0xb508: 2, 0x4b04: 3, 0xb538: 4}[struct.unpack_from('<H', image, entry - B)[0]]
        slot = SLOT_OF[entry]
        check('stub %#x -> descriptor+%#x = table+%#x %s, r0..r%d forwarded, returns to %#x'
              % (entry, slot + 0x24, slot, names.get(slot), form - 1, entry + 0x13),
              hit.get('slot') == slot and kept == form and hit.get('lr') == entry + 0x13)

def avcam_receive_loop(image):
    mu = avcam_machine(image)
    msg = FIX + 0x1000
    header = struct.pack('<IBBHI', 0, 1, 1, 1, 0x00dc0000)
    mu.mem_write(msg - 12, header + bytes([5, 0, 0xbd, 0x40]) + bytes(16))
    log = []
    def hook(mu, addr, size, ud):
        r = [mu.reg_read(x) for x in R]
        if addr == 0x635dd43c:
            log.append(('rcv', r[0], r[2]))
            mu.mem_write(r[1], struct.pack('<I', msg)); ret(mu, 0)
        elif addr in (0x635dcec0, 0x635dcea4):
            log.append(('lock', addr, r[0])); ret(mu, 0)
        elif addr == 0x63be0cd4:
            log.append(('dispatch', r[0], r[1])); ret(mu, 1)
        elif addr in (0x638e9e14, 0x638e9b50):
            log.append(('other', addr)); ret(mu, 0)
        elif addr == 0x635dd4c8:
            log.append(('free', r[0], r[1])); mu.emu_stop()
    for a in (0x635dd43c, 0x635dcec0, 0x635dcea4, 0x63be0cd4, 0x638e9e14, 0x638e9b50, 0x635dd4c8):
        mu.hook_add(UC_HOOK_CODE, hook, begin=a, end=a)
    mu.reg_write(UC_ARM_REG_SP, FIX + 0x3f000)
    mu.reg_write(UC_ARM_REG_LR, (FIX + 0x3f800) | 1)
    mu.emu_start(0x638eded0 | 1, FIX + 0x3f800, count=200)
    check('receive loop 0x638eded0: rcv(0x00030001, &msg, -1), lock 0x17, dispatch(msg, header+8), unlock, free(0x00030001, msg)',
          log == [('rcv', 0x30001, 0xffffffff), ('lock', 0x635dcec0, 0x17), ('dispatch', msg, 0x00dc0000),
                  ('lock', 0x635dcea4, 0x17), ('free', 0x30001, msg)])

def msgpump_ring(image):
    INIT, PUSH, POP, PEEK = 0x63c8cf3a, 0x63c8cec2, 0x63c8ce88, 0x63c8ce58
    PAY, SLOT, N = 0x11c, 0x124, 8
    mu = avcam_machine(image)
    Q, ST, BASE, SRC, DST = FIX, FIX + 0x100, FIX + 0x1000, FIX + 0x8000, FIX + 0x9000
    mu.mem_write(ST, struct.pack('<IIB', BASE, N, 0))
    mu.mem_write(Q, struct.pack('<IIII', 0x644f0518, ST, 0xdead, 0xbeef))
    def call(fn, *a):
        for r, v in zip(R, a):
            mu.reg_write(r, v)
        mu.reg_write(UC_ARM_REG_SP, FIX + 0x3f000)
        mu.reg_write(UC_ARM_REG_LR, (FIX + 0x3f800) | 1)
        mu.emu_start(fn | 1, FIX + 0x3f800, count=20000)
        return mu.reg_read(UC_ARM_REG_R0)
    u32 = lambda a: struct.unpack('<I', mu.mem_read(a, 4))[0]
    flag = lambda i: mu.mem_read(BASE + SLOT * i + PAY, 1)[0]
    item = lambda k: bytes(((k * 37 + i) & 0xff) for i in range(PAY))
    mu.mem_write(SRC, item(0))
    check('ring: push before store init returns 0', call(PUSH, Q, SRC) == 0)
    call(INIT, Q)
    check('ring: init sets write +8 = read +0xc = base and store flag +8 = 1',
          u32(Q + 8) == BASE and u32(Q + 12) == BASE and mu.mem_read(ST + 8, 1)[0] == 1)
    check('ring: init links slot[i]+0x120 -> slot[(i+1) mod 8]',
          all(u32(BASE + SLOT * i + 0x120) == BASE + SLOT * ((i + 1) % N) for i in range(N)))
    res = []
    for k in range(1, N + 1):
        mu.mem_write(SRC, item(k)); res.append(call(PUSH, Q, SRC))
    check('ring: 8 slots accept 7 pushes; the 8th returns 0', res == [1] * 7 + [0])
    check('ring: write pointer at slot 7, occupied flags +0x11c set on slots 1..7',
          u32(Q + 8) == BASE + 7 * SLOT and all(flag(i) == 1 for i in range(1, 8)))
    mu.mem_write(DST, b'\xcc' * 0x140)
    r = call(PEEK, Q, DST)
    check('ring: peek returns 1 and item 1 without moving read pointer',
          r == 1 and bytes(mu.mem_read(DST, PAY)) == item(1) and u32(Q + 12) == BASE)
    check('ring: copy length is 0x11c bytes', mu.mem_read(DST + PAY, 1)[0] == 0xcc)
    got = []
    for k in range(1, N + 1):
        mu.mem_write(DST, b'\xcc' * 0x140); r = call(POP, Q, DST)
        got.append((r, bytes(mu.mem_read(DST, PAY)) == item(k) if r else None))
    check('ring: pops return items 1..7 in order; the 8th returns 0', got == [(1, True)] * 7 + [(0, None)])
    check('ring: pop clears the occupied flags', all(flag(i) == 0 for i in range(1, 8)))
    for k in (11, 12, 13):
        mu.mem_write(SRC, item(k)); call(PUSH, Q, SRC)
    check('ring: wrap-around writes slots 0, 1, 2', u32(Q + 8) == BASE + 2 * SLOT)
    out = []
    for k in (11, 12, 13):
        call(POP, Q, DST); out.append(bytes(mu.mem_read(DST, PAY)) == item(k))
    check('ring: wrap-around pops return 11, 12, 13', out == [True] * 3)

# ---------------------------------------------------------------- osal_uipc.ko
def osal_queue(ko):
    e = Elf(ko)
    text = e.data('.text')
    tb = 0x100000
    fn = {n: v for n, v, shn in e.symbols() if shn == 1 and n}
    hooked = ('osal_lock', 'osal_unlock', 'printk', 'vpool_alloc', 'alloc_fblock', 'vpool_free',
              'free_fblock', 'uipc_oom', '__memzero', 'schedule', 'schedule_timeout', '__aeabi_uidiv')
    ext = {off: nm for off, typ, nm in e.rels('.rel.text') if typ == 28 and nm in hooked}
    local = {off: nm for off, typ, nm in e.rels('.rel.text') if typ == 28 and nm in fn and nm not in hooked}
    Q, MEM, STACK, RET = 0x200000, 0x300000, 0x400000, 0x500000
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    mu.mem_map(tb, 0x6000); mu.mem_write(tb, text)
    for a in (Q, MEM, STACK - 0x10000, RET):
        mu.mem_map(a, 0x10000)
    mu.mem_write(STACK - 0x2000, struct.pack('<4I', 0, 0, 0, STACK - 0x1000))
    calls, rv = [], {}
    def hook(mu, addr, size, ud):
        off = addr - tb
        if off == 0x2330:                              # queue lookup -> fixture queue object
            ret(mu, Q); return
        if off in local:                               # in-module R_ARM_CALL
            mu.reg_write(UC_ARM_REG_LR, addr + 4)
            mu.reg_write(UC_ARM_REG_PC, tb + fn[local[off]]); return
        nm = ext.get(off)
        if nm:
            calls.append((nm, [mu.reg_read(r) for r in R[:3]]))
            if nm in ('schedule', 'schedule_timeout'):
                raise SystemExit('unexpected blocking call at .text+%#x' % off)
            if nm in rv:
                mu.reg_write(UC_ARM_REG_R0, rv[nm])
            mu.reg_write(UC_ARM_REG_PC, addr + 4)
    mu.hook_add(UC_HOOK_CODE, hook, begin=tb, end=tb + 0x6000)
    def call(name, *args):
        for r, v in zip(R, args):
            mu.reg_write(r, v & 0xffffffff)
        mu.reg_write(UC_ARM_REG_SP, STACK - 0x1800); mu.reg_write(UC_ARM_REG_LR, RET)
        del calls[:]
        mu.emu_start(tb + fn[name], RET, count=4000)
        return mu.reg_read(UC_ARM_REG_R0)
    u32 = lambda a: struct.unpack('<I', mu.mem_read(a, 4))[0]
    hdr = lambda p: struct.unpack('<IBBHI', mu.mem_read(p - 12, 12))
    pool = lambda: [c for c in calls if c[0] in ('vpool_free', 'free_fblock')]
    mu.mem_write(Q, bytes(0x40))
    out, blocks = MEM + 0xf000, []
    for i, size in enumerate((0x14, 0x15, 0x34, 0x1000)):
        blk = MEM + 0x1000 * (i + 1)
        mu.mem_write(blk, b'\xee' * 0x40)
        rv['alloc_fblock'] = rv['vpool_alloc'] = blk
        r = call('osal_valloc_msg_wait', 0x30001, out, size, 1)
        pay, h = u32(out), hdr(u32(out))
        who = [c for c in calls if c[0] in ('alloc_fblock', 'vpool_alloc')]
        cls = 0 if size <= 0x14 else ((size + 0x2b) & ~0x1f) >> 5
        check('alloc %#x: %s, payload = block+0xc, +4 class %#x, +5 priority 1, +6 refcount 1, +8 0xa5a5a5a5'
              % (size, 'alloc_fblock' if cls == 0 else 'vpool_alloc(%#x)' % (cls << 5), cls),
              r == 0 and pay == blk + 12 and h[1:] == (cls, 1, 1, 0xa5a5a5a5) and len(who) == 1
              and who[0][0] == ('alloc_fblock' if cls == 0 else 'vpool_alloc')
              and (cls == 0 or who[0][1][1] == cls << 5))
        blocks.append(pay)
    check('queue +6 counts four outstanding messages', struct.unpack('<h', mu.mem_read(Q + 6, 2))[0] == 4)
    check('valloc rejects payload size 0x1001', call('osal_valloc_msg_wait', 0x30001, out, 0x1001, 1) == 0xfffffc00)
    for pay, exp in zip(blocks, (0x14, 0x34, 0x34, 0x1014)):
        check('osal_msg_size = %#x' % exp, call('osal_msg_size', pay) == exp)
    a, b, c, d = blocks
    for p, pr in ((a, 1), (b, 1), (c, 3), (d, 2)):
        call('osal_set_msg_pri', p, pr)
    check('osal_set_msg_pri rejects 5', call('osal_set_msg_pri', a, 5) != 0)
    for p in (a, b, c, d):
        r = call('osal_snd_msg', 0x30001, p)
        check('snd_msg returns 0 with one lock/unlock pair',
              r == 0 and [x[0] for x in calls if x[0].startswith('osal_')] == ['osal_lock', 'osal_unlock'])
    order, n = [], u32(Q + 0xc)
    while n:
        order.append(n + 12); n = u32(n)
    check('queue list from head +0xc: priorities 3, 2, 1, 1 with FIFO among equals', order == [c, d, a, b])
    check('queue tail +0x10 = last header', u32(Q + 0x10) == b - 12)
    check('snd_msg rejects a queue id with bit 15', call('osal_snd_msg', 0x8001, a) == 0xfffffc00)
    check('rcv rejects timeout 1,800,001', call('osal_rcv_msg_tmo', 0x30001, out, 1800001) == 0xfffffc00)
    got = []
    for _ in range(4):
        call('osal_rcv_msg_tmo', 0x30001, out, 0); got.append(u32(out))
    check('rcv(timeout 0) returns payload pointers in list order', got == [c, d, a, b])
    check('rcv on empty queue, timeout 0 -> 0xfffffc02', call('osal_rcv_msg_tmo', 0x30001, out, 0) == 0xfffffc02)
    mu.mem_write(a - 6, struct.pack('<H', 2))
    r = call('osal_free_msg', 0x30001, a)
    check('free with refcount 2 leaves refcount 1 and frees nothing', r == 0 and hdr(a)[3] == 1 and not pool())
    call('osal_free_msg', 0x30001, b)
    check('free class 2 -> vpool_free(pool, header, 0x40)', pool() and pool()[0][0] == 'vpool_free' and pool()[0][1][1:] == [b - 12, 0x40])
    call('osal_free_msg', 0x30001, d)
    check('free class 0x81 -> vpool_free(pool, header, 0x1020)', pool() and pool()[0][1][1:] == [d - 12, 0x1020])
    call('osal_free_msg', 0x30001, blocks[0])
    check('free class 0 -> free_fblock(header)', pool() and pool()[0][0] == 'free_fblock' and pool()[0][1][0] == blocks[0] - 12)
    check('queue +6 decremented to 1', struct.unpack('<h', mu.mem_read(Q + 6, 2))[0] == 1)
    check('snd_sync_msg without a record at queue +0x18 -> 0xfffffc04', call('osal_snd_sync_msg', 0x30001, c) == 0xfffffc04)
    cb, handler = MEM + 0xe000, MEM + 0xe100
    mu.mem_write(handler, struct.pack('<I', 0xe12fff1e))
    mu.mem_write(cb, struct.pack('<IIIBB', 0, 0, handler, 0, 0) + bytes(0x20))
    mu.mem_write(Q + 0x18, struct.pack('<I', cb))
    seen = {}
    def hh(mu, addr, size, ud):
        seen['args'] = [mu.reg_read(r) for r in R[:3]]
        seen['b5'] = mu.mem_read(c - 7, 1)[0]
        mu.reg_write(UC_ARM_REG_R0, 0)
    mu.hook_add(UC_HOOK_CODE, hh, begin=handler, end=handler)
    r = call('osal_snd_sync_msg', 0x30001, c)
    check('snd_sync_msg calls record+8(header, record, queue) in the caller; +5 bit 7 set during the call, clear after',
          r == 0 and seen.get('args') == [c - 12, cb, Q] and seen['b5'] & 0x80 and not hdr(c)[2] & 0x80)

if __name__ == '__main__':
    image, liro, osal = load(sys.argv[1], 'image'), load(sys.argv[2], 'liro'), load(sys.argv[3], 'osal')
    avcam_stubs(image, liro)
    avcam_receive_loop(image)
    msgpump_ring(image)
    osal_queue(osal)
    print('E1900 replay: %d failures' % len(FAILS))
    sys.exit(1 if FAILS else 0)
```

## Not established

* Any link between the msgpump rings and UIPC: the producer and consumer of each ring instance, and how a RequestCmd is filled.
* Who writes message header word +8 on av-cam-originated sends. A linear Capstone window of 0x40 bytes before each of the 1,629 snd_msg, snd_sync_msg, snd_sync_direct and valloc call sites shows no `[reg, #-4]` store. Its only two `#-4` hits are `stc2`/`ldc2` decodings of data, at `0x637799d8` and `0x63a23572`. Calling it the sender ID is an inference from E0739's notation.
* The blocking receive, callback delivery (`.text+0x2d10`), `osal_snd_sync_direct` copy semantics, the queue lookup fallback `.text+0x24c8`, the HZ that converts the timeout, and the physical pool placement. These are static readings or unexamined.
* The entry route to the receive task `0x638eded0`, the type 0/2 handlers, and the CClient response receive.
* Hardware timing or concurrency behaviour. The msgpump methods hold no lock, so any serialisation they rely on comes from their callers, which are unknown.

## Map change

Shard `S1A_oril_boot_rtos.json` item `uipc-ring`: UNMAPPED -> LOCATED. Not DECOMPILED, because the shard's ring premise does not hold for the UIPC transport, and the blocking and callback paths were not replayed.
