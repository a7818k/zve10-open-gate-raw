# E1909 - av-cam UIPC: osal_uipc.ko queue semantics decompiled and replayed with two threads

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater for the shard S1A ABI item `uipc-ring` ("UIPC request/response ring: header, slot size, indices, ownership"). It extends [E1900](1900-avcam-uipc-queue-and-msgpump-ring.md), which located the transport and replayed the non-blocking queue paths with the module's lock, lookup and pool calls hooked. This record decompiles the remaining queue code (lock, lookup and creation, pools, delivery, callbacks, blocking, synchronous and direct sends, dynamic IDs) and runs it as one linked module, with saved CPU contexts standing in for kernel threads. No camera, QEMU or USB run was made.

| Input | Path in the extracted updater | SHA-256 |
| --- | --- | --- |
| osal_uipc.ko (ELF32 ARM relocatable, 38,940 bytes) | `0700_part_image/dev/nflasha15_unpacked/kmod/osal_uipc.ko` | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| av-cam.bin (flat ORIL, VA `0x635c6000`, 16,674,456 bytes) | `0700_part_image/dev/nflasha3_unpacked/av-cam.bin` | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |

Tools: Python 3.14.5, Unicorn 2.1.4, capstone through `tools.research.bl_disasm`, Apple LLVM 17 `objdump -d -r` for the module listing with relocations. Module addresses below are `.text` section offsets. The file offset is the section offset + 0x34.

## Short answer

The UIPC transport that av-cam calls has no ring, slots or indices. A queue is a 32-byte kernel object with an IRQ-masking spin lock, a priority-ordered singly linked list of messages, a list of callback and waiter records, and an optional synchronous record. A message is a pool block with a 12-byte header in front of the payload. The header carries the link, the 32-byte size class, the priority, a sync flag, a reference count and a tag word.

Send inserts the message before the first queued message with a lower priority value, so equal priorities stay FIFO. It then delivers in the sender's context. Delivery pops the head and passes it to the first record on the queue: a blocked receiver's one-shot record or a persistent callback. Ownership of the queue's single reference moves with the message. On broadcast queues, each record instead receives the same message with one extra reference, and the queue drops its own reference afterwards. A receive call takes the head itself when no delivery is running. Otherwise it links a one-shot record and sleeps in `schedule` or `schedule_timeout`. Allocation, unregistering a callback that is running in another thread, and the two pool allocators can also sleep.

The request/response form is `osal_snd_sync_direct`: the registered synchronous handler runs in the caller's thread on the caller's own packet, so the response is written in place.

A Unicorn harness links the module (all 521 `.rel.text` entries plus the data relocations), runs the module's own pool initialisation, and switches between saved thread contexts at every `schedule` call. All 99 checks pass. Two runs gave identical output. One check drives av-cam's own request helper `0x635dc720` through its stub into the linked module.

## 1. Objects

### Queue object (32 bytes, one fixed block, zeroed, created on first use)

| Offset | Field | Main writers (section offsets) |
| --- | --- | --- |
| +0x00 | lock word: 0 when free; while held, the saved CPSR with bit 31 set | `osal_lock` 0x214, `osal_unlock` 0x1c8 |
| +0x04 u8 | flags. Bit 0: broadcast, set at creation for IDs 0x4000..0x5fff (0x22ec) or by `osal_set_msgq_broadcast_mode` (0x3d04). Bit 1: delivery running (0x2d10). Bit 2: set by `osal_set_msgq_log_mode(id, 0)` and cleared by a nonzero argument (0x3d9c). Bit 3: set at creation for IDs 0x6000..0x7fff (0x22ec). | see left |
| +0x05 u8 | allocation status. Bit 0: an allocation had to wait. Bit 1: an allocation failed. | 0x2a54, 0x2aa4 |
| +0x06 s16 | outstanding messages: +1 per allocation, -1 per final free | 0x2a28, 0x3844, 0x2e5c, 0x4238 |
| +0x08 | head of the callback/waiter record list, appended at the tail | 0x2eec, 0x2f3c, 0x2d10 |
| +0x0c | head message header (NULL = empty) | `osal_snd_msg`, `osal_rcv_msg_tmo`, 0x2d10 |
| +0x10 | tail message header. Draining the list does not clear it. A send to an empty queue overwrites it. | `osal_snd_msg` |
| +0x14 | broadcast cursor: address of the link word of the last record served (0x2c5c), read by `finish_callback`. `osal_set_msgq_broadcast_mode` clears it. On a non-broadcast dynamic queue, `osal_dynamic_id` stores its own LR here (0x4610). | see left |
| +0x18 | synchronous record (one per queue) | `reg_sync_msg_queue_cb` 0x2ffc, 0x2f3c |
| +0x1c | per-queue pool pointer, set by `osal_set_msgq_rt_mode` (0x3e18). For a dynamic ID, it holds the full 32-bit ID instead (0x4604). | see left |

Queue IDs: every public queue entry rejects bit 15 with 0xfffffc00, except `osal_set_msgq_rt_mode` and `__osal_finish_sync_cb`, which do not test it. The low 16 bits select the object. IDs 0..0x3f use a direct table at `.bss+0x1160`. Larger IDs walk a radix tree on bits 14..9, 8..6, 5..3 and 2..0, whose root is at `.bss+0x1264` (lookup at 0x2330). Get-or-create (0x24c8) runs under the table lock (`.bss+0x115c` for the direct table, `.bss+0x1260` for the tree). It takes the queue object and missing radix nodes (0x2478) from the fixed-block pool. Objects are counted in `uipc_stat+0` and nodes in `uipc_stat+0x10`. If any allocation fails, the new object is returned to the pool and the lookup yields NULL. Each of `osal_snd_msg`, `osal_rcv_msg_tmo`, `osal_valloc_msg_wait`, the registration and unregistration calls, the sync sends, `osal_stat_msgq` and the mode setters creates the queue on first use. `osal_free_msg` only looks the queue up (0x3808) and returns 0xfffffc00 for an unknown queue.

### Message header (12 bytes before the payload)

| Offset | Field |
| --- | --- |
| +0x00 | next header in the queue list |
| +0x04 u8 | block size in 32-byte units. 0 means a fixed block (32 bytes, 0x14 payload bytes). |
| +0x05 u8 | bits 0..5 priority (allocation sets 1; `osal_set_msg_pri` accepts 0..4). Allocation clears bit 6. Bit 7 is set while a synchronous handler runs. |
| +0x06 u16 | reference count. Allocation sets 1. Broadcast delivery adds 1 per record. `osal_free_msg` decrements it atomically and frees the block at 0. |
| +0x08 | tag: 0xa5a5a5a5 at allocation. For `osal_snd_sync_direct` it is the caller's packet word +0x0c (section 4). |

### Callback record (32 bytes, `alloc_cb` 0x2ad8, counted in `uipc_stat+8`)

| Offset | Field |
| --- | --- |
| +0x00 | next record |
| +0x08 | handler(header, record, queue): `__default_cb` (0x2438) for kernel registrations, `__rcv_msg_cb` (0x2778) for a blocked receiver, `__k_user_msg_cb` for user-space subscribers |
| +0x0c u8 | nesting count while the handler runs |
| +0x0d u8 | bit 0 synchronous record; bit 1 pending free; bit 2 one-shot (receiver); bit 3 user-space subscriber |
| +0x0e u16 | queue ID (user-space path, 0x80c) |
| +0x10 | owner: the word at task+0x104 of the thread that last entered the handler |
| +0x14 / +0x18 | `__default_cb`: user function and argument. Receiver: task and `out` pointer. |

Among the six byte stores to record +0x0d in the capstone listing of `.text`, the only one that sets bit 3 is `__k_4u_reg_msg_queue_cb` at 0x830 (`orr r3, r3, #8` at 0x82c), the ioctl path for user-space subscribers. The other stores are at 0x28cc, 0x2bd4, 0x2f68, 0x2fcc and 0x3050. The av-cam stubs reach `osal_reg_msg_queue_cb` (0x3b50) and `osal_reg_sync_msg_queue_cb` (0x306c), which install `__default_cb` without bit 3. `__default_cb` releases the queue lock, calls func(payload, arg), takes the lock again and returns the constant 0 (0x2470). `__rcv_msg_cb` stores header+0x0c in the waiter's `out`, calls `wake_up_process(task)` and returns 0.

### Lock

`osal_lock` increments the preempt count at thread_info+4 and executes `cpsid i`. It then loops on `ldrex`/`strex` until bit 31 of the word is clear, and stores the saved CPSR with bit 31 set. `osal_unlock` reads the word, executes `dmb`, stores 0, restores the CPSR control byte, decrements the preempt count, and calls `preempt_schedule` when thread_info flag bit 1 is set. Pools use the same lock at their +0. Handlers are called with the queue lock held. `__default_cb` drops it around the user function; `__rcv_msg_cb` keeps it.

### Pools (`k_uipc_init` 0x207c)

The module takes one page block from `__get_free_pages(0xd0, 8)`, 1 MiB. Its first 0x20 bytes hold the words 0x100000, 0x20000, 0x40000, 0x8000 and 4, and the bytes +0x15 = 1 and +0x16 = 0. These are the values [E0017](0017-application-entry-and-uipc-contract.md) records for the user-space connect call; this record does not interpret them. From +0x20, 155 per-queue pools follow. Their sizes are the table at `.rodata+0x374` (total 0x7bc00 bytes). Each pool is bound to the ID at the same index of `.rodata+0xf8` through `osal_set_msgq_rt_mode`, for example 0x13a with 0x14000 bytes and 0x12 with 0x200 bytes. Then follow 0x643e0 bytes of 32-byte fixed blocks (12,831 blocks, `fblock_init`), and at +0xe0000 the global pool of 0x20000 bytes.

A variable pool has these fields: +0 lock, +4 address-sorted free list of {next, size} blocks, +0xc capacity, +0x10 waiter list, +0x14 free bytes, +0x18 low-water mark. `vpool_alloc(pool, size, wait, &waited)` rounds the size up to 8 bytes and fails at once when the size exceeds the capacity. It takes the first block that fits, carving the allocation from that block's end. When nothing fits and `wait` is nonzero, it links a stack waiter {next, granted, task}, sets the task state word to 1, sets `*waited` and calls `schedule()`. It retries when woken with `granted` set and returns NULL otherwise. `vpool_free` merges neighbours and grants and wakes every waiter. The fixed-block pool at `.bss+0x1d88` has a free list at +4 and waiters at +8. `alloc_fblock(wait, &waited)` sleeps the same way. `free_fblock` hands the block directly to the first waiter, so the free-byte count does not change, and wakes it. Both allocators treat `wait` as a flag: they call `schedule()` with no timeout.

The allocation choice is made at 0x295c. A queue with flag bit 3 clear and a nonzero +0x1c allocates every size from its own pool. Otherwise, payloads up to 0x14 bytes come from the fixed-block pool and larger ones from the global pool. The block size is (size + 0x2b) & ~0x1f. Flag bit 3 exists because dynamic queues keep their ID in +0x1c.

## 2. Service semantics

All return values are unsigned. 0xfffffc00 means a bad argument, 0xfffffc01 no object or no memory, 0xfffffc02 a timeout, 0xfffffc03 a wake without result, and 0xfffffc04 no synchronous record.

| Service (offset) | Behaviour |
| --- | --- |
| `osal_valloc_msg_wait(id, &out, size, wait)` 0x36e4 | 0xfffffc00 for bit 15, size > 0x1000 or NULL `out`. First allocation attempt never waits. On 0xfffffc01 it calls `uipc_oom(id)`, unless the queue has its own pool and owner `(id >> 16) & 0xfff` is 0x3e or 0x8f. If `wait` is nonzero it retries with waiting. A final failure returns 0xfffffc03 when the signal test bit is set, else 0xfffffc01. Success fills the header as in section 1 and stores header+0x0c in `*out`. |
| `osal_snd_msg(id, payload)` 0x316c | 0xfffffc00 for bit 15 or NULL, 0xfffffc01 when the queue cannot be created. With flag bit 3, a `printk` diagnostic compares `id & 0x0fffffff` with +0x1c and changes nothing. Under the lock: empty list -> head = tail = msg. Priority not above the tail's -> append. Otherwise insert before the first message with a lower priority (`__bug_noarg` guards the impossible miss at 0x3290). Then delivery runs unless flag bit 1 is set. Returns 0. The reference count is not changed. |
| delivery 0x2d10 (queue locked) | Sets flag bit 1. **Non-broadcast**: repeatedly takes the first record. A pending-free record is unlinked and freed. A one-shot record is unlinked, given the popped head, and the loop moves to the next record. A persistent record keeps receiving popped messages until the list is empty or it is marked pending free. Persistent handlers get nest+1 and owner = current task+0x104 before the call. When the handler returns 0, nest is decremented, and if pending free is set the waiters are woken (0x28e0). The message is not freed: the handler owns the queue's reference. **Broadcast** (flag bit 0): for each popped head, 0x2c08 adds 1 to the refcount and calls each record. Afterwards the queue's reference is dropped, and the block is freed at 0. With no records, the message is freed at once. A nonzero handler result ends delivery with flag bit 1 still set. Otherwise flag bit 1 is cleared at the end. |
| `osal_rcv_msg_tmo(id, &out, tmo)` 0x34f0 | 0xfffffc00 for bit 15, NULL `out`, or tmo + 1 > 1,800,001 (so 0..1,800,000 or 0xffffffff). If delivery is idle and the list is non-empty, it pops the head into `*out` and returns 0 (a `printk` warns on broadcast queues). The tail is untouched. Else tmo 0 returns 0xfffffc02. Else it zeroes a 32-byte one-shot record on its stack (+8 `__rcv_msg_cb`, +0xd bit 2, +0x14 task, +0x18 `out`), sets `*out` = 0 and the task state word to 1, and appends the record without delivering. It then unlocks and calls `schedule()` for 0xffffffff or `schedule_timeout((tmo + 9) / 10)`. After waking it relocks. If `*out` is set, it returns 0, even when the timer also expired. Otherwise it unlinks its record and returns 0xfffffc02 when `schedule_timeout` returned 0, else 0xfffffc03. |
| `osal_free_msg(id, payload)` 0x37e0 | 0xfffffc00 for bit 15, NULL or an unknown queue. Atomic refcount-1. At 0: queue +6 -1, and the block goes back to the pool chosen by the rule above using the queue named in the call. |
| `osal_reg_msg_queue_cb(id, &rec, func, arg)` 0x3b50 | 0xfffffc00 for bit 15 or NULL func, 0xfffffc01 for no queue or no record. Writes `*rec` before linking. On a flag-bit-3 queue that already has a live record and is not broadcast, it calls `print_task_info`, `printk` and the diagnostic 0x3abc, which sends a report on queue 0x008f013a (`.text+0x3b44`). Appends the record (0x2eec). If delivery is idle and messages are queued, it delivers them at once in the registering thread. Returns 0. |
| `osal_unreg_msg_queue_cb(id, rec)` 0x30f8 -> 0x2f3c | 0xfffffc00 for bit 15 or an unknown record, 0xfffffc01 for no queue. Idle queue: unlink, free, return 0. During delivery: set pending free, then 0x27a0. If nest is 0, or the record's owner is the calling task, it returns 0 at once and the delivery loop frees the record later. Otherwise it links a {next, record, task} node at `.bss+0x1368` (lock `.bss+0x1364`), sets state 1, drops both locks and calls `schedule()`. When the waker (0x28e0) cleared the node's record, it returns 0 and the delivering thread frees the record. Otherwise it unlinks the node, clears pending free and returns 0xfffffc03. For the sync record the same wait is used; when it returns 0, the record is freed and +0x18 cleared. |
| `osal_reg_sync_msg_queue_cb(id, &rec, func, arg)` 0x306c | 0xfffffc00 for bit 15 or NULL func, or when +0x18 is already set (the new record is freed). 0xfffffc01 for no memory or no queue. Sets record bit 0 and +0x18. |
| `osal_snd_sync_msg(id, payload)` 0x34d4 = `__osal_snd_sync_msg(id, payload, 0, 0)` 0x3378 | 0xfffffc00 for bit 15 or NULL. 0xfffffc04 when the queue cannot be created or has no sync record. Sets header +5 bit 7, calls the record handler in the caller (nest/owner as above), clears bit 7 and returns 0 whatever the handler returned. The message is neither queued nor freed. A nonzero filter argument together with record bit 3 defers the call instead, leaving bit 7 set and nest raised for `__osal_finish_sync_cb` (0x32e0). The kernel entry always passes filter 0. |
| `osal_snd_sync_direct(id, pkt)` 0x38d0 | Packet: u32 length L at +0, a 12-byte header at +4, payload at +0x10 (L-0x10 bytes). 0xfffffc00 for NULL, L <= 0x10 or bit 15. 0xfffffc04 when the queue cannot be created or has no sync record. Record without bit 3: stores (L+15)>>5 at pkt+8 and runs the handler on header pkt+4, so the payload is the caller's memory and replies are written in place. Record with bit 3: allocates a copy with `osal_valloc_msg_wait(id, &m, L-0x10, 1)` (its error is returned), copies the payload and the tag word pkt+0x0c, runs the handler, copies the payload back and frees the copy. Otherwise returns 0. |
| `osal_set_msg_pri` 0x3c58 / `osal_msg_size` 0x4780 / `osal_stat_msgq` 0x3cc8 | Priority 0..4, otherwise 0xfffffc00. Size: class*32-12, or 0x14 for class 0. stat(id, out[4]): queued messages, records without pending free, flag bit 0, sync record present (0x26b0). Returns 0xfffffc00 for bit 15 or NULL `out`, 0xfffffc01 for no queue. |
| `osal_dynamic_id(flags, owner, p)` 0x4440 | Flags bit 1 is required (otherwise 0xfffffc00), and so is a nonzero p. Bit 4 selects the semaphore ID pool (0x6000 + 0x2000 IDs, not replayed). Bit 2 selects broadcast queue IDs 0x7000..0x7fff. Otherwise queue IDs 0x6000..0x6fff are used (`.data+0x16c/+0x17c/+0x18c`: lock, base, count, bitmap). Allocate: writes `owner << 16 | id` to `*p`, binds queue +0x1c to that value, sets broadcast mode for bit 2, and returns 0. When the pool is exhausted it returns 0xfffffc01 and calls `uipc_oom`. Release (bit 6): p is the ID value itself (0x44b0 masks r2 with 0x7fff). It must be inside the pool (else 0xfffffc00), clears +0x1c and the bitmap bit, and returns 0. |

## 3. Replay

`replay_e1909.py` (below) loads both inputs from paths the reader supplies and checks their SHA-256. It places the module's sections at fixed addresses and applies every `.rel.text` entry: 163 R_ARM_ABS32 and 358 R_ARM_CALL. It also applies the R_ARM_ABS32 entries of `.rel.data` and `.rel.rodata`. Targets in `.init.text`, `.exit.text` and the module structure are not laid out and become 0. These are driver hooks that the replay never calls. All module code runs, including `osal_lock`/`osal_unlock` with `cpsid i` and `ldrex`/`strex`, `alloc_fblock`, `vpool_alloc`, delivery and the callbacks. Each kernel import is a single `bx lr` stub. A code hook services the imports: the library functions `memset`, `memcpy`, `__memzero`, `__aeabi_uidiv` and `_find_first_zero_bit_le` compute their result, `__get_free_pages` returns a fixture 1 MiB page, `wake_up_process` returns 1 and is logged, `__bug_noarg` aborts, and every other import returns 0.

Threads A, B and C are fixtures: 8 KiB-aligned stacks with thread_info (+0 flags, +4 preempt count, +0xc task) and a task word block (+0 state, +8 pointer to the thread_info, +0x104 = 0x101/0x102/0x103). A call to `schedule` or `schedule_timeout` saves the running thread's Unicorn context and ends its slice. The script then runs another thread, and later restores the saved context and continues at the return address with a scripted r0. That r0 is 0 for `schedule`, and 0 (expired) or 2 (time left) for `schedule_timeout`. To wake a thread "by a signal", the script sets bit 0 of its thread_info flags before resuming. The callback functions are fixture `bx lr` words with a code hook. One of them is a three-literal ARM thunk that tail-calls `osal_unreg_msg_queue_cb`. Instruction caps are 2,000,000 for `k_uipc_init` and 40,000 for every other call.

Results, 99 checks, all PASS:

| Group | What the original code did |
| --- | --- |
| Init (5) | `k_uipc_init` returned 0 and built 155 queues. 12,565 free fixed blocks plus 155 queue objects plus the `uipc_stat+0x10` radix nodes account for all 12,831 blocks. The global pool held one free block of 0x20000 bytes. Queue 0x13a got per-queue pool 1 (0x14000 bytes at page+0x2020). |
| Lookup (5) | ID 1 is in the direct slot `.bss+0x1164`, 0xee in the tree. A new 0x4001 got flag bit 0, a new 0x6001 got flag bit 3. Bit 15 and NULL were rejected. |
| Allocation (11) | Classes 0, 2, 0x81 and 2 came from the fixed-block, global, global and per-queue pools. On queue 0x6001 the global pools were used. Pool byte counts and queue +6 were exact, and six frees restored every count. Freeing on a never-created queue gave 0xfffffc00 and created nothing. |
| Order (10) | Priorities 1,1,3,2,4,0 were listed as 4,3,2,1,1,0, and `rcv(tmo 0)` returned them in that order. An empty queue gave 0xfffffc02. The stale tail remained after draining; the next send set head = tail. The timeout bounds were checked. |
| Blocking receive (15) | A's `rcv(-1)` linked its stack record and slept with the queue unlocked. B's `snd_msg` ran delivery in B; `__rcv_msg_cb` ran with lock bit 31 and CPSR.I set, stored the payload and woke task A. Afterwards the queue was empty and the refcount 1. A returned 0. `rcv(25)` called `schedule_timeout(3)` (also 1 -> 1 and 1,800,000 -> 180,000). Expiry gave 0xfffffc02; a message that arrived during an expired wait gave 0; a signal wake, a plain wake and an early timed wake without a message gave 0xfffffc03. |
| Callbacks (10) | Registration delivered two queued messages in priority order in A, with the lock released, nest 1 and owner 0x101. A later send from B ran the callback in B. The callback consumed everything, so `rcv(tmo 0)` gave 0xfffffc02. Delivery freed nothing. stat returned {0, 1, 0, 0}. An unknown record gave 0xfffffc00. Idle unregistration freed the record. An unregistration from inside the callback itself returned 0 without sleeping; the record was freed after the callback and the next message stayed queued. |
| Unregister race (8) | A was parked inside its callback. B's unregistration linked a node at `.bss+0x1368` and slept. When A finished, it woke B, unlinked the node and freed the record, and B returned 0. In the variant where B is woken by a signal first, B returned 0xfffffc03 and cleared pending free, the record stayed registered, and A completed normally. |
| Sync (10) | 0xfffffc04 without a record. A second sync registration gave 0xfffffc00 and freed its record. `snd_sync_msg` ran func(payload, arg) in the sender with bit 7 set and the lock released; afterwards bit 7 was clear and the message was neither queued nor freed. `snd_sync_direct` with L = 0x20 passed payload = packet+0x10 and stored class byte 1; the response appeared in the packet and no pool block was used. L = 0x10 and NULL gave 0xfffffc00; a queue without a record gave 0xfffffc04. **av-cam end to end**: service slot +0x1b8 pointed at the linked `osal_snd_sync_direct`, and a sync record was on 0x910042. av-cam's `0x635dc720` then built its 0x20-byte request, went through stub `0x635dd420` into the module, returned request +0x14 (0x1234 from the responder) and copied request +0x18..+0x1f to its argument. |
| Broadcast (4) | Two records got the same payload with refcounts 2 and 3. Afterwards the refcount was 2 with queue +6 = 1, and the cursor pointed at the second record. Two frees released the block. A broadcast queue without records freed the message inside `snd_msg`. |
| Pool waits (15) | Queue 0x12's 0x200-byte pool held four 0x80 blocks. The next `wait 0` attempt gave 0xfffffc01 and set +5 bit 1, and `uipc_oom` ran for owner 0 but not for owner 0x3e. With `wait 1`, A slept with a {next, granted, task} waiter; B's free granted it and woke A, which got the same block with +5 bit 0 set. A signal wake without a grant gave 0xfffffc03. Thread C drained the fixed-block pool (12,544 blocks). A then slept in `alloc_fblock`, and `free_fblock` handed the block to A's waiter (free bytes stayed 0) and woke A. A signal wake gave 0xfffffc03. All blocks were returned. |
| Dynamic IDs (6) | Flags 2 gave 0x00126000, then 0x00126001; flags 6 gave 0x00127000 on a broadcast queue. The queue +0x1c held the ID, and allocations on that queue still used the global pools. Release 0x42 with the ID value cleared +0x1c, and the ID was handed out again (0x00136000 for owner 0x13). An ID outside the pool gave 0xfffffc00. Flags without bit 1 and NULL gave 0xfffffc00. |

Two complete runs printed byte-identical output: 99 checks, receipt SHA-256 `20a9364cbb256d820da69ad999bb18b25b4d3a380e78ee7cef2ddafb087b3638`, stdout SHA-256 `dc4401b6c8a687fc48790b51dfbb9ad6648aa7f550a54f7f9ffd6a1ec77d3d80`. Runtime was about 0.5 s.

Failures during development, all corrected and none counted as evidence:

* The first version applied only `.rel.text`. `osal_dynamic_id` then read an unrelocated bitmap pointer from `.data+0x198` and faulted with UC_ERR_READ_UNMAPPED. The data relocations are now applied.
* The first data-relocation pass required every target to be laid out and stopped on `.data+0x64` -> `k_osal_init`.
* The "unregister from inside the callback" check first failed because the harness had not cleared its call log, which still held an earlier `schedule` call from thread A.
* The release check first passed a pointer in r2. The code uses r2 as the ID value on release (0x44b0), so the expectation was corrected to the firmware's behaviour.

## 4. av-cam side

* **Request/response.** av-cam's `0x635dc720` (E1905) uses the zero-copy direct send: word 0 = 0x20, a zeroed header, and a 16-byte payload that the responder overwrites in place. The replay above ran it against the linked module.
* **Header word +8.** A scan of every even offset of av-cam.bin for the Thumb-2 encoding `str.w Rt, [Rn, #-4]` (first halfword 0xf84n, second halfword low 12 bits 0xc04) found 305 encodings. 116 of them form the leaf `ldr Rt, [pc, #i]; str.w Rt, [r0, #-4]; bx lr`, which stores a constant into header +8 of the message whose payload is r0. These leaves store 21 distinct constants: 91 store 0x008f013a (the first is `0x635dc764`, the E1905 logger's tag helper), and others store values such as 0x00030001 (3 leaves) and 0x005d0046 (`0x635e1194`). E1900's search of the 0x40 bytes before each send call does not cover stores made inside called helpers such as these. This scan covers only that leaf form. Other writers are not excluded, and the meaning of the value (E0739 reads it as the sender) is not established.
* **msgpump::RingBufferQueue** is unchanged from E1900. It is the only ring E1900 examined, and its link to UIPC is still open.

## Assumptions

* Kernel conventions are inferred, not checked against the kernel image. Task state word 1 is a sleeping state, the bit 0 test of the word that task+8 points to is the pending-signal test, task+0x104 identifies the thread, and `schedule_timeout` takes ticks. The harness models `schedule`, `schedule_timeout` and `wake_up_process` only as context switches.
* Interleaving happens only at `schedule` calls and at the callback park point. No two threads run the spin lock at the same time, so contention between CPUs was not exercised.
* The fixture page stands in for `__get_free_pages`. The camera's physical page and its user mapping are not modeled.

## Not established

* The user-space subscriber paths (record bit 3): `__k_user_msg_cb`, the deferred synchronous send with a filter, the copy branch of `osal_snd_sync_direct`, `finish_callback` (0x4154), `__osal_finish_sync_cb` and the purge helper 0x2b5c used by `delete_cbs`. These are static readings only. av-cam's stubs do not create such records, but Linux processes may register them on shared queues.
* The kernel HZ, so the unit of `rcv` timeouts. They are milliseconds only if one tick is 10 ms.
* The semaphore services behind the same stub table (`osal_stat_sem`, `osal_wai_sem_tmo`, `osal_sig_sem`, dynamic semaphore IDs), `osal_get_stack`/`osal_free_stack`, and liro.ko's `liro_osal_rcv_msg_tmo` hook calls around the receive.
* Whether any code clears the allocation status bits at queue +5. This record did not search for clearing writes.
* The meaning of the region header words and the camera's runtime pool contents.
* Which av-cam queues have persistent callbacks and which have blocked receivers at run time, the responder for 0x910042, and the msgpump-to-UIPC link.

## Next boundary

The user-space subscriber path (`__k_user_msg_cb` and `finish_callback`) with the `/dev/uipc` mapping of [E0017](0017-application-entry-and-uipc-contract.md). Alternatively, enumerate av-cam's 36 callers of the `osal_reg_msg_queue_cb` stub `0x635dd458` to find which queues are callback-driven.

## Map change

Shard `S1A_oril_boot_rtos.json` item `uipc-ring`: LOCATED -> DECOMPILED. The decompiled level covers the queue objects, ordering, ownership and reference counts, blocking and wake-up, and every error return, and two-thread replays of the original module code check them. The item is not SPEC_READY, because the user-space subscriber branches were not replayed and kernel units are unverified. Knowledge-map claim C213.

## Reproduction

```sh
image=.../nflasha3_unpacked/av-cam.bin
kmod=.../nflasha15_unpacked/kmod
python replay_e1909.py "$kmod/osal_uipc.ko" "$image"
objdump -d -r --start-address=0x2d10 --stop-address=0x2eec "$kmod/osal_uipc.ko"        # delivery
objdump -d -r --start-address=0x316c --stop-address=0x37e0 "$kmod/osal_uipc.ko"        # snd/sync/rcv/valloc
python -m tools.research.bl_disasm dis 0x3524 0x1f4 --arm --file "$kmod/osal_uipc.ko" --base 0   # rcv, file offset = section offset + 0x34
python -m tools.research.bl_disasm dis 0x635dc720 0x50 --file "$image" --base 0x635c6000
```

### replay_e1909.py

Save this block as `replay_e1909.py` for the commands above.

```python
"""E1909 bounded replay: osal_uipc.ko message-queue services, linked and run as original ARM code.

usage: python replay_e1909.py OSAL_UIPC_KO AV_CAM_BIN

The module is linked at fixed addresses: every R_ARM_ABS32 and R_ARM_CALL entry of .rel.text, and the
R_ARM_ABS32 entries of .rel.data and .rel.rodata, are applied (.init/.exit targets, never executed, become 0).
In-module calls run the module's own code (queue lookup and creation, pools, delivery, callbacks).
Kernel imports are linked to one-word ARM stubs (`bx lr`). The code hook Machine._ext services each one:
memset/memcpy/__memzero/__aeabi_uidiv/_find_first_zero_bit_le compute their library result,
__get_free_pages returns the fixture page REGION, __bug_noarg aborts, every other import returns 0
(wake_up_process returns 1). A call to schedule or schedule_timeout ends the slice of the running thread; its CPU context
is saved and later resumed at the return address with a scripted r0. Threads are separate 8 KiB stacks with
their own thread_info and task fixtures. Memory is shared, as it is between kernel threads.
"""
import hashlib, json, struct, sys
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_CODE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
                               UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_CPSR)

SHA = {'osal': '3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567',
       'image': '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'}
R = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
LAYOUT = {'.text': 0x100000, '.rodata': 0x108000, '.rodata.str1.1': 0x109000, '.data': 0x10a000,
          '.bss': 0x10b000}
EXT, RET, THREADS, TASKS = 0x110000, 0x111000, 0x200000, 0x220000
REGION, FIX, FUNC = 0x400000, 0x600000, 0x610000      # pool pages, fixture data, fixture callbacks
IMG = 0x635c6000
FAILS, RECEIPT = [], []

def check(label, cond):
    print(('PASS ' if cond else 'FAIL ') + label)
    RECEIPT.append([label, bool(cond)])
    if not cond:
        FAILS.append(label)

def load(path, key):
    data = open(path, 'rb').read()
    if hashlib.sha256(data).hexdigest() != SHA[key]:
        raise SystemExit('%s: SHA-256 mismatch' % path)
    return data

class Elf:
    def __init__(self, d):
        self.d = d
        shoff, = struct.unpack_from('<I', d, 0x20)
        entsz, num, stridx = struct.unpack_from('<HHH', d, 0x2e)
        self.sh = [struct.unpack_from('<10I', d, shoff + i * entsz) for i in range(num)]
        self.names = [self.cstr(self.sh[stridx][4] + h[0]) for h in self.sh]
    def cstr(self, o):
        return self.d[o:self.d.index(b'\0', o)].decode('latin-1')
    def sec(self, name):
        h = self.sh[self.names.index(name)]
        return self.d[h[4]:h[4] + h[5]]
    def symbols(self):
        h = self.sh[self.names.index('.symtab')]
        strs = self.sh[h[6]][4]
        return [(self.cstr(strs + nm), val, shn) for nm, val, _, _, _, shn in
                (struct.unpack_from('<IIIBBH', self.d, h[4] + 16 * k) for k in range(h[5] // 16))]
    def rels(self, name):
        h = self.sh[self.names.index(name)]
        return [(off, info & 0xff, info >> 8) for off, info in
                (struct.unpack_from('<II', self.d, h[4] + 8 * k) for k in range(h[5] // 8))]

class Machine:
    """Linked osal_uipc.ko plus av-cam.bin in one Unicorn ARM address space."""
    def __init__(self, ko, image):
        e = Elf(ko)
        mu = self.mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        for a, n in ((0x100000, 0x10000), (EXT, 0x1000), (RET, 0x1000), (THREADS, 0x10000), (TASKS, 0x1000),
                     (REGION, 0x100000), (FIX, 0x10000), (FUNC, 0x1000)):
            mu.mem_map(a, n)
        mu.mem_map(IMG, (len(image) + 0xfff) & ~0xfff)
        mu.mem_write(IMG, image)
        secbase = {e.names.index(n): a for n, a in LAYOUT.items()}
        for n, a in LAYOUT.items():
            if n != '.bss':
                mu.mem_write(a, e.sec(n))
        syms = e.symbols()
        self.fn = {n: LAYOUT['.text'] + v for n, v, shn in syms if shn == e.names.index('.text') and n}
        self.ext, self.extname = {}, {}
        for dsec in ('.data', '.rodata'):               # data pointers: R_ARM_ABS32 only
            blob = bytearray(e.sec(dsec))
            for off, typ, si in e.rels('.rel' + dsec):
                name, val, shn = syms[si]
                assert typ == 2, (dsec, off, typ, name)
                w, = struct.unpack_from('<I', blob, off)     # .init/.exit/module symbols are not laid out: 0
                S = secbase[shn] + val if shn in secbase else 0
                struct.pack_into('<I', blob, off, (S + w) & 0xffffffff if S else 0)
            mu.mem_write(LAYOUT[dsec], bytes(blob))
        text = bytearray(e.sec('.text'))
        for off, typ, si in e.rels('.rel.text'):
            name, val, shn = syms[si]
            if shn in secbase:
                S = secbase[shn] + val
            else:                                       # kernel import -> stub
                if name not in self.ext:
                    self.ext[name] = EXT + 4 * len(self.ext)
                    self.extname[self.ext[name]] = name
                S = self.ext[name]
            P = LAYOUT['.text'] + off
            w, = struct.unpack_from('<I', text, off)
            if typ == 2:
                struct.pack_into('<I', text, off, (S + w) & 0xffffffff)
            elif typ == 28:
                A = ((w & 0xffffff) ^ 0x800000) - 0x800000
                struct.pack_into('<I', text, off, (w & 0xff000000) | (((S - P + 4 * A) >> 2) & 0xffffff))
            else:
                raise SystemExit('unhandled relocation type %d' % typ)
        mu.mem_write(LAYOUT['.text'], bytes(text))
        mu.mem_write(EXT, struct.pack('<I', 0xe12fff1e) * 0x400)
        mu.mem_write(RET, struct.pack('<I', 0xe12fff1e) * 0x400)
        mu.mem_write(FUNC, struct.pack('<I', 0xe12fff1e) * 0x400)
        self.bss = LAYOUT['.bss']
        self.calls, self.funcs, self.event, self.cur, self.func_hook = [], [], None, None, None
        mu.hook_add(UC_HOOK_CODE, self._ext, begin=EXT, end=EXT + 0xfff)
        mu.hook_add(UC_HOOK_CODE, self._func, begin=FUNC, end=FUNC + 0xfff)
        self.threads = {}
        for k, name in enumerate('ABC'):
            ti, task = THREADS + 0x4000 * k, TASKS + 0x200 * k
            self.w32(ti + 0x0c, task); self.w32(task + 8, ti); self.w32(task + 0x104, 0x101 + k)
            self.threads[name] = {'name': name, 'ti': ti, 'task': task, 'sp': ti + 0x1f00,
                                  'ret': RET + 0x10 * k, 'ctx': None, 'lr': None}

    # memory helpers
    def r32(self, a): return struct.unpack('<I', self.mu.mem_read(a, 4))[0]
    def r16(self, a): return struct.unpack('<H', self.mu.mem_read(a, 2))[0]
    def r8(self, a): return self.mu.mem_read(a, 1)[0]
    def w32(self, a, v): self.mu.mem_write(a, struct.pack('<I', v & 0xffffffff))

    def _ext(self, mu, addr, size, ud):
        name = self.extname.get(addr & ~3)
        a = [mu.reg_read(r) for r in R]
        self.calls.append((self.cur['name'], name, a))
        if name in ('schedule', 'schedule_timeout'):
            self.event = (name, a[0])
            self.cur['ctx'], self.cur['lr'] = mu.context_save(), mu.reg_read(UC_ARM_REG_LR)
            mu.emu_stop(); return
        rv = 0
        if name == '__memzero':
            mu.mem_write(a[0], bytes(a[1]))
        elif name == 'memset':
            mu.mem_write(a[0], bytes([a[1] & 0xff]) * a[2]); rv = a[0]
        elif name == 'memcpy':
            mu.mem_write(a[0], bytes(mu.mem_read(a[1], a[2]))); rv = a[0]
        elif name == '__aeabi_uidiv':
            rv = a[0] // a[1]
        elif name == '__get_free_pages':
            rv = REGION
        elif name == '_find_first_zero_bit_le':
            w = self.r32(a[0]); rv = next((i for i in range(a[1]) if not w >> i & 1), a[1])
        elif name == 'wake_up_process':
            rv = 1
        elif name == '__bug_noarg':
            raise SystemExit('__bug_noarg reached from %#x' % mu.reg_read(UC_ARM_REG_LR))
        mu.reg_write(UC_ARM_REG_R0, rv)

    def _func(self, mu, addr, size, ud):
        a = [mu.reg_read(r) for r in R]
        self.funcs.append((self.cur['name'], addr, a[0], a[1]))
        if self.func_hook:
            self.func_hook(self, addr, a)

    # thread driver
    def _run(self, th, pc, count):
        self.cur, self.event = th, None
        self.mu.emu_start(pc, th['ret'], count=count)
        if self.event:
            return self.event
        if self.mu.reg_read(UC_ARM_REG_PC) != th['ret']:
            raise SystemExit('thread %s stopped at %#x without return' % (th['name'], self.mu.reg_read(UC_ARM_REG_PC)))
        th['ctx'] = None
        return ('ret', self.mu.reg_read(UC_ARM_REG_R0))

    def call(self, t, fn, *args, thumb=False, count=40000):
        th = self.threads[t]
        for r, v in zip(R, args):
            self.mu.reg_write(r, v & 0xffffffff)
        self.mu.reg_write(UC_ARM_REG_SP, th['sp'])
        self.mu.reg_write(UC_ARM_REG_LR, th['ret'] | (1 if thumb else 0))
        addr = self.fn[fn] if isinstance(fn, str) else fn
        return self._run(th, addr | (1 if thumb else 0), count)

    def resume(self, t, r0, count=40000):
        th = self.threads[t]
        self.mu.context_restore(th['ctx'])
        self.mu.reg_write(UC_ARM_REG_R0, r0)
        return self._run(th, th['lr'], count)

    def resume_at(self, t, pc, count=40000):      # continue a thread parked by a callback hook
        th = self.threads[t]
        self.mu.context_restore(th['ctx'])
        return self._run(th, pc, count)

    # module data structures
    def queue(self, qid):
        q, B = qid & 0xffff, self.bss
        if q <= 0x3f:
            return self.r32(B + 0x1160 + 4 * q)
        n = self.r32(B + 0x115c + 4 * (0x42 + (q >> 9 & 0x3f)))
        for sh in (6, 3):
            n = n and self.r32(n + 4 * (q >> sh & 7))
        return n and self.r32(n + 4 * (q & 7))
    def hdr(self, pay):
        return struct.unpack('<IBBHI', self.mu.mem_read(pay - 12, 12))
    def chain(self, head, limit=64):
        out = []
        while head and len(out) < limit:
            out.append(head); head = self.r32(head)
        return out
    def fblock_free(self): return self.r32(self.bss + 0x1d88 + 0x14)
    def names(self, t=None): return [c[1] for c in self.calls if t is None or c[0] == t]

def scenario_init(m):
    r = m.call('A', 'k_uipc_init', count=2000000)
    check('k_uipc_init returns 0 (fixture page from __get_free_pages(0xd0, 8))', r == ('ret', 0))
    fb = m.bss + 0x1d88
    n = len(m.chain(m.r32(fb + 4), limit=20000))
    check('fblock pool: base region+0x7bc20, 0x643e0 bytes, free list of %d 32-byte blocks matches +0x14' % n,
          m.r32(fb + 0xc) == REGION + 0x7bc20 and m.r32(fb + 0x10) == 0x643e0 and n * 32 == m.r32(fb + 0x14))
    vp = m.bss + 0x1da4
    check('global vpool: one 0x20000-byte free block at region+0xe0000, limit +0xc and free +0x14 = 0x20000',
          m.r32(vp + 4) == REGION + 0xe0000 and m.r32(REGION + 0xe0004) == 0x20000
          and m.r32(vp + 0xc) == 0x20000 and m.r32(vp + 0x14) == 0x20000)
    q = m.queue(0x13a)
    check('queue 0x13a created at init with +0x1c = rtpool[1] (0x14000 bytes at region+0x2020)',
          q and m.r32(q + 0x1c) == m.bss + 0x50 + 0x1c and m.r32(m.bss + 0x50 + 0x1c + 0xc) == 0x14000
          and m.r32(m.bss + 0x50 + 0x1c + 8) == REGION + 0x2020)
    check('155 init queues counted in uipc_stat+0; the 0x643e0-byte area holds 12831 blocks, of which the free ones '
          'plus 155 queue objects plus uipc_stat+0x10 radix nodes account for all',
          m.r32(m.bss + 0x136c) == 155 and 0x643e0 // 32 == 12831 == n + 155 + m.r32(m.bss + 0x137c))

def scenario_lookup(m):
    out = FIX + 0x100
    check('stat_msgq rejects id bit 15 and NULL out with 0xfffffc00',
          m.call('A', 'osal_stat_msgq', 0x8001, out) == ('ret', 0xfffffc00)
          and m.call('A', 'osal_stat_msgq', 0x30001, 0) == ('ret', 0xfffffc00))
    r = m.call('A', 'osal_stat_msgq', 0x00030001, out)
    q = m.r32(m.bss + 0x1160 + 4)
    check('stat_msgq(0x00030001) creates queue 1 in the direct slot .bss+0x1164; 32-byte object, flags 0',
          r == ('ret', 0) and q and m.queue(1) == q and m.r8(q + 4) == 0)
    m.call('A', 'osal_stat_msgq', 0x00d100ee, out)
    check('queue 0xee (id 0x00d100ee) lives in the radix table', m.queue(0xee) != 0)
    m.call('A', 'osal_stat_msgq', 0x4001, out)
    check('new id 0x4001 gets flag bit 0 (broadcast); stat word 2 = 1', m.r8(m.queue(0x4001) + 4) & 1 and m.r32(out + 8) == 1)
    m.call('A', 'osal_stat_msgq', 0x6001, out)
    check('new id 0x6001 gets flag bit 3 (global pools)', m.r8(m.queue(0x6001) + 4) == 8)

def scenario_alloc(m):
    out = FIX + 0x100
    fb0, vp0, rt0 = m.fblock_free(), m.r32(m.bss + 0x1da4 + 0x14), m.r32(m.bss + 0x50 + 0x1c + 0x14)
    got = {}
    for qid, size, cls, pool in ((0x30001, 0x14, 0, 'fblock'), (0x30001, 0x15, 2, 'vpool'),
                                 (0x30001, 0x1000, 0x81, 'vpool'), (0x8f013a, 0x2c, 2, 'rtpool[1]'),
                                 (0x6001, 0x14, 0, 'fblock'), (0x6001, 0x30, 2, 'vpool')):
        r = m.call('A', 'osal_valloc_msg_wait', qid, out, size, 0)
        p = m.r32(out); h = m.hdr(p)
        lo, hi = {'fblock': (REGION + 0x7bc20, REGION + 0xe0000), 'vpool': (REGION + 0xe0000, REGION + 0x100000),
                  'rtpool[1]': (REGION + 0x2020, REGION + 0x16020)}[pool]
        check('valloc(%#x, size %#x, wait 0) -> 0, block from %s, header +4 %#x, +5 1, +6 1, +8 0xa5a5a5a5'
              % (qid, size, pool, cls), r == ('ret', 0) and lo <= p - 12 < hi and h[1:] == (cls, 1, 1, 0xa5a5a5a5))
        got[(qid, size)] = p
    check('pool accounting: fblock -0x40, vpool -(0x40+0x1020+0x40), rtpool[1] -0x40',
          fb0 - m.fblock_free() == 0x40 and vp0 - m.r32(m.bss + 0x1da4 + 0x14) == 0x40 + 0x1020 + 0x40
          and rt0 - m.r32(m.bss + 0x50 + 0x1c + 0x14) == 0x40)
    check('osal_msg_size: 0x14, 0x34, 0x1014', [m.call('A', 'osal_msg_size', got[k])[1] for k in
          ((0x30001, 0x14), (0x30001, 0x15), (0x30001, 0x1000))] == [0x14, 0x34, 0x1014])
    check('valloc rejects size 0x1001, id bit 15 and NULL out with 0xfffffc00',
          m.call('A', 'osal_valloc_msg_wait', 0x30001, out, 0x1001, 0)[1] == 0xfffffc00
          and m.call('A', 'osal_valloc_msg_wait', 0x8001, out, 4, 0)[1] == 0xfffffc00
          and m.call('A', 'osal_valloc_msg_wait', 0x30001, 0, 4, 0)[1] == 0xfffffc00)
    for (qid, size), p in got.items():
        m.call('A', 'osal_free_msg', qid, p)
    check('freeing all six restores every pool byte count and queue +6 counts',
          m.fblock_free() == fb0 and m.r32(m.bss + 0x1da4 + 0x14) == vp0
          and m.r32(m.bss + 0x50 + 0x1c + 0x14) == rt0
          and all(m.r16(m.queue(q) + 6) == 0 for q in (1, 0x13a, 0x6001)))
    check('free on a queue id never created (0x7ffe) -> 0xfffffc00, no queue created',
          m.call('A', 'osal_free_msg', 0x7ffe, got[(0x30001, 0x14)]) == ('ret', 0xfffffc00) and m.queue(0x7ffe) == 0)

def alloc(m, t, qid, size=0x10, pri=None):
    out = FIX + 0x180 + 0x10 * 'ABC'.index(t)
    assert m.call(t, 'osal_valloc_msg_wait', qid, out, size, 0) == ('ret', 0)
    p = m.r32(out)
    if pri is not None:
        assert m.call(t, 'osal_set_msg_pri', p, pri) == ('ret', 0)
    return p

def scenario_order(m):
    q, out = m.queue(1), FIX + 0x100
    ps = [alloc(m, 'A', 0x30001, pri=p) for p in (1, 1, 3, 2, 4, 0)]
    for p in ps:
        m.call('A', 'osal_snd_msg', 0x30001, p)
    order = [x + 12 for x in m.chain(m.r32(q + 0xc))]
    check('enqueue: priorities 1,1,3,2,4,0 are listed 4,3,2,1,1,0 (higher value first, FIFO among equals)',
          order == [ps[4], ps[2], ps[3], ps[0], ps[1], ps[5]])
    check('tail +0x10 is the last header', m.r32(q + 0x10) == ps[5] - 12)
    check('set_msg_pri rejects 5 and NULL', m.call('A', 'osal_set_msg_pri', ps[0], 5)[1] == 0xfffffc00
          and m.call('A', 'osal_set_msg_pri', 0, 1)[1] == 0xfffffc00)
    m.call('A', 'osal_stat_msgq', 0x30001, out)
    check('stat_msgq word 0 = 6 queued messages', m.r32(out) == 6)
    got = []
    for _ in range(6):
        m.call('A', 'osal_rcv_msg_tmo', 0x30001, out, 0); got.append(m.r32(out))
    check('rcv(timeout 0) returns head first: list order', got == order)
    check('rcv on empty queue with timeout 0 -> 0xfffffc02', m.call('A', 'osal_rcv_msg_tmo', 0x30001, out, 0)[1] == 0xfffffc02)
    check('dequeue leaves the stale tail pointer; head is NULL', m.r32(q + 0xc) == 0 and m.r32(q + 0x10) == ps[5] - 12)
    check('rcv rejects timeout 1800001 and NULL out; accepts 1800000 on a non-empty queue',
          m.call('A', 'osal_rcv_msg_tmo', 0x30001, out, 1800001)[1] == 0xfffffc00
          and m.call('A', 'osal_rcv_msg_tmo', 0x30001, 0, 0)[1] == 0xfffffc00
          and (m.call('A', 'osal_snd_msg', 0x30001, ps[0]), m.call('A', 'osal_rcv_msg_tmo', 0x30001, out, 1800000))[1] == ('ret', 0))
    check('snd_msg rejects id bit 15 and NULL payload', m.call('A', 'osal_snd_msg', 0x8001, ps[0])[1] == 0xfffffc00
          and m.call('A', 'osal_snd_msg', 0x30001, 0)[1] == 0xfffffc00)
    check('send after drain: head = tail = new header', (m.call('A', 'osal_snd_msg', 0x30001, ps[1]),
          m.r32(q + 0xc) == m.r32(q + 0x10) == ps[1] - 12)[1])
    m.call('A', 'osal_rcv_msg_tmo', 0x30001, out, 0)
    for p in ps:
        m.call('A', 'osal_free_msg', 0x30001, p)

def scenario_blocking_rcv(m):
    q, outA = m.queue(1), FIX + 0x200
    A, B = m.threads['A'], m.threads['B']
    ev = m.call('A', 'osal_rcv_msg_tmo', 0x30001, outA, 0xffffffff)
    rec = m.r32(q + 8)
    check('rcv(-1) on empty queue: thread A calls schedule() with the queue unlocked',
          ev == ('schedule', ev[1]) and m.r32(q) == 0)
    check('waiter record linked at queue +8: +8 __rcv_msg_cb, +0xd bit 2 (one-shot), +0x14 task A, +0x18 &out; task state 1; *out = 0',
          rec and m.r32(rec + 8) == m.fn['__rcv_msg_cb'] and m.r8(rec + 0xd) == 4 and m.r32(rec + 0x14) == A['task']
          and m.r32(rec + 0x18) == outA and m.r32(A['task']) == 1 and m.r32(outA) == 0 and A['sp'] - 0x2000 < rec < A['sp'])
    p = alloc(m, 'B', 0x30001)
    del m.calls[:]
    lk = []
    h = m.mu.hook_add(UC_HOOK_CODE, lambda mu, a, s, u: lk.append((m.r32(q), mu.reg_read(UC_ARM_REG_CPSR))),
                      begin=m.fn['__rcv_msg_cb'], end=m.fn['__rcv_msg_cb'])
    r = m.call('B', 'osal_snd_msg', 0x30001, p)
    m.mu.hook_del(h)
    check('__rcv_msg_cb runs with the queue lock held: lock word bit 31 set, CPSR I bit set',
          len(lk) == 1 and lk[0][0] >> 31 and lk[0][1] & 0x80)
    check('thread B snd_msg: delivery runs in B, __rcv_msg_cb stores the payload and calls wake_up_process(task A)',
          r == ('ret', 0) and ('B', 'wake_up_process', [A['task']]) in [(c[0], c[1], c[2][:1]) for c in m.calls]
          and m.r32(outA) == p)
    check('after delivery: queue empty, waiter record unlinked, refcount still 1 (ownership passed)',
          m.r32(q + 0xc) == 0 and m.r32(q + 8) == 0 and m.hdr(p)[3] == 1)
    check('thread A resumes from schedule and returns 0 with *out = payload', m.resume('A', 0) == ('ret', 0) and m.r32(outA) == p)
    m.call('A', 'osal_free_msg', 0x30001, p)
    # timed receive that expires
    ev = m.call('A', 'osal_rcv_msg_tmo', 0x30001, outA, 25)
    check('rcv(25) calls schedule_timeout((25+9)/10 = 3)', ev == ('schedule_timeout', 3))
    check('expired wait (schedule_timeout returns 0) -> 0xfffffc02, waiter unlinked, *out 0',
          m.resume('A', 0) == ('ret', 0xfffffc02) and m.r32(q + 8) == 0 and m.r32(outA) == 0)
    for t, j in ((1, 1), (1800000, 180000), (0xfffffffe, None)):
        ev = m.call('A', 'osal_rcv_msg_tmo', 0x30001, outA, t)
        if j is None:
            check('rcv(0xfffffffe) is rejected before waiting', ev == ('ret', 0xfffffc00))
        else:
            check('rcv(%d) -> schedule_timeout(%d)' % (t, j), ev == ('schedule_timeout', j)); m.resume('A', 0)
    # message arrives, timer also expired
    m.call('A', 'osal_rcv_msg_tmo', 0x30001, outA, 100)
    p = alloc(m, 'B', 0x30001); m.call('B', 'osal_snd_msg', 0x30001, p)
    check('message delivered during a timed wait wins over expiry: returns 0', m.resume('A', 0) == ('ret', 0) and m.r32(outA) == p)
    m.call('A', 'osal_free_msg', 0x30001, p)
    # signal and spurious wakes
    m.call('A', 'osal_rcv_msg_tmo', 0x30001, outA, 0xffffffff)
    m.w32(A['ti'], 1)
    check('wake with thread_info flags bit 0 set and no message -> 0xfffffc03, waiter unlinked',
          m.resume('A', 0) == ('ret', 0xfffffc03) and m.r32(q + 8) == 0)
    m.w32(A['ti'], 0)
    m.call('A', 'osal_rcv_msg_tmo', 0x30001, outA, 0xffffffff)
    check('wake without signal and without message -> 0xfffffc03', m.resume('A', 0) == ('ret', 0xfffffc03))
    m.call('A', 'osal_rcv_msg_tmo', 0x30001, outA, 50)
    check('timed wait woken early (schedule_timeout returns 2) with no message -> 0xfffffc03', m.resume('A', 2) == ('ret', 0xfffffc03))

def thunk(m, slot, target, r0, r1):
    """ARM tail call at FUNC+slot: r0=lit0, r1=lit1, pc=target (LR untouched)."""
    a = FUNC + slot
    m.mu.mem_write(a, struct.pack('<7I', 0xe59f0008, 0xe59f1008, 0xe59fc008, 0xe12fff1c, r0, r1, target))
    return a

def scenario_callbacks(m):
    A, B = m.threads['A'], m.threads['B']
    ps = [alloc(m, 'A', 5, pri=p) for p in (1, 3)]
    for p in ps:
        m.call('A', 'osal_snd_msg', 5, p)
    q, recp, F, ARG = m.queue(5), FIX + 0x300, FUNC + 0x100, 0xa1a1a1a1
    seen = []
    m.func_hook = lambda mm, addr, a: seen.append((mm.cur['name'], a[0], a[1], mm.r32(q), mm.r8(mm.r32(recp) + 0xc),
                                                    mm.r32(mm.r32(recp) + 0x10)))
    cb0 = m.r32(m.bss + 0x1374)
    r = m.call('A', 'osal_reg_msg_queue_cb', 5, recp, F, ARG)
    rec = m.r32(recp)
    check('reg_msg_queue_cb -> 0; record +8 __default_cb, +0x14 func, +0x18 arg, +0xd 0; uipc_stat+8 +1',
          r == ('ret', 0) and m.r32(rec + 8) == m.fn['__default_cb'] and m.r32(rec + 0x14) == F
          and m.r32(rec + 0x18) == ARG and m.r8(rec + 0xd) == 0 and m.r32(m.bss + 0x1374) == cb0 + 1)
    check('registration delivers the two queued messages in A: func(payload, arg) in priority order, queue unlocked, nest 1, owner pid 0x101',
          seen == [('A', ps[1], ARG, 0, 1, 0x101), ('A', ps[0], ARG, 0, 1, 0x101)])
    check('after delivery: nest 0, queue empty, messages not freed (queue +6 = 2)',
          m.r8(rec + 0xc) == 0 and m.r32(q + 0xc) == 0 and m.r16(q + 6) == 2)
    p3 = alloc(m, 'B', 5); del seen[:]
    m.call('B', 'osal_snd_msg', 5, p3)
    check('later send from B runs func in B (owner pid 0x102)', seen == [('B', p3, ARG, 0, 1, 0x102)])
    check('a persistent callback takes every message: rcv(timeout 0) -> 0xfffffc02', m.call('A', 'osal_rcv_msg_tmo', 5, FIX + 0x100, 0)[1] == 0xfffffc02)
    m.call('A', 'osal_stat_msgq', 5, FIX + 0x100)
    check('stat_msgq: 0 queued, 1 callback, not broadcast, no sync record', list(struct.unpack('<4I', m.mu.mem_read(FIX + 0x100, 16))) == [0, 1, 0, 0])
    check('unreg of an unknown record -> 0xfffffc00', m.call('A', 'osal_unreg_msg_queue_cb', 5, FIX + 0x380) == ('ret', 0xfffffc00))
    check('unreg while idle -> 0, record freed (uipc_stat+8 back), list empty',
          m.call('A', 'osal_unreg_msg_queue_cb', 5, rec) == ('ret', 0) and m.r32(q + 8) == 0 and m.r32(m.bss + 0x1374) == cb0)
    for p in ps + [p3]:
        m.call('A', 'osal_free_msg', 5, p)
    m.func_hook = None
    # unregister from inside the callback (same thread)
    q6 = (m.call('A', 'osal_stat_msgq', 6, FIX + 0x100), m.queue(6))[1]
    m.call('A', 'osal_reg_msg_queue_cb', 6, recp, FUNC + 0x200, 0)
    rec = m.r32(recp)
    thunk(m, 0x200, m.fn['osal_unreg_msg_queue_cb'], 6, rec)
    ret = []
    h = m.mu.hook_add(UC_HOOK_CODE, lambda mu, a, s, u: ret.append(mu.reg_read(UC_ARM_REG_R0)),
                      begin=m.fn['__default_cb'] + 0x30, end=m.fn['__default_cb'] + 0x30)
    p1, p2 = alloc(m, 'A', 6), alloc(m, 'A', 6)
    del m.calls[:]
    m.call('A', 'osal_snd_msg', 6, p1)
    m.mu.hook_del(h)
    check('unreg called from inside its own callback returns 0 without sleeping (owner pid matches)',
          ret == [0] and 'schedule' not in m.names('A'))
    check('the record is freed after the callback returns; the next message stays queued',
          m.r32(q6 + 8) == 0 and m.r32(m.bss + 0x1374) == cb0 and (m.call('A', 'osal_snd_msg', 6, p2), m.r32(q6 + 0xc))[1] == p2 - 12)
    m.call('A', 'osal_rcv_msg_tmo', 6, FIX + 0x100, 0)
    for p in (p1, p2):
        m.call('A', 'osal_free_msg', 6, p)

def scenario_unreg_race(m, signal_first):
    A, B = m.threads['A'], m.threads['B']
    qid = 7 if not signal_first else 8
    m.call('A', 'osal_stat_msgq', qid, FIX + 0x100); q = m.queue(qid)
    recp, F = FIX + 0x300, FUNC + 0x300
    m.call('A', 'osal_reg_msg_queue_cb', qid, recp, F, 0)
    rec = m.r32(recp)
    parked = {}
    def park(mm, addr, a):
        if addr == F and not parked:
            parked['x'] = 1
            mm.cur['ctx'] = mm.mu.context_save(); mm.event = ('in_callback', a[0]); mm.mu.emu_stop()
    m.func_hook = park
    p = alloc(m, 'A', qid)
    ev = m.call('A', 'osal_snd_msg', qid, p)
    check('[%s] thread A parked inside the callback: nest 1, queue unlocked, delivering flag set'
          % ('signal' if signal_first else 'normal'), ev == ('in_callback', p) and m.r8(rec + 0xc) == 1 and m.r32(q) == 0
          and m.r8(q + 4) & 2)
    m.func_hook = None
    del m.calls[:]
    ev = m.call('B', 'osal_unreg_msg_queue_cb', qid, rec)
    node = m.r32(m.bss + 0x1368)
    check('thread B unreg: marks +0xd bit 1, links {next, record, task B} at .bss+0x1368 and calls schedule()',
          ev == ('schedule', ev[1]) and m.r8(rec + 0xd) & 2 and node and m.r32(node + 4) == rec
          and m.r32(node + 8) == B['task'] and m.r32(B['task']) == 1)
    if not signal_first:
        del m.calls[:]
        r = m.resume_at('A', F)
        wakes = [c for c in m.calls if c[1] == 'wake_up_process']
        check('A returns from the callback: nest 0, wake_up_process(task B), waiter unlinked, record freed, snd_msg -> 0',
              r == ('ret', 0) and wakes and wakes[0][2][0] == B['task'] and m.r32(m.bss + 0x1368) == 0
              and m.r32(q + 8) == 0 and m.r32(node + 4) == 0)
        check('B resumes and unreg returns 0', m.resume('B', 0) == ('ret', 0))
    else:
        m.w32(B['ti'], 1)
        check('B woken before the callback finished -> 0xfffffc03, pending-free bit cleared, record still registered',
              m.resume('B', 0) == ('ret', 0xfffffc03) and not m.r8(rec + 0xd) & 2 and m.r32(q + 8) == rec
              and m.r32(m.bss + 0x1368) == 0)
        m.w32(B['ti'], 0)
        check('A completes delivery; record stays; snd_msg -> 0', m.resume_at('A', F) == ('ret', 0) and m.r32(q + 8) == rec
              and m.r8(rec + 0xc) == 0)
        m.call('A', 'osal_unreg_msg_queue_cb', qid, rec)
    m.call('A', 'osal_free_msg', qid, p)

def scenario_sync(m, image_ok):
    recp, F, ARG = FIX + 0x300, FUNC + 0x400, 0xb2b2b2b2
    q9 = (m.call('A', 'osal_stat_msgq', 9, FIX + 0x100), m.queue(9))[1]
    p = alloc(m, 'A', 9)
    check('snd_sync_msg without a sync record -> 0xfffffc04; id bit 15 or NULL -> 0xfffffc00',
          m.call('A', 'osal_snd_sync_msg', 9, p)[1] == 0xfffffc04 and m.call('A', 'osal_snd_sync_msg', 0x8009, p)[1] == 0xfffffc00
          and m.call('A', 'osal_snd_sync_msg', 9, 0)[1] == 0xfffffc00)
    cb0 = m.r32(m.bss + 0x1374)
    r = m.call('A', 'osal_reg_sync_msg_queue_cb', 9, recp, F, ARG)
    rec = m.r32(recp)
    check('reg_sync_msg_queue_cb -> 0: queue +0x18 = record, record +0xd bit 0, +8 __default_cb',
          r == ('ret', 0) and m.r32(q9 + 0x18) == rec and m.r8(rec + 0xd) == 1 and m.r32(rec + 8) == m.fn['__default_cb'])
    check('second sync registration -> 0xfffffc00 and its record is freed',
          m.call('A', 'osal_reg_sync_msg_queue_cb', 9, FIX + 0x380, F, 0) == ('ret', 0xfffffc00) and m.r32(m.bss + 0x1374) == cb0 + 1)
    seen = []
    m.func_hook = lambda mm, addr, a: seen.append((mm.cur['name'], a[0], a[1], mm.r8(a[0] - 7) & 0x80, mm.r32(q9)))
    r = m.call('A', 'osal_snd_sync_msg', 9, p)
    check('snd_sync_msg runs func(payload, arg) in the sender with header +5 bit 7 set and the queue unlocked; returns 0',
          r == ('ret', 0) and seen == [('A', p, ARG, 0x80, 0)])
    check('after snd_sync_msg: bit 7 clear, message neither queued nor freed (refcount 1, queue +6 = 1)',
          not m.hdr(p)[2] & 0x80 and m.r32(q9 + 0xc) == 0 and m.hdr(p)[3] == 1 and m.r16(q9 + 6) == 1)
    m.call('A', 'osal_free_msg', 9, p)
    # snd_sync_direct: zero-copy request/response
    def responder(mm, addr, a):
        seen.append((a[0], mm.r8(a[0] - 8)))
        mm.w32(a[0] + 4, 0x1234); mm.mu.mem_write(a[0] + 8, bytes(range(0x30, 0x38)))
    m.func_hook = responder; del seen[:]
    pkt, fb0 = FIX + 0x400, m.fblock_free()
    m.mu.mem_write(pkt, struct.pack('<4I', 0x20, 0, 0, 0x00dc0000) + bytes(16))
    r = m.call('A', 'osal_snd_sync_direct', 9, pkt)
    check('snd_sync_direct(packet length 0x20): func gets payload = packet+0x10 (no copy), header byte +4 = (0x20+15)>>5 = 1',
          r == ('ret', 0) and seen == [(pkt + 0x10, 1)])
    check('the response written by func is in the caller packet; no pool block was used',
          m.r32(pkt + 0x14) == 0x1234 and bytes(m.mu.mem_read(pkt + 0x18, 8)) == bytes(range(0x30, 0x38)) and m.fblock_free() == fb0)
    check('snd_sync_direct rejects length 0x10 and NULL with 0xfffffc00; queue without record -> 0xfffffc04',
          (m.w32(pkt, 0x10), m.call('A', 'osal_snd_sync_direct', 9, pkt))[1][1] == 0xfffffc00
          and m.call('A', 'osal_snd_sync_direct', 9, 0)[1] == 0xfffffc00
          and (m.w32(pkt, 0x20), m.call('A', 'osal_snd_sync_direct', 10, pkt))[1][1] == 0xfffffc04)
    if image_ok:
        # av-cam helper 0x635dc720 -> stub 0x635dd420 -> service slot +0x1b8 -> osal_snd_sync_direct(0x910042, req)
        m.w32(0x635c60d8 + 0x1b8, m.fn['osal_snd_sync_direct'])
        m.call('A', 'osal_reg_sync_msg_queue_cb', 0x910042, FIX + 0x390, F, 0)
        del seen[:]; outp = FIX + 0x500
        m.mu.mem_write(outp, b'\xee' * 16)
        r = m.call('A', 0x635dc720, outp, thumb=True)
        check('av-cam 0x635dc720 through the stub and the linked module: responder sees a 0x20 request, helper returns '
              'request +0x14 (0x1234) and copies request +0x18..+0x1f to its argument',
              r == ('ret', 0x1234) and len(seen) == 1 and bytes(m.mu.mem_read(outp, 8)) == bytes(range(0x30, 0x38))
              and m.mu.mem_read(outp + 8, 1)[0] == 0xee)
    m.func_hook = None
    check('unreg of the sync record -> 0 and queue +0x18 cleared',
          m.call('A', 'osal_unreg_msg_queue_cb', 9, rec) == ('ret', 0) and m.r32(q9 + 0x18) == 0)

def scenario_broadcast(m):
    F1, F2 = FUNC + 0x500, FUNC + 0x520
    m.call('A', 'osal_reg_msg_queue_cb', 0x4001, FIX + 0x300, F1, 1)
    m.call('A', 'osal_reg_msg_queue_cb', 0x4001, FIX + 0x304, F2, 2)
    q = m.queue(0x4001)
    seen = []
    m.func_hook = lambda mm, addr, a: seen.append((addr, a[0], a[1], mm.hdr(a[0])[3]))
    p = alloc(m, 'A', 0x4001)
    m.call('A', 'osal_snd_msg', 0x4001, p)
    check('broadcast queue: both callbacks get the same payload; refcount 2 then 3 during the calls',
          seen == [(F1, p, 1, 2), (F2, p, 2, 3)])
    check('after delivery the queue reference is dropped: refcount 2, queue +6 = 1, cursor +0x14 = second record',
          m.hdr(p)[3] == 2 and m.r16(q + 6) == 1 and m.r32(q + 0x14) == m.r32(FIX + 0x304))
    m.call('A', 'osal_free_msg', 0x4001, p)
    fb = m.fblock_free()
    m.call('A', 'osal_free_msg', 0x4001, p)
    check('two frees release it: the second returns the block (fblock +0x20) and queue +6 = 0',
          m.fblock_free() == fb + 0x20 and m.r16(q + 6) == 0)
    m.func_hook = None
    m.call('A', 'osal_stat_msgq', 0x4002, FIX + 0x100)
    fb = m.fblock_free(); p = alloc(m, 'A', 0x4002)
    m.call('A', 'osal_snd_msg', 0x4002, p)
    check('broadcast queue without subscribers frees the message during snd_msg',
          m.fblock_free() == fb and m.r16(m.queue(0x4002) + 6) == 0 and m.r32(m.queue(0x4002) + 0xc) == 0)

def scenario_pool_wait(m):
    A, B = m.threads['A'], m.threads['B']
    out = FIX + 0x600
    ps = []
    for _ in range(4):
        m.call('A', 'osal_valloc_msg_wait', 0x12, out, 0x74, 0); ps.append(m.r32(out))
    rt = m.bss + 0x50 + 0x1c * 4                       # rtpool[4] belongs to queue 0x12 (0x200 bytes)
    q = m.queue(0x12)
    check('queue 0x12 rt pool (0x200 bytes) holds four 0x80-byte blocks', m.r32(q + 0x1c) == rt and m.r32(rt + 0x14) == 0)
    del m.calls[:]
    r = m.call('A', 'osal_valloc_msg_wait', 0x12, out, 0x74, 0)
    check('exhausted, wait 0 -> 0xfffffc01, queue +5 bit 1 set, uipc_oom path taken (owner 0)',
          r == ('ret', 0xfffffc01) and m.r8(q + 5) & 2 and '_raw_spin_lock_irqsave' in m.names())
    del m.calls[:]
    r = m.call('A', 'osal_valloc_msg_wait', 0x003e0012, out, 0x74, 0)
    check('owner 0x3e on an rt-pool queue skips uipc_oom', r == ('ret', 0xfffffc01) and '_raw_spin_lock_irqsave' not in m.names())
    ev = m.call('A', 'osal_valloc_msg_wait', 0x12, out, 0x74, 1)
    w = m.r32(rt + 0x10)
    check('wait 1: A sleeps in vpool_alloc with a {next, granted, task A} waiter on pool +0x10',
          ev[0] == 'schedule' and w and m.r32(w + 4) == 0 and m.r32(w + 8) == A['task'])
    del m.calls[:]
    m.call('B', 'osal_free_msg', 0x12, ps[0])
    check('B frees one message: vpool_free grants the waiter and calls wake_up_process(task A)',
          m.r32(w + 4) == 1 and [c[2][0] for c in m.calls if c[1] == 'wake_up_process'] == [A['task']])
    check('A resumes: valloc returns 0 with the freed block, queue +5 bit 0 (waited) set',
          m.resume('A', 0) == ('ret', 0) and m.r32(out) == ps[0] and m.r8(q + 5) & 1)
    ev = m.call('A', 'osal_valloc_msg_wait', 0x12, out, 0x74, 1)
    m.w32(A['ti'], 1)
    check('signal wake without a grant: valloc returns 0xfffffc03', ev[0] == 'schedule' and m.resume('A', 0) == ('ret', 0xfffffc03))
    m.w32(A['ti'], 0)
    for p in ps:
        m.call('A', 'osal_free_msg', 0x12, p)
    check('all blocks returned: rt pool free bytes 0x200', m.r32(rt + 0x14) == 0x200)

def scenario_fblock_wait(m):
    A, C = m.threads['A'], m.threads['C']
    fb = m.bss + 0x1d88
    held = []
    while m.r32(fb + 4):                                # thread C drains the fixed-block pool
        held.append(m.call('C', 'alloc_fblock', 0, 0)[1])
    check('fixed-block pool drained by %d alloc_fblock(0, 0) calls; free bytes 0' % len(held), m.fblock_free() == 0)
    check('alloc_fblock(wait 0) on an empty pool returns NULL', m.call('C', 'alloc_fblock', 0, 0) == ('ret', 0))
    out = FIX + 0x800
    ev = m.call('A', 'osal_valloc_msg_wait', 0x30001, out, 0x10, 1)
    w = m.r32(fb + 8)
    check('valloc(size 0x10, wait 1): A sleeps in alloc_fblock with a {next, block, task A} waiter on pool +8',
          ev[0] == 'schedule' and w and m.r32(w + 4) == 0 and m.r32(w + 8) == A['task'])
    del m.calls[:]
    m.call('C', 'free_fblock', held[-1])
    check('free_fblock hands the block to the waiter (waiter +4) and wakes task A; free bytes stay 0',
          m.r32(w + 4) == held[-1] and m.fblock_free() == 0
          and [c[2][0] for c in m.calls if c[1] == 'wake_up_process'] == [A['task']])
    check('A resumes: valloc returns 0, payload = handed block + 0xc, queue +5 bit 0 set',
          m.resume('A', 0) == ('ret', 0) and m.r32(out) == held[-1] + 12 and m.r8(m.queue(1) + 5) & 1)
    ev = m.call('A', 'osal_valloc_msg_wait', 0x30001, out + 4, 0x10, 1)
    m.w32(A['ti'], 1)
    check('signal wake without a block: valloc returns 0xfffffc03, waiter unlinked',
          ev[0] == 'schedule' and m.resume('A', 0) == ('ret', 0xfffffc03) and m.r32(fb + 8) == 0)
    m.w32(A['ti'], 0)
    m.call('A', 'osal_free_msg', 0x30001, m.r32(out))
    for b in held[:-1]:
        m.call('C', 'free_fblock', b)
    check('every block returned: free bytes back to %#x' % (len(held) * 32), m.fblock_free() == len(held) * 32)

def scenario_dynamic(m):
    idp = FIX + 0x700
    check('osal_dynamic_id rejects flags without bit 1 and NULL id with 0xfffffc00',
          m.call('A', 'osal_dynamic_id', 0, 0x12, idp)[1] == 0xfffffc00 and m.call('A', 'osal_dynamic_id', 2, 0x12, 0)[1] == 0xfffffc00)
    got = []
    for fl in (2, 2, 6):
        r = m.call('A', 'osal_dynamic_id', fl, 0x12, idp); got.append((r[1], m.r32(idp)))
    check('allocation: flags 2 -> 0x00126000, 0x00126001; flags 6 -> 0x00127000', got == [(0, 0x126000), (0, 0x126001), (0, 0x127000)])
    q0, q7 = m.queue(0x6000), m.queue(0x7000)
    check('dynamic queue +0x1c holds the full id; 0x7000 is broadcast; both have flag bit 3',
          m.r32(q0 + 0x1c) == 0x126000 and m.r8(q7 + 4) & 9 == 9 and m.r8(q0 + 4) & 8)
    fb = m.fblock_free(); out = FIX + 0x100
    m.call('A', 'osal_valloc_msg_wait', 0x126000, out, 0x10, 0)
    check('flag bit 3: a nonzero +0x1c is not used as a pool (small payload from fblock)', m.fblock_free() == fb - 0x20)
    m.call('A', 'osal_free_msg', 0x126000, m.r32(out))
    check('release (flags 0x42) takes the id by value in r2: -> 0, +0x1c cleared, the id is handed out again',
          m.call('A', 'osal_dynamic_id', 0x42, 0x12, 0x126000)[1] == 0 and m.r32(q0 + 0x1c) == 0
          and (m.call('A', 'osal_dynamic_id', 2, 0x13, idp), m.r32(idp))[1] == 0x136000)
    check('release of an id outside the pool (0x5fff) -> 0xfffffc00', m.call('A', 'osal_dynamic_id', 0x42, 0x12, 0x5fff)[1] == 0xfffffc00)

def main():
    ko, image = load(sys.argv[1], 'osal'), load(sys.argv[2], 'image')
    m = Machine(ko, image)
    scenario_init(m); scenario_lookup(m); scenario_alloc(m); scenario_order(m)
    scenario_blocking_rcv(m); scenario_callbacks(m)
    scenario_unreg_race(m, False); scenario_unreg_race(m, True)
    scenario_sync(m, True); scenario_broadcast(m); scenario_pool_wait(m); scenario_fblock_wait(m); scenario_dynamic(m)
    blob = json.dumps(RECEIPT, sort_keys=True).encode()
    print('E1909 replay: %d checks, %d failures, receipt sha256 %s' % (len(RECEIPT), len(FAILS), hashlib.sha256(blob).hexdigest()))
    sys.exit(1 if FAILS else 0)

if __name__ == '__main__':
    main()
```
