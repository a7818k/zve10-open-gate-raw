# E2735: GENLOCK debug-console handlers and their [GENLOCK][DBG] reports replayed to the OSAL boundary

- **ID:** E2735
- **Date:** 2026-11-29
- **Claim:** Bounded original Thumb/ARM replays run the ten GENLOCK console handlers that send a message or call the sync methods, plus the first part of the eleventh (`gclkf`), as original code. The eight message handlers build a request {code, word 1, word 2} plus 0xf4 copied stack bytes and reach the Linux-side OSAL allocation wrapper `0x635dd4ac` with (0x02330662, &msg, 0x100, 1). `gsstart` and `gsend` run to their return with no external call. Every code path after the OSAL calls runs only behind constructed OSAL returns, and `gclkf` is replayed only up to the callee `0x63d87346`, so the shard 2B tag `GENLOCK` and the shard 1A tag `DBG` (whose 19 strings are all `[GENLOCK][DBG]` reports of these handlers) move from LOCATED to DECOMPILED. 76 cases pass.
- **Status:** verified offline (static disassembly and Unicorn replay; no camera, no QEMU)
- **Input:** extracted ILCE-6400 2.00 `av-cam.bin`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, flat ORIL image at base `0x635c6000`. The Phase 0 SQLite map (`string_ref`, `call_edge`) served as a lead.
- **Tools:** capstone Thumb/ARM disassembly; Unicorn 2.1.4 under Python 3.14.5.

## Provenance

`GENLOCK` was located by [E1825](1825-avcam-genlock-console-and-senser-packet.md) (section 3, the console table `0x6450e464..0x6450e550` and the sender `0x636349bc`). `DBG` was located by [E1830](1830-avcam-1a-f0000000-not-mmio-and-sys-console.md) (section 3.6: "every string is `[GENLOCK][DBG]...`"), which cites E1825. Both files were opened on current main and are about these tags. Each function below was re-decoded with capstone from its first instruction: the handlers `0x63634860`, `0x63634928`, `0x63634968`, `0x63634a24`, `0x63634a90`, `0x63634b00`, `0x63634b70`, `0x63634bb8`, `0x63634c24`, `0x63634ca0`, `0x63634d0c`; the sender `0x636349bc`; `0x63634984`, `0x63634d6c`, `0x63634d84`, `0x63635068`, `0x63635098`, `0x63635c10`, `0x63635c28`, `0x63635c48`, `0x63c155ba`, `0x63c1557c`, the stub `0x63c154f4`, the parser `0x63ab662c` and `0x63abb06c`, the OSAL wrappers `0x635dd4ac`, `0x635dd3e8`, `0x635dd4c8`, and `0x63ab8098` (ARM, reached by BLX). Every PC-relative address below is recomputed from the literal-pool word in the image. Reproduce any listing with `python -m tools.research.bl_disasm dis <addr> 64 --file av-cam.bin --base 0x635c6000` (the count is in bytes).

The replay maps a private copy of the whole image, a private stack filled with an address-dependent byte pattern, a private argv buffer, a private message buffer and a return sentinel. Execution may only fetch from the listed code windows; any other fetch must be a listed stop or the test fails. Writes must land in the stack, the message buffer, or the two eight-byte singleton slots `0x64195754` and `0x641958f0`. Every 4-byte or wider data access in every case must be word-aligned (ARMv7 faults on an unaligned LDM/STM/LDRD base and Unicorn does not). Each case has a 20000-instruction ceiling and stops exactly once, at the return sentinel or at a listed external entry. The callee-saved registers r4..r11 hold distinct values at entry, and every case that reaches the sentinel checks that they and SP are restored.

The logger `0x63c154f4` is executed as original code, as in [E0776](0776-avcam-display-sample-and-raw-geometry.md): its bytes are `0f b4 00 20 04 b0 70 47` (PUSH {r0-r3}; MOVS r0,#0; ADD sp,#0x10; BX lr), so code after a call to it needs no synthesized return. The decimal parser `0x63ab662c` (r1 = 0, r2 = 10, B.W `0x63abb06c`) and its division helpers `0x635d9da0..0x635da050` also run as original code; the parser reads its character-class table through the image word `0x6455e590` (= `0x63e39710`). No input in this replay overflows, so the parser's `0x63ab6814` calls are not reached.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| GENLOCK | Console table `0x6450e464..0x6450e550` (11 handlers). The tag's 30 Phase 0 strings are the 19 `[GENLOCK][DBG]` strings (tag DBG) and 11 `[GENLOCK]SetInitialize`..`[GENLOCK]CLK_FORMAT` strings `0x63ea39f4..0x63ea3b81`, each held only by the help-text word of one console-table row (`0x6450e468`..`0x6450e540`). Eight message handlers and the sender `0x636349bc` up to the OSAL allocation call; `gsstart`/`gsend` with both singleton getters and the method leaf `0x63c1557c` through return; `gclkf` up to `0x63d87346`. The sender tail after the OSAL calls and each handler's error tail run only behind constructed OSAL returns | 76 | DECOMPILED |
| DBG | The 19 `[GENLOCK][DBG]` strings `0x63ea3748..0x63ea39c3`, loaded at 29 PIC sites, all inside the GENLOCK handlers and the sender; the same 76 cases print 16 of them as original code; "Err : %x" and the two sender error reports print only behind constructed OSAL returns | 76 | DECOMPILED |

Out of scope: the `gclkf` path beyond `0x63d87346` (called from `0x63a92c68` inside `0x63a92bfc`) is message-library code whose later stages, per the Phase 0 `call_edge` rows of `0x63a93934`, call the same OSAL wrappers; it is described statically below and not replayed.

## GENLOCK

### Message handlers

All eight have the same shape; `gsts` (`0x63634a24`) is the template. PUSH {r4,r5,lr} at `0x63634a24`, SUB sp,#0x1fc at `0x63634a2a`. LDR r0 (pool `0x63634a84`) and ADD r0,pc at `0x63634a2e` give `0x63ea384d` "[GENLOCK][DBG]genlock_debug_set_status", printed by BL `0x63c154f4` at `0x63634a30`. MOVS r3,#9 at `0x63634a34` and STR at `0x63634a38` write request word 0 at sp+0xf8. CMP r4,#1 at `0x63634a36` and BLE at `0x63634a3a`: with argc > 1, LDR r0,[r5,#4] at `0x63634a3c` and BL `0x63ab662c` at `0x63634a3e` parse argv[1]; otherwise MOVS r5,#0 at `0x63634a46`. The value is printed with `0x63ea3874` "SEL:%x" (ADD at `0x63634a4e`, BL at `0x63634a50`) and stored as word 1 (STR at `0x63634a58`). BLX `0x63ab8098` at `0x63634a5c` copies 0xf4 bytes from sp+0x104 to sp (the sender's stacked arguments). LDM.W r4,{r1-r3} at `0x63634a60` loads the three request words, LDR r0 at `0x63634a64` loads 0x02330662, and BL `0x636349bc` at `0x63634a66` sends. On a nonzero result (CBZ at `0x63634a6c`) it prints "Err : %x" (`0x63ea3773`, ADD at `0x63634a70`, BL at `0x63634a72`) and returns -1 (MOV.W at `0x63634a76`); a zero result is returned unchanged (POP at `0x63634a7e`).

| Handler | Entry | Code (STR site) | Parse condition | Word 1 | Word 2 | Send BL |
| --- | --- | --- | --- | --- | --- | --- |
| `gsts` | `0x63634a24` | 9 (`0x63634a38`) | argc > 1 | argv[1] | stack residue | `0x63634a66` |
| `gcb` | `0x63634a90` | 5 (`0x63634aa2`) | argc > 1 | argv[1] (`0x63634ac8`) | 0x02330662 (`0x63634aa8`) | `0x63634ad6` |
| `gclk` | `0x63634b00` | 0 (`0x63634b16`) | argc > 1 | 0x02330662 (`0x63634b1a`) | argv[1] (`0x63634b36`) | `0x63634b44` |
| `gfinal` | `0x63634b70` | 8 (`0x63634b86`) | none | stack residue | stack residue | `0x63634b92` |
| `ghp` | `0x63634bb8` | 4 (`0x63634bcc`) | argc > 1 | argv[1] (`0x63634bec`) | stack residue | `0x63634bfa` |
| `gvset` | `0x63634c24` | 3 (`0x63634c38`) | argc > 2 (CMP r4,#2 at `0x63634c36`) | argv[1] (`0x63634c64`) | argv[2] (`0x63634c66`) | `0x63634c74` |
| `gena` | `0x63634ca0` | 2 (`0x63634cb4`) | argc > 1 | argv[1] (`0x63634cd4`) | stack residue | `0x63634ce2` |
| `ginit` | `0x63634d0c` | 1 (`0x63634d22`) | none | stack residue | stack residue | `0x63634d2e` |

When the parse condition is false the parsed words are 0. `gclk` also stores 0 at sp+0x104 (`0x63634b18`), the first of the 0xf4 copied bytes. `gfinal` and `ginit` load their pool word before the PUSH (`0x63634b70`, `0x63634d0c`). Print sites: `gcb` prints `0x63ea3889` "genlock_debug_clkctrl_start" (`0x63634a9a`) and "CBTYPE:%x" (`0x63634abe`); `gclk` prints `0x63ea3889` (`0x63634b0c`) and "FEQ:%x" (`0x63634b2c`); `ghp` prints "set_h_phase" (`0x63634bc2`) and "H PHASE:%x" (`0x63634be2`); `gvset` prints "set_video_format" (`0x63634c2e`) and "FEQ:%x RESO:%x" with both values (`0x63634c5a`); `gena` prints "set_genlock_enable" (`0x63634caa`) and "SEL:%x" (`0x63634cca`); `gfinal` and `ginit` print only their name (`0x63634b78`, `0x63634d14`). Corrections to the E1825 table: `gcb` word 2 and `gclk` word 1 are the constant 0x02330662, the cells E1825 left blank hold uninitialized stack bytes (the replay shows the stack pattern there), `gvset` parses nothing unless argc > 2, and the sender passes r0 = 0x02330662 to `0x635dd4ac` (E1825 listed three arguments).

### Sender `0x636349bc`

SUB sp,#0x10 at `0x636349bc` and PUSH {r0,r1,r2,r4,r5,lr} at `0x636349be`; STM.W r4,{r1-r3} at `0x636349c4` (r4 = sp+0x1c) stores the three request words directly below the caller's 0xf4 copied bytes, so the 0x100-byte request is contiguous. BL `0x635dd4ac` at `0x636349d0` receives (r0 = 0x02330662, r1 = sp+4, r2 = 0x100, r3 = 1). The original wrappers `0x635dd4ac`, `0x635dd3e8` and `0x635dd4c8` load the image base from GOT word `0x645a8af8`, then descriptor `0x635c60b4`, and branch through its slots +0x1f0, +0x1d4 and +0x1f4, which are zero in the image; [E1902](1902-avcam-liro-forward-and-osal-boundaries.md) records that `liro.ko` fills them with `osal_valloc_msg_wait`, `osal_snd_msg` and `osal_free_msg`. They are stops here. Statically after the allocation: a nonzero result (CBZ at `0x636349d6`) prints `0x63ea37fe` "osal_valloc_msg Error : %d" (ADD at `0x636349da`, B to the BL at `0x63634a0a`) and returns 3 (`0x63634a0e`). Otherwise BLX `0x63ab8098` at `0x636349e6` copies 0x100 bytes from sp+0x1c to the message, BL `0x63634984` at `0x636349ec` stores 0x02330662 at msg-4 (STR at `0x63634986`), and BL `0x635dd3e8` at `0x636349f4` passes (0x02330662, msg). A zero result returns 0 through POP.W at `0x63634a12`; a nonzero result calls `0x635dd4c8` (0x02330662, msg) at `0x63634a00`, prints `0x63ea3827` "osal_snd_msg Error : %d" with the send result (ADD at `0x63634a08`, BL at `0x63634a0a`) and returns 3.

### `gsstart` and `gsend`

`gsstart` `0x63634968`: LDR before PUSH {r3,lr} at `0x6363496a`, prints "set_sync_start" (`0x63ea37cb`, BL at `0x6363496e`), BL `0x63634d84` at `0x63634972`, BL `0x63635068` at `0x63634976`, MOVS r0,#0 at `0x6363497a`, POP at `0x6363497c`. `gsend` `0x63634928`: prints "set_sync_end" (`0x63ea378a`, BL at `0x63634932`), parses argv[1] when argc > 1 (CMP at `0x63634936`, BL at `0x6363493c`, else MOVS r4,#0 at `0x63634944`), prints "RESULT:%x" (`0x63ea37b3`, BL at `0x6363494c`), BL `0x63634d84` at `0x63634950`, MOV r1,r4 and BL `0x63635098` at `0x63634956`, MOVS r0,#0 at `0x6363495a`.

`0x63634d84` tests bit 0 of the word at `0x64195754` (ADD at `0x63634d8a`, TST.W at `0x63634d90`). When clear it calls `0x63634d6c` at `0x63634d9c` on `0x64195758`, which stores 0x644e6090 (GOT word 0x644e6088 plus 8, STR at `0x63634d76`), writes 1 to `0x64195754` (`0x63634da2`) and calls `0x63ab27c4` at `0x63634dae` with (0x64195758, 0x63634d55, 0x6455e7a0). Both paths return 0x64195758 (`0x63634db2..0x63634db6`). `0x63635c48` (reached by B.W from `0x63c155ba`) has the same shape for guard `0x641958f0` and object `0x641958f4`: constructor `0x63635c28` (BL `0x63635c10` at `0x63635c2c`, STR of 0x644e6108 at `0x63635c3c`), `0x63ab27c4` at `0x63635c72`, return of 0x641958f4 at `0x63635c76..0x63635c7a`. `0x63ab27c4` is a B.W to `0x63ab6450`, which calls `0x63abb644` and `0x635dd340`; it is a stop here.

`0x63635068` stores {0x1200, 1} at sp (STM.W at `0x63635070`); `0x63635098` stores {0x1201, 1 if r1 is 0 else 2} (MOVW at `0x6363509a`, CBNZ at `0x636350a0`, STR at `0x636350a8`). Each calls `0x63c155ba` (`0x63635074`, `0x636350aa`), loads word +0x1c of the returned object's table (`0x6363507c`, `0x636350b2`) and calls it with (object, sp) by BLX (`0x6363507e`, `0x636350b4`). In the image that word, at 0x644e6108+0x1c, is 0x63c1557d. The leaf `0x63c1557c` returns 1 for a null r1 (CBZ at `0x63c1557c`, `0x63c1558c`) and otherwise 0 only when the first request word equals 0x1003 (MOVW at `0x63c15580`, SUBS at `0x63c15584`, IT NE/MOVNE at `0x63c15586`). A nonzero result prints `0x63ea3d5d` "[GENLOCK D]SetSyncStart Err:%x" (`0x63635088`) or `0x63ea3d7c` "[GENLOCK D]SetSyncEnd Err:%x" (`0x636350be`) and returns 3 (`0x6363508c`, `0x636350c2`); `gsstart` and `gsend` discard that value and return 0.

### `gclkf` (static beyond the replayed prefix)

`0x63634860`: PUSH {r4,r5,lr}, SUB sp,#0x124. BL `0x63a92a6c` at `0x6363486a` on sp (stores 0x63dd1990 at +0 and clears +4, +8 (u16), +0xc and +0x10 (byte)), BL `0x63a93674` at `0x63634870` on sp+0x11c (stores 0x63dd19c0), then prints `0x63ea3748` "genlock_debug_set_clk_format" (BL at `0x63634878`). It builds {u32 0x10011001 (pool `0x63634914`, STR at `0x6363487e`), u16 12 (`0x63634882`), u16 1 (`0x6363488a`)} at sp+0x110. With argc > 1 (BLE at `0x6363488e`) it parses argv[1] (BL at `0x63634892`) and stores mode 0 for 0 (`0x63634898`), 6 for 1 (`0x636348a0`) and 3 otherwise (`0x636348a4`/`0x636348a6`) at sp+0x118; with argc 1 that word stays uninitialized. BL `0x63a92bfc` at `0x636348b0` with (sp, sp+0x110, 12) is where the replay continues into the library until its BL `0x63d87346` at `0x63a92c68`. Statically, the handler then requires zero results from `0x63a92bfc`, `0x63a92bb8` (`0x636348bc`), `0x63d872ee` (sp, 0x00c000f0) (`0x636348c8`) and `0x63a93934` (sp+0x11c, 0x02330662, sp) (`0x636348d6`); the first nonzero result is printed with "Err : %x" (`0x636348de..0x636348e4`) and gives -1 (`0x636348e8`), otherwise the last result (0) is returned. Both paths call `0x63a93664` (`0x636348f2`) and `0x63a92a5c` (`0x636348f8`) before POP at `0x63634900`. The block `0x63634902..0x63634910` (ending in BL `0x63d8939c`) is not replayed and what reaches it is not established.

### Cases

- 40 original cases: the eight message handlers with argv sets {}, {"7"}, {"7","-3"}, {"4096"," 12"}, {"0","1"}. Each stops at `0x635dd4ac` with (0x02330662, sender sp+4, 0x100, 1). The 0x100 request bytes on the stack equal {code, word 1, word 2} as in the table followed by the 0xf4 bytes the handler's memcpy read; residue words equal the stack pattern at sp+0xfc/sp+0x100. The printed formats and values match the table (for example `gvset` {"7","-3"} prints FEQ 7, RESO 0xfffffffd).
- 24 labelled supporting cases with constructed OSAL returns (the hook records r0..r3, sets r1..r3 and r12 to 0xa5a5a5a5, sets r0 and returns to LR): for each message handler, allocation result 2 (sender prints "osal_valloc_msg Error" with 2, handler prints "Err" with 3 and returns -1); allocation 0 with a constructed message pointer and send result 0 (memcpy and `0x63634984` run as original code, the message holds the code word and 0x02330662 is at msg-4, the handler returns 0); and send result 7 with release result 0 (prints "osal_snd_msg Error" with 7, then "Err" with 3, returns -1). These returns are constructed; they are not firmware behavior.
- 2 first-call cases for `gsstart`: with the image's zero guards, the run stops at `0x63ab27c4` with r0 = 0x64195758 after the guard is set and vptr 0x644e6090 written; with that state preloaded, it stops at `0x63ab27c4` with r0 = 0x641958f4 after vptr 0x644e6108 is written.
- 5 full cases with both guard words set to 1 and both vptrs preloaded as the constructors above wrote them: `gsstart` and `gsend` with argv {}, {"0"}, {"9"}, {"-1"} run through `0x63c1557c` and return 0 to the sentinel with no external call; the requests are {0x1200,1}, {0x1201,1}, {0x1201,1}, {0x1201,2}, {0x1201,2}, and each prints its Err string with 1.
- 5 `gclkf` cases with argv {}, {"0"}, {"1"}, {"2"}, {"-5"} stop at `0x63d87346` (LR `0x63a92c6d`) with r1 = handler sp+0x110, r2 = 12 and the block 01 10 01 10 0c 00 01 00 followed by mode residue, 0, 6, 3, 3.

Grade. GENLOCK is DECOMPILED. All handler code up to the OSAL boundary runs as original code, and so does `gsstart`/`gsend` through return. The first-call continuations `0x63634db2` and `0x63635c76` are shared with the guard-set path and are replayed there, the shared-continuation rule E0776 applies. But the sender tail after `0x635dd4ac` and `0x635dd3e8`, and the handlers' "Err"/-1 tails, are unique code that runs here only behind constructed OSAL returns, which the repository does not count (E0776: "No logger return or external callback is synthesized"; [E1969](1969-avcam-glee-reg-pnlevf-sio-tag-replay.md) grades SIO DECOMPILED for post-call paths replayed only with constructed results). `gclkf` is replayed only to `0x63d87346`. A replay of the Linux-side OSAL services across the LIRO boundary, and of the message-library path of `gclkf`, would be needed to raise the tag.

## DBG

Domain note: every `DBG` string is a report of the GENLOCK console (shard 2B tag `GENLOCK`); the tag stays in shard 1A.

The 19 strings, their PIC load sites (ADD r0,pc address) and the function at each site:

| String | Text after `[GENLOCK][DBG]` | Sites (handler) |
| --- | --- | --- |
| `0x63ea3748` | genlock_debug_set_clk_format | `0x63634876` (gclkf) |
| `0x63ea3773` | Err : %x | `0x636348e2` (gclkf), `0x63634a70` (gsts), `0x63634ae0` (gcb), `0x63634b4e` (gclk), `0x63634b9c` (gfinal), `0x63634c04` (ghp), `0x63634c7e` (gvset), `0x63634cec` (gena), `0x63634d38` (ginit) |
| `0x63ea378a` | genlock_debug_set_sync_end | `0x63634930` (gsend) |
| `0x63ea37b3` | RESULT:%x | `0x6363494a` (gsend) |
| `0x63ea37cb` | genlock_debug_set_sync_start | `0x6363496c` (gsstart) |
| `0x63ea37fe` | osal_valloc_msg Error : %d | `0x636349da` (sender) |
| `0x63ea3827` | osal_snd_msg Error : %d | `0x63634a08` (sender) |
| `0x63ea384d` | genlock_debug_set_status | `0x63634a2e` (gsts) |
| `0x63ea3874` | SEL:%x | `0x63634a4e` (gsts), `0x63634cca` (gena) |
| `0x63ea3889` | genlock_debug_clkctrl_start | `0x63634a9a` (gcb), `0x63634b0c` (gclk) |
| `0x63ea38b3` | CBTYPE:%x | `0x63634abe` (gcb) |
| `0x63ea38cb` | FEQ:%x | `0x63634b2c` (gclk) |
| `0x63ea38e0` | genlock_debug_set_finalize | `0x63634b78` (gfinal) |
| `0x63ea3909` | genlock_debug_set_h_phase | `0x63634bc2` (ghp) |
| `0x63ea3931` | H PHASE:%x | `0x63634be2` (ghp) |
| `0x63ea394a` | genlock_debug_set_video_format | `0x63634c2e` (gvset) |
| `0x63ea3977` | FEQ:%x RESO:%x | `0x63634c5a` (gvset) |
| `0x63ea3994` | genlock_debug_set_genlock_enable | `0x63634caa` (gena) |
| `0x63ea39c3` | genlock_debug_set_initialize | `0x63634d14` (ginit) |

Search. A whole-image scan of every `add rX, pc` halfword in `0x635c6000..0x63dd6000` paired with the nearest preceding `ldr rX,[pc,#k]` (16-bit or LDR.W, 40-halfword window) found exactly these 29 sites for the 19 strings (the table above lists 1+9+1+1+1+1+1+1+2+2+1+1+1+1+1+1+1+1+1 = 29) among 31 hits for targets in `0x63ea3740..0x63ea3b90`. The two other hits are not `[GENLOCK][DBG]` strings: `0x636349a0` (LDR r0 at `0x6363499c`) resolves to `0x63ea37f6` "genlock", the console name passed with the table to `0x63633a90` (BL at `0x636349a4`), and `0x636de6c8` resolves to `0x63ea3b52` "send", the tail of the short name "gsend". A scan of every aligned data word in the whole image found no word holding an address in `0x63ea3740..0x63ea39ed` (the lowest address held is `0x63ea39ee`, the word at `0x6450e464`). A scan of every MOVT with immediate 0x63ea paired with a MOVW on the same register in the preceding 32 halfwords found none in `0x63ea3740..0x63ea3b90` (the scanner finds the known pair at `0x63abb09e`/`0x63abb0a4` for `0x6455e590`). No other reference to the 19 strings was found by these three methods.

Grade. DBG is DECOMPILED. All 29 sites lie in the GENLOCK code above. 16 strings are printed as original code in the replay (all except `0x63ea3773` "Err : %x" and the sender's error reports `0x63ea37fe` and `0x63ea3827`). The "Err : %x" sites after a send, the two sender error sites and the `gclkf` "Err" site are reached only behind constructed OSAL returns or lie past the `gclkf` replay boundary, so the grade and the condition for raising it are the same as for GENLOCK.

## Standalone verification

From the checkout root, run the snippet with a Python that has Unicorn 2.1.4 and pass the path of the locally extracted `av-cam.bin`. It checks the image length and SHA-256 first, then runs all 76 cases and prints 78 lines: the stub bytes, one line per case, and a final line.

```sh
python -I - /path/to/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from sys import argv
import unicorn as u
from unicorn.arm_const import *

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, STACK, SENT, ARGS, MSG = 0x635c6000, 0x10000000, 0x0ff00000, 0x20000000, 0x20010000
ID = 0x02330662
CODE = [(0x63634860, 0x63634dd0), (0x63635068, 0x636350cc), (0x63635c10, 0x63635c7c),
        (0x63c154f4, 0x63c154fc), (0x63c155ba, 0x63c155be), (0x63ab662c, 0x63ab663c),
        (0x63abb06c, 0x63abb2d4), (0x635d9da0, 0x635da050), (0x63ab8098, 0x63ab8300),
        (0x63c1557c, 0x63c15590), (0x63a92a6c, 0x63a92a84), (0x63a93674, 0x63a93680),
        (0x63a92bfc, 0x63a92c6c)]
ALLOC, SEND, RELEASE, ATEXIT, MSGLIB = 0x635dd4ac, 0x635dd3e8, 0x635dd4c8, 0x63ab27c4, 0x63d87346
STUB = 0x63c154f4
GUARD1, OBJ1, GUARD2, OBJ2 = 0x64195754, 0x64195758, 0x641958f0, 0x641958f4
REGS = [UC_ARM_REG_R0 + i for i in range(13)]

def word(a):
    return unpack_from("<I", data, a - BASE)[0]

def fill(a):
    return (a * 0x9e3779b1 >> 13) & 0xff

def run(entry, args, stops, fakes=None, state=()):
    fakes = fakes or {}
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(data) + 0xfff) & ~0xfff)
    vm.mem_write(BASE, data)
    vm.mem_map(STACK, 0x20000)
    vm.mem_write(STACK, bytes(fill(STACK + i) for i in range(0x20000)))
    vm.mem_map(ARGS, 0x1000)
    vm.mem_map(MSG, 0x1000)
    vm.mem_write(MSG, b"\xcc" * 0x1000)
    for addr, blob in state:
        vm.mem_write(addr, blob)
    strs = [b"g\0"] + [s.encode() + b"\0" for s in args]
    ptr, table = ARGS + 0x100, b""
    for s in strs:
        vm.mem_write(ptr, s)
        table += pack("<I", ptr)
        ptr += 16
    vm.mem_write(ARGS, table)
    sp0 = STACK + 0x18000
    vm.reg_write(UC_ARM_REG_R0, len(strs))
    vm.reg_write(UC_ARM_REG_R1, ARGS)
    for i in range(4, 12):
        vm.reg_write(REGS[i], 0x0b0b0000 + i)
    vm.reg_write(UC_ARM_REG_SP, sp0)
    vm.reg_write(UC_ARM_REG_LR, SENT | 1)
    res = {"logs": [], "stop": None, "copies": [], "calls": []}
    writable = [(STACK, STACK + 0x20000), (MSG, MSG + 0x1000), (GUARD1, OBJ1 + 4), (GUARD2, OBJ2 + 4)]

    def code(vm_, pc, n, _):
        r = [vm.reg_read(x) for x in REGS[:4]]
        if any(a <= pc < pc + n <= b for a, b in CODE):
            if pc == STUB:
                res["logs"].append((r[0], r[1], r[2]))
            if pc == 0x63ab8098:
                res["copies"].append((r[0], r[1], r[2], bytes(vm.mem_read(r[1], r[2]))))
            return
        assert pc in stops, hex(pc)
        res["calls"].append((pc, tuple(r)))
        if pc in fakes:
            fakes[pc](vm, r)
            vm.reg_write(UC_ARM_REG_PC, vm.reg_read(UC_ARM_REG_LR))
            return
        res["stop"] = (pc, tuple(r), vm.reg_read(UC_ARM_REG_SP))
        vm.emu_stop()

    def mem(vm_, access, addr, n, value, _):
        if n >= 4:
            assert addr % 4 == 0, ("unaligned", hex(addr), n)
        if access == u.UC_MEM_WRITE:
            assert any(a <= addr and addr + n <= b for a, b in writable), ("write", hex(addr), n)

    def fault(vm_, kind, addr, n, value, _):
        assert kind == u.UC_MEM_FETCH_UNMAPPED and addr == SENT, (kind, hex(addr))
        res["stop"] = (SENT, tuple(vm.reg_read(x) for x in REGS[:4]), vm.reg_read(UC_ARM_REG_SP))
        return False

    vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, mem)
    vm.hook_add(u.UC_HOOK_MEM_FETCH_UNMAPPED, fault)
    try:
        vm.emu_start(entry | 1, 0, count=20000)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    assert res["stop"] is not None, "no stop"
    res["vm"], res["sp0"] = vm, sp0
    if res["stop"][0] == SENT:
        assert res["stop"][2] == sp0
        assert all(vm.reg_read(REGS[i]) == 0x0b0b0000 + i for i in range(4, 12))
    return res

STR = {0x63ea3748: "set_clk_format", 0x63ea3773: "Err", 0x63ea378a: "set_sync_end",
       0x63ea37b3: "RESULT", 0x63ea37cb: "set_sync_start", 0x63ea37fe: "valloc_err",
       0x63ea3827: "snd_err", 0x63ea384d: "set_status", 0x63ea3874: "SEL",
       0x63ea3889: "clkctrl_start", 0x63ea38b3: "CBTYPE", 0x63ea38cb: "FEQ",
       0x63ea38e0: "set_finalize", 0x63ea3909: "set_h_phase", 0x63ea3931: "H_PHASE",
       0x63ea394a: "set_video_format", 0x63ea3977: "FEQ_RESO", 0x63ea3994: "set_genlock_enable",
       0x63ea39c3: "set_initialize"}
ARITY = {"Err": 1, "RESULT": 1, "valloc_err": 1, "snd_err": 1, "SEL": 1, "CBTYPE": 1, "FEQ": 1,
         "H_PHASE": 1, "FEQ_RESO": 2, "SyncStartErr": 1, "SyncEndErr": 1}
for a, name in STR.items():
    assert data[a - BASE:a - BASE + 14] == b"[GENLOCK][DBG]", hex(a)
STR[0x63ea3d5d], STR[0x63ea3d7c] = "SyncStartErr", "SyncEndErr"
assert data[0x63ea3d5d - BASE:0x63ea3d5d - BASE + 11] == b"[GENLOCK D]"

def fmt(logs):
    out = []
    for r0, r1, r2 in logs:
        name = STR.get(r0, hex(r0))
        vals = [r1, r2][:ARITY.get(name, 0)]
        out.append(name + "(" + ",".join("%x" % v for v in vals) + ")")
    return " ".join(out)

def s32(v):
    return v - (1 << 32) if v & 0x80000000 else v

# Send handlers: (name, entry, code, nargs, first log, second log, fields)
# fields for request words 1 and 2: 'a1'/'a2' parsed argument, 'id' 0x02330662, None stack residue
SENDERS = [
    ("gsts", 0x63634a24, 9, 1, "set_status", "SEL", ["a1", None]),
    ("gcb", 0x63634a90, 5, 1, "clkctrl_start", "CBTYPE", ["a1", "id"]),
    ("gclk", 0x63634b00, 0, 1, "clkctrl_start", "FEQ", ["id", "a1"]),
    ("gfinal", 0x63634b70, 8, 0, "set_finalize", None, [None, None]),
    ("ghp", 0x63634bb8, 4, 1, "set_h_phase", "H_PHASE", ["a1", None]),
    ("gvset", 0x63634c24, 3, 2, "set_video_format", "FEQ_RESO", ["a1", "a2"]),
    ("gena", 0x63634ca0, 2, 1, "set_genlock_enable", "SEL", ["a1", None]),
    ("ginit", 0x63634d0c, 1, 0, "set_initialize", None, [None, None]),
]
ARGSETS = [[], ["7"], ["7", "-3"], ["4096", " 12"], ["0", "1"]]
cases = 0

def check_request(res, name, code_, nargs, fields, args):
    stop_pc, r, sp = res["stop"]
    assert stop_pc == ALLOC and r[0] == ID and r[2] == 0x100 and r[3] == 1, (name, hex(stop_pc), r)
    vm = res["vm"]
    req = bytes(vm.mem_read(r[1] + 0x18, 0x100))
    caller_sp = r[1] + 0x24
    src = res["copies"][0]
    assert src[0] == caller_sp and src[1] == caller_sp + 0x104 and src[2] == 0xf4
    hsp = src[0]
    w = unpack_from("<3I", req)
    assert w[0] == code_
    vals = []
    parsed = [int(a) for a in args] + [0, 0]
    use = len(args) + 1 > nargs if nargs else False
    for idx, f in enumerate(fields):
        got = w[idx + 1]
        if f in ("a1", "a2"):
            want = parsed[0 if f == "a1" else 1] if use else 0
            assert got == want & 0xffffffff, (name, idx, got, want)
            vals.append(str(s32(got)))
        elif f == "id":
            assert got == ID
            vals.append("ID")
        else:
            want = unpack_from("<I", bytes(fill(hsp + 0xfc + 4 * idx + i) for i in range(4)))[0]
            assert got == want, (name, idx, hex(got), hex(want))
            vals.append("residue")
    tail = req[12:]
    assert tail == src[3], name
    first = unpack_from("<I", tail)[0]
    return w[0], vals, first, use

print("stub 0x63c154f4 bytes:", data[STUB - BASE:STUB - BASE + 8].hex())
for name, entry, code_, nargs, l1, l2, fields in SENDERS:
    for args in ARGSETS:
        res = run(entry, args, {ALLOC})
        c, vals, first, use = check_request(res, name, code_, nargs, fields, args)
        logs = fmt(res["logs"])
        names = [STR.get(x[0]) for x in res["logs"]]
        assert names == [l1] + ([l2] if l2 else []), (name, names)
        print("%s %s -> alloc(%x,msgp,0x100,1) req={%d,%s} tail0=%s logs: %s" % (
            name, args, ID, c, ",".join(vals),
            "0" if first == 0 else "residue", logs))
        cases += 1

# Labelled supporting cases: constructed OSAL returns (AAPCS: r0 result, r1-r3/r12 clobbered).
def clobber(vm):
    for reg in (UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12):
        vm.reg_write(reg, 0xa5a5a5a5)

def alloc_ok(vm, r):
    vm.mem_write(r[1], pack("<I", MSG + 0x10))
    clobber(vm)
    vm.reg_write(UC_ARM_REG_R0, 0)

def ret(v):
    def f(vm, r):
        clobber(vm)
        vm.reg_write(UC_ARM_REG_R0, v)
    return f

for name, entry, code_, nargs, l1, l2, fields in SENDERS:
    args = ["5", "6"][:nargs]
    for label, fakes, want in (
            ("alloc=2", {ALLOC: ret(2)}, -1),
            ("alloc ok,send=0", {ALLOC: alloc_ok, SEND: ret(0)}, 0),
            ("alloc ok,send=7", {ALLOC: alloc_ok, SEND: ret(7), RELEASE: ret(0)}, -1)):
        res = run(entry, args, {ALLOC, SEND, RELEASE}, fakes)
        assert res["stop"][0] == SENT and s32(res["stop"][1][0]) == want, (name, label, res["stop"])
        calls = [hex(c[0]) for c in res["calls"]]
        names = [STR.get(x[0]) for x in res["logs"]]
        if "alloc ok" in label:
            vm = res["vm"]
            assert unpack_from("<I", bytes(vm.mem_read(MSG + 0xc, 4)))[0] == ID
            msg = bytes(vm.mem_read(MSG + 0x10, 0x100))
            assert unpack_from("<I", msg)[0] == code_
            send = [c for c in res["calls"] if c[0] == SEND][0]
            assert send[1][0] == ID and send[1][1] == MSG + 0x10
        print("FAKED %s %s -> r0=%d calls=%s logs: %s" % (name, label, want, ",".join(calls), fmt(res["logs"])))
        cases += 1

# gsstart / gsend: pristine guards, then constructed guard and object words.
res = run(0x63634968, [], {ATEXIT})
vt1 = unpack_from("<I", bytes(res["vm"].mem_read(OBJ1, 4)))[0]
assert res["stop"][0] == ATEXIT and res["stop"][1][0] == OBJ1 and unpack_from("<I", bytes(res["vm"].mem_read(GUARD1, 4)))[0] == 1
print("gsstart pristine: logs %s; obj %x vptr=%x guard=1; stop atexit-callee %x(r0=%x,r1=%x,r2=%x)" % (
    fmt(res["logs"]), OBJ1, vt1, ATEXIT, *res["stop"][1][:3]))
cases += 1
st1 = [(GUARD1, pack("<II", 1, vt1))]
res = run(0x63634968, [], {ATEXIT}, state=st1)
assert res["stop"][0] == ATEXIT and res["stop"][1][0] == OBJ2
vt2 = unpack_from("<I", bytes(res["vm"].mem_read(OBJ2, 4)))[0]
print("gsstart guard1 set: second object %x vptr=%x; stop atexit-callee %x(r0=%x,r1=%x)" % (
    OBJ2, vt2, ATEXIT, *res["stop"][1][:2]))
cases += 1
virt = word(vt2 + 0x1c) & ~1
assert virt == 0x63c1557c
st2 = st1 + [(GUARD2, pack("<II", 1, vt2))]
for name, entry, args, want, err in (("gsstart", 0x63634968, [], (0x1200, 1), "SyncStartErr"),
                                     ("gsend", 0x63634928, [], (0x1201, 1), "SyncEndErr"),
                                     ("gsend", 0x63634928, ["0"], (0x1201, 1), "SyncEndErr"),
                                     ("gsend", 0x63634928, ["9"], (0x1201, 2), "SyncEndErr"),
                                     ("gsend", 0x63634928, ["-1"], (0x1201, 2), "SyncEndErr")):
    res = run(entry, args, set(), state=st2)
    assert res["stop"][0] == SENT and res["stop"][1][0] == 0
    assert [STR.get(x[0]) for x in res["logs"]][-1] == err and res["logs"][-1][1] == 1
    print("%s %s -> r0=0 (no external call) logs: %s" % (name, args, fmt(res["logs"])))
    cases += 1
# gclkf: original code up to the callee 0x63d87346 reached from 0x63a92c68.
for args, mode in (([], None), (["0"], 0), (["1"], 6), (["2"], 3), (["-5"], 3)):
    res = run(0x63634860, args, {MSGLIB})
    pc, r, sp = res["stop"]
    vm = res["vm"]
    blk = bytes(vm.mem_read(r[1], 12))
    assert pc == MSGLIB and vm.reg_read(UC_ARM_REG_LR) == 0x63a92c6d and r[2] == 12
    assert blk[:8] == bytes.fromhex("011001100c000100")
    assert r[1] - (res["sp0"] - 0x130) == 0x110
    m = unpack_from("<I", blk, 8)[0]
    if mode is None:
        assert m == unpack_from("<I", bytes(fill(r[1] + 8 + i) for i in range(4)))[0]
    else:
        assert m == mode
    print("gclkf %s -> stop %x from 0x63a92c68 (r1=sp+0x110, r2=12) block=%s mode=%s logs: %s" % (
        args, MSGLIB, blk[:8].hex(), "residue" if mode is None else m, fmt(res["logs"])))
    cases += 1
print("all %d cases passed" % cases)
PYTHON
```

The accepted stops are the return sentinel, the OSAL wrapper entries `0x635dd4ac`, `0x635dd3e8` and `0x635dd4c8`, `0x63ab27c4`, and `0x63d87346` (the `gclkf` boundary). Lines that start with "FAKED" are the 24 labelled supporting cases with constructed OSAL returns.

## Receipts

- Command: `python -I replay.py <av-cam.bin>` (Python 3.14.5 with Unicorn 2.1.4) with the snippet above saved as `replay.py` (SHA-256 `b088c2106d6d4b51d9ba48394d0e6773c724d34f5418761c0994ff59022ae420`, the snippet plus its trailing newline), run twice; the heredoc form above gives the same output.
- Both runs exit 0 and print 78 lines ending in "all 76 cases passed".
- stdout SHA-256 of both runs: `8c0eadaba8202a5afcbe815b00f29f4113c2283b549c87bbe88a78dc80c6a00f` (identical).
- Reference scans (leads, rerun for this record): `scan_pic.py` over `0x635c6000..0x63dd6000` for targets `0x63ea3740..0x63ea3b90` (31 hits: the 29 sites above, `0x636349a0` for "genlock" and `0x636de6c8` for "send"), an aligned data-word scan of the whole image for the same range, and a MOVW/MOVT pair scan for MOVT immediate 0x63ea (0 hits in range).

## Assumptions

- `0x635dd4ac`, `0x635dd3e8`, `0x635dd4c8` (Linux-side OSAL services per E1902), `0x63ab27c4` and `0x63d87346` are boundaries. Their bodies are not part of this contract and are not executed.
- In the 24 supporting cases the OSAL wrappers are assumed to follow the AAPCS (preserve r4-r11 and SP, return to LR) and to write the message pointer through r1 on a zero allocation result. Those returns and the message buffer address are constructed for the replay, not observed firmware behavior.
- The guard words `0x64195754`/`0x641958f0` and the vptr words `0x64195758`/`0x641958f4` in the five full `gsstart`/`gsend` cases are constructed state. Their values are the ones the original constructors `0x63634d6c` and `0x63635c28` write in the first-call cases; the replay does not show that the first call reached `0x63ab27c4` and returned on the camera.
- Argument strings, argc values and the stack pattern are constructed inputs. The console dispatcher that calls these handlers with (argc, argv) is not replayed; the (argc, argv) reading comes from the handlers' use of r0 and r1 and from E1825.

## Not established

- The receiver of OSAL ID 0x02330662, the meaning of codes 0..9 and of the request words, and why `gcb` and `gclk` place 0x02330662 in a request word.
- Whether the uninitialized request words and the 0xf4 copied stack bytes are read by the receiver.
- What the objects at `0x64195758` and `0x641958f4` are, what `0x63ab27c4` registers, and why the leaf `0x63c1557c` accepts only request word 0x1003 (so every `gsstart`/`gsend` request in this image reports Err 1); whether another table is installed at run time.
- The behavior of `gclkf` after `0x63d87346`, of the message library around `0x63a92bfc`/`0x63a93934`, and what reaches `0x63634902`.
- Whether genlock concerns sensor readout or video output timing (E1825 leaves this open), and any camera-side effect.
