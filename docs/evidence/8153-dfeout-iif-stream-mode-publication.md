# E8153. Stock preview and recording publish different IIF0 stream descriptors

**2026-12-02, ILCE-6400 v2.00, offline.** The original mode builder selects sensor row 9 for public mode 3 and row 11 for mode 5. The selected row supplies the public key to a frame packet. A separate firmware worker uses that key to select an immutable IIF stream profile. The hardware consumer reads the resulting RAM buffer and emits 15 then 19 writes to IIF0. Matched MOVIE and idle captures and an independent original-code replay identify this branch of the preview arming sequence. [Prior endpoint observation](8143-dfeout-mode-timing-and-preview-callers.md#iif-stream-tables-and-asynchronous-formatter-updates)

## Identity and observation

The input was the stock ILCE-6400 2.00 updater with ORIL SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` and packaged ulogio `a7b1aa1919c3f3273baa1e4a9ece71c620e0d755b9d9c197e49be74c4a790a44`. Both runs used the E8149 QEMU build, synthetic 4 GiB FAT32 card, RF-detect idle and modeled IIF1. Both navigated to XAVC S HD 60p 50M and back to P liveview. One pressed MOVIE and reached red REC. The other received no further control input. The identical menu screenshots have SHA-256 `f1837c85802f7bf4b31432561793a22c9c37984cad3fc53df0c0588ee869fd9e`. Their pre-input liveview screens had different overlay phases. The earlier independent matched pair also established byte-identical pre-input screens. No physical device was accessed.

The first observer recorded every original ORIL store beginning inside `[0x641d6b24, 0x641d6bac)` and all 34 words at the consuming calls. The PC range was `[0x635c6000, 0x63dd0000)`. The local callback also recorded live LR and SP with QEMU's read-only memory-callback flag. The published watch works with the unmodified public observer for the address, value, CPU and call-argument comparisons.

| First 11.500 s after input or idle marker | Descriptor updates | Consumer observations at each of the two loop calls |
|---|---|---|
| Idle | 34 preview publications on CPU 0 | All 34 on CPU 3 equal the preceding preview descriptor |
| MOVIE | 3 preview then 25 REC publications on CPU 2 | CPU 3 consumes the same 3 preview and 25 REC descriptors |

The MOVIE marker was at host-monotonic 938591.876040875 s. The first complete REC publication was at +4.940219 s, and the IIF process saw its 34 words at +4.940274 s. Native channel-3 start followed at +5.026576 s. The idle marker was 938590.510676291 s. Every full trace publication matched a unique 136-byte slice of original ORIL, including the early startup profile. There were 109 complete publications in MOVIE and 115 in idle. Every observed IIF process entry and both consuming loop calls read all 34 words from the most recent complete publication.

| Profile | Immutable address of first stream word | 34-word descriptor SHA-256 | Ordered 34 hardware writes SHA-256 |
|---|---|---|---|
| Early startup | 0x63e04454 | `882ea19e419105766c3199dad42ef4e4c84437823f21fe6041ae98c5002d60b0` | `1cb863d38e586eb613c6428b0bbb000d33ada2f453bb51cd8d1fb85403da8a2f` |
| P preview | 0x63e01514 | `49eb5a1724bbdb582673ac170429c084ab415731ff29d510c6918fc73b7303bc` | `da64018b78bb52c28d0a701bf2b3e36188073f189cd3ab78e7f845d4d0343237` |
| 60p REC | 0x63e02f54 | `960cf8956c67fefca3187f6b305d936fa83dcab2111418cf7cda71517561c960` | `bbb7a3c1a4e5015ef496943b3bc7b60e0c33ea6e82f4b485fb327e9716d89018` |

Descriptor hashes use 34 little-endian 32-bit words. Hardware hashes use consecutive little-endian 32-bit PC, address and value triples. An independently recorded E8143 full-MMIO trace has exactly these hardware hashes in all 13 startup, 57 preview and 21 REC bursts, with zero ungrouped stores. Between preview and REC, nine of the 34 stream values change. At 0xf3120320, for example, the hardware sees 0x02010342 and then 0x0201048a.

## Original control and data flow

1. Original 0x638a6954 receives the public mode and destination 0x643519f4. In the 60p follow-up, it receives mode 5 at +2.574351 s with LR 0x6392342f. Through 0x638a699c → 0x6378d524 → slot +0x2c = 0x63cde25a, it looks up the sensor row. Slot +0x18 at 0x63cde2f8 returns a 0x78-byte record from the row array at 0x641e4ae8. Source 0x641e4f20 is row 9 and starts with 3. Source 0x641e5010 is row 11 and starts with 5. CPU stores from the original ARM copy at 0x63cde302 place this record at 0x64351a24, packet +0x30. Mode 5 first reaches that word at +2.574454 s.
2. The frame publisher loads the selected slot through 0x63921ccc. With the observed slot 0x6434ca54, its +8 points to 0x64351898. Original 0x638f7a58 copies 0x144 bytes from 0x643519f4 into request 0x64341244. Its +0x30 is the public key. The recording also uses 0x63d3b728 to copy populated packets among additional ring slots. In the request follow-up's 11.500 s window this request receives 3 primary copies and 23 copies from two sibling slots.
3. At 0x63cbc526, the stream producer builds a selector record from the request and a zero subindex. It calls 0x63cbdd32 → 0x63762f60. Public key 3 returns the immutable row at 0x63e0140c; key 5 returns 0x63e02e4c. Original 0x63cbdbfa copies 0x438 bytes from row +0x108 into the shared descriptor at 0x641d6b24. The 34 observed words are the prefix. The private copy-entry predicate independently captures the exact ARM entry arguments and LR 0x63cbdc0f, following 0x63cbdc0a. The next saved returns are 0x63cbdd43, 0x63cbc55b and 0x63cbca25. The call-entry follow-up observes 3 preview and 27 REC copies in its own 11.500 s window.
4. The separate IIF worker loads the descriptor from controller 0x641d660c +0x8c. The original call at 0x63cbc014 invokes 0x6375a3f4. Its two direct calls at 0x6375a456 and 0x6375a462 reach the 15-word and 19-word stream loops. Their store PCs are 0x63762558 and 0x63762ac6. All 34 ordered triples agree with the original-code replay in each tested mode.

The ALU and virtual calls within each arm above execute from original firmware bytes. The time values come from separate QEMU boots where indicated. This establishes continuity through matched source bytes, destination words and original callsites. Other concurrent writer families and physical frame acceptance remain separate research questions.

## Reproduction and retained traces

Use the packaged-boot procedure with `MODE=movie60 WATCH_SCOPE=iif-stream` and then `MODE=movie60-idle WATCH_SCOPE=iif-stream`. The two invocations use separate output directories and new simulated media. The watch file has SHA-256 `61a0abf4b6cb9ad13f9cf8db77270cfe6a10cc59e3076cf0d3b3076a2e4329fe`. For each store burst beginning at 0x641d6b24, require the next 34 destinations to ascend by four bytes, hash their values, and compare them with all 34 words read by the next `iif_process`, `iif_a_call` and `iif_b_call`. [E8149 recipe](8149-dfeout-stock-mode-trace-recipe.md) · [Watch file](../../emulators/qemu-a6400/tools/dfeout-iif-stream-watch.txt)

To inspect upstream source addresses with the same passive observer, probes at the original callsites below provide addresses and contents without intercepting the shared copy implementation. Use a fresh watch scope and record its hash for each run. Keep the 60p controls and post-marker interval above.

| Watch line | Observation |
|---|---|
| `638a6954 mode_builder - 0` | Public mode r0, packet r3 and caller LR |
| `63cde302 sensor_export r1 30` | r0 destination and all 0x78 source bytes; row ordinal r6 |
| `638f7a58 frame_copy r1 13` | 0x144-byte transfer, with public key at source word 12 |
| `63d3b728 ring_copy r1 13` | Ring-to-ring request transfers |
| `63cbc526 stream_producer r1 40` and `63762f60 selector r0 4` | Original input request and selector record |
| `63cbdc0a stream_copy r1 34` | Original immutable source, live destination and length |
| `WSTORE 64351a24 64351a28 635c6000 63dd0000` | First word of mode-builder publication; use one WSTORE line per watch |
| `WSTORE 64341274 64341278 635c6000 63dd0000` | Public key in one observed request ring slot |

The local primary trace hashes are `0e74c1cf6da82f37b7835ae8b5b8bed6fc214f6809c9dc784537f18b4cfae81d` for MOVIE and `2042c03c8cf695cb6136f5f4b07ee8cde0c9d2cf3f380f9536d98bae36474282` for idle. Both are under `artifacts/analysis/dfeout-preview-census/handoff-iif-source/`. The immutable-copy, request-key and sensor-export follow-up traces have SHA-256 `66196100e03850c48d125c975d19834c1ff3c25b743dc7778ae237690360a765`, `95de3d1069eeb4c5c1e243c3473def9c877e500762c3f3cfb559116696ed7d43` and `c5039dfefbf05430a87ae99a9411fec509055787ea55ab4a90b8c555a8ab31e2`. These follow-ups applied a local copy-entry predicate to original 0x63ab8098: destination ≤ watched word < destination + size, using unsigned 64-bit arithmetic for the end; LR, SP and 80 bounded stack words were read only on a match. An exploratory run's broad WSTORE bounds excluded the active-packet word. The final sensor-export capture used the corrected four-byte interval shown above.

Run the native regression from the repository root:

```sh
python -m unittest -v tests.test_dfeout_iif_stream_publication
```

The test executes the mode builder to 0x638a69a0, the selected frame transfer to 0x638f7a5c, the complete stream-profile producer and the separate original consumer through both loop returns at 0x6375a466. The initialized original sensor object graph supplies both immutable sensor records. The test seeds observed controller pointers and re-enters each separately scheduled worker with its measured context. Public mode alone distinguishes the two positive cases. An unsupported request leaves the previous stream intact. The replay has zero service callbacks and zero external stubs at the tested intervals. [Native regression](../../tests/test_dfeout_iif_stream_publication.py)

## Frame-task queue for setHeadParam

The registered preview frame callback sends a 28-byte message to task queue 0x46. The consumer dispatches the same frame object and frame tag into `setHeadParam`. The two calls inside that method reach the parameter writers at 0x639a2478 and 0x63d3dbdc. This accounts for a separate service boundary in the preview call chain.

| Stage | Original instructions and stock data |
| --- | --- |
| Frame callback | Frame service 0x63923c1c calls the phase-list walker at 0x63923c8a → 0x638f990c. The walker selects list 0x6434b2a0 + 16 × phase. At 0x638f994c it dispatches the current node through 0x63d20a1c and the trampoline at 0x63d3c25e. All 101 producer stacks contain the phase-3 list 0x6434b2d0 and the four saved continuations 0x63d3c267, 0x63d20a1b, 0x638f9951 and 0x63923c8f at stack word offsets 29, 31, 35 and 39. In an independent P-preview RAM sample, that list has four nodes. Its last node, 0x6434b3c4, contains trampoline 0x63d3c25f, callback 0x639049fd and frame 0x643401e8. |
| Prepare the request | The callback at 0x639049fc loads the frame's slot selector at +0xe94 and calls 0x63921ccc. It packs the slot's counter and phase byte into `(counter << 8) + phase`. Bits 14–16 of the word at `[slot+8]+0x684` select the parameter arm. Values 1–4 construct the callback using 0x63d3c43a → 0x639049d8 and the GOT word at 0x645acaf0 = 0x63d3c3c7. The four arms share the call at 0x63904a86 → 0x63922014. The other selector values have a direct call at 0x63904abc. All 101 actual invocations in this run paired with a queued message. |
| Send | 0x63922028 tail-calls 0x6393ff78 with owner 0x6434cb2c and LR 0x63904a8b. That routine copies the five-word descriptor and appends the frame and tag. At 0x6393ffbc it passes the queue field at owner +0x18. Original 0x63d404c4 calls 0x635dd014 with `(0x46, packet, 28, 0)`. Packet words in order are `[0x63d3c2ad, 0, 0x63d3c3c7, 0, 0, frame, tag]`. |
| Receive and dispatch | The owner has the same eight words at publisher entry and consumer dispatch in all 101 cases, `[0x63d3ce7d, 0, 0x638a9a45, 0, 0x6434cb2c, 0x68, 0x46, 0x10]`. The original worker at 0x638a9a44 receives into its own stack through 0x638a9a60 → 0x63d209ec → 0x635dd030 and polls the same queue at 0x638a9ab6. At 0x638a9aa6 it reloads the delivered frame and tag. The call at 0x638a9aac goes through 0x63d20a1c → 0x63d3c2ac → 0x63d3c3c6. The call at 0x63d3c3ca enters 0x63903f94 with exactly these two arguments. Both parameter arms, at 0x639040d0 and 0x639040de, execute once per matching message. |

Use the [E8149 stock mode recipe](8149-dfeout-stock-mode-trace-recipe.md#prepare-the-filtered-frame-task-watch) with `MODE=movie60 WATCH_SCOPE=head-queue`. The [watch](../../emulators/qemu-a6400/tools/dfeout-head-queue-watch.txt) records both sides of the queue, the frame method, both arms, the public mode builder and encoder. The filter keeps shared publisher/send probes when the original word at r1+8 is 0x63d3c3c7 and shared worker probes when the same word at r0+8 matches. The head method and its arms are observed unconditionally. The pre-filter observer source SHA-256 is `30db512444512a7865237cbb1fe41bfea8dffe8da0c1d00daf9566f0e7157dd2`. Applying the published patch reproduces the captured observer source SHA-256 `99081b6abef19b2d0f698914e605a525f1247225b77bb7fec6f5def586b8a7e1`.

| Observation in retained XAVC S HD 60p 50M run | Entire trace | First 11.500 s after MOVIE |
| --- | ---: | ---: |
| Publisher / send / receive / method / each arm | 101 each | 26 each |
| Send and receive SHA-256, independently, over consecutive 28-byte packets in order | `d6a28fe853090acbde4107df3ab3075a5a620913f8cddc856313a6598df4692b` | `ee8f4d66bed7954872e5673cdd4082cee803d43633f238848cb053d3646c0b7f` |
| Observed send-to-dispatch delay, host monotonic milliseconds | 0.623–14.050 | 0.935–3.120 |

Compare all seven little-endian words at `hsnd_packet` with `hrcv_message` in occurrence order and compare their last two words with r0/r1 at `head_root`. The first logged message carries frame 0x64341090 and tag 0x5003. Across the four frame objects 0x643401e8, 0x64341090, 0x64342de0 and 0x64343c88 the total counts are 47, 40, 7 and 7. All sends were logged on vCPU 2, the worker's dispatch instruction on vCPU 3, and the head callback and both parameter arms on vCPU 1. The capture records these sites and matching data. It does not resolve the scheduling mechanism behind the vCPU labels. The callback also runs before MOVIE. The key marker was at host-monotonic 939402.466647625 s, the public mode-5 builder at +2.387016 s and the encoder at +6.911498 s. Scheduled packet counts and raw hashes can vary in a fresh run.

The retained trace is `artifacts/analysis/dfeout-preview-census/handoff-head/movie60/trace.txt`, SHA-256 `489a3b21145b1ce57e29de3e6b4ea1d8505eda182d9bb0c5a3e53bade4f25d5e`. Its `events.jsonl` SHA-256 is `fed3b2724667ac085cc1e0848cddc33ad87a3223d2716c892927d8e222b60bd8`. The selected-setting PPM matched the digest in the first section. The final red REC PPM had SHA-256 `ada9f2974dc30d6e04a536744ea7f4bdc6ad29ffff0f8362faab2f68b31c1028`.

The same [native test module](../../tests/test_dfeout_iif_stream_publication.py) replays the original list-node dispatch to 0x639049fc and the original frame selector at 0x63904a28 through the send-call arguments at 0x63d404c4. It independently checks the consumer's blocking receive arguments at 0x63d209f0. It places the constructed packet in the separate receive buffer and executes the original worker dispatch at 0x638a9aa6 to `setHeadParam`. Queue delivery itself is verified by the stock QEMU observation. The input field values come from the independent stable `run60/preview60.bin` and `rec60a.bin` samples, SHA-256 `5b3c6a95a666b90777d38906b4fc075f76c168cc2be6ace9bf13474cfc948ae6` and `98bf264b6a48e8031f6b972f5128dfe5c0592ab75acec42a149d664beeb4aad1`. Their original selector arms are 0x63904a8c and 0x63904a58. Their computed tags are 0x13600 and 0x2e803, respectively. All four bounded native intervals execute with zero service callbacks or external stubs.
