# E3011 - S9R `[d]` diagnostic-tag consumers on `dd8f8d0c`

2026-11-30. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or network. Input `artifacts/qemu-a6400/inputs-a/av-cam.bin`, 16,803,048 bytes, base `0x635c6000`, SHA-256 `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`. Index `loop/scratch/avcam-map/avcam_map.sqlite` (image SHA in `meta`). capstone 5.0.7.

This record changes shard `S9R_residue` item `d` from `LOCATED` to `DECOMPILED`. Four read-only workers read disjoint function work-shards; four independent read-only verifiers re-derived every cited site, pool word, ADD-PC target and following branch from the image bytes and the index. All four passed with no corrections; no cited site was reverted.

## Method

1. Every indexed function extent was decoded linearly with capstone Thumb (skipdata). Each 16-bit or 32-bit `LDR Rt,[pc,#imm]` was paired with a later same-register `ADD Rd,pc`. The pool word is `W` at `((LDR+4)&~3)+imm8`, and the target is `W+(ADD+4)` with the PC operand **not** rounded down. This covers both `0 mod 4` and `2 mod 4` ADD forms. No raw 32-bit absolute pointer to a `[d]` string exists.

2. The Phase-0 `string_ref` index under-reports this tag: it records 34 sites over 32 strings. Raw decode finds **65 sites over 59 strings in 24 functions**. Five strings have no code reference at all (orphans, below).

3. Every `[d]` format is passed as the variadic logger format to the wrapper `0x63d6c784` (the `BL` executed after the ADD; it tail-calls `0x639e2b60`). The call uses `movs r1,#0x57` and the format in a stack slot with the logged fields following it. The wrapper target, not the old-build `0x63d5ad58`, is what `dd8f8d0c` actually calls.

4. Each worker result was re-derived by an independent verifier: raw halfwords, pool word, ADD site, target, function extent, and the following branch. The verifiers also confirmed the workers changed no tracked file, and re-scanned the five orphans (whole-image aligned 32-bit word scan and a full-text Thumb LDR/ADD scan, with the scan validated by re-finding known sites): 0 references each.

## Summary

| Tag | Indexed strings | Verified strings | Verified sites | Functions | Orphans | State |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `d` | 64 | 59 | 65 | 24 | 5 | `LOCATED -> DECOMPILED` |

Six strings are consumed from two functions (the BGM/DEC shared `set_pcm_buffer`, `audio_start_param`, `BUFF_INFO` and the `a_latency` triple), so 59 distinct strings yield 65 site instances.

## Functions

| Function | Size | Sites | Logger branch |
| --- | ---: | ---: | --- |
| `0x6364bb7c` | 764 | 6 | `0x6364bc6e, 0x6364bca6, 0x6364bcde, 0x6364bd16, 0x6364bdf8, 0x6364be32` -> `0x63d6c784` |
| `0x636509d4` | 472 | 5 | `0x63650a64, 0x63650a9a, 0x63650ad0, 0x63650b0a, 0x63650b42` -> `0x63d6c784` |
| `0x63650ca4` | 764 | 4 | `0x63650cf0, 0x63650d2a, 0x63650d64, 0x63650e3c` -> `0x63d6c784` |
| `0x636510fc` | 244 | 1 | `0x6365116c` -> `0x63d6c784` |
| `0x6365134c` | 1548 | 2 | `0x6365141a, 0x636518a8` -> `0x63d6c784` |
| `0x63651ab4` | 204 | 1 | `0x63651b0a` -> `0x63d6c784` |
| `0x63651b80` | 452 | 3 | `0x63651c42, 0x63651ca2, 0x63651d16` -> `0x63d6c784` |
| `0x63654204` | 128 | 1 | `0x63654256` -> `0x63d6c784` |
| `0x63658778` | 306 | 3 | `0x636587cc, 0x63658802, 0x63658838` -> `0x63d6c784` |
| `0x6365b894` | 1272 | 4 | `0x6365b8e4, 0x6365bace, 0x6365bb04, 0x6365bba6` -> `0x63d6c784` |
| `0x6365c580` | 248 | 2 | `0x6365c610, 0x6365c632` -> `0x63d6c784` |
| `0x6365fde4` | 1356 | 7 | `0x6365fee2, 0x6365ff1a, 0x6365ff54, 0x6365ffa2, 0x6366024a, 0x63660298, 0x636602d2` -> `0x63d6c784` |
| `0x6366a4c4` | 540 | 2 | `0x6366a50c, 0x6366a61a` -> `0x63d6c784` |
| `0x6366a746` | 408 | 5 | `0x6366a792, 0x6366a7c8, 0x6366a7fe, 0x6366a838, 0x6366a870` -> `0x63d6c784` |
| `0x6366a8de` | 114 | 1 | `0x6366a936` -> `0x63d6c784` |
| `0x6366aa88` | 892 | 1 | `0x6366ab0c` -> `0x63d6c784` |
| `0x6366af90` | 440 | 5 | `0x6366afe6, 0x6366b022, 0x6366b05a, 0x6366b092, 0x6366b0ca` -> `0x63d6c784` |
| `0x6366b52c` | 1568 | 1 | `0x6366b64c` -> `0x63d6c784` |
| `0x6366be04` | 616 | 3 | `0x6366be96, 0x6366bf16, 0x6366bf82` -> `0x63d6c784` |
| `0x6366c06c` | 1312 | 1 | `0x6366c1bc` -> `0x63d6c784` |
| `0x6366c58c` | 1246 | 1 | `0x6366c988` -> `0x63d6c784` |
| `0x636731ac` | 324 | 1 | `0x636732c6` -> `0x63d6c784` |
| `0x636741ac` | 1460 | 2 | `0x63674566, 0x63674610` -> `0x63d6c784` |
| `0x6367b434` | 784 | 3 | `0x6367b628, 0x6367b65e, 0x6367b694` -> `0x63d6c784` |

## Sites per function

### `0x6364bb7c` (6 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebccfc` | `[%s][d]startAdr         = %x` | `0x6364bc50` | `0x6364bc5a` | `0x6364bc6e` |
| `0x63ebcd19` | `[%s][d]basePts32        = %x` | `0x6364bc88` | `0x6364bc92` | `0x6364bca6` |
| `0x63ebcd36` | `[%s][d]basePts31_0      = %x` | `0x6364bcc0` | `0x6364bcca` | `0x6364bcde` |
| `0x63ebcd53` | `[%s][d]playbackModeFlags= %x` | `0x6364bcf8` | `0x6364bd02` | `0x6364bd16` |
| `0x63ebcdbe` | `[%s][d]codecType        = %d` | `0x6364bdd8` | `0x6364bde2` | `0x6364bdf8` |
| `0x63ebcddb` | `[%s][d]decodeMode       = %d` | `0x6364be12` | `0x6364be1c` | `0x6364be32` |

Read: level movs r1,#0x57, r2=2, r3=2; logs lines 0x2f7-0x302 with struct fields [r7+0x10] startAdr, [r7+0x14] basePts32, [r7+0x18] basePts31_0, ldrb [r7+0x1c] playbackModeFlags, ldrb.w [r7+0x2d] codecType, ldrb.w [r7+0x2e] decodeMode; stack slots [sp],[sp+4],[sp+8],[sp+0xc],[sp+0x10],[sp+0x14],[sp+0x18].

### `0x636509d4` (5 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebdce7` | `[%s][d]===set_pcm_buffer` | `0x63650a4a` | `0x63650a54` | `0x63650a64` |
| `0x63ebdd00` | `[%s][d]pcmBuffAdr            =0x%x` | `0x63650a7c` | `0x63650a86` | `0x63650a9a` |
| `0x63ebdd23` | `[%s][d]pcmBuffSize           =0x%x` | `0x63650ab2` | `0x63650abc` | `0x63650ad0` |
| `0x63ebdd46` | `[%s][d]m_pcm_buff_offset     =0x%x` | `0x63650ae8` | `0x63650af2` | `0x63650b0a` |
| `0x63ebdd69` | `[%s][d]pcm_buff_start_address=0x%x` | `0x63650b24` | `0x63650b2e` | `0x63650b42` |

Read: level movs r1,#0x57, r2=r4(2), r3=r4(2); logs lines 0x7a-0x7e with pcmBuffAdr [r6+0xc], pcmBuffSize [r6+0x10], m_pcm_buff_offset [r5+0x84], pcm_buff_start_address sl (=[r5+0x84]+[r6+0xc]); stack slots [sp],[sp+4],[sp+8],[sp+0xc],[sp+0x10],[sp+0x14],[sp+0x18].

### `0x63650ca4` (4 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebde36` | `[%s][d]audio_start_param` | `0x63650cd2` | `0x63650cd8` | `0x63650cf0` |
| `0x63ebde4f` | `[%s][d]start_pts                   =%llx` | `0x63650d08` | `0x63650d10` | `0x63650d2a` |
| `0x63ebde78` | `[%s][d]display_start_pts           =%llx` | `0x63650d42` | `0x63650d4a` | `0x63650d64` |
| `0x63ebdf0d` | `[%s][d]pcm_buff_start_addres_offset=%x` | `0x63650e1e` | `0x63650e28` | `0x63650e3c` |

Read: level movs r1,#0x57, r2=6, r3=2; logs lines 0x4c-0x52: audio_start_param banner, start_pts ldrd [r6], display_start_pts ldrd [r6+8], ldrb [r6+0x10..0x12] flags, pcm_buff_start_addres_offset [r6+0x14]; additional non-[d] fields logged at 0x63650d9a/0x63650dd0/0x63650e06/0x63650e76.

### `0x636510fc` (1 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebdfd1` | `[%s][d]SET_LPCM(vfc,Rp)=(0x%x,0x%x)` | `0x63651152` | `0x63651154` | `0x6365116c` |

Read: level movs r1,#0x57, r2=7, r3=3, line 0x98; SET_LPCM(vfc,Rp) args sl (vfc) -> [sp+0x18] and r6 (Rp) -> [sp+0x1c]; stack slots [sp],[sp+4],[sp+8],[sp+0xc],[sp+0x10],[sp+0x14]. Separate non-[d] failure log at 0x636511c6.

### `0x6365134c` (2 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebe01e` | `[d]pause:m_prev_audio_sample, new_prev_audio_sample(pts)= %llx, %llx(%llx)` | `0x636513e8` | `0x636513f2` | `0x6365141a` |
| `0x63ebe3d0` | `[%s][d]pauseSample=0x%llx, %llu` | `0x63651882` | `0x63651888` | `0x636518a8` |

Read: level movs r1,#0x57, r2=6, r3=3; logs line 0x118 pause prev/new audio samples (ldrd [r4+0x58] -> [sp+0x18], new sl/fp -> [sp+0x20], computed [sp+0x58] -> [sp+0x28]) and line 0x133 pauseSample = [sp+0x58] twice ([sp+0x18]/[sp+0x20]); many intermediate non-[d] fields logged at lines 0x120-0x134.

### `0x63651ab4` (1 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebe405` | `[%s]l[d]pcm_rptr(vfc,RP)=(%x,%x)` | `0x63651ae4` | `0x63651aec` | `0x63651b0a` |

Read: level movs r1,#0x57, r2=7, r3=3, line 0x1c1; pcm_rptr(vfc,RP) args [r4] (RP) -> [sp+0x18], [r4+4] -> [sp+0x1c]; stack slots [sp],[sp+4],[sp+8],[sp+0xc],[sp+0x10],[sp+0x14]. Separate non-[d] failure log at 0x63651b60.

### `0x63651b80` (3 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebe520` | `[d]release:m_prev_audio_sample, new_prev_audio_sample(pts)= %llx, %llx(%llx)` | `0x63651c14` | `0x63651c1a` | `0x63651c42` |
| `0x63ebe56d` | `[%s][d]MSG_AVC_DEC_AUDIO_RESUME_DECODE` | `0x63651c86` | `0x63651c8c` | `0x63651ca2` |
| `0x63ebe5aa` | `[%s][d]resumeSample=0x%llx, %llu` | `0x63651cf0` | `0x63651cf6` | `0x63651d16` |

Read: level movs r1,#0x57, r2=6, r3=3; logs line 0x143 release prev audio samples (ldrd [r4+0x58] -> [sp+0x18], new sl/fp -> [sp+0x20], computed r0/r1 -> [sp+0x28]), line 0x151 MSG_AVC_DEC_AUDIO_RESUME_DECODE, line 0x153 resumeSample = [sp+0x48] twice ([sp+0x18]/[sp+0x20]); stack slots [sp],[sp+4],[sp+8],[sp+0xc],[sp+0x10],[sp+0x14].

### `0x63654204` (1 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebdd8c` | `[%s][d]BUFF_INFO(pcmWp,esRp,augiRnum)=(0x%x,0x%x,0x%x)` | `0x63654232` | `0x63654236` | `0x63654256` |

Read: level movs r1,#0x57, r2=7, r3=2, line 0xd0; BUFF_INFO(pcmWp,esRp,augiRnum) args [r4+4] -> [sp+0x18], [r4+8] -> [sp+0x1c], [r4+0xc] -> [sp+0x20]; stack slots [sp],[sp+4],[sp+8],[sp+0xc],[sp+0x10],[sp+0x14]. Logging gated by ldr [r1+0xc] != 0.

### `0x63658778` (3 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebf137` | `[%s][d]a_latency.a_lead_vfc        :%x` | `0x636587ac` | `0x636587b2` | `0x636587cc` |
| `0x63ebf15e` | `[%s][d]a_latency.trans_start_vfc   :%x` | `0x636587e6` | `0x636587ee` | `0x63658802` |
| `0x63ebf185` | `[%s][d]a_latency.lpcm_rp_update_vfc:%x` | `0x6365881c` | `0x63658824` | `0x63658838` |

Read: Logs three a_latency VFC fields: a_lead_vfc (arg sp+0x24=3), trans_start_vfc (sp+0x28=4), lpcm_rp_update_vfc (sp+0x2c=8); level r1=0x57, r2=2, r3=6. Guarded 4th log (cmp [sp+0x2c],#5; bhi) skipped since 8>5. Ends calling 0x63c2de7a(r0=[r6+0x10], r1=&sp+0x24).

### `0x6365b894` (4 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebf480` | `[%s][d]===AudioInfo` | `0x6365b8c2` | `0x6365b8cc` | `0x6365b8e4` |
| `0x63ebf5a4` | `[%s][d]dataAdr             = 0x%x` | `0x6365bab0` | `0x6365baba` | `0x6365bace` |
| `0x63ebf5c6` | `[%s][d]dataSize            = 0x%x` | `0x6365bae6` | `0x6365baf0` | `0x6365bb04` |
| `0x63ebf62c` | `[%s][d]createStartTimingVfc= 0x%x` | `0x6365bb88` | `0x6365bb92` | `0x6365bba6` |

Read: Logs an AudioInfo struct: '===AudioInfo' header, several byte/halfword scalar fields at non-[d] formats, then [d] dataAdr (r7+0x14), dataSize (r7+0x18), createStartTimingVfc (r7+0x24); level r1=0x57, r2=9, r3=3.

### `0x6365c580` (2 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebfb55` | `[d]ycTransStartTime     =%x` | `0x6365c5fc` | `0x6365c604` | `0x6365c610` |
| `0x63ebfb71` | `[d]ycTransTime          =%x` | `0x6365c61e` | `0x6365c626` | `0x6365c632` |

Read: Logs a yc struct: [d] ycTransStartTime (r7+8) and ycTransTime (r7+0xc); header/other fields use non-[d] formats (lines 0xa9-0xb0); level r1=0x57, r2=7, r3=3.

### `0x6365fde4` (7 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ec06dc` | `[%s][d]pcmStartAdrOffset = 0x%08X` | `0x6365fec2` | `0x6365fece` | `0x6365fee2` |
| `0x63ec06fe` | `[%s][d]basePts32         = 0x%08X` | `0x6365fefc` | `0x6365ff06` | `0x6365ff1a` |
| `0x63ec0720` | `[%s][d]basePts31_0       = 0x%08X(=%u)` | `0x6365ff34` | `0x6365ff3e` | `0x6365ff54` |
| `0x63ec0747` | `[%s][d]playbackModeFlags = 0x%02X` | `0x6365ff90` | `0x6365ff94` | `0x6365ffa2` |
| `0x63ec0895` | `[%s][d]codecType         = 0x%02X(%s)` | `0x63660238` | `0x6366023c` | `0x6366024a` |
| `0x63ec08bb` | `[%s][d]decodeMode        = 0x%02X(%s)` | `0x63660284` | `0x6366028a` | `0x63660298` |
| `0x63ec08e1` | `[%s][d]use_audio         = 0x%02X` | `0x636602b2` | `0x636602bc` | `0x636602d2` |

Read: Logs playback/decoder params: [d] pcmStartAdrOffset (r7+0x10), basePts32 (r7+0x14), basePts31_0 (r7+0x18, printed as %08X and %u), playbackModeFlags (byte r7+0x1c), codecType (byte r7+0x2d + name via 0x639e3880), decodeMode (byte r7+0x2e + name via 0x639e3900), use_audio (byte r7+0x2f); level r1=0x57, r2=2, r3=2. Other base-PTS fields use non-[d] formats.

### `0x6366a4c4` (2 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebde36` | `[%s][d]audio_start_param` | `0x6366a4ee` | `0x6366a4f4` | `0x6366a50c` |
| `0x63ebdf0d` | `[%s][d]pcm_buff_start_addres_offset=%x` | `0x6366a5fc` | `0x6366a606` | `0x6366a61a` |

Read: Copies audio_start_param: [d] 'audio_start_param' header and pcm_buff_start_addres_offset (r6+0x14); byte fields r6+0x10..0x13 and r6+0x18 use non-[d] formats; level r1=0x57, r2=2, r3=2; tail calls 0x63c3503e.

### `0x6366a746` (5 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebdce7` | `[%s][d]===set_pcm_buffer` | `0x6366a774` | `0x6366a77a` | `0x6366a792` |
| `0x63ec364b` | `[%s][d]pcmBuffAdr            =0x%08X` | `0x6366a7aa` | `0x6366a7b4` | `0x6366a7c8` |
| `0x63ec3670` | `[%s][d]pcmBuffSize           =0x%08X` | `0x6366a7e0` | `0x6366a7ea` | `0x6366a7fe` |
| `0x63ec3695` | `[%s][d]m_pcm_buff_offset     =0x%08X` | `0x6366a816` | `0x6366a820` | `0x6366a838` |
| `0x63ec36ba` | `[%s][d]pcm_buff_start_address=0x%08X` | `0x6366a852` | `0x6366a85c` | `0x6366a870` |

Read: set_pcm_buffer: [d] '===set_pcm_buffer' header, pcmBuffAdr (r5+0xc), pcmBuffSize (r5+0x10), m_pcm_buff_offset (r6+0x8c), pcm_buff_start_address (=r2+r3); level r1=0x57, r2=2, r3=2. Then memset 0x63ac8054(&sp+0x20,0,0x18), 0x63c33d12, 0x63c34f68.

### `0x6366a8de` (1 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ec36df` | `[%s][d]BUFF_INFO(pcmWp=0x%08X,esRp=0x%08X,augiRnum=0x%08X) at output_audio::add_audio_frame()` | `0x6366a912` | `0x6366a916` | `0x6366a936` |

Read: Single [d]BUFF_INFO log at output_audio::add_audio_frame; LDR/ADD pair then logger 0x63d6c784 after lock calls 0x639e2ac4 and 0x63c277ea.

### `0x6366aa88` (1 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ec377b` | `[d]stop:m_prev_audio_sample, new_prev_audio_sample(pts)= 0x%llx, 0x%llx(0x%llx)` | `0x6366aaf2` | `0x6366aaf4` | `0x6366ab0c` |

Read: Single [d]stop log for m_prev/new_prev_audio_sample PTS; one [d] site among many mutex/logger blocks.

### `0x6366af90` (5 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ec3902` | `[%s][d]set_video_pts_info` | `0x6366afc6` | `0x6366afcc` | `0x6366afe6` |
| `0x63ec391c` | `[%s][d]start_pts=%llx` | `0x6366affe` | `0x6366b004` | `0x6366b022` |
| `0x63ec3932` | `[%s][d]display_start_pts=0x%llX` | `0x6366b03a` | `0x6366b042` | `0x6366b05a` |
| `0x63ec3952` | `[%s][d]frame_rate       =0x%02X` | `0x6366b072` | `0x6366b07a` | `0x6366b092` |
| `0x63ec3972` | `[%s][d]scan_mode        =0x%02X` | `0x6366b0aa` | `0x6366b0b2` | `0x6366b0ca` |

Read: Five sequential [d] logs (set_video_pts_info, start_pts, display_start_pts, frame_rate, scan_mode), each with its own pool word; logger 0x63d6c784 with r2=r4=2.

### `0x6366b52c` (1 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ec3a7d` | `[d]pause:m_prev_audio_sample=%llu, new_prev_audio_sample=%llu(pts=%llu)` | `0x6366b61c` | `0x6366b624` | `0x6366b64c` |

Read: Single [d]pause log for m_prev/new_prev_audio_sample and pts; one [d] site in a 1568-byte function.

### `0x6366be04` (3 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ec3bcb` | `[d]discard:pre:v_pts=%llu, a_pts=%llu, new_a_pts=%llu` | `0x6366be68` | `0x6366be6c` | `0x6366be96` |
| `0x63ec3c01` | `[d]lead_v_num=0x%06X(=%u)` | `0x6366bef8` | `0x6366bf00` | `0x6366bf16` |
| `0x63ec3c1b` | `[d]discard:v_pts=%llu, a_pts=%llu, new_a_pts=%llu` | `0x6366bf5a` | `0x6366bf60` | `0x6366bf82` |

Read: Three [d]discard diagnostics: discard:pre, lead_v_num, discard; logger 0x63d6c784 each.

### `0x6366c06c` (1 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ec3cbf` | `[d]release:m_prev_audio_sample=0x%08llX, new_prev_audio_sample=%08llX(pts=%08llX)` | `0x6366c18e` | `0x6366c194` | `0x6366c1bc` |

Read: Single [d]release log for m_prev/new_prev_audio_sample and pts; logger 0x63d6c784.

### `0x6366c58c` (1 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ec40d6` | `[%s][d][history] %llu, %llu, %u, %u, %llu, %llu, %u, %u, %u` | `0x6366c93a` | `0x6366c93e` | `0x6366c988` |

Read: Single [%s][d][history] nine-value history log; logger 0x63d6c784 called with r2=0xb.

### `0x636731ac` (1 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ec4bc4` | `[%s][d]get_front_picture_pts=0x%llX` | `0x636732aa` | `0x636732ac` | `0x636732c6` |

Read: Computes r7=r0+0x90530 then structure base [r4+0xb8]+0x424*[r0+4]; calls 0x63672ee4. If [r7+0x12b]!=0 it forwards [r7+0x12c]/[r7+0x130] through 0x63c4ab20/0x63d6c5f2 and stores the 64-bit result to [r5]; on the zero branch it stores 0 and emits the [d] get_front_picture_pts log at line 0x17a.

### `0x636741ac` (2 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ec5119` | `[%s][d]pts=0x%08llX` | `0x6367453c` | `0x63674540` | `0x63674566` |
| `0x63ec5160` | `[%s][d]yc_create_start_time=0x%06X` | `0x636745f2` | `0x636745fc` | `0x63674610` |

Read: Large timing/point sampling routine. The 'pts' site at 0x6367453c logs a 64-bit pts value (ldrd from [sp,#0x58]) after calls to 0x63673cb0/0x63673e10 at line 0x31c; the 'yc_create_start_time' site at 0x636745f2 logs sl at line 0x31f with level 9 and a 9-byte format.

### `0x6367b434` (3 sites)

| String | Text | LDR | ADD | BL |
| --- | --- | --- | --- | --- |
| `0x63ebf137` | `[%s][d]a_latency.a_lead_vfc        :%x` | `0x6367b60c` | `0x6367b614` | `0x6367b628` |
| `0x63ebf15e` | `[%s][d]a_latency.trans_start_vfc   :%x` | `0x6367b642` | `0x6367b64a` | `0x6367b65e` |
| `0x63ebf185` | `[%s][d]a_latency.lpcm_rp_update_vfc:%x` | `0x6367b678` | `0x6367b680` | `0x6367b694` |

Read: Audio latency dump block. r6 is set to 2 at 0x6367b448, so all three [d] latency logs use level 2 with r3=3; lines run sequentially 0x59b/0x59c/0x59d for a_latency.a_lead_vfc, a_latency.trans_start_vfc and a_latency.lpcm_rp_update_vfc, each logging one %x from [sp,#0x24/0x28/0x2c].

## Orphans (no static reference)

These five strings have no code reference: no aligned 32-bit data word and no full-text Thumb `LDR`+`ADD rd,pc` target equals the string VA (0/0 each, independently re-scanned). They are the discarded BGM `discard` family; they remain documented but are not counted as consumers.

| String | Text | Aligned word refs | Text-scan refs |
| --- | --- | ---: | ---: |
| `0x63ebe446` | `[d]discard:pre:v_pts, a_pts, new_a_pts= %llx, %llx, %llx` | 0 | 0 |
| `0x63ebe47f` | `[d]lead_v_num=%x` | 0 | 0 |
| `0x63ebe490` | `[d]discard:v_pts, a_pts, new_a_pts= %llx, %llx, %llx` | 0 | 0 |
| `0x63ebe4c5` | `[%s][d]MSG_AVC_DEC_AUDIO_DISCARD_SAMPLE` | 0 | 0 |
| `0x63ebe504` | `[%s][d]discardSample=0x%llx` | 0 | 0 |

## Verification

| Worker | Function work-shard | Sites | Independent verifier | Result |
| --- | --- | ---: | --- | --- |
| W1 | `0x6364bb7c 0x636509d4 0x63650ca4 0x636510fc 0x6365134c 0x63651ab4 0x63651b80 0x63654204` | 23 | `d-w1-verify.json` | PASS |
| W2 | `0x63658778 0x6365b894 0x6365c580 0x6365fde4 0x6366a4c4 0x6366a746` | 23 | `d-w2-verify.json` | PASS |
| W3 | `0x6366a8de 0x6366aa88 0x6366af90 0x6366b52c 0x6366be04 0x6366c06c 0x6366c58c` | 13 | `d-w3-verify.json` | PASS |
| W4 | `0x636731ac 0x636741ac 0x6367b434` + orphans | 6 | `d-w4-verify.json` | PASS |

All 65 sites reproduce `target == indexed [d] string VA`; every `LDR` lies inside its cited function extent; the following branch is `BL 0x63d6c784` at every site; no site was invented and no tracked file was modified by a worker.

