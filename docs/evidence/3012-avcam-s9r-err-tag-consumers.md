# E3012 - S9R `ERR` tag consumers on `dd8f8d0c`

2026-11-30. Offline static analysis of the packaged ILCE-6400 2.00 updater. No
camera, USB or network. Input `artifacts/qemu-a6400/inputs-a/av-cam.bin`,
16,803,048 bytes, base `0x635c6000`, SHA-256
`dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209`. Index
`loop/scratch/avcam-map/avcam_map.sqlite` (image SHA in `meta`). capstone 5.0.7.

This record changes shard `S9R_residue` item `ERR` from `LOCATED` to
`DECOMPILED`. It does **not** claim `SPEC_READY`: `firmware/` is absent in this
checkout, so no linked Unicorn replay was possible. `DECOMPILED` here means every
tagged string's static reference site and enclosing consumer body were decoded
from the raw image, and every cited branch target was re-disassembled.

## Method

1. The `ERR` string set is exactly the 191 `string_tag` rows with `tag = 'ERR'`
   (SVAs `0x63e9b279..0x63f7bcd5`). The set was split into four disjoint half-open
   SVA shards (48/48/48/47) so no two workers wrote the same file.
2. A boundary-free raw Thumb census decodes every even halfword in
   `[0x635c6000,0x63de6000)`. Each 16-bit `LDR Rt,[pc,#imm]` (`0x48xx`) and
   32-bit `LDR.W` literal is paired with the next same-`Rt` `ADD Rd,pc`
   (`0x44xx` high-register form, or an `ADD.W` PC form) within 48 bytes. The pool
   word is `W` at `((LDR+4)&~3)+imm` (or the `.W` offset); the target is
   `W + (ADD+4)` with the `ADD` PC operand **not** rounded down. Plain absolute
   pool words equal to a string VA are also counted.
3. The census is unioned with the index `string_ref` rows for the same strings and
   deduplicated by `(function_va, site_va)`. A site outside every `function` row is
   rejected; the enclosing function is `max(function.va) <= site < va+size`.
4. Each accepted site was re-disassembled with capstone to confirm the literal
   load, the `ADD`, the exact resolved string VA, and the next direct branch after
   the `ADD`. Only instructions and bytes are reported; no runtime field value is
   invented.
5. A string with no reference after the full census is recorded as an orphan with
   negative evidence (aligned words, unaligned words, PIC sites, index rows).

## Summary

| Metric | Value |
| --- | ---: |
| Indexed `ERR` strings | 191 |
| Strings with a verified static consumer | 190 |
| Orphan strings (no static reference) | 1 |
| Verified `LDR`/`LDR.W` + `ADD(PC)` sites | 202 |
| Consumer functions | 135 |
| Consumer function range | `0x635e7800..0x63a9fa70` |
| Index `string_ref` rows (via `base`) | 96 over 93 strings |
| Index rows rejected as false positives | 1 (`0x635ea870`) |

The index is incomplete for this tag: 106 of the 202 accepted sites are absent from
`string_ref` and were found only by the raw census. The one rejected index row
`0x635ea870` decodes as `adds r4, r0, #2` inside a literal pool, not as a
literal-load/`ADD` site; the same string `0x63e9c4ae` is genuinely referenced from
`0x635ea822` and `0x635ea846`.

## Prefix families

| Prefix | Strings |
| --- | ---: |
| `[ADF]` | 71 |
| `[SFRS]` | 71 |
| `[CDiag CdCtrlCore]` | 11 |
| `[ERR]` | 9 |
| `[SFR]` | 9 |
| `[SFRA]` | 4 |
| `[TCUB]` | 4 |
| `[CDiag CdMsgIf]` | 2 |
| `[CODEC V   ]` | 2 |
| `(no-bracket)` | 1 |
| `[ABB]` | 1 |
| `[CDiag CdCtrlIf]` | 1 |
| `[CDiag CdMemDec]` | 1 |
| `[CDiag CdMemEnc]` | 1 |
| `[CDiag CdMemMgr]` | 1 |
| `[SYSV]` | 1 |
| `[VEF]` | 1 |

## Branch target after the string `ADD`

| Target | Sites | Role |
| --- | ---: | --- |
| `0x63c26e94` | 178 | variadic no-op sink; also the sink for S9R small tags and VEF (E3007/E3008) |
| `0x6363e408` | 18 | ADF error-path logger reached from `0x6363b058`/`0x6363b3a0`/`0x6363b3e8`/`0x6363bf1c`/`0x6363d170`/`0x6363d388`/`0x6363d938`/`0x6363dc6c`/`0x6363dcba` |
| `0x63a93b68` | 3 | SFRS close-helper branch from `0x63a93b4c` |
| `0x63d6c784` | 2 | the `[d]` tag variadic logger wrapper reached from `0x63682e3a` (cross-tag) |
| `0x63a0f888` | 1 | CDiag packet builder branch from `0x63a0f830` |

## Per-string sites

Every row lists the enclosing function / reference site, the verified pool word and
`ADD` address, and the next direct branch target. `W + (ADD+4) == string_va` for all
202 rows.

| String | Text | Consumer sites |
| --- | --- | --- |
| `0x63e9b279` | [ADF][ERR]AdfInputProMsgSetAgcLink::ConvProAgcLinkBiz2Avio err %x | `0x635e7800`/`0x635e780a` (W `0x8b3a67`, ADD `0x635e780e`) -> `0x63c26e94` |
| `0x63e9b34c` | [ADF][ERR]AdfInputProMsgSetChSource::ConvProChSourceBiz2Avio err %x | `0x635e7a44`/`0x635e7a62` (W `0x8b38e2`, ADD `0x635e7a66`) -> `0x63c26e94` |
| `0x63e9b515` | [ADF][ERR]AdfInputProMsgSetInputTrim::ConvProInputTrimChBiz2Avio err %x | `0x635e8056`/`0x635e8066` (W `0x8b34a7`, ADD `0x635e806a`) -> `0x63c26e94` |
| `0x63e9b55d` | [ADF][ERR]AdfInputProMsgSetInputTrim::ConvProInputTrimBiz2Avio err %x | `0x635e8092`/`0x635e80be` (W `0x8b3497`, ADD `0x635e80c2`) -> `0x63c26e94` |
| `0x63e9b5f0` | [ADF][ERR]AdfInputProMsgSetInputType::ConvProInputTypeChBiz2Avio err %x | `0x635e82aa`/`0x635e82ba` (W `0x8b332e`, ADD `0x635e82be`) -> `0x63c26e94` |
| `0x63e9b638` | [ADF][ERR]AdfInputProMsgSetInputType::ConvProInputType2Avio err %x | `0x635e82e6`/`0x635e82f6` (W `0x8b333a`, ADD `0x635e82fa`) -> `0x63c26e94` |
| `0x63e9b77a` | [ADF][ERR]AdfInputProMsgSetChSource::ConvProRecLevelLimitterChBiz2Avio err %x | `0x635e87f2`/`0x635e8808` (W `0x8b2f6a`, ADD `0x635e880c`) -> `0x63c26e94` |
| `0x63e9b7c8` | [ADF][ERR]AdfInputProMsgSetRecLevelLimitter::ConvProRecLevelLimitterBiz2Avio err %x | `0x635e8834`/`0x635e883e` (W `0x8b2f82`, ADD `0x635e8842`) -> `0x63c26e94` |
| `0x63e9b875` | [ADF][ERR]AdfInputProMsgSetChSource::ConvProRecLevelModeChBiz2Avio err %x | `0x635e8a2a`/`0x635e8a3a` (W `0x8b2e33`, ADD `0x635e8a3e`) -> `0x63c26e94` |
| `0x63e9b8bf` | [ADF][ERR]AdfInputProMsgSetRecLevelMode::ConvProRecLevelModeBiz2Avio err %x | `0x635e8a64`/`0x635e8a6e` (W `0x8b2e49`, ADD `0x635e8a72`) -> `0x63c26e94` |
| `0x63e9b928` | [ADF][ERR]AdfInputProMsgSetShoeMic::ConvProShoeMicBiz2Avio err %x | `0x635e8b50`/`0x635e8b5a` (W `0x8b2dc6`, ADD `0x635e8b5e`) -> `0x63c26e94` |
| `0x63e9ba76` | [ADF][ERR]PRO_SET_SHOE_MIC GetFifoInfo No Msg! | `0x635e8e18`/`0x635e8e42` (W `0x8b2c2e`, ADD `0x635e8e44`) -> `0x63c26e94` |
| `0x63e9beee` | [ADF][ERR]AdfSetSourceCtrl::SetAvioHdmiInputState() avioErr = %x | `0x635e9faa`/`0x635e9fec` (W `0x8b1efa`, ADD `0x635e9ff0`) -> `0x63c26e94` |
| `0x63e9bf60` | [ADF][ERR]AdfSetSourceCtrl::SetAvioReset() avioErr = %x | `0x635ea01a`/`0x635ea066` (W `0x8b1ef2`, ADD `0x635ea06a`) -> `0x63c26e94` |
| `0x63e9bf98` | [ADF][ERR]AdfSetSourceCtrl_SetAvioFreq() freq = %x | `0x635ea09e`/`0x635ea0b2` (W `0x8b1ede`, ADD `0x635ea0b6`) -> `0x63c26e94` |
| `0x63e9bffe` | [ADF][ERR]AdfSetSourceCtrl::SetAvioFreq() avioErr = %x | `0x635ea09e`/`0x635ea10a` (W `0x8b1eec`, ADD `0x635ea10e`) -> `0x63c26e94` |
| `0x63e9c07f` | [ADF][ERR]AdfSetSourceCtrl_SetTokiCompAdf | `0x635ea184`/`0x635ea18e` (W `0x8b1eeb`, ADD `0x635ea190`) -> `0x63c26e94` |
| `0x63e9c23b` | [ADF][ERR]AdfSetSourceCtrl::GetEntryHdmiAudioPin() err = %x | `0x635ea2c4`/`0x635ea30a` (W `0x8b1f29`, ADD `0x635ea30e`) -> `0x63c26e94` |
| `0x63e9c356` | [ADF][ERR]AdfSetSourceCtrl::(sysV)-&gt;CheckTokiComp m_syncVcntLimit OVER | `0x635ea598`/`0x635ea60c` (W `0x8b1d44`, ADD `0x635ea60e`) -> `0x63c26e94` |
| `0x63e9c3e8` | [ADF][ERR]AdfSetSourceCtrl::(sysV)-&gt;CheckTokiComp m_state = %x | `0x635ea598`/`0x635ea672` (W `0x8b1d70`, ADD `0x635ea674`) -> `0x63c26e94` |
| `0x63e9c4ae` | [ADF][ERR]AdfSetSourceCtrl::Execute() source=%x, err=%x | `0x635ea7ee`/`0x635ea822` (W `0x8b1c84`, ADD `0x635ea826`) -> `0x63c26e94`<br>`0x635ea7ee`/`0x635ea846` (W `0x8b1c60`, ADD `0x635ea84a`) -> `0x63c26e94` |
| `0x63e9c6ef` | [ADF][ERR]AdfOutputProMsgSetHpMonitor::ConvProMonitorSelectBiz2Avio err %x | `0x635eb482`/`0x635eb494` (W `0x8b1255`, ADD `0x635eb496`) -> `0x63c26e94` |
| `0x63e9c783` | [ADF][ERR]AdfOutputProMsgSetHpOut::ConvProMonitorOutBiz2Avio err %x | `0x635eb66c`/`0x635eb676` (W `0x8b1105`, ADD `0x635eb67a`) -> `0x63c26e94` |
| `0x63e9cc08` | [ADF][ERR]GET_FUNC SetApiFunc msgId=%x, err=%x | `0x635ec3a8`/`0x635ec4a0` (W `0x8b075e`, ADD `0x635ec4a6`) -> `0x63c26e94`<br>`0x635ec3a8`/`0x635ec4aa` (W `0x8b0756`, ADD `0x635ec4ae`) -> `0x63c26e94` |
| `0x63e9cfc7` | [ADF][ERR] SET EXTERNAL_CODEC_MGR ExecuteComp err | `0x635eceb8`/`0x635ecf06` (W `0x8b00bb`, ADD `0x635ecf08`) -> `0x63c26e94` |
| `0x63e9cff9` | [ADF][ERR] ProcMsgSetExternalCodecMgr::SetExternalCodecState %x, %x | `0x635ecf4e`/`0x635ecf5e` (W `0x8b0093`, ADD `0x635ecf62`) -> `0x63c26e94` |
| `0x63e9d079` | [ADF][ERR] ProcMsgSetExternalCodecMgr::CalcDataStartAddr %x, %x | `0x635ed018`/`0x635ed04c` (W `0x8b0023`, ADD `0x635ed052`) -> `0x63c26e94` |
| `0x63e9d0f2` | [ADF][ERR] ProcMsgSetExternalCodecMgr::SetAipExtCodecStateStop err %x, %x | `0x635ed078`/`0x635ed0d6` (W `0x8b0012`, ADD `0x635ed0dc`) -> `0x63c26e94` |
| `0x63e9d1bb` | [ADF][ERR] ProcMsgSetExternalCodecMgr::SetAipExtCodecStateStart err %x, %x | `0x635ed144`/`0x635ed1f0` (W `0x8affc1`, ADD `0x635ed1f6`) -> `0x63c26e94` |
| `0x63e9d206` | [ADF][ERR] ProcMsgSetExternalCodecMgr::SetAipExtCodec SAME STATE %x,%x | `0x635ed224`/`0x635ed23e` (W `0x8affc2`, ADD `0x635ed240`) -> `0x63c26e94` |
| `0x63e9d24d` | [ADF][ERR] ProcMsgSetExternalCodecMgr::SetAipExtCodec %x | `0x635ed224`/`0x635ed27e` (W `0x8affc7`, ADD `0x635ed282`) -> `0x63c26e94` |
| `0x63e9d853` | [ADF][ERR]PROC_MSG_SET_MIX_RATIO err=%x | `0x635eeb08`/`0x635eeb50` (W `0x8aecfb`, ADD `0x635eeb54`) -> `0x63c26e94` |
| `0x63e9dfaf` | [ADF][ERR] ProcMsgSetPathSequencerIoy011::vsyncExe %x | `0x635f2c0c`/`0x635f2ca2` (W `0x8ab305`, ADD `0x635f2ca6`) -> `0x63c26e94` |
| `0x63e9eb62` | [ADF][ERR]ProcMsgSetZoomNrEeProc::ExecGard config ERR %x, %x | `0x635f8780`/`0x635f87a4` (W `0x8a63b4`, ADD `0x635f87aa`) -> `0x63c26e94` |
| `0x63e9ebd2` | [ADF][ERR] ProcMsgSetZoomNrEeProc::SetConfig %x | `0x635f8ae8`/`0x635f8b36` (W `0x8a6096`, ADD `0x635f8b38`) -> `0x63c26e94`<br>`0x635f8ae8`/`0x635f8b92` (W `0x8a603a`, ADD `0x635f8b94`) -> `0x63c26e94` |
| `0x63ea0905` | [ADF][ERR]ProcBuffMgrWrite::StartNew2Comp err2 %x | `0x636000c8`/`0x63600118` (W `0x8a07e5`, ADD `0x6360011c`) -> `0x63c26e94` |
| `0x63ea0edd` | [ADF][ERR]LimitTransSize60Hz %x | `0x636009e8`/`0x63600a22` (W `0x8a04b5`, ADD `0x63600a24`) -> `0x63c26e94` |
| `0x63ea0efd` | [ADF][ERR]LimitTransSize48Hz %x | `0x63600a34`/`0x63600a6e` (W `0x8a0489`, ADD `0x63600a70`) -> `0x63c26e94` |
| `0x63ea0f1d` | [ADF][ERR]LimitTransSize50Hz %x | `0x63600a80`/`0x63600aba` (W `0x8a045d`, ADD `0x63600abc`) -> `0x63c26e94` |
| `0x63ea0fae` | [ADF][ERR]YC RCVED SERIES VFC! lastVfc = %x, nowVfc=%x | `0x63600b6c`/`0x63600b88` (W `0x8a0420`, ADD `0x63600b8a`) -> `0x63c26e94` |
| `0x63ea1005` | [ADF][ERR]UpdateCurSampleByte %x | `0x63600c0c`/`0x63600c2c` (W `0x8a03d3`, ADD `0x63600c2e`) -> `0x63c26e94` |
| `0x63ea2b89` | [ADF][ERR] ProcPinDecoderExtCodec::CheckNextState decoderState = %x | `0x63602eb2`/`0x63602ee4` (W `0x89fc9d`, ADD `0x63602ee8`) -> `0x63c26e94` |
| `0x63ea2bcd` | [ADF][ERR] ProcPinDecoderExtCodec::CheckLastState IMMEDIATE_START | `0x63602f08`/`0x63602f28` (W `0x89fc9f`, ADD `0x63602f2a`) -> `0x63c26e94` |
| `0x63ea2c0f` | [ADF][ERR] ProcPinDecoderExtCodec::ClearStockedAudioEntry err = %x | `0x63602f60`/`0x63602f70` (W `0x89fc97`, ADD `0x63602f74`) -> `0x63c26e94` |
| `0x63ea2c52` | [ADF][ERR] ProcPinDecoderExtCodec::SetCmdExec err = %x | `0x63602f98`/`0x63602fd6` (W `0x89fc74`, ADD `0x63602fda`) -> `0x63c26e94` |
| `0x63ea2c89` | [ADF][ERR] ProcPinDecoderExtCodec::SysvExecExtCodec nextState = %x | `0x63603000`/`0x63603060` (W `0x89fc23`, ADD `0x63603062`) -> `0x63c26e94` |
| `0x63ea2ccc` | [ADF][ERR] ProcPinDecoderExtCodec::GetStockedAudioEntry pinStockerErr = %x | `0x636030a4`/`0x636030c8` (W `0x89fbfc`, ADD `0x636030cc`) -> `0x63c26e94` |
| `0x63ea2d54` | [ADF][ERR] ProcPinDecoderExtCodec::ClearStockedAudio0Entry Clear(FREE) err = %x | `0x63603180`/`0x63603208` (W `0x89fb44`, ADD `0x6360320c`) -> `0x63c26e94` |
| `0x63ea2da4` | [ADF][ERR] ProcPinDecoderExtCodec::ClearStockedAudio0Entry not match transStartTimingVfc = %x | `0x63603180`/`0x63603220` (W `0x0089fb7c`, ADD `0x63603224`) -> `0x63c26e94` |
| `0x63ea2e02` | [ADF][ERR] ProcPinDecoderExtCodec::ClearStockedAudio0Entry Get err = %x | `0x63603180`/`0x63603238` (W `0x0089fbc2`, ADD `0x6360323c`) -> `0x63c26e94` |
| `0x63ea2e4a` | [ADF][ERR] ProcPinDecoderExtCodec::ClearInvalidPin Get err = %x | `0x63603278`/`0x636032c0` (W `0x0089fb82`, ADD `0x636032c4`) -> `0x63c26e94` |
| `0x63ea60b1` | [ADF][ERR]This func must be overrided!!! @ ProcTimeKeeperBase::InitDownConv | `0x63607f34`/`0x63607f38` (W `0x0089e171`, ADD `0x63607f3c`) -> `0x63c26e94` |
| `0x63ea60fd` | [ADF][ERR] ProcTimeKeeperExtCodec::ClearStockedExecCmd err %x | `0x6360808c`/`0x6360809c` (W `0x0089e059`, ADD `0x636080a0`) -> `0x63c26e94` |
| `0x63ea613b` | [ADF][ERR] ProcTimeKeeperExtCodec::CmdExec %x | `0x636080c4`/`0x636080f4` (W `0x0089e041`, ADD `0x636080f6`) -> `0x63c26e94` |
| `0x63ea6169` | [ADF][ERR] ProcTimeKeeperExtCodec::ExecPastTime NG %x %x | `0x6360811c`/`0x6360812e` (W `0x0089e031`, ADD `0x63608134`) -> `0x63c26e94` |
| `0x63ea61a2` | [ADF][ERR] ProcTimeKeeperExtCodec::ExecFixedTime NG %x %x | `0x63608160`/`0x6360816e` (W `0x0089e02a`, ADD `0x63608174`) -> `0x63c26e94` |
| `0x63ea61dc` | [ADF][ERR] ProcTimeKeeperExtCodec::GetStockedExecCmd err %x, %x | `0x636081b8`/`0x636081dc` (W `0x0089dff6`, ADD `0x636081e2`) -> `0x63c26e94` |
| `0x63ea621c` | [ADF][ERR] ProcTimeKeeperExtCodec::SysvExecute Stock Error %x | `0x63608204`/`0x6360826e` (W `0x0089dfa6`, ADD `0x63608272`) -> `0x63c26e94` |
| `0x63ea625a` | [ADF][ERR] ProcTimeKeeperExtCodec CheckExecTimeErr %x | `0x63608204`/`0x636082b8` (W `0x0089df9a`, ADD `0x636082bc`) -> `0x63c26e94` |
| `0x63eaaef3` | [ADF][ERR]MSGQ::Set err %x | `0x6360f560`/`0x6360f58c` (W `0x0089b95f`, ADD `0x6360f590`) -> `0x63c26e94` |
| `0x63eaaf34` | [ADF][ERR]MSGQ::Get m_msgqCount minus! | `0x6360f60c`/`0x6360f626` (W `0x0089b908`, ADD `0x6360f628`) -> `0x63c26e94` |
| `0x63eaaf75` | [ADF][ERR]MSGQ::Get GetMsg Err %x | `0x6360f60c`/`0x6360f694` (W `0x0089b8db`, ADD `0x6360f696`) -> `0x63c26e94` |
| `0x63eaaf97` | [ADF][ERR]MSGQ::Get ReceiveASync Err %x | `0x6360f60c`/`0x6360f6bc` (W `0x0089b8d5`, ADD `0x6360f6be`) -> `0x63c26e94` |
| `0x63eaafd7` | [ADF][ERR]AdfMsgq::ClearAll MSG Get Err %X | `0x6360f720`/`0x6360f752` (W `0x0089b87f`, ADD `0x6360f754`) -> `0x63c26e94` |
| `0x63eab05e` | [ADF][ERR]MSGQ SendImmediateComp MsgId No Hit, msgId:%X, replyId:%X | `0x6360f770`/`0x6360f8fc` (W `0x0089b758`, ADD `0x6360f902`) -> `0x63c26e94` |
| `0x63eab0c7` | [ADF][ERR]MSGQ ClearAllComp Err %X | `0x6360f9c0`/`0x6360faaa` (W `0x0089b615`, ADD `0x6360faae`) -> `0x63c26e94` |
| `0x63eac4d8` | [ADF][ERR]SHOE_PW ExecReserveCallBack No Msg! | `0x63613428`/`0x63613462` (W `0x00899070`, ADD `0x63613464`) -> `0x63c26e94` |
| `0x63eacb70` | [ADF][SYSND][ERR]OSAL_ALLOC_TIMER err %x | `0x63615090`/`0x63615204` (W `0x00897964`, ADD `0x63615208`) -> `0x63c26e94` |
| `0x63eacdd5` | [ADF][ERR] STATE_CONT: %d | `0x6361556c`/`0x6361566a` (W `0x00897763`, ADD `0x6361566e`) -> `0x63c26e94` |
| `0x63eaced8` | [ADF][SYSND][ERR]OSAL_SET_TIMER err %x | `0x636157b8`/`0x6361587c` (W `0x00897654`, ADD `0x63615880`) -> `0x63c26e94` |
| `0x63ead0b2` | [ADF][SYSND][ERR] REQ PinExe: GetEntry Err %x | `0x636163a4`/`0x636163f8` (W `0x00896cb2`, ADD `0x636163fc`) -> `0x63c26e94` |
| `0x63eb3ff5` | [CDiag CdCtrlCore] [ERR]clkctrl_close_clk err=0x%08X | `0x6363b058`/`0x6363b084` (W `0x00878f67`, ADD `0x6363b08a`) -> `0x6363e408` |
| `0x63eb4247` | [CDiag CdCtrlCore] [ERR]UnReg SysV | `0x6363b3a0`/`0x6363b3c0` (W `0x00878e7d`, ADD `0x6363b3c6`) -> `0x6363e408`<br>`0x6363b3e8`/`0x6363b56e` (W `0x00878ccf`, ADD `0x6363b574`) -> `0x6363e408` |
| `0x63eb426a` | [CDiag CdCtrlCore] [ERR]ClkState IDLE-&gt;REOPEN | `0x6363b3e8`/`0x6363b41e` (W `0x00878e42`, ADD `0x6363b424`) -> `0x6363e408` |
| `0x63eb4298` | [CDiag CdCtrlCore] [ERR]ClkState IDLE-&gt;OPEN | `0x6363b3e8`/`0x6363b43c` (W `0x00878e52`, ADD `0x6363b442`) -> `0x6363e408` |
| `0x63eb42c4` | [CDiag CdCtrlCore] [ERR]ClkState OPEN-&gt;CHANGING | `0x6363b3e8`/`0x6363b47a` (W `0x00878e40`, ADD `0x6363b480`) -> `0x6363e408` |
| `0x63eb42f4` | [CDiag CdCtrlCore] [ERR]ClkState CHANGING-&gt;CHANGED | `0x6363b3e8`/`0x6363b4a6` (W `0x00878e44`, ADD `0x6363b4ac`) -> `0x6363e408` |
| `0x63eb4327` | [CDiag CdCtrlCore] [ERR]ClkState CHANGED-&gt;CLOSE | `0x6363b3e8`/`0x6363b4d0` (W `0x00878e4d`, ADD `0x6363b4d6`) -> `0x6363e408` |
| `0x63eb4357` | [CDiag CdCtrlCore] [ERR]ClkType [%d] : OK | `0x6363b3e8`/`0x6363b510` (W `0x00878e41`, ADD `0x6363b512`) -> `0x6363e408` |
| `0x63eb4381` | [CDiag CdCtrlCore] [ERR]ClkState CLOSE-&gt;IDLE | `0x6363b3e8`/`0x6363b51c` (W `0x00878e5b`, ADD `0x6363b522`) -> `0x6363e408` |
| `0x63eb43ae` | [CDiag CdCtrlCore] [ERR]ClkState CLOSE-&gt;REOPEN | `0x6363b3e8`/`0x6363b52e` (W `0x00878e76`, ADD `0x6363b534`) -> `0x6363e408` |
| `0x63eb43dd` | [CDiag CdCtrlCore] [ERR]clkctrl_open_clk failed.err=0x%08X | `0x6363b3e8`/`0x6363b558` (W `0x00878e7b`, ADD `0x6363b55e`) -> `0x6363e408` |
| `0x63eb4aca` | [CDiag CdCtrlIf] [ERR]SEND MSG EXEC CMD err[0x%04X] cmd[0x%02x] mode[%d] func[%d] prm[%d] | `0x6363bf1c`/`0x6363bf6e` (W `0x00878b56`, ADD `0x6363bf70`) -> `0x6363e408` |
| `0x63eb52e7` | [CDiag CdMemDec][ERR]Exec ConfirmSetDataArea | `0x6363d170`/`0x6363d178` (W `0x00878165`, ADD `0x6363d17e`) -> `0x6363e408` |
| `0x63eb54d5` | [CDiag CdMemEnc][ERR][MC:%d]Exec ConfirmSetDataArea | `0x6363d388`/`0x6363d398` (W `0x00878133`, ADD `0x6363d39e`) -> `0x6363e408` |
| `0x63eb5aaa` | [CDiag CdMemMgr][ERR]Memory Share ERR!! idx[%d] | `0x6363d938`/`0x6363d9a2` (W `0x008780fe`, ADD `0x6363d9a8`) -> `0x6363e408` |
| `0x63eb5d1e` | [CDiag CdMsgIf] [ERR]reg cb err!! [0x%08X] | `0x6363dc6c`/`0x6363dc96` (W `0x0087807e`, ADD `0x6363dc9c`) -> `0x6363e408` |
| `0x63eb5d6e` | [CDiag CdMsgIf] [ERR]unreg cb err!! [0x%08X] | `0x6363dcba`/`0x6363dce2` (W `0x00878082`, ADD `0x6363dce8`) -> `0x6363e408` |
| `0x63ebbfae` | [ERR][MCSENS][CTRLCORE]p_prm is NULL file[%s] func[%s] line[%d] | `0x63648cdc`/`0x63648ce0` (W `0x008732c2`, ADD `0x63648ce8`) -> `0x63c26e94`<br>`0x63648d1c`/`0x63648d20` (W `0x00873282`, ADD `0x63648d28`) -> `0x63c26e94` |
| `0x63ec785b` | [CODEC V   ][ERR]qos picture quality error.  | `0x63682e3a`/`0x63682ec0` (W `0x00844995`, ADD `0x63682ec2`) -> `0x63d6c784` |
| `0x63ec7888` | [CODEC V   ][ERR]picture quality error.  | `0x63682e3a`/`0x6368309e` (W `0x008447e0`, ADD `0x636830a4`) -> `0x63d6c784` |
| `0x63ee6e87` | DEBUG:[INT SYS HS]:[ERR]int_syshs: osal_free_msg %x | `0x636e6d18`/`0x636e6d56` (W `0x0080012b`, ADD `0x636e6d58`) -> `0x63c26e94` |
| `0x63ee717b` | [SYSV][ERR] osal_rcv_msg %x | `0x636e75cc`/`0x636e7614` (W `0x007ffb61`, ADD `0x636e7616`) -> `0x63c26e94` |
| `0x63ee8bd0` | [TCUB][RG][ERR]RegeneHandlerErrImpl::Print: handlerNo:%x | `0x63702e90`/`0x63702e94` (W `0x007e5d34`, ADD `0x63702e98`) -> `0x63c26e94` |
| `0x63ee8c09` | [TCUB][RG][ERR]RegeneHandlerErrImpl::SetTcParameters: handlerNo:%x | `0x63702ea8`/`0x63702eac` (W `0x007e5d55`, ADD `0x63702eb0`) -> `0x63c26e94` |
| `0x63ee8c4c` | [TCUB][RG][ERR]RegeneHandlerErrImpl::GetTcParameters: handlerNo:%x | `0x63702ec0`/`0x63702ec4` (W `0x007e5d80`, ADD `0x63702ec8`) -> `0x63c26e94` |
| `0x63ee8c8f` | [TCUB][RG][ERR]FULL REGENE TABLE! %x | `0x63702ed8`/`0x63702eee` (W `0x7e5d9d`, ADD `0x63702eee`) -> `0x63c26e94` |
| `0x63efc720` | [VEF][ERR] VefVfxEffectDrvAccessor::Exec err %d |  |
| `0x63f6cc87` | [ABB][RSW][ERR][SetRswConfigExecGard] Err Param | `0x639f7f4a`/`0x639f7f6e` (W `0x574d15`, ADD `0x639f7f6e`) -> `0x63c26e94` |
| `0x63f7066d` | [ERR][CDIAG][CTRLCORE]p_prm is NULL file[%s] func[%s] line[%d] | `0x63a0ecec`/`0x63a0ed00` (W `0x561969`, ADD `0x63a0ed00`) -> `0x63c26e94`<br>`0x63a0ee04`/`0x63a0ee18` (W `0x561851`, ADD `0x63a0ee18`) -> `0x63c26e94` |
| `0x63f706bb` | [ERR][CDIAG][CTRLCORE]p_prm is NULL | `0x63a0ed50`/`0x63a0ed58` (W `0x56195f`, ADD `0x63a0ed58`) -> `0x63c26e94`<br>`0x63a0edac`/`0x63a0edb4` (W `0x561903`, ADD `0x63a0edb4`) -> `0x63c26e94` |
| `0x63f70ed2` | [ERR][CDIAG][CTRLIF]SEND MSG EXEC CMD err[0x%04X] cmd[0x%02x] mode[%d] func[%d] prm[%d] | `0x63a0f830`/`0x63a0f878` (W `0x561656`, ADD `0x63a0f878`) -> `0x63a0f888` |
| `0x63f71480` | [ERR][CDIAG][CTRLJPGDEC]Invalid File ID!! [0x%08X] | `0x63a0fe80`/`0x63a0feb0` (W `0x5615cc`, ADD `0x63a0feb0`) -> `0x63c26e94` |
| `0x63f714d9` | [ERR][CDIAG][CTRLJPGDEC]JPEG DEC FAILED !! | `0x63a0ffc4`/`0x63a10016` (W `0x5614bf`, ADD `0x63a10016`) -> `0x63c26e94` |
| `0x63f71738` | [ERR][CDIAG][CTRLJPGENC]Invalid File ID!! [0x%08X] | `0x63a10274`/`0x63a102a4` (W `0x561490`, ADD `0x63a102a4`) -> `0x63c26e94` |
| `0x63f71791` | [ERR][CDIAG][CTRLJPGENC]JPEG ENC FAILED !! | `0x63a10364`/`0x63a103a8` (W `0x5613e5`, ADD `0x63a103a8`) -> `0x63c26e94` |
| `0x63f717e9` | [ERR][CDIAG][TSKCORE]DataflowInfraMsgErr [0x%08X] | `0x63a1080c`/`0x63a10840` (W `0x560fa5`, ADD `0x63a10840`) -> `0x63c26e94` |
| `0x63f76be1` | [SFRS][ERR]ERR at CtSetAicParam | `0x63a8cc48`/`0x63a8cc8a` (W `0x4e9f53`, ADD `0x63a8cc8a`) -> `0x63c26e94`<br>`0x63a8cc48`/`0x63a8ccec` (W `0x4e9ef1`, ADD `0x63a8ccec`) -> `0x63c26e94` |
| `0x63f76fd7` | [SFRS][ERR] ScalarInfraFuncCmdJpeg::SendComp err(%#x) | `0x63a8eace`/`0x63a8ead6` (W `0x4e84fd`, ADD `0x63a8ead6`) -> `0x63c26e94` |
| `0x63f77122` | [SFRS][ERR] ScalarInfraFuncCmdJpeg LIVEVIEW executing error!! | `0x63a8edf2`/`0x63a8ee34` (W `0x4e82ea`, ADD `0x63a8ee34`) -> `0x63c26e94` |
| `0x63f77160` | [SFRS][ERR] ScalarInfraFuncCmdJpeg Multi issue error!!  | `0x63a8edf2`/`0x63a8eeba` (W `0x4e82a2`, ADD `0x63a8eeba`) -> `0x63c26e94` |
| `0x63f77198` | [SFRS][ERR] ScalarInfraFuncCmdJpeg makeJpegOnOff(%#x) | `0x63a8edf2`/`0x63a8ef30` (W `0x4e8264`, ADD `0x63a8ef30`) -> `0x63c26e94` |
| `0x63f771ce` | [SFRS][ERR] ScalarInfraFuncCmdJpeg PATH status error!! (%#x) | `0x63a8edf2`/`0x63a8ef9e` (W `0x4e822c`, ADD `0x63a8ef9e`) -> `0x63c26e94` |
| `0x63f7720b` | [SFRS][ERR] ScalarInfraFuncCmdLiveView::SendComp err(%#x) | `0x63a8f026`/`0x63a8f02e` (W `0x4e81d9`, ADD `0x63a8f02e`) -> `0x63c26e94` |
| `0x63f77351` | [SFRS][ERR] ScalarInfraFuncCmdLiveView JPEG executing error!! | `0x63a8f26e`/`0x63a8f2b0` (W `0x4e809d`, ADD `0x63a8f2b0`) -> `0x63c26e94` |
| `0x63f7738f` | [SFRS][ERR] ScalarInfraFuncCmdLiveView Multi issue error!!  | `0x63a8f26e`/`0x63a8f336` (W `0x4e8055`, ADD `0x63a8f336`) -> `0x63c26e94` |
| `0x63f773cb` | [SFRS][ERR] ScalarInfraFuncCmdLiveView liveViewOnOff(%#x) | `0x63a8f26e`/`0x63a8f3aa` (W `0x4e801d`, ADD `0x63a8f3aa`) -> `0x63c26e94` |
| `0x63f77405` | [SFRS][ERR] ScalarInfraFuncCmdLiveView PATH status error!! (%#x) | `0x63a8f26e`/`0x63a8f416` (W `0x4e7feb`, ADD `0x63a8f416`) -> `0x63c26e94` |
| `0x63f77446` | [SFRS][ERR] ***FUNC_CMD_SET_MOTIONSHOTVIDEO_PARAM_PARAMETER_ERROR | `0x63a8f5c0`/`0x63a8f606` (W `0x4e7e3c`, ADD `0x63a8f606`) -> `0x63c26e94` |
| `0x63f7786d` | [SFRS][ERR] ScalarInfraPathCmdSetPath %x %x | `0x63a904f0`/`0x63a90556` (W `0x4e7313`, ADD `0x63a90556`) -> `0x63c26e94` |
| `0x63f77899` | [SFRS][ERR] ScalarInfraPathCmdSetPath %x %x %x | `0x63a904f0`/`0x63a90584` (W `0x4e7311`, ADD `0x63a90584`) -> `0x63c26e94` |
| `0x63f78278` | [SFRS][ERR] ScalarInfraSequenceJpegStageIdle closeReq | `0x63a91d80`/`0x63a91d9a` (W `0x4e64da`, ADD `0x63a91d9a`) -> `0x63c26e94` |
| `0x63f782ae` | [SFRS][ERR] ScalarInfraSequenceJpegStageIdle openReq | `0x63a91d80`/`0x63a91dca` (W `0x4e64e0`, ADD `0x63a91dca`) -> `0x63c26e94` |
| `0x63f78a3e` | [SFRA][ERR] replaceYcSdsYcData: saYcData | `0x63a93b4c`/`0x63a93b58` (W `0x4e4ee2`, ADD `0x63a93b58`) -> `0x63a93b68` |
| `0x63f78a67` | [SFRA][ERR] replaceYcSdsYcData: rcbuf | `0x63a93b4c`/`0x63a93b66` (W `0x4e4efd`, ADD `0x63a93b66`) -> `0x63c26e94` |
| `0x63f78a8d` | [SFRA][ERR] replaceYcSdsYcData: ycSds | `0x63a93b4c`/`0x63a93b7a` (W `0x4e4f0f`, ADD `0x63a93b7a`) -> `0x63a93b68` |
| `0x63f78ab3` | [SFRA][ERR] replaceYcSdsYcData: ycData | `0x63a93b4c`/`0x63a93b88` (W `0x4e4f27`, ADD `0x63a93b88`) -> `0x63a93b68` |
| `0x63f79bfe` | [SFR][SYSV][ERR] aaugi buffer alignment err %x, %x | `0x63a965e0`/`0x63a96600` (W `0x4e35fa`, ADD `0x63a96600`) -> `0x63c26e94` |
| `0x63f79c31` | [SFR][SYSV][ERR] es buffer alignment err %x, %x | `0x63a965e0`/`0x63a96632` (W `0x4e35fb`, ADD `0x63a96632`) -> `0x63c26e94` |
| `0x63f79c8a` | [SFR][SYSV][ERR] controlInfoAdr Arignment err %x | `0x63a96724`/`0x63a96742` (W `0x4e3544`, ADD `0x63a96742`) -> `0x63c26e94` |
| `0x63f79d51` | [SFR][SYSV][ERR] aaugiAdr DRR %d, %x, %x | `0x63a968f8`/`0x63a96910` (W `0x4e343d`, ADD `0x63a96910`) -> `0x63c26e94` |
| `0x63f79df2` | [SFR][SYSV][ERR] OVER_WRITE %x &gt; %x, %x,  %x | `0x63a969c8`/`0x63a96ac2` (W `0x4e332c`, ADD `0x63a96ac2`) -> `0x63c26e94` |
| `0x63f79e1f` | [SFR][SYSV][ERR] DATE ERR %x | `0x63a969c8`/`0x63a96bd0` (W `0x4e324b`, ADD `0x63a96bd0`) -> `0x63c26e94` |
| `0x63f79ea4` | [SFR][SYSV][ERR] IDLE-&gt;NO_DATA_ERR | `0x63a96cf0`/`0x63a96d2e` (W `0x4e3172`, ADD `0x63a96d2e`) -> `0x63c26e94` |
| `0x63f79f0a` | [SFR][SYSV][ERR] ENCODING -&gt; DELAY_IDLE | `0x63a96d74`/`0x63a96daa` (W `0x4e315c`, ADD `0x63a96daa`) -> `0x63c26e94` |
| `0x63f79f32` | [SFR][SYSV][ERR] ERR OCCUR %d | `0x63a96de4`/`0x63a96e98` (W `0x4e3096`, ADD `0x63a96e98`) -> `0x63c26e94` |
| `0x63f7a039` | [SFRS][ERR] ***EFFECT_MOVIE_REC_SAOUT_BUFFER_ALLOC_FAILED | `0x63a972de`/`0x63a973ae` (W `0x4e2c87`, ADD `0x63a973ae`) -> `0x63c26e94`<br>`0x63a972de`/`0x63a973f2` (W `0x4e2c43`, ADD `0x63a973f2`) -> `0x63c26e94` |
| `0x63f7a13d` | [SFRS][ERR] ***CONFIG_FULL! | `0x63a97a9e`/`0x63a97b4e` (W `0x4e25eb`, ADD `0x63a97b4e`) -> `0x63c26e94` |
| `0x63f7a194` | [SFRS][ERR] ***EFFECTMOVIEREC_MANAGER_VFX_ACQUIRE_FAILED | `0x63a97bbc`/`0x63a97c18` (W `0x4e2578`, ADD `0x63a97c18`) -> `0x63c26e94`<br>`0x63a97bbc`/`0x63a97c4c` (W `0x4e2544`, ADD `0x63a97c4c`) -> `0x63c26e94`<br>`0x63a97bbc`/`0x63a97d5e` (W `0x4e2432`, ADD `0x63a97d5e`) -> `0x63c26e94` |
| `0x63f7a280` | [SFRS][ERR] ***EFFECTMOVIEREC_MANAGER_MBOX_OPEN_FAILED | `0x63a97bbc`/`0x63a97ddc` (W `0x4e24a0`, ADD `0x63a97ddc`) -> `0x63c26e94` |
| `0x63f7a32e` | [SFRS][ERR] ***SET_PATH_EFFECTMOVIEREC_MANAGER_SRC_RELEASE_FAILED | `0x63a97efc`/`0x63a97f5e` (W `0x4e23cc`, ADD `0x63a97f5e`) -> `0x63c26e94` |
| `0x63f7a3b0` | [SFRS][ERR] ***SET_PATH_EFFECTMOVIEREC_MANAGER_VFX_RELEASE_FAILED | `0x63a97efc`/`0x63a97f98` (W `0x4e2414`, ADD `0x63a97f98`) -> `0x63c26e94` |
| `0x63f7a4b6` | [SFRS][ERR] ***EFFECTMOVIEREC_OPEN_FAILED | `0x63a982ce`/`0x63a983da` (W `0x4e20d8`, ADD `0x63a983da`) -> `0x63c26e94` |
| `0x63f7a4e0` | [SFRS][ERR] ***EFFECTMOVIEREC_SRCOUTBUFFER_ALLOC_FAILED | `0x63a982ce`/`0x63a98412` (W `0x4e20ca`, ADD `0x63a98412`) -> `0x63c26e94` |
| `0x63f7a518` | [SFRS][ERR] ***EFFECTMOVIEREC_EXEC_SRC_SRC_KICK_FAILED err:0x%0x | `0x63a982ce`/`0x63a984a0` (W `0x4e2070`, ADD `0x63a984a4`) -> `0x63c26e94` |
| `0x63f7a559` | [SFRS][ERR] ***SET_PATH_MOTIONSHOTVIDEO_WORKBUFFER_ALLOC_FAILED | `0x63a9853e`/`0x63a985ee` (W `0x4e1f61`, ADD `0x63a985f4`) -> `0x63c26e94` |
| `0x63f7a599` | [SFRS][ERR] ***MOTIONSHOTVIDEO_WORKBUFFER_ALLOC_FAILED | `0x63a9853e`/`0x63a9863c` (W `0x4e1f53`, ADD `0x63a98642`) -> `0x63c26e94` |
| `0x63f7a63f` | [SFRS][ERR] ***SET_PATH_MOTIONSHOTVIDEO_RC/SRC_FREECLOSE_FAILED | `0x63a986e6`/`0x63a9875e` (W `0x4e1ed9`, ADD `0x63a98762`) -> `0x63c26e94` |
| `0x63f7a6c1` | [SFRS][ERR] ***SET_PATH_MOTIONSHOTVIDEO_WORKBUFFER_FREECLOSE_FAILED %04d %04d %04d | `0x63a986e6`/`0x63a987a8` (W `0x4e1f0f`, ADD `0x63a987ae`) -> `0x63c26e94` |
| `0x63f7a7ae` | [SFRS][ERR] ***MOTIONSHOTVIDEO_BUFFER_FREE_FAILED | `0x63a98b44`/`0x63a98c10` (W `0x4e1b94`, ADD `0x63a98c16`) -> `0x63c26e94` |
| `0x63f7a811` | [SFRS][ERR] ***MOTIONSHOTVIDEO_RCOUTBUFFER_ALLOC_FAILED | `0x63a98ccc`/`0x63a98d3c` (W `0x4e1acf`, ADD `0x63a98d3e`) -> `0x63c26e94` |
| `0x63f7a849` | [SFRS][ERR] ***MOTIONSHOTVIDEO_EXEC_RC_SET_PARAM_FAILED | `0x63a98d5e`/`0x63a98e40` (W `0x4e1a03`, ADD `0x63a98e42`) -> `0x63c26e94` |
| `0x63f7a881` | [SFRS][ERR] ***MOTIONSHOTVIDEO_EXEC_RC_BOTTOM | `0x63a98d5e`/`0x63a98e8a` (W `0x4e19f1`, ADD `0x63a98e8c`) -> `0x63c26e94` |
| `0x63f7a8af` | [SFRS][ERR] ***MOTIONSHOTVIDEO_EXEC_RC_RC_KICK_FAILED | `0x63a98d5e`/`0x63a98f3c` (W `0x4e196d`, ADD `0x63a98f3e`) -> `0x63c26e94` |
| `0x63f7a8e5` | [SFRS][ERR] ***RC_OUT_BUFFER_FULL | `0x63a98d5e`/`0x63a98f90` (W `0x4e194f`, ADD `0x63a98f92`) -> `0x63c26e94` |
| `0x63f7a907` | [SFRS][ERR] ***MOTIONSHOTVIDEO_SRCOUTBUFFER_ALLOC_FAILED | `0x63a98fc8`/`0x63a99052` (W `0x4e18af`, ADD `0x63a99054`) -> `0x63c26e94` |
| `0x63f7a940` | [SFRS][ERR] ***MOTIONSHOTVIDEO_EXEC_SRC_SET_PARAM_FAILED | `0x63a99072`/`0x63a990f2` (W `0x4e1848`, ADD `0x63a990f4`) -> `0x63c26e94` |
| `0x63f7a979` | [SFRS][ERR] ***MOTIONSHOTVIDEO_EXEC_SRC_SRC_KICK_FAILED err:0x%0x | `0x63a99072`/`0x63a99180` (W `0x4e17f1`, ADD `0x63a99184`) -> `0x63c26e94` |
| `0x63f7a9bb` | [SFRS][ERR] ***MOTIONSHOTVIDEO_SA_OUT_BUFFER_ALLOC_FAILED | `0x63a991c4`/`0x63a9921c` (W `0x4e1795`, ADD `0x63a99222`) -> `0x63c26e94` |
| `0x63f7a9f5` | [SFRS][ERR] ***MOTIONSHOTVIDEO_PARAM_BUFFER_ALLOC_FAILED | `0x63a991c4`/`0x63a99260` (W `0x4e178f`, ADD `0x63a99262`) -> `0x63c26e94` |
| `0x63f7aa2e` | [SFRS][ERR] ***MOTIONSHOTVIDEO_PARAM_MMU_OPEN_FAILED err:0x%x | `0x63a991c4`/`0x63a9934c` (W `0x4e16d6`, ADD `0x63a99354`) -> `0x63c26e94` |
| `0x63f7aa6c` | [SFRS][ERR] ***MOTIONSHOTVIDEO_SET_SA_PARAM_FAILED | `0x63a99372`/`0x63a99422` (W `0x4e1644`, ADD `0x63a99424`) -> `0x63c26e94` |
| `0x63f7ab16` | [SFRS][ERR] ***SUPERSTABLEMOVIE_SETMAILBOX_DRIVE_FAILED,err=0x%08x | `0x63a9964c`/`0x63a996ce` (W `0x4e1440`, ADD `0x63a996d2`) -> `0x63c26e94` |
| `0x63f7ab59` | [SFRS][ERR] ***SUPERSTABLEMOVIE_GETMAILBOX_DRIVE_FAILED,err=0x%08x | `0x63a996f4`/`0x63a9975c` (W `0x4e13f5`, ADD `0x63a99760`) -> `0x63c26e94` |
| `0x63f7ac42` | [SFRS][ERR] ***SUPERSTABLEMOVIE_SAPARAMMEM_ALLOC_FAILED, err=0x%08x | `0x63a99812`/`0x63a998c0` (W `0x4e1374`, ADD `0x63a998ca`) -> `0x63c26e94` |
| `0x63f7ac86` | [SFRS][ERR] ***SUPERSTABLEMOVIE_SA_OPEN_FAILED,%d | `0x63a99812`/`0x63a99936` (W `0x4e1346`, ADD `0x63a9993c`) -> `0x63c26e94` |
| `0x63f7acf0` | [SFRS][ERR] ***SUPERSTABLEMOVIE RC(=SRC) Acquire Failed: 0x%x | `0x63a99812`/`0x63a999e6` (W `0x4e1300`, ADD `0x63a999ec`) -> `0x63c26e94` |
| `0x63f7ad2e` | [SFRS][ERR] ***SUPERSTABLEMOVIE VFX Acquire Failed: 0x%x | `0x63a99812`/`0x63a99a42` (W `0x4e12e4`, ADD `0x63a99a46`) -> `0x63c26e94` |
| `0x63f7ad67` | [SFRS][ERR] ***SUPERSTABLEMOVIE RC_OUT IIB Acquire Failed: 0x%x | `0x63a99812`/`0x63a99a92` (W `0x4e12cd`, ADD `0x63a99a96`) -> `0x63c26e94` |
| `0x63f7ae2d` | [SFRS][ERR] ***SUPERSTABLEMOVIE_SASETBANDWIDTH_FAILED,err=0x%08x | `0x63a99812`/`0x63a99b80` (W `0x4e12a5`, ADD `0x63a99b84`) -> `0x63c26e94` |
| `0x63f7aeaa` | [SFRS][ERR] ***SUPERSTABLEMOVIE_SACALCSTART_FAILED,err=0x%08x | `0x63a99812`/`0x63a99c96` (W `0x4e1208`, ADD `0x63a99c9e`) -> `0x63c26e94` |
| `0x63f7b04d` | [SFRS][ERR] ***SUPERSTABLEMOVIE RC Release Failed: 0x%x | `0x63a99ed6`/`0x63a9a030` (W `0x4e1015`, ADD `0x63a9a034`) -> `0x63c26e94` |
| `0x63f7b085` | [SFRS][ERR] ***SUPERSTABLEMOVIE VFX Release Failed: 0x%x | `0x63a99ed6`/`0x63a9a078` (W `0x4e1005`, ADD `0x63a9a07c`) -> `0x63c26e94` |
| `0x63f7b0be` | [SFRS][ERR] ***SUPERSTABLEMOVIE RC_OUT IIB Release Failed: 0x%x | `0x63a99ed6`/`0x63a9a0be` (W `0x4e0ff8`, ADD `0x63a9a0c2`) -> `0x63c26e94` |
| `0x63f7b13d` | [SFRS][ERR] ***SUPERSTABLEMOVIE_SA_CLOSE_FAILED,%d | `0x63a99ed6`/`0x63a9a12e` (W `0x4e1007`, ADD `0x63a9a132`) -> `0x63c26e94` |
| `0x63f7b33f` | [SFRS][ERR] ***SUPERSTABLEMOVIE_RECORDSIZE x:%d y:%d | `0x63a9a5f4`/`0x63a9a660` (W `0x4e0cd1`, ADD `0x63a9a66a`) -> `0x63c26e94` |
| `0x63f7b374` | [SFRS][ERR] ***SUPERSTABLEMOVIE_EXEC_RC RC_KICK_FAILED err:0x%0x | `0x63a9a706`/`0x63a9a918` (W `0x4e0a50`, ADD `0x63a9a920`) -> `0x63c26e94` |
| `0x63f7b3b5` | [SFRS][ERR] ***SUPERSTABLEMOVIE_EXEC_VFX_VFX_KICK_FAILED err:0x%0x | `0x63a9a93c`/`0x63a9aaa0` (W `0x4e090d`, ADD `0x63a9aaa4`) -> `0x63c26e94` |
| `0x63f7b3f8` | [SFRS][ERR] ***SUPERSTABLEMOVIE_RCINPUTMEM_ALLOC_FAILED, err=0x%08x | `0x63a9aac6`/`0x63a9ab3a` (W `0x4e08b2`, ADD `0x63a9ab42`) -> `0x63c26e94` |
| `0x63f7b43c` | [SFRS][ERR] ***SUPERSTABLEMOVIE_VFXOUTPUTMEM_ALLOC_FAILED, err=0x%08x | `0x63a9aac6`/`0x63a9abac` (W `0x4e0884`, ADD `0x63a9abb4`) -> `0x63c26e94` |
| `0x63f7b482` | [SFRS][ERR] ***SUPERSTABLEMOVIE_EXEC_TC_CECIL_OUT_RC1ST_RC2ND_VFX_FAILED, TC[0x%x] RC[0x%x] RC[0x%x] VFX[0x%x] | `0x63a9aac6`/`0x63a9ac1c` (W `0x4e085a`, ADD `0x63a9ac24`) -> `0x63c26e94` |
| `0x63f7b4f1` | [SFRS][ERR] ***SUPERSTABLEMOVIE_VFXOUTPUTMEM_SHARE_FAILED, 0x%x | `0x63a9aac6`/`0x63a9acde` (W `0x4e0807`, ADD `0x63a9ace6`) -> `0x63c26e94` |
| `0x63f7b531` | [SFRS][ERR] ***SUPERSTABLEMOVIE_EXECUTE_PIN_SEND, dataContent:0x%x, dataPlacement:0x%x, dataTransfer:0x%x, scanline:0x%x | `0x63a9aac6`/`0x63a9ad5e` (W `0x4e07cd`, ADD `0x63a9ad60`) -> `0x63c26e94` |
| `0x63f7b5aa` | [SFRS][ERR] ***SUPERSTABLEMOVIE_RCINPUTMEM_FREE_FAILED, 0x%x | `0x63a9aac6`/`0x63a9adc8` (W `0x4e07d6`, ADD `0x63a9add0`) -> `0x63c26e94` |
| `0x63f7b5e7` | [SFRS][ERR] ***SUPERSTABLEMOVIE_VFXOUTPUTMEM_FREE_FAILED, 0x%x | `0x63a9aac6`/`0x63a9ae22` (W `0x4e07b9`, ADD `0x63a9ae2a`) -> `0x63c26e94` |
| `0x63f7b86c` | [SFRS][ERR] SystemCmdAsyncClosePathComp TRIGGER_ASYNC_FUNC_COMP | `0x63a9d4c0`/`0x63a9d4d0` (W `0x4de396`, ADD `0x63a9d4d2`) -> `0x63c26e94` |
| `0x63f7b8ac` | [SFRS][ERR] SystemCmdAsyncClosePathComp TRIGGER_ASYNC_PATH_COMP | `0x63a9d4c0`/`0x63a9d4e2` (W `0x4de3c4`, ADD `0x63a9d4e4`) -> `0x63c26e94` |
| `0x63f7b9ae` | [SFRS][ERR] SystemCmdAsyncOpenPathComp TRIGGER_ASYNC_FUNC_COMP | `0x63a9d720`/`0x63a9d730` (W `0x4de278`, ADD `0x63a9d732`) -> `0x63c26e94` |
| `0x63f7b9ed` | [SFRS][ERR] SystemCmdAsyncOpenPathComp TRIGGER_ASYNC_PATH_COMP | `0x63a9d720`/`0x63a9d742` (W `0x4de2a5`, ADD `0x63a9d744`) -> `0x63c26e94` |
| `0x63f7bb7e` | [SFRS][ERR][PINSEND]  ERROR!!: file=%s line=%d | `0x63a9e27a`/`0x63a9e332` (W `0x4dd840`, ADD `0x63a9e33a`) -> `0x63c26e94`<br>`0x63a9fa70`/`0x63a9faf8` (W `0x4dc07a`, ADD `0x63a9fb00`) -> `0x63c26e94` |
| `0x63f7bcd5` | [SFRS][ERR]Received EE Pin of unsupported image size in SuperStableMovie!: size:%d file=%s line=%d | `0x63a9ed4a`/`0x63a9f052` (W `0x4dcc77`, ADD `0x63a9f05a`) -> `0x63c26e94` |

## Orphan

`0x63efc720` `[VEF][ERR] VefVfxEffectDrvAccessor::Exec err %d`: 0 aligned 4-byte words, 0 unaligned 4-byte words, 0 raw PIC
sites, 0 index `string_ref` rows. It is documented and not counted as DECOMPILED.

## Verification

Four read-only workers produced disjoint shard JSONs. Four independent read-only
verifiers then re-derived every cited site with a separate capstone instruction
census (not the worker algorithm), re-ran the index query, rechecked function
bounds and branch targets, and checked scope and inflation. All four verdicts are
`PASS`:

| Shard | Worker sites | Verified | Unreproducible | Omitted | Verdict |
| --- | ---: | ---: | ---: | ---: | --- |
| W1 `0x63e9b279..0x63ea2d55` | 51 | 51 | 0 | 0 | PASS |
| W2 `0x63ea2da4..0x63ee8c4d` | 50 | 50 | 0 | 0 | PASS |
| W3 `0x63ee8c8f..0x63f7a4e1` | 53 | 53 | 0 | 0 | PASS |
| W4 `0x63f7a518..0x63f7bcd6` | 48 | 48 | 0 | 0 | PASS |

No accepted site was reverted. The verifiers wrote only gitignored verdict files
under `loop/scratch/avcam-map/err-shards/`; no tracked file was touched by any
worker or verifier.

## Caveats

- This is a static decode. It does not establish the runtime meaning of the `ERR`
  codes, the values passed to the sinks, or whether a given sink is a no-op at
  runtime. Those need the linked replay environment (`firmware/`), which is absent.
- `DECOMPILED` is not `SPEC_READY`: no instruction-coverage or branch-coverage replay
  is claimed.
- The `[ERR]` token is a severity marker inside a larger bracket prefix, so the tag
  spans ADF, SFRS/SFRA, CDiag, SFR, TCUB, CODEC, SYSV, VEF and ABB subsystems; the
  consumer functions are grouped by those families rather than by one module.

## Reproduction

Image and index are as above. The shard SVA ranges (half-open) are
`0x63e9b279..0x63ea2d55`, `0x63ea2da4..0x63ee8c4d`, `0x63ee8c8f..0x63f7a4e1` and
`0x63f7a518..0x63f7bcd6`. For each range:

```sql
SELECT string_va FROM string_tag WHERE tag='ERR' AND string_va>=:lo AND string_va<:hi ORDER BY string_va;
```

Then run the raw even-halfword census described in Method step 2, union the
`string_ref` rows keyed by `(function_va, site_va)`, and re-disassemble every cited
site with capstone in Thumb mode. The expected totals are 191 strings, 202 sites,
135 functions, and the orphan `0x63efc720`.

