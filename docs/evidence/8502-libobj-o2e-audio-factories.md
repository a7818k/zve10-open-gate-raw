# E8502 - libObj.so O2E audio factories and their [TAG] consumers

Date: 2026-11-30. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB or
network access; no firmware code was executed. This record raises, in shard O2E
(`docs/libobj-map/shards/O2E_audio_speaker_mixer.json`) only:

- 10 exports `LOCATED -> DECOMPILED`: `ObjMixer_Create`, `ObjMixer_Destroy`, `ObjSpeaker_Create`,
  `ObjSpeaker_Destroy`, `ObjSystemSound_Create`, `ObjSystemSound_Destroy`, `ObjAudioProcessor_Create`,
  `ObjAudioProcessor_Destroy`, `ModelAudioLevelMeterToInstance`, `ModelSpeakerToInstance`;
- 8 tags `LOCATED -> DECOMPILED`: `AudioProcessor`, `ObjSystemSoundCallback`,
  `ObjSpeakerRsrcMgrFactory`, `ObjSpeakerThread`, `ObjSystemSoundDebugIf`, `ObjSystemSoundThread`,
  `SeqSetSystemSoundVolInt`, `ExecCmdStartSystemSound`.

Nothing is raised above `DECOMPILED`: no function was replayed, so no `SPEC_READY` is claimed. The four
large tags (`ObjSpeaker`, `ObjSystemSound`, `ObjMixer`, `ObjAudioProcessor`), the four already
`DECOMPILED` `*_RegisterCommand`/`*_UnregisterCommand` exports and the two O2E imports are not touched.

## Inputs and tools

| Input | Bytes | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libObj.so` (updater 2.00, `0700_part_image`) | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |

The hash is the map's `image_sha256`; addresses are file addresses (load base 0). Method: the loop's
`loop/tools/libobj.py` dossier/disasm/refs commands (capstone 5, Thumb-2) over the exact bodies below,
plus `struct` reads of `.data.rel.ro`, the GOT and `.rel.dyn` through the second `PT_LOAD`
(file offset = vaddr - 0x8000 for vaddr >= 0x012fd6c0, otherwise offset = vaddr). RTTI was resolved from
each stored vptr: `[vptr-4]` is the typeinfo object and `[typeinfo+4]` its name string. Ghidra's C output
was not available (the pinned Java runtime exits 1), so every statement below is from the instruction
stream, not decompiled C.

## Factory exports (each body read in full)

All four `_Create` bodies share one shape: `operator new` (0x000fd974) with a constant size, a
constructor call, then `*out = (p == 0) ? 1 : 0` written with
`rsbs r3, r4, #1; it lo; movlo r3, #0; str r3, [r5]`. The status pointer is `r1`; the first register
argument is either ignored or forwarded to the constructor. All four `_Destroy` bodies are the 14-byte
`if (this) this->vptr[1](this)`, i.e. the deleting-destructor slot; that slot's target is a thunk that
calls the class destructor and then `operator delete` (0x000fef74).

| Export | Addr / size | Alloc | Constructor | Class evidence | `vptr` / deleting dtor (slot 1) |
| --- | --- | ---: | --- | --- | --- |
| `ObjMixer_Create` | 0x001c44bc / 42 B | 0x94 | 0x001c6370 | `ObjActiveBaseAvbbc(8, "ObjMixer", 0x53)` at 0x001c6382; RTTI 0x01324478 name `N8OBJMIXER8ObjMixerE` @0x00e889e7 | 0x01324490 / 0x001c569d |
| `ObjMixer_Destroy` | 0x001c44e6 / 14 B | - | - | vtable base 0x01324488 | slot call at 0x001c44ee |
| `ObjSpeaker_Create` | 0x002610b8 / 44 B | 0x330 | 0x00263f10 | `ObjActiveBaseAvbbc(8, "ObjSpeaker", 0x54)`; RTTI 0x0132cbe0 name `N10OBJSPEAKER10ObjSpeakerE` @0x00ec1557 | 0x0132cbf8 / 0x002627c9 |
| `ObjSpeaker_Destroy` | 0x002610e4 / 14 B | - | - | vtable base 0x0132cbf0 | slot call at 0x002610ec |
| `ObjSystemSound_Create` | 0x002941b4 / 48 B | 0x240 | 0x00296bd0 (r0 forwarded as the constructor's r1; `*out` is r1) | `ObjActiveBaseAvbbc(8, "ObjSystemSound", 0x2b)` at 0x00296be6; RTTI 0x01330260 name `N14OBJSYSTEMSOUND14ObjSystemSoundE` @0x00edace4 | 0x01330278 / 0x00295119 |
| `ObjSystemSound_Destroy` | 0x002941e4 / 14 B | - | - | vtable base 0x01330270 | slot call at 0x002941ec |
| `ObjAudioProcessor_Create` | 0x00d87c58 / 42 B | 0xa0 | 0x00d8a91c | `ObjActiveBaseAvbbc(8, "ObjAudioProcessor", 0x2c)` at 0x00d8a92e; RTTI 0x01360a50 name `N17OBJAUDIOPROCESSOR17ObjAudioProcessorE` @0x0114f098 | 0x01360a68 / 0x00d89e1d |
| `ObjAudioProcessor_Destroy` | 0x00d87c82 / 14 B | - | - | vtable base 0x01360a60 | slot call at 0x00d87c8a |

The constructor bodies store the vptr as vtable base + 8 and zero their member block
(`ObjMixer` +0x70..+0x90, `ObjSystemSound` +0x70/+0x74 then subobjects at +0x78, +0x204, +0x208,
`ObjAudioProcessor` +0x70..+0x98). `ObjSystemSound_Create` is the only one that consumes its first
register argument: `mov r6, r0` before the allocation, `mov r1, r6` before `bl 0x00296bd0`.

## Model-factory wrappers (bodies read in full)

| Export | Addr / size | Alloc | Constructor | Object and stored field |
| --- | --- | ---: | --- | --- |
| `ModelAudioLevelMeterToInstance` | 0x003af6e4 / 46 B | 0xc0 | 0x003af6a0 | vptrs 0x013398a4 (this+0), 0x01339918 (this+0x3c), 0x0133996c (this+0x60), typeinfo 0x01339978 name `20ModelAudioLevelMeter` @0x00f1d28a. The constructor first runs base ctor 0x003fe58c on `this+0x3c`, then 0x003af5b4(this, 0x0133998c). The wrapper reads the 32-bit word at `[primary vptr - 0xc]` (`[0x01339898]`) = 0x3c, adds it to the new object, stores the `r1` argument at that subobject +0x20 (object +0x5c) and returns that subobject pointer (`r0` is not reloaded before the return); the `r0` input is not used. On a null allocation the `cbz r4` branch (0x003af6f6) skips the load and stores at `[r0+0x20]` with `r0 = r4 = 0`, i.e. there is no null guard. |
| `ModelSpeakerToInstance` | 0x006c8a44 / 34 B | 0x98 | 0x006c8a1c | vptrs 0x0134fce8 (this+0) and 0x0134fd3c (this+0x24), typeinfo 0x0134fd48 name `12ModelSpeaker` @0x00fc8b68. The constructor runs base ctor 0x003fe58c on `this`. The wrapper stores the `r1` argument at `this+0x20` (0x006c8a56) and returns `this`; the `r0` input is not used. There is no null guard either (the store at 0x006c8a56 is unconditional). |

## Tags and their consumers (each consumer body read in full)

| Tag (occurrences) | String addresses | Consumer functions | What the consumer does |
| --- | --- | --- | --- |
| `AudioProcessor` (1) | 0x00fa8f39 `MSGID_SET_FADER_CMD[AudioProcessor]` | 0x006261f8..0x006264d8 (736 B) | Fader-command handler. Switches on `r1` = 0/1/2, sets the state field through 0x00636f4e on the objects at `this+0x110`/`this+0x114` with 0/1 (0x00636f4e stores `r1` at `this+0x3c`, rewrites the packed word at `this+0x54` and tail-calls 0x003e6024), then builds and issues async messages 0x3420/0x5001 and logs via 0x0061f234 with the string at 0x0062640a; on error it rewrites both state fields and sets flags through 0x003fe7e4/0x003fdf66. |
| `ObjSystemSoundCallback` (1) | 0x00eda0c1 `[ObjSystemSound][ObjSystemSoundCallback]GetParameter Err!!` | 0x002955e0..0x002957e4 (516 B) | Resource-acquired callback (`[ObjSystemSound]CallbackFuncRsrc` @0x00eda090): reads parameter 0x3005 from the message (0x0029538c) and logs on failure; on id 0x17d builds reply 0x3410/0x6008, otherwise fetches the resource accessor factory from the global at 0x013ecfac, creates the accessor (vtable slot 8), copies the message (0x0029573a, `MWF::ObjMsg::operator=` 0x000fe08c) and forwards it through the command object at 0x013ecfb0 (vtable slot +0xc). |
| `ObjSpeakerRsrcMgrFactory` (3) | 0x00ec3226 Destroy, 0x00ec3254 Failed Creating RsrcMgr mgrId:0x%x, 0x00ec329d Created | 0x00265fe0..0x0026604c (108 B), 0x00266248..0x002662dc (148 B), 0x0026632c..0x0026639c (112 B) | Factory lifecycle. 0x00265fe0 sets vptr from 0x0132cdb0+8, calls 0x00265e5e, logs "Destroy" (line 0x1c) and destroys its member at +4 (0x00265fd2). 0x00266248 allocates 0x24 and constructs `MWF::RsrcMgr::RsrcMgr(MgrId_t, unsigned int)` 0x000ffe08, logs "Failed Creating RsrcMgr mgrId:0x%x" (line 0x3e) on a null result, then wraps the pointer through 0x00265d8e/0x00265d9c/0x00266238. 0x0026632c sets the vptr, calls 0x00265f12 and 0x002662dc, logs "Created" (line 0x14) and returns `this`. |
| `ObjSpeakerThread` (3) | 0x00ec3477 Destroy, 0x00ec34af m_pThread NULL, 0x00ec34dc Created | 0x0026658c..0x00266610 (132 B), 0x00266624..0x002666f8 (212 B) | Thread wrapper. 0x0026658c sets vptr from 0x0132ce08+8, calls 0x001c4ace, stops the message queue at this+0xc (`ObjAvbbcCmn::OsalStopMsg` 0x000ffcb4), joins the thread at this+4 (`MWF::ObjThread::JoinThread` 0x00101a78), deletes it through vtable slot 1, logs "Destroy" (line 0x34) and calls 0x001c4aa0. 0x00266624 allocates 0x40 and constructs `MWF::ObjThread` 0x000fee74 with entry 0x001c4abc, `this`, priority 9, name `ObjSpeakerInfraIf` @0x00ec349d and line 0x54, stores it at this+4, stores the `r1` argument at this+0xc, starts it (`MWF::ObjThread::StartThread` 0x000ffac8) and logs "Created" or "m_pThread NULL". |
| `ObjSystemSoundDebugIf` (3) | 0x00ed8bf2 pBackupCtr NULL(%d), 0x00ed8c3a SetInternalParam Err Type Mismatch Line : [%d], 0x00ed8c90 GetInternalParam Err Type Mismatch Line : [%d] | 0x002933d0..0x002934a0 (208 B), 0x002934a0..0x00293600 (352 B), 0x00293600..0x0029378c (396 B) | Debug interface. 0x002933d0 `ResetInternalParam`: asks the global accessor at this+4 (vtable +0x78) for the backup controller (vtable +0x3c, id 3), asserts `pBackupCtr` (0x00ed8be7) on failure, allocates 0x930 and constructs 0x00299358, logs "pBackupCtr NULL(%d)" (line 0xda), then installs it through vtable +0x40; returns 0. 0x002934a0 `SetInternalParam`: dispatches on the parameter type via `tbb` (types 1..9) to the matching `ParamStd_Template<T>::GetValue` and setter vtable slot (+0x10..+0x28), with a type-mismatch log; the PARAMID 0x1017 case additionally resolves the system-sound data (vtable +0x3c, id 2) and calls 0x00297d04. 0x00293600 `GetInternalParam`: the mirror dispatch to `ParamStd_Template<T>::SetValue` (0x000fd0e4, 0x000ffb6c, 0x000ff8cc, 0x00104490, 0x000fe034, 0x00103e94, 0x00101fdc, 0x00100a20) with the same type-mismatch log. |
| `ObjSystemSoundThread` (3) | 0x00ed926d Destroy, 0x00ed92b1 m_pThread NULL, 0x00ed92e6 Created | 0x00294048..0x002940cc (132 B), 0x002940e0..0x002941b4 (212 B) | Same thread wrapper for the system-sound object: 0x00294048 stops msg (0x000ffcb4), joins (0x00101a78) and deletes the thread, logs "Destroy" (line 0x36), calls 0x00293fa8 and 0x001c4aa0. 0x002940e0 allocates 0x40 and constructs `MWF::ObjThread` with entry 0x001c4abc, `this`, priority 9, name `ObjSystemSoundInfraIf` @0x00ed929b and line 0x2b, stores the thread at this+4, the argument at this+0xc, starts it and logs "Created" (line 0x25) or "m_pThread NULL" (line 0x1a). |
| `SeqSetSystemSoundVolInt` (13) | first 0x00eddf66; `PARAMID_SOUNDID[%x]` 0x00ede2ae, `m_pInfraAdfAcsr->SetVolume Err[%x]` 0x00ede2eb | 0x0029df90..0x0029e078 (232 B), 0x0029e078..0x0029e404 (908 B) | Volume-set sequence. 0x0029df90 is the response path: it calls 0x002a9854 on the response accessor at this+0x4c with the response, returns 1 on that call's error (log `Err[%x]: ...GetResponseSetVolume`) and 0x111 otherwise. 0x0029e078 is the request path: it checks this+0x14 (global accessor), this+0xc (obj-msg input), fetches the system-sound data (vtable +0x3c, id 2) and backup controller (vtable +0x3c, id 3), allocates 0x10 for the InfraAdfAcsr ctor 0x002a8900, reads PARAMID_SOUNDID 0x1000 via 0x0029378c, probes 0x002983f0(soundData, id, 0/1), reads a value with 0x00298b74(backupCtl, soundId) and calls 0x002a972c(acsr, that value, parameter) = the SetVolume request. The bytes show the three argument slots but not which of the two values is the volume, so neither is named here; it returns 0x111 when nothing was queued and 0/1 from the SetVolume call. |
| `ExecCmdStartSystemSound` (15) | first 0x00eddacf; `err != AVBBCRET_OK` 0x00eddb0e, `Keep NewSequence()` 0x00edde14, `Keep OldSequence()` 0x00edde50 | 0x0029d7e0..0x0029d8b8 (216 B), 0x0029d8b8..0x0029df38 (1664 B) | Start-command wrapper and handler. 0x0029d7e0 gets the exec-command factory (vtable +0x3c, id 1), creates command id 0x1b (vtable slot 8), runs it (slot 8 with the caller's arguments), deletes it (slot 1), logs "p_ExecCmdFactory NULL", "pExecCmd NULL" or "err != AVBBCRET_OK" (lines 0xf7/0x105/0x102) and calls 0x00293fa8. 0x0029d8b8 validates pGlobalAccess/pObjMsgInput, fetches pPrmCtr (slot +0x3c id 0), pGlobalAcc (id 3), the message queue (id 4) and the system-sound data (id 2), logs each null, reads PARAMID_SOUNDID 0x1000, and forwards a 0x3410/0x5130 message or compares the new/old sound sequence through 0x00297c30/0x002975c0/0x00297b20; it then logs "Keep NewSequence()" (0xab/0xc5), "Keep OldSequence()" (0xc9) or "Void -> Keep NewSequence()" (0xc7), posts the app event through slot +0x24 or +0x8/+0x4c, and ends with 0x00293fa8. |

Each tag string's loaders are exactly the consumer function(s) named above (the same list the index
reports); no additional code loader exists for any of the 32 strings of these tags.

## Confirmed / not claimed

Confirmed by reading: allocation sizes, constructor and destructor addresses, vtable and RTTI identity of
the four created classes and the two model wrappers, the status encoding of the factories, and the full
consumer bodies listed above.

Not claimed: runtime behaviour, thread scheduling, the meaning of the 1/0x111/0x111 return codes beyond
the branches that produce them, the RsrcMgr/ObjThread/ModelBase base-class semantics, and any state above
`DECOMPILED`. No original bytes were executed in this slice; E2749/E2751 graded these addresses only as
part of broad linked scans and are not evidence for these contracts.

## Ledger

10 rows, one per promoted export, in `docs/libobj-map/O2E-audio.jsonl`; the shard's `functions` block moves
from `located: 10, decompiled: 4` to `located: 0, decompiled: 14` (total unchanged). The eight tag strings
are unchanged in the shard (`occurrences` and `sample_vaddr` untouched).
