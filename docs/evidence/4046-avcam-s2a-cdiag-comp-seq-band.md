# E4046 — Shard S2A `CDIAG`: the newline-terminated `[CDiag CdSeqCtrl*]` band (`cdiag-comp-seq`) on `dd8f8d0c`

- **Date:** 2026-12-01
- **Status:** `verified` (offline static re-derivation from the pinned image; no replay)
- **Slot:** Shard `2A` (`S2A`), item `CDIAG`; band `cdiag-comp-seq` — 63 sites / 63 distinct texts / 33 functions
- **Artifacts:** `docs/avcam-map/cdiag-comp-seq-site-ledger.jsonl` (63 rows),
  `docs/avcam-map/cdiag-comp-seq-consumers.jsonl` (33 rows, `sites` sums to 63)
- **Same shape as:** `docs/avcam-map/cdiag-untagged-site-ledger.jsonl` (E4031); sibling bands E4045
  (`CdCtrlCore`) and E4047 (memory/IO components).

## 1. Inputs and identities

| Artifact | Value |
| --- | --- |
| `av-cam.bin` | `artifacts/qemu-a6400/inputs-a/av-cam.bin` |
| SHA-256 | `dd8f8d0cc74ad4b70100e5728cf8b159b5155e7fb50eaf1147b99c9054740209` |
| Size | `16,803,048` bytes |
| ORIL base | `0x635c6000` |
| PIC reference index | `loop/scratch/avcam-map/avdis-pairs-dd8f8d0cc74a.sqlite` (109,599 LDR+ADD pairs) |
| Band membership | every `LDR`+`ADD pc` pair whose target text starts `[CDiag ` and ends `0x0a`, component token `CdSeqCtrl*` |

## 2. Scope

The `CdSeqCtrl` components of the mixed-case `[CDiag Cd…]` diagnostic family: `CdSeqCtrlEnc` 20,
`CdSeqCtrlDecIf` 17, `CdSeqCtrlEncIf` 11, `CdSeqCtrlDec` 8, `CdSeqCtrlEncProxyIf` 7 (63 in all). Every
text ends `0x0a`, so the extractor (`0x20..0x7e`) has no `string`/`string_tag`/`string_ref` row for any
of the 63 VAs; the band is cut from the image bytes, not from the map DB. It is separate from the
uppercase `[CDIAG]` band of E4031 (53 sites, all compiled out) and from the two sibling bands.

The band is complete for this reference form: an independent whole-image scan of the `add rX,pc` idiom
(113,865 candidates resolved through their own literal pool) found exactly these 63 sites. The first cut
had 61 and missed `0x63eb6887` (state setter `0x6363f2c0`) and `0x63eb6d3d` (the `MSGID_PIN_SEND YC`
arm, inside `0x6363f3cc`, whose extent `0x6363f3cc+552 = 0x6363f5f4`); both are in the ledger. Neither
is claimed by `err-site-ledger.jsonl` (E4028).

## 3. Method

1. Cut from the PIC pair index by target text, membership frozen from that sweep; then every row
   re-derived from the image (LDR encoding and pool offset, pool word, `add rX,pc`, target =
   `pool_word + add_va + 4`, text compared byte for byte). 63/63 reproduce; each text occurs once.
2. Per row: transfer, `r0..r3` last writers, vararg stack words, deciding branch, reachability, sink.
3. One red-team verifier re-derived all 63 rows from the image and re-read the emitters, the setters and
   the gate; its refutations are in section 8.

## 4. Census and transfers

- **63 sites / 63 texts / 33 functions**, range `0x6363f2c0..0x636410bc`; per-function sites:
  `0x6363f2c0` 1, `0x6363f2e4` 1, `0x6363f32c` 1, `0x6363f370` 1, `0x6363f3cc` 11, `0x6363f5f4` 2,
  `0x6363fac8` 4, `0x6363fe10` 4, `0x6363ff6c` 1, `0x6363ff90` 2, `0x6363ffec` 2, `0x63640048` 1,
  `0x63640084` 1, `0x636400c0` 1, `0x63640124` 1, `0x6364020c` 2, `0x63640558` 6, `0x636406a0` 1,
  `0x63640730` 1, `0x636407c0` 1, `0x63640850` 1, `0x636408e0` 1, `0x63640974` 1, `0x636409f8` 1,
  `0x63640ab0` 1, `0x63640b68` 1, `0x63640c20` 5, `0x63640f3c` 1, `0x63640f60` 1, `0x63640f8c` 1,
  `0x63640fdc` 1, `0x6364104c` 1, `0x636410bc` 2.
- All 63 transfers are `bl`: **51 → `0x6363e408`** (CodecDiagLog line 60, ERR) and **12 → `0x6363e468`**
  (line 42, info/OK). **None** reaches the discard stub `0x63c26e94`.
- Eight sites pass `r2 = 0` (a masked status `& 8`): `0x63eb6fa1`, `0x63eb700e`, `0x63eb707c`,
  `0x63eb70eb`, `0x63eb816e`, `0x63eb81eb`, `0x63eb856e`, `0x63eb85e9` — the "OK" legs. The gate returns 0
  for level 0, so these are compiled in but never formatted; 55 sites are observable at run time.

## 5. Emitter contract and sink

`0x6363e3f4` returns the CDiag singleton `[0x645c1798+0x7d20]`; both emitters ignore `r0` and overwrite it
with their buffer. `0x6363e408`/`0x6363e468`: `push {r3}` keeps the format at `[sp+0x12c]`,
`push {r4,r5,lr}`, `sub sp,#0x120`, then `bl 0x63c25e9a(r2)` — the only gate input: `cbz r2` → 0,
`r2-3` → 0, else 1, so level 2 prints and levels 0/3 are discarded. `r1` is dead (overwritten with
`0x100`); the conversions are the caller's stack words from `[sp+0x130]`. Body: `0x63ace2fc(buf, 0x100,
fmt, va)` (vsnprintf), `0x63d6c718("[CODEC_DIAG]: %s", buf)` (tag `0x63eb629a`, category `0x57`), then
`0x63d6c784(obj, 0x57, 2, 6, 0, -1, "CodecDiagLog.cpp", line, fmt, buf)` → `0x639e2b60` (suppression byte
at logger+0x1908, two per-category enables). Both paths end at `0x639e2854` (alloc `0x635dd534`, push
`0x635dd470` on the OSAL object `[0x645c1798+0x6964]`), terminal `0x635dd470`. The two emitters differ
only in the embedded `CodecDiagLog.cpp` line (60 vs 42); the severity word is 6 in both.

## 6. What the band reports (sequence state machine)

- `[obj+8]` = sequence state (getter `0x63c267ce`, `ldr r0,[r0,#8]`); `[obj+4]` = sub-state/leg (written
  silently by `0x63c26326`, read by `0x63c26322`).
- Logging setters: `0x6363f2c0` / `0x6363ff6c` ("old state = %d, New state = %d") and `0x63640f3c`
  (proxy). `0x63640f60` logs the per-MCodec pair at **`[obj+0xc+4*codec]`** ("Comp Wait State Changed
  %d->%d for MCodec%d"; `adds r3,r6,#2` at `0x63640f6c`, `ldr/str [r4,#4]` at `0x63640f76`/`0x63640f84`).
- New states in the band: `0x12` (Dec audio-pin result), `0x11` (Dec YC twin), `0` (counter/no-comp),
  `0x16`/`0x15` (EncIf pin-disconnect when state == `0x14`), `6`/`7` (audio connect), `5`/`7` (YC
  connect), `3` (message), `0x13` (dispatcher `0x63c267d2`); proxy `0x13`/`5`/`3`/`0x11`/`1` and
  per-codec `0`/`1`.
- Message ids: `0x6363f3cc` dispatches on `msg[+2]` ∈ {`0x100`,`0x101`,`0x102`,`0x8001`,`0x8002`,
  default}; `0x6363f370` on `r1-0xd` (0..12); `0x636400c0`/`0x6364104c` on `id-1` (0..8);
  `0x6363f5f4`/`0x6364020c`/`0x636410bc` on `msg[0]` ∈ {`0x1000`, else}, `msg[+0x14]` error, `msg[+2]` ∈
  {`0x8108`,`0x8109`,`0x8201`}.
- Status words: `ldrsh [obj+0x1e0]` (dec video), `[obj+0x218]` (dec audio), `[obj+0x24]` (enc video),
  `[obj+0x5c]` (enc audio); source lines `0x16d`, `0x17e`, `0x221`, `0x22e`, `0x233`, `0x242`, `0x41`,
  `0x58`.

## 7. Extent corrections

- `0x6363fe14` (index, 222 B) → true entry **`0x6363fe10`**, 220 B (edge `0x63c263fc`; the body starts
  `ldr.w r3,[r0,#0x1d4]; and #0xf0; cmp #0x20` before the push). The preceding row `0x6363fdb4` is 92 B.
- `0x63640c2a` (index, 590 B) → true entry **`0x63640c20`**, 600 B (three `bl` edges; `ldrb.w r3,[r0,#0x670]`
  and `ite eq` precede the push).
- `0x63640b68` is therefore 184 B, not 194 B.
- Adjacent, not a member: `0x63640544` is a separate 20-B 0/1 predicate over-covered by index row
  `0x6364041c`; it supplies the `[MC:%d]` argument of every Enc close/send site.

## 8. Red-team

The verifier re-derived all 63 rows and re-read the emitters and setters. Upheld: the 63-site census,
the transfer split (51/12, none to `0x63c26e94`), the gate (`0x63c25e9a`: 0 for 0/3, 1 otherwise), the
eight `r2=0` dead legs, the state machine, and every extent. Refuted and corrected before commit:
- `0x63640f60` addresses `[obj+0xc+4*r2]`, not `[obj+8+4*codec]` (consumer role/outputs and one row
  note rewritten);
- the report's `[obj+4]` reader was wrong: `0x63c267ce` is `ldr r0,[r0,#8]` (`[obj+8]` getter); the
  `[obj+4]` getter is `0x63c26322`;
- the severity is 6 in both emitters, not a differing value (prose only; no number changed).

## 9. Open

- The `0x63c26xxx` thunks that call most handlers are known by address only; `0x6363f5f4` /
  `0x6364020c` / `0x636410bc` register through literal words `0x6363f5f5` / `0x6364020d` /
  `0x636410bd` (tables outside the band).
- Untagged siblings outside the ledger: record fields `0x63eb6b88` / `0x63eb6be3` and the
  `void CdSeqCtrl*` identity strings `0x63eba4b8`/`0x63eba4e8`/`0x63eba521`/`0x63eba551`.
- Static only: the "level 0 is dead" reading comes from the emitter gate, not from a replay.

## 10. What this adds

The sequence controllers (enc, dec, their `If` and proxy variants) are now attributed site by site: each
log reports a specific state transition or message id, all of them live on the CodecDiagLog queue, and
eight "OK" legs are compiled in but suppressed by their own level argument. This complements E4045
(CdCtrlCore request/handler side) and E4047 (memory/pin side) without overlapping them.
