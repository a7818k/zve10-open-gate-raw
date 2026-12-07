# E0780 — Additional signed, packed and normalized imaging diagnostics

The offline input is the 16,674,456-byte ILCE-6400 2.00 av-cam.bin, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, at virtual base 0x635c6000. This pass promotes 52 previously unmapped indexed tags at the diagnostic boundary. The receipt has 53 unique comparison PCs across 19 Thumb checker entries and 20 raw command IDs. The eight named AF-area fields at one shared entry are replayed under both command IDs, yielding 61 command/field cases in the table.

The seed fields come from the local command work in [E0774](0774-avcam-compound-photo-settings.md), [E1777](1777-avcam-compound-imaging-and-lens-correction.md) and the companion [photo settings batch E0781](0781-avcam-photo-setting-boundaries.md). The audit excludes names already credited by E0770/E0771/E0773 and rejects any candidate whose complete indexed format-address set is absent from the independent replay.

| Cohort | New indexed tags | Distinct comparison PCs |
| --- | ---: | ---: |
| Compound photo settings | 34 | 35 |
| Lens and other imaging settings | 4 | 4 |
| Photo and AF request settings | 14 | 14 |
| **Total** | **52** | **53** |

## Distinguishing behavior

- The 0x40f3 RGB matrix checker compares nine signed little-endian halfwords, assembled from consecutive request bytes at +8..+0x19, against separate signed stored halfwords at 0x64408296..0x644082a7. It then compares u8 RGBMatrixSW at request +0x1a against u8 0x644082a8. High-byte-only and sign-bit changes exercise each coefficient independently.
- The 0x40c8 color-correction checker uses separate unsigned phase halfwords and signed gain bytes. The two 0x40da range-limit byte fields share the original printed label af_range_limit_drive_near and format VA 0x63f8186c. Distinct comparison PCs and operand locations establish both sites. The printed name alone does not identify the field.
- 0x402c and 0x402d compare a raw saved byte with Boolean request nonzero. Face record 0x409e and teleconverter 0x40af compare a raw saved byte with Boolean request exactly one. These four comparisons use r1 for the normalized request. A mismatch still forwards the original zero-extended request in r3. The verifier crosses all 256 byte values with saved 0 and 1 for each field.
- 0x4029 and 0x412d carry the same original checker pointer, 0x63bd7409. The replay verifies both raw records and their request bytes at the shared comparison PCs. In 0x402a, earlier AF-mode comparisons consume the same request byte. To isolate a later mismatch the verifier aligns those earlier saved fields with the changed request.
- 0x4000 follows the original field path with bit 4 at the log-control object +0xe0 clear. The original GOT pointer and its checked guest address are used. The alternate pre-log branch and later helpers reached after a normally returning mismatch logger are outside this pass.

Each proposed tag is DECOMPILED for the local diagnostic comparison and its first original logger boundary. Its request and settings pages are private and read-only to the guest. Only stack writes are allowed. Tests vary stored and request operands independently, change every constituent byte, check sign and upper bits, and verify nonzero equality. Markers 0, 2, 255 and 0x10001 skip the selected compare. The stop is either a caller return or the call boundary at 0x6393ff0c. The replay supplies no logger result and executes no output service, transport, or hardware.

## Reproduction

The standalone [verifier](../../tools/research/verify_avcam_imaging_fields.py) and [field manifest](../avcam-map/e0780-fields.json) need only the extracted original image, standard regenerated index, Capstone 5.0.7 and Unicorn 2.1.4. Run from the repository root.

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
out=artifacts/analysis/e0780-index
.venv/bin/python -m tools.research.avcam_indexer build "$image" --out "$out"
.venv/bin/python -m tools.research.verify_avcam_imaging_fields \
    "$image" docs/avcam-map/e0780-fields.json "$out/avcam_map.sqlite"
```

Expected output includes 52 tags, 61 command/field records, and 2,857 bounded original-code runs. The verifier checks all original pointer identities, equality destinations, mismatch format VA and registers, sampled operand reads and complete indexed tag-format address sets. Two passes produced identical receipts.

## Qualified fields

| Tag | Command | Compare PC | Stored operand | Request operand | Transform before comparison | Equality destination | Format VA |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `mov_size_req` | 0x4000 | 0x63bd677e | 0x64407c64 u32 | +0x08 u8 | identity | 0x63bd6792 | 0x63f7d210 |
| `frate_req` | 0x4000 | 0x63bd6798 | 0x64407c68 u32 | +0x09 u8 | identity | 0x63bd67aa | 0x63f7d249 |
| `mov_aspect_req` | 0x4000 | 0x63bd67ae | 0x64407c70 u32 | +0x0a u8 | identity | 0x63bd67c0 | 0x63f7d27f |
| `mov_sizeh_req` | 0x4000 | 0x63bd67c4 | 0x64407c74 u32 | +0x0d u8 | identity | 0x63bd67d6 | 0x63f7d2ba |
| `b_StrobeChargeEnable` | 0x402c | 0x63bd70f2 | 0x6440807c u8 | +0x08 u8 | nonzero | 0x63bd7106 | 0x63f7dde1 |
| `b_StrobePopup` | 0x402d | 0x63bd712a | 0x6440807d u8 | +0x08 u8 | nonzero | 0x63bd713e | 0x63f7de22 |
| `af_area` | 0x4029 | 0x63bd7420 | 0x64408104 u32 | +0x08 u8 | identity | 0x63bd7430 | 0x63f7e25f |
| `af_area_alt` | 0x4029 | 0x63bd7436 | 0x64408108 u32 | +0x11 u8 | identity | 0x63bd7446 | 0x63f7e293 |
| `focus_area_local_num` | 0x4029 | 0x63bd748a | 0x6440810c u16 | +0x0d u16 | identity | 0x63bd749a | 0x63f7e32f |
| `focus_area_semiwide_num` | 0x4029 | 0x63bd74a6 | 0x6440810e u16 | +0x0f u16 | identity | 0x63bd74b6 | 0x63f7e370 |
| `focus_area_semiwide_num_ex` | 0x4029 | 0x63bd74c2 | 0x64408110 u16 | +0x14 u16 | identity | 0x63bd74d2 | 0x63f7e3b4 |
| `focus_area_semimulti_num` | 0x4029 | 0x63bd74de | 0x64408112 u16 | +0x12 u16 | identity | 0x63bd74ee | 0x63f7e3fb |
| `spot_size` | 0x4029 | 0x63bd74f4 | 0x644081dc u32 | +0x16 u8 | identity | 0x63bd7504 | 0x63f7e440 |
| `focus_area_tracking_mode` | 0x4029 | 0x63bd750a | 0x644081e8 u32 | +0x17 u8 | identity | 0x63bd751e | 0x63f7e476 |
| `af_area` | 0x412d | 0x63bd7420 | 0x64408104 u32 | +0x08 u8 | identity | 0x63bd7430 | 0x63f7e25f |
| `af_area_alt` | 0x412d | 0x63bd7436 | 0x64408108 u32 | +0x11 u8 | identity | 0x63bd7446 | 0x63f7e293 |
| `focus_area_local_num` | 0x412d | 0x63bd748a | 0x6440810c u16 | +0x0d u16 | identity | 0x63bd749a | 0x63f7e32f |
| `focus_area_semiwide_num` | 0x412d | 0x63bd74a6 | 0x6440810e u16 | +0x0f u16 | identity | 0x63bd74b6 | 0x63f7e370 |
| `focus_area_semiwide_num_ex` | 0x412d | 0x63bd74c2 | 0x64408110 u16 | +0x14 u16 | identity | 0x63bd74d2 | 0x63f7e3b4 |
| `focus_area_semimulti_num` | 0x412d | 0x63bd74de | 0x64408112 u16 | +0x12 u16 | identity | 0x63bd74ee | 0x63f7e3fb |
| `spot_size` | 0x412d | 0x63bd74f4 | 0x644081dc u32 | +0x16 u8 | identity | 0x63bd7504 | 0x63f7e440 |
| `focus_area_tracking_mode` | 0x412d | 0x63bd750a | 0x644081e8 u32 | +0x17 u8 | identity | 0x63bd751e | 0x63f7e476 |
| `app_af_mode` | 0x402a | 0x63bd7586 | 0x64408170 u32 | +0x08 u8 | identity | 0x63bd7596 | 0x63f7e4bb |
| `af_mode` | 0x402a | 0x63bd759c | 0x644080c4 u32 | +0x08 u8 | identity | 0x63bd75ac | 0x63f7e4f3 |
| `face_record_on` | 0x409e | 0x63bd8cee | 0x644083e8 u8 | +0x08 u8 | exact-one | 0x63bd8d02 | 0x63f805f2 |
| `is_telecon_on` | 0x40af | 0x63bd9060 | 0x64407d78 u8 | +0x08 u8 | exact-one | 0x63bd9074 | 0x63f809e6 |
| `uc_color_correct_type` | 0x40c8 | 0x63bd956c | 0x644082c4 u32 | +0x08 u8 | identity | 0x63bd957c | 0x63f81065 |
| `uc_color_correct_ch` | 0x40c8 | 0x63bd9582 | 0x644082c8 u32 | +0x09 u8 | identity | 0x63bd9592 | 0x63f810a7 |
| `us_color_correct_phase1` | 0x40c8 | 0x63bd959e | 0x644082cc u16 | +0x0a u16 | identity | 0x63bd95ae | 0x63f810e7 |
| `uc_color_correct_range1` | 0x40c8 | 0x63bd95b4 | 0x644082ce u8 | +0x0c u8 | identity | 0x63bd95c4 | 0x63f8112b |
| `uc_color_correct_saturation1` | 0x40c8 | 0x63bd95ca | 0x644082cf u8 | +0x0d u8 | identity | 0x63bd95da | 0x63f8116f |
| `sc_color_correct_rgain1` | 0x40c8 | 0x63bd95e2 | 0x644082d0 s8 | +0x0e s8 | identity | 0x63bd95f2 | 0x63f811b8 |
| `sc_color_correct_bgain1` | 0x40c8 | 0x63bd95fa | 0x644082d1 s8 | +0x0f s8 | identity | 0x63bd960a | 0x63f811fc |
| `us_color_correct_phase2` | 0x40c8 | 0x63bd9616 | 0x644082d2 u16 | +0x10 u16 | identity | 0x63bd9626 | 0x63f81240 |
| `uc_color_correct_range2` | 0x40c8 | 0x63bd962c | 0x644082d4 u8 | +0x12 u8 | identity | 0x63bd963c | 0x63f81284 |
| `uc_color_correct_saturation2` | 0x40c8 | 0x63bd9642 | 0x644082d5 u8 | +0x13 u8 | identity | 0x63bd9652 | 0x63f812c8 |
| `sc_color_correct_rgain2` | 0x40c8 | 0x63bd965a | 0x644082d6 s8 | +0x14 s8 | identity | 0x63bd966a | 0x63f81311 |
| `sc_color_correct_bgain2` | 0x40c8 | 0x63bd9672 | 0x644082d7 s8 | +0x15 s8 | identity | 0x63bd9686 | 0x63f81355 |
| `set_hybrid_af_mode` | 0x40d7 | 0x63bd9b48 | 0x644081b4 u32 | +0x08 u8 | identity | 0x63bd9b5c | 0x63f817a2 |
| `set_af_range_limit` | 0x40d9 | 0x63bd9bb0 | 0x644081bc u32 | +0x08 u8 | identity | 0x63bd9bc4 | 0x63f8182d |
| `af_range_limit_drive_near` | 0x40da | 0x63bd9be8 | 0x644081c0 s8 | +0x08 s8 | identity | 0x63bd9bf8 | 0x63f8186c |
| `af_range_limit_drive_near` | 0x40da | 0x63bd9c00 | 0x644081c1 s8 | +0x09 s8 | identity | 0x63bd9c14 | 0x63f8186c |
| `us_iris_dial_no` | 0x40e0 | 0x63bd9d40 | 0x64407ee8 u16 | +0x08 u16 | identity | 0x63bd9d50 | 0x63f819fd |
| `uc_iris_dial_enable` | 0x40e0 | 0x63bd9d56 | 0x64407eec u32 | +0x0a u8 | identity | 0x63bd9d66 | 0x63f81a39 |
| `uc_iris_dial_backup` | 0x40e0 | 0x63bd9d6c | 0x64407ef0 u32 | +0x0b u8 | identity | 0x63bd9d80 | 0x63f81a79 |
| `LongFlashMode` | 0x40df | 0x63bd9de4 | 0x644080c0 u32 | +0x08 u8 | identity | 0x63bd9df8 | 0x63f81af5 |
| `HyperGainMode` | 0x40e2 | 0x63bd9ee8 | 0x64407ef4 u32 | +0x08 u8 | identity | 0x63bd9efc | 0x63f81c37 |
| `SilentShutterMode` | 0x40e3 | 0x63bd9f1c | 0x64407ef8 u32 | +0x08 u8 | identity | 0x63bd9f30 | 0x63f81c71 |
| `ss_RGBMatrixRR` | 0x40f3 | 0x63bda1a0 | 0x64408296 s16 | +0x08 s16 | identity | 0x63bda1b0 | 0x63f81fc5 |
| `ss_RGBMatrixRG` | 0x40f3 | 0x63bda1be | 0x64408298 s16 | +0x0a s16 | identity | 0x63bda1ce | 0x63f82000 |
| `ss_RGBMatrixRB` | 0x40f3 | 0x63bda1dc | 0x6440829a s16 | +0x0c s16 | identity | 0x63bda1ec | 0x63f8203b |
| `ss_RGBMatrixGR` | 0x40f3 | 0x63bda1fa | 0x6440829c s16 | +0x0e s16 | identity | 0x63bda20a | 0x63f82076 |
| `ss_RGBMatrixGG` | 0x40f3 | 0x63bda218 | 0x6440829e s16 | +0x10 s16 | identity | 0x63bda228 | 0x63f820b1 |
| `ss_RGBMatrixGB` | 0x40f3 | 0x63bda236 | 0x644082a0 s16 | +0x12 s16 | identity | 0x63bda246 | 0x63f820ec |
| `ss_RGBMatrixBR` | 0x40f3 | 0x63bda254 | 0x644082a2 s16 | +0x14 s16 | identity | 0x63bda264 | 0x63f82127 |
| `ss_RGBMatrixBG` | 0x40f3 | 0x63bda272 | 0x644082a4 s16 | +0x16 s16 | identity | 0x63bda282 | 0x63f82162 |
| `ss_RGBMatrixBB` | 0x40f3 | 0x63bda290 | 0x644082a6 s16 | +0x18 s16 | identity | 0x63bda2a0 | 0x63f8219d |
| `RGBMatrixSW` | 0x40f3 | 0x63bda2a6 | 0x644082a8 u8 | +0x1a u8 | identity | 0x63bda2ba | 0x63f821d8 |
| `en_s1_steady_shot_mode` | 0x40fb | 0x63bda60c | 0x644083a8 u32 | +0x08 u8 | identity | 0x63bda620 | 0x63f8258c |
| `ring_zoom_direction` | 0x40fc | 0x63bda640 | 0x644081f0 u32 | +0x08 u8 | identity | 0x63bda654 | 0x63f825cf |
| `ring_focus_direction` | 0x4110 | 0x63bdaa38 | 0x644081f4 u32 | +0x08 u8 | identity | 0x63bdaa4c | 0x63f82b2a |
