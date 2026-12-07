# E0771 — Imaging parameter comparisons and reused diagnostics

2026-11-28. The offline input is the 16,674,456-byte ILCE-6400 2.00 `av-cam.bin`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, at `0x635c6000`. All addresses below are guest virtual addresses. All input messages, initial settings and stacks used for execution are constructed fixtures.

The checker at +12 in a 16-byte command row can compare a field in the settings structure with part of the request. Under the active marker value of 1, equality skips the diagnostic. A mismatch reaches the common logger at `0x6393ff0c` with the format and checker name in r0/r1 and the current and requested values in r2/r3. Markers 0, 2 and 255 returned without executing the listed comparison in each replay. [E0770](0770-avcam-white-balance-diagnostics.md) describes five earlier fields.

The 236 newly reviewed tags each have one indexed format string. There are 243 reproduced comparison sites because some callbacks reuse a format. Two independent white-balance shift fields share the printed tag `wb_shift_LB`. The front electronic shutter, AE-lock and auto-review callbacks can all print `front_eshutter`. Thus the table identifies each occurrence by command, checker and compare PC. A repeated string does not imply the same setting address or request offset.

Each entry earned `DECOMPILED` for this named diagnostic. The signedness columns describe extension into the logger registers. A 32-bit word retains its bits during equality comparison. The tests use constructed settings and requests, with independent old-side and request-side changes, equal nonzero values, byte-position probes and sign-bit cases. The original Thumb code and helper execute with settings and request pages read-only. The stop precedes the original logging service. The review leaves logging internals, other conditions in each checker, units and physical effects open.

The original scan and its repeat yielded identical per-site witnesses. The independent reproduction below reads this table and checks both gates and operand values directly against the original image. It can be run from a clean checkout with Python and Unicorn 2.1.4. The qualification pass used Capstone 5.0.7 for the Thumb instruction boundaries.

| Tag | ID | Checker | Compare PC | Equal target | Old address | Old type | Request offset | Request type | Format VA |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `hsrec_time` | 0x4002 | CheckSetHSmovieRecTime | 0x63bd6834 | 0x63bd6848 | 0x64407d58 | u32 | 0x08 | u8 | 0x63f7d2f4 |
| `zoom_speed` | 0x4003 | CheckSetZoomDrive | 0x63bd686a | 0x63bd687a | 0x644080d8 | u8 | 0x09 | u8 | 0x63f7d32b |
| `zoom_drive` | 0x4003 | CheckSetZoomDrive | 0x63bd6880 | 0x63bd6890 | 0x644080dc | u32 | 0x08 | u8 | 0x63f7d362 |
| `zoom_trigger` | 0x4003 | CheckSetZoomDrive | 0x63bd6896 | 0x63bd68aa | 0x644080e0 | u32 | 0x0a | u8 | 0x63f7d399 |
| `wb_adjust_LB_Decimal` | 0x400c | CheckSetWBMode | 0x63bd6928 | 0x63bd6938 | 0x6440826a | s16 | 0x0b | s16 | 0x63f7d478 |
| `wb_adjust_CC_Decimal` | 0x400c | CheckSetWBMode | 0x63bd6946 | 0x63bd6956 | 0x6440826c | s16 | 0x0d | s16 | 0x63f7d4b9 |
| `wb_shift_LB` | 0x400d | CheckSetWBShift | 0x63bd69dc | 0x63bd69ec | 0x6440826e | s8 | 0x08 | s8 | 0x63f7d572 |
| `wb_shift_LB` | 0x400d | CheckSetWBShift | 0x63bd69f4 | 0x63bd6a08 | 0x6440826f | s8 | 0x09 | s8 | 0x63f7d572 |
| `drive_mode` | 0x400e | CheckSetDriveMode | 0x63bd6a32 | 0x63bd6a42 | 0x64407cc4 | u32 | 0x08 | u8 | 0x63f7d5aa |
| `drive_speed` | 0x400e | CheckSetDriveMode | 0x63bd6a48 | 0x63bd6a58 | 0x64407cc8 | u32 | 0x09 | u8 | 0x63f7d5e1 |
| `drive_speed` | 0x401b | CheckSetCapMode | 0x63bd6f68 | 0x63bd6f78 | 0x64407cc8 | u32 | 0x09 | u8 | 0x63f7d5e1 |
| `burst_count_max` | 0x400e | CheckSetDriveMode | 0x63bd6a70 | 0x63bd6a84 | 0x64407cc0 | u32 | 0x0a | u32 | 0x63f7d619 |
| `burst_count_max` | 0x401b | CheckSetCapMode | 0x63bd6fba | 0x63bd6fce | 0x64407cc0 | u32 | 0x0c | u32 | 0x63f7d619 |
| `self_timer` | 0x400f | CheckSetSelfTimer | 0x63bd6ab4 | 0x63bd6ac8 | 0x64407ccc | u32 | 0x08 | u8 | 0x63f7d655 |
| `is_on_still` | 0x4010 | CheckSetTcOnStill | 0x63bd6ae8 | 0x63bd6afc | 0x64408374 | u32 | 0x08 | u8 | 0x63f7d68c |
| `is_cap_mode` | 0x4011 | CheckSetTcCapMode | 0x63bd6b1c | 0x63bd6b30 | 0x64408378 | u32 | 0x08 | u8 | 0x63f7d6c4 |
| `is_on_movie` | 0x4012 | CheckSetTcOnMovie | 0x63bd6b50 | 0x63bd6b64 | 0x6440837c | u32 | 0x08 | u8 | 0x63f7d6fc |
| `is_type` | 0x4014 | CheckSetTcType | 0x63bd6bbc | 0x63bd6bd0 | 0x64408384 | u32 | 0x08 | u8 | 0x63f7d768 |
| `ezoom_mode` | 0x4015 | CheckSetEzoomOn | 0x63bd6bf2 | 0x63bd6c02 | 0x6440834c | u32 | 0x08 | u8 | 0x63f7d79c |
| `ezoom_rate` | 0x4015 | CheckSetEzoomOn | 0x63bd6c08 | 0x63bd6c18 | 0x64408350 | u8 | 0x09 | u8 | 0x63f7d7d3 |
| `ezoom_rate_dec` | 0x4015 | CheckSetEzoomOn | 0x63bd6c1e | 0x63bd6c32 | 0x64408351 | u8 | 0x0a | u8 | 0x63f7d80a |
| `DROLevel` | 0x4016 | CheckSetDroLevel | 0x63bd6c60 | 0x63bd6c74 | 0x64407e34 | u32 | 0x08 | u8 | 0x63f7d845 |
| `HDRLevel` | 0x4017 | CheckSetHdrLevel | 0x63bd6c94 | 0x63bd6ca8 | 0x64407e38 | u32 | 0x08 | u8 | 0x63f7d87a |
| `conv_lens` | 0x4018 | CheckSetConvertLensMode | 0x63bd6cc8 | 0x63bd6cdc | 0x6440849c | u32 | 0x08 | u8 | 0x63f7d8af |
| `scene` | 0x401d | CheckSetScnMode | 0x63bd6cfe | 0x63bd6d0e | 0x64407d7c | u32 | 0x08 | u8 | 0x63f7d8e5 |
| `stl_mov_select` | 0x401d | CheckSetScnMode | 0x63bd6d14 | 0x63bd6d28 | 0x64407d80 | u32 | 0x09 | u8 | 0x63f7d917 |
| `iscn_mode` | 0x401e | CheckSetIscnMode | 0x63bd6d50 | 0x63bd6d64 | 0x64408460 | u32 | 0x08 | u8 | 0x63f7d952 |
| `StrobeMode` | 0x4021 | CheckSetStrobeMode | 0x63bd6d86 | 0x63bd6d96 | 0x64408064 | u32 | 0x08 | u8 | 0x63f7d988 |
| `StrobeWirelessMode` | 0x4021 | CheckSetStrobeMode | 0x63bd6d9c | 0x63bd6db0 | 0x64408068 | u32 | 0x09 | u8 | 0x63f7d9bf |
| `sc_PShiftDrive` | 0x4022 | CheckSetPShiftDrive | 0x63bd6ddc | 0x63bd6dec | 0x64407e4b | s8 | 0x08 | s8 | 0x63f7d9fe |
| `uc_PShiftTimeout` | 0x4022 | CheckSetPShiftDrive | 0x63bd6df2 | 0x63bd6e06 | 0x64407e4e | u8 | 0x09 | u8 | 0x63f7da39 |
| `sc_ShutDrive` | 0x4023 | CheckSetShutDrive | 0x63bd6e2e | 0x63bd6e42 | 0x64407e71 | s8 | 0x08 | s8 | 0x63f7da76 |
| `sc_StrobeEvShift` | 0x4024 | CheckSetStrobeEvShift | 0x63bd6e64 | 0x63bd6e74 | 0x64408074 | s8 | 0x08 | s8 | 0x63f7daaf |
| `StrobeEvStep` | 0x4024 | CheckSetStrobeEvShift | 0x63bd6e7a | 0x63bd6e8e | 0x64408078 | u32 | 0x09 | u8 | 0x63f7daec |
| `RedEyeReductionMode` | 0x4025 | CheckSetRedEyeReductionMode | 0x63bd6eb4 | 0x63bd6ec8 | 0x64408070 | u32 | 0x08 | u8 | 0x63f7db25 |
| `nr_level` | 0x4019 | CheckSetNRLevel | 0x63bd6ee8 | 0x63bd6efc | 0x6440842c | u32 | 0x08 | u8 | 0x63f7db65 |
| `long_exp_nr` | 0x401a | CheckSetLongExpNR | 0x63bd6f1c | 0x63bd6f30 | 0x64408430 | u32 | 0x08 | u8 | 0x63f7db9a |
| `cap_mode` | 0x401b | CheckSetCapMode | 0x63bd6f52 | 0x63bd6f62 | 0x64407cd0 | u32 | 0x08 | u8 | 0x63f7dbd2 |
| `cap_stop_enable` | 0x401b | CheckSetCapMode | 0x63bd6f7e | 0x63bd6f8e | 0x64407cd4 | u32 | 0x0a | u8 | 0x63f7dc07 |
| `stl_file_format` | 0x401b | CheckSetCapMode | 0x63bd6f92 | 0x63bd6fa2 | 0x64407cb8 | u32 | 0x0b | u8 | 0x63f7dc43 |
| `bracket_mode` | 0x401c | CheckSetBracketMode | 0x63bd700e | 0x63bd701e | 0x64407cd8 | u32 | 0x08 | u8 | 0x63f7dc7f |
| `bracket_ev_width` | 0x401c | CheckSetBracketMode | 0x63bd7024 | 0x63bd7034 | 0x64407cdc | u32 | 0x09 | u8 | 0x63f7dcb8 |
| `bracket_ev_step` | 0x401c | CheckSetBracketMode | 0x63bd703a | 0x63bd704a | 0x64407ce0 | u8 | 0x0a | u8 | 0x63f7dcf5 |
| `bracket_level` | 0x401c | CheckSetBracketMode | 0x63bd7050 | 0x63bd7060 | 0x64407ce4 | u32 | 0x0b | u8 | 0x63f7dd31 |
| `bracket_order` | 0x401c | CheckSetBracketMode | 0x63bd7066 | 0x63bd707a | 0x64407ce8 | u32 | 0x0c | u8 | 0x63f7dd6b |
| `disp_resolution` | 0x4033 | CheckSetDispResolution | 0x63bd70b8 | 0x63bd70cc | 0x64407cec | u32 | 0x08 | u8 | 0x63f7dda5 |
| `HotshoeStrobe` | 0x402e | CheckSetHotshoeStrobe | 0x63bd715c | 0x63bd7170 | 0x64408080 | u32 | 0x08 | u8 | 0x63f7de5c |
| `HotshoeLancStrobe` | 0x402f | CheckSetHotshoeLancStrobe | 0x63bd7190 | 0x63bd71a4 | 0x64408084 | u32 | 0x08 | u8 | 0x63f7de96 |
| `CaExtStrobeStatus` | 0x4030 | CheckSetCaExtStrobe | 0x63bd71c6 | 0x63bd71d6 | 0x64408088 | u32 | 0x08 | u8 | 0x63f7ded4 |
| `CaExtStrobeMode` | 0x4030 | CheckSetCaExtStrobe | 0x63bd71dc | 0x63bd71f0 | 0x6440808c | u32 | 0x09 | u8 | 0x63f7df12 |
| `sc_IrisDrive` | 0x4031 | CheckSetIrisDrive | 0x63bd721c | 0x63bd722c | 0x64407e65 | s8 | 0x08 | s8 | 0x63f7df4e |
| `iris_switch` | 0x4031 | CheckSetIrisDrive | 0x63bd7232 | 0x63bd7242 | 0x64407e68 | u32 | 0x09 | u8 | 0x63f7df87 |
| `us_iris_abs_no` | 0x4031 | CheckSetIrisDrive | 0x63bd724e | 0x63bd725e | 0x64407e6c | u16 | 0x0a | u16 | 0x63f7dfbf |
| `us_iris_cont` | 0x4031 | CheckSetIrisDrive | 0x63bd726a | 0x63bd727e | 0x64407e6e | u16 | 0x0c | u16 | 0x63f7dffa |
| `IsoSpeedRate` | 0x4032 | CheckSetIsoSpeedRate | 0x63bd72b6 | 0x63bd72c6 | 0x64407e74 | u32 | 0x08 | u8 | 0x63f7e033 |
| `IsoSpeedRateMin` | 0x4032 | CheckSetIsoSpeedRate | 0x63bd72cc | 0x63bd72dc | 0x64407e78 | u32 | 0x09 | u8 | 0x63f7e06c |
| `IsoSpeedRateMax` | 0x4032 | CheckSetIsoSpeedRate | 0x63bd72e2 | 0x63bd72f2 | 0x64407e7c | u32 | 0x0a | u8 | 0x63f7e0a8 |
| `IsoSpeedRateMinAvailable` | 0x4032 | CheckSetIsoSpeedRate | 0x63bd72f8 | 0x63bd7308 | 0x64407e80 | u32 | 0x0b | u8 | 0x63f7e0e4 |
| `IsoSpeedRateMaxAvailable` | 0x4032 | CheckSetIsoSpeedRate | 0x63bd730e | 0x63bd731e | 0x64407e84 | u32 | 0x0c | u8 | 0x63f7e129 |
| `MultiShotNRLevel` | 0x4032 | CheckSetIsoSpeedRate | 0x63bd7324 | 0x63bd7338 | 0x64407e88 | u32 | 0x0d | u8 | 0x63f7e16e |
| `focus_speed` | 0x4027 | CheckSetFocusDrive | 0x63bd7380 | 0x63bd7394 | 0x644080ec | u8 | 0x08 | u8 | 0x63f7e1ab |
| `focus_cont_drive_dir` | 0x4080 | CheckSetFocusContDrive | 0x63bd73b4 | 0x63bd73c8 | 0x644080f4 | u32 | 0x08 | u8 | 0x63f7e1e3 |
| `af_drive_speed` | 0x4028 | CheckSetAfDriveSpeed | 0x63bd73e8 | 0x63bd73fc | 0x64408100 | u32 | 0x08 | u8 | 0x63f7e224 |
| `rev_af_mode` | 0x402a | CheckSetAfMode | 0x63bd75b2 | 0x63bd75c6 | 0x64408178 | u32 | 0x09 | u8 | 0x63f7e527 |
| `af_request` | 0x402b | CheckSetAfRequest | 0x63bd75f4 | 0x63bd7608 | 0x64408128 | u32 | 0x08 | u8 | 0x63f7e55f |
| `custom_wb_save_ch` | 0x4035 | CheckSetCustomWBSave | 0x63bd7628 | 0x63bd763c | 0x644082b0 | u32 | 0x08 | u8 | 0x63f7e596 |
| `sweep_direction` | 0x4037 | CheckSetPanoramaSetup | 0x63bd765e | 0x63bd766e | 0x64407d70 | u32 | 0x08 | u8 | 0x63f7e5d4 |
| `sweep_length` | 0x4037 | CheckSetPanoramaSetup | 0x63bd7674 | 0x63bd7688 | 0x64407d74 | u32 | 0x09 | u8 | 0x63f7e610 |
| `stl_aspect` | 0x4036 | CheckSetStillFormat | 0x63bd76b0 | 0x63bd76c0 | 0x64407cb0 | u32 | 0x09 | u8 | 0x63f7e649 |
| `stl_jpg_quality` | 0x4036 | CheckSetStillFormat | 0x63bd76c4 | 0x63bd76d4 | 0x64407cb4 | u32 | 0x0a | u8 | 0x63f7e680 |
| `stl_size_type` | 0x4036 | CheckSetStillFormat | 0x63bd76d8 | 0x63bd76e8 | 0x64407ca4 | u32 | 0x08 | u8 | 0x63f7e6bc |
| `stl_raw_format` | 0x4036 | CheckSetStillFormat | 0x63bd76ec | 0x63bd7700 | 0x64407cbc | u32 | 0x0b | u8 | 0x63f7e6f6 |
| `ir_light` | 0x4020 | CheckSetIrLight | 0x63bd7738 | 0x63bd774c | 0x64408494 | u32 | 0x08 | u8 | 0x63f7e731 |
| `AeMeter` | 0x4038 | CheckSetAeMeterMode | 0x63bd776e | 0x63bd777e | 0x64407ea0 | u32 | 0x08 | u8 | 0x63f7e766 |
| `AeMeterSpotSize` | 0x4038 | CheckSetAeMeterMode | 0x63bd7784 | 0x63bd7798 | 0x64407ea4 | u32 | 0x09 | u8 | 0x63f7e79a |
| `color_mode` | 0x4039 | CheckSetColorMode | 0x63bd77c0 | 0x63bd77d4 | 0x64408274 | u32 | 0x08 | u8 | 0x63f7e7d6 |
| `contrast` | 0x403a | CheckSetContrast | 0x63bd77f6 | 0x63bd780a | 0x64408278 | s8 | 0x08 | s8 | 0x63f7e80d |
| `saturation` | 0x403b | CheckSetSaturation | 0x63bd782a | 0x63bd783e | 0x64408279 | s8 | 0x08 | s8 | 0x63f7e842 |
| `sharpness` | 0x403c | CheckSetSharpness | 0x63bd785e | 0x63bd7872 | 0x6440827a | s8 | 0x08 | s8 | 0x63f7e879 |
| `brightness` | 0x403d | CheckSetBrightness | 0x63bd7892 | 0x63bd78a6 | 0x6440827b | s8 | 0x08 | s8 | 0x63f7e8af |
| `zone` | 0x403e | CheckSetZone | 0x63bd78c6 | 0x63bd78da | 0x6440827c | s8 | 0x08 | s8 | 0x63f7e8e6 |
| `anti_blink_mode` | 0x403f | CheckSetAntiBlinkMode | 0x63bd78f8 | 0x63bd790c | 0x64407cf0 | u32 | 0x08 | u8 | 0x63f7e917 |
| `af_light` | 0x4007 | CheckSetAfLight | 0x63bd792c | 0x63bd7940 | 0x644080cc | u32 | 0x08 | u8 | 0x63f7e953 |
| `EvStep` | 0x4046 | CheckSetEvStep | 0x63bd7960 | 0x63bd7974 | 0x64407e58 | u32 | 0x08 | u8 | 0x63f7e988 |
| `housing` | 0x404d | CheckSetHousingMode | 0x63bd7994 | 0x63bd79a8 | 0x644084a0 | u32 | 0x08 | u8 | 0x63f7e9bb |
| `sc_ExposureDrive` | 0x4048 | CheckSetManualExposureDrive | 0x63bd79ca | 0x63bd79de | 0x64407e3c | s8 | 0x08 | s8 | 0x63f7e9ef |
| `movie_color_space` | 0x404e | CheckSetMovieColorSpace | 0x63bd79fc | 0x63bd7a10 | 0x64408280 | u32 | 0x08 | u8 | 0x63f7ea2c |
| `still_color_space` | 0x4051 | CheckSetStillColorSpace | 0x63bd7a30 | 0x63bd7a44 | 0x64408284 | u32 | 0x08 | u8 | 0x63f7ea6a |
| `us_SpotMeterFocusX` | 0x4053 | CheckSetSpotMeterFocus | 0x63bd7a6c | 0x63bd7a7c | 0x64408060 | u16 | 0x08 | u16 | 0x63f7eaa8 |
| `us_SpotMeterFocusY` | 0x4053 | CheckSetSpotMeterFocus | 0x63bd7a88 | 0x63bd7a9c | 0x64408062 | u16 | 0x0a | u16 | 0x63f7eae7 |
| `eye_start_af` | 0x4054 | CheckSetEyeStartAF | 0x63bd7ac4 | 0x63bd7ad8 | 0x64408130 | u32 | 0x08 | u8 | 0x63f7eb26 |
| `tele_macro` | 0x4006 | CheckSetTeleMacro | 0x63bd7af8 | 0x63bd7b0c | 0x64408134 | u32 | 0x08 | u8 | 0x63f7eb5f |
| `sc_ExposureBias` | 0x4055 | CheckSetExposureBias | 0x63bd7b30 | 0x63bd7b40 | 0x64407e50 | s8 | 0x08 | s8 | 0x63f7eb96 |
| `ExposureBiasStep` | 0x4055 | CheckSetExposureBias | 0x63bd7b46 | 0x63bd7b56 | 0x64407e54 | u32 | 0x09 | u8 | 0x63f7ebd2 |
| `uc_ExposureBiasSW` | 0x4055 | CheckSetExposureBias | 0x63bd7b5c | 0x63bd7b70 | 0x64407e4f | u8 | 0x0a | u8 | 0x63f7ec0f |
| `custom_wb_req_data_ch` | 0x4052 | CheckSetReqCustomWBData | 0x63bd7ba0 | 0x63bd7bb4 | 0x644082b8 | u32 | 0x08 | u8 | 0x63f7ec4d |
| `kknr_level` | 0x4057 | CheckSetKKNRLevel | 0x63bd7bd4 | 0x63bd7be8 | 0x64408438 | u32 | 0x08 | u8 | 0x63f7ec8f |
| `dial_spinal` | 0x4058 | CheckSetDialSpinal | 0x63bd7c08 | 0x63bd7c1c | 0x644084a4 | u32 | 0x08 | u8 | 0x63f7ecc6 |
| `uc_FaderStatus` | 0x4059 | CheckSetFaderStatus | 0x63bd7c3c | 0x63bd7c50 | 0x6440843c | u8 | 0x08 | u8 | 0x63f7ecfe |
| `focus_macro` | 0x405a | CheckSetFocusMacroMode | 0x63bd7c70 | 0x63bd7c84 | 0x64408138 | u32 | 0x08 | u8 | 0x63f7ed39 |
| `bg_focus_level` | 0x4056 | CheckSetBackgroundDefocusLevel | 0x63bd7ca4 | 0x63bd7cb8 | 0x64408440 | u32 | 0x08 | u8 | 0x63f7ed71 |
| `uc_AutoBacklightMode` | 0x405b | CheckSetAutoBacklightMode | 0x63bd7cd8 | 0x63bd7cec | 0x64407ead | u8 | 0x08 | u8 | 0x63f7edac |
| `uc_NDMode` | 0x405d | CheckSetNDMode | 0x63bd7d0c | 0x63bd7d20 | 0x64407eae | u8 | 0x08 | u8 | 0x63f7eded |
| `cinematone_mode` | 0x4060 | CheckSetCinematoneMode | 0x63bd7d40 | 0x63bd7d54 | 0x64408288 | u32 | 0x08 | u8 | 0x63f7ee23 |
| `PantiltAutocapture` | 0x4063 | CheckSetPantiltAutocapture | 0x63bd7d74 | 0x63bd7d88 | 0x64407eb4 | u32 | 0x08 | u8 | 0x63f7ee5f |
| `video_light_mode` | 0x4061 | CheckSetVideoLightMode | 0x63bd7da8 | 0x63bd7dbc | 0x64408488 | u32 | 0x08 | u8 | 0x63f7ee9e |
| `video_light_level` | 0x4062 | CheckSetVideoLightLevel | 0x63bd7ddc | 0x63bd7df0 | 0x64408490 | u32 | 0x08 | u8 | 0x63f7eedb |
| `us_SpotMeterX` | 0x4064 | CheckSetTouchSpotMeter | 0x63bd7e18 | 0x63bd7e28 | 0x64407e40 | u16 | 0x08 | u16 | 0x63f7ef19 |
| `us_SpotMeterY` | 0x4064 | CheckSetTouchSpotMeter | 0x63bd7e34 | 0x63bd7e48 | 0x64407e42 | u16 | 0x0a | u16 | 0x63f7ef53 |
| `spotX` | 0x4065 | CheckSetTouchSpotFocus | 0x63bd7e78 | 0x63bd7e88 | 0x644080e8 | u16 | 0x08 | u16 | 0x63f7e2cb |
| `spotY` | 0x4065 | CheckSetTouchSpotFocus | 0x63bd7e94 | 0x63bd7ea8 | 0x644080ea | u16 | 0x0a | u16 | 0x63f7e2fd |
| `sc_AgcLimit` | 0x406a | CheckSetAgcLimit | 0x63bd8474 | 0x63bd8484 | 0x64407e8c | s8 | 0x08 | s8 | 0x63f7fa63 |
| `uc_AgcLimitMode` | 0x406a | CheckSetAgcLimit | 0x63bd848a | 0x63bd849e | 0x64407e8d | u8 | 0x09 | u8 | 0x63f7fa9b |
| `uc_IrisDriveMode` | 0x406b | CheckSetIrisDriveMode | 0x63bd84c4 | 0x63bd84d8 | 0x64407e64 | u8 | 0x08 | u8 | 0x63f7fad7 |
| `uc_ShutDriveMode` | 0x406c | CheckSetShutDriveMode | 0x63bd84f8 | 0x63bd850c | 0x64407e70 | u8 | 0x08 | u8 | 0x63f7fb14 |
| `uc_AutoLockMode` | 0x406d | CheckSetAutoLockMode | 0x63bd852c | 0x63bd8540 | 0x64407e5c | u8 | 0x08 | u8 | 0x63f7fb51 |
| `still_date_stamp_mode` | 0x406e | CheckSetStillDateStampMode | 0x63bd8560 | 0x63bd8574 | 0x64408470 | u32 | 0x08 | u8 | 0x63f7fb8d |
| `still_date_stamp_style` | 0x406f | CheckSetStillDateStampStyle | 0x63bd8594 | 0x63bd85a8 | 0x64408474 | u32 | 0x08 | u8 | 0x63f7fbcf |
| `hotshoe_video_light` | 0x4070 | CheckSetHotShoeVideoLight | 0x63bd85c8 | 0x63bd85dc | 0x6440848c | u32 | 0x08 | u8 | 0x63f7fc12 |
| `hotshoe_ir_light` | 0x4071 | CheckSetHotShoeIrLight | 0x63bd85fc | 0x63bd8610 | 0x64408498 | u32 | 0x08 | u8 | 0x63f7fc52 |
| `exp_comp` | 0x4072 | CheckSetExpCmp | 0x63bd8630 | 0x63bd8644 | 0x64407eb8 | u32 | 0x08 | u8 | 0x63f7fc8f |
| `priority_setup` | 0x4073 | CheckSetPrioritySetupAfRelease | 0x63bd8666 | 0x63bd8676 | 0x64408140 | u32 | 0x08 | u8 | 0x63f7fcc4 |
| `priority_setup_af_c` | 0x4073 | CheckSetPrioritySetupAfRelease | 0x63bd867c | 0x63bd8690 | 0x64408144 | u32 | 0x09 | u8 | 0x63f7fcff |
| `s1af` | 0x407a | CheckSetS1Af | 0x63bd8720 | 0x63bd8734 | 0x64408148 | u32 | 0x08 | u8 | 0x63f7fdcc |
| `sc_MShiftDrive` | 0x407b | CheckSetSyncMShiftDrive | 0x63bd8756 | 0x63bd876a | 0x64407ebc | s8 | 0x08 | s8 | 0x63f7fdfd |
| `StrobeControlMode` | 0x407c | CheckSetStrobeControlMode | 0x63bd8788 | 0x63bd879c | 0x6440809c | u32 | 0x08 | u8 | 0x63f7fe38 |
| `defocus_cont` | 0x407d | CheckSetBackgroundDefocusControl | 0x63bd87bc | 0x63bd87d0 | 0x6440814c | u32 | 0x08 | u8 | 0x63f7fe76 |
| `auto_advance_cont` | 0x407f | CheckSetAutoAdvanceCont | 0x63bd87f0 | 0x63bd8804 | 0x64407cf4 | u32 | 0x08 | u8 | 0x63f7feaf |
| `focus_zoom_caution_req` | 0x4082 | CheckSetFocusZoomCautionReq | 0x63bd8824 | 0x63bd8838 | 0x64408150 | u32 | 0x08 | u8 | 0x63f7feed |
| `optical_preview` | 0x4084 | CheckSetOpticalPreview | 0x63bd88cc | 0x63bd88e0 | 0x64407ec0 | u32 | 0x08 | u8 | 0x63f7fff0 |
| `optical_preview` | 0x4085 | CheckSetNoLensRelease | 0x63bd8900 | 0x63bd8914 | 0x6440816c | u32 | 0x08 | u8 | 0x63f7fff0 |
| `auto_advance_image_extract` | 0x4087 | CheckSetAutoAdvanceImageExtract | 0x63bd8934 | 0x63bd8948 | 0x64407cf8 | u32 | 0x08 | u8 | 0x63f8002c |
| `e_mnt_ext_strobe_mode` | 0x4089 | CheckSetEMntExtStrobe | 0x63bd8968 | 0x63bd897c | 0x644080a0 | u32 | 0x08 | u8 | 0x63f80073 |
| `change_af_mf_mode` | 0x408b | CheckSetChangeAfMfMode | 0x63bd899c | 0x63bd89b0 | 0x64408164 | u32 | 0x08 | u8 | 0x63f800b5 |
| `focus_hold_mode` | 0x408c | CheckSetFocusHoldMode | 0x63bd89d0 | 0x63bd89e4 | 0x64408168 | u32 | 0x08 | u8 | 0x63f800f3 |
| `uc_OUCrankMode` | 0x408f | CheckSetOUCrankMode | 0x63bd8a06 | 0x63bd8a16 | 0x64407ec4 | u8 | 0x08 | u8 | 0x63f8012f |
| `uc_OUCrankFrameRate` | 0x408f | CheckSetOUCrankMode | 0x63bd8a1c | 0x63bd8a30 | 0x64407ec5 | u8 | 0x09 | u8 | 0x63f8016a |
| `date_rec_mode` | 0x4096 | CheckSetDateRecMode | 0x63bd8a58 | 0x63bd8a6c | 0x644084ac | u32 | 0x08 | u8 | 0x63f801aa |
| `lv_reflect` | 0x4098 | CheckSetLiveviewDisplay | 0x63bd8ac0 | 0x63bd8ad4 | 0x64407ec8 | u32 | 0x08 | u8 | 0x63f80225 |
| `front_eshutter` | 0x4099 | CheckSetFrontEshutter | 0x63bd8af4 | 0x63bd8b08 | 0x64407ed0 | u32 | 0x08 | u8 | 0x63f8025c |
| `front_eshutter` | 0x40a8 | CheckSetAELockMode | 0x63bd8e8c | 0x63bd8ea0 | 0x64407eb1 | u8 | 0x08 | u8 | 0x63f8025c |
| `front_eshutter` | 0x40ae | CheckSetAutoReviewTime | 0x63bd9020 | 0x63bd9034 | 0x64407d40 | u32 | 0x08 | u8 | 0x63f8025c |
| `custom_wb_setting_display` | 0x409c | CheckSetCWBSettingDisplay | 0x63bd8cb0 | 0x63bd8cc4 | 0x644082c0 | u32 | 0x08 | u8 | 0x63f805ac |
| `super_resolution` | 0x40a0 | CheckSetSuperResolution | 0x63bd8d20 | 0x63bd8d34 | 0x6440839c | u32 | 0x08 | u8 | 0x63f8062d |
| `shading_correction` | 0x40a1 | CheckSetShadingCorrection | 0x63bd8d54 | 0x63bd8d68 | 0x64407d94 | u32 | 0x08 | u8 | 0x63f8066a |
| `chroma_aberr_correction` | 0x40a2 | CheckSetChromaAberrCorrection | 0x63bd8d88 | 0x63bd8d9c | 0x64407d9c | u32 | 0x08 | u8 | 0x63f806a9 |
| `distortion_correction` | 0x40a3 | CheckSetDistortionCorrection | 0x63bd8dbc | 0x63bd8dd0 | 0x64407d8c | u32 | 0x08 | u8 | 0x63f806ed |
| `manual_strobe_level` | 0x40a5 | CheckSetManualStrobeLevel | 0x63bd8df0 | 0x63bd8e04 | 0x644080bc | u32 | 0x08 | u8 | 0x63f8072f |
| `object_tracking_mode` | 0x40a6 | CheckSetObjectTrackingMode | 0x63bd8e24 | 0x63bd8e38 | 0x64408401 | u8 | 0x08 | u8 | 0x63f8076f |
| `expand_focus_time` | 0x40a7 | CheckSetExpandFocusTime | 0x63bd8e58 | 0x63bd8e6c | 0x64408360 | u32 | 0x08 | u8 | 0x63f807b0 |
| `expand_focus_spinal` | 0x40a9 | CheckSetExpandFocusSpinal | 0x63bd8ec0 | 0x63bd8ed4 | 0x64408364 | u32 | 0x08 | u8 | 0x63f807ee |
| `mf_assist_mode` | 0x40aa | CheckSetMfAssistMode | 0x63bd8ef4 | 0x63bd8f08 | 0x64408370 | u32 | 0x08 | u8 | 0x63f8082e |
| `lens_distortion_data` | 0x40ab | CheckSetLensCorrectionData | 0x63bd8f2a | 0x63bd8f3a | 0x64407d90 | u32 | 0x08 | u8 | 0x63f80869 |
| `lens_shading_data` | 0x40ab | CheckSetLensCorrectionData | 0x63bd8f40 | 0x63bd8f50 | 0x64407d98 | u32 | 0x09 | u8 | 0x63f808aa |
| `lens_chroma_aberr_data` | 0x40ab | CheckSetLensCorrectionData | 0x63bd8f56 | 0x63bd8f66 | 0x64407da0 | u32 | 0x0a | u8 | 0x63f808e8 |
| `lens_pfr_data` | 0x40ab | CheckSetLensCorrectionData | 0x63bd8f6c | 0x63bd8f80 | 0x64407da4 | u32 | 0x0b | u8 | 0x63f8092b |
| `uc_ManualExposureMode` | 0x40ac | CheckSetManualExposureMode | 0x63bd8fb8 | 0x63bd8fcc | 0x64407ed4 | u8 | 0x08 | u8 | 0x63f80965 |
| `smile_shutter_mode` | 0x40ad | CheckSetSmileShutterMode | 0x63bd8fec | 0x63bd9000 | 0x64407d10 | u32 | 0x08 | u8 | 0x63f809a7 |
| `movrec_mode_req` | 0x40b0 | CheckSetMovieRecMode | 0x63bd9094 | 0x63bd90a8 | 0x64407d54 | u32 | 0x08 | u8 | 0x63f80a20 |
| `s1_key_on` | 0x40b2 | CheckSetS1KeyOn | 0x63bd90c8 | 0x63bd90dc | 0x64407dcc | u32 | 0x08 | u8 | 0x63f80a5c |
| `enter_key_on` | 0x40b3 | CheckSetEnterKeyOn | 0x63bd90fc | 0x63bd9110 | 0x64407dd0 | u32 | 0x08 | u8 | 0x63f80a92 |
| `auto_framing_mode` | 0x40b5 | CheckSetAutoFramingMode | 0x63bd9164 | 0x63bd9178 | 0x64408464 | u32 | 0x08 | u8 | 0x63f80b09 |
| `ExtNdMode` | 0x40b7 | CheckSetExtNdMode | 0x63bd91e4 | 0x63bd91f8 | 0x64407e60 | u32 | 0x08 | u8 | 0x63f80b8f |
| `ul_direct_zoom_mag` | 0x40b9 | CheckSetDirectZoom | 0x63bd922a | 0x63bd923e | 0x644083a0 | u32 | 0x08 | u32 | 0x63f80bc5 |
| `PushAutoIrisMode` | 0x40be | CheckSetPushAutoIrisMode | 0x63bd92e0 | 0x63bd92f4 | 0x64407ed8 | u32 | 0x08 | u8 | 0x63f80c7c |
| `ShotTransitionMode` | 0x40bf | CheckSetShotTransitionMode | 0x63bd9348 | 0x63bd935c | 0x64408188 | u32 | 0x08 | u8 | 0x63f80cf6 |
| `ShotTransitionStore` | 0x40c0 | CheckSetShotTransitionStore | 0x63bd937c | 0x63bd9390 | 0x64408190 | u32 | 0x08 | u8 | 0x63f80d35 |
| `ShotTransitionExec` | 0x40c1 | CheckSetShotTransitionExec | 0x63bd93b2 | 0x63bd93c2 | 0x64408198 | u32 | 0x08 | u8 | 0x63f80d75 |
| `ShotTransitionTime` | 0x40c1 | CheckSetShotTransitionExec | 0x63bd93da | 0x63bd93ee | 0x644081a4 | u32 | 0x09 | u32 | 0x63f80db4 |
| `ShotTransitionTime` | 0x40cf | CheckSetShotTransitionCheck | 0x63bd98a6 | 0x63bd98ba | 0x644081a4 | u32 | 0x09 | u32 | 0x63f80db4 |
| `manual_lens_correction_sw` | 0x40c7 | CheckSetManualLensCorrection | 0x63bd9416 | 0x63bd9426 | 0x64407dac | u32 | 0x08 | u8 | 0x63f80df3 |
| `color_shd_R_level` | 0x40c7 | CheckSetManualLensCorrection | 0x63bd942e | 0x63bd943e | 0x64408444 | s8 | 0x09 | s8 | 0x63f80e39 |
| `color_shd_B_level` | 0x40c7 | CheckSetManualLensCorrection | 0x63bd9446 | 0x63bd9456 | 0x64408445 | s8 | 0x0a | s8 | 0x63f80e77 |
| `color_shd_mid_level` | 0x40c7 | CheckSetManualLensCorrection | 0x63bd945e | 0x63bd946e | 0x64408446 | s8 | 0x0b | s8 | 0x63f80eb5 |
| `shd_level` | 0x40c7 | CheckSetManualLensCorrection | 0x63bd9476 | 0x63bd9486 | 0x64408447 | s8 | 0x0c | s8 | 0x63f80ef5 |
| `shd_mid_level` | 0x40c7 | CheckSetManualLensCorrection | 0x63bd948e | 0x63bd949e | 0x64408448 | s8 | 0x0d | s8 | 0x63f80f2b |
| `chroma_aberr_R_level` | 0x40c7 | CheckSetManualLensCorrection | 0x63bd94a6 | 0x63bd94b6 | 0x64408449 | s8 | 0x0e | s8 | 0x63f80f65 |
| `chroma_aberr_B_level` | 0x40c7 | CheckSetManualLensCorrection | 0x63bd94be | 0x63bd94ce | 0x6440844a | s8 | 0x0f | s8 | 0x63f80fa6 |
| `distortion_level` | 0x40c7 | CheckSetManualLensCorrection | 0x63bd94d6 | 0x63bd94e6 | 0x6440844b | s8 | 0x10 | s8 | 0x63f80fe7 |
| `distortion_mid_level` | 0x40c7 | CheckSetManualLensCorrection | 0x63bd94ee | 0x63bd9502 | 0x6440844c | s8 | 0x11 | s8 | 0x63f81024 |
| `zm_speed_setting` | 0x40c9 | CheckSetZoomSpeedSetting | 0x63bd96fc | 0x63bd9710 | 0x644081a8 | u32 | 0x08 | u8 | 0x63f81399 |
| `wb_lock` | 0x40ca | CheckSetWBLock | 0x63bd9730 | 0x63bd9744 | 0x6440828c | u32 | 0x08 | u8 | 0x63f813d6 |
| `touch_spot_color_X` | 0x40cd | CheckSetTouchSpotColor | 0x63bd97e0 | 0x63bd97f0 | 0x644082d8 | u16 | 0x08 | u16 | 0x63f81484 |
| `touch_spot_color_Y` | 0x40cd | CheckSetTouchSpotColor | 0x63bd97fc | 0x63bd9810 | 0x644082da | u16 | 0x0a | u16 | 0x63f814c3 |
| `ul_ShutLowLimit` | 0x40ce | CheckSetShutLowLimit | 0x63bd984a | 0x63bd985e | 0x64407edc | u32 | 0x08 | u32 | 0x63f81502 |
| `ShotTransitionCheck` | 0x40cf | CheckSetShotTransitionCheck | 0x63bd987e | 0x63bd988e | 0x644081a0 | u32 | 0x08 | u8 | 0x63f8153e |
| `underwater_mode` | 0x40d0 | CheckSetUnderwaterMode | 0x63bd98e0 | 0x63bd98f4 | 0x64407dd4 | u32 | 0x08 | u8 | 0x63f8157e |
| `movie_af_sensibility` | 0x40d1 | CheckSetMovieAFSensibility | 0x63bd9914 | 0x63bd9928 | 0x644081ac | u32 | 0x08 | u8 | 0x63f815ba |
| `movie_af_lock_on_range_level` | 0x4121 | CheckSetMovieAFLockOnRange | 0x63bd9948 | 0x63bd995c | 0x64408200 | u32 | 0x08 | u8 | 0x63f815fb |
| `RefocusPoint_X` | 0x4122 | CheckSetMovieAFRefocusPoint | 0x63bd9984 | 0x63bd9994 | 0x64408204 | u16 | 0x08 | u16 | 0x63f81644 |
| `RefocusPoint_Y` | 0x4122 | CheckSetMovieAFRefocusPoint | 0x63bd99a0 | 0x63bd99b4 | 0x64408206 | u16 | 0x0a | u16 | 0x63f8167f |
| `s1aelock` | 0x40d5 | CheckSetS1AELock | 0x63bd9b14 | 0x63bd9b28 | 0x64407ee0 | u32 | 0x08 | u8 | 0x63f8176d |
| `MovieAutoSlowshutMode` | 0x40db | CheckSetMovieAutoSlowShutMode | 0x63bd9c3c | 0x63bd9c50 | 0x64407ee4 | u32 | 0x08 | u8 | 0x63f818b2 |
| `uc_zoom_drive_asign` | 0x40dc | CheckSetZoomDriveAssign | 0x63bd9c70 | 0x63bd9c84 | 0x644081c4 | u32 | 0x08 | u8 | 0x63f818f4 |
| `uc_zoom_speed_type` | 0x40dd | CheckSetZoomDriveSpeed | 0x63bd9ca6 | 0x63bd9cb6 | 0x644081c8 | u32 | 0x08 | u8 | 0x63f81934 |
| `ul_zoom_fixed_speed_num` | 0x40dd | CheckSetZoomDriveSpeed | 0x63bd9cce | 0x63bd9cde | 0x644081cc | u32 | 0x09 | u32 | 0x63f81973 |
| `ul_zoom_fixed_speed_denom` | 0x40dd | CheckSetZoomDriveSpeed | 0x63bd9cf6 | 0x63bd9d0a | 0x644081d0 | u32 | 0x0d | u32 | 0x63f819b7 |
| `view_angle_type` | 0x40de | CheckSetViewAngleType | 0x63bd9db0 | 0x63bd9dc4 | 0x64408388 | u32 | 0x08 | u8 | 0x63f81ab9 |
| `ee_frate_mode_req` | 0x40e1 | CheckSetStillEeFrameRateMode | 0x63bd9e18 | 0x63bd9e2c | 0x64407cfc | u32 | 0x08 | u8 | 0x63f81b2f |
| `ee_frate_mode_req_hi_speed` | 0x410d | CheckSetStillHiSpeedEeFrameRateMode | 0x63bd9e4c | 0x63bd9e60 | 0x64407d00 | u32 | 0x08 | u8 | 0x63f81b6d |
| `ee_frate_mode_by_hdmi` | 0x40eb | CheckSetEeFrameRateMode_HDMI | 0x63bd9e80 | 0x63bd9e94 | 0x64407d04 | u32 | 0x08 | u8 | 0x63f81bb4 |
| `ee_frate_mode_by_evf` | 0x40ec | CheckSetEeFrameRateMode_EVF | 0x63bd9eb4 | 0x63bd9ec8 | 0x64407d08 | u32 | 0x08 | u8 | 0x63f81bf6 |
| `af_area_point_ctrl` | 0x40e4 | CheckSetAfAreaPointCtrl | 0x63bd9f50 | 0x63bd9f64 | 0x6440817c | u32 | 0x08 | u8 | 0x63f81caf |
| `still_af_sensibility` | 0x40e5 | CheckSetStillAFSensibility | 0x63bd9f84 | 0x63bd9f98 | 0x644081b0 | u32 | 0x08 | u8 | 0x63f81cee |
| `push_auto_focus_mode` | 0x40e6 | CheckSetPushAutoFocusMode | 0x63bd9fb8 | 0x63bd9fcc | 0x64408180 | u32 | 0x08 | u8 | 0x63f81d2f |
| `stepzoom_ring_mode` | 0x40e7 | CheckSetStepZoomMode | 0x63bd9fec | 0x63bda000 | 0x644081d4 | u32 | 0x08 | u8 | 0x63f81d70 |
| `pre_af` | 0x40e8 | CheckSetPreAf | 0x63bda020 | 0x63bda034 | 0x644081e0 | u32 | 0x08 | u8 | 0x63f81daf |
| `focus_infinity` | 0x40e9 | CheckSetFocusInfinity | 0x63bda054 | 0x63bda068 | 0x644080fc | u8 | 0x08 | u8 | 0x63f81de2 |
| `movie_af_drive_speed` | 0x40ea | CheckSetMovieAfDriveSpeed | 0x63bda088 | 0x63bda09c | 0x644081e4 | u32 | 0x08 | u8 | 0x63f81e1d |
| `ForceCapLevelOn` | 0x40ed | CheckSetForceCapLevelControl | 0x63bda320 | 0x63bda334 | 0x64407f00 | u32 | 0x08 | u8 | 0x63f82210 |
| `us_ForceCapLevel` | 0x40ee | CheckSetForceCapLevel | 0x63bda35a | 0x63bda36e | 0x64407f04 | u16 | 0x08 | u16 | 0x63f8224c |
| `us_ForceCapLevelID` | 0x40ef | CheckSetForceCapLevelID | 0x63bda392 | 0x63bda3a6 | 0x64407f06 | u16 | 0x08 | u16 | 0x63f82289 |
| `ExGammaTableOn` | 0x40f0 | CheckSetExGammaTableControl | 0x63bda3c6 | 0x63bda3d6 | 0x64407f08 | u32 | 0x08 | u8 | 0x63f822c8 |
| `PictureEffectGammaForceOFF` | 0x40f0 | CheckSetExGammaTableControl | 0x63bda3dc | 0x63bda3ec | 0x64407f0c | u32 | 0x09 | u8 | 0x63f82303 |
| `ul_ExGammaTablePointer` | 0x40f0 | CheckSetExGammaTableControl | 0x63bda404 | 0x63bda418 | 0x64407f10 | u32 | 0x0a | u32 | 0x63f8234a |
| `ss_PictureControlEVShiftCont` | 0x40f1 | CheckSetPictureControlEvShift | 0x63bda450 | 0x63bda464 | 0x64407f14 | s16 | 0x08 | s16 | 0x63f8238d |
| `sc_Sharpness_gain` | 0x40f4 | CheckSetSharpnessGain | 0x63bda488 | 0x63bda498 | 0x6440844d | s8 | 0x08 | s8 | 0x63f823d6 |
| `ColorGradingSW` | 0x40f4 | CheckSetSharpnessGain | 0x63bda49e | 0x63bda4b2 | 0x64408450 | u32 | 0x09 | u8 | 0x63f82414 |
| `procolor_mode` | 0x40f7 | CheckSetProcolorMode | 0x63bda570 | 0x63bda584 | 0x6440847c | u32 | 0x08 | u8 | 0x63f824d4 |
| `extVideoLightStatus` | 0x40f9 | CheckSetExtVideoLightStatus | 0x63bda5a4 | 0x63bda5b8 | 0x64407f18 | u32 | 0x08 | u8 | 0x63f8250e |
| `extVideoLightMode` | 0x40fa | CheckSetExtVideoLightMode | 0x63bda5d8 | 0x63bda5ec | 0x64407f1c | u32 | 0x08 | u8 | 0x63f8254e |
| `motion_shot_mode` | 0x40fd | CheckSetMotionShotMode | 0x63bda674 | 0x63bda688 | 0x64407d14 | u32 | 0x08 | u8 | 0x63f8260f |
| `isoAutoMinShutSpeedMode` | 0x4104 | CheckSetIsoAutoMinShutSpeed | 0x63bda85a | 0x63bda86a | 0x64407f2c | u32 | 0x08 | u8 | 0x63f828bc |
| `ul_IsoAutoMinShutSpeedDenom` | 0x4104 | CheckSetIsoAutoMinShutSpeed | 0x63bda882 | 0x63bda892 | 0x64407f30 | u32 | 0x09 | u32 | 0x63f82900 |
| `us_IsoAutoMinShutSpeedNumer` | 0x4104 | CheckSetIsoAutoMinShutSpeed | 0x63bda89e | 0x63bda8b2 | 0x64407f34 | u16 | 0x0d | u16 | 0x63f82948 |
| `shutterType` | 0x4105 | CheckSetShutterType | 0x63bda8e0 | 0x63bda8f4 | 0x64407efc | u32 | 0x08 | u8 | 0x63f82990 |
| `STFMode` | 0x4106 | CheckSetSTFMode | 0x63bda916 | 0x63bda926 | 0x64408524 | u32 | 0x08 | u8 | 0x63f829c8 |
| `STFLevel` | 0x4106 | CheckSetSTFMode | 0x63bda92c | 0x63bda940 | 0x64408528 | u32 | 0x09 | u8 | 0x63f829fc |
| `uc_VOLPFMode` | 0x410b | CheckSetVOLPFMode | 0x63bda968 | 0x63bda97c | 0x64408454 | u32 | 0x08 | u8 | 0x63f82a31 |
| `uc_VignettingPrevention` | 0x410e | CheckSetVignettingPrevention | 0x63bda9d0 | 0x63bda9e4 | 0x644083d0 | u32 | 0x08 | u8 | 0x63f82aa2 |
| `uc_CapAESmoothingEnable` | 0x410f | CheckSetCapAeSmoothing | 0x63bdaa04 | 0x63bdaa18 | 0x644083d4 | u8 | 0x08 | u8 | 0x63f82ae6 |
| `StdExposureStep` | 0x4115 | CheckSetStandardExposureSetting | 0x63bdaa6e | 0x63bdaa7e | 0x64407f36 | u8 | 0x08 | u8 | 0x63f82b6b |
| `StdExposureShiftMulti` | 0x4115 | CheckSetStandardExposureSetting | 0x63bdaa86 | 0x63bdaa96 | 0x64407f37 | s8 | 0x09 | s8 | 0x63f82ba7 |
| `StdExposureShiftCenter` | 0x4115 | CheckSetStandardExposureSetting | 0x63bdaa9e | 0x63bdaaae | 0x64407f38 | s8 | 0x0a | s8 | 0x63f82be9 |
| `StdExposureShiftSpot` | 0x4115 | CheckSetStandardExposureSetting | 0x63bdaab6 | 0x63bdaac6 | 0x64407f39 | s8 | 0x0b | s8 | 0x63f82c2c |
| `StdExposureShiftHighlight` | 0x4115 | CheckSetStandardExposureSetting | 0x63bdaace | 0x63bdaade | 0x64407f3a | s8 | 0x0c | s8 | 0x63f82c6d |
| `StdExposureShiftAverage` | 0x4115 | CheckSetStandardExposureSetting | 0x63bdaae6 | 0x63bdaafa | 0x64407f3b | s8 | 0x0d | s8 | 0x63f82cb3 |
| `touch_shooting_mode` | 0x412e | CheckSetTouchShootingMode | 0x63bdab40 | 0x63bdab54 | 0x64408403 | u8 | 0x08 | u8 | 0x63f82cf7 |
| `eye_select_mode` | 0x4133 | CheckSetEyeSelectMode | 0x63bdab74 | 0x63bdab88 | 0x64408418 | u32 | 0x08 | u8 | 0x63f82d37 |
| `interval_rec_exec_state` | 0x4134 | CheckSetIntervalRecExecState | 0x63bdac10 | 0x63bdac24 | 0x64407d30 | u32 | 0x08 | u8 | 0x63f82deb |
| `tracking_eye_select` | 0x4135 | CheckSetTrackingEyeSelectMode | 0x63bdaba8 | 0x63bdabbc | 0x64408420 | u32 | 0x08 | u8 | 0x63f82d73 |
| `af_priority_iris_drive_mode` | 0x4137 | CheckAfPriorityIrisDriveMode | 0x63bdac44 | 0x63bdac58 | 0x64407f50 | u32 | 0x08 | u8 | 0x63f82e2f |
| `eye_af_mode` | 0x4138 | CheckSetEyeAfMode | 0x63bdabdc | 0x63bdabf0 | 0x6440841c | u32 | 0x08 | u8 | 0x63f82db3 |

## Replay the table

Save the following as `replay_fields.py` and run `python replay_fields.py /path/to/av-cam.bin docs/evidence/0771-avcam-imaging-parameter-comparisons.md`. The expected result is 243 verified comparison sites.

```python
"""Recheck the measured diagnostic fields in E0771 against the original image."""
import hashlib
import re
import struct
import sys
from collections import defaultdict
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_LR, UC_ARM_REG_SP
from unicorn.arm_const import UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3

image = Path(sys.argv[1]).read_bytes()
record = Path(sys.argv[2]).read_text()
assert hashlib.sha256(image).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base, message, stack, sentinel, logger = 0x635c6000, 0x1000000, 0x2000000, 0x3000000, 0x6393ff0c
table = dict((cid, checker) for cid, _, _, checker in
             struct.iter_unpack("<4I", image[0xfb13c8:0xfb13c8 + 285 * 16]))
fields = defaultdict(list)
for line in record.splitlines():
    if line.startswith("| `") and line.count("|") == 11:
        tag, cid, label, compare, equal, old, a, offset, b, fmt = line.strip("|").split("|")
        rows = fields[int(cid, 16)]
        rows.append((tag.strip(" `"), label.strip(), int(compare, 16), int(equal, 16),
                     int(old, 16), a.strip(), int(offset, 16), b.strip(), int(fmt, 16)))

def source_string(address):
    assert base <= address < base + len(image)
    return image[address-base:address-base+256].split(b"\0", 1)[0].decode("ascii")

def encoded(raw, kind):
    return int.from_bytes(raw, "little", signed=kind.startswith("s")) & 0xffffffff

def verify(cid, row):
    tag, label, compare, equal, old, old_type, offset, new_type, fmt = row
    assert 0x63bd5000 <= table[cid] < 0x63bdb000
    vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for start, length in ((0x63bd5000, 0x6000), (0x63be0000, 4096)):
        vm.mem_map(start, length, UC_PROT_READ | UC_PROT_EXEC)
        vm.mem_write(start, image[start-base:start-base+length])
    vm.mem_map(0x64407000, 8192, UC_PROT_READ)
    vm.mem_map(message, 4096, UC_PROT_READ)
    vm.mem_map(stack, 4096, UC_PROT_READ | UC_PROT_WRITE)
    vm.mem_map(sentinel, 4096, UC_PROT_EXEC)
    vm.mem_map(logger & ~4095, 4096, UC_PROT_EXEC)
    context = vm.context_save()
    path = []
    def observe(uc, pc, size, _):
        path.append(pc)
        if pc == logger:
            uc.emu_stop()
    vm.hook_add(UC_HOOK_CODE, observe)

    def trial(gate, saved, requested, expected):
        vm.mem_write(old, saved)
        vm.mem_write(message + offset, requested)
        vm.context_restore(context)
        for reg, v in ((UC_ARM_REG_R0, message), (UC_ARM_REG_R1, gate),
                       (UC_ARM_REG_LR, sentinel | 1), (UC_ARM_REG_SP, stack + 2048)):
            vm.reg_write(reg, v)
        path.clear()
        vm.emu_start(table[cid], sentinel, count=1600)
        assert vm.reg_read(UC_ARM_REG_PC) == expected, (tag, gate, path[-1])
        if gate != 1:
            assert compare not in path
        else:
            assert compare in path
            if expected == sentinel:
                assert equal in path[path.index(compare)+1:] or equal == sentinel
            else:
                assert vm.reg_read(UC_ARM_REG_R0) == fmt
                assert f"[{tag}]" in source_string(fmt)
                assert source_string(vm.reg_read(UC_ARM_REG_R1)) == label
                assert vm.reg_read(UC_ARM_REG_R2) == encoded(saved, old_type)
                assert vm.reg_read(UC_ARM_REG_R3) == encoded(requested, new_type)

    m, n = int(old_type[1:])//8, int(new_type[1:])//8
    same = 0x37
    trial(1, same.to_bytes(m, "little"), same.to_bytes(n, "little"), sentinel)
    for gate in (0, 2, 255):
        trial(gate, bytes(m), (1).to_bytes(n, "little"), sentinel)
    for side, width in enumerate((m, n)):
        for value in [0x80 << (8 * (width-1)), (1 << (8 * width))-1,
                      *(1 << (8*j) for j in range(width))]:
            inputs = [bytes(m), bytes(n)]
            inputs[side] = value.to_bytes(width, "little")
            trial(1, *inputs, logger)

for command, rows in fields.items():
    for field in rows:
        verify(command, field)
print(sum(map(len, fields.values())), "verified comparison sites")
```
