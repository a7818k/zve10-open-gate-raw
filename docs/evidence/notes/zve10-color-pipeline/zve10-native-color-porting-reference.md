# ZV-E10 2.02 native color parameter and porting reference

Target: first-generation ZV-E10, firmware 2.02, av-cam.bin. Function addresses below are file offsets. Runtime virtual address equals file offset plus 0x635C6000. Expressions such as B[3]+0x50 denote object-relative fields. B, T and S are analysis labels. Locate corresponding producers and consumers independently on the ILCE-6400.

## Matrix and chroma

| Offset or field | Role and evidence |
| --- | --- |
| 0x822740 | Style coordinator, parent anchor for matrix, chroma, grid and publication paths. |
| 0x53AAA4 | Chroma producer. Eight signed 16-bit effective terms at B[3]+0x36. The result is conditionally copied to B[2]+0x6A. |
| 0x53BA04 | Matrix producer. Nine signed 16-bit terms at B[3]+0x50 and a transposed representation at T+0xAE. |
| 0x53C268 | Tail-call publisher. Trace the output arguments to determine which active fields are consumed. |
| B[3]+0 and +1 | Active style identifiers. Observed pairs: Standard 0/0, Vivid 1/1, Portrait 2/2. |

Factory bank 0x30001 is an anchor for source matrices and chroma. Runtime tracing found Vivid coefficient index 1, while the static recipe had suggested slot 5. The plugin's post-calculation design preserves factory source tables. The tagged build script enables dynamic chroma for its normal build. The table below describes that configuration.

Trace producer output, conditional copy, publication and consumer in that order. Identify the destination's lifetime and whether an intermediate copy makes one field stale. Use an asymmetric matrix to detect transposition, and compare effective chroma at fixed and changed white balance. The exported 24 terms contain eight base terms and two eight-term correction groups. The live eight-term object contains the effective coefficients after calculation.

## Two Gamma submission paths

| Path | Function chain and fields |
| --- | --- |
| Live view | 0x619B74 interpolator; 0x854982 parameter copier. Curve at copier destination +0x27C, nine exponent values at +0x3FC. The curve block occupies 0x180 bytes for 96 code values with 10-bit precision. Entry counters and a darkened preview were observed. |
| Still capture | 0x7C4976 → 0x537B54 → 0x82ABCA → 0x822740 → … → 0x8622F2. Writer 0x63D6F8 produces the curve and exponent data observed at S+0x3CC8 and S+0x3E48. Commit entry 0x8622F2 tail-calls 0x66902C. The aligned tail-call at 0x862338 was modified in the documented experiment, darkening still output while preview stayed stable. |

Keep code precision, storage width, curve length and whole-block length separate. Check the axis associated with each consumer. The ILCE-6400 EC_Gamma and FC SetGammaTable observations are independent anchors for that build. For a port, record call frequency, synchronous versus retained buffers, stack use and the restoration behavior. The ZV-E10 release notes describe a previous automatic high dynamic range capture restart and Gamma wrapper changes.

## Grid selection, source, packing and refresh

| Offset or object | Meaning |
| --- | --- |
| 0x539918 / 0x539C98 / 0x822EC6 | Grid and auxiliary path anchors. Identify source selection, generator and downstream consumer separately. |
| B[3]+0x64 | Runtime source pointer, potentially byte-aligned. Source record is 1,280 bytes. |
| B[3]+4 / +0x68 | Selector and generation-branch fields. Vivid grid bank 0x30006 is a source anchor. |
| 0x539280 | Grid generator containing the branch called ConvSD == 1. |
| 0x538DD0 / 0x538D94 | Color-difference expansion and compression readers. |
| 0x90F844 / 0xA17921 | Expansion and compression table file offsets. |
| 0x90F4FE | Logical-to-physical permutation table anchor. |

The source grid has three 405-byte planes starting at offsets 0, 405 and 810, followed by 65 trailing bytes. The public codec reads plane elements as signed bytes. The generated grid has 405 little-endian 32-bit words, 1,620 bytes total. For logical node i, store the word at physical index perm[i]. The three corrections lie in [−64,63]. Store each as its low seven bits in fields starting at bits 16, 8 and 0. The sign bit within each field is bit 6. Example: the triplet (−64,−1,63) gives word 0x00407F3F and bytes 3F 7F 40 00. Use a one-node test at an index moved by the permutation to detect reversal.

Source edits required a style switch to regenerate the grid in the documented experiment. Restoration required the same trigger. The post-calculation path has a different boundary. Capture the generated 1,620-byte block and follow the pointer accepted by the consumer. The tagged implementation switches a pointer in the destination descriptor, as detailed below. The ConvSD conversion branch and the fitted pixel-response model have separate validation data. Five published ILCE-6400 expansion nodes match the ZV-E10 table. Full-table identity and hardware interpolation remain open.

## Installed sites in the v0.3.2 dynamic-chroma build

| Function | File offset | Runtime address | Tagged implementation |
| --- | ---: | ---: | --- |
| Coordinator entry | `0x822740` | `0x63DE8740` | `zvc_fl24_coord_entry` |
| Chroma reader detour | `0x53A85E` | `0x63B0085E` | `reader_detour`, gated on the expected consumer context and full chroma mode |
| Packed-grid adapter | `0x8264A8` | `0x63DEC4A8` | `grid_adapter_entry(dest, compact)` |
| Preview Gamma site | `0x8549B2` | `0x63E1A9B2` | `preview_gamma_entry` |
| Still Gamma site | `0x862338` | `0x63E28338` | Tail branch via the configured stub at `0x63E2E474` |

The build script enables dynamic chroma. The installer selects the coordinator entry and reader detour under that configuration. It also defines a legacy coordinator site at runtime `0x63DE876E` for an alternate build path. The site table and address constants take precedence over comments when interpreting the tagged implementation.

**Matrix.** After running the native stages in their original order, the coordinator applies the active snapshot before the final native continuation. With the matrix enabled and the relevant pointers valid, it writes nine signed 16-bit entries to `B[3]+0x50` and writes the transposed layout to `T+0xAE`; the second write uses index order `0,3,6,1,4,7,2,5,8`. Here `B[3]` is the pointer loaded from `B+0x0C`; `T` is the pointer loaded through the first pointer in `B`.

**Dynamic chroma.** The reader detour checks the caller context and full chroma mode before populating the consumer's 48-byte output. With eight signed 16-bit values per group, offsets 0, 16 and 32 receive the corrected base, corrected base plus the first delta group, and corrected base plus the second delta group. The corrected base includes the correction returned by the native helper at runtime `0x63B024B5` (Thumb function pointer). The coordinator may then adjust the effective eight-term result. It writes `B[3]+0x36` and also `B[2]+0x6A` when both `S+3` and `S+1` are nonzero and the secondary pointer is present. This post-stage requires valid objects and zero flags at `S+0x4E` and `S+0xC4`. It skips the adjustment when the detour already applied the recipe, strength is 10 and saturation adjustment is zero. Without a detour hit, the post-stage can derive the effective output from the base and the native correction helper.

**Packed grid.** The adapter copies 18 bytes from `compact+0x99` to the start of `dest`. The native packed-grid pointer is the little-endian word at `compact+0xAC` and the native enable byte is at `compact+0xB0`. The adapter writes the selected pointer at `dest+0x14` and the enable byte at `dest+0x18`. With an active grid, these refer to the plugin-owned packed buffer and enable value 1. The block contains 1,620 bytes elsewhere in memory. In the restore path, the adapter replays the native pointer, or a zero grid when the native pointer is null, with enable value 1. In ordinary bypass, the native pointer and enable value pass through. The grid snapshot carries a pointer and generation, so a port should preserve buffer lifetime across downstream consumption.

**Gamma axis handling.** The runtime wrapper takes the actual nine exponent words from the caller and can resample the recipe's 96-point curve to that axis. In the runtime array, segment indices are visited in the order `0,1,3,2,5,4,7,6,8`. The offline fitting reference gives its model exponents in axis traversal order. Keep those representations explicit when moving data between implementations.

Evidence: [installer and address constants](https://github.com/dino2048/ZV-E10-Custom-LUT/blob/v0.3.2/src/fl4_kmod/module_fl4.c), [wrappers and output writes](https://github.com/dino2048/ZV-E10-Custom-LUT/blob/v0.3.2/src/fl4_kmod/stub_fl4.c), [build configuration](https://github.com/dino2048/ZV-E10-Custom-LUT/blob/v0.3.2/src/fl4_kmod/build_fl4.py). This is a tagged-source comparison. The prebuilt module and the corresponding ILCE-6400 runtime objects still require independent verification.

## Validation sequence

1. Record firmware identity, function offsets, call frequency and consumed object fields. Compare observed producer output with the destination immediately before publication.
2. Run baseline, one-stage change and restoration with a fixed scene, exposure and white balance. Measure preview and captured stills independently. Exercise each supported shooting mode.
3. Validate style switching, preset changes, disabling the effect and restart. Check whether downstream state regenerates and whether a modified value is copied into settings.
4. Add the full look only after individual stages pass. Attach the firmware build, mode, input recipe, changed fields and observed images to each result.

Sources: [ZV-E10 development notes](https://github.com/dino2048/ZV-E10-Custom-LUT/blob/main/docs/bionz-x-dev-notes.en.md), [grid codec](https://github.com/dino2048/ZV-E10-Custom-LUT/blob/main/training/zve10_grid_forward.py), [release history](https://github.com/dino2048/ZV-E10-Custom-LUT), [ILCE-6400 evidence](https://github.com/ivica00/bionz-x-research/issues/1186).
