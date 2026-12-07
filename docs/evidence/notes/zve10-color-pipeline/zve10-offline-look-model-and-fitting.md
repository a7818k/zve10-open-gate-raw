# ZV-E10 offline look model and fitting reference

The four-stage software model consumes pre-style linear red, green and blue (RGB) samples and predicts standard RGB output. Use it for fitting and independent implementation tests. Camera calibration, dynamic behavior and the hardware interpolation kernel remain separate sources of variation.

| Stage | Implementation convention |
| --- | --- |
| Matrix | Nine row-major coefficients divided by 1024. With colors stored as rows, evaluate rgb @ matrix.T. Matrix rows represent output channels. |
| Gamma | Insert a zero anchor and linearly interpolate the absolute per-channel input. Divide curve codes by 1023 and restore the input sign. |
| Chroma | Form red-minus-green and blue-minus-green, select shear by the opposite difference's sign, select gain by the post-shear channel sign, clip chroma to ±0.5, reconstruct and clip RGB. |
| Color grid | Convert to luma and color differences, compress chroma in the nonlinear model, interpolate three residuals, add the corrections divided by 256, expand chroma and return to bounded RGB. |

## Gamma axis

The default exponents are [2,2,3,4,4,4,4,3,3]. Segment starts are [0,32,64,128,256,512,1024,2048,4096]. Widths are [32,32,64,128,256,512,1024,2048,4096]. For exponent e, emit 2^e knots. For k from 1 to 2^e, the axis value is 256 × min(8191, start + (width >> e) × k) / (128 × 16383). The defaults produce 96 knots. Ordinates and axis are distinct input data.

The default exponents above are in offline axis traversal order. The [native porting reference](zve10-native-color-porting-reference.md) records the runtime segment-array permutation.

## Eight effective terms and 24 export terms

Let r = R−G and b = B−G. The first four stored coefficients define s[0..3] in steps of 1/256. The last four define g[0..3] in steps of 1/128.

| Step | Operation |
| --- | --- |
| Red shear | Cr = r + b × s[2 if b < 0 else 0]. |
| Blue shear | Cb = b + r × s[3 if r < 0 else 1]. |
| Red gain | Cr × g[3 if Cr < 0 else 1]. |
| Blue gain | Cb × g[2 if Cb < 0 else 0]. |
| Reconstruction | After chroma clipping, add [1.402Cr, −0.7141Cr−0.3441Cb, 1.772Cb] to luma and clamp each output to [0,1]. Default luma weights are [19,38,7]/64. |

For input [0.5,0.25,0.125], four zero shears and four stored gains of 64, luma is 0.310546875. After gain, Cr is 0.125 and Cb is −0.0625. The expected reconstructed output is [0.485796875,0.242790625,0.199796875]. This is an analytical model vector.

Version-two coef24 is eight base values followed by two eight-value dynamic correction groups. At the model's zero-delta reference, add [−32,−32,−32,−32,128,128,128,128] to the first eight entries and clip the shear codes to [−256,255] and the gain codes to [0,255]. The fit estimates eight effective terms at this reference and can retain factory Standard corrections in export. The full firmware state-dependent equation requires separate verification.

## Grid data and fitting

The software model uses fitted chroma companding and eight-corner interpolation. The firmware grid converter uses integer tables before packing. Evaluate the two procedures against their respective measurements or test vectors. The recipe's grid_1620 field, when enabled, has 405 unsigned 32-bit words. Decode to logical 405 × 3 using the inverse of the packing permutation. A zero grid and a disabled stage are distinct test configurations because the enabled stage still runs through color conversion and model math.

The fitter supports a three-dimensional .cube Lookup Table (LUT), a Digital Camera Profile (.dcp), and matching ungraded Standard and target images. The .cube path has standard RGB and Display P3 options. The profile path accepts base profile and illuminant settings. In the paired image path, both images should correspond spatially.

1. Generate or load reference and target samples. Invert the calibrated Standard reference to estimate pre-style model inputs.
2. Fit the matrix, Gamma and effective chroma coefficients. Quantize the candidate recipe and compute its residual against the target.
3. Fit the residual grid and refine it using the perceptual objective. The command accepts --no-grid for the first three stages and --joint-polish for supported alternating refinement rounds.
4. Export a .zvelook recipe. Read the companion .fit.json and compare held-out baseline, first-three-stage and full-model results. Measure actual camera accuracy separately.

Parser-checked example for a supplied target file, from the source checkout:

    python training/fit_look.py --cube target.cube --cube-space srgb --id port-test --name "Port Test" --fast -o out/port-test.zvelook

After fitting, the published packer command is `python tools/pack_bundle.py out/port-test.zvelook -o out/port-test.bin`. The command has no bundled target or generated recipe in this reference. For a portable fixture, pin the source and calibration, share the input target, and record per-stage results for neutral gray, an asymmetric color, both signs of each color difference and a saturated edge. Compare float results and quantized exported fields independently.

Sources: [forward model](https://github.com/dino2048/ZV-E10-Custom-LUT/blob/main/training/pipeline_model.py), [fitter](https://github.com/dino2048/ZV-E10-Custom-LUT/blob/main/training/fit_look.py), [grid serialization](https://github.com/dino2048/ZV-E10-Custom-LUT/blob/main/training/zve10_grid_forward.py).
