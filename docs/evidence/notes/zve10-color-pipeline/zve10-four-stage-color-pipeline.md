# ZV-E10 four-stage color model and chroma grid evidence

This note covers the first-generation Sony ZV-E10 running firmware 2.02 and compares its grid generator with the ILCE-6400 2.00 findings in [#1186](https://github.com/ivica00/bionz-x-research/issues/1186). The four-stage ordering below describes the offline ZV-E10 fitting model. Its output is an approximation of the camera response.

| Stage | Model and camera observations |
| --- | --- |
| Color matrix | A 3×3 transform. The ZV-E10 producer exposes nine signed 16-bit coefficients. |
| Gamma | A 96-point curve. Live view and still capture have separate submission paths on the ZV-E10. In camera tests, changing live-view Gamma darkened preview while still JPEG images remained within measurement noise. Changing the capture curve darkened still images while preview stayed unchanged. |
| Chroma | Four shear and four gain terms applied to color differences. The offline optimizer fits eight effective coefficients at a reference state. |
| Color correction grid | Five luminance knots and nine knots on each chroma axis. The 405 nodes carry signed seven-bit increments. A nonlinear chroma model better describes the observed camera response near neutral colors. |

See the [ZV-E10 development notes](https://github.com/dino2048/ZV-E10-Custom-LUT/blob/main/docs/bionz-x-dev-notes.en.md) for the still and live-view observations and [the offline model](https://github.com/dino2048/ZV-E10-Custom-LUT/blob/main/training/pipeline_model.py) for the fitting conventions.

## Implementation references

- [Native color parameter and porting reference](zve10-native-color-porting-reference.md) maps the v0.3.2 patch sites, descriptor layouts and validation boundaries.
- [Offline look model and fitting reference](zve10-offline-look-model-and-fitting.md) specifies the forward model, recipe encoding and fitter.

## Eight effective chroma coefficients

The model starts with red-minus-green and blue-minus-green. Each chroma channel adds a shear term proportional to the opposite color difference. The sign of that opposite difference selects its shear. The sign of the resulting channel then selects its gain. The model clips each chroma channel to ±0.5 in normalized coordinates. The first four stored coefficients represent shear in steps of 1/256. The last four represent gain in steps of 1/128.

The ZV-E10 export represents 24 values as eight base coefficients plus two groups of eight factory dynamic corrections. The fitting process estimates eight effective coefficients at one reference state and retains the factory corrections in export. The A6400 chroma routine identified in the [upstream discussion](https://github.com/ivica00/bionz-x-research/issues/1186#issuecomment-7384028886) is a related investigation point for extending the Look Lab model.

## Nonlinear chroma grid

A static inspection of ZV-E10 2.02 `av-cam.bin` located two tables used by the grid generator. Runtime addresses equal file offsets plus `0x635C6000`. The image's SHA-256 (Secure Hash Algorithm, 256 bits) digest is `bc6cba98c1ce5ef9c7692b9701ed855c25958d285a646ef90dc3fdf398f5c4fa`.

| Data | File offset | Runtime address | Layout |
| --- | --- | --- | --- |
| Luminance axis | `0x90F828` | `0x63ED5828` | Five unsigned 16-bit knots, 0 through 256 in steps of 64 |
| Chroma axis | `0x90F832` | `0x63ED5832` | Nine signed 16-bit knots, −128 through 128 in steps of 32 |
| Expansion table | `0x90F844` | `0x63ED5844` | 129 unsigned 16-bit entries, 258 bytes |
| Compression table | `0xA17921` | `0x63FDD921` | 513 unsigned 8-bit entries, 513 bytes |

The expansion reader at runtime address `0x63AFEDD0` maps signed chroma codes from ±128 to ±512. The compression reader at `0x63AFED94` maps ±512 back to ±128. Both index by magnitude, restore the sign, and saturate outside their input ranges. The same pair serves both chroma axes.

| Encoded knot | ZV-E10 expanded code | A6400 expanded code reported in #1186 | Expanded code ÷ 4, both builds | ZV-E10 fitted blue-difference coordinate |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 0 | 0 | 0.00 | 0.00 |
| 32 | 55 | 55 | 13.75 | 14.19 |
| 64 | 143 | 143 | 35.75 | 36.60 |
| 96 | 285 | 285 | 71.25 | 72.02 |
| 128 | 512 | 512 | 128.00 | 128.00 |

Both builds place the expansion table immediately after the 18-byte chroma axis. All five published A6400 expansion samples match. Full-table identity is pending comparison of the A6400 byte ranges. The ZV-E10 digests for the raw table bytes, in file order, are:

- Expansion, 258 bytes: `699ae461076dfad44866dd5bfa150b527bee7bcffdc4ef937489c96b66c7e963`
- Compression, 513 bytes: `6915bfb6c7727c88e6979f1cc15f4ae52a3c41be63abd48535efde98f06b7e6c`

### Grid conversion branch

In the ZV-E10 grid generator at runtime address `0x63B01280`, the branch referred to as `ConvSD == 1` adds each signed chroma increment to its encoded knot after scaling it with an arithmetic `(3 × delta) >> 2`. It expands both chroma components, runs the color transform using a fixed-point matrix with 14 fractional bits, and compresses the transformed chroma. It then subtracts the original encoded knots, scales the differences with `(difference × 5461) >> 12`, and clamps the stored chroma increments to [−64, 63]. These scale factors describe the grid conversion routine. Per-pixel interpolation, the exact hardware output scale, and branch selection by shooting mode remain open.

### Camera response

In ZV-E10 still-image probes, the response peaked near chroma magnitudes 0.15 and 0.17 on the blue- and red-difference axes, respectively, in the probe's normalized coordinates. The uniform-axis model predicted 0.25 for both. The fitted coordinates in the comparison table come from the software model. The probe peaks come from camera output. The original nonlinear grid observation was raised by @hlpers9183-bit in [ZV-E10-Custom-LUT #4](https://github.com/dino2048/ZV-E10-Custom-LUT/issues/4). The follow-up camera probes, fitting implementation, and ZV-E10 firmware comparison were performed in the ZV-E10 project. @ivica00 identified the A6400 tables in [#1186](https://github.com/ivica00/bionz-x-research/issues/1186#issuecomment-7384028886).

### Table-reader test vectors

| ZV-E10 reader | Input | Expected output |
| --- | ---: | ---: |
| Expand | 0 | 0 |
| Expand | −32 | −55 |
| Expand | 128 | 512 |
| Expand | −129 | −512 |
| Compress | 0 | 0 |
| Compress | −32 | −21 |
| Compress | 512 | 128 |
| Compress | −513 | −128 |
