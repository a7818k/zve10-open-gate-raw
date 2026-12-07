# E8150. Stock receiver profile matching the physical M-mode register sample

The retained ILCE-6400 manual-mode live-view sample is consistent with sensor key `0x03`, drive `0x1e`. Its firmware profile specifies an active area of 1996 × 800 and a precision field of 11. The identification uses two observable bytes per receiver word. It holds among the 19 stock profiles under the stated initial conditions. The physical receipt omits the running ORIL hash, the shutter state, sensor packets and frame identifiers. A separate ILCE-6400 acquisition identified a different ORIL build. This match identifies a compatible register configuration. [Physical build identification](1880-avcam-live-service-table-irq-routing-and-build-identity.md)

## Inputs and repeatability

Use the ILCE-6400 v2.00 ORIL at `0x635c6000` (16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`). The [physical observation](../dfeout-map/live-mmio-m-mode.jsonl) is pinned at SHA-256 `062a2a6bdd8aa95346edb44d7cc2cf3fd5742de05f6634f0eef1fc239040916f`. The test expands zero words only within successfully read windows. It uses the original kernel and linked modules, Cortex-A9 Unicorn 2.1.4, five-million-instruction bound, bank-zero sensor initialization and explicit MMIO state from [E8143](8143-dfeout-mode-timing-and-preview-callers.md). Both checks run offline. No camera access is needed.

```sh
python -m unittest -v tests.test_dfeout_physical_receiver_profile
```

The first check requires the matching updater. The second additionally checks the hashes of the two retained full-system E8143 traces. [Regression](../../tests/test_dfeout_physical_receiver_profile.py)

## Which settings the stock programs distinguish

For each of 19 keys from `0x63e12f8c`, a fresh guest runs lookup `0x63cdde38` and receiver setup `0x637913b4` on the original controller. The runtime bytes are `3, 2, 15, 15` from the independent live firmware observation in [E8148](8148-dfeout-stock-p2s-and-receiver.md). Each call issues 43 ordered device stores, including 33 in the SLVS receiver aperture. Three profiles share one complete 43-store program. The other sixteen share a second complete program. That second group includes 6000 × 4000 at precision 12, 1996 × 1122 at 11 and 1752 × 986 at 11. The serial-receiver setup alone cannot distinguish those sensor formats. Row geometry and precision are taken from the stock tables at `0x63e129e8` and `0x63e1260c`. [Sensor-table investigation](0599-av-cam-debayer-psf-and-imx284-readout.md)

On the same key the original parameter builder `0x6378d554` supplies the mode record. Original acquisition `0x63d37fbc`, timing setup `0x63d200e8` and parameter programming `0x63d1fc34` run with a stock-allocated channel, sync bytes +4/+5 set to one and the original driver resource selection. Every measured call returns with zero service or kernel substitutions. For each profile the regression keeps the last full-width store at each of 36 input-receiver (`0xfc0a1200`) and 49 link-formatter (`0xfc0a1300`) word addresses. Multiple writes to the same address count once in this comparison.

## Matching the saved physical words

The physical DFE words in these windows have two identical halfwords. A direct 32-bit comparison matches only 26 of the 36 receiver words for key `0x03`. To test the observation without presuming a hardware bus layout, the regression tries every one of the 256 ways to select four bytes, with repetition, from an original little-endian 32-bit store. A candidate must use the same rule for all 36 addresses. Across 19 profiles and 256 rules there is exactly one perfect match: key `0x03`, ordinal 9, bytes `(0, 3, 0, 3)`. For example, the original `0x032a3ffe` appears in the receipt as `0x03fe03fe`. All 11 addresses whose full-width receiver values vary by profile match that key. The nearest other profile matches eight of the eleven. The two middle input bytes cannot be reconstructed by this comparison.

We fixed that key and byte rule before checking the other banks. Results below compare distinct register addresses.

| Bank and source | Matches | Exceptions |
| --- | ---: | --- |
| Ifmt_RcvSgc, original replay | 36/36 | Profile and byte rule selected here. |
| SLVS receiver, original replay | 23/23 | The 23 programmed addresses cover both ports. |
| Ifmt_LnkSgc, original replay | 46/49 | `0xfc0a1358`, `0xfc0a135c`, `0xfc0a13d0`. |
| Ifmt_RcvSgc and Ifmt_LnkSgc, each of two independent running guests | 83/85 | `0xfc0a1358` and `0xfc0a135c` in both runs. |

The full-system comparisons use the last observed stock store to each address while the guest still had the preview program. The cutoffs are observer times `935473.194386` (`run60`, movie-button dispatch) and `936008.8` (`full-idle`, before its recording acquisition). Both guests resolve the cold-fixture mismatch at `0xfc0a13d0`. At `0xfc0a1358` and `0xfc0a135c` the guests instead wrote `0x000d0351` and `0x05f10361`. The physical observation has `0x3ffe3ffe` at both addresses. A subsequent original-code replay and two other guest observations resolve these two words with a different link-window selection. [Alternate key-3 program](8151-dfeout-preview-link-window-selector.md)

The byte rule is an empirical property of this comparison. The retained file does not establish where in acquisition or serialization it arose. Several captured ISP windows contain ordinary non-repeated halfwords, so applying the rule to every camera register would contradict the receipt. The mode match strengthens the stock preview identification. The receiver packet data type, accepted line/frame boundary and cause of the formatter flag still require time-correlated evidence.
