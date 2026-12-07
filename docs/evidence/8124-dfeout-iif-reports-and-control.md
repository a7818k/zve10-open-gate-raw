# E8124 — IIF report arguments, trigger words and CamPig descriptor selection

The stock IIF diagnostic at 0x63756cb4 performs 14 writes followed by
sampling across the IIF and CamCore banks. The smaller report at 0x63756c98
only reads three IIF0 words. They are separate entry points, although the
base index includes the smaller routine in the extent of 0x63756bc8.

Use the 16,674,456-byte ILCE-6400 2.00 ORIL at 0x635c6000 with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Run the following with Unicorn 2.1.4 and the matching local updater files.

```sh
python -m unittest -v tests.test_dfeout_driver_banks
python -m unittest -v tests.test_avcam_s2c_iif_arc_and_isp_contracts tests.test_avcam_s2c_camcore_pages_and_uipc_contracts
```

The driver-bank tests initialize the linked logger once. That setup reaches
one modeled kernel service. Each measured warm call completed with zero
external and zero synthetic service hits. No kernel behavior is inferred
from the declared RAM-backed register pages.

| Original PC or entry | Measured result |
| --- | --- |
| 0x63756c9c, 0x63756ca2, 0x63756ca6 | Word reads at 0xf3120028, 0xf3120018, 0xf312001c feed r1, r2, r3 in that order at the real logger entry. Two distinct triples were recovered exactly. |
| 0x6375a9d2, 0x6375a9de | Full-word r0 stores to 0xf3120048 and 0xf312004c. |
| 0x6375ba18 | Clears only bit 0 of 0xf3120038. Leaf 0x6375ba28 also writes that word, with value (r0 + 0x100 + (r1 << 16)) modulo 2³². |
| 0x6375ba3c | Returns bits 1..0 of 0xf312003c. |
| 0x63756cb4, indexed as 0x63756cb8 | The first six word stores set 0xf3120214, 0xf3120314, 0xf3120414, 0xf3121214, 0xf3121314 and 0xf3121414 to one. The latter five stores are at 0x63756cc2, 0x63756cc6, 0x63756cca, 0x63756cce and 0x63756cd2. Two independently seeded runs reproduce all 14 writes and 86 reads with original PCs and word values. |
| 0x6375b03c, indexed as 0x6375b03e | The first instruction compares selector r1 with one. For one, the constructor stores 0x9200/0x9300, base 0xf3100000, mask 0x40000000 and flag one at +4/+8/+0x10/+0x18/+0x1c. Selectors zero, two and 0xffffffff produce 0x1200/0x1300, base 0xf3000000, mask 0x20000000 and flag zero. Sentinel-filled neighboring words survive. |
| 0x6375bcc8 | After saving the incoming arguments, branches at 0x6375bd02 and 0x6375bd08 converge on return code four at 0x6375c038 if either r2 or r3 is zero. Three missing-input combinations return without any register access. The non-null configuration paths remain partially understood. |

The full diagnostic's address and direction sequence is pinned in the test,
as are the outputs for the two changed register patterns. Stock software can
write these trigger words while producing a report. A change at these
addresses alone cannot distinguish a diagnostic invocation from frame
acquisition.
