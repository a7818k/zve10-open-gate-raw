# E8118 — IIF instance binding, geometry and MIF handoff

2026-12-02. This record reconciles the DFE output-path index with existing
original-code proofs for the same ILCE-6400 2.00 image. ORIL base
`0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The original experiments and instruction tables are in
[E5000](5000-avcam-s2c-mif-pages-and-isp-contracts.md),
[E5001](5001-avcam-s2c-aif-pqd-pages-and-trk-contracts.md) and
[E5002](5002-avcam-s2c-iif-arc-and-camcore-subblock-contracts.md).
Each of the following real-image tests ran again with the unpacked updater.
Both the constructed control and original-byte test in each module passed.

```sh
python -m unittest -v tests.test_avcam_s2c_mif_and_isp_contracts
python -m unittest -v tests.test_avcam_s2c_aif_pqd_and_trk_contracts
python -m unittest -v tests.test_avcam_s2c_iif_arc_and_isp_contracts
```

The tests use Unicorn 2.1.4, declared code and data windows and modeled MMIO
storage. Event checks include load/store PC, width, address and value. Valid
MIF bank selectors 0 and 1 return from original code. Invalid selectors reach
the entry of the original diagnostic routine, where the focused test stops.
A delay-import boundary in the IIF stop routine is recorded separately.

| Indexed item | Measured behavior |
| --- | --- |
| MIF0 and MIF1 pages at `0xf3122000` and `0xf3123000` | Bank selects route input selection to +0, virtual channel to +0x130, and mode setup to +0x138, +0x148, +0x160 and +0x144. E5000 tests full stored words and preserved bits. |
| Mode routine `0x6378af74` | Updates bit 0 and bits 29..16 of +0x160 separately. Tests exercise both banks, different old words and the invalid-selector boundary. |
| Descriptor routines `0x6375af74`, `0x6375c298` | The former stores the IIF0 base at object +0x10 and two 0x1700 fields. The latter sets its object +4 base, clears five words and initializes the flag at +0x20 from an input selector. Neither action alone starts a transfer. |
| IIF0 and IIF1 pages at `0xf3120000` and `0xf3121000` | E5002 replays the 64 register leaves for the two-bank layout, including enable, stride and geometry. |
| `0x6375a090` | Conditional SGC1 and unconditional SGC2 and SGC3 enables, and state byte +0x98. |
| `0x6375a120`, entry `0x6375a11c` | Inactive early return, SGC1 configuration and stop continuation. One busy case reaches the original delay import. |
| `0x6375a1d0`, entry `0x6375a1cc` | Disables three channels, handles busy bit 16 and updates +4 and +0x0c. |
| `0x6375a2b0` | Binds the supplied IIF base and programs width and stride on both selector branches. |
| `0x6375a9a6` | Initializes two vtable fields. Separate leaf `0x6375a9d0` in the same index extent forwards r0 to IIF0 +0x48. |
| `0x6375bbbc` | Inverts bit 0 sampled at `0xf3402028` into bit 16 of IIF0 +0x38 and the corresponding CamPig0 and CamPig1 words. |

The two end-to-end handoff contracts are LOCATED. The traces establish the
firmware accessors and instance values for controlled arguments. The drive
mode, actual source selection during preview, and arrival of a sensor frame
remain open.
