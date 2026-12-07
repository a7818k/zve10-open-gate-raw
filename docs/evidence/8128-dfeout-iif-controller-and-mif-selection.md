# E8128. IIF controller configuration and MIF selection on ILCE-6400

The ILCE-6400 2.00 image contains the initialized controller at `0x640bcab8`. Its live vtables allow the controller, geometry setter, and associated accessors to execute with their original callees. Five O2D function entries reach SPEC_READY. Both handoff contracts reach DECOMPILED. A sensor frame, the active live-view selector and its timing still require separate evidence.

## Reproduction

From the repository root with the locally extracted 00016147 updater and Unicorn 2.1.4, run

```sh
python -m unittest -v tests.test_dfeout_iif_linked_handoff
```

All six tests ran against the original image. The test reuses the four-binary Cortex-A9 harness and its cold log initialization. Its setup calls a modeled kernel service. Each measured function checks the return sentinel and zero synthetic ORIL service calls and kernel import calls. The held-busy control explicitly stops after eight reads. MMIO uses local storage. All numerical register, configuration, and status inputs below are test conditions unless identified as stock table or capture data.

The fixture verifies these SHA-256 identities.

| Input | SHA-256 |
| --- | --- |
| ORIL image, base `0x635c6000`, 16,674,456 bytes | `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e` |
| osal_uipc.ko | `3743275bc964a2804b80cde4f589f60876b795fbeeccd3cbf2c18a0da2dc8567` |
| liro.ko | `72cb5700d34ecac6f8a9475f05268e55c94bf972183884bdb0e6d95edc40d9f7` |
| backup.ko | `63c69e991a8da77e301a7090c8ba6e4dcced43921e88415e3591cf0e96dbb2c6` |

## IIF graph and software-visible frame geometry

* Caller `0x6375576c` loads GOT slot `0x645a8d0c` and calls `0x6375b6d8` at `0x637557c4`. The original linked constructor state gives vptrs `0x644f9a90/0x644f9c08/0x644f9b98/0x644f9b08` at controller offsets `0/0x10c0/0x1174/0x1188`. A zeroed replacement object failed a native virtual dispatch at `0x63cbd832`. The returning test uses the stock graph.
* `0x6375b6d8` passes the child, `0xf3120000`, its sibling at +0x1174 and the supplied config to `0x6375c0a8`. For config halfword +0x34 = 0x36 the latter writes 11 to `0xf2a01140`, then 1 to `0xf2a01030`. A held 1 yields eight observed samples at `0x63d66a38` before the test stops. A declared peripheral fixture clears the request on its first read. This admits native continuation including IIF0/IIF1 +0x110 = 15, +0x100 = 2 and +0x120 = 31. The parent records 56 ordered MMIO events. The test checks the SHA-256 of their little-endian (PC, event type, address, width, value) tuples. Other tested selector values 0x48 and 0x18 request 8 and 26 respectively. Selector 0x12 issues no write to `0xf2a01140`.
* `0x6375bcc8(child, mode, width, height, ...)` stores a pair of five-word descriptors at child +0x50/+0x64. Mode 2 supplies two native defaults. The tested modes 0–5 retain width minus one and height minus one at +0x34/+0x38 and write the packed pair at `0xf3120220`. Under the test's documented sequential reconfiguration modes 4/5 return 0x108 after programming. The other modes return zero. Reapplying modes 0–3 with identical sizes skips that geometry write. The existing zero-width or zero-height path returns 4. In a separate fresh 640×480 mode-1 run the geometry word was `0x027f01df`, followed by `0xf3120210 = 0x101`.
* `0x63756bc8` performs a genuine RTTI comparison, takes distinct branches for vptrs `0x644eae20` and `0x644fae38`, and copies ten marked source words into result +4..+0x28. The sample `0xf3015020 = 0x0b090000` yields 10 and 12 at result +0x60/+0x64. Four independently marked source words reach +0x68..+0x74. Both tests return 6 under the selected status inputs.
* `0x6378adb4` conditionally samples a receiver pair. Selector 0 uses `0xf3e00000/0xf3e00100`, selector 1 uses `0xfc0f0000/0xfc0f0100`. Each enabled input checks +0x7c and +0xb0 before consuming the count at +0xb8. The two selectors update distinct pairs of result words. A count above the supplied limit returns 1. The ordinary path increments the halfword at +0x10 and clears all four accumulated words when it wraps. Unsupported selector 2 accesses no receiver and advances the halfword in the tested case.

The local M-mode receipt sampled `0xf3120074 = 0xff000300`, also written by the parent replay, and `0xf3120038 = 0x101`. One controlled configuration wrote `0x100` at the latter address. The capture samples one state of IIF0. Which setter ran, the bank and timing used for a particular preview frame, and frame arrival remain open. See [the numeric M-mode receipt](../dfeout-map/live-mmio-m-mode.jsonl) and [the preceding accessor evidence](8118-dfeout-iif-mif-coverage.md).

## MIF input selection and missing producer

`0x63791030` loads twenty-byte records at `0x63e1379c`. With candidate index 0..37, the firmware copies the corresponding five words to its own stack and calls the native drive routine via `0x63cdec5a`. Indices 0..18 select MIF0. Indices 19..22, 32, 34..36 select MIF1. The other tested records select 2 and skip device access. Both active banks write +0 = 1, +0x130 = 0, +0x138 = 0, +0x148 = 0, +0x160 twice and +0x144 = 0 from zero MMIO. The subfield updates at +0x160 are described in [E5000](5000-avcam-s2c-mif-pages-and-isp-contracts.md).

The direct caller `0x6378e9f4` accepts arguments 0xb1..0xcf, yet passes a count of **zero** to lookup `0x63cdde38` at `0x6378ea10`. The lookup returns 0xff and `0x63791030` skips the table and all MMIO. Neighbouring rejected arguments also produce no MMIO. This closes a false lead for the live MIF producer. Establishing handoff needs a path selecting a real record during the target drive mode and a correlated producer/receiver observation. No hardware observation was taken for this record.
