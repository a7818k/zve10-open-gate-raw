# DFE output-path research progress

- image `av-cam.bin` (`16,674,456` B)
- sha256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`

**Overall maturity: 96.07 %**

| Metric | Weight | Maturity | Denominator |
| --- | ---: | ---: | ---: |
| Research contracts | 20% | 84.76 % | 21 |
| Target MMIO pages | 10% | 96.55 % | 29 |
| Register sites | 30% | 100.00 % | 592 |
| Accessor functions | 25% | 100.00 % | 66 |
| DFE-path strings | 15% | 96.44 % | 477 |

## Domains

| Domain | Phase | Contracts | Pages | Registers | Functions | Strings | Maturity |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| O1A DfeTop IRQ router, mailbox & status bits | 1 | 3 | 5 | 44 | 6 | 157 | 94.70 % |
| O1B Sensor timing: DrvSGC, SyncSeq & P2S | 1 | 3 | 5 | 215 | 5 | 39 | 99.10 % |
| O1C Receiver: SLVS-EC & Ifmt framing | 1 | 2 | 2 | 73 | 4 | 78 | 98.87 % |
| O2A Formatter core & Ofmt_OfSgc | 2 | 2 | 6 | 168 | 5 | 23 | 99.80 % |
| O2B Formatter output: Ofmt_OutSgc, Mwrap & TrsSgc | 2 | 3 | 2 | 80 | 25 | 13 | 98.86 % |
| O2C RdcW0 & AIF RAW DMA writers | 2 | 3 | 5 | 0 | 5 | 97 | 99.09 % |
| O2D IIF/MIF handoff into the ISP | 2 | 2 | 4 | 12 | 16 | 10 | 96.82 % |
| O2E Stock preview arming sequence | 2 | 3 | 0 | 0 | 0 | 60 | 97.78 % |
| O9R Residue: unattributed DFE-path items | 2 | 0 | 0 | 0 | 0 | 0 | 0.00 % |
