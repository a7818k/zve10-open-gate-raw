# ZV-E10 SuperSpeed USB map

The original ZV-E10 USB-C port supports 5 Gbit/s SuperSpeed. On firmware 2.03, the connector, DWC3 link, Sony gadget configuration and UVC producer can be checked independently. The first streaming milestone is a complete known frame over a verified SuperSpeed link using the existing Linux gadget stack. [Sony specifications](https://helpguide.sony.net/ilc/2070/v1/en/contents/TP1000201578.html)

```mermaid
flowchart LR
    A["Windows xHCI and USB hub"] --- B["USB-C and SuperSpeed PHY"]
    B --- C["Sony USB wrapper and DWC3"]
    D["USB Streaming mode and PAL/NTSC DID"] --> E["CUsbSvc and composite gadget creation"]
    E --> F["usb_otgcore controller setup"]
    E --> G["usbg_video and usbg_audio"]
    F --> C
    H["Known YUY2 frame"] --> I["USB staging and UVC packetization"]
    I --> G
    G --> C
```

## Controller and link

| Block / register | Physical address | What it establishes |
| --- | --- | --- |
| Sony USB wrapper | `0xf2920000` | SoC-side control block. The exact cold PHY, reference clock and reset sequence remains open for ZVOS. |
| DWC3 controller | `0xf0200000` | The stock Linux resource spans one MiB. DWC3 uses GIC interrupt 229 on the observed system. |
| GCTL / GSNPSID / GHWPARAMS3 | `0xf020c110` / `0xf020c120` / `0xf020c14c` | Controller role, core revision and PHY interface capabilities. |
| GUSB2PHYCFG0 / GUSB3PIPECTL0 | `0xf020c200` / `0xf020c2c0` | USB 2 PHY configuration and SuperSpeed PIPE control. |
| Event buffer 0 | `0xf020c400` through `0xf020c40c` | Event buffer address, size and pending event bytes. The gadget driver services the active ring. |
| DCFG / DCTL | `0xf020c700` / `0xf020c704` | Device speed configuration and controller run/stop. `DCFG[2:0] = 4` selects SuperSpeed on DWC3. |
| DSTS | `0xf020c70c` | After a connected session, `[2:0] = 4` reports SuperSpeed and `0` reports High-Speed. `[21:18]` reports USB link state. |
| DALEPENA / DEPCMD | `0xf020c720` / `0xf020c80c + 0x10 × n` | Enabled physical endpoints and per-endpoint commands. ZVOS also needs an EP0 state machine, endpoint TRBs, event handling and completion before it can own the bus. |

The base and IRQ come from the platform definitions and saved Linux resource inventory. The register meanings come from the DWC3 definitions. Windows USBView reports speed from the hub's operating-speed flag. Record it alongside `DCFG` and `DSTS` so software policy and link training have separate evidence. [Platform definitions](../hardware/data/platform.json) · [Camera inventory](../../research/firmware/evidence/zve10-20261117/additional-captures/camera_surfaces_inventory.txt) · [DWC3 register definitions](https://github.com/torvalds/linux/blob/master/drivers/usb/dwc3/core.h) · [Windows hub speed flags](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/usbioctl/ns-usbioctl-_usb_node_connection_information_ex_v2_flags)

## Sony gadget configuration

1. In stock `libInfraUsbCmn.so`, `CUsbSvc::createGadget` at virtual address `0xcd54` requests a controller setting through `usb_otgcore` using `ioctl(0x4001e30c)`, initializes the gadget through `0xe305`, then requests the setting again. At `0xcd6c`, local selector 2 becomes Sony controller request 3. The scoped candidate changes that request to 5 for streaming DIDs 60 and 61. The stock kernel dispatch maps request 3 to internal operation 2 and request 5 to operation 4. A successful setting request and a negotiated link are separate measurements. [Stock dispatch replay](../../research/firmware/zve10-session-2026-11/usb-speed-audit/results.txt) · [Scoped candidate manifest](../../research/firmware/evidence/zve10-20261117/transport/manifest.json)
2. `CUsbGadgetStreaming::on_create` at `0x11ad4` in the **same common library** passes the creation speed byte at `creinfo + 0x0c` to both video and audio registration records via `ioctl(0x4038e000)`. Windows sees the composite streaming device as `054c:0de3`. The stock DID data includes entry counts. Changing a count to a controller speed can make the firmware walk past the intended table. [Archived composite enumeration](../archive/sessions/HANDOFF.md#automated-headless-uvc-triggerrecovery-live-1080p24-descriptor-verification--usb-30-code-10-root-cause-analysis--16-november-2026) · [Producer patch that removes the old DID writes](../../research/firmware/evidence/zve10-20261117/transport/producer-source.patch)
3. The endpoint descriptor is selected by mode and speed. Bulk IN endpoint `0x81` has a 512-byte max packet at High-Speed and 1,024 at SuperSpeed. UVC probe and commit select the video format. The producer fills USB staging through the kernel transport, which controls frame ID and end-of-frame across chunks. At 1080p24 YUY2, complete frames are 4,147,200 bytes and the target payload is 99.53 MB/s (94.92 MiB/s). [Compiled descriptor checks](../../research/firmware/evidence/zve10-20261117/transport/manifest.json) · [Buffer lifetime audit](../../research/firmware/raw_frame_source/verified_yc/evidence/usb-lifetime-20261029/REPORT.md)

The Sony kernel has a second speed namespace. The built-in diagnostic labels FUSB restrictions 2, 3 and 4 as High-Speed, SuperSpeed and native. The exported `fusb_otg_gadget_get_restricted_speed` at `0x602b0e54` feeds the DWC3 initialization at `0x602b5ee4`, which updates only `DCFG[2:0]` at `0x602b5f4c`. Running that original ARM block with the observed core revision `0x5533290a` produced DWC3 speed fields 1, 1, 0, 4 and 4 for FUSB values 0 through 4. This verifies the configuration mapping. The FUSB value selected during the live streaming transition still requires a capture.

## Build and hardware checkpoints

The ordinary HD v4.6 recipe and the separately archived scoped SuperSpeed candidate produce different artifacts. Inspection of a fresh v4.6 build found that its module still copies a second gadget registration record into the video device object at `+0x74`, the overlap associated with the earlier Code 10 run. Its producer also retains the old runtime speed and DID changes. The archived scoped candidate retains the single kernel registration, removes the producer's runtime speed and DID writes, and scopes its common-library change to streaming. All four local archived binaries matched the tracked candidate manifest. Use that manifest as the baseline for the SuperSpeed trial. [Ordinary recipe](../../research/firmware/yuy2_transport_v43_usb3_hd/recipe/build.py) · [Scoped candidate manifest](../../research/firmware/evidence/zve10-20261117/transport/manifest.json)

1. On the same USB-C cable and host port, record a stock Mass Storage session (`054c:0d95`) with the host's operating-speed flag and camera `DSTS`. This gives a physical-link control without needing streaming.
2. Capture the same readings for streaming (`054c:0de3`), along with `DCFG`, configuration descriptors and the Windows status of video and audio. High-Speed in both modes points to the link or shared controller setup. SuperSpeed in Mass Storage with a High-Speed setting in streaming points to gadget speed policy. SuperSpeed in streaming with a failing interface focuses the diagnosis on composite configuration or class initialization.
3. Once streaming enumerates at SuperSpeed, verify complete frames and throughput. Start with a known synthetic payload to establish transport. The 1080p24 producer adds its own frame-source and scheduling dependencies.

The live results below cover the High-Speed baseline, the SuperSpeed attempt that produced Windows Code 10, and the corrected SuperSpeed build.

## Same-port hardware comparison, 28 November 2026

| Mode | Windows hub result | Class or payload check |
| --- | --- | --- |
| Mass Storage, `054c:0d95` | SuperSpeed on root hub port 13. The V2 speed flags were `0x3`, with the operating and capability bits set. | Device status OK. |
| USB Streaming, `054c:0de3` | High-Speed on port 5, the USB 2 companion of port 13 on the same physical connector. The V2 speed flags were zero. | Composite parent, video and audio each reported problem code 0. FFmpeg read 20 complete 614,400-byte 640 × 480 YUY2 frames. |

The same cable and connector passed SuperSpeed in Mass Storage and ran at High-Speed when the existing streaming configuration took over. The USB common library matched stock and the video module and streaming library matched the installed colour-bars release. These tests made no firmware edits. Raw host measurements and frame hashes are under `.local/out/zve10-usb3-live-01/`. [Colour-bars baseline](uvc_yuy2_patch_v24p.md)

A follow-up on the same port captured the DWC3 transition. Streaming resumed at poll 3794 with `DCFG[2:0] = 0` (High-Speed). Device address cleared at poll 3804 and Windows assigned a new address at poll 3813 while the speed field stayed at 0. The connected-speed field also read 0 after USB reset. On return to Mass Storage, `DCFG[2:0]` returned to 4 (SuperSpeed) at poll 6535, before another address assignment. The USB 2 PHY and USB 3 PIPE control words stayed constant in the sampled trace. Windows saw `0de3` on the USB 2 companion and `0d95` on the SuperSpeed port again. This establishes that the controller is configured for High-Speed in the tested streaming mode. Raw samples and host transitions are under `.local/out/zve10-usb3-live-03/`.

## RAM-only controller setting trial

The trial applied the archived DID-scoped speed change to the private executable mapping of the running `im.elf`. It checked the stock common library and original instructions before applying the change and verified the replacement bytes in memory. The installed colour-bars modules and all firmware files were untouched. Windows saw SuperSpeed Mass Storage disconnect when streaming was selected, and no `0de3` device appeared. Mass Storage then returned at SuperSpeed. At retrieval the camera uptime had dropped from about 336 seconds to 22 seconds and the trial tmpfs directory was gone. The new boot cleared the RAM change and the recorder output. This trial establishes that the speed-setting change by itself did not produce a usable streaming gadget with the installed colour-bars stack. The failing initialization step remains unresolved. Host evidence is under `.local/out/zve10-usb3-speed-trial/`.

The checked Sony gadget-core header defines byte 5 of the registration structure as the interface number. The older dual-registration assembly wrote 5 there as if it were a speed field. Stock `usbg_video.ko` and `usbg_audio.ko` each make one registration call, while gadget-core selects the descriptor tree from the negotiated speed. The paired colour-bars candidate keeps those registrations and supplies matching YUY2 class descriptors for both speeds. The stock endpoint companion at `0x125de` has `bMaxBurst = 0`, or one packet per burst. The earlier value of 2 came from Sony's buffer-multiplexing field. [Paired build](../../research/firmware/yuy2_transport_v24p/README.md#paired-superspeed-candidate)

The paired RAM trial reached SuperSpeed as streaming PID `054c:0de3`. Windows read a device descriptor with `bcdUSB=0x0320` and reported the SuperSpeed operating flag, followed by Code 10 on the `usbccgp` composite parent with problem status `0xc000000e`. The camera-side trace shows `DCFG[2:0]=4` and `DSTS[2:0]=4`, addresses 56 through 59 across Windows retries, and only EP0 enabled during the streaming portion. The producer initialized its colour-bars buffer, but the log recorded no frame submissions for that trial. The failure is between address assignment and configuration. The USB control request that failed has not been captured. On returning to Mass Storage, the original controller policy was restored and read back in the same process. The bind mount was busy because the trial producer remained mapped, so a power cycle is required to clear that temporary mount and its loaded code. Evidence is under `.local/out/v24p-superspeed/`.

Both stock streaming DIDs already supply a USB 3.2 device descriptor and SuperSpeed endpoint companions. Their BOS entries contain only the USB 2.0 Extension capability (12 bytes total, one capability). A comparison against the working Mass Storage DID found the missing SuperSpeed USB Device Capability. The revised producer adds the existing Mass Storage capability pointer to both streaming tables and updates the total to 22 bytes and the count to two. The offline verifier runs the stock serializer at `0x602c08c4` against both corrected tables and checks the resulting wire bytes.

## Corrected SuperSpeed hardware result

The revised producer ran via a temporary bind mount with the DID-scoped controller policy active in the running process. The installed wrapper and video module matched the build outputs. The overlay and policy change clear at reboot. The separate four-file package has been built and verified offline.

| Check | Result |
| --- | --- |
| USB link | Windows reported SuperSpeed (5 Gbit/s signaling) on port 13 for `054c:0de3` before and after sustained capture. Hub V2 speed flags were `0x3`. |
| Descriptors and class drivers | Windows read the corrected 22-byte BOS with both capabilities. The composite parent, UVC `MI_00` and audio `MI_02` each reported problem code 0. |
| Sustained video | FFmpeg received 300 distinct 640 × 480 YUY2 colour-bar frames, all 614,400 bytes, in 37.62 seconds (about 8 fps measured, 10 fps advertised). |
| Simultaneous video and audio | A separate five-second capture received video and 44.1 kHz stereo PCM from the camera microphone endpoint. |

The build manifest, host descriptors, PnP status and capture logs are in `.local/out/v24p-superspeed-bos/`. The video test used the synthetic producer.
