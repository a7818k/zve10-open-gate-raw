#!/usr/bin/env python3
"""Domain definitions for the DFE output-path (formatter -> Mwrap -> RdcW0) mass research.

The project maps, from the ILCE-6400 2.00 ``av-cam.bin`` alone, every static
access to the DFE sensor front-end and formatter output pages, so the stock
preview arming order (formatter output select, Mwrap enable, RdcW0 base/size/
start) and the meaning of the formatter status bits (``bof``) can be compared
against a standalone bring-up without further live ``/dev/mem`` reads.

Page attributions and prior evidence come from the knowledge map
(``imaging-pipeline`` and ``qemu-a6400`` areas); they are leads for the
research, not promotions of any item's maturity.
"""
from __future__ import annotations

from dataclasses import dataclass
import re


@dataclass(frozen=True)
class DomainDef:
    id: str
    phase: int
    milestone: str
    title: str
    filename: str
    description: str


DOMAINS: tuple[DomainDef, ...] = (
    DomainDef("O1A", 1, "O1", "DfeTop IRQ router, mailbox & status bits",
              "O1A_dfetop_irq_status.json",
              "DfeTop W1S/W1C core and IRQ router (GIC 135/136), 0xFC01FF00 VIC, DFE ARM "
              "mailbox and SRAM banks, the 17-code DFE top ISR and the formatter status bits (bof)."),
    DomainDef("O1B", 1, "O1", "Sensor timing: DrvSGC, SyncSeq & P2S",
              "O1B_sensor_timing.json",
              "DrvSGC0/1 timing generator and NLR LUT, SYSV-qualified SyncSeq frame sequencer, "
              "P2S sensor serial channels; frame boundaries and link-window timing."),
    DomainDef("O1C", 1, "O1", "Receiver: SLVS-EC & Ifmt framing",
              "O1C_receiver_framing.json",
              "SLVS-EC receiver (OCMA_LOCK/OERR_VAL), Ifmt_RcvSgc receive timing and the "
              "lane/data-type/window framing the formatter input sees."),
    DomainDef("O2A", 2, "O2", "Formatter core & Ofmt_OfSgc",
              "O2A_formatter_core.json",
              "DFE register dumpers/setters (0xFC0A3000..0xFC0A6000), Ofmt_OfSgc timing "
              "(0xFC002000 -> 0xFC0AF000) and formatter input selection."),
    DomainDef("O2B", 2, "O2", "Formatter output: Ofmt_OutSgc, Mwrap & TrsSgc",
              "O2B_formatter_output_mwrap.json",
              "Ofmt_OutSgc and Ofmt_Mwrap (0xFC0A7000) output routing, TrsSgc (0xFC00A000); "
              "the stock Mwrap enable order and its counters."),
    DomainDef("O2C", 2, "O2", "RdcW0 & AIF RAW DMA writers",
              "O2C_rdcw0_aif_dma.json",
              "RdcW0 Bayer RAW DMA writers (standalone 0xFC0E1100, DFE AIF 0xFC0A9200) and "
              "the Aif-1..4 banks; base/stride/size/start and write-pointer advance."),
    DomainDef("O2D", 2, "O2", "IIF/MIF handoff into the ISP",
              "O2D_iif_mif_handoff.json",
              "IIF0/IIF1 (0xF3120000/0xF3121000) and MIF0/MIF1 (0xF3122000/0xF3123000) "
              "input select, virtual channel and drive mode feeding the imaging pipeline."),
    DomainDef("O2E", 2, "O2", "Stock preview arming sequence",
              "O2E_preview_arming_sequence.json",
              "Call chains from live-view/mode-change roots down to the O1/O2 writers: the "
              "ordered stock arming sequence per drive mode and the standalone diff checklist."),
    DomainDef("O9R", 2, "none", "Residue: unattributed DFE-path items",
              "O9R_residue.json",
              "Items reached by the scan that are not yet attributed to a specific block."),
)

DOMAIN_IDS = {d.id for d in DOMAINS}
RESIDUE_DOMAIN = "O9R"


@dataclass(frozen=True)
class PageDef:
    page: int
    domain: str
    block: str
    prior_evidence: tuple[str, ...]


# Target MMIO pages (4 KiB). Block names follow the knowledge map wording.
PAGES: tuple[PageDef, ...] = (
    PageDef(0xFC0A0000, "O1A", "DfeTop W1S/W1C core + IRQ router (GIC 135/136)", ("E0757:dfe", "E4006")),
    PageDef(0xFC01F000, "O1A", "VIC (pending source at 0xFC01FF00)", ("E0757:dfe",)),
    PageDef(0xFC030000, "O1A", "DFE 64 KiB ARM mailbox (0xFC0300F4..FC)", ("E0757:dfe",)),
    PageDef(0xFC040000, "O1A", "DFE SRAM bank 0", ("E4003",)),
    PageDef(0xFC060000, "O1A", "DFE SRAM bank 1", ("E4003",)),
    PageDef(0xFC0A1000, "O1B", "DrvSGC0/1 timing generator + NLR LUT", ("E0757:dfe",)),
    PageDef(0xFC080000, "O1B", "SyncSeq SYSV-qualified frame sequencer", ("E0757:dfe", "E4006")),
    PageDef(0xFC088000, "O1B", "P2S unit 0", ("doc:external-a6000-emulator/README.md",)),
    PageDef(0xFC089000, "O1B", "P2S unit 1", ("doc:external-a6000-emulator/README.md",)),
    PageDef(0xFC099000, "O1B", "Secondary sync generator (+0x100 start bit)", ("doc:external-a6000-emulator/README.md",)),
    PageDef(0xFC0F0000, "O1C", "SLVS-EC receiver (OCMA_LOCK, OERR_VAL) + DFE top ISR dump", ("E0757:dfe", "E4006")),
    PageDef(0xFC016000, "O1C", "Ifmt_RcvSgc receive timing", ("E4006",)),
    PageDef(0xFC0A3000, "O2A", "DFE register dumper/setter bank 3", ("E4006",)),
    PageDef(0xFC0A4000, "O2A", "DFE register dumper/setter bank 4", ("E4006",)),
    PageDef(0xFC0A5000, "O2A", "DFE register dumper/setter bank 5", ("E4006",)),
    PageDef(0xFC0A6000, "O2A", "DFE register dumper/setter bank 6", ("E4006",)),
    PageDef(0xFC002000, "O2A", "Ofmt_OfSgc", ("E4003",)),
    PageDef(0xFC0AF000, "O2A", "Ofmt_OfSgc target bank (0xFC0AF004..0xFC0AF64C)", ("E4003",)),
    PageDef(0xFC0A7000, "O2B", "Ofmt_OutSgc + Ofmt_Mwrap", ("E4003", "E4006")),
    PageDef(0xFC00A000, "O2B", "TrsSgc", ("E4003", "E4006")),
    PageDef(0xFC0E1000, "O2C", "RdcW0 standalone writer (0xFC0E1100)", ("E0757:dfe",)),
    PageDef(0xFC0A9000, "O2C", "Aif type 3 + DFE AIF RdcW0 (0xFC0A9200)", ("E0757:dfe", "E4003")),
    PageDef(0xFC0AC000, "O2C", "Aif type 4", ("E4003",)),
    PageDef(0xFC098000, "O2C", "Aif-1", ("E4006",)),
    PageDef(0xFC02B000, "O2C", "Aif-2", ("E4006",)),
    PageDef(0xF3120000, "O2D", "IIF0", ("E5002",)),
    PageDef(0xF3121000, "O2D", "IIF1", ("E5002", "E1786")),
    PageDef(0xF3122000, "O2D", "MIF0", ("E5000",)),
    PageDef(0xF3123000, "O2D", "MIF1", ("E5000",)),
)

PAGE_BY_ADDR = {p.page: p for p in PAGES}


@dataclass(frozen=True)
class RegisterWindow:
    """A register block smaller than a page, owned by one domain.

    A window is a target range in its own right, also on a page that is not a
    target page, and it overrides the page's domain for the addresses it covers.
    The ``pages`` metric is unchanged: a window is not a target page.
    """

    start: int
    end: int  # exclusive
    domain: str
    block: str
    evidence: tuple[str, ...]


# Camera::DFECore::TrsSgc (E8102): the constructor stores a per-id bias
# (0xFC000000 / 0xFC001000 / 0xFC00A000) and every register helper adds 0xA1500,
# so the three instances use the same +0x00..+0x2C layout at +0x500 of three
# pages. The class belongs to O2B; 0xFC0A1000 is an O1B (DrvSGC) page and
# 0xFC0A2000 / 0xFC0AB000 are not target pages.
REGISTER_WINDOWS: tuple[RegisterWindow, ...] = (
    RegisterWindow(0xFC0A1500, 0xFC0A1530, "O2B", "TrsSgc id 0 (bias 0xFC000000 + 0xA1500)", ("E8102",)),
    RegisterWindow(0xFC0A2500, 0xFC0A2530, "O2B", "TrsSgc id 1 (bias 0xFC001000 + 0xA1500)", ("E8102",)),
    RegisterWindow(0xFC0AB500, 0xFC0AB530, "O2B", "TrsSgc id 2 (bias 0xFC00A000 + 0xA1500)", ("E8102",)),
)


def page_of(address: int) -> int:
    return address & ~0xFFF


def window_of(address: int) -> RegisterWindow | None:
    for w in REGISTER_WINDOWS:
        if w.start <= address < w.end:
            return w
    return None


def is_target(address: int) -> bool:
    """True for an address on a target page or in a register window."""
    return page_of(address) in PAGE_BY_ADDR or window_of(address) is not None


def domain_for_address(address: int) -> str | None:
    window = window_of(address)
    if window is not None:
        return window.domain
    page = PAGE_BY_ADDR.get(page_of(address))
    return page.domain if page else None


# Curated research questions: the deliverables of the project. Each is a
# contract that is UNMAPPED until static evidence (and, where needed, an
# original-code replay) answers it.
CONTRACTS: tuple[tuple[str, str, str], ...] = (
    ("dfetop-isr-source-map", "O1A",
     "17-code DFE top ISR 0x6377dc08: every pending source and status bit mapped to its block and handler"),
    ("formatter-bof-semantics", "O1A",
     "Which register bit is the formatter 'bof' flag, what latches it (overflow, frame end, no consumer) and who clears it in stock preview"),
    ("dfe-mailbox-protocol", "O1A",
     "DFE ARM mailbox (0xFC0300F4..FC) command/ack words used during preview start"),
    ("drvsgc-window-per-mode", "O1B",
     "DrvSGC0 H/V window, NLR LUT and trig_mode per drive mode (movie, still, HFR) from .rodata tables"),
    ("syncseq-frame-boundary", "O1B",
     "SyncSeq interval/ext-trig values that define a frame boundary for the formatter, per drive mode"),
    ("p2s-sensor-mode-commands", "O1B",
     "P2S channel command bursts that put the sensor into each readout mode before the formatter starts"),
    ("slvsec-link-window", "O1C",
     "SLVS-EC lane count, data type and line/frame window programmed per sensor mode"),
    ("ifmt-rcv-framing", "O1C",
     "Ifmt_RcvSgc receive window and how it gates a complete, valid pixel stream into the formatter"),
    ("ofmt-input-select", "O2A",
     "Formatter input selection and enable bits written before output routing in stock preview"),
    ("ofmt-ofsgc-timing", "O2A",
     "Ofmt_OfSgc timing values (0xFC0AF004..0xFC0AF64C) per drive mode"),
    ("mwrap-enable-sequence", "O2B",
     "Stock Ofmt_Mwrap enable: ordered register writes and values, relative to RdcW0 arming"),
    ("mwrap-counter-semantics", "O2B",
     "Mwrap status/counter registers: what advances them and what 'active' means"),
    ("outsgc-routing", "O2B",
     "Ofmt_OutSgc output routing selector: Mwrap vs RdcW0 vs AIF destinations"),
    ("rdcw0-arm-sequence", "O2C",
     "RdcW0 base, stride, size, trigger and start bits in stock order for both writers"),
    ("rdcw0-writer-select", "O2C",
     "What selects the standalone (0xFC0E1100) versus DFE AIF (0xFC0A9200) RdcW0 writer"),
    ("rdcw0-wp-advance-condition", "O2C",
     "Static preconditions for the RdcW0 write pointer to leave the buffer base (busy-but-idle diagnosis)"),
    ("iif-input-select-preview", "O2D",
     "IIF0/IIF1 input select and timing used by stock preview (secondary CamPig front end)"),
    ("mif-handoff", "O2D",
     "MIF0/MIF1 INSEL/virtual channel/drive values that accept the DFE output"),
    ("preview-call-chain", "O2E",
     "Call chain from the live-view / mode-change root to every O1/O2 writer, with order"),
    ("per-mode-arm-order", "O2E",
     "Golden ordered register-write script per drive mode (movie, still, HFR)"),
    ("standalone-diff-checklist", "O2E",
     "Checklist of stock writes a standalone bring-up must reproduce, ranked by position in the sequence"),
)

# Keyword -> domain for strings (first match wins; ordered specific -> generic).
_STRING_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"mwrap|outsgc|trssgc", re.I), "O2B"),
    (re.compile(r"rdc ?w|rdcw|\baif\b|aif_|aifw", re.I), "O2C"),
    (re.compile(r"ofsgc|ofmt|formatter", re.I), "O2A"),
    (re.compile(r"slvs|ifmt|rcvsgc|ocma|oerr", re.I), "O1C"),
    (re.compile(r"drvsgc|syncseq|sgc0|sgc1|\bp2s\b|p2s_|\bnlr\b|frame is not started", re.I), "O1B"),
    (re.compile(r"dfetop|dfe_top|\bbof\b|overflow|mailbox|dfezpd|\bdfe\b|dfe_|_dfe", re.I), "O1A"),
    (re.compile(r"\biif\b|iif_|\bmif\b|mif_|campig|setinsel|virtualchannel", re.I), "O2D"),
    (re.compile(r"liveview|live view|monitoring|preview|modentfy|drivemode|drive mode", re.I), "O2E"),
)


def match_string(text: str) -> tuple[str, str] | None:
    """Return ``(domain, matched keyword)`` for a DFE-path string, or None.

    Tracked shards store only the string address and the matched keyword,
    never the firmware string text.
    """
    for pattern, dom in _STRING_RULES:
        m = pattern.search(text)
        if m:
            return dom, m.group(0).lower()
    return None


def classify_string(text: str) -> str | None:
    """Return the domain for a string relevant to the DFE output path, or None."""
    hit = match_string(text)
    return hit[0] if hit else None


def majority_domain(addresses: list[int]) -> str:
    counts: dict[str, int] = {}
    for a in addresses:
        dom = domain_for_address(a)
        if dom:
            counts[dom] = counts.get(dom, 0) + 1
    if not counts:
        return RESIDUE_DOMAIN
    order = [d.id for d in DOMAINS]
    return max(counts, key=lambda d: (counts[d], -order.index(d)))
