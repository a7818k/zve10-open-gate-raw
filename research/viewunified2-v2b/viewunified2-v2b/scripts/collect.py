"""Print a read-only V2B research receipt as JSON."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

from tools.research import elf_tag_xrefs
from tools.research import libmpr_image

MAP = ROOT / "docs/viewunified2-map"
TAG_NAMES = {"MovieRecView", "ACT_HLG"}
V2B = MAP / "shards/V2B_movie_rec_hlg_audio.json"


def collect(image_path):
    result = elf_tag_xrefs.run(image_path, MAP)
    header = result["header"]
    tags = {
        record["tag"]: {
            "priorState": record["prior_state"],
            "strings": record["strings"],
            "verifiedReferenceCount": record["code_ref_count"],
            "verifiedReferences": [
                dict(zip(header["code_ref_columns"], values, strict=True))
                for values in record.get("code_refs", [])
            ],
            "reason": record["reason"],
        }
        for record in result["records"]
        if record["domain"] == "V2B" and record["tag"] in TAG_NAMES
    }
    if tags.keys() != TAG_NAMES:
        raise ValueError("The V2B shard must contain both target tags")

    data = image_path.read_bytes()
    if libmpr_image.sha256_hex(data) != header["image_sha256"]:
        raise ValueError("The image changed during collection")
    sections = libmpr_image.parse_sections(data)
    layout_strings = [
        {"vaddr": f"0x{item.vaddr:08x}", "text": item.text}
        for item in libmpr_image.scan_rodata_strings(data, sections)
        if "CMN_M_REC_" in item.text and "_169" in item.text
    ]
    shard = json.loads(V2B.read_text(encoding="utf-8"))
    layout_abi, = [
        item for item in shard["abi_items"] if item["id"] == "movie-rec-169-layout-abi"
    ]
    return {
        "sourceCommit": subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
        ).strip(),
        "image": str(image_path),
        "imageSha256": header["image_sha256"],
        "layoutAbi": layout_abi,
        "layoutStrings": layout_strings,
        "tags": tags,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path, help="Local ILCE-6400 2.00 viewUnified2.so")
    args = parser.parse_args()
    try:
        receipt = collect(args.image.resolve(strict=True))
    except (OSError, ValueError, elf_tag_xrefs.XrefError) as error:
        parser.error(str(error))
    print(json.dumps(receipt, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
