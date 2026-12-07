#!/bin/bash
# Build sd_clip_read (bare-ARM camera binary + host test binary).
# Usage: build_sd_clip_read_wsl.sh OUTPUT_DIR
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ $# -ne 1 ]]; then
    echo "Usage: build_sd_clip_read_wsl.sh OUTPUT_DIR" >&2
    exit 2
fi
OUT=$1
mkdir -p "$OUT"

arm-linux-gnueabi-gcc -DSD_CLIP_BARE_ARM -nostdlib -static -O2 -ffreestanding -fno-builtin \
    -fno-tree-loop-distribute-patterns -Wall -Wextra -Werror \
    -march=armv7-a -mfloat-abi=softfp \
    -Wl,-e,_start,--build-id=none,-z,max-page-size=4096 \
    tools/native_camera/sd_clip_read.c -lgcc -o "$OUT/sd_clip_read_arm"
arm-linux-gnueabi-strip -s "$OUT/sd_clip_read_arm"

gcc -DSD_CLIP_HOST_TEST -O2 -Wall -Wextra -Werror \
    tools/native_camera/sd_clip_read.c -o "$OUT/sd_clip_read_host"

ls -la "$OUT/sd_clip_read_arm" "$OUT/sd_clip_read_host"
