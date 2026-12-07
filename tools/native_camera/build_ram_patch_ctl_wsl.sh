#!/bin/bash
# Build ram_patch_ctl (bare-ARM camera binary + host test binary).
# Usage: build_ram_patch_ctl_wsl.sh OUTPUT_DIR
set -euo pipefail
cd "$(dirname "$0")/../.."
if [[ $# -ne 1 ]]; then
    echo "Usage: build_ram_patch_ctl_wsl.sh OUTPUT_DIR" >&2
    exit 2
fi
OUT=$1
mkdir -p "$OUT"

arm-linux-gnueabi-gcc -DRAM_PATCH_BARE_ARM -nostdlib -static -O2 -ffreestanding -fno-builtin \
    -fno-tree-loop-distribute-patterns -Wall -Wextra -Werror \
    -march=armv7-a -mfloat-abi=softfp \
    -Wl,-e,_start,--build-id=none,-z,max-page-size=4096 \
    tools/native_camera/ram_patch_ctl.c -lgcc -o "$OUT/ram_patch_ctl_arm"
arm-linux-gnueabi-strip -s "$OUT/ram_patch_ctl_arm"

gcc -DRAM_PATCH_HOST_TEST -O2 -Wall -Wextra -Werror \
    tools/native_camera/ram_patch_ctl.c -o "$OUT/ram_patch_ctl_host"

ls -la "$OUT/ram_patch_ctl_arm" "$OUT/ram_patch_ctl_host"
