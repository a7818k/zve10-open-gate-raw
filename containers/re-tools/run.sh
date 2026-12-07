#!/usr/bin/env bash
# Thin wrapper around `docker run` for the RE tools image (Linux, macOS, WSL).
# See docs/CONTAINER_WORKFLOW.md. Same flags as run.ps1.
#
#   containers/re-tools/run.sh [--build] [--out DIR] [--input FILE]... [--] [COMMAND...]
#
#   --build       build the image first (repo passed as a named build context)
#   --out DIR     read-write output mount at /out (default <repo>/artifacts/container-out)
#   --input FILE  extra read-only mount at /in/<name>; never added by default
#   COMMAND       run inside the container (default: bash)
#
# The repo is mounted read-only at /work. No /dev mount, no --privileged, no host network.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/../.." && pwd)"
IMAGE="${RE_TOOLS_IMAGE:-bionz-re-tools}"
DOCKER="${DOCKER:-docker}"
OUT="$REPO/artifacts/container-out"
BUILD=0
INPUTS=()

while [ $# -gt 0 ]; do
    case "$1" in
        --build) BUILD=1; shift ;;
        --out) OUT="$2"; shift 2 ;;
        --input) INPUTS+=("$2"); shift 2 ;;
        --) shift; break ;;
        -*) echo "run.sh: unknown option: $1" >&2; exit 2 ;;
        *) break ;;
    esac
done

if [ "$BUILD" -eq 1 ]; then
    "$DOCKER" build --build-context repo="$REPO" -t "$IMAGE" "$SCRIPT_DIR"
fi

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

TTY_ARGS=()
if [ -t 0 ] && [ -t 1 ]; then
    TTY_ARGS=(-it)
fi

RUN_ARGS=(run --rm ${TTY_ARGS[@]+"${TTY_ARGS[@]}"}
    --user "$(id -u):$(id -g)"
    --security-opt no-new-privileges:true
    -e HOME=/tmp
    -v "$REPO:/work:ro"
    -v "$OUT:/out"
    -w /work)

for input in ${INPUTS[@]+"${INPUTS[@]}"}; do
    case "$input" in
        *:*|*,*) echo "run.sh: input path may not contain ':' or ',': $input" >&2; exit 2 ;;
    esac
    if [ ! -f "$input" ]; then
        echo "run.sh: input is not a file: $input" >&2
        exit 2
    fi
    abs="$(cd "$(dirname "$input")" && pwd)/$(basename "$input")"
    RUN_ARGS+=(-v "$abs:/in/$(basename "$input"):ro")
done

if [ $# -eq 0 ]; then
    set -- bash
fi

exec "$DOCKER" "${RUN_ARGS[@]}" "$IMAGE" "$@"
