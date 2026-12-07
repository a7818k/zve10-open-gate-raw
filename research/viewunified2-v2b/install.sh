#!/usr/bin/env bash
set -euo pipefail

root=$(git -C "$(dirname -- "${BASH_SOURCE[0]}")" rev-parse --show-toplevel)
cd "$root"

link() {
    local target=$1 path=$2
    if [[ -L "$path" && "$(readlink "$path")" == "$target" ]]; then
        return
    fi
    if [[ -e "$path" || -L "$path" ]]; then
        printf 'BB entry already exists: %s\n' "$path" >&2
        exit 1
    fi
    ln -s "$target" "$path"
}

mkdir -p .bb/skills .bb/workflows
link ../../research/viewunified2-v2b/viewunified2-v2b .bb/skills/viewunified2-v2b
link ../../research/viewunified2-v2b/viewunified2-v2b.js .bb/workflows/viewunified2-v2b.js
