#!/usr/bin/env bash
# Build (if needed) and enter the pinned SilentSnake dev container.
#   scripts/dev.sh                 interactive shell
#   scripts/dev.sh <cmd> [args]    run one command
# The image tag is derived from the Containerfile hash, so any pin change forces a rebuild.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/scripts/lib/container.sh"
tag="silentsnake-dev:$(sha256sum "$root/dev/Containerfile" | cut -c1-12)"
ctr_ensure_image "$tag" "$root/dev/Containerfile" "$root/dev"
ctr_own_volumes "$tag" silentsnake-cargo-cache silentsnake-go-cache
tty=(); [ -t 0 ] && tty=(-it)
exec "$CTR" run --rm ${tty[@]+"${tty[@]}"} \
  "${CTR_RUN_USER[@]}" \
  --security-opt no-new-privileges --cap-drop=all \
  -v "$root:/work$CTR_VOL" \
  -v silentsnake-cargo-cache:/home/dev/.cargo-cache \
  -v silentsnake-go-cache:/home/dev/go \
  "$tag" "${@:-bash}"
