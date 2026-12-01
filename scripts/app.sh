#!/usr/bin/env bash
# Build (if needed) and enter the pinned Flutter app container (dev/flutter/Containerfile).
#   scripts/app.sh                 interactive shell in app/
#   scripts/app.sh <cmd> [args]    run one command in app/
# The image tag is derived from the Containerfile hash, so any pin change forces a rebuild.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/scripts/lib/container.sh"
# Flutter publishes its Linux SDK for x86_64 only, so this image is always linux/amd64
# (emulated on arm64 hosts, e.g. Rosetta under Docker Desktop).
export DOCKER_DEFAULT_PLATFORM=linux/amd64
platform=(--platform linux/amd64)
tag="silentsnake-app:$(sha256sum "$root/dev/flutter/Containerfile" | cut -c1-12)"
ctr_ensure_image "$tag" "$root/dev/flutter/Containerfile" "$root/dev/flutter"
ctr_own_volumes "$tag" silentsnake-pub-cache
tty=(); [ -t 0 ] && tty=(-it)
exec "$CTR" run --rm ${tty[@]+"${tty[@]}"} "${platform[@]}" \
  "${CTR_RUN_USER[@]}" \
  --security-opt no-new-privileges --cap-drop=all \
  -v "$root:/work$CTR_VOL" -w /work/app \
  -v silentsnake-pub-cache:/home/dev/.pub-cache \
  "$tag" "${@:-bash}"
