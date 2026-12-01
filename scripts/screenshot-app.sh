#!/usr/bin/env bash
# Screenshots of the real app on real data (CLAUDE.md section 8: refresh them whenever the UI
# changes). The deployment model of ADR-0003 decision 2, as in scripts/smoke-api.sh:
#   - API container (dev image): as container root, grant the capture binary CAP_NET_RAW with
#     setcap (the admin's one-time step), then drop to uid 1000 with capsh and run
#     silentsnake-api, which holds no capability. Generates ordinary traffic (DNS + HTTPS to a
#     few public sites, plus loopback).
#   - App container (Flutter image, linux/amd64): shares the API container's network
#     namespace (so it reaches 127.0.0.1:8765) and its private XDG volume (so it can read the
#     token and run the handshake), and renders the Linux app under Xvfb.
#   scripts/screenshot-app.sh [outdir]      default: docs/proof/screenshots
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
. "$root/scripts/lib/container.sh"
out="${1:-docs/proof/screenshots}"
devtag="silentsnake-dev:$(sha256sum "$root/dev/Containerfile" | cut -c1-12)"
apptag="silentsnake-app:$(sha256sum "$root/dev/flutter/Containerfile" | cut -c1-12)"
name="silentsnake-shot-$$"

"$root/scripts/dev.sh" bash -c '
  cargo build --release --locked -q -p silentsnake-capture
  cd services && go build -trimpath -o /work/target/silentsnake-api ./api'
"$root/scripts/app.sh" bash -c 'flutter pub get --enforce-lockfile >/dev/null && flutter build linux --release >/dev/null'

mkdir -p "$root/$out"
cleanup() { "$CTR" rm -f -v "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# Both containers need the same user mapping, so the private XDG volume (token) and the repo
# bind mount are owned by the same uid 1000 = the host user. Under podman that is keep-id;
# container root in the API container is only used for setcap and chown.
userns=(); [ "$CTR" = podman ] && userns=(--userns=keep-id:uid=1000,gid=1000)

"$CTR" run -d --name "$name" ${userns[@]+"${userns[@]}"} --user 0:0 --cap-drop=all \
  --cap-add=NET_RAW --cap-add=SETFCAP --cap-add=SETUID --cap-add=SETGID --cap-add=SETPCAP --cap-add=CHOWN \
  -v /xdg -v "$root:/work$CTR_VOL" -w /work "$devtag" bash -c '
  set -e
  B=/opt/silentsnake
  mkdir -p "$B" && cp target/silentsnake-api target/release/silentsnake-capture "$B/"
  chmod 0755 "$B" "$B"/*
  setcap cap_net_raw=ep "$B/silentsnake-capture"
  chown 1000:1000 /xdg && chmod 0700 /xdg
  exec capsh --drop=cap_setfcap,cap_setuid,cap_setgid,cap_setpcap,cap_chown --inh= --user=dev -- -c "
    export XDG_DATA_HOME=/xdg
    $B/silentsnake-api --capture-bin $B/silentsnake-capture --interface any &
    sleep 2
    while true; do
      for u in https://example.com https://www.wikipedia.org https://github.com https://www.kernel.org; do
        curl -s -o /dev/null --max-time 5 \"\$u\" || true
      done
      for i in 1 2 3; do echo x > /dev/udp/127.0.0.1/9; done
      sleep 3
    done"' >/dev/null

sleep 25   # let traffic, flows and per-minute buckets accumulate

# Each page renders to a temporary file and replaces the committed one only if it is a
# non-empty PNG; any failure stops the script (a swallowed write error once let a stale
# committed screenshot pass as new).
for page in dashboard connections log; do
  rm -f "$root/$out/$page.png.new"
  "$CTR" run --rm --platform linux/amd64 --network "container:$name" --volumes-from "$name" \
    "${CTR_RUN_USER[@]}" --security-opt no-new-privileges --cap-drop=all \
    -v "$root:/work$CTR_VOL" -w /work/app -e XDG_DATA_HOME=/xdg -e LIBGL_ALWAYS_SOFTWARE=1 \
    "$apptag" bash -c "
    set -eo pipefail
    Xvfb :99 -screen 0 1360x920x24 -nolisten tcp >/dev/null 2>&1 &
    sleep 1
    DISPLAY=:99 build/linux/x64/release/bundle/silentsnake --page $page >/dev/null 2>&1 &
    sleep 9
    xwd -root -display :99 -silent | xwdtopnm 2>/dev/null | pnmtopng > /work/$out/$page.png.new
    kill %2 %1 2>/dev/null || true"
  f="$root/$out/$page.png.new"
  [ -s "$f" ] && head -c 8 "$f" | od -An -tx1 | tr -d ' \n' | grep -q '^89504e470d0a1a0a$' \
    || { echo "FAIL: $page screenshot was not rendered" >&2; exit 1; }
  mv -f "$f" "$root/$out/$page.png"
  echo "wrote $out/$page.png"
done
