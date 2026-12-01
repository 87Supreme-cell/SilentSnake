# Container engine for development, gates and smoke runs (sourced, not executed).
# podman is preferred (daemonless). Docker is accepted for development (Ronin, 2026-12-01),
# e.g. Docker Desktop on macOS. Release builds stay on podman (scripts/release.sh).
# End users never need either: they install the signed tarball.
#   SILENTSNAKE_ENGINE=podman|docker   force one engine
#
# Provides:
#   CTR             the engine binary
#   CTR_RUN_USER    run args that map the host user to the image's uid 1000
#   CTR_VOL         volume suffix for the repo bind mount (shared SELinux label, ADV-0044 (4))
#   ctr_ensure_image <tag> <containerfile> <context>

ctr_pick() {
  case "${SILENTSNAKE_ENGINE:-}" in
    podman|docker) command -v "$SILENTSNAKE_ENGINE" >/dev/null || { echo "SILENTSNAKE_ENGINE=$SILENTSNAKE_ENGINE not installed" >&2; return 1; }
                   echo "$SILENTSNAKE_ENGINE"; return ;;
    "") ;;
    *) echo "SILENTSNAKE_ENGINE must be podman or docker" >&2; return 1 ;;
  esac
  if command -v podman >/dev/null; then echo podman
  elif command -v docker >/dev/null; then echo docker
  else echo "need podman (preferred) or docker" >&2; return 1
  fi
}

CTR="$(ctr_pick)" || exit 1
if [ "$CTR" = podman ]; then
  CTR_RUN_USER=(--userns=keep-id:uid=1000,gid=1000 --user 1000:1000)
else
  # Docker has no keep-id. Docker Desktop (macOS) maps bind-mount ownership to the host user;
  # on a Linux docker host, the host user must be uid 1000 for /work to be writable.
  CTR_RUN_USER=(--user 1000:1000)
fi
# :z (shared label) instead of :Z, so concurrent dev containers don't take files from each other.
CTR_VOL=":z"

# Docker creates named volumes owned by root (podman's keep-id maps them to the user), so hand
# each cache volume to uid 1000 once. Only CAP_CHOWN is needed for that one step.
ctr_own_volumes() { # <tag> <volume>...
  [ "$CTR" = docker ] || return 0
  local tag="$1"; shift
  local mounts=() v i=0
  for v in "$@"; do mounts+=(-v "$v:/v$i"); i=$((i + 1)); done
  docker run --rm --user 0:0 --cap-drop=all --cap-add=CHOWN "${mounts[@]}" "$tag" \
    sh -c 'for d in /v*; do [ "$(stat -c %u "$d")" = 1000 ] || chown 1000:1000 "$d"; done'
}

ctr_ensure_image() { # <tag> <containerfile> <context>
  if [ "$CTR" = podman ]; then
    podman image exists "$1" || podman build --pull=missing -t "$1" -f "$2" "$3"
  else
    docker image inspect "$1" >/dev/null 2>&1 || docker build -t "$1" -f "$2" "$3"
  fi
}
