#!/bin/bash
# Scoped, repeatable BBOT scans and a local page for the results. Needs only Docker; all logic is in kit/.
# Usage: ./bbot.sh --help
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

case "${1:-}" in
    -t | --target*)
        echo "error: bbot.sh now takes a scope file instead of -t. Copy targets/example.yml to" >&2
        echo "targets/<name>.yml, fill it in, then run: ./bbot.sh scan <name> [passive|standard|full]" >&2
        exit 2
        ;;
esac

# RECON_ENGINE=local uses a BBOT installed on this machine (for tests and CI).
if [ "${RECON_ENGINE:-docker}" = local ]; then
    export PYTHONPATH="$root${PYTHONPATH:+:$PYTHONPATH}"
    exec "${PYTHON:-python3}" -m kit "$@"
fi

image="${RECON_IMAGE:-blacklanternsecurity/bbot:$(cat "$root/.bbot-version")-full}"
data="${RECON_DATA:-$root/custom_bbot}"
mkdir -p "$data/.bbot/scans" "$data/.config" "$data/state"

options=(--rm)
[ -t 0 ] && [ -t 1 ] && options+=(-it)
for arg in "$@"; do
    [ "$arg" = -- ] && break
    [ "$arg" = --server ] && options+=(--network recon-server)
    [ "$arg" = --add ] || [ "$arg" = --import ] && options+=(-i) # these read a pipe
done
port="${RECON_UI_PORT:-8808}"
case "${1:-}" in
    # A name for this computer, so that the analyst can reach a model that runs on it.
    ui | demo | ask) options+=(--add-host host.docker.internal:host-gateway) ;;
esac
case "${1:-}" in
    ui | demo) options+=(-p "127.0.0.1:$port:8808" -e RECON_UI_PORT="$port") ;; # never reachable from other machines
    report) options+=(-v "$PWD:/out" -e RECON_OUT=/out) ;;
esac
# Extra docker options, split on spaces, e.g. RECON_DOCKER_ARGS="--network recon-lab"
read -r -a extra <<<"${RECON_DOCKER_ARGS:-}"

# Mount only scans/, never all of /root/.bbot: that would hide the tools built into the image.
exec docker run "${options[@]}" ${extra[@]+"${extra[@]}"} \
    -e RECON_ENGINE=docker \
    -e RECON_SCANS_ON_HOST="$data/.bbot/scans" \
    -e RECON_OWNER="$(id -u):$(id -g)" \
    -e PYTHONPATH=/recon \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -v "$data/.bbot/scans:/root/.bbot/scans" \
    -v "$data/.config:/root/.config/bbot" \
    -v "$data/state:/root/.recon" \
    -v "$root/kit:/recon/kit:ro" \
    -v "$root/presets:/recon/presets:ro" \
    -v "$root/targets:/recon/targets:ro" \
    -v "$root/rules:/recon/rules:ro" \
    --entrypoint python \
    "$image" -m kit "$@"
