#!/bin/bash
# Run bbot in Docker with config, API keys and scan output kept in ./custom_bbot
set -euo pipefail

mkdir -p ./custom_bbot/.bbot ./custom_bbot/.config

[ -f ./custom_bbot/.config/secrets.yml ] || echo "No ./custom_bbot/.config/secrets.yml found: modules that need API keys will be skipped (see secrets.example.yml)."

docker run --rm -it \
    -v "$(pwd)/custom_bbot/.bbot:/root/.bbot" \
    -v "$(pwd)/custom_bbot/.config:/root/.config/bbot" \
    -v "$(pwd)/presets:/presets:ro" \
    bbot-alldeps:latest "$@"
