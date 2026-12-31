#!/usr/bin/env bash

set -euo pipefail

for arg in "$@"; do
  case "$arg" in
    -h|--help)
      cat <<'EOF'
Usage: ./start.sh --ip <host LAN address> [options]

Starts tools/host.js with sudo (needs TCP 443 and UDP 53).

Options:
  --ip <addr>              LAN IPv4 address to bind and answer with (required)
  --port <n>               HTTPS TCP port (default: 443)
  --dns-port <n>           DNS UDP port (default: 53)
  --upstream <addr>        upstream DNS resolver (default: 8.8.8.8)
  --no-block-psn           answer PlayStation/Sony domains with --ip instead of NXDOMAIN
  --root <dir>             repository root to serve (default: .)
  --cert <path>            combined certificate + private key PEM
                           (default: <root>/certs/localhost.pem)
  --log <path>             append logs to this file
  --payloads <files>       comma-separated ELF files to send to the console's
                           ELF loader on TCP 9021 after the User's Guide opens
  --payload-delay <sec>    seconds to wait before each payload (default: 2)
  -h, --help               show this help and exit
EOF
      exit 0
      ;;
  esac
done

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
NODE_BIN="$(readlink -f "$(command -v node)")"

exec sudo "$NODE_BIN" "$SCRIPT_DIR/tools/host.js" "$@"
