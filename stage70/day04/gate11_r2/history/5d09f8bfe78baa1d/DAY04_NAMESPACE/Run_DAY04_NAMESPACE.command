#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
shasum -a 256 -c SHA256SUMS.txt
exec python3 -B -W error::ResourceWarning -W error::DeprecationWarning ns_launcher.py "${1:-audit}"
