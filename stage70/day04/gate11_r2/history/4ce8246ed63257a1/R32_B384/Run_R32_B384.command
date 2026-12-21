#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
case "${1:-preflight}" in
  preflight|b-control) MODE="${1:-preflight}";;
  *) printf '%s\n' 'Allowed: preflight or b-control' >&2; exit 4;;
esac
shasum -a 256 -c SHA256SUMS.txt
exec python3 -B -W error::ResourceWarning -W error::DeprecationWarning r32_b384.py --mode "$MODE"
