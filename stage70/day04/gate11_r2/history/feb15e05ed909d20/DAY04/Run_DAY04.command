#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
case "${1:-preflight}" in
  audit|preflight|utm-audit|day04-lab) MODE="${1:-preflight}";;
  *) printf '%s\n' 'Allowed: audit, preflight, utm-audit, day04-lab (blocked)' >&2; exit 4;;
esac
if command -v shasum >/dev/null 2>&1; then shasum -a 256 -c SHA256SUMS.txt; else sha256sum -c SHA256SUMS.txt; fi
exec python3 -B -W error::ResourceWarning -W error::DeprecationWarning day04.py --mode "$MODE"
