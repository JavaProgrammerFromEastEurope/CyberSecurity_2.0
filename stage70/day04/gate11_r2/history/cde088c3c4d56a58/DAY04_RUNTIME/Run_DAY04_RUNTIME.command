#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
if command -v shasum >/dev/null 2>&1; then shasum -a 256 -c SHA256SUMS.txt; else sha256sum -c SHA256SUMS.txt; fi
case "${1:-audit}" in
  audit|inventory) exec python3 -B -W error::ResourceWarning -W error::DeprecationWarning audit.py "${1:-audit}";;
  reference-tests) exec python3 -B -W error::ResourceWarning -W error::DeprecationWarning -m unittest discover -s tests -v;;
  *) printf '%s\n' 'No live scanner execution. Allowed: audit, inventory, reference-tests' >&2; exit 4;;
esac
