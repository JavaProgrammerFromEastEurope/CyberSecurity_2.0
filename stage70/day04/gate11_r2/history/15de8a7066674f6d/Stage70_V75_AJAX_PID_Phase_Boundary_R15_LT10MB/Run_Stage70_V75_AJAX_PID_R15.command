#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
exec python3 r15_driver.py "$@"
