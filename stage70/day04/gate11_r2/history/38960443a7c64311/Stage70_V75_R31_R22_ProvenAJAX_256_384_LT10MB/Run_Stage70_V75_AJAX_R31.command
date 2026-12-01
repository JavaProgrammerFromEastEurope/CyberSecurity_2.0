#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -W error::ResourceWarning -W error::DeprecationWarning -B r31_driver.py "$@"
