#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
exec python3 -W error::ResourceWarning -W error::DeprecationWarning r21_driver.py "$@"
