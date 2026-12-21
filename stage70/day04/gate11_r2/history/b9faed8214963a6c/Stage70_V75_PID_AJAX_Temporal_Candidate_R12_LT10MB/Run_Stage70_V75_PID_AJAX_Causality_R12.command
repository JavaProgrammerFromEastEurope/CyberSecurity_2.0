#!/bin/bash
set -u
cd "$(dirname "$0")" || exit 4
python3 -B r12_driver.py "$@"
rc=$?
printf 'Stage70 R12 exit code: %s\n' "$rc"
exit "$rc"
