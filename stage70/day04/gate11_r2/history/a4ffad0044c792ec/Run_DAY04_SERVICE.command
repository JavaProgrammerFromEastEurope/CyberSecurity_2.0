#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
shasum -a 256 -c SERVICE_SHA256SUMS.txt
BASE=Stage70_DAY04_TEMPORAL_GATE_REVALIDATION_RECOVERY_CANDIDATE
mkdir inherited_input
for SUFFIX in SOURCE_LT10MB QA_AND_EVIDENCE SHA256_CHECKSUM; do
  cp "${BASE}_${SUFFIX}.zip" inherited_input/
  unzip -oq "${BASE}_${SUFFIX}.zip" -d inherited_input
done
(cd inherited_input; shasum -a 256 -c RECOVERY_SHA256SUMS.txt; python3 -B -W error::SyntaxWarning -W error::ResourceWarning -W error::DeprecationWarning prepare.py "$PWD" ../verified_view runtime_pins.json)
python3 -B -W error::SyntaxWarning -W error::ResourceWarning -W error::DeprecationWarning DAY04_SERVICE/evidence_review.py 'EVIDENCE(20261129-120535).zip' verified_view
if [ "${1:-}" = --offline ]; then exit 0; fi
[ "$#" -eq 0 ] || exit 4
exec python3 -B -W error::SyntaxWarning -W error::ResourceWarning -W error::DeprecationWarning DAY04_SERVICE/lab_preflight.py
