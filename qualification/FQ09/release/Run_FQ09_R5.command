#!/usr/bin/env bash
# Run only the R5 offline qualification on the user's existing Ubuntu VM.
set -euo pipefail
ZIP=FQ09_productr5_qualification.zip
BASE="$HOME/Documents/Cyber Security 2.0"
REMOTE=cyberadmin@192.168.64.2
KEY="$HOME/.ssh/cybersecurity_utm"
cd "$(cd "$(dirname "$0")" && pwd)"
shasum -a 256 -c "$ZIP.sha256"
printf '%s  %s\n' 95e89bc66ec2279d3a71253b6b32e9b5337de535cc1e45d8c50e3b6c4521b87e "$ZIP" | shasum -a 256 -c -
unzip -tq "$ZIP"
mkdir -p "$BASE"
cp "$ZIP" "$ZIP.sha256" "$BASE/"
unzip -p "$ZIP" Pack_FQ09_Evidence.py > "$BASE/Pack_FQ09_Evidence.py"
scp -i "$KEY" -o StrictHostKeyChecking=yes "$ZIP" "$ZIP.sha256" "$REMOTE:./"
ssh -i "$KEY" -o StrictHostKeyChecking=yes "$REMOTE" 'bash -s' <<'UBUNTU'
set -euo pipefail
cd "$HOME"
ZIP=FQ09_productr5_qualification.zip
PY="$HOME/.venvs/fq08-reporting/bin/python"
sha256sum -c "$ZIP.sha256"
WORK=$(mktemp -d)
unzip -q "$ZIP" -d "$WORK"
cd "$WORK"
sha256sum -c SHA256SUMS.txt
MARK=$(mktemp)
trap 'rm -f "$MARK"' EXIT
RC=0
bash run_evidence.sh "$PY" || RC=$?
printf 'Qualification exit: %s\n' "$RC"
# Evidence is exported even for failed tests. Check that the run produced one.
find "$HOME" -maxdepth 1 -name 'FQ09_Productr5_*_Evidence.zip' -type f -newer "$MARK" -print -quit | grep -q .
UBUNTU
cd "$BASE"
scp -i "$KEY" -o StrictHostKeyChecking=yes "$REMOTE:./FQ09_Productr5_*_Evidence.zip*" .
python3 Pack_FQ09_Evidence.py Productr5 --base "$BASE"
open "$BASE"
