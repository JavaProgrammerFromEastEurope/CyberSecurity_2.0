#!/usr/bin/env bash
# Authorized existing Ubuntu VM, offline gate only. No scans or deployment.
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"
SRC=FQ09_final_acceptance.zip
R9=FQ09_productr9_qualification.zip
PIN=cd6f0418dfdbf87686edb3033788082d8f983f41046b6d8b0b8b604f6e2bce1e
R9PIN=06a3546e5f9095db4dd1b1b2789af7df45c6b3377a8d6603bd231761188c26ff
BASE="$HOME/Documents/Cyber Security 2.0"
REMOTE=cyberadmin@192.168.64.2
KEY="$HOME/.ssh/cybersecurity_utm"
mkdir -p "$BASE"
shasum -a 256 -c "$SRC.sha256"
printf '%s  %s\n' "$PIN" "$SRC" | shasum -a 256 -c -
R9PATH="$PWD/$R9"
if [ ! -f "$R9PATH" ]; then R9PATH="$BASE/$R9"; fi
printf '%s  %s\n' "$R9PIN" "$R9PATH" | shasum -a 256 -c -
unzip -tq "$SRC"; unzip -tq "$R9PATH"
if [ "$PWD" != "$BASE" ]; then cp "$SRC" "$SRC.sha256" "$BASE/"; fi
TAG="$(date -u +%Y%m%dT%H%M%SZ)_$(python3 -c 'import secrets;print(secrets.token_hex(6))')"
DIR="FQ09_Final_${TAG}"
EV="FQ09_Final_Acceptance_${TAG}_Evidence.zip"
ssh -i "$KEY" -o StrictHostKeyChecking=yes "$REMOTE" "mkdir -m 700 -- $DIR"
scp -i "$KEY" -o StrictHostKeyChecking=yes "$SRC" "$R9PATH" "$REMOTE:./$DIR/"
RC=0
ssh -i "$KEY" -o StrictHostKeyChecking=yes "$REMOTE" bash -s -- "$PIN" "$R9PIN" "$DIR" "$EV" <<'UBUNTU' || RC=$?
set -euo pipefail
PIN=$1; R9PIN=$2; DIR=$3; EV=$4
cd "$HOME/$DIR"
SRC=FQ09_final_acceptance.zip; R9=FQ09_productr9_qualification.zip
printf '%s  %s\n' "$PIN" "$SRC" | sha256sum -c -
printf '%s  %s\n' "$R9PIN" "$R9" | sha256sum -c -
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
unzip -q "$SRC" -d "$WORK"
(cd "$WORK"; sha256sum -c SHA256SUMS.txt)
PY="$HOME/.venvs/fq08-reporting/bin/python"
"$PY" -B -W error::ResourceWarning -W error::DeprecationWarning "$WORK/fq20.py" run --source "$PWD/$SRC" --source-pin "$PIN" --baseline "$PWD/$R9" --out "$PWD/$EV"
UBUNTU
printf 'Remote qualification exit: %s\n' "$RC"
cd "$BASE"
scp -i "$KEY" -o StrictHostKeyChecking=yes "$REMOTE:./$DIR/$EV" "$REMOTE:./$DIR/$EV.sha256" .
shasum -a 256 -c "$EV.sha256"; unzip -tq "$EV"
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
unzip -q "$SRC" -d "$WORK"
VRC=0
python3 -B -W error::ResourceWarning -W error::DeprecationWarning "$WORK/fq20.py" verify --source "$BASE/$SRC" --source-pin "$PIN" --baseline "$R9PATH" --evidence "$BASE/$EV" || VRC=$?
# Keep both passing and failing evidence. R9 remains a separate pinned dependency.
python3 - "$EV" "$SRC" <<'PY'
import sys,zipfile,hashlib,pathlib
p=pathlib.Path(sys.argv[1]);s=pathlib.Path(sys.argv[2]);o=pathlib.Path(p.name.replace('_Evidence.zip','_UPLOAD.zip'))
with zipfile.ZipFile(o,'x',zipfile.ZIP_DEFLATED) as z:
 for f in (p,s,pathlib.Path(str(p)+'.sha256'),pathlib.Path(str(s)+'.sha256')):z.write(f,f.name)
if o.stat().st_size>=10_000_000:raise SystemExit('UPLOAD exceeds limit')
pathlib.Path(str(o)+'.sha256').write_text(hashlib.sha256(o.read_bytes()).hexdigest()+'  '+o.name+'\n')
print('UPLOAD:',o)
PY
open "$BASE"
if [ "$RC" -ne 0 ] || [ "$VRC" -ne 0 ]; then exit 1; fi
