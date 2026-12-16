#!/usr/bin/env bash
# Offline tests in existing user-authorized Ubuntu VM. No scans, no deployment.
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"
DELTA=FQ09_full_regression.zip
R9=FQ09_productr9_qualification.zip
PIN=5d8f64ddbfa3839ec9dcfca169ff0689542c1a04f507d048f84858bc555fe872
R9PIN=06a3546e5f9095db4dd1b1b2789af7df45c6b3377a8d6603bd231761188c26ff
BASE="$HOME/Documents/Cyber Security 2.0"
REMOTE=cyberadmin@192.168.64.2
KEY="$HOME/.ssh/cybersecurity_utm"
mkdir -p "$BASE"
shasum -a 256 -c "$DELTA.sha256"
printf '%s  %s\n' "$PIN" "$DELTA" | shasum -a 256 -c -
# Accept the exact earlier download from Documents if not in Downloads.
if [ ! -f "$R9" ]; then cp "$BASE/$R9" .; fi
printf '%s  %s\n' "$R9PIN" "$R9" | shasum -a 256 -c -
unzip -tq "$DELTA"; unzip -tq "$R9"
cp "$DELTA" "$DELTA.sha256" "$R9" "$BASE/"
unzip -p "$DELTA" fq19.py > "$BASE/fq19.py"
TAG="$(date -u +%Y%m%dT%H%M%SZ)_$(python3 -c 'import secrets;print(secrets.token_hex(6))')"
EV="FQ09_Full_Regression_${TAG}_Evidence.zip"
scp -i "$KEY" -o StrictHostKeyChecking=yes "$DELTA" "$R9" "$REMOTE:./"
RC=0
ssh -i "$KEY" -o StrictHostKeyChecking=yes "$REMOTE" bash -s -- "$PIN" "$R9PIN" "$EV" <<'UBUNTU' || RC=$?
set -euo pipefail
PIN=$1; R9PIN=$2; EV=$3
cd "$HOME"
DELTA=FQ09_full_regression.zip; R9=FQ09_productr9_qualification.zip
printf '%s  %s\n' "$PIN" "$DELTA" | sha256sum -c -
printf '%s  %s\n' "$R9PIN" "$R9" | sha256sum -c -
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
unzip -q "$DELTA" -d "$WORK"
(cd "$WORK"; sha256sum -c SHA256SUMS.txt)
PY="$HOME/.venvs/fq08-reporting/bin/python"
"$PY" -B -W error::ResourceWarning -W error::DeprecationWarning "$WORK/fq19.py" run --baseline "$HOME/$R9" --out "$HOME/$EV" --source-pin "$PIN" --parallel 1
UBUNTU
printf 'Remote qualification exit: %s\n' "$RC"
cd "$BASE"
scp -i "$KEY" -o StrictHostKeyChecking=yes "$REMOTE:./$EV" "$REMOTE:./$EV.sha256" .
shasum -a 256 -c "$EV.sha256"
unzip -tq "$EV"
VRC=0
python3 -B fq19.py verify --source "$DELTA" --source-pin "$PIN" --baseline "$R9" --evidence "$EV" --require-ubuntu || VRC=$?
# Transfer delta, evidence and checksums; the exact R9 dependency is already preserved separately.
python3 - "$EV" "$DELTA" <<'PY'
import sys,zipfile,hashlib,pathlib
p=pathlib.Path(sys.argv[1]);s=pathlib.Path(sys.argv[2]);o=pathlib.Path(p.name.replace('_Evidence.zip','_UPLOAD.zip'))
with zipfile.ZipFile(o,'x',zipfile.ZIP_DEFLATED) as z:
 for f in (p,s,pathlib.Path(str(p)+'.sha256'),pathlib.Path(str(s)+'.sha256')):z.write(f,f.name)
assert o.stat().st_size<10_000_000
pathlib.Path(str(o)+'.sha256').write_text(hashlib.sha256(o.read_bytes()).hexdigest()+'  '+o.name+'\n')
print('UPLOAD:',o)
PY
open "$BASE"
if [ "$RC" -ne 0 ] || [ "$VRC" -ne 0 ]; then exit 1; fi
