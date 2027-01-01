#!/usr/bin/env bash
set -euo pipefail
SRC=$(cd "$(dirname "$0")" && pwd)
PY=${1:-python3}
WORK=$(mktemp -d); cd "$WORK"
cp "$SRC/SHA256SUMS.txt" source_manifest.txt
uname -a >environment.txt
RESULT=0
PRODUCT="$WORK/product"
mkdir -p "$PRODUCT"
if (cd "$SRC"; sha256sum -c SHA256SUMS.txt) >source_check.txt 2>&1 && "$PY" -B "$SRC/restore_product_r5.py" "$SRC" "$WORK/git.zip" && unzip -q "$WORK/git.zip" -d "$PRODUCT" && rm "$WORK/git.zip" && cp -R "$SRC/overlay/." "$PRODUCT/" && "$PY" -VV >>environment.txt 2>&1 && "$PY" -B "$SRC/preflight.py" >dependencies.txt 2>&1; then
 export PYTHONPATH="$PRODUCT/src"
 "$PY" -B - <<'PY' >>dependencies.txt 2>&1 || true
import importlib.metadata as m, os
for x in ('jsonschema','pypdf','reportlab'):
 try: print(x,m.version(x))
 except m.PackageNotFoundError: print(x,'MISSING')
print('Firefox R4 accepted; unchanged browser matrix not rerun')
PY
 for i in 1 2 3; do
  rc=0; timeout 180 "$PY" -B -W error::ResourceWarning -W error::DeprecationWarning "$SRC/test_product_r5.py" >run_$i.stdout 2>run_$i.stderr || rc=$?
  echo "$rc" >run_$i.exit; if [ "$rc" != 0 ]; then RESULT=1; fi
 done
else RESULT=2; echo 'Preflight failed' >preflight.txt; fi
echo FQ09-PRODUCT/2-R5 >schema.txt
echo "$RESULT" >overall.exit
rm -rf "$PRODUCT"
find . -type f ! -name SHA256SUMS.txt -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS.txt
NAME="FQ09_Productr5_$(date -u +%Y%m%dT%H%M%SZ)_$(basename "$WORK")_Evidence.zip"
zip -q "$HOME/$NAME" ./*
cd "$HOME"; sha256sum "$NAME" >"$NAME.sha256"
BASE="$HOME/Documents/Cyber Security 2.0"; mkdir -p "$BASE"; cp "$NAME" "$NAME.sha256" "$BASE/"
exit "$RESULT"
