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
if (cd "$SRC"; sha256sum -c SHA256SUMS.txt) >source_check.txt 2>&1 && "$PY" -B "$SRC/restore_product_r9.py" "$SRC" "$WORK/git.zip" && unzip -q "$WORK/git.zip" -d "$PRODUCT" && rm "$WORK/git.zip" && cp -R "$SRC/overlay/." "$PRODUCT/" && "$PY" -VV >>environment.txt 2>&1 && "$PY" -B "$SRC/preflight.py" >dependencies.txt 2>&1; then
 export PYTHONPATH="$PRODUCT/src"
 "$PY" -B -W error::ResourceWarning -W error::DeprecationWarning - <<'PY' >>dependencies.txt 2>&1 || true
import importlib.metadata as m, os, sqlite3
for x in ('jsonschema','pypdf','reportlab'):
 try: print(x,m.version(x))
 except m.PackageNotFoundError: print(x,'MISSING')
print('SQLite',sqlite3.sqlite_version)
print('R9 strict snapshot capability: sqlite3.deserialize='+str(hasattr(sqlite3.Connection,'deserialize')))
from cybersec.fq09_landlock_worker import abi, path_beneath_bytes
raw=path_beneath_bytes(4,17)
assert len(raw)==12 and int.from_bytes(raw[:8],__import__('sys').byteorder)==4 and int.from_bytes(raw[8:],__import__('sys').byteorder,signed=True)==17
print('R9 path ABI: size=12 access=0 fd=8')
try: print('Landlock ABI:',abi())
except OSError as exc: print('Landlock unavailable:',exc.errno)
from pathlib import Path
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
 print('R9 Firefox executable: '+('PRESENT' if Path(p.firefox.executable_path).is_file() else 'MISSING'))
PY
 for i in 1 2 3; do
  rc=0; timeout 180 "$PY" -B -W error::ResourceWarning -W error::DeprecationWarning "$SRC/test_product_r9.py" >run_$i.stdout 2>run_$i.stderr || rc=$?
  echo "$rc" >run_$i.exit; if [ "$rc" != 0 ]; then RESULT=1; fi
 done
else RESULT=2; echo 'Preflight failed' >preflight.txt; fi
echo FQ09-PRODUCT/2-R9 >schema.txt
echo "$RESULT" >overall.exit
rm -rf "$PRODUCT"
find . -type f ! -name SHA256SUMS.txt -print0 | sort -z | xargs -0 sha256sum >SHA256SUMS.txt
NAME="FQ09_Productr9_$(date -u +%Y%m%dT%H%M%SZ)_$(basename "$WORK")_Evidence.zip"
zip -q "$HOME/$NAME" ./*
cd "$HOME"; sha256sum "$NAME" >"$NAME.sha256"
BASE="$HOME/Documents/Cyber Security 2.0"; mkdir -p "$BASE"; cp "$NAME" "$NAME.sha256" "$BASE/"
exit "$RESULT"
