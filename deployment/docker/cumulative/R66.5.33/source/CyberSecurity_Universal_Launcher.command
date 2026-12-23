#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
base="$PWD"
mkdir -p "$HOME/Documents/Cyber Security 2.0"
run=$(mktemp -d "$HOME/Documents/Cyber Security 2.0/R66_5_33_Evidence.XXXXXXXX")
work=$(mktemp -d)
finish() {
  rc=$?
  trap - EXIT
  set +e
  python3 -B - "$run" "${1:-verify}" "$rc" <<'NAMING_PY'
"""Publish legacy evidence under a unique descriptive name, retaining originals."""
import datetime, hashlib, json, os, platform, re, sys, zipfile
from pathlib import Path

def publish(run, mode, rc):
    p=Path(run)
    token=lambda s: re.sub(r'[^A-Z0-9]+','_',s.upper()).strip('_') or 'UNKNOWN'
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    name='CyberSecurity_2.0_R66_5_33_'+token('INSTALLATION_CLOSURE' if mode=='build-local' else mode)+'_'+token(platform.system())+'_'+token(platform.machine())+'_'+stamp+'_'+token(p.name.rsplit('.',1)[-1])+'_Evidence.zip'
    target=p/name
    legacy=p/'Evidence.zip'
    if legacy.exists():
        raw=legacy.read_bytes()
        with zipfile.ZipFile(legacy) as z:
            if z.testzip() is not None: raise ValueError('legacy CRC failure')
        with target.open('xb') as f: f.write(raw)
    else:
        files={f.name:f.read_bytes() for f in p.iterdir() if f.is_file() and not f.name.endswith(('.zip','.sha256')) and f.name!='SHA256SUMS.txt'}
        files.setdefault('status.json',json.dumps({'exit':rc,'production':'BLOCKED/NO-GO','build':'UNCONFIRMED'}).encode())
        with zipfile.ZipFile(target,'x',zipfile.ZIP_DEFLATED) as z:
            for n,b in sorted(files.items()): z.writestr(n,b)
            z.writestr('SHA256SUMS.txt',''.join(hashlib.sha256(b).hexdigest()+'  '+n+'\n' for n,b in sorted(files.items())))
    with Path(str(target)+'.sha256').open('x') as f: f.write(hashlib.sha256(target.read_bytes()).hexdigest()+'  '+name+'\n')
    return target
if __name__=='__main__': print(publish(sys.argv[1],sys.argv[2],int(sys.argv[3])))
NAMING_PY
  publish_rc=$?
  rm -rf "$work"
  echo "Evidence directory: $run"
  if [ "$publish_rc" != 0 ]; then exit 1; fi
  exit "$rc"
}
trap 'finish "${1:-verify}"' EXIT
for n in R66_5_33_CLOSURE R66_5_33_CLOSURE_HISTORY R66_5_14_DOCKER_STABILITY; do shasum -a 256 -c "$n.zip.sha256"; done
unzip -q R66_5_33_CLOSURE.zip -d "$work/src"
unzip -q R66_5_33_CLOSURE_HISTORY.zip -d "$work/history"
(cd "$work/src"; shasum -a 256 -c SHA256SUMS.txt) > "$run/preflight.txt"
(cd "$work/history"; shasum -a 256 -c SHA256SUMS.txt) >> "$run/preflight.txt"
cat "$work/src/parent.part1" "$work/history/parent.part2" > "$work/R66_5_33_INSTALL.zip"
(cd "$work"; shasum -a 256 -c history/parent.sha256) >> "$run/preflight.txt"
rc=0
case "${1:-verify}" in
build-local) [ "${2:-}" = "LAB" ] || { echo "Explicit LAB consent required"; exit 2; }; python3 -B "$work/src/installclosure33.py" "$work/history/context.tar" "$run"; exit $?;;
receipt) python3 -B "$work/src/buildreceipt33.py" "${2:?receipt JSON required}" "${3:?inspect JSON required}" "$work/history/context.tar" > "$run/report.json" 2> "$run/stderr.txt" || rc=$?;;
inspect) python3 -B "$work/src/buildqual33.py" "${2:?inspect JSON required}" > "$run/report.json" 2> "$run/stderr.txt" || rc=$?;;
verify) python3 -B "$work/src/tarcheck33.py" "$work/history/context.tar" > "$run/report.json" 2> "$run/stderr.txt" || rc=$?;;
stage) python3 -B "$work/src/staging33.py" "$run/context" > "$run/report.json" 2> "$run/stderr.txt" || rc=$?;;
prepare) python3 -B "$work/src/buildprep33.py" "$run/context" > "$run/report.json" 2> "$run/stderr.txt" || rc=$?;;
validate) python3 -B "$work/src/staging33.py" "$run/context" > "$run/staging.json" 2> "$run/stderr.txt" || rc=$?; if [ "$rc" = 0 ]; then python3 -B "$work/src/context33.py" "$run/context" > "$run/report.json" 2>> "$run/stderr.txt" || rc=$?; else cp "$run/staging.json" "$run/report.json"; fi;;
snapshot) python3 -B "$work/src/staging33.py" "$run/context" > "$run/staging.json" 2> "$run/stderr.txt" || rc=$?; if [ "$rc" = 0 ]; then python3 -B "$work/src/snapshot33.py" "$run/context" "$run/context.tar" > "$run/report.json" 2>> "$run/stderr.txt" || rc=$?; else cp "$run/staging.json" "$run/report.json"; fi;;
*) exit 2;;
esac
python3 -B - "$run" "$rc" <<'PY'
import pathlib,sys,zipfile,hashlib,json
p=pathlib.Path(sys.argv[1]); (p/'status.json').write_text(json.dumps({'exit':int(sys.argv[2]),'build':'NOT_RUN','production':'BLOCKED/NO-GO'}))
files={n:(p/n).read_bytes() for n in ('preflight.txt','report.json','stderr.txt','status.json')}
for n in ('staging.json','context.tar'):
 if (p/n).is_file(): files[n]=(p/n).read_bytes()
with zipfile.ZipFile(p/'Evidence.zip','x',compression=zipfile.ZIP_DEFLATED) as z:
 for n,b in files.items(): z.writestr(n,b)
 z.writestr('SHA256SUMS.txt',''.join(hashlib.sha256(b).hexdigest()+'  '+n+'\n' for n,b in files.items()))
PY
(cd "$run"; shasum -a 256 Evidence.zip > Evidence.zip.sha256)
exit "$rc"
