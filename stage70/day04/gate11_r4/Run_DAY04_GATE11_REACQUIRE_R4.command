#!/bin/bash
set -euo pipefail
HERE="$(cd -- "$(dirname -- "$0")" && pwd -P)"
exec python3 -I -B - "$HERE" "$@" <<'PYCODE'
import hashlib,io,os,pathlib,stat,subprocess,sys,tempfile,zipfile
P=pathlib.Path;root=P(sys.argv[1]);p=root/'Stage70_DAY04_GATE11_RAW_EVIDENCE_REACQUISITION_AND_HISTORICAL_LOSS_RECOVERY_R4_SOURCE_LT10MB.zip';expected='ccbd0dccc9e5e84bc8b0f97fec5915e7f1428476e106735fe762dcaabb0d9856';size=31070
try:
 fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
 with os.fdopen(fd,'rb') as f:
  if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):raise ValueError('FILE_TYPE')
  b=f.read(size+1)
 if len(b)!=size or hashlib.sha256(b).hexdigest()!=expected:raise ValueError('SOURCE_PIN')
 with zipfile.ZipFile(io.BytesIO(b)) as z:
  info=z.infolist()
  if len(info)!=len(['README_R4.md', 'RELEASE_STATUS.json', 'SOURCE_SHA256SUMS.txt', 'gate11_event_recovery.py', 'raw_recovery.py', 'reacquire.py', 'run_r3.py', 'test_raw_recovery.py', 'test_reacquire.py', 'test_run_r3.py', 'vendor-candidate-keyring.gpg']) or {x.filename for x in info}!=set(['README_R4.md', 'RELEASE_STATUS.json', 'SOURCE_SHA256SUMS.txt', 'gate11_event_recovery.py', 'raw_recovery.py', 'reacquire.py', 'run_r3.py', 'test_raw_recovery.py', 'test_reacquire.py', 'test_run_r3.py', 'vendor-candidate-keyring.gpg']) or any(stat.S_ISLNK(x.external_attr>>16) for x in info) or sum(x.file_size for x in info)>5000000 or z.testzip() is not None:raise ValueError('SOURCE_LAYOUT')
  files={x.filename:z.read(x) for x in info}
 manifest=files.pop('SOURCE_SHA256SUMS.txt');rows={}
 for line in manifest.decode().splitlines():
  h,n=line.split('  ',1)
  if n in rows or n not in files or hashlib.sha256(files[n]).hexdigest()!=h:raise ValueError('MANIFEST')
  rows[n]=h
 if set(rows)!=set(files):raise ValueError('MANIFEST_COVERAGE')
 with tempfile.TemporaryDirectory(prefix='day04-r4-') as td:
  for n,b in files.items():(P(td)/n).write_bytes(b)
  cmd=[sys.executable,'-I','-B','-c','import sys,runpy;sys.path.insert(0,sys.argv[1]);sys.argv=sys.argv[1:];runpy.run_module("reacquire",run_name="__main__")',td,*sys.argv[2:]]
  sys.exit(subprocess.run(cmd,check=False).returncode)
except (OSError,ValueError,zipfile.BadZipFile) as ex:print('BLOCKED: '+str(ex),file=sys.stderr);sys.exit(4)
PYCODE
