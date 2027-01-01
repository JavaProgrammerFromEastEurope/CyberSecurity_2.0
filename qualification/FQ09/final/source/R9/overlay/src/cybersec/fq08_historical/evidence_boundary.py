"""Offline validation of bounded, flat evidence archives; never extracts or repairs."""
import hashlib,re,zipfile
from pathlib import Path
from . import publication_ledger as ledger

def verify(path, source_manifest, expected_sha):
    raw=Path(path).read_bytes()
    if len(raw)>10_000_000 or hashlib.sha256(raw).hexdigest()!=expected_sha:
        raise ValueError('archive identity')
    with zipfile.ZipFile(path) as z:
        names=z.namelist()
        if len(names)!=len(set(names)) or len(names)>32 or any(not re.fullmatch(r'[A-Za-z0-9_.-]+',n) or n in ('.','..') for n in names) or sum(i.file_size for i in z.infolist())>20_000_000:
            raise ValueError('archive structure')
        if z.testzip() is not None: raise ValueError('CRC')
        files={n:z.read(n) for n in names}
    manifest=files.pop('SHA256SUMS.txt',None)
    if manifest is None: raise ValueError('missing manifest')
    seen=set()
    for line in manifest.decode().splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  (?:\./)?([A-Za-z0-9_.-]+)',line)
        if not m: raise ValueError('manifest syntax')
        h,n=m.groups()
        if n in seen or n not in files or hashlib.sha256(files[n]).hexdigest()!=h: raise ValueError('manifest mismatch')
        seen.add(n)
    if seen!=set(files): raise ValueError('manifest coverage')
    base={'source_manifest.txt','environment.txt','dependencies.txt','overall.exit','source_check.txt'}
    if not base<=seen or files['source_manifest.txt']!=source_manifest: raise ValueError('source binding')
    def code(n):
        v=files.get(n,b'').strip()
        if not re.fullmatch(rb'0|[1-9][0-9]{0,2}',v) or int(v)>255: raise ValueError('exit code')
        return int(v)
    overall=code('overall.exit')
    if overall==2:
        if seen!=base|{'preflight.txt'} or not files['preflight.txt'].strip(): raise ValueError('preflight shape')
        return 'PREFLIGHT_FAILED'
    required=base|{f'run_{i}.{s}' for i in range(1,4) for s in ('stdout','stderr','exit')}
    if seen!=required: raise ValueError('run completeness')
    codes=[code(f'run_{i}.exit') for i in range(1,4)]
    if overall!=int(any(codes)): raise ValueError('overall mismatch')
    for i,c in enumerate(codes,1):
        log=files[f'run_{i}.stderr'].decode()
        if c==0 and (not re.search(r'^Ran 6 tests in ',log,re.M) or not log.rstrip().endswith('\nOK') or len(re.findall(r'^test_.* \.\.\. ok$',log,re.M))!=6): raise ValueError('success log mismatch')
    return 'PASS' if overall==0 else 'RUN_FAILED'

def diagnose(root):
    """Structural review only; never authorizes recovery."""
    root=Path(root)
    try:
        with ledger.pub.locked(root):
            ledger.diagnostic_state(root)
    except (ValueError,OSError) as exc:
        return {'journal':'INVALID','reason':type(exc).__name__,'recovery':'DENIED'}
    return {'journal':'STRUCTURALLY_VALID','recovery':'REVIEW_REQUIRED'}
