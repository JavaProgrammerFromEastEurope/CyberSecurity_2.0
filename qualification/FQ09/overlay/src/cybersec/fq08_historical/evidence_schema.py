"""Read-only qualification of explicit v1 and pinned legacy Boundary evidence."""
import hashlib, io, re, zipfile
from pathlib import Path
LEGACY=('complete','exit','hash','journal_preservation','missing','preflight')
CURRENT=('legacy','version','identity','negative','coverage','preservation')
def verify(path, source_manifest, expected_sha, *, legacy=False):
    with Path(path).open('rb') as f: raw=f.read(10_000_001)
    if len(raw)>10_000_000 or hashlib.sha256(raw).hexdigest()!=expected_sha: raise ValueError('identity')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.namelist()
        if len(names)!=len(set(names)) or len(names)>32 or sum(i.file_size for i in z.infolist())>20_000_000 or any(not re.fullmatch(r'[A-Za-z0-9_.-]+',n) or n in ('.','..') for n in names): raise ValueError('structure')
        files={n:z.read(n) for n in names}
    manifest=files.pop('SHA256SUMS.txt',b''); seen=set()
    for line in manifest.decode().splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  (?:\./)?([A-Za-z0-9_.-]+)',line)
        if not m: raise ValueError('manifest')
        h,n=m.groups()
        if n in seen or n not in files or hashlib.sha256(files[n]).hexdigest()!=h: raise ValueError('digest')
        seen.add(n)
    if seen!=set(files): raise ValueError('coverage')
    version=files.get('schema.txt')
    if version is None and legacy: expected=LEGACY
    elif version==b'FQ08-ESV/1\n' and not legacy: expected=CURRENT
    else: raise ValueError('version')
    base={'source_manifest.txt','environment.txt','dependencies.txt','source_check.txt','overall.exit'} | ({'schema.txt'} if not legacy else set())
    if not base<=seen or files['source_manifest.txt']!=source_manifest: raise ValueError('binding')
    def code(n):
        v=files.get(n,b'').strip()
        if not re.fullmatch(rb'0|[1-9][0-9]{0,2}',v) or int(v)>255: raise ValueError('exit')
        return int(v)
    overall=code('overall.exit')
    if overall==2:
        if seen!=base|{'preflight.txt'} or not files['preflight.txt'].strip(): raise ValueError('preflight')
        return 'PREFLIGHT_FAILED'
    if seen!=base|{f'run_{i}.{s}' for i in range(1,4) for s in ('stdout','stderr','exit')}: raise ValueError('runs')
    codes=[code(f'run_{i}.exit') for i in range(1,4)]
    if overall!=int(any(codes)): raise ValueError('overall')
    for i,c in enumerate(codes,1):
        log=files[f'run_{i}.stderr'].decode()
        if c==0:
            rows=re.findall(r'^test_(\w+) \(__main__\.Tests\.test_(\w+)\) \.\.\. ok$',log,re.M)
            if sorted(rows)!=sorted((n,n) for n in expected) or len(re.findall(r'^test_',log,re.M))!=len(expected) or not re.search(r'\nRan 6 tests in [0-9.]+s\n\nOK\s*\Z',log): raise ValueError('test identity')
        elif not (log.strip() or files[f'run_{i}.stdout'].strip() or c==124): raise ValueError('missing failure detail')
    return 'PASS' if overall==0 else 'RUN_FAILED'
