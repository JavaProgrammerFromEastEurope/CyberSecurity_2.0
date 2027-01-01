"""Offline, read-only reconciliation of pinned unittest evidence."""
import hashlib, io, re, zipfile
from collections import Counter
from pathlib import Path

def digest(raw): return hashlib.sha256(raw).hexdigest()
def read_pinned(path, pin):
    with Path(path).open('rb') as f: raw=f.read(10_000_001)
    if len(raw)>10_000_000 or digest(raw)!=pin: raise ValueError('archive identity')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        names=z.namelist()
        if len(names)!=len(set(names)) or len(names)>64 or sum(x.file_size for x in z.infolist())>20_000_000: raise ValueError('archive bounds')
        if any(not re.fullmatch(r'[A-Za-z0-9_.-]+',n) or n in ('.','..') for n in names): raise ValueError('member')
        files={n:z.read(n) for n in names}
    seen=set()
    for line in files.pop('SHA256SUMS.txt',b'').decode().splitlines():
        m=re.fullmatch(r'([0-9a-f]{64})  (?:\./)?([A-Za-z0-9_.-]+)',line)
        if not m: raise ValueError('manifest')
        h,n=m.groups()
        if n in seen or n not in files or digest(files[n])!=h: raise ValueError('member digest')
        seen.add(n)
    if seen!=set(files): raise ValueError('coverage')
    return files

def reconcile(log, code, expected):
    if type(code) is not int or not 0<=code<=255 or len(set(expected))!=len(expected): raise ValueError('contract')
    counts=Counter({k:0 for k in ('PASS','ERROR','FAIL','SKIP','TIMEOUT')}); seen=set()
    for line in log.splitlines():
        if not line.startswith('test_'): continue
        m=re.fullmatch(r'test_(\w+) \(__main__\.Tests\.test_(\w+)\) \.\.\. (ok|ERROR|FAIL|skipped .+)',line)
        if not m: raise ValueError('test row')
        a,b,status=m.groups()
        if a!=b or a not in expected or a in seen: raise ValueError('test identity')
        seen.add(a); counts[{'ok':'PASS','ERROR':'ERROR','FAIL':'FAIL'}.get(status,'SKIP')]+=1
    if code==124:
        counts['TIMEOUT']=1
        return {'observed':dict(counts),'unobserved':sorted(set(expected)-seen),'verdict':'TIMEOUT','exit':code}
    if seen!=set(expected): raise ValueError('incomplete')
    m=re.search(r'\nRan (\d+) tests? in [0-9.]+s\n\n(OK|FAILED)(?: \(([^\n]+)\))?\s*\Z',log)
    if not m or int(m[1])!=len(expected): raise ValueError('summary')
    summary={}
    for item in (m[3] or '').split(', ') if m[3] else []:
        k,sep,v=item.partition('=')
        if not sep or k in summary or k not in ('errors','failures','skipped') or not v.isdecimal(): raise ValueError('summary field')
        summary[k]=int(v)
    if summary!={k:counts[v] for k,v in [('errors','ERROR'),('failures','FAIL'),('skipped','SKIP')] if counts[v]}: raise ValueError('summary mismatch')
    failed=bool(counts['ERROR']+counts['FAIL'])
    if code!=int(failed) or m[2]!=('FAILED' if failed else 'OK'): raise ValueError('exit mismatch')
    return {'observed':dict(counts),'unobserved':[],'verdict':'RUN_FAILED' if failed else 'INCOMPLETE' if counts['SKIP'] else 'PASS','exit':code}

def inspect(path, profile, source_manifest):
    files=read_pinned(path,profile['sha256'])
    if sorted(files)!=profile['members'] or files['source_manifest.txt']!=source_manifest: raise ValueError('format/source binding')
    def code(n):
        raw=files[n].strip()
        if not re.fullmatch(rb'0|[1-9][0-9]{0,2}',raw) or int(raw)>255: raise ValueError('exit')
        return int(raw)
    runs=[reconcile(files[f'run_{i}.stderr'].decode(),code(f'run_{i}.exit'),profile['tests']) for i in range(1,4)]
    if code('overall.exit')!=int(any(x['exit'] for x in runs)): raise ValueError('overall')
    return runs
