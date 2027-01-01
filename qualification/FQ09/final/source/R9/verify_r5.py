#!/usr/bin/env python3
"""Offline R5 evidence intake. Integrity and reported results, not host attestation."""
import argparse, ast, hashlib, io, json, re, stat, sys, zipfile
from pathlib import Path, PurePosixPath

PIN='95e89bc66ec2279d3a71253b6b32e9b5337de535cc1e45d8c50e3b6c4521b87e'
SOURCE='FQ09_productr5_qualification.zip'
BACKUP='FQ09_productr5_qualification(backup).zip'
MAX=30_000_000
EV=re.compile(r'FQ09_Productr5_\d{8}T\d{6}Z_[A-Za-z0-9._-]+_Evidence\.zip')

def sha(raw): return hashlib.sha256(raw).hexdigest()
def need(condition, reason):
    if not condition: raise ValueError(reason)

def contents(raw, limit=MAX):
    need(len(raw)<=limit,'archive size')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        infos=z.infolist(); names=[i.filename for i in infos]
        need(len(names)==len(set(names)) and len(names)<=1000,'duplicate or too many entries')
        need(sum(i.file_size for i in infos)<=limit,'expanded archive size')
        for i in infos:
            p=PurePosixPath(i.filename)
            need(not i.is_dir() and p.as_posix()==i.filename and not p.is_absolute() and '..' not in p.parts and '\\' not in i.filename and '\x00' not in i.orig_filename,'unsafe member name')
            need(stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG) and not i.flag_bits&1,'unsafe member type')
        return {i.filename:z.read(i) for i in infos} # CRC verified during read

def sidecar(name, raw, side):
    need(side.decode('ascii').rstrip('\n')==sha(raw)+'  '+name,'sidecar mismatch: '+name)

def manifest(files):
    raw=files['SHA256SUMS.txt']; entries={}
    for line in raw.decode('utf-8').splitlines():
        match=re.fullmatch(r'([a-f0-9]{64})  (?:\./)?(.+)',line)
        need(match is not None,'malformed manifest')
        digest,name=match.groups();need(name not in entries,'duplicate manifest entry');entries[name]=digest
    need(set(entries)==set(files)-{'SHA256SUMS.txt'},'manifest coverage')
    for n,h in entries.items(): need(sha(files[n])==h,'manifest digest: '+n)
    return raw,entries

def source(raw):
    need(sha(raw)==PIN,'R5 source pin')
    files=contents(raw); m,entries=manifest(files); need(len(entries)==98,'R5 source manifest count')
    tree=ast.parse(files['test_product_r5.py'])
    cls=next(x for x in tree.body if isinstance(x,ast.ClassDef) and x.name=='R5')
    tests={x.name for x in cls.body if isinstance(x,ast.FunctionDef) and x.name.startswith('test_')}
    need(len(tests)==11,'R5 test inventory')
    return m,tests,entries

def evidence(raw, src):
    m,tests,entries=src; f=contents(raw,2_000_000); _,ev_entries=manifest(f)
    expected={'dependencies.txt','environment.txt','overall.exit','schema.txt','source_check.txt','source_manifest.txt'}|{f'run_{i}.{ext}' for i in (1,2,3) for ext in ('exit','stdout','stderr')}
    need(set(ev_entries)==expected,'R5 evidence inventory')
    need(f['source_manifest.txt']==m,'source manifest binding')
    need(f['schema.txt']==b'FQ09-PRODUCT/2-R5\n','schema mismatch')
    checks=f['source_check.txt'].decode().splitlines(); need(checks==[f'./{n}: OK' for n in entries],'source check results')
    need(f['overall.exit']==b'0\n','overall nonzero')
    need('Ed25519 preflight PASS' in f['dependencies.txt'].decode().splitlines(),'Ed25519 preflight absent')
    rows=[]
    for i in (1,2,3):
        need(f[f'run_{i}.exit']==b'0\n','run exit nonzero')
        need(f[f'run_{i}.stdout']==b'','unexpected stdout')
        lines=f[f'run_{i}.stderr'].decode().splitlines()
        found=[]
        for line in lines[:11]:
            match=re.fullmatch(r'(test_\w+) \(__main__\.R5\.\1\) \.\.\. ok',line)
            need(match is not None,'invalid test status');found.append(match.group(1))
        need(len(found)==len(set(found))==11 and set(found)==tests,'test inventory mismatch')
        need(len(lines)==16 and lines[11]=='' and lines[12]=='-'*70 and lines[14]=='' and lines[15]=='OK','invalid unittest summary')
        match=re.fullmatch(r'Ran 11 tests in (\d+(?:\.\d+)?)s',lines[13]);need(match is not None,'test count summary')
        rows.append({'run':i,'pass':11,'seconds':float(match.group(1))})
    env=f['environment.txt'].decode().splitlines();need(len(env)>=2 and env[0].startswith('Linux ') and env[1].startswith('Python '),'environment format')
    ubuntu=bool(re.search(r'\bUbuntu\b',env[0]) and re.search(r'\baarch64\b',env[0]))
    return {'sha256':sha(raw),'manifest':len(ev_entries),'runs':rows,'pass':33,'environment':env,'classification':'UBUNTU_ARM64_REPORTED' if ubuntu else 'LOCAL_OR_OTHER','host_attestation':'NOT_ESTABLISHED','production':'BLOCKED/NO-GO'}

def upload(raw):
    f=contents(raw);need(SOURCE in f and BACKUP in f,'missing source or backup')
    names=[n for n in f if EV.fullmatch(n)];need(bool(names),'missing R5 evidence')
    expected={SOURCE,BACKUP}|set(names);need(set(f)==expected|{n+'.sha256' for n in expected},'transport inventory')
    for n in expected:sidecar(n,f[n],f[n+'.sha256'])
    need(f[SOURCE]==f[BACKUP],'backup differs')
    src=source(f[SOURCE]); rows=[evidence(f[n],src) for n in sorted(names)]
    need(len({r['sha256'] for r in rows})==len(rows),'duplicate evidence bytes')
    return rows

def main():
    p=argparse.ArgumentParser();p.add_argument('input',type=Path);p.add_argument('--source',type=Path);p.add_argument('--require-ubuntu',action='store_true');a=p.parse_args()
    try:
        need(a.input.stat().st_size<=MAX,'input size');raw=a.input.read_bytes()
        if a.source:
            need(a.source.stat().st_size<=MAX,'source size');s=a.source.read_bytes();sidecar(a.source.name,s,Path(str(a.source)+'.sha256').read_bytes());sidecar(a.input.name,raw,Path(str(a.input)+'.sha256').read_bytes());rows=[evidence(raw,source(s))]
        else: rows=upload(raw)
        eligible=any(r['classification']=='UBUNTU_ARM64_REPORTED' for r in rows)
        result={'result':'STRUCTURAL_PASS','ubuntu_candidate':eligible,'evidence':rows,'production':'BLOCKED/NO-GO','qualification_credit':'MANUAL_ACCEPTANCE_REQUIRED'}
        print(json.dumps(result,indent=2));return 1 if a.require_ubuntu and not eligible else 0
    except (ValueError,OSError,KeyError,UnicodeError,zipfile.BadZipFile,RuntimeError,NotImplementedError) as e:
        print(json.dumps({'result':'DENIED','reason':str(e),'production':'BLOCKED/NO-GO'}));return 1
if __name__=='__main__':sys.exit(main())
