#!/usr/bin/env python3
"""Strict R9 offline evidence acceptance. No independent host attestation."""
import argparse, ast, json, re, sys, zipfile
from pathlib import Path
from verify_r5 import contents, manifest, sha, need, sidecar, MAX

SOURCE='FQ09_productr9_qualification.zip'
BACKUP='FQ09_productr9_qualification(backup).zip'
EV=re.compile(r'FQ09_Productr9_\d{8}T\d{6}Z_[A-Za-z0-9._-]+_Evidence\.zip')
TESTS=frozenset(('test_strict_report_missing_configuration', 'test_kernel_mode_rollback_consumer_parity', 'test_strict_wal_sidecar_denial_all_consumers', 'test_kernel_api_contracts', 'test_kernel_dashboard_firefox', 'test_kernel_pdf_html_profiles', 'test_kernel_historical_all_formats', 'test_historical_publication_kernel_mode', 'test_r8_evidence_pin', 'test_r9_intake'))

def source(raw,pin):
    need(bool(re.fullmatch('[a-f0-9]{64}',pin)) and sha(raw)==pin,'external R9 source pin')
    files=contents(raw);m,entries=manifest(files)
    tree=ast.parse(files['test_product_r9.py']);cls=next(x for x in tree.body if isinstance(x,ast.ClassDef) and x.name=='R9')
    tests={x.name for x in cls.body if isinstance(x,ast.FunctionDef) and x.name.startswith('test_')}
    need(tests==TESTS,'R9 source test inventory')
    return m,tests,entries

def evidence(raw,src):
    m,tests,entries=src;f=contents(raw,2_000_000);_,ev_entries=manifest(f)
    expected={'dependencies.txt','environment.txt','overall.exit','schema.txt','source_check.txt','source_manifest.txt'}|{f'run_{i}.{ext}' for i in (1,2,3) for ext in ('exit','stdout','stderr')}
    need(set(ev_entries)==expected,'R9 evidence inventory')
    need(f['source_manifest.txt']==m,'source manifest binding')
    need(f['schema.txt']==b'FQ09-PRODUCT/2-R9\n','schema mismatch')
    need(f['source_check.txt'].decode().splitlines()==[f'./{n}: OK' for n in entries],'source check results')
    need(f['overall.exit']==b'0\n','overall nonzero')
    need('Ed25519 preflight PASS' in f['dependencies.txt'].decode().splitlines(),'Ed25519 preflight absent')
    need('R9 strict snapshot capability: sqlite3.deserialize=True' in f['dependencies.txt'].decode().splitlines(),'snapshot preflight absent')
    abi=[line for line in f['dependencies.txt'].decode().splitlines() if re.fullmatch(r'Landlock ABI: [0-9]+',line)]
    need(len(abi)==1 and int(abi[0].split()[-1])>=3,'kernel capability absent')
    need('R9 path ABI: size=12 access=0 fd=8' in f['dependencies.txt'].decode().splitlines(),'path ABI preflight absent')
    need('R9 Firefox executable: PRESENT' in f['dependencies.txt'].decode().splitlines(),'Firefox capability absent')
    n=len(tests);rows=[]
    for i in (1,2,3):
        need(f[f'run_{i}.exit']==b'0\n','run exit nonzero')
        need(f[f'run_{i}.stdout']==b'','unexpected stdout')
        lines=f[f'run_{i}.stderr'].decode().splitlines();found=[]
        for line in lines[:n]:
            match=re.fullmatch(r'(test_\w+) \(__main__\.R9\.\1\) \.\.\. ok',line)
            need(match is not None,'invalid test status');found.append(match.group(1))
        need(len(found)==len(set(found))==n and set(found)==tests,'test inventory mismatch')
        need(len(lines)==n+5 and lines[n]=='' and lines[n+1]=='-'*70 and lines[n+3]=='' and lines[n+4]=='OK','invalid unittest summary')
        match=re.fullmatch(rf'Ran {n} tests in (\d+(?:\.\d+)?)s',lines[n+2]);need(match is not None,'test count summary')
        rows.append({'run':i,'pass':n,'seconds':float(match.group(1))})
    env=f['environment.txt'].decode().splitlines();need(len(env)>=2 and env[0].startswith('Linux ') and env[1].startswith('Python '),'environment format')
    ubuntu=bool(re.search(r'\bUbuntu\b',env[0]) and re.search(r'\baarch64\b',env[0]))
    return {'sha256':sha(raw),'manifest':len(ev_entries),'runs':rows,'pass':n*3,'classification':'UBUNTU_ARM64_REPORTED' if ubuntu else 'LOCAL_OR_OTHER','host_attestation':'NOT_ESTABLISHED','production':'BLOCKED/NO-GO'}

def upload(raw,pin):
    f=contents(raw);names=sorted(n for n in f if EV.fullmatch(n));need(bool(names),'missing R9 evidence')
    expected={SOURCE,BACKUP}|set(names);need(set(f)==expected|{n+'.sha256' for n in expected},'transport inventory')
    for n in expected:sidecar(n,f[n],f[n+'.sha256'])
    need(f[SOURCE]==f[BACKUP],'backup differs')
    src=source(f[SOURCE],pin);rows=[evidence(f[n],src) for n in names]
    need(len({r['sha256'] for r in rows})==len(rows),'duplicate evidence bytes')
    return rows

def main():
    p=argparse.ArgumentParser();p.add_argument('input',type=Path);p.add_argument('--source',type=Path);p.add_argument('--source-pin',required=True);p.add_argument('--require-ubuntu',action='store_true');a=p.parse_args()
    try:
        need(a.input.stat().st_size<=MAX,'input size');raw=a.input.read_bytes()
        if a.source:
            need(a.source.stat().st_size<=MAX,'source size');s=a.source.read_bytes();sidecar(a.source.name,s,Path(str(a.source)+'.sha256').read_bytes());sidecar(a.input.name,raw,Path(str(a.input)+'.sha256').read_bytes());rows=[evidence(raw,source(s,a.source_pin))]
        else:rows=upload(raw,a.source_pin)
        eligible=any(r['classification']=='UBUNTU_ARM64_REPORTED' for r in rows)
        print(json.dumps({'result':'STRUCTURAL_PASS','ubuntu_candidate':eligible,'evidence':rows,'qualification_credit':'MANUAL_ACCEPTANCE_REQUIRED','production':'BLOCKED/NO-GO'},indent=2));return int(a.require_ubuntu and not eligible)
    except (ValueError,OSError,KeyError,UnicodeError,zipfile.BadZipFile,RuntimeError,NotImplementedError,StopIteration,SyntaxError) as e:
        print(json.dumps({'result':'DENIED','reason':str(e),'production':'BLOCKED/NO-GO'}));return 1
if __name__=='__main__':sys.exit(main())
