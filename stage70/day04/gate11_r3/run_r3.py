"""Offline R3 controller. It delegates the unchanged R2 checks; never installs or admits."""
from __future__ import annotations
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import zipfile
import raw_recovery as raw
import gate11_event_recovery as r2

R2_BASE = 'Stage70_DAY04_GATE11_VENDOR_SIGNED_PROVENANCE_AND_LOADED_POLICY_RECOVERY_CANDIDATE_R2'
R2_PINS = {
 'SOURCE_LT10MB': (9999904, '1819ccdeee8bd2f0d087cce5b4ec51d12c9d4ab553fabceee862359a4628b0f4'),
 'QA_AND_EVIDENCE': (9992443, '927e2916c97bcbe96c6a68cebff4b986caacecca6c0ad4f976924ce50e8c9e58'),
 'SHA256_CHECKSUM': (9948887, '26c4debbb807bb0e71d823b2b07dbead474da0a6ff005faaf2274352fe121563')}
R2_LAUNCHER_PIN = raw.Pin(118817, 'b5567bcacdf3629088fb55a17e141e0ef0c466a4fe680609469866e80cfc059c')
HISTORICAL = (
 (9962412,'4af842f7272ebe094847ab6d5b337ee1ae777be0285574842a6734a783b4905c'),
 (9455428,'3bdc51d712108bc8fa8fadd799eb7f178af127279a8a198ec30fd47544d034ab'),
 (9098796,'952dff772ce2763d15ecd4eb3f674fbb69b7eaa10180e2d48f0aeca352ede115'),
 (9697027,'a2991f490f3d1fc66b43974ff25c38ca5eb880f87ee1cc316a6ef924665293f0'),
 (9914894,'cfceb1db2f1f77d5073f5f7f48694cfdf158da0bf3231829b2be86332909627a'),
 (9890005,'59be45e0185d83a8ba25c99d00e5af23596f333ef26c90de5f8c33934a917cc1'))

def find_exact(root, pin, preferred=None):
    root = Path(root).absolute()
    raw.require(root.is_dir() and root.resolve() == root, 'ARCHIVE_DIRECTORY')
    items = []
    for i,p in enumerate(root.iterdir()):
        raw.require(i<20000,'DIRECTORY_ENTRY_LIMIT')
        if p.suffix.lower()=='.zip' and p.is_file() and not p.is_symlink() and p.stat().st_size==pin.size: items.append(p)
    raw.require(len(items)<=128,'CANDIDATE_LIMIT')
    for p in sorted(items,key=lambda p:(p.name!=preferred,p.name)):
        data=raw.regular(p,pin.size)
        if raw.sha(data)==pin.sha256:
            raw.verify(data,pin);return data
    raise ValueError('EXACT_DEPENDENCY_NOT_FOUND: '+pin.sha256)

def report_state(retained, gpg=None):
    checked = r2.reconcile(retained)
    if gpg:
        checked['gpg_inspection'] = r2.inspect_key(r2.archive(retained)[r2.PREFIX+'vendor-network-key.asc'],Path(gpg).absolute())
    else:
        checked['gpg_inspection']={'classification':'NOT_RUN_GPG_UNAVAILABLE','independent_approval':False}
    # Exclude machine identity from summary. The original evidence is retained separately.
    checked.pop('guest_identity',None)
    return checked

def run_capture(argv,out,stem,timeout,env=None):
    with (out/(stem+'.stdout')).open('xb') as stdout, (out/(stem+'.stderr')).open('xb') as stderr:
        with subprocess.Popen(argv,stdout=stdout,stderr=stderr,stdin=subprocess.DEVNULL,start_new_session=True,env=env) as child:
            try:
                result={'classification':'EXIT','exitcode':child.wait(timeout=timeout)}
            except subprocess.TimeoutExpired:
                try: os.killpg(child.pid,signal.SIGKILL)
                except ProcessLookupError: pass
                child.wait()
                result={'classification':'TIMEOUT','exitcode':124}
    raw.write_new(out/(stem+'.exitcode'),(str(result['exitcode'])+'\n').encode())
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive-dir',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    p.add_argument('--verified-bundle-dir',type=Path,required=True,help=argparse.SUPPRESS)
    p.add_argument('--source-zip',type=Path,required=True,help=argparse.SUPPRESS)
    p.add_argument('--qa-zip',type=Path,required=True,help=argparse.SUPPRESS)
    mode=p.add_mutually_exclusive_group(required=True)
    mode.add_argument('--audit-only',action='store_true');mode.add_argument('--regression',action='store_true');mode.add_argument('--full-offline',action='store_true')
    inputs=p.add_mutually_exclusive_group();inputs.add_argument('--raw-intake-archive',type=Path);inputs.add_argument('--raw-parts',type=Path)
    p.add_argument('--raw-index-sha256')
    a=p.parse_args()
    if bool(a.raw_parts)!=bool(a.raw_index_sha256):p.error('raw-parts and index SHA256 required together')
    if a.full_offline and not (a.raw_parts or a.raw_intake_archive):p.error('full offline requires explicit exact original or parts')
    root=a.verified_bundle_dir.resolve();outroot=a.out.absolute();outroot.mkdir(parents=True,exist_ok=True);out=Path(tempfile.mkdtemp(prefix='DAY04_GATE11_R3_',dir=outroot)).resolve()
    result={'classification':'LOCAL_R3_RECOVERY_NOT_LIVE_ATTESTATION','production':'BLOCKED/NO-GO','installation_authorized':False,'day05':'NOT_OPENED','stage71':'NOT_OPENED','raw_original':'MISSING','raw_chain_verified':False}
    try:
        r2zip=raw.regular(root/'previous_r2_checksum.zip',R2_PINS['SHA256_CHECKSUM'][0]);raw.verify(r2zip,raw.Pin(*R2_PINS['SHA256_CHECKSUM']))
        r2files=r2.archive(r2zip);result['r2_manifest_checks']=r2.manifest(r2files,'GATE11_VENDOR_R2_SHA256SUMS.txt',count=31)
        retained=r2files['work/Archive(20261201-195714).zip'];result['retained_review']=report_state(retained,shutil.which('gpg'))
        result['raw_transport_tests']=run_capture([sys.executable,'-I','-B','-W','error::ResourceWarning','-W','error::DeprecationWarning','-W','error::SyntaxWarning','-c','import sys,unittest;sys.path.insert(0,sys.argv[1]);unittest.main(module=None,argv=["runner","-v","test_raw_recovery","test_run_r3"])',str(root)],out,'r3_unit',60)
        raw.require(result['raw_transport_tests']['exitcode']==0,'R3_UNIT_FAILURE')
        with tempfile.TemporaryDirectory(prefix='day04-r3-stage-') as td:
            stage=Path(td).resolve();original=None
            if a.raw_parts or a.raw_intake_archive:
                original=stage/raw.ORIGINAL_NAME
                if a.raw_parts: result['raw_transport']=raw.join(a.raw_parts,original,a.raw_index_sha256)
                else:
                    data=raw.regular(a.raw_intake_archive,raw.ORIGINAL.size);result['raw_transport']=raw.verify(data);raw.write_new(original,data)
                result['raw_original']='EXACT_BYTES_VERIFIED'
            if a.regression or a.full_offline:
                for key,path in [('SOURCE_LT10MB',a.source_zip),('QA_AND_EVIDENCE',a.qa_zip)]:
                    pin=raw.Pin(*R2_PINS[key]);data=raw.regular(path,pin.size);raw.verify(data,pin);raw.write_new(stage/(R2_BASE+'_'+key+'.zip'),data)
                raw.write_new(stage/(R2_BASE+'_SHA256_CHECKSUM.zip'),r2zip)
                for size,h in HISTORICAL: raw.write_new(stage/(h+'.zip'),find_exact(a.archive_dir,raw.Pin(size,h)))
                launcher=raw.regular(root/'previous_r2_launcher.command',R2_LAUNCHER_PIN.size);raw.require(raw.sha(launcher)==R2_LAUNCHER_PIN.sha256,'R2_LAUNCHER_PIN')
                cmd=['bash',str(root/'previous_r2_launcher.command'),'--offline-only' if a.full_offline else '--recovery-local-units','--archive-dir',str(stage),'--out',str(out/'inherited')]
                if original:cmd+=['--raw-intake-archive',str(original)]
                private_home=out/'inherited-home';private_home.mkdir(mode=0o700)
                result['inherited']=run_capture(cmd,out,'r2',300,dict(os.environ,HOME=str(private_home)))
                reports=list((out/'inherited').glob('*/report.json'))
                raw.require(result['inherited']['classification']=='EXIT' and result['inherited']['exitcode']==4 and len(reports)==1,'INHERITED_INCOMPLETE')
                parent=json.loads(reports[0].read_bytes());raw.require(parent['production']=='BLOCKED/NO-GO' and parent['exitcode']==4 and parent['day05']=='NOT_OPENED','INHERITED_STATE')
                intake=parent.get('raw_intake',{});history=intake.get('historical_review',{})
                result['raw_chain_verified']=bool(a.full_offline and original and intake.get('archive_sha256')==raw.ORIGINAL.sha256 and history.get('counts')=={'files':65,'releases':3,'indices':6,'packages':20} and history.get('installation_authorized') is False)
                result['inherited_raw_error']=parent.get('unit_input_raw_error');result['inherited_report_sha256']=raw.sha(reports[0].read_bytes())
                raw.require(parent.get('freshness_unit_exit')==0 and parent.get('current_regression_pass')==270,'INHERITED_REGRESSION_FAILED_OR_BLOCKED')
        result['execution']='COMPLETED_BLOCKED'
    except (OSError,ValueError,TypeError,KeyError,zipfile.BadZipFile) as exc:
        result['execution']='FAILED_OR_BLOCKED';result['error']=type(exc).__name__+': '+str(exc)
    finally:
        raw.write_new(out/'R3_REPORT.json',(json.dumps(result,indent=2,sort_keys=True)+'\n').encode()); print('R3_RECEIPT_DIRECTORY='+str(out));print(json.dumps(result,indent=2,sort_keys=True))
    return 4

if __name__=='__main__':sys.exit(main())
