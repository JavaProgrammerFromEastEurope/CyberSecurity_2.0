"""Read-only exact receipt validation; never grants admission."""
import hashlib, io, json, pathlib, sys, zipfile
P=pathlib.Path
PIN='78b083e59dab84b37a3e212285d415def3525bc41cf40c74e2e888c2dba59ed7'
sha=lambda b:hashlib.sha256(b).hexdigest()
def require(ok,msg):
    if not ok: raise ValueError(msg)
def read_zip(raw):
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        require(z.testzip() is None and len(z.namelist())==len(set(z.namelist())), 'ZIP')
        return {n:z.read(n) for n in z.namelist() if not n.endswith('/')}
def verify(evidence,view):
    raw=P(evidence).read_bytes(); require(sha(raw)==PIN,'EVIDENCE_PIN'); outer=read_zip(raw)
    receipts=[n for n in outer if n.startswith('EVIDENCE/DAY04_') and n.endswith('.zip')]
    require(len(receipts)==2,'RECEIPT_COUNT'); result={}
    for n in receipts:
        b=outer[n]; require(outer[n+'.sha256'].decode().split()==[sha(b),P(n).name],'INNER_PIN'); files=read_zip(b)
        lines=files['SHA256SUMS.txt'].decode().splitlines(); expected={l.split(maxsplit=1)[1]:l.split()[0] for l in lines}
        require(len(lines)==len(expected) and expected=={k:sha(v) for k,v in files.items() if k!='SHA256SUMS.txt'},'INNER_MANIFEST')
        result[n]=(files,sha(b))
    name=next(n for n in receipts if '/DAY04_TEMPORAL_' in n); files,inner=result[name]
    source=P(view).resolve()/'DAY04_TEMPORAL'; sys.path.insert(0,str(source))
    import collect_mac, remote, kernel_trace, temporal
    r=json.loads(files['remote.json']); s=json.loads(files['status.json']); pins=json.loads(files['source_pins.json'])
    require(pins==r['source_pins'] and set(pins)==set(remote.FILES) and len(pins)==14 and all(sha((source/k).read_bytes())==v for k,v in pins.items()),'SOURCE_PINS')
    rows=remote.trace_rows(r['worker.stderr']); got=collect_mac.classify(r,s['ssh_exit_code'],pins,r['tag'])
    require(all(s[k]==v for k,v in got.items()),'CLASSIFICATION')
    require(kernel_trace.assess(r['kernel_trace'],rows)==r['kernel_causality'],'KERNEL_CAUSALITY')
    diag=temporal.correlate(r['mac_capture'],r['kernel_trace'],rows,r['tag'],r['lsm_inventory']['boot_id']['value'])
    require(diag==s['diagnostic'] and diag['temporally_correlated'] is True and diag['window_geometry']=={'gap_ns':23680597,'margin_ns':2012887,'overlap_ns':0} and diag['temporal_gap']['elapsed_ns']==21486439,'TEMPORAL')
    require(s['cleanup_verified'] is True and s['scanner_starts']==0 and s['production']=='BLOCKED/NO-GO' and s['trust_promoted'] is False,'SCOPE')
    old=next(n for n in receipts if '/DAY04_MAC_CORRELATION_' in n); oldfiles,oldhash=result[old]
    oldr=json.loads(oldfiles['remote.json']); olddiag=temporal.correlate(oldr['mac_capture'],oldr['kernel_trace'],remote.trace_rows(oldr['worker.stderr']),oldr['tag'],oldr['lsm_inventory']['boot_id']['value'])
    require(olddiag['reason']=='WINDOWS_OVERLAP' and olddiag['temporally_correlated'] is False and olddiag['window_geometry']=={'gap_ns':3765985,'margin_ns':2007493,'overlap_ns':249001},'HISTORY')
    return {'outer_sha256':PIN,'inner_sha256':inner,'historical_inner_sha256':oldhash,'source_pins':len(pins),'diagnostic':diag,'historical_diagnostic':olddiag,'classification':s['classification'],'production':'BLOCKED/NO-GO','scanner_starts':0,'ipc_admission':'BLOCKED'}
if __name__=='__main__': print(json.dumps(verify(*sys.argv[1:]),sort_keys=True))
