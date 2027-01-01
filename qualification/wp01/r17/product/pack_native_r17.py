"""Package each native run, even incomplete/failed runs. No new tests executed."""
import argparse,hashlib,json,pathlib,zipfile
def sha(x):return hashlib.sha256(x).hexdigest()
def pack(files,out):
    manifest=''.join(f'{sha(b)}  {n}\n' for n,b in sorted(files.items()))
    with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for n,b in sorted(files.items()):z.writestr(n,b)
        z.writestr('SHA256SUMS.txt',manifest)
    if out.stat().st_size>=10_000_000:
        out.unlink();raise ValueError('Run exceeds archive limit; raw files retained, divide into separately hashed parts')
    raw=out.read_bytes();out.with_name(out.name+'.sha256').write_text(sha(raw)+'  '+out.name+'\n')
def main():
    a=argparse.ArgumentParser();a.add_argument('--logs',type=pathlib.Path,required=True);a.add_argument('--output',type=pathlib.Path,required=True);a.add_argument('--runner-exit',type=int,required=True);a=a.parse_args()
    a.output.mkdir(parents=True,exist_ok=False)
    for i in range(1,4):
        r=a.logs/f'run{i}'
        if not r.is_dir():continue
        files={p.relative_to(r).as_posix():p.read_bytes() for p in r.rglob('*') if p.is_file()}
        files['capture_status.json']=json.dumps({'run':i,'runner_exit':a.runner_exit,'summary_present':'summary.json' in files,'trace_review':'PENDING','production':'BLOCKED/NO-GO','independent_attestation':False},indent=2).encode()
        # If compressed capture exceeds cap, split raw input into bounded per-file pieces.
        name=f'WP01_R17_Native_Evidence_Run{i}'
        try:pack(files,a.output/(name+'.zip'))
        except ValueError:
            parts=[];current={};length=0
            for n,b in sorted(files.items()):
                if len(b)>7_000_000:
                    entries=[(f'{n}.part{j//7000000:03d}',b[j:j+7000000]) for j in range(0,len(b),7000000)]
                else:entries=[(n,b)]
                for k,v in entries:
                    if current and length+len(v)>7_000_000:parts.append(current);current={};length=0
                    current[k]=v;length+=len(v)
            if current:parts.append(current)
            for index,part in enumerate(parts,1):pack(part,a.output/(name+f'_Part{index:02}.zip'))
            (a.output/(name+'_reassembly.json')).write_text(json.dumps({n:{'sha256':sha(b),'bytes':len(b)} for n,b in files.items()},indent=2))
    print('Native receipts packaged; do not infer acceptance from the archive status.')
if __name__=='__main__':main()
