"""Verify installed wheel members against the exact artifact, without running product code."""
import argparse,base64,csv,hashlib,io,json,pathlib,sys,sysconfig,zipfile

def verify(wheel,site):
    with zipfile.ZipFile(wheel) as z:
        names=z.namelist();assert len(names)==96==len(set(names)) and z.testzip() is None
        rec=next(n for n in names if n.endswith('.dist-info/RECORD'));rows=list(csv.reader(io.StringIO(z.read(rec).decode())));assert len(rows)==96 and {x[0] for x in rows}==set(names)
        checked=[]
        for n,h,size in rows:
            if n==rec:assert h==size=='';continue
            raw=z.read(n);d=hashlib.sha256(raw);assert h=='sha256='+base64.urlsafe_b64encode(d.digest()).decode().rstrip('=') and int(size)==len(raw);p=site/n;assert p.is_file() and not p.is_symlink() and p.read_bytes()==raw,n;checked.append({'name':n,'sha256':d.hexdigest(),'bytes':len(raw)})
        modules={n for n in names if n.startswith('cybersec/') and n.endswith('.py')};assert len(modules)==90 and {p.relative_to(site).as_posix() for p in (site/'cybersec').rglob('*.py')}==modules
        installed=list(csv.reader(io.StringIO((site/rec).read_text())));actual={x[0]:x[1:] for x in installed};assert len(actual)==len(installed) and all(actual[n]==[h,size] for n,h,size in rows if n!=rec)
        return {'wheel_sha256':hashlib.sha256(wheel.read_bytes()).hexdigest(),'wheel_record_entries':96,'installed_original_members_checked':95,'installed_python_modules':90,'installed_record_original_hashes_match':True,'files':checked}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--wheel',required=True,type=pathlib.Path);p.add_argument('--site',type=pathlib.Path,default=pathlib.Path(sysconfig.get_path('purelib')));a=p.parse_args();print(json.dumps(verify(a.wheel,a.site),indent=2))
